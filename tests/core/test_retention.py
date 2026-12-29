"""Retention: prune old runs, pin packuments of labeled packages, collect unreferenced blobs."""

import os
import sqlite3
from compression import zstd
from contextlib import closing
from datetime import timedelta
from pathlib import Path

import pytest

from conftest import AS_OF, Router
from kitsunox.collect import is_npm_tarball
from kitsunox.core import retention
from kitsunox.core.retention import (
    CACHE_KEEP_DAYS,
    DEFAULT_RETENTION,
    PruneReport,
    RetentionMarker,
    RetentionPolicy,
    prune,
    prune_caches,
)
from kitsunox.core.run import (
    CORRELATE_SNAPSHOT,
    STATIC_SNAPSHOT,
    DataDir,
    IngestRequest,
    PopularityMode,
    RunManifest,
    RunPrunedError,
    record_ingest,
    replay_ingest,
)
from kitsunox.ecosystems.npm.registry import REGISTRY_URL, NpmEcosystem, packument_url
from kitsunox.githost.github import is_archive_url
from kitsunox.stages import ingest
from kitsunox.stages.ingest import changes_file, read_changes
from kitsunox.util import sqlite_cache
from kitsunox.util.http import FetchMode, HttpFetcher, Snapshot, SnapshotEntry
from kitsunox.util.sqlite_cache import SqliteCache


def run(data: DataDir, registry: Router) -> RunManifest:
    request = IngestRequest(as_of=AS_OF, since=100, until=200, popularity=PopularityMode.NONE)
    return record_ingest(data, NpmEcosystem, request, client=registry.client())


def blob_count(data: DataDir) -> int:
    return len(list((data.root / "blobs").glob("??/*.zst")))


def prune_at(
    data: DataDir, days: float, pinned: set[str], policy: RetentionPolicy = DEFAULT_RETENTION
) -> PruneReport:
    return prune(
        data,
        now=AS_OF + timedelta(days=days),
        policy=policy,
        pinned_names=pinned,
        metadata_url=packument_url,
        is_tarball=is_npm_tarball,
        is_archive=is_archive_url,
    )


def test_recent_runs_are_untouched(tmp_path: Path, registry: Router) -> None:
    data = DataDir(tmp_path)
    run(data, registry)
    before = blob_count(data)
    report = prune_at(data, 1, set())
    assert report.runs_pruned == () and report.blobs_deleted == 0
    assert blob_count(data) == before


def test_old_run_keeps_labeled_packuments_and_changes(tmp_path: Path, registry: Router) -> None:
    data = DataDir(tmp_path)
    manifest = run(data, registry)
    run_dir = data.run_dir(manifest.run_id)
    changes_before = read_changes(run_dir / "changes.jsonl")

    report = prune_at(data, 8, {"kx-fixture", "unrelated"})
    assert report.runs_pruned == (manifest.run_id,)
    assert report.blobs_pinned == 1
    assert report.blobs_deleted > 0

    marker = RetentionMarker.load_json((run_dir / "retention.json").read_bytes())
    assert marker.keep_days == DEFAULT_RETENTION.packument_days
    (entry,) = marker.retained.values()
    assert entry.url == f"{REGISTRY_URL}/kx-fixture"
    assert data.blobs.get(entry.sha256)  # still readable and verified
    assert blob_count(data) == 1
    assert changes_file(run_dir).suffix == ".zst"
    assert read_changes(changes_file(run_dir)) == changes_before
    with pytest.raises(RunPrunedError):
        replay_ingest(data, NpmEcosystem, manifest.run_id)

    again = prune_at(data, 9, {"kx-fixture"})
    assert again.runs_pruned == () and again.blobs_deleted == 0


def test_unlabeled_run_keeps_no_blobs(tmp_path: Path, registry: Router) -> None:
    data = DataDir(tmp_path)
    run(data, registry)
    prune_at(data, 8, set())
    assert blob_count(data) == 0


def test_crash_after_compressing_still_pins(tmp_path: Path, registry: Router) -> None:
    data = DataDir(tmp_path)
    manifest = run(data, registry)
    run_dir = data.run_dir(manifest.run_id)
    prune_at(data, 8, {"kx-fixture"})
    (run_dir / "retention.json").unlink()  # as if the process died before writing it
    report = prune_at(data, 8, {"kx-fixture"})
    assert report.blobs_pinned == 1 and blob_count(data) == 1


def test_prune_streams_changes_and_the_compressed_file_round_trips(
    tmp_path: Path, registry: Router, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Pruning the 4-day catch-up (405k changes, 2.9 GB) with every Change in memory and a
    # one-shot compress would take ~16 GB: the prune reads changes one at a time and
    # compresses in chunks (two of them here, so chunk boundaries are crossed).
    data = DataDir(tmp_path)
    manifest = run(data, registry)
    run_dir = data.run_dir(manifest.run_id)
    plain = (run_dir / "changes.jsonl").read_bytes()
    assert len(plain) > 1

    def whole_run(path: Path) -> object:
        raise AssertionError(f"prune loaded the whole run {path}")

    monkeypatch.setattr(ingest, "read_changes", whole_run)
    monkeypatch.setattr(retention, "COMPRESS_CHUNK", len(plain) // 2 + 1)
    synced: list[Path] = []
    monkeypatch.setattr(retention, "sync_file", synced.append)

    report = prune_at(data, 8, {"kx-fixture"})
    assert report.runs_pruned == (manifest.run_id,) and report.blobs_pinned == 1
    packed = run_dir / "changes.jsonl.zst"
    assert not (run_dir / "changes.jsonl").exists()
    assert not packed.with_suffix(".zst.tmp").exists()
    assert synced == [packed.with_suffix(".zst.tmp")]  # synced before the rename
    assert zstd.decompress(packed.read_bytes()) == plain


def fetch_tarballs(data: DataDir, run_dir: Path, router: Router) -> list[str]:
    """What Stage 2 leaves behind: tarballs in the blob store and immutable index, recorded in
    the run's static snapshot."""
    urls = sorted(
        {
            snap.artifact.url
            for c in read_changes(changes_file(run_dir))
            for snap in (c.new, c.previous)
            if snap is not None and snap.artifact is not None
        }
    )
    snapshot = Snapshot()
    fetcher = HttpFetcher(
        store=data.blobs,
        snapshot=snapshot,
        mode=FetchMode.RECORD,
        immutable_index=data.immutable_index,
        client=router.client(),
    )
    for url in urls:
        router.add_bytes(url, f"tarball {url}".encode())
        fetcher.get(url, immutable=True)
    fetcher.close()
    snapshot.save(run_dir / STATIC_SNAPSHOT)
    return urls


def index_count(data: DataDir) -> int:
    return len(list(data.immutable_index.rglob("*.json")))


@pytest.mark.parametrize("labeled", [True, False])
def test_tarballs_follow_retention(tmp_path: Path, registry: Router, labeled: bool) -> None:
    data = DataDir(tmp_path)
    manifest = run(data, registry)
    urls = fetch_tarballs(data, data.run_dir(manifest.run_id), registry)
    assert urls and index_count(data) >= len(urls)

    prune_at(data, 1, set())  # recent: the immutable index entries stay
    assert index_count(data) >= len(urls)

    # Pruned with its packuments; its small tarballs stay for their own 30 days.
    report = prune_at(data, 8, {"kx-fixture"} if labeled else set())
    assert report.runs_pruned == (manifest.run_id,)
    marker = RetentionMarker.load_json(
        (data.run_dir(manifest.run_id) / "retention.json").read_bytes()
    )
    kept = {e.url for e in marker.retained.values()}
    assert all(data.blobs.exists(_sha(data, manifest.run_id, url)) for url in urls)
    assert report.kept["small-tarball"].blobs == len(urls)
    if labeled:
        assert set(urls) <= kept and report.blobs_pinned == 1 + len(urls)
    else:
        assert kept == set()

    report = prune_at(data, 31, {"kx-fixture"} if labeled else set())
    if labeled:
        assert all(data.blobs.get(e.sha256) for e in marker.retained.values())
        assert report.kept["pinned"].blobs == 1 + len(urls)
    else:
        assert blob_count(data) == 0
        assert report.freed["small-tarball"].blobs == len(urls)
    # The index is a fetch cache only: it keeps no blob alive by itself, and every entry left
    # points at a blob that still exists.
    assert index_count(data) == (len(urls) if labeled else 0)
    for path in data.immutable_index.rglob("*.json"):
        assert data.blobs.get(SnapshotEntry.model_validate_json(path.read_bytes()).sha256)


def _sha(data: DataDir, run_id: str, url: str) -> str:
    entries = Snapshot.load(data.run_dir(run_id) / STATIC_SNAPSHOT).entries.values()
    return next(e.sha256 for e in entries if e.url == url)


def test_stage4_fetches_are_kept_with_the_run_and_damaged_index_entries_go(
    tmp_path: Path, registry: Router
) -> None:
    data = DataDir(tmp_path)
    manifest = run(data, registry)
    run_dir = data.run_dir(manifest.run_id)
    snapshot = Snapshot()
    fetcher = HttpFetcher(
        store=data.blobs,
        snapshot=snapshot,
        mode=FetchMode.RECORD,
        immutable_index=data.immutable_index,
        client=registry.client(),
    )
    archive = "https://codeload.github.com/o/r/tar.gz/" + "a" * 40
    registry.add_bytes(archive, b"repo archive")
    fetcher.get(archive, immutable=True)
    fetcher.close()
    snapshot.save(run_dir / CORRELATE_SNAPSHOT)
    damaged = data.immutable_index / "zz" / "damaged.json"
    damaged.parent.mkdir(parents=True)
    damaged.write_bytes(b"\x17\x03\x03 not json")
    prune_at(data, 1, set())
    assert snapshot.entries
    assert all(data.blobs.get(e.sha256) for e in snapshot.entries.values())
    assert not damaged.exists()


def test_temp_files_of_killed_writes_go_after_a_day(tmp_path: Path, registry: Router) -> None:
    """A Stage 4 ended while it stored an archive leaves the write's temp file (decision
    0047), in the blob store or the immutable index."""
    data = DataDir(tmp_path)
    run(data, registry)
    prune_at(data, 0.1, set())
    blobs = blob_count(data)
    written = {
        name: data.root / name
        for name in (
            f"blobs/6d/.{'6d' * 32}.zst.86.12.tmp",
            f"blobs/6e/.{'6e' * 32}.zst.87.13.tmp",
            f"http-immutable/6d/.{'6d' * 32}.json.86.12.tmp",
        )
    }
    assert data.immutable_index == data.root / "http-immutable"
    now = AS_OF + timedelta(days=0.1)
    for name, path in written.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"x" * 1000)
        age = timedelta(hours=1 if "6e" in name else 25)  # one may still be being written
        os.utime(path, ((now - age).timestamp(),) * 2)
    report = prune_at(data, 0.1, set())
    assert [p.exists() for p in written.values()] == [False, True, False]
    assert report.freed["unreferenced"].blobs == 2 and report.freed["unreferenced"].bytes == 2000
    assert blob_count(data) == blobs


def test_repository_archives_can_go_before_the_run(tmp_path: Path, registry: Router) -> None:
    data = DataDir(tmp_path)
    manifest = run(data, registry)
    snapshot = Snapshot()
    fetcher = HttpFetcher(
        store=data.blobs,
        snapshot=snapshot,
        mode=FetchMode.RECORD,
        immutable_index=data.immutable_index,
        client=registry.client(),
    )
    archive = "https://codeload.github.com/o/r/tar.gz/" + "a" * 40
    refs = "https://github.com/o/r.git/info/refs?service=git-upload-pack"
    registry.add_bytes(archive, b"repo archive")
    registry.add_bytes(refs, b"0000")
    fetcher.get(archive, immutable=True)
    fetcher.get(refs)
    fetcher.close()
    snapshot.save(data.run_dir(manifest.run_id) / CORRELATE_SNAPSHOT)
    entries = snapshot.entries.values()

    def prune_archives(days: int) -> None:
        prune_at(data, days, set(), RetentionPolicy(packument_days=7, archive_days=2))

    prune_archives(1)
    assert all(data.blobs.exists(e.sha256) for e in entries)
    prune_archives(3)  # the run is kept; its archive isn't
    assert {e.url: data.blobs.exists(e.sha256) for e in entries} == {archive: False, refs: True}
    assert not list(data.immutable_index.rglob("*.json"))
    assert (data.run_dir(manifest.run_id) / "changes.jsonl").exists()  # not pruned


def test_cache_rows_unused_for_the_keep_days_go(tmp_path: Path) -> None:
    data = DataDir(tmp_path)
    now = AS_OF.timestamp()
    day = 86400.0

    def at(seconds_ago: float) -> SqliteCache:
        clock = lambda: now - seconds_ago  # noqa: E731
        return SqliteCache(data.cache_db("static"), "fp", clock=clock)

    at((CACHE_KEEP_DAYS + 1) * day).put("stale", b"[]")  # last used 3 days ago
    at(CACHE_KEEP_DAYS * day).put("edge", b"[]")  # 2 days ago: not more than 2 whole days
    at(3600).put("recent", b"[]")
    read = at((CACHE_KEEP_DAYS + 1) * day)
    read.put("read", b"[]")
    assert at(3600).get("read") == b"[]"  # read lately: its day moves on, so it is kept
    ast = SqliteCache(data.cache_db("ast"), "v9", clock=lambda: now - 5 * day)
    ast.put("old-javascript", b"{}")

    report = prune_caches(data, now=AS_OF)

    assert report.rows_deleted == 2
    assert report.database_bytes > 0 and report.failed == ()
    assert [at(0).get(k) for k in ("stale", "edge", "recent", "read")] == [
        None,
        b"[]",
        b"[]",
        b"[]",
    ]
    assert ast.get("old-javascript") is None
    assert prune_caches(data, now=AS_OF).rows_deleted == 0
    assert report.describe().startswith("caches: 2 entries unused for 2 days deleted (databases ")


def test_cache_prune_removes_the_old_per_file_caches(tmp_path: Path) -> None:
    data = DataDir(tmp_path)

    def entry(rel: str) -> Path:
        path = tmp_path / "cache" / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"[]")
        return path

    entry("static/fp/ab/ab01.json")
    entry("ast/v9/cd/cd01-js.json")
    other = entry("other/ef01.json")  # not a known cache: never touched

    report = prune_caches(data, now=AS_OF)

    assert report.old_files_deleted == 2 and report.old_bytes_freed > 0
    assert not (tmp_path / "cache" / "static").exists()
    assert not (tmp_path / "cache" / "ast").exists()
    assert other.exists()
    assert ", old per-file caches removed (2 files, " in report.describe()
    assert prune_caches(data, now=AS_OF).old_files_deleted == 0


def test_cache_prune_deletes_a_damaged_database(tmp_path: Path) -> None:
    data = DataDir(tmp_path)
    db = data.cache_db("static")
    db.parent.mkdir(parents=True)
    db.write_bytes(b"garbage, not SQLite" * 500)
    report = prune_caches(data, now=AS_OF)
    assert not db.exists() and report.failed == ()
    assert report.rows_deleted == 0


def test_cache_prune_of_a_busy_database_is_reported_not_raised(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    data = DataDir(tmp_path)
    SqliteCache(data.cache_db("ast"), "v9", clock=lambda: 0.0).put("k", b"{}")
    with closing(sqlite3.connect(data.cache_db("ast"))) as other:
        other.execute("BEGIN IMMEDIATE")  # another process is writing
        real_prune = sqlite_cache.prune
        monkeypatch.setattr(
            sqlite_cache,
            "prune",
            lambda path, **kw: real_prune(path, **kw, timeout=0.05),
        )
        report = prune_caches(data, now=AS_OF)
        other.rollback()
    assert len(report.failed) == 1 and report.failed[0].startswith("ast (")
    assert ", not pruned: ast (" in report.describe()


def test_cache_prune_without_caches_is_a_no_op(tmp_path: Path) -> None:
    report = prune_caches(DataDir(tmp_path), now=AS_OF)
    assert (report.rows_deleted, report.database_bytes, report.old_files_deleted) == (0, 0, 0)
    assert not (tmp_path / "cache").exists()  # nothing created
