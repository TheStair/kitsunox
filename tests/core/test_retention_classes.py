"""Retention by data class (decision 0023): each class's lifetime, from the newest run that
references a blob; pruned runs lose their intermediate outputs; pins and the hold outlive
every class."""

import hashlib
import os
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from pydantic import ValidationError

from conftest import AS_OF, run_manifest
from kitsunox.collect import is_npm_tarball
from kitsunox.core.retention import (
    DEFAULT_RETENTION,
    INTERMEDIATE_OUTPUTS,
    MIB,
    ClassBytes,
    DataClass,
    ManifestUnreadableError,
    PruneReport,
    RetentionMarker,
    RetentionPolicy,
    prune,
)
from kitsunox.core.run import (
    CAPTURE_LARGE_SNAPSHOT,
    CAPTURE_SNAPSHOT,
    CORRELATE_SNAPSHOT,
    RESCORE_ORIGINALS,
    STATIC_SNAPSHOT,
    TRIAGE_SNAPSHOT,
    DataDir,
)
from kitsunox.ecosystems.npm.registry import REGISTRY_URL, packument_url
from kitsunox.githost.github import is_archive_url
from kitsunox.stages.correlate import FOLLOW_ON_INDEX
from kitsunox.util.http import Snapshot, SnapshotEntry

PACKUMENT = f"{REGISTRY_URL}/kx-a"
TARBALL = f"{REGISTRY_URL}/kx-a/-/kx-a-1.0.0.tgz"
ARCHIVE = "https://codeload.github.com/o/r/tar.gz/" + "a" * 40
API = "https://api.github.com/repos/o/r"
SECOND = timedelta(seconds=1)


def sha(url: str) -> str:
    return hashlib.sha256(url.encode()).hexdigest()


def entry(url: str, digest: str | None = None) -> SnapshotEntry:
    return SnapshotEntry(
        url=url,
        status=200,
        content_type=None,
        sha256=digest or sha(url),
        size=1,
        fetched_at=AS_OF,
    )


def make_run(
    data: DataDir, run_id: str, as_of: datetime, snapshots: dict[str, list[SnapshotEntry]]
) -> Path:
    """A run directory with a manifest, empty changes and the given snapshots (Stage 0's
    `snapshot.json` is always written)."""
    run_dir = data.run_dir(run_id)
    run_dir.mkdir(parents=True)
    (run_dir / "manifest.json").write_text(run_manifest(run_id, as_of=as_of).model_dump_json())
    (run_dir / "changes.jsonl").write_text("")
    for name in ("snapshot.json", *snapshots):
        found = snapshots.get(name, [])
        Snapshot(entries={e.url: e for e in found}).save(run_dir / name)
    return run_dir


def blob(data: DataDir, digest: str, size: int) -> Path:
    path = data.root / "blobs" / digest[:2] / f"{digest}.zst"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"x" * size)
    return path


def prune_at(
    data: DataDir,
    now: datetime,
    *,
    pinned: frozenset[str] = frozenset(),
    held: frozenset[str] = frozenset(),
    unfinished: frozenset[str] = frozenset(),
    policy: RetentionPolicy = DEFAULT_RETENTION,
) -> PruneReport:
    return prune(
        data,
        now=now,
        policy=policy,
        pinned_names=pinned,
        metadata_url=packument_url,
        is_tarball=is_npm_tarball,
        is_archive=is_archive_url,
        held=held,
        unfinished=unfinished,
    )


CLASSES = [
    # class, snapshot, URL, stored size, lifetime in days
    ("packument", "snapshot.json", PACKUMENT, 10, 3),
    ("small-tarball", STATIC_SNAPSHOT, TARBALL, MIB, 30),  # exactly 1 MiB is small
    ("tarball", STATIC_SNAPSHOT, TARBALL, MIB + 1, 7),
    ("small-tarball", CAPTURE_SNAPSHOT, TARBALL, MIB, 30),  # dropped versions (decision 0024)
    ("tarball", CAPTURE_SNAPSHOT, TARBALL, MIB + 1, 7),
    # Dropped versions of 1 to 16 MiB declared: 7 days whatever is stored (0023 addendum).
    ("tarball", CAPTURE_LARGE_SNAPSHOT, TARBALL, 10, 7),
    ("tarball", CAPTURE_LARGE_SNAPSHOT, TARBALL, MIB + 1, 7),
    ("archive", CORRELATE_SNAPSHOT, ARCHIVE, 10, 1),
    ("other", CORRELATE_SNAPSHOT, API, 10, 7),
    ("other", CORRELATE_SNAPSHOT, PACKUMENT, 10, 7),  # Stage 4's metadata lookups
    ("other", TRIAGE_SNAPSHOT, PACKUMENT, 10, 7),  # Stage 1's dependency lookups (0029)
]


@pytest.mark.parametrize(("data_class", "snapshot", "url", "size", "days"), CLASSES)
def test_each_class_lives_its_lifetime(
    tmp_path: Path, data_class: DataClass, snapshot: str, url: str, size: int, days: int
) -> None:
    data = DataDir(tmp_path)
    make_run(data, "r1", AS_OF, {snapshot: [entry(url)]})
    path = blob(data, sha(url), size)
    assert DEFAULT_RETENTION.lifetime(data_class) == timedelta(days=days)

    report = prune_at(data, AS_OF + timedelta(days=days))  # exactly the lifetime: kept
    assert path.exists()
    assert report.kept == {data_class: ClassBytes(blobs=1, bytes=size)}
    assert report.freed == {} and report.blobs_deleted == 0

    report = prune_at(data, AS_OF + timedelta(days=days) + SECOND)
    assert not path.exists()
    assert report.freed == {data_class: ClassBytes(blobs=1, bytes=size)}
    assert (report.blobs_deleted, report.bytes_freed) == (1, size)
    assert f"freed: {data_class} " in report.describe()


def test_a_large_capture_another_snapshot_or_a_hold_keeps_lives_longer(tmp_path: Path) -> None:
    """The large band's lifetime is a floor, not a cap: a small blob Stage 2 or the small
    capture fetched too keeps its 30 days (from that run), and a held one stays."""
    data = DataDir(tmp_path)
    shared, alone, kept = (
        f"{REGISTRY_URL}/kx-{n}/-/kx-{n}-1.0.0.tgz" for n in ("shared", "alone", "held")
    )
    make_run(data, "r1", AS_OF, {STATIC_SNAPSHOT: [entry(shared)]})
    later = AS_OF + timedelta(days=1)
    captured = [entry(u) for u in (shared, alone, kept)]
    make_run(data, "r2", later, {CAPTURE_LARGE_SNAPSHOT: captured})
    paths = {u: blob(data, sha(u), 10) for u in (shared, alone, kept)}
    report = prune_at(data, AS_OF + timedelta(days=30), held=frozenset({sha(kept)}))
    assert {u for u, p in paths.items() if p.exists()} == {shared, kept}
    assert set(report.kept) == {"small-tarball", "held"}
    prune_at(data, AS_OF + timedelta(days=30) + SECOND, held=frozenset({sha(kept)}))
    assert {u for u, p in paths.items() if p.exists()} == {kept}


def test_runs_are_pruned_at_the_packument_lifetime(tmp_path: Path) -> None:
    data = DataDir(tmp_path)
    run_dir = make_run(data, "r1", AS_OF, {STATIC_SNAPSHOT: [entry(TARBALL)]})
    small = blob(data, sha(TARBALL), 100)

    assert prune_at(data, AS_OF + timedelta(days=3)).runs_pruned == ()
    report = prune_at(data, AS_OF + timedelta(days=3) + SECOND)
    assert report.runs_pruned == ("r1",)
    marker = RetentionMarker.load_json((run_dir / "retention.json").read_bytes())
    assert marker.keep_days == 3
    # Pruned, but its Stage 2 snapshot still counts: the small tarball has 27 days left.
    report = prune_at(data, AS_OF + timedelta(days=29))
    assert small.exists() and report.kept["small-tarball"].blobs == 1
    assert (run_dir / "changes.jsonl.zst").exists()


def test_an_unfinished_run_is_left_whole_until_it_is_finished(tmp_path: Path) -> None:
    """Its next stages read the intermediate outputs, and its own prune pins the packuments of the
    packages that are labeled by then (decision 0054)."""
    data = DataDir(tmp_path)
    packument = entry(packument_url("kx-evil"))
    run_dir = make_run(data, "r1", AS_OF, {"snapshot.json": [packument]})
    (run_dir / "static.jsonl").write_text("")
    path = blob(data, packument.sha256, 10)
    late = AS_OF + timedelta(days=5)
    report = prune_at(data, late, unfinished=frozenset({"r1"}))
    assert report.runs_pruned == () and report.blobs_deleted == 0
    assert path.exists() and (run_dir / "static.jsonl").exists()
    report = prune_at(data, late)
    assert report.runs_pruned == ("r1",) and not path.exists()
    assert not (run_dir / "static.jsonl").exists()


def test_an_unfinished_run_keeps_the_tarballs_its_next_stage_reads(tmp_path: Path) -> None:
    """A run may wait 6 days for its Stage 3, and the VM keeps large tarballs for 4: npm may no
    longer have what the prune deletes. A capture is read by no stage, so it goes in its time."""
    data = DataDir(tmp_path)
    policy = RetentionPolicy(tarball_days=4)
    read, captured = (entry(f"{REGISTRY_URL}/kx-{n}/-/kx-{n}-1.0.0.tgz") for n in "rc")
    run_dir = make_run(
        data, "r1", AS_OF, {STATIC_SNAPSHOT: [read], CAPTURE_LARGE_SNAPSHOT: [captured]}
    )
    wanted, unread = blob(data, read.sha256, 2 * MIB), blob(data, captured.sha256, 10)
    late = AS_OF + timedelta(days=5)
    report = prune_at(data, late, unfinished=frozenset({"r1"}), policy=policy)
    assert report.runs_pruned == () and wanted.exists() and not unread.exists()
    report = prune_at(data, late, policy=policy)  # finished: its own time is over
    assert report.runs_pruned == ("r1",) and not wanted.exists() and run_dir.exists()
    # Also when every class is shorter than the wait.
    short = RetentionPolicy(
        packument_days=1, small_tarball_days=1, tarball_days=1, archive_days=1, other_days=1
    )
    make_run(data, "r2", AS_OF, {STATIC_SNAPSHOT: [read]})
    wanted = blob(data, read.sha256, 2 * MIB)
    prune_at(data, late, unfinished=frozenset({"r2"}), policy=short)
    assert wanted.exists()


def test_a_blob_lives_as_long_as_its_newest_and_longest_reference(tmp_path: Path) -> None:
    data = DataDir(tmp_path)
    shared = sha("shared")
    # The same body as an archive in one run and as Stage 4 "other" in a later one; and a
    # tarball referenced by two runs five days apart.
    make_run(data, "r1", AS_OF, {CORRELATE_SNAPSHOT: [entry(ARCHIVE, shared), entry(TARBALL)]})
    make_run(
        data,
        "r2",
        AS_OF + timedelta(days=5),
        {CORRELATE_SNAPSHOT: [entry(API, shared)], STATIC_SNAPSHOT: [entry(TARBALL)]},
    )
    both = blob(data, shared, 10)
    large = blob(data, sha(TARBALL), MIB + 1)

    prune_at(data, AS_OF + timedelta(days=12))  # r2 + 7 days
    assert both.exists() and large.exists()
    report = prune_at(data, AS_OF + timedelta(days=12) + SECOND)
    assert not both.exists() and not large.exists()
    assert report.freed == {
        "tarball": ClassBytes(blobs=1, bytes=MIB + 1),
        "other": ClassBytes(blobs=1, bytes=10),
    }


def test_a_reported_or_labeled_large_tarball_survives(tmp_path: Path) -> None:
    """A tarball over 1 MiB has 7 days; the hold (a reported version, 30 days, or a labeled one,
    for good) and the OSV pins keep it past that."""
    data = DataDir(tmp_path)
    reported, labeled, plain = (f"{REGISTRY_URL}/kx-{n}/-/kx-{n}-1.0.0.tgz" for n in "rlp")
    make_run(data, "r1", AS_OF, {STATIC_SNAPSHOT: [entry(reported), entry(labeled), entry(plain)]})
    for url in (reported, labeled, plain):
        blob(data, sha(url), MIB + 1)

    report = prune_at(
        data, AS_OF + timedelta(days=20), held=frozenset({sha(reported), sha(labeled)})
    )
    assert report.kept == {"held": ClassBytes(blobs=2, bytes=2 * (MIB + 1))}
    assert report.freed == {"tarball": ClassBytes(blobs=1, bytes=MIB + 1)}
    assert data.blobs.exists(sha(reported)) and data.blobs.exists(sha(labeled))
    assert not data.blobs.exists(sha(plain))


def test_pinned_blobs_outlive_every_class(tmp_path: Path) -> None:
    data = DataDir(tmp_path)
    run_dir = make_run(data, "r1", AS_OF, {STATIC_SNAPSHOT: [entry(TARBALL)]})
    path = blob(data, sha(TARBALL), MIB + 1)
    marker = RetentionMarker(
        pruned_at=AS_OF + timedelta(days=4), keep_days=3, retained={TARBALL: entry(TARBALL)}
    )
    (run_dir / "retention.json").write_text(marker.model_dump_json())
    report = prune_at(data, AS_OF + timedelta(days=400))
    assert path.exists() and report.kept == {"pinned": ClassBytes(blobs=1, bytes=MIB + 1)}


def test_runs_past_the_longest_lifetime_are_not_read(tmp_path: Path) -> None:
    """Nothing an old run references can be alive, so its snapshots aren't read (a damaged one
    can't stop the prune), and a blob only it referenced is `unreferenced`."""
    data = DataDir(tmp_path)
    run_dir = make_run(data, "r1", AS_OF, {STATIC_SNAPSHOT: [entry(TARBALL)]})
    path = blob(data, sha(TARBALL), 10)
    prune_at(data, AS_OF + timedelta(days=4))  # pruned, its tarball kept
    assert path.exists()
    (run_dir / STATIC_SNAPSHOT).write_bytes(b"\x00 damaged")
    (run_dir / "snapshot.json").write_bytes(b"\x00 damaged")
    report = prune_at(data, AS_OF + timedelta(days=40))
    assert not path.exists() and report.freed == {"unreferenced": ClassBytes(blobs=1, bytes=10)}


def test_a_pruned_runs_packuments_are_named_but_never_kept(tmp_path: Path) -> None:
    """Once pruned, a run can't be replayed: its `snapshot.json` keeps nothing alive, even
    under a longer packument lifetime than it was pruned with, but what it held is still
    reported as packuments for a while (a damaged one is skipped)."""
    data = DataDir(tmp_path)
    run_dir = make_run(data, "r1", AS_OF, {"snapshot.json": [entry(PACKUMENT)]})
    path = blob(data, sha(PACKUMENT), 10)
    (run_dir / "retention.json").write_text(
        RetentionMarker(pruned_at=AS_OF, keep_days=1, retained={}).model_dump_json()
    )
    report = prune_at(data, AS_OF + timedelta(days=2))
    assert not path.exists() and report.freed == {"packument": ClassBytes(blobs=1, bytes=10)}
    (run_dir / "snapshot.json").write_bytes(b"\x00 damaged")
    blob(data, sha(PACKUMENT), 10)
    report = prune_at(data, AS_OF + timedelta(days=2))
    assert report.freed == {"unreferenced": ClassBytes(blobs=1, bytes=10)}


def test_a_damaged_snapshot_of_a_live_run_stops_the_prune(tmp_path: Path) -> None:
    data = DataDir(tmp_path)
    run_dir = make_run(data, "r1", AS_OF, {STATIC_SNAPSHOT: [entry(TARBALL)]})
    path = blob(data, sha(TARBALL), 10)
    other = blob(data, sha("orphan"), 10)
    (run_dir / STATIC_SNAPSHOT).write_bytes(b"\x00 damaged")
    with pytest.raises(ValueError):
        prune_at(data, AS_OF + timedelta(days=20))
    assert path.exists() and other.exists()


def test_index_entries_go_with_their_blobs(tmp_path: Path) -> None:
    data = DataDir(tmp_path)
    make_run(data, "r1", AS_OF, {CORRELATE_SNAPSHOT: [entry(ARCHIVE), entry(API)]})
    blob(data, sha(ARCHIVE), 10)
    blob(data, sha(API), 10)
    index = data.immutable_index
    for name, url in (("archive", ARCHIVE), ("api", API), ("missing", "https://x/gone")):
        (index / name[:2]).mkdir(parents=True, exist_ok=True)
        (index / name[:2] / f"{name}.json").write_text(entry(url).model_dump_json())
    prune_at(data, AS_OF + timedelta(days=2))  # the archive's day is over; the API's isn't
    left = sorted(p.stem for p in index.rglob("*.json"))
    assert left == ["api"]  # an entry whose blob was never there goes too


def test_pruning_deletes_intermediate_outputs_only(tmp_path: Path) -> None:
    data = DataDir(tmp_path)
    run_dir = make_run(data, "r1", AS_OF, {STATIC_SNAPSHOT: []})
    kept = ["correlate.jsonl", "correlate.json", FOLLOW_ON_INDEX, "report/report.json"]
    for name in (*INTERMEDIATE_OUTPUTS, *kept):
        (run_dir / name).parent.mkdir(parents=True, exist_ok=True)
        (run_dir / name).write_text("{}\n")
    young = make_run(data, "r2", AS_OF + timedelta(days=2), {})
    (young / "triage.jsonl").write_text("{}\n")

    report = prune_at(data, AS_OF + timedelta(days=4))
    assert report.runs_pruned == ("r1",)
    assert (report.intermediates_deleted, report.intermediate_bytes) == (4, 12)
    assert not any((run_dir / name).exists() for name in INTERMEDIATE_OUTPUTS)
    assert all((run_dir / name).exists() for name in kept)
    assert (run_dir / STATIC_SNAPSHOT).exists() and (run_dir / "snapshot.json").exists()
    assert (young / "triage.jsonl").exists()  # not pruned yet

    # A re-score of a pruned run writes them again (or a crash left them after the marker):
    # the next prune deletes them.
    (run_dir / "ast.jsonl").write_text("{}\n")
    again = prune_at(data, AS_OF + timedelta(days=4))
    assert again.runs_pruned == () and again.intermediates_deleted == 1
    assert not (run_dir / "ast.jsonl").exists()
    assert "0 runs pruned (1 intermediate outputs deleted" in again.describe()


def test_pruning_deletes_the_intermediates_a_rescore_kept(tmp_path: Path) -> None:
    # A re-score copies the tick's outputs to `before-rescore/`; the ledger reads only its
    # correlate output, report and snapshots there, so the intermediate copies go too.
    data = DataDir(tmp_path)
    run_dir = make_run(data, "r1", AS_OF, {})
    originals = run_dir / RESCORE_ORIGINALS
    kept = ["correlate.jsonl", "correlate.json", STATIC_SNAPSHOT, "report/report.json"]
    for name in (*INTERMEDIATE_OUTPUTS, *kept):
        (originals / name).parent.mkdir(parents=True, exist_ok=True)
        (originals / name).write_text("{}\n")
    (run_dir / "triage.jsonl").write_text("{}\n")

    report = prune_at(data, AS_OF + timedelta(days=4))
    assert (report.intermediates_deleted, report.intermediate_bytes) == (5, 15)
    assert not any((originals / name).exists() for name in INTERMEDIATE_OUTPUTS)
    assert all((originals / name).exists() for name in kept)
    assert not (run_dir / "triage.jsonl").exists()


def test_pruning_deletes_the_temp_files_a_killed_write_left(tmp_path: Path) -> None:
    """A tick killed while streaming an output (`atomic_output`'s `<name>.tmp`) or during the
    follow-on rewrite (`.<name>.<pid>.<thread>.tmp`), in a run never resumed: nothing else
    would ever delete them. Only a pruned run's are taken."""
    data = DataDir(tmp_path)
    run_dir = make_run(data, "r1", AS_OF, {})
    left = ["correlate.jsonl.tmp", ".correlate.jsonl.tmp.123.456.tmp", "static.jsonl.tmp"]
    for name in left:
        (run_dir / name).write_text("{}\n")
    (run_dir / RESCORE_ORIGINALS).mkdir()
    (run_dir / RESCORE_ORIGINALS / "ast.jsonl.tmp").write_text("{}\n")
    (run_dir / "kept.tmp.d").mkdir()  # a directory, and not a temp file's name
    young = make_run(data, "r2", AS_OF + timedelta(days=2), {})
    (young / "correlate.jsonl.tmp").write_text("{}\n")  # a live run may still be writing it

    report = prune_at(data, AS_OF + timedelta(days=4))
    assert report.runs_pruned == ("r1",)
    assert (report.intermediates_deleted, report.intermediate_bytes) == (4, 12)
    assert not any((run_dir / name).exists() for name in left)
    assert not (run_dir / RESCORE_ORIGINALS / "ast.jsonl.tmp").exists()
    assert (run_dir / "kept.tmp.d").is_dir() and (young / "correlate.jsonl.tmp").exists()


@pytest.mark.skipif(os.geteuid() == 0, reason="root may delete anything")
def test_an_intermediate_that_cant_be_deleted_never_stops_the_prune(tmp_path: Path) -> None:
    # A `before-rescore/` the reviewer's re-score made without group write (umask 0022, before
    # it set the modes itself): the service can't unlink in it. That is logged and skipped;
    # garbage collection still runs.
    data = DataDir(tmp_path)
    run_dir = make_run(data, "r1", AS_OF, {})
    originals = run_dir / RESCORE_ORIGINALS
    originals.mkdir()
    (originals / "triage.jsonl").write_text("{}\n")
    (run_dir / "ast.jsonl").write_text("{}\n")
    path = blob(data, sha("https://x/unreferenced"), 10)
    logged: list[str] = []
    originals.chmod(0o555)
    try:
        report = prune(
            data,
            now=AS_OF + timedelta(days=4),
            pinned_names=frozenset(),
            metadata_url=packument_url,
            is_tarball=is_npm_tarball,
            is_archive=is_archive_url,
            log=logged.append,
        )
    finally:
        originals.chmod(0o755)
    assert report.runs_pruned == ("r1",) and not path.exists()
    assert report.intermediates_deleted == 1 and not (run_dir / "ast.jsonl").exists()
    assert report.not_deleted == (str(originals / "triage.jsonl"),)
    assert "1 files could not be deleted (skipped, retried next prune)" in report.describe()
    assert len(logged) == 1 and "PermissionError" in logged[0]


@pytest.mark.skipif(os.geteuid() == 0, reason="root may delete anything")
def test_a_blob_that_cant_be_deleted_never_stops_the_prune(tmp_path: Path) -> None:
    # A blob directory a reviewer's command made under umask 0022: the blobs in it stay (and
    # are named); every other expired blob still goes.
    data = DataDir(tmp_path)
    make_run(data, "r1", AS_OF, {})
    stuck = blob(data, "00" + "a" * 62, 10)
    free = blob(data, "ff" + "b" * 62, 10)
    stuck.parent.chmod(0o555)
    try:
        report = prune_at(data, AS_OF + timedelta(days=1))
    finally:
        stuck.parent.chmod(0o755)
    assert stuck.exists() and not free.exists()
    assert report.not_deleted == (str(stuck),) and report.blobs_deleted == 1


@pytest.mark.skipif(os.geteuid() == 0, reason="root may delete anything")
def test_an_index_entry_that_cant_be_deleted_keeps_its_blob(tmp_path: Path) -> None:
    # An `http-immutable/xx/` directory a reviewer's command made under umask 0022: its entries
    # can't be deleted, so neither are their blobs (an entry must never point at a deleted
    # blob); both are retried next prune. Everything else still goes.
    data = DataDir(tmp_path)
    make_run(data, "r1", AS_OF, {})
    stuck_sha, free_sha = "00" + "a" * 62, "ff" + "b" * 62
    stuck_blob, free_blob = blob(data, stuck_sha, 10), blob(data, free_sha, 10)
    indexed = []
    for digest in (stuck_sha, free_sha):
        path = data.immutable_index / digest[:2] / f"{digest}.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(entry(f"https://x/{digest}", digest).model_dump_json())
        indexed.append(path)
    stuck_entry, free_entry = indexed
    stuck_entry.parent.chmod(0o555)
    try:
        report = prune_at(data, AS_OF + timedelta(days=1))
    finally:
        stuck_entry.parent.chmod(0o755)
    assert stuck_entry.exists() and stuck_blob.exists()
    assert not free_entry.exists() and not free_blob.exists()
    assert report.not_deleted == (str(stuck_entry),) and report.blobs_deleted == 1
    report = prune_at(data, AS_OF + timedelta(days=1))  # writable again: both go
    assert not stuck_entry.exists() and not stuck_blob.exists() and report.not_deleted == ()


def test_a_manifest_that_is_there_but_unreadable_stops_the_prune(tmp_path: Path) -> None:
    # A manifest is written last and atomically: one that is there is whole. If it can't be
    # read (another schema, damage), its run can't be dated, so nothing is deleted at all.
    data = DataDir(tmp_path)
    old = make_run(data, "r-old", AS_OF - timedelta(days=40), {})
    other = make_run(data, "r-new", AS_OF, {STATIC_SNAPSHOT: [entry(TARBALL)]})
    manifest = other / "manifest.json"
    manifest.write_text(manifest.read_text().replace('"run_id"', '"surprise":1,"run_id"'))
    path = blob(data, sha("https://x/unreferenced"), 10)
    with pytest.raises(ManifestUnreadableError, match=r"r-new/manifest\.json can't be read"):
        prune_at(data, AS_OF + timedelta(days=29))
    assert path.exists() and not (old / "retention.json").exists()
    (other / "manifest.json").write_text("{torn")
    with pytest.raises(ManifestUnreadableError, match="nothing pruned"):
        prune_at(data, AS_OF + timedelta(days=29))
    assert path.exists() and (old / "changes.jsonl").exists()


def test_a_run_directory_without_a_manifest_never_stops_the_prune(tmp_path: Path) -> None:
    # A tick killed inside `_persist` (OOM at MemoryMax, a full disk) leaves `snapshot.json`
    # and no `manifest.json`. Pruning goes on: such a run's readable snapshots keep their blobs
    # by class, aged from the time in its id; it is never pruned itself, and the log names it.
    data = DataDir(tmp_path)
    crashed = f"{AS_OF:%Y%m%dT%H%M%SZ}-npm"
    run_dir = make_run(data, crashed, AS_OF, {CAPTURE_SNAPSHOT: [entry(TARBALL)]})
    (run_dir / "manifest.json").unlink()
    (run_dir / STATIC_SNAPSHOT).write_text("{torn")  # damaged too: skipped, not fatal
    data.run_dir("20261101T000000Z-npm").mkdir()  # nothing written yet
    data.run_dir("not-a-run-id").mkdir()
    old = make_run(data, "r-old", AS_OF - timedelta(days=40), {})
    blob(data, sha(TARBALL), 10)
    blob(data, sha("https://x/unreferenced"), 10)

    report = prune_at(data, AS_OF + timedelta(days=29))
    assert report.runs_incomplete == (crashed, "20261101T000000Z-npm", "not-a-run-id")
    assert report.runs_pruned == ("r-old",) and (old / "retention.json").exists()
    assert (data.root / "blobs" / sha(TARBALL)[:2] / f"{sha(TARBALL)}.zst").exists()
    assert report.blobs_deleted == 1  # the unreferenced one: deletion goes on
    assert not (run_dir / "retention.json").exists()
    assert "3 run directories without a manifest" in report.describe()
    assert f"remove by hand): {crashed}, 20261101T000000Z-npm, not-a-run-id" in report.describe()

    later = prune_at(data, AS_OF + timedelta(days=31))  # past the small-tarball lifetime
    assert later.blobs_deleted == 1 and not any((data.root / "blobs").rglob("*.zst"))


def test_policy_defaults_and_validation() -> None:
    policy = RetentionPolicy()
    assert (
        policy.packument_days,
        policy.small_tarball_days,
        policy.tarball_days,
        policy.archive_days,
        policy.other_days,
        policy.small_tarball_bytes,
    ) == (3, 30, 7, 1, 7, MIB)
    assert policy.longest == timedelta(days=30)
    assert policy.tarball_class(MIB) == "small-tarball"
    assert policy.tarball_class(MIB + 1) == "tarball"
    assert policy.describe() == (
        "packuments 3d, tarballs <= 1 MiB 30d, larger 7d, archives 1d, other 7d"
    )
    assert (
        RetentionPolicy(small_tarball_bytes=1000)
        .describe()
        .startswith("packuments 3d, tarballs <= 1000 bytes 30d")
    )
    assert RetentionPolicy(archive_days=40).longest == timedelta(days=40)
    with pytest.raises(ValidationError):
        RetentionPolicy(packument_days=0)
    with pytest.raises(ValidationError):
        RetentionPolicy.model_validate({"surprise": 1})


def test_a_custom_policy_moves_the_boundaries(tmp_path: Path) -> None:
    data = DataDir(tmp_path)
    make_run(data, "r1", AS_OF, {STATIC_SNAPSHOT: [entry(TARBALL)]})
    path = blob(data, sha(TARBALL), 2000)
    policy = RetentionPolicy(small_tarball_bytes=1000, tarball_days=2)  # 2000 B is "large"
    prune_at(data, AS_OF + timedelta(days=2), policy=policy)
    assert path.exists()
    report = prune_at(data, AS_OF + timedelta(days=2) + SECOND, policy=policy)
    assert not path.exists() and report.freed["tarball"].blobs == 1
