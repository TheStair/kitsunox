"""`kitsunox collect`: one unattended tick against a mocked registry."""

import hashlib
import json
import os
from collections import Counter
from collections.abc import Callable
from concurrent.futures.process import BrokenProcessPool
from datetime import timedelta
from pathlib import Path
from typing import Any, NoReturn

import httpx
import pytest
from typer.testing import CliRunner

import kitsunox.cli
import kitsunox.collect
import kitsunox.stages.ast
import kitsunox.stages.code
import kitsunox.stages.review
import kitsunox.stages.static
import kitsunox.stages.steps
import kitsunox.stages.triage
from conftest import AS_OF, Disk, Router, TarEntry, make_tar_gz, save_watchlist, sri_sha512
from kitsunox.cli import app
from kitsunox.collect import (
    MAX_STAGE4_ATTEMPTS,
    READ_CATCH_UP,
    REPORT_ONLY,
    STAGE4_ATTEMPTS,
    _before_funnel,
    _resume_from,
    collect,
    rescore_run,
    run_funnel,
    run_stages,
)
from kitsunox.core.models import Candidate, Finding, PackageBatch, Severity, StageDecision
from kitsunox.core.retention import INTERMEDIATE_OUTPUTS, RetentionPolicy
from kitsunox.core.run import (
    AUDIT_SALT,
    AUDIT_SALT_BYTES,
    CAPTURE_LARGE_SNAPSHOT,
    CAPTURE_SNAPSHOT,
    CORRELATE_SNAPSHOT,
    GIVEN_UP,
    MAX_RUN_FEED_SPAN,
    RESCORE_INFO,
    RESCORE_ORIGINALS,
    TRIAGE_SNAPSHOT,
    Checkpoint,
    DataDir,
)
from kitsunox.ecosystems.npm.registry import (
    FEED_PAGE_LIMIT,
    REGISTRY_URL,
    REPLICATE_URL,
    packument_key,
    packument_url,
)
from kitsunox.evaluation.labels import AffectedRange, LabelSet, MalwareLabel, label_store
from kitsunox.notify import Tick
from kitsunox.reporting.report import REPORT_DIR, Report
from kitsunox.stages.capture import read_triage
from kitsunox.stages.funnel import FunnelMode, GateDecision
from kitsunox.stages.ingest import write_jsonl
from kitsunox.stages.intel import TRIAGE_INFO
from kitsunox.stages.static import STAGE_ID as STATIC_STAGE
from kitsunox.stages.static import WILL_RETRY
from kitsunox.util import disk
from kitsunox.util.disk import GIB, DiskSpaceError
from kitsunox.util.guarded import ProcessDiedError
from kitsunox.util.http import (
    HttpFetcher,
    Snapshot,
    SnapshotEntry,
    TransientFetchError,
    request_key,
)
from stage4_workers import RaisesStep, Served, mocked_guard


def save_labels(data: DataDir, labelled: dict[str, tuple[MalwareLabel, ...]] | None = None) -> None:
    labels = LabelSet(
        ecosystem="npm",
        source="test",
        fetched_at=AS_OF - timedelta(hours=1),
        source_sha256="0" * 64,
        labels=labelled or {},
    )
    label_store(data).save("npm", labels.id, labels)


def feed_from(registry: Router, since: int) -> None:
    registry.add_json(
        f"{REPLICATE_URL}/_changes?since={since}&limit={FEED_PAGE_LIMIT}",
        {"results": [{"seq": 150, "id": "kx-fixture"}]} if since == 0 else {"results": []},
    )
    if since == 0:
        feed_from(registry, 150)
        feed_from(registry, MAX_RUN_FEED_SPAN)  # where the second run of a long gap begins


def test_ticks_chain_and_prune_once_a_day(tmp_path: Path, registry: Router) -> None:
    data = DataDir(tmp_path)
    save_watchlist(data, AS_OF - timedelta(hours=1))
    save_labels(data)
    feed_from(registry, 0)
    feed_from(registry, 200)
    log: list[str] = []

    tick = collect(data, now=AS_OF, log=log.append, clients=registry.client)
    first = tick.manifest
    assert first is not None
    assert first.chained_from is None and first.change_count == 4
    assert [r.run_id for r in tick.reports] == [first.run_id] and tick.failed == ()
    assert not any(line.startswith(("watchlist", "labels")) for line in log)  # both fresh
    prune_line = next(line for line in log if line.startswith("prune: "))
    assert prune_line.startswith("prune: 0 runs pruned"), prune_line
    # The caches are a step of their own, before the runs (nothing there stops them).
    caches = next(i for i, line in enumerate(log) if line.startswith("cache-prune: "))
    assert (
        log[caches]
        == "cache-prune: caches: 0 entries unused for 2 days deleted (databases 0.00 GB)"
    )
    assert log[caches + 1] == prune_line
    # Stages 1 and 2 ran on the new run; the mock serves no tarballs, so Stage 2 has no files.
    stages = next(line for line in log if line.startswith("stages: "))
    assert stages.startswith("stages: 4 triaged"), stages
    assert (data.run_dir(first.run_id) / "static.jsonl").exists()
    assert (data.run_dir(first.run_id) / "ast.jsonl").exists()
    assert (tmp_path / "queue" / "queue.json").exists()
    assert any(
        line.startswith("queue: 1 review items (1 packages, 1 versions) from 1 runs")
        for line in log
    ), log
    assert any(line.startswith("takedowns: 0 new in 1 runs, 0 kept") for line in log), log

    log.clear()
    second = collect(
        data, now=AS_OF + timedelta(hours=1), log=log.append, clients=registry.client
    ).manifest
    assert second is not None
    assert second.chained_from == first.run_id
    assert not any(line.startswith("prune") for line in log)  # pruned an hour ago


def test_a_tick_prunes_by_data_class(tmp_path: Path, registry: Router) -> None:
    """Decision 0023: a run older than the packument lifetime is pruned and loses its
    intermediate outputs; the log line gives what was freed and kept per class."""
    data = DataDir(tmp_path)
    save_watchlist(data, AS_OF - timedelta(hours=1))
    save_labels(data)
    feed_from(registry, 0)
    feed_from(registry, 200)
    log: list[str] = []
    first = collect(data, now=AS_OF, log=log.append, clients=registry.client).manifest
    assert first is not None
    run_dir = data.run_dir(first.run_id)
    log.clear()
    policy = RetentionPolicy(packument_days=2, other_days=9)
    later = AS_OF + timedelta(days=2, hours=1)
    save_watchlist(data, later - timedelta(hours=1))
    collect(data, now=later, policy=policy, log=log.append, clients=registry.client)
    prune_line = next(line for line in log if line.startswith("prune: "))
    assert prune_line.startswith("prune: 1 runs pruned (4 intermediate outputs deleted"), prune_line
    assert "; kept: packument " in prune_line and "; freed: " in prune_line
    assert (run_dir / "retention.json").exists()
    assert not any((run_dir / name).exists() for name in INTERMEDIATE_OUTPUTS)
    assert (run_dir / "correlate.jsonl").exists() and (run_dir / "report/report.json").exists()
    assert any(line.startswith("queue: ") for line in log)


def test_an_unreadable_manifest_fails_the_prune_loudly_every_tick(
    tmp_path: Path, registry: Router
) -> None:
    # A manifest of another schema no longer reads as a crashed tick's directory (never
    # pruned, its damaged snapshots skipped so their blobs went): the prune stops before
    # deleting anything, and says so in every tick until the directory is fixed.
    data = DataDir(tmp_path)
    save_watchlist(data, AS_OF - timedelta(hours=1))
    save_labels(data)
    feed_from(registry, 0)
    feed_from(registry, 200)
    ignored: list[str] = []
    first = collect(data, now=AS_OF, log=ignored.append, clients=registry.client).manifest
    assert first is not None
    manifest = data.run_dir(first.run_id) / "manifest.json"
    manifest.write_text(manifest.read_text().replace('"run_id"', '"surprise": 1, "run_id"'))
    for hours in (21, 22):
        log: list[str] = []
        later = AS_OF + timedelta(hours=hours)
        tick = collect(data, now=later, log=log.append, clients=registry.client)
        assert "prune" in tick.failed
        line = next(line for line in log if line.startswith("prune: FAILED"))
        assert "ManifestUnreadableError" in line and "nothing pruned" in line, line
        # The caches don't depend on manifests: they are still pruned, every tick (the NVMe
        # grows ~15 GB a day without it).
        assert "cache-prune" not in tick.failed
        assert any(line.startswith("cache-prune: caches: ") for line in log), log
        # The stage catch-up, which reads recent manifests too, skips it rather than crash.
        assert f"stages: {first.run_id} skipped, its manifest can't be read" in "\n".join(log)
        assert tick.manifest is not None and "stages" not in tick.failed


def test_a_catch_up_slice_is_logged(tmp_path: Path, registry: Router) -> None:
    data = DataDir(tmp_path)
    save_watchlist(data, AS_OF - timedelta(hours=1))
    save_labels(data)
    feed_from(registry, 0)
    head = MAX_RUN_FEED_SPAN + 50_000
    registry.add_json(f"{REPLICATE_URL}/", {"update_seq": head})
    data.write_checkpoint(
        "npm", Checkpoint(cursor=0, run_id="prev", as_of=AS_OF - timedelta(days=3))
    )
    log: list[str] = []
    tick = collect(data, now=AS_OF, log=log.append, clients=registry.client)
    assert tick.manifest is not None and tick.runs[0].cursor_until == MAX_RUN_FEED_SPAN
    first, second = (line for line in log if line.startswith("ingest: run"))
    assert "catching up (50000 of the feed left)" in first, first
    assert tick.manifest.cursor_until == head and "catching up" not in second


def test_failed_refresh_is_logged_and_ingest_still_runs(tmp_path: Path, registry: Router) -> None:
    data = DataDir(tmp_path)
    save_watchlist(data, AS_OF - timedelta(hours=1))
    feed_from(registry, 0)
    log: list[str] = []
    tick = collect(data, now=AS_OF, log=log.append, clients=registry.client)
    assert tick.manifest is not None and tick.manifest.change_count == 4
    assert any(line.startswith("labels: FAILED") for line in log)  # OSV export is a 404 here
    assert tick.failed == ("labels",)
    assert "prune: skipped: no label set to decide which packuments to keep" in log


def test_offline_tick_writes_nothing(tmp_path: Path, registry: Router) -> None:
    data = DataDir(tmp_path)
    save_watchlist(data, AS_OF - timedelta(hours=1))
    save_labels(data)
    registry.offline.add(f"{REPLICATE_URL}/")
    log: list[str] = []
    tick = collect(data, now=AS_OF, log=log.append, clients=registry.client)
    assert tick.manifest is None and tick.reports == ()
    assert any(line.startswith("ingest: OFFLINE") for line in log)
    assert data.read_checkpoint("npm") is None


def test_unfinished_stages_are_caught_up(tmp_path: Path, registry: Router) -> None:
    data = DataDir(tmp_path)
    save_watchlist(data, AS_OF - timedelta(hours=1))
    save_labels(data)
    feed_from(registry, 0)
    feed_from(registry, 200)
    ignored: list[str] = []
    first = collect(data, now=AS_OF, log=ignored.append, clients=registry.client).manifest
    assert first is not None
    (data.run_dir(first.run_id) / "static.jsonl").unlink()  # as if Stage 2 had crashed

    log: list[str] = []
    tick = collect(data, now=AS_OF + timedelta(hours=1), log=log.append, clients=registry.client)
    assert tick.reports[0].run_id == first.run_id  # catch-ups first, then the new run
    assert any(
        line.startswith(f"stages (catch-up {first.run_id} from Stage 1): ") for line in log
    ), log
    assert (data.run_dir(first.run_id) / "static.jsonl").exists()
    assert (data.run_dir(first.run_id) / "correlate.jsonl").exists()

    (data.run_dir(first.run_id) / "correlate.jsonl").unlink()  # only Stage 4 is redone
    log.clear()
    collect(
        data, now=AS_OF + timedelta(hours=1, minutes=30), log=log.append, clients=registry.client
    )
    (line,) = [line for line in log if "catch-up" in line]
    assert "from Stage 4" in line and "triaged" not in line and "Stage 4" in line

    log.clear()  # nothing left to catch up
    collect(data, now=AS_OF + timedelta(hours=2), log=log.append, clients=registry.client)
    assert not any("catch-up" in line for line in log)


def test_a_missing_report_alone_is_redone(tmp_path: Path, registry: Router) -> None:
    data = DataDir(tmp_path)
    save_watchlist(data, AS_OF - timedelta(hours=1))
    save_labels(data)
    feed_from(registry, 0)
    feed_from(registry, 200)
    ignored: list[str] = []
    first = collect(data, now=AS_OF, log=ignored.append, clients=registry.client).manifest
    assert first is not None
    report = data.run_dir(first.run_id) / "report"
    damage: list[Callable[[], object]] = [
        (report / "report.json").unlink,  # as if writing the report had failed after Stage 4
        (report / "index.md").unlink,  # written last: report.json alone isn't a report
        lambda: (report / "report.json").write_bytes(  # another schema version
            (report / "report.json")
            .read_bytes()
            .replace(b'"schema_version": 1', b'"schema_version": 0')
        ),
    ]
    for hour, broken in enumerate(damage, start=1):
        broken()
        log: list[str] = []
        now = AS_OF + timedelta(hours=hour)
        tick = collect(data, now=now, log=log.append, clients=registry.client)
        (line,) = [line for line in log if "catch-up" in line]
        assert line.startswith(f"stages (catch-up {first.run_id} from the report): "), line
        assert "compared" not in line  # Stage 4 wasn't redone
        assert (report / "index.md").exists() and tick.reports[0].run_id == first.run_id


def test_an_interrupted_rerun_leaves_no_stale_report(
    tmp_path: Path, registry: Router, monkeypatch: pytest.MonkeyPatch
) -> None:
    data = DataDir(tmp_path)
    save_watchlist(data, AS_OF - timedelta(hours=1))
    save_labels(data)
    feed_from(registry, 0)
    feed_from(registry, 200)
    first = collect(data, now=AS_OF, log=lambda _: None, clients=registry.client).manifest
    assert first is not None
    run_dir = data.run_dir(first.run_id)

    def killed(*_: object, **__: object) -> NoReturn:
        raise KeyboardInterrupt  # as if the tick were stopped during Stage 4

    monkeypatch.setattr(kitsunox.collect, "run_correlate_stage", killed)
    with pytest.raises(KeyboardInterrupt):
        run_stages(data, first.run_id, registry.client, start=1)
    # The old report would otherwise count as complete for the rewritten Stage 1-3 outputs,
    # and the old Stage 4 output too: it is gone, so Stage 4 is redone.
    assert not (run_dir / "report" / "index.md").exists()
    assert not (run_dir / "correlate.jsonl").exists()
    assert _resume_from(run_dir) == 4


def test_a_stage_with_only_a_temp_output_is_redone(tmp_path: Path, registry: Router) -> None:
    """A tick killed mid-write leaves `<output>.tmp`, never a torn output: the resume ignores
    the temp file and redoes that stage, and the redo replaces it."""
    data = DataDir(tmp_path)
    save_watchlist(data, AS_OF - timedelta(hours=1))
    save_labels(data)
    feed_from(registry, 0)
    feed_from(registry, 200)
    first = collect(data, now=AS_OF, log=lambda _: None, clients=registry.client).manifest
    assert first is not None
    run_dir = data.run_dir(first.run_id)
    assert _resume_from(run_dir) is None
    finished = {n: (run_dir / n).read_bytes() for n in ("static.jsonl", "ast.jsonl")}
    finished["correlate.jsonl"] = (run_dir / "correlate.jsonl").read_bytes()
    for name, stage in (("correlate.jsonl", 4), ("ast.jsonl", 3), ("static.jsonl", 1)):
        output = run_dir / name
        output.with_name(f"{name}.tmp").write_bytes(output.read_bytes()[:20])  # torn
        output.unlink()
        assert _resume_from(run_dir) == stage
    run_stages(data, first.run_id, registry.client, start=1)
    assert _resume_from(run_dir) is None
    assert {n: (run_dir / n).read_bytes() for n in finished} == finished
    assert not list(run_dir.glob("*.tmp"))


def test_only_a_stage2_decision_to_retry_resumes_from_stage1(
    tmp_path: Path, registry: Router
) -> None:
    data = DataDir(tmp_path)
    save_watchlist(data, AS_OF - timedelta(hours=1))
    save_labels(data)
    feed_from(registry, 0)
    feed_from(registry, 200)
    first = collect(data, now=AS_OF, log=lambda _: None, clients=registry.client).manifest
    assert first is not None
    run_dir = data.run_dir(first.run_id)
    static = run_dir / "static.jsonl"
    (batch,) = [PackageBatch.load_json(line) for line in static.read_bytes().splitlines()]
    version = batch.versions[-1]
    assert _resume_from(run_dir) is None

    def rewrite(candidate: Candidate) -> None:
        changed = batch.model_copy(update={"versions": (*batch.versions[:-1], candidate)})
        static.write_bytes(b"\n" + changed.model_dump_json().encode() + b"\n\n")

    # The text alone (here in a finding's explanation) is not a decision to retry.
    quoted = Finding(
        rule_id="x",
        rule_version=1,
        severity=Severity.LOW,
        weight=0.0,
        title="x",
        explanation=f"files unavailable, {WILL_RETRY}TransientFetchError: x",
    )
    rewrite(version.model_copy(update={"findings": (*version.findings, quoted)}))
    assert WILL_RETRY.encode() in static.read_bytes()
    assert _resume_from(run_dir) is None

    retry = StageDecision(
        stage=STATIC_STAGE,
        forwarded=False,
        reason=f"files unavailable, {WILL_RETRY}TransientFetchError: x",
    )
    rewrite(version.model_copy(update={"history": (*version.history[:-1], retry)}))
    assert _resume_from(run_dir) == 1


def test_a_tick_runs_no_sandbox_stage(
    tmp_path: Path, registry: Router, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Stage 5 was removed (decision 0022): its old setting is ignored, and nothing is exported.
    results = tmp_path / "pa-results"
    results.mkdir()
    monkeypatch.setenv("KITSUNOX_SANDBOX_RESULTS", str(results))
    data = DataDir(tmp_path / "data")
    save_watchlist(data, AS_OF - timedelta(hours=1))
    save_labels(data)
    feed_from(registry, 0)
    log: list[str] = []
    tick = collect(data, now=AS_OF, log=log.append, clients=registry.client)
    assert tick.manifest is not None and tick.failed == ()
    assert not any("sandbox" in line or "Stage 5" in line for line in log)
    run_dir = data.run_dir(tick.manifest.run_id)
    assert not [p.name for p in run_dir.iterdir() if p.name.startswith("sandbox")]
    assert not (data.root / "sandbox").exists()
    assert not any(results.iterdir())


def test_a_rescore_redoes_the_stages_and_keeps_the_ticks_outputs(
    tmp_path: Path, registry: Router
) -> None:
    data = DataDir(tmp_path)
    save_watchlist(data, AS_OF - timedelta(hours=1))
    save_labels(data)
    feed_from(registry, 0)
    ignored: list[str] = []
    first = collect(data, now=AS_OF, log=ignored.append, clients=registry.client).manifest
    assert first is not None
    run_dir = data.run_dir(first.run_id)
    tick_output = (run_dir / "correlate.jsonl").read_bytes()

    # The reviewer may re-score under umask 0022: what retention later deletes as the service
    # user (`before-rescore/`'s intermediates) must still be group-writable.
    previous = os.umask(0o022)
    try:
        summary = rescore_run(data, first.run_id, registry.client, AS_OF + timedelta(days=1))
    finally:
        os.umask(previous)
    assert "triaged" in summary and summary.endswith(
        "1 to review (report/index.md); was 1 to review"
    )
    originals = run_dir / RESCORE_ORIGINALS
    made = [originals, *originals.rglob("*")]
    assert len(made) > 5
    assert all(p.stat().st_mode & 0o060 == 0o060 for p in made)
    assert all(p.stat().st_mode & 0o070 == 0o070 for p in made if p.is_dir())
    assert (originals / "correlate.jsonl").read_bytes() == tick_output
    assert (originals / "report" / "index.md").exists()
    # The same rules on the same recorded inputs: the same Stage 4 output.
    assert (run_dir / "correlate.jsonl").read_bytes() == tick_output
    info = json.loads((run_dir / RESCORE_INFO).read_bytes())
    assert info["rescored_at"].startswith("2026") and (
        info["reported_before"],
        info["reported"],
    ) == (1, 1)

    # A second re-score keeps the first originals.
    rescore_run(data, first.run_id, registry.client, AS_OF + timedelta(days=2))
    assert (originals / "correlate.jsonl").read_bytes() == tick_output
    assert not (run_dir / f"{RESCORE_ORIGINALS}.partial").exists()


def test_stage1_records_its_intel_and_stage4_copies_it(tmp_path: Path, registry: Router) -> None:
    """Decision 0029: Stage 1 writes `triage.json` and `triage-snapshot.json` with
    `triage.jsonl`, and Stage 4 copies `triage.json` into `correlate.json` (`intel`), with its
    label set as `known_bad`."""
    data = DataDir(tmp_path)
    save_watchlist(data, AS_OF - timedelta(hours=1))
    save_labels(data)
    feed_from(registry, 0)
    first = collect(data, now=AS_OF, log=lambda _: None, clients=registry.client).manifest
    assert first is not None
    run_dir = data.run_dir(first.run_id)
    intel = json.loads((run_dir / TRIAGE_INFO).read_bytes())
    assert intel["known_bad"] == label_store(data).latest_id("npm")
    assert intel["watchlist"] == first.watchlist_id
    assert intel["dependency_lookups"]["still_failing"] == 0
    assert Snapshot.load(run_dir / TRIAGE_SNAPSHOT).entries == {}  # nothing to look up
    # Gate 1's `young` route (step 4 W22) read first releases from Stage 0's packuments.
    assert set(intel["young"]) == {"looked_up", "unknown"}
    assert intel["young"]["unknown"] == {}
    # Gate 1's known routes (step 4 M1) had the same label set, the link store and no reports.
    known = intel["known"]
    assert known["labels"] == intel["known_bad"] and known["store_error"] is None
    assert known["accounts"] is True and known["reported_packages"] == 0
    assert set(known["routed"]) == {"labelled", "labelled-name", "labelled-account", "reported"}
    # The wide read (decision 0043): nothing over 32 MiB in this feed.
    assert intel["wide_reads"] == {"max_bytes": 137 * 1024 * 1024, "packages": {}}
    correlation = json.loads((run_dir / "correlate.json").read_bytes())
    assert correlation["intel"] == intel and correlation["known_bad"] == intel["known_bad"]


def test_a_run_from_before_stage1_intel_resumes_from_stage1(
    tmp_path: Path, registry: Router
) -> None:
    """A pending run whose Stage 1 had no intel (no `triage.json`) restarts from Stage 1
    rather than at Stage 3 or 4: Stage 4 no longer runs the intel rules. A run whose Stage 4
    already ran is left as it is."""
    data = DataDir(tmp_path)
    save_watchlist(data, AS_OF - timedelta(hours=1))
    save_labels(data)
    feed_from(registry, 0)
    first = collect(data, now=AS_OF, log=lambda _: None, clients=registry.client).manifest
    assert first is not None
    run_dir = data.run_dir(first.run_id)
    info = (run_dir / TRIAGE_INFO).read_bytes()
    (run_dir / TRIAGE_INFO).unlink()
    assert _resume_from(run_dir) is None  # finished: its Stage 4 ran the intel rules
    correlated = (run_dir / "correlate.jsonl").read_bytes()
    (run_dir / "correlate.jsonl").unlink()
    assert _resume_from(run_dir) == 1
    (run_dir / "ast.jsonl").unlink()
    assert _resume_from(run_dir) == 1
    (run_dir / TRIAGE_INFO).write_bytes(info)
    assert _resume_from(run_dir) == 3
    (run_dir / "correlate.jsonl").write_bytes(correlated)
    run_stages(data, first.run_id, registry.client, start=3)
    assert _resume_from(run_dir) is None


def test_a_rescore_seeds_stage1_from_a_legacy_runs_stage4_snapshot(
    tmp_path: Path, registry: Router
) -> None:
    """A run from before decision 0029 recorded its dependency lookups in
    `correlate-snapshot.json`: a re-score's Stage 1 is seeded with those registry records
    (not the repository archives), so they are served as recorded, not asked again."""
    data = DataDir(tmp_path)
    save_watchlist(data, AS_OF - timedelta(hours=1))
    save_labels(data)
    feed_from(registry, 0)
    first = collect(data, now=AS_OF, log=lambda _: None, clients=registry.client).manifest
    assert first is not None
    run_dir = data.run_dir(first.run_id)
    (run_dir / TRIAGE_INFO).unlink()
    (run_dir / TRIAGE_SNAPSHOT).unlink()
    legacy = Snapshot.load(run_dir / CORRELATE_SNAPSHOT)
    body = b'{"name": "dep"}'
    packument = SnapshotEntry(
        url=packument_url("dep"),
        status=200,
        content_type="application/json",
        sha256=data.blobs.put(body),
        size=len(body),
        fetched_at=AS_OF,
    )
    archive = packument.model_copy(update={"url": "https://codeload.github.com/o/r/tar.gz/a"})
    legacy.entries[packument_key("dep")] = packument
    legacy.entries[f"GET {archive.url}"] = archive
    legacy.save(run_dir / CORRELATE_SNAPSHOT)
    rescore_run(data, first.run_id, registry.client, AS_OF + timedelta(days=1))
    seeded = Snapshot.load(run_dir / TRIAGE_SNAPSHOT).entries
    assert seeded == {packument_key("dep"): packument}
    assert (run_dir / TRIAGE_INFO).exists()
    # The second re-score seeds Stage 1 with its own snapshot.
    rescore_run(data, first.run_id, registry.client, AS_OF + timedelta(days=2))
    assert Snapshot.load(run_dir / TRIAGE_SNAPSHOT).entries == seeded


def test_the_rescore_command_writes_group_writable_files_under_any_umask(
    tmp_path: Path, registry: Router
) -> None:
    # The service ticks under UMask=0002; the reviewer may run `kitsunox rescore` in the same
    # data directory under umask 0022. What the re-score writes (stage outputs, report/) must
    # stay replaceable by the service user.
    data = DataDir(tmp_path)
    save_watchlist(data, AS_OF - timedelta(hours=1))
    save_labels(data)
    feed_from(registry, 0)
    previous = os.umask(0o002)
    try:
        ignored: list[str] = []
        first = collect(data, now=AS_OF, log=ignored.append, clients=registry.client).manifest
        assert first is not None
        run_dir = data.run_dir(first.run_id)
        inodes = {p: p.stat().st_ino for p in run_dir.rglob("*")}
        os.umask(0o022)
        result = CliRunner().invoke(app, ["rescore", first.run_id, "--data-dir", str(tmp_path)])
    finally:
        os.umask(previous)
    assert result.exit_code == 0, result.output
    # Files the re-score made anew (rewritten in place, a file keeps the tick's mode); the
    # tick's originals are `share_with_group`'s (test above).
    made = [
        p
        for p in run_dir.rglob("*")
        if p.stat().st_ino != inodes.get(p) and RESCORE_ORIGINALS not in p.parts
    ]
    assert {run_dir / RESCORE_INFO, run_dir / REPORT_DIR / "index.md"} <= set(made)
    assert all(p.stat().st_mode & 0o060 == 0o060 for p in made), [
        (p.name, oct(p.stat().st_mode)) for p in made if p.stat().st_mode & 0o060 != 0o060
    ]
    assert all(p.stat().st_mode & 0o070 == 0o070 for p in made if p.is_dir())


def test_low_disk_prunes_first_and_writes_nothing(
    tmp_path: Path, registry: Router, free_disk: Disk
) -> None:
    data = DataDir(tmp_path)
    save_watchlist(data, AS_OF - timedelta(hours=1))
    save_labels(data)
    feed_from(registry, 0)
    free_disk.free = 20 * GIB  # below STOP_BELOW even after the prune
    log: list[str] = []
    tick = collect(data, now=AS_OF, log=log.append, clients=registry.client)
    assert tick.manifest is None and tick.disk_low and tick.failed == ("disk",)
    assert tick.disk_free == tick.disk_lowest == 20 * GIB
    assert log[0] == "disk: 20.0 GB free"
    assert any(line.startswith("prune (disk low, 20.0 GB free): ") for line in log), log
    assert "disk: 20.0 GB free, below 25.0 GB: this tick skipped (resumed later)" in log
    assert data.read_checkpoint("npm") is None and not (tmp_path / "runs").exists()


def test_disk_running_low_mid_tick_leaves_the_stages_for_later(
    tmp_path: Path, registry: Router, monkeypatch: pytest.MonkeyPatch
) -> None:
    data = DataDir(tmp_path)
    save_watchlist(data, AS_OF - timedelta(hours=1))
    save_labels(data)
    feed_from(registry, 0)
    feed_from(registry, 200)
    checks = Disk()  # collect's own checks only (the blob store has plenty)
    monkeypatch.setattr(kitsunox.collect, "free_bytes", checks)
    # start, room for the tick, then too little for the new run's stages
    checks.readings = [500 * GIB, 500 * GIB, 24 * GIB, 24 * GIB]
    log: list[str] = []
    tick = collect(data, now=AS_OF, log=log.append, clients=registry.client)
    assert tick.manifest is not None and tick.disk_low and "disk" in tick.failed
    assert tick.disk_lowest == 24 * GIB and tick.reports == ()
    assert not (data.run_dir(tick.manifest.run_id) / "static.jsonl").exists()
    assert any(line.startswith("prune (disk low, 24.0 GB free): ") for line in log), log

    log.clear()  # room again: the run's stages are caught up
    later = collect(data, now=AS_OF + timedelta(hours=1), log=log.append, clients=registry.client)
    assert not later.disk_low
    assert any(
        line.startswith(f"stages (catch-up {tick.manifest.run_id} from Stage 1): ") for line in log
    ), log
    assert log[-1] == "disk: 500.0 GB free (lowest this tick 500.0 GB)"


def test_a_catch_up_stopped_by_the_blob_floor_is_given_up(
    tmp_path: Path, registry: Router, monkeypatch: pytest.MonkeyPatch
) -> None:
    data = DataDir(tmp_path)
    save_watchlist(data, AS_OF - timedelta(hours=1))
    save_labels(data)
    feed_from(registry, 0)
    feed_from(registry, 200)
    monkeypatch.setattr(kitsunox.collect, "free_bytes", Disk())  # room for every step
    real = kitsunox.collect.run_stages
    too_big: list[str] = []

    def floor_for_the_first_run(
        data: DataDir,
        run_id: str,
        client: Callable[[], httpx.Client | None],
        start: int = 1,
        **options: Any,
    ) -> tuple[str, Report]:
        too_big[:] = too_big or [run_id]  # the first run's tarballs don't fit (250k changes)
        if run_id == too_big[0]:
            raise disk.DiskSpaceError("blob store: 10.0 GB free, below the 10.0 GB floor")
        return real(data, run_id, client, start, **options)

    monkeypatch.setattr(kitsunox.collect, "run_stages", floor_for_the_first_run)
    log: list[str] = []
    first = collect(data, now=AS_OF, log=log.append, clients=registry.client).manifest
    assert first is not None
    run_dir = data.run_dir(first.run_id)
    # The tick's own run is not given up: it gets one more try as a catch-up.
    assert any(line.startswith("stages: FAILED (DiskSpaceError: ") for line in log), log
    assert not any("given up" in line for line in log) and not (run_dir / GIVEN_UP).exists()

    log.clear()
    second = collect(data, now=AS_OF + timedelta(hours=1), log=log.append, clients=registry.client)
    step = f"stages (catch-up {first.run_id} from Stage 1)"
    failed = [line for line in log if line.startswith(f"{step}: FAILED (DiskSpaceError: ")]
    assert len(failed) == 1, log
    assert f"below the 10.0 GB floor; stages given up ({GIVEN_UP})) at " in failed[0]
    assert "test_collect.py" in failed[0]  # where the error was raised, not the re-raise
    assert step in second.failed and "disk" not in second.failed
    assert second.manifest is not None and "stages" not in second.failed  # the new run ran
    assert (data.run_dir(second.manifest.run_id) / "static.jsonl").exists()
    record = json.loads((run_dir / GIVEN_UP).read_bytes())
    assert record["given_up_at"] == (AS_OF + timedelta(hours=1)).isoformat()
    assert record["reason"] == "blob store: 10.0 GB free, below the 10.0 GB floor"

    log.clear()  # not resumed again, though it is well inside STAGES_CATCH_UP
    third = collect(data, now=AS_OF + timedelta(hours=2), log=log.append, clients=registry.client)
    assert third.failed == ()
    assert not any(first.run_id in line for line in log if line.startswith("stages")), log
    assert not (run_dir / "static.jsonl").exists()


@pytest.fixture
def pending(
    tmp_path: Path, registry: Router, monkeypatch: pytest.MonkeyPatch
) -> tuple[DataDir, Path]:
    """A data directory with one run whose Stage 4 is missing, and `collect`'s ticks set up to
    run the stages guarded although their clients are the mock registry's."""
    data = DataDir(tmp_path)
    save_watchlist(data, AS_OF - timedelta(hours=1))
    save_labels(data)
    feed_from(registry, 0)
    feed_from(registry, 200)
    first = collect(data, now=AS_OF, log=lambda _: None, clients=registry.client).manifest
    assert first is not None
    run_dir = data.run_dir(first.run_id)
    (run_dir / "correlate.jsonl").unlink()
    real = kitsunox.collect.run_stages

    def guarded(*args: Any, **options: Any) -> tuple[str, Report]:
        return real(*args, **{**options, "guarded": True})

    monkeypatch.setattr(kitsunox.collect, "run_stages", guarded)
    monkeypatch.setattr(kitsunox.stages.review, "CorrelateStep", Served(registry.routes))
    monkeypatch.setattr(kitsunox.stages.steps, "run_guarded", mocked_guard(registry.routes))
    return data, run_dir


def next_tick(data: DataDir, registry: Router, hours: int) -> tuple[Tick, list[str]]:
    log: list[str] = []
    now = AS_OF + timedelta(hours=hours)
    return collect(data, now=now, log=log.append, clients=registry.client), log


def test_a_stalled_stage4_is_ended_retried_and_then_given_up(
    pending: tuple[DataDir, Path], registry: Router, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Decision 0047: a run's Stage 4 stopped making progress and held the tick for 47 hours."""
    data, run_dir = pending
    monkeypatch.setattr(
        kitsunox.stages.review, "CorrelateStep", Served(registry.routes, run_dir.name)
    )
    monkeypatch.setattr(kitsunox.stages.review, "STALL_LIMIT", 12.0)
    (run_dir / STAGE4_ATTEMPTS).write_text(json.dumps({"attempts": MAX_STAGE4_ATTEMPTS - 2}))
    for attempt in (MAX_STAGE4_ATTEMPTS - 1, MAX_STAGE4_ATTEMPTS):
        tick, log = next_tick(data, registry, attempt)
        step = f"stages (catch-up {run_dir.name} from Stage 4)"
        (line,) = [line for line in log if line.startswith(step)]
        assert "FAILED (StalledError: Stage 4: no progress for" in line, line
        assert tick.stopped == (f"StalledError in {step}",) and step in tick.failed
        assert tick.given_up == ((run_dir.name,) if attempt == MAX_STAGE4_ATTEMPTS else ())
        # The tick went on: the run it recorded is finished.
        assert tick.manifest is not None and "stages" not in tick.failed
        assert (data.run_dir(tick.manifest.run_id) / "correlate.jsonl").exists()
        assert not (data.run_dir(tick.manifest.run_id) / STAGE4_ATTEMPTS).exists()
        # Nothing partial is left.
        assert not list(run_dir.glob("correlate.jsonl*"))
        assert json.loads((run_dir / STAGE4_ATTEMPTS).read_bytes()) == {"attempts": attempt}
        assert (run_dir / GIVEN_UP).exists() is (attempt == MAX_STAGE4_ATTEMPTS)
        assert ("stages given up" in line) is (attempt == MAX_STAGE4_ATTEMPTS)
    assert "Stage 4: no progress" in json.loads((run_dir / GIVEN_UP).read_bytes())["reason"]
    tick, log = next_tick(data, registry, MAX_STAGE4_ATTEMPTS + 1)
    assert tick.failed == () and tick.stopped == ()
    assert not any(run_dir.name in line for line in log if line.startswith("stages")), log


def test_a_stage4_that_ended_the_whole_tick_each_time_is_given_up(
    pending: tuple[DataDir, Path], registry: Router
) -> None:
    """An out-of-memory kill of the unit runs no handler: the attempts were counted first."""
    data, run_dir = pending
    (run_dir / STAGE4_ATTEMPTS).write_text(json.dumps({"attempts": MAX_STAGE4_ATTEMPTS}))
    tick, log = next_tick(data, registry, 1)
    (line,) = [line for line in log if f"catch-up {run_dir.name}" in line]
    assert "FAILED (StepStoppedError: Stage 4 was ended 3 times; stages given up" in line, line
    assert len(tick.stopped) == 1 and (run_dir / GIVEN_UP).exists()
    assert tick.given_up == (run_dir.name,)


def test_a_run_left_unfinished_for_too_long_is_given_up_aloud(
    pending: tuple[DataDir, Path], registry: Router
) -> None:
    """`20261227T043947Z-npm`: its Stage 4 held the tick for 47 hours, so the next tick found it
    too old and skipped it without a word."""
    data, run_dir = pending
    late = int(READ_CATCH_UP / timedelta(hours=1)) + 1  # its Stage 2 is done
    tick, log = next_tick(data, registry, late)
    (line,) = [line for line in log if run_dir.name in line and line.startswith("stages")]
    assert "GIVEN UP, unfinished after 6 days" in line, line
    assert tick.given_up == (run_dir.name,) and len(tick.stopped) == 1
    assert "unfinished" in json.loads((run_dir / GIVEN_UP).read_bytes())["reason"]
    assert not (run_dir / "correlate.jsonl").exists()
    assert tick.manifest is not None and "stages" not in tick.failed  # its own run is finished
    tick, log = next_tick(data, registry, late + 1)  # said once
    assert tick.given_up == () and tick.stopped == ()
    assert not any(run_dir.name in line for line in log if line.startswith("stages")), log


def test_an_old_run_that_reached_stage4_is_not_given_up(
    pending: tuple[DataDir, Path], registry: Router
) -> None:
    """Only its report or a network retry is missing: its versions were scored."""
    data, run_dir = pending
    (run_dir / "correlate.jsonl").write_bytes(b"")
    (run_dir / REPORT_DIR / "index.md").unlink()
    tick, _ = next_tick(data, registry, 49)
    assert tick.given_up == () and not (run_dir / GIVEN_UP).exists()


def test_stage4_waits_for_a_fresh_tick_when_the_earlier_stages_kept_too_much_memory(
    pending: tuple[DataDir, Path], registry: Router, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Its process runs beside the tick's own (decision 0047). Only a run whose Stages 1-3 ran
    in this tick waits, so it waits once: the next tick starts with it."""
    data, run_dir = pending
    monkeypatch.setattr(kitsunox.collect, "resident_bytes", lambda: 5 * GIB)
    tick, log = next_tick(data, registry, 1)
    assert (run_dir / "correlate.jsonl").exists()  # a catch-up never waits
    assert tick.manifest is not None and tick.failed == () and tick.stopped == ()
    waiting = data.run_dir(tick.manifest.run_id)
    assert not (waiting / "correlate.jsonl").exists() and _resume_from(waiting) == 4
    assert not (waiting / STAGE4_ATTEMPTS).exists()  # not an attempt
    (line,) = [line for line in log if line.startswith("stages: ")]
    assert "flagged by Stage 3" in line and "Stage 4 left to the next tick" in line
    tick, log = next_tick(data, registry, 2)
    assert (waiting / "correlate.jsonl").exists() and tick.failed == ()
    assert waiting.name in [r.run_id for r in tick.reports]


@pytest.mark.parametrize("error", [DiskSpaceError("full"), TransientFetchError("down")])
def test_a_stage4_that_raises_is_not_an_ended_one(
    pending: tuple[DataDir, Path], monkeypatch: pytest.MonkeyPatch, error: Exception
) -> None:
    """The network and the disk keep their own retries: neither counts as an attempt."""
    data, run_dir = pending
    monkeypatch.setattr(kitsunox.stages.review, "CorrelateStep", RaisesStep(error))
    (run_dir / STAGE4_ATTEMPTS).write_text(json.dumps({"attempts": 1}))
    with pytest.raises(type(error), match=str(error)):
        kitsunox.collect.run_stages(data, run_dir.name, lambda: None, 4)
    assert json.loads((run_dir / STAGE4_ATTEMPTS).read_bytes()) == {"attempts": 1}


def test_a_guarded_stage4_writes_what_an_unguarded_one_does(
    pending: tuple[DataDir, Path], registry: Router
) -> None:
    data, run_dir = pending
    kept = ("correlate.jsonl", "follow-on.jsonl", "follow-on-history.jsonl")

    def written() -> dict[str, object]:
        info = json.loads((run_dir / "correlate.json").read_bytes())
        del info["funnel"]["timings"]
        requests = Snapshot.load(run_dir / CORRELATE_SNAPSHOT).entries
        answers = {key: (entry.status, entry.sha256) for key, entry in requests.items()}
        return {"correlate.json": info, "requests": answers} | {
            n: (run_dir / n).read_bytes() for n in kept
        }

    kitsunox.stages.review.run_correlate_stage(data, run_dir.name, client=registry.client())
    plain = written()
    (run_dir / "correlate.jsonl").unlink()
    log: list[str] = []
    summary, _ = kitsunox.collect.run_stages(data, run_dir.name, lambda: None, 4, log=log.append)
    assert plain["requests"] and written() == plain and "compared with their repository" in summary
    assert not (run_dir / STAGE4_ATTEMPTS).exists()
    assert len(log) == 1 and "resident before Stage 4" in log[0]


def test_a_comparison_worker_that_dies_is_the_stages_own_error(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    def broken(*_: object, **__: object) -> NoReturn:
        raise BrokenProcessPool("a child process terminated abruptly")

    monkeypatch.setattr(kitsunox.stages.review, "run_correlate_stage", broken)
    with pytest.raises(ProcessDiedError, match="a comparison worker process died"):
        kitsunox.stages.review.CorrelateStep(tmp_path, "r")(lambda: None)


def test_stage4s_downloads_report_progress(
    pending: tuple[DataDir, Path], registry: Router, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Without it a slow archive that every thread waits for would look like a stall."""
    data, run_dir = pending
    given: list[object] = []

    class Fetcher(HttpFetcher):
        def __init__(self, **options: Any) -> None:
            given.append(options["progress"])
            super().__init__(**options)

    def progress() -> None:
        pass

    monkeypatch.setattr(kitsunox.stages.review, "HttpFetcher", Fetcher)
    kitsunox.stages.review.run_correlate_stage(
        data, run_dir.name, client=registry.client(), progress=progress
    )
    assert given == [progress]


def test_a_guarded_stage4_takes_no_seed(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="no seed"):
        run_stages(DataDir(tmp_path), "r", lambda: None, 4, seeded=True, guarded=True)


def test_the_blob_floor_stops_an_ingest_without_skipping_packages(
    tmp_path: Path, registry: Router, free_disk: Disk, monkeypatch: pytest.MonkeyPatch
) -> None:
    data = DataDir(tmp_path)
    save_watchlist(data, AS_OF - timedelta(hours=1))
    save_labels(data)
    feed_from(registry, 0)
    free_disk.free = 30 * GIB  # room to start, but under the blob floor
    monkeypatch.setattr(disk, "BLOB_FLOOR", 40 * GIB)
    log: list[str] = []
    tick = collect(data, now=AS_OF, log=log.append, clients=registry.client)
    assert tick.manifest is None and tick.disk_low
    assert any(line.startswith("ingest: blob store: 30.0 GB free") for line in log), log
    assert data.read_checkpoint("npm") is None  # the next tick covers the window


def test_a_tick_writes_ledgers_and_runs_live_eval_once_a_day(
    tmp_path: Path, registry: Router
) -> None:
    from kitsunox.evaluation.ledger import LIVE_DIR, ledgers

    data = DataDir(tmp_path)
    save_watchlist(data, AS_OF - timedelta(hours=1))
    save_labels(data)
    feed_from(registry, 0)
    feed_from(registry, 200)
    log: list[str] = []
    tick = collect(data, now=AS_OF, log=log.append, clients=registry.client)
    assert tick.failed == ()
    assert tick.manifest is not None
    run_id = tick.manifest.run_id
    assert f"ledger {run_id}: written ({run_id}.jsonl.zst)" in log
    written = ledgers(tmp_path / LIVE_DIR)
    assert [lg.header.run_id for lg in written] == [run_id]
    assert written[0].header.pipeline is not None  # this process ran the stages
    assert any(line.startswith("live-eval: labels ") for line in log), log
    assert (tmp_path / LIVE_DIR / "log.jsonl").exists()
    log.clear()
    collect(data, now=AS_OF + timedelta(hours=1), log=log.append, clients=registry.client)
    assert not any(line.startswith("live-eval") for line in log)  # not due yet
    log.clear()
    collect(data, now=AS_OF + timedelta(hours=22), log=log.append, clients=registry.client)
    assert any(line.startswith("live-eval: labels ") for line in log), log


def test_live_eval_waits_for_a_label_set(tmp_path: Path, registry: Router) -> None:
    from kitsunox.collect import _last_live_eval, _live_eval

    data = DataDir(tmp_path)
    assert _live_eval(data, AS_OF) == "skipped: no label set yet"
    assert _last_live_eval(data) is None
    (tmp_path / "state").mkdir()
    (tmp_path / "state" / "live-eval.json").write_text("{}")
    assert _last_live_eval(data) is None


QUIET_SIZE = 100_000  # declared unpacked: over Stage 1's small-update route, under 1 MiB


def quiet_package(
    registry: Router, sizes: tuple[int, int] = (QUIET_SIZE, QUIET_SIZE)
) -> tuple[str, bytes]:
    """Feed (0, 150] also lists `kx-quiet`, an unwatched update with no signal that Stage 1
    drops (its two releases declare `sizes`). Returns its new version's tarball URL and bytes,
    which the registry serves (its diff base's, the same bytes, too)."""
    body = make_tar_gz([TarEntry("package/index.js", b"module.exports = 1\n")])
    versions = {}
    for version, size in zip(("1.0.0", "1.0.1"), sizes, strict=True):
        url = f"{REGISTRY_URL}/kx-quiet/-/kx-quiet-{version}.tgz"
        versions[version] = {
            "name": "kx-quiet",
            "version": version,
            "_npmUser": {"name": "alice"},
            "maintainers": [{"name": "alice"}],
            "dist": {"tarball": url, "integrity": sri_sha512(body), "unpackedSize": size},
        }
    registry.add_json(
        f"{REGISTRY_URL}/kx-quiet",
        {
            "name": "kx-quiet",
            "time": {
                "created": "2026-01-01T00:00:00.000Z",
                "modified": "2026-10-27T11:15:00.000Z",
                "1.0.0": "2026-01-01T00:00:00.000Z",
                "1.0.1": "2026-10-27T11:15:00.000Z",
            },
            "versions": versions,
        },
    )
    registry.add_json(
        f"{REPLICATE_URL}/_changes?since=0&limit={FEED_PAGE_LIMIT}",
        {"results": [{"seq": 140, "id": "kx-quiet"}, {"seq": 150, "id": "kx-fixture"}]},
    )
    feed_from(registry, 150)
    url = f"{REGISTRY_URL}/kx-quiet/-/kx-quiet-1.0.1.tgz"
    registry.add_bytes(url, body)
    registry.add_bytes(f"{REGISTRY_URL}/kx-quiet/-/kx-quiet-1.0.0.tgz", body)
    return url, body


def test_a_tick_captures_the_tarballs_of_small_versions_stage1_dropped(
    tmp_path: Path, registry: Router
) -> None:
    """Decision 0024: fetched after Stage 2, with its diff base (the W10 addendum), recorded in
    `capture-snapshot.json`, logged, and in the version's ledger row."""
    from kitsunox.evaluation.ledger import LIVE_DIR, ledgers

    data = DataDir(tmp_path)
    save_watchlist(data, AS_OF - timedelta(hours=1))
    save_labels(data)
    (tmp_path / "state").mkdir(exist_ok=True)  # a random salt audits the version now and then
    (tmp_path / "state" / AUDIT_SALT).write_bytes(b"s" * AUDIT_SALT_BYTES)
    url, body = quiet_package(registry)
    log: list[str] = []
    tick = collect(data, now=AS_OF, log=log.append, clients=registry.client)
    assert tick.manifest is not None and tick.failed == ()
    run_dir = data.run_dir(tick.manifest.run_id)
    triaged = {c.change.new.ref.name: c.history[0] for c in read_triage(run_dir) if c.history}
    assert triaged["kx-quiet"].reason == "no signal"  # dropped by Stage 1
    stages = next(line for line in log if line.startswith("stages: "))
    assert (
        "; capture: 2 of 2 tarballs of small versions Stage 1 dropped and their diff bases "
        "(1 of 1 bases, 0.0 MB) (0.0 MB)"
    ) in stages
    assert stages.index("read by Stage 2") < stages.index("capture: ") < stages.index("Stage 3")
    captured = Snapshot.load(run_dir / CAPTURE_SNAPSHOT).entries
    entry = captured[request_key(url, None)]
    assert data.blobs.get(entry.sha256) == body
    base = captured[request_key(url.replace("1.0.1", "1.0.0"), None)]
    (ledger,) = ledgers(tmp_path / LIVE_DIR)
    quiet = next(row for row in ledger.rows() if row.name == "kx-quiet")
    assert (quiet.s2, quiet.tarball, quiet.tarball_size) == ("unread", entry.sha256, len(body))
    assert (quiet.base_tarball, quiet.base_tarball_size) == (base.sha256, len(body))
    # The funnel (W6): gate 1 drops it, and the header has the gates and enforce's cost.
    assert (quiet.exit, quiet.exit_code, quiet.stratum, quiet.entered) == (
        "g1",
        "no-signal",
        "clean",
        None,
    )
    assert (quiet.audit_pi, quiet.score_pre) == (0.005, 0.0)
    header = ledger.header
    assert (header.mode, header.population) == ("shadow", "triaged")
    cost = header.funnel_cost
    assert cost is not None and cost.triaged == header.versions
    rows = list(ledger.rows())
    assert cost.stage4 == sum(r.entered not in (None, "audit") for r in rows)
    assert all(r.exit is not None or r.entered == "gates" for r in rows)


def test_a_tick_captures_a_dropped_version_of_1_to_16_mib_apart(
    tmp_path: Path, registry: Router
) -> None:
    """Decision 0024 addendum 2: in `capture-large-snapshot.json`, logged, and in the ledger."""
    from kitsunox.evaluation.ledger import LIVE_DIR, ledgers

    data = DataDir(tmp_path)
    save_watchlist(data, AS_OF - timedelta(hours=1))
    save_labels(data)
    url, body = quiet_package(registry, (5 << 20, 5 << 20))
    log: list[str] = []
    tick = collect(data, now=AS_OF, log=log.append, clients=registry.client)
    assert tick.manifest is not None and tick.failed == ()
    run_dir = data.run_dir(tick.manifest.run_id)
    stages = next(line for line in log if line.startswith("stages: "))
    assert "; 2 of 2 of 1 to 16 MiB (1 of 1 bases, 0.0 MB)" in stages
    assert Snapshot.load(run_dir / CAPTURE_SNAPSHOT).entries == {}
    entry = Snapshot.load(run_dir / CAPTURE_LARGE_SNAPSHOT).entries[request_key(url, None)]
    (ledger,) = ledgers(tmp_path / LIVE_DIR)
    quiet = next(row for row in ledger.rows() if row.name == "kx-quiet")
    assert (quiet.tarball, quiet.tarball_size) == (entry.sha256, len(body))
    assert quiet.base_tarball == entry.sha256 and CAPTURE_LARGE_SNAPSHOT in ledger.header.inputs


def test_a_grown_package_with_an_osv_record_is_marked_for_the_wide_read(
    tmp_path: Path, registry: Router
) -> None:
    """`opencode-skills-collection@5.0.14`: 130.5 MiB, a record since October, routed as grown.
    Gate 1's route and its counts stay what they were; the mark says `labelled`."""
    data = DataDir(tmp_path)
    save_watchlist(data, AS_OF - timedelta(hours=1))
    record = MalwareLabel(
        id="MAL-2026-1",
        published=AS_OF - timedelta(days=100),  # past `PROJECTION_DAYS`: INFO, no signal
        ranges=(AffectedRange(introduced="0"),),
    )
    save_labels(data, {"kx-quiet": (record,)})
    size = 130 << 20
    url, _ = quiet_package(registry, (size - 588_088, size))
    tick = collect(data, now=AS_OF, log=lambda _: None, clients=registry.client)
    assert tick.manifest is not None and tick.failed == ()
    run_dir = data.run_dir(tick.manifest.run_id)
    info = json.loads((run_dir / TRIAGE_INFO).read_bytes())
    assert info["wide_reads"]["packages"] == {"kx-quiet": "labelled"}
    assert info["known"]["routed"]["labelled"] == 0
    triaged = {c.change.new.ref.name: c.history[0] for c in read_triage(run_dir)}
    assert triaged["kx-quiet"].reason == "unpacked size grew by 588088 bytes"
    assert triaged["kx-quiet"].code == "g1:pass:grown"
    assert url in registry.requests  # Stage 2 read it


def test_a_run_resumed_after_stage2_captures_if_it_has_not(
    tmp_path: Path, registry: Router
) -> None:
    data = DataDir(tmp_path)
    save_watchlist(data, AS_OF - timedelta(hours=1))
    save_labels(data)
    url, _ = quiet_package(registry)
    first = collect(data, now=AS_OF, log=lambda _: None, clients=registry.client).manifest
    assert first is not None
    run_dir = data.run_dir(first.run_id)
    # As if the tick had stopped between Stage 2 and the capture.
    (run_dir / CAPTURE_SNAPSHOT).unlink()
    (run_dir / "ast.jsonl").unlink()
    registry.requests.clear()
    log: list[str] = []
    collect(data, now=AS_OF + timedelta(hours=1), log=log.append, clients=registry.client)
    (line,) = [line for line in log if "catch-up" in line]
    assert "from Stage 3" in line and "capture: 2 of 2" in line, line
    assert (run_dir / CAPTURE_SNAPSHOT).exists()
    assert url not in registry.requests  # stored already: the immutable index serves it

    # A finished run without a capture (written before it existed) is not resumed for it, and
    # a report-only resume doesn't capture.
    (run_dir / CAPTURE_SNAPSHOT).unlink()
    assert _resume_from(run_dir) is None
    (run_dir / "report" / "index.md").unlink()
    summary, _ = run_stages(data, first.run_id, registry.client, REPORT_ONLY)
    assert "capture" not in summary and not (run_dir / CAPTURE_SNAPSHOT).exists()


def test_a_failed_capture_leaves_the_stages_running_but_a_full_disk_stops_them(
    tmp_path: Path, registry: Router, monkeypatch: pytest.MonkeyPatch
) -> None:
    data = DataDir(tmp_path)
    save_watchlist(data, AS_OF - timedelta(hours=1))
    save_labels(data)
    quiet_package(registry)
    first = collect(data, now=AS_OF, log=lambda _: None, clients=registry.client).manifest
    assert first is not None
    run_dir = data.run_dir(first.run_id)

    def broken(*_: object, **__: object) -> NoReturn:
        raise RuntimeError("a bug")

    monkeypatch.setattr(kitsunox.collect, "capture_run", broken)
    summary, _ = run_stages(data, first.run_id, registry.client, start=1)
    assert "; capture: FAILED (RuntimeError: a bug) at " in summary
    assert "flagged by Stage 3" in summary and (run_dir / "report" / "index.md").exists()

    def full(*_: object, **__: object) -> NoReturn:
        raise DiskSpaceError("blob store: below the floor")

    monkeypatch.setattr(kitsunox.collect, "capture_run", full)
    (run_dir / "ast.jsonl").unlink()
    with pytest.raises(DiskSpaceError):
        run_stages(data, first.run_id, registry.client, start=1)
    assert not (run_dir / "ast.jsonl").exists()  # Stage 3 didn't start: resumed later


FUNNEL_FIELDS = ("code", "score", "audit", "entered", "via", "compare", "would_compare")


def correlated_lines(run_dir: Path) -> list[Candidate]:
    return [
        Candidate.model_validate_json(line)
        for line in (run_dir / "correlate.jsonl").read_bytes().splitlines()
    ]


def test_a_shadow_tick_records_every_gate_and_one_entry_or_exit_per_version(
    tmp_path: Path, registry: Router
) -> None:
    """Decision 0030: Stages 1-3 record their gates, Stage 4 records how enforce mode would
    let each version in or where it would stop, and `correlate.json` counts them."""
    data = DataDir(tmp_path)
    save_watchlist(data, AS_OF - timedelta(hours=1))
    save_labels(data)
    feed_from(registry, 0)
    first = collect(data, now=AS_OF, log=lambda _: None, clients=registry.client).manifest
    assert first is not None
    run_dir = data.run_dir(first.run_id)
    triaged = list(read_triage(run_dir))
    assert all((c.history[-1].code or "").startswith("g1:") for c in triaged)
    versions = correlated_lines(run_dir)
    assert len(versions) == len(triaged)
    entered: Counter[str] = Counter()
    exits: Counter[str] = Counter()
    for version in versions:
        stages = [d.stage for d in version.history]
        decision = version.history[-1]
        gates = [d.code for d in version.history[:-1]]
        if stages[1:2] == ["static"]:  # read by Stages 2 and 3: a gate each
            assert [g and g[:2] for g in gates] == ["g1", "g2", "g3"]
        assert decision.code is not None and decision.score is not None
        gate = GateDecision.parse(decision.code)
        # Exactly one of an entry and an exit.
        if decision.entered is not None:
            assert gate.encode() == f"g4:pass:{decision.entered}"
            entered[decision.entered] += 1
        else:
            assert not gate.passed and gate.gate in ("g1", "g2", "g3")
            exits[gate.encode()] += 1
        assert (decision.via is not None) == decision.forwarded
        assert decision.would_compare is not None
    info = json.loads((run_dir / "correlate.json").read_bytes())["funnel"]
    assert info["mode"] == "shadow"
    assert sum(info["entered"].values()) + sum(
        n for codes in info["exits"].values() for n in codes.values()
    ) == len(versions)
    assert info["entered"] == {e: entered[e] for e in info["entered"]}
    assert set(info["timings"]) == {"triage", "static", "capture", "ast", "correlate"}
    salt = (tmp_path / "state" / AUDIT_SALT).read_bytes()
    assert info["gates"]["salt_sha256"] == hashlib.sha256(salt).hexdigest()
    report = Report.model_validate_json((run_dir / REPORT_DIR / "report.json").read_bytes())
    assert report.reported and all(e.via is not None for e in report.entries)
    # The salt is made once, by the first tick: the next one keeps it.
    mode = (tmp_path / "state" / AUDIT_SALT).stat().st_mode & 0o777
    assert len(salt) == AUDIT_SALT_BYTES and mode == 0o640
    feed_from(registry, 200)
    collect(data, now=AS_OF + timedelta(hours=1), log=lambda _: None, clients=registry.client)
    assert (tmp_path / "state" / AUDIT_SALT).read_bytes() == salt


def test_shadow_mode_only_adds_fields_to_the_findings_and_the_report(
    tmp_path: Path, registry: Router, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The funnel in shadow mode changes no finding, no Stage 4 decision and no report entry
    (apart from `via`): the same tick with every gate's recording turned off gives the same."""

    def tick(directory: Path) -> Path:
        data = DataDir(directory)
        save_watchlist(data, AS_OF - timedelta(hours=1))
        save_labels(data)
        feed_from(registry, 0)
        manifest = collect(data, now=AS_OF, log=lambda _: None, clients=registry.client).manifest
        assert manifest is not None
        return data.run_dir(manifest.run_id)

    shadow = tick(tmp_path / "shadow")
    with monkeypatch.context() as patch:  # the stages as they were before the funnel (W4)
        patch.setattr(kitsunox.stages.triage, "gated", lambda candidates, salt: tuple(candidates))
        patch.setattr(kitsunox.stages.static, "recorded", lambda decision, *_: decision)
        patch.setattr(kitsunox.stages.ast, "recorded", lambda decision, *_: decision)
        before = tick(tmp_path / "before")

    def stage4(candidate: Candidate) -> StageDecision:
        return candidate.history[-1].model_copy(update=dict.fromkeys(FUNNEL_FIELDS))

    new, old = correlated_lines(shadow), correlated_lines(before)
    assert [c.findings for c in new] == [c.findings for c in old]
    assert [stage4(c) for c in new] == [stage4(c) for c in old]

    def report(run_dir: Path) -> dict[str, object]:
        data = json.loads((run_dir / REPORT_DIR / "report.json").read_bytes())
        for entry in data["entries"]:
            entry.pop("via", None)
        data["correlation"].pop("funnel")
        return dict(data)

    assert report(shadow) == report(before)


def test_an_enforce_tick_keeps_one_line_per_version_and_a_rescore_keeps_the_mode(
    tmp_path: Path, registry: Router
) -> None:
    """W9: `collect --funnel enforce` runs the stages in enforce mode (decision 0030): Stage 4
    works only on the versions that enter it, and every other line is written through with the
    gate that stopped it. The tick reports what shadow mode reports when no drop's full
    analysis reports, and a re-score keeps the run's mode."""

    def tick(directory: Path, funnel: FunnelMode) -> Path:
        data = DataDir(directory)
        save_watchlist(data, AS_OF - timedelta(hours=1))
        save_labels(data)
        (directory / "state").mkdir(parents=True, exist_ok=True)
        (directory / "state" / AUDIT_SALT).write_bytes(b"s" * AUDIT_SALT_BYTES)  # same draws
        feed_from(registry, 0)
        manifest = collect(
            data, now=AS_OF, log=lambda _: None, clients=registry.client, funnel=funnel
        ).manifest
        assert manifest is not None
        return data.run_dir(manifest.run_id)

    shadow, enforce = tick(tmp_path / "shadow", "shadow"), tick(tmp_path / "enforce", "enforce")
    triaged = list(read_triage(enforce))
    versions = correlated_lines(enforce)
    assert len(versions) == len(triaged)
    for version in versions:
        decision = version.history[-1]
        assert decision.stage == "correlate" and decision.code is not None
        if decision.entered is None:  # written through: the gate that stopped it
            assert not decision.forwarded and "at g" in decision.reason
    info = json.loads((enforce / "correlate.json").read_bytes())["funnel"]
    assert info["mode"] == info["gates"]["mode"] == "enforce"
    reports = [
        Report.model_validate_json((run / REPORT_DIR / "report.json").read_bytes())
        for run in (shadow, enforce)
    ]
    assert [(e.name, e.version) for e in reports[1].entries] == [
        (e.name, e.version) for e in reports[0].entries if e.via != "audit"
    ]
    assert run_funnel(enforce) == "enforce" and run_funnel(shadow) == "shadow"
    rescore_run(DataDir(tmp_path / "enforce"), enforce.name, registry.client, AS_OF)
    assert json.loads((enforce / "correlate.json").read_bytes())["funnel"]["mode"] == "enforce"


def test_the_cli_passes_enforce_to_the_tick(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[str] = []

    def stop(*_: object, funnel: str, **__: object) -> NoReturn:
        seen.append(funnel)
        raise KeyboardInterrupt

    monkeypatch.setattr(kitsunox.cli, "collect", stop)
    args = ["collect", "--data-dir", str(tmp_path), "--no-notify", "--funnel"]
    CliRunner().invoke(app, [*args, "enforce"])
    assert seen == ["enforce"]
    assert CliRunner().invoke(app, [*args, "nonsense"]).exit_code == 2


def test_a_pending_run_from_before_the_funnel_resumes_from_stage1(
    tmp_path: Path, registry: Router
) -> None:
    """W9: a pending run whose Stage 1 decisions have no gate code was written before the
    funnel; it is redone from Stage 1, so a run never continues under mixed semantics. A run
    whose Stage 4 ran is left as it is."""
    data = DataDir(tmp_path)
    save_watchlist(data, AS_OF - timedelta(hours=1))
    save_labels(data)
    feed_from(registry, 0)
    first = collect(data, now=AS_OF, log=lambda _: None, clients=registry.client).manifest
    assert first is not None
    run_dir = data.run_dir(first.run_id)
    coded = (run_dir / "triage.jsonl").read_bytes()
    legacy = [
        c.model_copy(
            update={"history": tuple(d.model_copy(update={"code": None}) for d in c.history)}
        )
        for c in read_triage(run_dir)
    ]
    write_jsonl(run_dir / "triage.jsonl", legacy)
    assert _resume_from(run_dir) is None  # finished
    (run_dir / "correlate.jsonl").unlink()
    assert _resume_from(run_dir) == 1
    (run_dir / "triage.jsonl").write_bytes(coded)
    assert _resume_from(run_dir) == 4
    (run_dir / "triage.jsonl").write_bytes(b"")  # no versions: nothing to mix
    assert _resume_from(run_dir) == 4


@pytest.mark.parametrize("killed_in", ["run_code_stage", "run_correlate_stage"])
def test_an_interrupted_redo_of_a_legacy_run_never_resumes_on_its_old_outputs(
    tmp_path: Path, registry: Router, monkeypatch: pytest.MonkeyPatch, killed_in: str
) -> None:
    """A pending run from before the funnel is redone from Stage 1. Once Stage 1 has rewritten
    `triage.jsonl` with gate codes, nothing tells the old `static.jsonl` and `ast.jsonl` from
    new ones, so a tick killed later in the redo would resume at Stage 3 or 4 on them (no
    Stage 1 intel findings, no gate codes). Redoing Stage 1 deletes them first."""
    data = DataDir(tmp_path)
    save_watchlist(data, AS_OF - timedelta(hours=1))
    save_labels(data)
    feed_from(registry, 0)
    first = collect(data, now=AS_OF, log=lambda _: None, clients=registry.client).manifest
    assert first is not None
    run_dir = data.run_dir(first.run_id)
    (run_dir / "correlate.jsonl").unlink()
    stale = b"stale\n"
    for name in ("batches.jsonl", "static.jsonl", "ast.jsonl"):
        (run_dir / name).write_bytes(stale)
    (run_dir / TRIAGE_INFO).unlink()  # from before Stage 1's intel and the funnel
    assert _resume_from(run_dir) == 1

    def killed(*_: object, **__: object) -> NoReturn:
        raise KeyboardInterrupt

    monkeypatch.setattr(kitsunox.collect, killed_in, killed)
    with pytest.raises(KeyboardInterrupt):
        run_stages(data, first.run_id, registry.client, start=1)
    assert (run_dir / TRIAGE_INFO).exists() and not _before_funnel(run_dir)
    assert (run_dir / "static.jsonl").read_bytes() != stale  # Stage 2's own, from the redo
    if killed_in == "run_code_stage":
        assert not (run_dir / "ast.jsonl").exists()
        assert _resume_from(run_dir) == 3
    else:
        assert (run_dir / "ast.jsonl").read_bytes() != stale
        assert _resume_from(run_dir) == 4
    monkeypatch.undo()
    resume = _resume_from(run_dir)
    assert resume is not None
    run_stages(data, first.run_id, registry.client, start=resume)
    assert _resume_from(run_dir) is None


def test_stage3_processes_reach_stage3(
    tmp_path: Path, registry: Router, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`collect(stage3_processes=...)` reaches Stage 3 (decision 0041); with the test's mock
    clients `record_ast` keeps the stage in its threads, so the tick is the same."""
    data = DataDir(tmp_path)
    save_watchlist(data, AS_OF - timedelta(hours=1))
    save_labels(data)
    feed_from(registry, 0)
    seen: list[object] = []
    real = kitsunox.stages.code.run_code_stage

    def recorded(*args: Any, **kwargs: Any) -> Any:
        seen.append(kwargs.get("processes"))
        return real(*args, **kwargs)

    monkeypatch.setattr(kitsunox.collect, "run_code_stage", recorded)
    tick = collect(data, now=AS_OF, log=lambda _: None, clients=registry.client, stage3_processes=2)
    assert tick.manifest is not None and not tick.failed
    assert seen == [2]
    assert (data.run_dir(tick.manifest.run_id) / "ast.jsonl").exists()


def test_an_interrupted_rescore_keeps_the_runs_stage4_output(
    tmp_path: Path, registry: Router, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A re-score redoes Stage 1 too, so it deletes the stale Stage 2-3 outputs, but it keeps
    `correlate.jsonl` until its own replaces it: `rescore_run` refuses a run without one."""
    data = DataDir(tmp_path)
    save_watchlist(data, AS_OF - timedelta(hours=1))
    save_labels(data)
    feed_from(registry, 0)
    first = collect(data, now=AS_OF, log=lambda _: None, clients=registry.client).manifest
    assert first is not None
    run_dir = data.run_dir(first.run_id)

    def killed(*_: object, **__: object) -> NoReturn:
        raise KeyboardInterrupt

    monkeypatch.setattr(kitsunox.collect, "run_code_stage", killed)
    with pytest.raises(KeyboardInterrupt):
        run_stages(data, first.run_id, registry.client, start=1, seeded=True)
    assert (run_dir / "correlate.jsonl").exists() and not (run_dir / "ast.jsonl").exists()
