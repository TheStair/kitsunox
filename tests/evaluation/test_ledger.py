import hashlib
import json
import shutil
from datetime import timedelta
from pathlib import Path

from typer.testing import CliRunner

from conftest import REPORT_AS_OF, LiveVersion, live_candidate, write_live_run
from kitsunox.cli import app
from kitsunox.core.models import Severity, StageDecision
from kitsunox.core.run import CAPTURE_SNAPSHOT, RESCORE_INFO, RESCORE_ORIGINALS
from kitsunox.evaluation import ledger as L
from kitsunox.stages.funnel import AUDIT_RATES
from kitsunox.util.http import Snapshot, SnapshotEntry

RUN = "20261029T210500Z-npm"


def versions() -> list[LiveVersion]:
    return [
        LiveVersion("quiet"),
        LiveVersion(
            "evil",
            previous=None,
            triage="new package",
            static="rules: static.exfil",
            ast="rules: code.x",
            score=9,
            reported=True,
            rules=(("static.exfil", Severity.HIGH), ("repo.compared", Severity.INFO)),
            tarball_size=900,
            hook=True,
        ),
        LiveVersion(
            "big",
            triage="unpacked size grew by 70000 bytes",
            static="files unavailable: declared unpacked size 99999999 bytes",
            ast="files unavailable: declared unpacked size 99999999 bytes",
        ),
        LiveVersion(
            "popular",
            watched=True,
            triage="watched package",
            static="no signal",
            ast="no signal",
            tarball_size=70_000,
            base_size=60_000,
            score=2,
            rules=(("npm.x", Severity.LOW),),
        ),
    ]


def test_ledger_rows_record_each_stage(tmp_path: Path) -> None:
    runs = tmp_path / "runs"
    write_live_run(runs, RUN, versions())
    path = L.write_ledger(runs, tmp_path / "live", RUN)
    assert path == L.ledger_path(tmp_path / "live", RUN)
    header, rows = L.read_ledger(path)
    by = {r.name: r for r in rows}
    assert header.versions == 4 and header.reported == 1
    assert (header.stage4_version, header.stage4_rules, header.report_score) == (8, "r1", 6.0)
    assert header.pipeline is None and header.variant == "tick"
    assert set(header.inputs) >= {"correlate.jsonl", "report.json", "static-snapshot.json"}
    evil = by["evil"]
    assert (evil.s1, evil.s1_forwarded, evil.s2, evil.s3) == ("new", True, "flagged", "flagged")
    assert evil.new_package and evil.hook and evil.reported and evil.rank == 1
    assert evil.rules == ("static.exfil@1:high",)  # INFO left out
    assert evil.rule_ids == ("static.exfil",)
    assert evil.tarball is not None and evil.tarball_size == 900
    assert (by["quiet"].s1, by["quiet"].s2, by["quiet"].rank) == ("none", "unread", None)
    assert (by["big"].s1, by["big"].s2) == ("grown", "no-files")
    popular = by["popular"]
    assert (popular.s1, popular.s2, popular.score) == ("watched", "clear", 2.0)
    assert popular.base_tarball_size == 60_000 and popular.watched


def test_ledger_takes_tarballs_of_dropped_versions_from_the_capture(tmp_path: Path) -> None:
    """Decision 0024: a version Stage 2 never read has the tarball the capture fetched; Stage
    2's own record wins for a URL both hold, and the capture snapshot is a hashed input."""
    runs = tmp_path / "runs"
    run_dir = write_live_run(runs, RUN, versions())
    quiet, evil = LiveVersion("quiet"), LiveVersion("evil")

    def captured(url: str, size: int, status: int = 200) -> SnapshotEntry:
        return SnapshotEntry(
            url=url,
            status=status,
            content_type=None,
            sha256=hashlib.sha256(f"capture {url}".encode()).hexdigest(),
            size=size,
            fetched_at=REPORT_AS_OF,
        )

    entries = {
        "a": captured(quiet.tarball_url, 321),
        "b": captured(evil.tarball_url, 5),  # Stage 2's 900-byte record is kept
        "c": captured(LiveVersion("big").tarball_url, 7, status=404),  # not captured
    }
    Snapshot(entries=entries).save(run_dir / CAPTURE_SNAPSHOT)
    path = L.write_ledger(runs, tmp_path / "live", RUN)
    assert path is not None
    header, rows = L.read_ledger(path)
    by = {r.name: r for r in rows}
    assert (by["quiet"].s2, by["quiet"].tarball_size) == ("unread", 321)
    assert by["quiet"].tarball == entries["a"].sha256
    assert by["evil"].tarball_size == 900
    assert by["big"].tarball is None
    assert (
        header.inputs[CAPTURE_SNAPSHOT]
        == hashlib.sha256((run_dir / CAPTURE_SNAPSHOT).read_bytes()).hexdigest()
    )


def test_ledger_is_deterministic_and_written_once(tmp_path: Path) -> None:
    runs = tmp_path / "runs"
    write_live_run(runs, RUN, versions())
    first = L.build_ledger(runs / RUN)
    assert first == L.build_ledger(runs / RUN)
    assert L.write_ledger(runs, tmp_path / "live", RUN) is not None
    assert L.write_ledger(runs, tmp_path / "live", RUN) is None  # already written


def test_unfinished_run_gets_no_ledger(tmp_path: Path) -> None:
    runs = tmp_path / "runs"
    write_live_run(runs, RUN, versions(), finished=False)
    assert L.write_ledger(runs, tmp_path / "live", RUN) is None
    assert L.write_ledger(runs, tmp_path / "live", RUN, "rescored") is None


def test_rescored_run_keeps_the_ticks_decisions(tmp_path: Path) -> None:
    runs = tmp_path / "runs"
    run_dir = write_live_run(runs, RUN, versions())
    originals = run_dir / RESCORE_ORIGINALS
    originals.mkdir()
    for name in ("correlate.jsonl", "correlate.json", "static-snapshot.json"):
        shutil.copy2(run_dir / name, originals / name)
    shutil.copytree(run_dir / "report", originals / "report")
    # The re-score reports nothing.
    write_live_run(runs, RUN, [LiveVersion(v.name) for v in versions()], rules_hash="r2")
    (run_dir / RESCORE_INFO).write_text(json.dumps({"rescored_at": "2026-11-01T00:00:00"}))
    live = tmp_path / "live"
    written = L.backfill(runs, live)
    assert [p.name for p in written] == [f"{RUN}.jsonl.zst", f"{RUN}.rescored.jsonl.zst"]
    tick = L.ledgers(live)
    rescored = L.ledgers(live, "rescored")
    assert [t.header.reported for t in tick] == [1]
    assert tick[0].header.stage4_rules == "r1"
    assert [(r.header.reported, r.header.stage4_rules) for r in rescored] == [(0, "r2")]
    assert sum(1 for _ in tick[0].rows()) == 4
    assert L.backfill(runs, live) == []  # nothing new
    (run_dir / RESCORE_INFO).write_text(json.dumps({"rescored_at": "2026-11-02T00:00:00"}))
    assert L.backfill(runs, live) == [L.ledger_path(live, RUN, "rescored")]


def test_rescore_names_are_defined_once() -> None:
    # The re-score, the ledger and retention must agree on where a re-score keeps the tick's
    # outputs: one definition (core/run.py), imported everywhere, never a copy.
    src = Path(L.__file__).resolve().parents[1]
    for literal in ('"before-rescore"', '"rescore.json"'):
        defined = sorted(p.relative_to(src) for p in src.rglob("*.py") if literal in p.read_text())
        assert defined == [Path("core/run.py")], literal


def test_stage1_routes() -> None:
    assert L.stage1_route("install hook") == "hook"
    assert L.stage1_route("unpacked size unknown") == "size-unknown"
    assert L.stage1_route("small update") == "small"
    assert L.stage1_route("something new") == "other"
    assert L.stage1_route("rules: npm.install-hook") == "rules"
    assert L.stage1_route("unpacked size grew by 70000 bytes") == "grown"
    assert L.stage1_route("no signal") == "none"


def test_stage1_route_reads_flagged_then_the_reason_then_the_funnel_code() -> None:
    """W6: `rules` keeps its meaning, Stage 1's own rules flagged it (`flagged`); a version
    gate 1 passed only on the intel's signal or LOW findings' score is `other`."""
    assert L.stage1_route("watched package", "g1:pass:watched", False) == "watched"
    assert L.stage1_route("rules: npm.x", "g1:pass:signal", True) == "rules"
    assert L.stage1_route("watched package", "g1:pass:signal", True) == "rules"
    assert L.stage1_route("new package", "g1:pass:signal", False) == "new"  # intel MEDIUM
    assert L.stage1_route("signal: score 4", "g1:pass:signal", False) == "other"  # LOWs
    assert L.stage1_route("no signal", "g1:drop:no-signal:low", False) == "none"
    assert L.stage1_route("batch sibling", "g1:pass:batch-sibling", False) == "none"
    assert L.stage1_route("intel-incomplete", "g1:pass:intel-incomplete", False) == "other"
    assert L.stage1_route("small update", "g4:pass:gates") == "small"  # not gate 1's code
    assert L.stage1_route("x", "g4:pass:gates") == "other"


def test_stage_reads_come_from_flagged() -> None:
    """From the funnel on, Stages 2 and 3 forward what passed their gate; s2 and s3 stay
    "the stage's own findings flagged it"."""
    candidate = live_candidate(LiveVersion("kx"))
    passed = StageDecision(stage="static", forwarded=True, reason="no signal", flagged=False)
    assert L._read(candidate.model_copy(update={"history": (passed,)}), "static") == "clear"
    legacy = StageDecision(stage="static", forwarded=True, reason="rules: s")
    assert L._read(candidate.model_copy(update={"history": (legacy,)}), "static") == "flagged"


def test_pipeline_fingerprints_cover_every_stage() -> None:
    prints = L.pipeline_fingerprints()
    assert set(prints) == {"tool", "stage1", "stage2", "stage3", "stage4", "stage4_version"}


def test_lenient_readers(tmp_path: Path) -> None:
    (tmp_path / "r.json").write_text(
        '{"entries": [{"name": 1}, "x", {"name": "a", "version": "1", "rank": 2}]}'
    )
    assert L.report_ranks(tmp_path / "r.json") == {("a", "1"): 2}
    (tmp_path / "s.json").write_text('{"entries": {"k": {"status": 200, "url": 3}, "j": 4}}')
    assert L.captured_tarballs(tmp_path / "s.json") == {}
    assert L.captured_tarballs(tmp_path / "missing.json") == {}
    assert L.ledgers(tmp_path) == []
    assert (L._int(True), L._float("x"), L._str(1)) == (None, None, None)


def test_cli_backfill_outside_the_data_dir(tmp_path: Path) -> None:
    data = tmp_path / "data"
    write_live_run(data / "runs", RUN, versions())
    write_live_run(
        data / "runs",
        "20261029T220500Z-npm",
        [LiveVersion("later")],
        as_of=REPORT_AS_OF + timedelta(hours=1),
    )
    live = tmp_path / "elsewhere"
    result = CliRunner().invoke(
        app, ["live", "ledger", "--data-dir", str(data), "--live-dir", str(live)]
    )
    assert result.exit_code == 0, result.output
    assert "2 ledgers written" in result.output
    assert not (data / ".lock").exists()  # outside the data dir: no lock taken
    inside = CliRunner().invoke(app, ["live", "ledger", RUN, "--data-dir", str(data)])
    assert inside.exit_code == 0 and "1 ledgers written" in inside.output
    assert (data / ".lock").exists()


FUNNEL_RUN = "20261217T200500Z-npm"
MISSING = "files unavailable: declared unpacked size 99999999 bytes"


def funnel_versions() -> list[LiveVersion]:
    """One version per way through the funnel (decision 0030), as a shadow run records it."""
    return [
        LiveVersion(
            "passed",
            previous=None,
            triage="new package",
            g1="g1:pass:new",
            static="rules: static.exfil",
            g2="g2:pass:signal",
            ast="rules: code.x",
            g3="g3:pass:signal",
            entered="gates",
            reported=True,
            via="funnel",
            score=9,
            score_pre=8,
            compare="ok",
            would_compare=True,
            rules=(("static.exfil", Severity.HIGH),),
        ),
        LiveVersion("dropped", g1="g1:drop:no-signal:clean"),
        LiveVersion(
            "audited",
            g1="g1:drop:no-signal:low",
            audited=("triage",),
            static="no signal",
            g2="g2:pass:code-changed",
            ast="rules: code.x",
            g3="g3:pass:signal",
            entered="audit",
            reported=True,
            via="audit",
            score=7,
        ),
        LiveVersion(
            "g2drop",
            triage="small update",
            g1="g1:pass:small",
            static="no signal",
            g2="g2:drop:no-code-change:low",
            ast="no signal",
            g3="g3:drop:below-gate:low",
            reported=True,
            via="audit",
            score=6,
            compare="over-budget",
        ),
        LiveVersion(
            "g2drawn",
            triage="small update",
            g1="g1:pass:small",
            static="no signal",
            g2="g2:drop:no-code-change:clean",
            audited=("static",),
            ast="no signal",
            g3="g3:drop:no-finding",
        ),
        LiveVersion(
            "nofiles",
            triage="unpacked size grew by 70000 bytes",
            g1="g1:pass:grown",
            static=MISSING,
            g2="g2:exit:no-files:size-cap",
            ast=MISSING,
            g3="g3:drop:no-finding",
        ),
        LiveVersion(
            "sibling",
            triage="batch sibling",
            g1="g1:pass:batch-sibling",
            static="no signal",
            g2="g2:pass:install-code:unchanged",
            ast="no signal",
            g3="g3:drop:no-finding",
        ),
        LiveVersion(
            "follow",
            g1="g1:drop:no-signal:clean",
            entered="follow-on",
            reported=True,
            via="follow-on",
            score=6,
        ),
    ]


def test_ledger_rows_record_each_exit(tmp_path: Path) -> None:
    """W6: each row says where the funnel stops the version, how it enters Stage 4, the audit
    draw and the comparison; the header has the gates and what enforce mode would cost."""
    runs = tmp_path / "runs"
    write_live_run(runs, FUNNEL_RUN, funnel_versions(), funnel="shadow")
    path = L.write_ledger(runs, tmp_path / "live", FUNNEL_RUN)
    assert path is not None
    header, rows = L.read_ledger(path)
    by = {r.name: r for r in rows}
    assert header.population == "triaged" and header.mode == "shadow"
    assert header.gates is not None and header.gates["gate_score"] == 4.0

    def fields(name: str) -> tuple[object, ...]:
        r = by[name]
        return (r.exit, r.exit_code, r.stratum, r.entered, r.audit_pi, r.audit_selected, r.via)

    assert fields("passed") == (None, None, None, "gates", None, False, "funnel")
    assert fields("dropped") == ("g1", "no-signal", "clean", None, 0.005, False, None)
    assert fields("audited") == ("g1", "no-signal", "low", "audit", 0.05, True, "audit")
    assert fields("g2drop") == ("g2", "no-code-change", "low", None, 0.05, False, "audit")
    # Drawn at gate 2 but not at gate 3: the audit doesn't carry it into Stage 4.
    assert fields("g2drawn") == ("g2", "no-code-change", "clean", None, 0.01, False, None)
    assert fields("nofiles") == ("no-files", "no-files", "size-cap", None, 0.01, False, None)
    assert fields("sibling") == ("g3", "no-finding", None, None, 0.01, False, None)
    assert fields("follow") == ("g1", "no-signal", "clean", "follow-on", 0.005, False, "follow-on")
    passed = by["passed"]
    assert (passed.score, passed.score_pre, passed.compare, passed.would_compare) == (
        9.0,
        8.0,
        "ok",
        True,
    )
    assert (passed.s1, passed.s1_forwarded) == ("new", True)
    sibling = by["sibling"]
    assert sibling.batch_sibling and sibling.install_unchanged
    assert (sibling.s1, sibling.s1_forwarded, sibling.s2) == ("none", False, "clear")
    assert by["nofiles"].s2 == "no-files" and by["dropped"].s1 == "none"
    assert not by["passed"].legacy and not by["dropped"].legacy
    assert header.funnel_cost == L.FunnelCost(
        triaged=8,
        stage2=6,  # gate 1's passes, the sibling and the drawn drop
        stage3=4,  # gate 2's passes and its drawn drop
        stage4=2,  # gates and follow-on
        audits=1,
        would_compare=1,
        read2=6,
        read3=5,
        compared=1,  # over-budget is no attempt
    )


def test_audit_pi_uses_the_runs_rates(tmp_path: Path) -> None:
    runs = tmp_path / "runs"
    write_live_run(
        runs, FUNNEL_RUN, funnel_versions()[:3], funnel="shadow", audit_rates={"g1:low": 0.5}
    )
    _, rows = L.read_ledger(L.write_ledger(runs, tmp_path / "live", FUNNEL_RUN) or Path())
    by = {r.name: r.audit_pi for r in rows}
    # g1:clean is not in the run's table: enforce mode would never audit it.
    assert by == {"passed": None, "dropped": 0.0, "audited": 0.5}
    assert L.audit_rates({"funnel": {"gates": {"audit_rates": {"g9:x": 1, "g1:low": "x"}}}}) == {}
    assert L.audit_rates({}) == dict(AUDIT_RATES)


def test_a_ledger_from_before_the_funnel_still_reads(tmp_path: Path) -> None:
    """Old ledgers have no `population`, `gates` or funnel fields: every row entered Stage 4."""
    runs = tmp_path / "runs"
    write_live_run(runs, RUN, versions())
    path = L.write_ledger(runs, tmp_path / "live", RUN)
    assert path is not None
    header, rows = L.read_ledger(path)
    assert header.population == "triaged" and header.gates is None
    assert header.funnel_cost is None and header.mode is None
    assert all(r.legacy and r.exit is None and r.score_pre is None for r in rows)
    old = header.model_dump(exclude={"population", "gates", "funnel_cost"})
    assert L.LedgerHeader.load_json(json.dumps(old, default=str).encode()).population == "stage4"
