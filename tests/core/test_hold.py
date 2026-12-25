import hashlib
import json
from datetime import timedelta
from pathlib import Path

import pytest

import kitsunox.collect
from conftest import REPORT_AS_OF, LiveVersion, write_live_run
from kitsunox.collect import hold_now, is_npm_tarball
from kitsunox.core import retention as R
from kitsunox.core.models import Severity
from kitsunox.core.run import DataDir
from kitsunox.evaluation.ledger import LIVE_DIR, backfill, ledgers
from kitsunox.evaluation.live import LiveReport, LogLine, audit_catch, hold_requests, live_paths
from kitsunox.evaluation.sample import write_samples
from kitsunox.githost.github import is_archive_url
from kitsunox.reporting.verdicts import VerdictRecord, append_verdict
from kitsunox.util.http import Snapshot

NOW = REPORT_AS_OF + timedelta(hours=1)
RUN = "20261029T210500Z-npm"


def blob(data: DataDir, sha: str, size: int = 10) -> Path:
    path = data.root / "blobs" / sha[:2] / f"{sha}.zst"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"x" * size)
    return path


def sha(url: str) -> str:
    return hashlib.sha256(url.encode()).hexdigest()  # what write_live_run records


def held(reason: R.HoldReason, until_days: int | None = 30, size: int = 0) -> R.HeldBlob:
    until = None if until_days is None else NOW + timedelta(days=until_days)
    return R.HeldBlob(until=until, size=size, reason=reason, ref="a@1", run_id=RUN)


def test_update_merges_expires_and_drops_missing_blobs(tmp_path: Path) -> None:
    data = DataDir(tmp_path)
    for s in ("a" * 64, "b" * 64, "c" * 64):
        blob(data, s)
    hold, report = R.update_hold(
        data,
        [
            ("a" * 64, held("sample")),
            ("a" * 64, held("reported", 40)),  # higher priority, later
            ("b" * 64, held("sample", -1)),  # expired
            ("c" * 64, held("sample", 5)),
            ("c" * 64, held("reported", None)),  # until None wins
            ("d" * 64, held("sample")),  # no blob
        ],
        now=NOW,
    )
    assert (report.added, report.expired, report.missing, report.held) == (4, 1, 1, 2)
    a = hold.blobs["a" * 64]
    assert a.reason == "reported" and a.until == NOW + timedelta(days=40) and a.size == 10
    c = hold.blobs["c" * 64]
    assert c.reason == "reported" and c.until is None
    assert R.read_hold(data) == hold
    assert R.held_digests(data, NOW) == {"a" * 64, "c" * 64}
    assert R.held_digests(data, NOW + timedelta(days=41)) == {"c" * 64}
    _, again = R.update_hold(data, [], now=NOW)
    assert again.added == 0 and again.held == 2


def test_cap_drops_the_lowest_priority_oldest_first(tmp_path: Path) -> None:
    data = DataDir(tmp_path)
    names: dict[str, R.HoldReason] = {
        "r": "reported",
        "q": "reported",
        "s": "sample",
        "o": "sample",
    }
    for key in names:
        blob(data, key * 64, size=100)
    requests = [(k * 64, held(r)) for k, r in names.items()]
    requests[1] = ("q" * 64, held("reported", 10))  # the older reported one
    requests[3] = ("o" * 64, held("sample", 10))  # the older sample
    hold, report = R.update_hold(data, requests, now=NOW, cap_bytes=250)
    assert set(hold.blobs) == {"r" * 64, "q" * 64}
    assert (report.dropped, report.dropped_bytes, report.held_bytes) == (2, 200, 200)
    hold, report = R.update_hold(data, [], now=NOW, cap_bytes=150)
    assert set(hold.blobs) == {"r" * 64}  # the older reported one goes first
    assert hold.cap_bytes == 150


def test_labeled_pins_have_their_own_budget(tmp_path: Path) -> None:
    """Devlog 2026-12-07: 15.12 GB of labeled pins filled the one 15 GB cap, so every reported
    and sampled pin was dropped. Labeled bytes no longer count against the others' cap; past
    their own budget the report warns, and nothing labeled is dropped."""
    data = DataDir(tmp_path)
    for key in "lmrs":
        blob(data, key * 64, size=100)
    requests = [
        ("l" * 64, held("labeled", None)),
        ("m" * 64, held("labeled", None)),
        ("r" * 64, held("reported")),
        ("s" * 64, held("sample")),
    ]
    hold, report = R.update_hold(data, requests, now=NOW, cap_bytes=200, labeled_cap_bytes=150)
    assert set(hold.blobs) == {"l" * 64, "m" * 64, "r" * 64, "s" * 64}  # nothing dropped
    assert (report.labeled, report.labeled_bytes, report.dropped) == (2, 200, 0)
    assert report.labeled_over_cap and hold.labeled_bytes == 200
    hold, report = R.update_hold(data, [], now=NOW, cap_bytes=150, labeled_cap_bytes=200)
    assert set(hold.blobs) == {"l" * 64, "m" * 64, "r" * 64}  # only the sample went
    assert not report.labeled_over_cap and report.dropped == 1
    hold, report = R.update_hold(data, [], now=NOW, cap_bytes=0, labeled_cap_bytes=0)
    assert set(hold.blobs) == {"l" * 64, "m" * 64}  # labeled is never dropped
    assert report.labeled_over_cap


def test_an_old_hold_file_loses_its_small_entries(tmp_path: Path) -> None:
    """Hold files from before decision 0023 have `small` entries (tarballs of at most 64 KB):
    the small-tarball class keeps those blobs now, so they are dropped on read."""
    data = DataDir(tmp_path)
    blob(data, "a" * 64)
    blob(data, "b" * 64)
    path = R.hold_path(data)
    path.parent.mkdir(parents=True)
    old = {
        "schema_version": 1,
        "updated_at": NOW.isoformat(),
        "cap_bytes": R.HOLD_CAP_BYTES,
        "blobs": {
            "a" * 64: {**held("reported").model_dump(mode="json")},
            "b" * 64: {**held("reported").model_dump(mode="json"), "reason": "small"},
        },
    }
    path.write_text(json.dumps(old))
    hold = R.read_hold(data)
    assert hold is not None and set(hold.blobs) == {"a" * 64}
    hold, report = R.update_hold(data, [], now=NOW)
    assert set(hold.blobs) == {"a" * 64} and report.held == 1
    assert '"small"' not in path.read_text()


def test_empty_blob_counts_as_absent(tmp_path: Path) -> None:
    data = DataDir(tmp_path)
    blob(data, "e" * 64, size=0)
    hold, report = R.update_hold(data, [("e" * 64, held("sample"))], now=NOW)
    assert hold.blobs == {} and report.missing == 1
    assert R.held_digests(DataDir(tmp_path / "none"), NOW) == set()


def finished_run(data: DataDir) -> None:
    run_dir = write_live_run(
        data.root / "runs",
        RUN,
        [
            LiveVersion("tiny", tarball_size=1000, base_size=2000),
            LiveVersion("huge", tarball_size=10**6, reported=True, score=9),
        ],
    )
    (run_dir / "changes.jsonl").write_text("")
    Snapshot().save(run_dir / "snapshot.json")


def test_prune_keeps_held_blobs(tmp_path: Path) -> None:
    data = DataDir(tmp_path)
    finished_run(data)
    kept, gone = blob(data, "1" * 64), blob(data, "2" * 64)
    report = R.prune(
        data,
        now=REPORT_AS_OF + timedelta(days=3),
        policy=R.RetentionPolicy(packument_days=2),
        pinned_names=(),
        metadata_url=str,
        is_tarball=is_npm_tarball,
        is_archive=is_archive_url,
        held={"1" * 64},
    )
    assert report.runs_pruned == (RUN,) and report.blobs_held == 1
    assert kept.exists() and not gone.exists()
    assert report.kept["held"] == R.ClassBytes(blobs=1, bytes=10)
    assert report.freed["unreferenced"] == R.ClassBytes(blobs=1, bytes=10)


def test_live_requests_reported_sampled_and_labeled(tmp_path: Path) -> None:
    data = DataDir(tmp_path)
    finished_run(data)
    write_live_run(
        data.root / "runs",
        "20261030T010500Z-npm",
        [LiveVersion("next")],
        as_of=REPORT_AS_OF + timedelta(hours=4),
    )
    live = tmp_path / LIVE_DIR
    backfill(data.root / "runs", live)
    write_samples(data.root / "runs", live)
    requests = hold_requests(data.root, live)
    why = {(h.ref, h.reason) for _, h in requests}
    assert ("huge@1.0.1", "reported") in why and ("tiny@1.0.1", "sample") in why
    # The newest live report labels tiny malicious: held for good, even once pruned.
    report = LiveReport(
        dataset="live-x",
        dataset_sha256="0",
        as_of=NOW,
        headline_d=7,
        windows={},
        timing={},
        unfinished_runs=0,
        unfinished_changes=0,
        pending_runs=0,
        misses=(),
        malicious=("tiny@1.0.1",),
    )
    path = live_paths(live, "live-x")[0]
    path.parent.mkdir(parents=True)
    path.write_text(report.model_dump_json())
    line = LogLine(
        built_at=NOW,
        dataset="live-x",
        dataset_sha256="0",
        label_set="x",
        versions=1,
        malicious=1,
        reported_malicious=0,
        recall=0.0,
        precision=None,
        newly_labeled=1,
    )
    (live / "log.jsonl").write_text(line.model_dump_json() + "\n")
    (data.run_dir(RUN) / "retention.json").write_text("{}")
    labeled = [(s, h) for s, h in hold_requests(data.root, live) if h.reason == "labeled"]
    assert {h.ref for _, h in labeled} == {"tiny@1.0.1"} and all(
        h.until is None for _, h in labeled
    )
    assert not any(
        h.reason == "reported" and h.run_id == RUN for _, h in hold_requests(data.root, live)
    )
    path.write_text("not json")
    assert not any(h.reason == "labeled" for _, h in hold_requests(data.root, live))


def test_audited_versions_that_were_flagged_are_held_with_their_bases(tmp_path: Path) -> None:
    """W10: the funnel's audit catches (an audit draw carries a drop into Stage 4) that a
    stage flagged are held 30 days as `audit`, tarball and diff base; an audited version
    nothing flagged is not, nor is a flagged version no audit drew."""
    data = DataDir(tmp_path)
    audited = {
        "g1": "g1:drop:no-signal:low",
        "audited": ("triage",),
        "g2": "g2:pass:code-changed",
        "g3": "g3:pass:signal",
        "entered": "audit",
        "static": "no signal",
        "ast": "no signal",
        "tarball_size": 1000,
        "base_size": 2000,
    }
    write_live_run(
        data.root / "runs",
        RUN,
        [
            LiveVersion("caught", **{**audited, "static": "rules: static.network"}),  # type: ignore[arg-type]
            LiveVersion(
                "medium",
                **audited,  # type: ignore[arg-type]
                rules=(("code.x", Severity.MEDIUM),),
            ),
            LiveVersion("clean", **audited),  # type: ignore[arg-type]
            LiveVersion(
                "undrawn",
                g1="g1:drop:no-signal:low",
                static="rules: static.network",
                g2="g2:pass:signal",
                ast="no signal",
                g3="g3:pass:signal",
                tarball_size=1000,
            ),
        ],
        funnel="shadow",
    )
    live = tmp_path / LIVE_DIR
    backfill(data.root / "runs", live)
    (ledger,) = ledgers(live)
    assert {r.name for r in ledger.rows() if audit_catch(r)} == {"caught", "medium"}
    found = {(h.ref, h.reason, s) for s, h in hold_requests(data.root, live)}
    for name in ("caught", "medium"):
        version = LiveVersion(name)
        assert (f"{name}@1.0.1", "audit", sha(version.tarball_url)) in found
        assert (f"{name}@1.0.1", "audit", sha(version.base_url)) in found
    assert not any(ref.startswith(("clean@", "undrawn@")) for ref, _, _ in found)
    assert all(
        h.until == REPORT_AS_OF + timedelta(days=R.HOLD_DAYS)
        for _, h in hold_requests(data.root, live)
    )


def test_audit_pins_rank_between_reported_and_sampled(tmp_path: Path) -> None:
    data = DataDir(tmp_path)
    for key in "ras":
        blob(data, key * 64, size=100)
    pins: tuple[tuple[str, R.HoldReason], ...] = (
        ("r", "reported"),
        ("a", "audit"),
        ("s", "sample"),
    )
    requests = [(k * 64, held(r)) for k, r in pins]
    hold, _ = R.update_hold(data, requests, now=NOW, cap_bytes=200)
    assert set(hold.blobs) == {"r" * 64, "a" * 64}  # the sample goes first
    hold, _ = R.update_hold(data, [], now=NOW, cap_bytes=100)
    assert set(hold.blobs) == {"r" * 64}  # then the audit
    merged = R.update_hold(data, [("r" * 64, held("audit"))], now=NOW)[0].blobs["r" * 64]
    assert merged.reason == "reported"


def test_malicious_verdict_held_for_good_before_any_report(tmp_path: Path) -> None:
    """A reviewer's malicious verdict pins the version's tarball for good at once, without
    waiting for the daily live report to label it, even after its run is pruned; another
    verdict, or a later reopening, does not."""
    data = DataDir(tmp_path)
    finished_run(data)
    live = tmp_path / LIVE_DIR
    backfill(data.root / "runs", live)
    (data.run_dir(RUN) / "retention.json").write_text("{}")

    def verdict(name: str, verdict: str) -> None:
        append_verdict(
            data.root,
            VerdictRecord(
                ecosystem="npm",
                name=name,
                version="1.0.1",
                verdict=verdict,
                at=NOW,
                by="claude",
                run_id=RUN,
                rank=1,
                score=5.0,
                severity="medium",
            ),
        )

    assert not any(h.reason == "labeled" for _, h in hold_requests(data.root, live))
    verdict("tiny", "malicious")
    verdict("huge", "benign")
    labeled = [h for _, h in hold_requests(data.root, live) if h.reason == "labeled"]
    assert {h.ref for h in labeled} == {"tiny@1.0.1"} and all(h.until is None for h in labeled)
    verdict("tiny", "reopened")
    assert not any(h.reason == "labeled" for _, h in hold_requests(data.root, live))


def test_hold_now_falls_back(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    data = DataDir(tmp_path)
    finished_run(data)
    tiny = sha(LiveVersion("tiny").tarball_url)
    blob(data, tiny)
    monkeypatch.setattr(
        kitsunox.collect,
        "hold_requests",
        lambda *_: [(tiny, held("reported")), (sha("gone"), held("sample"))],
    )
    digests, summary = hold_now(data, NOW)
    assert digests == {tiny}
    assert summary.startswith("hold: 1 blobs") and "1 gone" in summary
    assert "labeled 0, 0.00 GB" in summary and "WARNING" not in summary

    def boom(*_: object, **__: object) -> None:
        raise OSError("disk")

    monkeypatch.setattr(kitsunox.collect, "update_hold", boom)
    digests, summary = hold_now(data, NOW)
    assert digests == {tiny} and "update FAILED" in summary
    R.hold_path(data).write_text("garbage")
    digests, summary = hold_now(data, NOW)
    assert digests == set() and "UNREADABLE" in summary


def test_cap_and_labeled_budget_are_logged(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    data = DataDir(tmp_path)
    finished_run(data)
    for key in "lrs":
        blob(data, key * 64, size=100)
    monkeypatch.setattr(
        kitsunox.collect,
        "hold_requests",
        lambda *_: [
            ("l" * 64, held("labeled", None)),
            ("r" * 64, held("reported")),
            ("s" * 64, held("sample")),
        ],
    )
    monkeypatch.setattr(
        kitsunox.collect,
        "update_hold",
        lambda d, r, *, now: R.update_hold(d, r, now=now, cap_bytes=150, labeled_cap_bytes=50),
    )
    digests, summary = hold_now(data, NOW)
    assert digests == {"l" * 64, "r" * 64}
    assert "1 dropped over the 0 GB cap" in summary
    assert "labeled 1, 0.00 GB" in summary
    assert "WARNING: labeled pins over their 0 GB budget (none dropped" in summary
