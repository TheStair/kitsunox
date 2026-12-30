import json
from compression import zstd
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from typer.testing import CliRunner

from conftest import REPORT_AS_OF, LiveVersion, TarEntry, make_tar_gz, write_live_run
from kitsunox.cli import app
from kitsunox.core.models import Severity
from kitsunox.core.run import DataDir
from kitsunox.evaluation import live as E
from kitsunox.evaluation.confirmations import Takedown, TakedownLog, takedowns_path
from kitsunox.evaluation.confirmed import (
    LabelText,
    PayloadQuote,
    append_quote,
    label_text_store,
    read_quotes,
)
from kitsunox.evaluation.intervals import wilson, zero_bound
from kitsunox.evaluation.labels import AffectedRange, LabelSet, MalwareLabel
from kitsunox.evaluation.ledger import backfill, ledgers
from kitsunox.reporting.verdicts import VerdictRecord, append_verdict

R1 = "20261029T210500Z-npm"
R2 = "20261029T220500Z-npm"
R3 = "20261029T230500Z-npm"
OLD_LABELS = datetime(2026, 10, 30, tzinfo=UTC)
LABELS_AT = datetime(2026, 11, 20, tzinfo=UTC)
PUBLISHED = REPORT_AS_OF - timedelta(minutes=30)
WINDOW = E.LiveWindow(
    name="A", start=datetime(2026, 10, 29, tzinfo=UTC), end=datetime(2026, 10, 30, tzinfo=UTC)
)


def label(record: str, *, published: datetime = PUBLISHED, **kw: object) -> MalwareLabel:
    return MalwareLabel.model_validate({"id": record, "published": published, **kw})


def save_labels(root: Path, fetched: datetime, labels: dict[str, tuple[MalwareLabel, ...]]) -> None:
    labelset = LabelSet(
        ecosystem="npm", source="t", fetched_at=fetched, source_sha256="0", labels=labels
    )
    path = root / "labels" / "npm" / f"{labelset.id}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(labelset.model_dump_json())


def verdict(root: Path, name: str, kind: str, at: datetime, version: str = "1.0.1") -> None:
    append_verdict(
        root,
        VerdictRecord.model_validate(
            {
                "ecosystem": "npm",
                "name": name,
                "version": version,
                "verdict": kind,
                "at": at,
                "by": "claude",
                "run_id": R1,
                "rank": 1,
                "score": 6.0,
                "severity": "high",
            }
        ),
    )


def reported(name: str, score: float = 7, **kw: object) -> LiveVersion:
    return LiveVersion(
        name,
        static="rules: static.network",
        score=score,
        reported=True,
        rules=(("static.network", Severity.MEDIUM),),
        tarball_size=100,
        **kw,  # type: ignore[arg-type]
    )


@pytest.fixture
def data(tmp_path: Path) -> Path:
    root = tmp_path / "data"
    runs = root / "runs"
    write_live_run(
        runs,
        R1,
        [
            reported("evil-a"),  # OSV, reported: TP
            LiveVersion("evil-b", previous=None, triage="new package"),  # FN
            reported("probe"),  # OSV but reviewed benign: FP (behaviour), TP (OSV)
            reported("verd-mal"),  # reviewed malicious only: TP
            reported("noise"),  # unreviewed: FP
            LiveVersion("quiet"),  # TN
            reported("unsure"),  # legacy inconclusive = unverified: excluded
            LiveVersion("taken"),  # takedown only: TN, FN with weak positives
            LiveVersion("proj"),  # projected: excluded
            LiveVersion("hold", version="0.0.1-security", publisher="npm"),  # placeholder
            LiveVersion("below", static="no signal", score=2, rules=(("npm.x", Severity.LOW),)),
            LiveVersion("nofiles", static="files unavailable: declared unpacked size 1 bytes"),
        ],
    )
    write_live_run(
        runs,
        R2,
        [
            LiveVersion("quiet"),  # seen in R1: counted once
            LiveVersion("late", published=REPORT_AS_OF - timedelta(hours=10)),  # catch-up
            LiveVersion("fresh", published=LABELS_AT - timedelta(days=1)),  # provisional
            LiveVersion("evil-c", published=REPORT_AS_OF - timedelta(hours=8)),  # catch-up FN
        ],
        as_of=REPORT_AS_OF + timedelta(hours=1),
        rules_hash="r2",
    )
    write_live_run(
        runs, R3, [LiveVersion("x")], as_of=REPORT_AS_OF + timedelta(hours=2), finished=False
    )
    save_labels(root, OLD_LABELS, {"evil-a": (label("MAL-1", versions=("1.0.1",)),)})
    save_labels(
        root,
        LABELS_AT,
        {
            "evil-a": (label("MAL-1", versions=("1.0.1",)),),
            "evil-b": (
                label(
                    "MAL-2",
                    published=PUBLISHED + timedelta(days=5),
                    ranges=(AffectedRange(introduced="0"),),
                ),
            ),
            "probe": (label("MAL-3", versions=("1.0.1",)),),
            "proj": (
                label(
                    "MAL-4",
                    published=PUBLISHED - timedelta(days=9),
                    ranges=(AffectedRange(introduced="0"),),
                ),
            ),
            "hold": (label("MAL-5", ranges=(AffectedRange(introduced="0"),)),),
            "evil-c": (label("MAL-6", versions=("1.0.1",)),),
        },
    )
    log = TakedownLog(
        ecosystem="npm",
        scanned_through=R2,
        takedowns=(
            Takedown(
                name="taken",
                version="0.0.1-security",
                published_at=PUBLISHED + timedelta(hours=3),
                run_id=R2,
            ),
            Takedown(
                name="evil-a",
                version="0.0.1-security",
                published_at=PUBLISHED + timedelta(hours=40),
                run_id=R2,
            ),
        ),
    )
    takedowns_path(root, "npm").parent.mkdir(parents=True)
    takedowns_path(root, "npm").write_text(log.model_dump_json())
    day = datetime(2026, 11, 1, tzinfo=UTC)
    verdict(root, "probe", "benign", day)
    verdict(root, "verd-mal", "malicious", day)
    verdict(root, "unsure", "inconclusive", day)
    verdict(root, "noise", "malicious", LABELS_AT + timedelta(days=1))  # after as_of: ignored
    return root


def build(data: Path) -> tuple[E.LiveReport, Path]:
    live = data.parent / "live"
    backfill(data / "runs", live)
    report, _, path = E.run_live_eval(
        E.LiveSources(data, live), built_at=LABELS_AT, windows=(WINDOW,)
    )
    return report, path


def test_matrices_follow_the_definitions(data: Path) -> None:
    report, _ = build(data)
    a = report.windows["A"]
    headline = a.matrices[E.HEADLINE]
    assert E.HEADLINE == "strict"  # decision 0031
    assert (headline.tp, headline.fp, headline.fn, headline.tn) == (2, 2, 1, 4)
    assert headline.fp_unreviewed == 1
    assert headline.excluded == {
        "placeholder": 1,
        "projected": 1,
        "provisional": 1,
        "unverified": 1,
    }
    best, worst = a.matrices["strict/best"], a.matrices["strict/worst"]
    assert (best.tp, best.fp) == (3, 2) and (worst.tp, worst.fp) == (2, 3)  # unsure, reported
    assert "unverified" not in best.excluded and "unverified" not in worst.excluded
    assert a.matrices["behaviour"] == headline  # no legacy unwanted verdict here
    assert a.matrices["behaviour/best"] == best and a.matrices["behaviour/worst"] == worst
    assert a.verdicts == {"malicious": 1, "benign": 1, "unverified": 1}
    assert a.unverified_reasons == {"none": 1}
    osv = a.matrices["osv"]
    assert (osv.tp, osv.fp, osv.fn) == (3, 2, 1)  # unsure: no verdict, no OSV record, benign
    only = a.matrices["osv-only"]
    assert (only.tp, only.fp, only.fn, only.tn) == (2, 3, 1, 4)  # verd-mal, unsure: benign
    weak = a.matrices["strict+takedowns"]
    assert (weak.fn, weak.tn) == (2, 3)
    assert a.matrices["strict/D3"].tn == 4
    assert a.matrices["strict/D14"].excluded["provisional"] == 1
    assert "behaviour+takedowns" not in a.matrices and "behaviour/D3" not in a.matrices
    assert a.versions == 13
    assert report.windows[E.CATCH_UP].matrices[E.HEADLINE].fn == 1
    assert report.malicious == ("evil-a@1.0.1", "evil-b@1.0.1", "verd-mal@1.0.1")
    assert [m.name for m in report.misses] == ["evil-b"]
    assert report.misses[0].cause == "unknown"  # Stage 2 never read it, nothing replayed
    assert (report.unfinished_runs, report.pending_runs) == (1, 0)
    assert a.recall_by_record.k == 1 and a.recall_by_record.n == 2
    assert a.late_labels == {"D3": 1, "D7": 0, "D14": 0}
    assert a.miss_causes == {"unknown": {"new": 1}}
    # A ledger from before the funnel: every version entered Stage 4, no gate stopped one.
    steps = a.funnel_malicious["all"]
    assert (steps["triaged"], steps["g3 passed"], steps["entered"], steps["reported"]) == (
        3,
        3,
        3,
        2,
    )
    assert a.gate_loss == {} and a.positives_by_exit["passed"].positives == 3
    assert a.reports_via == {"legacy": 5} and report.costs == {}
    assert a.rules_tp_fp["static.network"] == [2, 2]
    assert a.verdicts_after_confirmation == 1  # probe: reviewed after MAL-3 was public
    sets = a.rule_sets
    assert sets.stage4 == {"8/r1": 1, "8/r2": 1} and not sets.single_version
    assert sets.unrecorded_pipeline == 2
    timing = report.timing
    assert timing["capture -> OSV published"].n == 4
    assert timing["capture -> npm takedown"].n == 1


def test_dataset_records_inputs_and_is_reproducible(data: Path) -> None:
    path = build(data)[1]
    first = path.read_bytes()
    header, samples = E.read_live_dataset(path)
    assert header.inputs.label_set == "20261120T000000Z"
    assert list(header.inputs.label_history) == ["20261030T000000Z"]
    assert header.inputs.verdict_lines == 3 and header.inputs.verdict_lines_total == 4
    assert len(header.inputs.ledgers) == 2 and header.unfinished == {R3: 4812}
    by = {s.name: s for s in samples}
    assert by["evil-a"].osv_first_set == "20261030T000000Z"
    assert by["evil-b"].osv_first_set == "20261120T000000Z"
    assert by["evil-a"].takedown is not None and by["proj"].projected
    assert by["hold"].placeholder and by["probe"].confirmation_seen
    build(data)
    assert path.read_bytes() == first
    log = E.read_log(data.parent / "live" / "log.jsonl")
    assert len(log) == 1  # the same dataset is logged once
    assert log[0].malicious == 3 and log[0].newly_labeled == 3 and log[0].headline == "strict"
    assert (log[0].strict_malicious, log[0].strict_reported, log[0].unverified) == (3, 2, 1)


def test_newly_labeled_counts_against_the_previous_build(data: Path) -> None:
    build(data)
    verdict(data, "quiet", "malicious", LABELS_AT - timedelta(hours=1))
    build(data)
    log = E.read_log(data.parent / "live" / "log.jsonl")
    assert [x.newly_labeled for x in log] == [3, 1]


def test_markdown_escapes_and_covers_the_tables(data: Path) -> None:
    report, _ = build(data)
    md = E.render_live_markdown(report)
    assert "Malicious, strict truth (verdict wins; headline)" in md
    assert "Behaviour truth, legacy unwanted a positive (window B continuity)" in md
    assert "Strict truth, D = 3" in md and "Strict truth + takedowns" in md
    assert "Verdicts: 1 malicious, 1 benign, 1 unverified (unverified: none 1)." in md
    assert "Unwanted" not in md
    assert "| Why missed | New | Update |" in md
    assert "static.network" in md and "Single rule version: no" in md
    assert "capture -> OSV published" in md


def test_unfinished_runs_count_as_loss(data: Path) -> None:
    write_live_run(
        data / "runs",
        "20261119T230500Z-npm",
        [],
        as_of=LABELS_AT - timedelta(hours=1),
        finished=False,
    )
    write_live_run(
        data / "runs",
        "20261121T230500Z-npm",
        [],
        as_of=LABELS_AT + timedelta(hours=1),
        finished=False,
    )
    report, _ = build(data)
    assert (report.unfinished_runs, report.unfinished_changes) == (1, 4812)
    assert report.pending_runs == 1


def test_no_labels(tmp_path: Path) -> None:
    with pytest.raises(LookupError):
        E.build_live_dataset(E.LiveSources(tmp_path, tmp_path / "live"))


def test_missing_label_set_and_takedowns(data: Path) -> None:
    with pytest.raises(LookupError):
        E.build_live_dataset(E.LiveSources(data, data / "live"), label_set_id="nope")
    takedowns_path(data, "npm").unlink()
    (data / "runs" / "junk").mkdir()
    (data / "runs" / "junk" / "manifest.json").write_text("{}")
    report, _ = build(data)
    assert report.windows["A"].matrices["strict+takedowns"].fn == 1


def test_wilson_and_zero_bound() -> None:
    rate = wilson(34, 134)
    assert rate.low is not None and rate.high is not None
    assert (round(rate.low, 3), round(rate.high, 3)) == (0.188, 0.334)  # the proposal's numbers
    assert wilson(0, 0).value is None
    assert zero_bound(150) == pytest.approx(0.0198, abs=1e-4)
    assert zero_bound(0) is None


def test_stats_and_windows() -> None:
    t = E._stats([1.0, 2.0, 3.0, 10.0])
    assert (t.n, t.median_h, t.p75_h, t.max_h) == (4, 2.5, 3.0, 10.0)
    assert E._stats([]).median_h is None
    w = E.parse_window("B:2026-11-12:2026-11-19")
    assert w.contains(datetime(2026, 11, 18, 23, tzinfo=UTC))
    assert not w.contains(datetime(2026, 11, 19, tzinfo=UTC))


def test_truth_without_publish_time_is_provisional() -> None:
    sample = E.LiveSample(name="a", version="1", run_id=R1)
    assert E.truth(sample, "behaviour", settle_by=LABELS_AT) == "provisional"


def test_cli_eval_and_misses(data: Path) -> None:
    live = data.parent / "elsewhere"
    runner = CliRunner()
    args = ["--data-dir", str(data), "--live-dir", str(live)]
    empty = runner.invoke(app, ["live", "misses", *args])
    assert empty.exit_code == 2
    bad = runner.invoke(app, ["live", "eval", *args, "--window", "nonsense"])
    assert bad.exit_code == 2
    result = runner.invoke(app, ["live", "eval", *args, "--window", "A:2026-10-29:2026-10-30"])
    assert result.exit_code == 0, result.output
    assert "A         TP 2 FP 2 FN 1 TN 4" in result.output
    misses = runner.invoke(app, ["live", "misses", *args])
    assert misses.exit_code == 0 and "'evil-b'" in misses.output
    assert "1 missed" in misses.output
    nolabels = runner.invoke(app, ["live", "eval", *args, "--labels", "nope"])
    assert nolabels.exit_code == 2
    assert json.loads((live / "log.jsonl").read_text().splitlines()[0])["malicious"] == 3


def _seen(verdict: str | None, *, osv: bool = False, rank: int | None = 1) -> E.LiveSample:
    return E.LiveSample(
        name="a",
        version="1",
        run_id=R1,
        published_at=PUBLISHED,
        rank=rank,
        osv=("MAL-9",) if osv else (),
        verdict=verdict,
    )


@pytest.mark.parametrize(
    ("verdict", "osv", "cells"),
    [
        # verdict, OSV record -> behaviour, strict (the headline), OSV truth, OSV only
        ("malicious", False, ("M", "M", "M", "B")),
        # A legacy unwanted verdict (decision 0031): a positive only under behaviour truth.
        ("unwanted", False, ("M", "B", "B", "B")),
        ("unwanted", True, ("M", "B", "M", "M")),  # OSV doesn't override a reviewer's unwanted
        ("benign", True, ("B", "B", "M", "M")),
        ("unverified", False, ("unverified", "unverified", "B", "B")),
        ("unverified", True, ("unverified", "unverified", "M", "M")),  # OSV truth falls back
        ("inconclusive", True, ("unverified", "unverified", "M", "M")),  # an older dataset's
        (None, True, ("M", "M", "M", "M")),
    ],
)
def test_truth_per_verdict_category(verdict: str | None, osv: bool, cells: tuple[str, ...]) -> None:
    sample = _seen(verdict, osv=osv)
    modes: tuple[E.Truth, ...] = ("behaviour", "strict", "osv", "osv-only")
    assert tuple(E.truth(sample, m, settle_by=LABELS_AT) for m in modes) == cells


def test_unverified_bounds_put_the_pipeline_right_or_wrong() -> None:
    def cell(rank: int | None, bound: E.Bound, mode: E.Truth = "behaviour") -> str:
        sample = _seen("unverified", rank=rank)
        flagged = sample.reported
        return E.truth(sample, mode, settle_by=LABELS_AT, bound=bound, flagged=flagged)

    assert (cell(1, "best"), cell(1, "worst")) == ("M", "B")  # reported: TP or FP
    assert (cell(None, "best"), cell(None, "worst")) == ("B", "M")  # unreported: TN or FN
    assert cell(1, "best", "strict") == "M"
    assert E.truth(_seen("unverified"), "osv", settle_by=LABELS_AT, bound="worst") == "B"


def test_strict_headline_behaviour_and_bounds_add_up() -> None:
    """One version of each kind through `evaluate_live`: the strict headline counts a legacy
    unwanted verdict as a negative, behaviour truth (kept for window B) as a positive, and the
    bounds bracket every rate."""
    run = E.RunInfo(
        as_of=REPORT_AS_OF, window_hours=1, stage4_version=8, stage4_rules="r", pipeline=None
    )
    inputs = E.LiveInputs(
        label_set="x",
        label_set_sha256="0",
        label_history={},
        takedowns_sha256=None,
        takedowns_scanned_through=None,
        verdicts_sha256="0",
        verdict_lines=0,
        verdict_lines_total=0,
        ledgers={},
    )
    header = E.LiveDatasetHeader(
        name="t",
        ecosystem="npm",
        as_of=LABELS_AT,
        inputs=inputs,
        runs={R1: run},
        unfinished={},
        pending={},
        samples=6,
    )
    samples = [
        _seen("malicious").model_copy(update={"name": "m"}),
        _seen("unwanted").model_copy(update={"name": "u"}),
        _seen("benign").model_copy(update={"name": "b"}),
        _seen("unverified").model_copy(update={"name": "v1", "verdict_reason": "gone"}),
        _seen("unverified", rank=None).model_copy(
            update={"name": "v2", "verdict_reason": "binary"}
        ),
        _seen(None, rank=None).model_copy(update={"name": "q"}),
    ]
    report = E.evaluate_live(header, samples, dataset_sha256="0", windows=())
    window = report.windows[E.ALL]
    m = window.matrices

    def cells(key: str) -> tuple[int, int, int, int]:
        return (m[key].tp, m[key].fp, m[key].fn, m[key].tn)

    assert cells("behaviour") == (2, 1, 0, 1) and m["behaviour"].excluded == {"unverified": 2}
    assert cells("strict") == (1, 2, 0, 1)
    assert cells("behaviour/best") == (3, 1, 0, 2)  # v1 TP, v2 TN
    assert cells("behaviour/worst") == (2, 2, 1, 1)  # v1 FP, v2 FN
    assert cells("strict/best") == (2, 2, 0, 2) and cells("strict/worst") == (1, 3, 1, 1)
    for key in ("behaviour", "strict"):
        for rate in ("recall", "precision"):
            low = getattr(m[f"{key}/worst"], rate).value
            high = getattr(m[f"{key}/best"], rate).value
            assert low <= getattr(m[key], rate).value <= high
    # OSV truth falls back to a verdict as strict truth does: unwanted is not malware.
    assert m["osv"].excluded == {} and cells("osv") == (1, 3, 0, 2)  # unverified: no OSV, benign
    assert window.verdicts == {"malicious": 1, "benign": 2, "unverified": 2}
    assert window.unverified_reasons == {"gone": 1, "binary": 1}
    assert report.malicious == ("m@1",)  # the headline's positives
    assert [x.name for x in report.misses] == []
    md = E.render_live_markdown(report)
    assert "(unverified: gone 1, binary 1)" in md and "Malicious, worst case" in md


SELF = "npm.known-malware.self@1:high"
PREVIOUS = "npm.known-malware.previous@1:medium"


@pytest.mark.parametrize(
    ("rules", "score", "rank", "expected"),
    [
        ((SELF,), 5.0, 1, True),
        ((SELF, "npm.install-hook@3:low", "static.network@2:low"), 7.0, 1, True),
        ((SELF, "code.capability-gained@2:medium"), 8.0, 1, True),  # WEAK_ALONE: not alone
        ((SELF, "code.capability-gained@2:medium", "static.network@2:low"), 11.0, 1, False),
        ((SELF, "npm.install-script-code@4:medium"), 8.0, 1, False),  # reported anyway
        ((SELF, "code.capability-gained@2:high"), 9.0, 1, False),  # HIGH: severe even if weak
        (("npm.install-script-code@4:medium",), 3.0, 1, False),  # not the rule
        ((SELF,), 5.0, None, False),  # not reported
        # decision 0049: the release after a named one reads OSV too
        ((PREVIOUS,), 3.0, 1, True),
        ((PREVIOUS, "static.network@2:low"), 5.0, 1, True),
        ((PREVIOUS, "static.html-redirector@8:medium"), 6.0, 1, False),
        (("npm.known-malware.previous@1:info",), 0.0, 1, False),
    ],
)
def test_self_known_only(
    rules: tuple[str, ...], score: float, rank: int | None, expected: bool
) -> None:
    sample = E.LiveSample(name="a", version="1", run_id=R1, rules=rules, score=score, rank=rank)
    assert sample.self_known_only is expected


def test_self_known_reports_count_only_where_a_verdict_decides() -> None:
    """Round 12 P: a version reported only because its own OSV record covers it is not flagged
    where OSV decides the truth (the OSV matrices, and behaviour truth without a verdict), so
    the OSV labels don't grade themselves; a reviewer verdict counts it normally."""
    run = E.RunInfo(
        as_of=REPORT_AS_OF, window_hours=1, stage4_version=28, stage4_rules="r", pipeline=None
    )
    inputs = E.LiveInputs(
        label_set="x",
        label_set_sha256="0",
        label_history={},
        takedowns_sha256=None,
        takedowns_scanned_through=None,
        verdicts_sha256="0",
        verdict_lines=0,
        verdict_lines_total=0,
        ledgers={},
    )
    header = E.LiveDatasetHeader(
        name="t",
        ecosystem="npm",
        as_of=LABELS_AT,
        inputs=inputs,
        runs={R1: run},
        unfinished={},
        pending={},
        samples=5,
    )
    only = {"rules": (SELF,), "score": 5.0}
    samples = [
        _seen(None, osv=True).model_copy(update={"name": "osv-only", **only}),
        _seen("malicious", osv=True).model_copy(update={"name": "mal", **only}),
        _seen("benign", osv=True).model_copy(update={"name": "ben", **only}),
        _seen("unverified", osv=True).model_copy(update={"name": "unv", **only}),
        # Reported by another rule too: flagged everywhere.
        _seen(None, osv=True).model_copy(
            update={"name": "both", "rules": (SELF, "npm.install-script-code@4:medium")}
        ),
    ]
    report = E.evaluate_live(header, samples, dataset_sha256="0", windows=())
    m = report.windows[E.ALL].matrices

    def cells(key: str) -> tuple[int, int, int, int]:
        return (m[key].tp, m[key].fp, m[key].fn, m[key].tn)

    # strict: osv-only FN (OSV decides), mal TP, ben FP, unv left out, both TP
    assert cells("strict") == (2, 1, 1, 0) and m["strict"].excluded == {"unverified": 1}
    assert cells("behaviour") == cells("strict")  # no legacy unwanted verdict here
    # the bounds put `unv` back by what the pipeline decided (flagged)
    assert cells("strict/best") == (3, 1, 1, 0) and cells("strict/worst") == (2, 2, 1, 0)
    # OSV truth: every version is labelled, and only `both` counts as flagged
    assert cells("osv") == (1, 0, 4, 0) and cells("osv-only") == (1, 0, 4, 0)
    assert report.windows[E.ALL].by_shape["A"].tp == 2
    assert report.windows[E.ALL].self_known_only == 4
    assert "own OSV record (flagged only where a verdict decides): 4." in (
        E.render_live_markdown(report)
    )
    # The missed list has what the matrix counts as missed, though it was in the review queue.
    assert [m.name for m in report.misses] == ["osv-only"]


SHADOW = "20261029T210500Z-npm"


def shadow_versions() -> list[LiveVersion]:
    """A shadow run (decision 0030): each version with the gates' codes Stages 1-4 recorded."""
    read = {"static": "no signal", "ast": "no signal"}
    return [
        LiveVersion(
            "passed",
            g1="g1:pass:new",
            static="rules: static.network",
            g2="g2:pass:signal",
            ast="rules: code.x",
            g3="g3:pass:signal",
            entered="gates",
            reported=True,
            via="funnel",
            score=9,
            rules=(("static.network", Severity.MEDIUM),),
        ),
        # Reported, but enforce mode drops it at gate 2: a gate-caused miss.
        LiveVersion(
            "g2drop",
            g1="g1:pass:small",
            g2="g2:drop:no-code-change:low",
            g3="g3:drop:below-gate:low",
            reported=True,
            via="audit",
            score=6,
            **read,  # type: ignore[arg-type]
        ),
        LiveVersion("dropped", g1="g1:drop:no-signal:clean"),  # never read: unknown
        LiveVersion(
            "nofiles",
            g1="g1:pass:grown",
            static="files unavailable: x",
            g2="g2:exit:no-files:fetch-failed",
            ast="files unavailable: x",
            g3="g3:drop:no-finding",
        ),
        LiveVersion(
            "readclean",
            g1="g1:pass:small",
            g2="g2:pass:code-changed",
            g3="g3:drop:no-finding",
            **read,  # type: ignore[arg-type]
        ),
        LiveVersion(
            "follow",
            g1="g1:drop:no-signal:clean",
            entered="follow-on",
            reported=True,
            via="follow-on",
            score=6,
        ),
        LiveVersion(
            "audited",
            g1="g1:drop:no-signal:low",
            audited=("triage",),
            g2="g2:pass:code-changed",
            g3="g3:pass:signal",
            entered="audit",
            reported=True,
            via="audit",
            score=7,
            **read,  # type: ignore[arg-type]
        ),
    ]


def test_the_parts_of_a_run_cover_its_feed_hours_once(tmp_path: Path) -> None:
    """They share its window (decision 0054): counted once a part, the cost per feed-hour came out
    as many times too low as there were parts."""
    root, live = tmp_path / "data", tmp_path / "live"
    parts = ("20261029T210501Z-npm", "20261029T210502Z-npm", "20261029T210503Z-npm")
    for index, part in enumerate(parts):
        versions = [LiveVersion(f"kx-{index}", g1="g1:drop:no-signal:clean")]
        window = timedelta(hours=6)
        write_live_run(root / "runs", part, versions, funnel="shadow", window=window)
    save_labels(root, LABELS_AT, {})
    backfill(root / "runs", live)
    report, _, _ = E.run_live_eval(E.LiveSources(root, live), built_at=LABELS_AT, windows=())
    assert report.feed_hours == {parts[0]: 6.0, parts[1]: 0.0, parts[2]: 0.0}
    assert "| per feed-hour | 6 | 0.5 |" in E.render_live_markdown(report)


def test_shadow_run_measures_each_gate_exactly(tmp_path: Path) -> None:
    """In shadow mode every drop is still carried on, so each gate's loss is exact: the
    reports enforce mode would reach only via an audit (`via` audit). The headline counts the
    funnel's and follow-on's reports, `operated` every report."""
    root = tmp_path / "data"
    write_live_run(root / "runs", SHADOW, shadow_versions(), funnel="shadow")
    positives = ("passed", "g2drop", "dropped", "nofiles", "readclean")
    save_labels(root, LABELS_AT, {n: (label(f"MAL-{n}", versions=("1.0.1",)),) for n in positives})
    live = tmp_path / "live"
    backfill(root / "runs", live)
    report, _, _ = E.run_live_eval(E.LiveSources(root, live), built_at=LABELS_AT, windows=())
    assert set(report.windows) == {E.FUNNEL_WINDOW, E.ALL, E.CATCH_UP}
    window = report.windows[E.FUNNEL_WINDOW]
    assert window.start == REPORT_AS_OF and window.versions == 7
    m = window.matrices
    assert (m[E.HEADLINE].tp, m[E.HEADLINE].fn, m[E.HEADLINE].fp) == (1, 4, 1)  # follow
    assert (m["operated"].tp, m["operated"].fn, m["operated"].fp) == (2, 3, 2)  # + audits
    assert window.miss_causes == {
        "gate-caused": {"update": 1},
        "rule-caused": {"update": 1},
        "operational": {"update": 1},
        "unknown": {"update": 1},
    }
    causes = {miss.name: (miss.cause, miss.exit) for miss in report.misses}
    assert causes == {
        "g2drop": ("gate-caused", "g2"),
        "readclean": ("rule-caused", "g3"),
        "nofiles": ("operational", "no-files"),
        "dropped": ("unknown", "g1"),
    }
    loss = window.gate_loss
    assert list(loss) == ["g1", "g2", "g3", "no-files"]
    g1, g2 = loss["g1"], loss["g2"]
    assert (g1.dropped, g1.reports, g1.drawn, g1.exact, g1.estimate, g1.upper) == (
        3,
        1,
        1,
        1,
        1.0,
        1.0,
    )
    assert (g2.dropped, g2.reports, g2.drawn, g2.estimate, g2.variance) == (1, 1, 0, 1.0, 0.0)
    assert loss["g3"].reports == 0 and loss["no-files"].dropped == 1
    assert not g1.strata and not g2.strata  # nothing sampled: shadow analyses every drop
    census = {k: (c.positives, c.reported, c.operated) for k, c in window.positives_by_exit.items()}
    assert census == {
        "g1": (1, 0, 0),
        "g2": (1, 0, 1),
        "g3": (1, 0, 0),
        "no-files": (1, 0, 0),
        "passed": (1, 1, 1),
    }
    assert window.reports_via == {"audit": 2, "follow-on": 1, "funnel": 1}
    steps = window.funnel_malicious["all"]
    assert (steps["g1 passed"], steps["g2 passed"], steps["g3 passed"]) == (4, 2, 1)
    assert (steps["entered"], steps["reported"], steps["operated"]) == (1, 1, 2)
    cost = report.costs[SHADOW]
    assert (cost.triaged, cost.stage2, cost.stage4, cost.audits) == (7, 5, 2, 1)
    assert report.feed_hours == {SHADOW: 1.0}
    md = E.render_live_markdown(report)
    assert "| Gate | Dropped | Reports lost (via audit)" in md
    assert "| g2 | 1 | 1 | 0 | 1 | 1.0 | 0.0 | 1.0 | 25.00% |" in md
    assert "Labelled positives by exit" in md and "## What enforce mode would cost" in md
    assert "| per feed-hour | 1 | 7.0 |" in md
    assert "Reports by how enforce mode reaches them: audit 2, follow-on 1, funnel 1." in md


def _dropped(n: int, stratum: str, **kw: object) -> list[E.LiveSample]:
    gate, _, rest = stratum.partition(":")
    code = {"g1": "no-signal", "g2": "no-code-change", "g3": "below-gate"}[gate]
    return [
        E.LiveSample.model_validate(
            {
                "name": f"{stratum}-{i}",
                "version": "1",
                "run_id": R1,
                "exit": gate,
                "exit_code": code,
                "stratum": rest,
                **kw,
            }
        )
        for i in range(n)
    ]


def _enforce(samples: list[E.LiveSample], funnel: str = "enforce") -> E.WindowReport:
    return _evaluate(samples, funnel).windows[E.ALL]


def _evaluate(
    samples: list[E.LiveSample], funnel: str = "enforce", text: str | None = None
) -> E.LiveReport:
    run = E.RunInfo(
        as_of=REPORT_AS_OF,
        window_hours=1,
        stage4_version=31,
        stage4_rules="r",
        pipeline=None,
        funnel=funnel,
    )
    inputs = E.LiveInputs(
        label_set="x",
        label_set_sha256="0",
        label_history={},
        takedowns_sha256=None,
        takedowns_scanned_through=None,
        verdicts_sha256="0",
        verdict_lines=0,
        verdict_lines_total=0,
        ledgers={},
        osv_text=text,
    )
    header = E.LiveDatasetHeader(
        name="t",
        ecosystem="npm",
        as_of=LABELS_AT,
        inputs=inputs,
        runs={R1: run},
        unfinished={},
        pending={},
        samples=len(samples),
    )
    return E.evaluate_live(header, samples, dataset_sha256="0", windows=())


def test_a_report_resting_on_a_shadow_only_comparison_is_a_loss_in_its_own_row() -> None:
    """Shadow mode compares versions enforce mode would not (`would_compare` False); a report
    that rests on such a comparison is `via` audit with no gate exit. The loss table counts
    it under `compare`, so no loss falls outside the table."""
    base = {"version": "1", "run_id": R1, "entered": "gates"}
    rows: list[dict[str, object]] = [
        {"name": "lost", "compare": "ok", "rank": 1, "via": "audit"},
        {"name": "quiet", "compare": "ok"},
        {"name": "kept", "compare": "ok", "would_compare": True, "rank": 2, "via": "funnel"},
        {"name": "plain"},
    ]
    samples = [E.LiveSample.model_validate(base | row) for row in rows]
    window = _enforce(samples, "shadow")
    row = window.gate_loss[E.COMPARE_LOSS]
    assert (row.dropped, row.reports, row.exact, row.estimate) == (2, 1, 1, 1.0)
    assert list(window.gate_loss) == [E.COMPARE_LOSS]


def test_an_enforce_gate3_drop_stage4_never_read_is_not_rule_caused() -> None:
    """In enforce mode Stage 4 only writes a gate-3 drop through: the ledger shows Stages 2-3
    read it, but Stage 4's rules never ran, so its miss is `unknown` until a replay settles
    it. In shadow mode Stage 4 read it, so it is rule-caused."""
    labelled = {"osv": ("MAL-x",), "published_at": PUBLISHED, "osv_published": PUBLISHED}
    sample = E.LiveSample.model_validate(
        {
            "name": "g3drop",
            "version": "1",
            "run_id": R1,
            "exit": "g3",
            "exit_code": "below-gate",
            "stratum": "low",
            "s2": "clear",
            "s3": "clear",
            **labelled,
        }
    )
    causes = {
        mode: {m.name: m.cause for m in _evaluate([sample], mode).misses}
        for mode in ("enforce", "shadow")
    }
    assert causes == {"enforce": {"g3drop": "unknown"}, "shadow": {"g3drop": "rule-caused"}}
    replayed = sample.model_copy(update={"replay": "reported"})
    assert {m.cause for m in _evaluate([replayed]).misses} == {"gate-caused"}


def test_a_replay_settles_a_gate1_miss(tmp_path: Path) -> None:
    """W10: gate 1's drop that no stage read is `unknown` until `kitsunox funnel replay` runs
    the full analysis on its kept tarball; the recorded replay settles it, and the dataset
    names the replays file it read."""
    from kitsunox.evaluation.replay import ReplayRecord, record_replay

    root = tmp_path / "data"
    write_live_run(root / "runs", SHADOW, shadow_versions(), funnel="shadow")
    save_labels(root, LABELS_AT, {"dropped": (label("MAL-d", versions=("1.0.1",)),)})
    live = tmp_path / "live"
    backfill(root / "runs", live)
    sources = E.LiveSources(root, live)
    report, _, _ = E.run_live_eval(sources, built_at=LABELS_AT, windows=())
    assert {m.name: m.cause for m in report.misses} == {"dropped": "unknown"}
    replayed = ReplayRecord(
        run_id="another-run",  # the same release replayed from an overlapping run
        name="dropped",
        version="1.0.1",
        outcome="reported",
        score=9.0,
        pipeline={},
    )
    record_replay(live, replayed)
    report, _, _ = E.run_live_eval(sources, built_at=LABELS_AT, windows=())
    assert {m.name: m.cause for m in report.misses} == {"dropped": "gate-caused"}
    assert report.windows[E.FUNNEL_WINDOW].miss_causes == {"gate-caused": {"update": 1}}
    header, samples = E.read_live_dataset(E.build_live_dataset(sources)[1])
    assert header.inputs.replays_sha256 is not None
    assert {s.name: s.replay for s in samples if s.replay} == {"dropped": "reported"}


def test_enforce_loss_is_a_horvitz_thompson_estimate() -> None:
    """Enforce mode analyses only the audited drops: each reported one stands for 1/pi
    versions (variance y (1 - pi) / pi^2), bounded per stratum by Wilson (or the exact zero
    bound) times the stratum's drops, and summed."""
    audit = {"entered": "audit", "audit_pi": 0.05, "audit_selected": True}
    low = [
        *_dropped(95, "g1:low", audit_pi=0.05),
        *_dropped(4, "g1:low", **audit),
        *_dropped(1, "g1:low", rank=1, via="audit", **audit),
    ]
    low = [s.model_copy(update={"name": f"low-{i}"}) for i, s in enumerate(low)]
    clean2 = [
        *_dropped(18, "g2:clean", audit_pi=0.01),
        *_dropped(2, "g2:clean", entered="audit", audit_pi=0.01, audit_selected=True),
    ]
    clean2 = [s.model_copy(update={"name": f"clean2-{i}"}) for i, s in enumerate(clean2)]
    other = _dropped(1, "g1:low", entered="git-dependency", rank=2, via="funnel")
    other = [other[0].model_copy(update={"name": "gitdep"})]
    window = _enforce([*low, *clean2, *other])
    g1, g2 = window.gate_loss["g1"], window.gate_loss["g2"]
    assert (g1.dropped, g1.reports, g1.exact) == (101, 1, 0)
    assert g1.estimate == pytest.approx(20.0)  # 1 / 0.05
    assert g1.variance == pytest.approx(0.95 / 0.05**2)  # 380
    wilson_high = wilson(1, 5).high
    assert wilson_high is not None
    assert g1.strata["g1:low"] == E.StratumLoss(
        population=100, audited=5, reports=1, upper=100 * wilson_high
    )  # the git dependency entered anyway: not at risk
    assert g1.upper == pytest.approx(100 * wilson_high)
    two = zero_bound(2)
    assert two is not None
    assert (g2.estimate, g2.variance) == (0.0, 0.0)
    assert g2.upper == pytest.approx(20 * two)
    # A stratum with drops and no audit leaves the bound open.
    unaudited = _enforce([*low, *_dropped(40, "g1:clean", audit_pi=0.005)])
    assert unaudited.gate_loss["g1"].strata["g1:clean"].upper is None
    assert unaudited.gate_loss["g1"].upper is None
    assert unaudited.gate_loss["g1"].estimate == pytest.approx(20.0)


def test_funnel_window_and_old_ledgers() -> None:
    run = E.RunInfo(
        as_of=datetime(2026, 12, 18, 5, tzinfo=UTC),
        window_hours=1,
        stage4_version=31,
        stage4_rules="r",
        pipeline=None,
        funnel="shadow",
    )
    old = run.model_copy(update={"as_of": datetime(2026, 12, 17, 5, tzinfo=UTC), "funnel": None})
    header = E.LiveDatasetHeader.model_validate(
        {
            "name": "t",
            "ecosystem": "npm",
            "as_of": LABELS_AT,
            "inputs": {
                "label_set": "x",
                "label_set_sha256": "0",
                "label_history": {},
                "takedowns_sha256": None,
                "takedowns_scanned_through": None,
                "verdicts_sha256": "0",
                "verdict_lines": 0,
                "verdict_lines_total": 0,
                "ledgers": {},
            },
            "runs": {"a": old, "b": run},
            "unfinished": {},
            "pending": {},
            "samples": 0,
        }
    )
    window = E.funnel_window(header)
    assert window is not None and window.name == "funnel"
    assert (window.start, window.end) == (run.as_of, datetime(2026, 12, 19, tzinfo=UTC))
    assert not window.contains(old.as_of)
    assert E.funnel_window(header.model_copy(update={"runs": {"a": old}})) is None


# --- widened records and the second recall (decision 0050) ------------------------------------

EVERY = (AffectedRange(introduced="0"),)
OUT = REPORT_AS_OF - timedelta(hours=1)  # when the releases below were published
HOUR = timedelta(hours=1)


def widening(tmp_path: Path, sets: list[tuple[datetime, MalwareLabel | None]]) -> E.LiveSample:
    """The one release `w@1.0.1`, evaluated with the last of `sets`."""
    root = tmp_path / "data"
    write_live_run(root / "runs", R1, [LiveVersion("w", published=OUT)])
    for fetched, record in sets:
        save_labels(root, fetched, {} if record is None else {"w": (record,)})
    live = tmp_path / "live"
    backfill(root / "runs", live)
    _, path, _ = E.build_live_dataset(E.LiveSources(root, live))
    (sample,) = E.read_live_dataset(path)[1]
    return sample


def test_a_record_widened_after_the_release_counts(tmp_path: Path) -> None:
    listed = label("MAL-1", published=OUT - 90 * HOUR, versions=("1.0.0",))
    wide = label("MAL-1", published=OUT - 90 * HOUR, versions=("1.0.0",), ranges=EVERY)
    sample = widening(
        tmp_path,
        [
            (OUT - 24 * HOUR, listed),
            (OUT + 2 * HOUR, listed),
            (OUT + 24 * HOUR, wide),
            (LABELS_AT, wide),
        ],
    )
    assert sample.osv == ("MAL-1",) and not sample.projected
    assert sample.osv_widened == sample.osv_published == OUT + 2 * HOUR
    assert sample.osv_first_set == f"{OUT + 24 * HOUR:%Y%m%dT%H%M%SZ}"
    assert E.truth(sample, "strict", settle_by=LABELS_AT) == "M"


def test_a_widening_first_seen_in_the_chosen_set_counts(tmp_path: Path) -> None:
    listed = label("MAL-1", published=OUT - 90 * HOUR, versions=("1.0.0",))
    wide = label("MAL-1", published=OUT - 90 * HOUR, ranges=EVERY)
    sample = widening(tmp_path, [(OUT, listed), (LABELS_AT, wide)])  # out by that very set
    assert sample.osv_widened == OUT
    assert sample.osv_first_set == f"{LABELS_AT:%Y%m%dT%H%M%SZ}"


@pytest.mark.parametrize(
    "case",
    ["in the gap", "always wide", "record not exported yet", "wide, narrowed, wide", "one set"],
)
def test_a_projection_stays_one(tmp_path: Path, case: str) -> None:
    listed = label("MAL-1", published=OUT - 90 * HOUR, versions=("1.0.0",))
    wide = label("MAL-1", published=OUT - 90 * HOUR, ranges=EVERY)
    sets: dict[str, list[tuple[datetime, MalwareLabel | None]]] = {
        # The next set came after the release, but the widening may have come before it.
        "in the gap": [(OUT - HOUR, listed), (OUT + 24 * HOUR, wide)],
        "always wide": [(OUT - 48 * HOUR, wide), (OUT + 24 * HOUR, wide)],
        # OSV dates the record before the release; that our set lacked it proves no widening.
        "record not exported yet": [(OUT + HOUR, None), (OUT + 24 * HOUR, wide)],
        "wide, narrowed, wide": [
            (OUT - 24 * HOUR, wide),
            (OUT + 2 * HOUR, listed),
            (OUT + 24 * HOUR, wide),
        ],
        "one set": [],
    }
    sample = widening(tmp_path, [*sets[case], (LABELS_AT, wide)])
    assert sample.osv == () and sample.projected and sample.osv_widened is None
    assert sample.osv_first_set is None
    assert E.truth(sample, "strict", settle_by=LABELS_AT) == "projected"


def test_a_widened_placeholder_stays_out() -> None:
    sample = E.LiveSample(
        name="w", version="0.0.1-security", run_id=R1, placeholder=True, osv=("MAL-1",)
    )
    assert E.truth(sample, "strict", settle_by=LABELS_AT) == "placeholder"


def keep_text(data: Path, *described: str) -> None:
    ident = f"{LABELS_AT:%Y%m%dT%H%M%SZ}"
    text = LabelText(ecosystem="npm", label_set=ident, source_sha256="0", described=described)
    label_text_store(DataDir(data)).save("npm", ident, text)


def test_second_recall_leaves_the_headline_alone(data: Path) -> None:
    before, _ = build(data)
    assert before.windows[E.ALL].described is None and before.unresolved == ()
    assert "describe a behaviour: not measured" in E.render_live_markdown(before)

    keep_text(data, "MAL-1", "MAL-6")  # not MAL-2, the missed evil-b's
    report, _ = build(data)
    a = report.windows[E.ALL]
    assert a.matrices == before.windows[E.ALL].matrices
    assert a.recall_by_record == before.windows[E.ALL].recall_by_record
    headline = a.matrices[E.HEADLINE]
    assert a.described is not None
    d = a.described
    assert (d.by_version.k, d.by_version.n) == (1, 1)  # evil-a
    assert (d.by_record.k, d.by_record.n) == (1, 1)
    assert (d.unresolved_by_version.k, d.unresolved_by_version.n) == (1, 2)
    assert (d.lowest.k, d.lowest.n) == (1, 2)
    # Confirmed and unresolved together are the headline, release for release.
    assert d.by_version.k + d.unresolved_by_version.k == headline.tp
    assert d.by_version.n + d.unresolved_by_version.n == headline.tp + headline.fn
    # A reported release (a `malicious` verdict quotes nothing) is unresolved like a missed one.
    assert [(u.name, u.reported, u.why) for u in report.unresolved] == [
        ("evil-b", False, "standard text"),
        ("verd-mal", True, "verdict only"),
    ]
    md = E.render_live_markdown(report)
    assert md.index("Headline: every labelled release** | 2/3") < md.index("| On records that")
    plain = md.replace("\\", "")  # package text is escaped
    assert "| evil-b | 1.0.1 | no | standard text | not captured | MAL-2 |" in plain
    assert "| verd-mal | 1.0.1 | yes | verdict only | captured | - |" in plain


def test_a_reviewers_quote_confirms_only_that_tarball(data: Path) -> None:
    keep_text(data)
    row = next(r for r in ledgers(_ledgers(data))[0].rows() if r.name == "evil-a")
    assert row.tarball is not None
    quote = PayloadQuote(
        ecosystem="npm",
        name="evil-a",
        version="1.0.1",
        run_id=R1,
        tarball="f" * 64,
        file="index.js",
        line=1,
        quote="inert words",
        by="claude",
        at=LABELS_AT - timedelta(days=1),
    )
    live = data.parent / "live"
    append_quote(live, quote)
    other = build(data)[0].windows[E.ALL].described
    assert other is not None and other.confirmed_by == {}
    append_quote(live, quote.model_copy(update={"tarball": row.tarball}))
    report, _ = build(data)
    described = report.windows[E.ALL].described
    assert described is not None and described.confirmed_by == {"reviewer": (1, 0)}
    assert described.by_record.n == described.by_version.n == 0  # OSV's text describes nothing
    # evil-b was missed and never stored, so nobody can quote it: a miss beside the quotes
    assert described.uncaptured == (0, 1) and described.with_quotes is not None
    assert (described.with_quotes.k, described.with_quotes.n) == (1, 2)
    assert "the 1 unresolved misses that were never stored" in E.render_live_markdown(report)


def _ledgers(data: Path) -> Path:
    live = data.parent / "live"
    backfill(data / "runs", live)
    return live


def test_osvs_own_rule_is_no_catch_by_record_either() -> None:
    known = _seen(None, osv=True).model_copy(update={"rules": (SELF,), "score": 5.0})
    a = _evaluate([known]).windows[E.ALL]
    assert (a.matrices[E.HEADLINE].fn, a.recall_by_record.k, a.recall_by_record.n) == (1, 0, 1)


def test_osvs_own_rule_is_no_catch_by_account_or_in_the_missed_list() -> None:
    known = _seen(None, osv=True).model_copy(update={"rules": (PREVIOUS,), "score": 3.0})
    known = known.model_copy(update={"publisher": "mallory", "s2": "flagged", "s3": "clear"})
    report = _evaluate([known], funnel="shadow")
    a = report.windows[E.ALL]
    assert (a.recall_by_account.k, a.recall_by_account.n, a.self_known_only) == (0, 1, 1)
    assert a.miss_causes == {"rule-caused": {"update": 1}}
    assert [(m.name, m.cause) for m in report.misses] == [("a", "rule-caused")]
    assert [c.reported for c in a.positives_by_exit.values()] == [0]


def test_the_largest_campaign_is_taken_out_beside_the_recall() -> None:
    def one(name: str, publisher: str | None, record: str, *, caught: bool) -> E.LiveSample:
        return _seen(None, osv=True, rank=1 if caught else None).model_copy(
            update={"name": name, "publisher": publisher, "osv": (record,),
                    "osv_described": (record,)}
        )  # fmt: skip

    series = [one(f"s{i}", f"kxf9d6{'abcd'[i % 4]}", f"MAL-{i}", caught=True) for i in range(8)]
    rest = [
        one("p", "GitHub Actions", "MAL-20", caught=False),
        one("q", "GitHub Actions", "MAL-21", caught=True),
        one("r", None, "MAL-22", caught=False),
    ]
    a = _evaluate([*series, *rest], text="sync").windows[E.ALL]
    assert a.described is not None and a.described.largest is not None
    largest = a.described.largest
    assert (largest.name, largest.accounts, largest.described.n) == ("kxf9d6", 4, 8)
    assert (a.described.by_record.k, a.described.by_record.n) == (9, 11)
    assert (largest.described_by_record.k, largest.described_by_record.n) == (1, 3)
    assert (largest.described_by_version.k, largest.described_by_version.n) == (1, 3)
    assert (largest.headline_by_version.k, largest.headline_by_record.n) == (1, 3)
    assert (a.described.by_account.k, a.described.by_account.n) == (5, 6)
    # nothing to take out when every campaign has one record
    b = _evaluate(rest, text="sync").windows[E.ALL].described
    assert b is not None and b.largest is None


@pytest.mark.parametrize(
    ("publisher", "campaign"),
    [("tpflagf9d6a", "tpflagf9d6"), ("Acme12", "acme"), ("jonas", "jonas"), ("123", "123"),
     ("GitHub Actions", "a"), (None, "a")],
)  # fmt: skip
def test_campaign_of(publisher: str | None, campaign: str) -> None:
    sample = _seen(None).model_copy(update={"publisher": publisher})
    assert E.campaign_of(sample) == campaign


def test_cli_quote_and_raw_records(data: Path, tmp_path: Path) -> None:
    live = _ledgers(data)
    tgz = make_tar_gz([TarEntry("package/index.js", b"one\nconst p = 'inert words';\n")])
    sha = DataDir(data).blobs.put(tgz)
    records = tmp_path / "osv"
    records.mkdir()
    runner = CliRunner()
    where = ["--data-dir", str(data), "--live-dir", str(live)]
    ask = ["live", "quote", R1, "evil-a", "1.0.1", "index.js"]
    gone = runner.invoke(app, [*ask, "2", "inert words", *where])
    assert gone.exit_code == 2 and "no stored tarball" in gone.output
    # The fixture's tarball digest is its URL's: point the ledger at the real one.
    ledger = live / "ledger" / f"{R1}.jsonl.zst"
    raw = zstd.decompress(ledger.read_bytes()).decode()
    row = next(r for r in ledgers(live)[0].rows() if r.name == "evil-a")
    ledger.write_bytes(zstd.compress(raw.replace(str(row.tarball), sha).encode()))
    wrong = runner.invoke(app, [*ask, "1", "inert words", *where])
    assert wrong.exit_code == 2 and "have that text" in wrong.output
    bad = runner.invoke(app, [*ask, "2", "inert words", "--by", "A B", *where])
    assert bad.exit_code == 2
    good = runner.invoke(app, [*ask, "2", "inert words", "--by", "claude", *where])
    assert good.exit_code == 0 and "line 2 quoted (by claude" in good.output
    now = datetime.now(UTC) + HOUR
    assert read_quotes(live, "npm", now)[0]["evil-a", "1.0.1"].tarball == sha
    back = runner.invoke(app, [*ask, "2", "inert words", "--withdraw", *where])
    assert back.exit_code == 0 and read_quotes(live, "npm", now)[0] == {}

    body = {"id": "MAL-1", "modified": "2026-11-01T00:00:00Z", "details": "It does this. " * 9}
    (records / "MAL-1.json").write_text(json.dumps(body))
    result = runner.invoke(app, ["live", "eval", *where, "--osv-text", str(records)])
    assert result.exit_code == 0, result.output
    assert "on records that describe a behaviour: 1/1 = 100.0%" in result.output
    report = E.LiveReport.load_json(next((live / "reports").glob("*.json")).read_bytes())
    # evil-b's record is not in the directory: unknown, so unresolved, never dropped.
    assert [(u.name, u.why) for u in report.unresolved] == [
        ("evil-b", "text not kept"),
        ("verd-mal", "verdict only"),
    ]
