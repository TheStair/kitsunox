"""`eval redecide` (step 4 W1): removals and demotions re-decided from a `full` dump."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest
from typer.testing import CliRunner

from kitsunox.cli import app
from kitsunox.core.models import (
    ArtifactRef,
    Candidate,
    Change,
    Finding,
    PackageVersionRef,
    PublishInfo,
    Severity,
    StageDecision,
    VersionSnapshot,
)
from kitsunox.core.rules import RuleContext
from kitsunox.core.run import DataDir
from kitsunox.evaluation.dataset import EvalSample, ExternalSample, ExternalSampleSet, Label, Shape
from kitsunox.evaluation.funnel_eval import GateInputs, SampleDumpHeader, SampleRow, write_dump
from kitsunox.evaluation.harness import (
    dataset_store,
    external_store,
    full_dump,
    make_dataset,
    make_split,
    run_redecide,
)
from kitsunox.evaluation.labels import LabelSet, MalwareLabel, label_store
from kitsunox.evaluation.redecide import Cut, Cuts, Redecider, install_unchanged
from kitsunox.evaluation.split import HELD, TUNE, half_of
from kitsunox.evaluation.static_eval import FunnelPredictor
from kitsunox.stages.correlate import decide
from kitsunox.stages.triage import triage

T0 = datetime(2026, 12, 1, tzinfo=UTC)
DOWNLOAD = "npm.install-download"
runner = CliRunner()


def finding(rule: str, severity: Severity, weight: float) -> Finding:
    return Finding(
        rule_id=rule, rule_version=1, severity=severity, weight=weight, title=rule, explanation="e"
    )


def test_cut_parse_and_apply() -> None:
    cut = Cut.parse("remove", f"{DOWNLOAD}:unchanged")
    assert cut == Cut(action="remove", rule=DOWNLOAD, only_unchanged=True)
    assert str(cut) == f"remove {DOWNLOAD}:unchanged"
    medium = finding(DOWNLOAD, Severity.MEDIUM, 3.0)
    assert cut.apply(medium, unchanged=True) is None
    assert cut.apply(medium, unchanged=False) == medium
    other = finding("x", Severity.MEDIUM, 3.0)
    assert cut.apply(other, unchanged=True) == other
    demoted = Cut.parse("demote", DOWNLOAD).apply(medium, unchanged=False)
    assert demoted is not None and (demoted.severity, demoted.weight) == (Severity.LOW, 1.0)
    for bad in ("", f"{DOWNLOAD}:always", ":unchanged"):
        with pytest.raises(ValueError, match="expected RULE"):
            Cut.parse("remove", bad)


def test_reports_follows_decide_unless_weak_or_capped() -> None:
    weak_rule = "npm.install-script-changed"
    medium = [finding(weak_rule, Severity.MEDIUM, 3.0)]
    lows = [finding(f"npm.low-{i}", Severity.LOW, 2.0) for i in range(3)]
    none = Cuts()
    assert none.empty and none.labels == ()
    for found in (medium, lows, medium + lows, []):
        assert none.reports(found) == decide(found).forwarded
    weak = Cuts(weak=frozenset({weak_rule}))
    assert not weak.reports(medium)
    assert weak.reports([finding(weak_rule, Severity.HIGH, 5.0)])
    assert weak.reports(medium + lows[:2])  # 3 + 2 + 2 >= 6
    capped = Cuts(low_only_mode="J")
    assert none.reports(lows) and not capped.reports(lows)  # 6 -> min(6, 3)
    assert capped.labels == ("low-only-mode J",) and not capped.empty
    assert Cuts(low_only_mode="0028").empty  # the mode as built
    k2 = Cuts(low_only_mode="K2")
    assert not k2.reports(lows)  # no account rule: as J
    account = [
        finding("npm.publisher.unfamiliar", Severity.LOW, 1.0),
        finding("npm.maintainer.added", Severity.LOW, 1.0),
        finding("npm.provenance.githead-dropped", Severity.LOW, 2.0),
        finding("npm.dependency.added", Severity.LOW, 2.0),
    ]
    assert k2.reports(account) and not capped.reports(account)  # two account rules: as 0028
    assert Cuts(cuts=(Cut.parse("demote", "a"),), weak=frozenset({"b"})).labels == (
        "demote a",
        "weak b",
    )


def snap(name: str, version: str = "1.0.0") -> VersionSnapshot:
    return VersionSnapshot(
        ref=PackageVersionRef(ecosystem="npm", name=name, version=version),
        publish=PublishInfo(published_at=T0, publisher=f"owner-of-{name}"),
        manifest={"name": name, "version": version},
        artifact=ArtifactRef(url=f"https://r.test/{name}.tgz", unpacked_size=1000),
    )


def names_in(half: str, count: int) -> list[str]:
    found = [f"kx{i}" for i in range(200) if half_of("npm", f"kx{i}") == half]
    return found[:count]


TUNE_NAMES = names_in(TUNE, 3)
HELD_NAMES = names_in(HELD, 2)
UNCHANGED = GateInputs(install=("i.js",), install_unchanged=True, runnable=1, base_runnable=1)
CHANGED = GateInputs(install=("i.js",), runnable=1, base_runnable=1, changed=1)
# name -> (gate 2 inputs, install-download found)
ROWS = {
    TUNE_NAMES[0]: (UNCHANGED, True),
    TUNE_NAMES[1]: (CHANGED, True),
    TUNE_NAMES[2]: (UNCHANGED, False),
    HELD_NAMES[0]: (UNCHANGED, True),
    HELD_NAMES[1]: (CHANGED, True),
}


def sample_row(change: Change, gate2: GateInputs, flagged: bool) -> SampleRow:
    stage1 = triage(change, RuleContext(as_of=T0))
    found = (finding(DOWNLOAD, Severity.MEDIUM, 3.0),) if flagged else ()
    return SampleRow(
        name=change.new.ref.name,
        version=change.new.ref.version,
        sample=f"datadog:{change.new.ref}",
        stage1_decision=stage1.history[-1],
        stage1=stage1.findings,
        stage2=found,
        static=StageDecision(stage="static", forwarded=True, reason="r", flagged=flagged),
        gate2=gate2,
        stage3=(),
        ast=StageDecision(stage="ast", forwarded=True, reason="r", flagged=flagged),
    )


@pytest.fixture
def data(tmp_path: Path) -> DataDir:
    data = DataDir(tmp_path / "data")
    changes = {name: Change(new=snap(name)) for name in ROWS}
    sample_set = ExternalSampleSet(
        source="datadog",
        ecosystem="npm",
        commit="c" * 40,
        fetched_at=T0,
        limits={},
        watchlist_id=None,
        samples=tuple(
            ExternalSample(
                path=f"malicious_intent/{n}/1.0.0/x.zip",
                shape=Shape.B,
                discovered=None,
                change=c,
            )
            for n, c in changes.items()
        ),
        failures={},
    )
    external_store(data).save("npm", sample_set.id, sample_set)
    labelled = {n: (MalwareLabel(id=f"MAL-{n}", published=T0, versions=("1.0.0",)),) for n in ROWS}
    labels = LabelSet(
        ecosystem="npm", source="t", fetched_at=T0, source_sha256="0" * 64, labels=labelled
    )
    label_store(data).save("npm", labels.id, labels)
    make_dataset(data, ecosystem="npm", name="d", built_at=T0)
    sha = dataset_store(data).sha256("npm", "d")
    header = SampleDumpHeader(
        dataset="d",
        dataset_sha256=sha,
        labels=labels.id,
        watchlists={sample_set.id: None},
        pipeline={},
        gates={},
        samples=len(ROWS),
    )
    rows = [sample_row(changes[n], *ROWS[n]) for n in ROWS]
    write_dump(full_dump(data, "npm", "d"), header, rows)
    return data


REMOVE_UNCHANGED = Cuts(cuts=(Cut.parse("remove", f"{DOWNLOAD}:unchanged"),))


def test_a_removal_drops_only_what_it_covers(data: DataDir) -> None:
    result, path = run_redecide(data, ecosystem="npm", dataset_name="d", cuts=REMOVE_UNCHANGED)
    assert path.name == f"d--redecide--{result.digest}.json"
    assert result.cuts == (f"remove {DOWNLOAD}:unchanged",)
    before, after = (
        result.before.cells["malicious/all/datadog"],
        result.after.cells["malicious/all/datadog"],
    )
    assert (before.forwarded, after.forwarded) == (4, 2)
    assert set(result.shifts) == {"unsplit/malicious"}
    assert result.shifts["unsplit/malicious"].dropped == 2
    assert result.shifts["unsplit/malicious"].dropped_osv == {"20261201T000000Z": 2}
    assert result.shifts["unsplit/malicious"].added == 0
    assert result.dropped == tuple(
        sorted(f"datadog:npm:{n}@1.0.0" for n in (TUNE_NAMES[0], HELD_NAMES[0]))
    )
    nothing, _ = run_redecide(data, ecosystem="npm", dataset_name="d", cuts=Cuts())
    assert nothing.shifts == {} and nothing.before == nothing.after


def test_with_a_split_held_out_samples_are_counted_not_listed(data: DataDir) -> None:
    make_split(data, ecosystem="npm", name="d")
    result, _ = run_redecide(data, ecosystem="npm", dataset_name="d", cuts=REMOVE_UNCHANGED)
    assert result.shifts["tune/malicious"].dropped == 1
    assert result.shifts["held/malicious"].dropped == 1
    assert result.dropped == (f"datadog:npm:{TUNE_NAMES[0]}@1.0.0",)
    assert result.after.halves[TUNE]["all"].caught == 1
    assert result.before.halves[HELD]["all"].caught == 2
    assert result.after.redacted == 2


def test_funnel_variant_and_missing_rows(data: DataDir) -> None:
    result, _ = run_redecide(
        data, ecosystem="npm", dataset_name="d", cuts=REMOVE_UNCHANGED, variant="funnel"
    )
    assert result.variant == "funnel"
    assert result.after.cells["malicious/all/datadog"].forwarded <= 2


def test_install_unchanged_needs_the_files_read() -> None:
    change = Change(new=snap("kx"))
    assert install_unchanged(sample_row(change, UNCHANGED, True))
    assert not install_unchanged(sample_row(change, CHANGED, True))
    assert not install_unchanged(sample_row(change, GateInputs(missing="HTTPError: 404"), True))
    row = sample_row(change, UNCHANGED, True).model_copy(update={"gate2": None})
    assert not install_unchanged(row)
    assert Cuts().row(row) is row
    assert Cuts().candidate(Candidate(change=change), True) == Candidate(change=change)


def test_cli_redecide(data: DataDir, tmp_path: Path) -> None:
    make_split(data, ecosystem="npm", name="d")
    args = ["eval", "redecide", "d", "--data-dir", str(data.root)]
    ran = runner.invoke(app, [*args, "--remove", f"{DOWNLOAD}:unchanged", "--low-cap-all"])
    assert ran.exit_code == 0, ran.output
    assert "low-only-mode J" in ran.output
    k2 = runner.invoke(app, [*args, "--low-only-mode", "K2"])
    assert k2.exit_code == 0 and "low-only-mode K2" in k2.output
    same = runner.invoke(app, [*args, "--low-only-mode", "J", "--low-cap-all"])
    assert same.exit_code == 0 and "low-only-mode J" in same.output
    clash = runner.invoke(app, [*args, "--low-only-mode", "K2", "--low-cap-all"])
    assert clash.exit_code == 2 and "--low-cap-all is --low-only-mode J" in clash.output
    assert "| tune/malicious | 1 | 1 (20261201T000000Z) | 0 |" in ran.output
    assert "| held/malicious | 1 |" in ran.output
    assert f"datadog:npm:{HELD_NAMES[0]}" not in ran.output
    assert "| held | all |" not in ran.output and "Held-out half not shown" in ran.output
    bad = runner.invoke(app, [*args, "--demote", "x:sometimes"])
    assert bad.exit_code == 2 and "expected RULE" in bad.output
    log = tmp_path / "looks.md"
    no_note = runner.invoke(app, [*args, "--looks-log", str(log)])
    assert no_note.exit_code == 2 and not log.exists()
    looked = runner.invoke(
        app, [*args, "--weak", DOWNLOAD, "--looks-log", str(log), "--look-note", "test"]
    )
    assert looked.exit_code == 0, looked.output
    assert "| held | all |" in looked.output and "look 1" in log.read_text()
    plain = runner.invoke(app, args)
    assert plain.exit_code == 0 and "**Before**" in plain.output and "**After**" not in plain.output
    missing = runner.invoke(app, ["eval", "redecide", "none", "--data-dir", str(data.root)])
    assert missing.exit_code == 2


def test_a_removed_finding_meets_no_later_cut_and_missing_rows_are_noted(data: DataDir) -> None:
    cuts = Cuts(cuts=(Cut.parse("remove", DOWNLOAD), Cut.parse("demote", DOWNLOAD)))
    assert cuts.findings([finding(DOWNLOAD, Severity.MEDIUM, 3.0)], unchanged=False) == ()
    sha = dataset_store(data).sha256("npm", "d")
    source = FunnelPredictor(data, full_dump(data, "npm", "d"), "full", sha256=sha)
    redecider = Redecider(source, cuts)
    assert redecider.name == f"redecide:full [remove {DOWNLOAD}; demote {DOWNLOAD}]"
    stranger = Change(new=snap("not-a-sample"))
    sample = EvalSample(
        ref=stranger.new.ref,
        run_id="datadog-x",
        label=Label.MALICIOUS,
        shape=Shape.B,
        watched=False,
        settled=True,
        source="datadog",
    )
    assert not redecider.forward(stranger, sample)
    assert source.notes["not in the dump (not forwarded)"] == 1
