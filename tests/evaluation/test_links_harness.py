"""`eval links` end to end (step 4 W23): a tiny DataDog-like set whose samples share an
attacker's account; the first is caught, the later ones link to it. Inert: no files, no
network (the tarball fetcher is offline), `example.invalid` names only."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from typer.testing import CliRunner

from kitsunox.cli import app
from kitsunox.core.models import (
    ArtifactRef,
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
from kitsunox.evaluation.dataset import ExternalSample, ExternalSampleSet, Shape
from kitsunox.evaluation.funnel_eval import GateInputs, SampleDumpHeader, SampleRow, write_dump
from kitsunox.evaluation.harness import (
    dataset_store,
    external_store,
    full_dump,
    make_dataset,
    make_split,
    run_links,
)
from kitsunox.evaluation.labels import LabelSet, MalwareLabel, label_store
from kitsunox.evaluation.links_eval import render_links
from kitsunox.evaluation.split import HELD, TUNE, half_of
from kitsunox.stages.triage import triage
from kitsunox.util.http import Snapshot

T0 = datetime(2026, 12, 1, tzinfo=UTC)
runner = CliRunner()


def names_in(half: str, count: int) -> list[str]:
    return [f"kx{i}" for i in range(300) if half_of("npm", f"kx{i}") == half][:count]


# (name, hours after T0, caught by the dump). The split puts shape-B samples of one publisher
# in one half (decision 0032), so account links never cross halves: all four are tuning-half.
SAMPLES = [
    (names_in(TUNE, 3)[0], 0, True),
    (names_in(TUNE, 3)[1], 5, False),
    (names_in(TUNE, 3)[2], 1, False),  # before the seed is known: not linked
    (names_in(HELD, 1)[0], 6, False),
]


def snap(name: str, hours: float) -> VersionSnapshot:
    return VersionSnapshot(
        ref=PackageVersionRef(ecosystem="npm", name=name, version="1.0.0"),
        publish=PublishInfo(published_at=T0 + timedelta(hours=hours), publisher="attacker"),
        manifest={
            "name": name,
            "version": "1.0.0",
            "_npmUser": {"name": "attacker", "email": "attacker@example.invalid"},
        },
        artifact=ArtifactRef(url=f"https://registry.example.invalid/{name}.tgz"),
    )


def row(change: Change, caught: bool) -> SampleRow:
    stage1 = triage(change, RuleContext(as_of=T0))
    found = (
        (
            Finding(
                rule_id="static.x",
                rule_version=1,
                severity=Severity.MEDIUM,
                weight=3.0,
                title="t",
                explanation="e",
            ),
        )
        if caught
        else ()
    )
    return SampleRow(
        name=change.new.ref.name,
        version="1.0.0",
        sample=f"datadog:{change.new.ref}",
        stage1_decision=stage1.history[-1],
        stage1=stage1.findings,
        stage2=found,
        static=StageDecision(stage="static", forwarded=True, reason="r", flagged=caught),
        gate2=GateInputs(changed=1, runnable=1),
        stage3=(),
        ast=StageDecision(stage="ast", forwarded=True, reason="r", flagged=caught),
    )


@pytest.fixture
def data(tmp_path: Path) -> DataDir:
    data = DataDir(tmp_path / "data")
    changes = {name: Change(new=snap(name, hours)) for name, hours, _ in SAMPLES}
    sample_set = ExternalSampleSet(
        source="datadog",
        ecosystem="npm",
        commit="c" * 40,
        fetched_at=T0,
        limits={},
        watchlist_id=None,
        samples=tuple(
            ExternalSample(
                path=f"malicious_intent/{n}/1.0.0/x.zip", shape=Shape.B, discovered=None, change=c
            )
            for n, c in changes.items()
        ),
        failures={},
    )
    external_store(data).save("npm", sample_set.id, sample_set)
    Snapshot().save(data.root / "eval" / "external" / "npm" / "snapshots" / f"{sample_set.id}.json")
    labelled = {
        n: (MalwareLabel(id=f"MAL-{n}", published=T0, versions=("1.0.0",)),) for n, _, _ in SAMPLES
    }
    labels = LabelSet(
        ecosystem="npm", source="t", fetched_at=T0, source_sha256="0" * 64, labels=labelled
    )
    label_store(data).save("npm", labels.id, labels)
    make_dataset(data, ecosystem="npm", name="d", built_at=T0)
    make_split(data, ecosystem="npm", name="d")
    header = SampleDumpHeader(
        dataset="d",
        dataset_sha256=dataset_store(data).sha256("npm", "d"),
        labels=labels.id,
        watchlists={sample_set.id: None},
        pipeline={},
        gates={},
        samples=len(SAMPLES),
    )
    rows = [row(changes[n], caught) for n, _, caught in SAMPLES]
    write_dump(full_dump(data, "npm", "d"), header, rows)
    return data


def test_later_samples_of_the_attackers_account_are_added(data: DataDir) -> None:
    result, path = run_links(data, ecosystem="npm", dataset_name="d")
    assert path.name == "d--links--strict.json"
    assert result.seeds == {f"{TUNE}/malicious": 1}
    tune = result.shifts[f"{TUNE}/malicious"]
    assert (tune.added, tune.added_osv, tune.dropped) == (2, {"20261201T000000Z": 2}, 0)
    assert result.added == tuple(f"datadog:npm:{SAMPLES[i][0]}@1.0.0" for i in (1, 3))
    assert result.links[f"{TUNE}/malicious"] == {"account": 2}
    assert result.store["release"] == 4 and result.store["seed"] == 3  # gains seed in turn
    shown = render_links(result, show_held=False)
    assert f"| {TUNE}/malicious | 1 | 2 (2 / 0 / 0) | 2 | 2 (20261201T000000Z) | 0 |" in shown
    assert "- datadog:npm:" in shown
    hidden = result.model_copy(update={"shifts": {f"{HELD}/malicious": tune}, "added": ()})
    assert f"{HELD}/" not in render_links(hidden, show_held=False)
    assert f"{HELD}/malicious" in render_links(hidden, show_held=True)
    again, _ = run_links(data, ecosystem="npm", dataset_name="d", mode="pass", code_medium=True)
    assert again.mode == "pass" and again.code_medium
    assert again.shifts[f"{TUNE}/malicious"].added == 3  # within the tick of the seed, too


def test_cli_links(data: DataDir, tmp_path: Path) -> None:
    args = ["eval", "links", "d", "--data-dir", str(data.root)]
    ran = runner.invoke(app, args)
    assert ran.exit_code == 0, ran.output
    assert "mode `strict`" in ran.output and f"{HELD}/" not in ran.output
    lone = runner.invoke(app, [*args, "--looks-log", str(tmp_path / "looks.md")])
    assert lone.exit_code == 2 and "--looks-log needs --look-note" in lone.output
    log = tmp_path / "looks.md"
    looked = runner.invoke(app, [*args, "--pass", "--looks-log", str(log), "--look-note", "n"])
    assert looked.exit_code == 0, looked.output
    assert "held-out look 1" in looked.output and "eval links d (pass" in log.read_text()
    missing = runner.invoke(app, ["eval", "links", "nope", "--data-dir", str(data.root)])
    assert missing.exit_code == 2
