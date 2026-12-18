"""The step-4 DataDog split, the per-half measures and the held-out rule (W1, decision 0032)."""

from __future__ import annotations

import hmac
from collections.abc import Mapping
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st
from typer.testing import CliRunner

from kitsunox.cli import app
from kitsunox.core.models import (
    ArtifactRef,
    Change,
    PackageVersionRef,
    PublishInfo,
    VersionSnapshot,
)
from kitsunox.core.run import DataDir
from kitsunox.evaluation.dataset import (
    EvalDataset,
    EvalSample,
    ExternalSample,
    ExternalSampleSet,
    Label,
    Shape,
)
from kitsunox.evaluation.harness import (
    dataset_store,
    external_store,
    full_dump,
    load_split,
    make_dataset,
    make_split,
    report_store,
    run_eval,
    select,
    split_store,
)
from kitsunox.evaluation.labels import AffectedRange, LabelSet, MalwareLabel, label_store
from kitsunox.evaluation.metrics import ForwardAll, Outcome, evaluate, render_markdown
from kitsunox.evaluation.split import (
    HELD,
    SPLIT_KEY,
    TUNE,
    DatasetSplit,
    Judged,
    MeasureSpec,
    cell_counts,
    half_measures,
    half_of,
    looks_so_far,
    read_keys,
    record_look,
    render_halves,
    split_dataset,
    split_groups,
)

T0 = datetime(2026, 12, 1, tzinfo=UTC)
runner = CliRunner()


def snap(name: str, version: str, publisher: str | None) -> VersionSnapshot:
    return VersionSnapshot(
        ref=PackageVersionRef(ecosystem="npm", name=name, version=version),
        publish=PublishInfo(published_at=T0, publisher=publisher),
        manifest={"name": name, "version": version},
        artifact=ArtifactRef(url=f"https://r.test/{name}-{version}.tgz", unpacked_size=100),
    )


def sample(
    name: str,
    version: str = "1.0.0",
    *,
    shape: Shape = Shape.B,
    follow_on: bool = False,
    source: str = "datadog",
    label: Label = Label.MALICIOUS,
) -> EvalSample:
    return EvalSample(
        ref=PackageVersionRef(ecosystem="npm", name=name, version=version),
        run_id="datadog-x" if source == "datadog" else "r1",
        label=label,
        shape=shape,
        watched=False,
        settled=True,
        source=source,
        follow_on=follow_on,
    )


def changes_for(
    samples: list[EvalSample], publishers: Mapping[str, str | None]
) -> dict[str, Change]:
    return {
        s.key: Change(new=snap(s.ref.name, s.ref.version, publishers.get(s.ref.name)))
        for s in samples
    }


def dataset(samples: list[EvalSample], label_set: LabelSet | None = None) -> EvalDataset:
    return EvalDataset(
        name="d",
        ecosystem="npm",
        built_at=T0,
        label_set_id=label_set.id if label_set else "l",
        label_set_sha256="0" * 64,
        runs=("datadog-x",),
        min_benign_age_days=30,
        benign_per_stratum=1,
        samples=tuple(sorted(samples, key=lambda s: (s.label, s.key))),
        population={},
        excluded={},
    )


def test_half_is_the_keyed_hash_of_the_smallest_name() -> None:
    for name in ("a", "esoftplay", "@scope/pkg", "zz-top"):
        bit = hmac.new(b"kitsunox-step4-split-v1", f"npm:{name}".encode(), sha256).digest()[0]
        assert half_of("npm", name) == (TUNE if bit & 1 == 0 else HELD)
    assert SPLIT_KEY == b"kitsunox-step4-split-v1"
    assert {half_of("npm", f"p{i}") for i in range(20)} == {TUNE, HELD}


def test_shape_b_joins_by_publisher_and_shape_a_by_name_only() -> None:
    samples = [
        sample("b1", shape=Shape.B),
        sample("b2", shape=Shape.B),
        sample("a1", shape=Shape.A),
        sample("a2", shape=Shape.A),
        sample("a1", "2.0.0", shape=Shape.A, follow_on=True),
    ]
    publishers = {"b1": "eve", "b2": "eve", "a1": "eve", "a2": "eve"}
    changes = changes_for(samples, publishers)
    groups = split_groups(samples, lambda s: changes[s.key].new.publish.publisher)
    names = [sorted({s.ref.name for s in g}) for g in groups]
    # The compromised account's two real packages stay apart; the malware account's join.
    assert names == [["a1"], ["a2"], ["b1", "b2"]]
    assert [len(g) for g in groups] == [2, 1, 2]


def test_a_name_joins_shapes_and_links_chain() -> None:
    # b1 and b2 share eve; b2 and b3 share mallory; a1 shares b3's name.
    samples = [
        sample("b1"),
        sample("b2"),
        sample("b3"),
        sample("b3", "2.0.0", shape=Shape.A),
    ]
    publishers = {"b1": "eve", "b2": "eve"}
    changes = changes_for(samples, publishers)
    changes[samples[2].key] = Change(new=snap("b3", "1.0.0", "mallory"))
    changes[samples[1].key] = Change(new=snap("b2", "1.0.0", "eve"))
    extra = sample("b2", "2.0.0")
    changes[extra.key] = Change(new=snap("b2", "2.0.0", "mallory"))
    groups = split_groups([*samples, extra], lambda s: changes[s.key].new.publish.publisher)
    assert len(groups) == 1


def test_the_split_is_stable_keeps_groups_whole_and_skips_our_own_samples() -> None:
    samples = [sample(f"p{i}") for i in range(30)] + [
        sample("p1", "2.0.0", follow_on=True),
        sample("live", source="prospective"),
        sample("benign", source="prospective", label=Label.BENIGN),
    ]
    publishers = {f"p{i}": f"acct{i % 7}" for i in range(30)}
    changes = changes_for(samples, publishers)
    first = split_dataset(dataset(samples), "f" * 64, changes)
    again = split_dataset(dataset(list(reversed(samples))), "f" * 64, changes)
    assert first == again
    assert "npm:live@1.0.0" not in first.halves and len(first.halves) == 31
    assert first.groups == 7
    by_account: dict[str, set[str]] = {}
    for key, half in first.halves.items():
        name = key.removeprefix("datadog:npm:").rsplit("@", 1)[0]
        by_account.setdefault(publishers[name], set()).add(half)
    assert all(len(h) == 1 for h in by_account.values())
    counts = cell_counts(dataset(samples), first)
    assert counts[TUNE]["all"] + counts[HELD]["all"] == 31
    assert counts[TUNE]["B/follow-on"] + counts[HELD]["B/follow-on"] == 1


names = st.sampled_from([f"n{i}" for i in range(12)])
accounts = st.one_of(st.none(), st.sampled_from([f"u{i}" for i in range(6)]))


@given(st.lists(st.tuples(names, st.sampled_from(["1.0.0", "2.0.0"]), accounts), max_size=40))
def test_no_name_or_shape_b_publisher_is_on_both_sides(
    rows: list[tuple[str, str, str | None]],
) -> None:
    samples: dict[str, EvalSample] = {}
    changes: dict[str, Change] = {}
    for name, version, account in rows:
        s = sample(name, version)
        samples.setdefault(s.key, s)
        changes.setdefault(s.key, Change(new=snap(name, version, account)))
    split = split_dataset(dataset(list(samples.values())), "f" * 64, changes)
    sides: dict[str, set[str]] = {}
    for key, half in split.halves.items():
        publisher = changes[key].new.publish.publisher
        sides.setdefault("n:" + samples[key].ref.name, set()).add(half)
        if publisher:
            sides.setdefault("p:" + publisher, set()).add(half)
    assert all(len(h) == 1 for h in sides.values())


def label_set(labels: dict[str, tuple[MalwareLabel, ...]], at: datetime = T0) -> LabelSet:
    return LabelSet(
        ecosystem="npm", source="t", fetched_at=at, source_sha256="0" * 64, labels=labels
    )


LABELS = label_set(
    {
        "p1": (MalwareLabel(id="MAL-1", published=T0, versions=("1.0.0",)),),
        "p2": (MalwareLabel(id="MAL-2", published=T0, ranges=(AffectedRange(introduced="0"),)),),
        "p3": (MalwareLabel(id="MAL-3", published=T0, versions=("9.9.9",)),),
    }
)


@given(
    st.lists(
        st.tuples(
            st.sampled_from(["p1", "p2", "p3", "p4"]),
            st.sampled_from(["1.0.0", "2.0.0", "9.9.9"]),
            st.booleans(),
        ),
        max_size=20,
    )
)
def test_m3_counts_what_label_set_match_covers(rows: list[tuple[str, str, bool]]) -> None:
    samples = {sample(n, v).key: (sample(n, v), caught) for n, v, caught in rows}
    split = DatasetSplit(
        dataset="d", dataset_sha256="f" * 64, groups=1, halves=dict.fromkeys(samples, TUNE)
    )
    spec = MeasureSpec(split=split, split_sha256="s", labels={LABELS.id: LABELS})
    judged = {k: Judged(caught=c) for k, (_, c) in samples.items()}
    halves = half_measures([s for s, _ in samples.values()], judged, spec)
    covered = [(s, c) for s, c in samples.values() if LABELS.match(s.ref.name, s.ref.version)]
    if not samples:
        assert halves == {}
        return
    osv = halves[TUNE]["all"].osv[LABELS.id]
    assert osv.labelled == len(covered)
    assert osv.missed == sum(not c for _, c in covered)
    assert halves[TUNE]["all"].caught == sum(c for _, c in samples.values())


def test_inspected_samples_are_left_out_of_the_uninspected_scope() -> None:
    a, b, c = sample("p1"), sample("p2", shape=Shape.A), sample("p3", follow_on=True)
    split = DatasetSplit(
        dataset="d",
        dataset_sha256="f" * 64,
        groups=3,
        halves={a.key: TUNE, b.key: TUNE, c.key: HELD},
    )
    spec = MeasureSpec(
        split=split, split_sha256="s", labels={LABELS.id: LABELS}, inspected=frozenset({a.key})
    )
    judged = {
        a.key: Judged(caught=False),
        b.key: Judged(caught=True, self_known_only=True),
        c.key: Judged(caught=True),
    }
    halves = half_measures([a, b, c], judged, spec)
    assert list(halves) == ["held", "held/uninspected", "tune", "tune/uninspected"]
    assert halves["tune"]["all"].samples == 2
    assert halves["tune"]["all"].osv[LABELS.id].missed == 1  # p1@1.0.0, not caught
    assert halves["tune"]["all"].self_known_only == 1
    assert halves["tune/uninspected"]["all"].samples == 1
    assert halves["tune/uninspected"]["all"].osv[LABELS.id].labelled == 1  # p2, all versions
    assert list(halves["tune"]) == ["A", "B", "all"]
    assert list(halves["held"]) == ["B/follow-on", "all"]
    assert halves["tune"]["all"].recall == 0.5
    assert halves["held"]["all"].osv[LABELS.id].miss_rate is None
    shown = "\n".join(render_halves(halves, show_held=False))
    assert "| tune | all | 2 | 1 (50.00%) | 1 |" in shown
    assert "| held |" not in shown and "Held-out half not shown" in shown
    assert "| held | all |" in "\n".join(render_halves(halves, show_held=True))
    assert render_halves({}, show_held=True) == []


class Fixed:
    name = "fixed"

    def __init__(self, outcomes: dict[str, Outcome]) -> None:
        self.outcomes = outcomes

    def forward(self, change: Change, sample: EvalSample) -> bool:
        return self.outcome(change, sample).forwarded

    def outcome(self, change: Change, sample: EvalSample) -> Outcome:
        return self.outcomes[sample.key]


def test_held_out_samples_are_never_listed_in_a_report() -> None:
    tune, held = sample("p1"), sample("p2")
    split = DatasetSplit(
        dataset="d", dataset_sha256="f" * 64, groups=2, halves={tune.key: TUNE, held.key: HELD}
    )
    spec = MeasureSpec(split=split, split_sha256="s", labels={LABELS.id: LABELS})
    lost = Outcome(forwarded=False, exit="g3", exit_code="below-gate", full_reported=True)
    outcomes = {tune.key: lost, held.key: lost}
    changes = changes_for([tune, held], {})
    report = evaluate(
        dataset([tune, held]), "f" * 64, changes, Fixed(outcomes), workers=1, measures=spec
    )
    assert report.gate_losses == (f"{tune.key} g3:below-gate",)
    assert report.redacted == 1 and report.split_sha256 == "s"
    assert report.osv_labels == (LABELS.id,)
    both = Outcome(forwarded=True, entered="gates", funnel_reported=True)
    report = evaluate(
        dataset([tune, held]),
        "f" * 64,
        changes,
        Fixed({tune.key: both, held.key: both}),
        workers=1,
        measures=spec,
    )
    assert report.forwarded == (tune.key,) and report.funnel_not_full == (tune.key,)
    text = render_markdown(report, show_held=False)
    assert held.key not in text and "never listed one by one: 1" in text


def test_keys_file_and_looks_log(tmp_path: Path) -> None:
    keys = tmp_path / "keys.txt"
    keys.write_text("# heading\ndatadog:npm:a@1.0.0  # why\n\n datadog:npm:b@2.0.0\n")
    assert read_keys(keys) == {"datadog:npm:a@1.0.0", "datadog:npm:b@2.0.0"}
    log = tmp_path / "notes" / "heldout-looks.md"
    assert looks_so_far(log) == 0
    assert record_look(log, at=T0, what="eval run d", note="checkpoint\n1") == 1
    assert record_look(log, at=T0, what="eval run d", note="two") == 2
    text = log.read_text()
    assert text.startswith("# Held-out looks")
    assert "- look 1: 2026-12-01T00:00Z eval run d (checkpoint 1)" in text
    assert looks_so_far(log) == 2


# The harness and the CLI on a data directory with a third-party sample set.
NAMES = [f"pkg{i}" for i in range(12)]


@pytest.fixture
def data(tmp_path: Path) -> DataDir:
    data = DataDir(tmp_path / "data")
    items = [
        ExternalSample(
            path=f"malicious_intent/{name}/1.0.0/x.zip",
            shape=Shape.B,
            discovered=None,
            change=Change(new=snap(name, "1.0.0", f"acct{i % 5}")),
            previous_malicious=False,
        )
        for i, name in enumerate(NAMES)
    ]
    sample_set = ExternalSampleSet(
        source="datadog",
        ecosystem="npm",
        commit="c" * 40,
        fetched_at=T0,
        limits={},
        watchlist_id=None,
        samples=tuple(items),
        failures={},
    )
    external_store(data).save("npm", sample_set.id, sample_set)
    labels = label_set(LABELS.labels)
    label_store(data).save("npm", labels.id, labels)
    newer = label_set({"pkg0": LABELS.labels["p2"]}, datetime(2026, 12, 2, tzinfo=UTC))
    label_store(data).save("npm", newer.id, newer)
    make_dataset(data, ecosystem="npm", name="d", built_at=T0, label_set_id=labels.id)
    return data


def test_make_split_pins_the_dataset(data: DataDir) -> None:
    split, path, sha = make_split(data, ecosystem="npm", name="d")
    assert path.name == "d.split.json" and len(split.halves) == len(NAMES)
    assert split.groups == 5
    dataset_sha = dataset_store(data).sha256("npm", "d")
    assert load_split(data, "npm", "d", dataset_sha) == (split, sha)
    with pytest.raises(LookupError, match="another version"):
        load_split(data, "npm", "d", "0" * 64)
    assert load_split(data, "npm", "other", dataset_sha) is None
    with pytest.raises(ValueError, match="split files"):
        make_dataset(data, ecosystem="npm", name="x.split", built_at=T0)
    # The dataset file is untouched by the split.
    assert dataset_store(data).sha256("npm", "d") == dataset_sha


def test_select_halves_and_sample_files(data: DataDir) -> None:
    with pytest.raises(LookupError, match="no split"):
        select(data, "npm", "d", subset=TUNE)
    whole = select(data, "npm", "d")
    assert whole.scope is None and whole.keys is None and whole.held == 0
    split, _, _ = make_split(data, ecosystem="npm", name="d")
    tune = select(data, "npm", "d", subset=TUNE)
    assert tune.scope == TUNE and tune.keys == split.keys(TUNE) and tune.held == 0
    assert select(data, "npm", "d").held == len(split.keys(HELD))
    some = frozenset(sorted(split.halves)[:3])
    picked = select(data, "npm", "d", subset=TUNE, samples=some)
    assert picked.keys == some & split.keys(TUNE)
    assert picked.scope is not None and picked.scope.startswith("tune.samples-")
    with pytest.raises(LookupError, match="not in d"):
        select(data, "npm", "d", samples=frozenset({"datadog:npm:nope@1.0.0"}))


def test_run_eval_on_a_half_with_two_label_sets(data: DataDir, tmp_path: Path) -> None:
    split, _, _ = make_split(data, ecosystem="npm", name="d")
    newer = label_store(data).latest_id("npm")
    selection = select(data, "npm", "d", subset=TUNE)
    inspected = frozenset(sorted(split.keys(TUNE))[:1])
    report = run_eval(
        data,
        ecosystem="npm",
        dataset_name="d",
        predictor=ForwardAll(),
        selection=selection,
        osv_labels=newer,
        inspected=inspected,
    )
    assert report.scope == TUNE and report.inspected == 1
    assert report.osv_labels == ("20261201T000000Z", "20261202T000000Z")
    assert set(report.halves) == {TUNE, f"{TUNE}/uninspected"}
    assert report.halves[TUNE]["all"].samples == len(split.keys(TUNE))
    assert report_store(data).path("npm", "d--forward-all--tune").exists()
    with pytest.raises(LookupError, match="inspected keys"):
        run_eval(
            data,
            ecosystem="npm",
            dataset_name="d",
            predictor=ForwardAll(),
            inspected=frozenset({"datadog:npm:nope@1.0.0"}),
        )
    # A subset `full` run writes its own dump, never the dataset's.
    assert full_dump(data, "npm", "d--tune").name == "d--tune--full.samples.jsonl.zst"


def test_cli_split_run_and_looks(data: DataDir, tmp_path: Path) -> None:
    args = ["--data-dir", str(data.root)]
    made = runner.invoke(app, ["eval", "split", "d", *args])
    assert made.exit_code == 0, made.output
    assert f"{len(NAMES)} samples in 5 groups" in made.output
    assert split_store(data).path("npm", "d.split").exists()
    run = ["eval", "run", "d", "--predictor", "forward-all", *args]
    tuned = runner.invoke(app, [*run, "--subset", "tune"])
    assert tuned.exit_code == 0, tuned.output
    assert "| tune | all |" in tuned.output and "| held |" not in tuned.output
    refused = runner.invoke(app, [*run, "--subset", "held"])
    assert refused.exit_code == 2 and "--looks-log" in refused.output
    whole = runner.invoke(app, run)
    assert whole.exit_code == 2
    log = tmp_path / "looks.md"
    looked = runner.invoke(
        app, [*run, "--subset", "held", "--looks-log", str(log), "--look-note", "test"]
    )
    assert looked.exit_code == 0, looked.output
    assert "held-out look 1 recorded" in looked.output and "| held | all |" in looked.output
    assert "eval run d --predictor forward-all on held" in log.read_text()
    keys = tmp_path / "keys.txt"
    keys.write_text("datadog:npm:nope@1.0.0\n")
    bad = runner.invoke(app, [*run, "--samples-file", str(keys)])
    assert bad.exit_code == 2 and "not in d" in bad.output
    missing = runner.invoke(app, ["eval", "split", "none", *args])
    assert missing.exit_code == 2
