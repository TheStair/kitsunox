"""A frozen split of a dataset's third-party samples into a tuning half and a held-out half,
and the per-half measures the evaluation reports on it (step 4 W1, decision 0032).

**The split.** Samples from a third-party set (DataDog's, `source != prospective`) are grouped
so that a campaign never sits on both sides: union-find over the package name and, for shape B
samples (packages published to deliver malware), the publisher. Shape A samples (a compromised
release of a real package) are joined by name only, because a compromised account publishes
benign releases too and its name says nothing about other packages. Each group goes to the half
picked by the low bit of the first byte of `HMAC-SHA256(SPLIT_KEY, "<ecosystem>:" + the group's
smallest package name)`: 0 is the tuning half, 1 the held-out half. The key never changes, so the
split is the same on every machine and every run. Our own (prospective) samples are in neither
half: live data is judged by the live replay, not by this split.

The split is stored next to the dataset as `eval/datasets/<ecosystem>/<dataset>.split.json`
(the dataset itself is untouched) and pinned to the dataset's SHA-256.

**The measures** (`HalfMeasures`), per half and per cell (`A`, `A/follow-on`, `B`,
`B/follow-on`, `all`):

- M4, all-sample recall: `caught / samples`;
- M3, the OSV-labelled miss rate: of the samples an OSV `MAL-` record covers
  (`LabelSet.match`, the same matcher the dataset builder uses), how many were not caught,
  once per label set (the dataset's own, and a second, newer one);
- `self_known_only`: catches that rest on the release's own OSV record alone;
- the same figures with the inspected samples (those read while designing rules) left out.

**Held-out looks.** Held-out results are only printed as aggregates, never per sample, and
every command that prints them appends a line to a looks log (`record_look`).
"""

from __future__ import annotations

import hmac
from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from hashlib import sha256
from pathlib import Path
from typing import Final, Literal

from pydantic import Field

from kitsunox.core.models import Change, Persisted, Record
from kitsunox.evaluation.dataset import PROSPECTIVE, EvalDataset, EvalSample, Shape
from kitsunox.evaluation.labels import LabelSet

SPLIT_KEY: Final = b"kitsunox-step4-split-v1"
SPLIT_SUFFIX: Final = ".split"
Half = Literal["tune", "held"]
TUNE: Final[Half] = "tune"
HELD: Final[Half] = "held"
HALVES: Final[tuple[Half, ...]] = (TUNE, HELD)
# The cells a half is reported in: shape, follow-on or not, and every sample of the half.
HALF_CELLS: Final = ("A", "A/follow-on", "B", "B/follow-on", "all")
UNINSPECTED: Final = "uninspected"


class DatasetSplit(Persisted):
    """Which half each third-party sample of a dataset is in (`EvalSample.key` -> half)."""

    dataset: str
    dataset_sha256: str
    key: str = Field(default=SPLIT_KEY.decode(), description="The HMAC key's text.")
    groups: int = Field(description="Union-find groups (each wholly in one half).")
    halves: dict[str, Half]

    def keys(self, half: Half) -> frozenset[str]:
        return frozenset(k for k, h in self.halves.items() if h == half)


def half_of(ecosystem: str, smallest_name: str) -> Half:
    """The half of a group whose smallest package name is `smallest_name`."""
    digest = hmac.new(SPLIT_KEY, f"{ecosystem}:{smallest_name}".encode(), sha256).digest()
    return TUNE if digest[0] & 1 == 0 else HELD


def in_split(sample: EvalSample) -> bool:
    """Only third-party samples are split; our own runs are judged by the live replay."""
    return sample.source != PROSPECTIVE


def split_groups(
    samples: Sequence[EvalSample], publisher: Callable[[EvalSample], str | None]
) -> list[tuple[EvalSample, ...]]:
    """Union-find over package names and, for shape B, publishers. Groups are returned in
    order of their smallest package name, each group's samples by key."""
    parent: dict[str, str] = {}

    def find(node: str) -> str:
        parent.setdefault(node, node)
        while parent[node] != node:
            parent[node] = parent[parent[node]]
            node = parent[node]
        return node

    for sample in samples:
        name = find(f"n:{sample.ref.name}")
        account = publisher(sample)
        if account and sample.shape is not Shape.A:
            other = find(f"p:{account}")
            if other != name:
                parent[other] = name
    groups: dict[str, list[EvalSample]] = {}
    for sample in samples:
        groups.setdefault(find(f"n:{sample.ref.name}"), []).append(sample)
    out = [tuple(sorted(g, key=lambda s: s.key)) for g in groups.values()]
    return sorted(out, key=lambda g: min(s.ref.name for s in g))


def split_dataset(
    dataset: EvalDataset, dataset_sha256: str, changes: Mapping[str, Change]
) -> DatasetSplit:
    """The split of `dataset`'s third-party samples; `changes` gives each sample's publisher
    (`Change.new.publish.publisher`, as the registry recorded it)."""
    samples = [s for s in dataset.samples if in_split(s)]

    def publisher(sample: EvalSample) -> str | None:
        return changes[sample.key].new.publish.publisher

    halves: dict[str, Half] = {}
    groups = split_groups(samples, publisher)
    for group in groups:
        half = half_of(dataset.ecosystem, min(s.ref.name for s in group))
        for sample in group:
            halves[sample.key] = half
    return DatasetSplit(
        dataset=dataset.name,
        dataset_sha256=dataset_sha256,
        groups=len(groups),
        halves=dict(sorted(halves.items())),
    )


def half_cell(sample: EvalSample) -> str:
    """`A`, `A/follow-on`, `B` or `B/follow-on`."""
    return f"{sample.shape}{'/follow-on' if sample.follow_on else ''}"


def cell_counts(dataset: EvalDataset, split: DatasetSplit) -> dict[str, dict[str, int]]:
    """Samples per half and cell: the split's shape, no results."""
    out: dict[str, dict[str, int]] = {h: dict.fromkeys(HALF_CELLS, 0) for h in HALVES}
    for sample in dataset.samples:
        half = split.halves.get(sample.key)
        if half is not None:
            out[half][half_cell(sample)] += 1
            out[half]["all"] += 1
    return out


class OsvCount(Record):
    """M3's counts under one label set: samples an OSV record covers, and those not caught."""

    labelled: int = 0
    missed: int = 0

    @property
    def miss_rate(self) -> float | None:
        return self.missed / self.labelled if self.labelled else None


class Measures(Record):
    """One half's samples in one cell: M4 (`caught / samples`), `self_known_only`, and M3 per
    label set id."""

    samples: int = 0
    caught: int = 0
    self_known_only: int = 0
    osv: dict[str, OsvCount] = Field(default_factory=dict)

    @property
    def recall(self) -> float | None:
        return self.caught / self.samples if self.samples else None


# Scope (`tune`, `held`, `tune/uninspected`, `held/uninspected`) -> cell -> measures.
HalfMeasures = dict[str, dict[str, Measures]]


@dataclass(frozen=True, slots=True)
class MeasureSpec:
    """What the per-half measures need: the split (and its file's SHA-256), the label sets for
    M3 (by id, the dataset's first) and the inspected samples' keys."""

    split: DatasetSplit
    split_sha256: str
    labels: Mapping[str, LabelSet]
    inspected: frozenset[str] = frozenset()


@dataclass(frozen=True, slots=True)
class Judged:
    """One sample's result for the measures: caught, and caught on its own OSV record alone."""

    caught: bool
    self_known_only: bool = False


def half_measures(
    samples: Iterable[EvalSample], judged: Mapping[str, Judged], spec: MeasureSpec
) -> HalfMeasures:
    """The measures of every split sample in `samples` that has a result in `judged`."""
    tallies: dict[tuple[str, str], Counter[str]] = {}
    for sample in samples:
        half = spec.split.halves.get(sample.key)
        result = judged.get(sample.key)
        if half is None or result is None:
            continue
        counts: Counter[str] = Counter(samples=1, caught=result.caught)
        counts["self_known_only"] = result.caught and result.self_known_only
        for label_id, labels in spec.labels.items():
            covered = bool(labels.match(sample.ref.name, sample.ref.version))
            counts[f"labelled {label_id}"] += covered
            counts[f"missed {label_id}"] += covered and not result.caught
        scopes = [half] + ([] if sample.key in spec.inspected else [f"{half}/{UNINSPECTED}"])
        for scope in scopes:
            for cell in (half_cell(sample), "all"):
                tallies.setdefault((scope, cell), Counter()).update(counts)
    out: HalfMeasures = {}
    for scope in sorted({s for s, _ in tallies}):
        out[scope] = {
            cell: _measures(tallies[scope, cell], spec.labels)
            for cell in HALF_CELLS
            if (scope, cell) in tallies
        }
    return out


def _measures(counts: Counter[str], label_ids: Iterable[str]) -> Measures:
    return Measures(
        samples=counts["samples"],
        caught=counts["caught"],
        self_known_only=counts["self_known_only"],
        osv={
            i: OsvCount(labelled=counts[f"labelled {i}"], missed=counts[f"missed {i}"])
            for i in label_ids
        },
    )


def render_halves(halves: HalfMeasures, *, show_held: bool) -> list[str]:
    """Markdown rows for the measures; the held-out half only when `show_held`."""
    if not halves:
        return []
    label_ids = sorted({i for cells in halves.values() for m in cells.values() for i in m.osv})
    head = "| Half | Cell | Samples | Caught (M4) | Self-known only |"
    head += "".join(f" OSV {i}: labelled | missed (M3) |" for i in label_ids)
    rows = [
        "",
        "Per half (M4: all-sample recall; M3: OSV-labelled miss rate, `LabelSet.match`; "
        "`/uninspected`: without the inspected samples):",
        "",
        head,
        "|---|---|---|---|---|" + "---|---|" * len(label_ids),
    ]
    hidden = 0
    for scope, cells in halves.items():
        if scope.split("/")[0] == HELD and not show_held:
            hidden += 1
            continue
        for cell, m in cells.items():
            row = f"| {scope} | {cell} | {m.samples} | {_rate(m.caught, m.samples)} "
            row += f"| {m.self_known_only} |"
            for label_id in label_ids:
                count = m.osv.get(label_id, OsvCount())
                row += f" {count.labelled} | {_rate(count.missed, count.labelled)} |"
            rows.append(row)
    if hidden:
        rows += ["", "Held-out half not shown (a look: pass --looks-log and --look-note)."]
    return rows


def _rate(count: int, total: int) -> str:
    return f"{count} ({count / total:.2%})" if total else str(count)


def read_keys(path: Path) -> frozenset[str]:
    """Sample keys, one per line (`EvalSample.key`); blank lines and `#` comments skipped."""
    keys = set()
    for line in path.read_text().splitlines():
        text = line.split("#", 1)[0].strip()
        if text:
            keys.add(text)
    return frozenset(keys)


LOOK_PREFIX: Final = "- look "


def looks_so_far(log: Path) -> int:
    """How many looks `log` records."""
    if not log.exists():
        return 0
    return sum(line.startswith(LOOK_PREFIX) for line in log.read_text().splitlines())


def record_look(log: Path, *, at: datetime, what: str, note: str) -> int:
    """Append one look at held-out results to `log` (created with a heading if missing) and
    return its number (the first is 1)."""
    number = looks_so_far(log) + 1
    if not log.exists():
        log.parent.mkdir(parents=True, exist_ok=True)
        log.write_text("# Held-out looks (decision 0032)\n\n")
    clean = " ".join(note.split())
    with log.open("a") as handle:
        handle.write(f"{LOOK_PREFIX}{number}: {at:%Y-%m-%dT%H:%MZ} {what} ({clean})\n")
    return number
