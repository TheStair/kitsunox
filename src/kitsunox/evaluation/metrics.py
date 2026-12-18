"""Score a forwarding decision against an evaluation dataset.

A `Predictor` answers the one question every stage answers: forward this change to the next,
more expensive stage, or clear it? Baselines show what the pipeline's policy does with no
detection at all.

A predictor may also give each sample's `Outcome` (step 3 W7: `full`, `funnel`, `funnel@N`):
where the funnel's gates stop it, how it enters Stage 4, and whether the funnel and full
analysis report it. The report then gets, per cell, both recalls side by side, each gate's
losses (`GateCell`) and the follow-on pair (`FunnelCell`).
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Mapping
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from typing import Literal, Protocol

from pydantic import Field

from kitsunox.core.models import Change, Entered, Persisted, Record
from kitsunox.core.rules import RuleContext
from kitsunox.evaluation.dataset import PROSPECTIVE, EvalDataset, EvalSample, Label, cell_key
from kitsunox.evaluation.split import (
    HELD,
    HalfMeasures,
    Judged,
    MeasureSpec,
    half_measures,
    render_halves,
)
from kitsunox.stages.triage import triage

# Where the funnel stops a version (`evaluation/ledger.Exit`): the first gate that drops it,
# or `no-files` (gate 2's operational exit).
GateExit = Literal["g1", "g2", "g3", "no-files"]
GATE_ROWS: tuple[GateExit, ...] = ("g1", "g2", "no-files", "g3")


class Predictor(Protocol):
    """Forward or clear one change. `sample` says where the change came from (e.g. which
    external dataset), for predictors that need the package files. Must be thread-safe:
    `evaluate` calls it in parallel. A predictor with an `outcome` method (`OutcomePredictor`)
    is asked that instead, and its `Outcome.forwarded` is its decision."""

    name: str

    def forward(self, change: Change, sample: EvalSample) -> bool: ...


class Outcome(Record):
    """One sample through the funnel (step 3 W7): `forwarded` is the predictor's own decision
    (`forward()`); the rest is the same whichever funnel predictor asks.

    - `exit`, `exit_code`: the first gate that does not pass it (as the ledger's `exit`; set
      even when a git dependency or an audit still carries it into Stage 4).
    - `entered`: how enforce mode lets it into Stage 4 (`funnel.stage4_entry`); None: it
      doesn't.
    - `funnel_reported`: enforce mode reports it (`via` funnel: entered through the gates or a
      git dependency; audits are left out, as from the live headline). `full_reported`: Stage
      4 reports it with every stage that ran and today's `wants_repo` (no gate after gate 1).
    - `base_available`: its files and its previous release's were both read whole (gate 2 can
      only drop a version that has a base).
    - `self_known_only`: the report rests on `npm.known-malware.self` alone (Stage 1 has it
      since decision 0029).
    - `deciding_stages`: the stages (`1`-`4`) with a finding above INFO in that report."""

    forwarded: bool
    exit: GateExit | None = None
    exit_code: str | None = None
    entered: Entered | None = None
    funnel_reported: bool = False
    full_reported: bool = False
    base_available: bool = False
    self_known_only: bool = False
    deciding_stages: tuple[str, ...] = ()


class OutcomePredictor(Predictor, Protocol):
    def outcome(self, change: Change, sample: EvalSample) -> Outcome: ...


class ForwardAll:
    """Upper bound on recall and worst case for cost: every change goes on."""

    name = "forward-all"

    def forward(self, change: Change, sample: EvalSample) -> bool:
        return True


class PopularityOnly:
    """The watchlist half of the forward policy (roadmap decision 3) with no Stage 1 signals:
    what popularity alone would send to the tarball stages."""

    name = "popularity-only"

    def forward(self, change: Change, sample: EvalSample) -> bool:
        return bool(change.popularity and change.popularity.watched)


class Triage:
    """Stage 1 with its forward policy: rules at MEDIUM or above, a watched package, or a code
    route to Stage 2 (new package, grown size). Pass-through here is the share of releases
    whose tarballs Stage 2 fetches. Rules only see the change, so the `as_of` they get is the
    release's own publish time."""

    name = "stage1"
    forward_watched = True
    route_code = True

    def forward(self, change: Change, sample: EvalSample) -> bool:
        decision = triage(
            change,
            _context(change),
            forward_watched=self.forward_watched,
            route_code=self.route_code,
        ).history[-1]
        return decision.forwarded


class TriageRulesOnly(Triage):
    """Stage 1 rules alone: what Stage 1 flags by itself."""

    name = "stage1-rules"
    forward_watched = False
    route_code = False


def _context(change: Change) -> RuleContext:
    published = change.new.publish.published_at
    return RuleContext(as_of=published or datetime(1970, 1, 1, tzinfo=UTC))


PREDICTORS: dict[str, Callable[[], Predictor]] = {  # need nothing but the change
    p.name: p for p in (ForwardAll, PopularityOnly, Triage, TriageRulesOnly)
}


class Cell(Record):
    total: int = 0
    forwarded: int = 0

    @property
    def rate(self) -> float | None:
        return self.forwarded / self.total if self.total else None


class GateCell(Record):
    """One gate's work on a cell's samples: how many it decided (the funnel reached it), how
    many it dropped (`no-files`: exited), and of those how many full analysis reports while
    the funnel doesn't (`gate_loss`) or doesn't report either (`rule_loss`)."""

    decided: int = 0
    dropped: int = 0
    gate_loss: int = 0
    rule_loss: int = 0


class FunnelCell(Record):
    """A cell's samples through the funnel (`Outcome`s): reports by full analysis and by the
    funnel, each with the follow-on pair (the evaluation has no follow-on pass: `*_upper`
    also counts a follow-on sample whose previous release's sample was reported), the reports
    only the funnel makes (must be 0), those resting on the release's own OSV record alone, how
    the samples entered Stage 4, each gate's `GateCell`, and gate 2's split by whether the
    sample had a base (`base` / `no-base`)."""

    full: int = 0
    full_upper: int = 0
    funnel: int = 0
    funnel_upper: int = 0
    funnel_not_full: int = 0
    self_known_only: int = 0
    entered: dict[str, int] = Field(default_factory=dict)
    gates: dict[str, GateCell] = Field(default_factory=dict)
    gate2_base: dict[str, GateCell] = Field(default_factory=dict)


class EvalReport(Persisted):
    SCHEMA_VERSION = 2
    schema_version: int = 2

    dataset: str
    dataset_sha256: str
    predictor: str
    cells: dict[str, Cell]
    weighted_pass_through: dict[str, float] = Field(
        description="Benign pass-through re-weighted to the real stratum sizes, by shape and "
        "'all'. Counts provisional samples too."
    )
    forwarded: tuple[str, ...]
    funnel: dict[str, FunnelCell] = Field(
        default_factory=dict,
        description="Per cell, for a predictor that gives `Outcome`s: full and funnel side "
        "by side, and the gates.",
    )
    gate_losses: tuple[str, ...] = Field(
        default=(),
        description="Malicious samples a gate drops that full analysis reports and the funnel "
        "doesn't: `<key> <exit>:<code>`.",
    )
    funnel_not_full: tuple[str, ...] = Field(
        default=(), description="Samples the funnel reports and full analysis doesn't."
    )
    scope: str | None = Field(
        default=None,
        description="The samples evaluated when not the whole dataset (`--subset`, "
        "`--samples-file`; step 4 W1).",
    )
    split_sha256: str | None = Field(
        default=None, description="The dataset's split (`evaluation/split`), when it has one."
    )
    osv_labels: tuple[str, ...] = Field(
        default=(), description="Label set ids M3 is measured under, the dataset's first."
    )
    inspected: int = Field(
        default=0, description="Inspected samples, left out of the `/uninspected` scopes."
    )
    halves: HalfMeasures = Field(
        default_factory=dict,
        description="M3, M4 and `self_known_only` per half and cell (`split.half_measures`).",
    )
    redacted: int = Field(
        default=0,
        description="Held-out samples left out of `forwarded`, `gate_losses` and "
        "`funnel_not_full`: held-out results are aggregates only (decision 0032).",
    )


Result = tuple[bool, Outcome | None]


def judge(
    dataset: EvalDataset,
    changes: Mapping[str, Change],
    predictor: Predictor,
    *,
    workers: int = 8,
) -> list[Result]:
    """Each sample's decision (and `Outcome`, for a predictor that gives one), in the dataset's
    order."""
    judge_one: Callable[[Change, EvalSample], Outcome] | None = getattr(predictor, "outcome", None)

    def one(sample: EvalSample) -> Result:
        change = changes[sample.key]
        if judge_one is not None:
            found = judge_one(change, sample)
            return found.forwarded, found
        return predictor.forward(change, sample), None

    with ThreadPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(one, dataset.samples))


def evaluate(
    dataset: EvalDataset,
    dataset_sha256: str,
    changes: Mapping[str, Change],
    predictor: Predictor,
    *,
    workers: int = 8,
    measures: MeasureSpec | None = None,
    results: list[Result] | None = None,
) -> EvalReport:
    """Cells are keyed `<label>/<shape>[/<source>][/provisional]` (see `cell_key`), plus
    `<label>/all[/<source>]` rollups over settled samples (provisional benign labels may still
    flip). With `measures` (the dataset has a split), the report also gets the per-half
    measures, and held-out samples are left out of its per-sample lists. `results` are the
    samples' results when the caller already has them (`judge`)."""
    tallies: dict[str, list[int]] = {}
    strata: dict[str, list[int]] = {}
    forwarded: list[str] = []

    def add(key: str, hit: bool) -> None:
        cell = tallies.setdefault(key, [0, 0])
        cell[0] += 1
        cell[1] += hit

    if results is None:
        results = judge(dataset, changes, predictor, workers=workers)
    for sample, (hit, _) in zip(dataset.samples, results, strict=True):
        if hit:
            forwarded.append(sample.key)
        add(cell_key(sample), hit)
        if sample.settled:
            add(cell_key(sample, shape="all"), hit)
        if sample.label is Label.BENIGN:
            tally = strata.setdefault(sample.stratum, [0, 0])
            tally[0] += 1
            tally[1] += hit
    outcomes = {s.key: o for s, (_, o) in zip(dataset.samples, results, strict=True) if o}
    funnel, losses, not_full = _funnel_cells(dataset, changes, outcomes)
    halves: HalfMeasures = {}
    held: frozenset[str] = frozenset()
    if measures is not None:
        judged = {
            s.key: Judged(caught=hit, self_known_only=bool(o and o.self_known_only))
            for s, (hit, o) in zip(dataset.samples, results, strict=True)
        }
        halves = half_measures(dataset.samples, judged, measures)
        held = measures.split.keys(HELD) & {s.key for s in dataset.samples}
    return EvalReport(
        dataset=dataset.name,
        dataset_sha256=dataset_sha256,
        predictor=predictor.name,
        cells={k: Cell(total=t, forwarded=f) for k, (t, f) in sorted(tallies.items())},
        weighted_pass_through=_reweight(strata, dataset.population),
        forwarded=tuple(sorted(k for k in forwarded if k not in held)),
        funnel=funnel,
        gate_losses=tuple(x for x in losses if x.split(" ", 1)[0] not in held),
        funnel_not_full=tuple(k for k in not_full if k not in held),
        split_sha256=None if measures is None else measures.split_sha256,
        osv_labels=() if measures is None else tuple(measures.labels),
        inspected=0 if measures is None else len(measures.inspected),
        halves=halves,
        redacted=len(held),
    )


def previous_key(sample: EvalSample, change: Change) -> str | None:
    """The key a sample of the release before `change` has in the same source, if any."""
    if change.previous is None:
        return None
    ref = change.previous.ref
    return str(ref) if sample.source == PROSPECTIVE else f"{sample.source}:{ref}"


def _funnel_cells(
    dataset: EvalDataset, changes: Mapping[str, Change], outcomes: Mapping[str, Outcome]
) -> tuple[dict[str, FunnelCell], tuple[str, ...], tuple[str, ...]]:
    """Per-cell `FunnelCell`s (the same keys as the cells, `all` rollups over settled samples),
    the malicious gate losses and the samples only the funnel reports."""
    cells: dict[str, _FunnelTally] = {}
    losses: list[str] = []
    not_full: list[str] = []
    for sample in dataset.samples:
        found = outcomes.get(sample.key)
        if found is None:
            continue
        before = outcomes.get(previous_key(sample, changes[sample.key]) or "")
        rescued = before if sample.follow_on else None
        full_upper = found.full_reported or bool(rescued and rescued.full_reported)
        funnel_upper = found.funnel_reported or bool(rescued and rescued.funnel_reported)
        gate_loss = found.exit is not None and found.full_reported and not found.funnel_reported
        if gate_loss and sample.label is Label.MALICIOUS:
            losses.append(f"{sample.key} {found.exit}:{found.exit_code}")
        if found.funnel_reported and not found.full_reported:
            not_full.append(sample.key)
        keys = [cell_key(sample)] + ([cell_key(sample, shape="all")] if sample.settled else [])
        for key in keys:
            cells.setdefault(key, _FunnelTally()).add(found, full_upper, funnel_upper)
    return (
        {k: v.freeze() for k, v in sorted(cells.items())},
        tuple(sorted(losses)),
        tuple(sorted(not_full)),
    )


class _FunnelTally:
    """A `FunnelCell` being counted."""

    def __init__(self) -> None:
        self.counts: Counter[str] = Counter()
        self.entered: Counter[str] = Counter()
        self.gates: dict[str, list[int]] = {}
        self.by_base: dict[str, list[int]] = {}

    def add(self, found: Outcome, full_upper: bool, funnel_upper: bool) -> None:
        self.counts.update(
            {
                "full": found.full_reported,
                "full_upper": full_upper,
                "funnel": found.funnel_reported,
                "funnel_upper": funnel_upper,
                "funnel_not_full": found.funnel_reported and not found.full_reported,
                "self_known_only": found.self_known_only,
            }
        )
        self.entered[found.entered or "none"] += 1
        # The gates the funnel reached: gate 1 always; gate 2 (or its exit) after a gate-1
        # pass; gate 3 after a gate-2 pass.
        reached: list[GateExit] = ["g1"]
        if found.exit != "g1":
            reached += ["g2", "no-files"]
            if found.exit not in ("g2", "no-files"):
                reached.append("g3")
        for gate in reached:
            dropped = found.exit == gate
            rows = [self.gates.setdefault(gate, [0, 0, 0, 0])]
            if gate == "g2":
                split = "base" if found.base_available else "no-base"
                rows.append(self.by_base.setdefault(split, [0, 0, 0, 0]))
            for row in rows:
                row[0] += 1
                row[1] += dropped
                row[2] += dropped and found.full_reported and not found.funnel_reported
                row[3] += dropped and not found.full_reported

    def freeze(self) -> FunnelCell:
        return FunnelCell(
            full=self.counts["full"],
            full_upper=self.counts["full_upper"],
            funnel=self.counts["funnel"],
            funnel_upper=self.counts["funnel_upper"],
            funnel_not_full=self.counts["funnel_not_full"],
            self_known_only=self.counts["self_known_only"],
            entered=dict(sorted(self.entered.items())),
            gates=_gate_cells(self.gates, GATE_ROWS),
            gate2_base=_gate_cells(self.by_base, ("base", "no-base")),
        )


def _gate_cells(raw: Mapping[str, list[int]], order: tuple[str, ...]) -> dict[str, GateCell]:
    return {
        k: GateCell(decided=raw[k][0], dropped=raw[k][1], gate_loss=raw[k][2], rule_loss=raw[k][3])
        for k in order
        if k in raw
    }


def _reweight(strata: Mapping[str, list[int]], population: Mapping[str, int]) -> dict[str, float]:
    """Benign strata are sampled equally (500 watched, 500 unwatched), but in the population
    unwatched releases far outnumber watched ones; the raw sample rate would overstate the
    pass-through of anything that forwards watched packages. Estimate each group's rate as the
    population-weighted mean of its strata's sample rates."""
    groups: dict[str, list[str]] = {"all": sorted(strata)}
    for key in strata:
        groups.setdefault(key.split("/")[0], []).append(key)
    result = {}
    for group, keys in sorted(groups.items()):
        weight = sum(population.get(k, 0) for k in keys)
        if weight:
            result[group] = (
                sum(population.get(k, 0) * strata[k][1] / strata[k][0] for k in keys) / weight
            )
    return result


def render_markdown(report: EvalReport, *, show_held: bool = True) -> str:
    """The report as Markdown; the held-out half's measures only when `show_held` (a look)."""
    scope = f", samples `{report.scope}`" if report.scope else ""
    rows = [
        f"Predictor `{report.predictor}` on dataset `{report.dataset}` "
        f"(sha256 `{report.dataset_sha256[:12]}`{scope})",
        "",
        "| Cell | Samples | Forwarded | Rate | Meaning |",
        "|---|---|---|---|---|",
    ]
    for key, cell in report.cells.items():
        rate = "n/a" if cell.rate is None else f"{cell.rate:.1%}"
        meaning = "recall" if key.startswith(Label.MALICIOUS) else "pass-through"
        if key.endswith("/provisional"):
            meaning += " (provisional labels)"
        rows.append(f"| {key} | {cell.total} | {cell.forwarded} | {rate} | {meaning} |")
    if report.weighted_pass_through:
        rows += ["", "Benign pass-through re-weighted to stratum sizes (includes provisional):", ""]
        rows += [f"- {k}: {v:.1%}" for k, v in report.weighted_pass_through.items()]
    if report.funnel:
        rows += _render_funnel(report)
    rows += render_halves(report.halves, show_held=show_held)
    if report.redacted:
        rows += ["", f"Held-out samples never listed one by one: {report.redacted}"]
    return "\n".join(rows) + "\n"


def _rate(count: int, total: int) -> str:
    return f"{count} ({count / total:.1%})" if total else str(count)


def _render_funnel(report: EvalReport) -> list[str]:
    rows = [
        "",
        "Full analysis and the funnel (follow-on pair: lower = reported, upper = also a "
        "follow-on whose previous release was reported):",
        "",
        "| Cell | Samples | full | full upper | funnel | funnel upper | funnel, not full | "
        "self-known only | Entered |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for key, cell in report.funnel.items():
        total = report.cells[key].total if key in report.cells else 0
        entered = ", ".join(f"{k} {v}" for k, v in cell.entered.items())
        rows.append(
            f"| {key} | {total} | {_rate(cell.full, total)} | {_rate(cell.full_upper, total)} "
            f"| {_rate(cell.funnel, total)} | {_rate(cell.funnel_upper, total)} "
            f"| {cell.funnel_not_full} | {cell.self_known_only} | {entered} |"
        )
    rows += [
        "",
        "Gates (dropped: the first gate that stops the sample; gate loss: full analysis "
        "reports it, the funnel doesn't; rule loss: neither does). `g2 base` / `g2 no-base`: "
        "gate 2 split by whether the sample had a base.",
        "",
        "| Cell | Gate | Decided | Dropped | Gate loss | Rule loss |",
        "|---|---|---|---|---|---|",
    ]
    for key, cell in report.funnel.items():
        named = [(gate, row) for gate, row in cell.gates.items()]
        named += [(f"g2 {split}", row) for split, row in cell.gate2_base.items()]
        rows += [
            f"| {key} | {gate} | {row.decided} | {row.dropped} | {row.gate_loss} | "
            f"{row.rule_loss} |"
            for gate, row in named
        ]
    if report.gate_losses:
        rows += ["", "Gate losses (malicious samples):", ""]
        rows += [f"- {loss}" for loss in report.gate_losses]
    rows += ["", f"Funnel reports, full doesn't: {len(report.funnel_not_full)}"]
    rows += [f"- {key}" for key in report.funnel_not_full]
    return rows
