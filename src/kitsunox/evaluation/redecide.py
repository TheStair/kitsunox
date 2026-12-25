"""`eval redecide`: what removing or demoting findings would do to a dataset, re-decided from
its `full` dump without reading any file again (step 4 W1).

A noise cut (a rule that stops firing on unchanged install code, a rule demoted to LOW, a
wider LOW cap) can only lose reports, never add them, so the stored analysis is enough to
measure it. Each sample's row (`funnel_eval.SampleRow`) is changed as the cut would change it,
then re-decided as `FunnelPredictor` re-decides it: the gates, then Stage 4 (`correlate`)
with the sample's own watchlist and the pinned dependency records. So a removed Stage 2
finding also changes what Stage 4 does with it (whether it compares the repository, what
`explained` lowers). The cut is applied again to Stage 4's own findings, and the version is
decided on the result (`Cuts.reports`).

The cuts:

- `remove RULE` drops its findings; `demote RULE` makes them LOW with weight at most 1;
  either with `:unchanged` acts only where gate 2 found the install code unchanged
  (`GateInputs.install_unchanged`, the definition the brief's options A and E use);
- `weak RULE` adds a rule to `WEAK_ALONE` (its MEDIUM no longer reports on its own);
- `low_only_mode` decides with another `scoring.LOW_ONLY_MODE` (`J`: every LOW-only rule
  capped together at `GENERIC_LOW_CAP`; `K2`: the same unless two account rules fired; step 4
  W14).

Stage 1's own decision (before gate 1) stays as recorded, so for the `funnel` variant a removed
Stage 1 finding does not change gate 1; the `full` variant has no gate after gate 1.

The result (`Redecision`) is the report before and after, and per scope (`tune/malicious`,
`held/malicious`, `unsplit/benign`, ...) how many samples stop being reported and how many
start (always 0 for a removal), with the OSV-labelled share. Samples that change are listed by
key, except held-out ones (decision 0032).
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Final, Literal

from pydantic import Field

from kitsunox.core.models import Candidate, Change, Finding, Persisted, Record, Severity
from kitsunox.core.scoring import (
    LOW_ONLY_MODE,
    REPORT_SCORE,
    REPORT_SEVERITY,
    WEAK_ALONE,
    LowOnlyMode,
    at_least,
    score,
)
from kitsunox.evaluation.dataset import EvalDataset, EvalSample
from kitsunox.evaluation.funnel_eval import Decided, SampleRow, Variant, decide_row, outcome
from kitsunox.evaluation.labels import LabelSet
from kitsunox.evaluation.metrics import EvalReport, Outcome, evaluate, judge
from kitsunox.evaluation.split import HELD, MeasureSpec, render_halves
from kitsunox.evaluation.static_eval import EVAL_SALT, FunnelPredictor
from kitsunox.stages.correlate import decide
from kitsunox.util.hashing import sha256_hex

Action = Literal["remove", "demote"]
UNCHANGED: Final = "unchanged"
UNSPLIT: Final = "unsplit"


@dataclass(frozen=True, slots=True)
class Cut:
    """Remove or demote one rule's findings, everywhere or only on unchanged install code."""

    action: Action
    rule: str
    only_unchanged: bool = False

    @classmethod
    def parse(cls, action: Action, text: str) -> Cut:
        """`RULE` or `RULE:unchanged`."""
        rule, _, when = text.partition(":")
        if not rule or when not in ("", UNCHANGED):
            raise ValueError(f"{text!r}: expected RULE or RULE:{UNCHANGED}")
        return cls(action=action, rule=rule, only_unchanged=bool(when))

    def __str__(self) -> str:
        return f"{self.action} {self.rule}{':' + UNCHANGED if self.only_unchanged else ''}"

    def apply(self, finding: Finding, unchanged: bool) -> Finding | None:
        if finding.rule_id != self.rule or (self.only_unchanged and not unchanged):
            return finding
        if self.action == "remove":
            return None
        return finding.model_copy(
            update={"severity": Severity.LOW, "weight": min(finding.weight, 1.0)}
        )


@dataclass(frozen=True, slots=True)
class Cuts:
    """Everything one re-decision changes."""

    cuts: tuple[Cut, ...] = ()
    weak: frozenset[str] = field(default_factory=frozenset)
    low_only_mode: LowOnlyMode = LOW_ONLY_MODE

    @property
    def other_mode(self) -> bool:
        return self.low_only_mode != LOW_ONLY_MODE

    @property
    def empty(self) -> bool:
        return not self.cuts and not self.weak and not self.other_mode

    @property
    def labels(self) -> tuple[str, ...]:
        out = [str(c) for c in self.cuts] + [f"weak {r}" for r in sorted(self.weak)]
        return (*out, *([f"low-only-mode {self.low_only_mode}"] if self.other_mode else []))

    def findings(self, findings: Iterable[Finding], unchanged: bool) -> tuple[Finding, ...]:
        out: list[Finding] = []
        for finding in findings:
            current: Finding | None = finding
            for cut in self.cuts:
                if current is None:
                    break
                current = cut.apply(current, unchanged)
            if current is not None:
                out.append(current)
        return tuple(out)

    def row(self, row: SampleRow) -> SampleRow:
        """The row with its Stage 1-3 findings cut."""
        if not self.cuts:
            return row
        unchanged = install_unchanged(row)
        update: dict[str, object] = {"stage1": self.findings(row.stage1, unchanged)}
        for stage in ("stage2", "stage3"):
            found: tuple[Finding, ...] | None = getattr(row, stage)
            if found is not None:
                update[stage] = self.findings(found, unchanged)
        return row.model_copy(update=update)

    def reports(self, findings: Iterable[Finding]) -> bool:
        """Stage 4's report decision on these findings, with the extra weak rules and the
        LOW-only mode. Without either it is `correlate.decide`'s own."""
        found = tuple(findings)
        if not self.weak and not self.other_mode:
            return decide(found).forwarded
        weak = WEAK_ALONE | self.weak
        severe = any(
            at_least(f.severity, REPORT_SEVERITY)
            and (f.rule_id not in weak or at_least(f.severity, Severity.HIGH))
            for f in found
        )
        return severe or score(found, mode=self.low_only_mode) >= REPORT_SCORE

    def candidate(self, candidate: Candidate, unchanged: bool) -> Candidate:
        """Stage 4's output with its own findings cut too, decided again."""
        if self.empty:
            return candidate
        findings = self.findings(candidate.findings, unchanged)
        *earlier, last = candidate.history
        reported = self.reports(findings)
        last = last.model_copy(update={"forwarded": reported, "flagged": reported})
        return candidate.model_copy(update={"findings": findings, "history": (*earlier, last)})


def install_unchanged(row: SampleRow) -> bool:
    """Gate 2 read the sample and its base, and their install code is the same."""
    gate2 = row.gate2
    return gate2 is not None and gate2.missing is None and gate2.install_unchanged is True


class Redecider:
    """A predictor that re-decides a `full` dump's rows with `cuts` (`FunnelPredictor`'s
    rows and Stage 4)."""

    def __init__(self, source: FunnelPredictor, cuts: Cuts, variant: Variant = "full") -> None:
        self.source = source
        self.cuts = cuts
        self.variant: Variant = variant
        self.name = f"redecide:{variant}" + (f" [{'; '.join(cuts.labels)}]" if cuts.labels else "")

    def forward(self, change: Change, sample: EvalSample) -> bool:
        return self.outcome(change, sample).forwarded

    def outcome(self, change: Change, sample: EvalSample) -> Outcome:
        row = self.source.rows.get(sample.key)
        if row is None:
            self.source.note("not in the dump (not forwarded)")
            return Outcome(forwarded=False)
        unchanged = install_unchanged(row)
        row = self.cuts.row(row)
        stage4 = self.source.stage4_for(sample)
        found = decide_row(row, Candidate(change=change), stage4, EVAL_SALT)
        cut = Decided(
            path=found.path,
            full=self.cuts.candidate(found.full, unchanged),
            funnel=None if found.funnel is None else self.cuts.candidate(found.funnel, unchanged),
        )
        return outcome(row, cut, self.variant)


class Shift(Record):
    """Samples of one scope that a re-decision stops reporting (`dropped`) or starts reporting
    (`added`), and how many of them an OSV record covers, per label set id."""

    dropped: int = 0
    added: int = 0
    dropped_osv: dict[str, int] = Field(default_factory=dict)
    added_osv: dict[str, int] = Field(
        default_factory=dict,
        description="How many of the added ones an OSV record covers (`eval links`, W23).",
    )


class Redecision(Persisted):
    """One re-decision of a dataset's `full` dump: the report before and after, the shifts by
    scope, and the samples that changed (never held-out ones)."""

    dataset: str
    dataset_sha256: str
    variant: str
    cuts: tuple[str, ...]
    before: EvalReport
    after: EvalReport
    shifts: dict[str, Shift]
    dropped: tuple[str, ...] = ()
    added: tuple[str, ...] = ()

    @property
    def digest(self) -> str:
        """A short id of the cuts, for the file name."""
        return sha256_hex(f"{self.variant}\n{'\n'.join(self.cuts)}".encode())[:12]


def redecide(
    dataset: EvalDataset,
    dataset_sha256: str,
    changes: Mapping[str, Change],
    source: FunnelPredictor,
    cuts: Cuts,
    *,
    labels: Mapping[str, LabelSet],
    measures: MeasureSpec | None = None,
    variant: Variant = "full",
    workers: int = 8,
) -> Redecision:
    """Re-decide every sample without and with `cuts` and compare."""
    base = Redecider(source, Cuts(), variant)
    cut = Redecider(source, cuts, variant)
    before = judge(dataset, changes, base, workers=workers)
    after = judge(dataset, changes, cut, workers=workers)
    halves = measures.split.halves if measures is not None else {}
    tallies: dict[str, Counter[str]] = {}
    dropped: list[str] = []
    added: list[str] = []
    for sample, (was, _), (now, _) in zip(dataset.samples, before, after, strict=True):
        if was == now:
            continue
        half = halves.get(sample.key)
        tally = tallies.setdefault(f"{half or UNSPLIT}/{sample.label}", Counter())
        tally["dropped" if was else "added"] += 1
        if was:
            for label_id, label_set in labels.items():
                tally[label_id] += bool(label_set.match(sample.ref.name, sample.ref.version))
        if half != HELD:
            (dropped if was else added).append(sample.key)
    shifts = {
        scope: Shift(
            dropped=tally["dropped"],
            added=tally["added"],
            dropped_osv={i: tally[i] for i in labels} if tally["dropped"] else {},
        )
        for scope, tally in sorted(tallies.items())
    }
    return Redecision(
        dataset=dataset.name,
        dataset_sha256=dataset_sha256,
        variant=variant,
        cuts=cuts.labels,
        before=evaluate(dataset, dataset_sha256, changes, base, measures=measures, results=before),
        after=evaluate(dataset, dataset_sha256, changes, cut, measures=measures, results=after),
        shifts=shifts,
        dropped=tuple(sorted(dropped)),
        added=tuple(sorted(added)),
    )


def render_redecision(result: Redecision, *, show_held: bool) -> str:
    """Markdown: the shifts (aggregates for every scope), the samples that changed (never
    held-out), and the per-half measures before and after (the held-out half only when
    `show_held`, a look)."""
    label_ids = result.after.osv_labels or tuple(
        sorted({i for s in result.shifts.values() for i in s.dropped_osv})
    )
    rows = [
        f"Re-decided `{result.dataset}` (sha256 `{result.dataset_sha256[:12]}`), "
        f"variant `{result.variant}`, cuts: {'; '.join(result.cuts) or 'none'}",
        "",
        "| Scope | Dropped | of them OSV-labelled | Added |",
        "|---|---|---|---|",
    ]
    for scope, shift in result.shifts.items():
        osv = ", ".join(f"{shift.dropped_osv.get(i, 0)} ({i})" for i in label_ids) or "-"
        rows.append(f"| {scope} | {shift.dropped} | {osv} | {shift.added} |")
    if not result.shifts:
        rows.append("| (none) | 0 | 0 | 0 |")
    for title, keys in (("Dropped", result.dropped), ("Added", result.added)):
        if keys:
            rows += ["", f"{title} (held-out samples are never listed):", ""]
            rows += [f"- {k}" for k in keys]
    shown = [("Before", result.before)] + ([("After", result.after)] if result.cuts else [])
    for title, report in shown:
        halves = render_halves(report.halves, show_held=show_held)
        if halves:
            rows += ["", f"**{title}**", *halves]
    return "\n".join(rows) + "\n"
