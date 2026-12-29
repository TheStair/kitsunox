"""The funnel in the evaluation (step 3 W7): each sample analysed once by every stage it reaches,
written as one row, and re-decided from that row by the predictors that compare the gates.

The `full` collector (`evaluation/static_eval.FullCollector`) runs the live stages on every
sample of a dataset: Stage 1 with its intel, gate 1, then for the versions gate 1 passes Stages 2
and 3 (`stages/static.analyse_batch`, `stages/ast.analyse_batch`, which record gates 2 and 3),
and keeps what Stage 4 needs (the repository comparison, the git dependencies). Each sample
becomes a `SampleRow`: a ledger row (`evaluation/ledger.LedgerRow`) plus the findings by stage
and the gates' inputs. The rows are written to
`eval/reports/<ecosystem>/<dataset>--full.samples.jsonl.zst` (`dump_path`), after a
`SampleDumpHeader` line.

`decide_row` re-decides a row without re-reading any file: the gates (`stages/funnel`) in
order, over the stored findings and gate-2 inputs, then Stage 4 (`stages/correlate.correlate`,
through the caller's `Stage4`) twice:

- **full:** every stage that ran, with today's `wants_repo` (no gate after gate 1; this is
  `pipeline+4` with the LOW fix, and the live shadow mode);
- **funnel:** what enforce mode would do: Stage 4 only for a version that enters it through the
  gates or a git dependency, on the findings of the stages it reached, comparing with its
  repository only when enforce would (`would_compare`: entered through the gates with a
  signal). An audit entry is left out, as the live headline leaves it out; the evaluation's
  audit draws use `funnel.TEST_SALT`, not a deployment's secret, so they only illustrate.

`Outcome` (`evaluation/metrics.py`) carries both answers, so a report puts `full` and `funnel`
side by side and counts each gate's losses.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator, Mapping
from compression import zstd
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Literal

from pydantic import Field

from kitsunox import __version__
from kitsunox.core.models import (
    Candidate,
    Entered,
    Finding,
    Persisted,
    Record,
    Severity,
    StageDecision,
)
from kitsunox.core.scoring import at_least, score
from kitsunox.evaluation.ledger import LedgerRow, ledger_row
from kitsunox.evaluation.metrics import Outcome
from kitsunox.stages.correlate import (
    SourceDependency,
    compare_outcome,
    decide,
    wants_repo,
)
from kitsunox.stages.funnel import (
    TEST_SALT,
    CodeDiff,
    CodeFacts,
    GateDecision,
    gate2_diff,
    gate3,
    recorded,
    report_via,
    signal,
    stage4_entry,
)
from kitsunox.stages.repo import RepoComparison
from kitsunox.stages.static import Unavailable
from kitsunox.stages.triage import gated
from kitsunox.util.files import atomic_write

# The suffix of a dataset's `full` dump, next to its reports (`dump_path`).
DUMP_SUFFIX: Final = "--full.samples.jsonl.zst"
ZSTD_LEVEL: Final = 10
# The rule whose finding is the release's own OSV record (`npm.known-malware.self`): a report
# that rests on it alone is counted apart (`Outcome.self_known_only`), since Stage 1 has it.
SELF_KNOWN: Final = "npm.known-malware.self"
# The rules that read OSV's records of the package itself: also the one for the release after a
# named one (decision 0049).
OSV_KNOWN: Final = frozenset({SELF_KNOWN, "npm.known-malware.previous"})
STAGE_NAMES: Final = ("1", "2", "3")

Variant = Literal["full", "funnel", "funnel@1", "funnel@2", "funnel@3"]
# Stage 4 for one sample: correlate `candidate` with this repository comparison and these git
# dependencies, in the sample's context (its `as_of`, watchlist, dependency lookups).
Stage4 = Callable[[Candidate, RepoComparison | None, tuple[SourceDependency, ...]], Candidate]


class GateInputs(Record):
    """What gate 2 decides a sample on (`funnel.CodeDiff`, or why its files are missing), with
    the sizes of the runnable-file indexes it compared (`funnel.runnable_index`)."""

    missing: str | None = Field(default=None, description="Why its files were not read.")
    missing_transient: bool = False
    install: tuple[str, ...] = Field(default=(), description="Its install sources' paths.")
    install_unchanged: bool | None = Field(
        default=None,
        description="Its install code equals its previous release's "
        "(`funnel.install_fingerprint`); None: unknown (no base, or not read whole). Dumps "
        "written before step 4 W10 say False for both.",
    )
    no_base: str | None = Field(default=None, description="Why there is no usable base.")
    manifest_entry: bool = False
    changed: int = Field(default=0, description="Runnable files changed, added or removed.")
    runnable: int = Field(default=0, description="Its runnable files.")
    base_runnable: int | None = Field(default=None, description="Its base's; None: no base.")

    @property
    def base_available(self) -> bool:
        """The sample's files and its previous release's were both read, whole."""
        return self.missing is None and self.no_base is None

    def diff(self) -> CodeDiff | Unavailable:
        if self.missing is not None:
            return Unavailable(reason=self.missing, transient=self.missing_transient)
        return CodeDiff(
            install=self.install,
            install_unchanged=self.install_unchanged,
            no_base=self.no_base,
            manifest_entry=self.manifest_entry,
            changed=self.changed,
        )

    @classmethod
    def of(
        cls, diff: CodeDiff | Unavailable, facts: CodeFacts | None, base: CodeFacts | None
    ) -> GateInputs:
        if isinstance(diff, Unavailable):
            return cls(missing=diff.reason, missing_transient=diff.transient)
        return cls(
            install=diff.install,
            install_unchanged=diff.install_unchanged,
            no_base=diff.no_base,
            manifest_entry=diff.manifest_entry,
            changed=diff.changed,
            runnable=len(facts.runnable) if facts else 0,
            base_runnable=len(base.runnable) if base else None,
        )


class SampleRow(LedgerRow):
    """One sample as the `full` collector analysed it: its ledger row (the live semantics of
    every field, from the full analysis's decisions) plus what re-deciding it needs. Stage 2
    and Stage 3 fields are None when the stage did not run (gate 1 dropped it)."""

    sample: str = Field(description="`EvalSample.key`.")
    stage1_decision: StageDecision = Field(
        description="Stage 1's own decision (`triage.triage`), before gate 1."
    )
    stage1: tuple[Finding, ...] = Field(default=(), description="Metadata and intel findings.")
    stage2: tuple[Finding, ...] | None = None
    static: StageDecision | None = Field(
        default=None, description="Stage 2's decision, gate 2's recorded."
    )
    gate2: GateInputs | None = None
    stage3: tuple[Finding, ...] | None = None
    ast: StageDecision | None = Field(
        default=None, description="Stage 3's decision, gate 3's recorded."
    )
    repo: RepoComparison | None = Field(
        default=None,
        description="The repository comparison, made when today's `wants_repo` or enforce's "
        "`would_compare` asks for it.",
    )
    sources: tuple[SourceDependency, ...] = Field(
        default=(), description="Its git dependencies, read uncapped."
    )
    git_dependency: bool = Field(default=False, description="It has a git dependency to read.")
    would_cap: int = Field(
        default=0,
        description="Dependency names over the live per-package lookup cap "
        "(`intel.MAX_LOOKUPS_PER_RELEASE`); the evaluation looked them up anyway.",
    )


class SampleDumpHeader(Persisted):
    """The first line of a `full` dump: what it was computed from."""

    dataset: str
    dataset_sha256: str
    written_by: str = __version__
    labels: str | None = Field(description="The label set Stage 1's intel used: the dataset's.")
    watchlists: dict[str, str | None] = Field(
        description="Run or sample set id -> the watchlist its samples were imported with."
    )
    pipeline: dict[str, str] = Field(description="Rule-set fingerprints of every stage.")
    gates: dict[str, object] = Field(description="`funnel.gates_fingerprint` (test salt).")
    samples: int
    notes: dict[str, int] = Field(default_factory=dict)


def dump_path(reports: Path, ecosystem: str, dataset: str) -> Path:
    """Where dataset `dataset`'s `full` dump lives, under the reports directory."""
    return reports / ecosystem / f"{dataset}{DUMP_SUFFIX}"


def write_dump(path: Path, header: SampleDumpHeader, rows: Iterable[SampleRow]) -> None:
    """The header and the rows (by sample key), zstd-compressed, written atomically."""
    compressor = zstd.ZstdCompressor(level=ZSTD_LEVEL)
    out = bytearray(compressor.compress(header.model_dump_json().encode() + b"\n"))
    for row in sorted(rows, key=lambda r: r.sample):
        out += compressor.compress(row.model_dump_json(exclude_defaults=True).encode() + b"\n")
    out += compressor.flush()
    atomic_write(path, bytes(out))


def read_dump(path: Path) -> tuple[SampleDumpHeader, Iterator[SampleRow]]:
    """The header and the rows, one at a time."""
    handle = zstd.open(path, "rb")
    try:
        header = SampleDumpHeader.load_json(handle.readline())
    except BaseException:
        handle.close()
        raise

    def rows() -> Iterator[SampleRow]:
        with handle:
            for line in handle:
                if line.strip():
                    yield SampleRow.model_validate_json(line)

    return header, rows()


@dataclass(frozen=True, slots=True)
class FunnelPath:
    """A sample through the gates: the sample after each stage that ran (`stages[0]` Stage 1,
    then 2 and 3), each stage's gate recorded on its decision; how enforce mode lets it into
    Stage 4 (`entered`); how many stages the funnel reads before a gate stops it (`reached`,
    1-3, audits ignored), and that gate (`stop`)."""

    stages: tuple[Candidate, ...]
    entered: Entered | None
    reached: int
    stop: GateDecision | None

    @property
    def last(self) -> Candidate:
        return self.stages[-1]

    @property
    def would_compare(self) -> bool:
        """Enforce mode compares it with its repository: entered through the gates with a
        signal (audits aside: the evaluation has none to compare)."""
        return self.entered == "gates" and signal(self.last.findings)


def funnel_path(row: SampleRow, candidate: Candidate, salt: bytes = TEST_SALT) -> FunnelPath:
    """The gates over `row`'s stored findings, in order: gate 1 (`triage.gated`, as live, on
    Stage 1's own decision), gate 2 (`funnel.gate2_diff` on the stored `GateInputs`), gate 3.
    `candidate`: the sample's change with no findings or history (its `Candidate`)."""
    current = candidate.model_copy(
        update={"findings": row.stage1, "history": (row.stage1_decision,)}
    )
    (current,) = gated((current,), salt)
    stages = [current]
    if row.static is not None and row.stage2 is not None and row.gate2 is not None:
        current = current.model_copy(update={"findings": current.findings + row.stage2})
        decision = recorded(row.static, gate2_diff(current, row.gate2.diff()), current, salt)
        current = current.model_copy(update={"history": (*current.history, decision)})
        stages.append(current)
        if row.ast is not None and row.stage3 is not None:
            current = current.model_copy(update={"findings": current.findings + row.stage3})
            decision = recorded(row.ast, gate3(current), current, salt)
            current = current.model_copy(update={"history": (*current.history, decision)})
            stages.append(current)
    gates = [GateDecision.parse(s.history[-1].code or "") for s in stages]
    stop = next((i for i, gate in enumerate(gates) if not gate.passed), None)
    return FunnelPath(
        stages=tuple(stages),
        entered=stage4_entry(current, git_dependency=row.git_dependency),
        reached=stop + 1 if stop is not None else len(stages),
        stop=gates[stop] if stop is not None else None,
    )


def stage4_decided(
    candidate: Candidate,
    path: FunnelPath,
    row: SampleRow,
    stage4: Stage4,
    *,
    compare: bool,
) -> Candidate:
    """Stage 4 on `candidate`, its decision recorded as `correlate_run` records it: the entry
    (or the stopping gate's code), the score, `via` on a report, the comparison's outcome
    (`compare`: the comparison was wanted) and `would_compare`."""
    repo = row.repo if compare else None
    out = stage4(candidate, repo, row.sources)
    *earlier, decision = out.history
    entered = path.entered
    decision = decision.model_copy(
        update={
            "code": (
                GateDecision("g4", True, entered).encode()
                if entered is not None
                else path.stop.encode()
                if path.stop is not None
                else None
            ),
            "entered": entered,
            "score": score(out.findings),
            "via": report_via(entered) if decision.forwarded else None,
            "compare": compare_outcome(repo, False) if compare else None,
            "would_compare": path.would_compare,
        }
    )
    return out.model_copy(update={"history": (*earlier, decision)})


@dataclass(frozen=True, slots=True)
class Decided:
    """A row re-decided: the path, Stage 4 over every stage that ran (`full`) and, for a
    version enforce lets in through the gates or a git dependency, Stage 4 over the stages it
    reached (`funnel`, None otherwise)."""

    path: FunnelPath
    full: Candidate
    funnel: Candidate | None

    @property
    def full_reported(self) -> bool:
        return self.full.history[-1].forwarded

    @property
    def funnel_reported(self) -> bool:
        return self.funnel is not None and self.funnel.history[-1].forwarded


def decide_full(
    row: SampleRow, candidate: Candidate, stage4: Stage4, salt: bytes = TEST_SALT
) -> tuple[FunnelPath, Candidate]:
    """The path and Stage 4 over every stage that ran, with today's `wants_repo`."""
    path = funnel_path(row, candidate, salt)
    return path, stage4_decided(path.last, path, row, stage4, compare=wants_repo(path.last))


def decide_row(
    row: SampleRow, candidate: Candidate, stage4: Stage4, salt: bytes = TEST_SALT
) -> Decided:
    """`full` and `funnel` for one row (see the module docstring)."""
    path, full = decide_full(row, candidate, stage4, salt)
    funnel = None
    if path.entered in ("gates", "git-dependency"):
        reached = path.stages[path.reached - 1]
        funnel = stage4_decided(reached, path, row, stage4, compare=path.would_compare)
    return Decided(path=path, full=full, funnel=funnel)


def with_ledger(row: SampleRow, full: Candidate) -> SampleRow:
    """`row` with its ledger fields set from the full analysis (`ledger.ledger_row`)."""
    ledger = ledger_row(full, {}, {})
    return row.model_copy(update=ledger.model_dump())


def _flags(findings: Iterable[Finding]) -> bool:
    return any(at_least(f.severity, Severity.MEDIUM) for f in findings)


def stage_findings(row: SampleRow, stage: int) -> tuple[Finding, ...]:
    """The findings stage `stage` (1-3) added; Stage 1's include its intel's."""
    return {1: row.stage1, 2: row.stage2 or (), 3: row.stage3 or ()}[stage]


def funnel_flags(row: SampleRow, path: FunnelPath, stages: int) -> bool:
    """`funnel@N`: a stage the funnel reads, up to stage `stages`, flagged the sample (one of
    its own findings reached MEDIUM), with no Stage 4."""
    return any(_flags(stage_findings(row, k)) for k in range(1, min(stages, path.reached) + 1))


def deciding_stages(row: SampleRow, before: Candidate, after: Candidate) -> tuple[str, ...]:
    """The stages (`1`-`3`, `4`) with a finding above INFO in Stage 4's output `after`, whose
    input was `before` (Stage 4 keeps its input's findings in order, `explained` only lowers
    some, and appends its own)."""
    bounds: list[tuple[str, int, int]] = []
    start = 0
    for name, findings in zip(
        STAGE_NAMES, (row.stage1, row.stage2 or (), row.stage3 or ()), strict=True
    ):
        end = min(start + len(findings), len(before.findings))
        bounds.append((name, start, end))
        start = end
    bounds.append(("4", len(before.findings), len(after.findings)))
    return tuple(
        name
        for name, lo, hi in bounds
        if any(f.severity is not Severity.INFO for f in after.findings[lo:hi])
    )


def self_known_only(findings: Iterable[Finding]) -> bool:
    """A report that rests on the package's own OSV records: without `OSV_KNOWN`'s findings it
    would not be reported."""
    found = tuple(findings)
    if not any(f.rule_id in OSV_KNOWN for f in found):
        return False
    return not decide([f for f in found if f.rule_id not in OSV_KNOWN]).forwarded


def outcome(row: SampleRow, decided: Decided, variant: Variant) -> Outcome:
    """The `Outcome` of `variant` for one re-decided row."""
    path = decided.path
    if variant == "full":
        forwarded = decided.full_reported
    elif variant == "funnel":
        forwarded = decided.funnel_reported
    else:
        forwarded = funnel_flags(row, path, int(variant.removeprefix("funnel@")))
    report: tuple[Candidate, Candidate] | None = None
    if decided.funnel is not None and decided.funnel_reported:
        report = (path.stages[path.reached - 1], decided.funnel)
    elif decided.full_reported:
        report = (path.last, decided.full)
    stop = path.stop
    return Outcome(
        forwarded=forwarded,
        exit=None if stop is None else "no-files" if stop.verb == "exit" else stop.gate,
        exit_code=stop.code if stop is not None else None,
        entered=path.entered,
        funnel_reported=decided.funnel_reported,
        full_reported=decided.full_reported,
        base_available=row.gate2.base_available if row.gate2 is not None else False,
        self_known_only=report is not None and self_known_only(report[1].findings),
        deciding_stages=deciding_stages(row, *report) if report is not None else (),
    )


def rows_by_sample(rows: Iterable[SampleRow]) -> Mapping[str, SampleRow]:
    return {row.sample: row for row in rows}
