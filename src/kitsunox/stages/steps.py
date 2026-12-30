"""A tick's Stages 0 to 3, each in a process of its own (decision 0053), as Stage 4 is (0047).

Python keeps most of the memory a stage has used after the stage has freed it, so in one process
every stage starts on top of the largest one before it. In its own process a stage gives all of
it back when it ends, and one that stops making progress, or dies, is ended with a
`StepStoppedError` instead of holding the tick. Nothing a stage writes depends on this.

A stage's output stays in the run directory; only what the tick's log line and the capture need
comes back (`Triaged`, `Read`, a count). The caller holds `DataDir.lock()` meanwhile: the
children take no lock, and end if the caller does."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime
from functools import partial
from pathlib import Path
from typing import Final

from kitsunox.core.models import Candidate, PackageBatch
from kitsunox.core.run import DataDir, IngestRequest, RunManifest, record_ingest
from kitsunox.core.split import SplitPlan, split_run
from kitsunox.ecosystems.npm.registry import NpmEcosystem
from kitsunox.stages.ast import remove_answers
from kitsunox.stages.capture import CaptureTarget, capture_targets
from kitsunox.stages.code import run_code_stage
from kitsunox.stages.funnel import FunnelMode
from kitsunox.stages.intel import run_triage_stage
from kitsunox.stages.static import needs_retry, record_static
from kitsunox.util.files import output_temp
from kitsunox.util.guarded import Progress, limit_malloc, run_guarded

# Stages 0 and 2 are ended after this long without finishing one package or version, or receiving
# any of a download, on any thread (as `review.STALL_LIMIT`). A failed request counts as finished.
STALL_LIMIT: Final = 30 * 60.0
# Stage 1 reports only its registry lookups and their downloads. All the rest it does in silence:
# 4.5 minutes for 78,242 changes, more when the unit is throttled.
STAGE1_STALL_LIMIT: Final = 2 * 3600.0
# Stage 3 reports only whole batches, in order, and one can hold hundreds of versions at about
# 1.6 s each (two processes, 2026-12-29).
STAGE3_STALL_LIMIT: Final = 4 * 3600.0


@dataclass(frozen=True)
class Triaged:
    """What a tick needs of Stage 1's result."""

    versions: int
    flagged: int
    targets: tuple[CaptureTarget, ...]

    @classmethod
    def of(cls, candidates: Sequence[Candidate]) -> Triaged:
        flagged = sum(c.history[-1].is_flagged() for c in candidates)
        return cls(len(candidates), flagged, capture_targets(candidates))


@dataclass(frozen=True)
class Read:
    """What a tick needs of Stage 2's result. `retry`: a request failed on the network."""

    versions: int
    flagged: int
    missing: int
    retry: bool

    @classmethod
    def of(cls, batches: Sequence[PackageBatch]) -> Read:
        decisions = [c.history[-1] for b in batches for c in b.versions]
        return cls(
            versions=len(decisions),
            flagged=sum(d.is_flagged() for d in decisions),
            missing=sum(d.reason.startswith("files unavailable") for d in decisions),
            retry=needs_retry(batches),
        )


def flagged_versions(batches: Iterable[PackageBatch]) -> int:
    return sum(c.history[-1].is_flagged() for b in batches for c in b.versions)


def ingest_apart(data: DataDir, request: IngestRequest) -> RunManifest:
    """`record_ingest` for npm with its default client."""
    return run_guarded(
        partial(_ingest, data.root, request), limit=STALL_LIMIT, what="Stage 0 (ingest)"
    )


def split_apart(data: DataDir, run_id: str, *, as_of: datetime, max_changes: int) -> SplitPlan:
    """`split_run` for npm (decision 0054): it reads the run's whole snapshot and every line."""
    step = partial(_split, data.root, run_id, as_of, max_changes)
    return run_guarded(step, limit=STALL_LIMIT, what="the split")


def triage_apart(data: DataDir, run_id: str, *, funnel: FunnelMode) -> Triaged:
    """`run_triage_stage` with its default client."""
    return _stage(
        data,
        run_id,
        partial(_triage, data.root, run_id, funnel),
        ("triage.jsonl", "batches.jsonl"),
        "Stage 1",
        STAGE1_STALL_LIMIT,
    )


def static_apart(data: DataDir, run_id: str, *, processes: int = 1) -> Read:
    """`record_static` for npm with its default client (`processes`: its `rule_processes`)."""
    step = partial(_static, data.root, run_id, processes)
    return _stage(data, run_id, step, ("static.jsonl",), "Stage 2", STALL_LIMIT)


def code_apart(data: DataDir, run_id: str, *, funnel: FunnelMode, processes: int) -> int:
    """`run_code_stage` with its default client; how many versions it flagged."""
    step = partial(_code, data.root, run_id, funnel, processes)
    return _stage(data, run_id, step, ("ast.jsonl",), "Stage 3", STAGE3_STALL_LIMIT)


def _stage[T](
    data: DataDir,
    run_id: str,
    step: Callable[[Progress], T],
    outputs: Iterable[str],
    what: str,
    limit: float,
) -> T:
    try:
        return run_guarded(step, limit=limit, what=what)
    except BaseException:
        for name in outputs:  # a killed process can't
            output_temp(data.run_dir(run_id) / name).unlink(missing_ok=True)
        remove_answers(data.run_dir(run_id))  # Stage 3's workers'
        raise


# The steps themselves, in the new process.


def _ingest(root: Path, request: IngestRequest, progress: Progress) -> RunManifest:
    limit_malloc()
    return record_ingest(DataDir(root), NpmEcosystem, request, progress=progress)


def _split(
    root: Path, run_id: str, as_of: datetime, max_changes: int, progress: Progress
) -> SplitPlan:
    limit_malloc()
    return split_run(
        DataDir(root),
        NpmEcosystem,
        run_id,
        as_of=as_of,
        max_changes=max_changes,
        progress=progress,
    )


def _triage(root: Path, run_id: str, funnel: FunnelMode, progress: Progress) -> Triaged:
    limit_malloc()
    candidates, _ = run_triage_stage(DataDir(root), run_id, funnel=funnel, progress=progress)
    return Triaged.of(candidates)


def _static(root: Path, run_id: str, processes: int, progress: Progress) -> Read:
    limit_malloc()
    return Read.of(
        record_static(
            DataDir(root), run_id, NpmEcosystem, progress=progress, rule_processes=processes
        )
    )


def _code(root: Path, run_id: str, funnel: FunnelMode, processes: int, progress: Progress) -> int:
    limit_malloc()
    return flagged_versions(
        run_code_stage(DataDir(root), run_id, funnel=funnel, processes=processes, progress=progress)
    )
