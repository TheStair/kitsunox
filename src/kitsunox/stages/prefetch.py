"""Prefetch: the tarballs of every waiting run, before any stage runs (decision 0056).

npm deletes a malicious tarball within hours, and until Stage 2 or the capture reaches a run
nothing has fetched its tarballs. After a long gap several runs wait: on 2026-12-31 the seven
parts of one cut run (decision 0054) held 181,312 changes, 9,079 of new packages, and not one
tarball more than a day after their ingest. So `collect` first makes this pass over every run
whose Stage 2 has written nothing yet:

1. every version that declares at most `CAPTURE_MAX_UNPACKED` (1 MiB) unpacked;
2. then the larger versions of new packages, up to `CAPTURE_LARGE_MAX_UNPACKED` (16 MiB), at most
   `CAPTURE_LARGE_TURN` a package: most WhatsApp forks declare 10 to 18 MiB.

Each over all runs, the run with the oldest unread release first. Diff bases are left to Stage 2
and the capture: they are older releases, which rarely disappear. Nor does the pass know gate 1's
known routes (decision 0042), which Stage 1 works out: what it leaves is fetched as before.

A version's tarball is fetched as `stages/capture.py` does it (one attempt and one more, its digest
checked, a body limit, nothing extracted or read), unless it is stored already. The requests are
recorded in the run's `static-snapshot.json`, which Stage 2 writes anew when it ends: retention
keeps what that file names, also while the run waits, and so does the build before this one.
Stage 2 and the capture then find the tarballs in the immutable index and decide as they would
have: the pass changes when a tarball is fetched, never what is analysed.

It starts no download once `halt` says so (the tick's time), nor with less than `PREFETCH_FLOOR`
free (the large band: `CAPTURE_LARGE_FLOOR`); what is left is fetched by its own stages.
A `DiskSpaceError` ends the pass, with what it has fetched recorded. A run whose `changes` can't be
read (damaged, truncated) is left out and named: Stage 1 fails on it by itself, and the tarballs of
the others can't wait for it.
"""

from __future__ import annotations

import threading
from collections import Counter
from collections.abc import Callable, Iterable, Sequence
from compression.zstd import ZstdError
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime
from http import HTTPStatus
from itertools import batched
from typing import Final

import httpx

from kitsunox.core.models import Change
from kitsunox.core.run import STATIC_SNAPSHOT, DataDir
from kitsunox.stages.capture import (
    CAPTURE_LARGE_FLOOR,
    CAPTURE_LARGE_MAX_BYTES,
    CAPTURE_LARGE_MAX_UNPACKED,
    CAPTURE_LARGE_TURN,
    CAPTURE_MAX_BYTES,
    CAPTURE_MAX_UNPACKED,
    CAPTURE_RETRY,
    CaptureFailure,
    CaptureTarget,
    capture_one,
)
from kitsunox.stages.ingest import changes_file, iter_changes
from kitsunox.util import disk
from kitsunox.util.disk import GIB, DiskSpaceError
from kitsunox.util.http import FetchMode, HttpFetcher, Snapshot

# No small tarball is fetched with less free: the tick prunes below it (`collect.PRUNE_BELOW`),
# and a pass that only fetches early must not be why.
PREFETCH_FLOOR: Final = 60 * GIB
# Targets handed to the workers at a time; the run's snapshot is saved after each.
PREFETCH_BATCH: Final = 2_000
WHY_CHARS: Final = 120  # of the error that left a run out, in the log


@dataclass(slots=True)
class RunPlan:
    """What one run still needs, and when the oldest release without a stored tarball came out
    (`oldest`: None when there is none, or npm refused every one left)."""

    run_id: str
    small: list[CaptureTarget] = field(default_factory=list)
    large: list[CaptureTarget] = field(default_factory=list)
    stored: int = 0
    # The releases no band takes (their earliest time), and the time of each that one does.
    left: datetime | None = None
    published: dict[str, datetime] = field(default_factory=dict)

    @property
    def oldest(self) -> datetime | None:
        times = [*self.published.values(), *([self.left] if self.left else ())]
        return min(times, default=None)


@dataclass(slots=True)
class Prefetched:
    """What the pass did; `oldest`: each run's oldest release still without a tarball; `unread`:
    the runs left out because their changes can't be read, and why."""

    runs: int = 0
    stored: int = 0
    fetched: int = 0
    fetched_bytes: int = 0
    failed: int = 0
    transient: int = 0
    skipped: int = 0
    why: str | None = None
    oldest: dict[str, datetime | None] = field(default_factory=dict)
    unread: dict[str, str] = field(default_factory=dict)

    def describe(self) -> str:
        text = (
            f"{self.fetched} tarballs of {self.runs} waiting runs fetched before their stages "
            f"({self.fetched_bytes / 1e6:.1f} MB), {self.stored} stored already"
        )
        if self.failed:
            text += f", {self.failed} not fetched ({self.transient} on the network)"
        if self.skipped:
            text += f", {self.skipped} left to the stages ({self.why})"
        for run_id, why in self.unread.items():
            text += f", {run_id} not read ({why})"
        return text


def plan_run(run_id: str, changes: Iterable[Change], fetcher: HttpFetcher) -> RunPlan:
    """The targets of one run's `changes`, read once, one at a time. What is stored already is
    recorded in `fetcher`'s snapshot instead."""
    plan = RunPlan(run_id)
    larger: list[tuple[str, CaptureTarget, datetime | None]] = []
    new_packages: set[str] = set()
    seen: set[str] = set()
    for change in changes:
        new = change.new
        if change.previous is None:
            new_packages.add(new.ref.name)
        artifact, published = new.artifact, new.publish.published_at
        if artifact is None or artifact.url in seen:
            continue
        seen.add(artifact.url)
        if (known := fetcher.adopt_stored(artifact.url)) is not None:
            plan.stored += known.status == HTTPStatus.OK  # else an earlier pass was refused
            continue
        target = CaptureTarget(ref=f"{new.ref.name}@{new.ref.version}", artifact=artifact)
        size = artifact.unpacked_size
        if size is not None and size <= CAPTURE_MAX_UNPACKED:
            plan.small.append(target)
            if published is not None:
                plan.published[artifact.url] = published
        elif size is not None and size <= CAPTURE_LARGE_MAX_UNPACKED:
            larger.append((new.ref.name, target, published))
        else:
            plan.left = _earlier(plan.left, published)
    taken: Counter[str] = Counter()
    # Which packages are new is known only now: a package's first release may be listed last.
    for name, target, published in larger:
        if name in new_packages and taken[name] < CAPTURE_LARGE_TURN:
            taken[name] += 1
            plan.large.append(target.model_copy(update={"large": True}))
            if published is not None:
                plan.published[target.artifact.url] = published
        else:
            plan.left = _earlier(plan.left, published)
    return plan


def prefetch(
    data: DataDir,
    run_ids: Sequence[str],
    *,
    client: Callable[[], httpx.Client | None] = lambda: None,
    workers: int = 8,
    halt: Callable[[], str | None] = lambda: None,
) -> Prefetched:
    """The pass over `run_ids` (module docstring). `halt` is asked before each download: why no
    more is started, or None. The caller holds `DataDir.lock()`."""
    done = Prefetched(runs=len(run_ids))
    fetchers = [
        HttpFetcher(
            store=data.blobs,
            snapshot=Snapshot(),
            mode=FetchMode.RECORD,
            immutable_index=data.immutable_index,
            client=client(),
            retry=CAPTURE_RETRY,
            max_bytes=limit,
        )
        for limit in (CAPTURE_MAX_BYTES, CAPTURE_LARGE_MAX_BYTES)
    ]
    try:
        plans = []
        for run_id in run_ids:  # a run's snapshot is held only while it is worked on
            fetchers[0].snapshot = snapshot = _load(data, run_id)
            before = len(snapshot.entries)
            changes = iter_changes(changes_file(data.run_dir(run_id)))
            try:
                plans.append(plan_run(run_id, changes, fetchers[0]))
            except (OSError, EOFError, ValueError, ZstdError) as exc:  # never `DiskSpaceError`
                done.unread[run_id] = f"{type(exc).__name__}: {str(exc)[:WHY_CHARS]}"
                continue
            done.stored += plans[-1].stored
            if len(snapshot.entries) != before:
                _save(data, run_id, snapshot)
        plans.sort(key=lambda p: (p.oldest is None, p.oldest or datetime.max, p.run_id))
        for fetcher, floor, large in zip(
            fetchers, (PREFETCH_FLOOR, CAPTURE_LARGE_FLOOR), (False, True), strict=True
        ):

            def stop(floor: int = floor) -> str | None:
                return "disk" if disk.free_bytes(data.root) < floor else halt()

            for plan in plans:
                targets = plan.large if large else plan.small
                if not targets:
                    continue
                fetcher.snapshot = _load(data, plan.run_id)
                for some in batched(targets, PREFETCH_BATCH, strict=False):
                    try:
                        _fetch(fetcher, some, workers, stop, plan, done)
                    finally:
                        _save(data, plan.run_id, fetcher.snapshot)
        done.oldest = {plan.run_id: plan.oldest for plan in plans}
    finally:
        for fetcher in fetchers:
            fetcher.close()
    return done


def _fetch(
    fetcher: HttpFetcher,
    targets: Sequence[CaptureTarget],
    workers: int,
    halt: Callable[[], str | None],
    plan: RunPlan,
    done: Prefetched,
) -> None:
    """One batch, in two passes (the second for the network failures of the first)."""
    outcomes = dict(zip(targets, _each(fetcher, targets, workers, halt), strict=True))
    again = [t for t, o in outcomes.items() if isinstance(o, CaptureFailure) and o.transient]
    for target, outcome in zip(again, _each(fetcher, again, workers, halt), strict=True):
        if not isinstance(outcome, str):
            outcomes[target] = outcome
    for target, outcome in outcomes.items():
        if isinstance(outcome, str):
            done.skipped += 1
            done.why = outcome
            continue
        if isinstance(outcome, int):
            done.fetched += 1
            done.fetched_bytes += outcome
        else:
            done.failed += 1
            done.transient += outcome.transient
        if isinstance(outcome, int) or not outcome.transient:  # stored, or npm refused it
            plan.published.pop(target.artifact.url, None)


def _each(
    fetcher: HttpFetcher,
    targets: Sequence[CaptureTarget],
    workers: int,
    halt: Callable[[], str | None],
) -> list[int | CaptureFailure | str]:
    """Each target's outcome in order: its size, why it failed, or why it wasn't tried. The first
    `DiskSpaceError` stops the targets not started yet and is raised."""
    full = threading.Event()

    def one(target: CaptureTarget) -> int | CaptureFailure | str:
        if full.is_set():
            return "disk"
        if (why := halt()) is not None:
            return why
        try:
            return capture_one(fetcher, target)
        except DiskSpaceError:
            full.set()
            raise

    if not targets:
        return []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(one, targets))


def _load(data: DataDir, run_id: str) -> Snapshot:
    """What an earlier pass recorded; a file that can't be read is written anew."""
    try:
        return Snapshot.load(data.run_dir(run_id) / STATIC_SNAPSHOT)
    except OSError, ValueError:
        return Snapshot()


def _save(data: DataDir, run_id: str, snapshot: Snapshot) -> None:
    snapshot.save(data.run_dir(run_id) / STATIC_SNAPSHOT)


def _earlier(a: datetime | None, b: datetime | None) -> datetime | None:
    return min((t for t in (a, b) if t is not None), default=None)
