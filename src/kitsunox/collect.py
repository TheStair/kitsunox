"""`kitsunox collect`: one unattended tick of data collection, run hourly by launchd.

Each tick, in order:

1. Rebuild the watchlist if the newest is older than `WATCHLIST_MAX_AGE` (~12 min, 1 GB).
2. Sync OSV labels if the newest set is older than `LABELS_MAX_AGE` (~15 s, 220 MB).
2b. Cut a run too large for the stages into parts, each a run of its own (`core/split.py`,
   decision 0054): one an older build ingested, or an unchained one, whose ingest has no cap.
3. Record chained ingest runs continuing from the checkpoint (see `core/run.py`) until one reaches
   the feed's head, each of at most `MAX_RUN_CHANGES` changes: usually one.
3b. Fetch the tarballs of every run whose Stage 2 has not run, and read none of them: npm
   deletes malicious ones within hours (`stages/prefetch.py`, decision 0056).
4. Triage the run (Stage 1), run Stage 2 on its batches, then Stage 3 on the same versions,
   then Stage 4 (correlation, repository comparison, score) and the run's report. Stage 2 is
   what fetches the other tarballs. Right after it, those of the small versions Stage 1 dropped
   (declared unpacked size at most 1 MiB; up to 16 MiB within a budget a run) are captured as
   data, unread, for labels that arrive later, with the diff bases of those that are updates
   (`stages/capture.py`, decision 0024 and its addenda). Recent runs with unfinished stages
   (`STAGES_CATCH_UP`, `READ_CATCH_UP`) are resumed first, oldest first, from the first stage
   whose output is missing (from Stage 1 if Stage 2 hit network failures; cached tarballs and
   results make this cheap). When more than one run is to be finished, the new ones' Stages
   1 and 2 and the capture come before anything else, since npm may delete their tarballs
   meanwhile. Once a tick has run `TICK_STAGES_FOR` and finished a run, it starts no
   more: the next tick, which the timer starts at once, goes on. A catch-up whose stages hit
   the blob store's floor is given up (`GIVEN_UP` in its run directory): the disk can't hold it,
   and retrying it every tick re-fetched and pruned ~22 GB an hour and kept every later run's
   stages waiting (the last slice of the 4-day catch-up, 2026-11-24). Stage 4 runs in a process
   of its own; one that stops making progress or takes hours is ended (`StepStoppedError`),
   alerted like a crash, and retried on the next tick, and a run whose Stage 4 was ended
   `MAX_STAGE4_ATTEMPTS` times is given up too (decision 0047), as is one still unfinished after
   its time.
5. Prune by data class (`RetentionPolicy`, decision 0023: packuments 3 days, tarballs 30 days
   up to 1 MiB and 7 days above, repository archives 1 day, the rest 7), after the cache
   rows unused for `CACHE_KEEP_DAYS` (`prune_caches`, SQLite, decision 0025; a step of its
   own, which no unreadable manifest stops), if the last prune is older than `PRUNE_EVERY`
   or free disk space is below `PRUNE_BELOW`. While a run's Stage 2 is still to be finished,
   only the low disk makes it prune: nothing names the tarballs that stage fetched yet
   (`_unread`, decision 0053). Runs still to be finished are never pruned (`waiting_runs`).
5b. Live evaluation (decision 0019), before the prune: each run whose stages ran this tick
   gets its decision ledger (`evaluation/ledger.py`) with this process's rule versions; once
   every `LIVE_EVAL_EVERY`, missing ledgers are backfilled, the due review samples drawn, and
   the live dataset, confusion matrices and a results-log line written under
   `data/eval/live/` (`evaluation/live.py`). Read-only on run outputs; never feeds a score.
6. Scan runs not scanned yet for registry takedowns (npm's `0.0.1-security` holder), kept in
   `data/takedowns/` (`evaluation/confirmations.py`): the queue flags reviewed and queued
   versions removed after the fact. A flag only, never a score.
7. Rebuild the review queue (`reporting/queue.py`) over the last `policy.other_days` (the
   `--keep-days` horizon), at least `QUEUE_DAYS`, of reports.

The tick returns a `Tick` (manifest, reports written, failed steps); `kitsunox collect` posts it
as a brief Discord update when a webhook is configured (`notify.py`, decision 0011). After
recording the tick, the command also writes the daily summaries into the private reports
repository and pushes them, when `KITSUNOX_REPORTS_REPO` names a clone
(`reporting/reports_repo.py`, decision 0026; best-effort, retried the next tick).

Steps 1, 2 and 4-7 are best-effort: a failure is logged, and the tick carries on with the
previous watchlist or label set, because a missed ingest is lost data while a stale list is not.
If the registry is unreachable, or a run hits an outage (`IngestDegradedError`), the tick logs
it and stops without writing anything: the checkpoint stays put, so the next tick covers the gap
(up to `MAX_CHAIN_GAP`, 21 days). See decision 0009. A tick that has recorded a run already goes
on with it.

**Disk space** (`util/disk.py`; a full disk crashed the VM twice on 2026-11-03). The tick
measures free space first. Below `PRUNE_BELOW` it prunes before anything else; below
`STOP_BELOW` it writes nothing (the checkpoint stays put, so the next tick covers the gap). It
checks again before each stage step, skipping what is left of the tick when space runs low
(those runs resume on a later tick), and prunes at the end. Inside a step,
the blob store refuses writes below `disk.BLOB_FLOOR`, which stops that step the same way
(a catch-up stopped there is given up: step 4).

The ingest and Stages 1-3 run in processes of their own too, ended the same way when they stop
(`stages/steps.py`, decision 0053), so each gives back all the memory it used.

This module only wires existing pieces together. It may read the clock, since it decides *when*
to fetch; the runs it records still carry an explicit `as_of`. The caller holds `DataDir.lock()`.
"""

from __future__ import annotations

import json
import os
import pathlib
import shutil
import sqlite3
import time
import traceback
from collections.abc import Callable, Collection, Iterable, Iterator, Sequence
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from functools import partial
from typing import Final, NamedTuple

import httpx

from kitsunox import __version__
from kitsunox.core.models import Candidate, PackageBatch
from kitsunox.core.retention import (
    DEFAULT_RETENTION,
    RetentionPolicy,
    held_digests,
    prune,
    prune_caches,
    update_hold,
)
from kitsunox.core.run import (
    CAPTURE_LARGE_SNAPSHOT,
    CAPTURE_SNAPSHOT,
    CORRELATE_SNAPSHOT,
    GIVEN_UP,
    MAX_RUN_CHANGES,
    RESCORE_INFO,
    RESCORE_ORIGINALS,
    STATIC_SNAPSHOT,
    TRIAGE_SNAPSHOT,
    DataDir,
    IngestDegradedError,
    IngestRequest,
    RunManifest,
    record_ingest,
    record_watchlist,
)
from kitsunox.core.split import is_split, read_split, split_run
from kitsunox.core.watchlist import MONTHLY_CUTOFF
from kitsunox.ecosystems.npm.packument import ECOSYSTEM as NPM
from kitsunox.ecosystems.npm.packument import is_security_holder
from kitsunox.ecosystems.npm.registry import (
    ECOSYSTEMS_REGISTRY,
    REGISTRY_URL,
    NpmEcosystem,
    packument_url,
)
from kitsunox.evaluation.confirmations import TAKEDOWNS_DIR, scan_takedowns
from kitsunox.evaluation.harness import sync_labels
from kitsunox.evaluation.labels import label_store
from kitsunox.evaluation.ledger import (
    LIVE_DIR,
    UNFINISHED_AFTER,
    backfill,
    ledgers,
    pipeline_fingerprints,
    write_ledger,
)
from kitsunox.evaluation.live import HEADLINE, LiveSources, hold_requests, run_live_eval
from kitsunox.evaluation.sample import write_samples
from kitsunox.githost.github import TOKEN_ENV, is_archive_url
from kitsunox.notify import Tick
from kitsunox.reporting.publish import publish_report
from kitsunox.reporting.queue import build_queue, write_queue
from kitsunox.reporting.report import REPORT_DIR, Report
from kitsunox.stages.ast import remove_answers
from kitsunox.stages.capture import CaptureTarget, capture_run, capture_targets, read_triage
from kitsunox.stages.code import run_code_stage
from kitsunox.stages.correlate import CORRELATE_INFO, repo_network_failures, repo_over_budget
from kitsunox.stages.funnel import FunnelMode
from kitsunox.stages.intel import TRIAGE_INFO, registry_records, run_triage_stage
from kitsunox.stages.links import KEY_DAYS, LinkStore
from kitsunox.stages.prefetch import Prefetched, prefetch
from kitsunox.stages.review import run_correlate_guarded, run_correlate_stage
from kitsunox.stages.static import WILL_RETRY, needs_retry, record_static
from kitsunox.stages.steps import (
    Read,
    Triaged,
    code_apart,
    flagged_versions,
    ingest_apart,
    split_apart,
    static_apart,
    triage_apart,
)
from kitsunox.util.disk import GIB, DiskSpaceError, free_bytes, gib
from kitsunox.util.env import env_value
from kitsunox.util.files import atomic_write, share_with_group
from kitsunox.util.guarded import (
    StepStoppedError,
    limit_malloc,
    release_memory,
    resident_bytes,
)
from kitsunox.util.http import FetchError, OfflineNetwork, Snapshot

WATCHLIST_MAX_AGE = timedelta(days=7)
LABELS_MAX_AGE = timedelta(hours=20)
PRUNE_EVERY = timedelta(hours=20)
# Live evaluation (decision 0019): once a day, before the prune.
LIVE_EVAL_EVERY: Final = timedelta(hours=20)
# Free space at which the tick prunes whatever PRUNE_EVERY says, and below which it starts no
# ingest or stage step. A 10-hour catch-up (55k changes) wrote ~20 GB; an hourly tick ~2 GB.
PRUNE_BELOW: Final = 60 * GIB
STOP_BELOW: Final = 25 * GIB
# The review queue's window, independent of retention: a pruned run keeps its report.
QUEUE_DAYS: Final = 7
# How long a run may wait for its Stage 2 (and a finished one be redone for a failed request): the
# longer, the more of its tarballs npm has deleted. It was 48 hours until runs were cut into parts
# (0054). One still unread after half of it is read before other runs are finished.
STAGES_CATCH_UP = timedelta(hours=72)
# How long a run whose Stage 2 is done may wait for the rest: its tarballs are on disk, and the
# prune leaves such a run whole and keeps them, also past their class's lifetime (`waiting_runs`,
# `retention.STILL_READ`). While runs arrive as fast as they are finished, days' worth of them
# wait here (0054).
READ_CATCH_UP: Final = UNFINISHED_AFTER
# Review samples are drawn for the days a run can still have been waited for: a day's sample is
# drawn when its last run is finished or given up, a tick and `LIVE_EVAL_EVERY` later at worst.
LIVE_SAMPLE_DAYS: Final = READ_CATCH_UP.days + 3
# Once a tick has run this long, it starts no more of a run's stages if it has finished a run, and
# reads no more of the feed. It then ends within about 12 hours, so new releases are read and
# reports published at least that often, whatever is waiting (0054).
TICK_STAGES_FOR: Final = 6 * 3600.0
# The same for a tick that has finished no run yet: far from the unit's 36 hours.
TICK_FIRST_RUN_FOR: Final = 3 * TICK_STAGES_FOR
# In a run directory: how many times its Stage 4 was started in the tick and did not end by
# itself (stalled, or its process or the whole tick was killed). At `MAX_STAGE4_ATTEMPTS` the
# run is given up: retried first on every tick, it would keep later runs waiting (0047).
STAGE4_ATTEMPTS: Final = "stage4-attempts.json"
MAX_STAGE4_ATTEMPTS: Final = 3
# The most this process may keep resident for the new run's Stage 4 to start beside it; above it,
# Stage 4 is left to the next tick, a fresh process that begins with it (0047). Stage 4 can hold
# about 7.5 GiB at worst, and the unit is throttled from 11.
STAGE4_ROOM: Final = 7 * GIB // 2
DEFAULT_KEEP_DAYS: Final = DEFAULT_RETENTION.other_days  # `--keep-days`: 7
REPORT_ONLY = 5  # a `start` for `_stages`: Stages 1-4 are done, only the report is missing

LIVE_STATE: Final = "live-eval.json"  # in data/state/: when live-eval last ran
PIPELINE: Final = pipeline_fingerprints()  # the rule versions this process's stages run

Log = Callable[[str], None]


class StagesPutOffError(Exception):
    """Not a failure: the run's first stages are done and the rest is left for later: Stage 4 to
    the next tick (`STAGE4_ROOM`), or Stages 3 and 4 until older runs are finished
    (`run_stages(read_only=True)`). The text is the run's log line."""


def collect(
    data: DataDir,
    *,
    now: datetime,
    policy: RetentionPolicy = DEFAULT_RETENTION,
    log: Log,
    clients: Callable[[], httpx.Client] | None = None,
    funnel: FunnelMode = "shadow",
    stage3_processes: int = 1,
) -> Tick:
    """`clients` makes a fresh HTTP client per step (each step closes its own); tests pass a
    mock. Default: a real client per step. `funnel`: the funnel's mode (decision 0030: `shadow`
    records the gates and drops nothing, `enforce` drops). `stage3_processes`: Stage 3's worker
    processes (decision 0041; 1, the default: its threads, as before; only with the default
    clients, `stages.ast.record_ast`), and the processes Stage 2 runs its file rules in
    (decision 0055). Returns what the tick did: the new
    run's manifest (None if the registry couldn't be read), the reports written, and the steps
    that failed."""

    def client() -> httpx.Client | None:
        return clients() if clients else None

    if clients is None:
        limit_malloc()  # the label sync and the capture run in this process
    started, began = now, time.monotonic()
    manifests: list[RunManifest] = []
    failed: list[str] = []
    stopped: list[str] = []
    given_up: list[str] = []
    reports: list[Report] = []

    def best_effort(step: str, action: Callable[[], str]) -> None:
        try:
            log(f"{step}: {action()}")
        except Exception as exc:  # unattended: keep collecting with the previous data
            log(f"{step}: FAILED ({type(exc).__name__}: {exc}) at {where(exc)}; continuing")
            failed.append(step)
            if isinstance(exc, StepStoppedError):
                stopped.append(f"{type(exc).__name__} in {step}")

    lowest = free_bytes(data.root)
    pruned = False

    def room(step: str) -> bool:
        """Whether there is room to start `step`; if not, say so once and skip it."""
        nonlocal lowest
        free = free_bytes(data.root)
        lowest = min(lowest, free)
        if free >= STOP_BELOW:
            return True
        log(f"disk: {gib(free)} free, below {gib(STOP_BELOW)}: {step} skipped (resumed later)")
        if "disk" not in failed:
            failed.append("disk")
        return False

    def prune_now(why: str, unread: Sequence[str] = ()) -> None:
        """`unread`: the runs the prune waits for (`_unread`). The caches never wait."""
        nonlocal pruned
        pruned = True
        # The caches first, as a step of their own: they depend on no run, label set or
        # manifest, so nothing that stops the run prune (`ManifestUnreadableError`) leaves
        # them to fill the NVMe (~15 GB/day).
        best_effort(f"cache-prune{why}", lambda: prune_caches(data, now=now).describe())
        if unread:
            log(
                f"prune: put off, Stage 2 of {', '.join(unread)} is not finished: only its "
                "snapshot says which tarballs it fetched"
            )
            return
        best_effort(f"prune{why}", lambda: _prune(data, now, policy))

    def spent() -> float:
        return time.monotonic() - began

    def finish() -> Tick:
        free = free_bytes(data.root)
        return Tick(
            manifest=manifests[-1] if manifests else None,
            runs=tuple(manifests),
            reports=tuple(reports),
            failed=tuple(failed),
            disk_free=free,
            disk_lowest=min(lowest, free),
            disk_low="disk" in failed,
            stopped=tuple(stopped),
            given_up=tuple(given_up),
        )

    log(f"disk: {gib(lowest)} free")
    if lowest < PRUNE_BELOW:
        prune_now(f" (disk low, {gib(lowest)} free)")
    if not room("this tick"):
        return finish()

    if _age(data.watchlists.latest_id(NPM), now) > WATCHLIST_MAX_AGE:
        best_effort("watchlist", lambda: _watchlist(data, now, client()))
    if _age(label_store(data).latest_id(NPM), now) > LABELS_MAX_AGE:
        best_effort("labels", lambda: _labels(data, now, client()))

    def split(run_id: str) -> None:
        """Cut an oversized run into parts, dated from `now` on, which then moves past them: the
        new run stays the newest."""
        nonlocal now
        if not room(f"the split of {run_id}"):
            return

        def action() -> str:
            plan = (
                split_apart(data, run_id, as_of=now, max_changes=MAX_RUN_CHANGES)
                if clients is None
                else split_run(data, NpmEcosystem, run_id, as_of=now, max_changes=MAX_RUN_CHANGES)
            )
            if not plan.parts:
                return "one package, not cut"
            sizes = ", ".join(str(part.changes) for part in plan.parts)
            return (
                f"{len(plan.parts)} runs ({sizes} changes), {plan.parts[0].run_id} to "
                f"{plan.parts[-1].run_id}"
            )

        best_effort(f"split {run_id}", action)
        plan = read_split(data.run_dir(run_id))
        if plan is not None and plan.parts:
            now = max(now, plan.parts[-1].as_of + timedelta(seconds=1))

    for run_id in _oversized_runs(data, now):
        split(run_id)

    def ingest() -> bool:
        """Record one run of what the feed has since the last; whether there is more to read. Its
        `as_of` is the time now, not the tick's start: what is published in between is behind the
        feed position this run reads up to, and no later run would look for it."""
        nonlocal now
        clock = started + timedelta(seconds=int(spent()))
        now = max(now, clock, *(m.as_of + timedelta(seconds=1) for m in manifests))
        request = IngestRequest(as_of=now, chain=True, max_changes=MAX_RUN_CHANGES)
        try:
            manifest = (
                ingest_apart(data, request)
                if clients is None
                else record_ingest(data, NpmEcosystem, request, client=client())
            )
        except (FetchError, IngestDegradedError) as exc:
            log(f"ingest: OFFLINE or outage, nothing written; the next tick catches up ({exc})")
            return False
        except DiskSpaceError as exc:
            log(f"ingest: {exc}; nothing written, the next tick catches up")
            failed.append("disk")
            prune_now(" (disk low)")
            return False
        except StepStoppedError as exc:  # no manifest, no checkpoint: as a tick killed there
            log(f"ingest: FAILED ({type(exc).__name__}: {exc}); the next tick catches up")
            failed.append("ingest")
            stopped.append(f"{type(exc).__name__} in ingest")
            return False
        manifests.append(manifest)
        left = max(0, (manifest.feed_head or 0) - manifest.cursor_until)
        chain = f"chained from {manifest.chained_from}" if manifest.chained_from else "NOT chained"
        if left:
            chain += f", catching up ({left} of the feed left)"
        log(
            f"ingest: run {manifest.run_id}, feed ({manifest.cursor_since}, "
            f"{manifest.cursor_until}], "
            f"{manifest.packages_seen} packages, {manifest.change_count} changes, "
            f"{manifest.skipped_count} skipped ({manifest.transient_skipped} on the network, "
            f"retried next tick; {len(manifest.retried)} retried from earlier), {chain}, "
            f"window covered: {manifest.window_covered}"
        )
        return left > 0

    # To the feed's head, in as many runs as it takes: only there does the next run's window start
    # anew. Left behind it, every later run would read again what its packages published since the
    # window's start, until nothing but that fits in a run (decision 0054).
    while ingest():
        if spent() >= TICK_STAGES_FOR or not room("the rest of the feed"):
            log("ingest: the rest of the feed is left to the next tick")
            break
    if not manifests:
        return finish()

    for manifest in manifests:  # an unchained run has no cap
        if _is_oversized(data.run_dir(manifest.run_id), manifest):
            split(manifest.run_id)

    staged: list[str] = []

    def stages(run_id: str, start: int = 1, *, read_only: bool = False) -> Callable[[], str]:
        def action() -> str:
            try:
                summary, report = run_stages(
                    data,
                    run_id,
                    client,
                    start,
                    funnel=funnel,
                    stage3_processes=stage3_processes,
                    guarded=clients is None,
                    # Only a new run waits: a catch-up may be past its time by then.
                    stage4_room=STAGE4_ROOM if run_id in new else None,
                    read_only=read_only,
                    log=log,
                )
            except StagesPutOffError as exc:
                return str(exc)
            reports.append(report)
            staged.append(run_id)
            return summary

        return action

    def catch_up(run_id: str, start: int, *, read_only: bool = False) -> Callable[[], str]:
        action = stages(run_id, start, read_only=read_only)
        run_dir = data.run_dir(run_id)

        def bounded() -> str:
            try:
                if start <= 4 and _stage4_spent(run_dir):  # the last one ended the whole tick
                    raise StepStoppedError(f"Stage 4 was ended {MAX_STAGE4_ATTEMPTS} times")
                return action()
            except (DiskSpaceError, StepStoppedError) as exc:
                if isinstance(exc, DiskSpaceError) or _stage4_spent(run_dir):
                    _give_up(run_dir, now, exc)
                    exc.args = (f"{exc}; stages given up ({GIVEN_UP})",)  # keeps `where(exc)`
                    if isinstance(exc, StepStoppedError):
                        given_up.append(run_id)
                raise

        return bounded

    recorded = [m.run_id for m in manifests]
    for run_id, limit in _too_old(data, now, exclude=recorded):
        log(f"stages: {run_id} GIVEN UP, unfinished after {limit}: its versions are lost")
        failed.append(f"stages of {run_id} (given up, too old)")
        # Recorded and alerted like a stopped stage: only this says its versions have no report.
        stopped.append(f"TimeoutError in stages of {run_id}")
        given_up.append(run_id)
    pending = _stages_pending(data, now, exclude=recorded, log=log)
    # The runs to finish, oldest first, each with the stage to start from.
    waiting = {run.run_id: run.start for run in pending}
    for manifest in manifests:
        run_dir = data.run_dir(manifest.run_id)
        if not is_split(run_dir) and not _is_uncut(run_dir, manifest):
            waiting[manifest.run_id] = 1
    new = [run_id for run_id in recorded if run_id in waiting]

    def named(step: str, run_id: str) -> str:
        return step if [run_id] == new else f"{step} {run_id}"

    # Tarballs before everything else, since npm deletes malicious ones within hours: first those
    # of every run not read yet, without reading them (decision 0056).
    unread = _unread(data, [run.run_id for run in pending] + new)
    prefetched = Prefetched()

    def fetch_ahead() -> str:
        nonlocal prefetched

        def halt() -> str | None:
            return "time" if spent() >= TICK_STAGES_FOR else None

        prefetched = prefetch(data, unread, client=client, halt=halt)
        return prefetched.describe()

    if unread and "disk" not in failed and room("the tarballs of waiting runs"):
        best_effort("prefetch", fetch_ahead)

    def waits_since(run: Pending) -> datetime:
        """When the oldest release came out that the run still has no tarball of. A run's own time
        is no guide: a part of a cut run (decision 0054) is dated when it was cut."""
        return min(run.as_of, prefetched.oldest.get(run.run_id) or run.as_of)

    if len(waiting) > 1:
        # Then Stages 1 and 2 of the new runs, which fetch the rest, and of the runs that have
        # waited too long for them: one that is never read is given up.
        late = [run.run_id for run in pending if now - waits_since(run) > STAGES_CATCH_UP / 2]
        for run_id in (*new, *_unread(data, late)):
            if spent() >= TICK_STAGES_FOR or "disk" in failed or not room(f"stages of {run_id}"):
                break
            if run_id in new:
                best_effort(named("stages 1-2", run_id), stages(run_id, read_only=True))
            else:
                best_effort(f"stages 1-2 {run_id}", catch_up(run_id, 1, read_only=True))
            if (data.run_dir(run_id) / "static.jsonl").exists():
                waiting[run_id] = 3
            else:
                del waiting[run_id]  # it failed: resumed on the next tick
    while waiting:
        run_id, first = next(iter(waiting.items()))
        if run_id in new and "disk" in failed:
            break
        if spent() >= (TICK_STAGES_FOR if reports else TICK_FIRST_RUN_FOR):
            left = ", ".join(waiting)
            log(f"stages: {left} left to the next tick (this one has run {spent() / 3600:.1f} h)")
            break
        if not room(f"stages of {run_id}"):
            break
        del waiting[run_id]
        if run_id in new:
            best_effort(named("stages", run_id), stages(run_id, first))
        else:
            resume = f"Stage {first}" if first < REPORT_ONLY else "the report"
            best_effort(f"stages (catch-up {run_id} from {resume})", catch_up(run_id, first))
    for run_id in staged:  # what the stages just decided, with this code's rule versions
        best_effort(f"ledger {run_id}", partial(_ledger, data, run_id))

    last_live = _last_live_eval(data)
    due = last_live is None or now - last_live > LIVE_EVAL_EVERY
    if "disk" not in failed and due and room("live-eval"):
        best_effort("live-eval", lambda: _live_eval(data, now))

    last_prune = _last_prune(data)
    free = free_bytes(data.root)
    lowest = min(lowest, free)
    if free < PRUNE_BELOW:
        prune_now(f" (disk low, {gib(free)} free)")
    elif not pruned and (last_prune is None or now - last_prune > PRUNE_EVERY):
        unfinished = [*_oversized_runs(data, now), *(run.run_id for run in pending), *recorded]
        prune_now("", _unread(data, unfinished))
    best_effort("takedowns", lambda: _takedowns(data))
    best_effort("queue", lambda: _queue(data, max(policy.other_days, QUEUE_DAYS)))
    tick = finish()
    log(f"disk: {gib(tick.disk_free or 0)} free (lowest this tick {gib(tick.disk_lowest or 0)})")
    return tick


def _watchlist(data: DataDir, now: datetime, client: httpx.Client | None) -> str:
    watchlist, _, _ = record_watchlist(
        data,
        ecosystem=NPM,
        registry=ECOSYSTEMS_REGISTRY,
        built_at=now,
        min_monthly_downloads=MONTHLY_CUTOFF,
        client=client,
    )
    return f"built {watchlist.id} ({len(watchlist.entries)} packages)"


# The outputs a redone Stage 1 makes stale, deleted before it runs (`run_stages`; a re-score
# keeps the last, `correlate.jsonl`). The stage snapshots stay: a re-score seeds from them,
# and they are rewritten as the stages run.
DOWNSTREAM_OF_STAGE1: Final = ("batches.jsonl", "static.jsonl", "ast.jsonl", "correlate.jsonl")


def run_stages(
    data: DataDir,
    run_id: str,
    client: Callable[[], httpx.Client | None],
    start: int = 1,
    *,
    seeded: bool = False,
    funnel: FunnelMode = "shadow",
    offline: OfflineNetwork | None = None,
    stage3_processes: int = 1,
    guarded: bool = False,
    stage4_room: int | None = None,
    read_only: bool = False,
    log: Log | None = None,
) -> tuple[str, Report]:
    """Stages 1-4 and the report on one run, from Stage `start` (a catch-up resumes where
    outputs are missing; `REPORT_ONLY` redoes just the report), with the capture of dropped
    versions' tarballs after Stage 2 (also on a run resumed at Stage 3 or 4 that has no
    `capture-snapshot.json` yet). Redoing Stage 1 first deletes the outputs it makes stale
    (`DOWNSTREAM_OF_STAGE1`), so an interrupted redo resumes on its own outputs only. Each
    fetching stage gets its own client (fetchers close theirs). `seeded` (a re-score) starts
    Stages 1, 2 and 4 and the capture from the run's own snapshots, so what they recorded is
    served as it was then. A run
    from before Stage 1 had its intel (decision 0029) has no `triage-snapshot.json`: its Stage 1
    is seeded with the registry records of its `correlate-snapshot.json`, which holds the same
    dependency requests (Stage 4 made them then). `funnel`: the funnel's mode (decision
    0030): `shadow` drops nothing; `enforce` has Stage 2 read the audited gate-1 drops too,
    Stage 3 analyse only what gate 2 or an audit let through, and Stage 4 work only on the
    versions that enter it. Each stage's seconds go to `correlate.json` (`funnel.timings`;
    those of this call only).

    `offline` (a re-score with the network off, `rescore --offline`, step 4 W2; `client` then
    makes its refusing clients): a seed's answers whose blob is gone are dropped first, so a
    request for them is refused like any unrecorded one and its input is not evaluated
    (`OfflineNetwork` counts both, and the summary says how many); the capture is skipped
    (offline it could only re-record its seed), and Stage 4 runs without a GitHub token (the
    live ticks have none, and an offline replay can't ask the API).

    `stage3_processes`: Stage 3's worker processes (`collect`; decision 0041), and with
    `guarded` the processes of Stage 2's file rules (decision 0055). `guarded`
    (`collect`'s ticks): Stages 1 to 4 each run in a process of their own, ended if it stalls
    (`stages/steps.py`, `run_correlate_guarded`), and Stage 4's attempts are counted
    (`_stage4_attempt`); only with the default client and no seed, which can't cross to another
    process. `log` then gets this process's memory before Stage 4, and with more than
    `stage4_room` bytes of it left Stage 4 doesn't start: `StagesPutOffError`, as after the
    capture with `read_only` (Stages 1 and 2 only)."""
    if guarded and (seeded or offline is not None):
        raise ValueError("guarded stages take no seed and no offline client")
    run_dir = data.run_dir(run_id)
    timings: dict[str, float] = {}

    def seed(name: str) -> Snapshot | None:
        path = run_dir / name
        if not seeded or not path.exists():
            return None
        snapshot = Snapshot.load(path)
        return offline.drop_missing(snapshot, data.blobs) if offline else snapshot

    parts = []
    if start <= 4:
        # The old report no longer matches what is about to be rewritten. Without its index
        # (written last), a tick killed before the new report resumes as REPORT_ONLY.
        (run_dir / REPORT_DIR / "index.md").unlink(missing_ok=True)
    # Each stage's result is reduced to the counts its log line needs, then dropped, before the
    # next stage starts: a stage returns its whole output (Stage 1 ~33 KB a change), so holding
    # them all is what made Stage 3 of the 4-day catch-up start with ~21 GB already in use
    # (docs/proposals/streaming-stages.md).
    targets: tuple[CaptureTarget, ...] | None = None
    if start <= 2:
        # Stage 1 is redone, so every later output is stale: without them a tick killed
        # before Stage 4 finishes resumes from the first one missing (`_resume_from`), never
        # on a mix of new and old outputs (a run written before the funnel or the intel
        # rules, whose old `ast.jsonl` has neither). A re-score keeps `correlate.jsonl`
        # until its own replaces it: `rescore_run` needs one to be tried again.
        for name in DOWNSTREAM_OF_STAGE1[: -1 if seeded else None]:
            (run_dir / name).unlink(missing_ok=True)
        stage1_seed = seed(TRIAGE_SNAPSHOT)
        if seeded and stage1_seed is None and (legacy := seed(CORRELATE_SNAPSHOT)) is not None:
            stage1_seed = registry_records(legacy)
        clock = time.monotonic()
        triaged = (
            triage_apart(data, run_id, funnel=funnel)
            if guarded
            else Triaged.of(
                run_triage_stage(data, run_id, client=client(), seed=stage1_seed, funnel=funnel)[0]
            )
        )
        timings["triage"] = time.monotonic() - clock
        targets = triaged.targets
        clock = time.monotonic()
        read = (
            static_apart(data, run_id, processes=stage3_processes)
            if guarded
            else Read.of(
                record_static(
                    data, run_id, NpmEcosystem, client=client(), seed=seed(STATIC_SNAPSHOT)
                )
            )
        )
        timings["static"] = time.monotonic() - clock
        retry = " (network failures: retried next tick)" if read.retry else ""
        parts.append(
            f"{triaged.versions} triaged, {triaged.flagged} flagged by Stage 1; {read.versions} "
            f"versions read by Stage 2, {read.flagged} flagged, {read.missing} without "
            f"files{retry}"
        )
    # Right after Stage 2, before tarballs of dropped versions can be deleted. A run resumed
    # past Stage 2 (a tick stopped after it) captures if it hasn't yet.
    if offline is not None:
        parts.append("capture skipped (offline)")
    elif start <= 2 or (start <= 4 and not (run_dir / CAPTURE_SNAPSHOT).exists()):
        clock = time.monotonic()
        seeds = (seed(CAPTURE_SNAPSHOT), seed(CAPTURE_LARGE_SNAPSHOT))
        parts.append(_capture(data, run_id, targets, client, *seeds))
        timings["capture"] = time.monotonic() - clock
    if read_only:
        raise StagesPutOffError("; ".join([*parts, "Stages 3-4 after the older runs"]))
    if start <= 3:
        clock = time.monotonic()
        stage3 = (
            code_apart(data, run_id, funnel=funnel, processes=stage3_processes)
            if guarded
            else flagged_versions(
                run_code_stage(
                    data, run_id, client=client(), funnel=funnel, processes=stage3_processes
                )
            )
        )
        timings["ast"] = time.monotonic() - clock
        parts.append(f"{stage3} flagged by Stage 3")
    if start <= 4:
        # A `CandidateFile`: Stage 4's versions are read from disk on each pass, never held.
        token = None if offline else env_value(TOKEN_ENV)
        if guarded:
            resident = _release_memory(log)
            if stage4_room is not None and resident is not None and resident > stage4_room:
                parts.append(
                    f"Stage 4 left to the next tick: {gib(resident)} still resident here, more "
                    f"than {gib(stage4_room)}"
                )
                raise StagesPutOffError("; ".join(parts))
            with _stage4_attempt(run_dir):
                versions = run_correlate_guarded(
                    data, run_id, github_token=token, funnel=funnel, timings=timings
                )
        else:
            versions = run_correlate_stage(
                data,
                run_id,
                client=client(),
                seed=seed(CORRELATE_SNAPSHOT),
                github_token=token,
                funnel=funnel,
                timings=timings,
            )
        compared = sum(
            any(
                f.rule_id == "repo.compared" and "No comparison" not in f.explanation
                for f in c.findings
            )
            for c in versions
        )
        uncompared = repo_network_failures(versions)
        over_budget = repo_over_budget(versions)
        del versions
        parts.append(
            f"{compared} compared with their repository"
            + (f", {uncompared} not compared (network)" if uncompared else "")
            + (f", {over_budget} over the comparison budget" if over_budget else "")
        )
    report = publish_report(data.run_dir(run_id))
    if start <= 4 and (failing := report.dependency_network_failures()[0]):
        parts.append(f"{failing} dependency lookups failed (network)")
    parts.append(f"{report.reported} to review (report/index.md)")
    if offline is not None:
        parts.append(offline.describe())
    return "; ".join(parts), report


def _stage4_attempts(run_dir: pathlib.Path) -> int:
    try:
        return int(json.loads((run_dir / STAGE4_ATTEMPTS).read_bytes())["attempts"])
    except OSError, ValueError, TypeError, KeyError:
        return 0


def _stage4_spent(run_dir: pathlib.Path) -> bool:
    return _stage4_attempts(run_dir) >= MAX_STAGE4_ATTEMPTS


@contextmanager
def _stage4_attempt(run_dir: pathlib.Path) -> Iterator[None]:
    """Count one start of the run's Stage 4, before it: a tick killed with it runs no handler.
    One that ends by itself doesn't count: it finished, or raised an error with a meaning of
    its own (the network or the disk, retried as before)."""
    path, before = run_dir / STAGE4_ATTEMPTS, _stage4_attempts(run_dir)

    def write(attempts: int) -> None:
        atomic_write(path, json.dumps({"attempts": attempts}).encode() + b"\n")

    write(before + 1)
    try:
        yield
    except StepStoppedError:
        raise
    except Exception:
        write(before)
        raise
    path.unlink(missing_ok=True)


def _release_memory(log: Log | None) -> int | None:
    """Before Stage 4: what Stages 1-3 freed goes back to the system, since it counts towards
    the unit's memory all the same. The log line says what is left (decision 0047), and so
    does the result."""
    before = resident_bytes()
    release_memory()
    after = resident_bytes()
    if log is not None and before is not None and after is not None:
        log(f"memory: {gib(before)} resident before Stage 4, {gib(after)} once released")
    return after


def _capture(
    data: DataDir,
    run_id: str,
    targets: tuple[CaptureTarget, ...] | None,
    client: Callable[[], httpx.Client | None],
    seed: Snapshot | None,
    large_seed: Snapshot | None,
) -> str:
    """Capture the tarballs of the versions Stage 1 dropped (`stages/capture.py`).
    `targets` None: read them from `triage.jsonl`. Best-effort within the stages: a failure
    other than a full disk is logged and Stages 3-4 still run."""
    try:
        if targets is None:
            targets = capture_targets(read_triage(data.run_dir(run_id)))
        return capture_run(
            data, run_id, targets, client=client(), seed=seed, large_seed=large_seed
        ).describe()
    except DiskSpaceError:
        raise
    except Exception as exc:  # the stages that score matter more than the capture
        return f"capture: FAILED ({type(exc).__name__}: {exc}) at {where(exc)}"


# What a re-score rewrites, kept once under `RESCORE_ORIGINALS` as the tick wrote it.
RESCORED_OUTPUTS: Final = (
    "triage.jsonl",
    TRIAGE_INFO,
    TRIAGE_SNAPSHOT,
    "batches.jsonl",
    "static.jsonl",
    STATIC_SNAPSHOT,
    CAPTURE_SNAPSHOT,  # a re-score's capture adds to them (seeded); the ledger reads the tick's
    CAPTURE_LARGE_SNAPSHOT,
    "ast.jsonl",
    "correlate.jsonl",
    "correlate.json",
    CORRELATE_SNAPSHOT,
    REPORT_DIR,
)


def rescore_run(
    data: DataDir,
    run_id: str,
    client: Callable[[], httpx.Client | None],
    now: datetime,
    *,
    offline: OfflineNetwork | None = None,
) -> str:
    """Stages 1-4 and the report again on a finished run, with the current rules, from the
    run's recorded inputs: its changes, and its Stage 1, 2 and 4 snapshots as seeds
    (`run_stages` with `seeded`; a run from before decision 0029 seeds Stage 1 from its Stage 4
    snapshot), so only requests today's rules newly need go to the network. Reports
    written by older rules otherwise stay in the queue until their run is pruned. The first
    re-score keeps the tick's outputs under `before-rescore/`. Verdicts are by version, so they
    carry over. `offline` (`client` is then `offline.client`): nothing goes to the network
    (`run_stages`), and `RESCORE_INFO` records what was not evaluated. The caller holds the
    lock."""
    run_dir = data.run_dir(run_id)
    if not (run_dir / "correlate.jsonl").exists():
        raise ValueError(f"{run_id}: Stage 4 has not run; `collect` finishes it")
    originals = run_dir / RESCORE_ORIGINALS
    if not originals.exists():
        staging = run_dir / f"{RESCORE_ORIGINALS}.partial"
        shutil.rmtree(staging, ignore_errors=True)
        staging.mkdir()
        for name in RESCORED_OUTPUTS:
            source = run_dir / name
            if source.is_dir():
                shutil.copytree(source, staging / name)
            elif source.exists():
                shutil.copy2(source, staging / name)
        # The reviewer runs re-scores, maybe under umask 0022; the service must still be able
        # to delete what retention deletes in here (decision 0023).
        share_with_group(staging)
        staging.rename(originals)
    before = Report.model_validate_json((originals / REPORT_DIR / "report.json").read_bytes())
    summary, report = run_stages(
        data, run_id, client, seeded=True, funnel=run_funnel(run_dir), offline=offline
    )
    info: dict[str, object] = {
        "rescored_at": now.isoformat(),
        "tool_version": __version__,
        "reported_before": before.reported,
        "reported": report.reported,
    }
    if offline is not None:
        info["offline"] = offline.counts()
    atomic_write(run_dir / RESCORE_INFO, json.dumps(info, indent=2).encode() + b"\n")
    return f"{summary}; was {before.reported} to review"


def _resume_from(run_dir: pathlib.Path) -> int | None:
    """The first stage whose output is missing (or, for Stage 2, hit network failures). A run
    whose Stage 4 hasn't run starts again from Stage 1 when its Stage 1 had no intel
    (`triage.json`: written before decision 0029; Stage 4 no longer runs the intel rules, so
    resuming it at Stage 3 or 4 would lose their findings) or no funnel (`_before_funnel`), so
    a run never continues under mixed semantics."""
    static = run_dir / "static.jsonl"
    if not static.exists() or _static_needs_retry(static):
        return 1
    correlated = (run_dir / "correlate.jsonl").exists()
    if not correlated and (not (run_dir / TRIAGE_INFO).exists() or _before_funnel(run_dir)):
        return 1
    if not (run_dir / "ast.jsonl").exists():
        return 3
    if not correlated:
        return 4
    if not _report_complete(run_dir / REPORT_DIR):
        return REPORT_ONLY
    return None


def _before_funnel(run_dir: pathlib.Path) -> bool:
    """Whether Stage 1's decisions have no gate code (`triage.jsonl` written before decision
    0030): its first line tells, since one Stage 1 run writes them all. A run with no versions
    has nothing to mix."""
    with (run_dir / "triage.jsonl").open("rb") as handle:
        first = next((line for line in handle if line.strip()), None)
    if first is None:
        return False
    decisions = Candidate.model_validate_json(first).history
    return not decisions or decisions[-1].code is None


def run_funnel(run_dir: pathlib.Path) -> FunnelMode:
    """The funnel mode a run's Stage 4 recorded (`correlate.json`), so a re-score keeps it;
    `shadow` for a run from before the funnel, whose Stage 4 read every version."""
    try:
        info = json.loads((run_dir / CORRELATE_INFO).read_bytes())
    except OSError, ValueError:
        return "shadow"
    funnel = info.get("funnel") if isinstance(info, dict) else None
    return "enforce" if isinstance(funnel, dict) and funnel.get("mode") == "enforce" else "shadow"


def _static_needs_retry(path: pathlib.Path) -> bool:
    """`needs_retry` over a Stage 2 output, read a line at a time: only lines holding the
    `WILL_RETRY` text are parsed (the 4-day catch-up's `static.jsonl` is 1.7 GB, ~7.5 GB as
    objects, and this runs for every pending run on every tick). The parsed decision confirms
    it, since an evidence snippet can hold the same text. The text is plain ASCII, so it is
    written into the JSON unescaped."""
    marker = WILL_RETRY.encode()
    with path.open("rb") as handle:
        return any(
            marker in line and needs_retry((PackageBatch.load_json(line),)) for line in handle
        )


def _report_complete(directory: pathlib.Path) -> bool:
    """`index.md` is written last; `report.json` must also load (a damaged file, or one written
    with another schema version, is rebuilt: that is cheap, Stage 4 isn't redone)."""
    if not (directory / "index.md").exists():
        return False
    try:
        Report.load_json((directory / "report.json").read_bytes())
    except OSError, ValueError:
        return False
    return True


def _takedowns(data: DataDir) -> str:
    log, runs, added = scan_takedowns(data, NPM, is_security_holder)
    return (
        f"{added} new in {runs} runs, {len(log.takedowns)} kept "
        f"({TAKEDOWNS_DIR}/{NPM}.json; flags only, never scored)"
    )


def _queue(data: DataDir, days: int) -> str:
    queue = build_queue(data, NPM, days=days)
    if queue is None:
        return "no reports yet"
    write_queue(data, queue)
    skipped = f", {len(queue.skipped)} unreadable reports left out" if queue.skipped else ""
    return (
        f"{queue.items} review items ({queue.packages} packages, {queue.versions} versions) "
        f"from {len(queue.runs)} runs"
        f"{skipped} (queue/index.md)"
    )


class Pending(NamedTuple):
    """A run with unfinished stages, and the first of them (`_resume_from`)."""

    run_id: str
    start: int
    as_of: datetime


def _open_runs(
    data: DataDir, *, exclude: Collection[str] = (), log: Log | None = None
) -> Iterator[tuple[pathlib.Path, RunManifest]]:
    """The runs whose stages may still be run, oldest first: not pruned, given up or cut into
    parts. A run whose manifest (or `split.json`) can't be read is skipped (and logged): it
    must not stop every tick. The prune refuses to run past an unreadable manifest, and says so
    (`ManifestUnreadableError`)."""
    runs = data.root / "runs"
    for run_dir in sorted(runs.iterdir()) if runs.exists() else ():
        manifest_path = run_dir / "manifest.json"
        if run_dir.name in exclude or not manifest_path.exists():
            continue
        if (run_dir / "retention.json").exists() or (run_dir / GIVEN_UP).exists():
            continue
        try:
            manifest = RunManifest.load_json(manifest_path.read_bytes())
            cut = is_split(run_dir)
        except (OSError, ValueError) as exc:
            if log is not None:
                log(
                    f"stages: {run_dir.name} skipped, its manifest can't be read "
                    f"({type(exc).__name__})"
                )
            continue
        if not cut:
            yield run_dir, manifest


def _time_limit(start: int) -> timedelta:
    """How long after its `as_of` a run whose next stage is `start` is still finished."""
    return STAGES_CATCH_UP if start <= 2 else READ_CATCH_UP


def waiting_runs(data: DataDir, now: datetime) -> list[str]:
    """The runs a later tick will finish and the prune must leave whole: it would delete the
    outputs of the stages they have been through."""
    return [*_oversized_runs(data, now), *(run.run_id for run in _stages_pending(data, now))]


def _stages_pending(
    data: DataDir, now: datetime, *, exclude: Collection[str] = (), log: Log | None = None
) -> list[Pending]:
    """Recent runs with unfinished stages, oldest first, with the stage to resume from. One that
    still has to be cut into parts is left out, and logged: no stage runs on it whole."""
    pending = []
    for run_dir, manifest in _open_runs(data, exclude=exclude, log=log):
        if now - manifest.as_of > READ_CATCH_UP:
            continue
        if _is_uncut(run_dir, manifest):
            if log is not None:
                log(f"stages: {run_dir.name} skipped, it has to be split first")
            continue
        start = _resume_from(run_dir)
        if start is not None and now - manifest.as_of <= _time_limit(start):
            pending.append(Pending(run_dir.name, start, manifest.as_of))
    return pending


def _is_oversized(run_dir: pathlib.Path, manifest: RunManifest) -> bool:
    """Whether the run is too large for the stages it still needs: Stages 1 to 3 hold a run in
    memory, and take hours on it. One with only Stage 4 or the report left finishes whole: Stage
    4 reads its versions from disk. So does one that had finished already and is only resumed
    for a request that failed."""
    return (
        manifest.change_count > MAX_RUN_CHANGES
        and not (run_dir / "correlate.jsonl").exists()
        and (_resume_from(run_dir) or REPORT_ONLY) <= 3
    )


def _is_uncut(run_dir: pathlib.Path, manifest: RunManifest) -> bool:
    """`_is_oversized`, unless the split found nothing to cut (a single package)."""
    if not _is_oversized(run_dir, manifest):
        return False
    plan = read_split(run_dir)
    return plan is None or bool(plan.parts)


def _oversized_runs(data: DataDir, now: datetime) -> list[str]:
    """The runs still to be cut into parts, which then have the time a new run has."""
    return [
        run_dir.name
        for run_dir, manifest in _open_runs(data)
        if now - manifest.as_of <= READ_CATCH_UP and _is_uncut(run_dir, manifest)
    ]


def _too_old(
    data: DataDir, now: datetime, *, exclude: Collection[str]
) -> list[tuple[str, timedelta]]:
    """Give up the runs that still have no report after their time (`_time_limit`), and name them
    with it. One that has a report is not lost, whether it would be resumed for a failed request
    or this code can't read its `report.json` (another schema version)."""
    lost = []
    for run_dir, manifest in _open_runs(data, exclude=exclude):
        if now - manifest.as_of <= STAGES_CATCH_UP:
            continue
        if all((run_dir / name).exists() for name in ("correlate.jsonl", f"{REPORT_DIR}/index.md")):
            continue
        limit = _time_limit(_resume_from(run_dir) or REPORT_ONLY)
        if now - manifest.as_of > limit:
            _give_up(run_dir, now, TimeoutError(f"unfinished after {limit}"))
            lost.append((run_dir.name, limit))
    return lost


def _unread(data: DataDir, run_ids: Iterable[str]) -> list[str]:
    """Those of the tick's runs whose Stage 2 is not done and will be resumed. It saves its
    snapshot when it ends, so what one that was killed had fetched is in none: a prune would
    delete it, and npm may no longer have it (malicious tarballs go within hours). Such a run is
    resumed or given up within `STAGES_CATCH_UP`, so a prune never waits longer for it
    (decision 0053)."""
    return [
        run_id
        for run_id in run_ids
        if not (data.run_dir(run_id) / "static.jsonl").exists()
        and not (data.run_dir(run_id) / GIVEN_UP).exists()
    ]


def _give_up(run_dir: pathlib.Path, now: datetime, exc: Exception) -> None:
    """Mark a catch-up run's stages as given up, so later ticks don't resume them."""
    remove_answers(run_dir)  # a tick killed in Stage 3 left them, and no Stage 3 comes
    record = {"given_up_at": now.isoformat(), "reason": str(exc)}
    atomic_write(run_dir / GIVEN_UP, json.dumps(record, indent=2).encode() + b"\n")


def _labels(data: DataDir, now: datetime, client: httpx.Client | None) -> str:
    labels, _, _ = sync_labels(data, ecosystem=NPM, fetched_at=now, client=client)
    return f"synced {labels.id} ({labels.record_count} records)"


def _prune(data: DataDir, now: datetime, policy: RetentionPolicy) -> str:
    store = label_store(data)
    labels_id = store.latest_id(NPM)
    if labels_id is None:
        return "skipped: no label set to decide which packuments to keep"
    labels = store.load(NPM, labels_id)
    held, hold = hold_now(data, now)
    report = prune(
        data,
        now=now,
        policy=policy,
        pinned_names=labels.labels.keys(),
        metadata_url=packument_url,
        is_tarball=is_npm_tarball,
        is_archive=is_archive_url,
        held=held,
        unfinished=waiting_runs(data, now),
    )
    path = data.root / "state" / "prune.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"last": now.isoformat()}) + "\n")
    return f"{report.describe()}; {hold}; {_prune_links(data, now)}"


def _prune_links(data: DataDir, now: datetime) -> str:
    """The link store's retention (step 4 W23): releases first seen more than `KEY_DAYS` ago,
    except seeds'. A store that can't be pruned is named, never a failed prune."""
    if not data.links_db.exists():
        return "link store: none yet"
    try:
        with LinkStore(data.links_db) as store:
            pruned = store.prune(now)
    except sqlite3.Error as exc:
        return f"link store not pruned: {type(exc).__name__}: {exc}"[:300]
    return f"link store: {pruned} releases older than {KEY_DAYS} days pruned"


def is_npm_tarball(url: str) -> bool:
    return url.startswith(f"{REGISTRY_URL}/") and url.endswith(".tgz")


def hold_now(data: DataDir, now: datetime) -> tuple[set[str], str]:
    """Update the label hold (decision 0019) and return what it keeps, before a prune. If the
    update fails, the hold as last written is kept; if that can't be read either, the prune
    goes ahead without it: a full disk crashes the VM, a lost tarball doesn't."""
    try:
        hold, report = update_hold(data, hold_requests(data.root, data.root / LIVE_DIR), now=now)
    except Exception as exc:  # the prune must still run
        try:
            kept = held_digests(data, now)
        except Exception:
            return set(), f"hold: UNREADABLE ({type(exc).__name__}), nothing held"
        return kept, f"hold: update FAILED ({type(exc).__name__}: {exc}), {len(kept)} kept"
    capped = (
        f", {report.dropped} dropped over the {hold.cap_bytes / 1e9:.0f} GB cap "
        f"({report.dropped_bytes / 1e9:.2f} GB)"
        if report.dropped
        else ""
    )
    over = (
        f"; WARNING: labeled pins over their {report.labeled_cap_bytes / 1e9:.0f} GB budget "
        "(none dropped: add disk or raise HOLD_LABELED_CAP_BYTES)"
        if report.labeled_over_cap
        else ""
    )
    return hold.digests(now), (
        f"hold: {report.held} blobs ({report.held_bytes / 1e9:.2f} GB; labeled "
        f"{report.labeled}, {report.labeled_bytes / 1e9:.2f} GB), +{report.added}, "
        f"{report.expired} expired, {report.missing} gone{capped}{over}"
    )


def where(exc: BaseException) -> str:
    """The innermost frames of the traceback (file:line in function), for an unattended log."""
    frames = traceback.extract_tb(exc.__traceback__)[-3:]
    return " < ".join(
        f"{os.path.basename(f.filename)}:{f.lineno} {f.name}" for f in reversed(frames)
    )


def _age(record_id: str | None, now: datetime) -> timedelta:
    if record_id is None:
        return timedelta.max
    return now - datetime.strptime(record_id, "%Y%m%dT%H%M%SZ").replace(tzinfo=UTC)


def _ledger(data: DataDir, run_id: str) -> str:
    path = write_ledger(data.root / "runs", data.root / LIVE_DIR, run_id, pipeline=PIPELINE)
    return f"written ({path.name})" if path else "not written (unfinished, or already there)"


def _live_eval(data: DataDir, now: datetime) -> str:
    """Ledgers missing (re-scored runs too), the due review samples, then the live dataset,
    matrices and a results-log line (decision 0019)."""
    if label_store(data).latest_id(NPM) is None:
        return "skipped: no label set yet"
    live = data.root / LIVE_DIR
    written = backfill(data.root / "runs", live)
    newest = max((lg.header.as_of for lg in ledgers(live)), default=None)
    since = (newest - timedelta(days=LIVE_SAMPLE_DAYS)).date() if newest else None
    samples = write_samples(data.root / "runs", live, since=since)
    report, line, _ = run_live_eval(LiveSources(data.root, live), built_at=now)
    state = data.root / "state" / LIVE_STATE
    atomic_write(state, json.dumps({"last": now.isoformat()}).encode() + b"\n")
    headline = report.windows["all"].matrices[HEADLINE]
    return (
        f"labels {line.label_set}: {headline.tp} of {headline.tp + headline.fn} malicious "
        f"reported, {headline.fp} reported benign ({line.newly_labeled} newly labeled, "
        f"{line.newly_reported} of them reported); {len(written)} ledgers, {len(samples)} "
        f"samples drawn, {line.sample_unreviewed} sampled versions to review "
        f"({LIVE_DIR}/reports/{report.dataset}.md)"
    )


def _last_live_eval(data: DataDir) -> datetime | None:
    path = data.root / "state" / LIVE_STATE
    try:
        last = json.loads(path.read_bytes()).get("last")
    except OSError, ValueError:
        return None
    return datetime.fromisoformat(last) if isinstance(last, str) else None


def _last_prune(data: DataDir) -> datetime | None:
    path = data.root / "state" / "prune.json"
    if not path.exists():
        return None
    last = json.loads(path.read_text()).get("last")
    return datetime.fromisoformat(last) if isinstance(last, str) else None
