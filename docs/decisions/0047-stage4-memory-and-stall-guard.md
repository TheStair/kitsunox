# 0047: Stage 4's memory is bounded, and a stalled Stage 4 is ended

**Date:** 2026-12-29
**Status:** Accepted. Not deployed. It must go out with `install.sh`, not `update.sh`: without the
unit's `OOMPolicy` and timeout, points 4, 7 and 8 don't work. Points 8 to 13 were added the same day, after a review.
**Code:** `stages/repo.py` (`RepoMemory`), `util/guarded.py` (`run_guarded`, `StalledError`,
`ProcessDiedError`, `release_memory`), `stages/review.py` (`run_correlate_guarded`,
`STALL_LIMIT`), `stages/correlate.py` (`correlate_run(progress=...)`), `collect.py`
(`STAGE4_ATTEMPTS`, `MAX_STAGE4_ATTEMPTS`), `notify.py` (`Tick.stopped`), `deploy.py`
(`TICK_TIMEOUT`, `OOMPolicy`), `util/http.py`, `core/retention.py`; tests in `tests/stages/test_repo.py`, `tests/util/test_guarded.py`,
`tests/test_collect.py`, `tests/test_cli.py`, `tests/test_deploy.py` (with
`tests/stage4_workers.py`).

(0042 to 0046 are the rule changes made on another branch at the same time.)

## Context

Run `20261227T043947Z-npm` (10,124 changes) entered Stage 4 at 06:46 on 2026-12-27 and was still
there 47 hours later, when the owner had it stopped. Stage 4 normally takes 5 to 12 minutes.

- **It was throttled, not deadlocked.** The unit's memory went over `MemoryHigh=11G` about 7.5
  minutes into Stage 4 and stayed under `MemoryMax=13G`. There is no swap, so the kernel could
  only evict the running code's pages and put every allocating task to sleep. `MemoryHigh` never
  kills. Full memory stall was 92% at 01:07 on 12-29, and one archive was stored in 47 hours.
- **What held the memory** at 01:07: 8.3 GB in the tick's process and about 1.2 GB in each of
  the three comparison workers.
- **Nothing ended it and nobody was told.** The unit is `Type=oneshot`, which has no start
  timeout by default. The timer starts no tick while one runs, and every alert is sent by a
  tick that ends or by the next one.

### What is proven, and what is not

**Proven: a leak in Stage 4.** `RepoMemory` kept a failed archive request as the exception
itself, for the whole stage. Its traceback holds every frame it passed through: the release's
files, and for an archive over the fetcher's 256 MiB limit everything downloaded so far.
Measured with the real limit and a mock server, resident memory after 0, 1, 2 and 3 such
commits: 42, 313, 584, 854 MB before the fix, and 42, 43, 44, 44 MB after it.

**Not proven: that the leak was most of the 8.3 GB.** The run had 19 distinct commits from
repositories whose archives had broken the limit in earlier runs, which would be about 5 GB. The
stopped process can't be asked. The other explanation offered, heap left over from Stages 2 and
3, can be at most part of it: the whole VM used 5.8 GB just before Stage 4 began.

So the change fixes the leak and also bounds the rest, whichever share each had.

## Decision

1. **Keep a failure's type and text, never the exception** (`_rejected`, `_unreadable`).
2. **Bound what is held at once.**
   - A downloaded archive waits for its extraction slot in the blob store, not in memory.
     Before, eight threads could each hold one while three were extracted. Downloads stay
     parallel.
   - Archives that unpack to more than 256 MiB (`LARGE_ARCHIVE_BYTES`) are extracted one at a
     time. A worker holds the raw tar and its files (1.1 GB for a 415 MB archive), and the
     limits allow 1 GB unpacked, so three at once could exceed the unit's memory by themselves.
   - After an archive over 64 MiB unpacked, a worker returns its freed memory to the system
     (`malloc_trim`). On three real archives it had kept 266, 396 and 438 MB; now 112, 111 and
     130 MB, for 0.1 to 0.2 s each.
3. **A tick runs Stage 4 in a process of its own** (`run_guarded`). It starts without anything
   Stages 1-3 left, and all its memory goes back when it ends. The tick's own process releases
   what it has freed first, and logs `memory: X resident before Stage 4, Y once released`, which
   will show how large the leftovers really are.
4. **A stall guard.** Stage 4 reports progress whenever a lookup, a comparison or a version is
   done. After `STALL_LIMIT` (30 minutes) without any, the process and its workers are killed and
   the stage fails with `StalledError`. A process or a comparison worker that dies is
   `ProcessDiedError`. No partial output is left (`correlate.jsonl.tmp` is removed), and the tick
   carries on with its other runs.
5. **Alerted like a crash.** The step goes in the tick record's `crashed` field, so the daily
   summaries count it; the crash alert is posted (at most once a day); and `collect` exits 1 at
   the end, so the unit is `failed`.
6. **At most three attempts.** `stage4-attempts.json` in the run's directory is written before
   each attempt, because a kill of the whole unit runs no handler. After the third one that did
   not end by itself, the run is given up with the existing `stages-given-up.json`: an
   operational loss. Network and disk errors keep their own handling and don't count.
7. **`TimeoutStartSec=36h` in the unit**, for a stall in any other stage. The longest recorded
   tick took 3.9 hours, for 16,000 changes. At the last tick's rate (64 changes a minute), one
   that resumes a 45,000-change slice and ingests another takes about 23 hours, so the 24 hours
   first chosen were too close. 48 would be too long: a run that old is no longer resumed, so
   the ended tick would lose its own. `RuntimeMaxSec` would do nothing: systemd ignores it for a
   oneshot unit. (Corrected 2026-12-29, decision
   [0052](0052-going-back-and-held-out-review.md): the longest tick is now 9.9 hours for 44,882
   changes, and a slice can hold 95,000. Two of 78,000 take about 35 hours; two of 95,000 don't fit,
   and the next tick resumes them.)
8. **`OOMPolicy=continue` in the unit.** systemd's default, `stop`, ends the whole tick when the
   kernel kills any of its processes for memory, so point 4 never ran for such a death. A Stage 3
   worker's death (`WorkerDiedError`) now also counts as a stopped step: before, it stopped the
   unit.
9. **Stage 4 has a deadline too:** 4 hours (`STAGE4_DEADLINE`, `OverrunError`). Any finished item
   restarts the 30 minutes, so a throttled Stage 4 that finishes one now and then would only have
   ended with the unit. The recorded ones took 4 to 11 minutes for up to 16,000 changes.
10. **A download that is receiving data is progress** (`HttpFetcher(progress=...)`). All eight
    threads can wait for one large archive, and ending it would start it again from nothing. A
    trickling one is ended by the deadline.
11. **Stage 4 starts only if this process leaves it room.** Its worst case by the code's limits
    is about 7.5 GiB, beside a tick's process nothing limits. If that still holds more than 3.5 GiB
    (`STAGE4_ROOM`) after releasing what it can, the new run's Stage 4 is left to the next tick,
    which starts with it in a fresh process. Only a run whose earlier stages ran in this tick
    waits, so each waits at most once, and it is neither a failure nor an attempt.
12. **A tick that was killed is reported by the next one.** Each tick writes
    `state/tick-started.json` first. If the last tick marked there never recorded itself, the next
    one records it as crashed and alerts. This covers the unit's timeout, a kill at `MemoryMax`
    and a reboot. A SIGTERM handler would cover only the first, and not when throttled.
13. **Alerts say what they must.** The alert for a run given up names it, says its versions are
    lost, and is posted whatever was posted that day. An alert that is due with no webhook set
    logs `notify: alert NOT POSTED`, and one held back by the daily limit is logged too.

The prune also deletes temp files over a day old in the blob store and the immutable index: a
Stage 4 ended while it stored an archive leaves one, as a killed tick always could.

**The findings can't depend on any of this.** Memory, slots and the monotonic clock decide when
work runs or whether the stage is ended, never what a comparison says. A run ended early has no
Stage 4 output at all.

## Options not taken

- **Only fix the leak.** The narrowest change, but the 8.3 GB isn't fully explained, and the next
  cause would stall the tick the same way.
- **Watch for the stall from a thread.** Python can't stop a stuck thread, and killing only the
  comparison workers would not have ended a hang elsewhere, or freed the parent.
- **A deadline on each comparison's result.** The pool's own shutdown can still block
  (decision 0041, addendum).
- **Size the pool from the memory left under `MemoryHigh`.** More to reason about, and it reacts
  to memory other things use. Fixed bounds are easier to explain.
- **Remove `MemoryHigh`.** Then the kernel kills the unit instead of throttling it: the tick ends
  at once but records nothing itself. With the guard, a throttled Stage 4 is recorded and the tick goes
  on. For Stages 1-3 the choice is less clear; it is left to the owner.
- **A lower size limit for archives.** It would change the text of findings.

## Evidence

- **Same output on real data.** 760 versions of run `20261227T014059Z-npm` (96 compared with
  their repository, 91 archives, each at most 60 MB unpacked), offline from the run's own
  snapshot: `correlate.jsonl` has SHA-256 `e3e3375b...6de17` at `d5b3fb3`, with this change, and
  with this change in the guarded process. `follow-on.jsonl` and `correlate-snapshot.json` are
  identical too, and `correlate.json` differs only in its timing.
- **The new tests fail on the old code:** the kept exceptions (six cases), eight bodies held for
  three slots, and two large archives at once.
- **The guard** (`tests/util/test_guarded.py`): a step that reports progress outlives the limit;
  a stalled or killed one takes its workers with it; errors keep their type; a step ends if its
  tick is killed.
- **Memory kills and the timeout, with the real `collect` command** and a stand-in step, in
  throwaway user units with `MemoryMax=300M`. With `OOMPolicy=continue`, a killed step and a
  killed worker were each handled, recorded and logged as an alert, and the tick finished. With
  the default the tick was terminated and recorded nothing, as it was with a 6 s
  `TimeoutStartSec`; both times the next tick recorded and reported it.
- **The timeout,** tried on a throwaway user unit: `RuntimeMaxSec=1s` was ignored,
  `TimeoutStartSec=3s` ended it, and its `OnUnitActiveSec=` timer started the next one.

## Consequences

- Stage 4 pays one interpreter start (a second or two) per run, and reads each newly downloaded
  archive back from the blob store once.
- Two large archives wait for each other, so a run with many of them has a slower Stage 4.
- `kitsunox correlate`, `run` and `rescore` still run Stage 4 in their own process, unguarded:
  someone is watching. They get the memory bounds.
- **Still open:**
  - The three oversized-archive repositories still download up to 256 MB per commit before being
    refused.
  - **No Discord webhook seems to be set on the VM** (208 finished ticks and no `notify:` line in
    the journal), so until the owner sets `KITSUNOX_DISCORD_WEBHOOK` in `/etc/kitsunox/env` every
    alert here is only a journal line, a failed unit and a line in the daily summary.
  - Stages 1-3 have only the 36-hour timeout.
  - `STAGE4_ROOM` is set from the code's limits. How much a real tick keeps is not measured yet
    (the `memory:` line will say); if it is often over, Stage 4 often runs a tick later.
  - A run older than 48 hours with unfinished stages was still skipped without a log line. The
    interrupted run was 49 hours old when the next tick started, so no tick will finish it. Since
    decision [0052](0052-going-back-and-held-out-review.md) such a run is given up with an alert.
  - Every alert needs a tick that ends. Nothing outside the VM notices one that doesn't.
