# 0053: Stages 0 to 3 give their memory back

**Date:** 2026-12-29
**Status:** Accepted. Not deployed. It changes no unit, but it relies on the unit's `OOMPolicy=continue`
(decision [0047](0047-stage4-memory-and-stall-guard.md), `install.sh`) when a stage is killed for memory.
**Code:** `stages/static.py` (`analyse_batch`), `stages/steps.py`, `util/guarded.py`
(`limit_malloc`, `run_guarded`'s result), `collect.py`; `progress` in `stages/ingest.py`,
`core/run.py`, `stages/ast.py` and `stages/code.py`. Tests in `tests/stages/test_steps.py` and
`tests/util/test_guarded.py`.

## Context

Run `20261229T153945Z-npm` has 78,242 changes, the largest so far. At 17:43 on 2026-12-29, 91 minutes
into its Stage 2, the tick reached the unit's `MemoryHigh=11G`. From then on the kernel throttled it:
CPU use fell from about 74 s a minute to about 10, with some 12,000 of 20,602 packages left. About
18:10 the pressure ended by itself, and at 19:15 it was working at about 60 s a minute with 10.4 GiB
resident, just under the limit: the next burst can throttle it again, and `MemoryHigh` never kills. If
the tick ends, the next one resumes the same run from Stage 1 and meets the same packages.

Three things add up:

1. **Stage 2 kept every version's files until its package was done.** `analyse_batch` held one
   `LoadedFiles` per version, each with the version's whole tree, though only the version being read
   needs one. Eight packages are read at once, and the packages of one scope come one after another:
   57 versions of `@jsprismarine/prismarine` alone held 1.7 GB.
2. **The C library kept what was freed.** Each of the threads frees into its own arena, where large
   blocks fragment. On 263 real packages, 74 MB were in use at the end and 726 MB resident.
3. **Python kept what the earlier stages had freed.** Parsed records take about 4.9 times their JSON,
   and afterwards a few small objects are left in nearly every block. After Stage 0 of 9,655
   changes, 17 MB were in use in 296 MB of blocks: about 2.6 GB for the whole run.

**Proven on slices:** each of the three, and that fixing only one of the first two is not enough (both
were still killed at 900 MB on 1,393 versions). **Inferred:** how the live process's 11 GB divide. It
was not inspected.

## Decision

1. **`analyse_batch` holds one `LoadedFiles`,** the current version's.
2. **Stages 0 to 3 of a tick each run in a process of their own,** as Stage 4 has since decision 0047
   (`run_guarded`). Whatever a stage uses, and whatever explains it, goes back when it ends. Only
   counts, the manifest and the capture's targets come back; everything else is in the run's files.
3. **In those processes, and in the tick's own, glibc returns freed blocks of 64 KiB and more at once,**
   and uses two arenas (`limit_malloc`: `mallopt`, no unit change).
4. **The stall guard covers them too,** since the processes are there:

   | Stage | Ended after | Why |
   |---|---|---|
   | 0, 2 | 30 minutes without a package, a version or a piece of a download | as Stage 4; a failed request counts, so an outage is recorded as before |
   | 1 | 2 hours without a dependency lookup or a piece of a download | all the rest it does in silence: 4.5 minutes for 78,242 changes; a failed lookup counts |
   | 3 | 4 hours without the next batch in order | its workers answer once a batch, and one batch can hold hundreds of versions |

   An ended stage is recorded and alerted like an ended Stage 4, and leaves no partial output. The next
   tick resumes the run. These stages have no limit on attempts: a run not done after 48 hours (72, or 6 days
   once it has been read, since [0054](0054-runs-bounded-by-size.md)) is given up (decision [0052](0052-going-back-and-held-out-review.md)). After an ended ingest the tick
   stops, as it does in an outage, and the next one covers its range; the alert says so.
5. **The daily prune waits for a run whose Stage 2 is still to be finished** (`collect._unread`). Stage 2
   saves the list of what it fetched when it ends, and the prune deletes every blob no list names. Now
   that the tick outlives a killed Stage 2, the same tick could delete its tarballs, and npm may have
   removed the malicious ones by the next. The wait ends when the run is resumed or given up, at most
   48 hours (now 72) after its ingest. Below 60 GB free the prune runs all the same: a full disk loses more.

`kitsunox run`, `rescore` and the single-stage commands run as before, in one process, with point 1.

**The findings can't depend on this.** The same functions run on the same files; only where they run
and when memory is returned changed.

## Options not taken

- **Only points 1 and 3.** About 5 GB for this run by estimate, but Stage 0's and Stage 1's leftovers
  stay for the whole tick, and beside them Stage 4 would often be put off (`STAGE4_ROOM`).
- **Only separate processes.** Stage 2 would still grow with its packages: point 1 is needed.
- **`malloc_trim` every few packages.** Still killed at 900 MB without point 1, and a higher peak than
  the settings with it (711 MB against 502).
- **Stream Stage 2 and 3 instead of holding their results.** They still hold every batch they have
  finished: about 2.3 GB for this run at the end of Stage 2. That fits, so it stays for later
  ([streaming-stages](../proposals/streaming-stages.md)).
- **Save Stage 2's list as it goes, so that no prune has to wait.** It would also cover a prune forced
  by a low disk, but writes a file of tens of thousands of entries again and again, and leaves a run
  with a snapshot that isn't whole.
- **The settings as environment variables in the unit.** They would need `install.sh`, and would also
  reach Stage 4's extraction workers, which nobody measured.

## Evidence

Real data, offline, each run limited to 900 MB (`MemoryMax`), at `f754de5` and with this change. The
output files were compared by SHA-256.

**Stage 2 on the packages that caused the growth** (`@jsprismarine`, 8 threads):

| Slice | Before: peak | After: peak | `static.jsonl` |
|---|---|---|---|
| 8 packages, 457 versions, 314 MB unpacked | 408 MB | 81 MB | identical (`ab2e629d...`) |
| 15 packages, 860 versions, 1,084 MB unpacked | killed | 146 MB | no output before |

**Stages 1 to 3 one after the other,** as a tick runs them (every n-th package of
`20261229T054328Z-npm`, Stage 3 with two workers, one fortieth of the label set). Peak of the tick's
process and its children together:

| Slice | Stage 1 | Stage 2 | Stage 3 | The tick's own process after Stage 2 |
|---|---|---|---|---|
| 157 changes, before | 203 MB | 335 | 945 | 269 MB |
| 157 changes, after | 273 | 209 | 799 | 56 |
| 1,045 changes, before | 234 | 765 | killed | 691 |
| 1,045 changes, after | 301 | 462 | killed | 57 |

- **Outputs:** `triage.jsonl`, `batches.jsonl` and `static.jsonl` are identical on all five slices tried (132 to
  1,045 changes), and `ast.jsonl` on the two whose Stage 3 the old code finished within the limit.
- Stage 3's peak on these slices is its two workers (up to 444 MB each), which this change leaves as
  they were; the 900 MB limit is the experiment's, not the unit's.
- **Stage 0** on every eighth package of `20261229T153945Z-npm` (9,655 changes), replayed from its
  snapshot: killed at 900 MB without `limit_malloc`, 889 MB peak with it. Its own process is what
  returns the 296 MB Python kept.
- **The new tests fail on the old code** where they can: 31 of 31 versions' files were held at once,
  now at most 4. A tick with every stage apart writes the same six JSONL outputs as one in a single
  process, and the same log line.

- **On `503742a` alone** (the Stage 4 fix without step 4's rules) the two code commits (this one and its
  review's) apply without conflicts and all gates pass: 5,881 tests.

## Consequences

- A tick starts four more interpreters, a second or two each.
- **A prune forced by a low disk, or started by hand (`kitsunox data prune`), still deletes what a killed
  Stage 2 had fetched,** as it always did.
- **Estimated peaks for 95,000 changes** (extrapolated from slices, not run at full size): Stage 0
  about 4 GB, Stage 1 about 4.5, Stage 2 about 4.5, Stage 3 about 3 plus its workers; the tick's own
  process under 1. The limit is 11.
- **Still open:**
  - No run of this size has been through it. The `memory:` line before Stage 4 will show what the
    tick's own process keeps.
  - The capture, the label sync, the live evaluation and the queue still run in the tick's own process.
  - Stage 3's workers don't use the settings. They are replaced after 200 batches.
