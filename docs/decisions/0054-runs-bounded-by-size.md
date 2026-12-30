# 0054: A run is at most 30,000 changes, and a larger one is cut into parts

**Date:** 2026-12-30
**Status:** Accepted. Not deployed. No unit, schema or data migration changes. It needs decision
[0053](0053-stages-in-their-own-processes.md).
**Code:** `core/run.py` (`MAX_RUN_CHANGES`, `MAX_CHAIN_GAP`, `RunPart`, `replay_ingest`),
`stages/ingest.py` (`run_ingest(max_changes=...)`), `core/split.py`, `stages/steps.py`
(`split_apart`), `collect.py` (`TICK_STAGES_FOR`, `STAGES_CATCH_UP`), `evaluation/ledger.py`
(`UNFINISHED_AFTER`). Tests in `tests/core/test_run_split.py` and `tests/test_collect_split.py`.

## Context

Run `20261229T220736Z-npm` holds 211,311 changes. A tick took at most 250,000 positions of the
feed, but positions don't bound the changes: three such spans gave 44,882, 78,242 and 211,311.
Packages that publish often gather at the feed's end, since the feed lists each package once, at
its latest change: this run's five feed pages hold 22,743 / 27,661 / 34,983 / 36,944 / 88,980.

- **Memory:** Stage 1 needs about 8.5 GB for it, and Stages 2 and 3 hold their results.
- **Time:** at the 5,000 to 6,500 changes an hour of the last runs, 33 to 43 hours. The unit ends a
  tick after 36, a run is given up after 48, and its packuments are kept for 72.
- **Nothing is reported until the whole run is done,** and new releases wait meanwhile, so tarballs
  npm deletes are lost.

## Decision

1. **A chained run takes at most `MAX_RUN_CHANGES` = 30,000 changes.** Packages are taken in feed
   order until the next one would pass the cap; at least one is always taken, and none is ever
   divided. The run's `cursor_until` is the last package's position, which is what a catch-up slice
   already was, so the next run continues there and nothing is skipped. A package waiting to be
   retried that the feed lists past the cut goes back on the retry list with its own window.
2. **A run over the cap is cut into parts before any stage runs on it** (`core/split.py`): one an older
   build ingested, or an unchained one, whose ingest has no cap.
   - A part holds the run's lines for a contiguous piece of its feed range, copied unchanged, so every
     change is in exactly one part and all versions of a package in the same one. The cuts are where
     capped ingests would have ended.
   - It is an ordinary run: manifest, snapshot, stages, report and ledger of its own. `ingest replay`
     works on it: `part.json` says which feed pages the snapshot has.
   - Parts are dated a second apart from the tick's start, and the tick's own run after them. So they
     run in feed order, each sees the reports of those before it (follow-ons), the takedown scan
     finds them, and each has the full time a new run has.
   - The parent keeps its files and stays replayable. It gets `split.json` and
     `stages-given-up.json`. Older code respects the second, so a rollback doesn't run it again.
     Live evaluation, samples and datasets leave it out: its parts are counted.
   - Stage 1 to 3 outputs the parent already had are ignored. The caches and the stored tarballs make
     redoing them cheap. A run with only Stage 4 or the report left is finished whole.
   - A run that can't be cut (its files don't match its manifest) fails the step, and no stage runs on
     it whole.
3. **A tick starts no run's stages after 12 hours** (`TICK_STAGES_FOR`). The rest wait for the next
   tick, which the timer starts at once. Reports are published and new releases read at least every
   20 hours or so, and the 36 hours are not reached.
4. **With older runs waiting, the new run's Stages 1 and 2 and the capture come first,** then the older
   runs, then its own Stages 3 and 4. Its tarballs are saved before npm deletes them, and follow-ons
   still see older runs' reports. Without older runs nothing changes.
5. **A run waits up to 72 hours for its stages, not 48** (`STAGES_CATCH_UP`, `UNFINISHED_AFTER`): as
   long as its packuments are kept. The last of eight parts starts about two days after the cut. A run
   that passes the limit without a report is now marked, logged and named as a failed step.
   Before, it was dropped in silence.
6. **`MAX_CHAIN_GAP` is 21 days, not 7.** It is measured from the time everything is covered up to,
   which stands still until a catch-up reaches the feed's head. Past it, the next run isn't chained
   and the rest of the gap is never read. The same limit is how long a package that keeps failing on
   the network is retried.

**Interrupted anywhere, the next tick continues.** The plan is written first, with the parts' ids and
dates. A part is built aside and renamed into `runs/` whole. Parts already there are kept.

## Options not taken

- **Stream Stages 1 to 3 and checkpoint them** ([streaming-stages](../proposals/streaming-stages.md)).
  It bounds the memory of a run of any size, and a prototype of Stage 1 gave identical output. But the
  large run would give one report after two to three days and need exceptions to both age limits, and
  it touches four stages. With runs of 30,000 the stages fit as they are.
- **Cap by feed positions, only lower.** The span that suits the feed's end would give tiny runs
  elsewhere.
- **Read the range again with the cap.** Less code, but npm has deleted some of it since: the recorded
  metadata is the only copy.
- **Keep the parent's `as_of` for its parts.** They would be too old before the last one starts.
- **Cut the finished Stage 1 and 2 outputs too.** Cached, they cost little to redo, and a killed Stage 2
  has none.

## Evidence

**The real run,** a copy in a scratch directory, no network: cut in 34 s with a 185 MB peak into 29,999 /
29,999 / 30,000 / 29,983 / 29,998 / 29,988 / 29,922 / 1,422 changes. Every line is in exactly one part
and none of the 48,851 packages in two. The last part, replayed from its own snapshot, is identical.

**Memory** (each stage in its own process, real changes, no network, one fortieth of the label set).
Whole runs of three sizes, and the same runs cut:

| Stage | Changes | Whole: peak | Cut: peak of each part |
|---|---|---|---|
| 1 (cap 4,000) | 4,000 | 298 MB | |
| | 8,000 | 431 MB | 301, 308 MB |
| | 16,000 | 682 MB | 292 to 315 MB (the last, 9 changes: 157) |
| 2 (cap 500) | 500 | 296 MB | |
| | 1,000 | 285 MB | 298, 182 MB |
| | 2,000 | 386 MB | 182 to 301 MB |

The parts' `triage`, `batches` and `static` lines are exactly the whole run's. Below about 1,000
changes Stage 2's peak is the packages it is reading, not the run.

Stage 3 was not measured this way: on 499 changes in one process its peak was 789 MB, and another 499
went over the experiment's 900 MB. That is the files its threads are reading, which the cap doesn't
change. What it holds for the run is bounded because the run is.

**Ordinary runs are unchanged.** Three mock ticks (102 changes through every stage) with `764df5a` and
with this code: the 73 files of the runs, the state and the queue are the same apart from fetch times
and timings, and so is the log. A real run of 8,709 changes (`20261226T073009Z-npm`, copied) replays
identical with both.

**Tests:**
- An ordinary run is the same with and without a cap that it doesn't reach.
- An oversized run in a mock tick, with nothing done, Stage 1 done, Stage 2 killed or Stage 2 done by an
  older build: its parts' `triage`, `static`, `ast` and `correlate` lines are exactly the ones of the
  same run finished whole, follow-ons included. One ledger row per version. The next tick finds nothing
  left.
- The split killed before and after every write and rename, and ticks killed after each step: the next
  one ends with the same files.

## Consequences

- **The 211,311-change run becomes eight,** in the first tick with this code, if that tick starts before
  2027-01-01 22:07 UTC (72 hours). By the rates above the first report is written about 7 to 8 hours
  after its start and the last after about 41 to 54. These are extrapolations. The reports
  repository is updated when a tick ends.
- **Catching up is not faster.** Inflow is about 4,000 to 4,500 changes an hour and the stages do 5,000 to
  6,500, so the feed's head is reached after days at best. Stage 3 takes most of that time. Only a
  faster Stage 3 or `--funnel enforce` (the owner's switch) changes it.
- **During a catch-up versions repeat:** every slice's window starts at the same old time, so a package
  that publishes again brings all its versions back (11.5% of the large run). The queue counts a
  version once.
- **Findings can differ slightly from one whole run's:** each part has its own budgets of repository
  comparisons (2,000) and dependency lookups, so more versions get them, and a part doesn't see the
  campaign keys of later ones. The same is true between any two runs.
- **The prune waits until every part's Stage 2 is done** (decision 0053, point 5), about two days. Below
  60 GB free it runs anyway.
- A run can pass the cap by one package's versions (532 is the most seen). The cap counts changes, not
  bytes: the real parts are 207 to 278 MB of JSON.
- Stage timings in a run's `correlate.json` cover only the call that finished it, as for any resumed run.
- **Not measured:** no 30,000-change run has gone through Stages 1 to 4 with this code. From the
  measured slope (32 KB a change), the larger JSON of the later parts and the full label set, Stage 1
  should peak between 1.5 and 2 GB.
