# 0054: A run is at most 30,000 changes, and a larger one is cut into parts

**Date:** 2026-12-30
**Status:** Accepted. Not deployed. No unit, schema or data migration changes. It needs decision
[0053](0053-stages-in-their-own-processes.md).
**Code:** `core/run.py` (`MAX_RUN_CHANGES`, `MAX_CHAIN_GAP`, `RunPart`, `replay_ingest`),
`stages/ingest.py` (`run_ingest(max_changes=...)`), `core/split.py`, `stages/steps.py`
(`split_apart`), `collect.py` (the ingest loop, `TICK_STAGES_FOR`, `STAGES_CATCH_UP`,
`READ_CATCH_UP`, `waiting_runs`), `core/retention.py` (`prune(unfinished=...)`), `evaluation/ledger.py`
(`UNFINISHED_AFTER`, `own_hours`). Tests in `tests/core/test_run_split.py` and `tests/test_collect_split.py`.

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
2. **A tick records runs until one reaches the feed's head.** Usually that is one. After a long tick it
   is several, one after another, each under the cap. Their times are the clock's, so a release
   published while a tick syncs its lists or records its first run is in a window too.
   Stopping after one capped run, as the first version of this decision did, never catches up. Until
   a run reaches the head, every window starts at the same old time, and a package that publishes
   again brings back all its versions since then (see Evidence).
3. **A run over the cap is cut into parts before any stage runs on it** (`core/split.py`): one an older
   build ingested, or an unchained one, whose ingest has no cap.
   - A part holds the run's lines for a contiguous piece of its feed range, copied unchanged, so every
     change is in exactly one part and all versions of a package in the same one. The cuts are where
     capped ingests would have ended.
   - It is an ordinary run: manifest, snapshot, stages, report and ledger of its own. `ingest replay`
     works on it: `part.json` says which feed pages the snapshot has.
   - Parts are dated a second apart from the tick's start, and the tick's own runs after them. So they
     run in feed order, each sees the reports of those before it (follow-ons), the takedown scan
     finds them, and each has the full time a new run has.
   - The parent keeps its files and stays replayable. It gets `split.json` and
     `stages-given-up.json`. Older code respects the second, so a rollback doesn't run it again; it
     is written before the plan says the split is complete.
     Live evaluation, samples and datasets leave it out: its parts are counted, and the hours of
     feed they share once.
   - Stage 1 to 3 outputs the parent already had are ignored. The caches and the stored tarballs make
     redoing them cheap. A run with only Stage 4 or the report left is finished whole.
   - A run that can't be cut (its files don't match its manifest) fails the step, and no stage runs on
     it whole.
4. **With more than one run to finish, the tarballs come first:** Stages 1 and 2 and the capture of every
   new run, before npm deletes them. Then every run is finished, oldest first, so follow-ons still see
   the reports of the runs before. A run alone goes through in one go, as before.
5. **After 6 hours a tick that has finished a run starts no other** (`TICK_STAGES_FOR`), and the timer
   starts the next one at once. So new releases are read, and reports published, every 10 hours or so
   whatever is waiting. A tick that has finished none goes on up to 18 hours, so each makes progress. The
   unit's 36 are not reached.
6. **What waits, and for how long:**
   - A run whose Stage 2 is not done: 72 hours (`STAGES_CATCH_UP`, 48 before). After half of that it is read
     right after the new runs, whatever is before it.
   - A run that has been read: 6 days (`READ_CATCH_UP`, `UNFINISHED_AFTER`). Its tarballs are on disk, the
     large ones for 7 days.
   - A run past its limit without a report is marked, logged and named as a failed step. Before, it was
     dropped in silence. One that has a report is never called lost, also when this code can't load it.
   - The prune leaves the runs that are still to be finished whole (`waiting_runs`), packuments included. It used
     to delete the stage outputs of every run over 3 days old. It also keeps the tarballs Stage 2 fetched for
     them (addendum below).
   - A day's review sample waits for the day's last run, or for that run to be given up, so samples are
     drawn for the last 9 days, not 2.
7. **`MAX_CHAIN_GAP` is 21 days, not 7.** It is measured from the time everything is covered up to. Past it,
   the next run isn't chained and the rest of the gap is never read. It matters after an outage: a
   tick that ran reached the head. The same limit is how long a package that keeps failing on the
   network is retried.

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
- **One capped run a tick, the rest of the feed to later ticks.** The first version. It never reached the
  head in any replay (Evidence), and while the parts are worked on it would have saved the tarballs of
  the oldest unread releases, not the newest.
- **Don't record again what a catch-up has read.** It needs a list of tens of thousands of packages in the
  checkpoint, and the backlog would still wait in the feed, where npm deletes it.
- **One uncapped run to the head, then cut.** Same runs, but Stage 0 holds about 68 KB a change: 14 GB for
  this run.
- **Finish the newest runs first.** Follow-ons need the reports of the runs before.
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

**Why a tick must reach the head** (the real changes of three runs, 310,074 releases with their publish
times, a tick every 6 hours; `largerun/review-scale/real.py`):

| First gap | One run of 30,000 a tick | To the head every tick |
|---|---|---|
| 14 h | head never reached in 9 ticks; repeats grow from 0 to 12,086 a run, unread releases from 32,404 to 90,946 | 62,404 releases in the first tick, then 24,000 to 36,000, about 600 of them repeats |
| 24 h | never in 7 ticks; unread from 70,912 to 100,549 | 100,912, then 26,000 to 35,000 |

**The queue** (`largerun/fix2/sim.py`: the eight parts, the releases of the last 48 hours over and over,
the measured 0.23 s a change for Stages 1, 2 and the capture and 0.43 s for Stage 3, first tick 14 or 24
hours after the last ingest, two weeks). No run is given up in any of the 24 variants (stages 9% faster
or slower, 10% less inflow, a limit of 6 or 12 hours). At the measured speeds, first tick after 14 hours:
the first part's report after 10 hours, the last after about 70, a new run's 60 to 82 hours after its ingest,
and every tarball read within about 18 hours of its release (15 after the first tick). The queue
then stays at about 330,000 changes; with 10% less inflow it falls to 76,000.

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
  one ends with the same files. At no point is the parent without its marker once the parts stand for it.
- A gap read in one tick: every version once, the outputs of the same gap in one run, and the next
  window starts at the last run. The third ingest failing (network, disk, a process that died): the
  tick goes on with the first two, and the next one reads the rest.
- A run with Stage 3 or 4 left, 6 days old less an hour: not pruned, finished, then pruned.

## Consequences

- **The 211,311-change run becomes eight,** in the first tick with this code, if that starts within 6 days of
  its ingest (2027-01-04 22:07 UTC) and older code hasn't pruned it, which it may do from 2027-01-01 22:07.
  The times above are extrapolations. The reports repository is updated when a tick ends.
- **Run `20261227T043947Z-npm` is finished too.** Only its Stage 4 and report are missing, since the tick of
  2026-12-27 was killed there, and everything it needs is still on disk (checked on 2026-12-30). The first tick
  does it, if it starts by 2027-01-02 04:39 UTC and before older code prunes.
- **Catching up is hardly faster than the feed.** On 2026-12-28 and 29 about 4,800 and 5,000
  releases arrived an hour (6,654 at most), and the stages do 4,500 to 5,000 with everything else a tick
  does. So the queue shrinks at weekends, not on weekdays, and reports come about three days after a
  release until then. If inflow stays above what the stages do, runs reach the 6 days and are given up,
  one failed step each. Only a faster Stage 3 or `--funnel enforce` (the owner's switch) changes it.
- **Once caught up, a tick can still need two runs:** 6 hours bring about 29,000 releases.
- **Versions repeat only when a package publishes again within a tick's ingest** or the 15 minutes of
  overlap. The queue counts a version once.
- **A late report has less time in the review queue,** which holds the runs of the last 7 days by when they
  were ingested. The day's page in the reports repository is written again when a report is added.
- **Findings can differ slightly from one whole run's:** each part has its own budgets of repository
  comparisons (2,000) and dependency lookups, so more versions get them, and a part doesn't see the
  campaign keys of later ones. The same is true between any two runs.
- **The prune waits until every part's Stage 2 is done** (decision 0053, point 5), about two and a half days.
  Below 60 GB free it runs anyway.
- **Feed-hours in the live report** no longer count the 15 minutes two chained runs overlap: a few
  per cent fewer, and costs per feed-hour that much higher, than in earlier reports.
- **The next live evaluation also draws the missing sample of 2026-12-26.** Its day had closed only after the
  two days it was looked for.
- A run can pass the cap by one package's versions (532 is the most seen). The cap counts changes, not
  bytes: the real parts are 207 to 278 MB of JSON.
- Stage timings in a run's `correlate.json` cover only the call that finished it, as for any resumed run.
- **Not measured:** no 30,000-change run has gone through Stages 1 to 4 with this code. From the
  measured slope (32 KB a change), the larger JSON of the later parts and the full label set, Stage 1
  should peak between 1.5 and 2 GB.

## Addendum (2026-12-30): on `step4-next`

Found while bringing this to the branch with step 4's rules (decisions 0042 to 0052).

- **A waiting run could lose the tarballs its Stage 3 reads.** Point 6 counts on large ones living 7 days,
  the default. The VM's unit has `--keep-tarball-days 4`, so a run that waits 4 to 6 days would have had
  its tarballs over 1 MiB deleted. Stage 3 would then ask npm again, which has removed the malicious ones.
  The prune now keeps what a waiting run's next stages read, whatever the lifetimes
  (`retention.STILL_READ`). The captures keep their own time, since no stage reads them. The cost is up to
  2 more days of Stage 2's large tarballs, about 24 GB a day, and only while runs wait that long.
  `step4-stable` needs this too.
- **Gate 1's `reported` route ([0042](0042-known-routes.md)) sees less while runs wait.** It reads updates
  of packages an earlier run reported. New runs go through Stages 1 and 2 before the older ones are
  finished, so reports still to come are missing. In the ledgers since 2026-12-17 (286.7 feed-hours) the
  route would have read 1,383 dropped versions. For 722 of them the only report was less than 48 hours
  old, and for 923 less than 72. So with a queue of two to three days it loses half to two thirds of its
  reads. The label routes, and Stage 4's follow-on rule on what was read, don't change. Not fixed: it
  would need Stage 1 to look again before Stage 3.
- **The capture of 1 to 16 MiB ([0024](0024-capture-dropped-tarballs.md), addendum 2) has 8 GiB declared a
  run.** A run of 30,000 is about 6 hours of feed, which declares about 15 GiB (from the 2.5 GiB an hour
  measured there), so about half is left out, the largest first. A single 78,000-change slice would have
  left out more. The budget is the owner's to change.
- A run given up for its age is alerted, as decision [0052](0052-going-back-and-held-out-review.md) has it.
