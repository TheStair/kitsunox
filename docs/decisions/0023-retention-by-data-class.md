# 0023: Retention by data class, and a separate budget for labeled pins

**Date:** 2026-12-17
**Status:** Accepted (the owner's step 2 brief, item W2)
**Supersedes:** the run-age retention of [0006](0006-scheduled-collection-and-retention.md)
(`--keep-days` for everything, `--keep-repo-days` for archives) and, in
[0019](0019-live-evaluation.md), the hold's `small` reason and its single cap.
**Code:** `core/retention.py` (`RetentionPolicy`, `prune`, `_collect_garbage`, `update_hold`),
`collect.py` (`_prune`, `hold_now`), `cli.py` (`collect`, `data prune`, `schedule`).

## Context

Until now a run older than `--keep-days` lost every blob except the packuments and tarballs of packages named in OSV labels, plus what the 30-day
label hold kept. `--keep-days` was 1 day on the earlier VM's timer from 2026-11-13 (0006
addendum); on this VM the user timer runs `--keep-days 7 --keep-repo-days 1`. Two things went
wrong with that:

- **Late labels found nothing to read.** On 2026-12-07, 37 of the 39 versions OSV labeled late
  in window B could no longer be read anywhere (devlog 2026-12-07).
- **The hold had stopped holding anything but labeled tarballs.** Labeled pins (never dropped)
  counted against the one 15 GB `HOLD_CAP_BYTES`. On 12-02 they were 15.12 GB, so every small,
  reported and sampled pin was dropped, and those tarballs went with the 1-day retention.

Measured on the new VM (2026-12-17, the first ~8.5 hours of live runs), in compressed blobs:
tarballs 16.5 GB (34,688 files; those of at most 1 MiB are 88% of the files but 20% of the
bytes, those of at most 4 MiB 60% of the bytes; the largest ~21 MB), packuments 5.3 GB, GitHub
archives 21.5 GB. A run directory is ~220 MB an hour (`changes`, `triage` and `correlate`
`.jsonl` ~50 MB each). Data is on a 1 TB SSD. These figures predate the capture of dropped
releases (decision 0024).

## Decision

Every blob belongs to a **data class**, and each class has a lifetime measured from the
`as_of` of the newest run whose snapshots reference the blob. The lifetimes are one frozen
`RetentionPolicy`:

| Class | What | Default | Option |
|---|---|---|---|
| `packument` | Stage 0's registry metadata (`snapshot.json`) | 3 days | `--keep-packument-days` |
| `small-tarball` | an npm tarball whose stored blob is at most 1 MiB | 30 days | `--keep-small-tarball-days` |
| `tarball` | a larger npm tarball | 7 days | `--keep-tarball-days` |
| `archive` | a GitHub archive (`is_archive_url`, Stage 4) | 1 day | `--keep-repo-days` |
| `other` | everything else the stages fetched (API responses, refs, Stage 4's dependency metadata) | 7 days | `--keep-days` |

- **A blob stays** while any run that references it is at most its class's lifetime old, or a
  pruned run pinned it (an OSV-named package, as before), or the label hold keeps it. A blob
  referenced as two classes lives as long as the longer one. Everything else goes, with the
  immutable-index entries that point at it (an index entry whose blob is already gone goes
  too: it could only be a miss).
- **A run is pruned once it is older than the packument lifetime**, since it can no longer be
  replayed: it gets `retention.json` (the pinned entries; its `keep_days` field now records
  the packument lifetime it was pruned at), `changes.jsonl` is compressed, and its
  intermediate outputs (`triage.jsonl`, `batches.jsonl`, `static.jsonl`, `ast.jsonl`) are
  deleted, with any temp file a killed write left behind (step 3 review). A pruned run's stage snapshots still count, so its small tarballs outlive its
  packuments; its `snapshot.json` doesn't.
- **`--keep-days` keeps its meaning where it can**: it sets the `other` lifetime and, as
  before, the review queue's horizon (at least `QUEUE_DAYS`, 7). It no longer decides when a
  run is pruned (the packument lifetime does), and `--keep-repo-days` now defaults to 1 day
  instead of to `--keep-days`. `schedule systemd` and `schedule plist` write only the options
  given, so an unchanged timer (this VM's user timer: `--keep-days 7 --keep-repo-days 1`) gets
  the new defaults for the other classes. That *shortens* some lifetimes there: packuments and
  replay go from 7 days to 3, and runs 3 to 7 days old are pruned at the first prune of the new
  code (their packuments go, `replay_ingest` refuses them, their intermediate outputs are
  deleted). Pass `--keep-packument-days 7` to keep the old replay window.
- **The prune report** (`PruneReport`, logged by `collect` and printed by `data prune`) gives
  the blobs and bytes freed and kept per class, plus `pinned`, `held` and `unreferenced`.

**Which intermediate outputs can go.** Every reader was checked: the live ledger backfill reads
`correlate.jsonl`, `correlate.json`, the report and `static-snapshot.json`; the queue and the
viewer read `report/report.json`; live evaluation and the review sample read the ledgers and
`retention.json`; a later run's follow-on pass reads `follow-on.jsonl`, and a seeded re-score
its own `follow-on-history.jsonl`; `collect` never resumes the stages of a pruned run. A
re-score (`kitsunox rescore`) rebuilds all four from the run's changes, and the next prune
deletes them again. Only the hand-run stage commands (`kitsunox static RUN`, `ast RUN`,
`correlate RUN`) need them, and on a pruned run they now say which stage to run first. The
copies of them a re-score keeps in `before-rescore/` go too (the ledger reads only that
directory's `correlate` outputs, report and snapshots); before the step 2 review they were
never deleted, ~160 MB a re-scored run.

**The hold fix.** Labeled pins (OSV-labeled versions and versions with a malicious verdict,
held for good) get their own budget, `HOLD_LABELED_CAP_BYTES` (100 GB). The 15 GB
`HOLD_CAP_BYTES` now counts only the other pins (reported and sampled versions, 30 days).
Over the labeled budget the hold report and the prune log line carry a warning, but a labeled
pin is never dropped. The `small` reason (every captured tarball of at most 64 KB, 30 days) is
removed: the `small-tarball` class keeps those and more. An old `hold.json` is read with its
`small` entries dropped; nothing new is written to the hold file, so the previous code can
still read it.

## Options considered

- **Keep run-age retention and lengthen `--keep-days`.** Simple, but every class would pay the
  longest lifetime: 30 days of archives alone would be ~1.8 TB.
- **Retention by stage instead of by class.** Stage 2 fetches both small and large tarballs;
  Stage 4 fetches archives, which are most of the bytes, and API responses, which are tiny.
  Size and kind matter, not the stage.
- **Classify tarballs by declared unpacked size.** Not known for every fetch, and the stored
  size is what costs disk.

## Consequences

- **Disk.** At the measured rates (per day: ~15 GB of packuments, ~9 GB of small and ~37 GB of
  large tarballs, ~61 GB of archives), the blob classes alone come to roughly 45 GB of
  packuments, 280 GB of small and 260 GB of large tarballs, and 60-110 GB of archives (a prune
  runs every ~20 hours, so an archive lives up to ~1.8 days): **645-695 GB**. On top of that
  (corrected in the step 2 review; the first estimate counted these as included):
  - **the capture of dropped releases** (decision 0024): 4.86 GB unpacked per 8.5 hours; a
    small tarball is ~25% of its declared unpacked size (measured on run
    `20261217T144433Z-npm`: 2,716 small tarballs Stage 2 read, 412 MB unpacked, 104 MB
    stored), so ~3.5 GB a day, kept 30 days: **~105 GB**;
  - **the hold**: up to 15 GB of reported and sampled pins and up to 100 GB of labeled ones
    (some of it overlaps blobs the classes keep anyway): **0-115 GB**;
  - **run directories**: the 3 days not yet pruned, ~270 MB an hour: **~20 GB**; and pruned
    runs, which keep `correlate.jsonl` (~59 MB an hour), the compressed changes, the snapshots
    and the report **for good**: ~1.5-2 GB a day, ~50 GB after a month and growing.

  So about **820-870 GB** of the 1 TB SSD after 30 days without labeled pins, close to the
  whole disk if the hold filled both budgets, and 1.5-2 GB more each day after that; `collect` stops the stages below the blob floor (10 GiB
  free). Those rates come from the first 8.5 hours on this VM; busier days will need
  watching. The levers, first to last: `--keep-tarball-days` (large tarballs, ~37 GB a day of
  lifetime), `--keep-small-tarball-days`, and a retention for old run directories (not built).
- **Late labels.** A version labeled up to 30 days after its run still has its tarball if it
  is at most 1 MiB, and up to 7 days if larger; reported, sampled and labeled ones are held as
  before.
- **Replay** of Stage 0 works for 3 days. On this VM that is shorter than before: the user
  timer ran `--keep-days 7`, so runs were replayable for 7 days (1 day on the earlier VM's
  timer from 2026-11-13).
- **Garbage collection reads more.** It now reads the stage snapshots of every run of the last
  30 days (plus 2 days, `ATTRIBUTION_SLACK`, so what expired between two prunes is counted
  under its class), and keeps one digest set for all live blobs (millions of small tarballs at
  steady state). A damaged stage snapshot of a run in that window stops the prune before
  anything is deleted, as before for unpruned runs; a damaged `snapshot.json` of a pruned run
  is skipped (it can keep nothing alive). A run directory without a `manifest.json` (a tick
  killed inside `_persist`, which writes it last, now atomically) no longer stops every prune:
  nothing reads such a run, so it is never pruned itself, its readable snapshots keep their
  blobs by class from the time in its run id, damaged ones are skipped, and the prune log line
  names it for removal by hand. Only a *missing* manifest means that (ultrareview of PR #1): a
  manifest that is there but can't be read (another schema, damage) stops the prune before
  anything is deleted (`ManifestUnreadableError`), as before step 2. Treating it as a crashed
  tick would have left its run unpruned for good and skipped its damaged snapshots, so their
  blobs could be collected. `collect` logs `prune: FAILED (ManifestUnreadableError: ...)` and
  counts the step as failed every tick until the directory is fixed (the daily summaries list
  it), and the stage catch-up skips that run instead of crashing the tick. The Stage 2/3 cache
  prune (decision 0025) is a step of its own that runs first (`cache-prune:` in the log), so
  an unreadable manifest never stops it: the caches on the NVMe grow ~15 GB a day and would
  fill it within a week while the run prune is stopped.
- **A file that can't be deleted never stops the prune** (ultrareview of PR #1). Deleting a
  pruned run's intermediates (also those in `before-rescore/`), a blob or an index entry
  treats an `OSError` on one file as logged and skipped (`not_deleted`, in the log line; a blob
  whose index entry stayed stays with it), never as the end of the prune: a `before-rescore/` the reviewer's `kitsunox rescore` made under umask 0022 was not
  writable by the service, and the `PermissionError` stopped every prune before garbage
  collection. The re-score now makes that directory group-writable itself (decision 0027).
- No rule or score changes: pipeline fingerprints are unchanged.

## Addendum (2026-12-29): the large capture's lifetime

The capture of dropped versions now reaches 16 MiB declared
([0024 addendum 2](0024-capture-dropped-tarballs.md#addendum-2-2026-12-29-versions-of-1-to-16-mib-within-limits)).
Most of those tarballs (1 to 4 MiB declared) are stored in under 1 MiB, so the `small-tarball`
class would keep them 30 days: about 211 GB at steady state for the versions alone, against
about 80 GB at the live timer's 4 days.

**Decision.** They are recorded in their own snapshot, `capture-large-snapshot.json`, and a
tarball reference from it (`retention.LARGE_TARBALLS`) is of class `tarball` **whatever the
blob's stored size**: `--keep-tarball-days`, 7 by default and 4 on the VM. Everything else is
as before:

- the 0-1 MiB band and what Stage 2 reads are classed by stored size;
- a blob that another snapshot references too lives as long as the longer of the two, so the
  new band never shortens a lifetime;
- pins (a package with an OSV record) and the label hold keep a blob past any class.

**Options considered.** A lifetime field on `SnapshotEntry`: every reader forbids unknown
fields, so one new entry would make the snapshot unreadable to older code. The band's URLs in
`capture.json`: a second file that must agree with the snapshot, read for every run of 30
days. The declared size in retention: not in the snapshots.

**Disk.** About 24 GB a day (0024 addendum 2). A blob lives 4 days, about 0.2 more when it is a
later version's base, and up to a day more until the daily prune: **about 100 to 120 GB** at
steady state on the VM (estimated), about 170 to 190 GB at the default 7 days.

**It does not all fit from mid-January** (corrected after review; the first version set the
band against the 395 GB free on 2026-12-29 and left out what is still filling). The prune of
2026-12-26 left 436.6 GiB free (the journal's `disk:` line). From there, projected:

| | GiB |
|---|---|
| Free after the prune of 2026-12-26 | 437 |
| `small-tarball`: +8.6 GB a day (50.09 GB kept on 12-23, 81.55 on 12-26), and none expires before 2027-01-16 | -164 |
| Run directories kept for good: 0.8 to 1.4 GB a day once pruned | -15 to -27 |
| The band | -93 to -112 |
| **Free after a daily prune, about 2027-01-16** | **about 135 to 165** |
| What a day writes before its prune (2026-12-23 to 26) | -87 to -96 |
| **Lowest of the day** | **about 40 to 80** |

So the band would reach its own floor (100 GiB) part of the way through each day and skip its
new versions (`large.skipped`, `disk`) until the next prune; the lowest point can also pass
`collect.PRUNE_BELOW` (60 GiB), which only brings that prune forward. The disk doesn't fill,
and without the band the lowest would be about 150 to 170 GiB. What gives the room back, the owner's to
choose:

- the step 4 replay copy, `/srv/kitsunox/scratch-step4/replay/data`: **191 GB** on the same
  disk (`bytes_new` in its `copy-log.jsonl`), nothing added since 2026-12-21. Without it the
  band fits all day;
- `--keep-small-tarball-days 21`: about 77 GB, for the late labels of days 22 to 30;
- `--keep-tarball-days 3`: about 24 GB of the band and as much again of Stage 2's.

**`kitsunox replay copy` stops working by default.** It refuses to leave less than 300 GiB free
(`replay_copy.MIN_FREE`), and the band alone brings the disk to about that (384 GiB on
2026-12-29); the small tarballs would have done so in January anyway. It needs a lower
`--min-free-gb`, another disk, or the old copy gone. A copied day is also about 24 GB larger: it
takes every `*snapshot.json`'s blobs, the band's too, which is what lets a replay read a
version that today's gate 1 lets through and the tick's did not.

## Addendum (2026-12-30): unfinished runs are not pruned

A run was pruned 3 days after its `as_of` whatever its state, which deleted the stage outputs a
catch-up still needed. The runs a later tick will finish (`collect.waiting_runs`) are now left whole,
with their packuments and the tarballs Stage 2 fetched, whatever the lifetimes above, for at most 6 days
([0054](0054-runs-bounded-by-size.md)). `kitsunox data prune` leaves them too.
