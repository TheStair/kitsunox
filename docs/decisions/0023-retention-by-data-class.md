# 0023: Retention by data class, and a separate budget for labeled pins

**Date:** 2026-12-17
**Status:** Accepted (the owner's step 2 brief, item W2)
**Supersedes:** the run-age retention of [0006](0006-scheduled-collection-and-retention.md)
(`--keep-days` for everything, `--keep-repo-days` for archives) and, in
[0019](0019-live-evaluation.md), the hold's `small` reason and its single cap.
**Code:** `core/retention.py` (`RetentionPolicy`, `prune`, `_collect_garbage`, `update_hold`),
`collect.py` (`_prune`, `hold_now`), `cli.py` (`collect`, `data prune`, `schedule`).

## Context

Until now a run older than `--keep-days` (1 day on the VM timer since 2026-11-13) lost every
blob except the packuments and tarballs of packages named in OSV labels, plus what the 30-day
label hold kept. Two things went wrong with that:

- **Late labels found nothing to read.** On 2026-12-07, 37 of the 39 versions OSV labeled late
  in window B could no longer be read anywhere (devlog 2026-12-07).
- **The hold had stopped holding anything but labeled tarballs.** Labeled pins (never dropped)
  counted against the one 15 GB `HOLD_CAP_BYTES`. On 12-02 they were 15.12 GB, so every small,
  reported and sampled pin was dropped, and those tarballs went with the 1-day retention.

Measured on the new VM (2026-12-17, the first ~8.5 hours of live runs), in compressed blobs:
tarballs 16.5 GB (34,688 files; those of at most 1 MiB are 88% of the files but 20% of the
bytes, those of at most 4 MiB 60% of the bytes; the largest ~21 MB), packuments 5.3 GB, GitHub
archives 21.5 GB. A run directory is ~220 MB an hour (`changes`, `triage` and `correlate`
`.jsonl` ~50 MB each). Data is on a 1 TB SSD.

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
  deleted. A pruned run's stage snapshots still count, so its small tarballs outlive its
  packuments; its `snapshot.json` doesn't.
- **`--keep-days` keeps its meaning where it can**: it sets the `other` lifetime and, as
  before, the review queue's horizon (at least `QUEUE_DAYS`, 7). It no longer decides when a
  run is pruned (the packument lifetime does), and `--keep-repo-days` now defaults to 1 day
  instead of to `--keep-days`. `schedule systemd` and `schedule plist` write only the options
  given, so an unchanged timer (`--keep-days 1 --keep-repo-days 1`) gets the new defaults for
  the other classes.
- **The prune report** (`PruneReport`, logged by `collect` and printed by `data prune`) gives
  the blobs and bytes freed and kept per class, plus `pinned`, `held` and `unreferenced`.

**Which intermediate outputs can go.** Every reader was checked: the live ledger backfill reads
`correlate.jsonl`, `correlate.json`, the report and `static-snapshot.json`; the queue and the
viewer read `report/report.json`; live evaluation and the review sample read the ledgers and
`retention.json`; a later run's follow-on pass reads `follow-on.jsonl`, and a seeded re-score
its own `follow-on-history.jsonl`; `collect` never resumes the stages of a pruned run. A
re-score (`kitsunox rescore`) rebuilds all four from the run's changes, and the next prune
deletes them again. Only the hand-run stage commands (`kitsunox static RUN`, `ast RUN`,
`correlate RUN`) need them, and on a pruned run they now say which stage to run first.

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
  large tarballs, ~61 GB of archives), the steady state is roughly 45 GB of packuments,
  280 GB of small and 260 GB of large tarballs, and 60-110 GB of archives (a prune runs every
  ~20 hours, so an archive lives up to ~1.8 days), plus run directories and the hold: about
  650-700 GB of the 1 TB SSD. Those rates come from the first 8.5 hours on this VM; busier
  days will need watching, and `--keep-tarball-days` is the first lever if they run high.
- **Late labels.** A version labeled up to 30 days after its run still has its tarball if it
  is at most 1 MiB, and up to 7 days if larger; reported, sampled and labeled ones are held as
  before.
- **Replay** of Stage 0 works for 3 days (it was 1 on the VM timer).
- **Garbage collection reads more.** It now reads the stage snapshots of every run of the last
  30 days (plus 2 days, `ATTRIBUTION_SLACK`, so what expired between two prunes is counted
  under its class), and keeps one digest set for all live blobs (millions of small tarballs at
  steady state). A damaged stage snapshot of a run in that window stops the prune before
  anything is deleted, as before for unpruned runs; a damaged `snapshot.json` of a pruned run
  is skipped (it can keep nothing alive).
- No rule or score changes: pipeline fingerprints are unchanged.
