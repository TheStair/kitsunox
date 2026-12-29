# 0024: Capture the tarballs of small releases Stage 1 drops

**Date:** 2026-12-17
**Status:** Accepted (the owner's step 2 brief, item W3)
**Revises:** the tarball capture of [0008](0008-stage2-routing-and-tarball-capture.md), which
fetched only what Stage 2 reads.
**Code:** `stages/capture.py` (`capture_targets`, `capture_run`), `collect.py` (`run_stages`,
`_capture`), `core/run.py` (`CAPTURE_SNAPSHOT` in `STAGE_SNAPSHOTS`), `evaluation/ledger.py`
(`build_ledger`).

## Context

Stage 1 sends only some releases on to Stage 2 (decision 0008 and `stages/triage.md`). Over the
first ~8.5 hours of live runs on the new VM (2026-12-17) it dropped 24,383 of 51,169 versions.
A dropped release is never fetched. When OSV labels one of them malicious days later, which is
how most live misses are found (decision 0019), its tarball has usually already been deleted
by npm, often within hours. The miss then can't be read, adjudicated or used to improve a
rule: 37 of the 39 versions OSV labeled late in window B could not be read anywhere (devlog
2026-12-07).

Of the dropped versions, 14,005 declared an unpacked size of at most 1 MiB, 4.86 GB unpacked in
those 8.5 hours. Their compressed tarballs are a fraction of that, and retention's
`small-tarball` class (decision 0023) keeps tarballs of at most 1 MiB for 30 days.

## Decision

Right after Stage 2, `collect.run_stages` captures the tarball of every version that **no
Stage 2 batch holds** (its package had no forwarded version, `triage.batch_forwarded`) and whose
**declared unpacked size is known and at most 1 MiB** (`CAPTURE_MAX_UNPACKED`). The other
versions of a forwarded package are already read by Stage 2, so they are not fetched twice.

- **Data only.** The tarball is fetched through the run's own `HttpFetcher` (record mode, the
  data directory's blob store, the immutable index, so a tarball stored before isn't fetched
  again) and its integrity checked against the registry's digest, as Stage 2's fetch does.
  Nothing is analysed, extracted or executed. A version with no digest is not fetched; a
  tarball whose digest doesn't match is left out of the snapshot.
- **At most 4 MiB a body** (`CAPTURE_MAX_BYTES`; added in the step 2 review). The declared
  unpacked size and the digest are both the publisher's, so a false `unpackedSize` could
  otherwise bring in a tarball of any size the fetcher allows (256 MiB, eight at a time in
  memory) and keep it for days. A gzipped tarball of 1 MiB of files is about that size at
  worst, plus tar's headers; a larger body is refused before it is stored and recorded as not
  captured (`exceeds 4194304 bytes`).
- **Recorded** in the run's `capture-snapshot.json`, which is one of `STAGE_SNAPSHOTS`: retention
  keeps its blobs by class like Stage 2's, and an OSV-named package's are pinned the same way.
  `capture.json` holds the counts and every version not captured, with the reason.
- **Network failures** are retried once in the same tick, in a second pass after the first
  (one attempt a pass, not the fetcher's usual five with back-off: in an outage that would cost
  minutes per tarball across thousands of tarballs), then recorded and left. A `DiskSpaceError`
  stops the capture and propagates, like a stage's, so the run resumes later.
- **Resumed** like a stage: a run resumed at Stage 3 or 4 without `capture-snapshot.json` (a tick
  stopped between Stage 2 and the capture) captures first. A finished run from before the
  capture existed is not resumed for it, and a report-only resume doesn't capture. Any other
  failure of the capture is logged in the stages line and Stages 3 and 4 still run: the stages
  that score matter more.
- **Logged** in the tick's stages line: `capture: N of M tarballs of small versions Stage 1
  dropped (X MB), K not captured (J on the network after a retry; capture.json)`.
- **The decision ledger** takes `tarball` / `tarball_size` from `capture-snapshot.json` for the
  versions Stage 2 didn't read (Stage 2's record wins for a URL both hold), and hashes the
  snapshot as an input. So a live miss now shows whether its tarball was captured, and the
  label hold keeps a labeled or sampled dropped version's tarball as it does a read one's.
- **A re-score** seeds the capture with the run's own snapshot (what it holds is served as
  recorded) and keeps the tick's copy under `before-rescore/`.

## Options considered

- **Route more to Stage 2 instead.** Analysis is what costs: Stage 2's rules on every dropped
  release would add findings to review (the small-update route already reads updates of at most
  64 KiB). Capturing keeps the bytes without adding noise.
- **Capture every dropped version.** The tail is large: most bytes are in the few big
  releases, and retention keeps tarballs over 1 MiB only 7 days.
- **Capture the bases too.** A dropped version's previous release is usually long published
  and still on the registry; when a label arrives the base can be fetched then.

## Consequences

- **Network and disk.** About 1,650 more tarballs an hour at the measured rate, almost all small
  enough for the 30-day class. A small tarball is ~25% of its declared unpacked size (run
  `20261217T144433Z-npm`: 412 MB unpacked, 104 MB stored), so ~3.5 GB a day, ~105 GB at
  steady state (decision 0023's disk estimate counts it since the step 2 review). They share
  the blob store's floor with the stages.
- **Late labels** on small dropped releases can be read for 30 days after their run.
- **No rule or score changes:** pipeline fingerprints and reports are unchanged. Hand-run stage
  commands (`kitsunox static RUN`) don't capture; only `collect`, `kitsunox run` and
  `kitsunox rescore` do.

## Addendum (2026-12-17, step 3 W10): capture the diff bases too

**Status:** Accepted (the owner-approved step 3 brief, item W10). **Revises:** "Capture the
bases too" under *Options considered*, rejected above.

**Context.** Step 3's funnel (decision 0030) drops versions at gate 1 that Stages 2 and 3 never
read. Live evaluation must tell such a miss apart: did the gates lose it (full analysis would
have reported it), or would the rules have missed it anyway? Only reading the version as the
full analysis does answers that, and Stages 2 and 3 judge a release against its previous one:
without the base every file counts as new, which adds findings the release didn't earn (on
the smoke replay of 12 dropped versions, 3 scored 1 or 2 without their base and 0 with it;
`/srv/kitsunox/notes/step3/w10-smoke-replay.json`). The
reason given above for leaving bases out ("still on the registry when a label arrives") no
longer holds: fetching later is a different input (the registry can delete or change what it
serves, a malicious previous release first of all), and the replay must stay offline and
deterministic.

**Decision.**
- `capture_targets` adds, after the versions, the diff base (`change.previous`) of each
  captured update whose declared unpacked size is known and at most `CAPTURE_MAX_UNPACKED`
  (1 MiB), as a `CaptureTarget` with `base_of` set. Each URL is fetched once: a base that is
  itself a captured version, or the base of two versions, is one target. Bases are fetched,
  verified, stored and retried exactly like the versions, into the same `capture-snapshot.json`;
  `capture.json` counts them apart (`bases`, `bases_captured`, `bases_bytes`; files from
  before read as 0).
- The decision ledger therefore has a `base_tarball` for captured updates, so the label hold
  keeps a labelled version's base with it, for good.
- The label hold gains the reason `audit` (`core/retention.py`, `live.audit_catch`): an
  audited version (enforce mode's audit draw carries it into Stage 4: `entered` `audit`, or
  every drop drawn) that was reported, flagged by a stage, or had a MEDIUM finding, with its
  base, 30 days past its run. Its priority is between `reported` and `sample`; a labelled one is
  held as `labeled`, which outranks it.
- `kitsunox funnel replay RUN NAME@VER --data-dir DIR` (`evaluation/replay.py`) runs the full
  analysis on the kept tarball and base with the network disabled, records the result in
  `LIVE/replays.jsonl`, and `live eval` uses it to settle a miss as `gate-caused`,
  `rule-caused` or `operational` (docs/evaluation.md).

**Measured** (two runs of 2026-12-17 copied to `/srv/kitsunox/scratch-step3/w10`, bases fetched
into the scratch store; `/srv/kitsunox/notes/step3/w10-capture-bases.json`):

| Run | Versions captured (live) | Bases | Bases fetched | Already in the live store |
|---|---|---|---|---|
| `20261217T202225Z-npm` | 1,316, 116.2 MB | 1,116 (2 failed) | 97.7 MB | 249, 24.1 MB |
| `20261217T212233Z-npm` | 986, 83.4 MB | 835 | 71.5 MB | 271, 22.9 MB |

Per run (about one new feed-hour), the bases add 85% to the capture's fetched bytes and 61% to
its new storage: ~2.0 GB a day fetched and ~1.5 GB a day stored on top of the ~2.4 GB a day
these two evening runs captured (the step 2 estimate above was ~3.5 GB a day). The brief
expected the capture to roughly double; it grows by a little less. At the small-tarball class's
30 days that is ~45 GB more at steady state.

**Consequences.** More network and disk, as measured; nothing analysed or scored changes
(pipeline fingerprints and reports are the same). Runs captured before this change have no
bases: their replays read every file as new and say so (`no_base`).

**Rollback.** Code from before W10 forbids unknown values and fields (`Record`), so after a
rollback:
- **`data/eval/live/hold.json` with an `audit` entry is unreadable** to it. `collect.hold_now`
  then prunes with nothing held, which can delete labelled tarballs held for good. Before a
  rollback, rewrite the file without its `audit` entries (or with them as `sample`), with the
  collector stopped.
- A live dataset this code wrote (`LiveSample.replay`, `LiveInputs.replays_sha256`) can't be
  read until `live eval` rewrites it. `replays.jsonl` is simply not read.
- `capture.json`'s new counts are read by nothing but tests. Captured bases stay in
  `capture-snapshot.json` and are kept by class like any capture.

## Addendum 2 (2026-12-29): versions of 1 to 16 MiB, within limits

**Status:** Accepted (step 4). **Revises:** "at most 1 MiB" above. The limits are the owner's
to change.

**Context.** 42 OSV-labelled live misses of 2026-12-17..29 have no tarball, so nobody can say
which rule would have caught them: 1 declares up to 1 MiB, 14 declare 1 to 16 MiB, 16 declare 16
to 32 MiB and 11 more than 32 MiB. All 14 of the second group were gate-1 drops, which only a
capture reads (`terafactory`, `@zervonexx/baileys`, `@cynb666/taffy-ver`, `@tfnb666/taffy-ver`,
`magpie-privacy-cn`, `@v12-engine/editor`, ...).

**Decision.** The capture has a second, **large band**: dropped versions of 1 to 16 MiB declared
(`CAPTURE_LARGE_MAX_UNPACKED`; a body of at most 20 MiB, `CAPTURE_LARGE_MAX_BYTES`), the diff
bases of those, and a small version's base when it is over 1 MiB. The 0-1 MiB band is as it
was, with its 4 MiB body limit. The large band comes after it and yields:

- **A budget a run**, `CAPTURE_LARGE_RUN_BYTES` = 8 GiB declared, smallest first, all versions
  before any base; a base is skipped with its version.
- **Packages in turn**, `CAPTURE_LARGE_TURN` = 10: every package's ten smallest before any
  package's eleventh. The declared size is the publisher's word, so one package with hundreds
  of versions "just over 1 MiB" would otherwise come first and could take the 300 s with 20 MiB
  bodies.
- **A tarball stored already is outside every limit**: it needs no download and no space, and
  most bases are an earlier run's captures. They are recorded again, so they live on and the
  ledger has them, also when a run's stages are redone below the disk floor.
- **A time limit**, `CAPTURE_LARGE_SECONDS` = 300: no download starts later than that. The budget
  should end it first; this is for a slow registry.
- **A disk floor**, `CAPTURE_LARGE_FLOOR` = 100 GiB free, ten times the blob store's own
  (`disk.BLOB_FLOOR`). Below it the band stops; the small band, the stages and the run go on.
- **Its errors are its own.** A stored blob that can't be read (damaged, missing) fails its
  target only, in either band, and is left out of the snapshot. Any other unexpected error ends
  the band (`large.error`, and `1 to 16 MiB: FAILED (...)` in the log line); the small band's
  capture is saved.
- **What was skipped is counted** in `capture.json` (`large.skipped`: versions, bases and
  declared bytes for each of `budget`, `time`, `disk`) and in the tick's log line.
- **A snapshot of its own**, `capture-large-snapshot.json`, because its tarballs live as long as
  the larger ones, not 30 days ([0023 addendum](0023-retention-by-data-class.md#addendum-2026-12-29-the-large-captures-lifetime)).
  The ledger, `funnel replay`, the replay index and pinning read it like the other one.

**Measured** (2026-12-29, scripts in `/srv/kitsunox/scratch-step4/caps/`):

- *Volume.* About 15,200 versions a day (the ledgers of 8.1 feed-days). Replaying the plan over
  the runs of 2026-12-23..27 that still have Stage 1's output (3.6 days), versions and new bases
  come to 73 GiB declared a day; at 0.30 stored bytes a declared byte (453 fetched here: 0.295;
  21,206 stored ones: 0.31), **about 24 GB a day downloaded and stored**.
- *Time.* An evenly spaced eighth of the largest plan (453 tarballs, 1.07 GB declared, 316 MB)
  took 13.0 s beside the live collector at nice 19: 24 MB/s, 2.1 CPU seconds, 182 MB of
  memory. So **about 105 s for a full budget** (estimated from that), 30 to 45 s for an hour's
  run (2 to 3.3 GiB); a stored tarball costs 3 ms. The small band took 20 to 110 s in the same
  runs, Stages 2 and 3 of the catch-up ticks 2 to 3.5 hours.
- *Who is left out.* None in an hourly run. Of the 4-hour catch-up runs, at most 39 of 2,149
  versions, and up to 486 bases; of the 49-hour slice of 2026-12-29, 1,183 of 4,827 versions
  (the largest) and 2,231 bases. Packages in turn change little of that: 3 fewer versions of
  the 49-hour slice, 0, 0 and 13 of three catch-up runs of 3 to 4 hours, nobody in an hourly one. 3 of the
  slice's 3,511 packages had more than ten versions, 15 at most.

**Options considered.**

- **One band with a 16 MiB cap.** 30 days of the band's blobs of at most 1 MiB makes about 211 GB
  at steady state instead of about 80 GB at 4 days (versions alone), and an unbounded
  catch-up slice would fetch about 25 GiB declared, over 5 minutes.
- **No bases in this band.** Half the budget in a saturated run, but without its base a replay
  reads every file as new (the W10 addendum); in an ordinary run they add about an eighth.
- **A hard cap of versions a package.** It would leave versions out of runs with room for them.
- **Turns of one version.** The fairest, but it takes 2,982 of the 49-hour slice's versions
  instead of 3,612: large first versions displace small second ones.
- **Counting received bytes against the budget.** At 24 MB/s the 300 s end at about 7 GB, before
  8 GiB would.
- **Up to 32 MiB.** 16 more of the 42 misses, but Stage 2 would read all 16 now: 6 passed gate 1
  and were over the size cap deployed then (the partial read of 0021's W6 addendum takes them:
  `@vantaloom/plugin-conversations`, `sextant-cli-darwin-amd64`, ...), and 10 were gate-1 drops
  the `young` or known routes take (`supunfernando-baileys` x7, `kurosaki-baileys` x2,
  `memphia@1.1.0`). It would add up to about 4,000 versions a day of 24 MB each, declared.

**Consequences.** Nothing is analysed or scored differently. A late label on a dropped version of
up to 16 MiB finds its code for the larger tarballs' lifetime, and then for good (the label
hold). It doesn't by itself find any of the 14: it makes the next ones readable. Labels come a
median of ~22 h after the run (evaluation.md), inside 4 days, but a later one still finds
nothing. From about mid-January the disk has no room for the band all day unless something else
goes ([0023 addendum](0023-retention-by-data-class.md#addendum-2026-12-29-the-large-captures-lifetime):
the figures and the levers, and why `replay copy` then refuses to run). Not covered: many
packages of one account, each with a few versions declaring less than they hold, can still take
a run's 300 s; the others are then counted as skipped (`time`), and nothing that scores changes.
A run from before this has no `capture-large-snapshot.json` and is not captured again.
**Rollback:** older code doesn't know the snapshot, so its next prune deletes the band's
blobs that nothing else references (held and pinned ones stay).
