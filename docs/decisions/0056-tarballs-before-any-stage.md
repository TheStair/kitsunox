# 0056: Every waiting run's tarballs are fetched before any stage runs

**Date:** 2026-12-31
**Status:** Accepted. Not deployed (branch `step4-hunt2`). No unit, schema or data migration changes.
**Code:** `stages/prefetch.py`, `collect.py` (the `prefetch` step, `waits_since`),
`util/http.py` (`HttpFetcher.adopt_stored`), `stages/capture.py` (`capture_one`). Tests in
`tests/stages/test_prefetch.py` and `tests/test_collect_split.py`.

## Context

npm deletes a malicious tarball, often within hours. A tarball is fetched by Stage 2, or by the capture
right after it ([0024](0024-capture-dropped-tarballs.md)), so a run that waits for its Stage 2 has none.
Decision [0054](0054-runs-bounded-by-size.md) reads new runs first, and older ones once half of their 72 hours
is over. But a part of a cut run is dated when it was cut, not when its releases came out.

On 2026-12-31 the parts of run `20261229T220736Z-npm` held 181,312 changes, 9,079 of them new packages, with
no tarball a day after their ingest. Eleven releases with an OSV label were among them, three already gone from
npm. Under the old rule the parts would have counted as late only on 2027-01-01 02:32 UTC.

## Decision

1. **A tick first fetches, and only fetches, for every run without Stage 2 output:** the versions that declare
   at most 1 MiB, then the versions of 1 to 16 MiB of new packages, at most 10 a package. Each band over all
   runs, the run with the oldest unread release first.
2. **What is stored already is recorded, not fetched.** The next pass over the same run costs a few seconds.
3. **No diff bases.** They are older releases, which rarely disappear, and Stage 2 and the capture fetch them.
4. **No known routes** ([0042](0042-known-routes.md)): Stage 1 works them out. What they add is fetched by Stage 2.
5. **It starts no download** after the tick's 6 hours (`TICK_STAGES_FOR`), below 60 GiB free (the large band
   100 GiB). A full disk ends it with what it fetched recorded.
6. **The requests go into the run's `static-snapshot.json`,** which Stage 2 writes anew when it ends. Retention
   already keeps what that file names, in the builds before this one too.
7. **A run whose changes can't be read is left out,** and the log names it (`..., RUN not read (why)`). It
   ages by its own date, as before. Until the review one damaged file ended the pass for every run, each tick.
8. **A waiting run is as old as its oldest release without a tarball** when a tick decides which runs to read
   early, not only as old as its own date. A tarball npm refuses doesn't count.

Nothing is analysed differently: Stage 2 and the capture find the tarballs in the immutable index.

## Options not taken

- **Stages 1 and 2 of every run first.** The same downloads, but 0.23 s a change instead of about 0.02 a
  tarball: 12 hours for this backlog before the last run is reached.
- **A snapshot file of its own.** The prune of an older build would not know it and delete what only it names.
- **Every version up to 16 MiB.** The updates among them are the bulk of the bytes, and the capture's budget for
  them is the owner's.

## Evidence

- The real backlog, planned read-only with the network refused (2026-12-31 02:50 UTC, nine unread runs by then):
  46,994 tarballs stored already, 106,283 small ones and 1,699 larger ones to fetch; 46 s, 286 MB peak.
- The capture of 2026-12-30 fetched 14,092 tarballs and 6,000 bases (1.8 GB) in 6 minutes. At that rate the pass
  takes 35 to 50 minutes once, for 8 to 15 GB (an estimate, not a measurement).
- Tests: the two bands and their order, a flood of one package, stored and vanished blobs, refusals, network
  failures, a damaged run beside a healthy one, the time and disk limits, a full disk mid-pass, and ticks where the first stage starts only after
  every release's tarball was asked for.

## Consequences

- **More content for late labels, not more reports by itself.** The eleven labelled releases would probably be
  reported from OSV's label anyway. What is gained is their code, and malware nobody has labelled that npm removes
  before we read it.
- **It can't bring back** the seven packages npm removed before the feed was read.
- **The parts of the current backlog all count as late at once,** since their releases date from 2026-12-27 on. The
  first ticks with this build read up to 6 hours of them before they finish a run, so the next reports come up to
  that much later.
- Not measured on the live service: no tick has run with it.
