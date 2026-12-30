# 0052: Going back to the deployed build, and what the held-out review of step 4 changed

**Date:** 2026-12-29
**Status:** Accepted (review of `step4-next` at `d6b0d8c`: nine points, all but one, the follow-on carry, changed something). Not
deployed.
**Code:** `rollback.py` and `kitsunox prepare-rollback`; `collect.py` (`TOO_OLD`), `notify.py`;
`ecosystems/npm/rules/probes.py` (`npm.manifest.markup` v3, `_usage_of`);
`ecosystems/npm/rules/correlate.py` (`npm.known-malware.previous` v2);
`util/http.py` (`stored_derived`), `ecosystems/npm/registry.py` (`fetch_artifact_partial`);
`tools/deploy/`. Tests in `tests/test_rollback.py` and beside each.

## 1. Going back to `d5b3fb3`

The deployed build can't read all of what this one writes. Both were run on the same scratch data
directory, against a mock registry:

| What this build wrote | What `d5b3fb3` does with it | Before going back |
|---|---|---|
| a gate-1 code of the known routes (decision [0042](0042-known-routes.md)) in a run that isn't finished | `ValueError: no pass code 'labelled' at g1` in Stage 4, on every tick until the run is 48 hours old | delete the run's `static.jsonl`: it starts again from Stage 1 |
| `s1: labelled` in a ledger row | live-eval fails on every tick | the route becomes `other` in place |
| `young: true` on one entry of a `follow-on.jsonl` (decision [0051](0051-review-of-step-4-rules.md)) | reads the whole file as empty and says nothing: 0 of 67 real entries, 67 once the field is dropped | drop the field |
| `capture-large-snapshot.json` (decision 0024, addendum 2) | its prune doesn't know the file, so every tarball only it names is deleted (read in the code, not run) | add its entries to `capture-snapshot.json` |

`kitsunox prepare-rollback` does all four. Without `--apply` it only lists them. The steps are in
[`tools/deploy/README.md`](../../tools/deploy/README.md#go-back-to-the-build-before-step-4). With it,
the old build finished the unfinished run and its live-eval ran.

- **Moving the ledgers aside doesn't work**, though the review suggested it. The old live-eval
  writes any ledger that is missing, reads the same codes in the run's outputs, and fails there
  instead (tried). So a finished run that has no ledger yet gets one before the rewrite. The
  originals are kept in `eval/live/ledger-before-rollback/`.
- **A patched `d5b3fb3` as the target** was the other option. It is a third build to test, and the
  data would still hold what the unpatched one can't read.
- **What going back still costs:** Stages 1-3 of an unfinished run again (hours for a large slice),
  and that run's large capture, because Stage 1's redo writes `capture-snapshot.json` anew.

## 2. A run that gets too old is given up aloud

A run whose Stage 4 wasn't done 48 hours after its ingest was skipped without a word.
`20261227T043947Z-npm` ended that way: its Stage 4 held the tick for 47 hours. Now the next tick
gives it up once: `stages-given-up.json`, a failed step in the journal, and the alert for lost
versions. A run that was scored and lacks only its report or a network retry is left as it was.

The slices are also larger than decision [0047](0047-stage4-memory-and-stall-guard.md) assumed:
78,242 changes on 2026-12-29, and up to about 95,000 (250,000 feed positions). At the last tick's 75
changes a minute, a put-off Stage 4 between two such slices gets two attempts, not three, before 48
hours. The limits stay; the alert now says "at most three times, and only until the run is 48 hours
old".

## 3. Rules: what held-out data showed

The build was measured on releases no rule had been tuned on (8,418 updates of run
`20261229T054328Z-npm`, 1,646 of the next, 368 new packages, 1,991 placeholders), and the follow-on
carry on all 44,882 changes of the first. It reports 13 releases of 6 packages that `d5b3fb3`
doesn't. All 13 were read, and all look benign.

- **`npm.manifest.markup` v3.** Three were `qplayjs`, a media player whose README shows its usage as
  plain HTML: a `<script>` that loads the package from jsDelivr, then a short one that starts it.
  That is about 2 to 4 new review items a day (one package, so 0.05 to 23), over the bar of one a day
  for a rule. Such a script in a **Markdown readme** is now left out when both hold: the readme loads
  **the package's own build** from jsDelivr or unpkg, and the script does nothing a probe does (a
  request, a dialog, `location`, cookies, storage, writing the page, a string index, an escape).
  - **What it loses:** a probe that loads its own build and reports home only through that build's
    functions.
  - The five labelled bebiks releases with this finding are still reported (the rule run again on
    their stored tarballs).
  - The condition was written for the one package it was found on, so its rate is unmeasured on
    unseen data.
- **`correlate.follow-on` v3 stays.** The other ten (5 packages) are ordinary installers carried from
  a reported release. That is 22.5 versions a day (7 to 53), more than decision
  [0044](0044-follow-on-install-code-and-sources.md)'s estimate, but **no new review item**: added to
  the real reports of the 7-day queue, the ten change 3,459 releases to 3,469 and leave 1,798 items at
  1,798. The day's own count stays at 143 items too. 0044 expected this; now it is measured.
- **`npm.known-malware.previous` v2.** Provenance on both releases no longer makes the finding a
  note; only trusted publishing does. `supunfernando-baileys` 0.0.17 (MAL-2026-22227) and 0.0.18 were
  published by one person, both with provenance, so v1 took 0.0.18 for a repair. The two empty
  releases the exemption was written for (`@expofp/floorplan@3.74.1`, `plasmite@2.0.4`) and the
  ones before them all came by trusted publishing, so they stay notes. Decision
  [0049](0049-channel-redirect-after-labelled.md)'s count of 10 fires and 3 new ones never looked at
  provenance: it describes v2, not v1, so the cost is the 0.3 review items a day given there.

## 4. A partial read npm no longer has

`PARTIAL_POLICY` 5 gave partial reads a new request key, so files read by the last build are streamed
again. When npm answers that the tarball is gone, the newest older read still stored is used, and
recorded in the run's snapshot, so a replay reads the same.

It helps less than the review said. Of the 96 reported releases it counted, only 36 still have their
`partial=4` files (the rest are past the 4 days a large tarball is kept), and the one npm has removed,
`thetacog-mcp@2.63.0`, is not among them: `d5b3fb3` would not have carried it either.

## Consequences

- Rule versions: `npm.manifest.markup` 3, `npm.known-malware.previous` 2. Neither runs in a cached
  stage step, so no cache goes cold for them. `GATES_VERSION`, `STAGE_VERSION`, the extractor and
  `PARTIAL_POLICY` are unchanged.
- The deploy needs `install.sh`, not `update.sh`: the units change (decision 0047).
- `prepare-rollback` is only right for `d5b3fb3`. Once that build is no longer a way back, delete
  the command.

## Addendum (2026-12-30): with runs cut into parts

[0054](0054-runs-bounded-by-size.md) changes two things here.

- **`prepare-rollback` also finishes cutting a run** that a killed tick left half cut. The old build doesn't
  know `split.json`. It would run the whole run beside the parts already there, and count both. Nothing
  else about the parts needs preparing. Tried on 2026-12-30: this build cut a mock run into five parts,
  finished one and read two. After `prepare-rollback --apply`, `d5b3fb3` and `503742a` each finished
  the other four and left the parent alone. Each version has one ledger row.
- **It names the runs the old build will never finish.** They wait up to 6 days here, and `d5b3fb3` skips a
  run older than 48 hours without a word. The command can't save them, so read the list first.
- **Point 2 now covers more.** A run is given up after 72 hours if Stage 2 isn't done, else after 6 days,
  and also when it was scored but has no report by then. It is still a failed step and an alert.
  `collect._too_old` replaces `TOO_OLD`.
