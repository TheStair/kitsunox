# 0029: Intel rules run in Stage 1

**Date:** 2026-12-17
**Status:** Accepted (the owner's step 3 brief, item W4: "OSV matches, dependency checks,
publisher history and weak-signal combinations move to Stage 1"; the plan lists "Stage 1 uses
the network" as a contract change).
**Code:** `stages/intel.py` (new: `intel`, `with_intel`, `NpmDependencyLookup` and its caps,
`run_triage_stage`, `registry_records`), `stages/triage.py` (`triage_run(intel=...)`),
`ecosystems/npm/rules/correlate.py` (`INTEL_RULES`, `INTEL_RULE_IDS`; `RULES` keeps Stage 4's
four), `stages/review.py` and `stages/correlate.py` (Stage 4, `STAGE_VERSION` 30),
`collect.py` (Stage 1 call, re-score seeding, `_resume_from`), `core/run.py`
(`TRIAGE_SNAPSHOT`), `reporting/report.py`, `evaluation/ledger.py`,
`evaluation/static_eval.py`.

## Context

Stage 4 ran every rule on every triaged version. Seven of its npm rules need nothing Stages 2
and 3 produce: only the change, Stage 1's findings and outside data (OSV records, the run's
watchlist, the registry records of added dependencies). Stage 4 ran them after the tarball
stages, so a gate after Stage 1 (the funnel, decision 0030) could not see them: on the 13
measured runs of 2026-12-17, 29 of 389 reports were decided by Stage 4 on its own, and every
one except `correlate.follow-on` and `npm.undeclared.missing` came from these rules.

## Decision

The seven rules run in Stage 1, after the metadata rules, in the order they had in Stage 4,
with their code, ids and versions unchanged:

1. `npm.provenance.githead-dropped`
2. `npm.dependency.known-malware`
3. `npm.known-malware.self`
4. `npm.combination.revived-with-new-dependency`
5. `npm.dependency.fresh-foreign`
6. `npm.dependency.missing`
7. `npm.dependency.name-embeds-popular`

They run through `evaluate_candidate` with a `CorrelationContext` holding the run's `as_of`,
the label set synced by then, the run's watchlist and the dependency lookups. `repo`,
`follow_on` and `source_dependencies` stay empty. `triage()` itself stays pure; `triage_run`
runs the intel step on the triaged candidates before it forms the batches and writes anything,
so Stages 2-4 carry the findings.

**Lookups.** `NpmDependencyLookup`, the run-wide plan and its caps (1,000 names a started day of
the window, 40 a package) and the retry passes with the outage guard moved to Stage 1 with the
rules. Its requests are recorded in `triage-snapshot.json`, one of `STAGE_SNAPSHOTS`, so
retention keeps its blobs by class like Stage 4's (packuments there are "other", 7 days). A
lookup that still fails after the retries is never "missing" (decision 0009): the rule keeps its
INFO "not evaluated" form. `triage.json` records the label set, the watchlist, the intel
rules' fingerprint and the lookup counts (the block `correlate.json` had as
`dependency_lookups`).

**Stage 4** keeps `npm.undeclared.missing`, which needs Stage 3's `npm.undeclared-package`, and
its lookups. They are planned after Stage 1's under the same caps: Stage 4's plan replays
Stage 1's declared claims (the plan is a pure function of the run's versions and watchlist, so
the replay picks the same names without fetching) and then claims the undeclared names, as
the single plan did. A name both stages need is answered from Stage 1's recorded response
(adopted from `triage-snapshot.json` into `correlate-snapshot.json`, `HttpFetcher.adopt`), not
asked again. Stage 4 no longer loads the label set; it copies `triage.json` into
`correlate.json` as `intel`, and records its label set as `known_bad` there, so the ledger and
the report read what they read before.

**Re-score.** `rescore_run` seeds Stage 1 with the run's `triage-snapshot.json`. A run written
before this change has none: Stage 1 is seeded with the registry records of its
`correlate-snapshot.json` (`registry_records`: the packument requests only, not its repository
archives), which hold the same dependency requests.

## Contract changes

These are the contract changes this note covers (the plan lists them):

- **Stage 1 uses the network** and outside data. It is no longer a pure function of
  `changes.jsonl` and `as_of`: it also reads the label set synced by `as_of`, the run's
  watchlist and, through the run's fetcher, the registry. `kitsunox triage` now takes the data
  directory's lock and fetches.
- **Stage 1 writes two more files**, `triage.json` and `triage-snapshot.json`, before
  `triage.jsonl` (so a run that has the output has them).
- **`triage.jsonl` and `batches.jsonl` carry the intel findings**, so Stages 2 and 3 pass them on
  in `static.jsonl` and `ast.jsonl`. No Stage 2 or 3 rule reads another stage's findings.
- **`correlate.json`** gains `intel` (Stage 1's `triage.json`); its `dependency_lookups` counts
  only Stage 4's undeclared lookups; `known_bad` is the label set Stage 1 used. The report's
  count of failed dependency lookups adds both (`Report.dependency_network_failures`).
- **Reports** label the seven rules `Stage 1: intel` (`reporting/report.stage_of`); a report
  rebuilt for an older run labels them so too, though Stage 4 produced them then.

## What does not change in this step

- **Stage 1's decision.** `forwarded` and `flagged` are still the metadata rules' alone: an intel
  finding at MEDIUM or above doesn't route a version to Stage 2 or count as a Stage 1 flag (so
  `wants_repo`, the ledger's `s1` and Stage 2's input are as before). Gate 1 (W5) is where the
  intel findings become part of Stage 1's signal.
- **The repository lookup's "flagged" test** (`NpmRepoLookup`: whether a clean comparison asks
  the GitHub API for trust and a commit range) leaves the intel findings out, as before, when
  Stage 4 ran those rules after the lookup. With no token on the VM it asks nothing either way.
- **The evaluation predictor** `pipeline+4` correlated with the intel rules and Stage 4's as one
  list (`static_eval.PREDICTOR_RULES`), so its answers didn't move. Since W7 it runs the live
  stages instead (the intel in Stage 1, gate 1 routing Stage 2), as the `full` collector does
  ([evaluation.md](../evaluation.md#file-predictors-and-the-funnel-evaluationstatic_evalpy-funnel_evalpy)).
- **Reports.** The findings are the same, so the reports are the same (finding order inside a
  version differs: the intel findings now come right after Stage 1's).

## Resume of a run from before this change

A pending run whose Stage 1 had no intel (no `triage.json`) and whose Stage 4 hasn't run is
resumed from Stage 1, not at Stage 3 or 4: Stage 4 no longer runs the intel rules, so a run
resumed past Stage 1 would lose their findings silently. This redoes Stages 1-3 for the runs
pending when this code is deployed (normally none: the coordinator deploys between ticks). A
run whose Stage 4 already ran is not touched (a report-only resume reads its old
`correlate.jsonl`, which has the findings). `run_correlate_stage` (and so `kitsunox correlate`)
refuses a run without `triage.json` for the same reason.

## Measured

Acceptance (`/srv/kitsunox/notes/step3/w4-intel-acceptance.json`): in a scratch data directory,
each run's `changes.jsonl`, the label set and watchlist its `correlate.json` names, and the
registry records of its `correlate-snapshot.json` (with their blobs) were copied; Stage 1 ran
offline (REPLAY, served only from that seed) and its intel findings were compared with those in
the run's live `correlate.jsonl`, version by version.

| Runs | Versions | Identical | Different |
|---|---|---|---|
| the 3 most recent (`172133Z`, `182208Z`, `192213Z`) | 17,176 | 17,176 | 0 |
| all 16 finished runs of 2026-12-17 | 86,119 | 86,119 | 0 |

The 16 runs hold 957 intel findings: `githead-dropped` 875, `dependency.missing` 27,
`revived-with-new-dependency` 24, `fresh-foreign` 12, `name-embeds-popular` 11,
`dependency.known-malware` 7, `known-malware.self` 1, so every moved rule was compared on
versions it fires on. Stage 1 planned and looked up exactly the declared names the live Stage 4
did; its counts equal the live ones in the 12 runs where Stage 4 looked up no undeclared name.
In the other 4 Stage 4 had also looked up 1-3 undeclared names (the difference in `looked_up`
and `found`); in 2 of those (`083833Z`, `114133Z`) one name was declared by one version
and loaded undeclared by another, the case `test_a_name_both_stages_need_is_asked_once` covers
(Stage 4 now reuses Stage 1's answer for it).

What REPLAY can't show: live, Stage 1 asks the registry ~30-50 minutes earlier in the tick than
Stage 4 did, so a dependency published in between (a payload registered right after its
wrapper) is now `missing` where Stage 4 would have found it, and the other way round.

## Consequences

- The intel findings exist before Stage 2, so the funnel's gate 1 (W5) can pass on them.
- A Stage 1 outage of the registry now fails lookups for the whole tick before Stage 2 starts;
  they are not evaluated (INFO) as before, and the daily summary counts them.
- Rolling back to code from before this change: a run written by this code that is still
  pending (no `correlate.jsonl`) would be finished by the old Stage 4, which runs the intel
  rules again: the findings would be duplicated in that run. Rerun such runs from Stage 1 (or
  give them up) before a rollback.
