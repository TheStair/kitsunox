# 0030: Funnel gates and the audit sample (shadow mode, then enforce mode)

**Date:** 2026-12-17
**Status:** Accepted for shadow mode (the owner's step 3 brief, item W5: "Shadow funnel: gates
computed and logged, audit drawn, nothing dropped"). Enforce mode is built and tested (W9,
[below](#enforce-mode-w9)) but not deployed: the deployment stays `--funnel shadow` until the
owner switches, after 48-72 h of shadow data.
**Code:** `stages/funnel.py` (the gates from W3, plus `CodeFacts`/`code_facts`,
`CodeDiff`/`code_diff`, `gate2_diff`, `audited`, `recorded`, `stage4_exit`, `report_via`,
`gates_fingerprint`, `GATES_VERSION`, `MAX_AUDIT_COMPARISONS`, `TEST_SALT`),
`stages/triage.py` (`gated`), `stages/intel.py`, `stages/static.py`, `stages/ast.py`,
`stages/correlate.py` (`_funnel_plan`, `compare_outcome`, the `funnel` block, `STAGE_VERSION`
31), `stages/gitdeps.py` (`planned`), `stages/review.py`, `core/models.py` (`StageDecision.via`,
`compare`, `would_compare`), `core/run.py` (`DataDir.audit_salt`), `core/scoring.py`
(`at_least`, moved from `stages/triage.py` so the funnel needn't import a stage),
`reporting/report.py` (`ReportEntry.via`), `collect.py`, `cli.py`, `deploy.py`. Enforce mode
(W9): `triage.batch_audited`, `ast.analyse_batch(mode)`, `correlate._enforce_plan`,
`dropped_decision`, `appended`, `RunVersions.analysed`/`line`, `gitdeps.wants`,
`collect._before_funnel`, `collect.run_funnel`.

## Context

Every triaged version reaches Stage 4 today, and Stages 2 and 3 read every version Stage 1
routes. Step 3 narrows that with gates between the stages (the plan's funnel), but a gate that
drops a version can lose a report, so the gates first run in **shadow mode**: each stage
computes and records its gate and the audit draw, Stage 4 records what enforce mode would have
done with each version, and nothing is dropped. The shadow week's numbers decide whether, and
how, enforce mode is switched on (W9-W10).

## Decision

### The gates and their codes

A code is `<gate>:<pass|drop|exit>:<code>[:<stratum>]`, written and parsed only by
`stages/funnel.py` (`GateDecision.encode`/`parse`). The **signal** is
`signal(findings)`: any finding at MEDIUM or above (`WEAK_ALONE` rules included) or a score of
at least `GATE_SCORE` = 4. Within a gate the first match wins.

| Gate | Where | Pass | Drop / exit |
|---|---|---|---|
| g1 | `triage_run`, after the intel, before `triage.jsonl` and the batches | `signal`; Stage 1's route (`watched`, `new`, `hook`, `grown`, `size-unknown`, `small`; `young` since step 4 W22, [addendum](#addendum-step-4-w22-the-young-route)); `intel-incomplete`; `batch-sibling` | `no-signal:low`, `no-signal:clean` |
| g2 | Stage 2, per version against its `change.previous` | `signal`; `install-code` (install sources, hook commands in the tarball or the registry, or gyp commands; stratum `unchanged` when they equal the previous release's; since step 4 W10, gates version 2, `funnel.install_fingerprint`, which a partial read whose install code was kept has too); `no-base`; `manifest-entry`; `code-changed` | `no-code-change:low`, `no-code-change:clean`; exit `no-files:{size-cap,fetch-failed,transient,no-artifact}` |
| g3 | Stage 3's decision | `signal` (raw Stages 1-3 findings), `lookup` (`npm.undeclared-package`) | `no-finding`, `below-gate:low` |
| g4 | Stage 4's entry | `gates`, `git-dependency`, `follow-on`, `audit` | the stopping gate's code |

Gate 1: the versions of a package with a passing version that don't pass on their own are
`g1:pass:batch-sibling` (Stage 2 reads a package's versions together; the batches don't
change). Gate 2 compares each version with its own previous release, not the batch's base,
reusing the trees Stage 2 already reads: each tree's `CodeFacts` (runnable index, hashed
install sources, hook and gyp commands, tarball entry points) is worked out once and shared
with `LoadedFiles`; only a small `CodeDiff` per version is kept until its findings are known.
Gate 3 reads the raw findings (no `explained()`), so it never drops what Stage 4's
explanations might keep. Stage 4's entry (`stage4_entry`): `gates` when no gate dropped the
version, else `git-dependency` when the run's git-dependency plan reads one of its GitHub
dependencies within today's caps (`SourceDependencyLookup.planned`), else `audit` when every
drop on the way was drawn; a version only the follow-on pass re-correlates is `follow-on`. A
version none of these let in gets the code of the gate that stops it (`stage4_exit`): each
version has exactly one Stage 4 entry or exit.

### The decision record

| Stage | `forwarded` | `flagged` | `code`, `score`, `audit` |
|---|---|---|---|
| 1 | gate 1 passed (siblings: reason `batch sibling`) | the metadata rules' MEDIUM (unchanged) | gate 1's |
| 2 | gate 2 passed | Stage 2's own MEDIUM | gate 2's |
| 3 | gate 3 passed | Stage 3's own MEDIUM | gate 3's |
| 4 | reported (unchanged) | reported | `g4:pass:<entered>` or the stopping gate's; Stage 4's score |

Reasons are unchanged, except a version gate 1 routes beyond Stage 1's routes (`signal:
<rules>`, `signal: score N`, `intel-incomplete`). Stage 4 also records `entered`, `via`
(reported versions: `funnel` for gates and git dependencies, `follow-on`, `audit` for any other
and for a follow-on whose earlier release was itself only `via` audit; since the step 3 review,
`follow-on` for an audited version whose report rests on the follow-on, and `audit` in shadow
mode for a report that rests on a repository comparison enforce wouldn't make), `compare` (`ok`,
`none:<reason>`, `over-budget`, `network`, for the versions `wants_repo` picks) and
`would_compare` (entered through the gates with a signal, or one of the run's first
`MAX_AUDIT_COMPARISONS` = 10 audited versions). `ReportedRelease` (`follow-on.jsonl`) and
`ReportEntry` (`report.json`) carry `via`. `wants_repo` and `plan_comparisons` are unchanged.

### The audit sample

Enforce mode will carry a dropped version on when its keyed draw is below its stratum's rate π
(`AUDIT_RATES`: g1 `low` 0.05, `clean` 0.005; g2 `low` 0.05, `clean` 0.01; g3 `low` 0.05,
`no-finding` 0.01). The draw is `u = HMAC-SHA256(salt, "<ecosystem>:<name>@<version>")` read as
a number in [0, 1) (`audit_draw`): deterministic per version and deployment, unpredictable to a
publisher without the salt, no randomness and no clock. A drop whose `u < π` records `audit =
π`; any other drop leaves `audit` out, and its π is the stratum's rate in the run's gates
fingerprint (`correlate.json`, `funnel.gates.audit_rates`), so every drop's π and draw outcome
can be read from the run. The weight of an audited version in an estimate is 1/π.

**The salt** is `data/state/audit-salt`: 32 random bytes (`secrets.token_bytes`), mode 0640,
made by the first stage run that needs it (`DataDir.audit_salt`: written to a temporary file,
synced and linked into place, so two writers can't replace each other's and a reader never sees
a partial one). It is never replaced: a damaged one (wrong length) stops the stage with an
error, since a new salt would change every draw. It is not a secret like `.env`'s keys, but it
is never logged: `correlate.json` records its SHA-256 only. Tests and stages called without a
data directory use `TEST_SALT`, fixed and public.

### Shadow mode

`collect`, `run` and `schedule system` take `--funnel shadow|enforce`, default `shadow`
(`schedule system` writes the mode into the unit). In shadow mode:

- **Nothing is dropped and no finding changes.** Stage 2 reads gate 1's survivors: Stage 1's
  routes as before, plus the few versions a signal from the intel or the score, or an
  incomplete lookup, now routes (measured below). Stage 3 reads every version Stage 2 wrote,
  and Stage 4 every triaged version, as before.
- **`correlate.json` gains `funnel`:** `version`, `mode`, `entered` by value, `exits` by gate
  and code, `would_audit` by gate and stratum, `would_compare`, `compare` by outcome,
  `reports_via`, `timings` (seconds of each stage `collect` ran in this call; Stage 4 up to
  writing `correlate.json`) and the `gates` fingerprint (`version`, `gate_score`,
  `audit_rates`, `salt_sha256`, `mode`). The counts are over the final lines.
- `kitsunox correlate` on its own records no timings for the earlier stages and has no
  `--funnel` option (it is always shadow; so are `kitsunox triage` and `kitsunox ast`).

### Enforce mode (W9)

`--funnel enforce` drops what the gates drop, except the drops an audit draw carries on
(`StageDecision.audit` set: `u < π` at that gate). Stage by stage:

- **Stage 1** (`triage_run(mode="enforce")`): `triage.jsonl` is the same as in shadow mode.
  `batches.jsonl` holds gate 1's survivors and their siblings as before, plus the audited
  gate-1 drops (`triage.batch_audited`), in batches of their own (one per package; a package
  with a passing version has no drops, only siblings), in package order with the others. Stage 2
  fetches each version and its previous release, as for any batch.
- **Stage 2** reads `batches.jsonl` as before and records gate 2.
- **Stage 3** (`ast.analyse_batch(mode="enforce")`) analyses a version only when nothing has
  stopped it (`funnel.stage4_exit` is None: every gate passed, or each drop was drawn). Any
  other version passes through into `ast.jsonl` as it came, with no Stage 3 decision (the
  ledger's `s3` = `unread`). Its files are still loaded when a later version of the batch diffs
  against it.
- **Stage 4** (`correlate_run(mode="enforce")`, `_enforce_plan`): one indexing pass over
  `RunVersions(triage, ast)` gives each version its entry (`stage4_entry`) or the code that
  stops it, its pre-Stage-4 score, and what the plans need. The **work set** is the versions
  with an `entered` value. The git-dependency plan comes first, over the versions that want
  one (`SourceDependencyLookup.wants`), funnel versions before audits; a planned one lets a
  stopped version in as `git-dependency`. The dependency lookups' plan, the lookups, the
  repository comparisons and `correlate()` then run on the work set only, audits planned last
  in each (dependency lookups, git dependencies, comparisons), so an audit never takes a funnel
  version's place under a cap. Every other line is written through as text: its
  `triage.jsonl` line unparsed (or, for a version Stages 2-3 read, its `ast.jsonl` version),
  with one appended decision (`correlate.dropped_decision`): `stage=correlate`,
  `forwarded=False`, `flagged=False`, `code` = the stopping gate's, `score` = the pre-Stage-4
  score, `reason="score X; dropped at gN: <code>"` (`exited at g2: no-files:<stratum>` for an
  exit). `correlate.jsonl` keeps one line per triaged version, so the ledger, `report.py`, the
  viewer and the follow-on index need no new reader. Nothing holds a run-sized list of lines:
  the index keeps per version its entry, exit code (one string per distinct code), score (8
  bytes) and one byte for where it came from; a run's other lists (the follow-on pass's places)
  are what shadow mode keeps too.
- **Repository comparisons:** the versions that entered through the gates with a signal
  (`would_compare`), flagged first (`StageDecision.is_flagged` on any stage), then by
  pre-Stage-4 score (highest first), then in triage order; then the first
  `MAX_AUDIT_COMPARISONS` (10) audited versions in triage order; at most
  `MAX_REPO_COMPARISONS` (2,000) in all, the rest `over-budget`. The GitHub-repository check
  is unchanged (`compare` `none:no-github-repository`). Unflagged watched-package updates are
  no longer compared, nor are `git-dependency`, `lookup`-only (no signal) or follow-on
  entries.
- **Follow-on pass:** over every line, as in shadow mode. A dropped follower whose previous
  release is reported with payload evidence is checked (its tarball fetched if needed) and
  correlated with the findings it has plus `ctx.follow_on`; it enters as `follow-on`, and a
  chain started by a `via=audit` report carries `via=audit`. The pass takes back the line it
  replaces (the dropped one) from the `funnel` counts.
- **`correlate.json`:** `funnel.mode` (and `funnel.gates.mode`) is `enforce`; the counts are
  over the final lines, as in shadow mode. `STAGE_VERSION` stays 31: shadow output is
  unchanged, and the mode is recorded beside it.

**Resume and catch-up.** A pending run (Stage 4 not finished) whose Stage 1 decisions have no
gate code was written before the funnel: `_resume_from` redoes it from Stage 1
(`collect._before_funnel`, reading the first line of `triage.jsonl`), so a run never continues
under mixed semantics, whatever the mode. A run's stages take the mode of the call that runs
them: a tick resuming an enforce run under `shadow` (or the other way round) finishes it under
the new mode. Both mixes are safe (Stage 3 and 4 only read more, or less, of what Stages 1-2
wrote), but the owner should switch modes between ticks with no pending run. A re-score keeps
the mode the run's Stage 4 recorded (`collect.run_funnel`).

**Known limit.** Stage 4's undeclared-dependency plan (`NpmDependencyLookup.plan`, shared with
Stage 1 in `stages/intel.py`) recounts the declared names it sees against the shared cap, so it
leaves the undeclared lookups what Stage 1 left. In enforce mode it sees only the work set, so
the declared names of dropped versions are not counted and the undeclared lookups may use more
of the cap than in shadow mode (at most the cap itself; undeclared names are few). The plan also
takes updates before new packages within what it is given, so an audited update's undeclared
name can be planned before a funnel new package's. Both need a change to that plan (tiers, or
Stage 1's recorded count) and are left for the owner.

**Measured** (`/srv/kitsunox/notes/step3/w9-enforce-replay.json`): Stage 4 of this code on a
scratch copy of run `20261217T212233Z-npm` (4,449 versions, written before the funnel), with
gates 1 and 3 recomputed on its recorded findings, gate 2 taken as passing (Stages 2-3 not
rerun) and no lookups: shadow and enforce report the same 36 versions; enforce's work set is
107 versions (62 through the gates, 45 audits: 1.4% and 2.4% of triaged); every one of the
4,449 lines is written; peak RSS 80 MB against shadow's 136 MB. Enforce has not run on a live
tick with real gate-2 decisions: the shadow ticks measure those (W11).

## Measured

Gate 1 replayed offline (`/srv/kitsunox/notes/step3/w5-gate1.json`): Stage 1 of this code on
copies of the 16 runs of 2026-12-17, seeded from W4's recorded lookups, against W4's own
`triage.jsonl` (Stage 1 without the gate).

| Versions | Findings identical | `flagged` identical | W4 forwarded | Gate 1 passed | W4-forwarded versions gate 1 dropped |
|---|---|---|---|---|---|
| 86,119 | 86,119 | 86,119 | 46,319 | 47,138 | 0 |

Gate 1's codes: `watched` 20,337, `small` 11,842, `new` 7,135, `grown` 5,092, `hook` 1,769,
`batch-sibling` 790, `signal` 164, `size-unknown` 9; drops `no-signal:clean` 37,287,
`no-signal:low` 1,694. The 790 siblings were in the batches before (Stage 2 read them; their
Stage 1 `forwarded` was False, now True). Only 29 versions are new to Stage 2, all routed by a
signal (an intel finding, or LOW findings scoring 4), in 29 new batches (32,765 → 32,794). No
version passed as `intel-incomplete` (the replay serves every lookup). With the scratch salt,
307 of the 38,981 drops would be audited (220 `clean`, 87 `low`; the rates expect about 186 and 85).

Not measured here: gates 2 and 3, Stage 4's entries and the would-lose list need Stages 2-4,
which this check didn't run on the live runs (it would fetch hundreds of GB of tarballs); the
shadow ticks after deployment measure them (W6). The extra cost of gate 2 (one runnable index
and install-source hash per tree Stage 2 already holds) and of Stage 4's extra pass over the run
(`_funnel_plan`) wasn't measured on a live-size run either; the tests show neither changes
output.

## Contract changes

- `StageDecision` gains `via`, `compare` and `would_compare` (Stage 4 only), beyond W3's
  fields; `ReportedRelease` and `ReportEntry` gain `via`; `FollowOn` gains `previous_via`. All
  are left out on disk when unset.
- Stage 1's `forwarded` is gate 1 (siblings and signals included); Stages 2-3's `forwarded` is
  their gate, no longer the same as `flagged`. Readers that mean "flagged" already call
  `is_flagged()` (W3). The ledger's `s1_forwarded` counted siblings as forwarded until W6
  rewrote the ledger (W6: Stage 1's route only; siblings are `batch_sibling`).
- `correlate.json` gains `funnel`, whose `timings` differ between re-runs: `correlate.json` (and
  `report.json`'s `correlation`, which copies it) is no longer byte-identical on a re-run.
  Everything else is.
- `SourceDependencyLookup` gains `planned(candidate)` (W5) and `wants(candidate)` (W9).
- The systemd unit's `ExecStart` gains `--funnel shadow` (deployed with `install.sh`).
- Enforce mode (W9), when switched on: Stage 4's input is the work set (gate survivors, git
  dependencies, audits, follow-ons) instead of every triaged version; Stage 3's input is gate 2's
  survivors and the audited drops; Stage 2's input gains the audited gate-1 drops; a version
  Stage 4 doesn't work on gets one written-through decision. The stages' entry points
  (`triage_run`, `run_triage_stage`, `analyse_batch`, `ast_run`, `record_ast`,
  `run_code_stage`) gain the mode.

## Rollback

Code from before this change cannot read its outputs: `Record` forbids unknown fields, so
`713efc7` (and anything up to `3d9999a`, before W3) fails on the funnel fields of
`triage.jsonl`, `static.jsonl`, `ast.jsonl`, `correlate.jsonl`, `follow-on.jsonl` and
`report.json`. W3-W4 code (`cf4a9d9`, `4a89f53`) reads W3's fields but not `via`, `compare`
or `would_compare`. Before a rollback, rerun from Stage 1 with the old code, or give up, every
pending run this code wrote; reports and follow-on indexes it wrote stay unreadable to the old
code (rebuilds of those reports fail). A rollback to code before W4 must also mind W4's note:
old code finishing a pending run whose Stage 1 ran the intel duplicates the intel findings
([0029](0029-intel-in-stage-1.md#consequences)). The salt file is harmless to old code.

W6 (the ledger and live evaluation) adds its own: a ledger is written once and kept for good,
and code before W6 cannot read a ledger W6 wrote (its header's `population`, `gates` and
`funnel_cost`, its rows' funnel fields), nor a daily sample file W6 wrote (it always has
`frame`). After a rollback past W6, `live eval`, `live sample` and the label hold
(`hold_requests`) fail on every such file until it is moved aside and rewritten by the old code
(`kitsunox live ledger` drops the funnel fields; a moved sample day is drawn again). The old
code reads a live report W6 wrote as no report (`hold_requests` then holds no labelled version
from it until the next `live eval` rewrites it), so run `live eval` before the next prune.

W10 (capture and holds) adds the label hold's `audit` reason, which code before it can't read:
see the rollback note of [0024's W10 addendum](0024-capture-dropped-tarballs.md) (rewrite
`hold.json` without its `audit` entries first, or the next prune holds nothing).

## Consequences

- Every version of a shadow run says how enforce mode would treat it, and `via=audit` lists the
  reports enforce mode would keep only by chance: the would-lose list W6 reads.
- On 2026-12-17's 16 runs, 29 more versions reach Stage 2 (and so Stage 3), each with a signal;
  the rest of the tick reads what it read before.
- Resuming a run whose Stage 1 ran before this change: since W9 it is redone from Stage 1
  (see Enforce mode); a finished one keeps its outputs (no codes: every version entered
  Stage 4, as it did).
- Enforce mode's report set is a subset of shadow mode's on the same run, equal when no
  dropped version's full analysis reports (`tests/stages/test_enforce.py`,
  `tests/test_collect.py`). Its losses are what shadow mode's `via=audit` lists (less the
  audited versions, which enforce still reports), plus any report that rests only on a
  repository comparison enforce no longer makes (an unflagged watched update, or an entry
  without a signal); the 13 measured runs had no report resting on a repository rule alone.

## Addendum (step 4 W22): the young route

**Context.** On step 3's DataDog evaluation gate 1 dropped 173 of the 581 missed samples
(`g1:no-signal`): Stage 2 never read them. 169 of the 173 are updates without an install hook
that grew by less than 64 KiB and are not small; 172 of them were published by the account
that published the release before. Neither the gap since the previous release (142 of 173
within a day, but so are two thirds of all live drops) nor the publisher separates them. The
package's age does: 75 of the 173 are releases of packages first published at most 7 days
before (owner question 5 of the step 4 plan; default on).

**Decision.** Stage 1 gets a seventh route, after the six of decision 0008
([triage.md](../stages/triage.md), reason 7): an update published at most `YOUNG_DAYS` = 7
days (inclusive) after its package's first release is read. Its reason is `young package:
first release N days before`, its gate-1 code `g1:pass:young` (tried after `small`, before
`intel-incomplete`), and `GATES_VERSION` goes from 2 to 3, so the `gates` fingerprint in
`correlate.json` changes.

- **Where the first release comes from.** The packument Stage 0 already fetched for the
  package, as recorded in the run's `snapshot.json`: its earliest `time` entry for a version,
  also one taken down since (`Packument.first_release`). The registry writes these times; a
  publisher can't make a package look older. Stage 1 reads the body from the blob store
  (`triage.RecordedFirstReleases`): disk only, no new request, and the `Change` record (Stage
  0's output) is unchanged, so `ingest replay` stays byte-identical on every run.
- **Only where it can change the answer.** The packument is read only for an update no other
  route takes whose previous release is at most 7 days older (the first release is no later
  than the previous release). On run `20261218T042534Z` that is 1,348 packages, about 4 s.
- **Unknown is not young.** A package with no recorded packument (gone with a 404, or a body
  retention pruned after 3 days) is not routed by this reason; `triage.json` counts the
  lookups and the unknown ones by cause (`young`). On the live tick the packument is always
  there (Stage 0 just fetched it). A re-score of a run older than the packument lifetime
  loses the route, and its `triage.json` says so.
- **Evaluation.** The DataDog predictors take the first release from the packument in each
  sample's zip (`package_info`, `StaticRules.first_release`); live samples from their run's
  Stage 0 snapshot when the data directory still holds it. `funnel replay` reads the run's.
  The old `stage1` predictor (`evaluation/metrics.Triage`) has no lookup and leaves reason 7
  out.

**Measured.**

Notes and scripts: `/srv/kitsunox/notes/step4/w22.md`.

| Measure | Brief | Measured | |
|---|---|---|---|
| Gate-1 drops read, one copied run (`20261218T042534Z`, offline replay) | about 14% | 234 of 1,648 (14.2%), 5,520 a day | met |
| The same, four step-3 runs (4.03 feed-hours, ws-w22 against ws-w21c) | about 14%, ~5,400 a day | 871 of 7,007 (12.4%), 5,190 a day | met |
| DataDog gate-1 misses the route passes (step 3's 173) | >= 70 | 75 (tune 33, held 42; aggregates only, held-out look 5, not one of the three) | met |
| Tick minutes per feed-hour, uncontended | <= 45 | about 42 (estimate, below; corrected in review) | met narrowly, not measured in a tick |

- **Cost of the reads.** The tick never fetched these tarballs (gate 1 dropped them), so the
  offline replay refuses most of them (refused requests 1,551 -> 2,602 on the four runs). On
  `042534Z` the 234 versions and their bases were fetched from the registry into scratch and
  Stages 2 and 3 run on them with a cold cache: 287 MB downloaded (13 s on 8 threads; about
  6.8 GB a day), 124 CPU-seconds of analysis (about 2.0 CPU-minutes per feed-hour). Stage 1's
  packument reads add about 7 s a run (triage 0.09 -> 0.20 minutes per feed-hour). With step
  3's 27.2 minutes per feed-hour and W6's estimated +3.2, that is about 32.6, under 45. The
  plan expected 4-5 minutes a tick.
- **Correction (step 4 review).** 32.6 used step 3's Stage 3 cost. Stage 3 has grown since:
  cold, 10.43 minutes per feed-hour at W13 (extractor v12) and 20.05 at W21 (+9.6; W5's
  extractor change alone cost +13% of parse time, W20 and W21 the rest), and W23's link keys
  add about 0.23. The estimate is about **42 minutes per feed-hour**, still under the 45 cap
  but close to it: the next Stage 3 cost increase needs a measured tick before it ships.
- **Reports.** None of the 234 passed gate 3 (187 no finding, 47 LOW below the gate; 24 over
  the 16 MB cap): 0 items added on that run. On the four runs the replay's M1 and M2 are
  unchanged (27 releases, 22 items), but there it reads only the young versions the tick
  happened to capture (at most 1 MiB).
- **DataDog tuning half.** `eval run --predictor full` on the 33 tuning-half gate-1 misses the
  route now passes: 17 reported (15 of 25 OSV-labelled), all from Stages 2-4 on files never
  read before. An upper bound: npm no longer serves 29 of their previous releases, so every
  file counted as new. Benign samples: 46 of 1,306 (of 1,000 updates) are routed by it.

**Contract.** Gate 1 has a new pass code and Stage 1 a new input (the run's Stage 0
snapshot, read only). The ledger's `s1` route gains `young`. No record type changes.

**Rollback.** Code before W22 can't parse `g1:pass:young` (`GateDecision.parse` raises), so it
fails wherever it reads the gate codes of a run W22 triaged (Stage 4's entries, the ledger,
the live evaluation), and on ledgers whose `s1` is `young`. Before a rollback, rerun such pending runs from
Stage 1 with the old code; finished runs and ledgers this code wrote stay unreadable to the
old code until they are pruned or rewritten (`kitsunox live ledger`).

## Addendum (2026-12-23, Ultrareview of #7): `via` audit is two things in shadow mode

`via` stays what enforce mode would do, unchanged. In shadow mode `via` audit is both a
report enforce reaches only by an audit draw (`entered` audit) and one it would not make at
all (the gates drop the version and no draw carries it on, or the report rests on a
comparison enforce wouldn't make). The counts now tell them apart with
`funnel.report_count(via, entered, mode)`: draws stay counted apart; shadow-mode gate losses
count in M1 and M2 and are listed as losses. See [0036's addendum of the same
date](0036-review-item-unit.md#addendum-2026-12-23-ultrareview-of-7-shadow-mode-gate-losses-are-counted).

## Addendum (2026-12-24, fix loop F1): a version the analysis failed on passes

`GATES_VERSION` 7. An exception from one package's content in a rule or a reading (decision
0038) is that version's `<stage>.unanalysed` finding, MEDIUM: gate 2 and gate 3 pass it on
signal, like any MEDIUM. Gate 2's own reading of a version (`_facts`, the code diff) is
guarded too: on a failure the version has no code facts and no diff, so it can't count as
`install-code:unchanged`, and its `static.unanalysed` finding passes it. Also: install
fingerprint v5 (decision 0035 addendum).
