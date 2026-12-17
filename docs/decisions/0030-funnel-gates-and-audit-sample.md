# 0030: Funnel gates and the audit sample (shadow mode)

**Date:** 2026-12-17
**Status:** Accepted for shadow mode (the owner's step 3 brief, item W5: "Shadow funnel: gates
computed and logged, audit drawn, nothing dropped"). Enforce mode (W9) is not built: `--funnel
enforce` is refused.
**Code:** `stages/funnel.py` (the gates from W3, plus `CodeFacts`/`code_facts`,
`CodeDiff`/`code_diff`, `gate2_diff`, `audited`, `recorded`, `stage4_exit`, `report_via`,
`gates_fingerprint`, `GATES_VERSION`, `MAX_AUDIT_COMPARISONS`, `TEST_SALT`),
`stages/triage.py` (`gated`), `stages/intel.py`, `stages/static.py`, `stages/ast.py`,
`stages/correlate.py` (`_funnel_plan`, `compare_outcome`, the `funnel` block, `STAGE_VERSION`
31), `stages/gitdeps.py` (`planned`), `stages/review.py`, `core/models.py` (`StageDecision.via`,
`compare`, `would_compare`), `core/run.py` (`DataDir.audit_salt`), `core/scoring.py`
(`at_least`, moved from `stages/triage.py` so the funnel needn't import a stage),
`reporting/report.py` (`ReportEntry.via`), `collect.py`, `cli.py`, `deploy.py`.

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
| g1 | `triage_run`, after the intel, before `triage.jsonl` and the batches | `signal`; Stage 1's route (`watched`, `new`, `hook`, `grown`, `size-unknown`, `small`); `intel-incomplete`; `batch-sibling` | `no-signal:low`, `no-signal:clean` |
| g2 | Stage 2, per version against its `change.previous` | `signal`; `install-code` (stratum `unchanged` when it equals the previous release's); `no-base`; `manifest-entry`; `code-changed` | `no-code-change:low`, `no-code-change:clean`; exit `no-files:{size-cap,fetch-failed,transient,no-artifact}` |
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
and for a follow-on whose earlier release was itself only `via` audit), `compare` (`ok`,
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

`collect`, `run` and `schedule system` take `--funnel shadow|enforce`, default `shadow`; only
`shadow` is accepted until W9 (`schedule system` writes `--funnel shadow` into the unit).
In shadow mode:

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
  `--funnel` option (it is always shadow).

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
- `SourceDependencyLookup` gains `planned(candidate)`.
- The systemd unit's `ExecStart` gains `--funnel shadow` (deployed with `install.sh`).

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

## Consequences

- Every version of a shadow run says how enforce mode would treat it, and `via=audit` lists the
  reports enforce mode would keep only by chance: the would-lose list W6 reads.
- On 2026-12-17's 16 runs, 29 more versions reach Stage 2 (and so Stage 3), each with a signal;
  the rest of the tick reads what it read before.
- Resuming a run whose Stage 1 ran before this change: no codes, so every version enters
  Stage 4 as `gates` (the safe reading); W9 settles how enforce mode resumes such runs.
