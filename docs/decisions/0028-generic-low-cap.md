# 0028: The LOW cap covers only the generic Stage 2 regexes

**Date:** 2026-12-17
**Status:** Accepted (the owner's step 3 brief, item W2: "fix the defect that LOW findings alone
can never report").
**Revises:** the LOW cap of Stage 4 version 7 (2026-10-30, devlog "Second precision pass";
[0010](0010-stage4-correlation-and-repo-comparison.md) describes the score).
**Code:** `core/scoring.py` (`GENERIC_LOW`, `GENERIC_LOW_CAP`, `combine`, `score`; moved
there with `REPORT_SEVERITY`, `REPORT_SCORE`, `WEAK_ALONE` and `_severe`, which
`stages/correlate.py` re-exports), `reporting/report.py` (`score_rule`). Stage 4
`STAGE_VERSION` 29.

## Context

Stage 4 reports a version when a finding is MEDIUM or above, or when its score reaches
`REPORT_SCORE` (6). Since stage version 7 the rules whose findings are all LOW together added at
most 3 to the score. The cap was aimed at Stage 2's generic regexes: a large release matches
most of them at once (process-exec, network, dynamic-code, env-harvest, npm-publish,
sensitive-path; many in CHANGELOGs and tests), and such LOW-only versions were 165 of the 1,078
unreviewed live-queue versions still reported on 2026-10-30.

But the cap covered every LOW-only rule, so LOW findings alone could never reach 6. The shape
of an account takeover is a set of LOW metadata signals: an unfamiliar publisher
(`npm.publisher.unfamiliar`), an added maintainer (`npm.maintainer.added`), a revived package
(`npm.dormant-revived`), a dropped `gitHead` (`npm.provenance.githead-dropped`, weight 2) and
an added dependency (`npm.dependency.added`). Together they sum to 6, and under the cap they
scored 3. Only a MEDIUM could report them.

## Decision

Only the seven generic Stage 2 regexes share the cap:

```python
GENERIC_LOW = {
    "static.process-exec",
    "static.network",
    "static.dynamic-code",
    "static.env-harvest",
    "static.npm-publish",
    "static.sensitive-path",
    "static.encoded-blob",
}
GENERIC_LOW_CAP = 3.0
# score = sum(weights of rules with a finding above LOW)
#       + min(sum(LOW-only rules in GENERIC_LOW), 3) + sum(other LOW-only rules)
```

Each rule still counts once, at its largest weight, and INFO still counts nothing. A generic
rule with a finding above LOW counts in full, as before. Nothing else changes: no rule, weight,
severity, `WEAK_ALONE` or `REPORT_SCORE`.

The new score is never lower than the old one, and it is the same when no rule outside
`GENERIC_LOW` is LOW-only (a hypothesis property in `tests/core/test_scoring.py`). So the change
only adds reports.

Reports name the cap when it applied (`score_rule`). A `report.json` written under the old cap,
whose score the generic cap doesn't explain, keeps the old wording.

## Measured

A read-only replay of the 13 finished live runs of 2026-12-17 (`20261217T051806Z` to
`20261217T162111Z`: 68,943 versions). Every `correlate.jsonl` line was decided again from its
stored findings with `decide()`. The old score reproduces all 389 stored decisions (0
mismatches). Scripts and output: `/srv/kitsunox/scratch-step3/w2/`,
`/srv/kitsunox/notes/step3/w2-replay.json`.

**389 → 408 reports: 19 added, 0 removed.** All 19 are updates, and they scored 3 before. 10
are prereleases, 8 of them from one `@mastra` feature-branch burst:

| Run | Version | Previous | Score |
|---|---|---|---|
| 051806Z | `rfe-mcp@0.4.0` | 0.0.1 | 3 → 7 |
| 063633Z | `cloudmersive-virus-api-client@1.5.0` | 1.4.0 | 3 → 8 |
| 093933Z | `baori@0.1.1` | 0.0.1 | 3 → 6 |
| 093933Z | `sceneview-web@4.80.0` | 4.79.0 | 3 → 6 |
| 104033Z | `@steeriohq/studio@0.6.0` | 0.5.0 | 3 → 7 |
| 104033Z | `bitbucket-cloud-mcp-server@2.1.0` | 2.0.0 | 3 → 7 |
| 114133Z | `@grafana/ui-mcp@0.1.0` | 0.0.1 | 3 → 6 |
| 124233Z | `@optimizely/cms-cli@3.2.0-beta.0` | 3.1.0 | 3 → 6 |
| 134333Z | `@rorix/standards@0.2.0` | 0.1.0 | 3 → 6 |
| 144433Z | `@applicaster/zapplicaster-cli@16.0.2` | 16.0.2-rc.0 | 3 → 7 |
| 154533Z | `@mastra/deployer@0.0.0-feature-source-control-rewrite-branch-20261217153726` | a 2025 feature build | 3 → 8 |
| 154533Z | `@mastra/mcp@0.0.0-feature-…` | a 2025 feature build | 3 → 8 |
| 154533Z | `@mastra/memory@0.0.0-feature-…` | a 2025 feature build | 3 → 6 |
| 154533Z | `@mastra/schema-compat@0.0.0-feature-…` | a 2025 feature build | 3 → 7 |
| 154533Z | `@mastra/voice-cloudflare@0.0.0-feature-…` | a 2025 feature build | 3 → 6 |
| 154533Z | `@mastra/voice-openai-realtime@0.0.0-feature-…` | a 2025 feature build | 3 → 6 |
| 154533Z | `@spark-sdk/server-framework@2.0.0-RC1` | 1.0.2 | 3 → 7 |
| 154533Z | `create-mastra@0.0.0-feature-…` | a 2025 feature build | 3 → 7 |
| 162111Z | `@mastra/mcp-docs-server@0.0.0-feature-…` | a 2025 feature build | 3 → 8 |

The LOW rules they carry (versions out of 19): `npm.dependency.added` 16,
`code.capability-gained` 15, `npm.publisher.unfamiliar` 13, `npm.maintainer.added` 10,
`npm.dormant-revived` 9, `npm.provenance.githead-dropped` 7; and generic regexes, which still
add at most 3. None is reviewed yet. The `@mastra` burst has the takeover shape, though it
looks like an ordinary feature-branch build: a dormant prerelease line, revived by a publisher
new to it. Such bursts are the cost of reporting the shape at all.

The replay doesn't run the follow-on pass again, so a follow-on of a newly reported release
isn't counted.

## Rejected

- **No cap** (every LOW counts in full): 475 reports on the same runs, **+86**, mostly the
  generic regexes of large releases: the noise the cap was made for.
- **A generic cap of 2 or 1:** 404 and 395 reports on the same runs. On 2026-10-30 a cap of 2
  on *every* LOW-only rule lost **93 more `vm-day1` malicious samples** for 2 benign (devlog,
  "Rejected after measuring"): a `WEAK_ALONE` MEDIUM (3) needs 3 LOW points to reach 6. A cap
  of 1 can only lose more. A cap below 3 on the generic rules alone has not been run on
  `vm-day1`; it would undo the "weak MEDIUM plus three generic LOWs" path that those samples
  used.

## Consequences

- 19 more reports per 12.05 feed-hours (about 38 a day): 32.3 → 33.9 reports a feed-hour,
  within the step's budget of 34.5.
- Stage 4 `STAGE_VERSION` 29. `kitsunox rescore` applies it to earlier runs.
- The step 3 funnel's gates (W3 on) are to use the same `score` for their `signal` bar, so
  the gates and the report decision agree on what a LOW sum is worth.

## Addendum (2026-12-19, step 4 W14): the LOW-only path, built as a switch

**Status:** decision 0028 stays switched on, as the owner asked in step 3. Owner question 2 of
step 4 asks whether to switch to one of two alternatives, built and measured here.
**Code:** `core/scoring.py` (`LOW_ONLY_MODE`, `LOW_ONLY_MODES`, `ACCOUNT_RULES`,
`K2_ACCOUNT_SIGNALS`, `caps_every_low`; `score` and `combine` take a `mode`),
`evaluation/redecide.py` and `eval redecide --low-only-mode`, `reporting/report.py`
(`score_rule` names the 0028 cap only when the 0028 formula explains the score). No stage
version changes: the mode switched on is unchanged.

**The modes.** One constant, `LOW_ONLY_MODE`:

- `"0028"` (on): only the generic Stage 2 regexes share the cap of 3.
- `"J"`: every LOW-only rule shares it, as stage versions 7-28 did. LOW findings alone never
  report a version.
- `"K2"`: as `"J"`, unless at least two account rules fired (`ACCOUNT_RULES`:
  `npm.publisher.unfamiliar`, `npm.maintainer.added`, `npm.dormant-revived`,
  `npm.provenance.githead-dropped`, `npm.publish-method.downgrade`; any finding above INFO,
  so a MEDIUM downgrade counts too), when it is `"0028"`. The takeover shape above still
  reports; a LOW sum without two account signals doesn't.

A hypothesis property holds `J <= mode <= 0028` for every mode, so either alternative only
takes reports away. `score` is also gate 1's and the funnel's signal bar (`GATE_SCORE`), so a
switch moves the gates with Stage 4.

**`npm.publisher.unfamiliar` v3 first** (the cheaper fix the design chose instead of J): no
finding when the release was published by trusted publishing with provenance. 13 of the 14
reports carrying the rule in the 24-run window were `GitHub Actions` through trusted
publishing ([stages/triage.md](../stages/triage.md)).

**Measured** (the 24-run window re-decided on top of W13's 201 releases; the offline replay of
the four step-3 runs against W13's; DataDog `baseline-1217` re-decided from step 3's `full`
dump with W11/W12's cuts, `--remove npm.install-download:unchanged --remove
npm.install-persistence:unchanged`):

| | 24 runs: releases (a day) | removed (packages) | replay M1 / M2 a day | DataDog lost beyond W11/W12 | of them OSV-labelled |
|---|---|---|---|---|---|
| W13 (before W14) | 201 (207.5) | - | 184.8 / 155 | - | - |
| v3, `"0028"` (shipped) | 190 (196.1) | -11 (11) | 178.8 / 149 | 0 | 0 |
| v3, `"J"` | 149 (153.8) | -52 (39) | 178.8 / 149 | 4 (tune: `esoftplay` x4) | 0 |
| v3, `"K2"` | 168 (173.4) | -33 (31) | 178.8 / 149 | 4 (tune: the same `esoftplay` x4) | 0 |

- On top of v3 as shipped: **J -41, K2 -22** (190 -> 149 and 168). Without v3, J removes the
  same 52 releases and K2 22 (the brief expected about -45 and about -22). With v3, K2's 33
  are v3's 11, K2's own 22 (3 in both) and 3 whose second account signal was the CI
  publisher that v3 no longer counts (`rfe-mcp@0.4.0`, `usabl@0.3.0-rc.1`,
  `@hewntools/cli@0.4.16`).
- None of the 52 releases J removes carries an OSV label (newest label set,
  `20261218T213033Z`).
- The four replayed runs hold one LOW-only report (`byrote@0.2.1`, score 6 with
  `GitHub Actions` as the unfamiliar publisher); v3 removes it, so J and K2 change no report
  there. Both move the shadow gates: on 81 (J) and 63 (K2) of the 16,187 versions the score
  or a gate code changes (J: 1 gate-1 drop and 6 gate-3 drops in enforce mode; K2: 6 gate-3
  drops), none of them reported.
- DataDog: J and K2 alone drop nothing; on top of W11/W12's cuts they drop the same 4
  `esoftplay` follow-on releases on the tuning half (0 held-out, 0 OSV-labelled), whose score
  after cut A rests on non-generic LOW findings. Gate 1 re-run on every sample's Stage 1
  findings under each mode (and with v3) loses no sample. Removing
  `npm.publisher.unfamiliar` everywhere (an upper bound for v3) drops 0 samples.

**Not switched.** The owner decides. J undoes what 0028 was for (the takeover shape can't report
on LOW signals); K2 keeps that shape and costs about half of J's cut.

## Addendum 2026-12-23: Ultrareview of #7 (a rule's LOW path that can hide a call, `static.exfil-endpoint` v14)

No decision note covers `static.exfil-endpoint`'s LOW paths; this one says what LOW means for a
report (weight 1, adding to the score uncapped, never reporting alone), so the choice of
severity for a narrowed cut is recorded here.

Finding 3 of the ultrareview of #7: W13h (v12) made a known exfiltration URL in an escaped
template LOW (the text of a script the package writes out), and the step 4 review fixes (v13)
kept it HIGH only when a few written shapes tied the template to `eval`, `Function`, `vm`, a
child process or a written file that is loaded. 20 of 34 other ways of running the text
(`(0, eval)(…)`, a template returned by a function, `node -e` with the text quoted, a file
written to `path.join(…)` and run, a template over 20,000 characters, …) stayed LOW, which
cannot report a version on its own: a cut that could quietly hide the call.

**Decision.** v14 keeps the LOW only in a file with nothing that runs code it is handed
(`_can_run`, searched outside the template's own text); v13's ties, widened, stay HIGH; any
other file that can run code makes the match **MEDIUM, weight 3**, through a new
`RegexRule.capped` (its own `MAX_MATCHES_PER_RULE`, as `lowered` has). MEDIUM rather than
HIGH: it reports the version alone (`REPORT_SEVERITY`; the rule is not `WEAK_ALONE`), so the
recall the owner asked for is kept, while a precise tie from text to sink, which a regular
expression can't follow through returned values, objects and built paths, isn't claimed. The
live case the cut was made for (`@eggysh/cli` and `@eggysh/core` 0.0.1) stays LOW in an offline
replay. Not measured on the 24-run window or DataDog: v14 only raises v13's LOW, so it adds
reports and cannot lose one. Details: [stages/static.md](../stages/static.md#exfil-endpoint-v14-escaped-templates-in-a-file-that-can-run-code-ultrareview-of-7-2026-12-23).

## Addendum 2026-12-23: Ultrareview of #7, re-review (`static.exfil-endpoint` v15)

The re-review of the v14 fix found its promise ("LOW only where nothing in the file can run
code it is handed") broken by common ways of running a string: `Reflect.construct(Function,
[s])`, `Function.apply`, the `AsyncFunction` constructor reached through `.constructor`,
`(() => {}).constructor(s)`, `globalThis[k](s)` and `import("data:text/javascript," + s)`
left an escaped-template exfiltration URL at LOW, weight 1, which cannot report alone.
**v15** adds them to `_CAN_RUN`, so such a file is MEDIUM, weight 3, as v14 decided for any
file that can run code; HIGH still needs a tie from the template to the sink. What only names
`Function` or a constructor (`Function.prototype`, `instanceof Function`,
`getPrototypeOf(o).constructor.name`) stays out, so a bundle that merely mentions them keeps
the LOW. Not measured: v15 only raises LOW to MEDIUM. Details:
[stages/static.md](../stages/static.md#exfil-endpoint-v14-escaped-templates-in-a-file-that-can-run-code-ultrareview-of-7-2026-12-23).
