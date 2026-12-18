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
