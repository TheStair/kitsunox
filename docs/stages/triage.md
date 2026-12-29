# Stage 1: Metadata triage

> **Status:** implemented 2026-10-27 (`stages/triage.py`, `ecosystems/npm/rules/metadata.py`).
> Evaluated on real benign traffic and DataDog malware samples; numbers below. Since step 3 W4
> (2026-12-17, [decision 0029](../decisions/0029-intel-in-stage-1.md)) Stage 1 also runs the
> intel rules after the metadata rules ([Intel](#intel-decision-0029), `stages/intel.py`).

## Purpose

Look at every change from Stage 0 using only metadata (the manifests and publish info of the new
and previous versions) and decide which changes go on to the tarball stages. It costs nothing
beyond Stage 0's fetches: a full day (109,497 changes) triages in 44 s. Then add what outside
data says about the change ([Intel](#intel-decision-0029)): OSV malware records, provenance,
and the registry records of the dependencies it adds.

## Usage

```sh
uv run kitsunox triage <run_id>                          # writes triage.jsonl, batches.jsonl, triage.json,
                                                         # triage-snapshot.json (takes the lock; fetches)
uv run kitsunox eval run <dataset> --predictor stage1-rules   # rules only
uv run kitsunox eval run <dataset> --predictor stage1         # full forward policy (what reaches Stage 2)
```

## Contract

- **Input:** `Change`, and the packuments Stage 0 recorded (`snapshot.json`; reason 7 only).
  **Output:** `Candidate` (findings + a `StageDecision`).
- **Rules** implement `core.rules.Rule`: `evaluate(change, ctx) -> findings`. `RuleContext`
  carries `as_of` and nothing else; rules never read the clock, network or environment. Each
  finding records the rule id and version. `triage()` is a pure function of the change,
  `as_of` and the lookups reasons 7 and 8 read (step 4 W22, M1). The intel rules after it are not (see [Intel](#intel-decision-0029)), so Stage 1 as a
  whole is no longer a pure function of `changes.jsonl` and `as_of` since decision 0029.
- **In a tick** it runs in a process of its own, ended after 2 hours without a dependency lookup or a piece of a download ([decision 0053](../decisions/0053-stages-in-their-own-processes.md), [ingest.md](ingest.md#in-a-tick-a-process-of-its-own)).
- **Forward policy** (the reason is recorded, first match wins):
  1. `rules: ...`: any finding is MEDIUM or above. The change is *flagged*: Stage 1 alone would
     report it.
  2. `watched package`.
  3. `new package`: no previous version.
  4. `install hook` (2026-10-30): the release has a `preinstall`, `install` or `postinstall`,
     so Stage 3 can compare the files the hook runs with the previous version's
     (`npm.install-script-changed`). A hook's command can stay word for word the same while the
     file it runs changes. First VM day: 2,251 of 101,232 updates (2.2%) had a hook, 1,440 of
     them not forwarded before.
  5. `unpacked size grew by N bytes`: declared `dist.unpackedSize` grew by at least 64 KiB
     (`MIN_GROWTH_BYTES`), or `unpacked size unknown` (6 of 110k updates).
  6. `small update` (2026-11-08): the update declares at most 64 KiB (`SMALL_UPDATE_BYTES`),
     whatever changed. A payload in a small package doesn't grow it by 64 KiB
     (`@atedone/workspace-context` added its shell start-up persistence in 2.3 KiB). About
     16,200 versions and 0.14 GB of tarballs a day (≤ 0.5 GB with bases); on a 1/10 sample of
     4 days, 2 of 6,436 were reported, both look benign (~5 a day). Numbers:
     [prefreeze-recall](../proposals/prefreeze-recall.md#3-small-updates-to-stage-2).
  7. `young package: first release N days before` (step 4 W22, owner question 5, default on;
     [decision 0030, W22 addendum](../decisions/0030-funnel-gates-and-audit-sample.md#addendum-step-4-w22-the-young-route)):
     an update published at most `YOUNG_DAYS` = 7 days after its package's first release
     (`triage.young_age`, inclusive). When the package was first released is the registry's
     `time` record (the earliest version time, also of a version taken down since;
     `Packument.first_release`): the publisher can't set it. `triage_run` reads it from the
     packument Stage 0 recorded for the package (`RecordedFirstReleases` over the run's
     `snapshot.json` and the blob store: disk only, no request). An update whose previous
     release is already more than 7 days older needs no lookup (the first release is no later
     than it). A package with no recorded packument (a 404, a body pruned after 3 days) is
     not routed by this reason; `triage.json` counts the lookups (`young`). Gate 1 code
     `g1:pass:young`.
  8. The **known routes** (step 4 M1, [decision 0042](../decisions/0042-known-routes.md),
     `stages/known.KnownRoutes`): an update (never a new package or a registry placeholder)
     of a package something already known speaks against, the first that applies:

     | Gate 1 code | Reason | Reads when | Measured a day (ledgers 12-17..27) |
     |---|---|---|---|
     | `labelled` | `labelled package: <ids>` | the package has an OSV `MAL-` record published by `as_of` (any record, any age: this also reads what `npm.known-malware.self` no longer counts past `PROJECTION_DAYS`) | 410 versions, 46 labelled of 4,988 (`ionic-insta-api-wrapper` x22, `@divineubg/divine`) |
     | `labelled-name` | `near a labelled name: <name> (<ids>)` | a scoped `@s/n` when another scope's `@t/n` has an all-versions record and the scopes are kin (`kin`) | 0.2 (`@zervonexx/baileys`) |
     | `labelled-account` | `labelled account: <account> published <name> (<ids>)` | the publisher (not trusted publishing, not npm) published a package with an all-versions record, by the link store's `publisher` keys | 20 (`kurosaki-baileys`, `social-dl`) |
     | `reported` | `reported package: <version> in run <run>` | a run of the last `KNOWN_DAYS` = 14 days reported a release of the package (its `report/report.json`) | 110 |

     The routes read; only the rules report. Together about 527 more versions a day (~0.9% of
     Stage 2's reads). The label set is the intel's (`run_labels`); `triage.json` records what
     they had and took (`known`). Without a label set, reports or link store the matching
     route is off.

  Reasons 3, 5, 6, 7 and 8 route code; 3 and 5 were added on 2026-10-27 (the "hybrid" policy): they don't flag anything,
  they send code that has no metadata signal to Stage 2. LOW findings are kept for scoring
  (Stage 4) but don't forward on their own. See [static.md](static.md#routing-what-stage-2-reads)
  for the numbers behind the routing.
- **Handoff to Stage 2: `PackageBatch`** (`runs/<id>/batches.jsonl`). There is one batch per
  package per run. It holds every version of that package in the run, oldest first, plus the
  base (the earliest version's previous version). Unflagged sibling versions are included too.
- **Dropped versions** (no batch holds them) are not read, but since 2026-12-17 `collect`
  captures the tarball of each one that declares at most 1 MiB unpacked (up to 16 MiB within a budget), as data, after
  Stage 2 ([0024](../decisions/0024-capture-dropped-tarballs.md)): a late label can then still
  be read.

## Intel (decision 0029)

Since step 3 W4 ([decision 0029](../decisions/0029-intel-in-stage-1.md)), `triage_run` runs
`stages/intel.py` on the triaged candidates before it forms the batches and writes anything. It
runs seven of the npm correlation rules, which need only the change, Stage 1's own findings and
outside data, in the order they had in Stage 4, with their code, ids and versions unchanged, and
one new rule (`npm.known-malware.previous`, [decision 0049](../decisions/0049-channel-redirect-after-labelled.md)):

| Rule | Reads |
|---|---|
| `npm.provenance.githead-dropped` | the two versions' `gitHead`; Stage 1's `npm.publish-method.downgrade` |
| `npm.dependency.known-malware` | the OSV label set synced by `as_of` |
| `npm.known-malware.self` | the same label set |
| `npm.combination.revived-with-new-dependency` | Stage 1's `npm.dormant-revived` and `npm.dependency.added` |
| `npm.dependency.fresh-foreign` | the registry records of added dependencies |
| `npm.dependency.missing` | the same records (a 404; since v5 also only registry placeholders, unpublished, or no version in the range) |
| `npm.dependency.name-embeds-popular` | the run's watchlist (and a record when looked up) |
| `npm.known-malware.previous` | the same label set, the watchlist and how the release was published. After the rules have run, it is counted once per package and for at most 5 packages a run; `triage.json` records the rest (`known_previous`) |

The rules are described in [correlate.md](correlate.md#rules), and the lookups (which names,
updates first, 1,000 names a started day and 40 a package, retry passes and the outage guard,
a failed lookup "not evaluated", never "missing") in
[correlate.md, Dependency lookups](correlate.md#dependency-lookups). They run through the Stage 4
contract (`evaluate_candidate` with a `CorrelationContext` holding `as_of`, the label set, the
watchlist and the lookups; no repository comparison, follow-on or git dependencies).

- **Outputs:** the findings join each `Candidate`'s findings (after the metadata rules'), so
  `triage.jsonl`, `batches.jsonl` and every later stage carry them. `triage.json` records the
  label set, the watchlist, the intel rules' fingerprint and the lookup counts
  (`dependency_lookups`); the lookups' requests are in `triage-snapshot.json` (one of the stage
  snapshots retention keeps by class). Both are written before `triage.jsonl`. Stage 4 copies
  `triage.json` into `correlate.json` as `intel`.
- **Routing:** since gate 1 (step 3 W5, [below](#gate-1-decision-0030)) an intel finding at
  MEDIUM or above routes the version to Stage 2. `flagged` stays the metadata rules' alone.
  (In W4 the decision was still the metadata rules' only, and such a version reached Stage 4
  without its files read.)
- **Re-score:** `rescore_run` seeds the lookups with the run's `triage-snapshot.json`; a run
  from before decision 0029 with the registry records of its `correlate-snapshot.json`
  (`registry_records`). A pending run from before it whose Stage 4 hasn't run is resumed from
  Stage 1 (`collect._resume_from`), never at Stage 3 or 4, which would lose the intel findings.
- **Measured** (acceptance, decision 0029): offline, from each run's recorded lookups, Stage 1's
  intel findings equal those of the live Stage 4 on all 86,119 versions of the 16 runs of
  2026-12-17 (957 intel findings, every moved rule among them).

## Link store (step 4 W23)

After the intel rules, Stage 1 writes every triaged release to the link store
(`data/links.sqlite`, [decision 0037](../decisions/0037-campaign-links.md); `record_links`):
package, version, publish time, the run and when it was first seen, whether the package is
new-like (here: a first release; Stage 4 marks the reported updates of young packages), and
its account keys (`ecosystems/npm/links.py`, `account_keys`): the publisher unless the release
came through trusted publishing, and the `_npmUser` and maintainer e-mail addresses,
normalised (`normalise_email`: lower case, `+tag` dropped, Gmail dots dropped and
`googlemail.com` folded into `gmail.com`; no-reply, OIDC and `npmjs.com` addresses and npm's
own accounts dropped). Nothing in Stage 1's output changes. `triage.json` `links` counts the
releases written, or names the store's `error` (a store that can't be written loses the run's
keys, never the stage). Stage 4 reads the store ([correlate](correlate.md#campaign-links-campaign-stage-version-32)).

## Gate 1 (decision 0030)

Since step 3 W5 ([decision 0030](../decisions/0030-funnel-gates-and-audit-sample.md)),
`triage_run` puts gate 1 (`stages/funnel.gate1`) on Stage 1's decision after the intel, before
the batches are formed and anything is written (`triage.gated`):

- **The bar first:** `signal` over the metadata and intel findings (any finding at MEDIUM or
  above, or a score of at least `GATE_SCORE` = 4), code `g1:pass:signal`. Then the route the
  forward policy above recorded (`watched`, `new`, `hook`, `grown`, `size-unknown`, `small`,
  decision 0008; `young`, step 4 W22; `labelled`, `labelled-name`, `labelled-account`,
  `reported`, step 4 M1, decision 0042), then `intel-incomplete` (a dependency lookup still failed, or was
  over the caps: never read as clean, decision 0009). Anything else drops:
  `g1:drop:no-signal:low` (a LOW finding) or `:clean`.
- **The decision:** `forwarded` is the gate's, `code` its code, `score` the score it saw, and on
  a drop `audit` the rate enforce mode would audit it at, when the version's keyed draw is
  below it. `flagged` stays the metadata rules'. A version gate 1 passes beyond its route (a
  signal from the intel or from LOW findings, an incomplete lookup) has the reason
  `signal: <rules>`, `signal: score N` or `intel-incomplete`; the others keep their reason.
- **Batch siblings:** every other version of a package with a passing version is coded
  `g1:pass:batch-sibling`, `forwarded`, reason `batch sibling`: Stage 2 reads it with its
  batch, as before. The batches hold the same versions as without the gate.
- **Shadow mode drops nothing:** the versions gate 1 drops are the ones Stage 1 never routed
  before (they still reach Stage 4, as before); the only change to Stage 2's input is the few
  versions the intel's signal, a score of 4 or an incomplete lookup now route.
- **Enforce mode** (W9, `--funnel enforce`): `triage.jsonl` is the same; `batches.jsonl` also
  holds the gate-1 drops an audit draw carries on (`audit` set; `triage.batch_audited`), one
  batch per package, each version diffed against its own previous release, so the audit can
  measure what gate 1 loses.
- **Measured** on the 16 runs of 2026-12-17 (replayed offline from W4's lookups,
  `/srv/kitsunox/notes/step3/w5-gate1.json`): see the decision note.

## Bursty packages and the Stage 2 contract

Some packages publish dozens of versions a day (`@bike4mind/cli`: 233 on 2026-10-27).
Analysing only the newest version would let an attacker publish a malicious version and revert
it within the burst: a newest-vs-base diff shows nothing, but anyone who installed in between
got the payload. So the contract for Stage 2 is:

1. Analyse every **distinct file content** that appears in any version of the batch but not in
   the base, **once**, and attribute each finding to the first version that contained it.
2. Cache analysis results by **(content SHA-256, rule versions)** across runs. Analysis is a
   pure function of the content, so the cache is deterministic, and a file seen in any earlier
   version costs nothing.

Measured on the first 24h run:

| Unit of Stage 2 work | Count/day |
|---|---|
| Forwarded versions | 15,043 |
| Package batches if batched daily | 5,634 |
| Package batches at the hourly collection cadence (simulated by publish hour) | ~11,800 (median 1 version, p99 5, max 23) |

Hourly batching alone saves only about 20%, because bursts spread across hours. The real saving
is expected from the content cache (2.), which makes cost track the new code being published
rather than the number of versions. It can only be measured once Stage 2 downloads tarballs.

## Rules

Rates are from 2026-10-27. Benign is all 109,873 non-placeholder changes from the first runs.
Malicious is the 1,870 DataDog *first* malicious releases (see below).

| Rule | Sev. | Fires on benign | Recall, shape A | Recall, shape B | Caught by this rule only (A / B) |
|---|---|---|---|---|---|
| `npm.install-hook` (v2): `preinstall`/`install`/`postinstall` added or changed (new package: present). A command that changed only its own version string (`@pulumi/*`: `... resource command 1.3.0`; 39 of 52 changed commands on the first VM day) isn't changed: Stage 3 diffs what it runs | HIGH (new pkg: MEDIUM) | 0.04% A, 1.03% B | 64.2% | 56.0% | 494 / 404 |
| `npm.publish-method.downgrade` (v7): previous release had trusted publishing or provenance, this one has neither. With a co-signal (another Stage 1 rule below fires: install hook, non-registry or added dependency, maintainer added (since v7 only when an added maintainer publishes the release), unfamiliar publisher, suspicious version; a dropped `gitHead` is none since v5; an added dependency alone is none when the previous release came from token CI by the same account, v6): HIGH when watched, MEDIUM weight 3 otherwise. Without: one step lower, MEDIUM weight 3 when watched, LOW weight 1 otherwise. A MEDIUM downgrade reports only beside other signals (`correlate.WEAK_ALONE`). LOW, weight 1, on a prerelease, which npm installs only when asked for (v3) | HIGH / MEDIUM / LOW | 0.18% | 15.4% | n/a | 107 / n/a |
| `npm.dependency.non-registry` (v10): new dependency from git/URL/GitHub shorthand/`file:`; not for a protocol npm can't fetch (v3); LOW, weight 1, for a local path and for SheetJS's own CDN, `https://cdn.sheetjs.com/` (v4), and for uWebSockets.js's GitHub repository at a tag or branch (v10, owner); LOW, weight 1, on an update whose previous release already took this dependency from the same account, or names that GitHub account as its repository, unless the new reference is a commit id or pull-request ref (v5); LOW, weight 1, for the registry's own tarball of another package in the dependent's npm scope (v6); LOW, weight 1, for a spec npm reads as a local path (`@scope/name@1.0.0`, `./x`: v7); LOW, weight 1, on an update whose previous release took this dependency from the same account *and* names that GitHub account as its repository, also for a commit (v8) | MEDIUM | 0.05% A, 0.30% B | 7.3% | 1.8% | 44 / 12 |
| `npm.version.suspicious` (v6): major ≥ 90, CalVer exempt (v2), a major that is a date (`YYYYMM`, `YYYYMMDD`) exempt (v3), a year major with a 0 or month-day minor and a `YYMM` major exempt (v4), a release that declares another package at its own major exempt (v5); LOW, weight 1, when published by trusted publishing or with a provenance attestation (v6) | MEDIUM | 0.01% A, 0.21% B | 0% | 12.2% | 0 / 6 |
| `npm.publisher.unfamiliar` (v4): publisher not a previous maintainer (v2: LOW); nothing when the release was published by trusted publishing *with* a provenance attestation (v3, step 4 W14: moving to CI through OIDC is the opposite of a takeover) from the repository the previous release declared (v4, step 4 review: the registry ties the provenance's source repository to the declared `repository`, so a takeover that sets up trusted publishing from the attacker's own repository still fires) | LOW | 2.57% | 7.5% | n/a | 10 / n/a |
| `npm.dependency.added` | LOW | | | | |
| `npm.maintainer.added` | LOW | | | | |
| `npm.dormant-revived`: more than 365 days since the previous release | LOW | | | | |

`npm.dependency.non-registry` v2 (2026-10-30): the registry's own tarball URL for the same
package (`https://registry.npmjs.org/<name>/-/<file>.tgz`) is the registry, and a local path
(`file:`, `link:`) is LOW, weight 1, since it fetches nothing. Its `vm-day1` malicious samples
all used `github:` (71) or `http(s):` (17) URLs; on the live queue the two cases were 22
reports (`@feedmepos/mf-connect` pins registry tarballs; `@atairo/qixi` shipped
`file:../../frontend/...`). pnpm's `catalog:` left unrewritten is a registry spec, like
`workspace:`: it fails to install and fetches nothing (`postflareai`).

`npm.publish-method.downgrade` v4 and `npm.dependency.non-registry` v3 (2026-11-08,
[proposal](../proposals/stage1-precision.md)). Measured on the 87 live runs with Stage 4
output (2026-10-28T22:18Z to 2026-11-03T04:57Z, 473,108 distinct versions; every reported
version has a verdict) and on `vm-day1`:

- **Downgrade.** It fired on 787 live versions and was the only reason for reporting 89 (88
  benign, 1 inconclusive; 27 were one `@knapsack/*` release, a maintainer publishing by hand).
  All 149 malicious `vm-day1` samples it fires on have a co-signal (42 an install hook added or
  changed, 107 a new dependency) and none has `gitHead`. Requiring a co-signal leaves 15 of the
  89; no malicious sample, live or `vm-day1`, is lost. The rule's only unique catch in the eval,
  `axios@1.14.1`, keeps MEDIUM through its new dependency. The rule now evaluates its co-signal
  rules itself (`DOWNGRADE_COSIGNALS`) and names them in the explanation. **Known gap:** a
  stolen token used for a code-only release that keeps `gitHead` is no longer reported by the
  downgrade alone; Stages 2-3 must see its code.
- **Non-registry.** A protocol npm can't fetch (anything but `git`, `git+ssh`, `git+http(s)`,
  `git+file`, `ssh`, `http(s)`, `github`, `gitlab`, `bitbucket`, `gist`, `file`, `link`) fails
  the install and downloads nothing, like `workspace:`: Backstage's `backstage:^` was 6 benign
  reports (`@ai-crew-suite/*`). The rule still carries 4 live malicious versions alone
  (`dependencykfeg`, `claims-acct-unlock`, `claims-ac1`), so it stays MEDIUM. A dependency on the
  package's own repository still fires: the `@opensearch-project/opensearch` and `@antv/*`
  attacks pulled their payload from a commit there.

`npm.version.suspicious` v3 (2026-11-08): a major that is itself a date, `YYYYMM` or
`YYYYMMDD` with a real month and day and a year from 1990 to the year after `as_of`
(`202610.31.30847`, `20261028.0.0`), is not a dependency-confusion number. In the 4-day run
`20261107T163310Z-npm`, 314 of 1,438 reported versions were `@haybarn/*` new packages
(`query-farm`) with such versions, reported by this rule alone; with v3 that run reports 316
fewer (2 more: `@tmlmobilidade/go-utils-offer`, an `@ohos-ports` prerelease), and the 87 runs
above 4 fewer (all benign verdicts: `@nstarkman/figpress*`, `@leadfund/lead-mcp`, `coolbot`).
No DataDog sample and none of the 53,389 versions the OSV set (`20261108T151126Z`) lists
explicitly as malware has a calendar-shaped major; its 6- and 8-digit majors are `999999`,
`99999999`, `200000`, `100000` and `999991`, none a date.

`npm.version.suspicious` v4 and `npm.dependency.non-registry` v4 (2026-11-08,
[proposal round 2](../proposals/precision-round2.md), F5 and F6b), measured with the
implemented rules on the reviewed live reports (every latest verdict with rank > 0, re-decided
with the other stored findings, as in round 1):

- **Calendar versions** (`calendar_version`): a year-like major (1990 to the year after
  `as_of`) whose minor is a real month-day `MDD`/`MMDD` (`2026.706.0`, `2026.1107.0`) or is 0
  in `as_of`'s own year (`2026.0.1` in 2026), and a `YYMM` major (`2611.5.1`: 20 ≤ YY ≤ the
  next year's, a real month). **Narrower than the proposal**, which exempted a minor of 0 in
  any year: checked against the OSV set (`20261108T151126Z`, 53,389 malware versions), that
  shape exempts 15 of them, dependency-confusion probes such as `2000.0.0`, `2000.0.1`,
  `1999.0.1`, `2001.0.0` and `amazonui@2026.0.1` (published 2025). As implemented, with each
  record's publication year as `as_of`, it exempts none; the month-day and `YYMM` shapes
  exempt none either. The narrowing keeps 3 of the 4 live benign `YYYY.0` reports exempt
  (`spain-holidays@2027.0.0`, published in 2026, stays reported). The remaining reports are
  researchers' `99.x` placeholders. A `YYMM` major is at most 2712 today, far below the `9999`
  and up that confusion attacks use. Live: 46 fewer reports among the proposal's 3,032
  reported versions (47 simulated, less `spain-holidays`), all benign, one package each
  (`@4fu/arbor-*`, `@burdenoff/*`, `@runstructure/*`, `@beehexa/*`); 68 among all 3,211 with a
  verdict on 2026-11-08, all benign. `vm-day1`: the 6 malicious samples at risk (reported
  only if this rule is MEDIUM) are all still reported by `pipeline+4`.
- **SheetJS's CDN.** SheetJS left the npm registry and publishes `xlsx` only on
  `https://cdn.sheetjs.com/` (`xlsx-0.20.3/xlsx-0.20.3.tgz`). A spec under that exact origin is
  LOW, weight 1 (`VENDOR_REGISTRIES`, one literal; `https://cdn.sheetjs.com.evil.example/` is
  not it). 50 fewer reports on the 3,032 (11 packages), 53 on the 3,211 (13), all benign; the
  15 `vm-day1` malicious samples at risk through this rule are all still reported. Other hosts
  (`pkg.pr.new` previews, vendors' own CDNs) are each an owner decision; a dependency on the
  package's own GitHub repository still fires (F6a, rejected again: it loses
  `@opensearch-project/opensearch` 3.7.0 and 3.8.0).

`npm.dependency.non-registry` v5 (2026-11-10, [round 4 C](../proposals/precision-round4-C.md)
N1): on an update, a non-registry dependency the *previous* release vouches for is LOW, weight
1, with a note (`trusted_move`, `dependency_source`):

- **Same account as before.** The previous release took the same dependency (by name) from
  the same account: host and owner (a GitHub/GitLab owner, a bucket, a URL's first path
  segment; GitHub's `codeload`, `raw` and archive URLs count as `github.com`). A tag bumped
  from `#v20.67.0` to `#v20.71.0` (`@activeledger/*`), the next GitHub release asset
  (`signetai`), the next codeload tag (`@method-ai-hq/sdk`).
- **The previous release's repository.** The dependency comes from the GitHub account the
  previous release's `repository` names (`@aimuzov/*` on `aimuzov/infra-mcp-kit#v3.4.1`,
  `@bitfinex/*` on `bitfinexcom/*`). Only the previous release's value counts: whoever
  publishes this release also writes its `repository`.
- **Never for a reference a fork could plant.** A commit id (7 to 64 hex digits) or a pull or
  merge-request ref stays MEDIUM: GitHub serves a commit pushed to any fork through the parent
  repository's URLs, and every fork's pull request gets `refs/pull/N/head` there. That is how
  every git-dependency attack on `vm-day1` pulled its payload
  (`github:opensearch-project/opensearch-js#d446803f…`, `github:antvis/G2#1916faa3…`,
  `github:tanstack/router#79ac49ee…`). A tag, a branch or a release asset can only be created
  with write access to that account's repository. Another account than before, a dependency
  that came from the registry before, a new dependency name (`dependencykfeg@25.1.3` reuses
  25.0.3's URL under a new name) and every new package keep MEDIUM.

Live, real code on all 3,716 verdicted versions: 59 fewer reports, all benign; no positive's
non-registry finding changes. `vm-day1`: none of the malicious samples the rule fires on is
lost (the proposal, section 5). **Recall risk:** an attacker holding both the npm token and
write access to the repository can push a tag there (its code is then in that repository).

`npm.dependency.non-registry` v6 (2026-11-10, [round 5 K](../proposals/precision-round5-K.md)
N2): the registry's own tarball URL of *another* package in the dependent's npm scope is LOW,
weight 1, with a note (`@atharva-again/pi-coding-agent` takes `@earendil-works/pi-ai` from
`https://registry.npmjs.org/@atharva-again/pi-ai/-/pi-ai-1.3.0.tgz`). It is what
`npm:@atharva-again/pi-ai@1.3.0` installs, and that is a registry spec and no finding: npm
fetches the tarball from the registry (takedowns apply), only the scope's owner can publish
into the scope, and the package is a release in the feed that Stages 1-3 read. A tarball of a
package in another scope, or of an unscoped one, keeps MEDIUM (Stage 4's dependency lookups
don't follow URLs, so the alias rules would not see it). Live: 2 benign reports fewer, no
positive changes; no `vm-day1` sample uses a registry tarball URL.

`npm.publish-method.downgrade` v5 (2026-11-10, [round 6 N](../proposals/precision-round6-N.md)
D1): a dropped `gitHead` is no longer a co-signal for a watched package. Given a downgrade it
doesn't separate (round 5 G1: 34 of the 149 malicious `vm-day1` downgrades drop it, 23%,
against 81 of 273 live benign verdicts with a downgrade, 30%), and all 149 have a co-signal of
their own (an install hook or a new dependency). A watched release that only drops `gitHead`
is now one step lower, MEDIUM weight 3 (weak alone); the finding still names the missing
commit. Live, real code: 9 benign reports fewer (`@daytona/*` and `@daytonaio/*` 0.231.0 x6,
`claude-mem@15.8.2`, `@adea-ai/themes@0.11.6`, `@react-native-kakao/user@3.2.0`), no positive
changes; no `vm-day1` sample changes. **Recall risk** (v4's known gap, now for watched
packages too): a stolen token used for a code-only release needs Stages 2-3 to see its code.

`npm.publish-method.downgrade` v6 (2026-11-10, round 6 N D2): an added dependency alone is
no co-signal when the previous release had provenance *without* trusted publishing and was
published by the account that publishes this one (`token_ci_by_same_account`): CI published
it with that account's own token (`npm publish --provenance`), so a hand publish by the same
account is the same credential used a second way, not a move off OIDC. One step lower, as
without a co-signal. Live: 13 benign reports fewer (`@volter/editor-*` x2, `@wenathlan/*` x3,
`@oliverames/mcp-server-for-*` x2, `@godown/cli`, `@infernetprotocol/cli`,
`@profullstack/profile`, `moshcode`, `opencode-github-release`, `pi-graphnav`), no positive
changes. On `vm-day1` the 38 worm samples of this shape (`@ctrl/*`, `@squawk/*`, `@nx/*`,
`ngx-toastr`) all add or change an install hook, which still counts, and the 107 whose
co-signal is a new dependency (`axios@1.14.1`, `@mastra/*`) left trusted publishing: none
changes. As for any LOW downgrade, an unwatched such release is no longer flagged, so Stage 2
reads its code only through `code_route` (it grew, it has an install hook, or it is at most
64 KiB): 9 of the 13 lost only LOW Stage 2-3 findings that way. **Recall risk:** a thief with
such a token who only adds a dependency is one step lower here, and a code-only payload in a
large unwatched release needs another Stage 1 signal to be read; the dependency's own Stage 4
findings (fresh-foreign, known malware, non-registry) still apply.

`npm.publish-method.downgrade` v7 (2026-11-11, [round 7 W](../proposals/precision-round7-W.md)
W3): an added maintainer is a co-signal only when an added maintainer publishes the release
(`publisher_was_added`). The co-signals say that what gets installed, or who publishes it,
changed too; a maintainer who joined the list but didn't publish this release changes neither,
and one who did is `npm.publisher.unfamiliar`'s as well (unless they published the previous
release). All 7 live versions with this co-signal are benign; the decisive ones are Expo's
stable releases, published by hand by a listed maintainer after a CI canary of the same
version two months older, while the maintainer list grew (`@expo/plist@0.8.2`,
`install-expo-modules@0.16.1`, `uri-scheme@2.2.1`). Live: 2 benign reports fewer
(`uri-scheme` stays reported: one step lower, MEDIUM weight 3, still reaches the score with its
LOWs), no positive changes. `vm-day1`: the one downgrade sample with this co-signal,
`@ensdomains/ensjs@4.0.3`, keeps its install-hook co-signal (only the finding's text changes);
no Stage 1 finding of any of the 3,444 malicious samples changes severity or weight.
**Recall risk:** a thief who adds a maintainer (for persistence) and publishes as the old
account is one step lower here when nothing else changed; `npm.maintainer.added` still adds
its LOW.

`npm.dependency.non-registry` v10 (2026-11-11, owner, [round 7 W](../proposals/precision-round7-W.md)
Q2): uWebSockets.js's own GitHub repository is a vendor origin, as SheetJS's CDN is (v4): the
project publishes only there, never to npm (`VENDOR_REPOSITORIES`, `vendor_repository`). A
dependency on `uNetworking/uWebSockets.js` (any spec form: `github:`, `git+https:`, bare) at a
tag, branch or the default branch is LOW, weight 1, with the vendor note; at a commit id or
pull-request ref it keeps MEDIUM (a fork's commit is served through the parent repository's
URLs). One literal repository, not a pattern. Live: 3 benign reports fewer
(`@chubbyts/chubbyts-http-uwebsockets@1.0.0`, `@moussejs/core@1.1.0`,
`copious-transitions@0.9.1`), no positive changes; no `vm-day1` malicious sample depends on it.

`npm.dependency.non-registry` v9 (2026-11-11, owner): v8's commit bump is LOW only within the
package's *own* repository, the one the previous release's `repository` names; another
repository of the same account is MEDIUM again (all 28 benign versions v8 had lowered pin a
sibling repository, e.g. `@diffci.com/diffci` -> `DiffCI/core`, so they are reported again).
The owner judged v8's recall risk (a stolen token bumping a pin to any commit of the account)
not worth them.

`npm.dependency.non-registry` v7 and v8 (2026-11-11, [round 6 S](../proposals/precision-round6-S.md)):

- **v7 (S4), a spec npm reads as a local path is LOW, weight 1**, as `file:` is
  (`npm_local_path`). npm-package-arg sends a spec that has a `/`, no protocol and is not a
  GitHub shorthand (`owner/repo` can't start with `@`, `.`, `/` or `~`) to the file system:
  `"esbuild": "@ohos-ports/esbuild@0.25.5-beta.1"` (OpenHarmony's alias syntax,
  `@ohos-ports/modern-js-node-bundle-require@2.32.1`) downloads nothing; the install fails
  unless that directory exists. Live: 1 benign report fewer.
- **v8 (S5), a commit bump in the package's own repository account is LOW, weight 1**
  (`trusted_commit_bump`): on an update, the previous release took the same dependency from
  the same repository (host, account and name, `dependency_repository`; any reference),
  *and* the previous release's `repository` names that GitHub account. v5 kept every commit
  MEDIUM because a fork's commit is served through the parent repository's URLs; here an
  earlier release vouches for both the dependency's repository and the package's own.
  Kept MEDIUM: a new dependency name (the `vm-day1` git-dependency attacks:
  `@antv/setup`, `@opensearch/setup`, `@tanstack/setup` were new in the release), one moved
  to another repository, a dependency that came from the registry before, and a bump whose
  previous release names no repository (`lane-m-snackager-probe@1.0.1`, unwanted,
  `chimz-max/laneh-prepare-probe`). Live: 28 benign reports fewer (`@diffci.com/diffci` ×17,
  `package-registry-manager` ×3, `@blockrun/*` ×3, `trac-peer` ×2,
  `@coda-console/plugin-check`, `slack-axi`, `@miragari/dsh-client-canvas`), no positive
  changes. **Recall risk, measured:** a first version that matched the account only lost
  `vm-day1`'s `@opensearch-project/opensearch@3.8.0` (malicious), whose previous release
  3.7.0 (also malicious) already carried `@opensearch/setup` from
  `opensearch-project/openearch#d446803f`; 3.8.0 moved it to `opensearch-js#d446803f`. The
  repository's name is what keeps it: an attack that reuses its own earlier malicious pin in
  the same repository would get LOW. A follow-on release of an attack, or a token holder
  bumping an existing pin to a fork's commit, is the residual risk; a default-branch check of
  the pinned commit (round 5 K, section 7) would close it after the freeze.

`npm.version.suspicious` v5 (2026-11-12, [round 8 P](../proposals/precision-round8-P.md) P3):
a release that declares another package (a runtime, optional or peer dependency, never itself)
at its own major is exempt (`family_major`): it numbers its versions with a family that uses
that major already. pnpm 11 versions its packages `1100.x` (`@pnpm/error@1100.2.2`); the
OpenHarmony ports of them (`@ohos-ports/fs.hard-link-dir@1100.0.9-beta.1`,
`@ohos-ports/pnpm-worker@1100.4.10-beta.1`) were reported by this rule alone, as was the
`@humanode-hyperlane/*` fork of Hyperlane's SDKs, whose packages declare each other at the
same majors (`@humanode-hyperlane/tron-sdk@1026.0.3` on `@humanode-hyperlane/registry@1026.3.0`). A self-dependency still fires: `@ikeacn/ui@99.9.9` and `slack-sns@100.0.0`
(`vm-day1` malware) declare themselves at `^99.9.9` / `^100.0.0`. Measured: of the 131
`vm-day1` malicious samples the rule fires on, none declares another package at its major
(one, `dep-b@99.1.0`, declares `gql-test-client@^100.99.99`, another major, and still fires);
on the replay set (3,716 verdicted versions) the rule fires on 24, of which 1 is exempt
(`@ohos-ports/pnpm-fs.indexed-pkg-importer`, benign, now unreported) and the 2 positives
(`template-projection-map@99.1.3`, `@gsas/gsas-sdk@99.99.99`) declare no dependency at all.
Live runs on disk (179 runs): main's rule fires on 51 versions, v5 exempts 12, all benign
verdicts, all of them now unreported (`@humanode-hyperlane/*` ×9, `@ohos-ports/*` ×3).
The researchers' `99.x` placeholders with no dependencies (`@geneva-testing/*`,
`@one-thd/*`) still fire.

`npm.version.suspicious` v6 (2026-11-12, [round 9 S](../proposals/precision-round9-S.md) S3):
LOW, weight 1, when the release was published by trusted publishing (OIDC from CI) or carries
a provenance attestation, as `npm.combination.revived-with-new-dependency` v3/v4 already
reads them: the release comes from a public repository's workflow, which a confusion probe
published by hand under a claimed name doesn't have. Of the 131 `vm-day1` malicious samples
the rule fires on, none has either (the 21 that are updates, `baglass@99.99.2` after `1.0.0`
and the like, were published by the researcher's own account with a token). The rest of the
`@humanode-hyperlane/*` fork, whose packages number upstream's version plus 1,000
(`@humanode-hyperlane/utils@1045.2.0` after `30.0.0`) without declaring a sibling at the same
major, is published from GitHub Actions with provenance. Measured: replay set, the rule fires
on 23 versions, v6 lowers 2 (`picard-code@1701.4.0`, `@spear-ai/trino-pulumi-aws@484.0.0-0...`,
both benign, trusted publishing without provenance) and both are now unreported; the 2
positives have neither. Live runs on disk (186 runs): 15 benign versions unreported against
main (`@humanode-hyperlane/*` ×12, `@ai-ecoverse/gcloud-cli@593.0.0-1` and the two above), no
other decision changes. `@humanode-hyperlane/registry@1026.3.0`, published by hand, stays
reported. A confusion attacker who sets up trusted publishing for a name they own is the
residual risk; LOW keeps the number in the score and in front of a reviewer.

`npm.publisher.unfamiliar` started at MEDIUM. It caused about 90% of Stage 1's benign
forwarding (team members often publish without being listed as maintainers) but caught only 10
samples on its own, so v2 makes it LOW.

`npm.publisher.unfamiliar` v3 (step 4 W14, 2026-12-19): no finding when the release was
published by trusted publishing with a provenance attestation (`trusted_ci`:
`trusted_publisher` and `has_provenance`, both the registry's record). Such a release was
built and published by the repository's CI through OIDC, so its publisher is the CI identity
(`GitHub Actions`), which is never a listed maintainer: the rule read every move to CI as a
new publisher. In the 24-run live window (2026-12-17/18) 13 of the 14 reported releases
carrying it were published by `GitHub Actions`; 11 had provenance. Trusted publishing
*without* provenance (`@agentgates/cli`, a private repository) still fires, as the brief
asked. Measured on top of W13: the 24-run window loses **11 releases** (201 → 190, 11
packages: `@mastra/*` feature builds, `@respan/instrumentation-*`, `baori`, `scimverify`, ...,
each a LOW-only score of 6 that the publisher's point made). On the offline replay of the four
step-3 runs the rule fires on 79 versions instead of 282, and one report goes
(`byrote@0.2.1`, score 6 → 5: M1 184.8 → 178.8 a day, M2 155 → 149). DataDog: 6 malicious
samples were published this way (hijacked CI workflows) and none changes outcome; removing the
rule everywhere drops 0 samples. The modes of the LOW-only path measured with it: decision
0028's addendum. **Recall risk:** a hijacked CI
workflow publishes through trusted publishing too; this rule never separated that from an
ordinary move to CI, and its code (Stages 2-3) and the repository comparison are what see it.
The previous release's publisher doesn't matter: a person before and CI now is the move the
exemption is for.

## Evaluation

Dataset `day1`: 1,500 benign samples, re-weighted to the population, plus 3,444 DataDog samples.

| Predictor | Recall A (first release) | Recall B (first release) | Benign pass-through (weighted) |
|---|---|---|---|
| `popularity-only` | 21.8% | 0.0% | 13.9% |
| `stage1-rules` | **80.1%** | **58.2%** | **0.6%** |
| `stage1` (rules + watched) | 85.6% | 58.2% | 14.5% |

**Follow-on releases** are reported separately: a release whose previous version is *also*
malicious (worms such as Shai-Hulud publish several in a row; any later version of a malicious
package). Change-based rules can't see these, because the diff base already contains the attack.
`stage1-rules` catches 2.7% (A) and 21.7% (B) of them. In live operation the first malicious
release is the one that matters. Per compromised package, 767 of 1,002 had at least one flagged
version.

## Fix loop F1 (2026-12-24)

`run_rules` runs each rule under `core.guard` ([decision
0038](../decisions/0038-per-package-guards.md)): an exception from one release's metadata is
its **`metadata.unanalysed`** finding (MEDIUM 3: "Part of the package could not be
analysed", naming the rule and the error), so gate 1 passes the release on signal and the
rest of the run is triaged. A `DiskSpaceError` or a `FetchError` still propagates. A
manifest nested past what a record holds is cut at 128 levels when the snapshot is made
(`Packument.snapshot`, `util.jsonsafe.capped`). Tests: `tests/core/test_guard.py`,
`tests/ecosystems/npm/test_packument.py`.

## Known limits

- **Payloads in normal code are invisible here.** 42% of first-release shape-B samples have no
  install hook and no other metadata signal: the malware runs when the package is imported.
  Stage 2 (static analysis of changed files) has to catch these.
- **Benign labels are provisional** until 30 days after the runs (the first runs are from
  2026-10-27).
- **DataDog bias:** samples come mostly from GuardDog detections, which look for exactly the
  kinds of signal these rules use (install hooks especially). Recall on attacks GuardDog misses
  may be lower. Prospective samples from our own collection will show this.
- **Popularity of DataDog samples** is taken from the watchlist at import time, not at attack
  time.
- Runs recorded with tool 0.1.0 may use a staged-publishing stub as the previous version.
  Evaluation corrects this (`rebase_stub_previous`); `kitsunox triage` on such a run does not.

## Tests

`tests/ecosystems/npm/test_rules_metadata.py` (every rule, hostile manifest types, forward
policy), `tests/test_cli.py::test_triage_writes_candidates`. The intel:
`tests/stages/test_intel.py` (the same findings as in Stage 4, the lookup plan and caps, retries
and failures, Stage 4's undeclared lookups sharing them), `tests/test_collect.py` (`triage.json`,
the legacy resume, the legacy re-score seed).
