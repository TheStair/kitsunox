# 0042: Gate 1's known routes (read updates of packages already spoken against)

**Date:** 2026-12-28
**Status:** Accepted (step 4 M1, from the live misses of 2026-12-17..27).
**Code:** `stages/known.py` (`KnownRoutes`, `reported_packages`), `stages/triage.py` (reason 8,
`code_route(known=...)`, `triage_run(known=...)`), `stages/funnel.py` (`KNOWN_ROUTES`, the four
`g1:pass` codes, `GATES_VERSION` 13), `stages/links.py` (`publisher_packages`,
`open_read_only`, `LinkStore.publisher_packages`), `stages/intel.py` (`run_triage_stage`,
`triage.json` `known`), `evaluation/replay.py` (the same routes offline),
`evaluation/ledger.py` (`Route`), `ecosystems/npm/rules/correlate.py` (`kin`, now public);
tests in `tests/stages/test_known_routes.py`, `tests/stages/test_funnel.py`,
`tests/test_collect.py`.

## Context

Of the 93 OSV-labelled live misses (`/srv/kitsunox/notes/step4/live-misses-2026-12-27.md`), 20
were never read: gate 1 dropped them with no signal, and no route took them (fix 8 there). The
largest series is `ionic-insta-api-wrapper`, 22 releases under 64 KiB of growth, first released
in 2025, whose package OSV had called malware in every version since May; and
`npm.known-malware.self` was INFO for them, because the record was more than `PROJECTION_DAYS`
(90) older than each release. `@divineubg/divine@1.1.3` had a record since August (naming only
1.0.5); full analysis reports it (`static.html-redirector`), gate 1 did not read it.
`@zervonexx/baileys` is a scope one letter away from the labelled `@zervonex/baileys`;
`kurosaki-baileys` and `social-dl` were published by accounts that had published labelled
packages.

## Options

1. **Report on the record** (`npm.known-malware.self` MEDIUM past the projection window). No:
   a version that rule alone reports is not counted where OSV decides the truth (`live.py`,
   `self_known_only`), and round 12 P showed real packages compromised once keep publishing
   for months under an all-versions record (`@emilgroup/*`, `@magda/semantic-indexer-sdk`).
2. **Read, don't report (chosen).** Four gate-1 routes that send such an update to Stages 2-3,
   where only the rules decide. Their cost is reads; a benign release read and not reported
   costs nothing but tick time.

## Decision

Reason 8 of Stage 1's forward policy (`triage.code_route`), tried after every other route, for
an update only (a new package is read anyway) and never for a registry placeholder. In order,
the first that applies:

| Code | Reason | Reads | Why |
|---|---|---|---|
| `labelled` | `labelled package: <ids>` | an OSV `MAL-` record of the package, published by the run's `as_of`, whatever it names and however old | `ionic-insta-api-wrapper` x22, `@divineubg/divine`; also every release `npm.known-malware.self` no longer counts (INFO) |
| `labelled-name` | `near a labelled name: <name> (<ids>)` | a scoped `@s/n` when another scope's `@t/n` has an all-versions record and the scopes are kin (`kin`: one starts the other, the shorter at least 4 long; the existing `npm.dependency.missing` helper) | `@zervonexx/baileys` beside `@zervonex/baileys` |
| `labelled-account` | `labelled account: <account> published <name> (<ids>)` | the release's publisher (not trusted publishing's CI identity, not npm's accounts) published another package with an all-versions record, as the link store's `publisher` keys know it (releases published by `as_of`) | `kurosaki-baileys` (publisher of `@kazehayadev1/raidenx-baileys`), `social-dl@2.4.8` (publisher of `plogme`) |
| `reported` | `reported package: <version> in run <run>` | a run whose `as_of` is at most `KNOWN_DAYS` = 14 days before this one's reported a release of the package (its `report/report.json`) | the owner's ask: a reported package's next releases |

All-versions records only for the name and account routes: they mark an attacker's own
package; a record naming some versions is usually a real package compromised once, and its
other maintainers' packages are not the attacker's. The label set is the one Stage 1's intel
already loads (`run_labels`); the reports and the link store are on disk; nothing reads the
network or the clock. `triage.json` records what the routes had and took (`known`: the label
set, the number of reported packages, whether the store was there, account lookups and
errors, and versions per route). A store that can't be opened or read turns the account route
off for the run (counted), never Stage 1. `funnel replay` applies the same routes, with the
store opened read-only (`open_read_only`: `immutable`, nothing written beside it).

## Measured

Over the live ledgers (`data/eval/live/ledger/`, 220 runs, 2026-12-17 05:18Z to 12-27 01:40Z,
292.1 feed-hours; `~/m1-work/measure_routes.py`, read-only), every gate-1 drop of an update that
a route would now read, with the 2026-12-26 label set filtered to records published by each
run's `as_of`; the account route from the ledger's publishers (the link store itself starts on
2026-12-26), and the reported route from the ledger's ranks:

| Route | Versions | A day | Packages | OSV-labelled versions among them |
|---|---|---|---|---|
| `labelled` | 4,988 | 410 | 263 | 46: `ionic-insta-api-wrapper` x22, `supunfernando-baileys` (young route too), `@divineubg/divine`, `@zervonexx/baileys` x2, `mayx-blog`, and two compromised-once packages' releases |
| `labelled-name` | 2 | 0.2 | 1 | 2 (`@zervonexx/baileys` 6.0.2, 6.0.3) |
| `labelled-account` | 246 | 20 | 67 | 3 (`kurosaki-baileys` 1.0.10, 1.2.0; `social-dl@2.4.8`) |
| `reported` | 1,344 | 110 | 245 | 7 (`supunfernando-baileys`, also young) |
| any | 6,417 | 527 | | 50 |

Most `labelled` reads are `@uipath/*` (about 40 packages of one organisation with
version-specific records, each releasing about 13 times a day) and most `labelled-account`
reads are `emil-hussein`'s `@emilgroup/*`; those are real packages compromised once, read and
(see below) not reported. 527 more reads a day is about 0.9% of what Stage 2 reads now (about
60,000 a day: `funnel_cost.read2` of 9,792 for the 3.9 feed-hours of `20261226T223529Z`). At
the 2026-12-26 ticks' rates (`correlate.json` `funnel.timings`: Stage 2 about 0.25 s a read,
Stage 3 about 1 s a version) that is about 2 minutes of Stage 2 and at most 9 minutes of Stage 3
a feed-day (gate 2 drops the unchanged ones), under 1% of the tick; their mean declared size is
7.2 MB, about 3.8 GB a day declared.

**Benign cost (reports).** A route reports nothing; the rules may. Full analysis
(`funnel replay`, offline, one version at a time) of a sample of the route-read releases
kept on disk (one release per package, declared at most 3 MB, from the runs of 2026-12-20 on,
drawn at random from each route's gate-1 drops; `~/m1-work/replay_sample.sh`, nice 19, skipped
while the VM had under 2.5 GB available): 95 replays, 68 read (by sample: 24 `reported`, 32 `labelled`, 13
`labelled-account`, one release drawn twice; the other 27 had no tarball kept), **none
reported**. The point estimate is 0 reports a day; with 0 of 68 the 95% upper bound is about
4.4% of the 527 reads, about 23 a day, so the live ledger has to confirm it: each route is its own gate-1 code, so the live
evaluation can count reports per route (`g1:pass:labelled` and the others).

**Misses now read** (replayed with this code where the tarball was kept): `@divineubg/divine@1.1.3`
is now reported (`static.html-redirector@7`, funnel passes); `ionic-insta-api-wrapper@1.4.1` and
`1.4.22` pass gate 1 (`labelled`) and stop at gate 3 with no finding: the rule gap (fix 1b,
another group's) remains. `@zervonexx/baileys@6.0.2` and `mayx-blog@0.0.0-gc020e39` pass gate 1
and have no tarball (not captured). `kurosaki-baileys` 1.0.10 / 1.2.0 and `social-dl@2.4.8` are
read only by the account route, and the link store didn't exist yet when they were published,
so the replay can't apply it: a test fixture of their shape covers them
(`test_an_update_by_the_publisher_of_a_labelled_package_is_read`). `social-dl@2.4.8` is 65.6
MB with no hook: read, it still needs the wide read of [0043](0043-wide-hookless-reads.md).

**Not caught by these routes:** `terafactory`, `@okki-global/okki-go`, `@v12-engine/editor`,
`oh-my-gigabytes-win32-x64` and `dsh-whaley@0.6.1`: none was reported by Kitsunox, OSV-labelled
or published by a labelled account before its miss (no report of any of them in any run's
`report.json`). `dsh-whaley@0.6.1` is read by the `young` route already.

## Consequences

- The wide read asks these routes' conditions also for a version another route took (2026-12-29,
  [0043 addendum](0043-wide-hookless-reads.md#addendum-2026-12-29-a-known-routes-condition-counts-whichever-route-was-recorded)).
- Gate 1 has four more pass codes (`GATES_VERSION` 13); the ledger's `Route` has them.
- The account route grows with the link store (90 days of releases, decision 0037); in its first
  days it knows only the releases since 2026-12-26.
- A re-score may see, in the link store or in the earlier runs' reports, data written after the
  run (a release published by `as_of` that a later run recorded; a report re-scored since), as
  the link store's document-frequency test already can (decision 0037). The `known` block says
  what the run had.
