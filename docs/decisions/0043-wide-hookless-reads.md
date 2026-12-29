# 0043: The wide hookless read (new, young and known-route packages up to 137 MiB)

**Date:** 2026-12-28
**Status:** Accepted (step 4 M1). The cap and the window are the owner's to change.
**Code:** `stages/static.py` (`WIDE_STREAM_MAX`, `WIDE_YOUNG_DAYS`, `WIDE_ROUTES`,
`wide_reason`, `wide_packages`, `recorded_wide`, `ArtifactFiles(wide=...)`,
`record_static`), `stages/intel.py` (`triage.json` `wide_reads`), `stages/ast.py`
(`record_ast`, `DataDirWorker.wide`), `evaluation/replay.py`; tests in
`tests/stages/test_wide_reads.py`.

## Context

Since step 4 W6 ([0021 addendum](0021-partial-reads-of-large-hook-packages.md#addendum-2026-12-18-step-4-w6-hookless-versions-up-to-32-mib-and-oversized-text-kept))
a routed version without an install hook is read partially up to `HOOKLESS_STREAM_MAX` = 32 MiB
declared; above that it is a `size-cap` exit and nothing is read. Eight OSV-labelled live misses
of 2026-12-17..27 are over it (`notes/step4/live-misses-2026-12-27.md`, fix 9):

| Release | Declared | Package age | Read now |
|---|---|---|---|
| `termtint@1.0.0` | 85,871,648 | new | yes |
| `termtint` 1.0.1, 1.0.2 | 142,624,108 / 142,986,604 | 2-3 days | yes |
| `raster-svg@1.0.0` | 86,390,404 | new | yes |
| `@disjukr/execute` 0.2.7, 0.2.10 | 69,597,539 / 69,741,069 | 13.4-13.6 days (first release 2026-12-06 16:39Z) | yes |
| `social-dl@2.4.7` | 65,554,816 | 18 months (first release 2025-06-13) | **no** |
| `social-dl@2.4.8` | 65,560,767 | 18 months | yes, by the `labelled-account` route ([0042](0042-known-routes.md)) |

## Decision

A hookless version over `HOOKLESS_STREAM_MAX` and at most **`WIDE_STREAM_MAX` = 137 MiB**
declared is read partially (the same stream, policy and rules as any partial read) when Stage 1
marks its package (`wide_reason`):

- it is a new package, or gate 1 routed it by a known route (`WIDE_ROUTES`: `new`,
  `labelled`, `labelled-name`, `labelled-account`, `reported`); or
- its package was first released at most **`WIDE_YOUNG_DAYS` = 14 days** before it (the run's
  packuments, as the `young` route reads them; not looked up when the previous release is
  already older than that).

137 MiB is the smallest whole MiB that holds `termtint@1.0.2` (142,986,604 bytes = 136.4 MiB);
14 days the smallest whole day that holds `@disjukr/execute@0.2.7`. The whole package is marked,
so its base and every version of its batch get the same limit (a base read partially is no base
for a version read whole, `partial_base`). Stage 1 writes the marked packages to `triage.json`
(`wide_reads`: `max_bytes`, `packages` with each one's reason); Stages 2 and 3 read them
(`recorded_wide`) so both read the same trees; `funnel replay` marks the one version itself.
Stage 4's repository comparison and follow-on lookups keep the 32 MiB limit: such a version is
not compared with its repository (a partial read with omitted files isn't anyway), and a
follow-on of it says its files were unavailable, as before. (Since decision 0044, npm's
follow-on lookups read a hookless version up to `WIDE_STREAM_MAX` too: a follow-on's package
was reported within 7 days, which the `reported` route reads wide.)

`social-dl@2.4.7` is not covered: an 18-month-old package routed only by growth. Covering it
would mean raising the cap for every hookless version (2,795 versions and 188 GB declared a
day at 137 MiB, below), which the tick can't carry.

## Cost

From the live ledgers (`~/m1-work/measure2.py`, read-only): every distinct hookless version
over 32 MiB that Stage 2 tried and exited for size (`s2: no-files`), in the runs from
2026-12-24 (3.7 feed-days, so the ledger has at least 7 days of first releases before them);
"young" is a package whose first release the ledger saw, so the young count is a lower bound:

| Marked | Cap | Versions a day | Declared a day |
|---|---|---|---|
| new only | 137 MiB | 88 | 6.2 GB |
| new or young (7 days) | 137 MiB | 306 | 22.0 GB |
| **new or young (14 days)** | **137 MiB** | **371** | **26.1 GB** |
| new or young (14 days) | 72 MiB (all but `termtint` 1.0.1/1.0.2) | 223 | 10.8 GB |
| every hookless version | 137 MiB | 2,795 | 188 GB |

At the W6 measurement's rates (tarballs compress to about a third of their declared size; 3.6
CPU minutes for 98 versions of 16-32 MiB, about 2.2 s a version, so about 6 s for the mean 70
MB here), the chosen marking adds about **9 GB a day downloaded and about 40 CPU minutes a day
in Stage 2**, plus Stage 3 on the text kept (at most 64 MB a version, `PARTIAL_KEPT_BYTES`;
not measured), on top of the 32 MiB band's 56 GB declared a day. The largest senders are
generated or bundled packages published as new names (`create-clockgrove` 148 versions in 3.7
days, `@veynode/*` 110, `clockgrove` 82).

## Consequences

- A padded new or young package can no longer hide its code from Stages 2 and 3 below 137 MiB;
  above it, or past 14 days without a route, it still can (threat-model row 1 and the static
  doc's known limits).
- `triage.json` gains `wide_reads`; a run from before this has none and reads as before.

## Addendum (2026-12-29): a known route's condition counts whichever route was recorded

**Context.** `opencode-skills-collection@5.0.14` (130.5 MiB, no hook; its package has the OSV
record MAL-2026-18193 since October) was still refused for its size in a `funnel replay` with
this decision's code. Cause: `wide_reason` looked only at the route in Stage 1's reason. Gate 1
tries the known routes last (0042), and this release had grown (`unpacked size grew by 588088
bytes`), so the route was `grown` and nobody asked about the record. The same holds for any
route or signal that comes first: a watched package, a batch sibling, a MEDIUM finding.

**Decision.** For a hookless version in the 32 to 137 MiB band that nothing else marks,
`wide_reason` also asks the known routes' conditions (`KnownRoutes.condition`: the same lookup,
without counting a route). `triage.json` `wide_reads` then gives the condition's code
(`labelled`, `labelled-name`, `labelled-account`, `reported`) as the package's reason. What gate 1
passes, the reason and code it records, and `known.routed` are unchanged; account lookups made
for the mark are in `known.account_lookups`. `funnel replay` does the same. `GATES_VERSION` 14.

**Measured.** In the run of the miss (`20261226T044130Z`, 828 versions over 32 MiB; without the
link store and the earlier reports) the marked packages go from 58 to 59: the one added is
`opencode-skills-collection`. Over the ledgers of 9.9 days, about **56 more versions and 4.2 GB
declared a day** (50 by an OSV record: `@system-inc/cohere-darwin-arm64`, `@uipath/maestro-tool`,
`@builder.io/dev-tools`, `mastra`; 6 by the account), mostly watched packages: at this
decision's rates about 1.4 GB downloaded and 6 CPU minutes of Stage 2 a day, and about 0.6 GB
stored. The replay now asks for the partial read; the live run never fetched it and npm has
since deleted the tarball (404 on 2026-12-29), so **whether the rules would report it is not
known**. Reports on the 56 were not measured either.

**Considered and rejected: a higher cap for every hookless package.** Raising
`HOOKLESS_STREAM_MAX` from 32 to 137 MiB for all would cover the one known miss left out,
`social-dl@2.4.7`. Partial reads store only the text and code kept (0.148 of the declared size
for 744 stored ones of 32 to 137 MiB), and it still costs about **2,400 more reads and 24 GB
stored a day** (a recount on 2026-12-29 that can't see all young packages gives up to 3,000
reads, 208 GB declared and 31 GB stored), about 70 GB a day downloaded and, at 6 s a read,
4 to 5 CPU hours a day on two vCPUs. For one version in 8 days, whose next release the
`labelled-account` route reads, that is not worth it.
