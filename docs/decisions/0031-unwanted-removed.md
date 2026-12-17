# 0031: The "unwanted" verdict is removed

**Date:** 2026-12-17
**Status:** Accepted (the owner's plan, step 3: "The 'unwanted' category goes away: judge by
false negatives and false positives"; step 3 brief, item W8).
**Supersedes:** the [0015](0015-reviewer-verdicts.md) addendum of 2026-11-08 ("four categories
replace 'inconclusive'") where it creates `unwanted`, and the [0019](0019-live-evaluation.md)
addendum of 2026-11-08 where it makes the flag-worthy matrix the headline.
**Code:** `reporting/verdicts.py` (`KINDS`, `FLAG_WORTHY`, `RETIRED`, `VERDICTS`, `counted`,
`check_verdict`, `verdict_label`), `evaluation/live.py` (`HEADLINE`, `SECONDARY`,
`configs_for`, `_verdict_cell`, `LogLine.headline`), `evaluation/sample.py`
(`sample_bound`), `reporting/queue.py`, `notify.py`, `cli.py`, `collect.py`, `web/pages.py`,
`web/results.py`, `web/server.py`. Evaluation and reporting only: no stage, rule or score
changes.

## Context

Decision 0015's addendum of 2026-11-08 split the old "inconclusive" verdict in two: behaviour
we never saw (`unverified`), and behaviour we saw in full that is covert or intrusive but not
harmful enough to call malware (`unwanted`, an antivirus "PUA"). Decision 0019 then made
**flag-worthy** (`malicious` or `unwanted`) the headline of the live evaluation, with a strict
malicious-only matrix beside it.

The grey category made the measure soft. A report on a marker-only beacon or a channel-follow
fork counted as a true positive in the headline and a false positive in the strict matrix, so
the headline could improve by calling more behaviour unwanted, and 0015's addenda grew a long
list of rulings on what is unwanted. The owner's step 3 decision: the pipeline is judged by its
false negatives and false positives on malware. A version is malicious or it isn't.

## Decision

- **Three verdicts:** `malicious`, `benign`, `unverified` (with its reason tag), plus
  `reopened`. Only `malicious` is flag-worthy (`FLAG_WORTHY = {"malicious"}`).
- **`unwanted` is no longer recorded.** It is gone from the CLI's choices (`kitsunox verdict`,
  `kitsunox live verdict`), the viewer's buttons and verdict pages (`/verdicts/unwanted` is a
  404) and the server's accepted values. `check_verdict` refuses it, so no path can write one.
- **What was unwanted is benign.** Behaviour seen in full that is not malware (a marker-only
  beacon, a Baileys fork that follows channels, an install-time download from the vendor, a
  shell rc edit, and the other rulings in 0015's addenda that say "unwanted") is recorded as
  `benign`, unless the malicious criteria in [viewer.md](../viewer.md#what-counts-as-malicious)
  apply. A report on it is a false positive. Rule titles that say "(unwanted)" stay as they are
  until step 4 (rules are frozen in step 3).
- **Legacy records stay readable.** The verdict log is append-only and never rewritten. A
  record written as `unwanted` still loads and keeps its value: `Verdict` still has it, and
  `SEEN` (behaviour seen) still includes it. Everywhere a verdict is counted, listed or
  compared it reads as `benign` (`counted`): the tally, the queue's counts and its "review
  these again" order, the Discord summary, the viewer's verdict pages (a legacy record is on
  the benign page, tagged "was unwanted (legacy)"), `kitsunox verdicts` (tagged
  `[legacy unwanted]`), live evaluation's verdict counts, and the review-sample bound (it is
  reviewed, and not malicious). A newer record reclassifies the version as before. The "like a
  cleared version" hint in the queue still comes only from records written as `benign`.
- **Live evaluation: strict truth is the headline** (`HEADLINE = "strict"`). A verdict wins
  (malicious positive, benign negative, unverified left out with best and worst bounds), then
  an OSV record. The sensitivity rows follow the headline: `strict+takedowns`,
  `strict/rescored`, `strict/D3` and `strict/D14`, and `operated` (every report, audit catches
  included) is strict truth too. The misses, the `malicious` list, the shape table, the gate
  census and the results log's `malicious` / `recall` / `precision` all use it.
- **Behaviour truth stays as a secondary matrix** (`behaviour`, with its best and worst
  cases), only for continuity with window B: it counts a legacy `unwanted` verdict as a
  positive, as the headline did then. With no legacy record it equals strict truth.
- **OSV truth falls back to a verdict as strict truth does.** When no OSV record covers a
  version, a legacy `unwanted` verdict is a negative under `osv` (it was a positive).
- **The results log says which truth it used.** `LogLine.headline` is `strict` from now on; a
  line written before this change reads as `behaviour`. The daily Discord line says
  "malicious reported" for a strict line and keeps "flag-worthy" for an older one.
- **The review-sample bound counts malicious only:** the share of reviewed versions found
  malicious, and its 95% upper bound. `StratumBound.unwanted` stays, counting legacy records.

## Consequences

- **No data migration.** This VM's data directory has no verdict log (0 verdicts on
  2026-12-17), so nothing changes on it. A data directory with legacy `unwanted` records (the
  old VM's) reads them as benign everywhere but the `behaviour` matrix.
- **Old live reports still render.** A report written before this change has a `strict`
  matrix too, so the viewer shows it as the headline; its `behaviour+takedowns` /
  `behaviour/rescored` / `behaviour/D*` rows keep their titles (`LEGACY_TITLES`). The trend chart and table mix the two truths across the
  change; each older line is marked "behaviour truth".
- **Window B's numbers move if read under the new headline.** Its reports counted unwanted
  verdicts as positives; under strict truth they are false positives. The `behaviour` matrix
  keeps the old figure for comparison.
- **Precision is lower and recall can't improve by relabelling.** A report on a PUA is a false
  positive now. That is the intent: precision work in step 4 targets exactly these reports
  (`npm.install-download` alone decides 58% of reports).

## Alternatives considered

- **Rewrite legacy records to `benign`.** Rejected: the log is append-only, and the
  `behaviour` matrix needs the original value for window B.
- **Parse a legacy `unwanted` as `benign` on load** (as `inconclusive` loads as
  `unverified`). Rejected for the same reason: the value would be lost before live evaluation
  reads it.
- **Drop the behaviour matrix.** Rejected: window B's published numbers use it, and the brief
  keeps it for continuity.
