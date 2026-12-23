# 0036: The review item is the unit the queue, the daily summary and the notifications count

**Date:** 2026-12-19
**Status:** Accepted (step 4 brief, item W16; the owner said to build the brief's defaults).
**Code:** `reporting/items.py` (new: the joining, shared with the replay's M2),
`reporting/report.py` (`ReportEntry.repository`), `reporting/queue.py` (`Queue` schema 2,
one `QueueEntry` per item), `reporting/daily.py`, `notify.py`, `web/pages.py`,
`web/results.py`, `evaluation/replay_summary.py` (now calls `reporting.items`). No rule,
score, stage or gate changes: what is reported is exactly what was reported before.

## Context

A run's report lists *releases*. The queue grouped them by package across its whole window
(7 days), the daily summary listed versions, and the Discord messages said "N versions to
review". None of these matched what a reviewer reads. Three shapes made the counts
misleading:

- **Bursts.** A package that publishes ten versions in a day with the same flagged install
  hook is one thing to read, not ten. So is a monorepo publishing many packages with the
  same hook (`Quenty/NevermoreEngine`: 316 reports in the 24-run window, one
  `npx only-allow pnpm`).
- **Follow-ons.** A `correlate.follow-on` release repeats a reported release's payload. It is
  reported on its own on purpose (the `pdf-html5-page-flip` lesson: 2.0.2 kept 2.0.1's
  stealer and scored 3 without it), but reading it is part of reading its parent.
- **The package alone across days** hides a new day's change behind an old item, and the
  repository alone joins things it shouldn't: whoever publishes sets `repository`, so a
  hostile package can claim a busy project's repository.

Step 4 measures noise as M2, review items a day (brief "Terms", decision 0032), and the
replay already counted it (`replay summary`, W2). This decision makes the same unit the one
the reviewer sees.

## Options

1. **Keep one entry per package over the window.** Rejected: a package reported on three
   days is one entry, so a new day's report hides in an old row; and the queue's count
   matches neither M1 nor M2.
2. **Join by repository.** Rejected: the repository is the publisher's claim.
3. **Join by the brief's three links (chosen).** Package and UTC day; a follow-on with its
   parent; on one day, one repository's releases whose deciding-evidence fingerprints are
   identical and not empty. The fingerprint is the set of (rule id, evidence path, snippet
   with versions masked) of every MEDIUM+ finding, so a release with any different deciding
   evidence is never joined by repository; the repository only narrows identical evidence.

## Decision

- **One module joins, everyone counts with it.** `reporting/items.py` has the fingerprint,
  the repository of the release's own manifest, and `review_items` (union-find over the
  three links). The replay's `review_items`, the queue, the daily summary and the
  notifications all call it, so M2 in a replay summary and an item in the queue are the
  same thing. An item's id is its first release (by first reporting run, then key); it is
  counted on the day of that release.
- **Every release stays listed.** An item lists all its releases (with their package when it
  spans packages); nothing is dropped, and verdicts stay per version. A package-wide verdict
  form covers one package's listed versions, as the server has always required.
- **`correlate.follow-on` stays a MEDIUM finding.** It still reports the release; only its
  presentation moves into its parent's item.
- **`ReportEntry.repository`** (new, optional) is the release's own manifest repository,
  normalised as Stage 0 normalises it. Reports written before W16 have none: their releases
  join by package, day and follow-on only. The packument's top-level repository, which
  `links.repository` falls back on, is not used: an item joins what each release claims.
- **The queue** (`Queue` schema 2) has one entry per item: id, day, packages (the
  highest-scoring version's first), the repository when it spans packages, and every
  version, each marked "follow-on of X" when it carries the finding. It counts items,
  packages and versions. A follow-on whose parent is not in the queue (outside the window, or
  given a verdict) is an item of its own. The queue also lists audit-only draws (decision
  0030), which M2 counts apart. A schema 1 queue is refused by its version (the viewer names
  it) until the next tick rebuilds it.
- **The daily summary** shows M1 and M2 side by side ("Reported: N releases (M1) in K review
  items (M2), P packages") and lists items. A follow-on of a release reported on an earlier
  day belongs to that day's item: it counts in M1, not M2, and is said so. A MEDIUM follow-on
  is only ever given when its parent was reported, so a parent missing from the day's reports
  was reported on an earlier day. Audit-only draws count in neither and are listed apart.
- **The notifications** say "K review items (N releases)", count items by severity, and list
  the top items; the tick message too, for its run.

## Consequences

- Counts differ by where the window starts. The replay counts a follow-on whose parent is
  outside its runs as an item of its own (an upper bound, as for the `sample` tier); the
  daily summary counts it on its parent's day. On the four step-3 runs at W15 (`ws-w15`) the
  replay's M2 is 22 items (131.1 a day); 13 of the 27 releases are follow-ons of releases
  reported before the first of those runs, so the same four reports read as one day's
  summary give 14 new items. Both are right for what they count; they are not to be compared
  with each other.
- A release that the last run of the day before already reported counts again in a day's
  summary (the runs overlap by 15 minutes). The queue and the replay count it once.
- Joining is transitive. A follow-on of an earlier day joins that day's item, and every
  release of its package that day joins with it.
- The fingerprint masks versions, so `curl .../pkg-1.2.3.tgz` and `.../pkg-1.2.4.tgz` are the
  same evidence; paths are not masked.

## Measured (step 4 W16)

- `replay summary ws-w15 --against ws-w14` with the W16 code is identical to W15's, field by
  field (timings aside): M1 160.9 and M2 131.1 a day.
- Reports rebuilt from `ws-w15` with `ReportEntry.repository`, then the queue over them: 22
  items, 22 packages, 27 versions, the replay's M2 exactly.
- 24-run window, W15's cut (180 releases, 185.8 a day): 148 package-day items, 145 with
  follow-ons joined, **140 with the repository fold (144.5 a day)**, 5 items spanning
  packages. Fingerprints there come from each release's live (v31) evidence for the rules the
  cut kept at MEDIUM+, an approximation. Notes: `/srv/kitsunox/notes/step4/w16.md` (VM).

## Addendum (2026-12-23, Ultrareview of #7): shadow-mode gate losses are counted

**Context.** `reported()` set every `via` audit report apart as "reported only by an audit
draw", counted in neither M1 nor M2. But `via` is what enforce mode would do
(`funnel.report_via`), and in shadow mode `via` audit also marks a report enforce would not
make at all: a version the gates drop that no audit draw carries on (`report_via(None)`), or
a report resting on a repository comparison enforce wouldn't make. The deployment runs in
shadow mode, so those reports were real reports a reviewer has to read, yet they left M1,
M2, the severity counts, the notifications' colour and the top items, and were labelled as
audit draws; the replay's M1 and M2 left them out too, so a cut that removed one never
showed as removed. They are exactly the losses shadow mode exists to show.

**Decision.** `funnel.report_count(via, entered, mode)` splits `via` audit:

- **audit draw** (`audit-draw`): every `via` audit in an enforce run (enforce never
  correlates a drop no draw carries on), and in a shadow run one whose version `entered` by
  an audit draw. Counted apart, as this decision says: unchanged.
- **shadow-mode gate loss** (`shadow-loss`): any other `via` audit in a shadow run. Counted in
  M1 and M2 like any report, and listed as the gates' loss: `Reported.lost`, a line and a
  short list in the daily summary, "N shadow gate losses" in the notifications, the
  `shadow_lost` count and row in `replay summary`.

`ReportEntry.entered` (new, optional, left out when None) carries Stage 4's `entered` into
`report.json`; the mode is the run's `correlate.json` `funnel.mode` (`Report.funnel_mode()`;
the replay reads the `correlate.json` beside each `correlate.jsonl`). No Stage 4 output
changes, so no `STAGE_VERSION`, `GATES_VERSION` or rule version moves; report.json gains one
optional field and keeps its schema version, so old reports still load. The queue already
listed every reported release as an item (its docstring and this note said it listed draws
apart; it never did), so it is unchanged. The live evaluation's headline (`via` funnel or
follow-on) and its per-gate losses are the enforce projection decision 0030 defines: unchanged.

**Consequences.**

- Where the classification can't be exact it counts: a report written before `entered`
  (or a run whose mode isn't recorded) has its `via` audit counted as a loss, and so does, in
  shadow mode, a follow-on whose report rests on a `via` audit release that may itself have
  been a draw (`FollowOn.previous_via` doesn't say). Draws are a few percent of drops
  (`AUDIT_RATES`), so in old shadow reports nearly every `via` audit was a loss anyway.
- Shadow-mode M1 and M2 rise by the gate losses (they are the reviewer's real load);
  enforce-mode counts don't change. Not measured on the live runs here (this change reads no
  run data); the next replay summary's `shadow_lost` row gives the number.
