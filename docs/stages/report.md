# Report

> **Status:** implemented 2026-10-28 (`reporting/`). `collect` writes a report for every run
> after Stage 4; `kitsunox report <run_id>` rewrites one. Since 2026-10-29 it also rebuilds a
> **review queue** across runs after each tick (`kitsunox queue`). From 2026-10-30 to step 2 a
> run that Stage 5 had rendered was reported from `sandbox.jsonl`; Stage 5 is removed
> ([0022](../decisions/0022-stage5-removed.md)), so the report reads only Stage 4's output, and
> a `report.json` written then still loads (its `sandbox` block is dropped).

## Purpose

Turn Stage 4's decisions into something a reviewer can act on quickly: a queue ordered by
score, and for each version what changed, why it was reported, the evidence, and where to look.

## Usage

```sh
uv run kitsunox report <run_id>     # after `correlate`; writes data/runs/<run_id>/report/
uv run kitsunox queue [--days 7]    # every report of the last DAYS, by package: data/queue/
uv run kitsunox report daily DAY    # one UTC day's summary (YYYY-MM-DD) to stdout; reads only
```

## Output (`data/runs/<run_id>/report/`)

| File | What |
|---|---|
| `report.json` | Canonical (roadmap decision 4). Run summary plus one entry per reported version, highest score first |
| `index.md` | The review queue: rank, package, score, severity, top rules, watched |
| `entries/NNNN-<package>@<version>.md` | One page per entry |

An entry holds:

- **What changed:** version and previous version, publish time, publisher, popularity.
- **Why:** the Stage 4 decision, the score broken down by rule (each rule counted once, with
  how many findings it had), and every finding grouped by stage and rule, with evidence.
- **Where to look:** npm page, the npm file browser, a diff against the previous version
  (npmdiff.dev), the repository, and the repository at the commit Stage 4 compared against.

Manifests are not copied into the report (they are large; the findings quote what matters).

## Properties

- **Deterministic.** Built only from `correlate.jsonl`, `correlate.json` and the run manifest,
  sorted, no clock: the same run gives the same bytes (`test_publish_is_byte_stable...`).
  Pages from an earlier render are removed, so the directory always matches `report.json`.
- **Safe to render.** Everything from a package is untrusted and may be crafted to break the
  page: backticks to close a code block, `|` to forge a table cell, HTML, `javascript:` links,
  bidirectional-override characters that make text read differently from what it is.
  - code and evidence go in fences longer than any backtick run inside them;
  - inline text is flattened to one line, with HTML and Markdown punctuation escaped;
  - hidden characters are dropped from text and code alike and counted, with a bold
    "[N hidden characters removed]" after the text or block. The set is by Unicode category
    (`util/text.py`): controls other than tab and newline, format characters (bidi, zero-width,
    tags), private use, surrogates, line/paragraph separators, and the other default-ignorable
    characters such as variation selectors and Hangul fillers. Real npm malware hid payloads in
    variation selectors (GlassWorm) and private-use characters (os-info-checker-es6). The
    carriage return of a CRLF line ending and a byte order mark at the very start are
    dropped without being counted, so snippets from Windows or BOM-prefixed files get no
    marker; a lone carriage return or a BOM elsewhere still counts;
  - links are emitted only for plain ASCII `https://` URLs with a host name and no user info
    (`https://www.npmjs.com@evil.example/` is not linked), quotes, spaces, controls or
    backslashes (`util.text.safe_url`, shared with the viewer). Any other URL is shown as an
    inline code span marked "(not linked)", not as text: renderers that autolink bare URLs,
    `www.` hosts and e-mail addresses (GitHub, linkify previews) never do so inside code
    (`test_rejected_urls_cannot_be_autolinked`). URLs *quoted inside explanations* are still
    plain escaped text, so such a renderer may autolink them: a known limit; and
    the repository link only when the URL is `https://` (only GitHub URLs are normalised);
  - page file names are sanitised (`../../etc/passwd` becomes `0001-.._.._etc_passwd...`
    with no path separators).

## Review queue (`data/queue/`)

A run's report lists *versions*. Read across runs, that has two problems: a package that
releases often fills the list (27 `@lightdash/cli` versions in one day were 27 entries), and
chained runs overlap by 15 minutes, so a version can be reported twice. `reporting/queue.py`
reads every `report/report.json` whose `as_of` is within `--days` (default 7; `collect` uses
its `--keep-days`, at least 7)
of the newest one and writes:

| File | What |
|---|---|
| `queue.json` | Canonical `Queue` (schema 2): the runs read, unreadable reports left out, and one `QueueEntry` per review item |
| `index.md` | The queue as a table: rank, day, packages, score, severity, versions (each linking to its page in the run that reported it most strongly; a follow-on marked "follow-on of X"), rules with the number of versions they fired on |

- **One entry per review item** (step 4 W16, [decision 0036](../decisions/0036-review-item-unit.md);
  until then one entry per package). `reporting/items.py` joins reported releases by three
  links: the releases of one package first reported on one UTC day; a follow-on (a MEDIUM
  `correlate.follow-on`) with its parent, the previous release of its package, when the parent
  is in the queue; and, on one day, the releases of one repository (the release's own
  manifest, normalised: `ReportEntry.repository`) with identical, non-empty deciding-evidence
  fingerprints ((rule, path, snippet with versions masked) of every MEDIUM+ finding). The
  repository alone never joins anything. An entry has an id (its first release), a day (the
  day of the run that first reported it), its packages (the highest-scoring version's first)
  and, when it spans packages, the repository. Its score and severity are the highest among
  its versions; its versions are listed newest first, each with its package. Each rule counts
  how many of its versions it fired on. This is the replay's M2 unit (`replay summary`), over
  every reported release: the queue holds nothing reported out, so a release only an audit
  draw reported (which M2 counts apart) is an item here too, as is a shadow-mode gate loss.
- **A follow-on whose parent is not in the queue** (outside the window, or given a verdict) is
  an entry of its own, still marked as a follow-on. `correlate.follow-on` stays a MEDIUM
  finding that reports the release on its own: only where it is shown changes.
- **Verdicts stay per version** (one form a version, or one form per package of an entry
  covering that package's listed versions: the server takes one package a form).
- **Each version once**, from its *strongest* sighting (severity, then score; the earliest run
  on a tie). An overlapping later run may have known more, for example a tag pushed since or a
  new label set, and a missed attack costs more than a false positive. Evaluation datasets keep
  the earliest sighting instead: that choice is about labels.
- **Ordered** by score, then severity, then the lead package's name, then day and id.
- **Deterministic:** the window ends at the newest report's `as_of`, not the clock. The same
  reports give the same bytes (`test_queue_is_byte_stable`).
- **Untrusted text** is escaped as in the run reports (`test_untrusted_names_cannot_break_the_table`).
- **Cost follows the window, not the history.** Runs and their reports outlive pruning, so
  the window is chosen from each run's small `manifest.json`. Only the reports inside it are
  read, one at a time, and only a few fields of each version are kept.
- **An unreadable report** in the window (damaged, or written with another schema version) is
  listed in `skipped` and left out. It doesn't stop the queue.
- `collect` rebuilds the queue after prune (best-effort), so pruned runs drop out after
  `--days`. Their report pages stay, so the links keep working.
- **Like a cleared version** (2026-11-01): a queued version whose package has a version
  reviewed benign with the same publisher and the same rules is marked "(like 1.2.3,
  cleared)" (`QueueVersion.like`). It stays in the queue: a hint for a quick package-level
  verdict, never a verdict, because a malicious release can follow a benign one from the same
  account (`calculator-preinstall-hook-demo` 1.1.1 and 1.1.2 differed only in their rules).
  Of the 968 benign verdicts so far, 158 were such repeats.
- **Confirmed since** ([decision 0016](../decisions/0016-after-the-fact-confirmations.md)):
  each version carries the registry takedowns published after it (npm's `0.0.1-security`
  holder, found in the runs' feeds by `collect` and kept in `data/takedowns/npm.json`; also
  `kitsunox takedowns`) and the OSV `MAL-` records covering it, as of the queue's `as_of`.
  `confirmed` lists the versions with a verdict that were confirmed since (benign, a legacy
  unwanted one counting as benign since decision 0031, then unverified, then malicious); the
  index counts them per verdict and lists every
  one but the malicious ones to review again,
  and its table gets a "Confirmed since" column. A flag only: no score changes
  (`test_versions_confirmed_since_are_flagged_never_scored`).
- A run whose Stages 1-4 finished but whose report is incomplete is caught up "from the
  report" on the next tick, without redoing Stage 4. Incomplete means `report.json` or
  `index.md` (written last) is missing, or `report.json` doesn't load
  (`test_a_missing_report_alone_is_redone`). Version links are checked to resolve to the pages
  the run wrote (`test_every_version_link_resolves`).

## Daily summary (step 2, [0026](../decisions/0026-daily-summaries-in-a-private-reports-repository.md))

`reporting/daily.py` renders one small Markdown file per UTC day from the tick records
(`data/state/ticks.jsonl`), the `report.json` of the runs recorded that day and the newest
live evaluation built by the end of it:

- **Collection:** ticks (crashed, with failed steps, offline), runs and how many have a
  report, runs not chained, releases seen, what was reported as **M1 and M2 side by side**
  (releases, and review items: [decision 0036](../decisions/0036-review-item-unit.md)), disk
  free (last tick, lowest). Releases that join an item of an earlier day (a follow-on of an
  earlier report, and what joins it) count in M1, not M2, and are said so; releases only an
  audit draw reported (decision 0030) count in neither. A **shadow-mode gate loss** (a report
  shadow mode made that enforce mode would not: `funnel.report_count`, below) counts in M1
  and M2 like any other, and the summary says how many there were. A release the last run of
  the day before already reported counts again (the runs overlap by 15 minutes).
- **Review items:** each item once, by its highest-scoring release (each version once, at its
  highest score), highest first: score, severity, run and rank, up to five rule ids, one
  evidence line (the top rule's finding title, path and line, and the first line of its
  evidence), then the item's other releases (follow-ons marked), at most 10. At most 50
  items, then how many more; then the shadow-mode gate losses again by name (at most 10:
  they are among the items above), then the audit-only draws.

**Audit draws and shadow-mode gate losses** (Ultrareview of #7, 2026-12-23). Stage 4's `via`
is what enforce mode would do, so `via` audit marks both a report enforce reaches only by an
audit draw and, in shadow mode, a report enforce would not make at all (the gates drop the
version and no draw carries it on, or the report rests on a repository comparison enforce
wouldn't make). `funnel.report_count(via, entered, mode)` tells them apart with the entry's
`entered` (`ReportEntry.entered`, copied from Stage 4's decision; left out when None) and the
run's funnel mode (`Report.funnel_mode()`, from `correlate.json`): an **audit draw** is any
`via` audit in enforce mode, and in shadow mode one whose version `entered` by an audit
draw; any other `via` audit in a shadow run is a **shadow-mode gate loss**. A gate loss is a
real report, so `reporting.items.reported` counts it in M1 and M2, its severity in the
notifications' counts and colour, and its item among the top items; `Reported.lost` lists
them, the daily summary names them and the notifications say "N shadow gate losses".
Only audit draws stay apart (decision 0036). A report written before `entered`, or a run
whose mode isn't recorded, can't tell a draw from a loss: its `via` audit counts as a loss
(counted, not set apart). So does, in shadow mode, a follow-on whose report rests on a
`via` audit release, draw or loss alike (the chain doesn't say which), unless its own
version entered by a draw.
- **OSV-labelled releases not reported:** the live evaluation's headline and its misses with
  an OSV id, those labelled since the build before first ("new"). At most 30.

Package text is cut short, has hidden characters removed and flagged, and is **defanged**
(`util.text.defang`: `hxxps://example[.]com`, `198.51.100[.]7`, `a[@]b[.]example`), then
Markdown-escaped or put in an inline code span it can't close, so nothing in a summary is a
link even where GitHub links plain text. A complete day renders the same bytes from the same
files.

When `KITSUNOX_REPORTS_REPO` (environment or `.env`) names a clone of the private reports
repository, `collect` ends each tick by writing `daily/YYYY-MM-DD.md` for each complete day of
the last 7 not written yet and `latest.md` (today so far), then commits with a fixed message
and pushes (`reporting/reports_repo.py`). A failed push is logged and retried on the next
tick; a push refused because the remote moved on is rebuilt on the remote with this clone's
`latest.md` and `daily/` (the tool owns them), never merged, so a remote edit can't wedge it
(decision 0026). A summary names gaps between ticks longer than the schedule's interval plus
30 minutes (`collect --interval-minutes`, recorded per tick) as missed ticks (`kitsunox report
daily` for today leaves out the time since the last tick while a tick may be running), and a
day older than the tick log (14 days) says its tick data is no longer kept. Git runs without a shell, hooks, prompts or
package text on its command line, and the code repository is refused as a target. Log lines
start with `reports repo:`.

## Re-scoring (`kitsunox rescore`, 2026-10-30)

A run's report is written once, by the rules of its tick, and stays in the queue until the run
is pruned. `kitsunox rescore RUN... | --queued [--skip-rescored]` runs Stages 1-4 and the report
again with the current rules (`collect.rescore_run`):

- **From the run's recorded inputs:** its `changes.jsonl`, and its Stage 2 and 4 snapshots as
  seeds, so every response they recorded (tarballs, refs, archives, packuments) is served as it
  was then; only requests the current rules newly need (a version Stage 1 now routes to Stage
  2) go to the network, and are recorded too.
- **The tick's outputs are kept** under `before-rescore/` (the first re-score only), and
  `rescore.json` says when and how many versions it reported before and after.
- **Verdicts carry over** (they are by version), and the queue is rebuilt after each run.
- **The lock is taken one run at a time**, so a scheduled tick can run between two runs; a
  run busy with a tick stops the command (exit 3), and `--skip-rescored` resumes.

## First look (2026-10-28)

A preview on the hour `20261028T031447Z-npm` (3,731 versions): 24 to review (0.6%), 10 with a
HIGH finding. It surfaced two noise sources, both fixed or recorded:

- `@types/*` packages republished by DefinitelyTyped's bot set off
  `npm.combination.revived-with-new-dependency` (4 in that hour); exempted when the `types`
  account published both versions.
- `static.exfil-endpoint` v2 still matches placeholder webhooks in documentation
  (`discord.com/api/webhooks/123/abc` in `@waffo/pancake-ts`'s README and bundled JSDoc). Left
  for Stage 2 tuning.

## Not yet

- (Done 2026-10-30: reviewer verdicts, per version, in the viewer and `kitsunox verdict`; see
  [viewer.md](../viewer.md#reviewing) and decision 0015.)
- Exported HTML files. The local web viewer ([viewer.md](../viewer.md), `kitsunox view`) renders
  the same `report.json` and `queue.json` in a browser.
