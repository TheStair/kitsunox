# 0026: Daily summaries in a private reports repository

**Date:** 2026-12-17
**Status:** Accepted (the owner's step 2 brief, item W5)
**Builds on:** [0011](0011-run-notifications.md) (the Discord summary: output, best-effort,
untrusted names escaped). The owner's rule behind it: reports must never go into the code
repository.
**Code:** `reporting/daily.py` (render), `reporting/reports_repo.py` (write, commit, push),
`util/text.py` (`defang`), `cli.py` (`collect`'s step, `kitsunox report daily DAY`).

## Context

The owner reads results away from the VM. The Discord summary (0011) is a glance: counts and
the top five packages. What was missing is a durable, readable record of each day that can be
read on a phone and kept: which versions were reported and why, what the live evaluation
says was missed, and whether collection was healthy. A private GitHub repository does that
well (history, rendering, access control), as long as nothing in it can hurt the reader and
nothing from it ever reaches the code repository.

## Decision

**One small Markdown file per UTC day** (`reporting/daily.py`), from what the data directory
already holds:

- the tick records (`data/state/ticks.jsonl`): ticks, crashed ones and failed steps (by
  name), offline ticks, runs not chained, releases seen, disk free at the last tick and the
  lowest;
- the `report.json` of each run recorded that day (by run id, which is the run's `as_of`):
  every reported version once, at its highest score, highest first, with its score, severity,
  run and rank, up to five rule ids, and one evidence line (the title of the top rule's
  finding, its path and line, and the first line of its evidence; of a diff, the first added
  line);
- the newest live evaluation built by the end of that day (decision 0019): its headline and
  the OSV-labelled versions it found unreported (`LiveReport.misses` with an OSV id), those
  new since the build before it first.

Lists are capped (`MAX_VERSIONS` 50, `MAX_MISSES` 30) and say how many were left out; a busy
day is ~20 KB. A complete day reads no clock, so it renders the same bytes from the same
files; `latest.md` (today so far) names the time it was written.

**Package text is untrusted.** Each piece is cut short, has hidden characters removed (and
flagged, as in the report pages), and is **defanged** (`util.text.defang`, the usual IOC
convention): `https://evil.example/x` becomes `hxxps://evil[.]example/x`, `www.` names and
email domains get `[.]`, an email's `@` becomes `[@]`, an IPv4 address `198.51.100[.]7`; other
schemes keep their name and lose the colon (`ssh[:]//`). That matters because GitHub links
`https://`, `www.` and `a@b.c` in plain text, with no markup, so escaping Markdown alone is not
enough. Then it is either Markdown-escaped (titles, paths) or put in an inline code span it
can't close (names, versions, snippets, OSV ids, run ids), inside which nothing is linked. In
`name@version` the `@` is kept: it is inside a code span. Tests check every rendered summary
against the patterns GFM links (`tests/conftest.py`, `linkable`), plus a property test of
`defang` over random text.

**Publishing** (`reporting/reports_repo.py`) is `collect`'s last step, after the tick is
recorded and the Discord posts, when `KITSUNOX_REPORTS_REPO` (environment or `.env`) names a
clone:

1. write `daily/YYYY-MM-DD.md` for every complete UTC day of the last 7 (from the first day in
   the tick log) whose file is not in the clone yet, and a day with no tick says collection was
   down. Gaps between recorded ticks longer than the schedule's interval plus 30 minutes (90
   minutes for the hourly timer; decision 0027) are named as missed ticks (a
   failed unit, the machine down), and a day the tick log no longer covers (it keeps the last
   336 ticks) says so instead of "Ticks: 0". A day already written is rewritten only when its own runs' reports changed: each file
   ends with an HTML comment holding a fingerprint of them (`daily.reports_fingerprint`: each
   run of the day and its `report.json` digest, or none yet). So a run of day D whose report is
   written after D's file (a catch-up resumed the next day, a run whose stages were skipped for
   disk, a rebuilt report) is added to D's file at the next tick;
2. rewrite `latest.md` with today so far;
3. `git add` (only those paths, never a removal), `git commit` (a fixed message, `Kitsunox
   daily summary`) when something changed, then `git push origin HEAD`.

A failed push is logged and the commits wait in the clone: the next tick pushes them. A push
refused because the remote moved on (a README added on GitHub, an edit to `latest.md`, another
clone's push) is rebuilt on the remote, never merged: `git fetch` of the branch, then
`git reset --mixed` to it (the remote's history and tree in the index, this clone's files left
in the work tree), the owned paths (`latest.md`, `daily/`) staged and committed over it,
`git reset --hard HEAD` so the work tree matches, and one more push. The tool owns those files,
so its versions win; everything else on the remote stays. Until the ultrareview of PR #1 this
was `git pull --rebase`, aborted on a conflict: since every tick rewrites `latest.md`, one
remote change to it conflicted again on every tick and the push never recovered. If the fetch
fails, or the remote has nothing the clone lacks, the push simply failed and is retried.
Anything else that fails is logged as `reports repo: FAILED (...)`; the tick is never
affected. That covers every exception of the publish step, a `KITSUNOX_REPORTS_REPO` that
can't be expanded (`~nosuchuser/...`, which raised `RuntimeError` and failed every tick)
included; only a `DiskSpaceError` propagates, as everywhere in `collect`.

Git runs as a subprocess with an argument list, never a shell; nothing from a package reaches
a command line (the message is fixed, the paths are dates; a test records every command).
Hooks are off (`core.hooksPath=/dev/null`), signing too; nothing can prompt
(`GIT_TERMINAL_PROMPT=0`, `SSH_ASKPASS_REQUIRE=never`, no stdin, a new session without a
controlling terminal, so ssh fails rather than asks); each command has a 120-second timeout.
`GIT_SSH_COMMAND` (the deploy key, W6) is passed on from the environment or `.env`; none is
invented, since that would override a clone's own `core.sshCommand`. The commit uses the clone's identity, or `Kitsunox <kitsunox@localhost>`
if it has none. Credentials in a URL are masked in logged git errors. A clone that holds
`src/kitsunox/`, or is the checkout the code runs from, is refused, as is a path inside a
clone rather than at its top.

`kitsunox report daily DAY` prints one day (today: so far) to stdout; it only reads.

## Options considered

- **Commit the summaries into the code repository** (e.g. `docs/daily/`): refused by the
  owner; reports are data about third-party packages, not project history.
- **Push with a library or the GitHub API**: the API needs a token with write access; git over
  SSH with a deploy key limited to this one repository needs none (W6 installs it). No new
  dependency either.
- **Link the URLs** (as the report pages do for `safe_url`): a summary is read on GitHub and on
  phones, often quickly; a malicious package's URLs are the last thing to make clickable.
  Defanged text keeps the indicator readable and copyable.
- **Rewrite every day each tick** (so late catch-ups and live evaluations show up): files
  would churn and history would mean less. Until the step 2 review a day was written once, at
  the first tick after it ended; that dropped late reports, which can be the malicious ones
  (a catch-up's run is still day D's). Now a day is rewritten when, and only when, its runs'
  reports change; a newer live evaluation or hold alone doesn't rewrite it.

## Consequences

- A run of day D whose report is written after the first tick of D+1 (a catch-up) is added
  to D's file at the next tick, within the 7 days written back. When that happens the file's
  other sections (the live evaluation, which tarballs are kept) are refreshed too.
- A labelled miss says "tarball kept (label hold)" only when the label hold holds its tarball
  and the blob is on disk now; a capture alone says "tarball captured but not in the label
  hold (it may be deleted)": retention may have deleted it before the label came.
- The misses listed are those of the newest live evaluation by the end of the day, from any
  run (labels arrive days after a release); "new" means labelled since the build before.
- The tick log keeps 14 days, so at most 7 complete days are written back; older days are
  never written. `kitsunox report daily` of a day older than the tick log says its tick data
  is no longer kept (and lists what the kept runs and reports still say), instead of zero
  ticks.
- A file someone edits on GitHub is overwritten by the next tick's version: `latest.md` at
  once, a day's file at its next rewrite. Notes belong in other files, which are kept.
- Pushing is output, like the Discord post: it never affects what a run records.
