# Stage 0: Ingest

> **Status:** implemented for npm (2026-10-27), including popularity from a weekly watchlist.

## Purpose

Turn "what changed on npm recently" into `Change` records. Each record pairs one newly published
version with the version it should be diffed against. Every byte fetched is captured so the run
can be replayed offline with identical output.

## Usage

```sh
# Continuous mode: read the feed from the last checkpoint (first run: last 400k feed positions),
# keep versions published in the 24h before now.
uv run kitsunox ingest record

# Ad-hoc range (doesn't move the checkpoint)
uv run kitsunox ingest record --since-seq 140114769 --until-seq 140117769 --window-hours 2

# Weekly: build the popularity watchlist (required by the default --popularity watchlist)
uv run kitsunox watchlist build

# Re-run offline from the run's snapshot and verify byte-identical output
uv run kitsunox ingest replay 20261027T184048Z-npm

# Chained: continue from the previous run (window starts 15 min before it ended)
uv run kitsunox ingest record --chain

# Unattended: what the hourly agent (systemd or launchd) runs (watchlist/labels refresh, chained run, prune)
uv run kitsunox collect
uv run kitsunox data prune                  # retention by data class (decision 0023), defaults:
                                            # --keep-packument-days 3 (runs pruned after, no replay)
                                            # --keep-small-tarball-days 30 (stored <= 1 MiB)
                                            # --keep-tarball-days 7, --keep-repo-days 1 (archives)
                                            # --keep-days 7 (everything else; the queue's horizon)
                                            # also deletes Stage 2/3 cache rows unused for 2 days
                                            # (SQLite, decision 0025)
```

**Live evaluation in the tick** ([0019](../decisions/0019-live-evaluation.md)): after the
stages, each run they finished gets its decision ledger (with this process's rule versions);
once a day, before the prune, `collect` backfills missing ledgers, draws the due review
samples and writes the live dataset, matrices and a results-log line under `data/eval/live/`
(see [evaluation.md](../evaluation.md#live-evaluation-phase-9)). Best-effort, and skipped when
the disk is low.

**Capture of dropped versions and their diff bases** ([0024](../decisions/0024-capture-dropped-tarballs.md)
and its W10 addendum; `stages/capture.py`). Right after Stage 2, the tick fetches, as data
only, the tarball of every version no Stage 2 batch holds (its package had no version gate 1
passed) whose declared unpacked size is known and at most 1 MiB, so a late OSV label on a
dropped version still finds its code. Since step 3 (W10) it also fetches each such update's
**diff base** (`change.previous`, at most 1 MiB declared too), so the version can be replayed
offline through the full analysis (`kitsunox funnel replay RUN NAME@VER --data-dir DIR`,
[evaluation.md](../evaluation.md)), which tells a gate-1 miss apart as gate-caused or
rule-caused. Each tarball URL is fetched once (a base that is itself a captured version, or
the base of two, once), integrity-checked against the registry's digest, stored through the
immutable index and recorded in the run's `capture-snapshot.json`; `capture.json` counts the
bases apart (`bases`, `bases_captured`, `bases_bytes`), and the tick's stages line says
`capture: N of M tarballs of small versions Stage 1 dropped and their diff bases (B of C bases,
X MB) (Y MB)`. The live decision ledger takes `tarball` and `base_tarball` from it, so the
label hold keeps both for a labelled version. Measured on two copied runs of 2026-12-17
(`/srv/kitsunox/notes/step3/w10-capture-bases.json`): 85% of the captured versions are updates
with a small base; the bases add 85% to the capture's fetched bytes (~2.0 GB a day on top of
~2.4 GB) and ~60% to its new storage (~1.5 GB a day: 22-32% of the bases are already kept,
captured or read in an earlier run). Since 2026-12-29 versions of 1 to 16 MiB follow, within a
budget a run, a time limit and a disk floor, in `capture-large-snapshot.json` (0024 addendum 2;
about 24 GB a day, 30 to 45 s an hourly run); the log line then ends with
`; N of M of 1 to 16 MiB (B of C bases, X MB), K skipped (budget K)`.

**Scheduling.** On the VM, collection runs as an isolated **system** service since step 2
(decision [0027](../decisions/0027-isolated-deployment-and-storage-tiers.md),
[tools/deploy/README.md](../../tools/deploy/README.md)): `kitsunox-collect.timer` runs
`/opt/kitsunox/venv/bin/kitsunox collect --data-dir /srv/kitsunox/data` hourly as the
`kitsunox` system user, from read-only code, able to write only the data directory, the reports
clone and the NVMe cache (`ProtectSystem=strict`, `ProtectHome=yes`, `UMask=0002`, capped at
`MemoryMax=13G`), with every `--keep-*` option written into the unit. `sudo
tools/deploy/install.sh ...` sets it up (and disables the user timer below with
`--uninstall-user-timer`); `kitsunox schedule system` writes its units; `sudo
/opt/kitsunox/app/tools/deploy/update.sh REF` deploys new code between ticks. Check it with
`systemctl list-timers kitsunox-collect.timer` and `systemctl status kitsunox-collect`.

From 2026-10-29 until then, and still for a plain checkout, it was a systemd user timer:

```sh
uv run kitsunox schedule systemd --keep-days 1 --keep-repo-days 1   # writes ~/.config/systemd/user/kitsunox-collect.{service,timer}
systemctl --user daemon-reload
systemctl --user enable --now kitsunox-collect.timer
sudo loginctl enable-linger "$USER"                     # keep ticking while logged out
systemctl --user start --no-block kitsunox-collect.service   # a tick now, without waiting
```

The service is `Type=oneshot` at low CPU and I/O priority. The timer fires `--interval-minutes`
(60) after the previous tick *started*. A tick that runs longer is never started twice; the next
one follows as soon as it ends, and `DataDir.lock()` guards the data directory regardless.
Remove it with `systemctl --user disable --now kitsunox-collect.timer`. Check it with
`systemctl --user list-timers` and `journalctl --user -u kitsunox-collect`.

On macOS (the laptop, until 2026-10-29), the same job is a launchd agent:
`uv run kitsunox schedule plist > ~/Library/LaunchAgents/local.kitsunox.collect.plist` and
`launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/local.kitsunox.collect.plist`. Remove
it with `launchctl bootout gui/$(id -u)/local.kitsunox.collect`.

Either way, the log is `data/logs/collect.log`. The isolated system service on the VM
(`tools/deploy/`, decision 0027) logs to the journal instead (`journalctl -u kitsunox-collect`):
it must never log to a file it can write, since systemd opens that file as root. Design:
[0006](../decisions/0006-scheduled-collection-and-retention.md).

**Run updates.** If `KITSUNOX_DISCORD_WEBHOOK` is set (in `.env` or the environment), the first
tick of each UTC day posts a summary of the day before to that Discord channel: ticks (crashed,
with failed steps, offline), runs and versions, what was reported as review items (M2) and
releases (M1) with the items by severity (a version two overlapping runs reported counts once;
step 4 W16, [decision 0036](../decisions/0036-review-item-unit.md)), the top items, chain gaps
and network skips. Each tick appends a line to `data/state/ticks.jsonl` for it;
`data/state/notify.json` remembers the last day posted, and `data/state/tick-started.json` when
the last tick started, so the next one can report a tick that was killed (decision 0047). A
crash is posted right away, at most once a day; a run given up always. `--notify-each-tick` also posts the old brief update after every tick;
`--no-notify` turns posting off. A skipped tick posts nothing. Package names are escaped and
mentions disabled, and the URL is never logged. See
[0011](../decisions/0011-run-notifications.md).

Output lives in `data/runs/<run_id>/`:

| File | Content |
|---|---|
| `manifest.json` | `RunManifest`: window, feed range, tool version, snapshot and output hashes, counts |
| `snapshot.json` | Every HTTP response the run used (request key → blob hash, status, fetch time) |
| `changes.jsonl` | One `Change` per line, sorted by (ecosystem, name, version) |
| `skipped.jsonl` | Packages that couldn't be processed, with the reason |
| `retention.json` | Only on pruned runs (older than the packument lifetime, 3 days; decision 0023): the pinned snapshot entries. `changes.jsonl` is then `changes.jsonl.zst`, the intermediate stage outputs (`triage.jsonl`, `batches.jsonl`, `static.jsonl`, `ast.jsonl`) are deleted, and the run can't be replayed |

The manifest's `changes_sha256` is the SHA-256 of the `changes.jsonl` lines followed by the
`skipped.jsonl` lines, joined by newlines; `ingest replay` recomputes it from the replayed
records. Since 2026-11-08 it is hashed a line at a time (`changes_digest`), so neither recording
nor replay holds the run as one string: the joined string had taken ~6x the file's size once a
line held an emoji. The formula is unchanged, so older runs still replay.

Response bodies live once in `data/blobs/`, zstd-compressed and addressed by SHA-256.

## How it works

```mermaid
sequenceDiagram
    participant CLI
    participant Run as core.run
    participant Npm as NpmEcosystem
    participant F as HttpFetcher
    CLI->>Run: record_ingest(as_of, window, range)
    Run->>Npm: feed_head()  (unless --until-seq)
    Run->>Npm: list_changes(since, until)
    Npm->>F: GET replicate /_changes?since=… (paged, 10k/page)
    loop each changed package (8 threads)
        Npm->>F: GET registry.npmjs.org/<name>
        Npm-->>Run: Changes for versions with time[v] in window
    end
    Run->>Run: sort, write changes.jsonl / skipped.jsonl / snapshot / manifest
```

1. **Feed range.** `until` = `--until-seq` or the feed head. `since` = `--since-seq`, else the
   saved checkpoint, else `until − lookback`. Only the default (checkpoint) mode advances the
   checkpoint. A chained run reads at most `MAX_RUN_FEED_SPAN` (250,000) positions: after a
   long gap the catch-up is split over several runs, each with the
   whole gap's window (the checkpoint keeps the earlier `as_of` until a run reaches the feed
   head, recorded as `feed_head`). See the 2026-11-08 addendum to
   [0006](../decisions/0006-scheduled-collection-and-retention.md). It also takes at most
   `MAX_RUN_CHANGES` (30,000) changes: packages in feed order, whole, until the next would pass the
   cap ([Runs bounded by size](#runs-bounded-by-size)). A slice whose stages
   later hit the blob store's floor is given up (`stages-given-up.json` in its run directory;
   0006 addendum 2026-11-24), so it can't hold up every later run's stages. So is a run whose
   Stage 4 had to be ended three times
   ([0047](../decisions/0047-stage4-memory-and-stall-guard.md)), and one that isn't finished in
   time ([0052](../decisions/0052-going-back-and-held-out-review.md); the limits are under
   [Runs bounded by size](#runs-bounded-by-size)).
2. **Feed.** `_changes` returns `{seq, id}` only (see
   [decision 0002](../decisions/0002-data-sources.md)). A package appears once, at its latest
   sequence. `_design/` documents are ignored. Paging stops if the feed doesn't advance.
3. **Packument.** One full packument per package (`Accept: application/json`). A 404 means the
   package is gone, and yields no changes.
4. **Window.** A version is "recent" if `window.start < time[version] ≤ window.end`. The window
   ends at `as_of`, which is recorded, so replay never reads the clock.
5. **Previous version.** Among versions published *before* the new one: the highest semver lower
   than it, so a backport like 1.4.1 published after 2.0.0 is diffed against 1.4.0. If none
   qualifies, the most recently published earlier version is used. No earlier version means a
   brand-new package (threat-model shape B).
   **A partial publish is passed over** (diff base 2, since 2026-10-30): a candidate with under
   a quarter of the files (`dist.fileCount`; else `dist.unpackedSize`) of both the new version
   and the release before it, at most 3 in a row (`Packument.previous_version`). The case:
   `@nutui/nutui-react-taro@3.0.24-cpp-beta.3` shipped 166 of 5,215 files, so `beta.4` looked
   as if it had added the build, a postinstall and a dependency that `beta.2` already had
   (score 20, rank 1 of the first VM day). A release only smaller than the new one is kept, so
   a release can't push its own diff base back by being large (to an older version that
   already had its install script, say). The rule is recorded per run
   (`RunManifest.diff_base`; runs recorded before it read as 1) and a replay uses the run's.
   On the first VM day it changed the diff base of 41 of 101,232 updates (13 reported).
   **A platform build is passed over** (diff base 3, since 2026-10-31) for a release that
   isn't one: a prerelease naming an OS and a CPU (`0.5.4-latest-windows-x64`,
   `0.1.19-linux-x64`, `0.2.19-daily.20261029.win32-x64`; `packument.platform_build`).
   `@ozyman42/ozy-cli@0.5.4` was diffed against `0.5.4-latest-windows-x64`, published just
   before it with one platform's binary and no postinstall, so its own postinstall read as
   added (HIGH). 40 of 228,298 changes on the first two VM days had such a base, 8 of them
   reported. A platform build is still analysed itself, and is still the base when nothing
   else qualifies.
   **Diff base 4** (2026-10-31) counts OpenHarmony builds as platform builds
   (`0.2.19-daily.20261030.ohos-arm64`): `@bitfun-test/bitfun`'s daily release was diffed
   against one and its postinstall read as changed (HIGH).
   **A prerelease named by a commit id follows its own line** (diff base 5, 2026-11-08;
   [round 2](../proposals/precision-round2.md) F8): when a dot- or hyphen-separated part of
   the prerelease is 7 to 40 lowercase hex digits with a letter and a digit
   (`0.7.6-canary.2936b07`, `1.0.0-741727bc1`, `0.14.3-dev-12a46af.0`;
   `packument.commit_line`), the base is the latest earlier publish on the same line: the
   same core version and the same prerelease text before the commit id (`canary.`, `dev-`,
   or nothing). Semver compares such ids as strings, so "the highest version below" was an
   arbitrary canary, often days older: `@astryxdesign/cli@0.7.6-canary.2936b07` was diffed
   against `0.7.6-canary.2782f99` (the hash that happens to sort just below), and each of its
   canaries read as changing its install code. Channels stay apart
   (`0.0.0-experimental.<sha>` vs `0.0.0-next.<sha>`), and a number before the id stays in
   the line (`beta.60.90c6f7c6`), since numbers already sort. The first publish on a line, a
   stable release and every other version keep the usual base; stubs, platform builds and
   partial publishes are still passed over. All-digit ids (`nightly-8627589-20261104`) are
   left out: they can't be told from build numbers or dates. A better base can hide a change
   only if an earlier publish on the line already had it, and that publish was diffed (and
   reported) itself. Measured on the live verdicts
   (3,032 reported): 242 are on a commit line, all benign, and 199 get a new base;
   `pipeline+4` with today's code reports 21 of them with the old base and 3 with the new
   (-18). On the six unpruned runs of 2026-11-07/08, base 5 changes the base of 2,846 of
   4,859 commit-line changes and reports none of them (0 new reports). The rule is recorded
   per run (`DIFF_BASE` 5); runs recorded with 4 replay with 4.
6. **Popularity** (existing packages only; brand-new packages have no history). Three modes:
   - `watchlist` (default): membership in the newest watchlist built no later than `as_of`. The
     run records its id and SHA-256, and replay fails if the file has changed. No network.
   - `api`: per-package npm downloads API lookups for a fixed 7-day period ending 2 days before
     `as_of`. Bulk for unscoped names (128/request). Scoped names are one request each, paced to
     0.5 s apart (the API returns 429 on bursts). Successful responses are cached across runs.
     Slow: see [decision 0003](../decisions/0003-popularity-watchlist.md).
   - `none`.

   `Popularity.watched` is what the Stage 1 forward policy will use (cutoff ≥10k weekly).
7. **Snapshot of each version.** `PublishInfo` (publisher, trusted-publisher provider, staged-publish
   approver, provenance present, `gitHead`, maintainers), `ArtifactRef` (tarball URL + integrity;
   non-HTTPS URLs are refused), and the manifest minus `readme`. The repository URL is
   normalized to `https://github.com/<owner>/<repo>` where possible, dropping any monorepo
   sub-path.

### In a tick: a process of its own

`collect` runs the ingest and Stages 1 to 3 each in a process of its own (`stages/steps.py`,
[decision 0053](../decisions/0053-stages-in-their-own-processes.md)), as Stage 4 already was. Python keeps
most of the memory a stage has freed, and the ingest of a 78,000-change slice leaves about 2.6 GB
of it behind (extrapolated from an eighth of one). Outputs are the same.

| Stage | Ended after | Counts as progress |
|---|---|---|
| 0 (ingest) | 30 minutes without progress | a package done, also one that failed; a piece of a download |
| 1 | 2 hours without progress | a dependency lookup done, also one that failed; a piece of a download |
| 2 | 30 minutes without progress | a version, also one whose files failed; a piece of a download |
| 3 | 4 hours without progress | a batch done, in the run's order |

A stage that is ended, or whose process dies, is logged, recorded and alerted as an ended Stage 4 is
([correlate.md](correlate.md#in-a-tick-a-process-of-its-own-ended-if-it-stalls)), and leaves no
partial output. The next tick resumes the run; an ended ingest recorded nothing, so the next tick
covers its range. There is no limit on attempts here: a run not done in time (72 hours for Stage 2,
6 days for the rest) is given up.
The capture after Stage 2 runs in the tick's own process.

**The prune waits for Stage 2.** Its snapshot, written when it ends, is what tells the prune which
tarballs the run needs. While a run's Stage 2 is still to be finished, the daily prune is put off (the
journal says `prune: put off, Stage 2 of <run> is not finished`); the caches are pruned as usual. Below
60 GB free it prunes anyway.

## Runs bounded by size

Every stage's memory and time grow with the run, and positions in the feed don't bound the changes
in them ([0054](../decisions/0054-runs-bounded-by-size.md)). So:

- **A chained run ends before the package that would take it past 30,000 changes.** Its
  `cursor_until` is the last package it took, and the tick's next run goes on from there, until one
  reaches the feed's head. The log says `catching up (N of the feed left)` for each run but the last.
  Unchained runs and explicit ranges have no cap.
- **A larger run is cut into parts before Stage 1** (`core/split.py`): one an older build ingested, or
  an unchained one. The log says `split RUN: 8 runs (29999, ... changes), FIRST to LAST`. Each part is
  an ordinary run of whole packages, dated from the tick's start, with a copy of the parent's
  snapshot. `ingest replay` works on the parts and on the parent.

| File | In | What |
|---|---|---|
| `split.json` | the parent | The plan: each part's id, date, feed range and size. `complete` once all are in `runs/`; until then the next tick continues. No parts: a single package, which is staged whole. |
| `stages-given-up.json` | the parent | So that no version of the code runs stages on it. Its reason says it was cut and nothing is lost. |
| `part.json` | a part | The parent, the part's number, and the feed range whose pages its snapshot holds (`replay_ingest` lists that range and keeps the part's). |

**Before any stage, a tick fetches the tarballs of every run not read yet** (`stages/prefetch.py`,
[0056](../decisions/0056-tarballs-before-any-stage.md)): the versions of at most 1 MiB declared, then those of
1 to 16 MiB of new packages, the run with the oldest unread release first. It reads nothing in them. What is
stored already is skipped, and it stops at the tick's 6 hours and below 60 GiB free. The log says
`prefetch: N tarballs of M waiting runs fetched before their stages (... MB), K stored already`, and what it
left. A run whose changes can't be read is left out and named (`RUN not read (why)`); the others go on. The requests go
into the run's `static-snapshot.json`, which Stage 2 writes anew when it ends.

**A tick with more than one run to finish** then does Stages 1 and 2 and the capture of every new run
(`stages 1-2: ...`, with the run's id when there are several), and of older ones with a release that has had no
tarball for 36 hours. A part counts from its releases, not from the day it was cut. Then
it finishes all runs, oldest first. Once it has finished one and run for 6 hours (`TICK_STAGES_FOR`), it
starts no more: `stages: ... left to the next tick`. A run waits up to 72 hours for its Stage 2
(`STAGES_CATCH_UP`), and up to 6 days for the rest (`READ_CATCH_UP`). The prune leaves it whole
meanwhile, with the tarballs Stage 2 fetched for it. After that: `stages: RUN GIVEN UP, unfinished after ...`.

A run's `as_of` is the time its ingest starts, not the tick's start, so the releases of the minutes in
between are in its window.

## Safety

- Packuments are untrusted. Every field is type-checked, and wrong types are ignored instead of
  trusted (see `tests/fixtures/npm/packument_basic.json`). A package that raises anyway is
  recorded in `skipped.jsonl` instead of crashing the run.
- Network failures are different from bad data. A package skipped because the network failed
  (`transient: true` in `skipped.jsonl`) goes into the checkpoint's retry list. The next
  chained run fetches it again. If more than 20% of a run's packages fail that way, the run
  writes nothing (`IngestDegradedError`). See
  [0009](../decisions/0009-network-failure-handling.md).
- Tarballs (fetched by later stages through `NpmEcosystem.fetch_artifact`) must carry a digest.
  They're verified against `dist.integrity` (or the legacy `shasum`) and extracted **in memory**
  by `util.archive.extract_tar_gz`:
  - Unsafe paths, links, devices and FIFOs are reported, not extracted.
  - Entries a strict tar reader would miss (after an end-of-archive marker or an invalid header)
    are still extracted, and recorded as `anomalies`. Trailing non-zero data and truncated gzip
    streams are rejected or flagged too.
  - Size, count and ratio limits stop archive bombs.
  - Trailing data after the gzip stream is rejected.
  - Nothing is written to disk or executed.
- Replay installs a transport that fails any network request.

## Measurements (2026-10-27, single live sample)

| Metric | Value |
|---|---|
| Feed positions → packages | 3,000 positions → ~1,070–1,210 packages |
| Packages → changes (2h window) | ~1,200 → ~1,800 (CI-driven packages publish several versions per window) |
| Brand-new packages | 45 of 1,821 changes (2.5%) |
| Trusted publishing / provenance | 724 / 612 of 1,821 new versions (~40% / ~34%) |
| Install scripts (`pre/post/install`) | 29 of 1,821 |
| GitHub repository URL | 1,236 of 1,821 (562 have none) |
| Throughput | ~1,200 packages in 34s with 8 workers (~35 packages/s) |
| Blob storage | 1.4 GB uncompressed → 119 MB with zstd (≈10×) |
| Tarball extraction | 59 of 60 random tarballs extracted cleanly; 1 returned 404 (removed after publish) |
| Replay | byte-identical (`ingest replay` digest match) |

Extrapolated to a full day (~100k packages): about 50 minutes of fetching and about 10 GB of
compressed blobs. Measured on the first real 24h run: 46.5 minutes and 5.5 GB. Retention is in
[0006](../decisions/0006-scheduled-collection-and-retention.md). A chained hourly tick took
2m23s for 70 minutes of feed (3,502 packages), and 9s for 3 minutes of feed.

## Known limits

See also [validation.md](../validation.md) for measured results.

- **npm's feed omits some publishes.** In one validation sample, 1 of 149 releases (0.7%) never
  appeared in `_changes`. A supplementary discovery source is an open question.
- **Window coverage is estimated, not exact.** The 1st percentile of packages' last-modified
  times estimates where the feed range starts (`feed_start_estimate`). Runs record
  `window_covered`, and the CLI warns if it's false. The default 400k lookback reached ~31h when
  probed on 2026-10-27.

- **Popularity is up to a week stale** (watchlist rebuilt weekly; ecosyste.ms adds its own sync
  lag). Packages with many dependents but few downloads aren't watched (dependents aren't a
  criterion yet).
- **Watchlist pages are large and slow.** Each ecosyste.ms ranking page of 1,000 packages is
  ~200 MB, and the server sometimes stalls mid-page. The watchlist fetch allows 120 s between
  bytes (`WATCHLIST_TIMEOUT`, other fetches 30 s) and responses up to 1 GiB
  (`WATCHLIST_MAX_BYTES`, others 256 MiB). The API serves at most 100 pages (decision 0003
  addendum 2026-11-24). A failed build is best-effort: the tick keeps the
  previous list and the next tick tries again.
- **Coalesced feed entries.** If a package changes again after `until`, its earlier entry moves
  past the range. The next run picks it up, but only if its publish time is still inside that
  run's window.
- **Re-processing across runs.** A package modified for an unrelated reason (dist-tag, deprecate)
  shows up in the feed again, and its in-window versions are emitted again. Chained runs add a
  15-minute overlap on purpose. Datasets dedupe across runs (the earliest run wins); runs
  themselves don't. A sliced catch-up adds more: a package that changes again during it is read
  again by a later slice, over the whole gap's window. The parts of a run that was cut don't
  overlap.
- **A capped run fetches up to 256 packages past its end** (`LOOK_AHEAD`), which the next run fetches
  again. They stay in its snapshot and are not used.
- **Full packuments are large.** Packages with thousands of versions produce multi-MB documents.
  The abbreviated format lacks the per-version `time` map and `_npmUser`, so it can't replace
  them.
- **Staged-publishing stubs.** npm creates a `0.0.0-stage` placeholder (`"stub": true`) before a
  new package's first real release; 98% of "new packages" in the first 24h run were such stubs.
  Since tool 0.2.0 a stub is never used as the previous version (so the first real release is
  shape B), but stubs are still emitted, because `stub` is publisher-controlled.
- **Repository URLs** are only normalized for GitHub. Others are kept as given.

## Tests

`tests/ecosystems/npm/` (packument parsing, previous-version choice, semver, registry adapter),
`tests/util/` (fetcher record/replay/retry, extractor safety, integrity), `tests/stages/test_ingest.py`,
`tests/core/test_run.py` (record → replay identical, checkpoints). Live check:
`uv run pytest -m network`.
