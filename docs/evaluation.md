# Evaluation

> **Status (2026-10-27):** OSV labels; datasets built from our own ingest runs; DataDog malware
> samples imported as encrypted data ([0007](decisions/0007-datadog-samples-and-follow-on-releases.md));
> baseline and Stage 1 predictors. **2026-11-08:** live evaluation (Phase 9, below).

## How to run

```sh
uv run kitsunox labels sync                  # OSV MAL- records for npm (~220 MB download)
uv run kitsunox eval build <name>            # join all recorded runs with the newest labels
uv run kitsunox samples datadog --intent 2000   # DataDog npm samples (~5 GB, kept encrypted)
uv run kitsunox eval run <name> --predictor stage1-rules   # or stage1, popularity-only, forward-all
uv run kitsunox eval run <name> --predictor full       # every stage, live code; writes the dump
uv run kitsunox eval run <name> --predictor funnel     # re-decided from the dump (also funnel@1..3)
uv run kitsunox eval split <name>                      # tuning / held-out halves (step 4, decision 0032)
uv run kitsunox eval run <name> --predictor full --subset tune [--samples-file KEYS]
uv run kitsunox eval run <name> --predictor full --osv-labels <id> --inspected inspected.txt \
    --looks-log heldout-looks.md --look-note "checkpoint 1"   # includes held-out samples: a look
uv run kitsunox eval redecide <name> --remove npm.install-download:unchanged [--low-cap-all | --low-only-mode 0028|J|K2]
uv run kitsunox eval links <name> [--pass] [--code-medium] --osv-labels <id> --inspected inspected.txt
```

- **Labels** (`evaluation/labels.py`): every OSV `MAL-` record for npm, reduced to
  `{package → (id, published, versions, ranges)}` and saved under
  `data/labels/npm/<id>.json`. Withdrawn records are dropped. Matching is exact: explicit version
  lists, or SEMVER ranges (`introduced`/`fixed`/`last_affected`). The parser is fuzzed.
  `data/labels/text/npm/<id>.json` holds the ids of the records whose text describes a behaviour
  ([0050](decisions/0050-second-recall-and-widened-records.md)); the text itself isn't kept.
- **Dataset** (`evaluation/dataset.py`): every `Change` from recorded runs is matched
  against the labels.
  - **Malicious samples:** releases a record *observes*: the version is listed explicitly, or
    falls in a bounded range, or falls in an open-ended range ("all versions") and was published
    no later than the record. See [0005](decisions/0005-label-hygiene.md).
  - **Excluded, counted in `excluded`:**
    - `registry-placeholder`: npm's own takedown stubs (`0.0.1-security`, `0.0.0-stage`,
      published by the `npm` account). OSV's open ranges match them, but they hold no attacker
      code.
    - `label-projected`: matched only by an open range from a record published *before* the
      release. That is a guess about the future, not evidence.
  - **Benign samples:** a deterministic stratified sample, N per (shape, watched) stratum,
    ordered by a hash of (dataset name, release). They are *settled* only once the label set is
    ≥30 days newer than the release, and *provisional* until then. `population` records each
    stratum's real size before sampling.
  - **Bookkeeping:** a release seen in several runs counts once (earliest run). Datasets record
    the label set's id and SHA-256. Rebuilding gives identical samples; only `built_at` changes.
- **Metrics** (`evaluation/metrics.py`):
  - A `Predictor` decides forward/clear for each change. Each report cell is
    `label/shape[/provisional]` with total, forwarded and rate (recall for malicious,
    pass-through for benign). The `*/all` rollups use settled samples only.
  - **Re-weighted pass-through:** strata are sampled equally, so the raw benign rate is biased
    towards whichever stratum is smaller in reality (watched packages). Reports also give
    `weighted_pass_through`: each stratum's sample rate weighted by its population. In the first
    run the raw popularity-only rate was 50.0% and the weighted one 13.5%.
  - **Baselines:** `forward-all` (upper bound on recall) and `popularity-only` (the watchlist
    half of the forward policy, with no detection). Stage 1 will plug in as another predictor.

### File predictors and the funnel (`evaluation/static_eval.py`, `funnel_eval.py`)

Since step 3 W7 every predictor that reads package files runs the live stages' own code on one
sample at a time, as a one-version batch: Stage 1 (`triage`, and for the predictors with intel
`intel.with_intel`, decision 0029), gate 1 (`triage.gated`), Stage 2 (`static.analyse_batch`,
which records gate 2) and Stage 3 (`ast.analyse_batch`, which records gate 3). Gate 1 decides
what Stage 2 reads, and Stage 2's own size cap (`read_mode`) makes a version too large to read
exit without files (`g2:exit:no-files:size-cap`). The evaluation's copy of the routing and the
synthetic Stage 1-3 history `pipeline+4` built for Stage 4 are gone. A sample's base is its
previous release's npm tarball; a version read whole keeps its base whole (decision 0021,
option B), as before.

| Predictor | What it decides | Stage 1 intel | Notes |
|---|---|---|---|
| `stage2-rules`, `stage1+2-rules`, `stage3-rules` | a stage's rules on every sample | no | upper bounds: no routing, no size cap |
| `pipeline` | **Stages 1-2**: Stage 1 flags it, or Stage 2 does on what gate 1 passes | no | step 1's column; the step-1 results table called it end to end, but it never ran Stage 3 |
| `pipeline+3` | Stages 1-3, no gate after gate 1 | no | step 1's column |
| `pipeline+4` | Stage 4's report, Stages 2-3 on what gate 1 passes | yes, newest label set and watchlist | step 1's column, now with the LOW fix (decision 0028) |
| `full` | as `pipeline+4` (the live shadow mode) | yes, the **dataset's** label set and the watchlist each sample was **imported** with | writes the dump |
| `funnel` | enforce mode: gates 1-3 in order, then Stage 4 on the stages reached | from the dump | the headline: entries through the gates or a git dependency |
| `funnel@1`, `funnel@2`, `funnel@3` | the funnel stopped after Stage N: a stage it reads, up to N, flags the sample (Stage 1 with its intel); no Stage 4 | from the dump | `funnel@3` is the honest "Stages 1-3" column |

`pipeline+4` and `full` differ only in the pins: `full` reads the label set the dataset was
built with (`EvalDataset.label_set_id`) and each sample's import watchlist (a DataDog set's
`watchlist_id`, a run's manifest), not the newest ones, so its numbers don't move when new
labels or watchlists are synced. Neither applies the live lookup caps: a sample whose added
dependencies exceed what one package may look up in a run (`MAX_LOOKUPS_PER_RELEASE`, 40)
counts as `would_cap` (in the dump and the notes); the run-wide cap (1,000 a day) has no
per-sample meaning. Stage 4 runs the live rule set (`review.CORRELATION_RULES`) with no label
set, as live since decision 0029.

**The dump.** `full` writes `eval/reports/<ecosystem>/<dataset>--full.samples.jsonl.zst`: a
`SampleDumpHeader` line (dataset and its SHA-256, the label set, the watchlists, every stage's
rule fingerprint, the gates' fingerprint, the notes), then one `SampleRow` per sample. A row
is a ledger row (`LedgerRow`: `s1`-`s3`, `exit`, `entered`, `score_pre`, `via`, `compare`,
`would_compare`, ... from the full analysis) plus what re-deciding needs: Stage 1's own
decision before gate 1, the findings by stage, Stages 2-3's decisions, gate 2's inputs
(`GateInputs`: the install sources and whether they are unchanged, why there is no base, a
changed manifest entry point, how many runnable files changed, and the sizes of both
runnable-file indexes), the repository comparison (made when today's `wants_repo` or
enforce's `would_compare` asks), the git dependencies and `would_cap`. The `funnel*`
predictors read it and refuse a dump written for another version of the dataset; they run
no Stage 1-3 analysis, so a re-decision takes minutes, and a change to the gates (for
example `GATE_SCORE`) can be measured without reading a file. A gate that passes more than
the collector's did (Stage 2 not collected for a version gate 1 dropped then) leaves that
version where its data ends.

**Audits.** The evaluation's audit draws use the fixed test salt (`funnel.TEST_SALT`), not a
deployment's secret, so `entered=audit` only illustrates what enforce would draw; `funnel`
counts only entries through the gates or a git dependency, as the live headline does.

**`Outcome`** (`metrics.Outcome`). A predictor may answer with an `outcome()` instead of
`forward()`: its decision (`forwarded`), the first gate that does not pass the sample (`exit`,
`exit_code`, as the ledger's), how enforce lets it into Stage 4 (`entered`), whether the
funnel and full analysis report it (`funnel_reported`, `full_reported`), whether gate 2 had a
base (`base_available`), whether the report rests on `npm.known-malware.self` alone
(`self_known_only`) and the stages with a finding above INFO in that report
(`deciding_stages`).

**The report's funnel tables** (`EvalReport.funnel`, per cell, for `full` and the `funnel*`
predictors):

- `full` and `funnel` reports side by side, each with a **follow-on pair**: the evaluation
  has no follow-on pass, so the lower value is what the predictor reports, and the upper one
  also counts a follow-on sample (`ExternalSample.previous_malicious`) whose previous
  release is a sample of the dataset that was reported. A previous release that is not a
  sample can't rescue anything;
- `funnel, not full`: reports only the funnel makes (must be 0; `EvalReport.funnel_not_full`
  lists them), and `self-known only`;
- **the gates table:** per gate (`g1`, `g2`, its exit `no-files`, `g3`), the samples it
  decided (the funnel reached it), dropped, dropped while full analysis reports them (**gate
  loss**) and dropped while full analysis misses them too (**rule loss**). Gate 2 is also
  split by `base_available`. Every malicious gate loss is listed by sample
  (`EvalReport.gate_losses`);
- how the samples entered Stage 4 (`gates`, `git-dependency`, `audit`, `none`).

### The step 4 split, M3 and `eval redecide` (decision 0032)

Step 4 changes rules and judges them on DataDog, so it freezes a split first
([0032](decisions/0032-step4-evaluation-protocol.md)):

- **`eval split`** groups the third-party samples by union-find over package names and, for
  shape B, publishers (shape A joins by name only), and sends each group to the tuning or the
  held-out half by `HMAC-SHA256(b"kitsunox-step4-split-v1", "npm:" + smallest name)[0] & 1`.
  It writes `eval/datasets/npm/<name>.split.json` (pinned to the dataset's SHA-256). Our own
  runs' samples are in neither half.
- **Per-half measures** (`EvalReport.halves`, whenever the dataset has a split): per half and
  cell (`A`, `A/follow-on`, `B`, `B/follow-on`, `all`), M4 (all-sample recall), M3 (the
  OSV-labelled miss rate, by `LabelSet.match`, under the dataset's label set and the one
  `--osv-labels` names), `self_known_only`, and the same without the inspected samples
  (`--inspected`, the frozen `notes/step4/inspected.txt` on the VM).
- **Subsets:** `--subset tune|held` and `--samples-file` run only some samples; the report is
  `<name>--<predictor>--<scope>.json`, and a subset `full` run writes its own dump.
- **Held-out looks:** held-out samples are never listed one by one (`EvalReport.redacted`
  counts those left out). A run on samples that include held-out ones needs `--looks-log` and
  `--look-note`, and appends a numbered line to the log.
- **`eval redecide`** re-decides the `full` dump with findings removed (`--remove
  RULE[:unchanged]`), demoted (`--demote`), made weak alone (`--weak`), with every LOW-only
  rule capped (`--low-cap-all`, the same as `--low-only-mode J`) or under another
  `scoring.LOW_ONLY_MODE` (`--low-only-mode K2`: capped unless two account rules fired; step 4
  W14), and prints per half the samples dropped and added, with the
  OSV-labelled share. It takes about 10 seconds on `baseline-1217` (one 1 h 38 min `eval run` for the
  `full` dump first), but it only measures removals and demotions. Its result is saved as `<name>--redecide--<digest>.json`.
- **`eval links`** (step 4 W23, decision 0037) replays the link store over the dataset in
  publish order: every sample's account keys, new or changed role files and endpoints go into
  a throwaway store (read once, ~31 min for `baseline-1217`, then cached under
  `data/eval/tmp/`); the malicious samples the `full` dump reports are seeds 2 h after their
  release (`--pass`: at release, looked up at the end of the tick); a linked sample is
  re-decided with its `campaign.*` findings and seeds in turn if it is then reported and
  malicious. Prints per half the samples added, with the OSV-labelled share, and the links by
  family; ~45 s a run with the cache. Saved as `<name>--links--<mode>.json`.

### The offline live replay (decision 0032, W2)

DataDog measures what a rule catches; the replay measures what it costs on live traffic,
without waiting for ticks ([0032](decisions/0032-step4-evaluation-protocol.md#the-offline-live-replay-w2)):

1. **`replay copy --data-dir DATA --to COPY`** after each tick copies every finished run that
   isn't copied yet: its manifest, changes, snapshots, follow-on indexes, `correlate.jsonl`
   and the small files a re-score reads, every blob its snapshots name, and the label sets and
   watchlist it used (plus the newest label set). Read-only on `DATA`: copies, never links. It
   refuses to run during a tick and stops before writing if it would leave under 300 GB free
   (`--min-free-gb`; the live disk itself comes near that since the capture of 1 to 16 MiB,
   [0023 addendum](decisions/0023-retention-by-data-class.md#addendum-2026-12-29-the-large-captures-lifetime)). `COPY/copy-log.jsonl` records the GB each run added.
2. **`replay run --copy COPY --to WORKSPACE --label NAME --tier sample --next 1`** re-scores
   the next copied run of the tier offline (`rescore --offline`: every request the recorded
   inputs can't answer is refused and counted as not evaluated) in a workspace of its own (one
   per code version) and logs its minutes in `WORKSPACE/replay.jsonl`. `sample` is every 4th
   run, `full` every run; one run per gap between ticks.
3. **`replay summary WORKSPACE [--against BASE] --out FILE.json`** compares two replays of the
   same copy (default: the ticks' own outcome): M1 releases and M2 review items per run and per
   day, each rule's fires and alone-marginal, added and removed releases with their deciding
   findings, labelled releases reported and missed under the newest label set, the
   not-evaluated counts and minutes per feed-hour per stage. M2 is joined by
   `reporting/items.py`, the same function the review queue, the daily summary and the
   notifications count with (step 4 W16, [decision 0036](decisions/0036-review-item-unit.md)).
   A follow-on whose parent is outside the replayed runs is an item of its own there (an upper
   bound); a day's summary counts it on its parent's earlier day.

### Why malicious samples will be scarce at first

npm replaces malicious versions with a placeholder (`0.0.1-security`, and in the 2026-10-27 run
also `0.0.0-stage`), usually within hours. A malicious release only becomes a sample if an ingest
run recorded its packument **before** the takedown. The dataset therefore grows with regular ingest runs ("prospective labeling"). OSV
publishes about 20 new npm `MAL-` records a day (141 in the week to 2026-10-27).

The OSV npm export on 2026-10-27 had 222,848 `MAL-` records. 86% mark every version of the
package as malicious, which in practice means a brand-new malicious package (shape B).

## What we measure

For every run on the evaluation set, per stage and overall:

| Metric | Definition | Why |
|---|---|---|
| **Recall (known-bad)** | malicious changes forwarded past stage N ÷ malicious changes entering it | Missing an attack is the worst outcome |
| **Pass-through rate (benign)** | benign changes forwarded past stage N ÷ benign changes entering it | Controls cost of later stages and reviewer load |
| **Final flag rate (benign)** | benign changes in the final report ÷ all benign | The false-positive rate a reviewer actually sees |
| **Rule firing profile** | per rule: fires on bad, fires on benign | Finds noisy or dead rules to remove (CLAUDE.md "quality over volume") |

Recall is reported **separately for shape A (compromised existing package) and shape B (new
malicious package)** ([threat-model.md](threat-model.md#two-attack-shapes)). Public datasets are
dominated by shape B, so a single recall number would mostly measure typosquat detection.

## Live evaluation (Phase 9)

Datasets built with `eval build` and the DataDog samples measure rules in the lab. Live
evaluation measures what the pipeline decided **at the time**, on every version it saw, against
labels that arrive days later: OSV `MAL-` records, npm takedowns and reviewer verdicts. The design
is [proposals/prospective-labeling.md](proposals/prospective-labeling.md) (option B) and the
owner's decisions are [0019](decisions/0019-live-evaluation.md).

```sh
uv run kitsunox live ledger                       # backfill: a ledger for every finished run
uv run kitsunox live eval                         # dataset + matrices -> data/eval/live/reports/
uv run kitsunox live misses                       # labeled-malicious versions not reported
uv run kitsunox live quote RUN_ID NAME VERSION FILE LINE "words"   # confirm a payload (decision 0050)
uv run kitsunox live sample                       # draw due daily samples, list the newest
uv run kitsunox live verdict <run_id> <name> <version> benign --by claude   # sampled / missed
```

### The decision ledger (`evaluation/ledger.py`)

Run outputs are large and partly pruned, so each finished run (Stage 4 and its report complete)
is boiled down once to `data/eval/live/ledger/<run_id>.jsonl.zst`, kept for good (~90 KB for an
hourly run of ~2,200 versions). Its first line is a header: the run, `as_of`, Stage 4's
`stage_version` and rule fingerprint (`correlate.json`), the report bar, the label set and
watchlist Stage 4 used, the SHA-256 of every file read, and, when `collect` wrote it in the tick
that ran the stages, the rule fingerprint of every stage and the tool version (`pipeline`; a
backfill can't know them, so it is empty). Since step 3's funnel (W6,
[0030](decisions/0030-funnel-gates-and-audit-sample.md)) the header also has `population`
(`triaged`: one row per triaged version; a ledger written before it reads as `stage4`, the
versions that entered Stage 4, which then were every triaged version), the gates' fingerprint
from `correlate.json` (`gates`: the bar, the definitions' version, the audit rates, the
salt's SHA-256 and the mode) and `funnel_cost`, what enforce mode would have cost the run (below).
Then one row per version:

| Field | Meaning |
|---|---|
| `name`, `version`, `published_at`, `publisher`, `previous` | The release; `previous` empty = a new package (shape B) |
| `watched`, `hook`, `placeholder`, `declared_size` | On the watchlist; declares an install hook; the registry's own stand-in |
| `s1`, `s1_forwarded` | Stage 1's route: `rules`, `watched`, `new`, `hook`, `grown`, `size-unknown`, `small` (2026-11-08), `young` (step 4 W22), `none` |
| `s2`, `s3` | Stages 2 and 3: `unread`, `no-files` (size cap or fetch error), `clear`, `flagged` |
| `score`, `forwarded`, `rank` | Stage 4's score and decision; the rank in the run's report (empty: not reported) |
| `rules` | `rule_id@version:severity` of every finding above INFO |
| `tarball`, `tarball_size`, `base_tarball`, `base_tarball_size` | SHA-256 and size of the tarballs Stage 2 captured; since 2026-12-17 also, for a version Stage 2 didn't read, the tarball captured for a small dropped version (`capture-snapshot.json`, decision 0024; since 2026-12-29 also one of 1 to 16 MiB, `capture-large-snapshot.json`) and, since W10, its diff base (the 0024 addendum) |
| `exit`, `exit_code`, `stratum` | Where the funnel stops the version: the first gate that drops it (`g1`, `g2`, `g3`) or `no-files` (gate 2's exit without files), with that gate's code and stratum (`g1`, `no-signal`, `low`). Set even when an audit, a git dependency or the follow-on pass still carries it into Stage 4; empty when it passed every gate |
| `entered` | How enforce mode would let it into Stage 4: `gates`, `git-dependency`, `follow-on`, `audit`; empty: it would not |
| `batch_sibling` | Read only as a sibling in a forwarded package's batch (`s1_forwarded` is then false: Stage 1 didn't route it) |
| `install_unchanged` | Gate 2 passed it on install code equal to the previous release's (`install-code:unchanged`: what owner option A would drop; `funnel.install_fingerprint` since step 4 W10) |
| `audit_pi`, `audit_selected` | The audit draw: the chance enforce mode's audit carries the version past every gate that drops it (the smallest rate of its drops, at the run's `AUDIT_RATES`: the draw is the same number at every gate), and whether it does (every drop drawn, no exit) |
| `via` | A report's: how enforce mode would reach it, `funnel`, `follow-on` or `audit` (only through an audit draw, or, in shadow mode, not at all: the report rests on a repository comparison enforce wouldn't make). An audited version whose report rests on the follow-on is `follow-on`: enforce's follow-on pass reports it without the audit |
| `compare`, `would_compare` | The repository comparison's outcome (`ok`, `none:<reason>`, `over-budget`, `network`) and whether enforce mode would compare it |
| `score_pre` | The score the last gate before Stage 4 saw |

`s1`, `s2` and `s3` keep their meaning: what the stage's own rules flagged (`StageDecision.flagged`,
`is_flagged()`). `s1` is `rules` only when Stage 1's metadata rules flagged the version; one gate 1
passed on an intel finding or a LOW score and no route is `other`. A ledger from before the funnel
has none of the funnel fields: every version entered Stage 4, which was true.

**What enforce mode would cost** (`funnel_cost`, per run, counted from the gates' codes): Stage 2's
reads (gate 1's passes and siblings, plus the gate-1 drops an audit draws), Stage 3's inputs
(read with files and passed or drawn at gate 2; a drawn gate-1 drop that Stage 2 never read in
shadow mode is counted, since gate 2 never saw it), Stage 4's work set (an `entered` other than
`audit`), the audits and `would_compare`; and beside them what the tick did: Stage 2 and 3
reads and the repository comparisons tried.

A re-scored run (`kitsunox rescore`) is ledgered as the tick scored it (`before-rescore/`); its
current outputs go to `<run_id>.rescored.jsonl.zst`, used only for a secondary recall figure.
The ledger streams `correlate.jsonl` a line at a time and is a pure function of the run's files.

### The live dataset and the matrices (`evaluation/live.py`)

`kitsunox live eval` (and `collect`, daily) joins the ledgers with the newest label set and
writes `data/eval/live/datasets/live-<labels id>.jsonl.zst`: a header with the SHA-256 of every
input (the label set and every earlier one, the takedown log, the verdict lines used, every
ledger), the runs with their rule fingerprints, and the runs that never finished; then one row
per version with every label source attached. `as_of` is the label set's `fetched_at`; verdicts
recorded after it are not used. Rebuilding from the same files gives the same bytes. The
report goes to `data/eval/live/reports/live-<id>.json` and `.md`, and a line to
`data/eval/live/log.jsonl` (`collect` never edits `docs/`).

**Population.** Each triaged version of a finished run (the ledger's rows; before the funnel
each one entered Stage 4), once, in the first run that recorded it. A **window** is the runs whose `as_of` falls in `[start, end)`: A is
2026-10-29 to 2026-11-04, B (the rule freeze, [0019](decisions/0019-live-evaluation.md)) is
2026-11-25 to 2026-12-02, a fresh unbroken week after a host outage cut the first freeze week
(B0, 2026-11-16 to 2026-11-23, 80 runs to 11-19 07:44Z; decision 0019 addenda 2026-11-10 and
2026-11-23). `all` is every window together. A version captured more than 6 hours
after its release (the first VM run's 24-hour window, the 4-day catch-up of 11-07) is counted
in a separate `catch-up` group, not in any window: npm may already have removed the malware, so
its recall is survivor-biased. Every evaluation also has a `funnel` window: from the first run
whose ledger records the gates to the end of the newest run's day (`funnel_window`).

**Flagged** = in the run's report as the tick wrote it (`before-rescore/` for a re-scored run),
reached the way enforce mode would reach it: `via` `funnel` or `follow-on` (W6). A report only an
audit draw would make (`via` `audit`) is in the queue, tagged, but out of the headline; the
`operated` matrix (strict truth) counts every report, audit catches included. Before the
funnel every report counts. The row "flagged = current report" uses the report after
re-scores, for recall.

**Reported only by the package's own OSV record** (`npm.known-malware.self`, round 12 P,
[proposal](proposals/self-known-malware-round12-P.md)): that rule reads the same OSV labels the
matrices are graded with. A version it alone reports (`LiveSample.self_known_only`) is
flagged only where a reviewer verdict decides the truth. "Alone" means that without its finding
no other MEDIUM-or-above finding outside `WEAK_ALONE` is left, and the score less 5 is under
`REPORT_SCORE`; it is read from the ledger's `rule@version:severity` entries. Since
2026-12-29 the same holds for `npm.known-malware.previous` (weight 3), which reports the release
after one OSV names, and for a version both rules report ([decision 0049](decisions/0049-channel-redirect-after-labelled.md)).

| Matrix | A version the rule alone reports |
|---|---|
| OSV truth, OSV only | not flagged (an OSV-labelled one is a FN) |
| Strict and behaviour, verdict `malicious` / `benign` (or a legacy `unwanted`) | flagged (TP or FP as usual) |
| Strict and behaviour, no verdict (truth falls back to OSV) | not flagged |
| `/best`, `/worst` with an `unverified` verdict | flagged (the bound decides) |
| by shape | as the strict headline |

Each window counts these versions ("Reported only by the package's own OSV record"). The
funnel, the miss causes and `live misses` still treat them as reported: they are in the queue.

**Truth** for a version, in this order (`live.truth`). Verdicts are `malicious`, `benign` and
`unverified` ([0015](decisions/0015-reviewer-verdicts.md)); [0031](decisions/0031-unwanted-removed.md)
removed `unwanted` and made **strict truth the headline** (`live.HEADLINE`). Behaviour truth,
the headline until then ([0019](decisions/0019-live-evaluation.md), addendum 2026-11-08), stays
as a secondary matrix, only for continuity with window B: it differs only on legacy `unwanted`
records, which it counts as positives.

| | Strict (**headline**, `strict`) | Behaviour (`behaviour`, secondary) | OSV truth | OSV only |
|---|---|---|---|---|
| npm placeholder (`0.0.1-security`, `0.0.0-stage`) | excluded | excluded | excluded | excluded |
| verdict `malicious` | malicious | malicious | malicious | ignored |
| legacy verdict `unwanted` (none recorded since decision 0031) | benign (an OSV record doesn't change it) | malicious (an OSV record doesn't change it) | used only without an OSV record, as benign | ignored |
| verdict `benign` | benign (an OSV record doesn't change it) | benign | used only without an OSV record | ignored |
| verdict `unverified` (and legacy `inconclusive`) | excluded (bounded below) | excluded (bounded below) | as no verdict: the rows below | ignored |
| OSV record *observes* it ([0005](decisions/0005-label-hygiene.md)) | malicious | malicious | malicious | malicious |
| OSV record only *projects* onto it | excluded | excluded | excluded | excluded |
| npm takedown after it, no OSV | benign (malicious in the "+ takedowns" row) | same | same | same |
| none of these, released ≥ D days before `as_of` | benign | benign | benign | benign |
| none of these, younger | excluded (provisional) | same | same | same |

**Widened records** ([0050](decisions/0050-second-recall-and-widened-records.md)). OSV sometimes
widens an old record to every version. For a release that was already out, that is evidence, so it
counts as observed: it must have been published by the time we fetched the last label set that had
the record without that range (`LiveSample.osv_widened`). A release from after that date stays
projected, and so does one whose record always had the range in our sets.

**Recall on records that describe a behaviour**
([0050](decisions/0050-second-recall-and-widened-records.md)). Under the headline each window has a
second recall (`WindowReport.described`), over the headline's positives whose OSV text describes a
behaviour (more than the sources' standard sentences):

- **Quoted:** a reviewer quoted file, line and tarball hash (`kitsunox live quote`). Quotes have a line
  of their own (`with_quotes`), in which the unresolved misses whose tarball was never stored count as
  misses: nobody can quote those, so left out they would keep the number above the headline for good.
  Nothing is ever confirmed because a rule of ours fired.
- **Campaigns:** both recalls are also given by publisher account and without the largest campaign
  (`campaign_of`: accounts whose names differ only in a last number or letter). One attacker's series is
  caught or missed together, so the intervals are too narrow for it. On 2026-12-29 one series was 39 of
  the 73 described records caught.
- **Unresolved:** everything else, in the headline as before. The report gives the reason
  (`standard text`, `text not kept`, `verdict only`), counts them caught and missed, and lists them
  by name.
- **Lowest:** the value if every unresolved miss had a payload and no unresolved catch did. If all
  unresolved releases had one, the recall is the headline's.

It isn't recall on "real" malware: being described may go with being easy to find, and a
description may be about another version of the package. For a label set synced before 2026-12-29
give raw OSV records with `live eval --osv-text DIR`; without them the report says "not measured".

**Cells.** TP = flagged and malicious; FP = flagged and benign (`fp_unreviewed`: of those, how
many have no verdict, so they are *presumed* benign); FN = not flagged and malicious; TN = not
flagged and benign. Recall = TP / (TP + FN), precision = TP / (TP + FP), FP rate = FP / (FP +
TN), each with a Wilson 95% interval. Excluded versions are counted by reason.

**Unverified bounds.** The strict and behaviour matrices each have a best case
(`strict/best`, `behaviour/best`) and a worst case (`/worst`) that put the unverified versions
back: best = the pipeline was right about each one (reported → TP, unreported → TN), worst =
it was wrong about each one (reported → FP, unreported → FN). For reported versions, where
nearly all verdicts are, that is "all unverified malicious" vs "all benign". Each true recall,
precision and FP rate lies between the two. The sensitivity rows (`strict+takedowns`,
`strict/rescored`, `strict/D3` and `/D14`; `behaviour+...` in reports written before decision
0031) use the headline. Each window also counts its versions per verdict category (malicious,
benign, unverified; a legacy `unwanted` counts as benign), and its unverified ones per reason
(`none` for legacy records). The results log's `malicious`, `recall` and `precision` are the
headline's; `LogLine.headline` names the truth (`strict`, or `behaviour` for a line written
before decision 0031).

**Also per window:** the matrix by shape (A = update, B = new package); recall by **OSV record**
(a record counts as caught if any of its malicious versions was, as the headline counts it) and by **publisher
account**, counted the same way; the D = 3 and 14 rows and how many OSV labels came more than 3 / 7 / 14 days after
the release; the **gate steps** for malicious and benign versions (below); **why each miss
happened** (below), by new package or update; **rule firing** on TP vs FP (headline reports); how many verdicts were
recorded after an OSV record or takedown was public; and the **rule sets** that scored it (Stage
4 fingerprints, full fingerprints where recorded, rules seen with more than one version, and
whether the window is single-version). **Label timing**, per OSV record from its earliest
capture: publish → capture, capture → OSV `published`, capture → the first of our label sets
that had it, capture → npm takedown (n, median, p75, max hours).

**The funnel, per window** (W6, [0030](decisions/0030-funnel-gates-and-audit-sample.md)):

- **Gate steps** (`GATE_STEPS`, they replace the old funnel): triaged; Stage 1's rules flagged
  it; passed gate 1; Stage 2 had its files; Stage 2 flagged; passed gate 2; Stage 3 flagged;
  passed gate 3; entered Stage 4 in enforce mode (not by audit); reported (headline); reported
  at all (`operated`). A gate is passed when the funnel didn't stop the version there (`exit`);
  before the funnel nothing was stopped.
- **Why missed** (`MISS_CAUSES`), for a labelled positive the headline didn't report:

  | Cause | When |
  |---|---|
  | `gate-caused` | Full analysis reports it: it was reported, but only via an audit draw, so enforce mode's gates lose it (in shadow mode every drop is carried on, so these are exact), or an offline replay (`kitsunox funnel replay`, below) reports it |
  | `rule-caused` | Every stage read its files and no rule reported it (before the funnel: Stage 2 read it with files; in an enforce run, Stage 4 too: a drop it only wrote through, such as a gate-3 drop no audit carried on, never had Stage 4's rules run on it, so the ledger can't settle it), or a replay read them and reported nothing |
  | `operational` | Its files were never read (`no-files`, Stage 2 had no files), or a replay found none kept |
  | `unknown` | A stage never read it (gate 1 drops in shadow mode are carried on as before the gates: Stage 2 doesn't read them; in enforce mode, any drop no audit carried into Stage 4), and it has not been replayed |

- **Replaying a miss** (`kitsunox funnel replay RUN NAME@VER --data-dir DIR`, W10,
  `evaluation/replay.py`). A gate-1 drop that OSV labels later was never read by Stages 2 and 3
  in shadow mode, so the ledger can't say whether the gates lost it. The replay runs the full
  analysis on that one version, offline: Stage 1 with its intel at the run's `as_of` (the label
  set Stage 1 used, the run's watchlist, the dependency records the run recorded), then Stages
  2 and 3 whatever gate 1 decided (`static_eval.analyse_sample`, the evaluation's one-version
  batch, with Stage 2's size caps and partial reads) on the tarball and diff base the run kept
  (Stage 2's snapshot, or the capture of small dropped versions and, since W10, their bases:
  decision 0024 addendum), then Stage 4 over every stage's findings and over the stages the
  funnel reaches (`funnel_eval.decide_row`). The network is disabled: a request the run never
  recorded, or a blob no longer on disk, makes the files unavailable. There is no repository
  comparison or git dependency (their inputs are not kept). Since step 4 M2 (decision 0044) a
  version full analysis doesn't report gets the follow-on pass: its previous release as Stage
  4 left it (this run's or a run of the 7 days before), with this code's carry policy, a chain
  replayed up to 8 releases back; `ReplayRecord.follow_on` says what was carried. It writes nothing to
  the data directory (Stages 2 and 3's caches are temporary); with `--record` (the default) it
  keeps a `ReplayRecord` in `LIVE/replays.jsonl` (one per run and version, the newest replay
  wins): the outcome (`reported`, `not-reported`, `no-files`), the cause it settles, the run's
  own decision, the score and rules, the funnel's path alone, why the files or the base were
  missing, and the pipeline's fingerprints. `live eval` reads the file: a sample gets the
  replay's `outcome` (`LiveSample.replay`; a replay of the same release from an overlapping run
  counts too), and the dataset header its SHA-256 (`replays_sha256`). A replay settles only a
  miss the ledger leaves `unknown`. Smoke run on 12 versions Stage 1 dropped in
  `20261217T202225Z-npm` (scratch copy; `/srv/kitsunox/notes/step3/w10-smoke-replay.json`):
  with the run's own captures 11 of them had no diff base (the deployed capture took none), and
  with the bases captured in the W10 measurement every one had one; none reports.

- **Reports lost by each gate** (`gate_loss`, for `g1`, `g2`, `g3`, `no-files` and `compare`):
  the versions the gate stopped (`compare`: versions no gate stopped that shadow mode compared
  with their repository and enforce mode would not, `would_compare` false; a report resting on
  that comparison is one enforce loses), and of them the reports enforce mode would reach only via an audit
  (`via` `audit`), how many of those its audit draw selects, and the loss as a share of all
  reports. In shadow mode this is exact. In enforce mode only audited drops are analysed, so
  the loss is a Horvitz-Thompson estimate, `Σ y/π` over the audited drops (y = reported), with
  variance `Σ y(1−π)/π²`; per audit stratum (`g1:low` ... `g3:no-finding`, π constant within
  it) a 95% upper bound, the stratum's drops × the Wilson upper bound of reported among audited
  (`zero_bound` when none was), summed conservatively as the review sample's bound is. A stratum
  with drops and no audit leaves the bound open (`n/a`). Versions a git dependency or the
  follow-on pass let in are not at risk and not counted in a stratum.
- **Labelled positives by exit** (`positives_by_exit`): the headline's positives by where the
  funnel stops them (`passed`: nowhere), with how many the headline and `operated` reported.
- **Reports by `via`**: `funnel`, `follow-on`, `audit` (`legacy` before the funnel).

**What enforce mode would cost**, per funnel run and per feed-hour over them (the ledgers'
`funnel_cost`): triaged; Stage 2 read and would read; Stage 3 read and would analyse; Stage 4's
enforce work set; audits; comparisons tried and `would_compare`. Step 3's acceptance numbers
(Stage 4 work ≤ 2.5% of triaged, audits ≤ 2%, ≤ 130 comparison attempts a feed-hour, Stage 3
inputs ≤ 60% of Stage 2 reads) are read from this table.

### The review sample (`evaluation/sample.py`)

External labels only find the misses someone else found. To bound the rest, each finished day
gets a **label-blind** sample of its unreported versions, written once to
`data/eval/live/sample/<day>.json` with a Markdown review list. Within each stratum, versions
are ordered by `sha256("live-sample\n" + day + "\n" + "npm:name@version")` and the first n
are kept; nothing about labels, verdicts or the clock is read. A day is sampled once no run of
it can still finish.

Since the funnel (W6) the strata are where the funnel stops an unreported version, one per audit
stratum, so the audit rate π is the same within each:

| Stratum | Unreported versions | Per day |
|---|---|---|
| `g1:low`, `g1:clean` | dropped at gate 1, with or without a LOW finding | 10 each |
| `g2:low`, `g2:clean` | dropped at gate 2 (no code change) | 5 each |
| `g3:low`, `g3:no-finding` | dropped at gate 3, below the bar or with no finding | 5 each |
| `no-files` | exited at gate 2 without files | 5 |
| `below-bar` | passed every gate, below the report bar | 10 |

Rows of a ledger from before the funnel keep the score-based strata:

| Stratum | Unreported versions | Per day |
|---|---|---|
| U1 | score > 0 | 20 |
| U2 | score 0, a new package or an install hook, not watched | 20 |
| U3 | everything else | 15 |

In enforce mode a drop stratum is drawn from its **audit rows** (the drops an audit draw
carried into Stage 4, analysed in full and, from W10, held). Within a stratum π is the same for
every version, so the audited ones are a uniform sample of it and the draw a uniform sample of
those: the weights multiply, each sampled version standing for (1/π) × (audited / sampled)
versions, about population / sampled. The sample records each stratum's population and, where
smaller, how many it was drawn from (`frame`); the bound below still weights each stratum by
its whole population.

A reviewer records verdicts with `kitsunox live verdict RUN_ID NAME VERSION VERDICT`: the same
`VerdictRecord` as `kitsunox verdict`, built from the ledger row, with **rank 0** (the version is
in no report). The same command adjudicates the misses `kitsunox live misses` lists. The live
report then gives, per window (by sample day) and per stratum, the reviewed versions (those with
a malicious or benign verdict, a legacy `unwanted` one counting as benign; unverified ones
don't count) found malicious, a 95% upper bound on that share (Wilson; the exact
`1 − 0.05^(1/n)` when none was), and the population-weighted bound on unlabeled malicious
versions among unreported ones (decision 0031: the bound counted malicious or unwanted before). With a
base rate near 0.02% the sample will usually find nothing: the honest output is a bound, not a
point estimate.

### The label hold (`core/retention.py`)

Labels come a median ~22 h after our capture, but tarballs over 1 MiB are kept only 7 days
(decision 0023; until 2026-12-17 every blob of a run went after 1-2 days). Before every
prune, `data/eval/live/hold.json` is updated: every reported version's tarball and diff base,
every audited version that was flagged with its diff base (`audit`, since W10: an audit draw
carried it into Stage 4 in enforce mode, and it was reported, a stage flagged it or a finding
reached MEDIUM; `live.audit_catch`), and the review sample's tarballs, each held 30 days past
its run (until 2026-12-17 also every
captured tarball ≤ 64 KB, 80 of the 86 malicious tarballs captured in window A; retention's
30-day class for tarballs ≤ 1 MiB covers those now); versions live evaluation has
labeled malicious are held for good, and (since 2026-11-12, owner's request) so is every version
whose current reviewer verdict is `malicious`, from the next prune on: the daily report lags a
verdict by days, and of 60 malicious verdicts only 25 were held for good that day (14 more only
for 30 days, 2 not at all; 14 had already lost their tarball, 5 were never captured). Labeled
blobs are never dropped: they have their own 100 GB budget (`HOLD_LABELED_CAP_BYTES`), past
which the hold report warns. The other pins are capped at 15 GB of their own bytes (the owner
approved ~10 GB), dropping `sample` pins first, then `audit`, then `reported`; until
2026-12-17 labeled pins counted against that cap too, and by 12-02
they filled it, so every other pin was dropped (devlog 2026-12-07). See
[0006](decisions/0006-scheduled-collection-and-retention.md#addendum-2026-11-08-a-30-day-label-hold)
and [0023](decisions/0023-retention-by-data-class.md).

### Window A, provisional (2026-11-08)

Label set `20261108T151126Z`; 87 finished runs of 10-29 to 11-03 plus the 4-day catch-up
`20261107T163310Z`; built with `kitsunox live eval` into a scratch directory. **Provisional**:
with D = 7 only versions released by 11-01 15:11Z are settled benign (144,239 versions of
window A are still provisional), the misses are not adjudicated yet, and the runs were scored
by six Stage 4 rule sets (`stage_version` 5 to 8), so this is not a single-version window.

| Window A | TP | FP | FN | TN | Recall | Precision | FP rate |
|---|---|---|---|---|---|---|---|
| Behaviour truth (headline) | 37 | 1,899 | 94 | 224,444 | 28.2% [21.2–36.5] | 1.9% [1.4–2.6] | 0.8% |
| OSV truth | 44 | 1,892 | 94 | 224,444 | 31.9% [24.7–40.1] | 2.3% [1.7–3.0] | 0.8% |
| OSV only | 30 | 1,491 | 94 | 224,448 | 24.2% [17.5–32.4] | 2.0% [1.4–2.8] | 0.7% |
| Flagged = current report (re-scores) | 37 | 1,140 | 94 | 225,203 | 28.2% | 3.1% [2.3–4.3] | 0.5% |

- 758 of the 1,899 FPs have no verdict: versions the tick reported that a re-score later
  removed, so nobody reviewed them; they are presumed benign. All 1,141 reviewed FPs are
  benign verdicts.
- By shape: A (updates) 10 / 64 = 15.6% [8.7–26.4]; B (new packages) 27 / 67 = 40.3%
  [29.4–52.3]. By OSV record 25.4% [16.5–36.9]; by publisher account 55.8% [41.1–69.6].
- Misses (94): 35 updates Stage 2 never read, 10 updates without files (size cap), 39 read with
  no finding (36 new packages, mostly the `@goparrot-dashboard/*` 0.0.1 family), 10 with
  findings below the bar. None is a watched package.
- Takedowns as weak positives change nothing (every takedown we captured has an OSV record).
- 14 malicious versions were captured more than 6 h after release (catch-up group: 6 TP,
  8 FN), and 3 runs of 11-03 never finished (63,452 changes): the operational loss.
- Label timing per OSV record (75): capture → OSV `published` median 21.6 h (p75 41.9, max
  195.8); capture → npm takedown median 42.8 h (31 records).
- The proposal's hand count (34 / 134 reported) differs because the first VM run's versions
  published over 6 h before capture are now in the catch-up group and verdicts decide
  disputes.

## Data sources

### Known-bad

| Source | Gives | Code included? | Notes |
|---|---|---|---|
| [`ossf/malicious-packages`](https://github.com/ossf/malicious-packages) / OSV `MAL-` | Labels: package, affected versions, source, date | No | Thousands of npm records, still growing in 2026. Mostly shape B |
| GitHub Advisory DB, `type=malware` | Labels | No | Overlaps with OSV |
| [DataDog malicious-software-packages-dataset](https://github.com/DataDog/malicious-software-packages-dataset) | **Actual tarballs**, encrypted zips (password `infected`) | Yes | Third-party analysis counted ~3,600 npm samples. Mostly shape B. Check the license before use |
| Backstabber's Knife Collection | Tarballs (academic) | Yes | Access on request. Older samples |
| **Our own cache (prospective)** | Tarballs of recent changes we later see appear in `MAL-`/GHSA | Yes | The only reliable source of *recent* shape-A samples with a benign previous version. See below |

**Shape-A samples are the scarce part.** A compromise is only diffable if we have the malicious
version *and* the benign version before it. Registries remove malicious versions quickly. Plan:

1. **Curated incident set (small, hand-labeled):** public compromises where both versions can
   still be obtained as data, e.g. from the DataDog dataset or researcher archives. Candidates to
   check include historical compromises (event-stream, ua-parser-js, coa/rc) and the 2025–2026
   account-takeover and worm incidents. **Which of these are actually still obtainable has not
   been checked yet.**
2. **Prospective labeling:** Stage 0 caches packuments for every change, and tarballs for every
   change forwarded past Stage 1 (plus a random benign sample). A nightly job joins the cache
   against new `MAL-`/GHSA records. Matches become labeled shape-A or shape-B samples, complete
   with the prior version. This grows the dataset with exactly the kind of recent attacks the
   project targets.
3. **Synthetic shape-A cases (clearly labeled as synthetic):** take a real benign release and
   inject a known-bad pattern taken from a real sample (install hook + exfil snippet) to create
   a "compromised" next version. Useful for unit-level recall, but reported separately and never
   mixed into real-world recall.

### Benign

A stratified random sample of recent changes from the `_changes` feed, by popularity bucket
(top 1k / 1k–10k / 10k–100k / long tail) and by new-package vs. new-version. A change counts as
benign if, **30 days after publish**, it's still on the registry and has no `MAL-`/GHSA record.
That's an imperfect label, so we'll hand-review a small subset of flagged "benign" items to
estimate label noise.

Target sizes for the first iteration: ~500 known-bad (with as many shape A as we can get) and
~5,000 benign. Larger once prospective labeling is running.

## Safe handling

- Malicious samples live only under `data/eval/` (gitignored), stored **as distributed**
  (encrypted zips stay encrypted at rest).
- Decryption and extraction go through the same `ArtifactTree` safe-extractor the pipeline uses:
  no execution, path-traversal and bomb guards. Extraction targets a temp directory that is
  deleted after the run, or happens in memory.
- No `npm`, `node`, or `npx` on the host, ever. There is no dynamic analysis of samples: the
  Stage 5 sandbox was removed in step 2 ([0022](decisions/0022-stage5-removed.md)).
- `tests/fixtures/` holds **only hand-written, inert snippets** that mimic patterns (e.g. a
  `package.json` with a `postinstall` pointing at a file, a string that is a long base64 blob).
  Never real malware.
- Antivirus (macOS XProtect on the laptop; none on the Linux VM by default) may quarantine extracted samples. That's expected. Don't
  disable it. Keep samples encrypted at rest.
- The eval manifest (sample IDs, labels, source, hashes) is a small JSON/CSV committed under
  `docs/` or `tests/`. The samples themselves are never committed.

## Results log

| Date | Commit | Dataset | Stage | Recall A | Recall B | Pass-through (benign) | Notes |
|---|---|---|---|---|---|---|---|
| 2026-10-27 | Phase 3 label fixes | `first-24h` (1 run, 24h, 109,497 changes; 0 malicious, 1,500 benign, all provisional) | baseline `forward-all` | n/a | n/a | 100% | No malicious samples survive label hygiene: 41 takedown placeholders and 2 projected matches excluded |
| 2026-10-27 | Stage 1 | `day1` (4 runs; 1,500 benign; DataDog 965 A + 905 B first releases, 481 A + 1,093 B follow-ons) | `stage1-rules` | **80.1%** (follow-on 2.7%) | **58.2%** (follow-on 21.7%) | **0.6%** weighted | DataDog recall (GuardDog-biased). `npm.publisher.unfamiliar` downgraded to LOW: 2.6% → 0.6% pass-through, A recall 81.1% → 80.1% |
| 2026-12-26 | Stages 2-3 (review fixes of `static.browser-credential-decrypt` v1 and `code.disguised-process` v1 / extractor v32, before either shipped; decisions 0039 and 0040 addenda) | `sysverify@2.0.10` through the sample reader (offline) and Stages 1-3 (`analyse_sample`); the 1/8 slice of step 4's replay copy (17,574 tarballs): rule A old against new on every `GATE` file (3,289), rule B through the rule as new packages; extractor v31 against the fixed v32 on 1,017 files of 40 packages | Stages 2-3 (rule level) | n/a | sysverify: both MEDIUM, score 9 (unchanged); the reviewer's padded, mixed-quote, deeper-constant, shell-copy, `cmd /c start`, fallback, branch and table-name variants fire; the DataDog tuning half not run | rule A: 3 more files fire, all compiled cookie decryptors (two `.node` builds of `@webai-provider/browser-auth`, `@plori/cli-darwin-x64`'s binary), none matched by Stage 2's path step (binary): 0 new reports; rule B: 213 gated, 0 fires; DataDog benign samples not run | Extractor: every v31 use identical, 15 uses added (9 as before, 6 `write`); a 4 MB bundle 22.5 s (v31 22.8 s). Rule A: +0.3 s on a 12 MB bundle with a gate word. Not run: DataDog (tune, benign) and an offline replay, beside the collector's cold-cache ticks. Devlog 2026-12-26 (review fixes) |
| 2026-10-27 | Stage 1 | `day1` | `stage1` (rules + watched) | 85.6% (21.8%) | 58.2% (23.1%) | 14.5% weighted | Watched packages dominate pass-through |
| 2026-10-27 | Stage 2 | `day1` | `stage2-rules`, first set | 19.5% (31.0%) | 74.4% (67.7%) | 11.5% weighted | 2 MB file cap; 698/965 A samples had a larger new file |
| 2026-10-27 | Stage 2 | `day1` | `stage2-rules`, tuned | **71.5%** (84.0%) | **49.9%** (50.7%) | **1.0%** weighted | 16 MB cap; five rules MEDIUM → LOW. Base gone for 1,542 samples (follow-on numbers optimistic) |
| 2026-10-27 | Stage 2 | `day1` | `stage1+2-rules` (either) | **91.4%** (85.4%) | **66.1%** (55.6%) | **1.5%** weighted | Assumes Stage 2 sees every release, not only Stage 1's forwards. See [stages/static.md](stages/static.md#results) |
| 2026-10-27 | Stage 1 routing | `day1` | `stage1` (rules, watched, new, grown ≥ 64 KiB) | 93.0% (59.0%) | 100% (26.9%) | 25.8% weighted | Not flags: what Stage 2 reads. Decision 0008 |
| 2026-10-27 | Stage 1+2 | `day1` | **`pipeline`** (end to end) | **86.0%** (38.0%) | **66.0%** (22.5%) | **0.9%** weighted | Hybrid routing, 16 MB cap, `exfil-endpoint` v1. Simulation predicted it exactly |
| 2026-10-27 | Stage 1+2 | `day1` | **`pipeline`**, `exfil-endpoint` v2 | **86.0%** (38.0%) | **66.0%** (22.5%) | **0.7%** weighted | Webhook ids required, `requestbin.`; recall unchanged |
| 2026-10-28 | Stage 3 | `day1` | `stage3-rules` | **80.6%** (90.4%) | 33.7% (34.4%) | **0.2%** weighted | Capability gained + install-script code. Follow-ons optimistic (base gone) |
| 2026-10-28 | Stage 1+2+3 | `day1` | **`pipeline+3`** (end to end) | **89.7%** (38.7%) | **66.0%** (22.8%) | **0.8%** weighted | +3.7 pts on A vs `pipeline` |
| 2026-10-28 | Stage 1-4 | `day1` | **`pipeline+4`** (what is reported) | **91.1%** (38.7%) | **66.5%** (22.9%) | **0.9%** weighted | Stage 4 over every triaged version; report on MEDIUM+ or score ≥ 6. See [stages/correlate.md](stages/correlate.md#evaluation) |
| 2026-10-28 | Stage 4 | `day1` | `pipeline+4` + install hooks / dependencies vs the repo's `package.json` | **91.2%** (39.7%) | 66.5% (22.9%) | 0.9% weighted | Hooks: 53/57 malicious, 0/121 benign among comparable updates (2026-10-29, `repo.compared` v2: 51/55, 0/116) |
| 2026-10-29 | Stage 2 | `vm-day1` (1,000 A + 500 B benign, provisional; DataDog 3,444) | `stage2-rules`, `exfil-endpoint` v2 | 71.5% (84.0%) | 49.9% (50.7%) | 0.8% weighted (11 of 1,500) | Baseline on the VM's first day |
| 2026-10-30 | Stage 2 | `vm-day1` | `stage2-rules` + `static.encoded-url`, `static.function-require` (both MEDIUM 3) | 71.6% (84.0%) | **52.4%** (53.9%) | 0.8% weighted (no benign added) | +58 malicious samples (+1 A, +22 B, +35 B follow-on), **0 benign added, 0 lost**. A URL hidden as a whole base64/hex literal, and `new Function("require", body)`: what the `chai-as-*` / pino-clone family does with its second stage ([stages/static.md](stages/static.md)) |
| 2026-10-30 | Stage 1-3 | `vm-day1` | `pipeline+3` with the two rules above (analyst's run) | 89.4% (29.5%) | **67.6%** (22.8%) | 0.8% weighted (A 0.5%, B 2.8% provisional; unchanged) | Before: B 66.0%. +15 B end to end |
| 2026-10-30 | Stage 2 | `vm-day1` | `stage2-rules`, `exfil-endpoint` v3 + `webhook-placeholder` | 71.5% (84.0%) | 49.9% (50.7%) | 0.8% weighted | Same flags as v2 (0 differences). v3 alone lost 43 B samples (42 end to end, a `chai-as-*` family caught only via a Slack placeholder) for 1 benign: placeholders kept at MEDIUM under their own id instead |
| 2026-10-29 | Stage 1-4 | `vm-day1` (1,000 A + 500 B benign; DataDog) | `pipeline+4` before dependency reputation | 90.8% (29.5%) | 63.1% (22.9%) | 1.1% weighted | Baseline for the row below, same code otherwise. **Caveat (found 2026-10-30):** this and the next row ran while Stage 2 briefly had `exfil-endpoint` v3 without `webhook-placeholder`, which drops a `chai-*` family of ~31 B samples; the dependency rules' own gain is +1 A / +12 B, and the 67.8% B two rows down is with Stage 2 restored |
| 2026-10-29 | Stage 4 | `vm-day1` | `pipeline+4` + `npm.dependency.fresh-foreign` / `name-embeds-popular` | **90.9%** (29.5%) | **64.4%** (22.9%) | **1.1%** weighted (same 21 benign samples) | +1 A (`@mastra/node-audio@0.1.8`), +12 B (tea.xyz farm, `bipyruss`); 118 of the 119 `easy-day-js` samples gain a second MEDIUM reason. Benign: fresh-foreign 0/1,500, name-embeds 2 (not reported). See [stages/correlate.md](stages/correlate.md#evaluation) |
| 2026-10-29 | Stage 4 | `vm-day1` | `pipeline+4`, dependency review fixes (`STAGE_VERSION` 5, both dependency rules v2; rules `ec80d6148db6f04f`, watchlist and labels `20261029T221803Z`) | 90.9% (29.5%) | **67.8%** (22.9%) | 1.1% weighted (22 benign: +`@zerodot/discord@1.0.0`, B) | +31 B and the benign one are **not** from this change: none of the 32 gets a dependency-rule finding (checked offline); they come from the concurrent Stage 2 `exfil-endpoint` v3 / `webhook-placeholder` change (`chai-*` family), which the previous row's run predates. No sample lost. Dependency lookups: 173 names, 172 found, 1 missing, 0 failed; packuments now pinned under `data/eval/dependencies/` (172), so re-runs are offline |
| 2026-10-30 | Stage 1-4 | `vm-day1` | `pipeline+4`, every update with an install hook routed to Stages 2-3, `npm.install-hook` v2 (version-only command changes), `npm.install-script-changed`, diff base 2 (also the `chai-*` rules, added since the last row) | **96.4%** (**71.7%**) | **69.0%** (**55.3%**) | 1.4% weighted (A 1.0%, B 2.8%; 24 benign, was 22) | 1,905 -> 2,527 forwarded. Gained 611 malicious updates with an install hook (worm follow-ons whose hook was unchanged, so Stage 1 never sent their code on), 10 new packages (the `chai-*` rules), 2 benign (`glimmervoid` prereleases, a `bot${token}` Telegram reference). Lost `shoal-cli@0.4.3`: its only catch was a `console.log` banner whose version string changed |
| 2026-10-30 | Stage 1-4 | `vm-day1` | `pipeline+4`, precision pass: Stage 2 not-new and docs-only matches LOW, `code.capability-gained` v2, constant code (extractor v2), downgrade v2 + `WEAK_ALONE`, `install-script-not-in-repo` v3, inline install code | 2,496 malicious (72.5%; was 2,503) | (see left) | 20 of 1,500 benign (was 24) | -8 malicious, all follow-on releases whose series' first malicious release is still reported (`esoftplay` x5, `base_parts_ai`, `healcode-client`, `jio-payment-sdk`); +1 (`tnactgfds@0.30.5`). Live, same window: 1,769 -> 1,160 reported (-34%) |
| 2026-10-30 | Stage 1-4 | `vm-day1` | `pipeline+4`, second precision pass: `code.capability-gained` v3 (`dynamic-code` alone MEDIUM only via `eval`), extractor v3, hashed chunks, `install-script-changed` v2 (line endings); then simulated on that run's findings: LOW cap 3, docs-only matches LOW for every static rule, `non-registry` v2 | 2,494 malicious (72.4%; was 2,496) | (see left) | 18 of 1,500 benign (was 20) | -2 malicious, both caught only by the CRLF artefact ("+0 -0 lines"): `@pixui-dev/pxw@0.1.23` and `securegate-cli-tool@2.1.4`, follow-on releases whose install script is unchanged but for line endings; their earlier releases aren't in the set. The LOW cap, docs and non-registry changes lose none on top. Live: of 1,761 unreviewed versions, 1,078 still reported before this pass, about 845 after |
| 2026-10-31 | Stage 1-4 | `vm-day1` | `pipeline+4` with everything above, plus install code that follows the files a hook loads (`npm.install-script-code` v2) | **2,506 malicious (72.8%; was 2,494)** | (see left) | 19 of 1,500 benign | +12 malicious through followed files (`@emilgroup/*` SDKs, `free-anthropic-claude`, `github-badge-bot`, `aicp-tracker`, `@speedshop/sdk-api`, `string-setup-helper`), none lost; +1 benign (`domain-driver@0.8.2`). 117 malicious and 4 benign samples' install-code findings changed |
| 2026-10-31 | Stage 0-4 | `vm-day1` | `pipeline+4`, third precision pass: `install-script-changed` v3 (a loaded file counts only when it adds a risky use), `exfil-endpoint` v4 (written Telegram placeholders), Vite hashes in `unhashed`, `capability-gained` v4 (placeholder bases), diff base 3 (platform builds) | 2,503 malicious (was 2,506) | (see left) | 4 fewer benign reported | -3 malicious, all `aicp-tracker` (1.0.1, 1.1.7, 1.3.4), whose loaded files changed without a risky line; the family is still reported through 1.0.7. Benign: `domain-driver@0.8.2`, `@mastra/e2b`, two `glimmervoid` releases. A first try of `capability-gained` v4 that made `eval` LOW too cost 18 malicious (`autotel-*`, `awaitly-*`) and was narrowed. Diff base 3 changes no `vm-day1` sample |
| 2026-10-31 | Stage 2-4 | `vm-day1` | `pipeline+4`, `binding.gyp` actions and command expansions as install code, extractor v4 (`process.getBuiltinModule`, `Reflect.get(process, 'env')`), every base chunk of a name compared | 2,506 malicious (was 2,503) | (see left) | benign unchanged | +3 malicious, all `awaitly-visualizer` (2.0.2, 13.0.1, 22.0.2), run at install only through `binding.gyp` |
| 2026-10-31 | Stage 1-4 | `vm-day1` | `pipeline+4`, `publish-method.downgrade` v3 (LOW on a prerelease) | 2,506 malicious (unchanged) | (see left) | benign unchanged | The rule fires on 149 malicious samples, none a prerelease. Live: 77 of 101 queue versions reported by it alone were prereleases |
| 2026-10-31 | Stage 2-4 | `vm-day1` | `pipeline+4`, Stage 2 compares a file with no counterpart against all of the base's code (`BaseFiles.anywhere`) | 2,505 malicious (was 2,506) | (see left) | benign unchanged | -1: `esoftplay@0.0.248` moved its Telegram code into new files; 8 of the family's 22 samples still reported. Live estimate: 27 of 46 queued exfil-endpoint reports with a base cleared |
| 2026-10-31 | Stage 3 | `vm-day1` | `pipeline+4`, `install-script-changed` counting a hook's own file only when its change adds a risky line (not adopted) | 2,497 malicious (was 2,506) | (see left) | benign unchanged | -9: 8 `esoftplay` releases and `fooobar@1.0.14` edit an existing hook file without a new risky import. Dropped |
| 2026-10-31 | Stage 3 | `vm-day1` | `pipeline+4`, `npm.install-script-obfuscated` (HIGH, weight 4: a file `npm install` runs is obfuscated; on updates only new or changed ones) | 2,505 malicious (unchanged) | (see left) | benign unchanged (0 of 1,500 fire) | Fires on 96 malicious samples (72 updates, 24 new; the `@antv/*` Shai-Hulud wave's obfuscated `bundle.js`), all reported already: it raises their rank, not recall. Live estimate from report evidence: 3 queue versions (`motionchart-cli` 1.0.3 and 1.0.4, inconclusive; `@routinecrew/routinecode`, benign) |
| 2026-10-31 | Stage 4 | `vm-day1` | `pipeline+4`, `npm.dependency.known-malware` v2: a specifier only npm's `0.0.1-security` holder satisfies is LOW (weight 1) | 2,505 malicious (unchanged) | (see left) | benign unchanged | Skipping such dependencies outright was tried first: also no reporting change, but 6 of the rule's 12 malicious samples (a tailwind-icon campaign, `vite-support-kit`, all `fs: ^0.0.1-security`) lost the finding, so it stays as LOW. Live: clears 3 of the rule's 4 false positives (`modulus-security`, `modulus-firewall`, `victor-nest-resource`) |
| 2026-11-01 | Stage 3 | `vm-day1` | `pipeline+4`, `npm.install-script-obfuscated` v2 (also javascript-obfuscator's string-array rotation prologue, for renamed identifiers) | 2,505 malicious (unchanged) | (see left) | benign unchanged (0 fire) | Fires on 100 malicious samples (was 96: `analytics-browser`, `qdrant-js`, `react-native-country-select`, `tailwin`). Live: catches `sino-bc-cli`'s renamed-identifier bundle |
| 2026-11-01 | Stage 4 | `vm-day1` + live verdicts | `WEAK_ALONE` += `code.capability-gained`, `static.webhook-placeholder` (simulated over the eval dump and the current reports of every verdict) | 2,505 malicious (unchanged) | (see left) | benign unchanged | Live: 888 -> 825 benign verdicts still reported (-63), 27 / 27 malicious and 18 / 18 inconclusive kept. Last 26 ticks before it: 324 of 96,550 versions reported, 307 benign, 16 malicious |
| 2026-11-01 | Stage 4 | `vm-day1` | `npm.dependency.known-malware` v3: a UPM package's `com.unity.*` dependency is LOW | 2,505 malicious (unchanged: no sample has such a dependency) | (see left) | benign unchanged | Live: 41 `net.dreditor.*` releases in the 03:12 tick (all HIGH through `com.unity.ugui` and others) and `com.hidano.shadow-only-shader`; with v2, all four live false-positive kinds of the rule are LOW |
| 2026-11-01 | Stage 2 | captured tarballs | `static.known-signature` v1 (9 signatures from our malicious verdicts) | every captured family member matches | (see left) | 0 of 814 benign and 26 inconclusive verdicts except `calculator-preinstall-hook-demo@1.1.1` (same author's webhook); 1 of 6,004 other captured tarballs (`dependencykfeg@25.1.9`, an unreported release of a confirmed family) | Not measured on `vm-day1`: signatures from our own verdicts would only find what they were taken from there. Recall is prospective |
| 2026-11-04 | Stage 4 | `vm-day1` | `pipeline+4` (2,507 malicious reported) with a per-sample dump, for `repo.established-match` clearing install code (decision 0017) | -1 malicious if the clearing is on (2,507 → 2,506): `gina@0.7.1`, whose code is in `gina-io/gina` (2013, 11 stars, commit on the default branch) | (see left) | benign unchanged (3 same-shape benign have 0-star repositories) | Live: would clear 33 of 1,231 reported versions with a GitHub repository, 20 of 20 reviewed benign. Off (`CLEAR_ESTABLISHED = False`) until the owner decides; the finding is reviewer evidence |
| 2026-11-06 | Stage 4 | `vm-day1` | `pipeline+4` with commit history and the API (decision 0018) | 2,507 → 2,507 reported; `CLEAR_HISTORY` on: 2,506 (−`gina@0.7.1`) | (see left) | 14 → 14 (15 before the monorepo exception for version-only tags) | `no-new-commits` 60 malicious / 0 benign, `commit-after-release` 13 / 0, all already reported. Live: the clearing would remove 78 of 1,507 reports (60 reviewed benign, 0 reviewed malicious). Off (`CLEAR_HISTORY = False`) until the owner decides |
| 2026-11-08 | Stage 1 | `vm-day1` + live verdicts | `publish-method.downgrade` v4 (full weight only with a co-signal or, watched, a dropped `gitHead`), `dependency.non-registry` v3 (protocols npm can't fetch), `version.suspicious` v3 (date-shaped majors); [proposal](proposals/stage1-precision.md) | 254 / 254 affected samples still reported by `pipeline+4` (real code, also with watchlist popularity): all cells unchanged | (see left) | benign unchanged | Live, 87 runs (Oct 28 - Nov 3, every report reviewed): downgrade -74 (73 benign, 1 inconclusive), non-registry -6, version -4 reported versions; 41 / 41 malicious kept. 4-day run of Nov 7 (unreviewed): `version.suspicious` alone -316 (314 `@haybarn/*`). 0 of 53,389 OSV malware versions has a date-shaped major |
| 2026-11-08 | Stage 4 | `vm-day1` + live verdicts | `revived-with-new-dependency` v2 (LOW when the previous publisher returns with no maintainer added) on top of the Stage 1 row above | 254 / 254 affected samples still reported (all cells unchanged); 4 of the rule's 36 malicious samples get the LOW form and stay reported through other signals | (see left) | benign unchanged | Live, 87 runs: -74 reported versions (all benign). With the Stage 1 row: 1,371 → 1,213 reported (157 benign, 1 inconclusive fewer), 1,011 → 868 packages; 41 / 41 malicious kept. 4-day run of Nov 7: 1,438 → 994 |
| 2026-11-08 | Stage 4 | `vm-day1` + every recorded live run (10-28 22:18Z to 11-08 15:32Z) | `npm.dependency.missing` v1 (MEDIUM 3: an added dependency was 404 when the run looked it up, under a name unrelated to the release's; siblings INFO), `STAGE_VERSION` 12 | DataDog unchanged: fires on 1 of 3,444 (`@financials/using-dep-conf@1.0.0`, already reported); no DataDog dependency was first published after its dependent, so the set can't show the pattern | (see left) | 0 of 1,500 benign fire | Live, simulated on each run's recorded 404s: 121 releases with a 404 dependency (~11/day), 35 MEDIUM. **+16 campaign wrappers reported** (Tailwind/Animate.css template; 5 with OSV `MAL-` records, 1 malicious + 3 unverified verdicts; 0 before), +15 other reports (~1.4/day, unreviewed, private or unpublished names), 4 benign already reported; nothing lost. Not caught: 4 wrappers that require the payload without declaring it. See [stages/correlate.md](stages/correlate.md#missing-dependencies-npmdependencymissing-stage-version-12) |
| 2026-11-08 | Stage 1 | `vm-day1` + live verdicts | `version.suspicious` v4 (year major with a month-day minor, or 0 in `as_of`'s year; `YYMM` major), `dependency.non-registry` v4 (SheetJS's CDN LOW); [round 2](proposals/precision-round2.md) F5, F6b | the 21 malicious samples at risk through the two rules all still reported by `pipeline+4` (real code) | (see left) | benign unchanged | Live, real rules on the proposal's 3,032 reported versions (2,208 reported today): F5 -46, F6b -50, all benign, 0 positives lost; on all 3,211 with a verdict: -68, -53. F5 narrowed from the proposal (minor 0 only in `as_of`'s year): "minor 0 in any year" exempts 15 OSV malware versions (`2000.0.0`, `1999.0.1`, ...); as built, 0 of 53,389 |
| 2026-11-08 | Stage 4 (+ Stage 3 signal) | `vm-day1` + live verdicts | `revived-with-new-dependency` v3 (LOW with provenance; F7); `npm.install-build-tool` (Stage 3 INFO) explains `npm.install-hook` (LOW; F2), `STAGE_VERSION` 13; [round 2](proposals/precision-round2.md) | F7's 1 at-risk sample still reported; F2: none of the 433 samples reported only through install rules has build-tool-only hooks, and the 4 other malicious samples with such hooks are decided as before by `pipeline+4` (1 reported, 3 not either way) | (see left) | benign unchanged | Live, real code on the proposal's 3,032 reported versions: F7 -65 (65 packages), F2 -7 where the tarball was captured (-12 if the 5 without one have no `binding.gyp`), all benign, 0 positives lost; on all 3,211: -69, -8 (-13) |
| 2026-11-08 | Stage 2 | `vm-day1` + live verdicts | `exfil-endpoint` v6 (placeholder tunnel labels, a host among 2+ other non-endpoint domain literals: LOW; F3c, F3b), `hardcoded-ip` v3 (markup, tables, lockfiles, notices, `*.test.js`, `package.json` metadata URLs: LOW; F4b); [round 2](proposals/precision-round2.md) | the 65 malicious samples at risk through the two rules all still reported by `pipeline+4` (real code) | (see left) | benign unchanged | Live, real code (stored findings judged again on the captured tarball): F3b+F3c -43 (17 packages; simulated 33), F4b -12; with the rules on stored snippets where no tarball: -60, -20. All benign, 0 positives lost. **Round 2 together** (F5, F6b, F7, F2, F3b+F3c, F4b) on the proposal's 3,032: 2,208 → 1,985 reported (-223, 153 packages, all benign; precision 5.8% → 6.4%), with the snippet proxies -253 (6.5%; proposal: -227, 6.5%). On all 3,211 with a verdict: 2,371 → 2,109 (-262), 136 positives kept |
| 2026-11-08 | Stage 0 | live verdicts + `vm-day1` + DataDog | diff base 5 (a prerelease named by a commit id is diffed against the latest earlier publish on its line; [round 2](proposals/precision-round2.md) F8), `DIFF_BASE` 5, recorded per run | DataDog: 0 of 3,444 samples on a commit line; `vm-day1`: 94 on one, all benign (0 malicious) | (see left) | benign: see notes | Live verdicts, `pipeline+4` with today's code on both bases: 199 of the 242 commit-line reports get a new base; reported 21 → 3, **-18 benign** (7 packages), 0 positives on a commit line (0 of 137). The proposal's ~135 was mostly `@astryxdesign/cli` (119), whose reports came from an unreadable base over 16 MiB, already fixed by `d46ef27`. Six unpruned runs: base 5 changes 2,846 of 4,859 commit-line changes, 0 reported with it. Replay of two unpruned runs (diff base 4): identical |
| 2026-11-08 | Stage 4 (+ Stage 3 signal) | `vm-day1` (all 433 samples reported only through install rules) + live verdicts | `npm.install-explained` (Stage 3 INFO: S1 platform-binary launcher, S2 own-release download with a checksum, S3 agent-skill copier with the owner's three guards) explains `npm.install-hook`, `-script-changed`, `-script-code` (LOW), `STAGE_VERSION` 14; `agent.hostile-instructions` (Stage 3 MEDIUM); [round 2](proposals/precision-round2.md) S1-S3 | **0 of 433 explained** (real code, every sample; the proposal had checked 149), 0 hostile; only `@nx/key@3.2.0` has 2+ platform builds (refused: `env-all`, network off the registry) | (see left) | benign unchanged | Live, the 3,244 reported verdicts (2,107 reported with today's code), signal on the 738 captured tarballs of the 1,442 versions with an install finding, real `explained` + `decide`: **2,107 → 2,022 (-85: S1 36, S2 34, S3 15; 70 packages), all benign**; 0 malicious, unwanted or unverified lost; precision (malicious + unwanted) 4.23% → 4.41%. `agent.hostile-instructions` fires on none of them (2 benign quoting the attack before its quote/discussion guards). Measured on the stored diff base (4): a few commit-line versions among the 85 may also be among F8's 18 |
| 2026-11-08 | Stage 3 | `vm-day1` + live runs | `code.function-constructor` v1, extractor v5 (the Function constructor through `constructor`: MEDIUM for `x.constructor.constructor` or with `require`/`process`/`module` handed over, LOW for a function literal's otherwise) | unchanged: fires on 4 of 3,443 malicious, all LOW, each already reported or not routed (from a Stage 3 dump of every sample; `pipeline+4` itself ran out of memory at 8 GB in the scratch copy) | (see left) | 2 of 1,500 benign fire, both LOW: no benign sample reported | Live: `txnforge@1.0.4` and `mock-datas-lib@1.0.1` (adjudicated malicious, score 0) now MEDIUM; 3 unreviewed new catches (`jmrwd-gjdob-util`, `smfos-bskdz-util`, `tsbwt-hawsi-util` @1.0.1). No other Stage 3 finding changes on 42 reviewed malicious versions. Benign: ~3 extra reports a day (≤ 8), 0 from the constructor-chain form. See [stages/ast.md](stages/ast.md) |
| 2026-11-08 | Stage 3 | `vm-day1` + live runs | `npm.undeclared-package` v1 (INFO, weight 0), extractor v6 (packages loaded by name; `.d.cts`/`.d.mts` skipped) | unchanged (INFO reports nothing): fires on 758 of 3,443 malicious | (see left) | 64 of 1,500 benign fire; none reported | As MEDIUM it would have added 700-1,150 benign reports a day (live, 32,272 versions); the narrowest variant (undeclared, not a devDependency, not in test/template paths, and missing from npm) 8-47 a day, but it needs Stage 4's registry lookup. `tailwind-animate-engine@1.0.6` gets the INFO finding and stays unreported. See [stages/ast.md](stages/ast.md) |
| 2026-11-08 | Stage 2 | Baileys corpus + live runs | `static.channel-follow` (MEDIUM 3, "unwanted"; in `ALWAYS_NEW`); [proposal](proposals/prefreeze-recall.md) | `vm-day1`: +1 B follow-on (`violetics`) | (see left) | `vm-day1` benign unchanged | Corpus: 26 / 26 hidden auto-follow forks, 4 / 4 disclosed ones, 1 of 23 benign (`@yshtxxproject`, same code as a ruled fork). Live misses: +2 (`@sakataa/baileys@2.0.0`, `@axo_cuy/baileyss@3.0.1`). Live, 4.6 days: +11 reported, all default-on forks (unwanted; 0 FP headline, 11 strict) |
| 2026-11-08 | Stage 2 | live runs | `static.shell-startup` (`hook`, `inject` MEDIUM 3; `shell`, `code` LOW 1) | `vm-day1`: no sample changes | (see left) | `vm-day1` benign unchanged | Live misses: +2 (`@atedone/workspace-context` 0.0.12, 0.0.18; with small-update routing). Live, 4.6 days (1,421 versions with a match): +1 reported (`@heyvamz/carry`, completion installer); as MEDIUM, `shell` and `code` would add ~8 and ~2 a day |
| 2026-11-08 | Stage 1-3 | `vm-day1` | `pipeline+3`, updates ≤ 64 KiB routed (`small update`) plus `static.channel-follow` and `static.shell-startup`; before at `30b728d` (`pipeline+4` didn't fit the 4 GB cap) | 920 / 965 (393 / 481) unchanged | 612 / 905 (**606 → 669** / 1,093) | 13 of 1,500 before and after | +62 B follow-ons from the routing (existing rules), +1 from `channel-follow`; 0 lost. Live: +16.2k versions/day read, +0.14 GB/day, 2 of 6,436 sampled small updates reported (~5/day, both look benign) |
| 2026-11-08 | Stage 3 + Stage 4 | `vm-day1` (per-sample dump) + 8 unpruned live runs (29.2 h, 29,470 versions) + live verdicts | `npm.undeclared-package` v2 (INFO; extractor v7: at module load, from the entry points and the files they load) and `npm.undeclared.missing` v1 (MEDIUM 3: such a name was 404 at Stage 4's lookup; own scope, watched and siblings never asked; STAGE_VERSION 15) | `vm-day1`: unchanged (2 malicious get the finding, `react-tmedia@2.1.4`, `tailwind-state@1.0.3`, both reported already) | (see left) | `vm-day1`: 0 of 1,500 benign | Live: +1 benign report in 29.2 h (~0.8/day: `@ohos-ports/cms-components`, 21 `@smallstack/*` names npm lacks); v2 INFO on 204 versions (v1: 993). Recall: `tailwind-animate-engine@1.0.6` (+3 identical-manifest wrappers, tarballs gone; all unverified). 0 of 56 reviewed positives with tarballs changed. See [stages/correlate.md](stages/correlate.md#undeclared-and-missing-npmundeclaredmissing-stage-version-15) |
| 2026-11-08 | Stage 2 | Baileys corpus + verdict tarballs (1,522) + live tarballs (35,544) + `vm-day1` | `static.known-signature` v3: KX-0008/0009/0011 (Baileys channel follows) retired for `static.channel-follow` | unchanged | (see left) | unchanged | Every KX match also has a non-demoted `channel-follow` match: 16/16, 2/2, 1/1; 0 signature-only. Reported forks stay reported, HIGH -> MEDIUM, score -6. See [stages/static.md](stages/static.md) |
| 2026-11-09 | Stage 3 | live verdicts (750 with the rule) + `vm-day1` (629 malicious samples it fires on) | `npm.install-script-changed` v4: LOW when every changed install file differs only in volatile strings (versions, digests, dates, integrity; same URL hosts) or printed text | `vm-day1`: all 629 stay MEDIUM, no report changes | (see left) | live: 64 fewer benign reports (27 packages) | Live, today's other findings and Stage 4's `explained`/`decide`: 655 of the 750 reported → 591 (−64 benign: 50 volatile, 14 printed); 0 of 6 malicious, 3 unwanted, 27 unverified lost. Not built: comments/formatting only (−8, loses `hyrox@0.1.6`, unverified), any string-literal change (−27, loses 8 `vm-day1` samples). See [stages/ast.md](stages/ast.md) |
| 2026-11-09 | Stage 3 | `vm-day1` (per-sample scan of every sample; today's `pipeline+4` per sample for the candidates) + 12 fully captured live runs (33.2 h, 35,734 versions) + live verdicts (108 positives, 1,428 benign with tarballs) | `npm.load-fingerprint` v1 (MEDIUM 3; extractor v8, `lang/at_load.py`): a loaded file reads two of `os.hostname()`/`userInfo()`/`networkInterfaces()`/`homedir()` in code that runs at load, the loaded files use the network; not a `bin` target; on updates only if the base didn't | 0 shape-A samples fire | **+2 new packages** (`@twilio-client/twilio-client@0.0.1`, `safe-chain-test@1.0.0`), **+40 follow-ons** (32 `blocks-nextjs`); fires on 310 malicious, 268 reported already | `vm-day1`: 0 of 1,500 benign fire | Live: 4 newly reported in 33.2 h (~2.9/day, all look benign: `dsh-session-gallery`, two `@saccolabs/*-mcp`, `chatbotx-mcp`); 1 true positive already reported (`archetype-index-sdk`, score 5 → 8). Reviewed: 3 positives and 1 benign fire, all reported already; 0 reviewed benign newly reported. The text form without "at load" fired on 33-73 unreported live versions a day; a command, write or detached spawn at load was measured and not built. See [stages/ast.md](stages/ast.md#load-time-payloads-npmload-fingerprint-extractor-v8) |
| 2026-11-09 | Stage 3 | `vm-day1` (per-sample scan of every sample; `pipeline+4` per sample for the candidates) + 13 fully captured live runs (33.7 h, 37,154 versions) + live verdicts (108 positives, 1,434 benign with tarballs) + 35 live misses with a tarball | `npm.publish-at-load` v1 (MEDIUM 3; extractor v9, `lang.at_load.commands`): a command that runs at load (an `exec`/`spawn`/`execa` call or a same-file wrapper, reached at load) in the loaded files (not a `bin` target) or the install code publishes to npm; on updates only if the base didn't | 28 shape-A samples fire, all reported already | **+46 new packages** (the `*_z3n` self-publishing spam; each now score 5); fires on 105 malicious, 59 reported already (`@emilgroup/*` worm and 18 others through the install rules) | `vm-day1`: 0 of 1,452 benign fire | Live: 0 of 37,154 versions fire (0 a day); reviewed: 0 benign, 0 positives fire (none publishes); 0 of 35 live misses. Not built: publish or token text in a loaded or install file (181 unreported live versions, ~129 a day), a publish string that runs at load in any use (2 live, 5 reviewed benign: help text), token + registry `PUT` at load (fires on nothing). See [stages/ast.md](stages/ast.md#self-publishing-at-load-or-install-npmpublish-at-load-extractor-v9) |
| 2026-11-09 | Stage 3 | `vm-day1` (the 433 malicious samples reported only through install rules, per sample) + 18 live runs (17 fully captured, 38 h, plus the 4-day catch-up run; 479 versions whose install code names an agent directory) + live verdicts (202 such versions with a tarball) | `npm.install-explained` v2: S3 (agent-skill copier) only for copies into the project: no home-directory reference in the install code or hook line, no package loaded by name (decision 0015, addendum 2026-11-09); `npm.install-agent-user-wide` (INFO, weight 0) notes the home reference | 433 / 433 unchanged: S3 explained none before or after; the note fires on 1 (`aicp-tracker@1.0.7`, reported through its network and process install code) | (see left) | `vm-day1` benign unchanged | Live: S3 explained 69 versions (30 packages), v2 keeps 23; 43 user-wide and 3 undetermined (`@doist/todoist-cli`) lose it. Reports: **+0** in the 38 fully captured hours, **+7** in the catch-up run (all reviewed benign). Reviewed: **16 benign versions reported again** (14 user-wide copiers to relabel unwanted, 2 that only mention home); 0 positives change (none was S3). See [stages/ast.md](stages/ast.md#s3-v2-copies-into-the-project-only-2026-11-09) |
| 2026-11-09 | Stages 2-4 (precision round 3) | all 3,716 verdicted live versions, Stages 1-4 replayed per version with the real code (2,975 recomputed on their tarballs) + `vm-day1` (`pipeline+4` per sample on all 3,444 malicious samples, repository comparison off; the 1,312 a fix could touch re-run with the fix) | `static.exfil-endpoint` v7 (X1-X4: core-js's cited paste, `*.host` patterns, separated domain lists, OAST placeholder labels), `static.hardcoded-ip` v4 (X5: example addresses LOW, AliDNS/DNSPod/114DNS resolvers), `npm.install-build-tool` v2 (X6: `node-addon-api`/`nan` header lookups in `binding.gyp`), `npm.dependency.fresh-foreign` v3 (X7: LOW on a prerelease) | `vm-day1`: 1,309 of the 1,312 at risk reported before and after, **0 lost** (2,708 of 3,444 overall) | (see left) | live: 1,834 → 1,787 reported, **-47 benign** (46 packages, 3.1% of 1,533); 0 malicious, unwanted or unverified lost, and no positive's touched finding changes; precision 15.02% → 15.42% | [precision round 3](proposals/precision-round3.md). Rejected with numbers: Telegram tokens not written out (encoded in `github-badge-bot`, `foundry-toolkit`), echo-only hooks (4 DataDog PoCs), a narrower downgrade co-signal (`@hithink-tech/hithink-finance-cli`, unwanted), revived with popular deps (`xrpl@2.14.2`) |
| 2026-11-10 | Stages 1-4 (precision round 4, agents A-G) | all 3,716 verdicted live versions, Stages 1-4 replayed per version with the real code (today's verdicts) + `vm-day1` (`pipeline+4` per sample on every sample a change could touch) | D: `static.exfil-endpoint` v8 (Telegram wrappers whose file collects nothing), `static.hardcoded-ip` v5, `static.function-require` v2; C: `npm.dependency.non-registry` v5 (source vouched for by the previous release), `npm.dependency.fresh-foreign` v4 (watched scope); A: `npm.install-persistence`, `static.channel-tagging`, `npm.install-script-code` v3 (hidden code), `npm.install-script-changed` v5 (content-aware, **trade-off**), spawned scripts; E: `npm.install-explained` v3 (S5 inert install code, cargo-dist); B: `npm.install-build-tool` v3, `npm.install-inert`; F: `static.padded-code`; G: `npm.install-script-loader`, `npm.install-script-exfil`, script masking, scripts started by scripts, Windows hook paths | `vm-day1`: **+21** (17 `static.padded-code`, e.g. the `@gluestack-ui`/`@react-native-aria` compromise; 4 install-script rules), **-6** accepted (`esoftplay` follow-ons whose unchanged `bin/cli.js` the install hook never runs; A's v5) | (see left) | live: 1,787 → 1,428 reported; **benign 1,486 → 1,112 (-25%)**; positives: `tmailcli@0.1.5` (unwanted, Go binary) lost, `hyrox@0.1.6` (unverified) lost, 2 unwanted + 1 unverified gained; precision 15.42% → 20.46% (unwanted also rose 224 → 239 through re-reviews) | proposals `precision-round4-{A..G}.md`. Owner rejected D6 (obfuscation in hashed `assets/`), R1 (revived with popular deps: `vant`), E3 (inline `node -e` on updates: `shoal-cli`); `CLEAR_*` stay off; patchers stay reported |
| 2026-11-10 | Stages 1-4 (precision round 5, agents H-L) | all 3,716 verdicted live versions, Stages 1-4 replayed per version with the real code (agent K's corrected harness: the run's watchlist, known-malware regenerated; today's verdicts), full replay of final main `7af2e32` + `vm-day1` (`pipeline+4` per sample on every sample a change could touch) | K: `npm.dependency.non-registry` v6, `npm.provenance.githead-dropped` v2; L: `static.obfuscated` v2 (Emscripten glue), `static.exfil-endpoint` v9, `static.hardcoded-ip` v6, test-named files not loaded by hooks or entry points; J: `npm.install-script-changed` v6 (lines the previous install code already ran), `npm.install-script-code` v4, `npm.install-persistence` v2; H: `npm.install-explained` v4 (S6 own-binary downloads that run nothing fetched); I: `binding.gyp` parser (recall fix), `npm.install-build-tool` v4 | `vm-day1`: 0 lost, 0 gained | (see left) | live: 1,413 → 1,348 reported; **benign 1,087 → 1,022** (K -11, L -17, J -14, H -16, I -7 net); 0 positives or unverified changed; precision 21.40% → 22.46%. Rounds 4 + 5 with today's verdicts: benign 1,463 → 1,022 (-30%), precision 16.73% → 22.46%; `esoftplay@0.0.269-beta96052d3` (re-reviewed malicious; follow-on, lost to round 4's accepted v5) | proposals `precision-round5-{H..L}.md`. Owner rejected L4 (16 KiB Telegram window) and J2 (loses `gina@0.7.1`) |
| 2026-11-10 | Stage 3 (precision round 5, agent M: recall) | all 3,716 verdicted live versions replayed per version with the real code (K's harness, today's verdicts) against final main `7af2e32`; `signoff-cli@4.2.0` replayed from its own run; `vm-day1` scan of all 2,319 malicious samples with an install hook (no base version, so over-inclusive) | `npm.install-persistence` v3: fifth form `git-config`, install code that changes the global or system git configuration for a key that runs code or redirects data (`core.hooksPath`, `credential.helper`, `url.*.insteadOf`, `include.path`, ...) or writes `~/.gitconfig`; local settings, `-c`, reads and default-off CLI parameters excluded | `vm-day1`: fires on 0, 0 lost, 0 gained | (see left) | live: 1,348 → 1,349 reported; benign 1,017 → 1,017; unwanted 254 → 255 (`signoff-cli@4.1.9` regained, score 3 → 6); fires on exactly the 6 `signoff-cli`/`dsh-signoff` versions relabelled unwanted 2026-11-10 (plus `signoff-cli@4.2.0`); precision 22.84% → 22.90% (benign 1,022 → 1,017 since round 5 is re-reviews, not code) | proposal `precision-round5-M.md`; decision 0015 addendum 2026-11-10 (integrator's reading, pending the owner) |
| 2026-11-11 | Stages 1-4 (precision round 6, agents N, P, Q, R, S, T, U) | all 3,716 verdicted live versions, full replays of main (`6137971`, after N+P+S) and of each later step, today's verdicts (after the strict download relabel); `vm-day1` `pipeline+4` per sample on every sample a change touches; T over all 230,290 tarballs on disk | N: downgrade v5/v6, revived combination v4/v5; P: exfil-endpoint v10, hardcoded-ip v7; S: non-registry v7/v8, dependency.missing v2, install-persistence v5; Q: `npm.artifact.install-target-missing`, install-explained v5; U: `correlate.follow-on` (Stage 4 v18); T: `static.disguised-file` (carried by follow-ons, v19); R: `npm.install-download`, install-explained v6 | `vm-day1`: 0 lost; +12 (U), +24 (R) | (see left) | live: 1,349 -> 1,458 reported; benign 851 -> 755; unwanted 421 -> 625; malicious 47 -> 48 (`esoftplay@0.0.269-beta96052d3`); precision 35.48% -> 47.13%; with the owner's narrowing of S's commit-bump exemption (non-registry v9, +11 benign) 1,469 reported, 766 benign, 46.77%. After the wrapper re-review (7 transparent wrappers unwanted -> benign, owner 2026-11-11): 1,469 reported, 771 benign, 620 unwanted, 46.42%. Label changes before it (strict downloads, same rules): benign 1,017 -> 851. Outside the set: `pdf-html5-page-flip` 2.0.1/2.0.2 (malicious) reported by T and U | proposals `precision-round6-{N,P,Q,R,S,T,U}.md`; decisions 0007, 0015, 0019 addenda |
| 2026-11-11 | Stages 1-4 (precision round 7, agents V, W, X) | all 3,716 verdicted live versions, full replay of the merged tree, today's verdicts; `vm-day1` `pipeline+4` per sample on every sample a change touches | V: `npm.install-explained` v7 (S7 chmod-only, S8 install guards); W: downgrade v7, revived combination v6, non-registry v10; X: exfil-endpoint v11, hardcoded-ip v8 | `vm-day1`: 0 lost | (see left) | live: 1,469 -> 1,423 reported; benign 771 -> 725; positives unchanged (620 unwanted, 48 malicious); precision 46.42% -> 47.95% | proposals `precision-round7-{V,W,X}.md`; decision 0015 addendum |
| 2026-11-12 | Stages 1-4 (recall round 8 R, precision round 8 P) | all 3,716 verdicted live versions, full replay of the merged tree (`r8-integ`), today's verdicts; 13 sampled label-blind misses replayed; `vm-day1` `pipeline+4` per sample on every sample a change touches (per round) | R1: `npm.install-download` v2 (`webdriver-manager update`); R2: `npm.install-persistence` v6 (agent form on unchanged install code); R3: `static.channel-follow-on-connect` (new); P1: `npm.obfuscation-only` (new, Stage 4 v20); P2: `npm.install-download` v3 (command words only shown); P3: `npm.version.suspicious` v5 (pnpm 1100.x) | `vm-day1`: 0 lost | sample misses caught 8 -> 11 of 13 | live: 1,423 -> 1,425 reported; benign 725 -> 711 (16 fewer, 2 added by R2: `common-context-mcp@3.6.2`, `shieldcortex@5.19.0`); unwanted 620 -> 634; malicious 48; unverified 30 -> 32 (`wkappbot-code` 0.3.16, 0.3.17); precision 47.95% -> 48.96%; 0 positives lost. R2 adds about 27 reported versions a day live (lower bound, 55 in 2 days) | proposals `recall-round8-R.md`, `precision-round8-P.md`; owner approved all six 2026-11-12 |
| 2026-11-12 | Stage 3 (precision round 9, agent Q) | all 3,716 verdicted live versions (full replay, today's verdicts) and every version in the 188 live runs on disk where `npm.install-download` fired (678) or shell-rc persistence fires on unchanged install code (208), recomputed with main `2baac25` and with the branch; `vm-day1` `pipeline+4` on the 24 at-risk samples and all 838 the rule fires on | `npm.install-download` v4 (inline `node -e` code read once, as JavaScript), v5 (a shell capture that stays data is no download, `lang.shell.fetched_as_data`), v6 (a command word kept in a local variable only shown is no network); `npm.install-persistence` v7 (`ALWAYS_FORMS` = agent, shell-rc) | `vm-day1`: 0 lost (838/838 still fire) | live: 47 verdicted benign no longer reported (`@lightdash/cli` 36, `@lark-codem/codem-core-win32-*` 10, `praana@0.20.0`), 9 unverdicted; v7 restores 4 unwanted `botmux` 3.59.2-3.59.5 that main had stopped reporting (round 8 P2 removed an accidental match), +181 unverdicted rc-editing versions (about 13 a day), 0 verdicted benign added | replay set: no decision changes (1,425 reported, 718 benign, 645 unwanted, 49 malicious, 13 unverified, 49.15% with today's verdicts) | proposal `precision-round9-Q.md`; owner approved Q1-Q4 2026-11-12 |
| 2026-11-12 | Stages 1, 2, 4 (precision round 9, agent S) | all 3,716 verdicted live versions (full replay of the merged Q+S tree, today's verdicts); live runs on disk (186; S2: 13,096 batches, 72,891 versions re-decided with main's and the new Stage 2); `vm-day1` `pipeline+4` on every sample a change touches | S1: `npm.artifact.install-stub` (new; a package whose every install hook is `node <file>` and each file is one constant `throw`, nothing else shipped; Stage 4 v21 `EXPLAINED`); S2: Stage 2 compares each version of a batch with its own previous release, not the batch base; S3: `npm.version.suspicious` v6 (LOW with trusted publishing or provenance) | `vm-day1`: 0 lost (S1 fires on none of 1,382 samples with the explained findings; S3 on none of 131) | live: 108 distinct verdicted benign no longer reported (S1 10 JetBrains stubs; S2 83, e.g. `dudu-converter-cli` x25, `@pomelolabs/leads` x10, `@blod-nm/*` x7; S3 15, 12 `@humanode-hyperlane/*`), 0 verdicted positives lost; S2 also unreports the unverdicted `@heyvamz/carry@0.4.4` (owner accepted) and newly reports `safepassai` 0.3.8, 0.4.0 | replay set (Q+S vs round 8): 1,425 -> 1,424 reported; benign 719 -> 718 (-2 S3: `picard-code@1701.4.0`, `@spear-ai/trino-pulumi-aws`; +1 `@mobile-platform/magnetic-components@0.0.1`, which main also reports today: fetched registry state changed, not the code); positives unchanged (645 unwanted, 49 malicious); precision 49.12% -> 49.15% | proposal `precision-round9-S.md`; owner approved S1-S3 2026-11-12 |
| 2026-11-12 | Stage 4 (round 10, agent G: git dependencies) | all 3,716 verdicted live versions (full replay; git dependencies replayed from a snapshot recorded once); live runs on disk (190; the 273 versions that add or change a non-registry dependency, Stage 1 re-run with today's rules); `vm-day1` `pipeline+4` on the 151 samples with a non-registry dependency, main vs branch | `npm.git-dependency` (new, Stage 4 v22): the install code of a GitHub dependency a version adds or changes (`prepare` and the root lifecycle included) read with the Stage 1-3 install rules, scored as the release's own under `dep:<name>@<commit12>/`; explanations per subject (decision 0020) | `vm-day1`: 0 lost, 0 gained (114/143 malicious, 1/8 benign before and after; 69 of the 71 malicious samples adding a GitHub dependency point at fork commits GitHub no longer serves or a deleted repository) | live: 4 benign newly reported (`@aimuzov/kaiten-mcp`, `@aimuzov/thinks-mcp`, `@biongff/vizarr`: a dependency's `prepare: ... tsc`; `@eqtylab/vcomp-verify-js`: `prepublish: webpack`), 0 positives lost or gained; `web3-mev-error-decoder@0.1.0` now reported by its dependency's `npm.install-hook` and `npm.install-script-code` | replay set: 1,424 -> 1,428 reported, the same 4 benign; positives unchanged; precision 49.15% -> 49.01% | proposal `git-dependencies-round10-G.md`; owner questions there |
| 2026-11-12 | Stage 4 (round 10 G, owner Q1) | live runs on disk (190; 1,538 versions with a GitHub or added non-registry dependency, Stage 1 re-run with today's rules, each run's caps); `vm-day1` `pipeline+4` on the 151 samples with a non-registry dependency | unchanged GitHub dependency specs are read too (`STAGE_VERSION` 23, `npm.git-dependency` v2) | `vm-day1`: 114 -> **116** of 143 malicious (+`trex-proxy-browser-extension-sdk` 0.1.1, 0.1.11: unchanged `reclaimprotocol/tls` whose `prepare` downloads), 0 lost; benign 1 of 8 unchanged | live: +108 unverdicted versions reported (26 packages, `prepare` builds: `@filen/sdk-rs` 16, `@xrpl-utilities/mcp` 15, ...) on top of the 4 benign above; 0 positives lost or gained. Caps: biggest run (`20261107T163310Z-npm`) wanted 160 specs, 151 commits, 442 MB; no cap reached | replay set: measured on the final tree (next row) | proposal `git-dependencies-round10-G.md`, decision 0020 addendum |
| 2026-11-12 | Stage 4 (round 10 G, owner Q3; final round 10 tree) | all 3,716 verdicted live versions (full replay of the final tree; git dependencies from the recorded snapshot, 0 misses); live runs on disk (190; 1,538 versions, Stage 1 re-run, each run's caps); `vm-day1` `pipeline+4` on the 151 samples with a non-registry dependency | `npm.git-dependency.build-only` (new, INFO; `STAGE_VERSION` 24): a git dependency whose every command is an accepted build tool or, in `prepare` and the other git-only hooks, `tsc` / `publint` / removing build output has its `npm.install-hook` explained | `vm-day1`: 116 of 143 malicious (unchanged from Q1; `trex-proxy-browser-extension-sdk` stays reported), benign 1 of 8 | live vs main: +1 benign (`@eqtylab/vcomp-verify-js@0.0.8`, `prepublish: webpack`; Q1 alone: +4), +71 unverdicted in 19 packages (Q1 alone: +108 in 26), 0 positives lost or gained | replay set vs round 9: 1,424 -> 1,425 reported (+1 benign, the same `@eqtylab/vcomp-verify-js`); positives unchanged (645 unwanted, 49 malicious, 12 unverified); precision 49.15% -> 49.12% | proposal `git-dependencies-round10-G.md`, decision 0020 addenda |
| 2026-11-13 | Stage 2 (round 11, agent N1: four rules for residual misses) | agent M's 186 live-miss targets (Stages 1-4 replayed as live, recovered tarballs); the 3,716 verdicted live versions (keyed replay of every version a rule fires on, main `d08077a` vs branch); every held tarball of the 14 days of ledgers (232,433); `vm-day1` (all 4,944 samples scanned, `pipeline+4` on the 4 touched) | `static.host-ip-identity`, `static.html-redirector`, `static.decoded-function`, `static.silent-native-load` (new, MEDIUM 3) | `vm-day1`: 4 malicious samples touched, none routed: unchanged; 0 benign | targets: +6 reported, all positive (`@atedone/workspace-context` 0.0.23-0.0.25, `bfvkjmeikpwhqxc@1.0.1`, `mock-data-sdk@1.0.1`, `strutil-helpers-core@1.0.1`), 0 lost; live: 0 benign added, 12 versions fire (3 `@isla5mic/aasics` malicious, 7 unverdicted versions of the same redirector template, `bfvkjmeikpwhqxc@1.0.1`, `mock-data-sdk@1.0.1`) | replay set: +4 malicious, nothing else changes; precision 49.12% -> 49.26% against round 10's final replay | proposal `gap-fixes-round11-N1.md` |
| 2026-11-13 | Stages 2, 4 (round 11, agent N2: P3, P7, P9) | all 3,716 verdicted live versions (full replay, no git-dependency lookups or follow-on pass in this harness); M's residual misses with recovered tarballs and a follow-on model; all 231,298 held live tarballs; `vm-day1` (all 4,944 samples scanned, `pipeline+4` on the 17 touched) | `static.shell-startup` v2 (`inject` never "not new", carried to follow-ons), `npm.canary-callback` (new, MEDIUM), missing dependencies carried to follow-ons while still declared and bundled ones not missing (`npm.dependency.missing` v3, `STAGE_VERSION` 26) | `vm-day1`: malicious reported unchanged (P7 fires on 13, P3 touches 6, all reported already); benign unchanged: the one sample P7 adds, `selectlist-polyfill-lite@1.0.1` (labelled benign), is a marker-only probe, counted as unwanted (owner, 2026-11-13; the dataset file is not edited) | recovered: `@atedone/workspace-context` 0.0.19-0.0.25 (4 unwanted, 3 malicious), `selectlist-polyfill-lite@1.0.1`, `tailwind-kinetix` 2.0.9/2.0.10 (MAL); live: P3 +5 unreviewed in ~14 days, P7 0, P9 +5 likely benign in 4.4 days | replay set: 1,424 -> 1,429 reported, +5 positives, 0 benign, 0 lost; precision (today's verdicts) 48.74% -> 48.92% | proposal `gap-fixes-round11-N2.md` |
| 2026-11-13 | Stage 2 (round 11 O: partial reads, branch) | `vm-day1` `pipeline+4` on the 92 affected samples; the 108 affected of the 3,716 verdicted live versions; live day 2026-11-11 (24 runs, 839 affected versions); the label-blind sample misses | hooked versions from 32 MB to 1 GiB read partially (decision 0021; `static.partial-read` INFO; `STAGE_VERSION` 25) | `vm-day1`: 19 -> **85** of 88 affected malicious, 0 lost | live: +81 unverdicted reports (29 packages, 75 `npm.install-download`); lost 3 benign + 1 unwanted (`doc-detective@5.0.0-v5-rc.16`, an artifact of the unread base) | replay set: 0 positives lost; 23 benign + 1 unverified leave, 6 benign join; `vm-day1` benign 0 -> 1 of 4 | 832 versions a day newly read, 28.7 GB downloaded, 5.9 GB of re-packs; sample miss `@plannotator/opencode@0.28.45` reported; proposal `partial-reads-round11-O.md` |
| 2026-11-14 | Stages 2-3 (round 11 O, option B, vs main `35be883`) | the same subsets: live day 2026-11-11 (839 affected), the 108 affected replay-set versions, `vm-day1` `pipeline+4` on the 92 affected samples, 3 sample misses | a partially read base is no base for a version read whole (owner's option B; `STAGE_VERSION` 27) | `vm-day1`: 19 -> **85** of 88 affected malicious, 0 lost | live: 0 positives lost, +81 unverdicted, 0 benign added; `doc-detective@5.0.0-v5-rc.16` stays reported | replay set: 0 positives lost, 6 benign added, 12 benign + 1 unverified leave; `vm-day1` benign +1 of 4 | sample miss `@plannotator/opencode@0.28.45` reported; proposal `partial-reads-round11-O.md` |
| 2026-11-15 | Stage 4 (round 12 P: `npm.known-malware.self`, branch, vs main `039aed5`) | every live tick ledger on disk (241, 2026-10-28 22:18 to 2026-11-15 01:13, 17.1 days, 1,581,270 distinct versions; the real rule on each row with the run's own label set); the 3,716 verdicted live versions (rule on every recorded candidate, the 3 it fires on replayed with r5/K's harness); `vm-day1` (rule on all 4,944 samples, `pipeline+4` on the 68 the 10-31 report missed, main vs branch) | `npm.known-malware.self` (new, HIGH 5, `STAGE_VERSION` 28): the package's own OSV record covers the release; all-versions projections only within 90 days of the record; live evaluation counts a version it alone reports as flagged only where a verdict decides | `vm-day1`: **+18 malicious** (A +3/965, B +2/905, B follow-ons +13/1,093; main already reports 50 of the 68), 0 of 1,500 benign touched; partly OSV grading itself | live: **+5** reported, 0 benign-looking (`@ifasn/ms-doc-mcp` 2.0.9, 2.1.1, catch-up, OSV-observed; `@kelvdra/baileys@1.0.7-rc.1`, `sauruspro-bail@5.3.1`, `spencer-baileys@1.0.5`; none verdicted); the window turns 8 benign-looking into INFO (`@emilgroup/discount-sdk` ×5, `@magda/semantic-indexer-sdk@7.1.1`, `uol-simple-api-futebol` ×2); without it +13 | replay set: 0 positives lost, 0 decisions changed (+1 benign without the window); OSV matrices unchanged by construction | M's estimate (~17 positive) used the newest label set; the run's own set lacked those records (export lag up to 7 days); proposal `self-known-malware-round12-P.md` |
| 2026-12-18 | Stages 1-4, the funnel (step 3, `3b20c71`; rules frozen) | `baseline-1217` (DataDog `c8768edd47d3`, 3,444; 1,306 benign, 957 provisional) | `full` (the dump) and `funnel` (enforce mode re-decided from it); `funnel@3` = the honest Stages 1-3 column | **99.0%** (follow-on 97.5%; upper 98.1%) | **74.6%** (follow-on 69.9%) | **0.48%** weighted (the same 4 provisional A as step 1; 0 of 349 settled) | All 83.1% (2,863): the same samples as step 1's `pipeline+4`, so the LOW fix (0028) and intel in Stage 1 (0029) change nothing here. Gate loss 0 at g1-g3, funnel-not-full 0, 17 reports rest on `known-malware.self` alone. `funnel@3` 83.1% (2,861; the 2 more are git dependencies), `funnel@2` 75.0%, `funnel@1` 52.1%; step 1's `pipeline` (72.2%) is Stages 1-2, not 1-3. Gate 2 is barely exercised: 848 of the 922 follow-ons that reach it have no base. `full` 1 h 38 min, 3.9 GB peak. Notes: `/srv/kitsunox/notes/step3/README.md` (VM) |
| 2026-12-18 | Evaluation (step 4 W1: split, M3, `eval redecide`; no rule change) | `baseline-1217` with its split (`eval split`: 2,023 groups; tune 1,725, held 1,719) | step 3's `full` dump re-decided (`eval redecide`, no cuts) | tune: A 98.4%, A follow-on 98.5%; held: A 99.6%, A follow-on 96.3% | tune: B 85.7%, B follow-on 72.4%; held: B 64.6%, B follow-on 67.5% | benign unchanged (0 of 349 settled) | Reproduces the brief's split table exactly: tune 1,725 samples, 1,503 caught (87.13%), OSV-labelled 1,547, missed 156 (**M3 10.08%**); held 1,719, 1,360 (79.12%), 1,536, **260 (16.93%)**, under both label sets (`20261217T044121Z`, `20261218T012406Z`). Without the 207 inspected samples: tune M3 6.49%, held M3 13.37%. `eval redecide` reproduces the prototype's cut losses (all 0 OSV-labelled): A (`--remove npm.install-download:unchanged`) 10 (tune, `esoftplay`); F (+ `npm.install-persistence:unchanged`) 12 (10 tune, 2 held); F+J (+ `--low-cap-all`) 16 (14 tune, 2 held); F + `--weak npm.install-script-changed` 14. Each also clears 2 benign live samples. A 200-sample tuning subset of `full` (`--subset tune --samples-file`) ran in 5 min 31 s and matched step 3 on all 200. Decision 0032 |
| 2026-12-18 | Evaluation (step 4 W2: offline live replay; no rule change) | the four step-3 live runs (`012406Z` to `042534Z`, 16,187 changes, 4.03 feed-hours), copied out with `replay copy` | `2537b30`'s rules replayed offline (`replay run`, label `baseline-2537b30`) against the ticks' own outcome (`replay summary`) | n/a | n/a | M1 103 → 104 releases (614 → 620 a day), M2 72 → 73 items (429 → 435 a day) | +1: `kage-baileys@26.12.85`, which the 01:24Z tick decided with the step-2 code (Stage 2 stopped it); findings identical on every version of the four runs; 41 requests refused offline, none changing a finding (38 oversized archives the ticks couldn't use either, 3 Stage 3 tarballs from the live immutable index); 0 network requests; 16-19 min a run. The 24-run baseline (brief: 1,033) is not replayed yet |
| 2026-12-18 | Stage 2 (+ Stage 3 install rules; step 4 W3: NUL bytes) | development slices (`sha256(url) % 16` in {3, 11}: 11,677 tarballs, 1,722,730 files) and the offline replay of the four step-3 runs (`ws-w3` against `baseline-2537b30`) | binary = a magic number or under 70% printable in the first 8 KB, source files always read with NUL bytes as spaces; `static.nul-in-source` (LOW 1, `GENERIC_LOW`); `TEXT_READING` 2, `PARTIAL_POLICY` 2, `disguised-file` v2, install-script-code v5, -changed v7, -loader v2, -exfil v2 | n/a (DataDog at checkpoint 1) | n/a | slices: the brief's 1,454-tarball sample **8 source files change, 0 new MEDIUM+**; both slices 76 files (38 tarballs), only LOW gained (nul-in-source 76, sensitive-path 3), 0 lost, 0 disguised-file changes | Replay: **0 releases added**; 6 versions gain only the LOW. 6 removed (104 → 98, M2 73 → 70) are all partial reads the copy holds as `partial=1`, refused offline under `partial=2` (not evaluated: 41 → 353 requests); their kept files' findings are unchanged under the new reading (1,474 recorded re-packs: 23 nul-in-source, nothing else). glTF, asar and ID3v2 signatures added from the slices (they had cost 8 padded-code MEDIUM, 3 disguised-file HIGH). See [stages/static.md](stages/static.md#binary-or-text-and-nul-bytes-staticnul-in-source-step-4-w3-2026-12-18) |
| 2026-12-18 | Stage 2 (step 4 W4: documentation-like names) | the 27 copied live runs (`051806Z` to `062650Z`; their recorded lowered matches re-judged), development slices (`sha256(url) % 16` in {3, 11}: 11,677 tarballs as new packages) and the offline replay of the four step-3 runs (`ws-w4` against `ws-w3`) | a documentation name (`history*`, `security*`, `readme*`, ...) counts only on a file that isn't code; nothing is lowered as documentation, a test or data when the package loads code it doesn't name (computed `require`, `readFileSync` into `eval`/`Function`; a computed `import()` only for `.js`/`.mjs`/`.cjs`); `static.file-demotion` v2 (ledger `stage2`), `PARTIAL_POLICY` 3 | n/a (DataDog at checkpoint 1) | n/a | 27 runs: 27 lowered MEDIUM+ matches, **0 in code files with documentation names**; 3 kept on 3 versions, all reported in the replay baseline. Slices: 0 doc-named code files among lowered MEDIUM+ matches; 17 matches in 9 tarballs kept for an unnamed load (upper bound, no base) | Replay: **M1 98 → 98, M2 70 → 70, 0 added, 0 removed** (acceptance "0 extra items a day" met); only `kage-baileys@26.12.85`'s README match is MEDIUM again (`eval(fs.readFileSync(url))`), reported in both. A computed `import()` first counted for every file and kept 2 benign releases (`@hublo/sentinel` source maps, `kage-baileys` README); Node can't import those, so it was narrowed. See [stages/static.md](stages/static.md#documentation-like-names-step-4-w4-2026-12-18) |
| 2026-12-18 | Stage 3 (step 4 W5: string folding, extractor v10, `code.folded-indicator` v1) | development slices (`sha256(url) % 16` in {3, 11}: 11,677 tarballs as new packages), the brief's 1,454-tarball sample (v9 against v10 per file), and the offline replay of the four step-3 runs (`ws-w5` against `ws-w4`) | escapes decoded (a tagged `String.raw` kept as written, other tags not folded); `const` strings, `join`, reversed splits, `fromCharCode`, `atob`, `Buffer.from(..).toString()` folded (64 KiB, depth 8); `const` aliases of `process`/`require`/`module`/the global object; `Profile.folded_strings`; `code.folded-indicator` MEDIUM 3 (a Stage 2 MEDIUM+ pattern, `sensitive-path` or `child_process` across text no single literal holds); `ast.extractor` in the ledger's `stage3` fingerprint; `static.silent-native-load` v2, `static.file-demotion` v3 | n/a (DataDog at checkpoint 1) | n/a | Slices: **3 tarballs (2.6 per 10k)** with an indicator (first build 9, 7.7 per 10k: six `String.raw` regular expressions misread, fixed). 1,454 sample: 33 files in 20 tarballs change capabilities, each as its plain twin; extraction +13% (160.1 → 181.6 s) | Replay: **0 fires, M1 98 → 98, M2 70 → 70, 0 added, 0 removed**; 3 LOW `capability-gained` findings move, none reported. Acceptance (≤ 3 per 10k and ≤ 3 items a day) met: ships MEDIUM. See [stages/ast.md](stages/ast.md#folded-strings-codefolded-indicator-extractor-v10-step-4-w5) |
| 2026-12-18 | Stage 2 (step 4 W6: oversized files and packages, `static.oversized-source` v1, `static.partial-read` v2, `TEXT_READING` 3, `FILE_DEMOTION` 4, `PARTIAL_POLICY` 4) | the brief's 1,454-tarball sample and both development slices (11,677 tarballs), the 1,474 recorded partial reads of 27 copied runs, 37 live runs' `static.jsonl` (35.8 feed-hours, read-only), live run `20261218T042534Z` streamed again from npm, and the offline replay of the four step-3 runs (`ws-w6` against `ws-w5`) | a file over 16 MiB read in its first and last 2 MiB, `static.oversized-source` LOW 1, MEDIUM 3 when the install hooks or entry points load it (not JSON); a hookless version over 16 MB read partially up to `HOOKLESS_STREAM_MAX` = 32 MiB (coordinator decision); partial reads keep text over 16 MiB within the 64 MB budget | n/a (DataDog at checkpoint 1) | n/a | (a) **1 file over 16 MiB in 1,454 tarballs** (an `.mp4`, no finding); slices 4 (3 binaries, 1 unloaded 21.3 MB bundle: LOW), **0 MEDIUM+**; recorded partial reads: 200 text files now read, 19 entry points, each also in its previous release (LOW "not new"). (b) 3,517 hookless 16-32 MiB versions left unread in 37 runs: **2,356 a day, 56.5 GB declared**; one run: **98 versions, 0.80 GB downloaded, 3.2 min** (8 workers, bases read), Stage 2 flags 0 | Replay: **M1 98 → 98, M2 70 → 70, 0 added, 0 removed** (hookless streams refused offline: refused 353 → 1,552). Tick time: 27.2 → 30.4 min per feed-hour on run `042534Z`, **111.6% (over the 110% budget on this estimate; ~107% if the CPU overlaps network waits)**. See [stages/static.md](stages/static.md#oversized-files-and-packages-staticoversized-source-step-4-w6-2026-12-18) |
| 2026-12-18 | Stage 2 (step 4 W7: file type against contents, `static.disguised-file` v3, `static.format-mismatch` v1; decision 0033) | the 20 inert `polyglot2.py` probes, both development slices (`sha256(url) % 16` in {3, 11}: 11,677 tarballs, 1,722,730 files), DataDog's tuning half (step 3's 222 misses; no held-out look) and the offline replay of the four step-3 runs (`ws-w7` against `ws-w6`) | programs (ELF, PE with its header, Mach-O but not Java classes) under any name but a program's; a magic number clears text only when the format walks to an end; PNG, GIF, JPEG, RIFF, WOFF/WOFF2, sfnt, ICO, BMP, ZIP, gzip, PDF and WebAssembly walked to their real end: trailing script/program/archive, broken structure that is a script, script embedded in an image or font, SVG `<script>` | tuning half: +2 (`3layerdipstackuew4bh`, `opiumbest`; SVG scripts) | n/a | probes **18 of 20** (misses: JS named `.css`, `.foo`); slices **0 MEDIUM+**, 5 INFO; 7,491 files walked, 0 broken | Replay: **M1 98 → 98, M2 70 → 70, 0 added, 0 removed** (acceptance "≤ 2 items a day" met); `format-mismatch` 0 fires, `disguised-file` the same INFO launcher; Stage 2 0.51 min per feed-hour warm. See [stages/static.md](stages/static.md#files-that-hold-more-than-their-format-staticformat-mismatch-step-4-w7-2026-12-18) |
| 2026-12-19 | Stage 3 (step 4 W8: files run as code under other names, extractor v11, `ecosystems/npm/code_files.py`) | the two `polyglot2.py` probes W7 left (JS named `.css`, `.foo`) loaded, imported, hook-run and added in an update; the brief's 1,454-tarball sample (each as a new package, cold); both development slices (`sha256(url) % 16` in {3, 11}: 11,677 tarballs as new packages); the offline replay of the four step-3 runs (`ws-w8` against `ws-w7`) | Stage 3 also parses what the package runs as code whatever its name: files a hook or gyp command runs with `node` (or a `node` shebang), the root entry, and files code loads by a relative specifier naming exactly them (`local_loads`); not JSON, `.node`, WebAssembly, binary, `?query`, type-only or attributed imports; ≤ 300 a version; install and load profiles follow them; each file looked up once per version | n/a (checkpoint 1) | n/a | probes: read exactly as the `.js` twin (hook-run: `install-script-code` MEDIUM; update: `capability-gained`); sample: 69 of 1,431 tarballs (4.8%) with such files, 948 files, 0 with a capability, **0 findings added or removed**, parse +1.9%; slices: 467 of 11,677 tarballs (4.0%), 12,060 files, 19 with a capability, **0 MEDIUM+, 0 LOW** added (3 INFO `undeclared-package`), parse +1.7% | Replay: **M1 98 → 98, M2 70 → 70, 0 added, 0 removed** (acceptance "≤ 1 item a day" met); 1 of 9,180 Stage 3 versions moves (a LOW `capability-gained` for `fetch` in a new Vue component); Stage 3 cold 9.26 min per feed-hour (W5 cold 9.40). See [stages/ast.md](stages/ast.md#files-run-as-code-under-other-names-extractor-v11-step-4-w8) |
| 2026-12-19 | Stage 2 (step 4 W9: encoded volume, `static.encoded-blob` v3, `util/encoded.py`, `static.file-demotion` v5; decision 0034) | an inert `pdf-html5-page-flip` 2.0.2 fixture (a JavaScript `.woff2` plus a 2,936,660-character base64 run) on `2537b30` and on W9; both development slices (`sha256(url) % 16` in {3, 11}: 11,677 tarballs as new packages); the DataDog tuning half (396 samples: step 3's misses plus v2's carriers); the offline replay of the four step-3 runs (`ws-w9` against `ws-w8`) | unexplained encoded volume (literals, chains, runs, byte arrays; three decode layers; source maps, `data:application/json`, media, WebAssembly, markup, lockfiles, `.tsbuildinfo`, SBOMs subtracted) is LOW 1/2/3 from 10k/100k/1M characters; MEDIUM 3 when it decodes to command-running, credential-reading or code-building JavaScript, shell, PowerShell or batch or to a program (E1), is code in `package.json`, is 1M+ in a file that decodes and runs (E2), or 10k+ in a docs or test path under an odd name (E3); compiled-language source is not a script | tuning half: **+7 caught, 0 lost** (`cbc97b7a`, `rc-logger`, `bingo-logger`, `math-utils-gava`, `autotel-subscribers` ×2, `awaitly`); held-out not looked at (`ltval`, `vjri`, `fbfu` are there) | n/a | page-flip: 2537b30 scores 7 new / 6 update (reported by the font HIGH; encoded-blob LOW 1), W9 8 / 8, and 9 / 8 with the run decoding to a command-running script (MEDIUM). Slices: **0 MEDIUM+**, LOW on 203 tarballs (v2: 544) | Replay: **M1 98 → 99, M2 70 → 71 (+5.9 a day), 1 added, 0 removed**: acceptance "≤ 3 items a day" **missed** by one item (`@captify/desktop-mcp-setup@0.1.0-pilot.1`, a gzipped file bundle the setup script writes and runs; kept). The first pass also added `purust@1.0.0` (Rust sources read as JavaScript), fixed. See [stages/static.md](stages/static.md#encoded-volume-staticencoded-blob-v3-step-4-w9-2026-12-19) |
| 2026-12-19 | Stage 3 (step 4 W11: `npm.install-download` v7, only new or changed install code; decision 0035) | the 24-run window's 1,033 reports re-decided with Stage 3's `install_unchanged` (W10's measurement on the replay copy's blobs) and the follow-on cascade; DataDog `baseline-1217`: `eval redecide --remove npm.install-download:unchanged` (both halves, loss counts only) and the W11 code on the 461 tuning-half samples that carry the rule; the offline replay of the four step-3 runs (`ws-w11` against `ws-w10`) | no finding when the version's `funnel.install_fingerprint` is its previous release's; `ONLY_WHEN_CHANGED` (file-only) deleted; text without "unwanted" | tuning half: **−14**, all `esoftplay` releases with unchanged install code (redecide counts 10: it keeps a repository comparison only the removed MEDIUM triggered); **0 OSV-labelled** (429 of 429 still caught); held-out: 0 samples carry the rule on unchanged install code (3 partial reads unknown, no look) | 2 benign samples cleared | 24-run window: **1,033 → 314 releases (−719, 324 a day)**, the brief's blob comparison gives the same 719. Replay: **M1 99 → 42 (590 → 250 a day), M2 71 → 37 (423 → 221 a day)**, 57 removed, 0 added. Judged sample: 39 of 117 benign leave, the malicious `@numkeys/rp-sdk@0.2.4` and both Baileys forks stay. See [stages/ast.md](stages/ast.md#v7-only-new-or-changed-install-code-step-4-w11-2026-12-19) |
| 2026-12-19 | Stage 3 (step 4 W12: `npm.install-persistence` v8, every form only on new or changed install code; decision 0035 addendum) | the 24-run window's reports re-decided as for W11, also removing this rule where Stage 3's `install_unchanged` is True; DataDog `baseline-1217`: `eval redecide --remove npm.install-persistence:unchanged` (both halves, loss counts only) and the W12 code on the 23 tuning-half samples that carry the rule; the offline replay of the four step-3 runs (`ws-w12` against `ws-w11`) | no finding, any form, when the version's `funnel.install_fingerprint` is its previous release's; `ALWAYS_FORMS` (`agent`, `shell-rc` on every version) and the file-only `ONLY_WHEN_CHANGED` deleted; text without "unwanted" | tuning half: **0 lost** (23 of 23 still caught); held-out: **−2** by redecide (`securegate-cli-tool` ×2, as the brief measured), **0 OSV-labelled**; no held-out carrier is a partial read (no look) | 0 | 24-run window: **314 → 247 releases (−67, 255 a day)**; the blob comparison gives 248 (the brief's table row; its "−57 ± 5" is not met as written). Replay: **M1 42 → 35 (250 → 209 a day), M2 37 → 30 (221 → 179 a day)**, 7 removed, 0 added. Judged sample: 12 of the 67 removed were judged, all benign. See [stages/ast.md](stages/ast.md#v8-every-form-only-on-new-or-changed-install-code-step-4-w12-2026-12-19) |
| 2026-12-19 | Stages 1-4 (step 4 W13: misfire fixes, one rule each: `npm.dependency.missing` v4, `npm.git-dependency` v3, `npm.install-download` v8, `agent.hostile-instructions` v2, `npm.canary-callback` v2, `code.function-constructor` v2 + extractor v12, `static.exfil-endpoint` v12, `npm.install-script-changed` v8; part c dropped) | the 24-run window's reports on top of W12's cut, W13 rules' findings replaced where a full offline analysis of the release (W12 code against W13 code) differs; the offline replay of the four step-3 runs (`ws-w13` against `ws-w12`); DataDog `baseline-1217`: the W13 code on the 1,144 tuning-half samples that carry a W13 rule, and a redecide bound on both halves (loss counts only) | each rule fixed for the shape it misfired on, with an inert malicious twin that still fires; c (`npm.install-inert` v2, print-only update hooks) built and dropped | tuning half: **0 lost** to W13 (c's `shoal-cli@0.4.5` loss is why c was dropped; 14 esoftplay are W11's); held-out: **0** by the bound (no look); **0 OSV-labelled** | 0 | 24-run window: **247 → 201 releases (−46, 207.5 a day), 14 packages**. Replay: **M1 35 → 31 (209 → 185 a day), M2 30 → 26 (179 → 155 a day)**, 4 removed, 0 added. See devlog 2026-12-19 (W13) |
| 2026-12-19 | Stages 1 and 4 (step 4 W14: `npm.publisher.unfamiliar` v3, no finding on trusted publishing with provenance; `scoring.LOW_ONLY_MODE` `0028`/`J`/`K2` built, `0028` kept) | the 24-run window's reports on top of W13's cut, re-decided per mode; the offline replay of the four step-3 runs per mode (`ws-w14`, `ws-w14-J`, `ws-w14-K2` against `ws-w13`); DataDog `baseline-1217` re-decided from step 3's dump with W11/W12's cuts (`eval redecide --low-only-mode`), gate 1 re-run per mode | v3 (shipped); J and K2 measured, not switched (owner question 2) | v3: **0 lost**; J and K2: **4 tuning-half `esoftplay`** beyond W11/W12, held-out 0 (loss counts only, no look); **0 OSV-labelled** | 0 | 24-run window: v3 **201 → 190 (−11, 196.1 a day)**; on top of it J −41 (149, 153.8 a day), K2 −22 (168, 173.4 a day); 0 of the removed carry an OSV label. Replay: v3 **M1 31 → 30 (185 → 179 a day), M2 26 → 25 (155 → 149)**; J and K2 change no further report there (none of the four runs' other reports is LOW-only; J and K2 move 81 and 63 versions' shadow gate codes, none reported). See decision 0028's addendum |
| 2026-12-19 | Stage 3 (step 4 W15: `npm.install-download` v9, form continuity, option P; `CodeChange.manifest_before`; decision 0035 addendum) | the offline replay of the four step-3 runs (`ws-w15` against `ws-w14`); the 24-run window on top of W14's cut, the 55 lines carrying the rule analysed in full offline with the W14 and the W15 code; DataDog `baseline-1217`: the W15 code on the 4 tuning-half samples whose step-3 finding had only `own`/`prebuilt`/`tool`/`guard` forms, and an `eval redecide` upper bound on both halves (loss counts only, no look) | an update's finding with only `own`, `prebuilt`, `tool` or `guard` forms is LOW, weight 1, when the previous release's install code had them all, with the same repository, homepage host and author names (`own`) and tool words (`tool`) | tuning half: **0 lost** (4 of 4 caught, none lowered); held-out upper bound: 1 OSV-labelled update sample dropped if lowered, unresolved until the next held-out look | 0 | Replay: **M1 30 → 27 (178.8 → 160.9 a day), M2 25 → 22 (149.0 → 131.1, −17.9)**, 3 removed, 0 added, only 3 of 16,187 versions change. Window: 158 → **148 package-day items (−10.3 a day)**, 190 → 180 releases (substituting only the rule's recorded findings: −7); 0 removed releases OSV-labelled. Brief: about −11 items a day |
| 2026-12-19 | step 4 W16 (review items; decision 0036) | the offline replay of the four step-3 runs at W15 (`ws-w15` against `ws-w14`), the reports rebuilt from `ws-w15` and the queue over them; the 24-run window at W15's cut (fingerprints from the live v31 evidence of the rules the cut kept at MEDIUM+) | Report: queue, daily summary, notifications, viewer | n/a | n/a | n/a (no detection change) | Replay, M1 and M2 side by side: **160.9 releases and 131.1 items a day** (27 and 22), identical to W15 with the shared `reporting.items`; the queue over the rebuilt reports: 22 items = the replay's M2. Window: 180 releases (185.8 a day) → 148 package-day items → 145 with follow-ons → **140 items (144.5 a day)** with the repository fold (5 items span packages). Brief: about 150–200 releases and 105–135 items a day without J: the replay meets both, the window's M2 is 9.5 a day over |
| 2026-12-19 | Stage 1 intel (step 4 W17: `npm.dependency.missing` v5, placeholder-only, unpublished or unsatisfiable dependencies, R13a; `npm.dependency.fresh-foreign` v5, a placeholder's publisher is not the author; `DependencyVersion.placeholder`, `DependencyRecord.unpublished_at`) | the dependency rules over every change of the 27 copied runs (26.15 feed-hours, 674 releases with lookups) with each run's recorded lookups, W16 against W17; a full offline analysis of the two changed releases under both; DataDog `baseline-1217` with the evaluation's pinned lookups, both halves (held-out as counts only, not a look) | Stage 1 intel | n/a | n/a | 0 benign MEDIUM added | 30 newly uninstallable edges: **2 MEDIUM, the Tailwind campaign** (`tailwind-animated-css-plugin@3.2.9`, MAL-2026-22015, and its unlabelled twin `tailwind-animated-css@3.2.7`: both now reported, score 0 → 3) and **28 siblings INFO**; no MEDIUM+ lost. +2 items: 2.06 a day on the 24-run window (23.25 feed-hours; 23.11 and 2.08 before the step 4 review), 1.8 on all 27 runs; four step-3 runs: 0 (INFO only). DataDog: 0 MEDIUM+ change on either half (tuning-half gain 0, loss 0, 0 OSV-labelled lost) |
| 2026-12-19 | Stage 2 (step 4 W18: `static.self-publish` v1, R1, MEDIUM 3; `PUBLISH_COMMAND` shared with `npm.publish-at-load`) | DataDog `baseline-1217`: every sample read as a new package through Stage 2's path step (both halves; held-out as aggregates, look 2, not one of the three) and the W18 code on the 57 tuning-half samples it can change (`eval run --subset tune`); development slices (11,677 tarballs); live: every version with `static.npm-publish` in the 60 runs on disk (58.6 feed-hours, 4,314 versions; the brief's 1,953 among them); the offline replay of the four step-3 runs (`ws-w18` against `ws-w15`) | Stage 2 | n/a | tune +23 (87.13% → 88.46%) | 0 of 879 benign DataDog samples, 0 of 11,677 slice tarballs | Fires on **117 of the 117** prototype hits among step 3's 125 `npm publish` misses (109 OSV-labelled). Tune, with the code: **+23, 22 OSV-labelled** (OSV-labelled missed 156 → 134, 10.08% → 8.66%), 0 lost; 19 without inspected samples. Held-out, rule level (contaminated: designed from both halves): **94 of step 3's 359 misses, 87 OSV-labelled**; without inspected samples 76 (70). Live: **0 of the brief's 1,953**; 2 of 4,314 in 60 runs (`@glittering0717/ai-browser@3.5.0`, `bface@3.5.0`: a release script republishing under a fixed legacy name; 1 item, 0.4 a day). Replay (four step-3 runs, `ws-w18` against `ws-w15`): **M1 27 → 27, M2 22 → 22 (131.1 a day), 0 added, 0 removed**; the rule fires on no version there. Stage 2 cold: 4.64 min per feed-hour (W9 cold 4.54; one slow tick after deploy). |
| 2026-12-19 | Stage 2 (step 4 W19: `static.html-redirector` v2, the hosted page, R10/D8, MEDIUM 3; v1's decrypting template kept; `util.shipped.non_executing` moved out of `stages/static.py`) | DataDog `baseline-1217`: every sample read as the rule reads it (both halves; held-out as aggregates plus the brief's named target `govo` fired or not, look 3, not one of the three) and the W19 code on the 4 tuning-half samples it fires on (`eval run --subset tune`); development slices (11,677 tarballs); live: the design's set over the 64 runs on disk (20,082 tarballs, `% 16` in {3, 11}, <= 3 MB); the offline replay of the four step-3 runs (`ws-w19` against `ws-w18`) | Stage 2 | n/a | tune +4 against step 3's dump (87.13% → 87.36%; with W18's +23, 88.70%) | 0 of 881 benign DataDog samples, 0 of 11,677 slice tarballs, 0 of 20,082 live tarballs | Fires on 4 tuning-half step-3 misses, **all OSV-labelled** (`1uniswapinterface`, `uniswappols`, `m0m0x01d@1.0.3`, beamglea `redirect-n95xyv`; the prototype missed the last); tune with the code: **+4, 0 lost** (OSV-labelled missed 156 → 152, 10.08% → 9.83%, against step 3's dump; with W18's, 130, 8.40%; all 4 are inspected samples). Held-out, rule level (contaminated): 7 fires, 6 of step 3's misses, all OSV-labelled, `govo` among them. **Brief's DataDog >= 4 (the four named): MET, 10 misses in all.** The first build counted any send step for a password field and fired on 4 benign live pages (relative or computed sends); a send now has to leave the page's host. Replay: **M1 27 → 27, M2 22 → 22, 0 added, 0 removed**; no fire there. |
| 2026-12-20 | Stage 3 (step 4 W20a-d: extractor v13-v16, `lang/payloads.py`, `lang/taint.py`; `code.decoded-payload` v1 MEDIUM 3 / HIGH 5 at load, `code.download-exec` v1 MEDIUM 3, `code.remote-eval` v1 **LOW 1** (over its budget), `code.load-exfil` v1 MEDIUM 3 / HIGH 5) | DataDog `baseline-1217` tuning half: every sample read as a new package by the four rules (held-out half not read), then `eval run --subset tune` on the 297 samples any of them fired on; development slices (11,677 tarballs); offline replay of the four step-3 runs (4.03 feed-hours, against ws-w19) | Stage 3 | n/a | tune +9 against step 3's dump, 0 lost (87.13% → 87.65%; OSV-labelled missed 156 → 147 of 1,547); with W18's +23 and W19's +4 (no overlap), 1,539 (89.22%), OSV-labelled missed 121 (7.82%) | 0 of 882 benign DataDog samples; development slices 0 / 2 / 4 / 8 tarballs (decoded / download-exec / remote-eval / load-exfil), all benign; replay M2 131.1 → 131.1 a day as shipped (137.1 with remote-eval MEDIUM: `@ohos-ports/anyproxy`) | Rule level, tune: 7 / 15 / 17 / 260 fires, 2 / 9 / 3 / 6 step-3 misses; the pipeline gains 1 / 8 / 0 (1 as MEDIUM) / 0: load-exfil's six are never read by Stage 3 there. 4 of the 9 gains uninspected (`internallib_v125`, `_v52`, `_v730`, `sysverify`). Stage 3 cold 15.72 min per feed-hour (W13 cold 10.43). See [stages/ast.md](stages/ast.md#stage-3-flows-extractor-v13-v16-step-4-w20) |
| 2026-12-20 | Stage 2 and 3 (step 4 W21a-c, the brief's small rules: extractor v17-v18, `lang/agent_writes.py`, `lang/programs.py`; `code.agent-config-write` v1 MEDIUM 3, `static.invisible-unicode` v1 MEDIUM 3, `code.shipped-exe-run` v1 MEDIUM 3) | DataDog `baseline-1217` tuning half: every sample read as a new package by the three rules (held-out half not read), then `eval run --subset tune` on the 6 samples any of them fired on; development slices (11,677 tarballs); offline replay of the four step-3 runs (4.03 feed-hours, against ws-w20) | Stage 2, 3 | n/a | tune +2 against step 3's dump, 0 lost (with W18-W20: 1,541 of 1,725, 89.33%; OSV-labelled missed 121 -> 119 of 1,547, 7.69%) | 0 of 886 benign DataDog samples; development slices 0 / 0 / 1 tarballs (agent-config / invisible / shipped; the frozen code 1 / 0 / 3, narrowed after); replay M2 131.1 -> 131.1 a day (22 items; no W21 rule fires) | Rule level, tune: 0 / 3 / 3 fires (agent-config / invisible / shipped), all OSV-labelled; the pipeline gains 0 / 1 / 1 (`@iflow-mcp/watercrawl-watercrawl-mcp`, uninspected; `react-query-core-utils`); `miso-client`, `apollo-ms` and `llm-oracle` are dropped by gate 1 before any file is read. `base_parts_ai` (the agent-config sample) is held out: not read. Narrowed on benign hits during the work: qwen-code's agent CLI (tuning half), `.exe` and platform-named programs (replay: 4 items before), an installer under a main-module test and a `codesign --verify` (slices). **Brief's 0 slice hits: missed by `code.shipped-exe-run` (1, `@safetech/inheriti-cli`, its own shape), met by the other two; replay <= 1 a day: met (0, 0, 0).** Stage 3 cold 20.05 min per feed-hour (+28%). See [stages/ast.md](stages/ast.md#small-rules-extractor-v17-v18-step-4-w21) |
| 2026-12-20 | Stage 1, gate 1 (step 4 W22: the `young` route, `g1:pass:young`, gates version 3) | DataDog `baseline-1217`: Stage 1 on every sample with its own packument (step 3's 173 gate-1 misses; held-out aggregates only, look 5), then `eval run --subset tune` on the 33 tuning-half misses it passes; offline replay of the four step-3 runs (4.03 feed-hours, against ws-w21c); the newly read versions of `20261218T042534Z` fetched from npm and analysed | Stage 1 | n/a | tune +17 of 33 newly read gate-1 misses (15 of 25 OSV-labelled), an upper bound (29 without a base) | 46 of 1,306 benign samples routed (not scored); replay M2 131.1 -> 131.1 a day (22 items), but most newly read tarballs are not in the copy; on `042534Z` none of the 234 passes gate 3 | **Passes 75 of the 173 DataDog gate-1 misses (>= 70: met; tune 33, held 42).** Live drops read: 234 of 1,648 (14.2%) on one run, 871 of 7,007 (12.4%, ~5,190 a day) on four. Cost on `042534Z`: 287 MB, 124 CPU-s (~2.0 min per feed-hour; ~32.6 min per feed-hour in all, estimated, <= 45). See [decision 0030, W22 addendum](decisions/0030-funnel-gates-and-audit-sample.md#addendum-step-4-w22-the-young-route) |
| 2026-12-21 | Stage 1, 3, 4 (step 4 W23: the link store `data/links.sqlite`, `campaign.account` MEDIUM 3, `campaign.code` LOW 1, `campaign.endpoint` MEDIUM 3, the campaign pass; `STAGE_VERSION` 32; decision 0037) | DataDog `baseline-1217`: `eval links` (the store replayed in time order over all 4,750 samples; seeds = malicious samples step 3's `full` dump reports, known 2 h after release; `--pass`: at release) against step 3's dump; held-out looks 6 and 7 (aggregates only); offline replay of the four step-3 runs (4.03 feed-hours, ws-w23 against ws-w22) and a stress proxy on its store | Stage 1, 3, 4 | n/a | strict (shipped) **+11** (9 OSV-labelled): tune +2 (87.13% -> 87.25%, OSV-labelled missed 156 -> 154), held +9 (79.12% -> 79.64%, 260 -> 253); `--pass` **+15** (12): tune +5, held +10; `campaign.code` MEDIUM: tune +10 (+13 with the pass) | 0 of the benign samples linked, 0 dropped; replay M1 160.9 -> 160.9, M2 131.1 -> 131.1 a day, **0 `campaign.*` fires** (no verdicts on the VM, so no seeds) | **Brief: DataDog >= +37 (+47 with the pass): missed.** Tuning-half diagnosis: of 222 misses 102 share a key with a seed; 53 only with a later seed (look-back, not built), 15 only by an account whose seed isn't new-like, 8 within their own package; 10 link, 8 by code only (LOW); the document-frequency drop blocks none. `NEW_PACKAGE_DAYS` 30 (tune: 90 and 365 days the same, "any" +10 without OSV records). Replay ≤ 2 items a day: met (0), but only because there are no seeds; stress proxy (every report a malicious verdict an hour later): 13 / 11 / 9 releases linked in the next runs, one porting organisation's new packages by account. Store ~57 MB a day (9.6 MB for 4.03 feed-hours; ~5 GB at 90 days). Stage 3's sink: +14 s a run (A/B on `042534Z`, warm caches: 87.6 -> 101.7 s, +16%, ~0.23 min per feed-hour); the replay's slower stages (Stage 2 too, which W23 doesn't touch) were a cold page cache See [decision 0037](decisions/0037-campaign-links.md) |
| 2026-12-21 | Stages 1-4 (step 4 review fixes, 27 confirmed defects: install fingerprint v2 and `GATES_VERSION` 4, `npm.install-download` v10, `npm.install-persistence` v9, `npm.canary-callback` v3, `npm.publisher.unfamiliar` v4, `static.exfil-endpoint` v13, `static.encoded-blob` v4, `static.self-publish` v2, `static.disguised-file` v4, `static.format-mismatch` v2, `static.html-redirector` v3, `code.shipped-exe-run` v2, `campaign.code`/`campaign.endpoint` v2, extractor v19, `eval links` `KEYS_VERSION` 2) | the 24-run window re-decided with Stage 3's `install_unchanged` from the review code; DataDog tuning-half step-3 misses (W7); W18/W19 scans of DataDog, the development slices and the live runs | Stages 1-4 | W7: `3layerdipstackuew4bh` and `opiumbest` lost (their MEDIUM was the SVG namespace false positive) | W18 117/117 and W19 tune 4, held 7: unchanged | W11 -719 -> **-661** (372 reported, 384.0 a day; missed); W12 256.0 -> **337.5** a day (missed); W14 J -52, K2 -22 unchanged; W18/W19 live 0 in their windows, development slices 0 | `notes/step4/review-fixes.md` (VM); decisions 0033-0035 and 0037 addenda |
| 2026-12-23 | Stages 1-4 (ultrareview of #7, `3dab5ac`..`e9c3e65`: install fingerprint v4 and `GATES_VERSION` 6, extractor v20, `npm.install-download` v13, `npm.install-persistence` v11, `npm.install-script-loader` v3, `-exfil` v3, `-code` v6, `-changed` v9, `static.exfil-endpoint` v15, `npm.canary-callback` v5, `agent.hostile-instructions` v4, `npm.dependency.fresh-foreign` and `.missing` v6; shadow-mode gate losses counted in M1/M2) | DataDog `baseline-1217` tuning half (`eval run --predictor full --subset tune`, 2 threads) and its 1,306 benign samples (`--samples-file`), sample by sample against W24's `full` dump; offline replay of 6 of the 27 copied development runs (6.07 feed-hours, `ws-fix7` against `ws-final`) | `full` | tune A 98.99%, A follow-on 99.62% (unchanged) | tune B 92.51%, B follow-on 74.58% (unchanged; tune 1,550 / 1,725, M3 98 / 1,547 = 6.33%; 0 gained, 0 lost) | 2 of 1,306 (unchanged, the same 2 provisional A) | Replay M1 73 -> 78, M2 65 -> 68: all 5 added are `correlate.follow-on` of parents reported by live ticks of runs the sample did not replay (ws-final reported none of them), a sampling artefact; per version the code changes one gate-2 code (`boxtape@0.0.19`) and no report. Devlog 2026-12-23 |
| 2026-12-24 | Stages 1-4 (step 4 fix-and-review loop, `2359a3a`..`201f87c`: F1-F8 and review rounds 1-3; extractor v29, `FINGERPRINT_VERSION` 10, `GATES_VERSION` 12, per-package guard and `*.unanalysed`) | DataDog `baseline-1217` tuning half (`eval run --predictor full --subset tune`, 2 threads) and its 1,306 benign samples (`--samples-file`), sample by sample against fix7's dumps (= W24's on the tuning half); offline replay of fix7's 6 development runs (6.07 feed-hours, `ws-loop` against `ws-fix7`) | `full` | tune A 98.99%, A follow-on 99.62% (unchanged) | tune B 92.51% -> 92.74%, B follow-on 74.58% -> 74.40% (tune 1,550 / 1,725 unchanged, M3 98 / 1,547 = 6.33% unchanged; +1 `node-telegram-sdk@0.64.0`, -1 `sysverify@2.0.10`, R8-24's bin cut of an incidental fire) | 2 -> 3 of 1,306 (+`acoe-fireflink-mcp@1.0.0`, `code.load-exfil` MEDIUM: round3-1 reads `headers[k] ??= v` as a body) | Replay M1 78 -> 78, M2 68 -> 68, 0 added / 0 removed; 7 of 32,600 versions change, none reported (4 gate-2 `install-code:unchanged` by U9-6, 2 benign `code.remote-eval` LOW, 1 `padded-code` LOW lost); 0 `*.unanalysed`. **Stage 3 2.3x slower** (ast 41.19 -> 95.54 min per feed-hour, both cold; DataDog tune 1 h 26 min -> 2 h 24 min): `at_load._Mentions` scans the file once per name. Devlog 2026-12-24 (fix-and-review loop) |
| 2026-12-25 | Stages 1-4, measured (`11235e0` Stage 3 speed-up, `60022e7` and `093cba0`: `code.load-exfil` v6 reads `??=`/`+=` header writes, `code.remote-eval` v2 counts only the global `eval` and not `searchParams.get`; extractor v31) | DataDog `baseline-1217` tuning half (`eval run --predictor full --subset tune`, 2 threads) and its 1,306 benign samples (`--samples-file`), sample by sample against the loop's dumps; offline replay of fix7's 6 development runs (6.07 feed-hours, `ws-perf` against `ws-loop` and `ws-fix7`, Stage 3 cold); a warm-cache replay of `20261218T042534Z` at `2359a3a` and `093cba0` | `full` | tune A 98.99%, A follow-on 99.62% (unchanged) | tune B 92.74%, B follow-on 74.40% (unchanged; tune 1,550 / 1,725, M3 98 / 1,547 = 6.33%; 0 gained, 0 lost; all 1,725 samples identical apart from rule versions) | 3 -> 2 of 1,306 (`acoe-fireflink-mcp@1.0.0` removed) | Replay M1 78 -> 78, M2 68 -> 68, 0 added / 0 removed; per version 2 of 32,600 change against `ws-loop`, both the intended `code.remote-eval` LOW cuts (`@lionlang/factory@0.2.0`, `@rtpackx/dsh-cluster-mesh@0.2.0`), none reported; 0 `*.unanalysed`. **Stage 3 0.48x the loop, 1.12x fix7:** ast 95.54 -> 46.29 min per feed-hour (fix7 41.19); all four stages 57.52 (fix7 51.77, loop 107.85). `analyse_source` on the 1,017 profile files: 26.9 / 63.3 / 21.4 s (`2359a3a` / `745c67f` / `093cba0`). Warm cache, one hour: ast 22.65 -> 25.36, all four 28.66 -> 32.27 min. Fits a 45-minute tick on an ordinary hour with a warm cache (~40 min estimated live), not cold. Devlog 2026-12-25 (Stage 3 speed restored) |
| 2026-12-26 | Stage 3 (`code.disguised-process` v1, MEDIUM 3, extractor v32, decision 0040) | `sysverify@2.0.10` through the sample reader (offline) and Stages 1-3 (`analyse_sample`); the 1/8 slice of step 4's replay copy (17,574 tarballs) as new packages, each JavaScript file naming a table name and a copy word tested alone, hits through the rule; extractor v31 against v32 on 1,017 files of 40 packages | Stage 3 (rule level) | n/a | sysverify: MEDIUM (copy line 96, start line 113), score 3 -> 9 with rule A; the DataDog tuning half not run | live: 0 fires in 79,048 tarballs of the copy (the slice and 61,474 of the rest; 778 gated); DataDog benign samples not run | Extractor output identical but for 9 added uses (4 copies, 2 runs, 2 forks, 1 stream); CPU 33.17 s -> 33.10 s. Not run: DataDog (tune, benign) and an offline replay, beside the collector's cold-cache ticks. Devlog 2026-12-26 |
| 2026-12-26 | Stage 2 (`static.browser-credential-decrypt` v1, MEDIUM 3, decision 0039) | `sysverify@2.0.10` (DataDog, OSV, tuning half, B follow-on) through the evaluation's sample reader (`StaticRules.sample_files`, offline) and Stage 1 + gate 1 + Stage 2 (`analyse_sample`); every tarball of step 4's replay copy (55 runs, 67.74 feed-hours, 140,819 tarballs, 20.2 M files) as a new package through Stage 2's path step, then each fire against its previous release from the copy | Stage 2 (rule level) | n/a | sysverify: score 3 -> 6, reported (`bin/chrome_cookies.ps1` line 31); the DataDog tuning half not run | live: 52 tarballs of 16 packages fire as new packages (50 MEDIUM), all real Chromium cookie or credential decryptors; against their previous releases 2 to 4 new reports (0.7 to 1.4 a day: `@gunish-goyal/zurl@5.0.0`, `@zjk01/dsh-connect-all@0.1.0`, maybe `@sleds/cli@0.1.133`, `cursor-switch@1.2.2`); DataDog benign samples not run | The first build also fired on `dsh-connect-doubao-plus@1.7.0`/1.7.1 (an error classifier's words and UI strings 150 KB apart); parts must now sit within 16 KiB in every file, which removed those two and nothing else. Not run: DataDog (tune, benign) and an offline replay: the collector ran ticks back to back with a cold Stage 3 cache. Cost 0.07 s on a 12 MB file without a gate word. Devlog 2026-12-26 |
| 2026-12-26 | Stages 2-3 at `6c84787` (`static.browser-credential-decrypt` v1, `code.disguised-process` v1 / extractor v32, after the review fixes; decisions 0039 and 0040 addenda) | every tarball of step 4's replay copy (55 runs, 140,819 read, 20.19 M files) as a new package through each rule's own check, each fire against step 4's decision on each release of the 51 replayed runs (`final-36ce583`, 50.47 feed-hours) re-decided with the finding; DataDog `baseline-1217` at rule level: 1,306 benign samples (879 with files) and the tuning half's 1,725 malicious (held-out not read); extractor v31 (`c2f1e19`) against v32 on the 1,017-file set | Stages 2-3 (rule level) | n/a | tune: A 5 (`sysverify@2.0.10`, `pgserve@1.1.11`-`1.1.14`, already reported), B 1 (`sysverify`); newly caught **1, `sysverify`** (3 -> 9) | DataDog benign **0 / 0**. Live, review items in the 51 runs: **A 3 (1.43 a day**: `@zjk01/dsh-connect-all@0.1.0`, `@gunish-goyal/zurl@5.0.0` MEDIUM, `@infinyt/1remote@3.0.81` by its LOW "not new" taking a LOW-only 5 to 6; all real cookie decryptors), **B 1 (0.48 a day**: `cortico-world-rvc-for-coopanion@0.5.33`, benign: a `write` whose scope-blind destination strings hold an "open folder" `explorer.exe`) | Decision 0039's 0.7-1.4 a day used 67.74 feed-hours (the 55 runs are 55.24) and counted two gate-1 drops Stage 2 never reads. Levers, not pulled: A in `GENERIC_LOW` (0.95 a day); B's Windows name only at the end of a `write`'s destination (0). Stage 3 CPU on 1,017 files: 33.92 s -> 33.79 s (noise), every v31 use identical, 15 added. Not run: `eval run` and an offline replay (ticks back to back all day). Devlog 2026-12-26 (two rules for the sysverify shape) |
| 2026-12-27 | Stages 2-3 (`static.browser-credential-decrypt` v2 and its LOW in `GENERIC_LOW`, `code.disguised-process` v2; decisions 0039 and 0040 addenda) | `sysverify@2.0.10` through the sample reader (offline, Stages 1-3); the 70 files rule A fired on in step 4's replay copy; `cortico-world-rvc-for-coopanion@0.5.33`'s `src/world.ts`; `@infinyt/1remote@3.0.81`'s replay record re-decided | Stages 2-3 (rule level) | n/a | `sysverify` unchanged (both MEDIUM, score 9) | Live review items in the 51 runs: rule A 3 -> **2 (0.95 a day)**, `1remote` stays at 5; rule B 1 -> **0** (the write's strings end with `rel`'s values) | Rule A v2 moves 5 of 70 evidence lines from a comment to code, cost unchanged. Not run: whole-copy rescan, `eval run`, offline replay. Devlog 2026-12-27 (the sysverify rules' two levers pulled) |
| 2026-10-27 | Stage 1 | `day1` | baseline `popularity-only` | 21.8% | 0.0% | 13.9% weighted | |
| 2026-10-27 | Phase 3 label fixes | `first-24h` | baseline `popularity-only` | n/a | n/a | 13.5% weighted (A 14.0%, B 0%; raw sample 33.3%) | 14,743 of 105,350 shape-A releases are watched. Before the fixes, this row read "recall 0/29", every one a label artifact |
| 2026-12-28 | Stages 2-4 (step 4 M3, [decision 0045](decisions/0045-small-rules-for-live-misses.md): `npm.manifest.markup` v1, `npm.artifact.path-traversal` v1, `agent.package-instructions` v1, `static.decrypt-executable` v1, `static.channel-follow-on-connect` v2, extractor v34 (`lang.fold` numbers into an IPv4 address), `STAGE_VERSION` 34) | the 12 OSV-labelled live misses of fixes 2, 5, 6, 7 (`funnel replay`, `--no-record`); every npm tarball of step 4's replay copy (55 runs, 50.5 feed-hours, 140,819 tarballs) as a new package through each rule's own check, every fire read; the live ledgers of 2026-12-17..27 for the follow-on carry | Stages 2-4 (rule level) | 12 of 12 misses reported (bebiks x6, `mzazibaileys` 2.3.0-2.3.2, `forge-webapp-helpers@1.0.6`, `license-update-checker@1.0.0`, `raster-decode@1.0.0`) | n/a | first build: 17 benign fires (markup 8 in 4 packages, agent text 9 in 3); as shipped **0 benign** (each narrowing a test; tuned on the same copy); 26 probe or miss fires (markup 17: bebiks and `@c0r73xxnpm01/h331-probe`, ~8 versions a day; traversal 2; channel v2 6 known forks; fold 1; decrypt 1) | Carry: 0 extra follow-ons live (every follower was already reported). Tick: ~9 s a feed-hour (decrypt 2.96 ms a tarball after finding calls from the gate words; first build ~50 ms a MiB). Not covered: `raster-svg` (86.4 MB, not captured), bebiks' `readmeFilename` and PAX link probes. Devlog 2026-12-28 (M3) |
| 2026-12-29 | Stage 2 (miss hunt, [decision 0048](decisions/0048-large-passive-files.md): `static.embedded-program` v1, `static.encoded-blob` v8, `static.partial-read` v3, `PARTIAL_POLICY` 5, `TEXT_READING` 5, `FILE_DEMOTION` 7) | stored tarballs, one a package: 16,000 random (outside the design's sample), 600 random partial reads, the 601 partial reads of 4 MB or more, 5,000 more searched whole; inert copies of `termtint` and `raster-svg` at their real size | Stage 2 (rule level) | fixtures only: no tarball of the four misses was ever stored | n/a | **0** new findings | Header patterns found 473 of 473 shipped programs. 132 MiB SVG: 2.4 CPU s (0.7 before), 67 MB peak. Files a partial read omits were never stored, so not measured. Devlog 2026-12-29 |
| 2026-12-29 | Stages 1-2 (miss hunt, [decision 0049](decisions/0049-channel-redirect-after-labelled.md): `static.channel-follow-on-connect` v3, `static.html-redirector` v8, `npm.known-malware.previous` v1) | 37,236 stored tarballs (new packages after the hunt's window and random updates, 4% also in the hunt's samples) and the hunt's own 39,173 new packages; 3,217 releases of WhatsApp-type packages; 1,001,561 updates in 220 ledgers with the label set each run had; `funnel replay` of 4 releases | Stages 1-2 (rule level) | `@gwnshop/zapo@1.1.0` and `z123-gate@1.0.4` reported (neither counts as recall against OSV: 1.0.4 is unlabelled, zapo projected) | n/a | **0** benign in the random tarballs; about 0.3 new review items a day, all in packages OSV names | `npm.known-malware.previous` reads OSV: a version it alone reports is `self_known_only`. A mass compromise is not measured. Devlog 2026-12-29 |
| 2026-12-29 | Live evaluation ([decision 0050](decisions/0050-second-recall-and-widened-records.md): widened records count, second recall) | 220 ledgers of 2026-12-17 to 12-27 01:40Z (1,025,657 versions), label set `20261229T054328Z`, text from OSV's npm export of the same day | the decisions made live (nearly all step 3 rules) | Headline: 121/223 = 54.3% -> **122/226 = 54.0%** by version, 76/114 = 66.7% -> **76/116 = 65.5%** by record. On records that describe a behaviour: **114/174 = 65.5%** by version, **73/90 = 81.1%** by record. Without the largest campaign (4 accounts, 39 records, all caught): headline 83/187 = 44.4% and 37/77 = 48.1%, described 75/135 = 55.6% and 34/51 = 66.7% | 3,417 of 463,342 settled benign (0.74%), unchanged | Unresolved 52 releases (8 caught), listed by name in the report; the second number is at least 114/218 = 52.3%. 3 releases added by widening: 1 caught, 2 missed. No reviewer quotes yet. Devlog 2026-12-29 |
| 2026-12-29 | Stages 1-2 after two reviews (corrections to [0048](decisions/0048-large-passive-files.md#after-the-reviews-2026-12-29) and [0049](decisions/0049-channel-redirect-after-labelled.md#after-the-reviews-2026-12-29); same rule versions) | stored tarballs, one a package, outside the hunt's and decision 0049's samples: 9,728 (`static.encoded-blob` v8: 7.2 GB of text, 16,381 SVGs), 14,325 (channel v3, redirect v8), 3,000 searched whole for programs; the 3,217 WhatsApp-type releases again | Stages 1-2 (rule level) | the 22 known channel releases and `z123-gate@1.0.4` still reported; the reviewers' variants by fixtures only | n/a | **0** new findings; `npm.known-malware.previous` may cost 0.5 review items a day instead of 0.3 | Channel rule: 18 KB crafted file 99 s -> 0.02 s, worst found 3 s. Devlog 2026-12-29 |
