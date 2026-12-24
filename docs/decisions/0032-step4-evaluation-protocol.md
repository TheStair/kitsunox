# 0032: Step 4 evaluation protocol: a frozen DataDog split, held-out looks, OSV-labelled misses

**Date:** 2026-12-18
**Status:** Accepted (step 4 brief, items W1 and W2; the design notes `notes/step4/design-5.md`
§6 and `design-6.md` §4 on the VM).
**Code:** `evaluation/split.py` (the split, the per-half measures, the looks log),
`evaluation/redecide.py` (`eval redecide`), `evaluation/metrics.py` (`EvalReport.halves`,
`judge`), `evaluation/harness.py` (`make_split`, `select`, `run_eval`, `run_redecide`),
`core/scoring.py` (the `mode` of `score`/`combine`, W14; `cap_every_low=True` until then),
`cli.py` (`eval split`,
`eval run --subset/--samples-file/--osv-labels/--inspected/--looks-log`, `eval redecide`).
The replay (W2): `evaluation/replay_copy.py` (`replay copy`),
`evaluation/replay_run.py` (`replay run`), `evaluation/replay_summary.py` (`replay summary`),
`util/http.OfflineNetwork` and `collect.rescore_run(offline=...)` (`rescore --offline`).
Evaluation only: no stage, rule or score changes.

## Context

Step 4 changes rules: it closes bypasses, cuts noise and adds detections. Every one of those
is judged on the DataDog samples (`baseline-1217`, 3,444 samples). Earlier steps tuned rules
on all of them, so a rule's DataDog gain was measured on the data it was designed from. Step 4
needs an honest number: a part of DataDog that no step-4 rule was tuned on. It also needs a
measure that matches what matters live: the share of releases that an OSV `MAL-` record
labels and that we miss.

A split by release would leak: a campaign publishes tens of near-identical packages from one
account, so a rule tuned on half the campaign catches the other half for free. An earlier
split keyed on each release's account looked balanced (13.83% / 13.16% OSV-labelled misses)
but still split packages whose versions came from different accounts.

## Decision

### The split

- **Who is split:** the samples of third-party sets (`source != prospective`, today only
  DataDog's). Our own runs' samples are in neither half: live data is judged by the offline
  replay (W2) and the live slices.
- **Groups:** union-find over package names and, for shape B samples (packages published to
  deliver malware), their publishers (`Change.new.publish.publisher`). Shape A samples (a
  compromised release of a real package) join by name only: a compromised account also
  publishes benign packages, so its account says nothing about them. A shape A and a shape B
  sample of the same name join through the name.
- **Half:** `HMAC-SHA256(key=b"kitsunox-step4-split-v1", msg="npm:" + the group's smallest
  package name)`; the low bit of the first byte is 0 for the tuning half (`tune`) and 1 for
  the held-out half (`held`). The key is fixed, so every machine computes the same split.
- **Storage:** `kitsunox eval split DATASET` writes `eval/datasets/npm/<dataset>.split.json`
  next to the dataset, pinned to the dataset's SHA-256 (a split made for another version of
  the dataset is refused). The dataset file is untouched. Dataset names may not end in
  `.split`.

On `baseline-1217` it gives 2,023 groups:

| Half | Samples | A | A follow-on | B | B follow-on |
|---|---|---|---|---|---|
| tune | 1,725 | 497 | 262 | 427 | 539 |
| held | 1,719 | 468 | 219 | 478 | 554 |

### The measures

`EvalReport.halves` gives, per half (`tune`, `held`) and per cell (`A`, `A/follow-on`, `B`,
`B/follow-on`, `all`):

- **M4**, all-sample recall: caught / samples (step 3's headline);
- **M3**, the OSV-labelled miss rate: of the samples an OSV record covers, how many are not
  caught. "Covers" is `LabelSet.match`, the matcher the dataset builder uses (an explicit
  version or a range). M3 is given under the dataset's own label set and, with `eval run
  --osv-labels ID`, under a second one;
- **`self_known_only`**: catches that rest on the release's own OSV record alone
  (`npm.known-malware.self`; decision 0029);
- the same with the **inspected samples** left out (`tune/uninspected`, `held/uninspected`;
  `--inspected FILE`).

An earlier figure of 14.3% OSV-labelled misses (454 of 3,179) matched with the dataset rows'
OSV ids, not `LabelSet.match`. It is not used.

### Subsets

`eval run --subset tune|held` runs one half, and `--samples-file FILE` the listed sample keys
(both together: the listed keys in that half), so a tuning subset of a few hundred samples runs
in well under the 1 h 38 min of a full run. A subset's report is saved as
`<dataset>--<predictor>--<scope>.json`, and a subset `full` run writes its own dump
(`<dataset>--<scope>--full.samples.jsonl.zst`), never replacing the whole dataset's, which the
`funnel*` predictors and `eval redecide` read.

### `eval redecide`

Noise cuts only remove or demote findings, so they can only lose reports, and the `full`
dump already holds everything needed to measure them. `eval redecide` (the logic of the design
prototype `dd_sim_pub.py`, built into the harness) changes each row as the cut would, then
re-decides it as `FunnelPredictor` does: the gates and Stage 4 with the sample's own context.
So a removed Stage 2 finding also changes what Stage 4 does (whether it compares the
repository, what `explained` lowers). Cuts: `--remove RULE[:unchanged]`, `--demote
RULE[:unchanged]` (`:unchanged`: only where gate 2 found the install code unchanged),
`--weak RULE` (into `WEAK_ALONE`) and `--low-cap-all` (option J: every LOW-only rule capped
at 3 together, the stage-7-to-28 cap; since W14 the same as `--low-only-mode J`, and
`--low-only-mode K2` measures the other alternative, decision 0028's addendum). It prints, per scope (`tune/malicious`,
`held/malicious`, `unsplit/benign`, ...), the samples that stop or start being reported and
how many of the dropped ones are OSV-labelled. A new detection is not a cut: it needs a real
`eval run`.

### The held-out rule

- Thresholds come from the live benign slices and the tuning half only, never from held-out
  results.
- **Held-out results are aggregates only.** No command prints a held-out sample's key or
  result: `EvalReport.forwarded`, `gate_losses` and `funnel_not_full` leave held-out samples out
  (`EvalReport.redacted` counts them), and `eval redecide` lists only tuning-half and unsplit
  samples. The `full` dump still holds every row, because re-deciding needs them; reading a
  held-out row from it by hand is a look like any other.
- **Every look is logged.** `eval run` on samples that include held-out ones refuses to run
  without `--looks-log FILE --look-note TEXT`, and appends a numbered line to the log
  (`notes/step4/heldout-looks.md` on the VM). `eval redecide` prints the held-out half's
  measures only with them. The loss counts `eval redecide` prints for each half are not a
  look: the brief requires them on both halves for every cut (0 OSV-labelled samples lost),
  and they don't give a held-out recall.
- **Three looks:** after Part 2, after Part 3, and at W24. W1's reproduction of step 3's
  held-out numbers (look 1 in the log) only re-derives figures the step 4 brief had already
  published; it is logged for completeness and is not one of the three. The code numbers the
  looks but doesn't stop a fourth: the log is the record, and the coordinator holds the count.
- If a rule's own gain differs between the halves by more than 2 points, the rule goes back
  for review.
- No rule may name a package, account, host or file hash taken from DataDog. Signatures stay in
  `static.known-signature` and are reported apart from the headline.

### Contamination, stated

- **Every rule up to step 3 was tuned on all of DataDog.** The held-out half is fresh only for
  step 4's changes. Its absolute recall is not an unbiased estimate of live recall; the gap
  between the halves for a step-4 rule is what the split measures.
- **The inspected samples.** The step-4 analyses read some samples of both halves: the 121
  misses drawn in `scratch-step4/fn/out/selected.json`, every sample named by
  `name@version` in a prototype output that people read (the `.out`, `.txt`, `.md` and `.log`
  outputs, and the step-4 notes and brief), and every sample of a package named in backticks
  in those notes. W1 froze them in `notes/step4/inspected.txt` (built by
  `notes/step4/inspected-build.py`): **207 samples, 105 tune and 102 held**. Machine dumps that
  cover every miss or every sample (`misses.jsonl`, `features.jsonl`, `datadog*.jsonl`) do not
  count: nobody read them sample by sample. Held-out results are reported with and without the
  inspected samples.
- **The self-publish worm rule (W18)** was designed from `npm publish` samples of both halves:
  95 of the 125 such misses are in the held-out half. Its held-out gain is contaminated and is
  reported separately, also without the inspected samples.
- The campaign-link measurements (W23) and the encoded-volume prototype (W9) also saw both
  halves; their DataDog gains are reported per half for the same reason.

## Consequences

- The step 3 baseline per half (`full`, under `LabelSet.match`; identical under label sets
  `20261217T044121Z` and `20261218T012406Z`):

| Half | Samples | Recall (M4) | OSV-labelled | OSV-labelled missed (M3) |
|---|---|---|---|---|
| tune | 1,725 | 87.13% (1,503) | 1,547 | 156 (10.08%) |
| held | 1,719 | 79.12% (1,360) | 1,536 | 260 (16.93%) |

  The held-out half already misses more than 15% of its OSV-labelled samples, so step 4's M3
  target (≤ 15% held-out) needs a real gain, not just no loss.
- `eval redecide` reproduces the design prototype's losses for the cuts of Part 3 (see
  `docs/evaluation.md`, results log, 2026-12-18).
- A held-out number costs a look, so tuning happens on `--subset tune` runs and
  `eval redecide`.

## The offline live replay (W2)

DataDog says what a rule catches; it can't say what it costs. The live ticks can, but a rule
change can't wait a week of ticks for its answer. So step 4 replays the ticks' recorded runs
offline with each candidate commit and compares the result with the baseline replay.

### Copy-out

Retention prunes a run's packuments after 3 days, its large tarballs after 4 and the run after
7, so the runs are copied out as they finish: `kitsunox replay copy --data-dir DATA --to COPY`
after each tick, for the whole of step 4 (on the VM `COPY` is
`/srv/kitsunox/scratch-step4/replay/data`).

- **What:** each finished run's `manifest.json`, changes, every `*snapshot.json`,
  `follow-on*.jsonl`, `correlate.jsonl` (the live outcome) and the small files a re-score reads
  (`triage.json`, `correlate.json`, `capture.json`, `report/report.json`); every blob those
  snapshots name; the label sets the run names, the newest label set and its watchlist.
- **Read-only on the source.** Source files are only opened for reading; everything is copied
  byte for byte through a temporary file and renamed. Never a hard link (a write to the copy
  would reach live data; `fs.protected_hardlinks` forbids them anyway) and never a symbolic
  link. A run is copied once its report's `index.md` exists (written last), and not while a
  tick holds the data directory's lock.
- **Space.** The bytes to copy are added up first; a copy that would leave less than 300 GB free
  stops with an error before writing, and the check repeats every GB. Each run appends a line
  to `COPY/copy-log.jsonl` (bytes new, bytes named, blobs missing), which gives the GB a day.
- **Not copied:** the deployment's audit salt. It is the service's secret (mode 0640). The
  replays use a fixed public salt instead, never a random one. The copied runs are shadow-mode
  runs, where the salt only decides which drops the audit counters name: no finding, report or
  `via` depends on it (`funnel.report_via`).

### Offline re-score

`kitsunox rescore --offline --data-dir SCRATCH` puts an `OfflineNetwork` client on every
fetcher. A fetcher still serves what its snapshot and the immutable index hold; any request
that reaches the client is refused at once (`NetworkDisabledError`, turned into a plain
`FetchError`: never retried, never transient), so the input is recorded as not evaluated, the
same as a replay miss. A seed's answers whose blob is gone are dropped first and refused the
same way. The run's summary and `rescore.json` count both by kind (`tarball`, the registry,
GitHub), plus the recorded failures a stage asked for again (Stage 3 re-asks the network for a
tarball Stage 2 got a 404 for, because the immutable index holds successes only; the tick got
no body either). An offline re-score skips the capture (it could only re-record its seed) and
runs Stage 4 without a GitHub token (the ticks have none).

`unshare -rn` would add a second wall (no network namespace at all), but unprivileged user
namespaces are blocked on the VM (`kernel.apparmor_restrict_unprivileged_userns = 1`), so it
isn't used; the refusing client is the only wall.

### Replay workspaces

`kitsunox replay run --copy COPY --to WORKSPACE --label NAME [--tier sample|full] [--next N]`
re-scores copied runs in a workspace of their own: one per code version, so two replays never
mix outputs. The workspace links the copy's blobs, label sets and watchlists, and holds a copy
of every copied run's files. A run is restored from the copy before it is replayed, and its
immutable index is rebuilt from the copy's Stage 2 and capture snapshots of the runs up to its
own `as_of` (a tarball a later run fetched was not there for this one). The run's pinned
follow-on input (`follow-on-history.jsonl`, which a seeded re-score would reuse) is removed, so
its follow-on pass reads the workspace's earlier runs' `follow-on.jsonl`: the replay's own for
runs the workspace replayed, the tick's for the others. A cut that stops a release being
reported then also stops its follow-ons in a `full` replay, as it would live; in the `sample`
tier the parents come from the ticks. Each replayed run appends its minutes, the stages'
seconds and what was not evaluated to `replay.jsonl`.

- **Tiers:** `sample` is every 4th copied run (from the oldest), for iteration; `full` is every
  copied run, at checkpoints only. One run per gap between ticks, at `nice -n 15`.
- **Baseline:** the step-3 commit `2537b30`'s rules replayed by this harness. W1 and W2 change
  no rule, so W2's own commit replays them (`pipeline_fingerprints()` are those of `2537b30`).

### `replay summary`

`kitsunox replay summary WORKSPACE [--against BASE_WORKSPACE] [--run RUN] --out FILE.json`
compares two sides of the same copied runs (default base: the ticks' own outcome, kept under
`before-rescore/`) and writes JSON and Markdown:

- **M1, releases a day:** unique releases reported via the funnel or the follow-on pass, × 24
  / feed-hours. Feed-hours are each run's window less what an earlier copied run covered, so
  they add up over the runs. Reports only an audit draw would make in enforce mode are counted
  apart.
- **M2, review items a day:** releases joined by package and UTC day, follow-ons under their
  reported parent (an item of its own when the parent isn't reported on that side: an upper
  bound in the `sample` tier), and, on one day, releases of one repository with the same
  non-empty deciding-evidence fingerprint ((rule, path, snippet with versions masked) of every
  MEDIUM+ finding). The repository alone never joins.
- per run and per day; each rule's fires, fires on reported releases and alone-marginal (the
  reported releases `correlate.decide` drops without the rule's findings); the added and
  removed releases with their deciding findings; labelled releases reported and missed under
  the newest label set (placeholders excluded); the not-evaluated counts; minutes per
  feed-hour per stage.

### Measured (2026-12-18)

- **Copy-out:** 27 finished runs (`20261217T051806Z` to `20261218T062650Z`), 106.2 GB of
  blobs, none missing; about 3.9 GB a run, so about 94 GB a day of ticks, at about 55 MB/s.
  735 GB were left free of 1,007 GB: at that rate the copy reaches the 300 GB floor in about
  4.5 more days, so step 4 has to bound its window or drop the oldest copied runs.
- **Baseline replay of the four step-3 runs:** 104 unique releases against the ticks' 103
  (M2 73 against 72). The one difference is `kage-baileys@26.12.85` in `012406Z`: that tick ran
  at 01:24Z on the step-2 code (Stage 4 version 28) before step 3 went live at 01:40Z, and its
  Stage 2 stopped the release; the step-3 shadow funnel stops nothing, and Stage 4 scores it 7
  (`code.capability-gained` MEDIUM). Every version's findings are identical in all four runs,
  and in the three runs the step-3 code ticked every version's history is identical too.
- **Not evaluated:** 41 requests refused, none of which changed a finding: 38 GitHub archives
  the ticks couldn't use either (over the 256 MiB response cap, so never recorded) and 3
  tarballs the ticks' Stage 3 fetched outside any snapshot (the live immutable index isn't
  copied).
- **Time:** 16-19 minutes a run at `nice -n 15` (Stage 3 about 1.8 times the tick's, as the
  workspace starts with no Stage 2/3 cache), so a `full` replay of 24 runs takes a day of
  gaps. The first run of a workspace also writes the immutable index (about 100,000 entries;
  written and renamed without a sync, since it is rebuilt from the copy when in doubt).
- Notes: `/srv/kitsunox/notes/step4/w2-replay.json` and `w2-baseline-summary.{json,md}` on the VM.

## Addendum 2026-12-24 (fix loop F3): own-vendor keys in `code.load-exfil`

The W24 evaluation found `code.load-exfil` over the brief's budget for a new MEDIUM rule (4.8
benign review items a day against 3, known issue K-7): mostly a client sending its own API key
to its own service (`FLYING_FREE_TOKEN`, `TSCRUB_API_TOKEN`, `PULSE_SECRET_KEY`,
`RAYBASE_ADMIN_COOKIE`, a test fake's `GEMINI_API_KEY`). In the same fix loop the rule gained
sinks (module aliases, DNS, sockets, secrets under `token`/`apikey` keys in a body) that can
only add such fires.

**Decision.** `code.load-exfil` v2 does not count a flow that sends one environment variable
to the vendor it is named for: the variable's vendor words (not `API`, `KEY`, `TOKEN`, ...)
equal the label the host's owner registered, or the host is in a short table for vendors whose
API host doesn't carry the word (`GEMINI` -> `generativelanguage.googleapis.com`). The host is
read only from a URL at the start of the call's first argument or one `host`/`hostname` field.
The cut never applies to a destination Stage 2 rates (an IP, an OAST endpoint, a webhook stay
HIGH), to the whole environment, identity reads or credential files, to an unknown host, or to
the vendors in `NEVER_OWN`: npm, git hosts and registries (a worm sends a stolen `NPM_TOKEN` or
`GITHUB_TOKEN` to their own APIs) and platforms whose hosts serve anyone's content (cloud
buckets and functions, app hosts, tunnels, chat webhooks, paste sites).

**Why this cut.** A key sent to its vendor's API reaches the vendor, not the attacker: the
owner's priority ranks a cut that quietly hides malware below a little noise, and this one
hides only a flow whose receiver is the party the secret already belongs to. A token-match
rule covers the long tail of small services (most W24 cases are not in any table); the
exclusions cover the vendors where "its own service" can still be the attacker's endpoint.
Rejected: a table of vendors only (misses the W24 cases), matching any host label (a
look-alike `openai.example.invalid` would pass), cutting by the package's name (a typosquat
names itself after its victim).

**Consequences.** Not measured: the fix loop runs no replay; the next W24-style replay should
count `code.load-exfil` again with both v2's cut and F3's added sinks. Known limit: an attacker
who registers `<vendor>.<tld>` for a vendor outside `NEVER_OWN` and sends that vendor's key
there is not counted ([ast.md](../stages/ast.md#fix-loop-f3-2026-12-24)).

## Addendum 2026-12-24 (fix loop F5): step-4 rules changed after their measurements

Fix loop F5 changed three step-4 rules whose W18, W19 and W21a numbers above and in the stage
docs were measured on the earlier versions: `static.self-publish` v3 (the renamed object's
`JSON.stringify` must feed a file write; more command, runner and rename forms),
`static.html-redirector` v4 (a library's sites count only at load; more navigation forms,
SVG, the size cap without inline `data:` payloads) and `code.agent-config-write` v2 (more
home expressions, a loopback base URL is no target, a helper's write is placed by the call
that hands it the path). The fix loop runs no evaluation, so these numbers are not
re-measured. The self-publish tie is the one change that can lose a W18 catch (a sample
whose stringify reaches the write some other way, such as a helper `toJson(pkg)`); the next
`eval run --subset tune` should count W18's 23 tuning-half catches again before a held-out
look, and the W19/W21a counts with it. Each change is otherwise covered by inert fixture
tests that fail at `be3d039` ([static.md](../stages/static.md#fix-loop-f5-2026-12-24),
[ast.md](../stages/ast.md#fix-loop-f5-2026-12-24)).
