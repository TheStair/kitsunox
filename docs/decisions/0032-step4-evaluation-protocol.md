# 0032: Step 4 evaluation protocol: a frozen DataDog split, held-out looks, OSV-labelled misses

**Date:** 2026-12-18
**Status:** Accepted (step 4 brief, item W1; the design notes `notes/step4/design-5.md` §6 and
`design-6.md` §4 on the VM). The replay part (W2) is added to this note when it lands.
**Code:** `evaluation/split.py` (the split, the per-half measures, the looks log),
`evaluation/redecide.py` (`eval redecide`), `evaluation/metrics.py` (`EvalReport.halves`,
`judge`), `evaluation/harness.py` (`make_split`, `select`, `run_eval`, `run_redecide`),
`core/scoring.py` (`cap_every_low`, used only by `eval redecide`), `cli.py` (`eval split`,
`eval run --subset/--samples-file/--osv-labels/--inspected/--looks-log`, `eval redecide`).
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
at 3 together, the stage-7-to-28 cap). It prints, per scope (`tune/malicious`,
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
