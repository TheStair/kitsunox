# Architecture

> **Status:** Stage 0 and its core pieces are implemented (2026-10-27): the data models
> (`core/models.py`), the `Ecosystem` contract (`core/interfaces.py`), the caching fetcher
> (`util/http.py`), the safe extractor (`util/archive.py`), and the npm adapter. The `Rule` and
> `Stage` contracts below are still proposals and get finalized with Stage 1.

## Pipeline

```mermaid
flowchart LR
    subgraph sources[External sources]
        CF[npm replicate<br/>_changes feed]
        REG[registry.npmjs.org<br/>packuments + tarballs]
        POP[npm downloads API<br/>deps.dev]
        GH[GitHub<br/>repo at commit]
        OSV[OSV MAL- /<br/>GHSA malware]
    end

    CF --> S0
    REG --> S0
    S0[Stage 0<br/>Ingest + snapshot] -->|Change| S1[Stage 1<br/>Metadata triage]
    POP -.-> S1
    S1 -->|Candidate| S2[Stage 2<br/>Static diff heuristics]
    S2 -->|Candidate| S3[Stage 3<br/>AST capability delta]
    S3 -->|Candidate| S4[Stage 4<br/>Correlation + score]
    S1 -.unrouted versions.-> S4
    GH -.-> S4
    OSV -.-> S4
    S4 --> R[Report<br/>JSON + Markdown]

    S1 -.cleared.-> L[(Run ledger)]
    S2 -.cleared.-> L
    S3 -.cleared.-> L
    S4 -.cleared.-> L
```

The pipeline ends at Stage 4 and the report: Stage 5, the dynamic sandbox, was removed in
step 2 ([0022](decisions/0022-stage5-removed.md); the `v0.2.0-capstone` tag keeps it).

Each stage reads candidates and writes candidates. A stage never silently drops a change: items
it decides not to forward are written to the **run ledger** as *cleared at stage N*, with the
findings that were (or weren't) present. The ledger is what makes per-stage recall and
pass-through rates measurable.

## Determinism

The CLAUDE.md requirement ("same input + same rule versions → same output") is met by splitting
**fetching** from **analysis**:

1. **Snapshot.** Stage 0, and any later stage that fetches (tarballs, repo archives, OSV), does
   so through one caching HTTP client. Every response is stored content-addressed under `data/`,
   keyed by request, with the fetch time. A run is defined by a **snapshot manifest**: the change
   window, the `_changes` sequence range, and the hashes of every cached response it used.
2. **Analysis is pure.** Stages 1–4 are functions of (snapshot, rule versions, config). They
   never read the clock. "Now" is the run's explicit `as_of` timestamp.
3. **Replay.** `kitsunox run --snapshot <id>` re-runs analysis offline and must produce
   byte-identical JSON output. Tests enforce this.
4. **Stable ordering.** Every collection that reaches output is sorted by a defined key. Set
   iteration and dict insertion order don't count as defined.

## Data models (pydantic v2, in `core/`)

Sketch only. Field lists will be refined in Phase 2.

| Model | Purpose | Key fields |
|---|---|---|
| `PackageVersionRef` | Identifies one release | `ecosystem`, `name`, `version` |
| `PublishInfo` | How a version was published | `publisher`, `published_at`, `trusted_publisher` (bool + provider), `has_provenance`, `approver`, `git_head` |
| `Change` | Unit of work from Stage 0 | `new: PackageVersionRef`, `previous: PackageVersionRef \| None` (None ⇒ shape B), `new_publish`, `previous_publish`, `manifest_new`, `manifest_previous`, `repository_url`, `popularity` (weekly downloads, dependents), `artifact_refs` (tarball URL + integrity) |
| `Finding` | One rule firing | `rule_id`, `rule_version`, `severity`, `weight`, `title`, `explanation`, `evidence: list[Evidence]` |
| `Evidence` | Proof for a finding | `kind` (file-span, manifest-field, metadata), `path`, `line_start/end`, `snippet` (truncated, escaped), `before`/`after` |
| `Candidate` | A change moving through the pipeline | `change`, `findings`, `score`, `stage_history` (which stage passed/cleared it and why) |
| `RunManifest` | Reproducibility record | `run_id`, `as_of`, `window`, `snapshot_hash`, `rule_versions`, `config_hash`, tool version |

`Evidence.snippet` is always treated as untrusted text. Renderers must escape it, and it is never
interpreted. This matters again once an LLM stage exists.

### Schema versions

Every record written to disk on its own (`Change`, `SkippedPackage`, `RunManifest`, `Watchlist`,
`Snapshot`, cached `SnapshotEntry`) carries `schema_version`. Loaders check it before validating
and refuse other versions with a clear error (`util/schema.py`, `Persisted.load_json`). Any
incompatible model change bumps the version and gets a devlog entry. Old files are re-created,
or a migration is added if they are evaluation data worth keeping.

## Interfaces

```python
class Ecosystem(Protocol):  # implemented: core/interfaces.py
    name: str

    def feed_head(self) -> int: ...  # current change-feed position
    def list_changes(self, since: int, until: int) -> list[ChangeStub]: ...  # feed (since, until]
    def build_changes(self, stub: ChangeStub, window: Window) -> list[Change]: ...
    def fetch_artifact(self, artifact: ArtifactRef) -> ArtifactTree: ...  # verify + safe extract


class Rule(Protocol):  # implemented: core/rules.py; rules in rules/, ecosystems/<eco>/rules/
    id: str  # e.g. "npm.install-hook"
    version: int  # bump when behavior changes; recorded on every Finding

    # RuleContext = {as_of}; rules never read the clock, network or environment
    def evaluate(self, change: Change, ctx: RuleContext) -> Sequence[Finding]: ...


class Stage(Protocol):  # proposed: stages/ (Stage 1 is a function, stages/triage.py)
    id: StageId

    def run(self, candidates: Sequence[Candidate], ctx: StageContext) -> StageResult: ...

    # StageResult = forwarded candidates + cleared candidates (→ ledger)
```

- **Why the Ecosystem contract takes a feed range, not just a window:** the npm feed has no
  timestamps, so discovery has to work in feed positions. The publish-time window is applied
  afterwards, to each packument's per-version times. Other feeds (e.g. PyPI's serial-numbered
  changelog) fit the same shape. Details: [stages/ingest.md](stages/ingest.md).
- **`ArtifactTree`** is an extracted, read-only view of a tarball or repo archive. Extraction
  rejects absolute paths, `..`, symlinks/hardlinks that point outside the root, device files,
  and archives that exceed size / file-count / compression-ratio limits. Nothing is ever
  executed.
- **Forward vs. clear** is decided per stage by a documented policy: forward if any rule at or
  above a severity fired, or the cumulative score is past the stage threshold. Thresholds come
  from evaluation, not guesswork.
- **Scoring** (`core/scoring.py`, used by Stage 4) is the sum of `weight` over the rules that
  fired, each rule counted once at its largest weight (Stage 2 reports one finding per file),
  plus named *combination rules*; Stage 2's generic file rules, when only LOW, together add
  at most 3. Every term in the score appears in the report. Stage 4 reports any version with a
  MEDIUM+ finding, or whose score reaches the report score, and orders the queue by score. It
  reads every triaged version, not only those routed to Stages 2-3, so weak Stage 1 signals on
  unrouted versions can still combine. See
  [decision 0010](decisions/0010-stage4-correlation-and-repo-comparison.md) and
  [0028](decisions/0028-generic-low-cap.md).
- **LLM extension point:** a future stage implementing `Stage` (or rules implementing `Rule`) in
  `modules/`. It must take candidates and evidence as data and emit findings like any other
  rule. No other part of the pipeline changes.

## Stage contracts (summary)

| Stage | Input | Fetches | Output / forward criteria |
|---|---|---|---|
| 0 Ingest | change window | `_changes` page(s), packuments, popularity | One `Change` per new version in the window, with the previous version resolved |
| 1 Metadata + intel | `Change` | OSV labels, the run's watchlist, packuments of added dependencies (since [0029](decisions/0029-intel-in-stage-1.md); `triage-snapshot.json`); each updated package's first release, from the packument Stage 0 recorded (`snapshot.json`, read from disk; gate 1's `young` route, step 4 W22) | Manifest and publish-info rules, then the intel rules (known malware, provenance, dependency reputation, revived-with-new-dependency). Gate 1 ([0030](decisions/0030-funnel-gates-and-audit-sample.md)): forward on a signal (MEDIUM+ or score ≥ 4, intel included) or Stage 1's routes (since W22 also `young`: an update of a package first released at most 7 days before it); emit `PackageBatch` per package per run ([stages/triage.md](stages/triage.md)) |
| 2 Static | `PackageBatch` (all versions of one package in a run + base) | tarballs (every version + base) | Each distinct file content not in the base is analysed once (cached by content hash + rule versions across runs); findings are attributed to the first version containing them. Entropy, blob, URL/IP and keyword rules |
| 3 AST | `Candidate` | nothing new | tree-sitter parse of changed JS/TS; per-file capability sets; **capability delta** findings |
| 4 Correlate | every triaged `Candidate` (Stages 2-3's version where they ran) | repo refs + archive at `gitHead`/tag; with `GITHUB_TOKEN`, repository facts for clean comparisons and the previous release's commit against the release's (REST API); packuments of packages loaded without being declared | Tarball-vs-repo diff, undeclared-and-missing, follow-ons, git dependencies, campaign links (step 4 W23), score; report on MEDIUM+ or score ≥ `REPORT_SCORE` ([stages/correlate.md](stages/correlate.md)) |

**The link store** (`data/links.sqlite`, step 4 W23, [decision 0037](decisions/0037-campaign-links.md))
is the one store three stages share: Stage 1 writes releases and account keys, Stage 3 role
files with code and endpoint keys, Stage 4 the seeds (our `malicious` verdicts, from the
verdict log) and reads the links in its campaign pass. Tables `release`, `key`, `link_key`,
`file`, `code_key`, `endpoint_key`, `seed`; retention 90 days by first sight (seeds' releases
kept); each writer runs under the data-directory lock, and a store that can't be read or
written costs links, never a stage.
| Report | final candidates + ledger | n/a | `report.json` (canonical) → per-candidate Markdown + `index.md`; the cross-run review queue and a daily summary per UTC day, pushed to a private reports repository ([0026](decisions/0026-daily-summaries-in-a-private-reports-repository.md)). The queue, the daily summary, the notifications and the viewer count **review items** (`reporting/items.py`, [0036](decisions/0036-review-item-unit.md)): one package's releases of a UTC day, a follow-on with its parent, and one repository's releases that day with identical deciding evidence |

### Decision records

Every stage appends one `StageDecision` to each version's `history`, so per-stage metrics
(the ledger, `docs/evaluation.md`) can be computed from the outputs. Step 3 gives it the
fields the funnel needs (`stages/funnel.py`, below). They are optional and left out on disk
when unset, so a decision written before them reads and writes byte for byte as before.

| Field | Meaning |
|---|---|
| `stage` | `triage`, `static`, `ast` or `correlate` |
| `forwarded` | Passed this stage's gate (decision 0030). Stage 1: gate 1 (its routes, decision 0008, plus a signal from the intel or the score, an incomplete lookup, or a batch sibling). Stages 2 and 3: gates 2 and 3 (before step 3's shadow funnel: the same as `flagged`). Stage 4: reported. In shadow mode a version whose gate dropped it is still carried on. |
| `reason` | Why, for people (`rules: ...`, the route, `score X; ...`) |
| `flagged` | The stage's own findings reached MEDIUM (Stage 1: its metadata rules'; its routes and its intel's findings are not flags). Stage 4: reported, like `forwarded`. None on decisions written before the field. |
| `code` | The funnel's code, `<gate>:<pass\|drop\|exit>:<code>[:<stratum>]`, e.g. `g1:pass:watched`, `g2:drop:no-code-change:low`, `g2:exit:no-files:size-cap`. Only `stages/funnel.py` writes and parses it. |
| `score` | The score of the findings so far: on a gate's decision (Stages 1-3) the score the gate saw, on Stage 4's its score |
| `audit` | On a drop: the audit rate (π) enforce mode would use, set only when the version's draw is below it (enforce would carry the drop on). Undrawn drops leave it out; their π is the run's `AUDIT_RATES` (`correlate.json`, `funnel.gates`) |
| `entered` | Stage 4 only: how enforce mode would let the version in (`gates`, `git-dependency`, `follow-on`, `audit`); None when a gate would stop it, and then `code` is that gate's |
| `via` | Stage 4 only, on a reported version: how enforce mode would reach the report (`funnel`, `follow-on`, `audit`: only an audit draw, if any, would). With `entered` and the run's mode, `funnel.report_count` tells an audit draw (counted apart from M1/M2) from a shadow-mode gate loss (counted; decision 0036 addendum 2026-12-23) |
| `compare` | Stage 4 only: the repository comparison's outcome for a version it wanted compared (`ok`, `none:<reason>`, `over-budget`, `network`) |
| `would_compare` | Stage 4 only: enforce mode would compare it (entered through the gates with a signal, or one of the run's first `MAX_AUDIT_COMPARISONS` audits) |

Readers that mean "this stage flagged it" (Stage 4's repository choice `wants_repo`, the
ledger's `s1`/`s2`/`s3`, the stage counts `collect` and the CLI print) call
`StageDecision.is_flagged()`: `flagged`, or for an older decision what `forwarded` meant then.
Readers that mean the gate or the report (Stage 1's route, the capture targets, the Stage 1
predictors, the report's list of reported versions) keep reading `forwarded`. The ledger's
`s1` is `rules` when Stage 1 flagged the version, else the route its reason names, else read
from gate 1's code; the gate's codes themselves go to the ledger's funnel fields (`exit`,
`entered`, `via`, ...; `docs/evaluation.md`, W6).

The code that runs before this change (`3d9999a` and earlier) cannot read these fields
(`Record` forbids unknown fields): a rollback past this change must first finish or give up
the pending runs the new code wrote, and rebuilds of their reports fail on the old code.

**The funnel** (`stages/funnel.py`) holds the gates as pure functions, with no I/O, so the
live stages and the evaluation's predictors make the same decision: `signal(findings)` (any
MEDIUM+ finding, `WEAK_ALONE` included, or a score of at least `GATE_SCORE` = 4), `gate1`
(the bar, Stage 1's routes, an incomplete intel lookup, a batch sibling), `gate2` (the bar,
install code, no usable base, a changed manifest entry point (`entry_manifest`), a changed
runnable file (`runnable_index`: JS/TS sources, gyp files and what installing runs); a version
without files exits), `gate3` (the bar over Stages 1-3's raw findings, or a name Stage 4 must
look up), `stage4_entry` and `stage4_exit`, the keyed audit draw `audit_draw(salt, ref)` and
the enforce-mode rates `AUDIT_RATES`. Since step 3 W5 the stages call them in **shadow mode**
(decision 0030): Stage 1 records gate 1 (`triage.gated`), Stage 2 gate 2 per version against
its `change.previous` (`funnel.code_facts` once per tree, a small `CodeDiff` per version),
Stage 3 gate 3, and Stage 4 each version's entry or exit with `via`, `compare` and
`would_compare`, counted in `correlate.json`'s `funnel` block. Nothing is dropped: Stage 2
reads gate 1's survivors (today's routes plus the few the intel's signal adds), Stage 3 and
Stage 4 read what they read before, and no finding or Stage 4 decision changes. The audit
salt is `data/state/audit-salt` (`DataDir.audit_salt`). `collect`, `run` and `schedule system`
take `--funnel shadow` (the default) or `--funnel enforce` (W9, built and tested, not deployed
until the owner switches): Stage 2 also reads the audited gate-1 drops, Stage 3 analyses only
what gate 2 or an audit let through, and Stage 4 works only on the versions that enter it,
writing every other line through with one decision that names the gate that stopped it, so
`correlate.jsonl` still has one line per triaged version
([correlate.md](stages/correlate.md#the-funnel-in-enforce-mode-w9)). A pending run whose Stage 1
has no gate codes is redone from Stage 1. Redoing Stage 1 (`run_stages` from Stage 1 or 2)
first deletes the outputs it makes stale, `batches`, `static`, `ast` and `correlate` `.jsonl`
(a re-score keeps `correlate.jsonl` until its own replaces it), so a tick killed during the
redo resumes on the redo's own outputs, never on a mix of old and new ones.

### Stage outputs are atomic

A run's stage outputs are whole or absent, never torn. `collect` resumes a pending run from the
first stage whose output is missing (`_resume_from`), so a truncated `static.jsonl` would count
as a finished Stage 2, and the later stages would fail on it every tick for the days a run
stays pending (`STAGES_CATCH_UP`, `READ_CATCH_UP`). A run over 30,000 changes is cut into parts before Stage 1, each a
run of its own ([ingest.md](stages/ingest.md#runs-bounded-by-size), decision
[0054](decisions/0054-runs-bounded-by-size.md)).

- **JSONL outputs** (`changes`, `skipped`, `triage`, `batches`, `static`, `ast`, `correlate`)
  go through `write_jsonl`: streamed to `<name>.tmp` next to the target, synced to disk, then
  renamed into place (`util/files.atomic_output`). An error removes the temp file and leaves
  the target as it was; a temp file left by a killed tick is not an output (the resume ignores
  it) and the next attempt overwrites it. One left in a run that is never resumed (and
  `atomic_write`'s `.<name>.<pid>.<thread>.tmp`, such as the follow-on rewrite's) is deleted
  when the run is pruned, with its intermediate outputs (`core/retention.py`, `TEMP_SUFFIX`).
- **`correlate.jsonl`** stays streamed (never held in memory): it is written to
  `correlate.jsonl.tmp`, the follow-on pass rewrites lines there, and it is renamed last, after
  `correlate.json`, the follow-on index and `correlate-snapshot.json`. A run that has it has
  all of Stage 4's outputs.
- **JSON files** (`manifest.json`, the stage snapshots, `correlate.json`, `capture.json`,
  `rescore.json`, `stages-given-up.json`, `stage4-attempts.json`, the report) are written whole with `atomic_write`.
  The file that marks a step as done is written last: `triage.jsonl` after `triage.json` and
  `triage-snapshot.json` (Stage 1's intel, decision 0029), `static.jsonl` after Stage 2's
  snapshot, `capture-snapshot.json` (which `collect` takes as "captured") after
  `capture-large-snapshot.json` and `capture.json`, and `correlate.jsonl` after Stage 4's snapshot.

Ingest volume, measured once on 2026-10-27: about 6,000 distinct packages changed in roughly
80 minutes of `_changes` sequence. That's on the order of 100k package changes per day, so
Stage 0 and Stage 1 must cope with all of them. A tick fetches the tarballs of small versions and
of new packages before any stage, since npm deletes malicious ones within hours
([0056](decisions/0056-tarballs-before-any-stage.md)). Stage 2 fetches the rest of what it reads. The
tarballs of small versions (at most 1 MiB declared) that Stage 1 dropped are kept as data and never read,
for labels that arrive later
([0024](decisions/0024-capture-dropped-tarballs.md)).

## Data sources

Chosen sources and the alternatives considered are in
[decisions/0002-data-sources.md](decisions/0002-data-sources.md).
