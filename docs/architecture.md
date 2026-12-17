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
  plus named *combination rules*; Stage 2's seven generic regexes, when only LOW, together add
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
| 1 Metadata | `Change` | nothing (uses snapshot) | Manifest and publish-info rules. Forward on MEDIUM+ or watched package; emit `PackageBatch` per package per run ([stages/triage.md](stages/triage.md)) |
| 2 Static | `PackageBatch` (all versions of one package in a run + base) | tarballs (every version + base) | Each distinct file content not in the base is analysed once (cached by content hash + rule versions across runs); findings are attributed to the first version containing them. Entropy, blob, URL/IP and keyword rules |
| 3 AST | `Candidate` | nothing new | tree-sitter parse of changed JS/TS; per-file capability sets; **capability delta** findings |
| 4 Correlate | every triaged `Candidate` (Stages 2-3's version where they ran) | repo refs + archive at `gitHead`/tag; with `GITHUB_TOKEN`, repository facts for clean comparisons and the previous release's commit against the release's (REST API); OSV labels | Tarball-vs-repo diff, known-malware dependencies, combination rules, score; report on MEDIUM+ or score ≥ `REPORT_SCORE` ([stages/correlate.md](stages/correlate.md)) |
| Report | final candidates + ledger | n/a | `report.json` (canonical) → per-candidate Markdown + `index.md`; a daily summary per UTC day, pushed to a private reports repository ([0026](decisions/0026-daily-summaries-in-a-private-reports-repository.md)) |

### Stage outputs are atomic

A run's stage outputs are whole or absent, never torn. `collect` resumes a pending run from the
first stage whose output is missing (`_resume_from`), so a truncated `static.jsonl` would count
as a finished Stage 2, and the later stages would fail on it every tick for the 48 hours a run
stays pending (`STAGES_CATCH_UP`).

- **JSONL outputs** (`changes`, `skipped`, `triage`, `batches`, `static`, `ast`, `correlate`)
  go through `write_jsonl`: streamed to `<name>.tmp` next to the target, synced to disk, then
  renamed into place (`util/files.atomic_output`). An error removes the temp file and leaves
  the target as it was; a temp file left by a killed tick is not an output (the resume ignores
  it) and the next attempt overwrites it.
- **`correlate.jsonl`** stays streamed (never held in memory): it is written to
  `correlate.jsonl.tmp`, the follow-on pass rewrites lines there, and it is renamed last, after
  `correlate.json`, the follow-on index and `correlate-snapshot.json`. A run that has it has
  all of Stage 4's outputs.
- **JSON files** (`manifest.json`, the stage snapshots, `correlate.json`, `capture.json`,
  `rescore.json`, `stages-given-up.json`, the report) are written whole with `atomic_write`.
  The file that marks a step as done is written last: `static.jsonl` after Stage 2's
  snapshot, `capture-snapshot.json` (which `collect` takes as "captured") after
  `capture.json`, and `correlate.jsonl` after Stage 4's snapshot.

Ingest volume, measured once on 2026-10-27: about 6,000 distinct packages changed in roughly
80 minutes of `_changes` sequence. That's on the order of 100k package changes per day, so
Stage 0 and Stage 1 must cope with all of them. Tarballs are fetched only from Stage 2 on:
Stage 2's, and right after it those of the small versions (at most 1 MiB declared) Stage 1
dropped, captured as data and never read, for labels that arrive later
([0024](decisions/0024-capture-dropped-tarballs.md)).

## Data sources

Chosen sources and the alternatives considered are in
[decisions/0002-data-sources.md](decisions/0002-data-sources.md).
