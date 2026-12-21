"""File-stage predictors for evaluation: what the stages that read package files decide.

Every predictor here runs the live stages' own code on one sample at a time: Stage 1
(`triage.triage`, then for the predictors with intel `intel.with_intel`) and gate 1
(`triage.gated`), Stage 2 (`static.analyse_batch`, which records gate 2) and Stage 3
(`ast.analyse_batch`, which records gate 3), each on a one-version batch. Gate 1's `young`
route (step 4 W22) gets the package's first release from the sample's own packument
(`StaticRules.first_release`). A version is read when gate 1 passes it
(`SampleFindings.routed`), and Stage 2 refuses a version over its size cap
(`static.read_mode`) as live, so it exits without files (`g2:exit:no-files:size-cap`).

Where each sample's files come from:

- DataDog samples: the package files inside the sample's encrypted zip (decrypted in memory,
  never written out). The base is the previous version's tarball from npm.
- Everything else (benign samples from our runs): new and base tarballs from npm.

npm tarballs are integrity-checked and cached immutably under `data/eval/tarballs/`, so a
re-run is offline. A base that npm no longer serves is treated as unavailable (every file is
new, and gate 2 has no base), and such samples are counted in `notes`, as are samples whose
own files are unavailable.

The predictors:

- `stage2-rules`, `stage1+2-rules`, `stage3-rules`: a stage's rules on every sample, as if it
  read every release (upper bounds; no routing, no size cap).
- `pipeline` (Stages 1-2: Stage 1 flags it, or Stage 2 does on what gate 1 passes) and
  `pipeline+3` (Stages 1-3): step 1's end-to-end columns, kept for comparison.
- `pipeline+4`: Stage 4 too (`Correlated`), with the newest label set and watchlist.
- `full` (`FullCollector`): `pipeline+4` with the dataset's label set and the watchlists its
  samples were imported with; it writes each sample's analysis to a dump
  (`evaluation/funnel_eval`), from which `funnel`, `funnel@1`, `funnel@2` and `funnel@3`
  (`FunnelPredictor`) re-decide the gates without reading any file again.
"""

from __future__ import annotations

import threading
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from http import HTTPStatus
from pathlib import Path
from typing import Final, override

import httpx
from pydantic import Field

from kitsunox.core.models import (
    ArtifactRef,
    Candidate,
    Change,
    Finding,
    PackageBatch,
    Record,
    Severity,
    StageDecision,
    VersionSnapshot,
)
from kitsunox.core.rules import ArtifactRule, RuleContext, rules_fingerprint
from kitsunox.core.run import DataDir, RunManifest
from kitsunox.core.watchlist import Watchlist
from kitsunox.ecosystems.npm.code_files import code_files
from kitsunox.ecosystems.npm.entry import load_sources
from kitsunox.ecosystems.npm.install import gyp_commands, install_sources
from kitsunox.ecosystems.npm.registry import NpmEcosystem
from kitsunox.ecosystems.npm.repo import NpmLocator
from kitsunox.ecosystems.npm.rules.artifact import RULES as NPM_ARTIFACT_RULES
from kitsunox.ecosystems.npm.rules.artifact import HiddenInstallScript
from kitsunox.ecosystems.npm.rules.correlate import INTEL_RULES, foreign_added_dependencies
from kitsunox.evaluation.datadog import RAW_URL, SAMPLE_LIMITS, ZIP_PASSWORD, sample_packument
from kitsunox.evaluation.dataset import EvalSample, ExternalSampleSet
from kitsunox.evaluation.funnel_eval import (
    GateInputs,
    SampleDumpHeader,
    SampleRow,
    Stage4,
    Variant,
    decide_full,
    decide_row,
    funnel_path,
    outcome,
    read_dump,
    with_ledger,
    write_dump,
)
from kitsunox.evaluation.labels import LabelSet, label_store
from kitsunox.evaluation.ledger import pipeline_fingerprints
from kitsunox.evaluation.metrics import Outcome
from kitsunox.githost.github import TOKEN_ENV, GitHub, GitHubRepo
from kitsunox.rules.partial import omitted_files
from kitsunox.rules.static import RULES as STATIC_RULES
from kitsunox.stages import ast, static
from kitsunox.stages.ast import CapabilityCache
from kitsunox.stages.code import CODE_RULES
from kitsunox.stages.correlate import (
    CorrelationContext,
    SourceDependency,
    correlate,
    wants_repo,
)
from kitsunox.stages.funnel import (
    TEST_SALT,
    CodeFacts,
    code_diff,
    code_facts,
    gates_fingerprint,
)
from kitsunox.stages.gitdeps import NpmGitDependencyLookup
from kitsunox.stages.intel import (
    MAX_LOOKUPS_PER_RELEASE,
    NPM,
    NpmDependencyLookup,
    with_intel,
)
from kitsunox.stages.repo import RepoComparison, RepoMemory, compare, with_history, with_trust
from kitsunox.stages.review import CORRELATION_RULES
from kitsunox.stages.static import ContentCache, Unavailable, partial_policy, read_mode
from kitsunox.stages.triage import (
    FirstRelease,
    RecordedFirstReleases,
    at_least,
    gated,
    triage,
)
from kitsunox.util.archive import ArtifactTree, extract_zip, partial_view
from kitsunox.util.disk import DiskSpaceError
from kitsunox.util.env import env_value
from kitsunox.util.http import (
    BlobStore,
    FetchedResponse,
    FetchError,
    FetchMode,
    HttpFetcher,
    Snapshot,
    TransientFetchError,
)

Tree = Mapping[str, bytes]
# Prefix of the `notes` that say what a result was computed with (rule fingerprint, watchlist,
# lookup counts), as opposed to the ones that count samples something went wrong for.
ABOUT: Final = "about: "
# The audit draws' salt in the evaluation: a fixed one (`funnel.TEST_SALT`), not a
# deployment's secret, so its draws only illustrate what enforce mode would audit.
EVAL_SALT: Final = TEST_SALT


def strip_to_package(tree: Tree) -> dict[str, bytes]:
    """DataDog zips nest files as `tmp/<x>/<name>/package/<file>`; keep what is under the
    first `package/` directory, the same layout as an npm tarball with its prefix stripped."""
    out = {}
    for path, content in tree.items():
        parts = path.split("/")
        if "package" in parts[:-1]:
            out["/".join(parts[parts.index("package") + 1 :])] = content
    return out


class SampleFindings(Record):
    """Every stage's findings for one sample, from the live stages' code.

    `routed` is gate 1's decision (Stage 2 reads the version). `stage1` holds Stage 1's
    metadata findings and, for a predictor with intel, its intel's. `stage2`/`stage3` are None
    when the stage did not run (not routed, or not part of the predictor). `history` holds the
    stages' decisions with their gates' codes; `stage1_decision` is Stage 1's own, before gate
    1; `gate2` what gate 2 decided on."""

    stage1: tuple[Finding, ...]
    routed: bool
    stage2: tuple[Finding, ...] | None = None
    stage3: tuple[Finding, ...] | None = None
    history: tuple[StageDecision, ...] = ()
    stage1_decision: StageDecision | None = None
    gate2: GateInputs | None = None
    package: Mapping[str, bytes] | None = Field(default=None, exclude=True)

    @property
    def stage1_flagged(self) -> bool:
        return _flags(self.stage1)

    @property
    def stage2_flagged(self) -> bool:
        return _flags(self.stage2 or ())

    @property
    def stage3_flagged(self) -> bool:
        return _flags(self.stage3 or ())

    @property
    def findings(self) -> tuple[Finding, ...]:
        return self.stage1 + (self.stage2 or ()) + (self.stage3 or ())

    def decision(self, stage: str) -> StageDecision | None:
        return next((d for d in self.history if d.stage == stage), None)


def _flags(findings: Sequence[Finding]) -> bool:
    return any(at_least(f.severity, Severity.MEDIUM) for f in findings)


class _SampleFiles:
    """The files `static.analyse_batch` and `ast.analyse_batch` read for one sample: its own
    (`new`) and its previous release's (`base`). No `read_mode` attribute: a version read whole
    keeps the base the evaluation always gave it (decision 0021, option B; `as_read`)."""

    def __init__(self, change: Change, new: Tree | Unavailable, base: Tree | Unavailable) -> None:
        self.new_ref = change.new.ref
        self.new = new
        self.base = base

    def __call__(self, snapshot: VersionSnapshot) -> Tree | Unavailable:
        return self.new if snapshot.ref == self.new_ref else self.base


class StaticRules:
    """Stage 2 alone: forward if any new file content has a finding at MEDIUM or above.

    Subclasses choose which stages run (`include_stage2/3`), when the file stages are needed
    (`needs_files`), whether Stage 2's size cap applies (`capped`), whether Stage 1 runs its
    intel (`intel_context`) and what is forwarded (`decide`)."""

    name = "stage2-rules"
    include_stage2 = True
    include_stage3 = False
    capped = False

    def __init__(
        self,
        data: DataDir,
        external: list[ExternalSampleSet],
        *,
        client: httpx.Client | None = None,
    ) -> None:
        """`client`: the tarball fetcher's (e.g. `util.http.OfflineNetwork`'s, so only the
        evaluation's cache answers)."""
        root = data.root / "eval" / "tarballs"
        self.data = data
        self.npm = NpmEcosystem(
            HttpFetcher(
                store=BlobStore(root / "blobs"),
                snapshot=Snapshot(),
                mode=FetchMode.RECORD,
                immutable_index=root / "http-immutable",
                client=client,
            )
        )
        self.cache = ContentCache(data.cache_db("static"), STATIC_RULES)
        self.capabilities = CapabilityCache(data.cache_db("ast"))
        self.malware = BlobStore(data.root / "eval" / "malware" / "blobs")
        self.zip_blobs: dict[str, str] = {}
        for sample_set in external:
            snapshot_path = data.root / "eval" / "external" / sample_set.ecosystem / "snapshots"
            snapshot = Snapshot.load(snapshot_path / f"{sample_set.id}.json")
            by_url = {e.url: e.sha256 for e in snapshot.entries.values()}
            for item in sample_set.samples:
                url = f"{RAW_URL}/{sample_set.commit}/samples/npm/{item.path}"
                if url in by_url:
                    self.zip_blobs[f"{sample_set.source}:{item.path}"] = by_url[url]
        self.notes: Counter[str] = Counter()
        self._lock = threading.Lock()
        self._stage0: dict[str, Snapshot | None] = {}

    def forward(self, change: Change, sample: EvalSample) -> bool:
        try:
            return self.decide(change, self.collect(change, sample))
        except DiskSpaceError:
            raise
        except Exception as exc:  # hostile archives: count, never abort the evaluation
            self._note(f"error: {type(exc).__name__} (not forwarded)")
            return False

    def needs_files(self, found: SampleFindings) -> bool:
        return True

    def decide(self, change: Change, found: SampleFindings) -> bool:
        return found.stage2_flagged

    def intel_context(self, change: Change, sample: EvalSample) -> CorrelationContext | None:
        """Stage 1's intel context for this sample; None: Stage 1 runs its metadata rules only
        (the predictors measured before decision 0029)."""
        return None

    def stage1(self, change: Change, sample: EvalSample) -> tuple[StageDecision, Candidate]:
        """Stage 1 as live (`triage`, the intel when the predictor has it, gate 1), with the
        release's own publish time as `as_of`: its own decision and the gated candidate."""
        candidate = triage(
            change,
            RuleContext(as_of=_as_of(change)),
            first_release=self.first_release(change, sample),
        )
        own = candidate.history[-1]
        ctx = self.intel_context(change, sample)
        if ctx is not None:
            candidate = with_intel(candidate, ctx, INTEL_RULES)
        (candidate,) = gated((candidate,), EVAL_SALT)
        return own, candidate

    def first_release(self, change: Change, sample: EvalSample) -> FirstRelease | None:
        """Gate 1's `young` lookup (step 4 W22) for an update: a DataDog sample's from the
        packument its zip holds (`package_info`, fetched when DataDog collected it, which may
        list later versions but never a later first release); a live sample's from its run's
        Stage 0 snapshot when the data directory still has it (`RecordedFirstReleases`). None
        (the route is off) for a new package or when neither is there; counted in the notes."""
        if change.previous is None:
            return None
        label = next((i for i in sample.label_ids if i in self.zip_blobs), None)
        if label is not None:
            try:
                archive = self.malware.get(self.zip_blobs[label])
                packument = sample_packument(archive, sample.ref.name)
            except FileNotFoundError, FetchError, ValueError:
                self._note("first release unknown (no readable package_info)")
                return None
            first = packument.first_release()
            return lambda name: first if name == sample.ref.name else None
        stage0 = self._stage0_snapshot(sample.run_id)
        if stage0 is None:
            self._note("first release unknown (no Stage 0 snapshot)")
            return None
        return RecordedFirstReleases(self.data.blobs, stage0)

    def _stage0_snapshot(self, run_id: str) -> Snapshot | None:
        with self._lock:
            if run_id not in self._stage0:
                path = self.data.run_dir(run_id) / "snapshot.json"
                self._stage0[run_id] = Snapshot.load(path) if path.exists() else None
            return self._stage0[run_id]

    def collect(self, change: Change, sample: EvalSample) -> SampleFindings:
        own, candidate = self.stage1(change, sample)
        found = SampleFindings(
            stage1=candidate.findings,
            routed=candidate.history[-1].forwarded,
            history=candidate.history,
            stage1_decision=own,
        )
        if not self.needs_files(found):
            return found
        new, base = self._files(change, sample)
        read = analyse_sample(
            candidate,
            new,
            base,
            self.cache if self.include_stage2 else None,
            self.capabilities if self.include_stage3 else None,
        )
        return found.model_copy(
            update={
                "stage2": read.stage2,
                "stage3": read.stage3,
                "history": read.candidate.history,
                "gate2": read.gate2,
                "package": None if isinstance(new, Unavailable) else new,
            }
        )

    def _files(
        self, change: Change, sample: EvalSample
    ) -> tuple[Tree | Unavailable, Tree | Unavailable]:
        """The sample's files as Stage 2 reads them, and its previous release's (an
        `Unavailable` base for a new package or a tarball npm no longer serves)."""
        size = change.new.artifact.unpacked_size if change.new.artifact else None
        if self.capped and read_mode(change.new) is None:
            return Unavailable(reason=f"declared unpacked size {size} bytes"), NO_BASE
        new = self._new_tree(change, sample)
        if isinstance(new, Unavailable):
            self._note("new files unavailable (not forwarded)")
            return new, NO_BASE
        new = as_read(change.new, new)
        if change.previous is None:
            return new, NO_BASE
        base = self._tarball(change.previous.artifact)
        if isinstance(base, Unavailable):
            self._note("base unavailable (all files treated as new)")
            return new, base
        if read_mode(change.new) == "partial":
            # A version read whole keeps the base the evaluation always gave it (decision
            # 0021, option B: partial reads change nothing for a version read whole).
            base = as_read(change.previous, base)
        return new, base

    def sample_files(
        self, change: Change, sample: EvalSample
    ) -> tuple[Tree | Unavailable, Tree | Unavailable]:
        """The sample's files and its previous release's, as the stages read them (`_files`):
        `eval links` (step 4 W23) reads role files from them."""
        return self._files(change, sample)

    def note(self, key: str) -> None:
        """Count something that happened to a sample in `notes`."""
        self._note(key)

    def _new_tree(self, change: Change, sample: EvalSample) -> ArtifactTree | Unavailable:
        label = next((i for i in sample.label_ids if i in self.zip_blobs), None)
        if label is None:
            return self._tarball(change.new.artifact)
        tree = extract_zip(
            self.malware.get(self.zip_blobs[label]),
            limits=SAMPLE_LIMITS,
            password=ZIP_PASSWORD,
            include=lambda p: "/package/" in p,
            skip_oversize=True,
        )
        return ArtifactTree(files=strip_to_package(tree), skipped=tree.skipped)

    def _tarball(self, artifact: ArtifactRef | None) -> ArtifactTree | Unavailable:
        """An npm tarball, or why it is unavailable (Stage 2's reasons: `no artifact`, or the
        fetch error, `transient` for a network failure)."""
        if artifact is None:
            return Unavailable(reason="no artifact")
        try:
            return self.npm.fetch_artifact(artifact)
        except (FetchError, ValueError) as exc:  # ValueError: integrity or archive errors
            return Unavailable(
                reason=f"{type(exc).__name__}: {exc}"[:300],
                transient=isinstance(exc, TransientFetchError),
            )

    def _note(self, key: str) -> None:
        with self._lock:
            self.notes[key] += 1


# The base of a new package (none) and of a version whose own files are missing (not read).
NO_BASE: Final = Unavailable(reason="no base")


@dataclass(frozen=True, slots=True)
class FileStages:
    """A sample after the stages that read its files (`analyse_sample`): the candidate with
    their findings and decisions (gates 2 and 3 recorded), the findings each added (None: the
    stage did not run) and gate 2's inputs."""

    candidate: Candidate
    stage2: tuple[Finding, ...] | None
    stage3: tuple[Finding, ...] | None
    gate2: GateInputs | None


def analyse_sample(
    candidate: Candidate,
    new: Tree | Unavailable,
    base: Tree | Unavailable,
    cache: ContentCache | None,
    capabilities: CapabilityCache | None,
    *,
    salt: bytes = EVAL_SALT,
) -> FileStages:
    """Stage 2 (with `cache`; `static.analyse_batch`, which records gate 2) and Stage 3 (with
    `capabilities`; `ast.analyse_batch`, which records gate 3) on one version as a one-version
    batch, whatever gate 1 decided: `candidate` after Stage 1 and gate 1, its files `new` and
    its previous release's `base` (`NO_BASE` for a new package). The evaluation's predictors
    and the offline replay of a live version (`evaluation/replay.py`) both call it."""
    change = candidate.change
    trees = _SampleFiles(change, new, base)
    ref = change.new.ref
    stage2 = stage3 = gate2 = None
    if cache is not None:
        batch = PackageBatch(
            ecosystem=ref.ecosystem, name=ref.name, base=change.previous, versions=(candidate,)
        )
        (read,) = static.analyse_batch(
            batch, trees, cache, artifact_rules=_artifact_rules(new), salt=salt
        ).versions
        stage2 = read.findings[len(candidate.findings) :]
        gate2 = _gate_inputs(read, new, base)
        candidate = read
    if capabilities is not None:
        batch = PackageBatch(
            ecosystem=ref.ecosystem, name=ref.name, base=change.previous, versions=(candidate,)
        )
        (coded,) = ast.analyse_batch(
            batch,
            trees,
            capabilities,
            CODE_RULES,
            install_entries=install_sources,
            build_commands=gyp_commands,
            load_entries=load_sources,
            code_files=code_files,
            salt=salt,
        ).versions
        stage3 = coded.findings[len(candidate.findings) :]
        candidate = coded
    return FileStages(candidate=candidate, stage2=stage2, stage3=stage3, gate2=gate2)


def _artifact_rules(new: Tree | Unavailable) -> Sequence[ArtifactRule]:
    """Stage 2's artifact rules, except over a zip with a member skipped as oversize: the size
    check would fire on our own gap, so only the hidden install script rule runs."""
    skipped = new.skipped if isinstance(new, ArtifactTree) else ()
    if any(s.reason == "over per-file limit" for s in skipped):
        return (HiddenInstallScript(),)
    return NPM_ARTIFACT_RULES


def _gate_inputs(read: Candidate, new: Tree | Unavailable, base: Tree | Unavailable) -> GateInputs:
    """Gate 2's inputs as `static.analyse_batch` works them out: the version's code facts
    against its previous release's (`funnel.code_diff`), or why its files are missing."""
    if isinstance(new, Unavailable):
        return GateInputs.of(new, None, None)
    facts = code_facts(new, read.change.new.manifest)
    base_facts: CodeFacts | None = None
    side: CodeFacts | Unavailable | None = None
    previous = read.change.previous
    if previous is not None:
        side = (
            base
            if isinstance(base, Unavailable)
            else (base_facts := code_facts(base, previous.manifest))
        )
    diff = code_diff(read, facts, side)
    return GateInputs.of(diff, facts, base_facts if diff.no_base is None else None)


class StaticAndMetadataRules(StaticRules):
    """Either stage's rules, as if Stage 2 read every release (an upper bound)."""

    name = "stage1+2-rules"

    def needs_files(self, found: SampleFindings) -> bool:
        return not found.stage1_flagged

    def decide(self, change: Change, found: SampleFindings) -> bool:
        return found.stage1_flagged or found.stage2_flagged


class Pipeline(StaticRules):
    """Stages 1-2 (step 1's `pipeline` column): Stage 1's rules flag it, or Stage 2's do on
    what gate 1 passes (its rules, watched, new package, grown size: decision 0008), within
    Stage 2's size cap. Stage 1 runs no intel here, as in step 1."""

    name = "pipeline"
    capped = True

    def needs_files(self, found: SampleFindings) -> bool:
        return found.routed and not found.stage1_flagged

    def decide(self, change: Change, found: SampleFindings) -> bool:
        return found.stage1_flagged or found.stage2_flagged or found.stage3_flagged


class PinnedFetcher(HttpFetcher):
    """A fetcher that treats every response as immutable: the first successful response to a
    request is kept in its immutable index and served to every later evaluation, even for
    documents that change (packuments). That makes an evaluation re-run offline and stable,
    as of the first run. A 404 is pinned too, so a name the registry lacked at the first run
    (`npm.dependency.missing`, `npm.undeclared.missing`) stays missing when the payload is
    published later; any other failed request is asked again."""

    @override
    def needs_network(
        self, url: str, *, headers: Mapping[str, str] | None = None, immutable: bool = False
    ) -> bool:
        return super().needs_network(url, headers=headers, immutable=True)

    @override
    def get(
        self, url: str, *, headers: Mapping[str, str] | None = None, immutable: bool = False
    ) -> FetchedResponse:
        return super().get(url, headers=headers, immutable=True)

    @override
    def _pins(self, response: FetchedResponse) -> bool:
        return response.ok or response.status == HTTPStatus.NOT_FOUND


def as_read(snapshot: VersionSnapshot, tree: ArtifactTree) -> ArtifactTree:
    """The files of `snapshot` as the pipeline reads them: whole, or, for a version Stage 2
    reads partially (`read_mode`, decision 0021), what `PARTIAL_POLICY` keeps of them. The
    evaluation has every file (a sample's zip, a whole tarball), so it selects in memory."""
    if read_mode(snapshot) == "partial":
        return partial_view(tree, partial_policy(snapshot))
    return tree


def _as_of(change: Change) -> datetime:
    return change.new.publish.published_at or datetime(1970, 1, 1, tzinfo=UTC)


class CodeRules(StaticRules):
    """Stage 3 rules alone, as if Stage 3 read every release."""

    name = "stage3-rules"
    include_stage2 = False
    include_stage3 = True

    def decide(self, change: Change, found: SampleFindings) -> bool:
        return found.stage3_flagged


class PipelineWithCode(Pipeline):
    """`pipeline` plus Stage 3 on the same routed versions (Stages 1-3, with no gate after
    gate 1)."""

    name = "pipeline+3"
    include_stage3 = True


def _pinned(root: Path) -> PinnedFetcher:
    return PinnedFetcher(
        store=BlobStore(root / "blobs"),
        snapshot=Snapshot(),
        mode=FetchMode.RECORD,
        immutable_index=root / "http-immutable",
    )


class Correlated(PipelineWithCode):
    """End to end with Stage 4: what the pipeline would report. Stage 1 runs with its intel
    (decision 0029) and gate 1, Stages 2-3 on what gate 1 passes, as in `pipeline+3`; Stage 4
    runs on every version, as live. Known-malware records count only if published by the
    release's publish time (later labels don't leak in), and the repository comparison runs
    for the versions `wants_repo` picks, with repository data cached under `data/eval/repos/`.
    Dependency records come from the registry with the request a live run sends, one per name
    and no limits, pinned under `data/eval/dependencies/` (`PinnedFetcher`): the first
    evaluation to fetch a packument fixes it for every later one, so a re-run is offline and
    doesn't drift as packages are taken down. Only versions published by the sample's publish
    time count. Here the label set and the watchlist are the newest ones (DataDog samples were
    imported with the newest watchlist; `FullCollector` pins both). With a GitHub token
    (`GITHUB_TOKEN`), clean comparisons get the repository's facts as live (`with_trust`),
    pinned under `data/eval/github-api/` like the dependency records: as of the first
    evaluation that asked, not as of the release (a repository deleted since reads as not
    shown, so the release stays reported). Compared updates get their history
    (`with_history`) the same way; two commits relate the same way whenever they are asked
    about. Git dependencies a sample adds are read as live (decision 0020), through the
    repository store, uncapped: as of the evaluation, so a repository deleted since is not
    read (noted under `notes`).

    `notes` also records (under `ABOUT`) what a result depends on besides the dataset: the
    intel and correlation rules' fingerprints, the watchlist and label set ids, and the
    dependency lookup counts (looked up, found, missing, failed)."""

    name = "pipeline+4"

    def __init__(
        self,
        data: DataDir,
        external: list[ExternalSampleSet],
        *,
        labels_id: str | None = None,
    ) -> None:
        super().__init__(data, external)
        labels_id = labels_id or label_store(data).latest_id(NPM)
        self.labels: LabelSet | None = label_store(data).load(NPM, labels_id) if labels_id else None
        self.labels_id = labels_id
        root = data.root / "eval" / "repos"
        self.github = GitHub(
            HttpFetcher(
                store=BlobStore(root / "blobs"),
                snapshot=Snapshot(),
                mode=FetchMode.RECORD,
                immutable_index=root / "http-immutable",
            )
        )
        self.locator = NpmLocator()
        # Git dependencies' install code (decision 0020), through the same repository store
        # and with no cap, as `dependencies` below.
        self.git_dependencies = NpmGitDependencyLookup(
            self.github.fetcher, cap=None, per_package=None
        )
        self.refs: dict[GitHubRepo, Mapping[str, str] | None] = {}
        self.api = GitHub(_pinned(data.root / "eval" / "github-api"), token=env_value(TOKEN_ENV))
        self.trust_memory = RepoMemory(self.refs)
        watchlist_id = data.watchlists.latest_id(NPM)
        self.watchlist = data.watchlists.load(NPM, watchlist_id) if watchlist_id else None
        self.dependencies = NpmDependencyLookup(
            _pinned(data.root / "eval" / "dependencies"), cap=None, per_release=None
        )
        self.notes[f"{ABOUT}intel rules {rules_fingerprint(INTEL_RULES)}"] = 1
        self.notes[f"{ABOUT}correlation rules {rules_fingerprint(CORRELATION_RULES)}"] = 1
        self.notes[f"{ABOUT}labels {labels_id}"] = 1
        self._about_watchlists()

    def _about_watchlists(self) -> None:
        self.notes[f"{ABOUT}watchlist {self.watchlist.id if self.watchlist else None}"] = 1

    def watchlist_for(self, sample: EvalSample) -> Watchlist | None:
        return self.watchlist

    def needs_files(self, found: SampleFindings) -> bool:
        return found.routed

    @override
    def intel_context(self, change: Change, sample: EvalSample) -> CorrelationContext:
        return CorrelationContext(
            as_of=_as_of(change),
            known_bad=self.labels,
            watchlist=self.watchlist_for(sample),
            dependencies=self.dependencies,
        )

    @override
    def forward(self, change: Change, sample: EvalSample) -> bool:
        try:
            row = self.row(change, sample)
        except DiskSpaceError:
            raise
        except Exception as exc:  # hostile archives: count, never abort the evaluation
            self._note(f"error: {type(exc).__name__} (not forwarded)")
            return False
        _, full = decide_full(row, Candidate(change=change), self.stage4(sample), EVAL_SALT)
        return full.history[-1].forwarded

    def stage4(self, sample: EvalSample) -> Stage4:
        """Stage 4 for this sample: the live rules (`review.CORRELATION_RULES`) in its context
        (no label set: Stage 4's rules use none since decision 0029)."""
        watchlist = self.watchlist_for(sample)

        def run(
            candidate: Candidate,
            repo: RepoComparison | None,
            sources: tuple[SourceDependency, ...],
        ) -> Candidate:
            ctx = CorrelationContext(
                as_of=_as_of(candidate.change),
                repo=repo,
                watchlist=watchlist,
                dependencies=self.dependencies,
                source_dependencies=sources,
            )
            result = correlate(candidate, ctx, CORRELATION_RULES)
            self._dependency_notes()
            return result

        return run

    def row(self, change: Change, sample: EvalSample) -> SampleRow:
        """The sample analysed by Stages 1-3 (`collect`), with what Stage 4 reads: its git
        dependencies, and its repository comparison when today's `wants_repo` or enforce's
        `would_compare` asks for one (a partial read is not compared, as live:
        `review.PARTIAL_NOT_COMPARED`)."""
        found = self.collect(change, sample)
        if found.stage1_decision is None:
            raise ValueError("no Stage 1 decision")
        names = {d.target for d in foreign_added_dependencies(change, self.watchlist_for(sample))}
        row = SampleRow(
            name=change.new.ref.name,
            version=change.new.ref.version,
            sample=sample.key,
            stage1_decision=found.stage1_decision,
            stage1=found.stage1,
            stage2=found.stage2,
            static=found.decision("static"),
            gate2=found.gate2,
            stage3=found.stage3,
            ast=found.decision("ast"),
            would_cap=max(0, len(names) - MAX_LOOKUPS_PER_RELEASE),
        )
        candidate = Candidate(change=change)
        path = funnel_path(row, candidate, EVAL_SALT)
        sources = self.git_dependencies(path.last)
        for source in sources:
            if source.unavailable is not None:
                self._note(f"git dependency not read: {source.unavailable.split(':')[0]}")
        row = row.model_copy(
            update={
                "sources": sources,
                "git_dependency": self.git_dependencies.planned(path.last),
            }
        )
        path = funnel_path(row, candidate, EVAL_SALT)
        package = found.package
        if (
            (wants_repo(path.last) or path.would_compare)
            and package is not None
            and not omitted_files(package)
        ):
            row = row.model_copy(update={"repo": self._compare(change, package, found)})
        return row

    def _compare(
        self, change: Change, package: Mapping[str, bytes], found: SampleFindings
    ) -> RepoComparison | None:
        try:
            repo = compare(change, package, self.locator, self.github, refs_cache=self.refs)
        except FetchError as exc:
            self._note(f"repo: {type(exc).__name__} (no comparison)")
            return None
        flagged = any(at_least(f.severity, Severity.MEDIUM) for f in found.findings)
        if flagged:
            repo = with_trust(repo, self.api, self.trust_memory)
        return with_history(
            repo, change, self.locator, self.api, self.trust_memory, ask_range=flagged
        )

    def _dependency_notes(self) -> None:
        """The lookup counts so far, under the notes lock: the last sample to finish writes the
        final ones, since every lookup finished before its own sample did."""
        with self._lock:
            stats = self.dependencies.stats()
            for key in ("looked_up", "found", "missing", "failed"):
                count = stats[key]
                if isinstance(count, int):
                    self.notes[f"{ABOUT}dependency lookups {key}"] = count


class FullCollector(Correlated):
    """`full`: the live stages on every sample, as `pipeline+4` (no gate after gate 1: the
    live shadow mode, with the LOW fix), but with the dataset's own label set and the watchlist
    each sample was imported with (a DataDog set's `watchlist_id`, a run's manifest), not the
    newest ones. Live caps are not applied: a sample with more dependency names than a package
    may look up live (`intel.MAX_LOOKUPS_PER_RELEASE`) counts them as `would_cap`. Each
    sample's analysis is kept as a `SampleRow` and written by `write` to the dataset's dump
    (`funnel_eval.dump_path`), from which `FunnelPredictor` re-decides the gates. Its
    `outcome` gives full and funnel side by side."""

    name = "full"

    def __init__(
        self,
        data: DataDir,
        external: list[ExternalSampleSet],
        *,
        labels_id: str,
        runs: Iterable[str] = (),
    ) -> None:
        self.watchlists = _import_watchlists(data, external, runs)
        self.loaded = _load_watchlists(data, self.watchlists)
        super().__init__(data, external, labels_id=labels_id)
        self.rows: dict[str, SampleRow] = {}

    @override
    def _about_watchlists(self) -> None:
        for run_id, watchlist_id in sorted(self.watchlists.items()):
            self.notes[f"{ABOUT}watchlist {run_id} {watchlist_id}"] = 1
            if watchlist_id is not None and watchlist_id not in self.loaded:
                self.notes[f"watchlist {watchlist_id} unavailable (none used)"] = 1

    @override
    def watchlist_for(self, sample: EvalSample) -> Watchlist | None:
        return self.loaded.get(self.watchlists.get(sample.run_id) or "")

    @override
    def forward(self, change: Change, sample: EvalSample) -> bool:
        return self.outcome(change, sample).forwarded

    def outcome(self, change: Change, sample: EvalSample) -> Outcome:
        try:
            row = self.row(change, sample)
        except DiskSpaceError:
            raise
        except Exception as exc:  # hostile archives: count, never abort the evaluation
            self._note(f"error: {type(exc).__name__} (not forwarded)")
            return Outcome(forwarded=False)
        if row.would_cap:
            self._note("would_cap: samples over the per-package lookup cap")
        decided = decide_row(row, Candidate(change=change), self.stage4(sample), EVAL_SALT)
        row = with_ledger(row, decided.full)
        with self._lock:
            self.rows[sample.key] = row
        return outcome(row, decided, "full")

    def header(self, dataset: str, sha256: str) -> SampleDumpHeader:
        return SampleDumpHeader(
            dataset=dataset,
            dataset_sha256=sha256,
            labels=self.labels_id,
            watchlists=dict(sorted(self.watchlists.items())),
            pipeline=pipeline_fingerprints(),
            gates=gates_fingerprint(EVAL_SALT, "shadow"),
            samples=len(self.rows),
            notes=dict(sorted(self.notes.items())),
        )

    def write(self, path: Path, dataset: str, sha256: str) -> None:
        write_dump(path, self.header(dataset, sha256), self.rows.values())


def _import_watchlists(
    data: DataDir, external: Iterable[ExternalSampleSet], runs: Iterable[str]
) -> dict[str, str | None]:
    """Run or sample set id -> the watchlist its samples were imported with: a DataDog set's
    `watchlist_id`, a run's (its manifest's; None when the run's manifest is gone)."""
    out: dict[str, str | None] = {s.id: s.watchlist_id for s in external}
    for run_id in runs:
        if run_id in out:
            continue
        path = data.run_dir(run_id) / "manifest.json"
        try:
            out[run_id] = RunManifest.load_json(path.read_bytes()).watchlist_id
        except FileNotFoundError:
            out[run_id] = None
    return out


def _load_watchlists(data: DataDir, ids: Mapping[str, str | None]) -> dict[str, Watchlist]:
    """The watchlists by id; one that is gone is left out (the caller notes it)."""
    out: dict[str, Watchlist] = {}
    for watchlist_id in {i for i in ids.values() if i is not None}:
        try:
            out[watchlist_id] = data.watchlists.load(NPM, watchlist_id)
        except FileNotFoundError:
            continue
    return out


class FunnelPredictor:
    """`funnel`, `funnel@1`, `funnel@2`, `funnel@3`: re-decided from the dataset's `full` dump
    (`funnel_eval.decide_row`) with no Stage 1-3 analysis. `funnel` is enforce mode: the gates
    in order, then Stage 4 only for a version that enters it through the gates or a git
    dependency, on the findings of the stages it reached, comparing it with its repository only
    when enforce would. `funnel@N` stops after Stage N: a stage the funnel reads, up to N,
    flagged the sample (Stage 1 with its intel), with no Stage 4. `funnel@3` is the honest
    "Stages 1-3" column. Stage 4 reads the dump's repository comparisons and git dependencies
    and the pinned dependency records (`data/eval/dependencies/`)."""

    def __init__(self, data: DataDir, dump: Path, variant: Variant, *, sha256: str) -> None:
        if not dump.exists():
            raise LookupError(f"no full dump at {dump}; run the `full` predictor first")
        header, rows = read_dump(dump)
        if header.dataset_sha256 != sha256:
            raise LookupError(
                f"{dump.name} was written for another version of dataset {header.dataset}; "
                "run the `full` predictor again"
            )
        self.name: str = variant
        self.variant = variant
        self.rows = {row.sample: row for row in rows}
        self.watchlists = header.watchlists
        self.loaded = _load_watchlists(data, header.watchlists)
        self.dependencies = NpmDependencyLookup(
            _pinned(data.root / "eval" / "dependencies"), cap=None, per_release=None
        )
        self.notes: Counter[str] = Counter({f"{ABOUT}dump {dump.name}": 1})
        self.notes[f"{ABOUT}labels {header.labels}"] = 1
        self._lock = threading.Lock()

    def forward(self, change: Change, sample: EvalSample) -> bool:
        return self.outcome(change, sample).forwarded

    def outcome(self, change: Change, sample: EvalSample) -> Outcome:
        row = self.rows.get(sample.key)
        if row is None:
            self.note("not in the dump (not forwarded)")
            return Outcome(forwarded=False)
        decided = decide_row(row, Candidate(change=change), self.stage4_for(sample), EVAL_SALT)
        return outcome(row, decided, self.variant)

    def note(self, key: str) -> None:
        with self._lock:
            self.notes[key] += 1

    def stage4_for(self, sample: EvalSample) -> Stage4:
        """Stage 4 for this sample, as the collector ran it: the watchlist its samples were
        imported with and the pinned dependency records."""
        watchlist = self.loaded.get(self.watchlists.get(sample.run_id) or "")

        def stage4(
            candidate: Candidate,
            repo: RepoComparison | None,
            sources: tuple[SourceDependency, ...],
        ) -> Candidate:
            ctx = CorrelationContext(
                as_of=_as_of(candidate.change),
                repo=repo,
                watchlist=watchlist,
                dependencies=self.dependencies,
                source_dependencies=sources,
            )
            return correlate(candidate, ctx, CORRELATION_RULES)

        return stage4


FUNNEL_VARIANTS: Final[tuple[Variant, ...]] = ("funnel", "funnel@1", "funnel@2", "funnel@3")


def funnel_variant(name: str) -> Variant:
    for variant in FUNNEL_VARIANTS:
        if variant == name:
            return variant
    raise KeyError(name)
