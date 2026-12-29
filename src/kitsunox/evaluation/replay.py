"""The offline replay of one live version through the full analysis (step 3, W10).

In shadow mode Stage 2 still reads only what gate 1 passes, so a version gate 1 dropped was
never read by Stages 2 and 3. When OSV labels one of them malicious later, the live evaluation
cannot tell from the ledger whether the gates lost it (full analysis would have reported it:
`gate-caused`) or the rules would have missed it anyway (`rule-caused`). `replay_version`
answers that from what the tick kept: the version's tarball and its diff base (Stage 2's
snapshot, or the capture of small dropped versions and their bases, decision 0024 and its W10
addendum), served from the data directory's blob store with the network disabled.

What it runs, on the one version, with the run's own inputs:

- **Stage 1** (`triage.triage`) at the run's `as_of`, with the package's first release from
  the run's Stage 0 snapshot (`triage.recorded_first_releases`, gate 1's `young` route), its
  intel rules (`intel.with_intel`) with the label set Stage 1 used (`triage.json`, else
  `intel.run_labels`), the run's watchlist and the dependency records the run recorded
  (`triage-snapshot.json`, `correlate-snapshot.json`), gate 1's known routes (step 4 M1,
  `known.KnownRoutes`: the same label set, the reports of the runs of the 14 days before, and
  the link store opened read-only, `links.open_read_only`), then gate 1 (`triage.gated`, with the
  deployment's audit salt when the data directory has one).
- **Stages 2 and 3 whatever gate 1 decided** (`static_eval.analyse_sample`, the evaluation's
  one-version batch): the files as Stage 2 reads them (`static.ArtifactFiles`: its size caps
  and partial reads, the wide read when Stage 1 would mark the package, decision 0043),
  against the version's `change.previous` (`static.diff_base`).
- **Stage 4** (`correlate.correlate`, `review.CORRELATION_RULES`) over every stage's findings,
  and again over the stages the funnel reaches (`funnel_eval.decide_row`), with the same
  dependency records. No repository comparison and no git dependency: their data is not kept
  (archives live a day) and no report has rested on a repository rule alone.
- **The follow-on pass** (step 4 M2, decision 0044), when full analysis doesn't report the
  version: its previous release as Stage 4 left it (`correlate.jsonl` of this run, else of the
  latest run before it, within `FOLLOW_ON_WINDOW`; `correlated_release`), made a reported
  release with this code's carry policy (`reported_release`). A previous release that was not
  reported, or was reported only as a follow-on, is first replayed as a follow-on of its own
  previous release, up to `FOLLOW_ON_DEPTH` releases back, so a chain is carried as the
  follow-on pass carries it. The check is npm's (`review.follow_on_lookup`) over both runs'
  recorded requests; a carried release is decided again with `correlate.follow-on`
  (`with_follow_on`: the earlier stages' and Stage 4's other findings as recorded, not re-run).
  Enforce's follow-on pass reads every line, so such a report counts for the funnel too.

A request the run never recorded, or a blob no longer on disk, is never fetched: the files are
then unavailable (`no-files`). Nothing is written to the data directory (the Stage 2 and 3
caches are temporary); `record_replay` keeps the result in the live directory's
`replays.jsonl`, which `live.build_live_dataset` reads to settle a miss's cause
(`live.miss_cause`).
"""

from __future__ import annotations

import json
import sqlite3
import tempfile
from collections.abc import Callable, Iterator, Mapping
from datetime import datetime
from pathlib import Path
from typing import Final, Literal, override

import httpx
from pydantic import Field

from kitsunox import __version__
from kitsunox.core.models import Candidate, Change, Entered, Persisted
from kitsunox.core.rules import RuleContext
from kitsunox.core.run import (
    AUDIT_SALT,
    CAPTURE_LARGE_SNAPSHOT,
    CAPTURE_SNAPSHOT,
    CORRELATE_SNAPSHOT,
    STATIC_SNAPSHOT,
    TRIAGE_SNAPSHOT,
    DataDir,
    RunManifest,
)
from kitsunox.core.watchlist import Watchlist
from kitsunox.ecosystems.npm.registry import NpmEcosystem
from kitsunox.ecosystems.npm.rules.correlate import INTEL_RULES
from kitsunox.evaluation.funnel_eval import SampleRow, decide_row, with_ledger
from kitsunox.evaluation.labels import LabelSet, label_store
from kitsunox.evaluation.ledger import Exit, pipeline_fingerprints
from kitsunox.evaluation.static_eval import NO_BASE, analyse_sample
from kitsunox.rules.follow_on import FollowOnRelease
from kitsunox.rules.static import RULES as STATIC_RULES
from kitsunox.stages.ast import CapabilityCache
from kitsunox.stages.correlate import (
    FOLLOW_ON,
    FOLLOW_ON_WINDOW,
    CorrelationContext,
    FollowOn,
    ReportedRelease,
    SourceDependency,
    correlate,
    decide,
    explained,
    reported_release,
)
from kitsunox.stages.funnel import TEST_SALT, stage4_exit
from kitsunox.stages.ingest import changes_file, iter_changes
from kitsunox.stages.intel import NPM, TRIAGE_INFO, NpmDependencyLookup, run_labels, with_intel
from kitsunox.stages.known import AccountPackages, KnownRoutes, reported_packages
from kitsunox.stages.links import open_read_only, publisher_packages
from kitsunox.stages.repo import RepoComparison
from kitsunox.stages.review import CORRELATION_RULES, follow_on_lookup
from kitsunox.stages.static import (
    ArtifactFiles,
    ContentCache,
    Tree,
    Unavailable,
    diff_base,
    wide_packages,
)
from kitsunox.stages.triage import gated, recorded_first_releases, triage
from kitsunox.util.files import atomic_write
from kitsunox.util.http import (
    BlobStore,
    FetchedResponse,
    FetchError,
    FetchMode,
    HttpFetcher,
    Snapshot,
)

# The replays recorded for live evaluation, under the live directory.
REPLAYS_FILE: Final = "replays.jsonl"
# What full analysis said: it reports the version; it reads the files and does not; or the
# version's files were not there to read (and nothing else reported it).
ReplayOutcome = Literal["reported", "not-reported", "no-files"]
# The stage snapshots a replay serves requests from, in order (the first answer wins).
REPLAY_SNAPSHOTS: Final = (
    STATIC_SNAPSHOT,
    CAPTURE_SNAPSHOT,
    CAPTURE_LARGE_SNAPSHOT,
    TRIAGE_SNAPSHOT,
    CORRELATE_SNAPSHOT,
)


class ReplayRecord(Persisted):
    """One version replayed offline through the full analysis (`replay_version`)."""

    run_id: str
    name: str
    version: str
    outcome: ReplayOutcome
    cause: str | None = Field(
        default=None,
        description="The miss's cause (`live.MISS_CAUSES`) when the run did not report it: "
        "`gate-caused` (full analysis reports it), `rule-caused`, `operational` (no files).",
    )
    live_reported: bool | None = Field(
        default=None, description="Stage 4's decision in the run; None: not in its output."
    )
    live_exit: str | None = Field(
        default=None, description="Where the run's funnel stopped it (a gate code), if it did."
    )
    score: float = Field(description="Full analysis's score.")
    rules: tuple[str, ...] = Field(
        default=(), description="Full analysis's `rule_id@version:severity` above INFO."
    )
    exit: Exit | None = Field(default=None, description="Where the funnel stops it, alone.")
    exit_code: str | None = None
    entered: Entered | None = None
    funnel_reported: bool = Field(
        default=False, description="Enforce mode would report it (the stages it reaches)."
    )
    files: str | None = Field(default=None, description="Why its files were not read.")
    no_base: str | None = Field(default=None, description="Why it had no usable diff base.")
    tarball: str | None = Field(default=None, description="SHA-256 of the tarball read.")
    base_tarball: str | None = Field(default=None, description="The diff base's.")
    notes: tuple[str, ...] = Field(default=(), description="Inputs that were not available.")
    follow_on: str | None = Field(
        default=None,
        exclude_if=lambda value: value is None,
        description="The replayed follow-on check against the reported previous release "
        "(decision 0044): what it carried, or why it could not be checked; None: none made.",
    )
    pipeline: dict[str, str] = Field(description="The rule-set fingerprints of this code.")
    written_by: str = __version__

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.run_id, self.name, self.version)


def miss_class(outcome: ReplayOutcome) -> str:
    """The live miss cause a replay outcome settles (`live.MISS_CAUSES`)."""
    return {"reported": "gate-caused", "no-files": "operational"}.get(outcome, "rule-caused")


def parse_ref(text: str) -> tuple[str, str]:
    """`name@version` (scoped names too: `@scope/name@1.0.0`); ValueError otherwise."""
    name, at, version = text.rpartition("@")
    if not at or not name or name == "@" or not version:
        raise ValueError(f"not NAME@VERSION: {text!r}")
    return name, version


def find_change(run_dir: Path, name: str, version: str) -> Change:
    """The run's `Change` of `name@version` (LookupError if the run has none)."""
    path = changes_file(run_dir)
    if not path.exists():
        raise LookupError(f"{run_dir.name} has no changes file")
    for change in iter_changes(path):
        ref = change.new.ref
        if ref.name == name and ref.version == version:
            return change
    raise LookupError(f"{name}@{version} is not in run {run_dir.name}")


def run_snapshot(run_dir: Path) -> Snapshot:
    """Every request the run's stages recorded (`REPLAY_SNAPSHOTS`), one answer a request."""
    merged = Snapshot()
    for name in REPLAY_SNAPSHOTS:
        path = run_dir / name
        if path.exists():
            for key, entry in Snapshot.load(path).entries.items():
                merged.entries.setdefault(key, entry)
    return merged


def live_candidate(run_dir: Path, name: str, version: str) -> Candidate | None:
    """The version as the run's Stage 4 left it (`correlate.jsonl`), streamed; None if absent."""
    path = run_dir / "correlate.jsonl"
    if not path.exists():
        return None
    needle = version.encode()
    with path.open("rb") as handle:
        for line in handle:
            if needle not in line:
                continue
            candidate = Candidate.model_validate_json(line)
            ref = candidate.change.new.ref
            if ref.name == name and ref.version == version:
                return candidate
    return None


class ReplayFetcher(HttpFetcher):
    """A REPLAY fetcher over the run's recorded requests whose blob may be gone (retention:
    packuments after 3 days, tarballs after 7 or 30 unless held): a missing blob is a
    `FetchError`, as a request the run never recorded is, so every reader treats it as not
    available (files unavailable, a lookup not evaluated) rather than crash."""

    def __init__(self, store: BlobStore, snapshot: Snapshot) -> None:
        super().__init__(
            store=store, snapshot=snapshot, mode=FetchMode.REPLAY, client=offline_client()
        )

    @override
    def get(
        self, url: str, *, headers: Mapping[str, str] | None = None, immutable: bool = False
    ) -> FetchedResponse:
        try:
            return super().get(url, headers=headers, immutable=immutable)
        except OSError as exc:
            raise FetchError(f"not on disk: {url} ({type(exc).__name__})") from exc

    @override
    def get_derived(
        self,
        url: str,
        derive: Callable[[Iterator[bytes]], bytes],
        *,
        variant: str,
        content_type: str,
        max_bytes: int,
    ) -> FetchedResponse:
        try:
            return super().get_derived(
                url, derive, variant=variant, content_type=content_type, max_bytes=max_bytes
            )
        except OSError as exc:
            raise FetchError(f"not on disk: {url} ({type(exc).__name__})") from exc


def offline_client() -> httpx.Client:
    """A client that refuses every request: the replay never uses the network."""

    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(f"network disabled in a replay: {request.url}", request=request)

    return httpx.Client(transport=httpx.MockTransport(refuse))


def _salt(data: DataDir) -> bytes:
    """The deployment's audit salt if the data directory has one (never made here)."""
    path = data.root / "state" / AUDIT_SALT
    return path.read_bytes() if path.exists() else TEST_SALT


def _labels(data: DataDir, run_dir: Path, manifest: RunManifest) -> tuple[LabelSet | None, str]:
    """The label set the run's Stage 1 used (`triage.json`), else the one it would have."""
    labels_id: str | None = None
    try:
        info = json.loads((run_dir / TRIAGE_INFO).read_bytes())
        value = info.get("known_bad") if isinstance(info, dict) else None
        labels_id = value if isinstance(value, str) else None
    except FileNotFoundError:
        pass
    if labels_id is None:
        found = run_labels(data, manifest)
        return found, "" if found is not None else "no label set by the run's as_of"
    try:
        return label_store(data).load(NPM, labels_id), ""
    except FileNotFoundError:
        return None, f"label set {labels_id} not available (none used)"


def _watchlist(data: DataDir, manifest: RunManifest) -> tuple[Watchlist | None, str]:
    if manifest.watchlist_id is None:
        return None, ""
    try:
        watchlist = data.watchlists.load(
            manifest.ecosystem, manifest.watchlist_id, sha256=manifest.watchlist_sha256
        )
    except (FileNotFoundError, ValueError) as exc:
        return None, f"watchlist {manifest.watchlist_id} not available ({type(exc).__name__})"
    return watchlist, ""


def _accounts(data: DataDir, manifest: RunManifest) -> tuple[AccountPackages | None, str]:
    """The link store's publishers, read-only (nothing is written beside it); none when it
    can't be opened."""
    if not data.links_db.exists():
        return None, ""
    try:
        db = open_read_only(data.links_db)
    except sqlite3.Error as exc:
        return None, f"link store not readable ({type(exc).__name__}): no labelled-account route"

    def lookup(account: str) -> frozenset[str]:
        return publisher_packages(db, account, manifest.as_of)

    return lookup, ""


def replay_version(data: DataDir, run_id: str, name: str, version: str) -> ReplayRecord:
    """Full analysis of `name@version` from run `run_id`, offline (see the module docstring).
    Reads the data directory only. LookupError when the run or the version isn't there."""
    run_dir = data.run_dir(run_id)
    manifest_path = run_dir / "manifest.json"
    if not manifest_path.exists():
        raise LookupError(f"no run {run_id} in {data.root}")
    manifest = RunManifest.load_json(manifest_path.read_bytes())
    change = find_change(run_dir, name, version)
    labels, labels_note = _labels(data, run_dir, manifest)
    watchlist, watchlist_note = _watchlist(data, manifest)
    accounts, accounts_note = _accounts(data, manifest)
    known = KnownRoutes(
        manifest.as_of,
        labels=labels,
        reported=reported_packages(run_dir.parent, run_id, manifest),
        accounts=accounts,
    )
    snapshot = run_snapshot(run_dir)
    salt = _salt(data)
    fetcher = ReplayFetcher(data.blobs, snapshot)
    # No plan: nothing is capped, and a name the run never looked up is a replay miss, which
    # the rules record as not evaluated (decision 0009), never as missing.
    dependencies = NpmDependencyLookup(fetcher, cap=None, per_release=None)
    with tempfile.TemporaryDirectory(prefix="kitsunox-replay-") as tmp:
        cache = ContentCache(Path(tmp) / "static.sqlite", STATIC_RULES)
        capabilities = CapabilityCache(Path(tmp) / "ast.sqlite")
        first_release = recorded_first_releases(data.blobs, run_dir)
        try:
            candidate = triage(
                change,
                RuleContext(as_of=manifest.as_of),
                first_release=first_release,
                known=known,
            )
            own = candidate.history[-1]
            intel_ctx = CorrelationContext(
                as_of=manifest.as_of,
                known_bad=labels,
                watchlist=watchlist,
                dependencies=dependencies,
            )
            candidate = with_intel(candidate, intel_ctx, INTEL_RULES)
            (candidate,) = gated((candidate,), salt)
            files = ArtifactFiles(
                NpmEcosystem(fetcher),
                wide=wide_packages((candidate,), first_release, known.condition),
            )
            new = files(change.new)
            base: Tree | Unavailable = NO_BASE
            if change.previous is not None and not isinstance(new, Unavailable):
                base = diff_base(files, change.new, change.previous)
            read = analyse_sample(candidate, new, base, cache, capabilities, salt=salt)
            row = SampleRow(
                name=name,
                version=version,
                sample=f"{run_id} {name}@{version}",
                stage1_decision=own,
                stage1=candidate.findings,
                stage2=read.stage2,
                static=next((d for d in read.candidate.history if d.stage == "static"), None),
                gate2=read.gate2,
                stage3=read.stage3,
                ast=next((d for d in read.candidate.history if d.stage == "ast"), None),
            )

            def stage4(
                candidate: Candidate,
                repo: RepoComparison | None,
                sources: tuple[SourceDependency, ...],
            ) -> Candidate:
                ctx = CorrelationContext(
                    as_of=manifest.as_of,
                    repo=repo,
                    watchlist=watchlist,
                    dependencies=dependencies,
                    source_dependencies=sources,
                )
                return correlate(candidate, ctx, CORRELATION_RULES)

            decided = decide_row(row, Candidate(change=change), stage4, salt)
        finally:
            cache.close()
            capabilities.close()
            fetcher.close()
    candidate_full = decided.full
    follow: FollowOn | None = None
    if not decided.full_reported and change.previous is not None:
        follow, candidate_full = replay_follow_on(data, run_dir, manifest.as_of, candidate_full)
    carried_report = candidate_full is not decided.full and candidate_full.history[-1].forwarded
    full = with_ledger(row, candidate_full)
    tarballs = _tarballs(snapshot)
    gate2 = row.gate2
    missing = isinstance(new, Unavailable)
    outcome: ReplayOutcome = (
        "reported"
        if decided.full_reported or carried_report
        else "no-files"
        if missing
        else "not-reported"
    )
    live = live_candidate(run_dir, name, version)
    decision = (
        next((d for d in reversed(live.history) if d.stage == "correlate"), None) if live else None
    )
    live_reported = decision.forwarded if decision is not None else None
    stop = stage4_exit(live) if live is not None else None
    return ReplayRecord(
        run_id=run_id,
        name=name,
        version=version,
        outcome=outcome,
        cause=None if live_reported else miss_class(outcome),
        live_reported=live_reported,
        live_exit=stop.encode() if stop is not None else None,
        score=full.score,
        rules=full.rules,
        exit=full.exit,
        exit_code=full.exit_code,
        entered=full.entered,
        funnel_reported=decided.funnel_reported or carried_report,
        files=new.reason if isinstance(new, Unavailable) else None,
        no_base=gate2.no_base if gate2 is not None else None,
        tarball=tarballs.get(change.new.artifact.url) if change.new.artifact else None,
        base_tarball=(
            tarballs.get(change.previous.artifact.url)
            if change.previous is not None and change.previous.artifact is not None
            else None
        ),
        notes=tuple(n for n in (labels_note, watchlist_note, accounts_note) if n),
        follow_on=_follow_note(follow),
        pipeline=pipeline_fingerprints(),
    )


# How many releases back a replayed follow-on chain is followed (`earlier_release`).
FOLLOW_ON_DEPTH: Final = 8


def correlated_release(
    runs: Path, run_id: str, as_of: datetime, name: str, version: str
) -> tuple[Path, RunManifest, Candidate] | None:
    """`name@version` as Stage 4 left it: in run `run_id`, else in the latest earlier run
    (by run id) whose `as_of` is at most `FOLLOW_ON_WINDOW` before `as_of`; None if none has
    it. Each run's `correlate.jsonl` is streamed (`live_candidate`)."""
    for run_dir in sorted((d for d in runs.iterdir() if d.name <= run_id), reverse=True):
        path = run_dir / "manifest.json"
        if not path.exists():
            continue
        try:
            seen = RunManifest.load_json(path.read_bytes())
        except OSError, ValueError:
            continue
        if seen.as_of < as_of - FOLLOW_ON_WINDOW:
            break
        candidate = live_candidate(run_dir, name, version)
        if candidate is not None and candidate.history:
            return run_dir, seen, candidate
    return None


def with_follow_on(candidate: Candidate, follow: FollowOn, as_of: datetime) -> Candidate:
    """`candidate` (as Stage 4 left it) decided again with `correlate.follow-on` over `follow`,
    as the follow-on pass decides it: its findings as recorded (an earlier follow-on finding
    dropped), the rule's finding added, `explained`, `decide`. Stage 4's other rules are not
    run again."""
    findings = tuple(f for f in candidate.findings if f.rule_id != FOLLOW_ON)
    base = candidate.model_copy(update={"findings": findings, "history": candidate.history[:-1]})
    found = FollowOnRelease().evaluate_candidate(
        base, CorrelationContext(as_of=as_of, follow_on=follow)
    )
    findings = explained((*findings, *found))
    decision = decide(findings)
    if decision.forwarded:
        decision = decision.model_copy(update={"entered": "follow-on", "via": "follow-on"})
    return base.model_copy(update={"findings": findings, "history": (*base.history, decision)})


def earlier_release(
    data: DataDir, run_dir: Path, as_of: datetime, name: str, version: str, depth: int
) -> ReportedRelease | None:
    """The reported release `name@version` a follow-on in run `run_dir` is checked against,
    with this code's carry policy (`reported_release`), or None when it isn't reported. One
    Stage 4 reported on its own findings is taken as it is; one it reported as a follow-on, or
    didn't report, is first replayed as a follow-on of its own previous release
    (`replay_follow_on`), while `depth` allows."""
    found = correlated_release(run_dir.parent, run_dir.name, as_of, name, version)
    if found is None:
        return None
    base_dir, base_manifest, candidate = found
    follow = None
    rests_on_follow = any(f.rule_id == FOLLOW_ON and f.weight > 0 for f in candidate.findings)
    replayed = not candidate.history[-1].forwarded or rests_on_follow
    if depth > 0 and candidate.change.previous is not None and replayed:
        follow, candidate = replay_follow_on(
            data, base_dir, base_manifest.as_of, candidate, depth - 1
        )
    release = reported_release(candidate, follow)
    return None if release is None else release.model_copy(update={"run_id": base_dir.name})


def replay_follow_on(
    data: DataDir,
    run_dir: Path,
    as_of: datetime,
    candidate: Candidate,
    depth: int = FOLLOW_ON_DEPTH,
) -> tuple[FollowOn | None, Candidate]:
    """The follow-on check of `candidate` (run `run_dir`, correlated) against its previous
    release (`earlier_release`), offline: npm's lookup (`review.follow_on_lookup`) over both
    runs' recorded requests. Returns the check (None when the previous release isn't a
    reported one, or is too long before) and the candidate, decided again (`with_follow_on`)
    when something was carried or couldn't be checked."""
    previous = candidate.change.previous
    if previous is None:
        return None, candidate
    name = candidate.change.new.ref.name
    earlier = earlier_release(data, run_dir, as_of, name, previous.ref.version, depth)
    if earlier is None:
        return None, candidate
    snapshot = run_snapshot(run_dir)
    if earlier.run_id is not None and earlier.run_id != run_dir.name:
        for key, entry in run_snapshot(data.run_dir(earlier.run_id)).entries.items():
            snapshot.entries.setdefault(key, entry)
    fetcher = ReplayFetcher(data.blobs, snapshot)
    try:
        lookup = follow_on_lookup(fetcher, recorded_first_releases(data.blobs, run_dir))
        follow = lookup(earlier, candidate)
    finally:
        fetcher.close()
    if follow is None or (not follow.carried and follow.unavailable is None):
        return follow, candidate
    return follow, with_follow_on(candidate, follow, as_of)


def _follow_note(follow: FollowOn | None) -> str | None:
    if follow is None:
        return None
    by = f" (run {follow.previous_run})" if follow.previous_run else ""
    carried = ", ".join(f"{i.evidence.path} ({i.rule_id})" for i in follow.carried) or "nothing"
    note = f"follow-on of {follow.previous}{by}: carried {carried}"
    return note + (f"; not all checked: {follow.unavailable}" if follow.unavailable else "")


def _tarballs(snapshot: Snapshot) -> dict[str, str]:
    """URL -> SHA-256 of every successful response the replay could serve."""
    return {e.url: e.sha256 for e in snapshot.entries.values() if e.status == 200}


def replays_path(live: Path) -> Path:
    return live / REPLAYS_FILE


def read_replays(live: Path) -> dict[tuple[str, str, str], ReplayRecord]:
    """The recorded replays by (run id, name, version). A line this code can't read (another
    schema version, damage) is skipped: a replay is evidence for one miss, never a gate."""
    path = replays_path(live)
    if not path.exists():
        return {}
    found: dict[tuple[str, str, str], ReplayRecord] = {}
    for line in path.read_bytes().splitlines():
        if not line.strip():
            continue
        try:
            record = ReplayRecord.load_json(line)
        except ValueError:
            continue
        found[record.key] = record
    return found


def record_replay(live: Path, record: ReplayRecord) -> Path:
    """Keep `record` in the live directory's `replays.jsonl` (replacing an earlier replay of
    the same version in the same run), sorted, written atomically. The caller holds the data
    directory's lock when the live directory is inside it."""
    replays = read_replays(live)
    replays[record.key] = record
    path = replays_path(live)
    body = b"".join(replays[key].model_dump_json().encode() + b"\n" for key in sorted(replays))
    atomic_write(path, body)
    return path


def replay_for(
    replays: Mapping[tuple[str, str, str], ReplayRecord], run_id: str, name: str, version: str
) -> ReplayRecord | None:
    """The replay of `name@version`: from `run_id` if there is one, else from any run (a
    version in two overlapping runs is the same release)."""
    found = replays.get((run_id, name, version))
    if found is not None:
        return found
    return next((r for r in _same_version(replays, name, version)), None)


def _same_version(
    replays: Mapping[tuple[str, str, str], ReplayRecord], name: str, version: str
) -> Iterator[ReplayRecord]:
    for (_, n, v), record in sorted(replays.items()):
        if (n, v) == (name, version):
            yield record
