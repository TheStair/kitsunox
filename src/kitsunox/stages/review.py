"""Stage 4 wiring for npm: the rule set, the lookups of undeclared packages and the
repository comparison that `kitsunox correlate` and `collect` use. Kept apart from
`stages/correlate.py`, which is ecosystem-agnostic (like `stages/code.py` for Stage 3). Known
malware, provenance and the declared dependencies' lookups are Stage 1's since step 3 W4
(`stages/intel.py`, decision 0029)."""

from __future__ import annotations

import sqlite3
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import Executor
from concurrent.futures.process import BrokenProcessPool
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Final

import httpx

from kitsunox.core.models import Candidate, Severity
from kitsunox.core.run import CORRELATE_SNAPSHOT, TRIAGE_SNAPSHOT, DataDir, RunManifest
from kitsunox.ecosystems.npm.install import install_sources
from kitsunox.ecosystems.npm.registry import NpmEcosystem
from kitsunox.ecosystems.npm.repo import NpmLocator
from kitsunox.ecosystems.npm.rules.correlate import INTEL_RULE_IDS, _dependency_name
from kitsunox.ecosystems.npm.rules.correlate import RULES as NPM_CORRELATION_RULES
from kitsunox.ecosystems.npm.rules.git_dependency import RULES as GIT_DEPENDENCY_RULES
from kitsunox.ecosystems.npm.rules.install_code import same_but_literals
from kitsunox.ecosystems.npm.rules.metadata import (
    dependency_source,
    is_registry_spec,
    runtime_dependencies,
    scripts,
)
from kitsunox.ecosystems.npm.rules.obfuscation_only import RULES as OBFUSCATION_ONLY_RULES
from kitsunox.evaluation.labels import LabelSet
from kitsunox.githost.github import GitHub
from kitsunox.reporting.verdicts import read_verdicts
from kitsunox.rules.campaign import RULES as CAMPAIGN_RULES
from kitsunox.rules.follow_on import FollowOnRelease
from kitsunox.rules.partial import omitted_files
from kitsunox.rules.repo import RULES as REPO_RULES
from kitsunox.stages.correlate import (
    ABSENT,
    FOLLOW_ON_HISTORY,
    FOLLOW_ON_INDEX,
    FOLLOW_ON_WINDOW,
    CandidateFile,
    CorrelationContext,
    CorrelationRule,
    ReleaseFollowOn,
    RepoLookup,
    ReportedRelease,
    correlate_run,
)
from kitsunox.stages.funnel import FunnelMode
from kitsunox.stages.gitdeps import NpmGitDependencyLookup
from kitsunox.stages.intel import NPM as NPM
from kitsunox.stages.intel import NpmDependencyLookup, dependency_cap, intel_info, run_labels
from kitsunox.stages.intel import run_watchlist as run_watchlist
from kitsunox.stages.links import CampaignLink, LinkStore, seeds_from_verdicts
from kitsunox.stages.repo import (
    NetworkRequests,
    RepoComparison,
    RepoMemory,
    compare,
    compare_pool,
    with_history,
    with_trust,
)
from kitsunox.stages.static import WIDE_STREAM_MAX, ArtifactFiles, Unavailable
from kitsunox.stages.triage import FirstRelease, at_least, recorded_first_releases
from kitsunox.util.files import output_temp
from kitsunox.util.guarded import ProcessDiedError, Progress, run_guarded
from kitsunox.util.http import FetchError, FetchMode, HttpFetcher, Snapshot, TransientFetchError

CORRELATION_RULES: Final[tuple[CorrelationRule, ...]] = (
    *NPM_CORRELATION_RULES,
    *REPO_RULES,
    *GIT_DEPENDENCY_RULES,
    FollowOnRelease(),
    # Only in the campaign pass (`ctx.campaign`, step 4 W23).
    *CAMPAIGN_RULES,
    # Last: it reads every other rule's findings (`npm.obfuscation-only`).
    *OBFUSCATION_ONLY_RULES,
)
# Explanations of a lookup that failed on the network: the same text for every version that
# needed the failed request (e.g. `network: o/r refs unavailable`), so `correlate.jsonl` doesn't
# depend on which worker thread asked first. The errors are in `correlate.json`.
REPO_NETWORK: Final = "network: "
PACKAGE_FILES_NETWORK: Final = "package files: network failure; Stage 2 retries next tick"
# A version Stage 2 read partially (decision 0021) is not compared: before, it had no files and
# no comparison, and comparing it would fetch ~270 more repository archives a day (2026-11-11:
# 266 of them watched-package updates, 102 of `@dcl-regenesislabs/bevy-explorer-web` alone,
# each at a new commit) onto a disk that crashes when full. The owner's call (proposal
# `partial-reads-round11-O.md`).
PARTIAL_NOT_COMPARED: Final = "package files read partially (decision 0021): not compared"


class NpmRepoLookup:
    """Compare a candidate's release with its repository (a `RepoLookup`). The release's files
    come through the same fetcher (Stage 2 already fetched them, so from the immutable index).
    A failure leaves the version without a comparison rather than failing the run (Stage 4 adds
    evidence; it is not a gate), but a repository request that failed on the network is marked
    `transient`, so `correlate_run` tries it again (decision 0009). A failed request isn't
    recorded, so the retry goes to the network. `RepoMemory` keeps refs for the run, and each
    failed request for the pass, so the versions needing it don't each wait out the fetcher's
    back-off; they all get the same explanation (`REPO_NETWORK` + the `RepoNetworkError`).

    Release files that failed on the network (`files_transient`) are not retried here: Stage 2
    failed on the same tarball (Stage 4 reads only versions Stage 2 read, and its fetches sit in
    the immutable index), marked it, and `collect` redoes the run from Stage 1 next tick.

    With a GitHub token, a clean comparison of a version an earlier stage found something
    MEDIUM or above in also gets the repository's facts (`with_trust`): only those versions
    can be cleared by an established match (`repo.established-match`), and asking for every
    watched update would spend ~10 times the API quota. Every compared update gets its
    history (`with_history`): the previous release's commit from the refs already fetched,
    the release commit's date when a tag found it (~500 requests a day, measured 2026-11-06),
    and, for the same flagged versions, how the two commits relate."""

    def __init__(
        self, fetcher: HttpFetcher, *, pool: Executor | None = None, token: str | None = None
    ) -> None:
        self.files = ArtifactFiles(NpmEcosystem(fetcher))
        self.github = GitHub(fetcher, token=token)
        self.locator = NpmLocator()
        self.memory = RepoMemory(pool=pool)

    def new_pass(self) -> None:
        self.memory.new_pass()

    def requests(self) -> NetworkRequests:
        return self.memory.requests()

    def __call__(self, candidate: Candidate) -> RepoComparison | None:
        tree = self.files(candidate.change.new)
        if isinstance(tree, Unavailable):
            if tree.transient:
                return RepoComparison(unavailable=PACKAGE_FILES_NETWORK, files_transient=True)
            return RepoComparison(unavailable=f"package files {tree.reason}"[:300])
        if omitted_files(tree):
            return RepoComparison(unavailable=PARTIAL_NOT_COMPARED)
        try:
            comparison = compare(
                candidate.change, tree, self.locator, self.github, memory=self.memory
            )
        except TransientFetchError as exc:  # a `RepoNetworkError`: names the request only
            return RepoComparison(unavailable=f"{REPO_NETWORK}{exc}"[:300], transient=True)
        except FetchError as exc:  # not the network: e.g. a malformed ref advertisement
            return RepoComparison(unavailable=str(exc)[:300])
        # Stage 1's intel findings (decision 0029) are left out: Stage 4 ran those rules after
        # this lookup until step 3, so they never asked for trust or a commit range. The
        # funnel (W5) decides what counts as a signal here.
        flagged = any(
            at_least(f.severity, Severity.MEDIUM)
            for f in candidate.findings
            if f.rule_id not in INTEL_RULE_IDS
        )
        if flagged:
            comparison = with_trust(comparison, self.github, self.memory)
        return with_history(
            comparison, candidate.change, self.locator, self.github, self.memory, ask_range=flagged
        )


def repo_lookup(
    fetcher: HttpFetcher, *, pool: Executor | None = None, token: str | None = None
) -> RepoLookup:
    return NpmRepoLookup(fetcher, pool=pool, token=token)


def manifest_field(manifest: Mapping[str, object], path: str) -> object:
    """The value at a manifest-field evidence path of the npm rules (`package.json:scripts.
    postinstall`, `package.json:dependencies.<name>`), or `ABSENT`. A dependency is looked up
    where npm installs it from by default (`dependencies` and `optionalDependencies`, as
    `npm.dependency.non-registry` reads them); any other path as `<field>.<key>`."""
    field, _, key = path.removeprefix("package.json:").partition(".")
    if field == "scripts" and key:
        return scripts(manifest).get(key, ABSENT)
    if field == "dependencies" and key:
        return runtime_dependencies(manifest).get(key, ABSENT)
    value = manifest.get(field, ABSENT)
    if not key:
        return value
    return value.get(key, ABSENT) if isinstance(value, Mapping) else ABSENT


def declared_dependency(manifest: Mapping[str, object], path: str) -> object:
    """What a `package.json:dependencies.<key>` evidence path installs from the registry: the
    package name (an `npm:` alias's target), whatever range the manifest asks for, or `ABSENT`
    when the key is gone or no longer a registry specifier. Any other path: `manifest_field`.
    A follow-on carries `correlate.DECLARED_ONLY` evidence (a dependency the registry didn't
    have) while this is unchanged: `tailwind-kinetix@2.0.9` asked for `^1.0.5` of the payload
    2.0.8 asked `^1.0.4` of (round 11 P9)."""
    field, _, key = path.removeprefix("package.json:").partition(".")
    if field != "dependencies" or not key:
        return manifest_field(manifest, path)
    spec = runtime_dependencies(manifest).get(key)
    if spec is None or not is_registry_spec(spec):
        return ABSENT
    return _dependency_name(key, spec)


def dependency_account(manifest: Mapping[str, object], path: str) -> object:
    """Where a `package.json:dependencies.<key>` evidence path's dependency is fetched from
    outside the registry: the (host, account) of its spec (`dependency_source`: a URL's host
    and first path segment, a git repository's host and owner), as the continuity downgrade of
    `npm.dependency.non-registry` compares them (`trusted_move`); `ABSENT` when the key is gone,
    a registry spec or no such source. Any other path: `manifest_field`. A follow-on carries
    `correlate.FOLLOW_ON_SOURCE` evidence while this is unchanged (step 4 M2, decision 0044:
    `@silonxx/velo-dep-test@1.0.10` took `s82sym` from `cdn.static-img.workers.dev/t/`, as
    reported 1.0.9 did, only the tarball's name changed)."""
    field, _, key = path.removeprefix("package.json:").partition(".")
    if field != "dependencies" or not key:
        return manifest_field(manifest, path)
    spec = runtime_dependencies(manifest).get(key)
    if spec is None or is_registry_spec(spec):
        return ABSENT
    source = dependency_source(spec)
    return ABSENT if source is None else (source.host, source.owner)


def follow_on_lookup(
    fetcher: HttpFetcher, first_release: FirstRelease | None = None
) -> ReleaseFollowOn:
    """Follow-on checks for npm (`correlate_run`'s follow-on pass): release files through the
    run's fetcher, under Stage 2's size limits but with a hookless version read partially up to
    `WIDE_STREAM_MAX`, as Stage 2 reads a package we reported (decision 0044; recorded in
    `correlate-snapshot.json`, so a replay reads the same bytes; Stage 2 fetched most of them
    already), `manifest_field`, `declared_dependency` for a missing dependency,
    `dependency_account` for one from outside the registry, what the install hooks run
    (`install_sources`), compared but for their literals (`same_but_literals`), and the
    packages' first releases (`first_release`, the run's packuments) for what only a young
    package's follow-on carries (`correlate.FOLLOW_ON_YOUNG_ONLY`)."""
    return ReleaseFollowOn(
        ArtifactFiles(NpmEcosystem(fetcher), hookless_max_bytes=WIDE_STREAM_MAX),
        manifest_field,
        declared=declared_dependency,
        source=dependency_account,
        install=install_sources,
        same_code=same_but_literals,
        first_release=first_release,
    )


def follow_on_history(
    data: DataDir,
    run_id: str,
    manifest: RunManifest,
    *,
    reuse: bool = False,
    window: timedelta = FOLLOW_ON_WINDOW,
) -> dict[tuple[str, str], ReportedRelease]:
    """The reported releases of earlier runs a run's follow-on pass checks against: every
    `FOLLOW_ON_INDEX` of the runs of the same ecosystem whose `as_of` is within `window` before
    this run's (a later run's entry for the same release wins). With `reuse` (a seeded
    re-score), the run's own `FOLLOW_ON_HISTORY`, when it has one: exactly the entries its
    first Stage 4 used, so a re-score doesn't depend on what earlier runs hold now (one of them
    may have been re-scored since, or pruned)."""
    run_dir = data.run_dir(run_id)
    pinned = run_dir / FOLLOW_ON_HISTORY
    files: list[Path] = []
    if reuse and pinned.exists():
        files = [pinned]
    else:
        earlier = []
        for other in sorted(run_dir.parent.iterdir()):
            index, path = other / FOLLOW_ON_INDEX, other / "manifest.json"
            if other.name == run_id or not index.exists() or not path.exists():
                continue
            try:
                seen = RunManifest.load_json(path.read_bytes())
            except OSError, ValueError:
                continue  # an unreadable earlier run (a crash, a prune under way) is skipped
            if seen.ecosystem == manifest.ecosystem and (
                manifest.as_of - window <= seen.as_of < manifest.as_of
            ):
                earlier.append((seen.as_of, index))
        files = [index for _, index in sorted(earlier)]
    entries: dict[tuple[str, str], ReportedRelease] = {}
    for index in files:
        for entry in _index_entries(index):
            entries[(entry.release.ref.name, entry.release.ref.version)] = entry
    return entries


def _index_entries(index: Path) -> list[ReportedRelease]:
    """A follow-on index's entries, or none when the file can't be read whole: one damaged
    earlier run (a disk-full crash leaves renamed files empty or cut short) must not stop every
    later run's Stage 4. The entries a run did use are pinned in its own FOLLOW_ON_HISTORY."""
    try:
        return [
            ReportedRelease.model_validate_json(line)
            for line in index.read_bytes().splitlines()
            if line.strip()
        ]
    except OSError, ValueError:
        return []


class StoreCampaign:
    """npm's `CampaignLookup` (step 4 W23): the data directory's link store, its seeds made
    again from the verdict log first (`seeds_from_verdicts`: our own `malicious` verdicts, with
    when each was recorded and, if changed, when), and the run's packuments for whether a
    reported release's package was new (`ecosystems.npm.links.new_like`). A store that can't be
    read or written links nothing this run; the error goes to `correlate.json`."""

    def __init__(
        self,
        data: DataDir,
        first_release: FirstRelease | None,
        labels: Callable[[], LabelSet | None] = lambda: None,
    ) -> None:
        self.data = data
        self.first_release = first_release
        self.labels = labels
        self.info: dict[str, object] = {"seeds": 0, "active_seeds": 0, "error": None}

    def __call__(
        self, releases: Sequence[tuple[str, str]], as_of: datetime
    ) -> Mapping[tuple[str, str], tuple[CampaignLink, ...]]:
        records = [(r.name, r.version, r.verdict, r.at) for r in read_verdicts(self.data.root, NPM)]
        try:
            with LinkStore(self.data.links_db) as store:
                self.info["seeds"] = store.replace_seeds(seeds_from_verdicts(records))
                active = len(store.active_seeds(as_of))
                self.info["active_seeds"] = active
                if not active:
                    return {}
                # Loaded only with seeds: OSV-labelled releases never make a key generic.
                labels = self.labels()
                self.info["labels"] = labels.id if labels is not None else None

                def labelled(name: str, version: str) -> bool:
                    return labels is not None and bool(labels.covering(name, version, as_of))

                return store.links(releases, as_of, labelled)
        except sqlite3.Error as exc:
            self.info["error"] = f"{type(exc).__name__}: {exc}"[:300]
            return {}

    def reported(self, releases: Sequence[tuple[str, str]]) -> None:
        if self.first_release is None or not releases:
            return
        first = self.first_release
        known = [(name, version, first(name)) for name, version in releases]
        try:
            with LinkStore(self.data.links_db) as store:
                self.info["new_like_marked"] = store.mark_new_like(known)
        except sqlite3.Error as exc:
            self.info["error"] = f"{type(exc).__name__}: {exc}"[:300]

    def stats(self) -> Mapping[str, object]:
        return dict(self.info)


def run_correlate_stage(
    data: DataDir,
    run_id: str,
    *,
    workers: int = 8,
    client: httpx.Client | None = None,
    seed: Snapshot | None = None,
    github_token: str | None = None,
    funnel: FunnelMode = "shadow",
    timings: Mapping[str, float] | None = None,
    progress: Progress | None = None,
) -> CandidateFile:
    """Stage 4 on a run Stage 3 has processed, with the run's watchlist. Repository and
    dependency requests are recorded in `correlate-snapshot.json` next to the run (saved
    before `correlate.jsonl` appears, `correlate_run`'s `finish`); a `seed`
    (the run's own earlier snapshot, when re-scoring) serves what it holds as recorded. With a
    `github_token`, clean comparisons get repository facts from the API (`NpmRepoLookup`).

    Dependency lookups are only those of packages Stage 3 found loaded without being declared
    (`npm.undeclared.missing`), planned after Stage 1's under the same caps; a name Stage 1
    looked up is answered from `triage-snapshot.json`. Stage 1's `triage.json` (its label set,
    rules and lookups) is copied into `correlate.json` as `intel`. A run whose Stage 1 had no
    intel (written before decision 0029) is refused: Stage 4 no longer runs those rules, so it
    would lose their findings (`collect` resumes such a run from Stage 1). `funnel` is the
    funnel's mode and `timings` the earlier stages' seconds, both for `correlate.json`'s
    `funnel` block, with the deployment's audit salt's SHA-256 (decision 0030). `progress`:
    `correlate_run`'s. The caller holds the lock."""
    run_dir = data.run_dir(run_id)
    intel = intel_info(run_dir)
    if intel is None:
        raise ValueError(
            f"{run_id}: Stage 1 ran without its intel rules (before decision 0029); "
            "run Stage 1 again first"
        )
    manifest = RunManifest.load_json((run_dir / "manifest.json").read_bytes())
    snapshot = seed if seed is not None else Snapshot()
    fetcher = HttpFetcher(
        store=data.blobs,
        snapshot=snapshot,
        mode=FetchMode.RECORD,
        immutable_index=data.immutable_index,
        client=client,
        progress=progress,
    )
    earlier = run_dir / TRIAGE_SNAPSHOT
    ctx = CorrelationContext(
        as_of=manifest.as_of,
        watchlist=run_watchlist(data, manifest),
        dependencies=NpmDependencyLookup(
            fetcher,
            cap=dependency_cap(manifest.window),
            names="undeclared",
            earlier=Snapshot.load(earlier) if earlier.exists() else None,
        ),
    )
    first_releases = recorded_first_releases(data.blobs, run_dir)
    try:
        with compare_pool() as pool:  # archives are extracted in worker processes
            candidates = correlate_run(
                run_dir,
                ctx,
                CORRELATION_RULES,
                repo=repo_lookup(fetcher, pool=pool, token=github_token),
                workers=workers,
                follow_on=follow_on_lookup(fetcher, first_releases),
                history=follow_on_history(data, run_id, manifest, reuse=seed is not None),
                sources=NpmGitDependencyLookup(fetcher, pool=pool),
                intel=intel,
                # Before `correlate.jsonl` is renamed into place: a run that has it has this.
                finish=lambda: snapshot.save(run_dir / CORRELATE_SNAPSHOT),
                salt=data.audit_salt(),
                mode=funnel,
                timings=timings,
                campaign=StoreCampaign(
                    data,
                    first_releases,
                    lambda: run_labels(data, manifest),
                ),
                progress=progress,
            )
    finally:
        fetcher.close()
    return candidates


# Stage 4 is ended after this long without finishing one lookup, comparison or version, or
# receiving any of a download, on any of its threads. The longest silence expected is one
# extraction, or a request's retries: a few minutes (decision 0047).
STALL_LIMIT: Final = 30 * 60.0
# And after this long in all: throttled, or fed by a trickling download, it can go on making some
# progress without end. It takes 5 to 12 minutes for up to 16,000 changes; the largest slice a
# tick ingests is about 95,000 (`core.run.MAX_RUN_FEED_SPAN`; 78,242 seen), so 1.2 hours.
STAGE4_DEADLINE: Final = 4 * 3600.0


@dataclass(frozen=True)
class CorrelateStep:
    """`run_correlate_stage` with its default client, as a step for `run_guarded`."""

    root: Path
    run_id: str
    github_token: str | None = field(default=None, repr=False)
    funnel: FunnelMode = "shadow"
    timings: Mapping[str, float] = field(default_factory=dict)

    def __call__(self, progress: Progress) -> None:
        try:
            run_correlate_stage(
                DataDir(self.root),
                self.run_id,
                github_token=self.github_token,
                funnel=self.funnel,
                timings=self.timings,
                progress=progress,
            )
        except BrokenProcessPool as exc:
            raise ProcessDiedError(f"Stage 4: a comparison worker process died ({exc})") from exc


def run_correlate_guarded(
    data: DataDir,
    run_id: str,
    *,
    github_token: str | None = None,
    funnel: FunnelMode = "shadow",
    timings: Mapping[str, float] | None = None,
) -> CandidateFile:
    """`run_correlate_stage` in a process of its own (decision 0047): it starts without what
    Stages 1-3 left in this one, gives all its memory back when it ends, and is ended with a
    `StepStoppedError` if it makes no progress for `STALL_LIMIT`, takes `STAGE4_DEADLINE`, or
    dies. The output is the same; an ended Stage 4 leaves no partial one."""
    step = CorrelateStep(data.root, run_id, github_token, funnel, dict(timings or {}))
    output = data.run_dir(run_id) / "correlate.jsonl"
    try:
        run_guarded(step, limit=STALL_LIMIT, deadline=STAGE4_DEADLINE, what="Stage 4")
    except BaseException:
        output_temp(output).unlink(missing_ok=True)  # a killed process can't
        raise
    return CandidateFile(output)
