"""Stage 4: correlation and scoring. Puts every stage's findings for a version together, adds
the findings that need more than one stage's view or outside knowledge, and decides what a
human should review.

- **Input:** every version Stage 1 triaged (`triage.jsonl`), with Stages 2-3's findings for
  those routed to them (`ast.jsonl`). Versions never routed still carry Stage 1's weak
  signals, and two weak signals together can be worth a look: on `day1`, most malicious
  updates the pipeline missed were never routed, and many had the same two LOW findings.
- **Correlation rules** see the whole `Candidate`: the change and every finding so far. Some
  read outside data through the `CorrelationContext` (the comparison with the source
  repository, the registry records of packages loaded without being declared, the run's
  watchlist); combination rules read only the findings. The rules that need only Stage 1's
  view and outside data (known malware, provenance, the declared dependencies' records) share
  this contract but run in Stage 1 since step 3 W4 (`stages/intel.py`, decision 0029); their
  findings arrive with the candidate.
- **Score** (`core/scoring.py`, re-exported here): each rule counts once, at its largest
  weight (Stage 2 reports one finding per file, and twenty matching files are not twenty
  signals); INFO counts nothing; the generic Stage 2 file rules (`GENERIC_LOW`) together
  add at most 3 when they are only LOW. Every term is a named rule, so the report can show how
  the number was reached. Reports are ordered by it.
- **Decision:** report a version when any finding is MEDIUM or above (each stage's own bar, so
  recall is never lower than Stages 1-3 together; `WEAK_ALONE` rules only beside another
  signal), or when the score reaches `REPORT_SCORE`, whatever the findings' severities. See
  `docs/stages/correlate.md` for the numbers.

- **Funnel** (step 3, decision 0030): Stages 1-3 record their gates (`stages/funnel.py`) and
  Stage 4 records, per version, how enforce mode would have let it in or where it would have
  stopped, and counts them in `correlate.json` (`funnel`). In shadow mode every version is
  still correlated: the gates change no finding and no decision. In enforce mode Stage 4
  works only on the versions that enter it (through the gates, a git dependency, an audit
  draw, or the follow-on pass); every other line is written through with one appended
  decision that names the gate that stopped it, so `correlate.jsonl` still has one line per
  triaged version.

Like the other stages, nothing here reads the clock: "known by" means known by the run's
`as_of`, so a re-run with a later label set doesn't change an old run's answers. (Stage 4's
own running time is measured for `correlate.json`'s `funnel.timings`; nothing depends on it.)
"""

from __future__ import annotations

import json
import os
import re
import threading
import time
from array import array
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from enum import StrEnum
from functools import lru_cache, partial
from pathlib import Path
from typing import Final, Protocol, get_args, overload

from pydantic import Field

from kitsunox.core.guard import CORRELATE_UNANALYSED, guarded
from kitsunox.core.models import (
    Candidate,
    Change,
    Entered,
    Evidence,
    EvidenceKind,
    Finding,
    PackageBatch,
    Record,
    Severity,
    StageDecision,
    VersionSnapshot,
    Via,
)
from kitsunox.core.rules import NOT_EVALUATED as NOT_EVALUATED
from kitsunox.core.rules import rules_fingerprint
from kitsunox.core.scoring import REPORT_SCORE as REPORT_SCORE
from kitsunox.core.scoring import REPORT_SEVERITY as REPORT_SEVERITY
from kitsunox.core.scoring import WEAK_ALONE as WEAK_ALONE
from kitsunox.core.scoring import _severe as _severe
from kitsunox.core.scoring import score as score
from kitsunox.core.watchlist import Watchlist
from kitsunox.stages.funnel import (
    GATES_VERSION,
    MAX_AUDIT_COMPARISONS,
    TEST_SALT,
    FunnelMode,
    GateDecision,
    gates_fingerprint,
    report_via,
    signal,
    stage4_entry,
    stage4_exit,
)
from kitsunox.stages.ingest import dump_jsonl
from kitsunox.stages.links import CampaignLink
from kitsunox.stages.repo import NetworkRequests, RepoComparison
from kitsunox.stages.triage import at_least
from kitsunox.util.files import LineFile, atomic_output, atomic_write, sync_file

STAGE_ID: Final = "correlate"
# Stage 4's own behaviour, apart from its rules (whose versions `rules_fingerprint` covers),
# recorded in `correlate.json`. 2: network failures retried in passes, with per-pass memory of
# failed repositories and the outage guard. 3: failures remembered per request (refs, or an
# archive at one commit) with one explanation per request; the outage guard counts requests;
# release files that failed on the network are left to Stage 2. 4: the context carries the run's
# watchlist and a dependency lookup (registry records of added dependencies, capped and
# accounted in `correlate.json`). 5: dependency lookups are fetched before the rules run (a
# per-release limit, updates planned first) and those that failed on the network are retried in
# the same passes and under the same outage guard as repository lookups. 6: a missing file
# whose content is elsewhere in the repository is explained, and an install hook a repository
# file writes is noted (`ManifestDifference.built_by`). 7: LOW findings together add at most
# `LOW_CAP` (3) to the score. 8: `code.capability-gained` and `static.webhook-placeholder` join
# `WEAK_ALONE`. 9: clean comparisons can carry the repository's facts (`repo.established-match`);
# clearing install-code findings with it exists but is off (`CLEAR_ESTABLISHED`). 10: compared
# updates carry the previous release's commit (`RepoComparison.history`): `repo.history-match`,
# `repo.commit-after-release`, `npm.repo.no-new-commits`; clearing with a history match is off
# too (`CLEAR_HISTORY`). 11: at most `MAX_REPO_COMPARISONS` versions a run are compared,
# flagged ones first (`plan_comparisons`). 12: a dependency lookup that returned 404 (`MISSING`)
# is a finding (`npm.dependency.missing`), no longer only a count. 13: an earlier stage's
# explanation finding makes the finding it explains LOW (`EXPLAINED`: Stage 3's
# `npm.install-build-tool` for `npm.install-hook`). 14: Stage 3's `npm.install-explained`
# (S1-S3 shapes) explains the three install rules. 15: packages Stage 3's
# `npm.undeclared-package` names are looked up after the declared dependencies, and a 404 is
# `npm.undeclared.missing`. 16: Stage 3's `npm.install-inert` (install hooks that run only
# inert package code or a constant `echo`) explains `npm.install-hook`. 17: Stage 2's
# `npm.artifact.install-target-missing` (every hook runs a file the package doesn't ship)
# explains `npm.install-hook`. 18: a follow-on pass (`correlate_run(follow_on=...)`): a
# release whose previous release the run reported, still holding that report's payload
# evidence, is correlated again with it (`correlate.follow-on`), and `correlate.json` counts
# the pass under `follow_on`. 19: `static.disguised-file` (Stage 2) is carried by follow-ons
# (`FOLLOW_ON_ALONE`). 20: `npm.obfuscation-only` (a new package whose only signal is
# obfuscated JavaScript) explains `static.obfuscated`. 21: Stage 2's `npm.artifact.install-stub`
# (a dependency-confusion placeholder whose hooks only throw) explains
# `npm.artifact.hidden-install-script`, `npm.install-hook` and `npm.version.suspicious`.
# 22: dependencies installed from a git repository have their install code read
# (`SourceDependencyLookup`, `CorrelationContext.source_dependencies`, decision 0020): their
# findings carry a `dep:<name>@<commit12>/` path prefix (`dependency_subject`), an explanation
# applies only to findings of its own subject (the package, or one dependency), and a
# dependency's findings are never cleared by the package's repository match.
# 23 (owner, 2026-11-12): a GitHub dependency a version keeps unchanged is read too.
# 24 (owner, 2026-11-12): `npm.git-dependency.build-only` explains a git dependency's
# `npm.install-hook` when it only builds the dependency (`EXPLAINED`).
# 25 (round 11 P3): `static.shell-startup` (its MEDIUM forms) joins `FOLLOW_ON_ALONE`.
# 26 (round 11 P9): `npm.dependency.missing` and `npm.undeclared.missing` join `FOLLOW_ON_ALONE`;
# a missing dependency is carried while it is still declared (`DECLARED_ONLY`).
# 27 (round 11 O, decision 0021): Stage 2 reads a hooked version over its 32 MB cap partially
# (up to 1 GiB declared): its text and code, not its binaries (`static.partial-read`, INFO).
# 28 (round 12 P): `npm.known-malware.self`: the package's own OSV record covers the release
# (`KnownBad.covering`); live evaluation doesn't count a version it alone reports as flagged
# where OSV decides the truth (`evaluation/live.py`, `self_known_only`).
# 29 (step 3 W2, decision 0028): the LOW cap covers only Stage 2's seven generic regexes
# (`core/scoring.GENERIC_LOW`, at most `GENERIC_LOW_CAP`); other LOW-only rules count in full,
# so LOW findings alone can report a version (a takeover's metadata signals together).
# 30 (step 3 W4, decision 0029): the known-malware, provenance and declared-dependency rules
# and their lookups moved to Stage 1 (`stages/intel.py`); Stage 4 looks up only the packages
# Stage 3 found loaded without being declared, and copies Stage 1's `triage.json` into
# `correlate.json` (`intel`).
# 31 (step 3 W5, decision 0030): the shadow funnel. No decision changes; each Stage 4 decision
# records how enforce mode would let the version in (`entered`, `code`), its `score`, a
# report's `via`, the comparison's outcome (`compare`) and `would_compare`; reported releases
# carry `via` (`FOLLOW_ON_INDEX`); `correlate.json` gains a `funnel` block. Enforce mode (step 3
# W9) keeps 31: shadow output is unchanged, and `funnel.mode` says which mode wrote a run.
# 32 (step 4 W23, decision 0037): a campaign pass after the follow-on pass
# (`correlate_run(campaign=...)`): a version the link store ties to a seed (a release in another
# package we confirmed malicious) is correlated again with the links (`ctx.campaign`, the
# `campaign.*` rules), and `correlate.json` counts the pass under `campaign`.
# 33 (step 4 M2, decision 0044): follow-ons carry the install code that reported a release while
# its hooks still run it, unchanged or changed only in literals (`FOLLOW_ON_INSTALL`), and a
# non-registry dependency that reported it while it comes from the same source
# (`FOLLOW_ON_SOURCE`), both only in a package first released at most `FOLLOW_ON_YOUNG` before
# the follow-on; npm reads a hookless follow-on up to `WIDE_STREAM_MAX`.
# 34 (step 4 M3, decision 0045): follow-ons carry `static.channel-follow-on-connect` on its own
# (`FOLLOW_ON_ALONE`), as `static.channel-follow`: a fork's forced follow or group join by link.
# 35 (review of step 4, decision 0047): the youth bound of `FOLLOW_ON_YOUNG_ONLY` runs to the
# reported release, not the follow-on, and a follow-on that carried such evidence passes its
# youth on (`ReportedRelease.young`): waiting out the bound before each release kept nothing out.
# Output without the field is 1.
STAGE_VERSION: Final = 35
CORRELATE_INFO: Final = "correlate.json"
# Repository (and dependency) lookups that failed on the network are tried again after the
# first pass, at most this many times, and only while a pass still recovers some (decision 0010
# addendum). Each request already gets `HttpFetcher`'s own attempts and back-off; no pass
# sleeps.
RETRY_PASSES: Final = 2
# ... unless the first pass looks like an outage: at least `OUTAGE_SHARE` of the distinct
# repository requests sent to the network, and at least `OUTAGE_MIN` of them, failed there
# (`NetworkRequests`). Flaky connections and rate limits fail a few of an hour's requests; half
# failing means GitHub (or our link) is down, and a retry pass minutes later would mostly wait
# out the fetcher's back-off again (up to ~1 min per request, over 8 workers). Below
# `OUTAGE_MIN` a retry pass costs a few minutes at most, so a small run always retries.
# Requests, not versions: one failed refs request of a 30-package monorepo burst is one
# failure. Counting requests, not time, keeps the decision off the clock. Dependency lookups
# (one registry request per name) are guarded on their own: a different host, so a GitHub
# outage says nothing about the registry.
OUTAGE_SHARE: Final = 0.5
OUTAGE_MIN: Final = 20
# Appended to the decision reason of a version whose comparison still failed on the network, so
# reviewers see it and `repo_network_failures` can count it (like Stage 2's `WILL_RETRY`).
NETWORK_UNCOMPARED: Final = "; not compared with its repository: network failure"
# The most versions of one run compared with their repository, and the note on the decision of
# each version `wants_repo` picked that is over it. An hourly run wants ~500; the 4-day catch-up
# of 2026-11-07 (405,710 changes) wanted 80,934 (1,745 flagged), and its archives filled the
# disk to the blob store's floor after 108 GB, so Stage 4 failed, the archives were pruned
# unreferenced, and the next tick started over. 2,000 is ~4 hours of normal ticks: at most
# ~30-40 GB of archives (~14 MB each on the first live day, ~20 MB in that run; versions that
# share a commit share one). Flagged versions come first (`plan_comparisons`).
MAX_REPO_COMPARISONS: Final = 2_000
BUDGET_UNCOMPARED: Final = "; not compared with its repository: over the run's comparison budget"


class KnownRecord(Protocol):
    """One known-malware record (e.g. an OSV `MAL-` record) about a package."""

    @property
    def id(self) -> str: ...

    @property
    def published(self) -> datetime: ...

    @property
    def versions(self) -> tuple[str, ...]:
        """The versions the record lists by number (none for a record of ranges alone)."""
        ...

    def observes(self, version: str, published_at: datetime | None, /) -> bool:
        """Whether the record is evidence about this release (it names it, or a bounded range
        holds it, or it was published before the record), not only a projection of an
        all-versions range onto a later release."""
        ...


class KnownBad(Protocol):
    """Outside knowledge about packages (e.g. OSV malware records)."""

    @property
    def id(self) -> str: ...

    def known_malware(self, name: str, as_of: datetime) -> tuple[str, ...]:
        """Ids of records, published by `as_of`, that call every version of `name` malware."""
        ...

    def covering(self, name: str, version: str, as_of: datetime) -> Sequence[KnownRecord]:
        """Records, published by `as_of`, that cover this release of `name`."""
        ...


class DependencyStatus(StrEnum):
    FOUND = "found"
    MISSING = "missing"  # the registry had no such package (404) when the run asked
    FAILED = "failed"  # the lookup failed (the network, a malformed record): not evaluated
    CAPPED = "capped"  # not looked up: over the release's or the run's lookup limit


@dataclass(frozen=True)
class DependencyVersion:
    """One version of a dependency, as its registry record has it. `accounts` (maintainers and
    publisher) is empty for a version the registry no longer lists (taken down). `placeholder`:
    the registry made it, not the package's author (`packument.is_registry_placeholder`: a
    staged-publishing `0.0.0-stage` stub or npm's security holder, published by npm's own
    account), or it is a `0.0.1-security` the registry no longer lists (no publisher to
    check). It holds nothing to install (step 4 W17; a listed `0.0.1-security` by anyone else
    is a release since the ultrareview of #7)."""

    version: str
    published_at: datetime
    accounts: tuple[str, ...] = ()
    placeholder: bool = False


@dataclass(frozen=True)
class DependencyRecord:
    """What the registry says about a package another one depends on. `versions` is every
    version with a publish time (oldest first), including later ones: rules keep those no
    later than `as_of`. `maintainers` is the record's current top-level list. `transient`: a
    `FAILED` lookup that failed on the network, so a retry pass may recover it.
    `unpublished_at`: when the whole package was unpublished (npm keeps its version times and
    lists no version), if it was (step 4 W17)."""

    name: str
    status: DependencyStatus
    versions: tuple[DependencyVersion, ...] = ()
    maintainers: tuple[str, ...] = ()
    transient: bool = False
    unpublished_at: datetime | None = None


class DependencyLookup(Protocol):
    """Registry records of the packages a release depends on; must be thread-safe, and answers
    each name once per pass (one request per name)."""

    def plan(self, candidates: Sequence[Candidate], ctx: CorrelationContext, /) -> Sequence[str]:
        """Called by `correlate_run` with every version in run order, before any rule runs:
        decide which names will be looked up (its limits pick the same names however the
        workers are scheduled) and return them. `correlate_run` looks them all up, and retries
        those that failed on the network, before the rules ask."""
        ...

    def __call__(self, name: str, /) -> DependencyRecord: ...

    def new_pass(self) -> None:
        """Called before each retry pass: forget the lookups that failed on the network."""
        ...

    def requests(self) -> NetworkRequests:
        """The network requests of the current pass (since `new_pass`, or the start)."""
        ...

    def stats(self) -> Mapping[str, object]:
        """Counts (and errors) for `correlate.json`."""
        ...


class CarriedEvidence(Record):
    """One piece of a reported release's evidence that a later release may still hold: a
    flagged file (same path, same bytes) or a flagged manifest field (same value). `rule_id`
    and `severity` are those of the finding it came from."""

    rule_id: str
    severity: Severity
    evidence: Evidence


class ReportedRelease(Record):
    """A release Stage 4 reported, with the evidence a follow-on release can carry
    (`reported_release`). `run_id`: the run that reported it, when not the current one (an
    earlier run's `FOLLOW_ON_INDEX`)."""

    release: VersionSnapshot
    reason: str
    evidence: tuple[CarriedEvidence, ...]
    run_id: str | None = None
    via: Via | None = Field(
        default=None,
        exclude_if=lambda value: value is None,
        description="How enforce mode would reach the report (`StageDecision.via`); None: "
        "written before the funnel (decision 0030).",
    )
    young: bool = Field(
        default=False,
        exclude_if=lambda value: not value,
        description="Reported as a follow-on that carried `FOLLOW_ON_YOUNG_ONLY` evidence: its "
        "package counted as young then, so its own follow-ons carry that evidence too "
        "(review of step 4; STAGE_VERSION 35).",
    )


class FollowOn(Record):
    """What a follow-on release still holds of the reported release before it (`previous`):
    the carried evidence that is unchanged. `unavailable`: some of it could not be checked
    (files too large or not fetched); `transient`: because of a network failure, so a retry
    may work."""

    previous: str
    previous_reason: str
    hours: float
    previous_run: str | None = None
    previous_via: Via | None = None
    carried: tuple[CarriedEvidence, ...] = ()
    unavailable: str | None = None
    transient: bool = False


class FollowOnLookup(Protocol):
    """Checks which of a reported release's evidence a later release of the same package still
    holds (must be thread-safe). None: not a follow-on to check (e.g. too long after it)."""

    def __call__(self, earlier: ReportedRelease, candidate: Candidate, /) -> FollowOn | None: ...


class SourceDependency(Record):
    """A dependency the release installs from its source repository instead of a registry
    (npm: a GitHub git dependency, decision 0020), and what reading its install code found.

    `name` and `spec` are as the release's manifest declares them (`spec` without credentials);
    `repo` and `commit` what the spec resolved to as of the run, `how` by what (`tag v1.2.0`,
    `the default branch`); `base_commit` the commit the previous release's spec pinned, when
    the dependency's code was compared with it. `findings` are the ecosystem's install rules
    run on the dependency as if it were a package of its own, with paths relative to it and
    explanations applied within it; `hooks` maps each install-hook slot those rules read to
    the dependency's own scripts it holds (npm runs `prepare` for a git dependency; the rules
    know three slots). `reaches` is evidence for reviewers (what the install code uses), never
    scored. `nested`: the dependency's own non-registry dependencies (`name: spec`), not
    followed. `unavailable` says why nothing was read (a deleted repository, a missing ref, a
    cap); `transient`: because of a network failure, so a retry may work."""

    name: str
    spec: str
    repo: str | None = None
    commit: str | None = None
    how: str | None = None
    base_commit: str | None = None
    hooks: dict[str, tuple[str, ...]] = Field(default_factory=dict)
    findings: tuple[Finding, ...] = ()
    reaches: tuple[Evidence, ...] = ()
    nested: tuple[str, ...] = ()
    unavailable: str | None = None
    transient: bool = False


class SourceDependencyLookup(Protocol):
    """Reads the install code of the dependencies a release installs from source (must be
    thread-safe; each distinct dependency is fetched once per pass)."""

    def plan(self, candidates: Sequence[Candidate], ctx: CorrelationContext, /) -> int:
        """Called by `correlate_run` with every version in run order, before any lookup:
        decide which dependencies will be read (its caps pick the same ones however the
        workers are scheduled); returns how many."""
        ...

    def __call__(self, candidate: Candidate, /) -> tuple[SourceDependency, ...]: ...

    def wants(self, candidate: Candidate, /) -> bool:
        """Whether the version has a dependency `plan` could choose to read (before its caps):
        enforce mode plans only those versions (`correlate_run`)."""
        ...

    def planned(self, candidate: Candidate, /) -> bool:
        """Whether `plan` chose to read any of this version's dependencies (within its caps):
        such a version enters Stage 4 as `git-dependency` (`funnel.stage4_entry`)."""
        ...

    def new_pass(self) -> None: ...

    def requests(self) -> NetworkRequests: ...

    def stats(self) -> Mapping[str, object]:
        """Counts (and errors) for `correlate.json`."""
        ...


# The path prefix of evidence inside a source dependency: `dep:<name>@<commit12>/<path>`.
DEPENDENCY_PREFIX: Final = "dep:"
_DEPENDENCY_SUBJECT: Final = re.compile(r"^dep:(?P<name>.+?)@(?P<commit>[0-9a-f]{12})/")


def dependency_path(dependency: SourceDependency, path: str) -> str:
    """Where `path` (relative to the dependency) is shown: under its `dep:` prefix."""
    return f"{DEPENDENCY_PREFIX}{dependency.name}@{(dependency.commit or '?' * 12)[:12]}/{path}"


def dependency_subject(finding: Finding) -> str:
    """The `dep:<name>@<commit12>/` prefix a finding about a source dependency's code carries
    on its evidence, or "" for a finding about the package itself."""
    for evidence in finding.evidence:
        match = _DEPENDENCY_SUBJECT.match(evidence.path or "")
        if match is not None:
            return match.group(0)
    return ""


@dataclass(frozen=True)
class CorrelationContext:
    """What correlation rules may know besides the candidate: the run's `as_of`, outside
    knowledge, the run's watchlist, registry records of dependencies, and (per candidate) the
    comparison with its source repository, the dependencies it installs from source with what
    their install code does (`source_dependencies`) and, for a follow-on of a release this run
    reported, what it still holds of that release's evidence (`follow_on`)."""

    as_of: datetime
    known_bad: KnownBad | None = None
    repo: RepoComparison | None = None
    watchlist: Watchlist | None = None
    dependencies: DependencyLookup | None = None
    follow_on: FollowOn | None = None
    source_dependencies: tuple[SourceDependency, ...] = ()
    campaign: tuple[CampaignLink, ...] = ()


class CampaignLookup(Protocol):
    """The link store for Stage 4's campaign pass (step 4 W23, `stages/links.py`)."""

    def __call__(
        self, releases: Sequence[tuple[str, str]], as_of: datetime, /
    ) -> Mapping[tuple[str, str], tuple[CampaignLink, ...]]:
        """The links of each of `releases` (name, version) to seeds known by `as_of`."""
        ...

    def reported(self, releases: Sequence[tuple[str, str]], /) -> None:
        """The run's reported releases: they may become seeds, so the store records whether
        each one's package was new (`links.ReleaseKeys.new_like`)."""
        ...

    def stats(self) -> Mapping[str, object]:
        """Counts (and an error) for `correlate.json`."""
        ...


class RepoLookup(Protocol):
    """Compares a version with its repository; must be thread-safe."""

    def __call__(self, candidate: Candidate, /) -> RepoComparison | None: ...

    def new_pass(self) -> None:
        """Called before each retry pass: forget what the last pass learned about failures
        (e.g. which requests failed), so the retry really goes to the network."""
        ...

    def requests(self) -> NetworkRequests:
        """The network requests of the current pass (since `new_pass`, or the start)."""
        ...


def _flagged(candidate: Candidate) -> bool:
    """Whether any stage's own findings reached MEDIUM (`StageDecision.is_flagged`: Stage 1's
    other routes are not flags)."""
    return any(d.is_flagged() for d in candidate.history)


def wants_repo(candidate: Candidate) -> bool:
    """Which versions get the repository comparison (chosen 2026-10-28): any version an earlier
    stage flagged, and every update of a watched package. About 500 versions an hour, most of
    them watched-package updates, which share archives when a burst or a monorepo shares a
    commit. A run compares at most `MAX_REPO_COMPARISONS` of them (`plan_comparisons`)."""
    change = candidate.change
    watched = bool(change.popularity and change.popularity.watched)
    return _flagged(candidate) or (watched and change.previous is not None)


@dataclass(frozen=True)
class ComparisonPlan:
    """Which versions of a run are compared with their repository (indices in triage order),
    and which `wants_repo` picked but are over the run's budget."""

    compared: frozenset[int]
    over_budget: frozenset[int]
    flagged: int

    def counts(self, cap: int) -> dict[str, int]:
        return {
            "max_comparisons": cap,
            "wanted": len(self.compared) + len(self.over_budget),
            "flagged": self.flagged,
            "over_budget": len(self.over_budget),
        }


def plan_comparisons(versions: Sequence[Candidate], cap: int) -> ComparisonPlan:
    """The versions `wants_repo` picks, flagged ones first and then watched-package updates,
    each in triage order, up to `cap`; decided before any request, so the choice depends only on
    the run's input. A flagged version is far more likely to matter than a routine update of a
    watched package, so after a long gap the budget goes to them."""
    flagged: list[int] = []
    watched: list[int] = []
    for i in range(len(versions)):
        candidate = versions[i]
        if _flagged(candidate):
            flagged.append(i)
        elif wants_repo(candidate):
            watched.append(i)
    ordered = flagged + watched
    return ComparisonPlan(frozenset(ordered[:cap]), frozenset(ordered[cap:]), len(flagged))


class CorrelationRule(Protocol):
    @property
    def id(self) -> str: ...

    @property
    def version(self) -> int: ...

    def evaluate_candidate(
        self, candidate: Candidate, ctx: CorrelationContext
    ) -> Sequence[Finding]: ...


# Findings an earlier stage's INFO finding explains: rule -> ((explaining rule, note), ...),
# the first explaining rule present applying. With an explanation present, the rule's MEDIUM
# and HIGH findings become LOW, weight at most 1, and say why (like Stage 2's "not new" notes),
# so the score still shows every rule that fired.
# - `npm.install-build-tool` (Stage 3): every install hook only runs a build tool and
#   `binding.gyp` runs no command. 12 benign live reports, no positive; none of the 433
#   `vm-day1` malicious samples reported only through the install rules has such hooks
#   (`docs/proposals/precision-round2.md`, F2).
# - `npm.install-explained` (Stage 3, STAGE_VERSION 14): the install code is a platform-binary
#   launcher, an own-release download with a checksum, or an agent-skill copier whose copied
#   configuration passes the owner's three guards (S1-S3). It explains the three install
#   rules, never a content finding (`npm.install-script-obfuscated`, `static.*`,
#   `known-signature`) or `code.capability-gained`. Measured in `docs/stages/correlate.md`.
# - `npm.install-inert` (Stage 3, STAGE_VERSION 16): every install hook only runs package code
#   Stage 3 read in full that reaches no network, process, environment, dynamic code, native
#   module, other package or path outside the package, or only echoes a message that isn't a
#   probe's "it ran". Explains `npm.install-hook` only
#   (`docs/proposals/precision-round4-B.md`, B1).
# - `npm.artifact.install-target-missing` (Stage 2, STAGE_VERSION 17): every install hook is
#   `node <file>` and the whole tarball has no such file, so nothing runs at install. Explains
#   `npm.install-hook` only (`docs/proposals/precision-round6-Q.md`, Q1).
# - `npm.obfuscation-only` (Stage 4, STAGE_VERSION 20): a new package whose only finding above
#   INFO is `static.obfuscated` MEDIUM, with no web page, no script npm runs at install
#   (`prepare` included), and a declared repository or homepage. Explains `static.obfuscated`
#   only. Measured in `docs/proposals/precision-round8-P.md` (P1).
# - `npm.artifact.install-stub` (Stage 2, STAGE_VERSION 21): every install hook is
#   `node <file>`, each file only throws a constant message, and the whole package ships no
#   other code: a dependency-confusion placeholder that makes `npm install` fail. Explains
#   the hook (`npm.artifact.hidden-install-script`, `npm.install-hook`) and the placeholder's
#   high version (`npm.version.suspicious`) (`docs/proposals/precision-round9-S.md`, S1).
# - `npm.git-dependency.build-only` (Stage 4, inside a git dependency, STAGE_VERSION 24): every
#   command npm runs for the dependency is a build tool `npm.install-build-tool` accepts or,
#   in its `prepare` (and the other git-only hooks), `tsc`, `publint` or removing build output
#   (owner, 2026-11-12). Explains `npm.install-hook` within the dependency
#   (`docs/proposals/git-dependencies-round10-G.md`).
_SHAPE_NOTE: Final = " The install code has an explained shape (npm.install-explained)."
OBFUSCATION_ONLY: Final = "npm.obfuscation-only"
INSTALL_STUB: Final = "npm.artifact.install-stub"
_STUB_NOTE: Final = (
    " Every install hook only throws an error and the package ships no other code: a"
    " dependency-confusion placeholder (npm.artifact.install-stub)."
)
EXPLAINED: Final[Mapping[str, tuple[tuple[str, str], ...]]] = {
    "npm.install-hook": (
        (
            "npm.install-build-tool",
            " Only a build tool runs, and `binding.gyp` runs no command beyond header lookups"
            " (npm.install-build-tool).",
        ),
        ("npm.install-explained", _SHAPE_NOTE),
        (
            "npm.install-inert",
            " Every install hook only prints a message or runs package code, read in full,"
            " that reaches nothing outside the package (npm.install-inert).",
        ),
        (
            "npm.artifact.install-target-missing",
            " Every install hook runs a file the package doesn't ship, so nothing runs"
            " (npm.artifact.install-target-missing).",
        ),
        (INSTALL_STUB, _STUB_NOTE),
        (
            "npm.git-dependency.build-only",
            " Every script npm runs for this git dependency only builds it: a build tool, or `tsc`"
            " in its `prepare` (npm.git-dependency.build-only).",
        ),
    ),
    "npm.artifact.hidden-install-script": ((INSTALL_STUB, _STUB_NOTE),),
    "npm.version.suspicious": ((INSTALL_STUB, _STUB_NOTE),),
    "npm.install-script-changed": (("npm.install-explained", _SHAPE_NOTE),),
    "npm.install-script-code": (("npm.install-explained", _SHAPE_NOTE),),
    "static.obfuscated": (
        (
            OBFUSCATION_ONLY,
            " A new package whose only signal is this obfuscation: no other finding, no install"
            " script, no web page, a declared repository or homepage (npm.obfuscation-only).",
        ),
    ),
}


def explained(findings: Sequence[Finding]) -> tuple[Finding, ...]:
    """`findings` with those an explanation accounts for (`EXPLAINED`) made LOW. An
    explanation applies only within its subject (`dependency_subject`): the package's own build
    tool says nothing about a git dependency's install hook, nor the other way round."""
    present = {(dependency_subject(f), f.rule_id) for f in findings}
    out = []
    for f in findings:
        subject = dependency_subject(f)
        note = next(
            (n for rule, n in EXPLAINED.get(f.rule_id, ()) if (subject, rule) in present),
            None,
        )
        if note is not None and f.severity not in (Severity.INFO, Severity.LOW):
            f = f.model_copy(
                update={
                    "severity": Severity.LOW,
                    "weight": min(f.weight, 1.0),
                    "explanation": f.explanation + note,
                }
            )
        out.append(f)
    return tuple(out)


def correlate(
    candidate: Candidate,
    ctx: CorrelationContext,
    rules: Sequence[CorrelationRule],
    *,
    report_score: float = REPORT_SCORE,
) -> Candidate:
    """Run the rules in order (each sees the findings of those before it), make the findings
    an explanation accounts for LOW (`explained`), and decide."""
    for rule in rules:
        found = guarded(
            CORRELATE_UNANALYSED,
            f"Stage 4 rule `{rule.id}`",
            partial(rule.evaluate_candidate, candidate, ctx),
        )
        if found:
            candidate = candidate.model_copy(update={"findings": candidate.findings + found})
    findings = explained(candidate.findings)
    if findings != candidate.findings:
        candidate = candidate.model_copy(update={"findings": findings})
    decision = decide(candidate.findings, report_score=report_score)
    if ctx.repo is not None and ctx.repo.transient:
        decision = decision.model_copy(update={"reason": decision.reason + NETWORK_UNCOMPARED})
    return candidate.model_copy(update={"history": (*candidate.history, decision)})


def repo_over_budget(candidates: Iterable[Candidate]) -> int:
    """How many versions Stage 4 left uncompared because the run was over its budget
    (`MAX_REPO_COMPARISONS`)."""
    return sum(
        c.history[-1].stage == STAGE_ID and c.history[-1].reason.endswith(BUDGET_UNCOMPARED)
        for c in candidates
    )


def repo_network_failures(candidates: Iterable[Candidate]) -> int:
    """How many versions Stage 4 left uncompared because a repository request failed on the
    network (after retries). Release files that failed on the network are Stage 2's to retry
    and not counted here (`repo_network.package_files_network` in `correlate.json`)."""
    return sum(
        c.history[-1].stage == STAGE_ID and c.history[-1].reason.endswith(NETWORK_UNCOMPARED)
        for c in candidates
    )


def unevaluated(candidates: Iterable[Candidate]) -> int:
    """How many versions carry a `NOT_EVALUATED` finding: a rule couldn't check part of them
    (e.g. a dependency lookup failed or was over the cap)."""
    return sum(
        any(
            f.severity is Severity.INFO and f.explanation.startswith(NOT_EVALUATED)
            for f in c.findings
        )
        for c in candidates
    )


# MEDIUM findings about install code that a release matching an established repository
# explains (`repo.established-match`): the code `npm install` runs is the repository's own,
# byte for byte, at a commit on its default branch. Never cleared: anything HIGH (an install
# hook *added* to an update is HIGH), any other MEDIUM (Stage 2's, for one), or a score that
# reaches `REPORT_SCORE` without them. Measured 2026-11-04 (decision 0017): clears 33 of 1,231
# live reported versions with a GitHub repository (all 20 reviewed benign), and loses 1 of the
# 2,507 `vm-day1` malicious samples reported (`gina@0.7.1`, whose code is in its 2013
# repository). So it is off until the owner decides.
CLEAR_ESTABLISHED: Final = False
ESTABLISHED_MATCH: Final = "repo.established-match"
# The same findings, explained instead by the repository's history (`repo.history-match`): the
# release is the repository's code at a commit ahead of the previous release's. Measured
# 2026-11-06 (decision 0018) on live compared updates and `vm-day1`; it too loses
# `gina@0.7.1`, whose 44 commits since its previous release are its maintainer's. Off until
# the owner decides.
CLEAR_HISTORY: Final = False
HISTORY_MATCH: Final = "repo.history-match"
CLEARED_BY_REPO: Final = frozenset(
    {"npm.install-hook", "npm.install-script-changed", "npm.install-script-code"}
)


def decide(
    findings: Sequence[Finding],
    *,
    report_score: float = REPORT_SCORE,
    clear_established: bool = CLEAR_ESTABLISHED,
    clear_history: bool = CLEAR_HISTORY,
) -> StageDecision:
    total = score(findings)
    severe = sorted({f.rule_id for f in findings if _severe(f)})
    clearing = [
        rule
        for rule, on in ((ESTABLISHED_MATCH, clear_established), (HISTORY_MATCH, clear_history))
        if on and any(f.rule_id == rule for f in findings)
    ]
    if clearing and severe and _cleared_by_repo(findings, severe, report_score):
        return StageDecision(
            stage=STAGE_ID,
            forwarded=False,
            reason=f"score {total:g}; {', '.join(severe)} cleared by {', '.join(clearing)}",
            flagged=False,
        )
    if severe:
        reason = f"score {total:g}; {REPORT_SEVERITY.value}: {', '.join(severe)}"
    else:
        reason = f"score {total:g}" + (f" >= {report_score:g}" if total >= report_score else "")
    reported = bool(severe) or total >= report_score
    # Stage 4's `flagged` is its report decision, as `forwarded` is (step 3, W3).
    return StageDecision(stage=STAGE_ID, forwarded=reported, reason=reason, flagged=reported)


def _cleared_by_repo(
    findings: Sequence[Finding], severe: Sequence[str], report_score: float
) -> bool:
    """Whether a match (the caller checked one is present and switched on) explains every
    finding that would report the version. The package's repository says nothing about a
    source dependency's code, so a severe finding about one is never cleared."""
    return (
        set(severe) <= CLEARED_BY_REPO
        and not any(at_least(f.severity, Severity.HIGH) for f in findings)
        and not any(_severe(f) and dependency_subject(f) for f in findings)
        and score(f for f in findings if f.rule_id not in CLEARED_BY_REPO) < report_score
    )


# Follow-on releases (decision 0007 addendum, `docs/proposals/precision-round6-U.md`). Stages
# 1-3 judge what a release changes, so a release that keeps a reported release's payload
# unchanged shows nothing: `pdf-html5-page-flip@2.0.2` (published 15 minutes after 2.0.1 with
# the same stealer file, byte for byte) scored 3 while 2.0.1 was reported. After the run's
# decisions, a release whose previous release this run reported, and which still holds a piece
# of that report's severe evidence, gets `correlate.follow-on` (MEDIUM): the earlier release
# named, the evidence listed.
FOLLOW_ON: Final = "correlate.follow-on"
# What a follow-on carries is narrow on purpose (`payload_evidence`). Live (replay of 812
# follow-ons of reported releases, 2026-11-11, round 6 U), carrying every severe content
# finding of a reported release onto its unchanged same-run follow-ons would have reported 65
# more positives and 64 more benign versions (with install hooks and non-registry
# dependencies: 80 and 171): benign packages reported once publish often (`@wirecat/*` CLIs
# with a bundled ngrok table, hooks that only build). Carried, in parts (each its own commit,
# measured on the same follow-ons):
# - A: a finding of a rule the owner wants on every release (`FOLLOW_ON_ALONE`): a known
#   family's signature, a WhatsApp fork's channel follow or tagging (Stage 2's `ALWAYS_NEW`,
#   which an unchanged file never reaches). +10 unwanted, 0 benign.
# - B1: a hard-coded destination (`FOLLOW_ON_DESTINATION`, MEDIUM or above) in a file that
#   the same release also found reading secrets or running at install (`FOLLOW_ON_COMPANION`,
#   any severity): the stealer in `pdf-html5-page-flip`'s font file, `template-cards`'s
#   install-time beacon. +3 malicious, +2 benign (`chuxin-agentdesk@0.1.1`,
#   `@prismatic-io/components-bigcommerce@0.1.0`).
# - B2: install code that persists (`npm.install-persistence`, owner rulings in decision
#   0015), in `FOLLOW_ON_ALONE`. +22 unwanted, +4 benign, +1 unverified.
# - T (round 6, integrator): a disguised file (`static.disguised-file`, MEDIUM or HIGH: a
#   script or executable under a font/image/media name) is carried on its own, so a follow-on
#   too small for Stage 2's routing still reports. Live cost 0: across 230,290 tarballs its
#   only severe findings are `pdf-html5-page-flip` 2.0.1/2.0.2; INFO launchers aren't carried.
# - P3 (round 11, `docs/proposals/gap-fixes-round11-N2.md`): runtime code that plants a line in
#   the shell start-up files (`static.shell-startup`, MEDIUM: its `inject` form, which Stage 2
#   keeps on changed files too, `ALWAYS_NEW_FORMS`; a `hook` match is in `package.json`, whose
#   bytes change with every version, so it is never carried). `@atedone/workspace-context`
#   0.0.22 and 0.0.23 kept 0.0.21's `lib/sync.js` byte for byte.
# - P9 (round 11, same proposal): a dependency the registry didn't have (`npm.dependency.missing`,
#   carried while the release still declares it, whatever range: `DECLARED_ONLY`) and an
#   undeclared one it loads (`npm.undeclared.missing`, its file unchanged). The Tailwind-wrapper
#   campaign's `tailwind-kinetix` 2.0.9 and 2.0.10 (MAL-2026-19078) kept 2.0.8's missing payload
#   `@unipswap/postcss-animate-units` (bumped from `^1.0.4` to `^1.0.5`), which isn't "added",
#   so no later run looked it up.
# - I (step 4 M2, decision 0044): install code that reported the release (`FOLLOW_ON_INSTALL`,
#   MEDIUM or above: what `npm install` runs reaches the network or runs processes, its change
#   touches what an attack needs, it loads, sends, hides or downloads), carried while the
#   follow-on's install code still runs that file (`ReleaseFollowOn.install`), unchanged or
#   changed only in its literals (`ReleaseFollowOn.same_code`). Option B (decision 0030) passes
#   unchanged install code, so `void-lang` 1.0.3-1.0.8 (the same postinstall as reported 1.0.2,
#   byte for byte) and `mtsso-token-exchange@3.4.0` (1.0.0's beacon, only the version in its URL
#   changed) showed nothing.
# - N (same decision): a dependency from outside the registry that reported the release
#   (`FOLLOW_ON_SOURCE`, MEDIUM or above), carried while the follow-on still takes it from the
#   same account or host (`ReleaseFollowOn.source`, whatever reference): the continuity
#   downgrade of `npm.dependency.non-registry` (v5, `trusted_move`) vouches for a source because
#   the previous release used it, and that release was reported for it.
#   `@silonxx/velo-dep-test` 1.0.10-1.0.13 kept 1.0.9's `cdn.static-img.workers.dev/t/...`.
# Both only in a young package: first released at most `FOLLOW_ON_YOUNG` before the follow-on
# (`ReleaseFollowOn.first_release`, the run's packuments). Carried in every package, I and N would
# have reported 925 more versions in the 10 live days of 2026-12-17..27, 10 of them malicious
# (the misses above): benign packages reported once for their install code publish often. In
# packages at most 2 days old, 101, the same 10 malicious (decision 0044).
FOLLOW_ON_ALONE: Final = frozenset(
    {
        "static.known-signature",
        "static.channel-follow",
        # Step 4 M3 (decision 0045): the same follow, found in an unchanged file (Stage 2's
        # artifact rule, which reads every file of every version Stage 2 reads; a follow-on
        # Stage 2 doesn't read still carries it while the file is unchanged).
        "static.channel-follow-on-connect",
        "static.channel-tagging",
        "npm.install-persistence",
        "static.disguised-file",
        "static.shell-startup",
        "npm.dependency.missing",
        "npm.undeclared.missing",
    }
)
# Rules whose manifest evidence a follow-on carries while the field still installs the same thing
# (`ReleaseFollowOn.declared`), not only while its value is unchanged.
DECLARED_ONLY: Final = frozenset({"npm.dependency.missing"})
FOLLOW_ON_INSTALL: Final = frozenset(
    {
        "npm.install-script-code",
        "npm.install-script-changed",
        "npm.install-script-loader",
        "npm.install-script-exfil",
        "npm.install-script-obfuscated",
        "npm.install-download",
    }
)
FOLLOW_ON_SOURCE: Final = frozenset({"npm.dependency.non-registry"})
# Evidence carried only in a package first released at most `FOLLOW_ON_YOUNG` before the
# reported release (since STAGE_VERSION 35; before, the follow-on), or through a chain of
# follow-ons that carried it (`ReportedRelease.young`): the smallest whole day that holds
# `void-lang@1.0.8` (1.24 days after the package's first release, 2026-12-20 07:00Z).
FOLLOW_ON_YOUNG_ONLY: Final = FOLLOW_ON_INSTALL | FOLLOW_ON_SOURCE
FOLLOW_ON_YOUNG: Final = timedelta(days=2)
FOLLOW_ON_DESTINATION: Final = frozenset({"static.hardcoded-ip", "static.exfil-endpoint"})
FOLLOW_ON_COMPANION: Final = frozenset(
    {
        "static.sensitive-path",
        "static.env-harvest",
        "npm.install-script-code",
        "npm.install-script-loader",
        "npm.install-script-exfil",
        "npm.install-persistence",
    }
)
# A run's reported releases with payload evidence (one `ReportedRelease` a line), read by later
# runs' follow-on passes, and the earlier runs' entries this run's pass used (its input).
FOLLOW_ON_INDEX: Final = "follow-on.jsonl"
FOLLOW_ON_HISTORY: Final = "follow-on-history.jsonl"
# A follow-on is checked only when published at most this long after the reported release.
FOLLOW_ON_WINDOW: Final = timedelta(days=7)
# Evidence items listed in one follow-on finding at most.
FOLLOW_ON_EVIDENCE: Final = 10


def _carried_kind(evidence: Evidence) -> bool:
    """A file or manifest field of the release itself (a source dependency's files are not in
    the next release's tarball: `dep:` paths are never carried)."""
    path = evidence.path or ""
    return (
        bool(path)
        and not path.startswith(DEPENDENCY_PREFIX)
        and evidence.kind
        in (
            EvidenceKind.FILE_SPAN,
            EvidenceKind.MANIFEST_FIELD,
        )
    )


def payload_evidence(
    findings: Sequence[Finding],
    *,
    alone: frozenset[str] = FOLLOW_ON_ALONE,
    destinations: frozenset[str] = FOLLOW_ON_DESTINATION,
    companions: frozenset[str] = FOLLOW_ON_COMPANION,
    install: frozenset[str] = FOLLOW_ON_INSTALL,
    sources: frozenset[str] = FOLLOW_ON_SOURCE,
) -> list[CarriedEvidence]:
    """The evidence of `findings` (a reported release's) that a follow-on carries: each file or
    manifest field of a severe finding of `alone` or `install`, each manifest field of a severe
    finding of `sources`, and each file of a severe finding of `destinations` that a finding of
    `companions` (LOW or above) of the same release also names."""
    paired = {
        e.path
        for f in findings
        if f.rule_id in companions and f.severity is not Severity.INFO
        for e in f.evidence
        if e.kind is EvidenceKind.FILE_SPAN and e.path
    }
    items = []
    for f in findings:
        if not _severe(f):
            continue
        for e in f.evidence:
            if not _carried_kind(e):
                continue
            if (
                f.rule_id in alone
                or f.rule_id in install
                or (f.rule_id in sources and e.kind is EvidenceKind.MANIFEST_FIELD)
                or (
                    f.rule_id in destinations
                    and e.kind is EvidenceKind.FILE_SPAN
                    and e.path in paired
                )
            ):
                items.append(CarriedEvidence(rule_id=f.rule_id, severity=f.severity, evidence=e))
    return items


CarryPolicy = Callable[[Sequence[Finding]], list[CarriedEvidence]]


def reported_release(
    candidate: Candidate,
    follow_on: FollowOn | None = None,
    carry: CarryPolicy = payload_evidence,
) -> ReportedRelease | None:
    """`candidate` (correlated) as a reported release a follow-on can carry evidence from: what
    `carry` takes of its findings, plus what it carried itself as a follow-on (`follow_on`, when
    that is a severe finding of it). None when Stage 4 didn't report it or there is nothing to
    carry. One item per (kind, path), the first in finding order."""
    decision = candidate.history[-1] if candidate.history else None
    if decision is None or decision.stage != STAGE_ID or not decision.forwarded:
        return None
    items = carry(candidate.findings)
    young = False
    if follow_on is not None and any(
        f.rule_id == FOLLOW_ON and _severe(f) for f in candidate.findings
    ):
        items.extend(follow_on.carried)
        young = any(i.rule_id in FOLLOW_ON_YOUNG_ONLY for i in follow_on.carried)
    unique: dict[tuple[str, str | None], CarriedEvidence] = {}
    for item in items:
        unique.setdefault((item.evidence.kind.value, item.evidence.path), item)
    if not unique:
        return None
    return ReportedRelease(
        release=candidate.change.new,
        reason=decision.reason,
        evidence=tuple(unique.values()),
        via=decision.via,
        young=young,
    )


# An absent manifest field (`ManifestField`'s answer when a path names nothing).
ABSENT: Final = object()
ManifestField = Callable[[Mapping[str, object], str], object]
ReleaseFiles = Callable[[VersionSnapshot], "Mapping[str, bytes] | FilesUnavailable"]
# What a release's install hooks run, from its files (path -> the code; npm: `install_sources`).
InstallFiles = Callable[[Mapping[str, bytes]], Mapping[str, bytes]]
# Whether two versions of a file (path, old, new) run the same code but for their literals.
SameCode = Callable[[str, bytes, bytes], bool]


class FilesUnavailable(Protocol):
    """Why a release's files could not be read (`stages.static.Unavailable`)."""

    @property
    def reason(self) -> str: ...

    @property
    def transient(self) -> bool: ...


class ReleaseFollowOn:
    """A `FollowOnLookup` over the releases' files (`files`, e.g. Stage 2's `ArtifactFiles`
    through the run's fetcher, so a replay reads the same bytes) and manifests (`field`: the
    value at an evidence path such as `package.json:scripts.postinstall`, or `ABSENT`; the
    ecosystem's own format). A file is still there when the later release has the same bytes at
    the same path; a manifest field when it has the same value, except that evidence of a
    `DECLARED_ONLY` rule is compared with `declared` instead (what the field installs, e.g. the
    dependency's name whatever range is asked), and one of a `FOLLOW_ON_SOURCE` rule with
    `source` (where outside the registry it is fetched from), when the ecosystem gives them.

    A file of a `FOLLOW_ON_INSTALL` finding is still there when the later release's install
    hooks still run it (`install`, the ecosystem's reading of what they run; a file the old
    release's hooks ran too) and it is the same code: the same bytes, or the same but for its
    literals (`same_code`). Without `install`, such a file is compared like any other.
    Evidence of a `FOLLOW_ON_YOUNG_ONLY` rule is carried only when the package was first
    released at most `young` before the *reported* release (`first_release`; never without
    one), or the reported release was itself a follow-on that carried such evidence
    (`ReportedRelease.young`): a bound that ran to the follow-on was the author's to wait out
    (review of step 4)."""

    def __init__(
        self,
        files: ReleaseFiles,
        field: ManifestField,
        *,
        window: timedelta = FOLLOW_ON_WINDOW,
        declared: ManifestField | None = None,
        source: ManifestField | None = None,
        install: InstallFiles | None = None,
        same_code: SameCode | None = None,
        first_release: Callable[[str], datetime | None] | None = None,
        young: timedelta = FOLLOW_ON_YOUNG,
    ) -> None:
        self.files = files
        self.field = field
        self.window = window
        self.declared = declared
        self.source = source
        self.install = install
        self.same_code = same_code
        self.first_release = first_release
        self.young = young

    def __call__(self, earlier: ReportedRelease, candidate: Candidate) -> FollowOn | None:
        new = candidate.change.new
        before, after = earlier.release.publish.published_at, new.publish.published_at
        if before is None or after is None or not timedelta(0) <= after - before <= self.window:
            return None
        evidence = earlier.evidence
        if not earlier.young and any(i.rule_id in FOLLOW_ON_YOUNG_ONLY for i in evidence):
            first = self.first_release(new.ref.name) if self.first_release else None
            if first is None or before - first > self.young:
                # Not a young package: its files aren't read for evidence it can't carry.
                evidence = tuple(i for i in evidence if i.rule_id not in FOLLOW_ON_YOUNG_ONLY)
        trees: tuple[Mapping[str, bytes], Mapping[str, bytes]] | None = None
        unavailable: FilesUnavailable | None = None
        if any(i.evidence.kind is EvidenceKind.FILE_SPAN for i in evidence):
            old, now = self.files(earlier.release), self.files(new)
            if isinstance(old, Mapping) and isinstance(now, Mapping):
                trees = (old, now)
            else:
                unavailable = old if not isinstance(old, Mapping) else now  # type: ignore[assignment]
        runs: tuple[Mapping[str, bytes], Mapping[str, bytes]] | None = None
        carried = []
        for item in evidence:
            path = item.evidence.path or ""
            if item.evidence.kind is EvidenceKind.MANIFEST_FIELD:
                field = self.field
                if self.declared is not None and item.rule_id in DECLARED_ONLY:
                    field = self.declared
                elif self.source is not None and item.rule_id in FOLLOW_ON_SOURCE:
                    field = self.source
                value = field(earlier.release.manifest, path)
                if value is not ABSENT and value == field(new.manifest, path):
                    carried.append(item)
            elif trees is None:
                continue
            elif item.rule_id in FOLLOW_ON_INSTALL and self.install is not None:
                if runs is None:
                    runs = (self.install(trees[0]), self.install(trees[1]))
                old_code, new_code = runs[0].get(path, trees[0].get(path)), runs[1].get(path)
                if (
                    old_code is not None
                    and new_code is not None
                    and (
                        new_code == old_code
                        or (self.same_code is not None and self.same_code(path, old_code, new_code))
                    )
                ):
                    carried.append(item)
            elif path in trees[0] and trees[1].get(path) == trees[0][path]:
                carried.append(item)
        return FollowOn(
            previous=earlier.release.ref.version,
            previous_reason=earlier.reason,
            previous_run=earlier.run_id,
            previous_via=earlier.via,
            hours=round((after - before) / timedelta(hours=1), 2),
            carried=tuple(carried),
            unavailable=f"files {unavailable.reason}"[:300] if unavailable else None,
            transient=bool(unavailable and unavailable.transient),
        )


# A repository comparison that was not made, by the start of its reason
# (`RepoComparison.unavailable`), as the `none:<reason>` of `StageDecision.compare`; anything
# else is `none:other`. In order: the first that matches.
COMPARE_NONE: Final = (
    ("no GitHub repository", "no-github-repository"),
    ("repository ", "repository-not-found"),
    ("no commit or tag", "no-commit"),
    ("archive: ", "archive"),
    ("the repository has no manifest", "no-manifest"),
    ("directory ", "empty-directory"),
    ("package files read partially", "partial-read"),
    ("package files", "package-files"),
)


def compare_outcome(comparison: RepoComparison | None, over_budget: bool) -> str | None:
    """How a version's repository comparison went, for `StageDecision.compare`: `ok` (made),
    `none:<reason>` (`COMPARE_NONE`), `over-budget` (`MAX_REPO_COMPARISONS`) or `network` (a
    request, or the release's files, failed on the network); None when none was wanted."""
    if over_budget:
        return "over-budget"
    if comparison is None:
        return None
    if comparison.transient or comparison.files_transient:
        return "network"
    if comparison.unavailable is None:
        return "ok"
    reason = next(
        (slug for start, slug in COMPARE_NONE if comparison.unavailable.startswith(start)),
        "other",
    )
    return f"none:{reason}"


@dataclass(frozen=True)
class _FunnelPlan:
    """How enforce mode would let each version of the run into Stage 4 (by index in triage
    order): its `entered` value, else the code of the gate that stops it, and the versions it
    would compare with their repository."""

    entered: list[Entered | None]
    exits: list[str | None]
    would_compare: frozenset[int]


def _funnel_plan(
    versions: Sequence[Candidate], sources: SourceDependencyLookup | None
) -> _FunnelPlan:
    """One pass over the run: `funnel.stage4_entry` (a git dependency the run's caps read
    lets a version in), `funnel.stage4_exit` for the rest, and `would_compare`: the versions
    that entered through the gates with a signal, then the first `MAX_AUDIT_COMPARISONS`
    audited ones in triage order."""
    entered: list[Entered | None] = []
    exits: list[str | None] = []
    would: set[int] = set()
    audits = 0
    for i in range(len(versions)):
        candidate = versions[i]
        git = sources is not None and sources.planned(candidate)
        entry = stage4_entry(candidate, git_dependency=git)
        entered.append(entry)
        stop = stage4_exit(candidate) if entry is None else None
        exits.append(stop.encode() if stop is not None else None)
        if entry == "gates" and signal(candidate.findings):
            would.add(i)
        elif entry == "audit" and audits < MAX_AUDIT_COMPARISONS:
            would.add(i)
            audits += 1
    return _FunnelPlan(entered, exits, frozenset(would))


def dropped_decision(code: str, score_pre: float) -> StageDecision:
    """Enforce mode's Stage 4 decision on a version it doesn't work on: not reported, the code
    of the gate that stopped it (`funnel.stage4_exit`) and the score its findings had then."""
    gate = GateDecision.parse(code)
    what = gate.code if gate.stratum is None else f"{gate.code}:{gate.stratum}"
    verb = "dropped" if gate.verb == "drop" else "exited"
    return StageDecision(
        stage=STAGE_ID,
        forwarded=False,
        reason=f"score {score_pre:g}; {verb} at {gate.gate}: {what}",
        code=code,
        flagged=False,
        score=score_pre,
    )


def _dropped(candidate: Candidate, code: str, score_pre: float) -> Candidate:
    decision = dropped_decision(code, score_pre)
    return candidate.model_copy(update={"history": (*candidate.history, decision)})


def appended(line: bytes, decision: StageDecision) -> bytes:
    """`line` (one `Candidate` as JSON, as `model_dump_json` wrote it: `history` is its last
    field) with `decision` appended to its history, without parsing it. ValueError for a
    line that doesn't end with its history."""
    body = line.rstrip()
    if not body.endswith(b"]}"):
        raise ValueError("not a Candidate line ending with its history")
    comma = b"" if body.endswith(b'"history":[]}') else b","
    return body[:-2] + comma + decision.model_dump_json().encode() + b"]}"


class _Subset(Sequence[Candidate]):
    """Some versions of a run, in a given order, read from it on demand (`RunVersions`)."""

    def __init__(self, versions: Sequence[Candidate], indices: Sequence[int]) -> None:
        self._versions = versions
        self._indices = indices

    def __len__(self) -> int:
        return len(self._indices)

    @overload
    def __getitem__(self, index: int) -> Candidate: ...

    @overload
    def __getitem__(self, index: slice) -> Sequence[Candidate]: ...

    def __getitem__(self, index: int | slice) -> Candidate | Sequence[Candidate]:
        if isinstance(index, slice):
            return [self[i] for i in range(*index.indices(len(self)))]
        return self._versions[self._indices[index]]


@dataclass(frozen=True)
class _Enforced:
    """Enforce mode's plan of a run, from one pass over it (`_enforce_plan`): the funnel plan
    (`entered`, `exits`, `would_compare`), the work set (the versions Stage 4 correlates, in
    triage order), the order its lookups are planned in (audits last, so they never displace a
    funnel version under a cap), each version's pre-Stage-4 score, whether Stages 2-3 read it
    (its line is in `ast.jsonl`), the repository comparison plan and the git dependencies
    planned (None: no `sources`)."""

    funnel: _FunnelPlan
    work: list[int]
    order: list[int]
    score_pre: array[float]
    analysed: bytearray
    comparisons: ComparisonPlan
    git_planned: int | None


def _enforce_plan(
    versions: RunVersions,
    ctx: CorrelationContext,
    sources: SourceDependencyLookup | None,
    max_comparisons: int,
    totals: _Totals,
    releases: _RunReleases | None,
) -> _Enforced:
    """One pass over the run: each version's entry (`funnel.stage4_entry`) or the code of the
    gate that stops it (`funnel.stage4_exit`; its dropped line is counted in `totals` now),
    where it sits for the follow-on pass (`releases`), and what the plans need. Then the git
    dependencies are planned over the versions that want one (audits last); a planned one lets
    its version in as `git-dependency`. The repository comparisons: the versions that entered
    through the gates with a signal, flagged first, then by pre-Stage-4 score (highest first),
    then in triage order; then the first `MAX_AUDIT_COMPARISONS` audits; at most
    `max_comparisons` in all (the rest are over the budget)."""
    count = len(versions)
    entered: list[Entered | None] = [None] * count
    exits: list[str | None] = [None] * count
    score_pre = array("d", bytes(8 * count))
    analysed = bytearray(count)
    codes: dict[str, str] = {}  # one string per distinct exit code
    gated: list[tuple[bool, float, int]] = []
    flagged = 0
    audits: list[int] = []
    git: list[int] = []
    for i in range(count):
        candidate = versions[i]
        analysed[i] = versions.analysed(candidate)
        total = score_pre[i] = score(candidate.findings)
        entry = entered[i] = stage4_entry(candidate)
        if entry is None and (stop := stage4_exit(candidate)) is not None:
            code = codes.setdefault(stop.encode(), stop.encode())
            exits[i] = code
            totals.add(_dropped(candidate, code, total))
        if entry == "gates" and signal(candidate.findings):
            mine = _flagged(candidate)
            flagged += mine
            gated.append((not mine, -total, i))
        elif entry == "audit":
            audits.append(i)
        if sources is not None and sources.wants(candidate):
            git.append(i)
        if releases is not None:
            releases.place(i, candidate.change)
    planned: int | None = None
    if sources is not None:
        order = [i for i in git if entered[i] != "audit"]
        order += [i for i in git if entered[i] == "audit"]
        planned = sources.plan(_Subset(versions, order), ctx)
        for i in order:
            if entered[i] == "gates":
                continue
            candidate = versions[i]
            if not sources.planned(candidate):
                continue
            if (was := exits[i]) is not None:
                totals.add(_dropped(candidate, was, score_pre[i]), -1)
            entered[i], exits[i] = "git-dependency", None
    compared = [i for *_, i in sorted(gated)]
    compared += [i for i in audits if entered[i] == "audit"][:MAX_AUDIT_COMPARISONS]
    work = [i for i in range(count) if entered[i] is not None or exits[i] is None]
    order = [i for i in work if entered[i] != "audit"] + [i for i in work if entered[i] == "audit"]
    return _Enforced(
        funnel=_FunnelPlan(entered, exits, frozenset(compared)),
        work=work,
        order=order,
        score_pre=score_pre,
        analysed=analysed,
        comparisons=ComparisonPlan(
            frozenset(compared[:max_comparisons]), frozenset(compared[max_comparisons:]), flagged
        ),
        git_planned=planned,
    )


def correlate_run(
    run_dir: Path,
    ctx: CorrelationContext,
    rules: Sequence[CorrelationRule],
    *,
    repo: RepoLookup | None = None,
    report_score: float = REPORT_SCORE,
    workers: int = 8,
    retry_passes: int = RETRY_PASSES,
    max_comparisons: int = MAX_REPO_COMPARISONS,
    follow_on: FollowOnLookup | None = None,
    history: Mapping[tuple[str, str], ReportedRelease] | None = None,
    sources: SourceDependencyLookup | None = None,
    intel: Mapping[str, object] | None = None,
    finish: Callable[[], None] | None = None,
    salt: bytes = TEST_SALT,
    mode: FunnelMode = "shadow",
    timings: Mapping[str, float] | None = None,
    campaign: CampaignLookup | None = None,
    progress: Callable[[], None] | None = None,
) -> CandidateFile:
    """Stage 4 over a run Stage 3 has processed. Reads every triaged version
    (`triage.jsonl`), taking Stages 2-3's version of those routed to them (`ast.jsonl`); writes
    `correlate.jsonl` (one Candidate per line, in triage order) and `correlate.json` (which
    outside data and rules were used, and how many repository lookups failed on the network).
    `repo` compares a version with its repository (`wants_repo` decides which, and
    `plan_comparisons` keeps at most `max_comparisons`; the rest get `BUDGET_UNCOMPARED`, and
    `correlate.json` counts them under `repo_budget`). Lookups that
    come back `transient` are run again after the first pass, up to `retry_passes` times,
    stopping early when a pass recovers none; no retry pass runs when the first pass looks
    like an outage (`OUTAGE_SHARE`, `OUTAGE_MIN`). `files_transient` lookups are not retried.
    `ctx.dependencies`, if given, is planned with every version, its planned names are looked
    up before the rules run and retried the same way (with their own outage guard), and its
    counts go to `correlate.json` as `dependency_lookups`.

    With `follow_on`, a second pass follows (`_follow_ons`): every version whose previous
    release is in this run and was reported with evidence a follow-on can carry
    (`reported_release`) is checked against it and correlated again with what it still holds
    (`ctx.follow_on`), in dependency order, so a chain of follow-ons carries the evidence on.
    Those lines of `correlate.jsonl` are replaced; `correlate.json` counts them as `follow_on`.
    `history` holds earlier runs' reported releases (their `FOLLOW_ON_INDEX`): a version whose
    previous release is there instead of in this run is checked against it the same way. The
    run writes its own reported releases with payload evidence to `FOLLOW_ON_INDEX` and the
    `history` entries it used to `FOLLOW_ON_HISTORY`, so a re-score can read exactly those.

    With `campaign` (step 4 W23), a campaign pass follows the follow-on pass
    (`_campaign_pass`): every version the first pass correlated (in enforce mode, the work
    set) is looked up in the link store, and each one linked to a seed known by `ctx.as_of` is
    correlated again with its links (`ctx.campaign`), keeping what the follow-on pass carried.
    Then the run's reported releases are handed to `CampaignLookup.reported`. Counted in
    `correlate.json` under `campaign`.

    `intel`: what Stage 1's intel recorded (`triage.json`, decision 0029), copied into
    `correlate.json` as `intel`; its label set is `known_bad` there when `ctx` has none.

    The funnel (decision 0030): each version's Stage 4 decision records how enforce mode
    would let it in (`entered`, from the gates' codes on its history, `funnel.stage4_entry`;
    `follow-on` for one only the follow-on pass re-correlates), else the code of the gate
    that stops it (`code`: `g4:pass:<entered>` or that gate's), Stage 4's `score`, for a
    report `via` (`funnel.report_via`), the repository comparison's outcome (`compare`,
    `compare_outcome`) and `would_compare`. `via` is what enforce would give, so `audit` marks
    exactly the reports enforce would lose: an audited version whose report rests on the
    follow-on is `follow-on` (enforce's follow-on pass reports it anyway), and in shadow mode a
    report that rests on a repository comparison enforce wouldn't make (not `would_compare`;
    the rules are run again without it) is `audit`. In shadow `mode` nothing is dropped: every
    version is correlated as before. In enforce `mode` one pass over the run (`_enforce_plan`) finds
    the versions that enter Stage 4 (the work set); the plans, lookups, repository
    comparisons (the versions that entered through the gates with a signal, then up to
    `MAX_AUDIT_COMPARISONS` audits) and the rules run on those only, and every other line is
    written through as it came with one appended decision (`dropped_decision`), never
    correlated nor parsed again. The follow-on pass still reads every line: a version it
    correlates enters as `follow-on`. `correlate.json` gets a `funnel` block:
    the counts of entries, exits, audit draws, comparisons and reports by `via`, the stage
    `timings` (the caller's, plus Stage 4's own) and the gates' fingerprint (with the SHA-256
    of `salt`, the deployment's audit salt).

    With `sources`, every version's dependencies installed from source are read after the
    repository comparisons (`SourceDependencyLookup.plan` first, with every version), retried
    the same way, and handed to the rules as `ctx.source_dependencies`; `correlate.json` counts
    them under `git_dependencies`.

    `progress` is called (from any thread) whenever a lookup, comparison or version is done:
    a caller can tell a slow Stage 4 from one that has stopped (decision 0047).

    Versions are read from disk when needed (`RunVersions`) and written as they are
    correlated, never all held at once: a 110k-version run's candidates take ~4 GB as objects,
    and Stage 4 holding them (with its input and output) was OOM-killed at 21.6 GB on the VM on
    2026-10-30. Only the repository comparisons and dependency records stay in memory. Returns
    the output, read on demand.

    `correlate.jsonl` is atomic (`atomic_output`): it is streamed to `correlate.jsonl.tmp`
    and renamed last, after `correlate.json` and after `finish` (the caller saves its request
    snapshot there), so a run that has it has all of Stage 4's outputs, and a tick killed
    before that redoes Stage 4."""
    started = time.monotonic()  # a measurement for `correlate.json`, never a decision
    versions = RunVersions(run_dir / "triage.jsonl", run_dir / "ast.jsonl")
    totals = _Totals()
    releases = _RunReleases()
    none = ComparisonPlan(frozenset(), frozenset(), 0)
    enforced: _Enforced | None = None
    if mode == "enforce":
        enforced = _enforce_plan(
            versions,
            ctx,
            sources,
            max_comparisons,
            totals,
            releases if follow_on is not None else None,
        )
        plan = enforced.comparisons if repo is not None else none
    else:
        plan = plan_comparisons(versions, max_comparisons) if repo is not None else none
    # The versions Stage 4 looks up and correlates (shadow: all), and where each one's lookups
    # are in the lists that follow (None: at its own index).
    todo: Sequence[int] = range(len(versions)) if enforced is None else enforced.work
    slot = None if enforced is None else {i: k for k, i in enumerate(todo)}

    def at[T](results: Sequence[T], i: int) -> T | None:
        if not results:
            return None
        k = i if slot is None else slot.get(i)
        return results[k] if k is not None else None

    def lookup(i: int) -> RepoComparison | None:
        if repo is None or i not in plan.compared:
            return None
        return repo(versions[i])

    deps = ctx.dependencies

    def source_lookup(i: int) -> tuple[SourceDependency, ...]:
        return sources(versions[i]) if sources is not None else ()

    def run_rules(
        i: int,
        comparison: RepoComparison | None,
        follow: FollowOn | None,
        links: tuple[CampaignLink, ...] = (),
    ) -> Candidate:
        return correlate(
            versions[i],
            replace(
                ctx,
                repo=comparison,
                follow_on=follow,
                source_dependencies=at(from_source, i) or (),
                campaign=links,
            ),
            rules,
            report_score=report_score,
        )

    def correlated(
        i: int, follow: FollowOn | None = None, links: tuple[CampaignLink, ...] = ()
    ) -> Candidate:
        comparison = at(comparisons, i)
        candidate = run_rules(i, comparison, follow, links)
        *earlier, decision = candidate.history
        if i in plan.over_budget:
            decision = decision.model_copy(update={"reason": decision.reason + BUDGET_UNCOMPARED})
        entered = funnel.entered[i]
        if entered is None and follow is not None:
            entered = "follow-on"
        via: Via | None = None
        if decision.forwarded:
            # Whether the report rests on the follow-on: without its finding, none.
            rests_on_follow = (
                follow is not None
                and not decide(
                    [f for f in candidate.findings if f.rule_id != FOLLOW_ON],
                    report_score=report_score,
                ).forwarded
            )
            # A report that rests on a follow-on of a release enforce reaches only by an audit
            # is that audit's too (its chain carries `via` audit).
            chained = rests_on_follow and follow is not None and follow.previous_via == "audit"
            via = report_via(entered, follow_on_audit=chained)
            if via == "audit" and rests_on_follow and not chained:
                # Enforce's follow-on pass reads every line and would report it without the
                # audit draw (a `correlate.follow-on` finding reports on its own).
                via = "follow-on"
            if (
                enforced is None
                and via != "audit"
                and comparison is not None
                and i not in funnel.would_compare
                and not run_rules(i, None, follow, links).history[-1].forwarded
            ):
                # Shadow mode compared a version enforce wouldn't (`would_compare`), and the
                # report rests on that comparison: enforce would not make it, so it is a loss.
                via = "audit"
        decision = decision.model_copy(
            update={
                "code": (
                    GateDecision("g4", True, entered).encode()
                    if entered is not None
                    else funnel.exits[i]
                ),
                "entered": entered,
                "score": score(candidate.findings),
                "via": via,
                "compare": compare_outcome(comparison, i in plan.over_budget),
                "would_compare": i in funnel.would_compare,
            }
        )
        return candidate.model_copy(update={"history": (*earlier, decision)})

    def one(i: int) -> Candidate:
        candidate = correlated(i)
        totals.add(candidate)
        releases.correlated(i, candidate)
        if follow_on is not None:
            if enforced is None:
                releases.place(i, candidate.change)
            releases.report(i, candidate)
        return candidate

    def first(i: int) -> Candidate:
        """What the first pass wrote for version `i` (the follow-on pass replaces it)."""
        if enforced is None or slot is None or i in slot:
            return correlated(i)
        return _dropped(versions[i], stopped(i), enforced.score_pre[i])

    def stopped(i: int) -> str:
        """The exit code of a version outside the work set (it has one: `_enforce_plan`)."""
        code = funnel.exits[i]
        if code is None:
            raise ValueError(f"version {i} of the run neither enters Stage 4 nor stops")
        return code

    def line(i: int) -> bytes:
        """Enforce mode's line for version `i`: correlated, or written through as it came with
        its `dropped_decision` (a version Stages 2-3 read is taken from `ast.jsonl`)."""
        if enforced is None or slot is None or i in slot:
            return one(i).model_dump_json().encode()
        raw = versions[i].model_dump_json().encode() if enforced.analysed[i] else versions.line(i)
        return appended(raw, dropped_decision(stopped(i), enforced.score_pre[i]))

    # Streamed to `correlate.jsonl.tmp` and renamed once Stage 4 is complete (follow-ons,
    # `correlate.json` and `finish` included): `collect` takes a `correlate.jsonl` that
    # exists as a finished Stage 4.
    output = run_dir / "correlate.jsonl"
    with atomic_output(output) as tmp:
        try:
            with _StagePool(workers, progress) as pool:
                planning = versions if enforced is None else _Subset(versions, enforced.order)
                names = list(deps.plan(planning, ctx)) if deps is not None else []
                records = list(pool.map(deps, names)) if deps is not None else []
                comparisons = list(pool.map(lookup, todo))
                network = {
                    "lookups": sum(c is not None for c in comparisons),
                    **_retry_transient(
                        pool,
                        lookup,
                        lambda c: c is not None and c.transient,
                        repo,
                        todo,
                        comparisons,
                        retry_passes,
                    ),
                }
                # After the repository passes: the registry gets those minutes to recover too.
                dependency_network = (
                    _retry_transient(
                        pool, deps, lambda r: r.transient, deps, names, records, retry_passes
                    )
                    if deps is not None
                    else {}
                )
                from_source: list[tuple[SourceDependency, ...]] = []
                source_network: dict[str, object] = {}
                if sources is not None:
                    planned = (
                        sources.plan(versions, ctx)
                        if enforced is None or enforced.git_planned is None
                        else enforced.git_planned
                    )
                    from_source = list(pool.map(source_lookup, todo))
                    source_network = {
                        "planned": planned,
                        **_retry_transient(
                            pool,
                            source_lookup,
                            lambda found: any(d.transient for d in found),
                            sources,
                            todo,
                            from_source,
                            retry_passes,
                        ),
                    }
                if enforced is None:
                    funnel = _funnel_plan(versions, sources)
                    dump_jsonl(tmp, _in_order(pool, one, len(versions)))
                else:
                    funnel = enforced.funnel
                    _dump_lines(tmp, _in_order(pool, line, len(versions)))
                replaced = False
                if follow_on is not None:
                    follow_info, used = _follow_ons(
                        pool,
                        follow_on,
                        releases,
                        lambda i: versions[i],
                        correlated,
                        first,
                        totals,
                        retry_passes,
                        history or {},
                    )
                    replaced = bool(follow_info.pop("replaced"))
                if campaign is not None:
                    campaign_info = _campaign_pass(
                        campaign, ctx.as_of, releases, correlated, first, totals
                    )
                    replaced = replaced or bool(campaign_info["re_correlated"])
                if replaced:
                    _replace_lines(tmp, releases.replaced)
                if follow_on is not None:
                    _write_records(run_dir / FOLLOW_ON_HISTORY, [(history or {})[k] for k in used])
                    _write_records(
                        run_dir / FOLLOW_ON_INDEX,
                        [
                            r.model_copy(update={"run_id": run_dir.name})
                            for _, r in sorted(releases.reported.items())
                        ],
                    )
        finally:
            versions.close()
        errors = network.pop("errors")  # last in `repo_network`, after the counts
        info = {
            "as_of": ctx.as_of.isoformat(),
            # The label set the known-malware rules used: Stage 1's since decision 0029.
            "known_bad": ctx.known_bad.id if ctx.known_bad else (intel or {}).get("known_bad"),
            "watchlist": ctx.watchlist.id if ctx.watchlist else None,
            "stage_version": STAGE_VERSION,
            "rules": rules_fingerprint(rules),
            "report_score": report_score,
            "repo_network": {
                **network,
                "still_failing": totals.network_uncompared,
                "package_files_network": sum(
                    c is not None and c.files_transient for c in comparisons
                ),
                "errors": errors,
            },
            "repo_budget": plan.counts(max_comparisons),
        }
        if deps is not None:
            stats = dict(deps.stats())
            # The error of every name whose lookup still failed (network or not), not only the
            # network failures of the last pass.
            dependency_errors = stats.pop("errors", {})
            dependency_network.pop("errors")
            info["dependency_lookups"] = {
                **stats,
                **dependency_network,
                "still_failing": sum(r.transient for r in records),
                "versions_not_evaluated": totals.not_evaluated,
                "errors": dependency_errors,
            }
        if sources is not None:
            source_stats = dict(sources.stats())
            source_errors = source_stats.pop("errors", {})
            source_network.pop("errors")
            info["git_dependencies"] = {
                **source_stats,
                **source_network,
                "still_failing": sum(any(d.transient for d in found) for found in from_source),
                "errors": source_errors,
            }
        if follow_on is not None:
            info["follow_on"] = follow_info
        if campaign is not None:
            info["campaign"] = campaign_info
        if intel is not None:
            info["intel"] = dict(intel)
        info["funnel"] = {
            "version": GATES_VERSION,
            "mode": mode,
            **totals.funnel(),
            "timings": {
                **{stage: round(seconds, 1) for stage, seconds in (timings or {}).items()},
                STAGE_ID: round(time.monotonic() - started, 1),
            },
            "gates": gates_fingerprint(salt, mode),
        }
        atomic_write(run_dir / CORRELATE_INFO, json.dumps(info, indent=2).encode())
        if finish is not None:
            finish()
    return CandidateFile(output)


class _StagePool(ThreadPoolExecutor):
    """Stage 4's threads, calling `progress` as each task ends: all its lookups, retries and
    correlated versions go through them."""

    def __init__(self, workers: int, progress: Callable[[], None] | None) -> None:
        super().__init__(max_workers=workers)
        self._progress = progress

    def submit[**P, R](self, fn: Callable[P, R], /, *args: P.args, **kwargs: P.kwargs) -> Future[R]:
        future = super().submit(fn, *args, **kwargs)
        progress = self._progress
        if progress is not None:
            future.add_done_callback(lambda _: progress())
        return future


# Versions correlated per batch of the final pass: what is held in memory before writing.
WRITE_WINDOW: Final = 2048


def _in_order[R](pool: ThreadPoolExecutor, fn: Callable[[int], R], count: int) -> Iterator[R]:
    """`fn` over `range(count)` on the pool, in order, at most `WRITE_WINDOW` results held."""
    for start in range(0, count, WRITE_WINDOW):
        yield from pool.map(fn, range(start, min(start + WRITE_WINDOW, count)))


def _dump_lines(path: Path, lines: Iterable[bytes]) -> None:
    """`dump_jsonl` for lines already serialized."""
    with path.open("wb") as handle:
        for one in lines:
            handle.write(one)
            handle.write(b"\n")


class _Totals:
    """What `correlate.json` counts over the output, gathered as it is written (thread-safe):
    a line the follow-on pass replaces is taken back (`sign` -1) and its new one added."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.network_uncompared = 0
        self.not_evaluated = 0
        self._funnel: Counter[tuple[str, ...]] = Counter()

    def add(self, candidate: Candidate, sign: int = 1) -> None:
        uncompared, unchecked = repo_network_failures([candidate]), unevaluated([candidate])
        counts = _funnel_counts(candidate)
        with self._lock:
            self.network_uncompared += sign * uncompared
            self.not_evaluated += sign * unchecked
            for key in counts:
                self._funnel[key] += sign

    def funnel(self) -> dict[str, object]:
        """The `funnel` block's counts: versions by `entered`, the rest by the gate and code
        that stop them (`exits`), drops an audit draw would carry on by gate and stratum
        (`would_audit`), `would_compare`, comparisons by outcome, and reports by `via`."""
        with self._lock:
            counts = +self._funnel  # drops what the follow-on pass took back to zero

        def block(kind: str) -> dict[str, int]:
            return {key[1]: n for key, n in sorted(counts.items()) if key[0] == kind}

        exits: dict[str, dict[str, int]] = {}
        for key, n in sorted(counts.items()):
            if key[0] == "exits":
                exits.setdefault(key[1], {})[key[2]] = n
        return {
            "entered": {e: counts[("entered", e)] for e in get_args(Entered)},
            "exits": exits,
            "would_audit": block("would_audit"),
            "would_compare": counts[("would_compare",)],
            "compare": block("compare"),
            "reports_via": block("via"),
        }


def _funnel_counts(candidate: Candidate) -> list[tuple[str, ...]]:
    """What one correlated version adds to the `funnel` block (`_Totals.funnel`)."""
    decision = candidate.history[-1]
    keys: list[tuple[str, ...]] = []
    if decision.entered is not None:
        keys.append(("entered", decision.entered))
    elif decision.code is not None:
        gate = GateDecision.parse(decision.code)
        code = gate.code if gate.stratum is None else f"{gate.code}:{gate.stratum}"
        keys.append(("exits", gate.gate, code))
    else:
        keys.append(("exits", "none", "no-code"))
    for earlier in candidate.history:
        if earlier.audit is not None and earlier.code is not None:
            gate = GateDecision.parse(earlier.code)
            keys.append(("would_audit", f"{gate.gate}:{gate.audit_stratum}"))
    if decision.would_compare:
        keys.append(("would_compare",))
    if decision.compare is not None:
        keys.append(("compare", decision.compare))
    if decision.via is not None:
        keys.append(("via", decision.via))
    return keys


class _RunReleases:
    """What the follow-on pass needs from the first pass (thread-safe): where each release of
    the run is, the versions whose previous release is named, and the reported releases with
    evidence to carry (`reported_release`). Then the candidates the pass replaced."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.index: dict[tuple[str, str], int] = {}
        self.followers: list[tuple[int, str, str, str]] = []  # (index, name, version, previous)
        self.reported: dict[tuple[str, str], ReportedRelease] = {}
        self._reported_at: dict[tuple[str, str], int] = {}
        self.replaced: dict[int, Candidate] = {}
        # Every version the first pass correlated (the campaign pass's input), whether it was
        # reported, and what the follow-on pass carried into the versions it replaced.
        self.seen: dict[tuple[str, str], int] = {}
        self.forwarded: dict[int, bool] = {}
        self.follows: dict[int, FollowOn] = {}

    def correlated(self, i: int, candidate: Candidate) -> None:
        """Version `i` as the first pass correlated it."""
        key = (candidate.change.new.ref.name, candidate.change.new.ref.version)
        with self._lock:
            self.seen[key] = min(self.seen.get(key, i), i)
            self.forwarded[i] = candidate.history[-1].forwarded

    def place(self, i: int, change: Change) -> None:
        """Where the release of `change` is in the run (every version, before `report`)."""
        key = (change.new.ref.name, change.new.ref.version)
        with self._lock:
            # A version in the run twice (two batches) counts at its first place.
            self.index[key] = min(self.index.get(key, i), i)
            if change.previous is not None:
                self.followers.append((i, *key, change.previous.ref.version))

    def report(self, i: int, candidate: Candidate, follow: FollowOn | None = None) -> None:
        """Version `i` as correlated (with what it carried as a follow-on, `follow`): a
        reported release with evidence to carry, if it is."""
        key = (candidate.change.new.ref.name, candidate.change.new.ref.version)
        release = reported_release(candidate, follow)
        with self._lock:
            if release is not None and self._reported_at.get(key, i) >= i:
                self._reported_at[key] = i
                self.reported[key] = release


def _follow_ons(
    pool: ThreadPoolExecutor,
    lookup: FollowOnLookup,
    releases: _RunReleases,
    version_at: Callable[[int], Candidate],
    correlated: Callable[[int, FollowOn | None], Candidate],
    first: Callable[[int], Candidate],
    totals: _Totals,
    retry_passes: int,
    history: Mapping[tuple[str, str], ReportedRelease],
) -> tuple[dict[str, object], list[tuple[str, str]]]:
    """The follow-on pass of `correlate_run`. A version whose previous release is in the run
    waits until that release is settled (not itself still waiting), then, if that release is
    reported with evidence to carry, is checked (`lookup`; network failures retried like the
    other lookups) and, when it still holds some of it or couldn't be checked, correlated again
    with the result: it may be reported now, and carry the evidence on to its own follow-on. A
    version whose previous release is not in the run but in `history` (earlier runs' reported
    releases) is checked against that entry. Deterministic: every pass takes the ready
    versions in run order. Returns the counts for `correlate.json` (`replaced`: whether any
    line changed) and the `history` keys checked against."""
    pending = {
        i: ((name, previous), (name, version))
        for i, name, version, previous in sorted(releases.followers)
        if ((name, previous) in releases.index or (name, previous) in history)
        and releases.index.get((name, version)) == i
    }
    in_run = sum(previous in releases.index for previous, _ in pending.values())
    counts = {"in_run": in_run, "earlier_runs": len(pending) - in_run, "checked": 0}
    counts |= {"carried": 0, "reported": 0, "newly_reported": 0, "not_evaluated": 0}
    counts["retry_passes"] = 0
    errors: dict[str, str] = {}
    used: set[tuple[str, str]] = set()

    def earlier(previous: tuple[str, str]) -> ReportedRelease | None:
        if previous in releases.index:
            return releases.reported.get(previous)
        return history.get(previous)

    while pending:
        waiting = {key for _, key in pending.values()}
        reported = {
            i: entry for i, (previous, _) in pending.items() if (entry := earlier(previous))
        }
        # A cycle of previous releases (never seen) would wait forever: take them as they are.
        ready = [i for i in reported if pending[i][0] not in waiting] or list(reported)
        if not ready:
            break  # the rest follow releases that weren't reported
        pairs = [(reported[i], i) for i in sorted(ready)]
        used.update(pending[i][0] for i in ready if pending[i][0] not in releases.index)

        def check(pair: tuple[ReportedRelease, int]) -> FollowOn | None:
            return lookup(pair[0], version_at(pair[1]))

        results = list(pool.map(check, pairs))
        retried = _retry_transient(
            pool, check, lambda r: r is not None and r.transient, None, pairs, results, retry_passes
        )
        counts["retry_passes"] = max(counts["retry_passes"], int(str(retried["retry_passes"])))
        for (_, i), follow in zip(pairs, results, strict=True):
            key = pending.pop(i)[1]
            if follow is None:
                continue
            counts["checked"] += 1
            counts["carried"] += bool(follow.carried)
            if follow.unavailable is not None:
                counts["not_evaluated"] += 1
                errors[f"{key[0]}@{key[1]}"] = follow.unavailable
            if not follow.carried and follow.unavailable is None:
                continue
            old, new = first(i), correlated(i, follow)
            totals.add(old, -1)
            totals.add(new)
            releases.replaced[i] = new
            releases.follows[i] = follow
            forwarded = new.history[-1].forwarded
            counts["reported"] += forwarded
            counts["newly_reported"] += forwarded and not old.history[-1].forwarded
            release = reported_release(new, follow)
            if release is not None:
                releases.reported[key] = release
    info = {**counts, "replaced": bool(releases.replaced), "errors": dict(sorted(errors.items()))}
    return info, sorted(used)


def _campaign_pass(
    lookup: CampaignLookup,
    as_of: datetime,
    releases: _RunReleases,
    correlated: Callable[[int, FollowOn | None, tuple[CampaignLink, ...]], Candidate],
    first: Callable[[int], Candidate],
    totals: _Totals,
) -> dict[str, object]:
    """The campaign pass of `correlate_run` (step 4 W23). Each version the first pass
    correlated that the link store ties to a seed is correlated again with its links (and with
    what the follow-on pass carried into it, if anything), in run order; then every reported
    release of the run goes to `lookup.reported`. Returns the counts for `correlate.json`."""
    order = sorted(releases.seen.items(), key=lambda item: item[1])
    links = lookup([key for key, _ in order], as_of)
    counts: Counter[str] = Counter()
    families: Counter[str] = Counter()
    for key, i in order:
        found = links.get(key)
        if not found:
            continue
        families.update({link.family for link in found})
        old = releases.replaced.get(i) or first(i)
        follow = releases.follows.get(i)
        new = correlated(i, follow, tuple(found))
        totals.add(old, -1)
        totals.add(new)
        releases.replaced[i] = new
        # With the follow-on's `FollowOn` (U9-5): without it, the entry the follow-on pass
        # made (`reported_release(new, follow)`) lost what the version carried on.
        releases.report(i, new, follow)
        forwarded = new.history[-1].forwarded
        counts["re_correlated"] += 1
        counts["reported"] += forwarded
        counts["newly_reported"] += forwarded and not old.history[-1].forwarded
    for i, candidate in releases.replaced.items():
        releases.forwarded[i] = candidate.history[-1].forwarded
    reported = sorted(key for key, i in order if releases.forwarded.get(i))
    lookup.reported(reported)
    return {
        "looked_up": len(order),
        "linked": len(links),
        "re_correlated": counts["re_correlated"],
        "reported": counts["reported"],
        "newly_reported": counts["newly_reported"],
        "families": dict(sorted(families.items())),
        "run_reported": len(reported),
        **lookup.stats(),
    }


def _write_records(path: Path, records: Iterable[Record]) -> None:
    """Small JSONL files later runs read (`FOLLOW_ON_INDEX`): written whole or not at all."""
    atomic_write(path, b"".join(r.model_dump_json().encode() + b"\n" for r in records))


def _replace_lines(path: Path, replaced: Mapping[int, Candidate]) -> None:
    """`path` (JSONL, one record a line) with the lines at `replaced`'s indices rewritten,
    streamed through a synced temp file and renamed into place."""
    lines = LineFile(path)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    try:
        with tmp.open("wb") as out:
            for i in range(len(lines)):
                candidate = replaced.get(i)
                out.write(lines[i] if candidate is None else candidate.model_dump_json().encode())
                if candidate is not None:
                    out.write(b"\n")
        sync_file(tmp)
        os.replace(tmp, path)
    finally:
        lines.close()
        tmp.unlink(missing_ok=True)


class CandidateFile(Sequence[Candidate]):
    """A JSONL file of `Candidate`s (one per line), parsed on demand: a 110k-version run's
    candidates take ~4 GB as objects but 16 bytes a line here. Each access parses the line
    again, so callers iterate it rather than index it repeatedly."""

    def __init__(self, path: Path) -> None:
        self._lines = LineFile(path)

    def __len__(self) -> int:
        return len(self._lines)

    @overload
    def __getitem__(self, index: int) -> Candidate: ...

    @overload
    def __getitem__(self, index: slice) -> Sequence[Candidate]: ...

    def __getitem__(self, index: int | slice) -> Candidate | Sequence[Candidate]:
        if isinstance(index, slice):
            return [self[i] for i in range(*index.indices(len(self)))]
        return self._load(self._lines[index])

    def _load(self, line: bytes) -> Candidate:
        return Candidate.model_validate_json(line)

    def close(self) -> None:
        self._lines.close()


class RunVersions(CandidateFile):
    """Stage 4's input, read on demand: every version Stage 1 triaged (`triage.jsonl`, in
    order), as Stages 2-3 left it for those routed to them (`ast.jsonl`; a version in more
    than one batch takes the last). Only where each version is is kept; a few parsed
    `ast.jsonl` batches are cached, since a package's versions are read together."""

    def __init__(self, triage: Path, ast: Path) -> None:
        super().__init__(triage)
        self._batches = LineFile(ast)
        self._analysed: dict[str, tuple[int, int]] = {}
        for line in range(len(self._batches)):
            batch = PackageBatch.load_json(self._batches[line])
            for position, candidate in enumerate(batch.versions):
                self._analysed[str(candidate.change.new.ref)] = (line, position)
        self._batch = lru_cache(maxsize=BATCH_CACHE)(self._read_batch)

    def _read_batch(self, line: int) -> PackageBatch:
        return PackageBatch.load_json(self._batches[line])

    def _load(self, line: bytes) -> Candidate:
        candidate = Candidate.model_validate_json(line)
        where = self._analysed.get(str(candidate.change.new.ref))
        if where is None:
            return candidate
        return self._batch(where[0]).versions[where[1]]

    def analysed(self, candidate: Candidate) -> bool:
        """Whether Stages 2-3 read the version: its line comes from `ast.jsonl`."""
        return str(candidate.change.new.ref) in self._analysed

    def line(self, index: int) -> bytes:
        """The version's `triage.jsonl` line, unparsed (what Stage 4 reads for a version
        Stages 2-3 didn't: `analysed` False)."""
        return self._lines[index]

    def close(self) -> None:
        super().close()
        self._batches.close()


BATCH_CACHE: Final = 32


class _Passes(Protocol):
    """What a lookup retried in passes tells `_retry_transient` (`RepoLookup`,
    `DependencyLookup`)."""

    def new_pass(self) -> None: ...

    def requests(self) -> NetworkRequests: ...


def _retry_transient[T, R](
    pool: ThreadPoolExecutor,
    lookup: Callable[[T], R],
    transient: Callable[[R], bool],
    memory: _Passes | None,
    items: Sequence[T],
    results: list[R],
    max_passes: int,
) -> dict[str, object]:
    """Run the lookups whose result is `transient` (failed on the network) again, updating
    `results` in place. Returns what `correlate.json` records: how many failed on the network
    in the first pass; the distinct requests that pass sent and how many failed (what the
    outage guard counts); retry passes run; why retrying was skipped (`outage`), if it was;
    and the error of each request that failed in the last pass run."""

    def failed() -> list[int]:
        return [i for i, r in enumerate(results) if transient(r)]

    def requests() -> NetworkRequests:
        return memory.requests() if memory is not None else NetworkRequests()

    pending = failed()
    first_pass, first, passes = len(pending), requests(), 0
    outage = first.failed >= OUTAGE_MIN and first.failed >= OUTAGE_SHARE * first.sent
    last = first
    while pending and passes < max_passes and not outage:
        passes += 1
        if memory is not None:
            memory.new_pass()
        retried = pool.map(lookup, [items[i] for i in pending])
        for i, result in zip(pending, retried, strict=True):
            results[i] = result
        last = requests()
        still = failed()
        if len(still) == len(pending):
            break  # nothing recovered: the network is down, not flaky
        pending = still
    return {
        "first_pass": first_pass,
        "requests": first.sent,
        "failed_requests": first.failed,
        "retry_passes": passes,
        "retry_skipped": "outage" if outage and max_passes > 0 else None,
        "errors": dict(last.errors),
    }
