"""Stage 1's intel: the correlation rules that need only the change, Stage 1's own findings and
outside data, run in Stage 1 right after the metadata rules (step 3 W4, decision 0029).

- **Rules** (`ecosystems/npm/rules/correlate.INTEL_RULES`, in the order they had in Stage 4):
  `npm.provenance.githead-dropped`, `npm.dependency.known-malware`, `npm.known-malware.self`,
  `npm.combination.revived-with-new-dependency`, `npm.dependency.fresh-foreign`,
  `npm.dependency.missing` and `npm.dependency.name-embeds-popular`, with their code, ids and
  versions unchanged, and `npm.known-malware.previous` (decision 0049), which counts for at
  most `MAX_KNOWN_PREVIOUS` packages a run (`limit_known_previous`). They run through
  `evaluate_candidate` with a `CorrelationContext` holding the run's `as_of`, the OSV label set
  synced by then (`known_bad`), the run's watchlist and the dependency lookups. `repo`,
  `follow_on` and `source_dependencies` stay empty: those are Stage 4's.
- **Lookups** (`NpmDependencyLookup`): the registry records of the dependencies releases add
  (`foreign_added_dependencies`), planned over the whole run before any rule runs, under the
  run's caps (`MAX_DEPENDENCY_LOOKUPS` a started day of its window, `MAX_LOOKUPS_PER_RELEASE`
  a package), fetched through the run's fetcher and recorded in `triage-snapshot.json`. Those
  that fail on the network are retried in passes, with the outage guard, as Stage 4 retries
  its own (`stages/correlate._retry_transient`). A lookup that still fails is never "missing"
  (decision 0009): the rule says it was not evaluated. Stage 4 keeps lookups only for the
  packages Stage 3 found loaded without being declared (`npm.undeclared.missing`), planned
  after these under the same caps, and reuses Stage 1's recorded answer for a name both need.
- **Output:** the findings are added to each `Candidate` before `triage.jsonl` and the batches
  are written, so Stages 2-4 carry them. Gate 1 (`triage.gated`, decision 0030) then decides
  over the metadata and intel findings together, so a MEDIUM intel finding (or LOW findings
  scoring `funnel.GATE_SCORE`) routes a version to Stage 2; Stage 1's `flagged` stays the
  metadata rules' alone (what `wants_repo` and the ledger's `s1` read).
  `triage.json` records what the intel used and the lookup counts (like `correlate.json`).

So Stage 1 is no longer a pure function of `changes.jsonl` and `as_of`: it reads the label set,
the watchlist and the registry. `triage()` itself stays pure; this module runs after it in
`triage_run`. A re-score seeds the lookups with the run's `triage-snapshot.json` (a run from
before this change: its `correlate-snapshot.json`'s registry records, `registry_records`).
"""

from __future__ import annotations

import itertools
import json
import math
import sqlite3
import threading
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path
from typing import Final, Literal

import httpx

from kitsunox.core.models import Candidate, Finding, PackageBatch, Severity, Window
from kitsunox.core.rules import RuleContext, rules_fingerprint
from kitsunox.core.run import TRIAGE_SNAPSHOT, DataDir, RunManifest
from kitsunox.core.watchlist import Watchlist
from kitsunox.ecosystems.npm.links import release_keys
from kitsunox.ecosystems.npm.packument import (
    SECURITY_HOLDER_VERSION,
    Packument,
    publish_info,
    registry_placeholder,
)
from kitsunox.ecosystems.npm.registry import REGISTRY_URL, NpmEcosystem, packument_key
from kitsunox.ecosystems.npm.rules.correlate import (
    INTEL_RULES,
    KnownMalwarePrevious,
    foreign_added_dependencies,
    undeclared_lookups,
)
from kitsunox.evaluation.labels import LabelSet, label_store
from kitsunox.stages.correlate import (
    RETRY_PASSES,
    CorrelationContext,
    CorrelationRule,
    DependencyRecord,
    DependencyStatus,
    DependencyVersion,
    _retry_transient,
    _StagePool,
    unevaluated,
)
from kitsunox.stages.funnel import FunnelMode
from kitsunox.stages.known import KnownRoutes, reported_packages
from kitsunox.stages.links import LinkStore
from kitsunox.stages.repo import NetworkRequests
from kitsunox.stages.static import WIDE_INFO, WIDE_STREAM_MAX, wide_packages
from kitsunox.stages.triage import recorded_first_releases, triage_run
from kitsunox.util.files import atomic_write
from kitsunox.util.http import FetchError, FetchMode, HttpFetcher, Snapshot, TransientFetchError

NPM: Final = "npm"
# What Stage 1's intel used and how its lookups went (`intel`), next to `triage.jsonl`. Stage 4
# copies it into `correlate.json` (`intel`), which the report and the ledger read.
TRIAGE_INFO: Final = "triage.json"
# Distinct dependency names one run may look up in the registry, per started day of its
# window (`dependency_cap`). Measured on run `20261029T221803Z-npm` (24 hours, 110,084
# versions): 628 names pass the prefilter (`foreign_added_dependencies`), ~27 an hourly tick,
# median 29 KB each. 1,000 a day covers a catch-up run of any length and bounds a burst (~30 MB
# a day at the median). Stage 1's names and Stage 4's (`npm.undeclared.missing`) share it.
MAX_DEPENDENCY_LOOKUPS: Final = 1_000
# ... of which one release may claim at most this many (names no earlier release claimed), so a
# single release with 2,000 junk dependencies (404s count: we can't tell before asking) can't
# use up the run's cap. On the same day, 487 versions added foreign dependencies; the most was
# 34 (`@tabaxal/web@0.1.0-alpha.0`), then 22 and 16. At 40 no release of that day loses a name.
# The allowance is per package, shared by all its versions in the run: 25 versions of one
# throwaway package each adding 40 junk names would otherwise use up an hourly run's cap.
MAX_LOOKUPS_PER_RELEASE: Final = 40
# Packuments fetched and parsed at once by the dependency lookups (the rest wait): eight
# workers parsing large ones at the same time took Stage 4 to 7 GB at its start on 2026-10-30.
PACKUMENTS_IN_MEMORY: Final = 3
# Packages one run counts `npm.known-malware.previous` for (decision 0049). The live ledgers of
# 2026-12-17..27 have about one a day. The limit is for the days after a mass compromise: OSV
# published 910 version-specific records on 2026-08-05 alone, and each package has a repair.
MAX_KNOWN_PREVIOUS: Final = 5
# Which names a `NpmDependencyLookup` plans: Stage 1's (`declared`: the dependencies releases
# add), Stage 4's (`undeclared`: the packages Stage 3 found loaded without being declared,
# claimed after every declared name, as one plan), or both (`all`, one stage doing both).
LookupNames = Literal["all", "declared", "undeclared"]


def intel(
    candidates: Sequence[Candidate],
    ctx: CorrelationContext,
    rules: Sequence[CorrelationRule],
    *,
    workers: int = 8,
    retry_passes: int = RETRY_PASSES,
    progress: Callable[[], None] | None = None,
) -> tuple[list[Candidate], dict[str, object]]:
    """The intel rules over triaged `candidates` (in run order): the dependency lookups
    `ctx.dependencies` plans are fetched first, those that failed on the network retried in
    passes (stopping when a pass recovers none, skipped as an outage like Stage 4's), then
    each candidate gets the rules' findings, each rule seeing those before it. Returns the
    candidates and what `triage.json` records: the label set, the watchlist, the rules'
    fingerprint and, with lookups, their counts (`correlate.json`'s old `dependency_lookups`
    block, now Stage 1's). `progress` is called (from any thread) as each lookup ends, also
    one that failed."""
    deps = ctx.dependencies
    names: list[str] = []
    records: list[DependencyRecord] = []
    network: dict[str, object] = {}
    if deps is not None:
        with _StagePool(workers, progress) as pool:
            names = list(deps.plan(candidates, ctx))
            records = list(pool.map(deps, names))
            network = _retry_transient(
                pool, deps, lambda r: r.transient, deps, names, records, retry_passes
            )
    out, known_previous = limit_known_previous(
        [with_intel(candidate, ctx, rules) for candidate in candidates]
    )
    info: dict[str, object] = {
        "as_of": ctx.as_of.isoformat(),
        "known_bad": ctx.known_bad.id if ctx.known_bad else None,
        "watchlist": ctx.watchlist.id if ctx.watchlist else None,
        "rules": rules_fingerprint(rules),
        "known_previous": known_previous,
    }
    if deps is not None:
        stats = dict(deps.stats())
        # The error of every name whose lookup still failed (network or not), not only the
        # network failures of the last pass.
        errors = stats.pop("errors", {})
        network.pop("errors")
        info["dependency_lookups"] = {
            **stats,
            **network,
            "still_failing": sum(r.transient for r in records),
            "versions_not_evaluated": unevaluated(out),
            "errors": errors,
        }
    return out, info


def with_intel(
    candidate: Candidate, ctx: CorrelationContext, rules: Sequence[CorrelationRule]
) -> Candidate:
    """`candidate` with the rules' findings added after its own, in rule order (each rule
    sees the findings of those before it, as in Stage 4's `correlate`). Its history is not
    touched: Stage 1's decision stays the metadata rules'."""
    for rule in rules:
        found = tuple(rule.evaluate_candidate(candidate, ctx))
        if found:
            candidate = candidate.model_copy(update={"findings": candidate.findings + found})
    return candidate


def limit_known_previous(
    candidates: Sequence[Candidate], limit: int = MAX_KNOWN_PREVIOUS
) -> tuple[list[Candidate], dict[str, object]]:
    """`npm.known-malware.previous` counted once per package, for its first release in run order
    that has it, and for at most `limit` packages: the finding of any other release becomes an
    INFO note that says so. Returns the candidates and what `triage.json` records
    (`known_previous`): the limit, how many releases are counted, how many repeat a package, and
    the releases over the limit by name. (The evaluation harnesses, which take one version at a
    time, don't limit.)"""
    counted: set[str] = set()
    repeated = 0
    over: list[str] = []
    out: list[Candidate] = []
    for candidate in candidates:
        ref = candidate.change.new.ref
        if any(
            f.rule_id == KnownMalwarePrevious.id and f.severity is not Severity.INFO
            for f in candidate.findings
        ):
            if ref.name in counted:
                repeated += 1
                why = "an earlier release of the package in this run is counted for it"
            elif len(counted) >= limit:
                over.append(f"{ref.name}@{ref.version}")
                why = f"this run already counts it for {limit} other packages"
            else:
                counted.add(ref.name)
                why = None
            if why is not None:
                candidate = candidate.model_copy(
                    update={"findings": tuple(_noted(f, why) for f in candidate.findings)}
                )
        out.append(candidate)
    return out, {"limit": limit, "counted": len(counted), "repeated": repeated, "over": over}


def _noted(finding: Finding, why: str) -> Finding:
    if finding.rule_id != KnownMalwarePrevious.id or finding.severity is Severity.INFO:
        return finding
    return finding.model_copy(
        update={
            "severity": Severity.INFO,
            "weight": 0.0,
            "explanation": f"Not counted ({why}): {finding.explanation}",
        }
    )


@dataclass
class _Slot:
    lock: threading.Lock = field(default_factory=threading.Lock)
    record: DependencyRecord | None = None


def dependency_cap(window: Window) -> int:
    """The run's lookup cap: `MAX_DEPENDENCY_LOOKUPS` per started day of its window."""
    days = math.ceil((window.end - window.start) / timedelta(days=1))
    return MAX_DEPENDENCY_LOOKUPS * max(1, days)


class NpmDependencyLookup:
    """Registry records of dependencies (a `DependencyLookup`): the dependency's packument,
    fetched through the run's fetcher (so it is recorded in the stage's snapshot and a replay
    serves it), with the same request Stage 0 sends. Not kept across runs: packuments change.

    `plan` picks the names to look up: those `foreign_added_dependencies` yields, updates first
    (on an update this is the one signal Stages 2-3 can't supply; a new package's code they read
    anyway), then new packages, each in run order; then the packages `undeclared_lookups` names
    (Stage 3 found them loaded without being declared), in the same order, so they never take
    a declared name's place. Each package may claim at most `per_release` names that no earlier
    release claimed, in the order the rules list them (by package.json key), and the run at
    most `cap`. `names` says which of the plan's names this lookup answers: Stage 1's
    (`declared`), Stage 4's (`undeclared`: the declared claims are replayed, never fetched, so
    the caps are shared exactly as in one plan), or `all`. Names not planned answer `CAPPED`
    without a request. Without a plan (the evaluation predictor) nothing is capped, and names
    are fetched when first asked.

    `earlier`: Stage 1's snapshot, for Stage 4. A name Stage 1 already looked up is answered
    from Stage 1's recorded response (adopted into this run's snapshot), not asked again.

    A request that fails on the network, after the fetcher's own attempts, answers `FAILED`
    (`transient`) until `new_pass`, so the versions depending on it don't each wait out the
    back-off, and the stage retries it. Any other fetch failure (a replay miss, an oversized
    response) and a document that isn't the package's packument (not JSON, a captive portal
    page, another name) answer `FAILED` for the run, with the same text in the rule, so a
    replay of a run that failed reads the same. The rule then says it was not evaluated
    (decision 0009). Only a 404 is `MISSING`."""

    def __init__(
        self,
        fetcher: HttpFetcher,
        *,
        cap: int | None = MAX_DEPENDENCY_LOOKUPS,
        per_release: int | None = MAX_LOOKUPS_PER_RELEASE,
        names: LookupNames = "all",
        earlier: Snapshot | None = None,
    ) -> None:
        self.npm = NpmEcosystem(fetcher)
        self.cap = cap
        self.per_release = per_release
        self.names = names
        self.earlier = earlier
        self._lock = threading.Lock()
        self._parsing = threading.BoundedSemaphore(PACKUMENTS_IN_MEMORY)
        self._slots: dict[str, _Slot] = {}
        self._allowed: frozenset[str] | None = None
        self._planned = 0
        self._limited = 0  # packages with names over `per_release`
        self._undeclared = 0  # names planned from `undeclared_lookups`
        self._errors: dict[str, str] = {}  # names whose record is FAILED: why
        self._sent: set[str] = set()  # this pass's requests (RECORD mode)
        self._failed: dict[str, str] = {}  # this pass's network failures

    def plan(self, candidates: Sequence[Candidate], ctx: CorrelationContext) -> tuple[str, ...]:
        # Two passes rather than a list: `candidates` may be read from disk (`RunVersions`).
        ordered = itertools.chain(
            (c for c in candidates if c.change.previous is not None),
            (c for c in candidates if c.change.previous is None),
        )
        allowed: dict[str, None] = {}
        claimed_by: dict[str, int] = {}  # package name -> names it claimed, over all its versions
        # Packages the code loads without declaring them (`undeclared_lookups`) come after every
        # declared dependency, in the same order, so they never take a declared one's place.
        undeclared: list[tuple[tuple[str, str], tuple[str, ...]]] = []

        def claim(
            release: tuple[str, str],
            names: Iterable[str],
            wanted: dict[str, None],
            limited: set[tuple[str, str]],
        ) -> None:
            package = release[0]
            claimed = claimed_by.get(package, 0)
            for name in names:
                wanted.setdefault(name)
                if name in allowed:
                    continue
                if self.per_release is not None and claimed >= self.per_release:
                    limited.add(release)
                elif self.cap is None or len(allowed) < self.cap:
                    allowed[name] = None
                    claimed += 1
            claimed_by[package] = claimed

        declared: dict[str, None] = {}
        loaded: dict[str, None] = {}
        limited_declared: set[tuple[str, str]] = set()  # releases with names over `per_release`
        limited_loaded: set[tuple[str, str]] = set()
        for candidate in ordered:
            ref = candidate.change.new.ref
            added = foreign_added_dependencies(candidate.change, ctx.watchlist)
            claim((ref.name, ref.version), (d.target for d in added), declared, limited_declared)
            if self.names != "declared" and (loads := undeclared_lookups(candidate, ctx.watchlist)):
                undeclared.append(((ref.name, ref.version), tuple(load.name for load in loads)))
        declared_allowed = tuple(allowed)
        for release, names in undeclared:
            claim(release, names, loaded, limited_loaded)
        if self.names == "declared":
            wanted, chosen, limited = declared, declared_allowed, limited_declared
        elif self.names == "undeclared":
            # Names Stage 1 looked up too are answered from its record (`earlier`).
            wanted, limited = loaded, limited_loaded
            chosen = tuple(name for name in allowed if name in loaded)
        else:
            wanted, chosen = declared | loaded, tuple(allowed)
            limited = limited_declared | limited_loaded
        with self._lock:
            self._planned = len(wanted)
            self._undeclared = len(loaded)
            self._limited = len(limited)
            self._allowed = frozenset(chosen)
        return chosen

    def __call__(self, name: str) -> DependencyRecord:
        with self._lock:
            if self._allowed is not None and name not in self._allowed:
                return DependencyRecord(name=name, status=DependencyStatus.CAPPED)
            slot = self._slots.setdefault(name, _Slot())
        with slot.lock:
            if slot.record is None:
                slot.record = self._fetch(name)
            return slot.record

    def new_pass(self) -> None:
        """Forget the lookups that failed on the network (they are asked again) and the last
        pass's requests. Permanent failures are kept for the run."""
        with self._lock:
            for slot in self._slots.values():
                if slot.record is not None and slot.record.transient:
                    slot.record = None
            self._sent.clear()
            self._failed.clear()

    def requests(self) -> NetworkRequests:
        """Names this pass asked the registry for (in a recording run the stage's snapshot
        starts empty and each name is asked once a pass, so each went to the network), and the
        error of each that failed there."""
        with self._lock:
            return NetworkRequests(sent=len(self._sent), errors=tuple(sorted(self._failed.items())))

    def _fetch(self, name: str) -> DependencyRecord:
        fetcher = self.npm.fetcher
        known = self.earlier.entries.get(packument_key(name)) if self.earlier else None
        if known is not None:
            fetcher.adopt(packument_key(name), known)
        elif fetcher.mode is FetchMode.RECORD:
            with self._lock:
                self._sent.add(name)
        try:
            with self._parsing:  # a packument can be 256 MB, several GB once parsed
                packument = self.npm.packument(name)
                record = dependency_record(packument) if packument is not None else None
        except TransientFetchError as exc:
            return self._failed_record(name, str(exc), network=True)
        except FetchError as exc:  # a replay miss, an oversized body, a 4xx other than 404
            return self._failed_record(name, str(exc), network=False)
        except ValueError as exc:  # not JSON, or not this package's document
            return self._failed_record(name, f"malformed packument: {exc}", network=False)
        except RecursionError:  # nested deeper than the JSON parser goes: hostile, not a crash
            return self._failed_record(
                name, "malformed packument: nested too deeply", network=False
            )
        with self._lock:
            self._errors.pop(name, None)  # recovered in a retry pass
        if record is None:
            return DependencyRecord(name=name, status=DependencyStatus.MISSING)
        return record

    def _failed_record(self, name: str, error: str, *, network: bool) -> DependencyRecord:
        with self._lock:
            self._errors[name] = error[:300]
            if network:
                self._failed[name] = error[:300]
        return DependencyRecord(name=name, status=DependencyStatus.FAILED, transient=network)

    def stats(self) -> Mapping[str, object]:
        with self._lock:
            records = [s.record for s in self._slots.values() if s.record is not None]
            allowed = len(self._allowed) if self._allowed is not None else self._planned
            return {
                "cap": self.cap,
                "per_release": self.per_release,
                "names": self._planned,
                "undeclared": self._undeclared,
                "capped": max(0, self._planned - allowed),
                "releases_limited": self._limited,
                "looked_up": len(records),
                "found": sum(r.status is DependencyStatus.FOUND for r in records),
                "missing": sum(r.status is DependencyStatus.MISSING for r in records),
                "failed": sum(r.status is DependencyStatus.FAILED for r in records),
                "errors": dict(sorted(self._errors.items())),
            }


def dependency_record(packument: Packument) -> DependencyRecord:
    """Every version with a publish time, oldest first, with the accounts its manifest names
    (none for a version the registry no longer lists) and whether it is a registry placeholder
    (`DependencyVersion.placeholder`, step 4 W17: `registry_placeholder`, the test of
    `is_registry_placeholder`; or a `0.0.1-security` the registry no longer lists, whose
    publisher it can't show), and when the whole package was unpublished, if it was. A listed
    `0.0.1-security` is a placeholder only when npm's own account published it, as
    `registry_placeholder` has it: anyone can publish that version string, and one of the
    package's own is a release npm installs (ultrareview of #7, finding 9)."""
    versions = []
    for version, moment in packument.version_times.items():
        manifest = packument.versions.get(version)
        accounts: tuple[str, ...] = ()
        placeholder = version == SECURITY_HOLDER_VERSION
        if manifest is not None:
            info = publish_info(manifest, moment)
            accounts = tuple(sorted({*info.maintainers, *filter(None, [info.publisher])}))
            placeholder = registry_placeholder(version, info.publisher, manifest)
        versions.append(
            DependencyVersion(
                version=version, published_at=moment, accounts=accounts, placeholder=placeholder
            )
        )
    versions.sort(key=lambda v: (v.published_at, v.version))
    return DependencyRecord(
        name=packument.name,
        status=DependencyStatus.FOUND,
        versions=tuple(versions),
        maintainers=packument.maintainers,
        unpublished_at=packument.unpublished_at,
    )


def registry_records(snapshot: Snapshot) -> Snapshot:
    """The packument requests of a snapshot (`packument_key`'s form): what a run from before
    decision 0029 recorded of Stage 4's dependency lookups in `correlate-snapshot.json`, without
    its repository archives, so a re-score's Stage 1 can be seeded with it."""
    prefix = f"GET {REGISTRY_URL}/"
    suffix = packument_key("x").removeprefix(f"{prefix}x")  # the Accept header's part
    return Snapshot(
        entries={
            key: entry
            for key, entry in snapshot.entries.items()
            if key.startswith(prefix) and key.endswith(suffix) and "/-/" not in key
        }
    )


def run_watchlist(data: DataDir, manifest: RunManifest) -> Watchlist | None:
    """The watchlist the run's Stage 0 used (checked against its recorded SHA-256), if any."""
    if manifest.watchlist_id is None:
        return None
    return data.watchlists.load(
        manifest.ecosystem, manifest.watchlist_id, sha256=manifest.watchlist_sha256
    )


def record_links(
    data: DataDir, manifest: RunManifest, run_id: str, candidates: Iterable[Candidate]
) -> dict[str, object]:
    """Every triaged release and its account keys into the link store (step 4 W23,
    `stages/links.py`): Stage 1's part. `new_like` is set here only for a first release;
    Stage 4's campaign pass sets it for the releases it reports, from the run's packuments.
    Returns `triage.json`'s `links` counts (or the store's `error`: a store that can't be
    written loses this run's keys, never the stage)."""
    rows = [
        keys
        for c in candidates
        if (
            keys := release_keys(
                c.change, seen_at=manifest.as_of, run_id=run_id, first_release=None
            )
        )
    ]
    try:
        with LinkStore(data.links_db) as store:
            return {"releases": store.add_releases(rows), "error": None}
    except sqlite3.Error as exc:
        return {"releases": 0, "error": f"{type(exc).__name__}: {exc}"[:300]}


def run_labels(data: DataDir, manifest: RunManifest) -> LabelSet | None:
    """The newest OSV label set synced by the run's `as_of`, if any: a re-run with a later
    label set doesn't change an old run's answers."""
    labels_id = label_store(data).latest_id(NPM, not_after=manifest.as_of)
    return label_store(data).load(NPM, labels_id) if labels_id else None


def intel_info(run_dir: Path) -> dict[str, object] | None:
    """The run's `triage.json`, or None for a run whose Stage 1 had no intel (written before
    decision 0029) or whose file isn't a JSON object."""
    try:
        data = json.loads((run_dir / TRIAGE_INFO).read_bytes())
    except FileNotFoundError:
        return None
    return data if isinstance(data, dict) else None


def run_triage_stage(
    data: DataDir,
    run_id: str,
    *,
    client: httpx.Client | None = None,
    seed: Snapshot | None = None,
    mode: FetchMode = FetchMode.RECORD,
    workers: int = 8,
    funnel: FunnelMode = "shadow",
    progress: Callable[[], None] | None = None,
) -> tuple[tuple[Candidate, ...], tuple[PackageBatch, ...]]:
    """Stage 1 on a recorded run, with its intel (`progress` is called, from any thread, for each
    dependency lookup and each piece of a download): the metadata rules (`triage_run`), then the
    intel rules with the run's label set and watchlist and the dependency lookups, recorded in
    `triage-snapshot.json`. `triage.json` and the snapshot are written before `triage.jsonl`,
    so a run that has it has them. A `seed` (a re-score: the run's own earlier snapshot) serves
    what it holds as recorded; `mode` REPLAY serves only the seed (a measurement offline).
    `funnel`: the funnel's mode (enforce: Stage 2 also reads the audited gate-1 drops). Gate
    1's `young` route (step 4 W22) reads each package's first release from the packuments of
    the run's Stage 0 snapshot (`triage.recorded_first_releases`), and `triage.json` records
    how many it looked up (`young`). Gate 1's known routes (step 4 M1, decision 0042,
    `stages/known.KnownRoutes`) read the same label set, the reports of the runs of the last
    14 days and the link store's publishers; `triage.json` records what they had and took
    (`known`). The packages Stage 2 reads wide (decision 0043, `static.wide_packages`) go to
    `triage.json` too (`wide_reads`). Every triaged release and its account keys go to the link
    store (`record_links`, step 4 W23), counted in `triage.json` (`links`). The caller holds
    the lock."""
    run_dir = data.run_dir(run_id)
    manifest = RunManifest.load_json((run_dir / "manifest.json").read_bytes())
    snapshot = seed if seed is not None else Snapshot()
    fetcher = HttpFetcher(
        store=data.blobs,
        snapshot=snapshot,
        mode=mode,
        immutable_index=data.immutable_index,
        client=client,
        progress=progress,
    )
    labels = run_labels(data, manifest)
    ctx = CorrelationContext(
        as_of=manifest.as_of,
        known_bad=labels,
        watchlist=run_watchlist(data, manifest),
        dependencies=NpmDependencyLookup(
            fetcher, cap=dependency_cap(manifest.window), names="declared"
        ),
    )

    first_release = recorded_first_releases(data.blobs, run_dir)
    store: LinkStore | None = None
    store_error: str | None = None
    try:
        store = LinkStore(data.links_db)
    except sqlite3.Error as exc:  # no account route this run, never no Stage 1
        store_error = f"{type(exc).__name__}: {exc}"[:300]
    known = KnownRoutes(
        manifest.as_of,
        labels=labels,
        reported=reported_packages(run_dir.parent, run_id, manifest),
        accounts=(
            (lambda account: store.publisher_packages(account, manifest.as_of))
            if store is not None
            else None
        ),
    )

    def step(candidates: Sequence[Candidate]) -> Sequence[Candidate]:
        out, info = intel(candidates, ctx, INTEL_RULES, workers=workers, progress=progress)
        info["young"] = first_release.stats() if first_release is not None else None
        wide = wide_packages(out, first_release, known.condition)  # its lookups are in `known`
        info["known"] = {**known.stats(), "store_error": store_error}
        info[WIDE_INFO[1]] = {"max_bytes": WIDE_STREAM_MAX, "packages": wide}
        info["links"] = record_links(data, manifest, run_id, out)
        atomic_write(run_dir / TRIAGE_INFO, json.dumps(info, indent=2).encode())
        snapshot.save(run_dir / TRIAGE_SNAPSHOT)
        return out

    try:
        return triage_run(
            run_dir,
            RuleContext(as_of=manifest.as_of),
            intel=step,
            salt=data.audit_salt(),
            mode=funnel,
            first_release=first_release,
            known=known,
        )
    finally:
        fetcher.close()
        if store is not None:
            store.close()
