"""Stage 1: metadata triage.

Runs the metadata rules on every change from Stage 0 and decides which ones go on to the
tarball stages. A change is forwarded, in this order of reasons, if:

1. any finding is at least `threshold` severity (it is *flagged*: Stage 1 alone would report it);
2. the package is watched (popular enough to always look at; roadmap decision 3);
3. it is a new package (no previous version: small, and no base tarball to fetch);
4. it has an install hook, so Stage 3 can compare the files the hook runs with the previous
   version's (`npm.install-script-changed`): a hook can stay word for word the same while the
   file it runs changes. 2.2% of updates on the first VM day, 1,440 of them not forwarded
   before;
5. its declared unpacked size grew by at least `MIN_GROWTH_BYTES`, or a size is unknown;
6. it is a small update: at most `SMALL_UPDATE_BYTES` declared (2026-11-08). Payloads in small
   packages don't grow them by 64 KiB (`@atedone/workspace-context` added its shell start-up
   persistence in 2.3 KiB), and reading every small update costs little: ~16k versions and
   ~0.15 GB of tarballs a day (`docs/proposals/prefreeze-recall.md`);
7. it is an update of a *young* package (step 4 W22, owner question 5, default on): the
   package's first release was published at most `YOUNG_DAYS` before this one (`young_age`).
   Gate 1 dropped 173 of the DataDog misses, 169 of them updates with no hook, and 75 of the
   173 were releases of packages at most 7 days old; live, such updates are ~14% of gate 1's
   drops (~5,400 reads a day). When the package was first released is the registry's `time`
   record, so it needs the packument Stage 0 fetched: `triage_run` gets it as `first_release`
   (`RecordedFirstReleases`, from the run's `snapshot.json`; no network). Without one the route
   is off;
8. it is an update of a package something already known speaks against (step 4 M1, decision
   0042, `stages/known.KnownRoutes`, the `known` lookup): OSV has a record for the package
   (`labelled package`), its scoped name is kin to a labelled one's (`near a labelled name`),
   its publisher published a labelled package (`labelled account`), or Kitsunox reported a
   release of it in the last 14 days (`reported package`). Without the lookup the route is off.

Reasons 3 to 8 route code to Stage 2 that has no metadata signal (the "hybrid" policy chosen
on 2026-10-27; numbers in `docs/stages/static.md`). The decision and its reason are recorded on
the candidate, so per-stage metrics can be computed.

`triage()` is a pure function of the change, `as_of` and the `first_release` and `known`
lookups. Since
step 3 (W4, decision 0029) `triage_run` also runs Stage 1's intel after it when given one
(`stages/intel.py`: known malware, provenance and the dependency rules, with the label set,
the watchlist and registry lookups), so Stage 1 as a whole is no longer a pure function of
`changes.jsonl` and `as_of`.
Since W5 (decision 0030) the forward decision is gate 1's (`gated`, `stages/funnel.gate1`): a
signal from the metadata or intel findings, the routes above, an incomplete intel lookup, or a
batch sibling; `flagged` stays the metadata rules'. In shadow mode it drops nothing the routes
didn't already leave out. In enforce mode (W9) Stage 2 also reads the gate-1 drops an audit draw
carries on (`batch_audited`), so their losses can be measured.

Forwarded work is handed to Stage 2 as `PackageBatch`es: one per package per run, holding every
version of that package in the run (also the unflagged ones: they are cheap once the package is
being looked at anyway). See `PackageBatch` for why the batch is not reduced to its newest
version.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Sequence
from compression import zstd
from datetime import datetime, timedelta
from pathlib import Path
from typing import Final

from kitsunox.core.models import (
    Candidate,
    Change,
    PackageBatch,
    Severity,
    StageDecision,
    VersionSnapshot,
)
from kitsunox.core.rules import Rule, RuleContext, run_rules
from kitsunox.core.scoring import SEVERITY_ORDER as SEVERITY_ORDER
from kitsunox.core.scoring import at_least as at_least
from kitsunox.ecosystems.npm.packument import Packument
from kitsunox.ecosystems.npm.registry import packument_key
from kitsunox.ecosystems.npm.rules.metadata import RULES as NPM_RULES
from kitsunox.ecosystems.npm.rules.metadata import has_install_hook
from kitsunox.stages.funnel import (
    TEST_SALT,
    YOUNG_REASON,
    FunnelMode,
    batch_sibling,
    gate1,
    recorded,
)
from kitsunox.stages.ingest import changes_file, read_changes, write_jsonl
from kitsunox.util.http import BlobStore, FetchError, Snapshot

STAGE_ID: Final = "triage"
DEFAULT_THRESHOLD: Final = Severity.MEDIUM
# Payloads are added code: 71% of malicious updates (DataDog, first releases) grew by at least
# 64 KiB of declared unpacked size, against 8% of benign ones (2026-10-27).
MIN_GROWTH_BYTES: Final = 64 * 1024
# Updates this small (declared unpacked size) are read whatever they changed (reason 6).
SMALL_UPDATE_BYTES: Final = 64 * 1024
SMALL_UPDATE: Final = "small update"
BATCH_SIBLING: Final = "batch sibling"  # the reason of a version read only as a batch sibling
RULES_BY_ECOSYSTEM: Final[dict[str, Sequence[Rule]]] = {"npm": NPM_RULES}
# Reason 7 (step 4 W22): an update of a package first released at most this long before it.
YOUNG_DAYS: Final = 7
# Package name -> when its first version was published (`Packument.first_release`), None when
# unknown. Stage 1 asks only for updates no other reason routes and whose previous release is
# itself at most `YOUNG_DAYS` older (`young_age`).
FirstRelease = Callable[[str], datetime | None]
# Reason 8 (step 4 M1, decision 0042): why an update no other reason routes should still be
# read, from what is already known about its package (`stages/known.KnownRoutes`), or None.
KnownRoute = Callable[[Change], str | None]


def triage(
    change: Change,
    ctx: RuleContext,
    *,
    threshold: Severity = DEFAULT_THRESHOLD,
    forward_watched: bool = True,
    route_code: bool = True,
    first_release: FirstRelease | None = None,
    known: KnownRoute | None = None,
) -> Candidate:
    """`route_code=False` turns off reasons 3 to 8 (Stage 1 measured on its own);
    `first_release`: reason 7's lookup (None: reason 7 is off); `known`: reason 8's."""
    findings = run_rules(RULES_BY_ECOSYSTEM[change.new.ref.ecosystem], change, ctx)
    flagged = sorted({f.rule_id for f in findings if at_least(f.severity, threshold)})
    watched = bool(change.popularity and change.popularity.watched)
    if flagged:
        reason: str | None = f"rules: {', '.join(flagged)}"
    elif watched and forward_watched:
        reason = "watched package"
    else:
        reason = code_route(change, first_release, known) if route_code else None
    decision = StageDecision(
        stage=STAGE_ID,
        forwarded=reason is not None,
        reason=reason or "no signal",
        flagged=bool(flagged),
    )
    return Candidate(change=change, findings=findings, history=(decision,))


def code_route(
    change: Change, first_release: FirstRelease | None = None, known: KnownRoute | None = None
) -> str | None:
    """Why a change with no metadata signal should still have its code read, if it should.
    Reason 7 (`young_age`) needs `first_release`, and reason 8, last, `known`."""
    if change.previous is None:
        return "new package"
    if has_install_hook(change.new.manifest):
        return "install hook"
    new, old = _unpacked_size(change.new), _unpacked_size(change.previous)
    if new is None or old is None:
        return "unpacked size unknown"
    if new - old >= MIN_GROWTH_BYTES:
        return f"unpacked size grew by {new - old} bytes"
    if new <= SMALL_UPDATE_BYTES:
        return SMALL_UPDATE
    age = young_age(change, first_release)
    if age is not None:
        return f"{YOUNG_REASON}: first release {_days(age)} before"
    return known(change) if known is not None else None


def young_age(change: Change, first_release: FirstRelease | None) -> timedelta | None:
    """How long before this update its package's first version was published, when that is at
    most `YOUNG_DAYS` (inclusive); None otherwise: a new package (reason 3), no lookup, a
    release or first release with no time. The previous release is an earlier publish (Stage
    0's diff base), so the first release is no later than it: an update whose previous release
    is already older than `YOUNG_DAYS` is not young, and its packument is never looked up."""
    if change.previous is None or first_release is None:
        return None
    published = change.new.publish.published_at
    if published is None:
        return None
    window = timedelta(days=YOUNG_DAYS)
    before = change.previous.publish.published_at
    if before is not None and published - before > window:
        return None
    first = first_release(change.new.ref.name)
    if first is None or first > published:
        return None
    age = published - first
    return age if age <= window else None


def _days(age: timedelta) -> str:
    return f"{age.total_seconds() / 86_400:.1f} days"


class RecordedFirstReleases:
    """Reason 7's `FirstRelease` for a recorded run: each package's first release from the
    packument Stage 0 fetched for it (`snapshot`: the run's `snapshot.json`; the bodies in
    `store`). It reads the disk only, never the network, so a re-score decides as the tick did
    while the packuments are kept (decision 0023: 3 days). A package with no packument recorded
    (gone: a 404), or whose body is gone or unreadable, is unknown (None): it is not routed by
    this reason, and `stats` counts it. One answer per name, kept for the run."""

    def __init__(self, store: BlobStore, snapshot: Snapshot) -> None:
        self.store = store
        self.snapshot = snapshot
        self.known: dict[str, datetime | None] = {}
        self.unknown: dict[str, str] = {}

    def __call__(self, name: str) -> datetime | None:
        if name not in self.known:
            self.known[name] = self._first(name)
        return self.known[name]

    def _first(self, name: str) -> datetime | None:
        entry = self.snapshot.entries.get(packument_key(name))
        if entry is None or entry.status != 200:
            self.unknown[name] = "not recorded"
            return None
        try:
            packument = Packument(json.loads(self.store.get(entry.sha256)), expected_name=name)
        except FileNotFoundError:
            self.unknown[name] = "body not stored"
            return None
        except (FetchError, ValueError, zstd.ZstdError) as exc:
            self.unknown[name] = type(exc).__name__
            return None
        first = packument.first_release()
        if first is None:
            self.unknown[name] = "no time"
        return first

    def stats(self) -> dict[str, object]:
        """What `triage.json` records: packages looked up, and the unknown ones by reason."""
        reasons: dict[str, int] = {}
        for reason in self.unknown.values():
            reasons[reason] = reasons.get(reason, 0) + 1
        return {"looked_up": len(self.known), "unknown": dict(sorted(reasons.items()))}


def recorded_first_releases(store: BlobStore, run_dir: Path) -> RecordedFirstReleases | None:
    """`RecordedFirstReleases` over the run's Stage 0 snapshot; None for a run without one."""
    path = run_dir / "snapshot.json"
    if not path.exists():
        return None
    return RecordedFirstReleases(store, Snapshot.load(path))


def _unpacked_size(snapshot: VersionSnapshot) -> int | None:
    return snapshot.artifact.unpacked_size if snapshot.artifact else None


def batch_forwarded(
    candidates: Sequence[Candidate], keep: Callable[[PackageBatch], bool] | None = None
) -> tuple[PackageBatch, ...]:
    """Group candidates by package; keep packages with at least one forwarded version (`keep`:
    another test). Versions are ordered by publish time (then version string); the base is the
    earliest version's previous version, so nothing published since the last batch is
    skipped."""
    by_package: dict[tuple[str, str], list[Candidate]] = {}
    for candidate in candidates:
        ref = candidate.change.new.ref
        by_package.setdefault((ref.ecosystem, ref.name), []).append(candidate)
    batches = []
    for (ecosystem, name), group in sorted(by_package.items()):
        group.sort(key=_publish_order)
        batch = PackageBatch(
            ecosystem=ecosystem, name=name, base=group[0].change.previous, versions=tuple(group)
        )
        if batch.forwarded if keep is None else keep(batch):
            batches.append(batch)
    return tuple(batches)


def batch_audited(candidates: Sequence[Candidate]) -> tuple[PackageBatch, ...]:
    """Enforce mode's other Stage 2 input (decision 0030): the gate-1 drops an audit draw
    carries on (`StageDecision.audit` set), as batches of their own, one per package, each
    version diffed against its own previous release as usual (Stage 2 fetches it). A package
    with a passing version has none: its other versions are batch siblings."""
    audited = [
        c for c in candidates if not c.history[-1].forwarded and c.history[-1].audit is not None
    ]
    return batch_forwarded(audited, keep=lambda _: True)


def _publish_order(candidate: Candidate) -> tuple[str, str]:
    published = candidate.change.new.publish.published_at
    return (published.isoformat() if published else "", candidate.change.new.ref.version)


# A step run over every triaged candidate before anything is written (`stages/intel.py`:
# rules that read outside data and the network). It returns the candidates, in order.
IntelStep = Callable[[Sequence[Candidate]], Sequence[Candidate]]


def triage_run(
    run_dir: Path,
    ctx: RuleContext,
    *,
    intel: IntelStep | None = None,
    salt: bytes = TEST_SALT,
    mode: FunnelMode = "shadow",
    first_release: FirstRelease | None = None,
    known: KnownRoute | None = None,
) -> tuple[tuple[Candidate, ...], tuple[PackageBatch, ...]]:
    """Triage every change of a recorded run (`first_release`: reason 7's lookup; `known`:
    reason 8's). Writes
    `triage.jsonl` (one Candidate per change, in the run's change order) and `batches.jsonl`
    (the forwarded PackageBatches, by package).
    `ctx.as_of` should be the run's `as_of`. `intel` (Stage 1's intel, decision 0029) adds its
    findings to the triaged candidates first. Then gate 1 (`gated`, decision 0030) decides
    what Stage 2 reads, over the metadata and intel findings together; `salt` is the audit
    draw's (`DataDir.audit_salt`). In enforce `mode` the gate-1 drops an audit draw carries on
    are batches too (`batch_audited`), in package order with the others."""
    candidates = tuple(
        triage(c, ctx, first_release=first_release, known=known)
        for c in read_changes(changes_file(run_dir))
    )
    if intel is not None:
        candidates = tuple(intel(candidates))
    candidates = gated(candidates, salt)
    batches = batch_forwarded(candidates)
    if mode == "enforce":
        batches = tuple(
            sorted((*batches, *batch_audited(candidates)), key=lambda b: (b.ecosystem, b.name))
        )
    write_jsonl(run_dir / "triage.jsonl", candidates)
    write_jsonl(run_dir / "batches.jsonl", batches)
    return candidates, batches


def gated(candidates: Sequence[Candidate], salt: bytes = TEST_SALT) -> tuple[Candidate, ...]:
    """Gate 1 (`funnel.gate1`) on triaged candidates, in order: Stage 1's decision becomes the
    gate's (`forwarded` = passed, its code, the score, an audit draw's rate on a drop; its
    `flagged` stays the metadata rules'). A version that passes on more than the route Stage 1
    recorded (a signal from its intel or its LOW findings' score, or an incomplete lookup) says
    so in its reason. Then every other version of a package with a passing version is a batch
    sibling (`funnel.batch_sibling`, reason `BATCH_SIBLING`): Stage 2 reads it with its batch."""
    decided = []
    for candidate in candidates:
        *earlier, decision = candidate.history
        gate = gate1(candidate)
        if gate.passed and not decision.forwarded:
            detail = f": {gate.detail}" if gate.detail else ""
            decision = decision.model_copy(update={"reason": f"{gate.code}{detail}"})
        decision = recorded(decision, gate, candidate, salt)
        decided.append(candidate.model_copy(update={"history": (*earlier, decision)}))
    passing = {_package(c) for c in decided if c.history[-1].forwarded}
    sibling = batch_sibling()
    out = []
    for candidate in decided:
        *earlier, decision = candidate.history
        if not decision.forwarded and _package(candidate) in passing:
            decision = decision.model_copy(
                update={
                    "forwarded": True,
                    "reason": BATCH_SIBLING,
                    "code": sibling.encode(),
                    "audit": None,
                }
            )
            candidate = candidate.model_copy(update={"history": (*earlier, decision)})
        out.append(candidate)
    return tuple(out)


def _package(candidate: Candidate) -> tuple[str, str]:
    ref = candidate.change.new.ref
    return (ref.ecosystem, ref.name)
