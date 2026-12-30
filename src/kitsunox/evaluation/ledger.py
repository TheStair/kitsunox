"""The per-version decision ledger: what each stage decided about every version of a run.

Live evaluation (`evaluation/live.py`, Phase 9) joins labels that arrive days later (OSV `MAL-`
records, npm takedowns, reviewer verdicts) with the decisions the pipeline made *at the time*.
Run outputs are large (a 405k-version run's `correlate.jsonl` is ~3 GB, with every manifest),
so each finished run is boiled down once to a compact ledger that is kept for good:

- `<live>/ledger/<run_id>.jsonl.zst`: the run as the tick scored it. For a re-scored run that
  is `before-rescore/` (`collect.rescore_run`), never the re-score.
- `<live>/ledger/<run_id>.rescored.jsonl.zst`: the current outputs of a re-scored run, used
  only for a secondary recall figure. Rewritten when the run is re-scored again.

The first line is a `LedgerHeader` (the run, which rule versions scored it, and the SHA-256 of
every input file); then one `LedgerRow` per triaged version, in Stage 4's order (`population`:
before the funnel every triaged version entered Stage 4, and in enforce mode `correlate.jsonl`
still keeps one line per triaged version). Rows leave out fields at their defaults, so a quiet
version is ~150 bytes before compression.

Since step 3's funnel (decision 0030, W6) a row also says how the funnel treated the version:
the gate that drops it (`exit`, `exit_code`, `stratum`), how enforce mode would let it into
Stage 4 (`entered`), the audit draw (`audit_pi`, `audit_selected`), how enforce mode would reach
its report (`via`) and the repository comparison (`compare`, `would_compare`); the header
carries the gates' fingerprint and what enforce mode would have cost the run (`FunnelCost`). A
ledger written before the funnel has none of these: every version entered Stage 4, which was
true.

Everything is read one line at a time (`correlate.jsonl` is never loaded whole), and the
ledger is a pure function of the run's files: the same files give the same bytes. Package
text in a row (names, versions, publishers) is untrusted, as everywhere.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from collections.abc import Callable, Iterator, Mapping
from compression import zstd
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Final, Literal, cast, get_args

from pydantic import Field

from kitsunox import __version__
from kitsunox.core.models import (
    Candidate,
    Entered,
    Persisted,
    Record,
    Severity,
    StageDecision,
    VersionSnapshot,
    Via,
)
from kitsunox.core.rules import rules_fingerprint
from kitsunox.core.run import (
    CAPTURE_LARGE_SNAPSHOT,
    CAPTURE_SNAPSHOT,
    RESCORE_INFO,
    RESCORE_ORIGINALS,
    STATIC_SNAPSHOT,
    RunManifest,
)
from kitsunox.ecosystems.npm.packument import is_registry_placeholder
from kitsunox.ecosystems.npm.rules.correlate import INTEL_RULES
from kitsunox.ecosystems.npm.rules.metadata import INSTALL_HOOKS, scripts
from kitsunox.lang.javascript import EXTRACTOR
from kitsunox.rules.static import RULES as STATIC_RULES
from kitsunox.stages.code import CODE_RULES
from kitsunox.stages.correlate import STAGE_VERSION
from kitsunox.stages.funnel import (
    AUDIT_RATES,
    Gate,
    GateDecision,
    route_code,
    stage4_exit,
)
from kitsunox.stages.review import CORRELATION_RULES
from kitsunox.stages.static import ARTIFACT_RULES_BY_ECOSYSTEM, FILE_DEMOTION, TEXT_READING
from kitsunox.stages.triage import RULES_BY_ECOSYSTEM
from kitsunox.util.files import atomic_write
from kitsunox.util.hashing import sha256_hex

LIVE_DIR: Final = Path("eval") / "live"  # under the data directory
LEDGER_DIR: Final = "ledger"
CORRELATE_INFO: Final = "correlate.json"
REPORT_JSON: Final = Path("report") / "report.json"
REPORT_INDEX: Final = Path("report") / "index.md"
ZSTD_LEVEL: Final = 10
# A run left unfinished this long after its as_of will not be finished by `collect`
# (`collect.READ_CATCH_UP`): its versions are an operational loss. One it gave up earlier is marked
# (`core.run.GIVEN_UP`).
UNFINISHED_AFTER: Final = timedelta(days=6)
SCORE: Final = re.compile(r"score (-?\d+(?:\.\d+)?)")

Variant = Literal["tick", "rescored"]
# Stage 1's forward route, from gate 1's code (`stages/funnel.py`) or the decision reason
# (`stages/triage.py`).
Route = Literal[
    "rules",
    "watched",
    "new",
    "hook",
    "grown",
    "size-unknown",
    "small",
    "young",
    "labelled",
    "labelled-name",
    "labelled-account",
    "reported",
    "none",
    "other",
]
# Stages 2 and 3: never read, read without files (size cap, fetch error), read and clear,
# read and flagged.
Read = Literal["unread", "no-files", "clear", "flagged"]
# Where the funnel stops a version: the gate that drops it, or `no-files` (it exited at gate 2
# without files: an operational loss, not a gate's).
Exit = Literal["g1", "g2", "g3", "no-files"]
# What a ledger's rows are: `triaged`, every triaged version (since W6); `stage4`, written
# before the field: every version that entered Stage 4, which before the funnel was the same.
Population = Literal["stage4", "triaged"]

PLACEHOLDER: Final[dict[str, Callable[[VersionSnapshot], bool]]] = {"npm": is_registry_placeholder}


def _npm_hook(snapshot: VersionSnapshot) -> bool:
    return any(hook in INSTALL_HOOKS for hook in scripts(snapshot.manifest))


INSTALL_HOOK: Final[dict[str, Callable[[VersionSnapshot], bool]]] = {"npm": _npm_hook}


class FunnelCost(Record):
    """What enforce mode would have done with one run (decision 0030), counted from the gates'
    codes on every version, beside what the tick did. Enforce mode's Stage 2 reads gate 1's
    passes (batch siblings too) and the gate-1 drops an audit draws; Stage 3 analyses what
    Stage 2 read with files and gate 2 passed or an audit drew (a drawn gate-1 drop the tick
    never read in Stage 2 is counted: gate 2 never saw it); Stage 4 works on the versions with an
    `entered` other than `audit`, plus the audits."""

    triaged: int
    stage2: int = Field(description="Enforce: versions Stage 2 would read.")
    stage3: int = Field(description="Enforce: versions Stage 3 would analyse.")
    stage4: int = Field(description="Enforce: Stage 4's work set, audits left out.")
    audits: int = Field(description="Enforce: versions an audit draw carries into Stage 4.")
    would_compare: int = Field(description="Enforce: repository comparisons it would try.")
    read2: int = Field(description="The tick: versions Stage 2 read.")
    read3: int = Field(description="The tick: versions Stage 3 read with files.")
    compared: int = Field(
        description="The tick: repository comparisons tried (`compare` other than `over-budget`)."
    )


class LedgerHeader(Persisted):
    """One run's ledger: which run, which rules scored it, and the inputs it was read from."""

    run_id: str
    ecosystem: str
    variant: Variant
    as_of: datetime
    window_start: datetime
    window_end: datetime
    stage0_tool: str = Field(description="`tool_version` in the run's manifest (Stage 0).")
    stage4_version: int | None = Field(description="`stage_version` in `correlate.json`.")
    stage4_rules: str | None = Field(
        description="`rules` in `correlate.json`: the fingerprint of Stage 4's rule set."
    )
    report_score: float | None
    known_bad: str | None = Field(
        description="Label set the known-malware rules used (Stage 1's since decision 0029)."
    )
    watchlist: str | None
    pipeline: dict[str, str] | None = Field(
        default=None,
        description="Rule-set fingerprints of every stage and the tool version, recorded only "
        "when the ledger was written by the process that ran the stages (`collect`); None "
        "for a backfill, which can't know them.",
    )
    rescored_at: str | None = None
    inputs: dict[str, str] = Field(description="File -> SHA-256 of what was read.")
    versions: int
    reported: int
    written_by: str = Field(description="Kitsunox version that wrote the ledger.")
    population: Population = Field(
        default="stage4",
        description="What the rows are: `triaged` (every triaged version; every ledger written "
        "since W6), or `stage4` (an older ledger: the versions that entered Stage 4, which "
        "were every triaged version then).",
    )
    gates: dict[str, object] | None = Field(
        default=None,
        description="The gates' fingerprint from `correlate.json` (`funnel.gates`: the bar, "
        "the definitions' version, the audit rates, the salt's SHA-256, the mode); None for a "
        "run from before the funnel.",
    )
    funnel_cost: FunnelCost | None = Field(
        default=None, description="What enforce mode would have cost the run (None: no funnel)."
    )

    @property
    def mode(self) -> str | None:
        """The funnel's mode (`shadow`, `enforce`); None for a run from before the funnel."""
        mode = (self.gates or {}).get("mode")
        return mode if isinstance(mode, str) else None


class LedgerRow(Record):
    """What the pipeline decided about one version. Defaults are left out on disk."""

    name: str
    version: str
    published_at: datetime | None = None
    publisher: str | None = None
    previous: str | None = Field(default=None, description="None: a new package (shape B).")
    watched: bool = False
    placeholder: bool = Field(default=False, description="The registry's own stand-in.")
    hook: bool = Field(default=False, description="Declares an install hook.")
    declared_size: int | None = Field(default=None, description="Declared unpacked size.")
    s1: Route = "none"
    s1_forwarded: bool = Field(
        default=False, description="Stage 1 routed it to Stage 2 (a batch sibling is not)."
    )
    s2: Read = "unread"
    s3: Read = "unread"
    score: float = 0.0
    forwarded: bool = Field(default=False, description="Stage 4's decision: report it.")
    rank: int | None = Field(default=None, description="Rank in the run's report.")
    rules: tuple[str, ...] = Field(
        default=(), description="`rule_id@version:severity` of every finding above INFO."
    )
    tarball: str | None = Field(default=None, description="SHA-256 of the captured tarball.")
    tarball_size: int | None = None
    base_tarball: str | None = Field(default=None, description="The diff base's, if captured.")
    base_tarball_size: int | None = None
    exit: Exit | None = Field(
        default=None,
        description="Where the funnel stops it: the first gate that drops it, or `no-files`. "
        "Set even when something else carries it into Stage 4 (`entered` says what); None "
        "when it passed every gate, and on a ledger from before the funnel.",
    )
    exit_code: str | None = Field(default=None, description="That gate's code (`no-signal`).")
    stratum: str | None = Field(default=None, description="That code's stratum (`low`).")
    entered: Entered | None = Field(
        default=None, description="How enforce mode lets it into Stage 4; None: it doesn't."
    )
    batch_sibling: bool = Field(
        default=False, description="Read only as a sibling in a forwarded package's batch."
    )
    install_unchanged: bool = Field(
        default=False,
        description="Gate 2 passed it on install code equal to the previous release's "
        "(`install-code:unchanged`, owner option A's measure).",
    )
    audit_pi: float | None = Field(
        default=None,
        description="The chance enforce mode's audit carries it past every gate that drops it "
        "(the smallest rate of its drops, at the run's `AUDIT_RATES`); None: no drop.",
    )
    audit_selected: bool = Field(
        default=False,
        description="Its draw falls below every drop's rate and it has no exit: an audit "
        "carries it into Stage 4.",
    )
    via: Via | None = Field(
        default=None, description="A report's: how enforce mode would reach it."
    )
    compare: str | None = Field(
        default=None, description="The repository comparison's outcome (`ok`, `none:...`)."
    )
    would_compare: bool = Field(
        default=False, description="Enforce mode would compare it with its repository."
    )
    score_pre: float | None = Field(
        default=None, description="The score the last gate before Stage 4 saw."
    )

    @property
    def key(self) -> tuple[str, str]:
        return (self.name, self.version)

    @property
    def new_package(self) -> bool:
        return self.previous is None

    @property
    def reported(self) -> bool:
        return self.rank is not None

    @property
    def rule_ids(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys(r.split("@", 1)[0] for r in self.rules))

    @property
    def legacy(self) -> bool:
        """Written before the funnel (no gate ever stopped or let in the version)."""
        return self.exit is None and self.entered is None


@dataclass(frozen=True, slots=True)
class Ledger:
    path: Path
    header: LedgerHeader
    sha256: str

    def rows(self) -> Iterator[LedgerRow]:
        _, rows = read_ledger(self.path)
        yield from rows


def ledger_dir(live: Path) -> Path:
    return live / LEDGER_DIR


def ledger_path(live: Path, run_id: str, variant: Variant = "tick") -> Path:
    suffix = "" if variant == "tick" else f".{variant}"
    return ledger_dir(live) / f"{run_id}{suffix}.jsonl.zst"


def pipeline_fingerprints() -> dict[str, str]:
    """The rule-set fingerprint of each stage in the running code, and its version. Only
    meaningful when recorded by the process that ran the stages."""
    return {
        "tool": __version__,
        # Stage 1's metadata rules and, since decision 0029, its intel rules.
        "stage1": rules_fingerprint([*RULES_BY_ECOSYSTEM["npm"], *INTEL_RULES]),
        # Stage 2's rules, how it reads text (step 4 W3) and how it lowers a match in a file
        # that doesn't run (W4).
        "stage2": rules_fingerprint(
            [*STATIC_RULES, *ARTIFACT_RULES_BY_ECOSYSTEM["npm"], TEXT_READING, FILE_DEMOTION]
        ),
        # Stage 3's rules and its extractor (step 4 W5).
        "stage3": rules_fingerprint([*CODE_RULES, EXTRACTOR]),
        "stage4": rules_fingerprint(CORRELATION_RULES),
        "stage4_version": str(STAGE_VERSION),
    }


def outputs_dir(run_dir: Path, variant: Variant) -> Path:
    """Where a variant's Stage 1-4 outputs and report live."""
    originals = run_dir / RESCORE_ORIGINALS
    return originals if variant == "tick" and originals.is_dir() else run_dir


def finished(run_dir: Path, variant: Variant = "tick") -> bool:
    """Stage 4 and the report are complete (`index.md` is written last), so the ledger can be
    written. A `rescored` variant exists only for a re-scored run."""
    if variant == "rescored" and not (run_dir / RESCORE_INFO).exists():
        return False
    out = outputs_dir(run_dir, variant)
    return (
        all(
            (out / name).exists()
            for name in ("correlate.jsonl", CORRELATE_INFO, REPORT_JSON, REPORT_INDEX)
        )
        and (run_dir / "manifest.json").exists()
    )


def stage1_route(reason: str, code: str | None = None, flagged: bool | None = None) -> Route:
    """Stage 1's route. `rules` means Stage 1's own rules flagged it (`flagged`, the decision's
    `is_flagged()`; without it, a `rules:` reason); else the route its reason names; else, from
    gate 1's code: a batch sibling or a drop routed nothing itself (`none`), and a version
    passed only on a signal of the intel rules or of LOW findings' score, or because a lookup
    failed, is `other`."""
    if flagged or (flagged is None and reason.startswith("rules: ")):
        return "rules"
    route = route_code(reason)
    if route is not None:
        return cast(Route, route)
    if code is not None:
        gate = GateDecision.parse(code)
        if gate.gate == "g1":
            if not gate.passed or gate.code == "batch-sibling":
                return "none"
            return cast(Route, gate.code) if gate.code in get_args(Route) else "other"
    if reason == "no signal":
        return "none"
    return "other"


def _read(candidate: Candidate, stage: str) -> Read:
    decisions = [d for d in candidate.history if d.stage == stage]
    if not decisions:
        return "unread"
    last = decisions[-1]
    if last.reason.startswith("files unavailable"):
        return "no-files"
    return "flagged" if last.is_flagged() else "clear"


Rates = Mapping[tuple[Gate, str], float]


def _coded(candidate: Candidate) -> list[tuple[StageDecision, GateDecision]]:
    """Stages 1-3's decisions with their gate's code, in order (Stage 4's code says only how it
    entered, or repeats the stopping gate's)."""
    return [
        (decision, GateDecision.parse(decision.code))
        for decision in candidate.history
        if decision.code is not None and decision.stage != "correlate"
    ]


def _audit_pi(coded: list[tuple[StageDecision, GateDecision]], rates: Rates) -> float | None:
    """The chance enforce mode's audit carries the version past every gate that drops it: the
    draw is the same at every gate, so it is the smallest of their rates."""
    pis = [
        rates.get((gate.gate, gate.audit_stratum or ""), 0.0)
        for _, gate in coded
        if gate.verb == "drop"
    ]
    return min(pis) if pis else None


def ledger_row(
    candidate: Candidate,
    ranks: Mapping[tuple[str, str], int],
    tarballs: Mapping[str, tuple[str, int]],
    rates: Rates = AUDIT_RATES,
) -> LedgerRow:
    """One version's row. `rates`: the audit rates the run's gates used (`correlate.json`)."""
    change = candidate.change
    new, previous = change.new, change.previous
    ecosystem = new.ref.ecosystem
    triage = next((d for d in candidate.history if d.stage == "triage"), None)
    correlate = [d for d in candidate.history if d.stage == "correlate"]
    decision = correlate[-1] if correlate else None
    match = SCORE.search(decision.reason) if decision else None
    tarball = tarballs.get(new.artifact.url) if new.artifact else None
    base = tarballs.get(previous.artifact.url) if previous and previous.artifact else None
    is_placeholder = PLACEHOLDER.get(ecosystem)
    has_hook = INSTALL_HOOK.get(ecosystem)
    rules = sorted(
        {
            f"{f.rule_id}@{f.rule_version}:{f.severity.value}"
            for f in candidate.findings
            if f.severity != Severity.INFO
        }
    )
    coded = _coded(candidate)
    stop = next((gate for _, gate in coded if not gate.passed), None)
    drops = [d for d, gate in coded if gate.verb == "drop"]
    sibling = any(g.gate == "g1" and g.code == "batch-sibling" for _, g in coded)
    unchanged = any(g.gate == "g2" and g.stratum == "unchanged" for _, g in coded)
    before = [d.score for d in candidate.history if d.stage != "correlate" and d.score is not None]
    if decision is not None and decision.score is not None:
        score = decision.score
    else:
        score = float(match.group(1)) if match else 0.0
    return LedgerRow(
        name=new.ref.name,
        version=new.ref.version,
        published_at=new.publish.published_at,
        publisher=new.publish.publisher,
        previous=previous.ref.version if previous else None,
        watched=bool(change.popularity and change.popularity.watched),
        placeholder=bool(is_placeholder and is_placeholder(new)),
        hook=bool(has_hook and has_hook(new)),
        declared_size=new.artifact.unpacked_size if new.artifact else None,
        s1=stage1_route(triage.reason, triage.code, triage.is_flagged()) if triage else "other",
        s1_forwarded=bool(triage and triage.forwarded and not sibling),
        s2=_read(candidate, "static"),
        s3=_read(candidate, "ast"),
        score=score,
        forwarded=bool(decision and decision.forwarded),
        rank=ranks.get((new.ref.name, new.ref.version)),
        rules=tuple(rules),
        tarball=tarball[0] if tarball else None,
        tarball_size=tarball[1] if tarball else None,
        base_tarball=base[0] if base else None,
        base_tarball_size=base[1] if base else None,
        exit=_exit(stop),
        exit_code=stop.code if stop else None,
        stratum=stop.stratum if stop else None,
        entered=decision.entered if decision else None,
        batch_sibling=sibling,
        install_unchanged=unchanged,
        audit_pi=_audit_pi(coded, rates),
        audit_selected=bool(drops) and stage4_exit(candidate) is None,
        via=decision.via if decision else None,
        compare=decision.compare if decision else None,
        would_compare=bool(decision and decision.would_compare),
        score_pre=before[-1] if before else None,
    )


def _exit(stop: GateDecision | None) -> Exit | None:
    if stop is None:
        return None
    return "no-files" if stop.verb == "exit" else cast(Exit, stop.gate)


class _Cost:
    """`FunnelCost`, counted one version at a time."""

    def __init__(self) -> None:
        self.counts: Counter[str] = Counter()

    def add(self, candidate: Candidate, row: LedgerRow) -> None:
        coded = _coded(candidate)
        g1 = next(((d, g) for d, g in coded if g.gate == "g1"), None)
        g2 = next(((d, g) for d, g in coded if g.gate == "g2"), None)
        reads2 = g1 is None or g1[1].passed or g1[0].audit is not None
        reads3 = reads2 and (
            g2 is None or g2[1].passed or (g2[1].verb == "drop" and g2[0].audit is not None)
        )
        self.counts.update(
            {
                "triaged": 1,
                "stage2": reads2,
                "stage3": reads3,
                "stage4": row.entered not in (None, "audit"),
                "audits": row.entered == "audit",
                "would_compare": row.would_compare,
                "read2": row.s2 != "unread",
                "read3": row.s3 in ("clear", "flagged"),
                "compared": row.compare not in (None, "over-budget"),
            }
        )

    def freeze(self) -> FunnelCost:
        return FunnelCost.model_validate(
            {field: self.counts[field] for field in FunnelCost.model_fields}
        )


def audit_rates(info: Mapping[str, object]) -> dict[tuple[Gate, str], float]:
    """The audit rates a run's gates used, from its `correlate.json` (`funnel.gates`); the
    code's `AUDIT_RATES` when it has none."""
    funnel = info.get("funnel")
    gates = funnel.get("gates") if isinstance(funnel, dict) else None
    raw = gates.get("audit_rates") if isinstance(gates, dict) else None
    if not isinstance(raw, dict):
        return dict(AUDIT_RATES)
    rates: dict[tuple[Gate, str], float] = {}
    for key, rate in raw.items():
        gate, _, stratum = str(key).partition(":")
        if gate in get_args(Gate) and isinstance(rate, int | float):
            rates[(cast(Gate, gate), stratum)] = float(rate)
    return rates


def _gates(info: Mapping[str, object]) -> dict[str, object] | None:
    funnel = info.get("funnel")
    gates = funnel.get("gates") if isinstance(funnel, dict) else None
    return dict(gates) if isinstance(gates, dict) else None


def captured_tarballs(path: Path) -> dict[str, tuple[str, int]]:
    """URL -> (SHA-256, size) of every artifact a snapshot (Stage 2's or the capture's) fetched
    successfully."""
    if not path.exists():
        return {}
    raw = json.loads(path.read_bytes())
    entries = raw.get("entries", {}) if isinstance(raw, dict) else {}
    found: dict[str, tuple[str, int]] = {}
    for entry in entries.values():
        if isinstance(entry, dict) and entry.get("status") == 200:
            url, sha, size = entry.get("url"), entry.get("sha256"), entry.get("size")
            if isinstance(url, str) and isinstance(sha, str) and isinstance(size, int):
                found.setdefault(url, (sha, size))
    return found


def report_ranks(path: Path) -> dict[tuple[str, str], int]:
    """(name, version) -> rank, read leniently: reports of every schema version have these."""
    raw = json.loads(path.read_bytes())
    ranks: dict[tuple[str, str], int] = {}
    for entry in raw.get("entries", ()) if isinstance(raw, dict) else ():
        if isinstance(entry, dict):
            name, version, rank = entry.get("name"), entry.get("version"), entry.get("rank")
            if isinstance(name, str) and isinstance(version, str) and isinstance(rank, int):
                ranks.setdefault((name, version), rank)
    return ranks


def build_ledger(
    run_dir: Path, variant: Variant = "tick", *, pipeline: dict[str, str] | None = None
) -> bytes:
    """The compressed ledger of a finished run (`finished`). Streams `correlate.jsonl`."""
    manifest = RunManifest.load_json((run_dir / "manifest.json").read_bytes())
    out = outputs_dir(run_dir, variant)
    info_bytes = (out / CORRELATE_INFO).read_bytes()
    info = json.loads(info_bytes)
    report_bytes = (out / REPORT_JSON).read_bytes()
    ranks = report_ranks(out / REPORT_JSON)
    snapshot = _snapshot_path(run_dir, out, STATIC_SNAPSHOT)
    tarballs = captured_tarballs(snapshot)
    # The tarballs of versions Stage 1 dropped, which Stage 2 never read (decision 0024): the
    # small ones, then those of 1 to 16 MiB.
    captures = {
        name: _snapshot_path(run_dir, out, name)
        for name in (CAPTURE_SNAPSHOT, CAPTURE_LARGE_SNAPSHOT)
    }
    for path in captures.values():
        for url, found in captured_tarballs(path).items():
            tarballs.setdefault(url, found)
    rescored_at = None
    if variant == "rescored":
        rescored_at = str(json.loads((run_dir / RESCORE_INFO).read_bytes()).get("rescored_at"))
    digest = hashlib.sha256()
    rows = bytearray()
    count = reported = 0
    compressor = zstd.ZstdCompressor(level=ZSTD_LEVEL)
    gates = _gates(info)
    rates = audit_rates(info)
    cost = _Cost()
    with (out / "correlate.jsonl").open("rb") as handle:
        for line in handle:
            digest.update(line)
            if not line.strip():
                continue
            candidate = Candidate.model_validate_json(line)
            row = ledger_row(candidate, ranks, tarballs, rates)
            if gates is not None:
                cost.add(candidate, row)
            count += 1
            reported += row.reported
            rows += compressor.compress(row.model_dump_json(exclude_defaults=True).encode() + b"\n")
    inputs = {
        "correlate.jsonl": digest.hexdigest(),
        CORRELATE_INFO: sha256_hex(info_bytes),
        "report.json": sha256_hex(report_bytes),
        "changes": manifest.changes_sha256,
    }
    for name, path in {STATIC_SNAPSHOT: snapshot, **captures}.items():
        if path.exists():
            inputs[name] = sha256_hex(path.read_bytes())
    header = LedgerHeader(
        run_id=manifest.run_id,
        ecosystem=manifest.ecosystem,
        variant=variant,
        as_of=manifest.as_of,
        window_start=manifest.window.start,
        window_end=manifest.window.end,
        stage0_tool=manifest.tool_version,
        stage4_version=_int(info.get("stage_version")),
        stage4_rules=_str(info.get("rules")),
        report_score=_float(info.get("report_score")),
        known_bad=_str(info.get("known_bad")),
        watchlist=_str(info.get("watchlist")),
        pipeline=pipeline,
        rescored_at=rescored_at,
        inputs=inputs,
        versions=count,
        reported=reported,
        written_by=__version__,
        population="triaged",
        gates=gates,
        funnel_cost=cost.freeze() if gates is not None else None,
    )
    head = zstd.ZstdCompressor(level=ZSTD_LEVEL)
    first = head.compress(header.model_dump_json().encode() + b"\n") + head.flush()
    return first + bytes(rows) + compressor.flush()


def _snapshot_path(run_dir: Path, out: Path, name: str) -> Path:
    """A stage snapshot of the variant's outputs, else the run's own (re-scoring keeps only
    some of them under `before-rescore/`)."""
    path = out / name
    return path if path.exists() else run_dir / name


def _int(value: object) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _float(value: object) -> float | None:
    return float(value) if isinstance(value, int | float) and not isinstance(value, bool) else None


def _str(value: object) -> str | None:
    return value if isinstance(value, str) else None


def read_ledger(path: Path) -> tuple[LedgerHeader, Iterator[LedgerRow]]:
    """The header and the rows, one at a time."""
    handle = zstd.open(path, "rb")
    try:
        header = LedgerHeader.load_json(handle.readline())
    except BaseException:
        handle.close()
        raise

    def rows() -> Iterator[LedgerRow]:
        with handle:
            for line in handle:
                if line.strip():
                    yield LedgerRow.model_validate_json(line)

    return header, rows()


def load_ledger(path: Path) -> Ledger:
    with zstd.open(path, "rb") as handle:
        header = LedgerHeader.load_json(handle.readline())
    return Ledger(path=path, header=header, sha256=sha256_hex(path.read_bytes()))


def write_ledger(
    runs_root: Path,
    live: Path,
    run_id: str,
    variant: Variant = "tick",
    *,
    pipeline: dict[str, str] | None = None,
) -> Path | None:
    """Write a run's ledger if it is finished and not written yet (a `rescored` ledger is
    rewritten after a later re-score). Returns the path written, or None."""
    run_dir = runs_root / run_id
    if not finished(run_dir, variant):
        return None
    path = ledger_path(live, run_id, variant)
    if path.exists():
        if variant == "tick":
            return None
        rescored_at = json.loads((run_dir / RESCORE_INFO).read_bytes()).get("rescored_at")
        if load_ledger(path).header.rescored_at == str(rescored_at):
            return None
    atomic_write(path, build_ledger(run_dir, variant, pipeline=pipeline))
    return path


def own_hours(windows: Mapping[str, tuple[datetime, datetime]]) -> dict[str, float]:
    """Each run's own feed-hours, by run id: its window less what earlier runs already covered."""
    covered: datetime | None = None
    hours = {}
    for run_id in sorted(windows):
        first, end = windows[run_id]
        start = first if covered is None else max(first, covered)
        hours[run_id] = max(timedelta(0), end - start).total_seconds() / 3600
        covered = end if covered is None else max(covered, end)
    return hours


def backfill(
    runs_root: Path,
    live: Path,
    *,
    run_ids: list[str] | None = None,
    log: Callable[[str], None] = lambda _: None,
) -> list[Path]:
    """Write the missing ledgers of every finished run (or of `run_ids`), oldest first."""
    if run_ids is None:
        run_ids = sorted(p.name for p in runs_root.iterdir() if p.is_dir())
    written = []
    for run_id in sorted(run_ids):
        for variant in ("tick", "rescored"):
            path = write_ledger(runs_root, live, run_id, variant)
            if path is not None:
                log(f"ledger: {path.name}")
                written.append(path)
    return written


def ledgers(live: Path, variant: Variant = "tick") -> list[Ledger]:
    """Every ledger of a variant, by run id."""
    directory = ledger_dir(live)
    if not directory.exists():
        return []
    suffix = ".jsonl.zst" if variant == "tick" else f".{variant}.jsonl.zst"
    found = []
    for path in sorted(directory.glob("*.jsonl.zst")):
        stem = path.name.removesuffix(suffix)
        if path.name.endswith(suffix) and "." not in stem:
            found.append(load_ledger(path))
    return found
