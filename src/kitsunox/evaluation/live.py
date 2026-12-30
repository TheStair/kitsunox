"""Live evaluation: a confusion matrix over what the pipeline decided at the time.

`build_live_dataset` joins every run's decision ledger (`evaluation/ledger.py`) with the labels
that arrived later and writes a versioned dataset; `evaluate_live` folds it into matrices.
Definitions are in `docs/evaluation.md` ("Live evaluation"); the owner's decisions behind them
in decision 0019. In short:

- **Population:** each triaged version of a finished run (the ledger's rows; before the
  funnel every one entered Stage 4), counted once, in the first run that recorded it.
  Excluded and counted: registry placeholders, OSV matches that are only "projected"
  (decision 0005), `unverified` verdicts (strict and behaviour truth), and benign versions
  younger than D days at the label set's `fetched_at` (provisional). Versions
  captured more than `CATCH_UP_SPAN` after their release (catch-up runs read them after npm
  may have removed the malware, so their recall is survivor-biased) are reported apart, not in
  a window.
- **Flagged:** in the run's report as the tick wrote it (a re-score is a secondary, recall-only
  figure), reached the way enforce mode would reach it (`via` `funnel` or `follow-on`, decision
  0030): a report only an audit draw would make is left out of the headline and counted in
  the `operated` matrix, which has every report. A version reported only because its
  package's own OSV record covers it, or the release before it (`npm.known-malware.self` and
  `.previous`, `self_known_only`), is flagged only where a reviewer verdict decides its
  truth: never in the OSV matrices, and not where strict or behaviour truth falls back to the
  OSV record (or its absence). Otherwise OSV labels would grade themselves.
- **Truth:** *strict* (the headline, decision 0031): a reviewer verdict wins (`malicious` is
  the positive, `benign` and a legacy `unwanted` negative, `unverified` left out), then an OSV
  record; *behaviour* (secondary, kept only for continuity with window B): the same with a
  legacy `unwanted` verdict a positive; each has a best and a worst case that puts the
  `unverified` versions back (the pipeline right about every one of them, or wrong about
  every one). *OSV* (alongside): an OSV record wins, then a seen verdict (an `unverified` one
  counts as none, an `unwanted` one as not malware); *OSV only*: verdicts ignored. npm
  takedowns without an OSV record count only in a sensitivity row. Everything else is benign
  once settled. Legacy `inconclusive` verdicts are `unverified` (decision 0015, addendum
  2026-11-08); new verdicts can't be `unwanted` (decision 0031).
- **Widened records** (decision 0050): OSV sometimes widens an old record to every version.
  Such a range is evidence about a release that was already out when it appeared: published no
  later than the last of our label sets that had the record without it (`_label_history`). A
  release published after that set stays "projected", even if our next set came later.
- **Records that describe a behaviour** (decision 0050, `evaluation/confirmed.py`): a second
  recall, printed under the headline and never instead of it, over the positives whose OSV text
  says what the malware does or whose payload a reviewer quoted. The others are listed by name as
  unresolved (`LiveReport.unresolved`); the headline keeps every one. A quote needs a stored
  tarball, which only some misses have, so quotes never enter that number alone (`with_quotes`).
- **Campaigns** (decision 0050): one attacker's series is many releases and one finding, and the
  intervals take every release for independent. So both recalls are also given by publisher
  account, and without the largest campaign (`campaign_of`, `LargestCampaign`).

**The funnel** (step 3, W6): each gate's loss of reports (exact in shadow mode, which carries
every drop on as the pipeline did before the gates; a Horvitz-Thompson estimate from the audit
rows in enforce mode), the
labelled positives by where the funnel stops them, why each miss happened (`MISS_CAUSES`), and
what enforce mode would cost each run (`FunnelCost`).

Inputs are files with recorded digests: the ledgers, the label set and the label sets before it
(for when a version was first labeled), the takedown log, and the verdict log cut at the label
set's `fetched_at`. The dataset and the metrics are pure functions of them; `as_of` is the
label set's `fetched_at`, never the clock.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections import Counter
from collections.abc import Iterable, Iterator, Mapping, Sequence
from compression import zstd
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final, Literal

from pydantic import Field

from kitsunox.core.models import Entered, Persisted, Record, Severity, Via
from kitsunox.core.retention import HOLD_DAYS, HeldBlob, HoldReason
from kitsunox.core.run import GIVEN_UP, DataDir, RunManifest
from kitsunox.core.split import is_split
from kitsunox.ecosystems.npm.rules.correlate import KnownMalwarePrevious, KnownMalwareSelf
from kitsunox.evaluation.confirmations import TAKEDOWNS_DIR
from kitsunox.evaluation.confirmed import (
    Confirmed,
    PayloadQuote,
    RecordTexts,
    load_texts,
    read_quotes,
)
from kitsunox.evaluation.intervals import Rate, percent, wilson, zero_bound
from kitsunox.evaluation.labels import MalwareLabel
from kitsunox.evaluation.ledger import (
    UNFINISHED_AFTER,
    Exit,
    FunnelCost,
    Ledger,
    LedgerRow,
    ledgers,
    own_hours,
)
from kitsunox.evaluation.replay import (
    ReplayOutcome,
    miss_class,
    read_replays,
    replay_for,
    replays_path,
)
from kitsunox.evaluation.sample import read_samples, sample_bound
from kitsunox.reporting.markdown import text
from kitsunox.reporting.verdicts import (
    KINDS,
    LEGACY,
    REASONS,
    SEEN,
    VerdictRecord,
    counted,
    current,
    read_verdicts,
)
from kitsunox.stages.correlate import REPORT_SCORE, WEAK_ALONE
from kitsunox.util.files import atomic_write
from kitsunox.util.hashing import sha256_hex

DEFAULT_D: Final = 7
D_SENSITIVITY: Final = (3, 7, 14)
CATCH_UP_SPAN: Final = timedelta(hours=6)  # capture (the run's as_of) minus publish
# The rules that read OSV labels about the package itself, and what each adds to a score.
SELF_KNOWN: Final = {
    KnownMalwareSelf.id: KnownMalwareSelf.weight,
    KnownMalwarePrevious.id: KnownMalwarePrevious.weight,
}
_SEVERE: Final = frozenset({Severity.MEDIUM.value, Severity.HIGH.value, Severity.CRITICAL.value})

Truth = Literal["behaviour", "strict", "osv", "osv-only"]
HEADLINE: Final = "strict"  # the headline matrix (decision 0031; `behaviour` before it)
Cell = Literal["M", "B"]
Bound = Literal["best", "worst"]  # where `unverified` versions go (`truth`)


class LiveWindow(Record):
    """Runs whose `as_of` is in `[start, end)`."""

    name: str
    start: datetime
    end: datetime

    def contains(self, moment: datetime) -> bool:
        return self.start <= moment < self.end


def _day(y: int, m: int, d: int) -> datetime:
    return datetime(y, m, d, tzinfo=UTC)


# Window A: the first week of VM collection with finished runs (mixed rule sets). Window B:
# the owner's rule freeze, a fresh unbroken week, 2026-11-25 00:00Z to 2026-12-02 00:00Z
# (decision 0019 addendum 2026-11-23). B0 is the first freeze week, 2026-11-16..23, cut short
# by a host outage (no runs from 2026-11-19 08:12Z to 2026-11-23 16:14Z): kept apart, same rules.
DEFAULT_WINDOWS: Final = (
    LiveWindow(name="A", start=_day(2026, 10, 29), end=_day(2026, 11, 4)),
    LiveWindow(name="B0", start=_day(2026, 11, 16), end=_day(2026, 11, 23)),
    LiveWindow(name="B", start=_day(2026, 11, 25), end=_day(2026, 12, 2)),
)
ALL: Final = "all"
CATCH_UP: Final = "catch-up"
# The window of the funnel's runs (decision 0030): from the first run whose ledger records the
# gates (`funnel_window`), added to every evaluation.
FUNNEL_WINDOW: Final = "funnel"


def parse_window(text: str) -> LiveWindow:
    """`NAME:YYYY-MM-DD:YYYY-MM-DD` (start inclusive, end exclusive, UTC days)."""
    name, start, end = text.split(":")
    return LiveWindow(
        name=name,
        start=datetime.fromisoformat(start).replace(tzinfo=UTC),
        end=datetime.fromisoformat(end).replace(tzinfo=UTC),
    )


# --- the dataset ---------------------------------------------------------------------------


class RunInfo(Record):
    as_of: datetime
    window_hours: float
    feed_hours: float | None = Field(
        default=None,
        description="`window_hours` less what earlier runs' windows cover: the slices of a "
        "catch-up and the parts of a run share one window (decision 0054). None: written before "
        "the field.",
    )
    stage4_version: int | None
    stage4_rules: str | None
    pipeline: str | None = Field(description="The ledger's `pipeline`, as sorted JSON.")
    rescored: bool = False
    funnel: str | None = Field(
        default=None, description="The funnel's mode (`shadow`, `enforce`); None: before it."
    )
    cost: FunnelCost | None = Field(
        default=None, description="What enforce mode would have cost the run (the ledger's)."
    )


class LiveInputs(Record):
    label_set: str
    label_set_sha256: str
    label_history: dict[str, str] = Field(description="Earlier label set id -> SHA-256.")
    takedowns_sha256: str | None
    takedowns_scanned_through: str | None
    verdicts_sha256: str = Field(description="SHA-256 of the verdict lines used, in order.")
    verdict_lines: int = Field(description="Verdict lines recorded by `as_of` (used).")
    verdict_lines_total: int
    ledgers: dict[str, str] = Field(description="Ledger file name -> SHA-256.")
    replays_sha256: str | None = Field(
        default=None, description="SHA-256 of `replays.jsonl` (W10), if there was one."
    )
    osv_text: str | None = Field(
        default=None,
        description="Where the records' text came from: `sync` (kept with the label set) or "
        "`records` (raw OSV records); None: not kept, so nothing is measured on it.",
    )
    osv_text_sha256: str | None = None
    quotes_sha256: str | None = Field(
        default=None, description="SHA-256 of the reviewers' payload quotes used."
    )


class LiveDatasetHeader(Persisted):
    name: str
    ecosystem: str
    as_of: datetime = Field(description="The label set's `fetched_at`.")
    inputs: LiveInputs
    runs: dict[str, RunInfo]
    unfinished: dict[str, int] = Field(
        description="Runs that will never finish (pruned, given up or older than "
        "UNFINISHED_AFTER) -> "
        "changes recorded: the operational loss."
    )
    pending: dict[str, int] = Field(description="Runs whose stages may still finish.")
    samples: int


class LiveSample(Record):
    """One version with every label source attached. Defaults are left out on disk."""

    name: str
    version: str
    run_id: str
    published_at: datetime | None = None
    publisher: str | None = None
    new: bool = False
    watched: bool = False
    hook: bool = False
    placeholder: bool = False
    s1: str = "none"
    s1_forwarded: bool = False
    s2: str = "unread"
    s3: str = "unread"
    score: float = 0.0
    rank: int | None = None
    reported_current: bool | None = Field(
        default=None, description="Reported after a re-score (None: never re-scored)."
    )
    rules: tuple[str, ...] = ()
    tarball: bool = False
    tarball_size: int | None = None
    osv: tuple[str, ...] = Field(default=(), description="Observed OSV MAL- records.")
    projected: bool = False
    osv_published: datetime | None = Field(
        default=None, description="Earliest `published` of the observed records."
    )
    osv_first_set: str | None = Field(
        default=None, description="First label set (by id) that observed it."
    )
    osv_widened: datetime | None = Field(
        default=None,
        description="Observed only because a record was widened to it after the release: when "
        "the last label set without that range was fetched (`osv_published` is then this too).",
    )
    osv_described: tuple[str, ...] = Field(
        default=(), description="Of `osv`, the records whose text describes a behaviour."
    )
    osv_text_unknown: bool = Field(
        default=False, description="The text of a record in `osv` is not known."
    )
    payload_quoted: bool = Field(
        default=False, description="A reviewer quoted its payload (`confirmed.PayloadQuote`)."
    )
    takedown: datetime | None = Field(
        default=None, description="First npm takedown after the release, by `as_of`."
    )
    verdict: str | None = None
    verdict_by: str | None = None
    verdict_at: datetime | None = None
    verdict_tags: tuple[str, ...] = ()
    verdict_reason: str | None = Field(default=None, description="An unverified verdict's.")
    # The funnel (`LedgerRow`; decision 0030). All at their defaults before it.
    exit: Exit | None = None
    exit_code: str | None = None
    stratum: str | None = None
    entered: Entered | None = None
    batch_sibling: bool = False
    install_unchanged: bool = False
    audit_pi: float | None = None
    audit_selected: bool = False
    via: Via | None = None
    compare: str | None = None
    would_compare: bool = False
    score_pre: float | None = None
    replay: ReplayOutcome | None = Field(
        default=None,
        description="What full analysis said offline (`kitsunox funnel replay`), if replayed.",
    )

    @property
    def key(self) -> tuple[str, str]:
        return (self.name, self.version)

    @property
    def headline_reported(self) -> bool:
        """Reported the way enforce mode would report it: by the funnel or the follow-on pass,
        not only through an audit draw (`via` `audit`). Every report before the funnel."""
        return self.reported and self.via != "audit"

    @property
    def lost(self) -> bool:
        """Reported, but enforce mode would reach the report only through an audit draw: a
        gate's loss (exact in shadow mode, an audit catch in enforce mode)."""
        return self.reported and self.via == "audit"

    @property
    def enforce_entered(self) -> bool:
        """Enforce mode's Stage 4 work set: entered by the gates, a git dependency or the
        follow-on pass (not an audit). Before the funnel every version entered."""
        if self.entered is None:
            return self.exit is None
        return self.entered != "audit"

    @property
    def kind(self) -> str | None:
        """The verdict, with a legacy `inconclusive` (an older dataset's) read as `unverified`."""
        return None if self.verdict is None else LEGACY.get(self.verdict, self.verdict)

    @property
    def reported(self) -> bool:
        return self.rank is not None

    @property
    def shape(self) -> str:
        return "B" if self.new else "A"

    @property
    def self_known_only(self) -> bool:
        """Reported, and only because of `npm.known-malware.self` or (decision 0049)
        `npm.known-malware.previous`: without their findings no rule reports the version
        (`correlate.decide`: no other MEDIUM-or-above finding outside `WEAK_ALONE`, and the score
        less their weight under `REPORT_SCORE`). Read from the ledger's `rule@version:severity`
        entries, so it works on any ledger."""
        if not self.reported:
            return False
        fired: set[str] = set()
        for entry in self.rules:
            rule, _, rest = entry.partition("@")
            severity = rest.rpartition(":")[2]
            if severity not in _SEVERE:
                continue
            if rule in SELF_KNOWN:
                fired.add(rule)
            elif rule not in WEAK_ALONE or severity != Severity.MEDIUM.value:
                return False
        known = sum(SELF_KNOWN[rule] for rule in fired)
        return bool(fired) and self.score - known < REPORT_SCORE

    @property
    def confirmed(self) -> Confirmed | None:
        """What confirms its payload: OSV's text first, then a reviewer's quote."""
        if self.osv_described:
            return "osv"
        return "reviewer" if self.payload_quoted else None

    @property
    def unresolved_why(self) -> str:
        """Why nothing confirms its payload (`UNRESOLVED`)."""
        if not self.osv:
            return "verdict only"
        return "text not kept" if self.osv_text_unknown else "standard text"

    @property
    def confirmation_seen(self) -> bool:
        """The verdict was recorded after an OSV record or a takedown was public."""
        seen = [t for t in (self.osv_published, self.takedown) if t is not None]
        return self.verdict_at is not None and bool(seen) and self.verdict_at >= min(seen)


class _Labels:
    """A label set read as raw JSON; records are parsed only for names that are asked for."""

    def __init__(self, data: bytes) -> None:
        raw = json.loads(data)
        self.fetched_at = datetime.fromisoformat(raw["fetched_at"].replace("Z", "+00:00"))
        self.ecosystem: str = raw["ecosystem"]
        self._raw: dict[str, list[object]] = raw["labels"]
        self._parsed: dict[str, tuple[MalwareLabel, ...]] = {}

    def __contains__(self, name: str) -> bool:
        return name in self._raw

    def records(self, name: str) -> tuple[MalwareLabel, ...]:
        if name not in self._parsed:
            self._parsed[name] = tuple(
                MalwareLabel.model_validate(r) for r in self._raw.get(name, ())
            )
        return self._parsed[name]

    def classify(
        self, name: str, version: str, published: datetime | None
    ) -> tuple[list[MalwareLabel], list[MalwareLabel]]:
        """(records that observe it, records that only project onto it)."""
        matched = [r for r in self.records(name) if r.affects(version)]
        observed = [r for r in matched if r.observes(version, published)]
        return observed, [r for r in matched if r not in observed]


@dataclass(frozen=True, slots=True)
class LiveSources:
    """Where the inputs are."""

    data_root: Path
    live: Path
    ecosystem: str = "npm"
    osv_text: Path | None = None  # raw OSV records, for a label set synced without its text

    @property
    def labels_dir(self) -> Path:
        return self.data_root / "labels" / self.ecosystem

    @property
    def runs(self) -> Path:
        return self.data_root / "runs"

    def label_ids(self) -> list[str]:
        directory = self.labels_dir
        return sorted(p.stem for p in directory.glob("*.json")) if directory.exists() else []


def build_live_dataset(
    sources: LiveSources, *, label_set_id: str | None = None
) -> tuple[LiveDatasetHeader, Path, str]:
    """Join the ledgers with the labels; write `<live>/datasets/live-<labels>.jsonl.zst`.
    Returns the header, the path and its SHA-256."""
    ids = sources.label_ids()
    if not ids:
        raise LookupError("no label set; run `kitsunox labels sync` first")
    chosen = label_set_id or ids[-1]
    if chosen not in ids:
        raise LookupError(f"no label set {chosen}")
    label_bytes = (sources.labels_dir / f"{chosen}.json").read_bytes()
    labels = _Labels(label_bytes)
    as_of = labels.fetched_at
    tick = [lg for lg in ledgers(sources.live) if lg.header.as_of <= as_of]
    rescored = {lg.header.run_id: lg for lg in ledgers(sources.live, "rescored")}
    rescored = {k: v for k, v in rescored.items() if v.header.as_of <= as_of}

    # Pass 1: the versions whose name has a record, for when each was first labeled.
    wanted: dict[tuple[str, str], datetime | None] = {}
    seen: set[tuple[str, str]] = set()
    for lg in tick:
        for row in lg.rows():
            if row.key in seen:
                continue
            seen.add(row.key)
            if row.name in labels:
                wanted[row.key] = row.published_at
    del seen
    history = _label_history(sources, [i for i in ids if i < chosen], wanted, labels)
    first_set = history.first
    first_set.update(
        {k: chosen for k, p in wanted.items() if k not in first_set and _observed(labels, k, p)}
    )
    for name, version, _ in history.widened:
        first_set.setdefault((name, version), chosen)

    texts = load_texts(
        DataDir(sources.data_root), sources.ecosystem, chosen, as_of, sources.osv_text
    )
    quotes, quotes_digest = read_quotes(sources.live, sources.ecosystem, as_of)
    takedowns, takedown_sha, scanned = _takedowns(sources, as_of)
    verdicts, verdict_digest, used, total = _verdicts(sources, as_of)
    current_reported = {
        run_id: {row.key for row in lg.rows() if row.reported and row.via != "audit"}
        for run_id, lg in rescored.items()
    }
    replays = read_replays(sources.live)
    replays_file = replays_path(sources.live)

    own = own_hours({x.header.run_id: (x.header.window_start, x.header.window_end) for x in tick})
    runs = {
        lg.header.run_id: RunInfo(
            as_of=lg.header.as_of,
            window_hours=round(
                (lg.header.window_end - lg.header.window_start).total_seconds() / 3600, 2
            ),
            feed_hours=round(own[lg.header.run_id], 2),
            stage4_version=lg.header.stage4_version,
            stage4_rules=lg.header.stage4_rules,
            pipeline=json.dumps(lg.header.pipeline, sort_keys=True) if lg.header.pipeline else None,
            rescored=lg.header.run_id in rescored,
            funnel=lg.header.mode,
            cost=lg.header.funnel_cost,
        )
        for lg in tick
    }
    unfinished, pending = _unfinished(sources, set(runs), as_of)
    name = f"live-{chosen}"
    compressor = zstd.ZstdCompressor(level=10)
    body = bytearray()
    count = 0
    seen = set()
    for lg in tick:
        reported_now = current_reported.get(lg.header.run_id)
        for row in lg.rows():
            if row.key in seen:
                continue
            seen.add(row.key)
            sample = _sample(row, lg, labels, history, takedowns, verdicts, reported_now)
            sample = _confirm(sample, row, texts, quotes)
            replayed = replay_for(replays, lg.header.run_id, row.name, row.version)
            if replayed is not None:
                sample = sample.model_copy(update={"replay": replayed.outcome})
            count += 1
            body += compressor.compress(sample.model_dump_json(exclude_defaults=True).encode())
            body += compressor.compress(b"\n")
    header = LiveDatasetHeader(
        name=name,
        ecosystem=labels.ecosystem,
        as_of=as_of,
        inputs=LiveInputs(
            label_set=chosen,
            label_set_sha256=sha256_hex(label_bytes),
            label_history=history.digests,
            takedowns_sha256=takedown_sha,
            takedowns_scanned_through=scanned,
            verdicts_sha256=verdict_digest,
            verdict_lines=used,
            verdict_lines_total=total,
            ledgers={lg.path.name: lg.sha256 for lg in [*tick, *rescored.values()]},
            replays_sha256=(
                sha256_hex(replays_file.read_bytes()) if replays_file.exists() else None
            ),
            osv_text=texts.source,
            osv_text_sha256=texts.digest(),
            quotes_sha256=quotes_digest,
        ),
        runs=runs,
        unfinished=unfinished,
        pending=pending,
        samples=count,
    )
    head = zstd.ZstdCompressor(level=10)
    data = head.compress(header.model_dump_json().encode() + b"\n") + head.flush()
    data += bytes(body) + compressor.flush()
    path = sources.live / "datasets" / f"{name}.jsonl.zst"
    atomic_write(path, data)
    return header, path, sha256_hex(data)


def _observed(labels: _Labels, key: tuple[str, str], published: datetime | None) -> bool:
    return bool(labels.classify(key[0], key[1], published)[0])


def _sample(
    row: LedgerRow,
    lg: Ledger,
    labels: _Labels,
    history: _History,
    takedowns: Mapping[str, list[datetime]],
    verdicts: Mapping[tuple[str, str], VerdictRecord],
    reported_now: set[tuple[str, str]] | None,
) -> LiveSample:
    observed, projected = (
        labels.classify(row.name, row.version, row.published_at) if row.name in labels else ([], [])
    )
    widened = {
        r.id: history.widened[row.name, row.version, r.id]
        for r in projected
        if (row.name, row.version, r.id) in history.widened
    }
    since = min((r.published for r in observed), default=None)
    late = min(widened.values(), default=None)
    after = [
        t for t in takedowns.get(row.name, ()) if row.published_at is None or t >= row.published_at
    ]
    verdict = verdicts.get(row.key)
    return LiveSample(
        name=row.name,
        version=row.version,
        run_id=lg.header.run_id,
        published_at=row.published_at,
        publisher=row.publisher,
        new=row.new_package,
        watched=row.watched,
        hook=row.hook,
        placeholder=row.placeholder,
        s1=row.s1,
        s1_forwarded=row.s1_forwarded,
        s2=row.s2,
        s3=row.s3,
        score=row.score,
        rank=row.rank,
        reported_current=None if reported_now is None else row.key in reported_now,
        rules=row.rules,
        tarball=row.tarball is not None,
        tarball_size=row.tarball_size,
        osv=tuple(sorted([*(r.id for r in observed), *widened])),
        projected=len(widened) < len(projected),
        osv_published=late if since is None else since,
        osv_first_set=history.first.get(row.key) if observed or widened else None,
        osv_widened=late if since is None else None,
        takedown=min(after, default=None),
        verdict=verdict.verdict if verdict else None,
        verdict_by=verdict.by if verdict else None,
        verdict_at=verdict.at if verdict else None,
        verdict_tags=tuple(verdict.tags) if verdict else (),
        verdict_reason=verdict.reason if verdict else None,
        exit=row.exit,
        exit_code=row.exit_code,
        stratum=row.stratum,
        entered=row.entered,
        batch_sibling=row.batch_sibling,
        install_unchanged=row.install_unchanged,
        audit_pi=row.audit_pi,
        audit_selected=row.audit_selected,
        via=row.via,
        compare=row.compare,
        would_compare=row.would_compare,
        score_pre=row.score_pre,
    )


def _confirm(
    sample: LiveSample,
    row: LedgerRow,
    texts: RecordTexts,
    quotes: Mapping[tuple[str, str], PayloadQuote],
) -> LiveSample:
    """`sample` with what confirms its payload. A quote from another tarball than the one the
    ledger has is not about this release."""
    quote = quotes.get(row.key)
    quoted = quote is not None and row.tarball in (None, quote.tarball)
    if not sample.osv and not quoted:
        return sample
    known = {record: texts.of(record) for record in sample.osv}
    return sample.model_copy(
        update={
            "osv_described": tuple(r for r, described in known.items() if described),
            "osv_text_unknown": None in known.values(),
            "payload_quoted": quoted,
        }
    )


@dataclass(frozen=True, slots=True)
class _History:
    """What the label sets before the chosen one say."""

    first: dict[tuple[str, str], str] = field(default_factory=dict)  # first set observing it
    digests: dict[str, str] = field(default_factory=dict)
    # (name, version, record id) of a release a record was widened to after it was published ->
    # when the last set that had the record without the range was fetched.
    widened: dict[tuple[str, str, str], datetime] = field(default_factory=dict)


def _label_history(
    sources: LiveSources,
    earlier: Sequence[str],
    wanted: Mapping[tuple[str, str], datetime | None],
    chosen: _Labels,
) -> _History:
    """Walk the `earlier` label sets, oldest first.

    A record of the `chosen` set that only projects onto a version (`MalwareLabel.observes`: an
    open range, a release after the record) may have been widened to it later. The first set
    whose record covers the version dates that from above and the set before it from below; a
    release counts only if it was out by the lower date. A set without the record says nothing
    (OSV dates a record before its export has it), so a record that covered the version in the
    first set that had it was never seen without the range, and the release stays projected."""
    history = _History()
    open_: dict[tuple[str, str, str], datetime | None] = {
        (name, version, record.id): None
        for (name, version), published in wanted.items()
        if published is not None
        for record in chosen.classify(name, version, published)[1]
    }

    def settle(key: tuple[str, str, str], label_id: str | None) -> None:
        without, published = open_[key], wanted[key[:2]]
        if without is not None and published is not None and published <= without:
            history.widened[key] = without
            if label_id is not None:
                history.first.setdefault(key[:2], label_id)

    for label_id in earlier:
        data = (sources.labels_dir / f"{label_id}.json").read_bytes()
        history.digests[label_id] = sha256_hex(data)
        labels = _Labels(data)
        for key, published in wanted.items():
            if key not in history.first and key[0] in labels and _observed(labels, key, published):
                history.first[key] = label_id
        for full in list(open_):
            name, version, record_id = full
            record = next((r for r in labels.records(name) if r.id == record_id), None)
            if record is None:
                continue
            if record.affects(version):
                settle(full, label_id)
                del open_[full]
            else:
                open_[full] = labels.fetched_at
        del labels, data
    for full in open_:
        settle(full, None)
    return history


def _takedowns(
    sources: LiveSources, as_of: datetime
) -> tuple[dict[str, list[datetime]], str | None, str | None]:
    path = sources.data_root / TAKEDOWNS_DIR / f"{sources.ecosystem}.json"
    try:
        data = path.read_bytes()
    except FileNotFoundError:
        return {}, None, None
    raw = json.loads(data)
    found: dict[str, list[datetime]] = {}
    for t in raw.get("takedowns", ()):
        when = datetime.fromisoformat(t["published_at"].replace("Z", "+00:00"))
        if when <= as_of:
            found.setdefault(t["name"], []).append(when)
    return found, sha256_hex(data), raw.get("scanned_through")


def _verdicts(
    sources: LiveSources, as_of: datetime
) -> tuple[dict[tuple[str, str], VerdictRecord], str, int, int]:
    records = read_verdicts(sources.data_root, sources.ecosystem)
    used = [r for r in records if r.at <= as_of]
    digest = hashlib.sha256()
    for record in used:
        digest.update(record.model_dump_json().encode() + b"\n")
    return current(used), digest.hexdigest(), len(used), len(records)


def _unfinished(
    sources: LiveSources, ledgered: set[str], as_of: datetime
) -> tuple[dict[str, int], dict[str, int]]:
    lost: dict[str, int] = {}
    pending: dict[str, int] = {}
    if not sources.runs.exists():
        return lost, pending
    for run_dir in sorted(p for p in sources.runs.iterdir() if p.is_dir()):
        if run_dir.name in ledgered or not (run_dir / "manifest.json").exists():
            continue
        try:
            manifest = RunManifest.load_json((run_dir / "manifest.json").read_bytes())
        except ValueError:
            continue
        if manifest.ecosystem != sources.ecosystem or manifest.as_of > as_of:
            continue
        if is_split(run_dir):
            continue  # its parts are counted
        gone = (
            any((run_dir / name).exists() for name in ("retention.json", GIVEN_UP))
            or as_of - manifest.as_of > UNFINISHED_AFTER
        )
        (lost if gone else pending)[manifest.run_id] = manifest.change_count
    return lost, pending


def read_live_dataset(path: Path) -> tuple[LiveDatasetHeader, Iterator[LiveSample]]:
    handle = zstd.open(path, "rb")
    try:
        header = LiveDatasetHeader.load_json(handle.readline())
    except BaseException:
        handle.close()
        raise

    def samples() -> Iterator[LiveSample]:
        with handle:
            for line in handle:
                if line.strip():
                    yield LiveSample.model_validate_json(line)

    return header, samples()


# --- the metrics ---------------------------------------------------------------------------


class Matrix(Record):
    tp: int = 0
    fp: int = 0
    fn: int = 0
    tn: int = 0
    fp_unreviewed: int = Field(default=0, description="FPs presumed benign: no verdict.")
    excluded: dict[str, int] = Field(default_factory=dict)

    @property
    def recall(self) -> Rate:
        return wilson(self.tp, self.tp + self.fn)

    @property
    def precision(self) -> Rate:
        return wilson(self.tp, self.tp + self.fp)

    @property
    def fpr(self) -> Rate:
        return wilson(self.fp, self.fp + self.tn)


@dataclass
class _Matrix:
    tp: int = 0
    fp: int = 0
    fn: int = 0
    tn: int = 0
    fp_unreviewed: int = 0
    excluded: Counter[str] = field(default_factory=Counter)

    def add(self, cell: Cell | str, flagged: bool, reviewed: bool) -> None:
        if cell == "M":
            if flagged:
                self.tp += 1
            else:
                self.fn += 1
        elif cell == "B":
            if flagged:
                self.fp += 1
                self.fp_unreviewed += not reviewed
            else:
                self.tn += 1
        else:
            self.excluded[cell] += 1

    def freeze(self) -> Matrix:
        return Matrix(
            tp=self.tp,
            fp=self.fp,
            fn=self.fn,
            tn=self.tn,
            fp_unreviewed=self.fp_unreviewed,
            excluded=dict(sorted(self.excluded.items())),
        )


def truth(
    sample: LiveSample,
    mode: Truth,
    *,
    settle_by: datetime,
    weak_takedowns: bool = False,
    bound: Bound | None = None,
    flagged: bool = False,
) -> Cell | str:
    """`M`, `B`, or the reason the version is left out (see the module docstring).

    Strict and behaviour truth: a verdict wins over an OSV record (a reviewer's `benign`, or a
    legacy `unwanted`, stands), and an `unverified` one leaves the version out, unless `bound`
    puts it back: `best` as what the pipeline decided (`flagged` -> M, else B), `worst` as the
    opposite. OSV truth reads an `unverified` verdict as none, and a verdict it falls back to
    as strict truth does (a legacy `unwanted` is not malware)."""
    if sample.placeholder:
        return "placeholder"
    verdict = None if mode == "osv-only" else sample.kind
    if verdict == "unverified":
        if mode in ("behaviour", "strict"):
            if bound is None:
                return "unverified"
            return "M" if flagged == (bound == "best") else "B"
        verdict = None  # OSV truth: as if there were no verdict
    if mode in ("behaviour", "strict") and verdict is not None:
        return _verdict_cell(verdict, strict=mode == "strict")
    if sample.osv:
        return "M"
    if verdict is not None:
        return _verdict_cell(verdict, strict=True)
    if sample.projected:
        return "projected"
    if weak_takedowns and sample.takedown is not None:
        return "M"
    published = sample.published_at
    return "B" if published is not None and published <= settle_by else "provisional"


def _verdict_cell(verdict: str, *, strict: bool) -> Cell | str:
    """A seen verdict's cell: a legacy `unwanted` is a positive only under behaviour truth
    (`strict` False); every other view counts malware only (decision 0031)."""
    if verdict == "malicious" or (verdict == "unwanted" and not strict):
        return "M"
    return "B" if verdict in ("benign", "unwanted") else verdict


@dataclass(frozen=True, slots=True)
class _Config:
    name: str
    mode: Truth
    d: int
    weak: bool = False
    current: bool = False  # flagged = reported after a re-score
    bound: Bound | None = None
    operated: bool = False  # flagged = any report, an audit's too (not the headline's)

    def flagged(self, sample: LiveSample) -> bool:
        if self.current and sample.reported_current is not None:
            return sample.reported_current
        return sample.reported if self.operated else sample.headline_reported

    def counted(self, sample: LiveSample) -> bool:
        """Flagged as this matrix counts it: a `self_known_only` report only where a reviewer
        verdict decides the truth (never under OSV truth), so OSV labels don't grade
        themselves."""
        flagged = self.flagged(sample)
        if not flagged or (self.current and sample.reported_current is not None):
            return flagged
        if not sample.self_known_only:
            return True
        if self.mode in ("osv", "osv-only"):
            return False
        kind = sample.kind
        return kind in SEEN or (kind == "unverified" and self.bound is not None)


def configs_for(d: int) -> tuple[_Config, ...]:
    """The matrices of a report whose headline benign delay is `d` days."""
    return (
        _Config("strict", "strict", d),
        _Config("strict/best", "strict", d, bound="best"),
        _Config("strict/worst", "strict", d, bound="worst"),
        _Config("behaviour", "behaviour", d),
        _Config("behaviour/best", "behaviour", d, bound="best"),
        _Config("behaviour/worst", "behaviour", d, bound="worst"),
        _Config("osv", "osv", d),
        _Config("osv-only", "osv-only", d),
        _Config("strict+takedowns", "strict", d, weak=True),
        _Config("strict/rescored", "strict", d, current=True),
        _Config("operated", "strict", d, operated=True),
        *(_Config(f"strict/D{x}", "strict", x) for x in D_SENSITIVITY if x != d),
    )


# The gate steps: how far the funnel takes a version (decision 0030), next to what each stage
# flagged. A step passed counts the versions the gates didn't stop there (an audit carrying a
# drop on doesn't count); before the funnel nothing was stopped.
GATE_STEPS: Final = (
    "triaged",
    "s1 flagged",
    "g1 passed",
    "s2 files",
    "s2 flagged",
    "g2 passed",
    "s3 flagged",
    "g3 passed",
    "entered",
    "reported",
    "operated",
)
# Why a labelled positive was not reported (by the headline): full analysis reports it, so the
# gates lost it (it was reported only via an audit draw, or in shadow mode where every drop
# Stage 2 read is analysed, or an offline replay says so: `kitsunox funnel replay`, W10);
# every stage read it, or a replay did, and no rule reported it; its files were never read
# (an operational loss, also a replay that found no files); or a stage never read it and
# nothing shows what full analysis would have said.
MISS_CAUSES: Final = ("gate-caused", "rule-caused", "operational", "unknown")
EXITS: Final = ("g1", "g2", "g3", "no-files")
# The loss table's row for versions no gate stopped that shadow mode compared with their
# repository and enforce mode would not (`would_compare` False): a report resting on that
# comparison is one enforce loses (`via` audit) without any gate dropping the version.
COMPARE_LOSS: Final = "compare"
LOSS_ROWS: Final = (*EXITS, COMPARE_LOSS)
PASSED: Final = "passed"  # `positives_by_exit` of a version no gate stopped


def funnel_steps(sample: LiveSample) -> tuple[str, ...]:
    """The gate steps (`GATE_STEPS`) a version reached."""
    steps = ["triaged"]
    if sample.s1 == "rules":
        steps.append("s1 flagged")
    if sample.exit != "g1":
        steps.append("g1 passed")
    if sample.s2 in ("clear", "flagged"):
        steps.append("s2 files")
    if sample.s2 == "flagged":
        steps.append("s2 flagged")
    if sample.exit not in ("g1", "g2", "no-files"):
        steps.append("g2 passed")
    if sample.s3 == "flagged":
        steps.append("s3 flagged")
    if sample.exit is None:
        steps.append("g3 passed")
    if sample.enforce_entered:
        steps.append("entered")
    if sample.headline_reported:
        steps.append("reported")
    if sample.reported:
        steps.append("operated")
    return tuple(steps)


def miss_cause(sample: LiveSample, *, enforce: bool = False) -> str:
    """Why the headline missed a version (`MISS_CAUSES`). `enforce`: its run was in enforce
    mode, where Stage 4 ran its rules (the repository comparison, the follow-on, the
    undeclared lookups) only on the versions that entered it (`entered`); a drop it only
    wrote through was not read by every stage, so the ledger can't call it rule-caused, and
    only a replay settles it. Before the funnel and in shadow mode Stage 4 read every
    version."""
    if sample.reported and not sample.self_known_only:  # else no rule but OSV's own reports it
        return "gate-caused"
    if sample.exit == "no-files" or sample.s2 == "no-files":
        return "operational"
    legacy = sample.exit is None and sample.entered is None  # Stage 3 read what Stage 2 did
    stage4 = not enforce or sample.entered is not None
    read = sample.s2 in ("clear", "flagged") and (sample.s3 in ("clear", "flagged") or legacy)
    if stage4 and read:
        return "rule-caused"
    if sample.replay is not None:  # a stage never read it live; the replay read what was kept
        return miss_class(sample.replay)
    return "unknown"


class Missed(Record):
    """A labeled-malicious version the headline counts as missed, for adjudication: not reported,
    or only by the rules that read OSV (`self_known_only`)."""

    name: str
    version: str
    run_id: str
    shape: str
    cause: str
    osv: tuple[str, ...]
    verdict: str | None
    tarball: bool
    score: float
    exit: str | None = None
    via: str | None = None


class Timing(Record):
    n: int
    median_h: float | None
    p75_h: float | None
    max_h: float | None


class RuleSets(Record):
    runs: int
    stage4: dict[str, int] = Field(description="`stage_version/rules` -> runs.")
    pipeline: dict[str, int] = Field(description="Full fingerprint (when recorded) -> runs.")
    unrecorded_pipeline: int = Field(description="Runs whose ledger has no `pipeline`.")
    conflicting_rules: dict[str, list[int]] = Field(
        description="Rules that fired with more than one version."
    )
    single_version: bool


class StratumLoss(Record):
    """One audit stratum of a gate in enforce mode: its dropped versions, how many an audit
    carried into Stage 4, how many of those were reported, and a 95% upper bound on the reports
    the stratum lost (population x the Wilson upper bound, or `zero_bound` when none was)."""

    population: int
    audited: int
    reports: int
    upper: float | None


class GateLoss(Record):
    """The reports one gate (or `no-files`, or `compare`: a repository comparison only shadow
    mode makes, `COMPARE_LOSS`) loses. Shadow mode analyses every drop, so its
    loss is exact (`reports` of shadow runs); enforce mode analyses only the audited drops, so
    the loss is a Horvitz-Thompson estimate over them (`sum(y / pi)`, variance
    `sum(y (1 - pi) / pi^2)`), bounded per stratum and summed (`strata`, as `sample_bound`)."""

    dropped: int = Field(
        description="Versions the gate stopped (`exit`); for `compare`, the versions no gate "
        "stopped that shadow mode compared and enforce mode would not."
    )
    reports: int = Field(description="Of those, reported only via an audit draw (`via` audit).")
    drawn: int = Field(description="Of those, how many enforce mode's audit draw selects.")
    exact: int = Field(description="Losses counted exactly (shadow runs).")
    estimate: float = Field(description="`exact` plus the estimate from enforce runs.")
    variance: float = Field(description="The estimate's variance (enforce runs only).")
    upper: float | None = Field(
        description="`exact` plus every enforce stratum's upper bound; None while a stratum "
        "with drops has no audit."
    )
    strata: dict[str, StratumLoss] = Field(default_factory=dict)


class Census(Record):
    """Labelled positives (headline, strict truth) stopped at one exit, and how many were
    reported."""

    positives: int = 0
    reported: int = Field(default=0, description="By the headline (`via` funnel or follow-on).")
    operated: int = Field(default=0, description="Any report, an audit's too.")


# Why nothing confirms a labelled positive's payload: OSV's text is only a publisher's standard
# sentences, no text was kept for its record, or only a reviewer's verdict says malicious.
UNRESOLVED: Final = ("standard text", "text not kept", "verdict only")


class LargestCampaign(Record):
    """The campaign (`campaign_of`) with the most described records, and both recalls without
    it."""

    name: str
    accounts: int
    described: Rate = Field(description="Its own described records.")
    described_by_version: Rate = Field(description="The second recall without it.")
    described_by_record: Rate
    headline_by_version: Rate = Field(description="The headline without it.")
    headline_by_record: Rate


class DescribedRecall(Record):
    """Recall on the headline's positives whose OSV text describes a behaviour, and what is left.
    `caught` is the headline's: a version is a TP here only if it is one there. Not recall on
    "real" malware: a record may have a description because the malware was easy to find."""

    by_version: Rate
    by_record: Rate = Field(description="A record counts as caught if any of its versions was.")
    by_account: Rate = Field(description="A publisher account, if any of its versions was.")
    with_quotes: Rate | None = Field(
        default=None,
        description="By version, with the releases a reviewer quoted. Only a release with a stored "
        "tarball can be quoted, so the unresolved misses that never had one count as misses here: "
        "left out, they would keep it above the headline for good. None: nothing is quoted.",
    )
    largest: LargestCampaign | None = None
    unresolved_by_version: Rate
    unresolved_by_record: Rate
    lowest: Rate = Field(
        description="By version, if every unresolved miss had a payload and no unresolved catch "
        "did. (If every unresolved version had one, the recall is the headline's.)"
    )
    confirmed_by: dict[str, tuple[int, int]] = Field(
        description="`osv` (the record's text), `reviewer` (a quote) -> (caught, missed)."
    )
    unresolved: dict[str, tuple[int, int]] = Field(
        description="Reason (`UNRESOLVED`) -> (caught, missed)."
    )
    uncaptured: tuple[int, int] = Field(
        default=(0, 0),
        description="Of the unresolved, those whose tarball was never stored, which nobody can "
        "quote: (caught, missed).",
    )


class Unresolved(Record):
    """A labelled positive whose payload nothing confirms: named, and kept in the headline."""

    name: str
    version: str
    run_id: str
    reported: bool
    why: str
    osv: tuple[str, ...]
    tarball: bool


class WindowReport(Record):
    name: str
    start: datetime | None
    end: datetime | None
    versions: int
    matrices: dict[str, Matrix]
    by_shape: dict[str, Matrix] = Field(description="The headline matrix, shape A and B.")
    late_labels: dict[str, int] = Field(
        description="D -> OSV-labeled versions whose record came more than D days after the "
        "release (they would have counted as benign)."
    )
    recall_by_record: Rate
    recall_by_account: Rate
    described: DescribedRecall | None = Field(
        default=None,
        description="Recall on records that describe a behaviour, next to the headline; None: no "
        "record text was kept for the label set.",
    )
    widened: tuple[int, int] = Field(
        default=(0, 0),
        description="Headline positives only because OSV widened a record after the release: "
        "(caught, missed).",
    )
    funnel_malicious: dict[str, dict[str, int]]
    funnel_benign: dict[str, dict[str, int]]
    miss_causes: dict[str, dict[str, int]]
    misses_watched: int
    rules_tp_fp: dict[str, list[int]] = Field(description="Rule id -> [TP, FP] it fired on.")
    verdicts_after_confirmation: int
    self_known_only: int = Field(
        default=0,
        description="Versions reported only by `npm.known-malware.self` or `.previous` "
        "(`self_known_only`).",
    )
    verdicts: dict[str, int] = Field(
        default_factory=dict,
        description="Versions per verdict (malicious, benign, unverified; a legacy unwanted "
        "counts as benign).",
    )
    unverified_reasons: dict[str, int] = Field(
        default_factory=dict, description="Unverified versions per reason (`none`: legacy)."
    )
    rule_sets: RuleSets
    gate_loss: dict[str, GateLoss] = Field(
        default_factory=dict,
        description="Per gate (and `no-files`, `compare`): the reports it loses.",
    )
    positives_by_exit: dict[str, Census] = Field(
        default_factory=dict,
        description="Labelled positives by where the funnel stops them (`passed`: nowhere).",
    )
    reports_via: dict[str, int] = Field(
        default_factory=dict,
        description="Every report by how enforce mode reaches it (`legacy`: before the funnel).",
    )


class LiveReport(Persisted):
    dataset: str
    dataset_sha256: str
    as_of: datetime
    headline_d: int
    windows: dict[str, WindowReport]
    timing: dict[str, Timing]
    unfinished_runs: int
    unfinished_changes: int
    pending_runs: int
    misses: tuple[Missed, ...]
    malicious: tuple[str, ...] = Field(
        description="`name@version` of every version labeled malicious (headline, strict "
        "truth; behaviour truth before decision 0031)."
    )
    unresolved: tuple[Unresolved, ...] = Field(
        default=(),
        description="Headline positives of the `all` window with no confirmed payload, caught "
        "and missed, by name.",
    )
    sample_bound: dict[str, object] = Field(default_factory=dict)
    costs: dict[str, FunnelCost] = Field(
        default_factory=dict,
        description="Per funnel run: what enforce mode would have cost it (`FunnelCost`).",
    )
    feed_hours: dict[str, float] = Field(
        default_factory=dict,
        description="Per funnel run: the feed hours it is the first to cover (`RunInfo`).",
    )


@dataclass
class _Loss:
    dropped: int = 0
    reports: int = 0
    drawn: int = 0
    exact: int = 0
    ht: float = 0.0
    variance: float = 0.0
    strata: dict[str, list[int]] = field(default_factory=dict)  # population, audited, reports

    def add(self, sample: LiveSample, enforce: bool) -> None:
        self.dropped += 1
        lost = sample.lost
        self.reports += lost
        self.drawn += lost and sample.audit_selected
        sampled = enforce and sample.exit != "no-files" and sample.entered not in ENTERED_OTHERWISE
        if not sampled:
            self.exact += lost  # observed whatever the draw (shadow: every drop is analysed)
            return
        key = f"{sample.exit}:{sample.stratum or sample.exit_code}"
        counts = self.strata.setdefault(key, [0, 0, 0])
        counts[0] += 1
        if sample.entered == "audit":
            counts[1] += 1
            if lost and sample.audit_pi:
                pi = sample.audit_pi
                counts[2] += 1
                self.ht += 1 / pi
                self.variance += (1 - pi) / (pi * pi)

    def freeze(self) -> GateLoss:
        strata = {}
        for key, (population, audited, reports) in sorted(self.strata.items()):
            share = wilson(reports, audited).high if reports else zero_bound(audited)
            strata[key] = StratumLoss(
                population=population,
                audited=audited,
                reports=reports,
                upper=None if share is None else population * share,
            )
        bounds = [s.upper for s in strata.values()]
        return GateLoss(
            dropped=self.dropped,
            reports=self.reports,
            drawn=self.drawn,
            exact=self.exact,
            estimate=self.exact + self.ht,
            variance=self.variance,
            upper=None if None in bounds else self.exact + sum(b or 0.0 for b in bounds),
            strata=strata,
        )


# Versions that enter Stage 4 whatever the audit draw: their reports are observed, not sampled.
ENTERED_OTHERWISE: Final = ("git-dependency", "follow-on")


@dataclass
class _Campaign:
    """One campaign's labelled positives: (caught, all) by version, and its records and
    accounts. A record two campaigns share is counted in both."""

    versions: list[int] = field(default_factory=lambda: [0, 0])
    described: list[int] = field(default_factory=lambda: [0, 0])
    records: set[str] = field(default_factory=set)
    accounts: set[str] = field(default_factory=set)


# A numbered or lettered series of accounts: `name1`, `name2`; `namef9d6a`, `namef9d6b`.
_SERIES: Final = re.compile(r"(?<=\d)[a-z]$|\d+$")
_SHARED_ACCOUNTS: Final = frozenset({"GitHub Actions"})


def campaign_of(sample: LiveSample) -> str:
    """What a release is grouped by: its publisher account without the last number or letter of
    a series (`tpflagf9d6a` to `d`, four accounts of one attacker), else its package's name when
    the account is unknown or CI's own."""
    if sample.publisher is None or sample.publisher in _SHARED_ACCOUNTS:
        return sample.name
    account = sample.publisher.lower()
    return _SERIES.sub("", account) or account


@dataclass
class _Window:
    name: str
    start: datetime | None
    end: datetime | None
    versions: int = 0
    matrices: dict[str, _Matrix] = field(default_factory=dict)
    shapes: dict[str, _Matrix] = field(default_factory=dict)
    late: Counter[str] = field(default_factory=Counter)
    records: dict[str, bool] = field(default_factory=dict)
    confirmed: dict[str, list[int]] = field(default_factory=dict)
    described_records: set[str] = field(default_factory=set)
    described_accounts: set[str] = field(default_factory=set)
    uncaptured: list[int] = field(default_factory=lambda: [0, 0])
    campaigns: dict[str, _Campaign] = field(default_factory=dict)
    unresolved: dict[str, list[int]] = field(default_factory=dict)
    widened: list[int] = field(default_factory=lambda: [0, 0])
    accounts: dict[str, bool] = field(default_factory=dict)
    funnel_m: dict[str, Counter[str]] = field(default_factory=dict)
    funnel_b: dict[str, Counter[str]] = field(default_factory=dict)
    causes: dict[str, Counter[str]] = field(default_factory=dict)
    misses_watched: int = 0
    rules: dict[str, list[int]] = field(default_factory=dict)
    confirmations: int = 0
    self_known: int = 0
    verdicts: Counter[str] = field(default_factory=Counter)
    reasons: Counter[str] = field(default_factory=Counter)
    run_ids: set[str] = field(default_factory=set)
    rule_versions: dict[str, set[int]] = field(default_factory=dict)
    loss: dict[str, _Loss] = field(default_factory=dict)
    census: dict[str, Census] = field(default_factory=dict)
    via: Counter[str] = field(default_factory=Counter)


def evaluate_live(
    header: LiveDatasetHeader,
    samples: Iterable[LiveSample],
    *,
    dataset_sha256: str,
    windows: Sequence[LiveWindow] = DEFAULT_WINDOWS,
    d: int = DEFAULT_D,
) -> LiveReport:
    """Fold the dataset into a report, one sample at a time."""
    configs = configs_for(d)
    accumulators = [_Window(w.name, w.start, w.end) for w in windows]
    accumulators += [_Window(ALL, None, None), _Window(CATCH_UP, None, None)]
    by_name = {a.name: a for a in accumulators}
    for acc in accumulators:  # every matrix is in the report, empty or not
        acc.matrices = {c.name: _Matrix() for c in configs}
        acc.shapes = {"A": _Matrix(), "B": _Matrix()}
    settle = {c.d: header.as_of - timedelta(days=c.d) for c in configs}
    misses: list[Missed] = []
    malicious: list[str] = []
    unresolved: list[Unresolved] = []
    counted_by = next(c for c in configs if c.name == HEADLINE)
    timing_rows: dict[str, dict[str, datetime | None]] = {}
    for sample in samples:
        run = header.runs[sample.run_id]
        late = sample.published_at is not None and run.as_of - sample.published_at > CATCH_UP_SPAN
        targets = (
            [by_name[CATCH_UP]]
            if late
            else [by_name[ALL], *(by_name[w.name] for w in windows if w.contains(run.as_of))]
        )
        cells = {
            c.name: truth(
                sample,
                c.mode,
                settle_by=settle[c.d],
                weak_takedowns=c.weak,
                bound=c.bound,
                flagged=c.counted(sample),
            )
            for c in configs
        }
        headline = cells[HEADLINE]
        for acc in targets:
            _add(acc, sample, run, configs, cells, d)
        if headline == "M" and not late:
            malicious.append(f"{sample.name}@{sample.version}")
            if sample.confirmed is None:
                unresolved.append(
                    Unresolved(
                        name=sample.name,
                        version=sample.version,
                        run_id=sample.run_id,
                        reported=counted_by.counted(sample),
                        why=sample.unresolved_why,
                        osv=sample.osv,
                        tarball=sample.tarball,
                    )
                )
        if headline == "M" and not late and not counted_by.counted(sample):
            misses.append(
                Missed(
                    name=sample.name,
                    version=sample.version,
                    run_id=sample.run_id,
                    shape=sample.shape,
                    cause=miss_cause(sample, enforce=run.funnel == "enforce"),
                    osv=sample.osv,
                    verdict=sample.kind,
                    tarball=sample.tarball,
                    score=sample.score,
                    exit=sample.exit,
                    via=sample.via,
                )
            )
        if sample.osv and not sample.placeholder:
            for record in sample.osv:
                _timing_add(timing_rows, record, sample, run.as_of)
    return LiveReport(
        dataset=header.name,
        dataset_sha256=dataset_sha256,
        as_of=header.as_of,
        headline_d=d,
        windows={a.name: _freeze(a, header) for a in accumulators},
        timing=_timing(timing_rows),
        unfinished_runs=len(header.unfinished),
        unfinished_changes=sum(header.unfinished.values()),
        pending_runs=len(header.pending),
        misses=tuple(sorted(misses, key=lambda m: (m.run_id, m.name, m.version))),
        malicious=tuple(sorted(malicious)),
        unresolved=(
            tuple(sorted(unresolved, key=lambda u: (u.name, u.run_id, u.version)))
            if header.inputs.osv_text is not None
            else ()
        ),
        costs={r: run.cost for r, run in sorted(header.runs.items()) if run.cost is not None},
        feed_hours={
            r: run.window_hours if run.feed_hours is None else run.feed_hours
            for r, run in sorted(header.runs.items())
            if run.cost is not None
        },
    )


def _add(
    acc: _Window,
    sample: LiveSample,
    run: RunInfo,
    configs: Sequence[_Config],
    cells: Mapping[str, Cell | str],
    d: int,
) -> None:
    acc.versions += 1
    acc.run_ids.add(sample.run_id)
    acc.self_known += sample.self_known_only
    reviewed = sample.verdict is not None
    kind = sample.kind
    if kind is not None:
        acc.verdicts[counted(kind)] += 1
        if kind == "unverified":
            acc.reasons[sample.verdict_reason or "none"] += 1
    for c in configs:
        acc.matrices.setdefault(c.name, _Matrix()).add(cells[c.name], c.counted(sample), reviewed)
    headline = cells[HEADLINE]
    first = next((c for c in configs if c.name == HEADLINE), None)
    hit = first.counted(sample) if first else sample.headline_reported
    acc.shapes.setdefault(sample.shape, _Matrix()).add(headline, hit, reviewed)
    if sample.reported:
        acc.via[sample.via or "legacy"] += 1
    if sample.exit is not None:
        acc.loss.setdefault(sample.exit, _Loss()).add(sample, run.funnel == "enforce")
    elif sample.compare is not None and not sample.would_compare:
        # Only shadow mode compares beyond `would_compare`: exact, never drawn.
        acc.loss.setdefault(COMPARE_LOSS, _Loss()).add(sample, enforce=False)
    for rule in sample.rules:
        rule_id, _, rest = rule.partition("@")
        version = rest.split(":", 1)[0]
        if version.isdigit():
            acc.rule_versions.setdefault(rule_id, set()).add(int(version))
    if headline not in ("M", "B"):
        return
    funnel = acc.funnel_m if headline == "M" else acc.funnel_b
    for shape in (sample.shape, ALL):
        funnel.setdefault(shape, Counter()).update(funnel_steps(sample))
    if kind in SEEN and sample.confirmation_seen:
        acc.confirmations += 1
    if sample.headline_reported:
        column = 0 if headline == "M" else 1
        for rule_id in dict.fromkeys(r.split("@", 1)[0] for r in sample.rules):
            acc.rules.setdefault(rule_id, [0, 0])[column] += 1
    if headline != "M":
        return
    census = acc.census.get(sample.exit or PASSED, Census())
    acc.census[sample.exit or PASSED] = Census(
        positives=census.positives + 1,
        reported=census.reported + hit,
        operated=census.operated + sample.reported,
    )
    # Everything from here on as the matrix counts it: OSV's own rules are no catch either.
    for record in sample.osv:
        acc.records[record] = acc.records.get(record, False) or hit
    outcome = 0 if hit else 1
    source = sample.confirmed
    group = acc.unresolved if source is None else acc.confirmed
    group.setdefault(source or sample.unresolved_why, [0, 0])[outcome] += 1
    acc.described_records.update(sample.osv_described)
    if source is None and not sample.tarball:
        acc.uncaptured[outcome] += 1
    acc.widened[outcome] += sample.osv_widened is not None
    account = sample.publisher or "(unknown)"
    acc.accounts[account] = acc.accounts.get(account, False) or hit
    campaign = acc.campaigns.setdefault(campaign_of(sample), _Campaign())
    campaign.accounts.add(account)
    campaign.records.update(sample.osv)
    counts = [campaign.versions]
    if source == "osv":
        acc.described_accounts.add(account)
        counts.append(campaign.described)
    for pair in counts:
        pair[0] += hit
        pair[1] += 1
    if sample.osv and sample.published_at is not None and sample.osv_published is not None:
        lag = sample.osv_published - sample.published_at
        for days in D_SENSITIVITY:
            if lag > timedelta(days=days):
                acc.late[f"D{days}"] += 1
    if not hit:
        kind = "new" if sample.new else "update"
        cause = miss_cause(sample, enforce=run.funnel == "enforce")
        acc.causes.setdefault(cause, Counter())[kind] += 1
        acc.misses_watched += sample.watched


def _described(acc: _Window) -> DescribedRecall:
    caught, missed = acc.confirmed.get("osv", [0, 0])
    quoted, quoted_missed = acc.confirmed.get("reviewer", [0, 0])
    left, lost = (sum(pair[i] for pair in acc.unresolved.values()) for i in (0, 1))
    inside = {r: hit for r, hit in acc.records.items() if r in acc.described_records}
    outside = [hit for r, hit in acc.records.items() if r not in acc.described_records]
    accounts = [hit for a, hit in acc.accounts.items() if a in acc.described_accounts]
    with_quotes = None
    if quoted + quoted_missed:
        known = caught + missed + quoted + quoted_missed
        with_quotes = wilson(caught + quoted, known + acc.uncaptured[1])
    return DescribedRecall(
        by_version=wilson(caught, caught + missed),
        by_record=wilson(sum(inside.values()), len(inside)),
        by_account=wilson(sum(accounts), len(accounts)),
        with_quotes=with_quotes,
        largest=_largest_campaign(acc, inside, caught, caught + missed),
        unresolved_by_version=wilson(left, left + lost),
        unresolved_by_record=wilson(sum(outside), len(outside)),
        lowest=wilson(caught, caught + missed + quoted_missed + lost),
        confirmed_by={k: (v[0], v[1]) for k, v in sorted(acc.confirmed.items())},
        unresolved={
            k: (acc.unresolved[k][0], acc.unresolved[k][1])
            for k in UNRESOLVED
            if k in acc.unresolved
        },
        uncaptured=(acc.uncaptured[0], acc.uncaptured[1]),
    )


def _largest_campaign(
    acc: _Window, described: Mapping[str, bool], caught: int, versions: int
) -> LargestCampaign | None:
    """The campaign with the most described records, when it has more than one."""
    counts = {name: len(c.records & described.keys()) for name, c in acc.campaigns.items()}
    name = min(counts, key=lambda n: (-counts[n], n), default=None)
    if name is None or counts[name] < 2:
        return None
    one = acc.campaigns[name]
    own = [hit for r, hit in described.items() if r in one.records]
    rest = [hit for r, hit in described.items() if r not in one.records]
    others = [hit for r, hit in acc.records.items() if r not in one.records]
    hits, positives = (sum(c.versions[i] for c in acc.campaigns.values()) for i in (0, 1))
    return LargestCampaign(
        name=name,
        accounts=len(one.accounts),
        described=wilson(sum(own), len(own)),
        described_by_version=wilson(caught - one.described[0], versions - one.described[1]),
        described_by_record=wilson(sum(rest), len(rest)),
        headline_by_version=wilson(hits - one.versions[0], positives - one.versions[1]),
        headline_by_record=wilson(sum(others), len(others)),
    )


def _freeze(acc: _Window, header: LiveDatasetHeader) -> WindowReport:
    runs = [header.runs[r] for r in sorted(acc.run_ids)]
    stage4 = Counter(f"{r.stage4_version}/{r.stage4_rules}" for r in runs)
    pipeline = Counter(r.pipeline for r in runs if r.pipeline)
    conflicts = {k: sorted(v) for k, v in sorted(acc.rule_versions.items()) if len(v) > 1}
    return WindowReport(
        name=acc.name,
        start=acc.start,
        end=acc.end,
        versions=acc.versions,
        matrices={k: m.freeze() for k, m in acc.matrices.items()},
        by_shape={k: m.freeze() for k, m in sorted(acc.shapes.items())},
        late_labels={f"D{d}": acc.late[f"D{d}"] for d in D_SENSITIVITY},
        recall_by_record=wilson(sum(acc.records.values()), len(acc.records)),
        recall_by_account=wilson(sum(acc.accounts.values()), len(acc.accounts)),
        described=_described(acc) if header.inputs.osv_text is not None else None,
        widened=(acc.widened[0], acc.widened[1]),
        funnel_malicious={
            k: {s: v[s] for s in GATE_STEPS} for k, v in sorted(acc.funnel_m.items())
        },
        funnel_benign={k: {s: v[s] for s in GATE_STEPS} for k, v in sorted(acc.funnel_b.items())},
        miss_causes={
            c: dict(sorted(acc.causes[c].items())) for c in MISS_CAUSES if c in acc.causes
        },
        misses_watched=acc.misses_watched,
        rules_tp_fp=dict(sorted(acc.rules.items())),
        verdicts_after_confirmation=acc.confirmations,
        self_known_only=acc.self_known,
        verdicts={k: acc.verdicts[k] for k in KINDS},
        unverified_reasons={k: acc.reasons[k] for k in (*REASONS, "none") if acc.reasons[k]},
        rule_sets=RuleSets(
            runs=len(runs),
            stage4=dict(sorted(stage4.items())),
            pipeline=dict(sorted(pipeline.items())),
            unrecorded_pipeline=sum(1 for r in runs if not r.pipeline),
            conflicting_rules=conflicts,
            single_version=len(stage4) <= 1 and len(pipeline) <= 1 and not conflicts,
        ),
        gate_loss={g: acc.loss[g].freeze() for g in LOSS_ROWS if g in acc.loss},
        positives_by_exit={g: acc.census[g] for g in (*EXITS, PASSED) if g in acc.census},
        reports_via=dict(sorted(acc.via.items())),
    )


def _timing_add(
    rows: dict[str, dict[str, datetime | None]], record: str, sample: LiveSample, capture: datetime
) -> None:
    row = rows.setdefault(
        record,
        {
            "capture": capture,
            "publish": sample.published_at,
            "osv": sample.osv_published,
            "first_set": _set_time(sample.osv_first_set),
            "takedown": sample.takedown,
        },
    )
    for key, value in (
        ("capture", capture),
        ("publish", sample.published_at),
        ("takedown", sample.takedown),
    ):
        old = row[key]
        if value is not None and (old is None or value < old):
            row[key] = value
    first = _set_time(sample.osv_first_set)
    if first is not None and (row["first_set"] is None or first < row["first_set"]):
        row["first_set"] = first


def _set_time(label_id: str | None) -> datetime | None:
    if label_id is None:
        return None
    return datetime.strptime(label_id, "%Y%m%dT%H%M%SZ").replace(tzinfo=UTC)


TIMINGS: Final = (
    ("publish -> capture", "publish", "capture"),
    ("capture -> OSV published", "capture", "osv"),
    ("capture -> first label set with it", "capture", "first_set"),
    ("capture -> npm takedown", "capture", "takedown"),
)


def _timing(rows: Mapping[str, Mapping[str, datetime | None]]) -> dict[str, Timing]:
    """Per OSV record, from its versions' earliest capture (a run's `as_of`)."""
    result = {}
    for label, start, end in TIMINGS:
        hours = sorted(
            (b - a).total_seconds() / 3600
            for row in rows.values()
            if (a := row[start]) is not None and (b := row[end]) is not None
        )
        result[label] = _stats(hours)
    return result


def _stats(values: Sequence[float]) -> Timing:
    if not values:
        return Timing(n=0, median_h=None, p75_h=None, max_h=None)
    n = len(values)
    middle = (values[(n - 1) // 2] + values[n // 2]) / 2
    return Timing(
        n=n,
        median_h=round(middle, 1),
        p75_h=round(values[min(n - 1, math.ceil(0.75 * n) - 1)], 1),
        max_h=round(values[-1], 1),
    )


# --- output --------------------------------------------------------------------------------


MATRIX_TITLES: Final = {
    "strict": "Malicious, strict truth (verdict wins; headline)",
    "strict/best": "Malicious, best case (unverified as the pipeline decided)",
    "strict/worst": "Malicious, worst case (unverified the opposite)",
    "behaviour": "Behaviour truth, legacy unwanted a positive (window B continuity)",
    "behaviour/best": "Behaviour truth, best case",
    "behaviour/worst": "Behaviour truth, worst case",
    "osv": "OSV truth (OSV wins; verdict-only malicious kept)",
    "osv-only": "OSV only (verdicts ignored)",
    "strict+takedowns": "Strict truth + takedowns as weak positives (sensitivity)",
    "strict/rescored": "Strict truth, flagged = current report after re-scores (recall)",
    "operated": "Strict truth, flagged = any report, audit catches included (operated)",
}
# The rows of reports written before decision 0031, when behaviour truth was the headline.
LEGACY_TITLES: Final = {
    "behaviour+takedowns": "Behaviour truth + takedowns as weak positives (sensitivity)",
    "behaviour/rescored": "Behaviour truth, flagged = current report after re-scores (recall)",
}
SECONDARY: Final = "behaviour"  # kept beside the headline, for continuity with window B
CONSERVATIVE: Final = "osv"  # the view no reviewer verdict can clear


def matrix_title(key: str) -> str:
    """A matrix's row title (`MATRIX_TITLES`; the D sensitivity rows by their D)."""
    if key in MATRIX_TITLES or key in LEGACY_TITLES:
        return MATRIX_TITLES.get(key) or LEGACY_TITLES[key]
    for prefix, title in (
        ("strict/D", "Strict truth, D = "),
        ("behaviour/D", "Behaviour truth, D = "),
    ):
        if key.startswith(prefix):
            return title + key.removeprefix(prefix)
    return key


def render_live_markdown(report: LiveReport) -> str:
    """The report as Markdown; rule ids and fingerprints are escaped as untrusted text."""
    out = [
        f"# Live evaluation `{report.dataset}`",
        "",
        f"Labels as of {report.as_of:%Y-%m-%d %H:%MZ}; headline benign delay D = "
        f"{report.headline_d} days; dataset sha256 `{report.dataset_sha256[:16]}`.",
        f"Operational loss: {report.unfinished_runs} runs that never finished "
        f"({report.unfinished_changes:,} changes); {report.pending_runs} runs still pending.",
    ]
    for window in report.windows.values():
        if window.versions == 0:
            continue
        span = (
            f" ({window.start:%Y-%m-%d} to {window.end:%Y-%m-%d}, end exclusive)"
            if window.start and window.end
            else ""
        )
        out += ["", f"## Window {window.name}{span}", "", f"{window.versions:,} versions."]
        out += [
            "",
            "| Matrix | TP | FP | FN | TN | Recall | Precision | FP rate | Excluded |",
            "|---|---|---|---|---|---|---|---|---|",
        ]
        for key, m in window.matrices.items():
            title = matrix_title(key)
            excluded = ", ".join(f"{k} {v:,}" for k, v in m.excluded.items()) or "-"
            out.append(
                f"| {title} | {m.tp:,} | {m.fp:,} ({m.fp_unreviewed:,} unreviewed) | {m.fn:,} "
                f"| {m.tn:,} | {percent(m.recall)} | {percent(m.precision)} | {percent(m.fpr)} "
                f"| {excluded} |"
            )
        out += [
            "",
            "| Shape | TP | FP | FN | TN | Recall | Precision |",
            "|---|---|---|---|---|---|---|",
        ]
        for shape, m in window.by_shape.items():
            out.append(
                f"| {shape} | {m.tp:,} | {m.fp:,} | {m.fn:,} | {m.tn:,} | {percent(m.recall)} "
                f"| {percent(m.precision)} |"
            )
        out += [
            "",
            f"Recall by unit: version {percent(window.matrices[HEADLINE].recall)}, "
            f"OSV record {percent(window.recall_by_record)}, "
            f"publisher account {percent(window.recall_by_account)}.",
            *_described_lines(window),
            "Labels later than D days after the release: "
            + ", ".join(f"{k} {v}" for k, v in window.late_labels.items())
            + f". Verdicts recorded after a confirmation was public: "
            f"{window.verdicts_after_confirmation}. Reported only by the package's own OSV "
            f"record (flagged only where a verdict decides): {window.self_known_only}.",
            "Verdicts: "
            + ", ".join(f"{v:,} {k}" for k, v in window.verdicts.items())
            + (
                " (unverified: "
                + ", ".join(f"{k} {v:,}" for k, v in window.unverified_reasons.items())
                + ")"
                if window.unverified_reasons
                else ""
            )
            + ".",
            "",
            "| Gate steps | " + " | ".join(GATE_STEPS) + " |",
            "|---|" + "---|" * len(GATE_STEPS),
        ]
        for label, funnel in (
            ("malicious", window.funnel_malicious),
            ("benign", window.funnel_benign),
        ):
            for shape, steps in funnel.items():
                out.append(
                    f"| {label} {shape} | "
                    + " | ".join(f"{steps.get(s, 0):,}" for s in GATE_STEPS)
                    + " |"
                )
        if window.miss_causes:
            out += ["", "| Why missed | New | Update |", "|---|---|---|"]
            for cause, kinds in window.miss_causes.items():
                out.append(f"| {cause} | {kinds.get('new', 0)} | {kinds.get('update', 0)} |")
            out.append(f"\n{window.misses_watched} of the misses are watched packages.")
        out += _gate_lines(window)
        sets = window.rule_sets
        out += [
            "",
            f"Rule sets: {sets.runs} runs; Stage 4 "
            + ", ".join(f"{text(k)} x{v}" for k, v in sets.stage4.items())
            + f"; full fingerprints recorded for {sets.runs - sets.unrecorded_pipeline} runs "
            f"({len(sets.pipeline)} distinct); rules with more than one version: "
            + (", ".join(f"{text(k)} {v}" for k, v in sets.conflicting_rules.items()) or "none")
            + f". **Single rule version: {'yes' if sets.single_version else 'no'}.**",
        ]
        if window.rules_tp_fp:
            top = sorted(window.rules_tp_fp.items(), key=lambda kv: (-kv[1][0] - kv[1][1], kv[0]))
            out += ["", "| Rule | TP | FP |", "|---|---|---|"]
            out += [f"| {text(k)} | {tp} | {fp} |" for k, (tp, fp) in top[:20]]
    out += _unresolved_lines(report)
    out += [
        "",
        "## Label timing (per OSV record, hours)",
        "",
        "| Interval | n | median | p75 | max |",
        "|---|---|---|---|---|",
    ]
    for label, t in report.timing.items():
        out.append(f"| {label} | {t.n} | {t.median_h} | {t.p75_h} | {t.max_h} |")
    if any(isinstance(g, dict) and g.get("days") for g in report.sample_bound.values()):
        out += _sample_lines(report.sample_bound)
    out += _cost_lines(report)
    out += [
        "",
        f"{len(report.misses)} labeled-malicious versions were missed "
        "(`kitsunox live misses` lists them for adjudication).",
    ]
    return "\n".join(out) + "\n"


def fraction(rate: Rate) -> str:
    """`113/171 = 66.1% [58.7%-72.8%]`."""
    return f"{rate.k}/{rate.n} = {percent(rate)}" if rate.n else "0/0"


def _described_lines(window: WindowReport) -> list[str]:
    """The second recall under the headline's, with the headline's own counts first."""
    if window.described is None:
        return [
            "",
            "Recall on records that describe a behaviour: not measured (no OSV text kept).",
            "",
        ]
    d = window.described
    by = ", ".join(f"{k} {v[0]} caught {v[1]} missed" for k, v in d.confirmed_by.items()) or "none"
    why = ", ".join(f"{k} {v[0]} caught {v[1]} missed" for k, v in d.unresolved.items()) or "none"
    out = [
        "",
        "| Recall | By version | By OSV record | By publisher account |",
        "|---|---|---|---|",
        f"| **Headline: every labelled release** | {fraction(window.matrices[HEADLINE].recall)} "
        f"| {fraction(window.recall_by_record)} | {fraction(window.recall_by_account)} |",
        f"| On records that describe a behaviour | {fraction(d.by_version)} "
        f"| {fraction(d.by_record)} | {fraction(d.by_account)} |",
    ]
    if (one := d.largest) is not None:
        out += [
            f"| Headline without the largest campaign | {fraction(one.headline_by_version)} "
            f"| {fraction(one.headline_by_record)} | |",
            f"| Described without it | {fraction(one.described_by_version)} "
            f"| {fraction(one.described_by_record)} | |",
        ]
    out += [
        f"| Unresolved: payload not confirmed | {fraction(d.unresolved_by_version)} "
        f"| {fraction(d.unresolved_by_record)} | |",
        "",
    ]
    if one is not None:
        out += [
            f"The largest campaign is `{text(one.name)}` ({one.accounts} "
            f"account{'s' if one.accounts != 1 else ''}): {one.described.k} of its "
            f"{one.described.n} described records were caught, of {d.by_record.n} in all. One "
            "attacker's releases are caught or missed together, so the intervals, which take each "
            "release for independent, are too narrow.",
            "",
        ]
    quotes = (
        f"With the reviewers' quotes, by version: {fraction(d.with_quotes)}, the "
        f"{d.uncaptured[1]} unresolved misses that were never stored counted as misses. "
        if d.with_quotes is not None
        else ""
    )
    out += [
        f"Payload confirmed by: {by}. Unresolved: {why}. If every unresolved release had a "
        "payload the recall is the headline's; the lowest it can be (every unresolved miss had "
        f"one, no unresolved catch did) is {fraction(d.lowest)}. A description may be about "
        "another version of the package, and malware that gets one may be the easier kind to find.",
        f"{quotes}Of the unresolved releases, {d.uncaptured[0]} caught and {d.uncaptured[1]} "
        "missed have no stored tarball, so no reviewer can ever quote them. Mixed into the number "
        "on described records, quotes would leave those out for good and keep it above the "
        "headline, so they are not part of it.",
        f"In the headline only because OSV widened a record after the release: "
        f"{window.widened[0]} caught, {window.widened[1]} missed.",
        "",
    ]
    return out


def _unresolved_lines(report: LiveReport) -> list[str]:
    """Every unresolved release by name, caught and missed in one list."""
    if not report.unresolved:
        return []
    groups: dict[tuple[str, bool, str, bool, tuple[str, ...]], list[str]] = {}
    for u in report.unresolved:
        groups.setdefault((u.name, u.reported, u.why, u.tarball, u.osv), []).append(u.version)
    out = [
        "",
        f"## Unresolved: {len(report.unresolved)} labelled releases with no confirmed payload",
        "",
        "All of them count in the headline. A reviewer settles one that was captured with "
        "`kitsunox live quote`; go down the list as it is, caught and missed alike.",
        "",
        "| Package | Versions | Reported | Why unresolved | Tarball | OSV |",
        "|---|---|---|---|---|---|",
    ]
    for (name, reported, why, tarball, osv), versions in groups.items():
        out.append(
            f"| {text(name)} | {', '.join(text(v) for v in versions)} "
            f"| {'yes' if reported else 'no'} | {why} "
            f"| {'captured' if tarball else 'not captured'} | {text(', '.join(osv)) or '-'} |"
        )
    return out


def _gate_lines(window: WindowReport) -> list[str]:
    """The window's funnel tables: reports by `via`, each gate's loss, labelled positives by
    exit."""
    if (
        not window.gate_loss
        and not window.positives_by_exit
        and set(window.reports_via) <= {"legacy"}
    ):
        return []
    reports = sum(window.reports_via.values())
    out = [
        "",
        "Reports by how enforce mode reaches them: "
        + (", ".join(f"{k} {v:,}" for k, v in window.reports_via.items()) or "none")
        + ".",
    ]
    if window.gate_loss:
        out += [
            "",
            "| Gate | Dropped | Reports lost (via audit) | Of them drawn | Exact | Estimate "
            "| SD | 95% upper | Share of reports |",
            "|---|---|---|---|---|---|---|---|---|",
        ]
        for gate, loss in window.gate_loss.items():
            upper = "n/a" if loss.upper is None else f"{loss.upper:.1f}"
            share = f"{loss.estimate / reports:.2%}" if reports else "n/a"
            out.append(
                f"| {gate} | {loss.dropped:,} | {loss.reports:,} | {loss.drawn:,} "
                f"| {loss.exact:,} | {loss.estimate:.1f} | {math.sqrt(loss.variance):.1f} "
                f"| {upper} | {share} |"
            )
        strata = [(g, k, s) for g, loss in window.gate_loss.items() for k, s in loss.strata.items()]
        if strata:
            out += [
                "",
                "| Enforce stratum | Dropped | Audited | Reported | 95% upper |",
                "|---|---|---|---|---|",
            ]
            for _, key, stratum in strata:
                upper = "n/a" if stratum.upper is None else f"{stratum.upper:.1f}"
                out.append(
                    f"| {key} | {stratum.population:,} | {stratum.audited:,} "
                    f"| {stratum.reports:,} | {upper} |"
                )
    if window.positives_by_exit:
        out += [
            "",
            "| Labelled positives by exit | Positives | Reported (headline) | Reported (any) |",
            "|---|---|---|---|",
        ]
        for exit_, census in window.positives_by_exit.items():
            out.append(
                f"| {exit_} | {census.positives:,} | {census.reported:,} | {census.operated:,} |"
            )
    return out


COST_COLUMNS: Final = (
    ("triaged", "Triaged"),
    ("read2", "Stage 2 read"),
    ("stage2", "Stage 2 (enforce)"),
    ("read3", "Stage 3 read"),
    ("stage3", "Stage 3 (enforce)"),
    ("stage4", "Stage 4 work (enforce)"),
    ("audits", "Audits (enforce)"),
    ("compared", "Compared"),
    ("would_compare", "Would compare (enforce)"),
)


def _cost_lines(report: LiveReport) -> list[str]:
    """What enforce mode would cost, per funnel run and per feed-hour over all of them."""
    if not report.costs:
        return []
    hours = sum(report.feed_hours.values())
    totals: Counter[str] = Counter()
    rows = []
    for run_id, cost in report.costs.items():
        values = cost.model_dump()
        totals.update(values)
        rows.append(
            f"| {run_id} | {report.feed_hours.get(run_id, 0):g} | "
            + " | ".join(f"{values[k]:,}" for k, _ in COST_COLUMNS)
            + " |"
        )
    per_hour = " | ".join(f"{totals[k] / hours:,.1f}" if hours else "n/a" for k, _ in COST_COLUMNS)
    return [
        "",
        "## What enforce mode would cost (funnel runs)",
        "",
        "| Run | Feed hours | " + " | ".join(t for _, t in COST_COLUMNS) + " |",
        "|---|---|" + "---|" * len(COST_COLUMNS),
        f"| per feed-hour | {hours:g} | {per_hour} |",
        *rows,
    ]


def _sample_lines(bound: Mapping[str, object]) -> list[str]:
    """The review sample's upper bounds on unlabeled malware (`sample.sample_bound`)."""
    out = [
        "",
        "## Review sample: malicious versions nobody labeled (95% upper bounds)",
        "",
        "| Group | Stratum | Population | Sampled | Reviewed | Malicious | Upper bound |",
        "|---|---|---|---|---|---|---|",
    ]
    for group, raw in bound.items():
        if not isinstance(raw, dict) or not raw.get("days"):
            continue
        strata = raw.get("strata")
        for name, b in (strata if isinstance(strata, dict) else {}).items():
            upper = b.get("upper")
            out.append(
                f"| {group} | {name} | {b.get('population', 0):,} | {b.get('sampled', 0)} "
                f"| {b.get('reviewed', 0)} | {b.get('malicious', 0)} "
                f"| {'n/a' if upper is None else f'{upper:.2%}'} |"
            )
        share = raw.get("upper_share")
        if isinstance(share, float):
            out.append(
                f"| {group} | weighted | | | | | {share:.2%} (≤ {raw.get('upper_versions')} "
                "versions) |"
            )
    return out


class LogLine(Record):
    """One line of `<live>/log.jsonl` per build."""

    built_at: datetime
    dataset: str
    dataset_sha256: str
    label_set: str
    versions: int
    headline: Truth = Field(
        default="behaviour",
        description="The truth `malicious`, `recall` and `precision` use: `strict` since "
        "decision 0031, `behaviour` (malicious or unwanted) in older lines.",
    )
    malicious: int = Field(description="Positive versions under the headline truth.")
    reported_malicious: int = Field(description="Of those, reported.")
    recall: float | None
    precision: float | None
    strict_malicious: int | None = Field(
        default=None, description="Malicious versions alone (the strict matrix)."
    )
    strict_reported: int | None = Field(default=None, description="Of those, reported.")
    unverified: int | None = Field(
        default=None, description="Versions left out of both matrices: an unverified verdict."
    )
    newly_labeled: int = Field(description="Headline positives not in the previous build.")
    newly_reported: int = Field(default=0, description="Of those, how many were reported.")
    sample_unreviewed: int = Field(
        default=0, description="Sampled versions with no verdict yet (any time)."
    )


def live_paths(live: Path, dataset: str) -> tuple[Path, Path]:
    return live / "reports" / f"{dataset}.json", live / "reports" / f"{dataset}.md"


def write_live_report(
    live: Path,
    report: LiveReport,
    markdown: str,
    *,
    built_at: datetime,
    sample_unreviewed: int = 0,
) -> LogLine:
    """Write the report and its Markdown, and append a line to the results log (skipped when
    the same dataset was logged last)."""
    json_path, md_path = live_paths(live, report.dataset)
    atomic_write(md_path, markdown.encode())
    headline = report.windows[ALL].matrices[HEADLINE]
    strict = report.windows[ALL].matrices["strict"]
    malicious = headline.tp + headline.fn
    log_path = live / "log.jsonl"
    previous = read_log(log_path)
    known = _malicious_keys(live, previous[-1].dataset) if previous else set()
    new = set(report.malicious) - known
    missed = {f"{m.name}@{m.version}" for m in report.misses}
    atomic_write(json_path, report.model_dump_json(indent=2).encode() + b"\n")
    line = LogLine(
        built_at=built_at,
        dataset=report.dataset,
        dataset_sha256=report.dataset_sha256,
        label_set=report.dataset.removeprefix("live-"),
        versions=report.windows[ALL].versions,
        headline=HEADLINE,
        malicious=malicious,
        reported_malicious=headline.tp,
        recall=headline.recall.value,
        precision=headline.precision.value,
        strict_malicious=strict.tp + strict.fn,
        strict_reported=strict.tp,
        unverified=headline.excluded.get("unverified", 0),
        newly_labeled=len(new),
        newly_reported=len(new - missed),
        sample_unreviewed=sample_unreviewed,
    )
    if not previous or previous[-1].dataset_sha256 != line.dataset_sha256:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        with log_path.open("a", encoding="utf-8") as handle:
            handle.write(line.model_dump_json() + "\n")
    return line


def _malicious_keys(live: Path, dataset: str) -> set[str]:
    """Versions labeled malicious (headline truth) in a dataset's report."""
    path = live_paths(live, dataset)[0]
    try:
        return set(LiveReport.load_json(path.read_bytes()).malicious)
    except OSError, ValueError:
        return set()


def read_log(path: Path) -> list[LogLine]:
    if not path.exists():
        return []
    lines = []
    for raw in path.read_bytes().splitlines():
        try:
            lines.append(LogLine.model_validate_json(raw))
        except ValueError:
            continue
    return lines


def funnel_window(header: LiveDatasetHeader) -> LiveWindow | None:
    """The funnel's window (`FUNNEL_WINDOW`): from the first run whose ledger records the gates
    to the end of the day of the newest run; None before any."""
    funnel = [run.as_of for run in header.runs.values() if run.funnel is not None]
    if not funnel:
        return None
    last = max(run.as_of for run in header.runs.values()).astimezone(UTC)
    end = datetime(last.year, last.month, last.day, tzinfo=UTC) + timedelta(days=1)
    return LiveWindow(name=FUNNEL_WINDOW, start=min(funnel), end=end)


def run_live_eval(
    sources: LiveSources,
    *,
    built_at: datetime,
    label_set_id: str | None = None,
    windows: Sequence[LiveWindow] = DEFAULT_WINDOWS,
    d: int = DEFAULT_D,
) -> tuple[LiveReport, LogLine, Path]:
    """Build the dataset, evaluate it, write the report, its Markdown and a log line.
    `built_at` only goes into the log."""
    header, path, sha = build_live_dataset(sources, label_set_id=label_set_id)
    funnel = funnel_window(header)
    if funnel is not None and all(w.name != funnel.name for w in windows):
        windows = (*windows, funnel)
    _, samples = read_live_dataset(path)
    report = evaluate_live(header, samples, dataset_sha256=sha, windows=windows, d=d)
    bound = sample_bound(
        read_samples(sources.live),
        _verdicts(sources, header.as_of)[0],
        {w.name: (w.start.date(), w.end.date()) for w in windows},
    )
    report = report.model_copy(update={"sample_bound": bound})
    reviewed = current(read_verdicts(sources.data_root, sources.ecosystem))
    unreviewed = sum(
        (v.name, v.version) not in reviewed for s in read_samples(sources.live) for v in s.versions
    )
    line = write_live_report(
        sources.live,
        report,
        render_live_markdown(report),
        built_at=built_at,
        sample_unreviewed=unreviewed,
    )
    return report, line, path


def audit_catch(row: LedgerRow) -> bool:
    """An audited version (enforce mode's audit draw carries it into Stage 4: `entered`
    `audit`, or every drop drawn) that was flagged: reported, a stage flagged it (Stage 1's
    rules, Stage 2 or 3), or a finding reached MEDIUM. Its tarball and base are what an
    audit's measure of a gate's loss rests on, so the hold keeps them (`audit`)."""
    if not (row.audit_selected or row.entered == "audit"):
        return False
    if row.reported or row.forwarded or row.s1 == "rules" or "flagged" in (row.s2, row.s3):
        return True
    return any(rule.rpartition(":")[2] in _SEVERE for rule in row.rules)


def hold_requests(data_root: Path, live: Path) -> list[tuple[str, HeldBlob]]:
    """What live evaluation asks the label hold (`core.retention`) to keep: the tarballs (and
    diff bases) of reported versions in runs not pruned yet, of audited versions there that
    were flagged (`audit`, `audit_catch`), of the review samples, and, for good, of every
    version the newest live report labels malicious and of every version whose current
    reviewer verdict is malicious (2026-11-12: the report lags the verdict by days, so a
    malicious version could otherwise leave the 30-day hold before it was labeled). A labelled
    audited version is held as `labeled`, which outranks `audit`."""
    runs = data_root / "runs"
    labeled: set[str] = set()
    entries = read_log(live / "log.jsonl")
    if entries:
        try:
            report = LiveReport.load_json(live_paths(live, entries[-1].dataset)[0].read_bytes())
            labeled = set(report.malicious)
        except OSError, ValueError:
            labeled = set()
    verdict_malicious: dict[str, set[str]] = {}

    def judged_malicious(ecosystem: str) -> set[str]:
        if ecosystem not in verdict_malicious:
            verdict_malicious[ecosystem] = {
                f"{name}@{version}"
                for (name, version), record in current(read_verdicts(data_root, ecosystem)).items()
                if record.verdict == "malicious"
            }
        return verdict_malicious[ecosystem]

    found: list[tuple[str, HeldBlob]] = []

    def add(
        sha: str | None,
        size: int | None,
        why: HoldReason,
        ref: str,
        run_id: str,
        until: datetime | None,
    ) -> None:
        if sha is not None:
            found.append(
                (sha, HeldBlob(until=until, size=size or 0, reason=why, ref=ref, run_id=run_id))
            )

    for lg in ledgers(live):
        header = lg.header
        recent = not (runs / header.run_id / "retention.json").exists()
        forever = labeled | judged_malicious(header.ecosystem)
        if not (recent or forever):
            continue
        until = header.as_of + timedelta(days=HOLD_DAYS)
        for row in lg.rows():
            ref = f"{row.name}@{row.version}"
            why: HoldReason | None = (
                "labeled"
                if ref in forever
                else "reported"
                if recent and row.reported
                else "audit"
                if recent and audit_catch(row)
                else None
            )
            if why is None:
                continue
            keep = None if why == "labeled" else until
            add(row.tarball, row.tarball_size, why, ref, header.run_id, keep)
            add(row.base_tarball, row.base_tarball_size, why, ref, header.run_id, keep)
    for sample in read_samples(live):
        until = datetime(sample.day.year, sample.day.month, sample.day.day, tzinfo=UTC)
        for v in sample.versions:
            ref = f"{v.name}@{v.version}"
            add(
                v.tarball,
                v.tarball_size,
                "sample",
                ref,
                v.run_id,
                until + timedelta(days=HOLD_DAYS),
            )
            add(v.base_tarball, None, "sample", ref, v.run_id, until + timedelta(days=HOLD_DAYS))
    return found
