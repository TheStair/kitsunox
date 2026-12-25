"""The review queue: every run's report over the last few days, one entry per review item.

A run's `report.json` lists reported *versions*. Across runs that has two problems:

- **Packages that release often** fill the list: 27 `@lightdash/cli` versions in one day were 27
  entries. The queue groups them into **review items** (`reporting.items`, decision 0036):
  the releases of one package on one UTC day, a follow-on nested in its parent's item, and
  the releases of one repository on one day with identical deciding evidence. One entry per
  item, with every reported version (and its package) and how many versions each rule fired
  on. The queue counts items, the replay's M2 unit, over every reported release: a shadow-mode
  gate loss is an item like any other, and so is a release only an audit draw reported
  (decision 0030), which M2 counts apart: the queue is what a reviewer reads, so nothing
  reported is held out of it.
- **Chained runs overlap** (15 minutes, `CHAIN_OVERLAP`), so the same version can be reported
  twice. Each version counts once, from its strongest sighting (severity, then score; the
  earliest run on a tie): a later run may have known more, and a missed attack costs more than
  a false positive. (Evaluation datasets keep the earliest sighting; that is about labels.)

An item's day is the day of the run that first reported its first release; a version's page
is its strongest sighting's. A follow-on whose parent is not in the queue (outside the window,
or already given a verdict) is an item of its own, marked as a follow-on.

Versions a reviewer has given a verdict (`reporting.verdicts`: malicious, benign or unverified;
a legacy `unwanted` one counts as benign, decision 0031) are left out; the counts say how many,
and the verdict tally rides along.

**Like a cleared version:** a queued version whose package has a version reviewed benign with
the same publisher and the same rules carries that version in `like`. It is a hint to speed the
review, never a verdict: the version stays in the queue (a benign 1.1.1 and a malicious 1.1.2 of
`calculator-preinstall-hook-demo` had one publisher; only their rules differed).

**Confirmed after the fact** (`evaluation.confirmations`): a version the registry later removed
as malware, or that an OSV `MAL-` record covers, carries those confirmations, in the queue and
in `confirmed` for versions with a verdict. They are a check on the pipeline and the reviewer,
never part of a score: a benign verdict that is later confirmed is a missed attack to read again.

The queue is a pure function of the reports and the verdict log it reads: `as_of` is the newest
report's, never the clock, and the output is sorted, so the same files always give the same
bytes. It is written
to `data/queue/queue.json` (canonical) and `data/queue/index.md`, whose version links point at
each run's per-version pages. Package strings are untrusted and go through `markdown.text`.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import ClassVar, Final

from pydantic import Field

from kitsunox.core.models import Persisted, Record, Severity
from kitsunox.core.run import DataDir, RunManifest
from kitsunox.evaluation.confirmations import Confirmation, Confirmations, load_confirmations
from kitsunox.reporting.items import ItemRelease, is_follow_on, review_items
from kitsunox.reporting.markdown import page_name, text
from kitsunox.reporting.report import REPORT_DIR, Report, ReportEntry
from kitsunox.reporting.verdicts import (
    KINDS,
    VerdictRecord,
    counted,
    current,
    entry_rules,
    read_verdicts,
    tally,
)
from kitsunox.util.files import atomic_write

QUEUE_DIR: Final = "queue"
VERSIONS_SHOWN: Final = 6
RULES_SHOWN: Final = 4
_ORDER: Final = list(Severity)


class QueueVersion(Record):
    name: str = Field(description="The package (an item may hold several).")
    version: str
    run_id: str
    rank: int = Field(description="Rank in that run's report.")
    score: float
    severity: Severity
    published_at: datetime | None
    page: str = Field(description="The version's page, relative to the queue directory.")
    confirmed: tuple[Confirmation, ...] = Field(
        default=(), description="Registry takedowns and OSV records since (not in any score)."
    )
    like: str | None = Field(
        default=None,
        description="A version of the package reviewed benign with the same publisher and "
        "the same rules (a hint, not a verdict).",
    )
    follow_on_of: str | None = Field(
        default=None,
        description="The previous version of the package, when this one carries a MEDIUM "
        "`correlate.follow-on`: it repeats that version's flagged code.",
    )


class RuleCount(Record):
    rule_id: str
    versions: int = Field(description="Reported versions of the package this rule fired on.")


class QueueEntry(Record):
    """One review item (`reporting.items`)."""

    rank: int
    item: str = Field(description="The item's id: its first release, `name@version`.")
    day: date = Field(description="The UTC day of the run that first reported the item.")
    name: str = Field(description="The package of its highest-scoring version.")
    packages: tuple[str, ...] = Field(description="Its packages, `name` first, then by name.")
    repository: str | None = Field(
        description="With several packages: the repository whose releases share identical "
        "deciding evidence that day."
    )
    score: float  # the highest among its versions
    severity: Severity  # the highest among its versions
    watched: bool
    first_published: datetime | None
    last_published: datetime | None
    versions: tuple[QueueVersion, ...]  # newest first
    rules: tuple[RuleCount, ...]  # most versions first

    @property
    def confirmed(self) -> bool:
        return any(v.confirmed for v in self.versions)


class ConfirmedVerdict(Record):
    """A version with a verdict that someone else has since called malware."""

    name: str
    version: str
    verdict: str
    run_id: str
    rank: int
    confirmed: tuple[Confirmation, ...]


class Queue(Persisted):
    """Schema 2 (step 4 W16): one entry per review item, not per package."""

    SCHEMA_VERSION: ClassVar[int] = 2
    schema_version: int = 2
    ecosystem: str
    as_of: datetime = Field(description="The newest report's `as_of`.")
    since: datetime = Field(description="Reports with an `as_of` after this are included.")
    runs: tuple[str, ...]
    skipped: tuple[str, ...] = Field(description="Reports that could not be read.")
    items: int = Field(description="Review items (entries).")
    packages: int = Field(description="Packages over all items.")
    versions: int
    by_severity: dict[str, int] = Field(description="Items by their highest severity.")
    entries: tuple[QueueEntry, ...]
    reviewed: int = Field(default=0, description="Versions left out: a verdict was recorded.")
    verdicts: dict[str, int] = Field(
        default_factory=dict, description="Versions per verdict, over the whole verdict log."
    )
    confirmed: tuple[ConfirmedVerdict, ...] = Field(
        default=(), description="Versions with a verdict confirmed since, by verdict and name."
    )


def build_queue(
    data: DataDir,
    ecosystem: str,
    *,
    days: int,
    reviewed: Mapping[tuple[str, str], VerdictRecord] | None = None,
    confirmations: Confirmations | None = None,
) -> Queue | None:
    """The queue over reports from the last `days` before the newest one; None if no run of
    `ecosystem` has a report yet. The window is chosen from the runs' small manifests, then
    the reports inside it are read one at a time: runs (and their reports) outlive pruning, so
    the cost must follow the window, not the whole history. `confirmations` defaults to the
    data directory's takedown log and label set as of the newest report."""
    runs = _reported_runs(data, ecosystem)
    if not runs:
        return None
    as_of = runs[-1][0]
    since = as_of - timedelta(days=days)
    window = [(moment, run_id) for moment, run_id in runs if moment > since]

    verdicts = reviewed if reviewed is not None else current(read_verdicts(data.root, ecosystem))
    if confirmations is None:
        confirmations = load_confirmations(data, ecosystem, as_of)
    left_out: set[tuple[str, str]] = set()
    best: dict[tuple[str, str], _Sighting] = {}
    first: dict[str, ItemRelease] = {}  # name@version -> its first sighting, for joining
    read, skipped = [], []
    for _, run_id in window:  # earliest first: a tie keeps the earliest sighting
        try:
            report = Report.load_json(
                (data.run_dir(run_id) / REPORT_DIR / "report.json").read_bytes()
            )
        except OSError, ValueError:  # damaged, or written with another schema version
            skipped.append(run_id)
            continue
        read.append(run_id)
        day = report.as_of.astimezone(UTC).date()
        for entry in report.entries:
            key = (entry.name, entry.version)
            if key in verdicts:
                left_out.add(key)
                continue
            sighting = _Sighting.of(report.run_id, entry, confirmations)
            if key not in best or sighting.strength > best[key].strength:
                best[key] = sighting
            first.setdefault(
                f"{entry.name}@{entry.version}", ItemRelease.of_entry(entry, report.run_id, day)
            )
    cleared = _cleared(verdicts)
    sightings: dict[str, _Sighting] = {}
    for (name, version), sighting in best.items():
        like = (
            cleared.get((sighting.name, sighting.publisher, sighting.fired))
            if sighting.publisher is not None
            else None
        )
        if like is not None:
            sighting = sighting.with_like(like)
        sightings[f"{name}@{version}"] = sighting

    unranked = [
        _item(key, [sightings[k] for k in members], first)
        for key, members in review_items(first).items()
    ]
    unranked.sort(key=lambda e: (-e.score, -_ORDER.index(e.severity), e.name, e.day, e.item))
    entries = tuple(e.model_copy(update={"rank": i}) for i, e in enumerate(unranked, start=1))
    by_severity: dict[str, int] = {}
    for queued in entries:
        by_severity[queued.severity.value] = by_severity.get(queued.severity.value, 0) + 1
    return Queue(
        ecosystem=ecosystem,
        as_of=as_of,
        since=since,
        runs=tuple(read),
        skipped=tuple(skipped),
        items=len(entries),
        packages=len({p for e in entries for p in e.packages}),
        versions=sum(len(e.versions) for e in entries),
        by_severity=dict(sorted(by_severity.items())),
        entries=entries,
        reviewed=len(left_out),
        verdicts=tally(verdicts),
        confirmed=_confirmed_verdicts(verdicts, confirmations),
    )


def _cleared(
    verdicts: Mapping[tuple[str, str], VerdictRecord],
) -> dict[tuple[str, str, frozenset[str]], str]:
    """(package, publisher, rules) of each benign verdict -> the newest such version."""
    found: dict[tuple[str, str, frozenset[str]], VerdictRecord] = {}
    for record in verdicts.values():
        if record.verdict != "benign" or record.publisher is None:
            continue
        key = (record.name, record.publisher, frozenset(record.rules))
        if key not in found or (record.at, record.version) > (found[key].at, found[key].version):
            found[key] = record
    return {key: record.version for key, record in found.items()}


def _confirmed_verdicts(
    verdicts: Mapping[tuple[str, str], VerdictRecord], confirmations: Confirmations
) -> tuple[ConfirmedVerdict, ...]:
    found = []
    for record in verdicts.values():
        confirmed = confirmations.of(record.name, record.version, record.published_at)
        if confirmed:
            found.append(
                ConfirmedVerdict(
                    name=record.name,
                    version=record.version,
                    verdict=record.verdict,
                    run_id=record.run_id,
                    rank=record.rank,
                    confirmed=confirmed,
                )
            )
    # A confirmed benign verdict (a legacy unwanted one too: not malware) is a missed attack;
    # then unverified (settled by someone with more evidence).
    order = {kind: i for i, kind in enumerate(("benign", "unverified", "malicious"))}
    return tuple(sorted(found, key=lambda c: (order.get(counted(c.verdict), 2), c.name, c.version)))


def write_queue(data: DataDir, queue: Queue) -> Path:
    directory = data.root / QUEUE_DIR
    atomic_write(directory / "queue.json", queue.model_dump_json(indent=2).encode() + b"\n")
    atomic_write(directory / "index.md", render_queue(queue).encode())
    return directory


def render_queue(queue: Queue) -> str:
    lines = [
        f"# Kitsunox review queue ({text(queue.ecosystem)})",
        "",
        f"Reports from {_when(queue.since)} to {_when(queue.as_of)} ({len(queue.runs)} runs): "
        f"**{queue.items} review items** ({queue.packages} packages, {queue.versions} "
        "versions), highest score first. An item is one package's versions first reported on "
        "one UTC day, with its follow-ons, and the versions of one repository that day with "
        "identical deciding evidence (decision 0036). Each version links to its page in the "
        "run that reported it most strongly.",
        "",
    ]
    if queue.by_severity:
        counts = ", ".join(
            f"{n} {text(s)}"
            for s, n in sorted(queue.by_severity.items(), key=lambda kv: _desc(kv[0]))
        )
        lines += [f"Items by highest severity: {counts}.", ""]
    if queue.reviewed or any(queue.verdicts.values()):
        counts = ", ".join(f"{n} {kind}" for kind, n in queue.verdicts.items())
        lines += [
            f"{queue.reviewed} reported versions already have a verdict and are left out. "
            f"Verdicts so far: {counts}.",
            "",
        ]
    lines += _render_confirmed(queue)
    if queue.skipped:
        lines += [f"Unreadable reports, left out: {', '.join(map(text, queue.skipped))}.", ""]
    if not queue.entries:
        return "\n".join([*lines, "Nothing to review.", ""])
    lines += [
        "| # | Day | Packages | Score | Severity | Versions | Rules (versions) | Watched "
        "| Confirmed since |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for entry in queue.entries:
        several = len(entry.packages) > 1
        shown = ", ".join(
            f"[{text(f'{v.name}@{v.version}' if several else v.version)}]({v.page})"
            + (f" (follow-on of {text(v.follow_on_of)})" if v.follow_on_of else "")
            + (f" (like {text(v.like)}, cleared)" if v.like else "")
            for v in entry.versions[:VERSIONS_SHOWN]
        )
        more = len(entry.versions) - VERSIONS_SHOWN
        if more > 0:
            shown += f" and {more} more"
        rules = ", ".join(  # our rule ids, not input
            f"`{r.rule_id}` ({r.versions})" for r in entry.rules[:RULES_SHOWN]
        )
        packages = ", ".join(text(p) for p in entry.packages) + (
            f" (same evidence, {text(entry.repository)})" if entry.repository else ""
        )
        lines.append(
            f"| {entry.rank} | {entry.day:%Y-%m-%d} | {packages} | {entry.score:g} "
            f"| {entry.severity.value} "
            f"| {shown} | {rules} | {'yes' if entry.watched else ''} "
            f"| {confirmed_text(c for v in entry.versions for c in v.confirmed)} |"
        )
    return "\n".join([*lines, ""])


def confirmed_text(confirmations: Iterable[Confirmation]) -> str:
    """`removed by the registry 2026-10-30, MAL-2026-18413`: ours or OSV's ids, no package text."""
    seen = sorted(set(confirmations), key=lambda c: (c.published, c.source, c.id))
    return ", ".join(
        f"removed by the registry {c.published:%Y-%m-%d}" if c.source == "registry" else c.id
        for c in seen
    )


def _render_confirmed(queue: Queue) -> list[str]:
    if not queue.confirmed:
        return []
    counts = ", ".join(
        f"{sum(1 for c in queue.confirmed if counted(c.verdict) == kind)} {kind}" for kind in KINDS
    )
    lines = [
        "Verdicts confirmed since by a registry takedown or an OSV record (a check, not part of "
        f"any score): {counts}.",
        "",
    ]
    for c in queue.confirmed:
        if c.verdict != "malicious":
            lines.append(
                f"- **{text(counted(c.verdict))}** {text(c.name)}@{text(c.version)}: "
                f"{confirmed_text(c.confirmed)}. Review it again."
            )
    return [*lines, ""] if lines[-1] else lines


@dataclass(frozen=True, slots=True)
class _Sighting:
    """What the queue keeps of one reported version (not the whole report entry)."""

    name: str
    version: QueueVersion
    rules: tuple[str, ...]
    watched: bool
    publisher: str | None = None
    fired: frozenset[str] = frozenset()  # every rule that fired, as a verdict records them

    @classmethod
    def of(cls, run_id: str, entry: ReportEntry, confirmations: Confirmations) -> _Sighting:
        version = QueueVersion(
            name=entry.name,
            version=entry.version,
            run_id=run_id,
            rank=entry.rank,
            score=entry.score,
            severity=entry.severity,
            published_at=entry.published_at,
            page=f"../runs/{run_id}/{REPORT_DIR}/entries/{page_name(entry)}",
            confirmed=confirmations.of(entry.name, entry.version, entry.published_at),
            follow_on_of=entry.previous_version if is_follow_on(entry.findings) else None,
        )
        rules = tuple(t.rule_id for t in entry.score_terms)
        return cls(
            name=entry.name,
            version=version,
            rules=rules,
            watched=entry.watched,
            publisher=entry.publisher,
            fired=frozenset(entry_rules(entry)),
        )

    def with_like(self, like: str) -> _Sighting:
        return replace(self, version=self.version.model_copy(update={"like": like}))

    @property
    def strength(self) -> tuple[int, float]:
        """A version seen in two overlapping runs keeps the stronger sighting: a later run
        may have known more (a tag pushed since, a new label set). Missing an attack costs more
        than a false positive."""
        return _ORDER.index(self.version.severity), self.version.score


def _reported_runs(data: DataDir, ecosystem: str) -> list[tuple[datetime, str]]:
    """(as_of, run_id) of every `ecosystem` run with a report file, oldest first."""
    runs = data.root / "runs"
    found = []
    for run_dir in sorted(runs.iterdir()) if runs.exists() else ():
        if not (run_dir / REPORT_DIR / "report.json").is_file():
            continue
        try:
            manifest = RunManifest.load_json((run_dir / "manifest.json").read_bytes())
        except OSError, ValueError:
            continue  # not a complete run
        if manifest.ecosystem == ecosystem:
            found.append((manifest.as_of, manifest.run_id))
    return sorted(found)


def _item(key: str, sightings: list[_Sighting], first: Mapping[str, ItemRelease]) -> QueueEntry:
    """The queue entry of item `key` (its first release) from its versions' sightings."""
    versions = sorted(
        (s.version for s in sightings),
        key=lambda v: (v.published_at is not None, v.published_at, v.version, v.name),
        reverse=True,
    )
    rules: dict[str, int] = {}
    for sighting in sightings:
        for rule_id in sighting.rules:
            rules[rule_id] = rules.get(rule_id, 0) + 1
    published = [v.published_at for v in versions if v.published_at is not None]
    lead = min(sightings, key=lambda s: (-s.version.score, s.name, s.version.version)).name
    packages = (lead, *sorted({s.name for s in sightings} - {lead}))
    repositories = {first[f"{s.name}@{s.version.version}"].repository for s in sightings} - {None}
    return QueueEntry(
        rank=0,
        item=key,
        day=first[key].day,
        name=lead,
        packages=packages,
        repository=(
            min(r for r in repositories if r is not None)
            if len(packages) > 1 and repositories
            else None
        ),
        score=max(v.score for v in versions),
        severity=max((v.severity for v in versions), key=_ORDER.index),
        watched=any(s.watched for s in sightings),
        first_published=min(published, default=None),
        last_published=max(published, default=None),
        versions=tuple(versions),
        rules=tuple(
            RuleCount(rule_id=rule_id, versions=n)
            for rule_id, n in sorted(rules.items(), key=lambda kv: (-kv[1], kv[0]))
        ),
    )


def _desc(severity: str) -> int:
    values = [s.value for s in _ORDER]
    return -values.index(severity) if severity in values else 1


def _when(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%d %H:%M UTC")
