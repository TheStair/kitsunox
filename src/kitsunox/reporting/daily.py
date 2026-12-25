"""The daily summary: one small Markdown file per UTC day, for the private reports repository
(`reporting/reports_repo.py`, decision 0026) and `kitsunox report daily DAY`.

A day's summary is built from three things the data directory already holds:

- the tick records in `data/state/ticks.jsonl` (`notify.TickRecord`): ticks run, crashed or
  with failed steps, releases seen, disk free;
- the reports (`report/report.json`) of the runs recorded that day (by run id, which is the
  run's `as_of`): every reported version, once, at its highest score, counted as releases (M1)
  and joined into review items (M2, `reporting.items`, decision 0036). A follow-on of a
  release reported on an earlier day belongs to that day's item: it counts in M1, not in M2,
  and is listed apart. Releases only an audit draw reported (decision 0030) count in neither;
  releases only shadow mode reported (enforce mode's gates would lose them) count like any
  other and are named again as shadow-mode gate losses;
  a release the last run of the day before already reported is counted again (the runs
  overlap by 15 minutes);
- the newest live evaluation built by the end of the day (`data/eval/live/log.jsonl` and its
  report): OSV-labelled versions that were not reported, the new ones first. A miss whose
  tarball was captured says whether it is still kept: in the label hold
  (`data/eval/live/hold.json`) and on disk now. A capture alone doesn't mean that: retention
  may have deleted the blob before the label came (decision 0023).

All package text is untrusted. Each piece is cut to a short length, stripped of hidden
characters (flagged, as in the report pages), defanged (`util.text.defang`: `hxxps://`,
`[.]`, `[@]`) so no renderer makes it a link, and then either Markdown-escaped (titles, paths,
OSV ids) or put in an inline code span it cannot close (names, versions, snippets). The lists
are capped (`MAX_ITEMS`, `MAX_ITEM_RELEASES`, `MAX_MISSES`), saying how many were left out, so
a file stays a few tens of KB whatever the day held.

A complete day renders the same bytes from the same files: no clock is read. The summary of
today so far (`latest.md`) names the time it was written (`as_of`)."""

from __future__ import annotations

import hashlib
import re
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Final

from kitsunox.core.models import Evidence, Finding
from kitsunox.core.retention import read_hold
from kitsunox.core.run import DataDir
from kitsunox.evaluation.ledger import LIVE_DIR
from kitsunox.evaluation.live import LiveReport, LogLine, Missed, live_paths, read_log
from kitsunox.notify import (
    MAX_TICK_LINES,
    TickRecord,
    missed_hours,
    missed_ticks,
    read_ticks,
    spans_text,
)
from kitsunox.reporting.items import Reported, ReviewItem, reported
from kitsunox.reporting.markdown import code_span, hidden_flag, text
from kitsunox.reporting.report import REPORT_DIR, Report, ReportEntry
from kitsunox.util.text import defang, strip_hidden

MAX_ITEMS: Final = 50  # review items listed
MAX_ITEM_RELEASES: Final = 10  # releases named per item
MAX_MISSES: Final = 30  # OSV-labelled versions not reported, listed
MAX_RULES: Final = 5  # rule ids per version
MAX_NAME: Final = 120  # name@version
MAX_SNIPPET: Final = 120  # the evidence line's code
MAX_TEXT: Final = 100  # a title, a path, an OSV id
RUN_ID: Final = re.compile(r"(\d{8})T\d{6}Z-[a-z0-9]+")


@dataclass(frozen=True, slots=True)
class Live:
    """The newest live evaluation by the end of a day."""

    line: LogLine
    report: LiveReport | None  # None: its report file is gone or unreadable
    new: frozenset[str] | None  # `name@version` labelled since the build before; None: unknown


@dataclass(frozen=True, slots=True)
class DayInputs:
    day: date
    ticks: tuple[TickRecord, ...]  # started that day
    runs: tuple[str, ...]  # run ids recorded that day
    reports: tuple[Report, ...]  # the readable reports of those runs
    live: Live | None
    # `run_id name@version` of the misses whose tarball is in the label hold and on disk.
    kept: frozenset[str] = frozenset()
    # The tick log's first record (None: empty), and whether it is full (`MAX_TICK_LINES`:
    # older records were dropped). A day before that record has no tick data any more.
    log_start: datetime | None = None
    log_full: bool = False
    # Spans of the day in which no tick ran (`notify.missed_ticks`).
    missed: tuple[tuple[datetime, datetime], ...] = ()
    # Today so far, while a process holds the data directory (a tick running, not recorded
    # yet): the time since the last recorded tick is left out of `missed`.
    running_since: datetime | None = None

    @property
    def ticks_known(self) -> bool:
        """Whether the tick log still covers the day (at least from some time in it)."""
        return self.log_start is not None and self.log_start.astimezone(UTC).date() <= self.day


def runs_of_day(runs_root: Path, day: date) -> tuple[str, ...]:
    """The run ids recorded on `day` (UTC), oldest first."""
    stamp = f"{day:%Y%m%d}"
    if not runs_root.is_dir():
        return ()
    found = []
    for path in runs_root.iterdir():
        match = RUN_ID.fullmatch(path.name)
        if match and match[1] == stamp and path.is_dir():
            found.append(path.name)
    return tuple(sorted(found))


def day_inputs(
    data_root: Path,
    day: date,
    ticks: Sequence[TickRecord] | None = None,
    *,
    as_of: datetime | None = None,
    running: bool = False,
) -> DayInputs:
    """What the summary of `day` is built from. `ticks`: the tick log, if already read;
    `as_of`: the time of a summary of today so far (a gap since the last tick counts, unless
    `running`: a tick may be under way that records itself only when it ends)."""
    if ticks is None:
        ticks = read_ticks(data_root / "state")
    midnight = datetime.combine(day, datetime.min.time(), tzinfo=UTC)
    log_start = min((t.started for t in ticks), default=None)
    runs = runs_of_day(data_root / "runs", day)
    reports = []
    for run_id in runs:
        try:
            path = data_root / "runs" / run_id / REPORT_DIR / "report.json"
            reports.append(Report.load_json(path.read_bytes()))
        except OSError, ValueError:  # unfinished, given up, damaged or another schema
            continue
    live = newest_live(data_root / LIVE_DIR, day)
    return DayInputs(
        day=day,
        ticks=tuple(t for t in ticks if t.started.astimezone(UTC).date() == day),
        runs=runs,
        reports=tuple(reports),
        live=live,
        kept=kept_tarballs(data_root, live),
        log_start=log_start,
        log_full=len(ticks) >= MAX_TICK_LINES,
        missed=tuple(
            missed_ticks(
                ticks, midnight, midnight + timedelta(days=1), until=None if running else as_of
            )
        ),
        running_since=(
            max((t.started + timedelta(minutes=t.minutes) for t in ticks), default=midnight)
            if running and as_of is not None
            else None
        ),
    )


def reports_fingerprint(data_root: Path, day: date) -> str:
    """A digest of the run reports `day`'s summary lists: each run of the day and its
    `report.json` bytes (or none yet). It changes when a run's report is written late (a
    catch-up, a run whose stages were skipped for disk, a rebuilt report), not when the live
    evaluation or the hold does, so a written day is rewritten only for its own runs."""
    digest = hashlib.sha256()
    for run_id in runs_of_day(data_root / "runs", day):
        path = data_root / "runs" / run_id / REPORT_DIR / "report.json"
        try:
            found = hashlib.sha256(path.read_bytes()).hexdigest()
        except OSError:
            found = "-"
        digest.update(f"{run_id} {found}\n".encode())
    return digest.hexdigest()[:32]


def kept_tarballs(data_root: Path, live: Live | None) -> frozenset[str]:
    """`run_id name@version` of the live misses with a captured tarball that the label hold
    holds and whose blob is on disk now. A capture recorded in the ledger only says the tarball
    was fetched once; its class lifetime may have run out before the label came."""
    if live is None or live.report is None:
        return frozenset()
    wanted = {f"{m.run_id} {m.name}@{m.version}" for m in live.report.misses if m.tarball}
    if not wanted:
        return frozenset()
    data = DataDir(data_root)
    try:
        hold = read_hold(data)
    except OSError, ValueError:  # unreadable: nothing can be said to be kept
        return frozenset()
    if hold is None:
        return frozenset()
    return frozenset(
        key
        for sha, held in hold.blobs.items()
        if (key := f"{held.run_id} {held.ref}") in wanted and data.blobs.exists(sha)
    )


def newest_live(live_dir: Path, day: date) -> Live | None:
    """The newest live evaluation built by the end of `day`, its report, and which labelled
    versions are new in it (not in the build logged before it)."""
    log = [
        line
        for line in read_log(live_dir / "log.jsonl")
        if line.built_at.astimezone(UTC).date() <= day
    ]
    if not log:
        return None
    line = log[-1]
    report = _live_report(live_dir, line.dataset)
    new: frozenset[str] | None = None
    if report is not None:
        before = _live_report(live_dir, log[-2].dataset) if len(log) > 1 else None
        if len(log) == 1:
            new = frozenset(report.malicious)
        elif before is not None:
            new = frozenset(report.malicious) - frozenset(before.malicious)
    return Live(line=line, report=report, new=new)


def _live_report(live_dir: Path, dataset: str) -> LiveReport | None:
    try:
        return LiveReport.load_json(live_paths(live_dir, dataset)[0].read_bytes())
    except OSError, ValueError:
        return None


def render_day(
    data_root: Path, day: date, *, as_of: datetime | None = None, running: bool = False
) -> str:
    """The summary of `day`; `as_of` for a day not over yet (today so far), and `running` if
    a process holds the data directory now (`day_inputs`)."""
    return render_daily(day_inputs(data_root, day, as_of=as_of, running=running), as_of=as_of)


def render_daily(inputs: DayInputs, *, as_of: datetime | None = None) -> str:
    day = inputs.day
    if as_of is None:
        title = f"# Kitsunox daily summary: {day:%Y-%m-%d} (UTC)"
    else:
        title = (
            f"# Kitsunox today so far: {day:%Y-%m-%d} (UTC), "
            f"as of {as_of.astimezone(UTC):%H:%M} UTC"
        )
    lines = [
        title,
        "",
        "Package text below is untrusted: it is escaped and cut short, and addresses are "
        "defanged (`hxxps://example[.]com`, `198.51.100[.]7`, `[@]`), so nothing here is a "
        "link. Details are in each run's `report/index.md`.",
        "",
        "## Collection",
        "",
        *_collection(inputs),
        "",
        *_reported(inputs),
        "",
        *_misses(inputs.live, inputs.kept),
    ]
    return "\n".join(lines) + "\n"


def _collection(inputs: DayInputs) -> list[str]:
    ticks = inputs.ticks
    if not inputs.ticks_known:
        return _without_ticks(inputs)
    if not ticks and not inputs.runs:
        if inputs.running_since is not None:
            return ["- No tick has ended yet: a kitsunox process holds the data directory now."]
        return ["- No tick ran: collection was down or not scheduled."]
    runs = [t for t in ticks if t.run_id is not None]
    crashed = Counter(t.crashed for t in ticks if t.crashed is not None)
    failed = Counter(step for t in ticks for step in t.failed)
    with_failed = sum(1 for t in ticks if t.failed)
    offline = sum(1 for t in ticks if t.run_id is None and not t.crashed)
    unchained = sum(1 for t in runs if t.chained is False)
    skipped = sum(t.transient_skipped for t in runs)
    seen = sum(t.versions for t in runs) if runs else sum(r.versions for r in inputs.reports)
    problems = [
        f"{sum(crashed.values()):,} crashed" if crashed else "",
        f"{with_failed:,} with failed steps" if with_failed else "",
        f"{offline:,} offline or an outage, nothing written" if offline else "",
    ]
    out = [f"- Ticks: {len(ticks):,}{_paren(problems)}"]
    start = inputs.log_start
    if inputs.log_full and start is not None and start.astimezone(UTC).date() == inputs.day:
        out.append(
            f"  - the tick log starts at {start.astimezone(UTC):%H:%M} UTC this day: earlier "
            "ticks of the day are no longer kept"
        )
    if inputs.missed:
        out.append(
            f"  - **no tick for {missed_hours(inputs.missed):,.1f} hours** "
            f"({spans_text(inputs.missed)}): the machine was down, the unit failed before "
            "`collect` could record (a missing disk), a tick was killed at its memory cap, or "
            "the data directory was busy; see `journalctl -u kitsunox-collect`"
        )
    if inputs.running_since is not None:
        out.append(
            "  - a kitsunox process holds the data directory now (a tick running, or a "
            "reviewer's command): the time since the last recorded tick ended "
            f"({_since(inputs.running_since, inputs.day)}) is not counted as missed ticks"
        )
    if crashed:
        out.append(f"  - crashed: {_counts(crashed)}")
    if failed:
        out.append(f"  - failed steps: {_counts(failed)}")
    out.append(
        f"- Runs: {len(inputs.runs):,}, {len(inputs.reports):,} with a report"
        + (
            f"; **{unchained:,} not chained** on to the run before (a coverage gap)"
            if unchained
            else ""
        )
    )
    out.append(
        f"- Releases seen: {seen:,}"
        + (f" ({skipped:,} packages skipped on the network, retried later)" if skipped else "")
    )
    out += reported_lines(reported(inputs.reports))
    measured = [t for t in ticks if t.disk_free_gb is not None]
    if measured:
        last = measured[-1].disk_free_gb or 0.0
        lowest = min(t.disk_lowest_gb or t.disk_free_gb or 0.0 for t in measured)
        low = sum(1 for t in ticks if t.disk_low)
        out.append(
            f"- Disk free: {last:,.1f} GB at the last tick (lowest {lowest:,.1f} GB)"
            + (f"; **{low:,} ticks skipped work for lack of space**" if low else "")
        )
    else:
        out.append("- Disk free: not recorded")
    return out


def _without_ticks(inputs: DayInputs) -> list[str]:
    """A day the tick log doesn't cover: what the runs still kept say, and no tick counts,
    which would read as a day collection was down. The log keeps the last `MAX_TICK_LINES`
    ticks (two weeks): `kitsunox report daily` of an older day lands here."""
    start = inputs.log_start
    if start is None:
        if not inputs.runs:
            return ["- No tick ran: collection was down or not scheduled."]
        head, why = "no tick is recorded for this day", "the tick log is empty"
    elif inputs.log_full:
        head = "tick data is no longer kept for this day"
        why = (
            f"the tick log keeps the last {MAX_TICK_LINES:,} ticks and now starts "
            f"{start.astimezone(UTC):%Y-%m-%d %H:%M} UTC"
        )
    else:
        head = "no tick is recorded for this day"
        why = f"the tick log starts {start.astimezone(UTC):%Y-%m-%d %H:%M} UTC"
    if not inputs.runs:
        return [f"- {head[0].upper()}{head[1:]} ({why}), and no run of it is kept."]
    return [
        f"- Ticks: not known: {head} ({why})",
        f"- Runs: {len(inputs.runs):,}, {len(inputs.reports):,} with a report",
        f"- Releases seen: {sum(r.versions for r in inputs.reports):,} (in the reports kept)",
        *reported_lines(reported(inputs.reports)),
        "- Disk free: not recorded",
    ]


def reported_lines(found: Reported) -> list[str]:
    """M1 and M2 side by side, and what each leaves out."""
    out = [
        f"- Reported: {found.m1:,} {_plural(found.m1, 'release')} (M1) in {found.m2:,} review "
        f"{_plural(found.m2, 'item')} (M2), {found.packages:,} {_plural(found.packages, 'package')}"
    ]
    joined = sum(len(i.releases) for i in found.joined)
    if joined:
        out.append(
            f"  - {joined:,} of the releases belong to items of earlier days (follow-ons of an "
            "earlier report): counted in M1, not in M2"
        )
    if found.lost:
        out.append(
            f"  - {len(found.lost):,} of the releases only shadow mode reported: enforce mode's "
            "gates would lose them (shadow-mode gate losses, decision 0030), counted in M1 and M2"
        )
    if found.audit:
        out.append(
            f"  - plus {len(found.audit):,} only an audit draw reported (decision 0030), "
            "counted in neither"
        )
    return out


def _reported(inputs: DayInputs) -> list[str]:
    found = reported(inputs.reports)
    items = sorted(
        (*found.items, *found.joined),
        key=lambda i: (-i.score, i.earlier, i.key),
    )
    out = ["## Review items", ""]
    if not items and not found.audit:
        return [*out, "None."]
    shown = items[:MAX_ITEMS]
    left = len(items) - len(shown)
    out += [
        f"Highest score first{f'; the first {len(shown)} of {len(items):,}' if left else ''}. "
        "An item is one package's releases of the day, with its follow-ons, and the releases "
        "of one repository with identical deciding evidence; each is shown by its "
        "highest-scoring release. A version two runs reported is listed once, at its higher "
        "score.",
        "",
    ]
    for item in shown:
        out += _item_lines(item)
    if left:
        out += ["", f"... and {left:,} more {_plural(left, 'item')} left out of this list."]
    if found.lost:
        out += [
            "",
            "Shadow-mode gate losses (decision 0030): reported above, counted in M1 and M2; "
            "enforce mode's gates would lose them:",
            "",
        ]
        for sighting in found.lost[:MAX_ITEM_RELEASES]:
            entry = sighting.entry
            out.append(
                f"- {_code(f'{entry.name}@{entry.version}', MAX_NAME, defang_at=False)}: score "
                f"{entry.score:g}, {entry.severity.value}"
            )
        more = len(found.lost) - MAX_ITEM_RELEASES
        if more > 0:
            out.append(f"- ... and {more:,} more")
    if found.audit:
        out += ["", "Reported only by an audit draw (decision 0030; not counted in M1 or M2):", ""]
        for sighting in found.audit[:MAX_ITEM_RELEASES]:
            out += _entry_lines(sighting.entry, sighting.run_id)
        more = len(found.audit) - MAX_ITEM_RELEASES
        if more > 0:
            out.append(f"- ... and {more:,} more")
    return out


def _item_lines(item: ReviewItem) -> list[str]:
    lead = item.lead
    out = _entry_lines(lead.entry, lead.run_id)
    if item.earlier:
        out.insert(1, "  - part of an item of an earlier day (a follow-on of an earlier report)")
    others = item.releases[1:]
    if others:
        named = [
            _code(f"{s.entry.name}@{s.entry.version}", MAX_NAME, defang_at=False)
            + (" (follow-on)" if s.release.follow_on else "")
            for s in others[:MAX_ITEM_RELEASES]
        ]
        more = len(others) - len(named)
        packages = len(item.packages)
        out.append(
            f"  - with {len(others):,} more {_plural(len(others), 'release')}"
            + (f" of {packages:,} packages" if packages > 1 else "")
            + ": "
            + ", ".join(named)
            + (f" (+{more:,})" if more > 0 else "")
        )
    return out


def _entry_lines(entry: ReportEntry, run_id: str) -> list[str]:
    rules = [t.rule_id for t in entry.score_terms]
    more = f" (+{len(rules) - MAX_RULES})" if len(rules) > MAX_RULES else ""
    out = [
        f"- {_code(f'{entry.name}@{entry.version}', MAX_NAME, defang_at=False)}: score "
        f"{entry.score:g}, {entry.severity.value} (run {_code(run_id, 40)}, rank {entry.rank})",
        "  - rules: "
        + (", ".join(_code(r, MAX_TEXT) for r in rules[:MAX_RULES]) + more if rules else "none"),
    ]
    evidence = evidence_line(entry)
    if evidence is not None:
        out.append(f"  - evidence: {evidence}")
    return out


def evidence_line(entry: ReportEntry) -> str | None:
    """One short line on why: the title of the finding behind the highest-weighted rule, and
    where and what its first piece of evidence is."""
    finding = _top_finding(entry)
    if finding is None:
        return None
    parts = [_inline(finding.title, MAX_TEXT)]
    item = finding.evidence[0] if finding.evidence else None
    if item is not None and item.path:
        where = item.path + (f":{item.line_start}" if item.line_start is not None else "")
        parts.append(_inline(where, MAX_TEXT))
    what = _evidence_text(item) if item is not None else None
    if what:
        parts.append(_code(what, MAX_SNIPPET))
    elif finding.explanation:
        parts.append(_inline(finding.explanation, MAX_SNIPPET))
    return ": ".join(p for p in parts if p)


def _top_finding(entry: ReportEntry) -> Finding | None:
    if not entry.findings:
        return None
    top = entry.score_terms[0].rule_id if entry.score_terms else None
    return next(
        (f for f in entry.findings if f.rule_id == top),
        max(entry.findings, key=lambda f: f.weight),
    )


def _evidence_text(item: Evidence) -> str | None:
    """The first line worth showing: of a diff (`@@ ...`), the first added line."""
    if item.snippet:
        lines = [line for line in item.snippet.splitlines() if line.strip()]
        if lines and lines[0].startswith("@@ "):
            added = [line[1:] for line in lines if line.startswith("+") and line[1:].strip()]
            lines = added or lines[1:]
        if lines:
            return lines[0]
    for value in (item.after, item.before):
        if value and value.strip():
            return value.strip().splitlines()[0]
    return None


def _misses(live: Live | None, kept: frozenset[str] = frozenset()) -> list[str]:
    out = ["## OSV-labelled releases not reported", ""]
    if live is None:
        return [*out, "No live evaluation has run yet (`kitsunox live eval`)."]
    line = live.line
    share = f" ({line.recall:.0%})" if line.recall is not None else ""
    what = "malicious" if line.headline == "strict" else "flag-worthy"  # decision 0031
    out += [
        f"Newest live evaluation by the end of the day: {_code(line.dataset, MAX_TEXT)}, built "
        f"{line.built_at.astimezone(UTC):%Y-%m-%d %H:%M} UTC: {line.reported_malicious:,} of "
        f"{line.malicious:,} {what} versions reported{share}; {line.newly_labeled:,} "
        f"newly labelled, {line.newly_reported:,} of them reported.",
        "",
    ]
    if live.report is None:
        return [*out, "Its report file is missing or unreadable, so the misses can't be listed."]
    misses = [m for m in live.report.misses if m.osv]
    if not misses:
        return [*out, "Every OSV-labelled version it holds was reported."]
    new = live.new or frozenset()
    # New ones first, then the most recent runs first.
    misses.sort(key=lambda m: (m.run_id, m.name, m.version), reverse=True)
    fresh = [m for m in misses if f"{m.name}@{m.version}" in new]
    misses = fresh + [m for m in misses if f"{m.name}@{m.version}" not in new]
    shown = misses[:MAX_MISSES]
    left = len(misses) - len(shown)
    known = "" if live.new is not None else " (which are new is unknown: no earlier build)"
    out += [
        f"{len(misses):,} OSV-labelled {_plural(len(misses), 'version')} not reported, "
        f"{len(fresh):,} new in this build{known}"
        + (f"; the first {len(shown)} listed" if left else "")
        + ". `kitsunox live misses` lists them all.",
        "",
    ]
    for m in shown:
        mark = " **new**" if f"{m.name}@{m.version}" in new else ""
        osv = ", ".join(_code(i, 40) for i in m.osv[:3]) + (
            f" (+{len(m.osv) - 3})" if len(m.osv) > 3 else ""
        )
        out.append(
            f"- {_code(f'{m.name}@{m.version}', MAX_NAME, defang_at=False)}{mark}: {osv}; "
            f"run {_code(m.run_id, 40)}; {_inline(m.cause, MAX_TEXT)}" + _tarball(m, kept)
        )
    if left:
        out += ["", f"... and {left:,} more left out of this list."]
    return out


def _tarball(m: Missed, kept: frozenset[str]) -> str:
    if not m.tarball:
        return ""
    if f"{m.run_id} {m.name}@{m.version}" in kept:
        return "; tarball kept (label hold)"
    return "; tarball captured but not in the label hold (it may be deleted)"


def _clean(value: object, limit: int) -> tuple[str, int]:
    """One line without hidden characters, cut to `limit`, and how many were removed."""
    clean, removed = strip_hidden(str(value))
    flat = " ".join(clean.split())
    if len(flat) > limit:
        flat = flat[: limit - 1] + "…"
    return flat, removed


def _inline(value: object, limit: int) -> str:
    """Untrusted text as escaped Markdown, defanged."""
    flat, removed = _clean(value, limit)
    escaped = text(defang(flat))
    if not removed:
        return escaped
    return f"{escaped} {hidden_flag(removed)}" if escaped else hidden_flag(removed)


def _code(value: object, limit: int, *, defang_at: bool = True) -> str:
    """Untrusted text as an inline code span, defanged. `defang_at=False` for `name@version`:
    the `@` between them is kept (a span is never linked), the parts are defanged alone."""
    flat, removed = _clean(value, limit)
    if defang_at:
        safe = defang(flat)
    else:
        name, at, version = flat.rpartition("@")
        safe = defang(name) + at + defang(version) if at and name else defang(flat)
    span = code_span(safe) if safe else "(empty)"
    return f"{span} {hidden_flag(removed)}" if removed else span


def _counts(counter: Counter[str]) -> str:
    return ", ".join(f"{_inline(k, MAX_TEXT)} x{n}" for k, n in sorted(counter.items(), key=str))


def _paren(parts: Sequence[str]) -> str:
    kept = [p for p in parts if p]
    return f" ({', '.join(kept)})" if kept else ""


def _plural(n: int, word: str) -> str:
    return word if n == 1 else word + "s"


def complete_days(ticks: Sequence[TickRecord], today: date, *, back: int) -> list[date]:
    """The UTC days before `today`, at most `back` of them, from the first day in the tick log
    on: the days a summary can be written for. Days in between with no tick are included (the
    summary says collection was down)."""
    if not ticks:
        return []
    first = min(t.started.astimezone(UTC).date() for t in ticks)
    start = max(first, today - timedelta(days=back))
    return [start + timedelta(days=i) for i in range((today - start).days)]


def _since(moment: datetime, day: date) -> str:
    moment = moment.astimezone(UTC)
    return f"{moment:%H:%M} UTC" if moment.date() == day else f"{moment:%Y-%m-%d %H:%M} UTC"
