"""The viewer's pages, rendered from a `Library` as complete HTML documents.

Rendering is a pure function of the files read (and, for forms, the server's token): no
clock, and everything in a fixed order (the queue's and reports' own ranks, runs newest first by
id, severities highest first), so the same files always give the same bytes. All package text
goes through `web.html`.

With a `token` (the server is writable), the queue and entry pages carry verdict forms that
post to `/verdict` (`web.server`); without one they are read-only. A version with a verdict
leaves the queue at once and is listed on its verdict's page (`verdicts_page`).
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final

from kitsunox.core.models import Evidence, Finding, Severity
from kitsunox.evaluation.confirmations import Confirmation
from kitsunox.reporting.queue import Queue, QueueEntry, confirmed_text
from kitsunox.reporting.report import Report, ReportEntry, score_rule, stage_of
from kitsunox.reporting.verdicts import (
    KINDS,
    MAX_NOTE_CHARS,
    NO_REASON,
    REASON_LABELS,
    RETIRED,
    TAG_LABELS,
    VerdictRecord,
    counted,
    reasons,
)
from kitsunox.web.html import (
    block,
    error_box,
    esc,
    internal,
    link,
    page,
    plain,
    warning_box,
    when,
)
from kitsunox.web.library import RUN_ID, Library, LoadError, RunSummary, Verdicts

QUEUE: Final = "/queue"  # the review queue's page (`/` is the dashboard since 2026-11-09)
RUNS_PER_PAGE: Final = 50
MAX_EVIDENCE_PER_GROUP: Final = 50
TOP_RULES: Final = 3
_SEVERITIES: Final = [s.value for s in Severity]

type Crumbs = Sequence[tuple[str | None, str]]


@dataclass(frozen=True, slots=True)
class Page:
    status: int
    html: str


def run_href(run_id: str) -> str | None:
    """The viewer's URL for a run, if `run_id` (read from a file) is a well-formed id."""
    return f"/runs/{run_id}" if RUN_ID.fullmatch(run_id) else None


def entry_href(run_id: str, rank: int) -> str | None:
    base = run_href(run_id)
    return f"{base}/entries/{rank}" if base and rank > 0 else None


def not_found(what: str = "This page does not exist.") -> Page:
    body = f"<h1>Not found</h1>\n{error_box(what)}"
    return Page(404, page("Not found", body, [("/", "Dashboard")]))


def failure(status: int, title: str, message: str) -> Page:
    """An error page; `title` and `message` are plain text."""
    body = f"<h1>{esc(title)}</h1>\n{error_box(esc(message))}"
    return Page(status, page(title, body, [("/", "Dashboard")]))


# ----------------------------------------------------------------------------- queue


MAX_PACKAGE_VERSIONS: Final = 50  # versions one package-wide verdict covers (the server's cap)
VERDICT_LABELS: Final = {
    "malicious": "Malicious",
    "unwanted": "Benign",  # retired (decision 0031): counted and listed as benign, tagged
    "benign": "Benign",
    "unverified": "Unverified",
    "reopened": "Reopened",
}


def _buttons() -> str:
    """A submit button per verdict. `unverified` needs a reason (decision 0015), so it is a
    `<details>` of one button per reason tag (value `unverified:<reason>`): no script, and no
    way to send one without the other."""
    seen = "".join(
        f'<button type="submit" name="verdict" value="{kind}" class="v-{kind}">'
        f"{VERDICT_LABELS[kind]}</button>"
        for kind in KINDS
        if kind != "unverified"
    )
    reasons = "".join(
        f'<button type="submit" name="verdict" value="unverified:{reason}" class="v-unverified">'
        f"{label}</button>"
        for reason, label in REASON_LABELS.items()
    )
    return (
        f'{seen}<details class="unverified"><summary class="v-unverified">Unverified: why?'
        f"</summary>{reasons}</details>"
    )


def verdict_form(token: str, run_id: str, rank: int, back: str, *, note: bool) -> str:
    """Buttons recording a verdict on entry `rank` of `run_id` (the server takes the package
    and version from that report, never from the form)."""
    hidden = "".join(
        f'<input type="hidden" name="{name}" value="{plain(value)}">'
        for name, value in (("token", token), ("run", run_id), ("rank", str(rank)), ("back", back))
    )
    text = (
        f'<label>Note <textarea name="note" maxlength="{MAX_NOTE_CHARS}" rows="3">'
        f"</textarea></label>{_tag_boxes()}"
        if note
        else ""
    )
    return (
        f'<form method="post" action="/verdict" class="verdict">{hidden}{text}{_buttons()}</form>'
    )


def _tag_boxes() -> str:
    """A checkbox per verdict tag (`reporting.verdicts.TAGS`); the server checks the values."""
    return "".join(
        f'<label class="tag-box"><input type="checkbox" name="tag" value="{tag}"> {label}</label>'
        for tag, label in TAG_LABELS.items()
    )


def verdict_tags(record: VerdictRecord) -> str:
    """An unverified verdict's reason (a legacy one has none), a retired verdict's name, then
    its tags."""
    reason = (
        [REASON_LABELS[record.reason] if record.reason else NO_REASON]
        if record.verdict == "unverified"
        else []
    )
    retired = [f"was {record.verdict} (legacy)"] if record.verdict in RETIRED else []
    labels = [*reason, *retired, *(TAG_LABELS[t] for t in record.tags)]
    return "".join(f' <span class="tag">{label}</span>' for label in labels)


def package_form(token: str, entry: QueueEntry, name: str | None = None) -> str:
    """One verdict on every listed version of one package of a queue entry (`name`, by
    default the entry's own; each `entry` field is `run:rank`; the server checks they are all
    one package). An item holding several packages gets one form per package."""
    package = entry.name if name is None else name
    versions = [v for v in entry.versions if v.name == package][:MAX_PACKAGE_VERSIONS]
    fields = [("token", token), ("back", QUEUE)] + [
        ("entry", f"{v.run_id}:{v.rank}") for v in versions
    ]
    hidden = "".join(
        f'<input type="hidden" name="{name}" value="{plain(value)}">' for name, value in fields
    )
    whose = f" of {esc(package)}" if len(entry.packages) > 1 else ""
    return (
        f'<form method="post" action="/verdict" class="verdict package">{hidden}'
        f'<span class="note">All {len(versions)} versions{whose}:</span>{_tag_boxes()}'
        f"{_buttons()}</form>"
    )


def reopen_form(token: str, record: VerdictRecord, back: str) -> str:
    hidden = "".join(
        f'<input type="hidden" name="{name}" value="{plain(value)}">'
        for name, value in (
            ("token", token),
            ("run", record.run_id),
            ("rank", str(record.rank)),
            ("back", back),
        )
    )
    return (
        f'<form method="post" action="/verdict" class="verdict">{hidden}'
        '<button type="submit" name="verdict" value="reopened">Back to the queue</button></form>'
    )


def verdict_counts(verdicts: Verdicts) -> dict[str, int]:
    """Versions per verdict now, in `KINDS` order; a legacy `unwanted` counts as `benign`."""
    counts: dict[str, int] = dict.fromkeys(KINDS, 0)
    for record in verdicts.now.values():
        kind = counted(record.verdict)
        counts[kind] = counts.get(kind, 0) + 1
    return counts


def tally(verdicts: Verdicts) -> str:
    counts = verdict_counts(verdicts)
    items = ", ".join(
        f"{internal(f'/verdicts/{kind}', VERDICT_LABELS[kind])}: {counts[kind]}" for kind in KINDS
    )
    probes = sum(1 for r in verdicts.now.values() if r.verdict == "malicious" and "probe" in r.tags)
    of_which = f" (research probes: {probes})" if probes else ""
    labels: dict[str, str] = {"none": NO_REASON, **{str(k): v for k, v in REASON_LABELS.items()}}
    why = reasons(verdicts.now)
    unverified = " (" + ", ".join(f"{labels[k]} {n}" for k, n in why.items()) + ")" if why else ""
    return (
        f'<p class="tally"><strong>Verified malicious: {counts["malicious"]}</strong>{of_which}. '
        f"Reviewed: {items}{unverified}.</p>"
    )


def queue_page(library: Library, token: str | None = None) -> Page:
    queue = library.queue()
    crumbs: Crumbs = [("/", "Dashboard"), (None, "Review queue")]
    if queue is None:
        body = (
            "<h1>Review queue</h1>\n"
            "<p>No review queue yet. <code>kitsunox queue</code> builds it, and "
            "<code>kitsunox collect</code> rebuilds it after every tick.</p>\n"
            f"<p>{internal('/runs', 'Browse the runs')} instead.</p>"
        )
        return Page(200, page("Review queue", body, crumbs))
    if isinstance(queue, LoadError):
        return Page(200, page("Review queue", load_error("Review queue", queue), crumbs))
    verdicts = library.verdicts(queue.ecosystem)
    body = _queue_body(unreviewed(queue, verdicts), verdicts, token, _confirmed_section(queue))
    return Page(200, page(f"Review queue ({queue.ecosystem})", body, crumbs))


def unreviewed(queue: Queue, verdicts: Verdicts) -> Queue:
    """The queue without versions that have a verdict now (recorded since `collect` built
    it); an item with none left is dropped, and an item's packages are those left. Ranks and
    the items' ids stay the queue's."""
    entries = []
    for entry in queue.entries:
        left = tuple(v for v in entry.versions if (v.name, v.version) not in verdicts.now)
        if not left:
            continue
        names = {v.name for v in left}
        packages = tuple(p for p in entry.packages if p in names)
        entries.append(
            entry.model_copy(
                update={
                    "versions": left,
                    "packages": packages,
                    "name": entry.name if entry.name in names else packages[0],
                    "repository": entry.repository if len(packages) > 1 else None,
                }
            )
        )
    return queue.model_copy(
        update={
            "entries": tuple(entries),
            "items": len(entries),
            "packages": len({p for e in entries for p in e.packages}),
            "versions": sum(len(e.versions) for e in entries),
        }
    )


def _confirmed(library: Library) -> dict[tuple[str, str], tuple[Confirmation, ...]]:
    """Registry takedowns and OSV records the queue found since, by (name, version)."""
    queue = library.queue()
    if not isinstance(queue, Queue):
        return {}
    found = {(c.name, c.version): c.confirmed for c in queue.confirmed}
    for entry in queue.entries:
        found.update({(v.name, v.version): v.confirmed for v in entry.versions if v.confirmed})
    return found


def _confirmation(confirmed: tuple[Confirmation, ...]) -> str:
    """A flag, never part of a score. OSV ids are outside data: escaped."""
    if not confirmed:
        return ""
    return f'<span class="confirmed">Confirmed since: {esc(confirmed_text(confirmed))}</span>'


def _confirmed_section(queue: Queue) -> str:
    if not queue.confirmed:
        return ""
    counts = ", ".join(
        f"{internal(f'/verdicts/{kind}', VERDICT_LABELS[kind])}: "
        f"{sum(1 for c in queue.confirmed if counted(c.verdict) == kind)}"
        for kind in KINDS
    )
    parts = [
        "<p>Versions with a verdict that a registry takedown or an OSV record has confirmed "
        f"since (a check on the pipeline and the review, not part of any score): {counts}.</p>"
    ]
    again = [c for c in queue.confirmed if c.verdict != "malicious"]
    if again:
        items = "".join(
            f"<li>{VERDICT_LABELS[c.verdict]}: "
            + (
                internal(href, f"{esc(c.name)}@{esc(c.version)}")
                if (href := entry_href(c.run_id, c.rank))
                else f"{esc(c.name)}@{esc(c.version)}"
            )
            + f" ({esc(confirmed_text(c.confirmed))})</li>"
            for c in again
        )
        parts.append(  # warning_box wraps a <p>, which can't hold a list
            f'<div class="warning" role="note"><p>Review these again:</p><ul>{items}</ul></div>'
        )
    return "\n".join(parts)


def _queue_body(queue: Queue, verdicts: Verdicts, token: str | None, confirmed: str = "") -> str:
    parts = [
        f"<h1>Review queue ({esc(queue.ecosystem)})</h1>",
        tally(verdicts),
        *([confirmed] if confirmed else []),
        f"<p>Reports from {when(queue.since)} to {when(queue.as_of)} ({len(queue.runs)} runs): "
        f"<strong>{queue.items} review items</strong> ({queue.packages} packages, "
        f"{queue.versions} versions), highest score first. An item is one package's versions "
        "first reported on one UTC day, with its follow-ons, and the versions of one "
        "repository that day with identical deciding evidence. Each version links to its "
        "entry in the run that reported it most strongly.</p>",
    ]
    if queue.by_severity:
        parts.append(f"<p>Items by highest severity: {_severity_counts(queue.by_severity)}.</p>")
    if queue.skipped:
        runs = ", ".join(run_link(r) for r in queue.skipped)
        parts.append(warning_box(f"Unreadable reports, left out of the queue: {runs}."))
    if not queue.entries:
        parts.append("<p>Nothing to review.</p>")
        return "\n".join(parts)
    rows = "\n".join(_queue_row(e, token) for e in queue.entries)
    parts.append(
        "<table>\n<caption>Review items</caption>\n<thead><tr>"
        '<th scope="col">#</th><th scope="col">Day</th><th scope="col">Packages</th>'
        '<th scope="col">Score</th>'
        '<th scope="col">Severity</th><th scope="col">Versions (newest first)</th>'
        '<th scope="col">Rules (versions)</th><th scope="col">Watched</th>'
        '<th scope="col">Last published</th>'
        f"</tr></thead>\n<tbody>\n{rows}\n</tbody>\n</table>"
    )
    return "\n".join(parts)


def _queue_row(entry: QueueEntry, token: str | None = None) -> str:
    several = len(entry.packages) > 1
    versions = []
    for v in entry.versions:
        label = esc(f"{v.name}@{v.version}" if several else v.version)
        href = entry_href(v.run_id, v.rank)
        shown = internal(href, label) if href else label
        form = verdict_form(token, v.run_id, v.rank, QUEUE, note=False) if token and href else ""
        flag = (
            (
                f' <span class="note">follow-on of {esc(v.follow_on_of)}</span>'
                if v.follow_on_of
                else ""
            )
            + _confirmation(v.confirmed)
            + (
                f' <span class="note">like {esc(v.like)}, which you cleared</span>'
                if v.like
                else ""
            )
        )
        versions.append(f'<li>{shown} <span class="note">{v.score:g}</span>{flag}{form}</li>')
    rules = "".join(f"<li><code>{esc(r.rule_id)}</code> ({r.versions})</li>" for r in entry.rules)
    packages = []
    for name in entry.packages:
        count = sum(1 for v in entry.versions if v.name == name)
        whole = package_form(token, entry, name) if token and count > 1 else ""
        packages.append(f"<li>{esc(name)}{whole}</li>")
    joined = (
        f'<span class="note">same deciding evidence, repository {esc(entry.repository)}</span>'
        if entry.repository
        else ""
    )
    return (
        f'<tr><td class="num">{entry.rank}</td><td>{entry.day:%Y-%m-%d}</td>'
        f'<td><ul class="flat">{"".join(packages)}</ul>{joined}</td>'
        f'<td class="num">{entry.score:g}</td><td>{_severity(entry.severity)}</td>'
        f'<td><ul class="flat">{"".join(versions)}</ul></td>'
        f'<td><ul class="flat">{rules}</ul></td><td>{_yes(entry.watched)}</td>'
        f"<td>{when(entry.last_published)}</td></tr>"
    )


# ----------------------------------------------------------------------------- runs


def runs_page(library: Library, number: int = 1) -> Page | None:
    """Runs with a report, newest first, `RUNS_PER_PAGE` at a time; None past the last page
    (page 1 always exists)."""
    run_ids = library.run_ids()
    pages = max(1, -(-len(run_ids) // RUNS_PER_PAGE))
    if not 1 <= number <= pages:
        return None
    crumbs: Crumbs = [("/", "Dashboard"), (None, "Runs")]
    if not run_ids:
        body = (
            "<h1>Runs</h1>\n<p>No run has a report yet. <code>kitsunox collect</code> writes "
            "one per run after Stage 4; <code>kitsunox report &lt;run_id&gt;</code> "
            "rewrites one.</p>"
        )
        return Page(200, page("Runs", body, crumbs))
    shown = run_ids[(number - 1) * RUNS_PER_PAGE : number * RUNS_PER_PAGE]
    rows = []
    for run_id in shown:
        summary = library.summary(run_id)
        if summary is not None:
            rows.append(_run_row(run_id, summary))
    body = "\n".join(
        [
            "<h1>Runs</h1>",
            f"<p>{len(run_ids)} runs with a report, newest first"
            + (f" (page {number} of {pages})" if pages > 1 else "")
            + ".</p>",
            "<table>\n<caption>Runs</caption>\n<thead><tr>"
            '<th scope="col">Run</th><th scope="col">Releases published</th>'
            '<th scope="col">Versions</th><th scope="col">To review</th>'
            '<th scope="col">By highest severity</th><th scope="col">Notes</th>'
            f"</tr></thead>\n<tbody>\n{'\n'.join(rows)}\n</tbody>\n</table>",
            _pager(number, pages),
        ]
    )
    title = "Runs" if number == 1 else f"Runs, page {number}"
    return Page(200, page(title, body, crumbs))


def _run_row(run_id: str, summary: RunSummary | LoadError) -> str:
    run = run_link(run_id)
    if isinstance(summary, LoadError):
        return (
            f'<tr><td>{run}</td><td colspan="5" class="bad">report.json '
            f"{esc(summary.message)}</td></tr>"
        )
    notes = _uncompared_note(summary.uncompared, summary.outage) if summary.uncompared else ""
    return (
        f"<tr><td>{run}</td><td>{when(summary.window_start)} to {when(summary.window_end)}</td>"
        f'<td class="num">{summary.versions:,}</td><td class="num">{summary.reported}</td>'
        f"<td>{_severity_counts(dict(summary.by_severity))}</td><td>{notes}</td></tr>"
    )


def _pager(number: int, pages: int) -> str:
    if pages == 1:
        return ""
    links = []
    if number > 1:
        previous = "/runs" if number == 2 else f"/runs/page/{number - 1}"
        links.append(f"<li>{internal(previous, 'Newer runs')}</li>")
    if number < pages:
        links.append(f"<li>{internal(f'/runs/page/{number + 1}', 'Older runs')}</li>")
    return f'<nav aria-label="Pages"><ul class="pager">{"".join(links)}</ul></nav>'


# ----------------------------------------------------------------------------- run report


def run_page(library: Library, run_id: str) -> Page | None:
    report = library.report(run_id)
    if report is None:
        return None
    crumbs: Crumbs = [("/", "Dashboard"), ("/runs", "Runs"), (None, esc(run_id))]
    if isinstance(report, LoadError):
        return Page(200, page(f"Run {run_id}", load_error(f"Run {run_id}", report), crumbs))
    return Page(200, page(f"Run {report.run_id}", _report_body(run_id, report), crumbs))


def _report_body(run_id: str, report: Report) -> str:
    parts = [
        f"<h1>Run {esc(report.run_id)}</h1>",
        f"<p>Releases published {when(report.window_start)} to {when(report.window_end)} "
        f"({esc(report.ecosystem)}). {report.versions:,} versions analysed, "
        f"<strong>{report.reported} to review</strong>, highest score first.</p>",
    ]
    if report.by_severity:
        parts.append(f"<p>By highest severity: {_severity_counts(report.by_severity)}.</p>")
    uncompared, outage = report.network_uncompared()
    if uncompared:
        parts.append(warning_box(_uncompared_note(uncompared, outage)))
    if report.entries:
        rows = "\n".join(_report_row(run_id, e) for e in report.entries)
        parts.append(
            "<table>\n<caption>Versions to review</caption>\n<thead><tr>"
            '<th scope="col">#</th><th scope="col">Package</th><th scope="col">Score</th>'
            '<th scope="col">Severity</th><th scope="col">Top rules</th>'
            '<th scope="col">Watched</th>'
            f"</tr></thead>\n<tbody>\n{rows}\n</tbody>\n</table>"
        )
    else:
        parts.append("<p>Nothing to review in this run.</p>")
    if report.correlation:
        settings = json.dumps(report.correlation, indent=2, sort_keys=True, default=str)
        parts.append(
            "<details><summary>Stage 4 settings (<code>correlate.json</code>)</summary>"
            f"{block(settings)}</details>"
        )
    return "\n".join(parts)


def _report_row(run_id: str, entry: ReportEntry) -> str:
    label = f"{esc(entry.name)}@{esc(entry.version)}"
    href = entry_href(run_id, entry.rank)
    rules = "".join(
        f"<li><code>{esc(t.rule_id)}</code></li>" for t in entry.score_terms[:TOP_RULES]
    )
    return (
        f'<tr><td class="num">{entry.rank}</td>'
        f"<td>{internal(href, label) if href else label}</td>"
        f'<td class="num">{entry.score:g}</td><td>{_severity(entry.severity)}</td>'
        f'<td><ul class="flat">{rules}</ul></td><td>{_yes(entry.watched)}</td></tr>'
    )


# ----------------------------------------------------------------------------- one entry


def entry_page(library: Library, run_id: str, rank: int, token: str | None = None) -> Page | None:
    report = library.report(run_id)
    if report is None:
        return None
    run_crumb = (f"/runs/{run_id}", esc(run_id))
    crumbs: Crumbs = [(QUEUE, "Review queue"), ("/runs", "Runs"), run_crumb]
    if isinstance(report, LoadError):
        title = f"Run {run_id}, entry {rank}"
        return Page(200, page(title, load_error(title, report), [*crumbs, (None, f"#{rank}")]))
    ranked = sorted(report.entries, key=lambda e: e.rank)
    index = next((i for i, e in enumerate(ranked) if e.rank == rank), None)
    if index is None:
        return None
    entry = ranked[index]
    neighbours = []
    if index > 0:
        before = ranked[index - 1]
        neighbours.append(f"<li>{_entry_link(run_id, before, 'Previous')}</li>")
    if index + 1 < len(ranked):
        after = ranked[index + 1]
        neighbours.append(f"<li>{_entry_link(run_id, after, 'Next')}</li>")
    pager = f'<nav aria-label="Entries"><ul class="pager">{"".join(neighbours)}</ul></nav>'
    confirmed = _confirmed(library).get((entry.name, entry.version), ())
    review = _review(library.verdicts(report.ecosystem), run_id, entry, token, confirmed)
    body = "\n".join([review, _entry_body(entry), pager if neighbours else ""])
    title = f"{entry.name}@{entry.version}"
    return Page(200, page(title, body, [*crumbs, (None, f"#{entry.rank}")]))


def _review(
    verdicts: Verdicts,
    run_id: str,
    entry: ReportEntry,
    token: str | None,
    confirmed: tuple[Confirmation, ...] = (),
) -> str:
    """The version's verdict and history, any confirmation since, and the verdict form."""
    back = f"/runs/{run_id}/entries/{entry.rank}"
    now = verdicts.now.get((entry.name, entry.version))
    parts = ['<section class="review" aria-label="Review">', "<h2>Review</h2>"]
    if now is not None:
        parts.append(
            f'<p class="verdict-now v-{counted(now.verdict)}">'
            f"<strong>{VERDICT_LABELS[now.verdict]}</strong>"
            f"{verdict_tags(now)} ({esc(now.by)}, {when(now.at)}). Not in the review queue.</p>"
        )
    else:
        parts.append("<p>No verdict yet: this version is in the review queue.</p>")
    if confirmed:
        parts.append(f"<p>{_confirmation(confirmed)} (a check, not part of the score)</p>")
    if token:
        parts.append(verdict_form(token, run_id, entry.rank, back, note=True))
        if now is not None:
            parts.append(reopen_form(token, now, back))
    history = verdicts.history(entry.name, entry.version)
    if history:
        items = "".join(
            f"<li>{when(r.at)}: {VERDICT_LABELS[r.verdict]}{verdict_tags(r)} ({esc(r.by)})"
            + (f"<br>{esc(r.note)}" if r.note else "")
            + "</li>"
            for r in reversed(history)
        )
        parts.append(
            f"<details><summary>History ({len(history)})</summary><ul>{items}</ul></details>"
        )
    parts.append("</section>")
    return "\n".join(parts)


def verdicts_page(library: Library, kind: str, token: str | None = None) -> Page | None:
    """Every version whose verdict is `kind` now (as `counted`: a legacy `unwanted` is on the
    benign page), most recent verdict first."""
    if kind not in KINDS:
        return None
    verdicts = library.verdicts()
    records = sorted(
        (r for r in verdicts.now.values() if counted(r.verdict) == kind),
        key=lambda r: (r.at, r.name, r.version),
        reverse=True,
    )
    label = VERDICT_LABELS[kind]
    crumbs: Crumbs = [("/", "Dashboard"), ("/verdicts", "Verdicts"), (None, label)]
    parts = [f"<h1>{label} ({len(records)})</h1>", tally(verdicts)]
    if not records:
        parts.append("<p>None yet.</p>")
        return Page(200, page(label, "\n".join(parts), crumbs))
    confirmed = _confirmed(library)
    rows = "\n".join(
        _verdict_row(library, r, token, f"/verdicts/{kind}", confirmed.get(r.key, ()))
        for r in records
    )
    parts.append(
        f"<table>\n<caption>{label} versions</caption>\n<thead><tr>"
        '<th scope="col">Package</th><th scope="col">Score</th><th scope="col">Severity</th>'
        '<th scope="col">Rules</th><th scope="col">Published</th><th scope="col">Verdict</th>'
        '<th scope="col">Note</th><th scope="col"></th>'
        f"</tr></thead>\n<tbody>\n{rows}\n</tbody>\n</table>"
    )
    return Page(200, page(label, "\n".join(parts), crumbs))


def verdicts_index(library: Library) -> Page:
    """`/verdicts`: the tally, and a link to each category's page."""
    verdicts = library.verdicts()
    counts = verdict_counts(verdicts)
    items = "".join(
        f"<li>{internal(f'/verdicts/{kind}', VERDICT_LABELS[kind])}: {counts[kind]:,}</li>"
        for kind in KINDS
    )
    body = (
        f"<h1>Verdicts</h1>\n{tally(verdicts)}\n<ul>{items}</ul>\n"
        f'<p class="note">{len(verdicts.log):,} records in the verdict log; the last one for a '
        "version is its verdict.</p>"
    )
    return Page(200, page("Verdicts", body, [("/", "Dashboard"), (None, "Verdicts")]))


def _verdict_row(
    library: Library,
    record: VerdictRecord,
    token: str | None,
    back: str,
    confirmed: tuple[Confirmation, ...] = (),
) -> str:
    label = f"{esc(record.name)}@{esc(record.version)}"
    href = entry_href(record.run_id, record.rank)
    kept = href is not None and library.find_run(record.run_id) is not None
    shown = (
        internal(href, label)
        if href and kept
        else f'{label} <span class="note">(run pruned)</span>'
    )
    rules = "".join(f"<li><code>{esc(r)}</code></li>" for r in record.rules[:6])
    reopen = reopen_form(token, record, back) if token and kept else ""
    return (
        f'<tr><td>{shown}</td><td class="num">{record.score:g}</td>'
        f"<td>{esc(record.severity)}</td>"
        f'<td><ul class="flat">{rules}</ul></td>'
        f"<td>{when(record.published_at)} by {esc(record.publisher or 'unknown')}</td>"
        f"<td>{when(record.at)} ({esc(record.by)})</td>"
        f"<td>{esc(record.note)}{verdict_tags(record)}{_confirmation(confirmed)}</td>"
        f"<td>{reopen}</td></tr>"
    )


def _entry_link(run_id: str, entry: ReportEntry, word: str) -> str:
    label = f"{word}: #{entry.rank} {esc(entry.name)}@{esc(entry.version)}"
    return internal(f"/runs/{run_id}/entries/{entry.rank}", label)


def _entry_body(entry: ReportEntry) -> str:
    previous = esc(entry.previous_version) if entry.previous_version else "none (new package)"
    downloads = (
        f"{entry.downloads:,} downloads / {entry.downloads_period_days} days"
        if entry.downloads is not None
        else "unknown"
    )
    links = entry.links
    registry = f"{link(links.registry, 'npm')} ({link(links.files, 'browse files')})"
    repository = link(links.repository, links.repository or "")
    facts = [
        ("Previous version", previous),
        ("Published", f"{when(entry.published_at)} by {esc(entry.publisher or 'unknown')}"),
        ("Popularity", downloads + (" (watched)" if entry.watched else "")),
        ("Registry", registry),
        ("Diff", link(links.diff, "npmdiff")),
        ("Repository", repository),
        ("Compared with", link(links.compared_commit, "repository at commit")),
    ]
    rows = "\n".join(f'<tr><th scope="row">{k}</th><td>{v}</td></tr>' for k, v in facts)
    terms = "\n".join(
        f"<tr><td><code>{esc(t.rule_id)}</code></td><td>{_severity(t.severity)}</td>"
        f'<td class="num">{t.weight:g}</td><td class="num">{t.count}</td></tr>'
        for t in entry.score_terms
    )
    parts = [
        f"<h1>#{entry.rank} {esc(entry.name)}@{esc(entry.version)}</h1>",
        f"<p><strong>Score {entry.score:g}</strong>, highest severity "
        f"{_severity(entry.severity)}. Stage 4: {esc(entry.reason)}.</p>",
        "<h2>What changed</h2>",
        f'<table class="facts">\n<tbody>\n{rows}\n</tbody>\n</table>',
        "<h2>How the score adds up</h2>",
        f"<p>{esc(score_rule(entry))}</p>",
        "<table>\n<thead><tr>"
        '<th scope="col">Rule</th><th scope="col">Severity</th><th scope="col">Weight</th>'
        '<th scope="col">Findings</th>'
        f"</tr></thead>\n<tbody>\n{terms}\n</tbody>\n"
        f'<tfoot><tr><th scope="row" colspan="2">Total</th><td class="num">{entry.score:g}</td>'
        "<td></td></tr></tfoot>\n</table>",
        "<h2>Findings</h2>",
    ]
    if not entry.findings:
        parts.append("<p>No findings recorded.</p>")
    current = None
    for stage, group in _grouped(entry):
        if stage != current:
            parts.append(f"<h3>{esc(stage)}</h3>")
            current = stage
        parts.append(_finding_group(group))
    return "\n".join(parts)


def _grouped(entry: ReportEntry) -> list[tuple[str, list[Finding]]]:
    """Findings of the same rule together, in report order. A report whose `stages` doesn't
    line up with its findings falls back to the rule id's stage."""
    groups: dict[tuple[str, str], list[Finding]] = {}
    for i, finding in enumerate(entry.findings):
        stage = entry.stages[i] if len(entry.stages) == len(entry.findings) else None
        key = (stage or stage_of(finding.rule_id), finding.rule_id)
        groups.setdefault(key, []).append(finding)
    return [(stage, group) for (stage, _), group in groups.items()]


def _finding_group(group: list[Finding]) -> str:
    first = group[0]
    places = f", {len(group)} places" if len(group) > 1 else ""
    parts = [
        '<section class="finding">',
        f"<h4>{esc(first.title)}</h4>",
        f'<p class="meta"><code>{esc(first.rule_id)}</code> v{first.rule_version}, '
        f"{_severity(first.severity)}, weight {first.weight:g}{places}</p>",
    ]
    parts += [f"<p>{esc(text)}</p>" for text in dict.fromkeys(f.explanation for f in group)]
    evidence = [e for f in group for e in f.evidence]
    shown = evidence[:MAX_EVIDENCE_PER_GROUP]
    if shown:
        parts.append('<ul class="evidence">')
        parts += [f"<li>{_evidence(e)}</li>" for e in shown]
        parts.append("</ul>")
    hidden = len(evidence) - len(shown)
    if hidden > 0:
        parts.append(
            f'<p class="note">... and {hidden} more places (all in <code>report.json</code>).</p>'
        )
    parts.append("</section>")
    return "\n".join(parts)


def _evidence(evidence: Evidence) -> str:
    where = esc(evidence.path) if evidence.path else esc(evidence.kind.value)
    if evidence.line_start is not None:
        end = evidence.line_end
        lines = f"{evidence.line_start}-{end}" if end and end != evidence.line_start else ""
        where += f", lines {lines}" if lines else f", line {evidence.line_start}"
    parts = [f'<p class="where">{where}</p>']
    if evidence.snippet:
        parts.append(block(evidence.snippet))
    if evidence.before is not None or evidence.after is not None:
        parts.append('<div class="change">')
        for label, value in (("Before", evidence.before), ("After", evidence.after)):
            shown = block(value) if value is not None else '<p class="note">(none)</p>'
            parts.append(f'<div><p class="label">{label}</p>{shown}</div>')
        parts.append("</div>")
    return "".join(parts)


# ----------------------------------------------------------------------------- shared


def load_error(title: str, error: LoadError) -> str:
    return f"<h1>{esc(title)}</h1>\n" + error_box(
        f"<code>{esc(error.path)}</code> {esc(error.message)}"
    )


def run_link(run_id: str) -> str:
    href = run_href(run_id)
    return internal(href, esc(run_id)) if href else esc(run_id)


def _severity(severity: Severity) -> str:
    return f'<span class="sev sev-{severity.value}">{severity.value}</span>'


def _severity_counts(counts: dict[str, int]) -> str:
    """Highest severity first; names this build doesn't know (untrusted keys) last."""
    ordered = sorted(counts.items(), key=lambda kv: (-_severity_rank(kv[0]), kv[0]))
    return ", ".join(f"{n} {esc(name)}" for name, n in ordered) or "none"


def _severity_rank(name: str) -> int:
    return _SEVERITIES.index(name) if name in _SEVERITIES else -1


def _uncompared_note(count: int, outage: bool) -> str:
    why = " (most lookups failed, so retries were skipped as an outage)" if outage else ""
    return (
        f"{count:,} versions were not compared with their repository: network "
        f"failures{why}. Their scores lack the repository evidence."
    )


def _yes(value: bool) -> str:
    return "yes" if value else ""
