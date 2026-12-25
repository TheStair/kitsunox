"""Review items: the unit the queue, the daily summary, the notifications and the viewer count
and show (step 4 W16, decision 0036). The replay's M2 (`evaluation/replay_summary.py`) is the
same count, made with the same functions.

A reviewer reads an item once, however many releases it holds. Reported releases are joined
into items by three links (brief "Terms", M2):

- **package and day:** the releases of one package first reported on one UTC day (the day of
  the run that first reported each);
- **follow-on:** a release carrying a MEDIUM or higher `correlate.follow-on` joins the item of
  its parent, the previous release of its package (the follow-on pass's diff base), when that
  parent is among the releases joined. `correlate.follow-on` stays a MEDIUM finding that reports
  the release on its own (the `pdf-html5-page-flip` lesson): only its presentation changes;
- **same deciding evidence in one repository, on one day:** releases whose manifests name the
  same repository (normalised) and whose deciding-evidence fingerprints are identical and not
  empty. The fingerprint is the set of (rule id, evidence path, snippet with versions masked)
  of every MEDIUM or higher finding. The repository alone never joins anything: whoever
  publishes sets `repository`.

The links are transitive (union-find), so an item is a connected group. Every release stays
listed in its item; nothing is dropped and no score changes. An item is counted on the day of
its first release, and its id is that release (`name@version`; releases are ordered by the run
that first reported them, then by key).

Everything here is a pure function of its inputs: no clock, no randomness, sorted output.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, date
from typing import TYPE_CHECKING, Final, Protocol

from kitsunox.core.models import Finding, Severity
from kitsunox.core.scoring import REPORT_SEVERITY, at_least
from kitsunox.ecosystems.npm.packument import normalize_repository_url
from kitsunox.stages.correlate import FOLLOW_ON
from kitsunox.stages.funnel import report_count

if TYPE_CHECKING:
    from kitsunox.reporting.report import Report, ReportEntry

VERSION_TEXT: Final = re.compile(r"\bv?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?\b")
_ORDER: Final = list(Severity)

type Fingerprint = tuple[tuple[str, str, str], ...]


def mask_versions(text: str) -> str:
    return VERSION_TEXT.sub("<v>", text)


def evidence_fingerprint(findings: Iterable[Finding], version: str) -> Fingerprint:
    """The deciding-evidence fingerprint of a release's `findings`: (rule id, path, snippet
    with `version` and every version-like text masked) of every MEDIUM or higher finding's
    evidence (one entry for a finding without evidence), sorted."""
    items: set[tuple[str, str, str]] = set()
    for finding in findings:
        if not at_least(finding.severity, REPORT_SEVERITY):
            continue
        for evidence in finding.evidence or (None,):
            path = (evidence.path if evidence else None) or ""
            snippet = (evidence.snippet if evidence else None) or ""
            if version:
                snippet = snippet.replace(version, "<v>")
            items.add((finding.rule_id, path, mask_versions(snippet)))
    return tuple(sorted(items))


def manifest_repository(manifest: Mapping[str, object]) -> str | None:
    """The repository the release's own manifest names, normalised (GitHub URLs to
    `https://github.com/<owner>/<repo>`); None when it names none. Not the packument's
    top-level repository: an item joins what each release itself claims."""
    repo = manifest.get("repository")
    if isinstance(repo, Mapping):
        repo = repo.get("url")
    return normalize_repository_url(repo) if isinstance(repo, str) else None


def is_follow_on(findings: Iterable[Finding]) -> bool:
    """The release carries a MEDIUM or higher `correlate.follow-on`: it is nested under its
    parent's item when the parent is there."""
    return any(f.rule_id == FOLLOW_ON and at_least(f.severity, REPORT_SEVERITY) for f in findings)


class Joinable(Protocol):
    """What joining needs of a reported release (`ItemRelease`, the replay's `Release`)."""

    @property
    def name(self) -> str: ...
    @property
    def run_id(self) -> str: ...
    @property
    def day(self) -> date: ...
    @property
    def repository(self) -> str | None: ...
    @property
    def fingerprint(self) -> Fingerprint: ...
    @property
    def follow_on(self) -> bool: ...
    @property
    def previous(self) -> str | None: ...


@dataclass(frozen=True, slots=True)
class ItemRelease:
    """A reported release as joining sees it. `run_id` and `day`: the run that first reported
    it, and that run's UTC day; `previous`: the previous release's `name@version`."""

    name: str
    version: str
    run_id: str
    day: date
    repository: str | None
    fingerprint: Fingerprint
    follow_on: bool
    previous: str | None

    @property
    def key(self) -> str:
        return f"{self.name}@{self.version}"

    @classmethod
    def of_entry(cls, entry: ReportEntry, run_id: str, day: date) -> ItemRelease:
        """A report entry, first reported by `run_id` on `day`. A report written before W16
        has no `repository`: its releases join by package, day and follow-on only."""
        return cls(
            name=entry.name,
            version=entry.version,
            run_id=run_id,
            day=day,
            repository=entry.repository,
            fingerprint=evidence_fingerprint(entry.findings, entry.version),
            follow_on=is_follow_on(entry.findings),
            previous=(
                f"{entry.name}@{entry.previous_version}"
                if entry.previous_version is not None
                else None
            ),
        )


class _Union:
    def __init__(self, keys: Iterable[str]) -> None:
        self.parent = {k: k for k in keys}

    def find(self, key: str) -> str:
        root = key
        while self.parent[root] != root:
            root = self.parent[root]
        while self.parent[key] != root:
            self.parent[key], key = root, self.parent[key]
        return root

    def union(self, a: str, b: str) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[max(ra, rb)] = min(ra, rb)


def review_items(releases: Mapping[str, Joinable]) -> dict[str, list[str]]:
    """The releases (by `name@version`) joined into review items: item id (its first release)
    -> its releases, oldest first (by first reporting run, then key). Sorted by item id."""
    union = _Union(releases)
    by_package_day: dict[tuple[str, date], str] = {}
    by_repo_evidence: dict[tuple[str, date, Fingerprint], str] = {}
    for key in sorted(releases, key=lambda k: (releases[k].run_id, k)):
        release = releases[key]
        first = by_package_day.setdefault((release.name, release.day), key)
        union.union(first, key)
        if release.repository and release.fingerprint:
            group = (release.repository, release.day, release.fingerprint)
            union.union(by_repo_evidence.setdefault(group, key), key)
        if release.follow_on and release.previous is not None and release.previous in releases:
            union.union(release.previous, key)
    items: dict[str, list[str]] = defaultdict(list)
    for key in releases:
        items[union.find(key)].append(key)
    ordered = {}
    for members in items.values():
        members.sort(key=lambda k: (releases[k].run_id, k))
        ordered[members[0]] = members
    return dict(sorted(ordered.items()))


def joins_earlier(members: Collection[str], releases: Mapping[str, Joinable]) -> bool:
    """Whether an item of `releases` belongs to an item begun before them: one of its members
    is a follow-on whose parent is not among `releases`. A MEDIUM follow-on is only ever given
    when its parent was reported (by this run or an earlier one), so a parent missing from one
    day's reports was reported on an earlier day; by the links above the whole item joins
    that earlier one, which was counted on its own day."""
    return any(
        releases[k].follow_on
        and releases[k].previous is not None
        and releases[k].previous not in releases
        for k in members
    )


# ----------------------------------------------------------------------------- report entries


@dataclass(frozen=True, slots=True)
class Sighting:
    """A reported release in a set of reports: its highest-scoring entry (the first run on a
    tie) and that entry's run, plus how joining sees it."""

    entry: ReportEntry
    run_id: str
    release: ItemRelease


@dataclass(frozen=True, slots=True)
class ReviewItem:
    """One item: its id (its first release) and its releases, highest score first."""

    key: str
    releases: tuple[Sighting, ...]
    earlier: bool = False  # part of an item begun before these reports (`joins_earlier`)

    @property
    def score(self) -> float:
        return self.releases[0].entry.score

    @property
    def severity(self) -> Severity:
        return max((s.entry.severity for s in self.releases), key=_ORDER.index)

    @property
    def lead(self) -> Sighting:
        """The highest-scoring release: the one shown first."""
        return self.releases[0]

    @property
    def packages(self) -> tuple[str, ...]:
        """The packages in the item, the lead's first, then by name."""
        lead = self.lead.entry.name
        return (lead, *sorted({s.entry.name for s in self.releases} - {lead}))


@dataclass(frozen=True, slots=True)
class Reported:
    """A set of reports (one run's, or one day's) counted as releases (M1) and review items
    (M2). `items`: the items begun in these reports, highest score first; `joined`: releases
    that belong to an item begun before them (follow-ons of an earlier report, and what joins
    them), not counted in `m2`; `audit`: releases only an audit draw reported (decision 0030),
    counted in neither; `lost`: the releases of `items` and `joined` that only shadow mode
    reported (`funnel.report_count` `shadow-loss`: enforce mode's gates would lose them),
    counted like any other and listed apart too, highest score first."""

    items: tuple[ReviewItem, ...]
    joined: tuple[ReviewItem, ...]
    audit: tuple[Sighting, ...]
    lost: tuple[Sighting, ...] = ()

    @property
    def m1(self) -> int:
        """Releases reported (each once), audit-only draws left out (shadow-mode losses in)."""
        return sum(len(i.releases) for i in (*self.items, *self.joined))

    @property
    def m2(self) -> int:
        return len(self.items)

    @property
    def packages(self) -> int:
        return len({s.entry.name for i in (*self.items, *self.joined) for s in i.releases})


def reported(reports: Sequence[Report]) -> Reported:
    """Every release `reports` report, once, joined into items. A release reported by several
    runs counts in the first that reported it other than as an audit draw (its day and run
    order), and is shown at its highest score (the first run on a tie). It is a shadow-mode
    loss (`lost`) when no run reported it other than as one (`funnel.report_count`, with each
    report's funnel mode)."""
    best: dict[str, tuple[ReportEntry, str]] = {}
    first: dict[str, tuple[str, date]] = {}
    audit: set[str] = set()
    kept: set[str] = set()  # reported other than as an audit draw or a shadow-mode loss
    for report in sorted(reports, key=lambda r: (r.as_of, r.run_id)):
        day = report.as_of.astimezone(UTC).date()
        mode = report.funnel_mode()
        for entry in report.entries:
            key = f"{entry.name}@{entry.version}"
            if key not in best or entry.score > best[key][0].score:
                best[key] = (entry, report.run_id)
            count = report_count(entry.via, entry.entered, mode)
            if count == "audit-draw":
                audit.add(key)
                continue
            if count == "reported":
                kept.add(key)
            if key not in first:
                first[key] = (report.run_id, day)
    sightings = {
        key: Sighting(entry=entry, run_id=run_id, release=ItemRelease.of_entry(entry, *first[key]))
        for key, (entry, run_id) in best.items()
        if key in first
    }
    releases = {key: s.release for key, s in sightings.items()}
    items, joined = [], []
    for key, members in review_items(releases).items():
        ranked = tuple(sorted((sightings[k] for k in members), key=_by_score))
        if joins_earlier(members, releases):
            joined.append(ReviewItem(key=key, releases=ranked, earlier=True))
        else:
            items.append(ReviewItem(key=key, releases=ranked))
    return Reported(
        items=tuple(sorted(items, key=_item_order)),
        joined=tuple(sorted(joined, key=_item_order)),
        audit=tuple(
            sorted(
                (
                    Sighting(
                        entry=best[k][0],
                        run_id=best[k][1],
                        release=ItemRelease.of_entry(best[k][0], best[k][1], date.min),
                    )
                    for k in audit - first.keys()
                ),
                key=_by_score,
            )
        ),
        lost=tuple(sorted((sightings[k] for k in first.keys() - kept), key=_by_score)),
    )


def _by_score(sighting: Sighting) -> tuple[float, str, str]:
    return -sighting.entry.score, sighting.entry.name, sighting.entry.version


def _item_order(item: ReviewItem) -> tuple[float, int, str]:
    return -item.score, -_ORDER.index(item.severity), item.key
