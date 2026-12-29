"""Gate 1's known routes: updates of packages that OSV, our own reports or their account
already speak against (step 4 M1, decision 0042).

Gate 1 drops an update with no metadata signal unless a route reads it (`triage.code_route`).
Twenty of the 93 OSV-labelled live misses of 2026-12-17..27 were never read for that reason
(`notes/step4/live-misses-2026-12-27.md`, fix 8): 22 releases of `ionic-insta-api-wrapper`,
whose package OSV had called malware in May, and `@divineubg/divine@1.1.3`, whose package had a
record since August, among them. These routes read such an update; they report nothing
themselves (only the rules decide), so their cost is reads. Each is consulted only for an
update no earlier route takes, in this order, and its reason starts with the text in
`funnel.KNOWN_ROUTES`:

1. `labelled package: <ids>`: the package has an OSV `MAL-` record published by the run's
   `as_of` (`LabelSet`, the one Stage 1's intel uses), whatever versions it names and however
   old it is. This also reads every release `npm.known-malware.self` covers but no longer
   counts (an all-versions record more than `PROJECTION_DAYS` older than the release: INFO).
2. `near a labelled name: <name> (<ids>)`: a scoped package `@s/n` when another scope's `@t/n`
   has an all-versions record (an attacker's own package) by `as_of` and the two scopes are
   kin (`kin`: one starts the other, the shorter at least 4 long): `@zervonexx/baileys` beside
   the labelled `@zervonex/baileys`.
3. `labelled account: <account> published <name> (<ids>)`: the release's publisher (not
   trusted publishing's CI identity, not npm's own accounts) published another package with an
   all-versions record by `as_of`, as the link store knows it (`AccountPackages`, the store's
   `publisher` keys of releases published by `as_of`; 90 days of them, decision 0037).
4. `reported package: <version> in <run>`: Kitsunox reported a release of the package in a run
   whose `as_of` is at most `KNOWN_DAYS` before this run's (`reported_packages`, from the
   earlier runs' `report/report.json`).

Registry placeholders (`0.0.1-security`, `0.0.0-stage`) are never routed: npm made them.
Nothing here reads the clock or the network; `as_of` and the stored data decide, and
`KnownRoutes.stats` says what it had (in `triage.json`, `known`).
"""

from __future__ import annotations

import json
import sqlite3
from collections import Counter
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Final

from kitsunox.core.models import Change, VersionSnapshot
from kitsunox.core.run import RunManifest
from kitsunox.ecosystems.npm.links import NPM_ACCOUNTS
from kitsunox.ecosystems.npm.packument import is_registry_placeholder
from kitsunox.ecosystems.npm.rules.correlate import kin, scope
from kitsunox.evaluation.labels import LabelSet, MalwareLabel
from kitsunox.reporting.report import REPORT_DIR
from kitsunox.stages.funnel import KNOWN_ROUTES

# Route 4: a report counts this long (inclusive) after the run that made it.
KNOWN_DAYS: Final = 14
# Record ids a reason names at most.
MAX_IDS: Final = 3
LABELLED, NEAR_NAME, ACCOUNT, REPORTED = tuple(KNOWN_ROUTES)
REPORT_FILE: Final = Path(REPORT_DIR) / "report.json"

# An account (lower case) -> the packages it published by the run's `as_of`.
AccountPackages = Callable[[str], frozenset[str]]


@dataclass(frozen=True, slots=True)
class ReportedPackage:
    """The newest release of a package an earlier run reported (route 4)."""

    version: str
    run_id: str
    as_of: datetime


class KnownRoutes:
    """Gate 1's known routes (see the module docstring) for one run: a `KnownRoute`, called
    with an update no other route took, returning its reason or None. `labels`: the run's label
    set; `reported`: `reported_packages`; `accounts`: the link store's lookup (None: route 3 is
    off). Each record and account lookup is made once per name for the run."""

    def __init__(
        self,
        as_of: datetime,
        *,
        labels: LabelSet | None = None,
        reported: Mapping[str, ReportedPackage] | None = None,
        accounts: AccountPackages | None = None,
    ) -> None:
        self.as_of = as_of
        self.labels = labels
        self.reported = dict(reported or {})
        self.accounts = accounts
        self._scoped: dict[str, list[tuple[str, str]]] | None = None
        self._published: dict[str, frozenset[str]] = {}
        self.routed: Counter[str] = Counter()
        self.lookups = 0
        self.errors: Counter[str] = Counter()

    def __call__(self, change: Change) -> str | None:
        reason = self.condition(change)
        if reason is not None:
            self.routed[KNOWN_ROUTES[reason.split(": ", 1)[0]]] += 1
        return reason

    def condition(self, change: Change) -> str | None:
        """The same reason, for a version whose route is already decided (nothing is counted in
        `routed`): what the wide read asks (`static.wide_reason`, decision 0043 addendum)."""
        if change.previous is None or is_registry_placeholder(change.new):
            return None
        return self._reason(change.new)

    def _reason(self, new: VersionSnapshot) -> str | None:
        name = new.ref.name
        if records := self._records(name):
            return f"{LABELLED}: {_ids(records)}"
        if near := self._near(name):
            other, records = near
            return f"{NEAR_NAME}: {other} ({_ids(records)})"
        if found := self._account(new):
            account, other, records = found
            return f"{ACCOUNT}: {account} published {other} ({_ids(records)})"
        if (seen := self.reported.get(name)) is not None:
            return f"{REPORTED}: {seen.version} in run {seen.run_id}"
        return None

    def _records(self, name: str, *, every_version: bool = False) -> list[MalwareLabel]:
        """The package's records published by `as_of` (`every_version`: only all-versions
        ones, an attacker's own package rather than a real one compromised once)."""
        if self.labels is None:
            return []
        return [
            label
            for label in self.labels.labels.get(name, ())
            if label.published <= self.as_of and (label.all_versions or not every_version)
        ]

    def _near(self, name: str) -> tuple[str, list[MalwareLabel]] | None:
        own = scope(name)
        if own is None or self.labels is None:
            return None
        base = name.split("/", 1)[1].lower()
        mine = own.lower().removeprefix("@")
        for theirs, other in self._scoped_names().get(base, ()):
            if (
                theirs != mine
                and kin(theirs, mine)
                and (records := self._records(other, every_version=True))
            ):
                return other, records
        return None

    def _scoped_names(self) -> dict[str, list[tuple[str, str]]]:
        """Labelled scoped names by base name (lower case): (scope without `@`, name), by name."""
        if self._scoped is None:
            index: dict[str, list[tuple[str, str]]] = {}
            for name in sorted(self.labels.labels if self.labels is not None else ()):
                owner = scope(name)
                if owner is not None:
                    base = name.split("/", 1)[1].lower()
                    index.setdefault(base, []).append((owner.lower().removeprefix("@"), name))
            self._scoped = index
        return self._scoped

    def _account(self, new: VersionSnapshot) -> tuple[str, str, list[MalwareLabel]] | None:
        publisher = (new.publish.publisher or "").lower()
        if (
            self.accounts is None
            or self.labels is None
            or new.publish.trusted_publisher is not None
            or not publisher
            or publisher in NPM_ACCOUNTS
        ):
            return None
        if publisher not in self._published:
            self.lookups += 1
            try:
                self._published[publisher] = self.accounts(publisher)
            except sqlite3.Error as exc:  # a store that can't be read routes nothing
                self.errors[type(exc).__name__] += 1
                self._published[publisher] = frozenset()
        for other in sorted(self._published[publisher] - {new.ref.name}):
            if records := self._records(other, every_version=True):
                return publisher, other, records
        return None

    def stats(self) -> dict[str, object]:
        """What `triage.json` records (`known`): the inputs and how many each route took."""
        return {
            "labels": self.labels.id if self.labels is not None else None,
            "reported_packages": len(self.reported),
            "reported_days": KNOWN_DAYS,
            "accounts": self.accounts is not None,
            "account_lookups": self.lookups,
            "account_errors": dict(sorted(self.errors.items())),
            "routed": {code: self.routed[code] for code in KNOWN_ROUTES.values()},
        }


def _ids(records: Iterable[MalwareLabel]) -> str:
    ids = sorted({r.id for r in records})
    more = f" and {len(ids) - MAX_IDS} more" if len(ids) > MAX_IDS else ""
    return ", ".join(ids[:MAX_IDS]) + more


def reported_packages(
    runs: Path, run_id: str, manifest: RunManifest, *, days: int = KNOWN_DAYS
) -> dict[str, ReportedPackage]:
    """Route 4's input: each package a run of the same ecosystem reported, when that run's
    `as_of` is before this one's and at most `days` older, with its newest such report. Read
    from each run's `report/report.json` (leniently: entries with a name, a version and a rank).
    A run that can't be read (unfinished, pruned under way, damaged) is skipped."""
    window = timedelta(days=days)
    found: dict[str, ReportedPackage] = {}
    for other in sorted(runs.iterdir()) if runs.is_dir() else ():
        if other.name == run_id:
            continue
        try:
            seen = RunManifest.load_json((other / "manifest.json").read_bytes())
            if seen.ecosystem != manifest.ecosystem or not (
                manifest.as_of - window <= seen.as_of < manifest.as_of
            ):
                continue
            raw = json.loads((other / REPORT_FILE).read_bytes())
        except OSError, ValueError:
            continue
        for entry in raw.get("entries", ()) if isinstance(raw, dict) else ():
            if not isinstance(entry, dict):
                continue
            name, version, rank = entry.get("name"), entry.get("version"), entry.get("rank")
            if not (isinstance(name, str) and isinstance(version, str) and isinstance(rank, int)):
                continue
            earlier = found.get(name)
            if earlier is None or (earlier.as_of, earlier.run_id) < (seen.as_of, other.name):
                found[name] = ReportedPackage(version=version, run_id=other.name, as_of=seen.as_of)
    return found
