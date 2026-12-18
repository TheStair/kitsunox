"""`kitsunox replay summary`: what a replay reports, counted as releases (M1) and review items
(M2), and how it differs from another replay of the same copy or from the live ticks (step 4
W2, decision 0032).

**Sides.** A side is one outcome of the same copied runs: a replay workspace's re-scored
`correlate.jsonl` per run (`replay_run.py`), or the ticks' own (`live`: the copy as the ticks
left it, kept by the re-score under `before-rescore/`). Two sides are compared on the runs both
have.

**M1, releases a day.** Unique `name@version` reported (Stage 4's last decision forwarded) via
the funnel or the follow-on pass (`StageDecision.via`; a run from before the funnel has no
`via` and counts as reported), times 24 / feed-hours. A release reported by two overlapping runs
counts once, in the first. Reports enforce mode would make only through an audit draw
(`via` `audit`) are counted apart. Feed-hours: each run's window less the part an earlier
copied run already covered (chained windows overlap by 15 minutes), so the runs' hours add up
to the window they cover together, and a `sample`-tier run counts only its own hour.

**M2, review items a day** (brief "Terms"). Reported releases are joined into items:

- the releases of one package on one UTC day (the day of the run that first reported it);
- a follow-on (a release carrying a MEDIUM `correlate.follow-on`) joins its parent's item,
  the previous release of its package, when the parent is reported on this side; otherwise
  it is an item of its own (in the `sample` tier the parent's run may not be replayed, so this
  is an upper bound there);
- on one day, the releases of one repository (the manifest's `repository`, normalised) whose
  deciding-evidence fingerprints are identical and not empty. The fingerprint is the set of
  (rule id, evidence path, snippet with versions masked) of every MEDIUM or higher finding.
  The repository alone never joins anything: whoever publishes sets `repository`.

An item is counted on the day of its first release. Every release stays listed.

**Rules.** For each rule: the unique releases it fired on (above INFO, every version read),
on reported releases, and its alone-marginal: the reported releases `correlate.decide` would
no longer report without that rule's findings.

**Labels.** Under the newest label set in the copy: every non-placeholder release of the
runs that a record covers (`LabelSet.match`), reported or missed.

**Not evaluated.** From the replay log: requests the recorded inputs could not answer, answers
whose blob was gone, and re-asked recorded failures; and the versions whose files Stage 2
could not read. **Minutes per feed-hour** per stage, from the stages' seconds.
"""

from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Final

from pydantic import Field

from kitsunox import __version__
from kitsunox.core.models import Candidate, Persisted, Record, Severity
from kitsunox.core.run import RESCORE_ORIGINALS, RunManifest
from kitsunox.core.scoring import REPORT_SEVERITY, at_least
from kitsunox.ecosystems.npm.packument import is_registry_placeholder, normalize_repository_url
from kitsunox.evaluation.labels import LabelSet
from kitsunox.evaluation.replay_copy import LABELS
from kitsunox.evaluation.replay_run import read_replays
from kitsunox.stages.correlate import CORRELATE_INFO, FOLLOW_ON, CandidateFile, decide

LIVE: Final = "live"
VERSION_TEXT: Final = re.compile(r"\bv?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?\b")
LISTED: Final = 200  # added or removed releases listed at most, each way


class Release(Record):
    """A reported release, as one side saw it."""

    name: str
    version: str
    run_id: str
    day: date
    via: str | None
    score: float
    deciding: tuple[str, ...] = Field(description="`rule@version:severity`, MEDIUM or higher.")
    rules: tuple[str, ...] = Field(description="Every rule above INFO.")
    fingerprint: tuple[tuple[str, str, str], ...]
    repository: str | None
    previous: str | None
    follow_on: bool

    @property
    def key(self) -> str:
        return f"{self.name}@{self.version}"


@dataclass
class SideData:
    """One side's outcome over its runs, read a version at a time."""

    name: str
    releases: dict[str, Release] = field(default_factory=dict)  # first report of each
    audit_only: set[str] = field(default_factory=set)
    fires: Counter[str] = field(default_factory=Counter)  # unique releases, every version read
    fires_reported: Counter[str] = field(default_factory=Counter)
    marginal: Counter[str] = field(default_factory=Counter)
    labelled: dict[str, tuple[str, ...]] = field(default_factory=dict)  # key -> record ids
    files_unavailable: int = 0
    versions: int = 0
    timings: dict[str, dict[str, float]] = field(default_factory=dict)
    offline: dict[str, dict[str, dict[str, int]]] = field(default_factory=dict)
    seen: set[str] = field(default_factory=set)


class RunRate(Record):
    run_id: str
    day: date
    feed_hours: float
    releases: int
    items: int
    m1: float
    m2: float


class DayRate(Record):
    day: date
    runs: int
    feed_hours: float
    releases: int
    items: int
    m1: float
    m2: float


class RuleCount(Record):
    rule: str
    fires: int
    fires_reported: int
    alone_marginal: int


class SideSummary(Record):
    name: str
    runs: int
    feed_hours: float
    versions: int
    releases: int
    audit_only: int
    items: int
    m1: float
    m2: float
    per_run: tuple[RunRate, ...]
    per_day: tuple[DayRate, ...]
    rules: tuple[RuleCount, ...]
    labelled_reported: tuple[str, ...]
    labelled_missed: tuple[str, ...]
    files_unavailable: int
    not_evaluated: dict[str, int] = Field(
        description="Summed over the runs: refused requests, answers whose blob was gone, "
        "re-asked recorded failures (replays only)."
    )
    minutes_per_feed_hour: dict[str, float]


class Change(Record):
    release: str
    run_id: str
    score: float
    deciding: tuple[str, ...]


class ReplaySummary(Persisted):
    """Two sides of the same copied runs (`kitsunox replay summary`)."""

    runs: tuple[str, ...]
    labels: str | None
    base: SideSummary
    candidate: SideSummary
    added: tuple[Change, ...] = Field(description="Reported by the candidate only.")
    removed: tuple[Change, ...] = Field(description="Reported by the base only.")
    added_count: int
    removed_count: int
    written_by: str = __version__


def mask_versions(text: str) -> str:
    return VERSION_TEXT.sub("<v>", text)


def fingerprint(candidate: Candidate) -> tuple[tuple[str, str, str], ...]:
    """The deciding-evidence fingerprint: (rule id, path, masked snippet) of every MEDIUM or
    higher finding's evidence (one entry for a finding without evidence)."""
    version = candidate.change.new.ref.version
    items: set[tuple[str, str, str]] = set()
    for finding in candidate.findings:
        if not at_least(finding.severity, REPORT_SEVERITY):
            continue
        for evidence in finding.evidence or (None,):
            path = (evidence.path if evidence else None) or ""
            snippet = (evidence.snippet if evidence else None) or ""
            snippet = mask_versions(snippet.replace(version, "<v>"))
            items.add((finding.rule_id, path, snippet))
    return tuple(sorted(items))


def repository(candidate: Candidate) -> str | None:
    repo = candidate.change.new.manifest.get("repository")
    if isinstance(repo, Mapping):
        repo = repo.get("url")
    return normalize_repository_url(repo) if isinstance(repo, str) else None


def _reported(candidate: Candidate) -> bool:
    last = candidate.history[-1] if candidate.history else None
    return last is not None and last.stage == "correlate" and last.forwarded


def _rule_term(rule_id: str, version: int, severity: Severity) -> str:
    return f"{rule_id}@{version}:{severity.value}"


def read_side(
    name: str,
    run_files: Mapping[str, Path],
    manifests: Mapping[str, RunManifest],
    labels: LabelSet | None,
) -> SideData:
    """Stream each run's `correlate.jsonl` (`run_files`, oldest run first)."""
    side = SideData(name=name)
    for run_id in sorted(run_files):
        day = manifests[run_id].as_of.date()
        versions = CandidateFile(run_files[run_id])
        try:
            for candidate in versions:
                _read_one(side, run_id, day, candidate, labels)
        finally:
            versions.close()
    return side


def _read_one(
    side: SideData, run_id: str, day: date, candidate: Candidate, labels: LabelSet | None
) -> None:
    ref = candidate.change.new.ref
    key = f"{ref.name}@{ref.version}"
    side.versions += 1
    static = next((d for d in candidate.history if d.stage == "static"), None)
    if static is not None and static.reason.startswith("files unavailable"):
        side.files_unavailable += 1
    first_time = key not in side.seen
    side.seen.add(key)
    above_info = sorted({f.rule_id for f in candidate.findings if f.severity is not Severity.INFO})
    if first_time:
        side.fires.update(above_info)
        if labels is not None and not is_registry_placeholder(candidate.change.new):
            matched = labels.match(ref.name, ref.version)
            if matched:
                side.labelled[key] = matched
    if not _reported(candidate) or key in side.releases:
        return
    last = candidate.history[-1]
    if last.via == "audit":
        side.audit_only.add(key)
        return
    side.audit_only.discard(key)
    deciding = sorted(
        {
            _rule_term(f.rule_id, f.rule_version, f.severity)
            for f in candidate.findings
            if at_least(f.severity, REPORT_SEVERITY)
        }
    )
    side.releases[key] = Release(
        name=ref.name,
        version=ref.version,
        run_id=run_id,
        day=day,
        via=last.via,
        score=last.score if last.score is not None else candidate.score,
        deciding=tuple(deciding),
        rules=tuple(above_info),
        fingerprint=fingerprint(candidate),
        repository=repository(candidate),
        previous=(
            f"{ref.name}@{candidate.change.previous.ref.version}"
            if candidate.change.previous is not None
            else None
        ),
        follow_on=any(
            f.rule_id == FOLLOW_ON and at_least(f.severity, REPORT_SEVERITY)
            for f in candidate.findings
        ),
    )
    side.fires_reported.update(above_info)
    for rule in above_info:
        if not decide([f for f in candidate.findings if f.rule_id != rule]).forwarded:
            side.marginal[rule] += 1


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


def review_items(releases: Mapping[str, Release]) -> dict[str, list[str]]:
    """M2: the reported releases joined into review items (see the module docstring), as
    item id (its first release) -> its releases, oldest first."""
    union = _Union(releases)
    by_package_day: dict[tuple[str, date], str] = {}
    by_repo_evidence: dict[tuple[str, date, tuple[tuple[str, str, str], ...]], str] = {}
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


def feed_hours(manifests: Mapping[str, RunManifest]) -> dict[str, float]:
    """Each run's own feed-hours: its window less what earlier runs (all copied runs, oldest
    first) already covered."""
    covered: datetime | None = None
    hours = {}
    for run_id in sorted(manifests):
        window = manifests[run_id].window
        start = window.start if covered is None else max(window.start, covered)
        hours[run_id] = max(timedelta(0), window.end - start).total_seconds() / 3600
        covered = window.end if covered is None else max(covered, window.end)
    return hours


def _rate(count: int, hours: float) -> float:
    return round(count * 24 / hours, 1) if hours > 0 else 0.0


def summarize_side(
    side: SideData,
    runs: Sequence[str],
    manifests: Mapping[str, RunManifest],
    hours: Mapping[str, float],
) -> SideSummary:
    items = review_items(side.releases)
    item_run = {item: side.releases[item].run_id for item in items}
    per_run = []
    for run_id in runs:
        released = sum(r.run_id == run_id for r in side.releases.values())
        opened = sum(r == run_id for r in item_run.values())
        per_run.append(
            RunRate(
                run_id=run_id,
                day=manifests[run_id].as_of.date(),
                feed_hours=round(hours[run_id], 3),
                releases=released,
                items=opened,
                m1=_rate(released, hours[run_id]),
                m2=_rate(opened, hours[run_id]),
            )
        )
    days: dict[date, list[RunRate]] = defaultdict(list)
    for rate in per_run:
        days[rate.day].append(rate)
    per_day = tuple(
        DayRate(
            day=day,
            runs=len(rates),
            feed_hours=round(sum(r.feed_hours for r in rates), 3),
            releases=sum(r.releases for r in rates),
            items=sum(r.items for r in rates),
            m1=_rate(sum(r.releases for r in rates), sum(r.feed_hours for r in rates)),
            m2=_rate(sum(r.items for r in rates), sum(r.feed_hours for r in rates)),
        )
        for day, rates in sorted(days.items())
    )
    total_hours = sum(hours[r] for r in runs)
    rules = tuple(
        RuleCount(
            rule=rule,
            fires=side.fires[rule],
            fires_reported=side.fires_reported[rule],
            alone_marginal=side.marginal[rule],
        )
        for rule in sorted(side.fires, key=lambda r: (-side.fires_reported[r], -side.fires[r], r))
    )
    reported = set(side.releases) | side.audit_only
    stage_seconds: Counter[str] = Counter()
    for timings in side.timings.values():
        stage_seconds.update(timings)
    not_evaluated: Counter[str] = Counter()
    for counts in side.offline.values():
        for what, kinds in counts.items():
            not_evaluated[what] += sum(kinds.values())
    return SideSummary(
        name=side.name,
        runs=len(runs),
        feed_hours=round(total_hours, 3),
        versions=side.versions,
        releases=len(side.releases),
        audit_only=len(side.audit_only),
        items=len(items),
        m1=_rate(len(side.releases), total_hours),
        m2=_rate(len(items), total_hours),
        per_run=tuple(per_run),
        per_day=per_day,
        rules=rules,
        labelled_reported=tuple(sorted(k for k in side.labelled if k in reported)),
        labelled_missed=tuple(sorted(k for k in side.labelled if k not in reported)),
        files_unavailable=side.files_unavailable,
        not_evaluated=dict(sorted(not_evaluated.items())),
        minutes_per_feed_hour={
            stage: round(seconds / 60 / total_hours, 2) if total_hours else 0.0
            for stage, seconds in sorted(stage_seconds.items())
        },
    )


def _timings(path: Path) -> dict[str, float]:
    try:
        info = json.loads(path.read_bytes())
    except OSError, ValueError:
        return {}
    funnel = info.get("funnel") if isinstance(info, dict) else None
    timings = funnel.get("timings") if isinstance(funnel, dict) else None
    return {str(k): float(v) for k, v in timings.items()} if isinstance(timings, dict) else {}


@dataclass(frozen=True)
class SideSource:
    """Where a side's outputs are: a workspace's replays, or the live outcome of its runs."""

    name: str
    workspace: Path
    live: bool = False

    def runs(self) -> set[str]:
        if self.live:
            runs = self.workspace / "runs"
            return {d.name for d in runs.iterdir() if (d / "manifest.json").exists()}
        return {r.run_id for r in read_replays(self.workspace)}

    def correlate(self, run_id: str) -> Path:
        run_dir = self.workspace / "runs" / run_id
        if self.live:
            kept = run_dir / RESCORE_ORIGINALS / "correlate.jsonl"
            return kept if kept.exists() else run_dir / "correlate.jsonl"
        return run_dir / "correlate.jsonl"

    def timings(self, run_id: str) -> dict[str, float]:
        if self.live:
            run_dir = self.workspace / "runs" / run_id
            kept = run_dir / RESCORE_ORIGINALS / CORRELATE_INFO
            return _timings(kept if kept.exists() else run_dir / CORRELATE_INFO)
        replays = {r.run_id: r for r in read_replays(self.workspace)}
        return dict(replays[run_id].timings)

    def offline(self, run_id: str) -> dict[str, dict[str, int]]:
        if self.live:
            return {}
        replays = {r.run_id: r for r in read_replays(self.workspace)}
        return dict(replays[run_id].offline)


def newest_labels(workspace: Path) -> LabelSet | None:
    directory = workspace / LABELS / "npm"
    paths = sorted(directory.glob("*.json")) if directory.is_dir() else []
    return LabelSet.model_validate_json(paths[-1].read_bytes()) if paths else None


def all_manifests(workspace: Path) -> dict[str, RunManifest]:
    runs = workspace / "runs"
    return {
        d.name: RunManifest.load_json((d / "manifest.json").read_bytes())
        for d in sorted(runs.iterdir())
        if (d / "manifest.json").exists()
    }


def _changes(releases: Mapping[str, Release], keys: Iterable[str]) -> Iterator[Change]:
    for key in sorted(keys, key=lambda k: (releases[k].run_id, k)):
        release = releases[key]
        yield Change(
            release=key, run_id=release.run_id, score=release.score, deciding=release.deciding
        )


def summarize(
    base: SideSource, candidate: SideSource, *, runs: Sequence[str] | None = None
) -> ReplaySummary:
    """Compare `candidate` with `base` on the runs both have (or `runs`)."""
    manifests = all_manifests(candidate.workspace if not candidate.live else base.workspace)
    both = base.runs() & candidate.runs()
    common = sorted(both if runs is None else set(runs) & both)
    if runs is not None and len(common) < len(set(runs)):
        raise ValueError(f"not in both sides: {', '.join(sorted(set(runs) - both))}")
    if not common:
        raise ValueError(f"no run in both {base.name} and {candidate.name}")
    hours = feed_hours(manifests)
    labels = newest_labels(candidate.workspace)
    sides = []
    for source in (base, candidate):
        side = read_side(source.name, {r: source.correlate(r) for r in common}, manifests, labels)
        side.timings = {r: source.timings(r) for r in common}
        side.offline = {r: source.offline(r) for r in common}
        sides.append(side)
    old, new = sides
    added = set(new.releases) - set(old.releases)
    removed = set(old.releases) - set(new.releases)
    return ReplaySummary(
        runs=tuple(common),
        labels=labels.id if labels is not None else None,
        base=summarize_side(old, common, manifests, hours),
        candidate=summarize_side(new, common, manifests, hours),
        added=tuple(_changes(new.releases, added))[:LISTED],
        removed=tuple(_changes(old.releases, removed))[:LISTED],
        added_count=len(added),
        removed_count=len(removed),
    )


def render(summary: ReplaySummary) -> str:
    """The summary as Markdown (package names are untrusted text: code spans only)."""
    b, c = summary.base, summary.candidate
    lines = [
        f"# Replay summary: {c.name} against {b.name}",
        "",
        f"{len(summary.runs)} runs ({summary.runs[0]} … {summary.runs[-1]}), "
        f"{c.feed_hours:g} feed-hours; labels {summary.labels or 'none'}.",
        "",
        "| | " + b.name + " | " + c.name + " |",
        "|---|---|---|",
        f"| releases reported (M1 count) | {b.releases} | {c.releases} |",
        f"| M1, releases a day | {b.m1:g} | {c.m1:g} |",
        f"| review items (M2 count) | {b.items} | {c.items} |",
        f"| M2, items a day | {b.m2:g} | {c.m2:g} |",
        f"| reported only via an audit draw | {b.audit_only} | {c.audit_only} |",
        f"| labelled releases reported | {len(b.labelled_reported)} | {len(c.labelled_reported)} |",
        f"| labelled releases missed | {len(b.labelled_missed)} | {len(c.labelled_missed)} |",
        f"| versions whose files Stage 2 could not read | {b.files_unavailable} | "
        f"{c.files_unavailable} |",
        f"| not evaluated (offline) | {_counts(b.not_evaluated)} | {_counts(c.not_evaluated)} |",
        f"| minutes per feed-hour | {_counts(b.minutes_per_feed_hour)} | "
        f"{_counts(c.minutes_per_feed_hour)} |",
        "",
        f"Added: {summary.added_count}; removed: {summary.removed_count}.",
        "",
        "## Per day",
        "",
        "| day | runs | feed-hours | M1 "
        + b.name
        + " | M1 "
        + c.name
        + " | M2 "
        + b.name
        + " | M2 "
        + c.name
        + " |",
        "|---|---|---|---|---|---|---|",
    ]
    for old, new in zip(b.per_day, c.per_day, strict=True):
        lines.append(
            f"| {new.day} | {new.runs} | {new.feed_hours:g} | {old.m1:g} ({old.releases}) | "
            f"{new.m1:g} ({new.releases}) | {old.m2:g} ({old.items}) | {new.m2:g} ({new.items}) |"
        )
    lines += ["", "## Per run", "", "| run | feed-hours | releases | items |", "|---|---|---|---|"]
    for old_run, new_run in zip(b.per_run, c.per_run, strict=True):
        lines.append(
            f"| {new_run.run_id} | {new_run.feed_hours:g} | {old_run.releases} → "
            f"{new_run.releases} | {old_run.items} → {new_run.items} |"
        )
    lines += [
        "",
        f"## Rules ({c.name}): fires, on reported releases, alone-marginal",
        "",
        "| rule | fires | reported | alone |",
        "|---|---|---|---|",
    ]
    lines += [
        f"| `{r.rule}` | {r.fires} | {r.fires_reported} | {r.alone_marginal} |"
        for r in c.rules
        if r.fires_reported
    ]
    for title, changes in (("Added", summary.added), ("Removed", summary.removed)):
        lines += ["", f"## {title}", ""]
        lines += [
            f"- `{ch.release}` ({ch.run_id}, score {ch.score:g}): "
            + (", ".join(f"`{d}`" for d in ch.deciding) or "score only")
            for ch in changes
        ] or ["(none)"]
    for title, keys in (
        (f"Labelled, reported ({c.name})", c.labelled_reported),
        (f"Labelled, missed ({c.name})", c.labelled_missed),
    ):
        lines += ["", f"## {title}", ""]
        lines += [f"- `{k}`" for k in keys] or ["(none)"]
    return "\n".join(lines) + "\n"


def _counts(counts: Mapping[str, float | int]) -> str:
    return ", ".join(f"{k} {v:g}" for k, v in counts.items()) or "0"
