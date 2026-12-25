"""Stage 4 in the funnel's enforce mode (step 3 W9, decision 0030): it works only on the versions
that enter it, writes every other line through with one appended decision, plans audits last,
and reports a subset of what shadow mode reports."""

import json
import threading
import tracemalloc
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path

import pytest

from kitsunox.core.models import (
    Candidate,
    Change,
    Finding,
    PackageBatch,
    PackageVersionRef,
    Popularity,
    PublishInfo,
    Severity,
    StageDecision,
    VersionSnapshot,
)
from kitsunox.stages import correlate as correlate_module
from kitsunox.stages.correlate import (
    CORRELATE_INFO,
    CorrelationContext,
    DependencyRecord,
    RunVersions,
    SourceDependency,
    appended,
    correlate_run,
    dropped_decision,
)
from kitsunox.stages.funnel import MAX_AUDIT_COMPARISONS, FunnelMode
from kitsunox.stages.ingest import write_jsonl
from kitsunox.stages.repo import NetworkRequests, RepoComparison

CTX = CorrelationContext(as_of=datetime(2026, 12, 17, tzinfo=UTC))
STAGES = ("triage", "static", "ast")


def finding(rule_id: str, severity: Severity, weight: float) -> Finding:
    return Finding(
        rule_id=rule_id,
        rule_version=1,
        severity=severity,
        weight=weight,
        title="t",
        explanation="e",
    )


def gates(*codes: str, audit: float | None = None, flagged: str = "") -> tuple[StageDecision, ...]:
    """A history of funnel decisions, one a stage; each drop carries `audit` (the rate an audit
    draw carried it on at); `flagged` names the stage whose own findings reached MEDIUM."""
    return tuple(
        StageDecision(
            stage=stage,
            forwarded=":pass:" in code,
            reason="r",
            code=code,
            audit=audit if ":drop:" in code else None,
            flagged=stage == flagged,
        )
        for stage, code in zip(STAGES, codes, strict=False)
    )


def version(
    name: str, history: tuple[StageDecision, ...], *findings: Finding, watched: bool = False
) -> Candidate:
    new = VersionSnapshot(
        ref=PackageVersionRef(ecosystem="npm", name=name, version="1.0.1"),
        publish=PublishInfo(),
        manifest={"name": name},
    )
    previous = new.model_copy(
        update={"ref": PackageVersionRef(ecosystem="npm", name=name, version="1.0.0")}
    )
    popularity = Popularity(source="t", downloads=10**6, period_days=7, watched=True)
    change = Change(new=new, previous=previous, popularity=popularity if watched else None)
    return Candidate(change=change, findings=findings, history=history)


def write_run(run_dir: Path, versions: Sequence[Candidate]) -> None:
    """`triage.jsonl` with Stage 1's decision only, and `ast.jsonl` with every version Stages 2-3
    read (a batch each), as the stages write them."""
    run_dir.mkdir(parents=True, exist_ok=True)
    write_jsonl(
        run_dir / "triage.jsonl",
        [v.model_copy(update={"findings": (), "history": v.history[:1]}) for v in versions],
    )
    write_jsonl(
        run_dir / "ast.jsonl",
        [
            PackageBatch(
                ecosystem="npm", name=v.change.new.ref.name, base=v.change.previous, versions=(v,)
            )
            for v in versions
            if len(v.history) > 1
        ],
    )


MEDIUM = finding("s2.medium", Severity.MEDIUM, 3.0)
PASSED = ("g1:pass:new", "g2:pass:code-changed", "g3:pass:signal")
AUDITED = ("g1:drop:no-signal:low", "g2:pass:code-changed", "g3:drop:below-gate:low")
AUDITS = [
    version(f"audit-{i:02}", gates(*AUDITED, audit=0.05), finding("a.low", Severity.LOW, 1.0))
    for i in range(MAX_AUDIT_COMPARISONS + 2)
]
RUN = [
    version("hit", gates(*PASSED, flagged="static"), MEDIUM),
    version("quiet", gates("g1:drop:no-signal:clean")),
    *AUDITS[:2],
    version(
        "scored-4",
        gates(*PASSED),
        finding("a.low", Severity.LOW, 2.0),
        finding("b.low", Severity.LOW, 2.0),
    ),
    version("late", gates("g1:drop:no-signal:clean")),
    version(
        "scored-5",
        gates(*PASSED),
        finding("a.low", Severity.LOW, 2.0),
        finding("b.low", Severity.LOW, 3.0),
    ),
    version(
        "watched",
        gates("g1:pass:watched", "g2:drop:no-code-change:clean"),
        watched=True,
    ),
    version(
        "lookup",
        gates("g1:pass:new", "g2:pass:no-base", "g3:pass:lookup"),
        finding("npm.undeclared-package", Severity.INFO, 0.0),
    ),
    version("no-files", gates("g1:pass:new", "g2:exit:no-files:size-cap")),
    *AUDITS[2:],
]
WORK = {"hit", "scored-4", "scored-5", "lookup", *(v.change.new.ref.name for v in AUDITS)}


class Late:
    """A Stage 4 rule that reports packages named `late*`: a drop full analysis reports."""

    id = "late"
    version = 1

    def evaluate_candidate(self, c: Candidate, ctx: CorrelationContext) -> Sequence[Finding]:
        late = c.change.new.ref.name.startswith("late")
        return [finding(self.id, Severity.HIGH, 5.0)] if late else []


class Repo:
    """Repository lookups that all compare cleanly, recording who asked."""

    def __init__(self) -> None:
        self.asked: set[str] = set()
        self._lock = threading.Lock()

    def __call__(self, c: Candidate) -> RepoComparison:
        with self._lock:
            self.asked.add(c.change.new.ref.name)
        return RepoComparison(code_files=1, identical=1)

    def new_pass(self) -> None:
        pass

    def requests(self) -> NetworkRequests:
        return NetworkRequests()


class Deps:
    """A dependency lookup recording the order `plan` saw the versions in; it plans none."""

    def __init__(self) -> None:
        self.seen: list[str] = []

    def plan(self, candidates: Sequence[Candidate], ctx: CorrelationContext) -> Sequence[str]:
        self.seen = [c.change.new.ref.name for c in candidates]
        return []

    def __call__(self, name: str) -> DependencyRecord:
        raise AssertionError(f"nothing was planned, yet {name} was looked up")

    def new_pass(self) -> None:
        pass

    def requests(self) -> NetworkRequests:
        return NetworkRequests()

    def stats(self) -> Mapping[str, object]:
        return {"errors": {}}


class Sources:
    """Git dependencies: the versions in `wanting` have one; `plan` allows the first `cap` of
    those it sees, in its order."""

    def __init__(self, wanting: set[str], cap: int) -> None:
        self.wanting = wanting
        self.cap = cap
        self.seen: list[str] = []
        self.read: set[str] = set()
        self._lock = threading.Lock()

    def wants(self, c: Candidate) -> bool:
        return c.change.new.ref.name in self.wanting

    def plan(self, candidates: Sequence[Candidate], ctx: CorrelationContext) -> int:
        self.seen = [c.change.new.ref.name for c in candidates if self.wants(c)]
        return len(self.seen[: self.cap])

    def planned(self, c: Candidate) -> bool:
        return c.change.new.ref.name in self.seen[: self.cap]

    def __call__(self, c: Candidate) -> tuple[SourceDependency, ...]:
        with self._lock:
            self.read.add(c.change.new.ref.name)
        return ()

    def new_pass(self) -> None:
        pass

    def requests(self) -> NetworkRequests:
        return NetworkRequests()

    def stats(self) -> Mapping[str, object]:
        return {"errors": {}}


def run(
    run_dir: Path, mode: FunnelMode, rules: Sequence[Late] = (), **kwargs: object
) -> list[Candidate]:
    write_run(run_dir, RUN)
    out = correlate_run(run_dir, CTX, rules, mode=mode, **kwargs)  # type: ignore[arg-type]
    try:
        return list(out)
    finally:
        out.close()


def reported(versions: Sequence[Candidate]) -> set[str]:
    return {c.change.new.ref.name for c in versions if c.history[-1].forwarded}


@pytest.mark.parametrize("rules", [(), (Late(),)])
def test_enforce_reports_are_a_subset_of_shadow_reports(
    tmp_path: Path, rules: tuple[Late, ...]
) -> None:
    """Equal when no drop's full analysis reports; without what only a dropped version's full
    analysis reports (`late`) otherwise. The versions both modes correlate come out the same."""
    shadow = run(tmp_path / "shadow", "shadow", rules)
    enforce = run(tmp_path / "enforce", "enforce", rules)
    assert reported(enforce) <= reported(shadow)
    assert reported(shadow) - reported(enforce) == ({"late"} if rules else set())
    assert reported(enforce) == {"hit"}
    by_name = {c.change.new.ref.name: c for c in shadow}
    for line in enforce:
        name = line.change.new.ref.name
        if name in WORK:
            twin = by_name[name]
            assert line.findings == twin.findings
            assert line.history[-1].forwarded == twin.history[-1].forwarded
            assert line.history[-1].entered == twin.history[-1].entered is not None
        else:
            assert line.history[-1].entered is None and not line.history[-1].forwarded


def test_enforce_writes_every_other_line_through_with_one_decision(tmp_path: Path) -> None:
    """One line per triaged version, in triage order; a version Stage 4 doesn't work on is its
    input line (from `ast.jsonl` when Stages 2-3 read it) with `dropped_decision` appended."""
    out = run(tmp_path, "enforce", (Late(),))
    assert [c.change.new.ref.name for c in out] == [c.change.new.ref.name for c in RUN]
    lines = (tmp_path / "correlate.jsonl").read_bytes().splitlines()
    assert len(lines) == len(RUN)
    for given, line in zip(RUN, out, strict=True):
        name = given.change.new.ref.name
        if name in WORK:
            continue
        stopped = next(d for d in given.history if not d.forwarded and d.audit is None)
        assert stopped.code is not None
        decision = dropped_decision(stopped.code, 0.0)
        assert line == given.model_copy(update={"history": (*given.history, decision)})
        assert line.findings == given.findings  # Late never ran on `late`: dropped at gate 1
    quiet = next(c for c in out if c.change.new.ref.name == "quiet").history[-1]
    assert quiet.reason == "score 0; dropped at g1: no-signal:clean"
    assert (quiet.code, quiet.score, quiet.stage) == ("g1:drop:no-signal:clean", 0.0, "correlate")
    no_files = next(c for c in out if c.change.new.ref.name == "no-files").history[-1]
    assert no_files.reason == "score 0; exited at g2: no-files:size-cap"
    funnel = json.loads((tmp_path / CORRELATE_INFO).read_text())["funnel"]
    assert funnel["mode"] == "enforce"
    assert funnel["entered"] == {"gates": 4, "git-dependency": 0, "follow-on": 0, "audit": 12}
    assert funnel["exits"] == {
        "g1": {"no-signal:clean": 2},
        "g2": {"no-code-change:clean": 1, "no-files:size-cap": 1},
    }
    assert funnel["would_audit"] == {"g1:low": 12, "g3:low": 12}
    assert funnel["reports_via"] == {"funnel": 1}


def test_appended_adds_a_decision_without_parsing_the_line() -> None:
    decision = dropped_decision("g2:drop:no-code-change:low", 2.0)
    for given in (RUN[0], RUN[0].model_copy(update={"history": ()})):
        line = given.model_dump_json().encode() + b"\n"
        out = Candidate.model_validate_json(appended(line, decision))
        assert out == given.model_copy(update={"history": (*given.history, decision)})
    with pytest.raises(ValueError, match="history"):
        appended(b'{"history":[],"change":{}}', decision)


def test_enforce_compares_the_funnel_s_versions_with_a_signal_then_ten_audits(
    tmp_path: Path,
) -> None:
    """Flagged first, then by pre-Stage-4 score, then in triage order; then audits, at most
    `MAX_AUDIT_COMPARISONS`; an unflagged watched update is no longer compared."""
    shadow_repo = Repo()
    run(tmp_path / "shadow", "shadow", repo=shadow_repo)
    assert "watched" in shadow_repo.asked  # today's `wants_repo`
    repo = Repo()
    out = run(tmp_path / "enforce", "enforce", repo=repo)
    audits = [v.change.new.ref.name for v in AUDITS][:MAX_AUDIT_COMPARISONS]
    assert repo.asked == {"hit", "scored-4", "scored-5", *audits}
    would = {c.change.new.ref.name for c in out if c.history[-1].would_compare}
    assert would == repo.asked
    compare = {c.change.new.ref.name: c.history[-1].compare for c in out}
    assert compare["hit"] == "ok" and compare["lookup"] is None and compare["watched"] is None

    # Over a budget of 2: the flagged version, then the higher score; the rest are noted.
    repo = Repo()
    out = run(tmp_path / "budget", "enforce", repo=repo, max_comparisons=2)
    assert repo.asked == {"hit", "scored-5"}
    over = {c.change.new.ref.name for c in out if c.history[-1].compare == "over-budget"}
    assert over == {"scored-4", *audits}
    info = json.loads((tmp_path / "budget" / CORRELATE_INFO).read_text())
    assert info["repo_budget"] == {
        "max_comparisons": 2,
        "wanted": 3 + MAX_AUDIT_COMPARISONS,
        "flagged": 1,
        "over_budget": 1 + MAX_AUDIT_COMPARISONS,
    }


def test_enforce_plans_audits_last(tmp_path: Path) -> None:
    """Dependency lookups and git dependencies are planned over the funnel's versions first and
    the audits last, so an audit never takes a funnel version's place under a cap. A dropped
    version whose git dependency is planned enters as `git-dependency`."""
    deps = Deps()
    sources = Sources({"audit-00", "quiet"}, cap=1)
    ctx = CorrelationContext(as_of=CTX.as_of, dependencies=deps)
    write_run(tmp_path, RUN)
    out = correlate_run(tmp_path, ctx, [], sources=sources, mode="enforce")
    names = [c.change.new.ref.name for c in RUN]
    funnel_first = [n for n in names if n in WORK | {"quiet"} and not n.startswith("audit")]
    assert deps.seen == [*funnel_first, *(n for n in names if n.startswith("audit"))]
    assert sources.seen == ["quiet", "audit-00"]  # `audit-00` comes first in triage order
    entered = {c.change.new.ref.name: c.history[-1].entered for c in out}
    assert entered["quiet"] == "git-dependency" and entered["audit-00"] == "audit"
    assert sources.read == WORK | {"quiet"}  # only the work set's dependencies are read
    funnel = json.loads((tmp_path / CORRELATE_INFO).read_text())["funnel"]
    assert funnel["entered"]["git-dependency"] == 1
    assert funnel["exits"]["g1"] == {"no-signal:clean": 1}  # `late`; `quiet` taken back
    info = json.loads((tmp_path / CORRELATE_INFO).read_text())
    assert info["git_dependencies"]["planned"] == 1
    out.close()


def test_enforce_parses_each_line_once_and_holds_no_run_sized_list(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A run that is mostly gate-1 drops: one indexing pass reads every line, then only the
    work set is parsed again; dropped lines are written through as text, and nothing close to
    the run's size is held (the 13 GB `MemoryMax`)."""
    count, every = 3000, 100
    pad = "x" * 4000
    versions = [
        version(f"v{i:05}", gates(*PASSED), MEDIUM)
        if i % every == 0
        else version(f"v{i:05}", gates("g1:drop:no-signal:clean"))
        for i in range(count)
    ]
    versions = [
        v.model_copy(
            update={
                "change": v.change.model_copy(
                    update={"new": v.change.new.model_copy(update={"manifest": {"d": pad}})}
                )
            }
        )
        for v in versions
    ]
    write_run(tmp_path, versions)
    loads = [0]
    original = RunVersions._load

    def counting(self: RunVersions, line: bytes) -> Candidate:
        loads[0] += 1
        return original(self, line)

    monkeypatch.setattr(RunVersions, "_load", counting)
    monkeypatch.setattr(correlate_module, "WRITE_WINDOW", 64)
    size = (tmp_path / "triage.jsonl").stat().st_size
    tracemalloc.start()
    try:
        out = correlate_run(tmp_path, CTX, [], mode="enforce", workers=2)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    work = count // every
    assert loads[0] == count + work
    assert peak < size / 4, (peak, size)
    assert len(out) == count
    out.close()


class RepoHit:
    """A Stage 4 rule that reports any version compared with its repository."""

    id = "repo.hit"
    version = 1

    def evaluate_candidate(self, c: Candidate, ctx: CorrelationContext) -> Sequence[Finding]:
        return [finding(self.id, Severity.HIGH, 5.0)] if ctx.repo is not None else []


def test_shadow_marks_a_report_resting_on_a_comparison_enforce_skips_as_a_loss(
    tmp_path: Path,
) -> None:
    """Shadow mode compares every watched update (today's `wants_repo`); enforce compares only
    what entered through the gates with a signal (`would_compare`). A report that rests on a
    comparison enforce wouldn't make is one enforce loses: `via` audit, out of the headline."""
    versions = [
        version("hit", gates(*PASSED, flagged="static"), MEDIUM, watched=True),
        version(
            "watched-lookup",
            gates("g1:pass:watched", "g2:pass:code-changed", "g3:pass:lookup"),
            finding("npm.undeclared-package", Severity.INFO, 0.0),
            watched=True,
        ),
    ]
    vias = {}
    for mode in ("shadow", "enforce"):
        write_run(tmp_path / mode, versions)
        out = correlate_run(tmp_path / mode, CTX, (RepoHit(),), mode=mode, repo=Repo())
        vias[mode] = {c.change.new.ref.name: c.history[-1].via for c in out}
        out.close()
    assert vias["shadow"] == {"hit": "funnel", "watched-lookup": "audit"}
    assert vias["enforce"] == {"hit": "funnel", "watched-lookup": None}
