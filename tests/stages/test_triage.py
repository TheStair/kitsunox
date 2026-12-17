"""Stage 1's gate (decision 0030): `triage.gated` and `triage_run` record gate 1 on Stage 1's
decision, code the batch siblings and route on the intel's findings too."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from kitsunox.core.models import (
    ArtifactRef,
    Candidate,
    Change,
    Finding,
    PackageBatch,
    PackageVersionRef,
    Popularity,
    PublishInfo,
    Severity,
    VersionSnapshot,
)
from kitsunox.core.rules import NOT_EVALUATED, RuleContext
from kitsunox.stages import funnel
from kitsunox.stages.funnel import AUDIT_RATES, TEST_SALT, GateDecision, audit_draw
from kitsunox.stages.ingest import write_jsonl
from kitsunox.stages.triage import (
    BATCH_SIBLING,
    batch_audited,
    batch_forwarded,
    gated,
    triage,
    triage_run,
)

T0 = datetime(2026, 10, 1, tzinfo=UTC)
CTX = RuleContext(as_of=T0)
BIG = 10 * 1024 * 1024


def snap(name: str, version: str, manifest: dict[str, Any] | None = None) -> VersionSnapshot:
    return VersionSnapshot(
        ref=PackageVersionRef(ecosystem="npm", name=name, version=version),
        publish=PublishInfo(published_at=T0 + timedelta(minutes=int(version.split(".")[-1]))),
        manifest=manifest or {},
        artifact=ArtifactRef(url=f"https://r.test/{name}-{version}.tgz", unpacked_size=BIG),
    )


def change(name: str, version: str, manifest: dict[str, Any] | None = None) -> Change:
    popularity = Popularity(source="t", downloads=None, period_days=30, watched=False)
    return Change(
        new=snap(name, version, manifest), previous=snap(name, "1.0.0"), popularity=popularity
    )


def finding(rule: str, severity: Severity, weight: float, explanation: str = "x") -> Finding:
    return Finding(
        rule_id=rule,
        rule_version=1,
        severity=severity,
        weight=weight,
        title="t",
        explanation=explanation,
    )


def with_findings(candidate: Candidate, *found: Finding) -> Candidate:
    return candidate.model_copy(update={"findings": candidate.findings + found})


HOOKED = change("kx", "1.0.1", {"scripts": {"preinstall": "node x.js"}})
SIBLING = change("kx", "1.0.2")
QUIET = change("quiet", "1.0.1")


def test_gate1_codes_stage1s_decision_and_its_siblings() -> None:
    triaged = [triage(c, CTX) for c in (HOOKED, SIBLING, QUIET)]
    hooked, sibling, quiet = gated(triaged)
    first = hooked.history[-1]
    assert first.code == "g1:pass:signal" and first.forwarded and first.flagged
    assert first.reason == triaged[0].history[-1].reason  # the route Stage 1 gave
    second = sibling.history[-1]
    assert second.code == "g1:pass:batch-sibling" and second.forwarded
    assert second.reason == BATCH_SIBLING and second.flagged is False and second.audit is None
    third = quiet.history[-1]
    assert third.code == "g1:drop:no-signal:clean" and not third.forwarded
    assert third.reason == "no signal" and third.score == 0
    # The batches are the same packages and versions as before the gate.
    before = batch_forwarded(triaged)
    after = batch_forwarded([hooked, sibling, quiet])
    assert [(b.name, [c.change.new.ref for c in b.versions]) for b in after] == [
        (b.name, [c.change.new.ref for c in b.versions]) for b in before
    ]
    assert len(hooked.history) == len(triaged[0].history) == 1  # replaced, not appended


def test_gate1_routes_on_the_intel_findings_and_says_so() -> None:
    known = finding("npm.dependency.known-malware", Severity.HIGH, 5.0)
    (decided,) = gated([with_findings(triage(QUIET, CTX), known)])
    decision = decided.history[-1]
    assert decision.forwarded and decision.code == "g1:pass:signal"
    assert decision.reason == "signal: npm.dependency.known-malware"
    assert decision.flagged is False  # Stage 1's flag stays the metadata rules' (wants_repo)
    lows = [finding(f"npm.low-{i}", Severity.LOW, 2.0) for i in range(2)]
    (scored,) = gated([with_findings(triage(QUIET, CTX), *lows)])
    assert scored.history[-1].reason == "signal: score 4"
    unchecked = finding("npm.dependency.missing", Severity.INFO, 0.0, f"{NOT_EVALUATED}: x")
    (incomplete,) = gated([with_findings(triage(QUIET, CTX), unchecked)])
    assert incomplete.history[-1].code == "g1:pass:intel-incomplete"
    assert incomplete.history[-1].reason == "intel-incomplete"


def test_a_drop_records_the_audit_rate_when_its_draw_is_below_it() -> None:
    low = finding("npm.maintainer.added", Severity.LOW, 1.0)
    version = with_findings(triage(QUIET, CTX), low)
    rate = AUDIT_RATES[("g1", "low")]
    ref = QUIET.new.ref
    drawn = next(s for i in range(10_000) if audit_draw(s := f"s{i}".encode(), ref) < rate)
    missed = next(s for i in range(10_000) if audit_draw(s := f"s{i}".encode(), ref) >= rate)
    (audited,) = gated([version], drawn)
    (dropped,) = gated([version], missed)
    assert audited.history[-1].code == dropped.history[-1].code == "g1:drop:no-signal:low"
    assert audited.history[-1].audit == rate and dropped.history[-1].audit is None
    assert not audited.history[-1].forwarded  # shadow mode: the audit is only recorded


def test_triage_run_writes_the_gated_candidates_and_batches(tmp_path: Path) -> None:
    write_jsonl(tmp_path / "changes.jsonl", [HOOKED, SIBLING, QUIET])
    candidates, batches = triage_run(tmp_path, CTX, salt=TEST_SALT)
    written = [
        Candidate.model_validate_json(line)
        for line in (tmp_path / "triage.jsonl").read_bytes().splitlines()
    ]
    assert written == list(candidates)
    codes = [GateDecision.parse(c.history[-1].code or "").code for c in written]
    assert codes == ["signal", "batch-sibling", "no-signal"]
    (batch,) = [
        PackageBatch.load_json(line)
        for line in (tmp_path / "batches.jsonl").read_bytes().splitlines()
    ]
    assert batch == batches[0]
    assert [c.history[-1].code for c in batch.versions] == [
        "g1:pass:signal",
        "g1:pass:batch-sibling",
    ]


def test_enforce_reads_the_audited_gate1_drops_in_batches_of_their_own(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """W9: in enforce mode Stage 2 also reads the gate-1 drops an audit draw carries on, each
    package's in a batch of its own (its previous release fetched as usual)."""
    # Every clean drop is drawn (pi = 1): the quiet version is audited.
    monkeypatch.setattr(funnel, "AUDIT_RATES", {**AUDIT_RATES, ("g1", "clean"): 1.0})
    write_jsonl(tmp_path / "changes.jsonl", [HOOKED, SIBLING, QUIET])
    shadow, shadow_batches = triage_run(tmp_path, CTX)
    assert [b.name for b in shadow_batches] == ["kx"]
    triaged = (tmp_path / "triage.jsonl").read_bytes()
    candidates, batches = triage_run(tmp_path, CTX, mode="enforce")
    assert candidates == shadow and (tmp_path / "triage.jsonl").read_bytes() == triaged
    assert [b.name for b in batches] == ["kx", "quiet"] and batches[0] == shadow_batches[0]
    audited = batches[1]
    assert audited.base == QUIET.previous and not audited.forwarded
    (version,) = audited.versions
    assert version.history[-1].code == "g1:drop:no-signal:clean"
    assert version.history[-1].audit == 1.0
    written = (tmp_path / "batches.jsonl").read_bytes().splitlines()
    assert [PackageBatch.load_json(line) for line in written] == list(batches)


def test_batch_audited_takes_only_drops_an_audit_draw_carries_on() -> None:
    other = change("other", "1.0.3")
    drawn, missed = (gated([triage(c, CTX)])[0] for c in (QUIET, other))
    decision = drawn.history[-1]
    drawn = drawn.model_copy(update={"history": (decision.model_copy(update={"audit": 0.005}),)})
    (batch,) = batch_audited([drawn, missed, *gated([triage(HOOKED, CTX)])])
    assert batch.name == "quiet" and batch.versions == (drawn,)
