"""Per-package guards (fix loop F1, 2026-12-24, `core.guard`): an exception one package's
content raises in a rule or an analysis becomes that version's `<stage>.unanalysed` finding,
MEDIUM (gate 2 and gate 3 pass it), never a failed stage. A full disk and a network failure
still propagate (CLAUDE.md, decisions 0009 and 0027)."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime

import pytest

from kitsunox.core.guard import (
    CODE_UNANALYSED,
    CORRELATE_UNANALYSED,
    METADATA_UNANALYSED,
    STATIC_UNANALYSED,
    guarded,
)
from kitsunox.core.models import (
    Candidate,
    Change,
    Finding,
    PackageBatch,
    PackageVersionRef,
    PublishInfo,
    Severity,
    VersionSnapshot,
)
from kitsunox.core.rules import FileMatch, RuleContext, run_rules
from kitsunox.lang.javascript import FileCapabilities
from kitsunox.rules.unanalysed import Unanalysed
from kitsunox.stages import ast as ast_stage
from kitsunox.stages.ast import CapabilityCache, CodeChange
from kitsunox.stages.ast import analyse_batch as ast_batch
from kitsunox.stages.correlate import CorrelationContext, correlate
from kitsunox.stages.static import ContentCache
from kitsunox.stages.static import analyse_batch as static_batch
from kitsunox.util.disk import DiskSpaceError
from kitsunox.util.http import FetchError, TransientFetchError


class Boom:
    """A rule of every stage that raises on whatever it is given."""

    id = "test.boom"
    version = 1

    def __init__(self, exc: BaseException | None = None) -> None:
        self.exc = exc or RecursionError("maximum recursion depth exceeded")

    def _raise(self) -> list[Finding]:
        raise self.exc

    def evaluate(self, change: Change, ctx: RuleContext) -> Sequence[Finding]:
        return self._raise()

    def evaluate_text(self, text: str) -> Sequence[FileMatch]:
        raise self.exc

    def evaluate_code(self, change: CodeChange) -> Sequence[Finding]:
        return self._raise()

    def evaluate_candidate(self, c: Candidate, ctx: CorrelationContext) -> Sequence[Finding]:
        return self._raise()


def snap(version: str) -> VersionSnapshot:
    return VersionSnapshot(
        ref=PackageVersionRef(ecosystem="npm", name="kx", version=version),
        publish=PublishInfo(),
        manifest={},
    )


def batch() -> PackageBatch:
    return PackageBatch(
        ecosystem="npm",
        name="kx",
        base=snap("1.0.0"),
        versions=(Candidate(change=Change(new=snap("1.0.1"), previous=snap("1.0.0"))),),
    )


BASE = {"index.js": b"module.exports = 1"}
NEW = {"index.js": b"module.exports = 2", "lib/x.js": b"fetch(u)"}
TREES = {"1.0.0": BASE, "1.0.1": NEW}


def test_guarded_turns_an_exception_into_a_medium_finding() -> None:
    (finding,) = guarded(CODE_UNANALYSED, "Stage 3 rule `x`", Boom()._raise)
    assert (finding.rule_id, finding.severity, finding.weight) == (
        CODE_UNANALYSED,
        Severity.MEDIUM,
        3.0,
    )
    assert "RecursionError" in finding.explanation and "not counted as clean" in finding.explanation


@pytest.mark.parametrize(
    "exc", [DiskSpaceError("blobs: 1 GiB free"), FetchError("x"), TransientFetchError("x")]
)
def test_a_full_disk_and_a_network_failure_propagate(exc: Exception) -> None:
    with pytest.raises(type(exc)):
        guarded(CODE_UNANALYSED, "x", Boom(exc)._raise)
    with pytest.raises(type(exc)):
        run_rules([Boom(exc)], batch().versions[0].change, RuleContext(as_of=datetime.now(UTC)))


def test_stage1_rules_are_guarded() -> None:
    (finding,) = run_rules(
        [Boom()], batch().versions[0].change, RuleContext(as_of=datetime(2026, 12, 24, tzinfo=UTC))
    )
    assert finding.rule_id == METADATA_UNANALYSED and "test.boom" in finding.explanation


def test_stage2_file_rules_are_guarded_and_their_failure_is_not_cached() -> None:
    cache = ContentCache(None, [Boom()])
    (version,) = static_batch(batch(), lambda s: TREES[s.ref.version], cache).versions
    assert STATIC_UNANALYSED in {f.rule_id for f in version.findings}
    assert version.history[-1].forwarded and version.history[-1].code == "g2:pass:signal"


def test_stage2_a_disk_floor_still_stops_the_stage() -> None:
    cache = ContentCache(None, [Boom(DiskSpaceError("x"))])
    with pytest.raises(DiskSpaceError):
        static_batch(batch(), lambda s: TREES[s.ref.version], cache)


def test_stage3_rules_are_guarded() -> None:
    (version,) = ast_batch(
        batch(), lambda s: TREES[s.ref.version], CapabilityCache(None), [Boom()]
    ).versions
    (finding,) = version.findings
    assert finding.rule_id == CODE_UNANALYSED and "test.boom" in finding.explanation
    assert version.history[-1].forwarded and version.history[-1].flagged


def test_stage3_an_analysis_that_raises_reads_the_file_as_unread(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def explode(content: bytes, language: str) -> FileCapabilities:
        if b"fetch" in content:
            raise RecursionError("maximum recursion depth exceeded")
        return FileCapabilities(language=language, parse_errors=False, uses=())

    monkeypatch.setattr(ast_stage, "analyse_source", explode)
    cache = CapabilityCache(None)
    result = cache.get(b"fetch(u)", "javascript")
    assert result.parse_errors and result.unread.startswith("RecursionError")
    (version,) = ast_batch(batch(), lambda s: TREES[s.ref.version], cache, [Unanalysed()]).versions
    (finding,) = version.findings
    assert finding.rule_id == CODE_UNANALYSED and finding.severity is Severity.MEDIUM
    assert "`lib/x.js`" in finding.explanation
    assert version.history[-1].forwarded


def test_stage3_an_unread_file_the_previous_release_shipped_unchanged_is_low(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def explode(content: bytes, language: str) -> FileCapabilities:
        raise RecursionError("deep")

    monkeypatch.setattr(ast_stage, "analyse_source", explode)
    same = {"1.0.0": NEW, "1.0.1": NEW | {"README.md": b"x"}}
    (version,) = ast_batch(
        batch(), lambda s: same[s.ref.version], CapabilityCache(None), [Unanalysed()]
    ).versions
    assert {f.severity for f in version.findings} == {Severity.LOW}


def test_stage4_rules_are_guarded() -> None:
    ctx = CorrelationContext(as_of=datetime(2026, 12, 24, tzinfo=UTC))
    result = correlate(batch().versions[0], ctx, [Boom()])
    (finding,) = result.findings
    assert finding.rule_id == CORRELATE_UNANALYSED
    assert result.history[-1].stage == "correlate"


def test_stage2_gate2_reading_that_raises_passes_the_version(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from kitsunox.rules.static import RULES
    from kitsunox.stages import static as static_stage

    def explode(*args: object) -> object:
        raise RecursionError("deep manifest")

    monkeypatch.setattr(static_stage, "_facts", explode)
    (version,) = static_batch(
        batch(), lambda s: TREES[s.ref.version], ContentCache(None, RULES)
    ).versions
    (finding,) = [f for f in version.findings if f.rule_id == STATIC_UNANALYSED]
    assert "Gate 2's reading" in finding.explanation and finding.severity is Severity.MEDIUM
    assert version.history[-1].forwarded
