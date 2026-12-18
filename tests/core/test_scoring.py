"""Scoring (`core/scoring.py`): the cap covers only the generic Stage 2 regexes (decision 0028)."""

from hypothesis import given
from hypothesis import strategies as st

from kitsunox.core.models import Finding, Severity
from kitsunox.core.scoring import (
    GENERIC_LOW,
    GENERIC_LOW_CAP,
    REPORT_SCORE,
    WEAK_ALONE,
    combine,
    score,
)
from kitsunox.stages import correlate
from kitsunox.stages.correlate import decide

# The cap stage versions 7 to 28 applied to every rule whose findings were all LOW.
OLD_LOW_CAP = 3.0


def finding(rule_id: str, severity: Severity, weight: float) -> Finding:
    return Finding(
        rule_id=rule_id,
        rule_version=1,
        severity=severity,
        weight=weight,
        title="t",
        explanation="e",
    )


def old_score(findings: list[Finding]) -> float:
    """`score` as it was up to stage version 28."""
    weights: dict[str, float] = {}
    above_low: set[str] = set()
    for f in findings:
        if f.severity == Severity.INFO:
            continue
        weights[f.rule_id] = max(weights.get(f.rule_id, 0.0), f.weight)
        if f.severity != Severity.LOW:
            above_low.add(f.rule_id)
    low = sum(w for rule, w in weights.items() if rule not in above_low)
    return sum(w for rule, w in weights.items() if rule in above_low) + min(low, OLD_LOW_CAP)


def other_low_only(findings: list[Finding]) -> bool:
    """Whether a rule outside `GENERIC_LOW` has findings, all of them LOW (INFO aside)."""
    counted = [f for f in findings if f.severity != Severity.INFO]
    return any(
        f.rule_id not in GENERIC_LOW
        and all(g.severity == Severity.LOW for g in counted if g.rule_id == f.rule_id)
        for f in counted
    )


RULES = st.sampled_from(
    [*sorted(GENERIC_LOW), "npm.dependency.added", "npm.publisher.unfamiliar", "code.x", "m"]
)
FINDINGS = st.lists(
    st.builds(
        finding,
        RULES,
        st.sampled_from(list(Severity)),
        st.sampled_from([0.0, 0.5, 1.0, 2.0, 3.0, 5.0, 0.3, 1.7]),
    ),
    max_size=14,
)


@given(FINDINGS)
def test_the_new_score_is_never_below_the_old_one(findings: list[Finding]) -> None:
    new, old = score(findings), old_score(findings)
    assert new >= old
    if not other_low_only(findings):
        assert new == old


@given(FINDINGS)
def test_a_report_under_the_old_score_is_still_one(findings: list[Finding]) -> None:
    """The fix only adds reports: the severe findings are unchanged and the score only grows."""
    if old_score(findings) >= REPORT_SCORE:
        assert decide(findings).forwarded


def test_correlate_re_exports_the_scoring_names() -> None:
    assert correlate.score is score
    assert correlate.WEAK_ALONE is WEAK_ALONE
    assert correlate.REPORT_SCORE == REPORT_SCORE


def test_a_weak_alone_medium_with_three_generic_low_points_still_reports() -> None:
    weak = finding("code.capability-gained", Severity.MEDIUM, 3.0)
    generic = [finding(rule, Severity.LOW, 1.0) for rule in sorted(GENERIC_LOW)[:5]]
    assert weak.rule_id in WEAK_ALONE
    assert score([weak, *generic]) == 6.0
    assert decide([weak, *generic]).forwarded
    assert not decide([weak]).forwarded


def test_the_takeover_shape_reports() -> None:
    """A takeover's metadata signals together, all LOW: 1 + 1 + 1 + 2 + 1 = 6. Under the old
    cap on every LOW-only rule they scored 3 and could never report."""
    findings = [
        finding("npm.publisher.unfamiliar", Severity.LOW, 1.0),
        finding("npm.maintainer.added", Severity.LOW, 1.0),
        finding("npm.dormant-revived", Severity.LOW, 1.0),
        finding("npm.provenance.githead-dropped", Severity.LOW, 2.0),
        finding("npm.dependency.added", Severity.LOW, 1.0),
    ]
    assert old_score(findings) == 3.0
    assert score(findings) == 6.0
    decision = decide(findings)
    assert decision.forwarded
    assert decision.reason == "score 6 >= 6"


def test_every_generic_rule_finding_alone_still_gives_three() -> None:
    """All eight generic file rules (step 4 W3 added `static.nul-in-source`), one of them in
    two files: nine LOW findings, still 3."""
    findings = [finding(rule, Severity.LOW, 1.0) for rule in sorted(GENERIC_LOW)]
    findings.append(finding("static.network", Severity.LOW, 1.0))
    assert "static.nul-in-source" in GENERIC_LOW
    assert len(findings) == 9
    assert score(findings) == GENERIC_LOW_CAP == 3.0
    assert not decide(findings).forwarded


def test_a_generic_rule_above_low_counts_in_full() -> None:
    findings = [
        finding("static.network", Severity.LOW, 1.0),
        finding("static.network", Severity.MEDIUM, 2.0),
        *(finding(rule, Severity.LOW, 1.0) for rule in sorted(GENERIC_LOW - {"static.network"})),
    ]
    assert score(findings) == 2.0 + GENERIC_LOW_CAP


def test_combine_matches_score_on_per_rule_terms() -> None:
    terms = [
        ("static.network", True, 2.0),
        ("static.process-exec", True, 2.0),
        ("npm.dependency.added", True, 1.0),
        ("npm.install-hook", False, 3.0),
    ]
    assert combine(terms) == 3.0 + 3.0 + 1.0


@given(FINDINGS)
def test_capping_every_low_rule_is_the_old_score(findings: list[Finding]) -> None:
    """Option J (`eval redecide --low-cap-all`): the cap of stage versions 7 to 28."""
    assert score(findings, cap_every_low=True) == old_score(findings)
    assert score(findings, cap_every_low=True) <= score(findings)
