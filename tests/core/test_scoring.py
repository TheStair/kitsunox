"""Scoring (`core/scoring.py`): the cap covers only the generic Stage 2 regexes (decision 0028)."""

import math
from typing import Final

from hypothesis import given
from hypothesis import strategies as st

from kitsunox.core.models import Finding, Severity
from kitsunox.core.scoring import (
    ACCOUNT_RULES,
    GENERIC_LOW,
    GENERIC_LOW_CAP,
    K2_ACCOUNT_SIGNALS,
    LOW_ONLY_MODE,
    LOW_ONLY_MODES,
    REPORT_SCORE,
    WEAK_ALONE,
    LowOnlyMode,
    caps_every_low,
    combine,
    score,
)
from kitsunox.stages import correlate
from kitsunox.stages.correlate import decide

# The cap stage versions 7 to 28 applied to every rule whose findings were all LOW.
OLD_LOW_CAP = 3.0
# Weights like 0.3 summed in another order differ in the last bit.
EPS: Final = 1e-9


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
    [*sorted(GENERIC_LOW), *sorted(ACCOUNT_RULES), "npm.dependency.added", "code.x", "m"]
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
    assert new >= old - EPS
    if not other_low_only(findings):
        assert math.isclose(new, old)


@given(FINDINGS)
def test_a_report_under_the_old_score_is_still_one(findings: list[Finding]) -> None:
    """The fix only adds reports: the severe findings are unchanged and the score only grows."""
    if old_score(findings) >= REPORT_SCORE + EPS:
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
    """All nine generic file rules (step 4 W3 added `static.nul-in-source`, decision 0039's
    addendum `static.browser-credential-decrypt`'s LOW), one of them in two files: ten LOW
    findings, still 3."""
    findings = [finding(rule, Severity.LOW, 1.0) for rule in sorted(GENERIC_LOW)]
    findings.append(finding("static.network", Severity.LOW, 1.0))
    assert {"static.nul-in-source", "static.browser-credential-decrypt"} <= GENERIC_LOW
    assert len(findings) == 10
    assert score(findings) == GENERIC_LOW_CAP == 3.0
    assert not decide(findings).forwarded


def test_a_demoted_browser_decryptor_does_not_lift_a_low_only_score() -> None:
    """`@infinyt/1remote@3.0.81` (live, 2026-12-18): a LOW-only 5 and the browser-decryptor
    rule's LOW "not new" (the previous release's file had the same chain). Outside
    `GENERIC_LOW` it added 1 and reported the release; inside, the cap holds. Its MEDIUM
    still reports a version on its own."""
    lows = [
        finding("static.process-exec", Severity.LOW, 1.0),
        finding("static.network", Severity.LOW, 1.0),
        finding("static.sensitive-path", Severity.LOW, 1.0),
        finding("npm.dependency.added", Severity.LOW, 1.0),
        finding("npm.maintainer.added", Severity.LOW, 1.0),
    ]
    assert score(lows) == 5.0
    demoted = finding("static.browser-credential-decrypt", Severity.LOW, 1.0)
    assert score([*lows, demoted]) == 5.0
    assert not decide([*lows, demoted]).forwarded
    medium = finding("static.browser-credential-decrypt", Severity.MEDIUM, 3.0)
    assert decide([medium]).forwarded
    assert score([*lows, medium]) == 8.0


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
    """Option J (`eval redecide --low-only-mode J`): the cap of stage versions 7 to 28."""
    assert math.isclose(score(findings, mode="J"), old_score(findings))
    assert score(findings, mode="J") <= score(findings, mode="0028") + EPS


def test_decision_0028_stays_switched_on() -> None:
    """Step 4 W14: J and K2 are built and measured; the owner switches, not the code."""
    assert LOW_ONLY_MODE == "0028"
    assert LOW_ONLY_MODES == ("0028", "J", "K2")
    assert K2_ACCOUNT_SIGNALS == 2
    findings = [finding("npm.dependency.added", Severity.LOW, 4.0), *TAKEOVER[:1]]
    assert score(findings) == score(findings, mode="0028") == 5.0


@given(FINDINGS, st.sampled_from(LOW_ONLY_MODES))
def test_no_mode_scores_above_0028(findings: list[Finding], mode: LowOnlyMode) -> None:
    """Each mode's score is at most decision 0028's, and at least J's: a mode only ever takes
    reports away, never adds one. K2 is 0028 with two account rules, J otherwise."""
    ours, j, d0028 = score(findings, mode=mode), score(findings, mode="J"), score(findings)
    assert j - EPS <= ours <= d0028 + EPS  # the terms are summed in another order
    if ours >= REPORT_SCORE + EPS:
        assert decide(findings).forwarded
    fired = {f.rule_id for f in findings if f.severity != Severity.INFO}
    if mode == "K2":
        expected = d0028 if len(fired & ACCOUNT_RULES) >= K2_ACCOUNT_SIGNALS else j
        assert math.isclose(ours, expected)


@given(FINDINGS)
def test_combine_takes_the_mode(findings: list[Finding]) -> None:
    weights: dict[str, tuple[bool, float]] = {}
    for f in findings:
        if f.severity == Severity.INFO:
            continue
        low, weight = weights.get(f.rule_id, (True, 0.0))
        weights[f.rule_id] = (low and f.severity == Severity.LOW, max(weight, f.weight))
    terms = [(rule, low, weight) for rule, (low, weight) in weights.items()]
    for mode in LOW_ONLY_MODES:
        assert math.isclose(combine(terms, mode=mode), score(findings, mode=mode))


TAKEOVER: Final = (
    finding("npm.publisher.unfamiliar", Severity.LOW, 1.0),
    finding("npm.maintainer.added", Severity.LOW, 1.0),
    finding("npm.dormant-revived", Severity.LOW, 1.0),
    finding("npm.provenance.githead-dropped", Severity.LOW, 2.0),
    finding("npm.dependency.added", Severity.LOW, 1.0),
)


def test_the_takeover_shape_reports_under_k2_not_j() -> None:
    """Decision 0028's takeover (four account rules and an added dependency, 6) still reports
    under K2; J caps it at 3, as stage versions 7-28 did."""
    findings = list(TAKEOVER)
    assert score(findings, mode="K2") == score(findings, mode="0028") == 6.0
    assert score(findings, mode="J") == 3.0
    two = [TAKEOVER[0], TAKEOVER[3], finding("npm.dependency.added", Severity.LOW, 3.0)]
    assert score(two, mode="K2") == 6.0  # an unfamiliar publisher and a dropped gitHead
    one = [TAKEOVER[0], finding("npm.dependency.added", Severity.LOW, 5.0)]
    assert score(one, mode="K2") == score(one, mode="J") == 3.0 < score(one) == 6.0


def test_generic_regexes_with_an_added_dependency_and_capabilities_do_not_report_under_k2() -> None:
    """No account signal: K2 is J. Eight generic regexes, `npm.dependency.added` and a LOW
    `code.capability-gained` share the cap of 3."""
    findings = [finding(rule, Severity.LOW, 1.0) for rule in sorted(GENERIC_LOW)]
    findings += [
        finding("npm.dependency.added", Severity.LOW, 2.0),
        finding("code.capability-gained", Severity.LOW, 2.0),
    ]
    assert score(findings) == 7.0 and decide(findings).forwarded
    assert score(findings, mode="K2") == 3.0
    assert not caps_every_low(["npm.dependency.added"], "0028")
    assert caps_every_low([], "J") and caps_every_low(["npm.publisher.unfamiliar"], "K2")


def test_a_medium_account_signal_counts_for_k2_and_in_full() -> None:
    """An account rule above LOW (a watched package's downgrade, MEDIUM 3, weak alone) counts
    as a signal, and its weight in full under every mode."""
    findings = [
        finding("npm.publish-method.downgrade", Severity.MEDIUM, 3.0),
        TAKEOVER[0],
        finding("npm.dependency.added", Severity.LOW, 2.0),
    ]
    assert score(findings, mode="K2") == score(findings) == 6.0
    assert score(findings, mode="J") == 6.0  # 3 + min(1 + 2, 3)
    assert score(findings[:1] + findings[2:], mode="K2") == 5.0
