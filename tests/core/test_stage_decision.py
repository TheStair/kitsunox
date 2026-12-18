"""`StageDecision`'s funnel fields: old files read the same, new ones stay compact."""

import pytest
from pydantic import ValidationError

from kitsunox.core.models import StageDecision

OLD_LINE = '{"stage":"static","forwarded":true,"reason":"rules: static.network"}'


def test_a_decision_written_before_the_funnel_fields_reads_and_writes_the_same() -> None:
    decision = StageDecision.model_validate_json(OLD_LINE)
    assert (decision.code, decision.flagged, decision.score) == (None, None, None)
    assert (decision.audit, decision.entered) == (None, None)
    assert decision.model_dump_json() == OLD_LINE  # unset fields are left out on disk


def test_funnel_fields_round_trip() -> None:
    decision = StageDecision(
        stage="correlate",
        forwarded=False,
        reason="score 2",
        code="g3:drop:below-gate:low",
        flagged=False,
        score=2.0,
        audit=0.05,
        entered="audit",
    )
    text = decision.model_dump_json()
    assert '"flagged":false' in text  # False is a value, not "unset"
    assert StageDecision.model_validate_json(text) == decision
    with pytest.raises(ValidationError):
        StageDecision(stage="correlate", forwarded=True, reason="r", entered="somehow")


@pytest.mark.parametrize(
    ("stage", "forwarded", "reason", "flagged", "expected"),
    [
        ("triage", True, "rules: npm.install-hook", None, True),
        ("triage", True, "watched package", None, False),  # a route, not a flag
        ("triage", False, "no signal", None, False),
        ("static", True, "rules: static.network", None, True),
        ("ast", False, "no signal", None, False),
        ("correlate", True, "score 6 >= 6", None, True),
        ("static", True, "no signal", False, False),  # passed its gate, flagged nothing
        ("triage", True, "watched package", True, True),
    ],
)
def test_is_flagged_falls_back_to_what_forwarded_meant(
    stage: str, forwarded: bool, reason: str, flagged: bool | None, expected: bool
) -> None:
    decision = StageDecision(stage=stage, forwarded=forwarded, reason=reason, flagged=flagged)
    assert decision.is_flagged() is expected
