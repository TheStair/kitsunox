"""The campaign rules (`rules/campaign.py`, step 4 W23): one finding per family, naming the
seed, its source, the key and the delay. Inert fixtures only."""

from datetime import UTC, datetime, timedelta

from kitsunox.core.models import (
    Candidate,
    Change,
    EvidenceKind,
    PackageVersionRef,
    PublishInfo,
    Severity,
    VersionSnapshot,
)
from kitsunox.rules.campaign import MAX_LINKS, RULES
from kitsunox.stages.correlate import CorrelationContext, decide
from kitsunox.stages.links import CampaignLink, Family

T0 = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
CANDIDATE = Candidate(
    change=Change(
        new=VersionSnapshot(
            ref=PackageVersionRef(ecosystem="npm", name="next-pkg", version="1.0.0"),
            publish=PublishInfo(published_at=T0),
            manifest={},
        )
    )
)


def link(family: Family, seed: str = "seed-pkg@1.0.0", **update: object) -> CampaignLink:
    base = CampaignLink(
        family=family,
        kind={"account": "email", "code": "sha256", "endpoint": "oast"}[family],
        key={"account": "attacker@example.invalid", "code": "ab" * 32, "endpoint": "x.oast.fun"}[
            family
        ],
        path=None if family == "account" else "index.js",
        seed=seed,
        seed_path=None if family == "account" else "lib/run.js",
        seed_source="verdict",
        seed_known_at=T0 - timedelta(days=1),
        seed_published_at=T0 - timedelta(days=2),
        days_after_seed=2.0,
    )
    return base.model_copy(update=update)


def findings(*links: CampaignLink) -> list[tuple[str, Severity, float]]:
    ctx = CorrelationContext(as_of=T0, campaign=links)
    return [
        (f.rule_id, f.severity, f.weight)
        for rule in RULES
        for f in rule.evaluate_candidate(CANDIDATE, ctx)
    ]


def test_nothing_without_links() -> None:
    assert findings() == []


def test_one_finding_per_family_with_its_severity() -> None:
    assert findings(link("account"), link("code"), link("endpoint"), link("account", "b@2")) == [
        ("campaign.account", Severity.MEDIUM, 3.0),
        ("campaign.code", Severity.LOW, 1.0),
        ("campaign.endpoint", Severity.MEDIUM, 3.0),
    ]


def test_evidence_names_seed_source_key_and_delay() -> None:
    ctx = CorrelationContext(
        as_of=T0, campaign=(link("account"), link("code", similarity=0.91, kind="near-duplicate"))
    )
    account, code = (f for rule in RULES for f in rule.evaluate_candidate(CANDIDATE, ctx))
    assert "seed-pkg@1.0.0" in account.explanation and "our own verdict" in account.explanation
    (evidence,) = account.evidence
    assert evidence.kind is EvidenceKind.METADATA and evidence.path is None
    assert evidence.snippet is not None
    assert "e-mail address attacker@example.invalid" in evidence.snippet
    assert "recorded 2026-11-30 12:00Z" in evidence.snippet and "2 days after" in evidence.snippet
    (evidence,) = code.evidence
    assert evidence.kind is EvidenceKind.FILE_SPAN and evidence.path == "index.js"
    assert evidence.snippet is not None
    assert "similarity 0.91" in evidence.snippet and "lib/run.js" in evidence.snippet


def test_many_seeds_are_capped() -> None:
    many = [link("endpoint", f"seed-{i}@1.0.0") for i in range(MAX_LINKS + 3)]
    ctx = CorrelationContext(as_of=T0, campaign=tuple(many))
    (finding,) = (f for rule in RULES for f in rule.evaluate_candidate(CANDIDATE, ctx))
    assert len(finding.evidence) == MAX_LINKS and "and 5 more" in finding.explanation


def test_an_account_or_endpoint_link_reports_and_a_code_link_alone_does_not() -> None:
    def reported(family: Family) -> bool:
        ctx = CorrelationContext(as_of=T0, campaign=(link(family),))
        found = tuple(f for rule in RULES for f in rule.evaluate_candidate(CANDIDATE, ctx))
        return decide(found).forwarded

    assert reported("account") and reported("endpoint")
    assert not reported("code")
