"""Campaign links (step 4 W23, decision 0037): a release that shares an account, a role file or
a strong endpoint with a release in *another* package that we confirmed malicious (a seed).

The links come from the link store (`stages/links.py`) in Stage 4's campaign pass
(`correlate_run(campaign=...)`), as `CorrelationContext.campaign`; without them these rules
find nothing. Each finding names the seed, how it became one (our own `malicious` verdict) and
when, the shared key, and how long after the seed the release came.

- `campaign.account` (MEDIUM 3): the same publisher or e-mail address as a seed whose package
  was new (an attacker's own account), within 90 days of it.
- `campaign.code` (**LOW 1**): an install target, entry point or `bin` file that is the same
  as a seed's, or nearly the same. It ships LOW until a week of live data bounds how often
  shared code links unrelated packages (the brief; one live role-file link in 2,991 releases
  was measured before, a Baileys fork).
- `campaign.endpoint` (MEDIUM 3): a role file names the same public IP, OAST or tunnel host,
  webhook or bot id as a seed's.

Generic keys (a vendored library, a public service) are dropped by the store's document-
frequency check before a link reaches these rules.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Final

from kitsunox.core.models import Candidate, Evidence, EvidenceKind, Finding, Severity
from kitsunox.core.rules import BaseRule
from kitsunox.stages.correlate import CorrelationContext
from kitsunox.stages.links import CampaignLink, Family

# Links shown in one finding at most.
MAX_LINKS: Final = 5
_KIND_NAMES: Final = {
    "publisher": "publisher account",
    "email": "e-mail address",
    "sha256": "identical file",
    "ident": "the same code with renamed identifiers",
    "near-duplicate": "nearly the same file",
    "ip": "IP address",
    "oast": "out-of-band test host",
    "tunnel": "tunnel host",
    "webhook": "webhook",
    "telegram": "Telegram bot",
}


def _when(link: CampaignLink) -> str:
    return (
        f"{link.seed} (our verdict: malicious, recorded {link.seed_known_at:%Y-%m-%d %H:%MZ}); "
        f"this release came {link.days_after_seed:g} days after it"
    )


def _shown(link: CampaignLink) -> str:
    name = _KIND_NAMES.get(link.kind, link.kind)
    if link.family == "code":
        detail = f"{name}"
        if link.similarity is not None:
            detail += f", similarity {link.similarity:.2f}"
        return f"{detail}: the seed's {link.seed_path}"
    return f"{name} {link.key}"


class CampaignRule(BaseRule):
    """One family's links as one finding."""

    family: Family
    lead: str = ""
    why: str = ""

    def evaluate_candidate(
        self, candidate: Candidate, ctx: CorrelationContext
    ) -> Sequence[Finding]:
        links = [link for link in ctx.campaign if link.family == self.family]
        if not links:
            return ()
        evidence = tuple(
            Evidence(
                kind=EvidenceKind.METADATA if link.path is None else EvidenceKind.FILE_SPAN,
                path=link.path,
                snippet=f"{_shown(link)}; seed {_when(link)}",
            )
            for link in links[:MAX_LINKS]
        )
        seeds = sorted({link.seed for link in links})
        more = f" and {len(seeds) - 3} more" if len(seeds) > 3 else ""
        return (
            self.finding(
                f"{self.lead} {', '.join(seeds[:3])}{more}, which we confirmed malicious "
                f"(our own verdict, known by this run). {self.why}",
                *evidence,
            ),
        )


class CampaignAccount(CampaignRule):
    id = "campaign.account"
    version = 1
    severity = Severity.MEDIUM
    weight = 3.0
    title = "Published by the account of a confirmed malicious package"
    family: Family = "account"
    lead = "This release shares a publisher account or e-mail address with"
    why = (
        "That package was new when it was published, so the account was most likely made "
        "for it, and the link expires 90 days after it. Check whether this release does "
        "what the earlier one did."
    )


class CampaignCode(CampaignRule):
    id = "campaign.code"
    # v2 (step 4 review fixes): code the release's package had before the seed was published
    # is the package's own, copied by the seed (`stages.links`, first owner): no link. v3 (fix
    # loop F8, U9-4): the package's own history says so too (the changed file's previous
    # version, `PriorKeys`), not only an earlier release the store still holds.
    version = 3
    severity = Severity.LOW
    weight = 1.0
    title = "Runs the same code as a confirmed malicious package"
    family: Family = "code"
    lead = "A file npm runs or loads first (install target, entry point or bin) matches one of"
    why = (
        "LOW until a week of live data bounds how often shared code links unrelated "
        "packages; code seen in two or more other unrelated packages is never linked."
    )


class CampaignEndpoint(CampaignRule):
    id = "campaign.endpoint"
    # v2 (step 4 review fixes): an endpoint the release's package named before the seed was
    # published is the package's own (a typosquat copied the victim's entry file): no link.
    # v3 (fix loop F8, U9-4): also from the package's own history (`PriorKeys`).
    version = 3
    severity = Severity.MEDIUM
    weight = 3.0
    title = "Names the endpoint of a confirmed malicious package"
    family: Family = "endpoint"
    lead = "A file npm runs or loads first names an IP, host, webhook or bot id also named by"
    why = (
        "An endpoint seen in two or more other unrelated packages is never linked, so this is "
        "not a public service, nor one this package named before the seed was published."
    )


RULES: Final[tuple[CampaignRule, ...]] = (CampaignAccount(), CampaignCode(), CampaignEndpoint())
