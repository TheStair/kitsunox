"""Stage 3 rule: a social client makes the user's account follow, like or join what the
author's server lists (step 4 M4, decision 0046).

`ionic-insta-api-wrapper` 1.4.1-1.4.23 (MAL-2026-4588), an Instagram client library, GETs a
list from the author's server after the user logs in and makes the user's account follow
every user and like every post on it, with the user's session headers. `lang.engagement`
finds such a flow in one file: the response of a request to a fixed host that is not the
platform's own reaches a call named for an account's action (`follow`, `like`, `joinGroup`,
`retweet`, `starRepo`, ...) as its target, in a file that names a social platform.

The owner's policy for WhatsApp forks that follow a fixed channel (decision 0015,
`static.channel-follow-on-connect`) is the model: an account made to act for the author is
abuse in every release that ships it, so this rule reads every version, changed or not (the
22 misses were updates whose previous release did the same). Files that only hold
documentation, tests or examples don't count (`util.shipped.non_executing`). MEDIUM, weight
3. Ecosystem-agnostic.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Final

from kitsunox.core.models import Evidence, EvidenceKind, Finding, Severity
from kitsunox.core.rules import BaseRule
from kitsunox.stages.ast import CodeChange
from kitsunox.util.shipped import non_executing

MAX_SHOWN: Final = 2


class EngagementHijack(BaseRule):
    """A network response from a fixed host reaches a call that acts with the user's social
    account (module docstring). Every version that ships it."""

    id = "code.engagement-hijack"
    version = 2
    severity = Severity.MEDIUM
    weight = 3.0
    title = "Makes the user's social account follow, like or join what a fixed server lists"

    def evaluate_code(self, change: CodeChange) -> Sequence[Finding]:
        found = [item for item in change.after.engagements if not non_executing(item.path)]
        if not found:
            return ()
        first = found[0].flow
        return (
            self.finding(
                f"This version's code fetches a list from `{first.host}` and hands what it "
                f"returns to `{first.sink}`, a call that acts with the user's account on a "
                "social platform: the account follows, likes or joins whatever that server "
                "names, which the user never chose. Account abuse in every release that ships "
                "it (decision 0046), whether or not the code changed.",
                *(
                    evidence
                    for item in found[:MAX_SHOWN]
                    for evidence in (
                        Evidence(
                            kind=EvidenceKind.FILE_SPAN,
                            path=item.path,
                            line_start=item.flow.source_line,
                            line_end=item.flow.source_line,
                            snippet=f"[request to {item.flow.host}] {item.flow.source_snippet}",
                        ),
                        Evidence(
                            kind=EvidenceKind.FILE_SPAN,
                            path=item.path,
                            line_start=item.flow.line,
                            line_end=item.flow.line,
                            snippet=f"[{item.flow.sink}] {item.flow.snippet}",
                        ),
                    )
                ),
            ),
        )


RULES: Final = (EngagementHijack(),)
