"""Stage 3 rule over secrets sent to the network when the package loads (step 4 W20d).

`lang.taint.exfils` follows, through one file, the value of the whole environment
(`process.env` as a value), of an environment variable with a secret-like name
(`NPM_TOKEN`, `AWS_SECRET_ACCESS_KEY`), of a read of the machine's identity (`os.hostname()`,
`os.userInfo()`, `os.networkInterfaces()`) and of a file read whose path may name a
credential store, to a call that reaches the network (`fetch`, `axios.post`,
`https.request`, `dns.lookup`, a request's `write`/`end`, a socket's `send`).
`code.load-exfil` reports such a flow when the network call runs as the package loads, in a
file the version's load code reads (`Profile.load`) or its install code runs
(`Profile.install`): the user only has to `require` it.

Reading a secret and sending something are both common; the flow from one to the other at
load is not. A telemetry SDK sending `process.env.NODE_ENV` has no source (`NODE_ENV` is not
a secret-like name), and a client sending `process.env.API_KEY` from a function the caller
invokes does not run at load. A file read counts only when Stage 2's own credential-store
pattern (`static.sensitive-path`) matches what is read.

MEDIUM, weight 3; HIGH, weight 5, when the call sends to a destination Stage 2 rates at
MEDIUM or above as a literal IP (`static.hardcoded-ip`), an OAST or exfiltration endpoint
(`static.exfil-endpoint`) or a webhook (`static.webhook-placeholder`). Ecosystem-agnostic.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Final

from kitsunox.core.models import Evidence, EvidenceKind, Finding, Severity
from kitsunox.core.rules import BaseRule
from kitsunox.rules.static import ExfilEndpoint, HardcodedIp, SensitivePath, WebhookPlaceholder
from kitsunox.stages.ast import CodeChange, PathExfil, Profile

MAX_SHOWN: Final = 2
HIGH_WEIGHT: Final = 5.0
DESTINATION_RULES: Final = (HardcodedIp(), ExfilEndpoint(), WebhookPlaceholder())
_RANK: Final = {Severity.LOW: 0, Severity.MEDIUM: 1, Severity.HIGH: 2}


def key(item: PathExfil) -> tuple[str, str, str]:
    """What tells two flows apart across versions: the source, the sink and its code."""
    return item.flow.source, item.flow.sink, item.flow.snippet


def counted(item: PathExfil) -> bool:
    """A flow this rule reads: any source but a file read, which must name a credential store
    by Stage 2's pattern (`lang.taint` only asks for a loose word)."""
    if item.flow.source != "file":
        return True
    return SensitivePath.pattern.search(item.flow.source_snippet) is not None


def destination(item: PathExfil) -> str | None:
    """The Stage 2 rule that rates where the flow sends at MEDIUM or above (a literal IP, an
    OAST or exfiltration endpoint, a webhook), or None."""
    for text in (item.flow.destination, item.flow.snippet):
        for rule in DESTINATION_RULES:
            if any(_RANK[m.severity] >= 1 for m in rule.evaluate_text(text)):
                return rule.id
    return None


def _running(change: CodeChange) -> list[PathExfil]:
    profiles: list[Profile] = [p for p in (change.load, change.install) if p is not None]
    seen: set[tuple[str, int, str]] = set()
    out: list[PathExfil] = []
    for profile in profiles:
        for item in profile.exfils:
            mark = (item.path, item.flow.line, item.flow.source)
            if item.flow.at_load and mark not in seen and counted(item):
                seen.add(mark)
                out.append(item)
    return out


class LoadExfil(BaseRule):
    """A secret reaches the network at load (module docstring). New packages count; on an
    update, only a flow (its source, sink and the sink's code) the previous version's code
    didn't have. MEDIUM, weight 3; HIGH, weight 5, to a literal IP, an OAST endpoint or a
    webhook. Step 4 W20d; measurements in `docs/stages/ast.md`."""

    id = "code.load-exfil"
    version = 1
    severity = Severity.MEDIUM
    weight = 3.0
    title = "Sends secrets to the network at load"

    def evaluate_code(self, change: CodeChange) -> Sequence[Finding]:
        seen = {key(r) for r in change.before.exfils} if change.before else set()
        found = [item for item in _running(change) if key(item) not in seen]
        if not found:
            return ()
        rated = [(item, destination(item)) for item in found]
        rated.sort(key=lambda pair: pair[1] is None)
        high = rated[0][1]
        what = sorted({_what(item.flow.source) for item in found})
        explanation = (
            f"This version's code sends {', '.join(what)} over the network as soon as it is "
            "loaded: requiring the package is enough."
        )
        if high is not None:
            explanation += f" The destination is one `{high}` rates as an exfiltration target."
        return (
            self.finding(
                explanation,
                *(
                    evidence
                    for item, _ in rated[:MAX_SHOWN]
                    for evidence in (
                        Evidence(
                            kind=EvidenceKind.FILE_SPAN,
                            path=item.path,
                            line_start=item.flow.source_line,
                            line_end=item.flow.source_line,
                            snippet=f"[{item.flow.source}] {item.flow.source_snippet}",
                        ),
                        Evidence(
                            kind=EvidenceKind.FILE_SPAN,
                            path=item.path,
                            line_start=item.flow.line,
                            line_end=item.flow.line,
                            snippet=f"[{item.flow.sink}, at load] {item.flow.snippet}",
                        ),
                    )
                ),
                severity=Severity.HIGH if high is not None else None,
                weight=HIGH_WEIGHT if high is not None else None,
            ),
        )


def _what(source: str) -> str:
    if source == "env":
        return "the whole environment"
    if source.startswith("env:"):
        return f"the environment variable `{source.removeprefix('env:')}`"
    if source.startswith("identity:"):
        return f"the machine's identity (`{source.removeprefix('identity:')}`)"
    return "a credential file"


RULES: Final = (LoadExfil(),)
