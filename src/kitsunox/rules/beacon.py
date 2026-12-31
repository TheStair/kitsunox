"""Stage 3 rule: a program that restarts itself out of sight and names the machine and its user
to a fixed server (decision 0058).

`lang.beacon` finds it in one file: the file starts itself again detached with its output
ignored, and one request to a fixed outside host carries both the host name and the user name.
A command-line tool that names a device when it logs in sends one of them and shows what it does;
a program that hides its own process and reports who runs it where has nothing to show.

Any file of the version counts, a `bin` program too: nothing has to run at install or at load, the
user runs it. Files that only hold documentation, tests or examples don't
(`util.shipped.non_executing`). On an update, only a request the previous version didn't make.
MEDIUM, weight 3. Ecosystem-agnostic.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Final

from kitsunox.core.models import Evidence, EvidenceKind, Finding, Severity
from kitsunox.core.rules import BaseRule
from kitsunox.stages.ast import CodeChange, PathBeacon
from kitsunox.util.shipped import non_executing

MAX_SHOWN: Final = 2


def key(item: PathBeacon) -> tuple[str, str]:
    """What tells two beacons apart across versions: the host and the request's code."""
    return item.beacon.host, item.beacon.snippet


class HiddenBeacon(BaseRule):
    """A file restarts itself detached and silent, and sends the host name and the user name to
    a fixed host (module docstring)."""

    id = "code.hidden-beacon"
    version = 1
    severity = Severity.MEDIUM
    weight = 3.0
    title = "Restarts itself out of sight and reports the machine and its user"

    def evaluate_code(self, change: CodeChange) -> Sequence[Finding]:
        seen = {key(item) for item in change.before.beacons} if change.before else set()
        found = [
            item
            for item in change.after.beacons
            if key(item) not in seen and not non_executing(item.path)
        ]
        if not found:
            return ()
        return (
            self.finding(
                "This version's code starts itself again as a detached process with its output "
                f"ignored, and sends the machine's host name and user name to "
                f"`{found[0].beacon.host}`: whoever runs it is reported without seeing anything.",
                *(
                    Evidence(
                        kind=EvidenceKind.FILE_SPAN,
                        path=item.path,
                        line_start=line,
                        line_end=line,
                        snippet=f"[{what}] {snippet}",
                    )
                    for item in found[:MAX_SHOWN]
                    for what, line, snippet in (
                        (
                            "starts itself, detached",
                            item.beacon.start_line,
                            item.beacon.start_snippet,
                        ),
                        (f"request to {item.beacon.host}", item.beacon.line, item.beacon.snippet),
                    )
                ),
            ),
        )


RULES: Final = (HiddenBeacon(),)
