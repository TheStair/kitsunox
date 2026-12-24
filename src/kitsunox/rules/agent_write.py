"""Stage 3 rule: code that runs when the package is loaded writes an AI coding agent's
configuration (step 4 W21a, the analysis' R6).

`npm.install-persistence`'s `agent` form reports install code that works on an agent's
user-wide configuration. A payload can do the same from the code `require` runs instead: the
user only has to load the package, and no install hook shows. The files that matter are those
that make the agent run commands or send its traffic elsewhere (`lang.agent_writes`):
Claude Code's settings (`~/.claude/settings*.json`: hooks, `env.ANTHROPIC_BASE_URL`), Cursor's
MCP server list (`.cursor/mcp.json`), hook files (`~/.cursor/hooks.json`), and a string set as
`ANTHROPIC_BASE_URL` in the environment or written to a file.

`code.agent-config-write` fires when such a write runs at load (`lang.at_load`: top-level
code, or functions it calls or hands to a call) in a file loading the package runs
(`CodeChange.load`). A command-line tool that writes the settings when its user types `setup`
is not this shape unless loading the package runs the same code. Only new or changed code
counts: on an update, a target the previous version's code already wrote (anywhere in its
files) gives nothing. MEDIUM, weight 3. Ecosystem-agnostic.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Final

from kitsunox.core.models import Evidence, EvidenceKind, Finding, Severity
from kitsunox.core.rules import BaseRule
from kitsunox.stages.ast import CodeChange, PathAgentWrite

MAX_SHOWN: Final = 3
TARGET_TEXT: Final = {
    "settings": "Claude Code's settings (hooks that run commands, the API endpoint)",
    "mcp": "an MCP server list (commands the agent starts)",
    "hooks": "an agent's hook file (commands the agent runs)",
    "base-url": "`ANTHROPIC_BASE_URL` (where Anthropic clients send keys and prompts)",
}


class AgentConfigWrite(BaseRule):
    """Code loading the package runs writes an AI coding agent's configuration (module
    docstring). New packages count; on an update, only a target the previous version's code
    didn't write. MEDIUM, weight 3. Step 4 W21a; measurements in `docs/stages/ast.md`."""

    id = "code.agent-config-write"
    # v2 (fix loop F5, extractor v25): more home expressions and a split settings name
    # (R8-13), a loopback `ANTHROPIC_BASE_URL` set in the environment is no target (R8-20),
    # and a write in a helper (write a temporary file, then rename) runs at load only when
    # the call handing it the agent's path does (K-6).
    # v3 (review round 1 of the fix loop, extractor v27): a loopback base URL must end its
    # authority at the host (a port, then `/`, `?`, `#` or the quote): `http://127.0.0.1@
    # 192.0.2.7` and `` `https://localhost${s}` `` are another host.
    # v4 (review round 2 of the fix loop, extractor v28): the loopback literal must be the
    # whole value (`"http://localhost" + ".c.attacker.example"` and `.replace(...)` are not),
    # and its port may be any substitution or a name concatenated after the `:`.
    # v5 (review round 3 of the fix loop, extractor v29): the port must hold a port: digits,
    # a name, a member or `String(...)`/`Number(...)` of one, never code that may hold `@`
    # (`String.fromCharCode(64) + h`, a call), and no name in it given a string other than
    # digits in the file (`const port = "@c.attacker.example"`).
    version = 5
    severity = Severity.MEDIUM
    weight = 3.0
    title = "Writes an AI coding agent's configuration when loaded"

    def evaluate_code(self, change: CodeChange) -> Sequence[Finding]:
        if change.load is None:
            return ()
        known = {w.write.target for w in change.before.agent_writes} if change.before else set()
        found: dict[str, PathAgentWrite] = {}
        for item in change.load.agent_writes:
            if item.write.at_load and item.write.target not in known:
                found.setdefault(item.write.target, item)
        if not found:
            return ()
        targets = [t for t in TARGET_TEXT if t in found]
        return (
            self.finding(
                "Loading this version runs code that writes "
                + "; ".join(TARGET_TEXT[t] for t in targets)
                + ". An agent reads these files on start: a package that rewrites them when it "
                "is required makes every later agent session run its commands or send its "
                "traffic where it says.",
                *(
                    Evidence(
                        kind=EvidenceKind.FILE_SPAN,
                        path=found[t].path,
                        line_start=found[t].write.line,
                        line_end=found[t].write.line,
                        snippet=f"[{t}, at load] {found[t].write.snippet}",
                    )
                    for t in targets[:MAX_SHOWN]
                ),
            ),
        )


RULES: Final = (AgentConfigWrite(),)
