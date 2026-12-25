"""Stage 3 rule over decoded payloads (step 4 W20a): code a file decodes and runs.

`lang.payloads` finds the calls that run text (`eval`, `Function`, `vm`, `_compile`, a command
runner, `require`) and decodes what the file hands them from a literal (base64, hex,
character codes, gzip; Stage 2's decoder, `util.encoded`). Stage 3 keeps the decoded text and,
for code, the capabilities the decoded code itself uses (`Profile.decoded_payloads`).
`code.decoded-payload` fires when what runs is something a reviewer must see:

- decoded **code** that reaches the network, runs processes, takes the whole environment or
  loads native code, or whose text names `child_process`, an exfiltration endpoint, a webhook,
  a URL (an address of any kind), a public IP, a credential store's path or `npm install`;
- a decoded **command** (any: a command written so that the file doesn't show it);
- a decoded **module** name for a module that runs processes, reaches the network, reads
  files, runs code or loads native code (`require(atob("Y2hpbGRfcHJvY2Vzcw=="))`).

Decoding below Stage 2's volume floor (`static.encoded-blob` counts from 10k characters) is
the point: a 700-character reverse shell is small. Ecosystem-agnostic.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from typing import Final

from kitsunox.core.models import Evidence, EvidenceKind, Finding, Severity
from kitsunox.core.rules import BaseRule
from kitsunox.lang.javascript import Capability, FoldedString
from kitsunox.rules.folded import indicators
from kitsunox.stages.ast import CodeChange, PathDecoded, Profile
from kitsunox.util.shipped import non_executing

C = Capability
CODE_CAPABILITIES: Final = (C.NETWORK, C.PROCESS, C.ENV_ALL, C.NATIVE)
MODULE_CAPABILITIES: Final = frozenset(
    {C.NETWORK, C.PROCESS, C.FILESYSTEM, C.DYNAMIC_CODE, C.NATIVE}
)
URL: Final = re.compile(r"\b(?:https?|wss?|ftp)://[^\s\"'`<>]{3,}", re.IGNORECASE)
NPM_INSTALL: Final = re.compile(r"\bnpm\s+(?:install|i|add)\b", re.IGNORECASE)
MAX_SHOWN: Final = 3
VALUE_CHARS: Final = 160  # of the decoded text shown in the evidence
KEY_CHARS: Final = 512  # of the decoded text that tells two payloads apart


def reasons(item: PathDecoded) -> list[str]:
    """Why a decoded payload is worth a reviewer's look (module docstring), or nothing."""
    payload = item.payload
    if payload.reads_as == "command":
        return ["a command"]
    if payload.reads_as == "module":
        return [f"the `{c.value}` module" for c in payload.capabilities if c in MODULE_CAPABILITIES]
    out = [f"`{c.value}`" for c in CODE_CAPABILITIES if c in payload.capabilities]
    value = payload.value
    # Stage 2's patterns as `code.folded-indicator` reads them, over the whole decoded text.
    plain = FoldedString(value=value, line=payload.line, snippet=payload.snippet)
    out += sorted({f"`{text[:60]}`" for _, text in indicators(plain)})
    if URL.search(value):
        out.append("a URL")
    if NPM_INSTALL.search(value):
        out.append("`npm install`")
    return out


def key(item: PathDecoded) -> tuple[str, str]:
    """What tells two payloads apart across versions: the sink and the decoded text."""
    return item.payload.sink, item.payload.value[:KEY_CHARS]


def _places(profile: Profile | None) -> set[tuple[str, int]]:
    return {(d.path, d.payload.line) for d in profile.decoded_payloads} if profile else set()


class DecodedPayload(BaseRule):
    """Code decodes text from a literal and runs it: as code (`eval`, `Function`, `vm`,
    `_compile`), as a command, or as a module's name for `require` (module docstring). Writing
    a payload as base64, hex or character codes only keeps a search of the file from finding
    it. New packages count; on an update, only a payload (its sink and decoded text) the
    previous version's code didn't run. Files that only hold documentation, tests or examples
    count only when the version's install or load code reads them.

    MEDIUM, weight 3; HIGH, weight 5, when the call runs at load in a file the install code
    or loading the package runs (`lang.at_load`). Step 4 W20a; measurements in
    `docs/stages/ast.md`.

    v2 (fix loop F4, 2026-12-24, R8-10; extractor v24): a sink reached other than by its name
    (`(0, eval)`, `global["eval"]`, an alias, `[].constructor.constructor`, a renamed `vm`
    function), a payload passed in as a parameter, and base64 joined from short chunks
    count."""

    id = "code.decoded-payload"
    version = 2
    severity = Severity.MEDIUM
    weight = 3.0
    title = "Decodes a payload and runs it"

    def evaluate_code(self, change: CodeChange) -> Sequence[Finding]:
        seen = {key(d) for d in change.before.decoded_payloads} if change.before else set()
        running = _places(change.load) | _places(change.install)
        found = []
        for item in change.after.decoded_payloads:
            if key(item) in seen:
                continue
            if non_executing(item.path) and (item.path, item.payload.line) not in running:
                continue
            if why := reasons(item):
                found.append((item, why))
        if not found:
            return ()
        loading = [
            (item, why)
            for item, why in found
            if item.payload.at_load and (item.path, item.payload.line) in running
        ]
        high = bool(loading)
        shown = (loading + [f for f in found if f not in loading])[:MAX_SHOWN]
        first, why = shown[0]
        return (
            self.finding(
                f"This version's code decodes text from a literal ({_layers(first)}) and hands "
                f"it to `{first.payload.sink}`, which runs it as "
                f"{_READS[first.payload.reads_as]}; the decoded text has "
                + ", ".join(why)
                + (
                    ". The call runs when its file is loaded, in code that installing or "
                    "loading the package runs."
                    if high
                    else "."
                )
                + " Written this way, the payload appears in no literal of the file.",
                *(
                    Evidence(
                        kind=EvidenceKind.FILE_SPAN,
                        path=item.path,
                        line_start=item.payload.line,
                        line_end=item.payload.line,
                        snippet=f"[{item.payload.sink}{', at load' if item.payload.at_load else ''}"
                        f"] {item.payload.snippet} => {item.payload.value[:VALUE_CHARS]!r}"
                        f" ({item.payload.chars} characters decoded)",
                    )
                    for item, _ in shown
                ),
                severity=Severity.HIGH if high else None,
                weight=5.0 if high else None,
            ),
        )


_READS: Final = {"code": "code", "command": "a command", "module": "the name of a module to load"}


def _layers(item: PathDecoded) -> str:
    layers = item.payload.layers
    if layers == ("fold",):
        return "with `atob`, `Buffer.from` or `String.fromCharCode`"
    return " then ".join(layers)


RULES: Final = (DecodedPayload(),)
