"""Stage 3 rule over folded strings (step 4 W5): text that only exists once the code runs.

`lang.fold` folds what code builds from constants (`"child_" + "process"`, `"\\x63..."`,
`["webhook", "site"].join(".")`, `atob("...")`, `String.fromCharCode(...)`), and Stage 3 keeps
the strings that exist only after folding (`Profile.folded_strings`). Stage 2's regular
expressions read the file as written, so they never see them. `code.folded-indicator` runs
Stage 2's own patterns over those strings, and fires when one matches text that is in no
single literal of the file: a match Stage 2 would have made had the string been written
plainly. Ecosystem-agnostic.

v3 (decision 0057): a **URL decoded from numbers** counts too, whatever its host. The
`format-lite` packages (2026-12-23, unlabelled) hide `https://api-grenval.net/meta` as numbers
XOR 0x42 and post the name of the project they run in there every half hour. No pattern names
that host, but nothing writes a server's address as character codes except to hide it: none of
16,861 packages it was measured on does. So does a **host** decoded from numbers and given to a
request on its own (`https.request({ hostname: ... })`, `FoldedString.host`). In a URL the host is
what follows the last `@`: `https://whatsapp.com@api-grenval.net/` goes to `api-grenval.net`.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator, Sequence
from typing import Final

from kitsunox.core.models import Evidence, EvidenceKind, Finding, Severity
from kitsunox.core.rules import BaseRule
from kitsunox.lang.engagement import LOCAL_HOST
from kitsunox.lang.fold import cut_spans, visible
from kitsunox.lang.javascript import FoldedString
from kitsunox.rules.static import (
    TELEGRAM_NOTE,
    TUNNEL_SUFFIX_NOTE,
    WEBHOOK_SITE_NOTE,
    ExfilEndpoint,
    HardcodedIp,
    RegexRule,
    SensitivePath,
    WebhookPlaceholder,
)
from kitsunox.stages.ast import CodeChange, PathFolded, Profile
from kitsunox.util.shipped import non_executing

# Stage 2's patterns at MEDIUM or above (a match a rule keeps at its own severity, not one it
# lowers), plus `sensitive-path` (LOW in Stage 2: a path anyone may write, but not one code
# assembles from pieces).
PATTERNS: Final[tuple[RegexRule, ...]] = (
    ExfilEndpoint(),
    WebhookPlaceholder(),
    HardcodedIp(),
    SensitivePath(),
)
KEEP_LOWERED: Final = frozenset({SensitivePath.id})
# `exfil-endpoint` lowers these when the *file* collects nothing to send (v8: a notifier for
# the user's own bot, a bare tunnel suffix). A folded string is not the file, and a service
# named in pieces is not a notifier written plainly, so they don't lower a folded match.
FILE_CONTEXT_NOTES: Final = frozenset({TELEGRAM_NOTE, WEBHOOK_SITE_NOTE, TUNNEL_SUFFIX_NOTE})
# The module that runs commands, as a specifier (`node:` or not).
CHILD_PROCESS: Final = re.compile(r"(?<![\w$])(?:node:)?child_process(?![\w$])")
CHILD_PROCESS_ID: Final = "child_process"
MAX_SHOWN: Final = 3
NON_EXECUTING_NOTE: Final = (
    " Only in documentation, test or example files that neither installing nor loading the"
    " package reads: LOW, as Stage 2 lowers the same string written plainly there."
)
# v3: a web address with a host. Its host must be decoded from numbers (`FoldedString.coded`).
# What comes before an `@` is a user name, not the host, and is never given back (`*+`).
DECODED_URL: Final = re.compile(
    r"(?<![A-Za-z0-9+.-])(?:https?|wss?)://(?:[^\s\"'`<>/?#\\@]*+@)*+"
    r"(?P<host>[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)[^\s\"'`<>]*",
    re.IGNORECASE,
)
DECODED_URL_ID: Final = "decoded-url"
DECODED_HOST_ID: Final = "decoded-host"  # a host alone, given as a request's option
# Not a server: the machine itself, documentation's domains, and WhatsApp's own links. A fork that
# hides the channel it follows is the channel rules' question (`static.channel-follow`), and the
# owner's (decision 0031).
NO_SERVER: Final = re.compile(rf"{LOCAL_HOST.pattern}|(?:^|\.)whatsapp\.com$", re.IGNORECASE)
VALUE_CHARS: Final = 120  # of the folded value shown in the evidence


def indicators(folded: FoldedString) -> Iterator[tuple[str, str]]:
    """(what matched: a Stage 2 rule id or `child_process`, the matched text) for each
    match in `folded.value` that crosses out of the verbatim spans (`lang.fold.visible`).

    v2 (fix loop F7, review of #6, R6-22): the value is read as its plain twin would be, a
    string literal in its place in the source (`folded.before`, `"`, the value, `"`,
    `folded.after`), so that a rule's lowerings that read around a match (an environment
    variable's fallback, a comparison, an option's default, an `example` field) apply as they
    do to the string written plainly. Without context (a decoded payload's text) the value is
    read alone, as before."""
    value = folded.value
    if folded.before or folded.after:
        head = folded.before + '"'
        text = head + value + '"' + folded.after
    else:
        head, text = "", value
    low, high = len(head), len(head) + len(value)
    named = False
    for rule in PATTERNS:
        for match in rule.pattern.finditer(text, low):
            if match.start() >= high:
                break
            if match.end() > high:
                continue
            if visible(folded.verbatim, match.start() - low, match.end() - low):
                continue
            if not rule.accept(match):
                continue
            note = rule.lowered(match)
            if rule.id not in KEEP_LOWERED and note is not None and note not in FILE_CONTEXT_NOTES:
                continue
            named = True
            yield rule.id, match.group(0)
    for match in CHILD_PROCESS.finditer(value):
        if not visible(folded.verbatim, match.start(), match.end()):
            yield CHILD_PROCESS_ID, match.group(0)
    if folded.coded and not named:  # one name for one address
        for match in DECODED_URL.finditer(value):
            decoded = cut_spans(folded.coded, *match.span("host"))
            if decoded and not NO_SERVER.search(match.group("host")):
                yield DECODED_URL_ID, match.group(0)
        if folded.host and not NO_SERVER.search(value):
            yield DECODED_HOST_ID, value


def found(
    profile: Profile, runs: Callable[[str], bool] = lambda path: True
) -> dict[tuple[str, str], PathFolded]:
    """Each (what matched, matched text) in `profile`'s folded strings, at its first place
    in a file that `runs` (by path), else at its first place."""
    out: dict[tuple[str, str], PathFolded] = {}
    for item in profile.folded_strings:
        for key in indicators(item.folded):
            if key not in out or (not runs(out[key].path) and runs(item.path)):
                out[key] = item
    return out


def _paths(*profiles: Profile | None) -> frozenset[str]:
    return frozenset(f.path for p in profiles if p is not None for f in p.folded_strings)


class FoldedIndicator(BaseRule):
    """Code builds, from pieces, a string that Stage 2 would flag if it were written plainly:
    an exfiltration endpoint or webhook, a URL to a public IP address, a credential store's
    path, or `child_process`; or (v3) any server it decodes from numbers. Writing such a string in
    pieces (concatenation, escapes, `join`, a reversed split, character codes, base64 or hex)
    only keeps it from being found by searching the file; nothing else needs it. New packages
    count; on an update, only an indicator the previous version's code didn't build. MEDIUM,
    weight 3."""

    id = "code.folded-indicator"
    version = 3
    severity = Severity.MEDIUM
    weight = 3.0
    title = "Builds a flagged string from pieces or numbers"

    def evaluate_code(self, change: CodeChange) -> Sequence[Finding]:
        """v2 (fix loop F7, review of #6): matches read in their source context (R6-22,
        `indicators`), excerpts of folded values past the extractor's caps (R6-8, extractor
        v26), and LOW, weight 1, when every new indicator is only in files that never run
        (documentation, tests, examples: `util.shipped.non_executing`) and that neither the
        install code nor loading the package reads (R6-19), as Stage 2 lowers the same
        string written plainly there."""
        running = _paths(change.install, change.load)

        def runs(path: str) -> bool:
            return not non_executing(path) or path in running

        before = found(change.before) if change.before is not None else {}
        new = {k: v for k, v in found(change.after, runs).items() if k not in before}
        if not new:
            return ()
        ran = {k: v for k, v in new.items() if runs(v.path)}
        low = not ran
        new = new if low else ran
        shown = sorted(new.items(), key=lambda item: (item[1].path, item[1].folded.line))
        names = sorted({f"`{text[:80]}`" for (_, text) in new})
        return (
            self.finding(
                "This version's code assembles "
                + ", ".join(names[:MAX_SHOWN])
                + (f" and {len(names) - MAX_SHOWN} more" if len(names) > MAX_SHOWN else "")
                + " from pieces (concatenation, escapes, `join`, character codes, base64 or"
                " hex), so the text appears in no literal of the file: a search of the file,"
                " Stage 2's included, can't find it." + (NON_EXECUTING_NOTE if low else ""),
                *(
                    Evidence(
                        kind=EvidenceKind.FILE_SPAN,
                        path=item.path,
                        line_start=item.folded.line,
                        line_end=item.folded.line,
                        snippet=f"[{what}] {item.folded.snippet} => "
                        f"{item.folded.value[:VALUE_CHARS]!r}",
                    )
                    for (what, _), item in shown[:MAX_SHOWN]
                ),
                severity=Severity.LOW if low else None,
                weight=1.0 if low else None,
            ),
        )


RULES: Final = (FoldedIndicator(),)
