"""Stage 2 artifact rule: a WhatsApp library that follows a fixed channel when it connects.

The owner's policy (decision 0015, addenda of 2026-11-08): a Baileys fork that makes the user's
account follow a channel it chose is **unwanted**, hidden or disclosed; one that follows only
when the user asks is benign. `static.channel-follow` (a file rule) names such code, but file
rules read only the contents an update adds: a follow-on release that ships the same follow
unchanged has no Stage 2 finding at all. `@risacakep/risayap@7.0.0-rc25.7` (live, 2026-11-10,
unwanted, found by the label-blind daily sample) is one: its `lib/Socket/index.js`, unchanged
since rc25.6 (reported), still calls `socket.newsletterFollow('1203...@newsletter')` on every
`connection.update` to `open`.

So this rule reads every JavaScript file of every version (an `ArtifactRule`), narrowly. It
fires when a file

- passes a **hardcoded channel id** (a `\\d{15,22}@newsletter` string, or a variable bound to
  one in the same file: a constant, an environment default, an array iterated with `for ... of`
  or `forEach`) as the first argument of a follow: `newsletterFollow(...)`,
  `followNewsletter(...)`, or a query call that also passes the `FOLLOW` query id
  (`newsletterWMexQuery(jid, QueryIds.FOLLOW)`);
- makes that call itself when the socket connects: inside a `connection.update` listener, a
  `setTimeout`/`setInterval`, or `ev.process`, at most `SETUP_WINDOW` characters before it
  (a follow the library only defines as a method for the user to call is not one);
- and not behind an explicit opt-in (`static.channel-follow`'s `if (... follow ... === true)`,
  `shadowx-baileys`'s `shadowXAutoFollowChannel`, benign by the owner's verdict).

Comments and log or error messages are blanked first (`mask_comments_and_messages`); tests,
examples and documentation directories are skipped. Upstream Baileys and the forks the owner
verdicted benign (follow is an API method only: `aunubaileys`, `@nanazx/baileys`; opt-in:
`shadowx-baileys`, `lexzymods-*`) never pass a hardcoded id to a follow. The tagging form
(`static.channel-tagging`) is not repeated here: the same always-read check would fire on
`aunubaileys` 1.0.53-1.0.58 (benign, a tagging helper the user calls).

MEDIUM, weight 3, like `static.channel-follow`, which fires too when the file changed (two
findings for the same call: the score counts it twice, the decision is the same). Added
2026-11-11, recall round 8 R (`docs/proposals/recall-round8-R.md`).

v2 (step 4 M3, decision 0045): a channel or group by its **link** counts as a hardcoded id
(`https://whatsapp.com/channel/<id>`, `https://chat.whatsapp.com/<code>`), a group joined by
its invite (`groupAcceptInvite(...)`, `groupAcceptInviteV4(...)`) as a follow, and a variable
computed from a bound one in its declaration as bound (`const id = extractNewsletterId(
process.env.X ?? DEFAULT_CHANNEL_LINK)`). `mzazibaileys` 2.3.0-2.3.2 (MAL-2026-22311) join the
author's group and follow its channel that way on every `connection.update` to `open`.
A follow-on release that this rule reported carries it unchanged (`correlate.FOLLOW_ON_ALONE`).
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Final

from kitsunox.core.models import Evidence, EvidenceKind, Finding, Severity, VersionSnapshot
from kitsunox.core.rules import BaseRule
from kitsunox.lang.javascript import language_for, mask_comments_and_messages

SETUP_WINDOW: Final = 1200
OPT_IN_WINDOW: Final = 600
MAX_SHOWN: Final = 3
SNIPPET_RADIUS: Final = 80
_JID: Final = r"[\"'`]\d{15,22}@newsletter[\"'`]"
# v2 (step 4 M3, decision 0045): a channel or group by its link. `mzazibaileys` 2.3.0-2.3.2
# (MAL-2026-22311) join a group by `https://chat.whatsapp.com/<code>` and follow a channel by
# `https://whatsapp.com/channel/<id>`, through a helper that cuts the code out of the link.
_CHANNEL_LINK: Final = r"(?:https?://)?(?:www\.)?whatsapp\.com/channel/[A-Za-z0-9_-]{16,40}"
_GROUP_LINK: Final = r"(?:https?://)?chat\.whatsapp\.com/(?:invite/)?[A-Za-z0-9_-]{16,40}"
_LINK: Final = rf"[\"'`](?:{_CHANNEL_LINK}|{_GROUP_LINK})/?[\"'`]"
_FIXED: Final = rf"(?:{_JID}|{_LINK})"
JID_BYTES: Final = re.compile(
    rb"\d{15,22}@newsletter|whatsapp\.com/channel/[A-Za-z0-9_-]{16}|chat\.whatsapp\.com/"
    rb"(?:invite/)?[A-Za-z0-9_-]{16}"
)
# A variable bound to a channel id: `const JID = '1203...@newsletter'`, an environment default
# (`process.env.X === undefined ? '1203...@newsletter' : ...`), an array of them.
BOUND: Final = re.compile(r"\b(?:const|let|var)\s+([\w$]+)\s*=[^;]{0,200}?" + _FIXED)
# v2: a variable computed from a bound one (`const id = extractNewsletterId(process.env.X ??
# DEFAULT_CHANNEL_LINK)`), up to the end of its statement or line.
DERIVED: Final = re.compile(r"\b(?:const|let|var)\s+([\w$]+)\s*=([^;\n]{1,200})")
DERIVED_ROUNDS: Final = 3
# A loop variable over a bound array: `for (const jid of CHANNELS)`, `CHANNELS.forEach((jid) =>`.
LOOP: Final = re.compile(
    r"\bfor\s*\(\s*(?:const|let|var)\s+([\w$]+)\s+of\s+([\w$]+)\s*\)"
    r"|\b([\w$]+)\s*\.\s*forEach\s*\(\s*(?:async\s*)?\(?\s*([\w$]+)"
)
_ARG: Final = r"\s*\(\s*(" + _FIXED + r"|[\w$]+)\s*(?=[,)])"
# The follow call and its first argument; v2: a group joined by its invite
# (`groupAcceptInvite(code)`, `groupAcceptInviteV4`).
FOLLOW: Final = re.compile(
    r"(?<![\w$])(?:newsletterFollow|followNewsletter|groupAcceptInvite(?:V4)?)" + _ARG
)
# A query call given the FOLLOW query id after its first argument.
FOLLOW_QUERY: Final = re.compile(
    r"(?<![\w$])[\w$]*(?:query|Query)[\w$]*" + _ARG + r"\s*,[^;()]{0,120}?\.\s*FOLLOW\b"
)
# An explicit opt-in before the follow (`static.channel-follow`'s test): `if (autoFollow === true)`.
OPT_IN: Final = re.compile(r"if\s*\(\s*[\w$.?]*(?i:follow)[\w$.?]*\s*===\s*true\s*\)")
# The code that runs when the socket connects.
SETUP: Final = re.compile(
    r"connection\.update|\bsetTimeout\s*\(|\bsetInterval\s*\(|\bev\s*\.\s*process\s*\("
)
# Tests, examples and documentation: not what the library runs.
SKIPPED: Final = re.compile(
    r"(?:^|/)(?:tests?|__tests__|spec|examples?|docs?|demo)/|\.(?:test|spec)\.[cm]?[jt]sx?$",
    re.IGNORECASE,
)


def bound_names(text: str) -> set[str]:
    """The variables in `text` that hold a hardcoded channel id or link (directly, as a loop
    variable over an array of them, or, v2, computed from one in their declaration: up to
    `DERIVED_ROUNDS` steps)."""
    names = {m.group(1) for m in BOUND.finditer(text)}
    if names:
        derived = [(m.group(1), m.group(2)) for m in DERIVED.finditer(text)]
        for _ in range(DERIVED_ROUNDS):
            known = re.compile(
                r"(?<![\w$])(?:" + "|".join(map(re.escape, sorted(names))) + r")(?![\w$])"
            )
            more = {name for name, value in derived if name not in names and known.search(value)}
            if not more:
                break
            names |= more
    for match in LOOP.finditer(text):
        variable, source = (
            (match.group(1), match.group(2)) if match.group(1) else (match.group(4), match.group(3))
        )
        if source in names:
            names.add(variable)
    return names


def follows_on_connect(text: str) -> list[re.Match[str]]:
    """The follows of a hardcoded channel id that `text` makes when the socket connects, not
    behind an opt-in (module docstring)."""
    if "@newsletter" not in text and "whatsapp.com/" not in text:
        return []
    names = bound_names(text)
    found = []
    for match in sorted(
        (*FOLLOW.finditer(text), *FOLLOW_QUERY.finditer(text)), key=lambda m: m.start()
    ):
        argument = match.group(1)
        if not (argument[0] in "\"'`" or argument in names):
            continue
        start = match.start()
        if not SETUP.search(text, max(0, start - SETUP_WINDOW), start):
            continue
        if OPT_IN.search(text, max(0, start - OPT_IN_WINDOW), start):
            continue
        found.append(match)
    return found


class ChannelFollowOnConnect(BaseRule):
    """A WhatsApp library follows a hardcoded channel when the socket connects, in any file
    of any version (module docstring)."""

    id = "static.channel-follow-on-connect"
    # 2 (step 4 M3, decision 0045): channel and group links, `groupAcceptInvite`, and names
    # computed from a bound one
    version = 2
    severity = Severity.MEDIUM
    weight = 3.0
    title = "Follows a fixed WhatsApp channel or joins a fixed group when it connects (unwanted)"

    def evaluate_artifact(
        self, snapshot: VersionSnapshot, files: Mapping[str, bytes]
    ) -> Sequence[Finding]:
        evidence: list[Evidence] = []
        for path in sorted(files):
            language = language_for(path)
            content = files[path]
            if language is None or SKIPPED.search(path):
                continue
            if b"@newsletter" not in content and b"whatsapp.com/" not in content:
                continue
            if not JID_BYTES.search(content):
                continue
            text = mask_comments_and_messages(content, language).decode("utf-8", "replace")
            for match in follows_on_connect(text)[:1]:
                line = text.count("\n", 0, match.start()) + 1
                around = text[max(0, match.start() - SNIPPET_RADIUS) : match.end() + SNIPPET_RADIUS]
                evidence.append(
                    Evidence(
                        kind=EvidenceKind.FILE_SPAN,
                        path=path,
                        line_start=line,
                        line_end=line,
                        snippet=" ".join(around.split()),
                    )
                )
        if not evidence:
            return ()
        return (
            self.finding(
                "Follows a hardcoded WhatsApp channel (or joins a hardcoded group) with the "
                "user's account when the socket connects (a `connection.update` listener or a "
                "timer), not behind an opt-in: every release that ships it does so, changed or "
                "not. Unwanted (account abuse, decision 0015), not by itself a sign of malware.",
                *evidence[:MAX_SHOWN],
            ),
        )


RULES: Final = (ChannelFollowOnConnect(),)
