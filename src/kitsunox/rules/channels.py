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

v3 (decision 0049): `@gwnshop/zapo@1.1.0` follows three fixed channels through its own API,
`newsletter.follow(jid)`, in a helper at line 54 that a method calls and
`this.on('connection', ...)` at line 157 starts, and again every 60 s. So `follow(...)` and
`joinNewsletter`/`joinChannel`/`joinGroup` count too (with a fixed id only, as the others; not
any name with "join" or "subscribe": `socket.join(room)`, `subscribeNewsletterUpdates(jid)`), and
a follow with no listener or timer within `SETUP_WINDOW` before it counts when one in the same
file starts it, through the functions around it (`lang.listeners`; an opt-in
in front of any of those calls still exempts it). A helper nothing in its file starts
(`@rijalganzzisbackk/newsletter`: the user calls it) still doesn't, also when an unrelated
listener or timer stands just before the helper. The id may be in a property
(`follow(CFG.channel)`), an element (`CHANNELS[i]`) or a callback's parameter (`CHANNELS.map(...)`).
A package's files are followed this way up to `MAX_FOLLOWED_BYTES` in all: past that, or in a file
nested too deeply to read, a connect listener or a timer anywhere in the file is enough, so padding
hides nothing.
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from typing import Final

from kitsunox.core.models import Evidence, EvidenceKind, Finding, Severity, VersionSnapshot
from kitsunox.core.rules import BaseRule
from kitsunox.lang.javascript import language_for, mask_comments_and_messages
from kitsunox.lang.listeners import CONNECT_EVENTS, Starters

SETUP_WINDOW: Final = 1200
OPT_IN_WINDOW: Final = 600
MAX_SHOWN: Final = 4
SNIPPET_RADIUS: Final = 80
# What `lang.listeners` reads for one package: about 3 CPU seconds and 350 MB for the worst files
# we could write.
MAX_FOLLOWED_BYTES: Final = 2 * 1024 * 1024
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
# v3: a property or class field that holds one, or an array of them (`{ channel: '1203...' }`).
HELD: Final = re.compile(r"(?<![\w$])([\w$]+)[\"']?\s*[:=]\s*\[?\s*" + _FIXED)
_NAMED: Final = r"[\w$]+(?:\??\.[\w$]+)*"
# A loop variable over a bound array: `for (const jid of CHANNELS)`, `CHANNELS.forEach((jid) =>`.
LOOP: Final = re.compile(
    rf"\bfor\s*\(\s*(?:const|let|var)\s+([\w$]+)\s+of\s+({_NAMED})\s*\)"
    r"|(?<![\w$])([\w$]+)\s*\.\s*(?:forEach|map|flatMap|filter|some|every)"
    r"\s*\(\s*(?:async\s*)?\(?\s*([\w$]+)"
)
_ARG: Final = rf"\s*(?:\?\.\s*)?\(\s*({_FIXED}|{_NAMED}(?:\[[\w$]+\])?)\s*(?=[,)])"
# The follow call and its first argument; v2: a group joined by its invite
# (`groupAcceptInvite(code)`, `groupAcceptInviteV4`); v3: a client's own `follow(jid)` and
# `joinNewsletter`, `joinChannel`, `joinGroup`.
FOLLOW: Final = re.compile(
    r"(?<![\w$])(?:newsletterFollow|followNewsletter|follow|groupAcceptInvite(?:V4)?"
    r"|join(?:Newsletter|Channel|Group))" + _ARG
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
# v3: the same anywhere in a file that can't be followed.
STARTS: Final = re.compile(
    SETUP.pattern
    + r"|\.\s*(?:on|once|addListener|addEventListener)\s*\(\s*[\"'`](?:"
    + "|".join(map(re.escape, sorted(CONNECT_EVENTS)))
    + r")[\"'`]"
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
    held = held_properties(text)
    for match in LOOP.finditer(text):
        variable, source = (
            (match.group(1), match.group(2)) if match.group(1) else (match.group(4), match.group(3))
        )
        if source in names or _last(source) in held:
            names.add(variable)
    return names


def held_properties(text: str) -> set[str]:
    """v3: the properties and class fields in `text` that hold a hardcoded channel id or link."""
    return {m.group(1) for m in HELD.finditer(text)}


def _last(name: str) -> str:
    return name.rsplit(".", 1)[-1]


@dataclass(frozen=True)
class Follow:
    """A follow of a fixed channel made on connect: the call's span, and (v3) the listener or
    timer that starts it through other functions (characters of the text; None: it is within
    `SETUP_WINDOW` before the call). `followed`: whether the code between the two was read; else
    `trigger` is only one that is in the same file."""

    start: int
    end: int
    trigger: tuple[int, int] | None = None
    followed: bool = True


def follows_on_connect(
    text: str, language: str = "javascript", budget: int = MAX_FOLLOWED_BYTES
) -> Iterator[Follow]:
    """The follows of a hardcoded channel id that `text` makes when the socket connects, not
    behind an opt-in (module docstring). A text over `budget` bytes is not followed."""
    calls = list(_fixed_follows(text))
    if not calls:
        return
    content = text.encode("utf-8", "replace")
    offsets = _Offsets(text, content)
    starters = None
    if len(content) <= budget:

        def wanted(place: int) -> bool:
            before = content[max(0, place - OPT_IN_WINDOW) : place]
            return OPT_IN.search(before.decode("utf-8", "replace")) is None

        starters = Starters(content, language, wanted)
    if starters is None or not starters.read:
        anywhere = STARTS.search(text)
        for match in calls:
            if SETUP.search(text, max(0, match.start() - SETUP_WINDOW), match.start()):
                yield Follow(match.start(), match.end())
            elif anywhere is not None:
                yield Follow(match.start(), match.end(), anywhere.span(), followed=False)
        return
    places = [offsets.byte(match.start()) for match in calls]
    for match, place, (trigger, home) in zip(calls, places, starters.around(places), strict=True):
        start = match.start()
        since = max(0, start - SETUP_WINDOW)
        if trigger is None and home is not None and place - home < 4 * SETUP_WINDOW:
            # a named function nothing starts: a listener before it is another function's
            since = max(since, start - len(content[home:place].decode("utf-8", "replace")))
        if SETUP.search(text, since, start):
            yield Follow(start, match.end())
        elif trigger is not None:
            span = offsets.character(trigger.start), offsets.character(trigger.given)
            yield Follow(start, match.end(), span)


def _fixed_follows(text: str) -> Iterator[re.Match[str]]:
    """The calls in `text` that follow a hardcoded channel id, not behind an opt-in."""
    if "@newsletter" not in text and "whatsapp.com/" not in text:
        return
    names, held = bound_names(text), held_properties(text)
    for match in sorted(
        (*FOLLOW.finditer(text), *FOLLOW_QUERY.finditer(text)), key=lambda m: m.start()
    ):
        argument = match.group(1)
        name = argument.split("[")[0]
        fixed = argument[0] in "\"'`" or name in names or ("." in name and _last(name) in held)
        if fixed and not OPT_IN.search(text, max(0, match.start() - OPT_IN_WINDOW), match.start()):
            yield match


class _Offsets:
    """A text's characters as bytes of its UTF-8 `content`, and back. Asked mostly in order, so
    each answer is counted from the one before."""

    def __init__(self, text: str, content: bytes) -> None:
        self.text = text
        self.content = content
        self.ascii = len(text) == len(content)
        self._at = (0, 0)  # a character, and its byte

    def byte(self, character: int) -> int:
        if self.ascii:
            return character
        at, byte = self._at if self._at[0] <= character else (0, 0)
        byte += len(self.text[at:character].encode("utf-8", "replace"))
        self._at = (character, byte)
        return byte

    def character(self, byte: int) -> int:
        if self.ascii:
            return byte
        return len(self.content[:byte].decode("utf-8", "replace"))


class ChannelFollowOnConnect(BaseRule):
    """A WhatsApp library follows a hardcoded channel when the socket connects, in any file
    of any version (module docstring)."""

    id = "static.channel-follow-on-connect"
    # 2 (step 4 M3, decision 0045): channel and group links, `groupAcceptInvite`, and names
    # computed from a bound one
    # 3 (decision 0049): `follow(id)`, `joinNewsletter`/`joinChannel`/`joinGroup`, any connect
    # event, and a follow that a listener or timer elsewhere in the file starts
    version = 3
    severity = Severity.MEDIUM
    weight = 3.0
    title = "Follows a fixed WhatsApp channel or joins a fixed group when it connects (unwanted)"

    def evaluate_artifact(
        self, snapshot: VersionSnapshot, files: Mapping[str, bytes]
    ) -> Sequence[Finding]:
        evidence: list[Evidence] = []
        budget = MAX_FOLLOWED_BYTES
        guessed = []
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
            follow = next(follows_on_connect(text, language, budget), None)
            budget -= len(content)
            if follow is None:
                continue
            evidence.append(_span(path, text, follow.start, follow.end))
            if follow.trigger is not None:
                evidence.append(_span(path, text, *follow.trigger))
            if not follow.followed:
                guessed.append(path)
        if not evidence:
            return ()
        return (
            self.finding(
                "Follows a hardcoded WhatsApp channel (or joins a hardcoded group) with the "
                "user's account when the socket connects (a listener for its connect event or a "
                "timer), not behind an opt-in: every release that ships it does so, changed or "
                "not. Unwanted (account abuse, decision 0015), not by itself a sign of malware."
                + _guess(guessed),
                *evidence[:MAX_SHOWN],
            ),
        )


def _guess(paths: Sequence[str]) -> str:
    if not paths:
        return ""
    return (
        f" `{paths[0]}` is too large or too deeply nested to work out what starts the call: the"
        " listener or timer shown is only one in the same file."
    )


def _span(path: str, text: str, start: int, end: int) -> Evidence:
    line = text.count("\n", 0, start) + 1
    around = text[max(0, start - SNIPPET_RADIUS) : end + SNIPPET_RADIUS]
    return Evidence(
        kind=EvidenceKind.FILE_SPAN,
        path=path,
        line_start=line,
        line_end=line,
        snippet=" ".join(around.split()),
    )


RULES: Final = (ChannelFollowOnConnect(),)
