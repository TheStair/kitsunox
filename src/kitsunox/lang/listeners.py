"""Whether code at an offset of a JavaScript file runs from a connect listener or a timer.

`static.channel-follow-on-connect` (v3, decision 0049) asks it of one call: a WhatsApp library that
follows a fixed channel may do so in a helper far from the listener that starts it.
`@gwnshop/zapo@1.1.0` follows in a function at line 54; a method calls that function, and
`this.on('connection', ...)` at line 157 calls the method. `Starters.connect_trigger` walks up from
the call. Inside the arguments of a **trigger** it stops there: a listener for a connect event
(`CONNECT_EVENTS`), Baileys' `ev.process(...)`, `setTimeout` or `setInterval`. Otherwise it goes on
from every use of the nearest named function around the call (where it is called, or handed to a
call: not its declaration, an export or a property of a returned object), by name within the file,
at most `MAX_DEPTH` functions, and `MAX_MENTIONS` mentions for the whole file. A helper nothing in
the file starts (the user calls it) has no trigger. `allowed` can refuse a place on the way (an
opt-in test in front of it).

Names of one or two characters are not followed: a minifier gives them to many functions.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Final

import tree_sitter as ts

from kitsunox.lang.cursor import parsed
from kitsunox.lang.javascript import _FUNCTIONS, _function_name, _parser

# What a socket or client calls the moment it is connected.
CONNECT_EVENTS: Final = frozenset(
    {"connection.update", "connection", "connection.open", "connected", "open", "ready"}
)
LISTENS: Final = frozenset({"on", "once", "addListener", "prependListener", "addEventListener"})
TIMERS: Final = frozenset({"setTimeout", "setInterval"})
MAX_DEPTH: Final = 8  # named functions between the call and its trigger
MAX_MENTIONS: Final = 1000  # mentions followed for one file
MAX_ASKED: Final = 100  # calls asked about in one file
MAX_CLIMB: Final = 1000  # levels climbed from one place
MIN_NAME: Final = 3
# `module.exports = (sock) => ...`: every `exports` in the file is not a call of it.
_NOT_NAMES: Final = frozenset({"exports", "default", "constructor", "prototype"})
_NAME: Final = re.compile(r"[A-Za-z_$][\w$]*")


def _text(node: ts.Node | None) -> str:
    return (node.text or b"").decode("utf-8", "replace") if node is not None else ""


def is_trigger(call: ts.Node) -> bool:
    """`x.on("connection", ...)`, `ev.process(...)`, `setTimeout(...)` (module docstring)."""
    callee = call.child_by_field_name("function")
    given = call.child_by_field_name("arguments")
    if callee is None or given is None:
        return False
    if callee.type == "identifier":
        return _text(callee) in TIMERS
    if callee.type != "member_expression":
        return False
    name = _text(callee.child_by_field_name("property"))
    if name in TIMERS:
        return True
    if name == "process":
        return _text(callee.child_by_field_name("object")).rsplit(".", 1)[-1] == "ev"
    first = given.named_children[0] if given.named_children else None
    return (
        name in LISTENS
        and first is not None
        and first.type in ("string", "template_string")
        and _text(first).strip("\"'`") in CONNECT_EVENTS
    )


class Starters:
    """What starts the code of one file (module docstring), parsed when first asked. A place
    (the code asked about, or a mention of a function around it) that `allowed` refuses by its
    byte offset starts nothing. The limits hold for the whole file, and a name that led nowhere
    is not followed again."""

    def __init__(
        self, content: bytes, language: str, allowed: Callable[[int], bool] = lambda _: True
    ) -> None:
        self.content = content
        self.language = language
        self.allowed = allowed
        self.mentions = 0
        self.asked = 0
        self._nowhere: set[str] = set()
        self._parsed: ts.Node | None = None

    def connect_trigger(self, at: int) -> ts.Node | None:
        """The trigger call whose listener or timer runs the code at byte `at`, or None."""
        self.asked += 1
        if self.asked > MAX_ASKED:
            return None
        if self._parsed is None:
            parser, _ = _parser(self.language)
            self._parsed = parsed(parser, self.content).root_node
        seen: set[str] = set()
        level = [at]
        for _ in range(MAX_DEPTH):
            names: list[str] = []
            for place in level:
                node = self._parsed.descendant_for_byte_range(place, place + 1)
                if node is None or (place != at and not _used(node)) or not self.allowed(place):
                    continue
                trigger, name = _climb(node)
                if trigger is not None:
                    return trigger
                if name is not None and name not in seen and name not in self._nowhere:
                    seen.add(name)
                    names.append(name)
            level = [place for name in names for place in self._mentions(name)]
            if not level:
                self._nowhere |= seen
                return None
        return None

    def _mentions(self, name: str) -> list[int]:
        word = re.compile(rb"(?<![\w$])" + re.escape(name.encode()) + rb"(?![\w$])")
        out: list[int] = []
        if self.mentions >= MAX_MENTIONS:
            return out
        for match in word.finditer(self.content):
            out.append(match.start())
            self.mentions += 1
            if self.mentions >= MAX_MENTIONS:
                break
        return out


def _used(mention: ts.Node) -> bool:
    """Whether a mention of a function's name calls it or hands it to a call (`f()`,
    `this.f()`, `on("connection", f)`, `f.bind(this)`)."""
    if mention.type not in ("identifier", "property_identifier"):
        return False
    node, parent = mention, mention.parent
    if parent is not None and parent.type == "member_expression":
        node, parent = parent, parent.parent
    if parent is None:
        return False
    return parent.type == "arguments" or (
        parent.type == "call_expression" and parent.child_by_field_name("function") == node
    )


def _climb(node: ts.Node) -> tuple[ts.Node | None, str | None]:
    """The trigger whose arguments hold `node`, or else the name of the nearest named function
    around it."""
    for _ in range(MAX_CLIMB):
        if (parent := node.parent) is None:
            break
        if node.type == "arguments" and parent.type == "call_expression" and is_trigger(parent):
            return parent, None
        if parent.type in _FUNCTIONS:
            name = _function_name(parent)
            if (
                name is not None
                and len(name) >= MIN_NAME
                and name not in _NOT_NAMES
                and _NAME.fullmatch(name)
            ):
                return None, name
        node = parent
    return None, None
