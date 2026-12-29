"""Whether code at an offset of a JavaScript file runs from a connect listener or a timer.

`static.channel-follow-on-connect` (v3, decision 0049) asks it of one call: a WhatsApp library that
follows a fixed channel may do so in a helper far from the listener that starts it.
`@gwnshop/zapo@1.1.0` follows in a function at line 54; a method calls that function, and
`this.on('connection', ...)` at line 157 calls the method.

`Starters` reads the file once and notes three things: its **triggers** (the arguments of a listener
for a connect event, of Baileys' `ev.process(...)`, of `setTimeout` or another timer), its named
functions, and where a function's name is **used** (called, or handed to a call: not its
declaration, an export or a property of a returned object). Code inside a trigger is started by it.
So is a named function used there, and then every function used inside a started one, by name within
the file, at most `MAX_DEPTH` functions from the trigger. A helper nothing in the file starts (the
user calls it) has no trigger. `allowed` can refuse a use on the way (an opt-in in front of it).

Each step is linear in the file, whatever its nesting, its names and the number of places asked
about: nothing walks up from a node (`node.parent` in tree-sitter walks down from the root each
time) or searches the text for a name. A file nested deeper than `lang.cursor` reads, or with more
than `MAX_CALLS` calls, can't be told (`read` is false).

An event is a connect event by its name: a string (`CONNECT_EVENTS`), a constant of the file that
holds one, or a constant whose own name says so (`Events.CONNECTION_OPEN`). Names of one or two
characters are not followed: a minifier gives them to many functions.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass
from functools import cache
from typing import Final

import tree_sitter as ts

from kitsunox.lang.cursor import cursor, too_deep
from kitsunox.lang.fold import FUNCTION_NODES
from kitsunox.lang.javascript import _language, _parser

# What a socket or client calls the moment it is connected.
CONNECT_EVENTS: Final = frozenset(
    {
        *("connection.update", "connection", "connection.open", "connect", "connected"),
        *("open", "ready", "authenticated"),
    }
)
# A constant's own name, when the file doesn't hold its value (`Events.ClientReady`).
_CONNECT_NAME: Final = re.compile(
    rb"(?i)(?!.*(?:dis|re)_?connect|.*(?:close|lost|fail|error))"
    rb".*(?:connect|open|ready|authenticated)"
)
LISTENS: Final = frozenset(
    {b"on", b"once", b"addListener", b"prependListener", b"addEventListener"}
)
TIMERS: Final = frozenset(
    {b"setTimeout", b"setInterval", b"setImmediate", b"queueMicrotask", b"nextTick"}
)
MAX_DEPTH: Final = 8  # named functions between the call and its trigger
MIN_NAME: Final = 3
MAX_CALLS: Final = 150_000  # opening parentheses: a match held for each cost 2 KB
# `module.exports = (sock) => ...`: every `exports` in the file is not a call of it.
_NOT_NAMES: Final = frozenset({b"exports", b"default", b"constructor", b"prototype"})
_NAME: Final = re.compile(rb"[A-Za-z_$][\w$]*")

_STARTS: Final = " ".join(f'"{n.decode()}"' for n in sorted({*LISTENS, *TIMERS, b"process"}))
_CALLS: Final = f"""
((call_expression function: (identifier) @name arguments: (arguments) @given) @call
 (#any-of? @name {_STARTS}))
((call_expression
  function: (member_expression object: (_) @of property: (property_identifier) @name)
  arguments: (arguments) @given) @call (#any-of? @name {_STARTS}))
"""
_USES: Final = """
(call_expression function: (identifier) @used)
(call_expression function: (member_expression property: (property_identifier) @used))
(call_expression function: (member_expression object: (identifier) @used))
(call_expression function: (member_expression
  object: (member_expression property: (property_identifier) @used)))
(arguments (identifier) @used)
(arguments (member_expression property: (property_identifier) @used))
"""
# A function and its name: its own, or that of the variable, property, key or class field it is
# the value of. The last two are the field's name in each grammar.
_FUNCTIONS: Final = "[" + " ".join(f"({t})" for t in sorted(FUNCTION_NODES - {"function"})) + "]"
_NAMED: Final = tuple(
    pattern.replace("FUNCTION", _FUNCTIONS)
    for pattern in (
        "(function_declaration name: (_) @name) @function",
        "(generator_function_declaration name: (_) @name) @function",
        "(function_expression name: (_) @name) @function",
        "(generator_function name: (_) @name) @function",
        "(method_definition name: (_) @name) @function",
        "(variable_declarator name: (identifier) @name value: FUNCTION @function)",
        "(assignment_expression left: (identifier) @name right: FUNCTION @function)",
        "(assignment_expression left: (member_expression property: (_) @name)"
        " right: FUNCTION @function)",
        "(pair key: (_) @name value: FUNCTION @function)",
        "(field_definition property: (_) @name value: FUNCTION @function)",
        "(public_field_definition name: (_) @name value: FUNCTION @function)",
    )
)
# Constants of the file that hold a string: `const EV = "open"`, `{ Open: "open" }`.
_CONSTANTS: Final = """
(variable_declarator name: (identifier) @name value: (string) @value)
(pair key: (_) @name value: (string) @value)
"""


@cache
def _query(language: str, *patterns: str) -> ts.Query:
    """The `patterns` that `language`'s grammar has, as one query."""
    grammar = _language(language)[0]
    known = []
    for pattern in patterns:
        try:
            ts.Query(grammar, pattern)
        except ts.QueryError:  # a node type of the other grammar
            continue
        known.append(pattern)
    return ts.Query(grammar, "\n".join(known))


@dataclass(frozen=True)
class Trigger:
    """A listener or timer: where its call starts, and where its arguments start and end."""

    start: int
    given: int
    end: int


@dataclass(frozen=True)
class _Around:
    """What is nearest around a place: a trigger's arguments, or a named function (its `name`
    and `start`; `handed`: the trigger it is itself an argument of)."""

    trigger: Trigger | None = None
    name: bytes = b""
    start: int = 0
    handed: Trigger | None = None


class Starters:
    """What starts the code of one file (module docstring), read when first asked. A use of a
    function that `allowed` refuses by its byte offset starts nothing."""

    def __init__(
        self, content: bytes, language: str, allowed: Callable[[int], bool] = lambda _: True
    ) -> None:
        self.content = content
        self.language = language
        self.allowed = allowed
        self.read = False
        self._spans: list[tuple[int, int, _Around]] = []
        self._started: dict[bytes, Trigger] = {}
        if content.count(b"(") > MAX_CALLS:
            return
        parser, _ = _parser(language)
        root = parser.parse(content).root_node
        if too_deep(root):
            return
        self.read = True
        self._spans = self._read_spans(root)
        self._started = self._follow(self._uses(root))

    def around(self, places: Sequence[int]) -> Iterator[tuple[Trigger | None, int | None]]:
        """For each of `places` (byte offsets, in order): the trigger whose listener or timer
        runs the code there, or None; and where the nearest named function around it starts, or
        None when there is none or a trigger is nearer."""
        for found in self._place(places):
            if found is None:
                yield None, None
            elif found.trigger is not None:
                yield found.trigger, None
            else:
                yield found.handed or self._started.get(found.name), found.start

    def _text(self, node: ts.Node) -> bytes:
        return self.content[node.start_byte : node.end_byte]

    def _read_spans(self, root: ts.Node) -> list[tuple[int, int, _Around]]:
        """The triggers' arguments and the named functions, outermost first."""
        spans: list[tuple[int, int, _Around]] = []
        handed: dict[int, Trigger] = {}
        constants: dict[bytes, bytes] | None = None
        for _, match in cursor(_query(self.language, _CALLS)).matches(root):
            name, given = self._text(match["name"][0]), match["given"][0]
            of = match["of"][0] if "of" in match else None
            if of is not None and name in LISTENS:
                if constants is None:
                    constants = self._constants(root)
                started = self._connect_event(given, constants)
            elif of is not None and name == b"process":
                started = self._last_name(of) == b"ev"
            else:
                started = name in TIMERS
            if not started:
                continue
            trigger = Trigger(match["call"][0].start_byte, given.start_byte, given.end_byte)
            spans.append((trigger.given, trigger.end, _Around(trigger)))
            for child in given.named_children:
                if child.type in FUNCTION_NODES:
                    handed[child.start_byte] = trigger
        for _, match in cursor(_query(self.language, *_NAMED)).matches(root):
            node, function = match["name"][0], match["function"][0]
            name = self._text(node).strip(b"\"'`")
            if len(name) < MIN_NAME or name in _NOT_NAMES or not _NAME.fullmatch(name):
                continue
            around = _Around(None, name, function.start_byte, handed.get(function.start_byte))
            spans.append((function.start_byte, function.end_byte, around))
        return sorted(spans, key=lambda span: (span[0], -span[1]))

    def _constants(self, root: ts.Node) -> dict[bytes, bytes]:
        found: dict[bytes, bytes] = {}
        for _, match in cursor(_query(self.language, _CONSTANTS)).matches(root):
            name = self._text(match["name"][0]).strip(b"\"'")
            found[name] = self._text(match["value"][0])[1:-1]
        return found

    def _connect_event(self, given: ts.Node, constants: dict[bytes, bytes]) -> bool:
        event = given.named_child(0)
        if event is None:
            return False
        if event.type in ("string", "template_string"):
            return self._text(event)[1:-1].decode("utf-8", "replace") in CONNECT_EVENTS
        name = self._last_name(event)
        if name in constants:
            return constants[name].decode("utf-8", "replace") in CONNECT_EVENTS
        return _CONNECT_NAME.match(name) is not None

    def _last_name(self, node: ts.Node) -> bytes:
        """`b` of `a.b`, `b` of `b`; nothing for any other expression."""
        if node.type == "identifier":
            return self._text(node)
        last = node.child_by_field_name("property") if node.type == "member_expression" else None
        return self._text(last) if last is not None else b""

    def _place(self, places: Sequence[int]) -> Iterator[_Around | None]:
        """What is nearest around each of `places`, which are in order."""
        spans, inside = self._spans, list[tuple[int, _Around]]()
        index = 0
        for place in places:
            while index < len(spans) and spans[index][0] <= place:
                start, end, around = spans[index]
                while inside and inside[-1][0] <= start:
                    inside.pop()
                inside.append((end, around))
                index += 1
            while inside and inside[-1][0] <= place:
                inside.pop()
            yield inside[-1][1] if inside else None

    def _uses(self, root: ts.Node) -> list[tuple[int, bytes]]:
        """Where a named function of the file is used, in order: (place, name)."""
        names = {around.name for _, _, around in self._spans if around.trigger is None}
        found = set()
        if names:
            for node in cursor(_query(self.language, _USES)).captures(root).get("used", []):
                if (name := self._text(node)) in names:
                    found.add((node.start_byte, name))
        return sorted(found)

    def _follow(self, uses: list[tuple[int, bytes]]) -> dict[bytes, Trigger]:
        """The named functions a trigger starts, with the trigger: those it is handed or uses,
        and those a started function uses."""
        started: dict[bytes, Trigger] = {}
        inside: dict[bytes, list[tuple[int, bytes]]] = {}
        level: list[bytes] = []
        for _, _, around in self._spans:
            if around.handed is not None and around.name not in started:
                started[around.name] = around.handed
                level.append(around.name)
        for (place, name), near in zip(uses, self._place([at for at, _ in uses]), strict=True):
            if near is None or near.name == name:
                continue
            if near.trigger is None:
                inside.setdefault(near.name, []).append((place, name))
            elif name not in started and self.allowed(place):
                started[name] = near.trigger
                level.append(name)
        for _ in range(MAX_DEPTH - 1):
            following = []
            for function in level:
                for place, name in inside.get(function, ()):
                    if name not in started and self.allowed(place):
                        started[name] = started[function]
                        following.append(name)
            level = following
        return started
