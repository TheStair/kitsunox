"""Text a file decodes from a literal and hands to something that runs it (Stage 3, step 4 W20a).

`eval(Buffer.from("Y29uc3Qg...", "base64").toString())` runs code that is in no literal of
the file: a search of the file, Stage 2's included, sees base64. This module finds the calls
that run text (`SINKS`) and what the file decodes for them:

- **code:** `eval`, `Function` (also `new Function`: its last argument is the body),
  `vm.runInThisContext` / `runInNewContext` / `runInContext` / `compileFunction`,
  `new vm.Script`, `module._compile`;
- **command:** a command runner (`lang.at_load.COMMAND_RUNNERS`: `exec`, `execSync`, `spawn`,
  `execa`, ...);
- **module:** `require` (the specifier is the decoded text).

An argument counts when it decodes, by one of two readings:

1. the fold (`lang.fold.Folder`) of the whole argument when it goes through a decoder the fold
   reads (`atob`, `Buffer.from(<literal>, "base64"|"hex").toString()`,
   `String.fromCharCode(<integers>)`), through `const` names;
2. otherwise each string literal in the argument (and in what its names hold, at most
   `MAX_HOPS` declarations away: a `const`, or a `let`/`var` declared once and never
   assigned) of at least `MIN_ENCODED` characters that reads as encoded data
   (`util.encoded.encoded_text`), decoded with Stage 2's decoder (`util.encoded.decode`:
   base64 or hex, then up to `MAX_LAYERS` layers of gzip, zlib or nested encodings) whatever
   function the file wraps around it (`eval(_d("..."))`, a decoder of its own).

Decoded bytes count only as text (`text_like`): mostly printable UTF-8 of at least
`MIN_DECODED` characters. Each found payload says whether the call runs at load
(`lang.at_load.load_reach`). Pure and bounded: at most `MAX_PAYLOADS` a file and
`util.encoded.MAX_DECODED_BYTES` decoded a file; nothing decoded ever runs.
"""

from __future__ import annotations

import bisect
import re
from collections.abc import Iterator
from dataclasses import dataclass
from functools import cache
from typing import Final, Literal

import tree_sitter as ts

from kitsunox.lang.at_load import COMMAND_RUNNERS, load_reach
from kitsunox.lang.cursor import cursor
from kitsunox.lang.fold import Folder, fold_string, unparenthesized
from kitsunox.lang.work import Work
from kitsunox.util.encoded import MAX_DECODED_BYTES, Segment, decode, encoded_text

ReadsAs = Literal["code", "command", "module"]

CODE_SINKS: Final = frozenset(
    {"eval", "Function", "runInThisContext", "runInNewContext", "runInContext",
     "compileFunction", "Script", "_compile"}
)  # fmt: skip
MODULE_SINKS: Final = frozenset({"require"})
MIN_ENCODED: Final = 32  # characters of a literal read as encoded data (reading 2)
MIN_DECODED: Final = 8  # characters of decoded text
MIN_PRINTABLE: Final = 0.9  # share of printable characters in decoded text
MAX_HOPS: Final = 3  # declarations followed from a name in an argument
MAX_PAYLOADS: Final = 16  # per file
MAX_NODES: Final = 4096  # nodes of one argument (with what its names hold) examined
_DECODERS: Final = frozenset({"atob", "fromCharCode", "toString"})
# A cheap test before the query: a decoder call or a long run of base64 or hex characters.
_HINT: Final = re.compile(rb"atob|fromCharCode|Buffer\.from|[A-Za-z0-9+/]{32}")


def _names(names: frozenset[str]) -> str:
    return " ".join(f'"{n}"' for n in sorted(names))


_SINK_QUERY: Final = f"""
((call_expression
  function: [(identifier) @name (member_expression property: (property_identifier) @name)]) @call
 (#any-of? @name {_names(CODE_SINKS | MODULE_SINKS | COMMAND_RUNNERS)}))
((new_expression
  constructor: [(identifier) @name (member_expression property: (property_identifier) @name)])
 @call (#any-of? @name "Function" "Script"))
"""
_DECLARATIONS_QUERY: Final = """
(variable_declarator name: (identifier) @name value: (_) @value)
(assignment_expression left: (identifier) @assigned)
(augmented_assignment_expression left: (identifier) @assigned)
"""


@cache
def _queries(language: ts.Language) -> tuple[ts.Query, ts.Query]:
    return ts.Query(language, _SINK_QUERY), ts.Query(language, _DECLARATIONS_QUERY)


@dataclass(frozen=True)
class Payload:
    """One decoded payload: the sink's name, how it reads the text, the call node, the decoded
    text (whole, at most the file's budget), the layers it took (`("fold",)` for reading 1)
    and whether the call runs at load."""

    sink: str
    reads_as: ReadsAs
    call: ts.Node
    text: str
    layers: tuple[str, ...]
    at_load: bool


def reads_as(sink: str) -> ReadsAs:
    if sink in CODE_SINKS:
        return "code"
    return "module" if sink in MODULE_SINKS else "command"


def text_like(data: bytes) -> str | None:
    """`data` as text when it is mostly printable UTF-8 of at least `MIN_DECODED`
    characters, else None: a decoded image or key is not something a sink runs."""
    text = data.decode("utf-8", errors="replace")
    if len(text.strip()) < MIN_DECODED:
        return None
    # U+FFFD (what undecodable bytes become) is printable to Python, not text here.
    printable = sum(1 for c in text if (c.isprintable() and c != "\ufffd") or c in "\n\r\t")
    return text if printable >= MIN_PRINTABLE * len(text) else None


def payloads(
    root: ts.Node, content: bytes, language: ts.Language, work: Work | None = None
) -> Iterator[Payload]:
    """The decoded payloads of the file parsed as `root` (module docstring), in source
    order. `work`: the nodes the arguments' walks may visit (`lang.work`); once it is spent
    no more sinks are read (`work.exhausted` says so)."""
    if not _HINT.search(content):
        return
    sink_query, declarations_query = _queries(language)
    matches = sorted(cursor(sink_query).matches(root), key=lambda m: m[1]["call"][0].start_byte)
    if not matches:
        return
    finder = _Finder(root, declarations_query, work if work is not None else Work(len(content)))
    runs = None
    found = 0
    for _, match in matches:
        if finder.work.exhausted:
            return
        call, name = match["call"][0], _text(match["name"][0])
        if name == "Script" and call.type != "new_expression":
            continue
        arguments = call.child_by_field_name("arguments")
        given = [c for c in arguments.named_children if c.type != "comment"] if arguments else []
        if name == "Function" and given:
            given = given[-1:]  # the body; the others are parameter names
        for text, layers in finder.decoded(given):
            if runs is None:
                runs = load_reach(root, language)
            yield Payload(name, reads_as(name), call, text, layers, runs(call))
            found += 1
            if found >= MAX_PAYLOADS or finder.budget <= 0:
                return


class _Finder:
    """Decodes sink arguments of one file, with its names' declarations and a decoded-bytes
    budget shared by the file."""

    def __init__(self, root: ts.Node, declarations_query: ts.Query, work: Work) -> None:
        self.root = root
        self.query = declarations_query
        self.folder = Folder()
        self.budget = MAX_DECODED_BYTES
        self.work = work
        self._declared: dict[str, list[ts.Node]] | None = None
        self._assigned: set[str] = set()
        # What a name's value expands to, per value and hop count (`_walk`), and each string
        # literal's reading as encoded text (`_encoded`): fix loop F2 (R8-16), a value many
        # sinks are given is walked once, not once per sink.
        self._walks: dict[tuple[int, int], _Walk] = {}
        self._literals: dict[int, str | None] = {}
        self._undecoded: set[tuple[int, int]] = set()  # (literal, budget) that didn't decode

    def decoded(self, arguments: list[ts.Node]) -> Iterator[tuple[str, tuple[str, ...]]]:
        seen: set[str] = set()
        for argument in arguments:
            if argument.type in ("object", "number", "true", "false", "null", "undefined"):
                continue
            walk = self._walk(argument, 0)
            if walk.decoder_at < MAX_NODES:
                value = self.folder.value(argument)
                if value is not None and (text := text_like(value.encode("utf-8"))) is not None:
                    if text not in seen:
                        seen.add(text)
                        self.budget -= len(value)
                        yield text, ("fold",)
                    continue
            for node in walk.encoded:
                if self.budget <= 0:
                    break  # it is never refilled
                literal = self._literals[node.id]
                if literal is None or (node.id, self.budget) in self._undecoded:
                    continue
                out = decode(Segment(0, len(literal), "quoted", 1, literal), self.budget)
                if out is None:
                    self._undecoded.add((node.id, self.budget))  # the same until it changes
                    continue
                self.budget -= len(out.data)
                text = text_like(out.data)
                if text is not None and text not in seen:
                    seen.add(text)
                    yield text, out.layers

    def _walk(self, start: ts.Node, hops: int) -> _Walk:
        """`start`'s nodes in preorder, a name followed by the nodes of what it holds
        (`MAX_HOPS` from the argument), at most `MAX_NODES` (`_nodes` before fix loop F2);
        with the first decoder call's index and the string literals that read as encoded data
        (`_encoded`). What a name holds is walked once per value and hop count (`_walks`);
        each node visited counts against `work`."""
        out: list[ts.Node] = []
        decoder_at = MAX_NODES
        at: list[int] = []  # the encoded literals' indexes in `out`
        encoded: list[ts.Node] = []
        stack = [start]
        while stack and len(out) < MAX_NODES:
            node = stack.pop()
            if not self.work.spend():
                break
            out.append(node)
            kind = node.type
            if kind == "identifier":
                if hops < MAX_HOPS and (value := self._value(node)) is not None:
                    key = (value.id, hops + 1)
                    held = self._walks.get(key)
                    if held is None:
                        held = self._walks[key] = self._walk(value, hops + 1)
                    offset, taken = len(out), MAX_NODES - len(out)
                    if decoder_at == MAX_NODES and held.decoder_at < taken:
                        decoder_at = offset + held.decoder_at
                    kept = bisect.bisect_left(held.at, taken)
                    at.extend(map(offset.__add__, held.at[:kept]))
                    encoded.extend(held.encoded[:kept])
                    out.extend(held.nodes[:taken])
                continue
            if kind in ("string", "template_string"):
                if self._encoded(node) is not None:
                    at.append(len(out) - 1)
                    encoded.append(node)
                continue  # a literal is read whole; its fragments are not nodes to follow
            if decoder_at == MAX_NODES and self._decoder(node):
                decoder_at = len(out) - 1
            stack.extend(reversed(node.named_children))
        return _Walk(tuple(out), decoder_at, tuple(at), tuple(encoded))

    def _encoded(self, node: ts.Node) -> str | None:
        """A string literal's text when it reads as encoded data (`MIN_ENCODED`
        characters at least, `util.encoded.encoded_text`), else None; once per literal."""
        if node.id not in self._literals:
            literal = fold_string(node)
            ok = literal is not None and len(literal) >= MIN_ENCODED and encoded_text(literal)
            self._literals[node.id] = literal if ok else None
        return self._literals[node.id]

    def _value(self, identifier: ts.Node) -> ts.Node | None:
        """What a name holds: its `const` (`Folder.binding`), else a `let`/`var` declared once
        in the file and never assigned."""
        value = self.folder.binding(identifier)
        if value is not None:
            return value
        if self._declared is None:
            self._declared = {}
            for _, match in cursor(self.query).matches(self.root):
                if "assigned" in match:
                    self._assigned.add(_text(match["assigned"][0]))
                else:
                    self._declared.setdefault(_text(match["name"][0]), []).append(match["value"][0])
        name = _text(identifier)
        values = self._declared.get(name, [])
        return values[0] if len(values) == 1 and name not in self._assigned else None

    def _decoder(self, node: ts.Node) -> bool:
        """A call of a decoder the fold reads: `atob(...)`, `String.fromCharCode(...)`,
        `Buffer.from(...).toString(...)`."""
        if node.type != "call_expression":
            return False
        function = unparenthesized(node.child_by_field_name("function"))
        if function is None:
            return False
        if function.type == "identifier":
            return _text(function) == "atob"
        if function.type != "member_expression":
            return False
        name = _text(function.child_by_field_name("property"))
        if name == "toString":
            target = unparenthesized(function.child_by_field_name("object"))
            return (
                target is not None
                and target.type == "call_expression"
                and _text(target.child_by_field_name("function")) == "Buffer.from"
            )
        return name in _DECODERS


@dataclass(frozen=True)
class _Walk:
    """An argument's (or a value's) nodes as `_Finder._walk` reads them, in preorder; the
    index of its first decoder call (`MAX_NODES` when none); its string literals that read as
    encoded data, and their indexes."""

    nodes: tuple[ts.Node, ...]
    decoder_at: int
    at: tuple[int, ...]
    encoded: tuple[ts.Node, ...]


def _text(node: ts.Node | None) -> str:
    if node is None or node.text is None:
        return ""
    return node.text.decode("utf-8", errors="replace")
