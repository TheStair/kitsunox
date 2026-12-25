"""Text a file decodes from a literal and hands to something that runs it (Stage 3, step 4 W20a).

`eval(Buffer.from("Y29uc3Qg...", "base64").toString())` runs code that is in no literal of
the file: a search of the file, Stage 2's included, sees base64. This module finds the calls
that run text (`SINKS`; since fix loop F4 also reached as `(0, eval)`, `global["eval"]`,
`[].constructor.constructor` or an alias: `lang.callee`) and what the file decodes for them:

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
   assigned; and, since fix loop F4, for a parameter of a named function, what its call sites
   give it, `MAX_CALL_SITES`) of at least `MIN_ENCODED` characters (a `join` or a `+` chain
   read whole: base64 in short chunks) that reads as encoded data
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
import heapq
import re
from collections.abc import Iterator
from dataclasses import dataclass
from functools import cache
from typing import Final, Literal

import tree_sitter as ts

from kitsunox.lang.at_load import COMMAND_RUNNERS, load_reach
from kitsunox.lang.callee import aliases, callee_name
from kitsunox.lang.cursor import cursor, joint_matches
from kitsunox.lang.fold import FUNCTION_NODES, Folder, fold_string, unparenthesized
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
# Call sites a parameter is followed to (fix loop F4, R8-10), those given a long string
# literal first: a cap chooses, it never hides (decision 0038).
MAX_CALL_SITES: Final = 8
# Functions declaring a parameter's name tried, from the nearest start before the name back,
# for the one enclosing it; past them it is read as before F4 (its declarations).
MAX_ENCLOSING: Final = 64
SINKS: Final = CODE_SINKS | MODULE_SINKS | COMMAND_RUNNERS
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
# Callees not written as a sink's name (fix loop F4, R8-10; `lang.callee`): `(0, eval)(...)`,
# `global["eval"](...)`, `[].constructor.constructor(...)`; aliases are read by `_ALIASED`.
_OTHER_SINK_QUERY: Final = """
(call_expression function: [(parenthesized_expression) (subscript_expression)] @function) @call
((call_expression function: (member_expression property: (property_identifier) @property)
  @function) @call (#eq? @property "constructor"))
(new_expression constructor: [(parenthesized_expression) (subscript_expression)] @function) @call
"""
_ALIASED: Final = """
(call_expression function: (identifier) @function) @call
(new_expression constructor: (identifier) @function) @call
"""
_CALL_SITES_QUERY: Final = """
(call_expression function: (identifier) @name arguments: (arguments) @arguments)
"""
_DECLARATIONS_QUERY: Final = """
(variable_declarator name: (identifier) @name value: (_) @value)
(assignment_expression left: (identifier) @assigned)
(augmented_assignment_expression left: (identifier) @assigned)
"""


@cache
def _queries(language: ts.Language) -> tuple[ts.Query, ts.Query]:
    return ts.Query(language, _SINK_QUERY), ts.Query(language, _DECLARATIONS_QUERY)


@cache
def _other_queries(language: ts.Language) -> tuple[ts.Query, ts.Query, ts.Query, ts.Query]:
    return (
        ts.Query(language, _OTHER_SINK_QUERY),
        ts.Query(language, _ALIASED),
        ts.Query(language, _CALL_SITES_QUERY),
        # the function nodes this grammar has (`function` is an older grammar's name)
        ts.Query(
            language,
            "\n".join(
                f"({kind}) @function"
                for kind in sorted(FUNCTION_NODES)
                if language.id_for_node_kind(kind, True) is not None
            ),
        ),
    )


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
    finder = _Finder(
        root, declarations_query, work if work is not None else Work(len(content)), language
    )
    sinks = _sinks(root, language, sink_query, finder.folder)
    if not sinks:
        return
    runs = None
    found = 0
    for call, name in sinks:
        if finder.work.exhausted:
            return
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


def _sinks(
    root: ts.Node, language: ts.Language, sink_query: ts.Query, folder: Folder
) -> list[tuple[ts.Node, str]]:
    """The sink calls of the file, as (call, the sink's name), in source order: by the
    callee's name (`_SINK_QUERY`), and since fix loop F4 (R8-10) also a callee that stands
    for a sink (`lang.callee`: an indirect `(0, eval)`, a constant subscript, `constructor`
    twice, an alias)."""
    out: dict[int, tuple[ts.Node, str]] = {}
    for _, match in joint_matches("sinks", sink_query, root, language):
        call = match["call"][0]
        out.setdefault(call.id, (call, _text(match["name"][0])))
    other, aliased, _, _ = _other_queries(language)
    for _, match in joint_matches("other_sinks", other, root, language):
        call = match["call"][0]
        name = callee_name(match["function"][0], None, folder)
        if name in SINKS and call.id not in out:
            out[call.id] = (call, name)
    names = aliases(root, language, SINKS, folder)
    if names:
        for _, match in cursor(aliased).matches(root):
            call = match["call"][0]
            sink = names.get(_text(match["function"][0]))
            if sink is not None and call.id not in out:
                out[call.id] = (call, sink)
    return sorted(out.values(), key=lambda found: found[0].start_byte)


class _Finder:
    """Decodes sink arguments of one file, with its names' declarations and a decoded-bytes
    budget shared by the file."""

    def __init__(
        self,
        root: ts.Node,
        declarations_query: ts.Query,
        work: Work,
        language: ts.Language | None = None,
    ) -> None:
        self.root = root
        self.query = declarations_query
        self.language = language
        self._sites: dict[str, list[ts.Node]] | None = None
        self._site_arguments: dict[tuple[str, int], list[ts.Node]] = {}
        self._parameter_index: (
            dict[str, tuple[list[int], list[tuple[int, int, int, ts.Node]]]] | None
        ) = None
        self._names: dict[int, str | None] = {}
        self._inner: set[int] = set()  # operands of a `+` already read whole (`_walk`)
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
            for node in walk.literals():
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
        count = 0  # the nodes walked; only their number is kept (review round 1 of the fix
        # loop: each memoised walk held its up to 4,096 nodes, 1.1 KB per byte of a crafted file)
        decoder_at = MAX_NODES
        # The encoded literals, as (index, node), and the walks of held values, as (offset,
        # walk, nodes taken): review round 2, a held value's literals are not copied into
        # each walk that reaches it (4,096 offsets and nodes per memoised walk, 3-4 KB of
        # memory per byte of a crafted file).
        parts: list[tuple[int, ts.Node | _Walk, int]] = []
        stack = [start]
        while stack and count < MAX_NODES:
            node = stack.pop()
            if not self.work.spend():
                break
            count += 1
            kind = node.type
            if kind == "identifier":
                for value in self._values(node) if hops < MAX_HOPS else ():
                    if count >= MAX_NODES:
                        break
                    key = (value.id, hops + 1)
                    held = self._walks.get(key)
                    if held is None:
                        held = self._walks[key] = self._walk(value, hops + 1)
                    offset, taken = count, MAX_NODES - count
                    if decoder_at == MAX_NODES and held.decoder_at < taken:
                        decoder_at = offset + held.decoder_at
                    if held.parts:
                        parts.append((offset, held, taken))
                    count += min(taken, held.size)
                continue
            if kind in ("string", "template_string"):
                if self._encoded(node) is not None:
                    parts.append((count - 1, node, 1))
                continue  # a literal is read whole; its fragments are not nodes to follow
            if decoder_at == MAX_NODES and self._decoder(node):
                decoder_at = count - 1
            if self._joined(node) and self._encoded(node) is not None:
                parts.append((count - 1, node, 1))
            stack.extend(reversed(node.named_children))
        return _Walk(count, decoder_at, tuple(parts))

    def _joined(self, node: ts.Node) -> bool:
        """Whether `node` builds one string from pieces the fold reads whole (fix loop F4,
        R8-10): `[...].join("")` or the outermost `+` of a chain. Base64 cut into chunks
        shorter than `MIN_ENCODED` and joined for a decoder of the file's own was no literal
        that read as encoded. The operands of a `+` read whole are not read again."""
        if node.type == "binary_expression":
            if node.id in self._inner or _text(node.child_by_field_name("operator")) != "+":
                return False
            for operand in (node.child_by_field_name("left"), node.child_by_field_name("right")):
                while operand is not None and operand.type in (
                    "binary_expression",
                    "parenthesized_expression",
                ):
                    self._inner.add(operand.id)
                    operand = (
                        operand.child_by_field_name("left")
                        if operand.type == "binary_expression"
                        else None
                    )
            return True
        if node.type != "call_expression":
            return False
        function = unparenthesized(node.child_by_field_name("function"))
        return (
            function is not None
            and function.type == "member_expression"
            and _text(function.child_by_field_name("property")) == "join"
        )

    def _encoded(self, node: ts.Node) -> str | None:
        """A string literal's text when it reads as encoded data (`MIN_ENCODED`
        characters at least, `util.encoded.encoded_text`), else None; once per literal."""
        if node.id not in self._literals:
            literal = (
                fold_string(node)
                if node.type in ("string", "template_string")
                else self.folder.value(node)
            )
            ok = literal is not None and len(literal) >= MIN_ENCODED and encoded_text(literal)
            self._literals[node.id] = literal if ok else None
        return self._literals[node.id]

    def _values(self, identifier: ts.Node) -> list[ts.Node]:
        """What a name may hold: `_value`, else, for a parameter of a named function of the
        file, the arguments its call sites give it (fix loop F4, R8-10: `function run(p) {
        eval(atob(p)) } run("...")`), at most `MAX_CALL_SITES`, those that are long string
        literals first."""
        value = self.folder.binding(identifier)
        if value is not None:
            return [value]
        parameter = self._parameter(identifier)
        if parameter is not None:
            return self._call_site_arguments(*parameter)
        value = self._value(identifier)
        return [value] if value is not None else []

    def _parameter(self, identifier: ts.Node) -> tuple[str, int] | None:
        """(the function's name, the parameter's index) when `identifier` names a plain
        parameter of the innermost enclosing function declaring it, and that function has a
        name its calls use; else None. Found by byte ranges in an index of the file's
        parameters (`_parameters`), not by climbing the tree: a tree-sitter parent is a walk
        from the root, and sinks nested thousands deep made climbing quadratic."""
        found = self._parameters().get(_text(identifier))
        if not found:
            return None
        starts, entries = found
        at = bisect.bisect_right(starts, identifier.start_byte)
        for start, end, index, function in reversed(entries[max(0, at - MAX_ENCLOSING) : at]):
            if not self.work.spend():
                return None
            if start <= identifier.start_byte and identifier.end_byte <= end:
                if function.id not in self._names:
                    self._names[function.id] = _function_name(function)
                called = self._names[function.id]
                return (called, index) if called else None
        return None

    def _parameters(self) -> dict[str, tuple[list[int], list[tuple[int, int, int, ts.Node]]]]:
        """Parameter name -> (starts, entries): each function declaring it as a plain
        parameter, as (start byte, end byte, index, function), by start."""
        if self._parameter_index is None:
            found: dict[str, list[tuple[int, int, int, ts.Node]]] = {}
            if self.language is not None:
                query = _other_queries(self.language)[3]
                for _, match in cursor(query).matches(self.root):
                    function = match["function"][0]
                    self.work.spend()
                    for name, index in _plain_parameters(function):
                        found.setdefault(name, []).append(
                            (function.start_byte, function.end_byte, index, function)
                        )
            self._parameter_index = {}
            for name, entries in found.items():
                entries.sort(key=lambda e: (e[0], -e[1]))
                self._parameter_index[name] = ([e[0] for e in entries], entries)
        return self._parameter_index

    def _call_site_arguments(self, function: str, index: int) -> list[ts.Node]:
        """The arguments the call sites of `function` give its parameter `index`, at most
        `MAX_CALL_SITES`, long string literals first; found once per function and index
        (review round 1 of the fix loop: 10,000 sinks in a function with 10,000 call sites
        sorted every site's argument per sink, 30 s), each site scanned counting as work."""
        key = (function, index)
        if (known := self._site_arguments.get(key)) is not None:
            return known
        if self._sites is None:
            self._sites = {}
            if self.language is not None:
                query = _other_queries(self.language)[2]
                for _, match in cursor(query).matches(self.root):
                    listed = self._sites.setdefault(_text(match["name"][0]), [])
                    listed.append(match["arguments"][0])
                    self.work.spend()
        given = []
        for arguments in self._sites.get(function, ()):
            if not self.work.spend():
                break
            children = [c for c in arguments.named_children if c.type != "comment"]
            if index < len(children):
                given.append(children[index])
        chosen = heapq.nsmallest(
            MAX_CALL_SITES, given, key=lambda a: (not _long_literal(a), a.start_byte)
        )
        self._site_arguments[key] = chosen
        return chosen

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


def _plain_parameters(function: ts.Node) -> Iterator[tuple[str, int]]:
    """The plain parameters of `function` (`p`, `p = d`, TypeScript's `p: T`), with their
    indexes."""
    single = function.child_by_field_name("parameter")  # `p => ...`
    if single is not None:
        if single.type == "identifier":
            yield _text(single), 0
        return
    parameters = function.child_by_field_name("parameters")
    children = parameters.named_children if parameters is not None else []
    for index, parameter in enumerate(c for c in children if c.type != "comment"):
        if parameter.type in ("assignment_pattern", "required_parameter", "optional_parameter"):
            parameter = (
                parameter.child_by_field_name("left")
                or parameter.child_by_field_name("pattern")
                or parameter
            )
        if parameter.type == "identifier":
            yield _text(parameter), index


def _function_name(function: ts.Node) -> str | None:
    """The name a function is called by: its own (`function run(p)`), or the variable or the
    name it is assigned to (`const run = (p) => ...`, `run = function (p) {...}`)."""
    own = function.child_by_field_name("name")
    if own is not None and own.type == "identifier":
        return _text(own)
    parent = function.parent
    if parent is None:
        return None
    if parent.type == "variable_declarator":
        named = parent.child_by_field_name("name")
    elif parent.type == "assignment_expression":
        named = parent.child_by_field_name("left")
    else:
        return None
    return _text(named) if named is not None and named.type == "identifier" else None


def _long_literal(node: ts.Node) -> bool:
    return node.type in ("string", "template_string") and node.end_byte - node.start_byte >= (
        MIN_ENCODED
    )


@dataclass(frozen=True)
class _Walk:
    """An argument's (or a value's) walk as `_Finder._walk` reads it, in preorder: how many
    nodes it has (`size`), the index of its first decoder call (`MAX_NODES` when none), and
    its string literals that read as encoded data (`parts`: each literal with its index, and
    each held value's walk with its offset and the nodes of it taken; review round 2)."""

    size: int
    decoder_at: int
    parts: tuple[tuple[int, ts.Node | _Walk, int], ...]

    def literals(self, limit: int = MAX_NODES) -> Iterator[ts.Node]:
        """The encoded literals among the walk's first `limit` nodes, in order."""
        for offset, part, taken in self.parts:
            if offset >= limit:
                return
            if isinstance(part, _Walk):
                yield from part.literals(min(taken, limit - offset))
            else:
                yield part


def _text(node: ts.Node | None) -> str:
    if node is None or node.text is None:
        return ""
    return node.text.decode("utf-8", errors="replace")
