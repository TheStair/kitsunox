"""Where a value goes in one JavaScript file: network data into code that runs it (Stage 3, step 4
W20c).

It is `lang.flow`'s value follower (`_Flow`: through expressions, variables by scope,
return values, parameters of the file's functions and containers) started at a **source** and
stopped at a **sink** instead of a file write:

- **remote eval** (`remote_evals`). Sources: every call that reaches the network
  (`network_call`: `fetch`, `axios`, `got`, `needle`, `request`, an HTTP client's
  `get`/`post`/`request`, ...), and the parameters of the callbacks it is given or that a
  method of its value is given (`axios.get(u).then(r => ...)`, `https.get(u, res => ...)`,
  `res.on("data", chunk => ...)`). Sinks: what runs a string as code
  (`lang.effects.CODE_BUILDERS`: `eval`, `Function`, `vm`'s runners, `new vm.Script`,
  `_compile`); or a file write of the value (`writeFile`, `.pipe(createWriteStream(p))`)
  whose path the same file then loads (`require(p)`, `import(p)`, `fork(p)`).

`lang.flow` is built not to miss a write, so it lets values go far: every read of a property
name anywhere in the file, every call's result, every function of a name. On the live
development slices that reached every `Function` of a bundle from every `fetch`. Here the
follower is narrower (step 4 W20, each from a benign live hit):

- an object literal that holds the value carries it (`{ env: process.env }`, `{...env}`);
  a property name is not followed through the file (`_Taint.bind_property`);
- an unknown call stops the value; only conversions, encodings, decompression, decryption
  and string helpers carry it (`CARRYING_CALLS`);
- at most `MAX_HOPS` bindings (a variable, a parameter, a return value) between source and
  sink, and `MAX_FILE_STEPS` values per file for all its sources;
- `x = value` binds `x` where it is declared, also in `var a, x` (minified code declares one
  short name in many functions); function names of one or two characters are not followed.

When the follower gives up (`MAX_STEPS`, too many uses of a name, the file's budget) nothing
is found, where `reaches_write` counts a write. At most `MAX_SOURCES` sources a file, in files
of at most `MAX_TAINT_BYTES`. The uses of each name and the file's functions are indexed once
per file (`_Shared`). Nothing runs: tree-sitter parses the file.
"""

from __future__ import annotations

import bisect
import re
from collections.abc import Callable
from dataclasses import dataclass
from functools import cache
from typing import Final

import tree_sitter as ts

from kitsunox.lang.at_load import (
    HTTP_METHODS,
    NETWORK_FUNCTIONS,
    NETWORK_METHODS,
    load_reach,
)
from kitsunox.lang.effects import CODE_BUILDERS
from kitsunox.lang.flow import MAX_REFERENCES, Write, _Flow
from kitsunox.lang.fold import FUNCTION_NODES
from kitsunox.lang.javascript import _scope_node

MAX_SOURCES: Final = 16  # sources followed per file and analysis
# Bindings between a source and a sink: `https.get(u, res => ...)`, `res.on("data", c => ...)`,
# `body += c`, `eval(body)` is three. In a bundle, an unbounded may-analysis reaches every
# `Function` from every `fetch` (live dev slices: an MCP SDK through 1,182 values).
MAX_HOPS: Final = 4
MAX_FILE_STEPS: Final = 6000  # values followed per file and analysis, all sources together
MIN_FUNCTION_NAME: Final = 2  # function names this long or shorter are not followed by name
MAX_TAINT_BYTES: Final = 4 * 1024 * 1024  # files larger than this are not followed
SNIPPET_CHARS: Final = 200
PATH = "file.js"  # the one file `_Flow` is given
_GLOBALS: Final = frozenset({"globalThis", "window", "self", "global"})
_SOCKET_CLIENT: Final = re.compile(r"\b(?:net|tls|dgram)\b|socket", re.IGNORECASE)
_WORD: Final = re.compile(rb"[\w$]+")  # as `_Flow.references` bounds a name
_HTTP_CLIENT: Final = re.compile(
    r"\bhttps?\b|http2|axios|\bgot\b|needle|superagent|undici|\brequest\b|\bky\b",
    re.IGNORECASE,
)
# Cheap tests before parsing for a flow: a network word, and a code builder or a write.
_NETWORK_HINT: Final = re.compile(
    rb"\b(?:fetch|axios|got|needle|request|https?|WebSocket|XMLHttpRequest"
    rb"|lookup|resolve4|connect|createConnection|sendBeacon)\b"
)
_EVAL_HINT: Final = re.compile(
    rb"\b(?:eval|Function|runIn\w*Context|compileFunction|Script|_compile)\b"
    rb"|\b(?:writeFile\w*|outputFile\w*|createWriteStream)\b"
)
# Calls whose result carries their argument: conversions, encodings, decompression and
# decryption, string and object helpers. `lang.flow` lets any call it doesn't know carry its
# arguments (a write is what it must not miss); here an unknown call stops the value (in a
# bundle, `searchLogsPaginated(e, t, n)` carried a response into a module compiler).
CARRYING_CALLS: Final = frozenset(
    {"String", "from", "atob", "btoa", "decodeURIComponent", "encodeURIComponent", "unescape",
     "escape", "stringify", "parse", "toString", "concat", "join", "trim", "replace",
     "replaceAll", "slice", "substring", "substr", "decode", "encode", "assign", "entries",
     "keys", "values", "resolve", "text", "json", "arrayBuffer", "blob", "buffer", "update",
     "final", "gunzipSync", "inflateSync", "unzipSync", "brotliDecompressSync",
     "inflateRawSync", "decompress", "decrypt", "URLSearchParams", "Uint8Array"}
)  # fmt: skip
CONTENT_WRITES: Final = frozenset(
    {"writeFile", "writeFileSync", "outputFile", "outputFileSync", "appendFile",
     "appendFileSync"}
)  # fmt: skip
NETWORK_NAMES: Final = NETWORK_FUNCTIONS | NETWORK_METHODS | HTTP_METHODS


def _names(names: frozenset[str]) -> str:
    return " ".join(f'"{n}"' for n in sorted(names))


_SOURCE_QUERY: Final = f"""
((call_expression
  function: [(identifier) @name (member_expression property: (property_identifier) @name)]) @call
 (#any-of? @name {_names(NETWORK_NAMES)}))
((new_expression constructor: (identifier) @name) @call
 (#any-of? @name "WebSocket" "XMLHttpRequest"))
"""


@cache
def _source_query(language: ts.Language) -> ts.Query:
    return ts.Query(language, _SOURCE_QUERY)


def _text(node: ts.Node | None) -> str:
    if node is None or node.text is None:
        return ""
    return node.text.decode("utf-8", errors="replace")


def _callee(call: ts.Node) -> tuple[str, str]:
    """(receiver text, name) of a call or `new`: ("", "fetch"), ("https", "get")."""
    callee = call.child_by_field_name("function") or call.child_by_field_name("constructor")
    if callee is not None and callee.type == "member_expression":
        return _text(callee.child_by_field_name("object")), _text(
            callee.child_by_field_name("property")
        )
    return "", _text(callee)


def network_call(call: ts.Node) -> bool:
    """A call that reaches the network: `lang.at_load.network_calls`' names, wherever the call
    is, read more narrowly as a method: `fetch`/`request` of the global object or of an HTTP
    client (not `this.request(...)`), an HTTP client's `get`/`post`/`put`/`request`, `connect`
    of `net`, `tls` or a socket (not a database's), and DNS's lookups."""
    receiver, name = _callee(call)
    if call.type == "new_expression":
        return name in ("WebSocket", "XMLHttpRequest")
    if not receiver:
        return name in NETWORK_FUNCTIONS
    if name in NETWORK_FUNCTIONS:
        return receiver in _GLOBALS or bool(_HTTP_CLIENT.search(receiver))
    if name in HTTP_METHODS:
        return bool(_HTTP_CLIENT.search(receiver))
    if name in ("connect", "createConnection"):
        return bool(_SOCKET_CLIENT.search(receiver))
    return name in NETWORK_METHODS


_BINDING_NODES: Final = frozenset({"identifier", "shorthand_property_identifier_pattern"})


def _declarations(root: ts.Node) -> dict[tuple[int, int], set[str]]:
    """The names each function (by its span) declares: its parameters, and the names of the
    `const`, `let` and `var` declarations whose nearest function it is (patterns included)."""
    out: dict[tuple[int, int], set[str]] = {}
    stack = [root]
    while stack:
        node = stack.pop()
        names: list[ts.Node] = []
        scope: ts.Node | None = None
        if node.type == "variable_declarator":
            names, scope = _pattern_names(node.child_by_field_name("name")), _scope_node(node)
        elif node.type in FUNCTION_NODES:
            parameters = node.child_by_field_name("parameters") or node.child_by_field_name(
                "parameter"
            )
            names, scope = _pattern_names(parameters), node
        if scope is not None:
            out.setdefault((scope.start_byte, scope.end_byte), set()).update(
                _text(n) for n in names
            )
        stack.extend(node.named_children)
    return out


def _pattern_names(pattern: ts.Node | None) -> list[ts.Node]:
    """The names a declaration or parameter pattern binds (not a default value's names)."""
    out: list[ts.Node] = []
    stack = [pattern] if pattern is not None else []
    while stack:
        node = stack.pop()
        if node.type in _BINDING_NODES:
            out.append(node)
        elif node.type in ("assignment_pattern", "object_assignment_pattern"):
            stack.append(node.child_by_field_name("left") or node.named_children[0])
        elif node.type == "pair_pattern":
            if (value := node.child_by_field_name("value")) is not None:
                stack.append(value)
        else:
            stack.extend(node.named_children)
    return out


def _arguments(call: ts.Node) -> list[ts.Node]:
    arguments = call.child_by_field_name("arguments")
    return [c for c in arguments.named_children if c.type != "comment"] if arguments else []


class _Shared:
    """What the followers of one file share: the uses of each name in each region and the
    file's named functions (looking them up is most of the work in a large bundle), and one
    budget of steps (`MAX_FILE_STEPS`)."""

    def __init__(self) -> None:
        self.references: dict[tuple[str, int, int], tuple[list[ts.Node], bool]] = {}
        self.functions: dict[str, list[tuple[str, ts.Node]]] | None = None
        self.words: dict[bytes, list[int]] | None = None
        self.declared: dict[tuple[int, int], set[str]] | None = None
        self.steps = 0


class _Taint(_Flow):
    """`_Flow` over one file, stopping at `is_sink` (a call and the argument's index) instead
    of a file write; a write it would have counted is where the value stops."""

    def __init__(self, content: bytes, language: str, shared: _Shared | None = None) -> None:
        super().__init__({PATH: (content, language)})
        self.content = content
        self.sinks: dict[int, ts.Node] = {}
        self.shared = shared or _Shared()
        self.hops: dict[tuple[int, int], int] = {}
        self.current = -1  # the seeds are 0 hops away

    def references(self, path: str, name: str, region: ts.Node) -> list[ts.Node]:
        """`_Flow.references` from an index of the file's words, built once per file: the
        same nodes, without a search of the whole text for every name."""
        key = (name, region.start_byte, region.end_byte)
        if (known := self.shared.references.get(key)) is None:
            known = self._references(name, region)
            self.shared.references[key] = known
        self.gave_up = self.gave_up or known[1]
        return known[0]

    def _references(self, name: str, region: ts.Node) -> tuple[list[ts.Node], bool]:
        if self.shared.words is None:
            self.shared.words = {}
            for match in _WORD.finditer(self.content):
                self.shared.words.setdefault(match.group(), []).append(match.start())
        starts = self.shared.words.get(name.encode(), [])
        first = bisect.bisect_left(starts, region.start_byte)
        size = len(name.encode())
        found: list[ts.Node] = []
        for count, start in enumerate(starts[first:]):
            if start + size > region.end_byte:
                break
            if count >= MAX_REFERENCES:
                return found, True
            if (node := region.descendant_for_byte_range(start, start + size)) is not None:
                found.append(node)
        return found, False

    def carries_objects(self) -> bool:
        return True

    def assign(self, path: str, left: ts.Node | None) -> None:
        """`name = value` binds `name` where it is declared, not in the whole file: in
        minified code one short name is declared in many functions (live dev slices: `o` in
        `cap.min.js`)."""
        if left is not None and left.type == "identifier":
            self.bind(path, _text(left), self.declaring_scope(left))
            return
        super().assign(path, left)

    def declaring_scope(self, ref: ts.Node) -> ts.Node | None:
        """The innermost function around `ref` that declares its name (a parameter, or a
        `const`, `let` or `var` anywhere in its body, also after other names: `var a, x`),
        else the file. From the file's declarations, collected once (`_Shared.declared`):
        `lang.flow`'s test searches the body's text, which reads only a declaration's first
        name, and a search of every body for every assignment is slow in a bundle."""
        if self.shared.declared is None:
            self.shared.declared = _declarations(self.root(PATH))
        name = _text(ref)
        scope = _scope_node(ref)
        while scope is not None and scope.type != "program":
            if name in self.shared.declared.get((scope.start_byte, scope.end_byte), ()):
                return scope
            scope = _scope_node(scope)
        return scope

    def bind_function(self, name: str) -> None:
        if len(name) > MIN_FUNCTION_NAME:  # as `defined`
            super().bind_function(name)

    def bind_property(self, name: str) -> None:
        """Not followed: a property is read by name everywhere in a bundle (`{ env: {...env} }`
        made every `row.env` a secret). The object that holds the value is followed instead
        (`carries_objects`)."""

    def defined(self, name: str) -> bool:
        """`_Flow.defined`, but never a name of one or two characters: a minifier gives them
        to many functions of one bundle, and following a call into every function of that
        name links unrelated code (live dev slices: `z(...)` in a minified logger)."""
        if len(name) <= MIN_FUNCTION_NAME:
            return False
        self.functions = self.shared.functions
        found = super().defined(name)
        self.shared.functions = self.functions
        return found

    def push(self, path: str, node: ts.Node) -> None:
        """A value reached through one more binding (a variable, a parameter, a return value)
        than the one being followed; past `MAX_HOPS` it is dropped."""
        hops = self.current + 1
        if hops > MAX_HOPS:
            return
        self.hops.setdefault((node.start_byte, node.end_byte), hops)
        super().push(path, node)

    def climb(self, path: str, node: ts.Node) -> Write | None:
        self.shared.steps += 1
        if self.shared.steps > MAX_FILE_STEPS:
            self.gave_up = True  # the file's budget is spent: nothing more is found
            return None
        self.current = self.hops.get((node.start_byte, node.end_byte), 0)
        return super().climb(path, node)

    def is_sink(self, call: ts.Node, receiver: str, name: str, index: int) -> bool:
        raise NotImplementedError

    def called(self, path: str, call: ts.Node) -> None:
        """A method called on the value (`res.on("data", cb)`, `p.then(cb)`): its callbacks'
        parameters hold the value too."""
        function = call.child_by_field_name("function")
        if function is not None and function.type == "member_expression":
            self.bind_callbacks(call)

    def bind_callbacks(self, call: ts.Node) -> None:
        for argument in _arguments(call):
            if argument.type in FUNCTION_NODES:
                parameters = argument.child_by_field_name(
                    "parameters"
                ) or argument.child_by_field_name("parameter")
                self.bind_pattern(PATH, parameters, argument)

    def call(self, call: ts.Node, index: int) -> str:
        receiver, name = _callee(call)
        if self.is_sink(call, receiver, name.rstrip("0123456789"), index):
            self.sinks[call.start_byte] = call
            return "write"
        what = super().call(call, index)
        if what == "flow" and name.rstrip("0123456789") not in CARRYING_CALLS:
            return "stop"  # an unknown call's result is not its argument
        return "stop" if what == "write" else what

    def follow(self, start: ts.Node) -> ts.Node | None:
        """The first sink the value of `start` reaches, or None (also when the follower gives
        up)."""
        found = self.run({PATH: [(start.start_byte, start.end_byte)]})
        if found is None or not found.text:
            return None
        return self.sinks.get(found.offset)


class _RemoteEval(_Taint):
    def __init__(self, content: bytes, language: str, shared: _Shared) -> None:
        super().__init__(content, language, shared)
        self.written: list[str] = []

    def is_sink(self, call: ts.Node, receiver: str, name: str, index: int) -> bool:
        if name in CONTENT_WRITES and index >= 1:
            self.written.append(_text(_arguments(call)[0]) if _arguments(call) else "")
            return False
        return name in CODE_BUILDERS

    def called(self, path: str, call: ts.Node) -> None:
        super().called(path, call)
        _, name = _callee(call)
        given = _arguments(call)
        if name == "pipe" and given and given[0].type == "call_expression":
            _, inner = _callee(given[0])
            if inner == "createWriteStream" and _arguments(given[0]):
                self.written.append(_text(_arguments(given[0])[0]))

    def loaded(self) -> ts.Node | None:
        """A load of a path the value was written to (`require(p)` after `writeFile(p, v)`)."""
        for written in self.written:
            if not written:
                continue
            load = re.compile(
                rb"\b(?:require|import|fork)\s*\(\s*" + re.escape(written.encode()) + rb"\s*[,)]"
            )
            if (match := load.search(self.content)) is not None:
                root = self.root(PATH)
                node = root.descendant_for_byte_range(match.start(), match.end() - 1)
                while node is not None and node.type != "call_expression":
                    node = node.parent
                if node is not None:
                    return node
        return None


@dataclass(frozen=True)
class Flow:
    """A source's value reaching a sink in one file: the source's kind, the source and sink
    nodes, the sink's name, what the sink is told, the form (`eval` or `write-load`) and
    whether the sink runs at load."""

    kind: str
    source: ts.Node
    sink: ts.Node
    sink_name: str
    destination: str
    form: str
    at_load: bool


def _sources(root: ts.Node, language: ts.Language) -> list[tuple[str, ts.Node]]:
    out: list[tuple[str, ts.Node]] = []
    for _, match in ts.QueryCursor(_source_query(language)).matches(root):
        out.append(("call:" + _text(match["name"][0]), match["call"][0]))
    return sorted(out, key=lambda item: item[1].start_byte)


def remote_evals(root: ts.Node, content: bytes, language: str, grammar: ts.Language) -> list[Flow]:
    """Network data that reaches code that runs it (module docstring), one flow per source."""
    if len(content) > MAX_TAINT_BYTES or not (
        _NETWORK_HINT.search(content) and _EVAL_HINT.search(content)
    ):
        return []
    sources = [n for _, n in _sources(root, grammar) if network_call(n)]
    out: list[Flow] = []
    runs: Callable[[ts.Node], bool] | None = None
    shared = _Shared()
    for source in sources[:MAX_SOURCES]:
        flow = _RemoteEval(content, language, shared)
        flow.roots[PATH] = root
        flow.bind_callbacks(source)
        sink = flow.follow(source)
        form = "eval"
        if sink is None and (sink := flow.loaded()) is not None:
            form = "write-load"
        if sink is None:
            continue
        runs = runs or load_reach(root, grammar)
        out.append(Flow("network", source, sink, _callee(sink)[1], "", form, runs(sink)))
    return out
