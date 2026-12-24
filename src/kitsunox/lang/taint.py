"""Where a value goes in one JavaScript file: network data into code that runs it, and secrets
into the network (Stage 3, step 4 W20c and W20d).

Both are `lang.flow`'s value follower (`_Flow`: through expressions, variables by scope,
return values, parameters of the file's functions and containers) started at a **source** and
stopped at a **sink** instead of a file write:

- **remote eval** (`remote_evals`, W20c). Sources: every call that reaches the network
  (`network_call`: `fetch`, `axios`, `got`, `needle`, `request`, an HTTP client's
  `get`/`post`/`request`, ...), and the parameters of the callbacks it is given or that a
  method of its value is given (`axios.get(u).then(r => ...)`, `https.get(u, res => ...)`,
  `res.on("data", chunk => ...)`). Sinks: what runs a string as code
  (`lang.effects.CODE_BUILDERS`: `eval`, `Function`, `vm`'s runners, `new vm.Script`,
  `_compile`); or a file write of the value (`writeFile`, `.pipe(createWriteStream(p))`)
  whose path the same file then loads (`require(p)`, `import(p)`, `fork(p)`).
- **exfiltration** (`exfils`, W20d). Sources: the whole environment (`process.env` as a
  value), an environment variable whose name is secret-like (`secret_name`: `NPM_TOKEN`,
  `AWS_SECRET_ACCESS_KEY`, ...), a call reading the machine's identity
  (`lang.at_load.IDENTITY_CALLS`), and a file read whose path text names a credential store
  (`CREDENTIAL_WORDS`, a loose test the rule narrows with Stage 2's pattern). Sinks: a call
  that reaches the network given the value anywhere in its arguments (the URL, the body, an
  options object), and a socket's or client's `.send(...)` or a request's
  `.write(...)`/`.end(...)`.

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
  short name in many functions); function names of one or two characters are not followed;
- from the whole environment, a variable read carries it only when its name is secret-like
  (`env.NODE_ENV` sent is not the environment sent), and a secret set as an authorization
  header (`AUTH_HEADER`) is a client calling its API, not the secret sent away.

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
    IDENTITY_CALLS,
    NETWORK_FUNCTIONS,
    NETWORK_METHODS,
    load_reach,
)
from kitsunox.lang.cursor import cursor
from kitsunox.lang.effects import CODE_BUILDERS
from kitsunox.lang.flow import MAX_REFERENCES, Write, _Flow
from kitsunox.lang.fold import FUNCTION_NODES, Folder
from kitsunox.lang.javascript import _scope_node, _whole_env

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
# Cheap tests before parsing for a flow: a network word, and a code builder or a write
# (remote eval), or a secret source (exfiltration).
_NETWORK_HINT: Final = re.compile(
    rb"\b(?:fetch|axios|got|needle|request|https?|WebSocket|XMLHttpRequest"
    rb"|lookup|resolve4|connect|createConnection|sendBeacon)\b"
)
_EVAL_HINT: Final = re.compile(
    rb"\b(?:eval|Function|runIn\w*Context|compileFunction|Script|_compile)\b"
    rb"|\b(?:writeFile\w*|outputFile\w*|createWriteStream)\b"
)
_SECRET_HINT: Final = re.compile(
    rb"process\.env|\b(?:hostname|userInfo|networkInterfaces|homedir)\b|\breadFile"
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
FILE_READS: Final = frozenset({"readFile", "readFileSync"})
# Words of a file path that may name a credential store (the rule applies Stage 2's own
# pattern, `static.sensitive-path`, to the read's text).
CREDENTIAL_WORDS: Final = re.compile(
    r"npmrc|\.ssh|id_rsa|id_ed25519|\.aws|credentials|_history|\.docker|\.kube|Login Data"
    r"|Local State|gcloud|wallet|Keychains|/etc/shadow|\.netrc|\.pypirc",
    re.IGNORECASE,
)
# Not `SESSION`: a session id names a conversation, not a credential (live dev slice:
# `CLAUDE_CODE_SESSION_ID` sent to a local proxy).
_SECRET_WORDS: Final = frozenset(
    {"TOKEN", "SECRET", "PASSWORD", "PASSWD", "PASS", "KEY", "APIKEY", "CREDENTIAL",
     "CREDENTIALS", "AUTH", "PRIVATE", "COOKIE"}
)  # fmt: skip
# A public key, a publishable key: meant to be shared (`FOUNDRY_PUBLIC_KEY`, live dev slice).
_PUBLIC_WORDS: Final = frozenset({"PUBLIC", "PUB", "PUBLISHABLE"})
AUTH_HEADER: Final = re.compile(
    r"(?i)authorization|proxy-authorization|x-api-key|api-key|apikey|x-auth-token|auth-token"
    r"|private-token|x-access-token|x-token|token|x-license-key|license-key"
)
_REQUEST_OBJECT: Final = re.compile(r"(?i)req|request|socket|client|conn|ws\b|sock")
NETWORK_NAMES: Final = NETWORK_FUNCTIONS | NETWORK_METHODS | HTTP_METHODS


def _names(names: frozenset[str]) -> str:
    return " ".join(f'"{n}"' for n in sorted(names))


_SOURCE_QUERY: Final = f"""
((member_expression object: (identifier) @object property: (property_identifier) @env) @env_node
 (#eq? @object "process") (#eq? @env "env"))
((call_expression
  function: [(identifier) @name (member_expression property: (property_identifier) @name)]) @call
 (#any-of? @name {_names(NETWORK_NAMES | IDENTITY_CALLS | FILE_READS)}))
((new_expression constructor: (identifier) @name) @call
 (#any-of? @name "WebSocket" "XMLHttpRequest"))
"""


@cache
def _source_query(language: ts.Language) -> ts.Query:
    return ts.Query(language, _SOURCE_QUERY)


def secret_name(name: str) -> bool:
    """An environment variable name that holds a secret: one of `_SECRET_WORDS` among its
    `_`-separated words (`NPM_TOKEN`, `AWS_SECRET_ACCESS_KEY`, `OPENAI_API_KEY`), or `TOKEN`,
    `SECRET` or `PASSWORD` anywhere in it; not a public one (`_PUBLIC_WORDS`).
    `npm_package_author_name` is not one."""
    upper = name.upper()
    words = set(re.split(r"[^A-Z0-9]+", upper))
    if words & _PUBLIC_WORDS:
        return False
    return bool(words & _SECRET_WORDS) or any(w in upper for w in ("TOKEN", "SECRET", "PASSWORD"))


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
        self.loads: list[tuple[int, int]] | None = None  # load sites (`_RemoteEval.loaded`)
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
        """A load of a path the value was written to (`require(p)` after `writeFile(p, v)`):
        the first path written (in the order the follower met the writes) that a `require(`,
        `import(` or `fork(` of the file is given, at its first such load inside a call. Fix
        loop F2 (R8-15): each path is tried once (a write met again is the same path), all of
        them together at each load site of the file (`_Shared.loads`, found once), in the
        order written; one full-file search per write took 79 s for 950 writes in a 4 MB
        file."""
        written = list(dict.fromkeys(w.encode() for w in self.written if w))
        if not written:
            return None
        if self.shared.loads is None:
            self.shared.loads = [(m.start(), m.end()) for m in _LOAD_SITE.finditer(self.content)]
        given = re.compile(b"(" + b"|".join(re.escape(w) for w in written) + rb")\s*[,)]")
        first: dict[bytes, tuple[int, int]] = {}  # each path's first load: (start, end)
        for start, at in self.shared.loads:
            if (match := given.match(self.content, at)) is not None:
                first.setdefault(match.group(1), (start, match.end()))
        root = self.root(PATH)
        for path in written:
            if path not in first:
                continue
            start, end = first[path]
            node = root.descendant_for_byte_range(start, end - 1)
            while node is not None and node.type != "call_expression":
                node = node.parent
            if node is not None:
                return node
        return None


# Where a load's argument starts (`_RemoteEval.loaded`).
_LOAD_SITE: Final = re.compile(rb"\b(?:require|import|fork)\s*\(\s*")


class _Exfil(_Taint):
    def __init__(self, content: bytes, language: str, shared: _Shared, kind: str) -> None:
        super().__init__(content, language, shared)
        self.kind = kind

    def through_property(self, name: str) -> bool:
        """A secret variable set as an authorization header (`headers: { Authorization:
        "Bearer " + token }`) is how a client calls the API the secret is for, not the secret
        sent away (live dev slices: a license check, a GitHub client)."""
        return not (self.kind.startswith("env:") and AUTH_HEADER.fullmatch(name))

    def member(self, member: ts.Node) -> bool:
        """From the whole environment, one variable is the value only when its name is
        secret-like: `env.NODE_ENV` sent is not the environment sent."""
        if self.kind != "env":
            return True
        if member.type == "member_expression":
            name = _text(member.child_by_field_name("property"))
        else:
            index = member.child_by_field_name("index")
            if index is None or index.type != "string":
                return True
            name = _text(index).strip("\"'`")
        return secret_name(name)

    def is_sink(self, call: ts.Node, receiver: str, name: str, index: int) -> bool:
        if network_call(call):
            return True
        if name == "send":  # a socket's or a client's, not Electron's `webContents.send`
            return bool(_REQUEST_OBJECT.search(receiver))
        return name in ("write", "end") and bool(_REQUEST_OBJECT.search(receiver))


@dataclass(frozen=True)
class Flow:
    """A source's value reaching a sink in one file: the source's kind (`remote-eval`: the
    network; exfiltration: `env`, `env:NAME`, `identity:hostname`, `file`), the source and sink
    nodes, the sink's name, what the sink is told (for exfiltration, the network call's first
    argument, folded when it is a constant), the form (`eval`, `write-load` or `send`) and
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
    for _, match in cursor(_source_query(language)).matches(root):
        if "env_node" in match:
            out.append(("env", match["env_node"][0]))
        else:
            out.append(("call:" + _text(match["name"][0]), match["call"][0]))
    return sorted(out, key=lambda item: item[1].start_byte)


def remote_evals(root: ts.Node, content: bytes, language: str, grammar: ts.Language) -> list[Flow]:
    """Network data that reaches code that runs it (module docstring), one flow per source."""
    if len(content) > MAX_TAINT_BYTES or not (
        _NETWORK_HINT.search(content) and _EVAL_HINT.search(content)
    ):
        return []
    sources = [n for kind, n in _sources(root, grammar) if kind != "env" and network_call(n)]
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


def exfils(root: ts.Node, content: bytes, language: str, grammar: ts.Language) -> list[Flow]:
    """Secrets that reach the network (module docstring), one flow per source."""
    if len(content) > MAX_TAINT_BYTES or not (
        _NETWORK_HINT.search(content) and _SECRET_HINT.search(content)
    ):
        return []
    folder = Folder()
    sources: list[tuple[str, ts.Node]] = []
    for kind, node in _sources(root, grammar):
        if kind == "env":
            if (env := _env_source(node)) is not None:
                sources.append(env)
            continue
        name = kind.removeprefix("call:")
        if name in IDENTITY_CALLS and node.type == "call_expression":
            sources.append((f"identity:{name}", node))
        elif name in FILE_READS and CREDENTIAL_WORDS.search(read_text(node, folder)):
            sources.append(("file", node))
    out: list[Flow] = []
    runs: Callable[[ts.Node], bool] | None = None
    shared = _Shared()
    for kind, source in sources[:MAX_SOURCES]:
        flow = _Exfil(content, language, shared, kind)
        flow.roots[PATH] = root
        sink = flow.follow(source)
        if sink is None:
            continue
        runs = runs or load_reach(root, grammar)
        given = _arguments(sink)
        destination = (folder.value(given[0]) or _text(given[0])) if given else ""
        name, cut = _callee(sink)[1], destination[:SNIPPET_CHARS]
        out.append(Flow(kind, source, sink, name, cut, "send", runs(sink)))
    return out


def _env_source(node: ts.Node) -> tuple[str, ts.Node] | None:
    """`process.env` as a source: the whole environment, or one secret-like variable
    (`process.env.NPM_TOKEN`, `process.env["NPM_TOKEN"]`); None for any other variable."""
    parent = node.parent
    if parent is not None and parent.child_by_field_name("object") == node:
        if parent.type == "member_expression":
            name = _text(parent.child_by_field_name("property"))
        elif parent.type == "subscript_expression":
            name = _text(parent.child_by_field_name("index")).strip("\"'`")
        else:
            return None
        return (f"env:{name}", parent) if secret_name(name) else None
    return ("env", node) if _whole_env(node) else None


def read_text(call: ts.Node, folder: Folder) -> str:
    """A file read's text, with what a named path holds (`readFileSync(p)` after `const p =
    path.join(home, ".npmrc")`): where the rule looks for a credential store's path."""
    texts = [_text(call)]
    for argument in _arguments(call)[:1]:
        if argument.type == "identifier" and (value := folder.binding(argument)) is not None:
            texts.append(_text(value))
    return " ".join(texts)
