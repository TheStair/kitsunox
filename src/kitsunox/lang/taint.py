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

Fix loop F3 (2026-12-24, extractor v23): a call's object and a sink's receiver are read by
what their names hold (`_Names`: `const h = require("https"); h.request(o)`, a request or
socket a network call returned, a destructured or imported network function), DNS queries
and calls into network modules count (`dgram.createSocket(...).send(...)`), a DNS query
whose whole name is the secret or identity read is not a sink (`dns.lookup(os.hostname())`),
an authorization-like key stops a secret only in a headers object (`_headers`), a secret
destructured from `process.env` is a source, and past the cap sources are chosen by kind,
load and both ends of the file (`_chosen`), not by position.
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
    _DNS_CLIENT,
    _DNS_METHOD,
    _NETWORK_MODULE,
    HTTP_METHODS,
    IDENTITY_CALLS,
    MAX_ALIAS_HOPS,
    MAX_BINDINGS,
    NETWORK_FUNCTIONS,
    NETWORK_METHODS,
    NOT_NETWORK,
    _Bindings,
    _same,
    load_reach,
)
from kitsunox.lang.callee import subscript_key, unwrapped
from kitsunox.lang.cursor import joint_matches
from kitsunox.lang.effects import CODE_BUILDERS
from kitsunox.lang.flow import MAX_REFERENCES, Write, _Flow
from kitsunox.lang.fold import FUNCTION_NODES, Folder
from kitsunox.lang.javascript import _language, _scope_node, _whole_env
from kitsunox.lang.nodes import node_text
from kitsunox.lang.scopes import declarations, pattern_names
from kitsunox.lang.words import WordIndex, root_words, word_index

_text = node_text

MAX_SOURCES: Final = 16  # sources followed per file and analysis
POOL_FACTOR: Final = 4  # past the cap, sources asked whether they run at load (`_chosen`)
# Bindings between a source and a sink: `https.get(u, res => ...)`, `res.on("data", c => ...)`,
# `body += c`, `eval(body)` is three. In a bundle, an unbounded may-analysis reaches every
# `Function` from every `fetch` (live dev slices: an MCP SDK through 1,182 values).
MAX_HOPS: Final = 4
MAX_FILE_STEPS: Final = 6000  # values followed per file and analysis, all sources together
MIN_FUNCTION_NAME: Final = 2  # function names this long or shorter are not followed by name
MAX_TAINT_BYTES: Final = 4 * 1024 * 1024  # files larger than this are not followed
SNIPPET_CHARS: Final = 200
MAX_OPTIONS_CHARS: Final = 2000  # of an options object's host value kept (`_redirecting`)
PATH = "file.js"  # the one file `_Flow` is given
_GLOBALS: Final = frozenset({"globalThis", "window", "self", "global"})
_SOCKET_CLIENT: Final = re.compile(r"\b(?:net|tls|dgram)\b|socket", re.IGNORECASE)
_HTTP_CLIENT: Final = re.compile(
    r"\bhttps?\b|http2|axios|\bgot\b|needle|superagent|undici|\brequest\b|\bky\b",
    re.IGNORECASE,
)
# Cheap tests before parsing for a flow: a network word, and a code builder or a write
# (remote eval), or a secret source (exfiltration).
_NETWORK_HINT: Final = re.compile(
    rb"\b(?:fetch|axios|got|needle|request|https?|WebSocket|XMLHttpRequest"
    rb"|lookup|resolve\w*|connect|createConnection|sendBeacon|dns|dgram|net|tls|http2)\b"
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
# What a `new URL(...)` carries (`_Exfil.call`), or a parameter set on one (`_url_given`).
URL_CARRIED: Final = frozenset(
    {"identity:hostname", "identity:userInfo", "identity:networkInterfaces"}
)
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
# What an object or a value may be (`_Names.words`, fix loop F3): an HTTP client, DNS, a
# socket client (`net`, `tls`, `dgram`, a socket), or a network module reference.
_WORDS: Final = (("http", _HTTP_CLIENT), ("dns", _DNS_CLIENT), ("socket", _SOCKET_CLIENT))
# Where a local name may be given a network function (`const g = https.get`, `{ get: g } =
# require("https")`, `q = promisify(dns.resolveTxt)`): only names found here are looked for
# as calls of their own (`_alias_calls`); `_Names.network` decides from the tree. The gap
# stops at the next `=`, so each byte is scanned from one assignment only (`a=a=a=...`).
_ALIAS_HINT: Final = re.compile(
    rb"(?<![\w$.])([A-Za-z_$][\w$]*)\s*=(?![=>])\s*[^;\n=]{0,160}?(?:\.\s*(?:get|post|put|request"
    rb"|fetch|lookup\w*|resolve\w*|reverse|connect|createConnection|createSocket|sendBeacon)"
    rb"|\b(?:fetch|axios|got|needle))\b(?!\s*\()"
)
_DESTRUCTURE_HINT: Final = re.compile(
    rb"\{([^{}]{1,400})\}\s*(?:=\s*(?:await\s+)?(?:require|import)\s*\(|from\s*[\"'])"
)
# A key starts at a word's start and is read once (review round 1 of the fix loop: unanchored,
# a 400-letter key without `:` was tried from each of its letters).
_RENAMED: Final = re.compile(
    rb"(?<![\w$])(?:[\w$]++|[\"'][^\"']*+[\"'])\s*+(?::|\bas\b)\s*+([A-Za-z_$][\w$]*)"
)
# Packages whose default export is a fetch-like function (`const f = require("node-fetch")`).
_FETCH_MODULE: Final = re.compile(
    r"(?:node-|cross-|isomorphic-|make-|minipass-)?fetch(?:-happen)?|axios|got|ky|needle"
    r"|superagent|request|undici|phin|bent"
)
# Methods that return the object they are called on: `https.request(o).on("error", f)`.
_CHAINING: Final = frozenset({"on", "once", "setTimeout", "setNoDelay", "setKeepAlive"})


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
((call_expression function: (member_expression property: (property_identifier) @name)) @call
 (#match? @name "^(resolve[A-Za-z0-9]*|reverse|lookupService|createSocket)$"))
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


def _callee(call: ts.Node) -> tuple[str, str]:
    """(receiver text, name) of a call or `new`: ("", "fetch"), ("https", "get")."""
    callee = call.child_by_field_name("function") or call.child_by_field_name("constructor")
    if callee is not None and callee.type == "member_expression":
        return _text(callee.child_by_field_name("object")), _text(
            callee.child_by_field_name("property")
        )
    return "", _text(callee)


def network_call(call: ts.Node, names: _Names | None = None) -> bool:
    """A call that reaches the network: `lang.at_load.network_calls`' names, wherever the call
    is, read more narrowly as a method: `fetch`/`request` of the global object or of an HTTP
    client (not `this.request(...)`), an HTTP client's `get`/`post`/`put`/`request`, `connect`
    of `net`, `tls` or a socket (not a database's), and DNS's lookups.

    Fix loop F3 (R8-3, K-2): with `names` (the file's `_Names`), an object is read as what its
    name holds, not only as it is spelled (`const h = require("https"); h.request(o)`,
    `const ax = require("axios"); ax.post(u, d)`); a function as what its name is bound to
    (`const g = https.get`, `const { get: g } = require("https")`,
    `q = promisify(dns.resolveTxt)`); and a DNS query (`dns.resolve`, `resolveMx`,
    `reverse`, a `Resolver`'s) or any call into a network module other than configuration
    and servers (`dgram.createSocket`, `NOT_NETWORK`) counts, as canary v4 reads them."""
    return (names or _Names(None)).network(call)


# What `_Names.words` gives a URL's query parameters (2026-12-25, a benign replay hit:
# `n.searchParams.get("sessionId")` of `new URL(req.url, "http://...")` read as an HTTP
# client's `get`), and the words that still make a method a request.
_PARAMS: Final = frozenset({"params"})
_NETWORK_WORDS: Final = frozenset({"http", "dns", "socket", "module"})


def _search_params(node: ts.Node) -> bool:
    """Whether `node` is a URL's query parameters: `x.searchParams`, `new
    URLSearchParams(...)` or `URLSearchParams.prototype`."""
    if node.type == "member_expression":
        name = _text(node.child_by_field_name("property"))
        target = node.child_by_field_name("object")
        return name == "searchParams" or (
            name == "prototype" and target is not None and _text(target) == "URLSearchParams"
        )
    if node.type == "new_expression":
        return _text(node.child_by_field_name("constructor")) == "URLSearchParams"
    return False


def _params_value(key: ts.Node) -> ts.Node | None:
    """The value a mention of `searchParams` (`key`) gives that property, if it gives one
    (`_Names._params_values`)."""
    parent = key.parent
    if parent is None:
        return None
    if parent.type == "pair" and _same(key, parent.child_by_field_name("key")):
        return parent.child_by_field_name("value")
    if parent.type in ("field_definition", "public_field_definition"):
        return parent.child_by_field_name("value")
    if parent.type == "method_definition":
        return parent.child_by_field_name("body")
    if parent.type == "member_expression" and parent.parent is not None:
        holder = parent.parent
        if holder.type in _ASSIGNMENTS and _same(parent, holder.child_by_field_name("left")):
            return holder.child_by_field_name("right")
    return None


def _unwrapped(node: ts.Node) -> ts.Node:
    while node.type in ("parenthesized_expression", "await_expression") and node.named_children:
        node = node.named_children[-1]
    return node


class _Names:
    """What a name of one file holds (fix loop F3, R8-3): its values (`x = value`, `const x =
    value`), what it is destructured from (`const { get: x } = require("https")`) and the
    network module it is imported from, found through the file's word index (`_Shared.words`)
    when the name is first asked about, at most `MAX_BINDINGS` a name: no query over the
    whole file (one takes seconds on a large bundle). Names are read through names
    `MAX_ALIAS_HOPS` deep; deeper, a name is read as it is spelled."""

    def __init__(self, words: _Words | None, root: ts.Node | None = None) -> None:
        self.index = words
        self.root = root
        self.reader = _Bindings(root) if root is not None else None
        self.found: dict[str, list[tuple[str, ts.Node | None, str | None]]] = {}
        self.word_memo: dict[tuple[str, int, int], frozenset[str]] = {}
        # `function` by name and `value` by node, each per hop count (review round 1 of the fix
        # loop): unmemoised, 8 bindings of calls with 200 arguments each cost millions of
        # steps per network test, 28 s for a 6.5 KB file.
        self.function_memo: dict[tuple[str, int], bool] = {}
        self.value_memo: dict[tuple[int, int, str, int], bool] = {}
        self.params_values: list[ts.Node] | None = None  # `_params_values`, found once

    # Bindings: ("value", node, None), ("member", object, key), ("import", None, module:key).

    def bindings(self, name: str) -> list[tuple[str, ts.Node | None, str | None]]:
        if self.index is None or self.root is None:
            return []
        if name in self.found:
            return self.found[name]
        out: list[tuple[str, ts.Node | None, str | None]] = []
        size = len(name.encode())
        for count, start in enumerate(self.index.of(self.root).get(name.encode(), [])):
            if count >= MAX_REFERENCES or len(out) >= MAX_BINDINGS:
                break
            node = self.root.descendant_for_byte_range(start, start + size)
            if node is not None and (binding := _binding(node)) is not None:
                out.append(binding)
        self.found[name] = out
        return out

    def words(self, node: ts.Node, hops: int = 0) -> frozenset[str]:
        """What `node` may be (`_WORDS`, and `module` for a network module reference): from
        its text, and for a name also from what it holds."""
        node = _unwrapped(node)
        # a name is read the same everywhere in the file (`bindings`): memoised by its text
        key = (
            (_text(node), 0, hops)
            if node.type == "identifier"
            else ("", node.start_byte, node.end_byte * (MAX_ALIAS_HOPS + 1) + hops)
        )
        if key in self.word_memo:
            return self.word_memo[key]
        self.word_memo[key] = frozenset()  # a cycle adds nothing
        if _search_params(node):
            out = _PARAMS | (self._held_params(node, hops) & _NETWORK_WORDS)
            self.word_memo[key] = out
            return out
        found = set(self._text_words(node))
        if hops < MAX_ALIAS_HOPS:
            if node.type == "identifier":
                for kind, value, extra in self.bindings(_text(node)):
                    if kind == "import":
                        module = str(extra).split(":", 1)[0]
                        found |= _module_words(module)
                        found |= {"http"} if _HTTP_CLIENT.search(module) else set()
                    elif value is not None:
                        found |= self.words(value, hops + 1)
            elif node.type == "member_expression":
                if (target := node.child_by_field_name("object")) is not None:
                    found |= self.words(target, hops + 1)
            elif node.type in ("call_expression", "new_expression"):
                callee = node.child_by_field_name("function") or node.child_by_field_name(
                    "constructor"
                )
                while callee is not None and callee.type == "member_expression":
                    callee = callee.child_by_field_name("object")
                if callee is not None and callee.type == "identifier":
                    found |= self.words(callee, hops + 1) - {"module"}
        out = frozenset(found)
        self.word_memo[key] = out
        return out

    def _held_params(self, node: ts.Node, hops: int) -> frozenset[str]:
        """What the file itself puts where `_search_params` reads a URL's query parameters
        (2026-12-25 review: `{ searchParams: require("https") }`, `const URLSearchParams =
        require("https")`): the words of every value it gives the property `searchParams`,
        or of what the name `URLSearchParams` holds, so that a client kept there still is
        one."""
        if hops >= MAX_ALIAS_HOPS:
            return frozenset()
        if node.type == "new_expression":
            name = node.child_by_field_name("constructor")
        elif _text(node.child_by_field_name("property")) == "prototype":
            name = node.child_by_field_name("object")
        else:
            found: set[str] = set()
            for value in self._params_values():
                found |= self.words(value, hops + 1)
            return frozenset(found)
        return self.words(name, hops + 1) if name is not None else frozenset()

    def _params_values(self) -> list[ts.Node]:
        """The values the file gives the property `searchParams` (`_held_params`): an
        object's key, a shorthand property (read as the name), a member assigned, a class
        field and a getter's body, `MAX_REFERENCES` mentions and `MAX_BINDINGS` values at
        most."""
        if self.params_values is not None:
            return self.params_values
        out: list[ts.Node] = []
        shorthand = False
        name: ts.Node | None = None
        if self.index is not None and self.root is not None:
            word = b"searchParams"
            for count, start in enumerate(self.index.of(self.root).get(word, ())):
                if count >= MAX_REFERENCES or len(out) >= MAX_BINDINGS:
                    break
                node = self.root.descendant_for_byte_range(start, start + len(word))
                if node is None:
                    continue
                if node.type == "identifier":
                    name = name or node
                    continue
                if node.type == "shorthand_property_identifier":
                    shorthand = True
                    continue
                if node.type == "string_fragment" and node.parent is not None:
                    node = node.parent
                if (value := _params_value(node)) is not None:
                    out.append(value)
        if shorthand and name is not None:  # `{ searchParams }`: what the name holds
            out.append(name)
        self.params_values = out
        return out

    def _text_words(self, node: ts.Node) -> set[str]:
        if self.reader is None:
            text = _text(node)
            out = {word for word, pattern in _WORDS if pattern.search(text)}
            return out | ({"module"} if _NETWORK_MODULE.fullmatch(text.strip()) else set())
        reading = self.reader.reading(node)
        if _NETWORK_MODULE.fullmatch(reading.strip()):
            return set(_module_words(reading))
        out = set(reading.split())
        short = node.end_byte - node.start_byte <= MAX_SOCKET_TEXT
        if "socket" not in out and short and _SOCKET_CLIENT.search(_text(node)):
            out.add("socket")
        return out

    def network(self, call: ts.Node, hops: int = 0) -> bool:
        """Whether `call` reaches the network (`network_call`)."""
        callee = call.child_by_field_name("function") or call.child_by_field_name("constructor")
        if callee is None:
            return False
        if call.type == "new_expression":
            if callee.type == "member_expression":  # `new net.Socket()`, `new tls.TLSSocket(s)`
                target = callee.child_by_field_name("object")
                name = _text(callee.child_by_field_name("property"))
                return (
                    name in ("Socket", "TLSSocket")
                    and target is not None
                    and "socket" in self.words(target)
                )
            return _text(callee) in ("WebSocket", "XMLHttpRequest")
        callee = _unwrapped(callee)
        if callee.type == "identifier":
            return self.function(callee, hops)
        if callee.type == "member_expression":
            target = callee.child_by_field_name("object")
            name = _text(callee.child_by_field_name("property"))
            return target is not None and self.method(target, name)
        if callee.type == "call_expression" and hops < MAX_ALIAS_HOPS:  # `promisify(f)(h)`
            return any(self.value(a, hops + 1) for a in _arguments(callee))
        return False

    def method(self, target: ts.Node, name: str) -> bool:
        """Whether calling `target.name(...)` reaches the network. A URL's query parameters
        (`_search_params`) reach nothing: `url.searchParams.get("id")`."""
        words = self.words(target)
        if "params" in words and not words & _NETWORK_WORDS:
            return False
        if name in ("connect", "createConnection"):
            return "socket" in words
        if name in NETWORK_METHODS:
            return True
        if name in NETWORK_FUNCTIONS:
            return _text(target) in _GLOBALS or "http" in words
        if name in HTTP_METHODS:
            return "http" in words
        if _DNS_METHOD.fullmatch(name) and "dns" in words:
            return True
        return "module" in words and name not in NOT_NETWORK

    def function(self, name_node: ts.Node, hops: int = 0) -> bool:
        """Whether calling the name `name_node` reaches the network: a network function's
        name (`fetch`), or a name bound to one."""
        name = _text(name_node)
        if name in NETWORK_FUNCTIONS:
            return True
        if hops >= MAX_ALIAS_HOPS:
            return False
        key = (name, hops)
        if (known := self.function_memo.get(key)) is None:
            self.function_memo[key] = False  # a cycle adds nothing
            known = self.function_memo[key] = self._function(name, hops)
        return known

    def _function(self, name: str, hops: int) -> bool:
        for kind, value, extra in self.bindings(name):
            if kind == "value" and value is not None and self.value(value, hops + 1):
                return True
            if kind == "member" and value is not None and extra and self.method(value, extra):
                return True
            if kind == "import" and extra:
                module, _, imported = extra.partition(":")
                if imported and _module_words(module) and imported not in NOT_NETWORK:
                    return True
                if not imported and _FETCH_MODULE.fullmatch(module):
                    return True  # `import f from "node-fetch"`
        return False

    def value(self, value: ts.Node, hops: int = 0) -> bool:
        """Whether `value` is a network function: `fetch`, `https.get`, `x.get.bind(x)`, a
        name bound to one, or what a call handed one returns (`promisify(dns.resolveTxt)`)."""
        value = _unwrapped(value)
        if value.type == "identifier":
            return self.function(value, hops)
        key = (value.start_byte, value.end_byte, value.type, hops)
        if (known := self.value_memo.get(key)) is None:
            self.value_memo[key] = False  # a cycle adds nothing
            known = self.value_memo[key] = self._value(value, hops)
        return known

    def _value(self, value: ts.Node, hops: int) -> bool:
        if value.type == "identifier":
            return self.function(value, hops)
        if value.type == "member_expression":
            target = value.child_by_field_name("object")
            name = _text(value.child_by_field_name("property"))
            return target is not None and self.method(target, name)
        if value.type == "call_expression" and hops < MAX_ALIAS_HOPS:
            callee = value.child_by_field_name("function")
            if _text(callee) == "require":  # `require("node-fetch")`
                given = _arguments(value)
                return bool(given) and bool(_FETCH_MODULE.fullmatch(_text(given[0]).strip("\"'`")))
            if (
                callee is not None
                and callee.type == "member_expression"
                and _text(callee.child_by_field_name("property")) == "bind"
            ):
                target = callee.child_by_field_name("object")
                return target is not None and self.value(target, hops + 1)
            return any(self.value(a, hops + 1) for a in _arguments(value))
        return False

    def produced(self, node: ts.Node, hops: int = 0) -> bool:
        """Whether `node` is what a network call returns (a request, a socket), directly or
        through a name or a chaining method (`.on(...)`): a sink's receiver by what it holds,
        not by its name (R8-3: `const r = https.request(o); r.write(d)`)."""
        node = _unwrapped(node)
        while node.type == "call_expression":
            callee = node.child_by_field_name("function")
            if (
                callee is None
                or callee.type != "member_expression"
                or _text(callee.child_by_field_name("property")) not in _CHAINING
            ):
                break
            node = _unwrapped(callee.child_by_field_name("object") or node)
        if node.type in ("call_expression", "new_expression"):
            return self.network(node)
        if node.type == "identifier" and hops < MAX_ALIAS_HOPS:
            return any(
                kind == "value" and value is not None and self.produced(value, hops + 1)
                for kind, value, _ in self.bindings(_text(node))
            )
        return False


def _module_words(text: str) -> frozenset[str]:
    """What a network module reference (or a module's name) is: `module`, and `http`, `dns` or
    `socket` for its kind."""
    name = text.strip()
    match = re.search(r"[\"'`](?:node:)?([\w/]+)[\"'`]", name)
    if match is not None:
        name = match.group(1)
    name = name.removeprefix("node:").split("/", 1)[0]
    kinds = {"http": "http", "https": "http", "http2": "http", "dns": "dns", "net": "socket",
             "tls": "socket", "dgram": "socket"}  # fmt: skip
    if name not in kinds:
        return frozenset()
    return frozenset({"module", kinds[name]})


def _binding(node: ts.Node) -> tuple[str, ts.Node | None, str | None] | None:
    """What the occurrence `node` of a name binds it to, if it is a binding (`_Names`)."""
    parent = node.parent
    if parent is None:
        return None
    if node.type == "identifier":
        if parent.type == "variable_declarator" and parent.child_by_field_name("name") == node:
            value = parent.child_by_field_name("value")
            return ("value", value, None) if value is not None else None
        if parent.type == "assignment_expression" and parent.child_by_field_name("left") == node:
            return ("value", parent.child_by_field_name("right"), None)
        if parent.type == "pair_pattern" and parent.child_by_field_name("value") == node:
            key = _text(parent.child_by_field_name("key")).strip("\"'`")
            source = _pattern_source(parent.parent)
            return ("member", source, key) if source is not None else None
        if parent.type in ("import_clause", "namespace_import", "import_specifier"):
            statement: ts.Node | None = parent
            while statement is not None and statement.type != "import_statement":
                statement = statement.parent
            module = statement.child_by_field_name("source") if statement else None
            if module is None:
                return None
            imported = ""
            if parent.type == "import_specifier":
                alias = parent.child_by_field_name("alias")
                if alias is not None and alias != node:
                    return None  # `get` in `import { get as g }` binds `g`, not `get`
                imported = _text(parent.child_by_field_name("name"))
            return ("import", None, _text(module).strip("\"'`") + ":" + imported)
        return None
    if node.type == "shorthand_property_identifier_pattern":
        holder = parent.parent if parent.type == "object_assignment_pattern" else parent
        source = _pattern_source(holder)
        return ("member", source, _text(node)) if source is not None else None
    return None


def _pattern_source(pattern: ts.Node | None) -> ts.Node | None:
    """The value an object pattern destructures (`const { a } = value`, `({ a } = value)`)."""
    if pattern is None or pattern.type != "object_pattern" or pattern.parent is None:
        return None
    parent = pattern.parent
    if parent.type == "variable_declarator" and parent.child_by_field_name("name") == pattern:
        return parent.child_by_field_name("value")
    if parent.type == "assignment_expression" and parent.child_by_field_name("left") == pattern:
        return parent.child_by_field_name("right")
    return None


def _dns_query(call: ts.Node) -> bool:
    """A call named like a DNS query (`lookup`, `resolve4`, `resolveTxt`, `reverse`)."""
    _, name = _callee(call)
    return bool(_DNS_METHOD.fullmatch(name))


def _bare(argument: ts.Node, names: _Names) -> bool:
    """Whether a DNS query's name is the secret or identity read itself, not a longer name made
    from it (R8-21): `os.hostname()`, `process.env.X`, or a name bound once to one of them,
    `MAX_HOPS` deep; anything else (a `+`, a template, a parameter) is not bare."""
    node = argument
    for _ in range(MAX_HOPS + 1):
        node = _unwrapped(node)
        if node.type == "call_expression":
            return _callee(node)[1] in IDENTITY_CALLS and not _arguments(node)
        if node.type in ("member_expression", "subscript_expression"):
            target = node.child_by_field_name("object")
            return target is not None and _text(target).replace(" ", "") == "process.env"
        if node.type != "identifier":
            return False
        bound = names.bindings(_text(node))
        if len(bound) != 1:
            return False
        kind, value, _ = bound[0]
        if kind == "member":
            return value is not None and _text(value).replace(" ", "") == "process.env"
        if kind != "value" or value is None:
            return False
        node = value
    return False


MAX_SOCKET_TEXT: Final = 256  # bytes of a value searched for a socket word (`_Names.words`)


def _arguments(call: ts.Node) -> list[ts.Node]:
    arguments = call.child_by_field_name("arguments")
    return [c for c in arguments.named_children if c.type != "comment"] if arguments else []


class _Words:
    """Where each word (`lang.words.WORD`) of one file starts, found once, for `_Shared` and its
    `_Names`. An object of its own (2026-12-30): `_Names` held the `_Shared` that held it, and
    that cycle kept a large file's tree and matches in memory until Python's collector ran."""

    def __init__(self) -> None:
        self.index: WordIndex | None = None

    def of(self, root: ts.Node) -> WordIndex:
        """The index of `root`'s text. Review round 2 of the fix loop: as offsets of the file,
        not of the root's text, which starts after any leading whitespace (a file starting
        with a blank line lost every flow)."""
        if self.index is None:
            self.index = root_words(root)[0]
        return self.index


class _Shared:
    """What the followers of one file share: the uses of each name in each region and the
    file's named functions (looking them up is most of the work in a large bundle), and one
    budget of steps (`MAX_FILE_STEPS`)."""

    def __init__(self) -> None:
        self.references: dict[tuple[str, int, int], tuple[list[ts.Node], bool]] = {}
        self.functions: dict[str, list[tuple[str, ts.Node]]] | None = None
        self.words = _Words()
        self.declared: dict[tuple[int, int], set[str]] | None = None
        self.loads: list[tuple[int, int]] | None = None  # load sites (`_RemoteEval.loaded`)
        self.names: _Names | None = None  # what the file's names hold (fix loop F3)
        self.globals: _GlobalNames | None = None  # the global `eval` and object, found once
        self.steps = 0

    def word_index(self, root: ts.Node) -> WordIndex:
        return self.words.of(root)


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
        words = self.shared.words
        if words.index is None:
            words.index = word_index(self.content)
        starts = words.index.get(name.encode(), ())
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
            self.shared.declared = declarations(self.root(PATH), _language(self.files[PATH][1])[0])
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
        self.handed: ts.Node | None = None  # `.then(eval)`: the call handed a code builder
        self.sink_names: dict[int, str] = {}

    def climb(self, path: str, node: ts.Node) -> Write | None:
        found = super().climb(path, node)
        if found is None and (handed := self.handed) is not None:
            self.sinks[handed.start_byte] = handed
            return Write(path=PATH, offset=handed.start_byte, text=_text(handed))
        return found

    def is_sink(self, call: ts.Node, receiver: str, name: str, index: int) -> bool:
        if name in CONTENT_WRITES and index >= 1:
            self.written.append(_text(_arguments(call)[0]) if _arguments(call) else "")
            return False
        callee = call.child_by_field_name("function") or call.child_by_field_name("constructor")
        builder = self.builder(callee)
        if builder is not None:
            self.sink_names[call.start_byte] = builder
        return builder is not None

    def builder(self, node: ts.Node | None) -> str | None:
        """The code builder (`CODE_BUILDERS`) the callee or handed function `node` stands
        for, or None (2026-12-25, from two benign replay hits: a Redis client's
        `this.eval(<Lua>)` and an expression library's `Rn.eval(expr)`). `eval` is the
        global one only (`_GlobalNames`: `eval`, `(0, eval)`, `globalThis.eval`,
        `window.top["eval"]`, a name the file gives the global object or its `eval`); a
        method `eval` of any other object is not. The other builders (`Function`, `vm`'s
        runners, `Script`, `_compile`) count by name, as before."""
        node = unwrapped(node)
        if node is None:
            return None
        if node.type == "identifier":
            name = _text(node).rstrip("0123456789")
            if name in CODE_BUILDERS:
                return name
            return "eval" if self.globals().is_eval(node) else None
        if node.type == "member_expression":
            name = _text(node.child_by_field_name("property")).rstrip("0123456789")
        elif node.type == "subscript_expression":
            name = subscript_key(node) or ""
        else:
            return None
        if name == "eval":
            owner = node.child_by_field_name("object")
            return "eval" if self.globals().is_owner(owner) else None
        return name if name in CODE_BUILDERS else None

    def globals(self) -> _GlobalNames:
        if self.shared.globals is None:
            root = self.root(PATH)
            self.shared.globals = _GlobalNames(root, self.shared.word_index(root))
        return self.shared.globals

    def called(self, path: str, call: ts.Node) -> None:
        super().called(path, call)
        _, name = _callee(call)
        given = _arguments(call)
        for argument in given:  # fix loop F3 (R8-3): `.then(eval)`, `.then(vm.runInThisContext)`
            if self.handed is not None:
                break
            if argument.type not in ("identifier", "member_expression", "subscript_expression"):
                continue
            if (builder := self.builder(argument)) is not None:
                self.handed = call
                self.sink_names[call.start_byte] = builder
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


# The global object's own names (2026-12-25 review): Node's `global`/`globalThis`, and a
# browser window's names for itself and for the windows around it (`top`, `parent`, `frames`),
# each of which holds the global `eval`.
_WINDOW_NAMES: Final = frozenset({"globalThis", "window", "self", "global", "top", "parent",
                                  "frames"})  # fmt: skip
_CHOICES: Final = frozenset({"||", "??", "&&"})
MAX_CHAIN: Final = 16  # links of `window.self.top...` read before it is no global object
_FUNCTIONS: Final = frozenset({"function_expression", "function", "arrow_function"})


def _key(node: ts.Node) -> str | None:
    """The key of a member (`x.key`) or of a constant subscript (`x["key"]`), or None."""
    if node.type == "member_expression":
        return _text(node.child_by_field_name("property"))
    if node.type == "subscript_expression":
        return subscript_key(node)
    return None


def _target_name(holder: ts.Node, value: ts.Node) -> ts.Node | None:
    """What a declaration or an assignment (`holder`) gives `value` to: its name or pattern."""
    if holder.type == "variable_declarator" and _same(value, holder.child_by_field_name("value")):
        return holder.child_by_field_name("name")
    if holder.type in _ASSIGNMENTS and _same(value, holder.child_by_field_name("right")):
        return holder.child_by_field_name("left")
    return None


def _pattern_eval(pattern: ts.Node) -> str | None:
    """The name an object pattern binds the key `eval` to (`{ eval: E }`), or None."""
    for pair in pattern.named_children:
        if pair.type != "pair_pattern":
            continue
        key = pair.child_by_field_name("key")
        if key is None or _text(key).strip("\"'`") != "eval":
            continue
        bound = pair.child_by_field_name("value")
        if bound is not None and bound.type == "assignment_pattern":
            bound = bound.child_by_field_name("left")
        return _text(bound) if bound is not None and bound.type == "identifier" else None
    return None


class _GlobalNames:
    """The names a file gives the global `eval` and the global object (`_RemoteEval.builder`),
    by name in the whole file, not by scope, as `lang.callee.aliases` reads them: this only
    adds sinks. Found from the file's word index, `MAX_ALIAS_HOPS` names deep: each mention of
    `eval`, of one of the global object's names (`_WINDOW_NAMES`) and then of each name found
    that is the value of a declaration, an assignment or a function's argument.

    The global `eval` is `eval`, an indirect `(0, eval)`, a member or a constant key `eval` of
    the global object, or a name given one of those (`const E = eval`, `const { eval: E } =
    globalThis`). The global object is one of its own names, a chain of them (`window.top`,
    `globalThis.globalThis`), a choice between those (`typeof window < "u" ? window : global`,
    `globalThis || window`), a name or a function's parameter given one (`const g = global`,
    `(function (g) {...})(globalThis)`), or an object literal holding the global `eval` under
    the key `eval` (`{ eval }`). A method `eval` of any other object (`this.eval`, `x = {
    eval(s) {...} }`, `Rn.eval`) is not the global one."""

    def __init__(self, root: ts.Node, words: WordIndex) -> None:
        self.evals: set[str] = set()
        self.owners: set[str] = set()
        frontier = ["eval", *sorted(_WINDOW_NAMES)]
        for _ in range(MAX_ALIAS_HOPS):
            found: list[str] = []
            for name in frontier:
                size = len(name.encode())
                for count, start in enumerate(words.get(name.encode(), ())):
                    if count >= MAX_REFERENCES:
                        break
                    node = root.descendant_for_byte_range(start, start + size)
                    given = self._given(node) if node is not None else None
                    if given is None:
                        continue
                    kind, alias = given
                    known = self.evals if kind == "eval" else self.owners
                    if alias in known or alias == "eval" or alias in _WINDOW_NAMES:
                        continue
                    known.add(alias)
                    found.append(alias)
            if not found:
                break
            frontier = found

    def is_eval(self, node: ts.Node | None) -> bool:
        """Whether the expression `node` is the global `eval`."""
        node = unwrapped(node)
        if node is None:
            return False
        if node.type == "identifier":
            return _text(node) == "eval" or _text(node) in self.evals
        return _key(node) == "eval" and self.is_owner(node.child_by_field_name("object"))

    def is_owner(self, node: ts.Node | None, depth: int = 0) -> bool:
        """Whether the expression `node` is the global object."""
        for _ in range(MAX_CHAIN):
            node = unwrapped(node)
            if node is None:
                return False
            if node.type == "identifier":
                return _text(node) in _WINDOW_NAMES or _text(node) in self.owners
            if node.type in ("member_expression", "subscript_expression"):
                if _key(node) not in _WINDOW_NAMES:
                    return False
                node = node.child_by_field_name("object")
                continue
            if depth >= MAX_ALIAS_HOPS:
                return False
            if node.type == "ternary_expression":
                return self.is_owner(
                    node.child_by_field_name("consequence"), depth + 1
                ) or self.is_owner(node.child_by_field_name("alternative"), depth + 1)
            if (
                node.type == "binary_expression"
                and _text(node.child_by_field_name("operator")) in _CHOICES
            ):
                return self.is_owner(node.child_by_field_name("left"), depth + 1) or self.is_owner(
                    node.child_by_field_name("right"), depth + 1
                )
            return False
        return False

    def _given(self, node: ts.Node) -> tuple[str, str] | None:
        """What a mention (`node`) of `eval`, of a global object's name or of an alias gives
        a name: ("eval" or "owner", the name), or None."""
        parent = node.parent
        if parent is None:
            return None
        value: ts.Node | None = node
        kind: str | None = None
        if node.type == "string_fragment":  # `globalThis["eval"]`, `{ "eval": eval }`
            node = parent
            parent = node.parent
            if parent is None:
                return None
        if parent.type == "pair_pattern" and _same(node, parent.child_by_field_name("key")):
            # `const { eval: E } = globalThis`
            source = _pattern_source(parent.parent)
            if _text(node).strip("\"'`") != "eval" or not self.is_owner(source):
                return None
            alias = _pattern_eval(parent.parent) if parent.parent is not None else None
            return ("eval", alias) if alias is not None else None
        if parent.type == "pair" and _same(node, parent.child_by_field_name("key")):
            # `{ eval: eval }`: an object holding the global `eval`
            if _text(node).strip("\"'`") != "eval":
                return None
            if not self.is_eval(parent.child_by_field_name("value")):
                return None
            value, kind = parent.parent, "owner"
        elif node.type == "shorthand_property_identifier":  # `{ eval }`
            if _text(node) != "eval" or parent.type != "object":
                return None
            value, kind = parent, "owner"
        elif node.type in ("property_identifier", "string"):  # `globalThis.eval`, `w["top"]`
            if parent.type not in ("member_expression", "subscript_expression"):
                return None
            value = parent
        elif node.type != "identifier":
            return None
        if value is None:
            return None
        if kind is None:
            kind = "eval" if self.is_eval(value) else "owner" if self.is_owner(value) else None
            if kind is None:
                return None
        return self._climb(value, kind)

    def _climb(self, value: ts.Node, kind: str) -> tuple[str, str] | None:
        """The name the expression `value` (the global `eval` or object, by `kind`) is given
        through the expressions around it, or None."""
        for _ in range(MAX_CHAIN):
            holder = value.parent
            if holder is None:
                return None
            if holder.type == "parenthesized_expression" or (
                holder.type == "sequence_expression" and _same(value, unwrapped(holder))
            ):
                value = holder
                continue
            if holder.type == "ternary_expression" and not _same(
                value, holder.child_by_field_name("condition")
            ):
                value = holder
                continue
            if (
                holder.type == "binary_expression"
                and _text(holder.child_by_field_name("operator")) in _CHOICES
            ):
                value = holder
                continue
            if holder.type in ("member_expression", "subscript_expression"):
                if kind != "owner" or not _same(value, holder.child_by_field_name("object")):
                    return None
                key = _key(holder)
                if key == "eval":
                    kind = "eval"
                elif key not in _WINDOW_NAMES:
                    return None
                value = holder
                continue
            if holder.type == "pair" and kind == "eval":
                named = holder.child_by_field_name("key")
                if named is None or _text(named).strip("\"'`") != "eval" or holder.parent is None:
                    return None
                if not _same(value, holder.child_by_field_name("value")):
                    return None
                value, kind = holder.parent, "owner"
                continue
            if holder.type == "arguments" and kind == "owner":
                return self._parameter(holder, value)
            target = _target_name(holder, value)
            if target is None:
                return None
            if target.type == "identifier":
                return kind, _text(target)
            if target.type == "object_pattern" and kind == "owner":
                alias = _pattern_eval(target)
                return ("eval", alias) if alias is not None else None
            return None
        return None

    def _parameter(self, arguments: ts.Node, value: ts.Node) -> tuple[str, str] | None:
        """The parameter a function called in place (`(function (g) {...})(globalThis)`) gives
        its argument `value` (the global object), or None."""
        call = arguments.parent
        function = unwrapped(call.child_by_field_name("function")) if call is not None else None
        if call is None or call.type != "call_expression" or function is None:
            return None
        if function.type not in _FUNCTIONS:
            return None
        given = [a for a in arguments.named_children if a.type != "comment"]
        index = next((i for i, a in enumerate(given) if _same(a, value)), None)
        parameters = function.child_by_field_name("parameters")
        if index is None or parameters is None:
            return None
        named = [p for p in parameters.named_children if p.type != "comment"]
        if index >= len(named) or named[index].type != "identifier":
            return None
        return "owner", _text(named[index])


class _Exfil(_Taint):
    def __init__(
        self, content: bytes, language: str, shared: _Shared, kind: str, headers: bool = True
    ) -> None:
        super().__init__(content, language, shared)
        self.kind = kind
        self.headers = headers  # whether an authorization header stops the value
        self.stopped = False  # whether one did

    def through_property(self, name: str, literal: ts.Node | None) -> bool:
        """A secret variable set as an authorization header (`headers: { Authorization:
        "Bearer " + token }`) is how a client calls the API the secret is for, not the secret
        sent away (live dev slices: a license check, a GitHub client). Fix loop F3 (R8-2):
        only in a headers object (`_headers`); a body's `{ token: process.env.NPM_TOKEN }` is
        the secret sent, whatever its key. Review round 1: `exfils` follows a value stopped
        here again without the stop, and records such a flow as `header`, which
        `code.load-exfil` counts when Stage 2 rates the destination (an IP, an OAST endpoint,
        a webhook)."""
        if not (
            self.headers
            and self.kind.startswith("env:")
            and AUTH_HEADER.fullmatch(name)
            and _headers(literal, self._uses)
        ):
            return True
        self.stopped = True
        return False

    def _uses(self, name: str) -> list[ts.Node] | None:
        """The identifiers (and property names) `name` in the file (`_headers`); None when the
        word occurs more than `MAX_HEADER_USES` times."""
        root = self.root(PATH)
        starts = self.shared.word_index(root).get(name.encode(), ())
        size = len(name.encode())
        out = []
        if len(starts) > MAX_HEADER_USES:
            return None  # over the cap: read as a body (`_used_as`)
        for start in starts:
            node = root.descendant_for_byte_range(start, start + size)
            if node is not None and node.type in _USE_NODES and _text(node) == name:
                out.append(node)
        return out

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

    def call(self, call: ts.Node, index: int) -> str:
        """Extractor v37 (decision 0058): `new URL(x)` carries the machine's identity (`https.get(
        new URL(base + "?h=" + os.hostname()))`), and so does the URL a parameter is set on
        (`url.searchParams.set("h", os.hostname())`). A secret or a home directory in a URL object
        is not followed yet: that added 5 flows of ordinary tools in 12,207 new packages."""
        if self.kind in URL_CARRIED:
            callee = call.child_by_field_name("constructor")
            if callee is not None and _text(callee) in ("URL", "url.URL"):
                return "flow"
            if index == 1 and (url := _url_given(call)) is not None:
                self.bind(PATH, _text(url), self.declaring_scope(url))
                return "stop"
        return super().call(call, index)

    def is_sink(self, call: ts.Node, receiver: str, name: str, index: int) -> bool:
        names = self.shared.names or _Names(None)
        if names.network(call):
            if not _dns_query(call):
                return True
            # Fix loop F3 (R8-21): a DNS query sends only its name, and a name that is the
            # secret or identity itself goes to the machine's resolver, not under an outside
            # domain (`dns.lookup(os.hostname(), cb)`: the LAN address idiom), unless the
            # file chooses the resolver's servers (`setServers`).
            given = _arguments(call)
            if index != 0 or not given:
                return False
            return b"setServers" in self.content or not _bare(given[0], names)
        if name not in ("send", "write", "end"):
            return False
        # a socket's or a client's `send`, not Electron's `webContents.send`; a request's
        # `write`/`end`: by the receiver's name, or (fix loop F3, R8-3) by what it holds
        if _REQUEST_OBJECT.search(receiver):
            return True
        callee = call.child_by_field_name("function")
        target = callee.child_by_field_name("object") if callee is not None else None
        return target is not None and names.produced(target)


def _url_given(call: ts.Node) -> ts.Node | None:
    """The name of the URL that `call` sets or adds a parameter on: `u.searchParams.set(k, v)`."""
    callee = call.child_by_field_name("function")
    if callee is None or callee.type != "member_expression":
        return None
    if _text(callee.child_by_field_name("property")) not in ("set", "append"):
        return None
    params = callee.child_by_field_name("object")
    if params is None or params.type != "member_expression":
        return None
    url = params.child_by_field_name("object")
    named = url is not None and url.type == "identifier"
    return (
        url if named and _text(params.child_by_field_name("property")) == "searchParams" else None
    )


_HEADER_HOLDERS: Final = frozenset(
    {"parenthesized_expression", "ternary_expression", "binary_expression", "spread_element",
     "object", "array", "await_expression", "as_expression", "satisfies_expression",
     "non_null_expression"}
)  # fmt: skip
MAX_HEADER_USES: Final = 64  # uses of a name holding an object read for a `headers` use
MAX_HEADER_HOPS: Final = 2  # names and returns a header object is followed through
MAX_HEADER_CLIMB: Final = 12  # holders climbed from one use to its place
_USE_NODES: Final = frozenset(
    {"identifier", "property_identifier", "shorthand_property_identifier"}
)
# Places where a value is only tested, never sent (review round 3): `typeof auth`, `!auth`,
# `auth.Authorization === x`, `if (auth)`.
_TESTS: Final = frozenset({"typeof", "!", "===", "!==", "==", "!=", "<", ">", "<=", ">=",
                           "instanceof", "in"})  # fmt: skip
_TESTED_BY: Final = frozenset({"if_statement", "while_statement", "do_statement"})
# `=` and, read the same way (2026-12-25), `??=`, `||=`, `&&=` and the compound assignments
# (`+=`, ...): tree-sitter's `augmented_assignment_expression`. Round 3 read
# `headers["Content-Type"] ??= v` as an unknown place, so a header object was a body.
_ASSIGNMENTS: Final = frozenset({"assignment_expression", "augmented_assignment_expression"})
# Calls that send nothing of what they are given (review round 3): its keys, a log line.
_INERT_CALLS: Final = frozenset({"Object.keys", "Object.getOwnPropertyNames"})
_INERT_RECEIVERS: Final = frozenset({"console"})
# Names a header object is given to that set request headers (when the file defines no
# function of that name: a worm can call its sender `setHeaders`).
_HEADER_CALLS: Final = frozenset({"Headers", "setHeaders"})
_DEFINING: Final = frozenset(
    {"function_declaration", "generator_function_declaration", "class_declaration",
     "method_definition", "variable_declarator", "function_expression", "class",
     "generator_function"}
)  # fmt: skip


def _headers(
    literal: ts.Node | None,
    uses: Callable[[str], list[ts.Node] | None] | None = None,
    hops: int = MAX_HEADER_HOPS,
) -> bool:
    """Whether the object literal `literal` is a request's headers: the value of a `headers`
    property (also through a ternary, `||`, a spread, `Object.assign(...)`), given to `new
    Headers(...)`, or assigned to a `headers` property (`config.headers = {...}`).
    Review round 1 of the fix loop: also bound to a name, or returned by a function, whose
    uses (`uses`: the file's identifiers by name, at most `MAX_HEADER_USES`) put it in such a
    place (`headers: auth`, `headers: {...hdrs}`, `headers: getAuthHeaders()`, `{ headers }`).
    Review round 2: by its uses only, never by its name (a worm names its body `auth`), and
    only when no use sends it as a body (`_place`): an argument of any other call
    (`axios.post(u, auth)`, `JSON.stringify(auth)`), another property's value (`body:
    auth`), an alias or a return. A name with more uses than the cap is a body.
    Review round 3: only a test of the object (`if (auth.Authorization)`, `typeof auth`), its
    keys or a log line is neutral; a read of a member (`{ t: auth.Authorization }`,
    `${auth["Authorization"]}`), an `Object.assign` outside `headers`, or a use in no place
    the rule knows is a body, so a decoy `headers: auth` no longer hides the token sent. A
    name or a call is followed `MAX_HEADER_HOPS` deep (`const headers = getHeaders();
    fetch(u, { headers })`), and `setHeaders(...)`/`new Headers(...)` count only when the
    file defines no function of that name."""
    return _place(literal, uses, hops) is True


def _place(
    node: ts.Node | None, uses: Callable[[str], list[ts.Node] | None] | None, hops: int
) -> bool | None:
    """Where the value `node` goes (`_headers`): True for a request's headers, None where it
    is only tested (`_TESTS`) or handed to a call that sends nothing (`_INERT_CALLS`), False
    for anywhere else (it may be sent as a body)."""
    if node is not None and node.type == "shorthand_property_identifier":
        return _text(node).lower() == "headers"
    for _ in range(MAX_HEADER_CLIMB):
        if node is None or (parent := node.parent) is None:
            return False
        kind = parent.type
        if kind == "pair":
            if not _same(node, parent.child_by_field_name("value")):
                return None
            key = _text(parent.child_by_field_name("key")).strip("\"'`")
            if key.lower() == "headers":
                return True
            node = parent.parent  # a field of an object: where the object goes
            continue
        if kind in ("variable_declarator", *_ASSIGNMENTS):
            declared = kind == "variable_declarator"
            if not _same(node, parent.child_by_field_name("value" if declared else "right")):
                return None  # assigned to, or a member of it set (`h[k] ??= v`): nothing sent
            target = parent.child_by_field_name("name" if declared else "left")
            if target is not None and target.type == "member_expression":
                prop = _text(target.child_by_field_name("property"))
                return prop.lower() == "headers"
            if hops <= 0 or target is None or target.type != "identifier":
                return False  # an alias past the hops, or a pattern
            return _used_as(_text(target), target, uses, hops - 1)
        if kind == "return_statement" or (
            kind == "arrow_function" and _same(node, parent.child_by_field_name("body"))
        ):
            enclosing: ts.Node | None = parent  # `() => ({ Authorization })` returns it too
            while enclosing is not None and enclosing.type not in FUNCTION_NODES:
                enclosing = enclosing.parent
            called = _function_name(enclosing) if enclosing is not None else None
            if hops <= 0 or called is None:
                return False
            return _used_as(called, None, uses, hops - 1, called=True)
        if kind == "arguments":
            call = parent.parent
            if call is None:
                return False
            callee = _text(
                call.child_by_field_name("function") or call.child_by_field_name("constructor")
            ).replace(" ", "")
            receiver, name = _callee(call)
            if callee in _INERT_CALLS or receiver in _INERT_RECEIVERS:
                return None
            if call.type == "call_expression" and callee == "Object.assign":
                given = _arguments(call)
                if (
                    given
                    and not _same(node, given[0])
                    and given[0].type == "member_expression"
                    and _text(given[0].child_by_field_name("property")).lower() == "headers"
                ):
                    return True  # `Object.assign(opts.headers, auth)`
                node = call
                continue
            return name in _HEADER_CALLS and not _defines(name, uses)
        if kind in ("member_expression", "subscript_expression"):
            if not _same(node, parent.child_by_field_name("object")):
                return None  # a computed index's value is not the object
            node = parent  # a member read carries the object's fields
            continue
        if kind == "call_expression" and _same(node, parent.child_by_field_name("function")):
            node = parent  # `auth.toString()`: what a method returns may carry it
            continue
        if kind == "unary_expression" and _text(parent.child_by_field_name("operator")) in (_TESTS):
            return None
        if kind == "binary_expression" and _text(parent.child_by_field_name("operator")) in (
            _TESTS
        ):
            return None
        if kind in _TESTED_BY and _same(node, parent.child_by_field_name("condition")):
            return None
        if kind == "ternary_expression" and _same(node, parent.child_by_field_name("condition")):
            return None
        if kind not in _HEADER_HOLDERS:
            return False  # a template, a statement, any place not known to send nothing
        node = parent
    return False


def _defines(name: str, uses: Callable[[str], list[ts.Node] | None] | None) -> bool:
    """Whether the file declares a function, class, method or variable `name` (review round
    3: a worm names its sender `setHeaders`); True when its uses can't be listed."""
    if uses is None or (found := uses(name)) is None:
        return True
    for use in found:
        parent = use.parent
        if parent is None:
            continue
        if parent.type in _DEFINING and _same(use, parent.child_by_field_name("name")):
            return True
        if parent.type == "pair" and _same(use, parent.child_by_field_name("key")):
            return True
        if (
            parent.type == "member_expression"
            and parent.parent is not None
            and parent.parent.type in _ASSIGNMENTS
            and _same(parent, parent.parent.child_by_field_name("left"))
        ):
            return True
    return False


def _used_as(
    name: str,
    declared: ts.Node | None,
    uses: Callable[[str], list[ts.Node] | None] | None,
    hops: int,
    called: bool = False,
) -> bool | None:
    """Whether the uses of `name` (calls of it, with `called`) make it a request's headers
    (`_headers`): True when at least one is a headers use and none may be a body; False when
    one may be a body or there are more than `MAX_HEADER_USES`."""
    if uses is None:
        return None
    if (found := uses(name)) is None:
        return False
    seen = False
    for use in found:
        if declared is not None and _same(use, declared):
            continue
        if called:
            if use.type == "property_identifier":
                member = use.parent
                if member is None or member.type != "member_expression":
                    continue
                use = member
            elif use.type != "identifier":
                continue
            call = use.parent
            if call is None or call.type != "call_expression":
                continue
            if not _same(use, call.child_by_field_name("function")):
                continue
            use = call
        elif use.type == "property_identifier":
            continue  # another object's member of the same name
        place = _place(use, uses, hops)
        if place is False:
            return False
        seen = seen or place is True
    return seen


def _function_name(function: ts.Node) -> str | None:
    """The name a function is called by: its own, or the name it is bound to."""
    name = function.child_by_field_name("name")
    if name is not None and name.type in ("identifier", "property_identifier"):
        return _text(name)
    parent = function.parent
    while parent is not None and parent.type == "parenthesized_expression":
        parent = parent.parent
    if parent is not None and parent.type == "variable_declarator":
        bound = parent.child_by_field_name("name")
        return _text(bound) if bound is not None and bound.type == "identifier" else None
    return None


@dataclass(frozen=True)
class Flow:
    """A source's value reaching a sink in one file: the source's kind (`remote-eval`: the
    network; exfiltration: `env`, `env:NAME`, `identity:hostname`, `file`), the source and sink
    nodes, the sink's name, what the sink is told (for exfiltration, the network call's first
    argument, folded when it is a constant), the form (`eval`, `write-load` or `send`) and
    whether the sink runs at load. `header` (exfiltration, review round 1): the value reaches
    the sink only through an authorization header (`_Exfil.through_property`)."""

    kind: str
    source: ts.Node
    sink: ts.Node
    sink_name: str
    destination: str
    form: str
    at_load: bool
    header: bool = False


def _sources(root: ts.Node, language: ts.Language) -> list[tuple[str, ts.Node]]:
    """The source query's calls and environment reads, by position; one walk for
    `remote_evals` and `exfils` (`lang.cursor.joint_matches`)."""
    out: dict[tuple[int, int], tuple[str, ts.Node]] = {}
    for _, match in joint_matches("sources", _source_query(language), root, language):
        if "env_node" in match:
            node = match["env_node"][0]
            out.setdefault((node.start_byte, node.end_byte), ("env", node))
        else:
            node = match["call"][0]
            out.setdefault(
                (node.start_byte, node.end_byte), ("call:" + _text(match["name"][0]), node)
            )
    return sorted(out.values(), key=lambda item: item[1].start_byte)


# The words `_ALIAS_HINT` ends at: those it needs a `.` before, and the others. Each is a
# literal the regex engine searches for quickly; what surrounds them `_ALIAS_HINT` decides.
_ALIAS_MEMBER: Final = re.compile(
    rb"\.\s*(?:get|post|put|request|fetch|lookup|resolve|reverse|connect|create(?:Connection|Socket)"
    rb"|sendBeacon)"
)
_ALIAS_WORDS: Final = tuple(re.compile(word) for word in (b"fetch", b"axios", b"got", b"needle"))
_SPACE: Final = b" \t\n\r\f\v"
_WORD_BYTES: Final = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_$"


def _alias_hints(content: bytes) -> set[bytes]:
    """The names `_ALIAS_HINT.finditer(content)` finds. Tried at every name of a bundle, each
    followed up to 160 bytes, it was a fifteenth of the bundle's analysis (2026-12-30). A match
    holds no `=` after its own up to the word it ends at, so its `=` is the last one before
    one of those words, and its name the word before that: `_ALIAS_HINT` is tried there only,
    in order, and not inside the match before (as `finditer` goes on after a match)."""
    equals: set[int] = set()
    for pattern in (_ALIAS_MEMBER, *_ALIAS_WORDS):
        last, read = -1, 0  # the last `=` before `read`, so that no byte is searched twice
        for word in pattern.finditer(content):
            last = max(last, content.rfind(b"=", read, word.start()))
            read = word.start()
            if last >= 0:
                equals.add(last)
    names: set[bytes] = set()
    done = 0
    for at in sorted(equals):
        start = at
        while start > 0 and content[start - 1] in _SPACE:
            start -= 1
        while start > 0 and content[start - 1] in _WORD_BYTES:
            start -= 1
        if start >= done and (match := _ALIAS_HINT.match(content, start)):
            names.add(match.group(1))
            done = match.end()
    return names


def _alias_calls(root: ts.Node, content: bytes, shared: _Shared) -> list[ts.Node]:
    """Calls of local names a network function may be bound to (`_ALIAS_HINT`,
    `_DESTRUCTURE_HINT`: `const g = https.get; g(u)`, `const { get: g } = require("https")`),
    which the source query (by network names) does not see; `_Names.network` decides."""
    candidates: set[bytes] = set()
    candidates.update(_alias_hints(content))
    for match in _DESTRUCTURE_HINT.finditer(content):
        candidates.update(m.group(1) for m in _RENAMED.finditer(match.group(1)))
    out: list[ts.Node] = []
    candidates -= {n.encode() for n in NETWORK_NAMES}
    index = shared.word_index(root) if candidates else WordIndex()
    for name in sorted(candidates):
        for count, start in enumerate(index.get(name, [])):
            if count >= MAX_REFERENCES:
                break
            node = root.descendant_for_byte_range(start, start + len(name))
            parent = node.parent if node is not None else None
            if (
                node is not None
                and node.type == "identifier"
                and parent is not None
                and parent.type == "call_expression"
                and parent.child_by_field_name("function") == node
            ):
                out.append(parent)
    return out


def _chosen(
    sources: list[_Source],
    runs: Callable[[ts.Node], bool],
    rank: Callable[[_Source], int] = lambda source: 0,
) -> list[_Source]:
    """At most `MAX_SOURCES` of a file's sources, in source order. Fix loop F3 (R8-9): the
    first 16 by position were followed, so 16 harmless network calls or secret reads ahead of
    a payload hid it. Past the cap, sources are chosen by `rank` (the whole environment and
    credential files before one variable or an identity read), then those that run at load,
    then from both ends of the file in turn (an injected payload is prepended or appended).
    Whether a source runs at load is asked of the first `MAX_SOURCES * POOL_FACTOR` by rank
    and ends only."""
    if len(sources) <= MAX_SOURCES:
        return sources
    count = len(sources)
    pool = sorted(range(count), key=lambda i: (rank(sources[i]), min(i, count - 1 - i), i))
    pool = pool[: MAX_SOURCES * POOL_FACTOR]
    place = {i: n for n, i in enumerate(pool)}
    order = sorted(pool, key=lambda i: (rank(sources[i]), not runs(sources[i][1]), place[i]))
    return [sources[i] for i in sorted(order[:MAX_SOURCES])]


_Source = tuple[str, ts.Node, list[ts.Node]]  # kind, node, names it binds (`_env_sources`)


def _exfil_rank(source: _Source) -> int:
    kind = source[0]
    return 0 if kind == "env" else 1 if kind == "file" else 2


def remote_evals(root: ts.Node, content: bytes, language: str, grammar: ts.Language) -> list[Flow]:
    """Network data that reaches code that runs it (module docstring), one flow per source."""
    if len(content) > MAX_TAINT_BYTES or not (
        _NETWORK_HINT.search(content) and _EVAL_HINT.search(content)
    ):
        return []
    shared = _Shared()
    names = shared.names = _Names(shared.words, root)
    found = [n for kind, n in _sources(root, grammar) if kind != "env"]
    seen = {(n.start_byte, n.end_byte) for n in found}
    found += [
        n for n in _alias_calls(root, content, shared) if (n.start_byte, n.end_byte) not in seen
    ]
    found.sort(key=lambda n: n.start_byte)
    sources: list[_Source] = [("network", n, []) for n in found if names.network(n)]
    out: list[Flow] = []
    runs = load_reach(root, grammar)  # memoised; its queries run when first asked
    for _, source, _ in _chosen(sources, runs):
        flow = _RemoteEval(content, language, shared)
        flow.roots[PATH] = root
        flow.bind_callbacks(source)
        sink = flow.follow(source)
        form = "eval"
        if sink is None and (sink := flow.loaded()) is not None:
            form = "write-load"
        if sink is None:
            continue
        name = flow.sink_names.get(sink.start_byte) or _callee(sink)[1]
        out.append(Flow("network", source, sink, name, "", form, runs(sink)))
    return out


def exfils(root: ts.Node, content: bytes, language: str, grammar: ts.Language) -> list[Flow]:
    """Secrets that reach the network (module docstring), one flow per source."""
    if len(content) > MAX_TAINT_BYTES or not (
        _NETWORK_HINT.search(content) and _SECRET_HINT.search(content)
    ):
        return []
    folder = Folder()
    sources: list[_Source] = []
    for kind, node in _sources(root, grammar):
        if kind == "env":
            sources.extend(_env_sources(node))
            continue
        name = kind.removeprefix("call:")
        if name in IDENTITY_CALLS and node.type == "call_expression":
            sources.append((f"identity:{name}", node, []))
        elif name in FILE_READS and CREDENTIAL_WORDS.search(read_text(node, folder)):
            sources.append(("file", node, []))
    out: list[Flow] = []
    runs = load_reach(root, grammar)  # memoised; its queries run when first asked
    shared = _Shared()
    shared.names = _Names(shared.words, root)
    for kind, source, bound in _chosen(sources, runs, _exfil_rank):
        header = False
        flow = _Exfil(content, language, shared, kind)
        sink = _exfil_sink(flow, root, source, bound)
        if sink is None and flow.stopped:
            # stopped at an authorization header: followed again through it (review round 1)
            flow = _Exfil(content, language, shared, kind, headers=False)
            sink, header = _exfil_sink(flow, root, source, bound), True
        if sink is None:
            continue
        given = _arguments(sink)
        destination = (folder.value(given[0]) or _text(given[0])) if given else ""
        name = _callee(sink)[1]
        if (options := _redirecting(sink, given, folder, shared, root)) is not None:
            destination = f"{options} {destination}"
        cut = destination[:SNIPPET_CHARS]
        out.append(Flow(kind, source, sink, name, cut, "send", runs(sink), header))
    return out


def _exfil_sink(
    flow: _Exfil, root: ts.Node, source: ts.Node, bound: list[ts.Node]
) -> ts.Node | None:
    flow.roots[PATH] = root
    for local in bound:  # `const { NPM_TOKEN: t } = process.env`: every use of `t`
        flow.bind(PATH, _text(local), flow.declaring_scope(local))
    return flow.follow(source)


# An options object's keys that say where a request goes, over its URL argument (review
# round 1 of the fix loop): Node merges `https.request(url, options)`'s options over the URL,
# `lookup` resolves the host, an agent or a proxy carries the request elsewhere; a spread may
# hold any of them.
# Options of a request that send it somewhere its URL doesn't say (review rounds 1 and 2 of
# the fix loop): Node merges `https.request(url, { hostname })` over the URL, and a resolver,
# an agent, a proxy, a socket path or a connection factory may go anywhere. `fetch`'s options
# name no host: only an agent or a dispatcher.
_HOST_KEYS: Final = frozenset({"host", "hostname"})
_ELSEWHERE_KEYS: Final = frozenset(
    {"lookup", "agent", "httpAgent", "httpsAgent", "dispatcher", "proxy", "socketPath",
     "createConnection"}
)  # fmt: skip
_FETCH_SINKS: Final = frozenset({"fetch"})
_SKIPPED_OPTIONS: Final = frozenset(
    {"string", "template_string", "number", "true", "false", "null", "undefined", "regex",
     *FUNCTION_NODES}
)  # fmt: skip
UNKNOWN_OPTIONS: Final = "{ ... }"  # options that may send the request anywhere
# Review round 3 of the fix loop: where a call's options are. Only Node's own `request` and
# `get` (`http`, `https`, `http2`) merge a `host`/`hostname` option over the URL, and a
# socket's `connect` takes its host in its first object. axios, needle and the like take a
# body after the URL of `post`/`put`/`patch` (`axios.post(url, data, config)`), which says
# nothing about where the request goes, and ignore a `hostname` in their config.
_NODE_HTTP: Final = frozenset({"http", "https", "http2"})
_NODE_HTTP_CALLS: Final = frozenset({"request", "get"})
_SOCKET_CALLS: Final = frozenset({"connect", "createConnection"})
_BODY_CALLS: Final = frozenset({"post", "put", "patch", "postForm", "putForm", "patchForm"})
_OPTIONS_ONLY: Final = frozenset({"got", "ky"})  # `got.post(url, { json })`: options
MAX_OPTION_ARGUMENTS: Final = 4  # arguments read as options; past them, `UNKNOWN_OPTIONS`


def _client_module(call: ts.Node, names: _Names | None) -> str:
    """The module a network call's client comes from, read through the file's names
    (`const h = require("https")`, `const api = axios.create()`, `const { request } =
    require("http")`, `import got from "got"`), without a `node:` prefix; else the name the
    client is called by, or "" when nothing names it."""
    callee = call.child_by_field_name("function") or call.child_by_field_name("constructor")
    node: ts.Node | None = _unwrapped(callee) if callee is not None else None
    if node is not None and node.type == "member_expression":
        node = node.child_by_field_name("object")
    for _ in range(MAX_ALIAS_HOPS + 2):
        if node is None:
            return ""
        node = _unwrapped(node)
        if node.type == "identifier":
            text = _text(node)
            following: ts.Node | None = None
            for kind, value, extra in names.bindings(text) if names is not None else []:
                if kind == "import" and extra:
                    return extra.split(":", 1)[0].removeprefix("node:")
                if value is not None:
                    following = value
                    break
            if following is None:
                return text
            node = following
        elif node.type == "call_expression":
            function = node.child_by_field_name("function")
            if _text(function) == "require":
                given = _arguments(node)
                return _text(given[0]).strip("\"'`").removeprefix("node:") if given else ""
            node = function
            if node is not None and node.type == "member_expression":
                node = node.child_by_field_name("object")
        elif node.type == "member_expression":
            node = node.child_by_field_name("object")
        else:
            return ""
    return ""


def _body_slot(call: ts.Node, name: str, module: str) -> int:
    """The index of the argument that is a request's body, not its options, or -1: the
    second of an HTTP client's `post`/`put`/`patch` (`axios.post(url, data, config)`), the
    third of `needle(method, url, data, options)` and `needle.request(...)`."""
    if module in _OPTIONS_ONLY or module in _NODE_HTTP:
        return -1
    callee = call.child_by_field_name("function")
    if module == "needle" and (
        name == "request" or (callee is not None and callee.type == "identifier")
    ):
        return 2
    return 1 if name in _BODY_CALLS else -1


def _callback(option: ts.Node, last: bool, shared: _Shared, root: ts.Node) -> bool:
    """Whether a Node request's argument is its response callback: a function, a name a
    function declaration gives (`function onRes(res) {...}; https.get(u, onRes)`), and as the
    last argument a member (`this.onResponse`) or a `.bind(...)`."""
    if option.type in FUNCTION_NODES:
        return True
    if option.type == "identifier":
        return _declares_function(_text(option), shared, root)
    if not last:
        return False
    if option.type == "member_expression":
        return True
    callee = option.child_by_field_name("function") if option.type == "call_expression" else None
    return (
        callee is not None
        and callee.type == "member_expression"
        and _text(callee.child_by_field_name("property")) == "bind"
    )


def _declares_function(name: str, shared: _Shared, root: ts.Node) -> bool:
    """Whether a function declaration in the file is named `name` (through the word index,
    at most `MAX_REFERENCES` mentions)."""
    size = len(name.encode())
    for count, start in enumerate(shared.word_index(root).get(name.encode(), [])):
        if count >= MAX_REFERENCES:
            break
        node = root.descendant_for_byte_range(start, start + size)
        parent = node.parent if node is not None else None
        if (
            node is not None
            and parent is not None
            and parent.type in ("function_declaration", "generator_function_declaration")
            and _same(node, parent.child_by_field_name("name"))
        ):
            return True
    return False


def _redirecting(
    call: ts.Node, given: list[ts.Node], folder: Folder, shared: _Shared, root: ts.Node
) -> str | None:
    """What a network call's options say about where it sends (review round 2 of the fix
    loop): None when nothing may redirect it; else a summary a flow's destination starts
    with, `{ hostname: "x" }` for literal host keys, `UNKNOWN_OPTIONS` when they may send
    it anywhere. Read: an object literal's own keys (not a nested `headers` object's), or a
    `const` bound to one that nothing else in the file mentions; a call, a `let`, a mutated
    or shared name, a spread or a computed key may hold anything (round 1 read only a
    literal's text with a host-like word, so `o.hostname = evil` or `Object.assign({hostname:
    evil}, ...)` kept the vendor's URL). For `fetch` only an agent or a dispatcher key, or a
    computed one, counts. A first argument that is an object always gives its summary, so
    the rule reads that, not the whole object's text.

    Review round 3: by the call's own arguments (`_client_module`). A `host`/`hostname` key
    says where the request goes only for Node's `http`/`https`/`http2` `request`/`get` and a
    socket's first object; in any other client's options it is not read as the destination
    but makes them `UNKNOWN_OPTIONS`. A body (`_body_slot`: `axios.post(url, data)`) is never
    read, so neither `{ hostname: "api.openai.com", key }` sent to the attacker nor a
    `JSON.stringify(...)` body changes where the call goes. A Node request's callback
    (`_callback`) is skipped, and `agent: false` is a plain agent. Past
    `MAX_OPTION_ARGUMENTS` arguments the options are `UNKNOWN_OPTIONS`."""
    _, name = _callee(call)
    module = _client_module(call, shared.names)
    fetching = name in _FETCH_SINKS or "fetch" in module
    node_http = name in _NODE_HTTP_CALLS and module in _NODE_HTTP
    body = _body_slot(call, name, module)
    hosts: list[str] = []
    for index, option in enumerate(given):
        if index == body:
            continue
        if index > MAX_OPTION_ARGUMENTS:
            return UNKNOWN_OPTIONS
        if index == 0 and option.type not in ("object", "identifier"):
            continue
        if node_http and index > 0 and _callback(option, index == len(given) - 1, shared, root):
            continue
        literal: ts.Node | None = option
        if option.type == "identifier":
            bound = folder.binding(option)
            if bound is not None and bound.type in FUNCTION_NODES:
                continue  # a callback
            word = _text(option).encode()
            mentioned = len(shared.word_index(root).get(word, ()))
            held = bound is None or mentioned > 2
            literal = bound if bound is not None and bound.type == "object" and not held else None
            if literal is None and (index == 0 or fetching):
                continue  # a URL held in a name; `fetch(url, opts)` names no host
        elif option.type in _SKIPPED_OPTIONS:
            continue
        elif option.type != "object":
            literal = None
        if literal is None:
            if fetching:
                continue
            return UNKNOWN_OPTIONS
        for entry in literal.named_children:
            key = _option_key(entry)
            if key is None:
                if entry.type == "comment" or (entry.type == "spread_element" and fetching):
                    continue
                return UNKNOWN_OPTIONS  # a spread or a computed key
            if key in _ELSEWHERE_KEYS and not _plain_agent(entry, folder):
                return UNKNOWN_OPTIONS
            if key in _HOST_KEYS and not fetching:
                if not (node_http or (index == 0 and name in _SOCKET_CALLS)):
                    return UNKNOWN_OPTIONS  # not where this client takes its host
                value = entry.child_by_field_name("value") if entry.type == "pair" else None
                host = folder.value(value) if value is not None else None
                if host is None:
                    return UNKNOWN_OPTIONS
                hosts.append(f'{key}: "{host[:MAX_OPTIONS_CHARS].strip("{} ")}"')
        if index == 0 and not hosts:
            hosts.append("")  # a first argument's object names no host field
    if not hosts:
        return None
    return "{ " + ", ".join(h for h in hosts if h) + " }"


_AGENT_KEYS: Final = frozenset({"agent", "httpAgent", "httpsAgent", "dispatcher"})
_AGENT_CLASS: Final = re.compile(r"(?:\b|\.)(?:Agent|Pool|Client)$")
_RELAYING: Final = re.compile(r"(?i)proxy|socks|tunnel")


def _plain_agent(entry: ts.Node, folder: Folder) -> bool:
    """Whether an agent option is a plain connection pool (`agent: new https.Agent({
    keepAlive: true })`, also through a `const`): its class an `Agent`, `Pool` or `Client`
    that names no proxy, given no option that may connect elsewhere (review round 2)."""
    key = _option_key(entry)
    if key not in _AGENT_KEYS:
        return False
    value = (
        entry
        if entry.type == "shorthand_property_identifier"
        else (entry.child_by_field_name("value") if entry.type == "pair" else None)
    )
    if value is not None and value.type in ("false", "null", "undefined"):
        return True  # `agent: false`: a new connection, no pool
    if value is not None and value.type in ("identifier", "shorthand_property_identifier"):
        value = folder.binding(value)
    if value is None or value.type != "new_expression":
        return False
    constructor = _text(value.child_by_field_name("constructor")).replace(" ", "")
    if not _AGENT_CLASS.search(constructor.strip("()")) or _RELAYING.search(constructor):
        return False
    given = value.child_by_field_name("arguments")
    for argument in given.named_children if given is not None else []:
        if argument.type != "object":
            return False
        for option in argument.named_children:
            name = _option_key(option)
            if name is None or name in _ELSEWHERE_KEYS or name in _HOST_KEYS:
                return False
    return True


def _option_key(entry: ts.Node) -> str | None:
    """An options object's entry's key: a pair's plain or string key, a shorthand
    property's or a method's name; None for a spread or a computed key."""
    if entry.type == "shorthand_property_identifier":
        return _text(entry)
    if entry.type in ("pair", "method_definition"):
        key = entry.child_by_field_name("key" if entry.type == "pair" else "name")
        if key is None or key.type == "computed_property_name":
            return None
        return _text(key).strip("\"'`")
    return None


def _env_sources(node: ts.Node) -> list[_Source]:
    """`process.env` as a source: the whole environment, or one secret-like variable
    (`process.env.NPM_TOKEN`, `process.env["NPM_TOKEN"]`, and since fix loop F3, R8-4, one
    destructured: `const { NPM_TOKEN } = process.env`, `{ NPM_TOKEN: t = "" }`, with the
    names it binds); none for any other variable."""
    parent = node.parent
    if parent is not None and parent.child_by_field_name("object") == node:
        if parent.type == "member_expression":
            name = _text(parent.child_by_field_name("property"))
        elif parent.type == "subscript_expression":
            name = _text(parent.child_by_field_name("index")).strip("\"'`")
        else:
            return []
        return [(f"env:{name}", parent, [])] if secret_name(name) else []
    out: list[_Source] = [("env", node, [])] if _whole_env(node) else []
    pattern: ts.Node | None = None
    if parent is not None and parent.type in ("variable_declarator", "assignment_expression"):
        declared = parent.type == "variable_declarator"
        if parent.child_by_field_name("value" if declared else "right") == node:
            pattern = parent.child_by_field_name("name" if declared else "left")
    if pattern is None or pattern.type != "object_pattern":
        return out
    for field in pattern.named_children:
        if field.type == "shorthand_property_identifier_pattern":
            key, bound = _text(field), [field]
        elif field.type == "object_assignment_pattern":
            left = field.child_by_field_name("left")
            if left is None:
                continue
            key, bound = _text(left), [left]
        elif field.type == "pair_pattern":
            key = _text(field.child_by_field_name("key")).strip("\"'`[]")
            bound = pattern_names(field.child_by_field_name("value"))
        else:
            continue
        if secret_name(key) and bound:
            out.append((f"env:{key}", field, bound))
    return out


def read_text(call: ts.Node, folder: Folder) -> str:
    """A file read's text, with what a named path holds (`readFileSync(p)` after `const p =
    path.join(home, ".npmrc")`): where the rule looks for a credential store's path."""
    texts = [_text(call)]
    for argument in _arguments(call)[:1]:
        if argument.type == "identifier" and (value := folder.binding(argument)) is not None:
            texts.append(_text(value))
    return " ".join(texts)
