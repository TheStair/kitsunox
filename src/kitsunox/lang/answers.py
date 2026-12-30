"""A script that asks an outside server where to send its visitor, and sends them there
(`static.html-redirector` v8, decision 0049).

`z123-gate@1.0.4` is a page script with no address in it to look at: when a page loads it, it
requests `https://hk.z123.space/scan?...` and sets `location.href` to a URL from the answer.
`server_chosen` finds that behaviour in one small script, in three steps, each followed through
the file's values (`_Trace`, on `lang.taint`'s follower):

1. a literal URL of an outside host (`outside`) reaches a request as its address
   (`fetch(url)`, `xhr.open("GET", url)`, `$.ajax({url})`, `axios.get(url)`, `sendBeacon`);
2. what a request answers (`xhr.responseText`, the value of `fetch(...)`, the parameters of its
   callbacks) reaches a navigation as its destination (`location = x`, `location.href = x`,
   `location.replace(x)`, `location.assign(x)`, `window.open(x)`, a `<meta>` refresh written into
   the page). Not when the address starts on the page's own site or a written one (`_fixed_site`:
   `"/" + v.latest`, `"#" + id`, `location.pathname + ...`, `"https://host/?code=" + code`): then
   the answer only completes it;
3. that navigation runs by itself when the script does (`_Automatic`): top-level code, what it
   calls, timers and request callbacks, but not what only a visitor's action starts
   (`USER_EVENTS`: a click, a submitted form). A checkout button that asks its server for the
   payment page is the ordinary form of steps 1 and 2. A click anywhere on the page
   (`document.addEventListener("click", go)`) is not such an action: pop-under scripts wait for it.

Unlike `lang.taint`'s own flows (large bundles, at most four bindings), a value is followed any
number of bindings, through any call the file doesn't define, and through callbacks: a function
given to a function of the file gets what that one calls it with (`request(url, function (data)
{...})`), and what it returns goes back (`request(function () { return url; })`). So it may
follow a value too far, never less for the length of the way. It is for the small files the
rule reads (`MAX_BYTES`). `_Held` knows the names that only stand for a string, for `fetch` or for
the page's location. Not followed: `WebSocket` and `EventSource` messages, JSONP, a destination put
into a link that the script then clicks or into an `<iframe>`, a value kept in storage, a URL joined
from an array. Nothing runs: tree-sitter parses the file.
"""

from __future__ import annotations

import base64
import binascii
import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Final

import tree_sitter as ts

from kitsunox.lang.at_load import MAX_DEPTH, _outer, _Reach
from kitsunox.lang.cursor import parsed
from kitsunox.lang.flow import (
    _CONTAINER_METHODS,
    MAX_STEPS,
    Write,
    _argument,
    _Flow,
)
from kitsunox.lang.fold import FUNCTION_NODES
from kitsunox.lang.javascript import _function_name, _language, _parser
from kitsunox.lang.scopes import declarations, pattern_names
from kitsunox.lang.taint import (
    MIN_FUNCTION_NAME,
    PATH,
    _arguments,
    _callee,
    _Shared,
    _Taint,
    _text,
)

MAX_BYTES: Final = 64 * 1024
MAX_SEEDS: Final = 64  # literals, and answers, followed in one file
# Levels of nesting read: each step up the tree walks down from its root, so a value deep in a
# chain of 20,000 parentheses took minutes. Of 1,172 ordinary scripts with a request the
# deepest has 75 levels.
MAX_NESTING: Final = 200
# A cheap test before parsing: a request.
REQUESTS: Final = re.compile(
    r"(?<![\w$.])fetch\b|\bwindow\s*\.\s*fetch\b|\bXMLHttpRequest\b|\baxios\b|\bsendBeacon\b"
    r"|(?:\$|\bjQuery)\s*\.\s*(?:ajax|get|post|getJSON)\s*\("
)
_CLIENTS: Final = frozenset({"$", "jQuery", "axios"})
_CLIENT_CALLS: Final = frozenset({"ajax", "get", "post", "getJSON", "request", "put"})
_ANSWERS: Final = frozenset({"responseText", "response", "responseJSON"})
_ANSWER_CALLBACKS: Final = frozenset({"success", "complete", "done"})
_METHOD: Final = re.compile(r"[\"'`](?:get|post|put|head|patch|delete)[\"'`]", re.IGNORECASE)
# `location`, `win.location.href`, `top["location"]`; an object's own `location` (`event.location
# = data.place`) only when the object is a window or a document.
_LOCATION: Final = re.compile(
    r"(?P<of>(?:[\w$]+\.)*)location(?P<href>\.href|\[[\"'`]href[\"'`]\])?"
)
_WINDOWS: Final = frozenset(
    {"window", "document", "self", "top", "parent", "globalThis", "win", "doc"}
)
_FETCH: Final = re.compile(r"(?:(?:window|self|globalThis)(?:\.|\[[\"'`]))?fetch(?:[\"'`]\])?")
# A `<meta>` refresh as text (`<meta http-equiv="refresh" content="0;url=...">`), or its content.
_REFRESH: Final = re.compile(
    r"http-equiv\s*=\s*[\\\"'`]*refresh|\b\d+\s*;\s*url\s*=", re.IGNORECASE
)
# Calls that write markup into the page, and which argument it is.
_WRITES: Final = {"write": 0, "writeln": 0, "insertAdjacentHTML": 1, "setAttribute": 1}
_MARKUP: Final = frozenset({"innerHTML", "outerHTML", "content"})
MAX_EVENT_ARGUMENTS: Final = 6  # arguments read before a listener's function
MAX_LEAVES: Final = 12  # parts read of a template or a `+`
# How an address starts whose site the answer doesn't choose (`_fixed_site`): a path on the page's
# own site (`//host` is another), or a whole host (`https://host/...?code=`: a destination written
# in the file, which `static.html-redirector`'s own shapes read).
_OWN_PATH: Final = re.compile(
    r"/(?![/\\])|\.{1,2}/|[#?]|[\w.-]+[/?#]|(?:https?:)?//[\w.:-]+[/?#]", re.IGNORECASE
)
_OWN_LOCATION: Final = re.compile(
    r"(?:(?:window|document|self|top|parent|globalThis)\.)?location"
    r"(?:\.(?:href|origin|pathname|host|hostname))?(?![\w$])(?!\.(?:protocol|hash|search))"
)
_SCHEME: Final = re.compile(r"\s*(?:https?:)?//", re.IGNORECASE)
# Properties every element or value has: `a.href = url` doesn't make `location.href` the URL.
_COMMON_PROPERTIES: Final = frozenset(
    {"href", "src", "value", "innerHTML", "outerHTML", "innerText", "textContent", "title",
     "className", "id", "length", "name", "type", "style"}
)  # fmt: skip
# What a visitor does on purpose. Any other event (`load`, `readystatechange`, `message`, also
# `scroll` or `mousemove`) starts code by itself.
USER_EVENTS: Final = frozenset(
    {"click", "dblclick", "auxclick", "contextmenu", "tap", "touchstart", "touchend", "mousedown",
     "mouseup", "pointerdown", "pointerup", "submit", "change", "input", "keydown", "keyup",
     "keypress", "select", "drop", "paste"}
)  # fmt: skip
# Those of `USER_EVENTS` any visitor sets off without choosing anything when the listener is on
# the whole page (`_PAGE`).
_ANYWHERE: Final = USER_EVENTS - {"submit", "change", "input", "select", "drop", "paste"}
_PAGE: Final = re.compile(
    r"(?:(?:\$|jQuery)\(\s*)?(?:(?:(?:window|win|self|top|parent)\.)?(?:document|doc)"
    r"(?:\.(?:body|documentElement))?|window|win|self|top|parent|globalThis|[\"'](?:body|html)[\"'])?"
    r"\s*\)?"
)
# A handler on the whole page that looks at what was clicked or pressed chooses for itself.
_DELEGATED: Final = re.compile(
    r"\b(?:target|srcElement|currentTarget|composedPath|closest|matches|keyCode|which)\b"
    r"|\.(?:key|code)\b"
)
# What a widget calls when its visitor has decided (`paypal.Buttons({ onApprove })`).
_USER_DECISIONS: Final = frozenset(
    {"approve", "approved", "confirm", "accept", "authorize", "checkout", "pay", "payment",
     "cancel", "press", "tap", "choose", "choice", "login", "signin", "buy", "purchase"}
)  # fmt: skip
_LISTENS: Final = frozenset({"addEventListener", "attachEvent", "on", "one", "once", "bind",
                             "delegate", "live"})  # fmt: skip


@dataclass(frozen=True)
class ServerChosen:
    """The steps found: the outside host, and the byte spans of the literal that names it, of
    the request it is given to and of the first navigation the answer reaches."""

    host: str
    literal: tuple[int, int]
    request: tuple[int, int]
    navigation: tuple[int, int]


def server_chosen(
    content: bytes,
    language: str,
    outside: Callable[[str], str | None],
    *,
    library: bool = False,
) -> ServerChosen | None:
    """The first navigation in the file that an answer reaches and that runs by itself, in a
    script that sends a request to an outside host (module docstring).
    `outside`: the host of an outside URL a string starts with, else None. `library`: the script
    exports something, so names of one or two letters start nothing (`_Automatic`). None also for a
    file too large, nested too deeply, or that can't be followed to the end."""
    if len(content) > MAX_BYTES or not REQUESTS.search(content.decode("utf-8", "replace")):
        return None
    parser, _ = _parser(language)
    root = parsed(parser, content).root_node
    nodes = _nodes(root)
    if nodes is None:
        return None
    held = _Held(nodes)
    answers = [n for n in nodes if _is_answer(n, held)][:MAX_SEEDS]
    if not answers:
        return None
    shared = _Shared()
    runs = _Automatic(root, _language(language)[0], held, library).runs
    going = _Trace(content, language, root, shared, held, None, runs)
    for node in answers:
        going.seed(node)
    if (navigation := going.reached()) is None:
        return None
    asking = _Trace(content, language, root, shared, held, _requests, lambda _: True)
    seeds = 0
    for node in nodes:
        if (host := _host(node, outside, held)) is None:
            continue
        # one at a time: the host named is the one that reaches the request
        asking.seed(node)
        if (request := asking.reached()) is not None:
            return ServerChosen(host, _span_of(node), _span(request), _span(navigation))
        if (seeds := seeds + 1) >= MAX_SEEDS:
            break
    return None


def _names_open(node: ts.Node) -> bool:
    if node.type not in ("identifier", "shorthand_property_identifier_pattern"):
        return False
    if _text(node) != "open":
        return False
    parent = node.parent
    return parent is None or parent.type != "call_expression"


class _Held:
    """What the names of one file stand for, by its declarations and assignments: a string
    (`const EVENT = "click"`; `strings`, of a name given one value only), `fetch` (`requests`) or
    the page's location (`locations`)."""

    def __init__(self, nodes: list[ts.Node]) -> None:
        self.strings: dict[str, str] = {}
        self.requests: set[str] = set()
        self.locations: set[str] = set()
        self.functions: dict[str, list[ts.Node]] = {}
        # `open` is the file's own name (`import open from "open"`), not the browser's function
        self.own_open = any(_names_open(node) for node in nodes)
        given: dict[str, int] = {}
        for node in nodes:
            if node.type in FUNCTION_NODES:
                if (own := _function_name(node)) is not None:
                    self.functions.setdefault(own, []).append(node)
                continue
            if node.type == "variable_declarator":
                name, value = node.child_by_field_name("name"), node.child_by_field_name("value")
            elif node.type == "assignment_expression":
                name, value = node.child_by_field_name("left"), node.child_by_field_name("right")
            else:
                continue
            if name is None or value is None or name.type != "identifier":
                continue
            text = _text(name)
            given[text] = given.get(text, 0) + 1
            if value.type in ("string", "template_string") and value.named_child_count <= 1:
                self.strings[text] = _text(value)[1:-1]
            elif value.type in ("identifier", "member_expression", "subscript_expression"):
                held = re.sub(r"\s+", "", _text(value))
                if _FETCH.fullmatch(held):
                    self.requests.add(text)
                elif _location(held) and not held.endswith(("href", "]")):
                    self.locations.add(text)
        self.strings = {
            name: text
            for name, text in self.strings.items()
            if given[name] == 1 and "${" not in text
        }

    def string(self, node: ts.Node | None) -> str | None:
        """The text of a string, or of a name that stands for one."""
        if node is None:
            return None
        if node.type == "string":
            return _text(node)[1:-1]
        if node.type == "template_string":
            return _text(node)[1:-1] if "${" not in _text(node) else None
        return self.strings.get(_text(node)) if node.type == "identifier" else None

    def leaves(self, whole: ts.Node) -> list[str | ts.Node]:
        """The first `MAX_LEAVES` parts of a template or a `+` in order: the text of a string or
        of a name that stands for one, else the part itself."""
        out: list[str | ts.Node] = []
        stack = [whole]
        while stack and len(out) < MAX_LEAVES:
            node = stack.pop()
            if (text := self.string(node)) is not None:
                out.append(text)
            elif (
                node.type == "binary_expression"
                and _text(node.child_by_field_name("operator")) == "+"
            ):
                stack.extend(c for c in reversed(node.named_children) if c.type != "comment")
            elif node.type in ("parenthesized_expression", "template_substitution"):
                stack.extend(node.named_children[:1])
            elif node.type == "template_string":
                stack.extend(reversed(node.named_children))
            elif node.type in ("string_fragment", "escape_sequence"):
                out.append(_text(node))
            else:
                out.append(node)
        return out


def _fixed_site(whole: ts.Node, held: _Held) -> bool:
    """Whether an address starts on the page's own site (a path, a `#` or `?`, or a part of the
    page's own location) or names another whole. A path the answer completes to `//host`
    (`"/" + d.x`) is missed."""
    start = ""
    for part in held.leaves(whole):
        if isinstance(part, str):
            start += part
            continue
        text = re.sub(r"\s+", "", _text(part))
        if text.removeprefix("window.") == "location.protocol":
            start += "https:"
            continue
        if _OWN_LOCATION.match(text) and (not start.strip() or _SCHEME.fullmatch(start)):
            return True
        break
    return _OWN_PATH.match(start.strip()) is not None


def _span(node: ts.Node) -> tuple[int, int]:
    """A call's or an assignment's span up to its arguments or its value's start."""
    cut = node.child_by_field_name("arguments") or node.child_by_field_name("right")
    return node.start_byte, cut.start_byte + 1 if cut is not None else node.end_byte


def _nodes(root: ts.Node) -> list[ts.Node] | None:
    """The file's named nodes in source order, or None when it nests past `MAX_NESTING`."""
    out: list[ts.Node] = []
    stack = [(root, 0)]
    while stack:
        node, depth = stack.pop()
        if depth > MAX_NESTING:
            return None
        out.append(node)
        stack.extend((child, depth + 1) for child in reversed(node.named_children))
    return out


def _literal(node: ts.Node) -> bool:
    return node.type in ("string", "template_string")


def _literal_host(node: ts.Node, outside: Callable[[str], str | None]) -> str | None:
    """The outside host of a URL a string literal starts with, also in base64 (`atob("...")`)."""
    if not _literal(node):
        return None
    text = _text(node)[1:-1]
    if (host := outside(text)) is not None:
        return host
    call = node.parent.parent if node.parent is not None else None
    if call is None or call.type != "call_expression" or _callee(call)[1] != "atob":
        return None
    try:
        return outside(base64.b64decode(text + "==").decode("latin-1"))
    except binascii.Error, ValueError:
        return None


def _host(node: ts.Node, outside: Callable[[str], str | None], held: _Held) -> str | None:
    """The outside host of the URL a string, a template or a whole `+` starts with."""
    if (host := _literal_host(node, outside)) is not None:
        return host
    if node.type == "binary_expression":
        parent = node.parent
        if parent is not None and parent.type == "binary_expression":
            return None
    elif node.type != "template_string":
        return None
    start = ""
    for part in held.leaves(node):
        if not isinstance(part, str):
            break
        if outside(start + part) is not None and start == "":
            return None  # its first string is a seed itself
        start += part
    return outside(start)


def _is_request(call: ts.Node, held: _Held) -> bool:
    receiver, name = _callee(call)
    if not receiver and (name in held.requests or _FETCH.fullmatch(name)):
        return True
    if name == "fetch":
        return receiver in ("", "window", "self", "globalThis")
    if name in ("axios", "sendBeacon"):
        return True
    return receiver in _CLIENTS and name in _CLIENT_CALLS


def _is_answer(node: ts.Node, held: _Held) -> bool:
    if node.type == "member_expression":
        return _text(node.child_by_field_name("property")) in _ANSWERS
    return node.type == "call_expression" and _is_request(node, held)


def _requests(call: ts.Node, index: int, held: _Held) -> bool:
    """Whether a call sends a request to the address given at `index` (or in an options object
    there)."""
    _, name = _callee(call)
    if name == "open":
        return index == 1 and _METHOD.fullmatch(_text(_argument(call, 0))) is not None
    return index == 0 and _is_request(call, held)


def _navigates(call: ts.Node, index: int, held: _Held) -> bool:
    receiver, name = _callee(call)
    if name in ("replace", "assign"):
        return index == 0 and (receiver in held.locations or _location(receiver) is not None)
    if name == "navigate":
        return index == 0 and receiver.rsplit(".", 1)[-1] == "navigation"
    if name in _WRITES:
        return index == _WRITES[name] and _REFRESH.search(_text(_argument(call, index))) is not None
    if name != "open" or index != 0:
        return False
    if not receiver:
        return not held.own_open
    return receiver.rsplit(".", 1)[-1] in _WINDOWS - {"document", "doc"}


def _location(text: str) -> bool | None:
    """Whether `text` is the page's location: True for certain, False for an unknown object's
    `location`, None when it isn't one."""
    found = _LOCATION.fullmatch(re.sub(r"\s+", "", text))
    if found is None:
        return None
    owner = found.group("of").rstrip(".").rsplit(".", 1)[-1]
    return bool(found.group("href")) or owner in _WINDOWS or not owner


class _Trace(_Taint):
    """`_Taint` for one small file, with no limit on bindings and through callbacks (module
    docstring): from its seeds to the calls `sink` takes (None: to where the page goes, a call
    or an assignment); only those `wanted` takes."""

    def __init__(
        self,
        content: bytes,
        language: str,
        root: ts.Node,
        shared: _Shared,
        held: _Held,
        sink: Callable[[ts.Node, int, _Held], bool] | None,
        wanted: Callable[[ts.Node], bool],
    ) -> None:
        super().__init__(content, language, shared)
        self.roots[PATH] = root
        self.held = held
        self.own: dict[tuple[int, int], bool] = {}  # `_fixed_site` of each template and `+`
        self.going = sink is None
        self.sink = sink or _navigates
        self.wanted = wanted
        self.found: list[ts.Node] = []

    def seed(self, node: ts.Node) -> None:
        self.push(PATH, node)
        if node.type == "call_expression":
            self.bind_callbacks(node)

    def reached(self) -> ts.Node | None:
        """The first sink in the file that the values pushed so far reach, or None."""
        steps = 0
        while self.work and not self.gave_up and steps < MAX_STEPS:
            steps += 1
            path, node, self.entry = self.work.pop()
            _Flow.climb(self, path, node)
        return min(self.found, key=lambda n: n.start_byte, default=None)

    def reach(self, node: ts.Node) -> None:
        if self.wanted(node):
            self.found.append(node)

    def push(self, path: str, node: ts.Node) -> None:
        _Flow.push(self, path, node)

    def climb(self, path: str, node: ts.Node) -> Write | None:
        return _Flow.climb(self, path, node)

    def defined(self, name: str) -> bool:
        self.functions = self.shared.functions
        found = _Flow.defined(self, name)
        self.shared.functions = self.functions
        return found

    def bind_function(self, name: str) -> None:
        _Flow.bind_function(self, name)

    def bind_property(self, name: str) -> None:
        if name not in _COMMON_PROPERTIES:
            _Flow.bind_property(self, name)

    def bind(self, path: str, name: str, scope: ts.Node | None) -> None:
        """The uses of `name` that `scope` declares: not an inner function's own variable of
        that name (a minifier uses the same few names in every function)."""
        scope = scope if scope is not None else self.root(path)
        key = (name, path, scope.start_byte, scope.end_byte, None)
        if key in self.bound:
            return
        self.bound.add(key)
        for ref in self.references(path, name, scope):
            if ref.type not in ("identifier", "shorthand_property_identifier"):
                continue
            owner = self.declaring_scope(ref) or self.root(path)
            inner = owner.start_byte > scope.start_byte or owner.end_byte < scope.end_byte
            if not inner and not _target(ref):
                self.push(path, ref)

    def joined(self, whole: ts.Node) -> bool:
        if not self.going:
            return True
        key = _span_of(whole)
        if key not in self.own:
            self.own[key] = _fixed_site(whole, self.held)
        return not self.own[key]

    def assign(self, path: str, left: ts.Node | None) -> None:
        if left is not None and self.going and self.is_page_location(left):
            if left.parent is not None:
                self.reach(left.parent)
            return
        super().assign(path, left)

    def is_page_location(self, left: ts.Node) -> bool:
        if left.type == "member_expression":
            name = _text(left.child_by_field_name("property"))
            if name == "href" and _text(left.child_by_field_name("object")) in self.held.locations:
                return True
            if name in _MARKUP and left.parent is not None:
                written = _text(left.parent.child_by_field_name("right"))
                return _REFRESH.search(written) is not None
        certain = _location(_text(left))
        if certain is None:
            return False
        if left.type != "identifier":
            return certain
        if self.shared.declared is None:
            self.shared.declared = declarations(self.root(PATH), _language(self.files[PATH][1])[0])
        return not any("location" in names for names in self.shared.declared.values())

    def bind_callbacks(self, call: ts.Node) -> None:
        """The functions a request, or a method of its value, is given: their parameters hold
        the answer, inline, by name, or in an options object (`{ success: function (d) {} }`)."""
        for argument in _arguments(call):
            self.bind_answered(argument)
            if argument.type != "object":
                continue
            for pair in argument.named_children:
                if pair.type == "pair" and _key(pair) in _ANSWER_CALLBACKS:
                    self.bind_answered(pair.child_by_field_name("value"))
                elif pair.type == "method_definition" and _key(pair, "name") in _ANSWER_CALLBACKS:
                    self.bind_answered(pair)

    def bind_answered(self, function: ts.Node | None, index: int | None = None) -> None:
        """A function gets the value as its parameter at `index` (None: as any of them)."""
        if function is None:
            return
        if function.type in FUNCTION_NODES:
            for i in range(len(_parameters(function))) if index is None else (index,):
                self.bind_given(function, i)
        elif function.type in ("identifier", "member_expression"):
            name = _text(function).rsplit(".", 1)[-1]
            if self.defined(name):
                self.bind_parameter(name, 0 if index is None else index)

    def bind_parameter(self, name: str, index: int) -> None:
        if self.defined(name):
            for _, function in (self.functions or {}).get(name, []):
                self.bind_given(function, index)

    def bind_given(self, function: ts.Node, index: int) -> None:
        parameters = _parameters(function)
        if 0 <= index < len(parameters):
            self.bind_pattern(PATH, parameters[index], function)

    def called(self, path: str, call: ts.Node) -> None:
        function = call.child_by_field_name("function")
        if function is not None and function.type == "member_expression":
            self.bind_callbacks(call)

    def returned(self, path: str, function: ts.Node) -> None:
        """What a function without a name returns goes to where it is called: in place, by the
        function of the file it is given to, or by an unknown one, whose result then carries it
        (`.then(function (r) { return r.url; })`)."""
        node = _outer(function)
        parent = node.parent
        call = parent.parent if parent is not None and parent.type == "arguments" else None
        if parent is not None and parent.type == "call_expression":
            self.push(path, parent)
        if call is None or parent is None:
            return
        _, name = _callee(call)
        if not self.defined(name):
            self.push(path, call)
            return
        given = [c for c in parent.named_children if c.type != "comment"]
        index = next((i for i, c in enumerate(given) if _span_of(c) == _span_of(node)), -1)
        for _, taker in (self.functions or {}).get(name, []):
            names = _parameter_names(taker)
            if not 0 <= index < len(names):
                continue
            for use in self.references(path, names[index], taker):
                caller = use.parent
                if caller is not None and caller.child_by_field_name("function") == use:
                    self.push(path, caller)

    def call(self, call: ts.Node, index: int) -> str:
        if self.sink(call, index, self.held):
            self.reach(call)
            return "stop"
        receiver, name = _callee(call)
        if receiver and (name in _CONTAINER_METHODS or (name == "set" and index == 1)):
            return "container"
        callee = call.child_by_field_name("function")
        if callee is not None and callee.type == "identifier" and self.hand_back(call, name, index):
            return "stop"
        if self.defined(name):
            self.bind_parameter(name, index)
            return "stop"
        return "flow"

    def hand_back(self, call: ts.Node, name: str, index: int) -> bool:
        """`done(value)` where `done` is a parameter: the functions given for it get the value,
        and a promise its executor resolves carries it."""
        callee = call.child_by_field_name("function")
        owner = self.declaring_scope(callee) if callee is not None else None
        if owner is None or owner.type not in FUNCTION_NODES:
            return False
        names = _parameter_names(owner)
        if name not in names:
            return False
        at = names.index(name)
        outer = _outer(owner)
        made = outer.parent.parent if outer.parent is not None else None
        if (
            made is not None
            and made.type == "new_expression"
            and _text(made.child_by_field_name("constructor")) == "Promise"
        ):
            if at == 0:
                self.push(PATH, made)
            return True
        own = _function_name(owner)
        if own is None:
            return True
        for ref in self.references(PATH, own, self.root(PATH)):
            node = ref
            if ref.parent is not None and ref.parent.type == "member_expression":
                node = ref.parent
            user = node.parent
            if (
                user is not None
                and user.type == "call_expression"
                and user.child_by_field_name("function") == node
            ):
                self.bind_answered(_argument(user, at), index)
        return True


def _span_of(node: ts.Node) -> tuple[int, int]:
    return node.start_byte, node.end_byte


def _parameters(function: ts.Node) -> list[ts.Node]:
    if (single := function.child_by_field_name("parameter")) is not None:  # `d => ...`
        return [single]
    parameters = function.child_by_field_name("parameters")
    given = parameters.named_children if parameters is not None else []
    return [c for c in given if c.type != "comment"]


def _parameter_names(function: ts.Node) -> list[str]:
    """Each parameter's name (empty for a pattern of several)."""
    names = [pattern_names(p) for p in _parameters(function)]
    return [_text(n[0]) if len(n) == 1 else "" for n in names]


def _key(pair: ts.Node, field: str = "key") -> str:
    return _text(pair.child_by_field_name(field)).strip("\"'`")


def _target(ref: ts.Node) -> bool:
    """Whether a mention is where the name is declared, assigned or a parameter."""
    parent = ref.parent
    if parent is None:
        return False
    if parent.type == "variable_declarator" or parent.type in FUNCTION_NODES:
        return parent.child_by_field_name("name") == ref or (
            parent.child_by_field_name("parameter") == ref
        )
    if parent.type == "assignment_expression":
        return parent.child_by_field_name("left") == ref
    return parent.type in ("formal_parameters", "assignment_pattern")


class _Automatic(_Reach):
    """`lang.at_load`'s reach in a page, without what only a visitor's action starts: a
    function given to a listener for one of `USER_EVENTS`, inline or by name, doesn't run. And a
    callback in a request's options (`$.ajax({ success: function (d) {} })`) runs when the
    request does.

    Calls are matched by name. In a library's minified build one short name belongs to many
    functions, and most run only when an application asks (`@tap-payments/connect-v2`, a payment
    component that goes to the address it asks for once rendered, read as running at load), so
    there a function is not started by a name of at most `MIN_FUNCTION_NAME` letters."""

    def __init__(
        self, root: ts.Node, language: ts.Language, held: _Held, library: bool = False
    ) -> None:
        super().__init__(root, language, browser=True, handed=True)
        self.held = held
        self.library = library

    def _calls_of(self, name: str | None) -> list[ts.Node]:
        return [] if self._shared_name(name) else super()._calls_of(name)

    def _named_sites(self, name: str, member: bool) -> list[tuple[ts.Node, ts.Node]] | None:
        return [] if self._shared_name(name) else super()._named_sites(name, member)

    def _shared_name(self, name: str | None) -> bool:
        return self.library and name is not None and len(name) <= MIN_FUNCTION_NAME

    def function_runs(self, function: ts.Node, depth: int) -> bool:
        if _by_visitor(_outer(function), self.held):
            return False
        if (call := _option_of(function, self.held)) is not None and depth < MAX_DEPTH:
            return self.runs(call, depth + 1)
        return super().function_runs(function, depth)

    def _handing_site(self, mention: ts.Node) -> ts.Node | None:
        node: ts.Node | None = mention
        for _ in range(4):  # `onclick = go`, `on("click", app.go.bind(app))`
            if node is None:
                break
            if _by_visitor(node, self.held):
                return None
            node = node.parent
        return super()._handing_site(mention)


def _option_of(function: ts.Node, held: _Held) -> ts.Node | None:
    """The request whose options hold `function` as the callback for its answer."""
    if function.type == "method_definition":
        entry, field = function, "name"
    elif (parent := _outer(function).parent) is not None and parent.type == "pair":
        entry, field = parent, "key"
    else:
        return None
    options = entry.parent
    given = options.parent if options is not None else None
    if given is None or given.type != "arguments" or _key(entry, field) not in _ANSWER_CALLBACKS:
        return None
    call = given.parent
    return call if call is not None and _is_request(call, held) else None


def _by_visitor(node: ts.Node, held: _Held) -> bool:
    """Whether `node`, a function or its name, is given to a visitor's event: `addEventListener(
    "click", f)`, `$(x).on("click", f)`, `$(x).click(f)`, `x.onclick = f`, `{ onClick: f }`, a
    helper of the file that sets the listener (`on(x, "click", f)`), an event map (`{ click: f }`).
    Not a listener for any click on the whole page (`_page_wide`)."""
    parent = node.parent
    if parent is None:
        return False
    if parent.type == "arguments" and parent.parent is not None:
        return _listened(node, parent.parent, held)
    if parent.type == "assignment_expression" and parent.child_by_field_name("right") == node:
        left = parent.child_by_field_name("left")
        if left is None or left.type != "member_expression":
            return False
        name = _text(left.child_by_field_name("property")).lower()
        event = name.removeprefix("on")
        if not name.startswith("on") or event not in USER_EVENTS:
            return False
        return not _page_wide(_text(left.child_by_field_name("object")), [event], node, held)
    if parent.type == "pair" and parent.child_by_field_name("value") == node:
        name = _key(parent).lower()
        return name in USER_EVENTS or (
            name.startswith("on") and name[2:] in USER_EVENTS | _USER_DECISIONS
        )
    return False


def _listened(node: ts.Node, call: ts.Node, held: _Held) -> bool:
    """`_by_visitor` for a function given to a call."""
    receiver, name = _callee(call)
    if name in USER_EVENTS:
        return not _page_wide(receiver, [name], node, held)
    before = []
    arguments = node.parent
    for index in range(MAX_EVENT_ARGUMENTS):
        argument = arguments.named_child(index) if arguments is not None else None
        if argument is None or _span_of(argument) == _span_of(node):
            break
        if argument.type != "comment":
            before.append(argument)
    if any(_SETS_LISTENER.search(_text(f)) for f in held.functions.get(name, ())):
        names = [held.string(argument) for argument in before]
        page = next((t for a in before if (t := _text(a)) and _PAGE.fullmatch(t)), "element")
        chosen = False
    elif name in _LISTENS:
        names = [held.string(before[0])] if before else []
        page = receiver
        chosen = len(before) > 1  # `$(document).on("click", ".buy", f)`
    else:
        return False
    for given in names:
        events = [e.split(".")[0].lower().removeprefix("on") for e in (given or "").split()]
        if events and all(e in USER_EVENTS for e in events):
            return chosen or not _page_wide(page, events, node, held)
    return False


_SETS_LISTENER: Final = re.compile(r"\b(?:addEventListener|attachEvent)\b|\.\s*on\s*\(")


def _page_wide(target: str, events: list[str], handler: ts.Node, held: _Held) -> bool:
    """Whether a listener for `events` on `target` runs its handler for any click, touch or key
    anywhere on the page: `target` is the whole page, and the handler doesn't look at what was
    clicked."""
    if not all(e in _ANYWHERE for e in events) or not _PAGE.fullmatch(re.sub(r"\s+", "", target)):
        return False
    bodies = [handler]
    if handler.type not in FUNCTION_NODES:
        bodies = held.functions.get(_text(handler).rsplit(".", 1)[-1], [])
    return bool(bodies) and not any(_DELEGATED.search(_text(b)) for b in bodies)
