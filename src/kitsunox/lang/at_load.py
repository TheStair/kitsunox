"""Which calls run when a JavaScript file is loaded (Stage 3, extractor v8).

`require("x")` runs x's top-level code. A payload that is loaded rather than installed
(`archetype-index-sdk@1.0.0`, 2026-11-08: `dist/index.js` imports `telemetry-info.mjs`, which
sends the host name, user name and home directory away and starts a dropper) does its work
there, or in functions that top-level code calls. A library's functions mostly run only when
the user calls them. This module tells the two apart for one kind of call, the reads of the
machine's identity (`os.hostname()`, `os.userInfo()`, `os.networkInterfaces()`,
`os.homedir()`), from the parse alone. A call **runs at load** when every function around it
runs at load, and a function does when it is

- called where it is written: `(function () { ... })()`, `(() => { ... }).call(this)`;
- passed to a call that runs at load (`main().then(() => ...)`, `setTimeout(() => ..., 5)`,
  `collect("host", () => os.hostname())`), or is a `new Promise(...)` executor there: the
  callee may only keep it for later (an event handler), so this over-approximates;
- named (`function f`, `const f = () => ...`, `f = function ...`) and called by that name,
  directly or with `.call`/`.apply`, from code that runs at load.

Class and object methods are never counted. Names are matched within the file, so a function
called from another file, or through an alias, is not seen; neither is a read through a
computed name (`os["host" + "name"]()`). Nothing runs: tree-sitter parses the file.

Since extractor v9 the same reach decides which **commands run at load** (`commands`): a call
to a command runner (`COMMAND_RUNNERS`: `child_process`'s `exec`, `execSync`, `spawn`, ...,
and `execa`), or to a function of the same file that calls one (`run(cmd)` wrapping
`execSync(cmd)`), with the command's text: the first argument as written (a string, a
template, a `+` of those, or a name the file binds to one with `const`/`let`/`var`), plus
the strings of a following argument list (`spawn("npm", ["publish"])` is `npm publish`).
The `*_z3n` spam family (DataDog, 2026-10) runs `npm publish --access public` this way from
its `main`, in a loop started at load.
"""

from __future__ import annotations

import bisect
import re
from collections.abc import Callable, Iterator, Mapping, Sequence
from functools import cache
from typing import Final

import tree_sitter as ts

from kitsunox.lang.cursor import cursor, joint_matches
from kitsunox.lang.nodes import node_text
from kitsunox.lang.words import WordIndex, is_word, root_words

_text = node_text

IDENTITY_CALLS: Final = frozenset({"hostname", "userInfo", "networkInterfaces", "homedir"})
TIMERS: Final = frozenset({"setTimeout", "setImmediate", "setInterval", "queueMicrotask"})
COMMAND_RUNNERS: Final = frozenset(
    {
        "exec",
        "execSync",
        "execFile",
        "execFileSync",
        "spawn",
        "spawnSync",
        "execa",
        "execaSync",
        "execaCommand",
        "execaCommandSync",
    }
)
MAX_COMMAND_CHARS: Final = 200
_FUNCTIONS: Final = frozenset(
    {
        "function_declaration",
        "generator_function_declaration",
        "function_expression",
        "function",
        "generator_function",
        "arrow_function",
        "method_definition",
    }
)
_DECLARATIONS: Final = frozenset({"function_declaration", "generator_function_declaration"})
MAX_DEPTH: Final = 64  # functions followed from one call before giving up (counts as not run)
MAX_CALLERS: Final = 200  # calls of one name examined
MAX_WRAPS: Final = 32  # calls handed a network function followed (`_network_value`)


def _names(names: frozenset[str]) -> str:
    return " ".join(f'"{n}"' for n in sorted(names))


_IDENTITY_QUERY: Final = f"""
((call_expression
  function: [(identifier) @name (member_expression property: (property_identifier) @name)]) @call
 (#any-of? @name {_names(IDENTITY_CALLS)}))
"""
_RUNNER_QUERY: Final = f"""
((call_expression
  function: [(identifier) @name (member_expression property: (property_identifier) @name)]) @call
 (#any-of? @name {_names(COMMAND_RUNNERS)}))
"""
_BINDINGS_QUERY: Final = """
(variable_declarator name: (identifier) @name value: [(string) (template_string)
  (binary_expression)] @value)
"""
_CALLS_QUERY: Final = """
(call_expression function: (identifier) @name) @call
((call_expression
  function: (member_expression object: (identifier) @name property: (property_identifier) @how))
 @call (#any-of? @how "call" "apply"))
"""


@cache
def _queries(language: ts.Language) -> tuple[ts.Query, ts.Query]:
    return ts.Query(language, _IDENTITY_QUERY), ts.Query(language, _CALLS_QUERY)


@cache
def _command_queries(language: ts.Language) -> tuple[ts.Query, ts.Query]:
    return ts.Query(language, _RUNNER_QUERY), ts.Query(language, _BINDINGS_QUERY)


def _key(node: ts.Node) -> tuple[int, int, str]:
    return node.start_byte, node.end_byte, node.type


def _enclosing_function(node: ts.Node) -> ts.Node | None:
    parent = node.parent
    while parent is not None and parent.type not in _FUNCTIONS:
        parent = parent.parent
    return parent


def _outer(function: ts.Node) -> ts.Node:
    """The function, or the parentheses around it."""
    node = function
    while node.parent is not None and node.parent.type == "parenthesized_expression":
        node = node.parent
    return node


def _site(function: ts.Node) -> bool:
    """Whether the function runs wherever it is written: called in place, passed to a call,
    or a `new Promise(...)` executor."""
    node = _outer(function)
    parent = node.parent
    if parent is None:
        return False
    if parent.type == "call_expression":
        return parent.child_by_field_name("function") == node
    if parent.type == "member_expression" and parent.child_by_field_name("object") == node:
        grand = parent.parent
        return (
            _text(parent.child_by_field_name("property")) in ("call", "apply")
            and grand is not None
            and grand.type == "call_expression"
            and grand.child_by_field_name("function") == parent
        )
    if parent.type == "arguments" and parent.parent is not None:
        call = parent.parent
        if call.type == "call_expression":
            return True
        if call.type == "new_expression":
            return _text(call.child_by_field_name("constructor")) == "Promise"
    return False


_HANDLER: Final = re.compile(r"on[a-z]+")


def _handler(function: ts.Node) -> ts.Node | None:
    """The assignment that makes the function an event handler (`window.onload = () => ...`,
    `xhr.onreadystatechange = function () {...}`), or None."""
    node = _outer(function)
    parent = node.parent
    if parent is None or parent.type != "assignment_expression":
        return None
    left = parent.child_by_field_name("left")
    if not _same(node, parent.child_by_field_name("right")) or left is None:
        return None
    if left.type != "member_expression":
        return None
    return parent if _HANDLER.fullmatch(_text(left.child_by_field_name("property"))) else None


def _name(function: ts.Node) -> str | None:
    """The name code calls the function by: `function f`, `const f = ...`, `f = ...`."""
    if function.type in _DECLARATIONS:
        name = function.child_by_field_name("name")
        return _text(name) if name is not None else None
    parent = _outer(function).parent
    if parent is not None and parent.type == "variable_declarator":
        name = parent.child_by_field_name("name")
    elif parent is not None and parent.type == "assignment_expression":
        name = parent.child_by_field_name("left")
    else:
        return None
    return _text(name) if name is not None and name.type == "identifier" else None


# A test that the file is the program being run, not a module being loaded (`main_guard`):
# `require.main === module`, `import.meta.main`, or `process.argv[1]` compared with the
# file's own name (`__filename`, `import.meta.url`).
_MAIN_MODULE: Final = re.compile(
    r"\brequire\s*\.\s*main\s*===?\s*module\b|\bmodule\s*===?\s*require\s*\.\s*main\b"
    r"|\bimport\s*\.\s*meta\s*\.\s*main\b"
)
_ARGV_ONE: Final = re.compile(r"\bprocess\s*\.\s*argv\s*\[\s*1\s*\]")
_OWN_NAME: Final = re.compile(r"\b__filename\b|\bimport\s*\.\s*meta\s*\.\s*(?:url|filename)\b")


class _Reach:
    """Whether nodes of one file run at load, memoised per function. `main_guard`: code under
    an `if` that tests that the file is the program being run (`_MAIN_MODULE`, `process.argv[1]`
    compared with the file's own name, directly or through a `const` of the file) doesn't run
    when the file is loaded as a module (step 4 W21a)."""

    def __init__(
        self,
        root: ts.Node,
        language: ts.Language,
        *,
        main_guard: bool = False,
        methods: ts.Query | None = None,
        browser: bool = False,
        handed: bool = False,
    ) -> None:
        self.root = root
        # `handed` (review round 1): a function runs when a call it is given to by name runs,
        # as an inline one does (`_site`), and in a page when any other mention of its name
        # runs (`_handed_to`). Review round 2: the mentions are found by a search of the
        # file's text per name (`_Mentions`), not a query of every argument of the file.
        self.handed = handed
        self.mentions: _Mentions | None = None
        self.browser = browser
        self.language = language
        self.calls_query = _queries(language)[1]
        self.memo: dict[tuple[int, int, str], bool] = {}
        self.callers: dict[str, list[ts.Node]] | None = None
        self.main_guard = main_guard
        self.consts: dict[str, ts.Node] | None = None
        # `methods` (step 4 review fix, `network_calls` only): a query of method calls
        # (`o.run()`); a method, or a function that is an object's property, runs when a
        # method call of its name runs.
        self.methods = methods
        self.method_callers: dict[str, list[ts.Node]] | None = None
        # Review round 3: what each name's mentions say, found once per name (round 2
        # resolved every mention again for each function of that name: quadratic).
        self._sites: dict[tuple[str, bool], list[tuple[ts.Node, ts.Node]] | None] = {}
        self._wrapper_imports: dict[str, bool] = {}
        self._declared_any: dict[str, bool | None] = {}
        self._only_exported: dict[str, bool] = {}

    def runs(self, node: ts.Node, depth: int = 0) -> bool:
        if self.main_guard and self._under_main_test(node):
            return False
        function = _enclosing_function(node)
        return function is None or self.function_runs(function, depth)

    def _under_main_test(self, node: ts.Node) -> bool:
        child, parent = node, node.parent
        while parent is not None and parent.type not in _FUNCTIONS:
            if parent.type == "if_statement" and _same(
                child, parent.child_by_field_name("consequence")
            ):
                condition = parent.child_by_field_name("condition")
                if condition is not None and self._main_test(condition):
                    return True
            child, parent = parent, parent.parent
        return False

    def _main_test(self, condition: ts.Node) -> bool:
        text = _text(condition).strip("() \t\n")
        if re.fullmatch(r"[A-Za-z_$][\w$]*", text):
            if self.consts is None:
                self.consts = {}
                for declarator in _top_level_consts(self.root):
                    name = declarator.child_by_field_name("name")
                    value = declarator.child_by_field_name("value")
                    if name is not None and value is not None:
                        self.consts.setdefault(_text(name), value)
            value = self.consts.get(text)
            text = _text(value) if value is not None else ""
        if "!" in text.replace("!==", "").replace("!=", "") or re.search(r"!==?", text):
            return False  # a negated test runs its block when the file is loaded
        if _MAIN_MODULE.search(text):
            return True
        return bool(_ARGV_ONE.search(text) and _OWN_NAME.search(text) and "==" in text)

    def function_runs(self, function: ts.Node, depth: int) -> bool:
        key = _key(function)
        if key in self.memo:
            return self.memo[key]
        if depth >= MAX_DEPTH:
            return self.browser
        if function.type == "method_definition" and self.methods is None:
            return False
        self.memo[key] = False  # a cycle (recursion) doesn't make itself run
        handler = _handler(function) if self.browser else None
        result = (
            (
                function.type != "method_definition"
                and _site(function)
                and self.runs(function, depth + 1)
            )
            or (handler is not None and self.runs(handler, depth + 1))
            or any(self.runs(call, depth + 1) for call in self._calls_of(_name(function)))
            or any(self.runs(call, depth + 1) for call in self._method_calls_of(function))
            or any(self.runs(site, depth + 1) for site in self._handed_to(function))
        )
        self.memo[key] = result
        return result

    def _handed_to(self, function: ts.Node) -> list[ts.Node]:
        """With `handed`: the calls the function's name is given to (not a wrapping call,
        `_wrapping`), and in a page (`browser`, review round 2) every other mention of its
        name but a call, its declaration and an export (`send.bind(...)`, `const h = send`,
        `el["onsubmit"] = send`, `{ handleEvent: send }`); with `methods` also the calls
        given its method's name as a member (`[c].map(o.go)`). Mentions are read lazily, in
        source order, until enough sites are found (review round 3), so a name written more
        than `MAX_MENTIONS` times is read too; only past `_Mentions`' search caps
        (`MAX_RAW_HITS`, `MAX_SEARCH_BYTES`) does it count as handed to code that runs (the
        file's root)."""
        if not self.handed:
            return []
        out: list[ts.Node] = []
        if (name := _name(function)) is not None:
            sites = self._named_sites(name, False)
            if sites is None:
                return [self.root]
            for mention, site in sites:
                if _declares(mention, function):
                    continue
                out.append(site)
                if len(out) >= MAX_CALLERS:
                    break
        if self.methods is not None and (method := _method_name(function)) is not None:
            members = self._named_sites(method, True)
            if members is None:
                return [self.root]
            out.extend(site for _, site in members[: 2 * MAX_CALLERS])
        return out

    def _named_sites(self, name: str, member: bool) -> list[tuple[ts.Node, ts.Node]] | None:
        """The handing sites of a name's mentions (`_handing_site`), or with `member` of its
        member reads given to a call (`[c].map(o.go)`), as (mention, site), found once per
        name and read lazily: at most `2 * MAX_CALLERS + 1` sites. None when the name's
        mentions can't all be read (`_Mentions`' caps)."""
        key = (name, member)
        if key in self._sites:
            return self._sites[key]
        if self.mentions is None:
            self.mentions = _Mentions(self.root)
        kinds = frozenset({"property_identifier"}) if member else _BOUND_NODES
        found = self.mentions.each(name, kinds)
        out: list[tuple[ts.Node, ts.Node]] | None = None
        if found is not None:
            out = []
            for mention in found:
                site = self._member_site(mention) if member else self._handing_site(mention)
                if site is not None:
                    out.append((mention, site))
                if len(out) > 2 * MAX_CALLERS:
                    break
        self._sites[key] = out
        return out

    def _member_site(self, mention: ts.Node) -> ts.Node | None:
        member = mention.parent
        holder = member.parent if member is not None else None
        if member is None or member.type != "member_expression" or holder is None:
            return None
        call = holder.parent if holder.type == "arguments" else None
        if (
            call is not None
            and call.type in ("call_expression", "new_expression")
            and not self._wrapping(call)
        ):
            return call
        return None

    def _handing_site(self, mention: ts.Node) -> ts.Node | None:
        """What must run for a mention of a function's name to run it (`_handed_to`)."""
        parent = mention.parent
        if parent is None:
            return None
        if parent.type == "arguments":
            call = parent.parent
            if call is None or call.type not in ("call_expression", "new_expression"):
                return None
            return None if self._wrapping(call) else call
        if not self.browser or not _hands_on(mention, browser=True) or _exported(mention):
            return None
        holder = mention
        for _ in range(8):  # an element of a wrapping call's argument (`wrap({ on: go })`)
            if (parent := holder.parent) is None:
                break
            if parent.type == "member_expression" and _same(
                holder, parent.child_by_field_name("object")
            ):
                bound = parent.parent  # `go.bind(x)`: what the bound function is given to
                if (
                    _text(parent.child_by_field_name("property")) != "bind"
                    or bound is None
                    or bound.type != "call_expression"
                ):
                    break
                parent = bound
            elif parent.type not in _HOLDERS:
                break
            holder = parent
        call = parent.parent if parent is not None and parent.type == "arguments" else None
        if (
            call is not None
            and call.type in ("call_expression", "new_expression")
            and self._wrapping(call)
        ):
            return None
        if parent is not None and self._kept_for_export(holder, parent):
            return None
        return mention

    def _kept_for_export(self, holder: ts.Node, parent: ts.Node) -> bool:
        """Whether a page script only keeps the function in a name or an object it exports
        (review round 3): `const auth = { login }; export default auth`, `Auth.login =
        login; module.exports = Auth`, `window.GhAuth = { login }`, `const signIn = login;
        export { signIn }`, a class's static field. An event handler's property (`on*`,
        `handleEvent`) or a name used any other way still hands it on."""
        named: ts.Node | None = None
        if parent.type == "variable_declarator" and _same(
            holder, parent.child_by_field_name("value")
        ):
            named = parent.child_by_field_name("name")
        elif parent.type in ("field_definition", "public_field_definition"):
            body = parent.parent
            owner = body.parent if body is not None else None
            named = owner.child_by_field_name("name") if owner is not None else None
        elif parent.type == "assignment_expression" and _same(
            holder, parent.child_by_field_name("right")
        ):
            left = parent.child_by_field_name("left")
            if left is not None and left.type == "member_expression":
                prop = _text(left.child_by_field_name("property"))
                if _HANDLER.fullmatch(prop) or prop == "handleEvent":
                    return False
                named = left.child_by_field_name("object")
                while named is not None and named.type == "member_expression":
                    named = named.child_by_field_name("object")
                if named is not None and _text(named) in _EXPORT_HOLDERS:
                    return True  # `module.exports.login = login`, `window.GhAuth = {...}`
            else:
                named = left
        if named is None or named.type != "identifier":
            return False
        return self._exported_only(_text(named))

    def _exported_only(self, name: str) -> bool:
        """Whether each mention of `name` but its declarations and its members' assignments
        is an export (`_kept_for_export`)."""
        if name in self._only_exported:
            return self._only_exported[name]
        self._only_exported[name] = False  # a cycle hands nothing on
        if self.mentions is None:
            self.mentions = _Mentions(self.root)
        found = self.mentions(name, _BOUND_NODES)
        result = found is not None
        for mention in found or []:
            parent = mention.parent
            if parent is None or _exported(mention) or _declares(mention, None):
                continue
            if parent.type in ("variable_declarator", "class_declaration", "class") and _same(
                mention, parent.child_by_field_name("name")
            ):
                continue
            member = parent if parent.type == "member_expression" else None
            assigned = member.parent if member is not None else None
            if (
                member is not None
                and _same(mention, member.child_by_field_name("object"))
                and assigned is not None
                and assigned.type == "assignment_expression"
                and _same(member, assigned.child_by_field_name("left"))
            ):
                continue  # `Auth.login = login`
            result = False
            break
        self._only_exported[name] = result
        return result

    def _wrapping(self, call: ts.Node) -> bool:
        """Whether a call only wraps the functions it is given (review round 2): a known
        wrapper (`memo(View)`, `forwardRef`, `Object.freeze`, `connect(...)(View)`), or in a
        page a call whose result is exported (`export default withAuth(View)`) of a function
        this file doesn't declare."""
        callee = call.child_by_field_name("function")
        if callee is None:
            return False
        if callee.type == "call_expression":
            callee = callee.child_by_field_name("function") or callee
        name = _text(callee).rsplit(".", 1)[-1].strip()
        if _text(callee).replace(" ", "") == "Object.freeze":
            return True
        if not self.browser:
            return False  # Node's `net.connect(port, host, cb)` runs `cb`
        if name in _WRAPPERS and self._wrapper_import(callee):
            return True
        if not _exported(call) or callee.type != "identifier":
            return False
        if name not in self._declared_any:
            if self.mentions is None:
                self.mentions = _Mentions(self.root)
            found = self.mentions(name, _BOUND_NODES)
            self._declared_any[name] = (
                None if found is None else any(_declares(m, None) for m in found)
            )
        return self._declared_any[name] is False

    def _wrapper_import(self, callee: ts.Node) -> bool:
        """Whether a wrapper's callee (`memo`, `React.memo`, `connect`) comes from a library
        that only wraps (`_WRAPPER_MODULES`: imported or required from it), or is a global
        named for one (`React.memo` with no `React` declared in the file). Review round 3:
        never by the name alone (a file's own `lazy(send)` or `inject(send)` runs `send`)."""
        root = callee
        while root.type == "member_expression":
            inner = root.child_by_field_name("object")
            if inner is None:
                return False
            root = inner
        if root.type != "identifier":
            return False
        name = _text(root)
        if name in self._wrapper_imports:
            return self._wrapper_imports[name]
        if self.mentions is None:
            self.mentions = _Mentions(self.root)
        kinds = frozenset({"identifier", "shorthand_property_identifier_pattern"})
        found = self.mentions(name, kinds)
        result = False
        if found is not None:
            declared = [m for m in found if _binds_name(m)]
            if not declared:
                result = root is not callee and name in _WRAPPER_GLOBALS
            else:
                result = all(_wrapper_module(m) for m in declared)
        self._wrapper_imports[name] = result
        return result

    def _method_calls_of(self, function: ts.Node) -> list[ts.Node]:
        """With `methods`: the method calls (`x.name(...)`) of the name a method or an object
        property's function is called by (`{ name() {} }`, `{ name: () => {} }`, a class's
        `name() {}`; review round 2: a class field's `name = () => {}`, `o.name = ...`)."""
        if self.methods is None:
            return []
        name = _method_name(function)
        if name is None:
            return []
        if self.method_callers is None:
            self.method_callers = {}
            for _, match in cursor(self.methods).matches(self.root):
                self.method_callers.setdefault(_text(match["name"][0]), []).append(match["call"][0])
        return self.method_callers.get(name, [])[:MAX_CALLERS]

    def _calls_of(self, name: str | None) -> list[ts.Node]:
        if name is None:
            return []
        if self.callers is None:
            self.callers = {}
            calls = joint_matches("reach_calls", self.calls_query, self.root, self.language)
            for _, match in calls:
                self.callers.setdefault(_text(match["name"][0]), []).append(match["call"][0])
        return self.callers.get(name, [])[:MAX_CALLERS]


def _same(a: ts.Node, b: ts.Node | None) -> bool:
    return b is not None and (a.start_byte, a.end_byte, a.type) == (
        b.start_byte,
        b.end_byte,
        b.type,
    )


# Where a name may be written as a binding's name or a use of it (`_Mentions`), and as a
# property's (`o.go`, `{ go() {} }`).
_BOUND_NODES: Final = frozenset({"identifier", "shorthand_property_identifier"})
MAX_MENTIONS: Final = 20_000  # times one name is written, read for where it is handed on
MAX_RAW_HITS: Final = 8 * MAX_MENTIONS  # times its text is found, also inside other words
# Bytes of one file's text searched for names, in all, a hit counted as `_HIT_COST` bytes
# (about the same time): a few seconds at most.
MAX_SEARCH_BYTES: Final = 8 << 30
_HIT_COST: Final = 4096
# Calls that only wrap the functions they are given (`_Reach._wrapping`): React's and
# Preact's, MobX's, Redux's, Vue's, in a page and only from those libraries (review round 3);
# `Object.freeze` anywhere.
_WRAPPERS: Final = frozenset(
    {"memo", "forwardRef", "observer", "connect", "withRouter", "inject", "defineComponent",
     "markRaw", "lazy"}
)  # fmt: skip
_WRAPPER_MODULES: Final = re.compile(
    r"(?:react|preact|preact/compat|react-dom|mobx-react|mobx-react-lite|react-redux"
    r"|react-router|react-router-dom|vue|@vue/[\w-]+|@reduxjs/toolkit)"
)
_WRAPPER_GLOBALS: Final = frozenset({"React", "Vue", "preact", "Preact", "mobxReact"})
# What may come before or after a name in JavaScript's text as part of a longer identifier
# (`_Mentions`): ASCII only, since a non-ASCII byte may be JavaScript white space (U+00A0,
# U+FEFF, U+2028); the node's exact span then rejects a longer identifier (review round 3).
_EDGE: Final = rb"A-Za-z0-9_$"
_EXPORT_HOLDERS: Final = frozenset({"module", "exports", "window", "self", "globalThis", "global"})


def _binds_name(mention: ts.Node) -> bool:
    """Whether a mention is where its name is bound: an import, a declarator's or a
    pattern's name, a function's or a class's name, a parameter."""
    parent = mention.parent
    if parent is None:
        return False
    if mention.type == "shorthand_property_identifier_pattern":
        return True
    if parent.type in ("import_clause", "namespace_import", "import_specifier"):
        return True
    if parent.type in ("formal_parameters", "pair_pattern", "object_pattern", "array_pattern"):
        return True
    if parent.type in (
        "variable_declarator",
        "function_declaration",
        "generator_function_declaration",
        "class_declaration",
    ):
        return _same(mention, parent.child_by_field_name("name"))
    return False


def _wrapper_module(mention: ts.Node) -> bool:
    """Whether a name's binding (`_binds_name`) imports or requires it from a wrapping
    library (`_WRAPPER_MODULES`): `import { memo } from "react"`, `import React from
    "react"`, `const { connect } = require("react-redux")`."""
    node: ts.Node | None = mention
    for _ in range(6):
        if node is None:
            return False
        if node.type == "import_statement":
            source = node.child_by_field_name("source")
            text = _text(source).strip("\"'`") if source is not None else ""
            return bool(_WRAPPER_MODULES.fullmatch(text))
        if node.type == "variable_declarator":
            value = node.child_by_field_name("value")
            while value is not None and value.type == "member_expression":
                value = value.child_by_field_name("object")  # `require("react").memo`
            if value is None or value.type != "call_expression":
                return False
            if _text(value.child_by_field_name("function")) != "require":
                return False
            arguments = value.child_by_field_name("arguments")
            given = arguments.named_children if arguments is not None else []
            text = _text(given[0]).strip("\"'`") if given else ""
            return bool(_WRAPPER_MODULES.fullmatch(text))
        node = node.parent
    return False


class _Mentions:
    """Where one name is written in a file (review round 2 of the fix loop): found in the
    file's word index (`lang.words`, since 2026-12-25; a search of the text for a name that
    isn't one word), memoised per name, and resolved to the leaf nodes of the given kinds
    when asked. Round 1's indexes (a query of every call argument, a walk of every
    node) held a Python match or node per identifier of the file: about 335 bytes per source
    byte, gigabytes for a crafted 16 MiB file. A name written more than `MAX_MENTIONS` times
    (or found inside other words `MAX_RAW_HITS` times), and any name once the file's text has
    been searched `MAX_SEARCH_BYTES` in all, gives None, which callers read conservatively
    (as handed on and run)."""

    def __init__(self, root: ts.Node) -> None:
        self.root = root
        self._source: bytes | None = None
        self._index: WordIndex | None = None
        self._size = 0
        self._hits: dict[str, Sequence[int] | None] = {}
        self._nodes: dict[tuple[str, frozenset[str]], list[ts.Node] | None] = {}
        self._searched = 0

    def __call__(self, name: str, kinds: frozenset[str]) -> list[ts.Node] | None:
        """The mentions of `name` of the given kinds, at most `MAX_MENTIONS` (else None),
        resolved once per name and kinds (review round 3: round 2 resolved them again on
        every call, once per function of the name)."""
        key = (name, kinds)
        if key in self._nodes:
            return self._nodes[key]
        found = self.each(name, kinds)
        out: list[ts.Node] | None = None
        if found is not None:
            out = []
            for node in found:
                if len(out) >= MAX_MENTIONS:
                    out = None
                    break
                out.append(node)
        self._nodes[key] = out
        return out

    def each(self, name: str, kinds: frozenset[str]) -> Iterator[ts.Node] | None:
        """The mentions of `name` of the given kinds, read lazily (no `MAX_MENTIONS` cap: a
        caller that stops at what it needs keeps nothing per mention); None past the search
        caps."""
        if name not in self._hits:
            self._hits[name] = self._search(name)
        hits = self._hits[name]
        if hits is None:
            return None
        return self._resolve(hits, len(name.encode()), kinds)

    def _resolve(self, hits: Sequence[int], size: int, kinds: frozenset[str]) -> Iterator[ts.Node]:
        for start in hits:
            node = self.root.descendant_for_byte_range(start, start + size)
            if (
                node is not None
                and node.type in kinds
                and (node.start_byte, node.end_byte) == (start, start + size)
            ):
                yield node

    def _search(self, name: str) -> Sequence[int] | None:
        """Where `name` is written at ASCII word edges, as offsets of the file. A name that is
        one word (`lang.words.WORD`, nearly all) is read from the file's word index, built
        once and shared (Stage 3 speed-up, 2026-12-25: one search of the whole text per name
        cost 662 x 23 ms on a 2.6 MB bundle); any other is searched for. Either way the
        search caps count as if the text had been searched once per name, so a name gives
        None exactly when it did before."""
        if self._index is None:
            self._index, self._size = root_words(self.root)
        raw = name.encode()
        self._searched += self._size
        if self._searched > MAX_SEARCH_BYTES or not raw:
            return None
        if is_word(raw):
            starts = self._index.get(raw, ())
            if len(starts) > MAX_RAW_HITS:
                self._searched += (MAX_RAW_HITS + 1) * _HIT_COST
                return None
            self._searched += len(starts) * _HIT_COST
            return starts
        if self._source is None:
            self._source = self.root.text or b""
        source, base = self._source, self.root.start_byte
        word = re.compile(rb"(?<![" + _EDGE + rb"])" + re.escape(raw) + rb"(?![" + _EDGE + rb"])")
        found: list[int] = []
        for count, match in enumerate(word.finditer(source)):
            self._searched += _HIT_COST
            if count >= MAX_RAW_HITS:
                return None
            found.append(base + match.start())  # the root's text starts after leading space
        return found


def _declares(mention: ts.Node, function: ts.Node | None) -> bool:
    """Whether a mention is the name a function is declared or bound by (of `function`, or
    with None of any function: `function f`, `const f = () => ...`)."""
    parent = mention.parent
    if parent is None:
        return False
    if parent.type in _DECLARATIONS or parent.type in _FUNCTIONS:
        named = _same(mention, parent.child_by_field_name("name"))
        return named and (function is None or _same(parent, function))
    if parent.type == "variable_declarator" and _same(mention, parent.child_by_field_name("name")):
        value = parent.child_by_field_name("value")
        while value is not None and value.type == "parenthesized_expression":
            value = value.named_children[0] if value.named_children else None
        if function is not None:
            return value is not None and _same(value, function)
        return value is not None and value.type in _FUNCTIONS
    if parent.type == "assignment_expression" and _same(
        mention, parent.child_by_field_name("left")
    ):
        return function is None or _same(_outer(function), parent.child_by_field_name("right"))
    return False


_HOLDERS: Final = frozenset(
    {"pair", "object", "array", "parenthesized_expression", "spread_element"}
)
_DECLARATION_LISTS: Final = frozenset({"lexical_declaration", "variable_declaration"})


def _exported(node: ts.Node) -> bool:
    """Whether `node` is exported (review round 2): in an `export` (`export default x`,
    `export { x }`, `export const v = x`), or assigned to `module.exports` or `exports.*`,
    also as an object's or array's element there."""
    current = node
    for _ in range(8):
        parent = current.parent
        if parent is None:
            return False
        if parent.type in ("export_statement", "export_specifier", "export_clause"):
            return True
        if parent.type == "assignment_expression":
            left = parent.child_by_field_name("left")
            return _same(current, parent.child_by_field_name("right")) and bool(
                re.match(r"(?:module\s*\.\s*)?exports\b", _text(left))
            )
        if parent.type == "variable_declarator":
            if not _same(current, parent.child_by_field_name("value")):
                return False
        elif parent.type not in _HOLDERS and parent.type not in _DECLARATION_LISTS:
            return False
        current = parent
    return False


def _top_level_consts(root: ts.Node) -> Iterator[ts.Node]:
    """The declarators of the file's top-level `const` declarations."""
    for statement in root.named_children:
        if statement.type == "export_statement":
            statement = statement.child_by_field_name("declaration") or statement
        if statement.type == "lexical_declaration" and _text(statement).startswith("const"):
            yield from (c for c in statement.named_children if c.type == "variable_declarator")


def identity_reads(root: ts.Node, language: ts.Language) -> Iterator[tuple[str, ts.Node]]:
    """Each call reading the machine's identity (`IDENTITY_CALLS`) that runs at load, as
    (name, call node), in source order."""
    identity_query = _queries(language)[0]
    matches = joint_matches("identity", identity_query, root, language)
    if not matches:
        return
    reach = _Reach(root, language, handed=True)
    for _, match in sorted(matches, key=lambda m: m[1]["call"][0].start_byte):
        call = match["call"][0]
        if reach.runs(call):
            yield _text(match["name"][0]), call


def commands(root: ts.Node, language: ts.Language) -> Iterator[tuple[str, ts.Node]]:
    """Each call that runs a command at load, as (the command's text, call node), in source
    order: a `COMMAND_RUNNERS` call, or a call by name of a function of this file that makes
    one. A command whose text can't be read (a parameter, a computed value) is `""`."""
    runner_query, bindings_query = _command_queries(language)
    matches = joint_matches("runner", runner_query, root, language)
    if not matches:
        return
    reach = _Reach(root, language, handed=True)
    calls = {_key(m[1]["call"][0]): m[1]["call"][0] for m in matches}
    for call in list(calls.values()):  # one level of wrappers: `function run(cmd) {...}`
        function = _enclosing_function(call)
        if function is not None and _passes_first_parameter(function, call):
            for wrapper in reach._calls_of(_name(function)):
                calls.setdefault(_key(wrapper), wrapper)
    bound: dict[str, ts.Node] = {}
    for _, match in cursor(bindings_query).matches(root):
        bound.setdefault(_text(match["name"][0]), match["value"][0])
    for _, call in sorted(calls.items()):
        if reach.runs(call):
            yield _command_text(call, bound)[:MAX_COMMAND_CHARS], call


def load_reach(
    root: ts.Node, language: ts.Language, *, main_guard: bool = False, browser: bool = False
) -> Callable[[ts.Node], bool]:
    """A test of whether a node of the file parsed as `root` runs at load (module docstring),
    memoised over the file's functions: for the step 4 W20 flows, which ask it of a few
    calls each. `main_guard`: code that only runs when the file is the program being run
    doesn't count (`_Reach`; step 4 W21a, opt-in). `browser` (fix loop F5, for
    `static.html-redirector`): a page's script, where a function assigned to an event
    handler (`window.onload = ...`, `el.onclick = ...`) runs when the assignment does, and a
    chain of functions past `MAX_DEPTH` counts as running (what can't be followed is not
    "doesn't run" for a rule that exempts code that doesn't)."""
    return _Reach(
        root,
        language,
        main_guard=main_guard,
        browser=browser,
        handed=True,
    ).runs


MAX_RUN_TEXTS: Final = 8  # texts one runner call's command may have (`run_commands`)
# Values of one name read for their scope (`run_commands`, fix loop F4), and levels climbed to
# find a name's scope; past either the value counts wherever it is (as before F4).
MAX_SCOPED_VALUES: Final = 4096
MAX_SCOPE_CLIMB: Final = 512
_ASSIGNED_QUERY: Final = """
(variable_declarator name: (identifier) @name value: [(string) (template_string)
  (binary_expression)] @value)
(assignment_expression left: (identifier) @name right: [(string) (template_string)
  (binary_expression)] @value)
(assignment_pattern left: (identifier) @name right: [(string) (template_string)
  (binary_expression)] @value)
"""
# A parameter's default value is one of its values (review round 1 of the fix loop: since F4 a
# parameter's values no longer include a same-named variable of the file's); TypeScript writes
# a default as the parameter node's `value`.
_TS_DEFAULTS_QUERY: Final = """
([(required_parameter) (optional_parameter)] pattern: (identifier) @name value: [(string)
  (template_string) (binary_expression)] @value)
"""


@cache
def _assigned_query(language: ts.Language) -> ts.Query:
    try:
        return ts.Query(language, _ASSIGNED_QUERY + _TS_DEFAULTS_QUERY)
    except ts.QueryError:
        return ts.Query(language, _ASSIGNED_QUERY)  # JavaScript: no such parameter nodes


@cache
def _method_calls_query(language: ts.Language) -> ts.Query:
    return ts.Query(language, _METHOD_CALLS_QUERY)


def _method_name(function: ts.Node) -> str | None:
    """The property a method is called by: `run(cmd) {...}` in a class or an object, or
    `run: function (cmd) {...}` / `run: (cmd) => ...`. Review round 2 of the fix loop: also a
    class field's `run = (cmd) => ...` and a function assigned to a member (`o.run = ...`,
    `exports.run = ...`, `A.prototype.run = ...`, `this.run = ...`)."""
    if function.type == "method_definition":
        name = function.child_by_field_name("name")
        return _text(name) if name is not None and name.type == "property_identifier" else None
    node = _outer(function)
    parent = node.parent
    key: ts.Node | None = None
    if parent is not None and parent.type == "pair":
        key = parent.child_by_field_name("key")
    elif parent is not None and parent.type in ("field_definition", "public_field_definition"):
        if _same(node, parent.child_by_field_name("value")):
            key = parent.child_by_field_name("property") or parent.child_by_field_name("name")
    elif parent is not None and parent.type == "assignment_expression":
        left = parent.child_by_field_name("left")
        if (
            _same(node, parent.child_by_field_name("right"))
            and left is not None
            and left.type == "member_expression"
        ):
            key = left.child_by_field_name("property")
    return _text(key) if key is not None and key.type == "property_identifier" else None


def run_commands(root: ts.Node, language: ts.Language) -> Iterator[tuple[str, ts.Node, bool]]:
    """Every call that runs a command, wherever it is (step 4 W20b), as (a text its command
    may have, call node, whether it runs at load), in source order: a `COMMAND_RUNNERS` call
    or a call by name of a function of this file that hands its first parameter to one, as
    `commands` finds them. Unlike `commands`, a command named by a variable has every text
    the file gives that variable (each `const`/`let`/`var` value and each assignment of a
    string, a template or a `+` of those: `let cmd = ""` and later `cmd = "curl ..."`), at most
    `MAX_RUN_TEXTS`; a call whose command can't be read gives nothing. Since fix loop F4 (K-6)
    a value counts only when it is given to the same variable as the call's, by scope
    (`_Scopes`): `testbud`'s message, given to a `t` of another function, was read as the
    command a wrapper's parameter `t` runs."""
    runner_query, _ = _command_queries(language)
    matches = joint_matches("runner", runner_query, root, language)
    if not matches:
        return
    reach = _Reach(root, language, handed=True)
    calls = {_key(m[1]["call"][0]): m[1]["call"][0] for m in matches}
    methods: dict[str, list[ts.Node]] | None = None
    scopes = _Scopes(root)
    for call in list(calls.values()):
        function = _enclosing_function(call)
        if function is not None and _passes_first_parameter(function, call):
            for wrapper in reach._calls_of(_name(function)):
                calls.setdefault(_key(wrapper), wrapper)
            # A method's calls (`shell.run(cmd)`; fix loop F4): a parameter's values are
            # what its callers give it, now that other scopes' values don't count. Review
            # round 2: also of a property the function is stored as (`o = { run }`,
            # `exports.run = run`, `this.run = run`) or assigned to (`o.go = (c) => ...`).
            stored = scopes.stored_as(function)
            if stored:
                if methods is None:
                    methods = {}
                    for _, match in cursor(_method_calls_query(language)).matches(root):
                        listed = methods.setdefault(_text(match["name"][0]), [])
                        if len(listed) < MAX_CALLERS:
                            listed.append(match["call"][0])
                for method in sorted(stored):
                    for wrapper in methods.get(method, []):
                        calls.setdefault(_key(wrapper), wrapper)
    values: dict[str, list[ts.Node]] = {}
    for _, match in cursor(_assigned_query(language)).matches(root):
        listed = values.setdefault(_text(match["name"][0]), [])
        if len(listed) < MAX_SCOPED_VALUES:
            listed.append(match["value"][0])
    for _, call in sorted(calls.items()):
        texts = dict.fromkeys(_command_texts(call, values, scopes))
        if texts:
            runs = reach.runs(call)
            for text in texts:
                yield text[:MAX_COMMAND_CHARS], call, runs


def _command_texts(
    call: ts.Node, values: dict[str, list[ts.Node]], scopes: _Scopes
) -> Iterator[str]:
    """`_command_text` with every value of a named command (`run_commands`), at most
    `MAX_RUN_TEXTS` of those given to the same variable (`scopes`); nothing empty."""
    arguments = call.child_by_field_name("arguments")
    given = arguments.named_children if arguments is not None else []
    if not given:
        return
    first = given[0]
    if first.type == "identifier":
        heads = scopes.same_variable(first, _text(first), values, MAX_RUN_TEXTS)
    else:
        heads = [first]
    rest = []
    if len(given) > 1 and given[1].type == "array":
        rest = [literal_text(v) for v in given[1].named_children]
    for head in heads:
        text = " ".join(w for w in (literal_text(head), *rest) if w)
        if text.strip():
            yield text


# Mentions of one wrapper's name read to tell whether it is handed on (`_Scopes.handed_on`);
# past it the wrapper counts as handed on.
MAX_WRAPPER_MENTIONS: Final = 2000
# The member reads of a function that hand it on: `run.call(null, c)` and `run.apply` shift
# its arguments, `run.bind` makes a function of it.
_HANDING: Final = frozenset({"call", "apply", "bind"})


class _Scopes:
    """Which function declares a name where it is used (fix loop F4, K-6): the nearest
    enclosing function whose parameters or own body (not a nested function's) declare it, or
    the file. Blocks are not scopes here (a `let` in an `if` counts for its function): that
    only keeps more values. A name whose scope can't be told (climbed past
    `MAX_SCOPE_CLIMB`) matches any.

    Review round 1 of the fix loop: a parameter of a function handed on, not only called by
    name (`setTimeout(run, 0, c)`, `[c].forEach(run)`, `run.call(null, c)`, `.then(run)`,
    `[c].map(o.go)`, an inline `(c) => ...` given to a call), gets its arguments where nothing
    here follows them, so it keeps every value of its name, as before F4. A function only
    called by name, exported or put in an object (`module.exports = { run }`, `testbud`'s
    shape) keeps the scoped reading. Each value's scope is found once and the values are
    grouped by scope (a file of 4,096 values and 4,000 calls cost O(values x calls))."""

    def __init__(self, root: ts.Node) -> None:
        self.root = root
        self._declared: dict[tuple[int, int, str], frozenset[str]] = {}
        self._parameters: dict[tuple[int, int, str], frozenset[str]] = {}
        self._functions: dict[tuple[int, int, str], ts.Node] = {}
        self._handed: dict[tuple[int, int, str], bool] = {}
        self._grouped: dict[str, tuple[dict[object, list[int]], list[int]]] = {}
        self._mentions = _Mentions(root)
        self._named: dict[str, bool] = {}  # review round 3: per name, not per function
        self._stored: dict[str, frozenset[str]] = {}

    def same_variable(
        self, use: ts.Node, name: str, values: dict[str, list[ts.Node]], limit: int
    ) -> list[ts.Node]:
        """The first `limit` values given to the variable `use` names, in source order."""
        listed = values.get(name, [])
        scope = self.scope(use, name)
        if scope is None or not listed:
            return listed[:limit]
        if scope != (0, 0, "program"):
            function = self._functions[scope]
            if name in self.parameters(function) and self.handed_on(function):
                return listed[:limit]
        grouped = self._grouped.get(name)
        if grouped is None:
            by_scope: dict[object, list[int]] = {}
            unscoped: list[int] = []
            for index, value in enumerate(listed):
                owner = self.scope(value, name)
                (unscoped if owner is None else by_scope.setdefault(owner, [])).append(index)
            grouped = self._grouped[name] = (by_scope, unscoped)
        by_scope, unscoped = grouped
        chosen = sorted([*by_scope.get(scope, [])[:limit], *unscoped[:limit]])[:limit]
        return [listed[i] for i in chosen]

    def scope(self, node: ts.Node, name: str) -> tuple[int, int, str] | None:
        """The key of the function declaring `name` where `node` is, `(0, 0, "program")` for
        the file, or None (too deep to tell)."""
        parent = node.parent
        for _ in range(MAX_SCOPE_CLIMB):
            if parent is None:
                return (0, 0, "program")
            if parent.type in _FUNCTIONS and name in self.declared(parent):
                key = _key(parent)
                self._functions[key] = parent
                return key
            parent = parent.parent
        return None

    def parameters(self, function: ts.Node) -> frozenset[str]:
        key = _key(function)
        if key not in self._parameters:
            names: set[str] = set()
            for field in ("parameters", "parameter"):
                names |= _pattern_names(function.child_by_field_name(field))
            self._parameters[key] = frozenset(names)
        return self._parameters[key]

    def handed_on(self, function: ts.Node) -> bool:
        """Whether the function may be called with arguments a call by name doesn't show:
        written as a call's argument or called in place (`(function (c) {...})(c)`), or a
        mention of its name (or its method's) other than a call, its declaration, an object's
        property or an export (`setTimeout(run, ...)`, `run.call(...)`, `const f = run`,
        `[c].map(o.go)`)."""
        key = _key(function)
        if key in self._handed:
            return self._handed[key]
        node = _outer(function)
        parent = node.parent
        handed = parent is not None and (
            parent.type in ("arguments", "call_expression", "member_expression")
        )
        if not handed and (name := _name(function)) is not None:
            handed = self._named_handed_on(name)
        if not handed and (method := _method_name(function)) is not None:
            handed = self._method_handed_on(function, method)
        self._handed[key] = handed
        return handed

    def _named_handed_on(self, name: str) -> bool:
        """Whether a mention of `name` as a binding's name (`_BOUND_NODES`) hands it on
        (`_hands_on`). Review round 2 of the fix loop: a function's name only by its
        identifiers, so `argv.run` does not hand on `function run(t)`; found per name
        (`_Mentions`), and since review round 3 decided once per name."""
        if name not in self._named:
            mentions = self._mentions(name, _BOUND_NODES)
            self._named[name] = (
                mentions is None
                or len(mentions) > MAX_WRAPPER_MENTIONS
                or any(_hands_on(m) for m in mentions)
            )
        return self._named[name]

    def _method_handed_on(self, function: ts.Node, method: str) -> bool:
        """Whether a member read of a method's name hands the method on (review round 3):
        only a read of its own holder (`_holders`: `this`, the object or `exports` it is
        assigned on, the object literal's name, the class or a `new` of it), never a test
        or an update of it (`if (argv.run)`, `stats.run += 1`), so another object's member
        of the same name does not make the wrapper keep every value of its parameter."""
        mentions = self._mentions(method, frozenset({"property_identifier"}))
        if mentions is None or len(mentions) > MAX_WRAPPER_MENTIONS:
            return True
        holders = self._holders(function)
        for mention in mentions:
            member = mention.parent
            if member is None or member.type != "member_expression" or _tested(member):
                continue
            target = member.child_by_field_name("object")
            if holders is not None and target is not None and not _held_by(target, holders):
                continue
            if _hands_on(mention):
                return True
        return False

    def _holders(self, function: ts.Node) -> frozenset[str] | None:
        """The texts of what a method is a member of (`_method_handed_on`): `this`, and the
        object it is assigned on (`exports.run = ...`: `exports`, `module.exports`), the name
        of the object literal it is defined in, or its class's name and the names given a
        `new` of it; None when that can't be told (any member read counts)."""
        names = {"this"}
        node = _outer(function)
        parent = node.parent
        owner: ts.Node | None = None
        if function.type == "method_definition" or (
            parent is not None and parent.type in ("field_definition", "public_field_definition")
        ):
            member = function if function.type == "method_definition" else parent
            body = member.parent if member is not None else None
            owner = body.parent if body is not None else None
            if owner is not None and owner.type in ("class_declaration", "class"):
                return self._class_holders(owner, names)
        if parent is not None and parent.type == "pair":
            owner = parent.parent
        elif function.type == "method_definition":
            owner = function.parent
        if owner is not None and owner.type == "object":
            holder = owner.parent
            if holder is not None and holder.type == "variable_declarator":
                bound = holder.child_by_field_name("name")
                if bound is not None and bound.type == "identifier":
                    return frozenset(names | {_text(bound)})
            if holder is not None and holder.type == "assignment_expression":
                left = holder.child_by_field_name("left")
                text = _text(left).replace(" ", "")
                return frozenset(names | {text, *(_EXPORTS if text in _EXPORTS else ())})
            return None
        if parent is not None and parent.type == "assignment_expression":
            left = parent.child_by_field_name("left")
            target = left.child_by_field_name("object") if left is not None else None
            if target is None:
                return None
            text = _text(target).replace(" ", "")
            if text.endswith(".prototype"):
                return self._class_named(text.removesuffix(".prototype"), names)
            return frozenset(names | {text, *(_EXPORTS if text in _EXPORTS else ())})
        return None

    def _class_holders(self, owner: ts.Node, names: set[str]) -> frozenset[str] | None:
        named = owner.child_by_field_name("name")
        if named is None:
            holder = owner.parent
            if holder is not None and holder.type == "variable_declarator":
                named = holder.child_by_field_name("name")
        if named is None or named.type not in ("identifier", "type_identifier"):
            return None
        return self._class_named(_text(named), names)

    def _class_named(self, name: str, names: set[str]) -> frozenset[str] | None:
        """`this`, the class `name` and each name a `new name(...)` is given to."""
        out = names | {name, f"new{name}()"}
        for mention in self._mentions(name, frozenset({"identifier"})) or []:
            made = mention.parent
            if made is None or made.type != "new_expression":
                continue
            declarator = made.parent
            if declarator is not None and declarator.type == "variable_declarator":
                bound = declarator.child_by_field_name("name")
                if bound is not None and bound.type == "identifier":
                    out.add(_text(bound))
        return frozenset(out)

    def stored_as(self, function: ts.Node) -> set[str]:
        """The properties a function may be called through as a method (`run_commands`,
        review round 2): its method's name (`_method_name`), and for a named function each
        property it is stored as (`{ run }`, `{ go: run }`, `exports.run = run`)."""
        out = {n for n in (_method_name(function),) if n}
        if (name := _name(function)) is None:
            return out
        if name not in self._stored:
            self._stored[name] = frozenset(self._stored_names(name))
        return out | self._stored[name]

    def _stored_names(self, name: str) -> set[str]:
        out: set[str] = set()
        for mention in (self._mentions(name, _BOUND_NODES) or [])[:MAX_WRAPPER_MENTIONS]:
            parent = mention.parent
            if mention.type == "shorthand_property_identifier":
                out.add(name)
            elif parent is not None and parent.type == "pair":
                if _same(mention, parent.child_by_field_name("value")):
                    key = parent.child_by_field_name("key")
                    if key is not None and key.type == "property_identifier":
                        out.add(_text(key))
            elif parent is not None and parent.type == "assignment_expression":
                left = parent.child_by_field_name("left")
                if (
                    _same(mention, parent.child_by_field_name("right"))
                    and left is not None
                    and left.type == "member_expression"
                ):
                    out.add(_text(left.child_by_field_name("property")))
        return out

    def declared(self, function: ts.Node) -> frozenset[str]:
        """The names a function declares: its parameters, its own name for a function
        expression, and the variables and functions its body declares outside nested
        functions."""
        key = _key(function)
        if key in self._declared:
            return self._declared[key]
        names: set[str] = set(self.parameters(function))
        if function.type in ("function_expression", "function", "generator_function"):
            names |= _pattern_names(function.child_by_field_name("name"))
        body = function.child_by_field_name("body")
        stack = list(body.named_children) if body is not None else []
        while stack:
            node = stack.pop()
            if (
                node.type == "variable_declarator"
                or node.type in _DECLARATIONS
                or node.type == "class_declaration"
            ):
                names |= _pattern_names(node.child_by_field_name("name"))
            if node.type in _FUNCTIONS or node.type == "class_body":
                continue
            stack.extend(node.named_children)
        self._declared[key] = frozenset(names)
        return self._declared[key]


_EXPORTS: Final = frozenset({"exports", "module.exports"})
_TEST_OPERATORS: Final = frozenset(
    {"!", "typeof", "void", "===", "!==", "==", "!=", "<", ">", "<=", ">=", "instanceof", "in"}
)
_CONDITIONS: Final = frozenset(
    {"if_statement", "while_statement", "do_statement", "for_statement", "ternary_expression"}
)


def _tested(member: ts.Node) -> bool:
    """Whether a member read is only tested or updated (`if (argv.run)`, `!o.run`,
    `typeof o.run`, `o.run === x`, `stats.run += 1`, `o.run++`), through parentheses and
    `&&`/`||` (review round 3)."""
    node = member
    for _ in range(16):
        parent = node.parent
        if parent is None:
            return False
        kind = parent.type
        if kind == "parenthesized_expression":
            node = parent
            continue
        operator = _text(parent.child_by_field_name("operator"))
        if kind == "binary_expression":
            if operator in _TEST_OPERATORS:
                return True
            if operator not in ("&&", "||"):
                return False
            node = parent
            continue
        if kind == "unary_expression":
            return operator in _TEST_OPERATORS
        if kind in ("update_expression", "augmented_assignment_expression"):
            return True
        if kind in _CONDITIONS:
            return _same(node, parent.child_by_field_name("condition"))
        return False
    return False


def _held_by(target: ts.Node, holders: frozenset[str]) -> bool:
    """Whether a member read's object is one of a method's holders (`_Scopes._holders`)."""
    return "".join(_text(target).split()) in holders


def _hands_on(mention: ts.Node, browser: bool = False) -> bool:
    """Whether a mention of a wrapper's name may hand the wrapper on (`_Scopes.handed_on`):
    not a call, its declaration, an object's property or an export (followed as a method,
    `_Scopes.stored_as`). `browser` (`_Reach._handing_site`, review round 2): in a page an
    object's property or a member assignment does hand it on (`{ handleEvent: go }`,
    `Object.assign(window, { onload: go })`, `el.onsubmit = go`)."""
    parent = mention.parent
    if parent is None:
        return False
    if mention.type == "shorthand_property_identifier":
        return browser
    kind = parent.type
    if browser and kind == "pair":
        return _same(mention, parent.child_by_field_name("value"))
    if mention.type == "property_identifier":
        if kind != "member_expression" or not _same(
            mention, parent.child_by_field_name("property")
        ):
            return False  # a pair's key, a method's name
        mention, parent = parent, parent.parent  # `o.go` read as a whole
        if parent is None:
            return False
        kind = parent.type
    if kind == "call_expression":
        return not _same(mention, parent.child_by_field_name("function"))
    if kind == "member_expression":
        if not _same(mention, parent.child_by_field_name("object")):
            return False
        return _text(parent.child_by_field_name("property")) in _HANDING
    if kind in (
        "function_declaration",
        "generator_function_declaration",
        "function_expression",
        "function",
        "generator_function",
        "method_definition",
        "class_declaration",
        "pair",
        "export_specifier",
        "export_statement",
        "expression_statement",
    ):
        return False
    if kind == "variable_declarator":
        return not _same(mention, parent.child_by_field_name("name"))
    if kind == "assignment_expression":
        left = parent.child_by_field_name("left")
        if _same(mention, left):
            return False
        return browser or left is None or left.type != "member_expression"
    return True


def _pattern_names(node: ts.Node | None) -> set[str]:
    """The names a pattern or parameter list binds (not the names in a default value: an
    over-counted name would hide an outer variable's values)."""
    out: set[str] = set()
    stack = [node] if node is not None else []
    while stack:
        current = stack.pop()
        if current.type in ("identifier", "shorthand_property_identifier_pattern"):
            out.add(_text(current))
        elif current.type in ("assignment_pattern", "object_assignment_pattern"):
            left = current.child_by_field_name("left")
            stack.extend([left] if left is not None else [])
        elif current.type not in _FUNCTIONS:
            stack.extend(current.named_children)
    return out


def _passes_first_parameter(function: ts.Node, call: ts.Node) -> bool:
    """Whether the runner call's command is the function's first parameter (`run(cmd)`)."""
    parameters = function.child_by_field_name("parameters")
    if parameters is None:
        parameter = function.child_by_field_name("parameter")  # `cmd => execSync(cmd)`
    else:
        parameter = parameters.named_children[0] if parameters.named_children else None
    if parameter is not None and parameter.type in ("assignment_pattern", "required_parameter"):
        parameter = parameter.child_by_field_name("left") or parameter.child_by_field_name(
            "pattern"
        )
    arguments = call.child_by_field_name("arguments")
    first = (
        arguments.named_children[0] if arguments is not None and arguments.named_children else None
    )
    return (
        parameter is not None
        and parameter.type == "identifier"
        and first is not None
        and first.type == "identifier"
        and _text(first) == _text(parameter)
    )


def _command_text(call: ts.Node, bound: dict[str, ts.Node]) -> str:
    arguments = call.child_by_field_name("arguments")
    values = arguments.named_children if arguments is not None else []
    if not values:
        return ""
    first = values[0]
    if first.type == "identifier" and _text(first) in bound:
        first = bound[_text(first)]
    words = [literal_text(first)]
    if len(values) > 1 and values[1].type == "array":
        words.extend(literal_text(v) for v in values[1].named_children)
    return " ".join(w for w in words if w)


def literal_text(node: ts.Node) -> str:
    """A string's or template's text as written (substitutions kept as `${...}`), a `+` of
    those (other operands as `…`); `""` for anything else. Iterative: a `+` of 3,000 terms
    (12 KB) is a tree 3,000 deep, and the recursive reader raised `RecursionError` out of
    Stage 3 (review of #8, R8-1)."""
    node = _unwrapped(node)
    if not _plus(node):
        return _leaf_text(node)
    out: list[str] = []
    stack: list[ts.Node | None] = [node]
    while stack:
        current = stack.pop()
        if current is None:
            continue
        current = _unwrapped(current)
        if _plus(current):
            stack += (current.child_by_field_name("right"), current.child_by_field_name("left"))
        else:
            out.append(_leaf_text(current) or "…")
    return "".join(out)


def _unwrapped(node: ts.Node) -> ts.Node:
    while node.type == "parenthesized_expression" and node.named_child_count == 1:
        node = node.named_children[0]
    return node


def _plus(node: ts.Node) -> bool:
    return node.type == "binary_expression" and _text(node.child_by_field_name("operator")) == "+"


def _leaf_text(node: ts.Node) -> str:
    return _text(node)[1:-1] if node.type in ("string", "template_string") else ""


# Calls that reach the network (step 4 W13f, `npm.canary-callback` v2): `fetch(...)`,
# `axios(...)`, `got(...)`, `needle(...)`; a DNS lookup or socket (`dns.lookup`,
# `dns.resolve4`, `net.connect`, `tls.connect`, `createConnection`, `sendBeacon`); and
# `get`/`post`/`put`/`request` on something named like an HTTP client (`https.get`,
# `require("http").request`, `axios.post`). `new WebSocket(...)` and `new XMLHttpRequest()` too.
NETWORK_FUNCTIONS: Final = frozenset({"fetch", "axios", "got", "needle", "request"})
NETWORK_METHODS: Final = frozenset(
    {
        "lookup",
        "resolve4",
        "resolve6",
        "resolveTxt",
        "resolveAny",
        "resolveCname",
        "connect",
        "createConnection",
        "sendBeacon",
    }
)
HTTP_METHODS: Final = frozenset({"get", "post", "put", "request"})
_HTTP_CLIENT: Final = re.compile(
    r"\bhttps?\b|http2|axios|\bgot\b|needle|superagent|undici|\brequest\b", re.IGNORECASE
)
# DNS queries other than `lookup` and the `resolve4`-style names above, on something named
# like DNS (`dns.resolve`, `dns.promises.resolveMx`, `new dns.Resolver()`'s `resolve`, ultrareview
# of #7): read as a method only, so `Promise.resolve` and a router's `resolve` stay out.
_DNS_METHOD: Final = re.compile(r"resolve\w*|reverse|lookup\w*")
_DNS_CLIENT: Final = re.compile(r"\bdns\b|\bResolver\b", re.IGNORECASE)
# The Node modules `npm.canary-callback`'s `NETWORK_USE` accepts (ultrareview of #7): a call into
# one of them that runs at load counts (`_module_call`), whatever its name, except the few that
# only configure, describe or serve (`NOT_NETWORK`).
NETWORK_MODULES: Final = ("http", "https", "http2", "net", "tls", "dns", "dgram")
_NETWORK_MODULE: Final = re.compile(
    r"\(?\s*(?:await\s+)?(?:require|import)\s*\(\s*([\"'`])(?:node:)?(?:"
    + "|".join(NETWORK_MODULES)
    + r")(?:/promises)?\1\s*\)\s*\)?(?:\s*\.\s*[\w$]+)*"
)
_MODULE_NAME: Final = re.compile(r"(?:node:)?(?:" + "|".join(NETWORK_MODULES) + r")(?:/promises)?")
MAX_MODULE_TEXT: Final = 100  # bytes of a `require(...)` read as a module's name (`_module_call`)
NOT_NETWORK: Final = frozenset(
    {
        "createServer",
        "createSecureServer",
        "createSecureContext",
        "setDefaultResultOrder",
        "getDefaultResultOrder",
        "setServers",
        "getServers",
        "isIP",
        "isIPv4",
        "isIPv6",
        "getCiphers",
        "checkServerIdentity",
        "validateHeaderName",
        "validateHeaderValue",
        "setMaxIdleHTTPParsers",
        "setDefaultAutoSelectFamily",
        "getDefaultAutoSelectFamily",
        "setDefaultAutoSelectFamilyAttemptTimeout",
        "getDefaultAutoSelectFamilyAttemptTimeout",
    }
)
_NETWORK_QUERY: Final = """
(call_expression function: (identifier) @name) @call
(call_expression
  function: (member_expression object: (_) @object property: (property_identifier) @name)) @call
(new_expression constructor: (identifier) @name) @call
(call_expression function: (call_expression) @wrapper) @call
"""


_METHOD_CALLS_QUERY: Final = """
(call_expression function: (member_expression property: (property_identifier) @name)) @call
"""
# Local names for a network function (step 4 review fix): `const g = https.get`, `let f =
# fetch`, `const send = axios.post.bind(axios)`, `const { get } = require("https")`.
_ALIAS_QUERY: Final = """
(variable_declarator name: (identifier) @name value: (_) @value)
(assignment_expression left: (identifier) @name right: (_) @value)
(variable_declarator name: (object_pattern) @pattern value: (_) @value)
"""
_IMPORT_QUERY: Final = """
(import_statement (import_clause) @clause source: (string (string_fragment) @source))
"""


@cache
def _network_query(language: ts.Language) -> ts.Query:
    return ts.Query(language, _NETWORK_QUERY)


@cache
def _alias_queries(language: ts.Language) -> tuple[ts.Query, ts.Query]:
    return ts.Query(language, _ALIAS_QUERY), ts.Query(language, _METHOD_CALLS_QUERY)


@cache
def _import_query(language: ts.Language) -> ts.Query:
    return ts.Query(language, _IMPORT_QUERY)


def _network_name(name: str, target: str | None) -> bool:
    """Whether calling `name` (of `target`, an object's text, if a method) reaches the
    network."""
    if target is None:
        return name in NETWORK_FUNCTIONS
    return (
        name in NETWORK_METHODS
        or name in NETWORK_FUNCTIONS
        or (name in HTTP_METHODS and bool(_HTTP_CLIENT.search(target)))
        or (bool(_DNS_METHOD.fullmatch(name)) and bool(_DNS_CLIENT.search(target)))
    )


def _network_value(value: ts.Node, values: _Bindings, depth: int = 0) -> bool:
    """Whether a value is a network function: `fetch`, `https.get`, `x.get.bind(x)`, or what a
    call handed one returns (`promisify(dns.resolveTxt)`: `_wraps`, canary v5); `values`: the
    text names are bound to (`h.get` with `const h = require("https")`). Wrappers are followed
    `MAX_WRAPS` deep; deeper, the value counts as one (it may be: a canary call must not hide
    behind a thousand `promisify(` layers, which raised `RecursionError`)."""
    if value.type == "call_expression":
        callee = value.child_by_field_name("function")
        if callee is None:
            return False
        if (
            callee.type != "member_expression"
            or _text(callee.child_by_field_name("property")) != "bind"
        ):
            if depth >= MAX_WRAPS:
                return True
            return _wraps(value, lambda arg: _network_value(arg, values, depth + 1))
        value = callee.child_by_field_name("object") or value
    if value.type == "identifier":
        return _network_name(_text(value), None)
    if value.type == "member_expression":
        target = value.child_by_field_name("object")
        held = values.held(target) if target is not None else ""
        return _network_name(_text(value.child_by_field_name("property")), held)
    return False


MAX_VALUE_TEXT: Final = 4096  # bytes of a bound value read as text (`_Bindings`)
MAX_BINDINGS: Final = 8  # values kept per name (`_Bindings`, fix loop F3)
MAX_ALIAS_HOPS: Final = 4  # names read through names (`const h = lib`, `lang.taint`)
# Names one name is read through (`_Bindings.readings`, review round 1 of the fix loop: four
# hops hid `a5.get(u)` behind `a1 = a0` ... `a5 = a4`); past it the name may be any client.
MAX_ALIAS_NAMES: Final = 64


class _Bindings(Mapping[str, str]):
    """Each name's bindings (`_ALIAS_QUERY`), as the readers of a name's value need them:
    whether it names an HTTP client (`_HTTP_CLIENT`) or something DNS (`_DNS_CLIENT`), and
    the text of a network module reference (`_NETWORK_MODULE`). Fix loop F2 (U9-9): the text
    of every value was kept, and a value holds the declarations nested in it, so 2,000 nested
    functions (45 KB) held 45 M characters and a 1.2 MB file about 10 GB. A value is read
    once and kept as `reading` gives it; one over `MAX_VALUE_TEXT` bytes is not decoded at
    all (`_Clients` answers for its bytes).

    Fix loop F3 (U9-2): a name is read as every value it is bound to (its first
    `MAX_BINDINGS`), through names bound to names (`MAX_ALIAS_NAMES`), and as its own name, as
    canary v2 read it: v3-v6 read only the first binding, so `let https = null; try { https =
    require("https") } catch {}` or `const lib = require("https"); const https = lib` and then
    `https.get(...)` was no network call. The mapping itself (`values[name]`) is still the
    reading of the first binding."""

    def __init__(self, root: ts.Node) -> None:
        self._nodes: dict[str, list[ts.Node]] = {}
        self._read: dict[tuple[int, int], str] = {}
        self._held: dict[str, tuple[str, ...]] = {}
        self._overflow: set[str] = set()  # names with more client values than are kept
        self._clients = _Clients(root)

    def bind(self, name: str, value: ts.Node) -> None:
        """Keeps the name's first `MAX_BINDINGS` values, and past them (review round 1 of the
        fix loop) each value that reads as a client or a network module, or is a name, up to
        `MAX_BINDINGS` names and `3 * MAX_BINDINGS` readings in all: eight `d = 0;` before
        `d = require("https")` hid the client. A client's value past those makes the name read
        as any client (`_overflow`). Review round 2: past the first values a value is tested
        cheaply (`_client`: the client words found once in the file's bytes, a module only in
        a short text), not read (4 KB decoded and searched twice, again for each nested
        value: a 200 KB chain `d=d=...=0` took 18 s), and a name past the cap of names makes
        the name read as any client too, instead of being dropped."""
        values = self._nodes.setdefault(name, [])
        if len(values) < MAX_BINDINGS:
            values.append(value)
        elif self._client(value):
            if len(values) < 4 * MAX_BINDINGS:
                values.append(value)
            else:
                self._overflow.add(name)
        elif value.type == "identifier":
            if len(values) < 2 * MAX_BINDINGS:
                values.append(value)
            else:
                self._overflow.add(name)

    def _client(self, value: ts.Node) -> bool:
        """Whether a value may be a client or a network module (`bind`), without decoding a
        long one."""
        if value.end_byte - value.start_byte <= MAX_MODULE_TEXT and _NETWORK_MODULE.fullmatch(
            _text(value).strip()
        ):
            return True
        http, dns = self._clients.within(value.start_byte, value.end_byte)
        return http or dns

    def __getitem__(self, name: str) -> str:
        return self.reading(self._nodes[name][0])

    def __iter__(self) -> Iterator[str]:
        return iter(self._nodes)

    def __len__(self) -> int:
        return len(self._nodes)

    def readings(self, node: ts.Node) -> tuple[str, ...]:
        """Every reading of `node`: for a bound name, its own name's and each of its values'
        (a value that is a name read in turn, `MAX_ALIAS_HOPS` deep); else `node`'s."""
        if node.type != "identifier" or (name := _text(node)) not in self._nodes:
            return (self.reading(node),)
        if name in self._held:
            return self._held[name]
        self._held[name] = (self.reading(node),)  # a cycle reads as the name alone
        out: list[str] = [self.reading(node)]
        names, seen = [name], {name}
        while names:
            current = names.pop()
            for value in self._nodes.get(current, ()):
                out.append(self.reading(value))
                inner = _text(value) if value.type == "identifier" else ""
                if current in self._overflow:
                    out.append("http dns")
                if inner in self._nodes and inner not in seen:
                    if len(seen) >= MAX_ALIAS_NAMES:
                        out.append("http dns")  # past the cap: may be any client
                        names.clear()
                        break
                    seen.add(inner)
                    names.append(inner)
        held = tuple(dict.fromkeys(r for r in out if r))
        self._held[name] = held
        return held

    def held(self, node: ts.Node) -> str:
        """What `node` is read as, for a search of client words: its readings together."""
        return " ".join(self.readings(node))

    def module(self, node: ts.Node) -> str | None:
        """The network module reference `node` is (or one of the values it is bound to is),
        as its text; else None."""
        for reading in self.readings(node):
            if _NETWORK_MODULE.fullmatch(reading.strip()):
                return reading.strip()
        return None

    def bound_module(self, name: str) -> str | None:
        """`module` of what the name `name` is bound to (not of its own name)."""
        for value in self._nodes.get(name, ()):
            if (found := self.module(value)) is not None:
                return found
        return None

    def reading(self, node: ts.Node) -> str:
        """`node`'s text where every reader of it gives the same answer: the text of a network
        module reference (its readers take it apart), else `"http"` and/or `"dns"` for the
        client words it holds (its readers only search it for them)."""
        key = (node.start_byte, node.end_byte)
        if key in self._read:
            return self._read[key]
        if node.end_byte - node.start_byte <= MAX_VALUE_TEXT:
            text = _text(node)
            if _NETWORK_MODULE.fullmatch(text.strip()):
                self._read[key] = text
                return text
            http, dns = bool(_HTTP_CLIENT.search(text)), bool(_DNS_CLIENT.search(text))
        else:  # no module reference is that long
            http, dns = self._clients.within(node.start_byte, node.end_byte)
        out = " ".join(word for word, found in (("http", http), ("dns", dns)) if found)
        self._read[key] = out
        return out


class _Clients:
    """Where the file names an HTTP client or DNS (`_HTTP_CLIENT`, `_DNS_CLIENT` over its
    bytes), found once, to tell whether a long value holds one without decoding it."""

    # The two expressions for lower-cased bytes, with each alternative's first letter ahead of
    # its `\\b`, so that the regex engine skips to those letters (2026-12-30: trying `\\b` at
    # every byte, ignoring case, was 0.1 s for each 2 MB). `test_one_walk.py` ties them to
    # `_HTTP_CLIENT` and `_DNS_CLIENT`.
    _HTTP: Final = re.compile(
        rb"h(?<=\bh)ttps?\b|http2|axios|g(?<=\bg)ot\b|needle|superagent|undici|r(?<=\br)equest\b"
    )
    _DNS: Final = re.compile(rb"d(?<=\bd)ns\b|r(?<=\br)esolver\b")

    def __init__(self, root: ts.Node) -> None:
        self._root = root
        self._found: tuple[list[tuple[int, int]], list[tuple[int, int]]] | None = None

    def within(self, start: int, end: int) -> tuple[bool, bool]:
        if self._found is None:
            content, base = (self._root.text or b"").lower(), self._root.start_byte  # file offsets
            self._found = (
                [(base + m.start(), base + m.end()) for m in self._HTTP.finditer(content)],
                [(base + m.start(), base + m.end()) for m in self._DNS.finditer(content)],
            )
        http, dns = self._found
        return _inside(http, start, end), _inside(dns, start, end)


def _inside(spans: list[tuple[int, int]], start: int, end: int) -> bool:
    """Whether one of `spans` (in order, not overlapping) lies within `[start, end)`."""
    i = bisect.bisect_left(spans, (start, -1))
    return i < len(spans) and spans[i][1] <= end


def _network_aliases(root: ts.Node, language: ts.Language) -> tuple[frozenset[str], _Bindings]:
    """The local names (`_ALIAS_QUERY`) bound to a network function, and what each name is
    bound to (its first binding, `_Bindings`), to read an object's name as what it holds."""
    matches = [match for _, match in cursor(_alias_queries(language)[0]).matches(root)]
    values = _Bindings(root)
    for match in matches:
        if "name" in match:
            values.bind(_text(match["name"][0]), match["value"][0])
    names: set[str] = set()
    for match in matches:
        value = match["value"][0]
        if "name" in match:
            if _network_value(value, values):
                names.add(_text(match["name"][0]))
            continue
        source = values.held(value)
        for field in match["pattern"][0].named_children:
            key = field if field.type == "shorthand_property_identifier_pattern" else None
            if field.type == "pair_pattern":
                key = field.child_by_field_name("key")
                bound = field.child_by_field_name("value")
                local = _text(bound) if bound is not None else ""
            else:
                local = _text(key)
            if key is not None and local and _network_name(_text(key), source):
                names.add(local)
    return frozenset(names), values


def _module_names(root: ts.Node, language: ts.Language, values: _Bindings) -> frozenset[str]:
    """The local names bound to a network module (`NETWORK_MODULES`) or to something of one:
    `const dns = require("dns")`, `const p = require("node:dns").promises`, `const { resolve }
    = require("dns")`, `import * as dns from "dns"`, `import { get as g } from "https"`;
    `values` reads a name as what it holds (`const x = require("https"); const { get } = x`).
    A destructured or imported name in `NOT_NETWORK` is left out."""
    names: set[str] = set()
    for name in values:
        value = values.bound_module(name)
        if value is not None and value.rsplit(".", 1)[-1] not in NOT_NETWORK:
            names.add(name)
    for _, match in cursor(_alias_queries(language)[0]).matches(root):
        if "pattern" not in match:
            continue
        if values.module(match["value"][0]) is None:
            continue
        for field in match["pattern"][0].named_children:
            if field.type == "shorthand_property_identifier_pattern":
                key, local = _text(field), _text(field)
            elif field.type == "pair_pattern":
                key = _text(field.child_by_field_name("key"))
                local = _text(field.child_by_field_name("value"))
            else:
                continue
            if key not in NOT_NETWORK and re.fullmatch(r"[\w$]+", local):
                names.add(local)
    for _, match in cursor(_import_query(language)).matches(root):
        if not _MODULE_NAME.fullmatch(_text(match["source"][0])):
            continue
        stack = list(match["clause"][0].named_children)
        while stack:
            node = stack.pop()
            if node.type == "identifier":
                names.add(_text(node))  # `import http from`, `* as http`
            elif node.type == "import_specifier":
                imported = node.child_by_field_name("name")
                if _text(imported) not in NOT_NETWORK:
                    names.add(_text(node.child_by_field_name("alias") or imported))
            else:
                stack.extend(node.named_children)
    return frozenset(names)


def _wraps(call: ts.Node, network: Callable[[ts.Node], bool]) -> bool:
    """Whether `call` is handed a function that `network` says reaches the network, as any of
    its arguments (canary v5): `util.promisify(dns.resolveTxt)`, `callbackify(fetch)`,
    `retry(3, https.get)`. What such a call returns is read as calling it; a wrapper's name
    is the code's own to pick, so none is required."""
    arguments = call.child_by_field_name("arguments")
    return arguments is not None and any(network(a) for a in arguments.named_children)


def _module_call(callee: ts.Node, modules: frozenset[str]) -> bool:
    """Whether a call of `callee` calls into a network module (`_module_names`): the name of
    one of its functions (`resolve(h)`), or a method of the module or of something of it
    (`dns.resolve`, `dns.promises.resolve`, `require("dgram").createSocket`), not one in
    `NOT_NETWORK`."""
    if callee.type == "identifier":
        return _text(callee) in modules
    if callee.type != "member_expression":
        return False
    if _text(callee.child_by_field_name("property")) in NOT_NETWORK:
        return False
    node = callee.child_by_field_name("object")
    while node is not None and node.type == "member_expression":
        node = node.child_by_field_name("object")
    if node is None:
        return False
    if node.type == "identifier":
        return _text(node) in modules
    # `require("dns")`, `(await import("dns"))`: short, so a long chain's root isn't decoded
    return (
        node.type in ("call_expression", "parenthesized_expression")
        and node.end_byte - node.start_byte <= MAX_MODULE_TEXT
        and bool(_NETWORK_MODULE.fullmatch(_text(node).strip()))
    )


def network_calls(root: ts.Node, language: ts.Language) -> Iterator[ts.Node]:
    """Each call that reaches the network (`NETWORK_FUNCTIONS`, `NETWORK_METHODS`, an HTTP
    client's `HTTP_METHODS`, `new WebSocket`/`XMLHttpRequest`, or a local name bound to one of
    them, `_network_aliases`) and runs at load, in source order. A method, or a function held
    in an object, runs at load when a call of its name as a method runs (`o.run()`).

    Since the ultrareview of #7 (`npm.canary-callback` v4) also: a DNS query on something
    named like DNS (`dns.resolve`, `resolveMx`, `reverse`, a `Resolver`'s), and any call into a
    network module the file binds or requires (`_module_names`, `_module_call`): a `dgram`
    socket, `require("dns").resolve`, an imported `get`. v2-v3 knew only a list of names, so
    `dns.resolve(id + ".x.y")` or `dgram.createSocket("udp4").send(...)` at load counted as no
    network call. Since canary v5 (its re-review) also a call of what a call handed a network
    function returns (`_wraps`: `util.promisify(dns.resolveTxt)(h)`), directly or by name."""
    methods = _alias_queries(language)[1]
    reach = _Reach(root, language, methods=methods, handed=True)
    local, values = _network_aliases(root, language)
    modules = _module_names(root, language, values)
    for _, match in sorted(
        cursor(_network_query(language)).matches(root),
        key=lambda m: m[1]["call"][0].start_byte,
    ):
        call = match["call"][0]
        if "wrapper" in match:  # `promisify(dns.resolveTxt)(h)` (canary v5)
            network = _wraps(
                match["wrapper"][0],
                lambda arg: (
                    _network_value(arg, values)
                    or (arg.type == "identifier" and _text(arg) in local)
                    or (arg.type == "member_expression" and _module_call(arg, modules))
                ),
            )
            if network and reach.runs(call):
                yield call
            continue
        name = _text(match["name"][0])
        target = match.get("object")
        if call.type == "new_expression":
            network = name in ("WebSocket", "XMLHttpRequest")
        elif target is None:
            network = name in NETWORK_FUNCTIONS or name in local
        else:
            network = _network_name(name, values.held(target[0]))
        if not network and call.type == "call_expression":
            callee = call.child_by_field_name("function")
            network = callee is not None and _module_call(callee, modules)
        if network and reach.runs(call):
            yield call
