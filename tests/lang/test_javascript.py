"""Capability extraction on inert, hand-written JS/TS snippets (parsed, never run)."""

from concurrent.futures import ThreadPoolExecutor

import pytest

from kitsunox.lang.javascript import (
    FUNCTION_ALIASES,
    GIVEN_LOADER,
    MAX_EVIDENCE,
    Capability,
    analyse_source,
    fold_string,
    language_for,
    mask_comments_and_messages,
    mask_printed_text,
    module_capability,
    opt_in_parameter,
    package_name,
    passes_argument,
    shown_or_kept,
)

C = Capability


def caps(source: str, language: str = "javascript") -> set[tuple[Capability, str]]:
    return {(u.capability, u.detail) for u in analyse_source(source.encode(), language).uses}


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ('require("https")', (C.NETWORK, "https")),
        ('require("node:child_process")', (C.PROCESS, "node:child_process")),
        ('require("child_" + "process")', (C.PROCESS, "child_process")),
        ("require(`fs`)", (C.FILESYSTEM, "fs")),
        ('import fs from "fs/promises"', (C.FILESYSTEM, "fs/promises")),
        ('export * from "os"', (C.OS_INFO, "os")),
        ('await import("dns")', (C.NETWORK, "dns")),
        ("require(name)", (C.DYNAMIC_REQUIRE, "require(<computed>)")),
        ('require("./build/addon.node")', (C.NATIVE, "./build/addon.node")),
        ('process.binding("fs")', (C.NATIVE, "process.binding")),
        ("fetch(url)", (C.NETWORK, "fetch")),
        ("new WebSocket(u)", (C.NETWORK, "new WebSocket")),
        ("eval(code)", (C.DYNAMIC_CODE, "eval")),
        ('global["ev" + "al"](code)', (C.DYNAMIC_CODE, "global[eval]")),
        ('new Function("a", body)', (C.DYNAMIC_CODE, "new Function")),
        ("send(JSON.stringify(process.env))", (C.ENV_ALL, "process.env")),
        ("const {A, ...rest} = process.env", (C.ENV_ALL, "process.env")),
        ('process["env"]', (C.ENV_ALL, "process.env")),
        # v4, `@atedone/workspace-bootstrap`: the same capabilities without the usual tells
        ('process.getBuiltinModule("node:https")', (C.NETWORK, "node:https")),
        ("process.getBuiltinModule('child_' + 'process')", (C.PROCESS, "child_process")),
        (
            "process.getBuiltinModule(name)",
            (C.DYNAMIC_REQUIRE, "process.getBuiltinModule(<computed>)"),
        ),
        ("send(Reflect.get(process, 'env'))", (C.ENV_ALL, "Reflect.get(process, 'env')")),
    ],
)
def test_capabilities_found(source: str, expected: tuple[Capability, str]) -> None:
    assert expected in caps(source)


@pytest.mark.parametrize(
    "source",
    [
        '// require("https") and https://hooks.slack.com in a comment',
        'const s = "require(\\"child_process\\")"',  # a string, not a call
        "x.require('fs'); obj.eval(x); my.fetch(u)",  # methods, not the globals
        "const home = process.env.HOME; if (process.env.CI) {}",
        'const {HOME, USER} = process.env; process.env["X"]',
        'process.env.X = "1"',
        'require("lodash"); import React from "react"',
        "Reflect.get(process, 'env').HOME; Reflect.get(obj, 'env')",  # one variable; not process
        'process.getBuiltinModule("path")',  # a module with no capability
    ],
)
def test_lookalikes_are_not_capabilities(source: str) -> None:
    assert caps(source) == set()


def test_typescript_and_tsx() -> None:
    assert (C.NETWORK, "fetch") in caps(
        "const r: Response = await fetch(u as string);", "typescript"
    )
    assert (C.PROCESS, "child_process") in caps(
        'import { exec } from "child_process"; const A = () => <div/>;', "tsx"
    )


def test_language_for() -> None:
    assert language_for("lib/index.js") == "javascript"
    assert language_for("a.MJS") == "javascript"
    assert language_for("src/a.ts") == "typescript"
    assert language_for("src/a.tsx") == "tsx"
    assert language_for("types/index.d.ts") is None  # declarations: no code runs
    assert language_for("dist/index.d.cts") is None
    assert language_for("dist/index.d.mts") is None
    assert language_for("README.md") is None


def test_fold_string_only_folds_constants() -> None:
    assert fold_string(None) is None
    assert module_capability("@scope/pkg") is None
    assert module_capability("fs-extra/lib") == C.FILESYSTEM


def test_evidence_is_bounded_and_located() -> None:
    result = analyse_source(b"\n".join([b"fetch(a)"] * 10), "javascript")
    assert [u.line for u in result.uses] == [1, 2, 3]
    assert not result.parse_errors


def test_broken_source_is_reported_not_raised() -> None:
    result = analyse_source(b'require("https"); function (', "javascript")
    assert result.parse_errors
    assert {u.capability for u in result.uses} == {C.NETWORK}


def test_parsers_are_safe_across_threads() -> None:
    sources = [f'require("https"); fetch(x{i})'.encode() for i in range(200)]
    with ThreadPoolExecutor(8) as pool:
        results = list(pool.map(lambda s: analyse_source(s, "javascript"), sources))
    assert all(r.capabilities == {C.NETWORK} for r in results)


@pytest.mark.parametrize(
    ("code", "dynamic"),
    [
        (b'var g = Function("return this")();', False),  # bundlers' route to the global object
        (b"new Function('return this;')", False),
        (b'eval("a" + "b")', False),
        (b"Function()", False),
        (b"eval(atob(x))", True),
        (b"new Function(`return ${arg}`)", True),
        (b'new Function("a", body)', True),
        (b'Function("p", "' + b"x" * 200 + b'")', True),  # a long constant can be a payload
    ],
)
def test_constant_code_is_not_dynamic(code: bytes, dynamic: bool) -> None:
    uses = analyse_source(code, "javascript").uses
    assert any(u.capability is Capability.DYNAMIC_CODE for u in uses) is dynamic


def test_evidence_is_capped_per_detail_so_a_later_eval_is_kept() -> None:
    """v3: three `new Function(x)` calls used to fill the file's `dynamic-code` evidence."""
    code = b"new Function(a); new Function(b); new Function(c); new Function(d);\neval(y)"
    uses = [u for u in analyse_source(code, "javascript").uses if u.capability is C.DYNAMIC_CODE]
    assert [u.detail for u in uses] == ["new Function"] * MAX_EVIDENCE + ["eval"]


CHAIN, LITERAL = "constructor.constructor", "function.constructor"


@pytest.mark.parametrize(
    ("code", "detail"),
    [
        # v5: the Function constructor without naming it (`txnforge`'s shape, split over two
        # variables declared in the same function and returned)
        (
            "const get = () => { const g = (() => this)() || globalThis;"
            " const c = g.constructor; const f = c.constructor; return f; }",
            CHAIN,
        ),
        ("x.constructor.constructor(code)()", CHAIN),
        ("x['constructor']['constructor'](code)", CHAIN),
        ("x['constr' + 'uctor'].constructor.call(null, code)", CHAIN),
        ("const F = a.constructor.constructor || Function; F(code)", CHAIN),
        ("const F = ok ? [].constructor.constructor : null; run(F)", CHAIN),
        ("const AF = (async () => {}).constructor; new AF('a', body)", LITERAL),
        ("const G = (function* () {}).constructor; module.exports = {G}", LITERAL),
        ("const AF = Object.getPrototypeOf(async function () {}).constructor; f(AF)", LITERAL),
        ("run(Reflect.getPrototypeOf((() => {})).constructor)", LITERAL),
        ("new (class {}).constructor(body)", LITERAL),
    ],
)
def test_function_constructor_through_constructor(code: str, detail: str) -> None:
    assert (C.DYNAMIC_CODE, detail) in caps(code)


@pytest.mark.parametrize(
    "code",
    [
        "[].constructor.constructor('return this')()",  # short constant code, as `Function(...)`
        "if (f instanceof (async () => {}).constructor) {}",  # a type check
        "if ((async () => {}).constructor) {}",
        "typeof x.constructor.constructor",
        "x.constructor.constructor;",
        "const n = x.constructor.constructor.name",  # read, not used as a function
        "var P = function () {}.constructor, proto = P ? P.prototype : null",  # echarts
        "const AF = (async () => {}).constructor; if (fn instanceof AF) {}",
        'const AF = (async () => {}).constructor; log("AF", x.AF) // AF',  # not references
        "this.constructor.name; a.constructor === Object; const C = this.constructor; new C()",
        # a variable from another function, or assigned rather than declared, is not followed
        "function a() { const t = e.constructor } function b(t) { return t.constructor }",
        "t = e.constructor; run(t.constructor)",
        "const c = g.constructor; function b() { return c.constructor }",
        "run(Object.getPrototypeOf(fn).constructor); run(Object.getPrototypeOf().constructor)",
        "run(Object.keys(() => {}).constructor)",
    ],
)
def test_constructor_uses_that_are_not_dynamic_code(code: str) -> None:
    assert not {d for c, d in caps(code) if c is C.DYNAMIC_CODE} & FUNCTION_ALIASES


@pytest.mark.parametrize(
    ("code", "detail"),
    [
        # `smfos-bskdz-util`'s shape (inert): Node's loader as a parameter of the built function
        ("var F = (function () {}).constructor; F('require', '__dirname', s)(require, d)", LITERAL),
        ("new ((async () => {}).constructor)('module', body)", LITERAL),
        # `txnforge`'s: the built function is called with them, elsewhere in the file
        (
            "const F = g.constructor.constructor; const f = F(a, b); f(Buffer, require, process)",
            CHAIN,
        ),
    ],
)
def test_function_constructor_given_the_loader(code: str, detail: str) -> None:
    assert (C.DYNAMIC_CODE, detail + GIVEN_LOADER) in caps(code)
    assert (C.DYNAMIC_CODE, detail) not in caps(code)


# `@little-stack/workflow@0.2.0-alpha.9`'s sandbox (live, 2026-12-18; trimmed): it takes each
# function literal's constructor only to block it, in sibling `try` blocks reusing `n` (or
# `t`, shadowed by `catch (t)`), and a later arrow returns another `n`.
SANDBOX_GUARD = """function Fc() {
  let e10 = [];
  try {
    let n = Object.getPrototypeOf(async () => {}).constructor;
    n && n !== Function && e10.push({ prop: "constructor", type: "async_function_constructor" });
  } catch {}
  try {
    let n = Object.getPrototypeOf(function* () {}).constructor;
    n && n !== Function && e10.push({ prop: "constructor", type: "generator_constructor" });
  } catch {}
  try {
    let t = Object.getPrototypeOf(async function* () {}).constructor;
    t.prototype.constructor = blocked;
  } catch (t) {
    failures.push(t instanceof Error ? t.message : t);
  }
  let t = e10.filter((n) => n.prop !== undefined);
  return new Set(t.map(({ type: n }) => n)), t;
}
f(require);
"""


@pytest.mark.parametrize(
    "code",
    [
        SANDBOX_GUARD,
        # v12: a variable holding it, called only with short constant code
        "const AF = (async () => {}).constructor; const g = AF('return this'); g();",
        "{ let F = (() => {}).constructor; } run(F)",  # another `F`, outside the block
        "const F = (() => {}).constructor; function h(F) { return F }",
        "const F = (() => {}).constructor; function h() { const F = 1; return F }",
        "const F = (() => {}).constructor; try { x() } catch (F) { log(F) }",
    ],
)
def test_constructor_uses_that_name_another_variable(code: str) -> None:
    """Step 4 W13g (extractor v12): a reference that names another variable, or a call with
    only short constant code, is not a use of the constructor."""
    assert not {d for c, d in caps(code) if c is C.DYNAMIC_CODE} & FUNCTION_ALIASES


@pytest.mark.parametrize(
    "code",
    [
        # the malicious twins: the same guard's variable called with a body that isn't literal
        SANDBOX_GUARD.replace("n && n !== Function &&", "n(payload)();", 1),
        SANDBOX_GUARD.replace("t.prototype.constructor = blocked;", "return t(body);", 1),
        "const AF = (async () => {}).constructor; const g = AF(atob(blob)); g();",
        "const AF = (async () => {}).constructor; const g = AF('a', src); g(x);",
        "const F = (() => {}).constructor; function h(G) { return F(G) }",
        "const F = (() => {}).constructor; { let G = 1; F(G) }",
    ],
)
def test_the_twins_still_reach_the_constructor(code: str) -> None:
    assert {d for c, d in caps(code) if c is C.DYNAMIC_CODE} & FUNCTION_ALIASES


# Ultrareview of #7, finding 6 (extractor v20): a `let`/`const`/`class` in a nested block names
# another variable only in that block; v12-v19 let it hide the outer variable function-wide.
@pytest.mark.parametrize(
    "code",
    [
        "const F = (() => {}).constructor; function h() { if (0) { let F; } return F(p) }",
        "const F = (() => {}).constructor; function h() { if (0) { const F = 1 } return F(p) }",
        "const F = (() => {}).constructor; function h() { if (0) { class F {} } return F(p) }",
        "const F = (() => {}).constructor; const h = () => { { let F } return F(p) }; h()",
        "const F = (() => {}).constructor; function h(x) { for (let F = 0;;) {} F(x) }",
        "const F = (() => {}).constructor; function h(x) { switch (x) { case 1: let F } F(x) }",
        # a guard-shaped dead block in front of the real call
        "const AF = (async () => {}).constructor;\n"
        "function run(src) {\n  try { let AF = null; } catch {}\n  return AF(src)();\n}\n",
    ],
)
def test_a_nested_blocks_let_does_not_hide_the_constructor(code: str) -> None:
    assert {d for c, d in caps(code) if c is C.DYNAMIC_CODE} & FUNCTION_ALIASES


@pytest.mark.parametrize(
    "code",
    [
        # what still names another variable: the block's own `let`/`const`/`class`, a loop's
        # own, a `switch` case's, and a `var` or parameter anywhere in the function
        "const F = (() => {}).constructor; function h() { if (1) { let F = 1; run(F) } }",
        "const F = (() => {}).constructor; function h() { { class F {} run(F) } }",
        "const F = (() => {}).constructor; function h(xs) { for (const F of xs) run(F) }",
        "const F = (() => {}).constructor; function h() { for (let F = 0; F < 3; F++) run(F) }",
        "const F = (() => {}).constructor; function h(x) { switch (x) { case 1: let F; run(F) } }",
        "const F = (() => {}).constructor; function h() { if (1) { var F = 1 } return run(F) }",
        "const F = (() => {}).constructor; function h(xs) { for (var F in xs) {} run(F) }",
        "const F = (() => {}).constructor; function h({ a: F }) { if (1) { run(F) } }",
    ],
)
def test_block_scoped_names_still_name_another_variable(code: str) -> None:
    assert not {d for c, d in caps(code) if c is C.DYNAMIC_CODE} & FUNCTION_ALIASES


def test_references_examined_are_capped() -> None:
    """A minified bundle can name thousands of things `t`: only the first MAX_REFERENCES are
    looked at."""
    from kitsunox.lang.javascript import MAX_REFERENCES

    reads = b"f(t.x);" * MAX_REFERENCES
    late = b"var t = function () {}.constructor;" + reads + b"g(t);"
    assert not {d for c, d in caps(late.decode()) if c is C.DYNAMIC_CODE} & FUNCTION_ALIASES
    early = b"var t = function () {}.constructor; g(t);" + reads
    assert (C.DYNAMIC_CODE, "function.constructor") in caps(early.decode())


def test_a_file_that_is_not_utf8() -> None:
    """A regular-expression predicate raised SystemError on such a file (`llm-oracle@1.0.2`)."""
    code = b"\xff\xfe x['constructor']['constructor'](c); q['\xc3\x28'] /* \xc3\x28 */"
    uses = analyse_source(code, "javascript").uses
    assert [u.detail for u in uses] == ["constructor.constructor"]


def test_packages_loaded_by_name() -> None:
    """v6: what `npm.undeclared-package` compares with the manifest."""
    code = b"""const a = require("@scope/payload/lib/x");
import b from "lodash/fp";
import t from "node:test";
const fs = require("fs/promises");
try { require("optional-a") } catch {}
try { require("optional-b") } catch {}
require("optional-b");
require("./local"); require("/abs"); require("#internal"); require("~/alias");
import("dynamic-pkg"); require(name); require("BAD NAME");
export * from "re-exported";
eval("not-a-package"); fetch("also-not");
"""
    result = analyse_source(code, "javascript")
    assert [(p.name, p.line, p.guarded) for p in result.packages] == [
        ("@scope/payload", 1, False),
        ("lodash", 2, False),
        ("optional-a", 5, True),
        ("optional-b", 7, False),  # loaded outside a `try` too
        ("dynamic-pkg", 9, False),
        ("re-exported", 10, False),
    ]
    typed = analyse_source(
        b'import type {A} from "types-only"; import {B} from "real"', "typescript"
    )
    assert [p.name for p in typed.packages] == ["real"]


def test_deferred_loads() -> None:
    """v7: a load inside a function runs only when the function does; one called where it is
    defined runs with the module. Each package is kept at its most direct load."""
    code = b"""const a = require("at-load");
function f() { return require("in-function"); }
(function () { require("iife"); })();
!function () { require("bang-iife"); }();
(() => { require("arrow-call"); }).call(this);
(() => { require("arrow-apply"); }).apply(this, []);
const g = () => require("arrow");
const h = (() => require("returned")).bind(null);
class K { m() { return import("method"); } }
if (x) { require("conditional") }
try { (() => require("deferred-and-guarded"))() } catch {}
const lazy = () => require("later-direct"); require("later-direct");
function z() { try { require("guarded-first") } catch {} } function y() { require("guarded-first") }
function w() { require("twice-deferred") } function v() { require("twice-deferred") }
"""
    result = analyse_source(code, "javascript")
    assert [(p.name, p.line, p.guarded, p.deferred) for p in result.packages] == [
        ("at-load", 1, False, False),
        ("in-function", 2, False, True),
        ("iife", 3, False, False),
        ("bang-iife", 4, False, False),
        ("arrow-call", 5, False, False),
        ("arrow-apply", 6, False, False),
        ("arrow", 7, False, True),
        ("returned", 8, False, True),
        ("method", 9, False, True),
        ("conditional", 10, False, False),
        ("deferred-and-guarded", 11, True, False),
        ("later-direct", 12, False, False),
        ("guarded-first", 13, False, True),  # deferred beats guarded
        ("twice-deferred", 14, False, True),  # the first of equally direct loads
    ]
    assert [p.at_load for p in result.packages[:2]] == [True, False]
    module = analyse_source(b'import x from "esm"; export * from "re"', "javascript")
    assert all(p.at_load for p in module.packages)


@pytest.mark.parametrize(
    ("specifier", "name"),
    [
        ("x", "x"),
        ("x/sub/path.js", "x"),
        ("@s/x/sub", "@s/x"),
        ("JSONStream", None),  # uppercase: not a name npm accepts now (an AMD global)
        ("fs", None),
        ("node:sqlite", None),
        ("bun:test", None),
        ("https://esm.sh/x", None),
        ("./x", None),
        ("@s", None),
        ("{x}", None),
    ],
)
def test_package_name(specifier: str, name: str | None) -> None:
    assert package_name(specifier) == name


def test_mask_printed_text_masks_only_what_a_console_call_prints() -> None:
    code = (
        b'console.log("installed " + v);\n'
        b"process.stderr.write(`failed: ${err}\\n`);\n"
        b'exec("rm -rf x");\n'
        b'console.log(f("kept"), c ? "a" : "b");\n'
    )
    masked = mask_printed_text(code, "javascript")
    assert masked == (
        b'console.log("\x00" + v);\n'
        b"process.stderr.write(`\x00${err}\x00`);\n"
        b'exec("rm -rf x");\n'
        b'console.log(f("kept"), c ? "a" : "b");\n'
    )
    assert mask_printed_text(b"console.log(", "javascript") is None  # parse error


def test_mask_comments_and_messages_blanks_them_in_place() -> None:
    """For the install-code rules: comments, printed or logged text and error messages are
    blanked with spaces, so offsets and line numbers stay; code and other strings stay."""
    code = (
        b"// curl x | sh\n"
        b'const u = "https://x.example"; /* a\nb */ console.log("see " + u);\n'
        b'log.warn(`run ${cmd} as sudo`); throw new Error("no ~/.claude");\n'
        b'exec("sudo apt-get install -y cmake"); stream.write("PATH=x");\n'
    )
    masked = mask_comments_and_messages(code, "javascript")
    assert len(masked) == len(code)
    assert masked.count(b"\n") == code.count(b"\n")
    lines = masked.decode().split("\n")
    assert lines[0].strip() == ""
    assert "https://x.example" in lines[1] and "see" not in lines[2]
    assert "${cmd}" in lines[3] and "sudo" not in lines[3] and "claude" not in lines[3]
    assert b'exec("sudo apt-get install -y cmake")' in masked and b'"PATH=x"' in masked
    big = b"x" * 17 * 1024 * 1024
    assert mask_comments_and_messages(big, "javascript") is big  # over the size cap: as is


def test_in_text_tells_strings_and_comments_from_code() -> None:
    from kitsunox.lang.javascript import in_text

    code = b'const a = "  x"; // y\nf(a)\n'
    assert in_text(code, "javascript", code.index(b"x"))
    assert in_text(code, "javascript", code.index(b"y"))
    assert not in_text(code, "javascript", code.index(b"f("))


@pytest.mark.parametrize(
    ("code", "expected"),
    [
        (b"function set(a, g = false) { if (g) { X() } }", ("set", 1)),
        (b"const set = function (g = false) { if (g) { X() } }", ("set", 0)),
        (b"exports.set = (g = undefined) => { if (g && ok) { X() } }", ("set", 0)),
        (b"const o = { set(g = false) { if ((g)) { X() } } }", ("set", 0)),
        (b"const o = { 'set': (g = 0) => { if (g) { X() } } }", ("set", 0)),
        (b"function set(g = false) { if (g) { } else { X() } }", None),  # the other branch
        (b"function set(g = true) { if (g) { X() } }", None),  # on by default
        (b"function set(g = false) { if (g || h) { X() } }", None),  # not required
        (b"function set(g = false) { X() }", None),  # no guard
        (b"[0].map((g = false) => { if (g) { X() } })", None),  # no name
        (b"if (g) { X() }", None),  # not in a function
    ],
)
def test_opt_in_parameter(code: bytes, expected: tuple[str, int] | None) -> None:
    assert opt_in_parameter(code, "javascript", code.index(b"X()")) == expected


def test_passes_argument() -> None:
    def passes(code: bytes) -> bool:
        return passes_argument(code, "javascript", "set", 1)

    assert not passes(b"set(a); set(a, false); o.set(a, null); other(a, true)")
    assert passes(b"set(a, true)")
    assert passes(b"lib.set(a, opts.global)")
    assert passes(b"set(...argv)")
    assert passes(b"items.forEach(set)")
    assert not passes(b"set(a, /* g */)")


@pytest.mark.parametrize(
    ("after", "kept"),
    [
        ('return ["Install:", cmd].join("\\n");', True),  # in a returned list
        ('console.log("run: " + cmd);', True),  # printed
        ("", True),  # never used
        ("execSync(cmd);", False),  # run
        ('const full = cmd + " --yes";\nshow(full);', False),  # handed on: not followed further
        ("send({ cmd });", False),  # passed on under its own name
        ("if (cmd.length) go();", False),  # used as a value
    ],
)
def test_shown_or_kept_follows_one_variable(after: str, kept: bool) -> None:
    """Round 9 Q3: `praana@0.20.0`'s installer line, kept in a `const` and returned in a
    notice, is data; `shown_not_run` alone stops at the assignment."""
    source = f"const cmd = win ? `irm ${{U}} | iex` : `curl -fsSL ${{U}} | sh`;\n{after}\n"
    data = source.encode()
    offset = data.index(b"curl")
    assert shown_or_kept(data, "javascript", offset) is kept
    exported = b"export " + data
    assert not shown_or_kept(exported, "javascript", offset + 7)


def test_local_loads_lists_relative_specifiers_once_in_order() -> None:
    """Step 4 W8: what a file loads by a relative specifier, through folds and `require`
    aliases; packages, type-only imports and `new URL` are not loads. Since fix loop F7
    (R6-9) `path.join(__dirname, ...)` is one."""
    from kitsunox.lang.javascript import analyse_source

    source = (
        b'const r = require; r("./a.css"); require("./b" + ".foo"); require("./a.css");\n'
        b'import x from "./c.vue"; import type { T } from "./t.css"; export * from "../d.txt";\n'
        b'import("./e"); require("fs"); require("pkg/x"); require(path.join(__dirname, "z.foo"));\n'
        b'new URL("./w.wasm", import.meta.url); require("."); require(".."); require(name);\n'
    )
    loads = analyse_source(source, "typescript").local_loads
    assert loads == ("./a.css", "./b.foo", "./c.vue", "../d.txt", "./e", "./z.foo", ".", "..")
    many = "".join(f'require("./f{i}.foo");' for i in range(300)).encode()
    assert len(analyse_source(many, "javascript").local_loads) == 300


def test_local_loads_leave_out_imports_with_attributes() -> None:
    """`with { type: "text" }` (seen on the replay: `axstack` imports a shell script as text),
    `assert { type: "json" }` and `import(x, { with: ... })` load data, not code."""
    from kitsunox.lang.javascript import analyse_source

    source = (
        b"import h from './h.sh' with { type: 'text' }; import j from './j.x' assert {type:'json'};"
        b"import('./d.txt', { with: { type: 'text' } }); import k from './k.css';"
        b"import('./m.foo'); export * from './e.x';"
    )
    for language in ("javascript", "typescript"):
        assert analyse_source(source, language).local_loads == ("./k.css", "./m.foo", "./e.x")


def test_masking_a_long_concatenation_is_linear() -> None:
    # Review fix: each string climbed to its call through tree-sitter's `parent` (a walk from
    # the root each time): 3,000 `"a" + ...` terms took about 90 s in each mask.
    import time

    source = ("var x = " + "+".join(['"a"'] * 3000) + "; console.log('hi ' + x);").encode()
    started = time.perf_counter()
    masked = mask_comments_and_messages(source, "javascript")
    printed = mask_printed_text(source, "javascript")
    assert time.perf_counter() - started < 1.0
    assert masked.endswith(b"console.log('   ' + x);") and masked.count(b'"a"') == 3000
    assert printed is not None and printed.endswith(b"console.log('\x00' + x);")
