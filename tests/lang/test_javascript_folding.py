"""Step 4 W5 in the extractor: split strings, escapes and `const` names read as their plain
twins, and the strings that exist only after folding (inert snippets, parsed, never run)."""

import pytest

from kitsunox.lang.javascript import (
    EXTRACTOR_VERSION,
    MAX_FOLDED_CHARS,
    MAX_FOLDED_STRINGS,
    Capability,
    analyse_source,
)

C = Capability


def caps(source: str, language: str = "javascript") -> set[tuple[Capability, str]]:
    return {(u.capability, u.detail) for u in analyse_source(source.encode(), language).uses}


def test_extractor_version() -> None:
    assert EXTRACTOR_VERSION == 25  # fix loop F5: agent-config home forms, writes by entry


# Each probe of `scratch-step4/bypass-ideas/scripts/bypass2.py` (section 4) and the plain code
# it hides: the same capabilities. `[eval]`-style details name how the global was reached.
TWINS = [
    ('const cp=require("child_"+"process");cp.exec("id");', 'require("child_process")'),
    ('globalThis["fet"+"ch"]("https://e.example.invalid");', 'globalThis["fetch"](u)'),
    (
        'const p=globalThis["pro"+"cess"];const e=p["en"+"v"];JSON.stringify(e);',
        "JSON.stringify(process.env)",
    ),
    ('const m=["child","process"].join("_");require(m).exec("id");', 'require("child_process")'),
    (
        'require("ssecorp_dlihc".split("").reverse().join("")).exec("id");',
        'require("child_process")',
    ),
    (
        "require(String.fromCharCode(99,104,105,108,100,95,112,114,111,99,101,115,115))",
        'require("child_process")',
    ),
    ('const a="child";require(`${a}_process`).exec("id");', 'require("child_process")'),
    ('const a="child_",b="process";require(a+b).exec("id");', 'require("child_process")'),
    ('require(atob("Y2hpbGRfcHJvY2Vzcw==")).exec("id");', 'require("child_process")'),
    (
        'require(Buffer.from("6368696c645f70726f63657373", "hex").toString())',
        'require("child_process")',
    ),
    ('require("\\x63hild_process").exec("id");', 'require("child_process")'),
    ('require("child\\u005fprocess").exec("id");', 'require("child_process")'),
    ('require("\\u{68}ttps").get(u);', 'require("https").get(u);'),
    ('require("\\150ttps").get(u);', 'require("https").get(u);'),
    ('const r=require;r("child_process").exec("id");', 'require("child_process")'),
    ('const m=module;m.require("child_process");', 'module.require("child_process")'),
    ('module.require("child_process");', 'require("child_process")'),
    ('global["req"+"uire"]("child_process");', 'require("child_process")'),
    ('process.mainModule.require("child_process");', 'require("child_process")'),
    ("send(globalThis.process.env);", "send(process.env);"),
    ("const g=globalThis;send(g.process.env);", "send(process.env);"),
    ("const p=process;const q=p;send(q.env);", "send(process.env);"),
    ("const p=process;p.binding('fs');", "process.binding('fs');"),
    ('const p=process;p.getBuiltinModule("https");', 'require("https")'),
    ("const p=require('process');send(p.env);", "send(process.env);"),
    ("const p=process;send(Reflect.get(p, 'e'+'nv'));", "send(Reflect.get(process, 'env'))"),
    ('process[["e","nv"].join("")]', "process.env"),
    ("const g=globalThis;g.eval(code);", "globalThis.eval(code);"),
]


@pytest.mark.parametrize(("probe", "twin"), TWINS)
def test_probe_has_its_plain_twins_capabilities(probe: str, twin: str) -> None:
    assert {c for c, _ in caps(probe)} == {c for c, _ in caps(twin)}
    assert caps(probe) <= caps(twin) | {(C.DYNAMIC_CODE, "globalThis[eval]")}


@pytest.mark.parametrize(
    "source",
    [
        "const p = process;\nfunction f(p) { return p.env }",  # the parameter hides it
        "const p = process;\nfunction f() { const p = {}; return p.env }",
        "let p = process; send(p.env);",  # only `const` names are followed
        "var r = require; r('child_process');",
        "const p = process; send(p.env.HOME);",  # one variable, not the environment
        "const r = require; r.resolve('child_process');",
        "const w = window; w.process.env;",  # a browser global leads to nothing of Node's
        "const m = module; m.exports = {};",
    ],
)
def test_names_that_are_not_aliases(source: str) -> None:
    assert caps(source) == set()


def test_alias_uses_are_located_at_the_use() -> None:
    result = analyse_source(b"const p = process;\n\nsend(p.env);\n", "javascript")
    (use,) = result.uses
    assert (use.capability, use.detail, use.line) == (C.ENV_ALL, "process.env", 3)


def test_a_constant_specifier_is_a_package_load_not_dynamic() -> None:
    """`const specifier = 'playwright-core'; await import(specifier)` (live, a browser
    bundle's way past bundlers) loads a package by name."""
    source = b"const specifier = 'playwright-core';\nawait import(specifier);\n"
    result = analyse_source(source, "javascript")
    assert result.uses == ()
    assert [p.name for p in result.packages] == ["playwright-core"]
    aliased = analyse_source(b"const r = require; r('left-pad');", "javascript")
    assert [p.name for p in aliased.packages] == ["left-pad"]


@pytest.mark.parametrize(
    ("code", "dynamic"),
    [
        (b'eval("\\x72equire(1)")', True),  # escapes hiding ordinary characters
        (b'new Function("\\u0072eturn this")', True),
        (b'eval("a\\nb")', False),  # a newline is no disguise
        (b'Function("return \\"x\\"")', False),
    ],
)
def test_constant_code_with_hiding_escapes_is_dynamic(code: bytes, dynamic: bool) -> None:
    found = C.DYNAMIC_CODE in analyse_source(code, "javascript").capabilities
    assert found is dynamic


@pytest.mark.parametrize(
    ("source", "value"),
    [
        ('x("child_" + "process")', "child_process"),
        ('x("\\x63hild_process")', "child_process"),
        ('x(["a", "b"].join("."))', "a.b"),
        ('x(atob("YWJj"))', "abc"),
        ('const h = "a"; const d = ".b"; x("https://" + h + d)', "https://a.b"),
        ('const a = "x", b = "y"; f(a + b)', "xy"),
        ('const a = "x"; f(`${a}-y`)', "x-y"),
        ('x("a" + "b" + c)', "ab"),  # the part that folds
    ],
)
def test_folded_strings(source: str, value: str) -> None:
    result = analyse_source(source.encode(), "javascript")
    assert value in [f.value for f in result.folded_strings]


@pytest.mark.parametrize(
    "source",
    [
        'x("child_process")',  # written plainly
        'x("line\\nbreak \\"quoted\\"")',  # escapes that hide nothing
        'x("a" + b)',
        "x(`${a}b`)",
        "f(a + b)",
        'const a = 1; f(a + b + "")',
        # a tagged template is the tag's: `String.raw` keeps a regex source's `\.` as written
        "const P = String.raw`(?:\\.ssh\\/id_\\w+|\\.aws\\/credentials|\\.npmrc)`;",
        "const Q = new RegExp(String.raw`\\.git-credentials\\b`);",
    ],
)
def test_no_folded_strings(source: str) -> None:
    assert analyse_source(source.encode(), "javascript").folded_strings == ()


def test_folded_strings_are_bounded_and_located() -> None:
    lines = [f'x("a{i}" + "b");' for i in range(MAX_FOLDED_STRINGS + 10)]
    result = analyse_source(("\n".join(lines) + '\nx("a0" + "b");').encode(), "javascript")
    assert len(result.folded_strings) == MAX_FOLDED_STRINGS
    first = result.folded_strings[0]
    assert (first.value, first.line, first.snippet) == ("a0b", 1, '"a0" + "b"')
    assert first.verbatim == ((0, 2), (2, 3))
    long = analyse_source(b'x("' + b"a" * 5000 + b'" + "b")', "javascript")
    (cut,) = long.folded_strings
    assert len(cut.value) == MAX_FOLDED_CHARS
    assert cut.verbatim == ((0, MAX_FOLDED_CHARS),)


def test_typescript_folds_too() -> None:
    source = 'const m: string = ["child", "process"].join("_");\nrequire(m);'
    assert (C.PROCESS, "child_process") in caps(source, "typescript")
    assert analyse_source(source.encode(), "typescript").folded_strings


def test_local_paths_decode_escapes() -> None:
    """Escapes in a relative path name the file they spell (`FILE_DEMOTION` v3)."""
    from kitsunox.lang.javascript import local_paths

    source = b'require("./lib/\\x70ayload.js"); require(`./\\u0062oot`);'
    assert local_paths(source, "javascript") == ("./lib/payload.js", "./boot")


def test_the_extractor_is_in_the_stage3_fingerprint() -> None:
    from kitsunox.core.rules import rules_fingerprint
    from kitsunox.evaluation.ledger import pipeline_fingerprints
    from kitsunox.lang.javascript import EXTRACTOR
    from kitsunox.stages.code import CODE_RULES

    assert (EXTRACTOR.id, EXTRACTOR.version) == ("ast.extractor", EXTRACTOR_VERSION)
    assert pipeline_fingerprints()["stage3"] == rules_fingerprint([*CODE_RULES, EXTRACTOR])


def test_folded_strings_are_bounded_in_total() -> None:
    from kitsunox.lang.javascript import MAX_FOLDED_TOTAL

    pieces = [f'x("{chr(97 + i) * 5000}" + "b");' for i in range(20)]
    result = analyse_source("\n".join(pieces).encode(), "javascript")
    assert len(result.folded_strings) == MAX_FOLDED_TOTAL // MAX_FOLDED_CHARS
    assert sum(len(f.value) for f in result.folded_strings) <= MAX_FOLDED_TOTAL


def test_string_raw_is_read_as_written_and_other_tags_are_not_read() -> None:
    raw = analyse_source(b"require(String.raw`child_process`);", "javascript")
    assert {u.capability.value for u in raw.uses} == {"process"}
    assert raw.folded_strings == ()
    tag = analyse_source(b"require(tag`child_process`);", "javascript")
    assert {u.capability.value for u in tag.uses} == {"dynamic-require"}


def _timed(source: bytes) -> tuple[float, tuple[str, ...]]:
    import time

    started = time.perf_counter()
    result = analyse_source(source, "javascript")
    return time.perf_counter() - started, tuple(f.value for f in result.folded_strings)


def test_a_long_concatenation_folds_in_linear_time() -> None:
    # Review fix: each `+` copied the value and its spans so far (quadratic): 16,000 terms
    # took 10 s, 32,000 took 41 s. Now both take well under a second.
    seconds, values = _timed(("var x = " + "+".join(['"a"'] * 16_000) + ";").encode())
    assert seconds < 2.0
    assert values == ("a" * MAX_FOLDED_CHARS,)  # stored cut


def test_a_chain_that_does_not_fold_is_settled_once() -> None:
    # Review fix: when the outermost `+` failed (a last term that doesn't fold, or the
    # 64 KiB cap), every inner `+` starting at the same byte was folded again from scratch.
    seconds, values = _timed(("var x = " + "+".join(['"a"'] * 16_000) + "+y;").encode())
    assert seconds < 2.0
    assert values == ("a" * MAX_FOLDED_CHARS,)  # the longest prefix that folds, as before
    seconds, values = _timed(("var x = " + "+".join(['"ab"'] * 40_000) + ";").encode())
    assert seconds < 3.0
    assert values == ("ab" * (MAX_FOLDED_CHARS // 2),)  # the prefix within the cap


def test_a_fold_grows_through_names_in_linear_time() -> None:
    seconds, values = _timed(
        ('const C = \'q\';\nvar x = "a" + "b" + ' + "+".join(["C"] * 20_000) + ";").encode()
    )
    assert seconds < 2.0
    assert values == (("ab" + "q" * 20_000)[:MAX_FOLDED_CHARS],)


def test_a_tree_too_deep_to_query_is_not_parsed() -> None:
    # tree-sitter keeps a query state's start depth in 16 bits: past 65,535 levels a query
    # grows quadratically (70,000 terms: 20 s), so such a file reads as one that doesn't parse.
    source = ("var x = " + "+".join(['"a"'] * 70_000) + "; require('child_process');").encode()
    seconds, _ = _timed(source)
    assert seconds < 2.0
    assert analyse_source(source, "javascript").parse_errors
