"""`lang.fold`: strings built from constants, read from inert snippets (parsed, never run)."""

import pytest
import tree_sitter as ts

from kitsunox.lang.fold import (
    MAX_FOLD_CHARS,
    MAX_LIST,
    Fold,
    Folder,
    decode_escape,
    fold_string,
    hiding_escape,
    reached,
    visible,
)
from kitsunox.lang.javascript import _parser


def last_value(source: str) -> ts.Node:
    """The expression of the file's last statement (`x = <expr>;` gives `<expr>`)."""
    parser, _ = _parser("javascript")
    root = parser.parse(source.encode()).root_node
    statement = root.named_children[-1]
    expression = statement.named_children[0]
    if expression.type == "assignment_expression":
        right = expression.child_by_field_name("right")
        assert right is not None
        return right
    return expression


def folded(source: str) -> Fold | None:
    return Folder().fold(last_value(source))


@pytest.mark.parametrize(
    ("raw", "text"),
    [
        ("\\x63", "c"),
        ("\\u0063", "c"),
        ("\\u{63}", "c"),
        ("\\u{1F600}", "\U0001f600"),
        ("\\u{110000}", "\ufffd"),  # past Unicode: not a character
        ("\\143", "c"),  # octal
        ("\\0", "\x00"),
        ("\\7", "\x07"),
        ("\\n", "\n"),
        ("\\t", "\t"),
        ("\\/", "/"),
        ("\\a", "a"),  # any other character stands for itself
        ("\\\n", ""),  # a line continuation is nothing
        ("\\\r\n", ""),
        ("x", "x"),  # not an escape: as written
    ],
)
def test_decode_escape(raw: str, text: str) -> None:
    assert decode_escape(raw) == text


@pytest.mark.parametrize(
    ("raw", "hides"),
    [
        ("\\x63", True),
        ("\\u0065", True),
        ("\\143", True),
        ("\\/", True),
        ("\\n", False),
        ("\\0", False),
        ('\\"', False),
        ("\\\\", False),
        ("\\\n", False),
    ],
)
def test_hiding_escape(raw: str, hides: bool) -> None:
    assert hiding_escape(raw) is hides


@pytest.mark.parametrize(
    ("source", "value"),
    [
        # The step-3 bug: escapes were dropped, so this read as `hild_process`.
        ('x = "\\x63hild_process"', "child_process"),
        ('x = "child\\u005fprocess"', "child_process"),
        ("x = 'a\\\nb'", "ab"),
        ("x = `t\\x41b`", "tAb"),
        ('x = "\\uD83D\\uDE00"', "\U0001f600"),  # a surrogate pair joined
        ('x = "\\uD800"', "\ufffd"),  # a lone surrogate can't be written as UTF-8
        ('x = "child_" + "process"', "child_process"),
        ('x = ("a" + ("b" + "c"))', "abc"),
        ("x = " + " + ".join(['"a"'] * 3000), "a" * 3000),  # a long chain, no recursion
    ],
)
def test_fold_string_decodes_escapes(source: str, value: str) -> None:
    assert fold_string(last_value(source)) == value


@pytest.mark.parametrize(
    "source",
    ["x = name", 'x = "a" + 1', "x = `a${b}`", 'x = ["a"].join("")', "x = f()"],
)
def test_fold_string_reads_only_literals(source: str) -> None:
    assert fold_string(last_value(source)) is None


def test_fold_string_reads_jsx_character_references() -> None:
    parser, _ = _parser("tsx")
    root = parser.parse(b'<div title="a&amp;b"/>;').root_node
    string = next(n for n in _all(root) if n.type == "string")
    assert fold_string(string) == "a&b"


def _all(node: ts.Node) -> list[ts.Node]:
    out = [node]
    for child in node.children:
        out.extend(_all(child))
    return out


@pytest.mark.parametrize(
    ("source", "value"),
    [
        ('x = ["child", "process"].join("_")', "child_process"),
        ('x = ["a", "b"].join()', "a,b"),
        ('x = "ssecorp_dlihc".split("").reverse().join("")', "child_process"),
        ('x = ["s", "s", "e"].reverse().join("")', "ess"),
        ('x = "a-b-c".split("-").join("")', "abc"),
        ("x = String.fromCharCode(99, 0x68, 0o151, 0b1101100, 100)", "child"),
        ('x = atob("Y2hpbGRfcHJvY2Vzcw==")', "child_process"),
        ('x = atob("Y2hpbGRf cHJvY2Vzcw")', "child_process"),  # whitespace, no padding
        ('x = Buffer.from("Y2hpbGRfcHJvY2Vzcw==", "base64").toString()', "child_process"),
        ('x = Buffer.from("Y2hpbGRfcHJvY2Vzcw", "base64url").toString("utf8")', "child_process"),
        ('x = Buffer.from("6368696c64", "hex").toString("latin1")', "child"),
        ('const a = "child_", b = "process"; x = a + b', "child_process"),
        ('const a = "child"; x = `${a}_process`', "child_process"),
        ('const a = ["c", "hild"]; const b = a.join(""); x = b + "_process"', "child_process"),
        ('x = "http://203.0.113." + 9', "http://203.0.113.9"),
        ('export const a = "x"; x = a + "y"', "xy"),
    ],
)
def test_folder_folds(source: str, value: str) -> None:
    result = folded(source)
    assert result is not None
    assert result.value == value


@pytest.mark.parametrize(
    "source",
    [
        'x = atob("not base64!")',
        'x = atob("Y")',  # one character left over
        'x = Buffer.from("abc", "hex").toString()',  # odd length
        'x = Buffer.from("YQ==", "base64").toString("ucs2")',  # an encoding not read
        'x = Buffer.from("YQ==").toString()',  # no encoding named
        "x = String.fromCharCode(c)",
        "x = String.fromCharCode(1.5)",
        'x = 1 + "a"',  # a number first is arithmetic
        'x = "a" + 1.5',
        'x = "a" + 0x10',
        'x = [a, "b"].join("")',
        'x = [..."ab"].join("")',
        'let a = "child_"; x = a + "process"',  # `let` may change
        'var a = "child_"; x = a + "process"',
        'const a = "x"; const a2 = a; function f(a) { return a + "y" } x = f',
        'x = "a".repeat(3)',
    ],
)
def test_folder_refuses(source: str) -> None:
    assert folded(source) is None


def test_names_resolve_lexically() -> None:
    folder = Folder()
    parser, _ = _parser("javascript")
    code = (
        b'const a = "outer";\n'
        b"function f(a) { g(a + 1); }\n"
        b'function h() { const a = "inner"; g(a + "!"); }\n'
        b'try {} catch (a) { g(a + "?"); }\n'
        b'for (const a of list) { g(a + "."); }\n'
        b'g(a + "-");\n'
    )
    root = parser.parse(code).root_node
    plus = [n for n in _all(root) if n.type == "binary_expression"]
    values = [folder.value(n) for n in plus]
    assert values == [None, "inner!", None, None, "outer-"]


def test_a_name_declared_twice_is_not_folded() -> None:
    assert folded('const a = "x"; { const a = "y"; } x = a + ""') is not None
    parser, _ = _parser("javascript")
    root = parser.parse(b'const a = "x"; var a = "y"; g(a + "z");').root_node
    plus = next(n for n in _all(root) if n.type == "binary_expression")
    assert Folder().value(plus) is None


def test_folds_are_capped() -> None:
    deep = "".join(f"const a{i} = a{i - 1} + 'x';" for i in range(1, 12))
    assert folded(f"const a0 = 'x'; {deep} x = a11") is None  # past MAX_FOLD_DEPTH
    near = "".join(f"const a{i} = a{i - 1} + 'x';" for i in range(1, 3))
    shallow = folded(f"const a0 = 'x'; {near} x = a2")
    assert shallow is not None and shallow.value == "xxx"
    big = "a" * (MAX_FOLD_CHARS // 2 + 1)
    assert folded(f'x = "{big}" + "{big}"') is None
    many = ", ".join(['"a"'] * (MAX_LIST + 1))
    assert folded(f'x = [{many}].join("")') is None
    assert folded("const a = a + 'x'; x = a") is None  # a cycle ends at the depth cap


def test_verbatim_spans_show_what_no_literal_holds() -> None:
    plain = folded('x = "webhook.site"')
    assert plain is not None and not plain.hidden
    split = folded('x = "webhook" + ".site"')
    assert split is not None and split.hidden
    assert split.verbatim == ((0, 7), (7, 12))
    assert visible(split.verbatim, 0, 7)
    assert not visible(split.verbatim, 0, 12)  # `webhook.site` crosses two literals
    escaped = folded('x = "webhook\\x2esite"')
    assert escaped is not None and escaped.verbatim == ((0, 7), (8, 12))
    decoded = folded('x = atob("d2ViaG9vay5zaXRl")')
    assert decoded is not None and decoded.value == "webhook.site" and decoded.verbatim == ()
    reversed_ = folded('x = "etis.koohbew".split("").reverse().join("")')
    assert reversed_ is not None and not visible(reversed_.verbatim, 0, 2)


@pytest.mark.parametrize(
    ("source", "what"),
    [
        ("x = process", "process"),
        ("x = require", "require"),
        ("x = module", "module"),
        ("x = globalThis", "global"),
        ("x = global", "global"),
        ("x = window", "window"),
        ("x = self", "window"),
        ('x = globalThis["pro" + "cess"]', "process"),
        ("x = global.require", "require"),
        ("x = module.require", "require"),
        ("x = process.mainModule", "module"),
        ("x = globalThis.globalThis", "global"),
        ('x = require("process")', "process"),
        ('x = require("node:process")', "process"),
        ("const p = process; x = p", "process"),
        ("const g = globalThis; const p = g.process; x = p", "process"),
        ("x = (process)", "process"),
    ],
)
def test_canonical(source: str, what: str) -> None:
    assert Folder().canonical(last_value(source)) == what


@pytest.mark.parametrize(
    "source",
    [
        "x = other",
        "x = window.process",  # a browser global leads to nothing of Node's
        "x = process.env",
        'x = require("fs")',
        "let p = process; x = p",
        "x = this",
    ],
)
def test_not_canonical(source: str) -> None:
    assert Folder().canonical(last_value(source)) is None


def test_reached() -> None:
    assert reached("global", "process") == "process"
    assert reached("window", "globalThis") == "window"
    assert reached("window", "self") == "window"
    assert reached("module", "exports") is None
    assert reached("global", None) is None


@pytest.mark.parametrize(
    "source",
    ["x = sql`child_process`;", "x = sql`child_${'process'}`;", "x = tag`\\x63`;"],
)
def test_a_tagged_template_is_not_folded(source: str) -> None:
    # The tag gets the raw text as well and may return anything.
    assert folded(source) is None
    assert fold_string(last_value(source)) is None


@pytest.mark.parametrize(
    ("source", "value"),
    [
        ("x = String.raw`\\.aws\\/credentials`;", "\\.aws\\/credentials"),
        ("x = String.raw`child_process`;", "child_process"),
        ("x = String . raw`\\x63`;", "\\x63"),
    ],
)
def test_string_raw_is_the_text_as_written(source: str, value: str) -> None:
    result = folded(source)
    assert result is not None
    assert result.value == value
    assert not result.hidden  # one verbatim span: a search of the file sees it
    assert fold_string(last_value(source)) == value


def test_string_raw_folds_its_substitutions() -> None:
    result = folded("const a = 'pro'; x = String.raw`\\d+${a}cess`;")
    assert result is not None
    assert result.value == "\\d+process"
    assert result.verbatim == ((0, 3), (3, 6), (6, 10))  # `pro` is written in its own literal
    assert result.hidden


def test_a_template_in_a_call_argument_list_is_still_folded() -> None:
    node = last_value("x = f(`child_\\x70rocess`);")
    arguments = node.child_by_field_name("arguments")
    assert arguments is not None
    assert fold_string(arguments.named_children[0]) == "child_process"
