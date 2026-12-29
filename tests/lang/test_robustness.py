"""Fix loop F1 (2026-12-24): crafted file contents never raise out of, or stall, the extractor.

Review of #6 (R6-1, R6-4, R6-5, R6-6), of #8 (R8-1), ultrareview #9 (U9-8) and the known
issue K-4 (every recursive reader package content reaches). Each input is small and inert;
time bounds are loose (a 2-CPU VM under load) against inputs that took tens of seconds or
raised at the parent commit.
"""

from __future__ import annotations

import time
from collections.abc import Callable

import pytest
import tree_sitter as ts

from kitsunox.lang import effects, process_calls
from kitsunox.lang.at_load import literal_text
from kitsunox.lang.cursor import parsed
from kitsunox.lang.fold import MAX_FOLD_WORK, Fold, Folder, _split, fold_string, visible
from kitsunox.lang.javascript import (
    FOLD_BUDGET_UNREAD,
    TOO_DEEP_UNREAD,
    Capability,
    _conjuncts,
    _parser,
    analyse_source,
    opt_in_parameter,
)

DEEP = 3000  # well past Python's recursion limit of 1,000 frames


def timed[T](call: Callable[[], T], limit: float) -> T:
    start = time.monotonic()
    out = call()
    assert time.monotonic() - start < limit
    return out


def root(source: bytes) -> ts.Node:
    parser, _ = _parser("javascript")
    return parsed(parser, source).root_node


def expression(source: bytes) -> ts.Node:
    """The value of `x = <source>;`."""
    statement = root(b"x = " + source + b";").named_children[0]
    node = statement.named_children[0].child_by_field_name("right")
    assert node is not None
    return node


# R6-1: a decimal literal over 4,300 digits raised `ValueError` from `int` and failed Stage 3.


def test_a_huge_decimal_char_code_folds_without_raising() -> None:
    result = analyse_source(b"var s = String.fromCharCode(" + b"9" * 5000 + b");", "javascript")
    assert result.unread == ""
    # `require(String.fromCharCode(...))` is read too: Infinity is code 0 to `ToUint16`
    loaded = analyse_source(b"require(String.fromCharCode(" + b"9" * 5000 + b"));", "javascript")
    assert loaded.unread == ""


def test_char_codes_are_read_as_javascript_reads_them() -> None:
    folder = Folder()

    def char_code(argument: str) -> str | None:
        return folder.value(expression(f"String.fromCharCode({argument})".encode()))

    assert char_code("99, 104") == "ch"
    assert char_code("0143") == "c"  # legacy octal, sloppy mode
    assert char_code("089") == "Y"  # not octal: a decimal with a leading zero
    assert char_code("0x63") == "c"
    assert char_code("0" * 40 + "99") == "c"  # leading zeros don't hide the code
    assert char_code("65601") == "A"  # 65601 & 0xFFFF
    assert char_code("1" + "0" * 400) == "\x00"  # Infinity
    assert char_code("0x" + "f" * 300) == "\x00"  # past the largest double: Infinity


# R8-1: `_literal` recursed on each operand of a `+`; a runner given a 3,000-term chain raised.


def test_a_long_concatenation_a_runner_is_given_reads_whole() -> None:
    terms = b"+".join([b'"a"'] * DEEP)
    for source in (
        b"const cp=require('child_process'); function f(){ var c=" + terms + b"; cp.exec(c); }"
        b" module.exports=f;",
        b"const cp=require('child_process'); cp.exec(" + terms + b");",
    ):
        result = analyse_source(source, "javascript")
        assert result.unread == ""
        assert result.run_commands and result.run_commands[0].text.startswith("aaaa")
    # `process_calls` read commands the same way
    calls = process_calls.process_calls(
        b"require('child_process').exec(" + terms + b");", "javascript"
    )
    assert calls is not None


def test_literal_text_matches_the_recursive_reading() -> None:
    assert literal_text(expression(b'"curl " + x + "/a" + ("b" + y)')) == "curl …/ab…"
    assert literal_text(expression(b'(("a"))')) == "a"
    assert literal_text(expression(b"x")) == ""
    assert literal_text(expression(b'"a" + (/* c */ x)')) == "a…"


# K-4: every other recursive reader, given a nesting thousands deep.


def test_fold_string_reads_a_right_nested_concatenation() -> None:
    node = expression(b'"a"+(' * DEEP + b'"b"' + b")" * DEEP)
    assert fold_string(node) == "a" * DEEP + "b"
    assert fold_string(expression(b'"x" + ("y" + z)')) is None


def test_deeply_nested_effects_are_read_conservatively() -> None:
    parens = b"(" * DEEP + b"0o755" + b")" * DEEP
    assert effects.chmod_modes(b"fs.chmodSync('x', " + parens + b");", "javascript") == (493,)
    joins = b"path.join(a, " * DEEP + b"'x.json'" + b")" * DEEP
    # too deep to be sure it is a `.json` path: not "requires only JSON"
    assert not effects.requires_only_json(b"require(" + joins + b");", "javascript")
    chain = b"const e = process.env" + b" || x" * DEEP + b"; send(e);"
    assert not effects.env_read_by_name(chain, "javascript")  # too long: taken whole
    assert effects.env_read_by_name(b"const e = process.env || x; e.HOME;", "javascript")


def test_long_and_chains_are_read_iteratively() -> None:
    condition = expression(b"&&".join([b"p"] * DEEP) + b" && q")
    assert _conjuncts(condition) == {"p", "q"}
    source = b"function f(p = false) { if (" + b"&&".join([b"p"] * DEEP) + b") { run(); } }"
    offset = source.index(b"run()")
    assert opt_in_parameter(source, "javascript", offset) == ("f", 0)


def test_a_thousand_wrappers_round_a_network_function_count_as_one() -> None:
    wrapped = b"promisify(" * DEEP + b"dns.resolveTxt" + b")" * DEEP
    source = b"const dns = require('dns'); const r = " + wrapped + b"; r('x');"
    assert analyse_source(source, "javascript").unread == ""


# R6-4: `Fold.part` scanned every verbatim span for every piece of a split.


def test_visible_is_a_binary_search_over_ordered_spans() -> None:
    spans = ((0, 3), (5, 5), (5, 9), (12, 20))
    assert visible(spans, 1, 3) and visible(spans, 5, 9) and visible(spans, 12, 13)
    assert not visible(spans, 2, 6) and not visible(spans, 9, 12) and not visible(spans, 0, 21)
    assert not visible((), 0, 1)
    whole = Fold("abcabc", ((0, 3),))
    pieces = _split(whole, "b")
    assert pieces is not None and [p.verbatim for p in pieces] == [((0, 1),), (), ()]


def test_splitting_a_const_of_many_fragments_is_fast() -> None:
    const = b'const S = "' + b"a\\x41" * 30_000 + b'";\n'
    source = const + b'S.split("a").join("0");\n' * 40
    # The parent commit: about 5 s a statement (40: minutes).
    result = timed(lambda: analyse_source(source, "javascript"), 20.0)
    assert result.language == "javascript"


# R6-5: `_aliases` compiled a regex per `const` alias and scanned the whole file with each.


def test_many_const_aliases_are_found_in_one_pass() -> None:
    source = b"".join(b"const p%d=process;\n" % i for i in range(8000))
    source += b"p7999.env.TOKEN; p0.env;\n"
    # The parent commit: 9.8 s (2.4 s for 4,000; quadratic).
    result = timed(lambda: analyse_source(source, "javascript"), 6.0)
    assert (Capability.ENV_ALL, "process.env") in {(u.capability, u.detail) for u in result.uses}


def test_an_alias_is_still_read_through_its_own_scope_only() -> None:
    source = b"""
    function a() { const p = process; return p.env; }
    function b() { const p = other; return p.env; }
    """
    uses = analyse_source(source, "javascript").uses
    assert [u.line for u in uses if u.capability is Capability.ENV_ALL] == [2]


# R6-6 / U9-8: `Folder._folds` kept every root's fold: ~5 GB from a 440 KB file.


def test_the_fold_budget_holds_and_the_file_says_it_was_not_read_whole() -> None:
    folder = Folder(budget=1000)
    assert folder.value(expression(b'"a".repeat(1)')) is None  # not a fold: costs nothing
    for size in (400, 401, 402):  # each a node of its own (folds are cached by node)
        folder.value(expression(b'"' + b"x" * size + b'" + "y"'))
    assert folder.exhausted and folder.work <= 1000 + 2 * 404
    assert folder.value(expression(b'"b" + "c"')) is None  # spent: nothing more folds
    const = b'const S = "' + "\U0001f600".encode() * 30_000 + b'";\n'
    source = const + b'"\\x41"+S;\n' * 800  # 800 roots of 30,001 characters: 24 M
    result = timed(lambda: analyse_source(source, "javascript"), 20.0)
    assert result.unread == FOLD_BUDGET_UNREAD and result.parse_errors
    assert MAX_FOLD_WORK < 800 * 30_001


def test_an_ordinary_file_is_read_whole() -> None:
    result = analyse_source(b'const u = "https://" + "example" + ".com"; fetch(u);', "javascript")
    assert result.unread == "" and not result.parse_errors


def test_a_file_too_deep_to_query_says_so() -> None:
    source = b"x = " + b'"a" + ' * 61_000 + b'"a";'
    result = analyse_source(source, "javascript")
    assert result.unread == TOO_DEEP_UNREAD and result.uses == ()


@pytest.mark.parametrize("language", ["javascript", "typescript"])
def test_deep_nests_of_every_kind_never_raise(language: str) -> None:
    """The net under the readers: nests of each kind a reader recursed on."""
    for source in (
        b"require(" + b'"a"+(' * DEEP + b'"b"' + b")" * DEEP + b");",
        b"x = " + b"[" * DEEP + b"]" * DEEP + b";",
        b"if (" + b"(" * DEEP + b"process.env.CI" + b")" * DEEP + b") { require('fs'); }",
        b"f(" * DEEP + b"process.env" + b")" * DEEP + b";",
        b"a" + b".b" * DEEP + b"();",
        b"!" * DEEP + b"process.env;",
    ):
        analyse_source(source, language)  # raises nothing


# Review of step 4 (2026-12-29): `_arithmetic` computed an operand that did not fold a second
# time through `_value_of`, which restarted at depth 0, so nested arithmetic that never folds
# doubled the work at each level (nesting 20 took 7.7 s; 30 would take hours). Each operand is
# now computed once and the depth carries through.


def test_nested_arithmetic_that_does_not_fold_is_linear() -> None:
    nested = "b"
    for _ in range(60):
        nested = f"(a - {nested})"
    source = f'const u = "http://" + [{nested}, 1, 2, 3].join(".");\nfetch(u);\n'.encode()
    timed(lambda: analyse_source(source, "javascript"), 5.0)
    negated = "b"
    for _ in range(60):
        negated = f"-(a * {negated})"
    source = f'const u = "http://" + [{negated}, 1].join(".");\nfetch(u);\n'.encode()
    timed(lambda: analyse_source(source, "javascript"), 5.0)
