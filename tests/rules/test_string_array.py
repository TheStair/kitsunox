"""javascript-obfuscator's string array under any names (`rules.string_array`, decision 0060). The
samples are written by hand: the tool's shape around harmless words, read as text, never run."""

import base64
import re
import string
import time

import pytest

from kitsunox.core.models import Severity
from kitsunox.rules.static import Obfuscated
from kitsunox.rules.string_array import string_array
from kitsunox.stages.static import _key, analyse

ROTATE = (
    "(function(e,f){const M=d,g=e();while(!![]){try{const h=parseInt(M(0x1ae))/0x1+-parseInt(M("
    "0x1ad))/0x2*(-parseInt(M(0x1af))/0x3)+parseInt(M(0x1ac))/0x4;if(h===f)break;else g['push'](g["
    "'shift']());}catch(i){g['push'](g['shift']());}}}(c,0x1b5fe));"
)
ARRAY = (
    "function c(){const Z=['1one','2two','3three','4four','hello'];c=function(){return Z;};"
    "return c();}"
)
LOOKUP = "function d(a,b){a=a-0x1ac;const e=c();let f=e[a];return f;}"
MANGLED = ROTATE + "const y=d;greet(y(0x1b0));" + ARRAY + LOOKUP
# As terser writes the same.
TERSED = (
    "const y=d;function c(){const t=['1one','2two','3three','4four','hello'];return(c=function(){"
    "return t})()}function d(t,n){const r=c();return(d=function(t,n){return r[t-=428]})(t,n)}"
    "!function(t){const n=d,r=t();for(;;)try{if(112126===parseInt(n(430))/1+-parseInt(n(429))/2*("
    "-parseInt(n(431))/3)+parseInt(n(428))/4)break;r.push(r.shift())}catch(t){r.push(r.shift())}}"
    "(c);greet(y(432));"
)


@pytest.mark.parametrize(
    "text",
    [
        MANGLED,
        TERSED,
        # the `dictionary` names, and the prefix the tool gives each file's own
        MANGLED.replace("c()", "apple()")
        .replace("(c,", "(apple,")
        .replace("function c", "function apple")
        .replace("c=f", "apple=f"),
        MANGLED.replace("c()", "a0c()")
        .replace("(c,", "(a0c,")
        .replace("function c", "function a0c")
        .replace("c=f", "a0c=f"),
        # written over several lines
        MANGLED.replace(";", ";\n  ").replace("{", "{\n    ").replace("}", "\n}"),
        # an option each: no rotation, constants as sums, escaped words, a lookup with a key
        ARRAY + LOOKUP + "greet(d(0x1b0));",
        MANGLED.replace("a=a-0x1ac", "a=a-(-0x1*0x54+0x200)"),
        MANGLED.replace("'push'", r"'\x70\x75\x73\x68'").replace(
            "'shift'", r"'\x73\x68\x69\x66\x74'"
        ),
        MANGLED.replace("M(0x1ae)", "M(0x1ae,'k)Qz')").replace("M(0x1ad)", "M(-0x54,'(b#$')"),
        # the array read before the constant is taken off, and what esbuild makes of the function
        ARRAY + "function d(a,b){const e=c();return d=function(f,g){f=f-0x1ac;let h=e[f];return h;}"
        ",d(a,b);}",
        ARRAY.replace("c=function(){return Z;};return c();", "return c=()=>Z,c()") + LOOKUP,
        ROTATE + ARRAY,
    ],
)
def test_the_tools_structure_is_found_whatever_the_names(text: str) -> None:
    (match,) = Obfuscated().evaluate_text(text)
    assert (match.rule_id, match.severity, match.weight) == (
        "static.obfuscated",
        Severity.MEDIUM,
        3.0,
    )
    assert "string array" in match.explanation


@pytest.mark.parametrize(
    "lookup",
    [
        # as terser writes it into the call: `mgtbcli@1.0.0`, `kline-orderbook-chart@2.8.0`,
        # `@rtzh/gy-cesium@0.0.114`
        "function d(n,t){return n-=428,c()[n]}",
        "function d(e,t){return e=e-428,c()[e]}",
        "function d(t,n){return c()[t-=428]}",
        "function d(t, n) {\n  return t -= 428, c()[t];\n}",
        "function d(t){return c()[t-428]}",
        "const d=(t,n)=>c()[t-=428];",
        "function d(t,n){var r=c()[t-=428];return r}",
        "function d(t,n){const r=c();return r[t-428]}",
        # `stringArrayIndexShift: false`, and `numbersToExpressions`
        "function d(a,b){a=a-0x0;const e=c();let f=e[a];return f;}",
        "function d(a,b){a=a-(0x2*0x1+0x1aa);const e=c();let f=e[a];return f;}",
        "function d(a,b){a=a-(-0x1*-0x2+0x1aa);const e=c();let f=e[a];return f;}",
    ],
)
@pytest.mark.parametrize(
    "array",
    [
        ARRAY,
        # as a minifier writes a long list
        ARRAY.replace("['1one','2two','3three','4four','hello']", '"1one.2two.hello".split(".")'),
        # an item that another tool has hidden again (`@hfyidu/uni-vswiper@0.2.2`)
        ARRAY.replace("'hello'", "q7[12]"),
    ],
)
def test_the_lookup_is_enough_without_a_rotation(array: str, lookup: str) -> None:
    """`stringArrayRotate: false`: only the lookup is left beside the array."""
    assert len(Obfuscated().evaluate_text(array + lookup)) == 1


@pytest.mark.parametrize("size", [20, 59, 60, 61, 300, 50_000])
@pytest.mark.parametrize(
    "text", [MANGLED, TERSED, ROTATE + ARRAY, ARRAY + LOOKUP, ARRAY + "d=t=>c()[t-=428];"]
)
def test_names_of_any_length(text: str, size: int) -> None:
    """`identifiersPrefix` and `identifiersDictionary` take any text."""
    prefix = "p" * size
    # the array's function alone, as the prefix does, and every one-letter name
    for names in ("c", "[a-zA-Z]"):
        long = re.sub(rf"(?<![\w$'])(?<!\\)({names})(?![\w$'])", rf"{prefix}\1", text)
        assert prefix in long
        (match,) = Obfuscated().evaluate_text(long)
        assert match.line == 1
        found = string_array(long)
        assert found is not None and long[slice(*found.array)].startswith(f"function {prefix}c(){{")
        assert "'hello'" in long[slice(*found.array)]


@pytest.mark.parametrize(
    "text",
    [
        # one part alone
        ROTATE,
        ARRAY,
        LOOKUP,
        # a function that replaces itself, and a table read at an offset, with nothing in common
        ARRAY + LOOKUP.replace("c()", "table()"),
        ARRAY.replace("c", "once") + "function d(a){a=a-32;const e=once();let f=e[b];return f;}",
        # one table written by hand, with both: an offset of a character or a month is under 100
        "function table(){const t=[1,2,3];table=function(){return t;};return table();}\n"
        "function glyph(c){c=c-32;const t=table();return t[c];}",
        "function table(){const t=['a','b'];table=function(){return t;};return table();}\n"
        "function glyph(c){c=c-0x41;const t=table();return t[c];}",
        "function months(){const t=['Jan','Feb'];months=function(){return t;};return months();}\n"
        "const name=m=>months()[m-1];",
        # a table of numbers or objects, or one that is filled, at any offset
        "function table(){const t=[1,2,3];table=function(){return t;};return table();}\n"
        "function glyph(c){c=c-0x300;const t=table();return t[c];}",
        "function table(){const t=[{w:1},{w:2}];table=()=>t;return table();}\n"
        "const glyph=c=>table()[c-0x300];",
        "function table(){const t=[];for(const w of q)t.push(w);table=()=>t;return table();}\n"
        "const glyph=c=>table()[c-0x300];",
        # written by hand: something computed once, a character table, a queue that turns
        "function env(){const e=load();env=function(){return e;};return env();}\n"
        "function glyph(c){c=c-32;const t=table();return t[c];}\n"
        "while(true){try{q.push(q.shift());}catch(e){break}}",
        # regenerator's and Babel's helpers
        "function _regeneratorRuntime(){_regeneratorRuntime=function(){return e;};var e={};}"
        "function _getCache(e){return(_getCache=function(e){return e?r:t})(e)}",
        # numbers of a drawing, each divided: no loop that turns an array
        "var a=parseInt(q(e,['w']))/1e5,b=parseInt(q(e,['h']))/1e5,c=parseInt(q(e,['x']))/1e5;"
        "try{r.push(r.shift())}catch(x){}",
    ],
)
def test_ordinary_code_with_one_part_is_not(text: str) -> None:
    assert Obfuscated().evaluate_text(text) == []


def test_the_first_part_is_shown() -> None:
    found = string_array(MANGLED)
    assert found is not None and MANGLED[found.start :].startswith("parseInt(M(0x1ae))")
    assert MANGLED[slice(*found.array)].startswith("function c(){const Z=['1one'")
    without = string_array(ARRAY + LOOKUP)
    assert without is not None and (ARRAY + LOOKUP)[without.start :].startswith("c=function")


def _hidden(array: str) -> str:
    (match,) = Obfuscated().evaluate_text(array + LOOKUP)
    return match.snippet.partition(" ... hidden strings: ")[2]


def test_the_strings_that_tell_something_are_shown() -> None:
    """`updated-license-checker@1.0.0` hides its server as four numbers in a base64 array."""
    words = ["http://", "/getRule.php", "10, 20, 30, 40", "toString", "2222hello", "1.2.3"]
    plain = ARRAY.replace("'hello'", ",".join(f"'{w}'" for w in words))
    shown = "'/getRule.php', '10, 20, 30, 40', 'http://'"
    assert _hidden(plain) == shown
    escaped = plain.replace("http", "".join(f"\\x{ord(c):02x}" for c in "http"))
    assert _hidden(escaped) == shown
    swapped = str.maketrans(
        string.ascii_uppercase + string.ascii_lowercase,
        string.ascii_lowercase + string.ascii_uppercase,
    )
    coded = [base64.b64encode(w.encode()).decode().rstrip("=").translate(swapped) for w in words]
    alphabet = string.ascii_lowercase + string.ascii_uppercase + string.digits + "+/="
    table = ARRAY.replace("'hello'", ",".join(f"'{w}'" for w in coded)) + f"m='{alphabet}';"
    assert _hidden(table) == shown
    # with the tool's `unicodeEscapeSequence` both are escaped (`schwamm-builder@1.2.2`)
    shapes = [f"'{''.join(f'\\x{ord(c):02x}' for c in w)}'" for w in coded]
    written = "".join(f"\\x{ord(c):02x}" for c in alphabet)
    assert _hidden(ARRAY.replace("'hello'", ",".join(shapes)) + f"m='{written}';") == shown
    # without the alphabet it is not the tool's base64, and nothing is guessed
    assert _hidden(table.replace(alphabet, "")) == ""
    assert _hidden(ARRAY) == ""


def test_the_match_is_the_same_when_what_it_hides_changes() -> None:
    """Stage 2 tells a match from the release before's by its explanation: a product built again
    is no new finding."""
    before, after = (
        Obfuscated().evaluate_text(MANGLED.replace("hello", f"https://{host}.invalid/"))
        for host in ("one", "two")
    )
    assert before[0].explanation == after[0].explanation
    assert before[0].snippet != after[0].snippet


def test_a_product_that_only_changes_its_names_has_no_new_match() -> None:
    """`mars3d-space@3.12.4` and `@opengis/fcore@0.0.61`: obfuscated in the release before too, with
    `_0x` names, or with a rotation that this build lacks."""
    default = ";".join(f"var _0x{i:04x}=1" for i in range(0x1A00, 0x1A20))
    keys = {
        _key(Obfuscated().evaluate_text(text)[0])
        for text in (default, MANGLED, ARRAY + LOOKUP, MANGLED + "_0x1a2b")
    }
    assert len(keys) == 1


def test_default_names_give_one_finding_as_before() -> None:
    """Twenty `_0x` names and the structure in one file: the finding it always was."""
    names = ";".join(f"var _0x{i:04x}=1" for i in range(0x1A00, 0x1A20))
    (match,) = [m for m in analyse((MANGLED + names).encode()) if m.rule_id == "static.obfuscated"]
    assert match.explanation == "32 obfuscator-style identifiers."


@pytest.mark.parametrize(
    "text",
    [
        "parseInt(a(1))/1+" * 200_000,
        "try{" + "parseInt(a(1))/1+" * 200_000,
        "for(;;)try{x=" + "parseInt(a(1))/1+" * 200_000 + "g.push(" * 200_000,
        "parseInt(a('" * 300_000,
        "parseInt(" * 400_000,
        "parseInt(a(" + "1" * 2_000_000,
        "a=function(){return b};a=" * 100_000,
        ARRAY + "e=c();" * 400_000,
        ARRAY + "a=a-1;" * 400_000,
        ARRAY + "e=c();a=a-1;" * 200_000,
        "c=function(){return Z;}" + " " * 2_000_000,
        "=()=>a" * 400_000,
        "a" * 3_000_000,
        "$ = " * 600_000,
        "".join(f"a{i}=()=>b,a{i}();" for i in range(100_000)),
        "a" * 2_000_000 + "=()=>b,c();" * 100_000,
        ("a" * 200 + "=()=>b,c();") * 15_000,
        "".join(f"{i:0300}=c();" for i in range(10_000)),
        "c()[a" * 500_000,
        "[a-=1" * 500_000,
    ],
    ids=lambda text: text[:12],
)
def test_the_search_is_linear(text: str) -> None:
    """Alone, and after an array's function: only then are the other two parts looked for."""
    start = time.monotonic()
    assert Obfuscated().evaluate_text(text) == []
    assert Obfuscated().evaluate_text(ARRAY + text) == []
    assert time.monotonic() - start < 5


@pytest.mark.parametrize(
    "inside",
    [
        "'" + "\\'" * 1_000_000,
        "'a'," * 1_000_000,
        "'" * 2_000_001,
        "'" + "1," * 1_000_000 + "\n'z'",
    ],
    ids=lambda text: text[:12],
)
def test_reading_a_big_array_is_linear(inside: str) -> None:
    start = time.monotonic()
    assert len(Obfuscated().evaluate_text(ARRAY.replace("'hello'", inside) + LOOKUP)) == 1
    assert time.monotonic() - start < 5
