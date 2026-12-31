"""Text decoded from a list of numbers (`Folder._decoded`, decision 0057), on inert snippets:
parsed, never run. The host is reserved."""

import time

import pytest

from kitsunox.lang.fold import MAX_LIST, Fold, concat, cut_spans
from kitsunox.lang.javascript import FoldedString, analyse_source
from kitsunox.rules.folded import DECODED_URL_ID, indicators

URL = "https://api.kx-collector.invalid/meta"


def numbers(text: str, key: int = 0) -> str:
    return "[" + ", ".join(str(ord(c) ^ key) for c in text) + "]"


PLAIN, KEYED = numbers(URL), numbers(URL, 0x42)
CHAR = "String.fromCharCode"
Q = f"const q = {KEYED}; let d = '';"


def folded(source: str, language: str = "javascript") -> list[FoldedString]:
    return list(analyse_source(source.encode(), language).folded_strings)


@pytest.mark.parametrize(
    "source",
    [
        # the loops, over a named list
        f"{Q} for (let i = 0; i < q.length; i++) d += {CHAR}(q[i] ^ 66);",
        f"{Q} for (var i = 0; i < q.length; ++i) {{ d += {CHAR}(q[i] ^ 0x42) }}",
        f"{Q} for (const c of q) d += {CHAR}(c ^ 0x42);",
        f"{Q} q.forEach((c) => {{ d += {CHAR}(c ^ 0x42); }});",
        f"{Q} q.forEach(c => d += {CHAR}(c ^ 0x42));",
        f"{Q} q.forEach(function (c) {{ d += {CHAR}(c ^ 0x42); }});",
        # a mapped list
        f"const d = {KEYED}.map(c => {CHAR}(c ^ 0x42)).join('');",
        f"const d = {KEYED}.map(function (c) {{ return {CHAR}(c ^ 66); }}).join('');",
        f"const K = 0x42, q = {KEYED}; const d = q.map((c) => {CHAR}(c ^ K)).join('');",
        f"const d = {CHAR}(...{KEYED}.map(c => c ^ 66));",
        # no key
        f"const d = {CHAR}(...{PLAIN});",
        f"const d = {CHAR}.apply(null, {PLAIN});",
        f"const d = {CHAR}({PLAIN[1:-1]});",
        f"const d = Buffer.from({PLAIN}).toString();",
        f"const d = Buffer.from({KEYED}.map(b => b ^ 66)).toString('utf8');",
        f"const d = new TextDecoder().decode(new Uint8Array({PLAIN}));",
        # the file's own helper
        f"const h = a => a.map(c => {CHAR}(c ^ 66)).join(''); fetch(h({KEYED}));",
        f"fetch(h({KEYED})); function h(a) {{ return {CHAR}(...a.map(c => c ^ 66)); }}",
        f"function h(a) {{ let s = ''; for (const c of a) s += {CHAR}(c ^ 66); return s; }}"
        f" f(h({KEYED}));",
    ],
)
def test_numbers_fold_to_the_text(source: str) -> None:
    (found,) = [f for f in folded(source) if f.value == URL]
    assert found.coded == ((0, len(URL)),) and found.verbatim == ()
    assert list(indicators(found)) == [(DECODED_URL_ID, URL)]


def test_a_typescript_helper_folds() -> None:
    source = (
        f"const h = (a: number[]): string => a.map((c) => {CHAR}(c ^ 66)).join(''); f(h({KEYED}));"
    )
    assert [f.value for f in folded(source, "typescript")] == [URL]


@pytest.mark.parametrize(
    "source",
    [
        f"let q = {KEYED}; let d = ''; for (const c of q) d += {CHAR}(c ^ 66);",  # may change
        f"const q = {KEYED}; for (let i = 1; i < q.length; i++) d += {CHAR}(q[i] ^ 66);",
        f"const q = {KEYED}; for (let i = 0; i < q.length; i += 2) d += {CHAR}(q[i] ^ 66);",
        f"const q = {KEYED}; for (let i = 0; i < q.length; i++) d += {CHAR}(q[j] ^ 66);",
        f"const q = {KEYED}; for (const c of q) {{ if (c) d += {CHAR}(c ^ 66); }}",
        f"const q = {KEYED}; for (const i in q) d += {CHAR}(i ^ 66);",
        f"for (const c of q) d += {CHAR}(c ^ 66);",  # no list
        f"function h(q) {{ for (const c of q) d += {CHAR}(c); }}",
        f"const d = {KEYED}.map(c => {CHAR}(c ^ key)).join('');",
        f"const d = {KEYED}.map(c => other(c ^ 66)).join('');",
        f"const d = {KEYED}.map((c, i) => {CHAR}(c ^ i)).join('');",
        "const d = [1, 2, x].map(c => c).join('');",
        f"f(h({KEYED})); function h(a) {{ log(a); return a.length; }}",
        f"f(h({KEYED})); function h(a, b) {{ return {CHAR}(...a); }}",
        f"f(h({KEYED}));",
        f"function h(a) {{ return {CHAR}(...a); }} const g = h => h({PLAIN});",  # another `h`
        f"const d = {CHAR}(...rest);",
        f"const d = Buffer.from({PLAIN});",
        "const d = Buffer.from([104, 105]).toString('utf16le');",
    ],
)
def test_anything_else_does_not(source: str) -> None:
    assert [f for f in folded(source) if f.coded] == []


def test_an_inner_function_of_the_same_name_is_the_one_called() -> None:
    source = (
        f"function h(a) {{ return {CHAR}(...a); }}\n"
        f"function run() {{ function h(a) {{ return a; }} f(h({PLAIN})); }}"
    )
    assert folded(source) == []


def test_only_the_decoded_part_is_coded() -> None:
    host = numbers("kx.invalid")
    (found,) = folded(f'const u = "https://" + {CHAR}(...{host}) + "/a";')
    assert found.value == "https://kx.invalid/a" and found.coded == ((8, 18),)
    assert found.verbatim == ((0, 8), (18, 20))
    assert list(indicators(found)) == [(DECODED_URL_ID, "https://kx.invalid/a")]


@pytest.mark.parametrize(
    "source",
    [
        f'const u = "https://kx.invalid/" + {CHAR}(...{numbers("a/b")});',  # the host is plain
        f"const u = {CHAR}(...{numbers('https://')}) + host;",  # no host
        f"const u = {CHAR}(...{numbers('https://localhost:3000/x')});",
        f"const u = {CHAR}(...{numbers('http://127.0.0.1/x')});",
        f"const u = {CHAR}(...{numbers('https://www.example.com/x')});",
        f"const u = {CHAR}(...{numbers('https://whatsapp.com/channel/0029Vkx')});",  # 0031
        'const u = "https://kx" + ".invalid/a";',  # in pieces, not in numbers
        'const u = atob("aHR0cHM6Ly9reC5pbnZhbGlkL2E=");',
    ],
)
def test_no_decoded_url(source: str) -> None:
    assert [hit for f in folded(source) for hit in indicators(f)] == []


def test_a_known_service_is_named_once() -> None:
    (found,) = folded(f"const u = {CHAR}(...{numbers('https://webhook.site/x')});")
    assert list(indicators(found)) == [("static.exfil-endpoint", "webhook.site")]


def test_a_decoded_url_past_the_value_cut_is_kept() -> None:
    pad = numbers("A" * 4090)
    source = f"const p = {CHAR}(...{pad}), u = p + ' ' + {CHAR}(...{PLAIN});"
    assert any(hit == (DECODED_URL_ID, URL) for f in folded(source) for hit in indicators(f))


def test_spans() -> None:
    both = concat([Fold("ab", ((0, 2),)), Fold("cde", coded=((0, 3),))])
    assert (
        both
        == Fold("abcde", ((0, 2),), ((2, 5),))
        == Fold("ab", ((0, 2),)) + Fold("cde", coded=((0, 3),))
    )
    assert both.part(1, 4) == Fold("bcd", (), ((1, 3),))
    assert cut_spans(((2, 5), (7, 9)), 4, 7) == ((0, 1),)


@pytest.mark.parametrize(
    "source",
    [
        f"s += {CHAR}(c);" * 40_000,
        f"for (const c of q) s += {CHAR}(c ^ 1);" * 20_000,
        f"function d(a) {{ return a.map(c => {CHAR}(c ^ 1)).join('') }};" + "d([1,2]);" * 40_000,
        f"const q = [{'65,' * (MAX_LIST - 1)}65];" + f"q.map(c => {CHAR}(c ^ 1)).join('');" * 5_000,
        "f([" + "1," * 500_000 + "1]);",
    ],
)
def test_crafted_files_stay_cheap(source: str) -> None:
    started = time.process_time()
    analyse_source(source.encode(), "javascript")
    assert time.process_time() - started < 20
