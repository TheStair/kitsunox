"""Text decoded from a list of numbers (`Folder._decoded`, decision 0057), on inert snippets:
parsed, never run. The host is reserved."""

import time

import pytest

from kitsunox.lang.fold import MAX_LIST, Fold, concat, cut_spans
from kitsunox.lang.javascript import FOLD_BUDGET_UNREAD, FoldedString, analyse_source
from kitsunox.rules.folded import DECODED_HOST_ID, DECODED_URL_ID, indicators

URL = "https://api.kx-collector.invalid/meta"


def numbers(text: str, key: int = 0) -> str:
    return "[" + ", ".join(str(ord(c) ^ key) for c in text) + "]"


PLAIN, KEYED = numbers(URL), numbers(URL, 0x42)
CHAR = "String.fromCharCode"
Q = f"const q = {KEYED}; let d = '';"
HELPER = f"function h(a) {{ return a.map(c => {CHAR}(c ^ 66)).join(''); }}"
SHIFTED = "[" + ", ".join(str(ord(c) - 200) for c in URL) + "]"


OFFSET = "[" + ", ".join(str((ord(c) + 0x25) % 0x100) for c in URL) + "]"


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
        # an offset instead of a key, as `updated-license-checker` writes it (decision 0060)
        f"const d = {OFFSET}.map(c => {CHAR}((c - 0x25 + 0x100) % 0x100)).join('');",
        f"const d = Buffer.from({OFFSET}.map(c => (c - 37 + 256) % 256)).toString();",
        f"const K = 37, M = 256, q = {OFFSET}; let d = '';"
        f" for (const c of q) d += {CHAR}((c - K + M) % M);",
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
        # the helper given a name for the list (review of decision 0057: never asked)
        f"{HELPER} const q = {KEYED}; fetch(h(q));",
        f"{HELPER} const q = {KEYED}, u = h(q); fetch(u);",
        f"{HELPER} const q = new Uint8Array({KEYED}); fetch(h(q));",
        f"{HELPER} fetch(h(new Uint8Array({KEYED})));",
        f"{HELPER} const q = Uint8Array.from({KEYED}); fetch(h(q));",
        # small variants of the same decoders (the same review)
        f"const d = {SHIFTED}.map(c => {CHAR}(c + 200)).join('');",  # negative numbers
        f"const K = -200; const d = {SHIFTED}.map(c => {CHAR}(c - K)).join('');",
        f"function h(a) {{ return a.map(c => {CHAR}(c + 200)).join(''); }} f(h({SHIFTED}));",
        f"const d = {KEYED}.map(c => String.fromCodePoint(c ^ 66)).join('');",
        f"const d = String.fromCodePoint(...{PLAIN});",
        f"const d = String.fromCodePoint({PLAIN[1:-1]});",
        f"const d = {KEYED}.map((c, i) => {CHAR}(c ^ 66)).join('');",
        f"const d = {KEYED}.reduce((s, c) => s + {CHAR}(c ^ 66), '');",
        f"const d = {KEYED}.reduce(function (s, c) {{ return s + {CHAR}(c ^ 66); }}, '');",
        f"const d = Array.from({KEYED}, c => {CHAR}(c ^ 66)).join('');",
        f"const d = new TextDecoder().decode(Uint8Array.from({PLAIN}));",
        f"const d = Buffer.from({PLAIN}).toString('ascii');",
        f"{Q} for (const c of q) d = d + {CHAR}(c ^ 66);",
        f"function h(a) {{ let s = ''; for (const c of a) s = s + {CHAR}(c ^ 66); return s; }}"
        f" f(h({KEYED}));",
        f"{Q} for (let i = 0, n = q.length; i < n; i++) d += {CHAR}(q[i] ^ 66);",
        f"{Q} for (let i = 0; i <= q.length - 1; i++) d += {CHAR}(q[i] ^ 66);",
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
        f"let q = {KEYED}; {HELPER} fetch(h(q));",  # may change
        f"{HELPER} const q = {KEYED}; function g(q) {{ return h(q); }}",  # another `q`
        f"{HELPER} const q = {KEYED}; fetch(h(q, 1));",
        f"const d = {KEYED}.reduce((s, c) => {CHAR}(c ^ 66) + s, '');",  # backwards
        f"const d = {KEYED}.reduce((s, c) => s + {CHAR}(c ^ 66), 'x');",
        f"const d = {KEYED}.reduce((s, c) => s + {CHAR}(c ^ 66));",  # starts from a number
        f"{Q} for (const c of q) d = e + {CHAR}(c ^ 66);",
        f"{Q} for (const c of q) d = {CHAR}(c ^ 66) + d;",
        "const d = String.fromCodePoint(...[104, -1]);",  # raises
        f"for (let i = 0, q = other(); i < 3; i++) d += {CHAR}(q[i] ^ 66);" + f"const q = {KEYED};",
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


@pytest.mark.parametrize(
    ("url", "found"),
    [
        # the request goes to what follows the last `@`
        ("https://whatsapp.com@kx.invalid/x", True),
        ("https://a@kx.invalid/x", True),
        ("https://a:b@c@kx.invalid/x", True),
        ("https://www.example.com:80@kx.invalid/x", True),
        ("https://kx@www.example.com/x", False),
        ("https://kx.invalid@localhost/x", False),
        ("https://www.example.com/@kx.invalid", False),  # a path, a query, a fragment
        ("https://www.example.com?@kx.invalid", False),
        ("https://www.example.com#@kx.invalid", False),
        ("https://www.example.com\\\\@kx.invalid", False),  # `\\` ends a host as `/` does
    ],
)
def test_a_urls_host_is_the_one_the_request_goes_to(url: str, found: bool) -> None:
    hits = [h for f in folded(f"get({CHAR}(...{numbers(url)}));") for h in indicators(f)]
    assert hits == ([(DECODED_URL_ID, url)] if found else [])


HOST = "api.kx-collector.invalid"
H = f"{numbers(HOST, 66)}.map(c => {CHAR}(c ^ 66)).join('')"


@pytest.mark.parametrize(
    "source",
    [
        f"https.request({{ hostname: {H}, path: '/' }});",
        f"https.request({{ 'host': ({H}) }});",
        f"const h = {H}; https.request({{ method: 'POST', hostname: h }});",
        f"let h = {H}; https.request({{ host: h }});",
        f"const hostname = {H}; https.request({{ hostname, port: 443 }});",
        f"const o = {{}}; o.hostname = {H}; https.request(o);",
        f"const o = {{}}, h = {H}; o.host = h; https.request(o);",
    ],
)
def test_a_decoded_host_given_as_an_option_is_reported(source: str) -> None:
    assert [h for f in folded(source) for h in indicators(f)] == [(DECODED_HOST_ID, HOST)]


@pytest.mark.parametrize(
    "source",
    [
        f"const label = {H};",  # any dotted text: `app.js`, an OAuth client's id
        f"show({{ name: {H} }});",
        f"const h = {H}; show({{ name: h, host: other }});",
        f"https.request({{ hostname: {CHAR}(...{numbers('localhost')}) }});",
        f"https.request({{ hostname: {CHAR}(...{numbers('127.0.0.1')}) }});",
        f"https.request({{ hostname: {CHAR}(...{numbers('www.example.com')}) }});",
        "https.request({ hostname: 'kx' + '.invalid' });",  # in pieces, not in numbers
    ],
)
def test_no_decoded_host(source: str) -> None:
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


def nest(depth: int) -> str:
    return "c" if depth == 0 else f"({nest(depth - 1)}^{nest(depth - 1)})"


MANY = "[" + ",".join(str(n) for n in range(1000, 1000 + MAX_LIST)) + "]"


@pytest.mark.parametrize(
    "source",
    [
        f"const u = {MANY}.map(c => {CHAR}({nest(11)})).join('');",  # 24 s for 28 KB
        f"const A = {MANY};" + f"x = A.map(c => {CHAR}(c ^ 1)).join('');" * 1_000,  # 17 s
        f"function h(a) {{ return a.map(c => {CHAR}({nest(11)})).join(''); }}" + "h([1]);" * 5_000,
        f"const A = {MANY}; function h(a) {{ return a.map(c => {CHAR}(c ^ 1)).join(''); }}"
        + "h(A);" * 5_000,
        f"const A = {MANY};" + "h(A);" * 20_000,  # no such helper
        f"x = [{'9,' * 63}9].map(c => {nest(11)}).join('.');" * 40,  # an address (decision 0045)
        f"x = {MANY}.reduce((s, c) => s + {CHAR}({nest(11)}), '');",
        f"function h(a) {{ let s = ''; for (let i = 0; i < a.length /* {'x' * 500_000} */; i++)"
        f" s += {CHAR}(a[i]); return s; }}" + "h([1]);" * 20_000,
    ],
)
def test_an_item_costs_the_size_of_what_is_done_to_it(source: str) -> None:
    """Review of decision 0057: the budget counted the items of a list, not the arithmetic on each,
    so a small file took minutes. Past the budget the file is said not to be read whole."""
    started = time.process_time()
    found = analyse_source(source.encode(), "javascript")
    assert time.process_time() - started < 12
    assert found.unread == FOLD_BUDGET_UNREAD or "h(A)" in source


def test_a_long_key_expression_still_folds() -> None:
    body = "c" + " ^ 1 ^ 1" * 14 + " ^ 66"
    assert URL in [f.value for f in folded(f"d = {KEYED}.map(c => {CHAR}({body})).join('');")]
