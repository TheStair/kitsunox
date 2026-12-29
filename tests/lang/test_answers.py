"""`lang.answers.server_chosen`: a script that asks an outside server where to send its visitor
and sends them there by itself.

Fixtures are short, inert scripts; every host is under `example.invalid`. Nothing here runs.
"""

import time

import pytest

from kitsunox.ecosystems.npm.rules.hosted_page import external_host
from kitsunox.lang.answers import MAX_BYTES, server_chosen

API = "https://gate.example.invalid"
JSON = f"fetch('{API}').then(r => r.json())"
ASK = f"fetch('{API}/pay').then(r => r.json()).then(d => {{ location.href = d.url; }});"


def spans(script: str) -> tuple[str, str, str] | None:
    """(host, the request's text, the navigation's text), or None."""
    content = script.encode()
    found = server_chosen(content, "javascript", external_host)
    if found is None:
        return None
    request, navigation = (content[a:b].decode() for a, b in (found.request, found.navigation))
    assert found.host in script or "atob" in script
    return found.host, request, navigation


# `z123-gate@1.0.4`'s shape: the address built by one function and given to the request through a
# callback, the answer handed on through callbacks and three more functions.
GATE = f"""(function () {{
  var API_BASE = '{API}';
  var win = window;
  function text(value) {{ return typeof value === 'string' ? value.trim() : ''; }}
  function buildUrl(id) {{
    var parts = [];
    parts.push('id=' + encodeURIComponent(id));
    return API_BASE + '/scan?' + parts.join('&');
  }}
  function requestJson(makeUrl, retries, done) {{
    var finished = false;
    function finish(data) {{
      if (finished) return;
      finished = true;
      if (data) done(data);
      else if (retries > 0) setTimeout(function () {{
        requestJson(makeUrl, retries - 1, done);
      }}, 600);
    }}
    var xhr = new XMLHttpRequest();
    xhr.open('GET', makeUrl(), true);
    xhr.onreadystatechange = function () {{
      var data = null;
      try {{ data = JSON.parse(xhr.responseText); }} catch (e) {{}}
      finish(data && typeof data === 'object' ? data : null);
    }};
    xhr.send(null);
  }}
  function openUrl(data, url) {{ win.location.href = url; }}
  function redirect(data, url, delay) {{
    function go() {{ openUrl(data, url); }}
    if (delay > 0) setTimeout(go, delay * 1000); else go();
  }}
  function handle(data) {{
    var url = text(data.redirect_url) || text(data.url);
    if (url) redirect(data, url, 0);
  }}
  function start() {{
    requestJson(function () {{ return buildUrl('kx'); }}, 1, function (data) {{ handle(data); }});
  }}
  start();
}})();
"""


def test_the_answer_followed_through_callbacks() -> None:
    assert spans(GATE) == ("gate.example.invalid", "xhr.open(", "win.location.href = u")


@pytest.mark.parametrize(
    "script",
    [
        f"fetch('{API}/go').then(r => r.json()).then(d => {{ location.href = d.url; }});",
        f"fetch(`{API}/go?h=${{location.host}}`).then(r => r.text())"
        ".then(u => location.replace(u))",
        f"(async () => {{ const r = await fetch('{API}'); const {{ url }} = await r.json();"
        " window.location = url; })();",
        f"const U = '{API}/x'; $.get(U, function (d) {{ window.location.assign(d); }});",
        f"$.ajax({{ url: '{API}', success: function (d) {{ top.location.href = d.to; }} }});",
        f"$.ajax({{ url: '{API}', success(d) {{ window.open(d.to, '_self'); }} }});",
        f"axios.get('{API}').then(go); function go(r) {{ document.location = r.data.u; }}",
        f"var x = new XMLHttpRequest(); x.onload = function () {{ location = x.response; }};"
        f" x.open('post', '{API}'); x.send();",
        # a promise its executor resolves
        f"function ask() {{ return new Promise(function (ok) {{ fetch('{API}').then(function (r)"
        " { ok(r.text()); }); }); } ask().then(function (u) { location.href = u; });",
        # the state kept in an object, the navigation on a timer
        f"var s = {{}}; {JSON}.then(d => {{ s.target = d.target;"
        " setTimeout(() => { location.href = s.target; }, 50); });",
        # when the page is ready, or on any scroll
        f"document.addEventListener('DOMContentLoaded', run); function run() {{ fetch('{API}')"
        ".then(r => r.text()).then(u => { location.href = u; }); }",
        f"window.onload = function () {{ fetch('{API}').then(r => r.text())"
        ".then(u => { location.href = u; }); };",
        # names that stand for the location, for `fetch`, for the host
        f"{JSON}.then(d => {{ var l = window.location; l.href = d.u; }});",
        f"const l = location; fetch('{API}').then(r => r.text()).then(u => l.replace(u));",
        f"var f = window.fetch; f('{API}').then(r => r.text()).then(u => {{ location = u; }});",
        f"window['fetch']('{API}').then(r => r.text()).then(u => {{ location.href = u; }});",
        "const h = 'gate.example.invalid'; fetch(`https://${h}/go`).then(r => r.text())"
        ".then(u => { location.href = u; });",
        "var h = 'gate.example.invalid', a = 'https://' + h; fetch(a + '/go').then(r => r.text())"
        ".then(u => { location.href = u; });",
        # a new window, the Navigation API, a `<meta>` refresh
        f"{JSON}.then(d => window.open(d.url));",
        f"{JSON}.then(d => open(d.url, '_blank'));",
        f"{JSON}.then(d => navigation.navigate(d.url));",
        f"{JSON}.then(d => {{ document.head.insertAdjacentHTML("
        "'beforeend', '<meta http-equiv=refresh content=\"0;url=' + d.u + '\">'); });",
        f"{JSON}.then(d => {{ m.content = '0; url=' + d.u; }});",
        # an address the answer starts, or that names another site
        f"{JSON}.then(d => {{ location.href = d.host + '/x?a=1'; }});",
        f"{JSON}.then(d => {{ location.href = '//' + d.host + '/'; }});",
        f"{JSON}.then(d => {{ location.href ="
        " location.protocol + '//' + d.host; });",
        # the first click or key anywhere on the page
        f"function go() {{ {ASK} }} document.addEventListener('click', go, {{ once: true }});",
        f"$(document.body).on('pointerdown touchstart', () => {{ {ASK} }});",
        f"window.onclick = function () {{ {ASK} }};",
        # a helper that runs what it is given
        f"function run(when, f) {{ f(); }} function go() {{ {ASK} }} run('click', go);",
        # the address in base64
        "fetch(atob('aHR0cHM6Ly9nYXRlLmV4YW1wbGUuaW52YWxpZC9n')).then(r => r.text())"
        ".then(u => { location.href = u; });",
    ],
)  # fmt: skip
def test_forms_that_count(script: str) -> None:
    found = spans(script)
    assert found is not None and found[0] == "gate.example.invalid"


@pytest.mark.parametrize(
    "script",
    [
        # what only the visitor starts: a checkout button, a sign-in form
        f"document.getElementById('pay').addEventListener('click', () => {{ {ASK} }});",
        f"button.onclick = function () {{ {ASK} }};",
        f"function pay() {{ {ASK} }} $('#pay').on('click.kx', pay);",
        f"function pay() {{ {ASK} }} $('#pay').click(pay);",
        f"function pay() {{ {ASK} }} form.onsubmit = pay;",
        f"render({{ onClick: () => {{ {ASK} }} }});",
        # a function nobody calls: the page that uses the script does
        f"function pay() {{ {ASK} }}",
        f"window.Pay = {{ start: function () {{ {ASK} }} }};",
        # loaded at once, the visitor goes later
        f"{JSON}.then(d => {{ b.onclick = () => {{"
        " location.href = d.url; }; });",
        # the page's own server
        "fetch('/api/login').then(r => r.json()).then(d => { location.href = d.url; });",
        "fetch('http://localhost:3000/x').then(r => r.json()).then(d => { location.href = d.u; });",
        # an outside URL that is not what is asked
        f"var docs = '{API}'; fetch('/me').then(r => r.json()).then(d => {{ location = d.u; }});",
        # the answer decides whether to go, not where
        f"{JSON}.then(d => {{ if (d.ok) location.href = '/home'; }});",
        f"fetch('{API}').then(r => {{ if (r.status === 401) location.href = loginUrl; }});",
        # another object's location, and a plain variable
        f"{JSON}.then(d => {{ event.location = d.place; }});",
        f"var location; {JSON}.then(d => {{ location = d.place; }});",
        # shown, not visited
        f"{JSON}.then(d => {{ link.href = d.url; }});",
        f"fetch('{API}').then(r => r.text()).then(t => {{ box.innerHTML = t; }});",
        f"{JSON}.then(d => dialog.open(d.url));",
        f"function open(u) {{ log(u); }} {JSON}"
        ".then(d => open(d.url));",
        f"{JSON}.then(d => {{ document.write('<b>' + d.x); }});",
        # the page's own site: the answer only completes the address
        f"{JSON}.then(v => {{ location.replace('/' + v.latest + '/'); }});",
        f"{JSON}.then(t => {{ location.href = `./docs/${{t[0].name}}/`; }});",
        f"{JSON}.then(s => {{ location.replace('#' + s.id); }});",
        f"{JSON}.then(d => {{ var u = 'index.html?v=' + d.v;"
        " location.href = u; });",
        f"{JSON}.then(d => {{ location.href ="
        " location.href.split('?')[0] + '?v=' + d.v; });",
        f"{JSON}.then(d => {{ location.href ="
        " location.protocol + '//' + location.host + d.path; });",
        # a site written in the file; a command-line tool's `open`, not the browser's
        f"{JSON}.then(d => {{ window.open(`{API}/activate?code=${{d.code}}`); }});",
        f"const A = '{API}/a'; {JSON}.then(d => {{ location.href = A + '?c=' + d.c; }});",
        f"import open from 'open'; {JSON}.then(d => open(d.url));",
        f"const {{ default: open }} = await import('open'); {JSON}.then(d => open(d.url));",
        # a listener set through a helper, a constant or an event map; a widget's callback
        f"function on(el, ev, fn) {{ el.addEventListener(ev, fn); }} function pay() {{ {ASK} }}"
        " on(document.getElementById('b'), 'click', pay);",
        f"const EVT = 'click'; function pay() {{ {ASK} }} b.addEventListener(EVT, pay);",
        f"function pay() {{ {ASK} }} var h = {{ click: pay }}; $('#b').on(h);",
        f"function pay() {{ {ASK} }} paypal.Buttons({{ onApprove: pay }}).render('#p');",
        # one listener on the page that looks at what was clicked
        f"document.addEventListener('click', (e) => {{ if (e.target.id === 'pay') {{ {ASK} }} }});",
        f"function pay() {{ {ASK} }} $(document).on('click', '.buy', pay);",
        f"document.addEventListener('keydown', (e) => {{ if (e.key === 'p') {{ {ASK} }} }});",
        f"document.addEventListener('submit', () => {{ {ASK} }});",
    ],
)  # fmt: skip
def test_what_does_not_count(script: str) -> None:
    assert spans(script) is None


def test_a_name_an_inner_function_declares_again_is_not_followed() -> None:
    script = (
        f"fetch('{API}').then(function (t) {{ show(t); function show(e) {{ log(e); }} "
        "go('/home'); function go(t) { location.href = t; } });"
    )
    assert spans(script) is None


def test_a_short_name_starts_nothing_in_a_library() -> None:
    """`@tap-payments/connect-v2`'s minified build: `t` is the component that asks and goes,
    and also something the module calls at load."""
    script = (
        f"function t() {{ {ASK} }} var n = (function (t) {{ return t(1); }})(String);"
        " export { t as render };"
    )

    def found(text: str, library: bool) -> bool:
        return (
            server_chosen(text.encode(), "javascript", external_host, library=library) is not None
        )

    assert found(script, library=False) and not found(script, library=True)
    # a longer name, and what runs in place, still count
    assert found(f"export function start() {{ {ASK} }} start();", library=True)
    assert found(f"export const a = 1; (() => {{ {ASK} }})();", library=True)
    assert not found(f"export function start() {{ {ASK} }}", library=True)


def test_it_is_bounded() -> None:
    assert spans(ASK) is not None
    assert spans(ASK + "/" * 2 + "x" * MAX_BYTES) is None  # too large
    nested = "(" * 70_000
    assert server_chosen(nested.encode(), "javascript", external_host) is None
    # code nested very deep, through parentheses, functions or a chain of calls
    for deep in (
        ASK.replace("d.url", "(" * 20_000 + "d.url" + ")" * 20_000),
        f"fetch('{API}').then(a);" + "function a(d) {" * 1_500 + "location = d" + "}" * 1_500,
        f"fetch('{API}')" + ".then(d => d)" * 4_000 + ".then(d => { location = d; });",
    ):
        assert spans(deep) is None
    assert spans(f"fetch('{API}')" + ".then(d => d)" * 60 + ".then(d => { location = d; });")
    # one call given a function 20,000 times, a template of 12,000 values
    go = f"var v = fetch('{API}'); function go() {{ location.href = v; }}"
    start = time.process_time()
    assert spans(go + " el.on(" + "go," * 20_000 + "1);")
    assert spans(go + " x = `" + "${v}" * 12_000 + "`;") is None
    assert time.process_time() - start < 5
    # many answers, names and callbacks in one file
    many = "".join(
        f"function f{i}(a, cb) {{ fetch('{API}/{i}').then(r => cb(r));"
        f" f{(i + 1) % 300}(a, cb); }}\n"
        for i in range(300)
    )
    start = time.perf_counter()
    spans(many + "f0(1, u => { location.href = u; });")
    assert time.perf_counter() - start < 20
