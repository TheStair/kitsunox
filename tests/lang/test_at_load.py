"""`lang.at_load`: which identity reads run when a file is loaded (inert snippets, parsed only)."""

import pytest

from kitsunox.lang.javascript import analyse_source, in_comment, network_at_load


def at_load(source: bytes, language: str = "javascript") -> list[tuple[str, int]]:
    return [(u.detail, u.line) for u in analyse_source(source, language).identity_at_load]


def test_top_level_reads_run_at_load() -> None:
    """The dependency-confusion probe moved from `preinstall` to `index.js`."""
    source = b"""const os = require("os");
const data = JSON.stringify({ h: os.hostname(), u: os.userInfo().username, d: os.homedir() });
"""
    assert at_load(source) == [("hostname", 2), ("userInfo", 2), ("homedir", 2)]


@pytest.mark.parametrize(
    "source",
    [
        b"function f() { return os.hostname(); }\nf();",  # a declaration called by name
        b"const f = () => os.hostname();\nf.call(null);",
        b"let f; f = function () { return os.hostname(); };\nf.apply(null, []);",
        b"(function () { os.hostname(); })();",  # called in place
        b"!function () { os.hostname(); }.call(this);",
        b"async function main() { await go(); }\nasync function go() { os.hostname(); }\n"
        b"main().catch(() => {});",  # through two named functions
        b"setTimeout(() => { os.hostname(); }, 5000);",  # a timer started at load
        b"collect('host', () => os.hostname());",  # passed to a call that runs
        b"new Promise((resolve) => resolve(os.hostname()));",  # an executor runs at once
        b"import { hostname } from 'node:os';\nconst h = hostname();",
    ],
)
def test_what_runs_at_load(source: bytes) -> None:
    assert [name for name, _ in at_load(source)] == ["hostname"]


@pytest.mark.parametrize(
    "source",
    [
        b"function f() { return os.hostname(); }\nmodule.exports = f;",  # exported, not called
        b"export function f() { return os.hostname(); }",
        b"exports.f = () => os.hostname();",
        b"class K { m() { return os.hostname(); } }\nnew K().m();",  # methods never count
        b"const o = { m() { return os.hostname(); } };\no.m();",
        b"function a() { b(); }\nfunction b() { a(); os.hostname(); }",  # a cycle, never called
        b"new Thing(() => os.hostname());",  # only a Promise executor runs at once
        b'const k = "host" + "name";\nos[k]();',  # a computed name is not followed
        b"const h = os.hostname;",  # not a call
    ],
)
def test_what_does_not_run_at_load(source: bytes) -> None:
    assert at_load(source) == []


def test_typescript_and_evidence_limits() -> None:
    source = b"import os from 'os';\nconst n: string = os.hostname();\n" + b"os.hostname();\n" * 5
    reads = analyse_source(source, "typescript").identity_at_load
    assert [u.line for u in reads] == [2, 3, 4]  # MAX_EVIDENCE per name
    assert reads[0].snippet == "os.hostname()"


def test_a_file_without_identity_reads_skips_the_walk() -> None:
    assert at_load(b"function f() { g(); }\nf();") == []


def commands(source: bytes, language: str = "javascript") -> list[tuple[str, int]]:
    return [(u.detail, u.line) for u in analyse_source(source, language).commands_at_load]


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (b'exec("npm publish --access public");', "npm publish --access public"),
        (b"execSync(`cd ${dir} && npm publish`);", "cd ${dir} && npm publish"),
        (b'cp.execSync("npm " + "publish");', "npm publish"),
        (b'cp.execSync("npm publish --tag " + tag);', "npm publish --tag …"),
        (b'spawn("npm", ["publish", "--access", "public"]);', "npm publish --access public"),
        (b'const CMD = "npm publish";\nfunction go() { execSync(CMD); }\ngo();', "npm publish"),
        (b"(async () => { await execa('npm publish'); })();", "npm publish"),
        (b"setTimeout(() => exec('npm publish'), 1000);", "npm publish"),
        (b'execSync(("npm publish"));', "npm publish"),
        (b"execSync(cmd);", ""),  # a value the parse can't read
        (b"execSync();", ""),
    ],
)
def test_commands_that_run_at_load(source: bytes, expected: str) -> None:
    assert [text for text, _ in commands(source)] == [expected]


def test_a_wrapper_of_a_runner_counts_once_its_caller_runs() -> None:
    """`@emilgroup/*`: `function run(cmd) { return execSync(cmd, ...); }`, then `run("...")`."""
    source = b"""function run(cmd) { return execSync(cmd, { stdio: "inherit" }); }
run("npm publish --access public");
"""
    assert commands(source) == [("", 1), ("npm publish --access public", 2)]
    assert commands(source.replace(b'run("npm', b'exports.go = () => run("npm')) == []
    for wrapper, language in (
        (b"const run = cmd => execSync(cmd);", "javascript"),
        (b"const run = (cmd = 'ls') => execSync(cmd);", "javascript"),
        (b"function run(cmd: string, o = {}) { return execSync(cmd, o); }", "typescript"),
    ):
        found = commands(wrapper + b'\nrun("npm publish");', language)
        assert found[-1] == ("npm publish", 2)
    # a function that runs its own command is not a wrapper: calls to it run nothing more
    assert commands(b'function go() { execSync("ls"); }\ngo(1);') == [("ls", 1)]
    assert commands(b"function go(a) { execSync(b); }\ngo(1);") == [("", 1)]


@pytest.mark.parametrize(
    "source",
    [
        b'function release() { execSync("npm publish"); }\nmodule.exports = release;',
        b'class R { publish() { execSync("npm publish"); } }\nnew R().publish();',
        b'const o = { go() { execSync("npm publish"); } };\no.go();',
        b'exports.release = () => execSync("npm publish");',
        b'console.log("npm publish");',  # printed, not run
    ],
)
def test_commands_that_do_not_run_at_load(source: bytes) -> None:
    assert commands(source) == []


def test_command_texts_are_kept_once_and_cut() -> None:
    source = b'exec("npm publish");\nexec("npm publish");\nexec("' + b"x" * 300 + b'");'
    found = commands(source)
    assert found[0] == ("npm publish", 1)
    assert len(found) == 2 and len(found[1][0]) == 200
    many = b"\n".join(b'exec("echo %d");' % i for i in range(60))
    assert len(commands(many)) == 50


@pytest.mark.parametrize(
    ("source", "reaches"),
    [
        (b"fetch('https://x.example.invalid');", True),
        (b"const https = require('https'); https.get('https://x.example.invalid');", True),
        (b"require('dns').lookup('x.example.invalid', () => {});", True),
        (b"new WebSocket('wss://x.example.invalid');", True),
        (b"(async () => { await axios.post(u, d); })();", True),
        (b"require('child_process').execSync('curl -s https://x.example.invalid');", True),
        (b"async function f() { await fetch(u); }\nf();", True),
        (b"export async function f() { await fetch(u); }", False),
        (b"class C { get() { return fetch(u); } }", False),
        (b"const m = new Map(); m.get('a'); Promise.resolve(1);", False),
        (b"require('child_process').execSync('git rev-parse HEAD');", False),
        (b"const url = 'https://x.example.invalid';", False),
        # review fix: local names for a network function, and methods called at load
        (b"const h = require('https'); const g = h.get; g('https://x.example.invalid');", True),
        (b"const { get } = require('https'); get(u);", True),
        (b"const { request: r } = require('http'); r(u).end();", True),
        (b"const send = axios.post.bind(axios); send(u, d);", True),
        (b"let f; f = fetch; f(u);", True),
        (b"const o = { run() { fetch(u); } }; o.run();", True),
        (b"const o = { run: () => fetch(u) }; o.run();", True),
        (b"class P { ping() { return fetch(u); } }\nnew P().ping();", True),
        (b"const m = new Map(); const g = m.get; g('a');", False),
        (b"const { get } = require('lodash'); get(o, 'a');", False),
        (b"const o = { run() { fetch(u); } }; module.exports = o;", False),
        # ultrareview of #7 (canary v4): every module family `NETWORK_USE` accepts
        (b"require('dns').resolve('x.example.invalid', () => {});", True),
        (b"const dns = require('dns'); dns.resolve(h, () => {});", True),
        (b"const dns = require('node:dns'); dns.resolveMx(h, () => {}); dns.reverse(ip);", True),
        (b"const dns = require('dns'); dns.promises.resolve(h);", True),
        (b"const { resolve } = require('dns'); resolve(h, () => {});", True),
        (b"const r = new (require('dns').Resolver)(); r.resolve(h, () => {});", True),
        (b"const p = require('dns').promises; p.resolveTxt(h);", True),
        (b"import { resolve as r } from 'dns/promises'; await r(h);", True),
        (b"import * as dns from 'node:dns'; dns.resolveSrv(h, () => {});", True),
        (b"const d = require('dgram'); const s = d.createSocket('udp4'); s.send(m, 53, h);", True),
        (b"require('dgram').createSocket('udp4').send(m, 53, h);", True),
        (b"const net = require('net'); const s = new net.Socket(); s.connect(80, h);", True),
        (b"const { connect } = require('tls'); connect(443, h);", True),
        (b"const http2 = require('http2'); http2.connect(u);", True),
        (b"import { get } from 'https'; get(u);", True),
        (b"import { request as send } from 'node:http'; send(u).end();", True),
        (b"const x = require('https'); const { get: g } = x; g(u);", True),
        (b"const lib = require('https'); lib.request(u).end();", True),
        (b"(async () => { const dns = await import('dns'); dns.lookup(h, () => {}); })();", True),
        # canary v5 (re-review of finding 7): what a call handed a network function returns
        (
            b"const { promisify } = require('util'); const dns = require('dns');"
            b" promisify(dns.resolveTxt)(h);",
            True,
        ),
        (b"const util = require('util'); util.promisify(require('dns').lookup)(h);", True),
        (b"const dns = require('dns'); const q = util.promisify(dns.resolve4); q(h);", True),
        (b"const { resolveTxt } = require('dns'); promisify(resolveTxt)(h);", True),
        (b"const g = require('https').get; retry(3, g)(u);", True),
        (b"callbackify(fetch)(u, () => {});", True),
        (b"const q = util.promisify(fs.readFile); q(p); promisify(path.join)(a);", False),
        (
            b"const dns = require('dns');"
            b" module.exports = (h) => util.promisify(dns.resolveTxt)(h);",
            False,
        ),
        # configuration, servers, and calls the user makes are not
        (b"const dns = require('dns'); dns.setDefaultResultOrder('ipv4first');", False),
        (b"const http = require('http'); http.createServer(h).listen(3000);", False),
        (b"import { createServer } from 'node:http'; createServer(h).listen(1);", False),
        (b"const srv = require('http').createServer; srv(h);", False),
        (b"const net = require('net'); net.isIP(x);", False),
        (b"const https = require('https'); const agent = new https.Agent({});", False),
        (b"const dns = require('dns'); module.exports = (h) => dns.resolve(h, () => {});", False),
        (b"import https from 'https'; export function call(u) { return https.get(u); }", False),
        (b"const p = require('path'); p.resolve(a); router.resolve(b); Promise.resolve(1);", False),
    ],
)
def test_network_at_load(source: bytes, reaches: bool) -> None:
    """Step 4 W13f (`npm.canary-callback` v2): a network call, or a command that reaches the
    network, that runs when the file is loaded."""
    assert network_at_load(source, "javascript") is reaches


def test_in_comment() -> None:
    code = b"// see https://a.example.invalid\nconst b = 'https://b.example.invalid';\n"
    assert in_comment(code, "javascript", code.index(b"a.example"))
    assert not in_comment(code, "javascript", code.index(b"b.example"))
