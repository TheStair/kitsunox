"""`lang.effects`: chmod modes, `createRequire` uses, named environment reads, install guards
(small, inert JavaScript; nothing here runs)."""

import itertools

import pytest

from kitsunox.lang.effects import (
    IMPORTABLE,
    MAX_TAINT_DEPTH,
    MAX_TAINT_ROUNDS,
    UnnamedLoad,
    chmod_modes,
    env_read_by_name,
    guard_only,
    requires_only_json,
    requires_only_resolve,
    unnamed_load,
)


def js(code: str) -> bytes:
    return code.encode()


def test_chmod_modes() -> None:
    code = js(
        'fs.chmodSync(p, 0o755); chmod(q, "755"); fs.promises.chmod(r, info.mode | 0o111);\n'
        "fs.lchmodSync(s, 493); fs.chmodSync(t, 0755); fs.chmodSync(u, mode);"
    )
    assert chmod_modes(code, "javascript") == (0o755, 0o755, 0o111, 0o755, 0o755, None)
    assert chmod_modes(js("fs.chmodSync(p)"), "javascript") == (None,)
    assert chmod_modes(js('console.log("chmod it")'), "javascript") == ()
    assert chmod_modes(js("fs.chmodSync(p, 0o4755)"), "javascript") == (0o4755,)
    assert chmod_modes(js("fs.chmodSync(p, 0o755"), "javascript") is None  # parse error


@pytest.mark.parametrize(
    ("code", "ok"),
    [
        ('const require = createRequire(import.meta.url); require.resolve("node-pty");', True),
        ('createRequire(import.meta.url).resolve("node-pty/package.json")', True),
        (
            'const r = createRequire(createRequire(import.meta.url).resolve("a")); r.resolve("b")',
            True,
        ),
        ('const require = createRequire(import.meta.url); require("evil");', False),
        ('createRequire(import.meta.url)("evil")', False),
        ("const r = createRequire(import.meta.url); load(r);", False),
        ("const { resolve } = createRequire(import.meta.url);", False),
        ("const r = createRequire(import.meta.url); r.resolve.call(null, 'x')", False),
        ('import { createRequire } from "node:module";', True),
    ],
)
def test_requires_only_resolve(code: str, ok: bool) -> None:
    assert requires_only_resolve(js(code), "javascript") is ok


@pytest.mark.parametrize(
    ("code", "ok"),
    [
        ("const p = require.resolve(`${pkg}/package.json`); require(p).version;", True),
        ('require(path.join(here, "package.json"))', True),
        ('require(dir + "/manifest.json")', True),
        ("require(`${root}/data/${name}.json`)", True),
        (
            "let m; try { m = require.resolve(`${t}/package.json`, { paths: [d] }); } catch {}\n"
            "require(m).version;",
            True,
        ),
        ('require("fs"); require("./lib/x.js");', True),  # constants: the profile reads them
        # Anything that may load code.
        ("require(path.join(dir, name))", False),
        ("const p = join(d, 'x.json'); p = other; require(p);", False),  # reassigned
        ("let p = a; let p2 = 'x.json'; require(p)", False),
        ("let p = 'x.json'; p += '.js'; require(p)", False),
        ("import(path.join(here, 'x.json'))", False),
        ("require(`${root}/${name}`)", False),
        ("require.extensions['.json'] = require.extensions['.js']; require(d + '/x.json')", False),
        ("require()", False),
    ],
)
def test_requires_only_json(code: str, ok: bool) -> None:
    assert requires_only_json(js(code), "javascript") is ok


@pytest.mark.parametrize(
    ("code", "ok"),
    [
        ("if (process.env.CI) process.exit(0);", True),
        ("const env = process.env; if (env.CI || env['NO_COLOR']) process.exit(0);", True),
        (
            "function isCI(env) { return Boolean(env.CI && env.CI.toLowerCase()); }\n"
            "isCI(process.env);",
            True,
        ),
        ("const f = (e) => e.CI === '1'; f(process.env);", True),
        ("if (process.env === undefined) {}", True),
        # Whole-environment uses stay whole.
        ("const env = process.env; send(JSON.stringify(env));", False),
        ("const env = process.env; Object.keys(env);", False),
        ("spawn('x', [], { env: process.env });", False),
        ("spawn('x', [], { env: { ...process.env } });", False),
        ("send(process.env);", False),  # not a function the file declares
        ("function f(a, env) { return env.CI; } f(process.env);", True),  # never used
        ("function f(a) { return arguments[0]; } f(process.env);", False),
        ("function f(env) { return env; } send(f(process.env));", False),
        ("function f(env) { return Object.entries(env); } f(process.env);", False),
        ("function f() { return arguments[0]; } f(process.env);", False),
        ("const env = process.env; env.FORCE_COLOR = '0';", True),  # sets one variable
        ("const env = process.env || {}; env.CI;", True),
        ("const env = opts.env ?? process.env; send(env);", False),
        ("send(process.env || {});", False),
        ("const e = ci ? {} : process.env; Object.keys(e);", False),
        ("if (process.env) process.exit(0); const n = process.env.CI ? 1 : 0;", True),
        ("const { CI, ...rest } = process.env;", False),
        ("const env = Reflect.get(process, 'env'); env.CI;", False),
        ("const env = process['env']; env.CI;", False),
        ("const env = process.env; const { CI } = env;", False),
    ],
)
def test_env_read_by_name(code: str, ok: bool) -> None:
    assert env_read_by_name(js(code), "javascript") is ok


@pytest.mark.parametrize(
    ("code", "ok"),
    [
        ("", True),
        ("process.exit(0)", True),
        (
            "if (process.versions.bun) process.exit(0); const [major, minor] = "
            "process.versions.node.split('.').map(Number); if (major < 22 || (major === 22 && "
            "minor < 13)) { console.error('Node 22.13 or newer is required'); process.exit(1); }",
            True,
        ),
        (
            "if(process.env.npm_config_global==='true'){console.error('global install refused');"
            "process.exit(1)}",
            True,
        ),
        (
            "const v = parseInt(process.version.slice(1), 10); if (v < 18) { "
            "console.log(`needs Node 18, found ${process.version}`); process.exit(1); } "
            "else if (process.platform === 'win32') { process.exit(0); }",
            True,
        ),
        # A banner, or a message on success, is not a guard (`shoal-cli@0.4.5`).
        ("console.log('Thanks for installing!')", False),
        ("if (process.env.CI) process.exit(0); console.log('Run kx init')", False),
        ("if (process.platform === 'darwin') { console.log('hi'); process.exit(0); }", False),
        # Anything that does more.
        ("require('fs').writeFileSync('x', '1')", False),
        ("if (major < 22) { require('child_process').execSync('id'); process.exit(1); }", False),
        ("const h = require('os').homedir();", False),
        ("const k = process.env; process.exit(0);", False),
        ("const s = process.env['A' + 'B'];", False),
        ("const v = process.versions.node.split('.').map(eval);", False),
        ("const v = process.version.constructor.constructor('return 1')();", False),
        ("process.exit(code)", False),
        ("for (;;) {}", False),
        ("x = 1;", False),
        ("const f = () => { fetch('https://x.invalid'); };", False),
        (
            "if (process.version < 'v18') { console.error(fetch('https://x')); process.exit(1); }",
            False,
        ),
        ("process.exit(0", False),
    ],
)
def test_guard_only(code: str, ok: bool) -> None:
    assert guard_only(js(code), "javascript") is ok


@pytest.mark.parametrize(
    ("code", "where"),
    [
        ("const m = require(name);", "line 1: require(name)"),
        # A computed `import` first: what can run any file wins.
        ("import(a);\nrequire(b)", "line 2: require(b)"),
        ("import(a);\neval(readFileSync(b))", "line 2: eval(readFileSync(b))"),
        (
            'eval(fs.readFileSync("CHANGELOG.md", "utf8"))',
            'line 1: eval(fs.readFileSync("CHANGELOG.md", "utf8"))',
        ),
        (
            "const t = fs.readFileSync(p).toString();\nconst u = t.trim();\nnew Function(u)();",
            "line 3: new Function(u)",
        ),
        (
            "vm.runInThisContext(String(require('fs').readFileSync(f)))",
            "line 1: vm.runInThisContext(String(require('fs').readFileSync(f)))",
        ),
        (
            "const s = readFileSync(x);\nmodule._compile(`${s}`, f)",
            "line 2: module._compile(`${s}`, f)",
        ),
        ("let t;\nt = await readFileSync(p) + '';\nFunction('a', t)", "line 3: Function('a', t)"),
        # `require.extensions` can make any file run, `.json` or not.
        (
            'require.extensions[".md"] = f; require(path.join(d, "x.json"))',
            'line 1: require(path.join(d, "x.json"))',
        ),
        # A parse error doesn't hide it.
        ("let q = 1 +;\nrequire(z)", "line 2: require(z)"),
    ],
)
def test_unnamed_load(code: str, where: str) -> None:
    assert unnamed_load(js(code), "javascript") == UnnamedLoad(where, any_file=True)


def test_a_computed_import_runs_only_modules() -> None:
    """Node's ESM loader refuses `import("./README.md")`: only `IMPORTABLE` files can run."""
    code = js("await import(`./locale/${lang}.js`);\nimport(a)")
    found = UnnamedLoad("line 1: import(`./locale/${lang}.js`)", any_file=False)
    assert unnamed_load(code, "javascript") == found
    assert {"js", "mjs", "cjs"} == IMPORTABLE  # not `.ts` under `node_modules`, nor `.md`


@pytest.mark.parametrize(
    "code",
    [
        'const x = require("./a"); import("./b"); require(`./c.js`); require("./d" + "e");',
        'const p = path.join(__dirname, "package.json"); require(p);',
        'require(path.join(dir, "package.json"))',
        "__webpack_require__(12); module.require(x); require.resolve(x); require()",
        'const t = fs.readFileSync(p, "utf8"); console.log(eval("1+1"));',
        "const t = readFileSync(p); log(t); eval(other);",
        "fs.readFile(p, (e, t) => eval(t))",  # only `readFileSync` is followed
    ],
)
def test_not_an_unnamed_load(code: str) -> None:
    assert unnamed_load(js(code), "javascript") is None


def test_unnamed_load_limits() -> None:
    found = unnamed_load(js("const a: string = require(name as string);"), "typescript")
    assert found is not None and found.where == "line 1: require(name as string)"
    found = unnamed_load(js("require(" + "a" * 100 + ")"), "javascript")
    assert found is not None and found.where == f"line 1: require({'a' * 72}..."
    assert unnamed_load(b" " * (16 * 1024 * 1024 + 1) + b"require(x)", "javascript") is None


def test_unnamed_load_bounds() -> None:
    """A member of a read's value carries it; past `MAX_TAINT_ROUNDS` names in a chain or
    `MAX_TAINT_DEPTH` nested expressions, the value is no longer followed."""
    found = unnamed_load(js("eval(readFileSync(p).body)"), "javascript")
    assert found is not None and found.any_file
    names = [f"a{i}" for i in range(MAX_TAINT_ROUNDS + 2)]
    chain = "\n".join(f"const {b} = {a};" for a, b in itertools.pairwise(names))
    short = js(f"const a0 = readFileSync(p);\n{chain}\neval(a{MAX_TAINT_ROUNDS - 1});")
    assert unnamed_load(short, "javascript") is not None
    long = js(f"const a0 = readFileSync(p);\n{chain}\neval(a{MAX_TAINT_ROUNDS + 1});")
    assert unnamed_load(long, "javascript") is None
    deep = "(" * (MAX_TAINT_DEPTH + 1) + "readFileSync(p)" + ")" * (MAX_TAINT_DEPTH + 1)
    assert unnamed_load(js(f"eval({deep})"), "javascript") is None


def test_a_deeply_nested_guard_is_no_guard_and_no_crash() -> None:
    # Review fix: a `+` of 3,000 terms raised `RecursionError` out of the reader.
    from kitsunox.lang.effects import guard_only

    source = ("const v = " + "+".join(["process.version"] * 3000) + ";").encode()
    assert guard_only(source, "javascript") is False
