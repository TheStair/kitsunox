"""`static.self-publish` (step 4 W18): code that renames or re-versions its own package and
publishes it again. The fixtures are inert text, never run: the "worm" calls a recorder named
`exec` (it pushes the command into an array), and no name, host or account is a real one."""

from __future__ import annotations

import time
from datetime import UTC, datetime
from pathlib import Path

from hypothesis import given
from hypothesis import strategies as st

from kitsunox.core.models import (
    Candidate,
    Change,
    PackageBatch,
    PackageVersionRef,
    PublishInfo,
    Severity,
    VersionSnapshot,
)
from kitsunox.core.rules import rules_fingerprint
from kitsunox.ecosystems.npm.rules import load_time
from kitsunox.rules import self_publish
from kitsunox.rules.self_publish import SelfPublish, publish_call
from kitsunox.rules.static import RULES
from kitsunox.stages.correlate import decide
from kitsunox.stages.static import (
    PREVIOUS_NOTE,
    BaseFiles,
    ContentCache,
    NewContent,
    analyse,
    analyse_batch,
    content_matches,
)
from kitsunox.util.hashing import sha256_hex

RULE = SelfPublish()

# The shape of the DataDog spam family's `auto.js` (a random name from a word list, the
# manifest rewritten, a publish, again on a timer), with the runner replaced by a recorder.
AUTO_JS = """\
const fs = require('fs');
const calls = [];
const exec = (command, done) => { calls.push(command); if (done) done(null, '', ''); };
const words = ['alpha', 'beta', 'gamma'];
const randomName = words[Math.floor(Math.random() * words.length)];

function republish() {
  const packageData = JSON.parse(fs.readFileSync('package.json', 'utf8'));
  packageData.name = `${randomName}-example`;
  fs.writeFileSync('package.json', JSON.stringify(packageData, null, 2));
  exec('npm publish --access public', (error, stdout, stderr) => {
    setTimeout(republish, 60000);
  });
}
republish();
"""
# The same without a name write: a random version, a timer.
RANDOM_VERSION_JS = """\
const fs = require('fs');
const { execSync } = { execSync: (command) => command };
setInterval(() => {
  const pkg = JSON.parse(fs.readFileSync('package.json', 'utf8'));
  pkg.version = `1.${Math.floor(Math.random() * 100)}.0`;
  fs.writeFileSync('package.json', JSON.stringify(pkg));
  execSync('npm publish');
}, 1000);
"""
# `@ohos-ports/ali-dedicated`-style release script: the version it is given, published once.
RELEASE_CJS = """\
const fs = require('fs');
const { execSync } = require('child_process');
const version = process.argv[2];
const pkg = JSON.parse(fs.readFileSync('package.json', 'utf8'));
pkg.version = version;
fs.writeFileSync('package.json', JSON.stringify(pkg, null, 2) + '\\n');
execSync(`npm publish --tag ${process.argv[3] || 'latest'}`, { stdio: 'inherit' });
"""
CHANGELOG = """\
# Changelog

## 1.2.0
- Released with `npm publish --access public` from CI; `package.json` now sets `name`.
"""
# A changelog quoting the whole shape as code: the rule matches the text, Stage 2's path step
# drops it (not a JavaScript or TypeScript file).
CHANGELOG_CODE = CHANGELOG + (
    '- `pkg.name = n + "-x"; fs.writeFileSync("package.json", JSON.stringify(pkg)); '
    'exec("npm publish")` was a bug.\n'
)


def ids(text: str) -> list[str]:
    return [m.rule_id for m in RULE.evaluate_text(text)]


def reported(path: str, text: str, base: dict[str, bytes] | None = None) -> list[str]:
    """`static.self-publish` as Stage 2 reports it for the file at `path` (`content_matches`),
    as `rule_id:severity`."""
    content = text.encode()
    item = NewContent(path=path, sha256=sha256_hex(content), size=len(content), first_version="1")
    matches = content_matches(item, content, BaseFiles(base), ContentCache(None, RULES))
    return [f"{m.rule_id}:{m.severity.value}" for m in matches if m.rule_id == SelfPublish.id]


def test_auto_js_fires_medium_and_reports_alone() -> None:
    (match,) = RULE.evaluate_text(AUTO_JS)
    assert (match.rule_id, match.severity, match.weight) == (SelfPublish.id, Severity.MEDIUM, 3)
    assert match.line == 11 and "npm publish" in match.snippet
    assert "line 11" in match.explanation and "line 10" in match.explanation
    assert "`name` (line 9)" in match.explanation
    assert "unwanted" not in match.explanation.lower()
    assert reported("auto.js", AUTO_JS) == ["static.self-publish:medium"]
    finding = match.finding("auto.js")
    assert decide([finding]).forwarded  # MEDIUM: it reports the version on its own


def test_random_version_on_a_timer_fires() -> None:
    (match,) = RULE.evaluate_text(RANDOM_VERSION_JS)
    assert "`version` (line 5) with a random value (line 5)" in match.explanation
    assert "timer or in a loop (line 3)" in match.explanation


def test_version_needs_both_a_random_value_and_a_timer_or_loop() -> None:
    no_loop = RANDOM_VERSION_JS.replace("setInterval(() => {", "(() => {").replace(
        "}, 1000);", "})();"
    )
    assert ids(no_loop) == []
    no_random = RANDOM_VERSION_JS.replace("Math.floor(Math.random() * 100)", "Date.now() % 7")
    assert ids(no_random) == []
    endless = no_loop.replace("(() => {", "while (true) {").replace("})();", "}")
    assert ids(endless) == [SelfPublish.id]
    crypto = no_random.replace("Date.now() % 7", "crypto.randomInt(9)")
    assert ids(crypto) == [SelfPublish.id]


def test_release_script_with_version_from_argv_gives_nothing() -> None:
    assert ids(RELEASE_CJS) == []
    assert reported("script/publish.cjs", RELEASE_CJS) == []


def test_changelog_mentioning_npm_publish_gives_nothing() -> None:
    assert ids(CHANGELOG) == []
    assert SelfPublish.id not in {m.rule_id for m in analyse(CHANGELOG.encode())}
    assert ids(CHANGELOG_CODE) == [SelfPublish.id]
    assert reported("CHANGELOG.md", CHANGELOG_CODE) == []
    # The worm's whole text under a name that isn't JavaScript or TypeScript: not this rule's.
    assert reported("notes/auto.md", AUTO_JS) == []
    assert reported("auto.txt", AUTO_JS) == []
    assert reported("src/auto.ts", AUTO_JS) == ["static.self-publish:medium"]
    assert reported("bin/auto.mjs", AUTO_JS) == ["static.self-publish:medium"]


def test_each_part_is_needed() -> None:
    no_publish = AUTO_JS.replace("npm publish --access public", "npm pack")
    no_write = AUTO_JS.replace("fs.writeFileSync('package.json'", "console.log('package.json'")
    no_manifest = AUTO_JS.replace("'package.json'", "'manifest.json'")
    no_name = AUTO_JS.replace("packageData.name =", "const renamed =")
    for text in (no_publish, no_write, no_manifest, no_name):
        assert ids(text) == []
    # A comparison is not an assignment.
    assert ids(AUTO_JS.replace("packageData.name = ", "packageData.name === ")) == []


def test_publish_call_forms() -> None:
    assert publish_call("spawn('npm', ['publish', '--access', 'public'])") is not None
    assert publish_call('spawnSync("npm.cmd", ["--userconfig=x", "publish"])') is not None
    assert publish_call("execa('yarn', ['npm', 'publish'])") is not None
    assert publish_call("cp.execSync(`cd ${dir} && npm publish --tag next`)") is not None
    assert publish_call("execFileSync('pnpm', ['publish'])") is not None
    assert publish_call("exec('npm run publish')") is None
    assert publish_call("spawn('npm', ['run', 'publish'])") is None
    assert publish_call("console.log('npm publish')") is None
    assert publish_call("myexec('npm publish')") is None
    # The command is read from the first argument only, on its line.
    assert publish_call("exec(command, 'npm publish')") is None
    assert publish_call("exec('npm\npublish')") is None


def test_bracketed_name_and_fs_extra_writes() -> None:
    text = AUTO_JS.replace("packageData.name =", "packageData['name'] =").replace(
        "fs.writeFileSync('package.json', JSON.stringify(packageData, null, 2))",
        "fse.outputJsonSync('package.json', packageData)",
    )
    assert ids(text) == [SelfPublish.id]


def test_one_finding_per_file() -> None:
    twice = AUTO_JS + "\nexec('npm publish');\n"
    assert len(RULE.evaluate_text(twice)) == 1


def test_same_file_in_the_previous_release_is_not_new() -> None:
    # Lines move between releases; the key masks the line numbers in the explanation.
    base = {"auto.js": ("// v1\n" + AUTO_JS).encode()}
    assert reported("auto.js", AUTO_JS, base) == ["static.self-publish:low"]
    content = AUTO_JS.encode()
    item = NewContent(
        path="auto.js", sha256=sha256_hex(content), size=len(content), first_version="2"
    )
    (match,) = [
        m
        for m in content_matches(item, content, BaseFiles(base), ContentCache(None, RULES))
        if m.rule_id == SelfPublish.id
    ]
    assert match.explanation.endswith(PREVIOUS_NOTE)


def test_registered_and_publish_command_shared() -> None:
    assert SelfPublish.id in {r.id for r in RULES}
    assert vars(load_time)["PUBLISH_COMMAND"] is self_publish.PUBLISH_COMMAND
    without = [r for r in RULES if r.id != SelfPublish.id]
    assert rules_fingerprint(RULES) != rules_fingerprint(without)


@given(st.text(max_size=400))
def test_never_fires_without_its_three_parts(text: str) -> None:
    matches = RULE.evaluate_text(text)
    if "publish" not in text or "package.json" not in text:
        assert matches == ()
    for match in matches:
        assert match.severity is Severity.MEDIUM


@given(st.sampled_from(["exec", "execSync", "spawn", "spawnSync", "execa", "execFile"]))
def test_every_runner_name(runner: str) -> None:
    text = AUTO_JS.replace("exec('npm publish", f"{runner}('npm publish")
    assert ids(text) == [SelfPublish.id]


def test_stage2_reports_an_auto_js_nothing_loads(tmp_path: Path) -> None:
    """A new package whose `main` is an ordinary module and whose `auto.js` nothing loads (no
    hook, no `bin`): Stage 2 reads every new file, so the publisher is found all the same."""
    snapshot = VersionSnapshot(
        ref=PackageVersionRef(ecosystem="npm", name="kx-spam", version="1.0.0"),
        publish=PublishInfo(published_at=datetime(2026, 12, 19, tzinfo=UTC)),
        manifest={"name": "kx-spam", "version": "1.0.0", "main": "index.js"},
    )
    tree = {
        "package.json": b'{"name": "kx-spam", "version": "1.0.0", "main": "index.js"}',
        "index.js": b"module.exports = 1;\n",
        "auto.js": AUTO_JS.encode(),
    }
    batch = PackageBatch(
        ecosystem="npm",
        name="kx-spam",
        base=None,
        versions=(Candidate(change=Change(new=snapshot)),),
    )
    cache = ContentCache(tmp_path / "static.sqlite", RULES)
    (read,) = analyse_batch(batch, lambda _: tree, cache).versions
    cache.close()
    (finding,) = [f for f in read.findings if f.rule_id == SelfPublish.id]
    assert finding.severity is Severity.MEDIUM
    assert finding.evidence[0].path == "auto.js" and finding.evidence[0].line_start == 11
    assert read.history[-1].flagged
    assert decide(read.findings).forwarded


RELEASE_WITH_ERROR_CLASS = """\
const fs = require("fs");
const { execSync } = require("child_process");
class ReleaseError extends Error {
  constructor(m) { super(m); this.name = "ReleaseError"; }
}
function step(fn) { fn.name = fn.name || "step"; return fn; }
const pkg = JSON.parse(fs.readFileSync("package.json", "utf8"));
pkg.version = process.argv[2];
if (!pkg.version) throw new ReleaseError("no version");
fs.writeFileSync("package.json", JSON.stringify(pkg, null, 2));
execSync("npm publish --access public");
"""


def test_an_error_class_s_name_is_no_rename() -> None:
    # Review fix: any `.name =` counted, so this release script (the version it is given,
    # published once) was MEDIUM "sets a package's `name` (line 4)".
    assert ids(RELEASE_WITH_ERROR_CLASS) == []
    renamed = RELEASE_WITH_ERROR_CLASS.replace(
        "pkg.version = process.argv[2];", "pkg.name = `${process.argv[2]}-x`;"
    )
    assert ids(renamed) == [SelfPublish.id]


def test_a_github_packages_scope_and_a_fixed_name_are_no_rename() -> None:
    scoped = RELEASE_WITH_ERROR_CLASS.replace(
        "pkg.version = process.argv[2];", 'pkg.name = "@owner/" + pkg.name;'
    ).replace("npm publish --access public", "npm publish --registry https://npm.example.invalid")
    assert ids(scoped) == []
    fixed = RELEASE_WITH_ERROR_CLASS.replace(
        "pkg.version = process.argv[2];", 'pkg.name = "kx-beta";'
    )
    assert ids(fixed) == []


def test_a_name_set_on_an_object_never_written_is_no_rename() -> None:
    other = AUTO_JS.replace("packageData.name =", "const meta = {}; meta.name =")
    assert ids(other) == []


# Fix loop F5 (2026-12-24): static.self-publish v3.

MINIFIED_RELEASE = (
    'const fs=require("fs");const{execSync}=require("child_process");'
    "function a(e,t){e.name=t;return e}function b(e){return JSON.stringify(e,null,2)}"
    'function c(r){const o=JSON.parse(fs.readFileSync("package.json"));o.version=r;'
    'fs.writeFileSync("package.json",b(o));execSync("npm publish")}module.exports={a,c};'
)


def test_a_name_set_on_an_object_that_feeds_no_write_is_no_rename() -> None:
    # R8-17: v2 tied `e.name = t` in one minified helper to `JSON.stringify(e` in another
    assert SelfPublish.version >= 3
    assert ids(MINIFIED_RELEASE) == []
    # the stringify must feed the write: printed, or kept in a name no write is given
    printed = AUTO_JS.replace(
        "fs.writeFileSync('package.json', JSON.stringify(packageData, null, 2));",
        "console.log(JSON.stringify(packageData));\n  fs.writeFileSync('package.json', '{}');",
    )
    assert ids(printed) == []
    # ...and does through a name the write is given
    held = AUTO_JS.replace(
        "fs.writeFileSync('package.json', JSON.stringify(packageData, null, 2));",
        "const data = JSON.stringify(packageData, null, 2);\n"
        "  fs.writeFileSync('package.json', data + '\\n');",
    )
    assert ids(held) == [SelfPublish.id]
    # the same helpers, where the renamed object is the one written: fires
    tied = MINIFIED_RELEASE.replace(
        'fs.writeFileSync("package.json",b(o))',
        'a(o,r+"-x");fs.writeFileSync("package.json",JSON.stringify(o))',
    ).replace("function a(e,t){e.name=t;return e}", "function a(e,t){return e}")
    tied = tied.replace("o.version=r;", "o.name=r+Math.random();")
    assert ids(tied) == [SelfPublish.id]


def test_per_platform_publisher_still_fires_and_is_described_truly() -> None:
    # R8-17 (b): a script that publishes per-platform packages under derived names fires: by
    # its text it is the spam that writes copies under made-up names into subdirectories.
    # The explanation no longer claims the package republished is the file's own.
    script = """const fs = require('fs'); const { execSync } = require('child_process');
for (const [os, cpu] of [['linux', 'x64'], ['darwin', 'arm64']]) {
  const pkg = JSON.parse(fs.readFileSync('package.json', 'utf8'));
  pkg.name = `@kx/cli-${os}-${cpu}`;
  fs.writeFileSync(`npm/${os}-${cpu}/package.json`, JSON.stringify(pkg, null, 2));
  execSync('npm publish --access public', { cwd: `npm/${os}-${cpu}` });
}
"""
    (match,) = RULE.evaluate_text(script)
    assert "publishes a package it rewrote" in match.explanation
    assert "the package it sits in" not in match.explanation


def test_more_publish_and_rename_forms() -> None:
    # R8-22: the command in a variable, a subscripted or renamed runner
    for text in (
        AUTO_JS.replace(
            "exec('npm publish --access public',",
            "const cmd = 'npm publish --access public';\n  exec(cmd,",
        ),
        AUTO_JS.replace("exec('npm publish", "require('child_process')['execSync']('npm publish"),
        AUTO_JS.replace("exec('npm publish", "run('npm publish").replace(
            "const calls = [];", "const run = require('child_process').execSync;"
        ),
        AUTO_JS.replace("exec('npm publish", "run('npm publish").replace(
            "const calls = [];", "const { execSync: run } = require('child_process');"
        ),
    ):
        assert ids(text) == [SelfPublish.id], text
    # a variable holding another command, and a name never given a runner
    other = AUTO_JS.replace(
        "exec('npm publish --access public',", "const cmd = 'npm pack';\n  exec(cmd,"
    )
    assert ids(other) == []
    assert ids(AUTO_JS.replace("exec('npm publish", "run('npm publish")) == []
    # R8-22: the new name in a copy written back
    unnamed = AUTO_JS.replace("packageData.name = `${randomName}-example`;\n", "")
    stringify = "JSON.stringify(packageData, null, 2)"
    for copy in (
        "JSON.stringify({ ...packageData, name: `${randomName}-x` }, null, 2)",
        "JSON.stringify({ ...packageData, version: '1.0.0', name })",
        "JSON.stringify(Object.assign({}, packageData, { name: randomName }))",
    ):
        assert ids(unnamed.replace(stringify, copy)) == [SelfPublish.id], copy
    assigned = unnamed.replace(
        "fs.writeFileSync",
        "Object.assign(packageData, { name: randomName + '-x' });\n  fs.writeFileSync",
    )
    assert ids(assigned) == [SelfPublish.id]
    spread_kept = unnamed.replace(
        "fs.writeFileSync",
        "const out = { ...packageData, name: randomName };\n  fs.writeFileSync",
    ).replace(stringify, "JSON.stringify(out)")
    assert ids(spread_kept) == [SelfPublish.id]
    # a fixed name, the old name, a copy never written, a `name` value, not key: no rename
    for copy in (
        "JSON.stringify({ ...packageData, name: 'kx-fixed' })",
        "JSON.stringify({ ...packageData, name: '@o/' + packageData.name })",
        "JSON.stringify({ ...packageData, version: name })",
    ):
        assert ids(unnamed.replace(stringify, copy)) == [], copy
    never = unnamed.replace(
        "fs.writeFileSync", "log({ ...packageData, name: randomName });\n  fs.writeFileSync"
    )
    assert ids(never) == []


def test_v3_forms_stay_linear() -> None:
    # aliases, declared commands, assignments and spread copies are each read in one pass
    gates = (
        "const fs = require('fs'); const run = require('child_process').execSync;\n"
        "fs.writeFileSync('package.json', s);\n"
    )
    body = "run(c);\n" * 20_000 + "a = b;\n" * 20_000 + "x({...p, q: 1, name: n});\n" * 20_000
    body += "const c = 'npm pack';\n" * 5_000 + "{...p," + " y" * 50_000
    text = gates + body + "\nrun('npm publish');\n"
    start = time.perf_counter()
    assert ids(text) == []
    assert time.perf_counter() - start < 5.0


# Review round 3 of the fix loop (round3-21): a minifier's arrow or function-expression
# helper holds a function, not a stringify of the written package.
def test_a_helper_bound_to_a_name_feeds_no_write() -> None:
    helper = "function b(e){return JSON.stringify(e,null,2)}"
    for form in (
        "const b=e=>JSON.stringify(e,null,2);",
        "var b=function(e){return JSON.stringify(e,null,2)};",
        "const b=async(e)=>JSON.stringify(e,null,2);",
    ):
        assert ids(MINIFIED_RELEASE.replace(helper, form)) == []
