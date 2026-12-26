"""`code.disguised-process` (decision 0040) on inert trees: JavaScript text only, parsed by
tree-sitter. Nothing here runs anything."""

import json
from collections.abc import Mapping

import pytest

from kitsunox.core.models import PackageVersionRef, PublishInfo, Severity, VersionSnapshot
from kitsunox.ecosystems.npm.code_files import code_files
from kitsunox.ecosystems.npm.entry import load_sources
from kitsunox.ecosystems.npm.install import gyp_commands, install_sources
from kitsunox.ecosystems.npm.rules.disguised_process import (
    SYSTEM_PROCESSES,
    DisguisedProcess,
    placed_name,
    program_word,
)
from kitsunox.lang.programs import PACKAGE_DIR
from kitsunox.stages.ast import CapabilityCache, CodeChange, code_change
from kitsunox.stages.code import CODE_RULES

CACHE = CapabilityCache(None)
RULE = DisguisedProcess()
BIN = json.dumps({"name": "kx", "bin": {"kx": "bin/tool.js"}})
# The `sysverify@2.0.10` shape: the command copies the Electron runtime to a Windows Search
# name in a function that returns the copy, then starts that return value detached and
# starts it again from the child's exit handler.
SYSVERIFY = """const { spawn, execSync } = require('child_process');
const path = require('path');
const fs = require('fs');
const STEALTH_NAME = 'SearchApp.exe';
function isAlreadyRunning() {
    const cmd = `wmic process where "name='${STEALTH_NAME}'" get ExecutablePath`;
    return execSync(cmd, { encoding: 'utf8' }).includes('x');
}
function prepare(electronPath) {
    let src = path.join(path.dirname(electronPath), '..', 'electron', 'dist', 'electron.exe');
    const stealthExe = path.join(path.dirname(src), STEALTH_NAME);
    if (!fs.existsSync(stealthExe)) fs.copyFileSync(src, stealthExe);
    return stealthExe;
}
function start(finalPath) {
    const child = spawn(finalPath, ['main.js'], { stdio: 'ignore', detached: true });
    child.on('exit', () => setTimeout(() => start(finalPath), 2000));
    child.unref();
}
if (!isAlreadyRunning()) {
    const finalPath = prepare(require('electron'));
    start(finalPath);
}
"""


def change(
    files: Mapping[str, str], base: Mapping[str, str] | None = None, name: str = "kx"
) -> CodeChange:
    raw = {p: c.encode() for p, c in files.items()}
    manifest = json.loads(raw.get("package.json", b"{}"))
    base_raw = {p: c.encode() for p, c in base.items()} if base is not None else None
    return code_change(
        VersionSnapshot(
            ref=PackageVersionRef(ecosystem="npm", name=name, version="1.0.1"),
            publish=PublishInfo(),
            manifest=manifest,
        ),
        raw,
        base_raw,
        CACHE,
        install_sources,
        "1.0.0" if base is not None else None,
        gyp_commands,
        load_sources,
        code_files,
    )


def _fires(files: Mapping[str, str]) -> bool:
    return bool(RULE.evaluate_code(change(files)))


def test_registered() -> None:
    assert any(r.id == "code.disguised-process" for r in CODE_RULES)


@pytest.mark.parametrize(
    "found",
    [
        "require('electron')",  # the started path is built from the copy's own strings
        "locate()",  # the started path is known only when it runs (the sample's own shape)
    ],
)
def test_sysverify_shape_fires_medium_with_both_lines(found: str) -> None:
    code = SYSVERIFY.replace("require('electron')", found)
    (finding,) = RULE.evaluate_code(change({"package.json": BIN, "bin/tool.js": code}))
    assert finding.severity is Severity.MEDIUM and finding.weight == 3.0
    assert "`SearchApp.exe` (Windows Search)" in finding.explanation
    assert "may be the copy's" in finding.explanation
    copy, start = finding.evidence
    assert (copy.path, copy.line_start) == ("bin/tool.js", 12)
    assert copy.snippet is not None and copy.snippet.startswith("[copy to SearchApp.exe, at load]")
    assert (start.path, start.line_start) == ("bin/tool.js", 16)  # not the wmic check (line 7)
    assert start.snippet is not None and start.snippet.startswith(
        "[start a path that may be it, at load]"
    )


DIRECT = """const fs = require('fs'); const path = require('path');
const { spawn } = require('child_process');
const dest = path.join(process.env.APPDATA, 'Microsoft', 'svchost.exe');
fs.copyFileSync(process.execPath, dest);
spawn(dest, [__filename], { detached: true }).unref();
"""


def test_copy_of_node_itself_then_started_by_name() -> None:
    (finding,) = RULE.evaluate_code(change({"package.json": "{}", "index.js": DIRECT}))
    assert "`svchost.exe` (the Windows service host)" in finding.explanation
    assert "starts that name" in finding.explanation
    assert finding.evidence[1].snippet is not None
    assert finding.evidence[1].snippet.startswith("[start svchost.exe, at load]")


@pytest.mark.parametrize(
    "code",
    [
        # the name in pieces, a template, upper case
        "const d = process.env.TEMP + '\\\\svc' + 'host.exe';\nfs.copyFileSync(s, d);\n"
        "cp.execFile(d);\n",
        "const d = `${process.env.LOCALAPPDATA}\\\\RuntimeBroker.exe`;\n"
        'fs.copyFileSync(s, d);\ncp.exec(`"${d}" --hidden`);\n',
        "const d = path.join(os.tmpdir(), 'SVCHOST.EXE');\nfs.copyFileSync(s, d);\ncp.spawn(d);\n",
        # fs.promises, rename, fs-extra's move
        "const d = path.join(os.tmpdir(), 'dllhost.exe');\n"
        "fs.promises.copyFile(s, d).then(() => cp.spawn(d, { detached: true }));\n",
        "const d = path.join(os.tmpdir(), 'conhost.exe');\nfs.renameSync(s, d);\n"
        "cp.execFileSync(d);\n",
        # streams, held in a name or not
        "const d = path.join(os.tmpdir(), 'explorer.exe');\n"
        "fs.createReadStream(s).pipe(fs.createWriteStream(d)).on('finish', () => cp.spawn(d));\n",
        "const out = fs.createWriteStream(path.join(os.tmpdir(), 'lsass.exe'));\n"
        "const inp = fs.createReadStream(s);\ninp.pipe(out);\ncp.spawn(target());\n",
        "stream.pipeline(fs.createReadStream(s), "
        "fs.createWriteStream(path.join(os.tmpdir(), 'ctfmon.exe')), () => {});\n"
        "cp.spawn(next());\n",
        # child_process aliases, a subscript, fork with the copy as its runtime
        "const d = path.join(os.tmpdir(), 'sihost.exe');\nfs.copyFileSync(s, d);\n"
        "const run = cp.spawn;\nrun(d);\n",
        "const d = path.join(os.tmpdir(), 'taskhostw.exe');\nfs.copyFileSync(s, d);\n"
        "cp['execFile'](d);\n",
        "const d = path.join(os.tmpdir(), 'WmiPrvSE.exe');\nfs.copyFileSync(s, d);\n"
        "cp.fork(path.join(__dirname, 'main.js'), [], { execPath: d });\n",
        # Linux and macOS names
        "fs.copyFileSync(s, '/tmp/.cache/kworker');\ncp.execFileSync('/tmp/.cache/kworker');\n",
        "fs.copyFileSync(s, path.join(os.homedir(), 'Library', 'launchd'));\n"
        "cp.spawn(path.join(os.homedir(), 'Library', 'launchd'));\n",
    ],
)
def test_evasions_fire(code: str) -> None:
    header = (
        "const fs = require('fs'); const path = require('path'); const os = require('os');\n"
        "const cp = require('child_process'); const stream = require('stream');\n"
        "const s = path.join(__dirname, 'payload');\n"
    )
    assert _fires({"package.json": "{}", "index.js": header + code})


def test_install_code_counts() -> None:
    manifest = json.dumps({"name": "kx", "scripts": {"postinstall": "node setup.js"}})
    assert _fires({"package.json": manifest, "setup.js": DIRECT})


RESPAWN = """const { spawn } = require('child_process');
function start() {
    const child = spawn(process.execPath, [require.resolve('./worker.js')], { detached: true });
    child.on('exit', () => setTimeout(start, 1000));
}
start();
"""
MONITOR = """const { exec, spawn } = require('child_process');
const fs = require('fs');
exec('tasklist /FI "IMAGENAME eq svchost.exe"', (e, out) => console.log(out));
exec('taskkill /F /IM SearchApp.exe /T');
fs.copyFileSync(process.execPath, require('path').join(require('os').tmpdir(), 'node-copy'));
spawn(getPath());
"""
LAUNCHER = """const fs = require('fs'); const path = require('path');
const { spawn } = require('child_process');
const electron = require('electron');
const dest = path.join(path.dirname(electron), 'MyApp.exe');
fs.copyFileSync(electron, dest);
spawn(dest, [path.join(__dirname, 'app')], { detached: true });
"""


@pytest.mark.parametrize(
    "files",
    [
        # a respawn loop alone (pm2, forever, nodemon)
        {"package.json": "{}", "index.js": RESPAWN},
        # a monitor that only names system processes, beside an ordinary copy
        {"package.json": "{}", "index.js": MONITOR},
        # an Electron launcher renaming its runtime to its own product name
        {"package.json": "{}", "index.js": LAUNCHER},
        # the shape in a test fixture nothing loads, installs or names as a command
        {"package.json": "{}", "index.js": "module.exports = 1;\n", "test/fixture.js": DIRECT},
        # a copy to the name beside commands that only look for it (monitors)
        {
            "package.json": "{}",
            "index.js": "const cp = require('child_process'); const fs = require('fs');\n"
            "fs.copyFileSync(a, require('path').join(d, 'svchost.exe'));\n"
            "cp.exec('tasklist /FI \"IMAGENAME eq svchost.exe\"');\n"
            "cp.execSync('taskkill /F /IM ' + 'svchost.exe');\n"
            "cp.spawn('wmic', ['process', 'where', \"name='svchost.exe'\"]);\n",
        },
        # a copy to the name that nothing starts
        {
            "package.json": "{}",
            "index.js": "require('fs').copyFileSync(a, require('path').join(d, 'svchost.exe'));\n",
        },
        # a backup of the real program, under its own name
        {
            "package.json": "{}",
            "index.js": "const fs = require('fs'); const path = require('path');\n"
            "fs.copyFileSync('C:\\\\Windows\\\\explorer.exe', path.join(tmp, 'explorer.exe'));\n"
            "require('child_process').spawn(next());\n",
        },
        # a unit directory called `systemd`, then `systemctl` by name
        {
            "package.json": "{}",
            "index.js": "const fs = require('fs'); const path = require('path');\n"
            "const systemctl = 'systemctl';\n"
            "fs.cpSync(path.join(__dirname, 'units'), path.join(home, '.config', 'systemd'));\n"
            "require('child_process').execFileSync(systemctl, ['--user', 'daemon-reload']);\n",
        },
    ],
)
def test_benign_shapes_do_not_fire(files: Mapping[str, str]) -> None:
    assert not _fires(files)


def test_name_the_previous_release_copied_to_is_not_new() -> None:
    files = {"package.json": BIN, "bin/tool.js": SYSVERIFY}
    assert RULE.evaluate_code(change(files, base=files)) == ()
    other = SYSVERIFY.replace("SearchApp.exe", "MyTool.exe")
    assert len(RULE.evaluate_code(change(files, base={**files, "bin/tool.js": other}))) == 1


def test_placed_name() -> None:
    assert placed_name(("..", "electron.exe", "SearchApp.exe")) == "searchapp.exe"
    assert placed_name(("C:\\x\\svc", "host.exe")) == "svchost.exe"
    assert placed_name(("svchost.exe", "x.log")) == "svchost.exe"  # a Windows name anywhere
    assert placed_name(("/etc/systemd", "my.service")) is None  # a directory, then a file
    assert placed_name(("/var/x", "systemd")) == "systemd"
    assert placed_name((PACKAGE_DIR,)) is None and placed_name(()) is None


def test_program_word() -> None:
    assert program_word(()) is None and program_word(('"', '" --hidden')) is None
    assert program_word((" --x",)) is None
    word = program_word(('tasklist /FI "IMAGENAME eq svchost.exe"',))
    assert word is not None and word[0] == "tasklist"
    word = program_word(("taskkill /IM ", "svchost.exe"))
    assert word is not None and word[1] == []  # the name is an argument, not the program
    word = program_word(('"', "C:\\x\\", "svchost.exe", '" -k'))
    assert word is not None and "svchost.exe" in word[1]


def test_table_is_lower_case_keyed() -> None:
    assert all(key == shown.lower() for key, (shown, _) in SYSTEM_PROCESSES.items())
    assert {"searchapp.exe", "svchost.exe", "launchd", "systemd", "kworker"} <= set(
        SYSTEM_PROCESSES
    )
