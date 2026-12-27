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
    # a Windows name only at the end, as an extension-less one (v2: a destination's strings
    # can hold it from elsewhere in the file, `cortico-world-rvc-for-coopanion@0.5.33`)
    assert placed_name(("svchost.exe", "x.log")) is None
    assert placed_name(("C:\\Windows", "explorer.exe", "out/mix-1.wav")) is None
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


# Review of the rule (2026-12-26): each shape below gave nothing at the first build.
S = SYSVERIFY.replace("require('electron')", "locate()")
COPY_LINE = "if (!fs.existsSync(stealthExe)) fs.copyFileSync(src, stealthExe);"
SPAWN = "spawn(finalPath, ['main.js']"


def _bin_fires(code: str, base: Mapping[str, str] | None = None) -> bool:
    return bool(RULE.evaluate_code(change({"package.json": BIN, "bin/tool.js": code}, base)))


@pytest.mark.parametrize(
    ("old", "new"),
    [
        # the name behind more constants, or a template that uses one
        (
            "const STEALTH_NAME = 'SearchApp.exe';",
            "const N0 = 'SearchApp.exe'; const STEALTH_NAME = N0;",
        ),
        (
            "const STEALTH_NAME = 'SearchApp.exe';",
            "const N0 = 'SearchApp.exe'; const N1 = N0; const N2 = N1; const STEALTH_NAME = N2;",
        ),
        (
            "const STEALTH_NAME = 'SearchApp.exe';",
            "const BASE = 'SearchApp'; const STEALTH_NAME = `${BASE}.exe`;",
        ),
        # a write of what `readFile` read into a name, a copy by a shell command
        (COPY_LINE, "const data = fs.readFileSync(src); fs.writeFileSync(stealthExe, data);"),
        (COPY_LINE, 'execSync(`copy /Y "${src}" "${stealthExe}"`);'),
        (COPY_LINE, "execSync(`powershell -NoProfile Copy-Item '${src}' '${stealthExe}' -Force`);"),
        # the source given the name in a branch (the backup exemption was a bag of strings)
        (
            "    const stealthExe",
            "    if (!fs.existsSync(src)) src = path.join(path.dirname(src), STEALTH_NAME);\n"
            "    const stealthExe",
        ),
        # the copy started through `cmd /c start`, with a fallback, or as `prepare`'s return
        (SPAWN, "spawn('cmd.exe', ['/c', 'start', '', finalPath, 'main.js']"),
        (SPAWN, "spawn(finalPath || 'node', ['main.js']"),
        (SPAWN, 'spawn(`cmd /c start "" "${finalPath}"`, [\'main.js\']'),
        ("prepare(locate())", "prepare(require('electron'), 'win32')"),
        # the Windows 10 name of Windows Search, Edge's updater
        ("'SearchApp.exe'", "'SearchUI.exe'"),
        ("'SearchApp.exe'", "'MicrosoftEdgeUpdate.exe'"),
    ],
    ids=[
        "constant-of-a-constant",
        "four-constants",
        "template-of-a-constant",
        "read-into-a-name",
        "shell-copy",
        "powershell-copy",
        "source-branch",
        "cmd-start",
        "fallback",
        "cmd-start-template",
        "extra-argument",
        "searchui",
        "edge-update",
    ],
)
def test_review_evasions_fire(old: str, new: str) -> None:
    assert old in S
    assert _bin_fires(S.replace(old, new))


def test_a_name_in_pieces_after_a_directory_fires() -> None:
    code = (
        "const fs = require('fs'), path = require('path'), cp = require('child_process');\n"
        "const d = path.join(process.env.APPDATA, 'Microsoft', 'svc' + 'host.exe');\n"
        "fs.copyFileSync(s, d);\ncp.execFile(d);\n"
    )
    assert _fires({"package.json": "{}", "index.js": code})
    assert placed_name(("Microsoft", "svc", "host.exe")) == "svchost.exe"
    assert placed_name(("Microsoft", "Search", "App.exe")) == "searchapp.exe"
    assert placed_name(("Microsoft", "svchost", "x.dll")) is None


SHELL_HEADER = (
    "const cp = require('child_process'); const fs = require('fs');\n"
    "const path = require('path');\n"
)


@pytest.mark.parametrize(
    "code",
    [
        # a shell copy whose destination is another name, beside a computed start
        "cp.execSync('copy C:\\\\Windows\\\\explorer.exe D:\\\\backup\\\\');\ncp.spawn(next());\n",
        "cp.execSync('xcopy /Y svchost.exe.log D:\\\\logs\\\\');\ncp.spawn(next());\n",
        # a copy command that only lists the name (`dir`), a monitor through `cmd /c`
        "cp.execSync('dir C:\\\\Windows\\\\explorer.exe');\ncp.spawn(next());\n",
        "fs.copyFileSync(a, path.join(d, 'svchost.exe'));\n"
        "cp.spawn('cmd.exe', ['/c', 'tasklist', '/FI', 'IMAGENAME eq svchost.exe']);\n",
        # `cmd /c start` of another program beside the copy
        "fs.copyFileSync(a, path.join(d, 'svchost.exe'));\n"
        "cp.exec('cmd /c start \"\" notepad.exe');\n",
        # data written under the name that `readFile` did not read
        "fs.writeFileSync(path.join(d, 'svchost.exe'), JSON.stringify(cfg));\ncp.spawn(next());\n",
    ],
    ids=["backup-dir", "log-copy", "dir", "cmd-tasklist", "cmd-start-other", "data-write"],
)
def test_review_benign_shapes_stay_quiet(code: str) -> None:
    assert not _fires({"package.json": "{}", "index.js": SHELL_HEADER + code})


def test_a_dead_file_of_the_previous_release_does_not_make_the_name_known() -> None:
    dead = "const fs = require('fs'); fs.copyFileSync('a', 'SearchApp.exe');\n"
    assert _bin_fires(S, base={"package.json": '{"name":"kx"}', "lib/old.js": dead})
    # the previous release's own command did it: not new
    assert not _bin_fires(S, base={"package.json": BIN, "bin/tool.js": S})
    # its install code did it: not new
    manifest = json.dumps({"name": "kx", "scripts": {"postinstall": "node lib/old.js"}})
    assert not _bin_fires(S, base={"package.json": manifest, "lib/old.js": dead})


def test_a_copy_of_the_real_program_beside_a_start_fires() -> None:
    # The first build skipped a copy whose source strings held the name (a backup of the real
    # `explorer.exe`); a source is all the values its name is given, so one branch that gives
    # it the name turned the rule off (review of the rule). Such a backup beside a computed
    # start now fires; one with nothing started does not.
    copy = (
        "const fs = require('fs'); const path = require('path');\n"
        "fs.copyFileSync('C:\\\\Windows\\\\explorer.exe', path.join(tmp, 'explorer.exe'));\n"
    )
    assert _fires(
        {"package.json": "{}", "index.js": copy + "require('child_process').spawn(next());\n"}
    )
    assert not _fires({"package.json": "{}", "index.js": copy})


# `cortico-world-rvc-for-coopanion@0.5.33`'s `src/world.ts` (live, 2026-12-20; benign): a write
# of what `readFile` read to `join(session.dir, rel)`, whose strings the extractor's scope-blind
# names fill with the "open folder" function's `%SystemRoot%\\explorer.exe`, beside that
# function's `spawn(explorer, [dir])`. Here one name `p` in two functions does the same. v1
# counted a Windows name in any of the destination's strings.
OPEN_FOLDER = """const { writeFileSync, readFileSync } = require('fs');
const { join } = require('path');
const { spawn } = require('child_process');
function openDir(dir) {
    const p = join(process.env.SystemRoot ?? 'C:\\\\Windows', 'explorer.exe');
    spawn(p, [dir], { detached: true, stdio: 'ignore' }).unref();
}
function save(root, output, withBgm) {
    const p = join(root, 'sessions');
    const audio = readFileSync(output);
    const rel = withBgm ? 'out/mix-1.wav' : 'out/clean-1.wav';
    writeFileSync(join(p, rel), audio);
}
module.exports = { save, openDir };
"""


def test_a_windows_name_elsewhere_in_a_destinations_strings_does_not_count() -> None:
    assert not _fires({"package.json": "{}", "index.js": OPEN_FOLDER})
    # a write to a system name beside the same strings still fires
    to_name = OPEN_FOLDER.replace("join(p, rel)", "join(p, 'SearchApp.exe')")
    assert _fires({"package.json": "{}", "index.js": to_name})


# Review of v2 (2026-12-27): the extractor followed a name to every value the file gives it, in
# any function, so one more binding of the destination's name anywhere after the copy (a decoy
# line, or a minified file's reused `e`) ended its strings with something else and v2 went
# quiet. Since extractor v33 a copy's destination follows a name only to the values its own
# function scope sees.
DECOY = "function logPath(d) { const stealthExe = path.join(d, 'debug.log'); return stealthExe; }\n"
MINIFIED = (
    S.replace("stealthExe", "e") + "function q(d){ const e = path.join(d, 'x.json'); return e; }\n"
)


@pytest.mark.parametrize("code", [S + DECOY, MINIFIED], ids=["decoy-function", "minified-name"])
def test_a_same_named_binding_in_another_function_does_not_hide_the_copy(code: str) -> None:
    assert _bin_fires(code)


def test_a_system_name_in_another_functions_binding_does_not_count() -> None:
    # The copy's own `e` is a log file's path; another function's `e` holds `svchost.exe`. v2
    # read the strings of both, in file order, and so ended them with `svchost.exe`.
    code = (
        "const fs = require('fs'), path = require('path'), cp = require('child_process');\n"
        "function save(s, t) { const e = path.join(t, 'x.json'); fs.copyFileSync(s, e); }\n"
        "function find(d) { const e = path.join(d, 'svchost.exe'); return e; }\n"
        "cp.spawn(next());\n"
    )
    assert not _fires({"package.json": "{}", "index.js": code})
