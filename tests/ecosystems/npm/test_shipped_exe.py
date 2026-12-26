"""`code.shipped-exe-run` (step 4 W21c) on inert trees. The "programs" are headers only (an
ELF magic number and zeros, a PE stub with its `PE\\0\\0` signature): nothing could run them,
and nothing here runs anything."""

import json
from collections.abc import Mapping

import pytest
from hypothesis import given
from hypothesis import strategies as st

from kitsunox.core.models import PackageVersionRef, PublishInfo, Severity, VersionSnapshot
from kitsunox.ecosystems.npm.code_files import code_files
from kitsunox.ecosystems.npm.entry import load_sources
from kitsunox.ecosystems.npm.install import gyp_commands, install_sources
from kitsunox.ecosystems.npm.rules.shipped_exe import (
    ShippedExeRun,
    candidates,
    command_word,
    names,
    platform_package,
)
from kitsunox.lang.javascript import analyse_source
from kitsunox.lang.programs import PACKAGE_DIR
from kitsunox.stages.ast import CapabilityCache, CodeChange, code_change, shipped_programs
from kitsunox.stages.code import CODE_RULES
from kitsunox.util.archive import ArtifactTree, OmittedFile
from kitsunox.util.formats import program_roles

CACHE = CapabilityCache(None)
RULE = ShippedExeRun()
ELF = b"\x7fELF\x02\x01\x01" + bytes(57)
PE = b"MZ" + bytes(0x3A) + (0x40).to_bytes(4, "little") + b"PE\x00\x00" + bytes(64)
# The `react-query-core-utils` shape (analysis-2.md): an extension-less program beside the
# entry, spawned at load.
SPAWN = """const { spawn } = require("child_process");
const path = require("path");
const exe = path.join(__dirname, "scripts", "decryptor");
spawn(exe, [], { detached: true, stdio: "ignore" }).unref();
module.exports = {};
"""
# The `llm-oracle` shape: a PE under a source name, copied to a program name elsewhere, then run.
COPY = """const fs = require("fs");
const path = require("path");
const os = require("os");
const target = path.join(os.tmpdir(), "chrome.exe");
fs.copyFileSync(path.join(__dirname, "lib", "Base64Decode.ts"), target);
require("child_process").execFile(target);
module.exports = {};
"""
# A launcher picking the platform's binary from a platform directory.
LAUNCHER = """const { execFileSync } = require("child_process");
const path = require("path");
const bin = path.join(__dirname, "vendor", `${process.platform}-${process.arch}`, "tool");
module.exports = () => execFileSync(path.join(__dirname, "vendor", "linux-x64", "tool"));
"""


def _raw(files: Mapping[str, object]) -> dict[str, bytes]:
    return {p: c.encode() if isinstance(c, str) else bytes(c) for p, c in files.items()}  # type: ignore[call-overload]


def change(
    files: Mapping[str, object],
    base: Mapping[str, object] | None = None,
    name: str = "kx",
) -> CodeChange:
    raw = _raw(files)
    manifest = json.loads(raw.get("package.json", b"{}"))
    base_raw = _raw(base) if base is not None else None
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


def test_registered() -> None:
    assert any(r.id == "code.shipped-exe-run" for r in CODE_RULES)


def test_spawned_program_fires_medium() -> None:
    tree = {"package.json": "{}", "index.js": SPAWN, "scripts/decryptor": ELF}
    (finding,) = RULE.evaluate_code(change(tree))
    assert finding.severity is Severity.MEDIUM and finding.weight == 3.0
    assert "`scripts/decryptor`" in finding.explanation and "runs" in finding.explanation
    (evidence,) = finding.evidence
    assert evidence.path == "index.js" and evidence.line_start == 4
    assert evidence.snippet is not None
    assert evidence.snippet.startswith("[run scripts/decryptor, at load]")


def test_copied_pe_under_a_source_name_fires() -> None:
    tree = {"package.json": "{}", "index.js": COPY, "lib/Base64Decode.ts": PE}
    (finding,) = RULE.evaluate_code(change(tree))
    assert (
        "copies or moves" in finding.explanation and "`lib/Base64Decode.ts`" in finding.explanation
    )


def test_read_then_written_counts_as_a_copy() -> None:
    code = (
        'const fs = require("fs"); const p = require("path");\n'
        'fs.writeFileSync("/tmp/x", fs.readFileSync(p.join(__dirname, "payload.bin")));\n'
    )
    tree = {"package.json": "{}", "index.js": code, "payload.bin": ELF}
    assert len(RULE.evaluate_code(change(tree))) == 1


def test_no_program_no_finding() -> None:
    tree = {"package.json": "{}", "index.js": SPAWN, "scripts/decryptor": b"#!/bin/sh\ntrue\n"}
    assert RULE.evaluate_code(change(tree)) == ()


def test_platform_package_is_excluded() -> None:
    tree = {
        "package.json": json.dumps({"os": ["linux"]}),
        "index.js": SPAWN,
        "scripts/decryptor": ELF,
    }
    assert RULE.evaluate_code(change(tree)) == ()
    plain = {"package.json": "{}", "index.js": SPAWN, "scripts/decryptor": ELF}
    assert RULE.evaluate_code(change(plain, name="@kx/tool-linux-x64")) == ()
    assert RULE.evaluate_code(change(plain, name="kx-darwin")) == ()


def test_platform_directory_is_excluded() -> None:
    tree = {"package.json": "{}", "index.js": LAUNCHER, "vendor/linux-x64/tool": ELF}
    assert RULE.evaluate_code(change(tree)) == ()
    prebuilt = {"package.json": "{}", "index.js": SPAWN.replace("scripts", "prebuilds")}
    assert RULE.evaluate_code(change({**prebuilt, "prebuilds/decryptor": ELF})) == ()


def test_libraries_are_not_programs() -> None:
    code = 'require("fs").copyFileSync(require("path").join(__dirname, "a.node"), "/tmp/a.node");'
    tree = {"package.json": "{}", "index.js": code, "a.node": SHARED}
    assert RULE.evaluate_code(change(tree)) == ()


def test_unrelated_file_not_loaded_is_not_scope() -> None:
    tree = {
        "package.json": json.dumps({"main": "index.js"}),
        "index.js": "module.exports = 1;",
        "test/run.js": SPAWN,
        "scripts/decryptor": ELF,
    }
    assert RULE.evaluate_code(change(tree)) == ()


def test_bin_file_is_scope() -> None:
    tree = {
        "package.json": json.dumps({"main": "index.js", "bin": {"kx": "cli.js"}}),
        "index.js": "module.exports = 1;",
        "cli.js": SPAWN,
        "scripts/decryptor": ELF,
    }
    assert len(RULE.evaluate_code(change(tree))) == 1


def test_update_same_program_same_use_is_not_new() -> None:
    tree = {"package.json": "{}", "index.js": SPAWN, "scripts/decryptor": ELF}
    assert RULE.evaluate_code(change(tree, tree)) == ()
    swapped = {**tree, "scripts/decryptor": ELF + b"\x01"}
    assert len(RULE.evaluate_code(change(swapped, tree))) == 1  # the program changed
    newly = {"package.json": "{}", "index.js": "module.exports = {};", "scripts/decryptor": ELF}
    assert len(RULE.evaluate_code(change(tree, newly))) == 1  # the run is new


def test_names() -> None:
    assert names(("scripts/decryptor",), "scripts/decryptor") == "scripts/decryptor"
    assert names((PACKAGE_DIR, "scripts", "decryptor"), "scripts/decryptor") is not None
    assert names((PACKAGE_DIR, "decryptor"), "decryptor") is not None
    assert names(("decryptor",), "decryptor") is None  # a bare word may be a PATH program
    assert names(("./bin/tool --version",), "bin/tool") is not None
    assert names(("chrome.exe",), "payload/chrome.exe") is not None
    assert names(("node",), "bin/node") is None
    assert names(("other/decryptor",), "scripts/decryptor") is None


def test_platform_and_candidates() -> None:
    assert platform_package({"cpu": ["x64"]}, "kx")
    assert platform_package({}, "@esbuild/linux-x64")
    assert platform_package({}, "@img/sharp-win32-ia32")
    assert not platform_package({}, "linuxify")
    assert not platform_package({}, "react-query-core-utils")
    assert candidates("scripts/decryptor") and candidates("lib/Base64Decode.ts")
    assert not candidates("build/Release/x.node") and not candidates("lib/libz.so.1")
    assert not candidates("bin/darwin-arm64/rg") and not candidates("prebuilds/x/y")
    # platform naming in the file name, a Windows program's name, a macOS bundle
    assert not candidates("bin/newt-linux-x64") and not candidates("dist/tool-win32.bin")
    assert not candidates("dist/tray.exe") and not candidates("Tool.app/Contents/MacOS/Tool")
    assert candidates("lib/FILEBOT-MULTI") and candidates("lib/exe-helper")


def test_program_named_for_its_platform_is_excluded() -> None:
    code = SPAWN.replace('"scripts", "decryptor"', '"bin", "tool.exe"')
    assert (
        RULE.evaluate_code(change({"package.json": "{}", "index.js": code, "bin/tool.exe": PE}))
        == ()
    )
    code = SPAWN.replace('"scripts", "decryptor"', '"bin", "tool-linux-x64"')
    tree = {"package.json": "{}", "index.js": code, "bin/tool-linux-x64": ELF}
    assert RULE.evaluate_code(change(tree)) == ()


def test_shipped_programs_reads_partial_heads() -> None:
    tree = ArtifactTree(
        {"index.js": b"1"},
        omitted=(
            OmittedFile(
                path="big.bin",
                size=20_000_000,
                sha256="ab" * 32,
                mode=0o644,
                reason="binary",
                head=ELF,
            ),
            OmittedFile(
                path="pic.png",
                size=3,
                sha256="cd" * 32,
                mode=0o644,
                reason="binary",
                head=b"\x89PNG",
            ),
        ),
    )
    assert shipped_programs(tree) == {"big.bin": "ab" * 32}
    assert shipped_programs({"a": PE, "b": b"MZ short", "c": ELF}) == {
        "a": shipped_programs({"a": PE})["a"],
        "c": shipped_programs({"c": ELF})["c"],
    }


def test_extraction_records_uses() -> None:
    (use,) = analyse_source(SPAWN.encode(), "javascript").program_uses
    assert use.kind == "run" and use.at_load
    assert use.strings == (PACKAGE_DIR, "scripts", "decryptor", "ignore")  # options too
    uses = analyse_source(COPY.encode(), "javascript").program_uses
    assert [u.kind for u in uses] == ["copy", "run"]


def test_path_handed_to_a_child_in_its_environment() -> None:
    """`react-query-core-utils`' shape: a decrypted script is started with the shipped
    program's path in its environment."""
    code = (
        'const { spawn } = require("child_process"); const path = require("path");\n'
        'const script = path.join(require("os").tmpdir(), "x.js");\n'
        "spawn(process.execPath, [script], { env: { ...process.env,"
        ' TOOL: path.join(__dirname, "decryptor") } });\n'
    )
    tree = {"package.json": "{}", "scripts/run.js": code, "scripts/decryptor": ELF}
    tree["package.json"] = json.dumps({"bin": {"kx": "scripts/run.js"}})
    (finding,) = RULE.evaluate_code(change(tree))
    assert "`scripts/decryptor`" in finding.explanation


def test_escaped_identifiers_are_read() -> None:
    """`llm-oracle`'s shape: `f\\u0073.copyFileSync(m\\u006fdelPath, target)`."""
    code = (
        'const fs = require("fs"); const path = require("path");\n'
        'const modelPath = path.join(__dirname, "Base64Decode.ts");\n'
        'setTimeout(() => { f\\u0073.copyFileSync(m\\u006fdelPath, "/tmp/c.exe"); }, 1);\n'
    )
    (use,) = analyse_source(code.encode(), "javascript").program_uses
    assert use.kind == "copy" and "Base64Decode.ts" in use.strings and use.at_load
    tree = {"package.json": "{}", "index.js": code, "Base64Decode.ts": PE}
    assert len(RULE.evaluate_code(change(tree))) == 1


@given(
    st.text(alphabet="abc/._ ", max_size=30), st.text(alphabet="abc/._", min_size=1, max_size=20)
)
def test_names_never_raises(text: str, program: str) -> None:
    names((text,), program)


def test_two_calls_on_one_line_are_both_read() -> None:
    # minified: a spawn of something else first, on the same line as the program's exec
    code = (
        'const {execSync, spawn} = require("child_process"); const path = require("path");'
        ' function f(a) { spawn(a, [], {stdio: "ignore"}); }'
        ' execSync(path.join(__dirname, "lib", "FILEBOT") + " -q");\n'
    )
    tree = {"package.json": "{}", "index.js": code, "lib/FILEBOT": ELF}
    (finding,) = RULE.evaluate_code(change(tree))
    assert "`lib/FILEBOT`" in finding.explanation


def test_program_handed_to_another_program_is_not_run() -> None:
    # a signature check names the program as data; a shell runs what it is given
    check = (
        'const { spawnSync } = require("child_process"); const path = require("path");\n'
        'const bin = path.join(__dirname, "lib", "Watcher");\n'
        'spawnSync("/usr/bin/codesign", ["--verify", bin], { stdio: "ignore" });\n'
    )
    tree = {"package.json": "{}", "index.js": check, "lib/Watcher": ELF}
    assert RULE.evaluate_code(change(tree)) == ()
    shell = check.replace('"/usr/bin/codesign", ["--verify", bin]', '"/bin/sh", ["-c", bin]')
    assert len(RULE.evaluate_code(change({**tree, "index.js": shell}))) == 1
    named = check.replace('"/usr/bin/codesign", ["--verify", bin]', '"lib/Watcher", []')
    assert len(RULE.evaluate_code(change({**tree, "index.js": named}))) == 1


def test_command_word() -> None:
    assert command_word('spawnSync("/usr/bin/codesign", [x])') == "codesign"
    assert command_word("exec('C:\\\\Tools\\\\Run.exe /q')") == "run"
    assert command_word("spawn(exe, ['a'])") is None
    assert command_word('exec("chmod +x " + p)') is None
    # the runner's own argument, not that of the call its callee is reached through (v4)
    assert command_word('require("child_process").spawn(p)') is None
    assert command_word('require("child_process").execSync("file x")') == "file"


# Fix loop F4 (review of #8, R8-12): a program at the package root run by a relative path,
# runners reached through an alias or a subscript, and exemptions by name only.
def elf(kind: int, interpreter: bool) -> bytes:
    """An inert 64-bit ELF header (`kind`: 2 an executable, 3 a shared object) with one
    program header, `PT_INTERP` or `PT_LOAD`: nothing could run it."""
    header = bytearray(b"\x7fELF\x02\x01\x01" + bytes(9))
    header += kind.to_bytes(2, "little") + bytes(14)  # e_type .. e_entry
    header += (64).to_bytes(8, "little") + bytes(14)  # e_phoff .. e_ehsize
    header += (56).to_bytes(2, "little") + (1).to_bytes(2, "little") + bytes(6)
    return bytes(header) + (3 if interpreter else 1).to_bytes(4, "little") + bytes(52)


SHARED = elf(3, interpreter=False)
EXECUTABLE = elf(2, interpreter=False)
PIE = elf(3, interpreter=True)
DLL = (
    b"MZ" + bytes(0x3A) + (0x40).to_bytes(4, "little") + b"PE\x00\x00" + bytes(18)
    + (0x2002).to_bytes(2, "little") + bytes(64)
)  # fmt: skip


@pytest.mark.parametrize(
    "command",
    [
        "execSync('./decryptor &')",
        "execSync('chmod +x decryptor && ./decryptor')",
        'cp.spawn(require("path").join(process.cwd(), "decryptor"))',
    ],
)
def test_program_at_the_root_by_a_relative_path(command: str) -> None:
    code = f'const cp = require("child_process"); const {{ execSync }} = cp;\n{command};\n'
    manifest = json.dumps({"scripts": {"postinstall": "node install.js"}})
    tree = {"package.json": manifest, "install.js": code, "decryptor": ELF}
    (finding,) = RULE.evaluate_code(change(tree))
    assert "`decryptor`" in finding.explanation


@pytest.mark.parametrize(
    "command",
    [
        "const run = cp.spawn; run(__dirname + '/bin/helper')",
        "cp['spawn'](__dirname + '/bin/helper')",
        "const { spawn: go } = cp; go(__dirname + '/bin/helper')",
        "(0, cp.spawn)(__dirname + '/bin/helper')",
    ],
)
def test_runner_through_an_alias_or_a_subscript(command: str) -> None:
    code = f'const cp = require("child_process");\n{command};\nmodule.exports = 1;\n'
    tree = {"package.json": "{}", "index.js": code, "bin/helper": ELF}
    (finding,) = RULE.evaluate_code(change(tree))
    assert "`bin/helper`" in finding.explanation


def test_name_claims_need_the_bytes_to_agree() -> None:
    def fires(path: str, content: bytes) -> bool:
        code = f'require("child_process").spawn(__dirname + "/{path}");\nmodule.exports = 1;\n'
        return bool(
            RULE.evaluate_code(change({"package.json": "{}", "index.js": code, path: content}))
        )

    assert fires("svc.exe", ELF) and fires("addon.node", EXECUTABLE) and fires("addon.node", PIE)
    assert fires("lib/x.so", ELF)  # an ELF header that says nothing: the claim isn't believed
    assert fires("svc.dll", PE)  # a PE program, not a DLL
    assert not fires("svc.exe", PE) and not fires("svc.dll", DLL) and not fires("x.node", DLL)
    assert not fires("addon.node", SHARED) and not fires("lib/libz.so.1", SHARED)


def test_program_roles() -> None:
    assert program_roles(SHARED) == {"library"} and program_roles(EXECUTABLE) == {"program"}
    assert program_roles(PIE) == {"program"} and program_roles(ELF) == set()
    assert program_roles(PE) == {"windows", "program"}
    assert program_roles(DLL) == {"windows", "library"}
    bundle = b"\xcf\xfa\xed\xfe" + bytes(8) + (8).to_bytes(4, "little") + bytes(16)
    assert program_roles(bundle) == {"macos", "library"}
    fat = b"\xca\xfe\xba\xbe" + (1).to_bytes(4, "big") + bytes(8) + (32).to_bytes(4, "big")
    fat += bytes(8) + bytes(4) + b"\xcf\xfa\xed\xfe" + bytes(8) + (2).to_bytes(4, "little")
    assert program_roles(fat) == {"macos", "program"}
    assert program_roles(fat[:30]) == set()  # the slice is past what was read


def test_benign_twins_still_quiet() -> None:
    # a launcher running a program it ships for the platform, a word that is a PATH program
    code = 'const cp = require("child_process"); const run = cp.spawn; run("decryptor");\n'
    tree = {"package.json": "{}", "index.js": code, "decryptor": ELF}
    assert RULE.evaluate_code(change(tree)) == ()
    tree = {"package.json": "{}", "index.js": LAUNCHER, "vendor/linux-x64/tool": ELF}
    assert RULE.evaluate_code(change(tree)) == ()
    check = 'require("child_process").execSync("file ./decryptor && echo ok");\n'
    assert RULE.evaluate_code(change({**tree, "index.js": check, "decryptor": ELF})) == ()


def test_v32_kinds_are_not_read() -> None:
    """Extractor v32's `fork` and `stream` uses are `code.disguised-process`'s: this rule sees
    what it saw at v31."""
    code = (
        'const fs = require("fs"); const p = require("path");\n'
        'fs.createReadStream(p.join(__dirname, "payload.bin"))'
        '.pipe(fs.createWriteStream("/tmp/x"));\n'
        'require("child_process").fork(p.join(__dirname, "payload.bin"));\n'
    )
    tree = {"package.json": "{}", "index.js": code, "payload.bin": ELF}
    c = change(tree)
    assert c.load is not None and {u.use.kind for u in c.load.program_uses} == {"stream", "fork"}
    assert RULE.evaluate_code(c) == ()
