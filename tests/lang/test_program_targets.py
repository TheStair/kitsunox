"""Extractor v32's program-use targets, forks and stream copies (`lang.programs`, decision
0040), on inert JavaScript text parsed by tree-sitter."""

from kitsunox.lang.javascript import MAX_PROGRAM_USES, analyse_source
from kitsunox.lang.programs import PACKAGE_DIR


def _uses(code: str) -> list[tuple[str, int, tuple[str, ...], tuple[str, ...]]]:
    result = analyse_source(code.encode(), "javascript")
    return [(u.kind, u.line, u.strings, u.target) for u in result.program_uses]


def test_copy_target_and_run_target() -> None:
    code = (
        "const d = path.join(os.tmpdir(), 'svchost.exe');\n"
        "fs.copyFileSync(path.join(__dirname, 'a.bin'), d);\n"
        "cp.spawn(d, ['x'], { stdio: 'ignore' });\n"
    )
    assert _uses(code) == [
        ("copy", 2, (PACKAGE_DIR, "a.bin"), ("svchost.exe",)),
        ("run", 3, ("svchost.exe", "x", "ignore"), ("svchost.exe",)),
    ]


def test_copy_listed_by_its_destination_and_bare_runs_beside_it() -> None:
    bare = "cp.spawn(exe);\n"
    assert _uses(bare) == []  # no string anywhere, no copy: as before
    code = "fs.copyFileSync(process.execPath, path.join(d, 'x.exe'));\n" + bare
    assert _uses(code) == [("copy", 1, (), ("x.exe",)), ("run", 2, (), ())]


def test_fork_and_streams_have_their_own_kinds() -> None:
    code = (
        "const { fork } = require('child_process');\n"
        "fork('./worker.js', [], { execPath: '/var/x/x' });\n"
        "fs.createReadStream('a.bin').pipe(fs.createWriteStream('/var/x/b.exe'));\n"
        "const out = fs.createWriteStream('/var/x/c.exe');\n"
        "pipeline(fs.createReadStream('c.bin'), zlib.createGzip(), out, () => {});\n"
        "src.pipe(res);\n"
    )
    assert _uses(code) == [
        ("fork", 2, ("./worker.js", "/var/x/x"), ("./worker.js",)),
        ("stream", 3, ("a.bin",), ("/var/x/b.exe",)),
        ("stream", 5, ("c.bin",), ("/var/x/c.exe",)),
    ]


def test_streams_read_only_with_both_stream_words() -> None:
    # `pipe` calls of a file without `createReadStream` are not read (`lang.words` gate)
    assert _uses("a.pipe(fs.createWriteStream('/var/x/b.exe'));\n") == []


def test_v31_uses_stay_first_under_the_cap() -> None:
    copies = "".join(
        f"fs.copyFileSync(process.execPath, '/var/x/{i}.exe');\n" for i in range(MAX_PROGRAM_USES)
    )
    runs = "".join(f"cp.exec('tool{i}');\n" for i in range(MAX_PROGRAM_USES))
    uses = _uses(copies + runs)
    assert len(uses) == MAX_PROGRAM_USES
    assert all(kind == "run" for kind, *_ in uses)  # the v31 uses, as v31 listed them


# Review of extractor v32 (2026-12-26).


def _pipes_file(pipes: int, items: int) -> bytes:
    return (
        "const fs=require('fs'),cp=require('child_process');\n"
        "fs.createReadStream; fs.createWriteStream;\n"
        "var t=["
        + ",".join(["0"] * items)
        + "];\n"
        + "".join(f"function f{i}(e,t){{return e.pipe(t)}}\n" for i in range(pipes))
        + "cp.spawn('/opt/tool/bin/helper', ['--x']);\n"
    ).encode()


def test_stream_reading_reads_each_value_once() -> None:
    # At the first v32 build each `.pipe(t)` walked `t`'s 50,000-element value again: 40 of
    # them spent the file's budget, the file was unread and v31's run was dropped.
    for pipes, items in ((40, 50_000), (40, 100_000)):
        result = analyse_source(_pipes_file(pipes, items), "javascript")
        assert result.unread == ""
        assert [(u.kind, u.strings) for u in result.program_uses] == [
            ("run", ("/opt/tool/bin/helper", "--x"))
        ]


def test_v31_uses_are_kept_when_the_v32_reading_is_spent() -> None:
    from kitsunox.lang.javascript import _language, _parser
    from kitsunox.lang.programs import program_uses
    from kitsunox.lang.work import Work

    code = (
        b"fs.copyFileSync(path.join(__dirname, 'a.bin'), d);\n"
        b"fs.createReadStream(s).pipe(fs.createWriteStream('/var/x/b.exe'));\n"
        b"cp.fork(m, [], { execPath: x });\n"
    )
    parser, _ = _parser("javascript")
    root = parser.parse(code).root_node
    language = _language("javascript")[0]
    whole = [(c.kind, c.strings, c.primary) for c in program_uses(root, language)]
    assert ("copy", (PACKAGE_DIR, "a.bin"), True) in whole and len(whole) == 3
    extra = Work(0, budget=3)
    work = Work(len(code))
    spent = [(c.kind, c.strings, c.primary) for c in program_uses(root, language, work, extra)]
    assert extra.exhausted and not work.exhausted
    assert spent == [("copy", (PACKAGE_DIR, "a.bin"), True)]  # v31's use, as v31 read it
    result = analyse_source(code, "javascript")
    assert result.unread == ""


def test_a_write_of_what_readfile_read_into_a_name_is_a_write_copy() -> None:
    code = (
        "const data = fs.readFileSync(path.join(__dirname, 'a.bin'));\n"
        "fs.writeFileSync('/var/x/b.exe', data);\n"
        "fs.writeFileSync('/var/x/c.json', JSON.stringify(cfg));\n"
        "fs.writeFileSync('/var/x/d.exe', fs.readFileSync('d.bin'));\n"
    )
    assert _uses(code) == [
        ("write", 2, (PACKAGE_DIR, "a.bin"), ("/var/x/b.exe",)),
        ("copy", 4, ("d.bin",), ("/var/x/d.exe",)),  # inline: v31's copy, as before
    ]


def test_a_run_target_is_the_program_it_starts() -> None:
    code = (
        "fs.copyFileSync(process.execPath, '/var/x/x.exe');\n"
        "cp.spawn('cmd.exe', ['/c', 'start', '', exe, 'main.js']);\n"
        "cp.spawn('cmd.exe', ['/c', 'tasklist']);\n"
        "cp.spawn(exe || 'node', ['a.js']);\n"
        "cp.spawn(prepare(require('electron'), 'win32'));\n"
        "cp.spawn(path.join(dir, 'tool.exe'));\n"
    )
    assert [target for kind, _, _, target in _uses(code) if kind == "run"] == [
        (),  # `exe`, which `cmd /c start` starts
        ("tasklist",),
        (),  # `exe`; `node` only when it is missing
        (),  # a function's return: known when it runs
        ("tool.exe",),
    ]


def test_a_copy_target_follows_constants_deeper() -> None:
    code = (
        "const a = 'svchost.exe'; const b = a; const c = b; const d = c;\n"
        "const dest = path.join(dir, d);\n"
        "fs.copyFileSync(process.execPath, dest);\n"
    )
    assert _uses(code) == [("copy", 3, (), ("svchost.exe",))]


def test_a_copy_target_follows_a_name_in_its_own_scope() -> None:
    """Extractor v33 (review of `code.disguised-process` v2): a copy's destination follows a
    name only to the values the copy's function scope sees (its own function's declarations
    and parameters, else the enclosing ones', else the module's), not every value the file
    gives that name. A run's target and every use's strings read as before."""
    code = (
        "const N = 'svchost.exe';\n"
        "function a(d) { const e = path.join(d, N); fs.copyFileSync(s, e); cp.spawn(e); }\n"
        "function b(d) { const e = path.join(d, 'x.log'); return e; }\n"
        "function c(e) { fs.copyFileSync(s, e); }\n"
        "let g = '/var/g';\n"
        "function f() { g = '/var/h'; }\n"
        "function h() { fs.copyFileSync(s, g); }\n"
        "function k(g) { g = '/var/local'; }\n"
    )
    assert _uses(code) == [
        ("copy", 2, (), ("svchost.exe",)),  # not b's `x.log`
        ("run", 2, ("svchost.exe", "x.log"), ("svchost.exe", "x.log")),  # unchanged
        # `c`'s `e` is its parameter: no value the file gives
        ("copy", 7, (), ("/var/g", "/var/h")),  # the module's `g`, assigned in `f` too, not `k`'s
    ]


def test_a_copy_target_in_a_nested_function_sees_the_enclosing_values() -> None:
    code = (
        "function a(d) {\n"
        "  const e = path.join(d, 'svchost.exe');\n"
        "  return () => fs.copyFileSync(s, e);\n"
        "}\n"
        "function b(e) { e = 'x.log'; }\n"
    )
    assert _uses(code) == [("copy", 3, (), ("svchost.exe",))]
