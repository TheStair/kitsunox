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
