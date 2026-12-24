"""Fix loop F2 (2026-12-24): rules whose time grew with the product of two counts in one file or
package (review of #8: R8-5, R8-8, R8-14).

Each crafted input is small and inert, and each took seconds to minutes at the parent commit
(noted per test, measured on this 2-CPU VM); the bounds are loose for a loaded VM. The old
readings are kept here as oracles: on generated inputs the new ones give the same answers.

Names new in fix loop F2 are imported in the tests that use them, so that the crafted inputs can
be run against the parent commit too (where they time out instead of failing to import).
"""

from __future__ import annotations

import json
import re
import time
from collections.abc import Callable

from hypothesis import given, settings
from hypothesis import strategies as st

from kitsunox.core.models import PackageVersionRef, PublishInfo, VersionSnapshot
from kitsunox.ecosystems.npm.code_files import code_files
from kitsunox.ecosystems.npm.entry import load_sources
from kitsunox.ecosystems.npm.install import gyp_commands, install_sources
from kitsunox.ecosystems.npm.rules import hosted_page
from kitsunox.ecosystems.npm.rules.hosted_page import (
    _NAME,
    _NOT_A_VARIABLE,
    _STRING,
    HEAD_CHARS,
    Head,
    value_head,
)
from kitsunox.ecosystems.npm.rules.shipped_exe import ShippedExeRun, names
from kitsunox.rules.self_publish import SelfPublish, _renamed
from kitsunox.stages.ast import CapabilityCache, CodeChange, code_change

ELF = b"\x7fELF\x02\x01\x01" + bytes(57)  # a header only: nothing could run it


def timed[T](call: Callable[[], T], limit: float) -> T:
    start = time.monotonic()
    out = call()
    assert time.monotonic() - start < limit
    return out


# R8-5: `value_head` scanned the whole text for every declaration of every name it followed,
# from every navigation, send or `document.write` site.


def _old_value_head(text: str, at: int, hops: int = 2) -> Head | None:
    """`hosted_page.value_head` at 2359a3a (the oracle)."""
    while at < len(text) and text[at] in " \t\r\n(":
        at += 1
    if quote := _STRING.match(text, at):
        return Head(text[quote.end() : quote.end() + HEAD_CHARS], quote.start())
    name = _NAME.match(text, at)
    if name is None or hops <= 0 or name.group(1) in _NOT_A_VARIABLE:
        return None
    declared = re.compile(
        r"(?:\b(?:const|let|var)\s+|,\s*)" + re.escape(name.group(1)) + r"\s*=(?![=>])\s*"
    )
    for declaration in declared.finditer(text):
        head = _old_value_head(text, declaration.end(), hops - 1)
        if head is not None:
            return Head(head.text, head.at, (name.group(1), *head.via))
    return None


def test_many_sites_and_declarations_are_linear() -> None:
    # 10 sites x 2,000 declarations took 6.7 s at 2359a3a (20 x 3,000: 118 s)
    text = "location.href=a;\n" * 10 + "var a=b;\n" * 2000
    assert timed(lambda: hosted_page.hosted_page("index.js", text), 2.0) == ()
    # the `document.write` path, which a module's exports don't stop (5 s at 2359a3a)
    written = "module.exports={};\n" + "document.write(a);\n" * 10 + "var a=b;\n" * 2000
    assert timed(lambda: hosted_page.hosted_page("index.js", written), 2.0) == ()


def test_the_heads_found_are_the_same() -> None:
    from kitsunox.ecosystems.npm.rules.hosted_page import Values

    text = "var a = b, c = 'https://x.example'; let b = c; const d = c;\nlocation.href = d;"
    values = Values(text)
    for at in range(len(text)):
        assert values.head(at) == _old_value_head(text, at), at
    head = value_head(text, text.index("= d") + 2)
    assert head is not None and head.via == ("d", "c") and head.text.startswith("https://")


_PIECES = st.sampled_from(
    [
        *("var ", "let ", "const ", "a", "b", "ab", "$", "$a", " ", ",", "=", "==", "=>", ";"),
        *("\n", "'u'", '"https://h.example"', "(", ")", ".", "x.y", "new ", "location"),
    ]
)


@settings(max_examples=300, deadline=None)
@given(st.lists(_PIECES, max_size=40))
def test_heads_match_the_old_reading(pieces: list[str]) -> None:
    from kitsunox.ecosystems.npm.rules.hosted_page import Values

    text = "".join(pieces)
    values = Values(text)
    for at in range(len(text) + 1):
        for hops in (0, 1, 2):
            assert values.head(at, hops) == _old_value_head(text, at, hops)


# R8-8: `_renamed` searched the whole file again for each `X.name = <computed>` assignment.

_GATES = (
    'const pkg=require("./package.json"); fs.writeFileSync("package.json", s);\n'
    'exec("npm publish");\n'
)


def test_many_name_assignments_are_linear() -> None:
    # 5,000 minified `e.name=t` took 13 s at 2359a3a; 20,000 didn't finish in 2 minutes
    text = _GATES + "".join(f"function f{i}(e,t){{e.name=t;return e}}\n" for i in range(5000))
    assert timed(lambda: SelfPublish().evaluate_text(text), 2.0) == ()
    # distinct targets, each searched for at 2359a3a
    many = _GATES + "".join(f"o{i}.name=t;\n" for i in range(5000))
    assert timed(lambda: SelfPublish().evaluate_text(many), 2.0) == ()
    # the last one is written back: still found
    written = many + "fs.writeFileSync(p, JSON.stringify(o4999))"
    found = timed(lambda: SelfPublish().evaluate_text(written), 2.0)
    assert len(found) == 1


def _old_renamed(text: str) -> re.Match[str] | None:
    """`self_publish._renamed` at 2359a3a (the oracle), with v3's tie (fix loop F5, R8-17):
    a `JSON.stringify(X` counts when it starts in a file write's arguments (from the call's
    `(` to its first `;` within 300 characters) or is assigned to a name such an argument
    holds. Searched naively, once per target and per write."""
    from kitsunox.rules.self_publish import _FIXED, _NAME_SET

    windows = []
    for call in re.finditer(r"(?<![\w$])(?:write|output)(?:File|Json|JSON)(?:Sync)?\s*\(", text):
        stop = text.find(";", call.end(), call.end() + 300)
        windows.append((call.end() - 1, stop if stop >= 0 else call.end() + 300))

    def inside(at: int) -> bool:
        return any(start <= at < end for start, end in windows)

    fed = {
        m.group(1)
        for m in re.finditer(r"[,(]\s*([A-Za-z_$][\w$]*)\s*(?=[,)+])", text)
        if inside(m.start())
    }
    for found in _NAME_SET.finditer(text):
        target, value = found.group("target"), found.group("value")
        if target == "this" or _FIXED.fullmatch(value):
            continue
        own = re.escape(target)
        if re.search(rf"""(?<![\w$.]){own}(?:\.name\b|\[\s*["'`]name)""", value):
            continue
        for written in re.finditer(rf"""JSON\.stringify\s*\(\s*{own}\b(?!\s*\.)""", text):
            before = re.search(
                r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*=(?![=>])\s*$", text[: written.start()]
            )
            if inside(written.start()) or (before is not None and before.group(1) in fed):
                return found
        if re.search(
            rf"""(?:write|output)J(?:son|SON)(?:Sync)?\s*\([^;]{{0,200}}?[,(]\s*{own}\s*[,)]""",
            text,
        ):
            return found
    return None


_TOKENS = st.sampled_from(
    [
        *("p", "p$", "$p", "pk", "p.q", "q", ".", ".name", "[ 'name']", " = ", "=", "t", "'x'"),
        *("`y`", "JSON.stringify(", "writeJsonSync(", "outputJSON(", "(", ")", ",", ";", " "),
        *("\n", "x", "p.name", "this", "writeFileSync(", "s = ", "s", "+"),
    ]
)


@settings(max_examples=400, deadline=None)
@given(st.lists(_TOKENS, max_size=30))
def test_renamed_matches_the_old_reading(tokens: list[str]) -> None:
    text = "".join(tokens)
    old, new = _old_renamed(text), _renamed(text)
    assert (old.span() if old else None) == (new.span() if new else None), text


def test_written_back_targets() -> None:
    w = "fs.writeFileSync(f, "
    for text, renamed in [
        (f"p.name = n; {w}JSON.stringify(p))", True),
        (f"p.name = n; {w}JSON.stringify(p.data))", False),
        (f"p.name = n; {w}JSON.stringify(p .x))", False),
        (f"p.name = n; {w}JSON.stringify(p$x))", True),  # `\b` holds between `p` and `$`
        (f"p$.name = n; {w}JSON.stringify(p$))", False),  # ...and not between `$` and `)`
        (f"a.b.name = n; {w}JSON.stringify(a.b, null, 2))", True),
        # v3 (R8-17): the stringify feeds a write, directly or through a name
        ("p.name = n; JSON.stringify(p)", False),
        ("p.name = n; const s = JSON.stringify(p); fs.writeFileSync(f, s + '\\n')", True),
        ("p.name = n; const s = JSON.stringify(p); fs.writeFileSync(f, t)", False),
        (f"p.name = n; {w}" + "x" * 280 + ", JSON.stringify(p))", True),
        (f"p.name = n; {w}" + "x" * 300 + ", JSON.stringify(p))", False),
        ("p.name = n; fs.writeJsonSync(file, p, {spaces: 2})", True),
        ("p.name = n; fs.writeJsonSync(p)", False),  # the call's own `(` isn't counted
        ("p.name = n; fs.writeJsonSync((p))", True),
        ("p.name = n; fs.writeJsonSync(f; p)", False),
        ("p.name = n; fs.writeJsonSync(" + "x" * 200 + ",p)", True),
        ("p.name = n; fs.writeJsonSync(" + "x" * 201 + ",p)", False),
    ]:
        assert (_renamed(text) is not None) is renamed, text
        assert (_old_renamed(text) is not None) is renamed, text


# R8-14: `code.shipped-exe-run` tested every (use, program) pair.

_CACHE = CapabilityCache(None)


def _change(files: dict[str, bytes]) -> CodeChange:
    return code_change(
        VersionSnapshot(
            ref=PackageVersionRef(ecosystem="npm", name="kx", version="1.0.0"),
            publish=PublishInfo(),
            manifest=json.loads(files["package.json"]),
        ),
        files,
        None,
        _CACHE,
        install_sources,
        None,
        gyp_commands,
        load_sources,
        code_files,
    )


def _package(
    programs: list[str],
    uses: Callable[[int, int], str],
    files: int = 32,
    call: str = "cp.execFile(path.join(__dirname, {}), []);",
) -> CodeChange:
    tree = {"package.json": b"{}", **{p: ELF for p in programs}}
    tree["index.js"] = "".join(f'require("./l{i}");\n' for i in range(files)).encode()
    for i in range(files):
        calls = "".join(call.format(uses(i, j)) + "\n" for j in range(64))
        tree[f"l{i}.js"] = (
            f'const cp = require("child_process"); const path = require("path");\n{calls}'
        ).encode()
    return _change(tree)


def test_many_programs_and_uses_are_matched_by_index() -> None:
    # 4,000 programs x 2,048 uses: 14.6 s in `evaluate_code` at 2359a3a, nothing found
    change = _package([f"bin/p{i}" for i in range(4000)], lambda i, j: f'"lib/x{i}-{j}"')
    assert change.load is not None and len(change.load.program_uses) == 2048
    assert timed(lambda: ShippedExeRun().evaluate_code(change), 3.0) == ()
    # one of them is run: found
    named = _package(
        [f"bin/p{i}" for i in range(4000)],
        lambda i, j: '"bin/p77"' if (i, j) == (5, 9) else f'"lib/x{i}-{j}"',
    )
    (finding,) = timed(lambda: ShippedExeRun().evaluate_code(named), 3.0)
    assert "`bin/p77`" in finding.explanation and "unchecked" not in finding.explanation


def test_past_the_pair_budget_the_rule_counts_the_pair_it_stopped_at() -> None:
    from kitsunox.ecosystems.npm.rules.shipped_exe import MAX_PAIRS

    # every use names every program (`run`, joined to the package's directory) but hands it to
    # `codesign` as data: no pair counts, and comparing them all is what the budget stops
    handed = 'cp.spawnSync("codesign", [path.join(__dirname, {})]);'
    programs = [f"d{i}/run" for i in range(2000)]
    small = _package(programs[:100], lambda i, j: '"run"', files=1, call=handed)
    assert ShippedExeRun().evaluate_code(small) == ()  # 6,400 pairs: all compared
    assert MAX_PAIRS < 64 * 2000
    many = _package(programs, lambda i, j: '"run"', files=1, call=handed)
    (over,) = timed(lambda: ShippedExeRun().evaluate_code(many), 5.0)
    assert f"more than {MAX_PAIRS:,} times" in over.explanation
    run = _package(programs, lambda i, j: '"run"', files=1)
    (found,) = timed(lambda: ShippedExeRun().evaluate_code(run), 5.0)
    assert "`d0/run`" in found.explanation


def test_names_reads_as_before() -> None:
    package = "<package>"
    assert names(("scripts/decryptor",), "scripts/decryptor") == "scripts/decryptor"
    assert names(("decryptor",), "scripts/decryptor") is None  # a bare name, not joined
    assert names((package, "scripts", "decryptor"), "scripts/decryptor") == "decryptor"
    assert names((package, "lib", "x"), "lib/x") == "x"
    assert names(("./LIB/Base64Decode.ts",), "lib/base64decode.ts") == "./LIB/Base64Decode.ts"
    assert names(("cmd /c lib\\x.exe",), "a/lib/x.exe") == "cmd /c lib\\x.exe"
    assert names(("ib/x.exe",), "a/lib/x.exe") is None  # not after a `/`
