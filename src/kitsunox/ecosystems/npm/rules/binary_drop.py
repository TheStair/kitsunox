"""npm rule: a package that ships a native program and nothing that runs it (Stage 2, step 4
M4, decision 0046).

`@cynb666/taffy-ver` 1.0.8-1.0.20 (MAL-2026-22214) and `@tfnb666/taffy-ver` (MAL-2026-22353)
use the registry as a file host: each release is `taffy_vN.exe` (a Windows program) and
`ver.txt` (a version, a hash and a hex `blob`), `@tfnb666`'s also an encrypted payload
(`taffy_dll_<hex>.tfp`, magic `TFPAY1`), with no JavaScript, no `bin`, no `os`/`cpu` fields and
no install hook. A launcher elsewhere downloads it; npm only serves it. No rule read
anything in it (`static.encoded-blob` was LOW, then 0).

`static.binary-drop` (MEDIUM, weight 3) fires on a version whose shipped files are
- at least one native **program** by its header (`util.formats.program_roles`: a PE that is
  not a DLL, an ELF executable or PIE, a Mach-O executable; a partial read's kept head counts),
  not by its name;
- besides programs and their libraries, nothing that runs: no JavaScript or TypeScript
  (`language_for`), no script (`SCRIPT_EXTENSIONS`, or a file that starts with `#!` or
  `@echo`). Text, configuration and opaque data (the `.tfp` payload) are allowed: on step 4's
  replay copy, allowing every such file beside a program added no fire to the text-only first
  build;

and whose manifests (the registry's and the tarball's) give npm nothing that runs them: no
`bin` (or `directories.bin`), no install hook, and no `os` or `cpu` field. A **platform
package** is the common benign form (esbuild, swc, sharp: one program for one platform, chosen
by a parent package that depends on it); it declares `os`/`cpu` so npm installs only the right
one. On step 4's replay copy every one of the 1,774 such versions whose name says a platform
(`@esbuild/win32-x64`) also declares `os`/`cpu` or a `bin`, so the name alone exempts nothing:
it is what an attacker would choose. The one benign fire without them was a **platform
bundle**, a parent's programs for six platforms in one package (`concos-mcp-shim`:
`bin/darwin-arm64/concos-shim`, ..., `bin/win32-x64/concos-shim.exe`): a package whose every
program sits under a path part that names a platform (`platform_part`: a platform or CPU word,
`NAME_PLATFORM_WORDS`, as a `-`, `_`, `.` or `@`-separated piece), for at least
`MIN_PLATFORMS` different ones, is exempt. A drop for one system names one. The description is
not believed: it is free text.

Every version Stage 2 reads (an artifact rule), changed or not: the drop is the package.
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Mapping, Sequence
from typing import Final

from kitsunox.core.models import Evidence, EvidenceKind, Finding, Severity, VersionSnapshot
from kitsunox.core.rules import BaseRule
from kitsunox.ecosystems.npm.rules.metadata import INSTALL_HOOKS, scripts
from kitsunox.lang.javascript import language_for
from kitsunox.rules.disguised import PLATFORM_WORDS
from kitsunox.rules.partial import omitted_files
from kitsunox.util import jsonsafe
from kitsunox.util.formats import program_format, program_roles

MAX_SHOWN: Final = 4
# Scripts a person or a tool could run the program with: then something runs it.
SCRIPT_EXTENSIONS: Final = frozenset(
    {"sh", "bash", "zsh", "fish", "command", "ps1", "psm1", "bat", "cmd", "vbs", "vbe", "wsf",
     "hta", "py", "pyw", "rb", "pl", "php", "lua", "applescript", "scpt", "jar", "html", "htm",
     "node", "wasm"}
)  # fmt: skip
# A platform or CPU word as a whole part of a package's name (`@esbuild/win32-x64`,
# `tool-linux-arm64-musl`): `PLATFORM_WORDS` without the target triple's filler words, which
# name no platform on their own.
NAME_PLATFORM_WORDS: Final = PLATFORM_WORDS - {
    "unknown", "pc", "apple", "none", "static", "universal", "universal2"
}  # fmt: skip
_NAME_PART: Final = re.compile(r"[-_.@]+")
MIN_PLATFORMS: Final = 2  # platforms a bundle's program paths name (`platform_bundle`)
_SCRIPT_START: Final = (b"#!", b"@echo", b"@ECHO")


def _extension(path: str) -> str | None:
    name = path.rsplit("/", 1)[-1]
    if "." not in name.lstrip("."):
        return None
    return name.rsplit(".", 1)[-1].lower()


def _entries(files: Mapping[str, bytes]) -> Iterator[tuple[str, int, bytes, bool]]:
    """(path, size, bytes, whole) of each shipped file: kept files whole, a partial read's
    omitted ones by their kept head."""
    for path in sorted(files):
        yield path, len(files[path]), files[path], True
    for omitted in omitted_files(files):
        yield omitted.path, omitted.size, omitted.head, False


def drop_programs(entries: Sequence[tuple[str, int, bytes, bool]]) -> list[tuple[str, int, str]]:
    """The programs (path, size, format) of a file list with native programs and nothing that
    runs (module docstring), or [] when it has code or a script, or no program."""
    programs: list[tuple[str, int, str]] = []
    for path, size, content, whole in entries:
        fmt = program_format(content, head=not whole)
        if fmt is not None:
            if "program" in program_roles(content):
                programs.append((path, size, fmt))
            continue  # a library, or a program whose head can't tell: allowed, not counted
        if language_for(path) is not None or _extension(path) in SCRIPT_EXTENSIONS:
            return []
        if content.lstrip()[:6].startswith(_SCRIPT_START):
            return []
    return programs


def platform_part(path: str) -> str | None:
    """The first `/`-separated part of `path` that has a platform or CPU word as a piece
    (`bin/darwin-arm64/tool` gives `darwin-arm64`), lower-cased, or None."""
    for part in path.lower().split("/"):
        if any(piece in NAME_PLATFORM_WORDS for piece in _NAME_PART.split(part)):
            return part
    return None


def platform_bundle(programs: Sequence[tuple[str, int, str]]) -> bool:
    """Whether every program's path names a platform, and they name at least `MIN_PLATFORMS`
    different ones (module docstring)."""
    parts = [platform_part(path) for path, _, _ in programs]
    return None not in parts and len(set(parts)) >= MIN_PLATFORMS


def _manifests(snapshot: VersionSnapshot, files: Mapping[str, bytes]) -> list[dict[str, object]]:
    out: list[dict[str, object]] = [dict(snapshot.manifest)]
    raw = files.get("package.json")
    if raw is not None:
        try:
            packed = jsonsafe.loads(raw)
        except ValueError:
            packed = None
        if isinstance(packed, dict):
            out.append(packed)
    return out


def runs_or_platform(snapshot: VersionSnapshot, files: Mapping[str, bytes]) -> bool:
    """Whether the registry's or the tarball's manifest gives npm something that runs the
    package's files (`bin`, `directories.bin`, an install hook) or says it is for some
    platforms only (`os`, `cpu`)."""
    for manifest in _manifests(snapshot, files):
        if any(manifest.get(field) for field in ("bin", "os", "cpu")):
            return True
        directories = manifest.get("directories")
        if isinstance(directories, dict) and directories.get("bin"):
            return True
        if any(hook in INSTALL_HOOKS for hook in scripts(manifest)):
            return True
    return False


class BinaryDrop(BaseRule):
    """A package of native programs and data, with nothing that runs them and no platform it
    is for (module docstring)."""

    id = "static.binary-drop"
    version = 1
    severity = Severity.MEDIUM
    weight = 3.0
    title = "Ships a native program with nothing that runs it"

    def evaluate_artifact(
        self, snapshot: VersionSnapshot, files: Mapping[str, bytes]
    ) -> Sequence[Finding]:
        programs = drop_programs(list(_entries(files)))
        if not programs or runs_or_platform(snapshot, files) or platform_bundle(programs):
            return ()
        names = ", ".join(f"`{path}`" for path, _, _ in programs[:MAX_SHOWN])
        return (
            self.finding(
                f"This version ships native programs ({names}) and nothing that runs them: "
                "no code or script, no `bin`, no install hook, and no `os`/`cpu` fields that "
                "would make it one platform's build of a parent package. npm is used as a "
                "file host for a program something else downloads and runs.",
                *(
                    Evidence(
                        kind=EvidenceKind.FILE_SPAN,
                        path=path,
                        line_start=1,
                        line_end=1,
                        snippet=f"[{fmt} program, {size} bytes]",
                    )
                    for path, size, fmt in programs[:MAX_SHOWN]
                ),
            ),
        )


RULES: Final = (BinaryDrop(),)
