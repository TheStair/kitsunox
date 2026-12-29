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
  not by its name; with no program and no code or script at all, its native **libraries**
  count (v2: the channel's second stage is a DLL), but not a Unity package's, whose DLLs ship
  beside their `.meta` files (`com.hydrocraft.*`);
- besides those, nothing that runs them. Code (`language_for`) or a script
  (`SCRIPT_EXTENSIONS`, or a file that starts with `#!` or `@echo`) runs them only when it
  names a program (v2, `_names`: its file name, that without its extension, or that without
  its trailing platform pieces, `otto-sandbox-exec` for `otto-sandbox-exec-darwin-arm64`), sits
  in the same bundled dependency (`node_modules/node-pty/...`), or was not kept by a partial
  read (believed). One empty `index.js` exempted v1. Text, configuration and opaque data (the
  `.tfp` payload) are allowed;

and whose manifests (the registry's and the tarball's) give npm nothing that runs them: no
install hook, no `bin` that is a shipped program, code or script (v2: `bin` pointing at
`ver.txt` or at nothing exempted v1), no `directories.bin` that holds one, and no `os`/`cpu`
on a package whose name or version names a platform (v2). A **platform package** is the
common benign form (esbuild, swc, sharp: one program for one platform, chosen by a parent
package that depends on it); it declares `os`/`cpu` so npm installs only the right one. On
step 4's replay copy every such version also names a platform in its name
(`@esbuild/win32-x64`) or version (`0.3.0-linux-arm64`, `@99percentpeople/...`), and every one
whose name says a platform also declares `os`/`cpu` or a `bin`, so neither the name alone
nor `os`/`cpu` alone exempts (both were free to the attacker, who downloads the tarball and
never runs `npm install`). The one benign fire of v1's first build without them was a
**platform bundle**, a parent's programs for six platforms in one package (`concos-mcp-shim`:
`bin/darwin-arm64/concos-shim`, ..., `bin/win32-x64/concos-shim.exe`): a package whose every
program sits under a path part that names a platform (`platform_part`: a platform or CPU word,
`NAME_PLATFORM_WORDS`, as a `-`, `_`, `.` or `@`-separated piece), for at least
`MIN_PLATFORMS` different ones, all of one name (`.exe` aside) and each the format its system
runs (v2: PE under `win32`, Mach-O under `darwin`, ELF under `linux`), is exempt. A drop for
one system names one. The description is not believed: it is free text.

Not covered (v2): a drop dressed as a whole platform package (a platform word in its name or
version and `os`/`cpu`), as a bundle (the same program's builds for two systems), a stub that
names the program, or a `bin` that is the program: each costs the attacker little, and telling
them from the benign forms needs the parent package that depends on a platform build.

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
# The program format each system runs, by the words that name it (`platform_bundle`).
_SYSTEM_FORMATS: Final = (
    (frozenset({"win32", "win64", "windows", "win"}), "pe"),
    (frozenset({"darwin", "macos", "osx", "mac", "ios"}), "macho"),
    (
        frozenset({"linux", "freebsd", "openbsd", "netbsd", "sunos", "solaris", "aix", "android"}),
        "elf",
    ),
)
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


def _names(path: str) -> set[str]:
    """What code would call the program at `path` by: its file name, that name without its
    extension, and that name with its trailing platform pieces dropped
    (`otto-sandbox-exec-darwin-arm64` gives `otto-sandbox-exec`). Three characters or more."""
    base = path.rsplit("/", 1)[-1]
    stem = base.rsplit(".", 1)[0] if "." in base.lstrip(".") else base
    out = {base, stem}
    for separator in _NAME_PART.finditer(stem):
        rest = [p for p in _NAME_PART.split(stem[separator.end() :].lower()) if p]
        if rest and all(p in NAME_PLATFORM_WORDS or p.isdigit() for p in rest):
            out.add(stem[: separator.start()])
            break
    return {name for name in out if len(name) >= 3}


def _dependency(path: str) -> str | None:
    """The bundled dependency a path is in (`node_modules/node-pty/...` gives
    `node_modules/node-pty/`; scoped names two parts deep), or None."""
    parts = path.split("/")
    for index in range(len(parts) - 2, -1, -1):
        if parts[index] == "node_modules":
            depth = 2 if parts[index + 1].startswith("@") else 1
            if index + depth < len(parts) - 1:
                return "/".join(parts[: index + 1 + depth]) + "/"
    return None


def drop_programs(files: Mapping[str, bytes]) -> list[tuple[str, int, str]]:
    """The programs (path, size, format) a version ships with nothing among its files that runs
    them (module docstring), or []. Its payload is its native programs, or, with none and no
    code at all, its native libraries (a Unity package's beside their `.meta` files left out:
    loaded by code, a library is called by names of the code's own making). Code or a script
    runs them only if it names one (`_names`), is a part of a partial read not kept (believed),
    or sits in the same bundled dependency (`_dependency`)."""
    programs: list[tuple[str, int, str]] = []
    libraries: list[tuple[str, int, str]] = []
    texts: list[tuple[str, bytes]] = []
    for path, size, content, whole in _entries(files):
        fmt = program_format(content, head=not whole)
        if fmt is not None:
            roles = program_roles(content)
            if "program" in roles:
                programs.append((path, size, fmt))
            elif "library" in roles and f"{path}.meta" not in files:
                libraries.append((path, size, fmt))
            continue  # a program whose head can't tell: allowed, not counted
        if (
            language_for(path) is not None
            or _extension(path) in SCRIPT_EXTENSIONS
            or content.lstrip()[:6].startswith(_SCRIPT_START)
        ):
            if not whole:
                return []  # not read: believed to run them
            texts.append((path, content))
    if not texts:
        return programs or libraries
    payload = programs  # code loads its libraries by names of its own making
    if not payload:
        return []
    names = {name.encode() for path, _, _ in payload for name in _names(path)}
    dependencies = {_dependency(path) for path, _, _ in payload} - {None}
    for path, content in texts:
        if any(name in content for name in names):
            return []
        if any(path.startswith(dependency) for dependency in dependencies if dependency):
            return []
    return payload


def platform_part(path: str) -> str | None:
    """The first `/`-separated part of `path` that has a platform or CPU word as a piece
    (`bin/darwin-arm64/tool` gives `darwin-arm64`), lower-cased, or None."""
    for part in path.lower().split("/"):
        if any(piece in NAME_PLATFORM_WORDS for piece in _NAME_PART.split(part)):
            return part
    return None


def _system_format(part: str) -> str | None:
    """The program format the system a platform part names runs (`win32-x64`: `pe`), or None
    for a part that names only a CPU."""
    for piece in _NAME_PART.split(part):
        for words, fmt in _SYSTEM_FORMATS:
            if piece in words:
                return fmt
    return None


def platform_bundle(programs: Sequence[tuple[str, int, str]]) -> bool:
    """Whether the programs are one program built for at least `MIN_PLATFORMS` platforms: each
    under a path part that names a platform, all of one name (`concos-shim`,
    `concos-shim.exe`), each the format its system runs (module docstring)."""
    parts = [platform_part(path) for path, _, _ in programs]
    if None in parts or len(set(parts)) < MIN_PLATFORMS:
        return False
    stems = {path.rsplit("/", 1)[-1].lower().removesuffix(".exe") for path, _, _ in programs}
    if len(stems) != 1:
        return False
    return all(
        (system := _system_format(part)) is None or system == fmt
        for part, (_, _, fmt) in zip(parts, programs, strict=True)
        if part is not None
    )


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


def _bin_targets(manifest: Mapping[str, object]) -> list[str]:
    value = manifest.get("bin")
    targets = list(value.values()) if isinstance(value, dict) else [value]
    return [_clean(t) for t in targets if isinstance(t, str) and t]


def _clean(path: str) -> str:
    return path.replace("\\", "/").removeprefix("./").strip("/")


def _runnable(path: str, files: Mapping[str, bytes]) -> bool:
    """Whether a shipped file is something npm can link as a command: a program, code or a
    script (a partial read's omitted file is believed)."""
    if path in files:
        content = files[path]
        return (
            program_format(content) is not None
            or language_for(path) is not None
            or _extension(path) in SCRIPT_EXTENSIONS
            or content.lstrip()[:6].startswith(_SCRIPT_START)
        )
    return any(omitted.path == path for omitted in omitted_files(files))


def _names_platform(text: str) -> bool:
    return any(piece in NAME_PLATFORM_WORDS for piece in _NAME_PART.split(text.lower()))


def runs_or_platform(snapshot: VersionSnapshot, files: Mapping[str, bytes]) -> bool:
    """Whether the registry's or the tarball's manifest gives npm something that runs the
    package's files or makes it one platform's build: an install hook; a `bin` that is a
    shipped program, code or script; a `directories.bin` that holds one; or `os`/`cpu` on a
    package whose name or version names a platform (`@esbuild/win32-x64`,
    `1.0.0-linux-arm64`)."""
    platform_named = _names_platform(snapshot.ref.name.replace("/", "-")) or _names_platform(
        snapshot.ref.version
    )
    paths = [*files, *(omitted.path for omitted in omitted_files(files))]
    for manifest in _manifests(snapshot, files):
        if platform_named and (manifest.get("os") or manifest.get("cpu")):
            return True
        if any(_runnable(target, files) for target in _bin_targets(manifest)):
            return True
        directories = manifest.get("directories")
        folder = directories.get("bin") if isinstance(directories, dict) else None
        if isinstance(folder, str) and folder:
            prefix = "" if _clean(folder) in ("", ".") else _clean(folder) + "/"
            if any(p.startswith(prefix) and _runnable(p, files) for p in paths):
                return True
        if any(hook in INSTALL_HOOKS for hook in scripts(manifest)):
            return True
    return False


class BinaryDrop(BaseRule):
    """A package of native programs and data, with nothing that runs them and no platform it
    is for (module docstring)."""

    id = "static.binary-drop"
    version = 2
    severity = Severity.MEDIUM
    weight = 3.0
    title = "Ships a native program with nothing that runs it"

    def evaluate_artifact(
        self, snapshot: VersionSnapshot, files: Mapping[str, bytes]
    ) -> Sequence[Finding]:
        programs = drop_programs(files)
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
