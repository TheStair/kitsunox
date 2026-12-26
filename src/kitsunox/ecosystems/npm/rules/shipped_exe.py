"""Code the package runs starts, or copies elsewhere, a native program the package ships
(Stage 3, step 4 W21c, the analysis' R7).

No rule reads a compiled program. A package that ships one for a platform says so: npm's
`os` and `cpu` fields, a platform in the package's name (`@esbuild/linux-x64`,
`@img/sharp-darwin-arm64`), or a platform directory (`prebuilds/linux-x64/`,
`vendor/ripgrep/x64-linux/rg`), and a launcher picks the one for the machine. A dropper
ships one program, under no platform's name, and runs it: the DataDog samples the analysis
read (`notes/step4/analysis-2.md`) copy a 16 MB PE named `Base64Decode.ts` to
`%LOCALAPPDATA%\\...\\chrome.exe` and run it at import (`llm-oracle`), spawn a 16 MB
`scripts/decryptor` (`react-query-core-utils`), or ship a 23 MB ELF miner beside an obfuscated
index (`apollo-ms`).

`code.shipped-exe-run` fires when all of these hold:

1. the package ships a native program (`CodeChange.programs`: ELF, PE or Mach-O by its
   header, whatever its name; a partial read's binary heads included) that is not a library
   (`.node`, `.so`, `.so.N`, `.dylib`, `.dll`: loaded, not run) and whose path names no
   platform: no platform word in a directory or the file name (`PLATFORM`:
   `bin/tool-linux-x64`, `win32-x64/tool`), not a Windows program's own name (`*.exe`) and
   not inside a macOS application bundle (`*.app/`), `PLATFORM_PROGRAM`; since v4 a library's,
   a Windows program's or a bundle's name counts only when the program's header agrees
   (`CodeChange.program_roles`, decision 0033's addendum). A program named for
   its platform is one a launcher picks for the machine; the samples' programs are named for
   nothing (`decryptor`, `FILEBOT-MULTI`) or as something else (`Base64Decode.ts`);
2. the package is not built for some platforms: no `os` or `cpu` field and no platform in its
   name;
3. a call in the code loading the package runs (`CodeChange.load`), its install code runs, or
   a file its `bin` names, runs that program (`exec`, `execFile`, `spawn`, `execa`, ...) or
   copies or moves it (`copyFile`, `cp`, `rename`, `fs-extra`'s `copy`/`move`, or a write of
   what `readFile` read): the strings of its path argument (`lang.programs`) end with the
   program's path, by a path with a directory (`scripts/decryptor`), a file name with an
   extension (`Base64Decode.ts`), a relative path (`./decryptor`, v4: install code runs in the
   package's directory), or a name joined to the package's own directory
   (`path.join(__dirname, "decryptor")`, `process.cwd()`). A runner whose first argument is a
   plain string naming another program (`spawnSync("/usr/bin/codesign", ["--verify",
   binary])`, `chmod`, `file`) hands the shipped program to that program as data, so it
   doesn't run it there, unless that program is a shell or a launcher that runs its arguments
   (`LAUNCHERS`: `sh`, `cmd`, `powershell`, `nohup`, `sudo`, `open`, ...); since v4 every
   command of a command line is read (`chmod +x x && ./x` runs `x`). Only a runner's first
   argument is tested this way (`command_words`, read from the call's text): a path handed
   to the child in
   its options (`env: {X: path.join(__dirname, "decryptor")}`) still counts.

Only new or changed code counts: on an update, a program whose bytes the previous release
shipped and that the previous release's code already ran or copied the same way gives nothing.
MEDIUM, weight 3.
"""

from __future__ import annotations

import re
from collections.abc import Collection, Iterable, Iterator, Mapping, Sequence
from typing import Any, Final

from kitsunox.core.models import Evidence, EvidenceKind, Finding, Severity
from kitsunox.core.rules import BaseRule
from kitsunox.ecosystems.npm.rules.load_time import bin_files
from kitsunox.lang.programs import PACKAGE_DIR
from kitsunox.stages.ast import CodeChange, PathProgramUse

MAX_SHOWN: Final = 3
# (use, program) pairs whose names match, compared per version (v3, fix loop F2). Past it the
# rule stops and counts the pair it stopped at, unchecked: a stall would hide the package.
MAX_PAIRS: Final = 100_000
_OS: Final = (
    r"(?:linux|darwin|macos|osx|win32|win64|windows|freebsd|openbsd|netbsd|sunos|android)"
    r"(?:musl|gnu|msvc)?"
)
_ARCH: Final = (
    r"(?:x64|x86[-_]64|amd64|arm64|aarch64|ia32|x86|i[36]86|armv?[67]l?|arm|ppc64(?:le)?"
    r"|s390x|riscv64|loong64|mips64(?:el)?)"
)
# A platform named in a package name or a path segment: an operating system, or an
# architecture, as a word of its own (`-linux-`, `x64`, `win32-x64-msvc`), or `prebuilds`.
PLATFORM: Final = re.compile(
    rf"(?:^|[^a-z0-9])(?:{_OS}|{_ARCH})(?![a-z0-9])|(?:^|/)prebuilds?/", re.IGNORECASE
)
# A program's own platform name: a Windows program (`.exe`) or a macOS application bundle.
PLATFORM_PROGRAM: Final = re.compile(r"\.exe$|\.app/", re.IGNORECASE)
# Native libraries: loaded by a program, never run as one.
LIBRARY: Final = re.compile(r"\.(?:node|so(?:\.\d+)*|dylib|dll|bare|wasm)$", re.IGNORECASE)
KIND_TEXT: Final = {"run": "runs", "copy": "copies or moves"}
# Programs that run the program they are given: shells and launchers.
LAUNCHERS: Final = frozenset(
    {
        "sh",
        "bash",
        "zsh",
        "dash",
        "ksh",
        "fish",
        "cmd",
        "powershell",
        "pwsh",
        "nohup",
        "setsid",
        "env",
        "sudo",
        "doas",
        "start",
        "open",
        "xdg-open",
        "wine",
        "wine64",
        "arch",
        "exec",
        "nice",
        "timeout",
        "script",
        "launchctl",
        "runas",
        "rundll32",
    }
)
# A runner call whose first argument is a plain string: `spawnSync("/usr/bin/codesign", ...)`.
_SEPARATOR: Final = re.compile(r"&&|\|\||[;&|\n]")
# The runner's own arguments: calls its callee is reached through are skipped (v4:
# `require("child_process").spawn(p)` named `child_process` as the program, so `p` read as
# that program's data).
_COMMAND: Final = re.compile(
    r"^(?:[^(]*\([^()]*\)\s*\??\.)*+[^(]*\(\s*([\"'])((?:[^\"'`$\\]|\\.){1,200})\1\s*[,)]"
)


def platform_package(manifest: Mapping[str, Any], name: str) -> bool:
    """Whether the version is built for some platforms (condition 2)."""
    return bool(manifest.get("os") or manifest.get("cpu")) or PLATFORM.search(name) is not None


def candidates(path: str, roles: Collection[str] | None = None) -> bool:
    """Whether a shipped program at `path` counts (condition 1). `roles`: what its header
    says it is (`CodeChange.program_roles`); since v4 (fix loop F4, R8-12) a library's name
    exempts it only when it is a library (`.node`, `.so`, `.dll`: a shared object without an
    interpreter, a dylib or bundle, a DLL), a Windows program's name (`.exe`) only when it is
    a PE and a macOS bundle's path only when it is a Mach-O. None: the bytes aren't known, so
    the names are believed (as before v4)."""
    if PLATFORM.search(path) is not None:
        return False
    if LIBRARY.search(path) is not None:
        return roles is not None and "library" not in roles
    if (claim := PLATFORM_PROGRAM.search(path)) is not None:
        needed = "windows" if claim.group().lower() == ".exe" else "macos"
        return roles is not None and needed not in roles
    return True


def names(strings: Sequence[str], program: str) -> str | None:
    """The string (or the joined strings) of a path argument that names `program` (condition
    3), or None."""
    suffixes = _suffixes(program)
    for text, token in _tokens(strings):
        if token in suffixes:
            return text
    return None


def _tokens(strings: Sequence[str]) -> Iterator[tuple[str, str]]:
    """The tokens of a path argument's strings that can name a program, lower-cased, with
    the string (or the joined strings) each is in, in `names`' order: a token with a
    directory, a file name with an extension, or any name when the strings join the
    package's own directory."""
    joined_package = PACKAGE_DIR in strings
    parts = [s for s in strings if s != PACKAGE_DIR]
    texts = [*parts, "/".join(p.strip("/\\") for p in parts if p.strip("/\\"))]
    for text in texts:
        for token in text.replace("\\", "/").split():
            token = token.strip("\"'`")
            # `./decryptor` is a path (v4, fix loop F4, R8-12): install code runs in the
            # package's directory, so a relative path names a file the package ships.
            relative = token.startswith("./")
            token = token.removeprefix("./").lstrip("/")
            if not token:
                continue
            base = token.rsplit("/", 1)[-1]
            if relative or "/" in token or "." in base.lstrip(".") or joined_package:
                yield text, token.lower()


def _suffixes(program: str) -> set[str]:
    """What a token may be to name `program`: its whole path, or the part after any `/`
    (lower-cased)."""
    lower = program.lower()
    return {lower, *(lower[i + 1 :] for i, c in enumerate(lower) if c == "/")}


class _Programs:
    """Programs indexed by what names them (`_suffixes`), so that a use is matched by its
    tokens' lookups, not against every program (fix loop F2, R8-14: 8,000 shipped programs
    and 4,096 uses took 153 s)."""

    def __init__(self, programs: Iterable[str]) -> None:
        self.named: dict[str, set[str]] = {}
        for program in programs:
            for suffix in _suffixes(program):
                self.named.setdefault(suffix, set()).add(program)

    def named_by(self, strings: Sequence[str]) -> set[str]:
        """The programs a path argument's strings name (`names` is not None)."""
        out: set[str] = set()
        for token in {token for _, token in _tokens(strings)}:
            out |= self.named.get(token, set())
        return out


def command_word(snippet: str) -> str | None:
    """The program a runner call names in a plain string as its first argument (its first
    word, without directory or `.exe`), or None: the call's text is `ProgramUse.snippet`."""
    words = command_words(snippet)
    return words[0] if words else None


def command_words(snippet: str) -> list[str]:
    """The program of each command in a runner call's plain-string first argument: a shell
    runs `chmod +x decryptor && ./decryptor` as two commands (v4, fix loop F4, R8-12)."""
    match = _COMMAND.match(snippet)
    if match is None:
        return []
    out = []
    for command in _SEPARATOR.split(match.group(2)):
        if words := command.split():
            word = words[0].replace("\\\\", "/").replace("\\", "/").rsplit("/", 1)[-1].lower()
            out.append(word.removesuffix(".exe"))
    return out


def hands_over(item: PathProgramUse, program: str) -> bool:
    """Whether a run call names another program than `program` that doesn't run its
    arguments (condition 3): then `program` is that program's data. Every command of a
    command line is read: one that starts `program` or a launcher runs it."""
    if item.use.kind != "run" or not (words := command_words(item.use.snippet)):
        return False
    base = program.rsplit("/", 1)[-1].lower().removesuffix(".exe")
    return all(word != base and word not in LAUNCHERS for word in words)


def reached_uses(change: CodeChange) -> Iterator[PathProgramUse]:
    """The calls of the files loading the package runs, its install code runs, and its `bin`
    names (each once, in that order; every kind, `code.disguised-process` reads them too)."""
    seen = set()
    bins = bin_files(change.snapshot.manifest)
    after = [item for item in change.after.program_uses if item.path in bins]
    for profile in (change.load, change.install):
        for item in profile.program_uses if profile is not None else ():
            # one line may hold several calls (minified code): the call's text is in the key
            if (key := _use(item)) not in seen:
                seen.add(key)
                yield item
    for item in after:
        if _use(item) not in seen:
            seen.add(_use(item))
            yield item


def _use(item: PathProgramUse) -> tuple[str, int, str, tuple[str, ...], str]:
    return (item.path, item.use.line, item.use.kind, item.use.strings, item.use.snippet)


def _key(item: PathProgramUse, program: str) -> tuple[str, str, str]:
    return item.use.kind, program, " ".join(sorted(item.use.strings))


class ShippedExeRun(BaseRule):
    """Code the package runs starts or copies a native program the package ships, in a package
    not built for some platforms (module docstring). MEDIUM, weight 3.

    v2 (step 4 review fixes): an object file or a core dump is no program
    (`util.formats.program_format`), so copying a `.o` doesn't count. v3 (fix loop F2,
    R8-14): uses are matched to programs through an index of the names that name each
    (`_Programs`), not by testing every pair, and at most `MAX_PAIRS` matching pairs are
    compared; past them the pair the rule stopped at counts as found. v4 (fix loop F4,
    R8-12): a relative path (`./decryptor`) and `process.cwd()` name the package's files, a
    runner reached through an alias or a subscript counts (`lang.programs`), each command of a
    shell command line is read for the program it starts (`chmod +x x && ./x` runs `x`), and
    a library's or Windows program's name exempts a program only when its header agrees
    (`candidates`). v5 (fix loop F6, K-6): a fat Mach-O whose slices are all static libraries
    or object files is no program (`util.formats.program_format`), so copying a fat `.a`
    doesn't count. v6 (review round 1 of the fix loop): an ELF whose program headers a partial
    read's 512-byte head cuts off is a library when no `PT_INTERP` comes before its first
    `PT_LOAD` (`util.formats._elf_interpreter`; the specification's order), so a partially
    read package's `addon.node` is exempt by its name again; a fat Mach-O's first slice
    (at 4 KiB or later) is still past the head (known limit). v7 (review round 2 of the fix
    loop): that order is believed only with a shared library's zero entry point, as Linux
    reads every header (a crafted `addon.node` with a late `PT_INTERP` was a library), and a
    shared object with an entry point and no interpreter (a static PIE) is a program."""

    id = "code.shipped-exe-run"
    version = 7
    severity = Severity.MEDIUM
    weight = 3.0
    title = "Runs or copies a native program it ships"

    def evaluate_code(self, change: CodeChange) -> Sequence[Finding]:
        manifest, name = change.snapshot.manifest, change.snapshot.ref.name
        if not change.programs or platform_package(manifest, name):
            return ()
        roles = change.program_roles
        programs = sorted(
            p
            for p in change.programs
            if candidates(p, roles.get(p, frozenset()) if roles else None)
        )
        if not programs:
            return ()
        before = change.programs_before or {}
        known: set[tuple[str, str, str]] = set()
        base = _Programs(before)
        pairs = 0
        for item in change.before.program_uses if change.before is not None else ():
            if item.use.kind not in KIND_TEXT:
                continue  # extractor v32's `fork` and `stream`: not read by this rule
            if pairs > MAX_PAIRS:
                break  # fewer known pairs: more count as new
            for program in base.named_by(item.use.strings):
                pairs += 1
                known.add(_key(item, program))
        index = _Programs(programs)
        found: list[tuple[str, PathProgramUse]] = []
        pairs, over = 0, False
        for item in reached_uses(change):
            if item.use.kind not in KIND_TEXT:
                continue
            for program in sorted(index.named_by(item.use.strings)):
                pairs += 1
                if pairs > MAX_PAIRS:
                    found.append((program, item))  # counted, unchecked: the rule stops here
                    over = True
                    break
                if hands_over(item, program):
                    continue
                unchanged = before.get(program) == change.programs[program]
                if unchanged and _key(item, program) in known:
                    continue
                found.append((program, item))
            if over:
                break
        if not found:
            return ()
        shown = list({(p, i.path, i.use.line): (p, i) for p, i in found}.values())[:MAX_SHOWN]
        programs_found = sorted({p for p, _ in found})
        verbs = " and ".join(sorted({KIND_TEXT[i.use.kind] for _, i in found}))
        listed = ", ".join(f"`{p}`" for p in programs_found)
        plural = "s" if len(programs_found) > 1 else ""
        return (
            self.finding(
                "Code that runs when this version is loaded or installed, or its command is "
                "typed, "
                f"{verbs} the native program{plural} {listed} it ships. The package is not "
                "built for some platforms (no `os` or `cpu` field, no "
                "platform in its name or the program's path), and no rule reads a compiled "
                "program: what it does is unknown."
                + (
                    f" Its code names its programs more than {MAX_PAIRS:,} times; the rule "
                    "stopped there and counted the last one unchecked."
                    if over
                    else ""
                ),
                *(
                    Evidence(
                        kind=EvidenceKind.FILE_SPAN,
                        path=item.path,
                        line_start=item.use.line,
                        line_end=item.use.line,
                        snippet=f"[{item.use.kind} {program}"
                        f"{', at load' if item.use.at_load else ''}] {item.use.snippet}",
                    )
                    for program, item in shown
                ),
            ),
        )


RULES: Final = (ShippedExeRun(),)
