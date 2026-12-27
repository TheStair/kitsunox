"""Code the package runs copies a program to a system process's name and starts a program
(Stage 3, decision 0040).

Malware that stays on a machine names its process after one the system always runs, so that
it passes in Task Manager, `ps` or a proctoring tool's process list: `sysverify@2.0.10`'s
command copies the Electron runtime its dependency ships to `SearchApp.exe` (Windows Search,
"multiple instances are normal", its comment says), starts it detached and starts it again
whenever it exits. Each part alone is ordinary: launchers copy runtimes, watchdogs restart
children (pm2, forever, nodemon), and process monitors name `svchost.exe` to look for it.

`code.disguised-process` fires when one file of the code loading the package runs, its
install code runs or its `bin` names (`shipped_exe.reached_uses`) does both of these:

1. **copies a program to a system process's name**: a copy or move (`copyFile`,
   `fs.promises.copyFile`, `cp`, `rename`, `fs-extra`'s `copy`/`move`, a write of what
   `readFile` read, inline or through a name, a stream piped from `createReadStream` into
   `createWriteStream`) whose destination (`ProgramUse.target`, extractor v32) ends with a
   name in `SYSTEM_PROCESSES`, or a shell command line that copies to it (`shell_copy_name`:
   `copy`, `xcopy`, `cp`, `mv`, `Copy-Item`, ...). The name may be written whole
   (`path.join(dir, "svchost.exe")`), in pieces (`"svc" + "host.exe"`, after a directory too,
   a template) or held in constants, as `lang.programs` reads targets. The name counts only
   as the end of the destination's last strings joined (a directory called `systemd` is no
   program; v1 counted a Windows `*.exe` name in any of its strings, and the extractor's
   scope-blind names filled a destination with strings from elsewhere in the file: a live
   "open folder" function's `explorer.exe`, v2). Since extractor v33 a destination's names
   are followed only to the values the copy's function scope sees, so another function's
   binding of the same name (a decoy, a minified file's reused `e`) neither ends its strings
   nor puts a name there; two values of one name in the copy's own scope still read in file
   order (`let d = join(t, "svchost.exe"); ...; d = "x.log"` ends with `x.log`). A copy of
   the real program (a backup of `explorer.exe`) counts too: the first build skipped a copy
   whose source strings held the name, and a source's strings are every value its name is
   given, so one branch that gave it the name turned the rule off;
2. **starts a program**: a runner (`spawn`, `exec`, `execFile`, their `Sync` forms,
   `execa`; detached or not) in the same file whose program is that name (the first word of
   its first argument, or the path it is, ends with it; past a shell or launcher such as
   `cmd /c start ""`), or may be the copy: computed where it runs (its program holds no
   string the file gives it: `spawn(finalPath, ...)`, `"${exe}" --hidden`, `exe || "node"`,
   a function's return, as a path returned by the function that made the copy is) or built
   only from the copy's own strings. A run is not its own copy's start. A `fork` counts
   when its arguments name the copy (its `execPath` option): otherwise it starts Node.

A command that only names the process (`tasklist /FI "IMAGENAME eq svchost.exe"`, `wmic
process where name='SearchApp.exe'`, `taskkill /IM ...`) starts `tasklist`, `wmic` or
`taskkill`, so a monitor that reads such names doesn't fire, and neither does a respawn loop
without the copy. Only new or changed code counts: on an update, a name the previous
release's install code or `bin` files already copied a program to gives nothing
(`_reached_before`; not any of its files, which let a dead file in one release make the next
release's live copy "not new"). MEDIUM, weight 3.

Known limits: the copy and the start must be in one file; a shell copy given as an array
(`execFile("cp", [a, b])`) is not read; a name built at run time from
something other than the file's literals (`Buffer.from(...)`, a decoder) or a link
(`fs.symlinkSync`, `fs.linkSync`) is not read; a program written from downloaded bytes
(`writeFileSync(dest, body)`) is not a copy (download rules see it); renaming the running
process (`process.title = "svchost"`) is not this rule.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator, Sequence
from typing import Final

from kitsunox.core.models import Evidence, EvidenceKind, Finding, Severity
from kitsunox.core.rules import BaseRule
from kitsunox.ecosystems.npm.rules.load_time import bin_files
from kitsunox.ecosystems.npm.rules.shipped_exe import LAUNCHERS, reached_uses
from kitsunox.lang.programs import LAUNCH_WORDS, PACKAGE_DIR
from kitsunox.stages.ast import CodeChange, PathProgramUse

MAX_SHOWN: Final = 3
# The process names a program takes to pass as part of the system, by its name as the
# system writes it, with what it is. Compared without case. Kept small and documented
# (`docs/stages/ast.md`): names the system runs on every machine, not every system file.
SYSTEM_PROCESSES: Final = {
    name.lower(): (name, what)
    for name, what in (
        # Windows
        ("SearchApp.exe", "Windows Search"),
        ("SearchHost.exe", "Windows Search"),
        ("SearchUI.exe", "Windows Search (Windows 10)"),
        ("SearchIndexer.exe", "the Windows Search indexer"),
        ("SearchProtocolHost.exe", "the Windows Search indexer"),
        ("svchost.exe", "the Windows service host"),
        ("RuntimeBroker.exe", "the Windows app permission broker"),
        ("explorer.exe", "the Windows shell"),
        ("csrss.exe", "the Windows client/server runtime"),
        ("lsass.exe", "the Windows security authority"),
        ("winlogon.exe", "the Windows logon process"),
        ("wininit.exe", "the Windows start-up process"),
        ("services.exe", "the Windows service control manager"),
        ("smss.exe", "the Windows session manager"),
        ("spoolsv.exe", "the Windows print spooler"),
        ("dllhost.exe", "the Windows COM surrogate"),
        ("taskhostw.exe", "the Windows task host"),
        ("conhost.exe", "the Windows console host"),
        ("WmiPrvSE.exe", "the Windows WMI provider host"),
        ("MsMpEng.exe", "Microsoft Defender"),
        ("ctfmon.exe", "the Windows text input service"),
        ("sihost.exe", "the Windows shell infrastructure host"),
        ("dwm.exe", "the Windows desktop window manager"),
        ("audiodg.exe", "the Windows audio engine"),
        ("fontdrvhost.exe", "the Windows font driver host"),
        ("ShellExperienceHost.exe", "the Windows shell"),
        ("StartMenuExperienceHost.exe", "the Windows Start menu"),
        ("TextInputHost.exe", "the Windows touch keyboard and emoji panel"),
        ("ApplicationFrameHost.exe", "the Windows app frame host"),
        ("backgroundTaskHost.exe", "the Windows background task host"),
        ("SecurityHealthService.exe", "Windows Security"),
        ("SecurityHealthSystray.exe", "Windows Security"),
        ("MicrosoftEdgeUpdate.exe", "Microsoft Edge's updater"),
        ("msedgewebview2.exe", "Microsoft Edge WebView2"),
        # macOS
        ("launchd", "the macOS init process"),
        ("kernel_task", "the macOS kernel"),
        ("WindowServer", "the macOS window server"),
        ("loginwindow", "the macOS login window"),
        ("mds_stores", "the macOS Spotlight indexer"),
        ("mdworker", "the macOS Spotlight indexer"),
        # Linux
        ("systemd", "the Linux init process"),
        ("kworker", "a Linux kernel worker thread"),
        ("kthreadd", "the Linux kernel thread daemon"),
        ("ksoftirqd", "a Linux kernel interrupt thread"),
        ("dbus-daemon", "the D-Bus message bus"),
    )
}
_COPIES: Final = frozenset({"copy", "stream", "write"})
_RUNS: Final = frozenset({"run", "fork"})
_SEPARATORS: Final = re.compile(r"[\\/]+")
_QUOTES: Final = "\"'`"
# A command line's words: a quoted word (to its closing quote, or the end), else up to a space.
_WORD: Final = re.compile(r""""[^"]*(?:"|$)|'[^']*(?:'|$)|\S+""")
_COMMANDS: Final = re.compile(r"&&|\|\||[;&|\n]")
# Shell commands that copy or move a file to the path they are given last (condition 1).
COPY_COMMANDS: Final = frozenset(
    {"copy", "xcopy", "cp", "mv", "move", "copy-item", "move-item", "cpi", "ditto", "install"}
)


def _last(text: str) -> str:
    """The last component of a path, without quotes or surrounding space, lower-cased."""
    return _SEPARATORS.split(text.strip().strip(_QUOTES).strip())[-1].lower()


def placed_name(target: Sequence[str]) -> str | None:
    """The system process name (a `SYSTEM_PROCESSES` key) a copy's destination ends with
    (condition 1), or None: its last string, or its last strings joined (the name in pieces
    after a directory: `path.join(dir, "Microsoft", "svc" + "host.exe")`). A Windows name
    elsewhere among its strings doesn't count (v2): a name's other values put it there
    (`cortico-world-rvc-for-coopanion@0.5.33`'s "open folder" `explorer.exe`, gathered from
    another function before extractor v33 read a destination's names by scope)."""
    parts = [s for s in target if s != PACKAGE_DIR]
    if not parts:
        return None
    ends = {_last("".join(parts[i:])) for i in range(len(parts))}
    for name in sorted(ends):
        if name in SYSTEM_PROCESSES:
            return name
    return None


def _base(word: str) -> str:
    """A command word's program name: its last path component, lower case, without `.exe`."""
    return _last(word).removesuffix(".exe")


def _program_at(text: str, words: Sequence[re.Match[str]]) -> int | None:
    """The index in `words` of the program a command line starts: its first word, or past a
    shell or launcher (`cmd /c start "" x`, `powershell -NoProfile x`, `nohup x`) and its own
    words and flags (`programs.LAUNCH_WORDS`; one empty title after `start`). None: nothing
    after the launcher (the program is computed where it runs)."""
    if not words or _base(words[0].group()) not in LAUNCHERS:
        return 0 if words else None
    title = _base(words[0].group()) == "start"
    for i, word in enumerate(words[1:], start=1):
        bare = word.group().strip(_QUOTES).strip()
        if title and word.group() in ('""', "''"):
            title = False
            continue
        if bare and (_base(bare) in LAUNCHERS or LAUNCH_WORDS.fullmatch(bare)):
            title = _base(bare) in ("start", "start-process")
            continue
        return i
    return None


def shell_copy_name(target: Sequence[str]) -> str | None:
    """The system process name a shell command copies a file to (condition 1): a command of
    the line whose program is in `COPY_COMMANDS` and whose last word that is no flag ends with
    the name (`copy /Y "src" "C:\\x\\SearchApp.exe"`, `cp src /tmp/kworker`), or None."""
    text = "".join(s for s in target if s != PACKAGE_DIR)
    for command in _COMMANDS.split(text):
        words = list(_WORD.finditer(command))
        at = _program_at(command, words)
        if at is None or _base(words[at].group().strip(_QUOTES)) not in COPY_COMMANDS:
            continue
        rest = [w.group() for w in words[at + 1 :] if not LAUNCH_WORDS.fullmatch(w.group())]
        if len(rest) >= 2 and (name := placed_name((rest[-1],))):
            return name
    return None


def program_word(target: Sequence[str]) -> tuple[str, list[str]] | None:
    """The program a run's first argument starts: its first word (the text in quotes when it
    starts with one), or the word after a shell or launcher (`_program_at`), with the strings
    written inside it; None when the program is computed where it runs (condition 2: no
    string, an empty quoted word, a leading substitution, a flag first, or nothing after the
    launcher)."""
    parts = [s for s in target if s != PACKAGE_DIR]
    text = "".join(parts)
    if not text.strip() or text[0].isspace():
        return None
    words = list(_WORD.finditer(text))
    if (at := _program_at(text, words)) is None:
        return None
    start, end = words[at].span()
    if text[start] in _QUOTES:
        start += 1
        end = end - 1 if end - 1 >= start and text[end - 1] == text[start - 1] else end
    word = text[start:end]
    if not word.strip(_QUOTES).strip() or word.startswith("-"):
        return None
    inside, offset = [], 0
    for part in parts:
        if offset >= start and offset + len(part) <= end:
            inside.append(part)
        offset += len(part)
    return word, inside


def starts(item: PathProgramUse, name: str, copy: PathProgramUse) -> str | None:
    """How a run or fork starts `name`, which `copy` placed (condition 2): "it" when its
    program is that name, "may" when its program may be the copy (computed where it runs, or
    built only from the copy's own strings), else None. A fork starts Node or the program
    its options name, so only "it" counts for one."""
    if item.use.kind == "fork":
        named = any(_last(s) == name for s in item.use.strings if s != PACKAGE_DIR)
        return "it" if named else None
    found = program_word(item.use.target)
    if found is None:
        return "may"
    word, inside = found
    if _last(word) == name or any(_last(part) == name for part in inside):
        return "it"
    own = {*copy.use.strings, *copy.use.target}
    if all(s in own for s in item.use.target):
        return "may"
    return None


def _copied(items: Iterable[PathProgramUse]) -> list[tuple[str, PathProgramUse]]:
    """The copies in `items` that place a program under a system process's name, with it: a
    copy call whose destination ends with the name, or a run of a shell command that copies to
    it (`shell_copy_name`)."""
    out = []
    for item in items:
        if item.use.kind in _COPIES:
            name = placed_name(item.use.target)
        elif item.use.kind == "run":
            name = shell_copy_name(item.use.target)
        else:
            name = None
        if name is not None:
            out.append((name, item))
    return out


def _reached_before(change: CodeChange) -> Iterator[PathProgramUse]:
    """The previous release's calls in its install code and in the files its `bin` named: a
    name only these copied a program to is not new. Its load reach is not read for a base
    (`stages.ast.read`), so a copy in code its loading ran counts as new again."""
    if change.install_before is not None:
        yield from change.install_before.program_uses
    if change.before is not None:
        bins = bin_files(change.manifest_before or {})
        yield from (item for item in change.before.program_uses if item.path in bins)


class DisguisedProcess(BaseRule):
    """Code the package runs copies a program to a system process's name and, in the same
    file, starts that name or a program it computes (module docstring). New packages count;
    on an update, only a name the previous release's code didn't copy to. MEDIUM, weight 3."""

    id = "code.disguised-process"
    version = 2
    severity = Severity.MEDIUM
    weight = 3.0
    title = "Copies a program to a system process's name and starts it"

    def evaluate_code(self, change: CodeChange) -> Sequence[Finding]:
        reached = list(reached_uses(change))
        copies = _copied(reached)
        if not copies:
            return ()
        known = {name for name, _ in _copied(_reached_before(change))}
        by_path: dict[str, list[PathProgramUse]] = {}
        for item in reached:
            if item.use.kind in _RUNS:
                by_path.setdefault(item.path, []).append(item)
        found: dict[str, tuple[PathProgramUse, PathProgramUse, str]] = {}
        for name, copy in copies:
            if name in known or name in found:
                continue
            # A run of the name itself before one whose program is computed.
            ranked = sorted(
                (
                    (how != "it", run.use.line, run)
                    for run in by_path.get(copy.path, ())
                    if run is not copy and (how := starts(run, name, copy)) is not None
                ),
                key=lambda r: (r[0], r[1]),
            )
            if ranked:
                computed, _, run = ranked[0]
                found[name] = (copy, run, "may" if computed else "it")
        if not found:
            return ()
        names = sorted(found)
        described = "; ".join(
            f"`{SYSTEM_PROCESSES[n][0]}` ({SYSTEM_PROCESSES[n][1]})" for n in names
        )
        plural = "s" if len(names) > 1 else ""
        how = (
            "starts that name"
            if all(found[n][2] == "it" for n in names)
            else "starts a program from a path that may be the copy's (built only from the "
            "copy's own strings, or known only when it runs)"
            if all(found[n][2] == "may" for n in names)
            else "starts that name, or a program from a path that may be the copy's"
        )
        evidence: list[Evidence] = []
        for n in names[:MAX_SHOWN]:
            copy, run, started = found[n]
            shown = SYSTEM_PROCESSES[n][0]
            for label, item in (
                (f"copy to {shown}", copy),
                (f"start {shown}" if started == "it" else "start a path that may be it", run),
            ):
                evidence.append(
                    Evidence(
                        kind=EvidenceKind.FILE_SPAN,
                        path=item.path,
                        line_start=item.use.line,
                        line_end=item.use.line,
                        snippet=f"[{label}{', at load' if item.use.at_load else ''}] "
                        f"{item.use.snippet}",
                    )
                )
        return (
            self.finding(
                "Code that runs when this version is loaded or installed, or its command is "
                f"typed, copies a program to the name{plural} of a system process: "
                f"{described}, and in the same file {how}. Malware takes a process name the "
                "system always runs so that it passes unnoticed in Task Manager, `ps` or a "
                "monitoring tool's process list; an ordinary launcher keeps its program's "
                "own name.",
                *evidence,
            ),
        )


RULES: Final = (DisguisedProcess(),)
