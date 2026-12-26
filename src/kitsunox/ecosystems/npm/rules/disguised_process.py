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
   `readFile` read, a stream piped from `createReadStream` into `createWriteStream`) whose
   destination (`ProgramUse.target`, extractor v32) ends with a name in `SYSTEM_PROCESSES`.
   The name may be written whole (`path.join(dir, "svchost.exe")`), in pieces
   (`"svc" + "host.exe"`, a template) or held in a constant, as `lang.programs` reads paths.
   A Windows name (`*.exe`) counts in any of the destination's strings, an extension-less
   one (`systemd`, `launchd`) only as its last string or the end of the strings joined (a
   directory called `systemd` is no program). A copy whose source already has that name
   (a backup of the real `explorer.exe`) does not count;
2. **starts a program**: a runner (`spawn`, `exec`, `execFile`, their `Sync` forms,
   `execa`; detached or not) in the same file whose program is that name (the first word of
   its first argument, or the path it is, ends with it), or may be the copy: computed where
   it runs (its first argument holds no string the file gives it: `spawn(finalPath, ...)`,
   `"${exe}" --hidden`, as a path returned by the function that made the copy is) or built
   only from the copy's own strings. A `fork` counts when its arguments name the copy (its
   `execPath` option): otherwise it starts Node.

A command that only names the process (`tasklist /FI "IMAGENAME eq svchost.exe"`, `wmic
process where name='SearchApp.exe'`, `taskkill /IM ...`) starts `tasklist`, `wmic` or
`taskkill`, so a monitor that reads such names doesn't fire, and neither does a respawn loop
without the copy. Only new or changed code counts: on an update, a name the previous
release's code already copied a program to (in any file) gives nothing. MEDIUM, weight 3.

Known limits: the copy and the start must be in one file; a name built at run time from
something other than the file's literals (`Buffer.from(...)`, a decoder) or a link
(`fs.symlinkSync`, `fs.linkSync`) is not read; a program written from downloaded bytes
(`writeFileSync(dest, body)`) is not a copy (download rules see it); renaming the running
process (`process.title = "svchost"`) is not this rule.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from typing import Final

from kitsunox.core.models import Evidence, EvidenceKind, Finding, Severity
from kitsunox.core.rules import BaseRule
from kitsunox.ecosystems.npm.rules.shipped_exe import reached_uses
from kitsunox.lang.programs import PACKAGE_DIR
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
_COPIES: Final = frozenset({"copy", "stream"})
_RUNS: Final = frozenset({"run", "fork"})
_SEPARATORS: Final = re.compile(r"[\\/]+")
_SPACE: Final = re.compile(r"\s")
_QUOTES: Final = "\"'`"


def _last(text: str) -> str:
    """The last component of a path, without quotes or surrounding space, lower-cased."""
    return _SEPARATORS.split(text.strip().strip(_QUOTES).strip())[-1].lower()


def placed_name(target: Sequence[str]) -> str | None:
    """The system process name (a `SYSTEM_PROCESSES` key) a copy's destination ends with
    (condition 1), or None."""
    parts = [s for s in target if s != PACKAGE_DIR]
    if not parts:
        return None
    ends = {_last(parts[-1]), _last("".join(parts))}
    for name in sorted(ends):
        if name in SYSTEM_PROCESSES:
            return name
    for part in parts:  # a Windows program's name anywhere in the destination's strings
        if (name := _last(part)).endswith(".exe") and name in SYSTEM_PROCESSES:
            return name
    return None


def program_word(target: Sequence[str]) -> tuple[str, list[str]] | None:
    """The program a run's first argument starts: its first word (the text in quotes when it
    starts with one), with the strings written inside it; None when the program is computed
    where it runs (condition 2: no string, an empty quoted word, a leading substitution or a
    flag first)."""
    parts = [s for s in target if s != PACKAGE_DIR]
    text = "".join(parts)
    if not text.strip() or text[0].isspace():
        return None
    if text[0] in _QUOTES:
        start, close = 1, text.find(text[0], 1)
        end = len(text) if close < 0 else close
    else:
        start = 0
        space = _SPACE.search(text)
        end = len(text) if space is None else space.start()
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


def _copied(items: Sequence[PathProgramUse]) -> list[tuple[str, PathProgramUse]]:
    """The copies in `items` that place a program under a system process's name, with it."""
    out = []
    for item in items:
        if item.use.kind not in _COPIES or (name := placed_name(item.use.target)) is None:
            continue
        if any(_last(s) == name for s in item.use.strings if s != PACKAGE_DIR):
            continue  # the source has the name already: the real program, copied
        out.append((name, item))
    return out


class DisguisedProcess(BaseRule):
    """Code the package runs copies a program to a system process's name and, in the same
    file, starts that name or a program it computes (module docstring). New packages count;
    on an update, only a name the previous release's code didn't copy to. MEDIUM, weight 3."""

    id = "code.disguised-process"
    version = 1
    severity = Severity.MEDIUM
    weight = 3.0
    title = "Copies a program to a system process's name and starts it"

    def evaluate_code(self, change: CodeChange) -> Sequence[Finding]:
        reached = list(reached_uses(change))
        copies = _copied(reached)
        if not copies:
            return ()
        before = change.before.program_uses if change.before is not None else ()
        known = {name for name, _ in _copied(before)}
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
                    if (how := starts(run, name, copy)) is not None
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
