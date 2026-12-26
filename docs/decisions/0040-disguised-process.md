# 0040: A program copied to a system process's name and started

**Date:** 2026-12-26
**Status:** Accepted (the owner chose to build it, 2026-12-25; candidate B of the devlog entry
"The loop's two measured regressions, and what sysverify would need"; candidate A is decision
0039).
**Code:** `ecosystems/npm/rules/disguised_process.py` (`code.disguised-process` v1, a Stage 3
rule registered in `stages/code.py`'s `CODE_RULES`); extractor v32 in `lang/programs.py` and
`lang/javascript.py` (`ProgramUse.target`, the `fork` and `stream` kinds); tests in
`tests/ecosystems/npm/test_disguised_process.py` and `tests/lang/test_program_targets.py`.

## Context

`sysverify@2.0.10` (DataDog, OSV-labelled, B follow-on, tuning half) scored 3 in step 4, LOW
only. Its `bin` (`bin/kalamasha-tool.js`) detaches itself (`spawn(process.execPath,
[__filename, "--background"], { detached: true })`), copies the `electron` dependency's
`electron.exe` to `SearchApp.exe` beside it ("looks like Windows Search: multiple instances are
normal", its comment says), starts the copy detached with the app's `main.js`, and from the
child's `exit` handler starts it again after 2, 5 or 15 s, until a kill file appears under
`%LOCALAPPDATA%\Microsoft\Windows\Diagnostics`. `main.js` hides its window from screen
capture, hooks the keyboard and sends screenshots to a model API: a proctoring evasion tool
that hides under a system process's name.

Each part is ordinary on its own. Launchers copy runtimes (an Electron app renames
`electron.exe` to its product's name), watchdogs restart a child from its exit handler (pm2,
forever, nodemon), process monitors write `svchost.exe` to look for it (`tasklist /FI
"IMAGENAME eq svchost.exe"`), and sysverify itself checks `wmic process where
name='SearchApp.exe'`. What an ordinary package doesn't do is put a program under a name the
operating system's own process has, then run it.

The Stage 3 extractor already lists runner and copy calls with the strings their paths may be
made of (`lang/programs.py`, extractor v18, for `code.shipped-exe-run`), but only a copy's
source, and only a call whose path holds a string.

## Options

1. **A Stage 2 text rule** (a system process name near `copyFile` and `spawn`). Cheap, but it
   can't tell a copy's destination from a monitor's command line, reads no constant or
   concatenation, and would need a regex per name over every file.
2. **The respawn loop as the signal** (a runner called again from its child's `exit`/`close`
   handler). That is what pm2, forever and nodemon are: the owner ruled that a respawn loop
   alone must not fire.
3. **A Stage 3 rule over the extractor's program uses, extended minimally (chosen).** The
   copy's destination and the run's program are read by the same machinery as every other
   path (literals, templates, constants and names two deep, aliases and subscripts of the
   callee), so the cheap evasions read through, and a monitor's command line is told from a
   program by its first word.

## Decision

**Extractor v32** (`EXTRACTOR_VERSION` 31 -> 32; the cache is rebuilt once):

- `ProgramUse.target`: a copy's destination strings (second argument of a copy or move, first
  of a write of what `readFile` read), a run's first argument's strings.
- `fork` (`child_process.fork`) and `stream` (`createReadStream(a).pipe(createWriteStream(b))`
  and `pipeline(...)`, read only in a file whose word index holds both words, `lang.words`) are
  listed with kinds of their own, so that `code.shipped-exe-run` (which skips them) sees what it
  saw.
- A copy is listed when its destination holds a string (`copyFileSync(process.execPath,
  dest)`), and in a file with one, a run whose arguments hold none (`spawn(exe)`). The uses v31
  listed come first under the 64-use cap. No whole-file regex is added: the names are compared
  with the extracted strings, in the rule.

**`code.disguised-process` v1, MEDIUM, weight 3**, one finding per version, when one file of
the code loading the package runs, its install code runs or its `bin` names (the scope of
`code.shipped-exe-run`):

1. copies a program to a name in `SYSTEM_PROCESSES`, a small documented table (26 Windows
   processes such as `SearchApp.exe`, `svchost.exe`, `RuntimeBroker.exe`, `explorer.exe`,
   `lsass.exe`, `MsMpEng.exe`; 6 macOS such as `launchd`, `kernel_task`, `WindowServer`; 5
   Linux such as `systemd`, `kworker`), compared without case: the destination's last string,
   or its strings joined, ends with the name; a Windows `.exe` name also anywhere among them.
   Not when the source already has that name (a backup of the real program);
2. and starts it: a runner whose program (the first word of its first argument, the quoted
   text when it starts with a quote) ends with the name; or a runner whose first argument holds
   no string (computed where it runs: sysverify's `spawn(finalPath, ...)`, where `finalPath` is
   what the copying function returned) or only the copy's own strings; or a `fork` whose
   arguments name the copy (its `execPath`).

A monitor's command (`tasklist ...`, `taskkill /IM ...`, `wmic ... name='...'`) starts
`tasklist`, `taskkill` or `wmic`, so it never counts as starting the name. Detached or not
doesn't matter, and a respawn is a start, so the rule needs no exit-handler reading. The
explanation names the process and what it is ("`SearchApp.exe` (Windows Search)") and how it
is started; the evidence is the copy's and the start's lines.

**New or changed only**, as `code.agent-config-write` does it: on an update, a name the
previous release's code copied a program to (in any of its files) gives nothing. The rule
is not lowered by name or purpose: a package that puts a program under a system process's
name is what a reviewer should see.

## Consequences

- `sysverify@2.0.10` through the evaluation's sample reader (offline) and Stages 1-3
  (`analyse_sample`): `code.disguised-process` MEDIUM 3, copy at `bin/kalamasha-tool.js`
  line 96 (`fs.copyFileSync(src, stealthExe)`), start at line 113 (`spawn(finalPath,
  [mainPath], { ..., detached: true })`); with rule A (decision 0039) the score is 9.
- Benign cost, live: the 1/8 slice of step 4's replay copy that decision 0039 used (17,574
  tarballs, each as a new package): 205 have a JavaScript file that ends a string literal with a
  table name and names a copy call; each such file tested on its own as if it ran, then any
  hit through the rule: **0 fires**. Then the rest of the copy in its order until stopped
  (61,474 of 123,283 tarballs, 75 minutes beside the collector's ticks; one package's 4 MB
  bundles took 25 s each to parse uncached): 573 gated, **0 fires**. So 0 in 79,048 tarballs
  (56% of the copy's 140,857; at most 3.8 in 100,000 at 95%), well under the brief's 1 a day
  for a new MEDIUM.
- Extractor output on 1,017 files of 40 packages: every field but `program_uses` identical,
  every v31 use identical, 9 uses added; CPU 33.17 s (v31) and 33.10 s (v32).
- Not measured: the DataDog benign samples and tuning half at rule level, and an offline
  replay (the collector's ticks ran with a cold Stage 3 cache during the work, and the brief
  forbids DataDog runs beside a tick).
- Known limits: the copy and the start must be in one file; a name decoded at run time
  (`Buffer.from`, a decoder) is not read; links (`fs.symlinkSync`, `fs.linkSync`) and a
  program written from downloaded bytes are not copies; renaming the running process
  (`process.title = "svchost"`) is not this shape; a start whose program is a function's return
  built from other literals (`spawn(resolve("tool"))`) is not linked to the copy; a directory
  copied into one called `systemd` beside a computed start would fire.
- `code.shipped-exe-run` is unchanged (v7): it skips the new kinds, and the uses it read are
  the same (`test_v32_kinds_are_not_read`, the 1,017-file comparison).
