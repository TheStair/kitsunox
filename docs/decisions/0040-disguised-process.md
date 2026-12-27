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

## Addendum: review fixes (2026-12-26, before the rule and extractor v32 shipped)

A review of `5930bd3` found ten problems (scripts in the session's scratch); all were
reproduced. The rule keeps v1 and the extractor v32: neither was deployed (the collector runs
`c2f1e19`, extractor v31), and no persistent cache holds v32 rows.

- **v32 spent v31's budget.** `_stream_path` walked the first argument of every `.pipe(` and
  what its names held, with no memo, on the budget v31's walks used: a 99 KiB file of 40
  `function fN(e,t){return e.pipe(t)}` beside a 50,000-element `t` was unread and lost v31's
  run (a new `code.unanalysed` MEDIUM and a lost `code.shipped-exe-run` input). Now v31's
  walks and v32's each have a `Work` (`program_uses(root, language, work, extra)`; the
  extractor reports either spent as unread, and a spent `extra` still lists v31's uses with
  no target), and a stream's names are walked once per value and hop count. The 1,017-file
  comparison: every v31 use identical.
- **The name two names deep was the limit** (`stealthExe` -> `STEALTH_NAME` is sysverify's
  own): targets now follow names two deep and then constants (a name given one value) to 6.
  Following every name 6 deep gathered what a minified file's reused one-letter names hold
  (the 1,017 files got 77 added uses instead of 15), so only constants go deeper.
- **A name in pieces after a directory** (`path.join(APPDATA, "Microsoft", "svc" +
  "host.exe")`) joined the directory into the name: every suffix of the destination's strings
  is joined now.
- **Two copy shapes weren't copies:** a write of what a name holds that `readFile` gave (now
  kind `write`, which `code.shipped-exe-run` doesn't read, so it sees what it saw) and a shell
  command that copies (`copy`, `xcopy`, `cp`, `mv`, `move`, `Copy-Item`, `Move-Item`, `ditto`,
  `install`; the destination is the command's last word). The array form (`execFile("cp",
  [a, b])`) is a known limit.
- **The backup exemption was a bag of strings**: a branch that gave the source the name
  (`src = path.join(dir, STEALTH_NAME)`) turned the rule off. *Options:* a narrower exemption
  (a source in a system directory, or a single literal: a branch defeats both) or **none
  (chosen)**: a backup of the real `explorer.exe` beside a computed start now fires, which
  nothing in 79,048 live tarballs does.
- **Ordinary starts weren't linked:** `cmd /c start "" path` (the program was `cmd`), `exe
  || "node"` (a string not of the copy's) and a copying function given an extra literal.
  A run's target is now the program it starts (past a shell given an array, `a` of `a || b`,
  no strings for what a function of the file or `require` returns), and the rule reads a
  command line's program past a shell or launcher and its flags. A run is never its own
  copy's start.
- **Names:** `SearchUI.exe` (Windows 10's Windows Search), `MicrosoftEdgeUpdate.exe`,
  `msedgewebview2.exe`, `TextInputHost.exe`, `ApplicationFrameHost.exe`,
  `backgroundTaskHost.exe`, `SecurityHealthService.exe` and `SecurityHealthSystray.exe` are
  added (34 Windows names). Any table can be dodged by a name it lacks; it stays small and
  documented.
- **"Not new" read every file of the previous release**, while the release itself counts only
  code that runs: a dead file in release N that copied to the name made N+1's live copy "not
  new". Now only the previous release's install code and `bin` files make a name known
  (`_reached_before`). *Options:* also its load reach (a base is read without its load
  profile, `stages.ast.read`, for cost; computing it is a Stage 3 cost change not measured
  here) or **without it (chosen)**: a package whose loading copies to a system name is
  reported again on each release, and none of 79,048 live tarballs does it. The same
  asymmetry exists in `code.shipped-exe-run` and `code.agent-config-write` (not changed
  here).

*Consequences.* sysverify still fires (copy line 96, start line 113, score 9). Every reviewer
variant fires but a name computed at run time (`"x.dat".replace(...)`, a known limit), and the
benign shapes stay quiet (`tests/ecosystems/npm/test_disguised_process.py`,
`tests/lang/test_program_targets.py`). On the 1,017 files: every field but `program_uses`
identical, every v31 use identical, 15 uses added (the first build's 9 and 6 `write`s), CPU
33.87 s on a loaded VM (33.10 s before); a 4 MB bundle that takes 22 s to parse uncached
takes the same at v31, the first v32 and now (22.8 / 22.3 / 22.5 s). Benign cost, live: the
1/8 slice of step 4's replay copy (17,574 tarballs, each as a new package; the gate now also
takes the added names and shell copy words): 213 tarballs gated (205 before), **0 file-level
hits, 0 fires**.

## Addendum: measured at `6c84787` (2026-12-26)

The rule after the review fixes, on every tarball of step 4's replay copy and the DataDog
samples (devlog 2026-12-26, "two rules for the sysverify shape").

- **Live: 1 fire in 140,819 tarballs, benign.** `cortico-world-rvc-for-coopanion@0.5.33`
  (a new package, 2026-12-20; Stage 3 read it, step 4 scored it 2): its `src/world.ts` writes
  a voice-conversion output with `writeFileSync(join(session.dir, rel), audio)` (`audio` is
  what `readFileSync` read, so a `write` copy), and the destination's strings, gathered
  through the extractor's scope-blind names, include `C:\Windows` and `explorer.exe` from the
  file's "open folder" function; a Windows name counts in any destination string, and that
  function's `spawn(explorer, [dir])` is a start of the name. One review item in the 51 runs
  step 4 replayed (50.47 feed-hours): **0.48 a day**. 1,789 tarballs passed the scan's
  prefilter; 4 (`@suzuki-shunsuke/renovate-config-validator`, a 14.9 MB bundle that names
  `explorer.exe` as its URL opener) need more than 2 GB to parse and were not read; every
  release of it is an update whose base ships the same bundle.
- **DataDog `baseline-1217`:** 0 of the 879 benign samples with files; 1 of the tuning half's
  1,725 malicious, `sysverify@2.0.10`. Nine `@pilllesss/yorn` samples (a 7.6-8.1 MB bundle)
  were read by the prefilter only: their table names are syntax-table strings, and the one
  parsed alone (34 s, 1.74 GB) has no copy to a system name.
- **The false positive's shape.** A `write` or `copy` whose destination holds a Windows name
  only among strings its scope-blind names gathered, beside a start of the real program (here
  `%SystemRoot%\explorer.exe`). Requiring the name at the end of the destination's last
  string for `write` copies, as for extension-less names, would remove it; not changed here.
- **Cost:** `analyse_source` on the 1,017-file set, alternated beside a tick: `c2f1e19` (v31)
  34.04 / 33.47 / 34.25 s, `6c84787` (v32) 33.97 / 33.68 / 33.71 s; every field and every v31
  use identical, 15 uses added. One added `run` is `RegExp.prototype.exec`
  (`/^(\d{1,2}):(\d{2})\s*-/.exec(schedule.trim())`), a string-less run, which the rule would
  count as a start that may be the copy beside a copy to a system name.

## Addendum: the name only at the destination's end (v2, 2026-12-27)

The lever the measurement above named is pulled (devlog 2026-12-27, "the sysverify rules' two
levers pulled").

- **Change.** A copy's destination counts only when its last strings joined end with the
  name, for a Windows `.exe` name as for an extension-less one (`placed_name` lost its
  `anywhere`). v1 counted a Windows name in any of the destination's strings; the extractor's
  names are scope-blind, so a destination's strings can hold every value its names are given
  anywhere in the file.
- **The false positive is gone.** `cortico-world-rvc-for-coopanion@0.5.33`'s `src/world.ts`
  line 1220, `writeFileSync(join(session.dir, rel), audio)`: its strings are `string`, an empty
  string, `C:\\Windows`, `explorer.exe`, `ignore`, `out/mix-1.`, ... (the "open folder" function's
  path among them), and they end with `rel`'s values: no name at v2, so no fire (read from
  step 4's replay copy through the extractor). The live rate goes from 0.48 a day to **0**
  (it was the only fire in 140,819 tarballs). `sysverify@2.0.10` still fires (sample reader,
  offline, Stages 1-3): copy at `bin/kalamasha-tool.js` line 96 (`fs.copyFileSync(src,
  stealthExe)`, ending in `SearchApp.exe`), start at line 113, score 9.
- **What v2 gives up.** The extractor keeps a destination's strings distinct in first-seen
  order, so a destination whose earlier strings already hold the same name (a name given that
  value elsewhere too), or one that a later value of its name ends (`let d = join(t,
  'svchost.exe'); ...; d = 'x.log'`), gives nothing. Both need the name to appear twice or a
  name reassigned beside the copy; v1's reading turned a stray `explorer.exe` into a copy, and
  the owner's bar is about one benign item a day for a new MEDIUM.
  `test_a_windows_name_elsewhere_in_a_destinations_strings_does_not_count` (one name `p` in two
  functions, the cortico shape) and `test_placed_name`.

## Addendum: a copy's destination read by scope (extractor v33, 2026-12-27)

A review of v2 found its loss wider than the addendum above says.

- **The evasion.** The extractor followed a name to every value the file gives it, in any
  function, in first-seen order. So one more binding of the destination's name *anywhere later
  in the file* ended its strings with something else, and v2 went quiet: sysverify's shape plus
  `function logPath(d) { const stealthExe = path.join(d, 'debug.log'); return stealthExe; }`,
  or with `stealthExe` renamed `e` beside an unrelated `function q(d){ const e = ...; }`. It
  takes one decoy line, and minified code reuses `e`, `t`, `n` everywhere, so a variable
  destination there would almost always miss. The same scope-blindness also fired v2 the other
  way: a copy to a log path whose name another, later function gives `svchost.exe`.
- **Change.** Extractor v33 (`lang.programs._Scopes`): a copy's, stream's, write's or fork's
  target follows a name only to the values its use's function scope sees, that is, the
  nearest function around it that declares the name (a parameter, or `const`/`let`/`var` with
  a value), else the module; an assignment counts for the scope its own name resolves to. A
  run's target and every use's strings are unchanged (a run with fewer strings would read as
  "computed" and link to more copies). The rule is unchanged (v2, end only).
- **Consequences.** Both evasions fire again and the reverse case is quiet
  (`test_a_same_named_binding_in_another_function_does_not_hide_the_copy`,
  `test_a_system_name_in_another_functions_binding_does_not_count`,
  `tests/lang/test_program_targets.py`). `cortico-world-rvc-for-coopanion@0.5.33`'s line-1220
  write no longer holds `explorer.exe` at all (`object`, `default`, `out/mix-1.`, ... from the
  replay copy through the extractor). On 962 JavaScript files under 1 MB of 40 benign
  tarballs (the loop's `prof.py` selection), v33 against v32's reading in one process: every
  field but `program_uses` identical, 955 files identical, 7 differ only in copy targets (and,
  in two `opencode-magic-context` bundles, a `RegExp.prototype.exec` "run" no longer listed,
  since no copy target there holds a string any more); CPU 17.74 -> 17.59 s, 214 MB peak.
- **Still given up.** Two values of one name in the copy's own function still read in file
  order (`let d = join(t, 'svchost.exe'); ...; d = 'x.log'` in that function ends with
  `x.log`); a block's `let` counts for its whole function; a name declared another way (a
  destructuring, `catch (e)`, `for (const e of ...)`, `import`, a function's own name) is read
  as undeclared there, so its use sees the scope around, as every use did before. A cold
  capability cache after deploy (the cache's scope is `v33`): every file is analysed again once.
