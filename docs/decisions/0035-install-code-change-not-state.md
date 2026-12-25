# 0035: Install-time downloads are reported when the install code changes, not as a state

**Date:** 2026-12-19
**Status:** Accepted (step 4 brief, item W11: the noise cut "option A"; the owner said to build
the brief's defaults).
**Code:** `ecosystems/npm/rules/install_download.py` (`npm.install-download` v7;
`ONLY_WHEN_CHANGED` deleted). It reads `CodeChange.install_unchanged` (step 4 W10,
`stages/funnel.install_fingerprint`). Stage 3 only.

## Context

`npm.install-download` (MEDIUM, weight 3) reports install code that downloads code from
outside the npm registry: `curl ... | sh`, a release binary, `playwright install`, `npx` of a
package that is no dependency, `npx only-allow pnpm`. It came from the owner's strict ruling
of 2026-11-10 (decision 0015), under which every such version was "unwanted", so it fired on
every version whose install code downloads, changed or not (`ONLY_WHEN_CHANGED = False`).
Decision 0031 retired "unwanted": a report on software that is not malware is now a false
positive.

Measured on the 24-run window `20261217T051806Z` … `20261218T042534Z` (23.25 feed-hours,
re-decided at Stage 4 version 31):

- 1,033 unique releases reported, 1,066 a day;
- 72.1% decided by `npm.install-download` alone, and in 96.8% of those the install code was
  byte-identical to the previous release's;
- one burst alone, `Quenty/NevermoreEngine`, gave 316 reports, all an unchanged
  `npx only-allow pnpm` hook.

A report says "look at this release". When the release's install code is exactly its previous
release's, the reviewer learns nothing new from it: the same command downloads from the same
place as last time.

## Options

1. **Keep reporting every version** (v6). Rejected: about 700 reports a day that repeat an
   earlier one, the largest single source of noise.
2. **Compare only the install files** (`ONLY_WHEN_CHANGED = True` as coded in v1-v6).
   Rejected: a hook that is only a command line (`npx only-allow pnpm` becoming
   `npx evil-pkg`) names no file, so a changed command read as "unchanged"; the registry's
   hooks and `binding.gyp` commands weren't compared either.
3. **Only new or changed install code, by W10's single definition** (chosen, option A).
4. **Demote unchanged install code to LOW** instead of dropping it. Not chosen: a LOW with
   weight 1 still adds to the generic LOW score and to the queue, and the evidence is already
   on the earlier report.

## Decision

`npm.install-download` v7 gives no finding when `CodeChange.install_unchanged is True`: the
version's `funnel.install_fingerprint` (the install files' hashes, the tarball's hook
commands, `binding.gyp`'s commands and the registry's install hooks) equals its previous
release's. Everything else is read as before:

- a new package (no previous release);
- an update whose previous release couldn't be compared (`None`: its files unavailable, read
  partially for a version read whole, or install code a partial read may have left out);
- changed install code (`False`), including a changed hook command with the same files.

The finding's text: "Install code that changed (or is new) downloads code from outside the npm
registry; the payload is not in the tarball.", then the forms, then why it counts (a new
package; "installing it no longer runs exactly what X ran"; or "could not be compared with
X's"). The "unwanted" and decision 0015 wording is gone. Severity stays MEDIUM, weight 3.

The same applies to a GitHub dependency's install code (decision 0020): pinned to the same
commit as the previous release pinned, its fingerprint is unchanged and the rule is silent.

## Blind spot

**A payload swapped on the server behind an unchanged URL is not seen.** If an attacker
controls the host that unchanged install code downloads from (a compromised release asset, a
CDN, a `curl | sh` installer), the package's next release, or no release at all, delivers new
code with byte-identical install code. v6 didn't see it either: it only repeated the earlier
report, it never fetched or read the payload. The report on the version that first added the
download (or changed it) is where a reviewer judges the host. Reading downloaded payloads
would need fetching them at analysis time, which the pipeline doesn't do (the network is used
only through recorded, replayable requests).

The fingerprint covers what the install follower reads (`install_sources`: the files the hooks
name, what those load up to its limits of 20 files and two levels, W8's files run as code under
other names). Install code reached only through a computed path, or beyond those limits, is
outside it: a change there reads as "unchanged". The rule never read such files either, so
this loses no download the rule could see; it only stops a repeat when the visible part is
the same.

Also not seen any more: a release whose only reason to be reported was an unchanged download
while something else changed that no rule flags. Other rules still read the rest of the
release; only this rule's repetition stops.

## Consequences

Measured (`notes/step4/w11.md` on the VM):

- **24-run window**: 1,033 → **314** reported releases (−719, −69.6%; 324 a day). Computed by
  re-deciding the window's reports with Stage 3's flag for every release (W10's measurement
  on the replay copy's blobs) and the follow-on cascade; the brief's blob comparison gives the
  same 719, release for release (the two flags agree on every release carrying the rule).
- **DataDog `baseline-1217`**: the v7 code on the 461 tuning-half samples that carry the rule
  loses **14**, all `esoftplay` releases whose install code is their previous release's (the
  brief's "esoftplay follow-ons"), **0 OSV-labelled** (all 429 OSV-labelled samples of the
  subset are still caught). `eval redecide --remove npm.install-download:unchanged` counts 10:
  it keeps a repository comparison that Stage 4 only makes for a flagged version
  (`correlate.wants_repo`), whose LOW findings held the other 4 at the report score. Held-out
  half (loss counts only, no look): 0 samples carry the rule on unchanged install code under
  step 3's gate-2 definition, so `redecide` drops 0; 3 are partial reads that W10's
  definition may now compare, checked at the next held-out look. 2 benign samples cleared.
- **Offline replay** of the four step-3 runs (4.03 feed-hours): M1 99 → 42 releases (590 →
  250 a day), M2 71 → 37 items (423 → 221 a day), 57 removed, 0 added.
- **The brief's judged sample** (120 window reports): 39 benign no longer reported; the likely
  malicious `@numkeys/rp-sdk@0.2.4` (a new package) and the two Baileys forks still are.
- Gate 2 is unchanged: it still passes install code, changed or not, and labels the unchanged
  ones (`g2:pass:install-code:unchanged`); `npm.install-script-loader` still reads unchanged
  hook lines.

## Addendum 2026-12-19: `npm.install-persistence` v8 (step 4 W12, option E)

**Code:** `ecosystems/npm/rules/install_persistence.py` (`ALWAYS_FORMS` and
`ONLY_WHEN_CHANGED` deleted).

The same decision for the install rule that reports install code reaching beyond the project
(an agent's user-wide configuration, shell start-up files, the persistent PATH, system
packages, the global git configuration). v6 and v7 reported its `agent` and `shell-rc` forms
on every version whose install code did it, changed or not (`ALWAYS_FORMS`, under the retired
"unwanted" ruling); the other forms needed changed install *files* (`ONLY_WHEN_CHANGED`, the
file-only comparison of option 2 above).

v8 gives no finding, for every form, when `CodeChange.install_unchanged is True`, and reads
the rest as before; the explanation starts "Install code that changed (or is new) changes the
user's machine beyond the project." and ends with the same "why" sentence as
`npm.install-download` (one helper, `install_persistence.install_change`). A hook command that
changed while the files stayed the same now reads as changed, so every form counts there,
where v7 kept only `agent` and `shell-rc`.

**What a later release keeps.** The release that added or changed the install code is
reported; a later release that keeps that release's install file byte for byte is carried as a
follow-on (`correlate.FOLLOW_ON_ALONE`, 7 days). A persistence finding on a hook command line
(`package.json:scripts.<hook>`) names no file and is not carried, so a hook-only
`echo ... >> ~/.bashrc` repeated unchanged is reported only on the release that added it. The
same blind spot as above applies: what the unchanged install code writes is judged once.

Measured (`notes/step4/w12.md` on the VM):

- **24-run window** (W11's re-decision, now removing both rules where Stage 3's flag is True):
  314 → **247** releases (−67; 324 → 255 a day). The brief's blob comparison gives 248 (−66),
  the row of its cut table. Of the 67, 12 are in the brief's judged sample, all benign
  (agent-skill installers, shell completions). E adds no release.
- **DataDog `baseline-1217`**: `eval redecide --remove npm.install-persistence:unchanged`
  drops **2 held-out samples** (the brief's `securegate-cli-tool` ×2), 0 tuning, **0
  OSV-labelled**; none of the 7 held-out carriers is a partial read, so these are all v8 can
  remove. The v8 code on the 23 tuning-half samples that carry the rule: 23 of 23 still caught.
- **Offline replay** of the four step-3 runs against W11: M1 42 → **35** releases (250 → 209
  a day), M2 37 → **30** items (221 → 179 a day); 7 removed, each reported by this rule alone,
  0 added. Across all 16,187 versions only this rule's findings (21 → 2) and the INFO
  `repo.compared` of a no-longer-flagged version change.

## Addendum 2026-12-19: form continuity, `npm.install-download` v9 (step 4 W15, option P)

**Code:** `ecosystems/npm/rules/install_download.py` (`continued`, `identity`, `tool_word`,
`CONTINUED_FORMS`); `stages/ast.py` (`CodeChange.manifest_before`, the previous release's
registry metadata, given with its install files).

v7 stops the report when the install code is unchanged. A changed release whose install code
still downloads the package's own binary from the same repository is reported again, though
how and from whose host it downloads is what the previous release did (`@everme/cli`,
`@onreza/nrz`, `@controlisai/recall-mcp-gateway`: a new version string in the download URL,
or a refactored downloader).

v9, on an update with a base: a finding whose forms are only `own`, `prebuilt`, `tool` or
`guard` is LOW, weight 1 (outside `GENERIC_LOW`), when the previous release's install code,
read the same way (`downloads()` on its install files and hook commands), had every one of
those forms; for `own` the identity is the previous release's (declared repository, homepage
host, author and maintainer names); for `tool` every tool word was there. Everything else
stays MEDIUM: `fetch`, `downloader`, `npx`, `npm`, `exe`, a new package, a base not read, a
form the previous release didn't have, and any change of identity, including a repository or
homepage declared for the first time.

**Not an allowlist.** Whoever publishes a release sets `repository` and `homepage`; they
can't rewrite the releases before it. Continuity with the previous release is the check.
**Blind spot, one step wider than the one above:** an attacker who controls both the
repository (or host) the package already downloads from and the npm release gets LOW, weight 1,
for a changed downloader that keeps the same form and identity. It still adds 1 to the score,
and every other rule reads the release.

Measured (`notes/step4/w15.md` on the VM): the offline replay of the four step-3 runs, M2 149.0
→ 131.1 items a day (−3 releases, 0 added); the 24-run window on top of W14's cut, 158 → 148
package-day items (−10.3 a day; −7 with only the rule's recorded findings replaced), 0 removed
releases OSV-labelled; DataDog, 0 tuning-half samples lost with the real code (4 carry only
these forms; none lowered), and an upper bound of 1 held-out OSV-labelled update sample
(loss count, no look), left to the next held-out look.

## Addendum 2026-12-21: install fingerprint v2 (step 4 review fixes)

The review found that "install code unchanged" (W10's `install_fingerprint`) hashed the
install files and commands only. A release that kept its installer but moved the host it
downloads from (`artifactDownloadUrls` read from `package.json`, `binary.host` read by
`node-pre-gyp`, `repository` read by `prebuild-install`), or changed a template its
postinstall copies into the user's home, read as unchanged, and `npm.install-download` v7+ and
`npm.install-persistence` v8 stayed silent on it.

Fingerprint v2 (`FINGERPRINT_VERSION` 2, `GATES_VERSION` 4) also hashes what the install code
reads besides its code (`stages.funnel.install_inputs`):
- the `package.json` fields it names as a word, or that a tool it runs reads, other than the
  name, version, description, keywords, readme, `gitHead`, scripts and dependency lists;
- the shipped data files (not code, documentation, source maps or type declarations) whose
  base name or one of whose directories a **string** of the install code, or a hook or gyp
  command, names. A file a partial read left out counts by the SHA-256 the read recorded.
Both are compared with the strings that change with every release masked (versions, dates,
build stamps, digests, integrity values: `util.volatile`, moved out of `install_code` so the
two comparisons agree).

How it got there, measured on the 24-run window (`notes/step4/review-fixes.md` on the VM):
- First version (any word of the install code, identifiers included, named a file or a
  directory; unmasked hashes; an omitted named file gave no fingerprint): 240 of the 1,045
  releases v1 called unchanged changed (176 changed, 64 unknown). Most were a `checksums.json`,
  `VERSION`, `build.json` or versioned download URL that follows the release, or a directory
  an identifier happened to match (`app`, `install`, `new`, `server`).
- Shipped: strings only, masked, omitted files by their recorded hash: **123 of 1,045** change
  (120 releases), the same in gate 2 and Stage 3 (all 1,178 releases agree). What is left is
  mostly real input: shipped binaries the installer runs or copies (`teammesh` `native/*/tm`,
  `@exla/rudder`, `@protocolis/engine`), templates (`@fnet/cli`), build-info files with a build
  id, and whole directories a string names (`app/.next-cli-build`, `dist/**/*.css`).

Cost: the W11 and W12 acceptances, met with v1, are now missed. W11 ("replay of
the 24 runs: -719 +/- 5%"): **-661** (372 reported, 384.0 a day; was 314, 324.1 a day). W12
(about 256 a day after option E): **337.5 a day** (A 372 -> A+E 327, E removes 45; was 248,
256.0). The first version would have been -580 and 425.3 a day. DataDog can only gain: v2
makes more releases "changed", never fewer, and the W11/W12 rules only fire on changed ones.
Not tuned further: the 123 are what the review asked to see.

Known limits: a name built at run time is not seen; a string naming a directory brings every
data file below it in (`dist`, `app`), so a release that changes a stylesheet under a `dist`
its installer names reads as changed; a version string glued to a word (`dev1.0.145`) is not
masked.

## Addendum 2026-12-23: Ultrareview of #7 (install fingerprint v3, continuity v11)

The ultrareview of #7 (findings 1 and 2, `notes/ultrareview-7.md` on the VM) checked what
"unchanged" and form continuity compare. Both were narrowed by the 2026-12-21 review fixes; what
was left:

1. **"Unchanged" must cover everything the install rules read.** v2 covered the fields the code
   names and the fields `prebuild-install` and `node-pre-gyp` read (the review's
   `repository`/`binary.host` under `prebuild-install || node-gyp rebuild` example: already
   caught, now a regression test). `npm.install-download` still read three things v2 didn't
   hash: `artifactDownloadUrls`, which it takes whenever the install code reaches the network,
   named or not; the dependency map, since `npx <name>` and `npm install <name>` are downloads
   only when `<name>` isn't declared; and the shipped file set, since a bare `codex.exe` counts
   when the package ships it in any case. **Fingerprint v3** (`FINGERPRINT_VERSION` 3,
   `GATES_VERSION` 5) hashes `artifactDownloadUrls`, `artifactDownloadUrl` and `gypfile`
   whenever present, the sorted names of the declared dependencies (registry metadata) that a
   string or command of the install code names (directly or by a bin name), and data files
   whose program name matches in any case. Version ranges and other dependencies are left out,
   so a dependency bump stays unchanged. `homepage`, author names, `os` and `cpu` are not
   added: they change how a download is classified or where the package installs, not what
   installing runs. `npm.install-persistence` v10 moves with it.
2. **Continuity must compare what is downloaded.** v10 compared a package tool's arguments and
   a prebuilt's `repository` and `binary`. **`npm.install-download` v11** also reads a tool's
   argument that is a JavaScript constant as its value, compares a prebuilt's `config`, and
   requires every download host the install code names to be one its previous release named
   (`download_hosts`). Before, a `--download` URL, a `--<name>_binary_host_mirror=` or a
   `PLAYWRIGHT_DOWNLOAD_HOST` pointed at a new host kept the form and was LOW, weight 1.

Not measured: both changes only make more releases changed and fewer LOW, so they can add
reports and cannot lose one. The review fixes' 123 changed releases of 1,045 (24-run window)
are the baseline to measure the added noise against. Known limits: a constant from another
file or one built at run time is not followed; a hook command with an environment assignment
before the tool (`X=<url> prebuild-install`) is not read as the tool at all (a detection gap
outside continuity, left open).

## Addendum 2026-12-23: Ultrareview of #7 (comment masking and loaded helpers, `npm.install-download` v12)

Findings 4 and 5 of the same review were about two of the W13d narrowings (v8), each a cut
that could hide a download rather than noise.

4. **A `#` comment is blanked only where it is one.** v8 blanked `#` comments before the URL
   form so that a `$schema` URL in a YAML comment of a template wasn't a download; it ran over
   JavaScript source as well. v10 already ended a JavaScript `#` comment at the first quote (the
   review's `" # "` on a minified line), but a URL in the same one-line string as the `#` was
   still blanked. **v12** blanks a JavaScript `#` comment only when no quote precedes it on its
   line (a line of a multi-line string or template, the document case v8 was for), and in a
   script or hook command line not from a `#` inside quotes. The YAML template case stays cut.
5. **An `npx` in a helper the install code calls counts.** v8 dropped an `npx` in a file the
   install code only loads unless the call ran at that file's load, so an exported function
   the hook's file calls was missed (v8's own "known limit"). **v12** keeps the match when
   another install file does more than load the file (`called_into`: anything but a bare
   `require`/`import` or names bound and never used again; unknown counts as a call). The
   live W13d case, a postinstall that binds the CLI module and never uses it, stays cut.

Chosen over following each export to the function that holds the `npx` (precise, but every
alias, export object and wrapper is a way to lose the call) because a missed install-time
download is costlier than the extra report. Not measured: v12 only blanks less and drops
fewer matches, so it can add reports and cannot lose one. Known limits: any call into a
loaded file brings in all of its `npx` matches; a file a shell script runs as a program is
judged by its top level only.

## Addendum 2026-12-23: Ultrareview of #7 (block-scoped shadowing, extractor v20; canary network calls, `npm.canary-callback` v4)

No decision note covers the W13 misfire fixes outside the install rules; the review's two
other cuts that could hide malware rather than noise (findings 6 and 7, W13g and W13f) are
recorded here with findings 4 and 5.

6. **A nested block's `let` no longer hides a Function-constructor variable.** W13g
   (extractor v12) skipped references that name another variable, but read a `let`/`const`
   anywhere in a nested function's body as that function's own, so a dead `if (0) { let F; }`
   hid `F(payload)()` beside it. **Extractor v20** scopes a `let`, `const` or `class` to its
   own block (a `switch`'s cases and a `for` loop's own declarations included); a parameter or
   `var` still shadows function-wide. The live W13g case (`@little-stack/workflow`'s sandbox)
   stays cut. `EXTRACTOR_VERSION` 20 re-keys Stage 3's cache.
7. **The canary's at-load test covers every network module `NETWORK_USE` accepts.** v2 (W13f)
   needed a network call that runs at load, known by a list of names; a plain `dns.resolve`, a
   `dgram` socket's `send` and an ES-imported `get` were none, so a probe using them was
   dropped. **`npm.canary-callback` v4** also counts a DNS query on something named like DNS
   and, the reviewer's fallback, any call at load into a network module the file binds or
   requires, except configuration and servers (`NOT_NETWORK`); `NETWORK_USE` accepts
   `dns/promises`. The destructured `require("https")` case was already fixed by v3.

Chosen over adding names one by one (each missing name was a way to hide the call) because
the rule's other conditions (at most 6 files, a random-id host in loaded code) keep a module
call at load from being much noise on its own. Not measured: both changes only make more
references and calls count, so they can add findings and cannot lose one. The live cases
the cuts were made for (`@little-stack/workflow`, `magpie-blueregion`,
`magpie-volcano-gateway`, `@messagebird/sdk`, as their tests model them) stay cut. Known
limits: a function declared in a nested block, or a destructured `let { F }`, still shadows
nothing; a call into a network module through another file, or through a computed name
(`dns["res" + "olve"]`), is still not seen.

## Addendum 2026-12-23: Ultrareview of #7, re-review of the fixes (continuity v13, shell strings, canary v5)

An adversarial review of the five fix commits above found three more ways a cut could hide
malware in the rules this note covers.

- **Finding 2: continuity compared hosts, not whose files.** v11 required every download host
  of the install code to be one the previous release's named; a `--download` URL, a
  `--<name>_binary_host_mirror=` or a `PLAYWRIGHT_DOWNLOAD_HOST` moved from
  `github.com/kxorg/...` to `github.com/evil/...` kept the host, so the release continued at
  LOW, weight 1. **`npm.install-download` v13** compares `download_key`: the host, and on a
  host that serves anyone's files (GitHub's, GitLab, Bitbucket, Codeberg) the account. Chosen
  over owner and repository because another repository of the same account is the same
  publisher; over a list of trusted accounts for the reason option P gave (the release sets
  its `repository`, not its history).
- **Finding 4: a string spanning lines.** v12 read quotes one line at a time, and the shared
  script masking (`lang.shell.mask_script_messages`) blanked any line starting with `#` or a
  printer, so `X="a` then `# " ; curl ... | sh` gave nothing from any install rule.
  **`lang.shell.string_spans`** reads a script's quotes from its start (here-documents,
  PowerShell here-strings and comments skipped, as before); a line that starts inside a
  string is neither a comment nor a message, and `_hash_comments` blanks a `#` only when the
  line-local and the whole-script reading both put it outside a string (never more than v12).
  Every rule that reads scripts this way moves (`npm.install-download` v13,
  `npm.install-persistence` v11, `npm.install-script-loader`/`-exfil` v3,
  `npm.install-script-code` v6, `npm.install-script-changed` v9), and so does
  `FINGERPRINT_VERSION` 4 / `GATES_VERSION` 6, since `script_started` finds started scripts
  the same way.
- **Finding 7: a wrapped network function.** `util.promisify(dns.resolveTxt)(host)` was no
  network call at load (the callee is a call). **`npm.canary-callback` v5** counts a call of
  what a call handed a network function returns, any wrapper name, directly or by a bound name.

Not measured: each change only blanks less, keeps more matches MEDIUM, or adds calls, so it
can add reports and cannot lose one. The live cases the cuts were made for (as their tests
model them) stay cut. Known limits: a trailing `#` comment on the line that closes a
multi-line string is still read (v12's behaviour); `objects.githubusercontent.com` has no
account in its path and is compared by host. Details:
[stages/ast.md](../stages/ast.md#re-review-of-the-fixes-2026-12-23),
[stages/static.md](../stages/static.md#callback-canaries-npmcanary-callback-2026-11-13).

## Addendum 2026-12-24: Fix loop F1 (install fingerprint v5: linear masking)

Ultrareview #9, U9-7: `util.volatile.VOLATILE` backtracked quadratically on a long
prerelease-like or hash-like run (`1.2.3-` + a million letters + `_.1`, `a-a-a-...` with no
`.js`): a worker for hours on one named data file or one install script line. The patch,
prerelease and build are now possessive and bounded (a prerelease or build is masked up to
256 characters, the rest left as it is; a bundler content hash at most 64), and so are the
look-arounds. A named data file over `MAX_MASKED_BYTES` (1 MiB) is hashed as it is, unmasked:
masking it cost more than it saved, and reading a big data file as changed only keeps the
install code "changed" (more analysis, never less). `FINGERPRINT_VERSION` 5,
`GATES_VERSION` 7, `npm.install-script-changed` v10, `npm.install-download` v14,
`npm.install-persistence` v12 (its talk-line mask `^\s*` was quadratic too, and blanked the
newlines before a talk line). Every input `VOLATILE` masked before is masked the same way
below the bounds (`tests/rules/test_linear_markers.py`).

## Addendum 2026-12-24: Fix loop F4 (command starts, `bin` installs and scoped commands)

Three readings of commands, the first in `npm.install-download` (this decision's rule), the
others in its runtime sibling `code.download-exec`, which reuses its `npm` test:

- **K-1, `npm.install-download` v15.** A hook command with an environment assignment before
  the tool (`PLAYWRIGHT_DOWNLOAD_HOST=<url> npx playwright install`,
  `npm_config_<x>_binary_host=<url> prebuild-install`, `CI=1 npx <package>`) matched no form:
  `_START` allowed only `sudo`. It now allows up to 8 assignments (bare or quoted), `env` and
  `cross-env` before the tool. This adds reports only where a form was hidden behind the
  assignment; "only new or changed install code" still applies, so an unchanged hook that
  newly matches is not reported until the install code changes. Continuity reads the same
  forms on the base, so a base with the same hook continues as before.
- **R8-24, `code.download-exec` v2.** A `bin` command's `npm install -D <names>` is a
  scaffolder installing tooling into the user's project, not a download the package runs;
  for a command only in a `bin` file the `npm` form needs a global install or a spec from
  outside the registry. Install code and load code keep the plain test: a package that
  installs foreign packages while it is installed or loaded is the `98router` shape.
- **K-6, extractor v24.** A command named by a variable is given only the values of that
  variable's own scope (a parameter's from its callers, including a method's), not every
  value any same-named variable gets in the file: a bundle's warning message was read as a
  wrapper's command (`testbud`). A name too deep to scope keeps every value, as before.

Not measured on live data (the fix loop runs no replay). Details:
[stages/ast.md](../stages/ast.md#fix-loop-f4-2026-12-24).

## Addendum 2026-12-24: Fix loop F8 (install fingerprint v7, prebuilt continuity, loaded helpers)

Three changes to what "changed install code" and its forms read (ultrareview #9, U9-6 and
U9-10; known issue K-3):

- **U9-6, `FINGERPRINT_VERSION` 7, `GATES_VERSION` 9.** The fingerprint's data files were
  named by every word of a string or command, so the directories of a path (`dist` of `node
  dist/postinstall.js`, `build` of `node-gyp-build`) named every shipped data file below them,
  and those packages' install code was "changed" with every release (volume). A string or
  command now names files by each path whole and its base name; a directory named on its own
  still names its files. Chosen over "parent directory only" (the review-fixes variant that
  missed files deeper in a directory the installer copies whole) and over dropping directory
  names altogether (a `cpSync("templates", ...)` copies every file below it). Ultrareview #7
  finding 1's inputs (fields read by name, named data files, a whole directory a string names)
  still count. `npm.install-download` v16 and `npm.install-persistence` v14 read the new
  "unchanged".
- **U9-10, `npm.install-download` v16.** Continuity compared a prebuilt's repository raw while
  the fingerprint masks it: a non-GitHub repository pinned to the release's tag broke
  continuity (MEDIUM for the same prebuilt source). The commit-ish (`#...`) is dropped, the
  rest compared as written; masking the whole URL was rejected (an owner whose name looks like
  a hash would compare equal to another). The `binary` and `config` blocks were masked already
  (v11).
- **K-3, `npm.install-download` v16.** v12's `called_into` made every `npx` of a loaded file
  count once install code called any export. It now counts one only in the exports install
  code calls and what they can reach, when the loaded file's shape lets that be decided (an
  exported top-level function named nowhere else); anything it can't read counts, so the
  evasion v12 closed (an exported helper install code calls) stays closed. Kept as an
  over-inclusive limit rather than followed further: a call of an export inside a function
  nothing calls still counts, as does an `npx` in a class or a callback (a call graph of the
  module would be needed, and a missed reach hides a download).

Not measured on live data (the fix loop runs no replay). All three can only remove matches or
lower a continued prebuilt to LOW. Details: [stages/ast.md](../stages/ast.md#fix-loop-f8-2026-12-24).

## Addendum 2026-12-24: Review round 1 of the fix loop (fingerprint v8, `npm.install-download` v17, `code.download-exec` v3)

A review of the fix loop's own changes found three of them cutting too much here:

- **Fingerprint v8 (round1-6).** v7 (U9-6) named data files only by whole paths and base
  names. An install file that lists its directory (`for (f of readdirSync(__dirname)) ...
  new Function(readFileSync(f))`) or joins a name (`"pay" + "load.dat"`) reads a data file no
  string names whole, so a release that swapped only that file was "unchanged" and gate 2 and
  the install rules skipped it. Options: v6's every word (U9-6's volume again), every data
  file in every install file's directory (most of `dist/` for bundled packages), or only
  where the code shows it builds names. **Decision:** an install file that lists a directory
  (`readdir`, `opendir`, `glob`) names every data file beside it, and string literals joined
  with `+` name what they spell. `GATES_VERSION` 10. A name taken from arguments or the
  environment is still not seen (known limit).
- **Self-loading modules (round1-4).** F8's `ExportReach` kept an uncalled export's `npx` out
  unless the module could reach itself by a computed name, but `require(__filename)` and
  `import(import.meta.url)` were not among the ways it knew. They are now, with a
  `require`/`import` of any built path: such a module is undecidable and counts.
- **Scoped commands (round1-1, `code.download-exec` v3).** F4's K-6 scoping followed a wrapper's
  callers only by name; a wrapper handed on (`setTimeout(run, 0, c)`, `forEach(run)`,
  `run.call`, an inline callback) lost its parameter's values. Such a parameter keeps every
  value of its name again; only a wrapper called by name, exported or kept in an object stays
  scoped (`testbud`'s shape). A `bin` command's global install also takes `--global=true`,
  `-gf` and `--prefix /abs`, and a `file:` spec is from outside the registry (round1-9).

The command start (`_START`) is possessive and bounded, and a line start no longer runs over
the blank lines after it (round1-11: quadratic, seconds per pattern on 32 KB). Not measured on
live data (the fix loop runs no replay); all of these can only add inputs or findings, except
the cost change, which changes no output on the tests. Details:
[stages/ast.md](../stages/ast.md#review-round-1-of-the-fix-loop-2026-12-24).

## Addendum 2026-12-24: Review round 2 of the fix loop (fingerprint v9, `npm.install-download` v18, `code.download-exec` v4)

A review of round 1 found that its install-code changes cut too much in some places and too
little in others:

- **Fingerprint v9 (round2-7, round2-20).** v8 had two problems:
  - It joined only literals, so a payload read by `` `pay${x}.dat` ``, `[...].join("")` or
    `"pay" + e + "load.dat"` was still "unchanged".
  - It named every data file beside any install file that mentioned `readdir` or `glob`.
    That covered a `chmod` loop over `bin/`, a bundle's helper and `require("glob")`. Their
    CSS and JSON change every release, which is U9-6's volume again.

  Options considered:
  - Every data file beside every install file. Rejected: v6's volume.
  - Spelling out each way of building a name. Rejected: too many forms, and a missed one
    hides the payload.
  - Keying on a read whose path is built at run time from the install file's own place.

  **Decision:** the third. A read or load (`readFileSync`, `createReadStream`, `require`,
  `import`, `copyFile`) whose path is built from `__dirname`, `import.meta` or anything other
  than literals names every data file beside the install file. So does a listing of its own
  directory, or of one a name holds, in a file with a built read. A listing alone names
  nothing. `GATES_VERSION` 11. Known limits: a read from a fixed other directory that is
  listed (`readdirSync(path.join(__dirname, ".."))`), and a path from arguments or the
  environment.
- **Self-loading modules (round2-18).** Round 1 made every export reached whenever the module
  mentioned `import.meta` or `__filename`, or loaded any non-literal. That reopened most of
  K-3's cut for routine code: the ESM `__dirname` shim, `require("../package.json")` by
  `path.join` and locale files. Now only these loads count as self-loads:
  - A load built from the file's own name.
  - A load from a name with no constant value.
  - A built load with no data-file suffix.
- **Own-name loads (round2-8).** During its own install, `require("<own name>/x.js")`
  resolves to the package, so it is now a load of that file for `ExportReach` and for
  `called_exports`.
- **Scoped commands (round2-2, round2-21, `code.download-exec` v4).** A wrapper stored as a
  property (`{ run }`, `exports.run = run`, a class field) is followed through that
  property's method calls. Another object's member of the same name (`argv.run`) no longer
  hands the wrapper on. A `bin` command's global install also counts through npm's
  environment (`npm_config_global`, `npm_config_prefix`, `npm_config_location=global`) and a
  substituted `--prefix` (round2-11).
- **Command start (round2-9, round2-16).** Round 1's bounds cut a command after a long prefix
  (a 1,025-character value, nine assignments, 17 flags). The bounds are gone, and the prefix
  is linear because none of its parts runs over a command's start.

Not measured on live data (the fix loop runs no replay). Fingerprint v9 can name fewer files
than v8 for listing-only install code (round2-20, intended) and more for built reads
(round2-7). round2-18 and round2-21 only remove findings, and the rest only add. Details:
[stages/ast.md](../stages/ast.md#review-round-2-of-the-fix-loop-2026-12-24).

## Addendum 2026-12-24: Review round 3 of the fix loop (fingerprint v10, `npm.install-download` v19, `code.download-exec` v5)

A review of round 2 found more of the same in its install-code changes:

- **Fingerprint v10 (round3-7, round3-15, round3-20).** v9 read only a path written in the
  read's own call, so a path held in a name (`const p = path.join(__dirname, "pay.dat")`), a
  relative literal (`"./pay.dat"`, read from the package root where a hook runs) and
  `` `${__dirname}/pay.dat` `` were still "unchanged". It also named every data file beside
  the install file for any built read, a fixed `path.join(__dirname, "..", "package.json")`
  included, and re-read overlapping matches.

  Options considered:
  - Every data file in the package for any read. Rejected: U9-6's volume.
  - Reading a path's value through names and templates, and naming only the directory its
    fixed head reaches.

  **Decision:** the second. A built read names the data files of the directory its path's
  fixed head reaches (`templates/`, the root for `..`, the file's own for `__dirname`), a
  name the file declares is read through (two deep), a relative literal is the package
  root's, and a fully fixed path names its one file. Reads are scanned once, in order.
  `GATES_VERSION` 12. Known limits: a path from a function's parameter, `process.argv` or the
  environment.
- **Self-loads and own-name loads (round3-9, round3-10).** A self-load through a `const`
  (`const me = "./spaces.js"; require(me)`) or a path chosen among several, one of which
  names a data file, now reaches every export; a chosen path is a data file's only when each
  of its strings is. `_Own` resolves an own-name load through the manifest's `exports`
  (strings, subpath maps, conditions, arrays, `*` patterns; every target), and `exports` it
  can't read count every export.
- **Scaffolders (round3-22).** A `bin` command's `--prefix` substitution is global only for a
  home or system place (`$HOME`, `${os.homedir()}`, `$(npm root -g)`), not the user's
  project (`${targetDir}`, `$PWD`).
- **Methods (round3-19).** A member read of a method's name on another object (`if
  (argv.run)`, `stats.run += 1`) no longer hands a stored wrapper on.

Not measured on live data (the fix loop runs no replay). round3-7, -9 and -10 only add inputs
or findings; round3-19, -20 and -22 only remove them. Details:
[stages/ast.md](../stages/ast.md#review-round-3-of-the-fix-loop-2026-12-24).
