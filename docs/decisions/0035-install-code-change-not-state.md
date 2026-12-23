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
