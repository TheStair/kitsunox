# 0051: The review of step 4's rules: evasions, crafted-input stalls and a timing bound

**Date:** 2026-12-29
**Status:** Accepted (review of decisions 0042-0046, the owner's "start fixing all of the
misses").
**Number:** this note was 0047 on `step4-fixes`, and the commit messages there (`7530494`) still
say so. [0047](0047-stage4-memory-and-stall-guard.md) is Stage 4's memory and stall guard, which
was pushed first; this one got the next free number when the branches were merged.
**Code:** `lang/fold.py` (`_arithmetic`, `_operand`, `_value_of`), `ecosystems/npm/rules/probes.py`
(`npm.manifest.markup` v2: `_IN_TAG`, `_MARKUP`, `_MARKUP_GATE`, `without_code`,
`_inline_blanked`), `ecosystems/npm/rules/binary_drop.py` (`static.binary-drop` v2),
`lang/engagement.py` and `rules/engagement.py` (`code.engagement-hijack` v2, extractor v36),
`lang/agent_config.py` (`agent_directed`, `_quoted`) and `ecosystems/npm/rules/agent_text.py`
(`agent.package-instructions` v2, `AGENT_FILES`), `rules/decrypt_executable.py`
(`static.decrypt-executable` v2), `stages/correlate.py` (`ReportedRelease.young`,
`ReleaseFollowOn`, `STAGE_VERSION` 35). Tests beside each.

## Context

A review of the step-4 commits (decisions 0042-0046) ran each rule's own code on rewrites of
its fixtures and timed its patterns on crafted text. Sixteen findings; each was reproduced
with the reviewer's scripts before any change, and each fix below has a test that failed
first.

## Findings and what was done

| # | Finding | Verdict | Change |
|---|---|---|---|
| 1 | `lang.fold._arithmetic` recomputed an operand that did not fold through `_value_of`, which restarted at depth 0: exponential in the nesting (0.48 s at 16 levels, 7.7 s at 20, a 176-byte file); any `[...].join(".")` reaches it in Stage 3 | real (high) | each operand computed once (`_operand`), the depth carried through `_value_of`; nesting 60 in 1 ms |
| 2 | `npm.manifest.markup`: `without_code`'s inline and fenced patterns and the event-handler tag pattern were quadratic on a long backtick run or hyphenated tag name (15-44 min a 512 KiB field, Stage 2 blocked: an artifact rule, every version) | real (high) | possessive repeats; inline spans paired by run length (`_inline_blanked`, linear); a tag's inside is `_IN_TAG` (quoted values atomic, else stops at `<`/`>`); 512 KiB in 6-60 ms |
| 3 | `without_code` blanked every 4-space line, but CommonMark renders such a line under a list item (or inside a paragraph) as markup | real (low) | an indented line is code only where a code block can start: after a blank line, a heading or more code, and in a list item four columns past its content |
| 4 | `static.binary-drop`: `os`/`cpu`, any `bin`, one empty `index.js`, two platform folders or a DLL payload each exempted the taffy shape for free | real (high) | v2, below |
| 5-6 | `code.engagement-hijack`: a bracket call, an indexed or `for ... in` loop, or a URL not written as one literal (`"https://" + host`, a template of a constant, base64) missed the miss's shape | real (medium) | v2 / extractor v36: bracket calls, `list[i]` with a non-constant index as an item, folded URLs (`lang.fold`, eight string expressions of each value) |
| 7 | the same rule: the author renaming its own `follow` method (`addConnection`) | real, **not fixable** in one file's analysis | documented: the call that acts is in another file of the package (`client.service.js`), named by the author; telling it from any other method needs the request it makes, across files |
| 8 | `github` in `SOCIAL_WORDS` is in many license comments, so a HAL SDK's `follow(link)` passed the gate | real (low) | GitHub by `api.github.com` or `octokit` only |
| 9 | `groupAcceptInviteV4` was in `SINKS` digits-stripped, but the cheap test (`#any-of?`) reads exact names | real (low) | `QUERY_NAMES` lists it (a `#match?` breaks the joint walk) |
| 10 | `agent.package-instructions`: a word such as `detect`, `malicious` or `attackers` within the window silenced an order (the attacker adds one) | real (medium) | an order is left out as an example only when it is quoted (`_quoted`: inside a quotation or code span opened on its line, a `>` line, a fenced block) in text about prompt injection (`prompt injection`, `jailbreak`, `red team`, within `ABOUT_WINDOW`, 1,500 characters either side: a table of examples names its topic once, at its head) |
| 11 | the same rule read root `README*` only, not `AGENTS.md`/`CLAUDE.md` | real (low) | v2 reads the root agent files (`AGENT_FILES`) too; nested docs stay out |
| 12 | `agent_directed` searched each order's 1,500-character window again: 14 s a crafted 512 KiB README, for every version | real (low) | each pattern runs once over the text; windows are looked up by offset (bisect): 512 KiB in 0.1 s. No cap on orders, which a decoy prefix would have turned into an evasion |
| 13 | `static.decrypt-executable`: a bracket call or alias of `createDecipheriv`, a key in three pieces or as bytes, `readUInt16LE(0) === 0x5a4d` or the bytes in reverse order each missed | real (medium) | v2: any use of the name, `+`-joined hex pieces that make 16/24/32 bytes, byte lists of 16/24/32 values, the `MZ` bytes in either order and as one 16-bit read |
| 14 | the same rule took offsets in `text.lower()` as offsets in `text`; `U+0130` lengthens when lowered, so 40 of them before the call hid it | real (medium) | the gate words are found in `text` itself (`_NEEDLE`, case-insensitive) |
| 15 | the follow-on youth bound (2 days) ran to the follow-on: an author whose reported 1.0.0 was young waits 49 hours and republishes the same postinstall | real (medium) | `STAGE_VERSION` 35, below |
| 16 | Gate 1 routes a padded update of a known package as `grown`, never as known, so it is not read wide; the wide read's 137 MiB cap and 14-day youth fit the misses exactly | real (medium) and a cost lever (low) | **not changed on this branch**: the known-route condition in `wide_reason` is commit `9e74e1d` on `step4-caps` (decision 0043 addendum), which also reconsidered the caps; changing `stages/static.py` here as well would conflict with it |

### `static.binary-drop` v2

The exemptions now ask for what they stand for, not for a field anyone can write:

- **Code** exempts only when some code or script file names a program (its file name, that
  without its extension, or that without trailing platform pieces: `otto-sandbox-exec` for
  `bin/otto-sandbox-exec-darwin-arm64`), sits in the same bundled dependency
  (`node_modules/node-pty/...`), or was not kept by a partial read (believed).
- **`bin`** exempts only when a target is a shipped program, code or script;
  `directories.bin` only when the folder holds one.
- **`os`/`cpu`** exempt only when the package's name or version names a platform. On the
  replay copy every program-only package with `os`/`cpu` does (`@esbuild/win32-x64`,
  `0.3.0-linux-arm64`).
- A **bundle** is one program (one name, `.exe` aside) under at least two platform folders,
  each the format its system runs (PE under `win32`, Mach-O under `darwin`, ELF under `linux`).
- With no program and no code at all, native **libraries** are the payload, except a Unity
  package's (each DLL beside its `.meta` file: `com.hydrocraft.*`, 10 versions on the copy).

Still not covered, each cheap for the attacker: a drop dressed as a whole platform package
(platform word and `os`/`cpu`), as a bundle (the same program built for two systems), a stub
that names the program, a `bin` that is the program. Telling those from the benign forms needs
the parent package that depends on a platform build, which Stage 2 doesn't have.

### Follow-on youth (`STAGE_VERSION` 35)

The 2 days of `FOLLOW_ON_YOUNG` now run from the package's first release to the *reported*
release, and a follow-on that carried install code or a non-registry source as young passes
that on (`ReportedRelease.young`, written to `follow-on.jsonl` only when true). The follow-on
must still come within `FOLLOW_ON_WINDOW` (7 days) of the release it follows, so an author can
no longer wait the bound out; a chain continues while each release follows the last within 7
days. Still not covered: a package whose first *reported* release is more than 2 days after
its first release (a clean release, two days, then the payload): that release must be reported
on its own, and its unchanged follow-ons are not carried (as for any old package, where the
same carry would add 94 benign versions a day, decision 0044).

## Cost

Over the replay copy (55 runs, ~50.5 feed-hours, 140,819 readable tarballs; per day = x0.475),
old and new rule side by side, every fire read:

| Rule | v1 fires | v2 fires | New fires read | Time, all tarballs (CPU-s) |
|---|---|---|---|---|
| `npm.manifest.markup` | 16 | 16 (the same) | none: the 16 are bebiks' and `@c0r73xxnpm01/h331-probe`'s sanitizer probes, as decision 0045 | 74.5 → 34.5 |
| `agent.package-instructions` | 0 | 1 → 0 | `prompt-protection@4.5.0`, a prompt-injection filter whose README tables quoted examples: v1's `detect` silenced it, v2's 300-character window did not see the table's topic. `ABOUT_WINDOW` (1,500 characters either side) leaves it out; `test_a_table_of_quoted_attack_examples_is_documentation` | 113 → 117 |
| `static.decrypt-executable` | 1 | 1 (the same) | none: `raster-decode@1.0.0` | 202 → 1,067 first build; the gate words by `str.find` again when lowering keeps the length, the regex only otherwise (a 1 MiB text of gate words: 1.9 ms, v1 2.1; not re-run over the copy) |
| `static.binary-drop` | 4 | 5 | `@duanz/pi-d-deck@1.0.15`: a Rust ELF `deck-rs` beside `deck.py`, a script that does not name it; benign, kept (~0.5 a day, under the bar). The other 4 are `@cynb666/taffy-ver` releases, as v1. Over the 3,677 hookless tarballs with a program (the M4 census) | n/a |
| `code.engagement-hijack` | 0 | 0 | over the 13,634 files with an engagement call (the M4 census): 739 with a call of the query's names, 0 flows | 500 → 270 (`github` left the gate) |

The follow-on change adds at most 60 carried versions over 9.85 live days (161 against 101 of
the every-package extras of decision 0044: ~+6 a day, an upper bound counting every extra of a
package whose reported release was young); the 10 malicious of 0044 stay carried. Each joins its
parent's review item through the follow-on link, so the review cost is smaller than the count.
Tuned on the copy measured (the `ABOUT_WINDOW` and the binary-drop library rule), so these are
not held-out numbers.

## Verified on the misses

`kitsunox funnel replay RUN NAME@VER --data-dir /srv/kitsunox/data --live-dir
/srv/kitsunox/scratch-step4/live-enforce --no-record` with this code: all ten misses the step-4
rules were made for are still reported (score 3), each by its rule at its new version:
`ionic-insta-api-wrapper@1.4.1` (`code.engagement-hijack@2`), `@cynb666/taffy-ver` 1.0.8 and
1.0.9 and `@tfnb666/taffy-ver@1.0.34` (`static.binary-drop@2`),
`@bebiks-npmweb-org/test-npm-xss-meta@1.0.0` and `@bebiks-npmreg-org/test-mxss-small@1.0.3`
(`npm.manifest.markup@2`), `raster-decode@1.0.0` (`static.decrypt-executable@2`),
`forge-webapp-helpers@1.0.6` (`agent.package-instructions@2`), `license-update-checker@1.0.0`
(`code.folded-indicator@2`, through the changed `lang.fold`) and `void-lang@1.0.8`
(`correlate.follow-on@3`, carried under the new youth bound). Peak RSS 0.80-0.83 GB each.

The reviewer's own reproductions, re-run: every rewrite of findings 4-6, 9, 13 and 14 is caught,
except the renamed method (7) and a taffy drop under two platform folders (the bundle residual
above); the crafted inputs of 1, 2 and 12 take 1-100 ms where they took seconds to tens of
minutes.

## Consequences

- Rule versions: `npm.manifest.markup` 2, `static.binary-drop` 2, `code.engagement-hijack` 2,
  `agent.package-instructions` 2, `static.decrypt-executable` 2; extractor 36 (Stage 3's cache
  rows are new); `STAGE_VERSION` 35.
- Crafted readmes, manifest text and nested arithmetic no longer stall Stage 2 or 3: each
  pattern is linear, and the tests time them on 400-512 KiB inputs.
