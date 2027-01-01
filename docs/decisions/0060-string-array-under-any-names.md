# 0060: javascript-obfuscator's string array is recognised whatever its names are

**Date:** 2027-01-01
**Status:** Accepted. Not deployed (branch `step4-hunt3`).
**Code:** `rules/string_array.py` (new), `rules/static.py` (`static.obfuscated` v4),
`ecosystems/npm/rules/install_code.py` (`npm.install-script-obfuscated` v4, the same test). `lang.fold` is unchanged.
Tests in `tests/rules/test_string_array.py`, `test_capability_rules.py` and `tests/lang/test_fold_numbers.py`.

## Context

`updated-license-checker@1.0.0` (OSV `MAL-2026-22535`, live 2026-12-17) scored 0. It is
`license-update-checker@1.0.0` of [decision 0045](0045-small-rules-for-live-misses.md) again, with the same server,
now run through javascript-obfuscator with its `mangled` names (`a`, `b`, `c`). `static.obfuscated` counts `_0x1a2b` names, which are
only the tool's default. The install rule already knew one renamed shape, the rotation loop of an unminified file.

## Decision

1. **Read the tool's structure, not its names.** The tool moves a file's strings into one array. Three parts of that
   stay the same under every name setting:
   - the array's function, which replaces itself: `function c(){const Z=[...];c=function(){return Z;};return c();}`,
   - the lookup, a number less a constant: `a=a-0x1ac;const e=c();let f=e[a];`,
   - the rotation: a `try` in a loop, at least three `parseInt(f(..))/N` in one sum, then `g.push(g.shift())`.

   **The array's function and one of the other two are needed,** and a lookup only counts when it calls that very function.
   Each part is also read as terser and esbuild rewrite it, the lookup also as `return t-=428,c()[t]` and `c()[t-=428]`.
   Names can have any length: in a file with the array's function, long ones are made short before the rest is looked for.

   **A lookup also needs the tool's own kind of array and constant.** A table that hand-written code builds once and reads at an
   offset has both parts too (`c=c-32;const t=table();return t[c]`). So the array has to be written out with a string, or an item
   of another array, at its end, and the constant has to be 0, at least 100, or arithmetic. All 618 lookups read from
   stored files of the tool had such a constant: 100 to 600 in 585, 0 in 6, arithmetic in 27.
2. **Same finding as before.** `static.obfuscated`, MEDIUM, weight 3, LOW through `npm.obfuscation-only` for a new
   package with a declared origin and no other signal. It is only looked for where the `_0x` count decided nothing, so a file
   has one finding. The install rule runs the same test (HIGH). Its older rotation pattern stays, for a file
   whose array lies past the 256 KiB kept.
3. **The snippet ends with the hidden strings that say something:** URLs, `.php` paths, four numbers in a row, shells,
   `child_process`, credential files. The array is read as written or in the tool's base64, with or without `\x` escapes. For this package:
   `'/getRule.php', '98, 103, 49, 235', 'http://'`. They are not in the explanation, because Stage 2
   compares explanations to tell a new match from the release before's. For the same reason the explanation is a count of
   `_0x` names and a fixed note that the comparison leaves out: a product that only changes its names has no new match.
4. **`lang.fold` needed no change.** It has read `(n - 0x25 + 0x100) % 0x100` on numbers that become an
   address since 0045, and on numbers that become text since 0057. Tests now pin the second.

## What the address still needs

The finding shows the four numbers, not `198.12.66.61`. Stage 3 can't fold it here: the numbers, `split`,
`map` and `join` are all lookups into the array, and the numbers go through a property of an object too. Reading them takes the
rotation's sum worked out and every lookup replaced before Stage 3 parses the file. That would open every
obfuscated file to all of Stage 3's rules, commercial ones included, so it is a change of its own with its own benign cost.

## Evidence

The rule ran over stored tarballs (read as data, one release a package), and every match was looked at:
its description, its README and the strings of its array that can be read, not all of its code. All numbers are from the
build after review. The first count of updated packages, 178,556, was wrong: two passes overlapped and one had stopped at
30,000, so 159,911 different packages had been read, two of them not to the end. This pass has no limit and no timeout.

| Packages | Match | Would be reported | Ordinary product | Malicious |
|---|---|---|---|---|
| 58,576 new ones, all that are stored (2026-12-17 to 12-31) | 10 | 8 | 9 | 1, `updated-license-checker` |
| 25,000 at random, new and updated | 7 | 1, also in the row above | 7 | 0 |
| 194,716 updated ones, all that are stored (7,735 more have lost their tarball; 55 over 16 MB, or placeholders, were left out) | 46 | see below | 46, by what can be read | none found |

- **The package itself** goes from score 0 to 3, reported (`funnel replay`, offline).
- **No other malicious release turned up.** The nine other new ones are `easepush`, `@metaroad/webrtc`, `@hfyidu/uni-vswiper`,
  `mgtbcli`, `@yappkit/back-module-ws`, `zen-sly-cli`, `@omni-ward/sdk-web` and `-react-native`, and
  `@ohos-ports/appium-device-farm` (reported before too, for its install hook). Eight have strings that fit what they say they are. `zen-sly-cli`'s
  strings are RC4-encoded and weren't read. Its README describes a deployment tool and the obfuscation itself.
  Among the updates, four kinds weren't read either: `schwamm-builder` (message builders for a WhatsApp library) cuts its strings into pieces
  of three characters, and the strings of the `sheetxl` packages (a spreadsheet) and of `wsper-js` (a scraper toolkit, reported
  before at rank 3) don't decode. "None found" means none among what could be read.
- **Cost: about 1.0 to 1.3 benign review items a day.** New packages: 6 in 14.4 days, 0.4 a day. Updates: in all stored
  releases of the packages that matched, 8 releases of 5 packages have a match the release before lacked (`@opengis/fcore` three
  times, `@sankhyalabs/ezui` twice, `@signetsentry/cli` and `/react-native`, `@cashfreepayments/precheckout-js-sdk`). Five more, without
  `wsper-js`, have no stored release before them, so they may or may not be new (`kline-orderbook-chart`, `@officesdk/officesdk-plugin-dsh`,
  `@revrag-ai/embed-angular`, `@rtzh/gy-cesium`, `@lingjingai/scriptctl`). One release a package was scanned, so a package that began
  to obfuscate in a release not drawn can be missing: the real number can be higher.
- **The structure is as complete as the names.** In some 28,000 of these packages, every one of the 431 files that
  had `_0x` names and the tool's modern array was also found by structure alone. Three files of the tool's old
  version were not.
- **DataDog, tuning half only:** of 957 samples (those with an archive of at most 300 KB; 768 larger ones were not read), 5 match and had no
  finding of `static.obfuscated` before: `analytics-browser`, `qdrant-js`, `tailwin`, `vite-tsconfig-log` twice. The first three were
  already known to the install rule.
- **The lookup as terser inlines it:** of 879 files with the array in the packages matched, 20 had been found by their rotation alone, and
  now have their lookup too. No file was lost or added.
- **Speed:** 0.57 s of CPU for 150 MB of code in 23,276 files, 0.33 s before. Crafted files of several MB take about a second.

## Options not taken

- **A narrower condition** (an install hook, or network or process use beside it). The cost is about one item a day, so none
  is needed. Either would lose the package this was written for: it has no hook, and no other finding.
- **One part alone.** The rotation is as telling as the pair, but the tool always writes the array's function with it.
- **Teaching `decoded_strings` the new shape,** so that `known-signature`, the channel rule and the browser rule see these
  strings too. Those are three more rules to measure.

## Consequences

- **Not seen:** output with the string array switched off, the tool's older versions under other names (their array is a
  plain variable; the only stored example has `_0x` names), an array edited by hand after the tool, and code held inside a
  string of another file. A lookup alone, without the rotation, is not seen when its constant was edited to 1 to 99.
  An array of RC4-encoded strings, of strings the tool has cut into pieces, or a long one that a minifier wrote as `'a.b'.split('.')`, is
  recognised, but nothing it hides is shown.
- **Still taken for it:** a hand-written table of strings, built once and read at an offset of 100 or more. None was found.
- **An established package that starts to obfuscate with short names** is now MEDIUM once, as with `_0x` names.
- A new package's product code without a declared repository or homepage is reported from this alone.
