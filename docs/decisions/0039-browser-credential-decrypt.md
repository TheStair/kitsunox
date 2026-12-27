# 0039: A file that decrypts the browser's saved cookies or passwords

**Date:** 2026-12-26
**Status:** Accepted (the owner chose to build it, 2026-12-25; candidate A of the devlog entry
"The loop's two measured regressions, and what sysverify would need").
**Code:** `rules/browser_credentials.py` (`static.browser-credential-decrypt` v1, a Stage 2
file rule, registered in `rules/static.py`'s `RULES`); tests in
`tests/rules/test_browser_credentials.py`.

## Context

`sysverify@2.0.10` (DataDog, OSV-labelled, B follow-on, tuning half) ships
`bin/chrome_cookies.ps1`: it reads Chrome's and Edge's `Local State`, takes
`os_crypt.encrypted_key`, unprotects it with DPAPI (`[Security.Cryptography.ProtectedData]::
Unprotect`), copies the profile's `Cookies` database, decrypts each `v10` value with
AES-256-GCM for the OpenAI and ChatGPT domains and prints the cookies as JSON. Step 4 scored
the release 3 (`static.sensitive-path`, `static.process-exec`, `static.network`, all LOW and
in `GENERIC_LOW`): not reported. `static.sensitive-path` sees `Local State"` and `Login
Data`, but alone those names are ordinary (LOW since its v2: benign 2.0% / 1.6% of first
releases), and Stage 3's credential words only count a JavaScript read that reaches the
network.

Every Chromium credential stealer has to name the same chain, whatever its language: where
the master key is (Windows: `Local State`'s `os_crypt.encrypted_key`; macOS: the `Chrome Safe
Storage` keychain item; Linux: the secret service's `Safe Storage` entry or the fixed key
`peanuts`), what unprotects it (DPAPI; `security find-generic-password`; libsecret / KWallet;
PBKDF2 with the salt `saltysalt`), and the store it opens or the cipher it decrypts values
with (`Cookies`, `Login Data`, `Web Data`, `encrypted_value` / `password_value`, AES-GCM behind
a `v10` / `v11` prefix, AES-128-CBC). Each part alone is common; the three together in one
file are what a cookie or password stealer is.

## Options

1. **Raise `static.sensitive-path` for browser stores.** One name is not the chain: a
   browser launcher, a profile copier and a list of stores all name `Local State` or `Login
   Data`. It was MEDIUM until its v2 and too noisy.
2. **A Stage 3 flow (credential file read reaching the network).** JavaScript only, and the
   sysverify script is PowerShell that prints to standard output: nothing reaches a network
   call in the file.
3. **A Stage 2 file rule for the whole chain in one file (chosen).** Language-agnostic
   (PowerShell, Python, shell, batch, C#, Go, JavaScript, or any text Stage 2 reads), cheap,
   and its explanation is one sentence a reviewer can check against the snippet.

## Decision

`static.browser-credential-decrypt` v1, **MEDIUM, weight 3**, one finding per file, when one
file names a master key (`KEY`), what unprotects it (`UNPROTECT`) and a credential store or its
decryption (`STORE`) together: an unprotect and a store within 16 KiB of a master key's
mention, and for `Local State` its key field (`encrypted_key` or `os_crypt`) too. A decryptor
keeps them in a few kilobytes (sysverify's span is about 1 KB). The measurement below made
"together" the rule for every file, not only bundles: a 200 KB app file named `local state`,
`encrypted_key` and `dpapi` in an error classifier and "sealed with DPAPI / AES-256-GCM" in
UI strings 150 KB later. The explanation: "This file decrypts the browser's saved cookies or passwords. It
names Chromium's whole decryption chain: the master key (...), what unprotects it (...) and
the credential store or its cipher (...)", each part by a fixed label (not the matched text),
so a release that keeps the chain has the same explanation and Stage 2's "not new" applies.
The evidence is the file and line of the unprotect call (`ProtectedData]::Unprotect`,
`CryptUnprotectData`, `find-generic-password`), else the first unprotect, key or store
mention.

- **Cheap evasions read through.** Case (every pattern ignores it: Windows paths and
  PowerShell do), escaped or doubled separators (`Network\\Cookies`, `Network/Cookies`),
  adjacent literals joined with `+` or nothing (`"Local " + "State"`, `"Crypt" +
  "UnprotectData"`), and base64 string literals and XOR string tables through Stage 2's own
  decoder (`rules.signatures.decoded_strings`, as `static.known-signature` reads them). No new
  decoder. The joined and decoded strings are read only in a file of at most 256 KiB whose
  text as written lacks a part but names a master key, its key field or what unprotects it
  (`GATE`); there the parts count anywhere in the file (a decoded string has no place), and
  the explanation adds a note that the file hides part of the chain. A file that hides all three leaves a search
  nothing to start from: Stage 3's `code.folded-indicator` (folded `Local State"` and `Login
  Data` are `sensitive-path` patterns) and `code.decoded-payload` read JavaScript's folded and
  decoded strings.
- **Bundles.** Over 256 KiB only the text as written is read. The 16 KiB window keeps a
  bundle of unrelated libraries (a JWE library's `encrypted_key` and `A256GCM`, a token
  cache's DPAPI, a launcher's `Local State`) from adding up to a chain.
- **Benign shapes stay MEDIUM.** Cookie-export libraries, browser-automation session import,
  password-manager importers and forensic tools carry exactly this chain. They are rare, and a
  package that decrypts the user's browser secrets is what a reviewer should see whatever its
  purpose: the finding says what the file does and claims no malware. They are not lowered by
  name or purpose (a stealer can call itself a cookie exporter). Stage 2's generic demotions
  still apply (`stages.static._demoted`): LOW, weight 1, in documentation, tests and examples
  that nothing loads, and LOW when the previous release's file at that path (or, for a file
  under a new path, any of its files) already had the same chain. So a cookie library's
  routine release is not reported again; a new package, a new file or a newly completed chain
  is.
  Measured below: all 16 live packages it fires on are such tools, at 0.7 to 1.4 new reports a
  day. If the owner finds that too many, the lever is scoring, not the rule: in `WEAK_ALONE`
  it would report only with another MEDIUM or a score of 6, and sysverify (three generic LOWs,
  capped at 3, plus 3) still reports.
- **Not "always new".** Unlike `static.known-signature` the rule is not in `ALWAYS_NEW`:
  shipping the same decryptor again is no new behaviour, and the follow-on pass (Stage 4) is
  not changed here.

## Consequences

- `sysverify@2.0.10`, read through the evaluation's own sample reader
  (`StaticRules.sample_files`, offline) and Stage 1 + gate 1 + Stage 2
  (`evaluation.static_eval.analyse_sample`): `static.browser-credential-decrypt` MEDIUM 3 at
  `bin/chrome_cookies.ps1` line 31, score 3 -> 6 (`REPORT_SCORE`): reported.
- Benign cost, live (not a replay): every tarball of the 55 runs in step 4's replay copy
  (`/srv/kitsunox/scratch-step4/replay/data`, 2026-12-17 to 12-20, 67.74 feed-hours; 140,819
  tarballs Stage 2 read or fetched as bases, 20.2 M files), each as a new package through
  Stage 2's path step. The rule fires on 52 tarballs of 16 packages (MEDIUM in 50; LOW in the
  documentation of `omowright`). Every one is a real Chromium cookie or credential decryptor:
  AI-agent browsing skills that import the user's browser session (`omo-ai`'s
  `cookie_crypto.py`, `getalfred`, `marketing-cli`, `api-anything`, `@overdeck/contracts`),
  a curl-like client with browser cookies (`@gunish-goyal/zurl`), check-in automation
  (`@zjk01/dsh-connect-all`), web-AI wrappers (`webai-provider`'s `browser_auth.cpp`,
  `cortico-world-netease-play`), remote-control servers (`@infinyt/1remote`,
  `@infinyt/cangthanhtai`), and Cursor account tools reading Cursor's DPAPI-sealed tokens
  (`cursor-switch`, `mapigate`, `chatccc`). Against each release's previous version (when the
  copy has it): 18 tarballs are only bases, not releases of the window; 30 releases ship the
  file unchanged (not read) or keep the same chain (LOW, "not new"); **2 are MEDIUM** (the new
  packages `zurl@5.0.0` and `@zjk01/dsh-connect-all@0.1.0`) and 2 more may be
  (`@sleds/cli@0.1.133`, `cursor-switch@1.2.2`: their base is not in the copy). So 2 to 4
  reports in 2.82 days, **0.7 to 1.4 a day**, about the brief's budget of 1 a day for a new
  MEDIUM. The first build also fired on `dsh-connect-doubao-plus@1.7.0` and 1.7.1 (the
  far-apart shape above); the window removed both and nothing else.
- Not measured: the DataDog benign samples and tuning half at rule level (the collector ran
  ticks back to back with a cold Stage 3 cache, so no DataDog run was started), and an offline
  replay.
- Cost: one lower-cased copy of the text and one case-sensitive pass of `GATE` for every
  file (0.07 s on a 12 MB bundle with none of its words; `static.sensitive-path` 0.03 s); a
  bundle that names a master key and a gate word pays the full patterns (about 2 s on 12 MB).
- Known limits: a part written with escapes (`Login\x20Data`) or split across a variable
  (`const a = "Local "; read(a + "State")`) in a non-JavaScript file is not joined; a part only
  in a decoded blob below `decoded_strings`' 16 characters or behind gzip is not read; Firefox
  (`logins.json`, `key4.db`, NSS) and Safari (`Cookies.binarycookies`) are other chains, not
  covered; a decryptor spread over several files (the key in one, the store in another) is
  not one file's chain.
- Not changed: `static.sensitive-path` (still LOW; it fires beside this rule on the same file,
  inside the generic LOW cap), Stage 4's follow-on sets (`FOLLOW_ON_COMPANION` could carry this
  rule onto unchanged follow-ons; a Stage 4 change for later).

## Addendum: review fixes (2026-12-26, before the rule shipped)

A review of `d2604d9` (scripts in the session's scratch) found four problems; the rule keeps
v1 (it was never deployed).

- **Two regexes backtracked quadratically on runs of spaces** (`ProtectedData\s*\]?\s*(?:::|\.)`
  in `UNPROTECT` and `CALL`, and the joint `(["'])\s*\+?\s*\1`): `"ProtectedData"` and 40,000
  spaces took 5.9 s, about 250 s at 256 KiB and an hour for one pass over a 1 MB bundle, with
  no time guard in Stage 2. Each `\s*` is now followed by a token it can't match
  (`\s*(?:\]\s*)?`, `\s*(?:\+\s*)?`); `test_whitespace_runs_take_linear_time` runs 200,000 to
  1,000,000 spaces in well under a second.
- **Padding was an evasion.** 17 KB of comment lines between the key and the unprotect call
  (or the call and the store) gave nothing in a file of any size: past 16 KiB `found_near`
  gave nothing, and in a file of at most 256 KiB `found_hidden` gave nothing because the text
  as written named all three parts. So did 2,100 `dpapi` words before the chain (beyond the
  2,000 positions read). *Options:* (a) a wider window (padding is still free); (b) the parts
  anywhere in a small file (the first build's `dsh-connect-doubao-plus` false positive
  again); (c) **the parts only a decryptor names, at any distance (chosen)**: `STRONG_KEY`
  (`Local State` with `os_crypt`, a browser's `Safe Storage` item such as `Chrome Safe
  Storage`, `peanuts`),
  `STRONG_UNPROTECT` (`ProtectedData]::Unprotect`, `CryptUnprotectData`,
  `find-generic-password`, `saltysalt`) and `STRONG_STORE` (`Network\Cookies`,
  `encrypted_value`, `Login Data`, `password_value`, `card_number_encrypted`), searched in the
  lower-cased text as written, in a file of at most 256 KiB also in its joined and decoded
  strings, and in a larger file that names one of them also with its literals joined. The
  ordinary words (`dpapi`, AES-GCM, a bare `/Cookies`, libsecret, `encrypted_key`, an
  Electron app's own `Safe Storage` item) still need the 16 KiB window, so an error
  classifier's `dpapi` and UI text's "AES-256-GCM" stay apart. The first build of this change
  took any `Safe Storage` and `Local State` with `encrypted_key`: on the replay slice it fired
  on `dsh-agy-link`'s 770 KB `CHANGELOG.md` (prose "local state", "Antigravity Safe
  Storage", `find-generic-password`, `Login Data` far apart; LOW as documentation), so only a
  browser's item and `os_crypt` count at any distance.
- **Literals of mixed quotes weren't joined** (`"Local " + 'State'`); the joint now takes
  either quote on each side. PowerShell's `-f` and `-join` are not read: a string-building
  evaluator is beyond a text rule, and the docs never claimed it (now a known limit).
- **Padding past 256 KiB turned joining off.** A larger file is now joined when it names a
  part only a decryptor names (cheap test first: `names_strong`), for the strong parts; it is
  still not decoded.

*Consequences.* sysverify's script still fires at line 31 (score 9 with decision 0040's rule),
and the padded, decoyed, mixed-quote and padded-then-joined variants fire
(`tests/rules/test_browser_credentials.py`). Cost: about +0.3 s on a 12 MB synthetic bundle
with a gate word, +0.4 s on an 11 MB binary that names `Local State` (4.64 -> 5.05 s, most of
it the window's search, as before). Benign cost, live: the old and the new rule on every file
that passes `GATE` in the 1/8 slice of step 4's replay copy (17,574 tarballs, 3,289 files):
the new rule fires on 3 more files, all compiled copies of real cookie decryptors
(`@webai-provider/browser-auth` 3.2.4 and 3.2.5's `webaiprovider_browser_auth_native.node`,
the addon built from the `browser_auth.cpp` the rule already fired on, and
`@plori/cli-darwin-x64@0.7.11`'s `bin/plori`, a CLI with a Chrome cookie import), and Stage 2's
path step gives none of the three a match (binary files): **0 new reports**. The first 5,000
tarballs of the whole copy (before the tightening, which only removes fires): 0
differences. The 72 files the first build fired on in the whole copy: the same 70 fire, and
`dsh-connect-doubao-plus` 1.7.0 / 1.7.1 still give nothing.

## Addendum: measured at `6c84787` (2026-12-26)

The rule as shipped to review (strong parts at any distance), on every tarball of step 4's
replay copy and the DataDog samples (devlog 2026-12-26, "two rules for the sysverify shape").

- **The rate above was wrong on two counts.** The copy's 55 runs are 55.24 feed-hours, not
  67.74 (the replay summary's own `feed_hours`; the 51 runs step 4 replayed are 50.47). And
  `@sleds/cli@0.1.133` and `cursor-switch@1.2.2` never reach Stage 2: gate 1 dropped both
  (`g1:drop:no-signal:clean`), and their tarballs are in the copy only as the next release's
  base.
- **Live, against step 4's own decisions** (`final-36ce583`, the 51 runs): 3 releases become
  reports, each its own review item: the new packages `@zjk01/dsh-connect-all@0.1.0` and
  `@gunish-goyal/zurl@5.0.0` (MEDIUM; step 4 dropped both at gate 3 with 3), and
  `@infinyt/1remote@3.0.81`, whose LOW "not new" finding (weight 1; the rule is not in
  `GENERIC_LOW`) takes a LOW-only score of 5 to `REPORT_SCORE`. **1.43 items a day** (0.95 from
  the MEDIUM findings). All three are real cookie decryptors. The whole copy as new packages:
  52 tarballs of 17 packages (`@dezignerdrugz/first-steps-forward`'s Chromium cookie import,
  adapted from T3 Code, is new with the strong parts).
- **DataDog `baseline-1217`:** 0 of the 879 benign samples with files (of 1,306); 5 of the
  tuning half's 1,725 malicious: `sysverify@2.0.10` (step 4: 3, not reported) and
  `pgserve@1.1.11`-`1.1.14` (`scripts/check-env.js`: `peanuts`, `saltysalt`, `Login Data`,
  AES-128-CBC; step 4 already reports all four). The held-out half was not read.
- **Lever, not pulled:** adding the rule to `GENERIC_LOW` (its LOW is a "not new" or docs
  demotion, like `static.sensitive-path`'s) removes the `1remote` item and leaves 0.95 a day;
  sysverify is unchanged (its finding is MEDIUM).

## Addendum: the LOW in `GENERIC_LOW`, the evidence in code (v2, 2026-12-27)

The two changes the measurement above recommended (devlog 2026-12-27, "the sysverify rules'
two levers pulled").

- **The lever is pulled.** `static.browser-credential-decrypt` is in `core.scoring.GENERIC_LOW`.
  Its LOW is always one of Stage 2's demotions (the previous release's file had the same chain,
  or the file is documentation, a test or an example nothing loads), the same kind as
  `static.sensitive-path`'s LOW, so it shares `GENERIC_LOW_CAP` with the other generic file
  rules. The MEDIUM is unchanged and counts in full (and still reports a version on its own).
  `@infinyt/1remote@3.0.81`: its step-4 findings (four generic LOWs capped at 3, plus
  `static.exfil-endpoint` and `static.shell-startup`, 5) with the rule's LOW now score 5, not
  reported (`correlate.decide` on the replay's record). Live this leaves the two MEDIUM items,
  **0.95 a day**; `sysverify@2.0.10` is unchanged (sample reader, Stages 1-3: both rules
  MEDIUM, score 9).
  *Options:* `WEAK_ALONE` for the MEDIUM (rejected above: it would hide the new-package
  decryptors), or **`GENERIC_LOW` for the LOW (chosen)**: it changes only the demoted finding.
- **The evidence is code (rule v2).** v1 showed the unprotect call nearest the key, a comment
  included: `getalfred@0.11.0`'s `scripts/browser.ts` showed line 22 (`// the import's one
  \`security find-generic-password\` ...`) instead of the `execFile('/usr/bin/security',
  ['find-generic-password', ...])` at line 216, and `marketing-cli@0.7.0`'s cookie providers a
  comment naming `saltysalt` or `find-generic-password`. v2 looks, in order, for code naming
  the call, an unprotect, a key, a store, then a comment's call or unprotect word (a comment:
  a line that starts as one, a `//` after code, a `/* */` or `<# #>` block that opens its line
  within 4 KiB). Only the line shown changes, never whether the rule fires or its explanation
  (so "not new" still compares the same text). On the 70 files the rule fired on in step 4's
  replay copy, 5 moved from a comment to code (`getalfred` 0.10.0 and 0.11.0 to the call,
  `marketing-cli`'s three providers to the `pbkdf2Sync(password, 'saltysalt', ...)` call or
  the `Safe Storage` item), 65 are unchanged, and the cost is the same (`1remote`'s 2.6 MB
  bundle 0.99-1.06 s at v1, 1.07-1.10 s at v2, alternated beside a tick; `@sleds/cli`'s 2 MB
  bundle 0.88-0.91 s and 0.80-0.88 s). The first v2 build read a glob's `"src/**/*"` as an
  open block comment and moved `@sleds/cli`'s evidence off its call; a block now counts only
  when its `/*` opens the line (`test_the_evidence_is_code_not_a_comment_naming_the_call`).
