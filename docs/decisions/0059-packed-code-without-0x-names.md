# 0059: Two shapes of packed code without `_0x` names

**Date:** 2026-12-31
**Status:** Accepted. Not deployed (branch `step4-hunt2`).
**Code:** `rules/static.py` (`static.obfuscated` v3), `ecosystems/npm/rules/install_code.py`
(`npm.install-script-obfuscated` v3, which uses the same test). Tests in `tests/rules/test_static_rules.py`.

## Context

`static.obfuscated` counts `_0x1a2b3c` names, which only javascript-obfuscator writes. Two packages of the hunt are
packed by other tools:

- `pixel-shell-assets-c5ee22@1.0.0` (labelled by OSV, reported from that label alone) by JS-Confuser.
- `secure-cookie-validator@1.0.1` (publisher `victorhansen`, 2026-12-21, no label, score 0) has 90 KB of packed code
  on one line inside `validate()`, which ends in `Function('require', <decoded>)(require)`. In 1.0.0 the same line is
  commented out. **It is a wallet stealer.** Decoded in Python as data (two layers of base91, nothing run), it holds
  a script that fetches code from `raw.githubusercontent.com/Algeronstocks/...`, a list of browser wallet
  extension ids, and `http://195.201.202.46/api/service/makelog` with a user key.

## Decision

`static.obfuscated` v3 also matches, at the same severity and under the same exceptions
(`npm.obfuscation-only`):

1. **JS-Confuser's names:** a `__p_<4 characters>_array`, `_globalVar` or `_dlrArray`, and its helper `utf8ArrayToStr`.
2. **A base91 decoder in a packed line,** whatever the names: the decoder's own step, `(x & 8191) > 88 ? 13 : 14`, on a
   line of at least 10,000 characters, followed by `return` of a call (the text made from the bytes), in a file that
   takes `Function` or `eval` as code.

Every part is needed. `__p_YYYY_MM` in a comment matches the first name. A base91 codec written to be read
(`open-hrmonitor`) has the step in short lines. And `@hpcc-js/wasm-*` keep a WebAssembly module in base91 on one long
line: the sample below found that, so the rule asks for the returned call and no longer takes `Function` in a message
for code. Those decoders return the bytes themselves.

## Evidence

- **Real releases** (`funnel replay`, offline): `secure-cookie-validator@1.0.1` goes from 0 to 3, reported (1.0.0, replayed
  against it, is LOW as not new). `pixel-shell-assets-c5ee22@1.0.0` matches on its own content, beside the label.
- **Benign cost: 0** as it is now, on 16,861 packages neither the hunt nor its check had read (3,745 new ones, and 13,116 updated ones with every file
  taken as new). The first form fired once there, on `@hpcc-js/wasm-base91@1.19.2`. All seven packages of
  that family whose tarballs are still stored are quiet now.
- 0.24 s instead of 0.07 for 11,435 files (120 MB).

## Consequences

- **One example each,** so the value is modest. Renaming JS-Confuser's helpers removes the first shape, and the second
  exists because of that. A packer with another string encoding is not seen.
- A file an install hook runs in one of these shapes is now HIGH (`npm.install-script-obfuscated`), as with
  javascript-obfuscator's output.
- The cost on other files is a few substring searches.
