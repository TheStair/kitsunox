# 0034: Encoded volume: `static.encoded-blob` v3 weighs what nothing explains, and escalates on what it decodes to

**Date:** 2026-12-19
**Status:** Accepted (step 4 brief, item W9: the owner's idea 2; the design notes
`notes/step4/analysis-3.md` §3, `design-5.md` D3 and `design-6.md` on the VM).
**Code:** `util/encoded.py` (new: `segments`, `decode`, `decode_literal`, the decoder Stage 3's
decoded payloads will reuse), `rules/encoded.py` (new: `static.encoded-blob` v3, `classify`,
`survey`), `rules/disguised.py` (`JAVASCRIPT_CAPABILITIES`, no behaviour change),
`stages/static.py` (`_encoded_by_path`, `EXPLAINED_PATHS`, `PLAIN_EXTENSIONS`;
`static.file-demotion` v5). Stage 2 only.

## Context

`static.encoded-blob` v2 was one LOW finding, weight 1, for any base64 or hex run of 200
characters. The owner's idea: severity should grow with how much encoded text a file holds,
including payloads split into short strings, but size alone must stay below the report bar,
because bundled WebAssembly, fonts and images are large too; it should escalate when the text
decodes to code or a program, sits where nothing should need it, or is decoded and run.

The motivating case, `pdf-html5-page-flip` 2.0.2 (MAL-2026-19153; its tarball is gone), had a
2,936,660-character run in the same release as a font that was JavaScript, and v2 weighed
that run as it would a 200-character one.

## Options

1. **Keep v2 and raise its weight by run length.** Rejected: without subtracting what explains
   itself, 7.7% of the live tarballs have at least 10k encoded characters (mostly source maps
   and WebAssembly), and a payload split into strings or bytes is still not seen.
2. **A new rule id, `static.encoded-volume`, beside v2** (the design notes' name). Rejected by
   the brief: the behaviour is a refinement of the same rule, so the id stays and the
   version is bumped (`core/rules.py`).
3. **Segments, decoded and classified, volume net of what explains itself, escalations on
   content, place and use** (chosen; the prototype `scratch-step4/bypass-ideas/scripts/feat.py`).

## Decision

**Segments** of one file (`util.encoded.segments`): a string literal of 64+ base64 or hex
characters; a chain of literals joined by `+` or `,` (2+ pieces of 16+ characters, or 8+ of
4+) whose joined text is base64 or hex; an unquoted run of 200+ (v2's runs; a `data:` URI's
body, with its media type); an array of 256+ integers 0-255. Base64 must mix upper case,
lower case and digits; hex needs digits and letters.

**Decoding** (`util.encoded.decode`): base64 (standard or URL-safe), hex or the array's bytes,
then up to two more layers of gzip, zlib, or text that is itself base64 or hex (three in all);
at most 4 MiB decoded a file; the 64 largest segments of a file are decoded. A binary format
is told from the first 64 KiB without decoding the rest.

**What explains itself** (`rules.encoded.classify`): source maps (JSON with `"mappings"`) and
anything in a `data:application/json` URI; images, fonts, audio, video, WebAssembly, PDF and
glTF by their magic numbers; markup (SVG, HTML, XML). By path (`stages.static.EXPLAINED_PATHS`):
lockfiles, `.tsbuildinfo`, SBOMs and source-map files, where the rule finds nothing.
Segments past the 64 decoded are explained only by a `data:` media type.

**Volume** counts segments of 256+ characters (an integrity hash is 88, a SHA-512 128) that
nothing explains. It is **LOW**, in `GENERIC_LOW`: weight 1 from 10k characters, 2 from 100k,
3 from 1M, with the count in the text. Under 10k there is no finding (v2 gave weight 1 from
200).

**Escalations, MEDIUM 3:**

- **E1:** a segment (of any size from 64) decodes to JavaScript, shell, PowerShell or batch
  that runs commands, reads credentials or builds code, or to a program (ELF, PE, Mach-O).
  JavaScript is judged by its JavaScript forms only (`JAVASCRIPT_CAPABILITIES`): the shell
  forms read `e|sh` in minified code as a pipe to a shell. Text with more markers of Rust,
  Go, C/C++ or Java/C# than of the script language is that language's source, not a script
  (`SOURCE_MARKERS`; a shebang decides): Rust's `let x =`, `=>` and `thread::spawn(` read as
  JavaScript. Python and network-only code don't escalate (a Python library's JSON, inline
  web workers).
- **Code in `package.json`:** a segment of a manifest decodes to code of any kind (an INFO
  note the rule emits everywhere, which Stage 2 raises there and drops elsewhere).
- **E2:** 1M+ unexplained characters in a file that also decodes text (`Buffer.from(..,
  "base64")`, `atob(`, `fromCharCode`) and runs code (`eval`, `Function`, `vm`, `_compile`,
  `child_process`, `spawn`): a file-level proxy for decode-and-run.
- **E3:** 10k+ unexplained characters in a documentation or test path (`non_executing`) under
  a name that is neither code, markup, style nor plain data (`PLAIN_EXTENSIONS`: `.js`, `.ts`,
  `.json`, `.html`, `.css`, `.svg`, `.txt`, `.md`, `.csv`, `.yml`, `.pem`, ...). Never lowered
  as documentation or a test: the place is the signal.

A raised match keeps the volume or note's key (`stages.static._key` strips the place notes),
so the same E3 or manifest code in the previous release's file is LOW, "not new".

### Where the brief was changed

- **E1 decodes segments from 64 characters**, not only those the volume counts (256+): the
  brief's test (`eval(Buffer.from(b64))` that decodes to `child_process` gives MEDIUM) is a
  152-character literal. The prototype decoded from 256.
- **JavaScript's capabilities are its own forms.** With the shared patterns an inline web
  worker of `@next2d/core` was E1 for `|sh` in minified code (first iteration on the slices).
- **Compiled-language source isn't a script.** The first replay pass reported `purust@1.0.0`
  (a PureScript compiler bundle carrying its Rust runtime's sources in base64) for `eval(`
  and `spawn(` in Rust.
- **Segments past the decode cap count** as unexplained unless a `data:` media type explains
  them; the prototype dropped them, which an attacker could use by splitting a payload into
  65 pieces.

## Consequences

Measured in `notes/step4/w9.md` (scripts in `scratch-step4/w9/`); the numbers are summed up
in [stages/static.md](../stages/static.md#encoded-volume-staticencoded-blob-v3-step-4-w9-2026-12-19).

- The decoder is shared: W20a's `code.decoded-payload` decodes literal arguments of `eval`,
  `Function`, `vm.*` and `exec*` with `decode_literal`.
- Volume alone never reports a release (LOW, generic cap 3). A release reported for LOW
  signals alone can still be tipped by it, as by any generic LOW.
- Below 10k unexplained characters there is no volume finding any more: on the development
  slices v2 fired on 544 tarballs and v3 on 203. That can lower a score: `eval redecide
  --remove static.encoded-blob` (an upper bound, every v2 finding removed) loses 0
  tuning-half samples and 1 held-out sample (not inspected; checkpoint 1 looks at it).
- Known limits: base64 in an alphabet of its own, encryption, and text decoded by code
  (XOR, custom tables) are not decoded; a payload in 63-character pieces with no chain
  between them is not a segment; E2's proxy reads the whole file, not a flow (W20 adds the
  flows).

## Addendum 2026-12-21: step 4 review fixes (`static.encoded-blob` v4)

- The source markers' bracket runs (a Rust `impl`, a Go `func`, a C function, Java's
  `private`/`protected`) are bounded at 200 characters: unbounded, a long text with no
  closing bracket made each a quadratic scan.
- A decoded inline worker whose only "dynamic code" is the global-object lookup polyfill
  (`Function("return this")()`) no longer escalates: the rule applies `DynamicCode`'s own
  exemption.
- Not re-measured on the development slices or DataDog. The polyfill exemption only removes
  escalations; the bounded markers can, in a decoded text whose only marker of another
  language has a bracketed part over 200 characters, read it as a script where v3 read it as
  that language's source. The volume tiers are unchanged (boundary tests added at exactly
  10,000 and 1,000,000 characters).

## Addendum 2026-12-24: fix loop F7 (`static.encoded-blob` v6, `static.text-reading` v4, `static.file-demotion` v6)

Review of #6 R6-13, R6-15, R6-16, R6-18, R6-21. Details and limits:
[static.md, fix loop F7](../stages/static.md#fix-loop-f7-2026-12-24).

- **Segments the way tools write them** (R6-13): wrapped base64 or hex (lines of one width, as
  `base64`, `openssl` and `xxd -p` write them), arrays in chunks and of hex numbers, and
  literals added with `push`. The volume and E1-E3 read them as they read unbroken runs. A
  wrapped run after a PEM header that decodes to binary is explained (certificates and keys).
- **E2 leaves out the global-object polyfill** (R6-15), as the 2026-12-21 addendum said it did:
  it applied only to E1. Bare `fromCharCode` stays a decoding call (dropping it would lose a
  `String.fromCharCode(...codes)` loader; E2 needs a real run call besides).
- **Decoded places** (R6-16): a third go to segments a decoding call is handed, a third to the
  largest, a third to the largest a `data:` type doesn't explain, so explained decoys don't
  push a payload out. A small payload in a file no decoding call reads, behind 64 larger plain
  decoys, is still not decoded (counted in the volume): documented, not fixed.
- **An oversized file's tail** (R6-18) starts after a base64 run that crosses its start: that
  run's head is in the unread middle, and its rest read as unexplained binary data. The file
  keeps `static.oversized-source`, the "not read whole" signal.
- **glTF and Jest snapshots** (R6-21) are plain data for E3, as this decision listed glTF among
  the formats that explain themselves; their volume stays LOW.

Not measured on the development slices, DataDog or live data (the fix loop runs no replay).

## Addendum 2026-12-24: review round 1 of the fix loop (`static.encoded-blob` v7)

F7's new segment kinds (byte arrays, wrapped runs) fed E3 like any other volume, so a
4,000-byte `0x..` test vector in `test/vectors.py` (or `.rb`) and a 76-column base64 attachment
in `test/fixtures/attachment.eml` were MEDIUM 3 "encoded data where nothing should need it":
that is how such data is written. Options: add every source language and mail/vCard fixture
to `PLAIN_EXTENSIONS` (also drops E3 for a quoted base64 blob in `test/x.py`, which E3 raised
before F7), or keep the new kinds out of E3's count. **Decision:** E3 counts the volume
outside byte arrays and wrapped runs (`EncodedBlob.placed_volume`); the volume finding's
explanation states how much the arrays and runs hold. An array or run that decodes to code or
a program still escalates by E1, and its volume stays in the LOW 1-3 count, so nothing F7
started seeing is hidden; only the path raise is narrowed back to what it was before F7. Not
measured on live data (the fix loop runs no replay). Details: [stages/static.md](../stages/static.md#review-round-1-of-the-fix-loop-2026-12-24).
