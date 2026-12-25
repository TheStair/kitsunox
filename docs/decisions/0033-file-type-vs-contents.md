# 0033: File type against contents: programs under any name, and formats walked to their end

**Date:** 2026-12-18
**Status:** Accepted (step 4 brief, item W7: the owner's idea 1; the design notes
`notes/step4/analysis-3.md` §2, `design-5.md` D4 and `design-6.md` B5 on the VM).
**Code:** `util/formats.py` (`walk`, `WALKS`, `program_format`), `rules/disguised.py`
(`static.disguised-file` v3: `disguise`, `head_disguise`, `native_name`, `script_in`),
`rules/format_mismatch.py` (`static.format-mismatch` v1), `ecosystems/npm/rules/artifact.py`
(`platform_package`, the two rules registered). Stage 2 only.

## Context

The owner's idea: check that a file is what its name says. `static.disguised-file` (round 6 T,
2026-11-11) already did part of it, and the step 4 bypass study (`polyglot2.py`, 20 inert
probes) showed where it stopped:

- it looked only at names in `CLAIMS` (fonts, images, media, archives, native modules, `.bin`,
  `.dat`), so an ELF program named `.js` or `.txt` passed;
- any matching magic number cleared a file, so `GIF89a=1;` followed by JavaScript, or `wOF2/*`
  then `*/` and a script, was "a GIF" or "a font";
- a real file of a format with something after it (a PNG with JavaScript or a ZIP appended, a
  PDF with a script after `%%EOF`, a WebAssembly module with a script after its sections) or
  inside it (a script in a PNG `tEXt` chunk), and an SVG that runs a script, were never
  looked at;
- a `MZ` start counted as a Windows program, and `0xCAFEBABE` as a Mach-O fat binary, so the
  first is easy to trip and the second is every Java `.class` file.

It caught 2-3 of the probes.

## Options

1. **Flag by extension alone** (JavaScript markers under any non-code name). Rejected: in the
   1,454-tarball sample 37 tarballs have JavaScript markers under other extensions (`.mdx`,
   `.swift`, `.kt`) and 12 in files with no extension (CLI launchers). A script under a text
   name is text; whether it runs is Stage 3's question (W8 parses a file a `require` or a
   hook loads, whatever its name).
2. **Magic numbers only, but on every file.** Closes the ELF-as-`.js` gap, nothing else.
3. **Walk each format's structure to its real end** (chosen), as the prototype `feat.py`
   did: what follows the end, or a structure that breaks, is what a magic number can't see.

## Decision

### `static.disguised-file` v3

- **Programs under any name.** Every file is checked for a native program, told by its
  header (`program_format`): ELF; Mach-O, with a fat binary's architecture count at most 20 (a
  Java class file's version reads as 45 or more there); PE only with `PE\0\0` at the offset
  its DOS header names. A program is HIGH unless its name is a program's (`native_name`):
  `.node`, `.so` and `.so.N`, `.dylib`, `.dll`, `.exe`, `.elf`, `.bare`, `.wasm`; **no
  extension, anywhere**; or, in a platform package (npm: `os` or `cpu` in its manifest), any
  name but a binary format's or a source file's. `.bin` and `.dat` no longer expect programs.
- **A magic number no longer clears text.** Under a binary format's name, text that starts
  like a format is cleared only when the format's structure walks to an end (an uncompressed
  PDF). `GIF89a=1;` and then a script, or a font magic in a comment, is the script it is.
- **Unchanged:** scripts and archives are still judged only under `CLAIMS` names, with the
  same severities (HIGH with capabilities, MEDIUM when a code file names it, LOW otherwise;
  INFO for a launcher under a program name; LOW for an archive under a font, image or media
  name).

### `static.format-mismatch` v1 (new)

Every file whose first bytes are a format `util.formats` walks, and that either claims a
binary format by its name or reads as binary (a text file under a text name that happens to
start with `GIF8` or `true` is text). The walks: PNG chunks to `IEND`, GIF blocks to `0x3B`,
JPEG segments to `EOI` (`bytes.find` through entropy data), WOFF/WOFF2 header length, sfnt
`max(offset + length)` padded to 4, RIFF size, ICO directory, BMP size, ZIP end of central
directory plus comment, gzip members (at most 64 MiB inflated), PDF's last `%%EOF`, and
WebAssembly sections in the order the specification allows (a module ends where its sections
stop holding together; it never "breaks"). Files over 16 MiB aren't walked. Results are cached
by content SHA-256 (16,384 entries in memory per process): a font every release ships is
walked once.

| Shape | Severity |
|---|---|
| a script after the end that uses process execution, the network, credentials or dynamic code; a program after the end; a broken structure whose bytes (after the magic, or the printable run that ends the file) are such a script | HIGH 5 |
| the same script without those capabilities; an archive after the end; a script embedded in an image or a font (a printable run of 256+ characters that reads as one) | MEDIUM 3 |
| an SVG document with a `<script>` under a name that isn't markup's (`logo.png`, `a.js`, no extension) | HIGH 5 |
| an SVG document with a `<script>` under a markup name (`.svg`, `.html`, `.xml`, `.vue`, ...) | MEDIUM 3 with those capabilities, LOW 1 without |
| any other bytes after the end (padding aside) | INFO |

Script text inside WebAssembly, PDFs and archives is never looked for (wasm-bindgen's glue is
in every Rust module's data section; documents and archives hold text); a script after their
end is. A file `static.disguised-file` reports is left to it, so one file is one finding.
"Capabilities" are the same patterns `disguised-file` uses (`rules.disguised.CAPABILITIES`).

### Where the brief was changed

- **Extension-less programs are programs' names everywhere**, not only under `bin/`: the
  development slices hold 82 such programs in 49 tarballs outside `bin/`
  (`vendor/ripgrep/linux-x64/rg`, `runtime/open-computer-use`, `prebuilt/linux/x64/linux-bridge`,
  macOS `.app/Contents/MacOS/...`). The brief's rule would have made each a HIGH finding.
- **SVG under markup names.** The brief says HIGH for an SVG script "under a non-SVG name".
  An SVG document saved as `.html`, `.xml` or a template is a page, so those names get the
  `.svg` severities; every other name gets HIGH.

## Consequences

- Measured (`notes/step4/w7.md`): 18 of the 20 `polyglot2.py` probes are caught, each by one
  rule; the two misses are JavaScript named `.css` and `.foo`, the two the brief's "14 of 16"
  also leaves to W8. On both development
  slices (11,677 tarballs, 1,722,730 files): **0 MEDIUM or above**, 5 INFO (4 trailing bytes,
  1 `.exe` launcher); 7,491 files walked, none broken. On DataDog's tuning half the rules
  catch `3layerdipstackuew4bh` and `opiumbest` (SVG scripts) among step 3's misses.
- An SVG script's capabilities come from the shared patterns, which count an
  `http://www.w3.org/...` namespace URL in the script as "network": that is all
  `3layerdipstackuew4bh`'s scripts have.
- A follow-on too small for Stage 2's routing isn't read, so `static.format-mismatch` can't see
  it there; it isn't in Stage 4's `FOLLOW_ON_ALONE` (`static.disguised-file` is). Not changed
  here (Stage 4).
- A payload in a format no walk knows (TIFF, MP4, Ogg, an encrypted blob) is still only
  checked for being a program; so is a script under a text name.

## Addendum 2026-12-21: step 4 review fixes

- **`static.format-mismatch` v2.** An SVG script's `www.w3.org` namespace URLs are removed
  before the shared capability patterns read it: every interactive SVG names its namespace,
  and v1 read that as network use (MEDIUM). The cost, measured on DataDog's tuning-half step-3
  misses (`scratch-step4/w7/dd_tune.py` with the review code): **both of W7's SVG catches are
  lost**, `3layerdipstackuew4bh@0.1.4` and `opiumbest@1.1.1` fall from MEDIUM to LOW (6
  findings), as the Consequences above foresaw for the first. `opiumbest`'s second script
  builds its loader's URL and the `script` tag from reversed strings, which no shared pattern
  reads. Getting them back needs a reading of what an SVG script builds, not the namespace.
- **Fonts.** A font collection whose table directories share bytes or overlap is broken;
  directories are read in offset order. Gzip members are decompressed in growing pieces, so
  many small members cost their length, not their count times the rest.
- **`static.disguised-file` v4.** An ELF object file or core dump and a Mach-O object, core
  or dSYM companion are no programs (`util.formats.program_format`): node-gyp's `.o`
  leftovers were HIGH. `.pyd`, `.out`, `.debug` and `.bundle` are programs' names. The
  global-object lookup polyfill (`Function("return this")`) is no dynamic code here either.
  On the same tuning-half misses `llm-oracle@1.0.2` is still HIGH.

## Addendum 2026-12-24: Fix loop F1 (linear script markers, `static.format-mismatch` v3)

Review of #6, R6-3: `script_in`, `script_language` and `classify` run on attacker text (a
format's tail, an embedded run, a decoded blob), and their markers backtracked quadratically:
`^\s*` under MULTILINE ran across every blank line from each line start (a PNG's magic and
50,000 newlines took 93 s), and the JavaScript `import ... from` marker re-scanned the rest
of the run from every `import` (`import ` repeated: 10-21 s for 140-190 KB). Every line-start
marker now indents with `[ \t]*`, and `import` reads at most 64 possessive words before
`from`: both linear. A marker no longer matches across blank lines (an indent is spaces and
tabs), which is what the markers meant. `static.format-mismatch` v3, `static.disguised-file`
v5 (also: JSON nested past Python's parser reads as JSON through `util.jsonsafe`, K-5),
`static.encoded-blob` v5. Tests: `tests/rules/test_linear_markers.py`.

## Addendum 2026-12-24: Fix loop F4 (a program's name claims only what its header agrees with)

Review of #8, R8-12: `code.shipped-exe-run` exempted a shipped program by its name alone: a
library's (`.node`, `.so`, `.dll`, `.dylib`, `.bare`, `.wasm`) as loaded, never run, and a
Windows program's (`.exe`) or a macOS bundle's (`.app/`) as one a launcher picks for its
platform. An ELF named `svc.exe` or `addon.node` and spawned from install code was therefore
exempt, and `static.disguised-file` accepts the same names as claims for any native binary,
so nothing flagged it. This decision's rule applies: a name is a claim that the contents must
bear out. Since v4 the claim is believed only when the header agrees
(`util.formats.program_roles`, `CodeChange.program_roles`): a library is an ELF shared object
with no interpreter (`ET_DYN` without `PT_INTERP`; a PIE has one), a Mach-O dylib or bundle,
or a PE with the DLL flag; `.exe` needs a PE; `.app/` a Mach-O. A header that can't tell (too
short, a partial read's head before a fat binary's first slice) believes no claim: what is not
read counts as possibly a program. Platform words in the path still exempt (`bin/tool-linux-x64`
is a build for a machine whatever its bytes); that limit is unchanged. `static.disguised-file`
is not changed here (its `.exe`/`.node` claims read the format, not the ELF type); not
measured on live data.

## Addendum 2026-12-24: Fix loop F6 (structure is checked against itself, names by their words)

Review of #6 R6-7, R6-10, R6-11, R6-12, R6-20 and W24's false positives (K-6). This decision's
rule, that a name or a header field is a claim the bytes must bear out, was not applied to
the walkers' own end markers: a WOFF's header length and a PDF's last `%%EOF` are written by
whoever wrote the file, so an attacker could move a format's end past an appended script.
`static.format-mismatch` v4 ends a font where its tables do and a PDF where its last part
that is PDF does, reads the text a PNG's chunks (inflated) and a GIF's extensions (joined)
store, reads a binary-looking tail by its printable runs, no longer drops a ZIP polyglot to
LOW for an image's name, and counts an SVG's event handlers and `javascript:` links as
scripts. What can't be read within a budget (a PNG's compressed text past 4 MiB) is reported
as unread, MEDIUM, not taken as clean.

The other way, two names were read as claims they don't make: a word after a program's last
dot that is a version or a platform (`python3.12`, `query-engine-...-3.0.x`, `run.x86_64`) is
part of its name, not an extension, and `.a` names a static library; a fat Mach-O whose slices
are all static libraries or objects is not a program (`static.disguised-file` v6,
`code.shipped-exe-run` v5). Any other extension on a program is still HIGH. A run of NUL bytes
is not visual padding (`static.padded-code` v3): a tar archive read as text was MEDIUM.
Details and limits: [static.md, fix loop F6](../stages/static.md#fix-loop-f6-2026-12-24). Not
measured on live data.

## Addendum 2026-12-24: Fix loop F7 (a file that runs is read as code whatever it looks like)

Review of #6 R6-2. This decision trusts a binary format's magic number over a name; W8
(`ecosystems.npm.code_files`) went further and dropped every loaded or hook-run file that only
*looked* binary (under 70% printable in its first 8 KB). A block comment of control bytes is
legal JavaScript, so `/*` + 9,000 bytes of `0x01` + `*/` before a payload under `.woff2`, `.css`
or no name at all hid it from every rule at once. Node doesn't sniff: what it loads under a
name it has no loader for, it parses. So a file that code loads or a hook runs is now parsed
as code unless a binary format starts it: a magic number that can't begin text, or a text-like
one (`wOF2`, `RIFF`, `GIF8`) whose structure walks to an end (`util.formats.walk`). Node's
extension table is case-sensitive (`x.JSON` runs as JavaScript), and so is the check. Stage 2's
file rules still skip binary-looking content not named as code (a known limit in
[static.md](../stages/static.md#known-limits)); Stage 3 now reads what runs. Rejected: parsing
every binary-looking file of a package (most are data no code runs, and the parse of 16 MiB of
noise is not free). Details: [ast.md, fix loop F7](../stages/ast.md#fix-loop-f7-2026-12-24).
Not measured on live data.
