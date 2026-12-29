# 0048: Look inside large passive files

**Date:** 2026-12-29
**Status:** Accepted (step 4, miss hunt proposal "Look inside large passive files").
**Code:** `util/embedded.py` (`ProgramScan`), `util/excerpt.py`, `util/archive.py`
(`KeepPolicy.passive`, `excerpt_bytes`, `OmittedFile.program`, `.excerpt`), `util/partial.py`,
`rules/embedded.py` (`static.embedded-program` v1), `rules/encoded.py` (`static.encoded-blob`
v8), `rules/partial.py` (v3), `stages/static.py` (`PARTIAL_POLICY` 5, `TEXT_READING` 5,
`FILE_DEMOTION` 7); tests in `tests/util/test_embedded.py`, `tests/util/test_excerpt.py`,
`tests/rules/test_embedded_program.py`, `tests/stages/test_large_passive_files.py`.

## Context

`termtint` 1.0.0-1.0.2 (MAL-2026-22296) and `raster-svg@1.0.0` (MAL-2026-22073) are four
labelled misses still open. Decision [0043](0043-wide-hookless-reads.md) lets both packages in,
but the file that matters is dropped. By their OSV records:

- `termtint` ships an 81.6 MB `assets/logo.svg`: an SVG whose
  `<image href="data:image/png;base64,...">` is a one-pixel PNG followed by a Windows program,
  which a small `.node` file writes out and starts when the package is loaded;
- `raster-svg` ships an 86 MB SVG whose `<metadata id="raster-payload"
  data-cipher="aes-256-gcm" data-codec="brotli">` holds an encrypted Windows installer.
  `raster-decode` has the key (`static.decrypt-executable`, [0045](0045-small-rules-for-live-misses.md)).

Three gaps, each reproduced with an inert copy:

1. A partial read drops a text file over 64 MiB unseen, and lists an image by 512 bytes.
2. `static.encoded-blob` takes a `data:` image for explained from its first bytes: PNG then
   program gave no finding at any size.
3. The encrypted data gave LOW at most.

## Decision

**(a) What a partial read leaves out is searched as it streams by.** Text of any name is
searched for a native program's header raw and in base64; images, fonts, audio and video
(`passive_binary`) raw. What is found is stored with the re-pack, so a replay sees the same. A
text file over 64 MiB also keeps its first and last 2 MiB, and the file rules read those as they
read any file over 16 MiB (at most 4 such files a read, 16 MiB on top of the 64 MiB budget).
`static.embedded-program` reports a program found: HIGH 5 in an image, a font, media or an SVG,
MEDIUM 3 in any other text. It also searches kept files over 16 MiB, whose middle no rule read.

**(b) `static.encoded-blob` reads an embedded image, font or media whole.** A program anywhere in
it, or a script that escalates after its end (`util.formats.walk`), is E1 (MEDIUM). At least
4 KiB of anything else after the end counts as unexplained volume (LOW).

**(c) Encoded data in an SVG's `<metadata>` is MEDIUM (E4)** in two cases: at least 10,000
characters beside a cipher's name or parameters; or at least 100,000 that decode to binary data
nothing explains. The skeptic's change is followed: "or the package is new" is dropped, and data
under C2PA's `c2pa:manifest` is left out. The 100,000 floor is an addition, for an editor that
stores a small binary blob there.

A program in an image and E4 are not lowered in a documentation or test path (`FILE_DEMOTION`
7): the file is only the carrier, so it doesn't matter that it never runs.

## Why the search works this way

- **A header's structure, not `MZ`.** The `PE\0\0` header, an ELF or a Mach-O header has 9 or
  more fixed or narrowly bounded bytes, so chance matches are not to be expected. The first match
  is the finding: there is no budget that decoys could use up, and no search back for the `MZ`.
- **Base64 at all four alignments, without looking for runs.** Everything that isn't a base64
  character is dropped and the rest decoded at each alignment. It needs no rule for where a run
  starts, and line breaks or a list of strings change nothing.
- **Bounded.** It keeps 64 bytes between pieces. Measured on an incompressible 132 MiB SVG
  through `stream_tar_gz`: 2.4 CPU seconds against 0.7 before, and 9 MB more at the peak (67 MB
  for the process). Files of decoy headers take 0.8 to 2.8 s for 137 MiB.

## Measured

Benign cost, with the finished rules on stored packages, one tarball a package, every fire read:

| Sample | Read | New findings |
|---|---|---|
| 16,000 packages drawn at random (none in the hunt's 39,275; 151 in the skeptic's order of 17,500) | `static.encoded-blob` v8 on 1.35M files (9.6 GB of text, 1,706 embedded images, fonts and media); 7,324 image, font and media files searched | **0** (its 7 MEDIUM findings, in 5 packages, are E1 and E2 as v7 has them) |
| 600 partial reads drawn at random | the same on 8.4 GB of kept text, 1,569 embedded media | **0** |
| the 601 packages with a stored partial read of 4 MB or more | text over 4 MiB searched: 508 files, 3.9 GB, 34 of them over 16 MiB | **0** |
| 5,000 more ordinary packages | every text file and image searched, as a file left out for the budget would be: 412,575 texts, 3.0 GB | **0** |

- The header patterns found all 473 native programs `program_format` knows in the first sample.
- One icon had C2PA data in its `<metadata>` (`n8n-nodes-webchecks`, 7,684 characters), so the
  exclusion is a real case. One Excalidraw drawing had an empty `<metadata />` before its fonts,
  which the build measured here read as open; an empty element no longer counts. That change came
  after the samples and only narrows E4.
- **Not measured:** the omitted files themselves, which were never stored; the file rules on text
  over 64 MiB (the skeptic's lower bound is six such files in 66 runs, all JSON).
- Time: `static.encoded-blob` spends 0.18 s more on the 16,000 packages. The search reads
  ordinary text at about 90 MB a CPU second. The 600 partial reads left out 7.8 MB of text each
  on average, so about 0.1 s a read, or 5 CPU minutes for 3,000 reads a day (an estimate).

**The gain is not proven on the real packages.** None of the four tarballs was ever stored, and
npm has removed them (404 on 2026-12-29). The evidence is fixtures built from the OSV text, at the real size too.

## Consequences

- A partial read has a new request key (`partial=5`), as at every policy change: a version read
  partially before is streamed again when it is needed, and one npm has deleted can't be. Offline
  replays of runs recorded before this find no partial reads until they are read again.
- Stage 2's content cache starts cold once (`TEXT_READING`, `static.encoded-blob`).
- Not seen: a program that is compressed (outside `<metadata>`), encrypted in any other place,
  split into pieces, in hexadecimal, or joined with `+` across its header; base64 inside a file
  that reads as binary; programs in generic binaries (`.bin`, `.dat`), archives, WebAssembly and
  PDF, where there are honest reasons for them; and an encrypted payload that says `c2pa`.
- A script over 64 MiB that an entry point loads gets `static.oversized-source` LOW, not MEDIUM:
  what loads a file is worked out from the files kept whole.
