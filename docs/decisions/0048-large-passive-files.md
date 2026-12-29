# 0048: Look inside large passive files

**Date:** 2026-12-29, corrected the same day after two reviews
([below](#after-the-reviews-2026-12-29))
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
read any file over 16 MiB (every such file: at most 19 fit in a read, 76 MiB on top of the 64 MiB
budget). A file under a text's name (`.svg`, `.html`, `.txt`, ...; `util.binary.text_named`) is
text however little of it is printable, here and for every file rule.
`static.embedded-program` reports a program found: HIGH 5 in an image, a font, media or an SVG,
MEDIUM 3 in any other text. It also searches kept files over 16 MiB, whose middle no rule read.

**(b) `static.encoded-blob` reads an embedded image, font or media whole.** A program anywhere in
it, or a script that escalates after its end (`util.formats.walk`), is E1 (MEDIUM). At least
4 KiB of anything else after the end counts as unexplained volume (LOW), and so does an "image"
whose structure breaks before an end.

**(c) Encoded data in an SVG is MEDIUM (E4)** in two cases: at least 10,000 characters beside a
cipher's name or parameters, anywhere in the document; or at least 100,000 in its `<metadata>` that
decode to binary data nothing explains. The skeptic's change is followed: "or the package is new" is dropped, and data
under C2PA's `c2pa:manifest` is left out. The 100,000 floor is an addition, for an editor that
stores a small binary blob there.

A program in an image and E4 are not lowered in a documentation or test path (`FILE_DEMOTION`
7): the file is only the carrier, so it doesn't matter that it never runs.

## Why the search works this way

- **A header's structure, not `MZ`.** The `PE\0\0` header, an ELF or a Mach-O header has 8 or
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
  replays of runs recorded before this find no partial reads until they are read again. (Since
  decision [0052](0052-going-back-and-held-out-review.md) a tarball npm has deleted is read from the
  older partial read, if that is still stored.)
- Stage 2's content cache starts cold once (`TEXT_READING`, `static.encoded-blob`).
- Not seen: a program that is compressed (outside `<metadata>`), encrypted outside an SVG or with
  nothing in the SVG that says so, split into pieces, in hexadecimal, or joined with `+` across its
  header; base64 inside a file that reads as binary under a name that isn't a text's; encrypted data
  in a private chunk of a whole PNG; programs in generic binaries (`.bin`, `.dat`), archives, WebAssembly and
  PDF, where there are honest reasons for them; and an encrypted payload that says `c2pa`.
- A script over 64 MiB that an entry point loads gets `static.oversized-source` LOW, not MEDIUM:
  what loads a file is worked out from the files kept whole.

## After the reviews (2026-12-29)

Two reviewers broke the first build. Each finding was reproduced, then fixed with a test:

| Finding | Fix |
|---|---|
| 3 KB of NUL or control bytes in an SVG's first comment made it "binary": no search, no file rule, no finding at any size | text by its name (`text_named`), unless it starts with a binary format's magic number; a file with a text's name that does is searched in base64 too |
| Four large `.txt` files before `index.js` used up the four excerpts | every text file over 64 MiB has one |
| An ELF with zeroed version fields was not found, and Linux runs it | only fields Linux reads are asked for: type and machine |
| A magic number in front of encrypted data explained it, after an image or by itself | the structure must reach an end; only whole images explain what follows an image |
| E4 depended on the exact element: spaces, `<desc>`, a commented `</metadata>`, or 9,000-character pieces lowered it to LOW | the cipher's words count anywhere in an SVG document, and pieces are added up |
| Past 64 larger decoys only a `data:` image was still searched | every counted segment is |
| A tarball of 50,000 files, one of them over 64 MiB, packed to more entries than its own reader takes, so no rule read the package (a regression) | the reader's limit counts the excerpts |
| A GNU sparse entry of 108 bytes can declare any size, and was hashed and searched to its end (hashed only, before) | the declared sizes count against the total limit, in both readers |

**Measured again** with the corrected rules, every fire read, on 9,728 other packages drawn at random
from the stored tarballs (one tarball each, none in the hunt's or decision 0049's samples; the samples
above were not kept by name, so some packages may be in both): 887,401 files, 7.2 GB of text, 16,381
SVGs, 6,766 embedded images and fonts. **0 new findings**: no E4, no image whose structure breaks, and
no file whose name alone made it text. The 3 packages with an E1 have it under v7 too. The header search
over every text and image of 3,000 more packages (235,988 texts, 1.8 GB) found nothing either. The files
partial reads leave out are still not measured, and the four real tarballs still don't exist.
