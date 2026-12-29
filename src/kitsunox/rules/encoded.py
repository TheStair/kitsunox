"""Stage 2 file rule `static.encoded-blob` v3: encoded volume and what it decodes to.

Owner idea 2, step 4 W9 (decision 0034). Until v3 the rule was one LOW finding, weight 1, for
any base64 or hex run of 200 characters: a 2,936,660-character run (`pdf-html5-page-flip`
2.0.2) weighed what a 200-character one did, and a payload split into short strings, or
encoded in a byte array, wasn't seen at all.

v3 reads a file's encoded segments (`util.encoded.segments`: quoted literals, chains of
literals, bare runs and byte arrays), decodes the largest `MAX_DECODED_SEGMENTS` of them
(`util.encoded.decode`, at most `MAX_DECODED_BYTES` a file, at most three layers), counts
those of at least `MIN_COUNTED` characters, and subtracts what explains itself (`classify`):
source maps and `data:application/json`, images, fonts, audio and video, WebAssembly, SVG and
other markup. What is left is the file's *unexplained* volume. Lockfiles, `.tsbuildinfo`
files, SBOMs and source-map files are explained by their path (`stages.static`,
`EXPLAINED_PATHS`).

- **Volume alone is LOW** and stays in `core.scoring.GENERIC_LOW`: weight 1 from
  `VOLUME_TIERS[0]` (10k) unexplained characters, 2 from 100k, 3 from 1M, with the count in
  the text. Size alone never reports a release: bundled WebAssembly and data are large too.
- **MEDIUM 3 on an escalation:**
  - **E1:** a segment decodes to JavaScript, shell, PowerShell or batch that runs commands,
    reads credentials or builds code (`ESCALATING`, the capability patterns of
    `rules.disguised`), or to a program (ELF, PE, Mach-O);
  - **code in `package.json`:** a segment of the manifest decodes to code of any kind (Stage 2
    raises the INFO `CODE_NOTE` match there, `stages.static`);
  - **E2:** at least `RUN_VOLUME` (1M) unexplained characters in a file that also decodes text
    and runs code (`DECODE_CALL`, `RUN_CALL`): a file-level proxy for decode-and-run;
  - **E3:** at least `VOLUME_TIERS[0]` unexplained characters in a documentation or test path
    under an extension that is neither code nor plain data (Stage 2 raises it by the path,
    `stages.static`, and never lowers it as documentation or a test);
  - **E4** (v8, decision 0048): encoded data of at least `VOLUME_TIERS[0]` characters in an SVG
    beside a cipher's name or parameters (`data-cipher="aes-256-gcm"`); or in its `<metadata>`
    at least `VOLUME_TIERS[1]` (100k) that decode to binary data nothing explains, other than
    C2PA content credentials.

Since v8 an image, a font or media is not explained by its first bytes alone: it is decoded
whole, searched for a native program, and what follows its end is classified too (`termtint`: a
`data:image/png` of one pixel, then a Windows program); and one whose structure breaks before
an end is not explained.

Measured before it was built (`docs/decisions/0034-encoded-volume.md`): 0 of 11,856 live
benign tarballs escalate; +6 DataDog misses.
"""

from __future__ import annotations

import bisect
import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import ClassVar, Final

from kitsunox.core.models import Severity
from kitsunox.core.rules import FileMatch
from kitsunox.util.binary import looks_binary, without_nul
from kitsunox.util.embedded import find_program
from kitsunox.util.encoded import (
    MAX_DECODED_BYTES,
    PEM_MIME,
    PREFIX_BYTES,
    Decoded,
    Segment,
    decode,
    segments,
)
from kitsunox.util.formats import WALKS, program_format, walk

# Segments shorter than this don't count in the volume (they are still decoded for E1):
# hash-length literals (an integrity hash is 88 base64 characters, a SHA-512 128 hex) are
# everywhere.
MIN_COUNTED: Final = 256
MAX_DECODED_SEGMENTS: Final = 64
VOLUME_TIERS: Final = (10_000, 100_000, 1_000_000)
RUN_VOLUME: Final = 1_000_000
MAX_ESCALATIONS: Final = 3
# What decoded code must do to escalate (`rules.disguised.CAPABILITIES` names); the network
# alone is what inline web workers do.
ESCALATING: Final = frozenset({"process execution", "credentials", "dynamic code"})
RUNNABLE: Final = frozenset({"JavaScript", "shell", "PowerShell", "batch"})
# Formats that explain their encoded text: media, fonts, WebAssembly, documents.
MEDIA: Final = frozenset(
    {
        *("wasm", "woff", "woff2", "sfnt", "eot", "png", "jpeg", "gif", "riff", "ico", "bmp"),
        *("tiff", "icns", "psd", "iso-bmff", "ogg", "mp3", "flac", "aac", "matroska", "midi"),
        *("pdf", "gltf"),
    }
)
# The media of `MEDIA` that only show or play something (decision 0048): `_held` reads them
# whole, for a program anywhere in them and for what follows their end.
PASSIVE_MEDIA: Final = MEDIA - {"wasm", "pdf", "gltf"}
_PASSIVE_MIME: Final = re.compile(
    r"(?:image/(?!svg)|font/|audio/|video/|application/(?:font|x-font|vnd\.ms-fontobject))"
)
PROGRAM_NAMES: Final = {"pe": "PE program", "elf": "ELF program", "macho": "Mach-O program"}
# Bytes after an image's or a font's end that nothing explains count as volume from this many:
# padding and small trailers (a camera's, an editor's) don't.
MIN_TRAILING: Final = 4096
MAX_IMAGES: Final = 8  # images one after the other in one segment
# An SVG's encoded data (`_hidden_data`): the markup before it is read this far back for content
# credentials.
METADATA_WINDOW: Final = 4096
MAX_ELEMENTS: Final = 20  # `<metadata>` elements read in one file
# Its opening and closing tags; not an empty `<metadata/>`.
_METADATA: Final = re.compile(r"<(/?)(?:svg:)?metadata\b(?![^<>]*+(?<=/)>)")
_CARRIED: Final = re.compile(r" (?:data|body) that holds a |\(E4\)\.$")
_CIPHER: Final = re.compile(
    r"\b(?:data-)?(?:cipher|encryption|encrypted|enc|iv|nonce|auth-?tag)\s*=\s*[\"']"
    r"|\b(?:aes|chacha20|xchacha20|salsa20|rc4)\b(?=[-_\w]{0,24}[\"'])",
    re.IGNORECASE,
)
# `data:` media types that explain a body (when it isn't decoded: past the segment cap or the
# budget). A JSON one is explained whatever it holds: an inline source map.
# Source in a language Node and the shells don't run: embedded crate sources, C headers, Go
# templates. Their `let x =`, `=>`, `spawn(` read as JavaScript (step 4 W9: `purust@1.0.0`'s
# Rust sources in base64, in the replay). Text with more of one language's markers than of
# the script language's is that language's source, not a script. A bracketed part is at most
# 200 characters: unbounded, `int a(` repeated with no `)` scanned to the end of the text from
# every start (quadratic: 480 KB of decoded text took 10.6 s; review fix). A line-start
# marker's indent is `[ \t]*` (v5, review of #6, R6-3): `^\s*` ran across every blank line
# that follows, from each line start.
SOURCE_MARKERS: Final[dict[str, tuple[re.Pattern[str], ...]]] = {
    "Rust": (
        re.compile(r"^[ \t]*use\s+(?:std|core|alloc|crate|super|self)::", re.MULTILINE),
        re.compile(r"\bfn\s+\w+\s*[<(]"),
        re.compile(r"\bimpl\b(?:\s*<[^>]{0,200}>)?\s+[\w:]+"),
        re.compile(r"#!?\[(?:derive|cfg|inline|test|allow|repr)\b"),
        re.compile(r"\bpub(?:\(crate\))?\s+(?:fn|struct|enum|mod|trait|type|use)\b"),
        re.compile(r"\blet\s+mut\s+\w"),
    ),
    "Go": (
        re.compile(r"^package\s+\w+\s*$", re.MULTILINE),
        re.compile(r"\bfunc\s+(?:\([^)]{0,200}\)\s*)?\w+\s*\("),
        re.compile(r"\w\s*:=\s*"),
        re.compile(r"\bfmt\.(?:Println|Printf|Sprintf|Errorf)\("),
    ),
    "C or C++": (
        re.compile(r"^[ \t]*#\s*include\s*[<\"]", re.MULTILINE),
        re.compile(r"^[ \t]*#\s*(?:define|ifndef|ifdef|endif|pragma)\b", re.MULTILINE),
        re.compile(r"\bint\s+main\s*\(|\bstd::\w+|\b(?:size_t|uint\d+_t|unsigned\s+int)\b"),
        re.compile(r"\b(?:void|int|char|static)\s+\**\w+\s*\([^)]{0,200}\)\s*\{"),
    ),
    "Java or C#": (
        re.compile(r"\bpublic\s+(?:static\s+)?(?:final\s+)?(?:class|void|interface)\b"),
        re.compile(r"^[ \t]*(?:using\s+System|import\s+java\.)", re.MULTILINE),
        re.compile(r"\bSystem\.(?:out\.println|Console)|\bConsole\.WriteLine\("),
        re.compile(r"\b(?:private|protected)\s+(?:static\s+)?\w+(?:<[^>]{0,200}>)?\s+\w+\s*[;=(]"),
    ),
}
_EXPLAINING_MIME: Final = re.compile(
    r"(?:image|font|audio|video)/|application/(?:json|wasm|font|x-font|vnd\.ms-fontobject)"
)
# E2's file-level proxy (the prototype's, `scratch-step4/bypass-ideas/scripts/feat.py`).
DECODE_CALL: Final = re.compile(
    r"""Buffer\s*\.\s*from\s*\([^)]{0,200}["'`](?:base64|hex)["'`]|(?<![\w$])atob\s*\("""
    r"|base64[-_]?decode|fromCharCode"
)
# A decoding call a segment is handed (`_decoded_first`): the text right before it.
_FED: Final = re.compile(
    r"""(?:\batob|Buffer\s*+\.\s*+from|base64[-_]?decode\w*|\bunescape|fromCharCode"""
    r"""(?:\s*+\.\s*+apply)?|Uint8Array\s*+\.\s*+from|decode\w*)\s*+\(\s*+(?:null\s*+,\s*+)?"""
    r"""["'`]?\Z"""
)
RUN_CALL: Final = re.compile(
    r"(?<![\w.$])eval\s*\(|new\s+Function\s*\(|(?<![\w$.])Function\s*\(|vm\.runIn\w*Context"
    r"|vm\.Script|\._compile\s*\(|\bexecSync\s*\(|\bspawn\w*\s*\(|child_process"
)
# Notes Stage 2 adds by the file's path (`stages.static`); `stages.static._key` strips them,
# so a raised match is "not new" when the previous release's file had the same one.
PLACED_NOTE: Final = (
    " In a documentation or test path, under a name that is neither code nor plain data:"
    " encoded data nothing explains, where nothing should need it (E3)."
)
MANIFEST_NOTE: Final = (
    " In `package.json`: a manifest holds metadata, and npm never runs encoded code from it."
)
CODE_NOTE: Final = "decodes to code"
_KINDS: Final = {
    "quoted": "a string",
    "chain": "a chain of strings",
    "bare": "a run",
    "array": "an array",
    "wrapped": "a wrapped run",
}
_ZLIB_HEADS: Final = (b"\x1f\x8b", b"\x78\x01", b"\x78\x5e", b"\x78\x9c", b"\x78\xda")
_VOLUME: Final = re.compile(r"\A([\d,]+) encoded characters")
# The part of a volume in byte arrays and wrapped runs (v7), which E3 doesn't count.
_LISTED: Final = re.compile(r"; ([\d,]+) of them are in byte arrays or wrapped runs")
LISTED_KINDS: Final = frozenset({"array", "wrapped"})


@dataclass(frozen=True)
class Content:
    """What decoded bytes are: `kind` is `explained`, `program`, `script`, `archive`,
    `binary` or `text`; `what` names it; `capabilities` a script's (name, first match)."""

    kind: str
    what: str
    capabilities: tuple[tuple[str, str], ...] = ()

    @property
    def escalates(self) -> bool:
        """E1: a program, or runnable code that runs commands, reads credentials or builds
        code."""
        if self.kind == "program":
            return True
        return (
            self.kind == "script"
            and self.what in RUNNABLE
            and any(name in ESCALATING for name, _ in self.capabilities)
        )


def classify(data: bytes, mime: str = "", *, truncated: bool = False) -> Content:
    """What decoded `data` is. `mime`: the `data:` URI's media type, when the segment is one's
    body; `truncated`: `data` is only the decoded text's start (a binary format is told by it;
    text is still classified on what there is)."""
    from kitsunox.rules.disguised import (
        ARCHIVES,
        CAPABILITIES,
        JAVASCRIPT_CAPABILITIES,
        capabilities,
        detect_format,
        script_language,
    )

    if mime.startswith("application/json"):
        return Content("explained", "JSON (a `data:application/json` URI: a source map)")
    if (program := program_format(data, head=truncated)) is not None:
        return Content("program", f"{program.upper() if program != 'macho' else 'Mach-O'} program")
    fmt = detect_format(data)
    if fmt in MEDIA:
        return Content("explained", f"{fmt} data")
    if fmt in ARCHIVES:
        return Content("archive", f"{fmt} archive")
    if looks_binary(data):
        if mime == PEM_MIME:
            return Content("explained", "a PEM certificate or key")
        return Content("binary", "binary data")
    text = without_nul(data).decode("utf-8", errors="replace")
    if text.count("\ufffd") > max(8, len(text) // 100):
        return Content("binary", "binary data")
    head = text[:4096].lstrip("\ufeff \t\r\n")
    if head.startswith("<"):
        return Content("explained", "markup (SVG, HTML or XML)")
    if head.startswith("{") and '"mappings"' in text[: 1 << 20]:
        return Content("explained", "a source map")
    if (language := script_language(text)) is not None:
        if (source := _source_language(text, language)) is not None:
            return Content("text", f"{source} source")
        forms = JAVASCRIPT_CAPABILITIES if language == "JavaScript" else CAPABILITIES
        return Content("script", language, capabilities(text, forms))
    return Content("text", "text")


def _source_language(text: str, script: str) -> str | None:
    """The language Node and the shells don't run that `text` is written in, when its
    markers outnumber those of `script` (what `script_language` read). A shebang decides."""
    from kitsunox.rules.disguised import SCRIPT_MARKERS

    if text.startswith("#!"):
        return None
    hits = sum(1 for marker in SCRIPT_MARKERS[script] if marker.search(text))
    best: tuple[int, str] | None = None
    for language, markers in SOURCE_MARKERS.items():
        count = sum(1 for marker in markers if marker.search(text))
        if count >= 2 and count > hits and (best is None or count > best[0]):
            best = (count, language)
    return best[1] if best else None


def _explaining_mime(mime: str) -> bool:
    return _EXPLAINING_MIME.match(mime) is not None


@dataclass(frozen=True)
class _Read:
    """One counted segment, read: what it is (None: not decoded) and its layers."""

    segment: Segment
    content: Content | None
    layers: tuple[str, ...] = ()


@dataclass(frozen=True)
class Survey:
    """A file's encoded segments, read (`survey`): the counted ones (`read`), and the
    unexplained and explained volume in characters."""

    read: tuple[_Read, ...]
    unexplained: int
    explained: int
    listed: int = 0  # of `unexplained`, in arrays and wrapped runs (`LISTED_KINDS`, v7)

    @property
    def largest_unexplained(self) -> _Read | None:
        rest = [
            r
            for r in self.read
            if r.segment.chars >= MIN_COUNTED
            and (r.content is None or r.content.kind != "explained")
        ]
        return max(rest, key=lambda r: r.segment.chars, default=None)


def _read(segment: Segment, budget: int, cut: bool = False) -> tuple[_Read, int]:
    """`segment` decoded and classified within `budget` decoded bytes: (its reading, the bytes
    spent). A binary format is told from a prefix (`util.encoded.PREFIX_BYTES`); text and
    compressed data are decoded whole, as far as the budget goes. `cut`: the text ends inside
    the segment."""
    if budget <= 0:
        return _unread(segment), 0
    head = decode(segment, budget, prefix=True)
    if head is None:
        return _Read(segment, Content("binary", "undecodable text")), 0
    if not _needs_whole(head.data):
        content = classify(head.data, segment.mime, truncated=head.truncated)
        content, spent = _held(segment, content, head.data, budget, cut)
        return _Read(segment, content, head.layers), max(spent, len(head.data))
    whole: Decoded | None = decode(segment, budget)
    if whole is None:
        return _Read(segment, Content("binary", "undecodable text")), len(head.data)
    content = classify(whole.data, segment.mime, truncated=whole.truncated)
    return _Read(segment, content, whole.layers), len(whole.data)


def _held(
    segment: Segment, content: Content, head: bytes, budget: int, cut: bool
) -> tuple[Content, int]:
    """What a segment that `classify` explained as an image, a font or media (by `head`, its
    first bytes) holds besides it (v8, decision 0048): a native program anywhere in it, or, where
    the format can be walked (`util.formats.walk`), code that escalates after its end. Other
    bytes after it (`MIN_TRAILING` or more, and no second image: `_past_images`) are unexplained,
    and so is all of it when its structure breaks before an end: eight bytes of a PNG's magic
    number explain nothing. Not when the text ends inside the segment (`cut`: an excerpt of a
    larger file). `content` as it is otherwise.

    With it, the bytes spent of the file's `budget`: those after the end that are classified (at
    most `budget`). Decoding the segment whole and searching it isn't counted: nothing is
    inflated, and all a file's segments together are smaller than the file."""
    from kitsunox.rules.disguised import detect_format

    fmt = detect_format(head)
    if content.kind != "explained" or fmt not in PASSIVE_MEDIA:
        return content, 0
    whole = decode(segment, len(segment.body))
    if whole is None:
        return content, 0
    if (program := find_program(whole.data, text=False)) is not None:
        return Content("program", f"{fmt} data that holds a {PROGRAM_NAMES[program.format]}"), 0
    walked = walk(whole.data, fmt) if fmt in WALKS else None
    if walked is None or cut:
        return content, 0
    if walked.end is None:
        if len(whole.data) < MIN_TRAILING:
            return content, 0
        return Content(
            "binary", f"bytes that start as {fmt} data and are not ({walked.problem})"
        ), 0
    tail = _past_images(walked.trailing(whole.data))
    if not tail:
        return content, 0
    read = tail[:budget]
    after = classify(read, truncated=len(read) < len(tail))
    if after.escalates:
        return after, len(read)
    if len(tail) >= MIN_TRAILING:  # whatever it starts like: no whole image is left in it
        what = f"{fmt} data and, after its end, {len(tail):,} other bytes"
        return Content("binary", what), len(read)
    return content, len(read)


def _past_images(data: bytes) -> bytes:
    """`data` without the whole images, fonts or media it starts with (a camera's preview
    after a photo), at most `MAX_IMAGES`."""
    from kitsunox.rules.disguised import detect_format

    for _ in range(MAX_IMAGES):
        fmt = detect_format(data[:PREFIX_BYTES])
        walked = walk(data, fmt) if fmt in PASSIVE_MEDIA and fmt in WALKS else None
        if walked is None or not walked.end:
            break
        data = walked.trailing(data)
    return data


def _unread(segment: Segment) -> _Read:
    """A segment past `MAX_DECODED_SEGMENTS` or the budget: not classified, but still searched
    for a native program (v8), so that larger decoys don't hide one: at its start, or anywhere in
    what its first bytes or its `data:` media type would explain as an image, a font or media."""
    from kitsunox.rules.disguised import detect_format

    whole = decode(segment, len(segment.body))
    if whole is None:
        return _Read(segment, None)
    if (program := program_format(whole.data)) is not None:
        return _Read(segment, Content("program", PROGRAM_NAMES[program]), whole.layers)
    fmt = detect_format(whole.data[:PREFIX_BYTES])
    if (fmt in PASSIVE_MEDIA or _PASSIVE_MIME.match(segment.mime) is not None) and (
        found := find_program(whole.data, text=False)
    ) is not None:
        carrier = f"{fmt} data" if fmt in PASSIVE_MEDIA else f"a `{segment.mime}` body"
        what = f"{carrier} that holds a {PROGRAM_NAMES[found.format]}"
        return _Read(segment, Content("program", what), whole.layers)
    return _Read(segment, None)


def _needs_whole(head: bytes) -> bool:
    """Whether a decoded prefix can't tell what the whole is: compressed data (gzip, zlib),
    or text, whose capabilities may be anywhere in it."""
    return head[:2] in _ZLIB_HEADS or not looks_binary(head[:PREFIX_BYTES])


def _decoded_first(text: str, ordered: list[Segment]) -> list[Segment]:
    """The `MAX_DECODED_SEGMENTS` segments decoded, from `ordered` (largest first): fix loop
    F7 (review of #6, R6-16), so that explained decoys larger than a payload (64 image `data:`
    URIs) don't take every place, first those a decoding call is handed (`atob("...")`,
    `Buffer.from("...", "base64")`: `_FED`), then the largest, and as many places for the
    largest whose `data:` media type doesn't explain them."""
    fed = [s for s in ordered if _FED.search(text, max(0, s.start - 80), s.start)]
    plain = [s for s in ordered if not _explaining_mime(s.mime)]
    third = MAX_DECODED_SEGMENTS // 3
    chosen = dict.fromkeys([*fed[:third], *ordered[:third], *plain[:third]])
    for segment in ordered:
        if len(chosen) >= MAX_DECODED_SEGMENTS:
            break
        chosen.setdefault(segment)
    return list(chosen)[:MAX_DECODED_SEGMENTS]


def survey(text: str) -> Survey:
    """`text`'s encoded segments read: `MAX_DECODED_SEGMENTS` of them decoded (at most
    `MAX_DECODED_BYTES` in all; `_decoded_first` chooses) and classified, for the escalations.
    The volume counts the segments of at least `MIN_COUNTED` characters: those decoded by what
    they are, the rest as unexplained unless their `data:` media type explains them."""
    ordered = sorted(segments(text), key=lambda s: (-s.chars, s.start))
    decoded = set(_decoded_first(text, ordered))
    budget = MAX_DECODED_BYTES
    read: list[_Read] = []
    unexplained = explained = listed = 0
    for segment in ordered:
        counted = segment.chars >= MIN_COUNTED
        if segment in decoded:
            reading, spent = _read(segment, budget, cut=segment.end >= len(text))
            budget -= spent
        elif counted:
            reading = _unread(segment)
        else:
            continue  # neither decoded nor counted
        read.append(reading)
        if not counted:
            continue
        if reading.content is not None:
            known = reading.content.kind == "explained"
        else:
            known = _explaining_mime(segment.mime)
        if known:
            explained += segment.chars
        else:
            unexplained += segment.chars
            if segment.kind in LISTED_KINDS and (
                reading.content is None or not reading.content.escalates
            ):
                listed += segment.chars
    return Survey(tuple(read), unexplained, explained, listed)


def runs_code(text: str) -> bool:
    """E2's run test: a `RUN_CALL` match that isn't `Function("return this")`, the global
    object lookup of bundlers' runtimes (fix loop F7, review of #6, R6-15: v4 exempted it for
    E1 only, as `static.dynamic-code` does)."""
    return any(not _POLYFILL.match(text, m.start()) for m in RUN_CALL.finditer(text))


_POLYFILL: Final = re.compile(r"(?:new\s+)?Function\s*\(\s*[\"']return this[\"']\s*\)")


def _line_and_snippet(text: str, start: int, end: int) -> tuple[int, str]:
    from kitsunox.rules.static import _line_and_snippet as line_and_snippet

    return line_and_snippet(text, start, end)


class EncodedBlob:
    """Encoded volume by file, and what it decodes to (module doc)."""

    # v2: MEDIUM -> LOW. 2026-10-27, A/B first releases: benign 2.2%/2.6%, malicious 6.0%/2.7%.
    # v3 (step 4 W9, decision 0034): volume tiers, explained data subtracted, escalations.
    # v4 (step 4 review fixes): `Function("return this")`, the global-object lookup of
    # bundlers' runtimes, is no "dynamic code" in decoded JavaScript (`static.dynamic-code`
    # exempts it; a Vite inline worker with webpack's runtime was MEDIUM by E1), and the
    # compiled-language markers are bounded (they were quadratic without a closing bracket).
    # v5 (fix loop F1, review of #6, R6-3): the script and source markers are linear: a
    # line-start marker indents with `[ \t]*`, and `import ... from` reads at most 64 words
    # (one base64 literal of `import ` repeated took 21 s for 187 KB).
    # v6 (fix loop F7, review of #6): segments wrapped at one width, arrays in chunks and of
    # hex numbers, and literals added with `push` (R6-13; a wrapped run after a PEM header is
    # explained); E2's run test leaves out `Function("return this")` as E1's does (R6-15);
    # the segments a decoding call is handed are decoded first (R6-16).
    # v7 (review round 1 of the fix loop): E3 counts the volume outside byte arrays and wrapped
    # runs (`placed_volume`): v6's new kinds raised test vectors and mail fixtures to MEDIUM.
    # v8 (decision 0048): an image, a font or media is no longer explained by its first bytes
    # alone (`_held`, `_unread`): a program in it, or code after its end, is E1; encrypted data
    # in an SVG, or much unexplained binary data in its `<metadata>`, is MEDIUM (E4).

    id: ClassVar[str] = "static.encoded-blob"
    version: ClassVar[int] = 8
    severity: ClassVar[Severity] = Severity.LOW
    weight: ClassVar[float] = 1.0
    escalated_weight: ClassVar[float] = 3.0
    title: ClassVar[str] = "Encoded data"

    def evaluate_text(self, text: str) -> Sequence[FileMatch]:
        found = survey(text)
        out: list[FileMatch] = []
        escalations = 0
        code_noted = False
        for reading in found.read:
            content = reading.content
            if content is None:
                continue
            if content.escalates and escalations < MAX_ESCALATIONS:
                out.append(self._escalation(text, reading, content))
                escalations += 1
            elif content.kind == "script" and not code_noted:
                out.append(self._code(text, reading, content))
                code_noted = True
        largest = found.largest_unexplained
        if largest is None or found.unexplained < VOLUME_TIERS[0]:
            return out
        if (hidden := _hidden_data(text, found)) is not None:
            out.append(self._hidden(text, hidden))
        if found.unexplained >= RUN_VOLUME and DECODE_CALL.search(text) and runs_code(text):
            out.append(self._runs(text, largest, found.unexplained))
        out.append(self._volume(text, largest, found))
        return out

    def _match(
        self,
        text: str,
        segment: Segment,
        severity: Severity,
        weight: float,
        explanation: str,
    ) -> FileMatch:
        line, snippet = _line_and_snippet(text, segment.start, segment.end)
        return FileMatch(
            rule_id=self.id,
            rule_version=self.version,
            severity=severity,
            weight=weight,
            title=self.title,
            explanation=explanation,
            line=line,
            snippet=snippet,
        )

    def _volume(self, text: str, largest: _Read, found: Survey) -> FileMatch:
        weight = float(sum(found.unexplained >= tier for tier in VOLUME_TIERS))
        explained = (
            f" ({found.explained:,} more explain themselves: source maps, images, fonts,"
            " WebAssembly, markup)"
            if found.explained
            else ""
        )
        segment = largest.segment
        listed = (
            f"; {found.listed:,} of them are in byte arrays or wrapped runs (test vectors, mail"
            " attachments), which don't count for where the file is"
            if found.listed
            else ""
        )
        return self._match(
            text,
            segment,
            Severity.LOW,
            weight,
            f"{found.unexplained:,} encoded characters that nothing explains{explained}{listed};"
            f" the largest is {_KINDS[segment.kind]} of {segment.chars:,}"
            f"{_what(largest)}. Volume alone is LOW (weight 1 from 10k, 2 from 100k, 3 from 1M).",
        )

    def _escalation(self, text: str, reading: _Read, content: Content) -> FileMatch:
        segment = reading.segment
        uses = "; ".join(f"{name} (`{shown}`)" for name, shown in content.capabilities)
        does = f" that uses {uses}" if content.kind == "script" else ""
        what = f"{content.what}" if content.kind == "program" else _language(content.what)
        return self._match(
            text,
            segment,
            Severity.MEDIUM,
            self.escalated_weight,
            f"{_KINDS[segment.kind].capitalize()} of {segment.chars:,} encoded characters decodes"
            f" ({', then '.join(reading.layers)}) to {what}{does} (E1).",
        )

    def _code(self, text: str, reading: _Read, content: Content) -> FileMatch:
        segment = reading.segment
        return self._match(
            text,
            segment,
            Severity.INFO,
            0.0,
            f"{_KINDS[segment.kind].capitalize()} of {segment.chars:,} encoded characters"
            f" {CODE_NOTE} ({', then '.join(reading.layers)}): {_language(content.what)}.",
        )

    def _runs(self, text: str, largest: _Read, volume: int) -> FileMatch:
        return self._match(
            text,
            largest.segment,
            Severity.MEDIUM,
            self.escalated_weight,
            f"{volume:,} encoded characters that nothing explains, in a file that also decodes"
            " text and runs code (`eval`, `Function`, `vm`, `child_process`): decoded and run"
            " (E2).",
        )

    def _hidden(self, text: str, hidden: _Hidden) -> FileMatch:
        segment = hidden.readings[0].segment
        volume = sum(r.segment.chars for r in hidden.readings)
        pieces = len(hidden.readings)
        what = _KINDS[segment.kind].capitalize() if pieces == 1 else f"{pieces} pieces"
        return self._match(
            text,
            segment,
            Severity.MEDIUM,
            self.escalated_weight,
            f"{what} of {volume:,} encoded characters in {hidden.where},"
            f" {hidden.why} stored in an image, which never shows it (E4).",
        )

    # Stage 2's raises by path (`stages.static`).

    @classmethod
    def volume(cls, match: FileMatch) -> int | None:
        """The unexplained characters a volume match counts, or None for another match."""
        if match.rule_id != cls.id or match.severity != Severity.LOW:
            return None
        found = _VOLUME.match(match.explanation)
        return int(found.group(1).replace(",", "")) if found else None

    @classmethod
    def placed_volume(cls, match: FileMatch) -> int | None:
        """`volume` without what byte arrays and wrapped runs hold (v7, review round 1 of the
        fix loop): E3's count. A test vector written as `0x..` bytes in `test/vectors.py`, or
        a mail fixture's wrapped attachment, is how such data is written, not data placed
        where nothing should need it; v6's new array and wrapped kinds raised them to MEDIUM.
        An array that decodes to code or a program escalates by E1 and counts here too."""
        volume = cls.volume(match)
        if volume is None:
            return None
        listed = _LISTED.search(match.explanation)
        return volume - (int(listed.group(1).replace(",", "")) if listed else 0)

    @classmethod
    def code(cls, match: FileMatch) -> bool:
        """Whether `match` is the INFO note that a segment decodes to code."""
        return (
            match.rule_id == cls.id
            and match.severity == Severity.INFO
            and CODE_NOTE in match.explanation
        )

    @classmethod
    def placed(cls, match: FileMatch) -> FileMatch:
        """A volume `match` raised to MEDIUM 3 by its path (E3)."""
        return cls._raised(match, PLACED_NOTE)

    @classmethod
    def in_manifest(cls, match: FileMatch) -> FileMatch:
        """The `code` note raised to MEDIUM 3: code encoded in `package.json`."""
        return cls._raised(match, MANIFEST_NOTE)

    @classmethod
    def _raised(cls, match: FileMatch, note: str) -> FileMatch:
        return match.model_copy(
            update={
                "severity": Severity.MEDIUM,
                "weight": cls.escalated_weight,
                "explanation": match.explanation + note,
            }
        )

    @staticmethod
    def kept_in_docs(match: FileMatch) -> bool:
        """Whether `match` is never lowered as documentation or a test: E3 is about exactly
        that place, and a program in an image or encrypted data in an SVG (v8) is taken out of
        the file by other code, so it matters nothing that the file itself doesn't run."""
        return match.rule_id == EncodedBlob.id and (
            PLACED_NOTE in match.explanation or _CARRIED.search(match.explanation) is not None
        )


@dataclass(frozen=True)
class _Hidden:
    """E4: the `readings` it is about (the largest first), `where` in the SVG they are, and
    `why`."""

    readings: tuple[_Read, ...]
    where: str
    why: str


def _hidden_data(text: str, found: Survey) -> _Hidden | None:
    """The unexplained data of an SVG that is E4, or None. What tells is the markup around it:

    - a cipher's name or parameters (`_CIPHER`), beside `VOLUME_TIERS[0]` characters or more:
      anywhere in a file that is an SVG document (`svg_document`), or in a `<metadata>` element
      of any other text that has an SVG in it;
    - or, for at least `VOLUME_TIERS[1]` characters of binary data in a `<metadata>` element, no
      word of content credentials before it (C2PA stores its signed manifest there in base64)."""
    if "<svg" not in text:
        return None
    from kitsunox.rules.format_mismatch import svg_document

    unexplained = [
        r
        for r in found.read  # the largest first
        if r.segment.chars >= MIN_COUNTED and (r.content is None or r.content.kind != "explained")
    ]
    elements = [(start, end, "an SVG's `<metadata>`") for start, end in _metadata_spans(text)]
    if svg_document(text[:4096].encode("utf-8", "replace")):
        elements.append((0, len(text), "an SVG"))
    for start, end, where in elements:
        inside = tuple(r for r in unexplained if start <= r.segment.start < end)
        volume = sum(r.segment.chars for r in inside)
        if volume < VOLUME_TIERS[0]:
            continue
        if (cipher := _cipher(text, start, end, found)) is not None:
            return _Hidden(inside, where, f"beside `{cipher}`: encrypted data")
        binary = [r for r in inside if r.content is None or r.content.kind in ("binary", "archive")]
        first = min((r.segment.start for r in binary), default=start)
        if (
            start > 0
            and sum(r.segment.chars for r in binary) >= VOLUME_TIERS[1]
            and binary[0].content is not None
            and "c2pa" not in text[start:first][-METADATA_WINDOW:].lower()
        ):
            why = f"that decodes to {binary[0].content.what}: data"
            return _Hidden(tuple(binary), where, why)
    return None


def _cipher(text: str, start: int, end: int, found: Survey) -> str | None:
    """A cipher's name or parameters in the markup of `text[start:end]`, outside its encoded
    segments, as shown."""
    encoded = sorted((r.segment.start, r.segment.end) for r in found.read)
    starts = [a for a, _ in encoded]
    for match in _CIPHER.finditer(text, start, end):
        at = bisect.bisect_right(starts, match.start()) - 1
        if at < 0 or encoded[at][1] <= match.start():
            shown = text[match.start() : match.start() + 60].split(">")[0]
            return " ".join(shown.split())
    return None


def _metadata_spans(text: str) -> list[tuple[int, int]]:
    """Where the `<metadata>` elements of `text` start and end (at most `MAX_ELEMENTS`; one that
    is never closed runs to the end). A closing tag in a comment closes nothing."""
    comments: list[tuple[int, int]] = []
    at = text.find("<!--")
    while at >= 0:
        end = text.find("-->", at + 4)
        comments.append((at, end if end >= 0 else len(text)))
        at = text.find("<!--", end) if end >= 0 else -1
    opened = [a for a, _ in comments]

    def commented(place: int) -> bool:
        index = bisect.bisect_right(opened, place) - 1
        return index >= 0 and place < comments[index][1]

    spans: list[tuple[int, int]] = []
    start: int | None = None
    for tag in _METADATA.finditer(text):
        if commented(tag.start()):
            continue
        if tag.group(1):
            if start is not None:
                spans.append((start, tag.start()))
            start = None
        elif start is None:
            start = tag.start()
        if len(spans) >= MAX_ELEMENTS:
            return spans
    return [*spans, (start, len(text))] if start is not None else spans


def _what(reading: _Read) -> str:
    content = reading.content
    if content is None:
        return " (not decoded: past the segment or decoding cap)"
    return f", which decodes ({', then '.join(reading.layers)}) to {_language(content.what)}"


def _language(what: str) -> str:
    """A script language's name as code (`JavaScript code`), other kinds as they are."""
    from kitsunox.rules.disguised import SCRIPT_NAMES

    return SCRIPT_NAMES.get(what, what)
