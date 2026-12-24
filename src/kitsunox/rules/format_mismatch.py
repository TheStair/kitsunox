"""Stage 2 artifact rule `static.format-mismatch`: a file that is a real image, font, archive,
document or WebAssembly module, and hides something past its end or in its bytes (step 4 W7,
the owner's idea 1; decision 0033).

`static.disguised-file` asks whether a file is what its name says. A polyglot is what its name
says *and* something else: a valid PNG with JavaScript after its `IEND`, a font whose header
length is impossible because the bytes are a script, a GIF with a ZIP appended, an SVG that
runs a script. Each file whose first bytes are a format `util.formats.walk` knows is walked to
where the format really ends, and what is left over, or what the structure holds, is
classified (`inspect`, cached by the content's SHA-256: a font shipped by every release of a
package is walked once):

- HIGH 5: a script after the end that uses process execution, the network, credentials or
  dynamic code (after binary padding too, read by its printable runs; or in place of a PDF's
  incremental update); a program after the end; a broken structure whose bytes are such a
  script; an SVG that runs a script (a `<script>`, an event handler such as `onload=`, a
  `javascript:` link) under a name that isn't markup's (`logo.png`);
- MEDIUM 3: the same script without those capabilities; an archive after the end; a script
  embedded in an image or a font (a printable run, a PNG `tEXt`, `zTXt` or `iTXt` chunk, a GIF
  comment or application extension); a PNG text chunk too large to inflate whole
  (`stored-unread`); an SVG script that uses them under a markup name (`.svg`, `.html`, ...);
- LOW 1: an SVG script that uses none of them, under a markup name;
- INFO: any other bytes after the end (padding, NUL bytes and whitespace aside).

Which files: every file whose first bytes are a walkable format and that either claims a
binary format by its name (`rules.disguised.CLAIMS`) or reads as binary
(`util.binary.looks_binary`): a text file under a text name that happens to start with `GIF8`
or `true` is text, not a polyglot. A file `static.disguised-file` already reports as a script
(text under a binary format's name) is left to it; an archive it reports under an image's or
a font's name (LOW) is still inspected here (v4). Script text inside WebAssembly is never
looked for (wasm-bindgen's glue is there in every Rust module), nor inside a PDF's first part
or an archive (they hold text files); a script after their end is, and so is one in place of a
PDF's incremental update. A partial read's omitted files have only their heads, so they aren't
walked.
"""

from __future__ import annotations

import hashlib
import itertools
import re
import threading
from collections import OrderedDict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Final

from kitsunox.core.models import Evidence, EvidenceKind, Finding, Severity, VersionSnapshot
from kitsunox.core.rules import BaseRule
from kitsunox.rules.disguised import (
    ARCHIVES,
    CLAIMS,
    JAVASCRIPT_CAPABILITIES,
    SCRIPT_NAMES,
    Disguise,
    capabilities,
    detect_format,
    disguise,
    extension,
    script_in,
)
from kitsunox.util.binary import FORMATS, looks_binary
from kitsunox.util.formats import (
    MAX_WALK_BYTES,
    pdf_ends,
    program_format,
    stored_text,
    walk,
    walked_format,
)

# Formats whose bytes are pictures or glyphs: a script in them is embedded, not stored.
IMAGES_AND_FONTS: Final = frozenset(
    {"png", "gif", "jpeg", "bmp", "ico", "riff", "woff", "woff2", "sfnt"}
)
# Names under which an SVG with a script is a page (markup and templates), not a disguise.
MARKUP_NAMES: Final = frozenset(
    {"svg", "html", "htm", "xhtml", "xht", "xml", "vue", "svelte", "astro", "ejs", "hbs", "njk"}
)
# A script hiding among binary bytes is a long run of printable ASCII.
EMBEDDED_MIN: Final = 256
TRAILING_RUN_MIN: Final = 64
# At most this many printable runs of a file are read as possible scripts.
MAX_RUNS: Final = 32
CACHE_ENTRIES: Final = 16_384
MAX_FINDINGS: Final = 5
_PRINTABLE: Final = bytes([9, 10, 13, *range(32, 127)])
_PADDING: Final = b"\x00 \t\r\n"
_PRINTABLE_RUN: Final = re.compile(rb"[\t\n\r\x20-\x7e]{%d,}" % EMBEDDED_MIN)
_TAIL_RUN: Final = re.compile(rb"[\t\n\r\x20-\x7e]{%d,}" % TRAILING_RUN_MIN)
# What may come before an SVG document's root element: an XML declaration or processing
# instruction, a comment, a doctype (each to its end).
_PROLOGUE: Final = ((b"<?", b"?>"), (b"<!--", b"-->"), (b"<!doctype", b">"))
_WHITESPACE: Final = b" \t\r\n\f"
_SVG_SCRIPT: Final = re.compile(
    rb"<(?:svg:)?script\b.*?(?:</(?:svg:)?script\s*>|\Z)", re.DOTALL | re.IGNORECASE
)
# An event-handler attribute (`onload=`, `onerror=`, `onclick=`, quoted or not) or a link
# whose target is `javascript:` (`href`, `xlink:href`), with its value. Only after whitespace,
# a quote or `/`: `button=`, `data-onload=` and `img.onload =` are none. An unclosed quote
# runs to the end (once: a value that must close was rescanned from every handler).
_SVG_HANDLER: Final = re.compile(
    rb"(?<=[\s\"'/])(?:on[a-z]{3,40}\s*+=\s*+"
    rb"|(?:xlink:)?href\s*+=\s*+(?=[\"']?[ \t]*+javascript:))"
    rb"(?:\"[^\"]*+\"?|'[^']*+'?|[^\s>\"']++)",
    re.IGNORECASE,
)
# XML namespace names: identifiers that look like URLs (`createElementNS("http://www.w3.org/
# 2000/svg", "rect")`), not addresses anything is fetched from.
_NAMESPACE_URL: Final = re.compile(r"https?://www\.w3\.org/[\w./#-]*")
_FORMAT_NAMES: Final = {
    "png": "PNG image",
    "gif": "GIF image",
    "jpeg": "JPEG image",
    "riff": "RIFF file (WebP, WAV or AVI)",
    "woff": "WOFF font",
    "woff2": "WOFF2 font",
    "sfnt": "TrueType/OpenType font",
    "wasm": "WebAssembly module",
    "zip": "ZIP archive",
    "gzip": "gzip file",
    "pdf": "PDF document",
    "ico": "icon file",
    "bmp": "bitmap",
}
_PROGRAM_NAMES: Final = {
    "elf": "an ELF program",
    "pe": "a Windows PE program",
    "macho": "a Mach-O program",
}
SNIPPET_CHARS: Final = 160


@dataclass(frozen=True)
class Mismatch:
    """What a file holds besides its format. `shape`: `trailing-program`,
    `trailing-archive`, `trailing-script`, `trailing-data`, `broken-script`,
    `embedded-script` or `svg-script`; `fmt`: the file's format; `what`: what was found
    (`JavaScript`, `ELF`, `zip`); `offset`: where it starts; `capabilities`: what a script
    uses."""

    shape: str
    fmt: str
    what: str
    snippet: str
    offset: int = 0
    size: int = 0
    capabilities: tuple[tuple[str, str], ...] = ()
    problem: str = ""
    encoded: bool = False


def _hex(data: bytes) -> str:
    return data[:16].hex()


def _script_mismatch(shape: str, fmt: str, script: Disguise, offset: int, size: int) -> Mismatch:
    return Mismatch(
        shape=shape,
        fmt=fmt,
        what=script.what,
        snippet=script.snippet,
        offset=offset,
        size=size,
        capabilities=script.capabilities,
        encoded=script.encoded,
    )


def _trailing(fmt: str, content: bytes, end: int, tail: bytes) -> Mismatch:
    """What follows a format's end: a program, an archive, a script or other bytes."""
    rest = content[end:]
    offset = end + len(rest) - len(rest.lstrip(_PADDING))
    if (program := program_format(tail)) is not None:
        return Mismatch("trailing-program", fmt, program, _hex(tail), offset, len(tail))
    found = detect_format(tail, binary=looks_binary(tail))
    if found in ARCHIVES:
        return Mismatch("trailing-archive", fmt, found or "", _hex(tail), offset, len(tail))
    if (hidden := _script_among(tail)) is not None:
        script, at, size = hidden
        return _script_mismatch("trailing-script", fmt, script, offset + at, size)
    return Mismatch("trailing-data", fmt, "", _hex(tail), offset, len(tail))


def _script_among(data: bytes) -> tuple[Disguise, int, int] | None:
    """The script `data` is (`script_in`), with where it starts and its size; or, when `data`
    reads as binary, the script one of its printable runs of `TRAILING_RUN_MIN` or more is
    (fix loop F6, R6-11: a script after a few KB of control bytes read as binary, so as
    `trailing-data`). The first `MAX_RUNS` runs are read one by one, the rest joined (so
    decoy runs can't push a script past the cap)."""
    if (script := script_in(data)) is not None:
        return script, 0, len(data)
    if not looks_binary(data):
        return None
    rest: list[re.Match[bytes]] = []
    for count, run in enumerate(_TAIL_RUN.finditer(data)):
        if count >= MAX_RUNS:
            rest.append(run)
        elif (script := script_in(run.group(0))) is not None:
            return script, run.start(), len(run.group(0))
    if rest and (script := script_in(b"\n".join(m.group(0) for m in rest))) is not None:
        return script, rest[0].start(), rest[-1].end() - rest[0].start()
    return None


def _magic_length(fmt: str, content: bytes) -> int:
    return max(
        (len(magic) for at, magic in FORMATS[fmt] if at == 0 and content.startswith(magic)),
        default=0,
    )


def _broken(fmt: str, content: bytes, problem: str) -> Mismatch | None:
    """A broken structure whose bytes are a script: all of it after the magic number, or the
    run of printable text that ends the file."""
    start = _magic_length(fmt, content)
    candidates = [(start, content[start:])]
    run_start = len(content.rstrip(_PRINTABLE))
    if len(content) - run_start >= TRAILING_RUN_MIN and run_start > start:
        candidates.append((run_start, content[run_start:]))
    for offset, body in candidates:
        if (script := script_in(body)) is not None:
            found = _script_mismatch("broken-script", fmt, script, offset, len(body))
            return replace(found, problem=problem)
    return None


def _embedded(fmt: str, content: bytes) -> Mismatch | None:
    """A script in an image's or a font's bytes: a long run of printable text that reads as
    one (a PNG `tEXt` chunk, a JPEG comment). The first `MAX_RUNS` runs are read one by one,
    the rest joined (fix loop F6: until then the rest were never read, so 32 decoy runs hid a
    script after them)."""
    rest: list[re.Match[bytes]] = []
    for count, run in enumerate(_PRINTABLE_RUN.finditer(content)):
        if count >= MAX_RUNS:
            rest.append(run)
        elif (script := script_in(run.group(0))) is not None:
            return _script_mismatch("embedded-script", fmt, script, run.start(), len(run.group(0)))
    if rest and (script := script_in(b"\n".join(m.group(0) for m in rest))) is not None:
        size = rest[-1].end() - rest[0].start()
        return _script_mismatch("embedded-script", fmt, script, rest[0].start(), size)
    return None


def inspect(content: bytes) -> Mismatch | None:
    """What a file of a walkable format holds besides that format (the most severe shape), or
    None. A pure function of the bytes; the name is judged in `FormatMismatch`."""
    walked = walk(content)
    if walked is None:
        return None
    if walked.end is None:
        return _broken(walked.format, content, walked.problem)
    tail = walked.trailing(content)
    trailing = _trailing(walked.format, content, walked.end, tail) if tail else None
    if trailing is not None and trailing.shape != "trailing-data":
        return trailing
    if walked.format == "pdf" and (update := _pdf_update(content)) is not None:
        return update
    if walked.format in IMAGES_AND_FONTS:
        embedded = _embedded(walked.format, content[: walked.end])
        if embedded is None:
            embedded = _stored(walked.format, content[: walked.end])
        if embedded is not None:
            return embedded
    return trailing


def _pdf_update(content: bytes) -> Mismatch | None:
    """A script in place of one of a PDF's incremental updates (fix loop F6, R6-10): the bytes
    between two `%%EOF`s (`util.formats.pdf_ends`) that read as a script, a `%` comment line
    and `//%%EOF` around it."""
    ends = pdf_ends(content)
    parts = list(itertools.pairwise(ends))
    if len(parts) > MAX_RUNS:  # the rest read as one: bounded work, no decoys
        parts[MAX_RUNS:] = [(parts[MAX_RUNS][0], ends[-1])]
    for start, end in parts:
        if (hidden := _script_among(content[start:end])) is not None:
            script, at, size = hidden
            return _script_mismatch("trailing-script", "pdf", script, start + at, size)
    return None


def _stored(fmt: str, content: bytes) -> Mismatch | None:
    """A script in the text a PNG's chunks or a GIF's extensions store (fix loop F6, R6-10:
    `zTXt` and `iTXt` are inflated, a GIF's 255-byte sub-blocks joined, a `tEXt` read whole
    whatever bytes break its printable runs); a compressed chunk too large to inflate whole
    within `util.formats.TEXT_BUDGET` is `stored-unread`."""
    stored = stored_text(content, fmt)
    pieces = stored.pieces[:MAX_RUNS]
    if len(stored.pieces) > MAX_RUNS:  # the rest read joined: bounded work, no decoys
        rest = stored.pieces[MAX_RUNS:]
        pieces.append((rest[0][0], b"\n".join(text for _, text in rest)))
    for offset, text in pieces:
        if (hidden := _script_among(text)) is not None:
            script, _, size = hidden
            return _script_mismatch("embedded-script", fmt, script, offset, size)
    if stored.unread is not None:
        return Mismatch("stored-unread", fmt, "", _hex(content[stored.unread :]), stored.unread)
    return None


def svg_document(content: bytes) -> bool:
    """Whether `content` is an SVG document: its root element, after any XML declaration,
    comments and doctype in its first 4 KB, is `<svg>`."""
    head = content[:4096].removeprefix(b"\xef\xbb\xbf").lower()
    at = 0
    while True:
        at = len(head) - len(head[at:].lstrip(_WHITESPACE))
        for opening, closing in _PROLOGUE:
            if head.startswith(opening, at):
                end = head.find(closing, at + len(opening))
                if end < 0:
                    return False
                at = end + len(closing)
                break
        else:
            return re.match(rb"<(?:svg:)?svg[\s>/]", head[at : at + 9]) is not None


def svg_script(content: bytes) -> Mismatch | None:
    """An SVG (by its first bytes) holding a `<script>` element, an event-handler attribute
    (`onload="..."`) or a `javascript:` link, or None. Fix loop F6 (R6-12): until then only
    `<script>` elements were seen, and a handler is the usual way an SVG runs a script."""
    if len(content) > MAX_WALK_BYTES:
        return None
    if not svg_document(content):
        return None
    scripts = [*_SVG_SCRIPT.finditer(content), *_SVG_HANDLER.finditer(content)]
    if not scripts:
        return None
    scripts.sort(key=lambda m: m.start())
    text = "\n".join(m.group(0).decode("utf-8", errors="replace") for m in scripts)
    flat = " ".join(text[: SNIPPET_CHARS * 4].split())
    snippet = flat[:SNIPPET_CHARS] + ("..." if len(flat) > SNIPPET_CHARS else "")
    return Mismatch(
        shape="svg-script",
        fmt="svg",
        what="JavaScript",
        snippet=snippet,
        offset=scripts[0].start(),
        size=sum(len(m.group(0)) for m in scripts),
        capabilities=capabilities(_NAMESPACE_URL.sub("", text), JAVASCRIPT_CAPABILITIES),
    )


class _Cache:
    """`inspect`'s results by content SHA-256, the most recent `CACHE_ENTRIES`; thread-safe
    (Stage 2 reads batches in threads)."""

    def __init__(self, entries: int = CACHE_ENTRIES) -> None:
        self.entries = entries
        self.results: OrderedDict[str, Mismatch | None] = OrderedDict()
        self.lock = threading.Lock()

    def inspect(self, content: bytes) -> Mismatch | None:
        digest = hashlib.sha256(content).hexdigest()
        with self.lock:
            if digest in self.results:
                self.results.move_to_end(digest)
                return self.results[digest]
        result = inspect(content)
        with self.lock:
            self.results[digest] = result
            while len(self.results) > self.entries:
                self.results.popitem(last=False)
        return result


def severity_of(found: Mismatch, ext: str | None) -> Severity:
    """The severity of a shape (the module's table) under the extension `ext`."""
    capable = bool(found.capabilities)
    match found.shape:
        case "trailing-program":
            return Severity.HIGH
        case "trailing-script" | "broken-script":
            return Severity.HIGH if capable else Severity.MEDIUM
        case "trailing-archive" | "embedded-script" | "stored-unread":
            return Severity.MEDIUM
        case "svg-script":
            if ext not in MARKUP_NAMES:
                return Severity.HIGH
            return Severity.MEDIUM if capable else Severity.LOW
    return Severity.INFO


WEIGHTS: Final = {Severity.HIGH: 5.0, Severity.MEDIUM: 3.0, Severity.LOW: 1.0, Severity.INFO: 0.0}
SEVERITY_ORDER: Final = (Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO)


def _disguised_script(ext: str | None, content: bytes) -> bool:
    """Whether `static.disguised-file` reports `content` under `ext` as a script. Only a script
    is left to it (fix loop F6, R6-7): an archive under an image's or a font's name is LOW
    there, and a ZIP with a script after its end, renamed from `.zip` to `.png`, dropped from
    HIGH to that LOW."""
    found = disguise(ext, content, native=True)
    return found is not None and found.kind == "script"


class FormatMismatch(BaseRule):
    """A real image, font, archive, document or WebAssembly module that hides a script, a
    program or an archive past its end or in its bytes, or an SVG that runs a script
    (the module's table)."""

    id = "static.format-mismatch"
    # v2 (step 4 review fixes): an SVG's script is judged by JavaScript's forms only, with XML
    # namespace URLs left out (an interactive SVG's `createElementNS("http://www.w3.org/2000/
    # svg", ...)` was MEDIUM "network", and minified code matched the shell's `| sh`); a script
    # whose only "dynamic code" is `Function("return this")` uses none; a font collection whose
    # table directories overlap is broken (`util.formats`: the walk was fonts x tables long).
    # v3 (fix loop F1, review of #6, R6-3): the script markers are linear (`rules.disguised`):
    # a PNG's magic number and 50,000 newlines took 93 s, `import ` repeated after an `IEND`
    # 10 s for 140 KB.
    # v4 (fix loop F6, review of #6): an archive under an image's or a font's name is still
    # inspected (R6-7: only a script is left to `static.disguised-file`); a WOFF or WOFF2 ends
    # where its tables do, not where its header's length says, and a PDF at a `%%EOF` only
    # when what led to it is PDF, each incremental update read for a script (R6-10); a PNG's
    # text chunks (`zTXt`, `iTXt` inflated) and a GIF's extensions (sub-blocks joined) are read
    # whole (R6-10), as are the printable runs past `MAX_RUNS`; a binary-looking tail is read
    # by its printable runs (R6-11); an SVG's event handlers and `javascript:` links run a
    # script (R6-12).
    version = 4
    severity = Severity.HIGH
    weight = 5.0
    title = "File holds more than its format"

    def __init__(self) -> None:
        self.cache = _Cache()

    def check(self, path: str, content: bytes) -> Mismatch | None:
        """What the file at `path` holds besides its format, or None."""
        ext = extension(path)
        if walked_format(content) is not None:
            claimed = ext is not None and ext in CLAIMS
            if not claimed and not looks_binary(content):
                return None  # text under a text name that starts like a format
            if claimed and _disguised_script(ext, content):
                return None  # `static.disguised-file`'s: a script under a format's name
            return self.cache.inspect(content)
        return svg_script(content)

    def evaluate_artifact(
        self, snapshot: VersionSnapshot, files: Mapping[str, bytes]
    ) -> Sequence[Finding]:
        found = []
        for path in sorted(files):
            mismatch = self.check(path, files[path])
            if mismatch is not None:
                found.append(self._finding(path, mismatch))
        found.sort(key=lambda f: SEVERITY_ORDER.index(f.severity))
        return found[:MAX_FINDINGS]

    def _finding(self, path: str, found: Mismatch) -> Finding:
        ext = extension(path)
        severity = severity_of(found, ext)
        evidence = Evidence(
            kind=EvidenceKind.FILE_SPAN, path=path, line_start=1, snippet=found.snippet
        )
        return self.finding(
            explain(path, ext, found), evidence, severity=severity, weight=WEIGHTS[severity]
        )


def _script(found: Mismatch) -> str:
    encoded = " (base64-encoded)" if found.encoded else ""
    return f"{SCRIPT_NAMES[found.what]}{encoded}{_uses(found)}"


def _uses(found: Mismatch) -> str:
    if not found.capabilities:
        return ""
    return " that uses " + ", ".join(f"{name} (`{hit}`)" for name, hit in found.capabilities)


def explain(path: str, ext: str | None, found: Mismatch) -> str:
    """A finding's explanation."""
    fmt = _FORMAT_NAMES.get(found.fmt, found.fmt)
    at = f"`{path}` is a {fmt}, but"
    after = f"after its end (byte {found.offset}, {found.size} bytes)"
    match found.shape:
        case "trailing-program":
            return f"{at} {_PROGRAM_NAMES[found.what]} follows {after}."
        case "trailing-archive":
            return f"{at} a {found.what} archive follows {after}."
        case "trailing-script":
            return f"{at} {_script(found)} follows {after}."
        case "broken-script":
            return (
                f"`{path}` starts like a {fmt}, but its structure breaks ({found.problem}) and "
                f"its bytes from byte {found.offset} are {_script(found)}."
            )
        case "embedded-script":
            return (
                f"{at} its bytes hold {_script(found)} ({found.size} characters at "
                f"byte {found.offset}): a script stored inside a picture or a font."
            )
        case "stored-unread":
            return (
                f"`{path}` is a {fmt}, but a compressed text chunk at byte {found.offset} "
                "inflates to more than the 4 MiB read: what it stores could not be read whole."
            )
        case "svg-script":
            named = (
                "an SVG name"
                if ext == "svg"
                else ("a markup name" if ext in MARKUP_NAMES else f"the name `.{ext or ''}`")
            )
            return (
                f"`{path}` is an SVG image under {named} that runs a script{_uses(found)}: "
                "a browser that opens it runs the script."
            )
    return f"{at} {found.size} other bytes follow its end (byte {found.offset})."
