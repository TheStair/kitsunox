"""Stage 2 artifact rule `static.embedded-program`: a native program inside a file no rule reads
whole (decision 0048).

`termtint` (OSV MAL-2026-22296) kept its Windows program in an 82 MB `assets/logo.svg`: a real
SVG whose `data:image/png` image is one pixel followed by the program, which a small native
addon writes out and starts. The file rules read a text file over 16 MiB only in its first and
last 2 MiB, a partial read (decision 0021) kept nothing of one over 64 MiB, and an image or a
font it leaves out was listed by its first 512 bytes. `static.format-mismatch` and
`static.encoded-blob` see the same trick in the files that are read.

So this rule covers the rest, by a program's header anywhere in the file
(`util.embedded.ProgramScan`: raw, and in text also in base64):

- a file a partial read didn't keep: searched while the tarball streams by, text of any name
  and images, fonts, audio and video (`passive_binary`), and what was found stored with the
  re-pack (`OmittedFile.program`);
- a kept file over `util.formats.MAX_WALK_BYTES` (16 MiB): searched here, once per content.

HIGH 5 in an image, a font or media (an SVG counts), as `static.format-mismatch` has it for a
program after an image's end; MEDIUM 3 in any other text (a script, JSON), as
`static.encoded-blob` has it for a program in base64. Generic binaries, archives, WebAssembly and
documents are not searched: programs are carried in them for good reasons. Not seen: a program
that is compressed, encrypted or split up, and base64 inside a file that reads as binary under
a name that isn't a text's (`util.binary.text_named`).
"""

from __future__ import annotations

import hashlib
import threading
from collections import OrderedDict
from collections.abc import Iterator, Mapping, Sequence
from typing import Final

from kitsunox.core.models import Evidence, EvidenceKind, Finding, Severity, VersionSnapshot
from kitsunox.core.rules import BaseRule
from kitsunox.rules.disguised import CLAIMS, detect_format, extension
from kitsunox.rules.partial import omitted_files
from kitsunox.util.binary import TEXT_NAMES, looks_binary, text_named
from kitsunox.util.embedded import Embedded, find_program
from kitsunox.util.formats import MAX_WALK_BYTES, program_format

# What `CLAIMS` calls the names of files that are shown or played, never run.
PASSIVE_CLAIMS: Final = frozenset({"font", "image", "audio or video file"})
PASSIVE_FORMATS: Final = frozenset(
    {
        *("png", "gif", "jpeg", "bmp", "ico", "riff", "tiff", "icns", "psd"),
        *("woff", "woff2", "sfnt", "eot"),
        *("iso-bmff", "ogg", "mp3", "flac", "aac", "matroska", "midi"),
    }
)
PROGRAM_NAMES: Final = {
    "pe": "a Windows PE program",
    "elf": "an ELF program",
    "macho": "a Mach-O program",
}
MAX_FINDINGS: Final = 5
CACHE_ENTRIES: Final = 1024


def passive_binary(path: str, head: bytes) -> bool:
    """Whether the binary file at `path` is an image, a font or media, by its name or, under a
    name that claims no format, by its first bytes (`head`). A file that starts as a program
    isn't (`static.disguised-file` reports it)."""
    if program_format(head, head=True) is not None:
        return False
    claim = CLAIMS.get(extension(path) or "")
    if claim is not None:
        return claim in PASSIVE_CLAIMS
    return detect_format(head, binary=True) in PASSIVE_FORMATS


class EmbeddedProgram(BaseRule):
    """A native program inside a text, image, font or media file that is not read whole
    (module docstring)."""

    id = "static.embedded-program"
    version = 1
    severity = Severity.HIGH
    weight = 5.0
    text_severity: Final = Severity.MEDIUM
    text_weight: Final = 3.0
    title = "Program hidden in a large file"

    def __init__(self) -> None:
        self._found: OrderedDict[str, Embedded | None] = OrderedDict()
        self._lock = threading.Lock()

    def evaluate_artifact(
        self, snapshot: VersionSnapshot, files: Mapping[str, bytes]
    ) -> Sequence[Finding]:
        findings = [self._finding(*item) for item in self._programs(files)]
        findings.sort(key=lambda f: f.severity is not Severity.HIGH)
        return findings[:MAX_FINDINGS]

    def _programs(self, files: Mapping[str, bytes]) -> Iterator[tuple[str, int, bool, Embedded]]:
        """(path, size, whether it is an image, a font or media, the program) for each file."""
        for path in sorted(files):
            content = files[path]
            if len(content) <= MAX_WALK_BYTES:
                continue
            binary = not text_named(path, content) and looks_binary(content)
            if binary and not passive_binary(path, content):
                continue
            if (
                found := self._search(content, text=not binary or extension(path) in TEXT_NAMES)
            ) is not None:
                yield path, len(content), binary or _shown(path), found
        for omitted in omitted_files(files):
            if omitted.program is not None:
                shown = omitted.reason == "binary" or _shown(omitted.path)
                yield omitted.path, omitted.size, shown, omitted.program

    def _search(self, content: bytes, *, text: bool) -> Embedded | None:
        """`find_program`, once per content (every release of a package may ship the file)."""
        key = f"{hashlib.sha256(content).hexdigest()}:{text}"
        with self._lock:
            if key in self._found:
                self._found.move_to_end(key)
                return self._found[key]
        found = find_program(content, text=text)
        with self._lock:
            self._found[key] = found
            while len(self._found) > CACHE_ENTRIES:
                self._found.popitem(last=False)
        return found

    def _finding(self, path: str, size: int, shown: bool, found: Embedded) -> Finding:
        stored = "in base64, " if found.encoding == "base64" else ""
        what = (
            "an image, a font or media, which only shows or plays something"
            if shown
            else "text that no rule read whole"
        )
        evidence = Evidence(
            kind=EvidenceKind.FILE_SPAN,
            path=path,
            line_start=found.line,
            snippet=f"byte {found.offset:,}, {found.encoding}: {found.snippet}",
        )
        return self.finding(
            f"`{path}` ({size:,} bytes) holds {PROGRAM_NAMES[found.format]}: its header is "
            f"{stored}at byte {found.offset:,}. The file is {what}, so the program is there to "
            "be taken out and run by other code.",
            evidence,
            severity=self.severity if shown else self.text_severity,
            weight=self.weight if shown else self.text_weight,
        )


def _shown(path: str) -> bool:
    """Whether a text file's name is an image's, a font's or media's."""
    ext = extension(path)
    return ext == "svg" or CLAIMS.get(ext or "") in PASSIVE_CLAIMS
