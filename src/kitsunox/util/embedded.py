"""A native program's header anywhere in a stream of bytes, raw or in base64 (decision 0048).

`termtint` shipped an 82 MB `logo.svg` whose embedded PNG (a `data:` URI) was one pixel and,
right after its end, a Windows program; `util.formats.program_format` reads a program only at
the start of some bytes, and a file that large is never held whole. `ProgramScan` is fed a file
in pieces and keeps nothing of it but a few bytes between two pieces, so its memory is a few
times one piece whatever the file's size.

**What counts as a program** is a header's structure, not its two or four magic bytes, so a
match by chance is not to be expected (at least 8 fixed or narrowly bounded bytes; about 2^-59 or
less a position):

- PE: `PE\\0\\0`, a machine Windows runs on, 1 to 96 sections, an optional header of 1 to 511
  bytes that starts with its magic number. The `MZ` header before it isn't asked for: the
  first match is the finding, so decoys can't use up a budget, and a loader that puts the
  `MZ` back hides nothing.
- ELF: the magic, an executable or shared object, a machine Linux runs on, in either byte
  order. Its class, byte order and version fields are not asked for: Linux runs a program in
  which they are zero.
- Mach-O: the magic, x86 or ARM, an executable, library or bundle; or a fat binary of 1 to 20
  such slices.

**Base64** is read without looking for where a run starts: the bytes that aren't base64
characters are dropped, and what is left is decoded at each of its four alignments. A run is
whole base64 between two such bytes, so one of the four reads it right wherever the program is
in it, and line breaks, quotes, commas and a `data:` head around or inside it don't matter
(URL-safe base64 counts too). A `+` between two literals does: it is a base64 character, so a
header (at most 36 characters) that it splits is missed. The cost is linear: about 2.5 CPU
seconds for 137 MiB of base64, whatever it holds.
"""

from __future__ import annotations

import binascii
import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Final, Literal

Encoding = Literal["raw", "base64"]

# Each header's pattern, with the bytes every match starts with: `in` finds them several times
# faster than a search, and most pieces hold none.
_HEADERS: Final[tuple[tuple[str, bytes, re.Pattern[bytes]], ...]] = (
    (
        "pe",
        b"PE\x00\x00",
        re.compile(
            rb"PE\x00\x00(?:\x4c\x01|\x64\x86|\x64\xaa|\xc0\x01|\xc4\x01)[\x01-\x60]\x00.{12}"
            rb"(?:[\x01-\xff]\x00|.\x01)..\x0b[\x01\x02]",
            re.DOTALL,
        ),
    ),
    (
        "elf",
        b"\x7fELF",
        re.compile(
            rb"\x7fELF.{12}(?:[\x02\x03]\x00(?:[\x03\x08\x15\x28\x3e\xb7\xf3]\x00|\x02\x01)"
            rb"|\x00[\x02\x03]\x00[\x02\x08\x14\x15\x16\x28\x2b])",
            re.DOTALL,
        ),
    ),
    (
        "macho",
        b"\xfa\xed\xfe",
        re.compile(
            rb"[\xce\xcf]\xfa\xed\xfe[\x07\x0c]\x00\x00[\x00-\x02].{4}[\x02\x06\x08]\x00\x00\x00",
            re.DOTALL,
        ),
    ),
    (
        "macho",
        b"\xca\xfe\xba\xbe\x00\x00\x00",
        re.compile(
            rb"\xca\xfe\xba\xbe\x00\x00\x00[\x01-\x14][\x00-\x02]\x00\x00[\x07\x0c].{4}\x00",
            re.DOTALL,
        ),
    ),
)
# What is kept of one piece for the next: more than the longest header, and a multiple of 4.
_HEADER_BYTES: Final = 32
_OVERLAP: Final = 64
PIECE_BYTES: Final = 1024 * 1024
_ALPHABET: Final = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/-_"
_NOT_BASE64: Final = bytes(b for b in range(256) if b not in _ALPHABET)
_STANDARD: Final = bytes.maketrans(b"-_", b"+/")


@dataclass(frozen=True)
class Embedded:
    """A program's header found in a file: its `format` (`pe`, `elf`, `macho`), how it is
    stored (`encoding`), the `offset` in the file where the header is (for base64, of the
    character that holds its first byte), the `line` it is on (1 in a file scanned as binary)
    and its first bytes in hexadecimal (`snippet`)."""

    format: str
    encoding: Encoding
    offset: int
    line: int
    snippet: str


def _header(data: bytes) -> tuple[str, int] | None:
    """The first program header in `data`: (format, where)."""
    found = None
    for name, start, pattern in _HEADERS:
        if start not in data or (match := pattern.search(data)) is None:
            continue
        if found is None or match.start() < found[1]:
            found = (name, match.start())
    return found


class ProgramScan:
    """The first program header in the pieces `feed` is given (`found`), raw and, in a `text`
    file, also in base64 (module docstring); `lines` counts a text file's line feeds."""

    def __init__(self, *, text: bool) -> None:
        self.text = text
        self.found: Embedded | None = None
        self.lines = 0
        self._size = 0
        self._raw = b""  # the last bytes of the previous piece
        self._encoded = b""  # its last base64 characters, as the standard alphabet

    def feed(self, piece: bytes) -> None:
        """The file's next bytes. A piece larger than `PIECE_BYTES` is read in parts, so what
        is decoded at once stays bounded."""
        for at in range(0, len(piece), PIECE_BYTES):
            self._feed(piece[at : at + PIECE_BYTES])

    def _feed(self, piece: bytes) -> None:
        if self.found is None:
            data = self._raw + piece
            if (header := _header(data)) is not None:
                self._report(header[0], "raw", header[1] - len(self._raw), piece, data[header[1] :])
            elif self.text:
                self._base64(piece)
            self._raw = data[-_HEADER_BYTES:]
        if self.text:
            self.lines += piece.count(b"\n")
        self._size += len(piece)

    def _base64(self, piece: bytes) -> None:
        kept = len(self._encoded)
        encoded = self._encoded + piece.translate(_STANDARD, _NOT_BASE64)
        for phase in range(4):
            data = binascii.a2b_base64(encoded[phase : phase + (len(encoded) - phase) // 4 * 4])
            if (header := _header(data)) is None:
                continue
            # The header's first byte is in this character of `encoded`; characters kept from
            # the previous piece put it at this one's start.
            char = phase + header[1] * 4 // 3 - kept
            self._report(header[0], "base64", _nth(piece, char), piece, data[header[1] :])
            return
        self._encoded = encoded[-_OVERLAP:]

    def _report(self, name: str, encoding: Encoding, at: int, piece: bytes, data: bytes) -> None:
        line = 1 + self.lines + piece.count(b"\n", 0, max(at, 0)) if self.text else 1
        self.found = Embedded(name, encoding, max(self._size + at, 0), line, data[:16].hex())


def _nth(piece: bytes, char: int) -> int:
    """Where the base64 character number `char` (from 0) of `piece` is; 0 for one before it."""
    if char < 0:
        return 0
    low, high = 0, len(piece)
    while low < high:  # the first length whose prefix holds `char` + 1 of them
        middle = (low + high) // 2
        if len(piece[:middle].translate(None, _NOT_BASE64)) > char:
            high = middle
        else:
            low = middle + 1
    return low - 1


def find_program(content: bytes, *, text: bool) -> Embedded | None:
    """The first program header in `content` (`ProgramScan`), or None."""
    return scan_pieces((content,), text=text).found


def scan_pieces(pieces: Iterable[bytes], *, text: bool) -> ProgramScan:
    """A `ProgramScan` fed `pieces`."""
    scan = ProgramScan(text=text)
    for piece in pieces:
        scan.feed(piece)
    return scan
