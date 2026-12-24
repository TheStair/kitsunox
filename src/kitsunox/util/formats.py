"""Binary formats walked to their real end, and programs told apart from look-alikes (step 4 W7,
`static.format-mismatch` and `static.disguised-file`; decision 0033).

A magic number says how a file starts, not what it is: `\\x89PNG` followed by JavaScript, a
valid PNG with a ZIP archive appended, or `GIF89a=1;` and then a script all start like images.
`walk` follows a format's own structure (chunk lengths, block chains, header sizes, table
directories) to where the format really ends, so what follows the end, or a structure that
breaks before it, can be looked at:

- PNG chunks to `IEND`; GIF blocks to the `0x3B` trailer; JPEG segments to `EOI`;
- WOFF and WOFF2 by their header's total length; sfnt (TrueType, OpenType, collections) by the
  furthest table (`max(offset + length)`, padded to 4 bytes);
- RIFF (WebP, WAV, AVI) by its size field; ICO by its directory; BMP by its file size;
- ZIP by its end-of-central-directory record and comment; gzip by its members; PDF by its last
  `%%EOF`; WebAssembly by its sections (in the order the specification allows, a code
  section's bodies filling it exactly).

Everything is read from the bytes: nothing is decompressed except gzip, whose end is only known
once a member's deflate stream ends (at most `GZIP_BUDGET` bytes of output). A file over
`MAX_WALK_BYTES` isn't walked. The walks never raise on hostile input: a length past the end, a
bad tag or a truncated block is a broken structure.

`program_format` tells a native program by its header: ELF; Mach-O (a fat binary's
architecture count limited, so a Java `.class` file, which shares the magic `0xCAFEBABE`, isn't
one); PE only with `PE\\0\\0` at the offset its DOS header names (`e_lfanew`), so `MZ` text
or a DOS-only stub isn't one.
"""

from __future__ import annotations

import re
import struct
import zlib
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Final, Literal

from kitsunox.util.binary import FORMATS

MAX_WALK_BYTES: Final = 16 * 1024 * 1024
GZIP_BUDGET: Final = 64 * 1024 * 1024
# A gzip member's input is fed from this many bytes, doubling up to the maximum.
_GZIP_FIRST_PIECE: Final = 64
_GZIP_MAX_PIECE: Final = 1024 * 1024
# A fat Mach-O lists at most a handful of architectures; a Java class file's version
# (minor 0, major 45 or more) reads as 45 or more there.
MAX_FAT_ARCHES: Final = 20
_PNG_SIGNATURE: Final = b"\x89PNG\r\n\x1a\n"
_CHUNK_TYPE: Final = re.compile(rb"[A-Za-z]{4}")
# WebAssembly section ids in the order a module may hold them (0, custom, goes anywhere).
_WASM_ORDER: Final = {
    section: rank for rank, section in enumerate((1, 2, 3, 4, 5, 13, 6, 7, 8, 9, 12, 10, 11))
}
_BMP_HEADERS: Final = frozenset({12, 16, 40, 52, 56, 64, 108, 124})


@dataclass(frozen=True)
class Walk:
    """Where a format really ends in some bytes. `end` None: its structure breaks before an
    end (`problem` says how)."""

    format: str
    end: int | None
    problem: str = ""

    def trailing(self, content: bytes) -> bytes:
        """The bytes after the end, without NUL and whitespace padding."""
        if self.end is None:
            return b""
        return content[self.end :].strip(b"\x00 \t\r\n")


class _Broken(Exception):
    """A structure that breaks before its end."""


class _NotThisFormat(Exception):
    """Bytes that only share a weak magic number with the format (ICO, BMP)."""


def _u32be(data: bytes, offset: int) -> int:
    if offset + 4 > len(data):
        raise _Broken("truncated")
    return int(struct.unpack_from(">I", data, offset)[0])


def _u32le(data: bytes, offset: int) -> int:
    if offset + 4 > len(data):
        raise _Broken("truncated")
    return int(struct.unpack_from("<I", data, offset)[0])


def _u16be(data: bytes, offset: int) -> int:
    if offset + 2 > len(data):
        raise _Broken("truncated")
    return int(struct.unpack_from(">H", data, offset)[0])


def _u16le(data: bytes, offset: int) -> int:
    if offset + 2 > len(data):
        raise _Broken("truncated")
    return int(struct.unpack_from("<H", data, offset)[0])


def _png(data: bytes) -> int:
    if not data.startswith(_PNG_SIGNATURE):
        raise _Broken("bad signature")
    at = len(_PNG_SIGNATURE)
    while True:
        length = _u32be(data, at)
        kind = data[at + 4 : at + 8]
        if not _CHUNK_TYPE.fullmatch(kind):
            raise _Broken("bad chunk type")
        at += 12 + length
        if at > len(data):
            raise _Broken("chunk past the end")
        if kind == b"IEND":
            return at


def _sub_blocks(data: bytes, at: int) -> int:
    """Past a chain of GIF data sub-blocks (each a size byte, then that many bytes; 0 ends)."""
    while True:
        if at >= len(data):
            raise _Broken("truncated sub-blocks")
        size = data[at]
        at += 1 + size
        if size == 0:
            return at


def _gif(data: bytes) -> int:
    if data[:6] not in (b"GIF87a", b"GIF89a") or len(data) < 13:
        raise _Broken("bad header")
    flags = data[10]
    at = 13 + (3 << ((flags & 7) + 1) if flags & 0x80 else 0)
    while True:
        if at >= len(data):
            raise _Broken("no trailer")
        block = data[at]
        if block == 0x3B:
            return at + 1
        if block == 0x21:  # an extension: label, then sub-blocks
            at = _sub_blocks(data, at + 2)
        elif block == 0x2C:  # an image: descriptor, local colour table, LZW size, sub-blocks
            if at + 10 > len(data):
                raise _Broken("truncated image")
            local = data[at + 9]
            at += 10 + (3 << ((local & 7) + 1) if local & 0x80 else 0) + 1
            at = _sub_blocks(data, at)
        else:
            raise _Broken(f"bad block {block:#04x}")


def _jpeg(data: bytes) -> int:
    if not data.startswith(b"\xff\xd8"):
        raise _Broken("bad start")
    at = 2
    while True:
        if at + 2 > len(data):
            raise _Broken("no EOI")
        if data[at] != 0xFF:
            raise _Broken("bad marker")
        marker = data[at + 1]
        if marker == 0xFF:  # fill byte
            at += 1
            continue
        if marker == 0xD9:
            return at + 2
        if marker == 0x01 or 0xD0 <= marker <= 0xD8:  # standalone markers
            at += 2
            continue
        at += 2 + _u16be(data, at + 2)
        if marker != 0xDA:
            continue
        # Entropy-coded data after a start of scan: up to the next marker that isn't a
        # stuffed 0xFF00 or a restart marker.
        while True:
            found = data.find(b"\xff", at)
            if found < 0 or found + 1 >= len(data):
                raise _Broken("no EOI")
            following = data[found + 1]
            if following == 0 or 0xD0 <= following <= 0xD7:
                at = found + 2
            elif following == 0xFF:
                at = found + 1
            else:
                at = found
                break


def _riff(data: bytes) -> int:
    size = _u32le(data, 4)
    end = 8 + size + (size & 1)
    if end > len(data) + 1:  # an odd-sized last chunk often lacks its pad byte
        raise _Broken("size past the end")
    return min(end, len(data))


def _woff(minimum: int) -> Callable[[bytes], int]:
    def walk(data: bytes) -> int:
        length = _u32be(data, 8)
        if length < minimum or length > len(data):
            raise _Broken(f"header length {length} for {len(data)} bytes")
        return length

    return walk


def _sfnt_font(data: bytes, offset: int) -> int:
    """The end of the font whose offset table is at `offset`."""
    tables = _u16be(data, offset + 4)
    directory = offset + 12 + 16 * tables
    if tables == 0 or directory > len(data):
        raise _Broken("bad table directory")
    end = directory
    for record in range(offset + 12, directory, 16):
        tag = data[record : record + 4]
        if not all(32 <= c < 127 for c in tag):
            raise _Broken("bad table tag")
        start, length = struct.unpack_from(">II", data, record + 8)
        if start + length > len(data) + 3:
            raise _Broken("table past the end")
        end = max(end, start + length)
    return int(end)


def _sfnt(data: bytes) -> int:
    """A font's end. A collection's fonts each have their own table directory, after the
    collection's header and apart from each other: fonts that point at one directory, or at
    overlapping ones, would make the walk quadratic (fonts x tables), so they are broken."""
    if data.startswith(b"ttcf"):
        fonts = _u32be(data, 8)
        if fonts == 0 or 12 + 4 * fonts > len(data):
            raise _Broken("bad collection")
        offsets = sorted(_u32be(data, 12 + 4 * index) for index in range(fonts))
        free = 12 + 4 * fonts  # where the next directory may start
        for offset in offsets:
            if offset < free:
                raise _Broken("table directories overlap")
            free = offset + 12 + 16 * _u16be(data, offset + 4)
        end = max(_sfnt_font(data, offset) for offset in offsets)
    else:
        end = _sfnt_font(data, 0)
    return min(len(data), (end + 3) & ~3)  # tables are padded to 4 bytes


def _leb128(data: bytes, at: int) -> tuple[int, int]:
    """An unsigned LEB128 number at `at`, and the offset after it."""
    value = shift = 0
    while shift < 35:
        if at >= len(data):
            raise _Broken("truncated number")
        byte = data[at]
        value |= (byte & 0x7F) << shift
        at += 1
        if not byte & 0x80:
            return value, at
        shift += 7
    raise _Broken("number too long")


def _wasm_section_ok(section: int, data: bytes, start: int, end: int) -> bool:
    """Whether a section's contents hold together: a custom section's name is UTF-8 inside it;
    a code section's function bodies fill it exactly."""
    try:
        if section == 0:
            size, at = _leb128(data, start)
            data[at : at + size].decode("utf-8")
            return at + size <= end
        if section == 10:
            count, at = _leb128(data, start)
            for _ in range(count):
                size, at = _leb128(data, at)
                at += size
                if at > end:
                    return False
            return at == end
        _, at = _leb128(data, start)  # every other section opens with its vector's length
        return at <= end
    except _Broken, UnicodeDecodeError:
        return False


def _wasm(data: bytes) -> int:
    """The end of the last section that holds together: whatever follows (a section out of
    order, an unknown id, one past the end) is trailing data. A module never breaks."""
    if len(data) < 8:
        return len(data)
    at, rank = 8, -1
    while at < len(data):
        section = data[at]
        if section != 0 and _WASM_ORDER.get(section, -1) <= rank:
            return at
        try:
            size, start = _leb128(data, at + 1)
        except _Broken:
            return at
        end = start + size
        if end > len(data) or not _wasm_section_ok(section, data, start, end):
            return at
        if section != 0:
            rank = _WASM_ORDER[section]
        at = end
    return at


def _zip(data: bytes) -> int:
    record = data.rfind(b"PK\x05\x06", max(0, len(data) - 22 - 0xFFFF))
    if record < 0:
        raise _Broken("no end of central directory")
    end = record + 22 + _u16le(data, record + 20)
    if end > len(data):
        raise _Broken("comment past the end")
    return end


def _gzip(data: bytes) -> int | None:
    """The end of the last gzip member. Each member's input is fed in pieces that start small
    and double, so a member costs about its own length: slicing the rest of the file for every
    member (and zlib's copy of what is left over) would make many tiny members quadratic."""
    at, budget = 0, GZIP_BUDGET
    view = memoryview(data)
    while at < len(data) and data.startswith(b"\x1f\x8b", at):
        stream = zlib.decompressobj(31)
        fed, piece = at, _GZIP_FIRST_PIECE
        while not stream.eof:
            if budget <= 0:
                return None  # too large to tell
            if fed >= len(data):
                raise _Broken("truncated member")
            chunk = view[fed : fed + piece]
            fed += len(chunk)
            piece = min(2 * piece, _GZIP_MAX_PIECE)
            try:
                budget -= len(stream.decompress(chunk, budget))
            except zlib.error as error:
                raise _Broken("bad deflate stream") from error
            if stream.unconsumed_tail and not stream.eof:
                return None  # the output budget ran out inside this piece
        at = fed - len(stream.unused_data)
    return at


def _pdf(data: bytes) -> int:
    end = data.rfind(b"%%EOF")
    if end < 0:
        raise _Broken("no %%EOF")
    end += 5
    for eol in (b"\r\n", b"\n", b"\r"):
        if data.startswith(eol, end):
            return end + len(eol)
    return end


def _ico(data: bytes) -> int:
    if len(data) < 6:
        raise _NotThisFormat
    count = _u16le(data, 4)
    if count == 0 or count > 256 or 6 + 16 * count > len(data):
        raise _NotThisFormat
    end = 6 + 16 * count
    for entry in range(6, 6 + 16 * count, 16):
        size, offset = struct.unpack_from("<II", data, entry + 8)
        if offset < 6 + 16 * count or offset + size > len(data):
            raise _Broken("image past the end")
        end = max(end, offset + size)
    return int(end)


def _bmp(data: bytes) -> int:
    if len(data) < 18 or _u32le(data, 14) not in _BMP_HEADERS:
        raise _NotThisFormat
    size = _u32le(data, 2)
    if size == 0:
        raise _NotThisFormat  # allowed for uncompressed bitmaps: no end to tell
    if size < 26 or size > len(data):
        raise _Broken("file size past the end")
    return size


WALKS: Final[Mapping[str, Callable[[bytes], int | None]]] = {
    "png": _png,
    "gif": _gif,
    "jpeg": _jpeg,
    "riff": _riff,
    "woff": _woff(44),
    "woff2": _woff(48),
    "sfnt": _sfnt,
    "wasm": _wasm,
    "zip": _zip,
    "gzip": _gzip,
    "pdf": _pdf,
    "ico": _ico,
    "bmp": _bmp,
}


def walked_format(content: bytes) -> str | None:
    """The walkable format `content` starts like (its magic number at the start), or None."""
    for name in WALKS:
        if any(content.startswith(magic) for offset, magic in FORMATS[name] if offset == 0):
            return name
    return None


def walk(content: bytes, fmt: str | None = None) -> Walk | None:
    """Where the format `content` starts like (`walked_format`, or `fmt`) really ends; None
    when no walkable format starts it, it is over `MAX_WALK_BYTES`, a weak magic number was
    no such file, or the end can't be told within the budget."""
    fmt = fmt or walked_format(content)
    if fmt is None or len(content) > MAX_WALK_BYTES:
        return None
    try:
        end = WALKS[fmt](content)
    except _NotThisFormat:
        return None
    except (_Broken, struct.error, IndexError, ValueError) as broken:
        return Walk(format=fmt, end=None, problem=str(broken) or "truncated")
    return None if end is None else Walk(format=fmt, end=end)


# ELF file types that can't be run: a relocatable object (`ET_REL`, a compiler's `.o`) and a
# core dump (`ET_CORE`). Mach-O's: an object file, a core dump and a dSYM's debug companion.
_ELF_NOT_RUN: Final = frozenset({1, 4})
_MACHO_NOT_RUN: Final = frozenset({1, 4, 0xA})


def program_format(content: bytes, *, head: bool = False) -> str | None:
    """The native program format `content` is (`elf`, `pe`, `macho`), by its header, or None.
    An object file or a core dump (ELF `e_type`, Mach-O `filetype`) is not a program: nothing
    runs it (review fix: node-gyp's `.o` leftovers were HIGH as disguised programs).
    `head`: `content` is only a binary file's first bytes (a partial read, decision 0021), so a
    PE header past them can't be checked and `MZ` is trusted."""
    if content.startswith(b"\x7fELF"):
        if len(content) >= 18 and content[5] in (1, 2):
            order: Literal["little", "big"] = "little" if content[5] == 1 else "big"
            if int.from_bytes(content[16:18], order) in _ELF_NOT_RUN:
                return None
        return "elf"
    if content[:4] in (
        b"\xfe\xed\xfa\xce",
        b"\xfe\xed\xfa\xcf",
        b"\xce\xfa\xed\xfe",
        b"\xcf\xfa\xed\xfe",
    ):
        endian: Literal["little", "big"] = "big" if content[0] == 0xFE else "little"
        if len(content) >= 16 and int.from_bytes(content[12:16], endian) in _MACHO_NOT_RUN:
            return None
        return "macho"
    if content[:4] == b"\xca\xfe\xba\xbe":
        arches = int.from_bytes(content[4:8], "big")
        return "macho" if 0 < arches <= MAX_FAT_ARCHES else None
    if content[:2] == b"MZ" and len(content) >= 0x40:
        offset = int.from_bytes(content[0x3C:0x40], "little")
        if offset + 4 > len(content):
            return "pe" if head else None
        return "pe" if content[offset : offset + 4] == b"PE\x00\x00" else None
    return None


ProgramRole = Literal["program", "library", "windows", "macos"]
_ELF_EXEC: Final = 2
_ELF_DYN: Final = 3
_PT_INTERP: Final = 3
_MACHO_EXECUTE: Final = 2
_MACHO_LIBRARIES: Final = frozenset({6, 8})  # MH_DYLIB, MH_BUNDLE (a Node addon on macOS)
_PE_DLL: Final = 0x2000  # IMAGE_FILE_DLL in the COFF header's characteristics
MAX_PROGRAM_HEADERS: Final = 64


def program_roles(content: bytes) -> frozenset[ProgramRole]:
    """What a native program's bytes say it is (fix loop F4, R8-12), for a name that claims a
    kind: `library` (an ELF shared object with no interpreter, a Mach-O dylib or bundle, a PE
    DLL), `program` (an ELF executable, or a shared object that names an interpreter: a PIE),
    `windows` (any PE) and `macos` (any Mach-O, a fat one included). Empty when the header
    can't tell (too short: a partial read's head may stop before it); a name's claim is then
    not believed."""
    roles: set[ProgramRole] = set()
    if content.startswith(b"\x7fELF") and len(content) >= 64 and content[5] in (1, 2):
        order: Literal["little", "big"] = "little" if content[5] == 1 else "big"
        wide = content[4] == 2
        kind = int.from_bytes(content[16:18], order)
        if kind == _ELF_EXEC:
            roles.add("program")
        elif kind == _ELF_DYN:
            interpreter = _elf_interpreter(content, order, wide=wide)
            if interpreter is not None:
                roles.add("program" if interpreter else "library")
        return frozenset(roles)
    macho = content[:4]
    if macho in (
        b"\xfe\xed\xfa\xce",
        b"\xfe\xed\xfa\xcf",
        b"\xce\xfa\xed\xfe",
        b"\xcf\xfa\xed\xfe",
    ):
        return frozenset(_macho_roles(content, 0))
    if macho == b"\xca\xfe\xba\xbe" and len(content) >= 28:
        offset = int.from_bytes(content[16:20], "big")  # the first slice
        return frozenset(_macho_roles(content, offset) if offset else ())
    if content[:2] == b"MZ" and len(content) >= 0x40:
        offset = int.from_bytes(content[0x3C:0x40], "little")
        if content[offset : offset + 4] == b"PE\x00\x00" and len(content) >= offset + 24:
            roles.add("windows")
            characteristics = int.from_bytes(content[offset + 22 : offset + 24], "little")
            roles.add("library" if characteristics & _PE_DLL else "program")
    return frozenset(roles)


def _elf_interpreter(content: bytes, order: Literal["little", "big"], *, wide: bool) -> bool | None:
    """Whether an ELF's program headers name an interpreter (`PT_INTERP`), or None when they
    are not all in `content`."""
    if wide:
        offset = int.from_bytes(content[32:40], order)
        size, count = int.from_bytes(content[54:56], order), int.from_bytes(content[56:58], order)
    else:
        offset = int.from_bytes(content[28:32], order)
        size, count = int.from_bytes(content[42:44], order), int.from_bytes(content[44:46], order)
    if size < 4 or count > MAX_PROGRAM_HEADERS or offset + size * count > len(content):
        return None
    return any(
        int.from_bytes(content[offset + i * size : offset + i * size + 4], order) == _PT_INTERP
        for i in range(count)
    )


def _macho_roles(content: bytes, offset: int) -> set[ProgramRole]:
    header = content[offset : offset + 16]
    if len(header) < 16 or header[:4] not in (
        b"\xfe\xed\xfa\xce",
        b"\xfe\xed\xfa\xcf",
        b"\xce\xfa\xed\xfe",
        b"\xcf\xfa\xed\xfe",
    ):
        return set()
    endian: Literal["little", "big"] = "big" if header[0] == 0xFE else "little"
    kind = int.from_bytes(header[12:16], endian)
    roles: set[ProgramRole] = {"macos"}
    if kind == _MACHO_EXECUTE:
        roles.add("program")
    elif kind in _MACHO_LIBRARIES:
        roles.add("library")
    return roles
