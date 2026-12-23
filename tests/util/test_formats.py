"""`util.formats`: binary formats walked to their real end, and programs told by their headers.

Every fixture is built here from a few bytes: tiny but well-formed images, fonts, archives and
modules, and inert text. Nothing is run.
"""

from __future__ import annotations

import gzip
import io
import struct
import zipfile
import zlib

import pytest
from hypothesis import given
from hypothesis import strategies as st

from kitsunox.util.formats import (
    MAX_WALK_BYTES,
    WALKS,
    Walk,
    program_format,
    walk,
    walked_format,
)


def chunk(kind: bytes, data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))


PNG = (
    b"\x89PNG\r\n\x1a\n"
    + chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
    + chunk(b"IDAT", zlib.compress(b"\0\0\0\0"))
    + chunk(b"IEND", b"")
)
# A 1x1 GIF89a: header, screen descriptor (no colour table), a graphic-control extension, an
# image descriptor, LZW data, the trailer.
GIF = (
    b"GIF89a\x01\x00\x01\x00\x00\x00\x00"
    + b"\x21\xf9\x04\x01\x00\x00\x00\x00"
    + b"\x2c\x00\x00\x00\x00\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\x00"
    + b"\x02\x02\x44\x01\x00"
    + b"\x3b"
)
# SOI, an APP0 segment, a start of scan with entropy data holding a stuffed 0xFF00 and a
# restart marker, EOI.
JPEG = (
    b"\xff\xd8"
    + b"\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
    + b"\xff\xff\xda\x00\x08\x01\x01\x00\x00\x3f\x00"
    + b"\x12\xff\x00\x34\xff\xd0\x56"
    + b"\xff\xd9"
)
WEBP = b"RIFF" + struct.pack("<I", 12) + b"WEBPVP8 " + b"\x00\x00\x00\x00"
WAV_ODD = b"RIFF" + struct.pack("<I", 9) + b"WAVEdata\x01"  # odd size, pad byte missing
WASM = b"\x00asm\x01\x00\x00\x00" + b"\x01\x04\x01\x60\x00\x00"
# type, function, code (one body: no locals, `end`), a custom `name` section.
WASM_FULL = (
    b"\x00asm\x01\x00\x00\x00"
    + b"\x01\x04\x01\x60\x00\x00"
    + b"\x03\x02\x01\x00"
    + b"\x0a\x04\x01\x02\x00\x0b"
    + b"\x00\x05\x04name"
)
PDF = b"%PDF-1.4\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF\n"
ICO = b"\x00\x00\x01\x00\x01\x00" + b"\x01\x01\x00\x00\x01\x00\x20\x00" + struct.pack("<II", 4, 22)
ICO += b"\x00" * 4
BMP = b"BM" + struct.pack("<I", 58) + b"\x00" * 8 + struct.pack("<I", 40) + b"\x00" * 40


def sfnt(tables: int = 1) -> bytes:
    """A TrueType font: offset table, `tables` directory records, each table 4 bytes."""
    directory = 12 + 16 * tables
    head = b"\x00\x01\x00\x00" + struct.pack(">HHHH", tables, 16, 0, 0)
    records = b"".join(
        b"tab" + bytes([97 + i]) + struct.pack(">III", 0, directory + 4 * i, 4)
        for i in range(tables)
    )
    return head + records + b"\x00\x00\x00\x01" * tables


def woff(magic: bytes, minimum: int, body: int = 0) -> bytes:
    total = minimum + body
    return magic + b"\x00\x01\x00\x00" + struct.pack(">I", total) + bytes(minimum - 12 + body)


def zip_archive(comment: bytes = b"") -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        archive.writestr("a.txt", "hello")
        archive.comment = comment
    return out.getvalue()


WELL_FORMED = {
    "png": PNG,
    "gif": GIF,
    "jpeg": JPEG,
    "riff": WEBP,
    "woff": woff(b"wOFF", 44),
    "woff2": woff(b"wOF2", 48),
    "sfnt": sfnt(2),
    "wasm": WASM_FULL,
    "zip": zip_archive(b"a comment"),
    "gzip": gzip.compress(b"hello") + gzip.compress(b"again"),
    "pdf": PDF,
    "ico": ICO,
    "bmp": BMP,
}


def test_every_walk_has_a_well_formed_fixture() -> None:
    assert set(WELL_FORMED) == set(WALKS)


@pytest.mark.parametrize("fmt", sorted(WELL_FORMED))
def test_a_well_formed_file_ends_at_its_last_byte(fmt: str) -> None:
    content = WELL_FORMED[fmt]
    assert walked_format(content) == fmt
    assert walk(content) == Walk(format=fmt, end=len(content))


@pytest.mark.parametrize("fmt", sorted(set(WELL_FORMED) - {"wasm"}))
def test_bytes_after_the_end_are_trailing(fmt: str) -> None:
    content = WELL_FORMED[fmt]
    walked = walk(content + b"  trailing words\x00\x00\n")
    assert walked is not None and walked.end is not None
    assert walked.trailing(content + b"  trailing words\x00\x00\n") == b"trailing words"
    assert walked.trailing(content + b"\x00\x00 \n") == b""  # padding is no trailing data


def test_a_module_ends_where_its_sections_stop_holding_together() -> None:
    """A WebAssembly module never breaks: a section out of order, with an unknown id, past the
    end, a code section whose bodies don't fill it, or a custom name that isn't UTF-8 is where
    the module ends."""
    for extra in (
        b"\x01\x01\x00",  # a type section after the code section: out of order
        b"\x0e\x01\x00",  # id 14: unknown
        b"\x0b\x7f\x00",  # a data section running past the end
        b"\x0a\x05\x01\x02\x00\x0b\x00",  # a code body that doesn't fill its section
        b"\x00\x03\x02\xff\xfe",  # a custom section whose name isn't UTF-8
        b"\x00\x80",  # a truncated size
        b"\x00\x80\x80\x80\x80\x80\x01",  # a size too long to be one
    ):
        walked = walk(WASM_FULL + extra)
        assert walked == Walk(format="wasm", end=len(WASM_FULL)), extra
    assert walk(b"\x00asm") == Walk(format="wasm", end=4)
    assert walk(WASM + b"\x0a\x07\x02\x02\x00\x0b\x02\x00\x0b") == Walk(format="wasm", end=23)
    assert walk(WASM + b"\x00\x80\x80\x80\x80\x00") == Walk(format="wasm", end=len(WASM))
    assert walk(WASM + b"\x0a\x01\x80") == Walk(format="wasm", end=len(WASM))


@pytest.mark.parametrize(
    ("content", "problem"),
    [
        (b"\x89PNG\r\n\x1a\x0a" + b"\x00\x00\x00\x00IHDR", "chunk past the end"),
        (b"\x89PNG\r\n\x1a\x0a" + b"\x00\x00", "truncated"),
        (b"\x89PNGjunk", "bad signature"),
        (PNG[:8] + b"\x00\x00\x00\x01I!DR", "bad chunk type"),
        (PNG[:8] + b"\x7f\x00\x00\x00IHDR", "chunk past the end"),
        (PNG[:-12], "truncated"),
        (b"GIF89a=1;" + b"x" * 20, "bad block 0x78"),
        (b"GIF8xa" + bytes(20), "bad header"),
        (GIF[:-1], "no trailer"),
        (GIF[:13] + b"\x21\xf9\x04\x01", "truncated sub-blocks"),
        (GIF[:13] + b"\x2c\x00", "truncated image"),
        (b"\xff\xd8\xff\xe0\x00", "truncated"),
        (b"\xff\xd8\xff\xe0\x00\x04ab\x00\x00", "bad marker"),
        (b"\xff\xd8\xff", "no EOI"),
        (JPEG[:-2], "no EOI"),
        (JPEG[:30], "no EOI"),
        (b"RIFF" + struct.pack("<I", 99) + b"WEBP", "size past the end"),
        (b"wOF2/*" + b"*/" + b"x" * 60, "header length"),
        (b"\x00\x01\x00\x00\x00\x00" + bytes(10), "bad table directory"),
        (sfnt(1)[:12] + b"\x01ab" + sfnt(1)[16:], "bad table tag"),
        (sfnt(1)[:20] + struct.pack(">I", 999) + sfnt(1)[24:], "table past the end"),
        (b"ttcf\x00\x01\x00\x00\x00\x00\x00\x00", "bad collection"),
        (b"PK\x03\x04" + bytes(30), "no end of central directory"),
        (zip_archive(b"abc")[:-2], "comment past the end"),
        (b"\x1f\x8b\x08\x00" + bytes(20), "bad deflate stream"),
        (gzip.compress(b"hello")[:-10], "truncated member"),
        (b"%PDF-1.4\n1 0 obj", "no %%EOF"),
        (ICO[:6] + struct.pack("<II", 1, 1) + struct.pack("<II", 99, 22) + ICO[22:], "image"),
        (BMP[:2] + struct.pack("<I", 999) + BMP[6:], "file size past the end"),
    ],
)
def test_a_broken_structure_says_how(content: bytes, problem: str) -> None:
    walked = walk(content)
    assert walked is not None and walked.end is None
    assert problem in walked.problem
    assert walked.trailing(content) == b""


def test_a_ttc_collection_ends_at_its_furthest_font() -> None:
    font = sfnt(1)
    collection = b"ttcf\x00\x01\x00\x00" + struct.pack(">II", 1, 16) + font
    shifted = font[:12] + font[12:20] + struct.pack(">I", 16 + 28) + font[24:]
    collection = collection[:16] + shifted
    assert walk(collection) == Walk(format="sfnt", end=len(collection))


@pytest.mark.parametrize(
    "content",
    [
        b"\x00\x00\x01\x00\x00\x00" + bytes(20),  # an ICO magic with no images: not an icon
        b"\x00\x00\x01\x00" + b"\x10",  # too short to be one
        b"BM" + bytes(16),  # a bitmap's magic without a known header size
        b"BM" + struct.pack("<I", 0) + bytes(8) + struct.pack("<I", 40) + bytes(40),  # size 0
        b"plain text",
        b"",
    ],
)
def test_weak_magic_that_is_no_such_file_is_not_walked(content: bytes) -> None:
    assert walk(content) is None


def test_large_files_and_gzip_bombs_are_not_walked(monkeypatch: pytest.MonkeyPatch) -> None:
    assert walk(PNG + bytes(MAX_WALK_BYTES)) is None
    monkeypatch.setattr("kitsunox.util.formats.GZIP_BUDGET", 16)
    assert walk(gzip.compress(bytes(1000))) is None


def test_a_jpeg_ends_at_its_eoi_after_entropy_data() -> None:
    progressive = JPEG[:-2] + b"\xff\xc4\x00\x02" + b"\xff\xda\x00\x02\x99\xff\xff\xd9"
    assert walk(progressive) == Walk(format="jpeg", end=len(progressive))
    filled = b"\xff\xd8\xff\xff\xd9"  # a fill byte before the marker
    assert walk(filled) == Walk(format="jpeg", end=5)
    standalone = b"\xff\xd8\xff\x01\xff\xd9"
    assert walk(standalone) == Walk(format="jpeg", end=6)


def test_an_odd_sized_riff_may_lack_its_pad_byte() -> None:
    assert walk(WAV_ODD) == Walk(format="riff", end=len(WAV_ODD))


def test_a_gif_with_colour_tables_is_walked() -> None:
    gif = (
        b"GIF87a\x01\x00\x01\x00\x80\x00\x00"
        + bytes(6)  # a global colour table of 2 entries
        + b"\x2c\x00\x00\x00\x00\x01\x00\x01\x00\x80"
        + bytes(6)  # a local colour table of 2 entries
        + b"\x02\x02\x44\x01\x00\x3b"
    )
    assert walk(gif) == Walk(format="gif", end=len(gif))


def test_an_explicit_format_is_walked_as_that() -> None:
    assert walk(b"no magic here", "pdf") == Walk(format="pdf", end=None, problem="no %%EOF")


ELF = b"\x7fELF\x02\x01\x01" + bytes(40)
PE = b"MZ\x90\x00" + bytes(0x38) + (0x40).to_bytes(4, "little") + b"PE\x00\x00" + bytes(20)


@pytest.mark.parametrize(
    ("content", "expected"),
    [
        (ELF, "elf"),
        (PE, "pe"),
        (b"\xfe\xed\xfa\xce" + bytes(20), "macho"),
        (b"\xfe\xed\xfa\xcf" + bytes(20), "macho"),
        (b"\xce\xfa\xed\xfe" + bytes(20), "macho"),
        (b"\xcf\xfa\xed\xfe" + bytes(20), "macho"),
        (b"\xca\xfe\xba\xbe\x00\x00\x00\x02" + bytes(40), "macho"),  # a fat binary, 2 arches
        (b"\xca\xfe\xba\xbe\x00\x00\x00\x34" + bytes(40), None),  # a Java class (major 52)
        (b"\xca\xfe\xba\xbe\x00\x00\x00\x00", None),
        (b"MZ" + bytes(62), None),  # the PE header offset points at `MZ` itself
        (b"MZ" + bytes(58) + (9999).to_bytes(4, "little"), None),  # past the end
        (b"MZ is a band", None),  # too short for a DOS header
        (PNG, None),
        (b"", None),
    ],
)
def test_program_format(content: bytes, expected: str | None) -> None:
    assert program_format(content) == expected


def test_a_head_s_pe_header_may_be_past_it() -> None:
    head = b"MZ" + bytes(58) + (4096).to_bytes(4, "little") + bytes(100)
    assert program_format(head) is None
    assert program_format(head, head=True) == "pe"


@given(st.binary(max_size=512), st.sampled_from(sorted(WALKS)))
def test_walks_never_raise_and_end_inside_the_bytes(content: bytes, fmt: str) -> None:
    walked = walk(content, fmt)
    if walked is not None and walked.end is not None:
        assert 0 <= walked.end <= len(content)


@given(st.sampled_from(sorted(WELL_FORMED)), st.integers(min_value=0, max_value=200))
def test_truncated_files_never_raise(fmt: str, cut: int) -> None:
    content = WELL_FORMED[fmt]
    walked = walk(content[: max(0, len(content) - cut)], fmt)
    if walked is not None and walked.end is not None:
        assert walked.end <= len(content)
