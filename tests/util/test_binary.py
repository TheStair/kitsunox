"""Telling binary from text (step 4 W3): a binary format's magic number or under 70% printable,
never one NUL byte. Every fixture is a few inert bytes built here."""

import pytest
from hypothesis import given
from hypothesis import strategies as st

from kitsunox.util.binary import (
    BINARY_SIGNATURES,
    FORMATS,
    MIN_PRINTABLE_SHARE,
    SNIFF_BYTES,
    binary_format,
    extension,
    looks_binary,
    printable_share,
    read_as_binary,
    source_file,
    text_named,
    without_nul,
)

JS = b'const cp = require("child_process");\nmodule.exports = function () { return 1; };\n'
ELF = b"\x7fELF\x02\x01\x01\x00" + bytes(56)
PNG = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" + bytes(17)


@pytest.mark.parametrize(
    "content",
    [
        b"\x00" + JS,  # a NUL byte at the top
        b"/*" + b" " * 8187 + b"\x00*/\n" + JS,  # at the last byte of the head
        b'const z = "\x00";\n' + JS,  # inside a string
        b"\x00" * 10 + JS * 2,  # a few NUL bytes in a longer file
        "const s = '日本語のテキスト';\n".encode() * 50,  # UTF-8 text, three bytes a character
        b"true;" + JS,  # sfnt's text-like magic number begins a script
        b"GIF89a=1;" + JS,  # GIF's too
        b"MZ = 1;" + JS,  # PE's
        b"",  # nothing
    ],
)
def test_text_with_a_nul_byte_or_a_text_like_magic_number_is_not_binary(content: bytes) -> None:
    assert not looks_binary(content)


@pytest.mark.parametrize(
    ("content", "why"),
    [
        (ELF + JS, "elf"),  # a program, even when text follows its header
        (PNG + JS, "png"),
        (b"PK\x03\x04" + JS, "zip"),
        (b"\x00asm\x01\x00\x00\x00" + JS, "wasm"),
        (b"\x1f\x8b\x08\x00" + JS, "gzip"),
        (b"\xcf\xfa\xed\xfe" + JS, "macho"),
    ],
)
def test_a_binary_formats_magic_number_makes_a_file_binary(content: bytes, why: str) -> None:
    assert binary_format(content) == why
    assert looks_binary(content)


@pytest.mark.parametrize(
    ("content", "why"),
    [
        # A glTF binary model: its head is a JSON scene index, 99% printable.
        (b"glTF\x02\x00\x00\x00\x0c\xa7\x01\x00\x086\x00\x00JSON" + b'{"asset":{}}' * 300, "gltf"),
        # An Electron asar archive: a pickle size, then the JSON file index and the files.
        (b"\x04\x00\x00\x00\x04\x02\x00\x00" + b'{"files":{"main.mjs":{}}}' + JS * 40, "asar"),
        # An MP3 with an ID3v2.4 tag: silence and NUL padding read about 75% printable.
        (b"ID3\x04\x00\x00\x00\x00\x00#TSSE" + b"\x00" * 10 + b"3333DDDDUUUU" * 60, "mp3"),
    ],
)
def test_containers_with_a_text_index_are_binary_by_magic_number(content: bytes, why: str) -> None:
    """Measured on the development slices (step 4 W3): read as text, these matched
    `static.padded-code` (glTF) and `static.disguised-file` (asar)."""
    assert printable_share(content) >= MIN_PRINTABLE_SHARE
    assert binary_format(content) == why
    assert looks_binary(content)
    assert not looks_binary(b"ID3 tags are described in the README.\n")  # text-like `ID3`


def test_mostly_unprintable_bytes_make_a_file_binary() -> None:
    noise = bytes((i * 37 + 11) % 256 for i in range(4096))  # no magic number, all byte values
    assert binary_format(noise) is None
    assert printable_share(noise) < MIN_PRINTABLE_SHARE
    assert looks_binary(noise)


def test_the_share_is_read_from_the_head_only() -> None:
    noise = b"\x01" * 4000
    assert looks_binary(noise + JS)  # 4,000 controls in the head
    assert not looks_binary(b"x" * SNIFF_BYTES + noise)  # after the head: not read


def test_the_printable_share_boundary() -> None:
    assert not looks_binary(b"a" * 70 + b"\x01" * 30)  # exactly 70%
    assert looks_binary(b"a" * 69 + b"\x01" * 31)
    assert printable_share(b"") == 1.0
    assert printable_share(b"\t\n\r\x0cab") == 1.0  # whitespace is printable
    assert printable_share(b"\xff\xfe") == 0.0  # invalid UTF-8


def test_only_signatures_that_cannot_begin_text_are_binary_signatures() -> None:
    assert "gif" not in BINARY_SIGNATURES and "pdf" not in BINARY_SIGNATURES
    assert "pe" not in BINARY_SIGNATURES  # `MZ`
    assert BINARY_SIGNATURES["sfnt"] == ((0, b"\x00\x01\x00\x00"),)  # not `true`, `OTTO`
    assert BINARY_SIGNATURES["mp3"] == tuple(s for s in FORMATS["mp3"] if s[1] != b"ID3")
    assert set(BINARY_SIGNATURES) <= set(FORMATS)


def test_source_files_are_always_read_as_text() -> None:
    assert source_file("lib/a.JS") and source_file("binding.gyp") and source_file("x.sh")
    assert not source_file("a.node") and not source_file("Makefile") and not source_file(".js")
    assert not read_as_binary("lib/a.js", ELF + JS)
    assert read_as_binary("bin/tool", ELF + JS)
    assert not read_as_binary("bin/tool", b"#!/bin/sh\x00\necho hi\n")
    assert extension("a/b.tar.GZ") == "gz" and extension(".npmignore") == ""


def test_without_nul_keeps_offsets() -> None:
    assert without_nul(b"a\x00b\x00") == b"a b "
    same = b"no nul here"
    assert without_nul(same) is same


@given(st.text(alphabet=st.characters(min_codepoint=32, max_codepoint=126), min_size=16))
def test_one_nul_byte_never_makes_printable_text_binary(text: str) -> None:
    """Past the first bytes: at the very top a NUL byte can complete a magic number (`\\0asm`,
    WebAssembly's), which makes a file that isn't a source file binary, as any binary
    format's magic number does."""
    data = text.encode()
    for at in (len(data) // 2, len(data)):
        assert not looks_binary(data[:at] + b"\x00" + data[at:])
    assert not looks_binary(b"\x00" + data) or data.startswith(b"asm")


@given(st.binary())
def test_without_nul_has_the_same_length_and_no_nul(data: bytes) -> None:
    cleaned = without_nul(data)
    assert len(cleaned) == len(data) and b"\x00" not in cleaned


def test_a_text_name_is_read_as_text_unless_it_starts_as_a_binary_format() -> None:
    nul = b"<svg><!--" + bytes(7000)
    assert looks_binary(nul)
    assert text_named("a/logo.SVG", nul) and text_named("notes.txt", nul)
    assert text_named("a.js", b"\x89PNG\r\n\x1a\n")  # a source file always is
    assert not text_named("logo.svg", b"\x89PNG\r\n\x1a\n")  # a mislabelled image
    assert not text_named("logo.png", nul) and not text_named("data", nul)
