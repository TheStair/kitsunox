"""Telling a binary file from text (step 4 W3, `docs/stages/static.md`).

Until step 4 one NUL byte in a file's first 8 KB made it binary everywhere: Stage 2's file
rules skipped it, `static.disguised-file` took it for no script, the install-code rules took it
for "binary code", and a partial read kept only its head. So one NUL byte at the top of a
payload (`/*\\0*/`, or `"\\0"` in a string) hid it from every regular expression while Node
still ran it. Now a file is binary when:

- its first bytes are a binary format's magic number that can't begin text
  (`BINARY_SIGNATURES`: the `FORMATS` signatures holding a control or non-ASCII byte, such
  as PNG's `\\x89PNG`, ELF's `\\x7fELF`, ZIP's `PK\\x03\\x04`). A text-like magic number
  (`GIF8`, `%PDF`, `MZ`, sfnt's `true`) can begin a script (`true;require(...)`), so it
  decides nothing alone: there the printable share does;
- or fewer than `MIN_PRINTABLE_SHARE` (70%) of its first `SNIFF_BYTES` (8 KB), read as UTF-8,
  are printable: an invalid byte, a control character other than tab, line feed, form feed
  and carriage return, and a C1 control count as unprintable.

A source or script file (`SOURCE_EXTENSIONS`: what the file rules, Stage 3 and the install
rules read as code) is always read as text, binary or not, with its NUL bytes as spaces
(`without_nul`): Node runs a `.js` file whatever bytes its comments and strings hold.

A file under another text name (`TEXT_NAMES`: an SVG, markup, prose, a data table) that starts
with no binary format's magic number is read as text too (`text_named`, decision 0048): 3 KB of
NUL bytes in an SVG's first comment made it binary, and hid what the SVG held from every rule.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Final

SNIFF_BYTES: Final = 8192
MIN_PRINTABLE_SHARE: Final = 0.70

# Magic numbers: (offset, bytes). A format matches when any of its signatures does. Shared
# with `rules.disguised`, which names the formats a disguised file is or isn't.
_SIG = tuple[tuple[int, bytes], ...]
_MP4: Final[_SIG] = ((4, b"ftyp"), (4, b"moov"), (4, b"mdat"), (4, b"wide"), (4, b"free"))
FORMATS: Final[Mapping[str, _SIG]] = {
    "woff": ((0, b"wOFF"),),
    "woff2": ((0, b"wOF2"),),
    "sfnt": ((0, b"\x00\x01\x00\x00"), (0, b"true"), (0, b"OTTO"), (0, b"ttcf"), (0, b"typ1")),
    "eot": ((34, b"LP"),),
    "png": ((0, b"\x89PNG"),),
    "jpeg": ((0, b"\xff\xd8\xff"),),
    "gif": ((0, b"GIF8"),),
    "ico": ((0, b"\x00\x00\x01\x00"), (0, b"\x00\x00\x02\x00")),
    "bmp": ((0, b"BM"),),
    "tiff": ((0, b"II*\x00"), (0, b"MM\x00*")),
    "icns": ((0, b"icns"),),
    "psd": ((0, b"8BPS"),),
    "riff": ((0, b"RIFF"),),  # WebP, WAV, AVI
    "iso-bmff": _MP4,  # MP4, MOV, M4A, AVIF, HEIC, 3GP
    "ogg": ((0, b"OggS"),),
    "flac": ((0, b"fLaC"),),
    # An ID3v2 tag's version bytes (`ID3\x04\x00`) make `ID3` binary: silence and a tag of NUL
    # bytes read about 75% printable (`autokast`'s click sounds, step 4 W3).
    "mp3": (
        (0, b"ID3"),
        *((0, b"ID3" + bytes((major, 0))) for major in (2, 3, 4)),
        (0, b"\xff\xfb"),
        (0, b"\xff\xf3"),
        (0, b"\xff\xf2"),
        (0, b"\xff\xfa"),
    ),
    "aac": ((0, b"\xff\xf1"), (0, b"\xff\xf9")),
    "matroska": ((0, b"\x1a\x45\xdf\xa3"),),  # WebM, MKV
    "midi": ((0, b"MThd"),),
    "wasm": ((0, b"\x00asm"),),
    "pdf": ((0, b"%PDF"),),
    "zip": ((0, b"PK\x03\x04"), (0, b"PK\x05\x06"), (0, b"PK\x07\x08")),
    "gzip": ((0, b"\x1f\x8b"),),
    "bzip2": ((0, b"BZh"),),
    "xz": ((0, b"\xfd7zXZ\x00"),),
    "7z": ((0, b"7z\xbc\xaf\x27\x1c"),),
    "zstd": ((0, b"\x28\xb5\x2f\xfd"),),
    "rar": ((0, b"Rar!\x1a\x07"),),
    "tar": ((257, b"ustar"),),
    "elf": ((0, b"\x7fELF"),),
    "pe": ((0, b"MZ"),),
    # Binary containers whose head is mostly a JSON index, so they read 99% printable
    # (step 4 W3, the development slices): a glTF binary model (`.glb`, version 1 or 2; 8
    # `cube-video` models matched `static.padded-code` read as text), and an Electron asar
    # archive (a 4-byte pickle size, then the JSON file index and the files;
    # `@lumyne/omni-desktop-app`'s `bootstrap.bin` was a disguised script read as text).
    "gltf": ((0, b"glTF\x01\x00\x00\x00"), (0, b"glTF\x02\x00\x00\x00")),
    "asar": ((0, b"\x04\x00\x00\x00"),),
    "macho": (
        (0, b"\xfe\xed\xfa\xce"),
        (0, b"\xfe\xed\xfa\xcf"),
        (0, b"\xce\xfa\xed\xfe"),
        (0, b"\xcf\xfa\xed\xfe"),
        (0, b"\xca\xfe\xba\xbe"),
    ),
}


def _text_like(magic: bytes) -> bool:
    """Whether `magic` could begin a text file: printable ASCII and whitespace only."""
    return all(32 <= b < 127 or b in (9, 10, 12, 13) for b in magic)


# The signatures that can't begin text, by format: a file starting with one is binary.
BINARY_SIGNATURES: Final[Mapping[str, _SIG]] = {
    name: strong
    for name, signatures in FORMATS.items()
    if (strong := tuple(s for s in signatures if not _text_like(s[1])))
}

# Source and script extensions, always read as text (a NUL byte or not): what the file rules,
# Stage 3 and the install-code rules read (`lang.javascript.language_for`,
# `rules.disguised.SCRIPT_MARKERS`, npm's `binding.gyp`), and what a partial read always keeps.
SOURCE_EXTENSIONS: Final = frozenset(
    {
        *("js", "cjs", "mjs", "jsx", "ts", "cts", "mts", "tsx", "json", "json5"),
        *("sh", "bash", "zsh", "ps1", "psm1", "bat", "cmd", "vbs", "py"),
        *("gyp", "gypi"),
    }
)
# Other names only text goes by (`text_named`).
TEXT_NAMES: Final = frozenset(
    {
        *("svg", "xml", "html", "htm", "xhtml", "css", "scss", "less", "vue", "svelte", "astro"),
        *("txt", "md", "markdown", "csv", "tsv", "yaml", "yml", "toml", "ini", "map", "log"),
    }
)
# Unprintable characters of a head read as UTF-8: C0 controls but tab, line feed, form feed
# and carriage return; DEL and the C1 controls; the replacement character an invalid byte
# decodes to.
_UNPRINTABLE: Final = re.compile("[\x00-\x08\x0b\x0e-\x1f\x7f-\x9f\ufffd]")


def extension(path: str) -> str:
    """The lower-cased extension of `path`'s file name, or "" (`.npmignore` has none)."""
    name = path.rsplit("/", 1)[-1]
    return name.rsplit(".", 1)[-1].lower() if "." in name.lstrip(".") else ""


def source_file(path: str) -> bool:
    """Whether `path` names a source or script file (`SOURCE_EXTENSIONS`)."""
    return extension(path) in SOURCE_EXTENSIONS


def text_named(path: str, content: bytes) -> bool:
    """Whether the file at `path` is read as text whatever share of it is printable: a source or
    script file, or one under a text's name (`TEXT_NAMES`) that starts as no binary format."""
    if source_file(path):
        return True
    return extension(path) in TEXT_NAMES and binary_format(content) is None


def binary_format(content: bytes) -> str | None:
    """The binary format whose text-proof magic number `content` starts with, or None."""
    for name, signatures in BINARY_SIGNATURES.items():
        for offset, magic in signatures:
            if content[offset : offset + len(magic)] == magic:
                return name
    return None


def printable_share(content: bytes) -> float:
    """The share of printable characters in `content`'s first `SNIFF_BYTES`, read as UTF-8
    (each invalid byte one unprintable character); 1.0 for nothing."""
    text = content[:SNIFF_BYTES].decode("utf-8", errors="replace")
    if not text:
        return 1.0
    return len(_UNPRINTABLE.sub("", text)) / len(text)


def looks_binary(content: bytes) -> bool:
    """Whether `content` is binary by its first bytes: a binary format's magic number, or
    fewer than `MIN_PRINTABLE_SHARE` printable characters in its first `SNIFF_BYTES`. One NUL
    byte decides nothing."""
    return binary_format(content) is not None or printable_share(content) < MIN_PRINTABLE_SHARE


def read_as_binary(path: str, content: bytes) -> bool:
    """Whether the file at `path` is read as binary: never a source or script file
    (`source_file`), otherwise when it `looks_binary`."""
    return not source_file(path) and looks_binary(content)


def without_nul(content: bytes) -> bytes:
    """`content` with each NUL byte a space: offsets and line numbers stay the same."""
    return content.replace(b"\x00", b" ") if b"\x00" in content else content
