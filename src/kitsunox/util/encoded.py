"""Encoded data in text: base64 and hex segments and byte arrays, decoded in layers.

Step 4 W9 (decision 0034). Shared by Stage 2's `static.encoded-blob` (`rules/encoded.py`), and
meant for Stage 3's decoded payloads too: one decoder, so both read the same bytes. Pure
functions of text; nothing decoded is ever run.

A file's segments (`segments`):

- **quoted:** one string literal of at least `MIN_QUOTED` base64 or hex characters;
- **chain:** string literals joined by `+` or `,` (at least 2 pieces of 16 or more characters,
  or 8 pieces of 4 or more) whose joined text is base64 or hex of at least `MIN_QUOTED`
  characters: a payload split into short strings;
- **bare:** an unquoted run of at least `MIN_BARE` base64 or `MIN_BARE` hex characters
  (`static.encoded-blob` v2's runs; a `data:` URI's body is one, with its media type kept);
- **array:** an array literal of at least `MIN_ARRAY` integers, all 0-255: bytes or character
  codes;
- since fix loop F7 (review of #6, R6-13), what those runs miss when a payload is written the
  way tools write it: **wrapped**, a run of base64 or hex lines of one width (`base64` and
  `openssl` wrap at 76 and 64 columns, `xxd -p` at 60) of at least `MIN_BARE` characters in
  all; arrays in chunks (`[...],[...]`, `a.push([...])`, at least `MIN_ARRAY_PART` values
  each, at most `MAX_ARRAY_GAP` characters apart) and of hex numbers (`0x4d`), at least
  `MIN_ARRAY` values in all; and literals added with `push` (`p.push("..."); p.push("...")`,
  `CHAIN_SHORT` pieces or more), read as a chain. A wrapped run after a PEM header
  (`-----BEGIN CERTIFICATE-----`) has the media type `PEM_MIME`.

Base64 must mix upper case, lower case and digits (a long identifier, a word list or a run of
one letter doesn't); hex needs digits and letters.

A segment decodes (`decode`) in at most `MAX_LAYERS` layers: base64, hex or the array's bytes
first, then gzip or zlib, or text that is itself base64 or hex. Output is capped at the
caller's budget (`MAX_DECODED_BYTES` a file); a binary format is recognised from the first
`PREFIX_BYTES` without decoding the rest (`decode(..., prefix=True)`).
"""

from __future__ import annotations

import base64
import binascii
import bisect
import re
import zlib
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Final, Literal

MIN_QUOTED: Final = 64
MIN_BARE: Final = 200
MIN_ARRAY: Final = 256
MIN_ARRAY_PART: Final = 16  # values of each array of a run in chunks
MAX_ARRAY_GAP: Final = 48  # characters between two arrays of one run
MIN_WRAP_WIDTH: Final = 40  # characters of each full line of a wrapped run
PEM_MIME: Final = "application/x-pem-file"
# Chains: (pieces, characters per piece).
CHAIN_LONG: Final = (2, 16)
CHAIN_SHORT: Final = (8, 4)
MAX_LAYERS: Final = 3
MAX_DECODED_BYTES: Final = 4 * 1024 * 1024
# What a binary format is told from: its magic number and header.
PREFIX_BYTES: Final = 64 * 1024

_CHARS: Final = r"[A-Za-z0-9+/=_\-]"
# Possessive runs (`{4,}+`, `\s*+`): a literal never gives characters back, so a failed attempt
# costs one pass over it (step 4 W9: half the time of the plain forms on live code).
_QUOTED: Final = re.compile(rf"""["'`]{_CHARS}{{{MIN_QUOTED},}}+["'`]""")
# Any chain of two or more literals of 4+ characters; `_chain_spans` keeps the parts that are
# `CHAIN_LONG` or `CHAIN_SHORT` chains.
_CHAIN: Final = re.compile(
    rf"""(?:["'`]{_CHARS}{{{CHAIN_SHORT[1]},}}+["'`]\s*+[,+]\s*+)+"""
    rf"""["'`]{_CHARS}{{{CHAIN_SHORT[1]},}}+["'`]"""
)
_PIECE: Final = re.compile(rf"""["'`]({_CHARS}+)["'`]""")
# A run starts where no base64 character is before it: inside a run a shorter run fails too,
# and each such start would rescan it (`static.encoded-blob` v2's lookbehind). A hex run is a
# base64 run too, so one form finds both (`segments` tells them apart).
_BARE: Final = re.compile(rf"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{{{MIN_BARE},}}+={{0,2}}")
# An array of byte values, decimal or hex: a part of a run (`_array_runs`).
_BYTE: Final = r"(?:0[xX][0-9a-fA-F]{1,2}|\d{1,3})"
_ARRAY: Final = re.compile(
    rf"\[\s*+{_BYTE}(?:\s*+,\s*+{_BYTE}){{{MIN_ARRAY_PART - 1},}}+\s*+,?\s*+\]"
)
_INTEGER: Final = re.compile(r"0[xX][0-9a-fA-F]+|\d+")
# Lines of base64 or hex of one width (`_wrapped`): at least two full lines, then the last.
_WRAPPED: Final = re.compile(
    rf"(?<![A-Za-z0-9+/])(?:[A-Za-z0-9+/]{{{MIN_WRAP_WIDTH},}}+[ \t]*+\r?\n[ \t]*+){{2,}}+"
    r"[A-Za-z0-9+/]*+={0,2}"
)
_LINE: Final = re.compile(r"[A-Za-z0-9+/=]+")
_PEM_BEFORE: Final = re.compile(
    r"-----BEGIN [A-Z0-9 ]{1,40}-----[ \t]*+\r?\n(?:[\w-]+:[^\n]*\n)*\s*\Z"
)
# Literals added one by one: `p.push("..."); p.push("...")` (`CHAIN_SHORT` of them or more).
_PUSHED: Final = re.compile(
    rf"""(?<![\w$.])(?:[\w$.]{{1,40}}\.push\(\s*+["'`]{_CHARS}{{{CHAIN_SHORT[1]},}}+["'`]"""
    rf"""\s*+\)\s*+[;,]?\s*+){{{CHAIN_SHORT[0]},}}+"""
)
# What `_WRAPPED`, `_PUSHED` and `_BARE` can't match without, found faster than by trying them at
# every word (decision 0055): a wrapped run's second full line; one literal pushed, of the
# `CHAIN_SHORT[0]` in a run; and a run's characters among every `_STRIDE`th of the text.
_WRAPPED_LINE: Final = re.compile(rf"\n[ \t]*+[A-Za-z0-9+/]{{{MIN_WRAP_WIDTH},}}+[ \t]*+\r?\n")
_PUSH: Final = re.compile(rf"""\.push\(\s*+["'`]{_CHARS}{{{CHAIN_SHORT[1]},}}+["'`]\s*+\)""")
_STRIDE: Final = 4
_SAMPLED: Final = re.compile(rf"[A-Za-z0-9+/]{{{MIN_BARE // _STRIDE - 1},}}+")
# A `data:` URI's head right before a body, or before the literal a body is joined to.
_URI_BEFORE: Final = re.compile(
    r"data:([\w.+/-]{1,80})(?:;[\w=.+-]{1,40})*;base64,(?:[\"'`]\s*\+\s*)?[\"'`]?\Z"
)
_BASE64_TEXT: Final = re.compile(r"[A-Za-z0-9+/_\-]+={0,2}")
_HEX_TEXT: Final = re.compile(r"(?:[0-9a-fA-F]{2})+")
_ZLIB_HEADS: Final = (b"\x78\x01", b"\x78\x5e", b"\x78\x9c", b"\x78\xda")
# How far before a segment its `data:` URI's media type is looked for.
_URI_WINDOW: Final = 140

SegmentKind = Literal["quoted", "chain", "bare", "array", "wrapped"]


@dataclass(frozen=True)
class Segment:
    """One encoded segment of a text: where it is (`start`, `end`), its `kind`, how many
    literals it joins (`pieces`), its encoded text (`body`; an array's literal text) and the
    media type of the `data:` URI it is the body of (`mime`, lower case, or "")."""

    start: int
    end: int
    kind: SegmentKind
    pieces: int
    body: str
    mime: str = ""

    @property
    def chars(self) -> int:
        """Its size in encoded characters: the joined text, or the array's literal."""
        return len(self.body)


@dataclass(frozen=True)
class Decoded:
    """What a segment decodes to: `data`, the `layers` it took (`("base64", "gzip")`), and
    whether `data` is only a part (`truncated`: the budget, or only a prefix was asked for)."""

    data: bytes
    layers: tuple[str, ...]
    truncated: bool = False


def _mixed(text: str) -> bool:
    """Upper case, lower case and digits in its first 4,096 characters: real base64 has all
    three; identifiers, words and single-letter runs don't."""
    head = text[:4096]
    return (
        any(c.isdigit() for c in head)
        and any(c.isupper() for c in head)
        and any(c.islower() for c in head)
    )


def is_hex(text: str) -> bool:
    """Hex of whole bytes with digits and letters (`aaaa...` or a number is not)."""
    return (
        len(text) % 2 == 0
        and _HEX_TEXT.fullmatch(text) is not None
        and any(c.isdigit() for c in text)
        and any(c.isalpha() for c in text)
    )


def encoded_text(text: str) -> bool:
    """Whether `text` reads as encoded data: hex (`is_hex`) or base64 (standard or URL-safe,
    padded or not) mixing upper case, lower case and digits."""
    return is_hex(text) or (_mixed(text) and _BASE64_TEXT.fullmatch(text) is not None)


def _mime(text: str, start: int) -> str:
    """The media type of the `data:` URI whose body starts at `start` (also as a literal
    joined to `"data:image/png;base64," + `), or ""."""
    found = _URI_BEFORE.search(text, max(0, start - _URI_WINDOW), start)
    return found.group(1).lower() if found else ""


def _chain_spans(text: str, match: re.Match[str]) -> list[tuple[int, int]]:
    """The parts of a chain of literals that count: the whole chain when it has
    `CHAIN_SHORT[0]` pieces or more, and each run of `CHAIN_LONG[0]` or more consecutive pieces
    of `CHAIN_LONG[1]` characters or more."""
    pieces = list(_PIECE.finditer(text, match.start(), match.end()))
    out = []
    if len(pieces) >= CHAIN_SHORT[0]:
        out.append((match.start(), match.end()))
    run: list[re.Match[str]] = []
    for piece in [*pieces, None]:
        if piece is not None and len(piece.group(1)) >= CHAIN_LONG[1]:
            run.append(piece)
            continue
        if len(run) >= CHAIN_LONG[0]:
            out.append((run[0].start(), run[-1].end()))
        run = []
    return out


def _spans(text: str) -> list[tuple[int, int]]:
    """The literal and chain candidates of `text`, overlapping ones merged."""
    found = [(m.start(), m.end()) for m in _QUOTED.finditer(text)]
    for match in _CHAIN.finditer(text):
        # Joined pieces are shorter than their chain: a short chain can't be a segment.
        if match.end() - match.start() > MIN_QUOTED:
            found.extend(_chain_spans(text, match))
    if sum(1 for _ in _PUSH.finditer(text)) >= CHAIN_SHORT[0]:
        found.extend((m.start(), m.end()) for m in _PUSHED.finditer(text))
    merged: list[tuple[int, int]] = []
    for start, end in sorted(found):
        if merged and start < merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


def segments(text: str) -> list[Segment]:
    """The encoded segments of `text` (module doc), in no particular order. A bare run inside
    a quoted or chained segment is not counted again."""
    out: list[Segment] = []
    for start, end in _spans(text):
        pieces = _PIECE.findall(text, start, end)
        body = "".join(pieces)
        if len(body) >= MIN_QUOTED and encoded_text(body):
            kind: SegmentKind = "quoted" if len(pieces) == 1 else "chain"
            out.append(Segment(start, end, kind, len(pieces), body, _mime(text, start + 1)))
    out.extend(_wrapped(text))
    covered = sorted((s.start, s.end) for s in out)
    starts = [start for start, _ in covered]
    for match in _bare_runs(text):
        at = bisect.bisect_right(starts, match.start()) - 1
        if at >= 0 and covered[at][1] >= match.end():
            continue
        body = match.group(0)
        if is_hex(body) or _mixed(body):
            out.append(
                Segment(match.start(), match.end(), "bare", 1, body, _mime(text, match.start()))
            )
    out.extend(_array_runs(text))
    return out


def _bare_runs(text: str) -> Iterator[re.Match[str]]:
    """`_BARE.finditer(text)`. A run of `MIN_BARE` characters holds that many over `_STRIDE` of
    every `_STRIDE`th character of the text, so only the places where so many of those follow
    each other are read; the sample before and after such a place is no base64 character, so
    no run crosses its edges."""
    for sampled in _SAMPLED.finditer(text[::_STRIDE]):
        start = max(0, (sampled.start() - 1) * _STRIDE + 1)
        end = sampled.end() * _STRIDE + 2  # the run ends before that sample; `==` may follow
        yield from _BARE.finditer(text, start, end)


def _wrapped(text: str) -> list[Segment]:
    """The wrapped runs of `text` (module doc): lines of base64 or hex of one width of at
    least `MIN_WRAP_WIDTH`, the last no longer, `MIN_BARE` characters in all."""
    out: list[Segment] = []
    if not _WRAPPED_LINE.search(text):
        return out
    for match in _WRAPPED.finditer(text):
        lines = _LINE.findall(match.group(0))
        # The first line may start after other text (`p = \``, a `data:` head): no longer.
        width = len(lines[1]) if len(lines) > 2 else len(lines[0])
        if (
            any(len(line) != width for line in lines[1:-1])
            or max(len(lines[0]), len(lines[-1])) > width
        ):
            continue
        body = "".join(lines)
        if len(body) < MIN_BARE or not (is_hex(body) or _mixed(body)):
            continue
        before = text[max(0, match.start() - _URI_WINDOW) : match.start()]
        mime = PEM_MIME if _PEM_BEFORE.search(before) else _mime(text, match.start())
        out.append(Segment(match.start(), match.end(), "wrapped", len(lines), body, mime))
    return out


def _array_runs(text: str) -> list[Segment]:
    """The byte arrays of `text`: runs of arrays of values 0-255 (decimal or hex), each of
    at least `MIN_ARRAY_PART`, at most `MAX_ARRAY_GAP` characters apart, with `MIN_ARRAY`
    values in all; the segment's body is the arrays' text, without what is between them."""
    out = []
    run: list[re.Match[str]] = []
    count = 0

    def close() -> None:
        if run and count >= MIN_ARRAY:
            body = "".join(m.group(0) for m in run)
            out.append(Segment(run[0].start(), run[-1].end(), "array", count, body))

    for match in _ARRAY.finditer(text):
        values = [
            int(v, 0) if v[:2] in ("0x", "0X") else int(v) for v in _INTEGER.findall(match.group(0))
        ]
        if max(values) > 255:
            close()
            run, count = [], 0
            continue
        if run and match.start() - run[-1].end() > MAX_ARRAY_GAP:
            close()
            run, count = [], 0
        run.append(match)
        count += len(values)
    close()
    return out


def _first_layer(segment: Segment, limit: int) -> tuple[bytes, str, bool] | None:
    """The segment's own encoding undone, at most `limit` bytes: (data, layer, truncated)."""
    if segment.kind == "array":
        values = bytes(
            int(v, 16) if v[:2] in ("0x", "0X") else int(v)
            for v in _INTEGER.findall(segment.body)[:limit]
        )
        return values, "byte array", segment.pieces > limit
    return _decode_text(segment.body, limit)


def _decode_text(body: str, limit: int) -> tuple[bytes, str, bool] | None:
    if is_hex(body) and not _mixed(body):
        part = body[: 2 * limit]
        try:
            return bytes.fromhex(part), "hex", len(part) < len(body)
        except ValueError:
            return None
    compact = body.rstrip("=").replace("-", "+").replace("_", "/")
    part = compact[: (limit // 3) * 4 + 4]
    if len(part) % 4 == 1:
        part = part[:-1]
    try:
        data = base64.b64decode(part + "=" * (-len(part) % 4))
    except binascii.Error, ValueError:
        return None
    return data[:limit], "base64", len(part) < len(compact) or len(data) > limit


def _inflate(data: bytes, limit: int) -> tuple[bytes, bool] | None:
    """`data` gunzipped or zlib-inflated, at most `limit` bytes (truncated?), or None."""
    stream = zlib.decompressobj(31 if data.startswith(b"\x1f\x8b") else 15)
    try:
        out = stream.decompress(data, limit)
    except zlib.error:
        return None
    return out, not stream.eof


def _next_layer(data: bytes, limit: int) -> tuple[bytes, str, bool] | None:
    """One more layer under `data`: gzip or zlib, or text that is itself base64 or hex."""
    if data.startswith(b"\x1f\x8b") or data[:2] in _ZLIB_HEADS:
        inflated = _inflate(data, limit)
        if inflated is None:
            return None
        out, truncated = inflated
        return out, "gzip" if data.startswith(b"\x1f\x8b") else "zlib", truncated
    if len(data) < MIN_QUOTED or not data[:64].isascii():
        return None
    try:
        text = data.decode("ascii").strip().strip("\"'`")
    except UnicodeDecodeError:
        return None
    if len(text) < MIN_QUOTED or not encoded_text(text):
        return None
    return _decode_text(text, limit)


def decode(
    segment: Segment, budget: int = MAX_DECODED_BYTES, *, prefix: bool = False
) -> Decoded | None:
    """What `segment` decodes to (module doc), at most `budget` bytes, or None when it doesn't
    decode or `budget` is spent. `prefix`: only the first `PREFIX_BYTES` of the first layer,
    enough to tell a binary format by its header."""
    if budget <= 0:
        return None
    first = _first_layer(segment, min(budget, PREFIX_BYTES) if prefix else budget)
    if first is None:
        return None
    data, layer, truncated = first
    layers = [layer]
    if prefix:
        return Decoded(data, tuple(layers), truncated)
    while len(layers) < MAX_LAYERS and not truncated:
        deeper = _next_layer(data, budget)
        if deeper is None:
            break
        data, layer, truncated = deeper
        layers.append(layer)
    return Decoded(data, tuple(layers), truncated)


def decode_literal(text: str, budget: int = MAX_DECODED_BYTES) -> Decoded | None:
    """One string's text decoded as a quoted segment would be (base64 or hex, then up to
    `MAX_LAYERS` layers), or None when it isn't encoded text of at least `MIN_QUOTED`
    characters."""
    if len(text) < MIN_QUOTED or not encoded_text(text):
        return None
    return decode(Segment(0, len(text), "quoted", 1, text), budget)
