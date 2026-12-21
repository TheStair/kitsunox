"""`util.encoded`: encoded segments of a text and the shared decoder (step 4 W9, decision 0034).

Inert data only: random-looking bytes from a SHA-256 chain, and short texts that name a
capability. Nothing decoded here runs.
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import time
import zlib

import pytest
from hypothesis import given
from hypothesis import strategies as st

from kitsunox.util.encoded import (
    MAX_LAYERS,
    MIN_ARRAY,
    MIN_BARE,
    MIN_QUOTED,
    PREFIX_BYTES,
    Segment,
    decode,
    decode_literal,
    encoded_text,
    is_hex,
    segments,
)


def noise(n: int, seed: bytes = b"seed") -> bytes:
    """`n` fixed bytes that look random (a SHA-256 chain)."""
    blocks = [hashlib.sha256(seed).digest()]
    while 32 * len(blocks) < n:
        blocks.append(hashlib.sha256(blocks[-1]).digest())
    return b"".join(blocks)[:n]


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def kinds(text: str) -> list[tuple[str, int]]:
    return sorted((s.kind, s.chars) for s in segments(text))


def test_a_quoted_literal_is_a_segment_from_64_characters() -> None:
    body = b64(noise(48))  # 64 characters
    assert kinds(f'x = "{body}";') == [("quoted", 64)]
    assert kinds(f'x = "{body[:60]}";') == []


def test_words_and_identifiers_are_not_base64() -> None:
    assert not encoded_text("a" * 300)
    assert not encoded_text("someVeryLongIdentifierName" * 10)  # no digits
    assert not encoded_text("1234567890" * 30)  # a number is not hex
    assert encoded_text(b64(noise(300)))
    assert encoded_text(noise(300).hex())
    assert is_hex("00ff" * 40) and not is_hex("00f")


def test_chains_join_their_pieces() -> None:
    body = b64(noise(600))
    long_pieces = " + ".join(f'"{body[i : i + 40]}"' for i in range(0, 800, 40))
    (segment,) = segments(f"const p = {long_pieces};")
    assert (segment.kind, segment.pieces, segment.body) == ("chain", 20, body[:800])
    short = ", ".join(f"'{body[i : i + 8]}'" for i in range(0, 96, 8))
    (segment,) = segments(f"const p = [{short}].join('');")
    assert (segment.kind, segment.pieces, segment.chars) == ("chain", 12, 96)
    # 7 short pieces are not a chain (70 characters), nor 5 pieces of 15 (75).
    assert segments("[" + ", ".join(f"'{body[i : i + 10]}'" for i in range(0, 70, 10)) + "]") == []
    assert segments(" + ".join(f'"{body[i : i + 15]}"' for i in range(0, 75, 15))) == []


def test_bare_runs_and_data_uris() -> None:
    body = b64(noise(300))
    (segment,) = segments(f"url(data:image/png;base64,{body})")
    assert (segment.kind, segment.mime) == ("bare", "image/png")
    (segment,) = segments(f"<!-- {body} -->")
    assert (segment.kind, segment.mime) == ("bare", "")
    # A literal joined to the URI's head is its body too.
    (segment,) = segments(f'src = "data:application/json;base64," + "{body}";')
    assert segment.mime == "application/json"
    # A run inside a quoted segment is not counted again.
    assert kinds(f'x = "{body}"') == [("quoted", len(body))]


def test_byte_arrays() -> None:
    values = ",".join(str(b) for b in noise(300))
    (segment,) = segments(f"const k = new Uint8Array([{values}]);")
    assert (segment.kind, segment.pieces) == ("array", 300)
    assert segments("[" + ",".join(["300"] * 300) + "]") == []  # not bytes
    assert segments("[" + ",".join(["7"] * 200) + "]") == []  # too short


def test_decode_layers() -> None:
    text = b"const cp = require('child_process');\n" * 20
    plain = decode_literal(b64(text))
    assert plain is not None and (plain.data, plain.layers) == (text, ("base64",))
    hexed = decode_literal(text.hex())
    assert hexed is not None and hexed.layers == ("hex",)
    zipped = decode_literal(b64(gzip.compress(text)))
    assert zipped is not None and (zipped.data, zipped.layers) == (text, ("base64", "gzip"))
    deflated = decode_literal(b64(zlib.compress(text)))
    assert deflated is not None and deflated.layers == ("base64", "zlib")
    nested = decode_literal(b64(text.hex().encode()))
    assert nested is not None and (nested.data, nested.layers) == (text, ("base64", "hex"))
    url_safe = decode_literal(base64.urlsafe_b64encode(noise(200)).decode().rstrip("="))
    assert url_safe is not None and url_safe.data == noise(200)
    assert decode_literal("short") is None


def test_layers_stop_at_the_cap() -> None:
    text = b"const cp = require('child_process');\n" * 20
    deep = text
    for _ in range(MAX_LAYERS + 1):
        deep = b64(deep).encode()
    found = decode_literal(deep.decode())
    assert found is not None and len(found.layers) == MAX_LAYERS and found.data != text


def test_budget_and_prefix() -> None:
    body = b64(noise(300_000))
    segment = Segment(0, len(body), "quoted", 1, body)
    whole = decode(segment, 1_000_000)
    assert whole is not None and whole.data == noise(300_000) and not whole.truncated
    capped = decode(segment, 1000)
    assert capped is not None and len(capped.data) == 1000 and capped.truncated
    head = decode(segment, prefix=True)
    assert head is not None and len(head.data) == PREFIX_BYTES and head.truncated
    assert decode(segment, 0) is None
    array = Segment(0, 9, "array", 3, "[1, 2, 3]")
    found = decode(array)
    assert found is not None and found.data == b"\x01\x02\x03"


def test_segment_scan_is_linear() -> None:
    # Runs just too short for every pattern, and long chains of short words: no quadratic
    # rescans (`static.encoded-blob` v2's lookbehind kept).
    for text in (
        ("A" * 199 + ".") * 20_000,
        ('"' + "a1" * 31 + '",') * 20_000,
        "[" + ", ".join(["'abcd'"] * 50_000) + "]",
        "[" + "1," * 200_000 + "1000]",
    ):
        started = time.perf_counter()
        segments(text)
        assert time.perf_counter() - started < 2.0


@given(st.binary(min_size=MIN_QUOTED, max_size=600))
def test_any_base64_literal_round_trips(data: bytes) -> None:
    body = b64(data)
    if not encoded_text(body):
        return
    found = decode_literal(body)
    assert found is not None
    assert found.data[: len(data)] == data or found.layers[0] == "hex"


@pytest.mark.parametrize("quote", ['"', "'", "`"])
def test_quotes(quote: str) -> None:
    body = b64(noise(120))
    assert kinds(f"x = {quote}{body}{quote}") == [("quoted", len(body))]


def test_bare_runs_and_arrays_start_exactly_at_their_minimum() -> None:
    """Boundaries (review fix): a bare run of `MIN_BARE` characters and an array of
    `MIN_ARRAY` byte values are segments; one fewer is not."""
    body = b64(noise(300)).replace("+", "A").replace("/", "B")
    assert kinds(f"<!-- {body[:MIN_BARE]} -->") == [("bare", MIN_BARE)]
    assert kinds(f"<!-- {body[: MIN_BARE - 1]} -->") == []
    values = [str(b) for b in noise(MIN_ARRAY)]
    (segment,) = segments("[" + ",".join(values) + "]")
    assert (segment.kind, segment.pieces) == ("array", MIN_ARRAY)
    assert segments("[" + ",".join(values[:-1]) + "]") == []
