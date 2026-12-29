"""`util.embedded`: a program's header anywhere in a stream, raw or in base64 (decision 0048)."""

import base64
import time
import tracemalloc
from itertools import product

import pytest
from hypothesis import given
from hypothesis import strategies as st

from embedded_fixtures import elf, macho, noise, pe
from kitsunox.util.embedded import PIECE_BYTES, ProgramScan, find_program, scan_pieces
from kitsunox.util.formats import program_format

PROGRAMS = {"pe": pe(), "elf": elf(), "macho": macho()}


@pytest.mark.parametrize("fmt", PROGRAMS)
def test_a_program_is_found_raw_wherever_it_starts(fmt: str) -> None:
    program = PROGRAMS[fmt]
    assert program_format(program) == fmt
    for before in (0, 1, 67, 5000):
        found = find_program(noise(before) + program + noise(100), text=False)
        assert found is not None and (found.format, found.encoding) == (fmt, "raw")
        header = 0x80 if fmt == "pe" else 0  # a PE is told by the header its `MZ` points to
        assert found.offset == before + header and found.line == 1


@pytest.mark.parametrize(("fmt", "before"), list(product(PROGRAMS, range(4))))
def test_a_program_is_found_in_base64_at_every_alignment(fmt: str, before: int) -> None:
    head = b'{\n "note": "x",\n "data": "'
    body = base64.b64encode(noise(before) + PROGRAMS[fmt])
    content = head + body + b'"\n}\n'
    found = find_program(content, text=True)
    assert found is not None and (found.format, found.encoding) == (fmt, "base64")
    header = 0x80 if fmt == "pe" else 0
    assert found.offset == len(head) + (before + header) * 4 // 3
    assert found.line == 3
    assert bytes.fromhex(found.snippet) == PROGRAMS[fmt][header : header + 16]
    assert find_program(content, text=False) is None  # base64 is read in text only


def test_wrapped_listed_and_url_safe_base64_are_read() -> None:
    body = base64.b64encode(noise(300) + pe(3000)).decode()
    wrapped = "\r\n".join(body[i : i + 76] for i in range(0, len(body), 76))
    split = '",\n  "'.join(body[i : i + 50] for i in range(0, len(body), 50))
    for text in (wrapped, split, body.replace("+", "-").replace("/", "_")):
        found = find_program(f'<!-- é --> x = "{text}"'.encode(), text=True)
        assert found is not None and found.format == "pe"


@given(st.integers(1, 700), st.integers(0, 200), st.booleans())
def test_pieces_change_nothing(size: int, before: int, encoded: bool) -> None:
    program = noise(before) + pe()
    content = b"a\nb " + (base64.b64encode(program) if encoded else program) + b"\nend"
    whole = scan_pieces((content,), text=True)
    pieces = (content[i : i + size] for i in range(0, len(content), size))
    scan = scan_pieces(pieces, text=True)
    assert scan.found is not None and whole.found is not None
    assert scan.lines == whole.lines == content.count(b"\n")
    # A base64 header that starts in one piece and ends in the next is placed at the latter's
    # start: never more than one kept overlap (64 characters) late.
    assert 0 <= scan.found.offset - whole.found.offset <= 64
    assert scan.found.format == "pe" and scan.found.line == whole.found.line


@pytest.mark.parametrize(
    "content",
    [
        b"MZ and PE\x00\x00 are how a program starts; \x7fELF and \xcf\xfa\xed\xfe too",
        b"PE\x00\x00" * 5000,
        b"MZ" + bytes(500),  # a DOS header with nothing behind it
        elf(kind=1),  # an object file
        macho(kind=1),
        b"\xca\xfe\xba\xbe\x00\x00\x00\x34" + bytes(40),  # a Java class file
        base64.b64encode(b"\x7fELF" * 4000),
        noise(200_000),
        base64.b64encode(noise(200_000)),
        b"",
    ],
)
def test_what_only_looks_like_a_program_is_not_one(content: bytes) -> None:
    assert find_program(content, text=True) is None


def test_a_hostile_file_costs_bounded_memory_and_linear_time() -> None:
    """Decoy headers in every position, 24 MiB of them: a few pieces of memory, no slowdown."""
    decoys = (b"PE\x00\x00\x64\x86\x01\x00" * (PIECE_BYTES // 8), b"UEUAAGSG" * (PIECE_BYTES // 8))
    for piece in decoys:
        scan = ProgramScan(text=True)
        tracemalloc.start()
        begun = time.process_time()
        for _ in range(24):
            scan.feed(piece)
        spent = time.process_time() - begun
        peak = tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()
        assert scan.found is None
        assert peak < 8 * PIECE_BYTES
        assert spent < 10  # 0.5 s measured


def test_an_elf_with_fields_linux_does_not_read_is_one() -> None:
    """Linux runs a program whose header's class, byte order, version and ABI are zero."""
    for places in ((4,), (5,), (6,), (20,), (4, 5, 6, 7, 20)):
        program = bytearray(elf() + noise(100))
        for at in places:
            program[at] = 0
        found = find_program(bytes(program), text=False)
        assert found is not None and found.format == "elf", places
    big_endian = b"\x7fELF\x02\x02\x01" + bytes(9) + b"\x00\x02\x00\x16" + bytes(44)
    assert find_program(big_endian, text=False) is not None
