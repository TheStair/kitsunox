"""Fix loop F7 (review of #6: R6-13, R6-15, R6-16, R6-18, R6-21): `static.encoded-blob` v6 on
wrapped and chunked encodings, the polyfill in E2's run test, decoys in the decoded places, an
oversized file's tail excerpt, and E3's plain data. Inert fixtures built here: random-looking
bytes from a SHA-256 chain and short script texts that name a capability (`example.invalid`
hosts, `echo` commands). Nothing decoded here runs."""

from __future__ import annotations

import base64
import hashlib
import struct
import time
import zlib

import pytest

from kitsunox.core.models import Severity
from kitsunox.core.rules import FileMatch
from kitsunox.rules.encoded import PLACED_NOTE, RUN_VOLUME, EncodedBlob, survey
from kitsunox.rules.static import RULES
from kitsunox.stages.static import MAX_FILE_BYTES, _encoded_by_path, analyse
from kitsunox.util.encoded import MIN_ARRAY, PEM_MIME, segments
from kitsunox.util.excerpt import run_end

RULE = EncodedBlob()
COMMANDS = (
    b'const cp = require("child_process");\n'
    b'module.exports = function run() { return cp.execSync("echo inert"); };\n'
)


def noise(n: int, seed: bytes = b"seed") -> bytes:
    blocks = [hashlib.sha256(seed).digest()]
    while 32 * len(blocks) < n:
        blocks.append(hashlib.sha256(blocks[-1]).digest())
    return b"".join(blocks)[:n]


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def wrapped(data: bytes, width: int = 76, indent: str = "") -> str:
    text = b64(data)
    return "\n".join(indent + text[i : i + width] for i in range(0, len(text), width))


def matches(text: str) -> list[FileMatch]:
    return list(RULE.evaluate_text(text))


def severities(text: str) -> list[tuple[Severity, float]]:
    return sorted((m.severity, m.weight) for m in matches(text))


def e1(text: str) -> bool:
    return any(m.severity == Severity.MEDIUM and "(E1)" in m.explanation for m in matches(text))


# R6-13: wrapped base64, chunked or hex arrays, `push` pieces.


@pytest.mark.parametrize("width", [64, 76])
def test_wrapped_base64_counts_as_volume(width: int) -> None:
    text = f"const p = `\n{wrapped(noise(12_000), width)}\n`;\n"
    (match,) = matches(text)
    assert (match.severity, match.weight) == (Severity.LOW, 1.0)
    assert EncodedBlob.volume(match) == 16_000


def test_wrapped_zlib_payload_escalates() -> None:
    payload = zlib.compress(COMMANDS + b"// " + noise(300).hex().encode() + b"\n")
    assert e1(f"const p = `\n{wrapped(payload, 76, '  ')}\n`;\n")
    # the same text unwrapped, as before
    assert e1(f'const p = "{b64(payload)}";\n')


def test_wrapped_lines_of_different_widths_are_no_run() -> None:
    lines = [b64(noise(n * 3, bytes([n])))[: 40 + n] for n in range(6)]
    assert [s for s in segments("\n".join(lines)) if s.kind == "wrapped"] == []


def test_a_pem_certificate_explains_itself() -> None:
    der = b"\x30\x82\x04\x00" + noise(12_000)
    pem = f"-----BEGIN CERTIFICATE-----\n{wrapped(der, 64)}\n-----END CERTIFICATE-----\n"
    (segment,) = [s for s in segments(pem) if s.kind == "wrapped"]
    assert segment.mime == PEM_MIME
    assert matches(pem) == []
    assert survey(pem).explained >= 16_000


def test_byte_arrays_in_chunks_and_hex_escalate() -> None:
    values = list(COMMANDS * 3)
    assert len(values) >= MIN_ARRAY
    chunks = [values[i : i + 200] for i in range(0, len(values), 200)]
    chunked = "const a = [" + "],[".join(",".join(map(str, c)) for c in chunks) + "];"
    pushed = "const a = [];\n" + "\n".join(
        "a.push([" + ",".join(hex(v) for v in c) + "]);" for c in chunks
    )
    hexed = "const a = [" + ",".join(f"0x{v:02x}" for v in values) + "];"
    for text in (chunked, pushed, hexed):
        assert e1(text), text[:80]


def test_short_arrays_apart_are_no_run() -> None:
    small = ",".join(str(v) for v in range(40))
    text = "\n".join(f"const t{i} = [{small}];\n" + "x();" * 30 for i in range(10))
    assert [s for s in segments(text) if s.kind == "array"] == []


def test_pieces_added_with_push_escalate() -> None:
    encoded = b64(COMMANDS * 2)
    pieces = [encoded[i : i + 40] for i in range(0, len(encoded), 40)]
    text = "const p = [];\n" + "\n".join(f'p.push("{piece}");' for piece in pieces)
    assert e1(text)


def test_wrapped_reading_is_linear() -> None:
    lines = "\n".join("A" * 60 + str(i % 10) for i in range(40_000))  # no full mix: no run
    text = (lines + "\n") * 2 + "x" * 50 + "\n"
    started = time.perf_counter()
    segments(text)
    assert time.perf_counter() - started < 5


# R6-15: the global-object polyfill is no running code for E2 either.


POLYFILL = 'var g = typeof globalThis !== "undefined" ? globalThis : Function("return this")();\n'
DECODES = "function s(a) { return String.fromCharCode.apply(null, a); }\n"


def test_polyfill_and_from_char_code_are_not_decode_and_run() -> None:
    text = f'const weights = "{b64(noise(RUN_VOLUME * 3 // 4 + 3))}";\n' + POLYFILL + DECODES
    assert severities(text) == [(Severity.LOW, 3.0)]


def test_a_real_eval_still_is() -> None:
    text = f'const p = "{b64(noise(RUN_VOLUME * 3 // 4 + 3))}";\n' + POLYFILL + "eval(atob(p));\n"
    assert (Severity.MEDIUM, 3.0) in severities(text)


# R6-16: explained decoys don't take every decoded place from a payload a decoder is handed.


def test_image_decoys_before_a_fed_payload() -> None:
    png = b"\x89PNG\r\n\x1a\n" + noise(300)
    decoys = "\n".join(f'const i{n} = "data:image/png;base64,{b64(png)}";' for n in range(70))
    payload = b64(COMMANDS)
    assert len(payload) < len(b64(png))
    text = decoys + f'\neval(Buffer.from("{payload}", "base64").toString());\n'
    assert e1(text)


def test_plain_decoys_before_an_image_named_payload() -> None:
    """Places are kept for the largest segments whose `data:` type doesn't explain them,
    and for the largest of all: a payload under an image type larger than the decoys is
    still decoded."""
    decoys = "\n".join(f'const k{n} = "{b64(noise(300, bytes([n])))}";' for n in range(70))
    hidden = b64(COMMANDS * 8)
    text = decoys + f'\nconst img = "data:image/png;base64,{hidden}";\n'
    assert e1(text)


# R6-18: the tail excerpt of an oversized file doesn't start mid-run.


def test_the_tail_excerpt_skips_a_run_it_starts_in() -> None:
    content = b"x = 1;\n" + b"QUJD" * 100 + b'";\nmodule.exports = x;\n'
    assert run_end(content, 20) == content.index(b'";')
    assert run_end(content, 3) == 3  # not in a run


def test_an_oversized_bundle_with_embedded_wasm_has_no_unexplained_tail() -> None:
    wasm = b"\x00asm\x01\x00\x00\x00" + noise(13 * 1024 * 1024)
    content = (
        b'function load(){ return 1; }\nconst w = "data:application/octet-stream;base64,'
        + base64.b64encode(wasm)
        + b'";\nmodule.exports = { w, load };\n'
    )
    assert len(content) > MAX_FILE_BYTES
    found = analyse(content, RULES, source=True)
    assert [m for m in found if m.rule_id == EncodedBlob.id and m.weight >= 1] == []
    assert any(m.rule_id == "static.oversized-source" for m in found)


# R6-21: glTF models and Jest snapshots are plain data for E3.


def gltf() -> bytes:
    floats = struct.pack("<3600f", *(float(i % 97) / 7 for i in range(3600)))
    uri = "data:application/octet-stream;base64," + b64(floats)
    return ('{"asset": {"version": "2.0"}, "buffers": [{"uri": "' + uri + '"}]}').encode()


@pytest.mark.parametrize(
    "path",
    ["examples/models/Duck.gltf", "test/fixtures/box.gltf", "test/__snapshots__/a.test.js.snap"],
)
def test_e3_leaves_gltf_and_snapshots_low(path: str) -> None:
    content = gltf()
    volume = [m for m in RULE.evaluate_text(content.decode()) if m.severity == Severity.LOW]
    assert volume
    for match in volume:
        kept = _encoded_by_path(match, path)
        assert kept is not None and kept.severity == Severity.LOW
        assert PLACED_NOTE not in kept.explanation


def test_e3_still_raises_other_names() -> None:
    (match,) = [m for m in RULE.evaluate_text(gltf().decode()) if m.severity == Severity.LOW]
    raised = _encoded_by_path(match, "examples/models/duck.bin.txt.dat")
    assert raised is not None and raised.severity == Severity.MEDIUM
