"""Fix loop F1 (2026-12-24): Stage 2's script and source markers and `util.volatile` are linear.

Review of #6 (R6-3): a PNG's magic number and 50,000 newlines took 93 s in
`static.format-mismatch` (`^\\s*` under MULTILINE ran across every blank line from every line
start), `import ` repeated 10-21 s for 140-190 KB. Ultrareview #9 (U9-7): `VOLATILE` on
`1.2.3-` + a million letters + `_.1`, and on `a-a-a-...`, ran for hours. Bounds are loose (a
loaded 2-CPU VM); each input took at least ten times the bound at the parent commit.
"""

from __future__ import annotations

import base64
import time
from collections.abc import Callable

import pytest

from kitsunox.rules.disguised import disguise, script_language
from kitsunox.rules.encoded import classify
from kitsunox.rules.format_mismatch import inspect
from kitsunox.rules.static import Obfuscated
from kitsunox.stages.funnel import _data_hash
from kitsunox.util.hashing import sha256_hex
from kitsunox.util.volatile import MAX_MASKED_BYTES, VOLATILE, masked

PNG_MAGIC = b"\x89PNG\r\n\x1a\n"


def timed[T](call: Callable[[], T], limit: float = 5.0) -> T:
    start = time.monotonic()
    out = call()
    assert time.monotonic() - start < limit
    return out


@pytest.mark.parametrize(
    "content",
    [
        PNG_MAGIC + b"\n" * 50_000,
        PNG_MAGIC + b"\n" * 50_000 + b"x",
        PNG_MAGIC + b"IEND" + b"import " * 20_000,
        PNG_MAGIC + b" \n" * 50_000,
    ],
)
def test_format_mismatch_reads_crafted_tails_quickly(content: bytes) -> None:
    timed(lambda: inspect(content))


@pytest.mark.parametrize(
    "text",
    [
        "import " * 30_000,
        "import a " * 30_000,
        "\n" * 100_000 + "x",
        "\n\t \n" * 50_000,
        "@echo\n" + "\n" * 100_000,
    ],
)
def test_script_language_is_linear(text: str) -> None:
    timed(lambda: script_language(text))


def test_the_markers_still_read_what_they_read() -> None:
    assert script_language("import a, { b } from 'x';\nexport const c = 1;\n") == "JavaScript"
    assert script_language("#!/bin/sh\nexport A=1\nif [ -n x ]; then\n  curl x\nfi\n") == "shell"
    assert script_language("import os\nfrom x import y\ndef f():\n    pass\n") == "Python"
    # a marker no longer runs across blank lines: the indent is spaces and tabs only
    assert script_language("\n\n\n  import os\n\n\tfrom x import y\ndef f():\n  pass\n") == (
        "Python"
    )


def test_an_encoded_blob_of_markers_is_classified_quickly() -> None:
    blob = base64.b64encode(b"import " * 30_000)
    timed(lambda: classify(base64.b64decode(blob)))


def test_json_nested_past_the_parser_under_a_binary_name_does_not_raise() -> None:
    assert disguise("bin", b"[" * 100_000) is None  # malformed: no script, no program
    assert disguise("bin", b"[" * 100_000 + b"]" * 100_000) is None  # JSON data


@pytest.mark.parametrize(
    "text",
    [
        "1.2.3-" + "a" * 1_000_000 + "_.1",
        "a-" * 500_000,
        "1.2.3-1.2.3-" * 100_000 + "_.1",
        "1.2." + "3" * 1_000_000 + ".5",
        "1.2.3+" + "b." * 500_000,
    ],
)
def test_volatile_masking_is_linear(text: str) -> None:
    timed(lambda: masked(text))


def test_volatile_still_masks_what_it_masked() -> None:
    for text in (
        "1.2.3",
        "v1.4.4-canary.20261030.1+f7607a3",
        "2026-11-04T17:30:00Z",
        "20261104",
        "da867c6",
        "sha512-" + "A" * 86 + "==",
    ):
        assert VOLATILE.fullmatch(text), text
    for text in ("10.0.0.1", "1.2", "deadbeefcafe", "evil.example"):
        assert not VOLATILE.fullmatch(text), text
    assert VOLATILE.search('"./chunk-7TFTN4FI.js"') and VOLATILE.search('"./index-BxK3a9Zq.js"')
    assert not VOLATILE.search('"./install-helper.js"')
    # a prerelease is masked up to 256 characters; the rest is left as it is
    assert masked("1.2.3-" + "a" * 300) == masked("9.9.9") + "a" * 44


def test_a_big_named_data_file_is_hashed_as_it_is() -> None:
    small = b'{"version": "1.2.3"}'
    assert _data_hash("data.json", small) == _data_hash("data.json", b'{"version": "1.2.4"}')
    big = b'{"version": "1.2.3", "pad": "' + b"x" * MAX_MASKED_BYTES + b'"}'
    assert _data_hash("data.json", big) == sha256_hex(big)


@pytest.mark.parametrize(
    "text",
    [
        "x & 8191" + " " * 1_000_000,
        "x & 8191" + "\n" * 1_000_000,
        "x & 0x1fff)" + " " * 1_000_000,
        "x & 8191 > 88 ? 13" + " " * 1_000_000,
        "(x&8191)>88?13:14;" * 400_000,  # one line: its ends are looked for once
        "(x&8191)>88?13:14;return a" * 200_000,
        "(x&8191)>88?13:14;return" + " " * 1_000_000,
    ],
)
def test_the_base91_shape_is_linear(text: str) -> None:
    """Review of decision 0059: two `\\s*` around an optional `)` were quadratic, 16 s for 128,000
    blanks, in a rule that reads files of up to 16 MiB."""
    assert timed(lambda: Obfuscated().evaluate_text(text)) == []
