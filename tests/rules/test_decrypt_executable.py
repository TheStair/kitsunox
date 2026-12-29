"""`static.decrypt-executable` (step 4 M3, decision 0045) on inert snippets in the shape of
`raster-decode@1.0.0`: read as text, never run. Keys are made up."""

import itertools

import pytest

from kitsunox.core.models import Severity
from kitsunox.rules.decrypt_executable import DecryptExecutable, decrypts_executable
from kitsunox.rules.static import RULES

KEY = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
RASTER = f"""'use strict';
const crypto = require('node:crypto');
const KEY_HEX = '{KEY}';
function key() {{ return Buffer.from(KEY_HEX, 'hex'); }}
function open(blob) {{
  const decipher = crypto.createDecipheriv('aes-256-gcm', key(), blob.subarray(6, 18));
  decipher.setAuthTag(blob.subarray(18, 34));
  return Buffer.concat([decipher.update(blob.subarray(34)), decipher.final()]);
}}
function isPe(buf) {{
  if (buf[0] !== 0x4d || buf[1] !== 0x5a) return false;
  return true;
}}
module.exports = {{ open, isPe }};
"""


def test_is_a_stage2_rule() -> None:
    assert any(rule.id == "static.decrypt-executable" for rule in RULES)


def test_raster_decode_shape() -> None:
    (match,) = DecryptExecutable().evaluate_text(RASTER)
    assert (match.severity, match.weight, match.line) == (Severity.MEDIUM, 3.0, 6)
    assert "createDecipheriv" in match.snippet
    assert "magic number" in match.explanation


@pytest.mark.parametrize(
    "text",
    [
        # ELF magic as an escape, a literal key given directly
        "const d = crypto.createDecipheriv('aes-128-cbc', 'k3yk3yk3yk3yk3y!', iv);\n"
        "const out = Buffer.concat([d.update(b), d.final()]);\n"
        "if (out.slice(0, 4).toString('latin1') === '\\x7fELF') run(out);\n",
        # CryptoJS with a passphrase, a Mach-O check
        "const p = CryptoJS.AES.decrypt(blob, 'hunter2hunter2');\n"
        "if (view.getUint32(0) === 0xfeedfacf) save(p);\n",
        # written as a program and started
        f"const k = Buffer.from('{KEY}', 'hex');\n"
        "const d = crypto.createDecipheriv('aes-256-cbc', k, iv);\n"
        "const plain = Buffer.concat([d.update(b), d.final()]);\n"
        "fs.writeFileSync(path.join(os.tmpdir(), 'svc.exe'), plain);\n"
        "spawn(path.join(os.tmpdir(), 'svc.exe'), { detached: true });\n",
        # an "MZ" string test, a base64 key
        "const d = crypto.createDecipheriv('aes-256-cbc', Buffer.from("
        "'AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=', 'base64'), iv);\n"
        "if (plain.toString('ascii', 0, 2) === 'MZ') ok();\n",
    ],
)
def test_strong_shapes(text: str) -> None:
    assert decrypts_executable(text) is not None


@pytest.mark.parametrize(
    "text",
    [
        # a key from the environment or the user: nothing the package holds
        "const k = Buffer.from(process.env.KEY, 'hex');\n"
        "const d = crypto.createDecipheriv('aes-256-gcm', k, iv);\n"
        "if (buf[0] !== 0x4d || buf[1] !== 0x5a) return;\n",
        # a constant key, but the plaintext is data (a config, a token)
        f"const d = crypto.createDecipheriv('aes-256-cbc', Buffer.from('{KEY}', 'hex'), iv);\n"
        "return JSON.parse(Buffer.concat([d.update(b), d.final()]).toString());\n",
        # a file-type sniffer with no decryption
        "if (buf[0] === 0x4d && buf[1] === 0x5a) return 'exe';\n"
        "if (m === 0xfeedfacf) return 'macho';\n",
        # magic far from the decryption
        f"const d = crypto.createDecipheriv('aes-256-cbc', Buffer.from('{KEY}', 'hex'), iv);\n"
        + "// filler\n" * 600
        + "if (s === 'MZ') x();\n",
    ],
)
def test_ordinary_code(text: str) -> None:
    assert decrypts_executable(text) is None
    assert DecryptExecutable().evaluate_text(text) == ()


# Review of step 4 (2026-12-29): rewrites of the raster-decode loader each narrow pattern missed.


def _pieces(key: str, *cuts: int) -> str:
    bounds = [0, *cuts, len(key)]
    return " + ".join(f"'{key[a:b]}'" for a, b in itertools.pairwise(bounds))


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("crypto.createDecipheriv(", "crypto['createDecipheriv']("),
        ("crypto.createDecipheriv(", "open_("),  # with `{ createDecipheriv: open_ }` below
        (f"'{KEY}'", _pieces(KEY, 20, 44)),
        (f"'{KEY}'", "[" + ", ".join(str(int(KEY[i : i + 2], 16)) for i in range(0, 64, 2)) + "]"),
        (f"'{KEY}'", "[" + ", ".join("0x" + KEY[i : i + 2] for i in range(0, 64, 2)) + "]"),
        ("buf[0] !== 0x4d || buf[1] !== 0x5a", "buf.readUInt16LE(0) !== 0x5a4d"),
        ("buf[0] !== 0x4d || buf[1] !== 0x5a", "buf[1] !== 90 || buf[0] !== 77"),
        ("buf[0] !== 0x4d || buf[1] !== 0x5a", "buf[1] !== 0x5a || buf[0] !== 0x4d"),
    ],
)
def test_rewrites_of_the_raster_shape(old: str, new: str) -> None:
    text = RASTER.replace(old, new)
    if new == "open_(":
        text = text.replace(
            "const crypto = require('node:crypto');",
            "const { createDecipheriv: open_ } = require('node:crypto');",
        )
    assert old in RASTER and old not in text
    assert DecryptExecutable().evaluate_text(text), new


def test_characters_that_lengthen_when_lowered_do_not_shift_the_call() -> None:
    """`'\\u0130'.lower()` is two characters: offsets in the lowered text pointed past the call
    in the text after 40 of them."""
    text = "// " + "\u0130" * 100 + "\n" + RASTER
    (match,) = DecryptExecutable().evaluate_text(text)
    assert match.line == 7


def test_a_short_byte_list_or_split_short_key_is_no_key() -> None:
    text = RASTER.replace(f"'{KEY}'", "[1, 2, 3, 4]")
    assert DecryptExecutable().evaluate_text(text) == ()
    text = RASTER.replace(f"'{KEY}'", _pieces(KEY[:30], 10))  # 30 hex digits in all
    assert DecryptExecutable().evaluate_text(text) == ()
