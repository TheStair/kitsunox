"""`static.decrypt-executable` (step 4 M3, decision 0045) on inert snippets in the shape of
`raster-decode@1.0.0`: read as text, never run. Keys are made up."""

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
