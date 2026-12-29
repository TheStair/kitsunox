"""Stage 2 file rule: a file decrypts something with a key it holds and treats the result as a
program (step 4 M3, decision 0045).

`raster-decode@1.0.0` (MAL-2026-22071) is the loader half of a pair: it cuts a base64 blob out
of an SVG's `<metadata id="raster-payload">`, opens it with AES-256-GCM under a key written in
the file (`KEY_HEX = '35a7...'`), Brotli-decompresses it, and checks the plaintext for a PE
header (`buf[0] !== 0x4d || buf[1] !== 0x5a`, then the `PE\\0\\0` signature). Its carrier,
`raster-svg`, is an 86 MB SVG. Nothing in the file is a network call, a process or a known
signature, so every rule scored it 0.

`static.decrypt-executable` fires when, within `WINDOW` characters of one decryption call
(`createDecipheriv`, `crypto.subtle.decrypt`, a CryptoJS cipher's `decrypt`, Python's
`AES.new` or a `decryptor()`), the file holds

- a **constant key**: a string of 32, 48 or 64 hex digits, or the base64 of a 16- or 32-byte
  key, or a string literal passed as the key itself (`createDecipheriv(alg, "k3y...", iv)`,
  `CryptoJS.AES.decrypt(data, "passphrase")`); and
- an **executable**: the magic number of a program tested or written (`MAGIC`: `"MZ"`, the
  bytes `0x4d` `0x5a`, `\\x7fELF`, `0x7f 0x45 0x4c 0x46`, the Mach-O magics), or a program
  written and started (`writeFile` with an `.exe`/`.dll`/`.scr` name, or a `chmod`, and a
  process call).

Installers verify downloads by hashes or signatures, not by a magic number after decrypting
with a key anyone reading the package has; encrypting a program with a key shipped beside it
hides it only from a reader that doesn't run the code. MEDIUM, weight 3. A file the previous
release shipped with the same match is "not new" (LOW), as for every file rule.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from typing import ClassVar, Final

from kitsunox.core.models import Severity
from kitsunox.core.rules import FileMatch

WINDOW: Final = 4000
MAX_CALLS: Final = 20
SNIPPET_RADIUS: Final = 80
GATE: Final = re.compile(r"decipher|decrypt|aes\.new")
# The words `GATE` looks for, and how far a `DECRYPT` call reaches before and after one
# (`CryptoJS . TripleDES . decrypt (`; `createDecipheriv(` from "decipher").
_NEEDLES: Final = ("decipher", "decrypt", "aes.new")
_CALL_LEAD: Final = 40
_CALL_TAIL: Final = 40
DECRYPT: Final = re.compile(
    r"\bcreateDecipher(?:iv)?\s*\("
    r"|\bsubtle\s*\.\s*decrypt\s*\("
    r"|\bCryptoJS\s*\.\s*(?:AES|DES|TripleDES|Rabbit|RC4|RC4Drop)\s*\.\s*decrypt\s*\("
    r"|\bAES\s*\.\s*new\s*\("
    r"|\.\s*decryptor\s*\(\s*\)"
)
_HEX_KEY: Final = r"[\"'`](?:[0-9a-fA-F]{64}|[0-9a-fA-F]{48}|[0-9a-fA-F]{32})[\"'`]"
_B64_KEY: Final = r"[\"'`](?:[A-Za-z0-9+/]{43}=|[A-Za-z0-9+/]{22}==)[\"'`]"
# A string literal given as the key: the second argument of `createDecipheriv` (through
# `Buffer.from(...)`) or of a CryptoJS `decrypt`.
_LITERAL_KEY: Final = (
    r"\bcreateDecipher(?:iv)?\s*\(\s*[^,()\n]{1,60},\s*(?:Buffer\s*\.\s*from\s*\(\s*)?"
    r"[\"'`][^\"'`\n]{8,128}[\"'`]"
    r"|\bdecrypt\s*\(\s*[^,()\n]{1,80},\s*[\"'`][^\"'`\n]{6,128}[\"'`]"
)
KEY: Final = re.compile(f"{_HEX_KEY}|{_B64_KEY}|{_LITERAL_KEY}")
MAGIC: Final = re.compile(
    r"[\"'`]MZ[\"'`]"
    r"|\b0x4[dD]\b[^;\n]{0,40}\b0x5[aA]\b"
    r"|\[\s*0\s*\]\s*[!=]==?\s*77\b[^;\n]{0,40}\[\s*1\s*\]\s*[!=]==?\s*90\b"
    r"|\\x7[fF]ELF|\\u007[fF]ELF|\\177ELF"
    r"|\b0x7[fF]\s*,\s*0x45\s*,\s*0x4[cC]\s*,\s*0x46\b|\b0x464[cC]457[fF]\b"
    r"|\b(?:0x)?(?:feedfac[ef]|cefaedfe|cffaedfe)\b",
    re.IGNORECASE,
)
_WRITE: Final = re.compile(
    r"\b(?:writeFile(?:Sync)?|createWriteStream)\s*\(|\bopen\s*\([^)\n]{0,80}[\"']wb"
)
_PROGRAM_NAME: Final = re.compile(
    r"[\"'`][^\"'`\n]{0,120}\.(?:exe|dll|scr|com|msi)[\"'`]", re.IGNORECASE
)
_CHMOD: Final = re.compile(
    r"\bchmod(?:Sync)?\s*\(|\bchmod\s+(?:\+x|[0-7]?7[0-7]{2})\b|\bos\.chmod\s*\("
)
_RUN: Final = re.compile(
    r"\b(?:spawn|spawnSync|exec|execSync|execFile|execFileSync|fork)\s*\("
    r"|\bsubprocess\s*\.\s*(?:run|Popen|call|check_call|check_output)\s*\(|\bos\.(?:system|startfile)\s*\("
)


def _line_and_snippet(text: str, start: int, end: int) -> tuple[int, str]:
    line = text.count("\n", 0, start) + 1
    line_start = text.rfind("\n", 0, start) + 1
    line_end = text.find("\n", end)
    line_end = len(text) if line_end == -1 else line_end
    lo, hi = max(line_start, start - SNIPPET_RADIUS), min(line_end, end + SNIPPET_RADIUS)
    return line, text[lo:hi]


def _calls(text: str, lowered: str) -> list[re.Match[str]]:
    """The first `MAX_CALLS` decryption calls (`DECRYPT`), found from the `GATE` words of the
    lowered text: a regex with leading alternatives tries every position, ~50 ms a MiB."""
    starts: set[int] = set()
    for word in _NEEDLES:
        at = lowered.find(word)
        while at != -1 and len(starts) < 4 * MAX_CALLS:
            starts.add(at)
            at = lowered.find(word, at + 1)
    calls: dict[int, re.Match[str]] = {}
    for at in sorted(starts):
        found = DECRYPT.search(text, max(0, at - _CALL_LEAD), at + _CALL_TAIL)
        if found is not None:
            calls.setdefault(found.start(), found)
        if len(calls) >= MAX_CALLS:
            break
    return [calls[start] for start in sorted(calls)]


def decrypts_executable(
    text: str, lowered: str | None = None
) -> tuple[re.Match[str], str, str] | None:
    """The first decryption call of `text` with a constant key and an executable within
    `WINDOW` characters (module docstring): (the call, the key's text, what makes the output
    a program: its magic number, or "written and started")."""
    for call in _calls(text, text.lower() if lowered is None else lowered):
        low, high = max(0, call.start() - WINDOW), min(len(text), call.end() + WINDOW)
        key = KEY.search(text, low, high)
        if key is None:
            continue
        if magic := MAGIC.search(text, low, high):
            return call, key.group(0), f"tests or writes the magic number `{magic.group(0)}`"
        if (
            _WRITE.search(text, low, high)
            and (_PROGRAM_NAME.search(text, low, high) or _CHMOD.search(text, low, high))
            and _RUN.search(text, low, high)
        ):
            return call, key.group(0), "writes a program file and starts a process"
    return None


class DecryptExecutable:
    """A decryption with a key the file holds, whose output is treated as a program (module
    docstring). MEDIUM, weight 3, one finding per file."""

    id: ClassVar[str] = "static.decrypt-executable"
    version: ClassVar[int] = 1
    severity: ClassVar[Severity] = Severity.MEDIUM
    weight: ClassVar[float] = 3.0
    title: ClassVar[str] = "Decrypts an embedded program with a key it holds"

    def evaluate_text(self, text: str) -> Sequence[FileMatch]:
        lowered = text.lower()
        if not any(word in lowered for word in _NEEDLES):  # `GATE`, without a regex's scan
            return ()
        found = decrypts_executable(text, lowered)
        if found is None:
            return ()
        call, key, program = found
        line, snippet = _line_and_snippet(text, call.start(), call.end())
        shown = key if len(key) <= 24 else f"{key[:20]}..."
        return (
            FileMatch(
                rule_id=self.id,
                rule_version=self.version,
                severity=self.severity,
                weight=self.weight,
                title=self.title,
                explanation=(
                    f"This file decrypts data with a key written in it ({shown}) and, near the "
                    f"call, {program}: the plaintext is a program. A program shipped encrypted "
                    "under a key the package holds is hidden only from a reader that doesn't "
                    "run the code."
                ),
                line=line,
                snippet=snippet,
            ),
        )
