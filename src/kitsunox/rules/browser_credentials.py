"""Stage 2 file rule: a file that decrypts the browser's saved cookies or passwords.

Chromium-based browsers (Chrome, Edge, Brave, Opera, Vivaldi) encrypt the cookies, saved
passwords and card data in a profile's SQLite databases (`Cookies`, `Login Data`, `Web Data`)
with one master key, and protect that key with the operating system: on Windows the key is in
the `Local State` file (`os_crypt.encrypted_key`), protected by DPAPI; on macOS it is the
`Chrome Safe Storage` keychain item; on Linux the secret service's `Chrome Safe Storage` entry
or the fixed password `peanuts`, run through PBKDF2 with the salt `saltysalt`. Code that reads
those secrets has to name the whole chain: where the key is, the call that unprotects it, and
the store it opens or the cipher it decrypts the values with (AES-GCM behind a `v10` / `v11`
prefix, AES-128-CBC on macOS and Linux). Cookie stealers do exactly this
(`sysverify@2.0.10`'s `bin/chrome_cookies.ps1`, decision 0039).

`static.browser-credential-decrypt` fires when one file names all three parts (`KEY`,
`UNPROTECT`, `STORE`) together: a master key's mention with an unprotect and a store within
`NEAR` (16 KiB) characters of it (and, for `Local State`, its key field). Each part alone is
ordinary: `Local State` and `Login Data` are `static.sensitive-path` (LOW), DPAPI stores an
app's own secrets, AES-GCM is everywhere. Together, one decryptor keeps them in a few
kilobytes (sysverify's span 1 KB); spread over a file they are unrelated code (a bundle of a
JWE library's `encrypted_key` and `A256GCM`, a token cache's DPAPI, a launcher's `Local
State`; an app that names `local state` and `dpapi` in an error classifier and "sealed with
DPAPI / AES-256-GCM" in its UI strings 150 KB later). The parts only a decryptor names
(`STRONG_KEY`, `STRONG_UNPROTECT`, `STRONG_STORE`: `Local State` with `os_crypt`, a
browser's `Safe Storage` item (`Chrome Safe Storage`), `peanuts`; an unprotect call,
`find-generic-password`, `saltysalt`; a `Network\\Cookies` path or a credential column)
count at any distance (`found_strong`), so
filler between the parts doesn't hide a decryptor (review of the rule, 2026-12-26: 17 KB of
comments did). In any language: the rule reads text, so
a PowerShell, Python, shell, batch, C#, Go or JavaScript file, or a text file of another kind
Stage 2 reads, counts.

Cheap evasions it reads through: case (Windows paths and PowerShell ignore it, so every
pattern does), escaped or doubled separators (`Network\\\\Cookies`, `Network/Cookies`),
and, in a file of at most `SPREAD_BYTES` (256 KiB) whose text as written lacks a part,
adjacent string literals of either quote joined with `+` or nothing (`"Local " + 'State'`,
`"Crypt" "UnprotectData"`: `joined`) and base64 string literals and XOR string tables
(`rules.signatures.decoded_strings`, Stage 2's decoder, also read by
`static.known-signature`). There the parts count anywhere in the file (a decoded string has no
place in it), and only when the text as written names the master key, its key field
(`encrypted_key` / `os_crypt`) or what unprotects it (`GATE`): a file that hides all of them
leaves a search nothing to start from (Stage 3's `code.folded-indicator` and
`code.decoded-payload` read folded and decoded JavaScript strings). A file whose text names
all three, only apart, counts there only with the parts only a decryptor names; a larger file
that names one of them is read with its literals joined for them too.

MEDIUM, weight 3, one finding per file. Benign code that does the same (cookie-export
libraries, browser-automation session import, password-manager importers, forensic tools)
stays MEDIUM: it is rare, and a package that decrypts the user's browser secrets is what a
reviewer should see either way. Stage 2's own rules still lower it: LOW in documentation,
tests and examples, and LOW when the previous release's file already had the same chain
(`stages.static._demoted`), so a cookie library's routine release isn't reported again.
That LOW is in `core.scoring.GENERIC_LOW` (2026-12-27, decision 0039 addendum), as
`static.sensitive-path`'s, so it never lifts a LOW-only score into a report.

The evidence (v2) is a line of code: the unprotect call, else an unprotect, key or store
word, and a comment only when no code names a part (`_evidence`).
"""

from __future__ import annotations

import bisect
import re
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from typing import ClassVar, Final

from kitsunox.core.models import Severity
from kitsunox.core.rules import FileMatch
from kitsunox.rules.signatures import decoded_strings

# Joined and decoded strings are read only in a file of at most `SPREAD_BYTES`; the parts as
# written must be within `NEAR` characters of a master key's mention in any file.
SPREAD_BYTES: Final = 256 * 1024
NEAR: Final = 16 * 1024
# Positions of a part looked at in a large file (its first matches).
MAX_POSITIONS: Final = 2_000
SNIPPET_RADIUS: Final = 60
HIDDEN_NOTE: Final = (
    " Some of it is only in strings the file joins (`+`) or decodes (base64, XOR tables): the"
    " file as written hides it from a search."
)
_I: Final = re.IGNORECASE


@dataclass(frozen=True)
class Part:
    """One way to name a part of the chain: what the explanation calls it, and its pattern."""

    label: str
    pattern: re.Pattern[str]


def _p(label: str, pattern: str) -> Part:
    return Part(label, re.compile(pattern, _I))


# Where the master key is. Windows: the `Local State` file, which needs its key field too
# (`WINDOWS_KEY_FIELD`); macOS and Linux: the keychain / secret service item, or Linux's fixed
# password as a literal.
LOCAL_STATE: Final = _p("the `Local State` file's `os_crypt.encrypted_key`", r"Local[ _]State")
WINDOWS_KEY_FIELD: Final = re.compile(r"encrypted_key|os_crypt", _I)
KEY: Final = (
    LOCAL_STATE,
    _p("the browser's `Safe Storage` keychain or secret-service entry", r"Safe[ _]Storage"),
    _p("Linux's fixed key `peanuts`", r"""(?<![\w])b?["'`]peanuts["'`]"""),
)
# What unprotects it.
UNPROTECT: Final = (
    _p(
        "Windows DPAPI",
        r"ProtectedData\s*(?:\]\s*)?(?:::|\.)\s*Unprotect|CryptUnprotectData|win32crypt"
        r"|(?<![a-z])dpapi(?![a-z])",
    ),
    _p(
        "the macOS keychain (`find-generic-password`)",
        r"find-generic-password|FindGenericPassword",
    ),
    _p(
        "the Linux secret service",
        r"(?<![a-z])(?:libsecret|secretstorage|secret-tool|kwallet)(?![a-z])"
        r"|org\.freedesktop\.secrets",
    ),
    _p("Chromium's key derivation (salt `saltysalt`)", r"saltysalt"),
)
# What it opens, or how it decrypts what it read.
STORE: Final = (
    _p(
        "the `Cookies` database",
        r"""(?:[\\/"'`]|Network\W{1,4})Cookies(?![\w.-])|encrypted_value""",
    ),
    _p("`Login Data` (saved passwords)", r"Login[ _]Data|password_value"),
    _p("`Web Data` (autofill and cards)", r"Web[ _]Data|card_number_encrypted"),
    _p(
        "AES-GCM value decryption",
        r"aes[-_ ]?256[-_ ]?gcm|AesGcm|MODE_GCM|NewGCM|GCMBlockCipher|AES/GCM",
    ),
    _p(
        "the `v10` / `v11` value prefix",
        r"""(?<![\w])b?["'`]v1[01]["'`]|0x76\b[^\n]{0,80}?0x31\b[^\n]{0,80}?0x3[01]\b""",
    ),
    _p("AES-128-CBC value decryption", r"aes[-_ ]?128[-_ ]?cbc|AES\.MODE_CBC"),
)
# The calls the evidence shows first, when the file makes one (not a comment's "DPAPI").
CALL: Final = _p(
    "call",
    r"ProtectedData\s*(?:\]\s*)?(?:::|\.)\s*Unprotect|CryptUnprotectData|find-generic-password"
    r"|FindGenericPassword",
)
# A comment, for the evidence (v2): a line that starts as one (`//`, `/*`, `*`, `#`, `<#`,
# `--`, `;`, `REM`, `::`), a `//` after code (not a URL's), or inside a `/* */` or `<# #>`
# block that opens its line at most `COMMENT_LOOKBACK` characters before (a glob's `"**/*"`
# opens nothing). Only where the evidence points depends on it, never whether the rule fires
# (live: `getalfred`'s and `marketing-cli`'s comments naming `find-generic-password` and
# `saltysalt` were shown before their calls).
_COMMENT_LINE: Final = re.compile(r"\s*(?://|/\*|\*|#|<#|--|;|::|rem\s)", _I)
_TRAILING_COMMENT: Final = re.compile(r"""(?<![:"'`\\])//""")
COMMENT_LOOKBACK: Final = 4096
# What every file the rule reads further names, lower case, searched in the lower-cased text
# (an IGNORECASE alternation is ten times slower on a 13 MB bundle, one that doesn't ignore
# case three times; decision 0055):
# a master key, its key field or what unprotects it, as written. `KEY_GATE`: a master key.
KEY_GATE: Final = re.compile(r"local[ _]state|safe[ _]storage|peanuts")
GATE_WORDS: Final = (
    "local state", "local_state", "safe storage", "safe_storage", "peanuts", "encrypted_key",
    "os_crypt", "protecteddata", "cryptunprotectdata", "dpapi", "win32crypt", "genericpassword",
    "generic-password", "libsecret", "secretstorage", "secret-tool", "kwallet",
    "freedesktop.secrets", "saltysalt",
)  # fmt: skip
# Adjacent string literals, joined by `+` or nothing: `"Local " + 'State'`. Each `\s*` is
# followed by a token it can't match, so a run of spaces is read once (review of the rule: two
# `\s*` around an optional `+` took minutes on 200,000 spaces).
_JOINT: Final = re.compile(r"""["']\s*(?:\+\s*)?["']""")
# The parts only a decryptor names, searched at any distance in the lower-cased text (`STRONG`):
# `Local State` with `os_crypt`, a browser's `Safe Storage` item or `peanuts`; an unprotect call
# (not the word "dpapi"); a Chromium store's path or column (not a cipher's name).
STRONG_KEY: Final = (
    (LOCAL_STATE.label, re.compile(r"local[ _]state")),
    # a browser's item, not an Electron app's own ("Antigravity Safe Storage", live 2026-12-26)
    (
        KEY[1].label,
        re.compile(r"(?:chrome|chromium|edge|brave|opera|vivaldi|arc|yandex)[ _]safe[ _]storage"),
    ),
    (KEY[2].label, re.compile(r"""peanuts(?<=["'`]peanuts)["'`]""")),  # literal first: fast
)
STRONG_UNPROTECT: Final = (
    (
        UNPROTECT[0].label,
        re.compile(r"protecteddata\s*(?:\]\s*)?(?:::|\.)\s*unprotect|cryptunprotectdata"),
    ),
    (UNPROTECT[1].label, re.compile(r"find-?generic-?password")),
    (UNPROTECT[3].label, re.compile(r"saltysalt")),
)
STRONG_STORE: Final = (
    (STORE[0].label, re.compile(r"network\W{1,4}cookies(?![\w.-])|encrypted_value")),
    (STORE[1].label, re.compile(r"login[ _]data|password_value")),
    (STORE[2].label, re.compile(r"card_number_encrypted")),
)
# `Local State`'s field at any distance: Chromium's own `os_crypt` (prose says "local state",
# JWE says `encrypted_key`).
_LOWER_FIELD: Final = re.compile(r"os_crypt")


@dataclass(frozen=True)
class Found:
    """The parts a text names: the labels of each, where the evidence is in the text as written
    (None: only in its joined or decoded strings), and whether a part is hidden."""

    keys: frozenset[str]
    unprotects: frozenset[str]
    stores: frozenset[str]
    at: tuple[int, int] | None
    hidden: bool = False  # a part only in the joined or decoded strings

    @property
    def complete(self) -> bool:
        return bool(self.keys and self.unprotects and self.stores)


NOTHING: Final = Found(frozenset(), frozenset(), frozenset(), None)


def joined(text: str) -> str:
    """`text` with adjacent string literals joined (`"Local " + "State"` -> `"Local State"`)."""
    return _JOINT.sub("", text)


def _labels(parts: Sequence[Part], text: str) -> set[str]:
    return {part.label for part in parts if part.pattern.search(text)}


def _key_labels(text: str) -> set[str]:
    """`KEY`'s labels in `text`; `Local State` counts with its key field."""
    labels = _labels(KEY[1:], text)
    if LOCAL_STATE.pattern.search(text) and WINDOWS_KEY_FIELD.search(text):
        labels.add(LOCAL_STATE.label)
    return labels


def _first(parts: Sequence[Part], text: str) -> tuple[int, int] | None:
    found = [m for part in parts if (m := part.pattern.search(text))]
    if not found:
        return None
    first = min(found, key=lambda m: m.start())
    return first.start(), first.end()


def found_hidden(text: str) -> Found:
    """The parts a file of at most `SPREAD_BYTES` names anywhere, counting its joined and
    decoded strings (module docstring), when the text as written lacks a part but names the
    key, its field or what unprotects it. A file whose text names all three, only not
    together (`found_near`), gives nothing: its parts are not one decryptor."""
    keys, unprotects, stores = _key_labels(text), _labels(UNPROTECT, text), _labels(STORE, text)
    named = bool(keys and unprotects and stores)
    if not (named or keys or unprotects or WINDOWS_KEY_FIELD.search(text)):
        return NOTHING
    # The text joined (the text itself when nothing is), then its decoded strings: one text,
    # so `Local State` decoded counts with an `encrypted_key` written plainly.
    whole = joined(text) if _JOINT.search(text) else text
    whole += "\n" + "\n".join(decoded_strings(text))
    if named:  # spread out as written: only the parts only a decryptor names count
        return found_strong(text, whole.lower(), hidden=True)
    return Found(
        frozenset(_key_labels(whole)),
        frozenset(_labels(UNPROTECT, whole)),
        frozenset(_labels(STORE, whole)),
        _evidence_at(text),
        hidden=True,
    )


def _in_comment(text: str, at: int) -> bool:
    """Whether position `at` of `text` is in a comment (`_COMMENT_LINE`)."""
    lo = max(0, at - COMMENT_LOOKBACK)
    start = text.rfind("\n", lo, at) + 1
    prefix = text[max(start, lo) : at]
    if (start >= lo and _COMMENT_LINE.match(prefix)) or _TRAILING_COMMENT.search(prefix):
        return True
    for opener, closer in (("/*", "*/"), ("<#", "#>")):
        opened = text.rfind(opener, lo, at)
        if (
            opened != -1
            and not text[text.rfind("\n", lo, opened) + 1 : opened].strip()  # opens its line
            and text.find(closer, opened + len(opener), at) == -1
        ):
            return True
    return False


# Where the evidence is looked for, in order: code naming the call, an unprotect, a key, a
# store; then a comment naming the call or an unprotect.
_EVIDENCE_TIERS: Final = (
    ((CALL,), True),
    (UNPROTECT, True),
    (KEY, True),
    (STORE, True),
    ((CALL,), False),
    (UNPROTECT, False),
)


def _evidence(text: str, at: int | None = None, lo: int = 0, hi: int | None = None) -> int | None:
    """The evidence's position in `text[lo:hi]` (`_EVIDENCE_TIERS`): in the first tier with a
    match, the match nearest `at`, or the first one when `at` is None. Each part's first
    `MAX_POSITIONS` matches are looked at."""
    end = len(text) if hi is None else hi
    for parts, code_only in _EVIDENCE_TIERS:
        found = [
            m.start()
            for part in parts
            for m in _limited(part.pattern.finditer(text, lo, end))
            if not (code_only and _in_comment(text, m.start()))
        ]
        if found:
            return min(found) if at is None else min(found, key=lambda p: (abs(p - at), p))
    return None


def _evidence_at(text: str) -> tuple[int, int] | None:
    """Where the evidence is when the parts are not read around one mention: the first
    unprotect call in code, else the first unprotect, key or store word in code, else a
    comment's call or unprotect word (`_evidence`), else the first key or store word."""
    found = _evidence(text)
    if found is not None:
        return found, found + 1
    return _first(KEY, text) or _first(STORE, text)


def _strong(parts: Sequence[tuple[str, re.Pattern[str]]], lowered: str) -> frozenset[str]:
    return frozenset(label for label, pattern in parts if pattern.search(lowered))


def found_strong(text: str, lowered: str, *, hidden: bool = False) -> Found:
    """The parts only a decryptor names (`STRONG_KEY`, `STRONG_UNPROTECT`, `STRONG_STORE`) at
    any distance in `lowered` (the text lower-cased, or its joined and decoded strings): a
    decryptor padded with filler keeps them, and an ordinary file doesn't name all three.
    `Local State` counts with `os_crypt`. Else `NOTHING`."""
    unprotects = _strong(STRONG_UNPROTECT, lowered)  # the rarest first
    stores = _strong(STRONG_STORE, lowered) if unprotects else frozenset()
    keys = _strong(STRONG_KEY, lowered) if stores else frozenset()
    if LOCAL_STATE.label in keys and not _LOWER_FIELD.search(lowered):
        keys -= {LOCAL_STATE.label}
    if not keys:
        return NOTHING
    return Found(keys, unprotects, stores, _evidence_at(text), hidden=hidden)


def names_strong(lowered: str) -> bool:
    """Whether `lowered` names one part only a decryptor names (a cheap test before joining a
    large file's literals)."""
    return any(p.search(lowered) for _, p in (*STRONG_UNPROTECT, *STRONG_STORE, *STRONG_KEY))


def _positions(parts: Sequence[Part], text: str) -> dict[str, list[int]]:
    """Each part's first `MAX_POSITIONS` match starts in `text`, by label."""
    out: dict[str, list[int]] = {}
    for part in parts:
        starts = []
        for match in part.pattern.finditer(text):
            starts.append(match.start())
            if len(starts) >= MAX_POSITIONS:
                break
        if starts:
            out[part.label] = starts
    return out


def _near(positions: dict[str, list[int]], at: int) -> set[str]:
    """The labels with a position within `NEAR` of `at` (`positions` sorted)."""
    out = set()
    for label, starts in positions.items():
        i = bisect.bisect_left(starts, at - NEAR)
        if i < len(starts) and starts[i] <= at + NEAR:
            out.add(label)
    return out


def found_near(text: str) -> Found:
    """The parts the text as written names around one master key's mention (module
    docstring): the first mention with its key field (for `Local State`), an unprotect and a
    store within `NEAR`, else `NOTHING`."""
    keys = _positions(KEY, text)
    if not keys:
        return NOTHING
    unprotects = _positions(UNPROTECT, text)
    stores = _positions(STORE, text)
    if not unprotects or not stores:
        return NOTHING
    field = [m.start() for m in _limited(WINDOWS_KEY_FIELD.finditer(text))]
    for label, starts in keys.items():
        for at in starts:
            if label == LOCAL_STATE.label and not _near({"": field}, at):
                continue
            near_u, near_s = _near(unprotects, at), _near(stores, at)
            if near_u and near_s:
                here = Found(frozenset({label}), frozenset(near_u), frozenset(near_s), None)
                return _at_unprotect(here, text, unprotects, at)
    return NOTHING


def _limited(matches: Iterator[re.Match[str]]) -> Iterator[re.Match[str]]:
    for i, match in enumerate(matches):
        if i >= MAX_POSITIONS:
            return
        yield match


def _at_unprotect(found: Found, text: str, unprotects: dict[str, list[int]], at: int) -> Found:
    """`found` placed at the evidence: within `NEAR` of the key's mention `at`, the nearest
    code naming the unprotect call (`CALL`), else an unprotect, key or store word, else a
    comment's call or unprotect word (`_evidence`); else the nearest unprotect word."""
    lo, hi = max(0, at - NEAR), at + NEAR
    nearest = _evidence(text, at, lo, hi)
    if nearest is None:
        words = [p for starts in unprotects.values() for p in starts if lo <= p <= hi]
        nearest = min(words, key=lambda p: (abs(p - at), p))
    return Found(found.keys, found.unprotects, found.stores, (nearest, nearest + 1))


class BrowserCredentialDecrypt:
    """One file names Chromium's whole credential-decryption chain (module docstring): the
    master key, the OS call that unprotects it, and the credential store or its decryption.
    MEDIUM, weight 3, one finding per file."""

    id: ClassVar[str] = "static.browser-credential-decrypt"
    version: ClassVar[int] = 2
    severity: ClassVar[Severity] = Severity.MEDIUM
    weight: ClassVar[float] = 3.0
    title: ClassVar[str] = "Decrypts the browser's saved cookies or passwords"

    def evaluate_text(self, text: str) -> Sequence[FileMatch]:
        lowered = text.lower()
        if not any(word in lowered for word in GATE_WORDS):
            return ()
        found = found_near(text) if KEY_GATE.search(lowered) else NOTHING
        if not found.complete:
            found = found_strong(text, lowered)
        if not found.complete and len(text) <= SPREAD_BYTES:
            found = found_hidden(text)
        elif not found.complete and names_strong(lowered) and _JOINT.search(lowered):
            found = found_strong(text, joined(lowered), hidden=True)
        if not found.complete:
            return ()
        if found.at is None:
            line, snippet = 1, "(in strings the file joins or decodes)"
        else:
            line, snippet = _line_and_snippet(text, *found.at)
        hidden = HIDDEN_NOTE if found.hidden else ""
        return (
            FileMatch(
                rule_id=self.id,
                rule_version=self.version,
                severity=self.severity,
                weight=self.weight,
                title=self.title,
                explanation=(
                    "This file decrypts the browser's saved cookies or passwords. It names "
                    "Chromium's whole decryption chain: the master key ("
                    + _listed(found.keys)
                    + "), what unprotects it ("
                    + _listed(found.unprotects)
                    + ") and the credential store or its cipher ("
                    + _listed(found.stores)
                    + ")."
                    + hidden
                ),
                line=line,
                snippet=snippet,
            ),
        )


def _listed(labels: frozenset[str]) -> str:
    return ", ".join(sorted(labels))


def _line_and_snippet(text: str, start: int, end: int) -> tuple[int, str]:
    line = text.count("\n", 0, start) + 1
    line_start = text.rfind("\n", 0, start) + 1
    line_end = text.find("\n", end)
    line_end = len(text) if line_end == -1 else line_end
    lo, hi = max(line_start, start - SNIPPET_RADIUS), min(line_end, end + SNIPPET_RADIUS)
    return line, text[lo:hi]
