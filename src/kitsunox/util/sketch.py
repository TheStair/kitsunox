"""Code fingerprints for finding the same or nearly the same file in two packages (step 4 W23,
decision 0037): a pure function of a file's bytes. Nothing is run; the text is split into
tokens with one regular expression.

- `sha256`: the raw bytes.
- `ident`: the token stream with every identifier that is not a keyword replaced by `I`
  (comments and whitespace dropped; strings and numbers kept). A file whose variables were
  renamed, or that was minified again, keeps it.
- `mins`: a 64-value MinHash sketch over 5-token shingles of that stream, one-permutation
  style: each shingle's 64-bit hash goes to bin `h % 64`, and each bin keeps its smallest
  value. Two files' share of equal bins estimates their Jaccard similarity (`jaccard`).
- `bands`: 16 locality-sensitive keys, one per 4 consecutive bins. Two files with Jaccard 0.8
  share at least one band with probability 1 - (1 - 0.8^4)^16, over 99.9%; at 0.3, about 12%.
  A store looks files up by band and checks the candidates with `jaccard`.

The bins are positional, unlike a bottom-64 list (the 64 smallest values overall), whose
values shift position as soon as two sets differ, so bands cut from it rarely match.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final

# Files with fewer tokens carry too little to link two packages (generic stubs, re-exports).
MIN_TOKENS: Final = 30
# Larger files are only hashed whole: tokenising a multi-megabyte bundle costs more than the
# link is worth, and bundles are where shared vendored code lives.
MAX_TOKENIZE_BYTES: Final = 1024 * 1024
SHINGLE: Final = 5
BINS: Final = 64
BAND_ROWS: Final = 4
BANDS: Final = BINS // BAND_ROWS
EMPTY: Final = (1 << 64) - 1  # a bin no shingle hashed to
# Near-duplicates: the share of equal bins at or above this (measured on DataDog's role files,
# `notes/step4/analysis-4.md` §3-5, with a bottom-64 estimate).
JACCARD: Final = 0.8

KEYWORDS: Final = frozenset(
    (
        "break",
        "case",
        "catch",
        "class",
        "const",
        "continue",
        "debugger",
        "default",
        "delete",
        "do",
        "else",
        "export",
        "extends",
        "false",
        "finally",
        "for",
        "function",
        "if",
        "import",
        "in",
        "instanceof",
        "let",
        "new",
        "null",
        "return",
        "super",
        "switch",
        "this",
        "throw",
        "true",
        "try",
        "typeof",
        "var",
        "void",
        "while",
        "with",
        "yield",
        "async",
        "await",
        "of",
        "static",
        "get",
        "set",
        "undefined",
        "require",
        "module",
        "exports",
    )
)
# Comments, strings and templates are possessive and end at their close or, unclosed, at the
# end of the line (strings) or of the text (block comments, templates): a lazy `/\*.*?\*/`
# with no `*/` after it scanned to the end of the text from every `/*` (quadratic: a 1 MiB
# `/*a/*a...` took about 16 minutes; review fix). Closed ones tokenise as before.
_TOKEN: Final = re.compile(
    r"""(?P<c>//[^\n]*|/\*(?:[^*]|\*(?!/))*+(?:\*/|\Z))"""
    r"""|(?P<s>"(?:[^"\\\n]|\\.)*+(?:"|(?=\n)|\\?\Z)|'(?:[^'\\\n]|\\.)*+(?:'|(?=\n)|\\?\Z)"""
    r"""|`(?:[^`\\]|\\.)*+(?:`|\\?\Z))"""
    r"""|(?P<n>0[xX][0-9a-fA-F]+|\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)"""
    r"""|(?P<i>[A-Za-z_$][\w$]*)"""
    r"""|(?P<p>[^\s\w])""",
    re.DOTALL,
)


@dataclass(frozen=True, slots=True)
class CodeSketch:
    """One file's fingerprints. `tokens` None and `mins` empty: too large to tokenise."""

    sha256: str
    tokens: int | None
    ident: str | None
    mins: tuple[int, ...]

    @property
    def linkable(self) -> bool:
        """Enough tokens to link on (an untokenised large file counts)."""
        return self.tokens is None or self.tokens >= MIN_TOKENS

    def bands(self) -> tuple[str, ...]:
        """The band keys (`NN:<hash>`), leaving out bands whose bins are all empty."""
        out = []
        for band in range(BANDS if self.mins else 0):
            rows = self.mins[band * BAND_ROWS : (band + 1) * BAND_ROWS]
            if all(v == EMPTY for v in rows):
                continue
            digest = hashlib.sha256(b"".join(v.to_bytes(8, "big") for v in rows)).hexdigest()
            out.append(f"{band:02d}:{digest[:20]}")
        return tuple(out)

    def packed(self) -> bytes:
        """`mins` as bytes, for storage (`unpack`)."""
        return b"".join(v.to_bytes(8, "big") for v in self.mins)


def unpack(blob: bytes | None) -> tuple[int, ...]:
    """`CodeSketch.packed`'s inverse; empty for no sketch."""
    if not blob or len(blob) != BINS * 8:
        return ()
    return tuple(int.from_bytes(blob[i : i + 8], "big") for i in range(0, len(blob), 8))


def tokens(text: str) -> list[str]:
    """The identifier-normalised token stream: comments dropped, identifiers other than
    keywords as `I`, strings, numbers and punctuation as written."""
    out = []
    for match in _TOKEN.finditer(text):
        kind = match.lastgroup
        if kind == "c":
            continue
        value = match.group()
        out.append("I" if kind == "i" and value not in KEYWORDS else value)
    return out


def _hash64(text: str) -> int:
    return int.from_bytes(hashlib.blake2b(text.encode(), digest_size=8).digest(), "big")


def minhash(stream: Sequence[str]) -> tuple[int, ...]:
    """The one-permutation sketch of `stream`'s shingles; empty when it is shorter than one."""
    if len(stream) < SHINGLE:
        return ()
    mins = [EMPTY] * BINS
    # Each shingle once (a bin keeps its smallest value however often): in code, one in four.
    shingles = set(zip(*(stream[i:] for i in range(SHINGLE)), strict=False))
    for shingle in shingles:
        value = _hash64("\x00".join(shingle))
        slot = value % BINS
        if value < mins[slot]:
            mins[slot] = value
    return tuple(mins)


def sketch(content: bytes) -> CodeSketch:
    """`content`'s fingerprints (see the module docstring)."""
    raw = hashlib.sha256(content).hexdigest()
    if len(content) > MAX_TOKENIZE_BYTES:
        return CodeSketch(sha256=raw, tokens=None, ident=None, mins=())
    stream = tokens(content.decode("utf-8", "replace"))
    ident = hashlib.sha256("\x00".join(stream).encode()).hexdigest()
    return CodeSketch(sha256=raw, tokens=len(stream), ident=ident, mins=minhash(stream))


def jaccard(a: Sequence[int], b: Sequence[int]) -> float:
    """The share of bins equal in two sketches, over the bins either one filled (0.0 for an
    empty or mismatched pair)."""
    if not a or len(a) != len(b):
        return 0.0
    filled = [(x, y) for x, y in zip(a, b, strict=True) if x != EMPTY or y != EMPTY]
    if not filled:
        return 0.0
    return sum(x == y for x, y in filled) / len(filled)
