"""A regular expression run only where the words it needs are (decision 0055).

An expression that ignores case, or whose alternatives start in different ways, is tried at
every character of a text: about 40 ms for each MB, for each rule. Looking for a few fixed words
takes 2 ms, and most files hold none. A rule's words are a necessary condition only: every match
of its expression holds one of them, or starts with one (`tests/rules/test_words.py`)."""

from __future__ import annotations

import re
from collections.abc import Iterator, Sequence
from typing import Final

# Outside ASCII, the letters an expression that ignores case takes for an ASCII letter and
# `str.lower` doesn't: long s, dotless i and capital I with a dot (the Kelvin sign's lower case is
# `k`).
_ODD_LETTERS: Final = (("\u017f", "s"), ("\u0131", "i"), ("\u0130", "i"))


def lowered(text: str) -> str:
    """`text` in lower case as an expression that ignores case reads it, character for
    character."""
    if not text.isascii():
        for odd, letter in _ODD_LETTERS:
            text = text.replace(odd, letter)
    return text.lower()


def finditer(
    pattern: re.Pattern[str], text: str, words: Sequence[str], *, leading: bool = False
) -> Iterator[re.Match[str]]:
    """`pattern.finditer(text)`, where every match holds one of `words` (in lower case; the text
    in any case), or with `leading` starts with one. No `words`: nothing is known of it."""
    if not words:
        yield from pattern.finditer(text)
        return
    low = lowered(text)
    held = [word for word in words if word in low]
    if not held:
        return
    if not leading:
        yield from pattern.finditer(text)
        return
    end = 0
    for start in sorted({at for word in held for at in _places(low, word)}):
        if start >= end and (match := pattern.match(text, start)):
            yield match
            end = match.end()


def _places(text: str, word: str) -> Iterator[int]:
    at = text.find(word)
    while at >= 0:
        yield at
        at = text.find(word, at + 1)
