"""One index of a file's words, shared by every name lookup that reads the file.

Several readers of a file look up where a name is written: `at_load._Mentions` (where a
function's name is handed on), `taint._Shared` (bindings, references, header uses) and others.
Each used to search the whole file's text once per name (`at_load`: one regex per function
name, 662 names x 23 ms on a 2.6 MB bundle) or build its own index. `word_index` finds every
word (`WORD`: a run of ASCII letters, digits, `_` and `$`) of a text once, as the offsets where
it starts, in order; within `lang.memo.file_scope` (one `analyse_source` call) the index of a
text is built once and shared by every reader of that text.

Offsets are held in `array("q")`, 8 bytes each rather than a Python int and a list slot
(about 40); a word written once holds its one offset as an int (2026-12-25 review: an array
per word cost 216 MB more than `745c67f` on a crafted 16 MB file of 3.2 million distinct
names; an int is a third of an array, and the index is built in half the time).
"""

from __future__ import annotations

import re
from array import array
from collections.abc import Iterator, Sequence
from typing import Final

import tree_sitter as ts

from kitsunox.lang.memo import per_file

# A word, as `_Flow.references` bounds a name: ASCII only (a bytes pattern's `\w`).
WORD: Final = re.compile(rb"[\w$]+")

_NONE: Final[Sequence[int]] = ()


class WordIndex:
    """Where each word of a text starts: `get(word)` gives its offsets in increasing order
    (`()` for a word the text doesn't hold). A word written once keeps one int, any other an
    `array("q")`."""

    __slots__ = ("_starts",)

    def __init__(self, starts: dict[bytes, int | array[int]] | None = None) -> None:
        self._starts: dict[bytes, int | array[int]] = starts if starts is not None else {}

    def get(self, word: bytes, default: Sequence[int] = _NONE) -> Sequence[int]:
        found = self._starts.get(word)
        if found is None:
            return default
        return (found,) if isinstance(found, int) else found

    def items(self) -> Iterator[tuple[bytes, Sequence[int]]]:
        for word in self._starts:
            yield word, self.get(word)


def word_index(text: bytes, base: int = 0) -> WordIndex:
    """Where each word of `text` starts, as offsets plus `base`, in increasing order; one
    index per (text, base) within `lang.memo.file_scope`, a new one outside it."""
    return per_file(("words", base, text), None, lambda: _index(text, base))


def _index(text: bytes, base: int) -> WordIndex:
    starts: dict[bytes, int | array[int]] = {}
    get = starts.get
    for match in WORD.finditer(text):
        word = match.group()
        found = get(word)
        if found is None:
            starts[word] = base + match.start()
        elif isinstance(found, int):
            starts[word] = array("q", (found, base + match.start()))
        else:
            found.append(base + match.start())
    return WordIndex(starts)


def root_words(root: ts.Node) -> tuple[WordIndex, int]:
    """The word index of `root`'s text, as offsets of the file (the root's text starts after
    any leading white space), and the length of that text."""
    text = root.text or b""
    return word_index(text, root.start_byte), len(text)


def is_word(raw: bytes) -> bool:
    """Whether `raw` is one whole word (`WORD`), so that its mentions at word edges are the
    index's entries for it."""
    return WORD.fullmatch(raw) is not None
