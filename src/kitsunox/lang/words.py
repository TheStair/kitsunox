"""One index of a file's words, shared by every name lookup that reads the file.

Several readers of a file look up where a name is written: `at_load._Mentions` (where a
function's name is handed on), `taint._Shared` (bindings, references, header uses) and others.
Each used to search the whole file's text once per name (`at_load`: one regex per function
name, 662 names x 23 ms on a 2.6 MB bundle) or build its own index. `word_index` finds every
word (`WORD`: a run of ASCII letters, digits, `_` and `$`) of a text once, as the offsets where
it starts, in order; within `lang.memo.file_scope` (one `analyse_source` call) the index of a
text is built once and shared by every reader of that text.

Offsets are held in `array("q")`, 8 bytes each rather than a Python int and a list slot
(about 40), so the index of a 16 MiB file stays small next to its tree.
"""

from __future__ import annotations

import re
from array import array
from typing import Final

import tree_sitter as ts

from kitsunox.lang.memo import per_file

# A word, as `_Flow.references` bounds a name: ASCII only (a bytes pattern's `\w`).
WORD: Final = re.compile(rb"[\w$]+")

WordIndex = dict[bytes, array[int]]


def word_index(text: bytes, base: int = 0) -> WordIndex:
    """Where each word of `text` starts, as offsets plus `base`, in increasing order; one
    index per (text, base) within `lang.memo.file_scope`, a new one outside it."""
    return per_file(("words", base, text), None, lambda: _index(text, base))


def _index(text: bytes, base: int) -> WordIndex:
    index: WordIndex = {}
    for match in WORD.finditer(text):
        word = match.group()
        starts = index.get(word)
        if starts is None:
            index[word] = starts = array("q")
        starts.append(base + match.start())
    return index


def root_words(root: ts.Node) -> tuple[WordIndex, int]:
    """The word index of `root`'s text, as offsets of the file (the root's text starts after
    any leading white space), and the length of that text."""
    text = root.text or b""
    return word_index(text, root.start_byte), len(text)


def is_word(raw: bytes) -> bool:
    """Whether `raw` is one whole word (`WORD`), so that its mentions at word edges are the
    index's entries for it."""
    return WORD.fullmatch(raw) is not None
