"""The first and last bytes of a file too large to read whole (step 4 W6, decision 0048).

Stage 2 reads a text file over 16 MiB in its first and last 2 MiB. Until decision 0048 it
needed the whole file to cut them from, so a text file over a partial read's 64 MiB limit was
not read at all; `ExcerptReader` cuts the same two from a stream, and `excerpt_of` from bytes
already held. Both give the same `Excerpt` for the same file.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Final

_RUN_BYTES: Final = frozenset(
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=_-"
)
_RUN: Final = re.compile(rb"[A-Za-z0-9+/=_\-]*+")


@dataclass(frozen=True)
class Excerpt:
    """A file's `first` and `last` bytes, how many line feeds come before the last ones
    (`lines_before`) and the whole file's `size`."""

    first: bytes
    last: bytes
    lines_before: int
    size: int


def run_end(content: bytes, at: int) -> int:
    """Where the last excerpt starts: `at`, or past the rest of a run of base64 characters
    that crosses it (fix loop F7, review of #6, R6-18). That rest continues a run from the
    unread middle, misaligned and without its `data:` head, so `static.encoded-blob` read an
    embedded WebAssembly or font as megabytes of unexplained binary data."""
    if at <= 0 or content[at - 1] not in _RUN_BYTES:
        return at
    found = _RUN.match(content, at)
    return found.end() if found else at


class ExcerptReader:
    """An `Excerpt` of a file read once in pieces: `limit` bytes of each end, the last ones
    never overlapping the first."""

    def __init__(self, limit: int) -> None:
        self.limit = limit
        self._first = bytearray()
        self._last = bytearray()  # the last `limit` bytes and the one before them
        self._lines = 0
        self._size = 0

    def feed(self, piece: bytes) -> None:
        if len(self._first) < self.limit:
            self._first += piece[: self.limit - len(self._first)]
        self._last += piece
        if len(self._last) > 2 * self.limit:  # cut only now and then: a piece may be small
            del self._last[: -self.limit - 1]
        self._lines += piece.count(b"\n")
        self._size += len(piece)

    def excerpt(self) -> Excerpt:
        held = bytes(self._last)
        keep = max(0, min(self.limit, self._size - self.limit))
        last = held[run_end(held, len(held) - keep) :]
        return Excerpt(
            first=bytes(self._first),
            last=last,
            lines_before=self._lines - last.count(b"\n"),
            size=self._size,
        )


def excerpt_of(content: bytes, limit: int) -> Excerpt:
    """The `Excerpt` of `content`, as `ExcerptReader` reads it."""
    keep = max(0, min(limit, len(content) - limit))
    start = run_end(content, len(content) - keep)
    return Excerpt(
        first=content[:limit],
        last=content[start:],
        lines_before=content.count(b"\n", 0, start),
        size=len(content),
    )
