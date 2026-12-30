"""What was worked out about a file's bytes, kept for the next time the same bytes are read.

One batch reads the same file many times: a base and each version after it ship files that
didn't change, and one version's install code, load code and link keys each ask what its entry
file loads. `ContentMemo` keeps the last results by the content's SHA-256 (never the content
itself), so only small results of a pure function belong in it: `small_texts` measures those made
of strings, since a crafted file's one string can be as long as the file. It lives in memory
only: a result never outlasts the code that computed it, so there is no version to bump.
"""

from __future__ import annotations

import hashlib
import sys
import threading
from collections import OrderedDict
from collections.abc import Callable, Iterable
from typing import Final

DEFAULT_ENTRIES: Final = 2048
# Of one result's strings, as Python holds them: 64 MB for a full memo at most.
MAX_KEPT_BYTES: Final = 32 * 1024


def small_texts(texts: Iterable[str]) -> bool:
    """Whether a result made of `texts` is small enough to keep (`MAX_KEPT_BYTES`)."""
    total = 0
    for text in texts:
        total += sys.getsizeof(text)
        if total > MAX_KEPT_BYTES:
            return False
    return True


class ContentMemo[T]:
    """The last `entries` results by (content hash, `kind`). Thread-safe; the work a miss does
    happens outside the lock. `keep`: whether a result is small enough to be kept."""

    def __init__(
        self, entries: int = DEFAULT_ENTRIES, keep: Callable[[T], bool] | None = None
    ) -> None:
        self._entries = entries
        self._keep = keep
        self._lock = threading.Lock()
        self._known: OrderedDict[tuple[bytes, str], T] = OrderedDict()

    def get(self, content: bytes, build: Callable[[], T], kind: str = "") -> T:
        """`build()`, or what it gave for these bytes and `kind` before."""
        key = (hashlib.sha256(content).digest(), kind)
        with self._lock:
            if key in self._known:
                self._known.move_to_end(key)
                return self._known[key]
        value = build()
        if self._keep is None or self._keep(value):
            with self._lock:
                self._known[key] = value
                while len(self._known) > self._entries:
                    self._known.popitem(last=False)
        return value
