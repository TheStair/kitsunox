"""What one file's readers share while the file is analysed (Stage 3 speed-up, 2026-12-25).

`analyse_source` runs a dozen readers over one tree, and several of them did the same work:
`at_load.commands` and `at_load.run_commands` each ran the runner query over the whole file,
`taint.remote_evals` and `taint.exfils` the source query, `lang.programs` and
`lang.payloads` the alias query (`lang.callee`), and each name lookup searched the file's
text (`lang.words`). A walk of the tree costs about the same whatever a query matches (80 ms
for a 2.6 MB bundle), so these repeats were most of the fix loop's slow-down.

Inside `file_scope` (one `analyse_source` call), `per_file` computes a value once per key and
hands the same value to every later reader; outside it, it computes the value each time, as
before. Only values a pure function of the key's inputs are shared, and readers never change
them, so the output is the same either way. Each entry keeps a reference to what its key
names by id (a tree's root node keeps its tree), so an id is never reused while the scope
lasts. The scope is a context variable: each Stage 3 worker thread has its own.
"""

from __future__ import annotations

from collections.abc import Callable, Hashable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from typing import cast

_SCOPE: ContextVar[dict[Hashable, tuple[object, object]] | None] = ContextVar(
    "kitsunox_file_scope", default=None
)


@contextmanager
def file_scope() -> Iterator[None]:
    """Share `per_file` values between the readers that run inside; dropped when it ends."""
    token = _SCOPE.set({})
    try:
        yield
    finally:
        _SCOPE.reset(token)


def in_scope() -> bool:
    """Whether a `file_scope` is active."""
    return _SCOPE.get() is not None


def share(key: Hashable, value: object) -> None:
    """Give the running `file_scope` a value made outside `per_file` (`shared`)."""
    if (scope := _SCOPE.get()) is not None:
        scope[key] = (None, value)


def shared(key: Hashable) -> object | None:
    """What `share` gave the running `file_scope` for `key`, or None."""
    scope = _SCOPE.get()
    known = scope.get(key) if scope is not None else None
    return known[1] if known is not None else None


def per_file[T](key: Hashable, pin: object, build: Callable[[], T]) -> T:
    """`build()`, computed once per `key` within `file_scope` (`pin`: what the key names by
    id, kept alive with the value), every time outside it. Callers must not change the
    value."""
    scope = _SCOPE.get()
    if scope is None:
        return build()
    if (known := scope.get(key)) is not None:
        return cast(T, known[1])
    value = build()
    scope[key] = (pin, value)
    return value
