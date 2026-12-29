"""Helpers for the tests of Stage 4's memory bounds and its guarded process (decision 0047).
They cross process boundaries, so they live here, on the tests' import path, and not in a test
module (as `stage3_workers.py`)."""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import Any, ClassVar

import httpx

from conftest import Router
from kitsunox.stages.review import CorrelateStep
from kitsunox.util.guarded import Progress, run_guarded


class Marked(bytes):
    """Bytes that count how many of them are still alive in this process, by label (`bytes`
    can't be weakly referenced)."""

    alive: ClassVar[dict[str, int]] = {}
    label: str
    counted: dict[str, int]  # `alive` when it was made: a test's own dict

    def __new__(cls, value: bytes, label: str) -> Marked:
        self = super().__new__(cls, value)
        self.label, self.counted = label, cls.alive
        cls.alive[label] = cls.alive.get(label, 0) + 1
        return self

    def __del__(self) -> None:
        self.counted[self.label] -= 1

    def __reduce__(self) -> tuple[type[Marked], tuple[bytes, str]]:
        return Marked, (bytes(self), self.label)


@dataclass(frozen=True)
class Served:
    """In `stages.review.CorrelateStep`'s place: Stage 4 as it is, its default client answered
    from a mock server's `routes` (its process can't reach the test's server). `stalls`: the
    run whose Stage 4 writes part of its output and then stops."""

    routes: dict[str, tuple[int, bytes]]
    stalls: str | None = None

    def __call__(self, root: Path, run_id: str, *args: Any) -> Callable[[Progress], None]:
        if run_id == self.stalls:
            return partial(stall, root / "runs" / run_id / "correlate.jsonl.tmp")
        return partial(served, self.routes, (root, run_id, *args))


def served(routes: dict[str, tuple[int, bytes]], args: tuple[Any, ...], progress: Progress) -> None:
    client = Router(routes=routes).client()
    httpx.Client = lambda **_: client  # type: ignore[misc,assignment]  # in this process only
    CorrelateStep(*args)(progress)


@dataclass(frozen=True)
class Mocked:
    """A guarded step whose default client is answered from a mock server's `routes`."""

    routes: dict[str, tuple[int, bytes]]
    step: Callable[[Progress], Any]

    def __call__(self, progress: Progress) -> Any:
        client = Router(routes=self.routes).client()
        httpx.Client = lambda **_: client  # type: ignore[misc,assignment]  # its own process
        return self.step(progress)


def mocked_guard(routes: dict[str, tuple[int, bytes]]) -> Callable[..., Any]:
    """In `run_guarded`'s place in a module: its steps run with `Mocked` clients."""

    def guard(step: Callable[[Progress], Any], **options: Any) -> Any:
        return run_guarded(Mocked(routes, step), **options)

    return guard


def stall(output: Path, progress: Progress) -> None:
    output.write_bytes(b"{")
    progress()
    time.sleep(600)


@dataclass(frozen=True)
class RaisesStep:
    """In `stages.review.CorrelateStep`'s place: Stage 4 raises `error`."""

    error: Exception

    def __call__(self, *_: Any) -> Callable[[Progress], None]:
        return partial(fail, self.error)


def fail(error: Exception, progress: Progress) -> None:
    raise error
