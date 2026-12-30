"""File rules for the tests of Stage 2's rule workers (`tests/stages/test_rule_workers.py`). A
worker process unpickles its rules by module name, so they live here, on the tests' import path."""

from __future__ import annotations

import multiprocessing
import os
import signal
from collections.abc import Sequence

from kitsunox.core.rules import FileMatch
from kitsunox.util.disk import DiskSpaceError


class _Rule:
    version = 1

    def __init__(self, name: str) -> None:
        self.id = f"test.{name}"


def _in_worker() -> bool:
    return multiprocessing.parent_process() is not None


class Dies(_Rule):
    """Kills the worker that reads a file saying `die`; reads it in the stage's own process."""

    def evaluate_text(self, text: str) -> Sequence[FileMatch]:
        if "die" in text and _in_worker():
            os.kill(os.getpid(), signal.SIGKILL)
        return ()


class NoRoom(_Rule):
    """Raises what no rule's guard keeps."""

    def evaluate_text(self, text: str) -> Sequence[FileMatch]:
        if "full" in text:
            raise DiskSpaceError("no room")
        return ()


class Breaks(_Rule):
    def evaluate_text(self, text: str) -> Sequence[FileMatch]:
        if "break" in text:
            raise ValueError("a file no rule expected")
        return ()
