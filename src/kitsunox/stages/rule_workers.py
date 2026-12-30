"""Stage 2's file rules in worker processes (decision 0055).

A new file's rules are most of Stage 2's CPU time and hold the interpreter's lock, so its eight
threads ran them one at a time on one core. `RuleWorkers` runs them in processes of their own:
a thread of the stage hands a file's bytes to an idle worker and waits for its matches. Fetching,
unpacking, the cache, the package rules and gate 2 stay in the stage's process, so its request
snapshot, its retries and its order of work are those of before.

The rules are a pure function of the bytes. A file no worker can answer for (it raised, or the
worker died) is read in the stage's own process, as without workers: a worker's death costs time,
never a result. Each worker has a pipe of its own, whose other end closes when either side dies,
also in the middle of a message.
"""

from __future__ import annotations

import multiprocessing
import queue
from collections.abc import Sequence
from multiprocessing.connection import Connection
from multiprocessing.context import SpawnProcess
from typing import Final

from kitsunox.core.rules import FileMatch, FileRule
from kitsunox.stages.static import analyse
from kitsunox.util.guarded import limit_malloc

# A smaller file is read where it is: handing it over costs about 0.2 ms, its rules 0.65 ms/KB.
MIN_APART_BYTES: Final = 4 * 1024

Matches = tuple[FileMatch, ...]


class _Worker:
    def __init__(self, rules: tuple[FileRule, ...]) -> None:
        context = multiprocessing.get_context("spawn")  # the stage has threads running
        self.pipe, theirs = context.Pipe()
        self.process: SpawnProcess = context.Process(
            target=_work, args=(theirs, rules), daemon=True, name="Stage 2 rules"
        )
        self.process.start()
        theirs.close()  # its death is then the end of the pipe

    def ask(self, content: bytes) -> Matches | None:
        """The matches of `content`; None if a rule raised what `analyse` lets through."""
        self.pipe.send_bytes(content)
        answer: Matches | None = self.pipe.recv()
        return answer

    def end(self) -> None:
        self.pipe.close()
        self.process.kill()  # it holds nothing: it may be in the middle of a file
        self.process.join()


class RuleWorkers:
    """`static.analyse(content, rules, source=True)` in `processes` worker processes.
    Thread-safe; `close` ends them."""

    def __init__(self, processes: int, rules: Sequence[FileRule]) -> None:
        if processes < 1:
            raise ValueError("processes must be at least 1")
        self.rules = tuple(rules)
        # The workers not busy; None in the place of one that died: whoever takes it reads the
        # file itself, so no thread waits for a worker that will never come back.
        self._idle: queue.SimpleQueue[_Worker | None] = queue.SimpleQueue()
        self.workers = [_Worker(self.rules) for _ in range(processes)]
        for worker in self.workers:
            self._idle.put(worker)

    def analyse(self, content: bytes) -> Matches:
        if len(content) >= MIN_APART_BYTES:
            worker = self._idle.get()
            try:
                if worker is not None and (answer := worker.ask(content)) is not None:
                    return answer
            except EOFError, OSError:  # it died
                if worker is not None:
                    worker.end()
                worker = None
            finally:
                self._idle.put(worker)
        return analyse(content, self.rules, source=True)

    def close(self) -> None:
        for worker in self.workers:
            worker.end()


def _work(pipe: Connection, rules: tuple[FileRule, ...]) -> None:
    limit_malloc()
    while True:
        try:
            content = pipe.recv_bytes()
        except EOFError, OSError:  # the stage ended
            return
        answer: Matches | None
        try:
            answer = analyse(content, rules, source=True)
        except Exception:  # raised again where the stage can handle it
            answer = None
        try:
            pipe.send(answer)
        except OSError:
            return
