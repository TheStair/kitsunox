"""One long step in a process of its own, ended if it stops making progress (decision 0047).

Python can't stop a thread that is stuck, so a step that must not hang the tick runs in a child
process, which can be killed whatever it waits for: a network read, a lock, a broken process
pool, or memory the kernel never gives it. What it used goes back to the system when it ends.

The child reports progress over a pipe; the parent sleeps on that pipe. `limit` seconds without
a report ends the step with `StalledError`, and `deadline` seconds in all with `OverrunError`; a
child that dies without answering is `ProcessDiedError`. Any other error the step raises is raised
here with its type. The clock is monotonic and decides only whether the step is ended, never a
result."""

from __future__ import annotations

import ctypes
import gc
import math
import multiprocessing
import os
import pickle
import signal
import sys
import threading
import time
import traceback
from collections.abc import Callable
from dataclasses import dataclass
from multiprocessing.connection import Connection
from multiprocessing.context import SpawnProcess
from pathlib import Path
from typing import Any, Final

Progress = Callable[[], None]

# Progress is reported at most this often: a step may finish thousands of items a second.
REPORT_EVERY: Final = 1.0
# How long a step that has answered may take to exit before it is ended.
EXIT_GRACE: Final = 60.0


# glibc's `mallopt` parameters (malloc.h) and what `limit_malloc` sets them to.
M_MMAP_THRESHOLD: Final = -3
M_ARENA_MAX: Final = -8
MMAP_THRESHOLD: Final = 64 * 1024
ARENAS: Final = 2


class StepStoppedError(RuntimeError):
    """A guarded step ended without finishing or raising. Neither a `FetchError` nor a
    `DiskSpaceError`: no package's failure, and no full disk."""


class StalledError(StepStoppedError):
    """The step made no progress for its limit, and was ended."""


class OverrunError(StepStoppedError):
    """The step was still making progress at its deadline, and was ended."""


class ProcessDiedError(StepStoppedError):
    """The step's process, or a worker process it needs, died (a signal, or the OOM killer where
    systemd leaves the rest of the unit running: `OOMPolicy=continue`, `deploy.py`)."""


@dataclass(frozen=True)
class _Returned:
    """The child's last message: what the step returned."""

    value: Any


def run_guarded[T](
    step: Callable[[Progress], T], *, limit: float, what: str, deadline: float = math.inf
) -> T:
    """Run `step(progress)` in a new process and return what it returned. `step` must pickle (a
    module-level function or a dataclass of plain data), and so must its result: a small one,
    since what a step makes belongs in the files it writes. `limit`:
    the longest it may go without progress; `deadline`: the longest it may take. However this
    returns or raises, the step's process and the worker processes it started are gone."""
    context = multiprocessing.get_context("spawn")  # nothing of this process's memory
    reports, answer = context.Pipe(duplex=False)
    process = context.Process(target=_child, args=(answer, step), name=what)
    finished = False
    try:
        process.start()
        answer.close()  # the child's end only: its death is then the end of the pipe
        end = time.monotonic() + deadline
        while True:
            left = end - time.monotonic()
            if left <= 0 or not reports.poll(min(limit, left)):
                if left <= limit:
                    raise OverrunError(f"{what}: not finished after {deadline / 3600:.3g} hours")
                raise StalledError(f"{what}: no progress for {limit / 60:g} minutes, ended")
            try:
                message = reports.recv()
            except EOFError:
                raise ProcessDiedError(f"{what}: its process died without an answer") from None
            if message is None:
                continue
            finished = True
            if isinstance(message, _Returned):
                result: T = message.value
                return result
            raise message
    finally:
        reports.close()
        if process.pid is not None:
            _end(process, process.pid, EXIT_GRACE if finished else 0.0)


def _end(process: SpawnProcess, pid: int, grace: float) -> None:
    """Wait `grace` seconds for the process to exit, then kill it and what it started. The
    group is killed before the process is reaped, while its id can't belong to another."""
    if grace:
        process.join(grace)
        if process.exitcode is not None:
            return
    try:
        os.killpg(pid, signal.SIGKILL)
    except ProcessLookupError:  # it hadn't made its group yet
        process.kill()
    process.join()


def _child(answer: Connection, step: Callable[[Progress], object]) -> None:
    os.setpgid(0, 0)  # its workers join the group, so `_end` reaches them all
    threading.Thread(target=_follow_parent, daemon=True).start()
    lock = threading.Lock()
    last = -REPORT_EVERY

    def progress() -> None:
        nonlocal last
        with lock:
            now = time.monotonic()
            if now - last >= REPORT_EVERY:
                last = now
                answer.send(None)

    message: object
    try:
        message = _Returned(step(progress))
    except Exception as exc:
        traceback.print_exc()  # the parent only has the type and the text
        message = _picklable(exc)
    with lock:
        answer.send(message)


def _follow_parent() -> None:
    """End with the parent: a step that outlived its tick would write beside the next one."""
    parent = multiprocessing.parent_process()
    if parent is not None:
        parent.join()
        os.killpg(0, signal.SIGKILL)


def _picklable(exc: Exception) -> Exception:
    try:
        pickle.loads(pickle.dumps(exc))  # noqa: S301 - its own bytes
    except Exception:  # an exception whose arguments aren't its message
        return RuntimeError(f"{type(exc).__name__}: {str(exc)[:500]}")
    return exc


def release_memory() -> None:
    """Give the memory this process has freed back to the system. Python and the C library keep
    it for reuse, and in a cgroup it counts as used."""
    gc.collect()
    if sys.platform == "linux":
        trim = getattr(ctypes.CDLL(None), "malloc_trim", None)  # glibc only
        if trim is not None:
            trim(0)


def limit_malloc() -> bool:
    """Have the C library give large freed blocks (a tarball, a file's contents) back to the
    system at once, instead of keeping them for reuse in one arena per thread, where they
    fragment (decision 0053). For this process only, and best called before it starts threads.
    Whether both settings were accepted; False where there is no glibc."""
    mallopt = getattr(ctypes.CDLL(None), "mallopt", None) if sys.platform == "linux" else None
    if mallopt is None:
        return False
    return bool(mallopt(M_MMAP_THRESHOLD, MMAP_THRESHOLD)) & bool(mallopt(M_ARENA_MAX, ARENAS))


def resident_bytes() -> int | None:
    """This process's resident memory now, or None where `/proc` doesn't say."""
    try:
        pages = int(Path("/proc/self/statm").read_text().split()[1])
    except OSError, ValueError, IndexError:
        return None
    return pages * os.sysconf("SC_PAGE_SIZE")
