"""Steps for the tests of `util.guarded` (`tests/util/test_guarded.py`), importable in the
process they run in (as `stage3_workers.py`) and quick to import: a step that is still being
imported reports no progress."""

from __future__ import annotations

import os
import signal
import time
from collections.abc import Iterable
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass
from multiprocessing import get_context
from pathlib import Path

from kitsunox.util.archive import ArchiveLimitError
from kitsunox.util.disk import DiskSpaceError
from kitsunox.util.guarded import Progress, limit_malloc, resident_bytes, run_guarded
from kitsunox.util.http import TransientFetchError


@dataclass(frozen=True)
class Step:
    """A step for `run_guarded`. `does`: what happens after it has reported progress `reports`
    times, `every` seconds apart. It writes its process group's ids to `pids` first (its own,
    and a worker's of a pool like Stage 4's)."""

    does: str
    pids: Path
    reports: int = 0
    every: float = 0.0

    def __call__(self, progress: Progress) -> None:
        with ProcessPoolExecutor(1, mp_context=get_context("forkserver")) as pool:
            worker = pool.submit(os.getpid).result()
            write_ids(self.pids, os.getpid(), worker)
            for _ in range(self.reports):
                time.sleep(self.every)
                progress()
            match self.does:
                case "finish":
                    return
                case "hang":
                    pool.submit(time.sleep, 600).result()
                case "die":
                    os.kill(os.getpid(), signal.SIGKILL)
                case "disk":
                    raise DiskSpaceError("disk full")
                case "fetch":
                    raise TransientFetchError("network down")
                case "odd":
                    raise ArchiveLimitError("too big", "files")


def freed(limited: bool, progress: Progress) -> int:
    """How much more memory this process keeps after 100 MB in blocks of 100 KB, all freed
    but for the last."""
    if limited and not limit_malloc():
        raise RuntimeError("the settings were refused")
    before = resident_bytes() or 0
    blocks = [b"x" * 100_000 for _ in range(1000)]
    del blocks[:-1]
    return (resident_bytes() or 0) - before


def write_ids(path: Path, *ids: int) -> None:
    path.with_suffix(".new").write_text(" ".join(map(str, ids)))
    path.with_suffix(".new").rename(path)


def running(pid: int) -> bool:
    """Whether the process still runs (a zombie nobody has reaped yet doesn't)."""
    try:
        return Path(f"/proc/{pid}/stat").read_text().rpartition(")")[2].split()[0] != "Z"
    except FileNotFoundError, ProcessLookupError:
        return False


def gone(ids: Iterable[int], within: float = 10.0) -> bool:
    deadline = time.monotonic() + within
    left = list(ids)
    while left and time.monotonic() < deadline:
        left = [pid for pid in left if running(pid)]
        time.sleep(0.02)
    return not left


def guard(step: Step, limit: float) -> None:
    """A parent for `run_guarded` that a test can kill."""
    run_guarded(step, limit=limit, what="test step")
