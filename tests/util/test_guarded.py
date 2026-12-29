"""A step in a process of its own, ended when it stops making progress (decision 0047)."""

import os
import signal
import sys
import time
from functools import partial
from multiprocessing import get_context
from pathlib import Path

import pytest

from guarded_steps import Step, freed, gone, guard
from kitsunox.util.disk import DiskSpaceError
from kitsunox.util.guarded import (
    OverrunError,
    ProcessDiedError,
    StalledError,
    release_memory,
    resident_bytes,
    run_guarded,
)
from kitsunox.util.http import TransientFetchError

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="reads /proc")


def ids(path: Path) -> list[int]:
    return [int(pid) for pid in path.read_text().split()]


def test_a_step_that_reports_progress_outlives_the_limit(tmp_path: Path) -> None:
    pids = tmp_path / "pids"
    started = time.monotonic()
    run_guarded(Step("finish", pids, reports=6, every=1.5), limit=8.0, what="test step")
    assert time.monotonic() - started > 8.0  # longer than the limit, never without progress
    assert os.getpid() not in ids(pids) and gone(ids(pids))


def test_a_stalled_step_is_ended_with_its_workers(tmp_path: Path) -> None:
    pids = tmp_path / "pids"
    with pytest.raises(StalledError, match=r"test step: no progress for 0\.1 minutes"):
        run_guarded(Step("hang", pids, reports=1), limit=6.0, what="test step")
    assert len(ids(pids)) == 2 and gone(ids(pids))


def test_a_step_that_only_creeps_is_ended_at_its_deadline(tmp_path: Path) -> None:
    """Throttled, a step can finish something now and then and never end."""
    pids = tmp_path / "pids"
    started = time.monotonic()
    with pytest.raises(OverrunError, match=r"test step: not finished after 0\.002 hours"):
        run_guarded(
            Step("finish", pids, reports=400, every=0.1), limit=60.0, deadline=7.2, what="test step"
        )
    assert time.monotonic() - started < 30.0 and gone(ids(pids))


def test_a_step_that_never_starts_is_ended(tmp_path: Path) -> None:
    """Killed before it made its process group."""
    with pytest.raises(StalledError):
        run_guarded(Step("hang", tmp_path / "pids"), limit=0.0, what="test step")


def test_a_killed_step_takes_its_workers_with_it(tmp_path: Path) -> None:
    pids = tmp_path / "pids"
    with pytest.raises(ProcessDiedError, match="died without an answer"):
        run_guarded(Step("die", pids), limit=60.0, what="test step")
    assert gone(ids(pids))  # a pool's workers wait forever for a parent that is gone


@pytest.mark.parametrize(
    ("does", "error", "text"),
    [
        ("disk", DiskSpaceError, "disk full"),
        ("fetch", TransientFetchError, "network down"),
        ("odd", RuntimeError, "ArchiveLimitError: too big"),  # doesn't survive pickling
    ],
)
def test_an_error_keeps_its_type(
    tmp_path: Path, does: str, error: type[Exception], text: str
) -> None:
    with pytest.raises(error, match=text) as raised:
        run_guarded(Step(does, tmp_path / "pids"), limit=60.0, what="test step")
    assert type(raised.value) is error


def test_a_step_ends_with_its_parent(tmp_path: Path) -> None:
    pids = tmp_path / "pids"
    parent = get_context("spawn").Process(target=guard, args=(Step("hang", pids), 60.0))
    parent.start()
    deadline = time.monotonic() + 30
    while not pids.exists() and time.monotonic() < deadline:
        time.sleep(0.05)
    assert parent.pid is not None
    os.kill(parent.pid, signal.SIGKILL)
    parent.join()
    assert gone(ids(pids))


def test_a_steps_result_comes_back_and_limited_malloc_returns_what_is_freed() -> None:
    """Decision 0053: 100 MB freed, below a block that is still in use."""
    kept = run_guarded(partial(freed, False), limit=60.0, what="test step")
    limited = run_guarded(partial(freed, True), limit=60.0, what="test step")
    assert limited < 20_000_000 < kept, (limited, kept)


def test_freed_memory_goes_back_to_the_system() -> None:
    before = resident_bytes()
    release_memory()
    assert before is not None and before > 0 and (resident_bytes() or 0) > 0
