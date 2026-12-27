"""Worker setups for the tests of Stage 3 in worker processes (decision 0041;
`tests/stages/test_ast_processes.py`). A worker process unpickles its setup by module name, so
the setups live here, on the tests' import path (`pythonpath = ["tests"]`), and not in a test
module (`--import-mode=importlib` gives those no importable name)."""

from __future__ import annotations

import os
import select
import signal
import threading
import time
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from functools import partial
from multiprocessing.connection import Connection
from typing import Any

from kitsunox.core.models import Finding, PackageBatch, Severity, VersionSnapshot
from kitsunox.lang.javascript import Capability
from kitsunox.stages.ast import BatchWorker, CapabilityCache, CodeChange, analyse_batch
from kitsunox.stages.static import Unavailable
from kitsunox.util.disk import DiskSpaceError
from kitsunox.util.http import TransientFetchError

Tree = Mapping[str, bytes]


class GainedNetwork:
    """A stand-in rule: flags a version that gained network access."""

    id = "test.gained-network"
    version = 1

    def evaluate_code(self, change: CodeChange) -> list[Finding]:
        if Capability.NETWORK not in change.added:
            return []
        return [
            Finding(
                rule_id=self.id,
                rule_version=1,
                severity=Severity.MEDIUM,
                weight=1.0,
                title="t",
                explanation=f"gained network in {sorted(change.after.capabilities)}",
            )
        ]


class ListSink:
    """A `CollectingLinkSink` that keeps (package, version, files, base) per version."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._records: list[tuple[str, str, int, int | None]] = []

    def base(self, snapshot: VersionSnapshot, tree: Tree) -> int:
        return len(tree)

    def __call__(self, snapshot: VersionSnapshot, tree: Tree, base: int | None) -> None:
        with self._lock:
            self._records.append((snapshot.ref.name, snapshot.ref.version, len(tree), base))

    def taken(self) -> list[tuple[str, str, int, int | None]]:
        with self._lock:
            out, self._records = self._records, []
        return sorted(out)

    def extend(self, records: Iterable[Any]) -> None:
        with self._lock:
            self._records.extend(records)


@dataclass(frozen=True)
class TreesWorker:
    """`analyse_batch` over trees given by (package, version); a string is an unavailable
    tree's reason. `delays`: seconds to sleep before a package's batch (to finish out of
    order). `fail`: package -> what its batch does (`disk`, `fetch`, `value`: its files raise
    that error; `kill`: the worker SIGKILLs its own process). `with_pid`: each batch's name gets the
    worker's process id."""

    trees: dict[tuple[str, str], dict[str, bytes] | str]
    delays: dict[str, float] = field(default_factory=dict)
    fail: dict[str, str] = field(default_factory=dict)
    links: bool = False
    with_pid: bool = False

    def tree(self, snapshot: VersionSnapshot) -> Tree | Unavailable:
        """The version's files (raising for a `fail`ing package, from inside `analyse_batch`)."""
        name = snapshot.ref.name
        match self.fail.get(name):
            case "disk":
                raise DiskSpaceError(f"disk full in {name}")
            case "fetch":
                raise TransientFetchError(f"network down in {name}")
            case "value":
                raise ValueError(f"bad files in {name}")
        found = self.trees[(name, snapshot.ref.version)]
        return Unavailable(reason=found) if isinstance(found, str) else found

    def analyse(self, sink: ListSink | None, batch: PackageBatch) -> PackageBatch:
        time.sleep(self.delays.get(batch.name, 0.0))
        if self.fail.get(batch.name) == "kill":
            os.kill(os.getpid(), signal.SIGKILL)
        result = analyse_batch(
            batch, self.tree, CapabilityCache(None), [GainedNetwork()], links=sink
        )
        if self.with_pid:
            return result.model_copy(update={"name": f"{batch.name}@{os.getpid()}"})
        return result

    def __call__(self) -> BatchWorker:
        sink = ListSink() if self.links else None
        return BatchWorker(analyse=partial(self.analyse, sink), links=sink)


@dataclass(frozen=True)
class DiesAnswering(TreesWorker):
    """A `TreesWorker` whose process is killed while it answers for `package`'s batch, as the
    OOM killer could: the first message its process sends after analysing that batch is cut
    as a signal would cut it. A message of at most `select.PIPE_BUF` bytes goes into a pipe in
    one write or not at all, so it is sent whole first; a longer one is cut halfway."""

    package: str = ""

    def analyse(self, sink: ListSink | None, batch: PackageBatch) -> PackageBatch:
        result = super().analyse(sink, batch)
        if batch.name == self.package:
            _ARMED.set()
        return result

    def __call__(self) -> BatchWorker:
        send = Connection._send  # type: ignore[attr-defined]

        def dying(conn: Connection, buf: Any, write: Any = os.write) -> None:
            if not _ARMED.is_set():
                send(conn, buf, write)
                return
            data = bytes(buf)
            if len(data) <= select.PIPE_BUF:
                send(conn, data, write)
            else:
                send(conn, data[: len(data) // 2], write)
            os.kill(os.getpid(), signal.SIGKILL)

        Connection._send = dying  # type: ignore[attr-defined]  # in this worker only
        return super().__call__()


_ARMED = threading.Event()  # this worker process's `DiesAnswering` trigger
