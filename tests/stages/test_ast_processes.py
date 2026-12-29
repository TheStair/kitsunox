"""Stage 3 in worker processes (decision 0041): the same output as its threads, in the same
order, with the same errors, and a bounded number of batches out at a time."""

import pickle
import threading
import time
from collections.abc import Callable
from concurrent.futures import Executor, Future, ThreadPoolExecutor
from pathlib import Path
from typing import Any

import httpx
import pytest

from kitsunox.core.models import (
    Candidate,
    Change,
    PackageBatch,
    PackageVersionRef,
    PublishInfo,
    VersionSnapshot,
)
from kitsunox.core.run import DataDir
from kitsunox.ecosystems.npm.links import FileKeySink
from kitsunox.ecosystems.npm.registry import NpmEcosystem
from kitsunox.stages import ast
from kitsunox.stages.ast import (
    CapabilityCache,
    CollectingLinkSink,
    DataDirWorker,
    WorkerDiedError,
    WorkerSetup,
    ast_run,
    ast_run_in_processes,
    in_order,
    record_ast,
)
from kitsunox.stages.code import CODE_RULES
from kitsunox.stages.ingest import write_jsonl
from kitsunox.util.disk import DiskSpaceError
from kitsunox.util.guarded import StepStoppedError
from kitsunox.util.http import FetchError, TransientFetchError
from stage3_workers import DiesAnswering, GainedNetwork, ListSink, TreesWorker

PLAIN = {"index.js": b'const fs = require("fs")'}
NETWORK = PLAIN | {"lib/x.js": b'require("https").get(u)'}
SHELL = NETWORK | {"lib/y.js": b'require("child_process").exec(c)'}


def snap(name: str, version: str) -> VersionSnapshot:
    return VersionSnapshot(
        ref=PackageVersionRef(ecosystem="npm", name=name, version=version),
        publish=PublishInfo(),
        manifest={},
    )


def batches(count: int) -> tuple[list[PackageBatch], dict[tuple[str, str], dict[str, bytes] | str]]:
    """`count` packages, each a base and two releases, with gains, reverts, a new package and
    a tree that is unavailable."""
    out, trees = [], {}
    for i in range(count):
        name = f"p{i}"
        versions = ("1.0.0", "1.0.1", "1.0.2")
        shapes: list[dict[str, bytes] | str] = [PLAIN, NETWORK, SHELL if i % 2 else PLAIN]
        if i % 5 == 3:
            shapes[2] = "gone"
        trees.update({(name, v): s for v, s in zip(versions, shapes, strict=True)})
        new_package = i % 4 == 2
        out.append(
            PackageBatch(
                ecosystem="npm",
                name=name,
                base=None if new_package else snap(name, "1.0.0"),
                versions=tuple(
                    Candidate(
                        change=Change(
                            new=snap(name, v),
                            previous=None if new_package and v == "1.0.1" else snap(name, p),
                        )
                    )
                    for v, p in (("1.0.1", "1.0.0"), ("1.0.2", "1.0.1"))
                ),
            )
        )
    return out, trees


def run_dir(root: Path, records: list[PackageBatch]) -> Path:
    root.mkdir()
    write_jsonl(root / "static.jsonl", records)
    return root


def test_processes_write_what_threads_write(tmp_path: Path) -> None:
    records, trees = batches(12)
    setup = TreesWorker(trees=trees, delays={"p0": 0.6, "p1": 0.3, "p5": 0.2}, links=True)
    threaded = run_dir(tmp_path / "threads", records)
    in_threads = ListSink()
    expected = ast_run(
        threaded, setup.tree, CapabilityCache(None), [GainedNetwork()], links=in_threads
    )
    pooled = run_dir(tmp_path / "processes", records)
    in_processes = ListSink()
    got = ast_run_in_processes(pooled, setup, 2, links=in_processes)
    assert got == expected
    assert (pooled / "ast.jsonl").read_bytes() == (threaded / "ast.jsonl").read_bytes()
    # p0 finished last (slowest), yet the output keeps the input's order.
    assert [b.name for b in got] == [f"p{i}" for i in range(12)]
    assert in_processes.taken() == in_threads.taken() != []
    flagged = [c.history[-1].flagged for b in got for c in b.versions]
    assert any(flagged) and not all(flagged)


def test_no_link_sink_and_one_process(tmp_path: Path) -> None:
    records, trees = batches(3)
    threaded = run_dir(tmp_path / "threads", records)
    ast_run(threaded, TreesWorker(trees=trees).tree, CapabilityCache(None), [GainedNetwork()])
    pooled = run_dir(tmp_path / "processes", records)
    (pooled / f"{ast.ANSWERS_PREFIX}killed").mkdir()  # a killed tick's answers
    (pooled / f"{ast.ANSWERS_PREFIX}killed" / "0.pickle").write_bytes(b"x")
    ast_run_in_processes(pooled, TreesWorker(trees=trees), 1)
    assert (pooled / "ast.jsonl").read_bytes() == (threaded / "ast.jsonl").read_bytes()
    assert sorted(p.name for p in pooled.iterdir()) == ["ast.jsonl", "static.jsonl"]
    with pytest.raises(ValueError, match="at least 1"):
        ast_run_in_processes(pooled, TreesWorker(trees=trees), 0)


@pytest.mark.parametrize(
    ("fail", "error"),
    [("disk", DiskSpaceError), ("fetch", TransientFetchError), ("value", ValueError)],
)
def test_a_workers_error_is_raised_as_it_was_and_nothing_is_written(
    tmp_path: Path, fail: str, error: type[Exception]
) -> None:
    """What `analyse_batch` lets through (`core.guard.PASS_THROUGH`: a full disk, the network)
    reaches the caller with its type, as from the threads: `collect` gives a catch-up up on a
    full disk, and retries a network failure on a later tick."""
    records, trees = batches(8)
    setup = TreesWorker(trees=trees, fail={"p4": fail})
    root = run_dir(tmp_path / "run", records)
    with pytest.raises(error, match="p4"):
        ast_run_in_processes(root, setup, 2)
    assert not (root / "ast.jsonl").exists()
    with pytest.raises(error, match="p4"):  # the threads raise the same
        ast_run(root, setup.tree, CapabilityCache(None), [])


def test_a_killed_worker_fails_the_stage_and_nothing_is_written(tmp_path: Path) -> None:
    """The OOM killer, or a signal: the stage fails as a whole (no package is to blame), and
    the run resumes from Stage 3 on a later tick, as when the tick's own process is killed."""
    records, trees = batches(8)
    root = run_dir(tmp_path / "run", records)
    with pytest.raises(WorkerDiedError, match="nothing was written") as raised:
        ast_run_in_processes(root, TreesWorker(trees=trees, fail={"p3": "kill"}), 2)
    assert not (root / "ast.jsonl").exists()
    assert not isinstance(raised.value, FetchError | DiskSpaceError)
    # Alerted like a crash (decision 0047): the unit no longer stops when a worker is killed.
    assert isinstance(raised.value, StepStoppedError)


def test_a_worker_killed_while_answering_fails_the_stage(tmp_path: Path) -> None:
    """Review of decision 0041: a worker killed while it wrote a pickled `PackageBatch` into
    the shared result pipe left half a message there. The pool's reader then waited for the
    rest forever (the parent and the other workers keep the pipe's write end open, and the
    dead worker held its write lock), and the tick with it. A batch's answer now goes through
    a file, and the pipe carries only its name, which a pipe takes whole or not at all: the
    pool sees the worker die, as when it dies analysing."""
    records, trees = batches(8)
    big = records[3].model_copy(update={"base": snap("p3", "1.0.0")})
    assert big.base is not None
    big = big.model_copy(
        update={"base": big.base.model_copy(update={"manifest": {"description": "x" * 200_000}})}
    )
    records[3] = big
    root = run_dir(tmp_path / "run", records)
    raised: list[BaseException] = []

    def run() -> None:
        try:
            ast_run_in_processes(root, DiesAnswering(trees=trees, package="p3"), 2)
        except BaseException as exc:  # handed to the test's thread
            raised.append(exc)

    stage = threading.Thread(target=run, daemon=True)
    stage.start()
    stage.join(timeout=120)
    assert not stage.is_alive(), "the stage hung on a worker killed while answering"
    (error,) = raised
    assert isinstance(error, WorkerDiedError) and "nothing was written" in str(error)
    assert not (root / "ast.jsonl").exists()
    assert [p.name for p in root.iterdir()] == ["static.jsonl"]  # no answers left behind


def test_workers_are_replaced_after_their_batches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A worker gives back what a large batch left fragmented by ending after
    `BATCHES_PER_WORKER` batches; its replacement carries on, and the output is unchanged."""
    monkeypatch.setattr(ast, "BATCHES_PER_WORKER", 2)
    records, trees = batches(7)
    root = run_dir(tmp_path / "run", records)
    got = ast_run_in_processes(root, TreesWorker(trees=trees, with_pid=True), 1)
    names = [b.name.split("@")[0] for b in got]
    pids = [b.name.split("@")[1] for b in got]
    assert names == [f"p{i}" for i in range(7)]
    assert len(set(pids)) == 4 and all(pids.count(p) <= 2 for p in pids)


class Counting(Executor):
    """A thread pool that counts the futures handed out and not yet taken by the caller."""

    def __init__(self) -> None:
        self.pool = ThreadPoolExecutor(max_workers=4)
        self.out = 0
        self.most = 0
        self.lock = threading.Lock()

    def submit(self, fn: Callable[..., Any], /, *args: Any, **kwargs: Any) -> Future[Any]:
        with self.lock:
            self.out += 1
            self.most = max(self.most, self.out)
        return self.pool.submit(fn, *args, **kwargs)

    def taken(self) -> None:
        with self.lock:
            self.out -= 1


def test_in_order_keeps_the_order_and_bounds_what_is_out() -> None:
    pool = Counting()
    started: list[int] = []

    def slow_first(i: int) -> int:
        started.append(i)
        time.sleep(0.2 if i == 0 else 0.0)
        return i * 10

    got = []
    for result in in_order(pool, slow_first, range(20), ahead=3):
        pool.taken()
        got.append(result)
    assert got == [i * 10 for i in range(20)]
    assert pool.most == 3  # never more than `ahead` handed out and not yet taken
    with pytest.raises(ValueError, match="at least 1"):
        list(in_order(pool, slow_first, range(2), ahead=0))
    pool.pool.shutdown()


def test_in_order_raises_the_first_error_in_order_and_cancels_the_rest() -> None:
    gate = threading.Event()
    ran: list[int] = []

    def call(i: int) -> int:
        if i == 1:
            raise ValueError("one")
        if i == 0:
            gate.wait(5)
        ran.append(i)
        return i

    with ThreadPoolExecutor(max_workers=1) as pool:
        results = in_order(pool, call, range(50), ahead=4)
        gate.set()
        assert next(results) == 0
        with pytest.raises(ValueError, match="one"):
            next(results)
    assert len(ran) < 50  # the batches not yet started were cancelled


def npm_batch() -> PackageBatch:
    # No artifact: Stage 3 records the files as unavailable without fetching anything.
    return PackageBatch(
        ecosystem="npm",
        name="kx",
        base=None,
        versions=(Candidate(change=Change(new=snap("kx", "1.0.0"), previous=None)),),
    )


def test_record_ast_hands_its_wiring_to_worker_processes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    data = DataDir(tmp_path)
    data.run_dir("r").mkdir(parents=True)
    seen: list[tuple[WorkerSetup, int, object]] = []

    def told() -> None:
        pass

    def pooled(
        run: Path, setup: WorkerSetup, processes: int, *, links: object, progress: object
    ) -> tuple[PackageBatch, ...]:
        assert progress is told
        seen.append((setup, processes, links))
        return ()

    monkeypatch.setattr(ast, "ast_run_in_processes", pooled)
    sink = FileKeySink()
    assert isinstance(sink, CollectingLinkSink)
    record_ast(
        data,
        "r",
        NpmEcosystem,
        CODE_RULES,
        processes=2,
        links=sink,
        mode="enforce",
        progress=told,
    )
    ((setup, processes, links),) = seen
    assert processes == 2 and links is sink
    assert isinstance(setup, DataDirWorker)
    assert setup.links is FileKeySink and setup.mode == "enforce"
    assert setup.salt == data.audit_salt() and setup.root == data.root
    crossed = pickle.loads(pickle.dumps(setup))  # noqa: S301 - our own bytes, as the pool sends
    assert [(r.id, r.version, type(r)) for r in crossed.rules] == [
        (r.id, r.version, type(r)) for r in CODE_RULES
    ]
    assert crossed == DataDirWorker(**{**vars(setup), "rules": crossed.rules})
    # The worker it makes analyses a batch on its own fetcher and cache.
    worker = setup()
    try:
        (analysed,) = worker.analyse(npm_batch()).versions
        assert analysed.history[-1].reason == "files unavailable: no artifact"
        assert worker.links is not None and worker.links.taken() == []
    finally:
        assert worker.close is not None
        worker.close()


def test_record_ast_keeps_a_given_client_in_its_threads(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A test's mock or an offline re-score's refusing client can't be handed to another
    process: with one, Stage 3 runs in threads whatever `processes` says."""
    data = DataDir(tmp_path)
    data.run_dir("r").mkdir(parents=True)
    write_jsonl(data.run_dir("r") / "static.jsonl", [npm_batch()])

    def pooled(*_: object, **__: object) -> tuple[PackageBatch, ...]:
        raise AssertionError("no worker processes with a given client")

    monkeypatch.setattr(ast, "ast_run_in_processes", pooled)
    client = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(404)))
    (batch,) = record_ast(data, "r", NpmEcosystem, CODE_RULES, processes=2, client=client)
    assert batch.name == "kx" and (data.run_dir("r") / "ast.jsonl").exists()


def test_record_ast_refuses_a_sink_it_cannot_collect_from(tmp_path: Path) -> None:
    class Plain:
        def base(self, snapshot: VersionSnapshot, tree: object) -> None:
            return None

        def __call__(self, snapshot: VersionSnapshot, tree: object, base: object) -> None:
            return None

    data = DataDir(tmp_path)
    with pytest.raises(TypeError, match="CollectingLinkSink"):
        record_ast(data, "r", NpmEcosystem, CODE_RULES, processes=2, links=Plain())
