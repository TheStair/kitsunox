"""Stage 2's file rules in worker processes (decision 0055): the same matches, the same files
written, and a worker's death costs nothing but time."""

from __future__ import annotations

import json
import os
import shutil
import signal
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path

import pytest

from conftest import Router, TarEntry, make_tar_gz, sri_sha512
from kitsunox.core.guard import STATIC_UNANALYSED
from kitsunox.core.models import (
    ArtifactRef,
    Candidate,
    Change,
    PackageBatch,
    PackageVersionRef,
    PublishInfo,
    VersionSnapshot,
)
from kitsunox.core.rules import FileMatch
from kitsunox.core.run import STATIC_SNAPSHOT, DataDir
from kitsunox.ecosystems.npm.registry import NpmEcosystem
from kitsunox.rules.static import RULES
from kitsunox.stages import rule_workers
from kitsunox.stages.ingest import write_jsonl
from kitsunox.stages.rule_workers import MIN_APART_BYTES, RuleWorkers
from kitsunox.stages.static import ContentCache, analyse, record_static
from kitsunox.stages.steps import static_apart
from kitsunox.util.disk import DiskSpaceError
from stage2_workers import Breaks, Dies, NoRoom

PAD = b"\n// padding" * (MIN_APART_BYTES // 10)
FILES = [
    b"eval(atob(x));" + PAD,
    b'fetch("https://discord.com/api/webhooks/112233445566778899/abc")' + PAD,
    b"\xff\xfe\x00 not text \xc3" + PAD,
    b"require('child_process')",  # small: read where it is
    b"",
]


@pytest.fixture
def workers() -> Iterator[RuleWorkers]:
    with closing(RuleWorkers(2, RULES)) as made:
        yield made


def test_workers_match_what_the_stage_matches(workers: RuleWorkers) -> None:
    with ThreadPoolExecutor(8) as pool:
        found = list(pool.map(workers.analyse, FILES * 6))
    assert found == [analyse(content, RULES, source=True) for content in FILES] * 6
    assert found[0] and found[1] and found[3]


def test_a_small_file_is_not_handed_over(monkeypatch: pytest.MonkeyPatch) -> None:
    with closing(RuleWorkers(1, RULES)) as workers:
        monkeypatch.setattr(rule_workers._Worker, "ask", lambda *_: pytest.fail("handed over"))
        assert workers.analyse(FILES[3]) == analyse(FILES[3], RULES, source=True)


def test_a_dead_worker_s_files_are_read_by_the_stage() -> None:
    """Killed on a file, while idle, and all of them: no thread waits, nothing is lost."""
    rules = (*RULES, Dies("dies"))
    want = analyse(FILES[0], rules, source=True)
    with closing(RuleWorkers(2, rules)) as workers:
        assert workers.analyse(b"die" + PAD) == analyse(b"die" + PAD, rules, source=True)
        assert [w.process.is_alive() for w in workers.workers].count(True) == 1
        assert [workers.analyse(FILES[0]) for _ in range(4)] == [want] * 4
        for worker in workers.workers:
            if worker.process.pid is not None and worker.process.is_alive():
                os.kill(worker.process.pid, signal.SIGKILL)
                worker.process.join()
        with ThreadPoolExecutor(8) as pool:
            assert list(pool.map(workers.analyse, [FILES[0]] * 16)) == [want] * 16


def test_what_a_rule_raises_is_what_it_raises_in_the_stage() -> None:
    rules = (Breaks("breaks"), NoRoom("no-room"))
    with closing(RuleWorkers(1, rules)) as workers:
        (match,) = workers.analyse(b"break" + PAD)
        assert match.rule_id == STATIC_UNANALYSED and "no rule expected" in match.snippet
        with pytest.raises(DiskSpaceError):
            workers.analyse(b"full" + PAD)
        assert workers.analyse(FILES[0]) == ()  # the worker goes on


def test_close_ends_the_workers() -> None:
    workers = RuleWorkers(2, RULES)
    workers.close()
    assert not any(w.process.is_alive() for w in workers.workers)
    with pytest.raises(ValueError, match="at least 1"):
        RuleWorkers(0, RULES)


def test_the_cache_keeps_what_a_worker_found(tmp_path: Path) -> None:
    calls = []

    def apart(content: bytes) -> tuple[FileMatch, ...]:
        calls.append(content)
        return analyse(content, RULES, source=True)

    with closing(ContentCache(tmp_path / "c.sqlite", RULES, apart=apart)) as cache:
        first = cache.matches("d", FILES[0], source=True)
        assert cache.matches("d", FILES[0], source=True) == first and len(calls) == 1


def test_a_run_is_the_same_with_workers(tmp_path: Path) -> None:
    """`static.jsonl` byte for byte and the same requests recorded, also from the tick's own
    process for the stage (`steps.static_apart`), which starts the workers itself."""
    router, batches = Router(), []
    for n in range(6):
        manifest = b'{"scripts":{"install":"node i.js"}}'
        script = FILES[n % 3] + b"// %d" % n
        tarball = make_tar_gz(
            [TarEntry("package/package.json", manifest), TarEntry("package/i.js", script)]
        )
        url = f"https://registry.npmjs.org/p{n}/-/p{n}-1.0.0.tgz"
        router.add_bytes(url, tarball)
        new = VersionSnapshot(
            ref=PackageVersionRef(ecosystem="npm", name=f"p{n}", version="1.0.0"),
            artifact=ArtifactRef(url=url, integrity=sri_sha512(tarball), unpacked_size=20_000),
            publish=PublishInfo(),
            manifest={"scripts": {"install": "node i.js"}},
        )
        batches.append(
            PackageBatch(
                ecosystem="npm",
                name=f"p{n}",
                base=None,
                versions=(Candidate(change=Change(new=new)),),
            )
        )
    data = DataDir(tmp_path)
    run = data.run_dir("r")
    write_jsonl(run / "batches.jsonl", batches)

    def written() -> tuple[bytes, list[str]]:
        recorded = json.loads((run / STATIC_SNAPSHOT).read_bytes())["entries"].values()
        out = (run / "static.jsonl").read_bytes(), sorted(e["sha256"] for e in recorded)
        shutil.rmtree(tmp_path / "cache")
        (run / "static.jsonl").unlink()
        (run / STATIC_SNAPSHOT).unlink()
        return out

    record_static(data, "r", NpmEcosystem, client=router.client())
    plain = written()
    assert b"static.exfil-endpoint" in plain[0] and len(plain[1]) == 6
    record_static(data, "r", NpmEcosystem, client=router.client(), rule_processes=2)
    assert written() == plain
    static_apart(data, "r", processes=2)  # every tarball is in the blob store by now
    assert written() == plain
