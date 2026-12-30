"""Stages 0 to 3 in processes of their own, and Stage 2's memory (decision 0053)."""

import json
import shutil
import sys
import threading
import weakref
from datetime import timedelta
from itertools import pairwise
from pathlib import Path
from typing import Any

import httpx
import pytest

import kitsunox.collect
import kitsunox.stages.intel
import kitsunox.stages.review
import kitsunox.stages.steps
from conftest import AS_OF, Disk, Router, TarEntry, make_tar_gz, save_watchlist, sri_sha512
from kitsunox.collect import collect
from kitsunox.core.models import (
    ArtifactRef,
    Candidate,
    Change,
    PackageBatch,
    PackageVersionRef,
    PublishInfo,
    StageDecision,
    VersionSnapshot,
)
from kitsunox.core.run import (
    AUDIT_SALT,
    GIVEN_UP,
    STATIC_SNAPSHOT,
    DataDir,
    IngestRequest,
    record_ingest,
)
from kitsunox.ecosystems.npm.registry import (
    FEED_PAGE_LIMIT,
    REGISTRY_URL,
    REPLICATE_URL,
    NpmEcosystem,
)
from kitsunox.ecosystems.npm.rules.correlate import AddedDependency
from kitsunox.evaluation.labels import LabelSet, label_store
from kitsunox.rules.static import RULES
from kitsunox.stages.ast import ANSWERS_PREFIX, CapabilityCache, ast_run, ast_run_in_processes
from kitsunox.stages.ingest import write_jsonl
from kitsunox.stages.static import ContentCache, analyse_batch, record_static
from kitsunox.stages.steps import Read, Triaged, code_apart, static_apart, triage_apart
from kitsunox.util.disk import GIB, DiskSpaceError
from kitsunox.util.guarded import ProcessDiedError, StalledError
from stage3_workers import TreesWorker
from stage4_workers import mocked_guard

linux = pytest.mark.skipif(sys.platform != "linux", reason="process groups, /proc")


def snapshot(version: str, artifact: ArtifactRef | None = None) -> VersionSnapshot:
    return VersionSnapshot(
        ref=PackageVersionRef(ecosystem="npm", name="many", version=version),
        publish=PublishInfo(),
        manifest={},
        artifact=artifact,
    )


def many(count: int, artifacts: dict[str, ArtifactRef] | None = None) -> PackageBatch:
    """A package's `count` releases in one run, each following the one before."""
    given = artifacts or {}
    snaps = [snapshot(f"1.0.{i}", given.get(f"1.0.{i}")) for i in range(count + 1)]
    return PackageBatch(
        ecosystem="npm",
        name="many",
        base=snaps[0],
        versions=tuple(
            Candidate(change=Change(new=new, previous=old)) for old, new in pairwise(snaps)
        ),
    )


class Tree(dict[str, bytes]):
    """A version's files, countable while they are alive: weakly referenced, by identity."""

    __hash__ = object.__hash__  # type: ignore[assignment]
    __eq__ = object.__eq__


@pytest.mark.parametrize("broken", [False, True])
def test_stage2_holds_the_files_of_few_versions_at_once(
    monkeypatch: pytest.MonkeyPatch, broken: bool
) -> None:
    """Every version's tree was kept until its package was done: 57 versions of
    `@jsprismarine/prismarine` held 1.7 GB (2026-12-29)."""
    if broken:  # the other place that keeps a version's files, when gate 2 can't read them

        def fail(*_: object) -> None:
            raise ValueError("gate 2")

        monkeypatch.setattr(kitsunox.stages.static, "code_diff", fail)
    alive: weakref.WeakSet[Tree] = weakref.WeakSet()
    held = []

    def trees(snap: VersionSnapshot) -> Tree:
        tree = Tree({"index.js": f"module.exports = '{snap.ref.version}'\n".encode()})
        alive.add(tree)
        held.append(len(alive))
        return tree

    seen: list[None] = []
    result = analyse_batch(
        many(30), trees, ContentCache(None, RULES), progress=lambda: seen.append(None)
    )
    assert len(result.versions) == 30 and len(held) == 31
    assert max(held) <= 4, held
    assert len(seen) == 30  # for the stall guard: a batch of hundreds is not one long silence


def test_stage2_reports_downloads_and_versions(tmp_path: Path, router: Router) -> None:
    body = make_tar_gz([TarEntry("package/index.js", b"module.exports = 1\n")])
    artifacts = {}
    for version in ("1.0.0", "1.0.1", "1.0.2"):
        url = f"{REGISTRY_URL}/many/-/many-{version}.tgz"
        router.add_bytes(url, body)
        artifacts[version] = ArtifactRef(url=url, integrity=sri_sha512(body), unpacked_size=19)
    data = DataDir(tmp_path)
    run = data.run_dir("r")
    run.mkdir(parents=True)
    write_jsonl(run / "batches.jsonl", [many(2, artifacts)])
    seen: list[None] = []
    record_static(
        data, "r", NpmEcosystem, client=router.client(), progress=lambda: seen.append(None)
    )
    assert len(seen) >= 2 + 3


def test_stage3_reports_each_batch(tmp_path: Path) -> None:
    trees = {("many", f"1.0.{i}"): {"index.js": b"x"} for i in range(3)}
    write_jsonl(tmp_path / "static.jsonl", [many(2)] * 3)
    seen: list[int] = []
    setup = TreesWorker(trees=dict(trees))
    ast_run(tmp_path, setup.tree, CapabilityCache(None), [], progress=lambda: seen.append(1))
    ast_run_in_processes(tmp_path, setup, 1, progress=lambda: seen.append(2))
    assert seen == [1] * 3 + [2] * 3


def feed(registry: Router) -> None:
    for since, results in ((0, [{"seq": 150, "id": "kx-fixture"}]), (150, []), (200, [])):
        registry.add_json(
            f"{REPLICATE_URL}/_changes?since={since}&limit={FEED_PAGE_LIMIT}",
            {"results": results},
        )


def data_dir(root: Path) -> DataDir:
    data = DataDir(root)
    save_watchlist(data, AS_OF - timedelta(hours=1))
    labels = LabelSet(
        ecosystem="npm",
        source="test",
        fetched_at=AS_OF - timedelta(hours=1),
        source_sha256="0" * 64,
        labels={},
    )
    label_store(data).save("npm", labels.id, labels)
    return data


def test_stage0_reports_each_package(tmp_path: Path, registry: Router) -> None:
    """Also one that failed: an outage is recorded as before, not taken for a stall."""
    feed(registry)
    registry.offline.add(f"{REGISTRY_URL}/kx-fixture")
    data = data_dir(tmp_path)
    main = threading.get_ident()
    seen: list[int] = []
    manifest = record_ingest(
        data,
        NpmEcosystem,
        IngestRequest(as_of=AS_OF),
        client=registry.client(),
        progress=lambda: seen.append(threading.get_ident()),
    )
    assert manifest.transient_skipped == 1 and main in seen


@pytest.fixture
def guarded_steps() -> list[str]:
    """What the test ran in a process of its own, in order."""
    return []


@pytest.fixture
def apart(registry: Router, monkeypatch: pytest.MonkeyPatch, guarded_steps: list[str]) -> Router:
    """The mock registry, answering the default client here and in every guarded process."""
    feed(registry)
    mocked = mocked_guard(registry.routes)

    def guard(step: Any, *, what: str, **options: Any) -> Any:
        guarded_steps.append(what)
        return mocked(step, what=what, **options)

    monkeypatch.setattr(kitsunox.stages.steps, "run_guarded", guard)
    monkeypatch.setattr(kitsunox.stages.review, "run_guarded", guard)
    real, mock = httpx.Client, httpx.MockTransport(registry.handler)
    monkeypatch.setattr(httpx, "Client", lambda **given: real(**{"transport": mock} | given))
    return registry


@linux
def test_a_tick_with_its_stages_apart_writes_what_one_process_does(
    tmp_path: Path, apart: Router, guarded_steps: list[str]
) -> None:
    plain, split = data_dir(tmp_path / "plain"), data_dir(tmp_path / "split")
    logs: dict[str, list[str]] = {"plain": [], "split": []}
    first = collect(plain, now=AS_OF, log=logs["plain"].append, clients=apart.client)
    salt = plain.root / "state" / AUDIT_SALT
    (split.root / "state").mkdir(exist_ok=True)
    shutil.copy2(salt, split.root / "state" / AUDIT_SALT)
    assert guarded_steps == []
    second = collect(split, now=AS_OF, log=logs["split"].append, stage3_processes=1)
    assert guarded_steps == ["Stage 0 (ingest)", "Stage 1", "Stage 2", "Stage 3", "Stage 4"]
    assert first.failed == second.failed == () and second.stopped == ()
    assert first.manifest is not None and second.manifest is not None
    assert first.manifest.changes_sha256 == second.manifest.changes_sha256
    runs = [d.run_dir(first.manifest.run_id) for d in (plain, split)]
    for name in ("changes", "triage", "batches", "static", "ast", "correlate"):
        one, other = ((run / f"{name}.jsonl").read_bytes() for run in runs)
        assert one == other and one, name
    # The same log line, and every stage timed.
    lines = [next(x for x in log if x.startswith("stages: ")) for log in logs.values()]
    assert lines[0] == lines[1] and "4 triaged" in lines[0]
    timings = [json.loads((r / "correlate.json").read_bytes())["funnel"]["timings"] for r in runs]
    assert set(timings[0]) == set(timings[1]) >= {"triage", "static", "capture", "ast"}
    assert not [p for p in runs[1].iterdir() if p.suffix == ".tmp"]


@linux
def test_an_ingest_that_stops_is_reported_and_nothing_is_recorded(
    tmp_path: Path, apart: Router, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(kitsunox.stages.steps, "STALL_LIMIT", 0.0)
    data = data_dir(tmp_path)
    log: list[str] = []
    tick = collect(data, now=AS_OF, log=log.append)
    assert tick.manifest is None and tick.failed == ("ingest",)
    assert tick.stopped == ("StalledError in ingest",)
    assert any(line.startswith("ingest: FAILED (StalledError: Stage 0") for line in log), log
    assert data.read_checkpoint("npm") is None


@linux
def test_an_ingest_the_registry_refuses_ends_the_tick_as_before(
    tmp_path: Path, apart: Router, guarded_steps: list[str]
) -> None:
    """The error keeps its type across the process: an outage, not a failure."""
    del apart.routes[f"{REPLICATE_URL}/"]
    log: list[str] = []
    tick = collect(data_dir(tmp_path), now=AS_OF, log=log.append)
    assert guarded_steps == ["Stage 0 (ingest)"]
    assert tick.manifest is None and tick.failed == tick.stopped == ()
    assert any(line.startswith("ingest: OFFLINE or outage") for line in log), log


def killed_before_its_snapshot(data: DataDir, run_id: str, *, processes: int = 1) -> Read:
    """In `static_apart`'s place: Stage 2's process, killed once it has fetched everything but
    before it saves which blobs those are."""
    static_apart(data, run_id, processes=processes)
    for name in ("static.jsonl", STATIC_SNAPSHOT):
        (data.run_dir(run_id) / name).unlink()
    raise ProcessDiedError("Stage 2: its process died without an answer")


def blobs(data: DataDir) -> set[str]:
    return {p.name for p in (data.root / "blobs").glob("??/*")}


@linux
def test_what_an_ended_stage_2_fetched_survives_the_ticks_prune(
    tmp_path: Path, apart: Router, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No snapshot names those tarballs until the run is resumed, and npm may have deleted the
    malicious ones by then."""
    data = data_dir(tmp_path)
    log: list[str] = []
    with monkeypatch.context() as patch:
        patch.setattr(kitsunox.collect, "static_apart", killed_before_its_snapshot)
        tick = collect(data, now=AS_OF, log=log.append)
    assert tick.stopped == ("ProcessDiedError in stages",) and tick.manifest is not None
    run_dir = data.run_dir(tick.manifest.run_id)
    fetched = blobs(data)
    prune = next(line for line in log if line.startswith("prune: "))
    assert prune.startswith("prune: put off") and run_dir.name in prune, log
    assert any(line.startswith("cache-prune: ") for line in log)  # it depends on no run

    log.clear()
    later = collect(data, now=AS_OF + timedelta(hours=1), log=log.append)
    assert later.failed == ()
    saved = json.loads((run_dir / STATIC_SNAPSHOT).read_bytes())["entries"].values()
    stage2 = {f"{entry['sha256']}.zst" for entry in saved}
    assert stage2 and stage2 <= fetched and stage2 <= blobs(data)
    assert any(line.startswith("prune: 0 runs pruned") for line in log), log  # done now


@linux
@pytest.mark.parametrize("why", ["disk", "given up"])
def test_an_ended_stage_2_never_holds_the_prune_for_good(
    tmp_path: Path,
    apart: Router,
    monkeypatch: pytest.MonkeyPatch,
    free_disk: Disk,
    why: str,
) -> None:
    data = data_dir(tmp_path)
    log: list[str] = []
    if why == "disk":
        free_disk.free = 50 * GIB  # enough to work, and low enough to prune whatever is due
    with monkeypatch.context() as patch:
        patch.setattr(kitsunox.collect, "static_apart", killed_before_its_snapshot)
        first = collect(data, now=AS_OF, log=log.append)
    assert first.manifest is not None
    if why == "given up":
        run_dir = data.run_dir(first.manifest.run_id)
        answers = run_dir / f"{ANSWERS_PREFIX}killed"  # of a Stage 3 that was killed with its tick
        answers.mkdir()

        def no_room_for_it(data: DataDir, run_id: str, *, processes: int = 1) -> Read:
            if run_id == run_dir.name:
                raise DiskSpaceError("blob store: below its floor")
            return static_apart(data, run_id, processes=processes)

        monkeypatch.setattr(kitsunox.collect, "static_apart", no_room_for_it)
        log.clear()
        collect(data, now=AS_OF + timedelta(hours=1), log=log.append)
        assert (run_dir / GIVEN_UP).exists() and not answers.exists()
    assert any(line.startswith("prune") and "runs pruned" in line for line in log), log
    assert not any("put off" in line for line in log)


@linux
def test_stage1_reports_each_lookup_also_one_that_fails(
    tmp_path: Path, apart: Router, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A registry outage is recorded as before, not ended as a stall: three lookups run at a
    time and each may take minutes to fail, so a run's could need more than any fixed limit."""
    data = data_dir(tmp_path)
    manifest = record_ingest(data, NpmEcosystem, IngestRequest(as_of=AS_OF), client=apart.client())
    names = ("added-one", "added-two", "added-three")
    monkeypatch.setattr(
        kitsunox.stages.intel,
        "foreign_added_dependencies",
        lambda *_: [AddedDependency(name, "1", name) for name in names],
    )
    apart.offline.update(f"{REGISTRY_URL}/{name}" for name in names)
    monkeypatch.setattr(kitsunox.stages.steps, "limit_malloc", lambda: True)  # this process
    seen: list[None] = []
    kitsunox.stages.steps._triage(data.root, manifest.run_id, "shadow", lambda: seen.append(None))
    info = json.loads((data.run_dir(manifest.run_id) / "triage.json").read_bytes())
    assert info["dependency_lookups"]["failed"] == len(names)
    assert len(seen) >= len(names)


@pytest.mark.parametrize(
    "error", [StalledError("s"), ProcessDiedError("d"), DiskSpaceError("full")]
)
def test_a_stage_that_is_ended_leaves_no_partial_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, error: Exception
) -> None:
    data = DataDir(tmp_path)
    run = data.run_dir("r")
    run.mkdir(parents=True)

    def ended(step: Any, **_: object) -> None:
        for name in ("triage", "batches", "static"):
            (run / f"{name}.jsonl.tmp").write_bytes(b"{")
        raise error

    monkeypatch.setattr(kitsunox.stages.steps, "run_guarded", ended)
    with pytest.raises(type(error)):
        triage_apart(data, "r", funnel="shadow")
    assert {p.name for p in run.iterdir()} == {"static.jsonl.tmp"}
    with pytest.raises(type(error)):
        static_apart(data, "r")
    assert {p.name for p in run.iterdir()} == {"triage.jsonl.tmp", "batches.jsonl.tmp"}


def test_an_ended_stage_3_leaves_none_of_its_workers_answers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    data = DataDir(tmp_path)
    run = data.run_dir("r")
    run.mkdir(parents=True)

    def killed(step: Any, **_: object) -> None:
        (run / "ast.jsonl.tmp").write_bytes(b"{")
        (run / f"{ANSWERS_PREFIX}x").mkdir()
        (run / f"{ANSWERS_PREFIX}x" / "0.pickle").write_bytes(b"x")
        raise ProcessDiedError("killed")

    monkeypatch.setattr(kitsunox.stages.steps, "run_guarded", killed)
    with pytest.raises(ProcessDiedError):
        code_apart(data, "r", funnel="shadow", processes=2)
    assert list(run.iterdir()) == []


def test_what_comes_back_is_small() -> None:
    """The counts and the capture's targets, not the candidates."""
    decided = [
        c.model_copy(
            update={
                "history": (
                    StageDecision(stage="triage", forwarded=False, reason="r", flagged=i == 0),
                )
            }
        )
        for i, c in enumerate(many(3).versions)
    ]
    assert Triaged.of(decided) == Triaged(versions=3, flagged=1, targets=())
