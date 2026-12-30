"""Runs bounded by their number of changes (decision 0054): the ingest's cap, and `split_run`."""

import json
import os
import shutil
from collections import Counter
from datetime import timedelta
from itertools import pairwise
from pathlib import Path
from typing import Any

import pytest

import kitsunox.core.split
import kitsunox.stages.ingest
from conftest import AS_OF, Router
from kitsunox.core.models import Change
from kitsunox.core.run import (
    CHAIN_OVERLAP,
    GIVEN_UP,
    PART_INFO,
    Checkpoint,
    DataDir,
    RunManifest,
    changes_digest,
    replay_ingest,
    run_part,
)
from kitsunox.core.split import SplitError, SplitPlan, is_split, read_split, split_run
from kitsunox.ecosystems.npm.registry import REGISTRY_URL, NpmEcosystem
from kitsunox.stages.ingest import RetryItem
from split_world import FIRST, SINCE, data_dir, ingest, lines, name_of, releases, world

CAP = 12
FILES = ("changes.jsonl", "skipped.jsonl", "snapshot.json", "manifest.json")


def manifest_of(data: DataDir, run_id: str) -> RunManifest:
    return RunManifest.load_json((data.run_dir(run_id) / "manifest.json").read_bytes())


def replays(data: DataDir, run_id: str) -> bool:
    result = replay_ingest(data, NpmEcosystem, run_id)
    manifest = manifest_of(data, run_id)
    if manifest.transient_skipped:  # an offline replay words a network failure differently
        written = [change.model_dump_json().encode() for change in result.changes]
        return written == lines(data, run_id) and len(result.skipped) == manifest.skipped_count
    return changes_digest(result) == manifest.changes_sha256


def names(changes: list[bytes]) -> set[str]:
    return {Change.load_json(line).new.ref.name for line in changes}


def split(data: DataDir, run_id: str, *, hours: float = 1, max_changes: int = CAP) -> SplitPlan:
    return split_run(
        data, NpmEcosystem, run_id, as_of=AS_OF + timedelta(hours=hours), max_changes=max_changes
    )


# The ingest's cap


def test_a_run_under_the_cap_is_the_uncapped_run(tmp_path: Path, registry: Router) -> None:
    world(registry, 20)
    whole = ingest(data_dir(tmp_path / "a"), registry)
    capped = ingest(data_dir(tmp_path / "b"), registry, max_changes=whole.change_count)
    assert capped == whole.model_copy(update={"snapshot_sha256": capped.snapshot_sha256})
    for name in ("changes.jsonl", "skipped.jsonl"):
        a, b = (tmp_path / d / "runs" / whole.run_id / name for d in "ab")
        assert a.read_bytes() == b.read_bytes()


def test_a_capped_catch_up_reads_every_change_once_and_replays(
    tmp_path: Path, registry: Router
) -> None:
    head = world(registry, 20)
    whole_data = data_dir(tmp_path / "whole")
    whole = ingest(whole_data, registry)
    data = data_dir(tmp_path / "capped")
    slices = []
    for hour in range(20):
        slices.append(ingest(data, registry, hours=hour, max_changes=CAP))
        checkpoint = data.read_checkpoint("npm")
        assert checkpoint is not None
        assert checkpoint.cursor == slices[-1].cursor_until
        if slices[-1].cursor_until == head:
            break
        # Not at the head: everything is still covered only up to where the first slice began.
        assert checkpoint.as_of == AS_OF - timedelta(hours=12)
    assert len(slices) > 3 and all(0 < s.change_count <= CAP for s in slices)
    assert checkpoint is not None and checkpoint.as_of == slices[-1].as_of
    assert {s.window.start for s in slices} == {AS_OF - timedelta(hours=12) - CHAIN_OVERLAP}
    for before, after in pairwise(slices):
        assert (after.chained_from, after.cursor_since) == (before.run_id, before.cursor_until)
        # A slice ends only where the next package would have passed the cap.
        first = min(json.loads(x)["feed_seq"] for x in lines(data, after.run_id))
        size = sum(json.loads(x)["feed_seq"] == first for x in lines(data, after.run_id))
        assert before.change_count + size > CAP
    got = [line for s in slices for line in lines(data, s.run_id)]
    assert sorted(got) == sorted(lines(whole_data, whole.run_id))
    assert sum(s.packages_seen for s in slices) == whole.packages_seen
    assert sum(s.skipped_count for s in slices) == whole.skipped_count == 1
    assert all(replays(data, s.run_id) for s in slices)


@pytest.mark.parametrize("workers", [1, 8])
def test_a_capped_runs_snapshot_does_not_depend_on_timing(
    tmp_path: Path, registry: Router, monkeypatch: pytest.MonkeyPatch, workers: int
) -> None:
    monkeypatch.setattr(kitsunox.stages.ingest, "LOOK_AHEAD", 3)
    world(registry, 20)
    data = data_dir(tmp_path)
    run = ingest(data, registry, max_changes=CAP, workers=workers)
    fetched = [u for u in registry.requests if u.startswith(f"{REGISTRY_URL}/")]
    # The packages taken, the one that ended the run, and those started meanwhile.
    assert len(fetched) == run.packages_seen + 3
    entries = json.loads((data.run_dir(run.run_id) / "snapshot.json").read_bytes())["entries"]
    assert sum(e["url"].startswith(REGISTRY_URL) for e in entries.values()) == len(fetched)


def test_a_package_larger_than_the_cap_is_a_run_of_its_own(
    tmp_path: Path, registry: Router
) -> None:
    world(registry, 6)
    data = data_dir(tmp_path)
    first = ingest(data, registry, max_changes=1)
    assert (first.change_count, first.cursor_until) == (releases(0), FIRST)
    second = ingest(data, registry, hours=1, max_changes=1)
    assert second.change_count == releases(1) == 2 and names(lines(data, second.run_id)) == {
        name_of(1)
    }


def test_a_retry_the_feed_lists_past_the_cut_waits_with_its_window(
    tmp_path: Path, registry: Router
) -> None:
    head = world(registry, 20)
    data = data_dir(tmp_path)
    start = AS_OF - timedelta(days=3)
    late = RetryItem(name=name_of(19), cursor=900, window_start=start)
    early = RetryItem(name=name_of(0), cursor=901, window_start=start)
    unlisted = RetryItem(name="kx-away", cursor=902, window_start=start)
    registry.offline.add(f"{REGISTRY_URL}/kx-away")
    data.write_checkpoint(
        "npm",
        Checkpoint(
            cursor=SINCE,
            run_id="prev",
            as_of=AS_OF - timedelta(hours=12),
            retry=(late, early, unlisted),
        ),
    )
    run = ingest(data, registry, max_changes=CAP)
    assert run.retried == (early, unlisted) and run.transient_skipped == 1
    checkpoint = data.read_checkpoint("npm")
    assert checkpoint is not None and set(checkpoint.retry) == {late, unlisted}
    assert replays(data, run.run_id)
    last = ingest(data, registry, hours=1)
    assert last.cursor_until == head and set(last.retried) == {late, unlisted}


# Cutting a recorded run


@pytest.fixture
def recorded(tmp_path: Path, registry: Router) -> tuple[DataDir, RunManifest]:
    """A run of an older build: no cap, a retry of its own, one the feed lists too, a package
    whose metadata is malformed, and one the network failed on."""
    registry.offline.add(f"{REGISTRY_URL}/{name_of(3)}")
    from split_world import add_package

    world(registry, 20)
    add_package(registry, "kx-again", 2)
    data = data_dir(tmp_path)
    start = AS_OF - timedelta(days=2)
    retry = (
        RetryItem(name="kx-again", cursor=900, window_start=start),
        RetryItem(name=name_of(15), cursor=901, window_start=start),
    )
    data.write_checkpoint(
        "npm",
        Checkpoint(cursor=SINCE, run_id="prev", as_of=AS_OF - timedelta(hours=12), retry=retry),
    )
    return data, ingest(data, registry)


def test_parts_hold_every_change_once_and_replay(
    recorded: tuple[DataDir, RunManifest], registry: Router
) -> None:
    data, parent = recorded
    asked = len(registry.requests)
    checkpoint = data.read_checkpoint("npm")
    before = {name: (data.run_dir(parent.run_id) / name).read_bytes() for name in FILES}
    plan = split(data, parent.run_id)
    assert plan.complete and is_split(data.run_dir(parent.run_id)) and len(plan.parts) > 3
    parts = [manifest_of(data, p.run_id) for p in plan.parts]

    whole = lines(data, parent.run_id)
    pieces = [lines(data, p.run_id) for p in parts]
    assert sorted(line for piece in pieces for line in piece) == sorted(whole)
    seen = Counter(name for piece in pieces for name in names(piece))
    assert max(seen.values()) == 1  # no package is in two parts
    for piece in pieces:  # the parent's order
        assert piece == [line for line in whole if line in set(piece)]
    skipped = [line for p in parts for line in lines(data, p.run_id, "skipped.jsonl")]
    assert sorted(skipped) == sorted(lines(data, parent.run_id, "skipped.jsonl"))
    assert len(skipped) == 2

    assert all(replays(data, p.run_id) for p in parts) and replays(data, parent.run_id)
    assert all(0 < p.change_count <= CAP for p in parts)
    for field in ("change_count", "packages_seen", "skipped_count", "transient_skipped"):
        assert sum(getattr(p, field) for p in parts) == getattr(parent, field), field
    assert [i.name for p in parts for i in p.retried] == [i.name for i in parent.retried]
    assert parts[0].retried == parent.retried[:1] and "kx-again" in names(pieces[0])

    # One chain over the parent's range, dated after every run there is, a second apart.
    assert (parts[0].cursor_since, parts[-1].cursor_until) == (
        parent.cursor_since,
        parent.cursor_until,
    )
    assert parts[0].chained_from == parent.chained_from
    for a, b in pairwise(parts):
        assert (b.cursor_since, b.chained_from) == (a.cursor_until, a.run_id)
        assert b.as_of - a.as_of == timedelta(seconds=1)
    assert parts[0].as_of == AS_OF + timedelta(hours=1, seconds=1)
    assert [p.run_id for p in parts] == sorted(p.run_id for p in parts)
    assert {p.window for p in parts} == {parent.window}
    info = run_part(data.run_dir(parts[1].run_id))
    assert info is not None and (info.parent, info.part, info.of) == (
        parent.run_id,
        2,
        len(parts),
    )

    # Nothing was fetched, and the parent and the checkpoint are as they were.
    assert len(registry.requests) == asked and data.read_checkpoint("npm") == checkpoint
    run_dir = data.run_dir(parent.run_id)
    assert {name: (run_dir / name).read_bytes() for name in FILES} == before
    assert (run_dir / GIVEN_UP).exists() and not (run_dir / "parts").exists()


def test_a_split_run_is_cut_where_capped_ingests_end(tmp_path: Path, registry: Router) -> None:
    world(registry, 20)
    old = data_dir(tmp_path / "old")
    plan = split(old, ingest(old, registry).run_id)
    new = data_dir(tmp_path / "new")
    for hour, part in enumerate(plan.parts):
        run = ingest(new, registry, hours=hour, max_changes=CAP)
        assert (run.cursor_since, run.cursor_until, run.packages_seen, run.change_count) == (
            part.cursor_since,
            part.cursor_until,
            part.packages,
            part.changes,
        )


def tree(data: DataDir) -> dict[str, bytes]:
    root = data.root / "runs"
    return {str(p.relative_to(root)): p.read_bytes() for p in root.rglob("*") if p.is_file()}


def test_a_split_killed_at_any_step_is_finished_by_the_next_call(
    tmp_path: Path, registry: Router, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Killed before and after each write and rename it makes; the next call, an hour later,
    leaves the same runs, byte for byte."""
    world(registry, 10)
    clean = data_dir(tmp_path / "clean")
    parent = ingest(clean, registry).run_id
    shutil.copytree(clean.root, tmp_path / "before")
    split(clean, parent)
    expected = tree(clean)
    left = [0]
    module: Any = kitsunox.core.split

    def dies(real: Any) -> Any:
        def call(*args: Any, **kwargs: Any) -> Any:
            left[0] -= 1
            if left[0] == 0:
                raise KeyboardInterrupt
            result = real(*args, **kwargs)
            left[0] -= 1
            if left[0] == 0:
                raise KeyboardInterrupt
            return result

        return call

    kills = 0
    for step in range(1, 200):
        data = DataDir(tmp_path / f"killed-{step}")
        shutil.copytree(tmp_path / "before", data.root)
        left[0] = step
        with monkeypatch.context() as patched:
            patched.setattr(module, "atomic_write", dies(module.atomic_write))
            patched.setattr(module, "sync_file", dies(module.sync_file))
            patched.setattr(os, "rename", dies(os.rename))
            try:
                split(data, parent)
            except KeyboardInterrupt:
                kills += 1
            else:
                break
        plan = read_split(data.run_dir(parent))
        # A part that is there is whole, whenever the kill came.
        for run_dir in (data.root / "runs").iterdir():
            assert (run_dir / "manifest.json").exists()
        # The plan keeps its dates; a kill before it was saved takes the next call's.
        split(data, parent, hours=1 if plan is None else 2)
        got = tree(data)
        if plan is not None and plan.complete:  # killed around the last write, the marker
            got.pop(f"{parent}/{GIVEN_UP}", None)
            assert got == {k: v for k, v in expected.items() if k != f"{parent}/{GIVEN_UP}"}
        else:
            marker = json.loads(got.pop(f"{parent}/{GIVEN_UP}"))
            assert "nothing is lost" in marker["reason"]
            assert got == {k: v for k, v in expected.items() if k != f"{parent}/{GIVEN_UP}"}
    assert kills > 30


def test_a_single_package_is_never_cut(tmp_path: Path, registry: Router) -> None:
    world(registry, 6)
    data = data_dir(tmp_path)
    ingest(data, registry, max_changes=1)
    two = ingest(data, registry, hours=1, max_changes=1)
    plan = split(data, two.run_id, hours=2, max_changes=1)
    run_dir = data.run_dir(two.run_id)
    assert plan.parts == () and not is_split(run_dir) and not (run_dir / GIVEN_UP).exists()
    assert len(list((data.root / "runs").iterdir())) == 2


def test_a_part_can_be_cut_again(recorded: tuple[DataDir, RunManifest]) -> None:
    data, parent = recorded
    part = split(data, parent.run_id, max_changes=30).parts[1]
    again = split(data, part.run_id, hours=2, max_changes=10)
    assert len(again.parts) > 1 and all(replays(data, p.run_id) for p in again.parts)
    got = [line for p in again.parts for line in lines(data, p.run_id)]
    assert sorted(got) == sorted(lines(data, part.run_id))


def test_a_damaged_run_adds_no_part(recorded: tuple[DataDir, RunManifest]) -> None:
    data, parent = recorded
    path = data.run_dir(parent.run_id) / "changes.jsonl"
    path.write_bytes(path.read_bytes().replace(b"alice", b"mallo", 1))
    with pytest.raises(SplitError, match="SHA-256"):
        split(data, parent.run_id)
    assert [d.name for d in (data.root / "runs").iterdir()] == [parent.run_id]
    assert not is_split(data.run_dir(parent.run_id))
    assert not (data.run_dir(parent.run_id) / PART_INFO).exists()
