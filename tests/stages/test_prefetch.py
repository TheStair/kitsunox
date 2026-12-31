"""The pass that fetches every waiting run's tarballs before any stage (decision 0056): which
versions, in which order, what is skipped, and what an interruption keeps."""

from datetime import datetime, timedelta
from pathlib import Path

import pytest

from conftest import AS_OF, Disk, Router, TarEntry, make_tar_gz, sri_sha512
from kitsunox.core.models import (
    ArtifactRef,
    Change,
    PackageVersionRef,
    PublishInfo,
    VersionSnapshot,
)
from kitsunox.core.run import CAPTURE_SNAPSHOT, STATIC_SNAPSHOT, DataDir
from kitsunox.ecosystems.npm.registry import REGISTRY_URL
from kitsunox.stages.capture import (
    CAPTURE_LARGE_FLOOR,
    CAPTURE_LARGE_MAX_UNPACKED,
    CAPTURE_LARGE_TURN,
    CAPTURE_MAX_UNPACKED,
    CaptureTarget,
    capture_run,
)
from kitsunox.stages.ingest import write_jsonl
from kitsunox.stages.prefetch import PREFETCH_FLOOR, Prefetched, prefetch
from kitsunox.util.disk import BLOB_FLOOR, DiskSpaceError
from kitsunox.util.http import Snapshot, request_key

A, B = "20261027T120000Z-npm", "20261027T120001Z-npm"
HOUR = timedelta(hours=1)


def url(name: str, version: str = "1.0.1") -> str:
    return f"{REGISTRY_URL}/{name}/-/{name}-{version}.tgz"


def body(name: str, version: str = "1.0.1") -> bytes:
    return make_tar_gz([TarEntry("package/index.js", f"// {name} {version}".encode())])


def release(
    name: str,
    version: str = "1.0.1",
    *,
    size: int | None = 1000,
    age: float = 1.0,
    new: bool = False,
) -> Change:
    def one(v: str, published: datetime) -> VersionSnapshot:
        return VersionSnapshot(
            ref=PackageVersionRef(ecosystem="npm", name=name, version=v),
            publish=PublishInfo(published_at=published),
            manifest={},
            artifact=ArtifactRef(
                url=url(name, v), integrity=sri_sha512(body(name, v)), unpacked_size=size
            ),
        )

    base = None if new else one("1.0.0", AS_OF - timedelta(days=90))
    return Change(new=one(version, AS_OF - age * HOUR), previous=base)


def world(tmp_path: Path, router: Router, runs: dict[str, list[Change]]) -> DataDir:
    data = DataDir(tmp_path)
    for run_id, changes in runs.items():
        data.run_dir(run_id).mkdir(parents=True)
        write_jsonl(data.run_dir(run_id) / "changes.jsonl", changes)
        for change in changes:
            ref = change.new.ref
            router.add_bytes(url(ref.name, ref.version), body(ref.name, ref.version))
    return data


def recorded(data: DataDir, run_id: str) -> set[str]:
    path = data.run_dir(run_id) / STATIC_SNAPSHOT
    return {e.url for e in Snapshot.load(path).entries.values()} if path.exists() else set()


def run(data: DataDir, router: Router, *run_ids: str, **options: object) -> Prefetched:
    return prefetch(data, run_ids, client=router.client, workers=1, **options)  # type: ignore[arg-type]


def test_small_versions_of_every_run_then_larger_new_packages(
    tmp_path: Path, router: Router
) -> None:
    over = CAPTURE_MAX_UNPACKED + 1
    newer = [release("b-big", size=over, age=2, new=True), release("b-small", age=2)]
    older = [
        release("a-update", size=over, age=30),  # not a new package: its own stages fetch it
        release("a-huge", size=CAPTURE_LARGE_MAX_UNPACKED + 1, new=True),
        release("a-unknown", size=None, new=True),
        release("a-big", "1.0.2", size=CAPTURE_LARGE_MAX_UNPACKED),  # an update of a new package
        release("a-big", size=over, new=True),
        release("a-small", size=CAPTURE_MAX_UNPACKED),
    ]
    data = world(tmp_path, router, {B: newer, A: older})
    done = run(data, router, B, A)
    # The run with the oldest release first, whatever order it is given; no diff base at all.
    assert router.requests == [
        url("a-small"),
        url("b-small"),
        url("a-big", "1.0.2"),
        url("a-big"),
        url("b-big"),
    ]
    assert recorded(data, A) == {url("a-small"), url("a-big", "1.0.2"), url("a-big")}
    assert recorded(data, B) == {url("b-small"), url("b-big")}
    assert (done.fetched, done.failed, done.skipped, done.stored) == (5, 0, 0, 0)
    # What still has no tarball ages a run (`collect`); one that has them all doesn't.
    assert done.oldest == {A: AS_OF - 30 * HOUR, B: None}
    # Nothing is analysed, and the next pass has nothing to do.
    assert {p.name for p in data.run_dir(A).iterdir()} == {"changes.jsonl", STATIC_SNAPSHOT}
    router.requests.clear()
    again = run(data, router, A, B)
    assert router.requests == [] and (again.stored, again.fetched) == (5, 0)


def test_a_package_that_floods_the_large_band_gets_its_share_only(
    tmp_path: Path, router: Router
) -> None:
    size = CAPTURE_MAX_UNPACKED + 1
    flood = [release("flood", f"1.0.{n}", size=size, new=n == 1) for n in range(1, 15)]
    data = world(tmp_path, router, {A: flood})
    assert run(data, router, A).fetched == CAPTURE_LARGE_TURN
    assert len(router.requests) == CAPTURE_LARGE_TURN


def test_a_tarball_another_run_stored_is_recorded_not_fetched(
    tmp_path: Path, router: Router
) -> None:
    changes = [release("shared"), release("mine")]
    data = world(tmp_path, router, {A: changes[:1], B: changes})
    artifact = changes[0].new.artifact
    assert artifact is not None
    capture_run(
        data, A, [CaptureTarget(ref="shared@1.0.1", artifact=artifact)], client=router.client()
    )
    router.requests.clear()
    done = run(data, router, B)
    assert router.requests == [url("mine")] and (done.stored, done.fetched) == (1, 1)
    assert recorded(data, B) == {url("shared"), url("mine")}  # retention keeps it for B too
    entries = Snapshot.load(data.run_dir(A) / CAPTURE_SNAPSHOT).entries
    # Its blob gone (pruned with the other run), it is fetched again.
    sha = entries[request_key(url("shared"), None)].sha256
    (tmp_path / "blobs" / sha[:2] / f"{sha}.zst").unlink()
    router.requests.clear()
    assert run(data, router, B).fetched == 1 and router.requests == [url("shared")]


def test_what_npm_refuses_is_not_asked_again_and_a_network_failure_is(
    tmp_path: Path, router: Router
) -> None:
    data = world(tmp_path, router, {A: [release("gone", age=50), release("flaky", age=40)]})
    router.add_bytes(url("gone"), b"", status=404)
    router.offline.add(url("flaky"))
    done = run(data, router, A)
    assert (done.fetched, done.failed, done.transient) == (0, 2, 1)
    assert router.requests == [url("gone"), url("flaky"), url("flaky")]
    assert done.oldest == {A: AS_OF - 40 * HOUR}  # no wait brings the refused one back
    router.offline.clear()
    router.requests.clear()
    assert run(data, router, A).fetched == 1 and router.requests == [url("flaky")]


def test_a_tarball_with_another_digest_is_not_recorded(tmp_path: Path, router: Router) -> None:
    data = world(tmp_path, router, {A: [release("swapped")]})
    router.add_bytes(url("swapped"), body("something-else"))
    assert run(data, router, A).failed == 1 and recorded(data, A) == set()


def test_it_stops_at_the_ticks_time(tmp_path: Path, router: Router) -> None:
    data = world(tmp_path, router, {A: [release(f"p{n}", age=9 - n) for n in range(4)]})
    done = run(data, router, A, halt=lambda: "time" if len(router.requests) >= 2 else None)
    assert (done.fetched, done.skipped, done.why) == (2, 2, "time")
    assert recorded(data, A) == {url("p0"), url("p1")}
    assert done.oldest == {A: AS_OF - 7 * HOUR}
    assert "2 left to the stages (time)" in done.describe()


def test_it_leaves_the_disk_its_room(tmp_path: Path, router: Router, free_disk: Disk) -> None:
    big = release("big", size=CAPTURE_MAX_UNPACKED + 1, new=True)
    data = world(tmp_path, router, {A: [release("small"), big]})
    free_disk.free = PREFETCH_FLOOR - 1
    done = run(data, router, A)
    assert (done.fetched, done.skipped, done.why) == (0, 2, "disk") and router.requests == []
    free_disk.free = CAPTURE_LARGE_FLOOR - 1
    done = run(data, router, A)
    assert (done.fetched, done.skipped) == (1, 1) and router.requests == [url("small")]


def test_a_full_disk_ends_it_with_what_it_has_recorded(
    tmp_path: Path, router: Router, free_disk: Disk
) -> None:
    data = world(tmp_path, router, {A: [release("one"), release("two"), release("three")]})
    plenty = 10 * CAPTURE_LARGE_FLOOR
    # Read before each download, and by the blob store before each write.
    free_disk.readings = [plenty, plenty, plenty, BLOB_FLOOR - 1]
    with pytest.raises(DiskSpaceError):
        run(data, router, A)
    assert recorded(data, A) == {url("one")} and url("three") not in router.requests


def test_a_damaged_record_of_an_earlier_pass_is_written_anew(
    tmp_path: Path, router: Router
) -> None:
    data = world(tmp_path, router, {A: [release("one")]})
    (data.run_dir(A) / STATIC_SNAPSHOT).write_text("{")
    assert run(data, router, A).fetched == 1 and recorded(data, A) == {url("one")}


@pytest.mark.parametrize("damage", ["cut", "bytes", "missing", "zst"])
def test_a_run_that_cannot_be_read_does_not_stop_the_others(
    tmp_path: Path, router: Router, damage: str
) -> None:
    """Review of decision 0056: one damaged `changes.jsonl` raised out of the plan, every tick, and
    no run's tarballs were fetched."""
    data = world(tmp_path, router, {A: [release("a1"), release("a2")], B: [release("b", age=5)]})
    changes = data.run_dir(A) / "changes.jsonl"
    whole = changes.read_bytes()
    if damage == "cut":
        changes.write_bytes(whole[:-40])
    elif damage == "bytes":
        changes.write_bytes(whole[:-40] + b"\xff\xfe\n")
    else:
        changes.unlink()
        if damage == "zst":
            (data.run_dir(A) / "changes.jsonl.zst").write_bytes(b"not a zstd frame")
    done = run(data, router, A, B)
    assert router.requests == [url("b")] and recorded(data, B) == {url("b")}
    assert (done.fetched, done.runs, list(done.unread)) == (1, 2, [A])
    # It ages by its own date (`collect.waits_since`), as before the pass knew any better.
    assert A not in done.oldest and done.oldest[B] is None
    assert f"{A} not read (" in done.describe()


def test_a_full_disk_while_planning_is_not_one_runs_failure(
    tmp_path: Path, router: Router, monkeypatch: pytest.MonkeyPatch
) -> None:
    def full(*_: object) -> None:
        raise DiskSpaceError("full")

    data = world(tmp_path, router, {A: [release("a")]})
    monkeypatch.setattr("kitsunox.stages.prefetch.plan_run", full)
    with pytest.raises(DiskSpaceError):
        run(data, router, A)
