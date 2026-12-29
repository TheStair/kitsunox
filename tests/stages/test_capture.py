"""The capture of small versions Stage 1 drops (decision 0024): which versions, fetched and
verified as data into the blob store, recorded in `capture-snapshot.json`; network failures
retried once; a full disk stops it."""

import hashlib
from datetime import timedelta
from pathlib import Path

import httpx
import pytest

from conftest import AS_OF, Disk, Router, TarEntry, make_tar_gz, sri_sha512
from kitsunox.core.models import (
    ArtifactRef,
    Candidate,
    Change,
    PackageVersionRef,
    PublishInfo,
    StageDecision,
    VersionSnapshot,
)
from kitsunox.core.run import CAPTURE_LARGE_SNAPSHOT, CAPTURE_SNAPSHOT, STAGE_SNAPSHOTS, DataDir
from kitsunox.ecosystems.npm.registry import REGISTRY_URL
from kitsunox.stages.capture import (
    CAPTURE_INFO,
    CAPTURE_LARGE_FLOOR,
    CAPTURE_LARGE_MAX_BYTES,
    CAPTURE_LARGE_MAX_UNPACKED,
    CAPTURE_LARGE_RUN_BYTES,
    CAPTURE_LARGE_TURN,
    CAPTURE_MAX_BYTES,
    CAPTURE_MAX_UNPACKED,
    NO_DIGEST,
    CaptureResult,
    CaptureTarget,
    Skipped,
    capture_run,
    capture_targets,
    read_triage,
)
from kitsunox.stages.ingest import write_jsonl
from kitsunox.util import disk
from kitsunox.util.disk import DiskSpaceError
from kitsunox.util.http import Snapshot, request_key

RUN = "20261027T120000Z-npm"


def url(name: str, version: str = "1.0.1") -> str:
    return f"{REGISTRY_URL}/{name}/-/{name}-{version}.tgz"


def snapshot(
    name: str,
    version: str,
    *,
    size: int | None = 1000,
    artifact: bool = True,
    integrity: str | None = "sha512-AAAA",
) -> VersionSnapshot:
    return VersionSnapshot(
        ref=PackageVersionRef(ecosystem="npm", name=name, version=version),
        publish=PublishInfo(published_at=AS_OF - timedelta(minutes=30)),
        manifest={},
        artifact=ArtifactRef(url=url(name, version), integrity=integrity, unpacked_size=size)
        if artifact
        else None,
    )


def candidate(
    name: str,
    version: str = "1.0.1",
    *,
    size: int | None = 1000,
    forwarded: bool = False,
    artifact: bool = True,
    integrity: str | None = "sha512-AAAA",
    previous: VersionSnapshot | None = None,
) -> Candidate:
    new = snapshot(name, version, size=size, artifact=artifact, integrity=integrity)
    decision = StageDecision(
        stage="triage", forwarded=forwarded, reason="new package" if forwarded else "no signal"
    )
    return Candidate(change=Change(new=new, previous=previous), history=(decision,))


def target(
    name: str,
    body: bytes | None = None,
    *,
    integrity: str | None = None,
    size: int | None = None,
    large: bool = False,
    base_of: str | None = None,
) -> CaptureTarget:
    digest = integrity if integrity is not None else (sri_sha512(body) if body else None)
    artifact = ArtifactRef(url=url(name), integrity=digest, unpacked_size=size)
    return CaptureTarget(ref=f"{name}@1.0.1", artifact=artifact, large=large, base_of=base_of)


def small(targets: tuple[CaptureTarget, ...]) -> list[CaptureTarget]:
    return [t for t in targets if not t.large]


def tarball(text: str) -> bytes:
    return make_tar_gz([TarEntry("package/index.js", text.encode())])


def test_targets_are_the_small_versions_of_packages_stage1_dropped() -> None:
    candidates = [
        candidate("quiet"),
        candidate("quiet", "1.0.2"),  # two versions of a dropped package: both
        candidate("read", "1.0.0"),  # not forwarded, but its package goes to Stage 2 whole
        candidate("read", "1.0.1", forwarded=True),
        candidate("edge", size=CAPTURE_MAX_UNPACKED),  # exactly 1 MiB: captured
        candidate("large", size=CAPTURE_LARGE_MAX_UNPACKED + 1),
        candidate("unknown", size=None),
        candidate("no-artifact", artifact=False),
        candidate("unverifiable", integrity=None),  # a target; the capture records why not
        candidate("quiet"),  # the same tarball twice: once
    ]
    targets = capture_targets(candidates)
    assert [t.ref for t in targets] == [
        "quiet@1.0.1",
        "quiet@1.0.2",
        "edge@1.0.1",
        "unverifiable@1.0.1",
    ]
    assert targets[0].artifact.url == url("quiet")
    assert capture_targets(candidates, max_unpacked=999, large_max_unpacked=999) == ()


def test_targets_add_the_diff_bases_of_captured_updates() -> None:
    """W10: each captured update's `change.previous`, at most 1 MiB declared too, after the
    versions; a tarball URL once (a base that is itself a captured version is that target)."""
    candidates = [
        candidate("upd", previous=snapshot("upd", "1.0.0")),
        candidate("chain", "1.0.0", previous=snapshot("chain", "0.9.0")),
        candidate("chain", "1.0.1", previous=snapshot("chain", "1.0.0")),  # base is a target
        candidate(
            "big-base", previous=snapshot("big-base", "1.0.0", size=CAPTURE_LARGE_MAX_UNPACKED + 1)
        ),
        candidate("unsized-base", previous=snapshot("unsized-base", "1.0.0", size=None)),
        candidate(
            "no-base-artifact", previous=snapshot("no-base-artifact", "1.0.0", artifact=False)
        ),
        candidate("big", size=CAPTURE_LARGE_MAX_UNPACKED + 1, previous=snapshot("big", "1.0.0")),
        candidate("read", forwarded=True),
        candidate("read", "1.0.2", previous=snapshot("read", "1.0.1")),  # Stage 2 reads it
        candidate("twice", previous=snapshot("upd", "1.0.0")),  # a base already listed
    ]
    targets = capture_targets(candidates)
    assert [(t.ref, t.base_of) for t in targets] == [
        ("upd@1.0.1", None),
        ("chain@1.0.0", None),
        ("chain@1.0.1", None),
        ("big-base@1.0.1", None),
        ("unsized-base@1.0.1", None),
        ("no-base-artifact@1.0.1", None),
        ("twice@1.0.1", None),
        ("upd@1.0.0", "upd@1.0.1"),
        ("chain@0.9.0", "chain@1.0.0"),
    ]
    assert targets[-1].artifact.url == url("chain", "0.9.0")
    assert [t.ref for t in capture_targets(candidates, bases=False)] == [
        t.ref for t in targets if t.base_of is None
    ]


def test_the_large_band_follows_the_small_one_smallest_first_versions_before_bases() -> None:
    """Decision 0024 addendum: 1 to 16 MiB declared. A version, a base over 1 MiB (even a small
    version's), and a small base of a large version are all the band's."""
    one = CAPTURE_MAX_UNPACKED
    candidates = [
        candidate("big", size=9 * one, previous=snapshot("big", "1.0.0", size=8 * one)),
        candidate("read", size=2 * one, forwarded=True),
        candidate("grew", size=one + 1, previous=snapshot("grew", "1.0.0", size=one)),
        candidate("shrank", size=one, previous=snapshot("shrank", "1.0.0", size=one + 5)),
        candidate("top", size=CAPTURE_LARGE_MAX_UNPACKED),
        candidate("over", size=CAPTURE_LARGE_MAX_UNPACKED + 1),
        candidate("quiet", previous=snapshot("quiet", "1.0.0")),
        # The same tarball a small version's base and a large version's: the small band's.
        candidate("quiet", "1.0.2", size=2 * one, previous=snapshot("quiet", "1.0.0")),
    ]
    targets = capture_targets(candidates)
    assert [(t.ref, t.base_of, t.large) for t in targets] == [
        ("shrank@1.0.1", None, False),
        ("quiet@1.0.1", None, False),
        ("quiet@1.0.0", "quiet@1.0.1", False),
        ("grew@1.0.1", None, True),
        ("quiet@1.0.2", None, True),
        ("big@1.0.1", None, True),
        ("top@1.0.1", None, True),
        ("grew@1.0.0", "grew@1.0.1", True),
        ("shrank@1.0.0", "shrank@1.0.1", True),
        ("big@1.0.0", "big@1.0.1", True),
    ]
    assert capture_targets(candidates[::-1])[3:] == targets[3:]  # not the feed's order


def test_a_package_with_many_large_versions_waits_its_turn() -> None:
    """The declared size is the publisher's word, so many versions of one package that declare
    little must not take the whole of the band's budget or time."""
    one, turn = CAPTURE_MAX_UNPACKED, CAPTURE_LARGE_TURN
    flood = [
        candidate("flood", f"1.0.{n}", size=one + n, previous=snapshot("flood", f"0.{n}.0"))
        for n in range(1, 2 * turn + 2)
    ]
    others = [candidate(n, size=9 * one, previous=snapshot(n, "1.0.0", size=8 * one)) for n in "xy"]
    versions = [t.ref for t in capture_targets([*flood, *others]) if t.base_of is None]
    first = [f"flood@1.0.{n}" for n in range(1, 2 * turn + 2)]
    rest = ["x@1.0.1", "y@1.0.1"]
    assert versions == [*first[:turn], *rest, *first[turn:]]
    bases = [t.ref for t in capture_targets([*flood, *others]) if t.base_of is not None]
    assert bases[turn : turn + 2] == ["x@1.0.0", "y@1.0.0"] and len(bases) == len(versions)


def test_targets_can_be_read_back_from_stage1_output(tmp_path: Path) -> None:
    candidates = [candidate("quiet"), candidate("read", forwarded=True)]
    write_jsonl(tmp_path / "triage.jsonl", candidates)
    assert capture_targets(read_triage(tmp_path)) == capture_targets(candidates)


def test_a_tarball_is_fetched_verified_and_recorded(tmp_path: Path, router: Router) -> None:
    data = DataDir(tmp_path)
    data.run_dir(RUN).mkdir(parents=True)
    good, corrupt = tarball("module.exports = 1\n"), tarball("module.exports = 2\n")
    router.add_bytes(url("good"), good)
    router.add_bytes(url("corrupt"), corrupt)  # served, but not what the digest says
    targets = [
        target("good", good),
        target("corrupt", integrity=sri_sha512(b"something else")),
        target("gone", b"x"),  # 404: deleted already
        target("unverifiable"),  # no digest: never requested
    ]

    result = capture_run(data, RUN, targets, client=router.client())

    assert (result.targets, result.captured, result.captured_bytes) == (4, 1, len(good))
    assert result.retried == 0 and result.network_failures == 0
    reasons = {f.ref: f.reason for f in result.failed}
    assert reasons["corrupt@1.0.1"].startswith("IntegrityError")
    assert reasons["gone@1.0.1"] == "HTTP 404"
    assert reasons["unverifiable@1.0.1"] == NO_DIGEST
    assert url("unverifiable") not in router.requests
    run_dir = data.run_dir(RUN)
    snapshot = Snapshot.load(run_dir / CAPTURE_SNAPSHOT)
    entry = snapshot.entries[request_key(url("good"), None)]
    assert entry.sha256 == hashlib.sha256(good).hexdigest() and entry.size == len(good)
    assert data.blobs.get(entry.sha256) == good  # stored as fetched, never extracted
    assert request_key(url("corrupt"), None) not in snapshot.entries  # not the real tarball
    assert snapshot.entries[request_key(url("gone"), None)].status == 404
    assert CaptureResult.load_json((run_dir / CAPTURE_INFO).read_bytes()) == result
    line = result.describe()
    assert line.startswith("capture: 1 of 4 tarballs of small versions Stage 1 dropped"), line
    assert "3 not captured (0 on the network after a retry; capture.json)" in line
    assert CAPTURE_SNAPSHOT in STAGE_SNAPSHOTS  # retention keeps its blobs by class

    assert (result.bases, result.bases_captured, result.bases_bytes) == (0, 0, 0)

    # A later run reuses the stored tarball through the immutable index: no request.
    router.requests.clear()
    data.run_dir("later").mkdir()
    again = capture_run(data, "later", [target("good", good)], client=router.client())
    assert again.captured == 1 and router.requests == []


def test_a_body_over_the_size_limit_is_refused_unstored(tmp_path: Path, router: Router) -> None:
    # The declared unpacked size is the publisher's word: a tarball much larger than it says
    # is not fetched whole or stored, even when its (also publisher-given) digest matches.
    data = DataDir(tmp_path)
    data.run_dir(RUN).mkdir(parents=True)
    small, big = b"s" * 4096, b"b" * 4097
    router.add_bytes(url("small"), small)
    router.add_bytes(url("big"), big)
    targets = [target("small", small), target("big", big)]

    result = capture_run(data, RUN, targets, client=router.client(), max_bytes=4096)

    assert (result.captured, result.captured_bytes) == (1, len(small))
    (failure,) = result.failed
    assert failure.ref == "big@1.0.1" and "exceeds 4096 bytes" in failure.reason
    assert not failure.transient and result.retried == 0
    snapshot = Snapshot.load(data.run_dir(RUN) / CAPTURE_SNAPSHOT)
    assert request_key(url("big"), None) not in snapshot.entries
    assert not data.blobs.exists(hashlib.sha256(big).hexdigest())
    assert CAPTURE_MAX_UNPACKED < CAPTURE_MAX_BYTES <= 8 * CAPTURE_MAX_UNPACKED


def test_network_failures_are_retried_once_then_recorded(tmp_path: Path, router: Router) -> None:
    data = DataDir(tmp_path)
    data.run_dir(RUN).mkdir(parents=True)
    body = tarball("ok\n")
    router.add_bytes(url("flaky"), body)
    router.add_bytes(url("down"), body)
    router.add_bytes(url("busy"), body, status=503)
    router.offline.update({url("flaky"), url("down")})
    calls: dict[str, int] = {}
    handler = router.handler

    def back_online_for_the_retry(request: httpx.Request) -> httpx.Response:
        target_url = str(request.url)
        calls[target_url] = calls.get(target_url, 0) + 1
        if target_url == url("flaky") and calls[target_url] == 2:
            router.offline.discard(target_url)
        return handler(request)

    router.handler = back_online_for_the_retry  # type: ignore[method-assign]
    targets = [target("flaky", body), target("down", body), target("busy", body)]
    result = capture_run(data, RUN, targets, client=router.client())

    assert result.retried == 3 and result.captured == 1
    assert {f.ref for f in result.failed} == {"down@1.0.1", "busy@1.0.1"}
    assert all(f.transient for f in result.failed) and result.network_failures == 2
    assert calls == {url("flaky"): 2, url("down"): 2, url("busy"): 2}  # exactly one retry
    assert "2 not captured (2 on the network after a retry" in result.describe()


def test_a_full_disk_stops_the_capture_and_propagates(
    tmp_path: Path, router: Router, free_disk: Disk
) -> None:
    data = DataDir(tmp_path)
    data.run_dir(RUN).mkdir(parents=True)
    bodies = {name: tarball(name) for name in ("a", "b", "c")}
    for name, body in bodies.items():
        router.add_bytes(url(name), body)
    free_disk.free = disk.BLOB_FLOOR - 1
    targets = [target(name, body) for name, body in bodies.items()]
    with pytest.raises(DiskSpaceError):
        capture_run(data, RUN, targets, workers=1, client=router.client())
    assert router.requests == [url("a")]  # the rest were not started
    run_dir = data.run_dir(RUN)
    assert not (run_dir / CAPTURE_SNAPSHOT).exists() and not (run_dir / CAPTURE_INFO).exists()


def test_a_seed_is_served_and_kept(tmp_path: Path, router: Router) -> None:
    data = DataDir(tmp_path)
    data.run_dir(RUN).mkdir(parents=True)
    body = tarball("seeded\n")
    router.add_bytes(url("kept"), body)
    capture_run(data, RUN, [target("kept", body)], client=router.client())
    seed = Snapshot.load(data.run_dir(RUN) / CAPTURE_SNAPSHOT)
    router.requests.clear()
    result = capture_run(data, RUN, [target("kept", body)], client=router.client(), seed=seed)
    assert result.captured == 1 and router.requests == []
    assert Snapshot.load(data.run_dir(RUN) / CAPTURE_SNAPSHOT) == seed


MIB = 1 << 20


def large_run(tmp_path: Path, router: Router, names: str) -> tuple[DataDir, dict[str, bytes]]:
    """A run, and a served tarball for each letter of `names`."""
    data = DataDir(tmp_path)
    data.run_dir(RUN).mkdir(parents=True)
    bodies = {name: tarball(name) for name in names}
    for name, body in bodies.items():
        router.add_bytes(url(name), body)
    return data, bodies


def test_the_large_band_is_recorded_and_counted_apart(tmp_path: Path, router: Router) -> None:
    data, bodies = large_run(tmp_path, router, "sab")
    targets = [
        target("s", bodies["s"], size=1000),
        target("a", bodies["a"], size=2 * MIB, large=True),
        target("gone", b"x", size=3 * MIB, large=True),
        target("b", bodies["b"], size=2 * MIB, large=True, base_of="a@1.0.1"),
    ]
    result = capture_run(data, RUN, targets, client=router.client())
    run_dir = data.run_dir(RUN)
    assert (result.targets, result.captured, result.failed) == (1, 1, ())
    large = result.large
    assert (large.targets, large.captured, large.bases, large.bases_captured) == (3, 2, 1, 1)
    assert large.captured_bytes == len(bodies["a"]) + len(bodies["b"])
    assert [f.ref for f in large.failed] == ["gone@1.0.1"] and large.skipped == {}
    kept = Snapshot.load(run_dir / CAPTURE_SNAPSHOT).entries
    assert {e.url for e in kept.values()} == {url("s")}
    entries = Snapshot.load(run_dir / CAPTURE_LARGE_SNAPSHOT).entries
    assert {e.url for e in entries.values() if e.status == 200} == {url("a"), url("b")}
    assert CAPTURE_LARGE_SNAPSHOT in STAGE_SNAPSHOTS
    assert CaptureResult.load_json((run_dir / CAPTURE_INFO).read_bytes()) == result
    assert "; 2 of 3 of 1 to 16 MiB (1 of 1 bases, 0.0 MB), 1 not captured" in result.describe()
    # A `capture.json` from before the band still reads.
    assert CaptureResult.model_validate(result.model_dump(exclude={"large"})).large.targets == 0


def test_the_run_budget_takes_the_smallest_and_counts_the_rest(
    tmp_path: Path, router: Router
) -> None:
    """In declared bytes. A base goes with its version, and after every version."""
    data, bodies = large_run(tmp_path, router, "abcxyz")
    sized = {"a": 2, "b": 3, "c": 9}
    targets = [target(n, bodies[n], size=s * MIB, large=True) for n, s in sized.items()]
    targets += [
        target("x", bodies["x"], size=2 * MIB, large=True, base_of="a@1.0.1"),
        target("y", bodies["y"], size=2 * MIB, large=True, base_of="c@1.0.1"),
        target("z", bodies["z"], size=4 * MIB, large=True, base_of="b@1.0.1"),
    ]
    result = capture_run(data, RUN, targets, client=router.client(), large_run_bytes=8 * MIB)
    assert set(router.requests) == {url("a"), url("b"), url("x")}
    assert result.large.captured == 3
    assert result.large.skipped == {"budget": Skipped(versions=1, bases=2, declared=15 * MIB)}
    assert "3 skipped (budget 3)" in result.describe()


def test_a_tarball_stored_already_costs_no_budget(tmp_path: Path, router: Router) -> None:
    """Most bases are an earlier run's captures: recorded again (so kept, and in the ledger)
    without a request."""
    data, bodies = large_run(tmp_path, router, "ab")
    base = target("b", bodies["b"], size=5 * MIB, large=True)
    capture_run(data, RUN, [base], client=router.client())
    router.requests.clear()
    data.run_dir("later").mkdir()
    targets = [
        target("a", bodies["a"], size=2 * MIB, large=True),
        base.model_copy(update={"base_of": "a@1.0.1"}),
    ]
    result = capture_run(data, "later", targets, client=router.client(), large_run_bytes=2 * MIB)
    assert result.large.captured == 2 and result.large.skipped == {}
    assert router.requests == [url("a")]
    entries = Snapshot.load(data.run_dir("later") / CAPTURE_LARGE_SNAPSHOT).entries
    assert request_key(url("b"), None) in entries


def test_the_large_band_yields_to_the_disk_and_to_the_clock(
    tmp_path: Path, router: Router, free_disk: Disk
) -> None:
    """Neither stops the small band, the run or (well above it) the stages' own floor."""
    data, bodies = large_run(tmp_path, router, "sab")
    targets = [
        target("s", bodies["s"], size=1000),
        target("a", bodies["a"], size=2 * MIB, large=True),
        target("b", bodies["b"], size=3 * MIB, large=True),
    ]
    free_disk.free = CAPTURE_LARGE_FLOOR - 1
    result = capture_run(data, RUN, targets, client=router.client())
    assert result.captured == 1 and router.requests == [url("s")]
    assert result.large.skipped == {"disk": Skipped(versions=2, bases=0, declared=5 * MIB)}
    assert CAPTURE_LARGE_FLOOR >= 5 * disk.BLOB_FLOOR

    free_disk.free = CAPTURE_LARGE_FLOOR
    result = capture_run(data, RUN, targets, client=router.client(), large_seconds=0)
    assert result.large.skipped == {"time": Skipped(versions=2, bases=0, declared=5 * MIB)}
    assert router.requests == [url("s")]
    assert capture_run(data, RUN, targets, client=router.client()).large.captured == 2


def test_a_stored_tarball_is_recorded_whatever_the_disk_and_the_clock(
    tmp_path: Path, router: Router, free_disk: Disk
) -> None:
    """It takes neither space nor a download. Skipped, it would lose its only reference when a
    run's stages are redone from an empty snapshot, and the next prune would delete it."""
    data, bodies = large_run(tmp_path, router, "abn")
    stored = [target(n, bodies[n], size=2 * MIB, large=True) for n in "ab"]
    capture_run(data, RUN, stored, client=router.client())
    path = data.run_dir(RUN) / CAPTURE_LARGE_SNAPSHOT
    first = Snapshot.load(path)
    router.requests.clear()
    targets = [target("n", bodies["n"], size=MIB + 1, large=True), *stored]
    for free, seconds, why in ((CAPTURE_LARGE_FLOOR - 1, 300.0, "disk"), (1 << 50, 0.0, "time")):
        free_disk.free = free
        again = capture_run(data, RUN, targets, client=router.client(), large_seconds=seconds)
        assert again.large.captured == 2 and router.requests == []
        assert again.large.skipped == {why: Skipped(versions=1, bases=0, declared=MIB + 1)}
        assert Snapshot.load(path) == first


@pytest.mark.parametrize("damage", ["truncated", "missing"])
def test_an_unreadable_blob_costs_only_its_own_target(
    tmp_path: Path, router: Router, damage: str
) -> None:
    """In either band. It is not recorded, so nothing takes it for a captured tarball."""
    data, bodies = large_run(tmp_path, router, "stab")
    targets = [
        target(n, bodies[n], size=(2 if large else 1) * MIB, large=large)
        for n, large in (("s", False), ("t", False), ("a", True), ("b", True))
    ]
    run_dir = data.run_dir(RUN)
    capture_run(data, RUN, targets, client=router.client())
    seeds = [Snapshot.load(run_dir / n) for n in (CAPTURE_SNAPSHOT, CAPTURE_LARGE_SNAPSHOT)]
    for name in "sa":
        sha = hashlib.sha256(bodies[name]).hexdigest()
        blob = data.blobs.root / sha[:2] / f"{sha}.zst"
        if damage == "truncated":
            blob.write_bytes(blob.read_bytes()[:-6])
        else:
            blob.unlink()
    result = capture_run(
        data, RUN, targets, client=router.client(), seed=seeds[0], large_seed=seeds[1]
    )
    assert (result.captured, result.large.captured) == (1, 1)
    assert [f.ref for f in (*result.failed, *result.large.failed)] == ["s@1.0.1", "a@1.0.1"]
    for file, kept in ((CAPTURE_SNAPSHOT, "t"), (CAPTURE_LARGE_SNAPSHOT, "b")):
        entries = Snapshot.load(run_dir / file).entries
        assert set(entries) == {request_key(url(kept), None)}


def test_an_error_in_the_large_band_keeps_the_small_bands_capture(
    tmp_path: Path, router: Router, monkeypatch: pytest.MonkeyPatch
) -> None:
    data, bodies = large_run(tmp_path, router, "sab")
    targets = [
        target("s", bodies["s"], size=1000),
        target("a", bodies["a"], size=2 * MIB, large=True),
        target("b", bodies["b"], size=3 * MIB, large=True),
    ]
    asked: list[Path] = []

    def free_bytes(path: Path) -> int:
        if path == data.root:  # the band's own question, not the blob store's
            asked.append(path)
            if len(asked) == 2:
                raise OSError("statvfs failed")
        return 1 << 50

    monkeypatch.setattr(disk, "free_bytes", free_bytes)
    result = capture_run(data, RUN, targets, workers=1, client=router.client())
    assert result.captured == 1 and result.large.targets == 2
    assert result.large.error == "OSError: statvfs failed"
    assert "; 1 to 16 MiB: FAILED (OSError: statvfs failed)" in result.describe()
    run_dir = data.run_dir(RUN)
    assert request_key(url("s"), None) in Snapshot.load(run_dir / CAPTURE_SNAPSHOT).entries
    # What the band had fetched stays recorded.
    large = Snapshot.load(run_dir / CAPTURE_LARGE_SNAPSHOT).entries
    assert set(large) == {request_key(url("a"), None)}
    assert CaptureResult.load_json((run_dir / CAPTURE_INFO).read_bytes()) == result


def test_the_large_bands_size_limit_is_its_own(tmp_path: Path, router: Router) -> None:
    data, _ = large_run(tmp_path, router, "")
    body = b"b" * 4097
    for name in ("s", "a"):
        router.add_bytes(url(name), body)
    targets = [target("s", body, size=1000), target("a", body, size=2 * MIB, large=True)]
    result = capture_run(data, RUN, targets, client=router.client(), max_bytes=4096)
    assert (result.captured, result.large.captured) == (0, 1)
    assert CAPTURE_LARGE_MAX_UNPACKED == 16 * MIB
    assert CAPTURE_LARGE_MAX_UNPACKED < CAPTURE_LARGE_MAX_BYTES < CAPTURE_LARGE_RUN_BYTES


def test_a_large_seed_is_served_and_kept(tmp_path: Path, router: Router) -> None:
    data, bodies = large_run(tmp_path, router, "a")
    targets = [target("a", bodies["a"], size=2 * MIB, large=True)]
    capture_run(data, RUN, targets, client=router.client())
    seed = Snapshot.load(data.run_dir(RUN) / CAPTURE_LARGE_SNAPSHOT)
    router.requests.clear()
    again = capture_run(data, RUN, targets, client=router.client(), large_seed=seed)
    assert again.large.captured == 1 and router.requests == []
    assert Snapshot.load(data.run_dir(RUN) / CAPTURE_LARGE_SNAPSHOT) == seed


def test_bases_are_fetched_recorded_and_counted_apart(tmp_path: Path, router: Router) -> None:
    data = DataDir(tmp_path)
    data.run_dir(RUN).mkdir(parents=True)
    new, old = tarball("module.exports = 2\n"), tarball("module.exports = 1\n")
    router.add_bytes(url("upd"), new)
    router.add_bytes(url("upd", "1.0.0"), old)
    previous = snapshot("upd", "1.0.0", integrity=sri_sha512(old))
    update = candidate("upd", integrity=sri_sha512(new), previous=previous)
    gone = candidate("gone", previous=snapshot("gone", "1.0.0", integrity=sri_sha512(b"x")))
    targets = capture_targets([update, gone])
    assert [t.base_of for t in targets] == [None, None, "upd@1.0.1", "gone@1.0.1"]

    result = capture_run(data, RUN, targets, client=router.client())

    assert (result.targets, result.captured, result.captured_bytes) == (4, 2, len(new) + len(old))
    assert (result.bases, result.bases_captured, result.bases_bytes) == (2, 1, len(old))
    entries = Snapshot.load(data.run_dir(RUN) / CAPTURE_SNAPSHOT).entries
    assert data.blobs.get(entries[request_key(url("upd", "1.0.0"), None)].sha256) == old
    line = result.describe()
    assert line.startswith(
        "capture: 2 of 4 tarballs of small versions Stage 1 dropped and their diff bases "
        "(1 of 2 bases, 0.0 MB) ("
    ), line
    # A `capture.json` written before the bases were counted still reads.
    old_info = result.model_dump(exclude={"bases", "bases_captured", "bases_bytes"})
    assert CaptureResult.model_validate(old_info).bases == 0
