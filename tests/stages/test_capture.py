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
from kitsunox.core.run import CAPTURE_SNAPSHOT, STAGE_SNAPSHOTS, DataDir
from kitsunox.ecosystems.npm.registry import REGISTRY_URL
from kitsunox.stages.capture import (
    CAPTURE_INFO,
    CAPTURE_MAX_BYTES,
    CAPTURE_MAX_UNPACKED,
    NO_DIGEST,
    CaptureResult,
    CaptureTarget,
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


def target(name: str, body: bytes | None = None, *, integrity: str | None = None) -> CaptureTarget:
    digest = integrity if integrity is not None else (sri_sha512(body) if body else None)
    return CaptureTarget(ref=f"{name}@1.0.1", artifact=ArtifactRef(url=url(name), integrity=digest))


def tarball(text: str) -> bytes:
    return make_tar_gz([TarEntry("package/index.js", text.encode())])


def test_targets_are_the_small_versions_of_packages_stage1_dropped() -> None:
    candidates = [
        candidate("quiet"),
        candidate("quiet", "1.0.2"),  # two versions of a dropped package: both
        candidate("read", "1.0.0"),  # not forwarded, but its package goes to Stage 2 whole
        candidate("read", "1.0.1", forwarded=True),
        candidate("edge", size=CAPTURE_MAX_UNPACKED),  # exactly 1 MiB: captured
        candidate("large", size=CAPTURE_MAX_UNPACKED + 1),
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
    assert capture_targets(candidates, max_unpacked=999) == ()


def test_targets_add_the_diff_bases_of_captured_updates() -> None:
    """W10: each captured update's `change.previous`, at most 1 MiB declared too, after the
    versions; a tarball URL once (a base that is itself a captured version is that target)."""
    candidates = [
        candidate("upd", previous=snapshot("upd", "1.0.0")),
        candidate("chain", "1.0.0", previous=snapshot("chain", "0.9.0")),
        candidate("chain", "1.0.1", previous=snapshot("chain", "1.0.0")),  # base is a target
        candidate(
            "big-base", previous=snapshot("big-base", "1.0.0", size=CAPTURE_MAX_UNPACKED + 1)
        ),
        candidate("unsized-base", previous=snapshot("unsized-base", "1.0.0", size=None)),
        candidate(
            "no-base-artifact", previous=snapshot("no-base-artifact", "1.0.0", artifact=False)
        ),
        candidate("big", size=CAPTURE_MAX_UNPACKED + 1, previous=snapshot("big", "1.0.0")),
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
