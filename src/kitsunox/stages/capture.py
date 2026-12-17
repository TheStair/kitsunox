"""Capture: the tarballs of small releases Stage 1 drops, kept as data for late labels.

Stage 1 sends only some releases on to Stage 2 (on the VM's first 8.5 hours, 2026-12-17, it
dropped 24,383 of 51,169 versions). A dropped release is never read, so when OSV labels one
malicious days later there is nothing left to look at: npm deletes malicious tarballs, often
within hours. After Stage 2, `collect.run_stages` therefore fetches the tarball of every version
that no Stage 2 batch holds (its package had no forwarded version, `triage.batch_forwarded`;
the other versions of a forwarded package are read by Stage 2 already) and whose declared
unpacked size is known and at most `CAPTURE_MAX_UNPACKED` (1 MiB; 14,005 versions and 4.86 GB
unpacked in those 8.5 hours).

Nothing is analysed, extracted or executed: the tarball is fetched as data through the run's
own `HttpFetcher` (record mode, the data directory's blob store, the immutable index, so a
tarball fetched before is not fetched again), its integrity checked against the registry's
digest as Stage 2's fetch does, and the request recorded in `capture-snapshot.json`
(`core.run.CAPTURE_SNAPSHOT`). That is one of `STAGE_SNAPSHOTS`, so retention keeps the blobs
by class like Stage 2's (a tarball of at most 1 MiB for 30 days, decision 0023), and the live
decision ledger takes `tarball` / `tarball_size` from it for versions Stage 2 didn't read. A
tarball whose digest doesn't match is left out of the snapshot. The declared size and the
digest are both the publisher's, so a body over `CAPTURE_MAX_BYTES` (4 MiB) is refused unstored.

Since step 3 (W10, decision 0024 addendum) the capture also fetches the **diff base** of each
captured update: its `change.previous` tarball, when that declares at most `max_unpacked` too.
With both, a dropped version that is labelled later can be replayed offline through the full
analysis (`kitsunox funnel replay`, `evaluation/replay.py`), which is how a gate-1 miss is told
apart as gate-caused or rule-caused. A base is a `CaptureTarget` with `base_of` set; each
tarball URL is fetched once, so a base that is itself a captured version (or the base of
another) is not fetched twice. Both go into `capture-snapshot.json`; `capture.json` counts the
bases apart.

Network failures are retried once, in a second pass after the first, then recorded in
`capture.json` and left: a tarball not there an hour later is most likely gone. A
`DiskSpaceError` stops the capture and propagates, like a stage's. See decision 0024.
"""

from __future__ import annotations

import threading
from collections.abc import Iterable, Iterator, Sequence
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Final

import httpx
from pydantic import Field

from kitsunox.core.models import ArtifactRef, Candidate, Persisted, Record
from kitsunox.core.run import CAPTURE_SNAPSHOT, DataDir
from kitsunox.util.disk import DiskSpaceError
from kitsunox.util.files import atomic_write
from kitsunox.util.hashing import verify_integrity
from kitsunox.util.http import (
    FetchError,
    FetchMode,
    HttpFetcher,
    RetryPolicy,
    Snapshot,
    TransientFetchError,
    request_key,
)

# The largest declared unpacked size captured: the small-tarball class (decision 0023) keeps
# what this fetches for 30 days.
CAPTURE_MAX_UNPACKED: Final = 1 << 20
# The largest body fetched. The declared unpacked size is the publisher's word, and so is the
# digest, so a false size could otherwise bring in a tarball of any size (the fetcher's default
# is 256 MiB, eight at a time in memory). A gzipped tarball of 1 MiB of files is about that
# size at worst, plus tar's 512-byte headers; 4 MiB leaves room. A larger one is not stored.
CAPTURE_MAX_BYTES: Final = 4 << 20
# What the capture of a run did: counts, and every version it could not capture.
CAPTURE_INFO: Final = "capture.json"
# One attempt a pass: a request that failed on the network gets exactly one more, in the
# second pass. The fetcher's usual five attempts with back-off would make an outage cost
# minutes per tarball across thousands of tarballs.
CAPTURE_RETRY: Final = RetryPolicy(max_attempts=1)
NO_DIGEST: Final = "no digest to verify against"


class CaptureTarget(Record):
    """A version whose tarball is to be captured: a dropped version, or the diff base of one
    (`base_of`)."""

    ref: str = Field(description="`name@version` (untrusted package text).")
    artifact: ArtifactRef
    base_of: str | None = Field(
        default=None, description="The captured update (`name@version`) this is the base of."
    )


class CaptureFailure(Record):
    """A version whose tarball was not captured, and why. `transient`: the network failed on
    both passes."""

    ref: str
    url: str
    reason: str
    transient: bool = False


class CaptureResult(Persisted):
    """What a run's capture did (`capture.json`)."""

    targets: int = Field(description="Versions whose tarball was to be captured.")
    captured: int = Field(description="Tarballs fetched (or already stored) and verified.")
    captured_bytes: int = Field(description="Their compressed size, as fetched.")
    retried: int = Field(description="Network failures of the first pass, tried again.")
    failed: tuple[CaptureFailure, ...] = ()
    bases: int = Field(default=0, description="Of `targets`, the diff bases (W10).")
    bases_captured: int = Field(default=0, description="Of `captured`, the diff bases.")
    bases_bytes: int = Field(default=0, description="Of `captured_bytes`, the diff bases'.")

    @property
    def network_failures(self) -> int:
        return sum(f.transient for f in self.failed)

    def describe(self) -> str:
        """For the tick's log line."""
        text = (
            f"capture: {self.captured} of {self.targets} tarballs of small versions Stage 1 dropped"
        )
        if self.bases:
            text += (
                f" and their diff bases ({self.bases_captured} of {self.bases} bases, "
                f"{self.bases_bytes / 1e6:.1f} MB)"
            )
        text += f" ({self.captured_bytes / 1e6:.1f} MB)"
        if self.failed:
            text += (
                f", {len(self.failed)} not captured ({self.network_failures} on the network "
                f"after a retry; {CAPTURE_INFO})"
            )
        return text


def capture_targets(
    candidates: Iterable[Candidate],
    max_unpacked: int = CAPTURE_MAX_UNPACKED,
    *,
    bases: bool = True,
) -> tuple[CaptureTarget, ...]:
    """The versions Stage 2 never reads whose tarball is to be captured, in triage order: every
    version of a package Stage 1 forwarded no version of (`triage.batch_forwarded` holds the
    others), with a known declared unpacked size of at most `max_unpacked`. Then, with `bases`,
    the diff base (`change.previous`) of each of those that is an update, when its declared
    unpacked size is known and at most `max_unpacked` too (`base_of` names the update), in the
    same order. Each tarball URL once (a version first). `candidates` is read once, one at a
    time."""
    forwarded: set[tuple[str, str]] = set()
    small: list[tuple[tuple[str, str], CaptureTarget, CaptureTarget | None]] = []
    for candidate in candidates:
        new = candidate.change.new
        package = (new.ref.ecosystem, new.ref.name)
        if candidate.history and candidate.history[-1].forwarded:
            forwarded.add(package)
            continue
        if new.artifact is not None and _small(new.artifact, max_unpacked):
            ref = f"{new.ref.name}@{new.ref.version}"
            target = CaptureTarget(ref=ref, artifact=new.artifact)
            previous = candidate.change.previous
            base = None
            if (
                bases
                and previous is not None
                and previous.artifact is not None
                and _small(previous.artifact, max_unpacked)
            ):
                base = CaptureTarget(
                    ref=f"{previous.ref.name}@{previous.ref.version}",
                    artifact=previous.artifact,
                    base_of=ref,
                )
            small.append((package, target, base))
    kept = [(target, base) for package, target, base in small if package not in forwarded]
    seen: set[str] = set()
    targets = []
    for target in [t for t, _ in kept] + [b for _, b in kept if b is not None]:
        if target.artifact.url not in seen:
            seen.add(target.artifact.url)
            targets.append(target)
    return tuple(targets)


def _small(artifact: ArtifactRef, max_unpacked: int) -> bool:
    """A known declared unpacked size of at most `max_unpacked`."""
    size = artifact.unpacked_size
    return size is not None and size <= max_unpacked


def read_triage(run_dir: Path) -> Iterator[Candidate]:
    """Stage 1's candidates (`triage.jsonl`), one at a time."""
    with (run_dir / "triage.jsonl").open("rb") as handle:
        for line in handle:
            if line.strip():
                yield Candidate.model_validate_json(line)


def capture_run(
    data: DataDir,
    run_id: str,
    targets: Sequence[CaptureTarget],
    *,
    workers: int = 8,
    client: httpx.Client | None = None,
    seed: Snapshot | None = None,
    max_bytes: int = CAPTURE_MAX_BYTES,
) -> CaptureResult:
    """Fetch and verify `targets`' tarballs into the blob store; write `capture-snapshot.json`
    and `capture.json` into the run directory. A body over `max_bytes` is refused unstored (a
    failure). A `seed` (the run's own earlier capture
    snapshot, when re-scoring) serves what it holds and keeps it. Raises `DiskSpaceError` (and
    writes nothing) if the blob store refuses a write. The caller holds `DataDir.lock()`."""
    run_dir = data.run_dir(run_id)
    snapshot = seed if seed is not None else Snapshot()
    fetcher = HttpFetcher(
        store=data.blobs,
        snapshot=snapshot,
        mode=FetchMode.RECORD,
        immutable_index=data.immutable_index,
        client=client,
        retry=CAPTURE_RETRY,
        max_bytes=max_bytes,
    )
    try:
        outcomes = dict(zip(targets, _fetch_all(fetcher, targets, workers), strict=True))
        again = [t for t, o in outcomes.items() if isinstance(o, CaptureFailure) and o.transient]
        outcomes |= dict(zip(again, _fetch_all(fetcher, again, workers), strict=True))
    finally:
        fetcher.close()
    failed = tuple(o for o in outcomes.values() if isinstance(o, CaptureFailure))
    for target, outcome in outcomes.items():
        if isinstance(outcome, CaptureFailure) and outcome.reason.startswith("IntegrityError"):
            # Recorded as fetched, but it is not the tarball the registry advertised.
            snapshot.entries.pop(request_key(target.artifact.url, None), None)
    sizes = [o for o in outcomes.values() if isinstance(o, int)]
    base_sizes = [o for t, o in outcomes.items() if t.base_of is not None and isinstance(o, int)]
    result = CaptureResult(
        targets=len(targets),
        captured=len(sizes),
        captured_bytes=sum(sizes),
        retried=len(again),
        failed=failed,
        bases=sum(t.base_of is not None for t in targets),
        bases_captured=len(base_sizes),
        bases_bytes=sum(base_sizes),
    )
    atomic_write(run_dir / CAPTURE_INFO, (result.model_dump_json(indent=2) + "\n").encode())
    # Last: `collect` takes a run that has the snapshot as captured.
    snapshot.save(run_dir / CAPTURE_SNAPSHOT)
    return result


def _fetch_all(
    fetcher: HttpFetcher, targets: Sequence[CaptureTarget], workers: int
) -> list[int | CaptureFailure]:
    """Each target's outcome, in order: the tarball's size, or why it wasn't captured. The
    first `DiskSpaceError` stops the targets not started yet and is raised."""
    stop = threading.Event()

    def one(target: CaptureTarget) -> int | CaptureFailure:
        if stop.is_set():
            return CaptureFailure(ref=target.ref, url=target.artifact.url, reason="stopped")
        try:
            return _capture(fetcher, target)
        except DiskSpaceError:
            stop.set()
            raise

    with ThreadPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(one, targets))


def _capture(fetcher: HttpFetcher, target: CaptureTarget) -> int | CaptureFailure:
    artifact = target.artifact

    def failure(reason: str, transient: bool = False) -> CaptureFailure:
        return CaptureFailure(
            ref=target.ref, url=artifact.url, reason=reason[:300], transient=transient
        )

    if not (artifact.integrity or artifact.shasum):
        return failure(NO_DIGEST)
    try:
        response = fetcher.get(artifact.url, immutable=True)
        if not response.ok:
            return failure(f"HTTP {response.status}")
        verify_integrity(response.body, integrity=artifact.integrity, shasum=artifact.shasum)
    except TransientFetchError as exc:
        return failure(f"{type(exc).__name__}: {exc}", transient=True)
    except (FetchError, ValueError) as exc:  # ValueError: the digest doesn't match
        return failure(f"{type(exc).__name__}: {exc}")
    return len(response.body)
