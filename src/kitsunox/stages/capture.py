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

**The large band** (decision 0024 addendum 2): versions of 1 to 16 MiB declared
(`CAPTURE_LARGE_MAX_UNPACKED`), and any diff base over 1 MiB or of such a version, are captured
too (`CaptureTarget.large`), after the small ones, and must never hold up what matters more:

- at most `CAPTURE_LARGE_RUN_BYTES` declared a run, smallest first, the versions before their
  bases (a base is skipped with its version); the declared size is the publisher's word, so a
  package gets `CAPTURE_LARGE_TURN` of them before the other packages have had theirs;
- no download is started after `CAPTURE_LARGE_SECONDS`, or with less than
  `CAPTURE_LARGE_FLOOR` free (well above the blob store's own floor, which stops a stage);
- a tarball stored already, as most bases are (an earlier run captured or read them), needs
  neither download nor space: it is recorded whatever the limits;
- what was skipped is counted by reason in `capture.json` (`large.skipped`), and an error the
  band doesn't expect ends the band only (`large.error`): the small band's capture is saved;
- they are recorded in `capture-large-snapshot.json` (`core.run.CAPTURE_LARGE_SNAPSHOT`), whose
  tarballs retention keeps for the larger tarballs' lifetime, whatever their stored size
  (decision 0023 addendum).

Network failures are retried once, in a second pass after the first, then recorded in
`capture.json` and left: a tarball not there an hour later is most likely gone. A stored blob
that can't be read (damaged or missing) fails its own target, unrecorded. A
`DiskSpaceError` stops the capture and propagates, like a stage's. See decision 0024.
"""

from __future__ import annotations

import threading
import time
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Sequence
from compression.zstd import ZstdError
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Final, Literal

import httpx
from pydantic import Field

from kitsunox.core.models import ArtifactRef, Candidate, Persisted, Record
from kitsunox.core.run import CAPTURE_LARGE_SNAPSHOT, CAPTURE_SNAPSHOT, DataDir
from kitsunox.util import disk
from kitsunox.util.disk import GIB, DiskSpaceError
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
# The large band: the largest declared unpacked size captured (14 of the 42 labelled versions
# never captured by 2026-12-29 declared 1 to 16 MiB), and the largest body, with the same room.
CAPTURE_LARGE_MAX_UNPACKED: Final = 16 << 20
CAPTURE_LARGE_MAX_BYTES: Final = 20 << 20
# The most it fetches a run, in declared bytes: about 30% of that is downloaded and stored, at
# about 24 MB a second (measured 2026-12-29), so ~105 s and ~2.5 GB at most. An hour of feed
# declares ~2.5 GiB, new bases included; a catch-up slice of 49 hours 25 GiB.
CAPTURE_LARGE_RUN_BYTES: Final = 8 * GIB
# A package's versions, smallest first, are taken this many at a time, in turn with the other
# packages'. Few packages have more in a run (3 of 3,511 in the 49 hours of 2026-12-29), so this
# binds one that floods the feed, not the ordinary ones.
CAPTURE_LARGE_TURN: Final = 10
# No download of it is started this long after its first ...
CAPTURE_LARGE_SECONDS: Final = 300.0
# ... or with less than this free: the stages' own tarballs come first (`disk.BLOB_FLOOR`).
CAPTURE_LARGE_FLOOR: Final = 100 * GIB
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
    large: bool = Field(default=False, description="Of the large band (its own limits).")


class CaptureFailure(Record):
    """A version whose tarball was not captured, and why. `transient`: the network failed on
    both passes."""

    ref: str
    url: str
    reason: str
    transient: bool = False


SkipReason = Literal["budget", "time", "disk"]
# Asked before each download: why no more is started, or None.
Halt = Callable[[], SkipReason | None]


class Skipped(Record):
    """Targets of the large band not tried, for one reason."""

    versions: int = 0
    bases: int = 0
    declared: int = Field(default=0, description="Their declared unpacked bytes.")


class BandCapture(Record):
    """One band's counts, as `CaptureResult` has them for the small one (which skips none)."""

    targets: int = 0
    captured: int = 0
    captured_bytes: int = 0
    retried: int = 0
    failed: tuple[CaptureFailure, ...] = ()
    bases: int = 0
    bases_captured: int = 0
    bases_bytes: int = 0
    skipped: dict[SkipReason, Skipped] = Field(default_factory=dict)
    seconds: float = 0.0
    error: str | None = Field(
        default=None, description="What ended the band early; its counts are then unknown."
    )

    def describe(self) -> str:
        if self.error is not None:
            return f"1 to 16 MiB: FAILED ({self.error})"
        text = (
            f"{self.captured} of {self.targets} of 1 to 16 MiB ({self.bases_captured} of "
            f"{self.bases} bases, {self.captured_bytes / 1e6:.1f} MB)"
        )
        if self.failed:
            text += f", {len(self.failed)} not captured"
        if self.skipped:
            counts = {why: s.versions + s.bases for why, s in self.skipped.items()}
            each = ", ".join(f"{why} {n}" for why, n in counts.items())
            text += f", {sum(counts.values())} skipped ({each})"
        return text


class CaptureResult(Persisted):
    """What a run's capture did (`capture.json`): the small versions and their bases, and the
    large band apart (`large`)."""

    targets: int = Field(description="Versions whose tarball was to be captured.")
    captured: int = Field(description="Tarballs fetched (or already stored) and verified.")
    captured_bytes: int = Field(description="Their compressed size, as fetched.")
    retried: int = Field(description="Network failures of the first pass, tried again.")
    failed: tuple[CaptureFailure, ...] = ()
    bases: int = Field(default=0, description="Of `targets`, the diff bases (W10).")
    bases_captured: int = Field(default=0, description="Of `captured`, the diff bases.")
    bases_bytes: int = Field(default=0, description="Of `captured_bytes`, the diff bases'.")
    large: BandCapture = Field(default_factory=BandCapture)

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
        if self.large.targets:
            text += f"; {self.large.describe()}"
        return text


def capture_targets(
    candidates: Iterable[Candidate],
    max_unpacked: int = CAPTURE_MAX_UNPACKED,
    *,
    large_max_unpacked: int = CAPTURE_LARGE_MAX_UNPACKED,
    bases: bool = True,
) -> tuple[CaptureTarget, ...]:
    """The versions Stage 2 never reads whose tarball is to be captured: every version of a
    package Stage 1 forwarded no version of (`triage.batch_forwarded` holds the others), with
    a known declared unpacked size of at most `max_unpacked`, in triage order. Then, with
    `bases`, the diff base (`change.previous`) of each of those that is an update, when its
    declared unpacked size is known and at most `max_unpacked` too (`base_of` names the
    update), in the same order. Then the large band (`large`), up to `large_max_unpacked`: the
    other versions, then the bases of either kind not taken yet, each smallest first (then by
    URL) with the packages in turn (`_in_turns`). Each tarball URL once (the first of these).
    `candidates` is read once, one at a time."""
    forwarded: set[tuple[str, str]] = set()
    found: list[tuple[tuple[str, str], CaptureTarget, CaptureTarget | None]] = []
    for candidate in candidates:
        new = candidate.change.new
        package = (new.ref.ecosystem, new.ref.name)
        if candidate.history and candidate.history[-1].forwarded:
            forwarded.add(package)
            continue
        if new.artifact is not None and _within(new.artifact, large_max_unpacked):
            ref = f"{new.ref.name}@{new.ref.version}"
            large = not _within(new.artifact, max_unpacked)
            target = CaptureTarget(ref=ref, artifact=new.artifact, large=large)
            previous = candidate.change.previous
            base = None
            if (
                bases
                and previous is not None
                and previous.artifact is not None
                and _within(previous.artifact, large_max_unpacked)
            ):
                base = CaptureTarget(
                    ref=f"{previous.ref.name}@{previous.ref.version}",
                    artifact=previous.artifact,
                    base_of=ref,
                    large=large or not _within(previous.artifact, max_unpacked),
                )
            found.append((package, target, base))
    kept = [(target, base) for package, target, base in found if package not in forwarded]
    versions = [t for t, _ in kept]
    previous_ones = [b for _, b in kept if b is not None]
    seen: set[str] = set()
    targets = []
    for target in (
        *(t for t in versions if not t.large),
        *(b for b in previous_ones if not b.large),
        *_in_turns(t for t in versions if t.large),
        *_in_turns(b for b in previous_ones if b.large),
    ):
        if target.artifact.url not in seen:
            seen.add(target.artifact.url)
            targets.append(target)
    return tuple(targets)


def _within(artifact: ArtifactRef, max_unpacked: int) -> bool:
    """A known declared unpacked size of at most `max_unpacked`."""
    size = artifact.unpacked_size
    return size is not None and size <= max_unpacked


def _in_turns(targets: Iterable[CaptureTarget]) -> list[CaptureTarget]:
    """Smallest declared first (then by URL), but every package's first `CAPTURE_LARGE_TURN`
    before any package's next ones."""
    turns: list[tuple[int, CaptureTarget]] = []
    seen: Counter[str] = Counter()
    for target in sorted(targets, key=lambda t: (t.artifact.unpacked_size or 0, t.artifact.url)):
        package = target.ref.rpartition("@")[0]
        turns.append((seen[package] // CAPTURE_LARGE_TURN, target))
        seen[package] += 1
    return [target for _, target in sorted(turns, key=lambda turn: turn[0])]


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
    large_seed: Snapshot | None = None,
    max_bytes: int = CAPTURE_MAX_BYTES,
    large_run_bytes: int = CAPTURE_LARGE_RUN_BYTES,
    large_seconds: float = CAPTURE_LARGE_SECONDS,
) -> CaptureResult:
    """Fetch and verify `targets`' tarballs into the blob store, the large band last and within
    its limits (the module docstring); write `capture-large-snapshot.json`, `capture.json` and
    `capture-snapshot.json` into the run directory. A body over `max_bytes` (the large band's:
    `CAPTURE_LARGE_MAX_BYTES`) is refused unstored (a failure). A seed (the run's own earlier
    snapshot, when re-scoring) serves what it holds and keeps it. Raises `DiskSpaceError` (and
    writes nothing) if the blob store refuses a write; any other error in the large band is
    recorded (`large.error`), and what was captured until then is kept. The caller holds
    `DataDir.lock()`."""
    run_dir = data.run_dir(run_id)

    def recorder(earlier: Snapshot | None, limit: int) -> HttpFetcher:
        return HttpFetcher(
            store=data.blobs,
            snapshot=earlier if earlier is not None else Snapshot(),
            mode=FetchMode.RECORD,
            immutable_index=data.immutable_index,
            client=client,
            retry=CAPTURE_RETRY,
            max_bytes=limit,
        )

    fetcher = recorder(seed, max_bytes)
    large_fetcher = recorder(large_seed, CAPTURE_LARGE_MAX_BYTES)
    try:
        small = _capture_band(fetcher, [t for t in targets if not t.large], workers)
        started = time.monotonic()

        def halt() -> SkipReason | None:
            if disk.free_bytes(data.root) < CAPTURE_LARGE_FLOOR:
                return "disk"
            return "time" if time.monotonic() - started >= large_seconds else None

        wide = [t for t in targets if t.large]
        try:
            taken, over = _budgeted(wide, large_run_bytes, lambda t: _is_new(large_fetcher, t))
            large = _capture_band(large_fetcher, taken, workers, halt, over)
        except DiskSpaceError:
            raise
        except Exception as exc:  # best-effort: the small band's capture is kept
            error = f"{type(exc).__name__}: {exc}"[:300]
            large = BandCapture(targets=len(wide), error=error)
        large = large.model_copy(update={"seconds": round(time.monotonic() - started, 1)})
    finally:  # only now: they share `client` when one is given
        fetcher.close()
        large_fetcher.close()
    result = CaptureResult(
        targets=small.targets,
        captured=small.captured,
        captured_bytes=small.captured_bytes,
        retried=small.retried,
        failed=small.failed,
        bases=small.bases,
        bases_captured=small.bases_captured,
        bases_bytes=small.bases_bytes,
        large=large,
    )
    large_fetcher.snapshot.save(run_dir / CAPTURE_LARGE_SNAPSHOT)
    atomic_write(run_dir / CAPTURE_INFO, (result.model_dump_json(indent=2) + "\n").encode())
    # Last: `collect` takes a run that has the snapshot as captured.
    fetcher.snapshot.save(run_dir / CAPTURE_SNAPSHOT)
    return result


def _is_new(fetcher: HttpFetcher, target: CaptureTarget) -> bool:
    """Whether capturing it takes a download, and so space: False for a stored tarball."""
    return fetcher.needs_network(target.artifact.url, immutable=True)


def _budgeted(
    targets: Sequence[CaptureTarget], limit: int, costs: Callable[[CaptureTarget], bool]
) -> tuple[list[CaptureTarget], list[CaptureTarget]]:
    """The targets, in order, that fit `limit` declared bytes together, and the others; one
    that `costs` nothing always fits. The base of a version that doesn't fit doesn't either."""
    taken: list[CaptureTarget] = []
    over: list[CaptureTarget] = []
    left_out: set[str] = set()
    used = 0
    for target in targets:
        size = (target.artifact.unpacked_size or 0) if costs(target) else 0
        if used + size > limit or target.base_of in left_out:
            over.append(target)
            left_out.add(target.ref)
        else:
            taken.append(target)
            used += size
    return taken, over


def _capture_band(
    fetcher: HttpFetcher,
    targets: Sequence[CaptureTarget],
    workers: int,
    halt: Halt | None = None,
    over: Sequence[CaptureTarget] = (),
) -> BandCapture:
    """Fetch `targets` in two passes (the second for the network failures of the first) and
    count them, with those `over` the budget as skipped."""
    outcomes = dict(zip(targets, _fetch_all(fetcher, targets, workers, halt), strict=True))
    again = [t for t, o in outcomes.items() if isinstance(o, CaptureFailure) and o.transient]
    for target, outcome in zip(again, _fetch_all(fetcher, again, workers, halt), strict=True):
        if not isinstance(outcome, str):  # not tried again: still the failure it was
            outcomes[target] = outcome
    outcomes |= dict.fromkeys(over, "budget")
    sizes = [o for o in outcomes.values() if isinstance(o, int)]
    base_sizes = [o for t, o in outcomes.items() if t.base_of is not None and isinstance(o, int)]
    skipped: dict[SkipReason, Skipped] = {}
    for target, outcome in outcomes.items():
        if isinstance(outcome, str):
            before = skipped.get(outcome, Skipped())
            base = target.base_of is not None
            skipped[outcome] = Skipped(
                versions=before.versions + (not base),
                bases=before.bases + base,
                declared=before.declared + (target.artifact.unpacked_size or 0),
            )
    return BandCapture(
        targets=len(outcomes),
        captured=len(sizes),
        captured_bytes=sum(sizes),
        retried=len(again),
        failed=tuple(o for o in outcomes.values() if isinstance(o, CaptureFailure)),
        bases=sum(t.base_of is not None for t in outcomes),
        bases_captured=len(base_sizes),
        bases_bytes=sum(base_sizes),
        skipped=dict(sorted(skipped.items())),
    )


def _fetch_all(
    fetcher: HttpFetcher,
    targets: Sequence[CaptureTarget],
    workers: int,
    halt: Halt | None = None,
) -> list[int | CaptureFailure | SkipReason]:
    """Each target's outcome, in order: the tarball's size, why it wasn't captured, or why it
    wasn't tried (`halt`, asked before each that needs a download). The first `DiskSpaceError`
    stops the targets not started yet and is raised."""
    stop = threading.Event()

    def one(target: CaptureTarget) -> int | CaptureFailure | SkipReason:
        if stop.is_set():
            return CaptureFailure(ref=target.ref, url=target.artifact.url, reason="stopped")
        if halt is not None and _is_new(fetcher, target) and (reason := halt()) is not None:
            return reason
        try:
            return capture_one(fetcher, target)
        except DiskSpaceError:
            stop.set()
            raise

    with ThreadPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(one, targets))


def capture_one(fetcher: HttpFetcher, target: CaptureTarget) -> int | CaptureFailure:
    """Fetch one tarball into the blob store and check its digest: its size, or why it failed."""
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
    except (FetchError, ValueError, OSError, ZstdError) as exc:
        # ValueError: the digest doesn't match. The last two: the stored blob can't be read.
        # Either may be recorded as fetched already, but it is not the tarball the registry
        # advertised, so nothing may take it for one.
        fetcher.snapshot.entries.pop(request_key(artifact.url, None), None)
        return failure(f"{type(exc).__name__}: {exc}")
    return len(response.body)
