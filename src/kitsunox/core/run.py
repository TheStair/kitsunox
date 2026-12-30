"""Run bookkeeping: where a run's files live, its reproducibility manifest, and record/replay.

Layout under the data directory (gitignored):

    blobs/                      content-addressed HTTP response bodies, shared by all runs
    http-immutable/             cross-run index for immutable responses (e.g. tarballs)
    state/<ecosystem>.json      change-feed checkpoint for continuous mode
    .lock                       held by every command that writes runs or deletes blobs
    watchlists/<ecosystem>/     popularity watchlists, one JSON file per build
    runs/<run_id>/
        manifest.json           RunManifest
        snapshot.json           every HTTP response the run used
        changes.jsonl           Stage 0 output, one Change per line (`.jsonl.zst` once pruned)
        skipped.jsonl           packages Stage 0 could not process, with reasons
        retention.json          only on pruned runs: which blobs were kept (core/retention.py)
        split.json, part.json   on a run cut into parts, and on each part (core/split.py)

Chained runs (`IngestRequest.chain`, used by `kitsunox collect`) continue from the checkpoint the
previous run left. Their window starts `CHAIN_OVERLAP` before the previous run's `as_of`, so a
release that reached the feed a little after it was published is not lost between runs. Because
the feed ranges are contiguous, a chained run's window is covered by construction.

Catching up (decision 0006 addendum 2026-11-08): a chained run reads at most
`MAX_RUN_FEED_SPAN` of the feed. After a long gap (the machine was off for four days: 1.06M
sequence numbers, 405,710 changes, 27.6 GB peak in Stage 0 on a 30 GB VM) the gap is split over
several runs, each the size the stages already handle. The feed lists each package
once, at its latest change, so the slices split the packages between the runs; each slice uses
the whole gap's window. Until a run reaches the feed head the checkpoint keeps the earlier
`as_of` (every package is covered up to then), so the next slice's window starts there too.
Positions don't bound the changes: 250,000 gave 44,882, 78,242 and 211,311, since packages that
publish often gather at the feed's end. So a chained run also ends before the package that would
take it past `MAX_RUN_CHANGES` (decision 0054); the next run continues from there. `collect`
records runs until one reaches the head: while none does, the window grows and the same releases
are read again.

Network failures (decision 0009): a package skipped because of the network is kept in the
checkpoint's retry list and fetched again by the next run, over the window it was missed in. A run
in which more than `MAX_TRANSIENT_FRACTION` of packages failed that way is an outage, not bad
luck: it raises `IngestDegradedError` before anything is written, so the checkpoint stays put and
the next run covers the whole range again.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import secrets
import tempfile
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path

import httpx
from pydantic import Field

from kitsunox import __version__
from kitsunox.core.interfaces import DIFF_BASE, Ecosystem
from kitsunox.core.models import Persisted, Window
from kitsunox.core.store import RecordStore
from kitsunox.core.watchlist import Watchlist, build_watchlist
from kitsunox.stages.ingest import (
    DownloadsApiPopularity,
    IngestResult,
    PopularitySource,
    RetryItem,
    WatchlistPopularity,
    run_ingest,
    write_jsonl,
)
from kitsunox.util import disk
from kitsunox.util.files import atomic_write
from kitsunox.util.hashing import sha256_hex
from kitsunox.util.http import BlobStore, FetchMode, HttpFetcher, Snapshot

EcosystemFactory = Callable[[HttpFetcher], Ecosystem]


class PopularityMode(StrEnum):
    WATCHLIST = "watchlist"
    API = "api"
    NONE = "none"


class WatchlistMissingError(LookupError):
    """Watchlist mode was requested but no watchlist has been built yet."""


class RunPrunedError(LookupError):
    """The run's blobs were removed by retention, so it can no longer be replayed."""


class DataDirBusyError(RuntimeError):
    """Another Kitsunox process holds the data directory lock."""


class IngestDegradedError(RuntimeError):
    """Too many packages failed on the network; nothing was written."""


# Later stages' fetch records for a run (Stage 1: dependencies' registry records, since step 3
# W4, decision 0029; Stage 2: tarballs; the capture after it: tarballs of small versions Stage 1
# dropped, `stages/capture.py`, those over 1 MiB declared in a snapshot of their own because
# they live shorter, `retention.LARGE_TARBALLS`; Stage 4: repository refs and archives, and
# the registry records of packages Stage 3 found loaded without being declared). Retention
# keeps their blobs by data class (decision 0023).
TRIAGE_SNAPSHOT = "triage-snapshot.json"
STATIC_SNAPSHOT = "static-snapshot.json"
CAPTURE_SNAPSHOT = "capture-snapshot.json"
CAPTURE_LARGE_SNAPSHOT = "capture-large-snapshot.json"
CORRELATE_SNAPSHOT = "correlate-snapshot.json"
STAGE_SNAPSHOTS = (
    TRIAGE_SNAPSHOT,
    STATIC_SNAPSHOT,
    CAPTURE_SNAPSHOT,
    CAPTURE_LARGE_SNAPSHOT,
    CORRELATE_SNAPSHOT,
)
# A re-score (`collect.rescore_run`) keeps the tick's outputs once in this subdirectory of the
# run, and records when it re-scored in `RESCORE_INFO`. Defined here, the lowest module the
# re-score, the ledger and retention all import.
RESCORE_ORIGINALS = "before-rescore"
RESCORE_INFO = "rescore.json"
# In a part of a run that was cut up (`core/split.py`): its `RunPart`.
PART_INFO = "part.json"
# In a run directory: no tick runs its stages again. They hit the blob floor as a catch-up, its
# Stage 4 stopped `collect.MAX_STAGE4_ATTEMPTS` times, or it wasn't finished in time: then its
# versions are an operational loss. Or it was cut into parts, which are runs of their own.
GIVEN_UP = "stages-given-up.json"
# The deployment's audit salt (decision 0030), in `data/state/`: `AUDIT_SALT_BYTES` random bytes,
# made once (`DataDir.audit_salt`). The one random input of the pipeline, fixed once made.
AUDIT_SALT = "audit-salt"
AUDIT_SALT_BYTES = 32
AUDIT_SALT_MODE = 0o640
PROC_LOCKS = "/proc/locks"  # the file locks held now (`DataDir.in_use`)
CHAIN_OVERLAP = timedelta(minutes=15)
# A run catches up on a gap this long, measured from the time everything is covered up to, which
# stands still until a catch-up reaches the feed's head. Past it the next run isn't chained, and
# what is left of the gap is never read. It was 7 days until 2026-12-30 (decision 0054).
MAX_CHAIN_GAP = timedelta(days=21)
# The most of the feed one chained run reads (see "Catching up" above).
MAX_RUN_FEED_SPAN = 250_000
# The most changes one chained run takes, and `collect` runs stages on at once (`core/split.py`):
# 5 to 6 hours of Stages 1-4 at the 5,000 to 6,500 changes an hour of 2026-12-29, and about 2 GB
# in Stage 0, whose changes take the most memory (~68 KB each). Never less than one package.
MAX_RUN_CHANGES = 30_000
MAX_TRANSIENT_FRACTION = 0.2
MIN_PACKAGES_FOR_DEGRADED = 20


@dataclass(frozen=True)
class Checkpoint:
    """Where the last default-range run stopped reading the feed, and which run that was. Files
    written before chaining existed hold only the cursor."""

    cursor: int
    run_id: str | None = None
    as_of: datetime | None = None
    retry: tuple[RetryItem, ...] = ()


class RunPart(Persisted):
    """`PART_INFO`: a run made of some of another run's packages (`core/split.py`)."""

    parent: str
    part: int = Field(description="From 1, in feed order.")
    of: int
    feed_since: int = Field(description="The range whose pages the snapshot holds, from here")
    feed_until: int = Field(description="to here: the range the recorded run listed.")


class RunManifest(Persisted):
    """Everything needed to identify, verify and replay one run."""

    run_id: str
    tool_version: str
    ecosystem: str
    as_of: datetime
    window: Window
    cursor_since: int
    cursor_until: int
    snapshot_sha256: str
    changes_sha256: str
    change_count: int
    skipped_count: int
    packages_seen: int
    popularity_mode: PopularityMode = PopularityMode.NONE
    watchlist_id: str | None = None
    watchlist_sha256: str | None = None
    popularity_failures: int = 0
    feed_start_estimate: datetime | None = None
    window_covered: bool | None = None
    chained_from: str | None = None
    feed_head: int | None = Field(
        default=None,
        description="The feed's head when a default-range run started; a chained run that "
        "stopped short of it (`cursor_until` < `feed_head`) is one slice of a catch-up.",
    )
    retried: tuple[RetryItem, ...] = Field(
        default=(), description="Packages carried over from earlier runs' network failures."
    )
    transient_skipped: int = 0
    diff_base: int = Field(
        default=1,
        description="How Stage 0 chose each release's diff base (`interfaces.DIFF_BASE`); "
        "runs recorded before it was recorded used rule 1.",
    )


@dataclass(frozen=True)
class DataDir:
    root: Path

    @property
    def blobs(self) -> BlobStore:
        return BlobStore(self.root / "blobs", min_free=disk.BLOB_FLOOR)

    @property
    def immutable_index(self) -> Path:
        return self.root / "http-immutable"

    @property
    def watchlists(self) -> RecordStore[Watchlist]:
        return RecordStore(self.root / "watchlists", Watchlist)

    def run_dir(self, run_id: str) -> Path:
        return self.root / "runs" / run_id

    def cache_db(self, name: str) -> Path:
        """The SQLite database of a pure cache (`util.sqlite_cache`), e.g. Stage 2's
        `cache/static.sqlite`. `cache/` may be a symlink to a disk that is wiped at times."""
        return self.root / "cache" / f"{name}.sqlite"

    @property
    def links_db(self) -> Path:
        """The link store (`stages/links.py`, step 4 W23): not a cache, it holds seeds."""
        return self.root / "links.sqlite"

    def checkpoint_path(self, ecosystem: str) -> Path:
        return self.root / "state" / f"{ecosystem}.json"

    def read_checkpoint(self, ecosystem: str) -> Checkpoint | None:
        path = self.checkpoint_path(ecosystem)
        if not path.exists():
            return None
        raw = json.loads(path.read_text())
        cursor, run_id, as_of = raw.get("cursor"), raw.get("run_id"), raw.get("as_of")
        if not isinstance(cursor, int):
            return None
        return Checkpoint(
            cursor=cursor,
            run_id=run_id if isinstance(run_id, str) else None,
            as_of=datetime.fromisoformat(as_of) if isinstance(as_of, str) else None,
            retry=tuple(RetryItem.model_validate(item) for item in raw.get("retry") or ()),
        )

    def write_checkpoint(self, ecosystem: str, checkpoint: Checkpoint) -> None:
        path = self.checkpoint_path(ecosystem)
        path.parent.mkdir(parents=True, exist_ok=True)
        raw = {
            "cursor": checkpoint.cursor,
            "run_id": checkpoint.run_id,
            "as_of": checkpoint.as_of.isoformat() if checkpoint.as_of else None,
            "retry": [item.model_dump(mode="json") for item in checkpoint.retry],
        }
        atomic_write(path, (json.dumps(raw) + "\n").encode())

    def audit_salt(self) -> bytes:
        """The funnel's audit salt (`stages/funnel.audit_draw`, decision 0030): read from
        `state/AUDIT_SALT`, or made by the first stage run that needs it: `AUDIT_SALT_BYTES`
        random bytes, mode 0640 (the service user and the reviewer's group read it; nobody else
        may learn which versions are audited). Never replaced: a salt that isn't
        `AUDIT_SALT_BYTES` long raises `ValueError` rather than change every draw. The caller
        holds the lock."""
        path = self.root / "state" / AUDIT_SALT
        try:
            salt = path.read_bytes()
        except FileNotFoundError:
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_name(f".{AUDIT_SALT}.{os.getpid()}.tmp")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_CLOEXEC, 0o600)
            try:
                os.fchmod(fd, AUDIT_SALT_MODE)  # exactly, whatever the umask
                os.write(fd, secrets.token_bytes(AUDIT_SALT_BYTES))
                os.fsync(fd)
            finally:
                os.close(fd)
            try:
                os.link(tmp, path)  # never over a salt that is there
            except FileExistsError:
                pass
            finally:
                tmp.unlink(missing_ok=True)
            salt = path.read_bytes()
        if len(salt) != AUDIT_SALT_BYTES:
            raise ValueError(f"{path}: {len(salt)} bytes, not {AUDIT_SALT_BYTES}; not replaced")
        return salt

    @contextmanager
    def lock(self) -> Iterator[None]:
        """Exclusive, non-blocking lock on the data directory. Pruning deletes blobs that no run
        references, so it must never overlap a run that is still writing them."""
        self.root.mkdir(parents=True, exist_ok=True)
        # 0666 less the umask, like any file: under the system service (UMask=0002) the lock
        # stays group-writable, so the reviewer's commands can take it too (decision 0027).
        fd = os.open(self.root / ".lock", os.O_RDWR | os.O_CREAT, 0o666)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise DataDirBusyError(
                    f"{self.root} is in use by another kitsunox process"
                ) from exc
            yield
        finally:
            os.close(fd)  # closing releases the lock

    def in_use(self) -> bool | None:
        """Whether a process holds `lock()` now (a tick running, or a reviewer's command), seen
        without taking the lock: taking it even for a moment could make a tick that starts
        then skip. Read from `PROC_LOCKS` (Linux); None where that can't be read."""
        try:
            found = (self.root / ".lock").stat()
        except FileNotFoundError:
            return False
        try:
            text = Path(PROC_LOCKS).read_text(encoding="ascii", errors="replace")
        except OSError:
            return None
        # `1: FLOCK  ADVISORY  WRITE 1234 103:01:33816586 0 EOF`: the device's major and
        # minor in hex, then the inode (`fs/locks.c`).
        lock_id = f"{os.major(found.st_dev):02x}:{os.minor(found.st_dev):02x}:{found.st_ino}"
        return any(
            "FLOCK" in fields and lock_id in fields
            for fields in (line.split() for line in text.splitlines())
        )


@dataclass(frozen=True)
class IngestRequest:
    as_of: datetime
    window_hours: float = 24.0
    since: int | None = None
    until: int | None = None
    lookback: int = 400_000
    workers: int = 8
    popularity: PopularityMode = PopularityMode.WATCHLIST
    watchlist_id: str | None = None
    chain: bool = False
    max_feed_span: int = MAX_RUN_FEED_SPAN
    max_changes: int = MAX_RUN_CHANGES  # as `max_feed_span`: chained runs only


def make_run_id(ecosystem: str, as_of: datetime) -> str:
    return f"{as_of.astimezone(UTC):%Y%m%dT%H%M%SZ}-{ecosystem}"


# The ranking pages are 80-100 MB each and the server sometimes stalls mid-page for over 30 s;
# five such stalls on any of ~130 pages lost whole builds (six ticks on 2026-11-14).
WATCHLIST_TIMEOUT = httpx.Timeout(120.0, connect=10.0)
# 1,000-item pages are ~200 MB decoded (more near the top of the ranking), over the fetcher's
# default 256 MiB cap; a page over the cap fails the build without a retry.
WATCHLIST_MAX_BYTES = 1024 * 1024 * 1024


def record_watchlist(
    data: DataDir,
    *,
    ecosystem: str,
    registry: str,
    built_at: datetime,
    min_monthly_downloads: int,
    client: httpx.Client | None = None,
) -> tuple[Watchlist, Path, str]:
    """Build and save a watchlist. The ~1 GB of raw ranking pages goes to a temporary blob
    store and is discarded; only the derived list is kept (and hashed into each run)."""
    with tempfile.TemporaryDirectory(prefix="kitsunox-watchlist-") as tmp:
        fetcher = HttpFetcher(
            store=BlobStore(Path(tmp)),
            snapshot=Snapshot(),
            mode=FetchMode.RECORD,
            client=client,
            timeout=WATCHLIST_TIMEOUT,
            max_bytes=WATCHLIST_MAX_BYTES,
        )
        try:
            watchlist = build_watchlist(
                fetcher,
                ecosystem=ecosystem,
                registry=registry,
                built_at=built_at,
                min_monthly_downloads=min_monthly_downloads,
            )
        finally:
            fetcher.close()
    path, sha = data.watchlists.save(watchlist.ecosystem, watchlist.id, watchlist)
    return watchlist, path, sha


def record_ingest(
    data: DataDir,
    factory: EcosystemFactory,
    request: IngestRequest,
    *,
    client: httpx.Client | None = None,
    progress: Callable[[], None] | None = None,
) -> RunManifest:
    """Fetch live data, run Stage 0, and persist everything needed to replay it. `progress` is
    called (from any thread) for each package done and each piece of a download."""
    snapshot = Snapshot()
    fetcher = HttpFetcher(
        store=data.blobs,
        snapshot=snapshot,
        mode=FetchMode.RECORD,
        immutable_index=data.immutable_index,
        client=client,
        progress=progress,
    )
    try:
        ecosystem = factory(fetcher)
        run_id = make_run_id(ecosystem.name, request.as_of)
        if data.run_dir(run_id).exists():
            raise FileExistsError(f"run {run_id} already exists")
        source, watchlist_id, watchlist_sha = _popularity_source(data, ecosystem, request)

        until = request.until if request.until is not None else ecosystem.feed_head()
        head = until if request.until is None else None
        explicit_since = request.since is not None
        checkpoint = data.read_checkpoint(ecosystem.name)
        if request.since is not None:
            since = request.since
        elif checkpoint is not None:
            since = checkpoint.cursor
        else:
            since = max(0, until - request.lookback)
        window = Window(
            start=request.as_of - timedelta(hours=request.window_hours), end=request.as_of
        )
        chained_from = _chain_parent(request, checkpoint)
        if chained_from is not None and checkpoint is not None and checkpoint.as_of is not None:
            window = Window(start=checkpoint.as_of - CHAIN_OVERLAP, end=request.as_of)
            until = min(until, since + request.max_feed_span)
        default_range = not explicit_since and request.until is None
        retry = tuple(
            item
            for item in (checkpoint.retry if checkpoint and default_range else ())
            if request.as_of - item.window_start <= MAX_CHAIN_GAP
        )
        result = run_ingest(
            ecosystem,
            window,
            since=since,
            until=until,
            workers=request.workers,
            popularity=source,
            retry=retry,
            diff_base=DIFF_BASE,
            progress=progress,
            max_changes=request.max_changes if chained_from is not None else None,
        )
    finally:
        fetcher.close()

    if result.stopped_at is not None:
        until = result.stopped_at
    deferred = tuple(item for item in retry if item.name in result.deferred)
    retry = tuple(item for item in retry if item.name not in result.deferred)
    transient = [s for s in result.skipped if s.transient]
    if (
        result.packages_seen >= MIN_PACKAGES_FOR_DEGRADED
        and len(transient) > MAX_TRANSIENT_FRACTION * result.packages_seen
    ):
        raise IngestDegradedError(
            f"{len(transient)} of {result.packages_seen} packages failed on the network "
            f"(e.g. {transient[0].reason}); nothing written, the next run covers this range"
        )

    manifest = RunManifest(
        run_id=run_id,
        tool_version=__version__,
        ecosystem=ecosystem.name,
        as_of=request.as_of,
        window=window,
        cursor_since=since,
        cursor_until=until,
        snapshot_sha256="",  # filled in by _persist once the snapshot is written
        changes_sha256=changes_digest(result),
        change_count=len(result.changes),
        skipped_count=len(result.skipped),
        packages_seen=result.packages_seen,
        popularity_mode=request.popularity,
        watchlist_id=watchlist_id,
        watchlist_sha256=watchlist_sha,
        popularity_failures=len(result.popularity_failures),
        feed_start_estimate=result.feed_start_estimate,
        window_covered=True if chained_from is not None else result.window_covered,
        chained_from=chained_from,
        feed_head=head,
        retried=retry,
        transient_skipped=len(transient),
        diff_base=DIFF_BASE,
    )
    manifest = _persist(data, manifest, snapshot, result)
    if default_range:
        starts = {item.name: item.window_start for item in retry}
        carry = tuple(
            RetryItem(
                name=s.name,
                cursor=s.cursor,
                window_start=min(window.start, starts.get(s.name, window.start)),
            )
            for s in transient
        )
        # A catch-up slice covers the window only for the packages it read: the rest come in
        # the next slices, so the checkpoint keeps the time everything is covered up to.
        covered = request.as_of
        if head is not None and until < head and checkpoint is not None and checkpoint.as_of:
            covered = checkpoint.as_of
        data.write_checkpoint(
            ecosystem.name,
            Checkpoint(cursor=until, run_id=run_id, as_of=covered, retry=(*carry, *deferred)),
        )
    return manifest


def _chain_parent(request: IngestRequest, checkpoint: Checkpoint | None) -> str | None:
    """The run this one continues, if it can: chaining needs the default feed range and a
    checkpoint that says when the previous run ended, recently enough. Otherwise the run falls
    back to `window_hours` and the usual coverage estimate."""
    if not request.chain or request.since is not None or request.until is not None:
        return None
    if checkpoint is None or checkpoint.run_id is None or checkpoint.as_of is None:
        return None
    gap = request.as_of - checkpoint.as_of
    return checkpoint.run_id if timedelta(0) < gap <= MAX_CHAIN_GAP else None


def run_part(run_dir: Path) -> RunPart | None:
    """What a run is a part of, or None for a run recorded whole."""
    path = run_dir / PART_INFO
    return RunPart.load_json(path.read_bytes()) if path.exists() else None


@contextmanager
def recorded(data: DataDir, factory: EcosystemFactory, run_id: str) -> Iterator[Ecosystem]:
    """The ecosystem as the run saw it: answered from its snapshot only, never the network."""
    run_dir = data.run_dir(run_id)
    if (run_dir / "retention.json").exists():
        raise RunPrunedError(f"run {run_id} was pruned; its HTTP bodies are no longer stored")
    fetcher = HttpFetcher(
        store=data.blobs,
        snapshot=Snapshot.load(run_dir / "snapshot.json"),
        mode=FetchMode.REPLAY,
        client=httpx.Client(transport=_OfflineTransport()),
    )
    try:
        yield factory(fetcher)
    finally:
        fetcher.close()


def replay_ingest(data: DataDir, factory: EcosystemFactory, run_id: str) -> IngestResult:
    """Re-run Stage 0 for a recorded run using only its snapshot (and the exact watchlist it
    used, verified by hash). No network access."""
    run_dir = data.run_dir(run_id)
    manifest = RunManifest.load_json((run_dir / "manifest.json").read_bytes())
    part = run_part(run_dir)
    with recorded(data, factory, run_id) as ecosystem:
        source: PopularitySource | None = None
        if manifest.popularity_mode is PopularityMode.WATCHLIST and manifest.watchlist_id:
            watchlist = data.watchlists.load(
                manifest.ecosystem, manifest.watchlist_id, sha256=manifest.watchlist_sha256
            )
            source = WatchlistPopularity(watchlist)
        elif manifest.popularity_mode is PopularityMode.API:
            source = DownloadsApiPopularity(ecosystem)
        return run_ingest(
            ecosystem,
            manifest.window,
            since=manifest.cursor_since,
            until=manifest.cursor_until,
            workers=1,
            popularity=source,
            retry=manifest.retried,
            diff_base=manifest.diff_base,
            listing=(part.feed_since, part.feed_until) if part is not None else None,
        )


def changes_digest(result: IngestResult) -> str:
    """The manifest's `changes_sha256`: SHA-256 of every change's JSON line, then every skipped
    package's, joined by newlines (`sha256("\\n".join(lines).encode())`). Hashed a line at a
    time, so they are never held as one string: joining them touched ~6x the file's size,
    since the joined string takes 4 bytes a character once any line holds an emoji (an
    estimated ~18 GB for the 405k-change run of 2026-11-07; docs/proposals/streaming-stages.md).
    """
    digest = hashlib.sha256()
    for index, line in enumerate(_digest_lines(result)):
        if index:
            digest.update(b"\n")
        digest.update(line)
    return digest.hexdigest()


def _digest_lines(result: IngestResult) -> Iterator[bytes]:
    yield from (c.model_dump_json().encode() for c in result.changes)
    yield from (s.model_dump_json().encode() for s in result.skipped)


def _popularity_source(
    data: DataDir, ecosystem: Ecosystem, request: IngestRequest
) -> tuple[PopularitySource | None, str | None, str | None]:
    match request.popularity:
        case PopularityMode.NONE:
            return None, None, None
        case PopularityMode.API:
            return DownloadsApiPopularity(ecosystem), None, None
        case PopularityMode.WATCHLIST:
            watchlist_id = request.watchlist_id or data.watchlists.latest_id(
                ecosystem.name, not_after=request.as_of
            )
            if watchlist_id is None:
                raise WatchlistMissingError(
                    f"no {ecosystem.name} watchlist built before {request.as_of.isoformat()}"
                )
            sha = data.watchlists.sha256(ecosystem.name, watchlist_id)
            watchlist = data.watchlists.load(ecosystem.name, watchlist_id, sha256=sha)
            return WatchlistPopularity(watchlist), watchlist_id, sha


def _persist(
    data: DataDir, manifest: RunManifest, snapshot: Snapshot, result: IngestResult
) -> RunManifest:
    run_dir = data.run_dir(manifest.run_id)
    run_dir.mkdir(parents=True)
    snapshot.save(run_dir / "snapshot.json")
    write_jsonl(run_dir / "changes.jsonl", result.changes)
    write_jsonl(run_dir / "skipped.jsonl", result.skipped)
    manifest = manifest.model_copy(
        update={"snapshot_sha256": sha256_hex((run_dir / "snapshot.json").read_bytes())}
    )
    # Last, and atomic: a run directory with a manifest is complete, never torn.
    atomic_write(run_dir / "manifest.json", (manifest.model_dump_json(indent=2) + "\n").encode())
    return manifest


class _OfflineTransport(httpx.BaseTransport):
    """Belt and braces for replay: any request that reaches the network layer fails."""

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(f"network disabled during replay: {request.url}")
