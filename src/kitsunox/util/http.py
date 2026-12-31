"""Caching HTTP fetcher that makes runs replayable.

Every response a run uses is stored content-addressed in a `BlobStore` and indexed in the run's
`Snapshot`. In RECORD mode requests go to the network (once per run per request); in REPLAY mode
they're answered only from the snapshot, and a missing entry is an error. Analysis code therefore
sees byte-identical inputs on replay.

Responses marked `immutable` (e.g. integrity-pinned tarballs) are also indexed across runs, so a
later RECORD run reuses them instead of downloading again.
"""

from __future__ import annotations

import json
import threading
import time
from collections import Counter
from collections.abc import Callable, Iterator, Mapping
from compression import zstd
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Final

import httpx
from pydantic import BaseModel, ConfigDict

from kitsunox import __version__
from kitsunox.util.disk import require_free
from kitsunox.util.files import atomic_write
from kitsunox.util.hashing import sha256_hex
from kitsunox.util.schema import require_schema_version

USER_AGENT: Final = f"kitsunox/{__version__} (+https://github.com/TheStair/kitsunox)"
RETRYABLE_STATUS: Final = frozenset({429, 500, 502, 503, 504})


class FetchMode(StrEnum):
    RECORD = "record"
    REPLAY = "replay"


class FetchError(RuntimeError):
    """A request could not be satisfied (network failure after retries, size limit, or a
    replay miss)."""


class TransientFetchError(FetchError):
    """Retries ran out on network errors or retryable statuses (429, 5xx): the resource may well
    exist, the network or server just wasn't answering. Worth trying again later."""


class NetworkDisabledError(httpx.RequestError):
    """An offline client refused the request (`OfflineNetwork`). Not a transport error: the
    fetcher turns it into a plain `FetchError` at once, never retried and never transient, the
    same as a replay miss, so every reader records the input as not evaluated."""


class OfflineNetwork:
    """HTTP clients for an offline re-score (`kitsunox rescore --offline`, step 4 W2): every
    request that reaches one is refused (`NetworkDisabledError`) and counted by kind
    (`request_kind`), and `drop_missing` takes out of a recorded snapshot the answers whose
    blob is no longer stored, counting those too. A fetcher still serves what its snapshot
    and the immutable index hold; only what the recorded inputs can't answer is refused.
    `failed_before`: URLs the run recorded a failure for (a 404 tarball). A stage that asks
    for one again (Stage 3 re-asks the network for a tarball Stage 2 got no 2xx for, since the
    immutable index holds successes only) is refused too, but counted apart (`reasked`): the
    tick got no body for it either, so nothing is lost."""

    def __init__(self, failed_before: frozenset[str] = frozenset()) -> None:
        self._lock = threading.Lock()
        self.failed_before = failed_before
        self.refused: Counter[str] = Counter()
        self.reasked: Counter[str] = Counter()
        self.gone: Counter[str] = Counter()

    def client(self) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(self._refuse))

    def _refuse(self, request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        kind = request_kind(url)
        with self._lock:
            if url in self.failed_before:
                self.reasked[kind] += 1
            else:
                self.refused[kind] += 1
        raise NetworkDisabledError(f"network disabled: {url}", request=request)

    def drop_missing(self, snapshot: Snapshot, store: BlobStore) -> Snapshot:
        """`snapshot` without the entries whose body `store` no longer holds (retention, or a
        blob the copy could not take): asked for, they are refused like any unrecorded
        request instead of failing on a missing file."""
        kept = {}
        for key, entry in snapshot.entries.items():
            if store.exists(entry.sha256):
                kept[key] = entry
            else:
                with self._lock:
                    self.gone[request_kind(entry.url)] += 1
        return Snapshot(entries=kept)

    def describe(self) -> str:
        """The run summary's words for what was not evaluated."""
        with self._lock:
            refused, gone = sum(self.refused.values()), sum(self.gone.values())
            parts = [
                f"offline: {refused} requests not recorded (refused; not evaluated)"
                + (f" [{_kinds(self.refused)}]" if refused else "")
            ]
            if gone:
                parts.append(f"{gone} recorded answers whose blob is gone [{_kinds(self.gone)}]")
            if reasked := sum(self.reasked.values()):
                parts.append(f"{reasked} re-asked that the tick recorded as failed")
        return ", ".join(parts)

    def counts(self) -> dict[str, dict[str, int]]:
        with self._lock:
            return {
                "refused": dict(sorted(self.refused.items())),
                "gone": dict(sorted(self.gone.items())),
                "reasked": dict(sorted(self.reasked.items())),
            }


def _kinds(counts: Counter[str]) -> str:
    return ", ".join(f"{kind} {n}" for kind, n in sorted(counts.items()))


def request_kind(url: str) -> str:
    """A refused or missing request's kind for the counts: `tarball` for a `.tgz`, else the
    host (the registry's packuments, GitHub's archives and API)."""
    parsed = httpx.URL(url)
    return "tarball" if parsed.path.endswith(".tgz") else parsed.host or "other"


SNAPSHOT_SCHEMA_VERSION: Final = 1


class SnapshotEntry(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    schema_version: int = SNAPSHOT_SCHEMA_VERSION
    url: str
    status: int
    content_type: str | None
    sha256: str
    size: int
    fetched_at: datetime


class Snapshot(BaseModel):
    """Request key -> response record for one run. Persisted with sorted keys."""

    model_config = ConfigDict(extra="forbid")

    schema_version: int = SNAPSHOT_SCHEMA_VERSION
    entries: dict[str, SnapshotEntry] = {}

    def save(self, path: Path) -> None:
        ordered = dict(sorted(self.entries.items()))
        data = Snapshot(entries=ordered).model_dump_json(indent=2)
        atomic_write(path, data.encode())

    @classmethod
    def load(cls, path: Path) -> Snapshot:
        data = path.read_bytes()
        require_schema_version(data, SNAPSHOT_SCHEMA_VERSION, "Snapshot")
        return cls.model_validate_json(data)


@dataclass(frozen=True)
class FetchedResponse:
    url: str
    status: int
    content_type: str | None
    body: bytes
    fetched_at: datetime

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300

    def json(self) -> object:
        return json.loads(self.body)


class BlobStore:
    """Content-addressed store: `<root>/<sha[:2]>/<sha>.zst`, keyed by the SHA-256 of the
    *uncompressed* bytes. zstd keeps packuments (JSON, often megabytes) about 6x smaller. Reads
    re-verify the digest. An empty file is not a blob (no zstd frame is empty): it is what a
    crash left of an unsynced write (2026-11-07), so it counts as absent and `put` rewrites it."""

    def __init__(self, root: Path, *, level: int = 3, min_free: int = 0) -> None:
        self.root = root
        self.level = level
        self.min_free = min_free  # no write with less free (`util/disk.py`); 0: no check

    def _path(self, sha: str) -> Path:
        return self.root / sha[:2] / f"{sha}.zst"

    def put(self, data: bytes) -> str:
        sha = sha256_hex(data)
        path = self._path(sha)
        if not self.exists(sha):
            if self.min_free:
                require_free(self.root, self.min_free, "blob store")
            atomic_write(path, zstd.compress(data, level=self.level))
        return sha

    def exists(self, sha: str) -> bool:
        try:
            return self._path(sha).stat().st_size > 0
        except FileNotFoundError:
            return False

    def get(self, sha: str) -> bytes:
        data = zstd.decompress(self._path(sha).read_bytes())
        if sha256_hex(data) != sha:
            raise FetchError(f"blob {sha} is corrupt")
        return data


@dataclass(frozen=True)
class RetryPolicy:
    max_attempts: int = 5
    base_delay: float = 1.0
    max_delay: float = 60.0


DEFAULT_RETRY = RetryPolicy()
# Per-read timeout: how long a response may stall between bytes before an attempt fails.
DEFAULT_TIMEOUT = httpx.Timeout(30.0, connect=10.0)


class HttpFetcher:
    """Thread-safe GET-only fetcher backed by a BlobStore and a per-run Snapshot."""

    def __init__(
        self,
        *,
        store: BlobStore,
        snapshot: Snapshot,
        mode: FetchMode,
        immutable_index: Path | None = None,
        client: httpx.Client | None = None,
        retry: RetryPolicy = DEFAULT_RETRY,
        timeout: httpx.Timeout = DEFAULT_TIMEOUT,
        max_bytes: int = 256 * 1024 * 1024,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
        monotonic: Callable[[], float] = time.monotonic,
        progress: Callable[[], None] | None = None,
    ) -> None:
        """`progress` is called (from any thread) for each piece of a body received: a slow
        download is not a stalled one (`util/guarded.py`)."""
        self.store = store
        self.snapshot = snapshot
        self.mode = mode
        self.immutable_index = immutable_index
        self.retry = retry
        self.max_bytes = max_bytes
        self._sleep = sleep
        self._clock = clock
        self._monotonic = monotonic
        self._progress = progress
        self._lock = threading.Lock()
        self._pace_lock = threading.Lock()
        self._min_interval: dict[str, float] = {}
        self._next_slot: dict[str, float] = {}
        self._client = client or httpx.Client(
            headers={"User-Agent": USER_AGENT},
            timeout=timeout,
            follow_redirects=True,
        )

    def set_min_interval(self, host: str, seconds: float) -> None:
        """Space network requests to `host` at least `seconds` apart, across all threads. For
        APIs that throttle bursts. Replays and cache hits are never paced."""
        with self._pace_lock:
            self._min_interval[host] = seconds

    def _pace(self, url: str) -> None:
        host = httpx.URL(url).host
        with self._pace_lock:
            interval = self._min_interval.get(host)
            if interval is None:
                return
            now = self._monotonic()
            slot = max(now, self._next_slot.get(host, now))
            self._next_slot[host] = slot + interval
        if slot > now:
            self._sleep(slot - now)

    def close(self) -> None:
        self._client.close()

    def adopt(self, key: str, entry: SnapshotEntry) -> None:
        """Serve `entry` for the request `key` from now on, as if this run had recorded it,
        unless the snapshot already holds an answer: an earlier stage's recorded answer to the
        same request (Stage 4 reusing Stage 1's dependency lookups, decision 0029). It is saved
        with this snapshot, so a replay reads the same."""
        with self._lock:
            self.snapshot.entries.setdefault(key, entry)

    def needs_network(
        self, url: str, *, headers: Mapping[str, str] | None = None, immutable: bool = False
    ) -> bool:
        """Whether `get` with these arguments would send a request now: False when this run's
        snapshot holds the response, when an `immutable` request is in the immutable index
        (RECORD), and always in REPLAY (a miss is an error there, not a request)."""
        if self.mode is FetchMode.REPLAY:
            return False
        key = request_key(url, headers)
        with self._lock:
            if key in self.snapshot.entries:
                return False
        return not (immutable and self._immutable_lookup(key) is not None)

    def adopt_stored(self, url: str) -> SnapshotEntry | None:
        """The answer to an `immutable` request for `url` that is on disk, from this run's
        snapshot or the immutable index, recorded in the snapshot without reading its body.
        None if there is none. Never sends a request."""
        key = request_key(url, None)
        with self._lock:
            entry = self.snapshot.entries.get(key)
        if entry is not None and self.store.exists(entry.sha256):
            return entry
        entry = self._immutable_lookup(key)
        with self._lock:
            if entry is not None:
                self.snapshot.entries[key] = entry
            else:  # recorded, but its blob is gone: a request would be sent again
                self.snapshot.entries.pop(key, None)
        return entry

    def get(
        self, url: str, *, headers: Mapping[str, str] | None = None, immutable: bool = False
    ) -> FetchedResponse:
        key = request_key(url, headers)
        with self._lock:
            entry = self.snapshot.entries.get(key)
        if entry is None and self.mode is FetchMode.RECORD and immutable:
            entry = self._immutable_lookup(key)
            if entry is not None:
                with self._lock:
                    self.snapshot.entries[key] = entry
        if entry is not None:
            body = self.store.get(entry.sha256)
            return FetchedResponse(
                entry.url, entry.status, entry.content_type, body, entry.fetched_at
            )
        if self.mode is FetchMode.REPLAY:
            raise FetchError(f"replay miss: {key}")

        response = self._fetch_with_retry(url, headers)
        sha = self.store.put(response.body)
        entry = SnapshotEntry(
            url=url,
            status=response.status,
            content_type=response.content_type,
            sha256=sha,
            size=len(response.body),
            fetched_at=response.fetched_at,
        )
        with self._lock:
            self.snapshot.entries[key] = entry
        if immutable and self._pins(response):
            self._immutable_store(key, entry)
        return response

    def get_derived(
        self,
        url: str,
        derive: Callable[[Iterator[bytes]], bytes],
        *,
        variant: str,
        content_type: str,
        max_bytes: int,
    ) -> FetchedResponse:
        """GET `url` and keep only what `derive` makes of the body (decision 0021: a partial
        read of a large tarball). The body is streamed to `derive` chunk by chunk, up to
        `max_bytes`, and never held whole; what `derive` returns is stored and recorded under
        `derived_key(url, variant)` with `content_type` and the URL's own `url`. Immutable, like
        a tarball: a later run reuses the result. A transport error mid-stream restarts the
        download (`TransientFetchError` once retries run out); whatever `derive` raises is not
        retried. A non-2xx response is recorded as `get` records it and `derive` never runs."""
        key = derived_key(url, variant)
        stored = self.stored_derived(url, variant=variant)
        if stored is not None:
            return stored
        if self.mode is FetchMode.REPLAY:
            raise FetchError(f"replay miss: {key}")

        def read(resp: httpx.Response) -> tuple[bytes, str | None]:
            if not 200 <= resp.status_code < 300:
                return self._read_limited(resp), resp.headers.get("content-type")
            return derive(self._limited(resp, max_bytes)), content_type

        response = self._fetch_with_retry(url, None, read)
        sha = self.store.put(response.body)
        entry = SnapshotEntry(
            url=url,
            status=response.status,
            content_type=response.content_type,
            sha256=sha,
            size=len(response.body),
            fetched_at=response.fetched_at,
        )
        with self._lock:
            self.snapshot.entries[key] = entry
        if response.ok:
            self._immutable_store(key, entry)
        return response

    def stored_derived(self, url: str, *, variant: str) -> FetchedResponse | None:
        """What `get_derived` stored for `url` under `variant`, in this run or (RECORD) an
        earlier one; None when it stored nothing. Never sends a request. What it returns is
        recorded in the snapshot, so a replay is answered the same."""
        key = derived_key(url, variant)
        with self._lock:
            entry = self.snapshot.entries.get(key)
        if entry is None and self.mode is FetchMode.RECORD:
            entry = self._immutable_lookup(key)
            if entry is not None:
                with self._lock:
                    self.snapshot.entries[key] = entry
        if entry is None:
            return None
        body = self.store.get(entry.sha256)
        return FetchedResponse(entry.url, entry.status, entry.content_type, body, entry.fetched_at)

    def _pins(self, response: FetchedResponse) -> bool:
        """Whether an `immutable` response goes into the immutable index: a success only."""
        return response.ok

    def _fetch_with_retry(
        self,
        url: str,
        headers: Mapping[str, str] | None,
        read: Callable[[httpx.Response], tuple[bytes, str | None]] | None = None,
    ) -> FetchedResponse:
        """`read` turns a non-retryable response into (body, content type); by default the
        whole body, up to `max_bytes`, with the response's content type."""
        last_error = "no attempts made"
        for attempt in range(1, self.retry.max_attempts + 1):
            retry_after: float | None = None
            self._pace(url)
            try:
                with self._client.stream("GET", url, headers=dict(headers or {})) as resp:
                    if resp.url.scheme != "https":
                        raise FetchError(f"GET {url}: refusing non-HTTPS response from {resp.url}")
                    if resp.status_code not in RETRYABLE_STATUS:
                        if read is None:
                            body = self._read_limited(resp)
                            content_type = resp.headers.get("content-type")
                        else:
                            body, content_type = read(resp)
                        return FetchedResponse(
                            url, resp.status_code, content_type, body, self._clock()
                        )
                    last_error = f"HTTP {resp.status_code}"
                    retry_after = _parse_retry_after(resp.headers.get("retry-after"))
            except NetworkDisabledError as exc:  # offline: not recorded, so not evaluated
                raise FetchError(f"GET {url}: not recorded, and the network is disabled") from exc
            except httpx.TransportError as exc:
                last_error = f"{type(exc).__name__}: {exc}"
            except httpx.HTTPError as exc:  # decoding errors, redirect loops: not retryable
                raise FetchError(f"GET {url}: {type(exc).__name__}: {exc}") from exc
            if attempt < self.retry.max_attempts:
                # A server's Retry-After is honoured up to `max_delay` too: a hostile or broken
                # one could otherwise stall a worker for hours.
                delay = max(self.retry.base_delay * 2 ** (attempt - 1), retry_after or 0.0)
                self._sleep(min(self.retry.max_delay, delay))
        raise TransientFetchError(
            f"GET {url} failed after {self.retry.max_attempts} attempts: {last_error}"
        )

    def _read_limited(self, resp: httpx.Response) -> bytes:
        return b"".join(self._limited(resp, self.max_bytes))

    def _limited(self, resp: httpx.Response, max_bytes: int) -> Iterator[bytes]:
        total = 0
        for chunk in resp.iter_bytes():
            total += len(chunk)
            if total > max_bytes:
                raise FetchError(f"response from {resp.url} exceeds {max_bytes} bytes")
            if self._progress is not None:
                self._progress()
            yield chunk

    def _immutable_path(self, key: str) -> Path | None:
        if self.immutable_index is None:
            return None
        return immutable_path(self.immutable_index, key)

    def _immutable_lookup(self, key: str) -> SnapshotEntry | None:
        path = self._immutable_path(key)
        if path is None or not path.exists():
            return None
        data = path.read_bytes()
        try:
            require_schema_version(data, SNAPSHOT_SCHEMA_VERSION, "SnapshotEntry")
            entry = SnapshotEntry.model_validate_json(data)
        except ValueError:
            return None  # a damaged index entry is a miss: fetched again and rewritten
        # So is one whose blob is gone (deleted by hand to free disk, 2026-11-04): the index is
        # only a cross-run cache, and serving it would fail the read instead of refetching.
        return entry if self.store.exists(entry.sha256) else None

    def _immutable_store(self, key: str, entry: SnapshotEntry) -> None:
        if self.immutable_index is not None:
            index_immutable(self.immutable_index, key, entry)


def immutable_path(index: Path, key: str) -> Path:
    """Where the immutable index `index` keeps the answer to request `key`."""
    digest = sha256_hex(key.encode())
    return index / digest[:2] / f"{digest}.json"


def index_immutable(index: Path, key: str, entry: SnapshotEntry) -> None:
    """Record `entry` as the answer to `key` in the immutable index `index` (what a fetcher
    does after an immutable success; an offline replay rebuilds its index this way)."""
    atomic_write(immutable_path(index, key), entry.model_dump_json().encode())


def derived_key(url: str, variant: str) -> str:
    """The request key of a derived response (`HttpFetcher.get_derived`): never the plain
    `request_key` of the URL, so nothing that looks up the original response finds it."""
    return f"{request_key(url, None)} {variant}"


def request_key(url: str, headers: Mapping[str, str] | None) -> str:
    """Stable identity for a request: URL plus the headers that change the response body."""
    accept = {k.lower(): v for k, v in (headers or {}).items()}.get("accept")
    return f"GET {url}" + (f" accept={accept}" if accept else "")


def _parse_retry_after(value: str | None) -> float | None:
    if value is None:
        return None
    try:
        return max(0.0, float(value))
    except ValueError:
        return None
