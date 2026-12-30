"""Stage 0: turn change-feed entries into `Change` records for versions published in a window.

Packages that fail (fetch errors, malformed packuments) are recorded as skipped with a reason,
never silently dropped. Skips caused by the network (`TransientFetchError`) are marked
`transient`; chained runs fetch those packages again in the next run, over the window they were
missed in (`RetryItem`). Output order is fully determined by the input, regardless of how many
worker threads fetched it.

A run can be capped (`max_changes`, decision 0054): packages are then taken in feed order until
the next one would pass the cap, so a run ends between two packages, never inside one.
"""

from __future__ import annotations

import json
from collections import deque
from collections.abc import Callable, Generator, Iterable, Iterator, Mapping, Sequence
from compression import zstd
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import datetime
from itertools import islice
from pathlib import Path
from typing import Final, Protocol

from pydantic import ValidationError
from pydantic_core import PydanticSerializationError

from kitsunox.core.interfaces import DIFF_BASE, ChangeStub, Ecosystem, PackageChanges
from kitsunox.core.models import Change, Persisted, Popularity, Record, Window
from kitsunox.core.watchlist import WEEKLY_CUTOFF, Watchlist
from kitsunox.util.disk import DiskSpaceError
from kitsunox.util.files import atomic_output
from kitsunox.util.http import FetchError, TransientFetchError
from kitsunox.util.text import scrub_tree

STAGE_ID = "ingest"
# Packages fetched ahead of the one a run takes next. A capped run fetches this many past its end,
# always the same ones: a fixed count, so its snapshot doesn't depend on timing.
LOOK_AHEAD: Final = 256


class SkippedPackage(Persisted):
    name: str
    cursor: int
    reason: str
    transient: bool = False


class RetryItem(Record):
    """A package an earlier run skipped because of the network. It is fetched again, and its
    changes are looked for from `window_start` (the start of the run that missed it)."""

    name: str
    cursor: int
    window_start: datetime


class IngestResult(Record):
    changes: tuple[Change, ...]
    skipped: tuple[SkippedPackage, ...]
    packages_seen: int
    popularity_failures: tuple[str, ...] = ()
    feed_start_estimate: datetime | None = None
    window_covered: bool | None = None
    stopped_at: int | None = None  # the cap ended the run: the last feed position it took
    deferred: tuple[str, ...] = ()  # retries the feed lists past `stopped_at`: not done


class PopularitySource(Protocol):
    label: str

    def lookup(self, names: Sequence[str], as_of: datetime) -> Mapping[str, Popularity]:
        """Popularity per name; names whose lookup failed are absent."""
        ...


class WatchlistPopularity:
    """Default source: membership in a prebuilt watchlist. No network calls per change."""

    def __init__(self, watchlist: Watchlist) -> None:
        self.watchlist = watchlist
        self.label = f"watchlist:{watchlist.id}"

    def lookup(self, names: Sequence[str], as_of: datetime) -> Mapping[str, Popularity]:
        return self.watchlist.lookup(names)


class DownloadsApiPopularity:
    """Optional source: per-package download counts from the ecosystem's API (slow)."""

    label = "downloads-api"

    def __init__(self, ecosystem: Ecosystem, weekly_cutoff: int = WEEKLY_CUTOFF) -> None:
        self.ecosystem = ecosystem
        self.weekly_cutoff = weekly_cutoff

    def lookup(self, names: Sequence[str], as_of: datetime) -> Mapping[str, Popularity]:
        result = self.ecosystem.download_counts(names, as_of)
        return {
            name: Popularity(
                source=result.source,
                downloads=downloads,
                period_days=result.period_days,
                watched=downloads is not None
                and downloads * 7 >= self.weekly_cutoff * result.period_days,
            )
            for name, downloads in result.counts.items()
        }


def run_ingest(
    ecosystem: Ecosystem,
    window: Window,
    *,
    since: int,
    until: int,
    workers: int = 8,
    popularity: PopularitySource | None = None,
    retry: Sequence[RetryItem] = (),
    diff_base: int = DIFF_BASE,
    progress: Callable[[], None] | None = None,
    max_changes: int | None = None,
    listing: tuple[int, int] | None = None,
) -> IngestResult:
    """`retry`: packages to fetch again whatever the feed says; a package both in the feed and
    in `retry` is fetched once, over the wider window. `diff_base`: how each release's diff
    base is chosen (`interfaces.DIFF_BASE`; a replay passes the run's). `progress` is called as
    each package is done, fetched or skipped. `max_changes`: end before the first listed package
    that would pass this many changes (`stopped_at`), but take at least one; retries the feed
    doesn't list come first and are always taken. `listing`: the feed range to ask for when it
    isn't `(since, until]` itself (a replay of part of a run, whose snapshot holds only the
    pages the whole run asked for)."""
    stubs = ecosystem.list_changes(*(listing or (since, until)))
    if listing is not None:
        stubs = [stub for stub in stubs if since < stub.cursor <= until]
    starts = {item.name: item.window_start for item in retry}
    listed = {stub.name for stub in stubs}
    again = [
        ChangeStub(name=item.name, cursor=item.cursor) for item in retry if item.name not in listed
    ]
    in_feed_order = sorted(stubs, key=lambda stub: (stub.cursor, stub.name))

    def build(stub: ChangeStub) -> PackageChanges | SkippedPackage:
        start = min(window.start, starts.get(stub.name, window.start))
        try:
            return ecosystem.build_changes(
                stub, Window(start=start, end=window.end), diff_base=diff_base
            )
        except (FetchError, ValueError, ValidationError) as exc:
            # Expected: network failures, malformed packuments (PackumentError is a ValueError).
            return _skip(stub, exc)
        except DiskSpaceError:
            raise  # the machine, not this package: the whole run stops and is retried
        except Exception as exc:
            # Anything else is a parser bug triggered by hostile data. One package must never
            # take down the run (that would let an attacker blind the scanner by publishing a
            # malformed package), so record it loudly and carry on.
            return _skip(stub, exc, prefix="UNEXPECTED ")

    outcomes: list[PackageChanges | SkippedPackage] = []
    found = 0
    stopped_at: int | None = None
    with closing(_ahead(build, [*again, *in_feed_order], workers)) as built:
        for done in built:
            size = 0 if isinstance(done, SkippedPackage) else len(done.changes)
            if (
                max_changes is not None
                and found + size > max_changes
                and len(outcomes) > len(again)
            ):
                stopped_at = in_feed_order[len(outcomes) - len(again) - 1].cursor
                break
            outcomes.append(done)
            found += size
            if progress is not None:
                progress()
    taken = {stub.name for stub in in_feed_order[: len(outcomes) - len(again)]}

    changes: list[Change] = []
    skipped: list[SkippedPackage] = []
    modified: list[datetime] = []
    for outcome in outcomes:
        if isinstance(outcome, SkippedPackage):
            skipped.append(outcome)
        else:
            changes.extend(outcome.changes)
            if outcome.modified_at is not None:
                modified.append(outcome.modified_at)
    feed_start_estimate = _feed_start_estimate(modified)
    popularity_failures: tuple[str, ...] = ()
    if popularity is not None:
        changes, popularity_failures = _with_popularity(popularity, changes, window)
    return IngestResult(
        changes=tuple(sorted(changes, key=lambda c: c.sort_key)),
        skipped=tuple(sorted(skipped, key=lambda s: s.name)),
        packages_seen=len(outcomes),
        popularity_failures=popularity_failures,
        feed_start_estimate=feed_start_estimate,
        # Releases before the feed range's start are only seen if their package changed again
        # later, so a window that starts earlier is only partly covered.
        window_covered=None if feed_start_estimate is None else feed_start_estimate <= window.start,
        stopped_at=stopped_at,
        deferred=tuple(i.name for i in retry if i.name in listed and i.name not in taken),
    )


def _ahead[T](
    build: Callable[[ChangeStub], T], stubs: Sequence[ChangeStub], workers: int
) -> Generator[T]:
    """`build` of each stub, in order, on `workers` threads, with at most `LOOK_AHEAD` more than
    were taken. Closed early, it finishes what it started: so what was fetched is always the
    same. An error stops the rest."""
    rest = iter(stubs)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        waiting = deque(pool.submit(build, stub) for stub in islice(rest, LOOK_AHEAD))
        try:
            while waiting:
                yield waiting.popleft().result()
                waiting.extend(pool.submit(build, stub) for stub in islice(rest, 1))
        except GeneratorExit:
            raise
        except BaseException:
            pool.shutdown(wait=False, cancel_futures=True)
            raise


def _feed_start_estimate(modified: list[datetime]) -> datetime | None:
    """1st percentile of the packages' last-modified times. Not the minimum: some packages reach
    the feed long after they last changed (replication lag), which drags the minimum far
    earlier than the range really reaches. Validated 2026-10-27: minimum 18:36, 1st percentile
    19:52, and an independent release list showed coverage starting at ~19:52."""
    if not modified:
        return None
    ordered = sorted(modified)
    return ordered[len(ordered) // 100]


def _skip(stub: ChangeStub, exc: Exception, prefix: str = "") -> SkippedPackage:
    reason = f"{prefix}{type(exc).__name__}: {exc}".splitlines()[0][:500]
    return SkippedPackage(
        name=stub.name,
        cursor=stub.cursor,
        reason=reason,
        transient=isinstance(exc, TransientFetchError),
    )


def _with_popularity(
    source: PopularitySource, changes: list[Change], window: Window
) -> tuple[list[Change], tuple[str, ...]]:
    """Attach popularity to changes of existing packages. Brand-new packages are skipped: they
    have no download history yet. A failed lookup leaves `popularity` as None."""
    wanted = sorted({c.new.ref.name for c in changes if not c.is_new_package})
    if not wanted:
        return changes, ()
    stats = source.lookup(wanted, window.end)
    enriched = [
        c.model_copy(update={"popularity": stats[c.new.ref.name]}) if c.new.ref.name in stats else c
        for c in changes
    ]
    return enriched, tuple(n for n in wanted if n not in stats)


def write_jsonl(path: Path, records: Iterable[Record]) -> None:
    """One JSON object per line, in the given order. Byte-stable for identical records.
    Atomic (`atomic_output`): streamed to `<name>.tmp`, synced and renamed, so `path` is
    either the whole output or what it was before (a tick killed mid-write used to leave a
    truncated stage output that the next tick's resume took as finished)."""
    with atomic_output(path) as tmp:
        dump_jsonl(tmp, records)


def dump_jsonl(path: Path, records: Iterable[Record]) -> None:
    """`write_jsonl` in place, not atomic: for a temp file a caller renames into place itself
    once it is complete (`atomic_output`)."""
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        for record in records:
            handle.write(record_json(record))
            handle.write("\n")


def record_json(record: Record) -> str:
    """`record` as one line of JSON. A record holding a lone surrogate (untrusted text that
    slipped past `scrub_surrogates` where it entered) is written with it escaped as text, never
    failing the whole stage output (a run's Stage 2 failed on one such tar name, 2026-12-21)."""
    try:
        return record.model_dump_json()
    except PydanticSerializationError:
        dumped = scrub_tree(record.model_dump(mode="json"))
        return json.dumps(dumped, ensure_ascii=False, separators=(",", ":"))


def changes_file(run_dir: Path) -> Path:
    """A run's Stage 0 output: `changes.jsonl`, or `changes.jsonl.zst` once retention has
    compressed it."""
    plain = run_dir / "changes.jsonl"
    return plain if plain.exists() else run_dir / "changes.jsonl.zst"


def read_changes(path: Path) -> Sequence[Change]:
    return list(iter_changes(path))


def iter_changes(path: Path) -> Iterator[Change]:
    """A run's changes one at a time, for readers that must not hold a whole run (the first VM
    run had 110,084)."""
    if path.suffix == ".zst":
        with zstd.open(path, "rt", encoding="utf-8") as handle:
            yield from (Change.load_json(line) for line in handle if line.strip())
        return
    with path.open(encoding="utf-8") as handle:
        yield from (Change.load_json(line) for line in handle if line.strip())
