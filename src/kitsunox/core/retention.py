"""Retention: keep each kind of data as long as it is worth its disk (decision 0023).

Every blob (a zstd-compressed HTTP body under `data/blobs/`) belongs to a **data class**, and
each class has a lifetime in `RetentionPolicy`, measured from the `as_of` of the runs whose
snapshots reference the blob:

| Class | What | Default |
|---|---|---|
| `packument` | Stage 0's registry metadata (`snapshot.json`): what replay needs | 3 days |
| `small-tarball` | a package tarball (`is_tarball`) whose stored blob is <= 1 MiB | 30 days |
| `tarball` | a larger package tarball, or any only the large capture fetched | 7 days |
| `archive` | a repository archive (`is_archive`, Stage 4) | 1 day |
| `other` | everything else the stages fetched (API responses, refs, dependency metadata) | 7 days |

Small tarballs are 88% of the files but 20% of the bytes (measured 2026-12-17), and they are
what a late OSV label most often needs to read: npm deletes malicious tarballs within hours.
The capture of dropped versions of 1 to 16 MiB declared (decision 0024 addendum 2) has a
snapshot of its own (`LARGE_TARBALLS`): its references are `tarball` whatever the blob's stored
size, or 30 days of its many small blobs would take ~130 GB more. A blob another snapshot
references too lives as long as the longer of the two.

`prune` does two things:

1. **Prune runs** older than the packument lifetime (they can no longer be replayed), except
   those `collect` still has to finish (`collect.waiting_runs`, decision 0054):
   **pin** the packument blobs of packages named in the newest label set (any OSV record for
   that name) and the tarballs the stages fetched for them; write `retention.json` with the
   pinned snapshot entries (`replay_ingest` then refuses the run with a clear message;
   `snapshot.json` stays as a record of what was fetched); **compress** `changes.jsonl` to
   `changes.jsonl.zst` (about 10x smaller); and delete the intermediate stage outputs
   (`INTERMEDIATE_OUTPUTS`, also the copies a re-score kept in `before-rescore/`), which
   nothing reads once a run is pruned: a re-score rebuilds them from the changes, and
   everything else reads `correlate.jsonl`, the report, the stage snapshots and
   `FOLLOW_ON_INDEX`, which stay. A file that can't be deleted (a permission error: an
   intermediate output, a blob, an index entry) is logged and skipped; it never stops the
   prune. A run directory
   without a manifest (a tick killed inside `_persist`, which writes it last and atomically)
   is never pruned and never stops the prune: its readable snapshots keep their blobs by
   class, aged from the time in its run id, and the log line names it. A manifest that is
   there but can't be read (another schema, damage) stops the prune before anything is
   deleted (`ManifestUnreadableError`): such a run can't be dated, so nothing it might still
   need can be told apart. `collect` logs the failed prune every tick until it is fixed.
2. **Collect garbage** (`_collect_garbage`): a blob stays while any run that references it is
   at most its class's lifetime old, or it is pinned by a pruned run, or held (below);
   everything else goes, with the immutable-index entries that point at it. A pruned run's
   stage snapshots still count (its small tarballs outlive its packuments); its
   `snapshot.json` doesn't. A blob referenced as two classes lives as long as the longer.
   The immutable index is only a cross-run fetch cache (every hit is also recorded in the
   fetching run's snapshot), so it keeps nothing alive by itself. Callers must hold
   `DataDir.lock()`: a run that is still recording has blobs no snapshot references yet.

**The label hold** (decision 0019). Pins are decided once, from the label set of prune time, so
a version labeled after its run was pruned had lost its tarball (51 of 139 in window A). The
hold, `data/eval/live/hold.json`, keeps blobs `HOLD_DAYS` past their run whatever the class
lifetime says: what live evaluation asks for (reported versions and their diff bases, audited
versions that were flagged and their bases (`audit`, since step 3), the review sample). A
version that is later labeled, or whose reviewer verdict is malicious
(`evaluation.live.hold_requests`), is held for good (`until` None). Labeled pins have their own
budget, `HOLD_LABELED_CAP_BYTES`: past it the hold report warns, but a labeled pin is never
dropped. The others are capped at `HOLD_CAP_BYTES`, counting only themselves: past it, the
lower priority and older go first (`sample`, then `audit`, then `reported`). Until 2026-12-17
labeled pins counted against the one cap, so once they filled it every other pin was dropped
(devlog 2026-12-07). Blobs no longer on disk leave the hold. The old `small` reason (tarballs of at
most 64 KB, 30 days) is covered by the `small-tarball` class; such entries are dropped when an
old hold file is read.

**Caches** (`prune_caches`). Stage 2's rule results and Stage 3's capabilities are cached per
file content, each in one SQLite database (`data/cache/static.sqlite`, `ast.sqlite`; pure: a hit
gives what recomputing would; decision 0025). Each row records the UTC day it was last used.
Rows unused for more than `CACHE_KEEP_DAYS` whole days go (so 2 to 3 days after the last use); a
later miss recomputes the same result. Until 2026-12-17 each entry was a tiny file (~14 per
change, ~20 GB of 4 KB blocks a day); the first prune of the new code removes those per-file
directories (`data/cache/static/`, `ast/`).
"""

from __future__ import annotations

import os
import shutil
import sqlite3
from collections.abc import Callable, Collection, Iterable
from compression import zstd
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Final, Literal

from pydantic import Field, model_validator

from kitsunox.core.models import Persisted, Record
from kitsunox.core.run import (
    CAPTURE_LARGE_SNAPSHOT,
    RESCORE_ORIGINALS,
    STAGE_SNAPSHOTS,
    STATIC_SNAPSHOT,
    TRIAGE_SNAPSHOT,
    DataDir,
    RunManifest,
)
from kitsunox.stages.ingest import changes_file, iter_changes
from kitsunox.util import sqlite_cache
from kitsunox.util.files import atomic_write, sync_file
from kitsunox.util.http import Snapshot, SnapshotEntry

COMPRESS_CHUNK: Final = 1 << 20
MIB: Final = 1 << 20
# Stage outputs that only feed the next stage. A pruned run loses them (a re-score rebuilds
# them from the changes); its `correlate.jsonl`, report, stage snapshots and follow-on index
# stay, since the ledger, the queue, the viewer and later runs' follow-on pass read those.
INTERMEDIATE_OUTPUTS: Final = ("triage.jsonl", "batches.jsonl", "static.jsonl", "ast.jsonl")
# What the atomic writers (`util/files`) name their temp files with; a pruned run loses any a
# killed write left behind.
TEMP_SUFFIX: Final = ".tmp"
# How old a temp file in the blob store or the immutable index is before it is taken for a killed
# write's: a write takes seconds.
TEMP_KEPT: Final = timedelta(days=1)
HOLD_FILE: Final = Path("eval") / "live" / "hold.json"  # under the data directory
HOLD_DAYS: Final = 30
# Reported and sampled pins. The owner approved ~10 GB for the hold (decision 0019).
HOLD_CAP_BYTES: Final = 15 * 10**9
# Labeled pins (OSV-labeled or a malicious verdict), counted apart: over it, a warning only.
HOLD_LABELED_CAP_BYTES: Final = 100 * 10**9
# Pure caches under the data directory's `cache/`, by content hash (`stages.static.ContentCache`,
# `stages.ast.CapabilityCache`): `DataDir.cache_db(name)`, and before decision 0025 a directory
# of one file per entry, `cache/<name>/`. Nothing else there is touched.
CACHES: Final = ("static", "ast")
CACHE_KEEP_DAYS: Final = 2
# `audit` (step 3, W10): an audited version that was flagged, with its diff base: the funnel's
# audit draws are what measure each gate's losses (decision 0030), so a catch must stay readable.
HoldReason = Literal["labeled", "reported", "audit", "sample"]
HOLD_PRIORITY: Final[tuple[HoldReason, ...]] = ("labeled", "reported", "audit", "sample")
DataClass = Literal["packument", "small-tarball", "tarball", "archive", "other"]
DATA_CLASSES: Final[tuple[DataClass, ...]] = (
    "packument",
    "small-tarball",
    "tarball",
    "archive",
    "other",
)
# The snapshots whose tarballs are the `tarball` class whatever their stored size.
LARGE_TARBALLS: Final = frozenset({CAPTURE_LARGE_SNAPSHOT})
# What an unfinished run's next stages read, whatever its class's lifetime: Stage 3 the tarballs
# Stage 2 fetched. Not the captures, which no stage reads.
STILL_READ: Final = frozenset({"snapshot.json", TRIAGE_SNAPSHOT, STATIC_SNAPSHOT})
# Buckets of the prune report besides the data classes: kept only because a pruned run pinned
# it or the hold keeps it; freed with no run referencing it within the longest lifetime.
PINNED: Final = "pinned"
HELD: Final = "held"
UNREFERENCED: Final = "unreferenced"
# Prunes run about daily (`collect.PRUNE_EVERY`), so a blob usually expires up to a day before
# the prune that deletes it: its run's snapshots are still read that long, for the report only.
ATTRIBUTION_SLACK: Final = timedelta(days=2)


class RetentionPolicy(Record):
    """How long each data class's blobs are kept, in days after the `as_of` of the newest run
    that references them. A run's directory is pruned once it is older than `packument_days`
    (it can no longer be replayed). `kitsunox collect`, `data prune` and `schedule systemd`
    expose each field: `--keep-days` sets `other_days` (and, as before, the review queue's
    horizon), `--keep-repo-days` sets `archive_days`."""

    packument_days: int = Field(default=3, ge=1, description="Stage 0 metadata: replay.")
    small_tarball_days: int = Field(default=30, ge=1)
    tarball_days: int = Field(default=7, ge=1, description="Tarballs over the small size.")
    archive_days: int = Field(default=1, ge=1, description="Repository archives (Stage 4).")
    other_days: int = Field(default=7, ge=1)
    small_tarball_bytes: int = Field(default=MIB, ge=0, description="Stored (zstd) size.")

    def lifetime(self, data_class: DataClass) -> timedelta:
        days = {
            "packument": self.packument_days,
            "small-tarball": self.small_tarball_days,
            "tarball": self.tarball_days,
            "archive": self.archive_days,
            "other": self.other_days,
        }[data_class]
        return timedelta(days=days)

    @property
    def longest(self) -> timedelta:
        return max(self.lifetime(c) for c in DATA_CLASSES)

    def tarball_class(self, stored_bytes: int) -> DataClass:
        return "small-tarball" if stored_bytes <= self.small_tarball_bytes else "tarball"

    def describe(self) -> str:
        return (
            f"packuments {self.packument_days}d, tarballs <= {_size(self.small_tarball_bytes)} "
            f"{self.small_tarball_days}d, larger {self.tarball_days}d, archives "
            f"{self.archive_days}d, other {self.other_days}d"
        )


DEFAULT_RETENTION: Final = RetentionPolicy()


class RetentionMarker(Persisted):
    pruned_at: datetime
    keep_days: int = Field(description="The packument lifetime the run was pruned at.")
    retained: dict[str, SnapshotEntry]


class ManifestUnreadableError(Exception):
    """A run's `manifest.json` is there but can't be read: `prune` deletes nothing."""


class ClassBytes(Record):
    blobs: int = 0
    bytes: int = 0


class PruneReport(Record):
    runs_pruned: tuple[str, ...]
    runs_incomplete: tuple[str, ...] = Field(
        default=(), description="Run directories without a manifest (a crashed tick)."
    )
    blobs_pinned: int
    blobs_deleted: int
    bytes_freed: int
    blobs_held: int = 0
    intermediates_deleted: int = Field(0, description="Stage outputs of pruned runs (files).")
    intermediate_bytes: int = 0
    not_deleted: tuple[str, ...] = Field(
        default=(),
        description="Files that could not be deleted (a permission error): skipped, retried "
        "by the next prune.",
    )
    freed: dict[str, ClassBytes] = Field(
        default_factory=dict, description="By data class, `unreferenced` (blobs)."
    )
    kept: dict[str, ClassBytes] = Field(
        default_factory=dict, description="By data class, then `pinned`, `held` (blobs)."
    )

    def describe(self) -> str:
        """The log line: runs, blobs and bytes freed and kept per class."""

        def per(buckets: dict[str, ClassBytes]) -> str:
            return (
                ", ".join(f"{name} {_gb(b.bytes)} ({b.blobs})" for name, b in buckets.items())
                or "nothing"
            )

        return (
            f"{len(self.runs_pruned)} runs pruned ({self.intermediates_deleted} intermediate "
            f"outputs deleted, {_gb(self.intermediate_bytes)}), {self.blobs_pinned} blobs "
            f"pinned, {self.blobs_deleted} blobs deleted ({_gb(self.bytes_freed)}); freed: "
            f"{per(self.freed)}; kept: {per(self.kept)}"
            + (
                f"; {len(self.not_deleted)} files could not be deleted (skipped, retried "
                f"next prune): {', '.join(self.not_deleted[:3])}"
                + (", ..." if len(self.not_deleted) > 3 else "")
                if self.not_deleted
                else ""
            )
            + (
                f"; {len(self.runs_incomplete)} run directories without a manifest "
                f"(a crashed tick; nothing reads them, remove by hand): "
                f"{', '.join(self.runs_incomplete[:3])}"
                + (", ..." if len(self.runs_incomplete) > 3 else "")
                if self.runs_incomplete
                else ""
            )
        )


class CachePruneReport(Record):
    rows_deleted: int = Field(description="Cache rows unused for more than the keep days.")
    database_bytes: int = Field(description="The databases' size on disk after the prune.")
    old_files_deleted: int = Field(default=0, description="Entries of the old per-file caches.")
    old_bytes_freed: int = Field(
        default=0, description="Disk blocks the old per-file caches held, not file sizes."
    )
    failed: tuple[str, ...] = Field(
        default=(), description="Caches that could not be pruned this time (busy, disk error)."
    )

    def describe(self, keep_days: int = CACHE_KEEP_DAYS) -> str:
        """`caches: 12,345 entries unused for 2 days deleted (databases 1.23 GB)`, plus the old
        per-file caches' removal and any cache that could not be pruned."""
        text = (
            f"caches: {self.rows_deleted:,} entries unused for {keep_days} days deleted "
            f"(databases {self.database_bytes / 1e9:.2f} GB)"
        )
        if self.old_files_deleted:
            text += (
                f", old per-file caches removed ({self.old_files_deleted:,} files, "
                f"{self.old_bytes_freed / 1e9:.2f} GB)"
            )
        if self.failed:
            text += f", not pruned: {'; '.join(self.failed)}"
        return text


class HeldBlob(Record):
    until: datetime | None = Field(description="Held until then; None: for good (labeled).")
    size: int = Field(description="Bytes on disk (the compressed blob), set by `update_hold`.")
    reason: HoldReason
    ref: str = Field(description="`name@version` it was held for (untrusted package text).")
    run_id: str


class Hold(Persisted):
    updated_at: datetime
    cap_bytes: int = Field(description="The cap on pins other than `labeled`.")
    blobs: dict[str, HeldBlob] = Field(default_factory=dict, description="SHA-256 -> why.")

    @model_validator(mode="before")
    @classmethod
    def _drop_small(cls, data: Any) -> Any:
        """Hold files written before 2026-12-17 have `small` entries (tarballs of at most
        64 KB, 30 days); the `small-tarball` data class keeps those blobs now."""
        if isinstance(data, dict) and isinstance(data.get("blobs"), dict):
            blobs = {
                sha: held
                for sha, held in data["blobs"].items()
                if not (isinstance(held, dict) and held.get("reason") == "small")
            }
            data = {**data, "blobs": blobs}
        return data

    def digests(self, now: datetime) -> set[str]:
        return {sha for sha, b in self.blobs.items() if b.until is None or b.until > now}

    @property
    def held_bytes(self) -> int:
        return sum(b.size for b in self.blobs.values())

    @property
    def labeled_bytes(self) -> int:
        return sum(b.size for b in self.blobs.values() if b.reason == "labeled")


class HoldReport(Record):
    held: int
    held_bytes: int
    added: int
    expired: int
    missing: int = Field(description="Left the hold: the blob is no longer on disk.")
    dropped: int = Field(description="Left the hold over the cap (never `labeled`).")
    dropped_bytes: int
    labeled: int = 0
    labeled_bytes: int = 0
    labeled_cap_bytes: int = HOLD_LABELED_CAP_BYTES

    @property
    def labeled_over_cap(self) -> bool:
        return self.labeled_bytes > self.labeled_cap_bytes


def hold_path(data: DataDir) -> Path:
    return data.root / HOLD_FILE


def read_hold(data: DataDir) -> Hold | None:
    path = hold_path(data)
    return Hold.load_json(path.read_bytes()) if path.exists() else None


def held_digests(data: DataDir, now: datetime) -> set[str]:
    """What the hold keeps now (empty without a hold file)."""
    hold = read_hold(data)
    return hold.digests(now) if hold else set()


def update_hold(
    data: DataDir,
    requests: Iterable[tuple[str, HeldBlob]],
    *,
    now: datetime,
    cap_bytes: int = HOLD_CAP_BYTES,
    labeled_cap_bytes: int = HOLD_LABELED_CAP_BYTES,
) -> tuple[Hold, HoldReport]:
    """Merge `requests` (SHA-256, why) into the hold: the later `until` and the higher
    priority win. Expired entries and blobs no longer on disk leave; then the pins other than
    `labeled` are capped at `cap_bytes` (their own bytes only). Labeled pins are never
    dropped: past `labeled_cap_bytes` the report says so (`labeled_over_cap`). Written
    atomically. The caller holds the lock."""
    old = read_hold(data)
    blobs = dict(old.blobs) if old else {}
    added = 0
    for sha, wanted in requests:
        current = blobs.get(sha)
        if current is None:
            added += 1
            blobs[sha] = wanted
        else:
            blobs[sha] = _merge(current, wanted)
    expired = [s for s, b in blobs.items() if b.until is not None and b.until <= now]
    for sha in expired:
        del blobs[sha]
    missing = []
    for sha in list(blobs):
        on_disk = _blob_size(data, sha)
        if on_disk is None:
            missing.append(sha)
            del blobs[sha]
        elif on_disk != blobs[sha].size:
            blobs[sha] = blobs[sha].model_copy(update={"size": on_disk})
    others = sum(b.size for b in blobs.values() if b.reason != "labeled")
    dropped = dropped_bytes = 0
    order = sorted(
        (s for s, b in blobs.items() if b.reason != "labeled"),
        key=lambda s: (
            -HOLD_PRIORITY.index(blobs[s].reason),
            blobs[s].until or now,
            s,
        ),
    )
    for sha in order:
        if others <= cap_bytes:
            break
        others -= blobs[sha].size
        dropped_bytes += blobs[sha].size
        dropped += 1
        del blobs[sha]
    hold = Hold(updated_at=now, cap_bytes=cap_bytes, blobs=dict(sorted(blobs.items())))
    atomic_write(hold_path(data), hold.model_dump_json(indent=1).encode() + b"\n")
    return hold, HoldReport(
        held=len(blobs),
        held_bytes=hold.held_bytes,
        added=added,
        expired=len(expired),
        missing=len(missing),
        dropped=dropped,
        dropped_bytes=dropped_bytes,
        labeled=sum(b.reason == "labeled" for b in blobs.values()),
        labeled_bytes=hold.labeled_bytes,
        labeled_cap_bytes=labeled_cap_bytes,
    )


def _blob_size(data: DataDir, sha: str) -> int | None:
    """Bytes a blob takes on disk; None if absent (an empty blob, left by a crash, counts as
    absent, as in the blob store)."""
    try:
        size = (data.root / "blobs" / sha[:2] / f"{sha}.zst").stat().st_size
    except OSError:
        return None
    return size or None


def _merge(a: HeldBlob, b: HeldBlob) -> HeldBlob:
    reason = min(a.reason, b.reason, key=HOLD_PRIORITY.index)
    first = a if a.reason == reason else b
    until = None if a.until is None or b.until is None else max(a.until, b.until)
    return first.model_copy(update={"until": until})


def prune(
    data: DataDir,
    *,
    now: datetime,
    policy: RetentionPolicy = DEFAULT_RETENTION,
    pinned_names: Collection[str],
    metadata_url: Callable[[str], str],
    is_tarball: Callable[[str], bool],
    is_archive: Callable[[str], bool],
    held: Collection[str] = (),
    unfinished: Collection[str] = (),
    log: Callable[[str], None] | None = None,
) -> PruneReport:
    """Prune runs older than the packument lifetime, then delete the blobs no class lifetime,
    pin or hold keeps (module docstring). `metadata_url` maps a package name to the URL its
    metadata was fetched from; `is_tarball` and `is_archive` pick package tarballs and
    repository archives by URL (all ecosystem-specific). `held` digests (the label hold) are
    never deleted. `unfinished` runs, whose stages are still to be finished, are not pruned
    whatever their age, and keep what their next stages read until they are: the intermediate
    outputs, the packuments and Stage 2's tarballs (`STILL_READ`, decision 0054). Raises
    `ManifestUnreadableError`, before anything is changed, if a run's manifest is there but can't
    be read. A file that can't be deleted (an intermediate output, a blob, an index entry) is
    named in `not_deleted` (and passed to `log`, if given) and left for the next prune: one never
    stops the rest."""
    cutoff = now - policy.lifetime("packument")
    runs_root = data.root / "runs"
    run_dirs = sorted(p for p in runs_root.iterdir() if p.is_dir()) if runs_root.exists() else []
    runs: list[tuple[Path, datetime]] = []
    pruned: list[str] = []
    incomplete: list[str] = []
    pinned = dropped = dropped_bytes = 0
    undeletable: list[str] = []

    def log_undeletable(path: Path, exc: OSError) -> None:
        undeletable.append(str(path))
        if log is not None:
            log(f"prune: can't delete {path} ({type(exc).__name__}: {exc.strerror}); skipped")

    manifests: list[tuple[Path, RunManifest]] = []
    for run_dir in run_dirs:  # every manifest is read before anything is changed or deleted
        try:
            manifest = RunManifest.load_json((run_dir / "manifest.json").read_bytes())
        except FileNotFoundError:
            # A tick killed inside `_persist` (out of memory, a full disk) leaves a directory
            # without its manifest, which is written last (atomically: a manifest that is
            # there is whole). No reader uses such a run. Its snapshots still keep their
            # blobs by class, aged from the time in its id, so one crashed tick never stops
            # every prune.
            incomplete.append(run_dir.name)
            started = _as_of_from_id(run_dir.name)
            if started is not None:
                runs.append((run_dir, started))
            continue
        except (OSError, ValueError) as exc:
            # There but unreadable (another schema, a damaged disk): its run can't be dated or
            # told apart from a live one, so nothing is deleted at all.
            raise ManifestUnreadableError(
                f"{run_dir / 'manifest.json'} can't be read ({type(exc).__name__}: "
                f"{_first_line(exc)}): nothing pruned. Fix or move that run directory; until "
                "then no prune runs and the disk fills"
            ) from exc
        manifests.append((run_dir, manifest))
    for run_dir, manifest in manifests:
        runs.append((run_dir, manifest.as_of))
        marker = run_dir / "retention.json"
        waits = manifest.run_id in unfinished
        if manifest.as_of < cutoff and not marker.exists() and not waits:
            pinned += _prune_run(run_dir, now, policy.packument_days, pinned_names, metadata_url)
            pruned.append(manifest.run_id)
        if marker.exists():  # also a run pruned earlier, or by a crash before this step
            files, size = _drop_intermediates(run_dir, log_undeletable)
            dropped += files
            dropped_bytes += size
    runs.sort(key=lambda r: r[0])
    kept, freed = _collect_garbage(
        data,
        runs,
        now=now,
        policy=policy,
        is_tarball=is_tarball,
        is_archive=is_archive,
        held=frozenset(held),
        incomplete=frozenset(incomplete),
        unfinished=frozenset(unfinished),
        failed=log_undeletable,
    )
    return PruneReport(
        runs_pruned=tuple(pruned),
        runs_incomplete=tuple(incomplete),
        blobs_pinned=pinned,
        blobs_deleted=sum(b.blobs for b in freed.values()),
        bytes_freed=sum(b.bytes for b in freed.values()),
        blobs_held=len(held),
        intermediates_deleted=dropped,
        intermediate_bytes=dropped_bytes,
        not_deleted=tuple(undeletable),
        freed=freed,
        kept=kept,
    )


def prune_caches(
    data: DataDir, *, now: datetime, keep_days: int = CACHE_KEEP_DAYS
) -> CachePruneReport:
    """Delete cache rows unused for more than `keep_days` whole days, and the old per-file cache
    directories. Callers hold `DataDir.lock()`, as the stages do; `eval run` doesn't, and may use
    the databases at the same time (SQLite's WAL and busy timeout handle that). Never raises for
    a cache: one that is busy past the timeout or fails is named in `failed` and pruned next
    time; a damaged one is deleted (it is recreated empty on next use)."""
    rows = size = 0
    failed: list[str] = []
    for name in CACHES:
        path = data.cache_db(name)
        try:
            rows += sqlite_cache.prune(path, now=now.timestamp(), keep_days=keep_days)
        except (sqlite3.Error, OSError) as exc:
            failed.append(f"{name} ({exc})")
        size += sqlite_cache.database_bytes(path)
    files, blocks = _remove_old_caches(data)
    return CachePruneReport(
        rows_deleted=rows,
        database_bytes=size,
        old_files_deleted=files,
        old_bytes_freed=blocks,
        failed=tuple(failed),
    )


def _remove_old_caches(data: DataDir) -> tuple[int, int]:
    """Delete the per-file caches of before decision 0025 (`cache/static/`, `cache/ast/`):
    (files deleted, bytes of disk blocks freed). Tolerant of files vanishing meanwhile."""
    deleted = freed = 0
    for name in CACHES:
        root = data.root / "cache" / name
        if not root.is_dir() or root.is_symlink():
            continue
        for directory, _, names in os.walk(root, topdown=False):
            for file in names:
                path = Path(directory) / file
                try:
                    blocks = path.lstat().st_blocks * 512
                    path.unlink()
                except FileNotFoundError:
                    continue
                deleted += 1
                freed += blocks
            try:
                Path(directory).rmdir()
            except OSError:  # a file appeared meanwhile: removed next time
                continue
    return deleted, freed


def _prune_run(
    run_dir: Path,
    now: datetime,
    keep_days: int,
    pinned_names: Collection[str],
    metadata_url: Callable[[str], str],
) -> int:
    # changes_file, not changes.jsonl: after a crash between compressing and writing the
    # marker, only the .zst exists, and the retry must still pin from it. One streamed pass:
    # a whole run as objects is ~32 KB a change (~13 GB for the 4-day catch-up of 405k).
    plain = run_dir / "changes.jsonl"
    urls: set[str] = set()
    for change in iter_changes(changes_file(run_dir)):
        if change.new.ref.name in pinned_names:
            urls.add(metadata_url(change.new.ref.name))
            urls.update(
                snap.artifact.url
                for snap in (change.new, change.previous)
                if snap is not None and snap.artifact is not None
            )
    entries = dict(Snapshot.load(run_dir / "snapshot.json").entries)
    for name in STAGE_SNAPSHOTS:
        if (run_dir / name).exists():
            entries |= Snapshot.load(run_dir / name).entries
    retained = {k: e for k, e in sorted(entries.items()) if e.url in urls}
    marker = RetentionMarker(pruned_at=now, keep_days=keep_days, retained=retained)
    if plain.exists():
        packed = run_dir / "changes.jsonl.zst"
        tmp = packed.with_suffix(".zst.tmp")
        _compress(plain, tmp)
        sync_file(tmp)  # before the rename, and before `plain` goes
        os.replace(tmp, packed)
        plain.unlink()
    # Written last: a crash before this point leaves the run unpruned, so it is retried.
    # Atomic: a torn marker would make every later prune of this data dir fail to load it.
    atomic_write(run_dir / "retention.json", (marker.model_dump_json(indent=2) + "\n").encode())
    return len(retained)


def _temp_files(directory: Path) -> list[Path]:
    """The temp files a killed write left in `directory` (`TEMP_SUFFIX`): `atomic_output`'s
    `<name>.tmp` and `atomic_write`'s `.<name>.<pid>.<thread>.tmp`. Only a pruned run's are
    taken, so nothing is still writing them (and writers hold `DataDir.lock()`, as the prune
    does)."""
    try:
        return sorted(
            p for p in directory.iterdir() if p.name.endswith(TEMP_SUFFIX) and p.is_file()
        )
    except FileNotFoundError:
        return []


def _drop_intermediates(run_dir: Path, failed: Callable[[Path, OSError], None]) -> tuple[int, int]:
    """Delete a pruned run's `INTERMEDIATE_OUTPUTS`, and the copies a re-score kept of them
    under `RESCORE_ORIGINALS` (nothing reads those either; the ledger reads only that
    directory's `correlate.jsonl`, report and snapshots), and any temp file a killed write left
    behind in either (`_temp_files`: a tick OOM-killed while streaming `correlate.jsonl.tmp`
    leaves gigabytes, and a run never resumed never overwrites it): files deleted, bytes
    freed. A file
    that can't be deleted (a directory the reviewer's `kitsunox rescore` made without group
    write access, before it set the mode itself) is passed to `failed` and skipped: garbage
    collection, which frees far more, must still run."""
    files = size = 0
    directories = (run_dir, run_dir / RESCORE_ORIGINALS)
    for path in (
        *(directory / name for directory in directories for name in INTERMEDIATE_OUTPUTS),
        *(left for directory in directories for left in _temp_files(directory)),
    ):
        try:
            found = path.stat().st_size
            path.unlink()
        except FileNotFoundError:
            continue
        except OSError as exc:
            failed(path, exc)
            continue
        size += found
        files += 1
    return files, size


def _first_line(exc: BaseException) -> str:
    text = str(exc).strip().splitlines()
    return text[0][:200] if text else ""


def _as_of_from_id(run_id: str) -> datetime | None:
    """The `as_of` a run id names (`core.run`: `%Y%m%dT%H%M%SZ-<ecosystem>`), if it is one."""
    try:
        return datetime.strptime(run_id.split("-", 1)[0], "%Y%m%dT%H%M%SZ").replace(tzinfo=UTC)
    except ValueError:
        return None


def _compress(source: Path, target: Path) -> None:
    """zstd level 9, streamed in `COMPRESS_CHUNK` pieces. The frames can differ from a one-shot
    `zstd.compress`; nothing hashes them, and the decompressed bytes are the same."""
    with source.open("rb") as plain, zstd.open(target, "wb", level=9) as packed:
        shutil.copyfileobj(plain, packed, COMPRESS_CHUNK)


_EPOCH: Final = datetime(1970, 1, 1, tzinfo=UTC)
_MICROSECOND: Final = timedelta(microseconds=1)


def _micros(moment: datetime) -> int:
    return (moment - _EPOCH) // _MICROSECOND


def _pack(deadline: datetime, data_class: DataClass) -> int:
    """A deadline and its class in one int (millions of digests are tracked); the later
    deadline compares greater."""
    return _micros(deadline) * 8 + DATA_CLASSES.index(data_class)


def _collect_garbage(
    data: DataDir,
    runs: list[tuple[Path, datetime]],
    *,
    now: datetime,
    policy: RetentionPolicy,
    is_tarball: Callable[[str], bool],
    is_archive: Callable[[str], bool],
    held: Collection[str],
    incomplete: Collection[str] = frozenset(),
    unfinished: Collection[str] = frozenset(),
    failed: Callable[[Path, OSError], None] = lambda path, exc: None,
) -> tuple[dict[str, ClassBytes], dict[str, ClassBytes]]:
    """Delete what nothing keeps; returns (kept, freed) by bucket. A run's snapshots are read
    while it is at most `policy.longest` old, plus `ATTRIBUTION_SLACK` so that what expires
    between two prunes is still counted under its class (an older run can keep nothing alive);
    a pruned run's `snapshot.json` never counts again, and what an `unfinished` one's next stages
    read (`STILL_READ`) always does. The `incomplete` runs (no manifest) count what of their
    snapshots can be read. A file that can't be deleted is passed to `failed` and skipped; a blob
    whose index entry couldn't be deleted is kept with it."""
    pinned: set[str] = set()
    # Per digest: the latest deadline of its size-independent references, packed with its
    # class (`_pack`); and, for tarballs, the newest run that references it, since a tarball's
    # class depends on the size of its blob on disk (except in `LARGE_TARBALLS`).
    deadlines: dict[str, int] = {}
    tarballs: dict[str, datetime] = {}
    waited_for: set[str] = set()  # the tarballs an unfinished run still reads
    for run_dir, as_of in runs:
        marker_path = run_dir / "retention.json"
        is_pruned = marker_path.exists()
        if is_pruned:
            marker = RetentionMarker.load_json(marker_path.read_bytes())
            pinned.update(e.sha256 for e in marker.retained.values())
        waits = run_dir.name in unfinished
        if now - as_of > policy.longest + ATTRIBUTION_SLACK and not waits:
            continue
        for name in ("snapshot.json", *STAGE_SNAPSHOTS):
            needed = waits and name in STILL_READ
            snapshot = _read_snapshot(
                run_dir, name, as_of, now, policy, is_pruned, run_dir.name in incomplete
            )
            for entry in snapshot.entries.values() if snapshot else ():
                sha = entry.sha256
                data_class: DataClass
                deadline: datetime | None = None
                if name == "snapshot.json":
                    data_class = "packument"
                    if is_pruned:  # can't be replayed: named for the report, kept for nothing
                        deadline = as_of
                elif is_archive(entry.url):
                    data_class = "archive"
                elif name in LARGE_TARBALLS and is_tarball(entry.url):
                    data_class = "tarball"
                elif is_tarball(entry.url):
                    if sha not in tarballs or tarballs[sha] < as_of:
                        tarballs[sha] = as_of
                    if needed:
                        waited_for.add(sha)
                    continue
                else:
                    data_class = "other"
                until = deadline or as_of + policy.lifetime(data_class)
                packed = _pack(max(until, now) if needed else until, data_class)
                if packed > deadlines.get(sha, -1):
                    deadlines[sha] = packed

    now_us = _micros(now)
    alive: set[str] = set()
    doomed: list[tuple[Path, int, str]] = []

    def leftover(path: Path) -> None:
        """Delete the temp file of a killed `atomic_write` (a Stage 4 that was ended, decision
        0047): no digest names it. Not a recent one, in case something writes without the lock."""
        if not path.name.endswith(TEMP_SUFFIX):
            return
        try:
            found = path.stat()
        except FileNotFoundError:
            return
        if found.st_mtime < (now - TEMP_KEPT).timestamp():
            doomed.append((path, found.st_size, UNREFERENCED))

    kept: dict[str, list[int]] = {}
    blob_root = data.root / "blobs"
    for path in blob_root.glob("??/*") if blob_root.exists() else ():
        if path.suffix != ".zst":
            leftover(path)
            continue
        sha = path.name.removesuffix(".zst")
        size = path.stat().st_size
        best = deadlines.get(sha, -1)
        if sha in tarballs:
            data_class = policy.tarball_class(size)
            until = tarballs[sha] + policy.lifetime(data_class)
            best = max(best, _pack(max(until, now) if sha in waited_for else until, data_class))
        referenced = DATA_CLASSES[best % 8] if best >= 0 else None
        if referenced is not None and best // 8 >= now_us:
            bucket: str = referenced
        elif sha in pinned:
            bucket = PINNED
        elif sha in held:
            bucket = HELD
        else:
            doomed.append((path, size, referenced or UNREFERENCED))
            continue
        alive.add(sha)
        counts = kept.setdefault(bucket, [0, 0])
        counts[0] += 1
        counts[1] += size

    stuck: set[str] = set()
    if data.immutable_index.exists():
        # Index entries go first: a crash then leaves an orphan blob (collected next time),
        # never an index entry pointing at a deleted blob. An entry whose blob is already
        # gone goes too: it can only be a miss.
        for path in data.immutable_index.glob("??/*"):
            if path.suffix != ".json":
                leftover(path)
                continue
            try:
                indexed = SnapshotEntry.model_validate_json(path.read_bytes()).sha256
            except ValueError:
                indexed = None  # damaged: fetching treats it as a miss, so it can go
            if indexed not in alive:
                try:
                    path.unlink()
                except FileNotFoundError:
                    continue
                except OSError as exc:
                    failed(path, exc)
                    if indexed is not None:
                        stuck.add(indexed)

    freed: dict[str, list[int]] = {}
    for path, size, bucket in doomed:
        if path.name.removesuffix(".zst") in stuck:
            continue  # its index entry is still there: deleted next time, with it
        try:
            path.unlink()
        except FileNotFoundError:
            continue
        except OSError as exc:
            failed(path, exc)
            continue
        counts = freed.setdefault(bucket, [0, 0])
        counts[0] += 1
        counts[1] += size
    return _buckets(kept), _buckets(freed)


def _read_snapshot(
    run_dir: Path,
    name: str,
    as_of: datetime,
    now: datetime,
    policy: RetentionPolicy,
    is_pruned: bool,
    incomplete: bool = False,
) -> Snapshot | None:
    """A run's snapshot for garbage collection, or None when it can't matter. Stage snapshots
    are optional; Stage 0's is required while the run is unpruned. Once pruned, Stage 0's is
    read only for the report, within `ATTRIBUTION_SLACK` of the prune, and a damaged one is
    skipped. Any other snapshot that fails to load raises, before anything is deleted, except
    in an `incomplete` run (no manifest: a tick killed while writing it), which nothing reads:
    there a missing or damaged one is skipped."""
    path = run_dir / name
    if incomplete:
        try:
            return Snapshot.load(path) if path.exists() else None
        except OSError, ValueError:
            return None
    if name != "snapshot.json":
        return Snapshot.load(path) if path.exists() else None
    if not is_pruned:
        return Snapshot.load(path)
    if now - as_of > policy.lifetime("packument") + ATTRIBUTION_SLACK:
        return None
    try:
        return Snapshot.load(path)
    except OSError, ValueError:
        return None


_BUCKET_ORDER: Final = (*DATA_CLASSES, PINNED, HELD, UNREFERENCED)


def _buckets(counts: dict[str, list[int]]) -> dict[str, ClassBytes]:
    return {
        name: ClassBytes(blobs=counts[name][0], bytes=counts[name][1])
        for name in _BUCKET_ORDER
        if name in counts
    }


def _gb(size: int) -> str:
    return f"{size / 1e9:.2f} GB"


def _size(size: int) -> str:
    return f"{size / MIB:g} MiB" if size % MIB == 0 else f"{size} bytes"
