"""`kitsunox replay copy`: copy finished live runs out of the data directory for offline replays
(step 4 W2, decision 0032).

Retention prunes a run's packuments after 3 days, its large tarballs after 4 to 7 and the run
itself after 7, so a run can only be replayed from a copy made in time. The copy holds what an
offline re-score (`kitsunox rescore --offline`, `replay_run.py`) and the replay summary
(`replay_summary.py`) read, and nothing more:

- per run (`RUN_FILES`, `RUN_GLOBS`): `manifest.json`, the changes, every `*snapshot.json`,
  `follow-on*.jsonl` (later runs' follow-on passes read them), `correlate.jsonl` (the live
  outcome), and the small files a re-score reads (`triage.json`, `correlate.json`,
  `capture.json`, `report/report.json`);
- every blob those snapshots name, as stored (zstd), into the copy's own blob store;
- the label sets the run's `triage.json` and `correlate.json` name and the watchlist its
  manifest names, plus the newest label set (the summary judges with it).

The deployment's audit salt is not copied: it is the service's secret (mode 0640, and the
reviewer's session may not even hold the group). A replay workspace uses a fixed, public salt
instead (`replay_run.REPLAY_SALT`), never a random one. The copied runs are shadow-mode runs,
where the salt decides only which drops the audit counters name: no finding, no report and no
`via` depends on the draw (`funnel.report_via`).

**Read-only on the source.** Source files are only ever opened for reading (`_read_only`),
and everything is copied byte for byte into a temporary file in the destination and renamed:
never a hard link (a link would let a write to the copy reach live data, and
`fs.protected_hardlinks` forbids them anyway) and never a symbolic link. A run is copied only
once its tick has finished (its report's `index.md` is written last) and while no process
holds the data directory's lock; a blob deleted by retention between listing and copying is
counted as missing, not fatal. `copied.json` is written last, so a run directory that has it
is complete.

**Space.** The bytes still to copy are added up first; a copy that would leave less than
`MIN_FREE` (300 GB) free on the destination's disk stops with `CopySpaceError` before writing
anything, and the check is repeated every `CHECK_EVERY` bytes in case something else fills the
disk meanwhile. Each copied run appends a line to `copy-log.jsonl` (bytes new to the copy,
bytes named, blobs missing), from which `copy_rates` gives the GB a day.
"""

from __future__ import annotations

import json
import os
import tempfile
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import IO, Final

from pydantic import Field

from kitsunox import __version__
from kitsunox.core.models import Persisted
from kitsunox.core.run import PART_INFO, DataDir, RunManifest
from kitsunox.reporting.report import REPORT_DIR
from kitsunox.stages.intel import TRIAGE_INFO
from kitsunox.util import disk
from kitsunox.util.disk import GIB, gib
from kitsunox.util.http import Snapshot

MIN_FREE: Final = 300 * GIB
CHECK_EVERY: Final = 1 * GIB
COPY_LOG: Final = "copy-log.jsonl"
COPIED: Final = "copied.json"  # in a copied run's directory, written last
# A run's files the replay reads, when present (`changes.jsonl.zst` once retention compressed
# it), and the patterns of the rest.
RUN_FILES: Final = (
    "manifest.json",
    "changes.jsonl",
    "changes.jsonl.zst",
    PART_INFO,
    "correlate.jsonl",
    "correlate.json",
    TRIAGE_INFO,
    "capture.json",
    f"{REPORT_DIR}/report.json",
)
RUN_GLOBS: Final = ("*snapshot.json", "follow-on*.jsonl")
LABELS: Final = "labels"
WATCHLISTS: Final = "watchlists"
ECOSYSTEM: Final = "npm"
CHUNK: Final = 1 << 20


class CopySpaceError(RuntimeError):
    """The copy would leave less than the floor free on the destination's disk."""


class CopyRecord(Persisted):
    """One run copied (`copied.json` in its directory, and a line of `copy-log.jsonl`)."""

    run_id: str
    as_of: datetime
    copied_at: datetime
    files: int = Field(description="Run files copied.")
    blobs: int = Field(description="Blobs the run's snapshots name.")
    blobs_new: int = Field(description="Of those, copied now (the rest were already there).")
    blobs_missing: int = Field(description="Named but no longer in the source (retention).")
    bytes_new: int = Field(description="Bytes written into the copy for this run.")
    bytes_named: int = Field(description="Stored size of every blob the run names.")
    labels: tuple[str, ...] = ()
    watchlist: str | None = None
    pruned: bool = Field(default=False, description="Retention had pruned the run already.")
    missing_examples: tuple[str, ...] = ()
    written_by: str = __version__


@dataclass(frozen=True)
class _Plan:
    """What one run's copy writes: (source, destination relative to the copy root, size)."""

    run_id: str
    as_of: datetime
    files: tuple[tuple[Path, str, int], ...]
    blobs: tuple[tuple[Path, str, int], ...]
    named: int
    named_bytes: int
    missing: tuple[str, ...]
    labels: tuple[str, ...]
    watchlist: str | None
    pruned: bool


def _read_only(path: Path) -> IO[bytes]:
    """The one way a source file is opened: for reading."""
    return path.open("rb")


def finished_runs(source: DataDir) -> list[str]:
    """Runs whose tick finished (manifest, Stage 4 output and the report's `index.md`, which
    is written last), oldest first."""
    runs = source.root / "runs"
    if not runs.is_dir():
        return []
    return sorted(
        d.name
        for d in runs.iterdir()
        if (d / "manifest.json").is_file()
        and (d / "correlate.jsonl").is_file()
        and (d / REPORT_DIR / "index.md").is_file()
    )


def copied_runs(dest: Path) -> list[str]:
    """Runs fully copied into `dest` (their `copied.json` is there), oldest first."""
    runs = dest / "runs"
    if not runs.is_dir():
        return []
    return sorted(d.name for d in runs.iterdir() if (d / COPIED).is_file())


def _check_paths(source: Path, dest: Path) -> None:
    src, dst = source.resolve(), dest.resolve()
    if src == dst or src in dst.parents or dst in src.parents:
        raise ValueError(f"the copy ({dest}) must be outside the data directory ({source})")


def _named_ids(run_dir: Path, manifest: RunManifest) -> tuple[tuple[str, ...], str | None]:
    """The label sets the run's Stage 1 and Stage 4 used, and its watchlist."""
    labels: set[str] = set()
    for name in (TRIAGE_INFO, "correlate.json"):
        path = run_dir / name
        if not path.is_file():
            continue
        with _read_only(path) as handle:
            info = json.loads(handle.read())
        if not isinstance(info, dict):
            continue
        for block in (info, info.get("intel")):
            if isinstance(block, dict) and isinstance(block.get("known_bad"), str):
                labels.add(block["known_bad"])
    return tuple(sorted(labels)), manifest.watchlist_id


def _plan(source: DataDir, dest: Path, run_id: str, extra_labels: Iterable[str]) -> _Plan:
    run_dir = source.run_dir(run_id)
    with _read_only(run_dir / "manifest.json") as handle:
        manifest = RunManifest.load_json(handle.read())
    names = [n for n in RUN_FILES if (run_dir / n).is_file()]
    for pattern in RUN_GLOBS:
        names += sorted(p.name for p in run_dir.glob(pattern) if p.is_file())
    files = tuple(
        (run_dir / n, f"runs/{run_id}/{n}", (run_dir / n).stat().st_size)
        for n in dict.fromkeys(names)
    )
    digests: set[str] = set()
    for source_path, _, _ in files:
        if source_path.name.endswith("snapshot.json"):
            with _read_only(source_path) as handle:
                snapshot = Snapshot.model_validate_json(handle.read())
            digests.update(e.sha256 for e in snapshot.entries.values())
    blobs: list[tuple[Path, str, int]] = []
    missing: list[str] = []
    named_bytes = 0
    for sha in sorted(digests):
        relative = f"blobs/{sha[:2]}/{sha}.zst"
        path = source.root / relative
        try:
            size = path.stat().st_size
        except FileNotFoundError:
            missing.append(sha)
            continue
        if size == 0:  # what a crash left of a write: not a blob (`BlobStore`)
            missing.append(sha)
            continue
        named_bytes += size
        blobs.append((path, relative, size))
    labels, watchlist = _named_ids(run_dir, manifest)
    labels = tuple(sorted({*labels, *extra_labels}))
    return _Plan(
        run_id=run_id,
        as_of=manifest.as_of,
        files=files,
        blobs=tuple(blobs),
        named=len(digests),
        named_bytes=named_bytes,
        missing=tuple(missing),
        labels=labels,
        watchlist=watchlist,
        pruned=(run_dir / "retention.json").exists(),
    )


def _shared(source: DataDir, plan: _Plan) -> list[tuple[Path, str, int]]:
    """The label sets and watchlist `plan` needs, as (source, relative, size)."""
    out = []
    for labels_id in plan.labels:
        out.append(source.root / LABELS / ECOSYSTEM / f"{labels_id}.json")
    if plan.watchlist is not None:
        out.append(source.root / WATCHLISTS / ECOSYSTEM / f"{plan.watchlist}.json")
    return [(p, str(p.relative_to(source.root)), p.stat().st_size) for p in out if p.is_file()]


def _todo(dest: Path, items: Iterable[tuple[Path, str, int]]) -> list[tuple[Path, str, int]]:
    return [item for item in items if not _present(dest / item[1])]


def _present(path: Path) -> bool:
    try:
        return path.stat().st_size > 0
    except FileNotFoundError:
        return False


class _Space:
    """Checks that a copy leaves at least `floor` free on `dest`'s disk."""

    def __init__(self, dest: Path, floor: int) -> None:
        self.dest = dest
        self.floor = floor
        self.since_check = 0

    def require(self, remaining: int) -> None:
        free = disk.free_bytes(self.dest)  # read at call time: tests replace it
        if free - remaining < self.floor:
            raise CopySpaceError(
                f"copying {gib(remaining)} more into {self.dest} would leave "
                f"{gib(max(0, free - remaining))} free, under the {gib(self.floor)} floor"
            )
        self.since_check = 0


def _copy_file(source: Path, target: Path, mode: int = 0o644) -> int:
    """Copy `source` byte for byte into `target` through a temporary file in `target`'s
    directory, renamed into place. Returns the bytes written."""
    target.parent.mkdir(parents=True, exist_ok=True)
    written = 0
    fd, tmp = tempfile.mkstemp(dir=target.parent, prefix=f".{target.name}.", suffix=".tmp")
    try:
        with _read_only(source) as src, os.fdopen(fd, "wb") as dst:
            while chunk := src.read(CHUNK):
                dst.write(chunk)
                written += len(chunk)
            dst.flush()
            os.fsync(dst.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, target)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
    return written


def copy_runs(
    source: DataDir,
    dest: Path,
    run_ids: Sequence[str],
    *,
    now: datetime,
    min_free: int = MIN_FREE,
) -> list[CopyRecord]:
    """Copy `run_ids` (finished runs of `source`) into `dest`, oldest first, skipping those
    already copied. Raises `CopySpaceError` before writing anything when the copy would leave
    less than `min_free` free, and `ValueError` for a run that isn't finished or a `dest`
    inside the data directory. Never writes to `source`."""
    _check_paths(source.root, dest)
    finished = set(finished_runs(source))
    unknown = [r for r in run_ids if r not in finished]
    if unknown:
        raise ValueError(f"not finished runs of {source.root}: {', '.join(unknown)}")
    done = set(copied_runs(dest))
    newest = _newest_labels(source)
    plans = [
        _plan(source, dest, run_id, (newest,) if newest else ())
        for run_id in sorted(set(run_ids) - done)
    ]
    space = _Space(dest, min_free)
    todo = [_todo(dest, [*p.blobs, *p.files, *_shared(source, p)]) for p in plans]
    space.require(sum(size for items in todo for _, _, size in _unique(items)))
    records = []
    for plan in plans:
        records.append(_copy_one(source, dest, plan, space, now))
    return records


def _unique(items: Iterable[tuple[Path, str, int]]) -> Iterator[tuple[Path, str, int]]:
    seen: set[str] = set()
    for item in items:
        if item[1] not in seen:
            seen.add(item[1])
            yield item


def _copy_one(source: DataDir, dest: Path, plan: _Plan, space: _Space, now: datetime) -> CopyRecord:
    shared = _todo(dest, _shared(source, plan))
    blobs = _todo(dest, plan.blobs)
    files = list(plan.files)  # a run's own files are always copied (a copy left half-done)
    remaining = sum(size for _, _, size in [*shared, *blobs, *files])
    space.require(remaining)
    written = 0
    copied_blobs = 0
    missing = list(plan.missing)
    for path, relative, size in [*blobs, *shared, *files]:
        if space.since_check >= CHECK_EVERY:
            space.require(remaining)
        try:
            count = _copy_file(path, dest / relative)
        except FileNotFoundError:
            if relative.startswith("blobs/"):  # deleted by retention since it was listed
                missing.append(Path(relative).stem)
                remaining -= size
                continue
            raise
        written += count
        remaining -= size
        space.since_check += count
        copied_blobs += relative.startswith("blobs/")
    record = CopyRecord(
        run_id=plan.run_id,
        as_of=plan.as_of,
        copied_at=now,
        files=len(files),
        blobs=plan.named,
        blobs_new=copied_blobs,
        blobs_missing=len(missing),
        bytes_new=written,
        bytes_named=plan.named_bytes,
        labels=plan.labels,
        watchlist=plan.watchlist,
        pruned=plan.pruned,
        missing_examples=tuple(sorted(missing)[:5]),
    )
    body = record.model_dump_json().encode() + b"\n"
    with (dest / COPY_LOG).open("ab") as handle:
        handle.write(body)
    target = dest / "runs" / plan.run_id / COPIED
    fd, tmp = tempfile.mkstemp(dir=target.parent, prefix=f".{COPIED}.", suffix=".tmp")
    with os.fdopen(fd, "wb") as handle:
        handle.write(body)
    os.chmod(tmp, 0o644)
    os.replace(tmp, target)
    return record


def _newest_labels(source: DataDir) -> str | None:
    directory = source.root / LABELS / ECOSYSTEM
    ids = sorted(p.stem for p in directory.glob("*.json")) if directory.is_dir() else []
    return ids[-1] if ids else None


def read_copy_log(dest: Path) -> list[CopyRecord]:
    path = dest / COPY_LOG
    if not path.exists():
        return []
    return [CopyRecord.load_json(line) for line in path.read_bytes().splitlines() if line]


def copy_rates(records: Iterable[CopyRecord]) -> dict[str, dict[str, float]]:
    """GB a day: per UTC day of the runs' `as_of`, the bytes copied new and the bytes named
    (a blob named by two runs counts once in the first, in `new`), with the runs counted."""
    days: dict[str, dict[str, float]] = {}
    first: dict[str, CopyRecord] = {}
    for record in records:  # a run logged twice (a copy killed before `copied.json`): once
        first.setdefault(record.run_id, record)
    for record in first.values():
        day = days.setdefault(
            record.as_of.date().isoformat(), {"runs": 0, "gb_new": 0.0, "gb_named": 0.0}
        )
        day["runs"] += 1
        day["gb_new"] += record.bytes_new / GIB
        day["gb_named"] += record.bytes_named / GIB
    return {
        day: {k: round(v, 3) if k != "runs" else v for k, v in values.items()}
        for day, values in sorted(days.items())
    }
