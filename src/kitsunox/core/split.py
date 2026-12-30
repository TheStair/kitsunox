"""Cut a recorded run that is too large for the stages into parts, each a run of its own
(decision 0054).

    runs/<run_id>/
        split.json              SplitPlan: the parts, decided once; `complete` when all are there
        parts/<part id>/        parts being written; gone once they are in `runs/`

A part holds the parent's lines for a contiguous piece of its feed range, copied as they are, so
every change is in exactly one part and a package's versions stay together. It is an ordinary
run: a manifest of its own, the parent's window, watchlist and snapshot, and `ingest replay`
gives its lines again (`RunPart` says which feed pages the snapshot has). Nothing is fetched.

The parent keeps its files, so it can still be replayed, but no stage runs on it: it is marked
`GIVEN_UP`, which code from before the split respects too. Stage outputs it already had are not
used; the caches and the stored tarballs make redoing them cheap.

**Interrupted at any point,** the next call continues: the plan is written first, a part appears
in `runs/` whole (built aside, then renamed), and parts already there are kept. The caller holds
`DataDir.lock()`.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
from bisect import bisect_left
from collections import Counter
from collections.abc import Callable, Iterator, Sequence
from contextlib import ExitStack
from datetime import datetime, timedelta
from pathlib import Path
from typing import BinaryIO, Final

from pydantic import Field

from kitsunox.core.interfaces import ChangeStub
from kitsunox.core.models import Persisted, Record
from kitsunox.core.run import (
    GIVEN_UP,
    PART_INFO,
    DataDir,
    EcosystemFactory,
    RunManifest,
    RunPart,
    make_run_id,
    recorded,
    run_part,
)
from kitsunox.stages.ingest import RetryItem
from kitsunox.util.files import atomic_write, sync_file

SPLIT_INFO: Final = "split.json"
PARTS_DIR: Final = "parts"
LINES: Final = ("changes.jsonl", "skipped.jsonl")  # in the order of the manifest's digest


class SplitError(ValueError):
    """The run's files don't match its manifest or the plan: no part was added."""


class SplitPart(Record):
    run_id: str
    as_of: datetime
    cursor_since: int
    cursor_until: int
    packages: int
    changes: int
    retried: tuple[RetryItem, ...] = ()


class SplitPlan(Persisted):
    parent: str
    max_changes: int
    parts: tuple[SplitPart, ...] = Field(description="Empty: one package, which is never cut.")
    complete: bool = False


def read_split(run_dir: Path) -> SplitPlan | None:
    path = run_dir / SPLIT_INFO
    return SplitPlan.load_json(path.read_bytes()) if path.exists() else None


def is_split(run_dir: Path) -> bool:
    """Whether the run's parts stand in for it: whoever counts or reads every run's changes
    leaves it out, or they would count twice."""
    plan = read_split(run_dir)
    if plan is None or plan.complete:
        return plan is not None
    # Killed between the marker and the flag, the last two writes: the split is done all the same.
    return (
        bool(plan.parts)
        and (run_dir / GIVEN_UP).exists()
        and all((run_dir.parent / part.run_id / "manifest.json").exists() for part in plan.parts)
    )


def split_run(
    data: DataDir,
    factory: EcosystemFactory,
    run_id: str,
    *,
    as_of: datetime,
    max_changes: int,
    progress: Callable[[], None] | None = None,
) -> SplitPlan:
    """Cut the run into parts of at most `max_changes` changes (one package may be more), or
    finish cutting it. The parts are dated one second apart after `as_of`: in feed order, after
    every run there is, so each reads the reports of those before it, and with the full time a
    new run has for its stages. `progress` is called for every line read."""
    run_dir = data.run_dir(run_id)
    tick = progress or (lambda: None)
    plan = read_split(run_dir)
    if plan is None:
        plan = _plan(data, factory, run_id, as_of, max_changes, tick)
        _save(run_dir, plan)
    if plan.complete or not plan.parts:
        return plan
    aside = run_dir / PARTS_DIR
    missing = [p for p in plan.parts if not data.run_dir(p.run_id).exists()]
    if missing:
        shutil.rmtree(aside, ignore_errors=True)  # half-written by a tick that was killed
        _write_parts(data, plan, missing, aside, tick)
        for part in missing:
            os.rename(aside / part.run_id, data.run_dir(part.run_id))
    shutil.rmtree(aside, ignore_errors=True)
    # The marker before the flag: code from before the split knows only the marker, and would run
    # the parent whole beside its parts.
    reason = f"cut into {len(plan.parts)} runs, {plan.parts[0].run_id} to {plan.parts[-1].run_id}"
    given_up = {"given_up_at": as_of.isoformat(), "reason": f"{reason}: nothing is lost"}
    atomic_write(run_dir / GIVEN_UP, json.dumps(given_up, indent=2).encode() + b"\n")
    plan = plan.model_copy(update={"complete": True})
    _save(run_dir, plan)
    return plan


def _save(run_dir: Path, plan: SplitPlan) -> None:
    atomic_write(run_dir / SPLIT_INFO, plan.model_dump_json(indent=2).encode() + b"\n")


def _manifest(run_dir: Path) -> RunManifest:
    return RunManifest.load_json((run_dir / "manifest.json").read_bytes())


def _feed_range(run_dir: Path, manifest: RunManifest) -> tuple[int, int]:
    """The range whose pages the run's snapshot holds."""
    part = run_part(run_dir)
    if part is not None:
        return part.feed_since, part.feed_until
    return manifest.cursor_since, manifest.cursor_until


def _plan(
    data: DataDir,
    factory: EcosystemFactory,
    run_id: str,
    as_of: datetime,
    max_changes: int,
    tick: Callable[[], None],
) -> SplitPlan:
    run_dir = data.run_dir(run_id)
    manifest = _manifest(run_dir)
    since, until = manifest.cursor_since, manifest.cursor_until
    with recorded(data, factory, run_id) as ecosystem:
        listed = [
            stub
            for stub in ecosystem.list_changes(*_feed_range(run_dir, manifest))
            if since < stub.cursor <= until
        ]
    at = {stub.name: stub.cursor for stub in listed}
    # A retry the feed didn't list has the position it was missed at, before this run's: it
    # goes in the first part, as an ingest takes it first.
    retried = [(at.get(item.name, since), item) for item in manifest.retried]
    unlisted = sum(item.name not in at for item in manifest.retried)
    sizes: Counter[int] = Counter()
    for line in _lines(run_dir / "changes.jsonl", tick):
        sizes[max(since, _position(line, "feed_seq"))] += 1
    pieces = _cut(listed, sizes, max_changes, first=sizes[since])
    parts = []
    start = since
    for index, piece in enumerate(pieces):
        end = until if index == len(pieces) - 1 else piece[-1].cursor
        dated = as_of + timedelta(seconds=index + 1)
        parts.append(
            SplitPart(
                run_id=make_run_id(manifest.ecosystem, dated),
                as_of=dated,
                cursor_since=start,
                cursor_until=end,
                packages=len(piece) + (0 if index else unlisted),
                changes=sum(sizes[stub.cursor] for stub in piece) + (0 if index else sizes[since]),
                retried=tuple(
                    item
                    for position, item in retried
                    if start < position <= end or (index == 0 and position <= start)
                ),
            )
        )
        start = end
    if len(parts) < 2:
        return SplitPlan(parent=run_id, max_changes=max_changes, parts=())
    return SplitPlan(parent=run_id, max_changes=max_changes, parts=tuple(parts))


def _cut(
    stubs: Sequence[ChangeStub], sizes: Counter[int], max_changes: int, *, first: int
) -> list[list[ChangeStub]]:
    """The packages in feed order, cut where an ingest with this cap ends
    (`stages.ingest.run_ingest`). `first`: changes the first piece starts with."""
    pieces: list[list[ChangeStub]] = [[]]
    held = first
    for stub in sorted(stubs, key=lambda s: (s.cursor, s.name)):
        size = sizes[stub.cursor]
        if pieces[-1] and held + size > max_changes:
            pieces.append([])
            held = 0
        pieces[-1].append(stub)
        held += size
    return pieces


def _write_parts(
    data: DataDir,
    plan: SplitPlan,
    missing: Sequence[SplitPart],
    aside: Path,
    tick: Callable[[], None],
) -> None:
    """The `missing` parts as whole run directories under `aside`, in one pass over the parent's
    lines, which are checked against its manifest."""
    run_dir = data.run_dir(plan.parent)
    parent = _manifest(run_dir)
    ends = [part.cursor_until for part in plan.parts]
    feed_since, feed_until = _feed_range(run_dir, parent)
    whole = _Digest()
    counts = {name: [0] * len(ends) for name in LINES}
    transient = [0] * len(ends)
    digests = [_Digest() for _ in ends]
    with ExitStack() as files:
        for name in LINES:
            key = "feed_seq" if name == "changes.jsonl" else "cursor"
            handles: dict[str, BinaryIO] = {}
            for part in missing:
                (aside / part.run_id).mkdir(parents=True, exist_ok=True)
                handles[part.run_id] = files.enter_context((aside / part.run_id / name).open("wb"))
            for line in _lines(run_dir / name, tick):
                index = bisect_left(ends, _position(line, key))
                if index == len(ends):
                    raise SplitError(f"{plan.parent}: a line of {name} is past the run's range")
                whole.add(line)
                digests[index].add(line)
                counts[name][index] += 1
                transient[index] += key == "cursor" and json.loads(line).get("transient") is True
                handle = handles.get(plan.parts[index].run_id)
                if handle is not None:
                    handle.write(line + b"\n")
    if whole.hexdigest() != parent.changes_sha256:
        raise SplitError(f"{plan.parent}: its changes don't have the manifest's SHA-256")
    if counts["changes.jsonl"] != [part.changes for part in plan.parts]:
        raise SplitError(f"{plan.parent}: its parts don't have the planned sizes")
    chained_from = [parent.chained_from, *(part.run_id for part in plan.parts)]
    for index, part in enumerate(plan.parts):
        if part not in missing:
            continue
        to = aside / part.run_id
        shutil.copyfile(run_dir / "snapshot.json", to / "snapshot.json")
        for name in (*LINES, "snapshot.json"):
            sync_file(to / name)
        info = RunPart(
            parent=plan.parent,
            part=index + 1,
            of=len(plan.parts),
            feed_since=feed_since,
            feed_until=feed_until,
        )
        atomic_write(to / PART_INFO, info.model_dump_json(indent=2).encode() + b"\n")
        manifest = parent.model_copy(
            update={
                "run_id": part.run_id,
                "as_of": part.as_of,
                "cursor_since": part.cursor_since,
                "cursor_until": part.cursor_until,
                "changes_sha256": digests[index].hexdigest(),
                "change_count": part.changes,
                "skipped_count": counts["skipped.jsonl"][index],
                "packages_seen": part.packages,
                "transient_skipped": transient[index],
                "chained_from": chained_from[index],
                "retried": part.retried,
            }
        )
        atomic_write(to / "manifest.json", manifest.model_dump_json(indent=2).encode() + b"\n")


def _lines(path: Path, tick: Callable[[], None]) -> Iterator[bytes]:
    with path.open("rb") as handle:
        for line in handle:
            if line.strip():
                tick()
                yield line.rstrip(b"\n")


def _position(line: bytes, key: str) -> int:
    position = json.loads(line).get(key)
    if not isinstance(position, int):
        raise SplitError(f"a line has no feed position ({key})")
    return position


class _Digest:
    """`core.run.changes_digest` over lines already written."""

    def __init__(self) -> None:
        self._sha = hashlib.sha256()
        self._first = True

    def add(self, line: bytes) -> None:
        if not self._first:
            self._sha.update(b"\n")
        self._first = False
        self._sha.update(line)

    def hexdigest(self) -> str:
        return self._sha.hexdigest()
