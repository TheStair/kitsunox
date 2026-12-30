"""Before a rollback to `d5b3fb3`, the build deployed before step 4's rules (decision 0052):
what this build has written that the old one stops on or silently loses.

- **Gate 1's known routes** (`labelled`, `labelled-name`, `labelled-account`, `reported`): the
  old code raises on their gate codes and refuses them in a ledger row. A run that isn't
  finished would fail there on every tick until it is 48 hours old, so its `static.jsonl` is
  deleted and it starts again from Stage 1. In a ledger the route becomes `other` (the original
  is kept under `LEDGERS_KEPT`). The ledger must stay in place: the old live evaluation writes
  any that is missing, and would stop on the same codes in the run's outputs, so a finished run
  without one gets it here first.
- **`ReportedRelease.young`** in a follow-on index: the old code refuses the field, and then
  reads the whole file as empty. It is dropped.
- **The 1-16 MiB capture** (`CAPTURE_LARGE_SNAPSHOT`): the old prune doesn't know the file, and
  would delete every tarball only it names. Its entries are added to `CAPTURE_SNAPSHOT`. (A run
  that starts again from Stage 1 writes that file anew, so its large capture is lost.)
- **A run whose cutting into parts was interrupted** (decision 0054): the old code doesn't know
  `split.json`, and would run the whole run beside the parts there are. The cutting is finished,
  which marks the run. The parts themselves are ordinary runs to the old code.

Runs it can't save: the old code finishes none older than `OLD_CATCH_UP`, while with this build
they may wait for days (`never_finished` names them).

Run it with this build, with the timer stopped, just before the old one is installed: a tick of
this build in between writes the same things again. Running it twice changes nothing more.
"""

from __future__ import annotations

import json
from compression import zstd
from datetime import datetime, timedelta
from pathlib import Path
from typing import Final

from kitsunox.collect import waiting_runs
from kitsunox.core.run import (
    CAPTURE_LARGE_SNAPSHOT,
    CAPTURE_SNAPSHOT,
    GIVEN_UP,
    RESCORE_ORIGINALS,
    DataDir,
    RunManifest,
)
from kitsunox.core.split import SplitPlan, read_split, split_run
from kitsunox.ecosystems.npm.registry import NpmEcosystem
from kitsunox.evaluation.ledger import (
    LIVE_DIR,
    ZSTD_LEVEL,
    Variant,
    finished,
    ledger_dir,
    ledger_path,
    write_ledger,
)
from kitsunox.stages.correlate import FOLLOW_ON_HISTORY, FOLLOW_ON_INDEX
from kitsunox.util.files import atomic_write
from kitsunox.util.http import Snapshot

ROLLBACK_TO: Final = "d5b3fb3"
NEW_ROUTES: Final = frozenset({"labelled", "labelled-name", "labelled-account", "reported"})
VARIANTS: Final[tuple[Variant, ...]] = ("tick", "rescored")
LEDGERS_KEPT: Final = "ledger-before-rollback"  # under data/eval/live/
OLD_CATCH_UP: Final = timedelta(hours=48)  # `collect.STAGES_CATCH_UP` at `ROLLBACK_TO`


def prepare_rollback(data: DataDir, *, apply: bool) -> list[str]:
    """What has to change before `ROLLBACK_TO` runs on `data` (module docstring), one line each;
    with `apply`, changed. The caller holds the lock."""
    done: list[str] = []
    live = data.root / LIVE_DIR
    runs = data.root / "runs"
    for run_dir in sorted(p for p in runs.iterdir() if p.is_dir()) if runs.exists() else ():
        if (plan := _half_cut(run_dir)) is not None:
            done.append(f"{run_dir.name}: its cutting into {len(plan.parts)} parts is finished")
            if apply:
                dated = plan.parts[0].as_of
                split_run(
                    data, NpmEcosystem, plan.parent, as_of=dated, max_changes=plan.max_changes
                )
        else:
            done += _run(run_dir, live, apply)
    for path in sorted(ledger_dir(live).glob("*.jsonl.zst")):
        rows, changed = _ledger_rows(path)
        if not changed:
            continue
        done.append(f"ledger {path.name}: {changed} rows of a new route, now `other`")
        if apply:
            kept = live / LEDGERS_KEPT / path.name
            if not kept.exists():
                atomic_write(kept, path.read_bytes())
            atomic_write(path, rows)
    return done


def never_finished(data: DataDir, now: datetime) -> list[str]:
    """The runs this build would still finish and `ROLLBACK_TO` never will: it skips one older
    than `OLD_CATCH_UP` without a word. Asked before `prepare_rollback` changes them. Not one it
    finishes cutting: its parts are dated later."""
    return [
        run_id
        for run_id in waiting_runs(data, now)
        if now - _as_of(data, run_id) > OLD_CATCH_UP and _half_cut(data.run_dir(run_id)) is None
    ]


def _as_of(data: DataDir, run_id: str) -> datetime:
    return RunManifest.load_json((data.run_dir(run_id) / "manifest.json").read_bytes()).as_of


def _half_cut(run_dir: Path) -> SplitPlan | None:
    """The plan of a run some of whose parts stand in `runs/` while the run isn't marked: killed
    between the two. With no part there yet, it is an uncut run to any code."""
    plan = read_split(run_dir)
    if plan is None or (run_dir / GIVEN_UP).exists():
        return None
    there = any((run_dir.parent / part.run_id).exists() for part in plan.parts)
    return plan if there else None


def _run(run_dir: Path, live: Path, apply: bool) -> list[str]:
    done = []
    static = run_dir / "static.jsonl"
    ended = any((run_dir / name).exists() for name in ("retention.json", GIVEN_UP))
    if static.exists() and not finished(run_dir) and not ended:
        done.append(f"{run_dir.name}: unfinished, starts again from Stage 1")
        if apply:
            static.unlink()
    for variant in VARIANTS:
        if finished(run_dir, variant) and not ledger_path(live, run_dir.name, variant).exists():
            done.append(f"{run_dir.name}: finished without its {variant} ledger, written")
            if apply:
                write_ledger(run_dir.parent, live, run_dir.name, variant)
    for name in (FOLLOW_ON_INDEX, FOLLOW_ON_HISTORY):
        path = run_dir / name
        lines = path.read_bytes().splitlines(keepends=True) if path.exists() else []
        kept = [_without_young(line) for line in lines]
        if changed := sum(a is not b for a, b in zip(lines, kept, strict=True)):
            done.append(f"{run_dir.name}: `young` dropped from {changed} entries of {name}")
            if apply:
                atomic_write(path, b"".join(kept))
    for directory in (run_dir, run_dir / RESCORE_ORIGINALS):
        added = _large_capture(directory, apply)
        if added:
            done.append(f"{run_dir.name}: {added} large captures added to {CAPTURE_SNAPSHOT}")
    return done


def _without_young(line: bytes) -> bytes:
    """The entry without the field (the same object when it has none)."""
    if b'"young"' not in line:
        return line
    entry = json.loads(line)
    if "young" not in entry:
        return line
    del entry["young"]
    return json.dumps(entry, ensure_ascii=False, separators=(",", ":")).encode() + b"\n"


def _large_capture(directory: Path, apply: bool) -> int:
    path, large = directory / CAPTURE_SNAPSHOT, directory / CAPTURE_LARGE_SNAPSHOT
    if not large.exists():
        return 0
    small = Snapshot.load(path) if path.exists() else Snapshot()
    missing = {k: v for k, v in Snapshot.load(large).entries.items() if k not in small.entries}
    if missing and apply:
        small.entries.update(missing)
        small.save(path)
    return len(missing)


def _ledger_rows(path: Path) -> tuple[bytes, int]:
    """The ledger with its new routes as `other`, and how many rows had one. The header stays
    a frame of its own, as `evaluation.ledger` writes it."""
    changed = 0
    rows = zstd.ZstdCompressor(level=ZSTD_LEVEL)
    out = bytearray()
    with zstd.open(path, "rb") as handle:
        header = handle.readline()
        for line in handle:
            if b'"s1"' in line:
                row = json.loads(line)
                if row.get("s1") in NEW_ROUTES:
                    row["s1"] = "other"
                    text = json.dumps(row, ensure_ascii=False, separators=(",", ":"))
                    line = text.encode() + b"\n"
                    changed += 1
            out += rows.compress(line)
    head = zstd.ZstdCompressor(level=ZSTD_LEVEL)
    return head.compress(header) + head.flush() + bytes(out) + rows.flush(), changed
