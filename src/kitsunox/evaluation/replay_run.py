"""`kitsunox replay run`: offline re-scores of copied live runs in a workspace (step 4 W2,
decision 0032).

A replay re-runs Stages 1-4 and the report on a copied run (`replay_copy.py`) with this code's
rules and the network off (`collect.rescore_run` with an `OfflineNetwork`): what the run's
recorded inputs can't answer is refused and its finding is not evaluated, counted in the
run's `rescore.json` and in the replay's log. Two replays of the same copy (a baseline commit
and a candidate) are compared by `replay_summary.py`.

**The workspace** is a data directory of its own, one per replay (per code version), so two
replays never mix outputs:

- `blobs`, `labels` and `watchlists` are symbolic links to the copy's (inside the scratch
  area; an offline re-score writes no blob: nothing is fetched);
- `state/audit-salt` is `REPLAY_SALT`, fixed and public (the copy holds no deployment secret,
  `replay_copy.py`), so a re-score never makes a random one. In shadow mode the draw changes
  no finding, report or `via`, only the audit counters;
- `runs/<id>/` holds a copy of every copied run's files. A run is restored from the copy
  before it is replayed, so each replay starts from the tick's inputs, except its pinned
  follow-on input (`follow-on-history.jsonl`, which a seeded re-score would reuse): it is
  removed, so the follow-on pass reads the workspace's earlier runs' `follow-on.jsonl`, the
  replay's own for runs this workspace replayed and the tick's for the others (in the
  `sample` tier the runs between are not replayed). A cut that stops a release being reported
  then also stops its follow-ons in a `full` replay, as it would live;
- `http-immutable/` is the immutable index, rebuilt from the copy's Stage 2 and capture
  snapshots of the runs up to the replayed run's `as_of` (never later: a tarball a later run
  fetched was not there for this one). Stage 3 finds its tarballs there, as the tick's did;
- `cache/` holds the Stage 2 and 3 caches, kept across the workspace's runs as a tick keeps
  them;
- `replay.jsonl`: one line per replayed run (`ReplayRun`): minutes, the stages' seconds, the
  summary and what was not evaluated.

**Tiers:** `sample` is every 4th copied run (`SAMPLE_EVERY`, from the oldest), for iteration;
`full` is every copied run, at checkpoints. Runs are replayed oldest first, one a gap between
ticks (`--next 1`), at `nice -n 15`.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import time
from collections.abc import Callable, Sequence
from datetime import datetime
from pathlib import Path
from typing import Final, Literal

from pydantic import Field

from kitsunox import __version__
from kitsunox.collect import rescore_run
from kitsunox.core.models import Persisted
from kitsunox.core.run import (
    AUDIT_SALT,
    CAPTURE_LARGE_SNAPSHOT,
    CAPTURE_SNAPSHOT,
    RESCORE_INFO,
    STATIC_SNAPSHOT,
    DataDir,
    RunManifest,
)
from kitsunox.evaluation.ledger import pipeline_fingerprints
from kitsunox.evaluation.replay_copy import COPIED, LABELS, WATCHLISTS, copied_runs
from kitsunox.stages.correlate import CORRELATE_INFO, FOLLOW_ON_HISTORY
from kitsunox.util.http import OfflineNetwork, Snapshot, SnapshotEntry, immutable_path

Tier = Literal["sample", "full"]
TIERS: Final = ("sample", "full")
SAMPLE_EVERY: Final = 4
REPLAY_LOG: Final = "replay.jsonl"
WORKSPACE: Final = "workspace.json"
INDEXED: Final = "indexed-runs.json"  # in `http-immutable/`: the runs its entries come from
LINKED: Final = ("blobs", LABELS, WATCHLISTS)
INDEX_SNAPSHOTS: Final = (STATIC_SNAPSHOT, CAPTURE_SNAPSHOT, CAPTURE_LARGE_SNAPSHOT)
# The workspaces' audit salt: fixed and public, `AUDIT_SALT_BYTES` long (not the deployment's).
REPLAY_SALT: Final = hashlib.sha256(b"kitsunox offline replay audit salt, public").digest()


class ReplayRun(Persisted):
    """One copied run replayed offline in a workspace (a line of `replay.jsonl`)."""

    run_id: str
    as_of: datetime
    label: str = Field(description="What the workspace replays (e.g. `baseline-2537b30`).")
    started: datetime
    minutes: float = Field(description="Wall-clock minutes of the re-score.")
    timings: dict[str, float] = Field(
        default_factory=dict, description="Each stage's seconds (`correlate.json`)."
    )
    reported_before: int | None = Field(default=None, description="The tick's report count.")
    reported: int | None = None
    offline: dict[str, dict[str, int]] = Field(
        default_factory=dict, description="Requests refused and answers whose blob is gone."
    )
    indexed: int = Field(description="Immutable-index entries available to the run.")
    index_seconds: float = Field(
        default=0.0, description="Restoring the run and building its index, before `minutes`."
    )
    summary: str
    pipeline: dict[str, str]
    written_by: str = __version__


def select_runs(runs: Sequence[str], tier: Tier) -> list[str]:
    """The tier's runs of `runs` (oldest first): every run, or every `SAMPLE_EVERY`th."""
    ordered = sorted(runs)
    return ordered if tier == "full" else ordered[::SAMPLE_EVERY]


def read_replays(workspace: Path) -> list[ReplayRun]:
    path = workspace / REPLAY_LOG
    if not path.exists():
        return []
    return [ReplayRun.load_json(line) for line in path.read_bytes().splitlines() if line]


def replayed(workspace: Path) -> dict[str, ReplayRun]:
    """The newest replay of each run in the workspace."""
    return {r.run_id: r for r in read_replays(workspace)}


def _manifest(run_dir: Path) -> RunManifest:
    return RunManifest.load_json((run_dir / "manifest.json").read_bytes())


def prepare(copy: Path, workspace: Path, label: str) -> None:
    """Make `workspace` a data directory over `copy` (see the module docstring), or check
    that it already is one for this copy and label."""
    copy, workspace = copy.resolve(), workspace.resolve()
    if copy == workspace or copy in workspace.parents or workspace in copy.parents:
        raise ValueError(f"the workspace ({workspace}) must be outside the copy ({copy})")
    if not copied_runs(copy):
        raise ValueError(f"{copy} holds no copied run (`kitsunox replay copy` first)")
    marker = workspace / WORKSPACE
    if marker.exists():
        info = json.loads(marker.read_bytes())
        if info.get("copy") != str(copy) or info.get("label") != label:
            raise ValueError(
                f"{workspace} replays {info.get('label')!r} of {info.get('copy')}, "
                f"not {label!r} of {copy}"
            )
    workspace.mkdir(parents=True, exist_ok=True)
    for name in LINKED:
        link = workspace / name
        (copy / name).mkdir(parents=True, exist_ok=True)
        if not link.is_symlink():
            link.symlink_to(copy / name, target_is_directory=True)
    salt = workspace / "state" / AUDIT_SALT
    if not salt.exists():
        salt.parent.mkdir(exist_ok=True)
        salt.write_bytes(REPLAY_SALT)
    for run_id in copied_runs(copy):
        if not (workspace / "runs" / run_id / "manifest.json").exists():
            restore(copy, workspace, run_id)
    marker.write_text(json.dumps({"copy": str(copy), "label": label}, indent=2) + "\n")


def restore(copy: Path, workspace: Path, run_id: str) -> None:
    """Put the copied run's files (the tick's) back into the workspace, replacing a replay's
    outputs."""
    target = workspace / "runs" / run_id
    shutil.rmtree(target, ignore_errors=True)
    shutil.copytree(copy / "runs" / run_id, target, ignore=shutil.ignore_patterns(COPIED))


def build_index(copy: Path, workspace: Path, as_of: datetime) -> int:
    """The workspace's immutable index for a run at `as_of`: the successful answers of the
    copy's Stage 2 and capture snapshots of every run up to `as_of` whose blob the copy holds.
    Grown when the wanted runs include those indexed, rebuilt otherwise. Returns the entries."""
    index = workspace / "http-immutable"
    wanted = {
        run_id for run_id in copied_runs(copy) if _manifest(copy / "runs" / run_id).as_of <= as_of
    }
    marker = index / INDEXED
    indexed: dict[str, int] = json.loads(marker.read_bytes()) if marker.exists() else {}
    if not set(indexed) <= wanted:
        shutil.rmtree(index)
        indexed = {}
    blobs = DataDir(copy).blobs
    for run_id in sorted(wanted - set(indexed)):
        count = 0
        for name in INDEX_SNAPSHOTS:
            path = copy / "runs" / run_id / name
            if not path.exists():
                continue
            for key, entry in Snapshot.load(path).entries.items():
                if 200 <= entry.status < 300 and blobs.exists(entry.sha256):
                    _index(index, key, entry)
                    count += 1
        indexed[run_id] = count
        index.mkdir(parents=True, exist_ok=True)
        marker.write_text(json.dumps(indexed, indent=2, sort_keys=True) + "\n")
    return sum(indexed.values())


def _index(index: Path, key: str, entry: SnapshotEntry) -> None:
    """`util.http.index_immutable` without its sync and read-back: this index is rebuilt from
    the copy whenever it is in doubt, and the first run of a workspace writes ~85k entries
    (about 10 minutes synced, measured on the VM). Still written whole and renamed."""
    path = immutable_path(index, key)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp")
    tmp.write_bytes(entry.model_dump_json().encode())
    os.replace(tmp, path)


def recorded_failures(run_dir: Path) -> frozenset[str]:
    """URLs the run's snapshots recorded a non-2xx answer for (`OfflineNetwork.failed_before`)."""
    return frozenset(
        entry.url
        for path in run_dir.glob("*snapshot.json")
        for entry in Snapshot.load(path).entries.values()
        if not 200 <= entry.status < 300
    )


def replay_runs(
    copy: Path,
    workspace: Path,
    run_ids: Sequence[str],
    *,
    label: str,
    now: Callable[[], datetime],
    log: Callable[[str], None] = lambda _: None,
) -> list[ReplayRun]:
    """Replay `run_ids` (copied runs) offline in `workspace`, oldest first: restore the run,
    build the immutable index for its `as_of`, re-score it with the network off, and append a
    `ReplayRun` to `replay.jsonl`. Holds the workspace's lock throughout."""
    prepare(copy, workspace, label)
    missing = sorted(set(run_ids) - set(copied_runs(copy)))
    if missing:
        raise ValueError(f"not copied: {', '.join(missing)}")
    data = DataDir(workspace)
    done = []
    with data.lock():
        for run_id in sorted(run_ids):
            prepared = time.monotonic()
            restore(copy, workspace, run_id)
            run_dir = data.run_dir(run_id)
            # Not the tick's pinned follow-on input: the workspace's earlier runs' indexes.
            (run_dir / FOLLOW_ON_HISTORY).unlink(missing_ok=True)
            manifest = _manifest(run_dir)
            indexed = build_index(copy, workspace, manifest.as_of)
            index_seconds = time.monotonic() - prepared
            network = OfflineNetwork(failed_before=recorded_failures(run_dir))
            started = now()
            clock = time.monotonic()
            summary = rescore_run(data, run_id, network.client, started, offline=network)
            minutes = (time.monotonic() - clock) / 60
            info = json.loads((run_dir / RESCORE_INFO).read_bytes())
            correlation = json.loads((run_dir / CORRELATE_INFO).read_bytes())
            funnel = correlation.get("funnel") if isinstance(correlation, dict) else None
            timings = funnel.get("timings", {}) if isinstance(funnel, dict) else {}
            record = ReplayRun(
                run_id=run_id,
                as_of=manifest.as_of,
                label=label,
                started=started,
                minutes=round(minutes, 2),
                timings=timings,
                reported_before=info.get("reported_before"),
                reported=info.get("reported"),
                offline=network.counts(),
                indexed=indexed,
                index_seconds=round(index_seconds, 1),
                summary=summary,
                pipeline=pipeline_fingerprints(),
            )
            with (workspace / REPLAY_LOG).open("ab") as handle:
                handle.write(record.model_dump_json().encode() + b"\n")
            log(f"{run_id}: {minutes:.1f} min; {summary}")
            done.append(record)
    return done
