"""`kitsunox prepare-rollback` (decision 0052): what this build wrote that `d5b3fb3` can't read.
That code isn't here to run, so these tests hold what it accepts; the two were run against each
other once (the decision note)."""

import json
from datetime import timedelta
from pathlib import Path

import pytest
from typer.testing import CliRunner

from conftest import AS_OF, Router, save_watchlist
from kitsunox.cli import app
from kitsunox.collect import _resume_from, collect
from kitsunox.core.run import CAPTURE_LARGE_SNAPSHOT, CAPTURE_SNAPSHOT, DataDir
from kitsunox.evaluation.labels import MalwareLabel
from kitsunox.evaluation.ledger import LIVE_DIR, ledger_path, ledgers, read_ledger
from kitsunox.rollback import LEDGERS_KEPT, prepare_rollback
from kitsunox.stages.correlate import FOLLOW_ON_HISTORY, FOLLOW_ON_INDEX, ReportedRelease
from kitsunox.util.http import Snapshot
from test_collect import QUIET_SIZE, feed_from, quiet_package, save_labels

# `evaluation.ledger.Route` and `correlate.ReportedRelease` at d5b3fb3.
OLD_ROUTES = {
    *("rules", "watched", "new", "hook", "grown", "size-unknown", "small", "young", "none"),
    "other",
}
OLD_REPORTED = {"release", "reason", "evidence", "run_id", "via"}


@pytest.fixture
def written(tmp_path: Path, registry: Router) -> tuple[DataDir, Path]:
    """A run of this build: `kx-quiet` is read for its OSV record alone, one entry of the
    follow-on index is marked `young`, and the large capture holds a tarball."""
    data = DataDir(tmp_path / "data")
    save_watchlist(data, AS_OF - timedelta(hours=1))
    old = MalwareLabel(id="MAL-2026-1", published=AS_OF - timedelta(days=100), versions=("0.1.0",))
    save_labels(data, {"kx-quiet": (old,)})
    quiet_package(registry, (QUIET_SIZE, QUIET_SIZE))
    feed_from(registry, 200)
    manifest = collect(data, now=AS_OF, log=lambda _: None, clients=registry.client).manifest
    assert manifest is not None
    run_dir = data.run_dir(manifest.run_id)
    captured = Snapshot.load(run_dir / "static-snapshot.json")
    captured.save(run_dir / CAPTURE_LARGE_SNAPSHOT)
    index = run_dir / FOLLOW_ON_INDEX
    release = json.loads((run_dir / "changes.jsonl").read_bytes().splitlines()[0])["new"]
    entry = ReportedRelease.model_validate({"release": release, "reason": "r", "evidence": ()})
    marked = entry.model_copy(update={"young": True})
    index.write_text(f"{entry.model_dump_json()}\n{marked.model_dump_json()}\n")
    (run_dir / FOLLOW_ON_HISTORY).write_text(f"{marked.model_dump_json()}\n")
    return data, run_dir


def routes(path: Path) -> dict[str, str]:
    return {row.name: row.s1 for row in read_ledger(path)[1]}


def test_what_the_old_build_cannot_read_is_rewritten(written: tuple[DataDir, Path]) -> None:
    data, run_dir = written
    live = data.root / LIVE_DIR
    path = ledger_path(live, run_dir.name)
    assert routes(path)["kx-quiet"] == "labelled"
    before = path.read_bytes()

    found = prepare_rollback(data, apply=False)
    assert found and path.read_bytes() == before  # told, not done

    assert prepare_rollback(data, apply=True) == found
    assert routes(path)["kx-quiet"] == "other" and set(routes(path).values()) <= OLD_ROUTES
    assert (live / LEDGERS_KEPT / path.name).read_bytes() == before
    assert len(ledgers(live)) == 1  # the original is not read as a second ledger
    for name in (FOLLOW_ON_INDEX, FOLLOW_ON_HISTORY):
        entries = [json.loads(x) for x in (run_dir / name).read_bytes().splitlines()]
        assert entries and all(set(e) <= OLD_REPORTED for e in entries), name
    # The old prune looks at `capture-snapshot.json` only.
    large = Snapshot.load(run_dir / CAPTURE_LARGE_SNAPSHOT).entries
    assert large and large.items() <= Snapshot.load(run_dir / CAPTURE_SNAPSHOT).entries.items()
    assert _resume_from(run_dir) is None  # a finished run stays finished

    assert prepare_rollback(data, apply=True) == []


def test_an_unfinished_run_starts_again_from_stage_1(written: tuple[DataDir, Path]) -> None:
    data, run_dir = written
    (run_dir / "correlate.jsonl").unlink()
    ledger_path(data.root / LIVE_DIR, run_dir.name).unlink()
    assert _resume_from(run_dir) == 4
    prepare_rollback(data, apply=True)
    assert _resume_from(run_dir) == 1
    assert prepare_rollback(data, apply=True) == []


def test_a_finished_run_without_a_ledger_gets_one_first(written: tuple[DataDir, Path]) -> None:
    """The old build would write it itself, and stop on the gate codes it doesn't know."""
    data, run_dir = written
    path = ledger_path(data.root / LIVE_DIR, run_dir.name)
    path.unlink()
    assert any("ledger" in line for line in prepare_rollback(data, apply=False))
    assert not path.exists()
    prepare_rollback(data, apply=True)
    assert routes(path)["kx-quiet"] == "other"


def test_the_command_tells_first_and_needs_the_lock(written: tuple[DataDir, Path]) -> None:
    data, run_dir = written
    path = ledger_path(data.root / LIVE_DIR, run_dir.name)
    args = ["prepare-rollback", "--data-dir", str(data.root)]
    result = CliRunner().invoke(app, args)
    assert result.exit_code == 0 and "nothing was changed" in result.output
    assert routes(path)["kx-quiet"] == "labelled"
    with data.lock():
        assert CliRunner().invoke(app, [*args, "--apply"]).exit_code == 1
    result = CliRunner().invoke(app, [*args, "--apply"])
    assert result.exit_code == 0, result.output
    assert routes(path)["kx-quiet"] == "other"
