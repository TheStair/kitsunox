"""`kitsunox replay copy` (step 4 W2): finished live runs, their blobs, label sets, watchlist
and audit salt copied out of the data directory, read-only there, never linked."""

from __future__ import annotations

import builtins
import json
import os
import stat
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from conftest import REPORT_AS_OF, Disk, LiveVersion, write_live_run
from kitsunox.cli import app
from kitsunox.core.run import AUDIT_SALT, DataDir
from kitsunox.evaluation.replay_copy import (
    COPIED,
    COPY_LOG,
    CopySpaceError,
    copied_runs,
    copy_rates,
    copy_runs,
    finished_runs,
    read_copy_log,
)
from kitsunox.util.disk import GIB
from kitsunox.util.http import Snapshot

RUN_A = "20261029T210500Z-npm"
RUN_B = "20261029T220500Z-npm"
NOW = REPORT_AS_OF + timedelta(days=1)


def _version(name: str, version: str) -> LiveVersion:
    return LiveVersion(name=name, version=version, tarball_size=100)


def _blob(data: DataDir, sha: str, body: bytes) -> None:
    path = data.root / "blobs" / sha[:2] / f"{sha}.zst"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(body)


def make_source(root: Path) -> DataDir:
    """Two finished runs and one a tick is still writing; blobs for all but one entry."""
    data = DataDir(root)
    runs = root / "runs"
    a = write_live_run(runs, RUN_A, [_version("kx-a", "1.0.0"), _version("kx-b", "1.0.0")])
    b = write_live_run(
        runs,
        RUN_B,
        [_version("kx-a", "1.0.1")],
        as_of=REPORT_AS_OF + timedelta(hours=1),
    )
    write_live_run(
        runs, "20261029T230500Z-npm", [], as_of=REPORT_AS_OF + timedelta(hours=2), finished=False
    )
    for run_dir in (a, b):
        (run_dir / "changes.jsonl").write_text("{}\n")
        (run_dir / "follow-on.jsonl").write_text("")
        (run_dir / "ast.jsonl").write_text("not copied\n")
        (run_dir / "triage.json").write_text(json.dumps({"known_bad": "20261029T000000Z"}))
        for entry in Snapshot.load(run_dir / "static-snapshot.json").entries.values():
            if "kx-b" not in entry.url:  # kx-b's tarball was pruned
                _blob(data, entry.sha256, b"zstd bytes of " + entry.url.encode())
    labels = root / "labels" / "npm"
    labels.mkdir(parents=True)
    for labels_id in ("20261028T000000Z", "20261029T000000Z", "20261030T000000Z"):
        (labels / f"{labels_id}.json").write_text("{}")
    (root / "state").mkdir()
    (root / "state" / AUDIT_SALT).write_bytes(b"s" * 32)
    return data


def read_only(root: Path) -> None:
    for path in sorted(root.rglob("*"), reverse=True):
        mode = path.stat().st_mode
        path.chmod(mode & ~(stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH))
    root.chmod(root.stat().st_mode & ~stat.S_IWUSR)


def writable(root: Path) -> None:
    root.chmod(root.stat().st_mode | stat.S_IWUSR)
    for path in root.rglob("*"):
        path.chmod(path.stat().st_mode | stat.S_IWUSR)


@pytest.fixture
def source(tmp_path: Path) -> Iterator[DataDir]:
    data = make_source(tmp_path / "live")
    read_only(data.root)
    try:
        yield data
    finally:
        writable(data.root)


def tree(root: Path) -> dict[str, bytes]:
    return {str(p.relative_to(root)): p.read_bytes() for p in root.rglob("*") if p.is_file()}


def test_copy_out_reads_a_read_only_source_and_never_opens_it_for_writing(
    source: DataDir, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    before = tree(source.root)
    opened: list[tuple[str, str]] = []
    real_open = builtins.open
    real_os_open = os.open

    def spy_open(file: Any, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
        opened.append((str(file), mode))
        return real_open(file, mode, *args, **kwargs)

    def spy_os_open(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
        opened.append((str(path), "w" if flags & (os.O_WRONLY | os.O_RDWR) else "r"))
        return real_os_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", spy_open)
    monkeypatch.setattr(os, "open", spy_os_open)
    links: list[object] = []
    monkeypatch.setattr(os, "link", lambda *a, **k: links.append(a))
    monkeypatch.setattr(os, "symlink", lambda *a, **k: links.append(a))

    dest = tmp_path / "copy"
    records = copy_runs(source, dest, finished_runs(source), now=NOW)

    monkeypatch.undo()
    assert tree(source.root) == before
    live = str(source.root)
    assert [p for p, mode in opened if p.startswith(live) and any(c in mode for c in "wa+x")] == []
    assert links == []
    assert [r.run_id for r in records] == [RUN_A, RUN_B]
    # Copies, not links: the copied files are other inodes.
    copied = dest / "runs" / RUN_A / "manifest.json"
    assert copied.stat().st_ino != (source.run_dir(RUN_A) / "manifest.json").stat().st_ino
    assert copied.stat().st_nlink == 1 and not copied.is_symlink()


def test_copy_out_copies_what_a_replay_reads_and_counts_missing_blobs(
    source: DataDir, tmp_path: Path
) -> None:
    dest = tmp_path / "copy"
    first, second = copy_runs(source, dest, [RUN_B, RUN_A], now=NOW)
    run_a = dest / "runs" / RUN_A
    assert sorted(p.name for p in run_a.iterdir()) == sorted(
        [
            "manifest.json",
            "changes.jsonl",
            "correlate.jsonl",
            "correlate.json",
            "triage.json",
            "static-snapshot.json",
            "follow-on.jsonl",
            "report",
            COPIED,
        ]
    )
    assert (run_a / "report" / "report.json").exists()
    assert not (run_a / "report" / "index.md").exists()
    assert not (run_a / "ast.jsonl").exists()
    # The labels the run named and the newest; the watchlist it names is not in the source.
    assert sorted(p.name for p in (dest / "labels" / "npm").iterdir()) == [
        "20261029T000000Z.json",
        "20261030T000000Z.json",
    ]
    assert not (dest / "state").exists()  # the deployment's audit salt is never copied
    assert first.run_id == RUN_A and first.blobs == 2 and first.blobs_missing == 1
    assert first.blobs_new == 1 and first.bytes_new > 0 and first.missing_examples
    assert second.blobs == 1 and second.blobs_new == 1 and second.blobs_missing == 0
    blobs = sorted(str(p.relative_to(dest)) for p in (dest / "blobs").rglob("*.zst"))
    assert len(blobs) == 2
    for blob in blobs:
        assert (dest / blob).read_bytes() == (source.root / blob).read_bytes()
    assert copied_runs(dest) == [RUN_A, RUN_B]
    assert [r.run_id for r in read_copy_log(dest)] == [RUN_A, RUN_B]
    rates = copy_rates(read_copy_log(dest))
    assert (
        list(rates) == [REPORT_AS_OF.date().isoformat()]
        and rates[REPORT_AS_OF.date().isoformat()]["runs"] == 2
    )

    # Copied runs are skipped; nothing is rewritten.
    log = (dest / COPY_LOG).read_bytes()
    assert copy_runs(source, dest, [RUN_A, RUN_B], now=NOW) == []
    assert (dest / COPY_LOG).read_bytes() == log


def test_copy_out_stops_before_writing_when_it_would_leave_under_the_floor(
    source: DataDir, tmp_path: Path, free_disk: Disk
) -> None:
    dest = tmp_path / "copy"
    free_disk.free = 300 * GIB + 10  # less than the run's bytes over the floor
    with pytest.raises(CopySpaceError, match=r"under the 300\.0 GB floor"):
        copy_runs(source, dest, [RUN_A], now=NOW)
    assert not dest.exists() or not any(dest.rglob("*"))
    free_disk.free = 301 * GIB
    assert copy_runs(source, dest, [RUN_A], now=NOW)


def test_copy_out_refuses_unfinished_runs_and_a_copy_inside_the_data_directory(
    tmp_path: Path,
) -> None:
    data = make_source(tmp_path / "live")
    with pytest.raises(ValueError, match="not finished"):
        copy_runs(data, tmp_path / "copy", ["20261029T230500Z-npm"], now=NOW)
    with pytest.raises(ValueError, match="must be outside"):
        copy_runs(data, data.root / "scratch", [RUN_A], now=NOW)


def test_the_copy_command_copies_every_finished_run_once(tmp_path: Path) -> None:
    data = make_source(tmp_path / "live")
    dest = tmp_path / "copy"
    args = ["replay", "copy", "--data-dir", str(data.root), "--to", str(dest)]
    result = CliRunner().invoke(app, args)
    assert result.exit_code == 0, result.output
    assert f"{RUN_A}: " in result.output and "1 missing" in result.output
    assert f"{REPORT_AS_OF.date().isoformat()}: 2 runs" in result.output
    again = CliRunner().invoke(app, args)
    assert again.exit_code == 0 and again.output.strip() == "nothing to copy"


def test_the_copy_command_waits_for_a_running_tick(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    data = make_source(tmp_path / "live")
    monkeypatch.setattr(DataDir, "in_use", lambda self: True)
    args = ["replay", "copy", "--data-dir", str(data.root), "--to", str(tmp_path / "copy")]
    result = CliRunner().invoke(app, args)
    assert result.exit_code == 3 and "in use" in result.output
