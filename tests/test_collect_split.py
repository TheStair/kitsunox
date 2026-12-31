"""Ticks on runs too large for the stages (decision 0054): cut into parts, nothing lost or done
twice, and a bounded tick."""

import json
from collections.abc import Callable
from datetime import timedelta
from itertools import pairwise
from pathlib import Path
from typing import Any

import pytest

import kitsunox.collect
import kitsunox.stages.steps
from conftest import AS_OF, Router
from kitsunox.collect import (
    READ_CATCH_UP,
    STAGES_CATCH_UP,
    _resume_from,
    collect,
    run_stages,
    waiting_runs,
)
from kitsunox.core.models import Candidate
from kitsunox.core.retention import DEFAULT_RETENTION
from kitsunox.core.run import (
    CAPTURE_SNAPSHOT,
    CHAIN_OVERLAP,
    GIVEN_UP,
    DataDir,
    RunManifest,
    make_run_id,
    record_ingest,
)
from kitsunox.core.split import SPLIT_INFO, read_split
from kitsunox.ecosystems.npm.registry import REPLICATE_URL
from kitsunox.evaluation.harness import _runs_for
from kitsunox.evaluation.ledger import LIVE_DIR, UNFINISHED_AFTER, ledgers
from kitsunox.evaluation.live import LiveSources, _unfinished
from kitsunox.evaluation.sample import due_days
from kitsunox.notify import Tick
from kitsunox.reporting.queue import build_queue
from kitsunox.reporting.report import REPORT_DIR
from kitsunox.stages.ingest import changes_file, iter_changes
from kitsunox.stages.review import run_correlate_stage
from kitsunox.util.disk import DiskSpaceError
from kitsunox.util.guarded import ProcessDiedError
from kitsunox.util.http import TransientFetchError
from split_world import EVIL, data_dir, ingest, lines, world
from stage4_workers import mocked_guard

CAP = 12
# One line per version, whatever run it is in.
OUTPUTS = ("triage.jsonl", "static.jsonl", "ast.jsonl", "correlate.jsonl")
HOUR = timedelta(hours=1)


@pytest.fixture(autouse=True)
def cap(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(kitsunox.collect, "MAX_RUN_CHANGES", CAP)
    monkeypatch.setattr(kitsunox.collect, "LABELS_MAX_AGE", timedelta(days=30))  # no sync here


def tick(data: DataDir, registry: Router, hours: float) -> tuple[Tick, list[str]]:
    log: list[str] = []
    done = collect(data, now=AS_OF + hours * HOUR, log=log.append, clients=registry.client)
    return done, log


def parts_of(data: DataDir, run_id: str) -> list[str]:
    plan = read_split(data.run_dir(run_id))
    return [part.run_id for part in plan.parts] if plan is not None else []


def finished(data: DataDir, run_id: str) -> bool:
    return (data.run_dir(run_id) / REPORT_DIR / "index.md").exists()


def data_head(registry: Router) -> int:
    head = json.loads(registry.routes[f"{REPLICATE_URL}/"][1])["update_seq"]
    assert isinstance(head, int)
    return head


def outputs(data: DataDir, run_ids: list[str]) -> dict[str, list[bytes]]:
    return {name: sorted(x for r in run_ids for x in lines(data, r, name)) for name in OUTPUTS}


@pytest.fixture
def whole(tmp_path: Path, registry: Router) -> tuple[DataDir, str]:
    """The run as it is finished in one piece."""
    world(registry, 20)
    data = data_dir(tmp_path / "whole")
    run_id = ingest(data, registry).run_id
    run_stages(data, run_id, registry.client)
    return data, run_id


# What an older build may have left: nothing, a finished Stage 1, a Stage 2 killed with its
# output half-written, a finished Stage 2.
LEFT: dict[str, tuple[str, ...]] = {
    "nothing": (),
    "stage 1": ("triage.jsonl", "triage.json", "triage-snapshot.json", "batches.jsonl"),
    "stage 2": (
        *("triage.jsonl", "triage.json", "triage-snapshot.json", "batches.jsonl"),
        *("static.jsonl", "static-snapshot.json", "capture-snapshot.json"),
    ),
}
LEFT["stage 2 killed"] = (*LEFT["stage 1"], "static.jsonl.tmp")


@pytest.mark.parametrize("left", LEFT)
def test_an_oversized_run_is_finished_in_parts_with_nothing_lost_or_done_twice(
    tmp_path: Path, registry: Router, whole: tuple[DataDir, str], left: str
) -> None:
    one, run_id = whole
    data = data_dir(tmp_path / "parts")
    assert ingest(data, registry).run_id == run_id
    run_dir = data.run_dir(run_id)
    for name in LEFT[left]:
        source = one.run_dir(run_id) / name.removesuffix(".tmp")
        (run_dir / name).write_bytes(source.read_bytes()[: 100 if name.endswith("tmp") else None])
    kept = {p.name: p.read_bytes() for p in run_dir.iterdir()}
    done, log = tick(data, registry, 1)

    parts = parts_of(data, run_id)
    assert done.failed == () and done.manifest is not None and len(parts) > 3
    (line,) = [line for line in log if line.startswith(f"split {run_id}: ")]
    assert f"{len(parts)} runs (" in line and parts[-1] in line
    # Every part, oldest first, then the tick's own run, which is the newest.
    assert [r.run_id for r in done.reports] == [*parts, done.manifest.run_id]
    assert [*parts, done.manifest.run_id] == sorted([*parts, done.manifest.run_id])
    # The same decision, findings and score for every version as in one piece: the releases of a
    # package stay together, so its follow-ons are found.
    assert outputs(data, parts) == outputs(one, [run_id])
    evil = [
        Candidate.model_validate_json(x)
        for x in lines(one, run_id, "correlate.jsonl")
        if b"kx-evil" in x
    ]
    assert {c.change.new.ref.name for c in evil} == {EVIL} and len(evil) == 3
    assert any(f.rule_id == "correlate.follow-on" for c in evil for f in c.findings)
    # The parent is as it was, and no stage ran on it.
    assert {p.name: p.read_bytes() for p in run_dir.iterdir() if p.name in kept} == kept
    assert {p.name for p in run_dir.iterdir()} - kept.keys() == {SPLIT_INFO, GIVEN_UP}

    # Counted once everywhere.
    changes = len(lines(data, run_id))
    rows = [(r.name, r.version) for lg in ledgers(data.root / LIVE_DIR) for r in lg.rows()]
    assert len(rows) == len(set(rows)) == changes
    sources = LiveSources(data.root, data.root / LIVE_DIR)
    ledgered = {lg.header.run_id for lg in ledgers(data.root / LIVE_DIR)}
    assert _unfinished(sources, ledgered, AS_OF + 5 * HOUR) == ({}, {})
    assert run_id not in _runs_for(data.root / "runs", "npm")
    queue = build_queue(data, "npm", days=7)
    assert queue is not None and queue.versions == 3 and set(queue.runs) >= set(parts)

    # Nothing is left for the next tick.
    again, log = tick(data, registry, 2)
    assert again.failed == () and again.manifest is not None
    assert [r.run_id for r in again.reports] == [again.manifest.run_id]
    assert not any("split" in line or "catch-up" in line for line in log), log


def test_the_live_sample_does_not_wait_for_a_run_cut_into_parts(
    tmp_path: Path, registry: Router
) -> None:
    world(registry, 20)
    data = data_dir(tmp_path)
    ingest(data, registry)
    tick(data, registry, 1)
    tick(data, registry, 25)
    assert (
        due_days(data.root / "runs", data.root / LIVE_DIR) == [AS_OF.date()]
        or (data.root / LIVE_DIR / "sample" / f"{AS_OF.date()}.json").exists()
    )


def test_a_tick_killed_at_any_step_leaves_a_run_the_next_one_finishes(
    tmp_path: Path, registry: Router, whole: tuple[DataDir, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    one, run_id = whole
    data = data_dir(tmp_path / "parts")
    ingest(data, registry)
    steps = (
        *("split_run", "run_triage_stage", "record_static", "run_code_stage"),
        *("run_correlate_stage", "publish_report", "capture_run", "record_ingest"),
    )
    calls = [0]

    def killed_after(real: Callable[..., Any], count: int) -> Callable[..., Any]:
        def call(*args: Any, **kwargs: Any) -> Any:
            result = real(*args, **kwargs)
            calls[0] += 1
            if calls[0] == count:
                raise KeyboardInterrupt
            return result

        return call

    hours, runs = 1.0, []
    for step in (*steps, *steps):  # each once early in a tick, then once further on
        calls[0] = 0
        count = 1 if hours < len(steps) + 1 else 3
        with monkeypatch.context() as patched:
            real = getattr(kitsunox.collect, step)
            patched.setattr(kitsunox.collect, step, killed_after(real, count))
            try:
                tick(data, registry, hours)
            except KeyboardInterrupt:
                runs.append(step)
        hours += 1
    done, _ = tick(data, registry, hours)
    assert len(runs) >= len(steps) and done.failed == ()
    parts = parts_of(data, run_id)
    assert all(finished(data, part) for part in parts)
    assert outputs(data, parts) == outputs(one, [run_id])
    rows = [(r.name, r.version) for lg in ledgers(data.root / LIVE_DIR) for r in lg.rows()]
    assert len(rows) == len(set(rows)) == len(lines(data, run_id))


def test_a_run_with_only_stage4_left_is_finished_whole(
    tmp_path: Path, registry: Router, whole: tuple[DataDir, str]
) -> None:
    """Stage 4 reads its versions from disk: cutting it would only repeat hours of Stage 3."""
    data, run_id = whole
    (data.run_dir(run_id) / "correlate.jsonl").unlink()
    assert _resume_from(data.run_dir(run_id)) == 4
    done, log = tick(data, registry, 1)
    assert done.failed == () and parts_of(data, run_id) == [] and finished(data, run_id)
    assert any(line.startswith(f"stages (catch-up {run_id} from Stage 4)") for line in log)


def test_a_run_that_cannot_be_cut_is_never_run_whole(tmp_path: Path, registry: Router) -> None:
    world(registry, 20)
    data = data_dir(tmp_path)
    run_id = ingest(data, registry).run_id
    path = data.run_dir(run_id) / "changes.jsonl"
    path.write_bytes(path.read_bytes().replace(b"alice", b"mallo", 1))
    done, log = tick(data, registry, 1)
    assert done.failed == (f"split {run_id}",)
    assert f"stages: {run_id} skipped, it has to be split first" in log
    assert not (data.run_dir(run_id) / "triage.jsonl").exists()
    assert done.manifest is not None and finished(data, done.manifest.run_id)  # the tick goes on


def test_a_tick_reads_the_feed_to_its_head_in_runs_under_the_cap(
    tmp_path: Path, registry: Router, whole: tuple[DataDir, str]
) -> None:
    """All of a gap in one tick, so that the next run's window starts anew: stopped short of the
    head, every later run reads again what its packages published since the gap began."""
    one, run_id = whole
    data = data_dir(tmp_path / "chained")
    head = data_head(registry)
    done, log = tick(data, registry, 0)
    runs = done.runs
    assert done.failed == () and len(runs) > 3 and done.manifest == runs[-1]
    assert all(0 < run.change_count <= CAP for run in runs)
    for before, after in pairwise(runs):
        assert (after.cursor_since, after.chained_from) == (before.cursor_until, before.run_id)
        assert after.as_of > before.as_of
    checkpoint = data.read_checkpoint("npm")
    assert checkpoint is not None
    assert (checkpoint.cursor, checkpoint.as_of) == (head, runs[-1].as_of) and head > 0
    # Each version once, each run finished, in feed order, with what one large run gives.
    run_ids = [run.run_id for run in runs]
    assert [r.run_id for r in done.reports] == run_ids
    assert outputs(data, run_ids) == outputs(one, [run_id])
    # Their tarballs were all fetched before the first run's Stage 3.
    order = [line.split(":")[0] for line in log if line.startswith("stages")]
    assert order == [f"stages 1-2 {r}" for r in run_ids] + [f"stages {r}" for r in run_ids]
    again, log = tick(data, registry, 1)
    assert again.manifest is not None and again.manifest.change_count == 0
    assert again.manifest.window.start == runs[-1].as_of - CHAIN_OVERLAP
    assert "stages 1-2" not in "\n".join(log)  # one run, in one go


def test_a_release_published_while_the_tick_syncs_its_lists_is_read(
    tmp_path: Path, registry: Router, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The feed is read up to its head as it is then, so the run's window must end then too: no
    later run looks behind its position."""
    world(registry, 1)
    clock = [0.0]
    monkeypatch.setattr(kitsunox.collect.time, "monotonic", lambda: clock[0])  # type: ignore[attr-defined]
    monkeypatch.setattr(kitsunox.collect, "WATCHLIST_MAX_AGE", timedelta(days=-1))

    def slow(*_: object) -> str:
        clock[0] += 1200
        return "built"

    monkeypatch.setattr(kitsunox.collect, "_watchlist", slow)
    data = data_dir(tmp_path)
    done, _ = tick(data, registry, -2)  # the package's releases: 10, 20 and 30 minutes later
    assert done.manifest is not None and done.manifest.as_of == AS_OF - 2 * HOUR + HOUR / 3
    assert done.manifest.change_count == 2 and finished(data, done.manifest.run_id)


@pytest.mark.parametrize("error", [TransientFetchError, DiskSpaceError, ProcessDiedError])
def test_a_tick_goes_on_with_the_runs_it_recorded_before_the_feed_failed(
    tmp_path: Path, registry: Router, monkeypatch: pytest.MonkeyPatch, error: type[Exception]
) -> None:
    world(registry, 20)
    data = data_dir(tmp_path)
    real, calls = record_ingest, [0]

    def fails_third(*args: Any, **options: Any) -> Any:
        calls[0] += 1
        if calls[0] == 3:
            raise error("kx")
        return real(*args, **options)

    with monkeypatch.context() as patched:
        patched.setattr(kitsunox.collect, "record_ingest", fails_third)
        done, _ = tick(data, registry, 0)
    first = [run.run_id for run in done.runs]
    assert len(first) == 2 and calls == [3]
    checkpoint = data.read_checkpoint("npm")
    assert checkpoint is not None and checkpoint.run_id == first[-1]
    full = error is DiskSpaceError
    assert ("disk" in done.failed, "ingest" in done.failed) == (full, error is ProcessDiedError)
    assert [r.run_id for r in done.reports] == ([] if full else first)
    again, _ = tick(data, registry, 1)  # the rest, whatever stopped it
    assert again.failed == () and again.manifest is not None
    assert again.manifest.cursor_until == again.manifest.feed_head
    assert all(finished(data, r) for r in [*first, *(run.run_id for run in again.runs)])


def test_an_unchained_run_has_no_cap_and_is_cut(tmp_path: Path, registry: Router) -> None:
    head = world(registry, 20)
    data = data_dir(tmp_path)
    data.checkpoint_path("npm").unlink()
    request = f"_changes?since={max(0, head - 400_000)}&"
    for url in list(registry.routes):
        if "_changes?since=1000&" in url:
            registry.routes[url.replace("_changes?since=1000&", request)] = registry.routes[url]
    done, _ = tick(data, registry, 0)
    assert done.manifest is not None and done.manifest.change_count > CAP and done.failed == ()
    parts = parts_of(data, done.manifest.run_id)
    assert len(parts) > 3 and [r.run_id for r in done.reports] == parts


def test_a_tick_starts_no_stages_after_its_time(
    tmp_path: Path, registry: Router, monkeypatch: pytest.MonkeyPatch
) -> None:
    world(registry, 20)
    data = data_dir(tmp_path)
    run_id = ingest(data, registry).run_id
    clock = [0.0]
    real = kitsunox.collect.run_stages

    def five_hours(*args: Any, **options: Any) -> Any:
        clock[0] += 0 if options.get("read_only") else 5 * 3600
        return real(*args, **options)

    monkeypatch.setattr(kitsunox.collect, "run_stages", five_hours)
    monkeypatch.setattr(kitsunox.collect.time, "monotonic", lambda: clock[0])  # type: ignore[attr-defined]
    reports: list[str] = []
    waiting: list[str] = []
    for hour in range(1, 80, 11):
        done, log = tick(data, registry, hour)
        assert done.failed == () and done.manifest is not None and len(done.reports) <= 2
        # The new run's tarballs are fetched first, whatever waits.
        new = data.run_dir(done.manifest.run_id)
        assert (new / "static.jsonl").exists() and (new / CAPTURE_SNAPSHOT).exists()
        reports += [r.run_id for r in done.reports]
        waiting.append(done.manifest.run_id)
        if not any("left to the next tick (this one has run 10.0 h)" in line for line in log):
            break
    else:
        raise AssertionError("never caught up")
    assert reports == [*parts_of(data, run_id), *waiting]  # oldest first, each once


def test_a_tick_that_only_read_still_finishes_a_run(
    tmp_path: Path, registry: Router, monkeypatch: pytest.MonkeyPatch
) -> None:
    """After a long outage the new runs' Stages 1 and 2 alone take longer than a tick's time: the
    rest of them wait, and one run is finished all the same, so no tick makes no progress."""
    world(registry, 20)
    data = data_dir(tmp_path)
    clock = [0.0]
    real = kitsunox.collect.run_stages

    def slow(*args: Any, **options: Any) -> Any:
        clock[0] += (2 if options.get("read_only") else 4) * 3600
        return real(*args, **options)

    monkeypatch.setattr(kitsunox.collect, "run_stages", slow)
    monkeypatch.setattr(kitsunox.collect.time, "monotonic", lambda: clock[0])  # type: ignore[attr-defined]
    done, _ = tick(data, registry, 0)
    runs = [run.run_id for run in done.runs]
    read = [r for r in runs if (data.run_dir(r) / "static.jsonl").exists()]
    assert len(runs) > 3 and read == runs[:3] and [r.run_id for r in done.reports] == runs[:1]


def test_a_run_unread_for_long_is_read_before_others_are_finished(
    tmp_path: Path, registry: Router, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Its turn may come after the time a run waits for its Stage 2."""
    world(registry, 20)
    data = data_dir(tmp_path)
    old = [ingest(data, registry, hours=h, max_changes=CAP).run_id for h in range(3)]
    order: list[tuple[str, bool]] = []
    real = kitsunox.collect.run_stages

    def noted(*args: Any, **options: Any) -> Any:
        order.append((args[1], bool(options.get("read_only"))))
        return real(*args, **options)

    monkeypatch.setattr(kitsunox.collect, "run_stages", noted)
    done, _ = tick(data, registry, STAGES_CATCH_UP / HOUR / 2 + 1.5)
    new = [run.run_id for run in done.runs]
    everything = [*old, *new]
    assert done.failed == ()
    assert order == [(r, True) for r in [*new, *old[:2]]] + [(r, False) for r in everything]


def test_every_waiting_run_has_its_tarballs_before_any_stage(
    tmp_path: Path, registry: Router, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Decision 0056: the parts of a cut run waited behind the stages of other runs."""
    world(registry, 20)
    data = data_dir(tmp_path)
    run_id = ingest(data, registry).run_id
    had: list[set[str]] = []
    real = kitsunox.collect.run_stages

    def noted(*args: Any, **options: Any) -> Any:
        had.append({u for u in registry.requests if u.endswith(".tgz")})
        return real(*args, **options)

    monkeypatch.setattr(kitsunox.collect, "run_stages", noted)
    done, log = tick(data, registry, 1)
    parts = parts_of(data, run_id)
    released = {
        change.new.artifact.url
        for r in (*parts, *(m.run_id for m in done.runs))
        for change in iter_changes(changes_file(data.run_dir(r)))
        if change.new.artifact is not None
    }
    assert done.failed == () and len(parts) > 3 and had[0] == released
    assert any(line.startswith(f"prefetch: {len(released)} tarballs of ") for line in log)


def test_a_part_ages_by_its_oldest_unread_release(
    tmp_path: Path, registry: Router, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A part is dated when its run was cut, days after its releases came out."""
    world(registry, 20)
    data = data_dir(tmp_path)
    run_id = ingest(data, registry).run_id
    waited = STAGES_CATCH_UP / HOUR / 2 + 1
    order: list[tuple[str, bool]] = []
    real = kitsunox.collect.run_stages

    def noted(*args: Any, **options: Any) -> Any:
        order.append((args[1], bool(options.get("read_only"))))
        return real(*args, **options)

    monkeypatch.setattr(kitsunox.collect, "run_stages", noted)
    for url in list(registry.routes):  # every fetch fails: the releases stay unread
        if url.endswith(".tgz"):
            registry.offline.add(url)
    tick(data, registry, waited)
    parts = parts_of(data, run_id)
    read_first = [r for r, read_only in order if read_only]
    assert set(parts) <= set(read_first)


def test_the_new_runs_tarballs_come_before_older_runs(tmp_path: Path, registry: Router) -> None:
    world(registry, 4)  # one run under the cap
    plain = data_dir(tmp_path / "plain")
    alone, _ = tick(plain, registry, 1)
    data = data_dir(tmp_path / "behind")
    checkpoint = data.read_checkpoint("npm")
    assert checkpoint is not None and alone.manifest is not None
    old = ingest(data, registry, max_changes=CAP).run_id
    data.write_checkpoint("npm", checkpoint)  # the new run reads the same range
    done, log = tick(data, registry, 1)
    assert done.failed == () and done.manifest is not None and len(done.runs) == 1
    new = done.manifest.run_id
    order = [line.split(":")[0] for line in log if line.startswith("stages")]
    assert order == ["stages 1-2", f"stages (catch-up {old} from Stage 1)", "stages"]
    assert [r.run_id for r in done.reports] == [old, new]
    # In two steps, the run has the outputs it has in one.
    assert alone.manifest.run_id == new
    assert outputs(data, [new]) == outputs(plain, [new])


def test_a_run_too_old_to_finish_is_given_up_aloud(tmp_path: Path, registry: Router) -> None:
    world(registry, 4)
    data = data_dir(tmp_path)
    run_id = ingest(data, registry, max_changes=CAP).run_id
    hours = STAGES_CATCH_UP / HOUR
    done, log = tick(data, registry, hours + 1)
    assert (
        f"stages: {run_id} GIVEN UP, unfinished after 3 days, 0:00:00: its versions are lost" in log
    )
    assert done.failed == (f"stages of {run_id} (given up, too old)",)
    assert (data.run_dir(run_id) / GIVEN_UP).exists() and not finished(data, run_id)
    sources = LiveSources(data.root, data.root / LIVE_DIR)
    ledgered = {lg.header.run_id for lg in ledgers(data.root / LIVE_DIR)}
    lost, pending = _unfinished(sources, ledgered, AS_OF + (hours + 1) * HOUR)
    assert set(lost) == {run_id} and pending == {}  # at once, not after `UNFINISHED_AFTER`
    done, log = tick(data, registry, hours + 2)
    assert done.failed == () and run_id not in "\n".join(line for line in log if "stages" in line)


@pytest.mark.parametrize("missing", ["ast.jsonl", "correlate.jsonl"])
def test_a_run_that_was_read_is_finished_long_after_and_never_pruned_before(
    registry: Router,
    whole: tuple[DataDir, str],
    missing: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """What Stages 3 and 4 need is on disk, for longer than the packuments: until it is finished
    the prune leaves the run whole."""
    monkeypatch.setattr(kitsunox.collect, "MAX_RUN_CHANGES", 1000)
    data, run_id = whole
    run_dir = data.run_dir(run_id)
    expected = outputs(data, [run_id])
    for name in ("ast.jsonl", "correlate.jsonl")[missing == "correlate.jsonl" :]:
        (run_dir / name).unlink()
    now = AS_OF + READ_CATCH_UP - HOUR
    assert waiting_runs(data, now) == [run_id]
    assert "pruned" in kitsunox.collect._prune(data, now, DEFAULT_RETENTION)
    assert not (run_dir / "retention.json").exists() and (run_dir / "static.jsonl").exists()
    done, log = tick(data, registry, READ_CATCH_UP / HOUR - 1)
    assert done.failed == () and "GIVEN UP" not in "\n".join(log)
    assert run_id in [r.run_id for r in done.reports]
    assert waiting_runs(data, now) == []  # finished, it goes with the next prune
    kitsunox.collect._prune(data, now, DEFAULT_RETENTION)
    assert (run_dir / "retention.json").exists() and not (run_dir / "static.jsonl").exists()
    assert sorted(lines(data, run_id, "correlate.jsonl")) == expected["correlate.jsonl"]


def test_a_read_run_is_given_up_when_its_tarballs_go(
    registry: Router, whole: tuple[DataDir, str]
) -> None:
    assert READ_CATCH_UP == UNFINISHED_AFTER < timedelta(days=DEFAULT_RETENTION.tarball_days)
    data, run_id = whole
    (data.run_dir(run_id) / "correlate.jsonl").unlink()
    done, log = tick(data, registry, READ_CATCH_UP / HOUR + 1)
    assert f"stages: {run_id} GIVEN UP, unfinished after 6 days" in "\n".join(log)
    assert done.failed == (f"stages of {run_id} (given up, too old)",)


def test_a_run_whose_report_this_code_cannot_read_is_not_lost(
    registry: Router, whole: tuple[DataDir, str]
) -> None:
    """Another schema version, after a deploy: rebuilt while that is allowed, then left alone."""
    data, run_id = whole
    path = data.run_dir(run_id) / REPORT_DIR / "report.json"
    raw = json.loads(path.read_bytes())
    path.write_text(json.dumps({**raw, "schema_version": raw["schema_version"] + 1}))
    done, log = tick(data, registry, READ_CATCH_UP / HOUR + 1)
    assert done.failed == () and "GIVEN UP" not in "\n".join(log)
    assert not (data.run_dir(run_id) / GIVEN_UP).exists()


def test_a_day_whose_run_never_finished_still_gets_its_sample(
    tmp_path: Path, registry: Router, monkeypatch: pytest.MonkeyPatch
) -> None:
    """One early run of a day fails Stage 4 on every tick until it is given up: the day's sample
    is drawn then, from the runs that finished."""
    world(registry, 2)
    data = data_dir(tmp_path)
    bad = make_run_id("npm", AS_OF + 16 * HOUR)
    real = run_correlate_stage

    def fails(data: DataDir, run_id: str, **options: Any) -> Any:
        if run_id == bad:
            raise RuntimeError("Stage 4 fails on this run")
        return real(data, run_id, **options)

    monkeypatch.setattr(kitsunox.collect, "run_correlate_stage", fails)
    for hour in range(0, 9 * 24, 16):
        tick(data, registry, hour)
    assert (data.run_dir(bad) / GIVEN_UP).exists()
    drawn = {p.stem for p in (data.root / LIVE_DIR / "sample").glob("*.json")}
    days = sorted({f"{lg.header.as_of:%Y-%m-%d}" for lg in ledgers(data.root / LIVE_DIR)})
    # The last two days wait for the next live evaluation.
    assert bad[:8] == days[1].replace("-", "") and drawn >= set(days[:-2])


def test_a_finished_run_with_a_failed_request_is_never_called_lost(
    whole: tuple[DataDir, str], registry: Router, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Resumed from Stage 1 while it is recent, although it is over the cap and has a report;
    after that it is left as it is."""
    data, run_id = whole
    monkeypatch.setattr(kitsunox.collect, "_static_needs_retry", lambda _: True)
    assert _resume_from(data.run_dir(run_id)) == 1
    done, log = tick(data, registry, STAGES_CATCH_UP / HOUR + 1)
    assert done.failed == () and "GIVEN UP" not in "\n".join(log)
    assert not (data.run_dir(run_id) / GIVEN_UP).exists() and parts_of(data, run_id) == []


def test_a_guarded_split_writes_what_an_unguarded_one_does(
    tmp_path: Path, registry: Router, monkeypatch: pytest.MonkeyPatch
) -> None:
    from kitsunox.core.split import split_run
    from kitsunox.ecosystems.npm.registry import NpmEcosystem

    world(registry, 20)
    data = data_dir(tmp_path)
    run_id = ingest(data, registry).run_id
    monkeypatch.setattr(kitsunox.stages.steps, "run_guarded", mocked_guard(registry.routes))
    asked = len(registry.requests)
    plan = kitsunox.stages.steps.split_apart(data, run_id, as_of=AS_OF + HOUR, max_changes=CAP)
    assert plan.complete and len(plan.parts) > 3 and len(registry.requests) == asked
    assert split_run(data, NpmEcosystem, run_id, as_of=AS_OF, max_changes=CAP) == plan
    first = data.run_dir(plan.parts[0].run_id) / "manifest.json"
    assert RunManifest.load_json(first.read_bytes()).as_of == AS_OF + HOUR + timedelta(seconds=1)
    assert json.loads((data.run_dir(run_id) / GIVEN_UP).read_bytes())["reason"].startswith("cut")
