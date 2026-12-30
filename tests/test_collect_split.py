"""Ticks on runs too large for the stages (decision 0054): cut into parts, nothing lost or done
twice, and a bounded tick."""

import json
from collections.abc import Callable
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

import kitsunox.collect
import kitsunox.stages.steps
from conftest import AS_OF, Router
from kitsunox.collect import STAGES_CATCH_UP, _resume_from, collect, run_stages
from kitsunox.core.models import Candidate
from kitsunox.core.run import CAPTURE_SNAPSHOT, GIVEN_UP, DataDir, RunManifest
from kitsunox.core.split import SPLIT_INFO, read_split
from kitsunox.evaluation.harness import _runs_for
from kitsunox.evaluation.ledger import LIVE_DIR, UNFINISHED_AFTER, ledgers
from kitsunox.evaluation.live import LiveSources, _unfinished
from kitsunox.evaluation.sample import due_days
from kitsunox.notify import Tick
from kitsunox.reporting.queue import build_queue
from kitsunox.reporting.report import REPORT_DIR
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


def test_the_ticks_own_run_is_capped_and_an_unchained_one_is_cut(
    tmp_path: Path, registry: Router
) -> None:
    head = world(registry, 20)
    data = data_dir(tmp_path / "chained")
    done, log = tick(data, registry, 0)
    assert done.manifest is not None and done.manifest.change_count <= CAP
    assert done.manifest.cursor_until < head and "catching up" in "\n".join(log)

    data = data_dir(tmp_path / "unchained")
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
    for hour in range(1, 40, 13):
        done, log = tick(data, registry, hour)
        assert done.failed == () and done.manifest is not None and len(done.reports) <= 3
        # The new run's tarballs are fetched first, whatever waits.
        new = data.run_dir(done.manifest.run_id)
        assert (new / "static.jsonl").exists() and (new / CAPTURE_SNAPSHOT).exists()
        reports += [r.run_id for r in done.reports]
        waiting.append(done.manifest.run_id)
        if not any("left to the next tick (this one has run 15.0 h)" in line for line in log):
            break
    else:
        raise AssertionError("never caught up")
    assert reports == [*parts_of(data, run_id), *waiting]  # oldest first, each once


def test_the_new_runs_tarballs_come_before_older_runs(tmp_path: Path, registry: Router) -> None:
    world(registry, 20)
    plain = data_dir(tmp_path / "plain")
    alone, _ = tick(plain, registry, 1)
    data = data_dir(tmp_path / "behind")
    checkpoint = data.read_checkpoint("npm")
    assert checkpoint is not None and alone.manifest is not None
    old = ingest(data, registry, max_changes=CAP).run_id
    data.write_checkpoint("npm", checkpoint)  # the new run reads the same range
    done, log = tick(data, registry, 1)
    assert done.failed == () and done.manifest is not None
    new = done.manifest.run_id
    order = [line.split(":")[0] for line in log if line.startswith("stages")]
    assert order == ["stages 1-2", f"stages (catch-up {old} from Stage 1)", "stages"]
    assert [r.run_id for r in done.reports] == [old, new]
    # In two steps, the run has the outputs it has in one.
    assert alone.manifest.run_id == new
    assert outputs(data, [new]) == outputs(plain, [new])


def test_a_run_too_old_to_finish_is_given_up_aloud(tmp_path: Path, registry: Router) -> None:
    assert STAGES_CATCH_UP == UNFINISHED_AFTER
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
    done, log = tick(data, registry, hours + 2)
    assert done.failed == () and run_id not in "\n".join(line for line in log if "stages" in line)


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
