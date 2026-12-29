import json
import plistlib
import shutil
import subprocess
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
from typer.testing import CliRunner

from conftest import AS_OF, Router, run_manifest
from kitsunox import __version__, cli
from kitsunox.cli import app
from kitsunox.core import run as run_module
from kitsunox.core.retention import DEFAULT_RETENTION, RetentionPolicy
from kitsunox.core.run import DataDir, IngestRequest, PopularityMode, record_ingest
from kitsunox.ecosystems.npm.registry import FEED_PAGE_LIMIT, REPLICATE_URL, NpmEcosystem
from kitsunox.notify import Message, Tick, TickRecord, append_tick, mark_started, read_ticks
from kitsunox.stages.review import run_correlate_stage
from kitsunox.util.disk import GIB, DiskSpaceError

runner = CliRunner()


def test_version() -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert result.stdout.strip() == __version__


def recorded_run(tmp_path: Path, router: Router) -> str:
    router.add_json(f"{REPLICATE_URL}/_changes?since=1&limit={FEED_PAGE_LIMIT}", {"results": []})
    request = IngestRequest(
        as_of=datetime(2026, 10, 27, tzinfo=UTC), since=1, until=2, popularity=PopularityMode.NONE
    )
    return record_ingest(DataDir(tmp_path), NpmEcosystem, request, client=router.client()).run_id


def test_replay_reports_identical(tmp_path: Path, router: Router) -> None:
    run_id = recorded_run(tmp_path, router)
    result = runner.invoke(app, ["ingest", "replay", run_id, "--data-dir", str(tmp_path)])
    assert result.exit_code == 0, result.output
    assert result.stdout.startswith("identical: ")


def test_replay_detects_mismatch(tmp_path: Path, router: Router) -> None:
    run_id = recorded_run(tmp_path, router)
    manifest_path = DataDir(tmp_path).run_dir(run_id) / "manifest.json"
    manifest = json.loads(manifest_path.read_text())
    manifest["changes_sha256"] = "0" * 64
    manifest_path.write_text(json.dumps(manifest))
    result = runner.invoke(app, ["ingest", "replay", run_id, "--data-dir", str(tmp_path)])
    assert result.exit_code == 1
    assert "MISMATCH" in result.output


def test_record_without_watchlist_explains_and_exits(tmp_path: Path) -> None:
    # Fails before any network access: the watchlist is resolved first.
    result = runner.invoke(app, ["ingest", "record", "--data-dir", str(tmp_path)])
    assert result.exit_code == 2
    assert "kitsunox watchlist build" in result.output


def test_schedule_plist_runs_collect(tmp_path: Path) -> None:
    result = runner.invoke(app, ["schedule", "plist", "--data-dir", str(tmp_path)])
    assert result.exit_code == 0, result.output
    agent = plistlib.loads(result.stdout_bytes)
    assert agent["ProgramArguments"][-5:] == [
        "collect",
        "--data-dir",
        str(tmp_path.resolve()),
        "--interval-minutes",
        "60",
    ]
    assert agent["StartInterval"] == 3600
    result = runner.invoke(
        app, ["schedule", "plist", "--data-dir", str(tmp_path), "--interval-minutes", "120"]
    )
    agent = plistlib.loads(result.stdout_bytes)
    assert agent["StartInterval"] == 7200
    assert agent["ProgramArguments"][-2:] == ["--interval-minutes", "120"]


def test_schedule_refuses_paths_that_break_unit_files(tmp_path: Path) -> None:
    result = runner.invoke(
        app, ["schedule", "systemd", "--data-dir", str(tmp_path / "a\nExecStartPre=/bin/true")]
    )
    assert result.exit_code == 2 and "unsupported path" in result.output


def test_schedule_systemd_runs_collect(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    project = tmp_path / "pro ject$x"  # only ExecStart= quotes and expands `$`
    project.mkdir()
    monkeypatch.chdir(project)
    data, units = tmp_path / "da ta%", tmp_path / "units"
    result = runner.invoke(
        app,
        [
            "schedule",
            "systemd",
            "--data-dir",
            str(data),
            "--unit-dir",
            str(units),
            "--keep-days",
            "2",
            "--keep-repo-days",
            "2",
        ],
    )
    assert result.exit_code == 0, result.output
    service = (units / "kitsunox-collect.service").read_text()
    exec_start = next(line for line in service.splitlines() if line.startswith("ExecStart="))
    # Quoted for systemd: the space would split the argument, `%` would be a specifier.
    escaped = str(data.resolve()).replace("%", "%%")
    assert exec_start.endswith(
        f'collect --data-dir "{escaped}" --interval-minutes 60 --keep-days 2 --keep-repo-days 2'
    )
    assert "Type=oneshot" in service
    assert f"WorkingDirectory={project.resolve()}\n" in service  # literal, no quotes
    assert f"StandardOutput=append:{escaped}/logs/collect.log\n" in service
    if shutil.which("systemd-analyze"):
        verify = subprocess.run(  # noqa: S603 - fixed argv, our own generated files
            ["systemd-analyze", "--user", "verify", *sorted(map(str, units.iterdir()))],  # noqa: S607
            capture_output=True,
            text=True,
            check=False,
        )
        assert verify.returncode == 0, verify.stderr
    timer = (units / "kitsunox-collect.timer").read_text()
    assert "OnUnitActiveSec=60min" in timer
    assert "WantedBy=timers.target" in timer


@pytest.mark.parametrize("command", ["systemd", "plist"])
def test_schedule_passes_every_retention_option(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, command: str
) -> None:
    monkeypatch.chdir(tmp_path)
    options = [
        "--keep-small-tarball-days",
        "20",
        "--keep-packument-days",
        "4",
        "--keep-tarball-days",
        "5",
        "--keep-repo-days",
        "2",
    ]
    extra = ["--unit-dir", str(tmp_path / "units")] if command == "systemd" else []
    result = runner.invoke(
        app, ["schedule", command, "--data-dir", str(tmp_path / "data"), *extra, *options]
    )
    assert result.exit_code == 0, result.output
    if command == "systemd":
        text = (tmp_path / "units" / "kitsunox-collect.service").read_text()
    else:
        text = " ".join(plistlib.loads(result.stdout_bytes)["ProgramArguments"])
    # In a fixed order; --keep-days, not given, is left to collect's default.
    expected = (
        "--keep-repo-days 2 --keep-packument-days 4 --keep-tarball-days 5 "
        "--keep-small-tarball-days 20"
    )
    assert expected in text and "--keep-days" not in text


def test_retention_options_set_the_policy() -> None:
    policy, argv = cli._retention(9, None, 4, None, 40)
    assert policy == RetentionPolicy(other_days=9, packument_days=4, small_tarball_days=40)
    assert argv == [
        "--keep-days",
        "9",
        "--keep-packument-days",
        "4",
        "--keep-small-tarball-days",
        "40",
    ]
    assert cli._retention(None, None, None, None, None) == (DEFAULT_RETENTION, [])


def test_collect_and_prune_take_the_retention_options(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[RetentionPolicy] = []

    def fake_collect(data: DataDir, *, policy: RetentionPolicy, **_: object) -> None:
        seen.append(policy)
        raise SystemExit(0)

    monkeypatch.setattr(cli, "collect", fake_collect)
    result = runner.invoke(
        app,
        [
            *("collect", "--no-notify", "--data-dir", str(tmp_path)),
            *("--keep-days", "1", "--keep-repo-days", "3"),
        ],
    )
    assert result.exit_code == 0, result.output
    assert seen == [RetentionPolicy(other_days=1, archive_days=3)]
    result = runner.invoke(
        app, ["data", "prune", "--data-dir", str(tmp_path), "--keep-tarball-days", "0"]
    )
    assert result.exit_code == 2  # every lifetime is at least a day


def test_collect_takes_stage3_processes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[object] = []

    def fake_collect(data: DataDir, *, stage3_processes: int, **_: object) -> None:
        seen.append(stage3_processes)
        raise SystemExit(0)

    monkeypatch.setattr(cli, "collect", fake_collect)
    base = ["collect", "--no-notify", "--data-dir", str(tmp_path)]
    assert runner.invoke(app, base).exit_code == 0
    assert runner.invoke(app, [*base, "--stage3-processes", "2"]).exit_code == 0
    assert seen == [1, 2]  # 1, the default: Stage 3 in the tick's own process, as before
    assert runner.invoke(app, [*base, "--stage3-processes", "0"]).exit_code == 2


def test_prune_needs_labels(tmp_path: Path) -> None:
    result = runner.invoke(app, ["data", "prune", "--data-dir", str(tmp_path)])
    assert result.exit_code == 2


def test_collect_skips_when_locked(tmp_path: Path) -> None:
    data = DataDir(tmp_path)
    with data.lock():
        result = runner.invoke(app, ["collect", "--data-dir", str(tmp_path)])
    assert result.exit_code == 0
    assert "skipped" in result.stdout


def test_triage_writes_candidates(tmp_path: Path, router: Router) -> None:
    run_id = recorded_run(tmp_path, router)
    result = runner.invoke(app, ["triage", run_id, "--data-dir", str(tmp_path)])
    assert result.exit_code == 0, result.output
    assert result.stdout.startswith("0 changes, 0 forwarded")
    run_dir = DataDir(tmp_path).run_dir(run_id)
    # Stage 1's intel records what it used and its lookups (decision 0029).
    for name in ("triage.jsonl", "triage.json", "triage-snapshot.json"):
        assert (run_dir / name).exists(), name


def test_static_needs_triage_first(tmp_path: Path, router: Router) -> None:
    run_id = recorded_run(tmp_path, router)
    result = runner.invoke(app, ["static", run_id, "--data-dir", str(tmp_path)])
    assert result.exit_code == 2
    runner.invoke(app, ["triage", run_id, "--data-dir", str(tmp_path)])
    result = runner.invoke(app, ["static", run_id, "--data-dir", str(tmp_path)])
    assert result.exit_code == 0, result.output
    assert result.stdout.startswith("0 batches, 0 versions")


def test_ast_needs_static_first(tmp_path: Path, router: Router) -> None:
    run_id = recorded_run(tmp_path, router)
    result = runner.invoke(app, ["ast", run_id, "--data-dir", str(tmp_path)])
    assert result.exit_code == 2
    runner.invoke(app, ["triage", run_id, "--data-dir", str(tmp_path)])
    runner.invoke(app, ["static", run_id, "--data-dir", str(tmp_path)])
    assert runner.invoke(app, ["correlate", run_id, "--data-dir", str(tmp_path)]).exit_code == 2
    result = runner.invoke(app, ["ast", run_id, "--data-dir", str(tmp_path)])
    assert result.exit_code == 0, result.output
    assert result.stdout.startswith("0 batches, 0 versions: 0 flagged")
    result = runner.invoke(app, ["correlate", run_id, "--data-dir", str(tmp_path)])
    assert result.exit_code == 0, result.output
    assert result.stdout.startswith("0 versions: 0 to report")
    result = runner.invoke(app, ["report", run_id, "--data-dir", str(tmp_path)])
    assert result.exit_code == 0, result.output
    assert result.stdout.startswith("0 versions, 0 to review")


def test_correlate_refuses_a_run_whose_stage1_had_no_intel(tmp_path: Path, router: Router) -> None:
    """Decision 0029: Stage 4 no longer runs the intel rules, so a run whose Stage 1 ran before
    them (no `triage.json`) would lose their findings."""
    run_id = recorded_run(tmp_path, router)
    for stage in ("triage", "static", "ast"):
        assert runner.invoke(app, [stage, run_id, "--data-dir", str(tmp_path)]).exit_code == 0
    run_dir = DataDir(tmp_path).run_dir(run_id)
    (run_dir / "triage.json").unlink()
    result = runner.invoke(app, ["correlate", run_id, "--data-dir", str(tmp_path)])
    assert result.exit_code == 2 and "without its intel rules" in result.output
    with pytest.raises(ValueError, match="without its intel rules"):
        run_correlate_stage(DataDir(tmp_path), run_id)


def test_report_daily_prints_one_day(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # A fixed clock: the wall clock could cross midnight UTC between the test and the command.
    now = datetime(2026, 12, 17, 23, 59, 59, tzinfo=UTC)
    monkeypatch.setattr(cli, "_utc_now", lambda: now)
    yesterday = (now - timedelta(days=1)).date()
    append_tick(
        tmp_path / "state",
        TickRecord(started=now - timedelta(days=1), minutes=3, run_id="r"),
    )
    args = ["--data-dir", str(tmp_path)]
    result = runner.invoke(app, ["report", "daily", yesterday.isoformat(), *args])
    assert result.exit_code == 0, result.output
    assert result.stdout.startswith(f"# Kitsunox daily summary: {yesterday} (UTC)\n")
    assert "- Ticks: 1" in result.stdout
    today = now.date()
    result = runner.invoke(app, ["report", "daily", today.isoformat(), *args])
    assert result.stdout.startswith(f"# Kitsunox today so far: {today} (UTC), as of 23:59 UTC")
    # A day before the tick log's first record: no tick counts, which read as an outage.
    older = (yesterday - timedelta(days=20)).isoformat()
    result = runner.invoke(app, ["report", "daily", older, *args])
    assert result.exit_code == 0, result.output
    assert "- No tick is recorded for this day (the tick log starts" in result.stdout
    assert "Ticks: 0" not in result.stdout and "collection was down" not in result.stdout
    assert not (tmp_path / "runs").exists()  # it only reads
    # Today, two hours after the last tick ended: missed ticks, unless a tick may be running
    # (the data directory's lock is held), which records itself only when it ends.
    append_tick(tmp_path / "state", TickRecord(started=now - timedelta(hours=2), minutes=3))
    result = runner.invoke(app, ["report", "daily", today.isoformat(), *args])
    assert "(00:02-21:59, 22:02-23:59 UTC)" in result.stdout
    if Path(run_module.PROC_LOCKS).exists():
        with DataDir(tmp_path).lock():
            result = runner.invoke(app, ["report", "daily", today.isoformat(), *args])
        assert result.exit_code == 0, result.output
        assert "(00:02-21:59 UTC)" in result.stdout  # the gap before the last tick stays
        assert "a kitsunox process holds the data directory now" in result.stdout
    tomorrow = (today + timedelta(days=1)).isoformat()
    for bad in (["daily"], ["daily", "17-12-2026"], ["daily", tomorrow], ["r1", "2026-12-17"]):
        result = runner.invoke(app, ["report", *bad, *args])
        assert result.exit_code == 2, bad


def test_collect_publishes_daily_summaries_best_effort(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[tuple[Path, Path]] = []

    def publish(data_root: Path, repo: Path, *, now: datetime) -> str:
        calls.append((data_root, repo))
        if len(calls) == 2:
            raise OSError("disk full")
        return "wrote latest.md, committed; pushed"

    monkeypatch.setattr(cli, "collect", lambda data, **_: Tick(manifest=None))
    monkeypatch.setattr(cli, "publish_daily", publish)
    args = ["collect", "--no-notify", "--data-dir", str(tmp_path)]
    result = runner.invoke(app, args)  # no reports repository set: nothing published
    assert result.exit_code == 0 and calls == [] and "reports repo" not in result.output
    monkeypatch.setattr(cli, "reports_repo_setting", lambda: tmp_path / "reports")
    result = runner.invoke(app, args)
    assert result.exit_code == 0, result.output
    assert calls == [(tmp_path, tmp_path / "reports")]
    assert "reports repo: wrote latest.md, committed; pushed" in result.output
    assert len(read_ticks(tmp_path / "state")) == 2  # the tick was recorded first
    result = runner.invoke(app, args)
    assert result.exit_code == 0, result.output  # a failure never fails the tick
    assert "reports repo: FAILED (OSError: disk full); retried next tick" in result.output

    def unreadable() -> Path:
        raise UnicodeDecodeError("utf-8", b"\xff", 0, 1, "bad")

    monkeypatch.setattr(cli, "reports_repo_setting", unreadable)
    result = runner.invoke(app, args)
    assert result.exit_code == 0, result.output
    assert "reports repo: off, .env unreadable (UnicodeDecodeError)" in result.output

    # A `~user` that doesn't exist: pathlib's RuntimeError escaped and failed every tick.
    monkeypatch.undo()
    monkeypatch.setattr(cli, "collect", lambda data, **_: Tick(manifest=None))
    monkeypatch.setenv("KITSUNOX_REPORTS_REPO", "~no-such-user-kx/reports")
    result = runner.invoke(app, args)
    assert result.exit_code == 0, result.output
    assert "reports repo: off, KITSUNOX_REPORTS_REPO can't be expanded" in result.output

    # Anything the publish step raises is logged; only a full disk propagates.
    def failing(error: Exception) -> Callable[..., str]:
        def publish(data_root: Path, repo: Path, *, now: datetime) -> str:
            raise error

        return publish

    monkeypatch.setattr(cli, "reports_repo_setting", lambda: tmp_path / "reports")
    monkeypatch.setattr(cli, "publish_daily", failing(RuntimeError("odd")))
    result = runner.invoke(app, args)
    assert result.exit_code == 0, result.output
    assert "reports repo: FAILED (RuntimeError: odd); retried next tick" in result.output
    monkeypatch.setattr(cli, "publish_daily", failing(DiskSpaceError("full")))
    result = runner.invoke(app, args)
    assert isinstance(result.exception, DiskSpaceError)


def test_collect_refuses_to_run_without_its_disks_loudly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A missing disk was a silent skip (ConditionPathIsMountPoint=). Now the tick does nothing
    # but fails: recorded as crashed, alerted like a crash, exit 1 (the unit is `failed`).
    posted: list[tuple[str | None, str]] = []

    def post(url: str | None, message: Message, log: object) -> bool:
        posted.append((url, str(message)))
        return url is not None

    ran: list[DataDir] = []

    def fake_collect(data: DataDir, **_: object) -> Tick:
        ran.append(data)
        return Tick(manifest=None)

    monkeypatch.setattr(cli, "post_update", post)
    monkeypatch.setattr(cli, "collect", fake_collect)
    monkeypatch.setenv("KITSUNOX_DISCORD_WEBHOOK", "https://discord.com/api/webhooks/1/x")
    nvme = tmp_path / "nvme"  # a directory, not a mount point
    nvme.mkdir()
    data = tmp_path / "data"
    args = ["collect", "--data-dir", str(data), "--require-mount", "/"]
    result = runner.invoke(app, [*args, "--require-mount", str(nvme)])
    assert result.exit_code == 1
    assert f"collect: FAILED, not mounted: {nvme}; nothing done" in result.output
    assert ran == []
    (record,) = read_ticks(data / "state")
    assert record.crashed == f"not mounted: {nvme}" and record.run_id is None
    ((_, content),) = posted
    assert "Not mounted" in content and "tick failed" in content
    result = runner.invoke(app, [*args, "--require-mount", str(nvme), "--interval-minutes", "120"])
    assert result.exit_code == 1 and len(posted) == 1  # alerted like a crash: once a day
    # Recorded with the schedule's interval, which judges missed ticks after it.
    assert [t.interval_minutes for t in read_ticks(data / "state")] == [60, 120]

    # The data directory on the missing disk: nothing is written there (it would land on the
    # disk below the mount point); the alert goes out every tick.
    under = nvme / "data"
    result = runner.invoke(app, ["collect", "--data-dir", str(under), "--require-mount", str(nvme)])
    assert result.exit_code == 1 and not under.exists() and len(posted) == 2

    result = runner.invoke(app, args)  # every disk mounted: the tick runs
    assert result.exit_code == 0, result.output
    assert len(ran) == 1


def test_there_is_no_sandbox_command(tmp_path: Path, router: Router) -> None:
    # Stage 5 was removed (decision 0022).
    run_id = recorded_run(tmp_path, router)
    result = runner.invoke(app, ["sandbox", run_id, "--data-dir", str(tmp_path)])
    assert result.exit_code == 2
    assert "sandbox" not in runner.invoke(app, ["--help"]).stdout


def test_collect_posts_a_daily_summary_and_a_crash_once_a_day(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    posted: list[tuple[str | None, str]] = []

    def post(url: str | None, message: Message, log: object) -> bool:
        posted.append((url, str(message)))
        return url is not None

    monkeypatch.setattr(cli, "post_update", post)
    monkeypatch.setenv("KITSUNOX_DISCORD_WEBHOOK", "https://discord.com/api/webhooks/1/x")
    monkeypatch.setattr(cli, "collect", lambda data, **_: Tick(manifest=None))
    args = ["collect", "--data-dir", str(tmp_path)]
    state = tmp_path / "state"
    result = runner.invoke(app, args)
    assert result.exit_code == 0, result.output
    assert posted == []  # no tick ran yesterday: nothing to summarise
    assert len(read_ticks(state)) == 1

    result = runner.invoke(app, [*args, "--notify-each-tick"])
    ((_, content),) = posted
    assert "nothing written" in content  # the old per-tick update, on request

    posted.clear()  # a tick logged yesterday: today's first tick posts that day's summary
    yesterday = datetime.now(UTC) - timedelta(days=1)
    record = TickRecord(started=yesterday, minutes=9, run_id="r", versions=5000, reports=("r",))
    append_tick(state, record)  # run r's report is gone (pruned): the summary goes without it
    runner.invoke(app, args)
    ((_, content),) = posted
    assert f"daily summary · {yesterday:%a %d %b %Y}" in content
    posted.clear()
    runner.invoke(app, args)
    assert posted == []  # posted once

    def crash(data: DataDir, **_: object) -> Tick:
        raise ValueError("boom")

    monkeypatch.setattr(cli, "collect", crash)
    result = runner.invoke(app, args)
    assert isinstance(result.exception, ValueError)  # still fails loudly for systemd
    ((_, content),) = posted
    assert "crashed" in content and "ValueError" in content and "boom" not in content
    assert read_ticks(state)[-1].crashed is not None
    posted.clear()
    runner.invoke(app, args)
    assert posted == []  # a crash loop posts once a day

    monkeypatch.setattr(cli, "collect", lambda data, **_: Tick(manifest=None))
    monkeypatch.delenv("KITSUNOX_DISCORD_WEBHOOK")  # an unreadable .env turns posts off
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".env").write_bytes(b"KITSUNOX_DISCORD_WEBHOOK=\xff\n")
    result = runner.invoke(app, [*args, "--notify-each-tick"])
    assert result.exit_code == 0, result.output
    assert "notify: off, .env unreadable (UnicodeDecodeError)" in result.output
    assert [url for url, _ in posted] == [None]

    posted.clear()
    with DataDir(tmp_path).lock():
        runner.invoke(app, [*args, "--notify-each-tick"])
    assert posted == []  # a skipped tick is silent


def test_collect_alerts_a_stopped_stage_like_a_crash(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Decision 0047: the tick went on, but the unit fails and the alert goes out."""
    posted: list[str] = []

    def post(url: str | None, message: Message, log: object) -> bool:
        posted.append(str(message))
        return True

    monkeypatch.setattr(cli, "post_update", post)
    monkeypatch.setenv("KITSUNOX_DISCORD_WEBHOOK", "https://discord.com/api/webhooks/1/x")
    stopped = ("StalledError in stages (catch-up r1 from Stage 4)",)
    tick = Tick(manifest=run_manifest(), stopped=stopped)
    monkeypatch.setattr(cli, "collect", lambda data, **_: tick)
    args = ["collect", "--data-dir", str(tmp_path)]
    result = runner.invoke(app, args)
    assert result.exit_code == 1 and "collect: done" in result.output
    (content,) = posted
    assert "stage stopped" in content and "StalledError" in content
    assert read_ticks(tmp_path / "state")[-1].crashed == stopped[0]
    result = runner.invoke(app, args)
    assert result.exit_code == 1 and len(posted) == 1  # a crash's limit: once a day
    assert "notify: alert not posted, one was in the last 24 hours" in result.output
    given_up = Tick(manifest=run_manifest(), stopped=stopped, given_up=("r1",))
    monkeypatch.setattr(cli, "collect", lambda data, **_: given_up)
    result = runner.invoke(app, args)
    assert len(posted) == 2 and "given up" in posted[1]  # said whatever was posted before
    assert "r1 given up" in str(read_ticks(tmp_path / "state")[-1].crashed)


def test_an_alert_with_nowhere_to_go_is_logged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)  # no .env
    monkeypatch.delenv("KITSUNOX_DISCORD_WEBHOOK", raising=False)
    tick = Tick(manifest=None, stopped=("StalledError in stages",), disk_low=True)
    monkeypatch.setattr(cli, "collect", lambda data, **_: tick)
    result = runner.invoke(app, ["collect", "--data-dir", str(tmp_path)])
    warning = "notify: alert NOT POSTED, no webhook (KITSUNOX_DISCORD_WEBHOOK): "
    lines = [line for line in result.output.splitlines() if warning in line]
    assert len(lines) == 2, result.output  # the stopped stage's and the disk's
    assert "stage stopped" in lines[0] and "disk low" in lines[1]


def test_a_tick_that_was_killed_is_reported_by_the_next(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The unit's timeout, an out-of-memory kill or a reboot: the killed tick runs no handler
    (decision 0047)."""
    posted: list[str] = []

    def post(url: str | None, message: Message, log: object) -> bool:
        posted.append(str(message))
        return True

    monkeypatch.setattr(cli, "post_update", post)
    monkeypatch.setenv("KITSUNOX_DISCORD_WEBHOOK", "https://discord.com/api/webhooks/1/x")
    args = ["collect", "--data-dir", str(tmp_path)]
    state = tmp_path / "state"

    def killed(data: DataDir, **_: object) -> Tick:
        raise SystemExit(143)  # what no `except Exception` sees, as a signal

    monkeypatch.setattr(cli, "collect", killed)
    runner.invoke(app, args)
    assert read_ticks(state) == [] and posted == []

    monkeypatch.setattr(cli, "collect", lambda data, **_: Tick(manifest=None))
    result = runner.invoke(app, args)
    assert result.exit_code == 0, result.output  # this tick is fine
    dead, now = read_ticks(state)
    assert dead.started < now.started and dead.minutes == 0
    assert dead.crashed is not None and "killed" in dead.crashed and now.crashed is None
    (content,) = posted
    assert f"{dead.started:%Y-%m-%d %H:%M}" in content and "killed" in content
    runner.invoke(app, args)
    assert len(read_ticks(state)) == 3 and len(posted) == 1  # once


def test_run_does_the_whole_pipeline(
    tmp_path: Path, registry: Router, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_client = httpx.Client
    monkeypatch.setattr(  # every client the stages make talks to the mock registry
        httpx,
        "Client",
        lambda *a, **kw: real_client(transport=httpx.MockTransport(registry.handler)),
    )
    registry.add_json(
        f"{REPLICATE_URL}/_changes?since=0&limit={FEED_PAGE_LIMIT}",
        {"results": [{"seq": 150, "id": "kx-fixture"}]},
    )
    registry.add_json(
        f"{REPLICATE_URL}/_changes?since=150&limit={FEED_PAGE_LIMIT}", {"results": []}
    )
    args = ["run", "--data-dir", str(tmp_path), "--since-seq", "0", "--until-seq", "200"]
    result = runner.invoke(
        app, [*args, "--as-of", f"{AS_OF:%Y-%m-%dT%H:%M:%S}", "--popularity", "none"]
    )
    assert result.exit_code == 0, result.output
    assert "changes:  4" in result.stdout
    assert "stages:   4 triaged" in result.stdout
    (run_dir,) = (tmp_path / "runs").iterdir()
    assert (run_dir / "report" / "report.json").exists()
    assert DataDir(tmp_path).read_checkpoint("npm") is None  # an explicit range moves nothing


def test_view_refuses_every_interface(tmp_path: Path) -> None:
    result = runner.invoke(app, ["view", "--data-dir", str(tmp_path), "--host", "0.0.0.0"])  # noqa: S104 - refused
    assert result.exit_code == 2
    assert "error:" in result.output


def test_view_serves_on_loopback(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[object, ...]] = []

    def fake_serve(data_dir: Path, host: str, port: int, **kwargs: object) -> None:
        calls.append((data_dir, host, port, kwargs["allow_remote"]))

    monkeypatch.setattr("kitsunox.web.serve", fake_serve)
    result = runner.invoke(app, ["view", "--data-dir", str(tmp_path), "--port", "0"])
    assert result.exit_code == 0, result.output
    assert calls == [(tmp_path, "127.0.0.1", 0, False)]


def test_verdict_records_from_the_shell_and_verdicts_lists_them(tmp_path: Path) -> None:
    from conftest import make_report, report_entry, run_manifest
    from kitsunox.core.models import Severity
    from kitsunox.reporting.report import write_report

    run_id = "20261029T210500Z-npm"
    run_dir = DataDir(tmp_path).run_dir(run_id)
    run_dir.mkdir(parents=True)
    (run_dir / "manifest.json").write_text(run_manifest(run_id).model_dump_json())
    write_report(
        run_dir, make_report(run_id, report_entry(1, "evil-pkg", "1.0.3", 14, Severity.HIGH))
    )
    args = ["--data-dir", str(tmp_path)]
    result = runner.invoke(
        app, ["verdict", run_id, "1", "malicious", "--note", "exfil", "--by", "claude", *args]
    )
    assert result.exit_code == 0, result.output
    assert result.stdout.strip() == "evil-pkg@1.0.3: malicious (by claude)"
    listed = runner.invoke(app, ["verdicts", *args])
    assert listed.stdout.splitlines()[0] == "1 malicious, 0 benign, 0 unverified"
    assert "evil-pkg@1.0.3 (claude," in listed.stdout and listed.stdout.rstrip().endswith(": exfil")
    probe = runner.invoke(app, ["verdict", run_id, "1", "malicious", "--probe", *args])
    assert probe.stdout.strip() == "evil-pkg@1.0.3: malicious [probe] (by owner)"
    listed = runner.invoke(app, ["verdicts", *args])
    assert listed.stdout.splitlines()[0] == ("1 malicious (probes: 1), 0 benign, 0 unverified")
    assert "evil-pkg@1.0.3 [probe] (owner," in listed.stdout
    grey = runner.invoke(app, ["verdict", run_id, "1", "unverified", "--reason", "remote", *args])
    assert grey.stdout.strip() == "evil-pkg@1.0.3: unverified (remote payload) (by owner)"
    listed = runner.invoke(app, ["verdicts", "unverified", *args])
    assert listed.stdout.splitlines()[0] == ("0 malicious, 0 benign, 1 unverified (remote 1)")
    assert "evil-pkg@1.0.3 [remote] (owner," in listed.stdout
    probed = runner.invoke(app, ["verdict", run_id, "1", "benign", "--probe", *args])
    assert probed.stdout.strip() == "evil-pkg@1.0.3: benign [probe] (by owner)"
    # --expect guards against ranks that moved when the report was rebuilt
    wrong = runner.invoke(app, ["verdict", run_id, "1", "benign", "--expect", "x@1", *args])
    assert wrong.exit_code == 2
    assert "entry 1 of run 20261029T210500Z-npm is evil-pkg@1.0.3; x@1 isn't in it" in (
        wrong.output
    )
    right = ["verdict", run_id, "1", "benign", "--expect", "evil-pkg@1.0.3", *args]
    assert runner.invoke(app, right).exit_code == 0
    for bad in (
        ["verdict", run_id, "1", "reopened", "--probe", *args],
        ["verdict", run_id, "1", "evil", *args],
        ["verdict", run_id, "9", "benign", *args],
        ["verdict", "20261029T000000Z-npm", "1", "benign", *args],
        ["verdict", run_id, "1", "benign", "--by", "Bad Name", *args],
        ["verdict", run_id, "1", "inconclusive", *args],  # no longer recorded
        ["verdict", run_id, "1", "unwanted", *args],  # retired (decision 0031)
        ["verdict", run_id, "1", "unverified", *args],  # needs --reason
        ["verdict", run_id, "1", "unverified", "--reason", "lost", *args],
        ["verdict", run_id, "1", "malicious", "--reason", "gone", *args],
        ["verdict", run_id, "1", "reopened", "--reason", "gone", *args],
    ):
        assert runner.invoke(app, bad).exit_code == 2, bad


def test_verdicts_lists_a_legacy_unwanted_record_as_benign(tmp_path: Path) -> None:
    from conftest import make_report, report_entry
    from kitsunox.core.models import Severity
    from kitsunox.reporting.verdicts import append_verdict, verdict_record

    report = make_report(
        "20261029T210500Z-npm", report_entry(1, "pua", "1.0.0", 7, Severity.MEDIUM)
    )
    at = datetime(2026, 11, 1, tzinfo=UTC)
    legacy = verdict_record(report, report.entries[0], "benign", by="claude", at=at)
    append_verdict(tmp_path, legacy.model_copy(update={"verdict": "unwanted"}))
    args = ["--data-dir", str(tmp_path)]
    listed = runner.invoke(app, ["verdicts", *args])
    assert listed.stdout.splitlines()[0] == "0 malicious, 1 benign, 0 unverified"
    assert "benign       pua@1.0.0 [legacy unwanted] (claude," in listed.stdout
    assert "pua@1.0.0" in runner.invoke(app, ["verdicts", "benign", *args]).stdout


def test_takedowns_scans_new_runs_and_lists_what_it_keeps(tmp_path: Path) -> None:
    from conftest import run_manifest
    from kitsunox.core.models import Change, PackageVersionRef, PublishInfo, VersionSnapshot
    from kitsunox.stages.ingest import write_jsonl

    run_id = "20261029T210500Z-npm"
    run_dir = DataDir(tmp_path).run_dir(run_id)
    run_dir.mkdir(parents=True)
    (run_dir / "manifest.json").write_text(run_manifest(run_id).model_dump_json())
    holder = VersionSnapshot(
        ref=PackageVersionRef(ecosystem="npm", name="evil\x1b[2J", version="0.0.1-security"),
        publish=PublishInfo(published_at=AS_OF, publisher="npm"),
        manifest={},
    )
    write_jsonl(run_dir / "changes.jsonl", [Change(new=holder)])
    args = ["takedowns", "--data-dir", str(tmp_path)]
    first = runner.invoke(app, args)
    assert first.exit_code == 0, first.output
    assert "'evil\\x1b[2J' 0.0.1-security" in first.stdout  # package text is repr'd, inert
    assert first.stdout.splitlines()[-1] == "1 new in 1 runs scanned; 1 takedowns kept"
    again = runner.invoke(app, args)
    assert again.stdout.splitlines()[-1] == "0 new in 0 runs scanned; 1 takedowns kept"


def test_collect_posts_a_low_disk_alert_at_once_and_then_every_six_hours(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    posted: list[str] = []

    def post(url: str | None, message: Message, log: object) -> bool:
        posted.append(str(message))
        return True

    monkeypatch.setattr(cli, "post_update", post)
    monkeypatch.setenv("KITSUNOX_DISCORD_WEBHOOK", "https://discord.com/api/webhooks/1/x")
    low = Tick(manifest=None, disk_free=21 * GIB, disk_lowest=9 * GIB, disk_low=True)
    monkeypatch.setattr(cli, "collect", lambda data, **_: low)
    args = ["collect", "--data-dir", str(tmp_path)]
    assert runner.invoke(app, args).exit_code == 0
    (alert,) = posted
    assert "disk low" in alert and "9.0 GB free" in alert
    assert runner.invoke(app, args).exit_code == 0
    assert len(posted) == 1  # within six hours: not again
    (record, _) = read_ticks(tmp_path / "state")
    assert record.disk_low and record.disk_lowest_gb == 9.0


def test_a_killed_tick_is_recorded_by_one_that_finds_its_disk_missing(tmp_path: Path) -> None:
    """A reboot kills a tick and the NVMe doesn't come back: the disk's record is newer, and
    would hide the killed tick from every later one."""
    started = datetime.now(UTC) - timedelta(hours=2)
    data = tmp_path / "data"
    mark_started(data / "state", started, 60)
    args = ["collect", "--data-dir", str(data), "--no-notify"]
    result = runner.invoke(app, [*args, "--require-mount", str(tmp_path / "nvme")])
    assert result.exit_code == 1
    dead, disk = read_ticks(data / "state")
    assert dead.started == started and "killed" in str(dead.crashed)
    assert "not mounted" in str(disk.crashed)
