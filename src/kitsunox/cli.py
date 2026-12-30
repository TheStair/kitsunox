"""Command-line entry point. Pipeline commands are added as each stage lands."""

import json
import os
import plistlib
import shutil
import sys
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, replace
from datetime import UTC, date, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Final, Literal

import typer

from kitsunox import __version__
from kitsunox.collect import (
    DEFAULT_KEEP_DAYS,
    collect,
    hold_now,
    is_npm_tarball,
    rescore_run,
    run_stages,
    waiting_runs,
    where,
)
from kitsunox.core.retention import (
    DEFAULT_RETENTION,
    ManifestUnreadableError,
    RetentionPolicy,
    prune,
    prune_caches,
)
from kitsunox.core.run import (
    RESCORE_INFO,
    DataDir,
    DataDirBusyError,
    IngestRequest,
    PopularityMode,
    RunManifest,
    WatchlistMissingError,
    changes_digest,
    record_ingest,
    record_watchlist,
    replay_ingest,
)
from kitsunox.core.scoring import LOW_ONLY_MODE, LOW_ONLY_MODES, LowOnlyMode
from kitsunox.core.watchlist import MONTHLY_CUTOFF
from kitsunox.deploy import (
    DATA_DIR,
    EXECUTABLE,
    HOME,
    MAX_STAGE3_PROCESSES,
    MOUNTS,
    READ_WRITE,
    SYSTEM_UNIT_DIR,
    USER,
    SystemService,
    UnitValueError,
    system_units,
    write_units,
)
from kitsunox.ecosystems.npm.packument import ECOSYSTEM as NPM
from kitsunox.ecosystems.npm.packument import is_security_holder
from kitsunox.ecosystems.npm.registry import ECOSYSTEMS_REGISTRY, NpmEcosystem, packument_url
from kitsunox.evaluation.confirmations import scan_takedowns
from kitsunox.evaluation.confirmed import PayloadQuote, append_quote, check_quote
from kitsunox.evaluation.harness import (
    PREDICTOR_NAMES,
    dataset_store,
    make_dataset,
    make_predictor,
    make_split,
    run_eval,
    run_links,
    run_redecide,
    select,
    sync_datadog,
    sync_labels,
)
from kitsunox.evaluation.labels import label_store
from kitsunox.evaluation.ledger import LIVE_DIR, backfill
from kitsunox.evaluation.links_eval import render_links
from kitsunox.evaluation.live import (
    DEFAULT_D,
    DEFAULT_WINDOWS,
    HEADLINE,
    LiveReport,
    LiveSources,
    fraction,
    live_paths,
    parse_window,
    read_log,
    run_live_eval,
)
from kitsunox.evaluation.metrics import render_markdown
from kitsunox.evaluation.redecide import Cut, Cuts, render_redecision
from kitsunox.evaluation.replay import parse_ref, record_replay, replay_version
from kitsunox.evaluation.replay_copy import (
    MIN_FREE,
    CopySpaceError,
    copied_runs,
    copy_rates,
    copy_runs,
    finished_runs,
    read_copy_log,
)
from kitsunox.evaluation.replay_run import (
    TIERS,
    WORKSPACE,
    recorded_failures,
    replay_runs,
    replayed,
    select_runs,
)
from kitsunox.evaluation.replay_summary import LIVE, SideSource, summarize
from kitsunox.evaluation.replay_summary import render as render_summary
from kitsunox.evaluation.sample import find_row, ledger_verdict, read_samples, write_samples
from kitsunox.evaluation.split import HALVES, Half, cell_counts, read_keys, record_look
from kitsunox.githost.github import TOKEN_ENV, is_archive_url
from kitsunox.notify import (
    DEFAULT_INTERVAL_MINUTES,
    WEBHOOK_ENV,
    Message,
    TickRecord,
    append_tick,
    crash_due,
    crash_record,
    disk_alert_due,
    killed_tick,
    load_state,
    mark_started,
    post_update,
    read_ticks,
    render_crash,
    render_daily,
    render_disk,
    render_killed,
    render_stopped,
    render_tick,
    render_unmounted,
    save_state,
    summary_due,
    tick_record,
)
from kitsunox.reporting.daily import render_day
from kitsunox.reporting.publish import publish_report
from kitsunox.reporting.queue import QUEUE_DIR, Queue, build_queue, write_queue
from kitsunox.reporting.report import REPORT_DIR, Report
from kitsunox.reporting.reports_repo import ReportsRepoError, publish_daily, reports_repo_setting
from kitsunox.reporting.verdicts import (
    MAX_NOTE_CHARS,
    OWNER,
    REASONS,
    RETIRED,
    REVIEWER,
    VERDICTS,
    Reason,
    Verdict,
    append_verdict,
    counted,
    current,
    probes,
    read_verdicts,
    reasons,
    tally,
    verdict_label,
    verdict_record,
)
from kitsunox.rollback import OLD_CATCH_UP, ROLLBACK_TO, never_finished, prepare_rollback
from kitsunox.stages.code import run_code_stage
from kitsunox.stages.intel import TRIAGE_INFO, run_triage_stage
from kitsunox.stages.review import run_correlate_stage
from kitsunox.stages.static import record_static
from kitsunox.util.disk import GIB, DiskSpaceError
from kitsunox.util.env import env_value
from kitsunox.util.files import atomic_write, group_writable_umask
from kitsunox.util.http import FetchError, OfflineNetwork

app = typer.Typer(help="Flag likely software supply chain attacks in recent npm releases.")
ingest_app = typer.Typer(help="Stage 0: collect recent releases into Change records.")
app.add_typer(ingest_app, name="ingest")
watchlist_app = typer.Typer(help="Popularity watchlists (packages always analyzed in depth).")
app.add_typer(watchlist_app, name="watchlist")
labels_app = typer.Typer(help="Ground-truth malware labels (OSV MAL- records).")
app.add_typer(labels_app, name="labels")
eval_app = typer.Typer(help="Evaluation: build datasets from runs and score predictors.")
app.add_typer(eval_app, name="eval")
samples_app = typer.Typer(help="Known-malicious samples from third-party datasets.")
app.add_typer(samples_app, name="samples")
live_app = typer.Typer(
    help="Live evaluation (Phase 9): decision ledgers, confusion matrices, review sample."
)
app.add_typer(live_app, name="live")
data_app = typer.Typer(help="Data directory maintenance.")
app.add_typer(data_app, name="data")
funnel_app = typer.Typer(help="The funnel's gates (decision 0030): offline replays of a miss.")
app.add_typer(funnel_app, name="funnel")
replay_app = typer.Typer(
    help="Offline replays of copied live runs (step 4 W2, decision 0032): copy, run, summary."
)
app.add_typer(replay_app, name="replay")
schedule_app = typer.Typer(
    help="Run `kitsunox collect` on a schedule (macOS launchd or Linux systemd)."
)
app.add_typer(schedule_app, name="schedule")

LAUNCHD_LABEL = "local.kitsunox.collect"
SYSTEMD_UNIT = "kitsunox-collect"
SYSTEMD_USER_DIR = Path.home() / ".config" / "systemd" / "user"

DataDirOption = Annotated[
    Path,
    typer.Option(
        "--data-dir",
        envvar="KITSUNOX_DATA_DIR",
        help="Where caches and runs are stored (gitignored).",
    ),
]
DEFAULT_DATA_DIR = Path(os.environ.get("KITSUNOX_DATA_DIR", "data"))
# Retention by data class (decision 0023), on `collect`, `data prune` and `schedule`. Unset:
# the `RetentionPolicy` default (`schedule` then leaves the option off the command line).
_R = DEFAULT_RETENTION
KeepDaysOption = Annotated[
    int | None,
    typer.Option(
        min=1,
        help="Keep what no other --keep option names (API responses, refs, dependency "
        f"metadata) this many days; also the review queue's horizon (default {_R.other_days}).",
    ),
]
KeepRepoDaysOption = Annotated[
    int | None,
    typer.Option(
        min=1, help=f"Keep Stage 4's repository archives this long (default {_R.archive_days})."
    ),
]
KeepPackumentDaysOption = Annotated[
    int | None,
    typer.Option(
        min=1,
        help="Keep Stage 0's packuments this long; older runs are pruned and can't be "
        f"replayed (default {_R.packument_days}).",
    ),
]
KeepTarballDaysOption = Annotated[
    int | None,
    typer.Option(
        min=1,
        help=f"Keep tarballs over {_R.small_tarball_bytes >> 20} MiB (stored) this long "
        f"(default {_R.tarball_days}).",
    ),
]
KeepSmallTarballDaysOption = Annotated[
    int | None,
    typer.Option(
        min=1,
        help=f"Keep tarballs of at most {_R.small_tarball_bytes >> 20} MiB (stored) this long "
        f"(default {_R.small_tarball_days}).",
    ),
]
# Option name -> `RetentionPolicy` field, in command-line order.
RETENTION_OPTIONS: Final = (
    ("--keep-days", "other_days"),
    ("--keep-repo-days", "archive_days"),
    ("--keep-packument-days", "packument_days"),
    ("--keep-tarball-days", "tarball_days"),
    ("--keep-small-tarball-days", "small_tarball_days"),
)


def _retention(*days: int | None) -> tuple[RetentionPolicy, list[str]]:
    """The policy for the `--keep-*` values given in `RETENTION_OPTIONS` order (None: the
    default), and the options as they were given, for a scheduled command line."""
    given = [(o, f, d) for (o, f), d in zip(RETENTION_OPTIONS, days, strict=True) if d is not None]
    policy = RetentionPolicy.model_validate({field: d for _, field, d in given})
    return policy, [arg for option, _, d in given for arg in (option, str(d))]


LiveDirOption = Annotated[
    Path | None,
    typer.Option(
        "--live-dir",
        help=f"Where live evaluation is written (default: DATA_DIR/{LIVE_DIR}). Outside the "
        "data directory, nothing is written to it and no lock is taken.",
    ),
]
VERDICT_HELP: Final = "malicious, benign, unverified or reopened."
ReasonOption = Annotated[
    str | None,
    typer.Option(
        "--reason",
        help="Why an unverified verdict couldn't be confirmed (required for it, refused "
        "otherwise): gone, remote, obfuscated or binary.",
    ),
]


def _print_version(value: bool) -> None:
    if value:
        typer.echo(__version__)
        raise typer.Exit()


@app.callback(invoke_without_command=True)
def main(
    version: Annotated[
        bool,
        typer.Option(
            "--version", callback=_print_version, is_eager=True, help="Show version and exit."
        ),
    ] = False,
) -> None:
    """Kitsunox supply chain attack triage pipeline."""


AsOfOption = Annotated[
    datetime | None,
    typer.Option(help="End of the window, in UTC (YYYY-MM-DDTHH:MM:SS). Default: now."),
]
WindowHoursOption = Annotated[float, typer.Option(min=0.01)]
SinceSeqOption = Annotated[
    int | None, typer.Option(help="Feed position to start after. Default: checkpoint.")
]
UntilSeqOption = Annotated[
    int | None, typer.Option(help="Last feed position to read. Default: feed head.")
]
LookbackSeqOption = Annotated[
    int, typer.Option(help="Feed positions to scan when there's no checkpoint.")
]
WorkersOption = Annotated[int, typer.Option(min=1, max=64)]
PopularityOption = Annotated[
    PopularityMode,
    typer.Option(help="watchlist: prebuilt list (fast). api: per-package lookups (slow)."),
]


class FunnelChoice(StrEnum):
    """`--funnel` (decision 0030): `shadow` computes and records every gate and drops
    nothing; `enforce` drops what the gates drop, except what an audit draw carries on."""

    SHADOW = "shadow"
    ENFORCE = "enforce"


Stage3ProcessesOption = Annotated[
    int,
    typer.Option(
        min=1,
        max=MAX_STAGE3_PROCESSES,
        help="Worker processes for Stage 3's batches (decision 0041) and Stage 2's file rules "
        "(decision 0055): 1 runs them in threads of the stage's own process; 2 uses both of "
        "the VM's cores.",
    ),
]
FunnelOption = Annotated[
    FunnelChoice,
    typer.Option(
        "--funnel",
        help="The funnel's mode (decision 0030): shadow records every gate and drops nothing; "
        "enforce drops what the gates drop, except an audit sample.",
    ),
]
WatchlistOption = Annotated[
    str | None, typer.Option(help="Watchlist id. Default: newest built before --as-of.")
]
ChainOption = Annotated[
    bool, typer.Option(help="Continue from the previous run: window starts where it ended.")
]


@ingest_app.command("record")
def ingest_record(
    data_dir: DataDirOption = DEFAULT_DATA_DIR,
    as_of: AsOfOption = None,
    window_hours: WindowHoursOption = 24.0,
    since_seq: SinceSeqOption = None,
    until_seq: UntilSeqOption = None,
    lookback_seq: LookbackSeqOption = 400_000,
    workers: WorkersOption = 8,
    popularity: PopularityOption = PopularityMode.WATCHLIST,
    watchlist: WatchlistOption = None,
    chain: ChainOption = False,
) -> None:
    """Fetch recent npm changes and write a replayable run."""
    request = _ingest_request(
        as_of, window_hours, since_seq, until_seq, lookback_seq, workers, popularity, watchlist
    )
    data = DataDir(data_dir)
    try:
        with data.lock():
            manifest = _record(data, replace(request, chain=chain))
    except DataDirBusyError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=2) from exc
    _print_summary(manifest, data_dir)


@app.command("run")
def run_cmd(
    data_dir: DataDirOption = DEFAULT_DATA_DIR,
    as_of: AsOfOption = None,
    window_hours: WindowHoursOption = 24.0,
    since_seq: SinceSeqOption = None,
    until_seq: UntilSeqOption = None,
    lookback_seq: LookbackSeqOption = 400_000,
    workers: WorkersOption = 8,
    popularity: PopularityOption = PopularityMode.WATCHLIST,
    watchlist: WatchlistOption = None,
    funnel: FunnelOption = FunnelChoice.SHADOW,
) -> None:
    """The whole pipeline once: record a run (as `ingest record`), then Stages 1-4 and its
    report. Like `ingest record` without --since-seq/--until-seq, it moves the change-feed
    checkpoint that `collect` continues from: use its own --data-dir for demos while the
    scheduled collection runs."""
    request = _ingest_request(
        as_of, window_hours, since_seq, until_seq, lookback_seq, workers, popularity, watchlist
    )
    data = DataDir(data_dir)
    try:
        with data.lock():
            manifest = _record(data, request)
            _print_summary(manifest, data_dir)
            summary, _ = run_stages(data, manifest.run_id, lambda: None, funnel=funnel.value)
    except DataDirBusyError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=2) from exc
    typer.echo(f"stages:   {summary}")
    typer.echo(f"saved to {data.run_dir(manifest.run_id)}/report/index.md")


def _ingest_request(
    as_of: datetime | None,
    window_hours: float,
    since_seq: int | None,
    until_seq: int | None,
    lookback_seq: int,
    workers: int,
    popularity: PopularityMode,
    watchlist: str | None,
) -> IngestRequest:
    moment = as_of or datetime.now(UTC)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    return IngestRequest(
        as_of=moment,
        window_hours=window_hours,
        since=since_seq,
        until=until_seq,
        lookback=lookback_seq,
        workers=workers,
        popularity=popularity,
        watchlist_id=watchlist,
    )


def _record(data: DataDir, request: IngestRequest) -> RunManifest:
    """Stage 0; the caller holds the lock."""
    try:
        return record_ingest(data, NpmEcosystem, request)
    except WatchlistMissingError as exc:
        typer.echo(f"{exc}. Run `kitsunox watchlist build` first, or pass --popularity none.")
        raise typer.Exit(code=2) from exc


@ingest_app.command("replay")
def ingest_replay(run_id: str, data_dir: DataDirOption = DEFAULT_DATA_DIR) -> None:
    """Re-run Stage 0 offline from a run's snapshot and check the output is identical."""
    data = DataDir(data_dir)
    manifest = RunManifest.load_json((data.run_dir(run_id) / "manifest.json").read_bytes())
    digest = changes_digest(replay_ingest(data, NpmEcosystem, run_id))
    if digest != manifest.changes_sha256:
        typer.echo(f"MISMATCH: recorded {manifest.changes_sha256}, replayed {digest}", err=True)
        raise typer.Exit(code=1)
    typer.echo(f"identical: {digest}")


@watchlist_app.command("build")
def watchlist_build(
    data_dir: DataDirOption = DEFAULT_DATA_DIR,
    min_monthly_downloads: Annotated[
        int, typer.Option(help="Cutoff (last-month downloads). Default is about 10k/week.")
    ] = MONTHLY_CUTOFF,
) -> None:
    """Build the npm watchlist from packages.ecosyste.ms (about 1 GB transferred, ~10 min)."""
    watchlist, path, sha = record_watchlist(
        DataDir(data_dir),
        ecosystem=NPM,
        registry=ECOSYSTEMS_REGISTRY,
        built_at=datetime.now(UTC),
        min_monthly_downloads=min_monthly_downloads,
    )
    typer.echo(f"watchlist {watchlist.id}: {len(watchlist.entries)} packages")
    typer.echo(f"saved to {path} (sha256 {sha})")


@labels_app.command("sync")
def labels_sync(data_dir: DataDirOption = DEFAULT_DATA_DIR) -> None:
    """Download OSV malware records for npm (~220 MB) and save a label set."""
    labels, path, sha = sync_labels(DataDir(data_dir), ecosystem=NPM, fetched_at=datetime.now(UTC))
    typer.echo(
        f"label set {labels.id}: {labels.record_count} malware records "
        f"for {len(labels.labels)} packages"
    )
    typer.echo(f"saved to {path} (sha256 {sha})")


@app.command("triage")
def triage_cmd(
    run_id: str,
    data_dir: DataDirOption = DEFAULT_DATA_DIR,
    workers: Annotated[int, typer.Option(help="Parallel dependency lookups.")] = 8,
) -> None:
    """Stage 1: run the metadata rules and the intel rules (known malware, provenance,
    dependency lookups in the registry) on a recorded run; write triage.jsonl, the package
    batches for Stage 2 (batches.jsonl), triage.json and the lookups' record
    (triage-snapshot.json) into the run directory."""
    data = DataDir(data_dir)
    with data.lock():
        candidates, batches = run_triage_stage(data, run_id, workers=workers)
    reasons: dict[str, int] = {}
    for candidate in candidates:
        decision = candidate.history[-1]
        if decision.forwarded:
            key = next(
                (k for k in ("rules", "unpacked size grew") if decision.reason.startswith(k)),
                decision.reason,
            )
            reasons[key] = reasons.get(key, 0) + 1
    forwarded = sum(reasons.values())
    typer.echo(
        f"{len(candidates)} changes, {forwarded} forwarded ({dict(sorted(reasons.items()))})"
    )
    versions = sum(len(b.versions) for b in batches)
    typer.echo(f"{len(batches)} package batches for Stage 2 ({versions} versions)")
    typer.echo(f"saved to {data.run_dir(run_id)}/triage.jsonl and batches.jsonl")


@app.command("static")
def static_cmd(
    run_id: str,
    data_dir: DataDirOption = DEFAULT_DATA_DIR,
    workers: Annotated[int, typer.Option(help="Parallel package batches.")] = 8,
) -> None:
    """Stage 2: fetch the tarballs of a triaged run's batches and run the file rules; write
    static.jsonl and the fetch record (static-snapshot.json) into the run directory."""
    data = DataDir(data_dir)
    run_dir = data.run_dir(run_id)
    if not (run_dir / "batches.jsonl").exists():
        typer.echo(f"no batches.jsonl in {run_dir}: run `kitsunox triage {run_id}` first", err=True)
        raise typer.Exit(code=2)
    with data.lock():
        batches = record_static(data, run_id, NpmEcosystem, workers=workers)
    decisions = [c.history[-1] for b in batches for c in b.versions]
    flagged = sum(d.is_flagged() for d in decisions)
    unavailable = sum(d.reason.startswith("files unavailable") for d in decisions)
    typer.echo(
        f"{len(batches)} batches, {len(decisions)} versions: {flagged} flagged, "
        f"{unavailable} without files"
    )
    typer.echo(f"saved to {run_dir}/static.jsonl")


@app.command("ast")
def ast_cmd(
    run_id: str,
    data_dir: DataDirOption = DEFAULT_DATA_DIR,
    workers: Annotated[int, typer.Option(help="Parallel package batches.")] = 8,
) -> None:
    """Stage 3: parse the JS/TS of a run Stage 2 has processed and compare capabilities with
    the previous version; write ast.jsonl into the run directory."""
    data = DataDir(data_dir)
    run_dir = data.run_dir(run_id)
    if not (run_dir / "static.jsonl").exists():
        typer.echo(f"no static.jsonl in {run_dir}: run `kitsunox static {run_id}` first", err=True)
        raise typer.Exit(code=2)
    with data.lock():
        batches = run_code_stage(data, run_id, workers=workers)
    decisions = [c.history[-1] for b in batches for c in b.versions]
    flagged = sum(d.is_flagged() for d in decisions)
    typer.echo(f"{len(batches)} batches, {len(decisions)} versions: {flagged} flagged")
    typer.echo(f"saved to {run_dir}/ast.jsonl")


@app.command("correlate")
def correlate_cmd(
    run_id: str,
    data_dir: DataDirOption = DEFAULT_DATA_DIR,
    workers: Annotated[int, typer.Option(help="Parallel package batches.")] = 8,
) -> None:
    """Stage 4: correlate a run Stage 3 has processed (known-malware lookups, comparison with
    the source repository, score); write correlate.jsonl into the run directory."""
    data = DataDir(data_dir)
    run_dir = data.run_dir(run_id)
    if not (run_dir / "ast.jsonl").exists():
        typer.echo(f"no ast.jsonl in {run_dir}: run `kitsunox ast {run_id}` first", err=True)
        raise typer.Exit(code=2)
    if not (run_dir / TRIAGE_INFO).exists():
        typer.echo(
            f"no {TRIAGE_INFO} in {run_dir}: Stage 1 ran without its intel rules (before "
            f"decision 0029); run `kitsunox triage {run_id}` and the stages after it first",
            err=True,
        )
        raise typer.Exit(code=2)
    with data.lock():
        versions = run_correlate_stage(
            data, run_id, workers=workers, github_token=env_value(TOKEN_ENV)
        )
    reported = [c for c in versions if c.history[-1].forwarded]
    typer.echo(f"{len(versions)} versions: {len(reported)} to report")
    for c in sorted(reported, key=lambda c: -c.score)[:20]:
        typer.echo(f"  {c.score:5.1f}  {c.change.new.ref}  {c.history[-1].reason}")
    typer.echo(f"saved to {run_dir}/correlate.jsonl")


@app.command("report")
def report_cmd(
    run_id: Annotated[str, typer.Argument(metavar="RUN_ID|daily")],
    day: Annotated[
        str | None, typer.Argument(metavar="[DAY]", help="With `daily`: a UTC day, YYYY-MM-DD.")
    ] = None,
    data_dir: DataDirOption = DEFAULT_DATA_DIR,
) -> None:
    """Write a run's report from Stage 4's output: report/report.json (canonical), plus
    report/index.md and one Markdown page per reported version.

    `kitsunox report daily DAY` instead prints the daily summary of one UTC day (today: so
    far) to stdout, as `collect` writes it to the reports repository (decision 0026). It only
    reads."""
    data = DataDir(data_dir)
    if run_id == "daily":
        _daily_summary(data, day)
        return
    if day is not None:
        typer.echo("DAY goes with `kitsunox report daily DAY` only", err=True)
        raise typer.Exit(code=2)
    run_dir = data.run_dir(run_id)
    if not (run_dir / "correlate.jsonl").exists():
        typer.echo(
            f"no correlate.jsonl in {run_dir}: run `kitsunox correlate {run_id}` first", err=True
        )
        raise typer.Exit(code=2)
    with data.lock():
        report = publish_report(run_dir)
    typer.echo(f"{report.versions} versions, {report.reported} to review")
    typer.echo(f"saved to {run_dir}/report/index.md")


def _utc_now() -> datetime:
    """The wall clock, in one place a test can replace (`report daily` decides by it whether a
    day is over)."""
    return datetime.now(UTC)


def _daily_summary(data: DataDir, day: str | None) -> None:
    try:
        wanted = date.fromisoformat(day or "")
    except ValueError:
        typer.echo("give the day as YYYY-MM-DD: kitsunox report daily 2026-12-17", err=True)
        raise typer.Exit(code=2) from None
    now = _utc_now()
    if wanted > now.date():
        typer.echo(f"{wanted} has not started yet (UTC)", err=True)
        raise typer.Exit(code=2)
    as_of = now if wanted == now.date() else None
    # A tick under way records itself only when it ends: the time since the last recorded
    # one isn't a missed tick while it runs. Seen without taking the lock (`in_use`).
    running = as_of is not None and bool(data.in_use())
    typer.echo(render_day(data.root, wanted, as_of=as_of, running=running), nl=False)


@app.command("queue")
def queue_cmd(
    data_dir: DataDirOption = DEFAULT_DATA_DIR,
    days: Annotated[int, typer.Option(min=1)] = DEFAULT_KEEP_DAYS,
) -> None:
    """Write the review queue: every run's report over the last DAYS before the newest one,
    one entry per review item (queue/queue.json and queue/index.md; decision 0036). `collect`
    does this after each tick."""
    data = DataDir(data_dir)
    with data.lock():
        queue = build_queue(data, NPM, days=days)
        if queue is None:
            typer.echo("no run has a report yet: run `kitsunox report <run_id>` first", err=True)
            raise typer.Exit(code=2)
        directory = write_queue(data, queue)
    typer.echo(
        f"{queue.items} review items ({queue.packages} packages, {queue.versions} versions) "
        "to review from "
        f"{len(queue.runs)} runs; by highest severity: {queue.by_severity}"
    )
    if queue.skipped:
        typer.echo(f"unreadable reports left out: {', '.join(queue.skipped)}", err=True)
    typer.echo(f"saved to {directory}/index.md")


@app.command("takedowns")
def takedowns_cmd(data_dir: DataDirOption = DEFAULT_DATA_DIR) -> None:
    """Scan runs not scanned yet for registry takedowns (npm's `0.0.1-security` holding
    package) and list every one kept (data/takedowns/). `collect` scans after each tick; the
    queue flags versions removed after the fact. Never part of a score."""
    data = DataDir(data_dir)
    with data.lock():
        log, runs, added = scan_takedowns(data, NPM, is_security_holder)
    for takedown in log.takedowns:
        typer.echo(
            f"{takedown.published_at:%Y-%m-%d %H:%M} {takedown.name!r} {takedown.version} "
            f"(run {takedown.run_id})"
        )
    typer.echo(f"{added} new in {runs} runs scanned; {len(log.takedowns)} takedowns kept")


@app.command("prepare-rollback")
def prepare_rollback_cmd(
    data_dir: DataDirOption = DEFAULT_DATA_DIR,
    apply: Annotated[
        bool, typer.Option("--apply", help="Change the files; without it, only list them.")
    ] = False,
) -> None:
    """Make what this build wrote readable by the one deployed before it (decision 0052): run it
    with the timer stopped, just before going back. The steps are in tools/deploy/README.md."""
    data = DataDir(data_dir)
    try:
        with data.lock(), group_writable_umask():
            lost = never_finished(data, datetime.now(UTC))
            found = prepare_rollback(data, apply=apply)
    except DataDirBusyError as exc:
        typer.echo(f"refused: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    for line in found:
        typer.echo(line)
    end = "changed" if apply else "to change; nothing was changed (--apply does it)"
    typer.echo(f"for {ROLLBACK_TO}: {len(found)} {end}")
    if lost:
        typer.echo(
            f"{len(lost)} waiting runs are older than {OLD_CATCH_UP // timedelta(hours=1)} hours, "
            f"and {ROLLBACK_TO} will never finish them: {', '.join(lost)}"
        )


@app.command("rescore")
def rescore_cmd(
    run_ids: Annotated[list[str] | None, typer.Argument(help="Runs to re-score.")] = None,
    data_dir: DataDirOption = DEFAULT_DATA_DIR,
    queued: Annotated[
        bool, typer.Option("--queued", help="Every run in the review queue's window.")
    ] = False,
    days: Annotated[int, typer.Option(min=1)] = DEFAULT_KEEP_DAYS,
    skip_rescored: Annotated[
        bool, typer.Option("--skip-rescored", help="Leave runs that were re-scored already.")
    ] = False,
    offline: Annotated[
        bool,
        typer.Option(
            "--offline",
            help="No network at all: what the recorded inputs can't answer is not evaluated "
            "(counted in the summary and rescore.json). For replays of copied runs (W2).",
        ),
    ] = False,
) -> None:
    """Run Stages 1-4 and the report again on finished runs with the current rules, from each
    run's recorded inputs (only requests the current rules newly need go to the network, or
    none with --offline), then rebuild the queue. The tick's outputs are kept once under
    `before-rescore/`. Takes the lock one run at a time, so a scheduled tick can run in
    between."""
    data = DataDir(data_dir)
    runs = list(run_ids or [])
    if queued:
        queue = build_queue(data, NPM, days=days)
        runs += [r for r in (queue.runs if queue else ()) if r not in runs]
    if skip_rescored:
        runs = [r for r in runs if not (data.run_dir(r) / RESCORE_INFO).exists()]
    if not runs:
        typer.echo("no runs to re-score", err=True)
        raise typer.Exit(code=2)
    # The reviewer runs this in the data directory the service shares (decision 0027): what it
    # writes stays group-writable even under umask 0022 (`rescore_run` also sets the modes of
    # the directory it creates, which retention deletes from).
    try:
        for run_id in runs:
            with data.lock(), group_writable_umask():
                network = (
                    OfflineNetwork(failed_before=recorded_failures(data.run_dir(run_id)))
                    if offline
                    else None
                )
                summary = rescore_run(
                    data,
                    run_id,
                    network.client if network else lambda: None,
                    datetime.now(UTC),
                    offline=network,
                )
                queue = build_queue(data, NPM, days=days)
                if queue is not None:
                    write_queue(data, queue)
            typer.echo(f"{run_id}: {summary}")
    except DataDirBusyError as exc:
        typer.echo(f"stopped before {run_id}: {exc}", err=True)
        raise typer.Exit(code=3) from exc


@app.command("view")
def view_cmd(
    data_dir: DataDirOption = DEFAULT_DATA_DIR,
    host: Annotated[
        str, typer.Option(help="Address to listen on: loopback unless --allow-remote.")
    ] = "127.0.0.1",
    port: Annotated[int, typer.Option(min=0, max=65535)] = 8000,
    allow_remote: Annotated[
        bool,
        typer.Option(
            "--allow-remote",
            help="Allow one specific non-loopback address. There is no login and no TLS, so "
            "verdicts can't be recorded there.",
        ),
    ] = False,
    read_only: Annotated[
        bool, typer.Option("--read-only", help="Show no verdict forms and record nothing.")
    ] = False,
) -> None:
    """Browse the dashboard, live evaluation results, the review queue and run reports in a local
    web page, and record reviewers' verdicts (malicious, benign, unverified). Safe to run
    beside `collect`: it takes no lock and writes only the verdict log. Ctrl-C stops it."""
    from kitsunox.web import RemoteBindRefusedError, serve  # http.server only when needed

    try:
        serve(
            data_dir,
            host,
            port,
            allow_remote=allow_remote,
            read_only=read_only,
            announce=lambda url: typer.echo(f"serving {data_dir} at {url} (Ctrl-C to stop)"),
        )
    except (RemoteBindRefusedError, OSError) as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(code=2) from exc


@app.command("verdict")
def verdict_cmd(
    run_id: str,
    rank: Annotated[int, typer.Argument(min=1)],
    verdict: Annotated[str, typer.Argument(help=VERDICT_HELP)],
    note: Annotated[str, typer.Option(help="Why (shown with the verdict).")] = "",
    by: Annotated[str, typer.Option(help="Who records it (a-z, 0-9, _ and -).")] = OWNER,
    probe: Annotated[
        bool, typer.Option("--probe", help="Tag it a security researcher's probe.")
    ] = False,
    reason: ReasonOption = None,
    expect: Annotated[
        str | None,
        typer.Option(
            help="NAME@VERSION the entry must be; refuses otherwise (a run's report is "
            "rebuilt, and its ranks can move, when a rescore arrives)."
        ),
    ] = None,
    data_dir: DataDirOption = DEFAULT_DATA_DIR,
) -> None:
    """Record a verdict on entry RANK of run RUN_ID's report, as the viewer does: the version
    leaves the review queue and is listed under its verdict."""
    parsed, why = _parse_verdict(verdict, reason)
    data = DataDir(data_dir)
    try:
        report = Report.load_json((data.run_dir(run_id) / REPORT_DIR / "report.json").read_bytes())
    except (OSError, ValueError) as exc:
        typer.echo(f"no readable report for run {run_id} ({type(exc).__name__})", err=True)
        raise typer.Exit(code=2) from exc
    entry = next((e for e in report.entries if e.rank == rank), None)
    if entry is None:
        typer.echo(f"run {run_id} has no entry {rank}", err=True)
        raise typer.Exit(code=2)
    if expect is not None and f"{entry.name}@{entry.version}" != expect:
        now = next((e.rank for e in report.entries if f"{e.name}@{e.version}" == expect), None)
        where = f"; {expect} is entry {now}" if now is not None else f"; {expect} isn't in it"
        typer.echo(f"entry {rank} of run {run_id} is {entry.name}@{entry.version}{where}", err=True)
        raise typer.Exit(code=2)
    try:
        record = verdict_record(
            report,
            entry,
            parsed,
            by=by,
            note=note,
            tags=("probe",) if probe else (),
            reason=why,
            at=datetime.now(UTC),
        )
    except ValueError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=2) from exc
    append_verdict(data.root, record)
    tags = "".join(f" [{t}]" for t in record.tags)
    typer.echo(f"{entry.name}@{entry.version}: {verdict_label(record)}{tags} (by {by})")


def _parse_verdict(verdict: str, reason: str | None) -> tuple[Verdict, Reason | None]:
    """The verdict and reason tag a command names; exits 2 on a wrong one. `unverified` needs
    `--reason` and nothing else takes it (decision 0015, addendum 2026-11-08)."""
    parsed = VERDICTS.get(verdict)
    if parsed is None:
        typer.echo(f"verdict must be {VERDICT_HELP.removesuffix('.')}", err=True)
        raise typer.Exit(code=2)
    if reason is None:
        if parsed == "unverified":
            typer.echo(f"an unverified verdict needs --reason ({', '.join(REASONS)})", err=True)
            raise typer.Exit(code=2)
        return parsed, None
    why = REASONS.get(reason)
    if why is None:
        typer.echo(f"--reason must be one of {', '.join(REASONS)}", err=True)
        raise typer.Exit(code=2)
    if parsed != "unverified":
        typer.echo("--reason goes only with an unverified verdict", err=True)
        raise typer.Exit(code=2)
    return parsed, why


@app.command("verdicts")
def verdicts_cmd(
    kind: Annotated[str | None, typer.Argument(help="Only this verdict.")] = None,
    data_dir: DataDirOption = DEFAULT_DATA_DIR,
) -> None:
    """The versions reviewers have given a verdict, most recent first, and the tally."""
    now = current(read_verdicts(DataDir(data_dir).root, NPM))
    counts = tally(now)
    why = reasons(now)
    typer.echo(
        ", ".join(
            f"{n} {k}"
            + (f" (probes: {p})" if (p := probes(now, k)) else "")
            + (
                " (" + ", ".join(f"{r} {c}" for r, c in why.items()) + ")"
                if k == "unverified" and why
                else ""
            )
            for k, n in counts.items()
        )
    )
    for record in sorted(now.values(), key=lambda r: r.at, reverse=True):
        if kind is None or counted(record.verdict) == kind:
            note = f": {record.note}" if record.note else ""
            tags = "".join(f" [{t}]" for t in record.tags)
            reason = f" [{record.reason}]" if record.reason else ""
            legacy = f" [legacy {record.verdict}]" if record.verdict in RETIRED else ""
            typer.echo(
                f"{counted(record.verdict):12} {record.name}@{record.version}{reason}{legacy}"
                f"{tags} ({record.by}, {record.at:%Y-%m-%d %H:%M}){note}"
            )


@samples_app.command("datadog")
def samples_datadog(
    data_dir: DataDirOption = DEFAULT_DATA_DIR,
    compromised: Annotated[
        int | None, typer.Option(help="Max compromised_lib samples (shape A). Default: all.")
    ] = None,
    intent: Annotated[
        int, typer.Option(help="Max malicious_intent samples (shape B), deterministic subset.")
    ] = 2000,
) -> None:
    """Import npm samples from the DataDog malicious-software-packages dataset. Zips stay
    encrypted on disk; only their registry metadata is read, in memory. Nothing is executed."""
    sample_set, path, sha = sync_datadog(
        DataDir(data_dir),
        fetched_at=datetime.now(UTC),
        limits={"compromised_lib": compromised, "malicious_intent": intent},
    )
    by_shape: dict[str, int] = {}
    for sample in sample_set.samples:
        by_shape[sample.shape] = by_shape.get(sample.shape, 0) + 1
    typer.echo(
        f"sample set {sample_set.id}: {len(sample_set.samples)} samples "
        f"{dict(sorted(by_shape.items()))}, {len(sample_set.failures)} failed"
    )
    typer.echo(f"saved to {path} (sha256 {sha})")


@eval_app.command("build")
def eval_build(
    name: str,
    data_dir: DataDirOption = DEFAULT_DATA_DIR,
    benign_per_stratum: Annotated[int, typer.Option(min=1)] = 500,
    min_benign_age_days: Annotated[int, typer.Option(min=0)] = 30,
    labels: Annotated[str | None, typer.Option(help="Label set id. Default: newest.")] = None,
) -> None:
    """Build dataset NAME from all recorded npm runs and the newest label set."""
    try:
        dataset, path, sha = make_dataset(
            DataDir(data_dir),
            ecosystem=NPM,
            name=name,
            built_at=datetime.now(UTC),
            label_set_id=labels,
            benign_per_stratum=benign_per_stratum,
            min_benign_age_days=min_benign_age_days,
        )
    except LookupError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=2) from exc
    typer.echo(f"dataset {name}: {len(dataset.samples)} samples from {len(dataset.runs)} runs")
    for key, count in dataset.counts().items():
        typer.echo(f"  {key:28s} {count}")
    typer.echo(f"benign population: {dataset.population}")
    if dataset.excluded:
        typer.echo(f"excluded: {dataset.excluded}")
    typer.echo(f"saved to {path} (sha256 {sha})")


class SubsetChoice(StrEnum):
    TUNE = "tune"
    HELD = "held"


OsvLabelsOption = Annotated[
    str | None,
    typer.Option(
        "--osv-labels",
        help="A second label set id (in labels/) to measure M3 under, besides the dataset's.",
    ),
]
InspectedOption = Annotated[
    Path | None,
    typer.Option(
        "--inspected",
        help="Sample keys read while designing rules, one per line: the measures are also "
        "given without them (`/uninspected`).",
    ),
]
LooksLogOption = Annotated[
    Path | None,
    typer.Option(
        "--looks-log",
        help="The held-out looks log (decision 0032): printing held-out results appends a "
        "line to it. Needed whenever held-out results would be printed.",
    ),
]
LookNoteOption = Annotated[
    str | None, typer.Option("--look-note", help="Why this look (required with --looks-log).")
]


def _look(log: Path | None, note: str | None, what: str) -> None:
    """Record one held-out look and say so."""
    if log is None or note is None:
        raise ValueError("a look needs --looks-log and --look-note")
    number = record_look(log, at=datetime.now(UTC), what=what, note=note)
    typer.echo(f"held-out look {number} recorded in {log}")


def _keys(path: Path | None) -> frozenset[str]:
    return read_keys(path) if path is not None else frozenset()


@eval_app.command("split")
def eval_split(name: str, data_dir: DataDirOption = DEFAULT_DATA_DIR) -> None:
    """Split dataset NAME's third-party samples into a tuning half and a held-out half
    (decision 0032) and save the split next to it. Prints the halves' sizes, no results."""
    data = DataDir(data_dir)
    try:
        split, path, sha = make_split(data, ecosystem=NPM, name=name)
    except (LookupError, FileNotFoundError) as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=2) from exc

    dataset = dataset_store(data).load(NPM, name)
    typer.echo(f"split of {name}: {len(split.halves)} samples in {split.groups} groups")
    for half, cells in cell_counts(dataset, split).items():
        typer.echo(f"  {half}: " + ", ".join(f"{c} {n}" for c, n in cells.items()))
    typer.echo(f"saved to {path} (sha256 {sha})")


@eval_app.command("run")
def eval_run(
    name: str,
    predictor: Annotated[
        str, typer.Option(help=f"One of: {', '.join(PREDICTOR_NAMES)}.")
    ] = "popularity-only",
    data_dir: DataDirOption = DEFAULT_DATA_DIR,
    subset: Annotated[
        SubsetChoice | None,
        typer.Option(help="Only one half of the dataset's split (`eval split`)."),
    ] = None,
    samples_file: Annotated[
        Path | None,
        typer.Option(help="Only these sample keys (one per line; with --subset, those in it)."),
    ] = None,
    osv_labels: OsvLabelsOption = None,
    inspected: InspectedOption = None,
    looks_log: LooksLogOption = None,
    look_note: LookNoteOption = None,
) -> None:
    """Score a predictor on dataset NAME and print a Markdown table. On a dataset with a
    split, the report adds M3, M4 and self-known-only per half and cell; a run that includes
    held-out samples is a held-out look and needs --looks-log and --look-note."""
    if predictor not in PREDICTOR_NAMES:
        typer.echo(
            f"unknown predictor {predictor!r}; choose from {', '.join(PREDICTOR_NAMES)}", err=True
        )
        raise typer.Exit(code=2)
    data = DataDir(data_dir)
    try:
        selection = select(
            data,
            NPM,
            name,
            subset=_half(subset),
            samples=read_keys(samples_file) if samples_file is not None else None,
        )
        if selection.held and (looks_log is None or look_note is None):
            raise LookupError(
                f"these samples include {selection.held} held-out ones: a held-out look needs "
                "--looks-log and --look-note (decision 0032); tune with --subset tune"
            )
        chosen = make_predictor(data, NPM, predictor, dataset=name)
        report = run_eval(
            data,
            ecosystem=NPM,
            dataset_name=name,
            predictor=chosen,
            selection=selection,
            osv_labels=osv_labels,
            inspected=_keys(inspected),
        )
    except (LookupError, FileNotFoundError) as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=2) from exc
    if selection.held:
        _look(
            looks_log,
            look_note,
            f"eval run {name} --predictor {predictor} on {selection.scope or 'every sample'} "
            f"({selection.held} held-out samples)",
        )
    typer.echo(render_markdown(report, show_held=bool(selection.held)))
    notes = getattr(chosen, "notes", None)
    if notes:
        typer.echo(f"notes: {dict(sorted(notes.items()))}")


def _half(choice: SubsetChoice | None) -> Half | None:
    return next((h for h in HALVES if choice is not None and h == choice.value), None)


class VariantChoice(StrEnum):
    FULL = "full"
    FUNNEL = "funnel"


class LowOnlyChoice(StrEnum):
    D0028 = "0028"
    J = "J"
    K2 = "K2"


def _low_only_mode(choice: LowOnlyChoice | None, cap_all: bool) -> LowOnlyMode:
    """`--low-only-mode`, or `J` for `--low-cap-all`; the two must agree."""
    if cap_all and choice not in (None, LowOnlyChoice.J):
        raise ValueError("--low-cap-all is --low-only-mode J")
    wanted = "J" if cap_all else choice.value if choice is not None else LOW_ONLY_MODE
    return next(m for m in LOW_ONLY_MODES if m == wanted)


@eval_app.command("redecide")
def eval_redecide(
    name: str,
    data_dir: DataDirOption = DEFAULT_DATA_DIR,
    remove: Annotated[
        list[str] | None,
        typer.Option(
            help="Drop RULE's findings (repeat); RULE:unchanged only on unchanged install code."
        ),
    ] = None,
    demote: Annotated[
        list[str] | None,
        typer.Option(help="Make RULE's findings LOW, weight at most 1 (repeat; RULE:unchanged)."),
    ] = None,
    weak: Annotated[
        list[str] | None,
        typer.Option(help="Add RULE to WEAK_ALONE: its MEDIUM no longer reports alone."),
    ] = None,
    low_cap_all: Annotated[
        bool,
        typer.Option(help="Cap every LOW-only rule together at 3 (option J; --low-only-mode J)."),
    ] = False,
    low_only_mode: Annotated[
        LowOnlyChoice | None,
        typer.Option(
            help="Which LOW-only rules share the cap: 0028 (as built), J (all) or K2 (all "
            "unless two account rules fired)."
        ),
    ] = None,
    variant: Annotated[
        VariantChoice, typer.Option(help="Re-decide `full` (shadow) or `funnel` (enforce).")
    ] = VariantChoice.FULL,
    osv_labels: OsvLabelsOption = None,
    inspected: InspectedOption = None,
    looks_log: LooksLogOption = None,
    look_note: LookNoteOption = None,
) -> None:
    """Re-decide dataset NAME's `full` dump with findings removed or demoted (no file is read
    again): the samples each half loses or gains, with the OSV-labelled share. The held-out
    half's measures are printed only as a look (--looks-log and --look-note)."""
    if looks_log is not None and look_note is None:
        typer.echo("--looks-log needs --look-note", err=True)
        raise typer.Exit(code=2)
    try:
        cuts = Cuts(
            cuts=tuple(
                [Cut.parse("remove", r) for r in remove or []]
                + [Cut.parse("demote", r) for r in demote or []]
            ),
            weak=frozenset(weak or ()),
            low_only_mode=_low_only_mode(low_only_mode, low_cap_all),
        )
        result, path = run_redecide(
            DataDir(data_dir),
            ecosystem=NPM,
            dataset_name=name,
            cuts=cuts,
            variant="funnel" if variant is VariantChoice.FUNNEL else "full",
            osv_labels=osv_labels,
            inspected=_keys(inspected),
        )
    except (LookupError, FileNotFoundError, ValueError) as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=2) from exc
    show_held = looks_log is not None
    if show_held:
        _look(looks_log, look_note, f"eval redecide {name} ({'; '.join(cuts.labels) or 'none'})")
    typer.echo(render_redecision(result, show_held=show_held))
    typer.echo(f"saved to {path}")


@eval_app.command("links")
def eval_links(
    name: str,
    data_dir: DataDirOption = DEFAULT_DATA_DIR,
    same_run: Annotated[
        bool,
        typer.Option(
            "--pass",
            help="Model Stage 4's same-run pass: a caught sample is a seed at its release, not "
            "2 h later (an upper bound: live seeds are verdicts, recorded after a run).",
        ),
    ] = False,
    code_medium: Annotated[
        bool, typer.Option(help="Measure campaign.code as MEDIUM 3 instead of LOW 1.")
    ] = False,
    osv_labels: OsvLabelsOption = None,
    inspected: InspectedOption = None,
    looks_log: LooksLogOption = None,
    look_note: LookNoteOption = None,
) -> None:
    """Replay the link store over dataset NAME in time order (step 4 W23): every sample the
    `full` dump catches that is malicious becomes a seed, and the samples linked to one are
    re-decided with the campaign.* findings. Prints what each half gains, with the
    OSV-labelled share; the held-out half only as a look (--looks-log and --look-note)."""
    if looks_log is not None and look_note is None:
        typer.echo("--looks-log needs --look-note", err=True)
        raise typer.Exit(code=2)
    mode: Literal["strict", "pass"] = "pass" if same_run else "strict"
    try:
        result, path = run_links(
            DataDir(data_dir),
            ecosystem=NPM,
            dataset_name=name,
            mode=mode,
            code_medium=code_medium,
            osv_labels=osv_labels,
            inspected=_keys(inspected),
        )
    except (LookupError, FileNotFoundError, ValueError) as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=2) from exc
    show_held = looks_log is not None
    if show_held:
        _look(looks_log, look_note, f"eval links {name} ({mode}, code_medium={code_medium})")
    typer.echo(render_links(result, show_held=show_held))
    typer.echo(f"saved to {path}")


@app.command("collect")
def collect_cmd(
    data_dir: DataDirOption = DEFAULT_DATA_DIR,
    keep_days: KeepDaysOption = None,
    keep_repo_days: KeepRepoDaysOption = None,
    keep_packument_days: KeepPackumentDaysOption = None,
    keep_tarball_days: KeepTarballDaysOption = None,
    keep_small_tarball_days: KeepSmallTarballDaysOption = None,
    notify: Annotated[
        bool,
        typer.Option(
            help=f"Post to the Discord webhook in {WEBHOOK_ENV} (environment or .env), if one "
            "is set: the day before's summary on the first tick of a UTC day, and a crash at "
            "most once a day."
        ),
    ] = True,
    notify_each_tick: Annotated[
        bool, typer.Option(help="Also post a brief update after every tick.")
    ] = False,
    require_mount: Annotated[
        list[Path] | None,
        typer.Option(
            "--require-mount",
            help="A mount point the tick needs (repeat). If one is not mounted, nothing is "
            "done: the tick is recorded as crashed, alerted like a crash, and exits 1.",
        ),
    ] = None,
    interval_minutes: Annotated[
        int,
        typer.Option(
            min=1,
            help="The schedule's interval, recorded with the tick: a longer gap between ticks "
            "(plus 30 minutes) is named as missed ticks in the daily summaries.",
        ),
    ] = DEFAULT_INTERVAL_MINUTES,
    funnel: FunnelOption = FunnelChoice.SHADOW,
    stage3_processes: Stage3ProcessesOption = 1,
) -> None:
    """One unattended collection tick: refresh watchlist/labels when stale, record a chained
    ingest run, run Stages 1-4 and the report, prune old runs, then post the daily summary when
    one is due, and push the daily summaries to the private reports repository if
    KITSUNOX_REPORTS_REPO (environment or .env) names a clone of it. Exits 0 without doing
    anything (and without posting) if another tick is running; exits 1 if a --require-mount
    path is not mounted, or if a stage had to be ended (it stalled, or its process died)."""

    def log(message: str) -> None:
        typer.echo(f"{datetime.now(UTC):%Y-%m-%dT%H:%M:%SZ} {message}")

    policy, _ = _retention(
        keep_days, keep_repo_days, keep_packument_days, keep_tarball_days, keep_small_tarball_days
    )
    webhook: str | None = None
    if notify:
        try:
            webhook = env_value(WEBHOOK_ENV)
        except (OSError, UnicodeError) as exc:  # a broken .env must not stop collection
            log(f"notify: off, .env unreadable ({type(exc).__name__})")
    data = DataDir(data_dir)
    missing = [m for m in require_mount or () if not os.path.ismount(m)]
    if missing:
        _unmounted(data, missing, webhook, log, interval_minutes)
        raise typer.Exit(code=1)
    try:
        with data.lock():
            log("collect: start")
            started = datetime.now(UTC)
            killed = _record_killed(data, log)
            if killed is not None:
                _post_crash(data, webhook, render_killed(killed), log)
            _mark_started(data, started, interval_minutes, log)
            try:
                tick = collect(
                    data,
                    now=started,
                    policy=policy,
                    log=log,
                    funnel=funnel.value,
                    stage3_processes=stage3_processes,
                )
            except Exception as exc:
                elapsed = datetime.now(UTC) - started
                crashed = crash_record(
                    exc,
                    where(exc),
                    started=started,
                    elapsed=elapsed,
                    interval_minutes=interval_minutes,
                )
                _record_tick(data, crashed, log)
                _post_crash(data, webhook, render_crash(exc, where(exc), started=started), log)
                raise
            elapsed = datetime.now(UTC) - started
            record = tick_record(
                tick, started=started, elapsed=elapsed, interval_minutes=interval_minutes
            )
            _record_tick(data, record, log)
            if notify_each_tick:
                post_update(webhook, render_tick(tick, started=started, elapsed=elapsed), log)
            if tick.stopped:
                _post_crash(
                    data,
                    webhook,
                    render_stopped(tick, started=started),
                    log,
                    always=bool(tick.given_up),
                )
            if tick.disk_low:
                _post_disk(data, webhook, render_disk(tick, started=started), log)
            _post_daily(data, webhook, log)
            _publish_daily(data, log)
            log("collect: done")
            if tick.stopped:  # the unit shows as failed (`systemctl --failed`), as a crash does
                raise typer.Exit(code=1)
    except DataDirBusyError as exc:
        log(f"collect: skipped, {exc}")


def _unmounted(
    data: DataDir,
    missing: list[Path],
    webhook: str | None,
    log: Callable[[str], None],
    interval_minutes: int = DEFAULT_INTERVAL_MINUTES,
) -> None:
    """A disk the tick needs is not mounted (decision 0027): do nothing else, but loudly. The
    tick is recorded as crashed and alerted like a crash (at most once a day), unless the data
    directory is on a missing disk itself: then nothing may be written there (it would go to
    the disk below the mount point), and the alert is posted every tick, with no state to
    remember it by. The caller exits 1, so systemd marks the unit failed."""
    started = datetime.now(UTC)
    names = ", ".join(map(str, missing))
    log(f"collect: FAILED, not mounted: {names}; nothing done")
    message = render_unmounted(missing, started=started)
    root = data.root.resolve()
    if any(root.is_relative_to(m.resolve()) for m in missing):
        if webhook is not None:
            post_update(webhook, message, log)
        else:
            _not_posted(message, log)
        return
    try:
        with data.lock():
            _record_killed(data, log)  # before a newer record hides it; the alert is the disk's
            _record_tick(
                data,
                TickRecord(
                    started=started,
                    minutes=0,
                    crashed=f"not mounted: {names}",
                    interval_minutes=interval_minutes,
                ),
                log,
            )
            _post_crash(data, webhook, message, log)
    except DataDirBusyError as exc:
        log(f"collect: not recorded, {exc}")


def _record_tick(data: DataDir, record: TickRecord, log: Callable[[str], None]) -> None:
    try:
        append_tick(data.root / "state", record)
    except OSError as exc:  # the tick log feeds a notification; it must not fail the tick
        log(f"notify: tick log not written ({type(exc).__name__})")


def _mark_started(
    data: DataDir, started: datetime, interval_minutes: int, log: Callable[[str], None]
) -> None:
    try:
        mark_started(data.root / "state", started, interval_minutes)
    except OSError as exc:  # as `_record_tick`
        log(f"notify: tick start not written ({type(exc).__name__})")


def _record_killed(data: DataDir, log: Callable[[str], None]) -> TickRecord | None:
    """Record the tick before this one, if it was killed: it couldn't itself (decision 0047)."""
    record = killed_tick(data.root / "state")
    if record is not None:
        log(f"collect: the tick started {record.started:%Y-%m-%dT%H:%M:%SZ} never finished: killed")
        _record_tick(data, record, log)
    return record


def _not_posted(content: Message, log: Callable[[str], None]) -> None:
    """An alert with nowhere to go says so: without this line nobody would know it was due."""
    title = content[0]["title"]
    log(f"notify: alert NOT POSTED, no webhook ({WEBHOOK_ENV}): {title}")


def _post_crash(
    data: DataDir,
    webhook: str | None,
    content: Message,
    log: Callable[[str], None],
    *,
    always: bool = False,
) -> None:
    """A crash, at most once a day (`notify.CRASH_EVERY`): a crash loop posts once. `always`:
    whatever was posted before."""
    state_dir = data.root / "state"
    state, now = load_state(state_dir), datetime.now(UTC)
    if webhook is None:
        _not_posted(content, log)
        return
    if not always and not crash_due(state, now):
        log("notify: alert not posted, one was in the last 24 hours")
        return
    if post_update(webhook, content, log):
        try:
            save_state(state_dir, state.model_copy(update={"crash_posted": now}))
        except OSError as exc:
            log(f"notify: state not written ({type(exc).__name__})")


def _post_disk(
    data: DataDir, webhook: str | None, content: Message, log: Callable[[str], None]
) -> None:
    """Low disk space, at once but at most every `notify.DISK_ALERT_EVERY`."""
    state_dir = data.root / "state"
    state, now = load_state(state_dir), datetime.now(UTC)
    if webhook is None:
        _not_posted(content, log)
        return
    if not disk_alert_due(state, now):
        return
    if post_update(webhook, content, log):
        try:
            save_state(state_dir, state.model_copy(update={"disk_posted": now}))
        except OSError as exc:
            log(f"notify: state not written ({type(exc).__name__})")


def _post_daily(data: DataDir, webhook: str | None, log: Callable[[str], None]) -> None:
    """The day before's summary, on the first tick of a UTC day that finds it unposted."""
    if webhook is None:
        return
    state_dir = data.root / "state"
    state, ticks = load_state(state_dir), read_ticks(state_dir)
    day = summary_due(state, ticks, datetime.now(UTC))
    if day is None:
        return
    run_ids = sorted({r for t in ticks if t.started.date() == day for r in t.reports})
    reports = []
    for run_id in run_ids:
        try:
            path = data.run_dir(run_id) / REPORT_DIR / "report.json"
            reports.append(Report.load_json(path.read_bytes()))
        except OSError, ValueError:  # pruned, damaged or another schema: left out
            continue
    verdicts = read_verdicts(data.root, NPM)
    try:  # the queue as this tick left it
        queue = Queue.load_json((data.root / QUEUE_DIR / "queue.json").read_bytes())
    except OSError, ValueError:
        queue = None
    newest_live = read_log(data.root / LIVE_DIR / "log.jsonl")[-1:]
    live = newest_live[0] if newest_live else None
    if post_update(webhook, render_daily(day, ticks, reports, verdicts, queue, live), log):
        try:
            save_state(state_dir, state.model_copy(update={"daily_posted": day}))
        except OSError as exc:
            log(f"notify: state not written ({type(exc).__name__})")


def _publish_daily(data: DataDir, log: Callable[[str], None]) -> None:
    """The daily summaries to the reports repository, if one is set (decision 0026).
    Best-effort, as `collect`'s steps: any failure, a bad setting included, is logged, the
    tick is unaffected and the next tick tries again. Only a `DiskSpaceError` propagates (it
    is never caught as one step's failure)."""
    try:
        repo = reports_repo_setting()
    except (OSError, UnicodeError) as exc:  # a broken .env must not stop collection
        log(f"reports repo: off, .env unreadable ({type(exc).__name__})")
        return
    except ReportsRepoError as exc:  # a setting that can't be used: configuration
        log(f"reports repo: off, {exc}")
        return
    except DiskSpaceError:
        raise
    except Exception as exc:  # anything else reading it: still never fails the tick
        log(f"reports repo: off, setting unreadable ({type(exc).__name__}: {exc})")
        return
    if repo is None:
        return
    try:
        log(f"reports repo: {publish_daily(data.root, repo, now=datetime.now(UTC))}")
    except DiskSpaceError:
        raise
    except Exception as exc:  # output only: never fails the tick
        log(f"reports repo: FAILED ({type(exc).__name__}: {exc}); retried next tick")


def _live(data: DataDir, live_dir: Path | None) -> tuple[Path, bool]:
    """The live directory, and whether it is inside the data directory (then writers take
    the data directory's lock, as `collect` does)."""
    live = live_dir if live_dir is not None else data.root / LIVE_DIR
    inside = live.resolve().is_relative_to(data.root.resolve())
    return live, inside


@contextmanager
def _maybe_locked(data: DataDir, locked: bool) -> Iterator[None]:
    if not locked:
        yield
        return
    try:
        with data.lock():
            yield
    except DataDirBusyError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=2) from exc


@live_app.command("ledger")
def live_ledger(
    run_ids: Annotated[list[str] | None, typer.Argument(help="Default: every run.")] = None,
    data_dir: DataDirOption = DEFAULT_DATA_DIR,
    live_dir: LiveDirOption = None,
) -> None:
    """Write the decision ledger of every finished run that has none (a backfill; `collect`
    writes them as runs finish). Streams each run's `correlate.jsonl`."""
    data = DataDir(data_dir)
    live, inside = _live(data, live_dir)
    with _maybe_locked(data, inside):
        written = backfill(data.root / "runs", live, run_ids=run_ids, log=typer.echo)
    typer.echo(f"{len(written)} ledgers written to {live}/ledger")


@live_app.command("eval")
def live_eval(
    data_dir: DataDirOption = DEFAULT_DATA_DIR,
    live_dir: LiveDirOption = None,
    labels: Annotated[str | None, typer.Option(help="Label set id. Default: newest.")] = None,
    days: Annotated[int, typer.Option("--d", min=0, help="Benign delay D, in days.")] = DEFAULT_D,
    window: Annotated[
        list[str] | None,
        typer.Option(help="NAME:YYYY-MM-DD:YYYY-MM-DD (end exclusive). Default: A and B."),
    ] = None,
    ledger: Annotated[bool, typer.Option(help="Write missing ledgers first.")] = True,
    osv_text: Annotated[
        Path | None,
        typer.Option(
            exists=True,
            file_okay=False,
            help="Raw OSV records (MAL-....json), for a label set synced before `labels sync` "
            "kept which records describe a behaviour.",
        ),
    ] = None,
) -> None:
    """Join the ledgers with labels, takedowns and verdicts; write the live dataset, the
    confusion matrices (LIVE/reports/) and a results-log line (LIVE/log.jsonl)."""
    data = DataDir(data_dir)
    live, inside = _live(data, live_dir)
    try:
        windows = tuple(parse_window(w) for w in window) if window else DEFAULT_WINDOWS
    except ValueError as exc:
        typer.echo(f"bad --window: {exc}", err=True)
        raise typer.Exit(code=2) from exc
    with _maybe_locked(data, inside):
        if ledger:
            backfill(data.root / "runs", live)
        try:
            report, line, path = run_live_eval(
                LiveSources(data.root, live, osv_text=osv_text),
                built_at=datetime.now(UTC),
                label_set_id=labels,
                windows=windows,
                d=days,
            )
        except LookupError as exc:
            typer.echo(str(exc), err=True)
            raise typer.Exit(code=2) from exc
    typer.echo(f"dataset {path} ({report.windows['all'].versions:,} versions)")
    for name, w in report.windows.items():
        m = w.matrices.get(HEADLINE)
        if m is not None and w.versions:
            typer.echo(
                f"  {name:9s} TP {m.tp:,} FP {m.fp:,} FN {m.fn:,} TN {m.tn:,} "
                f"recall {_rate(m.recall.value)} precision {_rate(m.precision.value)}"
            )
            if w.described is not None:
                typer.echo(
                    f"  {'':9s} on records that describe a behaviour: "
                    f"{fraction(w.described.by_version)}; unresolved: "
                    f"{fraction(w.described.unresolved_by_version)}"
                )
    typer.echo(
        f"{line.newly_labeled} newly labeled malicious; {live_paths(live, report.dataset)[1]}"
    )


def _rate(value: float | None) -> str:
    return "n/a" if value is None else f"{value:.1%}"


@live_app.command("misses")
def live_misses(
    data_dir: DataDirOption = DEFAULT_DATA_DIR,
    live_dir: LiveDirOption = None,
) -> None:
    """Labeled-malicious versions the pipeline didn't report (newest live report), for
    adjudication: record a verdict on one with `kitsunox live verdict`."""
    data = DataDir(data_dir)
    live, _ = _live(data, live_dir)
    entries = read_log(live / "log.jsonl")
    if not entries:
        typer.echo("no live evaluation yet; run `kitsunox live eval`", err=True)
        raise typer.Exit(code=2)
    report = LiveReport.load_json(live_paths(live, entries[-1].dataset)[0].read_bytes())
    for m in report.misses:
        verdict = f" verdict {m.verdict}" if m.verdict else ""
        cause = f"{m.cause} (exit {m.exit})" if m.exit else m.cause
        typer.echo(
            f"{m.run_id} {m.name!r} {m.version!r} shape {m.shape}, {cause}, score {m.score:g}, "
            f"tarball {'captured' if m.tarball else 'not captured'}, {', '.join(m.osv) or '-'}"
            f"{verdict}"
        )
    typer.echo(f"{len(report.misses)} missed ({report.dataset})")


@live_app.command("sample")
def live_sample(
    data_dir: DataDirOption = DEFAULT_DATA_DIR,
    live_dir: LiveDirOption = None,
    since: Annotated[
        str | None, typer.Option(help="Only days from YYYY-MM-DD on (default: every day).")
    ] = None,
) -> None:
    """Draw the daily review sample of unreported versions for every finished day that has
    none (label-blind, by hash), and list the newest with the verdicts recorded so far."""
    data = DataDir(data_dir)
    live, inside = _live(data, live_dir)
    try:
        start = date.fromisoformat(since) if since else None
    except ValueError as exc:
        typer.echo(f"bad --since: {exc}", err=True)
        raise typer.Exit(code=2) from exc
    with _maybe_locked(data, inside):
        written = write_samples(data.root / "runs", live, since=start)
    for sample in written:
        typer.echo(f"sample {sample.day}: {len(sample.versions)} versions {sample.population}")
    samples = read_samples(live)
    if not samples:
        typer.echo("no sample yet (a day's sample is drawn once its runs are finished)")
        return
    newest = samples[-1]
    verdicts = current(read_verdicts(data.root, NPM))
    for v in newest.versions:
        record = verdicts.get((v.name, v.version))
        typer.echo(
            f"{v.stratum} {v.run_id} {v.name!r} {v.version!r} score {v.score:g}: "
            f"{record.verdict if record else 'to review'}"
        )
    typer.echo(f"sample {newest.day}: {live}/sample/{newest.day}.md")


@live_app.command("verdict")
def live_verdict(
    run_id: str,
    name: str,
    version: str,
    verdict: Annotated[str, typer.Argument(help=VERDICT_HELP)],
    note: Annotated[str, typer.Option(help="Why (shown with the verdict).")] = "",
    by: Annotated[str, typer.Option(help="Who records it (a-z, 0-9, _ and -).")] = OWNER,
    probe: Annotated[
        bool, typer.Option("--probe", help="Tag it a security researcher's probe.")
    ] = False,
    reason: ReasonOption = None,
    data_dir: DataDirOption = DEFAULT_DATA_DIR,
    live_dir: LiveDirOption = None,
) -> None:
    """Record a verdict on a version that is in no report (a sampled or a missed one), from its
    ledger row: the same verdict log as `kitsunox verdict`, with rank 0."""
    parsed, why = _parse_verdict(verdict, reason)
    data = DataDir(data_dir)
    live, _ = _live(data, live_dir)
    try:
        header, row = find_row(live, run_id, name, version)
        record = ledger_verdict(
            header,
            row,
            parsed,
            by=by,
            note=note,
            tags=("probe",) if probe else (),
            reason=why,
            at=datetime.now(UTC),
        )
    except (LookupError, ValueError) as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=2) from exc
    append_verdict(data.root, record)
    tags = "".join(f" [{t}]" for t in record.tags)
    typer.echo(
        f"{record.name}@{record.version}: {verdict_label(record)}{tags} (by {by}, "
        f"rank {record.rank})"
    )


@live_app.command("quote")
def live_quote(
    run_id: str,
    name: str,
    version: str,
    file: Annotated[str, typer.Argument(help="Path in the tarball, without `package/`.")],
    line: Annotated[int, typer.Argument(help="Line number, from 1.")],
    quote: Annotated[str, typer.Argument(help="The words on that line that are the payload.")],
    note: Annotated[str, typer.Option(help="What they do.")] = "",
    by: Annotated[str, typer.Option(help="Who records it (a-z, 0-9, _ and -).")] = OWNER,
    withdraw: Annotated[
        bool, typer.Option("--withdraw", help="Take the release's earlier quote back.")
    ] = False,
    data_dir: DataDirOption = DEFAULT_DATA_DIR,
    live_dir: LiveDirOption = None,
) -> None:
    """Confirm a labelled release's payload by quoting it (decision 0050). The words must be at
    that line of the tarball the run captured, whose SHA-256 is recorded with them. Appends to
    LIVE/payload-quotes.jsonl; `live eval` counts the release as confirmed from the next label
    set on, caught or missed."""
    data = DataDir(data_dir)
    live, _ = _live(data, live_dir)
    try:
        if not REVIEWER.fullmatch(by):
            raise ValueError("a reviewer name is 1-32 of a-z, 0-9, _ and -")
        header, row = find_row(live, run_id, name, version)
        if not withdraw:
            if row.tarball is None or not data.blobs.exists(row.tarball):
                raise LookupError(f"no stored tarball of {name}@{version}: it stays unresolved")
            check_quote(data.blobs.get(row.tarball), file, line, quote)
        record = PayloadQuote(
            ecosystem=header.ecosystem,
            name=name,
            version=version,
            run_id=run_id,
            tarball=row.tarball or "",
            file=file,
            line=line,
            quote=quote,
            by=by,
            at=datetime.now(UTC),
            note=note.strip()[:MAX_NOTE_CHARS],
            withdrawn=withdraw,
        )
    except (LookupError, ValueError, FetchError) as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=2) from exc
    append_quote(live, record)
    typer.echo(
        f"{name}@{version}: {file!r} line {line} {'withdrawn' if withdraw else 'quoted'} "
        f"(by {by}, tarball {record.tarball[:16]})"
    )


@funnel_app.command("replay")
def funnel_replay(
    run_id: str,
    ref: Annotated[str, typer.Argument(metavar="NAME@VER", help="The version to replay.")],
    data_dir: DataDirOption = DEFAULT_DATA_DIR,
    live_dir: LiveDirOption = None,
    record: Annotated[
        bool, typer.Option(help="Keep the result in LIVE/replays.jsonl for live evaluation.")
    ] = True,
) -> None:
    """Run the full analysis (Stages 1-4, whatever the gates decided) on a version of a run,
    offline: its tarball and diff base as the run kept them (Stage 2's snapshot or the
    capture), no network. Says whether full analysis reports it, which settles a live miss as
    gate-caused, rule-caused or operational. Reads the data directory only; with --record
    (default) the result goes to the live directory's replays.jsonl, which `live eval` reads."""
    try:
        name, version = parse_ref(ref)
    except ValueError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=2) from exc
    data = DataDir(data_dir)
    try:
        result = replay_version(data, run_id, name, version)
    except LookupError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=2) from exc
    live_state = (
        "not in the run's Stage 4 output"
        if result.live_reported is None
        else "reported"
        if result.live_reported
        else f"not reported (stopped at {result.live_exit})"
        if result.live_exit
        else "not reported"
    )
    typer.echo(f"{run_id} {name!r} {version!r}: in the run {live_state}")
    typer.echo(
        f"  full analysis: {result.outcome}, score {result.score:g}"
        + (
            f"; alone, the funnel stops it at {result.exit} ({result.exit_code})"
            if result.exit
            else ""
        )
        + (f"; enforce lets it in: {result.entered}" if result.entered else "")
    )
    if result.files:
        typer.echo(f"  files not read: {result.files}")
    if result.no_base:
        typer.echo(f"  no usable diff base: {result.no_base}")
    for rule in result.rules:
        typer.echo(f"  {rule}")
    if result.follow_on:
        typer.echo(f"  {result.follow_on}")
    for note in result.notes:
        typer.echo(f"  note: {note}")
    if result.cause is not None:
        typer.echo(f"  miss cause: {result.cause}")
    if record:
        live, inside = _live(data, live_dir)
        with _maybe_locked(data, inside):
            path = record_replay(live, result)
        typer.echo(f"recorded in {path}")


@replay_app.command("copy")
def replay_copy(
    run_ids: Annotated[
        list[str] | None, typer.Argument(help="Runs to copy (default: every finished run).")
    ] = None,
    to: Annotated[Path, typer.Option("--to", help="The copy (a data directory of its own).")] = (
        Path("replay-copy")
    ),
    data_dir: DataDirOption = DEFAULT_DATA_DIR,
    min_free_gb: Annotated[
        int, typer.Option(min=0, help="Stop rather than leave less free on the copy's disk.")
    ] = MIN_FREE // GIB,
) -> None:
    """Copy finished runs, the blobs their snapshots name, and the label sets, watchlist and
    audit salt they used out of the data directory (read-only there; copies, never links).
    Runs copied already are skipped. Refuses while a tick holds the data directory's lock."""
    source = DataDir(data_dir)
    if source.in_use():
        typer.echo(f"{data_dir} is in use (a tick is running): try after it", err=True)
        raise typer.Exit(code=3)
    runs = run_ids or [r for r in finished_runs(source) if r not in set(copied_runs(to))]
    if not runs:
        typer.echo("nothing to copy")
        return
    try:
        records = copy_runs(source, to, runs, now=datetime.now(UTC), min_free=min_free_gb * GIB)
    except (CopySpaceError, ValueError) as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=2) from exc
    for record in records:
        typer.echo(
            f"{record.run_id}: {record.files} files, {record.blobs_new} of {record.blobs} "
            f"blobs new ({record.bytes_new / GIB:.2f} GB), {record.blobs_missing} missing"
            + (" (pruned run)" if record.pruned else "")
        )
    for day, rate in copy_rates(read_copy_log(to)).items():
        typer.echo(
            f"  {day}: {rate['runs']:g} runs, {rate['gb_new']:.2f} GB new, "
            f"{rate['gb_named']:.2f} GB named"
        )


@replay_app.command("run")
def replay_run_cmd(
    run_ids: Annotated[
        list[str] | None, typer.Argument(help="Copied runs to replay (default: the tier's).")
    ] = None,
    copy: Annotated[Path, typer.Option("--copy", help="The copy (`replay copy --to`).")] = Path(
        "replay-copy"
    ),
    to: Annotated[
        Path, typer.Option("--to", help="This replay's workspace (one per code version).")
    ] = Path("replay-workspace"),
    label: Annotated[
        str, typer.Option(help="What this workspace replays, e.g. baseline-2537b30.")
    ] = "replay",
    tier: Annotated[str, typer.Option(help="sample: every 4th copied run; full: every one.")] = (
        "sample"
    ),
    next_runs: Annotated[
        int | None,
        typer.Option("--next", min=1, help="Only the first N of the tier not replayed yet."),
    ] = None,
) -> None:
    """Re-score copied runs offline (`rescore --offline`) in a workspace of their own, oldest
    first, and log each run's minutes, stage seconds and what was not evaluated
    (WORKSPACE/replay.jsonl). One run per gap between ticks: start it right after a tick."""
    if tier not in TIERS:
        typer.echo(f"--tier must be one of {', '.join(TIERS)}", err=True)
        raise typer.Exit(code=2)
    chosen = list(run_ids or select_runs(copied_runs(copy), "full" if tier == "full" else "sample"))
    if not run_ids:
        done = replayed(to) if to.exists() else {}
        chosen = [r for r in chosen if r not in done]
        if next_runs is not None:
            chosen = chosen[:next_runs]
    if not chosen:
        typer.echo("nothing to replay")
        return
    try:
        replay_runs(copy, to, chosen, label=label, now=lambda: datetime.now(UTC), log=typer.echo)
    except (ValueError, DataDirBusyError) as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=2) from exc


@replay_app.command("summary")
def replay_summary_cmd(
    workspace: Annotated[Path, typer.Argument(help="The candidate replay's workspace.")],
    against: Annotated[
        Path | None,
        typer.Option(
            "--against",
            help="The base replay's workspace (same copy); default: the live ticks' outcome "
            "of the candidate's runs.",
        ),
    ] = None,
    run_ids: Annotated[
        list[str] | None, typer.Option("--run", help="Only these runs (repeatable).")
    ] = None,
    out: Annotated[
        Path | None, typer.Option(help="Write the summary as JSON here (Markdown next to it).")
    ] = None,
) -> None:
    """M1 (releases a day) and M2 (review items a day) per run and per day, each rule's fires
    and alone-marginal, the releases added and removed, labelled releases reported and missed,
    what was not evaluated, and minutes per feed-hour per stage (decision 0032)."""
    candidate = SideSource(_workspace_label(workspace), workspace)
    base = (
        SideSource(_workspace_label(against), against)
        if against is not None
        else SideSource(LIVE, workspace, live=True)
    )
    try:
        result = summarize(base, candidate, runs=run_ids)
    except (ValueError, FileNotFoundError) as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=2) from exc
    text = render_summary(result)
    typer.echo(text, nl=False)
    if out is not None:
        atomic_write(out, result.model_dump_json(indent=2).encode() + b"\n")
        atomic_write(out.with_suffix(".md"), text.encode())
        typer.echo(f"saved to {out} and {out.with_suffix('.md')}")


def _workspace_label(workspace: Path) -> str:
    try:
        info = json.loads((workspace / WORKSPACE).read_bytes())
    except OSError, ValueError:
        return workspace.name
    label = info.get("label") if isinstance(info, dict) else None
    return label if isinstance(label, str) else workspace.name


@data_app.command("prune")
def data_prune(
    data_dir: DataDirOption = DEFAULT_DATA_DIR,
    keep_days: KeepDaysOption = None,
    keep_repo_days: KeepRepoDaysOption = None,
    keep_packument_days: KeepPackumentDaysOption = None,
    keep_tarball_days: KeepTarballDaysOption = None,
    keep_small_tarball_days: KeepSmallTarballDaysOption = None,
) -> None:
    """Delete blobs past their data class's lifetime (decision 0023), keeping those pinned for
    packages with OSV malware records and those the label hold keeps. Runs older than the
    packument lifetime are pruned: they can no longer be replayed, their changes are
    compressed and their intermediate stage outputs deleted. Cache entries unused for 2 days
    go too."""
    policy, _ = _retention(
        keep_days, keep_repo_days, keep_packument_days, keep_tarball_days, keep_small_tarball_days
    )
    data = DataDir(data_dir)
    labels_id = label_store(data).latest_id(NPM)
    if labels_id is None:
        typer.echo("no label set; run `kitsunox labels sync` first", err=True)
        raise typer.Exit(code=2)
    labels = label_store(data).load(NPM, labels_id)
    try:
        with data.lock():
            now = datetime.now(UTC)
            # The caches first: an unreadable manifest stops the run prune, never them.
            caches = prune_caches(data, now=now)
            typer.echo(caches.describe())
            held, hold = hold_now(data, now)
            report = prune(
                data,
                now=now,
                policy=policy,
                pinned_names=labels.labels.keys(),
                metadata_url=packument_url,
                is_tarball=is_npm_tarball,
                is_archive=is_archive_url,
                held=held,
                unfinished=waiting_runs(data, now),
            )
    except DataDirBusyError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=2) from exc
    except ManifestUnreadableError as exc:
        typer.echo(f"prune: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(f"retention: {policy.describe()}\n{report.describe()}; {hold}")


@schedule_app.command("plist")
def schedule_plist(
    data_dir: DataDirOption = DEFAULT_DATA_DIR,
    interval_minutes: Annotated[int, typer.Option(min=10)] = 60,
    keep_days: KeepDaysOption = None,
    keep_repo_days: KeepRepoDaysOption = None,
    keep_packument_days: KeepPackumentDaysOption = None,
    keep_tarball_days: KeepTarballDaysOption = None,
    keep_small_tarball_days: KeepSmallTarballDaysOption = None,
) -> None:
    """Print a launchd agent that runs `kitsunox collect` every INTERVAL_MINUTES. Install it
    with: kitsunox schedule plist > ~/Library/LaunchAgents/local.kitsunox.collect.plist &&
    launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/local.kitsunox.collect.plist"""
    _, retention = _retention(
        keep_days, keep_repo_days, keep_packument_days, keep_tarball_days, keep_small_tarball_days
    )
    job = _collect_job(data_dir, retention, interval_minutes)
    agent = {
        "Label": LAUNCHD_LABEL,
        "ProgramArguments": job.argv,
        "WorkingDirectory": str(job.project),
        "StartInterval": interval_minutes * 60,
        "RunAtLoad": False,
        "StandardOutPath": str(job.log),
        "StandardErrorPath": str(job.log),
        "EnvironmentVariables": {"PATH": job.path},
        "ProcessType": "Background",
        "LowPriorityIO": True,
    }
    sys.stdout.buffer.write(plistlib.dumps(agent))


@schedule_app.command("systemd")
def schedule_systemd(
    data_dir: DataDirOption = DEFAULT_DATA_DIR,
    interval_minutes: Annotated[int, typer.Option(min=10)] = 60,
    keep_days: KeepDaysOption = None,
    keep_repo_days: KeepRepoDaysOption = None,
    keep_packument_days: KeepPackumentDaysOption = None,
    keep_tarball_days: KeepTarballDaysOption = None,
    keep_small_tarball_days: KeepSmallTarballDaysOption = None,
    unit_dir: Annotated[Path, typer.Option(help="Where to write the units.")] = SYSTEMD_USER_DIR,
) -> None:
    """Write a systemd user service and timer that run `kitsunox collect` every
    INTERVAL_MINUTES, counted from the start of the previous tick (a tick never overlaps
    itself). Enable it with: systemctl --user daemon-reload && systemctl --user enable --now
    kitsunox-collect.timer, and `loginctl enable-linger` so it runs while logged out."""
    _, retention = _retention(
        keep_days, keep_repo_days, keep_packument_days, keep_tarball_days, keep_small_tarball_days
    )
    job = _collect_job(data_dir, retention, interval_minutes)
    log = _systemd_path(job.log)
    service = (
        "[Unit]\n"
        "Description=Kitsunox collection tick\n"
        "\n"
        "[Service]\n"
        "Type=oneshot\n"
        f"ExecStart={' '.join(_systemd_exec_arg(arg) for arg in job.argv)}\n"
        f"WorkingDirectory={_systemd_path(job.project)}\n"
        f"Environment={_systemd_quoted(('PATH=' + job.path).replace('%', '%%'))}\n"
        f"StandardOutput=append:{log}\n"
        f"StandardError=append:{log}\n"
        "Nice=10\n"
        "IOSchedulingClass=idle\n"
    )
    timer = (
        "[Unit]\n"
        "Description=Run the Kitsunox collection tick periodically\n"
        "\n"
        "[Timer]\n"
        "OnBootSec=5min\n"
        f"OnUnitActiveSec={interval_minutes}min\n"
        "AccuracySec=1min\n"
        "\n"
        "[Install]\n"
        "WantedBy=timers.target\n"
    )
    unit_dir.mkdir(parents=True, exist_ok=True)
    for name, content in ((f"{SYSTEMD_UNIT}.service", service), (f"{SYSTEMD_UNIT}.timer", timer)):
        (unit_dir / name).write_text(content, encoding="utf-8")
        typer.echo(f"wrote {unit_dir / name}")


@schedule_app.command("system")
def schedule_system(
    data_dir: Annotated[
        Path, typer.Option(help="The data directory (absolute).", readable=False)
    ] = DATA_DIR,
    executable: Annotated[
        Path, typer.Option(help="The installed `kitsunox` (absolute).", readable=False)
    ] = EXECUTABLE,
    read_write: Annotated[
        list[Path] | None,
        typer.Option(
            help="Another path the service may write, besides the data directory; optional "
            "(skipped if missing; repeat; "
            f"default {' '.join(map(str, READ_WRITE))}).",
            readable=False,
        ),
    ] = None,
    mount: Annotated[
        list[Path] | None,
        typer.Option(
            help="A mount point the service needs: `collect --require-mount` fails the tick, "
            "loudly, without it (repeat; "
            f"default {' '.join(map(str, MOUNTS))}).",
            readable=False,
        ),
    ] = None,
    user: Annotated[str, typer.Option(help="The system user (and group) it runs as.")] = USER,
    home: Annotated[
        Path, typer.Option(help="That user's home: the working directory.", readable=False)
    ] = HOME,
    interval_minutes: Annotated[int, typer.Option(min=10)] = 60,
    keep_days: KeepDaysOption = None,
    keep_repo_days: KeepRepoDaysOption = None,
    keep_packument_days: KeepPackumentDaysOption = None,
    keep_tarball_days: KeepTarballDaysOption = None,
    keep_small_tarball_days: KeepSmallTarballDaysOption = None,
    unit_dir: Annotated[Path, typer.Option(help="Where to write the units.")] = SYSTEM_UNIT_DIR,
    funnel: FunnelOption = FunnelChoice.SHADOW,
    stage3_processes: Stage3ProcessesOption = 1,
) -> None:
    """Write the isolated deployment's system service and timer (decision 0027): `kitsunox
    collect` every INTERVAL_MINUTES as a system user that can write only the data paths.
    `tools/deploy/install.sh` runs this as root; then: systemctl daemon-reload && systemctl
    enable --now kitsunox-collect.timer. Every --keep-* option is written, defaults included,
    so a code update never changes retention by itself. --stage3-processes is written only when
    it is not 1, so a unit without it still runs on code from before the option. The paths are
    only written into the units, never read: they may belong to the service user (its home is
    0750)."""
    policy, _ = _retention(
        keep_days, keep_repo_days, keep_packument_days, keep_tarball_days, keep_small_tarball_days
    )
    retention = [a for o, f in RETENTION_OPTIONS for a in (o, str(getattr(policy, f)))]
    service = SystemService(
        data_dir=data_dir,
        executable=executable,
        read_write=READ_WRITE if read_write is None else tuple(read_write),
        mounts=MOUNTS if mount is None else tuple(mount),
        user=user,
        home=home,
        retention=tuple(retention),
        interval_minutes=interval_minutes,
        funnel=funnel.value,
        stage3_processes=stage3_processes,
    )
    try:
        units = system_units(service)
    except UnitValueError as exc:
        typer.echo(f"refused: {exc}", err=True)
        raise typer.Exit(code=2) from exc
    for path, changed in write_units(units, unit_dir):
        typer.echo(f"{'wrote' if changed else 'unchanged'} {path}")


@dataclass(frozen=True, slots=True)
class _CollectJob:
    argv: list[str]
    project: Path
    log: Path
    path: str  # PATH for the job: system binaries and uv


def _collect_job(data_dir: Path, retention: list[str], interval_minutes: int) -> _CollectJob:
    """The scheduled command line, shared by the launchd and systemd units, with the schedule's
    interval (so missed ticks are judged by it) and the `--keep-*` options given
    (`_retention`)."""
    uv = shutil.which("uv")
    if uv is None:
        typer.echo("uv not found on PATH", err=True)
        raise typer.Exit(code=2)
    project = Path.cwd().resolve()
    data = data_dir.resolve()
    for path in (uv, str(project), str(data)):
        # A newline would end a unit-file line; edge whitespace is trimmed by systemd.
        if path != path.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in path):
            typer.echo(f"unsupported path for a scheduled job: {path!r}", err=True)
            raise typer.Exit(code=2)
    log = data / "logs" / "collect.log"
    log.parent.mkdir(parents=True, exist_ok=True)
    argv = [
        uv,
        "run",
        "--frozen",
        "--project",
        str(project),
        "kitsunox",
        "collect",
        "--data-dir",
        str(data),
        "--interval-minutes",
        str(interval_minutes),
        *retention,
    ]
    return _CollectJob(argv=argv, project=project, log=log, path=f"/usr/bin:/bin:{Path(uv).parent}")


# Unit-file settings parse values differently (systemd.service(5), systemd.exec(5)):
# ExecStart= has specifiers (`%`), variables (`$`) and C-style quoting; Environment= has
# specifiers and quoting but no variables; paths (WorkingDirectory=, append:) are taken
# literally apart from specifiers. `_collect_job` has already refused control characters.


def _systemd_exec_arg(value: str) -> str:
    escaped = value.replace("%", "%%").replace("$", "$$")
    if escaped and not any(c in escaped for c in " \t\"'\\;"):
        return escaped
    return _systemd_quoted(escaped)


def _systemd_quoted(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _systemd_path(path: Path) -> str:
    return str(path).replace("%", "%%")


def _print_summary(manifest: RunManifest, data_dir: Path) -> None:
    typer.echo(f"run:      {manifest.run_id}  ({data_dir / 'runs' / manifest.run_id})")
    typer.echo(
        f"window:   {manifest.window.start.isoformat()} .. {manifest.window.end.isoformat()}"
    )
    typer.echo(f"feed:     ({manifest.cursor_since}, {manifest.cursor_until}]")
    if manifest.chained_from:
        typer.echo(f"chained:  from {manifest.chained_from}")
    if manifest.window_covered is False and manifest.feed_start_estimate is not None:
        typer.echo(
            f"WARNING:  the feed range only reaches back to about "
            f"{manifest.feed_start_estimate.isoformat()}, "
            "after the window start. Releases before that are missed unless their package "
            "changed again. Use an earlier --since-seq or a larger --lookback-seq.",
            err=True,
        )
    typer.echo(f"packages: {manifest.packages_seen} seen")
    typer.echo(f"changes:  {manifest.change_count}")
    typer.echo(f"skipped:  {manifest.skipped_count}")
    popularity = manifest.popularity_mode.value
    if manifest.watchlist_id:
        popularity += f" ({manifest.watchlist_id})"
    typer.echo(f"popularity: {popularity}, failed lookups: {manifest.popularity_failures}")
