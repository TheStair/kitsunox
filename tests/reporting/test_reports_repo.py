"""Publishing daily summaries to the private reports repository: a local bare repository
stands in for GitHub."""

from __future__ import annotations

import shutil
import subprocess
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from conftest import make_report, report_entry
from kitsunox.core.models import Severity
from kitsunox.notify import TickRecord, append_tick
from kitsunox.reporting import reports_repo
from kitsunox.reporting.reports_repo import (
    COMMIT_MESSAGE,
    LATEST,
    ReportsRepoError,
    publish_daily,
    reports_repo_setting,
    run_git,
)

NOW = datetime(2026, 12, 17, 9, 30, tzinfo=UTC)
GIT = shutil.which("git")
pytestmark = pytest.mark.skipif(GIT is None, reason="git is not installed")


@pytest.fixture(autouse=True)
def hermetic_git(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """No user or system git configuration: no identity, no hooks, no signing from outside."""
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(tmp_path / "no-gitconfig"))
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    for name in (
        "GIT_AUTHOR_NAME",
        "GIT_AUTHOR_EMAIL",
        "GIT_COMMITTER_NAME",
        "GIT_COMMITTER_EMAIL",
    ):
        monkeypatch.delenv(name, raising=False)


def git(*args: str, cwd: Path | None = None) -> str:
    assert GIT is not None
    command = [GIT, "-c", "user.name=t", "-c", "user.email=t@t", *args]
    result = subprocess.run(  # noqa: S603 (a test's own fixed arguments)
        command, cwd=cwd, capture_output=True, text=True, check=True
    )
    return result.stdout


@pytest.fixture
def remote(tmp_path: Path) -> Path:
    path = tmp_path / "remote.git"
    git("init", "--quiet", "--bare", "-b", "main", str(path))
    return path


@pytest.fixture
def clone(tmp_path: Path, remote: Path) -> Path:
    path = tmp_path / "reports"
    git("clone", "--quiet", str(remote), str(path))
    return path


@pytest.fixture
def data(tmp_path: Path) -> Path:
    """Two days of ticks before today, and one report on the first."""
    root = tmp_path / "data"
    for started in (NOW - timedelta(days=2), NOW - timedelta(days=1), NOW - timedelta(hours=1)):
        run_id = f"{started:%Y%m%dT%H%M%SZ}-npm"
        append_tick(
            root / "state",
            TickRecord(started=started, minutes=20, run_id=run_id, versions=100, chained=True),
        )
    run_id = f"{NOW - timedelta(days=2):%Y%m%dT%H%M%SZ}-npm"
    report = make_report(run_id, report_entry(1, "evil-pkg", "1.0.0", 12, Severity.HIGH))
    path = root / "runs" / run_id / "report" / "report.json"
    path.parent.mkdir(parents=True)
    path.write_text(report.model_dump_json())
    return root


def remote_files(remote: Path) -> list[str]:
    return git("--git-dir", str(remote), "ls-tree", "-r", "--name-only", "main").split()


def test_writes_commits_and_pushes_the_days_not_yet_written(
    data: Path, clone: Path, remote: Path
) -> None:
    summary = publish_daily(data, clone, now=NOW)
    assert summary == (
        "wrote daily/2026-12-15.md, daily/2026-12-16.md and latest.md, committed; pushed"
    )
    assert remote_files(remote) == ["daily/2026-12-15.md", "daily/2026-12-16.md", LATEST]
    first = (clone / "daily" / "2026-12-15.md").read_text()
    assert first.startswith("# Kitsunox daily summary: 2026-12-15 (UTC)")
    assert "`evil-pkg@1.0.0`: score 12" in first
    assert (
        (clone / LATEST)
        .read_text()
        .startswith("# Kitsunox today so far: 2026-12-17 (UTC), as of 09:30 UTC")
    )
    log = git("--git-dir", str(remote), "log", "--format=%an <%ae>|%s", "main")
    assert log.strip() == f"Kitsunox <kitsunox@localhost>|{COMMIT_MESSAGE}"
    assert first.splitlines()[-1].startswith("<!-- kitsunox reports ")
    # A written day is not rewritten while its runs' reports stay the same; latest.md is, each
    # tick.
    before = (clone / "daily" / "2026-12-16.md").read_text()
    summary = publish_daily(data, clone, now=NOW + timedelta(minutes=60))
    assert summary == "wrote latest.md, committed; pushed"
    assert (clone / "daily" / "2026-12-16.md").read_text() == before
    # Nothing changed: no commit, the push is a no-op.
    assert publish_daily(data, clone, now=NOW + timedelta(minutes=60)) == (
        "wrote latest.md, nothing new to commit; pushed"
    )
    # A run of 12-16 whose report is written only after the day's file (a catch-up resumed the
    # next day): the day is rewritten with it.
    late = f"{NOW - timedelta(days=1):%Y%m%dT%H%M%SZ}-npm"
    report = make_report(late, report_entry(1, "late-pkg", "2.0.0", 15, Severity.HIGH))
    path = data / "runs" / late / "report" / "report.json"
    path.parent.mkdir(parents=True)
    path.write_text(report.model_dump_json())
    summary = publish_daily(data, clone, now=NOW + timedelta(minutes=120))
    assert summary == "wrote daily/2026-12-16.md (updated) and latest.md, committed; pushed"
    assert "`late-pkg@2.0.0`: score 15" in (clone / "daily" / "2026-12-16.md").read_text()
    assert "late-pkg" in git("--git-dir", str(remote), "show", "main:daily/2026-12-16.md")
    assert publish_daily(data, clone, now=NOW + timedelta(minutes=120)).endswith(
        "nothing new to commit; pushed"
    )


def test_a_failed_push_is_retried_on_the_next_tick(data: Path, clone: Path, remote: Path) -> None:
    moved = remote.with_name("away.git")
    remote.rename(moved)
    summary = publish_daily(data, clone, now=NOW)
    assert "committed; push FAILED (exit " in summary and summary.endswith("retried next tick")
    moved.rename(remote)
    assert publish_daily(data, clone, now=NOW + timedelta(hours=1)).endswith("; pushed")
    assert "daily/2026-12-15.md" in remote_files(remote)


def test_a_remote_that_moved_on_is_rebased_onto(
    data: Path, clone: Path, remote: Path, tmp_path: Path
) -> None:
    publish_daily(data, clone, now=NOW)
    other = tmp_path / "other"
    git("clone", "--quiet", str(remote), str(other))
    (other / "README.md").write_text("Daily summaries\n")
    git("add", "README.md", cwd=other)
    git("commit", "--quiet", "-m", "readme", cwd=other)
    git("push", "--quiet", "origin", "main", cwd=other)
    summary = publish_daily(data, clone, now=NOW + timedelta(hours=1))
    assert summary.endswith("pushed (rebuilt on the remote's new commits)")
    assert "README.md" in remote_files(remote)
    assert (clone / "README.md").read_text() == "Daily summaries\n"  # the work tree is clean
    assert git("status", "--porcelain", cwd=clone) == ""


def test_a_remote_edit_to_a_generated_file_never_wedges_the_push(
    data: Path, clone: Path, remote: Path, tmp_path: Path
) -> None:
    # Every tick rewrites latest.md: a rebase of the tick's commit onto a remote that changed
    # latest.md (or a day's file) conflicted, was aborted and conflicted again every tick.
    publish_daily(data, clone, now=NOW)
    other = tmp_path / "other"
    git("clone", "--quiet", str(remote), str(other))
    (other / LATEST).write_text("edited on GitHub\n")
    (other / "daily" / "2026-12-15.md").write_text("edited too\n")
    (other / "daily" / "notes.md").write_text("a file of someone else's\n")
    git("add", "--all", cwd=other)
    git("commit", "--quiet", "-m", "edit", cwd=other)
    git("push", "--quiet", "origin", "main", cwd=other)
    ours = (clone / "daily" / "2026-12-15.md").read_text()

    summary = publish_daily(data, clone, now=NOW + timedelta(hours=1))
    assert summary == "wrote latest.md, committed; pushed (rebuilt on the remote's new commits)"
    shown = git("--git-dir", str(remote), "show", f"main:{LATEST}")
    assert shown.startswith("# Kitsunox today so far: 2026-12-17 (UTC), as of 10:30 UTC")
    # The tool owns its generated files: its versions win; the rest of the remote stays.
    assert git("--git-dir", str(remote), "show", "main:daily/2026-12-15.md") == ours
    assert "daily/notes.md" in remote_files(remote)
    log = git("--git-dir", str(remote), "log", "--format=%s", "main").split("\n")
    assert log[:2] == [COMMIT_MESSAGE, "edit"]
    assert git("status", "--porcelain", cwd=clone) == ""
    # And it stays unwedged: the next ticks push normally.
    assert publish_daily(data, clone, now=NOW + timedelta(hours=2)).endswith("; pushed")
    git("pull", "--quiet", "--no-rebase", cwd=other)
    (other / LATEST).write_text("edited again\n")
    git("commit", "--quiet", "-am", "again", cwd=other)
    git("push", "--quiet", "origin", "main", cwd=other)
    assert publish_daily(data, clone, now=NOW + timedelta(hours=3)).endswith(
        "pushed (rebuilt on the remote's new commits)"
    )


def test_hooks_never_run(data: Path, clone: Path, tmp_path: Path) -> None:
    marker = tmp_path / "hook-ran"
    hook = clone / ".git" / "hooks" / "pre-commit"
    hook.write_text(f"#!/bin/sh\ntouch {marker}\nexit 1\n")
    hook.chmod(0o755)
    assert publish_daily(data, clone, now=NOW).endswith("pushed")
    assert not marker.exists()


def test_package_text_never_reaches_a_command_line(
    data: Path, clone: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[Sequence[str]] = []

    def recording(args: Sequence[str], timeout: float) -> subprocess.CompletedProcess[str]:
        seen.append(list(args))
        return run_git(args, timeout)

    publish_daily(data, clone, now=NOW, runner=recording)
    words = {word for args in seen for word in args}
    assert not any("evil-pkg" in word for word in words)
    assert all(args[:2] == ["-C", str(clone)] for args in seen)
    assert next(
        list(args[i : i + 2]) for args in seen for i in range(len(args)) if args[i] == "-m"
    ) == ["-m", COMMIT_MESSAGE]


def test_refuses_what_is_not_a_reports_clone(data: Path, clone: Path, tmp_path: Path) -> None:
    with pytest.raises(ReportsRepoError, match="not a directory"):
        publish_daily(data, tmp_path / "missing", now=NOW)
    plain = tmp_path / "plain"
    plain.mkdir()
    with pytest.raises(ReportsRepoError, match="not a git clone"):
        publish_daily(data, plain, now=NOW)
    (clone / "sub").mkdir()
    with pytest.raises(ReportsRepoError, match="not its top directory"):
        publish_daily(data, clone / "sub", now=NOW)
    (clone / "src" / "kitsunox").mkdir(parents=True)
    with pytest.raises(ReportsRepoError, match="code repository"):
        publish_daily(data, clone, now=NOW)
    assert not (clone / LATEST).exists()  # refused before writing anything


def test_never_the_code_checkout_itself(data: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    checkout = Path(reports_repo.__file__).resolve().parents[3]
    if not (checkout / ".git").exists():
        pytest.skip("not running from a git checkout")
    with pytest.raises(ReportsRepoError, match="code repository"):
        publish_daily(data, checkout, now=NOW)


def test_git_problems_hide_credentials_and_timeouts_raise(monkeypatch: pytest.MonkeyPatch) -> None:
    result = subprocess.CompletedProcess(
        ["git"], 128, "", "fatal: unable to access 'https://user:tok3n@github.com/x/y.git/'\n"
    )
    assert reports_repo.problem(result) == (
        "exit 128: fatal: unable to access 'https://***@github.com/x/y.git/'"
    )

    def slow(*args: object, **kwargs: object) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired("git", 1.0)

    monkeypatch.setattr(subprocess, "run", slow)
    with pytest.raises(ReportsRepoError, match="timed out"):
        run_git(["push"], 1.0)
    monkeypatch.setattr(shutil, "which", lambda name: None)
    with pytest.raises(ReportsRepoError, match="not installed"):
        run_git(["status"], 1.0)


def test_the_setting_comes_from_the_environment_or_dotenv(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    dotenv = tmp_path / ".env"
    assert reports_repo_setting(dotenv) is None
    dotenv.write_text("KITSUNOX_REPORTS_REPO=/srv/kitsunox/reports\n")
    assert reports_repo_setting(dotenv) == Path("/srv/kitsunox/reports")
    monkeypatch.setenv("KITSUNOX_REPORTS_REPO", str(tmp_path))
    assert reports_repo_setting(dotenv) == tmp_path
    # A `~user` that doesn't exist: pathlib raises RuntimeError, which escaped the tick.
    monkeypatch.setenv("KITSUNOX_REPORTS_REPO", "~no-such-user-kx/reports")
    with pytest.raises(ReportsRepoError, match="can't be expanded"):
        reports_repo_setting(dotenv)


def scripted(*codes: int) -> reports_repo.Runner:
    """A runner answering each git command with the next exit status (and "main" as output)."""
    left = list(codes)

    def run(args: Sequence[str], timeout: float) -> subprocess.CompletedProcess[str]:
        if not left:
            raise ReportsRepoError("git push timed out")
        return subprocess.CompletedProcess(list(args), left.pop(0), "main\n", "rejected\n")

    return run


@pytest.mark.parametrize(
    ("codes", "outcome"),
    [
        # push, symbolic-ref
        ((1, 1), "push FAILED (exit 1: rejected; not on a branch), retried next tick"),
        # push, symbolic-ref, fetch (the remote can't be reached)
        ((1, 0, 1), "push FAILED (exit 1: rejected), retried next tick"),
        # ..., merge-base 0: the remote didn't move, the push failed for another reason
        ((1, 0, 0, 0), "push FAILED (exit 1: rejected), retried next tick"),
        # ..., merge-base 1, reset fails
        ((1, 0, 0, 1, 1), "push FAILED (git reset failed: exit 1: rejected), retried next tick"),
        # ..., reset, add, diff (staged), config, commit, reset --hard, push fails again
        ((1, 0, 0, 1, 0, 0, 1, 0, 0, 0, 1), "push FAILED (exit 1: rejected), retried next tick"),
        ((1, 0, 0, 1, 0, 0, 1, 0, 0, 0), "push FAILED (git push timed out), retried next tick"),
    ],
)
def test_push_failures_never_raise(codes: tuple[int, ...], outcome: str, tmp_path: Path) -> None:
    assert reports_repo.push(reports_repo.Git(tmp_path, scripted(*codes))) == outcome
