"""Publish the daily summaries (`reporting/daily.py`) to a private git repository: `collect`'s
last, best-effort step when `KITSUNOX_REPORTS_REPO` (environment or `.env`) names a clone
(decision 0026).

Each tick writes `daily/YYYY-MM-DD.md` for every complete UTC day (of the last
`BACKFILL_DAYS`) whose file isn't in the clone yet, rewrites a written day whose runs' reports
changed since (a report written late: a catch-up, a run whose stages were skipped for disk, a
rebuilt report; each file ends with a fingerprint of them, `daily.reports_fingerprint`),
rewrites `latest.md` with today so far,
then `git add`, `git commit` with a fixed message and `git push origin HEAD`. A push that
fails is logged and happens on the next tick (the commits wait in the clone). One refused
because the remote moved on (someone edited the repository on GitHub, another clone pushed)
is rebuilt on the remote's history, never merged or rebased: the tool owns `latest.md` and
`daily/`, so its versions of them are committed over the remote's and everything else the
remote holds is kept (`push`). A remote edit to a generated file therefore never wedges the
push.

Like the Discord summary this is output, not input: it never affects a run. Git runs as a
subprocess with an argument list, never a shell, and nothing from a package ever reaches a
command line: the message is fixed and the paths are dates. Hooks are switched off
(`core.hooksPath=/dev/null`), signing too, prompts can't block (`GIT_TERMINAL_PROMPT=0`, no
ssh askpass, no controlling terminal, no stdin) and each command has a timeout.
`GIT_SSH_COMMAND` (the deploy key) comes from the environment or `.env`. Reports must never
go into the code repository, so a clone holding `src/kitsunox/` is refused."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

from kitsunox.notify import read_ticks
from kitsunox.reporting.daily import complete_days, day_inputs, render_daily, reports_fingerprint
from kitsunox.util.env import DOTENV, env_value
from kitsunox.util.files import atomic_write

REPORTS_REPO_ENV: Final = "KITSUNOX_REPORTS_REPO"
DAILY_DIR: Final = "daily"
LATEST: Final = "latest.md"
COMMIT_MESSAGE: Final = "Kitsunox daily summary"
BACKFILL_DAYS: Final = 7  # complete days looked back on; the tick log holds 14
GIT_TIMEOUT: Final = 120.0  # seconds, per git command
COMMITTER: Final = ("Kitsunox", "kitsunox@localhost")  # when the clone has no identity
# The last line of a day's file: what its runs' reports were when it was written.
FINGERPRINT: Final = "<!-- kitsunox reports {} -->"
_SECRET_IN_URL: Final = re.compile(r"(\w+://)[^/@\s]+@")

type Runner = Callable[[Sequence[str], float], subprocess.CompletedProcess[str]]


class ReportsRepoError(Exception):
    """The clone can't be used, or a git step other than the push failed."""


def reports_repo_setting(dotenv: Path = DOTENV) -> Path | None:
    """`KITSUNOX_REPORTS_REPO` from the environment or `.env`, if set. Raises
    `ReportsRepoError` for a value that can't be a path here (a `~user` that doesn't exist, or
    `~` with no home directory)."""
    value = env_value(REPORTS_REPO_ENV, dotenv)
    if not value:
        return None
    try:
        return Path(value).expanduser()
    except RuntimeError as exc:  # pathlib: "Could not determine home directory"
        raise ReportsRepoError(f"{REPORTS_REPO_ENV} can't be expanded ({exc})") from exc


def run_git(args: Sequence[str], timeout: float) -> subprocess.CompletedProcess[str]:
    """`git <args>`: no shell, no stdin, no terminal, a timeout. Raises `ReportsRepoError`
    if git is missing or the command times out."""
    git = shutil.which("git")
    if git is None:
        raise ReportsRepoError("git is not installed")
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["SSH_ASKPASS_REQUIRE"] = "never"
    # Only when one is given: setting it would override a clone's `core.sshCommand`.
    ssh = env.get("GIT_SSH_COMMAND") or env_value("GIT_SSH_COMMAND")
    if ssh:
        env["GIT_SSH_COMMAND"] = ssh
    try:
        return subprocess.run(  # noqa: S603 (an argument list of fixed words, dates and paths)
            [git, *args],
            capture_output=True,
            stdin=subprocess.DEVNULL,
            text=True,
            timeout=timeout,
            env=env,
            check=False,
            start_new_session=True,  # no controlling terminal for ssh to prompt on
        )
    except subprocess.TimeoutExpired as exc:
        raise ReportsRepoError(f"git {args[-1] if args else ''} timed out") from exc


class Git:
    """Git commands in one clone, hooks and signing off."""

    def __init__(self, repo: Path, runner: Runner = run_git) -> None:
        self.repo = repo
        self._runner = runner

    def run(self, *args: str, timeout: float = GIT_TIMEOUT) -> subprocess.CompletedProcess[str]:
        options = ("-c", "core.hooksPath=/dev/null", "-c", "commit.gpgsign=false")
        return self._runner(["-C", str(self.repo), *options, *args], timeout)

    def check(self, *args: str) -> str:
        """Run, and raise `ReportsRepoError` unless it succeeds. Its standard output."""
        result = self.run(*args)
        if result.returncode != 0:
            raise ReportsRepoError(f"git {args[0]} failed: {problem(result)}")
        return result.stdout


def problem(result: subprocess.CompletedProcess[str]) -> str:
    """Exit status and git's last line of complaint, with any credentials in a URL hidden."""
    lines = [line.strip() for line in (result.stderr or "").splitlines() if line.strip()]
    last = _SECRET_IN_URL.sub(r"\1***@", lines[-1])[:200] if lines else "no message"
    return f"exit {result.returncode}: {last}"


def check_clone(git: Git) -> Path:
    """The clone's top directory. Refuses a path that isn't the top of a git work tree, and
    the code repository (reports must never go there)."""
    if not git.repo.is_dir():
        raise ReportsRepoError(f"{REPORTS_REPO_ENV} is not a directory")
    top = git.run("rev-parse", "--show-toplevel")
    if top.returncode != 0:
        raise ReportsRepoError(f"{REPORTS_REPO_ENV} is not a git clone ({problem(top)})")
    root = Path(top.stdout.strip()).resolve()
    if root != git.repo.resolve():
        raise ReportsRepoError(f"{REPORTS_REPO_ENV} is inside a clone, not its top directory")
    if (root / "src" / "kitsunox").exists() or root == _code_checkout():
        raise ReportsRepoError(f"{REPORTS_REPO_ENV} is the code repository: refused")
    return root


def _code_checkout() -> Path:
    """The checkout this module runs from (`<checkout>/src/kitsunox/reporting/`)."""
    return Path(__file__).resolve().parents[3]


def publish_daily(data_root: Path, repo: Path, *, now: datetime, runner: Runner = run_git) -> str:
    """Write the due summaries into `repo`, commit and push. The log line; a failed push is
    part of it (retried next tick). Raises `ReportsRepoError` for anything else."""
    git = Git(repo, runner)
    root = check_clone(git)
    ticks = read_ticks(data_root / "state")
    today = now.astimezone(UTC).date()
    written = []
    for day in complete_days(ticks, today, back=BACKFILL_DAYS):
        path = root / DAILY_DIR / f"{day:%Y-%m-%d}.md"
        mark = FINGERPRINT.format(reports_fingerprint(data_root, day))
        update = path.exists()
        if update and _last_line(path) == mark:
            continue  # written, and none of its runs' reports changed since
        text = render_daily(day_inputs(data_root, day, ticks)) + f"\n{mark}\n"
        atomic_write(path, text.encode())
        written.append(f"{path.name} (updated)" if update else path.name)
    latest = render_daily(day_inputs(data_root, today, ticks, as_of=now), as_of=now)
    atomic_write(root / LATEST, latest.encode())
    paths = owned_paths(root)
    wrote = f"wrote {', '.join(f'{DAILY_DIR}/{n}' for n in written)} and" if written else "wrote"
    summary = f"{wrote} {LATEST}"
    summary += ", committed" if commit(git, paths) else ", nothing new to commit"
    return f"{summary}; {push(git, paths)}"


def owned_paths(root: Path) -> list[str]:
    """The paths this tool writes and owns in the clone: `latest.md` and `daily/`."""
    return [LATEST, *((DAILY_DIR,) if (root / DAILY_DIR).is_dir() else ())]


def commit(git: Git, paths: Sequence[str]) -> bool:
    """Stage `paths` as they are in the work tree and commit them, if that changes anything;
    whether it committed. A file missing from the work tree is never staged as deleted (the
    tool deletes nothing; a day someone added on the remote stays). Raises `ReportsRepoError`
    if git fails."""
    git.check("add", "--ignore-removal", "--", *paths)
    staged = git.run("diff", "--cached", "--quiet")
    if staged.returncode not in (0, 1):
        raise ReportsRepoError(f"git diff failed: {problem(staged)}")
    if staged.returncode == 0:
        return False
    identity: tuple[str, ...] = ()
    if git.run("config", "user.email").returncode != 0:
        name, email = COMMITTER
        identity = ("-c", f"user.name={name}", "-c", f"user.email={email}")
    # The index, not `-- paths`: a commit with paths takes them from the work tree, and would
    # delete a file the remote added there (`push`).
    git.check(*identity, "commit", "--quiet", "--no-verify", "-m", COMMIT_MESSAGE)
    return True


def _last_line(path: Path) -> str:
    try:
        lines = path.read_text(errors="replace").splitlines()
    except OSError:
        return ""
    return lines[-1] if lines else ""


def push(git: Git, paths: Sequence[str] = (LATEST, DAILY_DIR)) -> str:
    """Push. If the push is refused because the remote moved on (an edit on GitHub, another
    clone's push), rebuild on top of it: take the remote's history and commit this clone's
    versions of the files it owns (`paths`) over it, then push again. The work tree already
    holds those versions, so no merge or rebase is ever needed and a remote change to
    `latest.md` or a day's file can't wedge the push (it once could: `pull --rebase` hit the
    same conflict every tick, since every tick rewrites `latest.md`). Anything else the remote
    holds is kept. Never raises: a push that fails is retried on the next tick, the commits
    waiting in the clone."""
    try:
        first = git.run("push", "--quiet", "origin", "HEAD")
        if first.returncode == 0:
            return "pushed"
        branch = git.run("symbolic-ref", "--quiet", "--short", "HEAD")
        if branch.returncode != 0:
            return f"push FAILED ({problem(first)}; not on a branch), retried next tick"
        name = branch.stdout.strip()
        remote = f"refs/remotes/origin/{name}"
        fetched = git.run("fetch", "--quiet", "--no-tags", "origin", f"+refs/heads/{name}:{remote}")
        if fetched.returncode != 0:  # unreachable, or no access: nothing to rebuild on
            return f"push FAILED ({problem(first)}), retried next tick"
        moved = git.run("merge-base", "--is-ancestor", remote, "HEAD")
        if moved.returncode != 1:  # 0: the remote has nothing this clone lacks
            return f"push FAILED ({problem(first)}), retried next tick"
        # The remote's commits become this branch's history; the index takes the remote's
        # tree, while the work tree keeps this clone's files, which are then committed over it.
        git.check("reset", "--quiet", "--mixed", remote)
        commit(git, paths)
        # Check out what the remote added or changed besides (a README): the work tree then
        # matches the commit, so the next tick starts clean.
        git.check("reset", "--quiet", "--hard", "HEAD")
        second = git.run("push", "--quiet", "origin", "HEAD")
        if second.returncode == 0:
            return "pushed (rebuilt on the remote's new commits)"
        return f"push FAILED ({problem(second)}), retried next tick"
    except ReportsRepoError as exc:  # a timeout, or a step of the rebuild failed
        return f"push FAILED ({exc}), retried next tick"
