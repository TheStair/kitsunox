"""The isolated deployment (decision 0027): the system units `kitsunox schedule system` writes,
and what can be checked of `tools/deploy/` without root."""

import base64
import hashlib
import os
import shutil
import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

from kitsunox.cli import RETENTION_OPTIONS, app
from kitsunox.core.run import DataDir
from kitsunox.deploy import SystemService, UnitValueError, mount_unit, system_units, write_units

runner = CliRunner()
DEPLOY = Path(__file__).resolve().parents[1] / "tools" / "deploy"
SCRIPTS = ("install.sh", "update.sh", "lib.sh", "kitsunox-nvme-mount")
BASH = shutil.which("bash") or "/bin/bash"


def unit_lines(text: str) -> list[str]:
    return [line for line in text.splitlines() if line and not line.startswith("#")]


def test_service_is_isolated_as_the_brief_says(tmp_path: Path) -> None:
    result = runner.invoke(app, ["schedule", "system", "--unit-dir", str(tmp_path)])
    assert result.exit_code == 0, result.output
    service = unit_lines((tmp_path / "kitsunox-collect.service").read_text())
    for line in (
        "Type=oneshot",
        "TimeoutStartSec=36h",  # a oneshot unit's default is none (decision 0047)
        "OOMPolicy=continue",  # the default ends the whole tick with a killed worker
        "User=kitsunox",
        "Group=kitsunox",
        "UMask=0002",
        "WorkingDirectory=/var/lib/kitsunox",
        "EnvironmentFile=-/etc/kitsunox/env",
        "ProtectSystem=strict",
        "ProtectHome=yes",
        # Every writable path optional (`-`): a missing one would stop the unit before
        # `collect` runs (226/NAMESPACE), and a missing data disk must reach `collect`.
        "ReadWritePaths=-/srv/kitsunox/data -/srv/kitsunox/reports -/mnt/nvme/kitsunox",
        "PrivateTmp=yes",
        "NoNewPrivileges=yes",
        "RestrictSUIDSGID=yes",
        "MemoryHigh=11G",
        "MemoryMax=13G",
        "Nice=10",
        "IOSchedulingClass=idle",
        # Ordered after the disks' mounts (and wanting them), never requiring them: a failed
        # `Requires=` skips the tick as a dependency failure, inactive and silent.
        "Wants=network-online.target kitsunox-nvme.service srv-kitsunox.mount mnt-nvme.mount",
        "After=network-online.target kitsunox-nvme.service srv-kitsunox.mount mnt-nvme.mount",
        "StandardOutput=journal",
        "StandardError=journal",
        "SyslogIdentifier=kitsunox-collect",
    ):
        assert line in service, line
    # systemd opens an `append:`/`file:` log as root and follows symlinks: the service must
    # never log to a path it can write, or it could have root append to any file.
    assert not any("append:" in line or "file:" in line for line in service)
    exec_start = next(line for line in service if line.startswith("ExecStart="))
    # A missing disk fails the tick loudly in collect (recorded, alerted, exit 1), never a
    # silent `Condition...=` skip.
    assert exec_start.startswith(
        "ExecStart=/opt/kitsunox/venv/bin/kitsunox collect --data-dir /srv/kitsunox/data "
        "--require-mount /srv/kitsunox --require-mount /mnt/nvme --interval-minutes 60 "
        "--funnel shadow --keep-days "
    )
    assert not any(line.startswith(("Condition", "Assert", "Requires")) for line in service)
    timer = unit_lines((tmp_path / "kitsunox-collect.timer").read_text())
    for line in ("OnBootSec=5min", "OnUnitActiveSec=60min", "WantedBy=timers.target"):
        assert line in timer, line
    # Each setting once: a repeated one would silently override or extend the first.
    keys = [line.split("=", 1)[0] for line in service if "=" in line]
    assert len(keys) == len(set(keys))


def test_every_retention_option_is_written(tmp_path: Path) -> None:
    result = runner.invoke(
        app,
        ["schedule", "system", "--unit-dir", str(tmp_path), "--keep-small-tarball-days", "20"],
    )
    assert result.exit_code == 0, result.output
    service = (tmp_path / "kitsunox-collect.service").read_text()
    # Defaults included, in a fixed order: a code update never changes retention by itself.
    expected = (
        "--keep-days 7 --keep-repo-days 1 --keep-packument-days 3 --keep-tarball-days 7 "
        "--keep-small-tarball-days 20\n"
    )
    assert expected in service
    assert [o for o, _ in RETENTION_OPTIONS] == expected.split()[::2]


def test_stage3_processes_are_written_only_when_not_one(tmp_path: Path) -> None:
    """`collect --stage3-processes` (decision 0041): a unit without it is the one written before
    the option, so it still runs if the code is rolled back past it."""
    for args, expected in (
        ([], None),
        (["--stage3-processes", "1"], None),
        (["--stage3-processes", "2"], "2"),
    ):
        unit_dir = tmp_path / str(len(args)) / (args[-1] if args else "none")
        result = runner.invoke(app, ["schedule", "system", "--unit-dir", str(unit_dir), *args])
        assert result.exit_code == 0, result.output
        service = unit_lines((unit_dir / "kitsunox-collect.service").read_text())
        exec_start = next(line for line in service if line.startswith("ExecStart="))
        if expected is None:
            assert "--stage3-processes" not in exec_start
        else:
            assert f"--funnel shadow --stage3-processes {expected} --keep-days " in exec_start
    for bad in (0, 9):
        with pytest.raises(UnitValueError, match="Stage 3"):
            system_units(SystemService(stage3_processes=bad))
    refused = runner.invoke(
        app, ["schedule", "system", "--unit-dir", str(tmp_path / "x"), "--stage3-processes", "9"]
    )
    assert refused.exit_code == 2
    # install.sh passes it on to `schedule system` (and checks it first).
    text = (DEPLOY / "install.sh").read_text()
    assert '"${keep[@]}" "${stage3[@]}"' in text and "--stage3-processes)" in text


def test_paths_and_names_that_would_need_quoting_are_refused(tmp_path: Path) -> None:
    for bad in ("/srv/da ta", "/srv/data%n", "/srv/$HOME", "relative", "/srv/../etc", "/a\nB=c"):
        with pytest.raises(UnitValueError):
            system_units(SystemService(data_dir=Path(bad)))
    with pytest.raises(UnitValueError):
        system_units(SystemService(user="Kitsunox x"))
    with pytest.raises(UnitValueError):
        system_units(SystemService(retention=("--keep-days", "7 8")))
    with pytest.raises(UnitValueError):
        system_units(SystemService(interval_minutes=5))
    result = runner.invoke(
        app, ["schedule", "system", "--unit-dir", str(tmp_path), "--read-write", "/srv/a b"]
    )
    assert result.exit_code == 2 and "refused" in result.output
    assert not list(tmp_path.iterdir())


def test_options_set_paths_user_and_interval(tmp_path: Path) -> None:
    result = runner.invoke(
        app,
        [
            "schedule",
            "system",
            "--unit-dir",
            str(tmp_path),
            "--data-dir",
            "/data/k",
            "--executable",
            "/usr/local/bin/kitsunox",
            "--read-write",
            "/data/reports",
            "--mount",
            "/data",
            "--user",
            "collector",
            "--home",
            "/var/lib/collector",
            "--interval-minutes",
            "30",
        ],
    )
    assert result.exit_code == 0, result.output
    service = unit_lines((tmp_path / "kitsunox-collect.service").read_text())
    assert "ReadWritePaths=-/data/k -/data/reports" in service
    assert "After=network-online.target kitsunox-nvme.service data.mount" in service
    assert any(
        "--data-dir /data/k --require-mount /data --interval-minutes 30 --funnel shadow "
        "--keep-days" in line
        for line in service
        if line.startswith("ExecStart=")
    )
    assert "User=collector" in service and "WorkingDirectory=/var/lib/collector" in service
    assert any(line.startswith("ExecStart=/usr/local/bin/kitsunox collect") for line in service)
    assert "OnUnitActiveSec=30min" in (tmp_path / "kitsunox-collect.timer").read_text()


@pytest.mark.parametrize(
    ("path", "unit"),
    [
        ("/srv/kitsunox", "srv-kitsunox.mount"),
        ("/mnt/nvme/", "mnt-nvme.mount"),
        ("/", "-.mount"),
        ("/a-b/./c+d/.e", "a\\x2db-c\\x2bd-.e.mount"),
        ("/.hidden", "\\x2ehidden.mount"),
    ],
)
def test_mount_unit_names_are_systemd_escaped(path: str, unit: str) -> None:
    assert mount_unit(Path(path)) == unit
    escape = shutil.which("systemd-escape")
    if escape is not None:
        found = subprocess.run(  # noqa: S603 - fixed argv
            [escape, "--path", "--suffix=mount", path], capture_output=True, text=True, check=True
        )
        assert found.stdout.strip() == unit


def test_units_are_rewritten_only_when_they_change(tmp_path: Path) -> None:
    units = system_units(SystemService())
    assert all(changed for _, changed in write_units(units, tmp_path))
    assert not any(changed for _, changed in write_units(units, tmp_path))
    command = ["schedule", "system", "--unit-dir", str(tmp_path / "cli")]
    assert runner.invoke(app, command).output.count("wrote ") == 2
    assert runner.invoke(app, command).output.count("unchanged ") == 2


@pytest.mark.skipif(not shutil.which("systemd-analyze"), reason="needs systemd-analyze")
def test_systemd_accepts_the_units(tmp_path: Path) -> None:
    executable = tmp_path / "kitsunox"
    executable.write_text("#!/bin/sh\n")
    executable.chmod(0o755)
    units = system_units(SystemService(executable=executable))
    paths = [path for path, _ in write_units(units, tmp_path / "units")]
    verify = subprocess.run(  # noqa: S603 - fixed argv, our own generated files
        ["systemd-analyze", "verify", *map(str, paths)],  # noqa: S607
        capture_output=True,
        text=True,
        check=False,
    )
    assert verify.returncode == 0, verify.stderr


# --- tools/deploy -----------------------------------------------------------------------------


@pytest.mark.parametrize("script", SCRIPTS)
def test_scripts_parse_and_are_strict(script: str) -> None:
    path = DEPLOY / script
    check = subprocess.run([BASH, "-n", str(path)], capture_output=True, text=True, check=False)  # noqa: S603
    assert check.returncode == 0, check.stderr
    if script != "lib.sh":  # sourced by the others
        assert "set -euo pipefail" in path.read_text()
        assert os.access(path, os.X_OK)


@pytest.mark.skipif(not shutil.which("shellcheck"), reason="needs shellcheck")
def test_scripts_are_shellcheck_clean() -> None:
    check = subprocess.run(  # noqa: S603
        ["shellcheck", "-x", *(str(DEPLOY / s) for s in SCRIPTS)],  # noqa: S607
        capture_output=True,
        text=True,
        check=False,
        cwd=DEPLOY.parents[1],
    )
    assert check.returncode == 0, check.stdout


@pytest.mark.skipif(os.geteuid() == 0, reason="checks the refusal to run without root")
@pytest.mark.parametrize("script", ["install.sh", "update.sh"])
def test_scripts_explain_themselves_and_need_root(script: str) -> None:
    path = str(DEPLOY / script)
    usage = subprocess.run([BASH, path, "--help"], capture_output=True, text=True, check=False)  # noqa: S603
    assert usage.returncode == 0 and usage.stdout.startswith("Usage: sudo tools/deploy/")
    args = (
        ["--repo", ".", "--ref", "main", "--uv", "uv", "--reviewer", "me"]
        if script == "install.sh"
        else ["main"]
    )
    refused = subprocess.run([BASH, path, *args], capture_output=True, text=True, check=False)  # noqa: S603
    assert refused.returncode == 1 and "run as root" in refused.stderr
    unknown = subprocess.run([BASH, path, "--bogus"], capture_output=True, text=True, check=False)  # noqa: S603
    assert unknown.returncode == 1 and "unknown" in unknown.stderr


def lib(tmp_path: Path, body: str) -> subprocess.CompletedProcess[str]:
    """`body` run after sourcing lib.sh, with the data directory and app clone in `tmp_path`."""
    script = (
        f'set -euo pipefail\n. "{DEPLOY}/lib.sh"\nDATA="{tmp_path}/data"\nAPP="{tmp_path}/app"\n'
    )
    return subprocess.run(  # noqa: S603
        [BASH, "-c", script + body], capture_output=True, text=True, check=False
    )


def test_the_script_lock_is_the_data_directory_lock(tmp_path: Path) -> None:
    # update.sh waits on the same lock `DataDir.lock` takes (flock), so code never changes
    # under a running tick, and a tick that starts meanwhile finds the directory busy.
    data = DataDir(tmp_path / "data")
    with data.lock():
        busy = lib(tmp_path, "take_data_lock 0\necho held")
    assert busy.returncode == 1 and "stayed busy" in busy.stderr
    free = lib(tmp_path, "take_data_lock 0\necho held")
    assert free.returncode == 0 and free.stdout.endswith("held\n")


def test_root_refuses_links_the_service_user_could_plant(tmp_path: Path) -> None:
    # The data directory is the service user's: a link there (say `logs` -> /etc/sudoers.d, or
    # `.lock` -> /etc/nologin) must never make root create, chown or chmod its target.
    (tmp_path / "data").mkdir()
    target = tmp_path / "target"
    target.mkdir()
    (tmp_path / "data" / ".lock").symlink_to(target / "created-by-root")
    planted = lib(tmp_path, "take_data_lock 0\necho held")
    assert planted.returncode == 1 and "symbolic link: refusing" in planted.stderr
    assert not (target / "created-by-root").exists()
    link = tmp_path / "link"
    link.symlink_to(target)
    refused = lib(tmp_path, f'not_a_link "{target}" && echo plain\nnot_a_link "{link}"')
    assert refused.stdout == "plain\n" and refused.returncode == 1
    text = (DEPLOY / "install.sh").read_text()
    assert 'not_a_link "$DATA"' in text and 'not_a_link "$1"' in text
    assert "$DATA/logs" not in text  # the service logs to the journal (no file it could swap)


def test_the_reviewer_is_never_told_to_trust_the_reports_clone() -> None:
    # The clone's .git/config and hooks are the service's to write: `safe.directory` would let
    # them run as the reviewer, who has sudo.
    for name in ("install.sh", "README.md"):
        text = (DEPLOY / name).read_text()
        assert "--add safe.directory" not in text, name
        assert "Never run git in" in text, name


@pytest.mark.skipif(not shutil.which("git"), reason="needs git")
def test_refs_resolve_branch_first_and_plain_refs_only(tmp_path: Path) -> None:
    source = tmp_path / "source"
    git = ["git", "-c", "user.name=t", "-c", "user.email=t@t", "-c", "init.defaultBranch=main"]
    subprocess.run([*git, "init", "-q", str(source)], check=True)  # noqa: S603
    for message in ("one", "two"):
        subprocess.run(  # noqa: S603
            [*git, "-C", str(source), "commit", "-q", "--allow-empty", "-m", message], check=True
        )
    subprocess.run([*git, "-C", str(source), "tag", "v1", "HEAD~1"], check=True)  # noqa: S603
    head = subprocess.run(  # noqa: S603
        [*git, "-C", str(source), "rev-parse", "HEAD", "v1^{commit}"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.split()
    clone = ["git", "clone", "-q", "--no-checkout", str(source), str(tmp_path / "app")]
    subprocess.run(clone, check=True)  # noqa: S603
    found = lib(
        tmp_path, "fetch_code\nresolve_ref main\nresolve_ref v1\nresolve_ref nope || echo none"
    )
    assert found.returncode == 0, found.stderr
    assert found.stdout.split() == [head[0], head[1], "none"]
    refs = lib(
        tmp_path,
        "for r in main v1.0 feature/x -main 'a b' a..b '$(id)'; do\n"
        '  valid_ref "$r" && echo "$r"\n'
        "done; true",
    )
    assert refs.stdout.split() == ["main", "v1.0", "feature/x"]


def test_nvme_script_hands_the_cache_to_the_service_user() -> None:
    text = (DEPLOY / "kitsunox-nvme-mount").read_text()
    assert "azureuser" not in text
    # Root never follows the cache path, which the kitsunox user can replace with a link:
    # `install -d` there would chown and chmod the link's target (any directory on the host).
    assert 'install -d -o kitsunox -g kitsunox -m 2775 "$base"' in text
    assert (
        'refuse_link "$cache"' in text and "install -d" not in text.split('refuse_link "$cache"')[1]
    )
    assert 'runuser -u kitsunox -- mkdir -- "$cache"' in text
    assert 'chown -h kitsunox:kitsunox -- "$cache"' in text
    assert 'runuser -u kitsunox -- chmod 2775 -- "$cache"' in text
    unit = (DEPLOY / "kitsunox-nvme.service").read_text()
    assert "ExecStart=/usr/local/sbin/kitsunox-nvme-mount" in unit


def test_known_hosts_pins_githubs_published_keys() -> None:
    # The SHA-256 fingerprints GitHub publishes (docs: "GitHub's SSH key fingerprints").
    published = {
        "ssh-ed25519": "+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU",
        "ecdsa-sha2-nistp256": "p2QAMXNIC1TJYWeIOttrVc98/R1BUFWu3/LiyKgUfQM",
        "ssh-rsa": "uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s",
    }
    found = {}
    for line in (DEPLOY / "github_known_hosts").read_text().splitlines():
        host, kind, key = line.split()
        assert host == "github.com"
        digest = hashlib.sha256(base64.b64decode(key)).digest()
        found[kind] = base64.b64encode(digest).decode().rstrip("=")
    assert found == published


def test_install_writes_units_that_match_its_layout() -> None:
    # The units come from the deployed `kitsunox schedule system`: install.sh hands it the
    # optional writable paths and the disks `collect --require-mount` checks.
    text = (DEPLOY / "install.sh").read_text()
    assert (
        '--read-write "$reports" --read-write "$nvme" --mount /srv/kitsunox --mount /mnt/nvme'
        in (text)
    )
    # A missing reports clone is a warning, not a failed install, and no longer fails ticks.
    assert "daily summaries fail (logged each tick) until it is" in text


def test_install_writes_the_env_file_the_service_reads() -> None:
    text = (DEPLOY / "install.sh").read_text()
    # The service reads /etc/kitsunox/env; the reports clone is pushed with the deploy key only.
    assert 'set_env KITSUNOX_REPORTS_REPO "KITSUNOX_REPORTS_REPO=$reports"' in text
    assert "-o IdentitiesOnly=yes" in text
    assert "UserKnownHostsFile=/etc/kitsunox/known_hosts" in text
    assert 'chmod 0400 "$key"' in text and '-m 0640 /dev/null "$env_file"' in text
