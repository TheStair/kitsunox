"""The isolated deployment's systemd system units (decision 0027).

`tools/deploy/install.sh` (run as root) installs the code read-only under `/opt/kitsunox`, gives
the data directories to the `kitsunox` system user, and writes these two units with
`kitsunox schedule system`. The service runs `kitsunox collect` hourly as that user, in a
sandbox systemd builds from the unit:

- the whole file system is read-only (`ProtectSystem=strict`) except the data directory and the
  paths given as writable (the reports clone, the NVMe cache directory); `/home`, `/root` and
  `/run/user` are hidden (`ProtectHome=yes`), so nothing the collector does can reach the
  reviewer's checkout, keys or shell configuration; `/tmp` is private. The data directory is
  required: without it systemd refuses to start the tick (`226/NAMESPACE`, a failed unit). The
  other writable paths are optional (`ReadWritePaths=-PATH`): a missing reports clone only
  fails the daily summaries' push (logged each tick), never the collection, and a missing
  NVMe directory is reported by the mount check below;
- it can't gain privileges (`NoNewPrivileges=yes`), make set-user-ID or set-group-ID files
  (`RestrictSUIDSGID=yes`), change kernel settings or cgroups, read the kernel log or load
  modules. `PrivateDevices=` is left off: Stage 4's process pool needs `/dev/shm` for its
  semaphores, and the unit couldn't be tried under it without root before the first install;
  the user owns no device nodes anyway;
- `UMask=0002` keeps every file it writes group-writable, so the reviewer (a member of the
  `kitsunox` group) can read everything and record verdicts in the same data directory;
- memory is capped below the VM's 16 GB (`MemoryHigh=11G`, `MemoryMax=13G`: the kernel kills a
  runaway tick before the machine runs out), CPU and I/O priority are low;
- it runs only when both data disks are mounted: without them a tick would fill the OS disk or
  lose its cache directory. `collect --require-mount PATH` checks each one first, and if one
  is missing it does nothing else and fails loudly: it records the tick as crashed (when the
  data directory itself is mounted), posts the same Discord alert as a crash, if a webhook is
  set, and exits 1, so the unit is `failed` (`systemctl --failed`). The check is in `collect`
  rather than in systemd: a `Condition...=` that fails is a silent skip, and an `Assert...=`
  leaves the unit inactive without starting anything that could record or alert. Ticks that
  never ran at all (the machine down, the SSD missing, a tick killed at `MemoryMax`) show up
  in the next tick's daily summary as missed ticks (`notify.missed_ticks`);
- it logs to the journal (`journalctl -u kitsunox-collect`; the reviewer reads it as a member of
  `adm` or `systemd-journal`), never to a file the service can write: systemd opens an
  `append:` file as root before it drops privileges, and follows symlinks, so a service that
  could replace its own log file with a link would have root append its output to any file
  on the host (a shell profile, a crontab). The journal is also capped in size.

The fetched packages are still only ever read as data (no stage runs package code); the unit is
a second wall, so that a bug in a parser or archive reader can't reach anything but the data.

Every value written into a unit is checked against a conservative pattern instead of being
quoted: a deployment path has no reason to hold spaces, quotes, `%` (a systemd specifier) or `$`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

from kitsunox.util.files import atomic_write

SERVICE_NAME: Final = "kitsunox-collect"
SYSTEM_UNIT_DIR: Final = Path("/etc/systemd/system")
# The layout `tools/deploy/install.sh` creates; the defaults of `kitsunox schedule system`.
EXECUTABLE: Final = Path("/opt/kitsunox/venv/bin/kitsunox")
DATA_DIR: Final = Path("/srv/kitsunox/data")
READ_WRITE: Final = (Path("/srv/kitsunox/reports"), Path("/mnt/nvme/kitsunox"))
MOUNTS: Final = (Path("/srv/kitsunox"), Path("/mnt/nvme"))
USER: Final = "kitsunox"
HOME: Final = Path("/var/lib/kitsunox")
ENV_FILE: Final = Path("/etc/kitsunox/env")
# The unit that mounts the ephemeral NVMe (`tools/deploy/kitsunox-nvme.service`); wanted, so a
# tick never starts before it, and harmless where it doesn't exist.
NVME_UNIT: Final = "kitsunox-nvme.service"
MEMORY_HIGH: Final = "11G"
MEMORY_MAX: Final = "13G"

_SAFE_PATH: Final = re.compile(r"/[A-Za-z0-9._+/-]*")
_SAFE_ARG: Final = re.compile(r"[A-Za-z0-9._+/=-]+")
_SAFE_NAME: Final = re.compile(r"[a-z_][a-z0-9_-]{0,31}")


class UnitValueError(ValueError):
    """A value that can't be written into a unit file as it is."""


@dataclass(frozen=True, slots=True)
class SystemService:
    """What the system service runs and may write. `retention` is the `--keep-*` options,
    written in full so the unit says exactly how long data is kept: a code update never changes
    retention by itself."""

    data_dir: Path = DATA_DIR
    executable: Path = EXECUTABLE
    read_write: tuple[Path, ...] = READ_WRITE
    mounts: tuple[Path, ...] = MOUNTS
    user: str = USER
    home: Path = HOME
    env_file: Path = ENV_FILE
    retention: tuple[str, ...] = field(default_factory=tuple)
    interval_minutes: int = 60

    @property
    def argv(self) -> tuple[str, ...]:
        mounts = [a for m in self.mounts for a in ("--require-mount", str(m))]
        return (
            str(self.executable),
            "collect",
            "--data-dir",
            str(self.data_dir),
            *mounts,
            *self.retention,
        )


def _path(value: Path) -> str:
    text = str(value)
    if not _SAFE_PATH.fullmatch(text) or "/../" in f"{text}/" or "//" in text:
        raise UnitValueError(f"not a plain absolute path: {text!r}")
    return text


def _name(value: str) -> str:
    if not _SAFE_NAME.fullmatch(value):
        raise UnitValueError(f"not a plain user name: {value!r}")
    return value


def _arg(value: str) -> str:
    if not _SAFE_ARG.fullmatch(value):
        raise UnitValueError(f"not a plain argument: {value!r}")
    return value


def system_units(service: SystemService) -> dict[str, str]:
    """The service and timer unit files, by file name. Raises `UnitValueError` for a value that
    would need quoting (see the module docstring)."""
    if service.interval_minutes < 10:
        raise UnitValueError("the interval must be at least 10 minutes")
    user = _name(service.user)
    exec_start = " ".join(_path(Path(a)) if i == 0 else _arg(a) for i, a in enumerate(service.argv))
    # The data directory is required; the other paths are optional (`-`: skipped if missing).
    writable = " ".join([_path(service.data_dir), *(f"-{_path(p)}" for p in service.read_write)])
    mounts = [_path(p) for p in service.mounts]
    header = "# Written by `kitsunox schedule system` (tools/deploy/install.sh, decision 0027).\n"
    unit = "".join(
        [
            header,
            "[Unit]\n",
            "Description=Kitsunox collection tick (isolated system service)\n",
            f"Wants=network-online.target {NVME_UNIT}\n",
            f"After=network-online.target {NVME_UNIT}\n",
            # Ordering only: `collect --require-mount` checks them, loudly (module docstring).
            *([f"RequiresMountsFor={' '.join(mounts)}\n"] if mounts else []),
            "\n",
            "[Service]\n",
            "Type=oneshot\n",
            f"User={user}\n",
            f"Group={user}\n",
            "UMask=0002\n",
            f"WorkingDirectory={_path(service.home)}\n",
            f"EnvironmentFile=-{_path(service.env_file)}\n",
            "Environment=PATH=/usr/bin:/bin\n",
            f"ExecStart={exec_start}\n",
            # Never `append:` a path the service can write (module docstring).
            "StandardOutput=journal\n",
            "StandardError=journal\n",
            f"SyslogIdentifier={SERVICE_NAME}\n",
            "Nice=10\n",
            "IOSchedulingClass=idle\n",
            f"MemoryHigh={MEMORY_HIGH}\n",
            f"MemoryMax={MEMORY_MAX}\n",
            "ProtectSystem=strict\n",
            "ProtectHome=yes\n",
            f"ReadWritePaths={writable}\n",
            "PrivateTmp=yes\n",
            "NoNewPrivileges=yes\n",
            "RestrictSUIDSGID=yes\n",
            "RestrictRealtime=yes\n",
            "LockPersonality=yes\n",
            "ProtectKernelTunables=yes\n",
            "ProtectKernelModules=yes\n",
            "ProtectKernelLogs=yes\n",
            "ProtectControlGroups=yes\n",
        ]
    )
    timer = (
        f"{header}"
        "[Unit]\n"
        "Description=Run the Kitsunox collection tick periodically\n"
        "\n"
        "[Timer]\n"
        "OnBootSec=5min\n"
        f"OnUnitActiveSec={service.interval_minutes}min\n"
        "AccuracySec=1min\n"
        "\n"
        "[Install]\n"
        "WantedBy=timers.target\n"
    )
    return {f"{SERVICE_NAME}.service": unit, f"{SERVICE_NAME}.timer": timer}


def write_units(units: dict[str, str], unit_dir: Path) -> list[tuple[Path, bool]]:
    """Write each unit whose content differs; (path, changed) for each."""
    unit_dir.mkdir(parents=True, exist_ok=True)
    written = []
    for name, content in units.items():
        path = unit_dir / name
        try:
            changed = path.read_text(encoding="utf-8") != content
        except FileNotFoundError:
            changed = True
        if changed:
            atomic_write(path, content.encode())
        written.append((path, changed))
    return written
