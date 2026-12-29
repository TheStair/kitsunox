# 0027: Isolated deployment and storage tiers

**Date:** 2026-12-17
**Status:** Accepted (the owner's step 2 brief, item W6). Scripts written and tested without
root; the first install is run by the coordinator.
**Builds on:** [0006](0006-scheduled-collection-and-retention.md) (the hourly tick, the data-dir
lock), [0023](0023-retention-by-data-class.md) (retention by data class),
[0025](0025-sqlite-caches.md) (caches in SQLite on the NVMe),
[0026](0026-daily-summaries-in-a-private-reports-repository.md) (the reports repository).
**Code:** `tools/deploy/` (`install.sh`, `update.sh`, `lib.sh`, the NVMe mount script and unit,
the pinned GitHub host keys, README), `src/kitsunox/deploy.py` and `kitsunox schedule system`
(the system units).

## Context

Until now the collector ran as the reviewer (`azureuser`): a systemd user timer started
`uv run` in the reviewer's live checkout, and the process could read and write everything that
user can: their home, the code it was running, their SSH keys and git credentials, the dev
worktree. Kitsunox never runs package code, but it parses hostile input all day (tarballs,
packuments, repository archives, JavaScript through tree-sitter), and a bug in any parser or
archive reader runs with those rights. The code it runs could also be changed underneath a tick
by ordinary work in the checkout.

The machine is a 2 vCPU / 16 GB Azure VM with three disks of very different worth:

| Disk | Size | Survives | Holds |
|---|---|---|---|
| OS disk | 30 GB | yes | the system, code, units, secrets |
| SSD, `/srv/kitsunox` | 1 TB | yes | the data directory and the reports clone |
| Ephemeral NVMe, `/mnt/nvme` | 110 GB | **no**: wiped when Azure deallocates the VM | Stage 2/3 caches |

Measured over the first 8.5 hours of live runs (brief): 16.5 GB of compressed tarballs, 5.3 GB
of packuments, 21.5 GB of GitHub archives, ~220 MB per hourly run directory, and 7 GB of Stage
2/3 cache in millions of tiny files.

## Decision

**A system user runs the collector from read-only code** (`tools/deploy/install.sh`):

- a `kitsunox` system user and group (no login shell, home `/var/lib/kitsunox`); the reviewer
  is added to the group;
- the code is a root-owned clone in `/opt/kitsunox/app` and a root-owned environment in
  `/opt/kitsunox/venv`, built with `uv sync --frozen --no-dev --no-editable --compile-bytecode`
  on uv's own Python (`/opt/kitsunox/python`). Not editable: the environment holds a copy of
  the code, so nothing the collector or the reviewer does to a checkout changes what runs;
- a **system** service and timer (`kitsunox schedule system`), hourly as before, as
  `User=kitsunox` with `UMask=0002`, `ProtectSystem=strict` (everything read-only except the
  data directory, the reports clone and the NVMe directory), `ProtectHome=yes` (no `/home`, so
  no reviewer keys, checkouts or credentials), `PrivateTmp=yes`,
  `NoNewPrivileges=yes`, `RestrictSUIDSGID=yes`, the kernel protections, `MemoryHigh=11G` /
  `MemoryMax=13G` (the 16 GB VM has no swap: a runaway tick is throttled, then killed, before the
  machine goes down), `Nice=10`, `IOSchedulingClass=idle`, and it runs only when both data
  disks are mounted (`Wants=`/`After=` on their mount units for ordering, never `Requires=`;
  `collect --require-mount` for the check: a missing disk fails the tick loudly, see "A
  missing disk is loud" below); it logs to the journal (`journalctl -u kitsunox-collect`),
  not to `data/logs/collect.log` as the brief asked: see "Root never follows the service's
  paths" below. Every writable path is optional
  (`ReadWritePaths=-/srv/kitsunox/data -/srv/kitsunox/reports -/mnt/nvme/kitsunox`), so a
  missing reports clone costs the daily push, never the collection, and a missing data disk
  reaches `collect`'s check instead of stopping the unit first (`226/NAMESPACE`);
- secrets move from the reviewer's `.env` to `/etc/kitsunox/env` (`root:kitsunox` 0640), read
  by systemd (`EnvironmentFile=`). The reports clone pushes over SSH with a deploy key that can
  write to that repository only (`/etc/kitsunox/reports_deploy_key`, `kitsunox` 0400), with
  `IdentitiesOnly=yes` and GitHub's host keys pinned (`/etc/kitsunox/known_hosts`,
  `StrictHostKeyChecking=yes`). No GitHub token is used for pushing.

**The reviewer shares the data through the group.** The three data paths belong to
`kitsunox:kitsunox`; directories are group-writable and setgid, so new files stay in the group,
and the service's `UMask=0002` keeps what it writes group-writable. The reviewer reads
everything and records verdicts in the same directory, as before. Three files were created
with a fixed `0644` and would have locked the reviewer out; they now follow the umask like
every other file: the data directory's `.lock`, the verdict log, and the SQLite caches
(SQLite creates a database and its `-wal`/`-shm` files `0644`; `util/sqlite_cache.connect` now
creates the file first). The service can't make set-group-ID files itself, but a directory
created inside a setgid directory inherits the bit from the kernel, which
`RestrictSUIDSGID=` doesn't block.

**Root never follows the service's paths** (review of step 2). The service owns the data
directory, the reports clone and `/mnt/nvme/kitsunox`, so a compromised tick could put a
symbolic link anywhere in them, and anything root does there would act on the link's target:

- an `append:` log file is opened by systemd as root, before privileges are dropped, and links
  are followed (checked with systemd 255 on this VM): `collect.log` linked to `/root/.bashrc`
  would have root append the tick's output, some of it chosen by the attacker, there. So the
  unit logs to the journal (`StandardOutput=journal`; a test refuses `append:` and `file:`),
  which is also capped in size, unlike a file on the OS disk;
- `install -d -o kitsunox -m 2775 PATH` as root follows a link at PATH and chowns and chmods
  its target (checked with coreutils 9.4): the NVMe script did this at every boot for
  `/mnt/nvme/kitsunox/cache` (a link to `/home/azureuser` would have handed the reviewer's
  home to `kitsunox`), and `install.sh` for `data/logs`. Now a link is refused (`not_a_link`,
  `refuse_link`), the cache directory is created and its mode set as `kitsunox` (who can change
  only its own files) and its owner set with `chown -h`; `data/logs` isn't touched;
- the data lock is created as `kitsunox` and opened read-only by root (a tick may still run
  while the scripts wait for it, and could swap the file for a link);
- the reviewer never runs git in the reports clone. Its `.git/config` and hooks are the
  service's to write, and git runs what they name (`core.fsmonitor`, `core.pager`, hooks) as
  the user running git. Git refuses another user's repository for exactly that reason
  (`safe.directory`), so the README says to read the summaries on GitHub, in a clone of one's
  own, or as plain files.

**A missing disk is loud** (ultrareview of PR #1). The unit first had
`ConditionPathIsMountPoint=` for both disks: a failed condition is a silent skip (the unit
is not failed, nothing is posted, and every alert path lives inside `collect`). An
`Assert...=` fails the start but leaves the unit inactive, without running anything that
could record or alert, and an `OnFailure=` unit would need its own alert command and state.
The simplest design that is never silent: `kitsunox schedule system` passes each mount to
`collect --require-mount PATH`, which checks them before anything else. If one is missing it
does nothing else, records the tick as crashed (`not mounted: PATH`) when the data directory's
own disk is there, posts the crash alert (at most once a day) if a webhook is set, and exits 1,
so the unit is `failed` (`systemctl --failed`). The data directory on a missing disk can't be
written at all (it would land on the OS disk under the mount point); then the alert goes out
every tick, with no state to rate-limit it.

*Follow-up (verification of those fixes).* That only works if systemd starts `collect` when a
disk is missing, and the first version of the fix didn't for the SSD, the disk that matters
most. `RequiresMountsFor=/srv/kitsunox` turns into `Requires=srv-kitsunox.mount` because the
SSD has an fstab entry (`nofail`, `x-systemd.device-timeout=60`; the NVMe has none, so it got
only `After=`): with the SSD absent the mount job times out, the tick's start job fails as a
dependency, `collect` never runs, and the unit is left `inactive` with `Result=success`, not
`failed` and not in `systemctl --failed` (reproduced with a user-manager unit that requires a
failing one). And the required `ReadWritePaths=/srv/kitsunox/data` would have failed it with
`226/NAMESPACE` before `collect` anyway. Now the unit only `Wants=` and is ordered `After=`
each disk's mount unit (named as `systemd-escape --path --suffix=mount` names it): a tick
waits for a mount in progress, asks for it again if the disk is back, and runs whether it
mounted or not (checked: a unit that wants a failing one still runs, and fails on its own exit
code). A mount unit that doesn't exist (`/mnt/nvme`, mounted by the script) is ignored. Every
writable path is optional (`-`), so the missing SSD reaches `collect --require-mount`, which
posts the alert (data directory on the missing disk: every tick) and exits 1. An `OnFailure=`
unit would not have helped: it doesn't fire on a dependency failure.

**A tick has a time limit** (2026-12-29, [0047](0047-stage4-memory-and-stall-guard.md)):
`TimeoutStartSec=36h`. Between `MemoryHigh` and `MemoryMax` the kernel only throttles, and one
tick stayed there for 47 hours. And `OOMPolicy=continue`: a worker killed for memory fails its
stage, not the whole tick. A tick that was killed is recorded and alerted by the next one.

Ticks that never ran or never recorded (a tick killed at `MemoryMax`, the machine down, the
data directory busy, the SSD missing without a webhook) are noticed without a webhook too:
the daily summaries (`latest.md`, each day's file, `kitsunox report daily`) and the Discord
summary name every gap between one recorded tick's end and the next one's start longer than
the schedule's interval plus 30 minutes (`notify.missed_ticks`, `MISSED_TICK_SLACK`). The
interval is the one the unit was written with: every `schedule` command passes
`collect --interval-minutes N`, and each tick records it, so a 2-hour timer's ordinary gaps
are not reported as missed (a fixed 90 minutes did, every day). Hourly records leave the field
out, so code from before it still reads the log after a rollback. `kitsunox report daily` for
today leaves out the time since the last recorded tick while the data directory's lock is
held (a tick still running records itself only when it ends; a 2.5-hour catch-up read as
missed ticks), and says so. It sees the lock in `/proc/locks` without taking it: even a
moment's lock could make a tick that starts then skip.

**One collector at a time.** The install stops if the reviewer's old user timer is still on,
unless `--uninstall-user-timer` disables it; then it waits for the data lock, so a tick the old
timer started finishes first. Code updates (`update.sh REF`) also take the data lock (the same
`flock` `DataDir.lock` takes: a test holds one and checks the other waits), so a tick never
runs half-updated code; a build that doesn't run is rolled back to the previous commit.

**Retention is written into the unit.** `kitsunox schedule system` writes all five `--keep-*`
options, defaults included: deleting data is a deployment decision, and a code update that
changed a default must not shorten what is kept without anyone deciding it.

**Storage tiers**, by what losing the data would cost:

| Tier | Where | What | If lost |
|---|---|---|---|
| Code and configuration | OS disk: `/opt/kitsunox`, `/etc/kitsunox`, units | the deployed commit, uv's Python, secrets | redeploy (`install.sh`) |
| Evidence and state | SSD: `/srv/kitsunox/data` | blobs (by data class, decision 0023), runs, reports, ledgers, labels, verdicts, `state/` | lost evidence: kept on the durable 1 TB disk |
| Results for the owner | SSD: `/srv/kitsunox/reports` | the private reports clone (decision 0026) | re-cloned; GitHub keeps the history |
| Pure caches | NVMe: `/mnt/nvme/kitsunox/cache` (`data/cache` links there) | Stage 2/3 SQLite caches (decision 0025) | recomputed; a missing or damaged database is a miss |

The OS disk holds nothing that grows: a full OS disk crashed the VM twice (2026-11-03), so the
collector can't write there at all (`ProtectSystem=strict`). The NVMe holds only what is safe
to lose, since Azure wipes it on deallocation; the mount script formats it only when it has no
signature at all and now hands `/mnt/nvme/kitsunox` to `kitsunox` on every boot.

## Options considered

- **Keep the user timer, tighten the user unit.** A user service gets only part of systemd's
  sandboxing, can't hide the home its own code lives in, and would still run with the
  reviewer's rights and credentials. Rejected.
- **A container (Docker or podman).** Strong isolation, but another runtime to maintain on a
  2 vCPU VM, image builds for every update, and volume permissions that come back to the
  same user/group question. systemd's sandbox gives what is needed here with nothing new to
  install. Kept as an option if Kitsunox ever runs package code again (it doesn't: decision
  0022).
- **`DynamicUser=yes`.** A fresh UID on each run with state in `StateDirectory=`; but the data
  lives on its own disk and must stay readable by the reviewer, which a dynamic user makes
  awkward. A fixed system user is simpler and the same strength here.
- **Editable install from the clone.** Cheaper updates, but then changing the clone changes
  the running code, and a half-finished checkout could be imported mid-tick. Rejected for
  `--no-editable` plus the data lock.
- **An HTTPS token for the reports push.** A token can usually do much more than write one
  repository, and it would sit in the environment of a process that parses malware. A deploy
  key is limited to that repository by GitHub.

## Consequences

- The collector can no longer read the reviewer's home, change its own code, or write outside
  the three data paths (and `/tmp`, private to it).
- The reviewer must be in the `kitsunox` group (from their next login) and keep the umask at
  `0002` when writing in the data directory, and must not run git in the reports clone (never
  a `safe.directory` entry for it). The README lists this.
- Logs are in the journal: `journalctl -u kitsunox-collect` (the reviewer is in `adm`). The
  Discord summary's footer names both places.
- The reviewer's group can read `/etc/kitsunox/env` (the GitHub token, the Discord webhook);
  that user is the owner and has sudo anyway. The deploy key is readable by `kitsunox` only.
- `install.sh` is idempotent and is how units, retention or the reviewer change; `update.sh`
  changes code only. The ultrareview fixes changed the unit (`--require-mount`,
  `--interval-minutes`, optional writable paths, `Wants=`/`After=` on the mounts instead of
  `RequiresMountsFor=`): deploying them takes `install.sh`, not only `update.sh`. Old units
  keep working with the new code (they pass no `--require-mount`), with the old silent skip.
- A `kitsunox rescore` by the reviewer creates `before-rescore/` group-writable whatever their
  umask (an explicit `chmod`, and the command clears the umask's group bits while it runs):
  under umask 0022 the service could not delete the intermediates retention deletes there,
  and the `PermissionError` stopped every prune (decision 0023's addendum).
- Not verified before the first real install (needs root): the user and group creation,
  ownership, the units in place, the user-timer step and the deploy-key push. The build path,
  the unit text (`systemd-analyze verify`), the lock and the scripts' syntax and `shellcheck`
  were checked (tests/test_deploy.py).
