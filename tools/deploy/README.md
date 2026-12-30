# Isolated deployment (decision 0027)

These scripts run Kitsunox's hourly collector as its own system user, from read-only code,
writing only its data. Why, and how storage is split across the VM's disks:
[docs/decisions/0027-isolated-deployment-and-storage-tiers.md](../../docs/decisions/0027-isolated-deployment-and-storage-tiers.md).

| File | What it is |
|---|---|
| `install.sh` | The whole deployment, as root. Idempotent: run it again to change anything. |
| `update.sh` | A code update between two ticks, as root. |
| `lib.sh` | Shared by the two (the layout, the lock, the build). |
| `kitsunox-nvme-mount`, `kitsunox-nvme.service` | Mounts the ephemeral NVMe at boot (formats it only when blank) and gives `/mnt/nvme/kitsunox` to the `kitsunox` user. Installed to `/usr/local/sbin` and `/etc/systemd/system`. |
| `github_known_hosts` | GitHub's SSH host keys, pinned for the reports push (checked against GitHub's published fingerprints by `tests/test_deploy.py`). |

## What it sets up

| Path | Owner, mode | What |
|---|---|---|
| `/opt/kitsunox/app` | root, read-only | A clone of the code at the deployed commit (detached). |
| `/opt/kitsunox/venv` | root, read-only | `uv sync --frozen --no-dev --no-editable --compile-bytecode`: a copy of the code and its locked dependencies, so the clone can change without changing what runs. |
| `/opt/kitsunox/python`, `bin/uv`, `uv-cache` | root | uv's own Python build, the uv binary given with `--uv`, uv's cache (root only). |
| `/opt/kitsunox/DEPLOYED` | root | The deployed commit, when, and the ref asked for. |
| `/srv/kitsunox/data`, `/srv/kitsunox/reports`, `/mnt/nvme/kitsunox` | `kitsunox:kitsunox`, group-writable, setgid directories | The data directory, the private reports clone and the cache disk. The reviewer is in the group, so they read everything and record verdicts; setgid keeps new files in the group. |
| `/var/lib/kitsunox` | `kitsunox`, 0750 | The user's home and the service's working directory (read-only to the service). |
| `/etc/kitsunox/env` | `root:kitsunox` 0640 | The service's environment: `KITSUNOX_REPORTS_REPO`, `GIT_SSH_COMMAND`, and `GITHUB_TOKEN` / `KITSUNOX_DISCORD_WEBHOOK` if imported. |
| `/etc/kitsunox/reports_deploy_key` | `kitsunox` 0400 | The SSH key that pushes daily summaries; created if missing. |
| `/etc/kitsunox/known_hosts` | `root:kitsunox` 0644 | From `github_known_hosts`. |
| `/etc/systemd/system/kitsunox-collect.{service,timer}` | root | Written by `kitsunox schedule system` from the deployed code. |

The service runs `/opt/kitsunox/venv/bin/kitsunox collect --data-dir /srv/kitsunox/data
--require-mount /srv/kitsunox --require-mount /mnt/nvme --interval-minutes 60 --funnel shadow`
(the funnel's mode, decision 0030; written by `schedule system --funnel`; and
`--stage3-processes N` when it was installed with one other than 1, decision 0041) with every
`--keep-*` option written out, as `User=kitsunox`, `UMask=0002`, hourly (`OnBootSec=5min`,
`OnUnitActiveSec=60min`), after `srv-kitsunox.mount` and `mnt-nvme.mount` (`Wants=`, `After=`;
never `Requires=`, so a missing disk still reaches `collect`), with `ProtectSystem=strict`,
`ProtectHome=yes`, `ReadWritePaths=-/srv/kitsunox/data -/srv/kitsunox/reports
-/mnt/nvme/kitsunox` (all optional, `-`: a missing one would stop the unit before `collect`
runs), `PrivateTmp=yes`, `NoNewPrivileges=yes`, `RestrictSUIDSGID=yes`, the kernel
protections, `MemoryHigh=11G`, `MemoryMax=13G`, `OOMPolicy=continue` (a worker killed for
memory fails its stage, not the tick), `TimeoutStartSec=36h` (a tick still running then is ended,
and the next one resumes its runs; decision 0047), `Nice=10`, `IOSchedulingClass=idle`, logging to
the journal (`journalctl -u kitsunox-collect`). See it with `systemctl cat
kitsunox-collect.service`.

**When something is missing, the tick fails loudly** (never a silent skip):

| Missing | What happens |
|---|---|
| `/mnt/nvme` not mounted | `collect --require-mount` does nothing else, logs `collect: FAILED, not mounted: ...`, records the tick as crashed, posts the crash alert (once a day) if a Discord webhook is set, and exits 1: the unit is `failed` (`systemctl --failed`). |
| `/srv/kitsunox` not mounted | The tick first waits up to 60 s for the SSD's mount (its fstab `x-systemd.device-timeout`), then `collect` runs anyway: it logs `collect: FAILED, not mounted: /srv/kitsunox`, posts an alert every tick if a webhook is set (the data directory is on that disk: nothing can be recorded) and exits 1: the unit is `failed`. Missed ticks show in the summaries once the disk is back. |
| `/srv/kitsunox/data` (the disk mounted) | `collect` can't create it (the file system is read-only outside the writable paths) and exits 1: the unit is `failed`. |
| `/srv/kitsunox/reports` | Collection runs; each tick logs `reports repo: FAILED (...)` until the clone is there. |
| A stage stops making progress (Stages 0, 2 and 4 for 30 minutes, Stage 1 for 2 hours, Stage 3 for 4 hours) or Stage 4 takes 4 hours, or its process or a Stage 3 or 4 worker dies (killed for memory) | The stage is ended (`StalledError`, `OverrunError`, `ProcessDiedError`, `WorkerDiedError`), the rest of the tick runs, and the tick is recorded and alerted as a crash and exits 1. The next tick tries that run again, Stage 4 at most three times; then the run is given up, and the alert says so (decisions 0047, 0053). The daily prune waits for a run whose Stage 2 is not finished, unless less than 60 GB is free. After a stopped ingest the tick ends there, and the next one covers its range. |
| A run isn't finished in time: Stage 2 72 hours after its ingest, the rest 6 days after it (decision 0054) | The next tick gives the run up: logged, recorded and alerted as above (decision 0052). Its versions have no report. |
| An alert is due but `KITSUNOX_DISCORD_WEBHOOK` isn't set | The journal says `notify: alert NOT POSTED, no webhook`. |
| A tick that was killed (the unit's timeout, `MemoryMax`, the VM down) | The next tick logs `never finished: killed`, records it as crashed and alerts. |
| Any tick that never recorded (the above, a tick killed at `MemoryMax` or after 36 hours, the VM down) | The next daily summaries (`latest.md`, the day's file, the Discord summary) name the gap: "no tick for N hours (HH:MM-HH:MM UTC)". |

**Root never follows a path the service can change.** The service owns the data directory, the
reports clone and `/mnt/nvme/kitsunox`, so it could plant a symbolic link in any of them, and
root, following it, would act on the link's target:

- The service logs to the journal, not to a file. systemd opens an `append:` log file as root
  before it drops privileges, and follows links: with `data/logs/collect.log` replaced by a link
  to `/root/.bashrc`, root would append the tick's output there, and the tick chooses some of
  what it logs. The old user timer's `data/logs/` is no longer written.
- `install.sh`, `update.sh` and the NVMe script refuse a link where they expect a directory or
  the lock file (`not_a_link`, `refuse_link`); `find` never follows links and `chown -h` changes
  the link itself. The NVMe script creates `cache/` and sets its mode as `kitsunox` (who can
  change only its own files): `install -d` as root would chown and chmod whatever a link there
  points at (say `/home/azureuser`, or `/etc/sudoers.d`). The data lock is created by `kitsunox`
  and opened read-only by root, which creates nothing.
- The reviewer never runs git in the reports clone (below).

## Install

From a checkout at the commit you deploy (the scripts and the NVMe files are taken from the
directory `install.sh` is in; the code from `--repo` at `--ref`):

```sh
sudo tools/deploy/install.sh \
  --repo /home/azureuser/kitsunox --ref step2-storage-isolation \
  --uv "$HOME/.local/bin/uv" --reviewer azureuser \
  --uninstall-user-timer --secrets-from /home/azureuser/kitsunox/.env
```

It does, in order:

1. **Stops the old collector.** If the reviewer's systemd user timer `kitsunox-collect.timer`
   is enabled or running, `--uninstall-user-timer` disables it (`systemctl --user -M
   azureuser@ disable --now`, or removes its link when the user manager isn't running); a
   tick it already started finishes. Without the flag the script stops here and changes
   nothing: two collectors must never run, and once the data belongs to `kitsunox` the old
   one couldn't write it anyway. The unit files stay in `~/.config/systemd/user/`.
2. Creates the `kitsunox` system group and user (no login shell, home `/var/lib/kitsunox`)
   and adds the reviewer to the group.
3. Installs the NVMe mount script and unit. Stops if `/srv/kitsunox` isn't mounted.
4. **Waits for the data lock** (`/srv/kitsunox/data/.lock`, the `flock` every writing
   `kitsunox` command takes; `--lock-wait-minutes`, 1440: a catch-up tick can take 10 hours or more), then, holding it, runs the NVMe
   script (mounts if needed, gives `/mnt/nvme/kitsunox` to `kitsunox`; stops if `/mnt/nvme`
   still isn't mounted), clones `--repo` into `/opt/kitsunox/app` (without hard links to the reviewer's objects) or
   fetches, checks out `--ref` (a branch of the source repository first, then a tag, then a
   commit), installs uv's Python and builds the environment, and checks that `kitsunox` can
   run `kitsunox --version`. A failed build rebuilds the previously deployed commit.
5. Hands the three data paths to `kitsunox:kitsunox` (only what differs, so a re-run is quick):
   directories `g+rwxs`, files `g+rw`, nothing world-writable.
6. Writes `/etc/kitsunox` (above). `--secrets-from FILE` copies `GITHUB_TOKEN` and
   `KITSUNOX_DISCORD_WEBHOOK` from that `.env` when the env file doesn't have them yet; values
   are never printed. Other settings you add to `/etc/kitsunox/env` by hand are kept.
7. Points the reports clone's `origin` from `https://github.com/O/R` to `git@github.com:O/R.git`,
   so it pushes with the deploy key. No GitHub token is ever needed.
8. Writes the units with the deployed `kitsunox schedule system` and reloads systemd.
9. Releases the lock and enables `kitsunox-collect.timer` (it refuses if the user timer came
   back). Prints the deploy key's public half.

Retention: pass `--keep-days`, `--keep-repo-days`, `--keep-packument-days`,
`--keep-tarball-days`, `--keep-small-tarball-days` to change it (decision 0023); the unit always
lists all five, defaults included, so a code update never changes how long data is kept. Running
`install.sh` again writes the unit from that run's options alone: repeat the ones the current
unit has (`systemctl cat kitsunox-collect.service`), or they go back to their defaults.

Stage 3's worker processes (decision 0041): pass `--stage3-processes 2` to have Stage 3 analyse
its batches in two worker processes, one per core of the VM, instead of threads of the tick's
own process (which share one interpreter lock: a tick's Stage 3 used one core). The output is
the same. The default, 1, writes nothing into the unit, so installing code that has the option
changes nothing until you pass it; `--stage3-processes 2` adds `--stage3-processes 2` to
`ExecStart` (after `--funnel`). Running `install.sh` again without it writes the unit without
it, back to threads. Since decision 0055 the same option gives Stage 2's file rules that many
worker processes: a unit that already has `--stage3-processes 2` needs no change. Because a unit without the option is the one older code wrote, rolling the
code back with `update.sh` past the option needs `install.sh` first only if the unit has it
(older code refuses an option it doesn't know: the tick fails at once, `collect` never starts).
The workers run inside the same unit, so `MemoryMax=13G` covers them, and an out-of-memory kill
of a worker fails Stage 3, not the unit (`OOMPolicy=continue`, decision 0047): the tick goes on,
alerts, and the run resumes from Stage 3 on the next one.

### After installing

- **Deploy key:** add the printed public key to the reports repository (GitHub: Settings >
  Deploy keys) **with write access**. Until then each tick logs `reports repo: FAILED` and
  retries on the next.
- **The reviewer** gets the `kitsunox` group at their next login (or `newgrp kitsunox`). Keep
  the umask at `0002` (Ubuntu's default) so files you write in the data directory stay
  group-writable. **Never run git in `/srv/kitsunox/reports`**, and never add it to
  `safe.directory`: the service can write that clone's `.git/config` and hooks, and git would
  run what they name (`core.fsmonitor`, `core.pager`, a hook) as you, and you have sudo. Git
  refuses it by default for exactly this reason. Read the daily summaries on GitHub, in a clone
  of your own, or as plain files (`less /srv/kitsunox/reports/latest.md`).
- **Check it:** `systemctl list-timers kitsunox-collect.timer`, `systemctl status
  kitsunox-collect.service`, `systemctl --failed`, `journalctl -u kitsunox-collect -f` (as a
  member of `adm` or `systemd-journal`, which Azure's default user is). A tick now:
  `sudo systemctl start --no-block kitsunox-collect.service`.
- **Re-scores** (`kitsunox rescore`) make what they write group-writable whatever your umask;
  a prune that still can't delete a file logs `files could not be deleted` and goes on
  (`chmod -R g+w` the directory it names).

## Update the code

```sh
sudo /opt/kitsunox/app/tools/deploy/update.sh step2-storage-isolation   # a branch, tag or commit
```

It waits for a running tick to finish (the data lock), then fetches from the repository
`install.sh` cloned, checks out the ref, rebuilds the environment and checks it runs, all while
holding the lock, so a tick never runs half-updated code (a tick that starts meanwhile logs
`collect: skipped` and the next one runs normally). If the new build doesn't run, the previous
commit is rebuilt and the script fails. It doesn't touch the units: if a release changes them
(or you want other retention), run `install.sh` again. The ultrareview fixes of PR #1 did
(`--require-mount`, `--interval-minutes`, optional writable paths, the mounts wanted rather
than required): deploy them with `install.sh`.

**Step 4's rules (`step4-next`) need `install.sh`**, for the unit's `OOMPolicy=continue` and
`TimeoutStartSec=36h`. With `update.sh` alone, a memory kill of Stage 4 or of a worker still stops the
whole tick, and a stage can still hang without end (decision 0047). Repeat the options the unit has
now, or they go back to their defaults, and use the scripts of the new checkout: the deployed ones
wait only 180 minutes for the running tick.

```sh
systemctl cat kitsunox-collect.service   # the options in use: check them against the ones below
sudo /home/azureuser/kitsunox-next/tools/deploy/install.sh \
  --repo /home/azureuser/kitsunox --ref step4-next \
  --uv "$HOME/.local/bin/uv" --reviewer azureuser \
  --stage3-processes 2 --keep-tarball-days 4 --lock-wait-minutes 1440
systemctl show kitsunox-collect -p OOMPolicy,TimeoutStartUSec   # continue, 1d 12h
```

### A tick that is catching up (decision 0054)

- **`update.sh` waits for the running tick** (180 minutes unless `--lock-wait-minutes` says more). A tick
  that is catching up takes about 10 hours, at worst about 24. To deploy sooner, stop it, and the timer
  first, which would otherwise start the next tick at once:

  ```sh
  sudo systemctl stop kitsunox-collect.timer kitsunox-collect.service
  sudo /opt/kitsunox/app/tools/deploy/update.sh REF
  sudo systemctl start kitsunox-collect.timer
  ```

  Best just after a `stages` line in the journal: the run it was on is resumed from the first stage
  without output, and the tarballs and results it had are reused.
- **A run of more than 30,000 changes that older code ingested** is cut into parts by the first tick of
  the new code, whatever Stage 1 to 3 outputs it has. Look for `split RUN: N runs (...)`. Older code prunes
  a run at its first prune after 3 days, finished or not: deploy before that.
- **Several `ingest: run` lines** in one tick are normal after a long one. Only the last should not say
  `catching up`. If it does, the tick ran out of time or disk, or the registry failed.
- **Rolling back** to code from before this decision:
  - Wait until the split line is there and the last `ingest` line doesn't say `catching up`. Older code
    reads a gap of at most 7 days, counted from `as_of` in `data/state/npm.json`. Past that, its first tick
    jumps to the feed's head, reads only the last 24 hours, skips every other unread release for good,
    and still logs `window covered: True`. Check that `as_of` is recent before you roll back.
  - It finishes the parts as ordinary runs and leaves the parent alone. It only can't replay a part's
    Stage 0.
  - It drops runs older than 48 hours without a word, and its prune deletes their stage outputs after 3
    days. With runs waiting, that loses their reports: list them first (`stages: ... left to the next
    tick`), and finish them on the new code if you can.
- Several runs waiting is normal then. `stages: ... left to the next tick` is not a failure.

## Go back to the build before step 4

`d5b3fb3` can't read some of what step 4's build writes: Stage 4 of an unfinished run and the live
evaluation would fail on every tick, and a week of follow-on history would be ignored without a word
([decision 0052](../../docs/decisions/0052-going-back-and-held-out-review.md)). So prepare the data first,
with the build that wrote it, and keep the timer stopped in between:

```sh
sudo systemctl stop kitsunox-collect.timer
systemctl is-active kitsunox-collect.service   # wait for `inactive` (or `failed`): the tick is over
k="sudo -u kitsunox /opt/kitsunox/venv/bin/kitsunox prepare-rollback --data-dir /srv/kitsunox/data"
$k           # lists what it would change, and the waiting runs the old build will never finish
$k --apply
sudo /opt/kitsunox/app/tools/deploy/update.sh d5b3fb31c28cd8a591582f4ea95ab8d230e46094
sudo systemctl start kitsunox-collect.timer
```

Before you start, go through "Rolling back" under
[a tick that is catching up](#a-tick-that-is-catching-up-decision-0054): the feed must be read to its
head, and a large run cut. If runs over 48 hours old are listed, their reports are lost with the old
build, so let this one finish them first if you can. The same steps lead to `503742a`.

The units can stay: the old code runs under them, and gains the 36-hour limit. An unfinished run is
done again from Stage 1. The ledgers as they were are in `data/eval/live/ledger-before-rollback/`; to
return to step 4's build, copy them back over `data/eval/live/ledger/` before it runs.

## Undo

```sh
sudo systemctl disable --now kitsunox-collect.timer
systemctl --user enable --now kitsunox-collect.timer   # the reviewer's old timer, if wanted
```

The old user timer can only write the data again once the reviewer owns it
(`sudo chown -R azureuser:azureuser /srv/kitsunox/data /srv/kitsunox/reports /mnt/nvme/kitsunox`)
or has the `kitsunox` group in their user manager (a restart of `user@UID.service`).

## Tested, and not

`tests/test_deploy.py` checks the unit text (the optional writable paths, the mounts
`collect --require-mount` checks, their mount units wanted and ordered but never required, no
silent `Condition...=`), that systemd accepts it
(`systemd-analyze verify`), that `install.sh` passes the paths the unit expects, that the
scripts parse, are `shellcheck` clean and refuse to run without root, that
the scripts' lock is the same lock `DataDir.lock` takes, ref resolution, and the pinned host
keys. The build path (`deploy_code`: clone, check out, uv Python, `uv sync`, run, roll back) was
run without root into a temporary prefix. The rest needs root and was not run before the first
real install: users and groups, ownership, the units in place, the user-timer step and the
push with the deploy key.
