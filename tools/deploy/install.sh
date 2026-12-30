#!/usr/bin/env bash
# Install Kitsunox as an isolated system service (decision 0027; README.md next to this file).
# Run as root. Idempotent: run it again to change the units, the retention or the reviewer.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=tools/deploy/lib.sh
. "$here/lib.sh"

usage() {
  cat <<'EOF'
Usage: sudo tools/deploy/install.sh --repo PATH --ref REF --uv PATH --reviewer USER [options]

  --repo PATH              local git repository to deploy from (cloned to /opt/kitsunox/app)
  --ref REF                branch, tag or commit to deploy
  --uv PATH                the uv binary to copy to /opt/kitsunox/bin/uv
  --reviewer USER          the person who reviews reports: added to the kitsunox group
  --uninstall-user-timer   disable USER's old `kitsunox-collect.timer` (systemd user instance);
                           required while it is enabled: two collectors must never run
  --reports PATH           clone of the private reports repository (/srv/kitsunox/reports)
  --secrets-from FILE      copy GITHUB_TOKEN and KITSUNOX_DISCORD_WEBHOOK from this .env into
                           /etc/kitsunox/env when they aren't there yet (never printed)
  --lock-wait-minutes N    how long to wait for a running tick to finish (1440)
  --keep-days N, --keep-repo-days N, --keep-packument-days N, --keep-tarball-days N,
  --keep-small-tarball-days N
                           retention for the service (decision 0023); every option is written
                           into the unit, defaults included
  --stage3-processes N     worker processes for Stage 3 (1-8; decision 0041) and Stage 2's file rules
                           (decision 0055): 1, the default, keeps both in their stage's own process
                           (threads) and writes nothing into the unit; 2 uses both of the VM's cores
EOF
}

repo="" ref="" uv_bin="" reviewer="" reports=/srv/kitsunox/reports secrets_from=""
uninstall_user_timer=0 lock_wait=1440 keep=() stage3=()
while [ $# -gt 0 ]; do
  case $1 in
    --repo) repo=${2:?--repo needs a path}; shift 2 ;;
    --ref) ref=${2:?--ref needs a value}; shift 2 ;;
    --uv) uv_bin=${2:?--uv needs a path}; shift 2 ;;
    --reviewer) reviewer=${2:?--reviewer needs a user}; shift 2 ;;
    --reports) reports=${2:?--reports needs a path}; shift 2 ;;
    --secrets-from) secrets_from=${2:?--secrets-from needs a file}; shift 2 ;;
    --lock-wait-minutes) lock_wait=${2:?--lock-wait-minutes needs a number}; shift 2 ;;
    --uninstall-user-timer) uninstall_user_timer=1; shift ;;
    --keep-days | --keep-repo-days | --keep-packument-days | --keep-tarball-days | \
      --keep-small-tarball-days)
      [[ ${2:-} =~ ^[1-9][0-9]{0,3}$ ]] || die "$1 needs a whole number of days"
      keep+=("$1" "$2"); shift 2 ;;
    --stage3-processes)
      [[ ${2:-} =~ ^[1-8]$ ]] || die "$1 needs a number from 1 to 8"
      stage3=("$1" "$2"); shift 2 ;;
    -h | --help) usage; exit 0 ;;
    *) usage >&2; die "unknown argument: $1" ;;
  esac
done

require_root
[ -n "$repo" ] && [ -n "$ref" ] && [ -n "$uv_bin" ] && [ -n "$reviewer" ] ||
  { usage >&2; die "--repo, --ref, --uv and --reviewer are required"; }
valid_ref "$ref" || die "not a plain git ref: $ref"
[[ $lock_wait =~ ^[0-9]+$ ]] || die "--lock-wait-minutes needs a number"
repo=$(realpath -e -- "$repo") || die "no such repository: $repo"
git_src -C "$repo" rev-parse --git-dir >/dev/null 2>&1 || die "not a git repository: $repo"
[ -x "$uv_bin" ] && [ -f "$uv_bin" ] || die "not an executable: $uv_bin"
getent passwd "$reviewer" >/dev/null || die "no such user: $reviewer"
[ "$reviewer" != "$SVC_USER" ] && [ "$reviewer" != root ] || die "the reviewer must be a person"
[[ $reports == /* ]] || die "--reports must be an absolute path"
for tool in git flock runuser useradd usermod ssh-keygen systemctl mountpoint find realpath; do
  command -v "$tool" >/dev/null || die "$tool is needed"
done
reviewer_uid=$(id -u "$reviewer")
reviewer_home=$(getent passwd "$reviewer" | cut -d: -f6)
nvme=/mnt/nvme/kitsunox

# --- 1. The old collector: the reviewer's systemd user timer ------------------------------------
# Enabled: its link is in timers.target.wants. Active: the user's manager runs it (needs linger
# or a session). After the data is handed to the kitsunox user it couldn't write anyway.
user_timer_link=$reviewer_home/.config/systemd/user/timers.target.wants/$UNIT.timer
user_manager_running() { systemctl is-active --quiet "user@$reviewer_uid.service"; }
user_timer_on() {
  [ -e "$user_timer_link" ] || [ -L "$user_timer_link" ] && return 0
  user_manager_running && systemctl --user -M "$reviewer@" is-active --quiet "$UNIT.timer"
}
if user_timer_on; then
  [ "$uninstall_user_timer" -eq 1 ] ||
    die "$reviewer's user timer $UNIT.timer is still on; pass --uninstall-user-timer (two collectors must never run)"
  say "disabling $reviewer's user timer $UNIT.timer (a tick it started finishes first)"
  if user_manager_running; then
    systemctl --user -M "$reviewer@" disable --now "$UNIT.timer" ||
      warn "systemctl --user disable failed; removing the link instead"
  fi
  runuser -u "$reviewer" -- rm -f -- "$user_timer_link"
  ! user_timer_on || die "$reviewer's $UNIT.timer is still on"
fi

# --- 2. The system user and group --------------------------------------------------------------
if ! getent group "$SVC_USER" >/dev/null; then
  say "creating group $SVC_USER"
  groupadd --system "$SVC_USER"
fi
if ! getent passwd "$SVC_USER" >/dev/null; then
  say "creating system user $SVC_USER (no login shell, home $SVC_HOME)"
  useradd --system --gid "$SVC_USER" --home-dir "$SVC_HOME" --no-create-home \
    --shell /usr/sbin/nologin --comment "Kitsunox collector" "$SVC_USER"
fi
install -d -o "$SVC_USER" -g "$SVC_USER" -m 0750 "$SVC_HOME"
if [[ " $(id -nG "$reviewer") " != *" $SVC_USER "* ]]; then
  say "adding $reviewer to group $SVC_USER (takes effect at their next login)"
  usermod -a -G "$SVC_USER" "$reviewer"
fi

# --- 3. The disks --------------------------------------------------------------------------------
install -o root -g root -m 0755 "$here/kitsunox-nvme-mount" /usr/local/sbin/kitsunox-nvme-mount
install -o root -g root -m 0644 "$here/kitsunox-nvme.service" /etc/systemd/system/kitsunox-nvme.service
systemctl daemon-reload
systemctl enable --quiet kitsunox-nvme.service
mountpoint -q /srv/kitsunox || die "/srv/kitsunox is not mounted"
not_a_link "$DATA"
[ -d "$DATA" ] || install -d -o "$SVC_USER" -g "$SVC_USER" -m 2775 "$DATA"

# --- 4. Everything below runs with the data directory locked ------------------------------------
# (so a tick the old timer started finishes before anything it writes changes owner)
take_data_lock "$lock_wait"
/usr/local/sbin/kitsunox-nvme-mount # mounts if needed; gives $nvme to the kitsunox user
mountpoint -q /mnt/nvme || die "/mnt/nvme is not mounted"

# Code, read-only: root owns /opt/kitsunox; the service only reads and runs it.
install -d -o root -g root -m 0755 "$PREFIX" "$PREFIX/bin"
install -o root -g root -m 0755 "$uv_bin" "$UV"
if [ ! -d "$APP/.git" ]; then
  say "cloning $repo into $APP"
  # --no-hardlinks: a local clone would otherwise share the reviewer's object files.
  git_src clone --quiet --no-hardlinks --no-checkout -- "$repo" "$APP"
else
  git -C "$APP" remote set-url origin "$repo"
fi
deploy_code "$ref"

# Data: the kitsunox user's; group-writable and setgid directories, so the reviewer (group
# member) reads everything and records verdicts, and what either writes stays shared. Only
# what differs is changed, so a re-run is quick. find never follows a link (-P), chown -h
# changes a link itself, and chmod only meets real directories and files; no tick runs
# meanwhile (the data lock), so none can be swapped in between. The tree's root is refused
# if it is a link. Logs go to the journal (the service writes no log file: deploy.py).
share_tree() {
  not_a_link "$1"
  find "$1" \( ! -user "$SVC_USER" -o ! -group "$SVC_USER" \) -exec chown -h "$SVC_USER:$SVC_USER" {} +
  find "$1" -type d ! -perm -2070 -exec chmod g+rwxs {} +
  find "$1" -type f ! -perm -0060 -exec chmod g+rw {} +
  find "$1" ! -type l -perm -0002 -exec chmod o-w {} +
}
for tree in "$DATA" "$reports" "$nvme"; do
  if [ -d "$tree" ]; then
    say "handing $tree to $SVC_USER:$SVC_USER (group-writable, setgid directories)"
    share_tree "$tree"
  else
    warn "$tree does not exist"
  fi
done

# Secrets and the reports repository's deploy key: /etc/kitsunox, readable by the group.
install -d -o root -g "$SVC_USER" -m 0750 /etc/kitsunox
install -o root -g "$SVC_USER" -m 0644 "$here/github_known_hosts" /etc/kitsunox/known_hosts
key=/etc/kitsunox/reports_deploy_key
if [ ! -e "$key" ]; then
  say "creating the deploy key $key"
  ssh-keygen -q -t ed25519 -N '' -C "kitsunox-reports deploy key ($(hostname -s))" -f "$key"
fi
chown "$SVC_USER:$SVC_USER" "$key" "$key.pub"
chmod 0400 "$key"
chmod 0444 "$key.pub"

env_file=/etc/kitsunox/env
[ -e "$env_file" ] || install -o root -g "$SVC_USER" -m 0640 /dev/null "$env_file"
# Set KEY to LINE (a whole `KEY=value` line), dropping earlier assignments of KEY.
set_env() {
  local key=$1 line=$2 tmp
  tmp=$(mktemp "$env_file.XXXXXX")
  { grep -v -E "^(export[[:space:]]+)?$key=" "$env_file" || true; printf '%s\n' "$line"; } >"$tmp"
  chown root:"$SVC_USER" "$tmp"
  chmod 0640 "$tmp"
  mv -f -- "$tmp" "$env_file"
}
has_env() { grep -q -E "^(export[[:space:]]+)?$1=." "$env_file"; }
set_env KITSUNOX_REPORTS_REPO "KITSUNOX_REPORTS_REPO=$reports"
set_env GIT_SSH_COMMAND "GIT_SSH_COMMAND=\"ssh -F none -i $key -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/etc/kitsunox/known_hosts -o GlobalKnownHostsFile=/dev/null\""
if [ -n "$secrets_from" ]; then
  [ -r "$secrets_from" ] || die "can't read $secrets_from"
  for name in GITHUB_TOKEN KITSUNOX_DISCORD_WEBHOOK; do
    line=$(grep -E "^(export[[:space:]]+)?$name=." "$secrets_from" | tail -n 1 | sed -E 's/^export[[:space:]]+//' || true)
    if [ -n "$line" ] && ! has_env "$name"; then
      set_env "$name" "$line"
      say "copied $name into $env_file"
    fi
  done
fi
chown root:"$SVC_USER" "$env_file"
chmod 0640 "$env_file"

# The reports clone pushes over SSH with the deploy key, never with a token.
if as_service git -C "$reports" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  url=$(as_service git -C "$reports" remote get-url origin 2>/dev/null || true)
  if [[ $url =~ ^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)$ ]]; then
    ssh_url="git@github.com:${BASH_REMATCH[1]}/${BASH_REMATCH[2]%.git}.git"
    say "reports remote: $url -> $ssh_url (pushed with the deploy key)"
    as_service git -c core.hooksPath=/dev/null -C "$reports" remote set-url origin "$ssh_url"
  fi
else
  warn "$reports is not a git clone: daily summaries fail (logged each tick) until it is"
fi

# The units: written by the deployed code itself, so they always match it.
units=("$VENV/bin/kitsunox" schedule system --data-dir "$DATA" --executable "$VENV/bin/kitsunox"
  --read-write "$reports" --read-write "$nvme" --mount /srv/kitsunox --mount /mnt/nvme
  --user "$SVC_USER" --home "$SVC_HOME" --unit-dir /etc/systemd/system)
(cd / && env -i PATH=/usr/bin:/bin HOME=/root LANG=C.UTF-8 "${units[@]}" "${keep[@]}" "${stage3[@]}")
systemctl daemon-reload
release_data_lock

# --- 5. Start --------------------------------------------------------------------------------------
user_timer_on && die "$reviewer's user timer came back on; not starting $UNIT.timer"
systemctl enable --now --quiet "$UNIT.timer"
say "deployed $(cat "$DEPLOYED")"
systemctl list-timers --no-pager "$UNIT.timer" || true
cat <<EOF

Done. Next:
  - Add this public key to the reports repository as a deploy key WITH write access
    (GitHub: Settings > Deploy keys), then the next tick pushes:
      $(cat "$key.pub")
  - $reviewer: log in again (or run \`newgrp $SVC_USER\`) to get the $SVC_USER group; keep umask 0002.
    Read the daily summaries on GitHub, or in a clone of your own. Never run git in $reports
    (and never add it to safe.directory): the service writes its .git/config and hooks.
  - Logs: journalctl -u $UNIT.service (as a member of adm or systemd-journal);
    status: systemctl status $UNIT.service
  - Later code updates: sudo $PREFIX/app/tools/deploy/update.sh REF
EOF
