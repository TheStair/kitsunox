# shellcheck shell=bash disable=SC2034  # the variables are the callers'
# Shared by install.sh and update.sh (decision 0027); sourced, never run on its own.
#
# The layout: code read-only under /opt/kitsunox (root-owned), data owned by the kitsunox
# system user. Fixed here, so the scripts, the units (`kitsunox schedule system` has the same
# defaults, src/kitsunox/deploy.py) and the README agree.

PREFIX=/opt/kitsunox
APP=$PREFIX/app             # a clone of the code at the deployed commit (detached)
VENV=$PREFIX/venv           # `uv sync --no-editable`: a copy of the code, not a link to $APP
PYTHONS=$PREFIX/python      # uv's own Python builds
UV=$PREFIX/bin/uv
UV_CACHE=$PREFIX/uv-cache   # root only
SVC_USER=kitsunox           # the system user and group the collector runs as
SVC_HOME=/var/lib/kitsunox
DATA=/srv/kitsunox/data
UNIT=kitsunox-collect
DEPLOYED=$PREFIX/DEPLOYED   # the deployed commit and when, one line

say() { printf '==> %s\n' "$*"; }
warn() { printf 'warning: %s\n' "$*" >&2; }
die() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}

require_root() {
  [ "$(id -u)" -eq 0 ] || die "run as root (sudo $0 ...)"
}

# A command as the service user, with a clean environment (no root HOME, no inherited UV_* or
# VIRTUAL_ENV): what the unit gives it, minus the sandbox.
as_service() {
  runuser -u "$SVC_USER" -- env -i PATH=/usr/bin:/bin HOME="$SVC_HOME" LANG=C.UTF-8 "$@"
}

# git on the source repository, which the reviewer owns: as root, git refuses another user's
# repository (safe.directory). The reviewer has sudo already, so reading their repository as
# root crosses no boundary; hooks are off all the same.
git_src() {
  git -c safe.directory='*' -c core.hooksPath=/dev/null "$@"
}

# uv with only the settings given here: uv's own Python (never the system's), installed under
# $PYTHONS, the environment at $VENV, no user or system uv configuration.
uv_run() {
  env -i PATH=/usr/bin:/bin HOME=/root LANG=C.UTF-8 \
    UV_CACHE_DIR="$UV_CACHE" UV_PYTHON_INSTALL_DIR="$PYTHONS" UV_MANAGED_PYTHON=1 \
    UV_PROJECT_ENVIRONMENT="$VENV" UV_NO_CONFIG=1 \
    "$UV" "$@"
}

valid_ref() {
  [[ $1 =~ ^[A-Za-z0-9][A-Za-z0-9._/-]*$ && $1 != *..* ]]
}

# The commit REF names in $APP after a fetch: a branch of the source repository first (so a
# branch that moved is followed), then a tag, then anything else git resolves (a commit hash).
resolve_ref() {
  local ref=$1 candidate commit
  for candidate in "refs/remotes/origin/$ref" "refs/tags/$ref" "$ref"; do
    if commit=$(git -C "$APP" rev-parse --verify --quiet "$candidate^{commit}"); then
      printf '%s\n' "$commit"
      return 0
    fi
  done
  return 1
}

fetch_code() {
  git_src -C "$APP" fetch --quiet --prune --force --tags origin \
    '+refs/heads/*:refs/remotes/origin/*'
}

# Check out COMMIT in $APP and build $VENV from it with the locked dependencies (no dev
# tools), byte-compiled because nothing may write there later. Root-owned, read-only to
# everyone else. Then check that the service user can run it.
build_code() {
  # Called in a condition, where `set -e` is off: every step returns on failure itself.
  local commit=$1 python
  git -C "$APP" -c core.hooksPath=/dev/null checkout --quiet --force --detach "$commit" || return 1
  git -C "$APP" clean -ffdxq || return 1
  # The project's Python, named explicitly: with UV_NO_CONFIG uv doesn't read .python-version,
  # and requires-python alone would take the newest release, for which some wheels don't exist.
  python=$(tr -d '[:space:]' <"$APP/.python-version") || return 1
  [[ $python =~ ^3\.[0-9]+(\.[0-9]+)?$ ]] || return 1
  uv_run python install --no-bin "$python" || return 1
  uv_run sync --project "$APP" --python "$python" --frozen --no-dev --no-editable \
    --compile-bytecode --quiet || return 1
  chown -R root:root "$PREFIX" || return 1
  chmod -R u+rwX,go+rX,go-w "$PREFIX" || return 1
  chmod 0700 "$UV_CACHE" || return 1
  as_service "$VENV/bin/kitsunox" --version >/dev/null || return 1
}

# Deploy REF: fetch, check out, build. If the new build doesn't run, the previous commit (if
# any) is built again, so a bad update never leaves the timer without working code.
deploy_code() {
  local ref=$1 commit previous=""
  fetch_code
  commit=$(resolve_ref "$ref") || die "no commit named $ref in $(git -C "$APP" remote get-url origin)"
  if [ -f "$DEPLOYED" ]; then
    previous=$(cut -d' ' -f1 "$DEPLOYED")
  fi
  say "deploying $ref ($commit)"
  if ! build_code "$commit"; then
    if [ -n "$previous" ] && [ "$previous" != "$commit" ]; then
      warn "the build of $commit failed; rebuilding $previous"
      build_code "$previous" || die "rebuilding $previous failed too: $VENV is broken"
      die "deploy of $ref failed; $previous is still deployed"
    fi
    die "deploy of $ref failed"
  fi
  printf '%s %s %s\n' "$commit" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$ref" >"$DEPLOYED"
  chmod 0644 "$DEPLOYED"
}

# Root never follows a path the service user can replace (it owns the data directory, the
# reports clone and the NVMe cache directory): a symbolic link planted there would otherwise make
# root create, chown or chmod whatever it points at. Refuse PATH if it is a link.
not_a_link() {
  [ ! -L "$1" ] || die "$1 is a symbolic link: refusing (root never follows links the service user can plant)"
}

# Wait (up to MINUTES) for the data directory's lock, the one every `kitsunox` command that
# writes runs or deletes blobs takes (`DataDir.lock`, flock), then hold it on fd 9 until
# release_data_lock: a tick that starts meanwhile finds the directory busy and skips.
# The lock file is in the service user's directory, and a running tick could swap it for a link
# while this waits: it is created as the service user, and root opens it read-only, without
# creating anything (flock needs no write access), so a link can make root neither create nor
# change a file.
take_data_lock() {
  local lock=$DATA/.lock minutes=$1
  not_a_link "$lock"
  if [ ! -e "$lock" ]; then
    as_service install -m 0664 /dev/null "$lock"
  fi
  exec 9<"$lock"
  say "waiting for the data lock (a running tick finishes first; up to $minutes min)"
  flock -w "$((minutes * 60))" 9 || die "the data directory stayed busy for $minutes min"
}

release_data_lock() {
  exec 9>&-
}
