#!/usr/bin/env bash
# Deploy another commit of Kitsunox to /opt/kitsunox between two ticks (decision 0027; see
# README.md next to this file). Run as root after install.sh. Waits for a running tick to finish
# (the data lock) and holds the lock while the code changes, so no tick ever runs half-updated
# code; if the new build doesn't run, the previous commit is built again.
# The units are not touched: run install.sh again to change them or the retention.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=tools/deploy/lib.sh
. "$here/lib.sh"

usage() {
  cat <<'EOF'
Usage: sudo tools/deploy/update.sh REF [--lock-wait-minutes N]

  REF                     branch, tag or commit of the repository install.sh cloned from
  --lock-wait-minutes N   how long to wait for a running tick to finish (1440)
EOF
}

ref="" lock_wait=1440
while [ $# -gt 0 ]; do
  case $1 in
    --lock-wait-minutes) lock_wait=${2:?--lock-wait-minutes needs a number}; shift 2 ;;
    -h | --help) usage; exit 0 ;;
    -*) usage >&2; die "unknown option: $1" ;;
    *) [ -z "$ref" ] || die "one REF only"; ref=$1; shift ;;
  esac
done

require_root
[ -n "$ref" ] || { usage >&2; die "REF is required"; }
valid_ref "$ref" || die "not a plain git ref: $ref"
[[ $lock_wait =~ ^[0-9]+$ ]] || die "--lock-wait-minutes needs a number"
[ -d "$APP/.git" ] && [ -x "$UV" ] || die "not installed: run install.sh first"

before=$(cat "$DEPLOYED" 2>/dev/null || echo "nothing")
take_data_lock "$lock_wait"
deploy_code "$ref"
release_data_lock
say "was: $before"
say "now: $(cat "$DEPLOYED")"
