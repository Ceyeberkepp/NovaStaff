#!/usr/bin/env bash
set -euo pipefail
umask 077
source "$(dirname "$0")/update-status.sh"
[[ $EUID == 0 ]] || { echo "Run as root"; exit 1; }
[[ $# == 1 && "$1" =~ ^[0-9a-f]{40}$ ]] || { echo "Usage: bash scripts/update.sh APPROVED_COMMIT_SHA"; exit 1; }
target="$1"
cd "$(dirname "$0")/.."
root="$(pwd -P)"
exec 9>/run/lock/novastaff-update.lock
flock -n 9 || { echo "Update already running"; exit 1; }
[[ -z "$(git status --porcelain)" ]] || { echo "Working tree must be clean"; exit 1; }
git fetch origin main
git merge-base --is-ancestor "$target" origin/main || { echo "Commit is not on origin/main"; exit 1; }
[[ -f /usr/local/bin/novastaff && -f /var/lib/novastaff/novastaff.db ]] || exit 1
command -v sqlite3 >/dev/null || { echo "Install sqlite3 before updating"; exit 1; }
source /root/.cargo/env
build="$(mktemp -d /var/tmp/novastaff-build.XXXXXXXX)"
cleanup(){ git -C "$root" worktree remove --force "$build" >/dev/null 2>&1 || true; rmdir "$build" 2>/dev/null || true; }
trap cleanup EXIT
git worktree add --detach "$build" "$target"
(cd "$build"; cargo test --locked; cargo build --release --locked)
systemctl is-active --quiet novastaff
install -d -m 0700 /var/backups/novastaff-updates
checkpoint="$(mktemp -d /var/backups/novastaff-updates/update.XXXXXXXX)"
cp -a /usr/local/bin/novastaff "$checkpoint/novastaff"
printf '%s\n' "$target" > "$checkpoint/target-commit"
git rev-parse HEAD > "$checkpoint/source-commit"
exec 8>/run/lock/novastaff-backup.lock
flock -n 8 || { echo "Backup currently running"; exit 1; }
echo "Stopping service for consistent checkpoint: $checkpoint"
systemctl stop novastaff
if ! (sqlite3 /var/lib/novastaff/novastaff.db ".backup '$checkpoint/novastaff.db'" &&
 [[ "$(sqlite3 "$checkpoint/novastaff.db" 'PRAGMA integrity_check;')" == ok ]] &&
 cp -a /etc/novastaff "$checkpoint/config" &&
 cp -a /etc/nginx/sites-available/novastaff "$checkpoint/nginx.conf" &&
 (cd "$checkpoint"; sha256sum novastaff novastaff.db config/mfa.key > SHA256SUMS)); then
 systemctl start novastaff
 echo "Checkpoint failed; update aborted" >&2
 exit 1
fi
health(){ local n; for n in $(seq 1 30); do
 if systemctl is-active --quiet novastaff && curl -fsS --max-time 2 http://127.0.0.1:8080/login | grep -q 'Welcome back' && [[ "$(curl -s --max-time 2 -o /dev/null -w '%{http_code}' http://127.0.0.1:8080/)" == 303 ]]; then return 0; fi
 sleep 1
 done; return 1; }
if install -m 0755 "$build/target/release/novastaff" /usr/local/bin/novastaff.new &&
 mv -T /usr/local/bin/novastaff.new /usr/local/bin/novastaff &&
 systemctl start novastaff && health; then
 printf '%s\n' "$target" > "$checkpoint/deployed-commit"
 publish_update_status passed "$target" || echo "Unable to publish update status" >&2
 echo "Update passed local health checks. Check public login and business workflows."
 echo "Checkpoint: $checkpoint"
else
 systemctl stop novastaff || true
 publish_update_status failed "$target" || echo "Unable to publish update status" >&2
 echo "Update failed. Service stopped to prevent writes to migrated data." >&2
 echo "Preserved prior binary and database: $checkpoint" >&2
 echo "Manual recovery required; automatic rollback is unsafe after database migrations or external side effects." >&2
 exit 1
fi
