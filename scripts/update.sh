#!/usr/bin/env bash
# Application-only update; never reconfigure the reverse proxy or credentials.
set -euo pipefail
umask 077
[[ $EUID == 0 ]] || { echo "Run as root." >&2; exit 1; }
[[ $# -le 1 ]] || { echo "Usage: bash scripts/update.sh [approved full commit SHA]" >&2; exit 1; }
cd "$(dirname "$0")/.."
root="$(pwd -P)"
exec 9>/run/lock/novastaff-update.lock
flock -n 9 || { echo "Another update is running." >&2; exit 1; }
git fetch origin main
upstream="$(git rev-parse FETCH_HEAD)"
target="${1:-$upstream}"
[[ "$target" =~ ^([0-9a-f]{40}|[0-9a-f]{64})$ ]] || { echo "Expected a full commit SHA." >&2; exit 1; }
[[ "$(git rev-parse --verify "$target^{commit}")" == "$target" ]] && git merge-base --is-ancestor "$target" "$upstream" || { echo "Target is not a commit on fetched main." >&2; exit 1; }
# A separate worktree avoids overwriting an existing locally generated Cargo.lock.
source /root/.cargo/env
build="$(mktemp -d /var/tmp/novastaff-build.XXXXXXXX)"
cleanup(){ git -C "$root" worktree remove --force "$build" >/dev/null 2>&1 || true; rmdir "$build" 2>/dev/null || true; }
trap cleanup EXIT
git worktree add --detach "$build" "$target"
(cd "$build"; export CARGO_TARGET_DIR="$build/target"; cargo test --locked; cargo build --release --locked)
[[ -f "$build/target/release/novastaff" && -f /usr/local/bin/novastaff && -f /var/lib/novastaff/novastaff.db ]] || { echo "Expected existing installation and built binary." >&2; exit 1; }
[[ "$(systemctl show novastaff -p WorkingDirectory --value)" == /var/lib/novastaff ]] || { echo "Nonstandard service data path; manual update required." >&2; exit 1; }
[[ "$(systemctl show novastaff -p ExecStart --value)" == *"path=/usr/local/bin/novastaff ;"* ]] || { echo "Nonstandard service binary; manual update required." >&2; exit 1; }
systemctl is-active --quiet novastaff
command -v sqlite3 >/dev/null || { echo "Install sqlite3 before updating." >&2; exit 1; }
install -d -m 0700 /var/backups/novastaff-updates
checkpoint="$(mktemp -d /var/backups/novastaff-updates/update.XXXXXXXX)"
exec 8>/run/lock/novastaff-backup.lock
flock -n 8 || { echo "Another backup is running." >&2; exit 1; }
printf '%s\n' "$target" > "$checkpoint/target-commit"
cp -a /usr/local/bin/novastaff "$checkpoint/novastaff"
cp -a /etc/novastaff "$checkpoint/config"
echo "Stopping NovaStaff briefly for checkpoint: $checkpoint"
systemctl stop novastaff
# No database replacement or migration has been attempted at this point.
if ! ( [[ "$(systemctl show novastaff -p MainPID --value)" == 0 ]] &&
 cp -a /var/lib/novastaff "$checkpoint/data" &&
 [[ "$(sqlite3 -readonly "$checkpoint/data/novastaff.db" 'PRAGMA integrity_check;')" == ok ]] &&
 (cd "$checkpoint"; sha256sum novastaff data/novastaff.db config/mfa.key > SHA256SUMS)); then
 systemctl start novastaff || true
 echo "Checkpoint failed; application update not attempted: $checkpoint" >&2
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
 echo "Update passed local health checks. Verify the public login and business workflows."
 echo "Installed commit: $target"
 echo "Checkpoint: $checkpoint"
else
 systemctl stop novastaff || true
 echo "Update failed; service stopped. Prior binary, data, and configuration preserved: $checkpoint" >&2
 echo "Manual recovery required; automatic rollback can discard migrated records or replay external effects." >&2
 exit 1
fi
