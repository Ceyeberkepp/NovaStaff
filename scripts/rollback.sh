#!/usr/bin/env bash
set -euo pipefail
umask 077
source "$(dirname "$0")/update-status.sh"
[[ $EUID == 0 && $# == 2 && "$2" == "--confirm-data-rollback" ]] || { echo "Usage: rollback.sh CHECKPOINT --confirm-data-rollback"; exit 1; }
checkpoint="$(realpath -e -- "$1")"
[[ "$(dirname "$checkpoint")" == /var/backups/novastaff-updates && "$(basename "$checkpoint")" =~ ^update\.[A-Za-z0-9]+$ ]] || exit 1
exec 9>/run/lock/novastaff-update.lock
flock -n 9 || exit 1
exec 8>/run/lock/novastaff-backup.lock
flock -n 8 || exit 1
for f in novastaff novastaff.db config/mfa.key SHA256SUMS; do
 [[ -f "$checkpoint/$f" && ! -L "$checkpoint/$f" ]] || exit 1
done
# Recompute only the known files, rather than following arbitrary manifest paths.
(cd "$checkpoint"; sha256sum novastaff novastaff.db config/mfa.key | cmp - SHA256SUMS)
[[ "$(sqlite3 -readonly "$checkpoint/novastaff.db" 'PRAGMA integrity_check;')" == ok ]]
cmp -s "$checkpoint/config/mfa.key" /etc/novastaff/mfa.key || { echo "MFA key changed; manual recovery required"; exit 1; }
# Refuse to replay old email jobs while SMTP is enabled or its configuration is uncertain.
[[ -f /etc/novastaff/smtp.conf ]] || exit 1
awk -F= '$1=="ENABLED"{n++; if($2!="no")bad=1} END{exit !(n==1&&!bad)}' /etc/novastaff/smtp.conf || { echo "Disable SMTP and reconcile external effects before rollback"; exit 1; }
db=/var/lib/novastaff/novastaff.db
bin=/usr/local/bin/novastaff
rescue="$(mktemp -d /var/backups/novastaff-updates/rescue.XXXXXXXX)"
echo "Preserving current data in $rescue. Rollback discards changes made since the selected checkpoint."
systemctl stop novastaff
if ! systemctl is-active --quiet novastaff && [[ "$(systemctl show -p MainPID --value novastaff)" == 0 ]]; then
  :
else
  echo "Service still running"; exit 1
fi
# Preserve current files even if the failed release left an unreadable database.
for f in "$db" "$db-wal" "$db-shm" "$bin"; do
 if [[ -f "$f" ]]; then
  if [[ "$f" == "$bin" ]]; then cp -a -- "$f" "$rescue/previous-binary"; else cp -a -- "$f" "$rescue/"; fi
 fi
done
cp -a /etc/novastaff "$rescue/config"
install -o novastaff -g novastaff -m 0600 "$checkpoint/novastaff.db" "$db.rollback"
install -m 0755 "$checkpoint/novastaff" "$bin.rollback"
rm -f -- "$db-wal" "$db-shm"
mv -T "$db.rollback" "$db"
mv -T "$bin.rollback" "$bin"
if systemctl start novastaff; then
 for n in $(seq 1 30); do
  if systemctl is-active --quiet novastaff && curl -fsS --max-time 2 http://127.0.0.1:8080/login | grep -q 'Welcome back' && [[ "$(curl -s --max-time 2 -o /dev/null -w '%{http_code}' http://127.0.0.1:8080/)" == 303 ]]; then
   publish_update_status rollback "$(cat "$checkpoint/target-commit")" || echo "Unable to publish update status" >&2
   echo "Rollback passed local checks. Validate business records and public login before resuming operations."
   echo "Rescue copy: $rescue"
   exit 0
  fi
  sleep 1
 done
fi
systemctl stop novastaff || true
echo "Rollback failed. Service stopped; both checkpoint and rescue copy retained at $checkpoint and $rescue." >&2
exit 1
