#!/usr/bin/env bash
set -euo pipefail
umask 077
[[ $EUID == 0 ]] || { echo "Run as root." >&2; exit 1; }
[[ $# == 0 ]] || { echo "Usage: bash scripts/install-backup-timer.sh" >&2; exit 1; }
cd "$(dirname "$0")/.."
test -f /var/lib/novastaff/novastaff.db
getent group novastaff >/dev/null
if systemctl is-active --quiet novastaff-backup.service || systemctl is-active --quiet novastaff-backup.timer; then
  echo "Backup service or timer is active; stop it during a reviewed maintenance window before replacing units." >&2; exit 1
fi
/usr/bin/python3 -c 'import sys,sqlite3; assert sys.version_info >= (3,11), "Python 3.11+ required"'
for d in /usr/local/lib/novastaff /var/backups/novastaff /var/lib/novastaff-backup-status; do
  if [[ -L "$d" || ( -e "$d" && ( ! -d "$d" || "$(stat -c %u "$d")" != 0 ) ) ]]; then
    echo "Unsafe existing directory: $d" >&2; exit 1
  fi
done
install -d -o root -g root -m 0755 /usr/local/lib/novastaff
install -d -o root -g root -m 0700 /var/backups/novastaff
install -d -o root -g novastaff -m 0750 /var/lib/novastaff-backup-status
systemd-analyze verify deploy/novastaff-backup.service deploy/novastaff-backup.timer
install -o root -g root -m 0644 scripts/backup.py /usr/local/lib/novastaff/backup.py
install -o root -g root -m 0644 deploy/novastaff-backup.service /etc/systemd/system/novastaff-backup.service
install -o root -g root -m 0644 deploy/novastaff-backup.timer /etc/systemd/system/novastaff-backup.timer
systemctl daemon-reload
# Do not enable an untested timer. The operator first runs the service manually.
echo "Files installed. Test with: systemctl start novastaff-backup.service"
echo "Review the journal and backup status, then enable with: systemctl enable --now novastaff-backup.timer"
