#!/usr/bin/env bash
set -euo pipefail
umask 077
[[ $EUID == 0 ]] || { echo "Run as root"; exit 1; }
command -v sqlite3 >/dev/null || { echo "Install sqlite3 first"; exit 1; }
dest=/var/backups/novastaff
install -d -m 0700 "$dest"
exec 9>/run/lock/novastaff-backup.lock
flock -n 9 || { echo "Backup or recovery already running"; exit 1; }
stage="$(mktemp -d "$dest/.stage.XXXXXXXX")"
trap 'rm -rf -- "$stage"' EXIT
db=/var/lib/novastaff/novastaff.db
[[ -f "$db" ]]
sqlite3 -cmd ".timeout 10000" "$db" ".backup '$stage/novastaff.db'"
[[ "$(sqlite3 "$stage/novastaff.db" "PRAGMA integrity_check;")" == ok ]]
[[ "$(stat -c %s /etc/novastaff/mfa.key)" == 32 ]]
for f in mfa.key users smtp.conf tls.key tls.crt; do install -m 0600 "/etc/novastaff/$f" "$stage/$f"; done
(cd "$stage"; sha256sum novastaff.db mfa.key users smtp.conf tls.key tls.crt > SHA256SUMS)
archive="$(mktemp "$dest/.archive.XXXXXXXX")"
tar -C "$stage" -czf "$archive" novastaff.db mfa.key users smtp.conf tls.key tls.crt SHA256SUMS
out="$dest/novastaff-$(date -u +%Y%m%dT%H%M%SZ)-$(basename "$archive" | cut -d. -f3).tar.gz"
mv -T "$archive" "$out"
echo "Backup: $out"
echo "Contains credentials and personal data; keep root-only and encrypt before offsite transfer."
