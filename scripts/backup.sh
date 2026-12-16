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
archive=""
cleanup(){ rm -rf -- "$stage"; if [[ -n "$archive" ]]; then rm -f -- "$archive"; fi; }
trap cleanup EXIT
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
bash "$(dirname "$0")/verify-backup.sh" "$archive"
mv -T "$archive" "$out"
archive=""
# Publish only aggregate status, never archive contents or credentials.
statusdir=/var/lib/novastaff-backup-status
if [[ -d "$statusdir" && ! -L "$statusdir" ]]; then
 statusfile="$(mktemp "$statusdir/.status.XXXXXXXX")"
 if printf '%s\n%s\n' "$(date -u +%s)" "$(stat -c %s "$out")" > "$statusfile" &&
    chown root:novastaff "$statusfile" && chmod 0640 "$statusfile" &&
    mv -T "$statusfile" "$statusdir/latest"; then
  :
 else
  rm -f -- "$statusfile"
  echo "Backup saved, but status publication failed" >&2
 fi
fi
echo "Backup: $out"
echo "Contains credentials and personal data; keep root-only and encrypt before offsite transfer."

# Retention is opt-in. Keep at least seven newest archives and never prune after a failed backup.
if [[ -f /etc/novastaff/backup-retention-days ]]; then
 days="$(cat /etc/novastaff/backup-retention-days)"
 if [[ "$days" =~ ^[0-9]{1,4}$ ]] && (( 10#$days >= 7 && 10#$days <= 3650 )); then
  python3 - "$dest" "$days" <<'PY'
import pathlib, re, sys, time
root = pathlib.Path(sys.argv[1])
pattern = re.compile(r"novastaff-[0-9]{8}T[0-9]{6}Z-[A-Za-z0-9]+\.tar\.gz")
files = [p for p in root.iterdir() if pattern.fullmatch(p.name) and not p.is_symlink() and p.is_file()]
files.sort(key=lambda p: (p.stat().st_mtime, p.name), reverse=True)
cutoff = time.time() - int(sys.argv[2]) * 86400
for p in files[7:]:
    if p.stat().st_mtime < cutoff:
        p.unlink()
        print("Pruned expired backup:", p.name)
PY
 else
  echo "Invalid retention policy; no backups removed" >&2
 fi
fi
