#!/usr/bin/env bash
set -euo pipefail
umask 077
[[ $EUID == 0 && $# == 2 ]] || { echo "Usage (root): export-backup.sh ARCHIVE AGE_RECIPIENT_FILE"; exit 1; }
archive="$(realpath -e -- "$1")"
recipient="$(realpath -e -- "$2")"
[[ "$archive" == /var/backups/novastaff/novastaff-*.tar.gz && -f "$archive" ]] || { echo "Select a local NovaStaff backup"; exit 1; }
[[ -f "$recipient" ]] || exit 1
command -v age >/dev/null
exec 9>/run/lock/novastaff-backup.lock
flock -n 9 || { echo "Backup or recovery already running"; exit 1; }
bash "$(dirname "$0")/verify-backup.sh" "$archive"
dest=/var/backups/novastaff/encrypted
install -d -m 0700 "$dest"
out="$dest/$(basename "$archive").age"
[[ ! -e "$out" ]] || { echo "Encrypted export already exists"; exit 1; }
temp="$(mktemp "$dest/.export.XXXXXXXX")"
trap 'rm -f -- "$temp"' EXIT
age -R "$recipient" -o "$temp" "$archive"
[[ -s "$temp" ]]
ln -- "$temp" "$out"
echo "Encrypted export: $out"
echo "Transfer the encrypted file to your offsite destination; retain the private recovery identity separately."
