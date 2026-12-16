#!/usr/bin/env bash
set -euo pipefail
umask 077
[[ $EUID == 0 && $# == 2 ]] || { echo "Usage (root): verify-encrypted-backup.sh ENCRYPTED_ARCHIVE AGE_IDENTITY_FILE"; exit 1; }
command -v age >/dev/null
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
age -d -i "$2" -o "$work/backup.tar.gz" "$1"
bash "$(dirname "$0")/verify-backup.sh" "$work/backup.tar.gz"
echo "Encrypted backup verified; no live data changed."
