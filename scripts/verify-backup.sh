#!/usr/bin/env bash
set -euo pipefail
umask 077
[[ $# == 1 || $# == 2 ]] || { echo "Usage: bash scripts/verify-backup.sh ARCHIVE [--stage]"; exit 1; }
[[ $# == 1 || "$2" == "--stage" ]] || exit 1
if [[ $# == 2 ]]; then [[ $EUID == 0 ]] || exit 1; install -d -m 0700 /var/backups/novastaff/recovery; fi
command -v sqlite3 >/dev/null
if [[ $# == 2 ]]; then stage="$(mktemp -d /var/backups/novastaff/recovery/stage.XXXXXXXX)"; else stage="$(mktemp -d)"; fi
trap 'rm -rf -- "$stage"' EXIT
python3 - "$1" "$stage" <<'PY'
import sys, tarfile, pathlib, shutil, hashlib
expected = {"novastaff.db", "mfa.key", "users", "smtp.conf", "tls.key", "tls.crt", "SHA256SUMS"}
with tarfile.open(sys.argv[1], "r:gz") as archive:
    members = archive.getmembers()
    if len(members) != len(expected) or {m.name for m in members} != expected or any(not m.isfile() for m in members):
        raise SystemExit("Unexpected archive contents")
    for member in members:
        with archive.extractfile(member) as source, open(pathlib.Path(sys.argv[2]) / member.name, "xb") as output:
            shutil.copyfileobj(source, output)
root = pathlib.Path(sys.argv[2])
manifest = {}
for line in (root / "SHA256SUMS").read_text().splitlines():
    digest, name = line.split("  ", 1)
    if name not in expected - {"SHA256SUMS"} or name in manifest: raise SystemExit("Invalid manifest")
    manifest[name] = digest
if set(manifest) != expected - {"SHA256SUMS"}: raise SystemExit("Incomplete manifest")
for name, digest in manifest.items():
    with (root / name).open("rb") as source:
        if hashlib.file_digest(source, "sha256").hexdigest() != digest: raise SystemExit("Checksum mismatch: " + name)
PY
[[ "$(stat -c %s "$stage/mfa.key")" == 32 ]]
[[ "$(sqlite3 "$stage/novastaff.db" "PRAGMA integrity_check;")" == ok ]]
[[ -z "$(sqlite3 "$stage/novastaff.db" "PRAGMA foreign_key_check;")" ]]
if [[ $# == 2 ]]; then
 trap - EXIT
 echo "Verified recovery files: $stage (root-only; no live data changed)"
else
 echo "Backup integrity verified. No live data changed."
fi
