"""Root-only local NovaStaff backup and offline archive verification."""
import argparse
import contextlib
import fcntl
import grp
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import tarfile
import tempfile
import time

CONFIG = ("mfa.key", "users", "smtp.conf", "tls.key", "tls.crt")
DATA = ("novastaff.db", *CONFIG)
MEMBERS = set(DATA) | {"SHA256SUMS.json"}


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def db_check(path):
    with contextlib.closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        if db.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
            raise ValueError("Database integrity check failed")
        if db.execute("PRAGMA foreign_key_check").fetchone() is not None:
            raise ValueError("Database foreign key check failed")


def verify(path):
    # Never extract paths supplied by the archive. Only fixed regular filenames.
    with tempfile.TemporaryDirectory(prefix="novastaff-verify-") as directory:
        stage = Path(directory)
        with tarfile.open(path, "r:gz") as archive:
            seen = set()
            for member in archive:
                if member.name not in MEMBERS or member.name in seen or not member.isfile():
                    raise ValueError("Unexpected archive member")
                seen.add(member.name)
                with archive.extractfile(member) as source, (stage / member.name).open("xb") as dest:
                    shutil.copyfileobj(source, dest)
            if seen != MEMBERS:
                raise ValueError("Incomplete archive")
        manifest = json.loads((stage / "SHA256SUMS.json").read_text())
        if manifest != {name: digest(stage / name) for name in DATA}:
            raise ValueError("Checksum mismatch")
        if (stage / "mfa.key").stat().st_size != 32:
            raise ValueError("Invalid MFA key")
        db_check(stage / "novastaff.db")


def create(db, config, dest):
    """Snapshot SQLite using its online backup API, without touching live files."""
    with tempfile.TemporaryDirectory(prefix=".stage-", dir=dest) as directory:
        stage = Path(directory)
        before = {}
        for name in CONFIG:
            source = config / name
            if source.is_symlink() or not source.is_file():
                raise ValueError("Missing or nonregular configuration: " + name)
            before[name] = digest(source)
            shutil.copyfile(source, stage / name)
        if db.is_symlink() or not db.is_file():
            raise ValueError("Missing or nonregular database")
        with contextlib.closing(sqlite3.connect(db.as_uri() + "?mode=ro", uri=True, timeout=10)) as source:
            with contextlib.closing(sqlite3.connect(stage / "novastaff.db")) as target:
                deadline = time.monotonic() + 300
                def progress(*_):
                    if time.monotonic() > deadline:
                        raise TimeoutError("SQLite backup exceeded five minutes")
                source.backup(target, pages=128, progress=progress, sleep=0.1)
        if any(digest(config / x) != before[x] or digest(stage / x) != before[x] for x in CONFIG):
            raise ValueError("Configuration changed during backup; retry")
        db_check(stage / "novastaff.db")
        (stage / "SHA256SUMS.json").write_text(json.dumps({x: digest(stage / x) for x in DATA}))
        temporary = stage / "archive.tar.gz"
        with tarfile.open(temporary, "w:gz") as archive:
            for name in sorted(MEMBERS):
                archive.add(stage / name, arcname=name, recursive=False)
        verify(temporary)
        os.chmod(temporary, 0o600)
        final = dest / ("novastaff-" + time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()) + "-" + stage.name.removeprefix(".stage-") + ".tar.gz")
        with temporary.open("rb") as stream:
            os.fsync(stream.fileno())
        os.replace(temporary, final)
        fd = os.open(dest, os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        return final


def private_directory(path, mode, gid):
    path.mkdir(mode=mode, parents=False, exist_ok=True)
    if path.is_symlink() or not path.is_dir() or path.stat().st_uid != 0:
        raise ValueError("Unsafe directory: " + str(path))
    os.chown(path, 0, gid)
    os.chmod(path, mode)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("create")
    checking = sub.add_parser("verify")
    checking.add_argument("archive", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    if os.geteuid() != 0:
        parser.error("Run as root; archives contain private data and credentials")
    if args.command == "verify":
        verify(args.archive)
        print("Archive integrity verified; no live data changed.")
        return
    destination = Path("/var/backups/novastaff")
    status = Path("/var/lib/novastaff-backup-status")
    gid = grp.getgrnam("novastaff").gr_gid
    private_directory(destination, 0o700, 0)
    private_directory(status, 0o750, gid)
    with open("/run/lock/novastaff-backup.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        archive = create(Path("/var/lib/novastaff/novastaff.db"), Path("/etc/novastaff"), destination)
        print("Verified private backup:", archive)
        with tempfile.NamedTemporaryFile(mode="w", dir=status, delete=False) as stream:
            temp = Path(stream.name)
            stream.write(f"{int(time.time())}\n{archive.stat().st_size}\n")
        try:
            os.chown(temp, 0, gid)
            os.chmod(temp, 0o640)
            os.replace(temp, status / "latest")
        finally:
            temp.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
