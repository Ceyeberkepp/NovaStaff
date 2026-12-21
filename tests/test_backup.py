import importlib.util
import io
from pathlib import Path
import sqlite3
import tarfile
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("backup", Path(__file__).resolve().parents[1] / "scripts/backup.py")
backup = importlib.util.module_from_spec(spec)
spec.loader.exec_module(backup)


class BackupTest(unittest.TestCase):
    def test_online_snapshot_and_verification(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            db = root / "test.db"
            config = root / "config"
            config.mkdir()
            output = root / "output"
            output.mkdir()
            for name in backup.CONFIG:
                (config / name).write_bytes(b"k" * 32 if name == "mfa.key" else b"fixture")
            with sqlite3.connect(db) as c:
                c.execute("PRAGMA journal_mode=WAL")
                c.execute("CREATE TABLE records(value TEXT)")
                c.execute("INSERT INTO records VALUES('fixture')")
            archive = backup.create(db, config, output)
            backup.verify(archive)
            self.assertEqual(archive.stat().st_mode & 0o777, 0o600)
            with tarfile.open(archive) as a:
                self.assertEqual(set(a.getnames()), backup.MEMBERS)
            corrupted = root / "corrupt.tar.gz"
            with tarfile.open(archive) as source, tarfile.open(corrupted, "w:gz") as target:
                for member in source:
                    content = source.extractfile(member).read()
                    if member.name == "users":
                        content = b"tampered"
                        member.size = len(content)
                    target.addfile(member, io.BytesIO(content))
            with self.assertRaisesRegex(ValueError, "Checksum mismatch"):
                backup.verify(corrupted)
            (config / "mfa.key").write_bytes(b"wrong size")
            with self.assertRaises(ValueError):
                backup.create(db, config, output)
            self.assertEqual(len(list(output.iterdir())), 1)

    def test_reject_unsafe_archive(self):
        with tempfile.TemporaryDirectory() as d:
            archive = Path(d) / "bad.tar.gz"
            with tarfile.open(archive, "w:gz") as a:
                m = tarfile.TarInfo("../escape")
                m.size = 1
                a.addfile(m, io.BytesIO(b"x"))
            with self.assertRaises(ValueError):
                backup.verify(archive)


if __name__ == "__main__":
    unittest.main()
