import gzip
import io
import os
from pathlib import Path
import stat
import sys
import tarfile
import tempfile
import unittest
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src/panel/core"))
import safe_archive as archive


class ArchiveTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.root = self.base / "root"
        self.root.mkdir()

    def test_regular_formats(self):
        source = self.base / "a.zip"
        with zipfile.ZipFile(source, "w") as z:
            z.writestr("a/file", b"one")
        archive.stage(source, self.root)
        self.assertEqual((self.root / "a/file").read_bytes(), b"one")
        source = self.base / "b.tgz"
        with tarfile.open(source, "w:gz") as tar:
            entry = tarfile.TarInfo("./b/file")
            entry.size = 3
            tar.addfile(entry, io.BytesIO(b"two"))
        archive.stage(source, self.root)
        self.assertEqual((self.root / "b/file").read_bytes(), b"two")
        source = self.base / "c.gz"
        source.write_bytes(gzip.compress(b"three"))
        archive.stage(source, self.root)
        self.assertEqual((self.root / "c").read_bytes(), b"three")

    def test_reject_paths_and_links(self):
        for name in ("../bad", "/top", "a/../../bad", "C:/bad", "a\\bad", "bad\0file"):
            with self.assertRaises(ValueError):
                archive.parts(name, False)
        source = self.base / "a.zip"
        with zipfile.ZipFile(source, "w") as z:
            entry = zipfile.ZipInfo("link")
            entry.external_attr = stat.S_IFLNK << 16
            z.writestr(entry, "file")
        with self.assertRaises(ValueError):
            archive.stage(source, self.root)
        source = self.base / "a.tar"
        for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.CHRTYPE, tarfile.FIFOTYPE):
            with tarfile.open(source, "w") as tar:
                entry = tarfile.TarInfo("link")
                entry.type = kind
                entry.linkname = "file"
                tar.addfile(entry)
            with self.assertRaises(ValueError):
                archive.stage(source, self.root)

    @unittest.skipUnless(sys.platform == "linux", "Linux openat semantics")
    def test_output_no_follow_and_no_overwrite(self):
        source = self.base / "a.zip"
        with zipfile.ZipFile(source, "w") as z:
            z.writestr("sub/file", b"data")
        sub = self.root / "sub"
        sub.symlink_to(self.base, target_is_directory=True)
        with self.assertRaises(OSError):
            archive.extract(source, self.root)
        self.assertFalse((self.base / "file").exists())
        sub.unlink()
        sub.mkdir()
        existing = self.base / "existing"
        existing.write_bytes(b"original")
        os.link(existing, sub / "file")
        with self.assertRaises(FileExistsError):
            archive.extract(source, self.root)
        self.assertEqual(existing.read_bytes(), b"original")
        (sub / "file").unlink()
        archive.extract(source, self.root)
        self.assertEqual((sub / "file").read_bytes(), b"data")

    def test_public_addresses(self):
        for ip in ("127.0.0.1", "10.0.0.1", "169.254.169.254", "::1", "fc00::1",
                   "100.64.0.1", "168.63.129.16", "224.0.0.1", "::ffff:127.0.0.1"):
            self.assertFalse(archive.public_address(ip))
        self.assertTrue(archive.public_address("1.1.1.1"))


if __name__ == "__main__":
    unittest.main()
