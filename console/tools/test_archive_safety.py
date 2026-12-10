import os
import tarfile
import tempfile
import unittest
import zipfile

from archive_safety import safe_unpack


class SafeArchiveTests(unittest.TestCase):
    def test_extracts_normal_zip(self):
        with tempfile.TemporaryDirectory() as temp:
            archive = os.path.join(temp, "ok.zip")
            with zipfile.ZipFile(archive, "w") as z:
                z.writestr("files/readme.txt", "authorized challenge attachment")
            self.assertEqual(safe_unpack(archive, temp), 1)
            with open(os.path.join(temp, "_extracted", "files", "readme.txt"), encoding="utf-8") as f:
                self.assertEqual(f.read(), "authorized challenge attachment")

    def test_rejects_zip_slip_without_writing_outside(self):
        with tempfile.TemporaryDirectory() as temp:
            archive = os.path.join(temp, "evil.zip")
            with zipfile.ZipFile(archive, "w") as z:
                z.writestr("../escape.txt", "nope")
            self.assertEqual(safe_unpack(archive, temp), 0)
            self.assertFalse(os.path.exists(os.path.join(temp, "escape.txt")))

    def test_rejects_duplicate_paths(self):
        with tempfile.TemporaryDirectory() as temp:
            archive = os.path.join(temp, "duplicate.zip")
            with zipfile.ZipFile(archive, "w") as z:
                z.writestr("same.txt", "one")
                z.writestr("same.txt", "two")
            self.assertEqual(safe_unpack(archive, temp), 0)

    def test_rejects_high_compression_ratio_zip(self):
        with tempfile.TemporaryDirectory() as temp:
            archive = os.path.join(temp, "bomb.zip")
            with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as z:
                z.writestr("payload.txt", "A" * 200000)
            self.assertEqual(safe_unpack(archive, temp), 0)

    def test_extracts_normal_tar(self):
        with tempfile.TemporaryDirectory() as temp:
            source = os.path.join(temp, "source.txt")
            with open(source, "w", encoding="utf-8") as f:
                f.write("tar attachment")
            archive = os.path.join(temp, "ok.tar")
            with tarfile.open(archive, "w") as t:
                t.add(source, arcname="nested/source.txt")
            self.assertEqual(safe_unpack(archive, temp), 1)
            self.assertTrue(os.path.isfile(os.path.join(temp, "_extracted", "nested", "source.txt")))


if __name__ == "__main__":
    unittest.main()
