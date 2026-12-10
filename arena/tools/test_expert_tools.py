# -*- coding: utf-8 -*-
"""Tests for role-scoped, read-only expert tools."""
import pathlib
import tempfile
import unittest
import zipfile

from expert_tools import ROLES, run_tool, tool_catalog


class ExpertToolTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)
        (self.root / "sample.txt").write_text("alpha beta\nflag format is not a secret\n", encoding="utf-8")
        (self.root / "blob.bin").write_bytes(b"\x00\x01Hello world\x00" * 4)

    def tearDown(self):
        self.tmp.cleanup()

    def test_each_expert_has_a_nonempty_toolbox(self):
        for role, tools in ROLES.items():
            with self.subTest(role=role):
                self.assertTrue(tools)
                self.assertIn("list_files", tools)

    def test_role_cannot_call_unassigned_tool(self):
        with self.assertRaises(PermissionError):
            run_tool(str(self.root), "web", "elf_info", "sample.txt")

    def test_crypto_can_measure_entropy_and_decode(self):
        self.assertIn("shannon_entropy_bits_per_byte",
                      run_tool(str(self.root), "crypto", "entropy", "blob.bin"))
        (self.root / "encoded.txt").write_text("aGVsbG8=", encoding="ascii")
        result = run_tool(str(self.root), "crypto", "decode_text", "encoded.txt")
        self.assertEqual(result["decoded_text"], "hello")

    def test_file_tools_are_read_only(self):
        before = (self.root / "sample.txt").read_bytes()
        run_tool(str(self.root), "recon", "sha256", "sample.txt")
        run_tool(str(self.root), "recon", "strings", "blob.bin")
        self.assertEqual((self.root / "sample.txt").read_bytes(), before)

    def test_path_traversal_is_rejected(self):
        with self.assertRaises((ValueError, FileNotFoundError)):
            run_tool(str(self.root), "recon", "file_info", "../outside.txt")

    def test_archive_listing_does_not_extract(self):
        archive = self.root / "sample.zip"
        with zipfile.ZipFile(archive, "w") as zf:
            zf.writestr("../escape.txt", "not extracted")
        result = run_tool(str(self.root), "recon", "archive_list", "sample.zip")
        self.assertEqual(result["count"], 1)
        self.assertFalse((self.root.parent / "escape.txt").exists())

    def test_tool_catalog_is_role_specific(self):
        self.assertIn("entropy", tool_catalog("crypto"))
        self.assertNotIn("elf_info", tool_catalog("web"))

    def test_tool_catalog_binds_active_challenge_workspace(self):
        catalog = tool_catalog("crypto", str(self.root))
        self.assertIn(str(self.root), catalog)
        self.assertIn("entropy", catalog)
        self.assertNotIn("--workspace .", catalog)



    def test_trusted_plugin_is_loaded_and_role_scoped(self):
        (self.root / "program.bin").write_bytes(b"\\x7fELF" + b"\\x00" * 20)
        result = run_tool(str(self.root), "recon", "magic_header", "program.bin")
        self.assertTrue(result["plugin"])
        self.assertEqual(result["result"]["detected_type"], "ELF")
        with self.assertRaises(PermissionError):
            run_tool(str(self.root), "crypto", "magic_header", "program.bin")


if __name__ == "__main__":
    unittest.main()
