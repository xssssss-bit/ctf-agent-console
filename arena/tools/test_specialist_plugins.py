# -*- coding: utf-8 -*-
import pathlib
import struct
import tempfile
import unittest

from expert_tools import run_tool, tool_catalog


class SpecialistPluginTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_crypto_plugins(self):
        import base64
        (self.root / "sample.txt").write_text("value=" + base64.b64encode(b"flag{test}").decode(), encoding="ascii")
        result = run_tool(str(self.root), "crypto", "crypto_base64_candidates", "sample.txt")
        self.assertTrue(result["result"]["candidates"])
        (self.root / "xor.bin").write_bytes(bytes(b ^ 0x42 for b in b"this is a readable xor sample"))
        xor = run_tool(str(self.root), "crypto", "crypto_xor_single_byte", "xor.bin")
        self.assertEqual(xor["result"]["top_candidates"][0]["key_hex"], "42")

    def test_web_url_inventory_does_not_fetch(self):
        (self.root / "page.txt").write_text("visit https://example.invalid/path?a=1&b=2", encoding="utf-8")
        result = run_tool(str(self.root), "web", "web_url_inventory", "page.txt")
        self.assertEqual(result["result"]["urls"][0]["host"], "example.invalid")
        self.assertEqual(result["result"]["urls"][0]["query_keys"], ["a", "b"])

    def test_elf_and_pe_header_helpers(self):
        elf = bytearray(128)
        elf[:6] = b"\x7fELF\x02\x01"
        struct.pack_into("<HHIQQQIHHHHHH", elf, 16, 2, 62, 1, 0x401000, 64, 0, 0, 64, 56, 0, 64, 0, 0)
        (self.root / "x.elf").write_bytes(elf)
        result = run_tool(str(self.root), "pwn", "pwn_elf_hardening", "x.elf")
        self.assertEqual(result["result"]["class_bits"], 64)
        self.assertEqual(result["result"]["nx"], None)
        pe = bytearray(256)
        pe[:2] = b"MZ"
        struct.pack_into("<I", pe, 0x3C, 0x80)
        pe[0x80:0x84] = b"PE\x00\x00"
        struct.pack_into("<HHIIIHH", pe, 0x84, 0x8664, 1, 123, 0, 0, 0xF0, 0x22)
        struct.pack_into("<H", pe, 0x98, 0x20B)
        struct.pack_into("<H", pe, 0x98 + 70, 0x140)
        (self.root / "x.exe").write_bytes(pe)
        pe_result = run_tool(str(self.root), "reverse", "reverse_pe_info", "x.exe")
        self.assertTrue(pe_result["result"]["nx_compat"])

    def test_pcap_metadata(self):
        header = b"\xd4\xc3\xb2\xa1" + struct.pack("<HHIIII", 2, 4, 0, 0, 65535, 1)
        (self.root / "trace.pcap").write_bytes(header)
        result = run_tool(str(self.root), "misc", "misc_pcap_summary", "trace.pcap")
        self.assertEqual(result["result"]["format"], "pcap")
        self.assertEqual(result["result"]["linktype"], 1)

    def test_plugins_are_role_scoped(self):
        (self.root / "sample.txt").write_text("https://example.invalid", encoding="utf-8")
        with self.assertRaises(PermissionError):
            run_tool(str(self.root), "crypto", "web_url_inventory", "sample.txt")



    def test_catalog_discloses_sandbox_is_manual_not_enforced(self):
        catalog = tool_catalog("crypto", str(self.root))
        self.assertIn("SANDBOX INTEGRATION STATUS: MANUAL ONLY", catalog)
        self.assertIn("不能构成安全隔离", catalog)

    def test_specialist_catalogs_expose_only_assigned_plugin_tools(self):
        crypto = tool_catalog("crypto", str(self.root))
        web = tool_catalog("web", str(self.root))
        pwn = tool_catalog("pwn", str(self.root))
        reverse = tool_catalog("reverse", str(self.root))
        misc = tool_catalog("misc", str(self.root))
        self.assertIn("crypto_xor_single_byte", crypto)
        self.assertNotIn("web_url_inventory", crypto)
        self.assertIn("web_url_inventory", web)
        self.assertIn("pwn_elf_hardening", pwn)
        self.assertIn("reverse_pe_info", reverse)
        self.assertIn("misc_pcap_summary", misc)

if __name__ == "__main__":
    unittest.main()
