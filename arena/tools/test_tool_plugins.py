# -*- coding: utf-8 -*-
import pathlib
import tempfile
import unittest

from tool_plugins import ToolRegistry


class ToolRegistryTests(unittest.TestCase):
    def setUp(self):
        self.registry = ToolRegistry({"recon", "crypto", "misc"})

    def test_register_and_filter_by_role(self):
        self.registry.register("entropy_plus", ("crypto",), "entropy helper", lambda path, **kw: {})
        self.assertEqual(self.registry.names_for("crypto"), ("entropy_plus",))
        self.assertEqual(self.registry.names_for("recon"), ())

    def test_rejects_unknown_roles_and_duplicate_names(self):
        with self.assertRaises(ValueError):
            self.registry.register("unsafe_tool", ("root",), "bad", lambda path: {})
        self.registry.register("entropy_plus", ("crypto",), "first", lambda path: {})
        with self.assertRaises(ValueError):
            self.registry.register("entropy_plus", ("crypto",), "duplicate", lambda path: {})

    def test_loads_only_explicit_plugin_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "good.py").write_text(
                "def register(registry):\n"
                "    registry.register('text_probe', ('recon',), 'probe', lambda path, **kw: {'ok': True})\n",
                encoding="utf-8",
            )
            (root / "_ignored.py").write_text("raise RuntimeError('must not load')", encoding="utf-8")
            loaded = self.registry.load_directory(root)
            self.assertEqual(loaded, ("good",))
            self.assertEqual(self.registry.names_for("recon"), ("text_probe",))


if __name__ == "__main__":
    unittest.main()
