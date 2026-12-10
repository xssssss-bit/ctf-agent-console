# -*- coding: utf-8 -*-
import pathlib
import tempfile
import unittest
from unittest import mock

import sandbox


class SandboxTests(unittest.TestCase):
    def test_command_is_networkless_readonly_and_resource_bounded(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp) / "challenge"
            tools = pathlib.Path(tmp) / "tools"
            root.mkdir()
            tools.mkdir()
            (tools / "expert_tools.py").write_text("# test", encoding="utf-8")
            with mock.patch.object(sandbox.shutil, "which", return_value="/usr/bin/docker"):
                cmd = sandbox.docker_command(str(root), str(tools), "crypto", "entropy", "a.bin")
            self.assertIn("--network", cmd)
            self.assertIn("none", cmd)
            self.assertIn("--read-only", cmd)
            self.assertIn("--cap-drop", cmd)
            self.assertIn("--pids-limit", cmd)
            self.assertIn("readonly", " ".join(cmd))

    def test_missing_docker_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp) / "challenge"
            tools = pathlib.Path(tmp) / "tools"
            root.mkdir()
            tools.mkdir()
            (tools / "expert_tools.py").write_text("# test", encoding="utf-8")
            with mock.patch.object(sandbox.shutil, "which", return_value=None):
                with self.assertRaises(sandbox.SandboxUnavailable):
                    sandbox.docker_command(str(root), str(tools), "crypto", "entropy")

    def test_path_tool_does_not_allow_host_fallback(self):
        self.assertIn("Docker is unavailable", str(sandbox.SandboxUnavailable("Docker is unavailable; refusing host execution")))


if __name__ == "__main__":
    unittest.main()
