# -*- coding: utf-8 -*-
import subprocess
import unittest
from unittest import mock

import process_control


class ProcessControlTests(unittest.TestCase):
    def tearDown(self):
        with process_control._LOCK:
            process_control._ACTIVE.clear()
            process_control._CANCELLED.clear()

    def test_register_and_unregister_only_matching_process(self):
        proc = mock.Mock(spec=subprocess.Popen)
        process_control.register("s1", proc)
        process_control.unregister("s1", mock.Mock(spec=subprocess.Popen))
        self.assertIs(process_control._ACTIVE["s1"], proc)
        process_control.unregister("s1", proc)
        self.assertNotIn("s1", process_control._ACTIVE)

    def test_cancel_marks_session_even_when_process_finished(self):
        proc = mock.Mock(spec=subprocess.Popen)
        proc.poll.return_value = 0
        process_control.register("s2", proc)
        self.assertFalse(process_control.cancel_session("s2"))
        self.assertTrue(process_control.is_cancelled("s2"))

    def test_cancel_running_process_uses_tree_kill_on_windows(self):
        proc = mock.Mock(spec=subprocess.Popen)
        proc.pid = 1234
        proc.poll.return_value = None
        process_control.register("s3", proc)
        with mock.patch.object(process_control.os, "name", "nt"), mock.patch.object(
            process_control.subprocess, "run"
        ) as run:
            self.assertTrue(process_control.cancel_session("s3"))
            self.assertEqual(run.call_args.args[0], ["taskkill", "/PID", "1234", "/T", "/F"])



    def test_pre_cancelled_session_kills_process_when_it_registers(self):
        proc = mock.Mock(spec=subprocess.Popen)
        proc.pid = 4321
        proc.poll.return_value = None
        process_control.cancel_session("queued-session")
        with mock.patch.object(process_control, "cancel_session", return_value=True) as cancel:
            process_control.register("queued-session", proc)
            cancel.assert_called_once_with("queued-session")


if __name__ == "__main__":
    unittest.main()
