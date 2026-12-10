# -*- coding: utf-8 -*-
import os
import tempfile
import time
import unittest

from blackboard import Blackboard


class AgentLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.board = Blackboard(os.path.join(self.tmp.name, "state.db"))

    def tearDown(self):
        self.board.close()
        self.tmp.cleanup()

    def test_agent_lifecycle_and_heartbeat(self):
        self.board.agent_started("agent-1", "challenge-a", "solver", "provider/model")
        rows = self.board.agents_for_task("challenge-a")
        self.assertEqual(rows[0]["status"], "running")
        self.assertEqual(rows[0]["model"], "provider/model")
        self.assertTrue(self.board.agent_heartbeat("agent-1"))
        self.assertTrue(self.board.agent_finished("agent-1", "succeeded"))
        self.assertEqual(self.board.agents_for_task("challenge-a")[0]["status"], "succeeded")

    def test_stale_is_derived_without_claiming_process_was_killed(self):
        self.board.agent_started("agent-2", "challenge-b", "web", "model-x")
        with self.board._lock:
            self.board._conn.execute(
                "UPDATE swarm_agents SET heartbeat_at=? WHERE agent_id=?",
                (time.time() - 120, "agent-2"))
            self.board._conn.commit()
        row = self.board.agents_for_task("challenge-b", stale_after=30)[0]
        self.assertEqual(row["status"], "stale")
        self.assertIsNone(row["finished_at"])
        self.assertEqual(row["last_error"], "")

    def test_task_isolation(self):
        self.board.agent_started("agent-a", "challenge-a", "solver")
        self.board.agent_started("agent-b", "challenge-b", "solver")
        self.assertEqual(len(self.board.agents_for_task("challenge-a")), 1)
        self.assertEqual(len(self.board.agents_for_task("challenge-b")), 1)

    def test_invalid_terminal_status_rejected(self):
        self.board.agent_started("agent-3", "challenge-c", "verifier")
        with self.assertRaises(ValueError):
            self.board.agent_finished("agent-3", "running")


    def test_monitor_redacts_credentials_from_errors_and_model_metadata(self):
        self.board.agent_started("agent-secret", "challenge-secret", "solver",
                                  "provider/model api_key=topsecret")
        self.board.agent_finished(
            "agent-secret", "failed",
            "request failed Authorization: Bearer abcdefghijklmnop password=hunter2"
        )
        row = self.board.agents_for_task("challenge-secret")[0]
        self.assertNotIn("topsecret", row["model"])
        self.assertNotIn("abcdefghijklmnop", row["last_error"])
        self.assertNotIn("hunter2", row["last_error"])
        self.assertIn("[REDACTED]", row["last_error"])


if __name__ == "__main__":
    unittest.main()
