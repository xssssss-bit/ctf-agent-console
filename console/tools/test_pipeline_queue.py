# -*- coding: utf-8 -*-
"""Regression tests for the local pipeline queue's cross-instance safety."""
import os
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pipeline


class PipelineQueueSafetyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.old_db = pipeline.CTF.DB
        pipeline.CTF.DB = os.path.join(self.tmp.name, ".console.db")
        pipeline.PIPE.update({"threads": [], "stop": False, "slots": 3, "root": None,
                              "procs": {}, "live": {}, "meta": {}})
        with pipeline.db() as con:
            con.execute(
                "INSERT INTO queue(name,rel,agent,status,attempts,max_attempts,created) "
                "VALUES(?,?,?,?,?,?,?)",
                ("test", "test/1", "ctf-misc", "queued", 0, 3, pipeline.now())
            )

    def tearDown(self):
        pipeline.CTF.DB = self.old_db
        self.tmp.cleanup()

    def test_db_session_closes_connection(self):
        with pipeline.db_session() as con:
            con.execute("SELECT 1")
        with self.assertRaises(Exception):
            con.execute("SELECT 1")

    def test_claim_is_single_winner(self):
        barrier = threading.Barrier(2)
        claimed = []

        def worker():
            barrier.wait()
            claimed.append(pipeline._claim(self.tmp.name))

        threads = [threading.Thread(target=worker) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=5)

        self.assertTrue(all(not thread.is_alive() for thread in threads))
        self.assertEqual(sum(row is not None for row in claimed), 1)

    def test_claim_refuses_exhausted_attempt_budget(self):
        with pipeline.db() as con:
            con.execute("UPDATE queue SET attempts=3,max_attempts=3,status='queued'")
        self.assertIsNone(pipeline._claim(self.tmp.name))

    def test_rescue_never_resets_an_unverified_running_owner(self):
        with pipeline.db() as con:
            con.execute(
                "UPDATE queue SET status='running',session='owned-session',attempts=1"
            )
        self.assertEqual(pipeline.rescue(self.tmp.name), 0)
        with pipeline.db() as con:
            row = con.execute("SELECT status,session FROM queue").fetchone()
        self.assertEqual(row["status"], "running")
        self.assertEqual(row["session"], "owned-session")


if __name__ == "__main__":
    unittest.main()
