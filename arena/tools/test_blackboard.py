# -*- coding: utf-8 -*-
"""SQLite evidence ledger tests; isolated temporary database."""
import os
import tempfile
import unittest

from blackboard import Blackboard


class BlackboardEvidenceTests(unittest.TestCase):
    def test_message_bus_is_task_scoped_and_recipient_filtered(self):
        with tempfile.TemporaryDirectory() as temp:
            board = Blackboard(os.path.join(temp, "board.db"))
            try:
                self.assertTrue(board.publish_message("event:1", "solver-a", "RSA modulus identified", recipient="verifier"))
                self.assertTrue(board.publish_message("event:2", "solver-b", "different challenge"))
                self.assertFalse(board.publish_message("event:1", "solver-a", "FLAG: flag{secret}"))
                self.assertFalse(board.publish_message("event:1", "solver-a", "token=abc"))
                self.assertFalse(board.publish_message("event:1", "solver-a", "CTF{hidden_answer}"))
                self.assertFalse(board.publish_message("event:1", "solver-a", "sk-1234567890abcdefghijkl"))
                self.assertFalse(board.publish_message("event:1", "solver-a", "Authorization: Bearer abc"))
                verifier = board.messages_for("event:1", recipient="verifier")
                self.assertEqual(len(verifier), 1)
                self.assertEqual(verifier[0]["body"], "RSA modulus identified")
                self.assertEqual(board.messages_for("event:2")[0]["sender"], "solver-b")
                self.assertEqual(board.messages_for("event:1", recipient="solver-b"), [])
                brief = board.message_brief("event:1", recipient="verifier")
                self.assertIn("solver-a -> verifier", brief)
                self.assertNotIn("\\\\n", brief)
            finally:
                board.close()

    def test_evidence_is_deduplicated_and_queryable(self):
        with tempfile.TemporaryDirectory() as temp:
            board = Blackboard(os.path.join(temp, "board.db"))
            try:
                self.assertTrue(board.add_evidence(
                    "event:challenge-1", "file", "files/key.pem",
                    "RSA modulus is 2048 bits", 0.95, "ctf-crypto"
                ))
                self.assertFalse(board.add_evidence(
                    "event:challenge-1", "file", "files/key.pem",
                    "RSA modulus is 2048 bits", 0.95, "ctf-crypto"
                ))
                rows = board.evidence_for("event:challenge-1")
                self.assertEqual(len(rows), 1)
                self.assertEqual(rows[0]["source"], "files/key.pem")
                self.assertAlmostEqual(rows[0]["confidence"], 0.95)
            finally:
                board.close()

    def test_evidence_rejects_secrets(self):
        with tempfile.TemporaryDirectory() as temp:
            board = Blackboard(os.path.join(temp, "board.db"))
            try:
                self.assertFalse(board.add_evidence(
                    "challenge-2", "secret", ".env", "token=secret-value", 1.0
                ))
                self.assertFalse(board.add_evidence(
                    "challenge-2", "config", ".env", "API_KEY: secret-value", 1.0
                ))
                self.assertEqual(board.evidence_for("challenge-2"), [])
            finally:
                board.close()


    def test_evidence_is_scoped_by_competition_and_challenge(self):
        with tempfile.TemporaryDirectory() as temp:
            board = Blackboard(os.path.join(temp, "board.db"))
            try:
                board.add_evidence("event-a:7", "file", "key.pem", "event A key")
                board.add_evidence("event-b:7", "file", "key.pem", "event B key")
                self.assertEqual(board.evidence_for("event-a:7")[0]["summary"], "event A key")
                self.assertEqual(board.evidence_for("event-b:7")[0]["summary"], "event B key")
            finally:
                board.close()


    def test_task_claim_is_atomic_across_blackboard_instances(self):
        with tempfile.TemporaryDirectory() as temp:
            path = os.path.join(temp, "queue.db")
            first = Blackboard(path)
            second = Blackboard(path)
            try:
                self.assertTrue(first.enqueue_task("task-1", "event-a", {"challenge": 7}))
                a = first.claim_task("worker-a", scope="event-a")
                b = second.claim_task("worker-b", scope="event-a")
                self.assertEqual(a["task_id"], "task-1")
                self.assertIsNone(b)
                self.assertFalse(second.complete_task("task-1", "worker-b"))
                self.assertTrue(first.complete_task("task-1", "worker-a"))
                self.assertEqual(first.task_status("task-1")["status"], "done")
            finally:
                first.close()
                second.close()

    def test_concurrent_claimers_never_receive_same_task(self):
        import threading
        with tempfile.TemporaryDirectory() as temp:
            path = os.path.join(temp, "queue.db")
            first = Blackboard(path)
            second = Blackboard(path)
            barrier = threading.Barrier(2)
            claims = []
            errors = []

            def claim(board, owner):
                try:
                    barrier.wait()
                    claims.append(board.claim_task(owner, scope="event:task"))
                except Exception as exc:
                    errors.append(exc)

            try:
                first.enqueue_task("task-race", "event:task", {"id": "race"})
                a = threading.Thread(target=claim, args=(first, "worker-a"))
                b = threading.Thread(target=claim, args=(second, "worker-b"))
                a.start()
                b.start()
                a.join(5)
                b.join(5)
                self.assertFalse(errors)
                winners = [claim for claim in claims if claim is not None]
                self.assertEqual(len(winners), 1)
            finally:
                first.close()
                second.close()

    def test_task_retry_is_bounded_and_owner_checked(self):
        with tempfile.TemporaryDirectory() as temp:
            board = Blackboard(os.path.join(temp, "queue.db"))
            try:
                board.enqueue_task("task-2", "event-a", {"kind": "crypto"}, max_attempts=2)
                claimed = board.claim_task("worker-a")
                self.assertFalse(board.fail_task("task-2", "worker-b", "wrong owner"))
                self.assertTrue(board.fail_task("task-2", "worker-a", "transient"))
                retry = board.claim_task("worker-b")
                self.assertEqual(retry["attempts"], 2)
                self.assertTrue(board.fail_task("task-2", "worker-b", "still failing"))
                self.assertEqual(board.task_status("task-2")["status"], "dead")
                self.assertIsNone(board.claim_task("worker-c"))
            finally:
                board.close()

    def test_expired_task_lease_can_be_reclaimed(self):
        with tempfile.TemporaryDirectory() as temp:
            board = Blackboard(os.path.join(temp, "queue.db"))
            try:
                board.enqueue_task("task-3", "event-b", {"file": "sample.zip"})
                first = board.claim_task("worker-a", lease_seconds=5)
                self.assertIsNotNone(first)
                with board._lock:
                    board._conn.execute(
                        "UPDATE swarm_tasks SET lease_until=? WHERE task_id=?",
                        (0, "task-3"))
                    board._conn.commit()
                second = board.claim_task("worker-b")
                self.assertEqual(second["task_id"], "task-3")
                self.assertEqual(second["attempts"], 2)
            finally:
                board.close()




if __name__ == "__main__":
    unittest.main()
