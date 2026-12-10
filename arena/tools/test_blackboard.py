# -*- coding: utf-8 -*-
"""SQLite evidence ledger tests; isolated temporary database."""
import os
import tempfile
import unittest

from blackboard import Blackboard


class BlackboardEvidenceTests(unittest.TestCase):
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
                self.assertEqual(board.evidence_for("challenge-2"), [])
            finally:
                board.close()


if __name__ == "__main__":
    unittest.main()
