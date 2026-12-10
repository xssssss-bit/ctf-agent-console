"""Tests for the offline DACTF orchestration benchmark."""
import unittest

from benchmark import CASES, run_benchmark


class BenchmarkTests(unittest.TestCase):
    def test_offline_benchmark_covers_all_modes_and_cases(self):
        report = run_benchmark()
        self.assertEqual(report["benchmark_type"], "orchestration_contract_only")
        self.assertEqual(report["cases"], len(CASES))
        self.assertEqual(report["runs"], len(CASES) * 3)
        self.assertEqual(report["verified_runs"], report["runs"])
        self.assertEqual(set(report["by_solver_count"]), {"1", "2", "3"})
        self.assertIn("do not measure model solve rate", report["warning"])

    def test_every_run_records_agent_count_and_mode(self):
        report = run_benchmark()
        for row in report["results"]:
            self.assertGreaterEqual(row["agent_calls"], 3)
            self.assertGreaterEqual(row["elapsed_ms"], 0)
            self.assertEqual(row["mode"], "synthetic_offline")
            self.assertTrue(row["verified"])


if __name__ == "__main__":
    unittest.main()