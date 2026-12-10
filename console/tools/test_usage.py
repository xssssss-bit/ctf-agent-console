# -*- coding: utf-8 -*-
"""Regression tests for OpenCode usage accounting."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import usage


class UsageAccountingTests(unittest.TestCase):
    def test_console_scope_includes_dactf_sessions(self):
        self.assertIn("ses_dactf%", usage.CONSOLE_WHERE)

    def test_by_model_cost_formula_can_include_cache_write_tokens(self):
        table = {"*": {"in": 1.0, "cache": 0.5, "out": 2.0}}
        cost, _ = usage._cost("provider/model", 100, 50, 20, 40, 10, table)
        expected = (110 * 1.0 + 40 * 0.5 + (50 + 20) * 2.0) / 1_000_000
        self.assertAlmostEqual(cost, expected)


if __name__ == "__main__":
    unittest.main()
