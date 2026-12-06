"""Tests for the autonomy metric (autonomy.py) + its surfacing on a run."""
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from hannibal.autonomy import summarize, aggregate, format_line
from hannibal.config import RunConfig
from hannibal.orchestrator import Orchestrator


class TestSummarize(unittest.TestCase):
    def test_none_for_mock_or_empty(self):
        self.assertIsNone(summarize(None))
        self.assertIsNone(summarize({"model": False, "plan_calls": 3}))

    def test_math(self):
        s = summarize({"model": True, "plan_calls": 4, "plan_fallbacks": 1,
                       "decompose_calls": 6, "decompose_fallbacks": 0,
                       "decompose_augmented": 2})
        self.assertEqual(s["calls"], 10)
        self.assertEqual(s["model_calls"], 9)
        self.assertEqual(s["model_pct"], 90)
        self.assertEqual(s["plan"], [3, 4])
        self.assertEqual(s["decompose"], [6, 6])
        self.assertEqual(s["augmented"], 2)

    def test_zero_calls_is_zero_not_crash(self):
        s = summarize({"model": True})
        self.assertEqual(s["model_pct"], 0)
        self.assertEqual(s["calls"], 0)

    def test_format_line(self):
        line = format_line(summarize({"model": True, "plan_calls": 2,
                                      "plan_fallbacks": 0, "decompose_calls": 2,
                                      "decompose_fallbacks": 0}))
        self.assertIn("AUTONOMY", line)
        self.assertIn("100%", line)


class TestAggregate(unittest.TestCase):
    def test_sums_and_model_flag(self):
        a = {"model": True, "plan_calls": 2, "plan_fallbacks": 1,
             "decompose_calls": 3, "decompose_fallbacks": 1, "decompose_augmented": 0}
        b = {"model": True, "plan_calls": 2, "plan_fallbacks": 0,
             "decompose_calls": 3, "decompose_fallbacks": 0, "decompose_augmented": 1}
        tot = aggregate([a, b])
        self.assertTrue(tot["model"])
        self.assertEqual(tot["plan_calls"], 4)
        s = summarize(tot)
        self.assertEqual(s["calls"], 10)
        self.assertEqual(s["fallbacks"], 2)
        self.assertEqual(s["model_pct"], 80)

    def test_mock_only_has_no_model(self):
        tot = aggregate([{"model": False}, {"model": False}])
        self.assertFalse(tot["model"])
        self.assertIsNone(summarize(tot))


class TestRunSurfacing(unittest.TestCase):
    def test_mock_run_reports_no_autonomy(self):
        with tempfile.TemporaryDirectory() as d:
            cfg = RunConfig(objective="x", scope=["10.10.10.5"], backend="mock",
                            workdir=d, max_rounds=3, quiet=True)
            orch = Orchestrator(cfg)
            orch.run()
            self.assertFalse(orch.brain.stats()["model"])
            self.assertIsNone(orch.autonomy)


if __name__ == "__main__":
    unittest.main()
