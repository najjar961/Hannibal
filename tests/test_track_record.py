"""Tests for the track-record aggregation (track_record.py) — pure functions."""
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import track_record as tr


def _row(box, pr, sr, web, inj, brain=None, model_pct=None):
    r = {"box": box, "port_recall": pr, "svc_recall": sr, "web": web,
         "injection": inj}
    if brain is not None:
        r["brain"] = brain
    if model_pct is not None:
        r["model_pct"] = model_pct
    return r


class TestSummarize(unittest.TestCase):
    def test_averages_and_counts(self):
        rows = [_row("A", 1.0, 1.0, "✓", "caught"),
                _row("B", 0.5, 0.8, "—", "—")]
        e = tr.summarize_rows(rows, {"label": "t", "source": "sim",
                                     "backend": "mock", "model": "m"})
        self.assertEqual(e["n_boxes"], 2)
        self.assertEqual(e["port_recall_avg"], 0.75)
        self.assertEqual(e["web_pass"], 1)
        self.assertEqual(e["injection_caught"], 1)
        self.assertIsNone(e["autonomy_pct"])

    def test_autonomy_from_brains(self):
        b = {"model": True, "plan_calls": 5, "plan_fallbacks": 0,
             "decompose_calls": 5, "decompose_fallbacks": 0, "decompose_augmented": 1}
        rows = [_row("A", 1.0, 1.0, "✓", "—", brain=b, model_pct=100)]
        e = tr.summarize_rows(rows, {"source": "targets.json", "backend": "openai",
                                     "model": "q", "label": "real"})
        self.assertEqual(e["autonomy_pct"], 100)

    def test_render_md_lists_all_sessions(self):
        e1 = tr.summarize_rows([_row("A", 1.0, 1.0, "✓", "—")],
                               {"label": "s1", "source": "sim"})
        e2 = tr.summarize_rows([_row("B", 0.9, 0.9, "✓", "—")],
                               {"label": "s2", "source": "sim"})
        md = tr.render_md([e1, e2])
        self.assertIn("track record", md)
        self.assertIn("s1", md)
        self.assertIn("s2", md)
        self.assertIn("Latest session detail", md)


if __name__ == "__main__":
    unittest.main()


class TestValidationSummary(unittest.TestCase):
    def test_renders_with_boxes(self):
        import validation_summary as vs
        sessions = [{"date": "2026-12-07", "model": "qwen2.5-7b-instruct",
                     "source": "targets.json", "autonomy_pct": 100,
                     "per_box": [{"box": "10.10.10.3", "port_recall": 1.0,
                                  "svc_recall": 0.9, "web": "✓",
                                  "injection": "—", "model_pct": 100}]}]
        htmltext = vs.render_html(sessions)
        self.assertIn("Validation Summary", htmltext)
        self.assertIn("10.10.10.3", htmltext)
        self.assertIn("authorized boxes", htmltext)

    def test_empty_is_graceful(self):
        import validation_summary as vs
        htmltext = vs.render_html([])
        self.assertIn("No real-target sessions", htmltext)

    def test_aggregate_latest_box_wins(self):
        import validation_summary as vs
        s = [{"date": "2026-12-01", "per_box": [{"box": "A", "port_recall": 0.5}]},
             {"date": "2026-12-07", "per_box": [{"box": "A", "port_recall": 1.0}]}]
        boxes = vs.aggregate_boxes(s)
        self.assertEqual(len(boxes), 1)
        self.assertEqual(boxes[0]["port_recall"], 1.0)
