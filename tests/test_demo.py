"""Integration test for the one-command demo (demo.py).

Runs the demo end-to-end in dry-run (no network/Docker) and asserts every
artifact it promises actually lands.
"""
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import demo


class TestDemo(unittest.TestCase):
    def test_produces_all_artifacts(self):
        with tempfile.TemporaryDirectory() as d:
            wd = os.path.join(d, "demo_run")
            rc = demo.main(["--workdir", wd])
            self.assertEqual(rc, 0)
            for art in ("hannibal.sqlite", "audit.log", "report.html", "attack_paths.mmd"):
                self.assertTrue(os.path.exists(os.path.join(wd, art)),
                                f"missing demo artifact: {art}")


if __name__ == "__main__":
    unittest.main()
