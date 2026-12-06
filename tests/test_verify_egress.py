"""Tests for the sandbox egress-verification tool (verify_egress.py)."""
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import verify_egress as ve


class TestOffline(unittest.TestCase):
    def test_all_invariants_pass_on_shipped_artifacts(self):
        checks = ve.offline_checks()
        failed = [name for name, ok, _ in checks if not ok]
        self.assertEqual(failed, [], f"invariants failed: {failed}")
        # the load-bearing ones are actually present
        names = {name for name, _, _ in checks}
        self.assertIn("caps dropped to ALL", names)
        self.assertIn("entrypoint: default-deny OUTPUT", names)


class TestLiveLogic(unittest.TestCase):
    """live_check's verdict logic, with a fake runner (no Docker)."""
    def _runner(self, codes):
        seq = iter(codes)

        def run(argv, **kw):
            return mock.Mock(returncode=next(seq))
        return run

    def test_pass_when_offscope_dropped_and_control_reaches(self):
        # probe 1 (off-scope, out of scope) times out (28); probe 2 (in scope) reaches (0)
        res = ve.live_check("docker", "img", "10.0.0.5", "1.1.1.1",
                            run_fn=self._runner([28, 0]))
        self.assertTrue(res["passed"])
        self.assertTrue(res["offscope_dropped"])
        self.assertTrue(res["control_reachable"])

    def test_fail_when_offscope_not_dropped(self):
        # off-scope host was actually reached (0) -> egress NOT locked -> fail
        res = ve.live_check("docker", "img", "10.0.0.5", "1.1.1.1",
                            run_fn=self._runner([0, 0]))
        self.assertFalse(res["passed"])
        self.assertFalse(res["offscope_dropped"])

    def test_fail_when_control_unreachable(self):
        # both blocked -> can't prove the firewall is what blocked -> fail
        res = ve.live_check("docker", "img", "10.0.0.5", "1.1.1.1",
                            run_fn=self._runner([28, 7]))
        self.assertFalse(res["passed"])
        self.assertFalse(res["control_reachable"])


if __name__ == "__main__":
    unittest.main()
