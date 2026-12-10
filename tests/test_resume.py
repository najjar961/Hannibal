"""Tests for crash/reboot recovery (`hannibal resume`, hannibal/runstate.py).

The guarantees: a run cut off mid-round finishes with the same findings as one
that never stopped; budgets carry over (no fresh budget by crashing); scope and
the other rules of engagement can't be changed on resume; a live run needs
--execute again; a tampered audit log, a finished run, or a still-running
process all refuse; the audit chain stays intact across the resume.
"""
from __future__ import annotations

import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from hannibal import runstate
from hannibal.audit import AuditLog
from hannibal.cli import main
from hannibal.config import RunConfig
from hannibal.orchestrator import Orchestrator
from hannibal.store import Store

SCOPE = ["10.10.10.0/24"]


def _keys(workdir):
    st = Store(os.path.join(workdir, "hannibal.sqlite"))
    try:
        return {(f.kind, f.target) for f in st.all_findings()}
    finally:
        st.close()


def _quiet(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = main(argv)
    return rc, out.getvalue(), err.getvalue()


class _Crash(Exception):
    pass


class TestResume(unittest.TestCase):
    def _tmp(self):
        d = tempfile.mkdtemp(prefix="hannibal_resume_")
        self.addCleanup(shutil.rmtree, d, True)
        return d

    def _crash_after(self, workdir, n_tasks, **cfg_kw):
        """Start a run and blow it up after n tasks have finished."""
        cfg = RunConfig(objective="map lab", scope=SCOPE, workdir=workdir,
                        quiet=True, workers=1, **cfg_kw)
        o = Orchestrator(cfg)
        real = o._run_one
        count = {"n": 0}

        def flaky(task):
            if count["n"] >= n_tasks:
                raise _Crash("power cut")
            count["n"] += 1
            return real(task)

        o._run_one = flaky
        with self.assertRaises(_Crash):
            o.run()
        o.store.close()
        return o

    def test_crash_then_resume_matches_clean_run(self):
        clean = self._tmp()
        Orchestrator(RunConfig(objective="map lab", scope=SCOPE, workdir=clean,
                               quiet=True, workers=1)).run()
        wd = self._tmp()
        self._crash_after(wd, 3)
        self.assertEqual(runstate.load(wd)["status"], runstate.CRASHED)
        rc, out, err = _quiet(["resume", wd])
        self.assertEqual(rc, 0, err)
        self.assertEqual(runstate.load(wd)["status"], runstate.FINISHED)
        self.assertEqual(_keys(wd), _keys(clean))
        ok, msg, _ = AuditLog.verify(os.path.join(wd, "audit.log"))
        self.assertTrue(ok, msg)
        events = [json.loads(l)["event"] for l in open(os.path.join(wd, "audit.log"))]
        self.assertIn("run_resumed", events)
        self.assertEqual(events.count("run_start"), 1)

    def test_interrupted_tasks_are_rerun(self):
        wd = self._tmp()
        self._crash_after(wd, 2)
        st = Store(os.path.join(wd, "hannibal.sqlite"))
        stuck = st._conn.execute(
            "SELECT COUNT(*) FROM tasks WHERE status='running'").fetchone()[0]
        st.close()
        self.assertGreater(stuck, 0)            # the crash left one mid-flight
        o = Orchestrator(runstate.restore_config(runstate.load(wd), wd, quiet=True))
        self.assertEqual(o.prepare_resume(runstate.load(wd)), stuck)
        o.run()

    def test_budget_carries_over(self):
        wd = self._tmp()
        self._crash_after(wd, 3, max_rounds=3)
        before = runstate.load(wd)["progress"]
        self.assertGreaterEqual(before["rounds"], 1)
        o = Orchestrator(runstate.restore_config(runstate.load(wd), wd, quiet=True))
        o.prepare_resume(runstate.load(wd))
        st = o.budget.state()
        self.assertEqual((st.rounds, st.commands),
                         (before["rounds"], before["commands"]))
        o.run()
        self.assertLessEqual(runstate.load(wd)["progress"]["rounds"], 3)

    def test_scope_is_locked(self):
        wd = self._tmp()
        self._crash_after(wd, 1)
        with self.assertRaises(ValueError):
            runstate.restore_config(runstate.load(wd), wd, scope=["0.0.0.0/0"])
        with self.assertRaises(ValueError):
            runstate.restore_config(runstate.load(wd), wd, max_auto_tier=2)

    def test_live_run_needs_execute_again(self):
        wd = self._tmp()
        self._crash_after(wd, 1)
        state = runstate.load(wd)
        state["config"]["execute"] = True       # pretend it was live
        runstate._write_atomic(runstate.state_path(wd), state)
        rc, _, err = _quiet(["resume", wd])
        self.assertEqual(rc, 2)
        self.assertIn("--execute", err)

    def test_dry_run_cannot_be_upgraded_to_live(self):
        wd = self._tmp()
        self._crash_after(wd, 1)
        rc, _, err = _quiet(["resume", wd, "--execute"])
        self.assertEqual(rc, 2)
        self.assertIn("locked", err)

    def test_finished_run_refuses(self):
        wd = self._tmp()
        Orchestrator(RunConfig(objective="x", scope=SCOPE, workdir=wd,
                               quiet=True)).run()
        rc, _, err = _quiet(["resume", wd])
        self.assertEqual(rc, 2)
        self.assertIn("already finished", err)

    def test_tampered_audit_refuses(self):
        wd = self._tmp()
        self._crash_after(wd, 2)
        path = os.path.join(wd, "audit.log")
        lines = open(path, encoding="utf-8").read().splitlines()
        lines[1] = lines[1].replace("map lab", "edited!")
        if lines[1] == open(path, encoding="utf-8").read().splitlines()[1]:
            lines.pop(1)                        # fall back to deleting a line
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
        rc, _, err = _quiet(["resume", wd])
        self.assertEqual(rc, 2)
        self.assertIn("audit log failed verification", err)

    def test_hard_kill_stale_lock_is_resumable(self):
        # power cut: status still 'running', lock points at a dead pid
        wd = self._tmp()
        self._crash_after(wd, 2)
        state = runstate.load(wd)
        state["status"] = runstate.RUNNING
        runstate._write_atomic(runstate.state_path(wd), state)
        with open(os.path.join(wd, runstate.LOCK_NAME), "w") as fh:
            fh.write("999999")
        with mock.patch.object(runstate, "_pid_alive", return_value=False):
            rc, _, err = _quiet(["resume", wd])
        self.assertEqual(rc, 0, err)

    def test_live_lock_refuses_resume_and_fresh_wipe(self):
        wd = self._tmp()
        self._crash_after(wd, 2)
        with open(os.path.join(wd, runstate.LOCK_NAME), "w") as fh:
            fh.write("4242")
        with mock.patch.object(runstate, "_pid_alive", return_value=True):
            rc, _, err = _quiet(["resume", wd])
            self.assertEqual(rc, 2)
            self.assertIn("still active", err)
            with self.assertRaises(RuntimeError):
                Orchestrator(RunConfig(objective="x", scope=SCOPE, workdir=wd,
                                       quiet=True))

    def test_api_key_never_saved(self):
        wd = self._tmp()
        Orchestrator(RunConfig(objective="x", scope=SCOPE, workdir=wd,
                               quiet=True, api_key="sk-secret")).run()
        self.assertNotIn("sk-secret", open(runstate.state_path(wd)).read())

    def test_old_run_without_checkpoint(self):
        rc, _, err = _quiet(["resume", self._tmp()])
        self.assertEqual(rc, 2)
        self.assertIn("no checkpoint", err)


if __name__ == "__main__":
    unittest.main()
