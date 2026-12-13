"""Coverage guard: the Commander cannot declare 'done' while recon depth is
missing — regardless of what the model says. Regression for a weak model that
skips host discovery / service enum / web and stops early.
"""
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from hannibal.types import Finding
from hannibal.brain import coverage_next

H = "10.10.10.5"


def port(host, p, svc):  # a bare port scan: name, no version, no 'host' record
    return Finding("port", f"{host}:{p}", f"{p}/tcp open ({svc})",
                   {"port": p, "service": svc}, parent_target=host)

def service(host, p, svc, ver):  # -sV: versioned
    return Finding("service", f"{host}:{p}", f"{svc} {ver}",
                   {"port": p, "service": svc, "version": ver}, parent_target=host)

def web(host):
    return Finding("web", host, "fingerprinted", {}, parent_target=host)

def vulnscan_done(host):
    return Finding("note", f"{host}:vs", "attack phase ran",
                   {"phase": "vulnscan"}, parent_target=host)

def portscan(host):  # evidence that a full -p- scan ran for this host
    return Finding("note", f"portscan:{host}", "full TCP port scan completed",
                   {"phase": "portscan", "status": "done", "full": True},
                   parent_target=host)


class TestCoverageGuard(unittest.TestCase):
    def test_partial_portscan_still_demands_full_scan(self):
        # THE BUG (DC-2 run12): a top-ports scan found 80/22 but no full -p- ran,
        # so SSH on a high port (7744) would be missed. Port findings alone must
        # NOT satisfy discovery — a full scan is still required.
        g = coverage_next([port(H, 80, "http"), port(H, 22, "ssh")])
        self.assertIsNotNone(g, "partial port scan wrongly treated as complete")
        self.assertIn("port", g.goal.lower())

    def test_services_without_versions_force_enum(self):
        # names but no versions -> not service-enumerated (full scan already ran)
        g = coverage_next([portscan(H), port(H, 80, "http")])
        self.assertIn("service", g.goal.lower())

    def test_versioned_then_web_fingerprint_required(self):
        g = coverage_next([portscan(H), service(H, 80, "http", "Apache 2.4")])
        self.assertIsNotNone(g)
        self.assertIn("web", g.goal.lower())

    def test_web_on_nonstandard_port_still_detected(self):
        # web only on 8080 — the old 80/443-only check missed this
        g = coverage_next([portscan(H), service(H, 8080, "http-proxy", "Jetty 9.4")])
        self.assertIsNotNone(g)
        self.assertIn("web", g.goal.lower())

    def test_web_fingerprinted_then_vuln_scan_required(self):
        g = coverage_next([portscan(H), service(H, 80, "http", "Apache 2.4"), web(H)])
        self.assertIsNotNone(g)
        self.assertIn("vuln", g.goal.lower())

    def test_full_depth_is_done(self):
        g = coverage_next([portscan(H), service(H, 80, "http", "Apache 2.4"),
                           web(H), vulnscan_done(H)])
        self.assertIsNone(g, "fully-enumerated host should be complete")

    def test_non_web_host_done_after_full_scan_and_versions(self):
        # a host with only ssh needs no web/vuln phase — once a full scan ran
        g = coverage_next([portscan(H), service(H, 22, "ssh", "OpenSSH 8.2")])
        self.assertIsNone(g)

    def test_full_scan_with_no_open_ports_is_done(self):
        # a full scan ran and found nothing open -> nothing left to enumerate
        host = Finding("host", H, "up", {})
        g = coverage_next([host, portscan(H)])
        self.assertIsNone(g)


if __name__ == "__main__":
    unittest.main()


class TestPhaseSatisfied(unittest.TestCase):
    """A crawler must not satisfy the web-fingerprint phase (it makes no 'web' finding)."""
    def test_katana_alone_does_not_satisfy_web(self):
        from hannibal.brain import _phase_satisfied
        from hannibal.types import CommandSpec
        katana = [CommandSpec("katana", ["-u", "http://10.0.0.1"], ["10.0.0.1"])]
        self.assertFalse(_phase_satisfied("web fingerprinting on 10.0.0.1", katana))

    def test_httpx_satisfies_web(self):
        from hannibal.brain import _phase_satisfied
        from hannibal.types import CommandSpec
        httpx = [CommandSpec("httpx", ["-u", "http://10.0.0.1"], ["10.0.0.1"])]
        self.assertTrue(_phase_satisfied("web fingerprinting on 10.0.0.1", httpx))


class TestEnforceCoverage(unittest.TestCase):
    """The depth floor holds every round, even when the model skips a phase
    without declaring done."""
    def _service_state(self):
        # full scan ran + versioned web service present, but no 'web' finding
        # yet -> web is the gap
        return [portscan(H), service(H, 80, "http", "Apache 2.4")]

    def test_skip_web_jump_to_vuln_is_corrected(self):
        from hannibal.brain import enforce_coverage
        from hannibal.types import Plan, GeneralObjective
        model_plan = Plan(False, "scanning for vulns",
                          [GeneralObjective(f"vulnerability scan on {H}", "")])
        plan, forced = enforce_coverage(model_plan, self._service_state())
        self.assertIsNotNone(forced)
        self.assertIn("web", forced.goal.lower())
        goals = [o.goal for o in plan.objectives]
        self.assertTrue(any("web" in g.lower() for g in goals),
                        "skipped web phase was not forced in")

    def test_premature_done_is_overridden(self):
        from hannibal.brain import enforce_coverage
        from hannibal.types import Plan
        plan, forced = enforce_coverage(Plan(True, "all done", []), self._service_state())
        self.assertIsNotNone(forced)
        self.assertFalse(plan.done)

    def test_plan_already_on_the_gap_is_untouched(self):
        from hannibal.brain import enforce_coverage
        from hannibal.types import Plan, GeneralObjective
        model_plan = Plan(False, "fingerprinting",
                          [GeneralObjective(f"web fingerprinting on {H}", "")])
        plan, forced = enforce_coverage(model_plan, self._service_state())
        self.assertIsNone(forced)
        self.assertEqual(plan, model_plan)

    def test_no_gap_leaves_plan_alone(self):
        from hannibal.brain import enforce_coverage
        from hannibal.types import Plan, GeneralObjective
        done_state = [portscan(H), service(H, 80, "http", "Apache 2.4"), web(H),
                      vulnscan_done(H)]
        mp = Plan(False, "x", [GeneralObjective("something else", "")])
        plan, forced = enforce_coverage(mp, done_state)
        self.assertIsNone(forced)


class TestValidityAwareAugment(unittest.TestCase):
    """A model that names the right tool with disallowed flags must NOT satisfy
    the phase — the valid rule command has to be augmented in."""
    def test_invalid_whatweb_triggers_augmentation(self):
        import json as _json
        from hannibal.brain import LLMBrain
        from hannibal.commands import validate

        class _FakeClient:
            def chat_json(self, messages, schema=None, name=None):
                # the exact shape the 7B produced: right tool, disallowed flags
                return _json.dumps({"commands": [
                    {"binary": "whatweb",
                     "args": ["--no-color", "--no-progress"],
                     "targets": ["10.0.0.1"]}]})

        brain = LLMBrain(_FakeClient(), ["10.0.0.1"])
        findings = [service("10.0.0.1", 80, "http", "Apache 2.4")]
        specs = brain.decompose("web fingerprinting on 10.0.0.1", findings, ["10.0.0.1"])
        valid_web = [s for s in specs
                     if validate(s) is None and s.binary in ("httpx", "whatweb")]
        self.assertTrue(valid_web, "no valid web command was augmented in")
        self.assertGreaterEqual(brain.stats()["decompose_augmented"], 1)


class TestReportSections(unittest.TestCase):
    """The unified report surfaces attack paths, autonomy, and containment."""
    def test_attack_paths_section_renders(self):
        from hannibal.htmlreport import _attack_paths_section
        fs = [Finding("host", "10.0.0.1", "up"),
              Finding("vuln", "10.0.0.1:cve", "x",
                      {"template": "cve-x", "severity": "critical",
                       "evidence": ["uid=0"], "validated": True},
                      parent_target="10.0.0.1")]
        html = _attack_paths_section(fs)
        self.assertIn("Attack paths", html)
        self.assertIn("10.0.0.1", html)

    def test_attack_paths_empty_when_no_footholds(self):
        from hannibal.htmlreport import _attack_paths_section
        self.assertEqual(_attack_paths_section([Finding("host", "10.0.0.1", "up")]), "")

    def test_containment_badge_when_sandboxed(self):
        import tempfile
        from hannibal.htmlreport import _assurance
        with tempfile.TemporaryDirectory() as d:
            self.assertNotIn("Containment", _assurance(d, True, 0, sandbox=None))
            self.assertIn("Containment", _assurance(d, True, 0, sandbox="docker"))
