"""Tests for cross-host attack-path chaining (attackpaths.py).

Every edge must trace to real evidence in a finding — these build concrete
finding sets and assert the paths that come out, including that chained paths
subsume their single-hop prefixes.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hannibal.types import Finding
from hannibal.attackpaths import build_paths, render_text, to_mermaid, EXTERNAL


def host(ip):
    return Finding("host", ip, "up")


def svc(ip, port, name):
    return Finding("service", f"{ip}:{port}", name,
                   {"port": port, "service": name}, parent_target=ip)


def vuln(ip, template, severity, evidence=None, validated=False):
    return Finding("vuln", f"{ip}:{template}", f"[{severity}] {template}",
                   {"template": template, "severity": severity,
                    "evidence": evidence or [], "validated": validated},
                   parent_target=ip)


class TestFootholds(unittest.TestCase):
    def test_confirmed_critical_is_a_foothold(self):
        fs = [host("10.0.0.1"), vuln("10.0.0.1", "cve-x", "critical",
                                     ["RCE proof: uid=0"], validated=True)]
        paths = build_paths(fs)
        self.assertEqual(len(paths), 1)
        self.assertEqual(paths[0].nodes, [EXTERNAL, "10.0.0.1"])
        self.assertTrue(paths[0].confirmed)
        self.assertEqual(paths[0].severity, "critical")

    def test_low_unvalidated_no_secret_yields_nothing(self):
        fs = [host("10.0.0.1"), vuln("10.0.0.1", "banner", "low", ["just a banner"])]
        self.assertEqual(build_paths(fs), [])


class TestLateral(unittest.TestCase):
    def test_db_creds_pivot_to_db_host(self):
        fs = [
            host("10.0.0.1"),
            vuln("10.0.0.1", "exposed-env-file", "high",
                 ["DB_PASSWORD=hunter2"], validated=True),
            host("10.0.0.2"), svc("10.0.0.2", 3306, "mysql"),
        ]
        paths = build_paths(fs)
        chained = [p for p in paths if p.nodes == [EXTERNAL, "10.0.0.1", "10.0.0.2"]]
        self.assertEqual(len(chained), 1, f"expected one chained path, got {[p.nodes for p in paths]}")
        lateral = chained[0].steps[1]
        self.assertIn("DB creds", lateral.reason)
        self.assertIn("mysql", lateral.reason)

    def test_chained_path_subsumes_single_hop_prefix(self):
        fs = [
            host("10.0.0.1"),
            vuln("10.0.0.1", "exposed-env-file", "high",
                 ["DB_PASSWORD=hunter2"], validated=True),
            host("10.0.0.2"), svc("10.0.0.2", 3306, "mysql"),
        ]
        paths = build_paths(fs)
        node_sets = [p.nodes for p in paths]
        self.assertIn([EXTERNAL, "10.0.0.1", "10.0.0.2"], node_sets)
        self.assertNotIn([EXTERNAL, "10.0.0.1"], node_sets)  # prefix dropped

    def test_explicit_reference_in_evidence(self):
        # a git remote on .1 that names .2 by IP is the strongest kind of edge
        fs = [
            host("10.0.0.1"),
            vuln("10.0.0.1", "git-config", "medium",
                 ["url = git@10.0.0.2:intranet/portal.git"]),
            host("10.0.0.2"),
        ]
        paths = build_paths(fs)
        chained = [p for p in paths if p.nodes == [EXTERNAL, "10.0.0.1", "10.0.0.2"]]
        self.assertTrue(chained, f"no reference edge built: {[p.nodes for p in paths]}")
        self.assertIn("10.0.0.2", chained[0].steps[1].reason)

    def test_no_pivot_without_matching_service(self):
        # DB creds but nothing in scope runs a DB -> no lateral edge
        fs = [
            host("10.0.0.1"),
            vuln("10.0.0.1", "exposed-env-file", "high",
                 ["DB_PASSWORD=hunter2"], validated=True),
            host("10.0.0.2"), svc("10.0.0.2", 80, "http"),
        ]
        paths = build_paths(fs)
        self.assertTrue(all(p.nodes == [EXTERNAL, "10.0.0.1"] for p in paths))


class TestRendering(unittest.TestCase):
    def test_text_and_mermaid(self):
        fs = [host("10.0.0.1"), vuln("10.0.0.1", "cve-x", "critical",
                                     ["uid=0"], validated=True),
              host("10.0.0.2"), svc("10.0.0.2", 22, "ssh"),
              vuln("10.0.0.1", "ssh-key-leak", "high",
                   ["-----BEGIN OPENSSH PRIVATE KEY-----"], validated=True)]
        paths = build_paths(fs)
        txt = render_text(paths)
        self.assertIn("PATH 1", txt)
        self.assertIn("external", txt)
        mmd = to_mermaid(paths)
        self.assertTrue(mmd.startswith("graph LR"))
        self.assertIn("attacker", mmd)

    def test_empty(self):
        self.assertIn("No attack paths", render_text([]))


if __name__ == "__main__":
    unittest.main()
