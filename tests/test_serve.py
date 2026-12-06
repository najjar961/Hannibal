"""Tests for the read-only live dashboard (serve.py).

Two things matter here: the state builder reports the run faithfully, and the
HTTP surface is actually read-only (GET-only, three routes, no file serving).
Run: python3 -m unittest discover -s tests -v
"""
import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hannibal.store import Store
from hannibal.audit import AuditLog
from hannibal.types import CommandSpec, Finding
from hannibal import serve as serve_mod


def _make_run(workdir: str) -> None:
    """Write a small but realistic run directory: findings, tasks, audit log."""
    db = os.path.join(workdir, serve_mod.DB_NAME)
    store = Store(db)
    # a task that ran, and one still pending
    tid = store.add_task(0, CommandSpec("nmap", ["-sV", "10.10.10.5"],
                                        ["10.10.10.5"], "port scan"))
    store.finish_task(tid, "done", "80/tcp open http")
    store.add_task(1, CommandSpec("httpx", ["10.10.10.5"], ["10.10.10.5"], "fingerprint"))
    # findings: host -> web service -> endpoint -> vuln
    store.add_finding(Finding("host", "10.10.10.5", "host up"))
    store.add_finding(Finding("service", "10.10.10.5:80", "http on 80",
                              {"port": 80, "service": "http", "version": "Apache 2.4"},
                              parent_target="10.10.10.5"))
    store.add_finding(Finding("endpoint", "10.10.10.5/api", "api endpoint",
                              {"url": "http://10.10.10.5/api?id=1", "parameterized": True},
                              parent_target="10.10.10.5"))
    store.add_finding(Finding("vuln", "10.10.10.5:CVE-2021-41773", "path traversal",
                              {"template": "CVE-2021-41773", "severity": "critical",
                               "validated": True}, parent_target="10.10.10.5"))
    # a quarantined finding (tripped the injection scanner)
    store.add_finding(Finding("note", "10.10.10.5:title", "suspicious web title",
                              {}, parent_target="10.10.10.5", suspicious=True))
    store.close()

    audit = AuditLog(os.path.join(workdir, serve_mod.AUDIT_NAME))
    audit.record("run_start", objective="map the lab host", scope=["10.10.10.5"])
    audit.record("command_exec", cmd="nmap -sV 10.10.10.5")
    # a nuclei exec is how coverage learns the host was actually vuln-scanned
    audit.record("command_exec", cmd="nuclei -u http://10.10.10.5 -severity info")
    audit.record("finding", kind="vuln", target="10.10.10.5")


class TestBuildState(unittest.TestCase):
    def test_empty_dir_is_valid(self):
        with tempfile.TemporaryDirectory() as d:
            s = serve_mod.build_state(d)
            self.assertFalse(s["live"])
            self.assertEqual(s["findings"]["total"], 0)
            self.assertEqual(s["tasks"]["total"], 0)
            self.assertIn("coverage", s)
            self.assertIsNone(s["audit"]["ok"])

    def test_reports_run_faithfully(self):
        with tempfile.TemporaryDirectory() as d:
            _make_run(d)
            s = serve_mod.build_state(d)
            self.assertEqual(s["meta"]["objective"], "map the lab host")
            self.assertEqual(s["meta"]["scope"], ["10.10.10.5"])
            self.assertEqual(s["tasks"]["done"], 1)
            self.assertEqual(s["tasks"]["pending"], 1)
            self.assertEqual(s["findings"]["suspicious"], 1)
            self.assertEqual(len(s["findings"]["vulns"]), 1)
            self.assertEqual(s["findings"]["vulns"][0]["severity"], "critical")
            self.assertTrue(s["findings"]["vulns"][0]["validated"])
            # coverage saw the host and that it was vuln-scanned via the audit log
            self.assertEqual(s["coverage"]["hosts"], 1)
            self.assertEqual(s["coverage"]["web_hosts_scanned"], 1)
            # audit chain intact and events present
            self.assertTrue(s["audit"]["ok"])
            self.assertGreaterEqual(s["audit"]["entries"], 4)
            self.assertTrue(any(e["event"] == "run_start" for e in s["audit"]["tail"]))

    def test_vulns_sorted_by_severity(self):
        with tempfile.TemporaryDirectory() as d:
            db = os.path.join(d, serve_mod.DB_NAME)
            store = Store(db)
            store.add_finding(Finding("host", "10.0.0.1", "up"))
            store.add_finding(Finding("vuln", "10.0.0.1:low", "x",
                                      {"template": "low-one", "severity": "low"},
                                      parent_target="10.0.0.1"))
            store.add_finding(Finding("vuln", "10.0.0.1:crit", "y",
                                      {"template": "crit-one", "severity": "critical"},
                                      parent_target="10.0.0.1"))
            store.close()
            s = serve_mod.build_state(d)
            sevs = [v["severity"] for v in s["findings"]["vulns"]]
            self.assertEqual(sevs, ["critical", "low"])


class TestReadOnlyHTTP(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        _make_run(self.dir.name)
        self.httpd, self.url = serve_mod.make_server(self.dir.name, "127.0.0.1", 0)
        self.t = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.t.start()

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.t.join(timeout=5)
        self.dir.cleanup()

    def test_index_served(self):
        with urllib.request.urlopen(self.url, timeout=5) as r:
            self.assertEqual(r.status, 200)
            body = r.read().decode()
        self.assertIn("HANNIBAL", body)
        self.assertEqual(r.headers.get("Content-Type"), "text/html; charset=utf-8")

    def test_api_state_json(self):
        with urllib.request.urlopen(self.url + "api/state", timeout=5) as r:
            data = json.loads(r.read().decode())
        self.assertEqual(data["meta"]["objective"], "map the lab host")
        self.assertEqual(data["findings"]["total"], 5)

    def test_healthz(self):
        with urllib.request.urlopen(self.url + "healthz", timeout=5) as r:
            self.assertEqual(json.loads(r.read().decode())["ok"], True)

    def test_unknown_route_404(self):
        with self.assertRaises(urllib.error.HTTPError) as cm:
            urllib.request.urlopen(self.url + "secrets", timeout=5)
        self.assertEqual(cm.exception.code, 404)

    def test_post_refused_405(self):
        req = urllib.request.Request(self.url + "api/state", data=b"{}",
                                     method="POST")
        with self.assertRaises(urllib.error.HTTPError) as cm:
            urllib.request.urlopen(req, timeout=5)
        self.assertEqual(cm.exception.code, 405)

    def test_delete_refused_405(self):
        req = urllib.request.Request(self.url, method="DELETE")
        with self.assertRaises(urllib.error.HTTPError) as cm:
            urllib.request.urlopen(req, timeout=5)
        self.assertEqual(cm.exception.code, 405)


if __name__ == "__main__":
    unittest.main()
