"""Tests for authenticated testing (hannibal/auth.py and its wiring).

The guarantees: sessions never reach the model's grammar, the audit log, the
store, run.json or notifications; a profile can't point outside scope or smuggle
headers; the session is attached only to commands whose every host it covers;
crawls skip logout/delete links; the cross-user test finds a real BOLA against a
live (local) HTTP app and leaves per-user and public objects alone; a dead
session stops the run before authenticated traffic.
"""
from __future__ import annotations

import io
import json
import os
import shutil
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from hannibal import auth, commands as cmd
from hannibal.authz import check_cross_user, make_scoped_fetch, drop_avoided
from hannibal.cli import main
from hannibal.config import RunConfig
from hannibal.orchestrator import Orchestrator
from hannibal.scope import ScopeGuard
from hannibal.types import CommandSpec

ALICE = "sess-alice-0123456789"
BOB = "tok-bob-9876543210"


def _write(d, obj, name="auth.json"):
    p = os.path.join(d, name)
    with open(p, "w", encoding="utf-8") as fh:
        json.dump(obj, fh)
    return p


def _profiles(hosts, check_url=None):
    a = {"name": "alice", "hosts": hosts, "headers": {"Cookie": f"session={ALICE}"}}
    if check_url:
        a["check"] = {"url": check_url, "expect_status": 200, "expect_text": "Logout"}
    b = {"name": "bob", "hosts": hosts, "headers": {"Authorization": f"Bearer {BOB}"}}
    return {"profiles": [a, b]}


class _App(BaseHTTPRequestHandler):
    """A tiny app: alice owns order 7, bob owns order 8; /api/orders has NO
    ownership check (the BOLA); /api/invoices does; /api/news is public."""
    def log_message(self, *a):
        return

    def _who(self):
        if self.headers.get("Cookie") == f"session={ALICE}":
            return "alice"
        if self.headers.get("Authorization") == f"Bearer {BOB}":
            return "bob"
        return None

    def do_GET(self):
        who, path = self._who(), self.path
        owners = {"7": "alice", "8": "bob"}
        if path.startswith("/api/news/"):
            return self._send(200, "news item " + "x" * 300)
        if who is None:
            return self._send(302, "", {"Location": "/login"})
        if path == "/dashboard":
            return self._send(200, f"hello {who} — Logout")
        if path.startswith("/api/orders/"):
            oid = path.rsplit("/", 1)[1]
            return self._send(200, f"order {oid} of {owners.get(oid)} " + "y" * 400)
        if path.startswith("/api/invoices/"):
            oid = path.rsplit("/", 1)[1]
            if owners.get(oid) != who:
                return self._send(403, "forbidden")
            return self._send(200, f"invoice {oid} " + "z" * 500)
        self._send(404, "nope")

    def _send(self, code, body, headers=None):
        data = body.encode()
        self.send_response(code)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class _Server:
    def __enter__(self):
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _App)
        self.base = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *a):
        self.httpd.shutdown()
        self.httpd.server_close()


class TestLoad(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.guard = ScopeGuard(["10.10.11.0/24"])

    def _load(self, obj):
        return auth.load(_write(self.d, obj), self.guard)

    def test_valid(self):
        ctx = self._load(_profiles(["10.10.11.20"]))
        self.assertEqual([p.name for p in ctx.profiles], ["alice", "bob"])
        self.assertNotIn(ALICE, repr(ctx.primary))          # never in a repr
        self.assertNotIn(ALICE, json.dumps(ctx.describe()))

    def test_out_of_scope_host_refused(self):
        with self.assertRaisesRegex(auth.AuthError, "outside the run's scope"):
            self._load(_profiles(["8.8.8.8"]))

    def test_header_injection_refused(self):
        bad = _profiles(["10.10.11.20"])
        bad["profiles"][0]["headers"] = {"Cookie": "a=b\r\nX-Admin: 1"}
        with self.assertRaisesRegex(auth.AuthError, "single-line"):
            self._load(bad)
        bad["profiles"][0]["headers"] = {"Bad Header": "x"}
        with self.assertRaisesRegex(auth.AuthError, "invalid header name"):
            self._load(bad)
        bad["profiles"][0]["headers"] = {"Host": "evil.com"}
        with self.assertRaisesRegex(auth.AuthError, "isn't a credential"):
            self._load(bad)

    def test_same_credentials_twice_refused(self):
        p = _profiles(["10.10.11.20"])
        p["profiles"][1]["headers"] = dict(p["profiles"][0]["headers"])
        with self.assertRaisesRegex(auth.AuthError, "identical credentials"):
            self._load(p)

    def test_check_url_out_of_scope_refused(self):
        with self.assertRaisesRegex(auth.AuthError, "check url"):
            self._load(_profiles(["10.10.11.20"], check_url="http://8.8.8.8/x"))


class TestRunnerAttach(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        self.ctx = auth.load(_write(d, _profiles(["10.10.11.20"])),
                             ScopeGuard(["10.10.11.0/24"]))

    def test_model_still_cannot_add_headers(self):
        for tool in ("httpx", "katana", "nuclei"):
            err = cmd.validate(CommandSpec(tool, ["-u", "http://10.10.11.20",
                                                  "-H", "Cookie: x"], ["http://10.10.11.20"]))
            self.assertIsNotNone(err, tool)

    def test_session_only_when_every_host_is_covered(self):
        self.assertIsNotNone(self.ctx.profile_for(["http://10.10.11.20/"]))
        self.assertIsNone(self.ctx.profile_for(["http://10.10.11.20/",
                                                "http://10.10.11.33/"]))
        self.assertIsNone(self.ctx.profile_for(["http://10.10.11.33/"]))

    def test_argv_gets_headers_cos_and_omit_raw(self):
        p = self.ctx.primary
        rx = self.ctx.avoid_regex(p)
        k = cmd._with_auth("katana", ["-u", "http://10.10.11.20"], p, rx)
        self.assertIn(f"Cookie: session={ALICE}", k)
        self.assertEqual(k[k.index("-cos") + 1], rx)
        n = cmd._with_auth("nuclei", ["-u", "http://10.10.11.20"], p, rx)
        self.assertIn("-or", n)
        self.assertEqual(cmd._with_auth("nmap", ["-sV"], p, rx), ["-sV"])

    def test_scrub(self):
        out = f'{{"request":"GET / HTTP/1.1\\r\\nCookie: session={ALICE}"}} {BOB}'
        clean = self.ctx.scrub(out)
        self.assertNotIn(ALICE, clean)
        self.assertNotIn(BOB, clean)

    def test_avoid_filters_destructive_urls(self):
        rx = self.ctx.avoid_regex(self.ctx.primary)
        kept = drop_avoided(["http://h/api/orders/7", "http://h/account/logout",
                             "http://h/account/delete?id=7", "http://h/billing/cancel?id=1"],
                            rx)
        self.assertEqual(kept, ["http://h/api/orders/7"])


class TestCrossUserLive(unittest.TestCase):
    """Against a real local HTTP app, with the real scoped fetcher."""

    def test_finds_bola_skips_per_user_and_public(self):
        with _Server() as srv:
            guard = ScopeGuard(["127.0.0.1"])
            fa = make_scoped_fetch(guard, headers={"Cookie": f"session={ALICE}"})
            fb = make_scoped_fetch(guard, headers={"Authorization": f"Bearer {BOB}"})
            fn = make_scoped_fetch(guard)
            urls = [f"{srv.base}/api/orders/7", f"{srv.base}/api/invoices/7",
                    f"{srv.base}/api/news/1"]
            hits = check_cross_user(urls, fa, fb, fn, "alice", "bob")
        self.assertEqual([h.data["matched_at"] for h in hits], [urls[0]])
        self.assertFalse(hits[0].data["validated"])          # a lead to confirm

    def test_session_check(self):
        with _Server() as srv:
            guard = ScopeGuard(["127.0.0.1"])
            good = auth.AuthProfile("a", ["127.0.0.1"], {"Cookie": f"session={ALICE}"},
                                    auth.SessionCheck(f"{srv.base}/dashboard", 200, "Logout"))
            dead = auth.AuthProfile("a", ["127.0.0.1"], {"Cookie": "session=expired000"},
                                    auth.SessionCheck(f"{srv.base}/dashboard", 200, "Logout"))
            self.assertIsNone(auth.check_session(good, guard))
            self.assertIn("302", auth.check_session(dead, guard))


class TestRunWiring(unittest.TestCase):
    def _tmp(self):
        d = tempfile.mkdtemp(prefix="hannibal_auth_")
        self.addCleanup(shutil.rmtree, d, True)
        return d

    def test_sim_run_authenticated_with_cross_user(self):
        wd = self._tmp()
        cfg = RunConfig(objective="map lab", scope=["10.10.11.0/24"], workdir=wd,
                        quiet=True, max_auto_tier=2,
                        auth_file=_write(self._tmp(), _profiles(["10.10.11.20"])))
        Orchestrator(cfg).run()
        from hannibal.store import Store
        st = Store(os.path.join(wd, "hannibal.sqlite"))
        fs = st.all_findings()
        st.close()
        eps = {f.target for f in fs if f.kind == "endpoint"}
        self.assertIn("http://10.10.11.20/api/orders/7", eps)        # behind login
        self.assertFalse(any("logout" in e or "delete" in e for e in eps))
        bola = [f for f in fs if f.kind == "idor" and "[cross-user]" in f.target]
        self.assertEqual([f.data["matched_at"] for f in bola],
                         ["http://10.10.11.20/api/orders/7"])
        # nothing on disk carries a secret
        for root, _, files in os.walk(wd):
            for name in files:
                blob = open(os.path.join(root, name), "rb").read()
                self.assertNotIn(ALICE.encode(), blob, name)
                self.assertNotIn(BOB.encode(), blob, name)

    def test_without_auth_nothing_changes(self):
        wd = self._tmp()
        Orchestrator(RunConfig(objective="map lab", scope=["10.10.11.0/24"],
                               workdir=wd, quiet=True, max_auto_tier=2)).run()
        from hannibal.store import Store
        st = Store(os.path.join(wd, "hannibal.sqlite"))
        eps = {f.target for f in st.all_findings() if f.kind == "endpoint"}
        st.close()
        self.assertNotIn("http://10.10.11.20/api/orders/7", eps)

    def test_dead_session_stops_live_run_before_traffic(self):
        with _Server() as srv:
            d = self._tmp()
            prof = {"profiles": [{"name": "alice", "hosts": ["127.0.0.1"],
                                  "headers": {"Cookie": "session=expired000"},
                                  "check": {"url": f"{srv.base}/dashboard",
                                            "expect_text": "Logout"}}]}
            wd = self._tmp()
            err = io.StringIO()
            with redirect_stderr(err), redirect_stdout(io.StringIO()):
                rc = main(["run", "-o", "x", "-s", "127.0.0.1", "--execute",
                           "--auth", _write(d, prof), "--workdir", wd])
            self.assertEqual(rc, 2)
            self.assertIn("isn't valid", err.getvalue())
            events = [json.loads(l)["event"] for l in open(os.path.join(wd, "audit.log"))]
            self.assertNotIn("command_exec", events)

    def test_bad_auth_file_refused_by_cli(self):
        d = self._tmp()
        err = io.StringIO()
        with redirect_stderr(err), redirect_stdout(io.StringIO()):
            rc = main(["run", "-o", "x", "-s", "10.10.11.20", "--workdir", self._tmp(),
                       "--auth", _write(d, _profiles(["10.10.99.1"]))])
        self.assertEqual(rc, 2)
        self.assertIn("outside the run's scope", err.getvalue())

    def test_auth_file_locked_on_resume(self):
        from hannibal import runstate
        wd = self._tmp()
        Orchestrator(RunConfig(objective="x", scope=["10.10.11.0/24"], workdir=wd,
                               quiet=True)).run()
        with self.assertRaises(ValueError):
            runstate.restore_config(runstate.load(wd), wd, auth_file="other.json")


if __name__ == "__main__":
    unittest.main()
