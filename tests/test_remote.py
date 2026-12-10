"""Tests for the remote-model helpers (hannibal/remote.py) and `hannibal doctor`.

The laptop/PC split only works if two things hold: the endpoint can be set once
from the environment (and explicit flags still win), and the pre-flight check
tells the truth — reachable or not, model loaded or not, and a loud warning when
prompts would cross the public internet in cleartext.
"""
from __future__ import annotations

import io
import json
import os
import threading
import unittest
from contextlib import redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

from hannibal import remote
from hannibal.cli import build_parser, main


class _Models(BaseHTTPRequestHandler):
    def log_message(self, *a):
        return

    def do_GET(self):
        if self.server.need_key and \
                self.headers.get("Authorization") != "Bearer s3cret":  # type: ignore[attr-defined]
            self.send_response(401)
            self.end_headers()
            return
        data = json.dumps({"object": "list", "data": [
            {"id": "qwen/qwen3.6-35b-a3b"}, {"id": "text-embedding-nomic"}]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class _Server:
    def __init__(self, need_key=False):
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Models)
        self.httpd.need_key = need_key                  # type: ignore[attr-defined]
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}/v1"
        self.t = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self):
        self.t.start()
        return self

    def __exit__(self, *a):
        self.httpd.shutdown()
        self.httpd.server_close()


class TestClassify(unittest.TestCase):
    def test_kinds(self):
        self.assertEqual(remote.classify_host("localhost"), "loopback")
        self.assertEqual(remote.classify_host("127.0.0.1"), "loopback")
        self.assertEqual(remote.classify_host("100.101.102.103"), "tailscale")
        self.assertEqual(remote.classify_host("najjar-pc.tail1234.ts.net"), "tailscale")
        self.assertEqual(remote.classify_host("192.168.1.20"), "private")
        self.assertEqual(remote.classify_host("10.10.14.3"), "private")
        self.assertEqual(remote.classify_host("8.8.8.8"), "public")
        self.assertEqual(remote.classify_host(""), "unknown")

    def test_public_plain_http_warns(self):
        w = remote._transport_warnings("http://203.0.113.9:1234/v1", "public")
        self.assertTrue(w and "PUBLIC" in w[0])
        self.assertEqual(remote._transport_warnings("http://100.64.1.2:1234/v1",
                                                    "tailscale"), [])


class TestEnvDefaults(unittest.TestCase):
    def test_env_sets_defaults_and_flags_win(self):
        env = {"HANNIBAL_BACKEND": "openai",
               "HANNIBAL_BASE_URL": "http://100.70.0.5:1234/v1",
               "HANNIBAL_MODEL": "qwen3.6-35b-a3b",
               "HANNIBAL_API_KEY": "k"}
        with mock.patch.dict(os.environ, env):
            a = build_parser().parse_args(["run", "-o", "x", "-s", "10.0.0.1"])
            self.assertEqual((a.backend, a.base_url, a.model, a.api_key),
                             ("openai", "http://100.70.0.5:1234/v1",
                              "qwen3.6-35b-a3b", "k"))
            b = build_parser().parse_args(["run", "-o", "x", "-s", "10.0.0.1",
                                           "--backend", "mock"])
            self.assertEqual(b.backend, "mock")

    def test_unset_env_keeps_old_defaults(self):
        clean = {k: v for k, v in os.environ.items() if not k.startswith("HANNIBAL_")}
        with mock.patch.dict(os.environ, clean, clear=True):
            a = build_parser().parse_args(["run", "-o", "x", "-s", "10.0.0.1"])
            self.assertEqual((a.backend, a.base_url, a.model),
                             ("mock", "http://localhost:11434/v1", "qwen3:8b"))

    def test_bad_backend_env_falls_back(self):
        with mock.patch.dict(os.environ, {"HANNIBAL_BACKEND": "nonsense"}):
            self.assertEqual(remote.default_backend(), "mock")


class TestCheckEndpoint(unittest.TestCase):
    def test_reachable_and_model_found(self):
        with _Server() as s:
            rep = remote.check_endpoint(s.url, "qwen3.6-35b-a3b")
        self.assertTrue(rep.ok, remote.render(rep))
        self.assertEqual(rep.location, "loopback")
        self.assertIn("qwen/qwen3.6-35b-a3b", rep.models)

    def test_model_missing_is_not_ok(self):
        with _Server() as s:
            rep = remote.check_endpoint(s.url, "llama-70b")
        self.assertFalse(rep.ok)
        self.assertTrue(any("not in the server's list" in w for w in rep.warnings))

    def test_api_key(self):
        with _Server(need_key=True) as s:
            bad = remote.check_endpoint(s.url, "qwen3.6-35b-a3b")
            good = remote.check_endpoint(s.url, "qwen3.6-35b-a3b", api_key="s3cret")
        self.assertFalse(bad.ok)
        self.assertIn("API key", bad.error)
        self.assertTrue(good.ok)

    def test_unreachable(self):
        rep = remote.check_endpoint("http://127.0.0.1:9/v1", "m", timeout=1)
        self.assertFalse(rep.reachable)
        self.assertIn("no answer", rep.error)


class TestDoctor(unittest.TestCase):
    def test_doctor_mock_runs(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(["doctor", "--backend", "mock"])
        self.assertIn(rc, (0, 1))           # 1 when docker is absent (CI)
        self.assertIn("container runtime", buf.getvalue())

    def test_doctor_reports_endpoint(self):
        with _Server() as s:
            buf = io.StringIO()
            with redirect_stdout(buf):
                main(["doctor", "--backend", "openai", "--base-url", s.url,
                      "--model", "qwen3.6-35b-a3b"])
        self.assertIn("qwen3.6-35b-a3b is loaded", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
