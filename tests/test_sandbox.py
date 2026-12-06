"""Tests for containerized, scope-locked wraiths (sandbox.py).

The security-relevant invariants are tested without needing Docker: the run
argv drops privileges and never opens host networking, the egress allowlist is
exactly the approved scope, a missing runtime refuses (never downgrades), and
commands.run dispatches through the sandbox when configured. The shipped
entrypoint is asserted to be default-deny.
"""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hannibal import commands, sandbox
from hannibal.sandbox import Sandbox, SandboxError, classify_scope, scope_env, detect_runtime
from hannibal.config import RunConfig
from hannibal.types import CommandSpec

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _docker_sandbox(scope):
    sb = Sandbox(scope=scope)
    sb._resolved_runtime = "docker"   # pretend docker is present
    return sb


class TestScopeEnv(unittest.TestCase):
    def test_classify(self):
        nets, hosts = classify_scope(["10.0.0.0/24", "10.0.0.5", "Example.COM.", " "])
        self.assertEqual(nets, ["10.0.0.0/24", "10.0.0.5/32"])
        self.assertEqual(hosts, ["example.com"])

    def test_env_joins_entries(self):
        env = scope_env(["10.0.0.0/24", "host.lab"])
        self.assertEqual(env, "10.0.0.0/24 host.lab")

    def test_empty_scope_refused(self):
        with self.assertRaises(SandboxError):
            scope_env([])

    def test_unsafe_entry_refused(self):
        # a shell-significant character must never reach the entrypoint for-loop
        with self.assertRaises(SandboxError):
            scope_env(["10.0.0.5; rm -rf /"])


class TestRunArgv(unittest.TestCase):
    def setUp(self):
        self.sb = _docker_sandbox(["10.10.10.0/24", "lab.internal"])
        self.argv = self.sb.wrap(["nmap", "-sV", "10.10.10.5"])

    def test_tool_argv_is_appended_last_in_order(self):
        self.assertEqual(self.argv[-3:], ["nmap", "-sV", "10.10.10.5"])

    def test_least_privilege_flags_present(self):
        a = self.argv
        self.assertIn("--rm", a)
        self.assertEqual(_val_after(a, "--cap-drop"), "ALL")
        self.assertEqual(_val_after(a, "--cap-add"), "NET_ADMIN")
        self.assertEqual(_val_after(a, "--security-opt"), "no-new-privileges")
        self.assertIn("--read-only", a)
        self.assertEqual(_val_after(a, "--network"), "bridge")

    def test_never_opens_host_network_or_privileged(self):
        joined = " ".join(self.argv)
        self.assertNotIn("--privileged", self.argv)
        self.assertNotIn("host", _vals_after(self.argv, "--network"))
        # the only capability added back is NET_ADMIN
        self.assertEqual(_vals_after(self.argv, "--cap-add"), ["NET_ADMIN"])

    def test_egress_scope_is_the_approved_scope(self):
        env = _val_after(self.argv, "-e", match_prefix="HANNIBAL_SCOPE=")
        self.assertEqual(env, "HANNIBAL_SCOPE=10.10.10.0/24 lab.internal")

    def test_image_sits_between_flags_and_tool(self):
        i = self.argv.index("hannibal-wraith:latest")
        self.assertEqual(self.argv[i + 1], "nmap")


class TestPreflight(unittest.TestCase):
    def test_disabled_is_noop(self):
        self.assertIsNone(Sandbox(scope=["10.0.0.1"], enabled=False).preflight())

    def test_missing_runtime_refuses(self):
        sb = Sandbox(scope=["10.0.0.1"], runtime="nope-missing")
        msg = sb.preflight()
        self.assertIsNotNone(msg)
        self.assertIn("refusing to run unsandboxed", msg)

    def test_present_runtime_passes(self):
        with mock.patch("hannibal.sandbox.shutil.which", return_value="/usr/bin/docker"):
            self.assertIsNone(Sandbox(scope=["10.0.0.1"], runtime="docker").preflight())

    def test_empty_scope_refused(self):
        sb = _docker_sandbox([])
        self.assertIn("empty scope", sb.preflight())


class TestRunDispatch(unittest.TestCase):
    """commands.run must route through the sandbox when one is configured."""
    def _fake_proc(self, argv, **kw):
        self._seen = argv
        return mock.Mock(stdout="ok", stderr="", returncode=0)

    def test_sandboxed_run_uses_container_argv(self):
        spec = CommandSpec("nmap", ["-sV", "10.10.10.5"], ["10.10.10.5"])
        sb = _docker_sandbox(["10.10.10.5"])
        with mock.patch("hannibal.commands.subprocess.run", side_effect=self._fake_proc):
            out = commands.run(spec, execute=True, timeout=5, sandbox=sb)
        self.assertEqual(out, "ok")
        self.assertEqual(self._seen[:2], ["docker", "run"])
        img = self._seen.index("hannibal-wraith:latest")
        self.assertEqual(self._seen[img + 1], "nmap")       # tool right after image
        self.assertIn("-oX", self._seen)                     # structured-output flags added

    def test_sandboxed_run_does_not_require_tool_on_host(self):
        # the binary lives in the container, so a host `which` miss is irrelevant
        spec = CommandSpec("nmap", ["-sV", "10.10.10.5"], ["10.10.10.5"])
        sb = _docker_sandbox(["10.10.10.5"])
        with mock.patch("hannibal.commands.shutil.which", return_value=None), \
             mock.patch("hannibal.commands.subprocess.run", side_effect=self._fake_proc):
            out = commands.run(spec, execute=True, timeout=5, sandbox=sb)
        self.assertEqual(out, "ok")

    def test_missing_runtime_refuses_not_runs(self):
        spec = CommandSpec("nmap", ["-sV", "10.10.10.5"], ["10.10.10.5"])
        sb = Sandbox(scope=["10.10.10.5"], runtime="nope-missing")
        with mock.patch("hannibal.commands.subprocess.run",
                        side_effect=AssertionError("must not run")):
            out = commands.run(spec, execute=True, timeout=5, sandbox=sb)
        self.assertTrue(out.startswith("[sandbox-refused]"))

    def test_no_sandbox_runs_bare_binary(self):
        spec = CommandSpec("nmap", ["-sV", "10.10.10.5"], ["10.10.10.5"])
        with mock.patch("hannibal.commands.shutil.which", return_value="/usr/bin/nmap"), \
             mock.patch("hannibal.commands.subprocess.run", side_effect=self._fake_proc):
            commands.run(spec, execute=True, timeout=5, sandbox=None)
        self.assertEqual(self._seen[0], "nmap")

    def test_dry_run_ignores_sandbox(self):
        spec = CommandSpec("nmap", ["-sn", "10.10.10.0/24"], ["10.10.10.0/24"])
        sb = _docker_sandbox(["10.10.10.0/24"])
        out = commands.run(spec, execute=False, timeout=5, sandbox=sb)
        self.assertNotIn("docker", out)


class TestConfigAndEntrypoint(unittest.TestCase):
    def test_from_config_off_by_default(self):
        cfg = RunConfig(objective="x", scope=["10.0.0.1"])
        self.assertIsNone(Sandbox.from_config(cfg))

    def test_from_config_on(self):
        cfg = RunConfig(objective="x", scope=["10.0.0.1"], sandbox=True,
                        sandbox_runtime="podman")
        sb = Sandbox.from_config(cfg)
        self.assertIsNotNone(sb)
        self.assertEqual(sb.runtime, "podman")
        self.assertEqual(sb.scope, ["10.0.0.1"])

    def test_entrypoint_is_default_deny(self):
        path = os.path.join(REPO, "docker", "wraith-entrypoint.sh")
        script = open(path, encoding="utf-8").read()
        # the load-bearing safety lines
        self.assertIn("-P OUTPUT DROP", script)
        self.assertIn("HANNIBAL_SCOPE", script)
        self.assertIn("65534", script)           # drops to nobody
        self.assertIn("getent", script)          # resolves in-scope hostnames


def _vals_after(argv, flag):
    return [argv[i + 1] for i, a in enumerate(argv[:-1]) if a == flag]


def _val_after(argv, flag, match_prefix=None):
    for i, a in enumerate(argv[:-1]):
        if a == flag and (match_prefix is None or argv[i + 1].startswith(match_prefix)):
            return argv[i + 1]
    return None


if __name__ == "__main__":
    unittest.main()
