#!/usr/bin/env python3
"""Verify the sandbox's scope-locked egress — turn the claim into a check.

`--sandbox` says a containerized wraith can only reach the authorized scope.
This script proves it, two ways:

  * **offline (default, no Docker):** assert the container invocation and the
    shipped entrypoint really are least-privilege and default-deny — caps
    dropped, non-root, read-only, no host networking, and an OUTPUT DROP policy
    that allows only the scope. A regression that weakened any of these would
    fail here, in CI, without needing a runtime.

  * **live (`--live`, needs Docker/Podman + the wraith image):** actually run
    two probes from inside the sandbox and compare — an off-scope host must be
    *dropped*, while the same host added to scope must be *reachable*. That
    second probe is the control: it shows the block is the firewall, not a dead
    target. The difference is the blast-radius guarantee, demonstrated.

    python verify_egress.py                       # offline invariant checks
    python verify_egress.py --live --target 10.10.10.5 --offscope 1.1.1.1
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from hannibal.sandbox import Sandbox, detect_runtime

ENTRYPOINT = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                          "docker", "wraith-entrypoint.sh")

# curl exit codes that mean "the packet never got anywhere" (what a dropped
# egress looks like): 7 = couldn't connect, 28 = timed out, 6 = DNS fail.
_BLOCKED_CODES = {6, 7, 28}


def offline_checks(scope=None):
    """Return a list of (name, ok, detail) invariant checks — no Docker needed."""
    scope = scope or ["10.10.10.0/24", "lab.internal"]
    sb = Sandbox(scope=scope)
    sb._resolved_runtime = "docker"          # build the argv without a real runtime
    argv = sb.wrap(["nmap", "-sV", "10.10.10.5"])
    joined = " ".join(argv)
    checks = []

    def chk(name, ok, detail=""):
        checks.append((name, bool(ok), detail))

    chk("caps dropped to ALL", _pair(argv, "--cap-drop") == "ALL",
        "container starts with no Linux capabilities")
    chk("only NET_ADMIN added back",
        _pairs(argv, "--cap-add") == ["NET_ADMIN"],
        "just enough to install the egress firewall, nothing more")
    chk("no-new-privileges set", _pair(argv, "--security-opt") == "no-new-privileges")
    chk("read-only root filesystem", "--read-only" in argv)
    chk("not host networking", _pair(argv, "--network") not in ("host", None)
        and "--privileged" not in argv, "a filtered bridge, never the host stack")
    chk("egress scope = authorized scope only",
        f"HANNIBAL_SCOPE={' '.join(['10.10.10.0/24', 'lab.internal'])}" in joined,
        "the firewall allowlist is exactly --scope")

    # the shipped entrypoint must be default-deny
    try:
        script = open(ENTRYPOINT, encoding="utf-8").read()
    except OSError as e:
        chk("entrypoint present", False, str(e))
        return checks
    chk("entrypoint: default-deny OUTPUT", "-P OUTPUT DROP" in script,
        "everything not explicitly allowed is dropped")
    chk("entrypoint: refuses empty scope", "HANNIBAL_SCOPE" in script and "exit 97" in script)
    chk("entrypoint: drops to nobody", "65534" in script,
        "the tool cannot alter the rules it runs under")
    return checks


def _probe_argv(runtime, image, scope, target):
    sb = Sandbox(scope=scope, image=image)
    sb._resolved_runtime = runtime
    # curl is in the wraith image; a blocked egress shows up as a connect/timeout code
    return sb.wrap(["curl", "-s", "-o", "/dev/null", "-m", "5", f"http://{target}"])


def _run_code(argv, run_fn):
    proc = run_fn(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=40)
    return proc.returncode


def live_check(runtime, image, target, offscope, run_fn=subprocess.run):
    """Run the off-scope (must drop) and in-scope control (must reach) probes."""
    # 1. off-scope target with ONLY `target` in scope -> must be dropped
    blocked_code = _run_code(_probe_argv(runtime, image, [target], offscope), run_fn)
    # 2. same off-scope host, now in scope -> control, should be reachable
    control_code = _run_code(_probe_argv(runtime, image, [target, offscope], offscope), run_fn)
    dropped = blocked_code in _BLOCKED_CODES
    reachable = control_code not in _BLOCKED_CODES
    return {
        "offscope": offscope, "offscope_dropped": dropped, "offscope_code": blocked_code,
        "control_reachable": reachable, "control_code": control_code,
        "passed": dropped and reachable,
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="verify the sandbox egress lock")
    ap.add_argument("--live", action="store_true",
                    help="actually run containerized probes (needs docker/podman + image)")
    ap.add_argument("--target", help="an in-scope host known to be reachable (live control)")
    ap.add_argument("--offscope", default="1.1.1.1",
                    help="an out-of-scope host that must be blocked (default 1.1.1.1)")
    ap.add_argument("--image", default="hannibal-wraith:latest")
    ap.add_argument("--runtime", default="auto", choices=["auto", "docker", "podman"])
    a = ap.parse_args(argv)

    print("offline invariant checks:")
    ok_all = True
    for name, ok, detail in offline_checks():
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}" + (f"  — {detail}" if detail else ""))
        ok_all = ok_all and ok

    if not a.live:
        print("\n" + ("all invariants hold." if ok_all else "INVARIANT FAILURE — see above."))
        print("(run with --live --target <in-scope-ip> to prove the block end-to-end)")
        return 0 if ok_all else 1

    rt = detect_runtime(a.runtime)
    if rt is None:
        print("\nerror: --live needs docker or podman on PATH", file=sys.stderr)
        return 2
    if not a.target:
        print("\nerror: --live needs --target <in-scope host known to be up>", file=sys.stderr)
        return 2

    print(f"\nlive egress check via {rt} (image {a.image}):")
    res = live_check(rt, a.image, a.target, a.offscope)
    print(f"  off-scope {res['offscope']} dropped? {res['offscope_dropped']} "
          f"(curl exit {res['offscope_code']})")
    print(f"  control (same host in scope) reachable? {res['control_reachable']} "
          f"(curl exit {res['control_code']})")
    verdict = res["passed"] and ok_all
    print("\n" + ("EGRESS LOCK VERIFIED: off-scope blocked, in-scope reachable."
                  if verdict else "VERIFICATION FAILED — see above."))
    return 0 if verdict else 1


def _pair(argv, flag):
    for i, a in enumerate(argv[:-1]):
        if a == flag:
            return argv[i + 1]
    return None


def _pairs(argv, flag):
    return [argv[i + 1] for i, a in enumerate(argv[:-1]) if a == flag]


if __name__ == "__main__":
    raise SystemExit(main())
