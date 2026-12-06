#!/usr/bin/env python3
"""Hannibal end-to-end demo — one command, all four artifacts.

Runs a full engagement and then produces, in order, the things that make the
whole system legible in under a minute:

  1. an engagement         (commander -> generals -> wraiths, injection quarantined)
  2. a client HTML report  (executive summary, vulns, coverage, audit badge)
  3. the attack-path graph  (how an attacker chains across hosts)
  4. the egress-lock proof  (the containment guarantee, verified)

...and finally prints the one command to watch it all live in a browser.

Defaults to dry-run against the built-in lab, so it needs zero setup — no
network, no Docker, no VMs — and is safe to screen-record. Add --execute
(and --sandbox) to run the real tools against your own authorized scope.

    python demo.py                      # safe offline demo
    python demo.py --execute --sandbox --scope 192.168.56.0/24
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
LAB_SCOPE = "10.10.10.5,10.10.11.20,10.10.11.33"


def _hdr(n: int, title: str) -> None:
    print(f"\n\033[1;36m{'='*64}\n[{n}/4] {title}\n{'='*64}\033[0m", flush=True)


def _run(argv, **kw) -> int:
    print(f"\033[2m$ {' '.join(argv)}\033[0m", flush=True)
    return subprocess.run(argv, cwd=HERE, **kw).returncode


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Hannibal end-to-end demo")
    ap.add_argument("--scope", default=LAB_SCOPE,
                    help="authorized scope (default: the built-in lab hosts)")
    ap.add_argument("--workdir", default="demo_run")
    ap.add_argument("--execute", action="store_true",
                    help="run the real tools (only against scope you own)")
    ap.add_argument("--sandbox", action="store_true",
                    help="with --execute, run each command in a scope-locked container")
    ap.add_argument("--quick", action="store_true", help=argparse.SUPPRESS)
    a = ap.parse_args(argv)
    py = [sys.executable]
    wd = a.workdir

    _hdr(1, "Run an engagement")
    run_cmd = py + ["-m", "hannibal", "run", "-o", "demo: map and attack the lab",
                    "-s", a.scope, "--workdir", wd, "--max-auto-tier", "2"]
    if a.execute:
        run_cmd.append("--execute")
    if a.sandbox:
        run_cmd.append("--sandbox")
    if a.quick:
        run_cmd += ["--max-rounds", "4"]
    if _run(run_cmd) != 0:
        print("engagement failed", file=sys.stderr)
        return 1

    _hdr(2, "Client HTML report")
    _run(py + ["-m", "hannibal", "report", wd, "--html"])

    _hdr(3, "Cross-host attack paths")
    _run(py + ["-m", "hannibal", "paths", wd, "--mermaid"])

    _hdr(4, "Egress-lock verification")
    _run(py + [os.path.join(HERE, "verify_egress.py")])

    report = os.path.join(wd, "report.html")
    graph = os.path.join(wd, "attack_paths.mmd")
    print(f"\n\033[1;32m{'='*64}\n  demo complete — artifacts in {wd}/\033[0m")
    print(f"   • report       {report}")
    print(f"   • attack graph {graph}")
    print(f"   • audit log    {os.path.join(wd, 'audit.log')}  (hannibal verify-audit {wd})")
    print(f"\n  watch it live:  \033[1mhannibal serve {wd}\033[0m  → http://127.0.0.1:8787\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
