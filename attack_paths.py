#!/usr/bin/env python3
"""Cross-host attack-path chaining for a Hannibal run.

Reads a run directory's findings and prints the attack paths an operator cares
about — how an attacker could move from the outside, through a foothold, and
laterally on to other in-scope hosts — plus a Mermaid graph written next to the
run. Deterministic and offline; see hannibal/attackpaths.py for the model.

    python attack_paths.py hannibal_run
    python attack_paths.py hannibal_run --mermaid paths.mmd
"""
from __future__ import annotations

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from hannibal.store import Store
from hannibal.attackpaths import build_paths, render_text, to_mermaid


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="derive cross-host attack paths from a run")
    ap.add_argument("run", help="run directory (contains hannibal.sqlite)")
    ap.add_argument("--mermaid", nargs="?", const=True, default=None,
                    help="also write a Mermaid attack graph (default: <run>/attack_paths.mmd)")
    ap.add_argument("--limit", type=int, default=20, help="max paths to show")
    a = ap.parse_args(argv)

    db = os.path.join(a.run, "hannibal.sqlite")
    if not os.path.exists(db):
        print(f"error: no run at {a.run!r} (expected {db})", file=sys.stderr)
        return 2

    store = Store(db)
    try:
        findings = store.all_findings()
    finally:
        store.close()

    paths = build_paths(findings, limit=a.limit)
    print(render_text(paths))

    if a.mermaid is not None and paths:
        out = a.mermaid if isinstance(a.mermaid, str) else os.path.join(a.run, "attack_paths.mmd")
        with open(out, "w", encoding="utf-8") as fh:
            fh.write(to_mermaid(paths))
        print(f"\nattack graph → {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
