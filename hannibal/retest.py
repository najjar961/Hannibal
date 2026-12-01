"""Retester — the continuous-assurance half: did the issues from a past audit
get fixed, are they still there, or did new ones appear?

`watch.py` reports what NEWLY appeared across cycles. This closes the loop in
the other direction: given a baseline run, re-test the target and classify
every finding as

  * reproduced — still present since the baseline
  * resolved   — gone since the baseline (fixed, or no longer reachable)
  * new        — appeared since the baseline

That difference is what separates a one-shot scan from continuous assurance:
run #2 against the same target now produces a verdict, not a duplicate. The
demo writes itself — baseline the box, fix a vuln, retest, watch it flip to
"resolved".
"""
from __future__ import annotations

import os
from collections import Counter
from dataclasses import dataclass
from typing import List, Sequence

from .store import Store
from .types import Finding

# the issues an assurance retest cares about first
SECURITY_KINDS = ("vuln", "idor")
# surface drift (a port opening, a new host) — complements watch.py
SURFACE_KINDS = ("host", "service", "port", "endpoint", "web")


@dataclass
class RetestItem:
    kind: str
    target: str
    summary: str
    status: str            # reproduced | resolved | new
    severity: str = "info"


def load_run(workdir: str) -> List[Finding]:
    """Findings from a finished run directory (reads its SQLite store)."""
    db = os.path.join(workdir, "hannibal.sqlite")
    if not os.path.exists(db):
        return []
    s = Store(db)
    fs = s.all_findings()
    s.close()
    return fs


def _sev(f: Finding) -> str:
    return str((f.data or {}).get("severity", "info")).lower()


def diff_findings(prev: Sequence[Finding], curr: Sequence[Finding],
                  kinds: Sequence[str] = SECURITY_KINDS) -> List[RetestItem]:
    """Classify each finding by its (kind, target) identity across two runs."""
    prev = [f for f in prev if f.kind in kinds]
    curr = [f for f in curr if f.kind in kinds]
    pk = {(f.kind, f.target): f for f in prev}
    ck = {(f.kind, f.target): f for f in curr}
    items: List[RetestItem] = []
    for key, f in ck.items():
        items.append(RetestItem(f.kind, f.target, f.summary,
                                "reproduced" if key in pk else "new", _sev(f)))
    for key, f in pk.items():
        if key not in ck:
            items.append(RetestItem(f.kind, f.target, f.summary, "resolved", _sev(f)))
    return items


def summarize(items: Sequence[RetestItem]) -> dict:
    c = Counter(i.status for i in items)
    return {
        "reproduced": c["reproduced"],
        "resolved": c["resolved"],
        "new": c["new"],
        "baseline": c["reproduced"] + c["resolved"],
        "current": c["reproduced"] + c["new"],
    }


def retest_live(cfg, baseline_dir: str,
                kinds: Sequence[str] = SECURITY_KINDS) -> dict:
    """Run a fresh campaign (cfg) and diff it against a baseline run's findings.
    cfg carries the same scope/model/execute settings as any run."""
    from .orchestrator import Orchestrator   # local import avoids a cycle
    prev = load_run(baseline_dir)
    Orchestrator(cfg).run()
    curr = load_run(cfg.workdir)
    items = diff_findings(prev, curr, kinds)
    return {"items": items, "summary": summarize(items)}


_STATUS_MARK = {"resolved": "✓ resolved",
                "reproduced": "● still present",
                "new": "＋ new"}
_STATUS_ORDER = {"resolved": 0, "reproduced": 1, "new": 2}
_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def render(items: Sequence[RetestItem], summary: dict) -> str:
    ordered = sorted(items, key=lambda i: (_STATUS_ORDER.get(i.status, 9),
                                           _SEV_ORDER.get(i.severity, 9)))
    rows = [f"RETEST — baseline {summary['baseline']} issue(s) → "
            f"{summary['reproduced']} still present · "
            f"{summary['resolved']} resolved · {summary['new']} new",
            "─" * 64]
    if not ordered:
        rows.append("  (no security findings in either run)")
    for i in ordered:
        rows.append(f"  {_STATUS_MARK.get(i.status, i.status):16} "
                    f"[{i.severity:8}] {i.kind}: {i.target[:52]}")
    return "\n".join(rows)
