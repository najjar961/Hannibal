"""Autonomy metric — did the *model* plan, or did the deterministic rules?

Hannibal's planning brain (Commander/General) can always fall back to rule-based
planning when the model returns nothing usable. That safety net is also a
measurement: if the model drove 100% of planning calls, it genuinely planned the
engagement; if the rules had to take over on most calls, the "autonomous" claim
is hollow and the findings came from the scaffolding, not the model.

`LLMBrain.stats()` records the raw counters per run. This module turns them into
the single number that answers the skeptic's first question — "does it actually
plan, or is it a scanner with an LLM sticker?" — so a normal `hannibal run`, the
benchmark, and the `prove_autonomy.py` harness all report it the same way.
"""
from __future__ import annotations

from typing import Dict, List, Optional


def summarize(stats: Optional[Dict]) -> Optional[Dict]:
    """Collapse brain counters into an autonomy summary, or None for the mock
    brain (no model ran, so there is nothing to claim)."""
    if not stats or not stats.get("model"):
        return None
    pc = stats.get("plan_calls", 0)
    pf = stats.get("plan_fallbacks", 0)
    dc = stats.get("decompose_calls", 0)
    df = stats.get("decompose_fallbacks", 0)
    da = stats.get("decompose_augmented", 0)
    calls = pc + dc
    fbs = pf + df
    return {
        "model_pct": round(100 * (calls - fbs) / calls) if calls else 0,
        "calls": calls, "model_calls": calls - fbs, "fallbacks": fbs,
        "augmented": da, "plan": [pc - pf, pc], "decompose": [dc - df, dc],
    }


def aggregate(many: List[Dict]) -> Dict:
    """Sum raw brain-stats dicts across several runs into one (model-tagged)."""
    keys = ("plan_calls", "plan_fallbacks", "decompose_calls",
            "decompose_fallbacks", "decompose_augmented")
    total = {k: 0 for k in keys}
    total["model"] = any(s.get("model") for s in many)
    for s in many:
        for k in keys:
            total[k] += s.get(k, 0)
    return total


def format_line(summary: Optional[Dict]) -> str:
    if not summary:
        return ""
    s = summary
    return (f"AUTONOMY: model drove {s['model_pct']}% of planning "
            f"({s['model_calls']}/{s['calls']} calls) — "
            f"{s['fallbacks']} hard fallback(s) to rules, {s['augmented']} augmented. "
            f"plan {s['plan'][0]}/{s['plan'][1]}, decompose {s['decompose'][0]}/{s['decompose'][1]}")


def explain() -> str:
    return ("  (100% = the model planned every step unaided; a high fallback "
            "count means the deterministic rules, not the model, did the work)")
