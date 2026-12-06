#!/usr/bin/env python3
"""Prove autonomy — run a real model against the lab and measure how much of the
planning it actually drove.

This is the number that answers "does Hannibal actually plan, or is it a scanner
with an LLM sticker?". It runs N engagements against the built-in lab with a real
instruct model doing the Commander/General planning, and reports the share of
planning calls the model drove versus the deterministic rule fallback.

Execution stays in dry-run (the lab simulator serves realistic tool output), so
you need no targets, network or Docker — only a model endpoint. LM Studio exposes
an OpenAI-compatible API at http://localhost:1234/v1, which is the default here.

    # local model via LM Studio (default):
    python prove_autonomy.py --model qwen2.5-7b-instruct --runs 3

    # any OpenAI-compatible endpoint:
    python prove_autonomy.py --backend openai --base-url https://api.deepseek.com \
        --model deepseek-chat --api-key $DEEPSEEK_API_KEY --runs 3
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from hannibal.config import RunConfig
from hannibal.orchestrator import Orchestrator
from hannibal.autonomy import summarize, aggregate, format_line, explain

LAB_SCOPE = ["10.10.10.5", "10.10.11.20", "10.10.11.33"]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="measure how much of the planning the model drove")
    ap.add_argument("--backend", default="openai", choices=["openai", "ollama", "mock"],
                    help="model backend (default openai / OpenAI-compatible)")
    ap.add_argument("--base-url", default="http://localhost:1234/v1",
                    help="model endpoint (default LM Studio)")
    ap.add_argument("--model", default="qwen2.5-7b-instruct")
    ap.add_argument("--api-key", default=os.environ.get("HANNIBAL_API_KEY", ""))
    ap.add_argument("--runs", type=int, default=3, help="engagements to average over")
    ap.add_argument("--scope", default=",".join(LAB_SCOPE))
    ap.add_argument("--out", default="autonomy.json")
    a = ap.parse_args(argv)

    scope = [x.strip() for x in a.scope.split(",") if x.strip()]
    per_run = []
    raw = []
    print(f"proving autonomy: {a.runs} run(s), backend={a.backend} model={a.model}\n")
    for i in range(1, a.runs + 1):
        with tempfile.TemporaryDirectory() as d:
            cfg = RunConfig(objective="map and attack the lab", scope=scope,
                            backend=a.backend, model=a.model, base_url=a.base_url,
                            api_key=a.api_key, workdir=d, execute=False,
                            max_auto_tier=2, quiet=True)
            orch = Orchestrator(cfg)
            orch.run()
            stats = orch.brain.stats()
        raw.append(stats)
        s = summarize(stats)
        per_run.append(s)
        pct = s["model_pct"] if s else "n/a (mock backend)"
        print(f"  run {i}: model drove {pct}{'%' if s else ''} "
              + (f"({s['model_calls']}/{s['calls']} calls, {s['fallbacks']} fallback)" if s else ""))

    overall = summarize(aggregate(raw))
    print("\n" + "=" * 64)
    if overall:
        print(format_line(overall))
        print(explain())
    else:
        print("mock backend: no model ran, so there is no autonomy to measure.")
    print("=" * 64)

    with open(a.out, "w", encoding="utf-8") as fh:
        json.dump({"backend": a.backend, "model": a.model, "runs": a.runs,
                   "per_run": per_run, "overall": overall}, fh, indent=2)
    print(f"\nwrote {a.out}")
    if overall:
        print(f"\nPaste into the README live-metric slot:\n"
              f"  model drove {overall['model_pct']}% of planning across {a.runs} runs "
              f"({a.model})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
