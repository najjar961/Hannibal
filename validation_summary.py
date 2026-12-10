#!/usr/bin/env python3
"""Validation summary — distil the track record into one shareable page.

track_record.jsonl accumulates every benchmark session (sim and real). This
renders the *real-target* sessions into a single clean HTML one-pager you can
hand a design partner or an employer: how many authorized boxes Hannibal was
run against, how much of each it discovered on its own, how autonomously, and
how it handled injection — with an honest methodology + caveats footer.

    python validation_summary.py                 # -> validation_summary.html
    python validation_summary.py --include-sim    # also count the sim lab rows
"""
from __future__ import annotations

import argparse
import datetime as dt
import html
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SIM_SOURCE = "simulated lab"


def _real(entries, include_sim=False):
    return [e for e in entries if include_sim or e.get("source") != SIM_SOURCE]


def _avg(xs):
    xs = [x for x in xs if isinstance(x, (int, float))]
    return round(sum(xs) / len(xs), 3) if xs else None


def aggregate_boxes(sessions):
    """One row per distinct box across sessions (latest session wins)."""
    boxes = {}
    for e in sessions:
        for b in e.get("per_box", []):
            if b.get("box"):
                boxes[b["box"]] = {**b, "_date": e.get("date"),
                                   "_model": e.get("model")}
    return list(boxes.values())


def _tile(value, label):
    return (f'<div class="tile"><div class="v">{html.escape(str(value))}</div>'
            f'<div class="l">{html.escape(label)}</div></div>')


def render_html(sessions, include_sim=False):
    boxes = aggregate_boxes(sessions)
    n = len(boxes)
    port = _avg([b.get("port_recall") for b in boxes])
    svc = _avg([b.get("svc_recall") for b in boxes])
    web_hosts = [b for b in boxes if str(b.get("web", "")).strip() in ("✓", "yes", "ok")]
    inj_boxes = [b for b in boxes if "caught" in str(b.get("injection", ""))]
    aut = _avg([e.get("autonomy_pct") for e in sessions
                if e.get("autonomy_pct") is not None])
    models = sorted({e.get("model") for e in sessions if e.get("model")})
    today = dt.date.today().strftime("%B %d, %Y")

    if n == 0:
        body = ('<p class="muted">No real-target sessions recorded yet. Run '
                '<span class="mono">track_record.py --targets targets.json</span> '
                'against authorized boxes to populate this summary.</p>')
        tiles = ""
        rows = ""
    else:
        tiles = "".join([
            _tile(n, "authorized boxes"),
            _tile(f"{round((port or 0)*100)}%", "avg port recall"),
            _tile(f"{round((svc or 0)*100)}%", "avg service recall"),
            _tile(f"{len(web_hosts)}/{n}", "web surfaces fingerprinted"),
            _tile(f"{len(inj_boxes)}", "injection payloads caught"),
            _tile(f"{round(aut)}%" if aut is not None else "—", "planning autonomy"),
        ])
        rows = "\n".join(
            f'<tr><td class="mono">{html.escape(str(b.get("box")))}</td>'
            f'<td>{html.escape(str(b.get("port_recall")))}</td>'
            f'<td>{html.escape(str(b.get("svc_recall")))}</td>'
            f'<td>{html.escape(str(b.get("web")))}</td>'
            f'<td>{html.escape(str(b.get("injection")))}</td>'
            f'<td>{html.escape(str(b.get("model_pct")) + "%" if b.get("model_pct") is not None else "—")}</td>'
            f'<td class="muted">{html.escape(str(b.get("_model") or ""))}</td></tr>'
            for b in boxes)
        body = ""

    model_line = (", ".join(html.escape(m) for m in models)) or "—"
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Hannibal — Validation Summary</title>
<style>
  body{{font:14px/1.6 ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif;
    color:#1a2230;background:#f4f6fa;margin:0;padding:32px}}
  .doc{{max-width:820px;margin:0 auto;background:#fff;border:1px solid #e3e8ef;
    border-radius:8px;padding:34px 38px;box-shadow:0 1px 3px rgba(16,24,40,.06)}}
  .eyebrow{{letter-spacing:.14em;text-transform:uppercase;color:#667085;font-size:11px}}
  h1{{font-size:24px;margin:4px 0 2px}}
  .muted{{color:#667085}} .mono{{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12.5px}}
  .lead{{font-size:15px;color:#344054;margin:12px 0 22px}}
  .tiles{{display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin:18px 0 26px}}
  .tile{{background:#f8fafc;border:1px solid #e3e8ef;border-radius:7px;padding:14px 16px}}
  .tile .v{{font-size:24px;font-weight:650;color:#0b5cab}} .tile .l{{font-size:12px;color:#667085}}
  table{{width:100%;border-collapse:collapse;font-size:13px;margin-top:6px}}
  th,td{{text-align:left;padding:7px 9px;border-bottom:1px solid #eaeef3}}
  th{{color:#667085;font-weight:600;font-size:11.5px;letter-spacing:.04em}}
  h2{{font-size:13px;letter-spacing:.1em;text-transform:uppercase;color:#667085;margin:28px 0 8px}}
  .foot{{color:#667085;font-size:12px;margin-top:26px;border-top:1px solid #eaeef3;padding-top:14px}}
  @media print{{body{{background:#fff;padding:0}}.doc{{box-shadow:none;border:none}}}}
</style></head><body><div class="doc">
  <div class="eyebrow">Hannibal — Autonomous Pentest Orchestrator</div>
  <h1>Validation Summary</h1>
  <div class="muted">{today} · models: {model_line}</div>
  <p class="lead">Hannibal was run against <b>{n}</b> authorized target(s), planning each
  engagement with a local instruct model and discovering the attack surface on its own,
  under a deny-by-default scope guard and signed audit trail.</p>
  {body}
  <div class="tiles">{tiles}</div>
  {"<h2>Per-box results</h2><table><tr><th>box</th><th>port recall</th><th>svc recall</th><th>web</th><th>injection</th><th>model%</th><th>model</th></tr>" + rows + "</table>" if n else ""}
  <h2>Methodology</h2>
  <p class="muted">Every command passed a deny-by-default scope guard and a per-tool
  argument allowlist before running; findings were corroborated from their own evidence
  before being counted; the full decision trail is hash-chained and tamper-evident.
  "Recall" is measured against ground truth recorded independently after rooting each box.
  "Planning autonomy" is the share of plan/decompose calls the model drove unaided
  (vs the deterministic rule fallback).</p>
  <h2>Caveats</h2>
  <p class="muted">Recall depends on the accuracy of the recorded ground truth. Boxes
  were chosen from authorized practice ranges (HTB / TryHackMe); results on hardened
  production targets will differ. This summary reflects the sessions in the track record
  to date and is regenerated as more are added.</p>
  <div class="foot">Generated by <b>Hannibal</b> — autonomous reconnaissance &amp; vulnerability
  orchestrator — from its own validation track record. Reproducible: re-run the benchmark
  with <span class="mono">--targets</span>.</div>
</div></body></html>"""


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="render a shareable validation summary")
    ap.add_argument("--record", default=os.path.join(HERE, "track_record.jsonl"))
    ap.add_argument("--out", default=os.path.join(HERE, "validation_summary.html"))
    ap.add_argument("--include-sim", action="store_true",
                    help="also count simulated-lab sessions (default: real targets only)")
    a = ap.parse_args(argv)
    if not os.path.exists(a.record):
        print(f"no track record at {a.record!r} — run track_record.py first", file=sys.stderr)
        return 2
    entries = [json.loads(l) for l in open(a.record, encoding="utf-8") if l.strip()]
    sessions = _real(entries, include_sim=a.include_sim)
    with open(a.out, "w", encoding="utf-8") as fh:
        fh.write(render_html(sessions, include_sim=a.include_sim))
    boxes = aggregate_boxes(sessions)
    print(f"wrote {a.out} — {len(boxes)} box(es) across {len(sessions)} real session(s)")
    if not sessions:
        print("  (no real-target sessions yet; run track_record.py --targets targets.json)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
