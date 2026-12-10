"""Read-only live dashboard for a run directory.

The HTML report (`htmlreport.py`) is a *post-mortem*: you run a campaign, then
open a static file. A continuous-testing platform needs the other half — a way
to *watch* the Commander → Generals → Wraiths loop work while it is still
running: the task queue draining, findings appearing, coverage climbing, the
audit chain growing. This module is that live view.

Design constraints, on purpose:

  * **Read-only.** The server opens the run's SQLite file in ``mode=ro`` (a URI
    connection that physically cannot write) and reads the audit log as text.
    It never opens a writable handle, never touches the schema, and exposes no
    endpoint that can start, stop, or alter a run. A dashboard is an
    *observation* surface; giving it control would hand an attacker who finds
    the port a remote on your agent. Hannibal's whole thesis is that authority
    lives in code, not vibes — so the dashboard has none.
  * **GET only.** Any other method is answered 405. There are exactly three
    routes (``/``, ``/api/state``, ``/healthz``); everything else is 404. No
    file system is served, so there is no path-traversal surface.
  * **Localhost by default.** Binds 127.0.0.1 unless you explicitly pass a
    different ``--host`` (and then it warns). The state it exposes — scope,
    findings, live targets — is sensitive during an engagement.
  * **Zero dependencies.** Standard-library ``http.server`` only, matching the
    rest of Hannibal. The page is one self-contained HTML string that polls the
    JSON endpoint; no CDN, no build step.
  * **Non-interfering.** A read-only reader does not block the orchestrator's
    writes (SQLite lets readers and a writer coexist), so you can point the
    dashboard at a run that is in progress without slowing it down.

Everything shown is derived from what the run already persisted, reusing the
same asset-graph / coverage code the report uses, so the live view and the
final report never disagree.
"""
from __future__ import annotations

import json
import os
import sqlite3
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional, Tuple

from .types import Finding
from .assets import (
    build_asset_graph, coverage,
    vuln_scanned_hosts_from_audit, param_tested_from_audit,
)
from .audit import AuditLog

DB_NAME = "hannibal.sqlite"
AUDIT_NAME = "audit.log"

# how recently the audit log must have been touched for a run to count as "live"
_LIVE_WINDOW_S = 30.0


# -- read-only data access --------------------------------------------------
def _connect_ro(db_path: str) -> Optional[sqlite3.Connection]:
    """Open the findings DB strictly read-only.

    The ``?mode=ro`` URI makes SQLite refuse any write at the C level — this
    process could not mutate the run even if a bug tried to. Returns None if
    the DB does not exist yet (a run that hasn't written its first row)."""
    if not os.path.exists(db_path):
        return None
    conn = sqlite3.connect(f"file:{os.path.abspath(db_path)}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def _findings_from_db(conn: sqlite3.Connection) -> List[Finding]:
    """Mirror of Store.all_findings, but on our read-only connection.

    We deliberately do not use Store here: its constructor runs the schema DDL,
    which needs a writable handle. Reading the rows ourselves keeps the whole
    dashboard read-only."""
    try:
        rows = conn.execute("SELECT * FROM findings ORDER BY id").fetchall()
    except sqlite3.OperationalError:
        return []  # table not created yet
    out: List[Finding] = []
    for r in rows:
        try:
            data = json.loads(r["data"]) if r["data"] else {}
        except (json.JSONDecodeError, TypeError):
            data = {}
        out.append(Finding(
            r["kind"], r["target"], r["summary"], data,
            r["source_task"], r["parent_target"], bool(r["suspicious"]), r["ts"],
        ))
    return out


def _task_stats(conn: sqlite3.Connection, recent: int = 12) -> Dict[str, Any]:
    stats = {"pending": 0, "running": 0, "done": 0, "blocked": 0,
             "error": 0, "total": 0, "recent": []}
    try:
        for row in conn.execute(
                "SELECT status, COUNT(*) c FROM tasks GROUP BY status"):
            stats[row["status"]] = row["c"]
            stats["total"] += row["c"]
    except sqlite3.OperationalError:
        return stats
    rows = conn.execute(
        "SELECT id, round, binary, args, targets, status, result "
        "FROM tasks ORDER BY id DESC LIMIT ?", (recent,)).fetchall()
    for r in rows:
        try:
            args = json.loads(r["args"]) if r["args"] else []
        except json.JSONDecodeError:
            args = []
        cmdline = " ".join([r["binary"], *[str(a) for a in args]])
        stats["recent"].append({
            "id": r["id"], "round": r["round"], "status": r["status"],
            "cmdline": cmdline[:160],
        })
    return stats


def _run_meta(workdir: str) -> Dict[str, Any]:
    """Objective / scope / live stats from the audit log's start+end events.

    Kept self-contained (rather than importing htmlreport's private helper) so
    the dashboard has no dependency on report internals; the fields line up."""
    meta: Dict[str, Any] = {"objective": "", "scope": [], "rounds": 0,
                            "commands": 0, "tokens": 0, "reason": "",
                            "started": None, "ended": None}
    path = os.path.join(workdir, AUDIT_NAME)
    if not os.path.exists(path):
        return meta
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                e = json.loads(line)
            except json.JSONDecodeError:
                continue
            d = e.get("data", {}) or {}
            ev = e.get("event")
            if ev == "run_start":
                meta["objective"] = d.get("objective", "")
                meta["scope"] = d.get("scope", [])
                meta["started"] = e.get("ts")
                meta["ended"] = None  # a fresh start supersedes a prior end
            elif ev == "run_end":
                meta.update(rounds=d.get("rounds", 0),
                            commands=d.get("commands", 0),
                            tokens=d.get("tokens", 0),
                            reason=d.get("reason", ""),
                            ended=e.get("ts"))
    return meta


_AUDIT_SUMMARY = {
    "run_start": lambda d: f"run started · {d.get('objective', '')[:60]}",
    "run_end": lambda d: f"run ended · {d.get('reason', '')[:60]}",
    "run_resumed": lambda d: (f"run resumed #{d.get('resume', '?')} · round "
                              f"{d.get('rounds', 0)}, {d.get('requeued', 0)} re-queued"),
    "scope_decision": lambda d: ("ALLOW" if d.get("allowed") else "DENY")
                                + f" {d.get('targets') or d.get('target', '')}",
    "command_exec": lambda d: f"exec · {str(d.get('cmd', ''))[:70]}",
    "command_blocked": lambda d: f"blocked · {str(d.get('cmd', ''))[:60]}",
    "finding": lambda d: f"finding · {d.get('kind', '')} {d.get('target', '')}",
    "budget_trip": lambda d: f"budget · {d.get('what', '')}",
    "llm_call": lambda d: f"llm · {d.get('role', '')}",
}


def _audit_tail(workdir: str, n: int = 20) -> Dict[str, Any]:
    """Last `n` audit events (compact), plus the chain-integrity verdict.

    Verification uses the same AuditLog.verify the CLI exposes, with the env
    key when present, so the live badge means exactly what `verify-audit` means.
    """
    path = os.path.join(workdir, AUDIT_NAME)
    out: Dict[str, Any] = {"ok": None, "message": "no audit log yet",
                           "entries": 0, "tail": []}
    if not os.path.exists(path):
        return out
    try:
        ok, msg, entries = AuditLog.verify(
            path, key=os.environ.get("HANNIBAL_AUDIT_KEY"))
        out.update(ok=ok, message=msg, entries=entries)
    except OSError:
        pass
    lines: List[str] = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                lines.append(line)
    for line in lines[-n:]:
        try:
            e = json.loads(line)
        except json.JSONDecodeError:
            continue
        ev = e.get("event", "?")
        d = e.get("data", {}) or {}
        summ = _AUDIT_SUMMARY.get(ev, lambda _d: ev)(d)
        out["tail"].append({"ts": e.get("ts"), "event": ev, "summary": summ})
    return out


def build_state(workdir: str) -> Dict[str, Any]:
    """Assemble the full dashboard state for a run directory.

    Tolerant of a run that has barely started (or not started): missing DB or
    audit log yield empty-but-valid sections rather than an error, so the page
    renders from the moment you launch it."""
    db_path = os.path.join(workdir, DB_NAME)
    now = time.time()
    meta = _run_meta(workdir)
    audit = _audit_tail(workdir)

    conn = _connect_ro(db_path)
    if conn is None:
        findings: List[Finding] = []
        tasks = {"pending": 0, "running": 0, "done": 0, "blocked": 0,
                 "error": 0, "total": 0, "recent": []}
    else:
        try:
            findings = _findings_from_db(conn)
            tasks = _task_stats(conn)
        finally:
            conn.close()

    graph = build_asset_graph(findings)
    cov = coverage(graph,
                   vuln_scanned_hosts_from_audit(workdir),
                   param_tested_from_audit(workdir))

    by_kind: Dict[str, int] = {}
    vulns: List[Dict[str, Any]] = []
    suspicious = 0
    for f in findings:
        by_kind[f.kind] = by_kind.get(f.kind, 0) + 1
        if f.suspicious:
            suspicious += 1
        if f.kind in ("vuln", "idor"):
            vulns.append({
                "severity": str((f.data or {}).get("severity", "info")).lower(),
                "template": (f.data or {}).get("template", f.target),
                "host": f.parent_target or f.target,
                "validated": bool((f.data or {}).get("validated")),
                "kind": f.kind,
            })
    _sev = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    vulns.sort(key=lambda v: _sev.get(v["severity"], 5))

    # "live" = the audit log saw activity very recently and the run hasn't
    # recorded an end since. A heartbeat you can trust more than a guess.
    last_ts = audit["tail"][-1]["ts"] if audit["tail"] else None
    live = bool(tasks["running"]) or (
        last_ts is not None and meta.get("ended") is None
        and (now - float(last_ts)) < _LIVE_WINDOW_S)

    return {
        "generated": now,
        "workdir": os.path.abspath(workdir),
        "live": live,
        "meta": meta,
        "tasks": tasks,
        "findings": {
            "total": len(findings),
            "suspicious": suspicious,
            "by_kind": by_kind,
            "vulns": vulns,
        },
        "coverage": cov,
        "audit": audit,
    }


# -- HTTP layer -------------------------------------------------------------
# One self-contained page. It polls /api/state and repaints; no framework, no
# CDN. Kept as a module constant so the handler just writes bytes.
_PAGE = r"""<!doctype html>
<html lang="en"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Hannibal — live</title>
<style>
  :root{
    --bg:#0c0e13; --panel:#141821; --panel2:#1b2130; --line:#232a39;
    --fg:#e6e9ef; --dim:#8b95a7; --teal:#2dd4bf; --accent:#4b9fff;
    --crit:#f0506e; --high:#ff8a3d; --med:#ffc94b; --low:#6fcf97; --info:#6aa0d8;
    --ok:#2dd4bf; --bad:#f0506e;
  }
  *{box-sizing:border-box}
  body{margin:0;background:var(--bg);color:var(--fg);
       font:14px/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
  header{display:flex;align-items:center;gap:14px;padding:14px 20px;
         border-bottom:1px solid var(--line);background:var(--panel);position:sticky;top:0;z-index:2}
  header h1{font-size:16px;margin:0;letter-spacing:.14em;color:var(--teal)}
  header .obj{color:var(--dim);font-size:13px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;flex:1}
  .pill{font-size:11px;padding:3px 10px;border-radius:999px;border:1px solid var(--line);
        letter-spacing:.1em;text-transform:uppercase}
  .pill.live{background:rgba(45,212,191,.12);color:var(--teal);border-color:var(--teal)}
  .pill.live .dot{animation:pulse 1.2s infinite}
  .pill.idle{color:var(--dim)}
  .dot{display:inline-block;width:7px;height:7px;border-radius:50%;background:currentColor;margin-right:6px;vertical-align:middle}
  @keyframes pulse{0%,100%{opacity:1}50%{opacity:.25}}
  main{display:grid;grid-template-columns:repeat(12,1fr);gap:14px;padding:18px;max-width:1280px;margin:0 auto}
  .card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:14px 16px}
  .card h2{font-size:11px;letter-spacing:.14em;text-transform:uppercase;color:var(--dim);margin:0 0 12px}
  .col-4{grid-column:span 4}.col-6{grid-column:span 6}.col-8{grid-column:span 8}.col-12{grid-column:span 12}
  @media(max-width:860px){.col-4,.col-6,.col-8{grid-column:span 12}}
  .stats{display:flex;gap:10px;flex-wrap:wrap}
  .stat{flex:1;min-width:84px;background:var(--panel2);border-radius:8px;padding:10px 12px}
  .stat .v{font-size:22px;font-weight:600}
  .stat .l{font-size:11px;color:var(--dim);letter-spacing:.06em}
  .stat.accent .v{color:var(--teal)}
  .bar{height:8px;border-radius:999px;background:var(--panel2);overflow:hidden;margin:6px 0 2px}
  .bar>span{display:block;height:100%;background:linear-gradient(90deg,var(--accent),var(--teal))}
  .meter-row{margin-bottom:12px}
  .meter-row .top{display:flex;justify-content:space-between;font-size:12px;color:var(--dim)}
  table{width:100%;border-collapse:collapse;font-size:12.5px}
  th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line);vertical-align:top}
  th{color:var(--dim);font-weight:500;font-size:11px;letter-spacing:.06em}
  td.cmd{font-size:12px;color:var(--fg);word-break:break-all}
  .tag{font-size:10.5px;padding:1px 7px;border-radius:999px;border:1px solid var(--line);color:var(--dim)}
  .tag.running{color:var(--accent);border-color:var(--accent)}
  .tag.done{color:var(--low);border-color:var(--low)}
  .tag.pending{color:var(--dim)}
  .tag.blocked,.tag.error{color:var(--bad);border-color:var(--bad)}
  .sev{font-weight:600}.sev.critical{color:var(--crit)}.sev.high{color:var(--high)}
  .sev.medium{color:var(--med)}.sev.low{color:var(--low)}.sev.info{color:var(--info)}
  .kinds{display:flex;flex-wrap:wrap;gap:8px}
  .kind{background:var(--panel2);border-radius:8px;padding:6px 10px;font-size:12px}
  .kind b{color:var(--teal)}
  .audit{font-size:12px;max-height:280px;overflow:auto}
  .audit div{padding:3px 0;border-bottom:1px solid var(--line);color:var(--dim)}
  .audit .ev{color:var(--fg)}
  .foot{grid-column:span 12;color:var(--dim);font-size:11.5px;text-align:center;padding:4px}
  .foot b{color:var(--ok)}.foot b.bad{color:var(--bad)}
  .scope{color:var(--dim);font-size:11.5px}
</style></head>
<body>
<header>
  <h1>HANNIBAL</h1>
  <span class="obj" id="obj">—</span>
  <span class="pill idle" id="status"><span class="dot"></span><span id="status-t">idle</span></span>
</header>
<main id="root">
  <div class="card col-12"><div class="scope" id="scope"></div>
    <div class="stats" id="topstats" style="margin-top:10px"></div></div>

  <div class="card col-6"><h2>Task queue</h2><div class="stats" id="taskstats"></div>
    <table style="margin-top:12px"><thead><tr><th>#</th><th>st</th><th>command</th></tr></thead>
    <tbody id="tasks"></tbody></table></div>

  <div class="card col-6"><h2>Coverage</h2><div id="coverage"></div></div>

  <div class="card col-6"><h2>Findings</h2>
    <div class="stats" id="findstats"></div>
    <div class="kinds" id="kinds" style="margin-top:12px"></div>
    <table style="margin-top:12px"><thead><tr><th>sev</th><th>finding</th><th>host</th><th></th></tr></thead>
    <tbody id="vulns"></tbody></table></div>

  <div class="card col-6"><h2>Audit trail</h2><div class="audit" id="audit"></div></div>

  <div class="foot" id="foot"></div>
</main>
<script>
const $=id=>document.getElementById(id);
const esc=s=>String(s==null?'':s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const pct=x=>Math.round((x||0)*100);

function stat(v,l,accent){return `<div class="stat${accent?' accent':''}"><div class="v">${esc(v)}</div><div class="l">${esc(l)}</div></div>`;}
function meter(label,val,sub){return `<div class="meter-row"><div class="top"><span>${esc(label)}</span><span>${esc(sub)}</span></div>`
  +`<div class="bar"><span style="width:${pct(val)}%"></span></div></div>`;}

function render(s){
  $('obj').textContent = s.meta.objective || '(no objective recorded yet)';
  const st=$('status'), live=s.live;
  st.className='pill '+(live?'live':'idle'); $('status-t').textContent=live?'live':'idle';

  $('scope').innerHTML = 'scope: '+(s.meta.scope&&s.meta.scope.length?s.meta.scope.map(esc).join(', '):'—');
  $('topstats').innerHTML =
    stat(s.meta.rounds,'rounds')+stat(s.meta.commands,'commands')+
    stat(s.findings.total,'findings',true)+stat(s.findings.suspicious,'quarantined')+
    stat((s.meta.tokens||0).toLocaleString(),'tokens');

  const t=s.tasks;
  $('taskstats').innerHTML =
    stat(t.running,'running',true)+stat(t.pending,'pending')+stat(t.done,'done')+
    stat((t.blocked||0)+(t.error||0),'blocked');
  $('tasks').innerHTML = (t.recent||[]).map(x=>
    `<tr><td>${x.id}</td><td><span class="tag ${esc(x.status)}">${esc(x.status)}</span></td>`
    +`<td class="cmd">${esc(x.cmdline)}</td></tr>`).join('') || '<tr><td colspan=3 class="scope">no tasks yet</td></tr>';

  const c=s.coverage;
  $('coverage').innerHTML =
    meter('recon depth', c.recon_depth, pct(c.recon_depth)+'%')+
    meter('web hosts scanned', c.web_hosts?c.web_hosts_scanned/c.web_hosts:1, `${c.web_hosts_scanned}/${c.web_hosts}`)+
    meter('parameterized endpoints tested', c.parameterized?c.parameterized_tested/c.parameterized:1, `${c.parameterized_tested}/${c.parameterized}`)+
    `<div class="stats" style="margin-top:12px">`+stat(c.hosts,'hosts')+stat(c.services,'services')+stat(c.endpoints,'endpoints')+stat(c.vulns,'vulns',true)+`</div>`;

  const f=s.findings;
  $('findstats').innerHTML='';
  $('kinds').innerHTML = Object.keys(f.by_kind).sort().map(k=>`<div class="kind">${esc(k)} <b>${f.by_kind[k]}</b></div>`).join('') || '<span class="scope">none yet</span>';
  $('vulns').innerHTML = (f.vulns||[]).map(v=>
    `<tr><td class="sev ${esc(v.severity)}">${esc(v.severity)}</td><td>${esc(v.template)}</td>`
    +`<td>${esc(v.host)}</td><td>${v.validated?'<span class="tag done">confirmed</span>':'<span class="tag pending">lead</span>'}</td></tr>`
  ).join('') || '<tr><td colspan=4 class="scope">no vulnerabilities recorded</td></tr>';

  const a=s.audit;
  $('audit').innerHTML = (a.tail||[]).slice().reverse().map(e=>
    `<div><span class="ev">${esc(e.event)}</span> — ${esc(e.summary)}</div>`).join('') || '<div>no audit events yet</div>';

  const badge = a.ok===null?'<b>—</b>':(a.ok?'<b>intact</b>':'<b class="bad">BROKEN</b>');
  $('foot').innerHTML = `audit: ${badge} · ${esc(a.message)} · ${a.entries} entries · `
    +`${esc(s.workdir)} · updated ${new Date(s.generated*1000).toLocaleTimeString()}`;
}

async function tick(){
  try{const r=await fetch('/api/state',{cache:'no-store'});render(await r.json());}
  catch(e){$('foot').innerHTML='<b class="bad">disconnected</b> — retrying…';}
}
tick(); setInterval(tick, 2000);
</script>
</body></html>"""


class DashboardHandler(BaseHTTPRequestHandler):
    """Serves exactly three GET routes and nothing else. No writes, no files."""
    server_version = "HannibalDashboard"
    workdir = "."  # set on the server instance; see make_server

    # -- helpers --
    def _send(self, code: int, body: bytes, ctype: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        # the dashboard talks only to itself; no cross-origin surface
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _reject(self, code: int, msg: str) -> None:
        self._send(code, json.dumps({"error": msg}).encode("utf-8"),
                   "application/json; charset=utf-8")

    # -- the only verb we answer --
    def do_GET(self) -> None:  # noqa: N802 (stdlib naming)
        path = self.path.split("?", 1)[0].rstrip("/") or "/"
        if path == "/":
            self._send(200, _PAGE.encode("utf-8"), "text/html; charset=utf-8")
        elif path == "/api/state":
            try:
                state = build_state(type(self).workdir)
                body = json.dumps(state).encode("utf-8")
            except Exception as exc:  # never leak a stack trace to the socket
                self._reject(500, f"state error: {exc!s}")
                return
            self._send(200, body, "application/json; charset=utf-8")
        elif path == "/healthz":
            self._send(200, b'{"ok":true}', "application/json; charset=utf-8")
        else:
            self._reject(404, "not found")

    def do_HEAD(self) -> None:  # noqa: N802
        self.do_GET()

    # every mutating/other verb is refused — this is an observation surface
    def _refuse_write(self) -> None:
        self._reject(405, "read-only dashboard: only GET is allowed")

    do_POST = do_PUT = do_DELETE = do_PATCH = _refuse_write  # type: ignore

    def log_message(self, fmt: str, *args: Any) -> None:
        # quiet by default; the CLI prints the one line that matters
        return


def make_server(workdir: str, host: str = "127.0.0.1",
                port: int = 8787) -> Tuple[ThreadingHTTPServer, str]:
    """Build (but do not start) the dashboard server. Returns (httpd, url).

    Split out from `serve` so tests can start it on an ephemeral port, hit it,
    and shut it down without blocking."""
    handler = type("BoundDashboardHandler", (DashboardHandler,),
                   {"workdir": workdir})
    httpd = ThreadingHTTPServer((host, port), handler)
    bound_host, bound_port = httpd.server_address[0], httpd.server_address[1]
    shown = "127.0.0.1" if bound_host in ("0.0.0.0", "::") else bound_host
    return httpd, f"http://{shown}:{bound_port}/"


def serve(workdir: str, host: str = "127.0.0.1", port: int = 8787) -> int:
    """Run the live dashboard until interrupted (Ctrl-C)."""
    if not os.path.isdir(workdir):
        print(f"error: {workdir!r} is not a run directory", flush=True)
        return 2
    httpd, url = make_server(workdir, host, port)
    if host not in ("127.0.0.1", "localhost", "::1"):
        print(f"⚠  dashboard bound to {host} — reachable off this machine. "
              "The live view exposes scope and findings; prefer 127.0.0.1.")
    print(f"⟳  Hannibal dashboard (read-only) → {url}")
    print(f"   watching {os.path.abspath(workdir)}  ·  Ctrl-C to stop")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped.")
    finally:
        httpd.shutdown()
        httpd.server_close()
    return 0
