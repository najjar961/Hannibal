"""Asset graph + exploration coverage.

The findings table is flat. This builds the two views a continuous-testing
platform needs on top of it:

  * the **asset graph** — what exists: host -> services -> web endpoints, with
    vulnerabilities attached to the host they were found on.
  * **coverage** — of the attack surface we *discovered*, how much did we
    actually *test*. A recon tool that finds 40 endpoints and scans 3 has 3/40
    coverage, and a report that hides that is lying by omission. This is the
    denominator ARTEX-style continuous testing is built around.

Everything here is derived from findings the run already stored (plus, for the
true vuln-scan signal, the audit log). Deterministic, offline, model-free.
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set

from .types import Finding

_WEB_SERVICES = {"http", "https", "http-proxy", "http-alt", "https-alt"}


@dataclass
class Service:
    port: Optional[int]
    name: str
    version: str

    @property
    def enumerated(self) -> bool:
        return bool(self.version)

    @property
    def is_web(self) -> bool:
        return self.name.lower() in _WEB_SERVICES


@dataclass
class Vuln:
    template: str
    severity: str
    validated: bool
    kind: str          # "vuln" | "idor"
    at: str


@dataclass
class Host:
    ip: str
    services: List[Service] = field(default_factory=list)
    web: bool = False
    endpoints: List[tuple] = field(default_factory=list)   # (url, parameterized)
    vulns: List[Vuln] = field(default_factory=list)

    @property
    def is_web(self) -> bool:
        return self.web or any(s.is_web for s in self.services)

    @property
    def parameterized(self) -> List[str]:
        return [u for u, p in self.endpoints if p]


@dataclass
class AssetGraph:
    hosts: Dict[str, Host] = field(default_factory=dict)

    def _host(self, ip: str) -> Host:
        return self.hosts.setdefault(ip, Host(ip))


def build_asset_graph(findings: List[Finding]) -> AssetGraph:
    g = AssetGraph()
    for f in findings:
        d = f.data or {}
        if f.kind == "host":
            g._host(f.target)
        elif f.kind in ("service", "port"):
            ip = f.parent_target or f.target.split(":")[0]
            g._host(ip).services.append(
                Service(d.get("port"), str(d.get("service", "")), str(d.get("version", ""))))
        elif f.kind == "web":
            g._host(f.parent_target or f.target).web = True
        elif f.kind == "endpoint":
            ip = f.parent_target or ""
            if ip:
                g._host(ip).endpoints.append(
                    (str(d.get("url", f.target)), bool(d.get("parameterized"))))
        elif f.kind in ("vuln", "idor"):
            ip = f.parent_target or ""
            if ip:
                g._host(ip).vulns.append(Vuln(
                    str(d.get("template", "")), str(d.get("severity", "info")),
                    bool(d.get("validated")), f.kind, str(d.get("matched_at", ""))))
    return g


def vuln_scanned_hosts_from_audit(workdir: str) -> Set[str]:
    """Hosts that actually had an attack-tier command executed against them —
    the honest 'tested' signal (a clean scan leaves no vuln finding, so findings
    alone undercount coverage). Read from the signed audit log."""
    scanned: Set[str] = set()
    path = os.path.join(workdir, "audit.log")
    if not os.path.exists(path):
        return scanned
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                e = json.loads(line)
            except json.JSONDecodeError:
                continue
            if e.get("event") != "command_exec":
                continue
            cmd = str((e.get("data") or {}).get("cmd", ""))
            parts = cmd.split()
            if not parts or parts[0] != "nuclei":
                continue
            # the target is the value after -u; never a flag value like `-rl 10`
            for i, tok in enumerate(parts):
                if tok != "-u" or i + 1 >= len(parts):
                    continue
                target = parts[i + 1]
                if "://" in target:
                    from urllib.parse import urlsplit
                    target = urlsplit(target).hostname or target
                host = target.split(":")[0]
                if host:
                    scanned.add(host)
    return scanned


def param_tested_from_audit(workdir: str) -> int:
    """Parameterized endpoints actually exercised, from the audit log's
    access-control test. A clean (no-finding) test still counts as tested —
    coverage measures what was probed, not what turned out vulnerable."""
    total = 0
    path = os.path.join(workdir, "audit.log")
    if not os.path.exists(path):
        return 0
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                e = json.loads(line)
            except json.JSONDecodeError:
                continue
            if e.get("event") == "access_control_test":
                total += int((e.get("data") or {}).get("tested", 0))
    return total


def coverage(graph: AssetGraph, vuln_scanned: Optional[Set[str]] = None,
             param_tested: Optional[int] = None) -> dict:
    """Discovered-vs-tested coverage over the asset graph.

    If `vuln_scanned` (from the audit log) is given it is the ground truth for
    which web hosts were actually probed; otherwise we fall back to 'has a vuln
    finding', which only ever undercounts (a clean scan looks untested)."""
    hosts = list(graph.hosts.values())
    web_hosts = [h for h in hosts if h.is_web]

    def scanned(h: Host) -> bool:
        if vuln_scanned is not None:
            return h.ip in vuln_scanned
        return bool(h.vulns)

    endpoints = [(h, u, p) for h in hosts for (u, p) in h.endpoints]
    param = [(h, u) for h in hosts for (u, p) in h.endpoints if p]
    # how many parameterized endpoints were actually exercised. Prefer the audit
    # signal (a clean access-control test still counts as tested); fall back to
    # "has a confirmed IDOR", which undercounts.
    if param_tested is not None:
        param_tested_n = min(param_tested, len(param))
    else:
        param_tested_n = len([(h, u) for (h, u) in param
                              if any(v.kind == "idor" for v in h.vulns)])

    # recon depth per host: fraction of the stages that apply to it and were reached
    depths = []
    for h in hosts:
        stages = [True,                                   # discovered
                  bool(h.services),                       # port-scanned
                  any(s.enumerated for s in h.services)]  # service/version enum
        if h.is_web:
            stages += [h.web or any(s.is_web for s in h.services),  # web fingerprinted
                       bool(h.endpoints),                           # crawled
                       scanned(h)]                                  # vuln-scanned
        depths.append(sum(1 for x in stages if x) / len(stages))

    return {
        "hosts": len(hosts),
        "services": sum(len(h.services) for h in hosts),
        "web_hosts": len(web_hosts),
        "web_hosts_scanned": sum(1 for h in web_hosts if scanned(h)),
        "endpoints": len(endpoints),
        "parameterized": len(param),
        "parameterized_tested": param_tested_n,
        "vulns": sum(len(h.vulns) for h in hosts),
        "recon_depth": round(sum(depths) / len(depths), 3) if depths else 1.0,
        "surface_coverage": round(param_tested_n / len(param), 3) if param else 1.0,
    }


def to_mermaid_assets(graph: AssetGraph) -> str:
    """The asset tree (host -> service / endpoint / vuln), distinct from the
    provenance graph in store.py (which shows which clue led to which)."""
    import re

    def nid(prefix: str, s: str) -> str:
        return prefix + "_" + re.sub(r"\W", "_", s)

    lines = ["graph LR"]
    for h in graph.hosts.values():
        hid = nid("h", h.ip)
        lines.append(f'  {hid}(["{h.ip}"])')
        for s in h.services:
            sid = nid("s", f"{h.ip}:{s.port}")
            label = f"{s.port}/{s.name}" + (f" {s.version}" if s.version else "")
            lines.append(f'  {sid}["{label[:40]}"]')
            lines.append(f"  {hid} --> {sid}")
        for v in h.vulns:
            vid = nid("v", f"{h.ip}:{v.template}")
            lines.append(f'  {vid}["{v.severity.upper()}: {v.template[:28]}"]')
            lines.append(f"  {hid} --> {vid}")
    return "\n".join(lines)
