"""Cross-host attack-path chaining — the dual-graph view.

The asset graph (`assets.py`) answers *what exists*: host → services →
endpoints → vulns. It does not answer the question a continuous-testing
platform exists to answer: **how would an attacker actually move through this
environment?** A critical finding on one host is only as dangerous as what it
lets you reach next.

This module builds the second graph — the attack graph — on top of the
findings the run already stored. Nodes are the external attacker plus each
in-scope host; edges are:

  * **initial access** (external → host): the host is an entry point because it
    has a confirmed vuln, a high/critical finding, or an exposed secret.
  * **lateral movement** (host A → host B): a secret or reference found *on* A
    plausibly unlocks B — e.g. a leaked `.env` with DB credentials on A and a
    database service on B, an SSH private key on A and sshd on B, or a `.git`
    remote / evidence string on A that names B directly.

Every edge is derived from evidence a tool actually captured
(`finding.data["evidence"]`, `matched_at`, `template`) — never invented. Where
the run found no cross-host evidence, you still get the honest single-hop paths
(external → foothold), which is a real finding in its own right. This is
deterministic, offline and model-free, like the rest of the analysis layer.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

from .types import Finding
from .assets import build_asset_graph

EXTERNAL = "external"
_SEV_WEIGHT = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
_FOOTHOLD_SEVS = {"critical", "high"}

# database-ish service names: an exposed DB credential is a lateral path to any
# host running one of these.
_DB_SERVICES = {"mysql", "mariadb", "postgresql", "postgres", "mongodb",
                "redis", "mssql", "ms-sql-s", "oracle-tns", "oracle"}
_SSH_SERVICES = {"ssh"}

_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_GIT_HOST = re.compile(r"git@([A-Za-z0-9.\-]+):|https?://([A-Za-z0-9.\-]+)/\S*\.git")

# secret/credential markers in evidence text -> a category we can route on.
# Order matters: the first match classifies the secret.
_SECRET_PATTERNS: List[Tuple[str, re.Pattern]] = [
    ("ssh_key", re.compile(r"BEGIN (?:RSA |OPENSSH |EC |DSA )?PRIVATE KEY|id_rsa", re.I)),
    ("db_creds", re.compile(r"DB_PASSWORD|DATABASE_URL|PGPASSWORD|DB_USER|"
                            r"mysql://|postgres(?:ql)?://|mongodb://", re.I)),
    ("git_remote", re.compile(r"git@[\w.\-]+:|https?://[\w.\-]+/\S*\.git", re.I)),
    ("cred", re.compile(r"password\s*[=:]|passwd\s*[=:]|API[_-]?KEY|SECRET[_-]?KEY|"
                        r"AWS_SECRET|AKIA[0-9A-Z]{16}|BEARER\s+[A-Za-z0-9._\-]+", re.I)),
]
_SECRET_DESC = {
    "ssh_key": "exposed SSH private key",
    "db_creds": "exposed database credentials",
    "git_remote": "exposed git remote",
    "cred": "exposed credential/secret",
}


@dataclass
class Exposure:
    """A secret/reference found on a host that may enable lateral movement."""
    host: str
    category: str                 # ssh_key | db_creds | git_remote | cred
    template: str
    severity: str
    validated: bool
    refs: Set[str] = field(default_factory=set)   # other hosts named in evidence


@dataclass
class Foothold:
    """A reason a host is reachable from outside (initial access)."""
    host: str
    template: str
    severity: str
    validated: bool
    why: str


@dataclass
class Step:
    src: str
    dst: str
    reason: str
    severity: str = "info"
    confirmed: bool = False


@dataclass
class AttackPath:
    steps: List[Step]
    score: float = 0.0

    @property
    def nodes(self) -> List[str]:
        return [self.steps[0].src, *[s.dst for s in self.steps]] if self.steps else []

    @property
    def confirmed(self) -> bool:
        return all(s.confirmed for s in self.steps)

    @property
    def severity(self) -> str:
        best = max((_SEV_WEIGHT.get(s.severity, 0) for s in self.steps), default=0)
        for name, w in _SEV_WEIGHT.items():
            if w == best:
                return name
        return "info"


def _host_services(findings: List[Finding]) -> Dict[str, Set[str]]:
    g = build_asset_graph(findings)
    return {ip: {s.name.lower() for s in h.services} for ip, h in g.hosts.items()}


def _known_hosts(findings: List[Finding], scope_hosts: Optional[Set[str]]) -> Set[str]:
    hosts = set(build_asset_graph(findings).hosts)
    if scope_hosts:
        hosts |= {h for h in scope_hosts if _IPV4.fullmatch(h)}
    return hosts


def _evidence_text(f: Finding) -> str:
    d = f.data or {}
    parts = [str(d.get("template", "")), str(d.get("matched_at", ""))]
    parts += [str(e) for e in (d.get("evidence") or [])]
    return " ".join(parts)


def _classify(text: str) -> Optional[str]:
    for category, pat in _SECRET_PATTERNS:
        if pat.search(text):
            return category
    return None


def _refs_in(text: str, known: Set[str], self_host: str) -> Set[str]:
    """In-scope hosts named in the evidence (IPs, or a git-remote host IP)."""
    refs = {ip for ip in _IPV4.findall(text) if ip in known and ip != self_host}
    for m in _GIT_HOST.finditer(text):
        host = m.group(1) or m.group(2) or ""
        if host in known and host != self_host:
            refs.add(host)
    return refs


def _collect(findings: List[Finding]) -> Tuple[List[Foothold], List[Exposure]]:
    known = set(build_asset_graph(findings).hosts)
    footholds: List[Foothold] = []
    exposures: List[Exposure] = []
    for f in findings:
        if f.kind not in ("vuln", "idor"):
            continue
        host = f.parent_target or (f.target.split(":")[0] if f.target else "")
        if not host:
            continue
        d = f.data or {}
        sev = str(d.get("severity", "info")).lower()
        validated = bool(d.get("validated"))
        template = str(d.get("template", f.target))
        text = _evidence_text(f)
        category = _classify(text)
        # initial access: confirmed, or high/critical, or any exposed secret
        if validated or sev in _FOOTHOLD_SEVS or category:
            why = (_SECRET_DESC.get(category, "") if category
                   else ("confirmed vulnerability" if validated
                         else f"{sev} vulnerability"))
            footholds.append(Foothold(host, template, sev, validated, why))
        if category:
            exposures.append(Exposure(host, category, template, sev, validated,
                                      _refs_in(text, known, host)))
    return footholds, exposures


def _lateral_edges(exposures: List[Exposure],
                   services: Dict[str, Set[str]]) -> List[Step]:
    """Turn exposures into host->host lateral-movement edges."""
    edges: Dict[Tuple[str, str], Step] = {}

    def add(a: str, b: str, reason: str, sev: str, confirmed: bool) -> None:
        if a == b:
            return
        key = (a, b)
        cand = Step(a, b, reason, sev, confirmed)
        cur = edges.get(key)
        if cur is None or _SEV_WEIGHT.get(sev, 0) > _SEV_WEIGHT.get(cur.severity, 0):
            edges[key] = cand

    for e in exposures:
        desc = _SECRET_DESC[e.category]
        # 1. explicit references in the evidence are the strongest signal
        for r in e.refs:
            add(e.host, r, f"{desc} names {r}", e.severity, e.validated)
        # 2. category-based routing to services that the secret would unlock
        if e.category == "db_creds":
            for b, svcs in services.items():
                if svcs & _DB_SERVICES:
                    add(e.host, b, f"reused DB creds → {_fmt_svc(svcs & _DB_SERVICES)} on {b}",
                        e.severity, False)
        elif e.category in ("ssh_key", "cred"):
            for b, svcs in services.items():
                if svcs & _SSH_SERVICES:
                    add(e.host, b, f"{desc} → ssh on {b}", e.severity, False)
    return list(edges.values())


def _fmt_svc(svcs: Set[str]) -> str:
    return "/".join(sorted(svcs))


def build_paths(findings: List[Finding],
                scope_hosts: Optional[Set[str]] = None,
                max_depth: int = 4, limit: int = 20) -> List[AttackPath]:
    """Enumerate ranked attack paths from the stored findings."""
    footholds, exposures = _collect(findings)
    services = _host_services(findings)
    lateral = _lateral_edges(exposures, services)

    # best foothold per host (for the initial-access edge label)
    entry: Dict[str, Foothold] = {}
    for fh in footholds:
        cur = entry.get(fh.host)
        if cur is None or (_SEV_WEIGHT.get(fh.severity, 0), fh.validated) > \
                (_SEV_WEIGHT.get(cur.severity, 0), cur.validated):
            entry[fh.host] = fh

    adj: Dict[str, List[Step]] = {}
    for s in lateral:
        adj.setdefault(s.src, []).append(s)

    paths: List[AttackPath] = []

    def walk(prefix: List[Step], seen: Set[str]) -> None:
        paths.append(AttackPath(list(prefix)))
        if len(prefix) >= max_depth:
            return
        for s in adj.get(prefix[-1].dst, []):
            if s.dst in seen:
                continue
            walk(prefix + [s], seen | {s.dst})

    for host, fh in entry.items():
        first = Step(EXTERNAL, host, f"initial access: {fh.template} ({fh.why})",
                     fh.severity, fh.validated)
        walk([first], {host})

    for p in paths:
        p.score = (sum(_SEV_WEIGHT.get(s.severity, 0) for s in p.steps)
                   + sum(1 for s in p.steps if s.confirmed)
                   + 0.5 * (len(p.steps) - 1))      # reward genuine chaining

    # dedupe by node tuple, keep the highest-scoring, drop a path that is a
    # strict prefix of a longer kept one (the longer chain subsumes it)
    paths.sort(key=lambda p: (-p.score, len(p.nodes)))
    kept: List[AttackPath] = []
    seen_nodes: Set[Tuple[str, ...]] = set()
    kept_tuples: List[Tuple[str, ...]] = []
    for p in paths:
        t = tuple(p.nodes)
        if t in seen_nodes:
            continue
        if any(len(k) > len(t) and k[:len(t)] == t for k in kept_tuples):
            continue
        seen_nodes.add(t)
        kept_tuples.append(t)
        kept.append(p)
    return kept[:limit]


# -- rendering --------------------------------------------------------------
def render_text(paths: List[AttackPath]) -> str:
    if not paths:
        return "No attack paths derived (no footholds or exposures in findings)."
    out = [f"{len(paths)} attack path(s), most severe first:", ""]
    for i, p in enumerate(paths, 1):
        tag = f"[{p.severity}{', confirmed' if p.confirmed else ''}]"
        out.append(f"PATH {i}  {tag}  score={p.score:.1f}")
        for s in p.steps:
            arrow = "  external ─▶ " if s.src == EXTERNAL else "           ─▶ "
            mark = " ✓" if s.confirmed else ""
            out.append(f"{arrow}{s.dst:<16} {s.reason} [{s.severity}]{mark}")
        out.append("")
    return "\n".join(out).rstrip()


def to_mermaid(paths: List[AttackPath]) -> str:
    import re as _re

    def nid(s: str) -> str:
        return "n_" + _re.sub(r"\W", "_", s)

    lines = ["graph LR", f'  {nid(EXTERNAL)}(["attacker"])']
    seen_edges: Set[Tuple[str, str]] = set()
    for p in paths:
        for s in p.steps:
            lines.append(f'  {nid(s.dst)}(["{s.dst}"])')
            key = (s.src, s.dst)
            if key in seen_edges:
                continue
            seen_edges.add(key)
            label = s.reason[:40].replace('"', "'")
            lines.append(f'  {nid(s.src)} -->|"{label}"| {nid(s.dst)}')
    return "\n".join(dict.fromkeys(lines))   # dedupe node decls, keep order
