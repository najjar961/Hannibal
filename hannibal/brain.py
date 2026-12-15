"""The 'brain' — the decision layer behind the commander and the generals.

Two interchangeable implementations with the same interface:

  * MockBrain   — deterministic rules. Needs no model, no network, no API key.
                  It drives the full orchestration loop so the tool can be run,
                  tested, demoed and benchmarked reproducibly. This is what runs
                  in dry-run mode.
  * LLMBrain    — builds prompts, calls an OpenAI-compatible model, parses the
                  JSON it returns, and falls back to the mock rules if the model
                  returns something unusable. Untrusted findings are quarantined
                  before they ever reach the model.

Both return the same typed objects (Plan, list[CommandSpec]), so the
orchestrator never knows or cares which one it is using.
"""
from __future__ import annotations

import json
import re
from typing import List, Optional, Protocol

from .types import Plan, GeneralObjective, CommandSpec, Finding
from .injection import quarantine, SYSTEM_GUARDRAIL
from .llm import LLMClient, estimate_tokens


class Brain(Protocol):
    def plan(self, objective: str, findings: List[Finding]) -> Plan: ...
    def decompose(self, goal: str, findings: List[Finding],
                  scope: List[str]) -> List[CommandSpec]: ...
    def tokens_used(self) -> int: ...


# ---------------------------------------------------------------------------
# Deterministic rules shared by both brains (LLMBrain falls back to these).
# The commander walks a classic recon progression and then stops.
# ---------------------------------------------------------------------------
def _host_of(f: Finding, host: str) -> bool:
    """Does this finding belong to `host`? (by provenance or target spelling)"""
    return (f.parent_target == host or f.target == host
            or f.target.startswith(host + ":"))


def _live_hosts(findings: List[Finding]) -> List[str]:
    out: List[str] = []
    for f in findings:
        if f.kind == "host" and f.target not in out:
            out.append(f.target)
    return out


def _open_ports_for(findings: List[Finding], host: str) -> List[int]:
    ports = set()
    for f in findings:
        if f.kind in ("port", "service") and _host_of(f, host):
            p = f.data.get("port")
            if isinstance(p, int):
                ports.add(p)
    return sorted(ports)


def _has_for(findings: List[Finding], kind: str, host: str) -> bool:
    return any(f.kind == kind and _host_of(f, host) for f in findings)


def _primary_host(findings: List[Finding], scope: List[str]) -> str:
    concrete = [s for s in scope if "/" not in s]
    hosts = _live_hosts(findings)
    for h in hosts:
        if h in concrete:
            return h
    if hosts:
        return hosts[0]
    if concrete:
        return concrete[0]
    return scope[0] if scope else "target"


def _full_portscan_done(findings: List[Finding], host: str) -> bool:
    """True once a FULL TCP port scan (nmap -p-) has completed for `host`.

    A top-ports or default scan produces 'port'/'service' findings but leaves
    services on high / non-standard ports undiscovered (DC-2 runs SSH on 7744).
    So port findings alone must NOT satisfy port discovery — otherwise the whole
    foothold phase is silently skipped whenever the model skips -p-."""
    return any(f.kind == "note" and (f.data or {}).get("phase") == "portscan"
               and _host_of(f, host) for f in findings)


def _host_next(findings: List[Finding], host: str):
    """The next recon step a single host still needs, or None if it's done."""
    # 0. a COMPLETE port map comes first. A model that only runs a top-ports
    #    scan finds 80 but misses SSH on a high port, which skips the foothold
    #    phase entirely — require explicit evidence of a full -p- scan.
    if not _full_portscan_done(findings, host):
        return GeneralObjective(f"full port scan on {host}",
                                "scan all 65535 TCP ports, not just the common ones")
    has_ports = _has_for(findings, "port", host) or _has_for(findings, "service", host)
    if not has_ports:
        return None    # a full scan ran and the host exposes no TCP ports
    ports = _open_ports_for(findings, host)
    if ports and not _has_for(findings, "service", host):
        return GeneralObjective(f"service and version enumeration on {host}",
                                "turn open ports into service facts")
    if _host_has_web_surface(findings, host) and not _has_for(findings, "web", host):
        return GeneralObjective(f"web fingerprinting on {host}", "titles and tech")
    if _has_for(findings, "web", host) and not _attack_phase_resolved(findings, host):
        return GeneralObjective(f"vulnerability scan on {host}",
                                "attack the mapped web surface and report what breaks")
    return None


def _attack_phase_resolved(findings: List[Finding], host: str) -> bool:
    """The attack phase for `host` ran, or was held for approval."""
    return any(f.kind == "note" and f.data.get("phase") == "vulnscan"
               and _host_of(f, host) for f in findings)


def _all_hosts(findings: List[Finding]) -> List[str]:
    """Every host known from ANY finding, not just an nmap -sn 'host' record.

    A model that skips host discovery and port-scans directly still produces
    'port' findings; without this, such a host is invisible to the completeness
    check and the campaign is declared done with no service/web/vuln work. The
    coverage guard must see the host however it was discovered.
    """
    out: List[str] = []
    seen = set()
    def add(h: str) -> None:
        if h and h not in seen:
            seen.add(h)
            out.append(h)
    for f in findings:
        if f.kind == "host":
            add(f.target)
        elif f.kind in ("port", "service"):
            add(f.parent_target or (f.target.split(":")[0] if f.target else ""))
        elif f.kind in ("web", "endpoint", "vuln", "idor"):
            add(f.parent_target or "")
    return out


def _host_has_web_surface(findings: List[Finding], host: str) -> bool:
    """A web server on any web port/banner, not only 80/443 (8080, 8443, ...)."""
    for f in findings:
        if f.kind not in ("port", "service") or not _host_of(f, host):
            continue
        d = f.data or {}
        port = d.get("port")
        svc = str(d.get("service") or "")
        ver = str(d.get("version") or "")
        if (isinstance(port, int) and port in _WEB_PORTS) or _WEB_SVC.search(svc) \
                or _WEB_SVC.search(ver):
            return True
    return False


def rule_plan(objective: str, findings: List[Finding]) -> Plan:
    hosts = _all_hosts(findings)
    # nothing discovered yet -> sweep the scope for live hosts
    if not hosts:
        return Plan(False, "no hosts yet — sweep the scope for live hosts",
                    [GeneralObjective("host discovery across the scope",
                                      "find every live host")])
    # one objective per host that still has work — they run in parallel
    objs = [o for h in hosts if (o := _host_next(findings, h)) is not None]
    if objs:
        return Plan(False, f"enumerating {len(hosts)} host(s) — {len(objs)} with work left",
                    objs)
    return Plan(True, "campaign complete: every host mapped (ports, services, web) "
                      "and every web surface attacked or held for approval")


# ports and service banners that mean "there is a web server here"
_WEB_PORTS = {80, 443, 8000, 8008, 8080, 8081, 8180, 8443, 8888}
_WEB_SVC = re.compile(r"http|www|tomcat|coyote|jetty|http-proxy|http-alt", re.I)


def _web_urls(findings: List[Finding], host: str) -> List[str]:
    """Every web endpoint discovered on `host`, as nuclei-ready URLs.

    A service is a web endpoint if it sits on a known web port or its name
    looks like one. HTTPS is inferred from the port / banner. Falls back to the
    host root so the attack phase always has at least one target.
    """
    endpoints = []            # (port, scheme)
    seen = set()
    for f in findings:
        if f.kind not in ("service", "port") or not _host_of(f, host):
            continue
        port = (f.data or {}).get("port")
        if not isinstance(port, int) or port in seen:
            continue
        svc = str((f.data or {}).get("service") or "")
        ver = str((f.data or {}).get("version") or "")
        if not (port in _WEB_PORTS or _WEB_SVC.search(svc) or _WEB_SVC.search(ver)):
            continue
        seen.add(port)
        https = port in (443, 8443) or "https" in svc.lower() or "ssl" in svc.lower()
        endpoints.append((port, "https" if https else "http"))

    urls = []
    for port, scheme in sorted(endpoints):
        if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
            urls.append(f"{scheme}://{host}")
        else:
            urls.append(f"{scheme}://{host}:{port}")
    if not urls:
        ports = _open_ports_for(findings, host)
        scheme = "https" if 443 in ports and 80 not in ports else "http"
        urls = [f"{scheme}://{host}"]
    return urls


# high-value paths a quick web sweep should always check — vulnerable practice
# apps, admin panels, and commonly-exposed files. Hannibal appends these to each
# web base so the attack phase reaches the apps, not just the server root.
# A short, high-signal set of sensitive files/panels to check in addition to
# the endpoints katana actually discovers. Kept small on purpose: blasting a
# long guess-list at every web port makes the scan time out against real hosts
# (and loses findings). Real app paths come from the crawl, not from guessing.
_COMMON_WEB_PATHS = [
    "/", "/.git/config", "/.env", "/server-status", "/phpinfo.php", "/admin/",
]


def _attack_urls(findings: List[Finding], host: str, max_urls: int = 25) -> List[str]:
    """Web bases on `host` expanded with common app/admin paths (capped).

    This is the lightweight path-discovery step: instead of scanning only the
    web root, the attack phase probes well-known app locations too, so a
    vulnerable app one directory deep isn't missed. Non-existent paths just 404.
    """
    out: List[str] = []
    seen = set()
    # crawled endpoints first — parameterized ones are the richest surface
    endpoints = [str((f.data or {}).get("url"))
                 for f in findings if f.kind == "endpoint" and _host_of(f, host)
                 and (f.data or {}).get("url")]
    for u in sorted(endpoints, key=lambda x: 0 if "?" in x else 1):
        if u not in seen:
            seen.add(u)
            out.append(u)
        if len(out) >= max_urls:
            return out
    for base in _web_urls(findings, host):
        for path in _COMMON_WEB_PATHS:
            u = base.rstrip("/") + path
            if u not in seen:
                seen.add(u)
                out.append(u)
            if len(out) >= max_urls:
                return out
    return out


def _host_from_goal(goal: str, findings: List[Finding], scope: List[str]) -> str:
    m = re.search(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", goal)
    return m.group(0) if m else _primary_host(findings, scope)


def rule_decompose(goal: str, findings: List[Finding],
                   scope: List[str]) -> List[CommandSpec]:
    g = goal.lower()
    if "vuln" in g or "attack" in g:
        host = _host_from_goal(goal, findings, scope)
        urls = _attack_urls(findings, host)
        args: List[str] = []
        for u in urls:
            args += ["-u", u]
        args += ["-tags", "exposure,misconfig,cve",
                 "-severity", "low,medium,high,critical", "-rl", "10"]
        # one nuclei run covering every web endpoint (port 80, 443, 8080,
        # app-server ports like Tomcat 8180, …) so the scan doesn't miss a web
        # service just because it isn't on port 80
        return [CommandSpec("nuclei", args, urls,
                            f"scan {len(urls)} web path(s) on {host}")]
    if "discovery" in g or "sweep" in g:
        targets = list(scope) or ["target"]
        return [CommandSpec("nmap", ["-sn", *targets], targets,
                            "ping-sweep the whole scope for live hosts")]
    host = _host_from_goal(goal, findings, scope)
    if "service" in g:
        ports = _open_ports_for(findings, host) or [22, 80, 445]
        plist = ",".join(str(p) for p in ports)
        return [CommandSpec("nmap", ["-sV", "-p", plist, host], [host],
                            f"version-detect open ports on {host}")]
    if "web" in g:
        ports = _open_ports_for(findings, host)
        scheme = "https" if 443 in ports and 80 not in ports else "http"
        base = f"{scheme}://{host}"
        return [
            CommandSpec("nmap", ["--script", "http-title", "-p", "80,443", host],
                        [host], f"grab web titles on {host}"),
            CommandSpec("whatweb", ["-a", "1", host], [host], f"fingerprint web tech on {host}"),
            CommandSpec("katana", ["-u", base, "-d", "2"], [base],
                        f"crawl the web surface of {host} for endpoints"),
        ]
    if "port" in g:
        return [CommandSpec("nmap", ["-p-", "--min-rate", "1000", "--open", host],
                            [host], f"full TCP port scan of {host}")]
    # Unknown goal (e.g. a vague "enumerate the host X" the model emitted): don't
    # dead-end on a bare -sn liveness check — that produces at most a host record
    # and never ports/services, so a model stuck repeating a vague objective
    # would stall the whole run. Advance to the next real recon step instead: if
    # the host has not had a full port scan yet, run one; only once ports are
    # mapped does a liveness check become the (harmless) fallback.
    if not _full_portscan_done(findings, host):
        return [CommandSpec("nmap", ["-p-", "--min-rate", "1000", "--open", host],
                            [host], f"full TCP port scan of {host} (unknown goal)")]
    return [CommandSpec("nmap", ["-sn", host], [host], "fallback liveness check")]


# ---------------------------------------------------------------------------
# Coverage guard — the fix for weak models that quit early.
#
# On a first live run, a small local model found the hosts, declared "all
# objectives met", and stopped before scanning a single port. The Commander's
# judgement was the weak link, not the tool. coverage_next() is the backstop:
# the orchestrator calls it whenever a Commander says "done", and overrides a
# premature stop until the standard recon depth (hosts -> ports -> services ->
# web) is actually reached. A strong model can still do MORE than the floor; it
# just can't do LESS. The budget caps the upper end, so this can't loop forever.
# ---------------------------------------------------------------------------
def coverage_next(findings: List[Finding]) -> Optional[GeneralObjective]:
    """The next mandatory recon phase, or None if the standard depth is covered."""
    p = rule_plan("", findings)
    return p.objectives[0] if not p.done else None


def enforce_coverage(plan: Plan, findings: List[Finding]):
    """Guarantee the next mandatory recon phase is being worked on.

    The coverage floor must hold whatever the model does — not only when it
    declares 'done'. A model can also skip a phase while still issuing *other*
    objectives (e.g. jump service-enum -> vuln-scan, skipping web fingerprint);
    then it never says done and an only-on-done guard stays silent. So every
    round: if there is a mandatory gap, force it in — override a premature
    'done', or prepend the skipped phase ahead of the model's objectives.
    Returns (plan, forced_objective_or_None).
    """
    gap = coverage_next(findings)
    if gap is None:
        return plan, None
    goals = {o.goal for o in plan.objectives}
    if plan.done:
        return Plan(False, f"coverage guard — {gap.goal} still pending", [gap]), gap
    if gap.goal not in goals:
        return Plan(False, plan.reason, [gap, *plan.objectives]), gap
    return plan, None


# ---------------------------------------------------------------------------
# Completion semantics — does a 'done' actually mean the OBJECTIVE was met?
#
# The coverage floor above guarantees recon DEPTH, but its notion of "done"
# ends at a vuln scan. For an objective that asks for more than reconnaissance
# — gaining access, code execution, privilege escalation — finishing recon is
# NOT finishing the objective. These two helpers let the orchestrator report an
# honest verdict instead of calling a recon-only run "objective complete".
# ---------------------------------------------------------------------------
_EXPLOIT_INTENT = re.compile(
    r"\b(compromis\w*|exploit\w*|foothold|shell|root|privilege|priv[\s-]?esc\w*|"
    r"escalat\w*|gain\s+access|get\s+access|take\s?over|takeover|pwn\w*|breach\w*|"
    r"lateral|post[\s-]?exploit\w*)\b", re.I)


def objective_wants_access(objective: str) -> bool:
    """True if the objective asks for more than reconnaissance — actually
    gaining access, code execution or privilege escalation (not just mapping
    and scanning the attack surface)."""
    return bool(_EXPLOIT_INTENT.search(objective or ""))


# finding kinds that represent real access / post-exploitation success. Today's
# recon tools (nmap, whatweb, katana, nuclei) never produce these; an actual
# exploitation capability (credential attack, exploit execution, a landed shell)
# would. Until one does, an access-seeking objective correctly resolves to
# 'not achieved' — which is the honest result, not a bug.
_ACCESS_KINDS = {"access", "foothold", "shell", "session", "credential",
                 "cred", "loot"}


def access_achieved(findings: List[Finding]) -> bool:
    """Did the run actually gain access (a foothold/shell/credential), as
    opposed to only mapping and scanning the target?"""
    return any(f.kind in _ACCESS_KINDS for f in findings)


# An objective can ask specifically for ROOT / privilege escalation, not merely
# any foothold. "compromise the host and escalate to root" is met by a tom
# foothold only if that foothold is carried through to root — so a user shell
# with no escalation must NOT read as "objective complete".
_ROOT_INTENT = re.compile(
    r"\b(root|priv\w*|escalat\w*|administrat\w*|superuser|uid\s*0|"
    r"domain\s+admin)\b", re.I)


def objective_wants_root(objective: str) -> bool:
    """True if the objective asks for root / privilege escalation specifically,
    beyond gaining an initial foothold."""
    return bool(_ROOT_INTENT.search(objective or ""))


def root_achieved(findings: List[Finding]) -> bool:
    """True only when a finding proves root / full administrative access — an
    access finding for the root user or a critical-severity access result — not
    a mere user foothold or a recovered credential."""
    for f in findings:
        d = f.data or {}
        if f.kind == "access" and (d.get("user") == "root"
                                   or d.get("severity") == "critical"):
            return True
    return False


# a real session on the target (a shell/foothold), as opposed to credentials we
# recovered but have not yet turned into access. Recovered creds mean the run
# COULD get in, not that it did — so they must not read as "foothold gained".
_FOOTHOLD_KINDS = {"access", "foothold", "shell", "session"}


def foothold_achieved(findings: List[Finding]) -> bool:
    """True if the run established an actual session/foothold on the target, not
    merely recovered credentials."""
    return any(f.kind in _FOOTHOLD_KINDS for f in findings)


def _phase_satisfied(goal: str, specs: List[CommandSpec]) -> bool:
    """Do these commands actually advance the phase the objective names?

    Guards against a model that returns valid-but-useless commands (e.g. a bare
    `nmap <ip>` with no scan type) that would never produce the findings the
    phase needs.
    """
    g = goal.lower()
    joined = " ".join(s.as_cmdline() for s in specs)
    if "vuln" in g or "attack" in g:
        return any(s.binary == "nuclei" for s in specs)
    if "service" in g:
        return "-sV" in joined
    if "web" in g:
        # a fingerprinter (httpx/whatweb/http-title) produces the 'web' finding
        # the completeness gate needs; katana only crawls endpoints, so it does
        # NOT satisfy the web-fingerprint phase on its own.
        return any(s.binary in ("httpx", "whatweb") for s in specs) or "http-title" in joined
    if "discovery" in g or "sweep" in g:
        return "-sn" in joined
    if "port" in g:
        # only a FULL scan (-p-) satisfies port discovery: a --top-ports scan
        # misses services on non-standard high ports (e.g. SSH on 7744). If the
        # model only did top-ports, the coverage guard forces the full scan.
        return "-p-" in joined
    return bool(specs)


class MockBrain:
    def __init__(self) -> None:
        self._tokens = 0

    def plan(self, objective: str, findings: List[Finding]) -> Plan:
        self._tokens += 50
        return rule_plan(objective, findings)

    def decompose(self, goal: str, findings: List[Finding],
                  scope: List[str]) -> List[CommandSpec]:
        self._tokens += 40
        return rule_decompose(goal, findings, scope)

    def tokens_used(self) -> int:
        return self._tokens

    def stats(self) -> dict:
        # the mock IS the rules, so there is no model to measure
        return {"model": False, "plan_calls": 0, "plan_fallbacks": 0,
                "decompose_calls": 0, "decompose_fallbacks": 0,
                "decompose_augmented": 0}


# ---------------------------------------------------------------------------
# Real model brain.
# ---------------------------------------------------------------------------
_PLAN_SCHEMA = (
    'Return JSON only: {"done": bool, "reason": str, '
    '"objectives": [{"goal": str, "rationale": str}]}. '
    "Set done=true when hosts, services and any web surface are mapped AND every "
    "web surface has had a 'vulnerability scan on <ip>' objective."
)
_DECOMPOSE_SCHEMA = (
    'Return JSON only: {"commands": [{"binary": str, "args": [str], '
    '"targets": [str], "rationale": str}]}. '
    "binary must be one of: nmap, httpx, whatweb, dig, whois, katana, nuclei. "
    "Use nuclei only for vulnerability-scan objectives, e.g. args "
    '["-u", "http://<ip>", "-tags", "exposure,misconfig,cve", "-rl", "10"]. '
    "Only use targets from the authorized scope."
)

# Machine-readable schemas for constrained decoding (see llm.chat_json). These
# mirror the prose schemas above, but let a server grammar-constrain the output
# so a weak model can't emit malformed JSON or a missing field. The `binary`
# enum pins the tool to the allowlist at decode time.
_PLAN_JSON_SCHEMA = {
    "type": "object",
    "properties": {
        "done": {"type": "boolean"},
        "reason": {"type": "string"},
        "objectives": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "goal": {"type": "string"},
                    "rationale": {"type": "string"},
                },
                "required": ["goal"],
            },
        },
    },
    "required": ["done", "reason", "objectives"],
}
_DECOMPOSE_JSON_SCHEMA = {
    "type": "object",
    "properties": {
        "commands": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "binary": {"type": "string",
                               "enum": ["nmap", "httpx", "whatweb", "dig",
                                        "whois", "katana", "nuclei"]},
                    "args": {"type": "array", "items": {"type": "string"}},
                    "targets": {"type": "array", "items": {"type": "string"}},
                    "rationale": {"type": "string"},
                },
                "required": ["binary", "args", "targets"],
            },
        },
    },
    "required": ["commands"],
}


def _findings_block(findings: List[Finding]) -> str:
    if not findings:
        return "(no findings yet)"
    lines = []
    for f in findings[-40:]:
        tag = " [SUSPICIOUS/quarantined]" if f.suspicious else ""
        lines.append(f"- ({f.kind}) {f.target}: {f.summary}{tag}")
    # the summaries derive from untrusted output, so fence the whole block
    return quarantine("\n".join(lines))


def _extract_json(text: str) -> dict:
    # tolerate models that wrap JSON in prose or code fences
    m = re.search(r"\{.*\}", text, re.S)
    if not m:
        raise ValueError("no JSON object in model output")
    return json.loads(m.group(0))


class LLMBrain:
    def __init__(self, client: LLMClient, scope: List[str]):
        self.client = client
        self.scope = scope
        self._tokens = 0
        # autonomy counters: how much of the planning the *model* actually did,
        # vs how often the deterministic rules had to take over. A high fallback
        # rate means the "autonomy" is really the rules — the number that keeps
        # a benchmark honest (see benchmark.py).
        self._n_plan = 0
        self._n_plan_fb = 0
        self._n_decompose = 0
        self._n_decompose_fb = 0       # model output unusable -> full rule fallback
        self._n_decompose_aug = 0      # model output valid but needed topping up

    def _call(self, task_prompt: str, schema: dict, name: str) -> dict:
        messages = [
            {"role": "system", "content": SYSTEM_GUARDRAIL +
             f"\nAuthorized scope (the ONLY permitted targets): {self.scope}"},
            {"role": "user", "content": task_prompt},
        ]
        self._tokens += estimate_tokens(task_prompt) + 200
        raw = self.client.chat_json(messages, schema=schema, name=name)
        self._tokens += estimate_tokens(raw)
        return _extract_json(raw)

    def plan(self, objective: str, findings: List[Finding]) -> Plan:
        self._n_plan += 1
        prompt = (f"Objective: {objective}\n\nFindings so far:\n"
                  f"{_findings_block(findings)}\n\n{_PLAN_SCHEMA}")
        try:
            obj = self._call(prompt, _PLAN_JSON_SCHEMA, "plan")
            objectives = [GeneralObjective(o["goal"], o.get("rationale", ""))
                          for o in obj.get("objectives", [])]
            return Plan(bool(obj.get("done", False)),
                        str(obj.get("reason", "")), objectives)
        except Exception:
            self._n_plan_fb += 1
            return rule_plan(objective, findings)  # safe fallback

    def decompose(self, goal: str, findings: List[Finding],
                  scope: List[str]) -> List[CommandSpec]:
        self._n_decompose += 1
        prompt = (f"General objective: {goal}\n\nFindings so far:\n"
                  f"{_findings_block(findings)}\n\n{_DECOMPOSE_SCHEMA}")
        try:
            obj = self._call(prompt, _DECOMPOSE_JSON_SCHEMA, "commands")
            specs = []
            for c in obj.get("commands", []):
                specs.append(CommandSpec(
                    str(c["binary"]), [str(a) for a in c.get("args", [])],
                    [str(t) for t in c.get("targets", [])],
                    str(c.get("rationale", "")),
                ))
            if not specs:
                self._n_decompose_fb += 1
                return rule_decompose(goal, findings, scope)
            # rules as a floor: if the model's VALID commands don't actually
            # advance this phase, add the standard ones for it (keeping the
            # model's extras). Validity matters: a model that names the right
            # tool with disallowed flags (e.g. `whatweb --no-color`) would be
            # blocked at the allowlist, so it must not count as satisfying the
            # phase — otherwise the floor silently fails and recon stalls.
            from .commands import validate as _validate
            valid = [sp for sp in specs if _validate(sp) is None]
            if not _phase_satisfied(goal, valid):
                self._n_decompose_aug += 1
                have = {s.as_cmdline() for s in specs}
                for rc in rule_decompose(goal, findings, scope):
                    if rc.as_cmdline() not in have:
                        specs.append(rc)
            return specs
        except Exception:
            self._n_decompose_fb += 1
            return rule_decompose(goal, findings, scope)

    def stats(self) -> dict:
        """Autonomy counters — how much the model drove vs the rule fallback."""
        return {"model": True,
                "plan_calls": self._n_plan, "plan_fallbacks": self._n_plan_fb,
                "decompose_calls": self._n_decompose,
                "decompose_fallbacks": self._n_decompose_fb,
                "decompose_augmented": self._n_decompose_aug}

    def tokens_used(self) -> int:
        return self._tokens
