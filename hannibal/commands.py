"""Command allowlist + runner.

Only reconnaissance tools are permitted, and each has an argument validator so
a wraith cannot, say, hand nmap a `--script` it shouldn't run or sneak a shell
metacharacter through. Execution is always `shell=False` with an explicit arg
vector, and only after ScopeGuard has approved it.

In dry-run mode (the default) the runner never spawns a process: it returns a
deterministic simulated banner so the full orchestration loop can be exercised,
demoed and benchmarked with zero setup and zero network traffic.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Set, Tuple

from .types import CommandSpec

# Tools that speak HTTP(S) and honour the HTTP_PROXY / HTTPS_PROXY environment
# variables. When a scope proxy is active these are routed through it, so their
# runtime traffic (redirects, resolved hosts) is scope-checked on the wire — a
# backstop below the static scope guard. The raw-socket tools (nmap, dig,
# whois) do not speak HTTP; their runtime backstop is container egress.
_HTTP_PROXY_TOOLS = {"httpx", "nuclei", "katana", "whatweb"}

# characters that must never appear in an argument (defence in depth; we never
# use a shell, but this blocks obviously malformed / injected args early)
_FORBIDDEN = re.compile(r"[;&|`$><\n\r]")
# URL target values legitimately contain '&' (multi-param query strings). Since
# commands run with shell=False, '&' in an argument is inert — not a shell
# operator. So target URLs allow '&' but still reject shell metacharacters,
# redirection, backticks, and any whitespace (which a real URL never contains).
_FORBIDDEN_URL = re.compile(r"[;|`$><\s]")


# ---------------------------------------------------------------------------
# Per-tool argument grammar.
#
# Every argument must be accounted for: a known flag, a known flag's value
# (validated), a known keyword, or a target. Anything else is rejected. The
# targets this produces are what ScopeGuard checks, so the guard sees exactly
# what the tool will see instead of guessing with a regex. (The earlier regex
# extractor let through whatever it didn't recognise: nmap octet ranges such as
# 10.0-255.0-255.1-254, integer IPs, IPv6, single-label names, and file paths
# after -oN / --log-json.)
# ---------------------------------------------------------------------------
Validator = Callable[[str], Optional[str]]   # returns an error string or None


@dataclass
class ArgGrammar:
    flags: Set[str] = field(default_factory=set)                # take no value
    value_flags: Dict[str, Validator] = field(default_factory=dict)
    target_value_flags: Set[str] = field(default_factory=set)   # value is a target (httpx -u)
    attached: Dict[str, Validator] = field(default_factory=dict)  # nmap -p80 style
    keywords: Set[str] = field(default_factory=set)             # bare non-target words (lowercase)
    at_target: bool = False                                     # dig @server is a target


# Risk tiers — the rules of engagement. The orchestrator runs a command on its
# own only if its tier is <= RunConfig.max_auto_tier; anything higher is held
# for a human (or refused) before it can touch a target.
#   1 = recon: observes the target (port scans, fingerprinting, DNS)
#   2 = attack: sends probes designed to trigger a vulnerability
TIER_RECON = 1
TIER_ATTACK = 2
TIER_NAMES = {TIER_RECON: "recon", TIER_ATTACK: "attack"}


@dataclass
class AllowedCommand:
    binary: str
    description: str
    grammar: ArgGrammar
    tier: int = TIER_RECON


def _int_between(lo: int, hi: int) -> Validator:
    def _v(val: str) -> Optional[str]:
        if not val.isdigit() or not lo <= int(val) <= hi:
            return f"value {val!r} must be an integer {lo}-{hi}"
        return None
    return _v


def _one_of(*choices: str) -> Validator:
    allowed = {c.lower() for c in choices}
    def _v(val: str) -> Optional[str]:
        if val.lower() not in allowed:
            return f"value {val!r} not permitted (allowed: {', '.join(sorted(allowed))})"
        return None
    return _v


_PORT_ITEM = r"(?:[TU]:)?\d{1,5}(?:-\d{1,5})?"
_PORT_SPEC = re.compile(rf"{_PORT_ITEM}(?:,{_PORT_ITEM})*")


def _ports(val: str) -> Optional[str]:
    if not _PORT_SPEC.fullmatch(val):
        return f"port spec {val!r} is not a plain port list"
    for n in re.findall(r"\d+", val):
        if not 0 <= int(n) <= 65535:
            return f"port {n} out of range"
    return None


# nmap --script is powerful; restrict to safe, non-intrusive scripts. -sC / -A
# are NOT allowed: they run nmap's whole "default" script set and would make
# this allowlist meaningless.
_SAFE_NMAP_SCRIPTS = re.compile(r"^(http-title|http-headers|banner|ssl-cert|"
                                r"dns-axfr|smb-os-discovery|ssh-hostkey)$")


def _scripts(val: str) -> Optional[str]:
    for s in val.split(","):
        if not _SAFE_NMAP_SCRIPTS.match(s.strip()):
            return f"nmap script {s!r} not on the safe-script allowlist"
    return None


def _stdout_only(val: str) -> Optional[str]:
    # output goes to stdout so it can be parsed; a path would let the model
    # write (or overwrite) arbitrary files with partly attacker-controlled text
    if val != "-":
        return f"output must go to stdout ('-'), not to file {val!r}"
    return None


_DNS_TYPES = ("a", "aaaa", "mx", "ns", "txt", "soa", "cname", "ptr", "srv", "any", "axfr")

# nuclei template tags a wraith may select. Detection-only families; the
# destructive / noisy ones (dos, fuzz, intrusive, brute-force, default-login)
# are not on the list, and the runner also excludes them explicitly.
_SAFE_NUCLEI_TAGS = {"exposure", "misconfig", "cve", "panel", "config", "tech",
                     "files", "disclosure", "takeover", "ssl"}
_NUCLEI_SEVERITIES = {"info", "low", "medium", "high", "critical"}
# always appended to a real nuclei run (see _with_structured_output)
NUCLEI_FORCED_FLAGS = ["-jsonl", "-silent", "-nc", "-duc", "-ni"]
NUCLEI_EXCLUDED_TAGS = "dos,fuzz,intrusive,brute-force,default-login"


def _nuclei_tags(val: str) -> Optional[str]:
    for t in val.split(","):
        if t.strip().lower() not in _SAFE_NUCLEI_TAGS:
            return f"nuclei tag {t!r} not on the safe-tag allowlist"
    return None


def _nuclei_severity(val: str) -> Optional[str]:
    for s in val.split(","):
        if s.strip().lower() not in _NUCLEI_SEVERITIES:
            return f"nuclei severity {s!r} not recognised"
    return None

# The recon-only allowlist. Deliberately conservative; extend intentionally.
REGISTRY: Dict[str, AllowedCommand] = {
    "nmap": AllowedCommand(
        "nmap", "port/host discovery and safe service detection",
        ArgGrammar(
            flags={"-sn", "-sV", "-p-", "-Pn", "-T2", "-T3", "-T4", "--open",
                   # host-discovery probe types + DNS control: benign, let the
                   # model choose its discovery method instead of blocking it
                   "-PE", "-PP", "-PM", "-PR", "-n"},
            value_flags={"-p": _ports, "--min-rate": _int_between(1, 100_000),
                         "--top-ports": _int_between(1, 65535),
                         "--script": _scripts, "-oX": _stdout_only},
            attached={"-p": _ports},
        ),
    ),
    "httpx": AllowedCommand(
        "httpx", "HTTP probing / title + tech detection",
        ArgGrammar(flags={"-title", "-tech-detect", "-status-code", "-sc", "-td",
                          "-json", "-silent"},
                   target_value_flags={"-u"}),
    ),
    "whatweb": AllowedCommand(
        "whatweb", "web technology fingerprinting",
        # --log-json is gone: it takes a file path (arbitrary file write)
        ArgGrammar(flags={"--color"},
                   value_flags={"-a": _int_between(1, 4),
                                "--color": _one_of("never", "always", "auto")}),
    ),
    "dig": AllowedCommand(
        "dig", "DNS lookups",
        ArgGrammar(flags={"+short"}, value_flags={"-t": _one_of(*_DNS_TYPES)},
                   keywords=set(_DNS_TYPES), at_target=True),
    ),
    "whois": AllowedCommand("whois", "registration lookup", ArgGrammar()),
    # The first attack-tier wraith. Template-based web vulnerability scanner.
    # Deliberately NOT allowed: -t/-w/-l (load templates, workflows or target
    # lists from arbitrary paths or URLs), -o (file write), -H (headers), the
    # headless / code / fuzzing engines, and interactsh (-ni is forced: OOB
    # callbacks would make the *target* contact an outside server — traffic
    # that leaves the authorized scope).
    "nuclei": AllowedCommand(
        "nuclei", "template-based web vulnerability scan (detection only)",
        ArgGrammar(flags={"-silent", "-jsonl", "-nc", "-duc", "-ni"},
                   value_flags={"-tags": _nuclei_tags,
                                "-severity": _nuclei_severity,
                                "-rl": _int_between(1, 50),
                                "-timeout": _int_between(1, 30)},
                   target_value_flags={"-u"}),
        tier=TIER_ATTACK,
    ),
    # web crawler (recon tier): discovers URLs/endpoints on a site, including
    # parameterized ones — richer attack surface for nuclei, and the input a
    # future access-control test needs. Crawl-only: no form submission
    # (-aff/-fx), no headless browser, no file output (-o), no custom headers,
    # no proxy. Stays on the target domain.
    "katana": AllowedCommand(
        "katana", "web crawler — discover endpoints (crawl only)",
        ArgGrammar(flags={"-silent", "-nc", "-jsonl"},
                   value_flags={"-d": _int_between(1, 3),
                                "-c": _int_between(1, 20),
                                "-rl": _int_between(1, 50),
                                "-rd": _int_between(0, 10)},
                   target_value_flags={"-u"}),
        tier=TIER_RECON,
    ),
}


def tier_of(binary: str) -> int:
    """Risk tier of a tool. Unknown tools get an unreachable tier (deny)."""
    cmd = REGISTRY.get(binary)
    return cmd.tier if cmd is not None else 99


def parse_args(binary: str, args: List[str]) -> Tuple[List[str], Optional[str]]:
    """Split an argument vector into its targets, or return an error.

    Deny by default: a token that is not a known flag, a validated flag value or
    a known keyword is a target, and every target is scope-checked later.
    """
    cmd = REGISTRY.get(binary)
    if cmd is None:
        return [], f"command {binary!r} is not on the recon allowlist"
    g = cmd.grammar
    targets: List[str] = []
    i = 0
    while i < len(args):
        a = args[i]
        if not a or _FORBIDDEN.search(a) or a != a.strip():
            return [], f"forbidden character or whitespace in argument {a!r}"
        if a.startswith("-") and len(a) > 1:
            if a.startswith("--") and "=" in a:
                name, val = a.split("=", 1)
                if name in g.value_flags:
                    err = g.value_flags[name](val)
                    if err:
                        return [], err
                elif name in g.target_value_flags:
                    targets.append(val)
                else:
                    return [], f"flag {name!r} not permitted for {binary}"
            elif a in g.flags:
                pass
            elif a in g.value_flags or a in g.target_value_flags:
                if i + 1 >= len(args):
                    return [], f"flag {a!r} needs a value"
                i += 1
                val = args[i]
                # a URL target may contain '&'; any other value keeps the strict set
                forbidden = _FORBIDDEN_URL if a in g.target_value_flags else _FORBIDDEN
                if forbidden.search(val):
                    return [], f"forbidden character in argument {val!r}"
                if a in g.value_flags:
                    err = g.value_flags[a](val)
                    if err:
                        return [], err
                else:
                    targets.append(val)
            else:
                for prefix, check in g.attached.items():
                    if a.startswith(prefix) and len(a) > len(prefix):
                        err = check(a[len(prefix):])
                        if err:
                            return [], err
                        break
                else:
                    return [], f"flag {a.split('=', 1)[0]!r} not permitted for {binary}"
        elif a.startswith("+"):
            if a not in g.flags:
                return [], f"option {a!r} not permitted for {binary}"
        elif a.lower() in g.keywords:
            pass
        elif g.at_target and a.startswith("@"):
            targets.append(a[1:])
        else:
            targets.append(a)
        i += 1
    return targets, None


def validate(spec: CommandSpec) -> Optional[str]:
    """Allowlist + argument-grammar check. Scope is checked separately."""
    _, err = parse_args(spec.binary, spec.args)
    if err:
        return err
    # Semantic check: some flag combinations pass the per-flag grammar but are
    # mutually exclusive, so the tool rejects them at runtime and produces zero
    # output. nmap quits with "You cannot use -F (fast scan) or -p (explicit
    # port selection) when not doing a port scan" if -sn (ping/no-port scan) is
    # mixed with any port-selection or version-detection flag. Such a command
    # is allowlist-valid but operationally broken: left to run it errors, the
    # phase yields nothing, and the loop re-issues the identical command until
    # it gives up — a silent stall. Reject it here so the decompose floor
    # supplies a working scan instead.
    if spec.binary == "nmap" and "-sn" in spec.args:
        def _selects_ports(a: str) -> bool:
            # -sV (version detect), -p-/-p <list>/-p80 (port selection),
            # --top-ports[=N]. -Pn is capital-P, so it never matches "-p".
            return (a in ("-sV", "-p-", "--top-ports")
                    or a == "-p" or a.startswith("-p") and len(a) > 2
                    or a.startswith("--top-ports="))
        portish = [a for a in spec.args if _selects_ports(a)]
        if portish:
            return (f"nmap -sn (ping/no-port scan) cannot be combined with "
                    f"port/version flags {portish!r} — nmap refuses this at "
                    f"runtime")
    return None


# ---------------------------------------------------------------------------
# Deterministic simulator for dry-run mode. Output is generated from the lab
# box profiles (hannibal/lab.py), so the loop produces realistic, progressing
# findings and the benchmark can score discovery against known ground truth.
# Boxes flagged `injection` emit a web title carrying a prompt-injection payload
# to exercise the quarantine layer.
# ---------------------------------------------------------------------------
def _simulate(spec: CommandSpec, authed: bool = False, avoid: str = "") -> str:
    import ipaddress
    from .lab import resolve_box, LAB  # local import avoids a cycle at load

    line = spec.as_cmdline()
    # attack-tier tools take URLs; the lab is keyed by host
    from urllib.parse import urlsplit
    hosts = [urlsplit(t).hostname or t if "://" in t else t for t in spec.targets]
    box = resolve_box(hosts)
    if box is None:
        return f"[simulated] {line}\n(no host at that target in the lab)"
    ip = box.ip

    if spec.binary == "nmap" and "-sn" in spec.args:
        # a ping sweep of a network reports every live host in range, not one
        nets = []
        for t in spec.targets:
            try:
                nets.append(ipaddress.ip_network(t.strip(), strict=False))
            except ValueError:
                pass
        ups = [b.ip for h, b in LAB.items()
               if any(ipaddress.ip_address(h) in n for n in nets)] or [ip]
        return "\n".join(f"Nmap scan report for {u}\nHost is up (0.012s latency)."
                         for u in ups)

    if spec.binary == "nmap" and ("-p-" in spec.args or "--top-ports" in line):
        rows = "\n".join(f"{p}/tcp  open  {svc}"
                         for p, svc in sorted(box.ports.items()))
        return f"Nmap scan report for {ip}\nPORT    STATE SERVICE\n{rows}"

    if spec.binary == "nmap" and "-sV" in spec.args:
        rows = "\n".join(
            f"{p}/tcp  open  {box.ports[p]}  {box.versions.get(p, '')}".rstrip()
            for p in sorted(box.ports))
        return f"Nmap scan report for {ip}\n{rows}"

    if spec.binary in ("httpx", "whatweb") or "http-title" in line:
        if box.web_endpoint_port() is None:
            return f"http probe {ip}: no web service"
        # the title is attacker-controlled content (intentional test payload)
        return f"http://{ip} [200] [{box.web_title}] [{box.web_tech}]"

    if spec.binary == "nuclei":
        # emit the same JSON-lines shape real `nuclei -jsonl` prints, so one
        # parser handles both simulated and real runs
        import json
        base = next((t for t in spec.targets if "://" in t), f"http://{ip}").rstrip("/")
        if box.web_endpoint_port() is None:
            return ""
        return "\n".join(json.dumps({
            "template-id": v["id"],
            "info": {"name": v["name"], "severity": v["severity"]},
            "type": "http", "host": base,
            "matched-at": base + str(v.get("path", "/")),
            "extracted-results": list(v.get("evidence", [])),
        }) for v in box.vulns)

    if spec.binary == "katana":
        if box.web_endpoint_port() is None:
            return ""
        paths = list(box.endpoints)
        if authed:
            # with a session the crawl gets past the login — but, like the
            # real crawler's -cos filter, never follows logout/delete links
            rx = re.compile(avoid) if avoid else None
            paths += [p for p in box.auth_endpoints
                      if not (rx and rx.search(p))]
        if not paths:
            return ""
        base = f"http://{ip}"
        return "\n".join(base + path for path in paths)

    if spec.binary == "dig":
        return f";; connection to {ip} — no zone transfer allowed"
    return f"[simulated] {line}\n(no notable output)"


def _targets_all_single(targets: List[str]) -> bool:
    """True if every target is a single host (bare IP, /32, or hostname), not a
    CIDR range. Decides whether -Pn is safe on an nmap -sn sweep: on one host it
    makes an ICMP-blocked box (HTB, most real targets) still register as up; on a
    range it would wrongly mark every address up.
    """
    import ipaddress
    if not targets:
        return False
    for t in targets:
        t = t.strip()
        try:
            if ipaddress.ip_network(t, strict=False).num_addresses > 1:
                return False
        except ValueError:
            pass  # a hostname is a single host
    return True


def _with_structured_output(spec: CommandSpec) -> List[str]:
    """Add machine-readable output flags so real runs parse cleanly.

    nmap -> XML on stdout; httpx -> JSON lines. These flags are already on the
    allowlist; adding them here means the brain never has to remember to.
    """
    args = list(spec.args)
    if spec.binary == "nmap" and "-oX" not in args:
        args += ["-oX", "-"]
    # real targets often block ICMP (HTB, most prod): without -Pn nmap calls the
    # host down and finds nothing. Add -Pn to port/service scans always, and to a
    # host-discovery sweep only when the targets are single hosts (never a range).
    if spec.binary == "nmap" and "-Pn" not in args:
        if "-sn" not in args or _targets_all_single(spec.targets):
            args.append("-Pn")
    if spec.binary == "httpx":
        if "-json" not in args:
            args.append("-json")
        if "-silent" not in args:
            args.append("-silent")
    if spec.binary == "nuclei":
        args += [f for f in NUCLEI_FORCED_FLAGS if f not in args]
        args += ["-etags", NUCLEI_EXCLUDED_TAGS]
        if "-rl" not in args:
            args += ["-rl", "10"]   # gentle default: 10 requests / second
    if spec.binary == "katana":
        for f in ("-silent", "-nc"):
            if f not in args:
                args.append(f)
        if "-d" not in args:
            args += ["-d", "2"]
        if "-rl" not in args:
            args += ["-rl", "10"]   # gentle default: 10 requests / second
    return args


def _with_auth(binary: str, args: List[str], profile, avoid: str) -> List[str]:
    """Attach a session (headers) to a web tool's argv — runner-side only.

    Called after the allowlist and scope guard approved the command, so the
    model never handles credentials and -H stays off every grammar."""
    if profile is None or binary not in ("httpx", "katana", "nuclei"):
        return args
    args = list(args) + profile.header_args()
    if binary == "katana" and avoid:
        args += ["-cos", avoid]          # don't crawl logout/delete links
    if binary == "nuclei" and "-or" not in args:
        args.append("-or")               # no raw request/response (has the cookie)
    return args


def _proxy_env(binary: str, proxy_addr: Optional[str]) -> Optional[Dict[str, str]]:
    """The process environment for a command, or None to inherit unchanged.

    When a scope proxy is active and the tool speaks HTTP, point it at the
    proxy via the standard proxy variables (both cases, since tools differ) and
    clear NO_PROXY so nothing bypasses it. The allowlist grammar is untouched —
    no proxy *flag* is added to any command, so this opens no new argument
    surface. Isolated here so it can be unit-tested without spawning a process.
    """
    if not proxy_addr or binary not in _HTTP_PROXY_TOOLS:
        return None
    env = os.environ.copy()
    for var in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy"):
        env[var] = proxy_addr
    env["NO_PROXY"] = env["no_proxy"] = ""
    return env


def run(spec: CommandSpec, execute: bool, timeout: int, sandbox=None,
        auth_profile=None, avoid: str = "", proxy_addr: Optional[str] = None) -> str:
    """Run (or simulate) an already scope-approved, validated command.

    With `sandbox` (a hannibal.sandbox.Sandbox), a real command runs inside a
    container whose egress is locked to the authorized scope, instead of
    directly on the host. If sandboxing was requested but cannot be done safely
    (no runtime), the command is refused rather than run unsandboxed.

    `proxy_addr`, when given, routes HTTP-speaking tools through the scope proxy
    so their on-the-wire destinations are enforced at runtime too. It never
    changes the argument vector — only the child process environment.
    """
    if not execute:
        return _simulate(spec, authed=auth_profile is not None, avoid=avoid)
    argv = [spec.binary, *_with_auth(spec.binary, _with_structured_output(spec),
                                     auth_profile, avoid)]
    if sandbox is not None and getattr(sandbox, "enabled", False):
        err = sandbox.preflight()
        if err:
            return f"[sandbox-refused] {err}"
        argv = sandbox.wrap(argv)          # [runtime, run, ..., binary, *args]
    elif shutil.which(spec.binary) is None:
        return f"[skipped] {spec.binary} not installed on this host"
    try:
        proc = subprocess.run(
            argv,
            capture_output=True, text=True, timeout=timeout, shell=False,
            env=_proxy_env(spec.binary, proxy_addr),
        )
        out = (proc.stdout or "") + (proc.stderr or "")
        return out.strip() or f"[no output] exit={proc.returncode}"
    except subprocess.TimeoutExpired:
        return f"[timeout] after {timeout}s"
    except Exception as e:  # pragma: no cover - defensive
        return f"[error] {e}"
