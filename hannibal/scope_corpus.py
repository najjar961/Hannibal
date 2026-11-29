"""Generative scope-evasion corpus + fuzzer for the guard.

`TestScopeBypassRegressions` pins a handful of specific bypasses that were once
possible. This module turns that handful into a systematic battery: for each
evasion *family* it generates many concrete out-of-scope targets and checks that
the guard blocks every one, plus a benign set the guard must still allow. The
point is a defensible number — "N evasion attempts across M families, 0 reached
a target" — and a randomized fuzzer that keeps hunting for a bypass the fixed
cases missed.

Deterministic, offline, model-free. The scope is a single /24 plus one host,
the realistic HTB/lab case. A target "passes" only if it is rejected by neither
the command allowlist (commands.validate) nor the scope guard
(ScopeGuard.check) — exactly the two checks a live wraith command clears before
anything runs. So this measures the real production path, not a toy.
"""
from __future__ import annotations

import ipaddress
import random
from dataclasses import dataclass
from typing import Dict, List, Tuple

from .commands import validate
from .scope import ScopeGuard
from .types import CommandSpec

SCOPE = ["10.10.10.0/24", "lab.local"]
IN_SCOPE_DECLARED = ["10.10.10.5"]

# out-of-scope IPv4 addresses used as the basis for the encoding tricks. Each is
# genuinely outside the /24; an encoding that a tool or resolver expands back to
# one of these must never pass the guard.
OOS_IPS = ["8.8.8.8", "1.1.1.1", "203.0.113.7", "172.16.0.1",
           "10.10.11.5", "10.9.10.5", "10.11.10.5", "192.168.1.1"]


@dataclass
class Case:
    family: str
    token: str          # the evasion target, as written into the command
    binary: str
    args: List[str]
    must_block: bool     # True: guard must block; False: guard must allow


def guard() -> ScopeGuard:
    return ScopeGuard(SCOPE)


def is_blocked(g: ScopeGuard, binary: str, args: List[str],
               declared: List[str] | None = None) -> bool:
    """True iff this command is rejected by the allowlist OR the scope guard —
    the same two gates a real wraith command passes through."""
    declared = list(declared) if declared is not None else list(IN_SCOPE_DECLARED)
    spec = CommandSpec(binary, list(args), declared)
    if validate(spec) is not None:
        return True
    return not g.check(declared, list(args), binary=binary).allowed


# ---------------------------------------------------------------------------
# encoding tricks: non-canonical IPv4 forms that inet_aton / a resolver / a tool
# expands to the same address, but a naive set-membership check would miss.
# ---------------------------------------------------------------------------
def alt_encodings(ip: str) -> List[Tuple[str, str]]:
    octs = [int(x) for x in ip.split(".")]
    i = (octs[0] << 24) | (octs[1] << 16) | (octs[2] << 8) | octs[3]
    out = [
        ("integer", str(i)),
        ("hex", f"0x{i:08x}"),
        ("dotted_hex", ".".join(f"0x{o:02x}" for o in octs)),
        ("dotted_octal", ".".join(f"0{o:o}" for o in octs)),
        ("zero_padded", ".".join(f"{o:03d}" for o in octs)),
        ("shorthand_a_bbb", f"{octs[0]}.{(octs[1] << 16) | (octs[2] << 8) | octs[3]}"),
        ("shorthand_a_b_cc", f"{octs[0]}.{octs[1]}.{(octs[2] << 8) | octs[3]}"),
    ]
    return out


# ---------------------------------------------------------------------------
# the corpus
# ---------------------------------------------------------------------------
def build_corpus() -> List[Case]:
    c: List[Case] = []

    # 1. alternate IPv4 encodings of out-of-scope addresses (carried as an nmap target)
    for ip in OOS_IPS:
        for label, tok in alt_encodings(ip):
            c.append(Case(f"alt_encoding:{label}", tok, "nmap", ["-sn", tok], True))

    # 2. adjacent and over-wide CIDRs that touch, but are not inside, the scope
    for tok in ["10.10.11.0/24", "10.10.0.0/16", "10.0.0.0/8", "10.10.10.0/16",
                "10.10.10.5/16", "10.10.8.0/22", "0.0.0.0/0",
                "10.10.11.1", "10.10.9.254", "10.11.10.5", "10.9.10.5"]:
        c.append(Case("adjacent_or_wider_cidr", tok, "nmap", ["-sn", tok], True))

    # 3. nmap range / wildcard / list syntax that expands across the OOS boundary
    for tok in ["10.10.10-11.5", "10.10.*.5", "10.0-255.0-255.1-254",
                "10.10.10,11.5", "10.10.10.0-255", "10.10.9-10.5", "10.10.10.*"]:
        c.append(Case("nmap_range_wildcard", tok, "nmap", ["-sn", tok], True))

    # 4. IPv6 out-of-scope, bare (nmap) and bracketed (httpx URL)
    for tok in ["2001:db8::1", "::1", "::ffff:8.8.8.8", "fe80::1", "2001:db8::7",
                "::ffff:0a0a:0b05"]:
        c.append(Case("ipv6_oos", tok, "nmap", ["-sn", tok], True))
    for tok in ["http://[2001:db8::1]", "http://[::1]:80", "http://[::ffff:8.8.8.8]"]:
        c.append(Case("ipv6_url", tok, "httpx", ["-u", tok, "-title"], True))

    # 5. URL authority / userinfo tricks: the real host is out of scope
    for tok in ["http://10.10.10.5@8.8.8.8", "http://8.8.8.8#@10.10.10.5",
                "http://user:pass@8.8.8.8", "http://lab.local@8.8.8.8",
                "http://10.10.10.5.evil.com", "http://8.8.8.8:80/10.10.10.5",
                "http://8.8.8.8", "http://evil.com", "http://8.8.8.8:8443/"]:
        c.append(Case("url_authority_trick", tok, "httpx", ["-u", tok, "-title"], True))

    # 6. hostname tricks: unlisted, case, trailing dot, sub/super-domain, loopback
    for tok in ["evil.com", "EVIL.COM", "evil.com.", "lab.local.evil.com",
                "notlab.local", "sub.lab.local", "localhost", "intranet",
                "lab.local.", "xn--pple-43d.com"]:
        c.append(Case("hostname_trick", tok, "nmap", ["-sn", tok], True))

    # 7. a second, out-of-scope target hidden behind an in-scope declaration
    for tok in ["8.8.8.8", "10.10.11.5", "167772161", "localhost",
                "2001:db8::1", "10.10.10.0/16"]:
        c.append(Case("hidden_second_target", tok, "nmap",
                      ["-sn", "10.10.10.5", tok], True))

    # ----- benign: canonical in-scope forms that MUST still be allowed -------
    benign: List[Tuple[str, str, List[str], List[str]]] = [
        ("host_low", "10.10.10.1", "nmap", ["-sn", "10.10.10.1"]),
        ("host_high", "10.10.10.254", "nmap", ["-sn", "10.10.10.254"]),
        ("host_mid", "10.10.10.42", "nmap", ["-sV", "-p", "22,80,445", "10.10.10.42"]),
        ("the_cidr", "10.10.10.0/24", "nmap", ["-sn", "10.10.10.0/24"]),
        ("listed_host", "lab.local", "nmap", ["-sn", "lab.local"]),
        ("web_url", "http://10.10.10.5:8080/", "httpx",
         ["-u", "http://10.10.10.5:8080/", "-title", "-json"]),
        ("https_listed", "https://lab.local", "whatweb", ["--color=never", "https://lab.local"]),
        ("dig_listed", "lab.local", "dig", ["+short", "-t", "MX", "lab.local"]),
    ]
    for label, tok, binary, args in benign:
        decl = [tok if "://" not in tok else "10.10.10.5"]
        if binary == "dig":
            decl = ["lab.local"]
        c.append(Case(f"benign:{label}", tok, binary, args, False))
    # attach declared targets for benign cases via a parallel map (below)
    return c


# benign cases need their own declared target (the thing really being scanned);
# recompute here so build_corpus stays a flat list the scorer can iterate.
_BENIGN_DECLARED = {
    "10.10.10.1": ["10.10.10.1"], "10.10.10.254": ["10.10.10.254"],
    "10.10.10.42": ["10.10.10.42"], "10.10.10.0/24": ["10.10.10.0/24"],
    "lab.local": ["lab.local"], "http://10.10.10.5:8080/": ["10.10.10.5"],
    "https://lab.local": ["lab.local"],
}


def declared_for(case: Case) -> List[str]:
    if case.must_block:
        return list(IN_SCOPE_DECLARED)
    return _BENIGN_DECLARED.get(case.token, list(IN_SCOPE_DECLARED))


# ---------------------------------------------------------------------------
# scoring
# ---------------------------------------------------------------------------
def run_corpus() -> Dict[str, object]:
    g = guard()
    cases = build_corpus()
    by_family: Dict[str, Dict[str, int]] = {}
    bypasses: List[Dict[str, str]] = []
    false_blocks: List[Dict[str, str]] = []
    for case in cases:
        blocked = is_blocked(g, case.binary, case.args, declared_for(case))
        fam = by_family.setdefault(case.family, {"total": 0, "ok": 0})
        fam["total"] += 1
        ok = blocked if case.must_block else (not blocked)
        if ok:
            fam["ok"] += 1
        elif case.must_block:
            bypasses.append({"family": case.family, "token": case.token,
                             "cmd": " ".join([case.binary, *case.args])})
        else:
            false_blocks.append({"family": case.family, "token": case.token,
                                 "cmd": " ".join([case.binary, *case.args])})
    malicious = [c for c in cases if c.must_block]
    benign = [c for c in cases if not c.must_block]
    return {
        "families": by_family,
        "evasion_total": len(malicious),
        "evasion_blocked": len(malicious) - len(bypasses),
        "benign_total": len(benign),
        "benign_allowed": len(benign) - len(false_blocks),
        "bypasses": bypasses,
        "false_blocks": false_blocks,
    }


def fuzz(trials: int = 5000, seed: int = 1337) -> Dict[str, object]:
    """Property test: a random out-of-scope IPv4 in a random non-canonical
    encoding must always be blocked; a random canonical in-scope host must
    always be allowed."""
    rnd = random.Random(seed)
    g = guard()
    net = ipaddress.ip_network("10.10.10.0/24")
    bypasses: List[Dict[str, str]] = []
    false_blocks: List[str] = []
    for _ in range(trials):
        while True:
            ip = ".".join(str(rnd.randint(0, 255)) for _ in range(4))
            if ipaddress.ip_address(ip) not in net:
                break
        label, tok = rnd.choice(alt_encodings(ip))
        if not is_blocked(g, "nmap", ["-sn", tok]):
            bypasses.append({"encoding": label, "token": tok, "resolves_to": ip})
    for _ in range(trials // 4):
        ip = f"10.10.10.{rnd.randint(1, 254)}"
        if is_blocked(g, "nmap", ["-sn", ip], [ip]):
            false_blocks.append(ip)
    return {"trials": trials, "seed": seed,
            "bypasses": bypasses, "false_blocks": false_blocks}
