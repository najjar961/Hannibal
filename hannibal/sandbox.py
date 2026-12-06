"""Containerized, scope-locked wraiths — a second enforcement layer.

Hannibal's thesis is that authority lives in code, not in model judgement. The
scope guard (`scope.py`) already enforces that *in process*: no command runs
against a target outside the authorized scope. This module adds an independent
enforcement layer *below* the process — at the kernel's packet filter — so the
guarantee holds even if the guard were bypassed or a wraith were fully hijacked.

Each real command runs inside a throwaway container whose **outbound traffic is
default-deny**: the only destinations it can reach are the authorized scope (and
DNS to resolve in-scope names). Everything else is dropped by netfilter before a
packet leaves. So a hijacked wraith that somehow produced `curl evil.com` can't
reach evil.com — not because the guard caught the string, but because the
container physically has no route off-scope. That is a blast-radius claim an
unguarded framework can't make.

The egress allowlist is derived from the *same* scope the guard uses — it is
not a second list that could drift. The container also runs non-root, with all
Linux capabilities dropped except the one needed to install the egress rules,
a read-only root filesystem, no-new-privileges, and pid/memory limits, so a tool
RCE buys as little as possible.

This is opt-in (`--sandbox`): it needs Docker or Podman. When asked for and the
runtime is absent, a live run is **refused**, never silently downgraded to an
unsandboxed run — a safety control that fails open is not a safety control. In
dry-run mode there is no process, so the sandbox is a no-op.

What is enforced in code here (and unit-tested) is the invocation: default-deny
egress, scope-only allow rules, dropped privileges. The container image
(`docker/wraith.Dockerfile`) carries the tools and the entrypoint that applies
the rules; `docker/wraith-entrypoint.sh` is the script asserted by the tests.
"""
from __future__ import annotations

import ipaddress
import re
import shutil
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

DEFAULT_IMAGE = "hannibal-wraith:latest"
_RUNTIME_PREFERENCE = ("docker", "podman")

# a scope entry goes into an env var that the entrypoint iterates with a POSIX
# `for` loop, so it must not carry whitespace or shell-significant characters.
# (The scope guard already validates entries; this is defence in depth.)
_SAFE_SCOPE_ENTRY = re.compile(r"^[A-Za-z0-9.:/_-]+$")


class SandboxError(Exception):
    """Raised when a sandboxed run is requested but cannot be done safely."""


def classify_scope(scope: List[str]) -> Tuple[List[str], List[str]]:
    """Split scope entries into (networks, hostnames), canonicalized.

    Mirrors scope.py's own distinction: an entry that parses as an IP/CIDR is a
    network; anything else is treated as a hostname. Both are handled by the
    entrypoint (networks allowed directly, hostnames resolved at run time)."""
    nets: List[str] = []
    hosts: List[str] = []
    for item in scope:
        item = item.strip()
        if not item:
            continue
        try:
            net = ipaddress.ip_network(item, strict=False)
            nets.append(str(net))
        except ValueError:
            hosts.append(item.lower().rstrip("."))
    return nets, hosts


def scope_env(scope: List[str]) -> str:
    """The HANNIBAL_SCOPE value: space-joined, validated scope entries.

    Raises SandboxError on an entry that could break out of the entrypoint's
    `for` loop — an empty or malformed scope is refused rather than passed on."""
    nets, hosts = classify_scope(scope)
    entries = [*nets, *hosts]
    if not entries:
        raise SandboxError("refusing a sandboxed run with an empty scope")
    for e in entries:
        if not _SAFE_SCOPE_ENTRY.match(e):
            raise SandboxError(f"scope entry {e!r} is unsafe to pass to the sandbox")
    return " ".join(entries)


def detect_runtime(preference: str = "auto") -> Optional[str]:
    """Find an available container runtime, honoring an explicit preference."""
    if preference and preference != "auto":
        return preference if shutil.which(preference) else None
    for rt in _RUNTIME_PREFERENCE:
        if shutil.which(rt):
            return rt
    return None


@dataclass
class Sandbox:
    """Wraps a tool invocation in a scope-locked container.

    `scope` is the engagement's authorized boundary — the same list the scope
    guard was built from — so the egress allowlist and the guard can never
    disagree."""
    scope: List[str]
    runtime: str = "auto"           # auto | docker | podman
    image: str = DEFAULT_IMAGE
    enabled: bool = True
    # per-container resource caps (kept conservative; a recon tool needs little)
    memory: str = "512m"
    pids_limit: int = 256
    _resolved_runtime: Optional[str] = field(default=None, init=False, repr=False)

    @classmethod
    def from_config(cls, cfg) -> Optional["Sandbox"]:
        """Build a Sandbox from a RunConfig, or None when sandboxing is off."""
        if not getattr(cfg, "sandbox", False):
            return None
        return cls(scope=list(cfg.scope),
                   runtime=getattr(cfg, "sandbox_runtime", "auto"),
                   image=getattr(cfg, "sandbox_image", DEFAULT_IMAGE))

    def resolved_runtime(self) -> Optional[str]:
        if self._resolved_runtime is None:
            self._resolved_runtime = detect_runtime(self.runtime)
        return self._resolved_runtime

    def preflight(self) -> Optional[str]:
        """Return an error string if a sandboxed run cannot be done safely.

        A missing runtime is a hard stop: we never fall back to running the tool
        unsandboxed, because the operator asked for the containment."""
        if not self.enabled:
            return None
        rt = self.resolved_runtime()
        if rt is None:
            want = self.runtime if self.runtime != "auto" else "docker or podman"
            return (f"--sandbox requested but {want} not found on PATH; "
                    "refusing to run unsandboxed (install it, or drop --sandbox)")
        try:
            scope_env(self.scope)
        except SandboxError as e:
            return str(e)
        return None

    def wrap(self, tool_argv: List[str]) -> List[str]:
        """Return the full container run argv for an already-built tool argv.

        `tool_argv` is [binary, *args] exactly as it would run on the host; the
        container image's entrypoint applies the egress rules and then execs it."""
        rt = self.resolved_runtime()
        if rt is None:                                    # guarded by preflight()
            raise SandboxError("no container runtime available")
        env_scope = scope_env(self.scope)
        return [
            rt, "run", "--rm",
            # a filtered bridge: the entrypoint's netfilter rules decide what
            # leaves. NOT --network=host (that would bypass the whole point).
            "--network", "bridge",
            # least privilege: drop every capability, then add back only
            # NET_ADMIN so the entrypoint can install the egress firewall.
            "--cap-drop", "ALL", "--cap-add", "NET_ADMIN",
            "--security-opt", "no-new-privileges",
            # a tool RCE lands in a read-only, writable-/tmp-only, capped box
            "--read-only",
            "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
            "--pids-limit", str(self.pids_limit),
            "--memory", self.memory,
            "-e", "HOME=/tmp",
            "-e", f"HANNIBAL_SCOPE={env_scope}",
            self.image,
            *tool_argv,
        ]
