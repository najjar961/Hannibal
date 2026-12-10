"""Remote model endpoint: env-var defaults and a reachability check.

Hannibal's orchestrator and its model don't have to live on the same machine.
The intended split for a laptop operator is:

    laptop (MacBook)  — orchestrator, wraith containers, dashboard, VPN to the lab
    home PC (GPU)     — LM Studio serving the model, OpenAI-compatible on :1234

At home the laptop reaches the PC over the LAN; on the road it reaches it over
Tailscale (a WireGuard mesh, no open router ports). Either way the orchestrator
only needs a base URL, so this module does two small things:

  * **Defaults from the environment.** ``HANNIBAL_BACKEND``, ``HANNIBAL_MODEL``,
    ``HANNIBAL_BASE_URL`` and ``HANNIBAL_API_KEY`` become the CLI defaults, so
    the endpoint is set once (e.g. in ``~/.zshrc``) instead of on every command.
    Explicit flags still win.

  * **A pre-flight check** (``hannibal doctor``). Before a campaign, confirm the
    model server answers, that the model you asked for is loaded, how long a
    round-trip takes — and warn if the endpoint is a plain-HTTP address on the
    public internet. Prompts carry scope and findings; they should only travel
    over loopback, a private LAN, or a Tailscale/WireGuard tunnel.

Standard library only, like the rest of the project.
"""
from __future__ import annotations

import ipaddress
import json
import os
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import List, Optional

DEFAULT_BACKEND = "mock"
DEFAULT_MODEL = "qwen3:8b"
DEFAULT_BASE_URL = "http://localhost:11434/v1"

# Tailscale hands out addresses from the CGNAT block and MagicDNS names under
# *.ts.net; both mean the traffic rides an encrypted WireGuard tunnel.
_TAILSCALE_NET = ipaddress.ip_network("100.64.0.0/10")
_TAILSCALE_V6 = ipaddress.ip_network("fd7a:115c:a1e0::/48")


def env_default(name: str, fallback: str) -> str:
    """``HANNIBAL_<NAME>`` from the environment, or the built-in default."""
    val = os.environ.get(f"HANNIBAL_{name.upper()}", "")
    return val.strip() or fallback


def default_backend() -> str:
    b = env_default("backend", DEFAULT_BACKEND)
    return b if b in ("mock", "ollama", "openai") else DEFAULT_BACKEND


def default_model() -> str:
    return env_default("model", DEFAULT_MODEL)


def default_base_url() -> str:
    return env_default("base_url", DEFAULT_BASE_URL)


def default_api_key() -> str:
    return os.environ.get("HANNIBAL_API_KEY", "")


# ── classifying where the endpoint lives ─────────────────────────────────────

def classify_host(host: str) -> str:
    """Return one of: loopback | tailscale | private | public | unknown.

    Hostnames are resolved; a name that resolves to several addresses is judged
    by its *least* private one, so a mixed answer can't hide a public route."""
    h = (host or "").strip().strip("[]").lower()
    if not h:
        return "unknown"
    if h == "localhost":
        return "loopback"
    if h.endswith(".ts.net"):
        return "tailscale"
    addrs: List[str]
    try:
        addrs = [str(ipaddress.ip_address(h))]
    except ValueError:
        try:
            addrs = sorted({ai[4][0] for ai in socket.getaddrinfo(h, None)})
        except (socket.gaierror, UnicodeError, OSError):
            return "unknown"
    rank = {"loopback": 0, "tailscale": 1, "private": 2, "public": 3}
    worst = "loopback"
    for a in addrs:
        try:
            ip = ipaddress.ip_address(a.split("%")[0])
        except ValueError:
            return "unknown"
        if ip.is_loopback:
            kind = "loopback"
        elif ip in _TAILSCALE_NET or ip in _TAILSCALE_V6:
            kind = "tailscale"
        elif ip.is_private or ip.is_link_local:
            kind = "private"
        else:
            kind = "public"
        if rank[kind] > rank[worst]:
            worst = kind
    return worst


@dataclass
class EndpointReport:
    base_url: str
    model: str
    location: str = "unknown"          # loopback | tailscale | private | public | unknown
    reachable: bool = False
    latency_ms: Optional[float] = None
    models: List[str] = field(default_factory=list)
    model_listed: Optional[bool] = None
    error: str = ""
    warnings: List[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.reachable and self.model_listed is not False and not self.error


def _transport_warnings(url: str, location: str) -> List[str]:
    scheme = urllib.parse.urlsplit(url).scheme.lower()
    out: List[str] = []
    if location == "public" and scheme != "https":
        out.append("endpoint is a PUBLIC address over plain HTTP — prompts carry "
                   "scope and findings in cleartext. Use Tailscale (100.x / "
                   "*.ts.net) or HTTPS; never port-forward LM Studio on the router.")
    elif location == "public":
        out.append("endpoint is on the public internet — fine for a hosted API, "
                   "but for your own PC prefer Tailscale over an exposed port.")
    elif location == "unknown":
        out.append("could not resolve the endpoint host — check the address, "
                   "or that Tailscale is connected (`tailscale status`).")
    return out


def check_endpoint(base_url: str, model: str, api_key: str = "",
                   timeout: float = 8.0) -> EndpointReport:
    """GET ``{base_url}/models`` and report reachability, latency and model.

    Read-only: it never sends a prompt, so it is safe to run any time."""
    url = base_url.rstrip("/")
    host = urllib.parse.urlsplit(url).hostname or ""
    rep = EndpointReport(base_url=url, model=model, location=classify_host(host))
    rep.warnings.extend(_transport_warnings(url, rep.location))

    headers = {"Accept": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    req = urllib.request.Request(f"{url}/models", headers=headers)
    t0 = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", "replace")
        rep.latency_ms = round((time.monotonic() - t0) * 1000, 1)
        rep.reachable = True
    except urllib.error.HTTPError as e:
        rep.latency_ms = round((time.monotonic() - t0) * 1000, 1)
        rep.reachable = True
        if e.code in (401, 403):
            rep.error = (f"HTTP {e.code}: the server wants an API key — set "
                         "HANNIBAL_API_KEY (or --api-key) to the token from LM Studio")
        else:
            rep.error = f"HTTP {e.code} from {url}/models"
        return rep
    except (urllib.error.URLError, socket.timeout, OSError) as e:
        reason = getattr(e, "reason", e)
        rep.error = (f"no answer from {url} ({reason}). Is the PC on and awake, "
                     "LM Studio's server running with 'Serve on Local Network', "
                     "and (when away) Tailscale connected on both machines?")
        return rep

    try:
        data = json.loads(body)
        rep.models = [m.get("id", "") for m in data.get("data", []) if isinstance(m, dict)]
    except (ValueError, AttributeError):
        rep.warnings.append("server answered but /models was not OpenAI-style JSON")
        return rep

    if model and rep.models:
        want = model.lower()
        rep.model_listed = any(want == m.lower() or want in m.lower() for m in rep.models)
        if not rep.model_listed:
            rep.warnings.append(f"model {model!r} not in the server's list — "
                                "load it in LM Studio or fix HANNIBAL_MODEL")
    if rep.latency_ms is not None and rep.latency_ms > 1500:
        rep.warnings.append(f"slow link ({rep.latency_ms:.0f} ms just to list "
                            "models) — expect long planning rounds; consider "
                            "raising --max-seconds")
    return rep


def render(rep: EndpointReport) -> str:
    mark = "✓" if rep.ok else "✗"
    lines = [f"{mark} model endpoint  {rep.base_url}  [{rep.location}]"]
    if rep.reachable and rep.latency_ms is not None:
        lines.append(f"    reachable in {rep.latency_ms:.0f} ms")
    if rep.models:
        shown = ", ".join(rep.models[:6]) + (" …" if len(rep.models) > 6 else "")
        lines.append(f"    models: {shown}")
    if rep.model_listed:
        lines.append(f"    ✓ {rep.model} is loaded")
    if rep.error:
        lines.append(f"    ✗ {rep.error}")
    for w in rep.warnings:
        lines.append(f"    ⚠ {w}")
    return "\n".join(lines)
