"""Authenticated testing — wraiths that test behind the login.

Most of a real application's attack surface sits behind authentication; an
anonymous crawl sees the login page and little else. With ``--auth auth.json``
the web wraiths (httpx, katana, nuclei) and the access-control test carry a
session you supply, and with two accounts Hannibal runs the cross-user check a
scanner can't: *can user B read user A's objects?* (BOLA / OWASP API1).

The design keeps credentials out of every place they could leak or be abused:

  * **The model never sees them.** The brain plans exactly as before; ``-H`` is
    still not on any tool's argument grammar, so a model can't add headers. The
    session is attached by the runner at execution time, *after* the allowlist
    and scope guard have approved the command — and only for hosts the profile
    names, which must themselves be inside the run's scope.
  * **Never written down.** Audit log, task results, findings, run.json, reports
    and notifications record the profile *name* and header *names* only. Tool
    output is scrubbed of every secret value before it is stored or parsed, and
    nuclei runs with ``-or`` so raw request/response pairs aren't emitted.
  * **Header injection refused.** Header names must be RFC 7230 tokens and
    values may not contain CR/LF, so a profile can't smuggle a second header or
    a request line.
  * **Don't log yourself out.** Crawls skip logout / sign-out / delete-account
    style links (plus any ``avoid`` patterns you add), so the session survives
    the crawl and the crawler doesn't click destructive GET links.
  * **Session checked.** An optional ``check`` URL must answer as expected at
    the start (otherwise the run refuses — testing with a dead session silently
    produces an "anonymous" result labelled authenticated) and again at the end
    (an expired session is reported, so partial coverage isn't mistaken for
    clean).

Use dedicated test accounts on systems you're authorized to test — never a real
user's session.

File format (keep it out of git; see auth.example.json)::

    {
      "profiles": [
        {"name": "alice",
         "hosts": ["10.10.11.20"],
         "headers": {"Cookie": "session=..."},
         "check": {"url": "http://10.10.11.20/dashboard",
                   "expect_status": 200, "expect_text": "Logout"},
         "avoid": ["/billing/cancel"]},
        {"name": "bob", "hosts": ["10.10.11.20"],
         "headers": {"Authorization": "Bearer ..."}}
      ]
    }

The first profile is the primary session the wraiths use; a second one enables
the cross-user (BOLA) test.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional
from urllib.parse import urlsplit

AUTHED_TOOLS = ("httpx", "katana", "nuclei")
MAX_PROFILES = 2

# RFC 7230 token
_HEADER_NAME = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
_NAME = re.compile(r"^[A-Za-z0-9_.-]{1,32}$")
# headers that would change *where* or *how* a request goes rather than who
# makes it — not credentials, so not accepted in a profile
_FORBIDDEN_HEADERS = {"host", "content-length", "transfer-encoding", "connection",
                      "proxy-authorization", "upgrade", "te", "trailer", "expect"}
# links a crawler must never follow with a real session
DEFAULT_AVOID = [r"log-?out", r"sign-?out", r"/logoff", r"delete", r"remove",
                 r"deactivate", r"unsubscribe", r"reset", r"revoke", r"cancel"]
_MIN_SECRET = 6      # shorter values aren't scrubbed (would mangle normal text)


class AuthError(ValueError):
    """The auth file is missing, malformed, unsafe or out of scope."""


@dataclass
class SessionCheck:
    url: str
    expect_status: int = 200
    expect_text: str = ""


@dataclass
class AuthProfile:
    name: str
    hosts: List[str]
    headers: Dict[str, str] = field(repr=False)          # never in a repr/log
    check: Optional[SessionCheck] = None
    avoid: List[str] = field(default_factory=list)

    def header_args(self) -> List[str]:
        out: List[str] = []
        for k, v in self.headers.items():
            out += ["-H", f"{k}: {v}"]
        return out

    def covers(self, host: str) -> bool:
        h = (host or "").lower().rstrip(".")
        for entry in self.hosts:
            e = entry.lower().rstrip(".")
            if h == e:
                return True
            try:
                import ipaddress
                if "/" in e and ipaddress.ip_address(h) in ipaddress.ip_network(e, strict=False):
                    return True
            except ValueError:
                pass
        return False

    def describe(self) -> dict:
        """What may be logged: names, never values."""
        return {"name": self.name, "hosts": list(self.hosts),
                "headers": sorted(self.headers), "check": bool(self.check)}


def _host_of(target: str) -> str:
    return (urlsplit(target).hostname or "") if "://" in target else target


class AuthContext:
    """Loaded profiles + the one scrubber every output passes through."""

    def __init__(self, profiles: List[AuthProfile]):
        self.profiles = profiles
        self._secrets = sorted({v for p in profiles for v in self._secret_parts(p)},
                               key=len, reverse=True)

    @staticmethod
    def _secret_parts(p: AuthProfile) -> List[str]:
        parts = []
        for v in p.headers.values():
            parts.append(v)
            # also scrub the token inside "Bearer xyz" and each cookie value,
            # since tools often echo them separately from the full header
            for piece in re.split(r"[;\s,]+", v):
                piece = piece.split("=", 1)[1] if "=" in piece else piece
                if piece.lower() not in ("bearer", "basic", "token"):
                    parts.append(piece)
        return [s for s in parts if len(s) >= _MIN_SECRET]

    @property
    def primary(self) -> Optional[AuthProfile]:
        return self.profiles[0] if self.profiles else None

    @property
    def secondary(self) -> Optional[AuthProfile]:
        return self.profiles[1] if len(self.profiles) > 1 else None

    def profile_for(self, targets: List[str]) -> Optional[AuthProfile]:
        """The primary profile, if it covers every host the command touches.

        All-or-nothing: a command whose targets aren't all covered runs
        unauthenticated, so a session is never sent to a host it wasn't
        configured for."""
        p = self.primary
        if p is None or not targets:
            return None
        return p if all(p.covers(_host_of(t)) for t in targets) else None

    def avoid_regex(self, p: AuthProfile) -> str:
        return "|".join(f"(?i:{a})" for a in [*DEFAULT_AVOID, *p.avoid])

    def scrub(self, text: str) -> str:
        if not text or not self._secrets:
            return text
        for s in self._secrets:
            if s in text:
                text = text.replace(s, "[redacted]")
        return text

    def describe(self) -> List[dict]:
        return [p.describe() for p in self.profiles]


def load(path: str, guard) -> AuthContext:
    """Load and validate an auth file against the run's scope guard."""
    try:
        with open(path, encoding="utf-8") as fh:
            raw = json.load(fh)
    except OSError as e:
        raise AuthError(f"can't read auth file {path!r}: {e.strerror}") from None
    except ValueError as e:
        raise AuthError(f"auth file {path!r} is not valid JSON ({e.msg})") from None

    items = raw.get("profiles") if isinstance(raw, dict) else None
    if not isinstance(items, list) or not items:
        raise AuthError('auth file needs a non-empty "profiles" list')
    if len(items) > MAX_PROFILES:
        raise AuthError(f"at most {MAX_PROFILES} profiles (primary + one for the "
                        "cross-user test)")
    profiles: List[AuthProfile] = []
    for i, it in enumerate(items, 1):
        where = f"profile #{i}"
        if not isinstance(it, dict):
            raise AuthError(f"{where} must be an object")
        name = str(it.get("name", ""))
        if not _NAME.match(name):
            raise AuthError(f"{where}: name must be 1-32 chars [A-Za-z0-9_.-]")
        where = f"profile {name!r}"
        hosts = it.get("hosts")
        if not isinstance(hosts, list) or not hosts or \
                not all(isinstance(h, str) and h.strip() for h in hosts):
            raise AuthError(f"{where}: hosts must be a non-empty list")
        for h in hosts:
            why = guard.why_out_of_scope(h)
            if why is not None:
                raise AuthError(f"{where}: host {h!r} is outside the run's scope "
                                f"({why}) — a session is only ever sent in scope")
        headers = it.get("headers")
        if not isinstance(headers, dict) or not headers:
            raise AuthError(f"{where}: headers must be a non-empty object")
        clean: Dict[str, str] = {}
        for k, v in headers.items():
            if not isinstance(k, str) or not _HEADER_NAME.match(k):
                raise AuthError(f"{where}: invalid header name {k!r}")
            if k.lower() in _FORBIDDEN_HEADERS:
                raise AuthError(f"{where}: header {k!r} isn't a credential and "
                                "isn't allowed")
            if not isinstance(v, str) or not v or any(c in v for c in "\r\n\0"):
                raise AuthError(f"{where}: header {k!r} must be a single-line "
                                "non-empty string")
            clean[k] = v
        check = None
        if it.get("check") is not None:
            c = it["check"]
            if not isinstance(c, dict) or not isinstance(c.get("url"), str):
                raise AuthError(f"{where}: check needs a url")
            if guard.why_out_of_scope(c["url"]) is not None:
                raise AuthError(f"{where}: check url is outside the run's scope")
            try:
                check = SessionCheck(c["url"], int(c.get("expect_status", 200)),
                                     str(c.get("expect_text", "")))
            except (TypeError, ValueError):
                raise AuthError(f"{where}: expect_status must be a number") from None
        avoid = it.get("avoid", [])
        if not isinstance(avoid, list) or not all(isinstance(a, str) for a in avoid):
            raise AuthError(f"{where}: avoid must be a list of patterns")
        for a in avoid:
            try:
                re.compile(a)
            except re.error:
                raise AuthError(f"{where}: avoid pattern {a!r} isn't a valid regex") from None
        profiles.append(AuthProfile(name, [h.strip() for h in hosts], clean,
                                    check, list(avoid)))
    if len({p.name for p in profiles}) != len(profiles):
        raise AuthError("profile names must be unique")
    if len(profiles) == 2 and profiles[0].headers == profiles[1].headers:
        raise AuthError("the two profiles use identical credentials — the "
                        "cross-user test needs two different accounts")
    return AuthContext(profiles)


# ── session check ────────────────────────────────────────────────────────────

def check_session(p: AuthProfile, guard, timeout: float = 8.0) -> Optional[str]:
    """None if the session looks alive, else why not. One scoped GET."""
    if p.check is None:
        return None
    import urllib.error
    import urllib.request
    if guard.why_out_of_scope(p.check.url) is not None:
        return "check url out of scope"
    req = urllib.request.Request(p.check.url,
                                 headers={"User-Agent": "Hannibal", **p.headers})

    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        # a redirect is the classic "session expired → /login" signal; surface
        # it as the status instead of silently following to the login page
        def redirect_request(self, *a, **k):
            return None

    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(req, timeout=timeout) as r:      # noqa: S310
            status = getattr(r, "status", 200)
            body = r.read(65536).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        status, body = e.code, ""
    except Exception as e:
        return f"check request failed ({type(e).__name__})"
    if status != p.check.expect_status:
        return f"check returned HTTP {status}, expected {p.check.expect_status}"
    if p.check.expect_text and p.check.expect_text not in body:
        return "check page didn't contain the expected text (logged out?)"
    return None
