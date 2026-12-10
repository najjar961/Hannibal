"""Phone notifications (Telegram) — know what a run found without watching it.

When Hannibal runs on a PC you reach over remote desktop, you don't want to keep
a session open just to see whether a run finished or found something serious.
With ``--notify`` the orchestrator pushes short messages to a Telegram chat:

  * ▶  run started (objective, scope, mode)
  * ‼  a vulnerability at or above ``--notify-min`` severity (default: high)
  * ⏸  an attack-tier command is waiting for approval on the console
  * ■  run finished: why it stopped, counts, confirmed vulns, held commands
  * ✗  run crashed or was interrupted

Design choices, in keeping with the rest of the project:

  * **One-way.** Hannibal only *sends*. It never reads messages from the chat,
    so the bot is not a control surface: nobody who gets hold of the chat or
    the token can start, approve or steer a run. Approvals stay on the console.
  * **Minimal content.** A message carries severity, finding title and target
    — never tool output or evidence, which can contain leaked credentials.
    Findings from injection-flagged output are announced without their text.
    ``HANNIBAL_NOTIFY_REDACT=1`` also drops targets and scope (counts only), for
    engagements where hostnames must not leave the machine. Bot messages are
    not end-to-end encrypted; Telegram's servers see what is sent.
  * **Plain text.** No parse_mode, so attacker-controlled strings in a finding
    can't inject Markdown/HTML formatting or links into the message.
  * **Never breaks a run.** Sending happens on a background thread; network
    errors are counted, not raised, and error text never includes the bot
    token (which is part of the API URL).
  * **Secrets from the environment only**: ``HANNIBAL_TELEGRAM_TOKEN`` and
    ``HANNIBAL_TELEGRAM_CHAT``. Never on the command line, never in the audit log.
  * **Bounded.** Messages are paced (~1/s, under Telegram's per-chat limit) and
    capped per run; past the cap a single "N more — see the report" is sent.

Standard library only.
"""
from __future__ import annotations

import json
import os
import queue
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Callable, Dict, Iterable, List, Optional, Tuple

TOKEN_ENV = "HANNIBAL_TELEGRAM_TOKEN"
CHAT_ENV = "HANNIBAL_TELEGRAM_CHAT"
REDACT_ENV = "HANNIBAL_NOTIFY_REDACT"

SEVERITY_RANK = {"info": 0, "unknown": 0, "low": 1, "medium": 2,
                 "high": 3, "critical": 4}
NOTIFY_KINDS = ("vuln", "idor")          # finding kinds that can trigger a ping
_MAX_LEN = 3500                          # Telegram's hard limit is 4096
_API = "https://api.telegram.org/bot{token}/{method}"


class NotifyError(Exception):
    """Configuration problem (missing token/chat) — raised before a run starts."""


# ── transport ────────────────────────────────────────────────────────────────

def _api_call(token: str, method: str, params: Dict[str, str],
              timeout: float = 10.0) -> dict:
    """POST to the Bot API. Errors are re-raised with the token scrubbed."""
    url = _API.format(token=token, method=method)
    data = urllib.parse.urlencode(params).encode("utf-8")
    req = urllib.request.Request(url, data=data)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        try:
            desc = json.loads(e.read().decode("utf-8", "replace")).get("description", "")
        except Exception:
            desc = ""
        raise RuntimeError(f"Telegram HTTP {e.code}{': ' + desc if desc else ''}") from None
    except (urllib.error.URLError, OSError, ValueError) as e:
        reason = str(getattr(e, "reason", e)).replace(token, "<token>")
        raise RuntimeError(f"Telegram unreachable: {reason}") from None


def telegram_sender(token: str, chat_id: str) -> Callable[[str], None]:
    def send(text: str) -> None:
        res = _api_call(token, "sendMessage", {
            "chat_id": chat_id, "text": text,
            "disable_web_page_preview": "true"})
        if not res.get("ok"):
            raise RuntimeError(f"Telegram refused the message: "
                               f"{res.get('description', '?')}")
    return send


def discover_chats(token: str) -> List[Tuple[str, str]]:
    """(chat_id, label) for chats that recently messaged the bot — setup helper."""
    res = _api_call(token, "getUpdates", {"limit": "50"})
    seen: Dict[str, str] = {}
    for upd in res.get("result", []):
        msg = upd.get("message") or upd.get("channel_post") or {}
        chat = msg.get("chat") or {}
        if "id" in chat:
            label = (chat.get("username") or chat.get("title")
                     or chat.get("first_name") or chat.get("type", ""))
            seen[str(chat["id"])] = str(label)
    return list(seen.items())


# ── message text ─────────────────────────────────────────────────────────────

def _clip(s: str, n: int = 160) -> str:
    s = " ".join(str(s).split())            # one line, no control characters
    s = "".join(ch for ch in s if ch.isprintable())
    return s if len(s) <= n else s[: n - 1] + "…"


def severity_of(f) -> str:
    sev = str((getattr(f, "data", None) or {}).get("severity", "info")).lower()
    return sev if sev in SEVERITY_RANK else "info"


# ── notifier ─────────────────────────────────────────────────────────────────

class Notifier:
    """Queues messages and sends them from a background thread.

    ``send`` is any callable taking the message text (Telegram in practice,
    a list.append in tests). All public methods are safe to call from the
    wraith threads and never raise on a delivery problem."""

    enabled = True

    def __init__(self, send: Callable[[str], None], min_severity: str = "high",
                 redact: bool = False, max_messages: int = 30,
                 interval: float = 1.1, label: str = ""):
        self._send = send
        self.min_rank = SEVERITY_RANK.get(min_severity, 3)
        self.redact = redact
        self.max_messages = max_messages
        self.interval = interval
        self.label = label
        self.sent = 0
        self.failed = 0
        self.dropped = 0
        self._q: "queue.Queue[Optional[str]]" = queue.Queue()
        self._lock = threading.Lock()
        self._announced: set = set()
        self._closed = False
        self._t = threading.Thread(target=self._worker, name="hannibal-notify",
                                   daemon=True)
        self._t.start()

    # -- plumbing --------------------------------------------------------------
    def _worker(self) -> None:
        while True:
            text = self._q.get()
            if text is None:
                return
            try:
                self._send(text)
                self.sent += 1
            except Exception:
                self.failed += 1
            if self.interval:
                time.sleep(self.interval)

    def _emit(self, text: str, force: bool = False) -> None:
        with self._lock:
            if self._closed:
                return
            queued = self.sent + self.failed + self._q.qsize()
            if not force and queued >= self.max_messages:
                self.dropped += 1
                return
            prefix = f"[{self.label}] " if self.label else ""
            self._q.put((prefix + text)[:_MAX_LEN])

    def close(self, timeout: float = 15.0) -> None:
        """Flush what's queued (bounded wait), then stop the thread."""
        with self._lock:
            if self._closed:
                return
            if self.dropped:
                self._q.put(f"… {self.dropped} more notification(s) suppressed "
                            "— see the report")
            self._closed = True
            self._q.put(None)
        self._t.join(timeout)

    def _tgt(self, target: str) -> str:
        return "a target" if self.redact else _clip(target, 120)

    # -- events ----------------------------------------------------------------
    def run_started(self, objective: str, scope: List[str], execute: bool,
                    sandbox: bool, workdir: str) -> None:
        mode = "EXECUTE" if execute else "dry-run"
        if sandbox:
            mode += " · sandboxed"
        where = (f"{len(scope)} scope entr{'y' if len(scope) == 1 else 'ies'}"
                 if self.redact else _clip(", ".join(scope), 200))
        obj = "" if self.redact else f"\n{_clip(objective, 200)}"
        self._emit(f"▶ Hannibal run started ({mode})\nscope: {where}{obj}"
                   f"\nworkdir: {workdir}", force=True)

    def finding(self, f) -> None:
        """Ping for a vuln/IDOR at or above the threshold — once per finding."""
        if getattr(f, "kind", "") not in NOTIFY_KINDS:
            return
        sev = severity_of(f)
        if SEVERITY_RANK[sev] < self.min_rank:
            return
        key = (f.kind, f.target)
        with self._lock:
            if key in self._announced:
                return
            self._announced.add(key)
        host = f.parent_target or f.target
        if f.suspicious:
            # the title itself came from output that tripped the injection
            # scanner — don't relay attacker-chosen text to the operator's phone
            self._emit(f"⚑ {sev.upper()} finding on {self._tgt(host)} — source "
                       "output was injection-flagged, text withheld (see report)")
            return
        title = _clip(f.summary, 160)
        data = f.data or {}
        if data.get("validated"):
            status = "✓ confirmed from evidence"
        elif "validation" in data:
            status = "needs manual review"
        else:
            status = "detected — validation runs at the end"
        self._emit(f"‼ {sev.upper()} on {self._tgt(host)}\n{title}\n({status})")

    def approval_needed(self, tier: int, binary: str, target: str) -> None:
        self._emit(f"⏸ approval needed on the console: tier-{tier} {binary} → "
                   f"{self._tgt(target)}. The run waits until you answer.",
                   force=True)

    def run_finished(self, reason: str, elapsed: float, rounds: int,
                     commands: int, counts: Dict[str, int],
                     vulns: Iterable, confirmed: Tuple[int, int],
                     held: int, weakness_leads: int,
                     autonomy_line: str = "", report_hint: str = "") -> None:
        vulns = list(vulns)
        by_sev: Dict[str, int] = {}
        for v in vulns:
            s = severity_of(v)
            by_sev[s] = by_sev.get(s, 0) + 1
        sev_line = " · ".join(f"{by_sev[s]} {s}" for s in
                              ("critical", "high", "medium", "low", "info")
                              if by_sev.get(s)) or "none"
        mins = elapsed / 60.0
        lines = [
            f"■ Hannibal run finished — {_clip(reason, 120)}",
            f"{mins:.1f} min · {rounds} rounds · {commands} commands",
            f"hosts {counts.get('host', 0)} · services "
            f"{counts.get('service', 0) + counts.get('port', 0)} · "
            f"web {counts.get('web', 0)}",
            f"vulns: {sev_line}",
        ]
        if confirmed[1]:
            lines.append(f"confirmed from evidence: {confirmed[0]}/{confirmed[1]}")
        if held:
            lines.append(f"held for approval: {held} command(s)")
        if weakness_leads:
            lines.append(f"known-weakness leads: {weakness_leads} (advisory)")
        if autonomy_line:
            lines.append(_clip(autonomy_line, 200))
        if report_hint:
            lines.append(report_hint)
        self._emit("\n".join(lines), force=True)

    def run_failed(self, exc: BaseException) -> None:
        if isinstance(exc, KeyboardInterrupt):
            self._emit("✗ Hannibal run interrupted on the console", force=True)
        else:
            self._emit(f"✗ Hannibal run crashed: {type(exc).__name__}: "
                       f"{_clip(str(exc), 200)}", force=True)

    def note(self, text: str) -> None:
        self._emit(_clip(text, 600))


class NullNotifier:
    """Stand-in when --notify is off: every event is a no-op."""
    enabled = False
    sent = failed = dropped = 0

    def __getattr__(self, name):
        return lambda *a, **k: None


# ── construction ─────────────────────────────────────────────────────────────

def credentials() -> Tuple[str, str]:
    return (os.environ.get(TOKEN_ENV, "").strip(),
            os.environ.get(CHAT_ENV, "").strip())


def preflight() -> Optional[str]:
    """Error string if --notify can't work; None if configured."""
    token, chat = credentials()
    missing = [n for n, v in ((TOKEN_ENV, token), (CHAT_ENV, chat)) if not v]
    if missing:
        return (f"--notify needs {' and '.join(missing)} in the environment "
                "(see `hannibal notify-setup`)")
    return None


def from_config(cfg, label: str = ""):
    """A Notifier when cfg.notify is set, else a NullNotifier."""
    if not getattr(cfg, "notify", False):
        return NullNotifier()
    err = preflight()
    if err:
        raise NotifyError(err)
    token, chat = credentials()
    redact = os.environ.get(REDACT_ENV, "").strip().lower() in ("1", "true", "yes")
    return Notifier(telegram_sender(token, chat),
                    min_severity=getattr(cfg, "notify_min", "high"),
                    redact=redact, label=label)
