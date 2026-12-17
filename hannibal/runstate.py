"""Run checkpoint — what `hannibal resume` needs to pick up an interrupted run.

A run's real state already lives on disk: the SQLite store holds every finding
and the task queue, and the audit log carries its hash chain. What was missing
is the *engagement definition* (objective, scope, rules of engagement) and the
*budget spent so far*. This module keeps both in ``<workdir>/run.json``,
rewritten atomically at the start and after every round.

Resuming is deliberately strict, because a resume is a way to re-launch traffic
while nobody is watching closely:

  * **Authority is locked.** Objective, scope, execute mode, risk tier,
    approval policy and sandbox come from the checkpoint — the resume command
    cannot widen them. Only operational settings (model endpoint, workers,
    notifications) may change.
  * **Budgets carry over.** Rounds, commands, tokens and active seconds already
    spent count against the original limits, so crash-and-resume is never a way
    to get a fresh budget. Downtime does not count as active time.
  * **Evidence first.** The audit chain must verify before anything runs; a
    tampered or truncated log refuses the resume.
  * **Finished runs stay finished.** Only a run that crashed or was interrupted
    can be resumed.

The API key is never written to the checkpoint; it comes from the environment
or ``--api-key`` again.
"""
from __future__ import annotations

import json
import os
import time
from dataclasses import asdict, fields
from typing import Any, Dict, Optional

STATE_NAME = "run.json"
FORMAT = 1

# fields that are never persisted (secrets / per-process)
_NOT_SAVED = {"api_key", "db_path", "fresh", "quiet"}
# fields a resume may NOT change — the engagement's authority
LOCKED = ("objective", "scope", "execute", "max_auto_tier", "approval",
          "sandbox", "sandbox_runtime", "sandbox_image", "require_scope",
          "max_rounds", "max_seconds", "max_tokens", "max_commands",
          "auth_file")

# status values
RUNNING, FINISHED, CRASHED, INTERRUPTED = "running", "finished", "crashed", "interrupted"


def state_path(workdir: str) -> str:
    return os.path.join(workdir, STATE_NAME)


def _write_atomic(path: str, obj: Dict[str, Any]) -> None:
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, indent=2, sort_keys=True)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)          # atomic on POSIX and Windows


def save(cfg, status: str, progress: Optional[Dict[str, Any]] = None,
         prior: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Write the checkpoint. Returns what was written."""
    conf = {k: v for k, v in asdict(cfg).items() if k not in _NOT_SAVED}
    now = round(time.time(), 3)
    state = {
        "format": FORMAT,
        "status": status,
        "config": conf,
        "progress": progress or {},
        "created": (prior or {}).get("created", now),
        "updated": now,
        "resumes": (prior or {}).get("resumes", 0),
    }
    _write_atomic(state_path(cfg.workdir), state)
    return state


def load(workdir: str) -> Dict[str, Any]:
    path = state_path(workdir)
    if not os.path.exists(path):
        raise ValueError(f"no checkpoint at {path} — only runs started with this "
                         "version of Hannibal can be resumed")
    with open(path, encoding="utf-8") as fh:
        state = json.load(fh)
    if state.get("format") != FORMAT:
        raise ValueError(f"unsupported checkpoint format {state.get('format')!r}")
    return state


def restore_config(state: Dict[str, Any], workdir: str, **overrides):
    """Rebuild a RunConfig from a checkpoint, applying only allowed overrides."""
    from .config import RunConfig
    saved = dict(state.get("config") or {})
    known = {f.name for f in fields(RunConfig)}
    for k in list(saved):
        if k not in known:              # forward-compat: ignore unknown keys
            saved.pop(k)
    for k, v in overrides.items():
        if v is None:
            continue
        if k in LOCKED and saved.get(k) != v:
            raise ValueError(f"{k} is locked by the original run and can't be "
                             "changed on resume")
        saved[k] = v
    saved["workdir"] = workdir          # the directory may have moved
    saved["fresh"] = False
    saved["db_path"] = ""
    return RunConfig(**saved)


# ── single-writer lock ───────────────────────────────────────────────────────
# A run that crashed hard (power cut, reboot) never gets to write "crashed" —
# its checkpoint still says "running". The lock file tells the two apart: it
# holds the PID, and a resume refuses while that process is still alive, so the
# same run can never be driven by two processes at once.

LOCK_NAME = "run.lock"


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == "nt":
        # NOT os.kill(pid, 0): on Windows that terminates the process.
        import ctypes
        from ctypes import wintypes
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.OpenProcess.restype = wintypes.HANDLE
        h = k32.OpenProcess(0x1000, False, pid)   # PROCESS_QUERY_LIMITED_INFORMATION
        if not h:
            return False
        try:
            code = wintypes.DWORD()
            if not k32.GetExitCodeProcess(h, ctypes.byref(code)):
                return False
            return code.value == 259                # STILL_ACTIVE
        finally:
            k32.CloseHandle(h)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True                                 # exists, owned by someone else
    except OSError:
        return False
    return True


def lock_owner(workdir: str) -> Optional[int]:
    """PID holding the run lock if that process is still alive, else None."""
    path = os.path.join(workdir, LOCK_NAME)
    try:
        with open(path, encoding="utf-8") as fh:
            pid = int(fh.read().strip() or 0)
    except (OSError, ValueError):
        return None
    return pid if pid != os.getpid() and _pid_alive(pid) else None


def acquire_lock(workdir: str) -> None:
    """Claim the run lock. Atomic: O_EXCL means only one process can create the
    lock file, so two runs started at once can't both pass a check-then-write
    and corrupt the same workdir (TOCTOU). A lock left by a dead PID (or our own,
    on resume) is stale and taken over."""
    path = os.path.join(workdir, LOCK_NAME)
    me = str(os.getpid())
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
    except FileExistsError:
        owner = lock_owner(workdir)
        if owner is not None:
            raise RuntimeError(f"run in {workdir} is still active (pid {owner}); "
                               "stop it first")
        # stale (dead PID, or our own on resume): take it over atomically
        tmp = f"{path}.{me}.tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(me)
        os.replace(tmp, path)
    else:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(me)


def release_lock(workdir: str) -> None:
    try:
        os.remove(os.path.join(workdir, LOCK_NAME))
    except OSError:
        pass
