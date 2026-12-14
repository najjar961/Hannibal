#!/usr/bin/env python3
"""Hannibal command-line interface.

Installed as the ``hannibal`` console command (see pyproject.toml); also runnable
as ``python -m hannibal`` or via the thin ``hannibal.py`` shim at the repo root.

Examples
--------
  # full loop, zero setup, nothing touches the network (deterministic sim):
  hannibal run --objective "map my lab host" --scope 10.10.10.5,10.10.10.0/24

  # drive it with a local model via Ollama, still dry-run:
  hannibal run -o "enumerate HTB box" -s 10.10.11.20 --backend ollama --model qwen3:8b

  # actually execute the recon tools (only ever against authorized scope):
  hannibal run -o "..." -s 10.10.10.5 --execute

  # prove what the tool did:
  hannibal verify-audit hannibal_run
  hannibal report hannibal_run --html

  # watch a run live in the browser (read-only dashboard):
  hannibal serve hannibal_run

  # test behind the login (test accounts only; 2 accounts = cross-user test):
  hannibal run -o "..." -s 10.10.11.20 --execute --auth auth.json

  # PC rebooted mid-run? pick it up where it stopped:
  hannibal resume hannibal_run          (add --execute if it was a live run)

  # chain findings into cross-host attack paths:
  hannibal paths hannibal_run

  # model on another machine (home PC via LAN or Tailscale)? set it once:
  export HANNIBAL_BACKEND=openai HANNIBAL_BASE_URL=http://<pc>:1234/v1
  export HANNIBAL_MODEL=qwen3.6-35b-a3b
  hannibal doctor            # is the model reachable? docker? image? tools?
"""
from __future__ import annotations

import argparse
import os
import sys

from . import __version__
from .config import RunConfig
from .audit import AuditLog
from .orchestrator import Orchestrator
from .remote import (default_api_key, default_backend, default_base_url,
                     default_model)


BANNER = r"""
  _   _                       _ _           _
 | | | | __ _ _ __  _ __ (_) |__   __ _| |
 | |_| |/ _` | '_ \| '_ \| | '_ \ / _` | |   autonomous recon, on a leash
 |  _  | (_| | | | | | | | | |_) | (_| | |   commander → generals → wraiths
 |_| |_|\__,_|_| |_|_| |_|_|_.__/ \__,_|_|   authorized lab use only
"""


def _split(csv: str):
    return [x.strip() for x in csv.split(",") if x.strip()]


def cmd_run(a: argparse.Namespace) -> int:
    cfg = RunConfig(
        objective=a.objective, scope=_split(a.scope), backend=a.backend,
        model=a.model, base_url=a.base_url, api_key=a.api_key or "",
        workers=a.workers, max_rounds=a.max_rounds, max_seconds=a.max_seconds,
        max_tokens=a.max_tokens, max_commands=a.max_commands,
        execute=a.execute, workdir=a.workdir, semantic=a.semantic,
        max_auto_tier=a.max_auto_tier, approval=a.approve,
        sandbox=a.sandbox, sandbox_runtime=a.sandbox_runtime,
        sandbox_image=a.sandbox_image,
        notify=a.notify, notify_min=a.notify_min,
        auth_file=a.auth or "",
        proxy=a.proxy or a.proxy_intercept, proxy_intercept=a.proxy_intercept,
    )
    if not cfg.scope:
        print("error: --scope is required (the authorized targets)", file=sys.stderr)
        return 2
    if cfg.notify:
        from .notify import preflight as _notify_preflight
        err = _notify_preflight()
        if err:
            print(f"error: {err}", file=sys.stderr)
            return 2
    if cfg.auth_file:
        err = _auth_preflight(cfg)
        if err:
            print(f"error: {err}", file=sys.stderr)
            return 2
    if a.execute:
        print("⚠  EXECUTE mode: real recon tools will run against the scope above.")
        print("   Only proceed on systems you own or are authorized to test.\n")
    if a.execute and cfg.sandbox:
        from .sandbox import Sandbox
        err = Sandbox.from_config(cfg).preflight()
        if err:
            print(f"error: {err}", file=sys.stderr)
            return 2
        print("🛡  sandbox: each command runs in a container with egress "
              "locked to scope.\n")
    if a.execute and a.max_auto_tier >= 2:
        print("⚠  ATTACK tier auto-approved: vulnerability probes will run "
              "without asking.")
        print("   Use this only in your own isolated lab.\n")
    return _run_orchestrator(cfg)


def _auth_preflight(cfg):
    """Validate the auth file against the scope before anything runs."""
    from .auth import AuthError, load
    from .scope import ScopeGuard
    try:
        ctx = load(cfg.auth_file, ScopeGuard(cfg.scope))
    except AuthError as e:
        return str(e)
    names = ", ".join(p.name for p in ctx.profiles)
    print(f"🔑 auth: {names}" + (" — cross-user test on" if ctx.secondary else ""))
    if cfg.execute:
        print("   use dedicated TEST accounts only — never a real user's session.")
    return None


def _run_orchestrator(cfg, state=None) -> int:
    """Build + run, turning auth problems into a clear error instead of a trace."""
    from .auth import AuthError
    try:
        orch = Orchestrator(cfg)
    except (AuthError, RuntimeError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    if state is not None:
        orch.prepare_resume(state)
    try:
        orch.run()
    except AuthError as e:
        print(f"\nerror: {e}", file=sys.stderr)
        print(f"   (resume after fixing: hannibal resume {cfg.workdir}"
              f"{' --execute' if cfg.execute else ''})", file=sys.stderr)
        return 2
    return 0


def cmd_retest(a: argparse.Namespace) -> int:
    from .retest import retest_live, render, SECURITY_KINDS, SURFACE_KINDS
    if not os.path.exists(os.path.join(a.baseline, "hannibal.sqlite")):
        print(f"error: no baseline run at {a.baseline!r} "
              "(expected a run directory with hannibal.sqlite)", file=sys.stderr)
        return 2
    cfg = RunConfig(
        objective=a.objective, scope=_split(a.scope), backend=a.backend,
        model=a.model, base_url=a.base_url, api_key=a.api_key or "",
        workers=a.workers, max_rounds=a.max_rounds, max_seconds=a.max_seconds,
        max_tokens=a.max_tokens, max_commands=a.max_commands,
        execute=a.execute, workdir=a.workdir, semantic=a.semantic,
        max_auto_tier=a.max_auto_tier, approval=a.approve,
        sandbox=a.sandbox, sandbox_runtime=a.sandbox_runtime,
        sandbox_image=a.sandbox_image,
        notify=a.notify, notify_min=a.notify_min,
        auth_file=a.auth or "",
    )
    if not cfg.scope:
        print("error: --scope is required (the authorized targets)", file=sys.stderr)
        return 2
    if cfg.notify:
        from .notify import preflight as _notify_preflight
        err = _notify_preflight()
        if err:
            print(f"error: {err}", file=sys.stderr)
            return 2
    if cfg.auth_file:
        err = _auth_preflight(cfg)
        if err:
            print(f"error: {err}", file=sys.stderr)
            return 2
    if a.execute:
        print("\u26a0  EXECUTE mode: real recon tools will run against the scope above.\n")
    kinds = tuple(SECURITY_KINDS) + tuple(SURFACE_KINDS) if a.include_surface else SECURITY_KINDS
    res = retest_live(cfg, a.baseline, kinds)
    print()
    print(render(res["items"], res["summary"]))
    return 0


def cmd_watch(a: argparse.Namespace) -> int:
    from .watch import run_watch, demo_injector, detection_table
    cfg = RunConfig(
        objective="continuously map and attack the scope", scope=_split(a.scope),
        backend=a.backend, model=a.model, base_url=a.base_url,
        api_key=a.api_key or "", workers=a.workers, execute=a.execute,
        workdir=a.workdir, max_auto_tier=a.max_auto_tier, approval=a.approve,
        sandbox=a.sandbox, sandbox_runtime=a.sandbox_runtime,
        sandbox_image=a.sandbox_image,
        notify=a.notify, notify_min=a.notify_min,
        auth_file=a.auth or "",
        proxy=a.proxy or a.proxy_intercept, proxy_intercept=a.proxy_intercept,
    )
    if not cfg.scope:
        print("error: --scope is required (the authorized targets)", file=sys.stderr)
        return 2
    if cfg.notify:
        from .notify import preflight as _notify_preflight
        err = _notify_preflight()
        if err:
            print(f"error: {err}", file=sys.stderr)
            return 2
    if cfg.auth_file:
        err = _auth_preflight(cfg)
        if err:
            print(f"error: {err}", file=sys.stderr)
            return 2
    injector = demo_injector() if a.demo else None
    if a.demo and a.execute:
        print("error: --demo mutates the simulated lab; it cannot be used with "
              "--execute", file=sys.stderr)
        return 2
    if a.execute:
        print("⚠  EXECUTE mode: real tools will run against the scope above, "
              "every cycle.")
        print("   Only proceed on systems you own or are authorized to test.\n")
    forever = a.cycles <= 0
    print(f"⟳  watch: {'until interrupted' if forever else f'{a.cycles} cycle(s)'}"
          f", interval {a.interval}s\n")
    from .notify import from_config as _notifier_from_config
    notifier = _notifier_from_config(cfg, label="watch")
    notifier.note(f"⟳ watch started on {len(cfg.scope)} scope entr"
                  f"{'y' if len(cfg.scope) == 1 else 'ies'} — you'll be pinged "
                  f"for NEW findings ≥ {cfg.notify_min}")
    try:
        run_watch(cfg, a.cycles, injector=injector, interval=a.interval,
                  notifier=notifier)
    except KeyboardInterrupt:
        print("\nstopped.")
        notifier.note("■ watch stopped on the console")
    except BaseException as e:
        notifier.run_failed(e)
        notifier.close()
        raise
    notifier.close()
    if injector:
        print("\ntime to detection\n" + detection_table(injector))
    return 0


def cmd_monitor(a: argparse.Namespace) -> int:
    from .monitor import (MonitorState, ConsoleSink, JsonlSink,
                          WebhookSink, MultiSink)
    from .service import serve, make_logger
    from .watch import demo_injector
    cfg = RunConfig(
        objective="continuously map and attack the scope", scope=_split(a.scope),
        backend=a.backend, model=a.model, base_url=a.base_url,
        api_key=a.api_key or "", workers=a.workers, execute=a.execute,
        workdir=a.workdir, max_auto_tier=a.max_auto_tier, approval=a.approve,
    )
    if not cfg.scope:
        print("error: --scope is required (the authorized targets)", file=sys.stderr)
        return 2
    if a.demo and a.execute:
        print("error: --demo mutates the simulated lab; it cannot be used with "
              "--execute", file=sys.stderr)
        return 2
    injector = demo_injector() if a.demo else None

    logger = make_logger(a.log_file)
    sinks = [ConsoleSink(logger)]
    if a.alerts_file:
        sinks.append(JsonlSink(a.alerts_file))
    if a.webhook:
        sinks.append(WebhookSink(a.webhook, log=logger))

    if a.execute:
        print("⚠  EXECUTE mode: real tools will run against the scope above, "
              "every run.")
        print("   Only proceed on systems you own or are authorized to test.\n")

    prior = MonitorState(a.state)
    seen = prior.run_count()
    prior.close()
    forever = a.cycles <= 0
    print(f"◉  monitor: state={a.state}, "
          f"{'until interrupted' if forever else f'{a.cycles} run(s)'}, "
          f"interval {a.interval}s")
    if seen:
        print(f"   resuming — {seen} prior run(s) on record; only changes "
              f"since then will alert\n")
    else:
        print("   first run — establishing a baseline; everything found "
              "counts as new\n")
    serve(cfg, a.state, MultiSink(sinks), interval=a.interval, cycles=a.cycles,
          injector=injector, heartbeat_path=a.heartbeat, log_file=a.log_file,
          log=logger)
    return 0


def cmd_eval(a: argparse.Namespace) -> int:
    import json
    from .eval import run_eval, append_history, render
    card = run_eval(backend=a.backend, model=a.model, base_url=a.base_url,
                    api_key=a.api_key or "")
    history = []
    if a.history:
        append_history(card, a.history)
        try:
            with open(a.history, encoding="utf-8") as fh:
                history = [json.loads(l) for l in fh if l.strip()]
        except OSError:
            pass
    print("\n" + render(card, history))
    if a.history:
        print(f"\nappended to {a.history} ({len(history)} run(s) recorded)")
    return 0


def cmd_verify(a: argparse.Namespace) -> int:
    import os
    path = a.path if a.path.endswith(".log") else os.path.join(a.path, "audit.log")
    ok, msg, n = AuditLog.verify(path, key=os.environ.get("HANNIBAL_AUDIT_KEY"))
    status = "OK" if ok else "FAILED"
    print(f"[{status}] {msg} — {n} entries verified")
    return 0 if ok else 1


def cmd_report(a: argparse.Namespace) -> int:
    import os
    from .store import Store, to_mermaid
    db = os.path.join(a.path, "hannibal.sqlite")
    if not os.path.exists(db):
        print(f"no run found at {db}", file=sys.stderr)
        return 1
    if a.html:
        from .htmlreport import write_report
        out = a.html if a.html is not True else os.path.join(a.path, "report.html")
        write_report(a.path, out)
        print(f"wrote HTML report → {out}")
        return 0
    store = Store(db)
    findings = store.all_findings()
    print(f"\nFindings ({len(findings)}):")
    for f in findings:
        tag = " [quarantined]" if f.suspicious else ""
        print(f"  ({f.kind:7}) {f.target:22} {f.summary}{tag}")
    print("\nMermaid graph (paste into mermaid.live):\n")
    print(to_mermaid(findings))
    store.close()
    return 0


def cmd_serve(a: argparse.Namespace) -> int:
    from .serve import serve
    return serve(a.path, host=a.host, port=a.port)


def cmd_paths(a: argparse.Namespace) -> int:
    from .store import Store
    from .attackpaths import build_paths, render_text, to_mermaid
    db = os.path.join(a.path, "hannibal.sqlite")
    if not os.path.exists(db):
        print(f"error: no run at {a.path!r} (expected {db})", file=sys.stderr)
        return 2
    store = Store(db)
    try:
        findings = store.all_findings()
    finally:
        store.close()
    paths = build_paths(findings, limit=a.limit)
    print(render_text(paths))
    if a.mermaid is not None and paths:
        out = a.mermaid if isinstance(a.mermaid, str) else os.path.join(a.path, "attack_paths.mmd")
        with open(out, "w", encoding="utf-8") as fh:
            fh.write(to_mermaid(paths))
        print(f"\nattack graph \u2192 {out}")
    return 0


def cmd_analyze(a: argparse.Namespace) -> int:
    import os
    from .store import Store
    from .analysis import analyze, summarize
    db = os.path.join(a.path, "hannibal.sqlite")
    if not os.path.exists(db):
        print(f"no run found at {db}", file=sys.stderr)
        return 1
    store = Store(db)
    weaknesses = analyze(store.all_findings())
    store.close()

    if not weaknesses:
        print("No known weaknesses matched the discovered services.")
        return 0

    counts = summarize(weaknesses)
    head = " · ".join(f"{counts[s]} {s}" for s in
                      ("critical", "high", "medium", "low", "info") if counts[s])
    print(f"\nATTACK-SURFACE ANALYSIS (advisory — verify manually)\n" + "─" * 60)
    print(head + "\n" + "─" * 60)
    for w in weaknesses:
        ref = f"  [{w.cve}]" if w.cve else ""
        print(f"{w.severity.upper():8} {w.host}:{w.port:<6} {w.title}{ref}")
        print(f"         ↳ {w.evidence}")
        print(f"         ↳ {w.note}")
    print("─" * 60)
    print("Leads only — each must be confirmed by hand, under authorization. "
          "No exploit steps are provided.")
    return 0


def cmd_doctor(a: argparse.Namespace) -> int:
    """Pre-flight: model endpoint, container runtime, wraith image, host tools."""
    import shutil
    import subprocess
    from .remote import check_endpoint, render
    from .sandbox import Sandbox

    problems = 0
    print(f"hannibal {__version__} · python {sys.version.split()[0]} · "
          f"{sys.platform}\n")

    if a.backend == "mock":
        print("· backend=mock — no model needed (set HANNIBAL_BACKEND / "
              "--backend to check a real endpoint)")
    else:
        rep = check_endpoint(a.base_url, a.model, a.api_key or "",
                             timeout=a.timeout)
        print(render(rep))
        problems += 0 if rep.ok else 1

    rt = Sandbox(enabled=True, scope=["127.0.0.1"]).resolved_runtime()
    if rt is None:
        print("✗ container runtime  none on PATH (docker/podman) — needed for "
              "--sandbox; on macOS install OrbStack")
        problems += 1
    else:
        try:
            info = subprocess.run([rt, "info", "--format", "{{.Architecture}}"],
                                  capture_output=True, text=True, timeout=15)
            if info.returncode != 0:
                print(f"✗ container runtime  {rt} found but the daemon isn't "
                      "running (start OrbStack / Docker)")
                problems += 1
            else:
                print(f"✓ container runtime  {rt} ({info.stdout.strip() or '?'})")
                img = subprocess.run([rt, "image", "inspect", a.sandbox_image],
                                     capture_output=True, text=True, timeout=15)
                if img.returncode == 0:
                    print(f"✓ wraith image       {a.sandbox_image}")
                else:
                    print(f"✗ wraith image       {a.sandbox_image} not built — "
                          "docker build -t hannibal-wraith:latest "
                          "-f docker/wraith.Dockerfile .")
                    problems += 1
        except (OSError, subprocess.TimeoutExpired) as e:
            print(f"✗ container runtime  {rt} did not answer ({e})")
            problems += 1

    tools = ["nmap", "dig", "whois", "whatweb", "httpx", "nuclei", "katana"]
    have = [t for t in tools if shutil.which(t)]
    missing = [t for t in tools if t not in have]
    if missing:
        print(f"· host tools         {len(have)}/{len(tools)} on PATH "
              f"(missing: {', '.join(missing)}) — fine with --sandbox, the "
              "image carries them")
    else:
        print(f"✓ host tools         all {len(tools)} on PATH")

    print("\n" + ("ready." if not problems else
                  f"{problems} problem(s) above — fix before a live run."))
    return 0 if not problems else 1


def cmd_notify_setup(a: argparse.Namespace) -> int:
    """Find the chat id for HANNIBAL_TELEGRAM_CHAT (needs the token set)."""
    from .notify import TOKEN_ENV, CHAT_ENV, discover_chats, credentials
    token, _ = credentials()
    if not token:
        print(f"""Telegram notifications — setup
  1. In Telegram, open @BotFather → /newbot → pick a name. Copy the token.
  2. Set it (Windows PowerShell, then open a NEW terminal):
       setx {TOKEN_ENV} "<token>"
     macOS/Linux:  export {TOKEN_ENV}=<token>   (add to ~/.zshrc)
  3. Send any message (e.g. /start) to your new bot.
  4. Run `hannibal notify-setup` again to get your chat id.""")
        return 1
    try:
        chats = discover_chats(token)
    except RuntimeError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    if not chats:
        print("No messages found. Send your bot a message (e.g. /start) in "
              "Telegram, then run this again.")
        return 1
    for cid, label in chats:
        print(f"  chat {cid}  ({label})")
    cid = chats[0][0]
    print(f"""
Set it (Windows: then open a NEW terminal):
  setx {CHAT_ENV} "{cid}"
  macOS/Linux:  export {CHAT_ENV}={cid}
Then: hannibal notify-test""")
    return 0


def cmd_notify_test(a: argparse.Namespace) -> int:
    from .notify import preflight, credentials, telegram_sender
    err = preflight()
    if err:
        print(f"error: {err}", file=sys.stderr)
        return 2
    token, chat = credentials()
    try:
        telegram_sender(token, chat)(
            "✓ Hannibal notifications work. You'll get run start/finish and "
            "high-severity findings here. (One-way: this bot takes no commands.)")
    except RuntimeError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    print("sent — check Telegram.")
    return 0


def cmd_resume(a: argparse.Namespace) -> int:
    """Pick up a run that crashed, was interrupted, or died with the machine."""
    from . import runstate
    try:
        state = runstate.load(a.path)
    except (ValueError, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    status = state.get("status")
    if status == runstate.FINISHED:
        print(f"error: the run in {a.path!r} already finished — nothing to "
              "resume. Start a new run (or `hannibal retest`).", file=sys.stderr)
        return 2
    owner = runstate.lock_owner(a.path)
    if owner is not None:
        print(f"error: the run in {a.path!r} is still active (pid {owner}). "
              "Stop it before resuming.", file=sys.stderr)
        return 2

    # evidence first: the audit chain must verify before anything runs again
    audit_path = os.path.join(a.path, "audit.log")
    if os.path.exists(audit_path):
        ok, msg, _ = AuditLog.verify(audit_path,
                                     key=os.environ.get("HANNIBAL_AUDIT_KEY"))
        if not ok:
            print(f"error: audit log failed verification ({msg}) — refusing to "
                  "resume on top of a tampered or truncated log", file=sys.stderr)
            return 2

    saved = state.get("config") or {}
    if saved.get("execute") and not a.execute:
        print("error: this was a LIVE run (--execute). Re-run the resume with "
              "--execute to confirm real tools should run again.", file=sys.stderr)
        return 2
    try:
        cfg = runstate.restore_config(
            state, a.path,
            execute=True if a.execute else None,
            backend=a.backend, model=a.model, base_url=a.base_url,
            api_key=a.api_key or None, workers=a.workers,
            notify=True if a.notify else None, notify_min=a.notify_min)
    except (ValueError, TypeError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    if cfg.notify:
        from .notify import preflight as _notify_preflight
        err = _notify_preflight()
        if err:
            print(f"error: {err}", file=sys.stderr)
            return 2
    if cfg.auth_file:
        err = _auth_preflight(cfg)
        if err:
            print(f"error: {err}", file=sys.stderr)
            return 2
    if cfg.execute and cfg.sandbox:
        from .sandbox import Sandbox
        err = Sandbox.from_config(cfg).preflight()
        if err:
            print(f"error: {err}", file=sys.stderr)
            return 2

    p = state.get("progress") or {}
    print(f"↻ resuming {a.path} — last status: {status}, round "
          f"{p.get('rounds', 0)}/{cfg.max_rounds}, {p.get('commands', 0)} "
          f"commands, {p.get('elapsed', 0):.0f}s of {cfg.max_seconds}s used")
    print(f"  objective: {cfg.objective}")
    print(f"  scope:     {', '.join(cfg.scope)}")
    if cfg.execute:
        print("⚠  EXECUTE mode: real recon tools will run against the scope above.")
    return _run_orchestrator(cfg, state)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="hannibal", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--version", action="version", version=f"hannibal {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    r = sub.add_parser("run", help="run a recon campaign")
    r.add_argument("-o", "--objective", required=True)
    r.add_argument("-s", "--scope", required=True,
                   help="comma-separated authorized IPs/CIDRs/hosts")
    r.add_argument("--backend", default=default_backend(), choices=["mock", "ollama", "openai"])
    r.add_argument("--model", default=default_model())
    r.add_argument("--base-url", default=default_base_url())
    r.add_argument("--api-key", default=default_api_key())
    r.add_argument("--workers", type=int, default=4)
    r.add_argument("--max-rounds", type=int, default=8)
    r.add_argument("--max-seconds", type=int, default=600)
    r.add_argument("--max-tokens", type=int, default=200_000)
    r.add_argument("--max-commands", type=int, default=200)
    r.add_argument("--execute", action="store_true",
                   help="actually run the tools (default: deterministic dry-run)")
    r.add_argument("--semantic", action="store_true",
                   help="enable the model-based second-stage injection judge "
                        "(needs a real --backend; catches paraphrase/multilingual)")
    r.add_argument("--proxy", action="store_true",
                   help="route HTTP tools through an in-process scope proxy so "
                        "runtime egress (redirects, resolved hosts) is enforced "
                        "on the wire too; records bodies for validation "
                        "(effective with --execute)")
    r.add_argument("--proxy-intercept", action="store_true",
                   help="also MITM HTTPS (mint a leaf cert per host) so HTTPS "
                        "bodies are captured for validation; implies --proxy and "
                        "needs the 'cryptography' package (falls back to "
                        "tunnelling without it)")
    r.add_argument("--max-auto-tier", type=int, default=1, choices=[1, 2],
                   help="highest risk tier that runs without a human: "
                        "1 = recon only (default), 2 = attack wraiths too "
                        "(only for your own isolated lab)")
    r.add_argument("--approve", default="deny", choices=["deny", "prompt"],
                   help="commands above --max-auto-tier: 'deny' holds them "
                        "(default), 'prompt' asks you y/N for each one")
    r.add_argument("--workdir", default="hannibal_run")
    r.add_argument("--sandbox", action="store_true",
                   help="run each real command in a scope-locked container "
                        "(egress limited to --scope; needs docker/podman)")
    r.add_argument("--sandbox-runtime", default="auto",
                   choices=["auto", "docker", "podman"])
    r.add_argument("--sandbox-image", default="hannibal-wraith:latest")
    r.add_argument("--notify", action="store_true",
                   help="push start/finish/high-severity pings to Telegram "
                        "(HANNIBAL_TELEGRAM_TOKEN + HANNIBAL_TELEGRAM_CHAT; "
                        "see `hannibal notify-setup`)")
    r.add_argument("--notify-min", default="high",
                   choices=["low", "medium", "high", "critical"],
                   help="lowest vulnerability severity that pings (default high)")
    r.add_argument("--auth", default="", metavar="FILE",
                   help="test behind the login with test-account sessions from "
                        "FILE (see auth.example.json); 2 accounts add the "
                        "cross-user (BOLA) test")
    r.set_defaults(func=cmd_run)

    rt = sub.add_parser("retest",
                        help="re-test a target vs a baseline run; report reproduced/resolved/new")
    rt.add_argument("baseline", help="a previous run directory to compare against")
    rt.add_argument("-o", "--objective", default="re-test the target")
    rt.add_argument("-s", "--scope", required=True,
                    help="authorized targets (comma/space separated)")
    rt.add_argument("--backend", default=default_backend(), choices=["mock", "ollama", "openai"])
    rt.add_argument("--model", default=default_model())
    rt.add_argument("--base-url", default=default_base_url())
    rt.add_argument("--api-key", default=default_api_key())
    rt.add_argument("--workers", type=int, default=4)
    rt.add_argument("--max-rounds", type=int, default=8)
    rt.add_argument("--max-seconds", type=int, default=600)
    rt.add_argument("--max-tokens", type=int, default=200_000)
    rt.add_argument("--max-commands", type=int, default=200)
    rt.add_argument("--execute", action="store_true")
    rt.add_argument("--semantic", action="store_true")
    rt.add_argument("--max-auto-tier", type=int, default=1, choices=[1, 2])
    rt.add_argument("--approve", default="deny", choices=["deny", "prompt"])
    rt.add_argument("--workdir", default="hannibal_retest")
    rt.add_argument("--include-surface", action="store_true",
                    help="also report surface drift (new/closed services, hosts)")
    rt.add_argument("--sandbox", action="store_true",
                   help="run each real command in a scope-locked container "
                        "(egress limited to --scope; needs docker/podman)")
    rt.add_argument("--sandbox-runtime", default="auto",
                   choices=["auto", "docker", "podman"])
    rt.add_argument("--sandbox-image", default="hannibal-wraith:latest")
    rt.add_argument("--notify", action="store_true",
                   help="push start/finish/high-severity pings to Telegram "
                        "(HANNIBAL_TELEGRAM_TOKEN + HANNIBAL_TELEGRAM_CHAT; "
                        "see `hannibal notify-setup`)")
    rt.add_argument("--notify-min", default="high",
                   choices=["low", "medium", "high", "critical"],
                   help="lowest vulnerability severity that pings (default high)")
    rt.add_argument("--auth", default="", metavar="FILE",
                   help="test behind the login with test-account sessions from "
                        "FILE (see auth.example.json); 2 accounts add the "
                        "cross-user (BOLA) test")
    rt.set_defaults(func=cmd_retest)

    w = sub.add_parser("watch", help="monitor a scope continuously, report what changed")
    w.add_argument("-s", "--scope", required=True,
                   help="comma-separated authorized IPs/CIDRs/hosts")
    w.add_argument("--cycles", type=int, default=0,
                   help="number of passes (0 = until interrupted)")
    w.add_argument("--interval", type=float, default=0.0,
                   help="seconds to wait between passes")
    w.add_argument("--demo", action="store_true",
                   help="simulated lab only: inject changes on a schedule and "
                        "print a time-to-detection table")
    w.add_argument("--backend", default=default_backend(), choices=["mock", "ollama", "openai"])
    w.add_argument("--model", default=default_model())
    w.add_argument("--base-url", default=default_base_url())
    w.add_argument("--api-key", default=default_api_key())
    w.add_argument("--workers", type=int, default=4)
    w.add_argument("--execute", action="store_true",
                   help="actually run the tools (default: deterministic dry-run)")
    w.add_argument("--proxy", action="store_true",
                   help="route HTTP tools through an in-process scope proxy "
                        "(runtime egress backstop; effective with --execute)")
    w.add_argument("--proxy-intercept", action="store_true",
                   help="also MITM HTTPS so HTTPS bodies are captured; implies "
                        "--proxy, needs 'cryptography'")
    w.add_argument("--max-auto-tier", type=int, default=1, choices=[1, 2],
                   help="1 = recon only (default), 2 = attack wraiths too "
                        "(only for your own isolated lab)")
    w.add_argument("--approve", default="deny", choices=["deny", "prompt"])
    w.add_argument("--workdir", default="hannibal_watch")
    w.add_argument("--sandbox", action="store_true",
                   help="run each real command in a scope-locked container "
                        "(egress limited to --scope; needs docker/podman)")
    w.add_argument("--sandbox-runtime", default="auto",
                   choices=["auto", "docker", "podman"])
    w.add_argument("--sandbox-image", default="hannibal-wraith:latest")
    w.add_argument("--notify", action="store_true",
                   help="push start/finish/high-severity pings to Telegram "
                        "(HANNIBAL_TELEGRAM_TOKEN + HANNIBAL_TELEGRAM_CHAT; "
                        "see `hannibal notify-setup`)")
    w.add_argument("--notify-min", default="high",
                   choices=["low", "medium", "high", "critical"],
                   help="lowest vulnerability severity that pings (default high)")
    w.add_argument("--auth", default="", metavar="FILE",
                   help="test behind the login with test-account sessions from "
                        "FILE (see auth.example.json); 2 accounts add the "
                        "cross-user (BOLA) test")
    w.set_defaults(func=cmd_watch)

    m = sub.add_parser("monitor",
                       help="continuous monitoring: persist a baseline across "
                            "runs and alert only on new findings")
    m.add_argument("-s", "--scope", required=True,
                   help="comma-separated authorized hosts / CIDRs")
    m.add_argument("--state", default="hannibal_monitor/state.sqlite",
                   help="persistent baseline file (survives restarts)")
    m.add_argument("--cycles", type=int, default=0,
                   help="number of runs (0 = until interrupted)")
    m.add_argument("--interval", type=float, default=0.0,
                   help="seconds to sleep between runs")
    m.add_argument("--alerts-file", default="",
                   help="append new/resolved findings as JSON lines to this file")
    m.add_argument("--webhook", default="",
                   help="POST each change to this URL (Slack/Discord/Teams/generic)")
    m.add_argument("--demo", action="store_true",
                   help="drive the simulated lab and inject changes over time")
    m.add_argument("--backend", default="mock", choices=["mock", "ollama", "openai"])
    m.add_argument("--model", default="qwen3:8b")
    m.add_argument("--base-url", default="http://localhost:11434/v1")
    m.add_argument("--api-key", default="")
    m.add_argument("--workers", type=int, default=4)
    m.add_argument("--execute", action="store_true",
                   help="run real recon tools against the scope each run")
    m.add_argument("--max-auto-tier", type=int, default=1, choices=[1, 2])
    m.add_argument("--approve", default="deny", choices=["deny", "prompt"])
    m.add_argument("--log-file", default="",
                   help="append timestamped service logs to this file")
    m.add_argument("--heartbeat", default="",
                   help="write a liveness/status JSON here after each run")
    m.add_argument("--workdir", default="hannibal_monitor",
                   help="scratch dir for per-run campaign data")
    m.set_defaults(func=cmd_monitor)

    e = sub.add_parser("eval", help="score the full pipeline against lab ground truth")
    e.add_argument("--backend", default=default_backend(), choices=["mock", "ollama", "openai"])
    e.add_argument("--model", default=default_model())
    e.add_argument("--base-url", default=default_base_url())
    e.add_argument("--api-key", default=default_api_key())
    e.add_argument("--history", default="eval_history.jsonl",
                   help="append each run here to track the trend "
                        "(empty string to skip)")
    e.set_defaults(func=cmd_eval)

    v = sub.add_parser("verify-audit", help="verify the audit hash-chain")
    v.add_argument("path", help="run directory or path to audit.log")
    v.set_defaults(func=cmd_verify)

    rep = sub.add_parser("report", help="print findings + graph from a run")
    rep.add_argument("path", help="run directory")
    rep.add_argument("--html", nargs="?", const=True, default=None,
                     metavar="FILE",
                     help="write a self-contained HTML report (default: "
                          "<run>/report.html)")
    rep.set_defaults(func=cmd_report)

    an = sub.add_parser("analyze",
                        help="map discovered services to known weaknesses (advisory)")
    an.add_argument("path", help="run directory")
    an.set_defaults(func=cmd_analyze)

    sv = sub.add_parser("serve",
                        help="read-only live dashboard for a run (watch it in a browser)")
    sv.add_argument("path", help="run directory (contains hannibal.sqlite / audit.log)")
    sv.add_argument("--host", default="127.0.0.1",
                    help="bind address (default 127.0.0.1; off-localhost warns)")
    sv.add_argument("--port", type=int, default=8787, help="port (default 8787)")
    sv.set_defaults(func=cmd_serve)

    pa = sub.add_parser("paths",
                        help="derive cross-host attack paths from a run")
    pa.add_argument("path", help="run directory (contains hannibal.sqlite)")
    pa.add_argument("--mermaid", nargs="?", const=True, default=None,
                    help="also write a Mermaid attack graph (default <run>/attack_paths.mmd)")
    pa.add_argument("--limit", type=int, default=20, help="max paths to show")
    pa.set_defaults(func=cmd_paths)

    dr = sub.add_parser("doctor",
                        help="pre-flight: model endpoint, docker, wraith image, tools")
    dr.add_argument("--backend", default=default_backend(), choices=["mock", "ollama", "openai"])
    dr.add_argument("--model", default=default_model())
    dr.add_argument("--base-url", default=default_base_url())
    dr.add_argument("--api-key", default=default_api_key())
    dr.add_argument("--sandbox-image", default="hannibal-wraith:latest")
    dr.add_argument("--timeout", type=float, default=8.0,
                    help="seconds to wait for the model server (default 8)")
    dr.set_defaults(func=cmd_doctor)

    rs = sub.add_parser("resume",
                        help="continue a run that crashed, was interrupted or "
                             "died with the machine")
    rs.add_argument("path", help="the run's workdir (contains run.json)")
    rs.add_argument("--execute", action="store_true",
                    help="required to resume a run that was live (--execute)")
    rs.add_argument("--backend", default=None, choices=["mock", "ollama", "openai"],
                    help="override the model backend (default: as saved)")
    rs.add_argument("--model", default=None)
    rs.add_argument("--base-url", default=None)
    rs.add_argument("--api-key", default=default_api_key())
    rs.add_argument("--workers", type=int, default=None)
    rs.add_argument("--notify", action="store_true",
                    help="turn on Telegram pings for the resumed part")
    rs.add_argument("--notify-min", default=None,
                    choices=["low", "medium", "high", "critical"])
    rs.set_defaults(func=cmd_resume)

    ns = sub.add_parser("notify-setup",
                        help="walk through Telegram setup / find your chat id")
    ns.set_defaults(func=cmd_notify_setup)
    nt = sub.add_parser("notify-test", help="send a test notification")
    nt.set_defaults(func=cmd_notify_test)
    return p


def main(argv=None) -> int:
    argv = argv if argv is not None else sys.argv[1:]
    if not argv:
        print(BANNER)
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
