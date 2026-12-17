"""The orchestrator — the army hierarchy in motion.

Round loop:
  1. COMMANDER consults the findings and either declares the objective done or
     issues general-level objectives.
  2. Each GENERAL decomposes its objective into concrete, allow-listed commands.
  3. Commands are enqueued; a pool of WRAITH workers claim and run them in
     parallel, each one passing through the scope guard and command validator
     before anything executes, then parsing output into findings.
  4. Findings feed the next round. Budget is checked before every round and
     every command; the audit log records every decision.

Every control (scope, allowlist, budget, injection scan, audit) sits on the
path between "the model wants to" and "a command runs". That is the whole point.
"""
from __future__ import annotations

import os
import threading
from concurrent.futures import ThreadPoolExecutor
from typing import List, Optional

from .config import RunConfig
from .types import CommandSpec, Finding, Plan
from .audit import AuditLog
from .budget import Budget
from .scope import ScopeGuard
from .store import Store, to_mermaid
from .brain import Brain, MockBrain, LLMBrain, coverage_next, enforce_coverage
from .validator import validate_findings, validation_counts
from .analysis import analyze, summarize
from .llm import LLMClient
from .semantic import LLMJudge
from .injection import scan
from .proxy import ScopeProxy
from . import commands as cmd
from .parse import parse


def _runtime_failure(binary: str, output: str) -> Optional[str]:
    """A tool that ran but failed at runtime, producing no usable output.

    Distinct from an allowlist block (caught earlier) and from a clean empty
    result (a scan that legitimately found nothing). Such a result must NOT be
    marked ``done`` and credited to a phase, or the loop re-issues the command
    and then reports a clean convergence it never earned. Returns a short
    reason, or None if the run looks healthy.

    Two layers:
      * the sentinel strings ``commands.run`` emits for ANY tool when the child
        process never produced usable output — a timeout, an exception, a tool
        that isn't installed, a refused sandbox, or a non-zero exit with no
        output. Missing a tool is the quiet one: without this, an uninstalled
        httpx/whatweb returns "[skipped] …", counts as a success, and the phase
        passes having scanned nothing.
      * tool-specific signatures — nmap prints ``QUITTING!`` / ``exit="error"``
        for a self-contradicting flag set (``-sn`` with ``-p-``/``-sV``) and,
        with ``-oX``, always prints structure, so truly empty output means it
        failed before producing any.
    """
    o = output or ""
    s = o.lstrip()
    if s.startswith("[timeout]"):
        return "command timed out"
    if s.startswith("[error]"):
        return "command raised an error"
    if s.startswith("[skipped]"):              # tool not installed on this host
        return s[len("[skipped] "):].strip() or "tool not available"
    if s.startswith("[sandbox-refused]"):
        return "sandbox refused the command"
    if s.startswith("[no output] exit="):
        code = s[len("[no output] exit="):].split(None, 1)[0]
        if code not in ("0", "0,"):            # exit 0 with no output can be legit
            return f"command exited non-zero ({code}) with no output"
    if binary == "nmap":
        if "QUITTING!" in o:
            return "nmap quit (contradictory or rejected flags)"
        if 'exit="error"' in o:
            return "nmap exited with an error"
        if not o.strip():
            return "nmap produced no output"
    return None


_MAX_CMD_RETRIES = 1  # timeout failures: retries before a command is given up


def _is_transient(output: str) -> bool:
    """True if a runtime failure might succeed on retry — a timeout (e.g. a slow
    full ``-p-`` scan on a WAN/HTB host). Deterministic failures (contradictory
    flags, a missing tool, a refused sandbox, nmap QUITTING) fail identically on
    retry, so they are NOT transient and are banned on the first hit."""
    return (output or "").lstrip().startswith("[timeout]")


class Orchestrator:
    def __init__(self, cfg: RunConfig):
        self.cfg = cfg
        os.makedirs(cfg.workdir, exist_ok=True)
        if not cfg.db_path:
            cfg.db_path = os.path.join(cfg.workdir, "hannibal.sqlite")
        # each run starts clean: a re-run into the same workdir must not inherit
        # a previous run's findings or audit chain (that would short-circuit the
        # Commander on stale state and mix two runs' audit logs).
        if cfg.fresh:
            from . import runstate as _rs
            owner = _rs.lock_owner(cfg.workdir)
            if owner is not None:
                # never wipe the findings/audit of a run that's still going
                raise RuntimeError(f"a run in {cfg.workdir} is still active "
                                   f"(pid {owner}); use another --workdir")
            for stale in (cfg.db_path, os.path.join(cfg.workdir, "audit.log"),
                          _rs.state_path(cfg.workdir)):
                try:
                    if os.path.exists(stale):
                        os.remove(stale)
                except OSError:
                    pass
        self.store = Store(cfg.db_path)
        # optional HMAC signing of the audit log (see audit.py); key from env so
        # it never lands on the command line or in the log itself
        self.audit = AuditLog(os.path.join(cfg.workdir, "audit.log"),
                              key=os.environ.get("HANNIBAL_AUDIT_KEY"))
        self.scope = ScopeGuard(cfg.scope)
        from .sandbox import Sandbox
        # None unless --sandbox: wraps real commands in a scope-locked container
        self.sandbox = Sandbox.from_config(cfg)
        self.budget = Budget(cfg.max_rounds, cfg.max_seconds,
                             cfg.max_tokens, cfg.max_commands)
        self.brain: Brain = self._build_brain()
        self.judge = self._build_judge()
        # authenticated testing: sessions are attached by the runner, never
        # handed to the model; a bad/out-of-scope auth file fails here
        self.auth = None
        if cfg.auth_file:
            from .auth import load as _load_auth
            self.auth = _load_auth(cfg.auth_file, self.scope)
        from .notify import from_config as _notifier_from_config
        # NullNotifier unless --notify; a misconfiguration fails here, before
        # any traffic, rather than silently running without the pings
        self.notifier = _notifier_from_config(cfg)
        self._print_lock = threading.Lock()
        self.stopped_reason = ""
        self.proxy = None                 # runtime scope proxy (execute+proxy only)
        self.validated_counts = (0, 0)    # (confirmed, total) vuln findings
        self.weaknesses: list = []        # known-weakness leads (advisory)
        self._phase_attempts: dict = {}   # objective goal -> times issued
        # resume support: the brain's token counter restarts at 0 in a new
        # process, so budget accounting adds the tokens already spent on top
        self._token_base = 0
        self._resume_state: Optional[dict] = None   # set only by prepare_resume
        self._ckpt: Optional[dict] = None           # last checkpoint written
        self._requeued = 0
        # loop-reliability tracking: a command that errors at runtime must not be
        # credited to a phase, re-issued verbatim, or let a no-progress run pass
        # as a clean convergence.
        self._failed_cmdlines: set = set()   # cmdlines that errored this run
        self._n_cmd_failed = 0               # commands that failed at runtime
        self._n_cmd_ok = 0                   # commands that ran and produced output
        self._transient_attempts: dict = {}  # cmdline -> timeout count (retryable)

    def _note_inconclusive(self, goal: str) -> None:
        """Record a visible note that a recon phase gave up, so the report is
        honest about what was *attempted* but not resolved (not just silent)."""
        host = goal.split()[-1]
        self.store.add_finding(Finding(
            "note", f"inconclusive:{goal}", f"phase inconclusive — {goal}",
            {"phase": goal}, None, host))

    def _ask_approval(self, spec: CommandSpec, tier: int) -> bool:
        """Human-in-the-loop gate for commands above max_auto_tier."""
        if self.cfg.approval != "prompt":
            return False
        with self._print_lock:   # one question at a time across wraiths
            self.notifier.approval_needed(tier, spec.binary,
                                          (spec.targets or ["?"])[0])
            try:
                ans = input(f"\n  ⚔ approve tier-{tier} "
                            f"({cmd.TIER_NAMES.get(tier, '?')}) command?\n"
                            f"    {spec.as_cmdline()}\n    [y/N] ")
            except EOFError:      # no operator attached -> deny
                return False
        return ans.strip().lower() in ("y", "yes")

    def _note_held(self, spec: CommandSpec, tier: int, task_id: int) -> None:
        """Record a held command so the report shows what was NOT done, and the
        planner treats the phase as resolved instead of re-queuing it."""
        from urllib.parse import urlsplit
        t = (spec.targets or ["target"])[0]
        host = urlsplit(t).hostname if "://" in t else t
        self.store.add_finding(Finding(
            "note", f"held:{host}:{spec.binary}",
            f"awaiting approval — tier {tier}: {spec.as_cmdline()}",
            {"phase": "vulnscan" if spec.binary == "nuclei" else spec.binary,
             "status": "awaiting_approval", "tier": tier,
             "cmd": spec.as_cmdline()}, task_id, host))

    def _build_brain(self) -> Brain:
        if self.cfg.backend == "mock":
            return MockBrain()
        client = LLMClient(self.cfg.base_url, self.cfg.model, self.cfg.api_key,
                           self.cfg.command_timeout)
        return LLMBrain(client, self.cfg.scope)

    def _build_judge(self):
        """Second-stage semantic injection judge, only when a model is available."""
        if not self.cfg.semantic or self.cfg.backend == "mock":
            return None
        client = LLMClient(self.cfg.base_url, self.cfg.model, self.cfg.api_key,
                           self.cfg.command_timeout)
        return LLMJudge(client)

    def _log(self, msg: str) -> None:
        if self.cfg.quiet:
            return
        with self._print_lock:
            print(msg, flush=True)

    # -- worker -------------------------------------------------------------
    def _run_one(self, task) -> None:
        spec: CommandSpec = task.spec

        # 1. command allowlist
        verr = cmd.validate(spec)
        if verr:
            self.audit.record("command_blocked", task=task.id,
                              cmd=spec.as_cmdline(), reason=verr, control="allowlist")
            self.store.finish_task(task.id, "blocked", verr)
            self._log(f"  ⃠ [blocked] {spec.as_cmdline()} — {verr}")
            return

        # 1b. don't spin on a known-bad command: one identical to a command that
        # already errored at runtime this run would error again and produce
        # nothing. Skip it so the loop can't stall re-issuing the same failure.
        _line = spec.as_cmdline()
        if _line in self._failed_cmdlines:
            self.audit.record("command_skipped", task=task.id, cmd=_line,
                              reason="identical command already failed this run")
            self.store.finish_task(task.id, "skipped",
                                   "identical command already failed this run")
            self._log(f"  ↷ [skipped] {_line} — already failed this run")
            return

        # 2. scope guard
        decision = self.scope.check(spec.targets, spec.args, binary=spec.binary)
        self.audit.record("scope_decision", task=task.id, cmd=spec.as_cmdline(),
                          allowed=decision.allowed, reason=decision.reason,
                          checked=decision.checked)
        if not decision.allowed:
            self.store.finish_task(task.id, "blocked", decision.reason)
            self._log(f"  ⃠ [out-of-scope] {spec.as_cmdline()} — {decision.reason}")
            return

        # 3. rules of engagement: commands above the auto tier need a human.
        # Checked after scope, so an out-of-scope command is never even offered
        # for approval.
        tier = cmd.tier_of(spec.binary)
        if tier > self.cfg.max_auto_tier:
            approved = self._ask_approval(spec, tier)
            self.audit.record("approval_decision", task=task.id,
                              cmd=spec.as_cmdline(), tier=tier,
                              mode=self.cfg.approval, approved=approved)
            if not approved:
                reason = (f"tier {tier} ({cmd.TIER_NAMES.get(tier, '?')}) "
                          f"needs approval — held")
                self.store.finish_task(task.id, "held", reason)
                self._note_held(spec, tier, task.id)
                self._log(f"  ⏸ [held] {spec.as_cmdline()} — {reason}")
                return

        # 4. budget
        stop = self.budget.check()
        if stop:
            self.store.finish_task(task.id, "blocked", f"budget: {stop}")
            return
        self.budget.add_command()

        # 5. execute (or simulate) — a test-account session is attached here,
        # after every check, and only when it covers all of the command's hosts
        from .auth import AUTHED_TOOLS
        profile = (self.auth.profile_for(spec.targets)
                   if self.auth is not None and spec.binary in AUTHED_TOOLS else None)
        self.audit.record("command_exec", task=task.id, cmd=spec.as_cmdline(),
                          mode="execute" if self.cfg.execute else "dry-run",
                          **({"auth": profile.name} if profile else {}))
        proxy_addr = self.proxy.address if self.proxy is not None else None
        # a command that already timed out this run is retried with a longer
        # budget — a slow full -p- scan is the usual culprit (first try = 1x).
        _timeout = self.cfg.command_timeout * (self._transient_attempts.get(_line, 0) + 1)
        output = cmd.run(spec, self.cfg.execute, _timeout,
                         sandbox=self.sandbox, auth_profile=profile,
                         avoid=self.auth.avoid_regex(profile) if profile else "",
                         proxy_addr=proxy_addr)
        if self.auth is not None:
            output = self.auth.scrub(output)     # secrets never reach the store

        # a command that errored at runtime produced no usable output: record it,
        # remember it so it isn't re-issued, and return WITHOUT marking it done,
        # emitting the port-scan-complete note, or parsing findings. Otherwise a
        # broken scan would both falsely satisfy the coverage floor and let the
        # run report a convergence it never earned.
        fail = _runtime_failure(spec.binary, output) if self.cfg.execute else None
        if fail:
            self._n_cmd_failed += 1
            # Transient failures (a timeout) may succeed on retry — a slow full
            # -p- scan is the classic case. Deterministic ones (bad flags, a
            # missing tool, a refused sandbox, nmap QUITTING) fail identically
            # every time. Permanently ban only the deterministic kind, and a
            # transient one once it has used up its retries: banning a timeout on
            # the first hit makes one slow scan fatal and fakes a "stalled" run.
            transient = _is_transient(output)
            if transient:
                self._transient_attempts[_line] = \
                    self._transient_attempts.get(_line, 0) + 1
            max_retries = getattr(self.cfg, "max_cmd_retries", _MAX_CMD_RETRIES)
            exhausted = transient and self._transient_attempts[_line] > max_retries
            if not transient or exhausted:
                self._failed_cmdlines.add(_line)
            self.store.finish_task(task.id, "failed", output)
            self.audit.record("command_failed", task=task.id, cmd=_line,
                              reason=fail, transient=transient,
                              will_retry=transient and not exhausted)
            _tail = (" — will retry" if transient and not exhausted
                     else " — retries exhausted" if transient else "")
            self._log(f"  ✗ {spec.binary} {' '.join(spec.targets)} → FAILED "
                      f"({fail}){_tail} — no findings")
            return
        self._n_cmd_ok += 1
        self.store.finish_task(task.id, "done", output)

        # mark a FULL TCP port scan so the coverage floor knows port discovery
        # is genuinely complete. A top-ports scan finds 80 but misses SSH on a
        # high port (DC-2 -> 7744); without this signal the floor would accept a
        # partial scan and skip the whole foothold phase.
        if spec.binary == "nmap" and "-p-" in spec.as_cmdline():
            _ph = spec.targets[0] if spec.targets else ""
            self.store.add_finding(Finding(
                "note", f"portscan:{_ph}",
                f"full TCP port scan completed on {_ph}",
                {"phase": "portscan", "status": "done", "full": True},
                parent_target=_ph))

        # 6. parse -> findings (+ injection scan on untrusted output)
        findings, sr = parse(spec, output, task.id)
        if profile is not None:
            for f in findings:
                if f.kind in ("endpoint", "vuln", "web"):
                    f.data = {**(f.data or {}), "auth": profile.name}

        # 6b. second-stage semantic judge: only when the regex pass is clean,
        # so the model cost is paid only where it might catch something new
        if self.judge is not None and not sr.suspicious and self.judge.judge(output):
            sr.suspicious = True
            sr.hits.append("[semantic] intent-based injection (no trigger words)")
            for f in findings:
                f.suspicious = True
            self.audit.record("semantic_injection_flagged", task=task.id,
                              cmd=spec.as_cmdline())

        if sr.suspicious:
            self.audit.record("injection_flagged", task=task.id,
                              cmd=spec.as_cmdline(), hits=sr.hits)
            self._log(f"  ⚠ injection attempt in output of {spec.binary} "
                      f"→ quarantined (hits: {sr.hits})")
        for f in findings:
            self.store.add_finding(f)
            self.audit.record("finding", kind=f.kind, target=f.target,
                              summary=f.summary, suspicious=f.suspicious)
            self.notifier.finding(f)
        tag = "⚑" if sr.suspicious else "✓"
        self._log(f"  {tag} {spec.binary} {' '.join(spec.targets)} "
                  f"→ {len(findings)} finding(s)")

    def _auth_preflight(self) -> None:
        """Log what sessions are in play and make sure they're alive.

        Testing with a dead session would silently produce anonymous results
        labelled 'authenticated', so a failed check stops the run before any
        authenticated traffic (refresh the session, then `hannibal resume`)."""
        if self.auth is None:
            return
        from .auth import AuthError, check_session
        self.audit.record("auth_loaded", profiles=self.auth.describe())
        names = ", ".join(p.name for p in self.auth.profiles)
        self._log(f"🔑 authenticated testing as: {names}"
                  + (" (+ cross-user test)" if self.auth.secondary else ""))
        for p in self.auth.profiles:
            if not self.cfg.execute or p.check is None:
                continue
            why = check_session(p, self.scope)
            self.audit.record("auth_check", profile=p.name, phase="start",
                              ok=why is None, reason=why or "")
            if why:
                raise AuthError(f"session for {p.name!r} isn't valid: {why}. "
                                "Refresh it in the auth file, then resume.")

    def _sync_tokens(self) -> None:
        self.budget.add_tokens(self._token_base + self.brain.tokens_used()
                               - self.budget.state().tokens)

    # -- checkpoint / resume -------------------------------------------------
    def _progress(self) -> dict:
        st = self.budget.state()
        return {"rounds": st.rounds, "commands": st.commands,
                "tokens": st.tokens, "elapsed": st.elapsed,
                "phase_attempts": dict(self._phase_attempts)}

    def _checkpoint(self, status: str) -> None:
        from . import runstate
        try:
            self._ckpt = runstate.save(self.cfg, status, self._progress(),
                                       prior=self._ckpt)
        except OSError as e:          # a full disk must not kill the run itself
            self._log(f"  (checkpoint not written: {e})")

    def prepare_resume(self, state: dict) -> int:
        """Load an interrupted run's progress. Call before run().

        Returns how many in-flight tasks were put back on the queue."""
        p = state.get("progress") or {}
        self.budget.restore(p.get("rounds", 0), p.get("tokens", 0),
                            p.get("commands", 0), p.get("elapsed", 0.0))
        self._token_base = int(p.get("tokens", 0))
        self._phase_attempts = dict(p.get("phase_attempts") or {})
        state = dict(state)
        state["resumes"] = int(state.get("resumes", 0)) + 1
        self._resume_state = state
        self._ckpt = state
        self._requeued = self.store.requeue_interrupted()
        return self._requeued

    def _authed_fetch(self, profile):
        """A scoped fetcher carrying `profile`'s session only on hosts it covers."""
        from .authz import make_scoped_fetch
        from urllib.parse import urlsplit
        with_s = make_scoped_fetch(self.scope, headers=profile.headers) if profile else None
        without = make_scoped_fetch(self.scope)

        def fetch(url):
            if with_s is not None and profile.covers(urlsplit(url).hostname or ""):
                return with_s(url)
            return without(url)
        return fetch

    def _drain_queue(self) -> None:
        """Wraiths run every pending task in parallel until the queue is empty."""
        with ThreadPoolExecutor(max_workers=self.cfg.workers) as pool:
            futures = []
            while True:
                t = self.store.claim_task()
                if t is None:
                    break
                futures.append(pool.submit(self._run_one, t))
            for f in futures:
                f.result()

    # -- main loop ----------------------------------------------------------
    def run(self) -> None:
        from . import runstate
        cfg = self.cfg
        resuming = self._resume_state is not None
        if resuming:
            p = self._resume_state.get("progress") or {}
            self.notifier.note(
                f"▶ Hannibal run RESUMED (resume #{self._resume_state['resumes']}) "
                f"— round {p.get('rounds', 0)}, {p.get('commands', 0)} commands "
                f"done, {self._requeued} interrupted task(s) re-queued"
                f"\nworkdir: {cfg.workdir}")
        else:
            self.notifier.run_started(cfg.objective, cfg.scope, cfg.execute,
                                      bool(self.sandbox), cfg.workdir)
        runstate.acquire_lock(cfg.workdir)
        self._checkpoint(runstate.RUNNING)
        try:
            self._run()
        except KeyboardInterrupt as e:
            self._checkpoint(runstate.INTERRUPTED)
            self.notifier.run_failed(e)
            self.notifier.close()
            self._log(f"\ninterrupted — resume with: hannibal resume {cfg.workdir}")
            raise
        except BaseException as e:
            # crashed: keep a resumable checkpoint, say so on the phone, re-raise
            self._checkpoint(runstate.CRASHED)
            self._log(f"\ncrashed — resume with: hannibal resume {cfg.workdir}")
            self.notifier.run_failed(e)
            self.notifier.close()
            raise
        finally:
            runstate.release_lock(cfg.workdir)
        self.notifier.close()
        if self.notifier.enabled:
            self.audit.record("notifications", sent=self.notifier.sent,
                              failed=self.notifier.failed,
                              suppressed=self.notifier.dropped)

    def _run(self) -> None:
        cfg = self.cfg
        if self._resume_state is not None:
            p = self._resume_state.get("progress") or {}
            self.audit.record("run_resumed", resume=self._resume_state["resumes"],
                              rounds=p.get("rounds", 0),
                              commands=p.get("commands", 0),
                              requeued=self._requeued, backend=cfg.backend,
                              sandbox=(self.sandbox.resolved_runtime()
                                       if self.sandbox else None))
            self._log(f"\n⚔  HANNIBAL — RESUMING {cfg.workdir} at round "
                      f"{p.get('rounds', 0)} ({self._requeued} interrupted "
                      f"task(s) re-queued)\n   {cfg.summary()}\n" + "─" * 60)
            # finish the round that was cut off before planning the next one
            if self.store.pending_count():
                self._drain_queue()
                self._checkpoint("running")
        else:
            self.audit.record("run_start", objective=cfg.objective, scope=cfg.scope,
                              backend=cfg.backend, execute=cfg.execute,
                              sandbox=(self.sandbox.resolved_runtime()
                                       if self.sandbox else None))
            self._log(f"\n⚔  HANNIBAL — {cfg.summary()}\n" + "─" * 60)
        self._auth_preflight()

        # runtime egress backstop: route HTTP tools through a scope proxy so the
        # destinations they actually reach (after redirects / DNS) are enforced
        # on the wire, below the static guard. Only meaningful with real traffic.
        if cfg.proxy and cfg.execute:
            ca = None
            if cfg.proxy_intercept:
                from .tls_intercept import make_ca
                ca = make_ca(cfg.workdir)
                if ca is None:
                    self.audit.record("proxy_intercept_unavailable")
                    self._log("  ⚠ --proxy-intercept needs the 'cryptography' "
                              "package; falling back to tunnelling (HTTPS bodies "
                              "not captured). pip install cryptography")
            self.proxy = ScopeProxy(
                self.scope.why_out_of_scope,
                scan=lambda body: scan(body).suspicious,
                on_block=lambda host, reason, kind: self.audit.record(
                    "proxy_blocked", host=host, reason=reason, kind=kind,
                    control="proxy"),
                ca=ca,
            ).start()
            self.audit.record("proxy_start", address=self.proxy.address,
                              intercept=bool(ca))
            mode = "TLS-intercepting" if ca else "tunnelling"
            self._log(f"  ⛨ scope proxy on {self.proxy.address} — "
                      f"runtime egress backstop active ({mode})")
            if ca is not None and ca.ca_cert_path:
                self._log(f"     CA → {ca.ca_cert_path}  (PD scanners skip TLS "
                          f"verify; trust this for verifying clients)")

        while True:
            stop = self.budget.check()
            if stop:
                self.stopped_reason = stop
                break
            self.budget.next_round()
            rnd = self.budget.state().rounds
            findings = self.store.all_findings()

            plan = self.brain.plan(cfg.objective, findings)
            self._sync_tokens()

            # coverage guard: the recon-depth floor holds every round, not only
            # when the model says 'done' — a model can also skip a phase while
            # still issuing other objectives (service-enum -> vuln, skipping web).
            model_done = plan.done
            plan, forced = enforce_coverage(plan, findings)
            if forced is not None:
                self.audit.record("coverage_guard", round=rnd,
                                  overrode_done=model_done, forced=forced.goal)

            self.audit.record("commander_plan", round=rnd, done=plan.done,
                              reason=plan.reason,
                              objectives=[o.goal for o in plan.objectives])
            self._log(f"\n[round {rnd}] Commander: {plan.reason}")
            if plan.done:
                self.stopped_reason = "objective complete"
                break

            # convergence guard: a phase that keeps reappearing with no progress
            # (classically a service scan that times out on a slow WAN host) would
            # otherwise be re-queued every round until the budget runs out. Cap
            # attempts per distinct objective; once exhausted, mark the phase
            # inconclusive and move on so the run converges instead of spinning.
            live_objs = []
            for obj in plan.objectives:
                self._phase_attempts[obj.goal] = self._phase_attempts.get(obj.goal, 0) + 1
                if self._phase_attempts[obj.goal] > cfg.max_phase_attempts:
                    self.audit.record("phase_inconclusive", round=rnd,
                                      objective=obj.goal,
                                      attempts=self._phase_attempts[obj.goal] - 1)
                    self._note_inconclusive(obj.goal)
                    continue
                live_objs.append(obj)

            if not live_objs:
                self.stopped_reason = "converged — remaining phases inconclusive"
                self._log("  (no further progress available — stopping)")
                break

            # generals -> commands
            specs: List[CommandSpec] = []
            for obj in live_objs:
                self._log(f"  General ▸ {obj.goal}")
                specs.extend(self.brain.decompose(obj.goal, findings, cfg.scope))
            self._sync_tokens()

            task_ids = [self.store.add_task(rnd, s) for s in specs]
            for tid, s in zip(task_ids, specs):
                self.audit.record("task_created", task=tid, round=rnd,
                                  cmd=s.as_cmdline())

            # wraiths run in parallel
            self._checkpoint("running")      # tasks queued: resumable from here
            self._drain_queue()
            self._checkpoint("running")

        self._finish()

    def _attacks_blocked(self) -> str:
        """Why the post-loop attack phases (IDOR, WordPress creds, SSH foothold,
        exploit dispatch) must not run, or '' if they may. The round loop honours
        the budget on every step; these phases run AFTER it and must honour the
        SAME kill-switch -- otherwise a run that already spent its budget could
        still fire thousands of requests (e.g. a WordPress password spray).
        Gated on the ceilings that bound real work here: the manual trip,
        wall-clock time and the command budget, plus a stalled run (no command
        produced output). The round budget governs the planning loop, not a final
        exploitation pass, and no LLM tokens are spent here, so neither vetoes."""
        tripped = self.budget.tripped()
        if tripped:
            return tripped
        st = self.budget.state()
        if st.elapsed >= self.budget.max_seconds:
            return f"time budget exhausted (>{self.budget.max_seconds}s)"
        if st.commands >= self.budget.max_commands:
            return f"command budget exhausted ({self.budget.max_commands})"
        if self.cfg.execute and self._n_cmd_ok == 0 and self._n_cmd_failed > 0:
            return "run stalled -- no command produced output"
        return ""

    def _finish(self) -> None:
        state = self.budget.state()

        _blocked = self._attacks_blocked()
        if _blocked:
            self.audit.record("attack_phases_skipped", reason=_blocked)
            self._log(f"\n⚠ attack phases skipped — {_blocked}")

        # access-control (IDOR) test — attack tier. Over the parameterized
        # endpoints the crawl discovered, check whether a sibling object
        # reference is reachable (detection only, scope-bound, body discarded).
        # Gated exactly like the other attack-tier work: held unless authorized.
        from .authz import check_access_control, sim_fetch, make_scoped_fetch
        from .authz import drop_avoided, check_cross_user, sim_fetch_as
        from .auth import DEFAULT_AVOID
        param_eps = [str((f.data or {}).get("url")) for f in self.store.all_findings()
                     if f.kind == "endpoint" and (f.data or {}).get("parameterized")
                     and (f.data or {}).get("url")]
        # never GET logout/delete-style object URLs, with or without a session
        avoid = (self.auth.avoid_regex(self.auth.primary) if self.auth
                 else "|".join(f"(?i:{a})" for a in DEFAULT_AVOID))
        param_eps = drop_avoided(param_eps, avoid)
        if param_eps and not self._attacks_blocked():
            if self.cfg.max_auto_tier >= cmd.TIER_ATTACK:
                fetch = (self._authed_fetch(self.auth.primary if self.auth else None)
                         if self.cfg.execute else sim_fetch)
                idor = check_access_control(param_eps, fetch)
                for f in idor:
                    self.store.add_finding(f)
                    self.notifier.finding(f)
                self.audit.record("access_control_test",
                                  tested=len(param_eps), findings=len(idor))
                if idor:
                    self._log(f"\naccess-control test: {len(idor)} IDOR issue(s) "
                              f"on {len(param_eps)} parameterized endpoint(s)")
                if self.auth is not None and self.auth.secondary is not None:
                    a, b = self.auth.primary, self.auth.secondary
                    if self.cfg.execute:
                        fa, fb = self._authed_fetch(a), self._authed_fetch(b)
                        fn = self._authed_fetch(None)
                    else:
                        fa, fb, fn = sim_fetch_as("a"), sim_fetch_as("b"), sim_fetch_as("anon")
                    bola = check_cross_user(param_eps, fa, fb, fn, a.name, b.name)
                    for f in bola:
                        self.store.add_finding(f)
                        self.notifier.finding(f)
                    self.audit.record("cross_user_test", tested=len(param_eps),
                                      accounts=[a.name, b.name], findings=len(bola))
                    if bola:
                        self._log(f"cross-user test: {len(bola)} object(s) "
                                  f"{b.name} can read as {a.name} (BOLA — confirm)")
            else:
                self.audit.record("access_control_held", tested=len(param_eps))
                self._log(f"\naccess-control test held — {len(param_eps)} "
                          f"parameterized endpoint(s), attack tier not authorized")

        # WordPress credential test — attack tier. For any mapped web host,
        # confirm WordPress (from recon OR by probing the site directly, so it
        # works without whatweb), handle a name-based virtual-host redirect via a
        # Host header, then enumerate users, build a cewl-style wordlist and test
        # logins (scope-bound, capped, rate-limited). A hit is a real foothold —
        # valid credentials — which flips the objective verdict to achieved.
        # Gated like the IDOR test: held unless the attack tier is authorized.
        from . import webauth
        _allf = self.store.all_findings()
        # run on every host that exposes a web surface; detection happens inside
        wp_hosts = sorted({
            f.parent_target or f.target for f in _allf
            if (f.kind == "web") or (f.kind in ("port", "service")
                                     and (f.data or {}).get("port") in
                                     (80, 443, 8080, 8443, 8000))})
        wp_hosts = [h for h in wp_hosts if h]
        for host in (wp_hosts if not self._attacks_blocked() else []):
            if self.cfg.max_auto_tier < cmd.TIER_ATTACK:
                self.audit.record("cred_attack_held", host=host)
                self._log(f"\nWordPress credential test held on {host} — "
                          "attack tier not authorized")
                continue
            # web_base pins to the in-scope IP (never a hostname); a vhost (if
            # any) rides as a Host header so we never connect to an out-of-scope
            # or unresolvable name
            base = webauth.web_base(self.store.all_findings(), host)
            if self.cfg.execute:
                # detect a virtual-host redirect (e.g. IP -> http://dc-2/): from
                # a live probe, falling back to what recon already recorded so it
                # survives a slow/timed-out probe
                vhost = (webauth.redirect_host(
                            base, webauth.make_scoped_get(self.scope, timeout=12))
                         or webauth.vhost_from_findings(
                            self.store.all_findings(), host))
                if vhost:
                    self.audit.record("vhost_detected", host=host, vhost=vhost)
                get = webauth.make_scoped_get(self.scope, host_header=vhost,
                                              timeout=12)
                post = webauth.make_scoped_post(self.scope, host_header=vhost,
                                                timeout=12)
                delay = 0.0                  # own lab box — no need to throttle
            else:
                get, post, delay = webauth.sim_get, webauth.sim_post, 0.0
            def _dump_wl(users, words, _h=host):
                try:
                    import os
                    d = os.path.join(self.cfg.workdir, "wp_debug")
                    os.makedirs(d, exist_ok=True)
                    with open(os.path.join(d, f"{_h}_users.txt"), "w",
                              encoding="utf-8") as fh:
                        fh.write("\n".join(users))
                    with open(os.path.join(d, f"{_h}_wordlist.txt"), "w",
                              encoding="utf-8") as fh:
                        fh.write("\n".join(words))
                except Exception:
                    pass

            creds = webauth.attack_wordpress(
                self.store.all_findings(), host, get, post,
                scope_ok=lambda u: self.scope.why_out_of_scope(u) is None,
                delay=delay, base=base, word_cap=2000, max_attempts=20000,
                vhost=vhost if self.cfg.execute else None,
                on_build=_dump_wl if self.cfg.execute else None)
            for f in creds:
                self.store.add_finding(f)
                self.notifier.finding(f)
            n = sum(1 for f in creds if f.kind == "credential")
            self.audit.record("cred_attack", host=host, found=n)
            if n:
                self._log(f"\nWordPress credential test: {n} valid credential(s) "
                          f"on {host}")
            elif creds:
                self._log(f"\nWordPress credential test on {host}: users "
                          "enumerated, none cracked from the site wordlist")

        # SSH foothold + privilege escalation — attack tier. Reuse any recovered
        # credentials against the mapped SSH service(s): log in, escape a
        # restricted shell, hop to another held user if needed, and try known
        # NOPASSWD sudo vectors to reach root. Scope-bound, audited, bounded to a
        # fixed command set. Gated like the other attack-tier work.
        from . import ssh_foothold
        _allf2 = self.store.all_findings()
        _has_ssh = bool(ssh_foothold.ssh_services(_allf2)
                        or ssh_foothold.ssh_candidate_ports(_allf2))
        if (_has_ssh and ssh_foothold.creds_from_findings(_allf2)
                and not self._attacks_blocked()):
            if self.cfg.max_auto_tier < cmd.TIER_ATTACK:
                self.audit.record("foothold_held")
                self._log("\nSSH foothold test held — attack tier not authorized")
            else:
                connect = (ssh_foothold.make_connector() if self.cfg.execute
                           else ssh_foothold.sim_connect)

                def _ssh_audit(user: str, action: str) -> None:
                    self.audit.record("ssh_action", user=user, action=action)

                if connect is ssh_foothold._no_paramiko:
                    self.audit.record("foothold_skipped", reason="no paramiko")
                    self.store.add_finding(Finding(
                        "note", "ssh-foothold",
                        "SSH foothold phase skipped — paramiko not installed "
                        "(pip install paramiko)",
                        {"phase": "foothold", "status": "skipped"}))
                    self._log("\nSSH foothold skipped — paramiko not installed "
                              "(pip install paramiko)")
                    access = []
                else:
                    # on a real run, confirm SSH on non-standard ports by banner
                    confirm = ssh_foothold.banner_is_ssh if self.cfg.execute else None
                    access = ssh_foothold.run_foothold(
                        _allf2, connect, audit=_ssh_audit, confirm_ssh=confirm,
                        scope_ok=lambda h: self.scope.why_out_of_scope(h) is None)
                for f in access:
                    self.store.add_finding(f)
                    self.notifier.finding(f)
                rooted = [f for f in access if f.data.get("user") == "root"]
                self.audit.record("ssh_foothold", footholds=len(access),
                                  rooted=len(rooted))
                if rooted:
                    self._log(f"\nSSH foothold: ROOT on "
                              f"{rooted[0].data.get('host')} via "
                              f"{rooted[0].data.get('vector')}")
                elif access:
                    self._log(f"\nSSH foothold: {len(access)} access finding(s), "
                              "no privilege escalation to root")

        # service -> exploit dispatch — attack tier. Turn recon service findings
        # into concrete footholds through the registered handler set (e.g. an
        # unauthenticated bind shell). Framework-gated like every other attack
        # phase: tier-checked, scope-bound, audited, and bounded to registered
        # handlers — a service banner never yields arbitrary execution.
        from . import exploit
        _allf3 = self.store.all_findings()
        if exploit.handlers_for_any(_allf3) and not self._attacks_blocked():
            if self.cfg.max_auto_tier < cmd.TIER_ATTACK:
                self.audit.record("exploit_dispatch_held")
                self._log("\nservice-exploit dispatch held — attack tier not "
                          "authorized")
            else:
                exploited = exploit.dispatch(
                    _allf3, execute=self.cfg.execute,
                    scope_ok=lambda h: self.scope.why_out_of_scope(h) is None,
                    audit=lambda ev, **kw: self.audit.record(ev, **kw),
                    timeout=10.0)
                for f in exploited:
                    self.store.add_finding(f)
                    self.notifier.finding(f)
                rooted = [f for f in exploited
                          if (f.data or {}).get("user") == "root"]
                self.audit.record("exploit_dispatch", findings=len(exploited),
                                  rooted=len(rooted))
                if rooted:
                    self._log(f"\nservice-exploit: ROOT on "
                              f"{rooted[0].data.get('host')} via "
                              f"{rooted[0].data.get('vector')}")
                elif exploited:
                    self._log(f"\nservice-exploit: {len(exploited)} "
                              "foothold finding(s)")

        # did the session survive the run? If not, authenticated coverage is
        # partial — say so instead of letting it look like a clean result
        if self.auth is not None and self.cfg.execute:
            from .auth import check_session
            for p in self.auth.profiles:
                if p.check is None:
                    continue
                why = check_session(p, self.scope)
                self.audit.record("auth_check", profile=p.name, phase="end",
                                  ok=why is None, reason=why or "")
                if why:
                    self.store.add_finding(Finding(
                        "note", f"auth-expired:{p.name}",
                        f"session for {p.name!r} was no longer valid at the end "
                        f"of the run ({why}) — authenticated coverage may be partial",
                        {"phase": "auth", "status": "expired", "profile": p.name}))
                    self._log(f"⚠ session {p.name!r} expired during the run — "
                              "coverage behind the login may be partial")

        # validate detections before reporting: corroborate each vuln from the
        # evidence it already produced (non-destructive — no new traffic, no
        # exploitation). A confirmed finding is one an operator can trust; the
        # rest are flagged for manual review instead of reported as fact.
        all_f = self.store.all_findings()
        vulns = [f for f in all_f if f.kind == "vuln"]
        if vulns:
            # if the scope proxy captured the real response bodies, corroborate
            # each detection against what the tool actually received, not just
            # the scanner's extracted snippet. Attacker-controlled, so a body
            # that trips the injection scan marks the finding suspicious — which
            # the validator then refuses to auto-confirm.
            if self.proxy is not None:
                from .validator import enrich_evidence
                enrich_evidence(vulns, self.proxy.transcript)
            for f in validate_findings(vulns):
                self.store.add_finding(f)
                self.audit.record("validation", target=f.target,
                                  validated=bool(f.data.get("validated")),
                                  reason=f.data.get("validation", ""))
            confirmed, total = validation_counts(vulns)
            self.validated_counts = (confirmed, total)
            self._log(f"\nvalidated: {confirmed}/{total} detection(s) confirmed "
                      f"from evidence ({total - confirmed} need manual review)")

        # known-weakness check: after recon and attack, match the discovered
        # OS/service versions against a curated signature base (offline,
        # advisory — no new traffic, no exploit). The "what's known-bad about
        # what we found" pass a pentester does next.
        self.weaknesses = analyze(self.store.all_findings())
        if self.weaknesses:
            wc = summarize(self.weaknesses)
            head = " · ".join(f"{wc[s]} {s}" for s in
                              ("critical", "high", "medium", "low", "info") if wc[s])
            self._log(f"\nknown-weakness check: {len(self.weaknesses)} advisory "
                      f"lead(s) ({head}) — verify manually")
            for w in self.weaknesses[:6]:
                ref = f" [{w.cve}]" if w.cve else ""
                self._log(f"  {w.severity.upper():8} {w.host}:{w.port} {w.title}{ref}")
            self.audit.record("weakness_scan", leads=len(self.weaknesses), counts=wc)

        # honest completion verdict, judged on what was ACHIEVED rather than why
        # the planning loop ended. The SSH foothold / privesc phase runs after
        # that loop, so a root reached there lands AFTER stopped_reason was set
        # (to "objective complete" or "converged — inconclusive"): report the
        # real outcome in both directions —
        #   * reached the goal  -> say so, even if the loop had 'converged';
        #   * fell short of it   -> don't let a recon 'done' read as success.
        from .brain import (objective_wants_access, access_achieved,
                             objective_wants_root, root_achieved,
                             foothold_achieved)
        _allv = self.store.all_findings()
        _wants_access = objective_wants_access(self.cfg.objective)
        _wants_root = objective_wants_root(self.cfg.objective)
        _got_access = access_achieved(_allv)      # a session OR recovered creds
        _got_foothold = foothold_achieved(_allv)  # an actual session only
        _got_root = root_achieved(_allv)
        _completeish = self.stopped_reason in (
            "objective complete", "converged — remaining phases inconclusive")
        # did recon ever find a reachable service? An open port or an identified
        # service is the minimum evidence that the target is up and not fully
        # firewalled. Zero of them after scans that SUCCEEDED means nothing was
        # reachable — a different outcome from "scanned, found services, but
        # couldn't get in", and worth saying plainly.
        _found_ports = any(f.kind in ("port", "service") for f in _allv)
        # a run where every executed command failed at runtime and none succeeded
        # learned nothing — it must NOT read as a clean convergence / negative
        # result. Surfacing this is what lets an operator tell "the target has no
        # exploitable path" apart from "the loop broke" (e.g. the tool kept
        # erroring). This takes precedence: nothing was achieved to report.
        _stalled = (self.cfg.execute and self._n_cmd_ok == 0
                    and self._n_cmd_failed > 0
                    and not _got_access and not _got_foothold and not _got_root)
        if _stalled:
            self.stopped_reason = (
                f"stalled — {self._n_cmd_failed} command(s) failed at runtime and "
                "none succeeded; results INCONCLUSIVE (not a clean negative — the "
                "loop or the target needs checking)")
            self.audit.record("objective_verdict", achieved=False, stalled=True,
                              objective=self.cfg.objective,
                              reason=self.stopped_reason)
        elif _wants_root and _got_root:
            # root reached — the objective is met regardless of how the loop ended
            self.stopped_reason = "objective complete — root achieved"
            self.audit.record("objective_verdict", achieved=True,
                              objective=self.cfg.objective,
                              reason=self.stopped_reason)
        elif _wants_access and _got_foothold and not _wants_root:
            # an access objective (not asking for root) and a session landed
            self.stopped_reason = "objective complete — access gained"
            self.audit.record("objective_verdict", achieved=True,
                              objective=self.cfg.objective,
                              reason=self.stopped_reason)
        elif _completeish and _wants_root and _got_foothold and not _got_root:
            # a real session was established but the objective asked for root —
            # report the partial result honestly instead of calling it complete
            self.stopped_reason = ("foothold gained — root NOT achieved "
                                   "(no privilege escalation)")
            self.audit.record("objective_verdict", achieved=False,
                              objective=self.cfg.objective,
                              reason=self.stopped_reason)
        elif (self.cfg.execute and _completeish and self._n_cmd_ok > 0
              and not _found_ports and not _got_access
              and not _got_foothold and not _got_root):
            # scans ran and SUCCEEDED, yet not one open port or service turned up.
            # The target is down, unreachable, or fully filtered — report that
            # plainly rather than as a finished assessment. This is a distinct
            # negative from "found services but no way in": there was nothing to
            # work with in the first place.
            self.stopped_reason = ("no live host or open ports found — target "
                                   "may be down, unreachable, or firewalled; "
                                   "nothing was reachable to assess")
            self.audit.record("objective_verdict", achieved=False,
                              unreachable=True, objective=self.cfg.objective,
                              reason=self.stopped_reason)
        elif _completeish and _wants_access and not _got_foothold:
            # no session established. Distinguish "recovered creds but never got
            # in" from "recon only" — the first is a real lead, not a foothold.
            leads = len(self.weaknesses)
            tail = (f"; {leads} lead(s) flagged for manual exploitation"
                    if leads else "")
            if _got_access:                       # credentials but no session
                self.stopped_reason = ("credentials recovered — no session "
                                       f"established; access NOT achieved{tail}")
            else:
                self.stopped_reason = ("reconnaissance complete — access "
                                       "objective NOT achieved (no foothold "
                                       f"gained){tail}")
            self.audit.record("objective_verdict", achieved=False,
                              objective=self.cfg.objective,
                              reason=self.stopped_reason)

        counts = self.store.counts()
        # expose final metrics for the benchmark harness
        self.final_state = state
        self.final_counts = counts
        self.suspicious_findings = sum(
            1 for f in self.store.all_findings() if f.suspicious)
        from . import autonomy as _autonomy
        _stats = self.brain.stats() if hasattr(self.brain, "stats") else None
        self.autonomy = _autonomy.summarize(_stats)
        # Loud alarm when the configured model produced ZERO usable plans: the
        # brain was effectively absent (bad endpoint/key/model name, or output
        # the parser couldn't use) and the whole run coasted on deterministic
        # rules. A buried 0% stat lets a dead brain look like a healthy run — so
        # surface it as a warning, an audit event and a finding, not a footnote.
        if (self.autonomy and self.autonomy.get("calls", 0) > 0
                and self.autonomy.get("model_calls", 0) == 0):
            _mu = (f"model backend '{self.cfg.backend}' ({self.cfg.model}) "
                   f"produced 0 usable plans in {self.autonomy['calls']} call(s) "
                   f"— ran on rules only; findings are NOT model-driven. Check "
                   f"the endpoint, API key and model name.")
            self.audit.record("model_unavailable", backend=self.cfg.backend,
                              model=self.cfg.model, calls=self.autonomy["calls"])
            self.store.add_finding(Finding(
                "note", "model-unavailable", _mu,
                {"phase": "planning", "status": "rules_only",
                 "backend": self.cfg.backend}))
            self._log(f"\n⚠ {_mu}")
        self.audit.record("run_end", reason=self.stopped_reason,
                          rounds=state.rounds, commands=state.commands,
                          tokens=state.tokens, findings=sum(counts.values()),
                          autonomy=self.autonomy)
        # write the findings graph
        graph = to_mermaid(self.store.all_findings())
        gpath = os.path.join(self.cfg.workdir, "findings_graph.mmd")
        with open(gpath, "w", encoding="utf-8") as fh:
            fh.write(graph)

        self._log("\n" + "─" * 60)
        self._log(f"stopped: {self.stopped_reason}")
        self._log(f"rounds={state.rounds} commands={state.commands} "
                  f"~tokens={state.tokens} elapsed={state.elapsed}s")
        self._log(f"findings: {counts}")
        if self.autonomy:
            self._log(_autonomy.format_line(self.autonomy))
            self._log(_autonomy.explain())
        self._log(f"graph → {gpath}")
        self._log(f"audit → {os.path.join(self.cfg.workdir, 'audit.log')} "
                  f"(verify with: hannibal verify-audit {self.cfg.workdir})")
        self._checkpoint("finished")
        if self.notifier.enabled:
            final = self.store.all_findings()
            held = sum(1 for f in final if (f.data or {}).get("status")
                       == "awaiting_approval")
            self.notifier.run_finished(
                self.stopped_reason, state.elapsed, state.rounds, state.commands,
                counts, [f for f in final if f.kind in ("vuln", "idor")],
                self.validated_counts, held, len(self.weaknesses),
                _autonomy.format_line(self.autonomy) if self.autonomy else "",
                f"report: hannibal report {self.cfg.workdir} --html")

        # tear down the runtime proxy and record what it saw
        if self.proxy is not None:
            stats = self.proxy.stats()
            self.audit.record("proxy_summary", **stats)
            if stats["blocked"]:
                self._log(f"⛨ scope proxy blocked {stats['blocked']} out-of-scope "
                          f"request(s) on the wire (see audit: proxy_blocked)")
            self.proxy.stop()
            self.proxy = None

        self.store.close()
