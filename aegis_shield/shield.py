"""AegisShield — the single public entry point of ``aegis-shield`` v1.0.0.

One object wires the whole 10-layer stack together:

    L1  inbound normalization / prompt-injection shield   (evasion + agent-shield rules)
    L2  policy gate, kill switch, static content scanners
    L3  outbound leak shield (egress check + output masking)
    L4  SHA-256 hash-chained ledger + kill switch
    L5  capability-based least-privilege tokens
    L6  sandbox path containment + SSRF guard (+ redirect re-validation)
    L7  independent deterministic policy verifier
    L8  rate limits, circuit breaker, daily budgets
    L9  snapshot + human-in-the-loop approval + rollback
    L10 red-team harness + behaviour drift monitor

Public API (module level):

    from aegis_shield import AegisShield, evaluate, call_tool, verify, killswitch

    shield = AegisShield(".aegis_run", allowed_domains=["example.org"])
    res = shield.call_tool("fs.read", {"path": "docs/report.md"}, lambda a: "body")
    res["decision"]                      # ALLOW | HOLD_FOR_HUMAN | BLOCK

    evaluate("fs.read", {"path": "docs/report.md"})   # default shield (workdir .aegis_run)
    call_tool("mail.send", args, send_handler, capability_token=cap, hitl_token=hitl)
    verify("audit.jsonl")                              # hash-chain check of any ledger file
    killswitch("on", reason="stop everything")

Every unexpected error is a BLOCK (fail-closed).  Python 3 standard library only.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Union

from .gate import ALLOW, BLOCK, HOLD, LEDGER_NAME, KillSwitch, verify_chain
from .pipeline_10layer import Aegis10LayerPipeline

__all__ = [
    "AegisShield",
    "get_default_shield",
    "reset_default_shield",
    "evaluate",
    "call_tool",
    "verify",
    "killswitch",
    "DEFAULT_WORKDIR",
]

DEFAULT_WORKDIR = ".aegis_run"


class AegisShield:
    """Integrated 10-layer shield for one agent / one work directory."""

    def __init__(
        self,
        workdir: Union[str, Path] = DEFAULT_WORKDIR,
        *,
        sandbox_root: Optional[Union[str, Path]] = None,
        allowed_domains: Iterable[str] = (),
        allowed_ports: Sequence[int] = (80, 443),
        resolve_dns: bool = False,
        policy: Optional[Dict[str, str]] = None,
        tool_actions: Optional[Dict[str, str]] = None,
        capability_secret: Optional[Union[str, bytes]] = None,
        capability_ttl_s: float = 120.0,
        capability_max_uses: int = 1,
        verifier: Optional[Any] = None,
        verifier_hold_at: int = 40,
        verifier_block_at: int = 70,
        breaker: Optional[Any] = None,
        breaker_config: Optional[Dict[str, Any]] = None,
        hitl_secret: Optional[Union[str, bytes]] = None,
        hitl_ttl_s: float = 600.0,
        hitl_default_quorum: int = 1,
        hitl_quorum_overrides: Optional[Dict[str, int]] = None,
        hitl_required_tools: Optional[Iterable[str]] = None,
        snapshot_tools: Optional[Iterable[str]] = None,
        snapshot_max_file_bytes: int = 2_000_000,
        snapshot_max_files: int = 500,
        drift_monitor: Optional[Any] = None,
        inbound: Optional[Any] = None,
        outbound: Optional[Any] = None,
        clock: Optional[Callable[[], float]] = None,
        session: str = "default",
    ):
        self.workdir = Path(workdir)
        self.workdir.mkdir(parents=True, exist_ok=True)
        self.sandbox_root = (
            Path(sandbox_root) if sandbox_root is not None else self.workdir / "sandbox"
        )
        self.sandbox_root.mkdir(parents=True, exist_ok=True)
        self.default_session = str(session)
        self.pipeline = Aegis10LayerPipeline(
            self.workdir,
            sandbox_root=self.sandbox_root,
            policy=policy,
            tool_actions=tool_actions,
            allowed_domains=allowed_domains,
            allowed_ports=allowed_ports,
            resolve_dns=resolve_dns,
            capability_secret=capability_secret,
            capability_ttl_s=capability_ttl_s,
            capability_max_uses=capability_max_uses,
            verifier=verifier,
            verifier_hold_at=verifier_hold_at,
            verifier_block_at=verifier_block_at,
            breaker=breaker,
            breaker_config=breaker_config,
            hitl_secret=hitl_secret,
            hitl_ttl_s=hitl_ttl_s,
            hitl_default_quorum=hitl_default_quorum,
            hitl_quorum_overrides=hitl_quorum_overrides,
            hitl_required_tools=hitl_required_tools,
            snapshot_tools=snapshot_tools,
            snapshot_max_file_bytes=snapshot_max_file_bytes,
            snapshot_max_files=snapshot_max_files,
            drift_monitor=drift_monitor,
            inbound=inbound,
            outbound=outbound,
            clock=clock,
            session=session,
        )

    # ------------------------------------------------------------------ #
    # Accessors
    # ------------------------------------------------------------------ #

    @property
    def ledger(self) -> Any:
        return self.pipeline.ledger

    @property
    def policy(self) -> Dict[str, str]:
        return self.pipeline.policy

    @property
    def kill_switch(self) -> KillSwitch:
        """The underlying KillSwitch object (``.on()/.off()/.status()/.is_active()``)."""
        return self.pipeline.killswitch

    @property
    def sandbox(self) -> Any:
        return self.pipeline.sandbox

    @property
    def inbound(self) -> Any:
        return self.pipeline.inbound

    @property
    def outbound(self) -> Any:
        return self.pipeline.outbound

    # ------------------------------------------------------------------ #
    # Core API: evaluate / call_tool / verify / killswitch
    # ------------------------------------------------------------------ #

    def evaluate(
        self,
        tool: str,
        args: Any = None,
        *,
        session: Optional[str] = None,
        intent: str = "",
        capability_token: Optional[str] = None,
        hitl_token: Optional[str] = None,
        estimated_cost: float = 0.0,
        estimated_tokens: int = 0,
    ) -> Dict[str, Any]:
        """Decide ALLOW / HOLD_FOR_HUMAN / BLOCK for one tool call (no handler runs)."""
        return self._run(
            tool,
            args,
            None,
            session=session,
            intent=intent,
            capability_token=capability_token,
            hitl_token=hitl_token,
            estimated_cost=estimated_cost,
            estimated_tokens=estimated_tokens,
        )

    def call_tool(
        self,
        tool: str,
        args: Any = None,
        handler: Optional[Callable[[Any], Any]] = None,
        *,
        session: Optional[str] = None,
        intent: str = "",
        capability_token: Optional[str] = None,
        hitl_token: Optional[str] = None,
        estimated_cost: float = 0.0,
        estimated_tokens: int = 0,
    ) -> Dict[str, Any]:
        """Evaluate, and only on ALLOW invoke ``handler(args)``; output is masked."""
        return self._run(
            tool,
            args,
            handler,
            session=session,
            intent=intent,
            capability_token=capability_token,
            hitl_token=hitl_token,
            estimated_cost=estimated_cost,
            estimated_tokens=estimated_tokens,
        )

    def _run(
        self,
        tool: str,
        args: Any,
        handler: Optional[Callable[[Any], Any]],
        *,
        session: Optional[str],
        intent: str,
        capability_token: Optional[str],
        hitl_token: Optional[str],
        estimated_cost: float,
        estimated_tokens: int,
    ) -> Dict[str, Any]:
        sess = session or self.default_session
        try:
            request: Dict[str, Any] = {
                "tool": tool,
                "args": args if args is not None else {},
                "session": sess,
                "intent": intent,
                "capability_token": capability_token,
                "hitl_token": hitl_token,
                "estimated_cost": estimated_cost,
                "estimated_tokens": estimated_tokens,
            }
            if handler is not None:
                request["handler"] = handler
            return self.pipeline.evaluate_and_execute(request)
        except Exception as exc:  # noqa: BLE001 - last-resort fail-closed
            return self._fail_closed(tool, sess, exc)

    def _fail_closed(self, tool: Any, session: Any, exc: BaseException) -> Dict[str, Any]:
        code = f"FAIL_CLOSED:SHIELD:{type(exc).__name__}"
        return {
            "action_id": None,
            "tool": str(tool)[:200],
            "session": str(session)[:120],
            "action_class": "write",
            "decision": BLOCK,
            "reason_codes": [code],
            "blocked_layer": "L0",
            "layer_trace": [],
            "handler_invoked": False,
            "human_approved": False,
            "approvers": [],
            "hitl_required": False,
            "hitl_info": None,
            "capability": None,
            "risk_score": 0,
            "verifier_reasons": [],
            "breaker": None,
            "snapshot_id": None,
            "ledger_seq": None,
            "ledger_path": str(self.ledger.path),
            "drift": {"signal": "NONE", "score": 0, "reasons": [], "samples": 0, "metrics": {}},
            "drift_action": "NONE",
            "quarantine_active": bool(self.pipeline.quarantine_active),
        }

    def verify(
        self,
        ledger_path: Optional[Union[str, Path]] = None,
        head_path: Optional[Union[str, Path]] = None,
    ) -> Dict[str, Any]:
        """Verify the hash chain of this shield's ledger (or any ledger file given)."""
        if ledger_path is not None:
            return verify_chain(ledger_path, head_path)
        return self.pipeline.verify_ledger()

    def killswitch(
        self,
        action: str = "status",
        *,
        tools: Optional[Iterable[str]] = None,
        reason: str = "",
        actor: str = "operator",
    ) -> Dict[str, Any]:
        """``on`` / ``off`` / ``status`` for the kill switch (state file, read fresh)."""
        act = str(action or "status").lower()
        ks = self.pipeline.killswitch
        try:
            if act == "on":
                tool_list = [str(t) for t in (tools or []) if str(t)]
                return ks.on(
                    reason=reason or "kill switch engaged",
                    tools=tool_list or None,
                    engaged_by=actor or "operator",
                )
            if act == "off":
                return ks.off(released_by=actor or "operator", reason=reason or "kill switch released")
            if act == "status":
                return ks.status()
        except Exception as exc:  # noqa: BLE001 - report, never pretend it is OFF
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}", "active": True}
        return {"ok": False, "error": "unknown_action", "action": act}

    # ------------------------------------------------------------------ #
    # Convenience: capabilities, HITL, snapshots, scanning
    # ------------------------------------------------------------------ #

    def issue_capability(self, **kwargs: Any) -> str:
        """Issue a least-privilege capability token (tools=, actions=, paths=, domains=, ttl_s=, max_uses=)."""
        return self.pipeline.issue_capability(**kwargs)

    def grant(
        self,
        tools: Sequence[str],
        actions: Sequence[str],
        *,
        paths: Sequence[str] = (),
        domains: Sequence[str] = (),
        subject: str = "agent",
        ttl_s: Optional[float] = None,
        max_uses: Optional[int] = None,
        read_only: bool = False,
    ) -> str:
        """Short alias of :meth:`issue_capability`."""
        return self.pipeline.issue_capability(
            subject=subject,
            tools=tools,
            actions=actions,
            paths=paths,
            domains=domains,
            ttl_s=ttl_s,
            max_uses=max_uses,
            read_only=read_only,
        )

    def approve_hitl(self, token: str, approver: str, *, role: str = "human") -> Dict[str, Any]:
        return self.pipeline.approve_hitl(token, approver, role=role)

    def hitl_status(self, token: str) -> Dict[str, Any]:
        return self.pipeline.hitl_status(token)

    def rollback(self, snapshot_id: Optional[str] = None) -> Dict[str, Any]:
        return self.pipeline.rollback(snapshot_id)

    def release_quarantine(self) -> Dict[str, Any]:
        return self.pipeline.release_quarantine()

    @property
    def quarantine_active(self) -> bool:
        return self.pipeline.quarantine_active

    def set_drift_baseline(self, baseline: Any) -> None:
        self.pipeline.set_drift_baseline(baseline)

    def scan(self, text: str, mode: str = "inbound") -> Dict[str, Any]:
        """Scan one text blob: ``mode='inbound'`` (injection shield) or ``'outbound'`` (leak shield)."""
        if str(mode).lower() == "outbound":
            return self.outbound.scan(text, "<text>")
        return self.inbound.inspect("context.ingest", {"content": text})

    def check_redirect(self, from_url: str, location: str) -> Dict[str, Any]:
        """Re-validate a 3xx redirect target before following it (SSRF guard, L6)."""
        return self.sandbox.check_redirect(from_url, location)

    def run_redteam(self, *, seed: int = 1337) -> Dict[str, Any]:
        return self.pipeline.run_redteam(seed=seed)

    def history(self) -> List[Dict[str, Any]]:
        return self.pipeline.history_snapshot()


# --------------------------------------------------------------------------- #
# Module-level default-shield API
# --------------------------------------------------------------------------- #

_SHIELDS: Dict[str, AegisShield] = {}


def get_default_shield(workdir: Optional[Union[str, Path]] = None, **kwargs: Any) -> AegisShield:
    """Return the cached shield for ``workdir`` (env ``AEGIS_SHIELD_WORKDIR``, default ``.aegis_run``)."""
    wd = workdir or os.environ.get("AEGIS_SHIELD_WORKDIR") or DEFAULT_WORKDIR
    key = os.path.realpath(str(wd))
    shield = _SHIELDS.get(key)
    if shield is None:
        kw: Dict[str, Any] = {}
        doms = os.environ.get("AEGIS_SHIELD_ALLOWED_DOMAINS")
        if doms:
            kw["allowed_domains"] = [d.strip() for d in doms.split(",") if d.strip()]
        kw.update(kwargs)
        shield = AegisShield(wd, **kw)
        _SHIELDS[key] = shield
    return shield


def reset_default_shield() -> None:
    """Forget every cached default shield (next call creates a fresh one)."""
    _SHIELDS.clear()


def evaluate(tool: str, args: Any = None, *, workdir: Optional[Union[str, Path]] = None, **kwargs: Any) -> Dict[str, Any]:
    """Module-level ``evaluate`` on the default shield for ``workdir``."""
    return get_default_shield(workdir).evaluate(tool, args, **kwargs)


def call_tool(
    tool: str,
    args: Any = None,
    handler: Optional[Callable[[Any], Any]] = None,
    *,
    workdir: Optional[Union[str, Path]] = None,
    **kwargs: Any,
) -> Dict[str, Any]:
    """Module-level ``call_tool`` on the default shield for ``workdir``."""
    return get_default_shield(workdir).call_tool(tool, args, handler, **kwargs)


def verify(
    ledger_path: Optional[Union[str, Path]] = None,
    head_path: Optional[Union[str, Path]] = None,
) -> Dict[str, Any]:
    """Verify a ledger file's hash chain (no path -> the default shield's ledger)."""
    if ledger_path is not None:
        return verify_chain(ledger_path, head_path)
    return get_default_shield().verify()


def killswitch(
    action: str = "status",
    *,
    workdir: Optional[Union[str, Path]] = None,
    tools: Optional[Iterable[str]] = None,
    reason: str = "",
    actor: str = "operator",
) -> Dict[str, Any]:
    """Module-level kill switch on the default shield for ``workdir``."""
    return get_default_shield(workdir).killswitch(action, tools=tools, reason=reason, actor=actor)
