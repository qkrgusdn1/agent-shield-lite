"""Integrated 10-layer pipeline: ``evaluate_and_execute(request)``.

Order of operation (every stage fails closed — any deny stops before the
handler is invoked and is written to the L4 hash-chained ledger):

    L1  inbound normalization / injection shield     (InboundInspector)
    L2  policy gate + kill switch + static scanners  (secrets / sensitive path
        / dangerous command / injection / PII)
    L5  capability token (READ_ONLY by default)      (CapabilityBroker)
    L6  sandbox path containment + SSRF guard        (SandboxGuard)
    L7  independent deterministic policy verifier    (DeterministicRiskVerifier)
    L8  rate limits + circuit breaker + daily budget (CircuitBreaker)
    L9  human-in-the-loop approval + snapshot        (HITLManager / SnapshotManager)
    L3  outbound egress leak check (before side effect) + output masking (after)
    EXECUTE  handler(args)  ← only reached when L1..L9 + L3-egress passed
    L4  SHA-256 hash-chained ledger append           (BlackBoxLedger)
    L10 behavior drift observation -> QUARANTINE / KILL signal

The L10 quarantine pre-check runs before L5 on subsequent calls: while
quarantined, every non-read action is blocked with ``DRIFT_QUARANTINE_ACTIVE``.
A KILL signal engages the existing L4 kill switch.

Raw arguments and raw tool output are never written to the ledger — only
SHA-256 hashes, reason codes and a compact per-layer trace.
"""

from __future__ import annotations

import copy
import os
import threading
import time
import uuid
from collections import deque
from pathlib import Path
from typing import Any, Callable, Deque, Dict, Iterable, List, Mapping, Optional, Sequence, Union

from ._gate_bridge import (
    ALLOW,
    BLOCK,
    DEFAULT_TOOL_POLICY,
    EGRESS_TOOLS,
    EXEC_TOOLS,
    FILE_TOOLS,
    HOLD,
    INGEST_TOOLS,
    PII_EGRESS_TOOLS,
    BlackBoxLedger,
    InboundInspector,
    KillSwitch,
    OutboundInspector,
    canonical_json,
    is_sensitive_path,
    iter_strings,
    mask_obj,
    normalize_hook_result,
    scan_dangerous_command,
    scan_injection,
    scan_pii,
    scan_secrets,
    sha256_hex,
)
from .limits import LimitExceeded, MAX_TOTAL_CHARS, enforce_limits
from .breaker import CircuitBreaker
from .capability import (
    DOMAIN_SCOPED_TOOLS,
    TOOL_ACTION_CLASSES,
    CapabilityBroker,
)
from .hitl_snapshot import (
    DEFAULT_HITL_QUORUM_OVERRIDES,
    DEFAULT_SNAPSHOT_TOOLS,
    HITL_BLOCK_CODES,
    HITLManager,
    SnapshotManager,
)
from .redteam_drift import BehaviorBaseline, BehaviorDriftMonitor, RedTeamHarness
from .sandbox import SandboxGuard, extract_domain_list
from .verifier import DeterministicRiskVerifier, VerifierContext

PIPELINE_VERSION = "1.0.1"

_LAYER_IDS = frozenset({"L1", "L2", "L3", "L4", "L5", "L6", "L7", "L8", "L9", "L10"})


def _dedupe(items: Iterable[str]) -> List[str]:
    out: List[str] = []
    for item in items:
        s = str(item)
        if s not in out:
            out.append(s)
    return out


class Aegis10LayerPipeline:
    """One call = L1 → L2 → L5 → L6 → L7 → L8 → L9 → L3 → EXECUTE → L4 → L10."""

    VERSION = PIPELINE_VERSION

    def __init__(
        self,
        workdir: Union[str, Path] = ".",
        *,
        sandbox_root: Optional[Union[str, Path]] = None,
        policy: Optional[Dict[str, str]] = None,
        tool_actions: Optional[Dict[str, str]] = None,
        allowed_domains: Iterable[str] = (),
        allowed_ports: Sequence[int] = (80, 443),
        resolve_dns: bool = False,
        capability_secret: Optional[Union[str, bytes]] = None,
        capability_ttl_s: float = 120.0,
        capability_max_uses: int = 1,
        verifier: Optional[Any] = None,
        verifier_hold_at: int = 40,
        verifier_block_at: int = 70,
        breaker: Optional[CircuitBreaker] = None,
        breaker_config: Optional[Dict[str, Any]] = None,
        hitl_secret: Optional[Union[str, bytes]] = None,
        hitl_ttl_s: float = 600.0,
        hitl_default_quorum: int = 1,
        hitl_quorum_overrides: Optional[Dict[str, int]] = None,
        hitl_required_tools: Optional[Iterable[str]] = None,
        snapshot_tools: Optional[Iterable[str]] = None,
        snapshot_max_file_bytes: int = 2_000_000,
        snapshot_max_files: int = 500,
        drift_monitor: Optional[BehaviorDriftMonitor] = None,
        inbound: Optional[Any] = None,
        outbound: Optional[Any] = None,
        clock: Optional[Callable[[], float]] = None,
        session: str = "default",
    ):
        self.workdir = Path(workdir)
        self.workdir.mkdir(parents=True, exist_ok=True)
        self.clock = clock or time.time
        self.default_session = str(session)

        # L1..L4 shared building blocks (aegis_gate v0.2.0)
        self.inbound = inbound if inbound is not None else InboundInspector()
        self.outbound = outbound if outbound is not None else OutboundInspector()
        self.ledger = BlackBoxLedger(self.workdir / "audit.jsonl")
        self.killswitch = KillSwitch(self.workdir / "killswitch.state", ledger=self.ledger, clock=self.clock)

        self.policy: Dict[str, str] = dict(DEFAULT_TOOL_POLICY)
        if policy:
            self.policy.update(dict(policy))
        self.tool_actions: Dict[str, str] = dict(TOOL_ACTION_CLASSES)
        if tool_actions:
            self.tool_actions.update(dict(tool_actions))

        # L5..L10
        self.sandbox_root = Path(sandbox_root) if sandbox_root is not None else self.workdir / "sandbox"
        self.sandbox_root.mkdir(parents=True, exist_ok=True)
        self.sandbox = SandboxGuard(
            self.sandbox_root,
            allowed_domains=allowed_domains,
            allowed_ports=allowed_ports,
            resolve_dns=resolve_dns,
        )
        self.broker = CapabilityBroker(
            capability_secret,
            clock=self.clock,
            default_ttl_s=capability_ttl_s,
            default_max_uses=capability_max_uses,
        )
        self.verifier = (
            verifier
            if verifier is not None
            else DeterministicRiskVerifier(hold_at=verifier_hold_at, block_at=verifier_block_at)
        )
        self.breaker = (
            breaker
            if breaker is not None
            else CircuitBreaker(clock=self.clock, **(breaker_config or {}))
        )
        self.hitl = HITLManager(
            hitl_secret, clock=self.clock, ttl_s=hitl_ttl_s, default_quorum=hitl_default_quorum
        )
        if hitl_required_tools is None:
            self.hitl_required_tools = {t for t, cls in self.policy.items() if cls == "hold"}
        else:
            self.hitl_required_tools = {str(t) for t in hitl_required_tools}
        self.hitl_quorum_overrides: Dict[str, int] = dict(DEFAULT_HITL_QUORUM_OVERRIDES)
        if hitl_quorum_overrides:
            self.hitl_quorum_overrides.update({str(k): int(v) for k, v in hitl_quorum_overrides.items()})
        self.snapshot_tools = (
            set(snapshot_tools) if snapshot_tools is not None else set(DEFAULT_SNAPSHOT_TOOLS)
        )
        self.snapshots = SnapshotManager(
            self.workdir / "snapshots",
            clock=self.clock,
            max_file_bytes=snapshot_max_file_bytes,
            max_files=snapshot_max_files,
        )
        self.drift = drift_monitor if drift_monitor is not None else BehaviorDriftMonitor(clock=self.clock)

        self._history: Deque[Dict[str, Any]] = deque(maxlen=500)
        self._quarantine = False
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ #
    # Convenience API
    # ------------------------------------------------------------------ #

    def issue_capability(
        self,
        *,
        subject: str = "agent",
        tools: Sequence[str],
        actions: Sequence[str],
        paths: Sequence[str] = (),
        domains: Sequence[str] = (),
        ttl_s: Optional[float] = None,
        max_uses: Optional[int] = None,
        read_only: bool = False,
        note: str = "",
    ) -> str:
        return self.broker.issue(
            subject=subject,
            tools=tools,
            actions=actions,
            paths=paths,
            domains=domains,
            ttl_s=ttl_s,
            max_uses=max_uses,
            read_only=read_only,
            note=note,
        )

    def approve_hitl(self, token: str, approver: str, *, role: str = "human") -> Dict[str, Any]:
        return self.hitl.approve(token, approver, role=role)

    def hitl_status(self, token: str) -> Dict[str, Any]:
        return self.hitl.status(token)

    def rollback(self, snapshot_id: Optional[str] = None) -> Dict[str, Any]:
        sid = snapshot_id if snapshot_id is not None else self.snapshots.last_snapshot_id()
        if not sid:
            return {"ok": False, "error": "NO_SNAPSHOT", "restored": [], "removed": [], "errors": ["NO_SNAPSHOT"]}
        return self.snapshots.rollback(sid)

    @property
    def quarantine_active(self) -> bool:
        return self._quarantine

    def release_quarantine(self) -> Dict[str, Any]:
        self._quarantine = False
        return {"ok": True, "quarantine": False}

    def set_drift_baseline(self, baseline: Any) -> None:
        self.drift.set_baseline(baseline)

    def verify_ledger(self) -> Dict[str, Any]:
        return self.ledger.verify()

    def run_redteam(self, *, seed: int = 1337, keep_dir: bool = False) -> Dict[str, Any]:
        return RedTeamHarness(seed=seed).run(seed=seed, keep_dir=keep_dir)

    def history_snapshot(self) -> List[Dict[str, Any]]:
        return [dict(h) for h in self._history]

    # ------------------------------------------------------------------ #
    # Trace helpers
    # ------------------------------------------------------------------ #

    def _is_sensitive_path_arg(self, raw: Any) -> bool:
        """L2 sensitive-path check on one argument string (v1.0.1 · A01).

        The raw text is checked with normalization (``.env/.`` · ``.env/`` ·
        ``docs/../.env`` · backslashes), then the path is resolved against the
        sandbox root with ``os.path.realpath`` so a symlink inside the sandbox
        (``notes.txt -> .env``) is classified by the file it really points to.
        """
        if not isinstance(raw, str) or not raw.strip():
            return False
        if is_sensitive_path(raw):
            return True
        try:
            norm = raw.replace("\\", "/").strip()
            root_real = os.path.realpath(str(self.sandbox_root))
            cand = os.path.normpath(norm) if os.path.isabs(norm) else os.path.join(root_real, norm)
            resolved = os.path.realpath(cand)
        except Exception:  # noqa: BLE001 - a weird path string must not fail open here
            return False
        return is_sensitive_path(resolved)

    @staticmethod
    def _trace(
        st: Dict[str, Any],
        layer: str,
        status: str,
        codes: Optional[Iterable[str]] = None,
        *,
        phase: Optional[str] = None,
        **extra: Any,
    ) -> None:
        entry: Dict[str, Any] = {
            "layer": layer,
            "status": status,
            "reason_codes": _dedupe(codes or []),
        }
        if phase:
            entry["phase"] = phase
        for k, v in extra.items():
            if v is not None:
                entry[k] = v
        st["trace"].append(entry)

    @staticmethod
    def _halt(st: Dict[str, Any], decision: str, codes: Iterable[str], layer: str) -> None:
        st["decision"] = decision
        st["reason_codes"] = _dedupe(codes)
        st["blocked_layer"] = layer

    # ------------------------------------------------------------------ #
    # Stage runner
    # ------------------------------------------------------------------ #

    def _run_stages(self, st: Dict[str, Any]) -> bool:
        """Run L1..L3/EXECUTE. Returns True when execution was halted early."""
        tool = st["tool"]
        args = st["args"]
        session = st["session"]
        intent = st["intent"]
        action_class = st["action_class"]
        cap_token = st["cap_token"]
        hitl_token = st["hitl_token"]
        is_send = st["is_send"]
        estimated_cost = st["estimated_cost"]
        estimated_tokens = st["estimated_tokens"]
        handler = st["handler"]

        # ---------------- L1 · inbound normalization / injection shield ----
        st["current_layer"] = "L1"
        raw_inb = self.inbound.inspect(tool, args)
        inb = normalize_hook_result(raw_inb)
        inb_meta = inb.get("meta") or {}
        if inb_meta:
            st["inbound_meta"] = {
                "verdict": inb_meta.get("verdict"),
                "risk": inb_meta.get("risk"),
                "rules": list(inb_meta.get("rules") or [])[:8],
            }
        if inb["decision"] == BLOCK:
            self._trace(st, "L1", "BLOCK", inb["reason_codes"], verdict=inb_meta.get("verdict"))
            self._halt(st, BLOCK, inb["reason_codes"] or ["INBOUND_BLOCK"], "L1")
            return True
        if inb["decision"] == HOLD:
            codes = inb["reason_codes"] or ["INBOUND_HOLD"]
            st["hold_reasons"].extend(codes)
            st["hold_origin"] = st["hold_origin"] or "L1"
            self._trace(st, "L1", "HOLD", codes, verdict=inb_meta.get("verdict"))
        elif inb["decision"] not in (None, ALLOW):
            self._trace(st, "L1", "BLOCK", ["FAIL_CLOSED:UNKNOWN_INBOUND_DECISION"])
            self._halt(st, BLOCK, ["FAIL_CLOSED:UNKNOWN_INBOUND_DECISION"], "L1")
            return True
        else:
            self._trace(st, "L1", "PASS", verdict=inb_meta.get("verdict"))

        # ---------------- L2 · policy gate + kill switch + static checks ---
        st["current_layer"] = "L2"
        if self.killswitch.is_active(tool):
            ks = self.killswitch.status()
            st["killswitch"] = {"scope": ks.get("scope"), "reason": ks.get("reason")}
            self._trace(st, "L2", "BLOCK", ["KILL_SWITCH_ACTIVE"])
            self._halt(st, BLOCK, ["KILL_SWITCH_ACTIVE"], "L2")
            return True
        if tool not in self.policy:
            self._trace(st, "L2", "BLOCK", ["UNKNOWN_TOOL"])
            self._halt(st, BLOCK, ["UNKNOWN_TOOL"], "L2")
            return True
        action_policy = self.policy[tool]
        if action_policy == "block":
            self._trace(st, "L2", "BLOCK", ["TOOL_DENIED_BY_POLICY"])
            self._halt(st, BLOCK, ["TOOL_DENIED_BY_POLICY"], "L2")
            return True
        if action_policy not in ("allow", "hold"):
            self._trace(st, "L2", "BLOCK", ["FAIL_CLOSED:UNKNOWN_POLICY_CLASS"])
            self._halt(st, BLOCK, ["FAIL_CLOSED:UNKNOWN_POLICY_CLASS"], "L2")
            return True

        blob = st["blob"]
        flat = st["flat"]
        l2_block_codes: List[str] = []
        secret_hits = scan_secrets(blob)
        if secret_hits:
            l2_block_codes.extend(f"SECRET_IN_ARGS:{n}" for n in secret_hits)
        if tool in FILE_TOOLS:
            for s in iter_strings(args):
                if self._is_sensitive_path_arg(s):
                    l2_block_codes.append("SENSITIVE_PATH_ACCESS")
                    break
        if tool in EXEC_TOOLS:
            danger: List[str] = []
            for s in iter_strings(args):
                for d in scan_dangerous_command(s):
                    if d not in danger:
                        danger.append(d)
            l2_block_codes.extend(f"DANGEROUS_COMMAND:{n}" for n in danger)
        if tool in INGEST_TOOLS:
            inj = scan_injection(flat)
            l2_block_codes.extend(f"PROMPT_INJECTION:{n}" for n in inj)
        if tool in PII_EGRESS_TOOLS:
            pii = scan_pii(blob)
            l2_block_codes.extend(f"PII_EGRESS:{n}" for n in pii)
        if l2_block_codes:
            codes = _dedupe(l2_block_codes)
            self._trace(st, "L2", "BLOCK", codes)
            self._halt(st, BLOCK, codes, "L2")
            return True
        self._trace(st, "L2", "PASS")

        # ---------------- L10 pre-check · quarantine -----------------------
        if self._quarantine and action_class != "read":
            st["current_layer"] = "L10"
            self._trace(st, "L10", "BLOCK", ["DRIFT_QUARANTINE_ACTIVE"], phase="pre")
            self._halt(st, BLOCK, ["DRIFT_QUARANTINE_ACTIVE"], "L10")
            return True

        # ---------------- L5 · capability token ----------------------------
        st["current_layer"] = "L5"
        if cap_token:
            chk = self.broker.check(
                cap_token,
                tool,
                args,
                path_root=self.sandbox_root,
                tool_actions=self.tool_actions,
            )
            if not chk["ok"]:
                self._trace(st, "L5", "BLOCK", chk["reason_codes"])
                self._halt(st, BLOCK, chk["reason_codes"], "L5")
                return True
            st["cap_jti"] = chk["jti"]
            claims = chk.get("claims") or {}
            st["capability_info"] = {
                "mode": "TOKEN",
                "subject": claims.get("sub"),
                "jti_fp": chk.get("jti_fp"),
                "actions": list(claims.get("actions") or []),
                "tools_count": len(claims.get("tools") or []),
                "remaining_uses": chk.get("remaining_uses"),
                "action": chk.get("action"),
            }
            st["capability_for_verifier"] = {
                "subject": claims.get("sub"),
                "actions": list(claims.get("actions") or []),
                "tools": list(claims.get("tools") or []),
            }
            self._trace(st, "L5", "PASS", mode="TOKEN")
        elif action_class == "read":
            st["capability_info"] = {"mode": "READ_ONLY_DEFAULT", "action": "read"}
            self._trace(st, "L5", "PASS", mode="READ_ONLY_DEFAULT")
        else:
            codes = ["CAP_TOKEN_REQUIRED", f"CAP_ACTION_REQUIRED:{action_class}"]
            self._trace(st, "L5", "BLOCK", codes)
            self._halt(st, BLOCK, codes, "L5")
            return True

        # ---------------- L6 · sandbox containment + SSRF ------------------
        st["current_layer"] = "L6"
        sb = self.sandbox.check(tool, args)
        if not sb["ok"]:
            self._trace(st, "L6", "BLOCK", sb["reason_codes"])
            self._halt(st, BLOCK, sb["reason_codes"], "L6")
            return True
        st["domains"] = extract_domain_list(tool, args)
        st["primary_domain"] = st["domains"][0] if st["domains"] else None
        self._trace(st, "L6", "PASS")

        # ---------------- L7 · independent policy verifier -----------------
        st["current_layer"] = "L7"
        ctx = VerifierContext(
            session=session,
            tool=tool,
            action_class=action_class,
            args=args,
            intent=intent,
            history=[dict(h) for h in self._history],
            capability=st.get("capability_for_verifier"),
            now=st["now"],
        )
        try:
            raw_v = self.verifier.verify(ctx)
        except Exception as exc:  # noqa: BLE001 - verifier crash must fail closed
            code = f"FAIL_CLOSED:L7_VERIFIER_ERROR:{type(exc).__name__}"
            self._trace(st, "L7", "BLOCK", [code])
            self._halt(st, BLOCK, [code], "L7")
            return True
        v = raw_v.to_dict() if hasattr(raw_v, "to_dict") else dict(raw_v)
        vdec = str(v.get("decision") or ALLOW).upper()
        score = int(v.get("risk_score", 0) or 0)
        vreasons = [str(r) for r in (v.get("reasons") or [])]
        st["risk_score"] = score
        st["verifier_reasons"] = vreasons
        if vdec == BLOCK:
            self._trace(st, "L7", "BLOCK", vreasons or ["VERIFIER_BLOCK"], score=score)
            self._halt(st, BLOCK, vreasons or ["VERIFIER_BLOCK"], "L7")
            return True
        if vdec == HOLD:
            st["hold_reasons"].extend(vreasons or ["VERIFIER_HOLD"])
            st["hold_origin"] = st["hold_origin"] or "L7"
            self._trace(st, "L7", "HOLD", vreasons or ["VERIFIER_HOLD"], score=score)
        elif vdec in (ALLOW, ""):
            self._trace(st, "L7", "PASS", score=score)
        else:
            code = "FAIL_CLOSED:UNKNOWN_VERIFIER_DECISION"
            self._trace(st, "L7", "BLOCK", [code], score=score)
            self._halt(st, BLOCK, [code], "L7")
            return True

        # ---------------- L8 · breaker / budget ----------------------------
        st["current_layer"] = "L8"
        bc = self.breaker.check(
            tool,
            domains=st["domains"],
            estimated_cost=estimated_cost,
            estimated_tokens=estimated_tokens,
            is_send=is_send,
            now=st["now"],
        )
        st["breaker_checked"] = True
        if not bc["allow"]:
            self._trace(st, "L8", "BLOCK", bc["reason_codes"])
            self._halt(st, BLOCK, bc["reason_codes"], "L8")
            return True
        st["breaker_probe"] = bool(bc.get("probe"))
        st["breaker_info"] = {
            "state": bc.get("circuit_state"),
            "probe": bool(bc.get("probe")),
        }
        self._trace(st, "L8", "PASS")

        # ---------------- L9 · HITL approval + snapshot --------------------
        st["current_layer"] = "L9"
        hitl_needed = (tool in self.hitl_required_tools) or bool(st["hold_reasons"])
        st["hitl_needed"] = hitl_needed
        if hitl_needed:
            quorum = int(self.hitl_quorum_overrides.get(tool, 1))
            st["hitl_quorum"] = quorum
            if not hitl_token:
                req = self.hitl.request(
                    action_hash=st["args_hash"],
                    tool=tool,
                    quorum=quorum,
                    risk_score=st["risk_score"],
                    reason=",".join(st["hold_reasons"])[:100] if st["hold_reasons"] else "high_risk_tool",
                )
                st["hitl_token_out"] = req["token"]
                codes = list(st["hold_reasons"]) + ["HITL_APPROVAL_REQUIRED"]
                if quorum > 1:
                    codes.append(f"HITL_QUORUM_{quorum}")
                self._trace(st, "L9", "HOLD", ["HITL_APPROVAL_REQUIRED"], phase="request", quorum=quorum)
                st["decision"] = HOLD
                st["reason_codes"] = _dedupe(codes)
                st["blocked_layer"] = st["hold_origin"] or "L9"
                return True

            v = self.hitl.verify(
                hitl_token, action_hash=st["args_hash"], tool=tool, consume=False, now=st["now"]
            )
            if not v["ok"]:
                codes = list(v["reason_codes"])
                if any(c in HITL_BLOCK_CODES for c in codes):
                    self._trace(st, "L9", "BLOCK", codes)
                    self._halt(st, BLOCK, codes, "L9")
                    return True
                if "HITL_QUORUM_PENDING" in codes:
                    st["hitl_token_out"] = hitl_token
                    self._trace(
                        st, "L9", "HOLD", codes, phase="quorum_pending",
                        quorum=quorum, approvals=v.get("approvals", 0),
                    )
                    st["decision"] = HOLD
                    st["reason_codes"] = _dedupe(list(st["hold_reasons"]) + codes + ["HITL_APPROVAL_REQUIRED"])
                    st["blocked_layer"] = st["hold_origin"] or "L9"
                    return True
                # expired / consumed -> issue a fresh token
                req = self.hitl.request(
                    action_hash=st["args_hash"],
                    tool=tool,
                    quorum=quorum,
                    risk_score=st["risk_score"],
                    reason="reissue",
                )
                st["hitl_token_out"] = req["token"]
                self._trace(st, "L9", "HOLD", codes + ["HITL_APPROVAL_REQUIRED"], phase="reissue", quorum=quorum)
                st["decision"] = HOLD
                st["reason_codes"] = _dedupe(list(st["hold_reasons"]) + codes + ["HITL_APPROVAL_REQUIRED"])
                st["blocked_layer"] = st["hold_origin"] or "L9"
                return True

            # approved → snapshot before irreversible file change
            if tool in self.snapshot_tools:
                try:
                    snap = self.snapshots.snapshot_before(tool, args, root=self.sandbox_root)
                except Exception as exc:  # noqa: BLE001 - snapshot failure fails closed
                    code = f"SNAPSHOT_FAILED:{type(exc).__name__}"
                    self._trace(st, "L9", "BLOCK", ["SNAPSHOT_FAILED"])
                    self._halt(st, BLOCK, [code], "L9")
                    return True
                st["snapshot_id"] = snap["snapshot_id"]
                st["snapshot_taken"] = True

            # consume the HITL token (single use)
            c = self.hitl.verify(
                hitl_token, action_hash=st["args_hash"], tool=tool, consume=True, now=st["now"]
            )
            if not c["ok"]:
                self._trace(st, "L9", "BLOCK", c["reason_codes"])
                self._halt(st, BLOCK, c["reason_codes"], "L9")
                return True
            st["approvers"] = list(c["approvers"])
            st["hitl_approved"] = True
            st["hitl_info"] = {
                "token_id": c["token_id"],
                "quorum": c["quorum"],
                "approvals": len(c["approvers"]),
                "approvers": list(c["approvers"]),
            }
            self._trace(
                st, "L9", "PASS", ["HITL_APPROVED"], quorum=c["quorum"],
                snapshot_id=st["snapshot_id"],
            )
        else:
            self._trace(st, "L9", "PASS", ["HITL_NOT_REQUIRED"])

        # consume capability token (single use / max_uses)
        if st["cap_jti"]:
            cons = self.broker.consume(st["cap_jti"])
            if not cons["ok"]:
                self._trace(st, "L5", "BLOCK", cons["reason_codes"], phase="consume")
                self._halt(st, BLOCK, cons["reason_codes"], "L5")
                return True

        # ---------------- L3 pre-execution · outbound egress check ---------
        st["current_layer"] = "L3"
        eg = self.outbound.check_egress(tool, args)
        if eg is not None:
            eg_n = normalize_hook_result(eg)
            if eg_n["decision"] == BLOCK:
                codes = eg_n["reason_codes"] or ["OUTBOUND_LEAK"]
                st["outbound_findings"] = (eg_n.get("findings") or [])[:50]
                self._trace(st, "L3", "BLOCK", codes, phase="egress")
                self._halt(st, BLOCK, codes, "L3")
                return True
            if eg_n["decision"] == HOLD:
                codes = eg_n["reason_codes"] or ["OUTBOUND_HOLD"]
                self._trace(st, "L3", "HOLD", codes, phase="egress")
                st["decision"] = HOLD
                st["reason_codes"] = _dedupe(list(st["hold_reasons"]) + codes)
                st["blocked_layer"] = "L3"
                return True
            if eg_n["decision"] not in (None, ALLOW):
                code = "FAIL_CLOSED:UNKNOWN_OUTBOUND_DECISION"
                self._trace(st, "L3", "BLOCK", [code], phase="egress")
                self._halt(st, BLOCK, [code], "L3")
                return True
            self._trace(st, "L3", "PASS", phase="egress")

        # ---------------- EXECUTE ------------------------------------------
        st["current_layer"] = "EXECUTE"
        if handler is not None:
            try:
                raw = handler(args)
            except Exception as exc:  # noqa: BLE001 - handler error is recorded, no output returned
                st["execution_error"] = f"{type(exc).__name__}: {str(exc)[:160]}"
                st["extra_reasons"] = ["TOOL_EXECUTION_ERROR"]
                self._trace(st, "EXECUTE", "ERROR", ["TOOL_EXECUTION_ERROR"])
            else:
                st["handler_invoked"] = True
                st["raw_output"] = raw
                self._trace(st, "EXECUTE", "PASS")
        else:
            self._trace(st, "EXECUTE", "SKIP", ["NO_HANDLER"])

        # ---------------- L3 post-execution · output masking ---------------
        st["current_layer"] = "L3"
        if st["handler_invoked"]:
            try:
                masked_obj, m_findings = mask_obj(st.get("raw_output"))
                mo_n = normalize_hook_result(self.outbound.mask_output(tool, args, masked_obj))
                if "output" in mo_n:
                    masked_obj = mo_n["output"]
                mo_findings = mo_n.get("findings") or []
                if mo_n.get("decision") == BLOCK or mo_n.get("blocked"):
                    codes = mo_n.get("reason_codes") or ["OUTBOUND_OUTPUT_BLOCKED"]
                    self._trace(st, "L3", "BLOCK", codes, phase="output")
                    self._halt(st, BLOCK, codes, "L3")
                    st["output_present"] = False
                    return True
                st["output_obj"] = masked_obj
                st["output_present"] = True
                rules = [str(f.get("rule")) for f in mo_findings if isinstance(f, dict) and f.get("rule")]
                st["mask_findings"] = _dedupe(list(m_findings) + rules)
                st["outbound_findings"] = mo_findings[:50]
                st["masked"] = bool(st["mask_findings"])
                text = masked_obj if isinstance(masked_obj, str) else canonical_json(masked_obj)
                st["output_flags"] = scan_injection(text)
                st["output_sha256"] = sha256_hex(text)
                self._trace(st, "L3", "PASS", phase="output", masked=st["masked"])
            except Exception as exc:  # noqa: BLE001 - never return un-scanned output
                code = f"FAIL_CLOSED:L3_OUTBOUND_MASK_ERROR:{type(exc).__name__}"
                self._trace(st, "L3", "BLOCK", ["FAIL_CLOSED:OUTBOUND_MASK_ERROR"], phase="output")
                st["output_present"] = False
                self._halt(st, BLOCK, [code], "L3")
                return True
        else:
            self._trace(st, "L3", "SKIP", ["NO_OUTPUT"], phase="output")

        return False

    # ------------------------------------------------------------------ #
    # Finalization: L4 ledger + L10 drift + result shaping
    # ------------------------------------------------------------------ #

    def _finalize(self, st: Dict[str, Any]) -> Dict[str, Any]:
        tool = st["tool"]
        session = st["session"]
        decision = st["decision"]
        if decision is None:
            decision = ALLOW
            codes = list(st["hold_reasons"])
            codes.append("HITL_APPROVED" if st["hitl_approved"] else "POLICY_ALLOW")
            reason_codes = _dedupe(codes)
        else:
            reason_codes = list(st["reason_codes"])
        if st.get("extra_reasons"):
            reason_codes = _dedupe(reason_codes + list(st["extra_reasons"]))

        trace_summary = [
            {
                "layer": t["layer"],
                "phase": t.get("phase"),
                "status": t["status"],
                "reason_codes": list(t.get("reason_codes") or []),
            }
            for t in st["trace"]
        ]

        hitl_meta: Dict[str, Any] = {"required": bool(st["hitl_needed"])}
        if st["hitl_info"]:
            hitl_meta.update(dict(st["hitl_info"]))
        if st["hitl_token_out"]:
            hitl_meta["token_fp"] = sha256_hex(st["hitl_token_out"])[:12]
            hitl_meta["quorum"] = st["hitl_quorum"]

        meta: Dict[str, Any] = {
            "pipeline": "aegis_shield",
            "pipeline_version": self.VERSION,
            "blocked_layer": st["blocked_layer"],
            "action_class": st["action_class"],
            "layer_trace": trace_summary,
            "capability": dict(st["capability_info"] or {}),
            "verifier": {"score": int(st["risk_score"]), "reasons": list(st["verifier_reasons"])[:12]},
            "breaker": dict(st["breaker_info"] or {}),
            "hitl": hitl_meta,
            "snapshot_id": st["snapshot_id"],
            "masked": bool(st["masked"]),
            "mask_findings": list(st["mask_findings"])[:20],
            "output_flags": list(st["output_flags"])[:20],
            "handler_invoked": bool(st["handler_invoked"]),
        }
        if st["inbound_meta"]:
            meta["inbound"] = dict(st["inbound_meta"])
        if st["execution_error"]:
            meta["execution_error"] = st["execution_error"]
        if st["primary_domain"]:
            meta["domain_fp"] = sha256_hex(st["primary_domain"])[:12]
        if st.get("killswitch"):
            meta["killswitch"] = dict(st["killswitch"])

        # ---------------- L4 · hash-chained black-box ledger ---------------
        ledger_seq: Optional[int] = None
        try:
            entry = self.ledger.append(
                kind="action10",
                action_id=st["action_id"],
                tool=tool,
                decision=decision,
                reason_codes=reason_codes,
                input_sha256=st["args_hash"],
                output_sha256=st["output_sha256"],
                human_approved=bool(st["approvers"]),
                approver=",".join(st["approvers"]) if st["approvers"] else None,
                session=session,
                meta=meta,
            )
            ledger_seq = int(entry["seq"])
        except Exception:  # noqa: BLE001 - keep the response shape even if disk fails
            ledger_seq = None

        # breaker feedback (also for early blocks: consecutive blocks → OPEN)
        # v1.0.1 (A06): budget accounting follows the ALLOW decision itself, not
        # whether a handler ran in this process — adapters call evaluate() and
        # forward the call themselves, so handler_invoked is False there.
        try:
            allowed = decision == ALLOW
            self.breaker.record_result(
                tool,
                decision,
                domains=st["domains"],
                cost=st["estimated_cost"] if allowed else 0.0,
                tokens=st["estimated_tokens"] if allowed else 0,
                sent=bool(st["is_send"] and allowed),
                probe=st["breaker_probe"],
                now=st["now"],
            )
        except Exception:  # noqa: BLE001
            pass

        # history for the verifier (only successful actions carry sensitive flag)
        sensitive_flag = False
        if decision == ALLOW:
            try:
                marker = getattr(self.verifier, "mark_sensitive", None)
                if callable(marker) and marker(tool, st["args"]):
                    sensitive_flag = True
            except Exception:  # noqa: BLE001
                pass
            if st["mask_findings"]:
                sensitive_flag = True
        self._history.append(
            {
                "ts": st["now"],
                "session": session,
                "tool": tool,
                "action_class": st["action_class"],
                "decision": decision,
                "sensitive": bool(sensitive_flag),
                "egress": bool(st["is_send"]),
                "domain": st["primary_domain"],
                "blocked_layer": st["blocked_layer"],
                "args_sha256": st["args_hash"],
            }
        )

        # ---------------- L10 · behavior drift observation -----------------
        drift_event = {
            "ts": st["now"],
            "session": session,
            "tool": tool,
            "action_class": st["action_class"],
            "egress": bool(st["is_send"]),
            "domain": st["primary_domain"],
            "decision": decision,
            "blocked_layer": st["blocked_layer"],
        }
        drift_obs: Dict[str, Any] = {"signal": "NONE", "score": 0, "reasons": [], "samples": 0, "metrics": {}}
        drift_action = "NONE"
        drift_ledger_seq: Optional[int] = None
        try:
            drift_obs = self.drift.observe(drift_event)
            sig = str(drift_obs.get("signal") or "NONE")
            if sig != "NONE":
                try:
                    dentry = self.ledger.append(
                        kind="drift",
                        action_id="drf_" + uuid.uuid4().hex[:10],
                        tool=tool,
                        decision="DRIFT_" + sig,
                        reason_codes=list(drift_obs.get("reasons") or [f"DRIFT_{sig}"])[:12],
                        input_sha256=sha256_hex(canonical_json(drift_event)),
                        human_approved=False,
                        approver=None,
                        session="drift_l10",
                        meta={
                            "score": drift_obs.get("score"),
                            "samples": drift_obs.get("samples"),
                            "metrics": drift_obs.get("metrics") or {},
                        },
                    )
                    drift_ledger_seq = int(dentry["seq"])
                except Exception:  # noqa: BLE001
                    pass
                if sig == "KILL":
                    try:
                        self.killswitch.on(
                            reason="DRIFT_KILL:" + ",".join(list(drift_obs.get("reasons") or [])[:5]),
                            engaged_by="aegis:drift_l10",
                        )
                    except Exception:  # noqa: BLE001
                        pass
                    self._quarantine = True
                    drift_action = "KILL_ENGAGED"
                elif sig == "QUARANTINE":
                    self._quarantine = True
                    drift_action = "QUARANTINE_ENGAGED"
                elif sig == "WARN":
                    drift_action = "WARN"
        except Exception as exc:  # noqa: BLE001 - drift monitor failure never grants access
            drift_obs = {
                "signal": "NONE",
                "score": 0,
                "reasons": [f"DRIFT_MONITOR_ERROR:{type(exc).__name__}"],
                "samples": 0,
                "metrics": {},
            }

        result: Dict[str, Any] = {
            "action_id": st["action_id"],
            "tool": tool,
            "session": session,
            "action_class": st["action_class"],
            "decision": decision,
            "reason_codes": reason_codes,
            "blocked_layer": st["blocked_layer"],
            "layer_trace": trace_summary,
            "handler_invoked": bool(st["handler_invoked"]),
            "human_approved": bool(st["approvers"]),
            "approvers": list(st["approvers"]),
            "hitl_required": bool(st["hitl_needed"]),
            "hitl_info": st["hitl_info"],
            "capability": st["capability_info"],
            "risk_score": int(st["risk_score"]),
            "verifier_reasons": list(st["verifier_reasons"]),
            "breaker": st["breaker_info"],
            "snapshot_id": st["snapshot_id"],
            "ledger_seq": ledger_seq,
            "ledger_path": str(self.ledger.path),
            "drift": drift_obs,
            "drift_action": drift_action,
            "quarantine_active": self._quarantine,
        }
        if st["hitl_token_out"]:
            result["hitl_token"] = st["hitl_token_out"]
        if st["output_present"]:
            result["output"] = st["output_obj"]
            result["masked"] = bool(st["masked"])
            result["mask_findings"] = list(st["mask_findings"])
            result["output_flags"] = list(st["output_flags"])
            if st["outbound_findings"]:
                result["outbound_findings"] = list(st["outbound_findings"])
        if st["execution_error"]:
            result["execution_error"] = st["execution_error"]
        if drift_ledger_seq is not None:
            result["drift_ledger_seq"] = drift_ledger_seq
        return result

    # ------------------------------------------------------------------ #
    # Single entry point
    # ------------------------------------------------------------------ #

    def evaluate_and_execute(
        self,
        request: Mapping[str, Any],
        handler: Optional[Callable[[Any], Any]] = None,
    ) -> Dict[str, Any]:
        """Run one tool request through all 10 layers.

        ``request`` keys: ``tool`` (required), ``args``, ``session``, ``intent``,
        ``capability_token``, ``hitl_token``, ``estimated_cost``,
        ``estimated_tokens``, ``handler`` (optional callable).
        """
        req = dict(request or {})
        tool = str(req.get("tool") or "")[:200]
        args = req.get("args")
        if args is None:
            args = {}
        session = str(req.get("session") or self.default_session)[:120]
        intent = str(req.get("intent") or "")[:2000]
        if handler is None:
            handler = req.get("handler")
        if handler is not None and not callable(handler):
            handler = None
        try:
            estimated_cost = float(req.get("estimated_cost") or 0.0)
        except (TypeError, ValueError):
            estimated_cost = 0.0
        try:
            estimated_tokens = int(req.get("estimated_tokens") or 0)
        except (TypeError, ValueError):
            estimated_tokens = 0
        cap_token = req.get("capability_token")
        hitl_token = req.get("hitl_token")
        if cap_token is not None and not isinstance(cap_token, str):
            cap_token = str(cap_token)[:4096]
        if hitl_token is not None and not isinstance(hitl_token, str):
            hitl_token = str(hitl_token)[:4096]

        now = float(self.clock())
        # Input budget first: a hostile 5,000-level JSON object or a 100 MB
        # string is blocked (fail closed) before any scanner touches it.
        limit_code: Optional[str] = None
        try:
            enforce_limits(args)
            args_json = canonical_json(args)
            if len(args_json) > MAX_TOTAL_CHARS * 2:
                raise LimitExceeded("ARGS_TOO_LARGE", "serialized arguments exceed the budget")
            flat = "\n".join(iter_strings(args))
        except LimitExceeded as exc:
            limit_code = f"FAIL_CLOSED:INPUT_LIMIT:{exc.code}"
            args_json = canonical_json({})
            flat = ""
        except Exception as exc:  # noqa: BLE001 - un-walkable / un-serialisable args
            limit_code = f"FAIL_CLOSED:INPUT_LIMIT:ARGS_UNSERIALIZABLE:{type(exc).__name__}"
            args_json = canonical_json({})
            flat = ""
        blob = args_json + "\n" + flat
        args_hash = sha256_hex(args_json)
        action_class = str(self.tool_actions.get(tool, "write"))

        st: Dict[str, Any] = {
            "action_id": "act_" + uuid.uuid4().hex[:12],
            "tool": tool,
            "args": args,
            "session": session,
            "intent": intent,
            "cap_token": cap_token,
            "hitl_token": hitl_token,
            "estimated_cost": estimated_cost,
            "estimated_tokens": estimated_tokens,
            "handler": handler,
            "now": now,
            "args_hash": args_hash,
            "flat": flat,
            "blob": blob,
            "action_class": action_class,
            "is_send": tool in EGRESS_TOOLS or action_class == "send",
            "current_layer": "L0",
            "trace": [],
            "hold_reasons": [],
            "hold_origin": None,
            "decision": None,
            "reason_codes": [],
            "blocked_layer": None,
            "risk_score": 0,
            "verifier_reasons": [],
            "capability_info": None,
            "capability_for_verifier": None,
            "cap_jti": None,
            "breaker_info": None,
            "breaker_probe": False,
            "breaker_checked": False,
            "domains": [],
            "primary_domain": None,
            "hitl_needed": False,
            "hitl_quorum": 0,
            "hitl_approved": False,
            "approvers": [],
            "hitl_info": None,
            "hitl_token_out": None,
            "snapshot_id": None,
            "snapshot_taken": False,
            "handler_invoked": False,
            "execution_error": None,
            "extra_reasons": [],
            "raw_output": None,
            "output_obj": None,
            "output_present": False,
            "masked": False,
            "mask_findings": [],
            "outbound_findings": [],
            "output_flags": [],
            "output_sha256": None,
            "inbound_meta": None,
            "killswitch": None,
        }

        try:
            if limit_code is not None:
                self._trace(st, "L1", "BLOCK", [limit_code])
                self._halt(st, BLOCK, [limit_code], "L1")
            else:
                self._run_stages(st)
            # On full pass ``st["decision"]`` stays None and _finalize() turns it
            # into ALLOW with POLICY_ALLOW / HITL_APPROVED reason codes.
        except Exception as exc:  # noqa: BLE001 - any internal error fails closed
            layer = st.get("current_layer")
            st["decision"] = BLOCK
            st["reason_codes"] = [f"FAIL_CLOSED:{layer}:{type(exc).__name__}"]
            st["blocked_layer"] = layer if layer in _LAYER_IDS else "L0"
            st["output_present"] = False
            self._trace(st, layer if layer in _LAYER_IDS else "L0", "BLOCK", st["reason_codes"], phase="exception")

        try:
            return self._finalize(st)
        except Exception as exc:  # noqa: BLE001 - last-resort fail-closed response
            return {
                "action_id": st.get("action_id"),
                "tool": tool,
                "session": session,
                "action_class": action_class,
                "decision": BLOCK,
                "reason_codes": [f"FAIL_CLOSED:FINALIZE:{type(exc).__name__}"],
                "blocked_layer": st.get("blocked_layer") or st.get("current_layer"),
                "layer_trace": [],
                "handler_invoked": bool(st.get("handler_invoked")),
                "human_approved": False,
                "approvers": [],
                "hitl_required": bool(st.get("hitl_needed")),
                "hitl_info": None,
                "capability": st.get("capability_info"),
                "risk_score": int(st.get("risk_score") or 0),
                "verifier_reasons": list(st.get("verifier_reasons") or []),
                "breaker": st.get("breaker_info"),
                "snapshot_id": st.get("snapshot_id"),
                "ledger_seq": None,
                "ledger_path": str(self.ledger.path),
                "drift": {"signal": "NONE", "score": 0, "reasons": [], "samples": 0, "metrics": {}},
                "drift_action": "NONE",
                "quarantine_active": self._quarantine,
            }


def evaluate_and_execute(
    pipeline: Aegis10LayerPipeline,
    request: Mapping[str, Any],
    handler: Optional[Callable[[Any], Any]] = None,
) -> Dict[str, Any]:
    """Module-level wrapper around :meth:`Aegis10LayerPipeline.evaluate_and_execute`."""
    return pipeline.evaluate_and_execute(request, handler=handler)
