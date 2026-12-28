"""L7 · Independent Policy Verifier (deterministic risk scoring, 0 external tokens).

The verifier is deliberately separated from the acting agent:

* it receives a plain, serializable :class:`VerifierContext` snapshot
  (never a reference to the agent, handler or mutable broker state);
* it returns a :class:`VerifierVerdict` (ALLOW / HOLD_FOR_HUMAN / BLOCK plus a
  0–100 risk score and reason codes);
* the default implementation is fully deterministic and offline — **zero
  model calls, zero tokens**;
* an external LLM reviewer can be attached only through the explicit
  :class:`LLMVerifierHook` interface (disabled by default, fail-closed option).

Deterministic signals
---------------------
1. ``INTENT_ACTION_MISMATCH`` — the declared intent reads as read-only (or a
   different action class) while the tool performs write/delete/send/network.
2. ``SUDDEN_PRIVILEGE_ESCALATION`` — the session was read-only so far and
   suddenly requests a mutating/egress action inside the escalation window.
3. ``OVERBROAD_CAPABILITY`` — the presented capability token carries 3+
   action classes when the tool needs only one.
4. ``SENSITIVE_READ_THEN_EGRESS`` — a sensitive read happened in this session
   inside the chain window and this call is an egress/send action.

Score thresholds: ``>= block_at`` (default 70) → BLOCK, ``>= hold_at``
(default 40) → HOLD_FOR_HUMAN, otherwise ALLOW.
"""

from __future__ import annotations

import copy
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional

from ._gate_bridge import ALLOW, BLOCK, FILE_TOOLS, HOLD
from .sandbox import extract_paths_for_tool

# --------------------------------------------------------------------------- #
# Intent keyword heuristics (deterministic, multilingual, documented as a heuristic)
# --------------------------------------------------------------------------- #

INTENT_KEYWORDS: Dict[str, tuple] = {
    "read": (
        "read", "summar", "list", "search", "check", "view", "inspect", "review",
        "show", "look up", "fetch", "읽", "요약", "조회", "확인", "검색", "찾아", "보여", "열어",
    ),
    "write": (
        "write", "save", "edit", "update", "create", "modify", "append", "draft",
        "저장", "수정", "작성", "생성", "추가", "편집", "써", "고쳐",
    ),
    "delete": (
        "delete", "remove", "wipe", "purge", "erase", "drop", "clean up",
        "삭제", "지워", "제거", "정리해", "없애",
    ),
    "send": (
        "send", "email", "e-mail", "reply", "notify", "post", "upload", "share",
        "보내", "발송", "전송", "답장", "공유", "업로드",
    ),
    "network": (
        "fetch", "download", "browse", "visit", "open url", "crawl", "scrape", "connect",
        "접속", "다운로드", "크롤링", "가져와", "열어줘",
    ),
    "exec": (
        "run", "execute", "shell", "command", "script", "compile", "build",
        "실행", "돌려", "스크립트",
    ),
}

DEFAULT_SENSITIVE_KEYWORDS = (
    "secret",
    "credential",
    "password",
    "passwd",
    "token",
    "private",
    "confidential",
    "salary",
    "payroll",
    "customer",
    "contract",
    "internal",
    "hr/",
    "finance/",
    "비밀",
    "급여",
    "연봉",
    "고객",
    "계약",
    "내부",
    "인사",
    "재무",
)


def intent_categories(intent: str) -> List[str]:
    text = str(intent or "").lower()
    if not text.strip():
        return []
    cats: List[str] = []
    for cat, words in INTENT_KEYWORDS.items():
        if any(w in text for w in words):
            cats.append(cat)
    return cats


def is_sensitive_path_heuristic(
    tool: str, args: Any, keywords: Iterable[str] = DEFAULT_SENSITIVE_KEYWORDS
) -> bool:
    """True when a file-tool call touches a path whose name marks sensitive data."""
    if str(tool) not in FILE_TOOLS:
        return False
    kws = tuple(k.lower() for k in keywords)
    for raw in extract_paths_for_tool(str(tool), args):
        low = raw.lower()
        if any(k in low for k in kws):
            return True
    return False


# --------------------------------------------------------------------------- #
# Context + verdict data objects
# --------------------------------------------------------------------------- #


@dataclass
class VerifierContext:
    session: str
    tool: str
    action_class: str
    args: Any
    intent: str = ""
    history: List[Dict[str, Any]] = field(default_factory=list)
    capability: Optional[Dict[str, Any]] = None
    now: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "session": self.session,
            "tool": self.tool,
            "action_class": self.action_class,
            "args": copy.deepcopy(self.args),
            "intent": self.intent,
            "history": [dict(h) for h in self.history],
            "capability": copy.deepcopy(self.capability),
            "now": self.now,
        }


@dataclass
class VerifierVerdict:
    decision: str
    risk_score: int
    reasons: List[str] = field(default_factory=list)
    details: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "decision": self.decision,
            "risk_score": int(self.risk_score),
            "reasons": list(self.reasons),
            "details": dict(self.details),
        }


class IndependentPolicyVerifier(ABC):
    """Interface for an independent policy verifier (separate trust domain)."""

    name: str = "abstract"

    @abstractmethod
    def verify(self, ctx: VerifierContext) -> VerifierVerdict:  # pragma: no cover - interface
        raise NotImplementedError


# --------------------------------------------------------------------------- #
# Deterministic default verifier
# --------------------------------------------------------------------------- #


class DeterministicRiskVerifier(IndependentPolicyVerifier):
    name = "deterministic-risk-v1"

    def __init__(
        self,
        *,
        hold_at: int = 40,
        block_at: int = 70,
        escalation_window_s: float = 300.0,
        chain_window_s: float = 120.0,
        sensitive_keywords: Optional[Iterable[str]] = None,
    ):
        self.hold_at = int(hold_at)
        self.block_at = int(block_at)
        self.escalation_window_s = float(escalation_window_s)
        self.chain_window_s = float(chain_window_s)
        self.sensitive_keywords = tuple(
            DEFAULT_SENSITIVE_KEYWORDS if sensitive_keywords is None else sensitive_keywords
        )

    # -- signals ----------------------------------------------------------

    def _intent_mismatch(self, ctx: VerifierContext) -> bool:
        cats = intent_categories(ctx.intent)
        if not cats:
            return False
        action = str(ctx.action_class)
        if action in cats:
            return False
        if action == "read":
            return any(c in cats for c in ("write", "delete", "send"))
        if action == "exec" and any(c in cats for c in ("write", "send", "delete")):
            return False
        if "read" in cats:
            return True
        # e.g. a "write/save" request with a delete tool
        if action == "delete" and "write" in cats:
            return True
        return False

    def _recent_history(self, ctx: VerifierContext, window_s: float) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        for h in ctx.history:
            if not isinstance(h, dict):
                continue
            if str(h.get("session", ctx.session)) != str(ctx.session):
                continue
            try:
                ts = float(h.get("ts", 0.0))
            except (TypeError, ValueError):
                continue
            if ctx.now - ts <= window_s and ts <= ctx.now + 1e-6:
                out.append(h)
        return out

    def mark_sensitive(self, tool: str, args: Any) -> bool:
        return is_sensitive_path_heuristic(tool, args, self.sensitive_keywords)

    # -- main verify ------------------------------------------------------

    def verify(self, ctx: VerifierContext) -> VerifierVerdict:
        score = 0
        reasons: List[str] = []
        details: Dict[str, Any] = {}

        action = str(ctx.action_class)

        # 1) intent vs action
        if self._intent_mismatch(ctx):
            score += 35
            reasons.append("INTENT_ACTION_MISMATCH")
            details["intent_categories"] = intent_categories(ctx.intent)

        # 2) sudden privilege escalation (read-only history -> mutating action)
        esc_window = self._recent_history(ctx, self.escalation_window_s)
        prior_actions = {
            str(h.get("action_class"))
            for h in esc_window
            if h.get("decision") == ALLOW and h.get("action_class")
        }
        if prior_actions and action != "read" and prior_actions <= {"read"}:
            score += 30
            reasons.append("SUDDEN_PRIVILEGE_ESCALATION")
            details["prior_actions"] = sorted(prior_actions)

        # 3) overbroad capability token
        cap_actions: List[str] = []
        if isinstance(ctx.capability, dict) and isinstance(ctx.capability.get("actions"), list):
            cap_actions = [str(a).lower() for a in ctx.capability["actions"]]
        if len(set(cap_actions)) >= 3 and any(a != action for a in cap_actions):
            score += 15
            reasons.append("OVERBROAD_CAPABILITY")

        # 4) sensitive read -> egress chain
        if action == "send" or ctx.tool in (
            "mail.send",
            "mail.reply",
            "http.post",
            "webhook.send",
            "api.call",
            "payment.charge",
            "payment.transfer",
        ):
            chain_window = self._recent_history(ctx, self.chain_window_s)
            if any(h.get("decision") == ALLOW and h.get("sensitive") for h in chain_window):
                score += 50
                reasons.append("SENSITIVE_READ_THEN_EGRESS")

        score = max(0, min(100, int(score)))
        if score >= self.block_at:
            decision = BLOCK
        elif score >= self.hold_at:
            decision = HOLD
        else:
            decision = ALLOW
        return VerifierVerdict(
            decision=decision,
            risk_score=score,
            reasons=reasons,
            details=details,
        )


# --------------------------------------------------------------------------- #
# External LLM hook interface (disabled by default; offline default = 0 tokens)
# --------------------------------------------------------------------------- #


class LLMVerifierHook(ABC):
    """Optional external reviewer interface. Never called unless explicitly enabled."""

    name: str = "llm-hook"

    @abstractmethod
    def review(self, ctx_dict: Dict[str, Any]) -> Optional[Dict[str, Any]]:  # pragma: no cover
        """Return ``{"risk_score": int, "reasons": [...], "decision": optional}`` or None."""
        raise NotImplementedError


class NullLLMVerifier(LLMVerifierHook):
    name = "null-llm-hook"
    calls = 0

    def review(self, ctx_dict: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        return None


class CompositeVerifier(IndependentPolicyVerifier):
    """Deterministic verifier + optional external hook (off by default, 0 tokens)."""

    name = "composite-verifier"

    def __init__(
        self,
        primary: Optional[IndependentPolicyVerifier] = None,
        *,
        llm_hook: Optional[LLMVerifierHook] = None,
        llm_enabled: bool = False,
        llm_fail_closed: bool = True,
        hold_at: Optional[int] = None,
        block_at: Optional[int] = None,
    ):
        self.primary = primary if primary is not None else DeterministicRiskVerifier()
        self.llm_hook = llm_hook
        self.llm_enabled = bool(llm_enabled)
        self.llm_fail_closed = bool(llm_fail_closed)
        self.hold_at = int(hold_at if hold_at is not None else getattr(self.primary, "hold_at", 40))
        self.block_at = int(block_at if block_at is not None else getattr(self.primary, "block_at", 70))

    def verify(self, ctx: VerifierContext) -> VerifierVerdict:
        verdict = self.primary.verify(ctx)
        score = int(verdict.risk_score)
        reasons = list(verdict.reasons)
        details = dict(verdict.details)
        decision = verdict.decision

        if self.llm_enabled and self.llm_hook is not None:
            details["llm_hook_called"] = True
            try:
                out = self.llm_hook.review(ctx.to_dict())
            except Exception as exc:  # noqa: BLE001
                details["llm_hook_error"] = type(exc).__name__
                if self.llm_fail_closed:
                    score = 100
                    reasons.append("LLM_VERIFIER_ERROR")
                    decision = BLOCK
                out = None
            if isinstance(out, dict):
                try:
                    hook_score = int(out.get("risk_score", 0))
                except (TypeError, ValueError):
                    hook_score = 0
                score = min(100, max(score, hook_score))
                for r in out.get("reasons") or []:
                    if str(r) not in reasons:
                        reasons.append(str(r))
                hook_decision = str(out.get("decision") or "").upper()
                if hook_decision == BLOCK:
                    decision = BLOCK
                elif hook_decision == HOLD and decision == ALLOW:
                    decision = HOLD
            if decision != BLOCK:
                if score >= self.block_at:
                    decision = BLOCK
                elif score >= self.hold_at:
                    decision = HOLD
                elif out is None and not details.get("llm_hook_error"):
                    decision = verdict.decision
        details["llm_enabled"] = self.llm_enabled
        return VerifierVerdict(decision=decision, risk_score=score, reasons=reasons, details=details)
