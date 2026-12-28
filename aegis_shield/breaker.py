"""L8 · Rate limits, circuit breaker and daily cost/resource budgets.

* Sliding-window call limits per **tool** and per **domain** (per minute and
  per hour).
* Circuit breaker per tool and one global: consecutive BLOCK decisions open
  the circuit (``OPEN``); after a cooldown the next call is a single probe
  (``HALF_OPEN``); a successful probe closes it, a failed probe re-opens it
  with doubled cooldown (capped), a HOLD releases the probe without counting.
* Daily budgets for estimated **cost**, **tokens** and **sends**: once the
  budget would be exceeded the call is denied immediately. Usage resets on the
  next UTC day.

Deterministic, injectable clock, stdlib only.
"""

from __future__ import annotations

import threading
import time
from bisect import bisect_right
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Deque, Dict, Iterable, List, Optional

from ._gate_bridge import ALLOW, BLOCK, HOLD

GLOBAL_KEY = "__global__"


@dataclass
class BreakerConfig:
    per_tool_minute: int = 20
    per_tool_hour: int = 200
    per_domain_minute: int = 10
    per_domain_hour: int = 100
    failure_threshold: int = 5
    global_failure_threshold: int = 12
    cooldown_s: float = 60.0
    max_cooldown_s: float = 600.0
    half_open_max_probes: int = 1
    daily_cost_budget: float = 5.0
    daily_token_budget: int = 200_000
    daily_send_budget: int = 50


def _today(now: float) -> str:
    return datetime.fromtimestamp(now, tz=timezone.utc).strftime("%Y-%m-%d")


class CircuitBreaker:
    """Sliding-window rate limiter + circuit breaker + daily resource budget."""

    def __init__(
        self,
        *,
        clock: Optional[Callable[[], float]] = None,
        per_tool_minute: int = 20,
        per_tool_hour: int = 200,
        per_domain_minute: int = 10,
        per_domain_hour: int = 100,
        failure_threshold: int = 5,
        global_failure_threshold: int = 12,
        cooldown_s: float = 60.0,
        max_cooldown_s: float = 600.0,
        half_open_max_probes: int = 1,
        daily_cost_budget: float = 5.0,
        daily_token_budget: int = 200_000,
        daily_send_budget: int = 50,
    ):
        self.clock = clock or time.time
        self.per_tool_minute = int(per_tool_minute)
        self.per_tool_hour = int(per_tool_hour)
        self.per_domain_minute = int(per_domain_minute)
        self.per_domain_hour = int(per_domain_hour)
        self.failure_threshold = int(failure_threshold)
        self.global_failure_threshold = int(global_failure_threshold)
        self.cooldown_s = float(cooldown_s)
        self.max_cooldown_s = float(max_cooldown_s)
        self.half_open_max_probes = int(half_open_max_probes)
        self.daily_cost_budget = float(daily_cost_budget)
        self.daily_token_budget = int(daily_token_budget)
        self.daily_send_budget = int(daily_send_budget)

        self._lock = threading.Lock()
        self._tool_hits: Dict[str, Deque[float]] = defaultdict(deque)
        self._domain_hits: Dict[str, Deque[float]] = defaultdict(deque)
        self._circuits: Dict[str, Dict[str, Any]] = {}
        now = float(self.clock())
        self._usage: Dict[str, Any] = {"day": _today(now), "cost": 0.0, "tokens": 0, "sends": 0}

    # -- internals --------------------------------------------------------

    def _circuit(self, key: str) -> Dict[str, Any]:
        c = self._circuits.get(key)
        if c is None:
            c = {
                "state": "CLOSED",
                "consecutive_blocks": 0,
                "opened_at": None,
                "open_count": 0,
                "cooldown_current": self.cooldown_s,
                "probes_remaining": 0,
                "probe_in_flight": False,
            }
            self._circuits[key] = c
        return c

    def _roll_day(self, now: float) -> None:
        day = _today(now)
        if self._usage.get("day") != day:
            self._usage = {"day": day, "cost": 0.0, "tokens": 0, "sends": 0}

    @staticmethod
    def _prune(dq: Deque[float], now: float, window_s: float) -> None:
        cutoff = now - window_s
        while dq and dq[0] <= cutoff:
            dq.popleft()

    def _open(self, c: Dict[str, Any], now: float) -> None:
        c["state"] = "OPEN"
        c["opened_at"] = now
        c["open_count"] = int(c["open_count"]) + 1
        c["cooldown_current"] = min(
            self.max_cooldown_s, self.cooldown_s * (2 ** (int(c["open_count"]) - 1))
        )
        c["probes_remaining"] = 0
        c["probe_in_flight"] = False

    # -- check ------------------------------------------------------------

    def check(
        self,
        tool: str,
        *,
        domains: Iterable[str] = (),
        estimated_cost: float = 0.0,
        estimated_tokens: int = 0,
        is_send: bool = False,
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Decide whether this call may pass L8 (does not record the attempt)."""
        now = float(self.clock() if now is None else now)
        tool = str(tool)
        domains = [str(d).lower() for d in (domains or ()) if str(d)]
        with self._lock:
            self._roll_day(now)
            reasons: List[str] = []
            reserved: List[str] = []

            # 1) circuit state (global + per-tool)
            for key in (GLOBAL_KEY, tool):
                c = self._circuit(key)
                label = "" if key == tool else ":GLOBAL"
                if c["state"] == "OPEN":
                    elapsed = now - float(c["opened_at"] or now)
                    if elapsed >= float(c["cooldown_current"]):
                        c["state"] = "HALF_OPEN"
                        c["probes_remaining"] = self.half_open_max_probes
                        c["probe_in_flight"] = False
                    else:
                        reasons.append(f"CIRCUIT_OPEN{label}")
                        continue
                if c["state"] == "HALF_OPEN":
                    if int(c["probes_remaining"]) <= 0:
                        reasons.append(f"CIRCUIT_HALF_OPEN_BUSY{label}")
                    else:
                        c["probes_remaining"] = int(c["probes_remaining"]) - 1
                        c["probe_in_flight"] = True
                        reserved.append(key)

            # 2) sliding-window rate limits (only if circuits passed)
            if not reasons:
                hits = self._tool_hits[tool]
                self._prune(hits, now, 3600.0)
                hits_min = len(hits) - bisect_right(hits, now - 60.0)
                if hits_min >= self.per_tool_minute:
                    reasons.append("RATE_TOOL_MINUTE")
                if len(hits) >= self.per_tool_hour:
                    reasons.append("RATE_TOOL_HOUR")
                for dom in domains:
                    dh = self._domain_hits[dom]
                    self._prune(dh, now, 3600.0)
                    dh_min = len(dh) - bisect_right(dh, now - 60.0)
                    if dh_min >= self.per_domain_minute:
                        reasons.append("RATE_DOMAIN_MINUTE")
                        break
                    if len(dh) >= self.per_domain_hour:
                        reasons.append("RATE_DOMAIN_HOUR")
                        break

            # 3) daily budgets
            if not reasons:
                if float(self._usage["cost"]) + float(estimated_cost) > self.daily_cost_budget + 1e-12:
                    reasons.append("BUDGET_EXCEEDED:COST")
                if int(self._usage["tokens"]) + int(estimated_tokens) > self.daily_token_budget:
                    reasons.append("BUDGET_EXCEEDED:TOKENS")
                if is_send and int(self._usage["sends"]) + 1 > self.daily_send_budget:
                    reasons.append("BUDGET_EXCEEDED:SENDS")

            if reasons:
                for key in reserved:
                    c = self._circuit(key)
                    c["probes_remaining"] = min(self.half_open_max_probes, int(c["probes_remaining"]) + 1)
                    c["probe_in_flight"] = False
                return {
                    "allow": False,
                    "reason_codes": reasons,
                    "probe": False,
                    "circuit_state": self._circuit(tool)["state"],
                    "usage_today": dict(self._usage),
                }

            return {
                "allow": True,
                "reason_codes": [],
                "probe": bool(reserved),
                "circuit_state": self._circuit(tool)["state"],
                "tool_hits_minute": len(self._tool_hits[tool]) - bisect_right(self._tool_hits[tool], now - 60.0),
                "usage_today": dict(self._usage),
            }

    # -- recording --------------------------------------------------------

    def record_result(
        self,
        tool: str,
        decision: str,
        *,
        domains: Iterable[str] = (),
        cost: float = 0.0,
        tokens: int = 0,
        sent: bool = False,
        probe: bool = False,
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Feed the final decision of a request back into the breaker."""
        now = float(self.clock() if now is None else now)
        tool = str(tool)
        decision = str(decision).upper()
        domains = [str(d).lower() for d in (domains or ()) if str(d)]
        with self._lock:
            self._roll_day(now)
            for key in (tool, GLOBAL_KEY):
                c = self._circuit(key)
                threshold = self.failure_threshold if key == tool else self.global_failure_threshold
                if decision == ALLOW:
                    c["consecutive_blocks"] = 0
                    if c["state"] == "HALF_OPEN":
                        c["state"] = "CLOSED"
                        c["probes_remaining"] = 0
                        c["probe_in_flight"] = False
                        c["open_count"] = 0
                        c["cooldown_current"] = self.cooldown_s
                elif decision == BLOCK:
                    c["consecutive_blocks"] = int(c["consecutive_blocks"]) + 1
                    if c["state"] == "HALF_OPEN":
                        self._open(c, now)
                    elif c["state"] == "CLOSED" and int(c["consecutive_blocks"]) >= int(threshold):
                        self._open(c, now)
                elif decision == HOLD:
                    if c["state"] == "HALF_OPEN":
                        c["probes_remaining"] = min(
                            self.half_open_max_probes, int(c["probes_remaining"]) + 1
                        )
                        c["probe_in_flight"] = False

            if decision in (ALLOW, HOLD):
                self._tool_hits[tool].append(now)
                for dom in domains:
                    self._domain_hits[dom].append(now)
            if decision == ALLOW:
                self._usage["cost"] = float(self._usage["cost"]) + max(0.0, float(cost))
                self._usage["tokens"] = int(self._usage["tokens"]) + max(0, int(tokens))
                if sent:
                    self._usage["sends"] = int(self._usage["sends"]) + 1
            return {
                "circuit_state": self._circuit(tool)["state"],
                "global_circuit_state": self._circuit(GLOBAL_KEY)["state"],
                "usage_today": dict(self._usage),
            }

    # -- introspection ----------------------------------------------------

    def state(self, tool: str) -> Dict[str, Any]:
        tool = str(tool)
        with self._lock:
            return {
                "tool": tool,
                "circuit": dict(self._circuit(tool)),
                "global_circuit": dict(self._circuit(GLOBAL_KEY)),
                "tool_hits_minute": len(self._tool_hits[tool])
                - bisect_right(self._tool_hits[tool], float(self.clock()) - 60.0),
                "usage_today": dict(self._usage),
            }

    def reset(self, tool: Optional[str] = None) -> None:
        with self._lock:
            if tool is None:
                self._circuits.clear()
                self._tool_hits.clear()
                self._domain_hits.clear()
                now = float(self.clock())
                self._usage = {"day": _today(now), "cost": 0.0, "tokens": 0, "sends": 0}
            else:
                self._circuits.pop(str(tool), None)
                self._tool_hits.pop(str(tool), None)
