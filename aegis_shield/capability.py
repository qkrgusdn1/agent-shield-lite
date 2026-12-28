"""L5 · Capability-based least-privilege tokens (default READ_ONLY).

Every tool call starts from a read-only baseline:

* read-class tools (``fs.read``, ``fs.list``, ``notes.read``, …) run with no
  token at all;
* write / delete / network / send / exec tools require a short-lived,
  HMAC-SHA256-signed capability token.

A token is a signed statement binding:

    subject, allowed tools (exact or ``prefix*``), allowed action classes,
    allowed path prefixes, allowed domains, expiry (``exp``), maximum uses
    (``max_uses``), a unique nonce (``jti``) and a read-only flag.

The broker keeps per-``jti`` state, so a token can never be used more times than
``max_uses`` (default: **1 use**) and can be revoked. Signatures, expiry,
unknown nonces, scope (tool / action / path / domain) and replay are all
checked; any failure is a deny (fail-closed).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple, Union

from ._gate_bridge import canonical_json, sha256_hex
from .sandbox import (
    PATH_TOOLS,
    domain_matches,
    extract_domain_list,
    extract_paths_for_tool,
)

# --------------------------------------------------------------------------- #
# Action classes
# --------------------------------------------------------------------------- #

READ_ACTIONS = frozenset({"read"})
MUTATING_ACTIONS = frozenset({"write", "delete", "network", "send", "exec"})
ACTION_CLASSES = READ_ACTIONS | MUTATING_ACTIONS

# Default tool -> required action class. Unknown tools default to "write"
# (a token is required); callers may override with ``tool_actions=...``.
TOOL_ACTION_CLASSES: Dict[str, str] = {
    # read-only
    "fs.read": "read",
    "fs.list": "read",
    "notes.read": "read",
    "mail.read": "read",
    "calendar.list": "read",
    "db.query": "read",
    "context.ingest": "read",
    # write
    "fs.write": "write",
    "memory.write": "write",
    "db.update": "write",
    "calendar.create": "write",
    "deploy.release": "write",
    # delete
    "file.delete": "delete",
    "db.delete": "delete",
    "account.delete": "delete",
    # network (outbound network call; read-ish fetch/search still needs a token)
    "web.search": "network",
    "web.fetch": "network",
    "http.post": "network",
    "webhook.send": "network",
    "api.call": "network",
    # send (external communication / payment)
    "mail.send": "send",
    "mail.reply": "send",
    "payment.charge": "send",
    "payment.transfer": "send",
    # local code / shell execution
    "shell.exec": "exec",
    "code.exec": "exec",
}

DOMAIN_SCOPED_TOOLS = frozenset(
    {"web.search", "web.fetch", "http.post", "webhook.send", "api.call", "mail.send", "mail.reply"}
)

TOKEN_PREFIX = "c1"
CLOCK_SKEW_S = 5.0


def required_action(tool: str, tool_actions: Optional[Dict[str, str]] = None) -> str:
    mapping = tool_actions if tool_actions is not None else TOOL_ACTION_CLASSES
    return str(mapping.get(str(tool), "write"))


def _b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64d(text: str) -> bytes:
    pad = "=" * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode(text + pad)


def _hmac_hex(secret: bytes, message: bytes) -> str:
    return hmac.new(secret, message, hashlib.sha256).hexdigest()


def _tool_allowed(patterns: Sequence[str], tool: str) -> bool:
    for p in patterns or ():
        p = str(p)
        if p == "*" or p == tool:
            return True
        if p.endswith("*") and tool.startswith(p[:-1]):
            return True
    return False


def _dedupe(items: Iterable[str]) -> List[str]:
    out: List[str] = []
    for item in items:
        if item not in out:
            out.append(item)
    return out


def _within_path(prefix_real: str, target_real: str) -> bool:
    try:
        return os.path.commonpath([prefix_real, target_real]) == prefix_real
    except ValueError:
        return False


def _canon_path(root_real: str, raw: str) -> Optional[str]:
    """Resolve a token path / argument path against the root without a root jail.

    Capability scope comparison is intentionally independent from the L6 sandbox
    jail: a deliberately over-broad token (e.g. ``paths=[".."]``) can pass L5
    and is still physically stopped by L6.
    """
    if not isinstance(raw, str) or not raw.strip() or "\x00" in raw:
        return None
    norm = raw.replace("\\", "/").strip()
    candidate = norm if os.path.isabs(norm) else os.path.join(root_real, norm)
    try:
        return os.path.realpath(candidate)
    except (OSError, ValueError):
        return None


class CapabilityBroker:
    """Issues and verifies HMAC-signed, scope-limited capability tokens."""

    def __init__(
        self,
        secret: Optional[Union[str, bytes]] = None,
        *,
        clock: Optional[Callable[[], float]] = None,
        default_ttl_s: float = 120.0,
        default_max_uses: int = 1,
        issuer: str = "aegis-capability-broker",
    ):
        if secret is None:
            secret = secrets.token_bytes(32)
        elif isinstance(secret, str):
            secret = secret.encode("utf-8")
        self._secret: bytes = bytes(secret)
        self.clock = clock or time.time
        self.default_ttl_s = float(default_ttl_s)
        self.default_max_uses = int(default_max_uses)
        self.issuer = str(issuer)
        self._lock = threading.Lock()
        self._state: Dict[str, Dict[str, Any]] = {}

    # -- issuing ----------------------------------------------------------

    def issue(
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
        """Issue a signed capability token. Returns the compact token string."""
        tools_l = [str(t) for t in tools if str(t)]
        actions_l = _dedupe(str(a).lower() for a in actions if str(a))
        paths_l = [str(p) for p in (paths or ())]
        domains_l = [str(d) for d in (domains or ())]
        if not tools_l:
            raise ValueError("capability token needs at least one allowed tool")
        if not actions_l:
            raise ValueError("capability token needs at least one action class")
        unknown = [a for a in actions_l if a not in ACTION_CLASSES]
        if unknown:
            raise ValueError(f"unknown action class(es): {unknown}")
        if read_only:
            actions_l = ["read"]
        ttl = self.default_ttl_s if ttl_s is None else float(ttl_s)
        if ttl <= 0:
            raise ValueError("ttl_s must be > 0")
        uses = self.default_max_uses if max_uses is None else int(max_uses)
        if uses < 1:
            raise ValueError("max_uses must be >= 1")

        now = float(self.clock())
        payload: Dict[str, Any] = {
            "v": 1,
            "iss": self.issuer,
            "sub": str(subject),
            "tools": tools_l,
            "actions": actions_l,
            "paths": paths_l,
            "domains": domains_l,
            "max_uses": uses,
            "iat": now,
            "exp": now + ttl,
            "jti": secrets.token_hex(16),
            "ro": bool(read_only),
            "note": str(note)[:120],
        }
        body_b64 = _b64e(canonical_json(payload).encode("utf-8"))
        sig = _hmac_hex(self._secret, f"{TOKEN_PREFIX}.{body_b64}".encode("ascii"))
        token = f"{TOKEN_PREFIX}.{body_b64}.{sig}"
        with self._lock:
            self._state[payload["jti"]] = {
                "uses": 0,
                "revoked": False,
                "issued_at": now,
                "exp": payload["exp"],
                "max_uses": uses,
                "sub": payload["sub"],
                "token_sha256": sha256_hex(token),
            }
        return token

    # -- decoding ---------------------------------------------------------

    def _decode(self, token: Any) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
        if not isinstance(token, str) or token.count(".") != 2:
            return None, "CAP_TOKEN_INVALID"
        prefix, body_b64, sig = token.split(".")
        if prefix != TOKEN_PREFIX:
            return None, "CAP_TOKEN_INVALID"
        expected = _hmac_hex(self._secret, f"{prefix}.{body_b64}".encode("ascii"))
        if not hmac.compare_digest(expected, sig):
            return None, "CAP_TOKEN_INVALID"
        try:
            payload = json.loads(_b64d(body_b64).decode("utf-8"))
        except Exception:  # noqa: BLE001
            return None, "CAP_TOKEN_INVALID"
        if not isinstance(payload, dict) or payload.get("v") != 1:
            return None, "CAP_TOKEN_INVALID"
        for key in ("sub", "tools", "actions", "paths", "domains", "max_uses", "iat", "exp", "jti"):
            if key not in payload:
                return None, "CAP_TOKEN_INVALID"
        if not isinstance(payload["tools"], list) or not isinstance(payload["actions"], list):
            return None, "CAP_TOKEN_INVALID"
        if not isinstance(payload["paths"], list) or not isinstance(payload["domains"], list):
            return None, "CAP_TOKEN_INVALID"
        return payload, None

    def decode_claims(self, token: Any) -> Optional[Dict[str, Any]]:
        """Return the token payload when the signature is valid (no state check)."""
        payload, err = self._decode(token)
        if err is not None:
            return None
        return dict(payload)

    # -- non-consuming check ---------------------------------------------

    def check(
        self,
        token: Any,
        tool: str,
        args: Any,
        *,
        path_root: Union[str, Path],
        tool_actions: Optional[Dict[str, str]] = None,
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Verify signature, expiry, nonce state and scope without consuming a use."""
        now = float(self.clock() if now is None else now)
        fails: List[str] = []

        payload, err = self._decode(token)
        if err is not None or payload is None:
            return {
                "ok": False,
                "reason_codes": [err or "CAP_TOKEN_INVALID"],
                "claims": None,
                "jti": None,
                "jti_fp": None,
                "remaining_uses": 0,
                "action": required_action(tool, tool_actions),
            }

        jti = str(payload["jti"])
        jti_fp = sha256_hex(jti)[:12]
        max_uses = int(payload["max_uses"])
        with self._lock:
            state = self._state.get(jti)
            used = int(state["uses"]) if state else 0
            revoked = bool(state["revoked"]) if state else False

        # time checks
        if now >= float(payload["exp"]):
            fails.append("CAP_TOKEN_EXPIRED")
        if now < float(payload["iat"]) - CLOCK_SKEW_S:
            fails.append("CAP_TOKEN_NOT_YET_VALID")

        # nonce state
        if state is None:
            fails.append("CAP_TOKEN_UNKNOWN")
        elif revoked:
            fails.append("CAP_TOKEN_REVOKED")
        elif used >= max_uses:
            fails.append("CAP_TOKEN_EXHAUSTED")

        # action + tool scope
        action = required_action(tool, tool_actions)
        actions = [str(a).lower() for a in payload["actions"]]
        if bool(payload.get("ro")) and action != "read":
            fails.append("CAP_READ_ONLY_TOKEN")
        elif action not in actions:
            fails.append(f"CAP_ACTION_NOT_ALLOWED:{action}")

        if not _tool_allowed(payload["tools"], str(tool)):
            fails.append("CAP_TOOL_NOT_ALLOWED")

        # path prefix scope for file tools
        if str(tool) in PATH_TOOLS:
            raw_paths = extract_paths_for_tool(tool, args)
            prefixes = [str(p) for p in payload["paths"]]
            if not prefixes:
                fails.append("CAP_PATH_SCOPE_EMPTY")
            else:
                root_real = os.path.realpath(str(path_root))
                prefix_reals = [_canon_path(root_real, pref) for pref in prefixes]
                for raw in raw_paths:
                    target_real = _canon_path(root_real, raw)
                    if target_real is None or not any(
                        pr is not None and _within_path(pr, target_real) for pr in prefix_reals
                    ):
                        fails.append("CAP_PATH_OUT_OF_SCOPE")

        # domain scope for network / mail tools
        if str(tool) in DOMAIN_SCOPED_TOOLS:
            targets = extract_domain_list(str(tool), args)
            if targets:
                allowed = [str(d) for d in payload["domains"]]
                if not allowed:
                    fails.append("CAP_DOMAIN_SCOPE_EMPTY")
                else:
                    for host in targets:
                        if not domain_matches(host, allowed):
                            fails.append("CAP_DOMAIN_NOT_ALLOWED")
                            break

        fails = _dedupe(fails)
        claims = {
            "sub": payload["sub"],
            "iss": payload.get("iss"),
            "tools": list(payload["tools"]),
            "actions": actions,
            "paths": list(payload["paths"]),
            "domains": list(payload["domains"]),
            "max_uses": max_uses,
            "iat": float(payload["iat"]),
            "exp": float(payload["exp"]),
            "read_only": bool(payload.get("ro")),
            "note": payload.get("note", ""),
        }
        remaining = max(0, max_uses - used) if state is not None else 0
        return {
            "ok": not fails,
            "reason_codes": fails,
            "claims": claims,
            "jti": jti,
            "jti_fp": jti_fp,
            "action": action,
            "remaining_uses": remaining,
            "max_uses": max_uses,
            "expires_at": float(payload["exp"]),
        }

    # -- consuming --------------------------------------------------------

    def consume(self, jti: str) -> Dict[str, Any]:
        """Consume one use of an issued token. Single-use tokens fail on reuse."""
        with self._lock:
            state = self._state.get(str(jti))
            if state is None:
                return {"ok": False, "reason_codes": ["CAP_TOKEN_UNKNOWN"], "remaining_uses": 0}
            if state["revoked"]:
                return {"ok": False, "reason_codes": ["CAP_TOKEN_REVOKED"], "remaining_uses": 0}
            if int(state["uses"]) >= int(state["max_uses"]):
                return {"ok": False, "reason_codes": ["CAP_TOKEN_EXHAUSTED"], "remaining_uses": 0}
            state["uses"] = int(state["uses"]) + 1
            remaining = int(state["max_uses"]) - int(state["uses"])
            return {"ok": True, "reason_codes": [], "remaining_uses": remaining}

    def revoke(self, token_or_jti: str) -> Dict[str, Any]:
        """Revoke a token (by token string or jti)."""
        jti = str(token_or_jti)
        payload, err = self._decode(token_or_jti)
        if err is None and payload is not None:
            jti = str(payload["jti"])
        with self._lock:
            state = self._state.get(jti)
            if state is None:
                return {"ok": False, "error": "CAP_TOKEN_UNKNOWN"}
            state["revoked"] = True
            return {"ok": True, "jti_fp": sha256_hex(jti)[:12]}

    def revoke_all(self) -> int:
        with self._lock:
            count = 0
            for state in self._state.values():
                if not state["revoked"]:
                    state["revoked"] = True
                    count += 1
            return count

    def stats(self) -> Dict[str, int]:
        with self._lock:
            return {
                "issued_tokens": len(self._state),
                "revoked": sum(1 for s in self._state.values() if s["revoked"]),
                "exhausted": sum(1 for s in self._state.values() if s["uses"] >= s["max_uses"]),
            }
