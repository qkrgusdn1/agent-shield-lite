"""Shared helpers for the aegis-shield drop-in adapters (stdlib only).

Adapters are plain files next to the ``aegis_shield`` package; each one inserts
the repository root on ``sys.path`` so it can be run directly
(``python3 adapters/mcp_stdio_proxy.py ...``) or imported as a module.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from aegis_shield import (  # noqa: E402
    ALLOW,
    BLOCK,
    HOLD,
    AegisShield,
    LimitExceeded,
    mask_obj,
    safe_json_loads,
)

__all__ = [
    "ALLOW",
    "HOLD",
    "BLOCK",
    "AegisShield",
    "LimitExceeded",
    "mask_obj",
    "safe_json_loads",
    "parse_grant_spec",
    "issue_grant_token",
    "token_covers_tool",
    "mask_tool_output",
    "add_common_shield_args",
    "shield_from_args",
]


def parse_grant_spec(spec: str) -> Dict[str, List[str]]:
    """Parse one grant spec: ``tools:actions[:paths[:domains]]`` (comma separated).

    Example: ``"fs.write,fs.read:write,read:docs/,notes/:example.org"``
    """
    parts = (spec or "").split(":")
    if len(parts) < 2 or not parts[0].strip() or not parts[1].strip():
        raise ValueError(f"grant spec must look like 'tools:actions[:paths[:domains]]': {spec!r}")
    tools = [t.strip() for t in parts[0].split(",") if t.strip()]
    actions = [a.strip() for a in parts[1].split(",") if a.strip()]
    paths = [p.strip() for p in parts[2].split(",") if p.strip()] if len(parts) > 2 else []
    domains = [d.strip() for d in parts[3].split(",") if d.strip()] if len(parts) > 3 else []
    return {"tools": tools, "actions": actions, "paths": paths, "domains": domains}


def issue_grant_token(
    shield: AegisShield,
    specs: List[str],
    *,
    ttl_s: float = 3600.0,
    max_uses: int = 10_000,
    subject: str = "adapter",
) -> Optional[str]:
    """Merge one or more grant specs into a single session capability token."""
    if not specs:
        return None
    tools: List[str] = []
    actions: List[str] = []
    paths: List[str] = []
    domains: List[str] = []
    for spec in specs:
        g = parse_grant_spec(spec)
        for src, dst in ((g["tools"], tools), (g["actions"], actions), (g["paths"], paths), (g["domains"], domains)):
            for v in src:
                if v not in dst:
                    dst.append(v)
    return shield.issue_capability(
        subject=subject,
        tools=tools,
        actions=actions,
        paths=paths,
        domains=domains,
        ttl_s=ttl_s,
        max_uses=max_uses,
    )


def token_covers_tool(shield: AegisShield, token: Optional[str], tool: str) -> bool:
    """True when the capability token's tool scope includes ``tool``.

    Adapters only present the session token to tools it covers; any other tool
    runs without a token (read-class tools use the READ_ONLY default, mutating
    tools fail closed with CAP_TOKEN_REQUIRED).
    """
    if not token:
        return False
    try:
        claims = shield.pipeline.broker.decode_claims(token)
    except Exception:  # noqa: BLE001
        return False
    if not isinstance(claims, dict):
        return False
    t = str(tool)
    for p in claims.get("tools") or []:
        p = str(p)
        if p == "*" or p == t or (p.endswith("*") and t.startswith(p[:-1])):
            return True
    return False


def mask_tool_output(shield: AegisShield, tool: str, args: Any, output: Any) -> Tuple[Any, Dict[str, Any]]:
    """Mask secrets / PII out of a tool output before it goes back to the model."""
    masked, findings = mask_obj(output)
    mo = shield.outbound.mask_output(tool, args, masked)
    final = mo.get("output", masked)
    return final, {
        "masked": bool(findings) or bool(mo.get("masked")),
        "mask_findings": list(findings),
        "outbound_rules": list((mo.get("meta") or {}).get("rules") or []),
        "blocked": bool(mo.get("blocked")),
    }


def add_common_shield_args(parser: Any) -> None:
    """The CLI flags every adapter shares."""
    parser.add_argument("--workdir", default=".aegis_run", help="ledger / killswitch / sandbox work directory")
    parser.add_argument("--sandbox-root", dest="sandbox_root", default=None)
    parser.add_argument("--allow-domain", dest="allow_domain", action="append", default=[])
    parser.add_argument(
        "--grant",
        action="append",
        default=[],
        help="session capability grant: 'tools:actions[:paths[:domains]]' (repeatable)",
    )
    parser.add_argument("--session", default=None)


def shield_from_args(args: Any) -> Tuple[AegisShield, Optional[str]]:
    """Build an AegisShield from parsed CLI args and issue the combined grant token."""
    shield = AegisShield(
        args.workdir,
        sandbox_root=args.sandbox_root,
        allowed_domains=list(args.allow_domain or []),
        session=args.session or "adapter",
    )
    token = issue_grant_token(shield, list(args.grant or []), subject=getattr(args, "session", None) or "adapter")
    return shield, token
