"""Bridge module: re-exports the L1..L4 building blocks to the L5..L10 layers.

In ``aegis-shield v1.0.1`` the former ``aegis_gate`` and ``aegis_10layer``
prototypes live in the same package (``aegis_shield``), so this module is a
plain re-export shim kept for the layer modules' stable import path.

Runtime dependency: Python 3 standard library only.
"""

from __future__ import annotations

from . import gate as gate_mod
from .gate import (  # noqa: F401
    ALLOW,
    APPROVALS_NAME,
    BLOCK,
    DEFAULT_TOOL_POLICY,
    EGRESS_TOOLS,
    EGRESS_SCAN_EXTRA_TOOLS,
    EXEC_TOOLS,
    FILE_TOOLS,
    HOLD,
    INGEST_TOOLS,
    PII_EGRESS_TOOLS,
    LEDGER_NAME,
    AegisGate,
    BlackBoxLedger,
    KillSwitch,
    canonical_json,
    compute_entry_hash,
    is_sensitive_path,
    iter_strings,
    mask_obj,
    mask_text,
    normalize_hook_result,
    now_iso,
    scan_dangerous_command,
    scan_injection,
    scan_pii,
    scan_secrets,
    sha256_hex,
    verify_chain,
)
from .inbound_adapter import InboundInspector  # noqa: F401
from .outbound_adapter import OutboundInspector  # noqa: F401

__all__ = [
    "gate_mod",
    "ALLOW",
    "HOLD",
    "BLOCK",
    "DEFAULT_TOOL_POLICY",
    "EGRESS_TOOLS",
    "EGRESS_SCAN_EXTRA_TOOLS",
    "PII_EGRESS_TOOLS",
    "EXEC_TOOLS",
    "FILE_TOOLS",
    "INGEST_TOOLS",
    "LEDGER_NAME",
    "APPROVALS_NAME",
    "AegisGate",
    "InboundInspector",
    "OutboundInspector",
    "KillSwitch",
    "canonical_json",
    "compute_entry_hash",
    "is_sensitive_path",
    "iter_strings",
    "mask_obj",
    "mask_text",
    "normalize_hook_result",
    "now_iso",
    "scan_dangerous_command",
    "scan_injection",
    "scan_pii",
    "scan_secrets",
    "sha256_hex",
    "verify_chain",
]
