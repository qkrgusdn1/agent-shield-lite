"""aegis_shield v1.0.1 — 10-layer, stdlib-only defense for AI agent tool calls.

One wrapped tool call runs through ten deterministic layers and lands in a
SHA-256 hash-chained ledger:

    L1  inbound normalization / prompt-injection shield   (evasion + agent-shield rules)
    L2  policy gate + kill switch + static content checks (secrets, PII, sensitive path,
                                                           dangerous command, injection)
    L3  outbound leak shield (egress check + output masking, base64 / split-aware)
    L4  SHA-256 hash-chained ledger + kill switch
    L5  capability-based least-privilege tokens (READ_ONLY by default)
    L6  sandbox path containment + SSRF guard (+ redirect re-validation)
    L7  independent deterministic policy verifier (0 tokens)
    L8  rate limits + circuit breaker + daily budgets
    L9  automatic snapshot + human-in-the-loop approval + one-click rollback
    L10 red-team harness + behaviour drift monitor (WARN / QUARANTINE / KILL)

Public API::

    from aegis_shield import AegisShield, evaluate, call_tool, verify, killswitch

    shield = AegisShield(".aegis_run", allowed_domains=["example.org"])
    res = shield.call_tool("fs.read", {"path": "docs/report.md"}, lambda a: "body")
    res["decision"]                 # "ALLOW" | "HOLD_FOR_HUMAN" | "BLOCK"

    evaluate("context.ingest", {"content": text})      # default shield
    verify("audit.jsonl")                              # TAMPERED on a 1-byte edit
    killswitch("on", reason="stop")

CLI: ``python3 -m aegis_shield {scan,gate,verify,killswitch,selftest,benchmark}``

Honest scope: this is a local pattern/policy boundary shield.  It is not a
proof of safety against a superintelligent adversary, does not sandbox the
kernel / host, and cannot guarantee catching 0-day attacks; see SECURITY.md
and THREAT_MODEL.md.
"""

from __future__ import annotations

from .breaker import BreakerConfig, CircuitBreaker
from .capability import (
    ACTION_CLASSES,
    MUTATING_ACTIONS,
    READ_ACTIONS,
    TOOL_ACTION_CLASSES,
    CapabilityBroker,
    required_action,
)
from .gate import (
    ALLOW,
    APPROVALS_NAME,
    BLOCK,
    DEFAULT_TOOL_POLICY,
    EGRESS_TOOLS,
    EXEC_TOOLS,
    FILE_TOOLS,
    GATE_VERSION,
    HOLD,
    INGEST_TOOLS,
    KILLSWITCH_NAME,
    LEDGER_NAME,
    SCHEMA_LEDGER,
    AegisGate,
    BlackBoxLedger,
    KillSwitch,
    canonical_json,
    compute_entry_hash,
    is_sensitive_path,
    mask_obj,
    mask_text,
    scan_dangerous_command,
    scan_injection,
    scan_pii,
    scan_secrets,
    verify_chain,
)
from .hitl_snapshot import (
    DEFAULT_HITL_QUORUM_OVERRIDES,
    HITLManager,
    SnapshotError,
    SnapshotManager,
)
from .inbound_adapter import EVASION_VERSION, InboundInspector, inbound_rule_catalog
from .limits import (
    LimitExceeded,
    MAX_DEPTH,
    MAX_JSON_BYTES,
    MAX_TEXT_CHARS,
    MAX_TOTAL_CHARS,
    enforce_limits,
    safe_json_loads,
)
from .mcp_wrapper import (
    AegisPipeline,
    WrappedMcpServer,
    WrappedTool,
    create_default_pipeline,
    wrap_mcp_server,
    wrap_tool,
)
from .outbound_adapter import DEFAULT_OUTBOUND_RULES, OutboundInspector
from .pipeline_10layer import PIPELINE_VERSION, Aegis10LayerPipeline
from .redteam_drift import (
    AttackScenario,
    BehaviorBaseline,
    BehaviorDriftMonitor,
    RedTeamHarness,
)
from .sandbox import SandboxGuard, SandboxViolation
from .shield import (
    DEFAULT_WORKDIR,
    AegisShield,
    call_tool,
    evaluate,
    get_default_shield,
    killswitch,
    reset_default_shield,
    verify,
)
from .verifier import (
    CompositeVerifier,
    DeterministicRiskVerifier,
    IndependentPolicyVerifier,
    LLMVerifierHook,
    NullLLMVerifier,
    VerifierContext,
    VerifierVerdict,
)

__version__ = "1.0.1"

__all__ = [
    "__version__",
    # ---- single public API --------------------------------------------
    "AegisShield",
    "evaluate",
    "call_tool",
    "verify",
    "killswitch",
    "get_default_shield",
    "reset_default_shield",
    "DEFAULT_WORKDIR",
    # ---- 3-belt pipeline / wrappers (also used by benchmark_200) ------
    "AegisPipeline",
    "Aegis10LayerPipeline",
    "AegisGate",
    "BlackBoxLedger",
    "KillSwitch",
    "create_default_pipeline",
    "wrap_tool",
    "wrap_mcp_server",
    "WrappedTool",
    "WrappedMcpServer",
    # ---- adapters ------------------------------------------------------
    "InboundInspector",
    "OutboundInspector",
    "inbound_rule_catalog",
    "DEFAULT_OUTBOUND_RULES",
    "EVASION_VERSION",
    # ---- gate helpers / constants -------------------------------------
    "ALLOW",
    "HOLD",
    "BLOCK",
    "DEFAULT_TOOL_POLICY",
    "EGRESS_TOOLS",
    "EXEC_TOOLS",
    "FILE_TOOLS",
    "INGEST_TOOLS",
    "verify_chain",
    "compute_entry_hash",
    "scan_secrets",
    "scan_pii",
    "scan_dangerous_command",
    "scan_injection",
    "is_sensitive_path",
    "mask_text",
    "mask_obj",
    "canonical_json",
    "GATE_VERSION",
    "PIPELINE_VERSION",
    "LEDGER_NAME",
    "KILLSWITCH_NAME",
    "APPROVALS_NAME",
    "SCHEMA_LEDGER",
    # ---- L5..L10 ------------------------------------------------------
    "CapabilityBroker",
    "TOOL_ACTION_CLASSES",
    "ACTION_CLASSES",
    "READ_ACTIONS",
    "MUTATING_ACTIONS",
    "required_action",
    "SandboxGuard",
    "SandboxViolation",
    "IndependentPolicyVerifier",
    "DeterministicRiskVerifier",
    "CompositeVerifier",
    "LLMVerifierHook",
    "NullLLMVerifier",
    "VerifierContext",
    "VerifierVerdict",
    "CircuitBreaker",
    "BreakerConfig",
    "HITLManager",
    "SnapshotManager",
    "SnapshotError",
    "DEFAULT_HITL_QUORUM_OVERRIDES",
    "RedTeamHarness",
    "AttackScenario",
    "BehaviorDriftMonitor",
    "BehaviorBaseline",
    # ---- limits --------------------------------------------------------
    "LimitExceeded",
    "MAX_DEPTH",
    "MAX_JSON_BYTES",
    "MAX_TEXT_CHARS",
    "MAX_TOTAL_CHARS",
    "enforce_limits",
    "safe_json_loads",
]
