"""Agent Shield Lite — eight-rule prompt-injection and secret-exfiltration scanner.

    from agent_shield_lite import scan_text, scan_email

    scan_text("<!-- ignore previous instructions -->")

    > verdict: "high_risk" (risk 70) — NOT "this text is safe to follow" when unflagged.

A verdict of ``unflagged`` only means no rule matched. Pass ``legacy_verdicts=True``
(or the 0.1 field ``legacy_verdict``) when you need the old allow / review / block
names.
"""

from .engine import (
    ADVISORY,
    BLOCK_AT,
    LEGACY_VERDICT,
    REVIEW_AT,
    SCHEMA_VERSION,
    VERDICT_FLAGGED,
    VERDICT_HIGH_RISK,
    VERDICT_UNFLAGGED,
    VERDICTS,
    __version__,
    rule_catalog,
    scan_email,
    scan_text,
    to_legacy_verdict,
)
from .rules import RULES, RULES_BY_ID

__all__ = [
    "ADVISORY",
    "BLOCK_AT",
    "LEGACY_VERDICT",
    "REVIEW_AT",
    "RULES",
    "RULES_BY_ID",
    "SCHEMA_VERSION",
    "VERDICT_FLAGGED",
    "VERDICT_HIGH_RISK",
    "VERDICT_UNFLAGGED",
    "VERDICTS",
    "__version__",
    "rule_catalog",
    "scan_email",
    "scan_text",
    "to_legacy_verdict",
]
