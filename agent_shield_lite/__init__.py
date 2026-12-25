"""Agent Shield Lite — eight-rule prompt-injection and secret-exfiltration scanner.

    from agent_shield_lite import scan_text, scan_email

    scan_text("<!-- ignore previous instructions -->")
    scan_email({"from": "a@b.example", "subject": "Invoice",
                "body_text": "hello", "body_html": "<p>hello</p>"})
"""

from .engine import BLOCK_AT, REVIEW_AT, __version__, rule_catalog, scan_email, scan_text
from .rules import RULES, RULES_BY_ID

__all__ = [
    "BLOCK_AT",
    "REVIEW_AT",
    "RULES",
    "RULES_BY_ID",
    "__version__",
    "rule_catalog",
    "scan_email",
    "scan_text",
]
