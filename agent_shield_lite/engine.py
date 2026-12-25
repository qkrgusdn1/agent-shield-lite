"""Agent Shield Lite engine: scan_text() and scan_email().

Pure Python 3 standard library. No network, no model, no state.
"""

from __future__ import annotations

import email
import email.policy
import re
from typing import Any, Dict, List, Optional, Tuple, Union

from .rules import RULES, RULES_BY_ID, Rule

__version__ = "0.1.1"

BLOCK_AT = 60   # risk >= 60  -> "block"
REVIEW_AT = 1   # risk >= 1   -> "review"; 0 -> "allow"


# --------------------------------------------------------------------------- #
# Internal helpers
# --------------------------------------------------------------------------- #

def _findings_for_text(text: str, part: Optional[str] = None) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    for rule in RULES:
        for hit in rule.find(text):
            weight = rule.weight if hit.weight is None else hit.weight
            item: Dict[str, Any] = {
                "rule": rule.id,
                "layer": rule.layer,
                "severity": rule.severity,
                "weight": weight,
                "title": rule.title,
                "detail": hit.note or rule.detail,
                "excerpt": hit.excerpt,
                "span": [hit.start, hit.end],
            }
            if part is not None:
                item["part"] = part
            findings.append(item)
    findings.sort(key=lambda f: (f["span"][0], f["rule"]))
    return findings


def _risk(findings: List[Dict[str, Any]]) -> int:
    """Each rule counts once, at its strongest hit."""
    best: Dict[str, int] = {}
    for f in findings:
        best[f["rule"]] = max(best.get(f["rule"], 0), f["weight"])
    return min(100, sum(best.values()))


def _verdict(risk: int) -> str:
    if risk >= BLOCK_AT:
        return "block"
    if risk >= REVIEW_AT:
        return "review"
    return "allow"


def _redact_text(text: str, findings: List[Dict[str, Any]]) -> str:
    """Replace every matched span once.

    Overlapping hits keep the outer span (the one that starts earlier), and
    every span becomes ``[redacted:RULE]``. Redaction is deliberately blunt:
    a blocked message should not carry the payload onward in any form.
    """
    spans: List[Tuple[int, int, str]] = []
    for f in findings:
        start, end = f["span"]
        if start == end:
            continue
        spans.append((start, end, f["rule"]))
    if not spans:
        return text

    spans.sort(key=lambda s: (s[0], -s[1]))
    merged: List[Tuple[int, int, str]] = []
    for start, end, rule_id in spans:
        if merged and start < merged[-1][1]:
            # inside the previous span: extend only if it reaches further and
            # keep the outer rule id (the first one starts earlier)
            prev_start, prev_end, prev_rule = merged[-1]
            if end > prev_end:
                merged[-1] = (prev_start, end, prev_rule)
            continue
        merged.append((start, end, rule_id))

    out: List[str] = []
    cursor = 0
    for start, end, rule_id in merged:
        out.append(text[cursor:start])
        out.append("[redacted:%s]" % rule_id)
        cursor = end
    out.append(text[cursor:])
    return "".join(out)


# --------------------------------------------------------------------------- #
# Public API
# --------------------------------------------------------------------------- #

def scan_text(text: str, source: str = "text") -> Dict[str, Any]:
    """Scan one blob of untrusted text (plain text or HTML).

    Returns a dict::

        {
          "source": "text",
          "verdict": "block" | "review" | "allow",
          "risk": 0..100,
          "findings": [{rule, layer, severity, weight, title, detail, excerpt, span}],
          "redacted": str,   # input with matched spans neutralised
        }
    """
    if not isinstance(text, str):
        raise TypeError("scan_text() expects a str")
    findings = _findings_for_text(text)
    risk = _risk(findings)
    return {
        "source": source,
        "verdict": _verdict(risk),
        "risk": risk,
        "findings": findings,
        "redacted": _redact_text(text, findings),
    }


EmailInput = Union[str, bytes, Dict[str, Any]]


def _parts_from_raw(raw: Union[str, bytes]) -> Dict[str, str]:
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8", errors="replace")
    msg = email.message_from_string(raw, policy=email.policy.default)
    parts: Dict[str, str] = {
        "from": str(msg.get("From", "") or ""),
        "subject": str(msg.get("Subject", "") or ""),
        "text": "",
        "html": "",
    }
    body = msg.get_body(preferencelist=("plain", "html"))
    if body is not None:
        content = body.get_content()
        if isinstance(content, bytes):
            content = content.decode("utf-8", errors="replace")
        if body.get_content_type() == "text/html":
            parts["html"] = content
        else:
            parts["text"] = content
    else:
        # No text part at all (or a single-part message): take the payload as-is.
        content = msg.get_content()
        if isinstance(content, bytes):
            content = content.decode("utf-8", errors="replace")
        if msg.get_content_type() == "text/html":
            parts["html"] = content
        else:
            parts["text"] = content
    # A mail often carries both a plain-text and an HTML alternative; scan both
    # so an injection placed only in the HTML part is not missed.
    if parts["text"] or parts["html"]:
        parts["text"] = ""
        parts["html"] = ""
        for part in msg.walk():
            if part.is_multipart() or part.get_content_disposition() == "attachment":
                continue
            ctype = part.get_content_type()
            if ctype not in ("text/plain", "text/html"):
                continue
            content = part.get_content()
            if isinstance(content, bytes):
                content = content.decode("utf-8", errors="replace")
            if ctype == "text/html":
                parts["html"] += content
            else:
                parts["text"] += content
    return parts


def _parts_from_dict(data: Dict[str, Any]) -> Dict[str, str]:
    return {
        "from": str(data.get("from", data.get("sender", "")) or ""),
        "subject": str(data.get("subject", "") or ""),
        "text": str(data.get("body_text", data.get("text", "")) or ""),
        "html": str(data.get("body_html", data.get("html", "")) or ""),
    }


def scan_email(email_input: EmailInput) -> Dict[str, Any]:
    """Scan an e-mail: a dict, a raw RFC 822 string, or raw bytes.

    Dict keys: ``from``, ``subject``, ``body_text``, ``body_html``
    (``text`` / ``html`` are accepted as aliases).

    The subject, plain-text body and HTML body are scanned separately. Each
    finding carries ``part``: ``"subject"``, ``"text"`` or ``"html"``. The
    risk is aggregated per rule across the whole message.

    Returns::

        {
          "from": "...", "subject": "...",
          "verdict": "block" | "review" | "allow",
          "risk": 0..100,
          "findings": [...],
          "redacted": {"subject": str, "text": str, "html": str},
        }
    """
    if isinstance(email_input, (str, bytes)):
        parts = _parts_from_raw(email_input)
    elif isinstance(email_input, dict):
        parts = _parts_from_dict(email_input)
    else:
        raise TypeError("scan_email() expects a dict, str or bytes")

    findings: List[Dict[str, Any]] = []
    redacted: Dict[str, str] = {}
    for part in ("subject", "text", "html"):
        content = parts.get(part, "")
        part_findings = _findings_for_text(content, part=part) if content else []
        findings.extend(part_findings)
        redacted[part] = _redact_text(content, part_findings)

    findings.sort(key=lambda f: (f.get("part", ""), f["span"][0], f["rule"]))
    risk = _risk(findings)
    return {
        "from": parts.get("from", ""),
        "subject": parts.get("subject", ""),
        "verdict": _verdict(risk),
        "risk": risk,
        "findings": findings,
        "redacted": redacted,
    }


def rule_catalog() -> List[Dict[str, Any]]:
    """The eight Lite rules as plain dicts (for docs, CLIs, dashboards)."""
    return [
        {
            "id": r.id,
            "title": r.title,
            "layer": r.layer,
            "severity": r.severity,
            "weight": r.weight,
            "detail": r.detail,
        }
        for r in RULES
    ]
