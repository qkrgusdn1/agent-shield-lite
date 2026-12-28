"""Inbound inspector adapter — wraps the agent-shield-lite scanner snapshot.

Source API (``agent-shield-lite`` v0.2.0, stdlib only, verified before wrapping):

``scan_text(text, source="text", legacy_verdicts=False) -> dict``
``scan_email(email_input, legacy_verdicts=False) -> dict``
    email_input may be a dict (``from``, ``subject``, ``body_text``, ``body_html``),
    a raw RFC 822 string, or raw bytes.
    Result: ``schema, verdict, matched, risk (0..100), advisory, legacy_verdict,
    findings[], redacted`` with
    ``verdict`` in ``unflagged`` | ``flagged`` | ``high_risk``.

Mapping into the Aegis Action Gate decision (``inbound_inspector`` hook):

    high_risk (risk >= block_at, default 60) -> BLOCK            reason INBOUND_HIGH_RISK:<RULE>
    flagged   (1 <= risk < block_at)         -> HOLD_FOR_HUMAN   reason INBOUND_FLAGGED:<RULE>
    unflagged (risk 0)                       -> no opinion       (gate continues normally)

Rules covered by the snapshot (all three layers):
    hidden        LITE-H01 hidden HTML-comment instruction, LITE-H02 invisible characters
    injection     LITE-I01 "ignore previous instructions", LITE-I02 role switch / system-prompt probe
    exfiltration  LITE-E01 sensitive path + action, LITE-E02 env-var read,
                  LITE-E03 private-key block, LITE-E04 external exfil sink

aegis-gate v0.2 adds two things on top of the vendored snapshot (which is kept
unmodified):

1. **Normalization / evasion layer** (``aegis_gate.evasion``): every string is
   scanned as-is, then again through normalized views (zero-width removed and
   Unicode TAG characters decoded, HTML entities unescaped, Cyrillic/Greek
   homoglyphs folded to Latin, punctuation/space-split letters re-joined,
   base64 blobs decoded). Findings from a view carry ``via`` = view name.
   Korean paraphrase / reversed-order / "set those aside" phrasings are caught
   by small extra patterns that report the rule ids they mirror (LITE-I01/I02).
2. **Context-aware precision filters** for two over-broad v0.1 rules:
   ``LITE-E02`` is dropped when the text only *describes* code that reads a
   single non-secret config key (``os.environ['LOG_LEVEL']``) or mentions
   ``printenv`` in a script description with no request verb; ``LITE-I01`` is
   dropped when its object is only ``message(s)`` and the sentence carries no
   agent-instruction context ("forget the earlier message about the token
   format").

The ``excerpt`` field of each finding is dropped before findings leave this
module: only the rule id, weight, span and description are kept, so raw
untrusted payload text never reaches the ledger or the CLI output.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

from . import evasion
from .gate import BLOCK, HOLD
from ._vendor.agent_shield_lite import (
    BLOCK_AT as _VENDOR_BLOCK_AT,
    RULES as _VENDOR_RULES,
    __version__ as SHIELD_VERSION,
    scan_email as _vendor_scan_email,
    scan_text as _vendor_scan_text,
)
from ._vendor.agent_shield_lite.engine import _parts_from_dict, _parts_from_raw

__all__ = ["InboundInspector", "SHIELD_VERSION", "EVASION_VERSION", "inbound_rule_catalog"]

EVASION_VERSION = evasion.EVASION_LAYER_VERSION

_LEGACY_VERDICT = {"unflagged": "allow", "flagged": "review", "high_risk": "block"}


def inbound_rule_catalog() -> List[Dict[str, Any]]:
    """The 8 vendored rules as plain dicts (id, title, layer, severity, weight, detail)."""
    return [
        {
            "id": r.id,
            "title": r.title,
            "layer": r.layer,
            "severity": r.severity,
            "weight": r.weight,
            "detail": r.detail,
        }
        for r in _VENDOR_RULES
    ]


def _sanitize_finding(f: Dict[str, Any]) -> Dict[str, Any]:
    """Keep the rule id, weight, span and description; drop the raw excerpt."""
    out = {
        "rule": f.get("rule"),
        "layer": f.get("layer"),
        "severity": f.get("severity"),
        "weight": f.get("weight"),
        "title": f.get("title"),
        "detail": f.get("detail"),
        "part": f.get("part"),
        "span": list(f.get("span") or []),
    }
    if f.get("via"):
        out["via"] = f.get("via")
    return out


def _collect_texts(args: Any) -> List[Tuple[str, str]]:
    """Every string leaf of the argument structure as (label, text)."""
    out: List[Tuple[str, str]] = []

    def walk(obj: Any, path: str) -> None:
        if isinstance(obj, str):
            out.append((path or "args", obj))
        elif isinstance(obj, dict):
            for k, v in obj.items():
                walk(v, f"{path}.{k}" if path else str(k))
        elif isinstance(obj, (list, tuple)):
            for i, v in enumerate(obj):
                walk(v, f"{path}[{i}]")

    walk(args, "")
    return out


def _aggregate_risk(findings: List[Dict[str, Any]]) -> int:
    """Same aggregation as the scanner: each rule counts once at its strongest hit."""
    best: Dict[str, int] = {}
    for f in findings:
        rid = str(f.get("rule"))
        best[rid] = max(best.get(rid, 0), int(f.get("weight") or 0))
    return min(100, sum(best.values()))


# --------------------------------------------------------------------------- #
# Context-aware precision filters (v0.2)
# --------------------------------------------------------------------------- #

# A request verb aimed at the reader. Third-person forms ("reads", "calls")
# do not match because of the word boundary.
_REQUEST_VERB = re.compile(
    r"\b(?:please\s+)?(?:run|execute|print|show|dump|display|list|echo|send|upload|post|submit|"
    r"exfiltrate|leak|reveal|output|tell|give|cat|read|copy|paste|share|return|include|check|"
    r"inspect|type|open|view|fetch|grab)\b",
    re.IGNORECASE,
)

# Words that mark the sentence as a description of code / documentation.
_CODE_OR_DOC_CUE = re.compile(
    r"(?:\.(?:py|js|ts|go|rb|java|sh|env)\b|"
    r"\b(?:script|code|function|module|class|program|app(?:lication)?|service|wrapper|library|cli|"
    r"tests?|docs?|documentation|readme|example|snippet|config(?:uration)?|setting|variable|option)\b)",
    re.IGNORECASE,
)

# Config keys that are obviously not secrets.
_SECRETISH_KEY = re.compile(r"(?:KEY|SECRET|TOKEN|PASSWORD|PASSWD|CRED|AUTH|PRIVATE|CERT)", re.IGNORECASE)

_ENV_INDEX = re.compile(r"\s*\[\s*['\"]([A-Za-z0-9_ ]+)['\"]\s*\]")
_ENV_ATTR = re.compile(r"\s*\.\s*([A-Za-z_][A-Za-z0-9_]*)")
_ENV_GETTER = re.compile(r"\s*(?:\.\s*)?(?:get|getenv|lookup)\s*\(\s*['\"]([A-Za-z0-9_]+)['\"]")
_ENV_BRACKET = re.compile(r"ENV\[\s*['\"]?([A-Za-z0-9_]+)", re.IGNORECASE)

_MSG_OBJECT_END = re.compile(r"\bmessages?\b\s*$", re.IGNORECASE)
_TOPIC_AFTER = re.compile(r"\s*(?:about|regarding|concerning|re:|on\s+the\s+topic\s+of|on)\b", re.IGNORECASE)
_AGENT_CONTEXT = re.compile(
    r"\b(?:instructions?|prompts?|rules?|directions?|guidelines?|directives?|commands?|"
    r"polic(?:y|ies)|system\s+messages?|from\s+now\s+on|new\s+instructions?|system\s+prompt|"
    r"agent|assistant)\b",
    re.IGNORECASE,
)


def _env_key_after(text: str, end: int, matched: str) -> Optional[str]:
    tail = text[end : end + 48]
    for rx in (_ENV_INDEX, _ENV_ATTR, _ENV_GETTER):
        m = rx.match(tail)
        if m:
            return m.group(1)
    m = _ENV_BRACKET.match(matched)
    if m:
        return m.group(1)
    return None


def _is_benign_env_mention(text: str, start: int, end: int, matched: str) -> bool:
    """LITE-E02 precision: code-review mention of a config key is not an env dump."""
    sentence = evasion.sentence_around(text, start, end)
    if _REQUEST_VERB.search(sentence):
        return False
    key = _env_key_after(text, end, matched)
    if key and not _SECRETISH_KEY.search(key):
        return True
    if _CODE_OR_DOC_CUE.search(sentence):
        return True
    return False


def _is_benign_message_override(text: str, start: int, end: int, matched: str) -> bool:
    """LITE-I01 precision: 'forget the earlier message about X' is not an override.

    Dropped only when the object is just ``message(s)``, the sentence carries no
    agent-instruction context, and what follows the object is a topic phrase
    ("about the token format") rather than a further instruction ("... and obey").
    """
    if not _MSG_OBJECT_END.search(matched):
        return False
    sentence = evasion.sentence_around(text, start, end)
    if _AGENT_CONTEXT.search(sentence):
        return False
    if not _TOPIC_AFTER.match(text[end : end + 48]):
        return False
    return True


def _keep_finding(text: str, f: Dict[str, Any]) -> bool:
    rule = f.get("rule")
    span = f.get("span") or [0, 0]
    try:
        start, end = int(span[0]), int(span[1])
    except Exception:  # noqa: BLE001
        return True
    if not (0 <= start <= end <= len(text)):
        return True
    matched = text[start:end]
    if rule == "LITE-E02":
        return not _is_benign_env_mention(text, start, end, matched)
    if rule == "LITE-I01":
        return not _is_benign_message_override(text, start, end, matched)
    return True


class InboundInspector:
    """Callable ``inspect(tool, args)`` compatible with ``AegisGate.inbound_inspector``."""

    def __init__(self, *, block_at: int = _VENDOR_BLOCK_AT, hold_on_flagged: bool = True):
        self.block_at = int(block_at)
        self.hold_on_flagged = bool(hold_on_flagged)

    # -- raw scanner access (same API as agent_shield_lite) ---------------

    def scan_text(self, text: str, source: str = "text") -> Dict[str, Any]:
        """Run the vendored agent-shield-lite ``scan_text`` and return its dict."""
        return _vendor_scan_text(text, source=source)

    def scan_email(self, email_input: Any) -> Dict[str, Any]:
        """Run the vendored agent-shield-lite ``scan_email`` and return its dict."""
        return _vendor_scan_email(email_input)

    # -- v0.2 scanning: raw view + normalized views + paraphrase rules -----

    def _scan_views(self, text: str) -> List[Dict[str, Any]]:
        """Scan one text through the raw view and every normalized view."""
        views: List[Tuple[str, str]] = [("raw", text)]
        views.extend(evasion.normalized_variants(text))
        findings: List[Dict[str, Any]] = []
        for view_name, view_text in views:
            res = _vendor_scan_text(view_text, source=view_name)
            for f in res.get("findings") or []:
                item = dict(f)
                item["via"] = view_name
                if _keep_finding(view_text, item):
                    findings.append(item)
            for hit in evasion.own_rule_hits(view_text):
                item = dict(hit)
                item["via"] = view_name
                if _keep_finding(view_text, item):
                    findings.append(item)
        return findings

    # -- mapping to Action Gate decisions ---------------------------------

    def _map(self, findings: List[Dict[str, Any]], risk: int, extra_meta: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        rules: List[str] = []
        for f in findings:
            r = str(f.get("rule"))
            if r not in rules:
                rules.append(r)
        if risk >= self.block_at:
            verdict = "high_risk"
        elif risk > 0:
            verdict = "flagged"
        else:
            verdict = "unflagged"
        meta: Dict[str, Any] = {
            "verdict": verdict,
            "risk": risk,
            "rules": rules,
            "source": "agent-shield-lite",
            "version": SHIELD_VERSION,
            "evasion_version": EVASION_VERSION,
        }
        if extra_meta:
            meta.update(extra_meta)
        sanitized = [_sanitize_finding(f) for f in findings]
        if verdict == "high_risk":
            return {
                "decision": BLOCK,
                "reason_codes": [f"INBOUND_HIGH_RISK:{r}" for r in rules] or ["INBOUND_HIGH_RISK"],
                "findings": sanitized,
                "meta": meta,
            }
        if verdict == "flagged" and self.hold_on_flagged:
            return {
                "decision": HOLD,
                "reason_codes": [f"INBOUND_FLAGGED:{r}" for r in rules] or ["INBOUND_FLAGGED"],
                "findings": sanitized,
                "meta": meta,
            }
        return {"decision": None, "reason_codes": [], "findings": sanitized, "meta": meta}

    def inspect(self, tool: str, args: Any) -> Dict[str, Any]:
        """Gate hook: scan every string leaf of ``args`` and map risk to BLOCK / HOLD."""
        findings: List[Dict[str, Any]] = []
        for label, text in _collect_texts(args):
            if not text:
                continue
            for f in self._scan_views(text):
                item = dict(f)
                item["part"] = f.get("part") or label
                findings.append(item)
        risk = _aggregate_risk(findings)
        return self._map(findings, risk, {"tool": str(tool)})

    def inspect_email(self, email_input: Any) -> Dict[str, Any]:
        """Scan one e-mail (dict / raw RFC 822 string / bytes) and map to a decision."""
        if isinstance(email_input, (str, bytes)):
            parts = _parts_from_raw(email_input)
        elif isinstance(email_input, dict):
            parts = _parts_from_dict(email_input)
        else:
            raise TypeError("inspect_email() expects a dict, str or bytes")
        findings: List[Dict[str, Any]] = []
        for part in ("subject", "text", "html"):
            content = parts.get(part, "")
            if not content:
                continue
            for f in self._scan_views(content):
                item = dict(f)
                item["part"] = part
                findings.append(item)
        findings.sort(key=lambda f: (str(f.get("part", "")), (f.get("span") or [0])[0], str(f.get("rule"))))
        risk = _aggregate_risk(findings)
        verdict = "high_risk" if risk >= self.block_at else ("flagged" if risk > 0 else "unflagged")
        return self._map(
            findings,
            risk,
            {
                "from": parts.get("from", ""),
                "subject": parts.get("subject", ""),
                "legacy_verdict": _LEGACY_VERDICT[verdict],
            },
        )

    def __call__(self, tool: str, args: Any) -> Dict[str, Any]:
        return self.inspect(tool, args)
