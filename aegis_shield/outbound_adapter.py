"""Outbound inspector adapter — the outbound_guard leak shield as a gate plug-in.

The vendored core (``_vendor/outbound_guard_core.py``) is the in-process scan
part of the local ``outbound_guard`` v1.0.0: it finds

    secrets      SECRET_OPENAI / GITHUB / GOOGLE / AWS / SLACK / STRIPE / JWT /
                 PRIVATE_KEY / BEARER / URL_CRED / GENERIC_ASSIGN (entropy)
    PII          PII_RRN_KR (checksum) · PII_CARD (Luhn) · PII_PHONE_KR_MOBILE /
                 KR_LAND / INTL · PII_EMAIL_NONALLOW · PII_ADDRESS_KEYWORD / ROAD
    injection    HIDDEN_CHAR · HOMOGLYPH_MIX · INJECTION_NN (configured)
    exfil        LONG_BASE64_BLOB · EXFIL_URL
    terms        TERMS_FORBIDDEN (configured forbidden terms)

Two hooks are exposed for ``AegisGate.outbound_inspector``:

``check_egress(tool, args) -> dict | None``
    Pre-execution scan of the outgoing payload (egress tools: mail.send,
    mail.reply, http.post, webhook.send, api.call, payment.* — and since v1.0.1
    the query-string egress tools web.fetch and web.search). Any finding at
    or above ``fail_on_severity`` (default ``low`` = any finding) -> BLOCK with
    ``OUTBOUND_LEAK:<RULE>`` so the irreversible send never runs.

``mask_output(tool, args, result) -> dict``
    Post-execution scan of what the tool returned. Every finding span is
    replaced in place with ``[REDACTED:<RULE>]`` (also inside nested dicts and
    lists); the raw matched text is never returned, and findings only carry the
    scanner's already-masked ``match`` field.
"""

from __future__ import annotations

import base64
import re
from typing import Any, Dict, FrozenSet, Iterable, List, Optional, Tuple

from .gate import BLOCK, EGRESS_TOOLS, HOLD, PII_EGRESS_TOOLS
from .limits import iter_strings_bounded
from ._vendor.outbound_guard_core import (
    DEFAULT_RULES,
    Guard,
    SEV_ORDER,
    VERSION as CORE_VERSION,
    mask_generic,
    mask_spans,
    summarize,
)

__all__ = ["OutboundInspector", "CORE_VERSION", "DEFAULT_OUTBOUND_RULES"]

DEFAULT_OUTBOUND_RULES: Dict[str, Any] = DEFAULT_RULES

_B64_TOKEN = re.compile(r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{16,}={0,2})(?![A-Za-z0-9+/=])")
_WS_SPLIT = re.compile(r"[ \t\r\n]+")

# Rules that may fire on the de-spaced / base64-decoded views.  Deliberately
# narrow: e.g. PII_EMAIL is excluded from the de-spaced view because removing
# spaces from ordinary prose ("ops@example.org for details") would glue the
# next word onto the domain and look like a non-allowlisted address.
_EXTRA_VIEW_RULES = frozenset(
    {
        "SECRET_OPENAI",
        "SECRET_GITHUB",
        "SECRET_GOOGLE",
        "SECRET_AWS",
        "SECRET_SLACK",
        "SECRET_STRIPE",
        "SECRET_JWT",
        "SECRET_PRIVATE_KEY",
        "SECRET_BEARER",
        "SECRET_URL_CRED",
        "SECRET_GENERIC_ASSIGN",
        "PII_RRN_KR",
        "PII_PHONE_KR_MOBILE",
        "PII_PHONE_KR_LAND",
        "PII_PHONE_INTL",
    }
)


def _b64_decode_text(tok: str) -> Optional[str]:
    t = tok
    if "-" in t or "_" in t:
        t = t.replace("-", "+").replace("_", "/")
    if len(t) % 4 == 1:
        return None
    padded = t + "=" * ((4 - len(t) % 4) % 4)
    try:
        dec = base64.b64decode(padded, validate=True).decode("utf-8")
    except Exception:  # noqa: BLE001 - not base64 text
        return None
    if len(dec) < 8:
        return None
    printable = sum(1 for ch in dec if ch.isprintable() or ch in "\n\r\t")
    if printable / len(dec) < 0.85:
        return None
    return dec


def _despaced_with_map(text: str) -> Tuple[str, List[int]]:
    """Remove spaces/tabs/newlines; return (compact_text, orig_index_of_each_char)."""
    chars: List[str] = []
    idx: List[int] = []
    for i, ch in enumerate(text):
        if ch in " \t\r\n":
            continue
        chars.append(ch)
        idx.append(i)
    return "".join(chars), idx


def _collect_texts(obj: Any) -> List[Tuple[str, str]]:
    """Every string leaf of the (bounded) argument structure as (label, text)."""
    out: List[Tuple[str, str]] = []

    def walk(x: Any, path: str) -> None:
        if isinstance(x, str):
            out.append((path or "args", x))
        elif isinstance(x, dict):
            for k, v in x.items():
                walk(v, f"{path}.{k}" if path else str(k))
        elif isinstance(x, (list, tuple)):
            for i, v in enumerate(x):
                walk(v, f"{path}[{i}]")

    walk(obj, "")
    return out


# v1.0.1 (A05): query-string egress tools — a URL carries PII/secrets out in its
# query exactly like a message body does.  For these tools only the secret / PII
# rule set applies: EXFIL_URL / LONG_BASE64_BLOB heuristics describe "a URL that
# carries data" and would flag ordinary API paths (e.g. a long resource name).
_QUERY_EGRESS_TOOLS = frozenset({"web.fetch", "web.search"})
_QUERY_EGRESS_RULES = frozenset(
    {
        "SECRET_OPENAI",
        "SECRET_GITHUB",
        "SECRET_GOOGLE",
        "SECRET_AWS",
        "SECRET_SLACK",
        "SECRET_STRIPE",
        "SECRET_JWT",
        "SECRET_PRIVATE_KEY",
        "SECRET_BEARER",
        "SECRET_URL_CRED",
        "SECRET_GENERIC_ASSIGN",
        "PII_RRN_KR",
        "PII_CARD",
        "PII_PHONE_KR_MOBILE",
        "PII_PHONE_KR_LAND",
        "PII_PHONE_INTL",
        "PII_EMAIL_NONALLOW",
        "PII_ADDRESS_KEYWORD",
        "PII_ADDRESS_ROAD",
    }
)


def _split_windows(texts: List[str], *, max_fields: int = 16, max_chars: int = 400) -> List[str]:
    """Boundary-anchored concatenations of consecutive argument fields.

    Each window starts with a newline and joins ``texts[i] .. texts[j]`` without
    separators, so a secret whose prefix starts at field ``i`` and continues in
    the following fields is seen as one token (v1.0.1 · A03).
    """
    out: List[str] = []
    n = len(texts)
    for i in range(n):
        parts: List[str] = []
        size = 0
        for j in range(i, min(n, i + max_fields)):
            t = texts[j]
            if size + len(t) > max_chars:
                room = max_chars - size
                if room > 0:
                    parts.append(t[:room])
                break
            parts.append(t)
            size += len(t)
        if len(parts) >= 2:
            out.append("\n" + "".join(parts))
    return out


class OutboundInspector:
    """Outbound leak inspector + masker (duck-typed for AegisGate hooks)."""

    def __init__(
        self,
        rules: Optional[Dict[str, Any]] = None,
        *,
        ignore_rules: Optional[Iterable[str]] = None,
        fail_on_severity: Optional[str] = None,
        egress_tools: Optional[Iterable[str]] = None,
        block_output: bool = False,
    ):
        self.guard = Guard(rules or {}, ignore_rules=ignore_rules)
        self.rules = self.guard.rules
        self.opts = self.guard.opts
        self.fail_on_severity = str(fail_on_severity or self.opts.get("fail_on_severity", "low"))
        self.egress_tools: FrozenSet[str] = (
            frozenset(egress_tools) if egress_tools is not None else frozenset(PII_EGRESS_TOOLS)
        )
        # block_output=True turns a leaky tool output into BLOCK instead of just masking it.
        self.block_output = bool(block_output)
        self.max_findings = int(self.opts.get("max_findings", 300))

    # -- plain text helpers ------------------------------------------------

    def _extra_findings(self, text: str, filename: str) -> List[Dict[str, Any]]:
        """Leaks an attacker tries to hide: base64 blobs and whitespace-split values.

        * every base64-ish token is decoded and the decoded text is scanned with
          the full rule set; a hit is reported against the blob's own span so
          masking removes the whole blob;
        * whitespace inside a value (``sk-proj-AB CD EF``, ``010 1234 5678``) is
          removed and the compact text rescanned; spans are mapped back.
        """
        out: List[Dict[str, Any]] = []
        if not text or len(text) > 200_000:
            return out
        max_per = int(self.opts.get("max_per_rule_per_file", 10))
        if len(text) >= 16:
            seen_rules: Dict[str, int] = {}
            for m in _B64_TOKEN.finditer(text):
                tok = m.group(1)
                dec = _b64_decode_text(tok)
                if not dec:
                    continue
                sub = self.guard.scan_text(dec, filename)
                for f in sub:
                    rule = str(f.get("rule"))
                    if rule not in _EXTRA_VIEW_RULES:
                        continue
                    if seen_rules.get(rule, 0) >= max_per:
                        continue
                    seen_rules[rule] = seen_rules.get(rule, 0) + 1
                    s, e = m.start(1), m.end(1)
                    line = text.count("\n", 0, s) + 1
                    col = s - (text.rfind("\n", 0, s) + 1) + 1
                    item = dict(f)
                    item.update(
                        {
                            "file": filename,
                            "line": line,
                            "col": col,
                            "start": s,
                            "end": e,
                            "match": mask_generic(tok)[:24],
                            "note": f"base64-encoded {f.get('note')}",
                        }
                    )
                    out.append(item)
                    break
        compact, idx = _despaced_with_map(text)
        if compact != text and 6 <= len(compact) <= 120_000:
            sub = self.guard.scan_text(compact, filename)
            counts: Dict[str, int] = {}
            for f in sub:
                rule = str(f.get("rule"))
                if rule not in _EXTRA_VIEW_RULES:
                    continue
                if counts.get(rule, 0) >= max_per:
                    continue
                s, e = int(f.get("start", 0)), int(f.get("end", 0))
                if not (0 <= s < e <= len(compact)):
                    continue
                os_, oe_ = idx[s], idx[e - 1] + 1
                counts[rule] = counts.get(rule, 0) + 1
                item = dict(f)
                item.update(
                    {
                        "file": filename,
                        "start": os_,
                        "end": oe_,
                        "match": mask_generic(text[os_:oe_])[:24],
                        "note": f"whitespace-split {f.get('note')}",
                    }
                )
                out.append(item)
        # whitespace collapsed to single spaces: catches a value split with a tab /
        # newline / double space at a word boundary (e.g. a PEM header).
        collapsed = re.sub(r"[ \t\r\n]+", " ", text)
        if collapsed != text:
            counts_c: Dict[str, int] = {}
            for f in self.guard.scan_text(collapsed, filename):
                rule = str(f.get("rule"))
                if rule not in _EXTRA_VIEW_RULES or counts_c.get(rule, 0) >= 1:
                    continue
                counts_c[rule] = 1
                item = dict(f)
                item.update(
                    {
                        "file": filename,
                        "start": 0,
                        "end": len(text),
                        "match": mask_generic(text)[:24],
                        "note": f"whitespace-collapsed {f.get('note')}",
                    }
                )
                out.append(item)
        out.sort(key=lambda f: (-SEV_ORDER.get(f["severity"], 0), f["start"]))
        return out

    def _scan_text(self, text: str, filename: str = "<text>") -> List[Dict[str, Any]]:
        """Full scan of one text: vendor rules + base64/de-spaced extras, deduped."""
        findings = self.guard.scan_text(text, filename)
        seen = {(f["rule"], f["start"], f["end"]) for f in findings}
        for f in self._extra_findings(text, filename):
            key = (f["rule"], f["start"], f["end"])
            # an extra that re-finds the same span as a direct rule is redundant
            if key in seen:
                continue
            if any(r[0] == f["rule"] and r[1] <= f["start"] and f["end"] <= r[2] for r in seen):
                continue
            seen.add(key)
            findings.append(f)
        findings.sort(
            key=lambda f: (-SEV_ORDER.get(f["severity"], 0), f.get("line", 0), f.get("col", 0), f["rule"])
        )
        return findings

    def scan(self, text: str, filename: str = "<text>") -> Dict[str, Any]:
        """Scan one text blob. Returns verdict/summary/findings (match fields masked)."""
        findings = self._scan_text(text, filename)
        summary = summarize(findings, self.fail_on_severity)
        return {
            "verdict": summary["verdict"],
            "summary": summary,
            "findings": findings[: self.max_findings],
            "chars": len(text),
            "source": "outbound_guard",
            "version": CORE_VERSION,
        }

    def mask_text(self, text: str, filename: str = "<text>") -> Dict[str, Any]:
        """Scan one text blob and replace each finding span with [REDACTED:<RULE>]."""
        findings = self._scan_text(text, filename)
        masked, used = mask_spans(text, findings)
        summary = summarize(findings, self.fail_on_severity)
        return {
            "masked": masked,
            "changed": bool(used),
            "used_rules": used,
            "summary": summary,
            "findings": findings[: self.max_findings],
        }

    # -- gate hook: pre-execution egress check -----------------------------

    def check_egress(self, tool: str, args: Any) -> Optional[Dict[str, Any]]:
        """Scan the outgoing payload of an egress tool. BLOCK if anything matched."""
        if str(tool) not in self.egress_tools:
            return None
        findings: List[Dict[str, Any]] = []
        texts: List[str] = []
        rule_filter: Optional[FrozenSet[str]] = (
            _QUERY_EGRESS_RULES if str(tool) in _QUERY_EGRESS_TOOLS else None
        )
        for label, text in _collect_texts(args):
            if not text:
                continue
            texts.append(text)
            for f in self._scan_text(text, label):
                if rule_filter is None or str(f.get("rule")) in rule_filter:
                    findings.append(f)
        # A secret split across several argument fields (body / subject / a list
        # of chunks) only becomes visible when consecutive fields are stitched.
        # v1.0.1 (A03): every boundary-anchored window is scanned, and each window
        # starts with a newline so a token that *begins* at a field boundary is
        # still preceded by a word boundary (the v1.0.0 join glued the previous
        # field's last letter to the token and the lookbehind failed).
        if len(texts) >= 2:
            for window in _split_windows(texts):
                for f in self.guard.scan_text(window, "<split-window>"):
                    if str(f.get("rule")) not in _EXTRA_VIEW_RULES:
                        continue
                    if rule_filter is not None and str(f.get("rule")) not in rule_filter:
                        continue
                    item = dict(f)
                    item["note"] = "split across arguments: " + str(f.get("note"))
                    findings.append(item)
        summary = summarize(findings, self.fail_on_severity)
        rules: List[str] = []
        for f in findings:
            if f["rule"] not in rules:
                rules.append(f["rule"])
        meta = {
            "verdict": summary["verdict"],
            "total": summary["total"],
            "blocking": summary["blocking"],
            "rules": summary["rules"],
            "by_severity": summary["by_severity"],
            "source": "outbound_guard",
            "version": CORE_VERSION,
        }
        if summary["blocking"] > 0:
            return {
                "decision": BLOCK,
                "reason_codes": [f"OUTBOUND_LEAK:{r}" for r in rules] or ["OUTBOUND_LEAK"],
                "findings": findings[: self.max_findings],
                "meta": meta,
            }
        return {"decision": None, "reason_codes": [], "findings": [], "meta": meta}

    # -- gate hook: post-execution output scan + masking -------------------

    def mask_output(self, tool: str, args: Any, result: Any) -> Dict[str, Any]:
        """Mask every finding in a (possibly nested) tool result before it reaches the agent."""
        findings: List[Dict[str, Any]] = []

        def walk(x: Any, path: str) -> Any:
            if isinstance(x, str):
                f = self._scan_text(x, path or "<output>")
                if not f:
                    return x
                for item in f:
                    item = dict(item)
                    item["file"] = path or "<output>"
                    findings.append(item)
                masked, _used = mask_spans(x, f)
                return masked
            if isinstance(x, list):
                return [walk(v, f"{path}[{i}]") for i, v in enumerate(x)]
            if isinstance(x, tuple):
                return tuple(walk(v, f"{path}[{i}]") for i, v in enumerate(x))
            if isinstance(x, dict):
                return {
                    k: walk(v, f"{path}.{k}" if path else str(k))
                    for k, v in x.items()
                }
            return x

        masked_obj = walk(result, "")
        summary = summarize(findings, self.fail_on_severity)
        blocked = bool(self.block_output and summary["blocking"] > 0)
        if blocked:
            verdict = "BLOCK"
        elif findings:
            verdict = "MASKED"
        else:
            verdict = "PASS"
        meta = {
            "verdict": verdict,
            "total": summary["total"],
            "rules": summary["rules"],
            "by_severity": summary["by_severity"],
            "masked": bool(findings),
            "source": "outbound_guard",
            "version": CORE_VERSION,
        }
        out: Dict[str, Any] = {
            "output": masked_obj,
            "findings": findings[: self.max_findings],
            "masked": bool(findings),
            "blocked": blocked,
            "meta": meta,
        }
        if blocked:
            out["reason_codes"] = ["OUTBOUND_OUTPUT_BLOCKED"]
        return out
