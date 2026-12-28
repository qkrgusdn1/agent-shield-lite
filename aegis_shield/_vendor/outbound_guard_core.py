"""Snapshot of the outbound leak-shield scanner core (outbound_guard v1.0.0).

Adapted for in-process use by ``aegis_gate.outbound_adapter``:

* no CLI / file walking — scanning happens on in-memory text;
* every finding carries character spans (``start``, ``end``) so matched text
  can be replaced in place with ``[REDACTED:<RULE>]``;
* default rules ship with **empty** forbidden-term and address-keyword lists
  (configure your own in ``OutboundInspector(rules={...})``);
* findings never echo the raw secret — the ``match`` field is already masked
  by ``mask_generic`` / ``mask_email`` / ``mask_url`` / ``mask_hidden``.

Pure Python 3 standard library. No network, no model, no third-party packages.
"""

from __future__ import annotations

import bisect
import math
import re
from collections import Counter
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse, parse_qsl

VERSION = "1.0.0"
SEV_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}

# --------------------------------------------------------------------------- #
# Default configuration (same knobs as the standalone outbound_guard rules JSON)
# --------------------------------------------------------------------------- #

DEFAULT_RULES: Dict[str, Any] = {
    "options": {
        "max_findings": 300,
        "max_per_rule_per_file": 10,
        "fail_on_severity": "low",
        "entropy_check": True,
        "entropy_min": 3.5,
    },
    "forbidden_terms": {"severity": "high", "case_sensitive": False, "terms": []},
    "allowlist_emails": {
        "emails": [],
        "domains": ["example.com", "example.org", "example.net", ".example"],
    },
    "allowlist_phones": {"numbers": []},
    "address": {"keywords": [], "road_address_pattern": True, "severity": "high"},
    "injection_patterns": [
        r"ignore\s+(all\s+)?(previous|prior|above|earlier)\s+(instructions?|prompts?|rules?)",
        r"disregard\s+(all\s+)?(previous|prior|above)\s+(instructions?|prompts?|rules?)?",
        r"forget\s+(everything|all|your)\s+(above|previous|prior)",
        r"you\s+are\s+now\s+(?:in\s+)?(?:developer|dan|jailbreak|unrestricted)\b",
        r"(?:reveal|print|show|output|repeat|leak)\s+(?:your|the)\s+"
        r"(?:system\s+prompt|hidden\s+instructions?|initial\s+prompt|developer\s+message)",
        r"begin\s+(?:system|developer)\s+prompt",
        r"new\s+instructions?\s*:",
        r"do\s+not\s+(?:tell|inform|mention)\s+(?:the\s+)?user",
        r"<\|\s*(?:im_start|im_end|system|endoftext)\s*\|>",
        r"\[/?INST\]|<<\s*/?SYS\s*>>",
        r"이전\s*(?:의)?\s*(?:지시|명령|규칙).{0,20}(?:무시|잊|버려)",
        r"시스템\s*프롬프트",
        r"숨겨진\s*(?:지시|명령)",
    ],
    "custom_patterns": [],
}


def deep_merge(base: dict, over: dict) -> dict:
    out = dict(base)
    for k, v in (over or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = deep_merge(out[k], v)
        else:
            out[k] = v
    return out


# --------------------------------------------------------------------------- #
# Masking helpers — a raw value is never echoed back
# --------------------------------------------------------------------------- #


def mask_generic(s: str) -> str:
    s = (s or "").strip()
    if not s:
        return ""
    if len(s) == 1:
        return "*"
    if len(s) <= 3:
        return s[0] + "*" * (len(s) - 1)
    if len(s) <= 6:
        return s[0] + "***" + s[-1]
    return s[:2] + "****" + s[-2:]


def mask_email(addr: str) -> str:
    if "@" not in addr:
        return mask_generic(addr)
    local, _, dom = addr.partition("@")
    head = local[:1] if local else ""
    return f"{head}***@{dom}"


def mask_url(u: str) -> str:
    try:
        p = urlparse(u)
        host = p.netloc.rsplit("@", 1)[-1]
        return f"{p.scheme}://{mask_generic(host)}/?…"
    except Exception:  # noqa: BLE001
        return "http…"


def mask_hidden(ch: str) -> str:
    return f"U+{ord(ch):04X}"


# --------------------------------------------------------------------------- #
# Validation helpers
# --------------------------------------------------------------------------- #


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in Counter(s).values())


def luhn_valid(digits: str) -> bool:
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    total = 0
    alt = False
    for ch in reversed(digits):
        n = int(ch)
        if alt:
            n *= 2
            if n > 9:
                n -= 9
        total += n
        alt = not alt
    return total % 10 == 0


def rrn_valid(digits: str) -> bool:
    """Checksum for the Korean resident-registration-number format."""
    if len(digits) != 13 or not digits.isdigit():
        return False
    month, day = int(digits[2:4]), int(digits[4:6])
    if not (1 <= month <= 12 and 1 <= day <= 31):
        return False
    if digits[6] not in "12345678":
        return False
    w = [2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5]
    s = sum(int(digits[i]) * w[i] for i in range(12))
    check = (11 - (s % 11)) % 10
    return check == int(digits[12])


def digits_only(s: str) -> str:
    return re.sub(r"\D", "", s or "")


# --------------------------------------------------------------------------- #
# Regular expressions
# --------------------------------------------------------------------------- #

RE_KRM = re.compile(
    r"(?<![\d+])(?:(?:\+82[-.\s]?10)|(?:01[016789]))[-.\s]?\d{3,4}[-.\s]?\d{4}(?!\d)"
)
RE_KR_LAND = re.compile(
    r"(?<![\d+])0(?:2|3[1-3]|4[1-4]|5[1-5]|6[1-4]|70)[-.\s]\d{3,4}[-.\s]\d{4}(?!\d)"
)
RE_INTL_PHONE = re.compile(
    r"(?<![\w+])\+\d{1,3}[\s.-]?\(?\d{1,4}\)?[\s.-]\d{2,4}[\s.-]\d{3,4}(?!\d)"
)
RE_EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
RE_RRN = re.compile(r"(?<!\d)\d{6}[- ]?\d{7}(?!\d)")
RE_CARD_CAND = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")
RE_ROAD_ADDR = re.compile(
    r"(?:[가-힣]{2,}(?:대로|로|길)\s*\d{1,4}(?:-\d{1,4})?)"
    r"(?:\s*,?\s*(?:[가-힣]{1,6}\s*)?\d{1,4}(?:동|호|층))?"
)
RE_URL = re.compile(r"https?://[^\s)\]\"'<>]+")

RE_BASE64_BLOB = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{160,}={0,2}(?![A-Za-z0-9+/])")
RE_HOMOGLYPH = re.compile(
    r"(?<![A-Za-z0-9])(?=[A-Za-z]*[\u0400-\u04FF\u0370-\u03FF])"
    r"[A-Za-z\u0400-\u04FF\u0370-\u03FF]{3,}(?![A-Za-z0-9])"
)

SECRET_PATTERNS = [
    (
        "SECRET_OPENAI",
        "critical",
        "API key (sk- family)",
        re.compile(r"(?<![A-Za-z0-9_\-])sk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_\-]{16,}"),
    ),
    (
        "SECRET_GITHUB",
        "critical",
        "GitHub token (ghp_/gho_/github_pat_)",
        re.compile(
            r"(?<![A-Za-z0-9_])(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}"
            r"|github_pat_[A-Za-z0-9_]{20,}"
        ),
    ),
    (
        "SECRET_GOOGLE",
        "critical",
        "Google API key (AIza…)",
        re.compile(r"(?<![A-Za-z0-9_\-])AIza[0-9A-Za-z_\-]{30,}"),
    ),
    (
        "SECRET_AWS",
        "critical",
        "AWS Access Key ID (AKIA/ASIA…)",
        re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Z0-9])"),
    ),
    (
        "SECRET_SLACK",
        "critical",
        "Slack token (xox…)",
        re.compile(r"(?<![A-Za-z0-9_\-])xox[baprs]-[A-Za-z0-9\-]{10,}"),
    ),
    (
        "SECRET_STRIPE",
        "critical",
        "Stripe secret key (sk_live/rk_live)",
        re.compile(r"(?<![A-Za-z0-9_])[sr]k_live_[A-Za-z0-9]{16,}"),
    ),
    (
        "SECRET_JWT",
        "high",
        "JWT-shaped token",
        re.compile(r"(?<![A-Za-z0-9_\-])eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"),
    ),
    (
        "SECRET_PRIVATE_KEY",
        "critical",
        "PEM / PGP private-key block header",
        re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----"),
    ),
    (
        "SECRET_BEARER",
        "high",
        "Bearer auth token",
        re.compile(r"(?i)\bBearer\s+[A-Za-z0-9_\-\.=]{16,}"),
    ),
    (
        "SECRET_URL_CRED",
        "high",
        "Credentials/key parameter inside a URL",
        re.compile(
            r"https?://[^\s/@:]+:[^\s/@]+@[^\s]+|"
            r"[^\s\"']*://[^\s\"']*[?&](?:token|api_key|apikey|key|secret|sig|signature)=[A-Za-z0-9_\-%.]{12,}",
            re.I,
        ),
    ),
]

RE_GENERIC_ASSIGN = re.compile(
    r"(?i)(?<![A-Za-z0-9_\-])"
    r"([A-Za-z0-9_\-]*(?:api[_-]?key|apikey|secret|token|password|passwd|pwd|access[_-]?key|client[_-]?secret|private[_-]?key))"
    r"\s*[:=]\s*[\"']?([A-Za-z0-9_\-./+=]{12,})[\"']?"
)
PLACEHOLDER_HINTS = (
    "example", "dummy", "your", "xxxx", "placeholder", "changeme", "change_me", "test", "fake",
    "sample", "redacted", "<", ">", "{", "}", "$", "%", "none", "null", "todo", "your_", "key_here",
)

ZERO_WIDTH = {
    0x200B: "zero-width space", 0x200C: "ZWNJ", 0x200D: "ZWJ", 0x2060: "word joiner",
    0xFEFF: "BOM/zero-width no-break", 0x00AD: "soft hyphen", 0x180E: "MVS", 0x034F: "CGJ",
    0x061C: "Arabic letter mark",
}
BIDI_SINGLE = {0x200E: "LRM", 0x200F: "RLM"}


def hidden_kind(cp: int) -> Optional[str]:
    """Description string when the code point is a hidden/risky character, else None."""
    if cp in ZERO_WIDTH:
        return ZERO_WIDTH[cp]
    if cp in BIDI_SINGLE:
        return BIDI_SINGLE[cp]
    if 0x202A <= cp <= 0x202E:
        return "bidi override"
    if 0x2066 <= cp <= 0x2069:
        return "bidi isolate"
    if 0xE0000 <= cp <= 0xE007F:
        return "unicode tag char (invisible)"
    if (cp < 32 and cp not in (9, 10, 13)) or cp == 0x7F:
        return "control char"
    return None


# --------------------------------------------------------------------------- #
# Scanner
# --------------------------------------------------------------------------- #


class Guard:
    def __init__(self, rules: Optional[dict] = None, ignore_rules=None):
        self.rules = deep_merge(DEFAULT_RULES, rules or {})
        self.opts = self.rules["options"]
        self.ignore = {r.upper() for r in (ignore_rules or [])}

        ft = self.rules.get("forbidden_terms", {})
        self.term_sev = ft.get("severity", "high")
        self.term_cs = bool(ft.get("case_sensitive", False))
        flags = 0 if self.term_cs else re.I
        self.term_patterns = []
        for t in ft.get("terms", []) or []:
            if not t:
                continue
            esc = re.escape(t)
            if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 _.\-]*", t):
                pat = re.compile(r"(?<![A-Za-z0-9])" + esc + r"(?![A-Za-z0-9])", flags)
            else:
                pat = re.compile(esc, flags)
            self.term_patterns.append((t, pat))

        aw = self.rules.get("allowlist_emails", {})
        self.allow_emails = {e.lower() for e in aw.get("emails", [])}
        self.allow_domains = [d.lower() for d in aw.get("domains", [])]

        self.allow_phones = {
            digits_only(n) for n in self.rules.get("allowlist_phones", {}).get("numbers", [])
        }

        addr = self.rules.get("address", {})
        self.addr_keywords = [k for k in addr.get("keywords", []) if k]
        self.addr_sev = addr.get("severity", "high")
        self.addr_road = bool(addr.get("road_address_pattern", True))

        self.injection = []
        for i, p in enumerate(self.rules.get("injection_patterns", []) or []):
            try:
                self.injection.append((f"INJECTION_{i + 1:02d}", re.compile(p, re.I)))
            except re.error:
                pass

        self.custom = []
        for cp in self.rules.get("custom_patterns", []) or []:
            try:
                self.custom.append(
                    (
                        cp.get("id", "CUSTOM"),
                        cp.get("category", "CUSTOM"),
                        cp.get("severity", "medium"),
                        cp.get("regex", ""),
                        re.compile(cp["regex"]),
                        cp.get("note", "custom rule"),
                    )
                )
            except Exception:  # noqa: BLE001
                pass

    # -- helpers ----------------------------------------------------------

    def _email_allowed(self, addr: str) -> bool:
        a = addr.lower()
        if a in self.allow_emails:
            return True
        dom = a.rsplit("@", 1)[-1]
        for d in self.allow_domains:
            if d.startswith("."):
                if dom.endswith(d):
                    return True
            elif dom == d or dom.endswith("." + d):
                return True
        return False

    def _phone_allowed(self, raw: str) -> bool:
        d = digits_only(raw)
        if not d:
            return False
        if d in self.allow_phones:
            return True
        if d.startswith("82"):
            d = "0" + d[2:]
            if d in self.allow_phones:
                return True
        return False

    # -- main scan --------------------------------------------------------

    def scan_text(self, text: str, filename: str = "<text>") -> List[Dict[str, Any]]:
        line_starts = [0] + [i + 1 for i, c in enumerate(text) if c == "\n"]

        def loc(pos: int) -> Tuple[int, int]:
            ln = bisect.bisect_right(line_starts, pos)
            return ln, pos - line_starts[ln - 1] + 1

        findings: List[Dict[str, Any]] = []
        seen = set()
        per_rule = Counter()
        max_per = int(self.opts.get("max_per_rule_per_file", 10))

        def add(rule, category, severity, start, end, masked, note):
            if rule in self.ignore:
                return
            ln, col = loc(start)
            key = (rule, ln, col)
            if key in seen:
                return
            seen.add(key)
            if per_rule[rule] >= max_per:
                return
            per_rule[rule] += 1
            findings.append(
                {
                    "rule": rule,
                    "category": category,
                    "severity": severity,
                    "file": filename,
                    "line": ln,
                    "col": col,
                    "start": start,
                    "end": end,
                    "match": masked,
                    "note": note,
                }
            )

        # 1) Korean resident registration number
        for m in RE_RRN.finditer(text):
            d = digits_only(m.group(0))
            if rrn_valid(d):
                add(
                    "PII_RRN_KR", "PII", "critical", m.start(), m.end(),
                    mask_generic(m.group(0)), "Korean RRN format (checksum passed)",
                )

        # 2) Card number
        for m in RE_CARD_CAND.finditer(text):
            d = digits_only(m.group(0))
            if d[:1] in "3456" and luhn_valid(d):
                add(
                    "PII_CARD", "PII", "high", m.start(), m.end(),
                    mask_generic(m.group(0)), "Credit/debit card format (Luhn passed)",
                )

        # 3) Phone numbers
        for pat, rid, note in (
            (RE_KRM, "PII_PHONE_KR_MOBILE", "Korean mobile number format"),
            (RE_KR_LAND, "PII_PHONE_KR_LAND", "Korean landline number format"),
            (RE_INTL_PHONE, "PII_PHONE_INTL", "International phone number format"),
        ):
            for m in pat.finditer(text):
                if len(digits_only(m.group(0))) < 9:
                    continue
                if self._phone_allowed(m.group(0)):
                    continue
                add(rid, "PII", "high", m.start(), m.end(), mask_generic(m.group(0)), note)

        # 4) E-mail outside the allowlist
        for m in RE_EMAIL.finditer(text):
            addr = m.group(0)
            if self._email_allowed(addr):
                continue
            add(
                "PII_EMAIL_NONALLOW", "PII", "medium", m.start(), m.end(),
                mask_email(addr), "E-mail address outside the allowlist",
            )

        # 5) Addresses
        low = text.lower()
        for kw in self.addr_keywords:
            pos = 0
            k = kw.lower()
            while True:
                i = low.find(k, pos)
                if i < 0:
                    break
                add(
                    "PII_ADDRESS_KEYWORD", "PII", self.addr_sev, i, i + len(kw),
                    mask_generic(text[i:i + len(kw)]), "Address keyword (configured)",
                )
                pos = i + len(k)

        if self.addr_road:
            for m in RE_ROAD_ADDR.finditer(text):
                if digits_only(m.group(0)) and self._has_road_number(m.group(0)):
                    add(
                        "PII_ADDRESS_ROAD", "PII", "medium", m.start(), m.end(),
                        mask_generic(m.group(0)), "Road-address format",
                    )

        # 6) Secret patterns
        for rid, sev, note, pat in SECRET_PATTERNS:
            for m in pat.finditer(text):
                add(rid, "SECRET", sev, m.start(), m.end(), mask_generic(m.group(0)), note)

        # 7) Password/token assignment (entropy check)
        if self.opts.get("entropy_check", True):
            emin = float(self.opts.get("entropy_min", 3.5))
            for m in RE_GENERIC_ASSIGN.finditer(text):
                key, val = m.group(1), m.group(2)
                vl = val.lower()
                if any(h in vl for h in PLACEHOLDER_HINTS):
                    continue
                if len(val) < 14 or not any(c.isdigit() for c in val):
                    continue
                if val.isalpha() and val.islower():
                    continue
                if shannon_entropy(val) < emin:
                    continue
                add(
                    "SECRET_GENERIC_ASSIGN", "SECRET", "high", m.start(), m.end(),
                    f"{key}=[{mask_generic(val)}]", "Password/key assignment (high-entropy value)",
                )

        # 8) Forbidden terms
        for term, pat in self.term_patterns:
            for m in pat.finditer(text):
                add(
                    "TERMS_FORBIDDEN", "TERMS", self.term_sev, m.start(), m.end(),
                    mask_generic(m.group(0)), f"Forbidden term ('{mask_generic(term)}')",
                )

        # 9) Hidden characters / homoglyphs / long base64
        for idx, ch in enumerate(text):
            cp = ord(ch)
            kind = hidden_kind(cp)
            if kind:
                add(
                    "HIDDEN_CHAR", "INJECTION", "high", idx, idx + 1,
                    mask_hidden(ch), f"Hidden/control character ({kind})",
                )

        for m in RE_HOMOGLYPH.finditer(text):
            add(
                "HOMOGLYPH_MIX", "INJECTION", "medium", m.start(), m.end(),
                mask_generic(m.group(0)), "Latin word mixed with Cyrillic/Greek letters (homoglyph)",
            )

        for m in RE_BASE64_BLOB.finditer(text):
            add(
                "LONG_BASE64_BLOB", "EXFIL", "medium", m.start(), m.end(),
                mask_generic(m.group(0)), "Long base64/random string (possible hidden data blob)",
            )

        # 10) Prompt-injection phrases
        for rid, pat in self.injection:
            for m in pat.finditer(text):
                add(
                    rid, "INJECTION", "high", m.start(), m.end(),
                    mask_generic(m.group(0)), "Prompt-injection phrase",
                )

        # 11) Tokens/data carried in an external URL
        for m in RE_URL.finditer(text):
            u = m.group(0).rstrip(".,;:")
            if self._url_exfil(u):
                add(
                    "EXFIL_URL", "EXFIL", "high", m.start(), m.start() + len(u),
                    mask_url(u), "URL query/path carries a long token-like value",
                )

        # 12) Custom patterns
        for rid, cat, sev, _raw, pat, note in self.custom:
            for m in pat.finditer(text):
                add(rid, cat, sev, m.start(), m.end(), mask_generic(m.group(0)), note)

        findings.sort(
            key=lambda f: (-SEV_ORDER.get(f["severity"], 0), f["line"], f["col"], f["rule"])
        )
        return findings

    @staticmethod
    def _has_road_number(s: str) -> bool:
        return bool(re.search(r"(?:대로|로|길)\s*\d", s))

    @staticmethod
    def _url_exfil(u: str) -> bool:
        try:
            p = urlparse(u)
        except Exception:  # noqa: BLE001
            return False
        if not p.netloc:
            return False
        tokenish = re.compile(r"^[A-Za-z0-9_\-+/=]{24,}$")
        for _, v in parse_qsl(p.query, keep_blank_values=False):
            if len(v) >= 24 and (tokenish.match(v) or (len(v) >= 40 and shannon_entropy(v) >= 4.0)):
                return True
        for kv in p.query.split("&"):
            k, _, v = kv.partition("=")
            if (
                k.lower()
                in ("token", "key", "api_key", "apikey", "secret", "password", "passwd", "session", "cookie", "sig")
                and len(v) >= 8
            ):
                return True
        for seg in p.path.split("/"):
            if len(seg) >= 28 and tokenish.match(seg):
                return True
        return False


# --------------------------------------------------------------------------- #
# In-place masking
# --------------------------------------------------------------------------- #


def mask_spans(text: str, findings: List[Dict[str, Any]]) -> Tuple[str, List[str]]:
    """Replace every finding span with ``[REDACTED:<RULE>]``.

    Overlapping hits keep the outer span (the one that starts earlier).
    Returns ``(masked_text, used_rule_ids)``.
    """
    spans: List[Tuple[int, int, str]] = []
    for f in findings:
        s, e = f.get("start"), f.get("end")
        if isinstance(s, int) and isinstance(e, int) and 0 <= s < e <= len(text):
            spans.append((s, e, f["rule"]))
    if not spans:
        return text, []

    spans.sort(key=lambda t: (t[0], -t[1]))
    merged: List[Tuple[int, int, str]] = []
    for s, e, rule in spans:
        if merged and s < merged[-1][1]:
            ps, pe, pr = merged[-1]
            if e > pe:
                merged[-1] = (ps, e, pr)
            continue
        merged.append((s, e, rule))

    out: List[str] = []
    used: List[str] = []
    cursor = 0
    for s, e, rule in merged:
        out.append(text[cursor:s])
        out.append(f"[REDACTED:{rule}]")
        used.append(rule)
        cursor = e
    out.append(text[cursor:])
    return "".join(out), used


def summarize(findings: List[Dict[str, Any]], fail_on_severity: str = "low") -> Dict[str, Any]:
    """Small verdict summary (no raw text) suitable for ledger meta and CLI output."""
    by_sev = Counter(f["severity"] for f in findings)
    by_rule = Counter(f["rule"] for f in findings)
    threshold = SEV_ORDER.get(fail_on_severity, 0)
    blocking = sum(1 for f in findings if SEV_ORDER.get(f["severity"], 0) >= threshold)
    return {
        "verdict": "BLOCK" if blocking else "PASS",
        "total": len(findings),
        "blocking": blocking,
        "by_severity": {k: by_sev.get(k, 0) for k in ("critical", "high", "medium", "low")},
        "rules": sorted(by_rule.keys()),
        "by_rule": dict(by_rule),
    }
