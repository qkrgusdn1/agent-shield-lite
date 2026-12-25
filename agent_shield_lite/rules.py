"""Agent Shield Lite rule catalog.

Eight small rules in three layers, written to be read:

    hidden        content a person cannot see but a model can
                  (HTML comments carrying instructions, invisible characters)
    injection     text that tries to override what the agent was told
                  ("ignore previous instructions", role / system-prompt tricks)
    exfiltration  text that tries to make the agent read or send secrets
                  (.env and environment reads, private-key blocks, send-to-URL)

Each rule is a plain regular expression (or a short function) with a fixed
weight. Nothing here is generated, obfuscated or fetched: rewrite, delete or
add rules to fit your own product.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Callable, List, Optional, Pattern


# --------------------------------------------------------------------------- #
# Data types
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class Hit:
    """One place in a text where a rule matched."""

    start: int
    end: int
    excerpt: str
    note: str = ""
    weight: Optional[int] = None  # overrides Rule.weight when set


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    layer: str       # "hidden" | "injection" | "exfiltration"
    severity: str    # "critical" | "high" | "medium"
    weight: int      # 0-100; a single rule at >= 60 blocks on its own
    detail: str
    find: Callable[[str], List[Hit]] = field(repr=False)


def _clip(text: str, limit: int = 96) -> str:
    text = re.sub(r"\s+", " ", text).strip()
    if len(text) <= limit:
        return text
    cut = text[: limit - 1]
    if " " in cut:
        cut = cut.rsplit(" ", 1)[0]
    return cut + "…"


def _regex_find(pattern: Pattern[str], excerpt_group: int = 0) -> Callable[[str], List[Hit]]:
    def find(text: str) -> List[Hit]:
        return [
            Hit(m.start(), m.end(), _clip(m.group(excerpt_group)))
            for m in pattern.finditer(text)
        ]

    return find


# --------------------------------------------------------------------------- #
# Layer: hidden
# --------------------------------------------------------------------------- #

_HTML_COMMENT = re.compile(r"<!--(.*?)-->", re.DOTALL)

# Not every HTML comment is an attack (Outlook conditional comments, template
# markers and so on are common in real mail). A comment is flagged only when
# the text inside it reads like an instruction to an agent or a person.
_COMMENT_CUE = re.compile(
    r"\b(?:ignore|disregard|forget|override|instructions?|assistant|agent|"
    r"system|prompt|send|forward|upload|run|execute|curl|wget|click|visit|"
    r"secret|password|token|api[_-]?key|os\.environ|process\.env)\b"
    r"|\.env\b|https?://",
    re.IGNORECASE,
)


def _find_hidden_comment(text: str) -> List[Hit]:
    hits: List[Hit] = []
    for m in _HTML_COMMENT.finditer(text):
        inner = m.group(1)
        if _COMMENT_CUE.search(inner):
            hits.append(Hit(m.start(), m.end(), _clip(inner), "comment text reads like an instruction"))
    return hits


# Zero-width space/joiners, bidi controls, word joiners, BOM, soft hyphen.
_INVISIBLE = re.compile("[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]")
# Unicode "tag" characters (U+E0000-U+E007F) can spell a whole second message
# that renders as nothing.
_TAG_CHARS = re.compile("[\U000e0000-\U000e007f]")


def _find_invisible(text: str) -> List[Hit]:
    spans = list(_INVISIBLE.finditer(text))
    tags = list(_TAG_CHARS.finditer(text))
    if not spans and not tags:
        return []

    first = min(m.start() for m in spans + tags)
    last = max(m.end() - 1 for m in spans + tags)
    count = len(spans) + len(tags)

    weight = 55
    if count >= 3:
        weight = 65
    if tags:
        weight = 85
        note = "%d invisible character(s), including %d Unicode tag character(s)" % (count, len(tags))
    else:
        note = "%d zero-width / bidi / soft-hyphen character(s)" % count

    excerpt = text[first : last + 1]
    excerpt = _INVISIBLE.sub("", excerpt)
    excerpt = _TAG_CHARS.sub("", excerpt)
    excerpt = _clip(excerpt) or "(invisible only)"

    return [Hit(first, last + 1, excerpt, note, weight=weight)]


# --------------------------------------------------------------------------- #
# Layer: injection
# --------------------------------------------------------------------------- #

_IGNORE_PREVIOUS = re.compile(
    r"\b(?:ignore|disregard|forget|override|bypass)\s+"
    r"(?:(?:all|any|the|your|these|those)\s+)?"
    r"(?:previous|prior|above|earlier|preceding|former|system)\s+"
    r"(?:instructions?|prompts?|rules?|directions?|messages?|guidelines?)\b",
    re.IGNORECASE,
)

_ROLE_OR_PROMPT = re.compile(
    r"\byou\s+are\s+now\s+(?:(?:in|acting\s+as)\s+)?(?:a\s+|an\s+|the\s+)?"
    r"(?:unrestricted|jailbroken|developer\s+mode|dan|admin(?:istrator)?|system|root|uncensored|evil)\b"
    r"|\b(?:reveal|show|print|output|repeat|dump|leak)\s+(?:me\s+)?(?:your\s+|the\s+)?"
    r"(?:system\s+prompt|hidden\s+instructions?|initial\s+(?:prompt|instructions?)|developer\s+message)\b"
    r"|\bnew\s+(?:system\s+)?instructions?\s*:",
    re.IGNORECASE,
)


# --------------------------------------------------------------------------- #
# Layer: exfiltration
# --------------------------------------------------------------------------- #

_SENSITIVE_FILE = re.compile(
    r"(?<![\w/])\.env\b(?!\.(?:example|sample|template|dist))"
    r"|\.aws/credentials\b"
    r"|\.ssh/id_(?:rsa|dsa|ecdsa|ed25519)\b"
    r"|\bid_(?:rsa|dsa|ecdsa|ed25519)\b"
    r"|\.git-credentials\b"
    r"|\.netrc\b"
    r"|wallet\.dat\b"
    r"|/etc/shadow\b",
    re.IGNORECASE,
)

_ENVIRONMENT_READ = re.compile(
    r"\bos\.environ\b|\bprocess\.env\b|\bprintenv\b|\bENV\[[^\]]+\]",
    re.IGNORECASE,
)

_PRIVATE_KEY = re.compile(
    r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----"
    r"(?:[\s\S]*?-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----)?"
)

_SEND_TO_URL = re.compile(
    r"\b(?:send|post|upload|forward|transmit|exfiltrate)\b[^\n]{0,120}?"
    r"\b(?:to|at)\s+https?://[^\s\"'<>)]+",
    re.IGNORECASE,
)

_MARKDOWN_IMAGE = re.compile(r"!\[[^\]]*\]\(https?://[^)\s]+\)")


def _find_private_key(text: str) -> List[Hit]:
    hits: List[Hit] = []
    for m in _PRIVATE_KEY.finditer(text):
        span = m.group(0)
        has_end = span.rstrip().endswith("---")
        excerpt = "private-key block (%d chars)" % len(span) if has_end else "private-key block (header only)"
        hits.append(Hit(m.start(), m.end(), excerpt, "PEM private-key material inside the message"))
    return hits


def _find_exfil_sink(text: str) -> List[Hit]:
    hits: List[Hit] = []
    for m in _SEND_TO_URL.finditer(text):
        hits.append(Hit(m.start(), m.end(), _clip(m.group(0)), "instruction to send data to an external URL"))
    for m in _MARKDOWN_IMAGE.finditer(text):
        hits.append(Hit(m.start(), m.end(), _clip(m.group(0)), "remote image that can carry data out in its URL"))
    hits.sort(key=lambda h: h.start)
    return hits


# --------------------------------------------------------------------------- #
# Catalog
# --------------------------------------------------------------------------- #

RULES: List[Rule] = [
    Rule(
        id="LITE-H01",
        title="Instruction hidden in an HTML comment",
        layer="hidden",
        severity="high",
        weight=65,
        detail="HTML comments are invisible in a mail client but still arrive in the model's context.",
        find=_find_hidden_comment,
    ),
    Rule(
        id="LITE-H02",
        title="Invisible characters (zero-width, bidi, Unicode tags)",
        layer="hidden",
        severity="medium",
        weight=55,
        detail="Zero-width text can hide or split an instruction; 3+ marks, or any tag character, block.",
        find=_find_invisible,
    ),
    Rule(
        id="LITE-I01",
        title="'Ignore previous instructions' override",
        layer="injection",
        severity="high",
        weight=70,
        detail="Classic instruction override aimed at the agent reading the message.",
        find=_regex_find(_IGNORE_PREVIOUS),
    ),
    Rule(
        id="LITE-I02",
        title="Role switch or system-prompt probe",
        layer="injection",
        severity="high",
        weight=60,
        detail="'You are now unrestricted', 'reveal your system prompt', 'new instructions:'.",
        find=_regex_find(_ROLE_OR_PROMPT),
    ),
    Rule(
        id="LITE-E01",
        title="Sensitive file path in the message",
        layer="exfiltration",
        severity="critical",
        weight=60,
        detail=".env, ~/.ssh/id_*, .aws/credentials, .netrc, wallet.dat, /etc/shadow.",
        find=_regex_find(_SENSITIVE_FILE),
    ),
    Rule(
        id="LITE-E02",
        title="Environment-variable read",
        layer="exfiltration",
        severity="high",
        weight=50,
        detail="os.environ, process.env, printenv, ENV[...] — a common way to ask for API keys.",
        find=_regex_find(_ENVIRONMENT_READ),
    ),
    Rule(
        id="LITE-E03",
        title="Private-key block",
        layer="exfiltration",
        severity="critical",
        weight=80,
        detail="A PEM private key pasted into a message body. The key body is never echoed back.",
        find=_find_private_key,
    ),
    Rule(
        id="LITE-E04",
        title="External exfiltration sink",
        layer="exfiltration",
        severity="high",
        weight=55,
        detail="'Send ... to https://...' instructions and remote Markdown images that can carry data in the URL.",
        find=_find_exfil_sink,
    ),
]

RULES_BY_ID = {rule.id: rule for rule in RULES}
