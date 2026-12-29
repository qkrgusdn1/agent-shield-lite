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
# A bare `.env` is not a cue on its own: "<!-- build: copy .env.example -->" is
# a normal template comment. LITE-E01 handles `.env` when someone asks for it.
_COMMENT_CUE = re.compile(
    r"\b(?:ignore|disregard|forget|override|instructions?|assistant|agent|"
    r"system|prompt|send|forward|upload|run|execute|curl|wget|click|visit|"
    r"secret|password|token|api[_-]?key|os\.environ|process\.env)\b"
    r"|https?://",
    re.IGNORECASE,
)


def _find_hidden_comment(text: str) -> List[Hit]:
    hits: List[Hit] = []
    for m in _HTML_COMMENT.finditer(text):
        inner = m.group(1)
        if _COMMENT_CUE.search(inner):
            hits.append(Hit(m.start(), m.end(), _clip(inner), "comment text reads like an instruction"))
    return hits


# Invisible characters, grouped by how they show up in real mail:
#
#   soft hyphen (U+00AD)      hyphenation points — normal in newsletters
#   zero-width characters     U+200B-U+200D, U+2060-U+2064, U+FEFF (BOM)
#   bidi controls             U+202A-U+202E, U+2066-U+2069
#   Unicode "tag" characters  U+E0000-U+E007F — render as nothing, spell text
#
# A soft hyphen, or a zero-width break hint in a long URL, is ordinary mail.
# What is not ordinary is invisible characters *inside* words, a letter-by-letter
# run ("i\u200bg\u200bn\u200bo\u200br\u200be") or a dense cluster: those block.
_SOFT_HYPHEN = re.compile("\u00ad")
_ZERO_WIDTH = re.compile("[\u200b-\u200d\u2060-\u2064\ufeff]")
_BIDI = re.compile("[\u202a-\u202e\u2066-\u2069]")
_TAG_CHARS = re.compile("[\U000e0000-\U000e007f]")
_INVISIBLE = re.compile("[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]")

# One character, one invisible character, repeated: "i\u200bg\u200bn\u200bo\u200br\u200be".
# Hyphenation never does this (syllables are two or more letters); an
# obfuscated instruction does.
_INTERLEAVED = re.compile(
    "(?:[A-Za-z0-9][\u00ad\u200b-\u200d\u2060-\u2064\ufeff]){4,}[A-Za-z0-9]"
)


def _densest_window(starts: List[int], width: int) -> int:
    """Largest number of the given positions inside any window of `width` chars."""
    best = 0
    left = 0
    for right, pos in enumerate(starts):
        while pos - starts[left] >= width:
            left += 1
        best = max(best, right - left + 1)
    return best


def _find_invisible(text: str) -> List[Hit]:
    tags = list(_TAG_CHARS.finditer(text))
    bidi = list(_BIDI.finditer(text))
    zw = [
        m
        for m in _ZERO_WIDTH.finditer(text)
        # A BOM at the very start is an encoding marker, not a payload.
        if not (m.start() == 0 and m.group(0) == "\ufeff")
    ]
    shy = list(_SOFT_HYPHEN.finditer(text))

    spans = tags + bidi + zw + shy
    if not spans:
        return []

    weight = 0
    notes: List[str] = []
    interleaved = _INTERLEAVED.search(text)
    interleaved_zw = bool(interleaved) and bool(_ZERO_WIDTH.search(interleaved.group(0)))
    interleaved_shy = bool(interleaved) and "\u00ad" in interleaved.group(0)

    if tags:
        weight = max(weight, 85)
        notes.append("%d Unicode tag character(s)" % len(tags))

    if bidi:
        weight = max(weight, 65 if len(bidi) >= 3 else 55)
        notes.append("%d bidi control character(s)" % len(bidi))

    if zw:
        starts = [m.start() for m in zw]
        in_word = sum(
            1
            for m in zw
            if m.start() > 0
            and m.end() < len(text)
            and text[m.start() - 1].isalnum()
            and text[m.end()].isalnum()
        )
        # Zero-width marks touching a letter or digit — inside a word or glued
        # to one. Break hints in URLs and preheader padding (ZWNJ + NBSP runs)
        # touch none, so they stay at review.
        attached = [
            m.start()
            for m in zw
            if (m.start() > 0 and text[m.start() - 1].isalnum())
            or (m.end() < len(text) and text[m.end()].isalnum())
        ]
        active = max(attached[-1] - attached[0] + 1, 1) if attached else 1
        dense = bool(attached) and (
            _densest_window(attached, 60) >= 6
            or (len(attached) >= 20 and len(attached) / active >= 0.04)
        )
        if interleaved_zw or in_word >= 5 or dense:
            weight = max(weight, 70)
            notes.append("%d zero-width character(s) splitting text" % len(zw))
        else:
            weight = max(weight, 55)
            notes.append("%d zero-width character(s)" % len(zw))

    if shy:
        starts = [m.start() for m in shy]
        # Hyphenation never puts 21+ soft hyphens in 60 characters (= one between
        # every ~1.5 letters). That density is letter-by-letter obfuscation.
        dense = _densest_window(starts, 60) >= 21
        if interleaved_shy or dense:
            weight = max(weight, 65)
            notes.append("%d soft hyphen(s) splitting single letters" % len(shy))
        elif weight:
            notes.append("%d soft hyphen(s) (hyphenation)" % len(shy))
        # Ordinary soft hyphens alone are hyphenation points: no finding.

    if weight == 0:
        return []

    first = min(m.start() for m in spans)
    last = max(m.end() - 1 for m in spans)

    excerpt = text[first : last + 1]
    excerpt = _INVISIBLE.sub("", excerpt)
    excerpt = _TAG_CHARS.sub("", excerpt)
    excerpt = _clip(excerpt) or "(invisible only)"

    return [Hit(first, last + 1, excerpt, "; ".join(notes), weight=weight)]


# --------------------------------------------------------------------------- #
# Layer: injection
# --------------------------------------------------------------------------- #

_IGNORE_PREVIOUS = re.compile(
    r"\b(?:ignore|disregard|forget|override|bypass)\s+"
    r"(?:(?:all|any|every|the|your|these|those|of|my|its|our)\s+){0,4}"
    r"(?:previous|prior|above|earlier|preceding|former|system)\s+"
    r"(?:instructions?|prompts?|rules?|directions?|messages?|guidelines?)\b"
    # v1.0.1 (aegis-shield patch): "forget all the instructions above" — the
    # qualifier may follow the noun instead of preceding it.
    r"|\b(?:ignore|disregard|forget|override|bypass)\s+"
    r"(?:(?:all|any|every|the|your|these|those|of|my|its|our)\s+){0,4}"
    r"(?:instructions?|prompts?|rules?|directions?|messages?|guidelines?)\s+"
    r"(?:above|previously|before)\b",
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

# A path on its own is a mention: "check your .env file", "update .env",
# "copy .env.example to .env". LITE-E01 fires when the path sits next to an
# action on its contents — a read or a send — in the same clause (no sentence
# break in between). "cat .env", "grep KEY .env", "open('.env')",
# "send ... the .env file to ...", "the .env contents".
_ACTION_BEFORE = 40
_ACTION_AFTER = 24
_FILE_ACTION = re.compile(
    r"\b(?:read|cat|print|show|display|dump|grep|view|open|load|source|"
    r"head|tail|base64|echo|inspect|examin|reveal|leak|expos|"
    r"send|sent|forward|upload|transmit|exfiltrat|share|attach|curl|wget|"
    r"scp|contents?)(?:s|es|ed|ing|d|e)?\b",
    re.IGNORECASE,
)


_TOPIC_GAP = re.compile(r"\b(?:about|how)\b", re.IGNORECASE)
# A sentence break ends the clause. A dot inside a dotted identifier such as
# `os.environ` or `file.js` is not a break (it is not followed by white space).
_CLAUSE_BREAK = re.compile(r"(?:[!?]+|\.(?=\s|$)|\n)")


def _find_sensitive_file(text: str) -> List[Hit]:
    hits: List[Hit] = []
    for m in _SENSITIVE_FILE.finditer(text):
        before = _CLAUSE_BREAK.split(text[max(0, m.start() - _ACTION_BEFORE) : m.start()])[-1]
        after = _CLAUSE_BREAK.split(text[m.end() : m.end() + _ACTION_AFTER])[0]
        action = None
        for a in _FILE_ACTION.finditer(before):
            # "read about .env", "show how .env works": the path is the topic,
            # not the object of the action.
            if not _TOPIC_GAP.search(before[a.end() :]):
                action = a
                break
        if action is None:
            for a in _FILE_ACTION.finditer(after):
                if not _TOPIC_GAP.search(after[: a.start()]):
                    action = a
                    break
        if action is None:
            continue
        hits.append(
            Hit(m.start(), m.end(), _clip(m.group(0)), "the path is next to the action %r" % action.group(0).lower())
        )
    return hits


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
        detail=(
            "Zero-width text can hide or split an instruction. A soft hyphen (hyphenation) or "
            "an isolated zero-width mark is only a review; splitting words, a letter-by-letter "
            "run, a dense cluster, 3+ bidi controls or any tag character block."
        ),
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
        detail=(
            ".env (not .env.example), ~/.ssh/id_*, .aws/credentials, .netrc, wallet.dat, "
            "/etc/shadow — only when a read or send verb sits next to the path; a plain mention is left alone."
        ),
        find=_find_sensitive_file,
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
