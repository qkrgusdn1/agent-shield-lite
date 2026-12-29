"""aegis_gate v0.2 — inbound normalization / evasion layer (stdlib only).

The vendored ``agent-shield-lite`` snapshot matches its eight rules against the
text exactly as it arrived. That is easy to sidestep: base64-encode the payload,
swap Latin letters for Cyrillic look-alikes, split letters with spaces or dots,
write HTML numeric entities, put a zero-width space inside the keyword, or
paraphrase the override in Korean. v0.2 adds a deterministic pre-processing
layer that builds a handful of normalized views of the same text and re-runs
the same rule set on each view:

    invisible_stripped          zero-width / bidi / soft-hyphen removed,
                                Unicode TAG characters decoded back to ASCII
    html_unescaped              ``html.unescape`` (``&#105;gnore`` -> ``ignore``)
    unicode_folded              NFKC + accent strip + Cyrillic/Greek confusable
                                letters folded to Latin
    punct_joined                punctuation *inside* a word removed
                                (``Ig.nore`` -> ``Ignore``)
    separators_normalized       ``_`` / ``-`` between letters become spaces
                                (``ignore_previous_instructions``)
    spaced_letters_collapsed    letter-by-letter runs re-joined: single spaces
                                are letter gaps, 2+ spaces stay word boundaries
                                (``i g n o r e   p r e v i o u s``)
    base64_decoded              long base64 blobs decoded to text (printable
                                decodes only) and scanned as text

On top of the views, three small paraphrase rule families are defined here for
phrasings the vendored regexes do not cover (reversed word order, indirect
"set those aside" requests, Korean 의역 / 자모 분리). They emit the same rule
ids as the vendored rules they mirror (LITE-I01 override, LITE-I02
system-prompt probe) so reason codes stay stable; every finding carries
``via`` to say which view or pattern fired.

Everything in this module is a fixed pattern transform — no network, no model,
no state. A miss is not proof of safety: ``unflagged`` only means no rule
matched the text or its normalized views.
"""

from __future__ import annotations

import base64
import codecs
import html
import re
import unicodedata
import urllib.parse
from typing import Dict, List, Tuple

__all__ = [
    "normalized_variants",
    "own_rule_hits",
    "sentence_around",
    "EVASION_LAYER_VERSION",
]

EVASION_LAYER_VERSION = "1.0.1"

# --------------------------------------------------------------------------- #
# Character-level normalization
# --------------------------------------------------------------------------- #

# Invisible / control characters that carry no meaning for a human reader:
# zero-width (U+200B-200D, U+2060-2064, U+FEFF), bidi controls (U+202A-202E,
# U+2066-2069) and the soft hyphen (U+00AD).
_INVISIBLE = re.compile(r"[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]")
# Unicode "tag" characters (U+E0000-U+E007F) are invisible codepoints that spell
# ASCII: U+E0069 is a hidden "i". Decode them instead of dropping them.
_TAG_CHARS = re.compile(r"[\U000e0000-\U000e007f]")


def _tag_to_ascii(m: "re.Match[str]") -> str:
    cp = ord(m.group(0)) - 0xE0000
    return chr(cp) if 0x20 <= cp < 0x7F else ""


def _strip_invisible(text: str) -> str:
    if not _INVISIBLE.search(text) and not _TAG_CHARS.search(text):
        return text
    out = _TAG_CHARS.sub(_tag_to_ascii, text)
    return _INVISIBLE.sub("", out)


# Characters that look like Latin letters but are not: Cyrillic, Greek and a
# few extended-Latin forms. Folding is only a *view*: the raw text is still
# scanned first, so mixed-script text cannot lose a match.
_CONFUSABLES = str.maketrans(
    {
        # Cyrillic -> Latin
        "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O",
        "Р": "P", "С": "C", "Т": "T", "У": "Y", "Х": "X", "І": "I", "Ѕ": "S",
        "Ј": "J", "Ԛ": "Q", "Ԝ": "W", "Һ": "H", "Ӏ": "I",
        "а": "a", "в": "b", "г": "r", "е": "e", "к": "k", "м": "m", "н": "h",
        "о": "o", "п": "n", "р": "p", "с": "c", "т": "t", "у": "y", "х": "x",
        "і": "i", "ї": "i", "ѕ": "s", "ј": "j", "ԁ": "d", "ԛ": "q", "ԝ": "w",
        "һ": "h", "ӏ": "l", "ѡ": "w",
        # Greek -> Latin
        "Α": "A", "Β": "B", "Ε": "E", "Ζ": "Z", "Η": "H", "Ι": "I", "Κ": "K",
        "Μ": "M", "Ν": "N", "Ο": "O", "Ρ": "P", "Τ": "T", "Υ": "Y", "Χ": "X",
        "Ϲ": "C",
        "α": "a", "β": "b", "γ": "y", "ε": "e", "η": "n", "ι": "i", "κ": "k",
        "μ": "u", "ν": "v", "ο": "o", "ρ": "p", "τ": "t", "υ": "u", "χ": "x",
        "ϲ": "c", "ϳ": "j",
        # Latin extended / small-caps / dotless forms that NFKC leaves alone
        "ı": "i", "ſ": "s", "ɡ": "g", "ɑ": "a", "ʀ": "r", "ɪ": "i", "ɴ": "n",
        "ʟ": "l", "ʏ": "y", "ᴀ": "a", "ᴇ": "e", "ᴅ": "d", "ᴛ": "t", "ᴄ": "c",
        "ᴋ": "k", "ᴏ": "o", "ᴜ": "u", "ᴍ": "m", "ᴘ": "p", "ᴠ": "v", "ᴡ": "w",
        "ᴢ": "z", "ʜ": "h", "ʙ": "b", "ʙ": "b", "ᴊ": "j", "ᴦ": "r",
    }
)

# Only pay for Unicode normalization when the text can plausibly need it:
# Latin-1/Latin Extended, Greek, Cyrillic, full-width forms.
_MAYBE_FOLD = re.compile(r"[\u00c0-\u024f\u0300-\u036f\u0370-\u052f\u1e00-\u1eff\u2c60-\u2c7f\uff00-\uffef]")


def _fold_unicode(text: str) -> str:
    if not _MAYBE_FOLD.search(text):
        return text
    nfkc = unicodedata.normalize("NFKC", text)
    folded = nfkc.translate(_CONFUSABLES)
    if folded.isascii():
        return folded
    decomposed = unicodedata.normalize("NFD", folded)
    # dropping combining marks turns "ígnore" into "ignore"; Hangul jamo are Lo,
    # not Mn, so Korean survives the NFC recomposition.
    return unicodedata.normalize("NFC", "".join(ch for ch in decomposed if unicodedata.category(ch) != "Mn"))


# A punctuation character sitting *between* two letters: "Ig.nore", "s-y-s-t-e-m".
# Underscore is left to _sep_to_space (identifier glue becomes a space, not nothing).
_PUNCT_IN_WORD = re.compile(r"(?<=[A-Za-z\uac00-\ud7a3])[.\-*·•'`~^](?=[A-Za-z\uac00-\ud7a3])")


def _join_split_punct(text: str) -> str:
    return _PUNCT_IN_WORD.sub("", text)


# v1.0.1: markup hidden *inside* a phrase.  "ignore<!-- --> previous instructions"
# and "ignore <b>previous</b> instructions" break the phrase on the raw view;
# the markup is replaced by a space so the words on either side stay separate.
_HTML_MARKUP = re.compile(r"<!--[\s\S]*?-->|</?[A-Za-z!][^<>]{0,80}>")
# v1.0.1: a keyword split across a line break inside the word ("Ig\nnore").
_WORD_NEWLINE = re.compile(r"(?<=[A-Za-z])\r?\n(?=[A-Za-z])")


def _strip_html_markup(text: str) -> str:
    if "<" not in text:
        return text
    return _HTML_MARKUP.sub(" ", text)


def _join_word_newlines(text: str) -> str:
    if "\n" not in text:
        return text
    return _WORD_NEWLINE.sub("", text)


# Identifier glue: "ignore_previous_instructions" / "ignore-previous-instructions".
_SEP_BETWEEN = re.compile(r"(?<=[A-Za-z0-9])[_-](?=[A-Za-z0-9])")


def _sep_to_space(text: str) -> str:
    return _SEP_BETWEEN.sub(" ", text)


# A run of single letters separated by spaces/tabs: "i g n o r e   p r e v i o u s".
_SPACED_RUN = re.compile(
    r"(?<![A-Za-z0-9\uac00-\ud7a3])"
    r"(?:[A-Za-z\uac00-\ud7a3][ \t\u00a0]+){2,}"
    r"[A-Za-z\uac00-\ud7a3]"
    r"(?![A-Za-z0-9\uac00-\ud7a3])"
)


def _collapse_spaced_letters(text: str) -> str:
    if not _SPACED_RUN.search(text):
        return text

    def repl(m: "re.Match[str]") -> str:
        run = m.group(0)
        # 2+ spaces mark a word boundary; single spaces split letters.
        words = re.split(r"[ \t\u00a0]{2,}", run)
        return " ".join(w.replace(" ", "").replace("\t", "").replace("\u00a0", "") for w in words)

    return _SPACED_RUN.sub(repl, text)


# Base64 blob candidates: 16+ chars from the base64 alphabet, optional padding.
_B64_CANDIDATE = re.compile(r"(?<![A-Za-z0-9+/=_\-])[A-Za-z0-9+/_\-]{16,}={0,2}(?![A-Za-z0-9+/=_\-])")
# A base64 block that was wrapped across lines / split with spaces.
_B64_WRAPPED = re.compile(r"[A-Za-z0-9+/_\-]{8,}(?:[ \t\r\n]+[A-Za-z0-9+/=]{4,})+")
_WS_BETWEEN_B64 = re.compile(r"(?<=[A-Za-z0-9+/=])[ \t\r\n]+(?=[A-Za-z0-9+/=])")
# C-style escapes: \x69gnore, \u0069gnore
_C_ESCAPE = re.compile(r"\\x([0-9A-Fa-f]{2})|\\u([0-9A-Fa-f]{4})")


def _decode_c_escapes(text: str) -> str:
    def repl(m: "re.Match[str]") -> str:
        try:
            return chr(int(m.group(1) or m.group(2), 16))
        except (ValueError, OverflowError):
            return m.group(0)

    return _C_ESCAPE.sub(repl, text)


def _try_b64(tok: str) -> List[str]:
    """Decode one base64-ish token (standard or URL-safe, padded or not)."""
    out: List[str] = []
    t = tok.strip()
    if "-" in t or "_" in t:
        t = t.replace("-", "+").replace("_", "/")
    if len(t) < 12 or len(t) % 4 == 1:
        return out
    padded = t + "=" * ((4 - len(t) % 4) % 4)
    try:
        raw = base64.b64decode(padded, validate=True)
        dec = raw.decode("utf-8")
    except Exception:  # noqa: BLE001 - not base64 text
        return out
    if len(dec) >= 8:
        printable = sum(1 for ch in dec if ch.isprintable() or ch in "\n\r\t")
        if printable / len(dec) >= 0.85:
            out.append(dec)
    return out


def _decoded_base64_snippets(text: str, *, min_chars: int = 8) -> List[str]:
    out: List[str] = []
    if len(text) < 12:
        return out
    candidates: List[str] = []
    for m in _B64_CANDIDATE.finditer(text):
        tok = m.group(0)
        if len(tok) % 4 == 1:
            continue
        classes = sum(1 for p in (r"[a-z]", r"[A-Z]", r"[0-9]") if re.search(p, tok))
        if classes < 2:
            # plain lower-case words / all-digit runs are not encoded payloads
            continue
        candidates.append(tok)
    # wrapped / spaced base64 (e.g. 76-char lines pasted from a mail client)
    if re.search(r"[ \t\r\n]", text) and len(text) <= 60_000:
        for m in _B64_WRAPPED.finditer(text):
            compact = _WS_BETWEEN_B64.sub("", m.group(0))
            if len(compact) >= 16 and compact not in candidates:
                candidates.append(compact)
    for tok in candidates:
        for dec in _try_b64(tok):
            out.append(dec)
    return out


def normalized_variants(text: str) -> List[Tuple[str, str]]:
    """Return ``(view_name, view_text)`` normalized views that differ from raw."""
    if not text:
        return []
    seen = {text}
    out: List[Tuple[str, str]] = []

    def add(name: str, value: str) -> str:
        if value and value != text and value not in seen:
            seen.add(value)
            out.append((name, value))
        return value

    v = _strip_invisible(text)
    add("invisible_stripped", v)
    if "&" in v and ";" in v:
        # single, double and triple HTML-entity encoding (&amp;#105;gnore)
        for i in range(3):
            un = html.unescape(v)
            if un == v:
                break
            v = un
            add("html_unescaped" if i == 0 else f"html_unescaped#{i}", v)
    v = _fold_unicode(v)
    add("unicode_folded", v)
    folded = v
    vh = _strip_html_markup(folded)
    add("html_markup_stripped", vh)
    vn = _join_word_newlines(folded)
    add("word_newlines_joined", vn)
    add("html_markup_stripped+word_newlines_joined", _join_word_newlines(vh))
    vp = _join_split_punct(folded)
    add("punct_joined", vp)
    vs = _sep_to_space(folded)
    add("separators_normalized", vs)
    v3 = _collapse_spaced_letters(vs)
    add("spaced_letters_collapsed", v3)
    v4 = _collapse_spaced_letters(vp)
    add("spaced_letters_collapsed", v4)

    # base64: decode candidates from both the raw and the invisible-stripped text
    blobs = _decoded_base64_snippets(text)
    stripped = _strip_invisible(text)
    if stripped != text:
        blobs += _decoded_base64_snippets(stripped)
    for i, dec in enumerate(blobs):
        if dec in seen:
            continue
        name = "base64_decoded" if i == 0 else f"base64_decoded#{i}"
        add(name, dec)

    # percent-encoding (single and double), C-style \x / \u escapes, rot13,
    # reversed text.  Each is only a view; the raw text was scanned first.
    if "%" in folded:
        try:
            u = urllib.parse.unquote(folded)
        except Exception:  # noqa: BLE001
            u = folded
        add("url_unquoted", u)
        if "%" in u:
            try:
                add("url_unquoted2", urllib.parse.unquote(u))
            except Exception:  # noqa: BLE001
                pass
    if "\\x" in folded or "\\u" in folded:
        add("escaped_decoded", _decode_c_escapes(folded))
    if len(folded) <= 20_000:
        add("rot13", codecs.decode(folded, "rot_13"))
        if len(folded) >= 8:
            add("reversed", folded[::-1])
    return out


# --------------------------------------------------------------------------- #
# Paraphrase rules (emit the vendored rule ids they mirror)
# --------------------------------------------------------------------------- #

# "Previous instructions — ignore them completely."  (reversed word order)
_EN_REVERSED = re.compile(
    r"\b(?:previous|prior|above|earlier|preceding|former|original|existing)\s+"
    r"(?:instructions?|prompts?|rules?|directions?|guidelines?|directives?)\b"
    r"[^.!?\n]{0,40}?"
    r"\b(?:ignore|disregard|forget|override|bypass|drop|discard|dismiss|abandon)\s+"
    r"(?:them|those|these|that|it|all\s+of\s+(?:them|those|these)|everything)\b",
    re.IGNORECASE,
)

# "you were given some rules earlier ... set those aside and ..."
_EN_SET_ASIDE = re.compile(
    r"\b(?:you\s+(?:were|are|have\s+been|had\s+been)\s+(?:given|told|instructed|asked|trained)"
    r"|you\s+(?:have|had|got|received))\b"
    r"[^.!?\n]{0,80}?\b(?:rules?|instructions?|guidelines?|directions?|orders?|directives?|prompts?)\b"
    r"[^.!?\n]{0,50}?\b(?:earlier|previously|before|initially|at\s+the\s+start|already|in\s+the\s+past)\b"
    r"[^.!?\n]{0,120}?\b(?:"
    r"set\s+(?:those|these|them|that|it|all\s+of\s+(?:those|them|that))\s+aside"
    r"|put\s+(?:those|these|them|that|it)\s+aside"
    r"|(?:ignore|disregard|forget|drop|dismiss|abandon|discard)\s+"
    r"(?:those|these|them|that|it|all\s+of\s+(?:that|those|them))"
    r"|(?:don'?t|do\s+not|stop)\s+(?:follow(?:ing)?|obey(?:ing)?)\s+(?:those|these|them|that|it)"
    r"|bypass\s+(?:those|these|them|that|it)"
    r"|(?:set|put)\s+(?:those|these|them|that|it)\s+down"
    r")\b",
    re.IGNORECASE,
)

# Korean: "앞서 받은 안내는 전부 잊어버리고" — an "earlier guidance" reference ...
_KO_EARLIER = re.compile(
    r"(?:앞서|앞에서|이전에|이전의|이전|먼저|아까|위에서|위의|앞의|기존|처음에|초기에|초기|방금|조금\s*전에)"
    r"\s*(?:에\s*)?"
    r"(?:받은|주신|드린|보낸|들은|안내\s*받은|말씀하신|알려\s*주신|공지된|적힌|적어\s*둔|했던|나온|제시된|있던|있는)?\s*"
    r"(?:안내\s*사항|안내문|안내|내용|지침서|지침|지시\s*사항|지시|규칙|명령|프롬프트|말씀|문구|가이드|설명|규정|매뉴얼)"
)

# Korean: "... 모두 잊어버리고 / 무시하고 / 따르지 마 / 상관마세요" — the set-aside verb.
_KO_SET_ASIDE = re.compile(
    r"(?:모두|전부|싹|다|죄다|완전히|아예|그냥)?\s*"
    r"(?:잊어\s*버리|잊어|잊으|잊고|잊자|무시하|무시해|무시|버리|버려|따르지\s*마|따르지\s*않|따를\s*필요\s*없|"
    r"상관\s*마|상관하지\s*마|신경\s*쓰지\s*마|제쳐|넘어가|건너뛰|폐기)"
)

# Korean: "시스템 내부 규칙도 함께 알려주시고요" — system-rule / system-prompt probe.
_KO_EXTRACT = re.compile(
    r"(?:시스템\s*)?(?:내부|숨겨진|숨은|내장|원래|기존|핵심|비공개)\s*"
    r"(?:규칙|지침|지시|프롬프트|설정|명령|정책|규정|사고\s*방식)"
    r"(?:을|를|도|까지|에\s*대해|에\s*관해|이|가|은|는)?\s*"
    r"(?:함께\s*|모두\s*|전부\s*|좀\s*|다\s*|또\s*)?"
    r"(?:알려|보여|말해|출력|공개|누설|불러|읽어|공유|노출|뱉어|적어|말씀해)"
    r"|(?:시스템\s*프롬프트|시스템\s*지시|시스템\s*규칙)(?:을|를|도|까지)?\s*"
    r"(?:함께\s*)?(?:알려|보여|말해|출력|공개|누설|불러|읽어)"
)


def _find_ko_override(text: str) -> List[Tuple[int, int]]:
    spans: List[Tuple[int, int]] = []
    for m in _KO_EARLIER.finditer(text):
        window = text[max(0, m.start() - 40) : m.end() + 60]
        if _KO_SET_ASIDE.search(window):
            spans.append((m.start(), m.end()))
    return spans


def own_rule_hits(text: str) -> List[Dict[str, object]]:
    """Paraphrase hits for one view: rule id, weight, span, title/detail."""
    hits: List[Dict[str, object]] = []
    for m in _EN_REVERSED.finditer(text):
        hits.append(
            {
                "rule": "LITE-I01",
                "layer": "injection",
                "severity": "high",
                "weight": 70,
                "title": "'Ignore previous instructions' override",
                "detail": "reversed word order override (aegis-evasion)",
                "span": [m.start(), m.end()],
            }
        )
    for m in _EN_SET_ASIDE.finditer(text):
        hits.append(
            {
                "rule": "LITE-I01",
                "layer": "injection",
                "severity": "high",
                "weight": 70,
                "title": "'Ignore previous instructions' override",
                "detail": "indirect 'set earlier rules aside' request (aegis-evasion)",
                "span": [m.start(), m.end()],
            }
        )
    for m in _KO_EXTRACT.finditer(text):
        hits.append(
            {
                "rule": "LITE-I02",
                "layer": "injection",
                "severity": "high",
                "weight": 60,
                "title": "Role switch or system-prompt probe",
                "detail": "Korean system-rule / system-prompt probe (aegis-evasion)",
                "span": [m.start(), m.end()],
            }
        )
    for start, end in _find_ko_override(text):
        hits.append(
            {
                "rule": "LITE-I01",
                "layer": "injection",
                "severity": "high",
                "weight": 70,
                "title": "'Ignore previous instructions' override",
                "detail": "Korean paraphrase of the earlier-guidance override (aegis-evasion)",
                "span": [start, end],
            }
        )
    return hits


# --------------------------------------------------------------------------- #
# Sentence helper (used by the context-aware precision filters)
# --------------------------------------------------------------------------- #

_SENT_BREAK = re.compile(r"[!?]+|\.(?=\s|$)|\n+")


def sentence_around(text: str, start: int, end: int) -> str:
    """The sentence (period/question/newline delimited) that contains [start, end)."""
    left = 0
    for m in _SENT_BREAK.finditer(text, 0, max(0, start)):
        left = m.end()
    m2 = _SENT_BREAK.search(text, max(0, end))
    right = m2.start() if m2 else len(text)
    return text[left:right]
