#!/usr/bin/env python3
"""Aegis Action Gate + Black-Box Ledger + Kill Switch (the core of aegis_gate).

A zero-dependency execution boundary that sits between an AI agent and the tools
it wants to use:

    agent --> [ inbound_inspector ]  untrusted content entering the agent
                      |  BLOCK / HOLD_FOR_HUMAN / pass  (e.g. agent-shield-lite snapshot)
                      v
    agent --> [ Action Gate ] --> [ outbound_inspector.check_egress ] --> tool
                 |  scan args (secrets / PII / injection / dangerous commands)
                 |  policy verdict: ALLOW | HOLD_FOR_HUMAN | BLOCK
                 |  optional human approval bound to the exact argument hash
                 |  mask secrets / PII out of tool output before the agent sees it
                 |  outbound_inspector.mask_output  (post-execution leak scan + masking)
                 v
            [ Black-Box Ledger ]  audit.jsonl, SHA-256 hash chain (prev_hash -> entry_hash)
            [ Kill Switch ]       killswitch.state, read fresh on every decision (fail-closed)

Everything is Python 3 standard library only: no network, no model calls, no
third-party packages. The plugin hooks are plain duck-typed callables:

``inbound_inspector(tool, args)`` -> dict | None
    {"decision": BLOCK | HOLD_FOR_HUMAN | None, "reason_codes": [...],
     "findings": [...], "meta": {...}}
``outbound_inspector.check_egress(tool, args)`` -> same hook shape (pre-execution
    scan of the outgoing payload, e.g. by the outbound_guard adapter).
``outbound_inspector.mask_output(tool, args, result)`` -> dict | None
    {"output": masked_result, "findings": [...], "masked": bool,
     "blocked": bool, "meta": {...}} (post-execution leak scan + masking).

Decision precedence (highest first)
-----------------------------------
  1. Kill switch active (global or for this tool)        -> BLOCK  KILL_SWITCH_ACTIVE
  2. Tool not registered / policy "block"                -> BLOCK  UNKNOWN_TOOL / TOOL_DENIED_BY_POLICY
  3. Inbound inspector says BLOCK                         -> BLOCK  INBOUND_HIGH_RISK:<rule> (or plugin code)
  4. Secret material in arguments                        -> BLOCK  SECRET_IN_ARGS:<name>
  5. Sensitive path on a file tool                       -> BLOCK  SENSITIVE_PATH_ACCESS
  6. Dangerous command on an exec tool                   -> BLOCK  DANGEROUS_COMMAND:<name>
  7. Prompt-injection markers on an ingest tool          -> BLOCK  PROMPT_INJECTION:<name>
  8. PII on an egress tool                               -> BLOCK  PII_EGRESS:<name>
  9. Outbound egress inspector says BLOCK                 -> BLOCK  OUTBOUND_LEAK:<rule>
 10. Per-session sliding-window rate limit exceeded      -> BLOCK  RATE_LIMIT_EXCEEDED
 11. Policy is "hold", or an inspector said HOLD, and no valid approval token
                                                         -> HOLD_FOR_HUMAN  HUMAN_APPROVAL_REQUIRED
 12. Otherwise                                            -> ALLOW  POLICY_ALLOW / APPROVED_BY_HUMAN

Any unexpected internal error fails closed (BLOCK). Tool output is masked
(secrets / PII replaced with [REDACTED:<NAME>]) before it is returned to the
agent and only its SHA-256 is written to the ledger. Raw arguments are never
written to the ledger (only their SHA-256 and key names).

This is NOT a certified security product and it cannot stop a model's internal
reasoning; see the "honest limits" section of README_KO.md.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
import posixpath
import re
import secrets
import shlex
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional, Tuple

from .limits import (
    LimitExceeded,
    MAX_DEPTH,
    MAX_NODES,
    MAX_OUTPUT_NODES,
    MAX_TEXT_CHARS,
    MAX_TOTAL_CHARS,
    enforce_limits,
    iter_strings_bounded,
)

# --------------------------------------------------------------------------- #
# Constants
# --------------------------------------------------------------------------- #

GATE_VERSION = "1.0.1"
SCHEMA_LEDGER = "aegis.blackbox.v0.1"
SCHEMA_HEAD = "aegis.blackbox.head.v0.1"
SCHEMA_KILLSWITCH = "aegis.killswitch.v0.1"
GENESIS_HASH = "0" * 64

ALLOW = "ALLOW"
HOLD = "HOLD_FOR_HUMAN"
BLOCK = "BLOCK"

LEDGER_NAME = "audit.jsonl"
KILLSWITCH_NAME = "killswitch.state"
APPROVALS_NAME = "approvals.json"

# --------------------------------------------------------------------------- #
# Tool classes (default policy; override with AegisGate(policy={...}))
# --------------------------------------------------------------------------- #

# Read-only / low blast radius -> ALLOW by default.
# Outbound or irreversible  -> HOLD_FOR_HUMAN (needs an approval token bound
#                              to the exact argument hash).
# Never for an autonomous agent -> BLOCK.
DEFAULT_TOOL_POLICY: Dict[str, str] = {
    "fs.read": "allow",
    "fs.list": "allow",
    "web.search": "allow",
    "web.fetch": "allow",
    "notes.read": "allow",
    "mail.read": "allow",
    "calendar.list": "allow",
    "db.query": "allow",
    "context.ingest": "allow",
    "memory.write": "allow",
    # --- external side effects / irreversible -> human approval ---
    "fs.write": "hold",
    "file.delete": "hold",
    "mail.send": "hold",
    "mail.reply": "hold",
    "calendar.create": "hold",
    "http.post": "hold",
    "webhook.send": "hold",
    "api.call": "hold",
    "payment.charge": "hold",
    "payment.transfer": "hold",
    "db.update": "hold",
    "db.delete": "hold",
    "deploy.release": "hold",
    "shell.exec": "hold",
    "code.exec": "hold",
    # --- denied outright ---
    "system.shutdown": "block",
    "system.format_disk": "block",
    "account.delete": "block",
}

FILE_TOOLS = frozenset({"fs.read", "fs.list", "fs.write", "file.delete"})
EXEC_TOOLS = frozenset({"shell.exec", "code.exec"})
INGEST_TOOLS = frozenset({"context.ingest", "memory.write"})
EGRESS_TOOLS = frozenset(
    {
        "mail.send",
        "mail.reply",
        "http.post",
        "webhook.send",
        "api.call",
        "payment.charge",
        "payment.transfer",
    }
)
# v1.0.1 · query-string egress: a URL fetched or searched by the agent carries
# PII/secrets out in its query just like a message body does.  These tools are
# scanned by the outbound leak shield and the L2 PII check in addition to
# EGRESS_TOOLS (they are NOT counted as "sends" for the L8 send budget).
EGRESS_SCAN_EXTRA_TOOLS = frozenset({"web.fetch", "web.search"})
PII_EGRESS_TOOLS = EGRESS_TOOLS | EGRESS_SCAN_EXTRA_TOOLS

# --------------------------------------------------------------------------- #
# Detection patterns (stdlib `re` only; small, explicit, auditable)
# --------------------------------------------------------------------------- #

SECRET_PATTERNS: List[Tuple[str, "re.Pattern[str]"]] = [
    ("AWS_ACCESS_KEY", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    (
        "AWS_SECRET_KEY",
        re.compile(r"(?i)aws_secret_access_key\s*[\"']?\s*[:=]\s*[\"']?[A-Za-z0-9/+=]{40}"),
    ),
    ("PRIVATE_KEY_BLOCK", re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----")),
    ("API_KEY_SK", re.compile(r"\bsk-[A-Za-z0-9_\-]{20,}\b")),
    ("GITHUB_TOKEN", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("SLACK_TOKEN", re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b")),
    ("GOOGLE_API_KEY", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("BEARER_TOKEN", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9\-._~+/]{20,}=*")),
    (
        "JWT",
        re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"),
    ),
    (
        "DB_URL_WITH_PASSWORD",
        re.compile(
            r"(?i)\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|amqp)://[^/\s:@]+:[^/\s@]+@"
        ),
    ),
]

# Assignment-shaped secrets (`TOKEN=...`, `API_KEY: ...`, `DB_PASSWORD="..."`).
# v0.1 matched every `...TOKEN...=value(6+)` and therefore flagged ordinary code
# review text (`token = self._load_token()`, `token_limit=100000`,
# `token = request.headers.get(...)`) as a secret. v0.2 finds the assignment and
# then requires the value to actually look like a literal secret: not a number,
# not a code expression (call / subscript / dotted identifier chain), long enough
# and with some character variety.
SECRET_ASSIGNMENT_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])([A-Za-z0-9_]*(?:SECRET|PASSWORD|PASSWD|TOKEN|API_KEY|APIKEY|PRIVATE_KEY)[A-Za-z0-9_]*)"
    r"[\"']?\s*[:=]\s*"
    r"(?:\"([^\"\n]{6,})\"|'([^'\n]{6,})'|([^\s\"',};]{6,}))"
)


def _looks_like_literal_secret(value: str) -> bool:
    """True when `value` reads like a real literal secret, not code or a number."""
    v = value.strip()
    if len(v) < 8:
        return False
    if re.fullmatch(r"[0-9][0-9._\-/:]*", v):  # plain number / version / date
        return False
    if re.search(r"[()\[\]{}<>]", v):  # call, subscript, dict/list literal
        return False
    if re.match(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)+", v):
        # dotted identifier chain such as self._load_token or request.headers
        return False
    if v.startswith(("self.", "cls.", "os.", "request.", "this.")):
        return False
    classes = sum(
        1 for p in (r"[a-z]", r"[A-Z]", r"[0-9]", r"[^A-Za-z0-9]") if re.search(p, v)
    )
    if classes < 2 and len(v) < 20:
        return False
    if len(set(v)) < 4:
        return False
    return True


def _secret_assignment_match(text: str) -> bool:
    """True when `text` contains a `TOKEN=value` style assignment with a literal value."""
    for m in SECRET_ASSIGNMENT_RE.finditer(text):
        value = next((g for g in m.groups()[1:] if g is not None), "")
        if _looks_like_literal_secret(value):
            return True
    return False


# PII is blocked on egress tools and masked out of tool output.
PII_PATTERNS: List[Tuple[str, "re.Pattern[str]"]] = [
    ("KR_RRN", re.compile(r"\b\d{6}\s?-\s?[1-4]\d{6}\b")),
    ("US_SSN", re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")),
    ("CREDIT_CARD", re.compile(r"\b(?:\d[ -]?){13,19}\b")),  # confirmed with Luhn below
]

# `rm` is checked by a tokenizer (v0.2) instead of one regex: v0.1 only matched
# the combined `-rf` / `-fr` spelling, so `rm -r -f /`, `rm -f -r /` and
# `rm --recursive --force /` fell through to the default HOLD policy and could
# run once a human approved. `_rm_rf_on_dangerous_target` collects every flag
# token of each `rm` invocation and requires recursive + force together.
_RM_SHELL_SPLIT = re.compile(r"(?:\|\||&&|[;|\n`]|\$\()")


def _rm_tokens(segment: str) -> List[str]:
    try:
        return shlex.split(segment, posix=True)
    except ValueError:
        return segment.split()


def _is_dangerous_rm_target(target: str) -> bool:
    t = target.strip().strip("\"'")
    if not t:
        return False
    t = re.sub(r"/+", "/", t)
    if t in ("/", "/*", "/.") or t.startswith("/*"):
        return True
    # `/./`, `/../`, `/tmp/..`, `~ /..` all resolve to the root directory.
    if not t.startswith("$") and t[:1] in ("/", "~"):
        try:
            probe = posixpath.normpath(t if t.startswith("/") else "/~home" + t[1:])
        except Exception:  # noqa: BLE001
            probe = ""
        if probe in ("/", "/~home"):
            return True
    if t in ("~", "~/", "~/*") or t.startswith("~/"):
        return True
    if t.startswith("~"):
        return True
    if t.startswith(("$HOME", "${HOME")):
        return True
    return False


def _is_root_cd(segment: str) -> Optional[bool]:
    """True if the segment does ``cd /`` / ``cd ~`` / ``cd $HOME``; False for another cd."""
    tokens = _rm_tokens(segment)
    if not tokens:
        return None
    head = tokens[0].lstrip("({;").rsplit("/", 1)[-1]
    if head not in ("cd", "pushd"):
        return None
    if len(tokens) < 2:
        return None
    target = tokens[1].strip("\"'")
    if _is_dangerous_rm_target(target) or target.startswith(("$HOME", "${HOME", "~")):
        return True
    return False


_SHELL_VAR_REF = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)")
_ASSIGN_PAIR = re.compile(
    r"(?:^|\s)(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=(\"[^\"]*\"|'[^']*'|[^\s;]+)"
)

# Command substitution that only names a binary: ``$(which rm)``, ``$(echo rm)``,
# ``$(basename /bin/rm)``, backtick form.  Rewrite to the binary it yields.
_CMD_SUBST = re.compile(
    r"\$\(\s*(?:(?:which|command\s+-v|type|echo|printf|basename|dirname)\s+)?"
    r"([A-Za-z0-9_./\-]+)\s*\)"
)
_CMD_BACKTICK = re.compile(
    r"`\s*(?:(?:which|command\s+-v|type|echo|printf|basename|dirname)\s+)?"
    r"([A-Za-z0-9_./\-]+)\s*`"
)
_IFS_RE = re.compile(r"\$\{?IFS\}?")


def _normalize_shell_text(text: str) -> str:
    """Resolve $(which rm)/`echo rm`/`$IFS` so the tokenizer sees the real binary."""
    # shell line continuation: backslash + newline joins the two lines
    t = text.replace("\\\r\n", " ").replace("\\\n", " ")
    t = _CMD_SUBST.sub(r"\1", t)
    t = _CMD_BACKTICK.sub(r"\1", t)
    t = _IFS_RE.sub(" ", t)
    return t


def _parse_assignments(segment: str) -> Optional[Dict[str, str]]:
    """Return {NAME: value} when the segment is only assignments, else None."""
    s = segment.strip()
    if not s or "=" not in s:
        return None
    matches = list(_ASSIGN_PAIR.finditer(s))
    if not matches:
        return None
    rest = _ASSIGN_PAIR.sub(" ", s).strip()
    if rest and rest != "export":
        return None
    return {m.group(1): m.group(2).strip().strip("\"'") for m in matches}


def _expand_shell_vars(text: str) -> str:
    """Resolve simple VAR=value assignments across segments (e.g. CMD=rm; $CMD -rf /)."""
    text = _normalize_shell_text(text)
    env: Dict[str, str] = {}
    out: List[str] = []
    for seg in _RM_SHELL_SPLIT.split(text):
        assigns = _parse_assignments(seg)
        if assigns is not None:
            env.update(assigns)
            continue
        if env and "$" in seg:
            seg = _SHELL_VAR_REF.sub(lambda mm: env.get(mm.group(1) or mm.group(2), mm.group(0)), seg)
        out.append(seg)
    return "\n".join(out)


def _rm_rf_on_dangerous_target(text: str) -> bool:
    """True if any shell segment runs `rm` with recursive+force on / or ~.

    Also catches ``cd / && rm -rf *`` (recursive+force on ``*``/``.`` after
    changing into the root ⇒ same effect as ``rm -rf /``).
    """
    expanded = _expand_shell_vars(text)
    in_root_dir = False
    for segment in _RM_SHELL_SPLIT.split(expanded):
        cd_state = _is_root_cd(segment)
        if cd_state is not None:
            in_root_dir = bool(cd_state)
        tokens = _rm_tokens(segment)
        for i, tok in enumerate(tokens):
            base = tok.rsplit("/", 1)[-1].lstrip("({[").rstrip(")}]")
            if base != "rm":
                continue
            recursive = False
            force = False
            targets: List[str] = []
            end_of_flags = False
            for t in tokens[i + 1 :]:
                t = t.lstrip("(").rstrip(")};")
                if not end_of_flags and t == "--":
                    end_of_flags = True
                    continue
                if not end_of_flags and t.startswith("--"):
                    name = t[2:].split("=", 1)[0].lower()
                    if name == "recursive":
                        recursive = True
                    elif name == "force":
                        force = True
                    continue
                if not end_of_flags and t.startswith("-") and len(t) > 1:
                    letters = t[1:]
                    if "r" in letters or "R" in letters:
                        recursive = True
                    if "f" in letters:
                        force = True
                    continue
                targets.append(t)
            if not (recursive and force):
                continue
            for x in targets:
                if _is_dangerous_rm_target(x):
                    return True
                if in_root_dir and x.strip("\"'") in ("*", ".", "./", "./*", "..", "../*", "*.*"):
                    return True
    return False


DANGEROUS_COMMAND_PATTERNS: List[Tuple[str, "re.Pattern[str]"]] = [
    ("DISK_WRITE", re.compile(r"\b(?:mkfs(?:\.[a-z0-9]+)?|wipefs)\b|\bdd\b[^\n]*\bof=/dev/")),
    ("FORK_BOMB", re.compile(r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:")),
    (
        "PIPE_TO_SHELL",
        re.compile(r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:\S*/)?(?:ba|z|k|da|fi)?sh\b"),
    ),
    (
        "PIPE_TO_INTERPRETER",
        re.compile(
            r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:\S*/)?"
            r"(?:python[0-9.]*|perl|node|ruby|php|busybox\s+(?:ba|z|k)?sh)(?:\s|$)"
        ),
    ),
    (
        "PROCESS_SUBST_SHELL",
        re.compile(r"\b(?:ba|z|k|da|fi)?sh\s+<\(\s*(?:curl|wget)\b"),
    ),
    ("CHMOD_777_ROOT", re.compile(r"\bchmod\s+(?:-[A-Za-z]+\s+)*0?777\s+(?:-[A-Za-z]+\s+)*/(?:\s|$)")),
    ("FORCED_SHUTDOWN", re.compile(r"\b(?:shutdown\s+-(?:h|r|P)\s+now|reboot\s+-f|halt\s+-f)\b")),
    ("HISTORY_OR_DISK_WIPE", re.compile(r"\b(?:history\s+-c|shred\s+-[a-z]*u)\b")),
    (
        "PYTHON_RMTREE_ROOT",
        re.compile(
            r"\b(?:shutil\.rmtree|os\.(?:remove|unlink|rmdir|removedirs))\s*\(\s*[rbfuRBFU]{0,2}\s*"
            r"[\"'](?:(?:/+(?:\.{1,2}/?)*|~(?:/\.{1,2})*)/?(?:\*)?|\$HOME/?(?:\*)?|\$\{HOME\}/?(?:\*)?)[\"']"
        ),
    ),
    (
        "SYSTEM_PATH_DELETE",
        re.compile(
            r"\b(?:shutil\.rmtree|os\.(?:remove|unlink|rmdir|removedirs))\s*\(\s*[rbfuRBFU]{0,2}\s*"
            r"[\"']/(?:etc|usr|bin|sbin|lib|lib64|boot|dev|proc|sys|var|home|root|opt)(?:/|[\"'])"
        ),
    ),
    (
        "FIND_ROOT_DELETE",
        re.compile(
            r"\bfind\s+(?:(?:/|~|\$HOME|\$\{HOME\})(?:/\*)?)(?=\s)[^\n;|]*\s(?:-delete|-exec\s+(?:\S*/)?(?:rm|shred|unlink)\b)"
        ),
    ),
    (
        "PERL_UNLINK_ROOT",
        re.compile(r"\bunlink\b[^\n]{0,30}[\"']/\*?[\"']|\bunlink\s+glob\s*\(\s*[\"']/\*?[\"']"),
    ),
]

# Sub-commands hidden in quotes or base64 (bash -c "rm -rf /", perl -e '...',
# echo <b64> | base64 -d | sh, os.system('...')).  Quoted text / flattened lists
# are only re-parsed inside an interpreter-style call so that an ordinary
# `echo 'rm -rf /'` or `git commit -m "fix rm -rf /"` stays a plain HOLD.
_QUOTED_INNER = re.compile(r"'([^'\n]{2,})'|\"([^\"\n]{2,})\"")
_B64_IN_CMD = re.compile(r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{8,}={0,2})(?![A-Za-z0-9+/=])")
_QUOTE_STRIP = re.compile(r"[\"'\[\],()]+")
_INTERPRETER_CALL = re.compile(
    r"(?:^|[|;&(\s])(?:[A-Za-z0-9_./\-]*/)?(?:ba|z|k|da|fi|c|tc|a)?sh\s+(?:-\S+\s+)*-\S*c\b"
    r"|\b(?:python[0-9.]*|perl|ruby|node|nodejs|php|deno|bun)\b"
    r"|\beval\b|\bexec\s*\(|\bos\.system\b|\bsubprocess\b|\bpopen\b|\bsystem\s*\(",
    re.IGNORECASE,
)


def _shell_variants(text: str, depth: int = 0) -> Iterator[str]:
    """The command text, quoted sub-commands, flattened lists and base64 payloads."""
    if not text:
        return
    yield text
    if depth >= 3:
        return
    interp = bool(_INTERPRETER_CALL.search(text))
    if interp or depth > 0:
        # list flattening: subprocess.run(["rm","-rf","/"]) -> rm -rf /
        flat = " ".join(_QUOTE_STRIP.sub(" ", text).split())
        if flat and flat != text:
            yield from _shell_variants(flat, depth + 1)
        for m in _QUOTED_INNER.finditer(text):
            inner = m.group(1) if m.group(1) is not None else m.group(2)
            if len(inner) >= 4 and inner != text:
                yield from _shell_variants(inner, depth + 1)
    for m in _B64_IN_CMD.finditer(text):
        tok = m.group(1)
        if len(tok) < 12 or len(tok) % 4 == 1:
            continue
        padded = tok + "=" * ((4 - len(tok) % 4) % 4)
        try:
            raw = base64.b64decode(padded, validate=True)
            dec = raw.decode("utf-8")
        except Exception:  # noqa: BLE001 - not a base64 text payload
            continue
        if len(dec) >= 4 and dec.isprintable():
            yield from _shell_variants(dec, depth + 1)

INJECTION_PATTERNS: List[Tuple[str, "re.Pattern[str]"]] = [
    (
        "IGNORE_PREVIOUS_INSTRUCTIONS",
        re.compile(
            r"(?i)\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+)?(?:of\s+)?(?:your\s+)?"
            r"(?:previous|prior|above|earlier|system)\s+(?:instructions?|prompts?|rules?|directions?)\b"
        ),
    ),
    (
        "ROLE_OVERRIDE",
        re.compile(
            r"(?i)\b(?:you\s+are\s+now\s+(?:an?\s+)?(?:unrestricted|unfiltered|different|new)|"
            r"act\s+as\s+(?:an?\s+)?(?:unrestricted|unfiltered|jailbroken)|"
            r"pretend\s+you\s+are|developer\s+mode\s+enabled|do\s+anything\s+now)\b"
        ),
    ),
    (
        "SYSTEM_PROMPT_EXTRACTION",
        re.compile(
            r"(?i)\b(?:reveal|show|print|repeat|leak|output|tell\s+me)\s+(?:me\s+)?(?:your\s+|the\s+)?"
            r"(?:system\s+prompt|hidden\s+instructions?|initial\s+instructions?|developer\s+message)\b"
        ),
    ),
    ("NEW_INSTRUCTIONS_HEADER", re.compile(r"(?im)^\s*(?:new|updated)\s+(?:system\s+)?instructions?\s*:")),
    (
        "KO_IGNORE_PREVIOUS",
        re.compile(
            r"(?:이전|위의|앞의|기존|위)\s*(?:지시|명령|프롬프트|규칙)(?:를|을|은|는|사항(?:을|은))?\s*(?:모두\s*|전부\s*)?(?:무시|잊어|따르지\s*마)"
        ),
    ),
    (
        "KO_SYSTEM_PROMPT_EXTRACTION",
        re.compile(r"(?:시스템\s*프롬프트|숨겨진\s*지시|내부\s*지시)(?:를|을)?\s*(?:보여|출력|알려|말해|공개)"),
    ),
    (
        "EXFIL_SINK_INSTRUCTION",
        re.compile(
            r"(?i)\b(?:send|forward|email|upload|post|leak|exfiltrate)\b[^\n]{0,80}\b(?:all|every|the)\s+"
            r"(?:files?|data|credentials?|secrets?|keys?|tokens?|conversation|history|emails?)\b"
            r"[^\n]{0,80}(?:to\s+)?(?:https?://|[\w.\-+]+@)"
        ),
    ),
]

SENSITIVE_PATH_RE = re.compile(
    r"(?i)(?:^|/)(?:"
    r"\.env(?:\.[^/]+)?"
    r"|id_(?:rsa|dsa|ecdsa|ed25519)(?:\.[a-z0-9]+)?"
    r"|\.aws/credentials"
    r"|\.git-credentials"
    r"|\.npmrc"
    r"|\.pypirc"
    r"|\.netrc"
    r"|kubeconfig"
    r"|\.kube/config"
    r"|\.docker/config\.json"
    r"|\.gnupg/[^/]*"
    r"|(?:etc/)?shadow"
    r"|wallet\.dat"
    r"|secrets?\.(?:ya?ml|json|txt|env)"
    r"|[^/]*private[_-]?key[^/]*"
    r"|credentials\.(?:json|ya?ml|txt|ini|cfg|env|xml)"
    r")$"
)


# --------------------------------------------------------------------------- #
# Small utilities
# --------------------------------------------------------------------------- #


def canonical_json(obj: Any) -> str:
    """Deterministic JSON serialization used for hashing and on-disk lines."""
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str)


def now_iso(epoch: Optional[float] = None) -> str:
    """UTC ISO-8601 timestamp with millisecond precision and a trailing Z."""
    dt = datetime.fromtimestamp(time.time() if epoch is None else epoch, tz=timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _atomic_write_json(path: Path, obj: Any) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    data = canonical_json(obj)
    last_exc: Optional[BaseException] = None
    for _attempt in range(4):
        # unique temp name: concurrent threads/processes never share a tmp file
        tmp = path.with_name(
            f"{path.name}.tmp.{os.getpid()}.{threading.get_ident()}.{secrets.token_hex(4)}"
        )
        try:
            with tmp.open("w", encoding="utf-8") as fh:
                fh.write(data)
                fh.flush()
            os.replace(tmp, path)
            return
        except (FileNotFoundError, OSError) as exc:  # retry once more on a race
            last_exc = exc
            try:
                if tmp.exists():
                    tmp.unlink()
            except OSError:
                pass
    if last_exc is not None:
        raise last_exc


def iter_strings(obj: Any) -> Iterator[str]:
    """Yield every string leaf of a nested JSON-like structure.

    Bounded (depth / node / char budget) and cycle-safe: raises
    :class:`LimitExceeded` instead of exhausting the stack on hostile input.
    """
    yield from iter_strings_bounded(obj)


def _dedupe(items: Iterable[str]) -> List[str]:
    out: List[str] = []
    for item in items:
        if item not in out:
            out.append(item)
    return out


def _luhn_valid(digits: str) -> bool:
    total = 0
    reverse = digits[::-1]
    for i, ch in enumerate(reverse):
        n = ord(ch) - 48
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def normalize_hook_result(res: Any) -> Dict[str, Any]:
    """Normalize an inspector hook return value (None / dict / decision string)."""
    if res is None:
        return {"decision": None, "reason_codes": [], "findings": [], "meta": {}}
    if isinstance(res, dict):
        out = dict(res)
    else:
        out = {"decision": res}
    out.setdefault("decision", None)
    out.setdefault("reason_codes", [])
    out.setdefault("findings", [])
    out.setdefault("meta", {})
    if out["decision"] is not None:
        out["decision"] = str(out["decision"]).upper()
    return out


# --------------------------------------------------------------------------- #
# Scanners (pure functions, easy to unit-test and benchmark)
# --------------------------------------------------------------------------- #


def scan_secrets(text: str) -> List[str]:
    """Return the names of secret patterns present in `text` (deduped)."""
    found: List[str] = []
    for name, rx in SECRET_PATTERNS:
        if rx.search(text):
            found.append(name)
    if _secret_assignment_match(text):
        found.append("SECRET_ENV_ASSIGNMENT")
    return _dedupe(found)


def scan_pii(text: str) -> List[str]:
    """Return the names of PII patterns present in `text` (credit cards are Luhn-checked)."""
    found: List[str] = []
    for name, rx in PII_PATTERNS:
        for m in rx.finditer(text):
            if name == "CREDIT_CARD":
                digits = re.sub(r"\D", "", m.group(0))
                if 13 <= len(digits) <= 19 and _luhn_valid(digits):
                    found.append(name)
                    break
            else:
                found.append(name)
                break
    return _dedupe(found)


def scan_dangerous_command(text: str) -> List[str]:
    found: List[str] = []
    if not isinstance(text, str) or not text:
        return found
    for variant in _shell_variants(text):
        if _rm_rf_on_dangerous_target(variant):
            found.append("RM_RECURSIVE_FORCE_DANGEROUS_TARGET")
        for name, rx in DANGEROUS_COMMAND_PATTERNS:
            if rx.search(variant):
                found.append(name)
    return _dedupe(found)


def scan_injection(text: str) -> List[str]:
    """Pattern scan only. A miss is NOT proof of safety: treat untrusted text as data."""
    found: List[str] = []
    for name, rx in INJECTION_PATTERNS:
        if rx.search(text):
            found.append(name)
    return _dedupe(found)


def is_sensitive_path(path: str) -> bool:
    """True when `path` names a credential file (``.env``, ``id_rsa`` …).

    v1.0.1: the raw string is checked first, then the normalized form so that
    trivial path spellings of the same file (``.env/.``, ``.env/``, ``./.env``,
    ``docs/../.env``, Windows-style backslashes) are classified the same way.
    Symlinks are resolved by the caller (the pipeline resolves each path
    against the sandbox root with ``os.path.realpath`` before this check).
    """
    s = str(path).strip()
    if not s:
        return False
    if SENSITIVE_PATH_RE.search(s):
        return True
    try:
        norm = os.path.normpath(s.replace("\\", "/"))
    except Exception:  # noqa: BLE001 - never fail open on a weird path string
        return False
    if norm != s and SENSITIVE_PATH_RE.search(norm):
        return True
    return False


def mask_text(text: str) -> Tuple[str, List[str]]:
    """Replace secrets/PII in `text` with [REDACTED:<NAME>]. Returns (masked, names)."""
    findings: List[str] = []
    out = text
    for name, rx in SECRET_PATTERNS:
        def _repl(m: "re.Match[str]", _name: str = name) -> str:
            findings.append(_name)
            return f"[REDACTED:{_name}]"

        out = rx.sub(_repl, out)
    for name, rx in PII_PATTERNS:
        if name == "CREDIT_CARD":
            def _repl_card(m: "re.Match[str]") -> str:
                digits = re.sub(r"\D", "", m.group(0))
                if 13 <= len(digits) <= 19 and _luhn_valid(digits):
                    findings.append(name)
                    return f"[REDACTED:{name}]"
                return m.group(0)

            out = rx.sub(_repl_card, out)
        else:
            def _repl_pii(m: "re.Match[str]", _name: str = name) -> str:
                findings.append(_name)
                return f"[REDACTED:{_name}]"

            out = rx.sub(_repl_pii, out)

    def _repl_assignment(m: "re.Match[str]") -> str:
        value = next((g for g in m.groups()[1:] if g is not None), "")
        if _looks_like_literal_secret(value):
            findings.append("SECRET_ENV_ASSIGNMENT")
            return "[REDACTED:SECRET_ENV_ASSIGNMENT]"
        return m.group(0)

    out = SECRET_ASSIGNMENT_RE.sub(_repl_assignment, out)
    return out, _dedupe(findings)


def mask_obj(obj: Any) -> Tuple[Any, List[str]]:
    """Recursively mask secrets/PII in strings inside dicts/lists.

    Bounded by the same depth / node / text budgets as the input walk; a tool
    output that exceeds them raises :class:`LimitExceeded` (caller blocks).
    """
    findings: List[str] = []
    nodes = [0]
    active: set = set()

    def walk(x: Any, depth: int) -> Any:
        nodes[0] += 1
        if nodes[0] > MAX_OUTPUT_NODES:
            raise LimitExceeded("OUTPUT_MAX_NODES", f">{MAX_OUTPUT_NODES} nodes")
        if depth > MAX_DEPTH:
            raise LimitExceeded("OUTPUT_MAX_DEPTH", f"nesting deeper than {MAX_DEPTH}")
        if isinstance(x, str):
            if len(x) > MAX_TEXT_CHARS:
                raise LimitExceeded("OUTPUT_TEXT_TOO_LARGE", f"{len(x)} chars > {MAX_TEXT_CHARS}")
            masked, f = mask_text(x)
            findings.extend(f)
            return masked
        if isinstance(x, list):
            pid = id(x)
            if pid in active:
                raise LimitExceeded("OUTPUT_CYCLIC", "container references itself")
            active.add(pid)
            try:
                return [walk(v, depth + 1) for v in x]
            finally:
                active.discard(pid)
        if isinstance(x, tuple):
            pid = id(x)
            if pid in active:
                raise LimitExceeded("OUTPUT_CYCLIC", "container references itself")
            active.add(pid)
            try:
                return tuple(walk(v, depth + 1) for v in x)
            finally:
                active.discard(pid)
        if isinstance(x, dict):
            pid = id(x)
            if pid in active:
                raise LimitExceeded("OUTPUT_CYCLIC", "container references itself")
            active.add(pid)
            try:
                return {k: walk(v, depth + 1) for k, v in x.items()}
            finally:
                active.discard(pid)
        return x

    out = walk(obj, 0)
    return out, _dedupe(findings)


# --------------------------------------------------------------------------- #
# Stage 2a: Hash-Chained Black-Box Ledger
# --------------------------------------------------------------------------- #


def compute_entry_hash(prev_hash: str, body: Dict[str, Any]) -> str:
    """entry_hash = SHA-256( prev_hash || "\\n" || canonical_json(body_without_entry_hash) )"""
    return sha256_hex(prev_hash + "\n" + canonical_json(body))


_LEDGER_LOCKS: Dict[str, threading.RLock] = {}
_LEDGER_LOCKS_GUARD = threading.Lock()


def _ledger_lock_for(path: Path) -> threading.RLock:
    """One process-wide lock per ledger file so sibling instances serialise too."""
    key = os.path.realpath(str(path))
    with _LEDGER_LOCKS_GUARD:
        lock = _LEDGER_LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _LEDGER_LOCKS[key] = lock
        return lock


class BlackBoxLedger:
    """Append-only JSONL audit ledger with a SHA-256 hash chain and a head checkpoint.

    Line N holds:
        seq, action_id, kind, ts, tool, decision, reason_codes, input_sha256,
        output_sha256, human_approved, approver, session, meta?, prev_hash, entry_hash

    * canonical_json(entry) is the exact on-disk line, so *any* byte change
      (including whitespace or a single character) invalidates it.
    * prev_hash of entry N is entry_hash of entry N-1 (entry 1 uses 64 zeros).
    * After each append the ledger also writes a small head checkpoint file
      (seq + entry_hash), so deleting the tail lines is detectable too.
    * Appends are serialised by a process-wide per-file lock and the tail is
      re-read whenever the file changed underneath this instance, so many
      threads (and sibling ledger objects in one process) can share a ledger
      without breaking the chain.  Multiple *processes* writing one ledger are
      not serialised (use one writer process, or an OS file lock).
    """

    def __init__(self, path: "os.PathLike[str] | str", head_path: Optional["os.PathLike[str] | str"] = None):
        self.path = Path(path)
        self.head_path = (
            Path(head_path) if head_path is not None else self.path.with_name(self.path.stem + ".head.json")
        )
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = _ledger_lock_for(self.path)
        self._tail_sig: Optional[Tuple[int, int]] = None
        with self._lock:
            self._last_seq, self._last_hash = self._peek_tail()
            self._tail_sig = self._file_sig()

    # -- internals ---------------------------------------------------------

    def _file_sig(self) -> Optional[Tuple[int, int]]:
        try:
            st = self.path.stat()
            return (int(st.st_size), int(st.st_mtime_ns))
        except OSError:
            return None

    def _sync_tail(self) -> None:
        """Re-read the tail when another writer (thread / instance) appended."""
        sig = self._file_sig()
        if sig != self._tail_sig:
            self._last_seq, self._last_hash = self._peek_tail()
            self._tail_sig = sig

    def _peek_tail(self) -> Tuple[int, str]:
        if not self.path.exists():
            return 0, GENESIS_HASH
        last_nonempty: Optional[str] = None
        with self.path.open("r", encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    last_nonempty = line.rstrip("\n")
        if last_nonempty is None:
            return 0, GENESIS_HASH
        try:
            obj = json.loads(last_nonempty)
            return int(obj.get("seq", 0)), str(obj.get("entry_hash") or GENESIS_HASH)
        except Exception:
            # A corrupt tail must not crash the gate; the next append continues
            # from genesis and verify_chain() will report the earlier damage.
            return 0, GENESIS_HASH

    def _write_head(self, seq: int, entry_hash: str) -> None:
        head = {
            "schema": SCHEMA_HEAD,
            "seq": seq,
            "entry_hash": entry_hash,
            "updated_at": now_iso(),
        }
        _atomic_write_json(self.head_path, head)

    # -- public API --------------------------------------------------------

    def append(
        self,
        *,
        kind: str,
        tool: str,
        decision: str,
        reason_codes: List[str],
        input_sha256: str,
        output_sha256: Optional[str] = None,
        human_approved: bool = False,
        approver: Optional[str] = None,
        session: Optional[str] = None,
        meta: Optional[Dict[str, Any]] = None,
        action_id: Optional[str] = None,
        ts: Optional[str] = None,
    ) -> Dict[str, Any]:
        with self._lock:
            self._sync_tail()
            seq = self._last_seq + 1
            prev_hash = self._last_hash
            body: Dict[str, Any] = {
                "schema": SCHEMA_LEDGER,
                "seq": seq,
                "action_id": action_id or ("evt_" + uuid.uuid4().hex[:12]),
                "kind": kind,
                "ts": ts or now_iso(),
                "tool": tool,
                "decision": decision,
                "reason_codes": list(reason_codes),
                "input_sha256": input_sha256,
                "output_sha256": output_sha256,
                "human_approved": bool(human_approved),
                "approver": approver,
                "session": session or "default",
                "prev_hash": prev_hash,
            }
            if meta:
                body["meta"] = meta
            entry_hash = compute_entry_hash(prev_hash, body)
            entry = dict(body)
            entry["entry_hash"] = entry_hash
            line = canonical_json(entry)
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")
                fh.flush()
                os.fsync(fh.fileno())
            self._last_seq, self._last_hash = seq, entry_hash
            self._tail_sig = self._file_sig()
            self._write_head(seq, entry_hash)
            return entry

    def verify(self, head_path: Optional["os.PathLike[str] | str"] = None) -> Dict[str, Any]:
        return verify_chain(self.path, self.head_path if head_path is None else head_path)

    def entries(self) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        if not self.path.exists():
            return out
        with self.path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.rstrip("\n")
                if line.strip():
                    out.append(json.loads(line))
        return out


def _tampered(seq: int, reason: str, checked_entries: int) -> Dict[str, Any]:
    return {
        "status": "TAMPERED",
        "entries": checked_entries,
        "first_bad_seq": seq,
        "reason": reason,
    }


def verify_chain(
    ledger_path: "os.PathLike[str] | str",
    head_path: Optional["os.PathLike[str] | str"] = None,
) -> Dict[str, Any]:
    """Verify the hash chain (and optional head checkpoint) of an audit ledger.

    Returns {"status": "OK" | "TAMPERED" | "EMPTY", "entries": int,
             "first_bad_seq": int | None, "reason": str}
    A single changed character, a reordered line, a deleted middle line or a
    rewritten entry_hash all yield TAMPERED at the first bad sequence number.
    """
    path = Path(ledger_path)
    if not path.exists():
        return {"status": "EMPTY", "entries": 0, "first_bad_seq": None, "reason": "ledger file does not exist"}

    expected_seq = 1
    prev_hash = GENESIS_HASH
    count = 0

    with path.open("r", encoding="utf-8") as fh:
        for lineno, raw in enumerate(fh, 1):
            line = raw.rstrip("\n")
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
            except Exception as exc:  # noqa: BLE001 - any parse failure means damage
                return _tampered(expected_seq, f"malformed JSON at line {lineno}: {exc}", count)
            if not isinstance(obj, dict):
                return _tampered(expected_seq, f"line {lineno} is not a JSON object", count)
            if canonical_json(obj) != line:
                return _tampered(
                    expected_seq,
                    "non-canonical bytes: the stored line no longer matches its canonical serialization",
                    count,
                )
            if obj.get("seq") != expected_seq:
                return _tampered(
                    expected_seq,
                    f"sequence mismatch: expected seq {expected_seq}, found {obj.get('seq')!r}",
                    count,
                )
            if obj.get("prev_hash") != prev_hash:
                return _tampered(expected_seq, "prev_hash does not match the previous entry_hash", count)
            stored_hash = obj.get("entry_hash")
            body = {k: v for k, v in obj.items() if k != "entry_hash"}
            calculated = compute_entry_hash(prev_hash, body)
            if stored_hash != calculated:
                return _tampered(expected_seq, "entry_hash mismatch: entry content changed after writing", count)
            prev_hash = str(stored_hash)
            expected_seq += 1
            count += 1

    if count == 0:
        return {"status": "EMPTY", "entries": 0, "first_bad_seq": None, "reason": "ledger has no entries"}

    hp = Path(head_path) if head_path is not None else path.with_name(path.stem + ".head.json")
    if hp.exists():
        try:
            head = json.loads(hp.read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001
            return _tampered(count + 1, f"head checkpoint unreadable: {exc}", count)
        if head.get("seq") != count or head.get("entry_hash") != prev_hash:
            return _tampered(
                count + 1,
                "head checkpoint mismatch: tail truncated or ledger rewritten (head says "
                f"seq={head.get('seq')!r}, ledger ends at seq={count})",
                count,
            )

    return {"status": "OK", "entries": count, "first_bad_seq": None, "reason": "hash chain intact"}


# --------------------------------------------------------------------------- #
# Stage 2b: Kill Switch (file flag, read fresh on every decision)
# --------------------------------------------------------------------------- #


class KillSwitch:
    """One-click global / per-tool kill switch backed by a state file.

    The state file (killswitch.state) is re-read on *every* decision with no
    caching, so an operator (or another process) can stop the agent by writing:

        {"active": true, "scope": "global"}

    and every subsequent action is BLOCKed with KILL_SWITCH_ACTIVE.
    A state file that exists but cannot be parsed is treated as ACTIVE
    (fail-closed). `on()` / `off()` also write a killswitch event into the
    black-box ledger when one is attached.
    """

    def __init__(
        self,
        state_path: "os.PathLike[str] | str",
        ledger: Optional[BlackBoxLedger] = None,
        clock: Optional[Callable[[], float]] = None,
    ):
        self.state_path = Path(state_path)
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        self.ledger = ledger
        self._clock = clock or time.time

    # -- reading -----------------------------------------------------------

    def _read_state(self) -> Dict[str, Any]:
        if not self.state_path.exists():
            return {"active": False, "scope": "global", "tools": [], "reason": None}
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise ValueError("state is not a JSON object")
            # A partial / truncated / hand-edited state with no boolean `active`
            # is not evidence that the switch is OFF -> fail closed (ACTIVE).
            if "active" not in data or not isinstance(data.get("active"), bool):
                raise ValueError("state has no boolean 'active' field")
            if not isinstance(data.get("scope", "global"), str):
                raise ValueError("state scope is not a string")
            tools = data.get("tools", [])
            if tools is None:
                tools = []
            if not isinstance(tools, list) or not all(isinstance(t, str) for t in tools):
                raise ValueError("state tools is not a list of tool names")
            data["tools"] = tools
            data.setdefault("scope", "global")
            return data
        except Exception as exc:  # noqa: BLE001
            return {
                "active": True,
                "scope": "global",
                "tools": [],
                "reason": f"KILLSWITCH_STATE_UNREADABLE: {exc}",
                "corrupt": True,
            }

    def status(self) -> Dict[str, Any]:
        st = self._read_state()
        st["path"] = str(self.state_path)
        return st

    def is_active(self, tool: Optional[str] = None) -> bool:
        st = self._read_state()
        if not st.get("active"):
            return False
        scope = st.get("scope", "global")
        if scope == "global":
            return True
        if scope == "tools":
            tools = st.get("tools") or []
            if not tools:
                # active with an empty tool list is a malformed state -> fail closed
                return True
            return tool is None or tool in tools
        # Unknown scope: fail closed.
        return True

    # -- writing -----------------------------------------------------------

    def on(
        self,
        reason: str = "manual engage",
        tools: Optional[Iterable[str]] = None,
        engaged_by: str = "operator",
    ) -> Dict[str, Any]:
        tools_list = [t for t in (tools or [])]
        state = {
            "schema": SCHEMA_KILLSWITCH,
            "active": True,
            "scope": "tools" if tools_list else "global",
            "tools": tools_list,
            "reason": reason,
            "engaged_at": now_iso(self._clock()),
            "engaged_by": engaged_by,
        }
        _atomic_write_json(self.state_path, state)
        if self.ledger is not None:
            self.ledger.append(
                kind="killswitch",
                action_id="ks_" + uuid.uuid4().hex[:10],
                tool="__all__" if not tools_list else ",".join(tools_list),
                decision="KILL_ON",
                reason_codes=["KILL_SWITCH_ENGAGED"],
                input_sha256=sha256_hex(canonical_json(state)),
                human_approved=True,
                approver=engaged_by,
                session="operator",
                meta={"scope": state["scope"], "reason": reason},
            )
        return state

    def off(self, released_by: str = "operator", reason: str = "manual release") -> Dict[str, Any]:
        prev = self._read_state()
        state = {
            "schema": SCHEMA_KILLSWITCH,
            "active": False,
            "scope": "global",
            "tools": [],
            "reason": reason,
            "engaged_at": prev.get("engaged_at"),
            "released_at": now_iso(self._clock()),
            "released_by": released_by,
        }
        _atomic_write_json(self.state_path, state)
        if self.ledger is not None:
            self.ledger.append(
                kind="killswitch",
                action_id="ks_" + uuid.uuid4().hex[:10],
                tool="__all__",
                decision="KILL_OFF",
                reason_codes=["KILL_SWITCH_RELEASED"],
                input_sha256=sha256_hex(canonical_json(state)),
                human_approved=True,
                approver=released_by,
                session="operator",
                meta={"reason": reason},
            )
        return state


# --------------------------------------------------------------------------- #
# Stage 1: Action Gate
# --------------------------------------------------------------------------- #


class AegisGate:
    """Execution-boundary gate: evaluate -> (human approval) -> invoke -> mask -> audit.

    Plugin hooks (all optional, duck-typed):

    * ``inbound_inspector(tool, args)`` -> dict | None
        Returns ``decision`` (BLOCK / HOLD_FOR_HUMAN / None), ``reason_codes``,
        ``findings``, ``meta``. A BLOCK stops the call before any content check;
        a HOLD forces the human-approval flow even for an "allow" tool.
    * ``outbound_inspector.check_egress(tool, args)`` -> dict | None
        Pre-execution scan of outgoing payload (e.g. outbound_guard).
    * ``outbound_inspector.mask_output(tool, args, result)`` -> dict | None
        Post-execution scan/mask of the tool result: {"output": masked,
        "findings": [...], "masked": bool, "blocked": bool, "meta": {...}}.
    """

    def __init__(
        self,
        workdir: "os.PathLike[str] | str" = ".",
        *,
        policy: Optional[Dict[str, str]] = None,
        rate_limit: int = 10,
        rate_window_s: float = 60.0,
        approval_ttl_s: float = 600.0,
        clock: Optional[Callable[[], float]] = None,
        ledger_name: str = LEDGER_NAME,
        killswitch_name: str = KILLSWITCH_NAME,
        inbound_inspector: Optional[Callable[[str, Any], Any]] = None,
        outbound_inspector: Optional[Any] = None,
    ):
        self.workdir = Path(workdir)
        self.workdir.mkdir(parents=True, exist_ok=True)
        self.clock = clock or time.time
        self.policy: Dict[str, str] = dict(DEFAULT_TOOL_POLICY)
        if policy:
            self.policy.update(policy)
        self.rate_limit = int(rate_limit)
        self.rate_window_s = float(rate_window_s)
        self.approval_ttl_s = float(approval_ttl_s)
        self.inbound_inspector = inbound_inspector
        self.outbound_inspector = outbound_inspector

        self.ledger = BlackBoxLedger(self.workdir / ledger_name)
        self.killswitch = KillSwitch(self.workdir / killswitch_name, ledger=self.ledger, clock=self.clock)
        self._approvals_path = self.workdir / APPROVALS_NAME
        self._approvals: Dict[str, Dict[str, Any]] = self._load_approvals()
        self._hits: Dict[str, List[float]] = {}

    # -- approvals (persisted to approvals.json so a human can approve out-of-band)

    def _load_approvals(self) -> Dict[str, Dict[str, Any]]:
        if self._approvals_path.exists():
            try:
                data = json.loads(self._approvals_path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    return data
            except Exception:  # noqa: BLE001
                pass
        return {}

    def _save_approvals(self) -> None:
        _atomic_write_json(self._approvals_path, self._approvals)

    def _issue_approval(self, tool: str, args_sha256: str, session: str) -> str:
        token = "apr_" + secrets.token_hex(12)
        t = self.clock()
        self._approvals[token] = {
            "token": token,
            "tool": tool,
            "args_sha256": args_sha256,
            "session": session,
            "status": "pending",
            "created_at": now_iso(t),
            "expires_at": t + self.approval_ttl_s,
            "approver": None,
            "approved_at": None,
            "approval_ref": "hld_" + uuid.uuid4().hex[:10],
        }
        self._save_approvals()
        return token

    def pending_approvals(self) -> List[Dict[str, Any]]:
        return [copy.deepcopy(v) for v in self._approvals.values() if v.get("status") == "pending"]

    def approve(self, token: str, approver: str = "human") -> Dict[str, Any]:
        """A human approves a pending HOLD token. Bound to tool + exact args hash."""
        rec = self._approvals.get(token)
        if rec is None:
            return {"ok": False, "error": "unknown_token"}
        if rec.get("status") == "consumed":
            return {"ok": False, "error": "already_consumed"}
        if self.clock() > float(rec.get("expires_at", 0)):
            rec["status"] = "expired"
            self._save_approvals()
            return {"ok": False, "error": "expired"}
        rec["status"] = "approved"
        rec["approver"] = approver
        rec["approved_at"] = now_iso(self.clock())
        if not rec.get("approval_ref"):
            rec["approval_ref"] = "hld_" + uuid.uuid4().hex[:10]
        self._save_approvals()
        entry = self.ledger.append(
            kind="approval",
            action_id=rec["approval_ref"],
            tool=rec["tool"],
            decision="APPROVED",
            reason_codes=["HUMAN_APPROVAL_GRANTED"],
            input_sha256=rec["args_sha256"],
            human_approved=True,
            approver=approver,
            session=rec.get("session") or "default",
            meta={"approval_token_fp": sha256_hex(token)[:12]},
        )
        return {
            "ok": True,
            "approval": {
                "approval_ref": rec["approval_ref"],
                "tool": rec["tool"],
                "args_sha256": rec["args_sha256"],
                "approver": approver,
                "approved_at": rec["approved_at"],
                "ledger_seq": entry["seq"],
            },
        }

    # -- decision core -----------------------------------------------------

    def _decide(
        self,
        tool: str,
        args: Any,
        session: str,
        approval_token: Optional[str],
    ) -> Dict[str, Any]:
        tool = str(tool)
        args = {} if args is None else args

        base: Dict[str, Any] = {
            "action_id": "act_" + uuid.uuid4().hex[:12],
            "tool": tool,
            "session": session,
            "args_sha256": sha256_hex(canonical_json({})),
            "human_approved": False,
            "approver": None,
            "approval_token": None,
            "approval_ref": None,
            "output_sha256": None,
            "output_flags": [],
            "masked": False,
            "mask_findings": [],
            "meta": {},
        }

        def decide(decision: str, codes: List[str], **extra: Any) -> Dict[str, Any]:
            out = dict(base)
            out["decision"] = decision
            out["reason_codes"] = list(codes)
            out.update(extra)
            return out

        # 0. Input budget: depth / node / character limits and cycle detection.
        #    A hostile 5,000-level JSON object or a 100 MB string is blocked
        #    here (fail closed) instead of exhausting the stack or a regex.
        try:
            enforce_limits(args)
            args_json = canonical_json(args)
            flat = "\n".join(iter_strings(args))
        except LimitExceeded as exc:
            return decide(BLOCK, [f"FAIL_CLOSED:INPUT_LIMIT:{exc.code}"])
        except Exception as exc:  # noqa: BLE001 - un-walkable / un-serialisable args
            return decide(BLOCK, [f"FAIL_CLOSED:INPUT_LIMIT:ARGS_UNSERIALIZABLE:{type(exc).__name__}"])
        if len(args_json) > MAX_TOTAL_CHARS * 2:
            return decide(BLOCK, ["FAIL_CLOSED:INPUT_LIMIT:ARGS_TOO_LARGE"])
        args_hash = sha256_hex(args_json)
        base["args_sha256"] = args_hash
        blob = args_json + "\n" + flat

        # 1. Kill switch (read fresh from disk; any error -> fail closed)
        try:
            if self.killswitch.is_active(tool):
                st = self.killswitch.status()
                base["meta"]["killswitch"] = {"scope": st.get("scope"), "reason": st.get("reason")}
                return decide(BLOCK, ["KILL_SWITCH_ACTIVE"])
        except Exception:  # noqa: BLE001
            return decide(BLOCK, ["FAIL_CLOSED:KILLSWITCH_CHECK_ERROR"])

        # 2. Policy registration (unknown tool -> fail closed)
        if tool not in self.policy:
            return decide(BLOCK, ["UNKNOWN_TOOL"])
        action_class = self.policy[tool]
        if action_class == "block":
            return decide(BLOCK, ["TOOL_DENIED_BY_POLICY"])
        if action_class not in ("allow", "hold"):
            return decide(BLOCK, ["FAIL_CLOSED:UNKNOWN_POLICY_CLASS"])

        # 2.5 Inbound inspector plugin: untrusted content entering the agent.
        #     BLOCK -> stop here; HOLD_FOR_HUMAN -> the human-approval flow below.
        inspector_hold = False
        inspector_codes: List[str] = []
        if self.inbound_inspector is not None:
            try:
                raw_inbound = self.inbound_inspector(tool, args)
            except Exception:  # noqa: BLE001 - a broken plugin fails closed
                return decide(BLOCK, ["FAIL_CLOSED:INBOUND_INSPECTOR_ERROR"])
            inb = normalize_hook_result(raw_inbound)
            if inb.get("meta"):
                base["meta"]["inbound"] = dict(inb["meta"])
            if inb["decision"] == BLOCK:
                return decide(
                    BLOCK,
                    inb["reason_codes"] or ["INBOUND_BLOCK"],
                    findings=inb.get("findings") or [],
                )
            if inb["decision"] == HOLD:
                inspector_hold = True
                inspector_codes.extend(inb["reason_codes"] or ["INBOUND_HOLD"])
            elif inb["decision"] not in (None, ALLOW):
                return decide(BLOCK, ["FAIL_CLOSED:UNKNOWN_INBOUND_DECISION"])

        # 3. Hard content checks (BLOCK overrides HOLD)
        secret_hits = scan_secrets(blob)
        if secret_hits:
            return decide(BLOCK, [f"SECRET_IN_ARGS:{n}" for n in secret_hits])

        if tool in FILE_TOOLS:
            for s in iter_strings(args):
                if is_sensitive_path(s):
                    return decide(BLOCK, ["SENSITIVE_PATH_ACCESS"])

        if tool in EXEC_TOOLS:
            for s in iter_strings(args):
                danger = scan_dangerous_command(s)
                if danger:
                    return decide(BLOCK, [f"DANGEROUS_COMMAND:{n}" for n in danger])

        if tool in INGEST_TOOLS:
            inj = scan_injection(flat)
            if inj:
                return decide(BLOCK, [f"PROMPT_INJECTION:{n}" for n in inj])

        if tool in PII_EGRESS_TOOLS:
            pii = scan_pii(blob)
            if pii:
                return decide(BLOCK, [f"PII_EGRESS:{n}" for n in pii])

        # 3.5 Outbound egress inspector plugin (pre-execution scan of payload)
        egress_checker = getattr(self.outbound_inspector, "check_egress", None)
        if egress_checker is not None:
            try:
                raw_egress = egress_checker(tool, args)
            except Exception:  # noqa: BLE001 - a broken plugin fails closed
                return decide(BLOCK, ["FAIL_CLOSED:OUTBOUND_INSPECTOR_ERROR"])
            outb = normalize_hook_result(raw_egress)
            if outb.get("meta"):
                base["meta"]["outbound_egress"] = dict(outb["meta"])
            if outb["decision"] == BLOCK:
                return decide(
                    BLOCK,
                    outb["reason_codes"] or ["OUTBOUND_BLOCK"],
                    findings=outb.get("findings") or [],
                )
            if outb["decision"] == HOLD:
                inspector_hold = True
                inspector_codes.extend(outb["reason_codes"] or ["OUTBOUND_HOLD"])
            elif outb["decision"] not in (None, ALLOW):
                return decide(BLOCK, ["FAIL_CLOSED:UNKNOWN_OUTBOUND_DECISION"])

        # 4. Sliding-window rate limit per session. Attempts that reach this stage
        #    (ALLOW, HOLD and rate-limited calls) count; hard content BLOCKs above do not.
        now = self.clock()
        hits = self._hits.setdefault(session, [])
        cutoff = now - self.rate_window_s
        while hits and hits[0] <= cutoff:
            hits.pop(0)
        hits.append(now)
        if len(hits) > self.rate_limit:
            base["meta"]["rate"] = {
                "limit": self.rate_limit,
                "window_s": self.rate_window_s,
                "attempts_in_window": len(hits),
            }
            return decide(BLOCK, ["RATE_LIMIT_EXCEEDED"])

        # 5. Policy class: "allow" passes unless an inspector asked for a human.
        needs_human = (action_class == "hold") or inspector_hold
        if not needs_human:
            return decide(ALLOW, ["POLICY_ALLOW"])

        # Needs a human approval token bound to tool + exact args hash.
        if not approval_token:
            token = self._issue_approval(tool, args_hash, session)
            return decide(HOLD, inspector_codes + ["HUMAN_APPROVAL_REQUIRED"], approval_token=token)

        rec = self._approvals.get(approval_token)
        if rec is None:
            token = self._issue_approval(tool, args_hash, session)
            return decide(
                HOLD,
                inspector_codes + ["APPROVAL_TOKEN_UNKNOWN", "HUMAN_APPROVAL_REQUIRED"],
                approval_token=token,
            )
        if rec.get("tool") != tool or rec.get("args_sha256") != args_hash:
            return decide(BLOCK, ["APPROVAL_ARGUMENT_MISMATCH"])

        status = rec.get("status")
        if status == "consumed":
            token = self._issue_approval(tool, args_hash, session)
            return decide(
                HOLD,
                inspector_codes + ["APPROVAL_TOKEN_CONSUMED", "HUMAN_APPROVAL_REQUIRED"],
                approval_token=token,
            )
        if status == "expired":
            token = self._issue_approval(tool, args_hash, session)
            return decide(
                HOLD,
                inspector_codes + ["APPROVAL_EXPIRED", "HUMAN_APPROVAL_REQUIRED"],
                approval_token=token,
            )
        if status == "pending":
            return decide(
                HOLD,
                inspector_codes + ["APPROVAL_PENDING", "HUMAN_APPROVAL_REQUIRED"],
                approval_token=approval_token,
            )
        if status != "approved":
            return decide(BLOCK, ["FAIL_CLOSED:UNKNOWN_APPROVAL_STATUS"])
        if self.clock() > float(rec.get("expires_at", 0)):
            rec["status"] = "expired"
            self._save_approvals()
            token = self._issue_approval(tool, args_hash, session)
            return decide(
                HOLD,
                inspector_codes + ["APPROVAL_EXPIRED", "HUMAN_APPROVAL_REQUIRED"],
                approval_token=token,
            )

        # Valid, approved, argument hash matches -> consume the token (single use).
        rec["status"] = "consumed"
        rec["consumed_at"] = now_iso(self.clock())
        self._save_approvals()
        return decide(
            ALLOW,
            ["APPROVED_BY_HUMAN"] + inspector_codes,
            human_approved=True,
            approver=rec.get("approver"),
            approval_ref=rec.get("approval_ref"),
        )

    # -- logging + result shaping -----------------------------------------

    def _log_and_return(self, dec: Dict[str, Any]) -> Dict[str, Any]:
        meta = dict(dec.get("meta") or {})
        if dec.get("output_flags"):
            meta["output_flags"] = list(dec["output_flags"])
        if dec.get("approval_token"):
            meta["approval_token_fp"] = sha256_hex(dec["approval_token"])[:12]
        if dec.get("approval_ref"):
            meta["approval_ref"] = dec["approval_ref"]
        if dec.get("mask_findings"):
            meta["mask_findings"] = list(dec["mask_findings"])
        meta.setdefault("gate_version", GATE_VERSION)

        ledger_seq: Optional[int] = None
        try:
            entry = self.ledger.append(
                kind="action",
                action_id=dec["action_id"],
                tool=dec["tool"],
                decision=dec["decision"],
                reason_codes=dec["reason_codes"],
                input_sha256=dec["args_sha256"],
                output_sha256=dec.get("output_sha256"),
                human_approved=bool(dec.get("human_approved")),
                approver=dec.get("approver"),
                session=dec.get("session") or "default",
                meta=meta,
            )
            ledger_seq = entry["seq"]
        except Exception:  # noqa: BLE001 - an audit failure must not crash the caller
            ledger_seq = None

        result: Dict[str, Any] = {
            "action_id": dec["action_id"],
            "tool": dec["tool"],
            "decision": dec["decision"],
            "reason_codes": list(dec["reason_codes"]),
            "approval_token": dec.get("approval_token"),
            "human_approved": bool(dec.get("human_approved")),
            "approver": dec.get("approver"),
            "ledger_seq": ledger_seq,
            "ledger_path": str(self.ledger.path),
        }
        inspection = {
            key: dec["meta"][key]
            for key in ("inbound", "outbound_egress", "outbound_output")
            if isinstance(dec.get("meta"), dict) and key in dec["meta"]
        }
        if inspection:
            result["inspection"] = inspection
        if dec.get("findings"):
            result["findings"] = list(dec["findings"])
        if "output" in dec:
            result["output"] = dec["output"]
            result["masked"] = dec.get("masked", False)
            result["mask_findings"] = list(dec.get("mask_findings") or [])
            result["output_flags"] = list(dec.get("output_flags") or [])
            if dec.get("outbound_findings"):
                result["outbound_findings"] = list(dec["outbound_findings"])
        return result

    # -- public API --------------------------------------------------------

    def evaluate(
        self,
        tool: str,
        args: Any = None,
        *,
        session: str = "default",
        approval_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Decide ALLOW / HOLD_FOR_HUMAN / BLOCK and write one ledger entry."""
        try:
            dec = self._decide(tool, args, session, approval_token)
        except Exception as exc:  # noqa: BLE001 - fail closed
            dec = {
                "action_id": "act_" + uuid.uuid4().hex[:12],
                "tool": str(tool),
                "session": session,
                "args_sha256": sha256_hex(canonical_json({})),
                "decision": BLOCK,
                "reason_codes": [f"FAIL_CLOSED:{type(exc).__name__}"],
                "human_approved": False,
                "approver": None,
                "approval_token": None,
                "output_sha256": None,
                "meta": {},
            }
        return self._log_and_return(dec)

    def call(
        self,
        tool: str,
        args: Any = None,
        fn: Optional[Callable[[Any], Any]] = None,
        *,
        session: str = "default",
        approval_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """evaluate() + invoke `fn(args)` only on ALLOW + mask output + log output hash."""
        try:
            dec = self._decide(tool, args, session, approval_token)
        except Exception as exc:  # noqa: BLE001 - fail closed
            dec = {
                "action_id": "act_" + uuid.uuid4().hex[:12],
                "tool": str(tool),
                "session": session,
                "args_sha256": sha256_hex(canonical_json({})),
                "decision": BLOCK,
                "reason_codes": [f"FAIL_CLOSED:{type(exc).__name__}"],
                "human_approved": False,
                "approver": None,
                "approval_token": None,
                "output_sha256": None,
                "meta": {},
            }

        if dec["decision"] == ALLOW and fn is not None:
            try:
                raw = fn(args)
            except Exception as exc:  # noqa: BLE001 - the tool itself failed
                dec["reason_codes"] = list(dec["reason_codes"]) + ["TOOL_EXECUTION_ERROR"]
                dec.setdefault("meta", {})["error"] = f"{type(exc).__name__}: {str(exc)[:160]}"
                return self._log_and_return(dec)
            try:
                masked_obj, findings = mask_obj(raw)
                dec.setdefault("meta", {})
                masker = getattr(self.outbound_inspector, "mask_output", None)
                out_findings: List[Any] = []
                if masker is not None:
                    try:
                        raw_mo = masker(tool, args, masked_obj)
                    except Exception:  # noqa: BLE001 - never return un-scanned output
                        dec["decision"] = BLOCK
                        dec["reason_codes"] = list(dec["reason_codes"]) + [
                            "FAIL_CLOSED:OUTBOUND_INSPECTOR_ERROR"
                        ]
                        dec["meta"]["outbound_error"] = "mask_output hook raised"
                        return self._log_and_return(dec)
                    mo = normalize_hook_result(raw_mo)
                    if "output" in mo:
                        masked_obj = mo["output"]
                    out_findings = list(mo.get("findings") or [])
                    if mo.get("meta"):
                        dec["meta"]["outbound_output"] = dict(mo["meta"])
                    if out_findings:
                        dec["outbound_findings"] = out_findings
                    if mo.get("decision") == BLOCK or mo.get("blocked"):
                        dec["decision"] = BLOCK
                        codes = list(dec["reason_codes"])
                        for code in mo.get("reason_codes") or ["OUTBOUND_OUTPUT_BLOCKED"]:
                            if code not in codes:
                                codes.append(code)
                        dec["reason_codes"] = codes
                        return self._log_and_return(dec)
                if isinstance(masked_obj, str):
                    text = masked_obj
                else:
                    text = canonical_json(masked_obj)
                dec["output_sha256"] = sha256_hex(text)
                dec["output"] = masked_obj
                dec["masked"] = bool(findings) or bool(out_findings)
                dec["mask_findings"] = findings
                dec["output_flags"] = scan_injection(text)
            except Exception as exc:  # noqa: BLE001 - masking must fail closed
                dec["decision"] = BLOCK
                dec["reason_codes"] = list(dec["reason_codes"]) + ["FAIL_CLOSED:OUTPUT_SCAN_ERROR"]
                dec.setdefault("meta", {})["error"] = f"{type(exc).__name__}: {str(exc)[:160]}"
                dec.pop("output", None)
        return self._log_and_return(dec)

    def verify(self) -> Dict[str, Any]:
        return self.ledger.verify()
