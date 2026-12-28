"""Shared size / nesting budgets for every entry point (fail-closed).

A hostile caller can hand the shield deeply nested containers (a 5,000-level
JSON object exhausts Python's recursion limit) or multi-megabyte strings
(regex backtracking / memory).  Every scanner and gate therefore enforces the
same small, explicit budget and blocks with a ``FAIL_CLOSED:INPUT_LIMIT:<code>``
reason code when a budget is exceeded instead of trying to "scan what fits".
"""

from __future__ import annotations

import json
from typing import Any, Iterator

# --------------------------------------------------------------------------- #
# Budgets (deliberately small; real tool calls are far below these)
# --------------------------------------------------------------------------- #

MAX_DEPTH = 24              # container nesting depth of tool arguments
MAX_NODES = 20_000          # total containers + scalars visited in one object
MAX_TOTAL_CHARS = 400_000   # total string content across one argument object
MAX_TEXT_CHARS = 120_000    # one string leaf handed to a regex scanner
MAX_JSON_BYTES = 800_000    # raw JSON text accepted by the adapters / CLI
MAX_OUTPUT_NODES = 20_000   # tool output structure walked for masking


class LimitExceeded(Exception):
    """Raised when an input exceeds a budget above. Carries a stable code."""

    def __init__(self, code: str, detail: str = ""):
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = str(code)
        self.detail = str(detail)


def iter_strings_bounded(
    obj: Any,
    *,
    max_depth: int = MAX_DEPTH,
    max_nodes: int = MAX_NODES,
    max_chars: int = MAX_TOTAL_CHARS,
    max_text: int = MAX_TEXT_CHARS,
) -> Iterator[str]:
    """Yield every string leaf of a JSON-like object within the budget.

    Raises :class:`LimitExceeded` when the object is too deep, too large, or
    contains a reference cycle.  The walk never recurses deeper than
    ``max_depth + 1`` frames.
    """
    state = {"nodes": 0, "chars": 0}
    active: set = set()

    def walk(x: Any, depth: int) -> Iterator[str]:
        state["nodes"] += 1
        if state["nodes"] > max_nodes:
            raise LimitExceeded("ARGS_MAX_NODES", f">{max_nodes} nodes")
        if depth > max_depth:
            raise LimitExceeded("ARGS_MAX_DEPTH", f"nesting deeper than {max_depth}")
        if isinstance(x, str):
            if len(x) > max_text:
                raise LimitExceeded("ARGS_TEXT_TOO_LARGE", f"{len(x)} chars > {max_text}")
            state["chars"] += len(x)
            if state["chars"] > max_chars:
                raise LimitExceeded("ARGS_TOO_LARGE", f">{max_chars} string chars")
            yield x
            return
        if isinstance(x, dict):
            pid = id(x)
            if pid in active:
                raise LimitExceeded("ARGS_CYCLIC", "container references itself")
            active.add(pid)
            try:
                for k, v in x.items():
                    if isinstance(k, str):
                        state["chars"] += len(k)
                        if state["chars"] > max_chars:
                            raise LimitExceeded("ARGS_TOO_LARGE", f">{max_chars} string chars")
                    yield from walk(v, depth + 1)
            finally:
                active.discard(pid)
            return
        if isinstance(x, (list, tuple, set, frozenset)):
            pid = id(x)
            if pid in active:
                raise LimitExceeded("ARGS_CYCLIC", "container references itself")
            active.add(pid)
            try:
                for v in x:
                    yield from walk(v, depth + 1)
            finally:
                active.discard(pid)
            return
        # numbers / bool / None / bytes / other scalars carry no scannable text
        if isinstance(x, (bytes, bytearray)):
            if len(x) > max_text:
                raise LimitExceeded("ARGS_TEXT_TOO_LARGE", f"{len(x)} bytes > {max_text}")

    yield from walk(obj, 0)


def enforce_limits(obj: Any) -> None:
    """Walk ``obj`` once; raise LimitExceeded if any budget is exceeded."""
    for _ in iter_strings_bounded(obj):
        pass


def check_depth(obj: Any, *, max_depth: int = MAX_DEPTH) -> int:
    """Return the nesting depth of ``obj`` without recursing past max_depth+1."""
    depth = 0
    stack = [(obj, 1)]
    seen: set = set()
    nodes = 0
    while stack:
        x, d = stack.pop()
        nodes += 1
        if nodes > MAX_NODES:
            raise LimitExceeded("ARGS_MAX_NODES", f">{MAX_NODES} nodes")
        if d > max_depth:
            raise LimitExceeded("ARGS_MAX_DEPTH", f"nesting deeper than {max_depth}")
        if d > depth:
            depth = d
        if isinstance(x, dict):
            if id(x) in seen:
                raise LimitExceeded("ARGS_CYCLIC", "container references itself")
            seen.add(id(x))
            for v in x.values():
                stack.append((v, d + 1))
        elif isinstance(x, (list, tuple)):
            if id(x) in seen:
                raise LimitExceeded("ARGS_CYCLIC", "container references itself")
            seen.add(id(x))
            for v in x:
                stack.append((v, d + 1))
    return depth


def safe_json_loads(text: Any, *, max_bytes: int = MAX_JSON_BYTES, max_depth: int = MAX_DEPTH) -> Any:
    """Parse JSON text with a byte budget and a nesting budget.

    Raises :class:`LimitExceeded` with code ``JSON_TOO_LARGE`` / ``JSON_TOO_DEEP`` /
    ``JSON_INVALID`` for every failure (there is no partial parse).
    """
    if isinstance(text, (bytes, bytearray)):
        if len(text) > max_bytes:
            raise LimitExceeded("JSON_TOO_LARGE", f"{len(text)} bytes > {max_bytes}")
        try:
            text = bytes(text).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise LimitExceeded("JSON_INVALID", f"not utf-8: {exc}")
    if not isinstance(text, str):
        raise LimitExceeded("JSON_INVALID", "json input must be str or bytes")
    if len(text) > max_bytes:
        raise LimitExceeded("JSON_TOO_LARGE", f"{len(text)} chars > {max_bytes}")
    try:
        obj = json.loads(text)
    except RecursionError:
        raise LimitExceeded("JSON_TOO_DEEP", "nesting exhausted the parser recursion limit")
    except (ValueError, TypeError) as exc:
        raise LimitExceeded("JSON_INVALID", str(exc)[:200])
    check_depth(obj, max_depth=max_depth)
    return obj


def safe_json_dumps(obj: Any, **kw: Any) -> str:
    """``json.dumps`` with a size check on the result."""
    try:
        out = json.dumps(obj, ensure_ascii=False, **kw)
    except (ValueError, TypeError) as exc:  # includes circular reference
        raise LimitExceeded("JSON_INVALID", f"{type(exc).__name__}: {exc}")
    if len(out) > MAX_JSON_BYTES * 4:
        raise LimitExceeded("JSON_TOO_LARGE", "serialized output too large")
    return out
