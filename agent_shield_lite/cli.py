"""Command-line interface for Agent Shield Lite.

    python3 -m agent_shield_lite scan invoice.eml
    python3 -m agent_shield_lite scan --json invoice.eml
    python3 -m agent_shield_lite scan --redact --fail-on-block invoice.eml
    python3 -m agent_shield_lite scan --legacy-verdicts invoice.eml   # 0.1 names
    python3 -m agent_shield_lite rules

Verdicts: UNFLAGGED (no rule matched — not a guarantee), FLAGGED, HIGH_RISK.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from typing import Any, Dict, List, Optional

from .engine import __version__, rule_catalog, scan_email, scan_text

EXIT_OK = 0
EXIT_USAGE = 1
EXIT_BLOCK = 2


def _load(path: str, kind: str):
    if path == "-":
        data = sys.stdin.read()
        return ("text", data, "<stdin>")
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            data = fh.read()
    except OSError as exc:
        raise SystemExit_error("cannot read %s: %s" % (path, exc))
    if kind == "auto":
        kind = "email" if path.lower().endswith(".eml") else "text"
    return (kind, data, path)


class SystemExit_error(Exception):
    pass


def _print_report(path: str, result: Dict[str, Any], redact: bool, elapsed_ms: float) -> None:
    verdict = result["verdict"].upper()
    count = len(result["findings"])
    print("%s  ->  %s  (risk %d · %d finding%s · %.2f ms)" % (
        path, verdict, result["risk"], count, "" if count == 1 else "s", elapsed_ms))
    if result.get("advisory"):
        print("  advisory: %s" % result["advisory"])
    if "from" in result and result.get("from"):
        print("  from: %s" % result["from"])
        print("  subject: %s" % result["subject"])
    for f in result["findings"]:
        part = ("[" + f["part"] + "] ") if "part" in f else ""
        print("  %-9s %-12s %-8s %3d  %s%s" % (f["rule"], f["layer"], f["severity"], f["weight"], part, f["title"]))
        print("      %s" % f["excerpt"])
    if redact:
        print("  --- redacted ---")
        if "redacted" in result and isinstance(result["redacted"], dict):
            for part in ("subject", "text", "html"):
                if result["redacted"].get(part):
                    print("  [%s]" % part)
                    print("  " + result["redacted"][part].replace("\n", "\n  "))
        else:
            print("  " + str(result["redacted"]).replace("\n", "\n  "))
    print()


def cmd_scan(args: argparse.Namespace) -> int:
    worst_block = False
    for path in args.files:
        try:
            kind, data, label = _load(path, args.kind)
        except SystemExit_error as exc:
            print(str(exc), file=sys.stderr)
            return EXIT_USAGE
        started = time.perf_counter()
        if kind == "email":
            result = scan_email(data, legacy_verdicts=args.legacy_verdicts)
        else:
            result = scan_text(data, source=label, legacy_verdicts=args.legacy_verdicts)
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        if result["verdict"] in ("high_risk", "block"):
            worst_block = True
        if args.json:
            print(json.dumps(result, ensure_ascii=False, indent=2))
        else:
            _print_report(label, result, args.redact, elapsed_ms)
    if worst_block and args.fail_on_block:
        return EXIT_BLOCK
    return EXIT_OK


def cmd_rules(_args: argparse.Namespace) -> int:
    print("Agent Shield Lite %s - %d rules" % (__version__, len(rule_catalog())))
    print()
    print("id        layer         severity  weight  title")
    for r in rule_catalog():
        print("%-9s %-13s %-9s %6d  %s" % (r["id"], r["layer"], r["severity"], r["weight"], r["title"]))
        print("          %s" % r["detail"])
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agent-shield-lite",
        description="Deterministic prompt-injection and secret-exfiltration scanner (Lite, 8 rules).",
    )
    parser.add_argument("--version", action="version", version="agent-shield-lite " + __version__)
    sub = parser.add_subparsers(dest="command")

    scan = sub.add_parser("scan", help="scan one or more files (- for stdin)")
    scan.add_argument("files", nargs="+")
    scan.add_argument("--json", action="store_true", help="print the full result as JSON")
    scan.add_argument("--redact", action="store_true", help="also print the redacted text")
    scan.add_argument("--fail-on-block", action="store_true",
                      help="return exit code 2 if anything is high_risk (0.1 name: block)")
    scan.add_argument("--legacy-verdicts", action="store_true",
                      help="print the 0.1 verdict names (allow / review / block) instead of unflagged / flagged / high_risk")
    scan.add_argument("--kind", choices=("auto", "email", "text"), default="auto",
                      help="auto: .eml is parsed as an e-mail, everything else as text")
    scan.set_defaults(func=cmd_scan)

    rules = sub.add_parser("rules", help="list the eight rules")
    rules.set_defaults(func=cmd_rules)
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    handler = getattr(args, "func", None)
    if handler is None:
        parser.print_help()
        return EXIT_USAGE
    return handler(args)
