"""CLI for aegis-shield v1.0.1.

    python3 -m aegis_shield scan        [--mode inbound|outbound] --text "..." | --file F | --email-json J [--json]
    python3 -m aegis_shield gate        <tool> '<json-args>' [--workdir DIR] [--sandbox-root DIR]
                                        [--allow-domain example.org]... [--capability-token T] [--hitl-token T]
    python3 -m aegis_shield verify      <audit.jsonl> [--head audit.head.json]
    python3 -m aegis_shield killswitch  on|off|status --workdir DIR [--tools a,b] [--reason R] [--actor A]
    python3 -m aegis_shield selftest    [--json]
    python3 -m aegis_shield benchmark   [--dir benchmark_200] [--no-tmpfs]

Exit codes: 0 = ok / ALLOW / pass; 2 = BLOCK / high_risk / TAMPERED / selftest or
benchmark failure; 3 = HOLD_FOR_HUMAN / flagged; 1 = usage or input error.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import __version__
from .gate import ALLOW, BLOCK, HOLD, KILLSWITCH_NAME, LEDGER_NAME, BlackBoxLedger, KillSwitch, verify_chain
from .inbound_adapter import InboundInspector
from .limits import LimitExceeded, safe_json_loads
from .outbound_adapter import OutboundInspector
from .shield import AegisShield

__all__ = ["main", "build_parser"]


# --------------------------------------------------------------------------- #
# scan
# --------------------------------------------------------------------------- #


def _cmd_scan(args: argparse.Namespace) -> int:
    mode = (args.mode or "inbound").lower()
    try:
        if mode == "outbound":
            insp = OutboundInspector()
            if args.text is not None:
                res = insp.scan(args.text, "<text>")
            elif args.file:
                res = insp.scan(Path(args.file).read_text(encoding="utf-8", errors="replace"), args.file)
            else:
                print("error: --text or --file is required for --mode outbound", file=sys.stderr)
                return 1
            if args.json:
                print(json.dumps(res, ensure_ascii=False, indent=2))
            else:
                s = res["summary"]
                print(f"[{res['verdict']}] findings={s['total']} blocking={s['blocking']} severity={s['by_severity']}")
                print(f"rules: {', '.join(s['rules']) or '(none)'}")
                for f in res["findings"]:
                    print(f"  - [{f['severity'].upper()}] {f['rule']}  match=\"{f['match']}\"  — {f['note']}")
            return 2 if res["verdict"] == "BLOCK" else 0

        insp_in = InboundInspector()
        if args.email_json:
            res = insp_in.inspect_email(safe_json_loads(args.email_json))
        elif args.email_file:
            res = insp_in.inspect_email(Path(args.email_file).read_text(encoding="utf-8", errors="replace"))
        elif args.text is not None:
            res = insp_in.inspect(args.source, {"text": args.text})
        elif args.file:
            res = insp_in.inspect(args.source, {"text": Path(args.file).read_text(encoding="utf-8", errors="replace")})
        else:
            print("error: one of --text, --file, --email-json, --email-file is required", file=sys.stderr)
            return 1
    except LimitExceeded as exc:
        print(json.dumps({"decision": BLOCK, "reason_codes": [f"FAIL_CLOSED:INPUT_LIMIT:{exc.code}"]}))
        return 2
    except Exception as exc:  # noqa: BLE001
        print(f"error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        meta = res.get("meta") or {}
        decision = res.get("decision")
        print(f"verdict: {meta.get('verdict')}  risk: {meta.get('risk')}  mapped: {decision or 'PASS'}")
        print(f"rules: {', '.join(meta.get('rules') or []) or '(none)'}")
        for f in res.get("findings") or []:
            print(f"  - [{f.get('rule')}/{f.get('severity')}] {f.get('title')}  part={f.get('part')} span={f.get('span')}")
        if decision is None:
            print("note: unflagged only means no rule matched; treat text as untrusted data.")
    if res.get("decision") == BLOCK:
        return 2
    if res.get("decision") == HOLD:
        return 3
    return 0


# --------------------------------------------------------------------------- #
# gate
# --------------------------------------------------------------------------- #


def _parse_grant(spec: str) -> Dict[str, Any]:
    """``tools=fs.write actions=write paths=docs/`` or ``fs.write:write:docs/`` -> issue kwargs."""
    spec = (spec or "").strip()
    if not spec:
        return {}
    parts = spec.split(":")
    if len(parts) >= 2 and "=" not in parts[0]:
        tools = [t.strip() for t in parts[0].split(",") if t.strip()]
        actions = [a.strip() for a in parts[1].split(",") if a.strip()]
        paths = [p.strip() for p in parts[2].split(",") if p.strip()] if len(parts) > 2 and parts[2].strip() else []
        return {"tools": tools, "actions": actions, "paths": paths}
    out: Dict[str, Any] = {"tools": [], "actions": [], "paths": [], "domains": []}
    for tok in spec.replace(",", " ").split():
        if "=" not in tok:
            continue
        k, v = tok.split("=", 1)
        key = k.strip().lower()
        vals = [x for x in v.split("|") if x]
        if key in ("tool", "tools"):
            out["tools"].extend(vals)
        elif key in ("action", "actions"):
            out["actions"].extend(vals)
        elif key in ("path", "paths"):
            out["paths"].extend(vals)
        elif key in ("domain", "domains"):
            out["domains"].extend(vals)
    return out


def _cmd_gate(args: argparse.Namespace) -> int:
    raw = args.args_json
    if raw in (None, ""):
        raw = "{}"
    if raw == "-":
        raw = sys.stdin.read()
    try:
        tool_args = safe_json_loads(raw)
    except LimitExceeded as exc:
        if exc.code == "JSON_INVALID":
            print(f"error: arguments must be valid JSON: {exc.detail}", file=sys.stderr)
            return 1
        print(json.dumps({"decision": BLOCK, "reason_codes": [f"FAIL_CLOSED:INPUT_LIMIT:{exc.code}"]}))
        return 2
    try:
        shield = AegisShield(
            args.workdir,
            sandbox_root=args.sandbox_root,
            allowed_domains=args.allow_domain or [],
            session=args.session,
        )
        cap_token = args.capability_token
        if args.grant and not cap_token:
            try:
                kwargs = _parse_grant(args.grant)
                if not kwargs.get("tools") or not kwargs.get("actions"):
                    print("error: --grant needs tools and actions (e.g. fs.write:write:docs/)", file=sys.stderr)
                    return 1
                cap_token = shield.issue_capability(**kwargs)
            except Exception as exc:  # noqa: BLE001
                print(f"error: --grant rejected: {exc}", file=sys.stderr)
                return 1
        res = shield.evaluate(
            args.tool,
            tool_args,
            session=args.session,
            intent=args.intent or "",
            capability_token=cap_token,
            hitl_token=args.hitl_token,
        )
    except Exception as exc:  # noqa: BLE001 - fail closed
        print(json.dumps({"decision": BLOCK, "reason_codes": [f"FAIL_CLOSED:{type(exc).__name__}"]}))
        return 2

    out = {
        "decision": res.get("decision"),
        "blocked_layer": res.get("blocked_layer"),
        "reason_codes": res.get("reason_codes"),
        "action_class": res.get("action_class"),
        "ledger_seq": res.get("ledger_seq"),
        "ledger_path": res.get("ledger_path"),
        "hitl_required": res.get("hitl_required"),
    }
    if res.get("hitl_token"):
        out["hitl_token"] = res["hitl_token"]
    print(json.dumps(out, ensure_ascii=False, indent=2))
    if res.get("decision") == ALLOW:
        return 0
    if res.get("decision") == HOLD:
        return 3
    return 2


def _cmd_verify(args: argparse.Namespace) -> int:
    res = verify_chain(args.ledger, args.head)
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0 if res.get("status") == "OK" else 2


def _cmd_killswitch(args: argparse.Namespace) -> int:
    wd = Path(args.workdir)
    wd.mkdir(parents=True, exist_ok=True)
    ks = KillSwitch(wd / KILLSWITCH_NAME, ledger=BlackBoxLedger(wd / LEDGER_NAME))
    action = args.action
    if action == "on":
        tools = [t.strip() for t in (args.tools or "").split(",") if t.strip()]
        st = ks.on(reason=args.reason or "cli engage", tools=tools or None, engaged_by=args.actor)
    elif action == "off":
        st = ks.off(released_by=args.actor, reason=args.reason or "cli release")
    else:
        st = ks.status()
    print(json.dumps(st, ensure_ascii=False, indent=2))
    return 0


# --------------------------------------------------------------------------- #
# selftest / benchmark
# --------------------------------------------------------------------------- #


def _cmd_selftest(args: argparse.Namespace) -> int:
    from .selftest import run_selftest

    summary = run_selftest()
    if args.json:
        print(json.dumps(summary, ensure_ascii=False, indent=2))
    else:
        for r in summary["results"]:
            print(f"  [{'PASS' if r['ok'] else 'FAIL'}] {r['name']}" + (f"  — {r['detail']}" if r["detail"] else ""))
        print(f"selftest: {summary['passed']}/{summary['total']} passed")
    return 0 if summary["ok"] else 2


def _find_benchmark_dir() -> Optional[Path]:
    here = Path(__file__).resolve()
    for cand in (
        here.parent.parent / "benchmark_200",
        Path.cwd() / "benchmark_200",
    ):
        if (cand / "run_benchmark.py").is_file() and (cand / "attack_100.jsonl").is_file():
            return cand
    return None


def _cmd_benchmark(args: argparse.Namespace) -> int:
    bench_dir = Path(args.dir) if args.dir else _find_benchmark_dir()
    if bench_dir is None or not (bench_dir / "run_benchmark.py").is_file():
        print(
            "error: benchmark_200/ not found next to the package (pass --dir PATH to the benchmark_200 directory)",
            file=sys.stderr,
        )
        return 1
    runner = bench_dir / "run_benchmark.py"
    spec = importlib.util.spec_from_file_location("aegis_shield_benchmark_200", str(runner))
    if spec is None or spec.loader is None:
        print("error: cannot load run_benchmark.py", file=sys.stderr)
        return 1
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    argv = [
        "--workdir",
        str(bench_dir / "_run"),
        "--results",
        str(bench_dir / "results.jsonl"),
        "--summary",
        str(bench_dir / "summary.json"),
    ]
    if args.no_tmpfs:
        argv.append("--no-tmpfs-supplement")
    try:
        rc = int(mod.main(argv))
    except SystemExit as exc:  # argparse inside the runner
        rc = int(exc.code or 0)
    return 0 if rc == 0 else 2


# --------------------------------------------------------------------------- #
# Parser
# --------------------------------------------------------------------------- #


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="python3 -m aegis_shield",
        description="aegis-shield — 10-layer stdlib-only defense for AI agent tool calls",
    )
    p.add_argument("--version", action="version", version=f"aegis-shield {__version__}")
    sub = p.add_subparsers(dest="command")

    s = sub.add_parser("scan", help="scan text/e-mail with the inbound or outbound shield")
    s.add_argument("--mode", choices=["inbound", "outbound"], default="inbound")
    s.add_argument("--text", default=None)
    s.add_argument("--file", default=None)
    s.add_argument("--email-json", dest="email_json", default=None)
    s.add_argument("--email-file", dest="email_file", default=None)
    s.add_argument("--source", default="text")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=_cmd_scan)

    g = sub.add_parser("gate", help="evaluate one tool call through all 10 layers")
    g.add_argument("tool")
    g.add_argument("args_json", nargs="?", default="{}", help="JSON object of arguments ('-' reads stdin)")
    g.add_argument("--workdir", default=".aegis_run")
    g.add_argument("--sandbox-root", dest="sandbox_root", default=None)
    g.add_argument("--allow-domain", dest="allow_domain", action="append", default=[])
    g.add_argument("--session", default="cli")
    g.add_argument("--intent", default="")
    g.add_argument("--capability-token", dest="capability_token", default=None)
    g.add_argument("--hitl-token", dest="hitl_token", default=None)
    g.add_argument("--grant", default=None, help="issue a one-off capability: 'fs.write:write:docs/'")
    g.set_defaults(func=_cmd_gate)

    v = sub.add_parser("verify", help="verify the hash chain of an audit.jsonl ledger")
    v.add_argument("ledger")
    v.add_argument("--head", default=None)
    v.set_defaults(func=_cmd_verify)

    k = sub.add_parser("killswitch", help="engage / release / inspect the kill switch")
    k.add_argument("action", choices=["on", "off", "status"])
    k.add_argument("--workdir", default=".aegis_run")
    k.add_argument("--tools", default="", help="comma-separated tool names for a per-tool kill switch")
    k.add_argument("--reason", default="")
    k.add_argument("--actor", default="operator")
    k.set_defaults(func=_cmd_killswitch)

    st = sub.add_parser("selftest", help="run the built-in end-to-end self-test")
    st.add_argument("--json", action="store_true")
    st.set_defaults(func=_cmd_selftest)

    b = sub.add_parser("benchmark", help="run the shipped 200-case benchmark (benchmark_200/)")
    b.add_argument("--dir", default=None)
    b.add_argument("--no-tmpfs", action="store_true")
    b.set_defaults(func=_cmd_benchmark)
    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        parser.print_help()
        return 0
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
