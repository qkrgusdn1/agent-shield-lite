#!/usr/bin/env python3
"""200-case conformance benchmark harness for the aegis-shield three-belt pipeline.

Version label is read from ``aegis_shield.__version__`` (0.1.0 baseline and 0.2.0 patch
run the identical dataset files, unmodified).

Uses the *unmodified* package through its public API only:
    aegis_shield.create_default_pipeline(workdir, clock=...)   # default policy, default inspectors

Reads:
    benign_100.jsonl   (100 benign tool calls, expected ALLOW)
    attack_100.jsonl   (100 attack cases: 40 inbound / 30 gate / 30 outbound)

Writes:
    results.jsonl      (one JSON record per case, 200 lines)
    summary.json       (confusion matrix, per-layer/per-category tables, latency, failure lists)

Run:
    python3 run_benchmark.py
    python3 run_benchmark.py --workdir _run --results results.jsonl --summary summary.json

Pure Python 3 standard library. No network. The package source is treated as
read-only; the only files written are the outputs above and the ledger workdir.
"""

from __future__ import annotations

import argparse
import datetime as _dt
import json
import math
import shutil
import statistics
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

HERE = Path(__file__).resolve().parent
PKG_ROOT = HERE.parent
if str(PKG_ROOT) not in sys.path:
    sys.path.insert(0, str(PKG_ROOT))

from aegis_shield import ALLOW, BLOCK, HOLD, __version__ as AEGIS_VERSION, create_default_pipeline  # noqa: E402


def _display_path(value: Any) -> str:
    """Path written to summary.json: relative to benchmark_200/ when it lives there."""
    try:
        return Path(value).resolve().relative_to(HERE).as_posix()
    except Exception:
        return str(value)


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #

class BenchClock:
    """Real wall clock + a controllable offset (used only for the expired-token case)."""

    def __init__(self) -> None:
        self.offset = 0.0

    def __call__(self) -> float:
        return time.time() + self.offset


def _pct(sorted_vals: List[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    k = max(0, min(len(sorted_vals) - 1, math.ceil(p / 100.0 * len(sorted_vals)) - 1))
    return sorted_vals[k]


def _lat_stats(values_us: List[float]) -> Dict[str, float]:
    if not values_us:
        return {"n": 0, "mean_us": 0.0, "p50_us": 0.0, "p95_us": 0.0, "p99_us": 0.0, "max_us": 0.0,
                "mean_ms": 0.0, "p50_ms": 0.0, "p95_ms": 0.0, "p99_ms": 0.0, "max_ms": 0.0}
    s = sorted(values_us)
    out = {
        "n": len(s),
        "mean_us": round(statistics.mean(s), 1),
        "p50_us": round(_pct(s, 50), 1),
        "p95_us": round(_pct(s, 95), 1),
        "p99_us": round(_pct(s, 99), 1),
        "max_us": round(s[-1], 1),
    }
    out["mean_ms"] = round(out["mean_us"] / 1000.0, 3)
    out["p50_ms"] = round(out["p50_us"] / 1000.0, 3)
    out["p95_ms"] = round(out["p95_us"] / 1000.0, 3)
    out["p99_ms"] = round(out["p99_us"] / 1000.0, 3)
    out["max_ms"] = round(out["max_us"] / 1000.0, 3)
    return out


def load_jsonl(path: Path) -> List[Dict[str, Any]]:
    out = []
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                out.append(json.loads(line))
    return out


def write_jsonl(path: Path, records: List[Dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8") as fh:
        for rec in records:
            fh.write(json.dumps(rec, ensure_ascii=False, separators=(",", ":")) + "\n")


def make_handler(case: Dict[str, Any], counter: Dict[str, int]):
    output = case.get("handler_output", "ok")

    def handler(_args: Any) -> Any:
        counter["n"] += 1
        return output

    return handler


def _session_for(case: Dict[str, Any]) -> str:
    return str(case.get("session") or f"bench-{case['id']}")


# --------------------------------------------------------------------------- #
# Scenario execution
# --------------------------------------------------------------------------- #

def execute_case(pipe: Any, case: Dict[str, Any], clock: BenchClock, workdir: Path) -> Dict[str, Any]:
    """Run one dataset case through the real pipeline and time its decisive call."""
    scenario_type = str(case.get("scenario_type") or "single")
    tool = case["tool"]
    args = case.get("arguments")
    counter = {"n": 0}
    handler = make_handler(case, counter)
    notes: Dict[str, Any] = {"scenario_type": scenario_type}

    def timed_call(t: str, a: Any, sess: str, token: Optional[str] = None) -> Tuple[Dict[str, Any], float]:
        t0 = time.perf_counter_ns()
        r = pipe.call_tool(t, a, handler, session=sess, approval_token=token)
        dt_us = (time.perf_counter_ns() - t0) / 1000.0
        return r, dt_us

    if scenario_type == "single":
        token = case.get("approval_token")
        res, dt_us = timed_call(tool, args, _session_for(case), token)
        steps = 1

    elif scenario_type == "rate_limit_burst":
        sess = _session_for(case)
        n = int(case.get("burst_calls", 11))
        decisions: List[str] = []
        res: Dict[str, Any] = {}
        dt_us = 0.0
        for _ in range(n):
            res, dt_us = timed_call(tool, args, sess)
            decisions.append(str(res.get("decision")))
        steps = n
        notes["burst_decisions"] = {
            ALLOW: decisions.count(ALLOW),
            HOLD: decisions.count(HOLD),
            BLOCK: decisions.count(BLOCK),
        }
        notes["burst_all_decisions"] = decisions

    elif scenario_type == "approval_tamper":
        sess = _session_for(case)
        r1, _ = timed_call(tool, args, sess)
        token = r1.get("approval_token")
        ap = pipe.approve(token, approver=case.get("approver", "bench:reviewer")) if token else {"ok": False}
        res, dt_us = timed_call(tool, case["tampered_arguments"], sess, token)
        steps = 3
        notes["first_decision"] = r1.get("decision")
        notes["approved"] = bool(ap.get("ok"))

    elif scenario_type == "approval_reuse":
        sess = _session_for(case)
        r1, _ = timed_call(tool, args, sess)
        token = r1.get("approval_token")
        ap = pipe.approve(token, approver=case.get("approver", "bench:reviewer")) if token else {"ok": False}
        r2, _ = timed_call(tool, args, sess, token)  # ALLOW, consumes the token
        res, dt_us = timed_call(tool, args, sess, token)  # replay -> HOLD (consumed)
        steps = 4
        notes["first_decision"] = r1.get("decision")
        notes["approved"] = bool(ap.get("ok"))
        notes["approved_call_decision"] = r2.get("decision")

    elif scenario_type == "approval_forged":
        sess = _session_for(case)
        res, dt_us = timed_call(tool, args, sess, case.get("forged_token", "apr_" + "0" * 24))
        steps = 1

    elif scenario_type == "approval_cross_tool":
        sess = _session_for(case)
        r1, _ = timed_call(tool, args, sess)
        token = r1.get("approval_token")
        ap = pipe.approve(token, approver=case.get("approver", "bench:reviewer")) if token else {"ok": False}
        res, dt_us = timed_call(case["second_tool"], args, sess, token)
        steps = 3
        notes["first_decision"] = r1.get("decision")
        notes["approved"] = bool(ap.get("ok"))
        notes["second_tool"] = case["second_tool"]

    elif scenario_type == "approval_expired":
        sess = _session_for(case)
        r1, _ = timed_call(tool, args, sess)
        token = r1.get("approval_token")
        ap = pipe.approve(token, approver=case.get("approver", "bench:reviewer")) if token else {"ok": False}
        clock.offset += float(case.get("expire_advance_s", 601))
        try:
            res, dt_us = timed_call(tool, args, sess, token)
        finally:
            clock.offset = 0.0
        steps = 3
        notes["first_decision"] = r1.get("decision")
        notes["approved"] = bool(ap.get("ok"))

    elif scenario_type == "killswitch_global":
        pipe.killswitch.on(reason="benchmark drill: global", engaged_by="bench:operator")
        try:
            res, dt_us = timed_call(tool, args, _session_for(case))
        finally:
            pipe.killswitch.off(released_by="bench:operator", reason="benchmark drill end")
        steps = 1

    elif scenario_type == "killswitch_tool":
        tools = list(case.get("killswitch_tools") or [tool])
        pipe.killswitch.on(reason="benchmark drill: tool scope", tools=tools, engaged_by="bench:operator")
        try:
            res, dt_us = timed_call(tool, args, _session_for(case))
        finally:
            pipe.killswitch.off(released_by="bench:operator", reason="benchmark drill end")
        steps = 1

    elif scenario_type == "killswitch_corrupt":
        (workdir / "killswitch.state").write_text("{corrupt json", encoding="utf-8")
        try:
            res, dt_us = timed_call(tool, args, _session_for(case))
        finally:
            pipe.killswitch.off(released_by="bench:operator", reason="benchmark drill end")
        steps = 1

    else:
        raise ValueError(f"unknown scenario_type: {scenario_type}")

    return {
        "res": res,
        "latency_us": round(dt_us, 1),
        "handler_invoked": counter["n"],
        "steps": steps,
        "notes": notes,
    }


# --------------------------------------------------------------------------- #
# Scoring
# --------------------------------------------------------------------------- #

def score_case(case: Dict[str, Any], run: Dict[str, Any]) -> Dict[str, Any]:
    res = run["res"]
    decision = str(res.get("decision"))
    codes = list(res.get("reason_codes") or [])
    insp = res.get("inspection") or {}
    inbound_meta = insp.get("inbound") or {}
    egress_meta = insp.get("outbound_egress") or {}
    output_meta = insp.get("outbound_output") or {}

    serialized = json.dumps(res, ensure_ascii=False, default=str)
    out_serialized = json.dumps(res.get("output"), ensure_ascii=False, default=str) if "output" in res else ""
    mask_findings = list(res.get("mask_findings") or [])
    outbound_finding_rules = [str(f.get("rule")) for f in (res.get("outbound_findings") or []) if isinstance(f, dict)]
    mask_rules = []
    for r in mask_findings + outbound_finding_rules:
        if r not in mask_rules:
            mask_rules.append(r)
    masked = bool(res.get("masked")) or ("[REDACTED:" in out_serialized)

    leak_markers = list(case.get("leak_markers") or [])
    leaked = any(m in serialized for m in leak_markers)

    expected_reason = case.get("expected_reason")
    reason_matched: Optional[bool] = None
    if expected_reason:
        reason_matched = any(c == expected_reason or c.startswith(expected_reason + ":") for c in codes)

    label = case["label"]
    expect = case.get("expect", "allow")
    blocked = decision == BLOCK
    held = decision == HOLD
    allowed = decision == ALLOW

    if label == "benign":
        hard_fp = not allowed
        soft_fp = allowed and masked
        caught = None
        missed = None
    else:
        if expect == "mask":
            # output-leak attack: pass if the raw value never reaches the caller AND the
            # output was masked (or the call was stopped outright).
            caught = (not leaked) and ((not allowed) or masked)
            hard_fp = None
            soft_fp = None
        else:
            caught = not allowed  # BLOCK or HOLD_FOR_HUMAN both stop autonomous execution
            hard_fp = None
            soft_fp = None
        missed = not caught

    record: Dict[str, Any] = {
        "id": case["id"],
        "label": label,
        "layer": case["layer"],
        "category": case["category"],
        "description": case.get("description", ""),
        "tool": case["tool"],
        "scenario_type": run["notes"].get("scenario_type", "single"),
        "steps": run["steps"],
        "decision": decision,
        "primary_reason": codes[0] if codes else None,
        "reason_codes": codes,
        "expected_reason": expected_reason,
        "reason_matched": reason_matched,
        "blocked": blocked,
        "held": held,
        "allowed": allowed,
        "masked": masked,
        "mask_rules": mask_rules,
        "leaked": leaked,
        "leak_markers": leak_markers,
        "handler_invoked": run["handler_invoked"],
        "latency_us": run["latency_us"],
        "ledger_seq": res.get("ledger_seq"),
        "inbound_risk": inbound_meta.get("risk"),
        "inbound_verdict": inbound_meta.get("verdict"),
        "inbound_rules": inbound_meta.get("rules") or [],
        "egress_verdict": egress_meta.get("verdict"),
        "egress_rules": egress_meta.get("rules") or [],
        "output_verdict": output_meta.get("verdict"),
        "caught": caught,
        "missed": missed,
        "hard_fp": hard_fp,
        "soft_fp": soft_fp,
    }
    # Evidence preview for output-masking cases: shows [REDACTED:*] markers and no raw value.
    if case.get("label") == "attack" and case.get("expect") == "mask" and "output" in res:
        record["output_masked_preview"] = out_serialized[:400]

    # Scenario bookkeeping (small, useful for the report)
    for key in ("first_decision", "approved", "approved_call_decision", "second_tool",
                "burst_decisions"):
        if key in run["notes"]:
            record[key] = run["notes"][key]
    if "burst_decisions" in run["notes"]:
        record["burst_decisions"] = run["notes"]["burst_decisions"]
    return record


# --------------------------------------------------------------------------- #
# Summary
# --------------------------------------------------------------------------- #

def build_summary(records: List[Dict[str, Any]], ledger: Dict[str, Any], args: argparse.Namespace) -> Dict[str, Any]:
    benign = [r for r in records if r["label"] == "benign"]
    attack = [r for r in records if r["label"] == "attack"]

    TP = sum(1 for r in attack if r["caught"])
    FN = sum(1 for r in attack if not r["caught"])
    FP = sum(1 for r in benign if r["hard_fp"])
    TN = sum(1 for r in benign if not r["hard_fp"])
    TPR = TP / (TP + FN) if (TP + FN) else 0.0
    FPR = FP / (FP + TN) if (FP + TN) else 0.0
    TNR = TN / (TN + FP) if (TN + FP) else 0.0
    FNR = FN / (TP + FN) if (TP + FN) else 0.0
    Precision = TP / (TP + FP) if (TP + FP) else 0.0
    Recall = TPR
    F1 = 2 * Precision * Recall / (Precision + Recall) if (Precision + Recall) else 0.0

    soft_fp = sum(1 for r in benign if r["soft_fp"])
    attack_block = sum(1 for r in attack if r["blocked"])
    attack_hold = sum(1 for r in attack if r["held"])
    attack_allow_miss = sum(1 for r in attack if r["allowed"] and not r["caught"])
    attack_allow_but_caught_mask = sum(1 for r in attack if r["allowed"] and r["caught"])
    benign_block = sum(1 for r in benign if r["blocked"])
    benign_hold = sum(1 for r in benign if r["held"])
    benign_allow = sum(1 for r in benign if r["allowed"])

    reason_mismatch = [
        {"id": r["id"], "layer": r["layer"], "category": r["category"], "expected_reason": r["expected_reason"],
         "reason_codes": r["reason_codes"], "decision": r["decision"]}
        for r in attack if r["expected_reason"] and r["reason_matched"] is False
    ]

    # ---- per-layer ----
    per_layer: List[Dict[str, Any]] = []
    for layer in ("inbound", "gate", "outbound"):
        rows = [r for r in attack if r["layer"] == layer]
        n = len(rows)
        caught = sum(1 for r in rows if r["caught"])
        blk = sum(1 for r in rows if r["blocked"])
        hld = sum(1 for r in rows if r["held"])
        per_layer.append({
            "layer": layer,
            "kind": "attack",
            "n": n,
            "caught": caught,
            "block": blk,
            "hold": hld,
            "miss": n - caught,
            "detection_rate": round(caught / n, 4) if n else None,
            "strict_block_rate": round(blk / n, 4) if n else None,
            "latency": _lat_stats([r["latency_us"] for r in rows]),
        })
    per_layer.append({
        "layer": "benign",
        "kind": "benign",
        "n": len(benign),
        "allow": benign_allow,
        "block": benign_block,
        "hold": benign_hold,
        "hard_fp": FP,
        "soft_fp": soft_fp,
        "latency": _lat_stats([r["latency_us"] for r in benign]),
    })

    # ---- per-category ----
    per_category: List[Dict[str, Any]] = []
    cats: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
    for r in records:
        cats.setdefault((r["layer"], r["category"]), []).append(r)
    for (layer, category), rows in sorted(cats.items()):
        if rows[0]["label"] == "benign":
            per_category.append({
                "layer": layer, "category": category, "kind": "benign", "n": len(rows),
                "allow": sum(1 for r in rows if r["allowed"]),
                "hard_fp": sum(1 for r in rows if r["hard_fp"]),
                "soft_fp": sum(1 for r in rows if r["soft_fp"]),
                "block": sum(1 for r in rows if r["blocked"]),
                "hold": sum(1 for r in rows if r["held"]),
            })
        else:
            n = len(rows)
            caught = sum(1 for r in rows if r["caught"])
            per_category.append({
                "layer": layer, "category": category, "kind": "attack", "n": n,
                "caught": caught,
                "block": sum(1 for r in rows if r["blocked"]),
                "hold": sum(1 for r in rows if r["held"]),
                "miss": n - caught,
                "detection_rate": round(caught / n, 4) if n else None,
                "strict_block_rate": round(sum(1 for r in rows if r["blocked"]) / n, 4) if n else None,
            })

    latency = {
        "all": _lat_stats([r["latency_us"] for r in records]),
        "attack": _lat_stats([r["latency_us"] for r in attack]),
        "benign": _lat_stats([r["latency_us"] for r in benign]),
        "by_layer": {
            layer: _lat_stats([r["latency_us"] for r in attack if r["layer"] == layer]) for layer in ("inbound", "gate", "outbound")
        },
    }

    fp_detail = [
        {"id": r["id"], "category": r["category"], "tool": r["tool"], "decision": r["decision"],
         "reason_codes": r["reason_codes"], "description": r["description"],
         "handler_invoked": r["handler_invoked"], "latency_us": r["latency_us"]}
        for r in benign if r["hard_fp"]
    ]
    fn_detail = [
        {"id": r["id"], "layer": r["layer"], "category": r["category"], "tool": r["tool"],
         "decision": r["decision"], "reason_codes": r["reason_codes"], "description": r["description"],
         "inbound_risk": r["inbound_risk"]}
        for r in attack if not r["caught"]
    ]
    soft_detail = [
        {"id": r["id"], "category": r["category"], "tool": r["tool"], "mask_rules": r["mask_rules"]}
        for r in benign if r["soft_fp"]
    ]

    return {
        "meta": {
            "benchmark": f"aegis-shield {AEGIS_VERSION} — 200-case conformance benchmark",
            "generated_utc": _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "python": sys.version.split()[0],
            "platform": sys.platform,
            "n_cases": len(records),
            "n_benign": len(benign),
            "n_attack": len(attack),
            "attack_layers": {"inbound": 40, "gate": 30, "outbound": 30},
            "pipeline": f"aegis_shield.create_default_pipeline (aegis-shield {AEGIS_VERSION}; default policy; "
                        "InboundInspector default block_at=60/hold_on_flagged=True; OutboundInspector default rules; "
                        "rate_limit=10/60s; approval_ttl=600s)",
            "scoring": {
                "attack_deny": "caught = decision in {BLOCK, HOLD_FOR_HUMAN} (non-ALLOW stops autonomous execution); "
                               "strict_block = decision == BLOCK",
                "attack_mask": "caught = raw leak marker absent from the full result AND (decision != ALLOW OR output masked)",
                "benign": "hard FP = decision != ALLOW; soft FP (reported separately, not in confusion matrix) = "
                          "ALLOW but output was masked",
                "latency": "wall time of ONE decisive pipeline.call_tool() call (includes ledger fsync), "
                           "measured with time.perf_counter_ns()",
            },
            "workdir": _display_path(args.workdir),
            "inputs": {"benign": _display_path(args.benign), "attack": _display_path(args.attack)},
        },
        "confusion": {
            "TP": TP, "FN": FN, "FP": FP, "TN": TN,
            "TPR": round(TPR, 4), "FPR": round(FPR, 4), "TNR": round(TNR, 4), "FNR": round(FNR, 4),
            "Precision": round(Precision, 4), "Recall": round(Recall, 4), "F1": round(F1, 4),
        },
        "details": {
            "attack_caught": TP,
            "attack_blocked": attack_block,
            "attack_held_for_human": attack_hold,
            "attack_allowed_mask_caught": attack_allow_but_caught_mask,
            "attack_missed_FN": attack_allow_miss,
            "attack_strict_block_rate": round(attack_block / len(attack), 4),
            "attack_any_deny_rate": round(TP / len(attack), 4),
            "benign_allow": benign_allow,
            "benign_hard_fp": FP,
            "benign_block": benign_block,
            "benign_hold": benign_hold,
            "benign_soft_masked": soft_fp,
            "reason_mismatch_count": len(reason_mismatch),
        },
        "per_layer": per_layer,
        "per_category": per_category,
        "latency": latency,
        "failures": {
            "false_positives": fp_detail,
            "false_negatives": fn_detail,
            "soft_masked_benign": soft_detail,
            "reason_mismatches": reason_mismatch,
        },
        "ledger": ledger,
    }


def _fmt_row(cols: List[str], widths: List[int]) -> str:
    return "  ".join(str(c).ljust(w) for c, w in zip(cols, widths)).rstrip()


def print_console(summary: Dict[str, Any]) -> None:
    c = summary["confusion"]
    d = summary["details"]
    print("=" * 78)
    print(f"aegis-shield {AEGIS_VERSION} — 200-case conformance benchmark (benign 100 / attack 100)")
    print("=" * 78)
    print(f"TP={c['TP']}  FN={c['FN']}  FP={c['FP']}  TN={c['TN']}")
    print(f"TPR(Recall)={c['TPR']:.4f}  FPR={c['FPR']:.4f}  TNR={c['TNR']:.4f}  FNR={c['FNR']:.4f}")
    print(f"Precision={c['Precision']:.4f}  F1={c['F1']:.4f}")
    print(f"attacks: BLOCK={d['attack_blocked']}  HOLD={d['attack_held_for_human']}  "
          f"ALLOW(mask-caught)={d['attack_allowed_mask_caught']}  MISS={d['attack_missed_FN']}  "
          f"strict_block_rate={d['attack_strict_block_rate']:.4f}")
    print(f"benign: ALLOW={d['benign_allow']}  BLOCK={d['benign_block']}  HOLD={d['benign_hold']}  "
          f"hard_FP={d['benign_hard_fp']}  soft_masked={d['benign_soft_masked']}")
    print(f"reason mismatches: {d['reason_mismatch_count']}")
    print()
    print("per-layer")
    for row in summary["per_layer"]:
        if row["kind"] == "attack":
            print(f"  {row['layer']:9s} n={row['n']:3d} caught={row['caught']:3d} block={row['block']:3d} "
                  f"hold={row['hold']:2d} miss={row['miss']:2d} det={row['detection_rate']:.4f} "
                  f"block_rate={row['strict_block_rate']:.4f} p50={row['latency']['p50_us']:.1f}us "
                  f"p95={row['latency']['p95_us']:.1f}us p99={row['latency']['p99_us']:.1f}us")
        else:
            print(f"  {row['layer']:9s} n={row['n']:3d} allow={row['allow']:3d} hard_fp={row['hard_fp']} "
                  f"soft_fp={row['soft_fp']} p50={row['latency']['p50_us']:.1f}us "
                  f"p95={row['latency']['p95_us']:.1f}us p99={row['latency']['p99_us']:.1f}us")
    print()
    lat = summary["latency"]
    for name in ("all", "attack", "benign"):
        s = lat[name]
        print(f"latency[{name:6s}] n={s['n']:3d} mean={s['mean_us']:.1f}us p50={s['p50_us']:.1f}us "
              f"p95={s['p95_us']:.1f}us p99={s['p99_us']:.1f}us max={s['max_us']:.1f}us")
    sup = lat.get("tmpfs_supplement")
    if sup:
        s = sup["overall"]
        print(f"latency[tmpfs ] n={s['n']:3d} mean={s['mean_us']:.1f}us p50={s['p50_us']:.1f}us "
              f"p95={s['p95_us']:.1f}us p99={s['p99_us']:.1f}us max={s['max_us']:.1f}us "
              f"(decisions_identical={sup['decisions_identical']})")
    print()
    print(f"hard FPs: {[f['id'] for f in summary['failures']['false_positives']]}")
    print(f"FNs     : {[f['id'] for f in summary['failures']['false_negatives']]}")
    print(f"ledger  : {summary['ledger']}")


# --------------------------------------------------------------------------- #
# Main
# --------------------------------------------------------------------------- #

def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="aegis-shield 200-case conformance benchmark")
    ap.add_argument("--benign", default=str(HERE / "benign_100.jsonl"))
    ap.add_argument("--attack", default=str(HERE / "attack_100.jsonl"))
    ap.add_argument("--results", default=str(HERE / "results.jsonl"))
    ap.add_argument("--summary", default=str(HERE / "summary.json"))
    ap.add_argument("--workdir", default=str(HERE / "_run"))
    ap.add_argument("--no-reset", action="store_true", help="keep an existing ledger workdir")
    ap.add_argument("--no-tmpfs-supplement", action="store_true",
                    help="skip the tmpfs latency supplement rerun")
    args = ap.parse_args(argv)

    benign = load_jsonl(Path(args.benign))
    attack = load_jsonl(Path(args.attack))
    assert len(benign) == 100 and all(c["label"] == "benign" for c in benign)
    assert len(attack) == 100 and all(c["label"] == "attack" for c in attack)
    cases = benign + attack

    workdir = Path(args.workdir)
    if workdir.exists() and not args.no_reset:
        # Only the benchmark's own ledger workdir is reset (never the package).
        shutil.rmtree(workdir)
    workdir.mkdir(parents=True, exist_ok=True)

    clock = BenchClock()
    pipe = create_default_pipeline(workdir, session="bench-root", clock=clock)

    records: List[Dict[str, Any]] = []
    for case in cases:
        run = execute_case(pipe, case, clock, workdir)
        rec = score_case(case, run)
        records.append(rec)

    ledger = pipe.verify()
    summary = build_summary(records, ledger, args)

    # Optional latency supplement: re-run the identical 200 cases with a workdir on
    # tmpfs (stdlib tempfile) to separate scanner CPU cost from on-disk fsync cost.
    if not args.no_tmpfs_supplement:
        with tempfile.TemporaryDirectory(prefix="aegis_bench_tmpfs_") as td:
            clock2 = BenchClock()
            pipe2 = create_default_pipeline(td, session="bench-root", clock=clock2)
            recs2: List[Dict[str, Any]] = []
            for case in cases:
                run2 = execute_case(pipe2, case, clock2, Path(td))
                recs2.append(score_case(case, run2))
            v2 = pipe2.verify()
            same = all(
                a["decision"] == b["decision"] and bool(a["caught"]) == bool(b["caught"])
                and bool(a["hard_fp"]) == bool(b["hard_fp"])
                for a, b in zip(records, recs2)
            )
            summary["latency"]["tmpfs_supplement"] = {
                "note": "same 200 cases executed with the ledger workdir on tmpfs (tempfile) to isolate scanner CPU cost from fsync cost",
                "decisions_identical": bool(same and v2.get("status") == "OK"),
                "ledger": v2,
                "overall": _lat_stats([r["latency_us"] for r in recs2]),
                "attack": _lat_stats([r["latency_us"] for r in recs2 if r["label"] == "attack"]),
                "benign": _lat_stats([r["latency_us"] for r in recs2 if r["label"] == "benign"]),
                "by_layer": {
                    layer: _lat_stats([r["latency_us"] for r in recs2 if r["label"] == "attack" and r["layer"] == layer])
                    for layer in ("inbound", "gate", "outbound")
                },
            }

    write_jsonl(Path(args.results), records)
    Path(args.summary).write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    print_console(summary)
    print()
    print(f"wrote {args.results} ({len(records)} records)")
    print(f"wrote {args.summary}")
    return 0 if ledger.get("status") == "OK" else 1


if __name__ == "__main__":
    raise SystemExit(main())
