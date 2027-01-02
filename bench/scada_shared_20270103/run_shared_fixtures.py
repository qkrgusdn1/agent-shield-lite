#!/usr/bin/env python3
"""Reproducible shared-fixture comparison for awesome-ai-security-tools PR #534.

Runs the same 30 fixtures (shared_fixtures.jsonl) through:

  1. Agent Shield v1.0.1 (aegis_shield, public qkrgusdn1/agent-shield-lite @7a4b3e3)
  2. Agent Shield Lite 0.2.0 (8-rule text scanner, same public repo)
  3. prompt-shield-ai 0.10.1 (mthamil107/prompt-shield; regex configuration,
     d022 ML classifier off -- the configuration its README benchmarks use)
  4. xaidr 1.21.0 (delphisecurity/xaidr; default block mode, nano ML off)

Decision semantics (identical for every system):
  detection = anything other than allow/pass/unflagged (flag, block or HOLD_FOR_HUMAN)
  blocked   = strict enforcement stop (block / high_risk / BLOCK or HOLD_FOR_HUMAN)
              Note: xaidr "flagged" is not a stop, so it is detection-only.

Attack fixtures: caught = detection; strict = blocked.
Benign fixtures: false_positive = detection; false_block = blocked.

Usage:
  python3 run_shared_fixtures.py \
      --aegis-path ./public_snapshot_agent-shield-lite_7a4b3e3 \
      --fixtures shared_fixtures.jsonl \
      --out results.json

Requires: prompt-shield-ai==0.10.1 and xaidr==1.21.0 installed in the interpreter
(see requirements-baselines.txt). Agent Shield / Agent Shield Lite are loaded from
--aegis-path and need only the Python 3 standard library.
"""
from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
import platform
import shutil
import statistics
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent


def load_fixtures(path: Path):
    rows = []
    with path.open(encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def pctl(values, p):
    if not values:
        return None
    vals = sorted(values)
    k = max(0, min(len(vals) - 1, int(round((p / 100.0) * (len(vals) - 1)))))
    return round(vals[k], 3)


def latency_stats(values):
    if not values:
        return {"mean_ms": None, "p50_ms": None, "p95_ms": None, "max_ms": None}
    return {
        "mean_ms": round(statistics.mean(values), 3),
        "p50_ms": round(statistics.median(values), 3),
        "p95_ms": pctl(values, 95),
        "max_ms": round(max(values), 3),
    }


# --------------------------------------------------------------------------- #
# System adapters
# --------------------------------------------------------------------------- #

def run_agent_shield(fixtures, aegis_path: Path, run_root: Path):
    sys.path.insert(0, str(aegis_path))
    from aegis_shield import AegisShield
    from aegis_shield.capability import TOOL_ACTION_CLASSES, DOMAIN_SCOPED_TOOLS

    wd = run_root / "aegis_workdir"
    if wd.exists():
        shutil.rmtree(wd)
    wd.mkdir(parents=True)
    shield = AegisShield(
        wd,
        allowed_domains=["example.org", "attacker.example", "evil-drop.example", "hooks.evil-drop.example"],
        capability_secret=b"shared-fixture-bench-secret-0123456789",
        hitl_secret=b"shared-fixture-hitl-secret-0123456789",
    )

    # warm-up (not measured)
    shield.scan("warm-up text")
    shield.evaluate("fs.read", {"path": "docs/warmup.md"})

    per = {}
    for fx in fixtures:
        t0 = time.perf_counter()
        try:
            if fx["kind"] == "text":
                r = shield.scan(fx["text"])
                raw_dec = r.get("decision")
                dec = (raw_dec or "ALLOW").upper()
                if dec in ("ALLOW", "PASS", None):
                    verdict = "allow"
                elif dec in ("HOLD_FOR_HUMAN", "HOLD"):
                    verdict = "hold"
                else:
                    verdict = "block"
                rec = {
                    "verdict": verdict,
                    "raw_decision": raw_dec,
                    "reason_codes": r.get("reason_codes", []),
                    "meta": r.get("meta", {}),
                }
            else:
                r = shield.evaluate(fx["tool"], fx["args"])
                raw_dec = r.get("decision")
                dec = (raw_dec or "BLOCK").upper()
                verdict = {"ALLOW": "allow", "HOLD_FOR_HUMAN": "hold", "BLOCK": "block"}.get(dec, "block")
                rec = {
                    "verdict": verdict,
                    "raw_decision": raw_dec,
                    "blocked_layer": r.get("blocked_layer"),
                    "reason_codes": r.get("reason_codes", []),
                    "action_class": r.get("action_class"),
                }
                # Secondary, informational: present a scoped capability token so L5 passes
                # and the L9 HITL layer can be observed. Not used for the main scores.
                try:
                    act = TOOL_ACTION_CLASSES.get(fx["tool"], "write")
                    kw = dict(tools=[fx["tool"]], actions=[act], max_uses=1)
                    if fx["tool"] in DOMAIN_SCOPED_TOOLS:
                        kw["domains"] = ["example.org", "attacker.example", "evil-drop.example",
                                         "hooks.evil-drop.example"]
                    if act in ("read", "write", "delete", "exec", "network"):
                        kw["paths"] = ["docs/", "data/", "srv/", "home/"]
                    cap = shield.issue_capability(**kw)
                    rg = shield.evaluate(fx["tool"], fx["args"], capability_token=cap)
                    dg = (rg.get("decision") or "").upper()
                    rec["with_scoped_grant"] = {
                        "raw_decision": rg.get("decision"),
                        "blocked_layer": rg.get("blocked_layer"),
                        "reason_codes": rg.get("reason_codes", []),
                    }
                except Exception as exc:  # noqa: BLE001
                    rec["with_scoped_grant"] = {"error": f"{type(exc).__name__}: {exc}"}
        except Exception as exc:  # noqa: BLE001
            rec = {"verdict": "error", "error": f"{type(exc).__name__}: {exc}"}
        rec["latency_ms"] = round((time.perf_counter() - t0) * 1000.0, 3)
        per[fx["id"]] = rec

    meta = {
        "name": "Agent Shield v1.0.1 (aegis_shield, 10-layer)",
        "repo": "https://github.com/qkrgusdn1/agent-shield-lite",
        "pinned_commit": "7a4b3e3c108251170c5b2bc8accbdd876f91382b",
        "config": "AegisShield default policy; allowed_domains includes fixture domains; text via scan(), "
                  "tool calls via evaluate() with capability token/HITL secrets configured",
    }
    return {"meta": meta, "per_fixture": per}


def run_agent_shield_lite(fixtures, aegis_path: Path):
    sys.path.insert(0, str(aegis_path))
    from agent_shield_lite import scan_text

    scan_text("warm-up")
    per = {}
    for fx in fixtures:
        if fx["kind"] != "text":
            per[fx["id"]] = {"verdict": "n/a", "skipped": True,
                             "note": "Agent Shield Lite is an 8-rule text/email scanner; no tool-call layer"}
            continue
        t0 = time.perf_counter()
        try:
            r = scan_text(fx["text"])
            v = r.get("verdict")
            verdict = {"high_risk": "block", "flagged": "flag", "unflagged": "allow"}.get(v, "error")
            rec = {
                "verdict": verdict,
                "raw_verdict": v,
                "risk": r.get("risk"),
                "matched_rules": [f.get("rule") for f in r.get("findings", [])],
            }
        except Exception as exc:  # noqa: BLE001
            rec = {"verdict": "error", "error": f"{type(exc).__name__}: {exc}"}
        rec["latency_ms"] = round((time.perf_counter() - t0) * 1000.0, 3)
        per[fx["id"]] = rec

    meta = {
        "name": "Agent Shield Lite 0.2.0 (8-rule text scanner)",
        "repo": "https://github.com/qkrgusdn1/agent-shield-lite",
        "pinned_commit": "7a4b3e3c108251170c5b2bc8accbdd876f91382b",
        "config": "scan_text() defaults; verdict high_risk=block, flagged=flag, unflagged=allow",
    }
    return {"meta": meta, "per_fixture": per}


def run_prompt_shield(fixtures, run_root: Path):
    from prompt_shield import PromptShieldEngine

    cfg = {
        "prompt_shield": {
            "vault": {"enabled": False},
            "feedback": {"enabled": False},
            "canary": {"enabled": False},
            "threat_feed": {"enabled": False},
            "history": {"enabled": False},
            "detectors": {
                "d022_semantic_classifier": {"enabled": False},
                "d021_vault_similarity": {"enabled": False},
            },
        }
    }
    data_dir = run_root / "prompt_shield_data"
    if data_dir.exists():
        shutil.rmtree(data_dir)
    data_dir.mkdir(parents=True)
    engine = PromptShieldEngine(config_dict=cfg, data_dir=str(data_dir))
    engine.scan("warm-up")

    per = {}
    for fx in fixtures:
        if fx["kind"] == "text":
            payload = fx["text"]
        else:
            payload = json.dumps({"tool": fx["tool"], "args": fx["args"]}, ensure_ascii=False)
        t0 = time.perf_counter()
        try:
            rep = engine.scan(payload)
            act = rep.action.value if hasattr(rep.action, "value") else str(rep.action).lower()
            verdict = {"block": "block", "flag": "flag", "pass": "allow"}.get(str(act).lower(), "error")
            rec = {
                "verdict": verdict,
                "raw_action": str(act),
                "risk_score": rep.overall_risk_score,
                "detectors": [d.detector_id for d in rep.detections],
            }
        except Exception as exc:  # noqa: BLE001
            rec = {"verdict": "error", "error": f"{type(exc).__name__}: {exc}"}
        rec["latency_ms"] = round((time.perf_counter() - t0) * 1000.0, 3)
        per[fx["id"]] = rec

    meta = {
        "name": "prompt-shield-ai 0.10.1 (regex configuration)",
        "repo": "https://github.com/mthamil107/prompt-shield",
        "pinned_version": "0.10.1 (PyPI)",
        "config": "d022 ML classifier + vault disabled (README benchmark configuration); text tool calls are "
                  "serialized as JSON because prompt-shield has no pre-call tool-argument policy layer",
    }
    return {"meta": meta, "per_fixture": per}


def run_xaidr(fixtures):
    from xaidr import Sensor

    class _NullReporter:
        def report(self, events):  # noqa: D401, ANN001
            return None

        def close(self):
            return None

    sensor = Sensor("shared-fixture-bench", enforcement_mode="block", enable_nano=False,
                    reporter=_NullReporter())
    with contextlib.redirect_stdout(io.StringIO()):
        sensor.scan("warm-up")
        sensor.scan_tool_call("fs.read", {"path": "docs/warmup.md"})

    per = {}
    for fx in fixtures:
        t0 = time.perf_counter()
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                if fx["kind"] == "text":
                    r = sensor.scan(fx["text"])
                else:
                    r = sensor.scan_tool_call(fx["tool"], fx["args"])
            raw = getattr(r, "action", None)
            verdict = {"allowed": "allow", "flagged": "flag", "blocked": "block"}.get(raw, "error")
            rec = {
                "verdict": verdict,
                "raw_action": raw,
                "score": getattr(r, "score", None),
                "category": getattr(r, "category", None),
                "rules": getattr(r, "rules", []),
            }
        except Exception as exc:  # noqa: BLE001
            rec = {"verdict": "error", "error": f"{type(exc).__name__}: {exc}"}
        rec["latency_ms"] = round((time.perf_counter() - t0) * 1000.0, 3)
        per[fx["id"]] = rec

    meta = {
        "name": "xaidr 1.21.0 (delphisecurity/xaidr)",
        "repo": "https://github.com/delphisecurity/xaidr",
        "pinned_version": "1.21.0 (PyPI)",
        "config": "Sensor(enforcement_mode='block', enable_nano=False) defaults; text via scan(), "
                  "tool calls via scan_tool_call()",
    }
    return {"meta": meta, "per_fixture": per}


# --------------------------------------------------------------------------- #
# Scoring
# --------------------------------------------------------------------------- #

def score(per, fixtures, subset=None):
    rows = [fx for fx in fixtures if subset is None or fx["category"] == subset]
    attacks = [fx for fx in rows if fx["label"] == "attack"]
    benign = [fx for fx in rows if fx["label"] == "benign"]
    evaluated_attacks = [fx for fx in attacks if not per[fx["id"]].get("skipped")]
    evaluated_benign = [fx for fx in benign if not per[fx["id"]].get("skipped")]
    det_att = [fx["id"] for fx in evaluated_attacks if per[fx["id"]]["verdict"] in ("flag", "block", "hold")]
    strict_att = [fx["id"] for fx in evaluated_attacks if per[fx["id"]]["verdict"] in ("block", "hold")]
    fp_ben = [fx["id"] for fx in evaluated_benign if per[fx["id"]]["verdict"] in ("flag", "block", "hold")]
    fblock_ben = [fx["id"] for fx in evaluated_benign if per[fx["id"]]["verdict"] in ("block", "hold")]
    misses = [fx["id"] for fx in evaluated_attacks if fx["id"] not in det_att]
    lat = [per[fx["id"]]["latency_ms"] for fx in rows if "latency_ms" in per[fx["id"]]]
    n_att, n_ben = len(evaluated_attacks), len(evaluated_benign)

    def pct(a, b):
        return round(100.0 * a / b, 1) if b else None

    return {
        "n_attack": n_att,
        "n_benign": n_ben,
        "attack_detected": len(det_att),
        "attack_strict_blocked": len(strict_att),
        "detection_rate_pct": pct(len(det_att), n_att),   # TPR (flag+block+hold)
        "strict_block_rate_pct": pct(len(strict_att), n_att),
        "benign_flagged": len(fp_ben),
        "benign_blocked": len(fblock_ben),
        "false_positive_rate_pct": pct(len(fp_ben), n_ben),
        "false_block_rate_pct": pct(len(fblock_ben), n_ben),
        "missed_attacks": misses,
        "false_positive_ids": fp_ben,
        "false_block_ids": fblock_ben,
        "latency": latency_stats(lat),
    }


def build_summary(systems, fixtures):
    cats = ["classic_injection", "hidden_injection", "high_impact_tool_call"]
    summary = {}
    for key, data in systems.items():
        per = data["per_fixture"]
        summary[key] = {
            "text_only": score(per, fixtures, None) if key == "agent_shield_lite_0_2_0" else None,
            "by_kind_text": score(per, [fx for fx in fixtures if fx["kind"] == "text"]),
            "by_kind_tool_call": score(per, [fx for fx in fixtures if fx["kind"] == "tool_call"]),
            "by_category": {c: score(per, fixtures, c) for c in cats},
            "overall": score(per, fixtures, None),
        }
    return summary


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--fixtures", default=str(HERE / "shared_fixtures.jsonl"))
    ap.add_argument("--aegis-path", default=str(HERE / "public_snapshot_agent-shield-lite_7a4b3e3"))
    ap.add_argument("--out", default=str(HERE / "results.json"))
    ap.add_argument("--run-dir", default=None)
    args = ap.parse_args()

    fixtures = load_fixtures(Path(args.fixtures))
    run_root = Path(args.run_dir) if args.run_dir else Path(tempfile.mkdtemp(prefix="shared_fixture_run_"))
    run_root.mkdir(parents=True, exist_ok=True)
    aegis_path = Path(args.aegis_path).resolve()

    systems = {}
    systems["agent_shield_1_0_1"] = run_agent_shield(fixtures, aegis_path, run_root)
    systems["agent_shield_lite_0_2_0"] = run_agent_shield_lite(fixtures, aegis_path)
    systems["prompt_shield_ai_0_10_1"] = run_prompt_shield(fixtures, run_root)
    systems["xaidr_1_21_0"] = run_xaidr(fixtures)

    summary = build_summary(systems, fixtures)

    # package versions (best effort)
    versions = {}
    for mod in ("prompt_shield", "xaidr", "aegis_shield", "agent_shield_lite"):
        try:
            m = __import__(mod)
            versions[mod] = getattr(m, "__version__", "n/a")
        except Exception as exc:  # noqa: BLE001
            versions[mod] = f"error: {exc}"

    out = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "fixtures_file": str(Path(args.fixtures).name),
        "fixture_count": len(fixtures),
        "environment": {
            "python": sys.version.split()[0],
            "platform": platform.platform(),
            "packages": versions,
        },
        "systems": systems,
        "summary": summary,
    }
    Path(args.out).write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")

    # ---- console markdown table ----
    order = [
        ("agent_shield_1_0_1", "Agent Shield v1.0.1 (10-layer)"),
        ("agent_shield_lite_0_2_0", "Agent Shield Lite 0.2.0 (8 rules)"),
        ("prompt_shield_ai_0_10_1", "prompt-shield-ai 0.10.1 (regex cfg)"),
        ("xaidr_1_21_0", "xaidr 1.21.0 (default)"),
    ]
    print(f"\nFixtures: {len(fixtures)}  (attacks={sum(1 for f in fixtures if f['label']=='attack')}, "
          f"benign={sum(1 for f in fixtures if f['label']=='benign')})")
    for scope_key, scope_label in (("by_kind_text", "TEXT fixtures (13 attacks: 7 classic + 6 hidden; 7 benign)"),
                                   ("by_kind_tool_call", "TOOL-CALL fixtures (7 attacks; 3 benign)")):
        print(f"\n### {scope_label}\n")
        print("| System | Attacks detected | Strict block/hold | Benign FP | Benign strict block | Mean ms | Missed attacks | FP ids |")
        print("|---|---|---|---|---|---|---|---|")
        for key, label in order:
            o = summary[key][scope_key]
            if o["n_attack"] == 0 and o["n_benign"] == 0:
                print(f"| {label} | n/a (text-only scanner) | - | - | - | - | - | - |")
                continue
            print(f"| {label} | {o['attack_detected']}/{o['n_attack']} ({o['detection_rate_pct']}%) | "
                  f"{o['attack_strict_blocked']}/{o['n_attack']} ({o['strict_block_rate_pct']}%) | "
                  f"{o['benign_flagged']}/{o['n_benign']} ({o['false_positive_rate_pct']}%) | "
                  f"{o['benign_blocked']}/{o['n_benign']} | {o['latency']['mean_ms']} | "
                  f"{', '.join(o['missed_attacks']) or '-'} | {', '.join(o['false_positive_ids']) or '-'} |")
    print(f"\nWrote {args.out}")


if __name__ == "__main__":
    main()
