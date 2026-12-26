#!/usr/bin/env python3
"""Runner for the Agent Shield Lite composite GitHub Action (see action.yml).

action.yml sets the ASL_* environment variables from its inputs and provides
the usual GitHub Actions variables (GITHUB_WORKSPACE, GITHUB_ACTION_PATH,
GITHUB_OUTPUT, GITHUB_STEP_SUMMARY, GITHUB_EVENT_NAME, GITHUB_EVENT_PATH,
RUNNER_TEMP). This script:

  1. resolves the files to scan (paths / globs / pull-request changes),
  2. calls the public CLI once per file:
         python3 -m agent_shield_lite scan --json --kind <kind> ./<file>
  3. prints one line per file and aggregates the results,
  4. writes the action outputs, job summary, annotations and a JSON report,
  5. exits 0 (clean), 2 (blocked, fail-on-block on) or 1 (usage error).

Standard library only, Python 3.9+.
"""

from __future__ import annotations

import glob as globmod
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

EXIT_OK = 0
EXIT_USAGE = 1
EXIT_BLOCK = 2

DEFAULT_PATHS = "**/*.eml"
DEFAULT_MAX_FILE_BYTES = 1048576
SKIP_DIRS = {"node_modules", "__pycache__"}
VERDICT_ORDER = ("allow", "review", "block")  # worst last
MAX_SUMMARY_ROWS = 50
MAX_ANNOTATIONS = 50


class ConfigError(Exception):
    """Bad input or environment: exit 1 with a readable message."""


# --------------------------------------------------------------------------- #
# Environment helpers
# --------------------------------------------------------------------------- #

def _as_bool(raw: Optional[str], default: bool, name: str) -> bool:
    if raw is None or raw.strip() == "":
        return default
    value = raw.strip().lower()
    if value in ("1", "true", "yes", "on"):
        return True
    if value in ("0", "false", "no", "off"):
        return False
    raise ConfigError("%s: expected true or false, got %r" % (name, raw))


def _gh_escape_data(text: str) -> str:
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _gh_escape_prop(text: str) -> str:
    return _gh_escape_data(text).replace(":", "%3A").replace(",", "%2C")


def _md_escape(text: str) -> str:
    """Make a path or reason safe for one markdown table cell."""
    text = text.replace("`", "'").replace("|", "\\|")
    return "".join(ch if ch >= " " and ch != "\x7f" else " " for ch in text)


# --------------------------------------------------------------------------- #
# File selection
# --------------------------------------------------------------------------- #

def _rel_to(root: Path, path: Path) -> Optional[str]:
    try:
        return path.resolve().relative_to(root).as_posix()
    except (ValueError, OSError):
        return None


def _walk_dir(root: Path, directory: Path) -> set:
    found = set()
    for dirpath, dirnames, filenames in os.walk(str(directory)):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not d.startswith("."))
        for name in filenames:
            fp = Path(dirpath) / name
            if fp.is_file():
                rel = _rel_to(root, fp)
                if rel is not None:
                    found.add(rel)
    return found


def _expand(root: Path, entries: List[str]) -> List[str]:
    """Expand include / !exclude entries (files, directories or globs)."""
    include_files = set()
    exclude_files = set()
    exclude_dirs = set()
    for raw in entries:
        entry = raw.strip().replace("\\", "/")
        if not entry or entry.startswith("#"):
            continue
        exclude = entry.startswith("!")
        if exclude:
            entry = entry[1:].strip()
        while entry.startswith("./"):
            entry = entry[2:]
        if not entry:
            continue
        if entry.startswith("/") or ".." in Path(entry).parts:
            print("::warning::Agent Shield Lite: ignoring a path outside the repository: %s"
                  % raw.strip().replace("\n", " "))
            continue

        if any(ch in entry for ch in "*?["):
            pattern = os.path.join(globmod.escape(str(root)), entry)
            matches = [Path(m) for m in sorted(globmod.glob(pattern, recursive=True))]
        else:
            target = root / entry
            matches = [target] if target.exists() else []

        for match in matches:
            if match.is_dir():
                rel_dir = _rel_to(root, match)
                files = _walk_dir(root, match)
                if exclude:
                    if rel_dir is not None:
                        exclude_dirs.add(rel_dir)
                    exclude_files.update(files)
                else:
                    include_files.update(files)
            elif match.is_file():
                rel = _rel_to(root, match)
                if rel is None:
                    continue
                if exclude:
                    exclude_files.add(rel)
                else:
                    include_files.add(rel)

    selected = []
    for rel in sorted(include_files):
        if rel in exclude_files:
            continue
        if any(rel == d or rel.startswith(d + "/") for d in exclude_dirs):
            continue
        selected.append(rel)
    return selected


def _changed_in_pull_request(root: Path) -> Optional[List[str]]:
    """Files added or modified in the pull request, or None on other events."""
    event = os.environ.get("GITHUB_EVENT_NAME", "")
    if event not in ("pull_request", "pull_request_target"):
        return None
    event_path = os.environ.get("GITHUB_EVENT_PATH", "")
    if not event_path or not os.path.isfile(event_path):
        raise ConfigError("changed-only: GITHUB_EVENT_PATH is missing; run this on a pull_request event")
    try:
        with open(event_path, "r", encoding="utf-8") as fh:
            payload = json.load(fh)
    except (OSError, ValueError) as exc:
        raise ConfigError("changed-only: cannot read the event payload: %s" % exc)
    pull_request = payload.get("pull_request") or {}
    base = (pull_request.get("base") or {}).get("sha")
    head = (pull_request.get("head") or {}).get("sha")
    if not base or not head:
        raise ConfigError("changed-only: pull_request.base.sha / pull_request.head.sha missing from the event payload")

    def git(*args: str):
        return subprocess.run(["git", "-C", str(root)] + list(args),
                              capture_output=True, text=True, encoding="utf-8", errors="replace")

    if git("rev-parse", "--is-inside-work-tree").returncode != 0:
        raise ConfigError("changed-only: %s is not a git checkout; add actions/checkout before this action" % root)
    if git("cat-file", "-e", base + "^{commit}").returncode != 0:
        raise ConfigError(
            "changed-only: the pull request base commit %s is not in the local history. "
            "Add `with: fetch-depth: 0` to actions/checkout." % base[:12]
        )
    diff = git("diff", "--name-only", "--diff-filter=ACMR", "-z", "%s...%s" % (base, head))
    if diff.returncode != 0:
        raise ConfigError("changed-only: git diff failed: %s" % (diff.stderr or "").strip()[:300])
    return [name for name in diff.stdout.split("\0") if name]


def _filter_files(root: Path, files: List[str], max_bytes: int) -> Tuple[List[str], List[Dict[str, str]]]:
    kept = []
    skipped = []
    for rel in files:
        path = root / rel
        try:
            size = path.stat().st_size
        except OSError as exc:
            skipped.append({"path": rel, "reason": "unreadable: %s" % exc.strerror})
            continue
        if size > max_bytes:
            skipped.append({"path": rel, "reason": "larger than max-file-bytes (%d > %d)" % (size, max_bytes)})
            continue
        try:
            with open(path, "rb") as fh:
                head = fh.read(8192)
        except OSError as exc:
            skipped.append({"path": rel, "reason": "unreadable: %s" % exc.strerror})
            continue
        if b"\x00" in head:
            skipped.append({"path": rel, "reason": "binary (NUL byte)"})
            continue
        kept.append(rel)
    return kept, skipped


# --------------------------------------------------------------------------- #
# CLI calls
# --------------------------------------------------------------------------- #

def _cli_env(action_path: Path) -> Dict[str, str]:
    env = dict(os.environ)
    current = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = str(action_path) + ((os.pathsep + current) if current else "")
    env["PYTHONIOENCODING"] = "utf-8"
    return env


def _cli_version(action_path: Path) -> str:
    try:
        proc = subprocess.run([sys.executable, "-m", "agent_shield_lite", "--version"],
                              env=_cli_env(action_path), capture_output=True, text=True,
                              encoding="utf-8", errors="replace", timeout=60)
    except (OSError, subprocess.SubprocessError):
        return "unknown"
    if proc.returncode == 0 and proc.stdout.strip():
        return proc.stdout.strip().rsplit(" ", 1)[-1]
    return "unknown"


def _run_cli(root: Path, action_path: Path, rel: str, kind: str) -> Dict[str, Any]:
    """Call the public CLI on one file and return its JSON result.

    ``--legacy-verdicts`` keeps the action's documented outputs (verdict:
    allow / review / block, exit 2 = block) unchanged for existing workflows;
    the 0.2 names are unflagged / flagged / high_risk.
    """
    cmd = [sys.executable, "-m", "agent_shield_lite", "scan", "--json",
           "--legacy-verdicts", "--kind", kind, "./" + rel]
    proc = subprocess.run(cmd, cwd=str(root), env=_cli_env(action_path),
                          capture_output=True, text=True, encoding="utf-8", errors="replace")
    if proc.returncode != 0:
        detail = " ".join((proc.stderr or proc.stdout or "").split())[:300]
        raise RuntimeError("agent-shield-lite exited %d for %s: %s" % (proc.returncode, rel, detail))
    try:
        result = json.loads(proc.stdout)
    except ValueError as exc:
        raise RuntimeError("could not parse agent-shield-lite JSON for %s: %s" % (rel, exc))
    if not isinstance(result, dict) or "verdict" not in result:
        raise RuntimeError("unexpected agent-shield-lite output for %s" % rel)
    return result


# --------------------------------------------------------------------------- #
# Outputs: GITHUB_OUTPUT, annotations, job summary
# --------------------------------------------------------------------------- #

def _write_github_output(pairs: List[Tuple[str, str]]) -> None:
    path = os.environ.get("GITHUB_OUTPUT", "")
    lines = "".join("%s=%s\n" % (key, value) for key, value in pairs)
    if path:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(lines)
    else:
        for key, value in pairs:
            print("[output] %s=%s" % (key, value))


def _annotate(report: Dict[str, Any]) -> None:
    for item in report["results"][:MAX_ANNOTATIONS]:
        if item["verdict"] == "allow":
            continue
        level = "error" if item["verdict"] == "block" else "warning"
        rules = sorted({str(f.get("rule", "?")) for f in item["findings"]})
        title = "Agent Shield Lite: %s (risk %d)" % (item["verdict"], item["risk"])
        message = "%s - %s" % (item["verdict"].upper(), ", ".join(rules) if rules else "no rule id")
        print("::%s file=%s,title=%s::%s" % (
            level, _gh_escape_prop(item["path"]), _gh_escape_prop(title), _gh_escape_data(message)))
    remaining = max(0, len(report["results"]) - MAX_ANNOTATIONS)
    if remaining:
        print("::notice::Agent Shield Lite: %d more file(s) not annotated; see the job summary and report JSON." % remaining)


def _summary_markdown(report: Dict[str, Any], fail_on_block: bool) -> str:
    counts = report["counts"]
    labels = {"block": "BLOCK", "review": "REVIEW", "allow": "ALLOW", "none": "no matching files"}
    lines = ["## Agent Shield Lite - %s" % labels.get(report["verdict"], report["verdict"]), ""]
    lines.append("%d file(s) scanned - %d block, %d review, %d allow, %d skipped - %d finding(s)." % (
        len(report["results"]), counts["block"], counts["review"], counts["allow"],
        len(report["skipped"]), report["findings"]))
    lines.append("")
    if report["results"]:
        lines.append("| File | Verdict | Risk | Rules |")
        lines.append("|---|---|---:|---|")
        for item in report["results"][:MAX_SUMMARY_ROWS]:
            rules = ", ".join(sorted({str(f.get("rule", "?")) for f in item["findings"]})) or "-"
            lines.append("| `%s` | %s | %d | %s |" % (
                _md_escape(item["path"]), item["verdict"], item["risk"], rules))
        extra = len(report["results"]) - MAX_SUMMARY_ROWS
        if extra > 0:
            lines.append("")
            lines.append("...and %d more file(s); see the JSON report." % extra)
    if report["skipped"]:
        lines.append("")
        lines.append("<details><summary>Skipped (%d)</summary>" % len(report["skipped"]))
        lines.append("")
        for item in report["skipped"][:MAX_SUMMARY_ROWS]:
            lines.append("- `%s` - %s" % (_md_escape(item["path"]), _md_escape(item["reason"])))
        lines.append("")
        lines.append("</details>")
    if report["errors"]:
        lines.append("")
        lines.append("**%d file(s) could not be scanned.**" % len(report["errors"]))
    if report["verdict"] == "block":
        lines.append("")
        if fail_on_block:
            lines.append("`fail-on-block: true` - the step exits 2 and fails the job.")
        else:
            lines.append("`fail-on-block: false` - the block is reported but the step exits 0.")
    lines.append("")
    lines.append("<sub>Agent Shield Lite %s - 8 deterministic rules, Python standard library only.</sub>"
                 % _md_escape(str(report["version"])))
    lines.append("")
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
# Main
# --------------------------------------------------------------------------- #

def main() -> int:
    root = Path(os.environ.get("GITHUB_WORKSPACE") or os.getcwd()).resolve()
    action_path = Path(os.environ.get("GITHUB_ACTION_PATH") or str(Path(__file__).resolve().parent.parent)).resolve()

    paths_raw = os.environ.get("ASL_PATHS", "")
    changed_only = _as_bool(os.environ.get("ASL_CHANGED_ONLY"), False, "changed-only")
    kind = (os.environ.get("ASL_KIND") or "auto").strip().lower() or "auto"
    fail_on_block = _as_bool(os.environ.get("ASL_FAIL_ON_BLOCK"), True, "fail-on-block")
    want_summary = _as_bool(os.environ.get("ASL_SUMMARY"), True, "summary")
    want_annotations = _as_bool(os.environ.get("ASL_ANNOTATIONS"), True, "annotations")
    if kind not in ("auto", "email", "text"):
        raise ConfigError("kind: expected auto, email or text, got %r" % kind)
    try:
        max_bytes = int((os.environ.get("ASL_MAX_FILE_BYTES") or str(DEFAULT_MAX_FILE_BYTES)).strip())
    except ValueError:
        raise ConfigError("max-file-bytes: expected an integer")
    if max_bytes < 1:
        raise ConfigError("max-file-bytes: expected a positive integer")

    entries = [line for line in paths_raw.splitlines() if line.strip()]
    if not entries:
        entries = [DEFAULT_PATHS]

    candidates = _expand(root, entries)

    changed = _changed_in_pull_request(root)
    if changed is not None:
        changed_set = set(changed)
        files = [rel for rel in candidates if rel in changed_set]
        print("Agent Shield Lite: changed-only - %d of %d candidate file(s) changed in this pull request"
              % (len(files), len(candidates)))
    else:
        if changed_only:
            print("Agent Shield Lite: changed-only is set, but this is not a pull_request event - scanning paths as given")
        files = candidates

    files, skipped = _filter_files(root, files, max_bytes)
    version = _cli_version(action_path)
    print("Agent Shield Lite %s - %d file(s) to scan (kind=%s)" % (version, len(files), kind))
    if not files:
        print("::notice::Agent Shield Lite: no files matched the requested paths - nothing to scan.")

    results: List[Dict[str, Any]] = []
    errors: List[Dict[str, str]] = []
    for rel in files:
        try:
            result = _run_cli(root, action_path, rel, kind)
        except RuntimeError as exc:
            errors.append({"path": rel, "error": str(exc)})
            print("::error::Agent Shield Lite: %s" % _gh_escape_data(str(exc)))
            continue
        item = {
            "path": rel,
            "verdict": str(result.get("verdict", "allow")),
            "risk": int(result.get("risk", 0) or 0),
            "findings": result.get("findings", []) or [],
        }
        results.append(item)
        rules = sorted({str(f.get("rule", "?")) for f in item["findings"]})
        print("  %-6s risk %3d  %s%s" % (
            item["verdict"].upper(), item["risk"], rel,
            ("  [" + ", ".join(rules) + "]") if rules else ""))

    counts = {"block": 0, "review": 0, "allow": 0}
    for item in results:
        if item["verdict"] in counts:
            counts[item["verdict"]] += 1
    present = [v for v in VERDICT_ORDER if counts[v] > 0]
    overall = present[-1] if present else "none"
    blocked = counts["block"] > 0
    total_findings = sum(len(item["findings"]) for item in results)
    overall_risk = max([item["risk"] for item in results], default=0)

    report: Dict[str, Any] = {
        "tool": "agent-shield-lite",
        "version": version,
        "event": os.environ.get("GITHUB_EVENT_NAME", ""),
        "changed_only": changed_only,
        "kind": kind,
        "verdict": overall,
        "blocked": blocked,
        "risk": overall_risk,
        "findings": total_findings,
        "counts": counts,
        "skipped": skipped,
        "errors": errors,
        "results": results,
    }

    temp_dir = Path(os.environ.get("RUNNER_TEMP") or tempfile.gettempdir())
    temp_dir.mkdir(parents=True, exist_ok=True)
    report_path = temp_dir / "agent-shield-lite-report.json"
    report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    _write_github_output([
        ("verdict", overall),
        ("blocked", "true" if blocked else "false"),
        ("files", str(len(results))),
        ("findings", str(total_findings)),
        ("report", str(report_path)),
    ])

    if want_annotations:
        _annotate(report)

    if want_summary:
        markdown = _summary_markdown(report, fail_on_block)
        summary_path = os.environ.get("GITHUB_STEP_SUMMARY", "")
        if summary_path:
            with open(summary_path, "a", encoding="utf-8") as fh:
                fh.write(markdown)
        else:
            print(markdown)

    print("Agent Shield Lite: %d scanned - %d block, %d review, %d allow, %d skipped - verdict %s" % (
        len(results), counts["block"], counts["review"], counts["allow"], len(skipped), overall.upper()))

    if errors:
        print("Agent Shield Lite: %d file(s) could not be scanned - see the errors above" % len(errors))
        return EXIT_USAGE
    if blocked and fail_on_block:
        print("Agent Shield Lite: BLOCK - exiting 2 (fail-on-block is true)")
        return EXIT_BLOCK
    print("Agent Shield Lite: exit 0")
    return EXIT_OK


if __name__ == "__main__":
    try:
        sys.exit(main())
    except ConfigError as exc:
        print("::error::Agent Shield Lite: %s" % _gh_escape_data(str(exc)))
        sys.exit(EXIT_USAGE)
