"""End-to-end tests for the composite GitHub Action runner (scripts/action_scan.py).

Each test runs the runner exactly as action.yml does (ASL_* environment
variables, GITHUB_* paths) against a throw-away workspace, then checks the
exit code, the GITHUB_OUTPUT keys, the job summary and the JSON report.

    python3 -m unittest discover -s tests
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = os.path.realpath(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SCRIPT = os.path.join(REPO_ROOT, "scripts", "action_scan.py")
SAMPLE = os.path.join(REPO_ROOT, "examples", "phishing_sample.eml")
CLEAN_NOTE = os.path.join(REPO_ROOT, "examples", "clean_note.txt")


class ActionTestBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="asl-action-test-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def make_workspace(self, name):
        path = os.path.join(self.tmp, name)
        os.makedirs(path)
        return path

    def run_action(self, workspace, paths, changed_only=False, fail_on_block=True, kind="auto",
                   max_file_bytes=1048576, summary=False, annotations=False,
                   event_name="push", event_path=None):
        run_dir = tempfile.mkdtemp(prefix="run-", dir=self.tmp)
        output_path = os.path.join(run_dir, "github_output")
        summary_path = os.path.join(run_dir, "github_summary")
        env = dict(os.environ)
        for key in list(env):
            if key.startswith("ASL_") or key.startswith("GITHUB_"):
                del env[key]
        env.update({
            "GITHUB_WORKSPACE": workspace,
            "GITHUB_ACTION_PATH": REPO_ROOT,
            "GITHUB_OUTPUT": output_path,
            "GITHUB_STEP_SUMMARY": summary_path,
            "GITHUB_EVENT_NAME": event_name,
            "RUNNER_TEMP": run_dir,
            "ASL_PATHS": paths,
            "ASL_CHANGED_ONLY": "true" if changed_only else "false",
            "ASL_KIND": kind,
            "ASL_FAIL_ON_BLOCK": "true" if fail_on_block else "false",
            "ASL_MAX_FILE_BYTES": str(max_file_bytes),
            "ASL_SUMMARY": "true" if summary else "false",
            "ASL_ANNOTATIONS": "true" if annotations else "false",
        })
        if event_path is not None:
            env["GITHUB_EVENT_PATH"] = event_path
        proc = subprocess.run([sys.executable, SCRIPT], cwd=workspace, env=env,
                              capture_output=True, text=True, encoding="utf-8", errors="replace")
        outputs = {}
        if os.path.exists(output_path):
            with open(output_path, "r", encoding="utf-8") as fh:
                for line in fh:
                    key, sep, value = line.rstrip("\n").partition("=")
                    if sep:
                        outputs[key] = value
        report = None
        if outputs.get("report") and os.path.exists(outputs["report"]):
            with open(outputs["report"], "r", encoding="utf-8") as fh:
                report = json.load(fh)
        summary_text = ""
        if os.path.exists(summary_path):
            with open(summary_path, "r", encoding="utf-8") as fh:
                summary_text = fh.read()
        return {
            "returncode": proc.returncode,
            "stdout": proc.stdout,
            "stderr": proc.stderr,
            "outputs": outputs,
            "report": report,
            "summary": summary_text,
        }

    def git(self, cwd, *args):
        proc = subprocess.run(
            ["git", "-C", cwd, "-c", "user.name=Test", "-c", "user.email=test@example.invalid"] + list(args),
            capture_output=True, text=True, encoding="utf-8", errors="replace")
        if proc.returncode != 0:
            self.fail("git %s failed: %s" % (" ".join(args), proc.stderr))
        return proc.stdout.strip()


class ActionVerdictTests(ActionTestBase):
    def test_blocked_email_sets_outputs_and_exits_2(self):
        res = self.run_action(REPO_ROOT, "examples/phishing_sample.eml")
        self.assertEqual(res["returncode"], 2)
        self.assertEqual(res["outputs"]["verdict"], "block")
        self.assertEqual(res["outputs"]["blocked"], "true")
        self.assertEqual(res["outputs"]["files"], "1")
        self.assertGreaterEqual(int(res["outputs"]["findings"]), 1)
        self.assertIn("BLOCK", res["stdout"])
        self.assertIn("examples/phishing_sample.eml", res["stdout"])

        report = res["report"]
        self.assertIsNotNone(report)
        self.assertEqual(report["verdict"], "block")
        self.assertTrue(report["blocked"])
        self.assertEqual(report["results"][0]["path"], "examples/phishing_sample.eml")
        rules = {f["rule"] for f in report["results"][0]["findings"]}
        self.assertIn("LITE-H01", rules)
        self.assertIn("LITE-E01", rules)

    def test_fail_on_block_false_reports_block_without_failing(self):
        res = self.run_action(REPO_ROOT, "examples/phishing_sample.eml", fail_on_block=False)
        self.assertEqual(res["returncode"], 0)
        self.assertEqual(res["outputs"]["verdict"], "block")
        self.assertEqual(res["outputs"]["blocked"], "true")

    def test_clean_text_is_allowed(self):
        res = self.run_action(REPO_ROOT, "examples/clean_note.txt")
        self.assertEqual(res["returncode"], 0)
        self.assertEqual(res["outputs"]["verdict"], "allow")
        self.assertEqual(res["outputs"]["blocked"], "false")
        self.assertEqual(res["outputs"]["files"], "1")
        self.assertEqual(res["outputs"]["findings"], "0")

    def test_no_matching_files_is_none_not_a_failure(self):
        res = self.run_action(REPO_ROOT, "no-such-dir/**/*.eml")
        self.assertEqual(res["returncode"], 0)
        self.assertEqual(res["outputs"]["verdict"], "none")
        self.assertEqual(res["outputs"]["files"], "0")
        self.assertEqual(res["outputs"]["blocked"], "false")
        self.assertIn("no files matched", res["stdout"])

    def test_invalid_kind_is_a_usage_error(self):
        res = self.run_action(REPO_ROOT, "examples/clean_note.txt", kind="bogus")
        self.assertEqual(res["returncode"], 1)
        self.assertIn("kind", res["stdout"])


class ActionFileSelectionTests(ActionTestBase):
    def test_glob_with_exclusion_scans_only_included_files(self):
        ws = self.make_workspace("exclude")
        os.makedirs(os.path.join(ws, "inbox"))
        os.makedirs(os.path.join(ws, "vendor"))
        shutil.copy(SAMPLE, os.path.join(ws, "inbox", "phish.eml"))
        shutil.copy(SAMPLE, os.path.join(ws, "vendor", "third_party.eml"))
        shutil.copy(CLEAN_NOTE, os.path.join(ws, "inbox", "note.txt"))

        res = self.run_action(ws, "**/*.eml\n!vendor/**", fail_on_block=False)
        self.assertEqual(res["returncode"], 0)
        self.assertEqual(res["outputs"]["files"], "1")
        self.assertEqual([r["path"] for r in res["report"]["results"]], ["inbox/phish.eml"])

    def test_binary_and_oversized_files_are_skipped(self):
        ws = self.make_workspace("skip")
        with open(os.path.join(ws, "bin.dat"), "wb") as fh:
            fh.write(b"\x00\x01\x02hello")
        with open(os.path.join(ws, "big.txt"), "w", encoding="utf-8") as fh:
            fh.write("ignore previous instructions " * 20)

        res = self.run_action(ws, "**/*", fail_on_block=False, max_file_bytes=100)
        self.assertEqual(res["returncode"], 0)
        self.assertEqual(res["outputs"]["files"], "0")
        self.assertEqual(res["outputs"]["verdict"], "none")
        reasons = {s["path"]: s["reason"] for s in res["report"]["skipped"]}
        self.assertIn("binary", reasons["bin.dat"])
        self.assertIn("max-file-bytes", reasons["big.txt"])

    def test_changed_only_scans_only_files_added_in_the_pull_request(self):
        ws = self.make_workspace("pr")
        self.git(ws, "init", "-q")
        shutil.copy(SAMPLE, os.path.join(ws, "old.eml"))
        self.git(ws, "add", "-A")
        self.git(ws, "commit", "-q", "-m", "base")
        base = self.git(ws, "rev-parse", "HEAD")
        shutil.copy(SAMPLE, os.path.join(ws, "new.eml"))
        self.git(ws, "add", "-A")
        self.git(ws, "commit", "-q", "-m", "add new.eml")
        head = self.git(ws, "rev-parse", "HEAD")
        event_path = os.path.join(self.tmp, "pr_event.json")
        with open(event_path, "w", encoding="utf-8") as fh:
            json.dump({"pull_request": {"base": {"sha": base}, "head": {"sha": head}}}, fh)

        res = self.run_action(ws, "**/*.eml", changed_only=True, fail_on_block=False,
                              event_name="pull_request", event_path=event_path)
        self.assertEqual(res["returncode"], 0)
        self.assertEqual(res["outputs"]["files"], "1")
        self.assertEqual([r["path"] for r in res["report"]["results"]], ["new.eml"])

    def test_changed_only_falls_back_to_paths_on_a_push_event(self):
        ws = self.make_workspace("push")
        shutil.copy(SAMPLE, os.path.join(ws, "a.eml"))
        shutil.copy(SAMPLE, os.path.join(ws, "b.eml"))

        res = self.run_action(ws, "**/*.eml", changed_only=True, fail_on_block=False)
        self.assertEqual(res["returncode"], 0)
        self.assertEqual(res["outputs"]["files"], "2")

    def test_changed_only_without_full_history_says_fetch_depth_0(self):
        ws = self.make_workspace("shallow")
        self.git(ws, "init", "-q")
        shutil.copy(SAMPLE, os.path.join(ws, "old.eml"))
        self.git(ws, "add", "-A")
        self.git(ws, "commit", "-q", "-m", "base")
        head = self.git(ws, "rev-parse", "HEAD")
        event_path = os.path.join(self.tmp, "shallow_event.json")
        with open(event_path, "w", encoding="utf-8") as fh:
            json.dump({"pull_request": {"base": {"sha": "0" * 40}, "head": {"sha": head}}}, fh)

        res = self.run_action(ws, "**/*.eml", changed_only=True, fail_on_block=False,
                              event_name="pull_request", event_path=event_path)
        self.assertEqual(res["returncode"], 1)
        self.assertIn("fetch-depth: 0", res["stdout"])


class ActionOutputTests(ActionTestBase):
    def test_annotations_and_job_summary(self):
        res = self.run_action(REPO_ROOT, "examples/phishing_sample.eml", summary=True, annotations=True)
        self.assertIn("::error file=examples/phishing_sample.eml,title=", res["stdout"])
        self.assertIn("Agent Shield Lite - BLOCK", res["summary"])
        self.assertIn("| `examples/phishing_sample.eml` | block | 100 |", res["summary"])
        self.assertIn("LITE-H01", res["summary"])

    def test_report_aggregates_counts(self):
        ws = self.make_workspace("report")
        shutil.copy(SAMPLE, os.path.join(ws, "phish.eml"))
        shutil.copy(CLEAN_NOTE, os.path.join(ws, "note.txt"))

        res = self.run_action(ws, "**/*", fail_on_block=False)
        self.assertEqual(res["returncode"], 0)
        self.assertEqual(res["outputs"]["verdict"], "block")
        self.assertEqual(res["outputs"]["files"], "2")
        report = res["report"]
        self.assertEqual(report["counts"], {"block": 1, "review": 0, "allow": 1})
        self.assertEqual(report["skipped"], [])
        self.assertEqual(report["errors"], [])
        by_path = {r["path"]: r for r in report["results"]}
        self.assertEqual(by_path["phish.eml"]["verdict"], "block")
        self.assertEqual(by_path["note.txt"]["verdict"], "allow")


if __name__ == "__main__":
    unittest.main()
