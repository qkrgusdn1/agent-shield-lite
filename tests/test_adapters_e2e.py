"""End-to-end tests for the four drop-in adapters (stdlib ``unittest``).

Each adapter's own ``--selftest`` is executed as a real subprocess (its
stdin/stdout/exit-code behaviour is exercised there: MCP proxy over pipes,
Claude Code hook payload on stdin, etc.).  The test also imports every adapter
module in-process to prove they import cleanly with the standard library only.
"""

from __future__ import annotations

import importlib
import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ADAPTERS = ROOT / "adapters"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ADAPTERS) not in sys.path:
    sys.path.insert(0, str(ADAPTERS))

ADAPTER_FILES = [
    "openai_agents_hook.py",
    "langchain_tool_wrapper.py",
    "mcp_stdio_proxy.py",
    "claude_code_hook.py",
]


class AdapterE2ETests(unittest.TestCase):
    maxDiff = None

    def test_adapters_import_with_stdlib_only(self):
        for fname in ADAPTER_FILES:
            mod_name = fname[:-3]
            with self.subTest(adapter=mod_name):
                mod = importlib.import_module(mod_name)
                self.assertTrue(hasattr(mod, "main"))
                self.assertTrue(hasattr(mod, "__all__"))

    def test_adapter_selftests_pass_as_subprocess(self):
        for fname in ADAPTER_FILES:
            with self.subTest(adapter=fname):
                proc = subprocess.run(
                    [sys.executable, str(ADAPTERS / fname), "--selftest"],
                    cwd=str(ROOT),
                    capture_output=True,
                    text=True,
                    timeout=180,
                )
                self.assertEqual(proc.returncode, 0, f"{fname}\n{proc.stdout}\n{proc.stderr}")
                m = re.search(r"selftest: (\d+)/(\d+) passed", proc.stdout)
                self.assertIsNotNone(m, proc.stdout)
                passed, total = int(m.group(1)), int(m.group(2))
                self.assertEqual(passed, total, proc.stdout)
                self.assertGreaterEqual(total, 9, proc.stdout)
                self.assertNotIn("FAIL", proc.stdout)

    def test_module_list_complete(self):
        present = sorted(p.name for p in ADAPTERS.glob("*.py") if p.name != "__init__.py" and not p.name.startswith("_"))
        self.assertEqual(present, sorted(ADAPTER_FILES))


if __name__ == "__main__":
    unittest.main(verbosity=2)
