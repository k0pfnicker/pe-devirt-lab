#!/usr/bin/env python3
"""Unit tests for the Unicorn-2 PE64 Win32-API mini-sandbox (Wave 24)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

RE_LAB = Path(__file__).resolve().parent
ROOT = RE_LAB.parent
VENV_PY = ROOT / ".venv" / "bin" / "python"
SCRIPT_PATH = RE_LAB / "unicorn_win32_sandbox.py"


@unittest.skipUnless(VENV_PY.is_file(), "Optional project .venv is not installed")
class UnicornWin32SandboxTests(unittest.TestCase):
    """Validates 30/30 parity vs. `emu_all_10_win32.py`, speedup, and negative probes."""

    def test_all_30_calls_exact_parity_and_negatives(self) -> None:
        """Runs `--profile all --compare-stdlib --json` and asserts 30/30 exact match."""
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        proc = subprocess.run(
            [sys.executable, "-B", str(SCRIPT_PATH), "--profile", "all", "--compare-stdlib", "--json"],
            capture_output=True,
            text=True,
            check=False,
            env=env,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        rep = json.loads(proc.stdout)
        self.assertEqual(rep["schema"], "re_lab.unicorn_win32_sandbox.v1")
        self.assertEqual(rep["total_calls_checked"], 30)
        self.assertEqual(rep["matched_calls"], 30)
        self.assertTrue(rep["all_parity_ok"])
        self.assertLess(rep["total_unicorn_ms"], rep["total_stdlib_ms"])

        for row in rep["profiles"]:
            u = row["unicorn"]
            self.assertEqual(u["loaded_base"], "0x200000000")
            self.assertEqual(u["relocs_applied"], 24)
            self.assertFalse(u["null_page_mapped"])
            self.assertTrue(u["all_callee_saved_ok"])
            self.assertEqual(u["api_call_count"], 36)
            self.assertTrue(row["api_count_match"])
            self.assertEqual(row["diffs"], [])
            self.assertTrue(row["parity_ok"])

        neg = rep["negative_probes"]
        self.assertTrue(neg["unknown_trap_raised"])
        self.assertTrue(neg["no_registry_callee_ok"])
        self.assertEqual(neg["no_registry_cached_raw"], "DEMO-WIN64")

    def test_single_profile_cli_and_no_venv_flag(self) -> None:
        """Checks `--profile default --json` directly inside `.venv/bin/python`."""
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        proc = subprocess.run(
            [str(VENV_PY), "-B", str(SCRIPT_PATH), "--profile", "default", "--no-venv", "--json"],
            capture_output=True,
            text=True,
            check=False,
            env=env,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        rep = json.loads(proc.stdout)
        self.assertEqual(rep["profiles_run"], ["default"])
        self.assertEqual(rep["total_calls_checked"], 10)
        fn10 = rep["profiles"][0]["unicorn"]["results"]["fn10_update_session_state"]
        fn06 = rep["profiles"][0]["unicorn"]["results"]["fn06_fetch_system_score"]
        self.assertGreater(fn06["score"], 0.0)
        self.assertTrue(fn10["session_token"].startswith("0x"))
        self.assertTrue(fn10["callee_saved_ok"])


if __name__ == "__main__":
    unittest.main()
