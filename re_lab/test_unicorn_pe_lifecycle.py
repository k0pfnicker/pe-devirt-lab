#!/usr/bin/env python3
"""Unit tests for the unified Unicorn-2 PE64 lifecycle harness (Wave 26)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

_THIS_DIR = Path(__file__).resolve().parent
_ROOT_DIR = _THIS_DIR.parent
_VENV_PY = _ROOT_DIR / ".venv" / "bin" / "python"
_SCRIPT = _THIS_DIR / "unicorn_pe_lifecycle_lab.py"


class UnicornPeLifecycleTests(unittest.TestCase):
    """Verifies bit-exact parity across TLS, Forward/Delay, SEH, and `.rsrc` scenarios."""

    def test_all_four_scenarios_parity_and_negatives(self) -> None:
        """Runs `--scenario all --compare-stdlib --json` and validates all 4/4 scenarios."""
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        proc = subprocess.run(
            [sys.executable, "-B", str(_SCRIPT), "--scenario", "all", "--compare-stdlib", "--json"],
            capture_output=True,
            text=True,
            check=True,
            env=env,
        )
        rep = json.loads(proc.stdout)
        self.assertTrue(rep["all_parity_ok"])
        self.assertEqual(rep["scenarios_run"], ["tls", "fwd-delay", "seh", "rsrc"])
        by_name = {row["scenario"]: row for row in rep["results"]}

        # 1. TLS
        tls = by_name["tls"]["unicorn"]
        self.assertTrue(by_name["tls"]["parity_ok"])
        self.assertFalse(tls["null_page_mapped"])
        self.assertEqual(tls["final_tls_count"], 3)
        self.assertEqual(tls["final_tls_log"], "12M")
        self.assertEqual([s["log"] for s in tls["stages"]], ["1", "12", "12", "12", "12M"])
        self.assertTrue(tls["callee_saved_ok"])

        # 2. Forward & Delay-Load
        fd = by_name["fwd-delay"]["unicorn"]
        self.assertTrue(by_name["fwd-delay"]["parity_ok"])
        self.assertEqual(fd["hmod_before"], "0x0")
        self.assertEqual(fd["hmod_after_cold"], fd["provider_base"])
        self.assertNotEqual(fd["iat_before"], fd["iat_after_cold"])
        self.assertGreater(fd["cold_events"], 0)
        self.assertEqual(fd["warm_events"], 0)
        self.assertTrue(fd["callee_saved_ok"])

        # 3. SEH
        seh = by_name["seh"]["unicorn"]
        self.assertTrue(by_name["seh"]["parity_ok"])
        self.assertEqual(seh["cases"]["normal"]["result_hex"], "0x00000159")
        self.assertEqual(seh["cases"]["fault_access_violation"]["result_hex"], "0x31dd0005")
        self.assertEqual(seh["cases"]["fault_access_violation"]["exception"]["code"], "0xc0000005")
        self.assertEqual(seh["cases"]["fault_div_by_zero"]["result_hex"], "0x31dd0094")
        self.assertEqual(seh["cases"]["fault_div_by_zero"]["exception"]["code"], "0xc0000094")
        self.assertEqual(seh["cases"]["unhandled_negative"]["status"], "UNHANDLED_EXCEPTION")
        self.assertTrue(seh["callee_saved_ok"])

        # 4. .rsrc
        rsrc = by_name["rsrc"]["unicorn"]
        self.assertTrue(by_name["rsrc"]["parity_ok"])
        self.assertEqual(rsrc["calls"]["rsrc_get_size_101"]["ret_u32"], 34)
        self.assertEqual(rsrc["calls"]["rsrc_read_and_hash_101"]["ret_hex"], "0xad1243b4")
        self.assertEqual(rsrc["calls"]["rsrc_get_size_999_missing"]["ret_u32"], 0)
        self.assertEqual(rsrc["calls"]["rsrc_read_and_hash_999_missing"]["ret_u32"], 0)
        self.assertTrue(rsrc["callee_saved_ok"])

    def test_single_scenario_cli_and_no_venv_flag(self) -> None:
        """Runs `--scenario seh --no-venv --json` directly inside `.venv/bin/python`."""
        py_exe = str(_VENV_PY) if _VENV_PY.is_file() else sys.executable
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        proc = subprocess.run(
            [py_exe, "-B", str(_SCRIPT), "--scenario", "seh", "--no-venv", "--json"],
            capture_output=True,
            text=True,
            check=True,
            env=env,
        )
        rep = json.loads(proc.stdout)
        self.assertTrue(rep["all_parity_ok"])
        self.assertEqual(rep["scenarios_run"], ["seh"])
        self.assertIsNone(rep["total_stdlib_ms"])


if __name__ == "__main__":
    unittest.main()
