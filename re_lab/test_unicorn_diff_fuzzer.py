#!/usr/bin/env python3
"""Unit-Tests fuer re_lab/unicorn_diff_fuzzer.py (system-python3 kompatibel)."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import unittest

LAB_DIR = Path(__file__).resolve().parent
SCRIPT = LAB_DIR / "unicorn_diff_fuzzer.py"

if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

import unicorn_diff_fuzzer as udf  # noqa: E402


class TestUnicornDiffFuzzer(unittest.TestCase):
    """Prueft Fallback, 65.000-Exec-Fuzzing, UC_HOOK_BLOCK-Coverage und 1-Byte-Mutation."""

    def test_01_no_venv_fallback(self) -> None:
        """Verifiziert das saubere JSON-Fallback-Verhalten ohne `.venv`-Delegation."""
        proc = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--no-venv", "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        data = json.loads(proc.stdout)
        self.assertIn("available", data)

    @unittest.skipUnless(udf.find_fuzzer_python() is not None, ".venv mit unicorn fehlt")
    def test_02_full_differential_fuzz_coverage_and_mutation(self) -> None:
        """Fuehrt 65.000 Live-Unicorn-Execs, Koeder-Coverage und RAM-Mutationstest aus."""
        proc = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--target", "all", "--runs", "5000", "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        data = json.loads(proc.stdout)
        self.assertEqual(data["schema"], "re_lab.unicorn_diff_fuzzer.v1")
        self.assertTrue(data["available"])

        s = data["summary"]
        self.assertGreaterEqual(s["total_fuzz_execs"], 20000)
        self.assertEqual(s["total_fuzz_execs"], 65000)
        self.assertTrue(s["obf_zero_mismatches"])
        self.assertTrue(s["vms_zero_mismatches"])
        self.assertTrue(s["mutation_caught"])
        self.assertTrue(s["mutation_dll_unchanged"])

        # UC_HOOK_BLOCK-Coverage: 100% produktive Bloecke getroffen, 0 Koeder-Treffer
        cbw = data["obf"]["coverage_cff_bitwise"]
        self.assertEqual(cbw["productive_hit"], 22)
        self.assertEqual(cbw["productive_total"], 22)
        self.assertEqual(cbw["productive_coverage_pct"], 100.0)
        self.assertEqual([b["block"] for b in cbw["dead_decoy_blocks_zero_hits"]], ["B24", "B25", "B26", "B27", "B28"])
        self.assertEqual(cbw["decoy_states_pruned"], ["S5", "S6"])

        cmix = data["obf"]["coverage_cff_mix"]
        self.assertEqual(cmix["productive_hit"], 26)
        self.assertEqual(cmix["productive_total"], 26)
        self.assertEqual(cmix["productive_coverage_pct"], 100.0)
        self.assertEqual([b["block"] for b in cmix["dead_decoy_blocks_zero_hits"]], ["B28", "B29", "B30", "B31", "B32"])
        self.assertEqual(cmix["decoy_states_pruned"], ["S7", "S8"])

        # Mutationstest: 1-Byte-Flip im RAM sofort gefangen
        mut = data["mutation"]
        self.assertGreaterEqual(mut["mismatch_count"], 1)
        self.assertTrue(mut["source_dll_unchanged"])
        self.assertIsNotNone(mut["first_counterexample"])
        self.assertNotEqual(mut["first_counterexample"]["clean_mix"], mut["first_counterexample"]["mutated_fn04"])


if __name__ == "__main__":
    unittest.main()
