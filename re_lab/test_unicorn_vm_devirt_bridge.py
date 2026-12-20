#!/usr/bin/env python3
"""Unit-Tests fuer `unicorn_vm_devirt_bridge.py` (RE-Lab Welle 26).

Verifiziert:
  1. Sauberes `--no-venv`-JSON-Fallback-Verhalten unter System-`python3`,
  2. Vollstaendige End-to-End-Bridge ueber alle 3 VM-Familien (`stack-vm`,
     `reg-vm`, `nested-vm`; 6 Funktionen gesamt): Auto-Erkennung, `0` Trace-
     Divergenz, `6/6` echte Z3 `QF_BV` `unsat`-Beweise, `gcc -Wpedantic`,
     3.027 Orakel- & 144 Live-Unicorn-DLL-Checks, 3-Wege-AST-Aequivalenz,
  3. `--out-dir`-Schreibpfad in einem `TemporaryDirectory` (ohne `re_lab/out/`).
"""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

LAB_DIR = Path(__file__).resolve().parent
SCRIPT = LAB_DIR / "unicorn_vm_devirt_bridge.py"


class TestUnicornVmDevirtBridge(unittest.TestCase):
    """Testsuite fuer die End-to-End Unicorn-2 VM-Devirtualisierungs- & Z3-Bridge."""

    def test_01_no_venv_fallback(self) -> None:
        """Verifiziert das saubere JSON-Fallback-Verhalten ohne `.venv`-Delegation."""
        proc = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--no-venv", "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        data = json.loads(proc.stdout)
        self.assertIn(data["status"], ("ok", "unavailable"))

    def test_02_full_bridge_z3_and_3way_equivalence(self) -> None:
        """Prueft alle 6 VM-Funktionen, Z3-`unsat`, GCC-C11-Paritaet & 3-Wege-AST."""
        proc = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--target", "all", "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        rep = json.loads(proc.stdout)
        self.assertEqual(rep["status"], "ok")
        self.assertTrue(rep["all_ok"])
        self.assertEqual(rep["function_count"], 6)
        self.assertEqual(rep["totals"]["total_trace_divergence"], 0)
        self.assertEqual(rep["totals"]["z3_unsat_count"], 6)
        self.assertEqual(rep["totals"]["total_oracle_vectors"], 3027)
        self.assertEqual(rep["totals"]["total_live_dll_vectors"], 144)

        det_map = {d["target"]: d for d in rep["detections"]}
        self.assertEqual(det_map["stack-vm"]["architecture_label"], "STACK_VM_1B")
        self.assertEqual(det_map["reg-vm"]["architecture_label"], "REG_VM_4B")
        self.assertEqual(det_map["nested-vm"]["architecture_label"], "NESTED_2L_REG_STACK")
        self.assertTrue(all(d["arch_match"] for d in rep["detections"]))

        cv = rep["cross_vm_equivalence"]
        self.assertTrue(cv["pure_mix_3way_ok"])
        self.assertTrue(cv["bitwise_3way_ok"])

        for fn in rep["functions"]:
            self.assertEqual(fn["trace_divergence"], 0)
            self.assertTrue(fn["sym_match"])
            self.assertTrue(fn["ast_eq_spec"])
            self.assertTrue(fn["z3_unsat"])
            self.assertEqual(fn["z3_result"], "unsat")
            self.assertTrue(fn["gcc_ok"])
            self.assertTrue(fn["parity_ok"])
            self.assertTrue(fn["live_dll_parity_ok"])

    def test_03_single_target_explicit_out_dir(self) -> None:
        """Prueft `--target nested-vm --out-dir` ohne Schreiben nach `re_lab/out/`."""
        with tempfile.TemporaryDirectory(prefix="vmp_uc_vm_test_") as td:
            out_dir = Path(td)
            proc = subprocess.run(
                [sys.executable, "-B", str(SCRIPT), "--target", "nested-vm", "--out-dir", str(out_dir), "--json"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            rep = json.loads(proc.stdout)
            self.assertTrue(rep["all_ok"])
            self.assertEqual(rep["function_count"], 2)
            self.assertTrue((out_dir / "ir" / "uc_nested_vm_pure_mix.ll").is_file())
            self.assertTrue((out_dir / "c" / "uc_nested_vm_bitwise_merged.c").is_file())
            self.assertTrue((out_dir / "proofs" / "uc_nested_vm_pure_mix.smt2").is_file())
            self.assertTrue((out_dir / "traces" / "nested-vm_mix.trace").is_file())


if __name__ == "__main__":
    unittest.main()
