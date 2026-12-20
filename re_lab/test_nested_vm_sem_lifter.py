#!/usr/bin/env python3
"""Unit-Tests fuer `nested_vm_sem_lifter.py` (RE-Lab Welle 29).

Verifiziert:
  1. Sauberes `--no-venv`-JSON-Fallback-Verhalten unter System-`python3`,
  2. Strikte Black-Box-Quelltextpruefung (keine `toy_nested_vm_demo.{c,h}`-
     Zugriffe und keine Importe von `nested_vm_x64_devirt`,
     `toy_vm_x64_devirt` oder `reg_vm_x64_devirt`),
  3. Vollstaendiger 2-Layer-Semantik-Lift (`pure_mix` & `bitwise`) mit
     `0 UNKNOWN_COMPLEX`, `2/2 Z3 QF_BV unsat` gegen `48_`, `gcc -Wpedantic`,
     `48/48` Live-Unicorn-2-DLL-Checks und Negativtests (`ValueError`).
"""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import unittest

LAB_DIR = Path(__file__).resolve().parent
SCRIPT = LAB_DIR / "nested_vm_sem_lifter.py"


class TestNestedVmSemLifter(unittest.TestCase):
    """Testsuite fuer den strikt black-box 2-Layer-Nested-VM Semantik-Lifter."""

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

    def test_02_strict_blackbox_source_audit(self) -> None:
        """Prueft, dass weder VM-Quelltexte noch Trace-Devirtualizer importiert werden."""
        src = SCRIPT.read_text(encoding="utf-8")
        forbidden = (
            "import nested_vm_x64_devirt",
            "from nested_vm_x64_devirt",
            "import toy_vm_x64_devirt",
            "from toy_vm_x64_devirt",
            "import reg_vm_x64_devirt",
            "from reg_vm_x64_devirt",
            "toy_nested_vm_demo.c",
            "toy_nested_vm_demo.h",
        )
        for tok in forbidden:
            self.assertNotIn(tok, src, msg=f"Black-Box-Verstoss: '{tok}' gefunden")

    def test_03_full_2layer_lift_z3_and_negatives(self) -> None:
        """Prueft Outer+Inner-Klassifikation, Fusion, `Z3 unsat`, GCC & Live-Paritaet."""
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
        self.assertTrue(rep["black_box_mode"])
        self.assertEqual(rep["detected_arch"], "NESTED_2L_REG_STACK")
        self.assertEqual(rep["detected_depths"], [1, 2])
        self.assertEqual(rep["function_count"], 2)

        by_fn = {r["func"]: r for r in rep["functions"]}
        for fn, row in by_fn.items():
            hs = row["handler_stats"]
            self.assertEqual(hs["outer_unknown"], 0, msg=f"Unbekannte Outer-Ops in {fn}")
            self.assertEqual(hs["inner_unknown"], 0, msg=f"Unbekannte Inner-Ops in {fn}")
            self.assertTrue(row["z3_unsat"], msg=f"Z3 fehlgeschlagen bei {fn}")
            self.assertEqual(row["z3_result"], "unsat")
            self.assertTrue(row["gcc_ok"])
            self.assertTrue(row["live_parity_ok"])
            self.assertEqual(row["live_vectors"], 24)

        pm = by_fn["learned_nested_pure_mix"]
        self.assertEqual(pm["c_body_lines"], 2)
        self.assertIn("xor", pm["simplified_expr"])
        self.assertIn("rol", pm["simplified_expr"])
        self.assertEqual(pm["handler_stats"]["outer_z3_verified"], 2)
        self.assertEqual(pm["handler_stats"]["inner_z3_verified"], 5)

        bw = by_fn["learned_nested_bitwise_merged"]
        self.assertEqual(bw["c_body_lines"], 7)
        self.assertEqual(bw["simplified_expr"], "(arg0 and arg1) | (arg0 or arg1) | (arg0 xor arg1)")
        self.assertEqual(bw["handler_stats"]["inner_z3_verified"], 20)

        neg = rep["negative_test"]
        self.assertTrue(neg["passed"])
        self.assertTrue(neg["outer_unknown_raises_value_error"])
        self.assertTrue(neg["inner_unknown_raises_value_error"])


if __name__ == "__main__":
    unittest.main()
