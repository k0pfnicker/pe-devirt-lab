#!/usr/bin/env python3
"""Unit-Tests fuer `learned_vm_ir_lifter.py` (RE-Lab Welle 28).

Verifiziert:
  1. Sauberes `--no-venv`-JSON-Fallback-Verhalten unter System-`python3`,
  2. Strikte Black-Box-Quelltextpruefung (keine `toy_*.{c,h}`-Zugriffe und
     keine Importe von `toy_vm_x64_devirt`, `reg_vm_x64_devirt` oder
     `nested_vm_x64_devirt`),
  3. Vollstaendiger End-to-End-Lauf (`69_ -> 78_ -> SiMBA -> SSA-IR -> C11 -> Z3`)
     ueber `stack-vm` und `reg-vm` (`4/4 Z3 unsat`, `gcc -Wpedantic`, live
     Unicorn-2-Paritaet, SiMBA-AST-Reduktion `75->7`, Negativtest `ValueError`).
"""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import unittest

LAB_DIR = Path(__file__).resolve().parent
SCRIPT = LAB_DIR / "learned_vm_ir_lifter.py"


class TestLearnedVmIrLifter(unittest.TestCase):
    """Testsuite fuer den black-box Learned-VM-Disassembly-to-LLVM-IR-Lifter."""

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

    def test_02_strict_blackbox_no_trace_lifters(self) -> None:
        """Stellt sicher, dass weder VM-Quelltexte noch Trace-Devirtualizer genutzt werden."""
        src = SCRIPT.read_text(encoding="utf-8")
        forbidden_code = (
            "import toy_vm_x64_devirt",
            "from toy_vm_x64_devirt",
            "import reg_vm_x64_devirt",
            "from reg_vm_x64_devirt",
            "import nested_vm_x64_devirt",
            "from nested_vm_x64_devirt",
            "toy_stack_vm.c",
            "toy_reg_vm.c",
            "toy_stack_vm.h",
            "toy_reg_vm.h",
        )
        for tok in forbidden_code:
            self.assertNotIn(tok, src, msg=f"Black-Box-Verstoss: '{tok}' im Lifter gefunden")

    def test_03_full_pipeline_z3_simba_and_negative(self) -> None:
        """Prueft SiMBA-Reduktion, `4/4 Z3 unsat`, C11-Live-Paritaet & `UNKNOWN_COMPLEX`."""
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
        self.assertEqual(rep["function_count"], 4)

        by_fn = {r["func"]: r for r in rep["functions"]}
        for fn, row in by_fn.items():
            self.assertTrue(row["z3_unsat"], msg=f"Z3-Beweis fehlgeschlagen bei {fn}")
            self.assertEqual(row["z3_result"], "unsat")
            self.assertTrue(row["gcc_ok"], msg=f"GCC-Fehler bei {fn}")
            self.assertTrue(row["live_parity_ok"], msg=f"Live-DLL-Paritaet fehlgeschlagen bei {fn}")
            self.assertEqual(row["live_vectors"], 24)

        # SiMBA-Reduktion auf beiden pure_mix-VMs (75 -> 7 Knoten)
        for fn in ("learned_stack_vm_pure_mix", "learned_reg_vm_pure_mix"):
            self.assertEqual(by_fn[fn]["ast_nodes_raw"], 75)
            self.assertEqual(by_fn[fn]["ast_nodes_simba"], 7)
            self.assertEqual(by_fn[fn]["c_body_lines"], 2)
            self.assertIn("xor", by_fn[fn]["simplified_expr"])
            self.assertIn("rol", by_fn[fn]["simplified_expr"])

        # Bitwise auf beiden VMs auf Minimalform (9 Knoten)
        for fn in ("learned_stack_vm_bitwise_merged", "learned_reg_vm_bitwise_merged"):
            self.assertEqual(by_fn[fn]["ast_nodes_simba"], 9)
            self.assertEqual(by_fn[fn]["c_body_lines"], 7)
            self.assertEqual(by_fn[fn]["simplified_expr"], "(arg0 and arg1) | (arg0 or arg1) | (arg0 xor arg1)")

        # Negativtest: UNKNOWN_COMPLEX wirft ValueError
        neg = rep["negative_test"]
        self.assertTrue(neg["passed"])
        self.assertTrue(neg["raised_value_error"])


if __name__ == "__main__":
    unittest.main()
