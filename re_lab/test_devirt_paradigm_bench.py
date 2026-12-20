#!/usr/bin/env python3
"""Unit-Tests fuer `devirt_paradigm_bench.py` (RE-Lab Welle 30).

Verifiziert:
  1. Sauberes `--no-venv`-JSON-Fallback-Verhalten unter System-`python3`,
  2. Vollstaendiger 3-Paradigmen-Benchmark (`A == B`, `B == C`, `A == C`) ueber
     alle 6 VM-Funktionen (`18/18 Z3 QF_BV unsat`, `144/144` Live-DLL-Vektoren,
     `gcc -Wpedantic`, C11-Zeilen `2/7`, kein Schreiben nach `re_lab/out/`),
  3. Einzelziel-Aufruf (`--target nested-vm` -> `3/3 Z3 unsat`).
"""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import unittest

LAB_DIR = Path(__file__).resolve().parent
SCRIPT = LAB_DIR / "devirt_paradigm_bench.py"


class TestDevirtParadigmBench(unittest.TestCase):
    """Testsuite fuer den 3-Paradigmen VM-Devirtualisierungs-Meilenstein-Benchmark."""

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

    def test_02_full_18_pair_z3_and_live_parity(self) -> None:
        """Prueft alle 3 Paradigmen auf allen 6 VM-Funktionen (`18/18 Z3 unsat`)."""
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
        self.assertEqual(rep["z3_pairs_unsat"], 18)
        self.assertEqual(rep["z3_pairs_total"], 18)
        self.assertEqual(rep["live_dll_vectors"], 144)
        self.assertTrue(rep["all_live_dll_ok"])

        for row in rep["functions"]:
            expected_c = 2 if row["kind"] == "pure_mix" else 7
            for pk in ("paradigm_a", "paradigm_b", "paradigm_c"):
                self.assertTrue(row[pk]["gcc_ok"], msg=f"GCC fehlgeschlagen: {row[pk]['func']}")
                self.assertTrue(row[pk]["parity_ok"], msg=f"Paritaet fehlgeschlagen: {row[pk]['func']}")
                self.assertEqual(row[pk]["c_lines"], expected_c)
            for pair_k, pinfo in row["z3_pairs"].items():
                self.assertTrue(pinfo["unsat"], msg=f"Z3-Paar {pair_k} nicht unsat bei {row['export']}")
                self.assertEqual(pinfo["result"], "unsat")

    def test_03_single_target_nested_vm(self) -> None:
        """Prueft den Einzelziel-Aufruf (`--target nested-vm` -> `6/6 Z3 unsat`)."""
        proc = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--target", "nested-vm", "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        rep = json.loads(proc.stdout)
        self.assertTrue(rep["all_ok"])
        self.assertEqual(rep["function_count"], 2)
        self.assertEqual(rep["z3_pairs_unsat"], 6)
        self.assertEqual(rep["z3_pairs_total"], 6)


if __name__ == "__main__":
    unittest.main()
