#!/usr/bin/env python3
"""Unit-Tests fuer re_lab/z3_cegis_deobf.py (delegiert via .venv)."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import unittest

LAB_DIR = Path(__file__).resolve().parent
SCRIPT = LAB_DIR / "z3_cegis_deobf.py"

if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

import z3_cegis_deobf as zc  # noqa: E402


class TestZ3CegisDeobf(unittest.TestCase):
    """Prueft CEGIS-Synthese, Z3-`unsat`-Beweise, Negativtests und CLI-Fallbacks."""

    def test_01_no_venv_fallback_and_unknown_expr(self) -> None:
        """Prueft sauberes `--no-venv`-JSON-Fallback und Fehlercode bei unbekanntem Ziel."""
        p_nv = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--no-venv", "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        d_nv = json.loads(p_nv.stdout)
        self.assertIn("z3_available", d_nv)
        self.assertIn("venv_found", d_nv)

        if zc.find_z3_python() is not None:
            p_bad = subprocess.run(
                [sys.executable, "-B", str(SCRIPT), "--expr", "does_not_exist"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(p_bad.returncode, 2)

    @unittest.skipUnless(zc.find_z3_python() is not None, ".venv mit z3-solver nicht vorhanden")
    def test_02_full_cegis_bench_and_out_of_grammar(self) -> None:
        """Prueft 12/12 Z3-`unsat`-Synthesen (inkl. `obf_bench.c`) und 2/2 Negativtests."""
        proc = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--bench", "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        data = json.loads(proc.stdout)
        self.assertTrue(data["z3_available"])
        self.assertEqual(data["schema"], "re_lab.z3_cegis_deobf.v1")
        self.assertEqual(data["positive_total"], 12)
        self.assertEqual(data["positive_proven_unsat"], 12)
        self.assertEqual(data["negative_total"], 2)
        self.assertEqual(data["negative_caught"], 2)
        self.assertTrue(data["all_matched"])

        by_name = {r["name"]: r for r in data["results"]}
        # Kernbeispiele muessen echte minimale Synthesen + >=1 Z3-Gegenbeispiel zeigen
        self.assertEqual(by_name["obf_mba_and32_f0"]["synthesized"], "(x & y)")
        self.assertEqual(by_name["obf_mba_and32_f0"]["synth_ast_nodes"], 3)
        self.assertEqual(by_name["obf_mba_or32_f1"]["synthesized"], "(x | y)")
        self.assertEqual(by_name["obf_mba_xor32_f2"]["orig_ast_nodes"], 233)
        self.assertEqual(by_name["obf_mba_xor32_f2"]["synthesized"], "(x ^ y)")
        self.assertEqual(by_name["mba_neg_xor"]["synthesized"], "-((x ^ y))")
        self.assertEqual(by_name["mba_absorb_y"]["synthesized"], "y")

        # Jedes positive Ziel endet mit Oracle `unsat` und echter CEGIS-Trace
        for r in data["results"]:
            if r["expected_status"] == "proven_unsat":
                self.assertTrue(r["proven_unsat"], msg=r)
                self.assertGreaterEqual(r["counterexamples_count"], 1, msg=r)
                self.assertEqual(r["trace"][-1]["oracle"], "unsat", msg=r)
            else:
                self.assertFalse(r["proven_unsat"], msg=r)
                self.assertIn(r["status"], ("out_of_grammar", "budget_exhausted"), msg=r)

    @unittest.skipUnless(zc.find_z3_python() is not None, ".venv mit z3-solver nicht vorhanden")
    def test_03_single_expr_text_cli(self) -> None:
        """Prueft `--expr` im kompakten Textmodus."""
        proc = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--expr", "obf_mba_xor32_f2"],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("proven_unsat", proc.stdout)
        self.assertIn("(x ^ y)", proc.stdout)


if __name__ == "__main__":
    unittest.main()
