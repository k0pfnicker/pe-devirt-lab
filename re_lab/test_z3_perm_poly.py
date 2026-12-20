#!/usr/bin/env python3
"""Unit-Tests fuer re_lab/z3_perm_poly_and_affine_prover.py (delegiert via .venv)."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import unittest

LAB_DIR = Path(__file__).resolve().parent
SCRIPT = LAB_DIR / "z3_perm_poly_and_affine_prover.py"

if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

import z3_perm_poly_and_affine_prover as zp  # noqa: E402


class TestZ3PermPolyAndAffineProver(unittest.TestCase):
    """Prueft affine Bijektivitaet, Permutationspolynome und Hash-Finalizer-Inversion."""

    def test_01_no_venv_fallback(self) -> None:
        """Prueft das saubere JSON-Fallback-Verhalten mit `--no-venv`."""
        proc = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--no-venv", "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        data = json.loads(proc.stdout)
        self.assertIn("z3_available", data)
        self.assertIn("venv_found", data)

    @unittest.skipUnless(zp.find_z3_python() is not None, ".venv mit z3-solver nicht vorhanden")
    def test_02_full_affine_perm_poly_and_hash_inversions(self) -> None:
        """Prueft 5 affine, 10 Polynom- und 3 Hash-Finalizer-Nachweise via Z3."""
        proc = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--bench", "--invert-hash", "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        data = json.loads(proc.stdout)
        self.assertTrue(data["z3_available"])
        self.assertEqual(data["schema"], "re_lab.z3_perm_poly_and_affine_prover.v1")
        self.assertTrue(data["all_passed"], msg=data)

        # 1) Affine Abbildungen (3 bijektiv unsat + 2 Kollisionen sat)
        aff = data["affine"]
        self.assertEqual(len(aff), 5)
        for row in aff:
            self.assertTrue(row["passed"], msg=row)
            if row["expected_bijective"]:
                self.assertEqual(row["bijectivity_status"], "unsat")
                self.assertEqual(row["inv_comp_status"], "unsat")
                self.assertEqual(row["enc_comp_status"], "unsat")
            else:
                self.assertEqual(row["bijectivity_status"], "sat")
                self.assertTrue(row["collision_verified"], msg=row)

        # 2) Permutationspolynome (7 bijektiv unsat + 3 verletzte Kriterien sat + Kollision)
        pp = data["perm_poly"]
        self.assertEqual(len(pp), 10)
        for row in pp:
            self.assertTrue(row["passed"], msg=row)
            if row["expected_bijective"]:
                self.assertEqual(row["bijectivity_status"], "unsat")
                self.assertEqual(row["hensel_unique_status"], "unsat")
            else:
                self.assertEqual(row["bijectivity_status"], "sat")
                self.assertTrue(row["collision_verified"], msg=row)

        # 3) Reversible Hash-Finalizer (End-to-End Z3 + Eindeutigkeit unsat + algebraische Inverse)
        hi = data["hash_inversions"]
        self.assertEqual(len(hi), 3)
        for row in hi:
            self.assertTrue(row["passed"], msg=row)
            self.assertTrue(row["alg_matches_true"], msg=row)
            self.assertEqual(row["z3_e2e_status"], "sat")
            self.assertEqual(row["z3_preimage_hex"], row["x_true_hex"])
            self.assertEqual(row["z3_e2e_unique_status"], "unsat")

    @unittest.skipUnless(zp.find_z3_python() is not None, ".venv mit z3-solver nicht vorhanden")
    def test_03_invert_hash_text_cli(self) -> None:
        """Prueft `--invert-hash` im kompakten Textmodus."""
        proc = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--invert-hash"],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("murmur3_fmix32", proc.stdout)
        self.assertIn("prov_hash_u32", proc.stdout)
        self.assertIn("splitmix64_prov_mix", proc.stdout)
        self.assertIn("uniq=unsat", proc.stdout)


if __name__ == "__main__":
    unittest.main()
