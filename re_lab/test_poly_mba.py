#!/usr/bin/env python3
"""Unit-Tests fuer re_lab/poly_mba_and_affine_solver.py."""

from __future__ import annotations

import json
from pathlib import Path
import random
import subprocess
import sys
import unittest

LAB_DIR = Path(__file__).resolve().parent
if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

import equiv_checker_smt2 as eq_smt  # noqa: E402
import mba_linear_solver as simba  # noqa: E402
import poly_mba_and_affine_solver as poly  # noqa: E402


class TestPolyMbaAndAffine(unittest.TestCase):
    def test_01_nested_nonlinear_mbas(self) -> None:
        simplified_cases = [c for c in poly.NESTED_BENCHMARKS if c["id"] != "pure_nonlinear_limit"]
        self.assertGreaterEqual(len(simplified_cases), 6)

        for case in simplified_cases:
            with self.subTest(case=case["id"]):
                res = poly.simplify_nested_mba(
                    case["expr"],
                    var_names=case["vars"],
                    bits=32,
                    emit_smt2=True,
                    verify_samples=5000,
                )
                self.assertTrue(res["verified"])
                self.assertLess(res["simplified_nodes"], res["raw_nodes"])
                self.assertGreaterEqual(res["verified_vectors"], 5000)
                if len(case["vars"]) == 2:
                    self.assertGreaterEqual(res["verified_vectors"], 65536 + 5000)
                self.assertTrue(res["smt2_check"]["valid"])
                self.assertEqual(res["smt2_check"]["logic"], "QF_BV")

                # Gegen Zielformel auf 5.000 BV32-Vektoren pruefen
                exp_ast = simba.parse_expr(case["expected"])
                sim_ast = simba.parse_expr(res["simplified"])
                rng = random.Random(31337)
                fo = simba.compile_expr_fn(exp_ast, case["vars"], 32)
                fc = simba.compile_expr_fn(sim_ast, case["vars"], 32)
                for _ in range(5000):
                    tup = tuple(rng.getrandbits(32) for _ in case["vars"])
                    self.assertEqual(fo(tup), fc(tup))

        # Reines nicht-lineares Polynom bleibt ehrlich als non_linear_residual markiert
        lim = poly.simplify_nested_mba("(x ^ y) * (x ^ y)", var_names=["x", "y"], bits=32, verify_samples=5000)
        self.assertEqual(lim["status"], "non_linear_residual")
        self.assertTrue(lim["verified"])
        self.assertEqual(lim["raw_nodes"], lim["simplified_nodes"])

    def test_02_affine_inversion_and_perm_poly(self) -> None:
        self.assertEqual(len(poly.AFFINE_TEST_CONSTANTS), 10)
        vals = {a for a, _ in poly.AFFINE_TEST_CONSTANTS}
        self.assertIn(0x45D9F3B, vals)
        self.assertIn(2654435761, vals)

        for a, b in poly.AFFINE_TEST_CONSTANTS:
            with self.subTest(a=hex(a), b=hex(b)):
                res = poly.invert_affine(a, b, bits=32, verify_samples=2000)
                self.assertEqual(res["status"], "invertible")
                self.assertTrue(res["invertible"])
                self.assertTrue(res["verified"])
                self.assertGreaterEqual(res["verified_vectors"], 2000)
                self.assertEqual((a * res["a_inv_dec"]) & 0xFFFFFFFF, 1)

                # Expliziter 2.000-Wert-Roundtrip
                rng = random.Random(a ^ b)
                for _ in range(2000):
                    x = rng.getrandbits(32)
                    y = (a * x + b) & 0xFFFFFFFF
                    x_back = (res["a_inv_dec"] * (y - b)) & 0xFFFFFFFF
                    self.assertEqual(x_back, x)

        # Negativtests: gerades a -> not_invertible
        for bad_a in (0, 2, 4, 0x12345678, 0x80000000):
            with self.subTest(bad_a=hex(bad_a)):
                neg = poly.invert_affine(bad_a, 7, bits=32)
                self.assertEqual(neg["status"], "not_invertible")
                self.assertFalse(neg["invertible"])
                self.assertEqual(neg["reason"], "even_multiplier")
                self.assertIsNone(neg["a_inv"])

        # Mehrstufige affine Kette
        ch = poly.invert_affine_chain([(0x45D9F3B, 0x13579BDF), (2654435761, 0x2468ACE0)], bits=32)
        self.assertEqual(ch["status"], "invertible")
        self.assertTrue(ch["verified"])
        self.assertEqual(ch["stage_count"], 2)

        # Permutation-Polynomial (Rivest / Klimov-Shamir): 2*x^2 + x + 1 vs x^2 + x + 1
        p_ok = poly.is_permutation_poly_mod2w([1, 1, 2], bits=8)
        self.assertTrue(p_ok["bijective"])
        seen = set()
        for x in range(256):
            y = poly.eval_poly_mod([1, 1, 2], x, 8)
            seen.add(y)
            self.assertEqual(poly.invert_perm_poly_hensel([1, 1, 2], y, 8), x)
        self.assertEqual(len(seen), 256)

        p_bad = poly.is_permutation_poly_mod2w([1, 1, 1], bits=8)
        self.assertFalse(p_bad["bijective"])
        self.assertEqual(p_bad["status"], "not_invertible")
        self.assertIsNone(poly.invert_perm_poly_hensel([1, 1, 1], 1, 8))

    def test_03_obf_bench_mba_xor32_and_peephole_compare(self) -> None:
        rows = poly.compare_peephole_vs_simba_obf_bench()
        self.assertEqual(len(rows), 8)
        by_id = {r["id"]: r for r in rows}

        # Alle 8 realen obf_bench.c-MBAs (32- und 64-Bit) exakt geloest + SMT2 valid
        for r in rows:
            with self.subTest(mba=r["id"]):
                self.assertTrue(r["simba_nested_exact"])
                self.assertTrue(r["simba_verified"])
                self.assertTrue(r["smt2_valid"])

        xor_row = by_id["mba_xor32"]
        self.assertEqual(xor_row["raw_nodes"], 233)
        self.assertEqual(xor_row["simba_nested_result"], "x ^ y")
        self.assertEqual(xor_row["simba_nested_nodes"], 3)
        self.assertGreaterEqual(xor_row["simba_verified_vectors"], 65536 + 5000)
        # Zeigt real den Mehrwert von Nested-SiMBA gegenueber Peephole (mini_lifter.py)
        self.assertFalse(xor_row["peephole_exact"])
        self.assertGreater(xor_row["peephole_nodes"], xor_row["simba_nested_nodes"])

        self.assertEqual(by_id["mba_add64"]["simba_nested_result"], "x + y")
        self.assertEqual(by_id["mba_sub64"]["simba_nested_result"], "x - y")

    def test_04_cli_smt2_and_json(self) -> None:
        script = LAB_DIR / "poly_mba_and_affine_solver.py"

        def assert_balanced_smt2(text: str) -> None:
            depth = 0
            for ch in text:
                if ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                    self.assertGreaterEqual(depth, 0)
            self.assertEqual(depth, 0)
            chk = eq_smt.validate_smt2(text)
            self.assertTrue(chk["valid"])
            self.assertEqual(chk["logic"], "QF_BV")

        # 1) Nested MBA --smt2
        p1 = subprocess.run(
            [
                sys.executable,
                "-B",
                str(script),
                "--expr",
                "((x^y)+2*(x&y)) * ((x|y)-(x&y))",
                "--vars",
                "x,y",
                "--bits",
                "32",
                "--smt2",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        assert_balanced_smt2(p1.stdout)

        # 2) Affine --invert-affine --smt2
        p2 = subprocess.run(
            [
                sys.executable,
                "-B",
                str(script),
                "--invert-affine",
                "--a",
                "0x45D9F3B",
                "--b",
                "0x12345678",
                "--bits",
                "32",
                "--smt2",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        assert_balanced_smt2(p2.stdout)

        # 3) Nested MBA --json
        p3 = subprocess.run(
            [
                sys.executable,
                "-B",
                str(script),
                "--expr",
                "((~(~x|~y)) + 0x10) ^ (((x|y)-(x&y)) + 0)",
                "--vars",
                "x,y",
                "--bits",
                "32",
                "--json",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        d3 = json.loads(p3.stdout)
        self.assertEqual(d3["status"], "nested_mba_simplified")
        self.assertTrue(d3["verified"])

        # 4) Affine Negativtest --json
        p4 = subprocess.run(
            [
                sys.executable,
                "-B",
                str(script),
                "--invert-affine",
                "--a",
                "0x12345678",
                "--b",
                "7",
                "--bits",
                "32",
                "--json",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        d4 = json.loads(p4.stdout)
        self.assertEqual(d4["status"], "not_invertible")
        self.assertFalse(d4["invertible"])


if __name__ == "__main__":
    unittest.main()
