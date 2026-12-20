#!/usr/bin/env python3
"""Unit-Tests fuer re_lab/mba_linear_solver.py (SiMBA / {0, 1}^n-Synthesizer)."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import unittest

LAB_DIR = Path(__file__).resolve().parent
if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

import equiv_checker_smt2 as eq_smt  # noqa: E402
import mba_linear_solver as simba  # noqa: E402


class TestMBALinearSolver(unittest.TestCase):
    def test_01_classic_2var_and_3var_mbas(self) -> None:
        self.assertGreaterEqual(len(simba.CLASSIC_BENCHMARKS), 10)
        must_ids = {
            "add_xor_2and",
            "add_2or_xor",
            "hackyboiz_xor_or_and",
            "hackyboiz_xor_add_2and",
            "demorgan_and",
            "add_3and_2xor_or",
            "xor_3var_full_adder",
            "collapse_3var_to_z",
        }
        present = {c["id"] for c in simba.CLASSIC_BENCHMARKS}
        self.assertTrue(must_ids.issubset(present))

        for case in simba.CLASSIC_BENCHMARKS:
            with self.subTest(case=case["id"]):
                res = simba.solve_mba(case["expr"], var_names=case["vars"], bits=32, emit_smt2=True)
                self.assertEqual(res["status"], "linear_mba_solved")
                self.assertFalse(res["fallback_needed"])
                self.assertTrue(res["verified"])
                self.assertEqual(res["hypercube_points"], 1 << len(case["vars"]))
                self.assertIsNotNone(res["simplified"])
                self.assertTrue(res["smt2_check"]["valid"])
                self.assertEqual(res["smt2_check"]["logic"], "QF_BV")

                # Semantische Pruefung gegen erwartete Zielformel
                exp_ast = simba.parse_expr(case["expected"])
                sim_ast = simba.parse_expr(res["simplified"])
                ver = simba.verify_equivalence(exp_ast, sim_ast, case["vars"], 32)
                self.assertTrue(ver["ok"], f"{case['id']}: {res['simplified']} != {case['expected']}")
                self.assertLessEqual(res["simplified_terms"], simba.count_additive_terms(exp_ast, 32))

                if len(case["vars"]) == 2:
                    self.assertGreaterEqual(res["verified_vectors"], 65536)
                elif len(case["vars"]) == 3:
                    self.assertGreaterEqual(res["verified_vectors"], 10000)

        # Exakte kanonische Stichproben
        self.assertEqual(simba.solve_mba("(x ^ y) + 2 * (x & y)")["simplified"], "x + y")
        self.assertEqual(simba.solve_mba("2 * (x | y) - (x ^ y)")["simplified"], "x + y")
        self.assertEqual(simba.solve_mba("(x | y) - (x & y)")["simplified"], "x ^ y")
        self.assertEqual(simba.solve_mba("(x + y) - 2 * (x & y)")["simplified"], "x ^ y")
        self.assertEqual(simba.solve_mba("~(~x | ~y)")["simplified"], "x & y")
        self.assertEqual(simba.solve_mba("3 * (x & y) + 2 * (x ^ y) - (x | y)")["simplified"], "x + y")
        self.assertEqual(simba.solve_mba("3 * (x | y) - 3 * (x & y)")["simplified"], "3 * (x ^ y)")
        self.assertEqual(simba.solve_mba("-x - 1")["simplified"], "~x")

        # 4-Variablen-Hyperwuerfel (16 Punkte)
        res4 = simba.solve_mba("(x ^ y) + 2 * (x & y) + (z | w) - (z & w)", vars_list := ["x", "y", "z", "w"], bits=32)
        self.assertEqual(res4["status"], "linear_mba_solved")
        self.assertEqual(res4["hypercube_points"], 16)
        self.assertTrue(res4["verified"])
        self.assertGreaterEqual(res4["verified_vectors"], 10000)
        self.assertTrue(
            simba.verify_equivalence(
                simba.parse_expr("x + y + (z ^ w)"),
                simba.parse_expr(res4["simplified"]),
                vars_list,
                32,
            )["ok"]
        )

        # Grosse beliebige Konstanten (beweist: keine Muster-/Koeffizienten-Tabelle)
        big = simba.solve_mba("17 * (x ^ y) + 34 * (x & y) + 9", var_names=["x", "y"], bits=32)
        self.assertEqual(big["status"], "linear_mba_solved")
        self.assertTrue(big["verified"])
        self.assertTrue(
            simba.verify_equivalence(
                simba.parse_expr("17 * x + 17 * y + 9"),
                simba.parse_expr(big["simplified"]),
                ["x", "y"],
                32,
            )["ok"]
        )

    def test_02_twenty_random_complex_linear_mbas(self) -> None:
        cases = simba.generate_random_linear_mbas(count=20, seed=1337042)
        self.assertEqual(len(cases), 20)
        seen_terms: set[int] = set()
        for rc in cases:
            with self.subTest(case=rc["id"]):
                self.assertGreaterEqual(rc["generator_terms"], 5)
                self.assertLessEqual(rc["generator_terms"], 12)
                seen_terms.add(rc["generator_terms"])

                res = simba.solve_mba(rc["expr"], var_names=rc["vars"], bits=32, emit_smt2=True)
                self.assertEqual(res["status"], "linear_mba_solved")
                self.assertFalse(res["fallback_needed"])
                self.assertTrue(res["verified"])
                self.assertTrue(res["smt2_check"]["valid"])

                tgt_ast = simba.parse_expr(rc["target"])
                simp_ast = simba.parse_expr(res["simplified"])
                orig_ast = simba.parse_expr(rc["expr"])

                # Exakte BV32-Aequivalenz gegen Original & Generator-Zielformel
                self.assertTrue(simba.verify_equivalence(orig_ast, tgt_ast, rc["vars"], 32, seed=99)["ok"])
                self.assertTrue(simba.verify_equivalence(tgt_ast, simp_ast, rc["vars"], 32, seed=101)["ok"])
                self.assertLessEqual(res["simplified_terms"], simba.count_additive_terms(tgt_ast, 32))
                self.assertLess(res["simplified_terms"], res["raw_terms"])
        # Stellt sicher, dass die Zufalls-MBAs wirklich komplex (nicht alle gleich lang) sind
        self.assertGreaterEqual(len(seen_terms), 4)

    def test_03_nonlinear_and_masked_rejection(self) -> None:
        neg_cases = [
            ("x * y", ["x", "y"]),
            ("(x ^ y) * (x | y)", ["x", "y"]),
            ("(x + y) & z", ["x", "y", "z"]),
            ("x << y", ["x", "y"]),
            ("x & 0x0f", ["x"]),
        ]
        for expr, vs in neg_cases:
            with self.subTest(expr=expr):
                res = simba.solve_mba(expr, var_names=vs, bits=32, emit_smt2=True)
                self.assertEqual(res["status"], "non_linear_mba")
                self.assertTrue(res["fallback_needed"])
                self.assertFalse(res["verified"])
                self.assertIsNone(res["simplified"])
                self.assertIsNotNone(res["counterexample"])
                self.assertNotIn("smt2", res)

                # Gegenbeispiel selbst nachrechnen
                ce = res["counterexample"]
                ce_env = {k: int(v, 16) for k, v in ce["inputs"].items()}
                w = ce["bits"]
                vo = simba.eval_expr(simba.parse_expr(expr), ce_env, w)
                vc = simba.eval_expr(simba.parse_expr(res["corner_candidate"]), ce_env, w)
                self.assertEqual(vo, int(ce["orig"], 16))
                self.assertEqual(vc, int(ce["candidate"], 16))
                self.assertNotEqual(vo, vc)

    def test_04_cli_smt2_json_and_bench(self) -> None:
        script = LAB_DIR / "mba_linear_solver.py"

        # 1) --smt2 (klammerbalanciert + validate_smt2)
        p_smt = subprocess.run(
            [sys.executable, "-B", str(script), "--expr", "(x | y) - (x & y)", "--vars", "x,y", "--bits", "32", "--smt2"],
            capture_output=True,
            text=True,
            check=True,
        )
        smt_text = p_smt.stdout
        depth = 0
        for ch in smt_text:
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                self.assertGreaterEqual(depth, 0)
        self.assertEqual(depth, 0)
        chk = eq_smt.validate_smt2(smt_text)
        self.assertTrue(chk["valid"])
        self.assertEqual(chk["logic"], "QF_BV")
        self.assertIn("(check-sat)", smt_text)

        # 2) --json (Einzelausdruck)
        p_json = subprocess.run(
            [sys.executable, "-B", str(script), "--expr", "3*(x&y)+2*(x^y)-(x|y)", "--vars", "x,y", "--bits", "32", "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        data = json.loads(p_json.stdout)
        self.assertEqual(data["status"], "linear_mba_solved")
        self.assertEqual(data["simplified"], "x + y")
        self.assertTrue(data["verified"])

        # 3) --json (Nicht-Linear)
        p_nl = subprocess.run(
            [sys.executable, "-B", str(script), "--expr", "x * y", "--vars", "x,y", "--bits", "32", "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        nl_data = json.loads(p_nl.stdout)
        self.assertEqual(nl_data["status"], "non_linear_mba")
        self.assertTrue(nl_data["fallback_needed"])

        # 4) --bench --json
        p_bench = subprocess.run(
            [sys.executable, "-B", str(script), "--bench", "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        bench = json.loads(p_bench.stdout)
        self.assertEqual(bench["classic_passed"], bench["classic_total"])
        self.assertEqual(bench["random_passed"], 20)
        self.assertEqual(bench["random_optimal_or_shorter"], 20)
        self.assertEqual(bench["nonlinear_rejected"], bench["nonlinear_total"])
        self.assertTrue(all(r["smt2_valid"] for r in bench["classic"]))
        self.assertTrue(all(r["smt2_valid"] for r in bench["random"]))


if __name__ == "__main__":
    unittest.main()
