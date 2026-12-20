#!/usr/bin/env python3
"""Unit-Tests fuer re_lab/mini_symexec.py (Mini-angr symbolische Pfadexploration).

Rein Python-3-Standardbibliothek (unittest), keine externen Pakete.
Prueft:
  1. vm_bitwise_func: genau 3 erreichbare Pfade (a&b, a|b, a^b) mit konkreten
     Witnesses (flag=0, 1, 2) verifiziert gegen den konkreten VM-Ausfuehrer.
  2. vm_pure_mix: genau 1 erreichbarer Pfad -> rotl32(arg0 ^ 0xa3c59ac3, 7) + 0x9e3779b9.
  3. Synthetisches Opaque-Fixture: prunt exakt 3 tote opake/widerspruechliche Zweige
     als UNSAT (opaque_even_consec_prod, opaque_taut_or_not, contradiction_eq_eq).
  4. Fehlerfaelle (unbekannter Opcode -> UnknownOpcodeError, Endlosschleife ->
     StepLimitError), Mermaid-Ausgabe & CLI --json.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import unittest

LAB_DIR = Path(__file__).resolve().parent
SCRIPT = LAB_DIR / "mini_symexec.py"

if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

import mini_lifter as ml  # noqa: E402
import mini_symexec as sx  # noqa: E402


class MiniSymexecTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.suite = sx.run_default_suite()

    def test_01_vm_pure_mix_single_path_and_witness(self) -> None:
        pm = self.suite["vm_pure_mix"]
        self.assertTrue(pm["all_witnesses_verified"])
        self.assertEqual(pm["reachable_count"], 1)
        self.assertEqual(pm["pruned_count"], 0)
        self.assertEqual(pm["forks"], 0)
        p0 = pm["reachable_paths"][0]
        self.assertEqual(p0["simplified_expr"], "(rotl32((arg0 ^ 0xa3c59ac3), 0x00000007) + 0x9e3779b9)")
        self.assertEqual(p0["concrete_vm_val"], "0x971dd791")
        self.assertEqual(p0["symbolic_eval_val"], "0x971dd791")
        self.assertTrue(p0["match"])

    def test_02_vm_bitwise_func_discovers_all_3_paths_and_witnesses(self) -> None:
        bw = self.suite["vm_bitwise_func"]
        self.assertTrue(bw["all_witnesses_verified"])
        self.assertEqual(bw["reachable_count"], 3)
        self.assertEqual(bw["pruned_count"], 0)
        self.assertEqual(bw["forks"], 2)

        by_expr = {p["simplified_expr"]: p for p in bw["reachable_paths"]}
        self.assertEqual(set(by_expr.keys()), {"(arg0 & arg1)", "(arg0 | arg1)", "(arg0 ^ arg1)"})
        self.assertEqual(by_expr["(arg0 & arg1)"]["witness"][2], 0)
        self.assertEqual(by_expr["(arg0 | arg1)"]["witness"][2], 1)
        self.assertEqual(by_expr["(arg0 ^ arg1)"]["witness"][2], 2)
        self.assertEqual(by_expr["(arg0 & arg1)"]["concrete_vm_val"], "0xf00000")
        self.assertEqual(by_expr["(arg0 | arg1)"]["concrete_vm_val"], "0xfff0ffff")
        self.assertEqual(by_expr["(arg0 ^ arg1)"]["concrete_vm_val"], "0xff00ffff")

        # Verifiziere Witness direkt gegen die echte VM-Semantik (zusaetzlicher Cross-Check)
        code = sx.load_bytecode_from_trace(LAB_DIR / "traces" / "bitwise_f0.trace")
        for p in bw["reachable_paths"]:
            w = tuple(p["witness"])
            val = sx.exec_concrete_vm(code, w)
            self.assertEqual(f"0x{val:x}", p["concrete_vm_val"])

    def test_03_opaque_fixture_prunes_3_unsat_branches(self) -> None:
        op = self.suite["opaque_dead_branch_fixture"]
        self.assertTrue(op["all_witnesses_verified"])
        self.assertEqual(op["reachable_count"], 2)
        self.assertEqual(op["pruned_count"], 3)
        self.assertEqual(
            {u["reason"] for u in op["pruned_paths"]},
            {"opaque_even_consec_prod", "opaque_taut_or_not", "contradiction_eq_eq"},
        )
        exprs = {p["simplified_expr"] for p in op["reachable_paths"]}
        self.assertEqual(exprs, {"(arg0 & arg1)", "(arg0 | arg1)"})
        self.assertIn("flowchart TD", op["mermaid"])
        self.assertIn("UNSAT", op["mermaid"])
        self.assertNotIn("<br/>", op["mermaid"])

    def test_04_sq_mod4_solver_errors_and_cli_json(self) -> None:
        # Quadratischer Rest mod 4 == 2 muss UNSAT sein
        sq = ml.BinOp("and", ml.BinOp("mul", ml.Arg(0), ml.Arg(0)), ml.Const(3))
        c, tag = sx._canonical_constraint(0, "eq", sq, ml.Const(2))
        self.assertEqual(tag, "opaque_sq_mod4_ne2")
        is_sat, w, reason = sx.check_sat_and_witness((c,), n_args=1)
        self.assertFalse(is_sat)
        self.assertIsNone(w)
        self.assertEqual(reason, "opaque_sq_mod4_ne2")

        # Unbekannter Opcode -> UnknownOpcodeError
        with self.assertRaises(sx.UnknownOpcodeError):
            sx.explore_bytecode(bytes([0xFE]), n_args=1, name="bad_op")

        # Endlosschleife -> StepLimitError
        inf_loop = bytes([sx.OP_JMP]) + struct.pack("<I", 0)
        with self.assertRaises(sx.StepLimitError):
            sx.explore_bytecode(inf_loop, n_args=1, name="inf_loop", max_steps_per_path=16)

        # CLI --json
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        proc = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--json"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        data = json.loads(proc.stdout)
        self.assertTrue(data["all_verified"])
        self.assertEqual(data["vm_bitwise_func"]["reachable_count"], 3)
        self.assertEqual(data["opaque_dead_branch_fixture"]["pruned_count"], 3)


if __name__ == "__main__":
    unittest.main()
