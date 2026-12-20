#!/usr/bin/env python3
"""Unit-Tests fuer re_lab/mba_trace_deobf.py und die erzeugten .ll-Dateien.

Rein Python-3-Stdlib (unittest), nutzt den strengen typisierten SSA-Validator
und IR-Interpreter aus test_x64_lifter.py (lesender Import). Prueft:
  1. obf_mba_bitwise_f0.ll & obf_cff_bitwise_f0.ll -> <=5 IR-Insn (and i32),
     bit-exakt gegen clean_bitwise(..., flag=0) auf 1.000 Zufallstupeln + Randwerten.
  2. obf_cff_mix.ll -> <=50 IR-Insn (37!), bit-exakt gegen clean_mix/fn04 auf
     1.000 Zufallstupeln (total >= free) + Randwerten (inkl. 0xb45b88f5).
  3. Reale Reduktionsmetriken (713 -> 4, 2.486 -> 37, >10^14 Tree-Knoten -> 351),
     obf_mba_mix Statistik sowie allgemeine MBA-/Opaque-Rewrite-Regeln.
"""

from __future__ import annotations

from pathlib import Path
import random
import sys
import unittest

LAB_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(LAB_DIR))

import mba_trace_deobf as md  # noqa: E402
import test_x64_lifter as txl  # noqa: E402


MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1


def ref_clean_bitwise_f0(a: int, b: int) -> int:
    return (a & b) & MASK32


class MbaTraceDeobfTests(unittest.TestCase):
    def test_01_mba_and_cff_bitwise_f0_collapse_and_1000_tuples(self) -> None:
        for fname, exp_func, orig_steps in (
            ("obf_mba_bitwise_f0.ll", "obf_mba_bitwise_f0", 34),
            ("obf_cff_bitwise_f0.ll", "obf_cff_bitwise_f0", 713),
        ):
            with self.subTest(file=fname):
                ll_text = (LAB_DIR / "out" / fname).read_text(encoding="utf-8")
                fn = txl.parse_llvm_ir(ll_text)
                txl.validate_typed_ssa(fn)
                self.assertEqual(fn.name, exp_func)
                self.assertEqual(fn.ret_ty, "i32")
                self.assertEqual(fn.params, [("i64", "%arg0"), ("i64", "%arg1")])
                ir_count = sum(1 for ln in ll_text.splitlines() if ln.startswith("  "))
                self.assertLessEqual(ir_count, 5, msg=f"{fname}: {ir_count} IR-Insn")
                self.assertIn("and i32", ll_text)
                self.assertIn(f"kollabiert von {orig_steps} Instruktionen", ll_text)
                for forbidden in ("xor i32", "sub i32", "add i32", "or i32", "mul i32"):
                    self.assertNotIn(forbidden, ll_text)

                self.assertEqual(txl.exec_llvm_ir(fn, (0xF0F0AA55, 0x0FF055AA)), 0x00F00000)
                cases = [
                    (0, 0),
                    (MASK64, MASK64),
                    (0xAAAAAAAA55555555, 0x55555555FFFFFFFF),
                    (0x123456789ABCDEF0, 0xFEDCBA9876543210),
                ]
                rng = random.Random(20261220)
                for _ in range(1000):
                    cases.append((rng.getrandbits(64), rng.getrandbits(64)))
                for a, b in cases:
                    self.assertEqual(txl.exec_llvm_ir(fn, (a, b)), ref_clean_bitwise_f0(a, b))

    def test_02_cff_mix_collapse_and_1000_tuples(self) -> None:
        ll_text = (LAB_DIR / "out" / "obf_cff_mix.ll").read_text(encoding="utf-8")
        ref_trace_ll = (LAB_DIR / "out" / "win_fn04_from_trace.ll").read_text(encoding="utf-8")

        fn = txl.parse_llvm_ir(ll_text)
        ref_fn = txl.parse_llvm_ir(ref_trace_ll)
        txl.validate_typed_ssa(fn)
        txl.validate_typed_ssa(ref_fn)

        self.assertEqual(fn.name, "obf_cff_mix")
        self.assertEqual(fn.ret_ty, "i32")
        self.assertEqual(fn.params, [("i64", "%arg0"), ("i64", "%arg1"), ("i64", "%arg2")])
        self.assertIn("arg0 >= arg1", ll_text)
        self.assertIn("kollabiert von 2486 Instruktionen", ll_text)
        self.assertIn("mul i128", ll_text)
        ir_count = sum(1 for ln in ll_text.splitlines() if ln.startswith("  "))
        self.assertLessEqual(ir_count, 50, msg=f"obf_cff_mix.ll: {ir_count} IR-Insn")

        self.assertEqual(txl.exec_llvm_ir(fn, (511033999360, 497145589760, 0x12345678)), 0xB45B88F5)
        cases = [
            (0, 0, 0),
            (1, 0, 0),
            (MASK64, 0, MASK64),
            (MASK64, MASK64, 0x123456789ABCDEF0),
            (0x8000000000000000, 0x7FFFFFFFFFFFFFFF, 0xFFFFFFFF00000000),
        ]
        rng = random.Random(133737)
        for _ in range(1000):
            x = rng.getrandbits(64)
            y = rng.getrandbits(64)
            total, free = (x, y) if x >= y else (y, x)
            cases.append((total, free, rng.getrandbits(64)))
        for total, free, fs_id in cases:
            got = txl.exec_llvm_ir(fn, (total, free, fs_id))
            self.assertEqual(got, txl.ref_fn04(total, free, fs_id))
            self.assertEqual(got, txl.exec_llvm_ir(ref_fn, (total, free, fs_id)))

    def test_03_suite_metrics_and_general_rewrite_rules(self) -> None:
        summaries = md.run_default_suite(write_outputs=False)
        by_name = {s["function"]: s for s in summaries}
        self.assertEqual(set(by_name), {"obf_mba_bitwise_f0", "obf_cff_bitwise_f0", "obf_cff_mix", "obf_mba_mix"})
        for s in summaries:
            self.assertTrue(s["match"], msg=s["function"])

        self.assertEqual(by_name["obf_mba_bitwise_f0"]["ir_insts"], 4)
        self.assertEqual(by_name["obf_cff_bitwise_f0"]["t_prime_steps"], 713)
        self.assertEqual(by_name["obf_cff_bitwise_f0"]["ir_insts"], 4)
        self.assertEqual(by_name["obf_cff_mix"]["t_prime_steps"], 2486)
        self.assertGreater(by_name["obf_cff_mix"]["raw_tree_nodes"], 10**12)
        self.assertEqual(by_name["obf_cff_mix"]["simp_tree_nodes"], 351)
        self.assertEqual(by_name["obf_cff_mix"]["ir_insts"], 37)
        self.assertEqual(by_name["obf_mba_mix"]["t_prime_steps"], 676)
        self.assertLessEqual(by_name["obf_mba_mix"]["ir_insts"], 45)

        # Allgemeine Rewrite-Regeln (unabhaengig von Funktionsnamen/Konstanten)
        a = md.Arg(32, 0)
        b = md.Arg(32, 1)
        # a + (~b + 1) -> a - b
        e1, _ = md.simplify_expr(md.BinOp(32, "add", a, md.BinOp(32, "add", md.Not(32, b), md.Const(32, 1))))
        self.assertEqual(e1, md.BinOp(32, "sub", a, b))
        # a ^ (~a & b) -> a | b
        e2, _ = md.simplify_expr(md.BinOp(32, "xor", a, md.BinOp(32, "and", md.Not(32, a), b)))
        self.assertEqual(e2, md.BinOp(32, "or", a, b))
        # 2*a - a -> a
        e3, _ = md.simplify_expr(md.BinOp(32, "sub", md.BinOp(32, "add", a, a), a))
        self.assertEqual(e3, a)
        # (a * (a + 1)) & 1 -> 0
        e4, _ = md.simplify_expr(md.BinOp(32, "and", md.BinOp(32, "mul", a, md.BinOp(32, "add", a, md.Const(32, 1))), md.Const(32, 1)))
        self.assertEqual(e4, md.Const(32, 0))
        # ((a * a) & 3) == 2 -> False
        self.assertTrue(md._is_square_mod4_ne2(md.BinOp(32, "and", md.BinOp(32, "mul", a, a), md.Const(32, 3)), md.Const(32, 2)))


if __name__ == "__main__":
    unittest.main()
