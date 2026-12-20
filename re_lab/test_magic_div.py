#!/usr/bin/env python3
"""Unit-Tests fuer re_lab/magic_div_and_const_pass.py."""

from __future__ import annotations

import json
from pathlib import Path
import random
import subprocess
import sys
import unittest

LAB_DIR = Path(__file__).resolve().parent
OUT_DIR = LAB_DIR / "out"
if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

import equiv_checker_smt2 as eq_smt  # noqa: E402
import magic_div_and_const_pass as mdiv  # noqa: E402


class TestMagicDivAndConstPass(unittest.TestCase):
    def test_01_ten_classic_magic_divisors_incl_add_shift(self) -> None:
        self.assertEqual(len(mdiv.CLASSIC_DIVISORS_32), 10)
        for d in mdiv.CLASSIC_DIVISORS_32:
            with self.subTest(d=d):
                fwd = mdiv.compute_magic_unsigned(d, bits=32)
                inv = mdiv.invert_magic_unsigned(
                    fwd["magic"],
                    fwd["shift"],
                    bits=32,
                    add_flag=fwd["add_flag"],
                    verify_samples=50000,
                )
                self.assertEqual(inv["status"], "resolved")
                self.assertEqual(inv["divisor"], d)
                self.assertTrue(inv["exact_all_2w"])
                self.assertGreaterEqual(inv["verified_vectors"], 50000)

                smt_text, smt_chk = mdiv.build_magic_div_smt2(
                    d, fwd["magic"], fwd["shift"], bits=32, add_flag=fwd["add_flag"]
                )
                self.assertTrue(smt_chk["valid"])
                self.assertEqual(smt_chk["logic"], "QF_BV")
                self.assertIn("(check-sat)", smt_text)

                if d == 7:
                    # Klassischer Add-Shift-Fall auf 32-Bit
                    self.assertTrue(fwd["add_flag"])
                    self.assertEqual(fwd["magic"], 0x24924925)
                    self.assertEqual(fwd["shift"], 2)

    def test_02_real_ir_recovery_fn04_and_cff_mix(self) -> None:
        expected_files = [
            ("fn04_mix_disk_params.ll", "%v25", "%v35"),
            ("win_fn04_from_trace.ll", "%v17", "%v25"),
            ("obf_cff_mix.ll", "%v16", "%v24"),
        ]
        for fname, div_reg, rem_reg in expected_files:
            with self.subTest(file=fname):
                res = mdiv.recover_magic_in_ll_file(OUT_DIR / fname, verify_samples=10000)
                self.assertEqual(res["finding_count"], 1)
                f = res["findings"][0]
                self.assertEqual(f["bits"], 64)
                self.assertEqual(f["magic"], 9223372047592194061)
                self.assertEqual(f["magic_hex"], "0x800000028000000d")
                self.assertEqual(f["shift_low"], 64)
                self.assertEqual(f["shift_high"], 31)
                self.assertEqual(f["total_shift"], 95)
                self.assertEqual(f["recovered_divisor"], 0xFFFFFFFB)
                self.assertEqual(f["dividend_reg"], div_reg)
                self.assertEqual(f["remainder_reg"], rem_reg)
                self.assertEqual(f["kind"], "urem")
                self.assertEqual(f["before_inst_count"], 8)
                self.assertEqual(f["after_inst_count"], 1)
                self.assertTrue(f["exact_all_2w"])
                self.assertTrue(f["smt2_valid"])
                self.assertGreaterEqual(f["verified_vectors"], 10000)

                # Expliziter 10.000-BV64-Stichprobentest gegen n % 0xFFFFFFFB
                rng = random.Random(420042)
                for _ in range(10000):
                    n = rng.getrandbits(64)
                    q = ((n * f["magic"]) >> 64) >> 31
                    rem = n - q * 0xFFFFFFFB
                    self.assertEqual(q, n // 0xFFFFFFFB)
                    self.assertEqual(rem, n % 0xFFFFFFFB)

    def test_03_constant_unfolding_and_negative_non_magic(self) -> None:
        u1 = mdiv.unfold_constant_expr("0x12345678 ^ 0x1669C943", bits=32, emit_smt2=True)
        self.assertEqual(u1["value_dec"], 0x45D9F3B)
        self.assertEqual(u1["folded_nodes"], 1)
        self.assertTrue(u1["smt2_check"]["valid"])

        u2 = mdiv.unfold_constant_expr("(0x22ECF9D + 0x32ECF9D) - (0x22ECF9D ^ 0x32ECF9D)", bits=32, emit_smt2=True)
        self.assertEqual(u2["value_dec"], 0x45D9F3A)
        self.assertTrue(u2["smt2_check"]["valid"])

        u3 = mdiv.unfold_constant_expr("rotl32(0x45D9F3B0, 4)", bits=32, emit_smt2=True)
        self.assertEqual(u3["value_dec"], 0x5D9F3B04)
        self.assertTrue(u3["smt2_check"]["valid"])

        # Negativtests: nicht-magic M -> unresolved
        for bad_m, bad_sh in ((0x12345678, 3), (0x1337BEEF, 5), (0xAAAAAAAA, 1)):
            with self.subTest(m=hex(bad_m), sh=bad_sh):
                neg = mdiv.invert_magic_unsigned(bad_m, bad_sh, bits=32, add_flag=False)
                self.assertEqual(neg["status"], "unresolved")
                self.assertIsNone(neg["divisor"])
                self.assertFalse(neg["exact_all_2w"])

    def test_04_cli_json_and_smt2(self) -> None:
        script = LAB_DIR / "magic_div_and_const_pass.py"

        p_bench = subprocess.run(
            [sys.executable, "-B", str(script), "--bench", "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        data = json.loads(p_bench.stdout)
        self.assertEqual(data["classic_resolved"], 10)
        self.assertEqual(data["ir_files_with_magic"], 3)
        self.assertEqual(data["non_magic_negative"]["status"], "unresolved")

        p_smt = subprocess.run(
            [
                sys.executable,
                "-B",
                str(script),
                "--invert-magic",
                "--magic",
                "0x800000028000000d",
                "--shift",
                "31",
                "--bits",
                "64",
                "--smt2",
            ],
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
        self.assertTrue(eq_smt.validate_smt2(smt_text)["valid"])

        p_scan = subprocess.run(
            [
                sys.executable,
                "-B",
                str(script),
                "--scan-ir",
                str(OUT_DIR / "obf_cff_mix.ll"),
                "--json",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        scan = json.loads(p_scan.stdout)
        self.assertEqual(scan["findings"][0]["recovered_divisor_hex"], "0xfffffffb")


if __name__ == "__main__":
    unittest.main()
