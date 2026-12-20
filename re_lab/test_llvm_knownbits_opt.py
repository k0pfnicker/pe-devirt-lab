#!/usr/bin/env python3
"""Unit-Tests fuer `re_lab/llvm_knownbits_optimizer.py` (KnownBits, Interval, SCCP & Z3)."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import unittest

LAB_DIR = Path(__file__).resolve().parent
OPT_SCRIPT = LAB_DIR / "llvm_knownbits_optimizer.py"
OUT_DIR = LAB_DIR / "out"

if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

import llvm_knownbits_optimizer as opt  # noqa: E402


def _all_concrete_4bit(kb: opt.KnownBits) -> list[int]:
    """Liefert alle konkreten 4-Bit-Werte, die zu `kb` konsistent sind."""
    return [
        v for v in range(16)
        if (v & kb.known_zero) == 0 and (v & kb.known_one) == kb.known_one
    ]


def _all_valid_4bit_kbs() -> list[opt.KnownBits]:
    """Erzeugt alle `3^4 = 81` gueltigen 4-Bit-`KnownBits`-Zustaende."""
    res: list[opt.KnownBits] = []
    for code in range(81):
        kz = 0
        ko = 0
        tmp = code
        for bit in range(4):
            d = tmp % 3
            tmp //= 3
            if d == 1:
                kz |= 1 << bit
            elif d == 2:
                ko |= 1 << bit
        res.append(opt.KnownBits(4, kz, ko))
    return res


class TestLlvmKnownBitsOptimizer(unittest.TestCase):
    """Prueft Domaenen-Invarianten, CLI-Fallbacks, Rewrites und Z3-Soundness."""

    def test_no_venv_fallback(self) -> None:
        """`--no-venv` liefert unter System-Python ohne Z3 sauberes JSON und Exit 0."""
        proc = subprocess.run(
            [sys.executable, "-B", str(OPT_SCRIPT), "--bench", "--json", "--no-venv"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertIn(data["status"], ("unavailable", "ok"))
        if data["status"] == "unavailable":
            self.assertEqual(data["reason"], "z3_not_installed")

    def test_invalid_domain_states_rejected(self) -> None:
        """Konflikte in `KnownBits` und invertierte `Interval`-Grenzen werfen `ValueError`."""
        with self.assertRaises(ValueError):
            opt.KnownBits(8, 0x04, 0x04)
        with self.assertRaises(ValueError):
            opt.Interval(8, 20, 10, -128, 127)
        with self.assertRaises(ValueError):
            opt.Interval(8, 0, 255, 5, -5)

    def test_exhaustive_4bit_transfer_soundness(self) -> None:
        """Prueft alle Transferfunktionen erschoepfend ueber ausgewaehlte 4-Bit-`KnownBits`-Paare."""
        kbs = _all_valid_4bit_kbs()
        # Repraesentative Teilmenge (27x27 = 729 Paare inkl. Top, Konstanten, Halbmasken)
        sample = [kbs[i] for i in range(0, 81, 3)] + [
            opt.KnownBits.const(4, 0),
            opt.KnownBits.const(4, 7),
            opt.KnownBits.const(4, 15),
            opt.KnownBits(4, 0b1100, 0b0001),
            opt.KnownBits(4, 0b0001, 0b1000),
        ]
        avs = [opt.AbsVal.from_parts(kb, opt.Interval.top(4)) for kb in sample]
        ops = {
            "and": lambda a, b: (a & b) & 0xF,
            "or": lambda a, b: (a | b) & 0xF,
            "xor": lambda a, b: (a ^ b) & 0xF,
            "add": lambda a, b: (a + b) & 0xF,
            "sub": lambda a, b: (a - b) & 0xF,
            "mul": lambda a, b: (a * b) & 0xF,
            "shl": lambda a, b: 0 if b >= 4 else ((a << b) & 0xF),
            "lshr": lambda a, b: 0 if b >= 4 else (a >> b),
            "ashr": lambda a, b: (opt._to_s(a, 4) >> min(b, 3)) & 0xF,
            "urem": lambda a, b: a if b == 0 else (a % b),
        }
        for av_a in avs:
            cs_a = _all_concrete_4bit(av_a.kb)
            for av_b in avs:
                cs_b = _all_concrete_4bit(av_b.kb)
                for op_name, conc_fn in ops.items():
                    out = opt.transfer_binop(op_name, av_a, av_b)
                    self.assertEqual(out.kb.known_zero & out.kb.known_one, 0)
                    for ca in cs_a:
                        for cb in cs_b:
                            cv = conc_fn(ca, cb)
                            sv = opt._to_s(cv, 4)
                            self.assertEqual(cv & out.kb.known_zero, 0, f"{op_name} {ca} {cb} -> {cv}")
                            self.assertEqual(cv & out.kb.known_one, out.kb.known_one, f"{op_name} {ca} {cb} -> {cv}")
                            self.assertTrue(out.iv.u_lo <= cv <= out.iv.u_hi, f"{op_name} u {ca} {cb} -> {cv}")
                            self.assertTrue(out.iv.s_lo <= sv <= out.iv.s_hi, f"{op_name} s {ca} {cb} -> {sv}")

        # Zext 4->8 und Trunc 8->4 gegen konkrete Werte pruefen
        for av_a in avs:
            z_out = opt.transfer_cast("zext", av_a, 8)
            for ca in _all_concrete_4bit(av_a.kb):
                self.assertEqual(ca & z_out.kb.known_zero, 0)
                self.assertEqual(ca & z_out.kb.known_one, z_out.kb.known_one)
                self.assertTrue(z_out.iv.u_lo <= ca <= z_out.iv.u_hi)
            t_out = opt.transfer_cast("trunc", z_out, 4)
            for ca in _all_concrete_4bit(av_a.kb):
                self.assertEqual(ca & t_out.kb.known_zero, 0)
                self.assertEqual(ca & t_out.kb.known_one, t_out.kb.known_one)

    def test_bench_json_all_unsat_and_negative_rejected(self) -> None:
        """Vollstaendiger `--bench --json`-Lauf beweist alle Rewrites und lehnt unsounde ab."""
        proc = subprocess.run(
            [sys.executable, "-B", str(OPT_SCRIPT), "--bench", "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        rep = json.loads(proc.stdout)
        self.assertEqual(rep["status"], "ok")
        self.assertTrue(rep["all_ok"])
        self.assertIsNone(rep["live_enc_vm_error"])
        self.assertEqual(rep["case_count"], 11)
        self.assertEqual(rep["total_dead_blocks_removed"], 3)
        self.assertGreaterEqual(rep["total_rewrites"], 40)

        by_label = {r["label"]: r for r in rep["results"]}
        for row in rep["results"]:
            self.assertTrue(row["ok"], row["label"])
            self.assertTrue(row["z3_equivalence"]["unsat"], row["label"])
            self.assertTrue(row["z3_abstract_soundness"]["unsat"], row["label"])
            self.assertTrue(row["z3_all_rounds_unsat"], row["label"])

        self.assertEqual(by_label["re_lab/out/win_fn04_from_trace.ll"]["stats"]["partial_redundant_and_bits"], 16)
        self.assertEqual(by_label["re_lab/out/obf_cff_mix.ll"]["stats"]["partial_redundant_and_bits"], 0)
        self.assertEqual(by_label["synth_redundant_masks"]["stats"]["insts_after"], 7)
        self.assertEqual(by_label["synth_sccp_interval_branch"]["stats"]["dead_blocks_removed"], 1)
        self.assertEqual(by_label["synth_urem_and_signed_interval"]["stats"]["dead_blocks_removed"], 1)
        self.assertEqual(by_label["synth_ashr_sign_and_select"]["stats"]["dead_blocks_removed"], 1)
        self.assertIn("narrow_or_mask", by_label["synth_redundant_masks"]["stats"]["rule_counts"])
        self.assertIn("phi_collapse", by_label["synth_sccp_interval_branch"]["stats"]["rule_counts"])

        neg = rep["negative_tests"]
        self.assertTrue(neg["passed"])
        self.assertEqual(neg["unsound_mask_drop"]["z3_status"], "sat")
        self.assertTrue(neg["unsound_mask_drop"]["rejected_as_sat"])
        self.assertEqual(neg["unsound_mask_drop"]["counterexample"]["before"], "0x0")
        self.assertEqual(neg["unsound_mask_drop"]["counterexample"]["after"], "0x100")
        self.assertEqual(neg["unsound_transfer_claim"]["z3_status"], "sat")
        self.assertTrue(neg["unsound_transfer_claim"]["rejected_as_sat"])

    def test_single_ir_cli_mode(self) -> None:
        """`--ir` funktioniert auf realen ein- und mehrblockigen Dateien aus `re_lab/out/`."""
        for fname, exp_delta in (("win_fn04_from_trace.ll", 1), ("toy_vm_x64_bitwise_merged.ll", 0)):
            proc = subprocess.run(
                [sys.executable, "-B", str(OPT_SCRIPT), "--ir", str(OUT_DIR / fname), "--json"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            res = json.loads(proc.stdout)
            self.assertTrue(res["ok"])
            self.assertTrue(res["z3_equivalence"]["unsat"])
            self.assertTrue(res["z3_abstract_soundness"]["unsat"])
            self.assertEqual(res["stats"]["insts_delta"], exp_delta)


if __name__ == "__main__":
    unittest.main()
