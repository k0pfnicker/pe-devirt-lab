#!/usr/bin/env python3
"""Unit-Tests fuer re_lab/equiv_checker_smt2.py (formale Aequivalenz & SMT-LIB2 QF_BV).

Rein Python-3-Standardbibliothek (unittest), keine externen Pakete, kein z3 erforderlich.
Prueft:
  1. Alle 6 strukturellen AST-Normalform-Beweise (vollstaendig fuer alle 2^W Eingaben).
  2. Exakte Truth-Table-/Bit-Slice-Beweise (bitwise_func, obf_cff_bitwise_merged,
     toy_vm_x64_bitwise_merged, obf_cff_bitwise_f0), erschoepfende 16-/8-Bit-Checks
     (65.536 Paare) + 10.000 32/64-Bit-Zufallstupel inkl. 10 MBA-/Opaque-Identitaeten.
  3. Negativ-Tests: absichtlich mutierte Implementierung -> COUNTEREXAMPLE_FOUND mit
     echtem Gegenbeispiel; fehlerhafte SMT-LIB2-Datei (Klammer-/Sort-Fehler) -> ValueError.
  4. Validitaet & Reproduzierbarkeit aller 5 exportierten re_lab/out/proofs/*.smt2 + CLI --json.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

LAB_DIR = Path(__file__).resolve().parent
PROOFS_DIR = LAB_DIR / "out" / "proofs"
SCRIPT = LAB_DIR / "equiv_checker_smt2.py"

if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

import equiv_checker_smt2 as eq  # noqa: E402

EXPECTED_SMT2 = (
    "bitwise_merged_equiv.smt2",
    "cff_mix_vs_fn04.smt2",
    "mba_identities.smt2",
    "obf_cff_bitwise_f0_equiv.smt2",
    "pure_mix_equiv.smt2",
)


class EquivCheckerSmt2Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.res = eq.run_all_proofs(write_smt2=False)

    def test_01_all_proof_classes_and_structural_equality(self) -> None:
        self.assertTrue(self.res["all_proven"])
        for name, ok in self.res["structural_proofs"].items():
            self.assertTrue(ok, msg=f"Struktureller Beweis fehlgeschlagen: {name}")
        self.assertEqual(len(self.res["structural_proofs"]), 6)

        for chk in self.res["checks"]:
            self.assertEqual(chk["status"], "PROVEN_EQUIV", msg=chk)
        self.assertGreaterEqual(self.res["checks"][0]["checked_vectors"], 75536)
        self.assertEqual(self.res["checks"][1]["checked_vectors"], 774)
        self.assertEqual(self.res["checks"][4]["checked_vectors"], 75536)
        self.assertEqual(self.res["checks"][5]["checked_vectors"], 75536)

        self.assertEqual(len(self.res["mba_identities"]), 10)
        for m in self.res["mba_identities"]:
            self.assertEqual(m["bv8_status"], "PROVEN_EQUIV", msg=m)
            self.assertEqual(m["bv8_vectors"], 65536)
            self.assertEqual(m["bv32_status"], "PROVEN_EQUIV", msg=m)
            self.assertEqual(m["bv32_vectors"], 10000)

    def test_02_exported_smt2_files_valid_and_balanced(self) -> None:
        files = sorted(p.name for p in PROOFS_DIR.glob("*.smt2"))
        self.assertTrue(set(EXPECTED_SMT2).issubset(files), msg=f"Fehlende SMT2-Dateien: {set(EXPECTED_SMT2) - set(files)}")
        for fname in files:
            txt = (PROOFS_DIR / fname).read_text(encoding="utf-8")
            info = eq.validate_smt2(txt)
            self.assertTrue(info["valid"])
            self.assertEqual(info["logic"], "QF_BV")
            self.assertGreaterEqual(info["assertions"], 1)
            self.assertIn("(check-sat)", txt)
            self.assertIn("(set-info :status unsat)", txt)

        # Spezifische Pfadbedingung in cff_mix_vs_fn04.smt2
        f4_txt = (PROOFS_DIR / "cff_mix_vs_fn04.smt2").read_text(encoding="utf-8")
        self.assertIn("(assert (bvuge arg0 arg1))", f4_txt)

    def test_03_negative_counterexample_and_smt2_validator_errors(self) -> None:
        # Absichtlich mutiertes pure_mix (+1 am Ende) -> COUNTEREXAMPLE_FOUND!
        spec = eq.ir_func_to_sym(eq._load_ir("pure_mix"), {"arg0": eq.SymUn("trunc", 32, eq.SymVar("arg0", 64))})
        mut_ll = (LAB_DIR / "out" / "toy_vm_x64_pure_mix.ll").read_text(encoding="utf-8").replace("2654435769", "2654435770")
        mut_impl = eq.ir_func_to_sym(eq.ir2c.parse_llvm_ir(mut_ll))
        self.assertNotEqual(spec, mut_impl)
        chk = eq.check_counterexample(spec, mut_impl, [{"arg0": 0x12345678}], "mutated_pure_mix")
        self.assertEqual(chk["status"], "COUNTEREXAMPLE_FOUND")
        self.assertEqual(chk["spec_val"], "0x971dd791")
        self.assertEqual(chk["impl_val"], "0x971dd792")

        # Absichtlich mutiertes bitwise_merged (xor -> and im else-Zweig) -> Gegenbeispiel bei flag=2
        bw_spec = eq.ir_func_to_sym(eq._load_ir("obf_cff_bitwise_merged"))
        bw_mut_ll = (LAB_DIR / "out" / "toy_vm_x64_bitwise_merged.ll").read_text(encoding="utf-8").replace("xor i32", "and i32")
        bw_mut = eq.ir_func_to_sym(eq.ir2c.parse_llvm_ir(bw_mut_ll))
        bw_chk = eq.check_counterexample(
            bw_spec,
            bw_mut,
            [{"arg0": 0xF0F0AA55, "arg1": 0x0FF055AA, "arg2": f} for f in (0, 1, 2)],
            "mutated_bitwise",
        )
        self.assertEqual(bw_chk["status"], "COUNTEREXAMPLE_FOUND")
        self.assertEqual(bw_chk["counterexample"]["arg2"], "0x2")

        # Fehlerhafte SMT-LIB2-Eingaben muessen laut abgelehnt werden
        with self.assertRaises(ValueError):
            eq.validate_smt2("(set-logic QF_BV)\n(assert true\n(check-sat)\n")  # offene Klammer
        with self.assertRaises(ValueError):
            eq.validate_smt2("(set-logic QF_BV)\n(declare-const x (_ BitVec 32))\n(declare-const y (_ BitVec 64))\n(assert (= x y))\n(check-sat)\n")  # Sort-Mismatch
        with self.assertRaises(ValueError):
            eq.validate_smt2("(set-logic QF_BV)\n(assert (= undef_sym #x00000000))\n(check-sat)\n")  # undeklariert

    def test_04_cli_json_and_temp_export(self) -> None:
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        with tempfile.TemporaryDirectory(prefix="test_equiv_smt2_") as td_s:
            proc = subprocess.run(
                [sys.executable, "-B", str(SCRIPT), "--out-dir", td_s, "--json"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            info = json.loads(proc.stdout)
            self.assertTrue(info["all_proven"])
            self.assertEqual(len(info["smt2_files"]), 5)
            for fname in EXPECTED_SMT2:
                gen = (Path(td_s) / fname).read_text(encoding="utf-8")
                orig = (PROOFS_DIR / fname).read_text(encoding="utf-8")
                self.assertEqual(gen, orig)


if __name__ == "__main__":
    unittest.main()
