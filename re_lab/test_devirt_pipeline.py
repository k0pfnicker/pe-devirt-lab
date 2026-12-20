#!/usr/bin/env python3
"""Unit-Tests fuer re_lab/devirt_pipeline.py (einheitliche End-to-End CLI-Pipeline)."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

LAB_DIR = Path(__file__).resolve().parent
OUT_DIR = LAB_DIR / "out"
SCRIPT = LAB_DIR / "devirt_pipeline.py"

if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

import devirt_pipeline as dp  # noqa: E402
import equiv_checker_smt2 as eq  # noqa: E402


def _snapshot_dir(root: Path) -> dict[str, tuple[int, int]]:
    snap: dict[str, tuple[int, int]] = {}
    for p in sorted(root.rglob("*")):
        if p.is_file():
            st = p.stat()
            snap[str(p.relative_to(root))] = (st.st_size, st.st_mtime_ns)
    return snap


class TestDevirtPipeline(unittest.TestCase):
    def test_01_all_targets_and_no_writes_to_re_lab_out(self) -> None:
        before = _snapshot_dir(OUT_DIR)
        proc = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--target", "all", "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        after = _snapshot_dir(OUT_DIR)
        self.assertEqual(before, after, "devirt_pipeline.py darf nichts nach re_lab/out/ schreiben!")

        data = json.loads(proc.stdout)
        self.assertEqual(data["schema"], "re_lab.devirt_pipeline.v1")
        self.assertIsNone(data["persisted_out_dir"])
        s = data["summary"]
        self.assertEqual(s["function_count"], 8)
        self.assertEqual(s["total_x64_steps"], 21550)
        self.assertEqual(s["total_ir_before"], 112)
        self.assertEqual(s["total_ir_after"], 111)
        self.assertEqual(s["total_c_body_lines"], 40)
        self.assertEqual(s["total_magic_div_hits"], 1)
        self.assertTrue(s["all_match_trace"])
        self.assertTrue(s["all_ast_eq_spec"])
        self.assertTrue(s["all_smt2_valid"])
        self.assertTrue(s["all_gcc_ok"])
        self.assertTrue(s["all_parity_ok"])
        self.assertTrue(s["all_cross_vm_ok"])

        for k, v in data["cross_vm_equiv"].items():
            self.assertTrue(v, f"Cross-VM-Check fehlgeschlagen: {k}={v}")

        by_func = {r["func"]: r for r in data["rows"]}
        mix_row = by_func["obf_cff_mix"]
        self.assertEqual(mix_row["magic_div_hits"], 1)
        self.assertEqual(mix_row["magic_divisors"], ["0xfffffffb"])
        self.assertEqual((mix_row["ir_before"], mix_row["ir_after"]), (37, 36))

    def test_02_out_dir_persistence_and_smt2_validation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            proc = subprocess.run(
                [sys.executable, "-B", str(SCRIPT), "--target", "obf-cff", "--out-dir", str(td_path), "--json"],
                capture_output=True,
                text=True,
                check=True,
            )
            data = json.loads(proc.stdout)
            self.assertEqual(data["summary"]["function_count"], 2)
            self.assertTrue(data["summary"]["all_gcc_ok"])
            self.assertTrue(data["summary"]["all_parity_ok"])
            self.assertEqual(data["summary"]["total_magic_div_hits"], 1)

            for r in data["rows"]:
                self.assertTrue(Path(r["ll_path"]).is_file())
                self.assertTrue(Path(r["c_path"]).is_file())
                smt_p = Path(r["smt2_path"])
                self.assertTrue(smt_p.is_file())
                smt_txt = smt_p.read_text(encoding="utf-8")
                self.assertEqual(smt_txt.count("("), smt_txt.count(")"))
                chk = eq.validate_smt2(smt_txt)
                self.assertTrue(chk["valid"])
                self.assertEqual(chk["logic"], "QF_BV")

    def test_03_single_target_reg_vm_and_table_mode(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--target", "reg-vm"],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("reg-vm/toy_reg_vm_x64_pure_mix", proc.stdout)
        self.assertIn("reg-vm/toy_reg_vm_x64_bitwise_merged", proc.stdout)
        self.assertIn("CrossVM=True", proc.stdout)
        self.assertIn("Parity=True", proc.stdout)


if __name__ == "__main__":
    unittest.main()
