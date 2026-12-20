#!/usr/bin/env python3
"""Unit-Tests fuer re_lab/trace_loop_reroller.py."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

LAB_DIR = Path(__file__).resolve().parent
OUT_DIR = LAB_DIR / "out"
TRACES_DIR = LAB_DIR / "traces"
SCRIPT = LAB_DIR / "trace_loop_reroller.py"


def _snap_dir(root: Path) -> dict[str, tuple[int, int]]:
    snap: dict[str, tuple[int, int]] = {}
    for p in sorted(root.rglob("*")):
        if p.is_file():
            st = p.stat()
            snap[str(p.relative_to(root))] = (st.st_size, st.st_mtime_ns)
    return snap


class TestTraceLoopReroller(unittest.TestCase):
    def test_01_all_targets_generalization_and_no_out_writes(self) -> None:
        before = _snap_dir(OUT_DIR)
        proc = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--target", "all", "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        after = _snap_dir(OUT_DIR)
        self.assertEqual(before, after, "trace_loop_reroller.py darf nichts nach re_lab/out/ schreiben!")

        data = json.loads(proc.stdout)
        self.assertEqual(data["schema"], "re_lab.trace_loop_reroller.v1")
        s = data["summary"]
        self.assertEqual(s["rerolled_count"], 2)
        self.assertTrue(s["all_rerolled"])
        self.assertTrue(s["all_gcc_ok"])
        self.assertTrue(s["all_generalization_ok"])
        self.assertTrue(s["negative_zero_loops"])

        by_fn = {r["func"]: r for r in data["results"]}

        # 1) fn02_hash_hwid_param (gezaehlte Schleife i < len, N=14)
        f2 = by_fn["rerolled_fn02_hash"]
        self.assertEqual(f2["trip_count"], 14)
        self.assertEqual(f2["flat_loop_steps"], 196)
        self.assertEqual(f2["body_x64_insns"], 14)
        self.assertEqual(f2["induction_vars"], {"rdx": 1})
        self.assertEqual(f2["phi_regs"], ["rdx", "rsi"])
        self.assertEqual(f2["exit_condition"], "cmp jb")
        self.assertIn("phi i64", f2["ir_text"])
        self.assertIn("loop.hdr:", f2["ir_text"])
        self.assertIn("loop.body:", f2["ir_text"])
        self.assertIn("loop.exit:", f2["ir_text"])
        self.assertIn("llvm.fshl.i64", f2["ir_text"])
        self.assertEqual(f2["preheader_guards"][0]["early_ret"], "0xdead0000beef")
        self.assertEqual(f2["preheader_guards"][1]["early_ret"], "0xdead0000beef")
        self.assertEqual(f2["verify"]["lengths_tested"], [0, 1, 3, 7, 13, 14, 16, 32, 64])
        self.assertTrue(f2["verify"]["generalization_ok"])

        # 2) demo_hash_fnv1a (nullterminierte Byte-Schleife *ptr != 0, N=13)
        fv = by_fn["rerolled_demo_fnv1a"]
        self.assertEqual(fv["trip_count"], 13)
        self.assertEqual(fv["flat_loop_steps"], 91)
        self.assertEqual(fv["body_x64_insns"], 7)
        self.assertEqual(fv["induction_vars"], {"rcx": 1})
        self.assertEqual(fv["phi_regs"], ["rax", "rcx", "rdx"])
        self.assertEqual(fv["exit_condition"], "test jne")
        self.assertIn("phi i64", fv["ir_text"])
        self.assertIn("load i8", fv["ir_text"])
        self.assertEqual(fv["preheader_guards"][0]["early_ret"], "0x0")
        self.assertEqual(fv["preheader_guards"][1]["early_ret"], "0x811c9dc5")
        self.assertEqual(fv["verify"]["lengths_tested"], [0, 1, 3, 7, 13, 16, 32, 64])
        self.assertTrue(fv["verify"]["generalization_ok"])

        # Negativfall: win_fn04_x64.trace ist schleifenfrei
        neg = data["negative_loopless"]
        self.assertEqual(neg["status"], "no_loop")
        self.assertEqual(neg["loops_detected"], 0)
        self.assertEqual(neg["total_trace_steps"], 42)

    def test_02_cli_trace_mode_and_out_dir(self) -> None:
        # Einzel-Trace negativ (fn04)
        p_neg = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--trace", str(TRACES_DIR / "win_fn04_x64.trace"), "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        d_neg = json.loads(p_neg.stdout)
        self.assertEqual(d_neg["status"], "no_loop")
        self.assertEqual(d_neg["loops_detected"], 0)

        # Persistenz in --out-dir <TempDir>
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            subprocess.run(
                [sys.executable, "-B", str(SCRIPT), "--target", "all", "--out-dir", str(td_path), "--json"],
                capture_output=True,
                text=True,
                check=True,
            )
            for fname in (
                "rerolled_fn02_hash.ll",
                "rerolled_fn02_hash.c",
                "rerolled_demo_fnv1a.ll",
                "rerolled_demo_fnv1a.c",
            ):
                self.assertTrue((td_path / fname).is_file(), f"Fehlt: {fname}")


if __name__ == "__main__":
    unittest.main()
