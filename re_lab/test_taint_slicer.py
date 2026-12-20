#!/usr/bin/env python3
"""unittest-Suite fuer re_lab/win_pe_taint_slicer.py (nur Python-3-Stdlib)."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SLICER = HERE / "win_pe_taint_slicer.py"
TRACES = HERE / "traces"

TARGET_TRACES = [
    "win_fn04_x64.trace",
    "win_fn02_x64.trace",
    "obf_clean_bitwise_f0.trace",
    "obf_mba_bitwise_f0.trace",
    "obf_cff_bitwise_f0.trace",
    "obf_clean_mix.trace",
    "obf_mba_mix.trace",
]


def _load_slicer():
    spec = importlib.util.spec_from_file_location("win_pe_taint_slicer", str(SLICER))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ts = _load_slicer()


class TestTaintSlicer(unittest.TestCase):
    def test_all_7_traces_slice_cleanly_with_zero_violations(self) -> None:
        results = {}
        for name in TARGET_TRACES:
            path = TRACES / name
            with self.subTest(trace=name):
                rep = ts.slice_trace(str(path), target_reg="rax")
                self.assertEqual(rep["soundness_violations"], 0)
                self.assertGreater(rep["total_insns"], 0)
                self.assertGreater(rep["sliced_insns"], 0)
                self.assertEqual(
                    rep["sliced_insns"] + rep["removed_insns"],
                    rep["total_insns"],
                )
                results[name] = rep

        # CFF-Trace muss massiv schrumpfen (713 -> 36, > 90 % Reduktion)
        cff = results["obf_cff_bitwise_f0.trace"]
        self.assertEqual(cff["total_insns"], 713)
        self.assertEqual(cff["sliced_insns"], 36)
        self.assertGreater(cff["reduction_pct"], 90.0)
        self.assertEqual(cff["input_live_regs"], ["rcx", "rdx"])
        self.assertEqual(cff["final_target_value"], "0xf00000")

        # clean_bitwise_f0 behaelt 100 % der Arithmetik (nur test/je/ret entfernt)
        cb = results["obf_clean_bitwise_f0.trace"]
        self.assertEqual(cb["total_insns"], 5)
        self.assertEqual(cb["sliced_insns"], 2)
        self.assertEqual(cb["category_breakdown"]["Arithmetic/Logic"]["kept"], 1)
        self.assertEqual(cb["category_breakdown"]["Arithmetic/Logic"]["total"], 1)
        self.assertEqual(cb["category_breakdown"]["Stack/Mem-Move"]["kept"], 1)
        self.assertEqual(cb["category_breakdown"]["Stack/Mem-Move"]["total"], 1)
        self.assertEqual(cb["category_breakdown"]["Control/Branch"]["kept"], 0)

        # clean_mix / win_fn04 sind branchless und verlieren nur 4 tote/Kontroll-Befehle
        for nm in ("win_fn04_x64.trace", "obf_clean_mix.trace"):
            r = results[nm]
            self.assertEqual(r["total_insns"], 42)
            self.assertEqual(r["sliced_insns"], 38)
            self.assertEqual(r["category_breakdown"]["Arithmetic/Logic"]["kept"], 25)
            self.assertEqual(r["input_live_regs"], ["r8", "rcx", "rdx"])
            self.assertEqual(r["final_target_value"], "0xb45b88f5")

        # fn02 verfolgt exakt alle 14 Byte des HWID-Strings rueckwaerts bis zum Eingang
        f2 = results["win_fn02_x64.trace"]
        self.assertEqual(f2["total_insns"], 229)
        self.assertEqual(f2["sliced_insns"], 186)
        self.assertEqual(f2["input_live_mem_bytes"], 14)
        self.assertEqual(f2["input_live_regs"], ["rcx", "rdx"])
        self.assertEqual(f2["final_target_value"], "0x45e11f44aba47ae8")

    def test_removed_instructions_never_touch_live_sets(self) -> None:
        """Unabhaengige Soundness-Gegenprobe fuer alle 7 Traces."""
        for name in TARGET_TRACES:
            path = str(TRACES / name)
            _meta, insns = ts.parse_trace(path)
            rep = ts.slice_trace(path, target_reg="rax")
            kept_steps = {s["step"] for s in rep["slice"]}
            live_r = {"rax"}
            live_m: set[int] = set()
            for idx in range(len(insns) - 1, -1, -1):
                ins = insns[idx]
                if idx == len(insns) - 1 and ins["mnemonic"] == "ret":
                    self.assertNotIn(idx, kept_steps)
                    continue
                def_r, def_m, use_r, use_m = ts.insn_effects(ins, include_frame_regs=False)
                if idx in kept_steps:
                    self.assertTrue(bool((def_r & live_r) or (def_m & live_m)))
                    dst_tok = ins["ops"][0] if ins["ops"] else ""
                    partial = ins["mnemonic"] in {
                        "mov", "add", "sub", "and", "or", "xor", "not", "neg",
                        "inc", "dec", "shl", "shr", "rol", "ror",
                    } and (ts.reg_width(dst_tok) in {1, 2})
                    if not partial:
                        live_r -= def_r
                    live_m -= def_m
                    live_r |= use_r
                    live_m |= use_m
                else:
                    self.assertFalse(def_r & live_r, f"{name} step {idx}: {ins['disasm']} hit {def_r & live_r}")
                    self.assertFalse(def_m & live_m, f"{name} step {idx}: {ins['disasm']} hit mem")

    def test_include_frame_regs_and_cli_json(self) -> None:
        path = str(TRACES / "obf_cff_bitwise_f0.trace")
        raw = subprocess.check_output(
            [str(SLICER), "--trace", path, "--target-reg", "rax", "--json", "--show-slice"],
            text=True,
        )
        rep = json.loads(raw)
        self.assertEqual(rep["total_insns"], 713)
        self.assertEqual(rep["sliced_insns"], 36)
        self.assertEqual(len(rep["slice"]), 36)
        self.assertEqual(rep["soundness_violations"], 0)

        rep_f = ts.slice_trace(path, target_reg="rax", include_frame_regs=True)
        self.assertEqual(rep_f["soundness_violations"], 0)
        self.assertGreater(rep_f["sliced_insns"], rep["sliced_insns"])
        self.assertLess(rep_f["sliced_insns"], 100)


if __name__ == "__main__":
    unittest.main()
