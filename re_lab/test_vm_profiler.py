#!/usr/bin/env python3
"""unittest-Suite fuer re_lab/vm_handler_profiler.py (nur Python-3-Stdlib)."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
PROFILER = HERE / "vm_handler_profiler.py"

EXPECTED_TOTALS = {
    "vm_pure_mix": (3436, 53, 16, "0x971dd791"),
    "vm_bitwise_func:0": (2551, 40, 6, "0xf00000"),
    "vm_bitwise_func:1": (2856, 45, 7, "0xfff0ffff"),
    "vm_bitwise_func:2": (2937, 46, 7, "0xff00ffff"),
}


def _load_profiler():
    spec = importlib.util.spec_from_file_location("vm_handler_profiler", str(PROFILER))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


vp = _load_profiler()


class TestVmProfiler(unittest.TestCase):
    def test_totals_categories_jt_and_mapping(self) -> None:
        rep = vp.profile_all(run_slicer=True)
        self.assertEqual(len(rep["cases"]), 4)
        for c in rep["cases"]:
            cid = c["case_id"]
            exp_total, exp_vm, exp_alu, exp_rax = EXPECTED_TOTALS[cid]
            with self.subTest(case=cid):
                self.assertEqual(c["total_insns"], exp_total)
                self.assertEqual(c["t_vm_ops"], exp_vm)
                self.assertEqual(c["main_jt_hits_total"], exp_vm)
                self.assertEqual(c["alu_jt_hits_total"], exp_alu)
                self.assertEqual(c["rax_hex"], exp_rax)
                self.assertTrue(c["callee_saved_ok"])
                self.assertGreaterEqual(c["mapped_pct"], 95.0)

                cat_sum = sum(v["insns"] for v in c["categories"].values())
                self.assertEqual(cat_sum, c["total_insns"])
                sub_sum = sum(c["subcategories"].values())
                self.assertEqual(sub_sum, c["total_insns"])
                self.assertEqual(sum(c["opcode_distribution"].values()), exp_vm)

                # Fetch/Decode/Dispatch dominiert (> 70 %), ALU/Payload ist < 10 %
                self.assertGreater(c["categories"]["fetch_decode_dispatch"]["pct"], 70.0)
                self.assertLess(c["categories"]["alu_payload_handler"]["pct"], 10.0)

    def test_taint_slicer_coverage_and_adapter_slice(self) -> None:
        rep = vp.profile_all(run_slicer=True)
        by_id = {c["case_id"]: c for c in rep["cases"]}

        pm_sl = by_id["vm_pure_mix"]["taint_slice"]
        self.assertEqual(pm_sl["raw_total"], 3436)
        self.assertEqual(pm_sl["raw_supported"], 3414)
        self.assertEqual(set(pm_sl["raw_unsupported_mnemonics"]), {"movaps", "movdqa", "pxor"})
        self.assertEqual(pm_sl["adapter_soundness_violations"], 0)
        self.assertGreater(pm_sl["adapter_reduction_pct"], 70.0)
        self.assertEqual(pm_sl["adapter_input_live_regs"], ["rcx"])

        bw_sl = by_id["vm_bitwise_func:0"]["taint_slice"]
        self.assertEqual(bw_sl["raw_total"], 2551)
        self.assertEqual(bw_sl["raw_supported"], 2527)
        self.assertEqual(set(bw_sl["raw_unsupported_mnemonics"]), {"cdqe", "movaps", "movdqa", "pxor"})
        self.assertEqual(bw_sl["adapter_soundness_violations"], 0)
        self.assertGreater(bw_sl["adapter_reduction_pct"], 70.0)

    def test_cli_json_output(self) -> None:
        raw = subprocess.check_output([str(PROFILER), "--json", "--no-slice"], text=True)
        d = json.loads(raw)
        self.assertEqual(d["dll"], "toy_stack_vm.dll")
        self.assertEqual(d["loaded_base"], "0x200000000")
        self.assertEqual(len(d["jump_tables"]), 2)
        self.assertEqual(len(d["cases"]), 4)
        self.assertEqual([c["total_insns"] for c in d["cases"]], [3436, 2551, 2856, 2937])


if __name__ == "__main__":
    unittest.main()
