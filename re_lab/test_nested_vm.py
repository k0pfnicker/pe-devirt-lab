#!/usr/bin/env python3
"""Unit tests for the 2-layer nested custom VM (Wave 14, re-nested-vm)."""

from __future__ import annotations

import json
import os
import random
import subprocess
import sys
import unittest
from pathlib import Path

RE_LAB = Path(__file__).resolve().parent
ROOT = RE_LAB.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(RE_LAB) not in sys.path:
    sys.path.insert(0, str(RE_LAB))

import analyze_artifact  # noqa: E402
from emu_nested_vm import (  # noqa: E402
    DEFAULT_CASES,
    INNER_OPCODE_NAMES,
    OUTER_OPCODE_NAMES,
    NestedVmX64Emulator,
    ref_nested_bitwise,
    ref_nested_mix,
    run_all_default_cases,
)
from win_pe_emu_harness import load_pe64_image  # noqa: E402

DLL_PATH = RE_LAB / "toy_nested_vm_demo.dll"
SCRIPT_PATH = RE_LAB / "emu_nested_vm.py"
SUMMARY_JSON = RE_LAB / "traces" / "nested_vm_summary.json"


class NestedVmTests(unittest.TestCase):
    def test_pe_metadata_and_exports(self) -> None:
        self.assertTrue(DLL_PATH.is_file(), f"Missing {DLL_PATH}")
        info = analyze_artifact.analyze_file(DLL_PATH)
        self.assertEqual(info["format"], "PE32+")
        self.assertEqual(info["arch"], "x86_64")
        self.assertEqual(info["image_base"], "0x180000000")
        self.assertTrue(info["checksum_valid"])
        self.assertEqual(info["total_exports"], 2)
        self.assertEqual(info["named_exports"], 2)
        self.assertEqual(set(info["exports"].keys()), {"nested_vm_bitwise", "nested_vm_mix"})

    def test_default_vectors_expansion_and_abi(self) -> None:
        summary = run_all_default_cases(DLL_PATH, 0x200000000)
        self.assertEqual(summary["loaded_base"], "0x200000000")
        self.assertEqual(summary["relocs_applied"], 28)
        self.assertFalse(summary["null_page_mapped"])
        self.assertEqual(len(summary["cases"]), len(DEFAULT_CASES))

        outer_seen = set()
        inner_seen = set()
        for c, exp in zip(summary["cases"], DEFAULT_CASES):
            self.assertEqual(c["result_u32"], exp["expected"], c["label"])
            self.assertTrue(c["matches_expected"], c["label"])
            self.assertTrue(c["callee_saved_ok"], c["label"])
            self.assertEqual(c["exit_va"], "0x7fff00010000")
            self.assertGreater(c["inner_steps"], c["outer_steps"], c["label"])
            self.assertGreater(c["outer_steps"], c["clean_ops"], c["label"])
            self.assertEqual(
                c["outer_x64_steps"] + c["inner_x64_steps"] + c["wrapper_x64_steps"],
                c["x64_steps"],
            )
            self.assertGreater(c["inner_x64_pct"], 0.0)
            self.assertGreater(c["outer_x64_pct"], 0.0)
            outer_seen.update(c["outer_op_hist"].keys())
            inner_seen.update(c["inner_op_hist"].keys())

        self.assertEqual(outer_seen, set(OUTER_OPCODE_NAMES.values()))
        self.assertEqual(inner_seen, set(INNER_OPCODE_NAMES.values()))

    def test_50_deterministic_random_tuples(self) -> None:
        rng = random.Random(20261220)
        pe = load_pe64_image(DLL_PATH, target_base=0x200000000)
        emu = NestedVmX64Emulator(pe)
        flag_choices = (0, 1, 2, 3, 0xFFFFFFFF)

        for idx in range(50):
            if idx == 0:
                a, b, x, flag = 0, 0, 0, 0
            elif idx == 1:
                a, b, x, flag = 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 1
            elif idx == 2:
                a, b, x, flag = 0x80000000, 0x7FFFFFFF, 0x80000000, 2
            else:
                a = rng.getrandbits(32)
                b = rng.getrandbits(32)
                x = rng.getrandbits(32)
                flag = flag_choices[idx % len(flag_choices)]

            mix_rep = emu.run_case("nested_vm_mix", [x], label="nested_vm_mix")
            self.assertEqual(mix_rep["result_u32"], ref_nested_mix(x), f"mix idx={idx} x=0x{x:08x}")
            self.assertTrue(mix_rep["callee_saved_ok"])
            self.assertGreater(mix_rep["inner_steps"], mix_rep["outer_steps"])
            self.assertGreater(mix_rep["outer_steps"], 3)

            bw_rep = emu.run_case("nested_vm_bitwise", [a, b, flag], label=f"nested_vm_bitwise:{flag}")
            self.assertEqual(
                bw_rep["result_u32"],
                ref_nested_bitwise(a, b, flag),
                f"bw idx={idx} a=0x{a:08x} b=0x{b:08x} flag={flag}",
            )
            self.assertTrue(bw_rep["callee_saved_ok"])
            self.assertGreater(bw_rep["inner_steps"], bw_rep["outer_steps"])
            self.assertGreater(bw_rep["outer_steps"], 2)

    def test_saved_json_summary_and_cli(self) -> None:
        self.assertTrue(SUMMARY_JSON.is_file(), f"Missing {SUMMARY_JSON}")
        saved = json.loads(SUMMARY_JSON.read_text(encoding="utf-8"))
        live = run_all_default_cases(DLL_PATH, 0x200000000)
        self.assertEqual(saved["schema"], "re_lab.nested_vm_summary.v1")
        self.assertEqual(saved, live)

        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        proc = subprocess.run(
            [sys.executable, "-B", str(SCRIPT_PATH), "--json"],
            capture_output=True,
            text=True,
            check=False,
            env=env,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(json.loads(proc.stdout), saved)


if __name__ == "__main__":
    unittest.main()
