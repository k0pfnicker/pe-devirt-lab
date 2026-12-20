#!/usr/bin/env python3
"""Strict stdlib unittest suite for re_lab/emu_toy_reg_vm_x64.py.

Verifies real x86-64 interpreter execution of toy_reg_vm.dll at relocated base
0x200000000 (24 DIR64, hoisted JT 0x200004060):
  - All 4 primary values + 60 random/edge calls bit-exact
  - Exact reg_jt_total_hits == T'_reg (19, 7, 10, 10)
  - T'_x64_reg strictly less than T'_x64_stack on all 4 runs
  - All 4 FULL uncompacted r:/i: trace files validated
  - CLI --suite --json
"""

from __future__ import annotations

import json
import random
import re
import subprocess
import sys
import unittest
from pathlib import Path

RE_LAB = Path(__file__).resolve().parent
DLL_PATH = RE_LAB / "toy_reg_vm.dll"
EMU_SCRIPT = RE_LAB / "emu_toy_reg_vm_x64.py"
TRACE_DIR = RE_LAB / "traces"

if str(RE_LAB) not in sys.path:
    sys.path.insert(0, str(RE_LAB))

from emu_toy_reg_vm_x64 import SUITE, ToyRegVmX64Emulator  # noqa: E402
from mini_x64_emu import U32_MASK  # noqa: E402
from win_pe_emu_harness import load_pe64_image  # noqa: E402

TARGET_BASE = 0x200000000


def ref_pure_mix(x: int) -> int:
    x = (x ^ 0xA3C59AC3) & U32_MASK
    x = ((x << 7) | (x >> 25)) & U32_MASK
    return (x + 0x9E3779B9) & U32_MASK


def ref_bitwise(a: int, b: int, flag: int) -> int:
    a &= U32_MASK
    b &= U32_MASK
    flag &= U32_MASK
    if flag == 0:
        return a & b
    if flag == 1:
        return a | b
    return a ^ b


class TestToyRegVmX64Emulator(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.pe = load_pe64_image(DLL_PATH, target_base=TARGET_BASE)
        cls.emu = ToyRegVmX64Emulator(cls.pe)

    def test_four_primary_vectors_and_head_to_head_speedup(self) -> None:
        expected = {
            "toy_reg_vm_x64_pure_mix.trace": (0x971DD791, 19, 3436),
            "toy_reg_vm_x64_bitwise_f0.trace": (0x00F00000, 7, 2551),
            "toy_reg_vm_x64_bitwise_f1.trace": (0xFFF0FFFF, 10, 2856),
            "toy_reg_vm_x64_bitwise_f2.trace": (0xFF00FFFF, 10, 2937),
        }
        for fname, fn, args in SUITE:
            run = self.emu.run_reg_vm(fn, args, record_trace=False)
            m = run["meta"]
            exp_rax, exp_reg_ops, stack_x64 = expected[fname]
            self.assertEqual(m["rax_u32"], exp_rax, fname)
            self.assertTrue(m["callee_saved_ok"], fname)
            self.assertEqual(m["t_reg_vm_ops"], exp_reg_ops, fname)
            self.assertEqual(m["reg_jt_total_hits"], exp_reg_ops, fname)
            self.assertEqual(m["reg_jt_base"], "0x200004060")
            self.assertLess(m["t_x64_reg_steps"], stack_x64, fname)
            self.assertGreater(m["speedup_vs_stack_x64"], 4.0, fname)

    def test_60_random_and_edge_cases(self) -> None:
        rng = random.Random(20261233)
        mix_cases = [0, 1, 0x12345678, 0xA3C59AC3, 0xFFFFFFFF] + [rng.getrandbits(32) for _ in range(25)]
        for x in mix_cases:
            run = self.emu.run_reg_vm("reg_vm_pure_mix", [x], record_trace=False)
            self.assertEqual(run["meta"]["rax_u32"], ref_pure_mix(x))
            self.assertTrue(run["meta"]["callee_saved_ok"])
            self.assertEqual(run["meta"]["reg_jt_total_hits"], 19)

        bw_cases = [
            (0, 0, 0),
            (U32_MASK, U32_MASK, 1),
            (U32_MASK, 0, 2),
            (0xF0F0AA55, 0x0FF055AA, 99),
            (0xDEADBEEF, 0xCAFEBABE, U32_MASK),
        ] + [(rng.getrandbits(32), rng.getrandbits(32), rng.choice([0, 1, 2, 3, 42])) for _ in range(25)]
        for a, b, fl in bw_cases:
            run = self.emu.run_reg_vm("reg_vm_bitwise_func", [a, b, fl], record_trace=False)
            self.assertEqual(run["meta"]["rax_u32"], ref_bitwise(a, b, fl))
            self.assertTrue(run["meta"]["callee_saved_ok"])

    def test_generated_full_traces_are_valid(self) -> None:
        i_re = re.compile(r"^i:(0x[0-9a-f]+) (\d+) ([0-9a-f]+) (.+)$")
        for fname, fn, args in SUITE:
            path = TRACE_DIR / fname
            self.assertTrue(path.is_file(), f"Missing {path}")
            self.assertLessEqual(path.stat().st_size, 500_000)
            lines = path.read_text(encoding="utf-8").splitlines()
            meta = json.loads([ln for ln in lines if ln.startswith("# META_JSON: ")][0][len("# META_JSON: "):])
            self.assertFalse(meta.get("compact", False), f"Expected FULL trace for {fname}")
            self.assertEqual(meta["function"], fn)
            self.assertEqual(meta["loaded_base"], "0x200000000")
            self.assertEqual(meta["relocs_applied"], 24)
            self.assertFalse(meta["null_page_mapped"])
            self.assertTrue(meta["callee_saved_ok"])
            self.assertEqual(meta["reg_jt_total_hits"], meta["t_reg_vm_ops"])
            exp = ref_pure_mix(args[0]) if fn == "reg_vm_pure_mix" else ref_bitwise(*args)
            self.assertEqual(meta["rax_u32"], exp)
            r_lines = [ln for ln in lines if ln.startswith("r:")]
            i_lines = [ln for ln in lines if ln.startswith("i:")]
            self.assertEqual(len(i_lines), meta["t_x64_reg_steps"])
            self.assertEqual(len(r_lines), len(i_lines) + 1)
            for il in i_lines:
                m = i_re.match(il)
                self.assertIsNotNone(m, f"{fname}: bad i: {il}")
                addr_s, length_s, hex_s, _ = m.groups()
                self.assertTrue(addr_s.startswith("0x20000"), addr_s)
                self.assertEqual(len(hex_s), int(length_s) * 2)
            self.assertIn("rip=0x7fff00010000", r_lines[-1])
            self.assertIn(f"rax=0x{exp:x}", r_lines[-1])

    def test_cli_suite_json(self) -> None:
        cp = subprocess.run(
            [sys.executable, "-B", str(EMU_SCRIPT), "--suite", "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(cp.returncode, 0, cp.stderr)
        data = json.loads(cp.stdout)
        self.assertEqual(len(data["results"]), 4)
        self.assertEqual([r["rax_u32"] for r in data["results"]], [0x971DD791, 0x00F00000, 0xFFF0FFFF, 0xFF00FFFF])


if __name__ == "__main__":
    unittest.main()
