#!/usr/bin/env python3
"""Strict stdlib unittest suite for re_lab/emu_obf_trace.py.

Verifies bit-exact equivalence of all 6 emulated functions in obf_bench.dll
(clean_*, mba_*, cff_*) at relocated base 0x200000000, checks CFF dispatcher
state sequences and .rdata jump-table dispatches, enforces SBB flag edge cases,
and validates all 8 generated obf_*.trace files.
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
DLL_PATH = RE_LAB / "obf_bench.dll"
EMU_SCRIPT = RE_LAB / "emu_obf_trace.py"
TRACE_DIR = RE_LAB / "traces"

if str(RE_LAB) not in sys.path:
    sys.path.insert(0, str(RE_LAB))

from emu_obf_trace import BENCH_SUITE, ObfBenchEmulator  # noqa: E402
from mini_x64_emu import U32_MASK, U64_MASK  # noqa: E402
from win_pe_emu_harness import load_pe64_image  # noqa: E402

TARGET_BASE = 0x200000000


def ref_bitwise(a: int, b: int, flag: int) -> int:
    a &= U32_MASK
    b &= U32_MASK
    flag &= U32_MASK
    if flag == 0:
        return a & b
    if flag == 1:
        return a | b
    return a ^ b


def ref_mix(total: int, free_b: int, fs_id: int) -> int:
    total &= U64_MASK
    free_b &= U64_MASK
    fs_id &= U64_MASK
    used = (total - free_b) if total >= free_b else 0
    hi = ((total >> 20) ^ (fs_id & U32_MASK)) & U32_MASK
    lo = ((used >> 16) ^ (fs_id >> 32)) & U32_MASK
    poly = (hi * 2654435761 + lo * 2246822519) & U64_MASK
    modv = (poly % 0xFFFFFFFB) & U32_MASK
    mixed = (modv ^ ((hi << 13) & U32_MASK) ^ (lo >> 7)) & U32_MASK
    mixed = (((mixed & 0x00FF00FF) << 8) | ((mixed & 0xFF00FF00) >> 8)) & U32_MASK
    mixed = (((mixed * 0x45D9F3B) & U32_MASK) ^ (mixed >> 16)) & U32_MASK
    return mixed


class TestObfBenchEmulator(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.pe = load_pe64_image(DLL_PATH, target_base=TARGET_BASE)
        cls.emu = ObfBenchEmulator(cls.pe)

    def test_bitwise_all_variants_100_random_plus_flags(self) -> None:
        rng = random.Random(20261224)
        edges = [
            (0xF0F0AA55, 0x0FF055AA, 0),
            (0xF0F0AA55, 0x0FF055AA, 1),
            (0xF0F0AA55, 0x0FF055AA, 2),
            (0xF0F0AA55, 0x0FF055AA, 99),  # default else -> xor
            (0, 0, 0),
            (U32_MASK, U32_MASK, 1),
            (U32_MASK, 0, 2),
        ]
        cases = list(edges)
        for _ in range(100):
            cases.append((rng.getrandbits(32), rng.getrandbits(32), rng.choice([0, 1, 2, 3, 42])))

        expected_states = {
            0: [0, 2, 7],
            1: [0, 1, 3, 7],
        }
        for a, b, fl in cases:
            exp = ref_bitwise(a, b, fl)
            for fn in ("clean_bitwise", "mba_bitwise", "cff_bitwise"):
                m, _ = self.emu.run_obf(fn, [a, b, fl])
                self.assertEqual(m.rax, exp, f"{fn}({a:#x}, {b:#x}, {fl})")
                self.assertTrue(m.callee_saved_ok, f"{fn}: callee-saved mismatch")
                if fn == "cff_bitwise":
                    exp_seq = expected_states.get(fl, [0, 1, 4, 7])
                    self.assertEqual(m.cff_state_seq, exp_seq)
                    self.assertEqual(m.jt_base_va, "0x200005050")
                    self.assertEqual(len(m.jt_dispatches), len(exp_seq) - 1)
                    self.assertTrue(all(d["target_matches_disp"] for d in m.jt_dispatches))

    def test_mix_all_variants_100_random_plus_edges(self) -> None:
        rng = random.Random(20261225)
        edges = [
            (511033999360, 497145589760, 0x12345678),
            (0, 0, 0),
            (1, 2, 0),  # total < free -> used = 0
            (0, U64_MASK, U64_MASK),
            (U64_MASK, 0, U64_MASK),
            (U64_MASK, U64_MASK, 0xDEADBEEFCAFEBABE),
        ]
        cases = list(edges)
        for _ in range(100):
            cases.append((rng.getrandbits(64), rng.getrandbits(64), rng.getrandbits(64)))

        for total, free_b, fs_id in cases:
            exp = ref_mix(total, free_b, fs_id)
            for fn in ("clean_mix", "mba_mix", "cff_mix"):
                m, _ = self.emu.run_obf(fn, [total, free_b, fs_id])
                self.assertEqual(m.rax, exp, f"{fn}({total:#x}, {free_b:#x}, {fs_id:#x})")
                self.assertTrue(m.callee_saved_ok, f"{fn}: callee-saved mismatch")
                if fn == "cff_mix":
                    self.assertEqual(m.cff_state_seq, [0, 1, 2, 3, 4, 5, 6, 9])
                    self.assertEqual(m.jt_base_va, "0x20000506c")
                    self.assertEqual(len(m.jt_dispatches), 7)
                    self.assertTrue(all(d["target_matches_disp"] for d in m.jt_dispatches))

    def test_t_expansion_ordering(self) -> None:
        steps = {}
        for fn, args in [
            ("clean_bitwise", [0xF0F0AA55, 0x0FF055AA, 0]),
            ("mba_bitwise", [0xF0F0AA55, 0x0FF055AA, 0]),
            ("cff_bitwise", [0xF0F0AA55, 0x0FF055AA, 0]),
            ("clean_mix", [511033999360, 497145589760, 0x12345678]),
            ("mba_mix", [511033999360, 497145589760, 0x12345678]),
            ("cff_mix", [511033999360, 497145589760, 0x12345678]),
        ]:
            m, _ = self.emu.run_obf(fn, args)
            steps[fn] = m.steps
        self.assertLess(steps["clean_bitwise"], steps["mba_bitwise"])
        self.assertLess(steps["mba_bitwise"], steps["cff_bitwise"])
        self.assertLess(steps["clean_mix"], steps["mba_mix"])
        self.assertLess(steps["mba_mix"], steps["cff_mix"])

    def test_sbb_corner_case_borrow_wrap(self) -> None:
        # sbb ecx, ecx with CF=1 -> 0xFFFFFFFF and CF=1; with CF=0 -> 0 and CF=0
        self.emu.rflags = 0x203  # CF=1
        res1 = self.emu._exec_sbb(0, 0, 32)
        self.assertEqual(res1, 0xFFFFFFFF)
        self.assertEqual((self.emu.rflags >> 0) & 1, 1)  # CF
        self.emu.rflags = 0x203  # CF=1, rhs=0xFFFFFFFF -> b + cf == 2^32
        res2 = self.emu._exec_sbb(0xFFFFFFFF, 0xFFFFFFFF, 32)
        self.assertEqual(res2, 0xFFFFFFFF)
        self.assertEqual((self.emu.rflags >> 0) & 1, 1)  # CF must stay 1
        self.emu.rflags = 0x202  # CF=0
        res3 = self.emu._exec_sbb(5, 5, 32)
        self.assertEqual(res3, 0)
        self.assertEqual((self.emu.rflags >> 0) & 1, 0)  # CF

    def test_generated_obf_traces_are_valid(self) -> None:
        i_re = re.compile(r"^i:(0x[0-9a-f]+) (\d+) ([0-9a-f]+) (.+)$")
        emitted = [row for row in BENCH_SUITE if row[3]]
        self.assertEqual(len(emitted), 8)
        for fname, fn, fn_args, _ in emitted:
            path = TRACE_DIR / fname
            self.assertTrue(path.is_file(), f"Missing trace: {path}")
            self.assertLessEqual(path.stat().st_size, 500_000, f"Trace too large: {fname}")
            lines = path.read_text(encoding="utf-8").splitlines()
            meta_lines = [ln for ln in lines if ln.startswith("# META_JSON: ")]
            self.assertEqual(len(meta_lines), 1)
            meta = json.loads(meta_lines[0][len("# META_JSON: "):])
            self.assertEqual(meta["function"], fn)
            self.assertEqual(meta["loaded_base"], "0x200000000")
            self.assertEqual(meta["relocs_applied"], 24)
            self.assertFalse(meta["null_page_mapped"])
            self.assertTrue(meta["callee_saved_ok"])
            exp = ref_bitwise(*fn_args) if "bitwise" in fn else ref_mix(*fn_args)
            self.assertEqual(int(meta["rax_hex"], 16), exp)

            r_lines = [ln for ln in lines if ln.startswith("r:")]
            i_lines = [ln for ln in lines if ln.startswith("i:")]
            self.assertGreater(len(i_lines), 0)
            self.assertEqual(len(r_lines), len(i_lines) + 1)
            if not meta.get("compact", False):
                self.assertEqual(len(i_lines), meta["steps"])
            for il in i_lines:
                m = i_re.match(il)
                self.assertIsNotNone(m, f"{fname}: bad i: line: {il}")
                addr_s, length_s, hex_s, _ = m.groups()
                self.assertTrue(addr_s.startswith("0x20000"), f"{fname}: unrelocated {addr_s}")
                self.assertEqual(len(hex_s), int(length_s) * 2)
            self.assertIn("rip=0x7fff00010000", r_lines[-1])
            self.assertIn(f"rax=0x{exp:x}", r_lines[-1])

    def test_cli_single_func_json(self) -> None:
        cp = subprocess.run(
            [
                sys.executable, "-B", str(EMU_SCRIPT),
                "--dll", str(DLL_PATH),
                "--base", "0x200000000",
                "--func", "cff_bitwise",
                "--args", "0xF0F0AA55,0x0FF055AA,1",
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(cp.returncode, 0, cp.stderr)
        data = json.loads(cp.stdout)
        self.assertEqual(int(data["rax_hex"], 16), 0xFFF0FFFF)
        self.assertEqual(data["cff_state_seq"], [0, 1, 3, 7])
        self.assertEqual(data["steps"], 948)


if __name__ == "__main__":
    unittest.main()
