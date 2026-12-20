#!/usr/bin/env python3
"""Strict stdlib unittest suite for re_lab/mini_x64_emu.py.

Verifies bit-exact equivalence of real emulated x86-64 machine code from our
own unprotected DLLs (vmp_c_demo_sdk.dll & vmp_c_demo.dll) against the exact
C formulas in sys_ops.c, enforces R/W/X & null-page guards, and validates
the generated hackyboiz-compatible trace files.
"""

from __future__ import annotations

import json
import random
import re
import struct
import subprocess
import sys
import unittest
from pathlib import Path

RE_LAB = Path(__file__).resolve().parent
REPO_ROOT = RE_LAB.parent
SDK_DLL = REPO_ROOT / "vmp_c_demo_sdk.dll"
BASE_DLL = REPO_ROOT / "vmp_c_demo.dll"
TRACE_FN04 = RE_LAB / "traces" / "win_fn04_x64.trace"
TRACE_FN02 = RE_LAB / "traces" / "win_fn02_x64.trace"
EMU_SCRIPT = RE_LAB / "mini_x64_emu.py"

if str(RE_LAB) not in sys.path:
    sys.path.insert(0, str(RE_LAB))

from mini_x64_emu import (  # noqa: E402
    MiniX64Emulator,
    UnsupportedInstructionError,
    U32_MASK,
    U64_MASK,
)
from win_pe_emu_harness import (  # noqa: E402
    MemoryAccessViolation,
    PROT_R,
    PROT_X,
    Win32MockEnv,
    load_pe64_image,
)

TARGET_BASE = 0x200000000


def _rotl64(x: int, r: int) -> int:
    r &= 63
    x &= U64_MASK
    if r == 0:
        return x
    return ((x << r) | (x >> (64 - r))) & U64_MASK


def ref_fn04_mix_disk_params(total_bytes: int, free_bytes: int, fs_id: int) -> int:
    total_bytes &= U64_MASK
    free_bytes &= U64_MASK
    fs_id &= U64_MASK
    used = (total_bytes - free_bytes) if total_bytes >= free_bytes else 0
    hi = ((total_bytes >> 20) ^ (fs_id & U32_MASK)) & U32_MASK
    lo = ((used >> 16) ^ (fs_id >> 32)) & U32_MASK
    poly = (hi * 2654435761 + lo * 2246822519) & U64_MASK
    modv = (poly % 0xFFFFFFFB) & U32_MASK
    mixed = (modv ^ ((hi << 13) & U32_MASK) ^ (lo >> 7)) & U32_MASK
    mixed = (((mixed & 0x00FF00FF) << 8) | ((mixed & 0xFF00FF00) >> 8)) & U32_MASK
    mixed = (((mixed * 0x45D9F3B) & U32_MASK) ^ (mixed >> 16)) & U32_MASK
    return mixed


def ref_fn02_hash_hwid_param(hwid: bytes | None, length: int) -> int:
    if hwid is None or length == 0:
        return 0xDEAD0000BEEF
    acc = (length * 0x9E3779B97F4A7C15) & U64_MASK
    for i in range(length):
        c = hwid[i]
        lane = (((c << ((i & 7) * 8)) & U64_MASK) ^ ((c * 0x2545F4914F6CDD1D) & U64_MASK)) & U64_MASK
        acc = (_rotl64(acc ^ lane, 11) + 0x94D049BB133111EB) & U64_MASK
    acc ^= acc >> 33
    acc = (acc * 0xFF51AFD7ED558CCD) & U64_MASK
    acc ^= acc >> 29
    acc = (acc * 0xC4CEB9FE1A85EC53) & U64_MASK
    acc ^= acc >> 32
    return acc


def ref_fn07_fold_hwid_and_disk(hwid_cstr: bytes, total_bytes: int) -> tuple[int, int]:
    crc = 0xFFFFFFFF
    for b in hwid_cstr:
        crc ^= b
        for _ in range(8):
            mask = (-(crc & 1)) & U32_MASK
            crc = ((crc >> 1) ^ (0xEDB88320 & mask)) & U32_MASK
    tb = total_bytes & U64_MASK
    for _ in range(8):
        crc ^= tb & 0xFF
        tb >>= 8
        for _ in range(8):
            mask = (-(crc & 1)) & U32_MASK
            crc = ((crc >> 1) ^ (0xEDB88320 & mask)) & U32_MASK
    crc = (~crc) & U32_MASK
    a = (crc * 0x9E3779B97F4A7C15) & U64_MASK
    b = ((total_bytes & U64_MASK) ^ 0xA5A55A5A3C3CC3C3) & U64_MASK
    folded = ((a ^ _rotl64(b, 17)) + (((a & b) << 1) & U64_MASK)) & U64_MASK
    return crc, folded


class TestMiniX64Emulator(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.sdk_pe = load_pe64_image(SDK_DLL, target_base=TARGET_BASE)
        cls.sdk_env = Win32MockEnv()
        cls.sdk_emu = MiniX64Emulator(cls.sdk_pe, cls.sdk_env)
        cls.base_pe = load_pe64_image(BASE_DLL, target_base=TARGET_BASE)
        cls.base_env = Win32MockEnv()
        cls.base_emu = MiniX64Emulator(cls.base_pe, cls.base_env)

    def test_fn04_500_random_and_edge_cases(self) -> None:
        rng = random.Random(20261220)
        edges = [
            (0, 0, 0),
            (1, 2, 0),  # total < free -> used = 0
            (0, U64_MASK, U64_MASK),  # extreme underflow guard
            (U64_MASK, 0, U64_MASK),  # max total, max fs_id
            (U64_MASK, U64_MASK, 0),  # total == free
            (511033999360, 497145589760, 0x12345678),  # preset
            (0x00000000FFFFFFFF << 20, 0, 0xFFFFFFFF00000000),  # poly modulo pressure
            (0xABCDEF0123456789, 0x0123456789ABCDEF, 0xDEADBEEFCAFEBABE),
        ]
        cases = list(edges)
        for _ in range(500):
            total = rng.getrandbits(64)
            free = rng.getrandbits(64)
            fs_id = rng.getrandbits(64)
            cases.append((total, free, fs_id))

        for total, free, fs_id in cases:
            res = self.sdk_emu.call_export("fn04_mix_disk_params", [total, free, fs_id])
            expected = ref_fn04_mix_disk_params(total, free, fs_id)
            self.assertEqual(res.rax, expected, f"Mismatch for ({total:#x}, {free:#x}, {fs_id:#x})")
            self.assertTrue(res.callee_saved_ok)
            self.assertEqual(res.steps, 42)
            self.assertEqual(res.api_calls, [])

    def test_fn02_500_random_and_edge_cases(self) -> None:
        rng = random.Random(20261221)
        # NULL pointer and zero-length guard checks
        valid_ptr = self.sdk_env.heap_alloc(self.sdk_pe.mem, 16, zero=True)
        for ptr, ln in [(0, 14), (valid_ptr, 0), (0, 0)]:
            res = self.sdk_emu.call_export("fn02_hash_hwid_param", [ptr, ln])
            self.assertEqual(res.rax, 0xDEAD0000BEEF)
            self.assertTrue(res.callee_saved_ok)

        edge_payloads = [
            b"TEST-HWID-1234",
            b"A",
            b"\x00",
            b"\xff" * 8,
            b"1234567",
            b"12345678",
            b"123456789",
            bytes(range(64)),
        ]
        cases = list(edge_payloads)
        for _ in range(500):
            n = rng.randint(1, 64)
            cases.append(rng.randbytes(n))

        for payload in cases:
            self.sdk_env.heap_cursor = self.sdk_pe.heap_base
            ptr = self.sdk_env.heap_alloc(self.sdk_pe.mem, len(payload) + 1, zero=True)
            self.sdk_pe.mem.write(ptr, payload)
            res = self.sdk_emu.call_export("fn02_hash_hwid_param", [ptr, len(payload)], reset_heap=False)
            expected = ref_fn02_hash_hwid_param(payload, len(payload))
            self.assertEqual(res.rax, expected, f"Mismatch for len={len(payload)} data={payload.hex()}")
            self.assertTrue(res.callee_saved_ok)

    def test_fn07_sdk_iat_trap_and_base_dll(self) -> None:
        # Null pointer error paths return (uint32_t)-1 = 0x00000000FFFFFFFF in RAX
        buf = self.sdk_env.heap_alloc(self.sdk_pe.mem, 16, zero=True)
        for c_args in [(0, 1, buf, buf + 8), (buf, 1, 0, buf + 8), (buf, 1, buf, 0)]:
            res = self.sdk_emu.call_export("fn07_fold_hwid_and_disk", list(c_args), reset_heap=False)
            self.assertEqual(res.rax, 0xFFFFFFFF)
            self.assertTrue(res.callee_saved_ok)

        vectors = [
            (b"TEST-HWID-1234", 511033999360),
            (b"", 0),
            (b"A", U64_MASK),
            (b"11111111-2222-3333-4444-555555555555", 0x123456789ABCDEF0),
        ]
        for label, pe, env, emu, expect_vmp in [
            ("sdk", self.sdk_pe, self.sdk_env, self.sdk_emu, True),
            ("base", self.base_pe, self.base_env, self.base_emu, False),
        ]:
            for hwid, total in vectors:
                env.heap_cursor = pe.heap_base
                s_ptr = env.heap_alloc(pe.mem, len(hwid) + 1, zero=True)
                if hwid:
                    pe.mem.write(s_ptr, hwid)
                crc_ptr = env.heap_alloc(pe.mem, 8, zero=True)
                fold_ptr = env.heap_alloc(pe.mem, 8, zero=True)
                res = emu.call_export(
                    "fn07_fold_hwid_and_disk",
                    [s_ptr, total, crc_ptr, fold_ptr],
                    reset_heap=False,
                )
                exp_crc, exp_fold = ref_fn07_fold_hwid_and_disk(hwid, total)
                got_crc = struct.unpack("<I", pe.mem.read(crc_ptr, 4))[0]
                got_fold = pe.mem.read_u64(fold_ptr)
                self.assertEqual(res.rax, 0, f"{label}: non-zero rc")
                self.assertEqual(got_crc, exp_crc, f"{label}: crc mismatch for {hwid!r}")
                self.assertEqual(got_fold, exp_fold, f"{label}: fold mismatch for {hwid!r}")
                self.assertTrue(res.callee_saved_ok, f"{label}: callee-saved mismatch")
                if expect_vmp:
                    self.assertEqual(
                        res.api_calls,
                        [
                            "VMProtectSDK64.dll!VMProtectBeginVirtualization",
                            "VMProtectSDK64.dll!VMProtectEnd",
                        ],
                    )
                    self.assertEqual(res.marker_events, ["BEGIN:fn07_fold_hwid_and_disk", "END"])
                else:
                    self.assertEqual(res.api_calls, [])

    def test_memory_protection_and_unknown_opcode_fail_loudly(self) -> None:
        # 1) Unmapped low address (0x1000) passed to fn02 must fault loudly
        with self.assertRaises(MemoryAccessViolation):
            self.sdk_emu.call_export("fn02_hash_hwid_param", [0x1000, 4])

        # 2) Writing out_crc into read-only .rdata must fault loudly
        rdata = next(r for r in self.sdk_pe.mem.regions if r.name == ".rdata")
        self.assertEqual(rdata.perms, PROT_R)
        s_ptr = self.sdk_env.heap_alloc(self.sdk_pe.mem, 8, zero=True)
        self.sdk_pe.mem.write(s_ptr, b"AB\x00")
        fold_ptr = self.sdk_env.heap_alloc(self.sdk_pe.mem, 8, zero=True)
        with self.assertRaises(MemoryAccessViolation):
            self.sdk_emu.call_export(
                "fn07_fold_hwid_and_disk",
                [s_ptr, 123, rdata.base, fold_ptr],
                reset_heap=False,
            )

        # 3) Attempting to fetch/execute from RW- .data must fault loudly
        data_sec = next(r for r in self.sdk_pe.mem.regions if r.name == ".data")
        self.sdk_emu.rip = data_sec.base
        with self.assertRaises(MemoryAccessViolation):
            self.sdk_emu.step(0, record_trace=False)

        # 4) Unknown opcode (CPUID: 0F A2) in a fresh executable page must raise loudly
        pe_tmp = load_pe64_image(SDK_DLL, target_base=TARGET_BASE)
        pe_tmp.mem.map_region(0x300000000, 0x1000, PROT_R | PROT_X, "SYNTH_TEST", b"\x0f\xa2\xc3")
        emu_tmp = MiniX64Emulator(pe_tmp)
        emu_tmp.rip = 0x300000000
        with self.assertRaises(UnsupportedInstructionError):
            emu_tmp.step(0, record_trace=False)

    def test_generated_trace_files_are_valid(self) -> None:
        expectations = [
            (
                TRACE_FN04,
                "fn04_mix_disk_params",
                42,
                ref_fn04_mix_disk_params(511033999360, 497145589760, 0x12345678),
            ),
            (
                TRACE_FN02,
                "fn02_hash_hwid_param",
                229,
                ref_fn02_hash_hwid_param(b"TEST-HWID-1234", 14),
            ),
        ]
        i_re = re.compile(r"^i:(0x[0-9a-f]+) (\d+) ([0-9a-f]+) (.+)$")
        for path, fn_name, expected_steps, expected_rax in expectations:
            self.assertTrue(path.is_file(), f"Missing trace: {path}")
            lines = path.read_text(encoding="utf-8").splitlines()
            meta_lines = [ln for ln in lines if ln.startswith("# META_JSON: ")]
            self.assertEqual(len(meta_lines), 1)
            meta = json.loads(meta_lines[0][len("# META_JSON: "):])
            self.assertEqual(meta["function"], fn_name)
            self.assertEqual(meta["loaded_base"], "0x200000000")
            self.assertEqual(meta["relocs_applied"], 24)
            self.assertFalse(meta["null_page_mapped"])
            self.assertTrue(meta["callee_saved_ok"])
            self.assertEqual(meta["steps"], expected_steps)
            self.assertEqual(int(meta["rax_hex"], 16), expected_rax)

            r_lines = [ln for ln in lines if ln.startswith("r:")]
            i_lines = [ln for ln in lines if ln.startswith("i:")]
            self.assertEqual(len(i_lines), expected_steps)
            self.assertEqual(len(r_lines), expected_steps + 1)
            for il in i_lines:
                m = i_re.match(il)
                self.assertIsNotNone(m, f"Bad i: line: {il}")
                addr_s, length_s, hex_s, _ = m.groups()
                self.assertTrue(addr_s.startswith("0x20000"), f"Not relocated: {addr_s}")
                self.assertEqual(len(hex_s), int(length_s) * 2)
            # Final register state points at RET_SENTINEL with exact RAX
            final_r = r_lines[-1]
            self.assertIn("rip=0x7fff00010000", final_r)
            self.assertIn(f"rax=0x{expected_rax:x}", final_r)

    def test_cli_json_and_error_exit(self) -> None:
        cp = subprocess.run(
            [
                sys.executable, "-B", str(EMU_SCRIPT),
                "--dll", str(SDK_DLL),
                "--base", "0x200000000",
                "--func", "fn04_mix_disk_params",
                "--preset", "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(cp.returncode, 0, cp.stderr)
        data = json.loads(cp.stdout)
        self.assertEqual(
            int(data["rax_hex"], 16),
            ref_fn04_mix_disk_params(511033999360, 497145589760, 0x12345678),
        )
        self.assertEqual(data["steps"], 42)
        self.assertTrue(data["callee_saved_ok"])

        bad = subprocess.run(
            [
                sys.executable, "-B", str(EMU_SCRIPT),
                "--dll", str(SDK_DLL),
                "--func", "does_not_exist",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(bad.returncode, 0)


if __name__ == "__main__":
    unittest.main()
