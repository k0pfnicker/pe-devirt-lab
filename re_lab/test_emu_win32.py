#!/usr/bin/env python3
"""Strict stdlib unittest suite for re_lab/emu_win32_impure.py.

Verifies sequential execution of fn01 -> fn03 -> fn08 -> fn10 inside a single
relocated PE64 memory image (0x200000000) against exact C formulas from sys_ops.c,
checks the Registry -> GetComputerNameA fallback, proves cross-call .bss state
coupling (fn01 -> fn10), validates win_fn01_api.log, and confirms loud failure
for unknown Win32 APIs.
"""

from __future__ import annotations

import json
import struct
import subprocess
import sys
import unittest
from pathlib import Path

RE_LAB = Path(__file__).resolve().parent
REPO_ROOT = RE_LAB.parent
SDK_DLL = REPO_ROOT / "vmp_c_demo_sdk.dll"
EMU_SCRIPT = RE_LAB / "emu_win32_impure.py"
API_LOG = RE_LAB / "traces" / "win_fn01_api.log"

if str(RE_LAB) not in sys.path:
    sys.path.insert(0, str(RE_LAB))

from emu_win32_impure import (  # noqa: E402
    DEFAULT_COMPUTER_NAME,
    DEFAULT_DISK_FREE,
    DEFAULT_DISK_TOTAL,
    DEFAULT_MACHINE_GUID,
    DEFAULT_VOLUME_SERIAL,
    ImpureWin32Emulator,
    LoggingWin32MockEnv,
    make_default_mock_env,
    run_sequence,
)
from mini_x64_emu import U32_MASK, U64_MASK  # noqa: E402
from win_pe_emu_harness import (  # noqa: E402
    MockCallContext,
    UnimplementedApiError,
    load_pe64_image,
)

TARGET_BASE = 0x200000000


def _rotl64(x: int, r: int) -> int:
    r &= 63
    x &= U64_MASK
    return x if r == 0 else (((x << r) | (x >> (64 - r))) & U64_MASK)


def _rotr64(x: int, r: int) -> int:
    r &= 63
    x &= U64_MASK
    return x if r == 0 else (((x >> r) | (x << (64 - r))) & U64_MASK)


def _reverse_bits32(v: int) -> int:
    v &= U32_MASK
    v = ((v >> 1) & 0x55555555) | ((v & 0x55555555) << 1)
    v = ((v >> 2) & 0x33333333) | ((v & 0x33333333) << 2)
    v = ((v >> 4) & 0x0F0F0F0F) | ((v & 0x0F0F0F0F) << 4)
    v = ((v >> 8) & 0x00FF00FF) | ((v & 0x00FF00FF) << 8)
    return (((v >> 16) | (v << 16)) & U32_MASK)


def ref_fn01_hash(raw: str) -> int:
    b_raw = raw.encode("ascii")
    h = 0xCBF29CE484222325
    for i, b in enumerate(b_raw):
        h ^= b
        h = (h * 0x100000001B3) & U64_MASK
        h = (_rotl64(h, 7) + ((b << 3) & U64_MASK) + (i * 13 + 1)) & U64_MASK
    h ^= h >> 30
    h = (h * 0xBF58476D1CE4E5B9) & U64_MASK
    return (h ^ len(b_raw)) & U64_MASK


def ref_fn03_disk(total: int, free: int, serial: int) -> tuple[int, int, int, int, int]:
    sectors = total // 512
    fs_id = serial & U32_MASK
    tag = ((total >> 12) ^ _rotr64(free, 9)) & U64_MASK
    tag = (((tag + ((sectors * 6364136223846793005) & U64_MASK)) & U64_MASK) ^ ((fs_id << 17) & U64_MASK)) & U64_MASK
    tag = (tag ^ (tag >> 21)) & U64_MASK
    return total, free, fs_id, sectors, tag


def ref_fn08_scramble(host: str, os_name: str, arch: str, out_cap: int) -> str:
    combined = f"{host}|{os_name}|{arch}".encode("ascii")
    max_bytes = (out_cap - 1) // 2
    n = min(len(combined), 16, max_bytes)
    hex_chars = "0123456789ABCDEF"
    out = []
    for i in range(n):
        b = combined[i]
        swapped = ((b << 4) | (b >> 4)) & 0xFF
        scr = swapped ^ (0x5A ^ ((i * 19) & 0xFF))
        out.append(hex_chars[(scr >> 4) & 0xF])
        out.append(hex_chars[scr & 0xF])
    return "".join(out)


def ref_fn10(
    hwid_hash: int,
    cached_hash: int,
    disk_total: int,
    derived_tag: int,
    disk_mix: int,
    hwid_crc: int,
    folded_pair: int,
    cpu_ram_fp: int,
    extra_rounds: int,
) -> tuple[int, int, int, int]:
    x = (
        hwid_hash
        ^ cached_hash
        ^ _rotl64(derived_tag, 13)
        ^ folded_pair
        ^ _rotr64(cpu_ram_fp, 7)
    ) & U64_MASK
    if x == 0:
        x = 0x9E3779B97F4A7C15
    rounds = 1 if extra_rounds == 0 else min(extra_rounds, 64)
    lcg = (disk_mix ^ hwid_crc) & U32_MASK
    for i in range(rounds):
        x ^= x >> 12
        x ^= (x << 25) & U64_MASK
        x ^= x >> 27
        x = (x * 0x2545F4914F6CDD1D) & U64_MASK
        lcg = (lcg * 1664525 + 1013904223) & U32_MASK
        rev = _reverse_bits32(lcg ^ ((x >> 32) & U32_MASK))
        x = (x ^ ((rev << 16) & U64_MASK) ^ i) & U64_MASK
    checksum = (((x ^ (x >> 32)) & U32_MASK) ^ lcg) & U32_MASK
    flags = 0
    if cached_hash != 0:
        flags |= 0x01
    if disk_total > 0:
        flags |= 0x02
    if (checksum & 1) == 0:
        flags |= 0x04
    return x, checksum, flags, x.bit_count()


class TestImpureWin32Emulator(unittest.TestCase):
    def _assert_report_matches_ref(self, report: dict, expected_raw: str, expect_reg_ok: bool) -> None:
        self.assertEqual(report["loaded_base"], "0x200000000")
        self.assertEqual(report["relocs_applied"], 24)
        self.assertFalse(report["null_page_mapped"])
        for k in ("fn01", "fn03", "fn08", "fn10"):
            self.assertTrue(report[k]["callee_saved_ok"], f"{k}: callee-saved mismatch")

        exp_cached = ref_fn01_hash(expected_raw)
        self.assertEqual(report["fn01"]["cached_hwid_raw"], expected_raw)
        self.assertEqual(int(report["fn01"]["cached_hwid_hash"], 16), exp_cached)

        exp_disk = ref_fn03_disk(DEFAULT_DISK_TOTAL, DEFAULT_DISK_FREE, DEFAULT_VOLUME_SERIAL)
        dm = report["fn03"]["disk_metrics"]
        self.assertEqual(dm["total_bytes"], exp_disk[0])
        self.assertEqual(dm["free_bytes"], exp_disk[1])
        self.assertEqual(int(dm["fs_id"], 16), exp_disk[2])
        self.assertEqual(dm["raw_block_sectors"], exp_disk[3])
        self.assertEqual(int(dm["derived_tag"], 16), exp_disk[4])

        exp_host = ref_fn08_scramble(DEFAULT_COMPUTER_NAME, "Windows", "x86_64", 64)
        self.assertEqual(report["fn08"]["scrambled_host"], exp_host)

        exp_tok, exp_ck, exp_fl, exp_pop = ref_fn10(
            0x1122334455667788,
            exp_cached,
            DEFAULT_DISK_TOTAL,
            exp_disk[4],
            0xB45B88F5,
            0xDF902D17,
            0xBCC48B8819F9232F,
            0xCAFEBABEDEADBEEF,
            report["extra_rounds"],
        )
        self.assertEqual(int(report["fn10"]["session_token"], 16), exp_tok)
        self.assertEqual(int(report["fn10"]["checksum"], 16), exp_ck)
        self.assertEqual(report["fn10"]["flags_int"], exp_fl)
        self.assertEqual(report["fn10"]["popcount_ret"], exp_pop)
        self.assertTrue((report["fn10"]["flags_int"] & 0x01) != 0)
        self.assertTrue((report["fn10"]["flags_int"] & 0x02) != 0)

        calls = [f"{c['dll']}!{c['symbol']}" for c in report["api_calls"]]
        if expect_reg_ok:
            self.assertEqual(report["api_call_count"], 11)
            self.assertIn("ADVAPI32.dll!RegQueryValueExA", calls)
            self.assertIn("ADVAPI32.dll!RegCloseKey", calls)
            self.assertEqual(report["api_calls"][0]["ret"], "0x0")
            self.assertEqual(report["api_calls"][1]["outputs"]["data"], repr(DEFAULT_MACHINE_GUID))
        else:
            self.assertEqual(report["api_call_count"], 9)
            self.assertEqual(report["api_calls"][0]["symbol"], "RegOpenKeyExA")
            self.assertEqual(report["api_calls"][0]["ret"], "0x2")  # ERROR_FILE_NOT_FOUND
            self.assertEqual(report["api_calls"][1]["symbol"], "GetComputerNameA")
            self.assertEqual(report["api_calls"][1]["outputs"]["name"], repr(DEFAULT_COMPUTER_NAME))

    def test_full_sequence_registry_path(self) -> None:
        report = run_sequence(SDK_DLL, TARGET_BASE, registry_enabled=True, extra_rounds=4)
        self._assert_report_matches_ref(report, DEFAULT_MACHINE_GUID, expect_reg_ok=True)
        self.assertEqual(report["fn10"]["flags"], "0x07")

    def test_registry_error_triggers_computer_name_fallback(self) -> None:
        report = run_sequence(SDK_DLL, TARGET_BASE, registry_enabled=False, extra_rounds=4)
        self._assert_report_matches_ref(report, DEFAULT_COMPUTER_NAME, expect_reg_ok=False)
        self.assertEqual(report["fn10"]["flags"], "0x03")

    def test_fn10_without_fn01_sees_empty_bss_cache(self) -> None:
        pe = load_pe64_image(SDK_DLL, target_base=TARGET_BASE)
        env = make_default_mock_env(registry_enabled=True)
        emu = ImpureWin32Emulator(pe, env)
        state_ptr = env.heap_alloc(pe.mem, 88, zero=True)
        pe.mem.write_u64(state_ptr + 0x08, DEFAULT_DISK_TOTAL)
        res = emu.call_impure("fn10_update_session_state", [state_ptr, 2])
        tok = pe.mem.read_u64(state_ptr + 0x48)
        ck, fl = struct.unpack("<II", pe.mem.read(state_ptr + 0x50, 8))
        exp_tok, exp_ck, exp_fl, exp_pop = ref_fn10(0, 0, DEFAULT_DISK_TOTAL, 0, 0, 0, 0, 0, 2)
        self.assertEqual(tok, exp_tok)
        self.assertEqual(ck, exp_ck)
        self.assertEqual(fl, exp_fl)
        self.assertEqual(fl & 0x01, 0)  # HWID NOT cached!
        self.assertEqual(fl & 0x02, 0x02)  # disk > 0
        self.assertEqual(res.rax, exp_pop)

    def test_fn08_capacity_edge_cases(self) -> None:
        pe = load_pe64_image(SDK_DLL, target_base=TARGET_BASE)
        env = make_default_mock_env(registry_enabled=True)
        emu = ImpureWin32Emulator(pe, env)
        buf = env.heap_alloc(pe.mem, 64, zero=True)
        emu.call_impure("fn08_fetch_and_scramble_hostinfo", [buf, 3])
        self.assertEqual(len(env.api_trace), 0)
        emu.call_impure("fn08_fetch_and_scramble_hostinfo", [buf, 10])
        self.assertEqual(
            pe.mem.read_cstr(buf),
            ref_fn08_scramble(DEFAULT_COMPUTER_NAME, "Windows", "x86_64", 10),
        )
        self.assertEqual(len(pe.mem.read_cstr(buf)), 8)

    def test_api_log_file_and_unknown_api_fails_loudly(self) -> None:
        self.assertTrue(API_LOG.is_file(), f"Missing API log: {API_LOG}")
        text = API_LOG.read_text(encoding="utf-8")
        for expected in (
            "ADVAPI32.dll!RegOpenKeyExA",
            "ADVAPI32.dll!RegQueryValueExA",
            "ADVAPI32.dll!RegCloseKey",
            "KERNEL32.dll!GetDiskFreeSpaceExA",
            "KERNEL32.dll!GetVolumeInformationA",
            "KERNEL32.dll!GetComputerNameA",
            "KERNEL32.dll!GetNativeSystemInfo",
            "api-ms-win-crt-stdio-l1-1-0.dll!__stdio_common_vsprintf",
            "api-ms-win-crt-string-l1-1-0.dll!strlen",
            DEFAULT_MACHINE_GUID,
            "DEMO-WIN64|Windows|x86_64",
            "0xaabbccdd",
            "total_api_calls=11",
        ):
            self.assertIn(expected, text)

        pe = load_pe64_image(SDK_DLL, target_base=TARGET_BASE)
        env = LoggingWin32MockEnv()
        ctx = MockCallContext(mem=pe.mem, get_arg=lambda i: 0, set_ret=lambda v: None, env=env)
        with self.assertRaises(UnimplementedApiError):
            env.dispatch("KERNEL32.dll", "NonExistentSecretApi", ctx)

    def test_cli_json(self) -> None:
        cp = subprocess.run(
            [sys.executable, "-B", str(EMU_SCRIPT), "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(cp.returncode, 0, cp.stderr)
        data = json.loads(cp.stdout)
        self.assertEqual(data["api_call_count"], 11)
        self.assertEqual(data["fn01"]["cached_hwid_raw"], DEFAULT_MACHINE_GUID)
        self.assertEqual(data["fn10"]["flags"], "0x07")


if __name__ == "__main__":
    unittest.main()
