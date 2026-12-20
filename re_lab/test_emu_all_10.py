#!/usr/bin/env python3
"""Strict stdlib unittest suite for re_lab/emu_all_10_win32.py.

Verifies ALL 10/10 exported functions of vmp_c_demo_sdk.dll sequentially inside
one relocated PE64 image (0x200000000, 24 DIR64, Null-Page unmapped) across
all 3 hardware profiles (default, minimal-vm, high-spec) bit-exact against
sys_ops.c formulas (and fn06 double score within 1e-12).
"""

from __future__ import annotations

import json
import math
import subprocess
import sys
import unittest
from pathlib import Path

RE_LAB = Path(__file__).resolve().parent
REPO_ROOT = RE_LAB.parent
SDK_DLL = REPO_ROOT / "vmp_c_demo_sdk.dll"
EMU_SCRIPT = RE_LAB / "emu_all_10_win32.py"
OUT_JSON = RE_LAB / "traces" / "win_all10_api.json"

if str(RE_LAB) not in sys.path:
    sys.path.insert(0, str(RE_LAB))

from emu_all_10_win32 import (  # noqa: E402
    FN09_SALT,
    FN10_EXTRA_ROUNDS,
    KEY_INPLACE_SEED_BYTES,
    PROFILES,
    run_all_10,
)
from mini_x64_emu import U32_MASK, U64_MASK  # noqa: E402

TARGET_BASE = 0x200000000


def _rotl64(x: int, r: int) -> int:
    r &= 63
    x &= U64_MASK
    return x if r == 0 else (((x << r) | (x >> (64 - r))) & U64_MASK)


def _rotr64(x: int, r: int) -> int:
    r &= 63
    x &= U64_MASK
    return x if r == 0 else (((x >> r) | (x << (64 - r))) & U64_MASK)


def _rotl8(x: int, r: int) -> int:
    r &= 7
    x &= 0xFF
    return x if r == 0 else (((x << r) | (x >> (8 - r))) & 0xFF)


def _rev32(v: int) -> int:
    v &= U32_MASK
    v = ((v >> 1) & 0x55555555) | ((v & 0x55555555) << 1)
    v = ((v >> 2) & 0x33333333) | ((v & 0x33333333) << 2)
    v = ((v >> 4) & 0x0F0F0F0F) | ((v & 0x0F0F0F0F) << 4)
    v = ((v >> 8) & 0x00FF00FF) | ((v & 0x00FF00FF) << 8)
    return (((v >> 16) | (v << 16)) & U32_MASK)


def _ref_sys_resources(cfg: dict) -> tuple[int, int, int, float, int, int]:
    cores = cfg["cpu_count"]
    page_sz = cfg["page_size"]
    ram_bytes = cfg["ram_total"]
    disk_ratio = cfg["disk_free"] / cfg["disk_total"]
    build = cfg["registry"][r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\CurrentBuild"]
    rel_bits = 0
    for ch in build.encode("ascii"):
        rel_bits = (((rel_bits * 33) & U64_MASK) ^ ch) & U64_MASK
    cpu_name = cfg["registry"][r"HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0\ProcessorNameString"]
    model_hash = 0x811C9DC5
    for ch in cpu_name.encode("ascii"):
        model_hash = ((model_hash ^ ch) * 0x01000193) & U32_MASK
    return cores, ram_bytes, page_sz, disk_ratio, rel_bits, model_hash


def ref_all_10(cfg: dict) -> dict:
    guid = cfg["registry"][r"HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid"]
    gb = guid.encode("ascii")
    # fn01
    h1 = 0xCBF29CE484222325
    for i, b in enumerate(gb):
        h1 ^= b
        h1 = (h1 * 0x100000001B3) & U64_MASK
        h1 = (_rotl64(h1, 7) + ((b << 3) & U64_MASK) + (i * 13 + 1)) & U64_MASK
    h1 ^= h1 >> 30
    h1 = (h1 * 0xBF58476D1CE4E5B9) & U64_MASK
    cached_hash = (h1 ^ len(gb)) & U64_MASK

    # fn02
    acc = (len(gb) * 0x9E3779B97F4A7C15) & U64_MASK
    for i, c in enumerate(gb):
        lane = (((c << ((i & 7) * 8)) & U64_MASK) ^ ((c * 0x2545F4914F6CDD1D) & U64_MASK)) & U64_MASK
        acc = (_rotl64(acc ^ lane, 11) + 0x94D049BB133111EB) & U64_MASK
    acc ^= acc >> 33
    acc = (acc * 0xFF51AFD7ED558CCD) & U64_MASK
    acc ^= acc >> 29
    acc = (acc * 0xC4CEB9FE1A85EC53) & U64_MASK
    acc ^= acc >> 32
    fn02_hash = acc

    # fn03
    d_total = cfg["disk_total"]
    d_free = cfg["disk_free"]
    d_fs_id = cfg["volume_serial"] & U32_MASK
    d_sectors = d_total // 512
    tag = ((d_total >> 12) ^ _rotr64(d_free, 9)) & U64_MASK
    tag = (((tag + ((d_sectors * 6364136223846793005) & U64_MASK)) & U64_MASK) ^ ((d_fs_id << 17) & U64_MASK)) & U64_MASK
    d_tag = (tag ^ (tag >> 21)) & U64_MASK

    # fn04
    used = (d_total - d_free) if d_total >= d_free else 0
    hi = ((d_total >> 20) ^ (d_fs_id & U32_MASK)) & U32_MASK
    lo = ((used >> 16) ^ (d_fs_id >> 32)) & U32_MASK
    poly = (hi * 2654435761 + lo * 2246822519) & U64_MASK
    modv = (poly % 0xFFFFFFFB) & U32_MASK
    mixed = (modv ^ ((hi << 13) & U32_MASK) ^ (lo >> 7)) & U32_MASK
    mixed = (((mixed & 0x00FF00FF) << 8) | ((mixed & 0xFF00FF00) >> 8)) & U32_MASK
    fn04_mix = (((mixed * 0x45D9F3B) & U32_MASK) ^ (mixed >> 16)) & U32_MASK

    # fn05
    buf = bytearray(KEY_INPLACE_SEED_BYTES)
    prev = d_tag & 0xFF
    for i in range(len(buf)):
        sb = (d_tag >> ((i & 7) * 8)) & 0xFF
        cur = buf[i]
        x = _rotl8(cur ^ sb, (i % 7) + 1)
        x = (x + ((i * 37 + 13) & 0xFF)) & 0xFF
        x ^= prev
        buf[i] = x
        prev = x ^ cur
    fn05_hex = buf.hex()

    # fn06
    cores, ram_bytes, page_sz, disk_ratio, rel_bits, model_hash = _ref_sys_resources(cfg)
    ram_gb = ram_bytes / (1024.0 * 1024.0 * 1024.0)
    p = (rel_bits ^ cores).bit_count()
    factor = 1.0 + (p % 7) * 0.035
    fn06_score = (math.log2(cores + 1.0) * 14.5 + math.sqrt(ram_gb) * 9.2 + disk_ratio * 25.0) * factor

    # fn07
    crc = 0xFFFFFFFF
    for b in gb:
        crc ^= b
        for _ in range(8):
            crc = ((crc >> 1) ^ (0xEDB88320 & ((-(crc & 1)) & U32_MASK))) & U32_MASK
    tb = d_total & U64_MASK
    for _ in range(8):
        crc ^= tb & 0xFF
        tb >>= 8
        for _ in range(8):
            crc = ((crc >> 1) ^ (0xEDB88320 & ((-(crc & 1)) & U32_MASK))) & U32_MASK
    fn07_crc = (~crc) & U32_MASK
    a = (fn07_crc * 0x9E3779B97F4A7C15) & U64_MASK
    b = (d_total ^ 0xA5A55A5A3C3CC3C3) & U64_MASK
    fn07_folded = ((a ^ _rotl64(b, 17)) + (((a & b) << 1) & U64_MASK)) & U64_MASK

    # fn08
    comb = f"{cfg['computer_name']}|Windows|x86_64".encode("ascii")[:16]
    hx = "0123456789ABCDEF"
    fn08_s = "".join(
        hx[(s >> 4) & 0xF] + hx[s & 0xF]
        for i, bt in enumerate(comb)
        for s in [(((bt << 4) | (bt >> 4)) & 0xFF) ^ (0x5A ^ ((i * 19) & 0xFF))]
    )

    # fn09
    pages = ram_bytes // page_sz
    left = (((cores << 20) & U32_MASK) ^ (page_sz & 0xFFFFF) ^ FN09_SALT) & U32_MASK
    right = ((pages & U32_MASK) ^ model_hash) & U32_MASK
    for r in range(4):
        f = ((right ^ ((FN09_SALT + r * 0x9E3779B9) & U32_MASK)) * 0x45D9F3B) & U32_MASK
        f ^= ((f >> 13) | (f << 19)) & U32_MASK
        left, right = right, (left ^ f) & U32_MASK
    combined = ((left << 32) | right) & U64_MASK
    fn09_fp = _rotr64(combined ^ ((pages * 17) & U64_MASK), 5)

    # fn10
    x = (fn02_hash ^ cached_hash ^ _rotl64(d_tag, 13) ^ fn07_folded ^ _rotr64(fn09_fp, 7)) & U64_MASK
    if x == 0:
        x = 0x9E3779B97F4A7C15
    lcg = (fn04_mix ^ fn07_crc) & U32_MASK
    for i in range(FN10_EXTRA_ROUNDS):
        x ^= x >> 12
        x ^= (x << 25) & U64_MASK
        x ^= x >> 27
        x = (x * 0x2545F4914F6CDD1D) & U64_MASK
        lcg = (lcg * 1664525 + 1013904223) & U32_MASK
        rev = _rev32(lcg ^ ((x >> 32) & U32_MASK))
        x = (x ^ ((rev << 16) & U64_MASK) ^ i) & U64_MASK
    fn10_ck = (((x ^ (x >> 32)) & U32_MASK) ^ lcg) & U32_MASK
    fn10_fl = 0x03 | (0x04 if (fn10_ck & 1) == 0 else 0)
    return {
        "fn01_raw": guid,
        "fn01_hash": cached_hash,
        "fn02_hash": fn02_hash,
        "fn03": (d_total, d_free, d_fs_id, d_sectors, d_tag),
        "fn04_mix": fn04_mix,
        "fn05_hex": fn05_hex,
        "fn06_score": fn06_score,
        "fn07": (fn07_crc, fn07_folded),
        "fn08": fn08_s,
        "fn09_fp": fn09_fp,
        "fn10": (x, fn10_ck, fn10_fl, x.bit_count()),
    }


class TestAll10Win32Emulator(unittest.TestCase):
    def _verify_profile(self, pname: str, rep: dict) -> None:
        exp = ref_all_10(PROFILES[pname])
        self.assertEqual(rep["loaded_base"], "0x200000000")
        self.assertEqual(rep["relocs_applied"], 24)
        self.assertFalse(rep["null_page_mapped"])
        self.assertEqual(rep["exports_executed"], 10)
        self.assertTrue(rep["all_callee_saved_ok"])
        f = rep["functions"]

        self.assertEqual(f["fn01_fetch_and_store_hwid"]["cached_hwid_raw"], exp["fn01_raw"])
        self.assertEqual(int(f["fn01_fetch_and_store_hwid"]["cached_hwid_hash"], 16), exp["fn01_hash"])
        self.assertEqual(int(f["fn02_hash_hwid_param"]["hash"], 16), exp["fn02_hash"])

        d = f["fn03_fetch_disk_into_struct"]
        self.assertEqual(
            (d["total_bytes"], d["free_bytes"], int(d["fs_id"], 16), d["raw_block_sectors"], int(d["derived_tag"], 16)),
            exp["fn03"],
        )
        self.assertEqual(int(f["fn04_mix_disk_params"]["mix"], 16), exp["fn04_mix"])
        self.assertEqual(f["fn05_derive_hwid_key_inplace"]["derived_hex"], exp["fn05_hex"])
        self.assertAlmostEqual(f["fn06_fetch_system_score"]["score"], exp["fn06_score"], delta=1e-12)

        f7 = f["fn07_fold_hwid_and_disk"]
        self.assertEqual(f7["ret"], 0)
        self.assertEqual((int(f7["out_crc"], 16), int(f7["out_folded"], 16)), exp["fn07"])
        self.assertEqual(f7["marker_events"], ["BEGIN:fn07_fold_hwid_and_disk", "END"])

        self.assertEqual(f["fn08_fetch_and_scramble_hostinfo"]["scrambled_host"], exp["fn08"])
        self.assertEqual(int(f["fn09_fetch_cpu_ram_fingerprint"]["fingerprint"], 16), exp["fn09_fp"])

        f10 = f["fn10_update_session_state"]
        self.assertEqual(
            (int(f10["session_token"], 16), int(f10["checksum"], 16), int(f10["flags"], 16), f10["popcount_ret"]),
            exp["fn10"],
        )
        api_syms = {f"{c['dll']}!{c['symbol']}" for c in rep["api_calls"]}
        for must in (
            "ADVAPI32.dll!RegOpenKeyExA",
            "ADVAPI32.dll!RegQueryValueExA",
            "ADVAPI32.dll!RegCloseKey",
            "KERNEL32.dll!GetDiskFreeSpaceExA",
            "KERNEL32.dll!GetVolumeInformationA",
            "KERNEL32.dll!GetSystemInfo",
            "KERNEL32.dll!GlobalMemoryStatusEx",
            "KERNEL32.dll!GetComputerNameA",
            "KERNEL32.dll!GetNativeSystemInfo",
            "api-ms-win-crt-math-l1-1-0.dll!log2",
            "api-ms-win-crt-stdio-l1-1-0.dll!__stdio_common_vsprintf",
            "api-ms-win-crt-string-l1-1-0.dll!strlen",
            "VMProtectSDK64.dll!VMProtectBeginVirtualization",
            "VMProtectSDK64.dll!VMProtectEnd",
        ):
            self.assertIn(must, api_syms, f"{pname}: missing API {must}")

    def test_all_three_hardware_profiles_exact(self) -> None:
        scores = {}
        tokens = set()
        for pname in ("default", "minimal-vm", "high-spec"):
            rep = run_all_10(SDK_DLL, pname, TARGET_BASE)
            self._verify_profile(pname, rep)
            scores[pname] = rep["functions"]["fn06_fetch_system_score"]["score"]
            tokens.add(rep["functions"]["fn10_update_session_state"]["session_token"])
        self.assertLess(scores["minimal-vm"], scores["default"])
        self.assertLess(scores["default"], scores["high-spec"])
        self.assertEqual(len(tokens), 3)

    def test_saved_win_all10_api_json(self) -> None:
        self.assertTrue(OUT_JSON.is_file(), f"Missing {OUT_JSON}")
        data = json.loads(OUT_JSON.read_text(encoding="utf-8"))
        self.assertEqual(data["loaded_base"], "0x200000000")
        self.assertEqual(set(data["profiles"].keys()), {"default", "minimal-vm", "high-spec"})
        for pname, rep in data["profiles"].items():
            self._verify_profile(pname, rep)

    def test_cli_single_profile_json(self) -> None:
        cp = subprocess.run(
            [sys.executable, "-B", str(EMU_SCRIPT), "--profile", "high-spec", "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(cp.returncode, 0, cp.stderr)
        rep = json.loads(cp.stdout)
        self._verify_profile("high-spec", rep)


if __name__ == "__main__":
    unittest.main()
