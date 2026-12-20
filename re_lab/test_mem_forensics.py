#!/usr/bin/env python3
"""Strict stdlib unittest suite for re_lab/win_pe_mem_forensics.py.

Verifies:
  1. Packer 4-KB page diff (`.payld` only, 0 `.text` changes, slice entropy
     7.2556 -> 3.1589, materialized HELLO_FROM_PACKED_SECTION_2026, clean IAT)
  2. all10 4-KB page diff (`.bss` only, 44 B changed, 0 `.text` changes,
     materialized MachineGuid + heap scrambled_host, clean 41-slot IAT)
  3. Simulated IAT hook detection (flags exact slot, DLL, API, CRITICAL_IAT_HOOK)
     and redirected-thunk detection (REDIRECTED_THUNK)
  4. CLI `--target both --json`
"""

from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

RE_LAB = Path(__file__).resolve().parent
REPO_ROOT = RE_LAB.parent
DEMO_DLL = RE_LAB / "toy_packed_demo.dll"
SDK_DLL = REPO_ROOT / "vmp_c_demo_sdk.dll"
SCRIPT = RE_LAB / "win_pe_mem_forensics.py"

if str(RE_LAB) not in sys.path:
    sys.path.insert(0, str(RE_LAB))

from win_pe_emu_harness import load_pe64_image  # noqa: E402
from win_pe_mem_forensics import (  # noqa: E402
    analyze_all10_target,
    analyze_packer_target,
    expected_iat_map,
    scan_iat_integrity,
    simulate_iat_hook,
)


class TestMemoryForensicsAndIatScan(unittest.TestCase):
    def test_packer_page_diff_and_materialized_marker(self) -> None:
        rep = analyze_packer_target(DEMO_DLL, base=0x200000000)
        d = rep["diff"]
        self.assertEqual(d["total_pages_scanned"], 14)
        self.assertEqual(d["modified_pages_count"], 1)
        self.assertEqual(d["text_pages_modified"], 0)
        mp = d["modified_pages"][0]
        self.assertEqual(mp["section"], ".payld")
        self.assertEqual(mp["page_rva"], "0x4000")
        self.assertEqual(mp["perms"], "RW-")
        self.assertGreater(mp["changed_bytes"], 240)
        self.assertAlmostEqual(mp["slice_entropy_before"], 7.2556, delta=1e-3)
        self.assertAlmostEqual(mp["slice_entropy_after"], 3.1589, delta=1e-3)
        self.assertIn("HELLO_FROM_PACKED_SECTION_2026", mp["new_ascii_strings"])
        self.assertEqual(rep["unpack_fnv1a"], "0xbe4bcb10")
        self.assertTrue(rep["iat_scan"]["clean"])
        self.assertEqual(rep["iat_scan"]["total_slots_checked"], 27)
        self.assertEqual(rep["iat_scan"]["hooks_found"], 0)

    def test_all10_bss_diff_and_heap_strings(self) -> None:
        rep = analyze_all10_target(SDK_DLL, base=0x200000000, profile="default")
        d = rep["diff"]
        self.assertEqual(d["total_pages_scanned"], 14)
        self.assertEqual(d["modified_pages_count"], 1)
        self.assertEqual(d["text_pages_modified"], 0)
        mp = d["modified_pages"][0]
        self.assertEqual(mp["section"], ".bss")
        self.assertEqual(mp["page_rva"], "0x9000")
        self.assertEqual(mp["changed_bytes"], 44)  # 36 B raw + 8 B hash
        self.assertEqual(mp["page_entropy_before"], 0.0)
        self.assertGreater(mp["page_entropy_after"], 0.1)
        self.assertIn("00112233-4455-6677-8899-aabbccddeeff", mp["new_ascii_strings"])
        self.assertIn("00112233-4455-6677-8899-aabbccddeeff", rep["new_heap_strings"])
        self.assertIn(rep["scrambled_host"], rep["new_heap_strings"])
        self.assertEqual(rep["scrambled_host"], "1E1DA897C470BC3BA1B223FE284B16B1")
        self.assertTrue(rep["iat_scan"]["clean"])
        self.assertEqual(rep["iat_scan"]["total_slots_checked"], 41)

    def test_simulated_iat_hook_detected_with_exact_api(self) -> None:
        pe = load_pe64_image(SDK_DLL, target_base=0x200000000)
        exp = expected_iat_map(pe)
        self.assertTrue(scan_iat_integrity(pe, exp)["clean"])

        # 1) External hook pointer -> CRITICAL_IAT_HOOK
        hook_va = 0x200001000  # .text instead of IAT_TRAP
        slot_va = simulate_iat_hook(pe, "RegOpenKeyExA", hook_va)
        scan1 = scan_iat_integrity(pe, exp)
        self.assertFalse(scan1["clean"])
        self.assertEqual(scan1["hooks_found"], 1)
        h = scan1["hooks"][0]
        self.assertEqual(h["slot_va"], f"0x{slot_va:x}")
        self.assertEqual(h["dll"], "ADVAPI32.dll")
        self.assertEqual(h["symbol"], "RegOpenKeyExA")
        self.assertEqual(h["actual_va"], f"0x{hook_va:x}")
        self.assertEqual(h["severity"], "CRITICAL_IAT_HOOK")

        # 2) Redirected to another thunk inside IAT_TRAP -> REDIRECTED_THUNK
        other_thunk = next(th.thunk_va for th in pe.imports if th.symbol == "RegCloseKey")
        simulate_iat_hook(pe, "RegOpenKeyExA", other_thunk)
        scan2 = scan_iat_integrity(pe, exp)
        self.assertEqual(scan2["hooks_found"], 1)
        self.assertEqual(scan2["hooks"][0]["severity"], "REDIRECTED_THUNK")

    def test_cli_both_json(self) -> None:
        cp = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--target", "both", "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(cp.returncode, 0, cp.stderr)
        data = json.loads(cp.stdout)
        self.assertEqual(set(data.keys()), {"packer", "all10"})
        self.assertEqual(data["packer"]["diff"]["modified_pages_count"], 1)
        self.assertEqual(data["all10"]["diff"]["modified_pages_count"], 1)
        self.assertTrue(data["packer"]["iat_scan"]["clean"])
        self.assertTrue(data["all10"]["iat_scan"]["clean"])


if __name__ == "__main__":
    unittest.main()
