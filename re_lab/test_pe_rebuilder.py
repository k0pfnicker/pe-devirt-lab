#!/usr/bin/env python3
"""Strict stdlib unittest suite for re_lab/win_pe_rebuilder.py.

Tests the full 5-stage cycle:
  orig -> packed -> emulated dump (@0x200000000) -> rebuilt.dll (@0x180000000)
  -> static analyze_artifact/objdump + re-emulation (@0x180000000 & @0x300000000),
plus truncated-dump negative test and CLI --pack-dump-rebuild --json.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

RE_LAB = Path(__file__).resolve().parent
DEMO_DLL = RE_LAB / "toy_packed_demo.dll"
SCRIPT = RE_LAB / "win_pe_rebuilder.py"

if str(RE_LAB) not in sys.path:
    sys.path.insert(0, str(RE_LAB))

from win_pe_emu_harness import HarnessError  # noqa: E402
from win_pe_rebuilder import rebuild_pe64_from_virtual_dump, run_pack_dump_rebuild  # noqa: E402


class TestPeRebuilder(unittest.TestCase):
    def test_full_5_stage_cycle_and_dual_base_reemulation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_dll = Path(td) / "rebuilt_demo.dll"
            rep = run_pack_dump_rebuild(DEMO_DLL, out_dll=out_dll)
            self.assertTrue(out_dll.is_file())

            # Stage 1: Pack
            self.assertEqual(rep["pack"]["packed_marker_hits_on_disk"], 0)
            self.assertGreater(rep["pack"]["entropy_delta"], 3.5)

            # Stage 2: Virtual dump
            self.assertEqual(rep["unpack_dump"]["loaded_base"], "0x200000000")
            self.assertTrue(rep["unpack_dump"]["sha256_parity"])
            self.assertFalse(rep["unpack_dump"]["null_page_mapped"])

            # Stage 3: Rebuild
            rb = rep["rebuild"]
            self.assertEqual(rb["target_image_base"], "0x180000000")
            self.assertEqual(rb["reverse_reloc_delta"], "-0x80000000")
            self.assertEqual(rb["runtime_sections_kept"], 12)
            self.assertEqual(rb["debug_sections_dropped"], 9)
            self.assertEqual(rb["iat_slots_restored"], 27)
            self.assertEqual(rb["dir64_reversed"], 24)
            self.assertTrue(all(rb["directory_checks"].values()))
            self.assertEqual(rb["rebuilt_size_bytes"] % 0x200, 0)

            # Stage 4: Static proof
            vf = rep["verify"]
            sa = vf["static_analyze_artifact"]
            self.assertTrue(sa["checksum_valid"])
            self.assertEqual(sa["image_base"], "0x180000000")
            self.assertEqual(sa["total_exports"], 4)
            self.assertEqual(sa["num_sections"], 12)
            self.assertEqual(sa["import_dll_count"], 6)
            self.assertTrue(vf["objdump_ok"])
            self.assertEqual(vf["marker_hits_in_rebuilt_disk"], 1)
            self.assertTrue(vf["payld_sha256_match"])
            self.assertEqual(vf["trap_ptr_hits_on_disk"], 0)

            # Stage 5: Re-emulation at 0x180000000 and 0x300000000
            for base_hex, exp_payld in [
                ("0x180000000", "0x180004000"),
                ("0x300000000", "0x300004000"),
            ]:
                info = vf["re_emulation"][base_hex]
                self.assertEqual(info["relocs_applied"], 24)
                self.assertEqual(info["payld_va"], exp_payld)
                self.assertEqual(info["fnv1a"], "0xbe4bcb10")
                self.assertTrue(info["fnv1a_ok"])
                self.assertTrue(info["callee_saved_ok"])

    def test_truncated_dump_fails_loudly(self) -> None:
        with self.assertRaises(HarnessError):
            rebuild_pe64_from_virtual_dump(b"MZ" + b"\x00" * 1024, dump_loaded_base=0x200000000)

        # Valid MZ/PE header but truncated below SizeOfImage
        raw = DEMO_DLL.read_bytes()[:0x4000]
        with self.assertRaises(HarnessError):
            rebuild_pe64_from_virtual_dump(raw, dump_loaded_base=0x200000000)

    def test_cli_pack_dump_rebuild_json(self) -> None:
        cp = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--pack-dump-rebuild", "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(cp.returncode, 0, cp.stderr)
        data = json.loads(cp.stdout)
        self.assertTrue(data["verify"]["static_analyze_artifact"]["checksum_valid"])
        self.assertTrue(data["verify"]["payld_sha256_match"])
        self.assertEqual(data["verify"]["trap_ptr_hits_on_disk"], 0)
        self.assertTrue(data["verify"]["re_emulation"]["0x300000000"]["fnv1a_ok"])


if __name__ == "__main__":
    unittest.main()
