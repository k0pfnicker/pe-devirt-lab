#!/usr/bin/env python3
"""Unit tests for the 32-bit x86 `FS:[0]` SEH-chain & `call $+5; pop` PIC emulator (Wave 34)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

_THIS_DIR = Path(__file__).resolve().parent
_ROOT_DIR = _THIS_DIR.parent
_VENV_PY = _ROOT_DIR / ".venv" / "bin" / "python"
_DLL = _THIS_DIR / "toy_seh_pic_x86.dll"
_SCRIPT = _THIS_DIR / "pe32_seh_pic_emulator.py"


class Pe32SehPicEmulatorTests(unittest.TestCase):
    """Verifies GDT/FS:[0] findings, static PIC/SEH detection, and Dual-Base recovery."""

    def test_gdt_probe_static_scan_and_dual_base_seh_pic(self) -> None:
        """Runs `pe32_seh_pic_emulator.py --json` and validates all Dual-Base invariants."""
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        proc = subprocess.run(
            [sys.executable, "-B", str(_SCRIPT), "--dll", str(_DLL), "--json"],
            capture_output=True,
            text=True,
            check=True,
            env=env,
        )
        rep = json.loads(proc.stdout)
        self.assertTrue(rep["all_checks_ok"])

        fp = rep["uc_mode_32_fs_probe"]
        self.assertFalse(fp["fs_base_msr_works_in_uc_mode_32"])
        self.assertTrue(fp["gdt_fs_selector_works_in_uc_mode_32"])

        st = rep["static_scan"]
        self.assertEqual(len(st["pic_call_pop_sites"]), 2)
        self.assertEqual(len(st["fs0_seh_instructions"]), 3)
        self.assertEqual(st["x86_pic_lookup_highlow_relocs"], [])
        self.assertEqual(st["x86_seh_guarded_highlow_relocs"], [])

        self.assertEqual([b["loaded_base"] for b in rep["bases"]], ["0x20000000", "0x30000000"])
        for b in rep["bases"]:
            self.assertTrue(b["checksum_ok"])
            self.assertFalse(b["null_page_mapped"])
            self.assertTrue(all(p["ok"] for p in b["pic_checks"]))

            sc = b["seh_cases"]
            self.assertEqual(sc["normal"]["status"], "RETURNED_NORMAL")
            self.assertEqual(sc["normal"]["result_hex"], "0x1357253c")
            self.assertEqual(sc["normal"]["fs0_after"], "0xffffffff")
            self.assertTrue(sc["normal"]["callee_saved_ok"])

            for fkey, code, res_hex in (
                ("fault_access_violation", "0xc0000005", "0x5e400047"),
                ("fault_div_by_zero", "0xc0000094", "0x5e4000d6"),
            ):
                fc = sc[fkey]
                self.assertEqual(fc["status"], "RECOVERED_BY_FS0_SEH")
                self.assertEqual(fc["exception"]["code"], code)
                self.assertNotEqual(fc["exception"]["fs0_at_fault"], "0xffffffff")
                self.assertEqual(fc["result_hex"], res_hex)
                self.assertEqual(fc["fs0_after"], "0xffffffff")
                self.assertTrue(fc["fs0_restored_ok"])
                self.assertTrue(fc["callee_saved_ok"])

            unh = sc["unhandled_negative"]
            self.assertEqual(unh["status"], "UNHANDLED_EXCEPTION")
            self.assertEqual(unh["exception"]["fs0_at_fault"], "0xffffffff")

    def test_pe32_headers_and_no_venv_flag(self) -> None:
        """Checks PE32 headers via `load_pe32_image` and direct `--no-venv` execution."""
        if str(_THIS_DIR) not in sys.path:
            sys.path.insert(0, str(_THIS_DIR))
        from pe32_emu_harness import load_pe32_image

        pe = load_pe32_image(_DLL, target_base=0x20000000)
        self.assertEqual(pe.magic, 0x010B)
        self.assertEqual(pe.machine, 0x014C)
        self.assertTrue(pe.checksum_ok)
        self.assertEqual(sorted(pe.exports.keys()), ["x86_pic_lookup", "x86_seh_guarded", "x86_seh_unhandled"])

        py_exe = str(_VENV_PY) if _VENV_PY.is_file() else sys.executable
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        proc = subprocess.run(
            [py_exe, "-B", str(_SCRIPT), "--dll", str(_DLL), "--no-venv", "--json"],
            capture_output=True,
            text=True,
            check=True,
            env=env,
        )
        rep = json.loads(proc.stdout)
        self.assertTrue(rep["all_checks_ok"])


if __name__ == "__main__":
    unittest.main()
