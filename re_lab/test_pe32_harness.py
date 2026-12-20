#!/usr/bin/env python3
"""Unit tests for the reusable PE32 (i386) mapper & Unicorn `UC_MODE_32` harness (Wave 33)."""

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
_DLL = _THIS_DIR / "toy_cconv_x86.dll"
_SCRIPT = _THIS_DIR / "pe32_emu_harness.py"


class Pe32EmuHarnessTests(unittest.TestCase):
    """Verifies PE32 header parsing, HIGHLOW relocation, 5 x86-32 ABIs, and negatives."""

    def test_all_5_conventions_dual_base_and_negatives(self) -> None:
        """Runs `pe32_emu_harness.py --dll toy_cconv_x86.dll --json` and validates invariants."""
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
        self.assertEqual([b["loaded_base"] for b in rep["bases"]], ["0x20000000", "0x30000000"])

        for b in rep["bases"]:
            self.assertEqual(b["preferred_base"], "0x10000000")
            self.assertEqual(b["base_of_data"], "0x3000")
            self.assertGreater(b["relocs_applied"], 100)
            self.assertTrue(b["checksum_ok"])
            self.assertFalse(b["null_page_mapped"])
            self.assertEqual(len(b["calls"]), 5)
            for c in b["calls"]:
                self.assertTrue(c["match"])
                self.assertTrue(c["esp_ok"])
                self.assertTrue(c["callee_saved_ok"])
            by_name = {c["export"]: c for c in b["calls"]}
            self.assertEqual(by_name["cc_cdecl_mix"]["esp_delta"], 4)
            self.assertEqual(by_name["cc_stdcall_mix"]["esp_delta"], 12)
            self.assertEqual(by_name["cc_fastcall_mix"]["esp_delta"], 8)
            self.assertEqual(by_name["cc_thiscall_mix"]["esp_delta"], 8)
            self.assertEqual(by_name["cc_ret64_pair"]["esp_delta"], 4)
            self.assertEqual(by_name["cc_ret64_pair"]["edx"], "0x1da47ca3")
            self.assertEqual(by_name["cc_ret64_pair"]["eax"], "0x855524a8")

        neg = rep["negative_probes"]
        self.assertTrue(neg["ok"])
        self.assertTrue(neg["pe32plus_rejected"])
        self.assertTrue(neg["corrupt_reloc_rejected"])
        self.assertTrue(neg["missing_export_detected"])

    def test_direct_module_import_and_no_venv_cli(self) -> None:
        """Checks PE32-vs-PE32+ rejection directly and verifies `--no-venv --json`."""
        if str(_THIS_DIR) not in sys.path:
            sys.path.insert(0, str(_THIS_DIR))
        from pe32_emu_harness import load_pe32_image

        with self.assertRaises(ValueError):
            load_pe32_image(_THIS_DIR / "obf_bench.dll")

        pe = load_pe32_image(_DLL, target_base=0x20000000)
        self.assertEqual(pe.magic, 0x010B)
        self.assertEqual(pe.machine, 0x014C)
        self.assertTrue(pe.checksum_ok)
        self.assertGreater(len(pe.imports), 0)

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
