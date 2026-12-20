#!/usr/bin/env python3
"""Unit tests for PE64 code-cave & .patch-section detour patcher (Wave 20)."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

RE_LAB = Path(__file__).resolve().parent
if str(RE_LAB) not in sys.path:
    sys.path.insert(0, str(RE_LAB))

from pe_detour_and_patcher import (  # noqa: E402
    DEFAULT_DLL,
    DEFAULT_FUNC,
    DetourError,
    _decode_safe_prologue,
    patch_pe_detour,
    run_detour_pipeline,
)

SCRIPT_PATH = RE_LAB / "pe_detour_and_patcher.py"


class PeDetourPatcherTests(unittest.TestCase):
    def test_cave_and_section_modes_clean_and_reloc_safe(self) -> None:
        orig_sha = hashlib.sha256(DEFAULT_DLL.read_bytes()).hexdigest()
        for mode, exp_sec, exp_tramp in (
            ("cave", ".text", "0x2490"),
            ("section", ".patch", "0x22000"),
        ):
            rep = run_detour_pipeline(DEFAULT_DLL, mode=mode, export_name=DEFAULT_FUNC)
            self.assertTrue(rep["ok"], f"{mode} failed")
            self.assertTrue(rep["source_unchanged"])
            self.assertTrue(rep["integrity_audit"]["clean"])
            self.assertTrue(rep["integrity_audit"]["checksum_valid"])
            self.assertEqual(rep["integrity_audit"]["anomalies"], [])

            pt = rep["patch"]
            self.assertEqual(pt["placement"]["section"], exp_sec)
            self.assertEqual(pt["trampoline_rva"], exp_tramp)
            self.assertEqual(pt["displaced_len"], 5)
            self.assertEqual(pt["trampoline_len"], 25)
            self.assertTrue(pt["detour_hex"].startswith("e9"))

            for key in ("verify_0x200000000", "verify_0x300000000"):
                v = rep[key]
                self.assertFalse(v["null_page_mapped"])
                self.assertTrue(v["all_match"])
                self.assertTrue(v["all_callee_ok"])
                self.assertTrue(v["counter_ok"])
                self.assertEqual(v["counter_series"], [0, 1, 2, 3, 4])
                for c in v["calls"]:
                    self.assertGreater(c["patched_steps"], c["orig_steps"])

        # Ensure source DLL was never mutated on disk
        self.assertEqual(hashlib.sha256(DEFAULT_DLL.read_bytes()).hexdigest(), orig_sha)

    def test_negative_guards(self) -> None:
        src_bytes = DEFAULT_DLL.read_bytes()
        # 1. Code cave too small for requested size
        with self.assertRaises(DetourError) as ctx_cave:
            patch_pe_detour(src_bytes, mode="cave", export_name=DEFAULT_FUNC, min_cave_bytes=4096)
        self.assertIn("insufficient_code_cave", str(ctx_cave.exception))

        # 2. RIP-relative instruction inside the 5-byte prologue window
        with self.assertRaises(DetourError) as ctx_rip:
            _decode_safe_prologue(b"\x48\x8B\x05\x10\x00\x00\x00\xC3", min_bytes=5)
        self.assertIn("rip_relative_in_prolog", str(ctx_rip.exception))

        # 3. Unknown opcode / unsafe prologue boundary
        with self.assertRaises(DetourError) as ctx_bad:
            _decode_safe_prologue(b"\x0F\x05\xC3\x90\x90\x90", min_bytes=5)
        self.assertIn("bad_instruction_boundary", str(ctx_bad.exception))

    def test_cli_out_and_json(self) -> None:
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        with tempfile.TemporaryDirectory(prefix="re_lab_detour_test_") as td:
            out_dll = Path(td) / "patched_sec.dll"
            proc = subprocess.run(
                [sys.executable, "-B", str(SCRIPT_PATH), "--mode", "section", "--out", str(out_dll), "--json"],
                capture_output=True,
                text=True,
                check=False,
                env=env,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertTrue(out_dll.is_file())
            payload = json.loads(proc.stdout)
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["patch"]["placement"]["section"], ".patch")
            self.assertEqual(payload["patch"]["placement"]["new_number_of_sections"], 21)
            self.assertEqual(payload["patch"]["placement"]["patch_characteristics"], "0x60000020")


if __name__ == "__main__":
    unittest.main()
