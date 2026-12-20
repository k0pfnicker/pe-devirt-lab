#!/usr/bin/env python3
"""Unit-Tests fuer `unicorn_unpack_pipeline.py` (RE-Lab Welle 25).

Verifiziert:
  1. Sauberes `--no-venv`-JSON-Fallback-Verhalten unter System-`python3`,
  2. Vollstaendige End-to-End-Pipeline (`pack -> Unicorn-2 unpack -> RAM-Dump ->
     PE64-Rebuild -> pefile + pe_integrity -> Capstone-CFG -> Re-Emu @ 0x180000000
     & 0x300000000 -> Speedup-Vergleich -> 1-Byte-Tamper-Negativtest`),
  3. Persistenz bei explizitem `--out-dir` innerhalb eines `TemporaryDirectory`.
"""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

LAB_DIR = Path(__file__).resolve().parent
SCRIPT = LAB_DIR / "unicorn_unpack_pipeline.py"


class TestUnicornUnpackPipeline(unittest.TestCase):
    """Testsuite fuer die End-to-End Unicorn-2 Unpack-, Rebuild- & Re-Emu-Pipeline."""

    def test_01_no_venv_fallback(self) -> None:
        """Verifiziert das saubere JSON-Fallback-Verhalten ohne `.venv`-Delegation."""
        proc = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--no-venv", "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        data = json.loads(proc.stdout)
        self.assertIn(data["status"], ("ok", "unavailable"))

    def test_02_full_pipeline_compare_stdlib_and_tamper(self) -> None:
        """Prueft alle Pipeline-Stufen, Doppelvalidierung, Dual-Base-Re-Emu & Negativtest."""
        proc = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--compare-stdlib", "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        rep = json.loads(proc.stdout)
        self.assertEqual(rep["status"], "ok")
        self.assertTrue(rep["all_ok"])
        self.assertTrue(rep["source_dll_unchanged"])

        uc = rep["unicorn_unpack"]
        self.assertEqual(uc["write_hook_bytes"], 256)
        self.assertEqual(uc["unique_bytes_written"], 256)
        self.assertLess(uc["post_entropy"], uc["pre_entropy"])
        self.assertEqual(uc["pre_marker_hits"], 0)
        self.assertEqual(uc["post_marker_hits"], 1)
        self.assertTrue(uc["fnv1a_match"])
        self.assertTrue(uc["callee_saved_ok"])

        rb = rep["rebuild"]
        self.assertEqual(rb["runtime_sections_kept"], 12)
        self.assertEqual(rb["debug_sections_dropped"], 9)
        self.assertEqual(rb["iat_slots_restored"], 27)
        self.assertEqual(rb["dir64_reversed"], 24)
        self.assertTrue(all(rb["directory_checks"].values()))

        pf = rep["pefile_validation"]
        self.assertTrue(pf["checksum_valid"])
        self.assertEqual(pf["num_sections"], 12)
        self.assertEqual(pf["dir64_relocs"], 24)

        ig = rep["integrity_audit"]
        self.assertTrue(ig["clean"])
        self.assertEqual(ig["anomalies"], [])

        self.assertEqual(rep["capstone_cfg"]["toy_verify_checksum"]["insns"], 17)
        self.assertEqual(rep["capstone_cfg"]["toy_verify_checksum"]["loops"], 1)

        r1 = rep["reemulation"]["base_180"]
        r3 = rep["reemulation"]["base_300"]
        self.assertEqual(r1["fnv1a_hex"], "0xbe4bcb10")
        self.assertEqual(r3["fnv1a_hex"], "0xbe4bcb10")
        self.assertTrue(r1["callee_saved_ok"] and r3["callee_saved_ok"])

        sc = rep["stdlib_comparison"]
        self.assertTrue(sc["sha256_parity_with_stdlib"])
        self.assertTrue(sc["sha256_parity_with_orig"])
        self.assertGreater(sc["speedup_stub_warm_vs_stdlib"], 50.0)

        nt = rep["negative_test"]
        self.assertTrue(nt["tamper_detected"])
        self.assertTrue(nt["crc_mismatch"])
        self.assertTrue(nt["sha256_mismatch"])

    def test_03_explicit_out_dir(self) -> None:
        """Prueft, dass `--out-dir` die temporaere gepackte und rekonstruierte DLL schreibt."""
        with tempfile.TemporaryDirectory(prefix="vmp_uc_test_") as td:
            out_dir = Path(td)
            proc = subprocess.run(
                [sys.executable, "-B", str(SCRIPT), "--out-dir", str(out_dir), "--json"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            rep = json.loads(proc.stdout)
            self.assertTrue(rep["all_ok"])
            self.assertTrue((out_dir / "toy_packed_temp.dll").is_file())
            self.assertTrue((out_dir / "toy_rebuilt_from_uc.dll").is_file())


if __name__ == "__main__":
    unittest.main()
