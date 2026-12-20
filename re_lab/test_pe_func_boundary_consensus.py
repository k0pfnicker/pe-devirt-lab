#!/usr/bin/env python3
"""Unit-Tests fuer re_lab/pe_func_boundary_consensus.py (Stdlib + optionales Capstone)."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import unittest

LAB_DIR = Path(__file__).resolve().parent
SCRIPT = LAB_DIR / "pe_func_boundary_consensus.py"

if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

import pe_func_boundary_consensus as pfc  # noqa: E402


class TestPeFuncBoundaryConsensus(unittest.TestCase):
    """Prueft 4-Signal-Konsens, P/R/F1, Strip-Stabilitaet und statische Hygiene."""

    def test_01_no_glob_and_fixed_8_list(self) -> None:
        """Prueft `0 glob/rglob` und exakt 8 feste DLL-Eintraege."""
        src = SCRIPT.read_text(encoding="utf-8")
        self.assertNotIn(".glob(", src)
        self.assertNotIn(".rglob(", src)
        self.assertEqual(len(pfc.FIXED_8_DLLS), 8)
        self.assertEqual(len(set(pfc.FIXED_8_DLLS)), 8)

    def test_02_no_venv_fallback(self) -> None:
        """Prueft lauffaehigen Stdlib-Fallback (`stdlib_e8_fallback`) mit `--no-venv`."""
        proc = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--no-venv", "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        data = json.loads(proc.stdout)
        self.assertEqual(data["dll_count"], 8)
        self.assertEqual(data["s3_mode"], "stdlib_e8_fallback")
        self.assertGreater(data["micro_metrics"]["UNION"]["f1"], 0.80)

    def test_03_full_capstone_consensus_and_strip_check(self) -> None:
        """Prueft P/R/F1, `S4`-VTable/TLS-Treffer und `Delta=0` nach `strip --strip-all`."""
        proc = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--summary", "--strip-check", "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        data = json.loads(proc.stdout)
        self.assertEqual(data["schema"], "re_lab.pe_func_boundary_consensus.v1")
        self.assertEqual(data["dll_count"], 8)
        self.assertTrue(data["strip_all_delta_zero"], msg=data["strip_check"])

        mm = data["micro_metrics"]
        self.assertEqual(mm["S1_exports"]["precision"], 1.0)
        self.assertEqual(mm["S4_reloc_dir64"]["precision"], 1.0)
        self.assertEqual(mm["CONSENSUS_GE2"]["precision"], 1.0)
        if pfc.find_capstone_python() is not None:
            self.assertEqual(mm["S3_calls"]["fp"], 0)
            self.assertEqual(mm["S3_calls"]["precision"], 1.0)

        by_dll = {r["dll"]: r for r in data["dlls"]}
        # S4 findet alle 6 indirekten VTable-Leaves (+4 CRT = 10) und 2 Custom-TLS-Callbacks (+4 CRT = 6)
        self.assertEqual(by_dll["toy_vtable_demo.dll"]["metrics"]["S4_reloc_dir64"]["tp"], 10)
        self.assertEqual(by_dll["toy_tls_demo.dll"]["metrics"]["S4_reloc_dir64"]["tp"], 6)

        for sc in data["strip_check"]:
            self.assertTrue(sc["delta_zero"], msg=sc)
            self.assertLess(sc["size_after"], sc["size_before"])

    def test_04_text_cli_smoke(self) -> None:
        """Prueft kompakte Textausgabe mit `--summary --strip-check`."""
        proc = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--summary", "--strip-check"],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("CONSENSUS_GE2", proc.stdout)
        self.assertIn("delta_zero=True", proc.stdout)


if __name__ == "__main__":
    unittest.main()
