#!/usr/bin/env python3
"""Unit-Tests fuer re_lab/pe_all19_health_check.py (Stdlib + optionales pefile)."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import unittest

LAB_DIR = Path(__file__).resolve().parent
SCRIPT = LAB_DIR / "pe_all19_health_check.py"

if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

import pe_all19_health_check as ph  # noqa: E402


class TestPeAll19HealthCheck(unittest.TestCase):
    """Prueft 19-DLL-Gesundheit, Imphash-, COFF-nm-Paritaet und CLI-Modi."""

    def test_01_no_glob_and_fixed_19_list(self) -> None:
        """Prueft `0 glob/rglob` und exakt 19 eindeutige feste DLL-Eintraege."""
        src = SCRIPT.read_text(encoding="utf-8")
        self.assertNotIn(".glob(", src)
        self.assertNotIn(".rglob(", src)
        self.assertEqual(len(ph.FIXED_19_DLLS), 19)
        self.assertEqual(len(set(ph.FIXED_19_DLLS)), 19)
        for rel in ph.NEW_3_W28_W30_DLLS:
            self.assertIn(rel, ph.FIXED_19_DLLS)

    def test_02_all19_health_coff_and_imphash(self) -> None:
        """Prueft `19/19 clean`, `cs_ok`, `coff_nm` und `pefile`-`Imphash`."""
        p_std = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--no-venv", "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        d_std = json.loads(p_std.stdout)
        self.assertEqual(d_std["schema"], "re_lab.pe_all19_health_check.v1")
        self.assertEqual(d_std["dll_count"], 19)
        self.assertEqual(d_std["clean_count"], 19)
        self.assertEqual(d_std["checksum_ok_count"], 19)
        self.assertEqual(d_std["error_warn_anomalies"], 0)
        self.assertEqual(d_std["coff_parity_ok_count"], 19)
        self.assertTrue(d_std["all_clean"])
        self.assertTrue(d_std["all_coff_parity_ok"])
        self.assertFalse(d_std["pefile_checked"])
        self.assertEqual(len(d_std["new_3_delta"]), 3)

        by_new = {r["dll"]: r for r in d_std["new_3_delta"]}
        self.assertIn("STRING_ENC", by_new["toy_str_enc_demo.dll"]["feature_tags"])
        self.assertIn("VTABLE_DEMO", by_new["toy_vtable_demo.dll"]["feature_tags"])
        self.assertIn("ENC_VM_WIPE", by_new["toy_enc_vm_demo.dll"]["feature_tags"])

        if ph.find_pefile_python() is not None:
            p_pef = subprocess.run(
                [sys.executable, "-B", str(SCRIPT), "--json"],
                capture_output=True,
                text=True,
                check=True,
            )
            d_pef = json.loads(p_pef.stdout)
            self.assertTrue(d_pef["pefile_checked"])
            self.assertEqual(d_pef["imphash_matches"], 19)
            self.assertTrue(d_pef["all_imphash_match"])

    def test_03_summary_and_markdown_cli(self) -> None:
        """Prueft `--summary` und `--markdown` Ausgaben."""
        p_sum = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--summary"],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("clean=19/19, cs_ok=19/19, err_warn=0", p_sum.stdout)
        self.assertIn("coff_nm=19/19", p_sum.stdout)

        p_md = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--markdown"],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("toy_enc_vm_demo.dll", p_md.stdout)
        self.assertIn("COFF/`nm`", p_md.stdout)


if __name__ == "__main__":
    unittest.main()
