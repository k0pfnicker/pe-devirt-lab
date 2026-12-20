#!/usr/bin/env python3
"""Unit-Tests fuer re_lab/pe_all16_regression_matrix.py (Stdlib + optionales pefile)."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import unittest

LAB_DIR = Path(__file__).resolve().parent
SCRIPT = LAB_DIR / "pe_all16_regression_matrix.py"

if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

import pe_all16_regression_matrix as pm  # noqa: E402


class TestPeAll16RegressionMatrix(unittest.TestCase):
    """Prueft 16-DLL-Integritaet, Feature-Tags, Imphash-Paritaet und CLI-Modi."""

    def test_01_no_glob_and_fixed_16_list(self) -> None:
        """Prueft `0 glob/rglob` und exakt 16 eindeutige feste DLL-Eintraege."""
        src = SCRIPT.read_text(encoding="utf-8")
        self.assertNotIn(".glob(", src)
        self.assertNotIn(".rglob(", src)
        self.assertEqual(len(pm.FIXED_16_DLLS), 16)
        self.assertEqual(len(set(pm.FIXED_16_DLLS)), 16)
        self.assertIn("re_lab/toy_multistage_demo.dll", pm.FIXED_16_DLLS)

    def test_02_all16_clean_and_imphash_parity(self) -> None:
        """Prueft `16/16 clean`, `err_warn=0` und `pefile`-`Imphash`-Paritaet."""
        # Stdlib-Fallback
        p_std = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--no-venv", "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        d_std = json.loads(p_std.stdout)
        self.assertEqual(d_std["schema"], "re_lab.pe_all16_regression_matrix.v1")
        self.assertEqual(d_std["dll_count"], 16)
        self.assertEqual(d_std["clean_count"], 16)
        self.assertEqual(d_std["error_warn_anomalies"], 0)
        self.assertTrue(d_std["all_clean"])
        self.assertFalse(d_std["pefile_checked"])

        by_dll = {r["dll"]: r for r in d_std["dlls"]}
        self.assertIn("MULTISTAGE_WIPE", by_dll["toy_multistage_demo.dll"]["feature_tags"])
        self.assertEqual(by_dll["toy_multistage_demo.dll"]["checksum"], "0x292d9")
        self.assertIn("TLS_CUSTOM", by_dll["toy_tls_demo.dll"]["feature_tags"])
        self.assertIn("DELAY_IMPORT", by_dll["toy_fwd_proxy.dll"]["feature_tags"])
        self.assertIn("FORWARDER", by_dll["toy_fwd_proxy.dll"]["feature_tags"])
        self.assertIn("SEH_EHANDLER", by_dll["toy_eh_demo.dll"]["feature_tags"])
        self.assertIn("RSRC", by_dll["toy_rsrc_demo.dll"]["feature_tags"])
        self.assertIn("SDK_MARKERS", by_dll["vmp_c_demo_sdk.dll"]["feature_tags"])
        self.assertIn("PACKED_PAYLD", by_dll["toy_packed_demo.dll"]["feature_tags"])

        # Mit .venv pefile: 16/16 Imphash-Match
        if pm.find_pefile_python() is not None:
            p_pef = subprocess.run(
                [sys.executable, "-B", str(SCRIPT), "--json"],
                capture_output=True,
                text=True,
                check=True,
            )
            d_pef = json.loads(p_pef.stdout)
            self.assertTrue(d_pef["pefile_checked"])
            self.assertEqual(d_pef["imphash_matches"], 16)
            self.assertTrue(d_pef["all_imphash_match"])

    def test_03_summary_and_markdown_cli(self) -> None:
        """Prueft `--summary` und `--markdown` Ausgaben."""
        p_sum = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--summary"],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("clean=16/16, err_warn=0", p_sum.stdout)

        p_md = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--markdown"],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("toy_multistage_demo.dll", p_md.stdout)
        self.assertIn("| DLL |", p_md.stdout)


if __name__ == "__main__":
    unittest.main()
