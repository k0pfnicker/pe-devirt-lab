#!/usr/bin/env python3
"""Unit tests for LIEF 1.0.0 vs. stdlib PE64 rebuild & Unicorn-2 lab (Wave 22)."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

RE_LAB = Path(__file__).resolve().parent
ROOT = RE_LAB.parent
VENV_PY = ROOT / ".venv" / "bin" / "python"
SCRIPT_PATH = RE_LAB / "lief_pe_manipulator_lab.py"
SRC_MAIN = RE_LAB / "toy_fwd_provider.dll"


@unittest.skipUnless(VENV_PY.is_file(), "Optional project .venv is not installed")
class LiefPeManipulatorLabTests(unittest.TestCase):
    """Validates Stdlib vs. LIEF PE64 rebuilds and live Unicorn-2 re-emulation."""

    def test_rebuild_matrix_and_unicorn_reemulation(self) -> None:
        """Checks checksum/COFF findings, repairs, DataDir preservation, and Unicorn parity."""
        sha_before = hashlib.sha256(SRC_MAIN.read_bytes()).hexdigest()
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        proc = subprocess.run(
            [sys.executable, "-B", str(SCRIPT_PATH), "--json"],
            capture_output=True,
            text=True,
            check=False,
            env=env,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        rep = json.loads(proc.stdout)
        self.assertEqual(rep["schema"], "re_lab.lief_pe_rebuild_lab.v1")
        self.assertTrue(rep["source_unchanged"])
        self.assertEqual(hashlib.sha256(SRC_MAIN.read_bytes()).hexdigest(), sha_before)

        v = rep["variants"]
        # Stdlib patch is clean out of the box
        std_m = v["stdlib_patch"]["metrics"]
        self.assertTrue(std_m["clean"])
        self.assertTrue(std_m["checksum_ok"])
        self.assertTrue(std_m["coff_tail_intact_at_ptr"])
        self.assertEqual(std_m["anomalies"], [])

        # LIEF default leaves CheckSum & PointerToSymbolTable stale
        l_def = v["lief_default"]["metrics"]
        self.assertFalse(l_def["checksum_ok"])
        self.assertFalse(l_def["coff_tail_intact_at_ptr"])
        self.assertIn("CHECKSUM_MISMATCH", [a["code"] for a in l_def["anomalies"]])

        # Post-rebuild fix restores full cleanliness
        l_fix = v["lief_fixed"]["metrics"]
        self.assertTrue(l_fix["clean"])
        self.assertTrue(l_fix["checksum_ok"])
        self.assertTrue(l_fix["coff_tail_intact_at_ptr"])
        self.assertEqual(l_fix["anomalies"], [])

        # LIEF full rebuild (imports=True, exports=True) bloats to 23 sections & unaligned thunks
        l_full = v["lief_full_rebuild"]["metrics"]
        self.assertEqual(l_full["num_sections"], 23)
        codes_full = [a["code"] for a in l_full["anomalies"]]
        self.assertIn("CHECKSUM_MISMATCH", codes_full)
        self.assertIn("IMPORT_UNALIGNED_THUNK", codes_full)

        # All four rebuilt DLLs execute bit-identically in Unicorn 2 @ 0x200000000 & 0x300000000
        for name, item in v.items():
            for key in ("unicorn_0x200000000", "unicorn_0x300000000"):
                u = item[key]
                self.assertTrue(u["all_match"], f"{name}/{key}")
                self.assertTrue(u["all_callee_ok"], f"{name}/{key}")
                self.assertTrue(u["counter_ok"], f"{name}/{key}")
                self.assertEqual(u["counter_series"], [0, 1, 2, 3, 4], f"{name}/{key}")

        # DataDir preservation on TLS / EH / RSRC fixtures
        by_dll = {row["dll"]: row for row in rep["preservation"]}
        for dll in ("toy_tls_demo.dll", "toy_eh_demo.dll", "toy_rsrc_demo.dll"):
            pr = by_dll[dll]["preserved"]
            self.assertTrue(pr["exports"], dll)
            self.assertTrue(pr["pdata"], dll)
            self.assertTrue(pr["reloc_dir64"], dll)
            self.assertTrue(pr["tls_callbacks"], dll)
            self.assertTrue(pr["rsrc_leaves"], dll)
            self.assertFalse(pr["checksum"], dll)
            self.assertFalse(pr["coff_tail_at_ptr"], dll)


if __name__ == "__main__":
    unittest.main()
