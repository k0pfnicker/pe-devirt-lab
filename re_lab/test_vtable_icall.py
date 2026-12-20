#!/usr/bin/env python3
"""Unit tests for the static VTable detector & Unicorn-2 indirect-call tracer (Wave 29)."""

from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

_THIS_DIR = Path(__file__).resolve().parent
_ROOT_DIR = _THIS_DIR.parent
_VENV_PY = _ROOT_DIR / ".venv" / "bin" / "python"
_DLL = _THIS_DIR / "toy_vtable_demo.dll"
_SCRIPT = _THIS_DIR / "pe_vtable_and_icall_tracer.py"


class VTableAndICallTracerTests(unittest.TestCase):
    """Verifies static 2x3 VTable recovery, string-table rejection, and 6/6 closure."""

    def test_vtable_recovery_and_6of6_dynamic_closure(self) -> None:
        """Runs `pe_vtable_and_icall_tracer.py --json` and validates all closure invariants."""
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
        self.assertTrue(rep["callee_saved_ok"])
        self.assertFalse(rep["null_page_mapped"])
        self.assertEqual(rep["relocs_applied"], 35)

        st = rep["static_analysis"]
        self.assertEqual(st["vtable_count"], 2)
        self.assertEqual([vt["slot_count"] for vt in st["vtables"]], [3, 3])
        self.assertGreaterEqual(len(st["rejected_non_code_tables"]), 1)
        self.assertTrue(
            any(r["sample_string"] == "OPS_ALPHA_READY" for r in st["rejected_non_code_tables"])
        )

        cl = rep["closure"]
        self.assertEqual(cl["static_slot_targets"], 6)
        self.assertEqual(cl["dynamic_targets_hit"], 6)
        self.assertEqual(cl["closed_targets"], 6)
        self.assertEqual(cl["coverage_ratio"], 1.0)
        self.assertEqual(cl["missing_static_targets"], [])
        self.assertEqual(cl["extra_dynamic_targets"], [])

        self.assertTrue(rep["parity"]["all_parity_ok"])
        self.assertEqual(len(rep["dynamic_edges"]), 12)
        self.assertTrue(rep["negative_probes"]["ok"])
        self.assertEqual(rep["negative_probes"]["invalid_tbl_ret"], 0)
        self.assertEqual(rep["negative_probes"]["invalid_slot_ret"], 0)
        self.assertEqual(rep["negative_probes"]["invalid_fold_ret"], 0)

    def test_dll_integrity_no_hardcoded_rvas_and_no_venv_flag(self) -> None:
        """Checks valid PE CheckSum, zero hardcoded VTable/slot RVAs, and `--no-venv` run."""
        if str(_THIS_DIR) not in sys.path:
            sys.path.insert(0, str(_THIS_DIR))
        from pe_integrity_and_clone_cluster import audit_pe_bytes

        aud = audit_pe_bytes(_DLL.read_bytes(), _DLL.name)
        self.assertTrue(aud["clean"])
        self.assertTrue(aud["checksum_ok"])
        self.assertEqual(aud["anomalies"], [])

        tree = ast.parse(_SCRIPT.read_text(encoding="utf-8"))
        forbidden = (0x40B0, 0x40D0, 0x1460, 0x1470, 0x1480, 0x14A0, 0x14B0, 0x14C0, 0x14F4, 0x1535)
        hits = [
            (node.lineno, hex(node.value))
            for node in ast.walk(tree)
            if isinstance(node, ast.Constant) and isinstance(node.value, int) and node.value in forbidden
        ]
        self.assertEqual(hits, [])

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
