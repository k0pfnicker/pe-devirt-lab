#!/usr/bin/env python3
"""Unit tests for the `.rdata` lookup-table & `.text` constant scanner (Wave 32)."""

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
_DLL = _THIS_DIR / "toy_tables_demo.dll"
_SCRIPT = _THIS_DIR / "pe_rdata_table_scanner.py"


class RdataTableScannerTests(unittest.TestCase):
    """Verifies CRC32/CRC32C/modified/Base64 detection, decoy rejection, and Unicorn parity."""

    def test_summary_all_4_dlls_and_unicorn_vectors(self) -> None:
        """Runs `--summary --json` and validates tables, constants, `decoy_fp=0`, and vectors."""
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        proc = subprocess.run(
            [sys.executable, "-B", str(_SCRIPT), "--summary", "--json"],
            capture_output=True,
            text=True,
            check=True,
            env=env,
        )
        rep = json.loads(proc.stdout)
        self.assertTrue(rep["all_checks_ok"])
        self.assertEqual(rep["dll_count"], 4)
        self.assertEqual(rep["decoy_fp"], 0)

        by_dll = {row["dll"]: row for row in rep["dlls"]}
        demo = by_dll["toy_tables_demo.dll"]
        kinds = {t["kind"] for t in demo["tables"]}
        self.assertEqual(kinds, {"CRC32_IEEE", "CRC32C_CASTAGNOLI", "CRC32_IEEE_MODIFIED", "BASE64_ALPHABET"})
        mod = next(t for t in demo["tables"] if t["kind"] == "CRC32_IEEE_MODIFIED")
        self.assertEqual(mod["diff_count"], 1)
        self.assertEqual(mod["diffs"][0]["index"], 206)
        self.assertEqual(mod["diffs"][0]["xor_mask"], "0x00000001")

        uc = demo["unicorn_verification"]
        self.assertTrue(uc["vectors_ok"])
        self.assertTrue(uc["callee_saved_ok"])
        self.assertFalse(uc["null_page_mapped"])
        self.assertEqual(uc["calc_crc32"], "0xcbf43926")
        self.assertEqual(uc["calc_crc32c"], "0xe3069283")
        self.assertNotEqual(uc["calc_crc32_mod"], "0xcbf43926")
        self.assertEqual(uc["encode_b64"], "UkUtTGFiIQ==")

        for fnv_dll in ("api_hash_demo.dll", "toy_rsrc_demo.dll", "vmp_c_demo_sdk.dll"):
            cnames = {c["name"] for c in by_dll[fnv_dll]["text_constants"]}
            self.assertIn("FNV1A_32_OFFSET_BASIS", cnames)
            self.assertIn("FNV1A_32_PRIME", cnames)

        sdk_consts = {c["name"] for c in by_dll["vmp_c_demo_sdk.dll"]["text_constants"]}
        self.assertIn("CRC32_IEEE_POLY", sdk_consts)
        self.assertIn("FNV1A_64_OFFSET_BASIS", sdk_consts)

    def test_dll_integrity_no_glob_and_no_venv_flag(self) -> None:
        """Checks valid PE CheckSum, zero `glob`/`rglob`, and direct `--no-venv` run."""
        if str(_THIS_DIR) not in sys.path:
            sys.path.insert(0, str(_THIS_DIR))
        from pe_integrity_and_clone_cluster import audit_pe_bytes

        aud = audit_pe_bytes(_DLL.read_bytes(), _DLL.name)
        self.assertTrue(aud["clean"])
        self.assertTrue(aud["checksum_ok"])
        self.assertEqual(aud["anomalies"], [])

        tree = ast.parse(_SCRIPT.read_text(encoding="utf-8"))
        glob_hits = [
            node.lineno
            for node in ast.walk(tree)
            if isinstance(node, ast.Attribute) and node.attr in ("glob", "rglob")
        ]
        self.assertEqual(glob_hits, [])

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
        self.assertEqual(rep["table_count"], 4)
        self.assertTrue(rep["unicorn_verification"]["vectors_ok"])


if __name__ == "__main__":
    unittest.main()
