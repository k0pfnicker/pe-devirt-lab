#!/usr/bin/env python3
"""Unit tests verifying stdlib PE64 parsers agree with pefile and LIEF (Wave 21)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

RE_LAB = Path(__file__).resolve().parent
ROOT = RE_LAB.parent
VENV_PY = ROOT / ".venv" / "bin" / "python"
SCRIPT_PATH = RE_LAB / "pe_parsers_crosscheck.py"


@unittest.skipUnless(VENV_PY.is_file(), "Optional project .venv is not installed")
class PeParsersCrosscheckTests(unittest.TestCase):
    """Runs crosscheck assertions against the isolated project `.venv`."""

    def test_full_15_dll_corpus_zero_mismatches(self) -> None:
        """Verifies 15/15 full structural agreement and 15/15 Imphash parity."""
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
        # Ensure LIEF C++ warnings do not pollute --json stdout
        rep = json.loads(proc.stdout)
        self.assertEqual(rep["schema"], "re_lab.pe_parsers_crosscheck.v1")
        self.assertEqual(rep["dll_count"], 15)
        self.assertEqual(rep["all_agree_count"], 15)
        self.assertEqual(rep["imphash_match_count"], 15)
        self.assertEqual(rep["total_mismatches"], 0)
        self.assertTrue(rep["all_ok"])

        by_dll = {r["dll"]: r for r in rep["results"]}
        self.assertEqual(by_dll["re_lab/toy_fwd_proxy.dll"]["stdlib"]["forwarder_count"], 2)
        self.assertEqual(by_dll["re_lab/toy_fwd_proxy.dll"]["stdlib"]["delay_import_count"], 1)
        self.assertEqual(by_dll["re_lab/toy_tls_demo.dll"]["stdlib"]["tls_callback_count"], 4)
        self.assertEqual(by_dll["re_lab/toy_eh_demo.dll"]["stdlib"]["ehandler_count"], 1)
        self.assertEqual(by_dll["re_lab/toy_rsrc_demo.dll"]["stdlib"]["rsrc_leaf_count"], 4)
        self.assertEqual(by_dll["re_lab/toy_nested_vm_demo.dll"]["stdlib"]["reloc_dir64_count"], 28)

    def test_single_dll_cli_and_summary(self) -> None:
        """Checks `--dll <path> --json` and `--summary` output paths."""
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        target = RE_LAB / "toy_fwd_proxy.dll"
        p_json = subprocess.run(
            [sys.executable, "-B", str(SCRIPT_PATH), "--dll", str(target), "--json"],
            capture_output=True,
            text=True,
            check=False,
            env=env,
        )
        self.assertEqual(p_json.returncode, 0, p_json.stderr)
        single = json.loads(p_json.stdout)
        self.assertEqual(single["dll_count"], 1)
        self.assertTrue(single["all_ok"])
        self.assertIn(
            "lief_delay_import_read_error_warning_emitted_but_parsed_1_entry",
            single["results"][0]["notes"],
        )

        p_sum = subprocess.run(
            [sys.executable, "-B", str(SCRIPT_PATH), "--dll", str(target), "--summary"],
            capture_output=True,
            text=True,
            check=False,
            env=env,
        )
        self.assertEqual(p_sum.returncode, 0, p_sum.stderr)
        self.assertIn("agree=1/1", p_sum.stdout)
        self.assertIn("imphash=1/1", p_sum.stdout)


if __name__ == "__main__":
    unittest.main()
