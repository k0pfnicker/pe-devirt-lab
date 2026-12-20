#!/usr/bin/env python3
"""Unit tests for the blind Unicorn-2 string harvester & 4-idiom DLL (Wave 28)."""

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
_DLL = _THIS_DIR / "toy_str_enc_demo.dll"
_SCRIPT = _THIS_DIR / "auto_string_decryptor_emu.py"


class AutoStringDecryptorTests(unittest.TestCase):
    """Verifies blind 5/5 recovery, 0/5 on-disk leaks, PE validity, and negative checks."""

    def test_blind_harvest_recovers_all_5_strings_and_negatives(self) -> None:
        """Runs `auto_string_decryptor_emu.py --json` and validates all 5 recovered strings."""
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        proc = subprocess.run(
            [sys.executable, "-B", str(_SCRIPT), "--json"],
            capture_output=True,
            text=True,
            check=True,
            env=env,
        )
        rep = json.loads(proc.stdout)
        self.assertTrue(rep["all_checks_ok"])
        self.assertTrue(rep["callee_saved_ok"])
        self.assertFalse(rep["null_page_mapped"])
        self.assertEqual(rep["relocs_applied"], 26)
        self.assertEqual(rep["unique_recovered_count"], 5)
        self.assertEqual(rep["on_disk_plaintext_hits"], 0)

        by_text = {item["text"]: item for item in rep["recovered_strings"]}
        expected = {
            "DEMO_CONFIG_V2",
            "SAMPLE_PATH_OK",
            "LAB_HASH_READY",
            "VERSION_TAG_28",
            "MODE_SANDBOX_OK",
        }
        self.assertEqual(set(by_text.keys()), expected)
        self.assertEqual(by_text["DEMO_CONFIG_V2"]["regions"], ["stack", "out_buffer"])
        for item in by_text.values():
            self.assertFalse(item["on_disk_present"])

        neg = rep["negative_probes"]
        self.assertEqual(neg["unknown_table_id_99_ret"], 0)
        self.assertEqual(neg["unknown_table_id_99_harvested"], 0)
        self.assertFalse(neg["random_buffer_is_string"])

    def test_dll_integrity_no_hardcoded_keys_and_no_venv_flag(self) -> None:
        """Checks valid PE CheckSum, absent hardcoded keys/strings, and `--no-venv` run."""
        if str(_THIS_DIR) not in sys.path:
            sys.path.insert(0, str(_THIS_DIR))
        from pe_integrity_and_clone_cluster import audit_pe_bytes

        aud = audit_pe_bytes(_DLL.read_bytes(), _DLL.name)
        self.assertTrue(aud["clean"])
        self.assertTrue(aud["checksum_ok"])
        self.assertEqual(aud["anomalies"], [])

        tree = ast.parse(_SCRIPT.read_text(encoding="utf-8"))
        forbidden_strs = (
            "DEMO_CONFIG_V2",
            "SAMPLE_PATH_OK",
            "LAB_HASH_READY",
            "VERSION_TAG_28",
            "MODE_SANDBOX_OK",
        )
        forbidden_ints = (0x5A, 0x33, 0xA7, 0x6D)
        bad = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant):
                if isinstance(node.value, str) and any(s in node.value for s in forbidden_strs):
                    bad.append((node.lineno, node.value))
                elif isinstance(node.value, int) and node.value in forbidden_ints:
                    bad.append((node.lineno, hex(node.value)))
        self.assertEqual(bad, [])

        py_exe = str(_VENV_PY) if _VENV_PY.is_file() else sys.executable
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        proc = subprocess.run(
            [py_exe, "-B", str(_SCRIPT), "--no-venv", "--json"],
            capture_output=True,
            text=True,
            check=True,
            env=env,
        )
        rep = json.loads(proc.stdout)
        self.assertTrue(rep["all_checks_ok"])

    def test_string_classifier_rejects_noise_and_flat_buffers(self) -> None:
        """Validates `classify_string_candidate` rejects non-printable, flat, and short bytes."""
        if str(_THIS_DIR) not in sys.path:
            sys.path.insert(0, str(_THIS_DIR))
        from auto_string_decryptor_emu import classify_string_candidate

        self.assertTrue(classify_string_candidate(b"ALPHA_TEST_01")["is_string"])
        self.assertFalse(classify_string_candidate(b"\x9f\x12\xfe\x01\x88\x44\x03\xc7")["is_string"])
        self.assertFalse(classify_string_candidate(b"AAAAAAAAAAAAAAAA")["is_string"])
        self.assertFalse(classify_string_candidate(b"ABCD")["is_string"])


if __name__ == "__main__":
    unittest.main()
