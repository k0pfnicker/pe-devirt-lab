#!/usr/bin/env python3
"""Unit-Tests fuer re_lab/unicorn_capstone_backend.py (system-python3 kompatibel)."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import unittest

LAB_DIR = Path(__file__).resolve().parent
SCRIPT = LAB_DIR / "unicorn_capstone_backend.py"

if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

import unicorn_capstone_backend as ucb  # noqa: E402


class TestUnicornCapstoneBackend(unittest.TestCase):
    """Prueft Fallback-Modus, 18-Fall-Paritaet und Capstone-vs-objdump-Abgleich."""

    def test_01_no_venv_fallback(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--no-venv", "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        data = json.loads(proc.stdout)
        self.assertIn("available", data)

    @unittest.skipUnless(ucb.find_backend_python() is not None, ".venv mit unicorn/capstone fehlt")
    def test_02_full_parity_and_disasm_compare(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--target", "all", "--compare-stdlib", "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        data = json.loads(proc.stdout)
        self.assertEqual(data["schema"], "re_lab.unicorn_capstone_backend.v1")
        self.assertTrue(data["available"])

        s = data["summary"]
        self.assertEqual(s["case_count"], 18)
        self.assertEqual(s["total_uc_steps"], 21821)
        self.assertTrue(s["all_uc_callee_ok"])
        self.assertTrue(s["all_uc_trace_match"])
        self.assertTrue(s["all_rax_parity"])
        self.assertTrue(s["all_steps_parity"])
        self.assertGreater(s["overall_jit_speedup"], 10.0)

        for row in data["rows"]:
            with self.subTest(case=row["label"]):
                self.assertTrue(row["rax_parity"])
                self.assertTrue(row["steps_parity"])
                self.assertTrue(row["uc_callee_ok"])
                self.assertTrue(row["stdlib_callee_ok"])
                self.assertTrue(len(row["trace_sample"]) >= 2)
                self.assertTrue(row["trace_sample"][0].startswith("r:"))
                self.assertTrue(row["trace_sample"][1].startswith("i:"))

        dc = data["disasm_compare"]
        self.assertEqual(dc["total_insns"], 658)
        self.assertGreaterEqual(dc["overall_match_pct"], 90.0)


if __name__ == "__main__":
    unittest.main()
