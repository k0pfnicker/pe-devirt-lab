#!/usr/bin/env python3
"""Unit-Tests fuer `enc_vm_devirt_lifter.py` (RE-Lab Welle 31).

Verifiziert:
  1. Sauberes `--no-venv`-JSON-Fallback-Verhalten unter System-`python3`,
  2. Strikte Black-Box-Quelltextpruefung (keine `toy_enc_vm_demo.{c,h}`-Zugriffe,
     keine hartcodierten Keys/Bytecodes/Handler-RVAs/Mode-Konstanten),
  3. Vollstaendiger End-to-End-Devirt (`88_ -> 90_`): `9/9` Handler (`8× Z3 unsat`
     + `0x1650 HALT_WIPE`), `3/3` Z3-`QF_BV`-`unsat`-Beweise, `gcc -Wpedantic`,
     `64/64` Live-Unicorn-2-DLL-Checks, `bytecode_wiped_at_exit=True` und
     Negativtest (`UNKNOWN_COMPLEX -> ValueError`).
"""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import unittest

LAB_DIR = Path(__file__).resolve().parent
SCRIPT = LAB_DIR / "enc_vm_devirt_lifter.py"


class TestEncVmDevirtLifter(unittest.TestCase):
    """Testsuite fuer den strikt black-box Encrypted-VM Full-Devirtualizer."""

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

    def test_02_strict_blackbox_source_audit(self) -> None:
        """Stellt sicher, dass weder Quelltexte noch Keys/RVAs/Mode-Konstanten kodiert sind."""
        src = SCRIPT.read_text(encoding="utf-8")
        forbidden = (
            "toy_enc_vm_demo.c",
            "toy_enc_vm_demo.h",
            "0x1559",
            "0x1650",
            "0x1688",
            "0x13579bdf",
            "0x5a5a3c3c",
            "0x2468ace0",
            "0x01010101",
            "0xc0ffee11",
            "0x19660d",
            "0x3c6ef35f",
            "0x9e3779b1",
        )
        for tok in forbidden:
            self.assertNotIn(tok, src, msg=f"Black-Box-Verstoss: '{tok}' gefunden")

    def test_03_full_enc_vm_devirt_z3_and_live_parity(self) -> None:
        """Prueft `HALT_WIPE`, `8× Z3 unsat`, `3/3` IR-Beweise, GCC & `64/64` Live-Checks."""
        proc = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        rep = json.loads(proc.stdout)
        self.assertEqual(rep["status"], "ok")
        self.assertTrue(rep["all_ok"])
        self.assertTrue(rep["black_box_mode"])
        self.assertTrue(rep["bytecode_wiped_at_exit"])
        self.assertEqual(rep["handler_count"], 9)
        self.assertEqual(rep["z3_verified_handlers"], 8)
        self.assertEqual(rep["unknown_complex_handlers"], 0)
        self.assertEqual(rep["total_live_vectors"], 64)
        self.assertTrue(rep["z3_run_eq_mode0"]["unsat"])

        # Verhaltensbasiertes HALT_WIPE (loest OP_SUB-Fehlfund aus 88_)
        halts = [h for h in rep["handlers"] if h["learned_mnemonic"] == "HALT_WIPE"]
        self.assertEqual(len(halts), 1)
        self.assertTrue(halts[0]["exits_via_ret"])
        self.assertGreaterEqual(halts[0]["zero_writes"], 64)

        for fn in rep["functions"]:
            self.assertTrue(fn["z3_raw_eq_opt"]["unsat"])
            self.assertTrue(fn["gcc_ok"])
            self.assertTrue(fn["live_parity_ok"])
            self.assertTrue(fn["callee_saved_ok"])
            self.assertEqual(fn["live_vectors"], 32)
            self.assertGreaterEqual(fn["dce_removed"], 1)

        neg = rep["negative_test"]
        self.assertTrue(neg["passed"])
        self.assertTrue(neg["raised_value_error"])


if __name__ == "__main__":
    unittest.main()
