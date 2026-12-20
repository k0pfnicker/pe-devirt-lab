#!/usr/bin/env python3
"""Unit-Tests fuer `unicorn_mem_taint_tracker.py` (RE-Lab Welle 23).

Verifiziert:
  1. Sauberes `--no-venv`-JSON-Fallback-Verhalten unter System-`python3`,
  2. Live-Unicorn-2 `UC_HOOK_MEM_READ`/`WRITE`-Profiling ueber alle 4 PE64-DLLs
     inkl. Stack-vs-Reg-VM-Differenz, `.rdata`-Bytecode-Cluster-Erkennung,
     exakter Uebereinstimmung der Backward-Slices mit `14_backward_taint_slicing.md`,
     Byte-Level-`input_buf[0..13]`-Taint und Negativtest (`taint_sources == []`).
"""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import unittest

LAB_DIR = Path(__file__).resolve().parent
SCRIPT = LAB_DIR / "unicorn_mem_taint_tracker.py"


class TestUnicornMemTaintTracker(unittest.TestCase):
    """Testsuite fuer den Unicorn-2 Memory-Profiler & Byte-Level-Taint-Tracker."""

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

    def test_02_full_mem_profile_taint_and_negative_test(self) -> None:
        """Prueft Memory-Regionen, VM-Stack-vs-Reg-Verhaeltnis, Taint-Slices & Negativtest."""
        proc = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--target", "all", "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        report = json.loads(proc.stdout)
        self.assertEqual(report["status"], "ok")
        self.assertEqual(report["unicorn_version"], "2.1.4")

        by_key = {t["target"]: t for t in report["targets"]}
        self.assertEqual(set(by_key.keys()), {"fn02", "cff", "stack-vm", "reg-vm"})

        for t in report["targets"]:
            self.assertTrue(t["callee_saved_ok"], msg=f"callee_saved_ok fehlgeschlagen bei {t['target']}")
            self.assertGreater(t["total_reads"], 0)
            self.assertGreater(t["total_writes"], 0)
            self.assertEqual(t["backward_slice"]["soundness_violations"], 0)

        # fn02: alle 14 HWID-Bytes getaintet & exakter 14_-Slice (186/229)
        fn02 = by_key["fn02"]
        self.assertEqual(fn02["rax_hex"], "0x45e11f44aba47ae8")
        self.assertEqual(fn02["forward_taint"]["rax_input_buf_bytes"], 14)
        self.assertEqual(fn02["backward_slice"]["sliced_steps"], 186)
        self.assertEqual(fn02["ref_14_comparison"]["delta_sliced_steps"], 0)
        self.assertEqual(fn02["regions"]["input_buffer"]["reads"], 14)

        # cff_bitwise (f0): r8 nicht im Datenfluss von rax & exakter 14_-Slice (36/713)
        cff = by_key["cff"]
        self.assertEqual(cff["rax_hex"], "0x00f00000")
        self.assertEqual(cff["forward_taint"]["rax_taint_sources"], ["rcx", "rdx"])
        self.assertEqual(cff["backward_slice"]["sliced_steps"], 36)
        self.assertEqual(cff["ref_14_comparison"]["delta_sliced_steps"], 0)

        # stack-vm vs. reg-vm: paritaetisches Ergebnis, aber deutlich mehr Stack-R/W in stack-vm
        svm = by_key["stack-vm"]
        rvm = by_key["reg-vm"]
        self.assertEqual(svm["rax_hex"], "0x971dd791")
        self.assertEqual(rvm["rax_hex"], "0x971dd791")
        self.assertEqual(svm["forward_taint"]["rax_taint_sources"], ["rcx"])
        self.assertEqual(rvm["forward_taint"]["rax_taint_sources"], ["rcx"])

        vc = report["vm_stack_vs_reg"]
        self.assertTrue(vc["stack_vm_higher"])
        self.assertGreater(vc["ratio_stack_over_reg"], 5.0)

        # Dynamische Bytecode-Cluster-Erkennung in .rdata
        svm_roles = {sp["role_guess"] for cl in svm["rdata_analysis"]["clusters"] for sp in cl["spans"]}
        rvm_roles = {sp["role_guess"] for cl in rvm["rdata_analysis"]["clusters"] for sp in cl["spans"]}
        self.assertIn("bytecode_stream", svm_roles)
        self.assertIn("bytecode_words", rvm_roles)

        # Negativtest: ungetaintete Konstanten-Hilfsberechnung entfernt
        neg = report["negative_test"]
        self.assertTrue(neg["passed"])
        self.assertEqual(neg["const_taint_sources"], [])
        self.assertEqual(neg["const_steps_in_slice"], [])
        self.assertEqual(neg["rax_taint_sources"], ["rcx", "rdx"])

    def test_03_single_target_cli(self) -> None:
        """Prueft die Einzelziel-Auswahl (`--target fn02`) samt Textbericht."""
        proc = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--target", "fn02"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        self.assertIn("fn02_hash_hwid_param", proc.stdout)
        self.assertIn("slice=186/229", proc.stdout)
        self.assertIn("passed=True", proc.stdout)


if __name__ == "__main__":
    unittest.main()
