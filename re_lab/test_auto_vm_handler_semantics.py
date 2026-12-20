#!/usr/bin/env python3
"""Unit-Tests fuer `auto_vm_handler_semantics.py` (RE-Lab Welle 27).

Verifiziert:
  1. Sauberes `--no-venv`-JSON-Fallback-Verhalten unter System-`python3`,
  2. Strikte Black-Box-Quelltextpruefung (keine `toy_*.{c,h}`-Zugriffe, keine
     hartcodierten Opcodes oder Handler-/Bytecode-RVAs),
  3. Vollstaendige Handler-Semantik-Klassifikation mit Z3 `QF_BV` `unsat` auf
     `toy_stack_vm.dll` (`vm_pure_mix`, `vm_bitwise_func`) und `toy_reg_vm.dll`
     (`reg_vm_pure_mix`, `reg_vm_bitwise_func`), lesbares Bytecode-Disassembly
     samt Operanden sowie Negativtest (`synthetic_rol5_xor_b -> UNKNOWN_COMPLEX`).
"""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import unittest

LAB_DIR = Path(__file__).resolve().parent
SCRIPT = LAB_DIR / "auto_vm_handler_semantics.py"


class TestAutoVmHandlerSemantics(unittest.TestCase):
    """Testsuite fuer den black-box Z3 VM-Handler-Semantik-Klassifizierer."""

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
        """Stellt sicher, dass weder VM-Quelltexte noch Opcodes/RVAs festverdrahtet sind."""
        src = SCRIPT.read_text(encoding="utf-8")
        forbidden = (
            "toy_stack_vm.c",
            "toy_stack_vm.h",
            "toy_reg_vm.c",
            "toy_reg_vm.h",
            "OP_PUSH",
            "OP_POP",
            "OP_ADD",
            "0x1b80",
            "0x19e6",
            "0x15fb",
            "0x19e8",
            "0x15fd",
            "0x320",
            "0x2a0",
        )
        for tok in forbidden:
            self.assertNotIn(tok, src, msg=f"Black-Box-Verstoss: '{tok}' gefunden")

    def test_03_full_handler_classification_and_negative_test(self) -> None:
        """Prueft gelernte Handler-Labels, Z3-`unsat`-Nachweise, Disassembly & Negativtest."""
        proc = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--target", "all", "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        rep = json.loads(proc.stdout)
        self.assertEqual(rep["status"], "ok")
        self.assertTrue(rep["black_box_mode"])

        by_exp = {r["export"]: r for r in rep["results"]}
        self.assertEqual(set(by_exp.keys()), {"vm_pure_mix", "vm_bitwise_func", "reg_vm_pure_mix", "reg_vm_bitwise_func"})

        # Alle 4 Exporte ohne UNKNOWN_COMPLEX auf unseren eigenen Handlern
        for exp, item in by_exp.items():
            self.assertEqual(item["unknown_complex_handlers"], 0, msg=f"Unbekannte Handler in {exp}")
            self.assertTrue(item["disassembly"])

        # Stack-VM: alle 8 ALU-Ops + Datenbewegungen per Z3 bewiesen
        s_mix_mns = {h["learned_mnemonic"] for h in by_exp["vm_pure_mix"]["handlers"]}
        for expected in ("ADD", "SUB", "MUL", "XOR", "AND", "OR", "ROL", "NOT", "LOAD_ARG", "LOAD_LOCAL", "STORE_LOCAL", "PUSH_IMM", "RET_HALT"):
            self.assertIn(expected, s_mix_mns)
        s_bw_mns = {h["learned_mnemonic"] for h in by_exp["vm_bitwise_func"]["handlers"]}
        self.assertIn("DUP", s_bw_mns)

        # Reg-VM: alle 8 ALU-Ops Z3-verifiziert + exakte Immediates im Disassembly
        r_mix = by_exp["reg_vm_pure_mix"]
        r_mix_mns = {h["learned_mnemonic"] for h in r_mix["handlers"] if h["z3_verified"]}
        for expected in ("ADD", "SUB", "MUL", "XOR", "AND", "OR", "NOT", "ROL"):
            self.assertIn(expected, r_mix_mns)
        self.assertIn("0xa3c59ac3", r_mix["disassembly"][0]["operands"])
        self.assertIn("0x9e3779b9", r_mix["disassembly"][1]["operands"])

        # Negativtest: rol(a, 5) ^ b darf nicht fehlklassifiziert werden
        neg = rep["negative_test"]
        self.assertTrue(neg["passed"])
        self.assertEqual(neg["learned_mnemonic"], "UNKNOWN_COMPLEX")
        self.assertFalse(neg["z3_verified"])


if __name__ == "__main__":
    unittest.main()
