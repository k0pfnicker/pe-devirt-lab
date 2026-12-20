#!/usr/bin/env python3
"""Unit-Tests fuer `auto_vm_dumper_and_disasm.py` (RE-Lab Welle 24).

Verifiziert:
  1. Sauberes `--no-venv`-JSON-Fallback-Verhalten unter System-`python3`,
  2. Strikte Black-Box-Eigenschaft via AST-/Quelltextpruefung (keine Importe oder
     Lesezugriffe auf `toy_*.c`/`*.h`, keine festverdrahteten Handler-/Bytecode-RVAs),
  3. Korrekte Erkennung von `STACK_VM_1B`, `REG_VM_4B`, `NESTED_2L_REG_STACK`
     sowie `NOT_A_VM` fuer alle 3 Negativziele (`fn04`, `clean_mix`, `cff_bitwise`),
  4. Einzelziel-CLI (`--target reg-vm`) inkl. Bytecode-Dump & Handler-Map.
"""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import unittest

LAB_DIR = Path(__file__).resolve().parent
SCRIPT = LAB_DIR / "auto_vm_dumper_and_disasm.py"


class TestAutoVmDumper(unittest.TestCase):
    """Testsuite fuer den strikt black-box Unicorn-2 VM-Detektor & Bytecode-Dumper."""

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
        """Prueft, dass der Dumper keine VM-Quell-/Headerdateien oder RVAs festverdrahtet."""
        src = SCRIPT.read_text(encoding="utf-8")
        forbidden_tokens = (
            "toy_stack_vm.c",
            "toy_reg_vm.c",
            "toy_nested_vm_demo.c",
            "OP_PUSH",
            "OP_POP",
            "O_OP_",
            "0x1b80",
            "0x19e6",
            "0x15fb",
            "0x17eb",
            "0x159b",
            "0x320",
            "0x2a0",
        )
        for tok in forbidden_tokens:
            self.assertNotIn(tok, src, msg=f"Black-Box-Verstoss: Token '{tok}' im Dumper gefunden")

    def test_03_full_detection_dumps_and_negatives(self) -> None:
        """Prueft Architektur-Labels, Bytecode-Dumps, Nesting-Tiefe und Negativfaelle."""
        proc = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--target", "all", "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        report = json.loads(proc.stdout)
        self.assertEqual(report["status"], "ok")
        self.assertTrue(report["black_box_mode"])
        self.assertEqual(report["count"], 8)

        by_exp = {r["export"]: r for r in report["results"]}
        for r in report["results"]:
            self.assertTrue(r["callee_saved_ok"], msg=f"callee_saved_ok fehlgeschlagen bei {r['export']}")

        # STACK_VM_1B
        for exp in ("vm_pure_mix", "vm_bitwise_func"):
            item = by_exp[exp]
            self.assertEqual(item["architecture_label"], "STACK_VM_1B")
            self.assertTrue(item["is_vm"])
            self.assertEqual(item["active_dispatch_depths"], [1])
            self.assertTrue(item["bytecode_dumps"])
            self.assertGreaterEqual(item["handler_count"], 5)
        self.assertEqual(by_exp["vm_pure_mix"]["rax_hex"], "0x971dd791")
        self.assertEqual(by_exp["vm_bitwise_func"]["rax_hex"], "0x00f00000")

        # REG_VM_4B
        for exp in ("reg_vm_pure_mix", "reg_vm_bitwise_func"):
            item = by_exp[exp]
            self.assertEqual(item["architecture_label"], "REG_VM_4B")
            self.assertTrue(item["is_vm"])
            self.assertEqual(item["active_dispatch_depths"], [1])
            self.assertTrue(item["bytecode_dumps"])
        self.assertEqual(by_exp["reg_vm_pure_mix"]["rax_hex"], "0x971dd791")
        self.assertEqual(by_exp["reg_vm_bitwise_func"]["rax_hex"], "0x00f00000")

        # NESTED_2L_REG_STACK
        nest = by_exp["nested_vm_mix"]
        self.assertEqual(nest["architecture_label"], "NESTED_2L_REG_STACK")
        self.assertTrue(nest["is_vm"])
        self.assertEqual(nest["active_dispatch_depths"], [1, 2])
        self.assertEqual(nest["max_dispatch_depth"], 2)
        self.assertEqual(nest["rax_hex"], "0x971dd791")
        self.assertGreaterEqual(len(nest["bytecode_dumps"]), 2)

        # Negativfaelle (inkl. ehrlicher CFF-Switch-Diagnose)
        for exp in ("fn04_mix_disk_params", "clean_mix", "cff_bitwise"):
            item = by_exp[exp]
            self.assertEqual(item["architecture_label"], "NOT_A_VM")
            self.assertFalse(item["is_vm"])
        self.assertIn("CFF/Switch-Affinitaet", by_exp["cff_bitwise"]["classification_reason"])

    def test_04_single_target_cli_reg_vm(self) -> None:
        """Prueft `--target reg-vm` samt korrektem Opcode-Startwort im Pseudo-Disassembly."""
        proc = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--target", "reg-vm", "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        data = json.loads(proc.stdout)
        self.assertEqual(data["count"], 2)
        mix = [r for r in data["results"] if r["export"] == "reg_vm_pure_mix"][0]
        self.assertEqual(mix["pseudo_disasm_sample"][0]["pc_rdata_off"], "0x2a0")
        self.assertEqual(mix["pseudo_disasm_sample"][0]["opcode_hex"], "01040000")
        self.assertEqual(mix["pseudo_disasm_sample"][1]["pc_rdata_off"], "0x2a8")
        self.assertEqual(mix["pseudo_disasm_sample"][1]["opcode_hex"], "01050000")


if __name__ == "__main__":
    unittest.main()
