#!/usr/bin/env python3
"""Unit-Tests fuer `re_lab/pe32_vm_blackbox_devirt.py` (PE32 Black-Box VM Devirt & Z3)."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

LAB_DIR = Path(__file__).resolve().parent
TOOL = LAB_DIR / "pe32_vm_blackbox_devirt.py"
OUT_DIR = LAB_DIR / "out"

if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

import pe32_vm_blackbox_devirt as devirt  # noqa: E402


class TestPe32VmBlackboxDevirt(unittest.TestCase):
    """Prueft Black-Box-Garantien, CLI-Fallbacks, `gcc -m32`, Live-UC32 und Z3-Beweise."""

    def test_no_venv_fallback(self) -> None:
        """`--no-venv` liefert unter System-Python sauberes JSON und Exit 0."""
        proc = subprocess.run(
            [sys.executable, "-B", str(TOOL), "--target", "all", "--json", "--no-venv"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertIn(data["status"], ("unavailable", "ok"))
        if data["status"] == "unavailable":
            self.assertEqual(data["reason"], "unicorn_capstone_or_z3_not_installed")

    def test_strict_blackbox_and_readonly_out_guard(self) -> None:
        """Prueft 0 Zugriffe auf `toy_*.{c,h}` / Helper-Exporte und Schutz von `re_lab/out/`."""
        src = TOOL.read_text(encoding="utf-8")
        for forbidden in (
            "toy_stack_vm.c",
            "toy_stack_vm.h",
            "toy_reg_vm.c",
            "toy_reg_vm.h",
            "vm_get_",
            "reg_vm_get_",
            "opcode_name",
            "pickle",
            ".glob(",
            "rglob(",
        ):
            self.assertNotIn(forbidden, src, f"Verbotenes Token gefunden: {forbidden}")

        proc = subprocess.run(
            [sys.executable, "-B", str(TOOL), "--target", "reg-vm", "--out-dir", str(OUT_DIR)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("read-only", proc.stderr)

    def test_all_targets_cross_arch_z3_and_live_uc32(self) -> None:
        """`--target all --json` beweist 4/4 `x86-32 == x86-64` per Z3 `unsat` + 24/24 Live-UC32."""
        proc = subprocess.run(
            [sys.executable, "-B", str(TOOL), "--target", "all", "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        rep = json.loads(proc.stdout)
        self.assertEqual(rep["status"], "ok")
        self.assertTrue(rep["all_ok"])
        self.assertTrue(rep["black_box_mode"])
        self.assertEqual(rep["source_c_reads"], 0)
        self.assertEqual(rep["functions_lifted"], 4)
        self.assertEqual(rep["z3_cross_arch_unsat_count"], 4)
        self.assertEqual(rep["total_live_uc32_vectors"], 24)

        by_t = {t["target"]: t for t in rep["targets"]}
        self.assertEqual(by_t["stack-vm"]["vm_detection"]["detected_arch"], "STACK_VM_1B")
        self.assertEqual(by_t["stack-vm"]["vm_detection"]["stride_bytes"], 1)
        self.assertEqual(len(by_t["stack-vm"]["vm_detection"]["dispatcher_hubs"]), 2)
        self.assertEqual(by_t["reg-vm"]["vm_detection"]["detected_arch"], "REG_VM_4B")
        self.assertEqual(by_t["reg-vm"]["vm_detection"]["stride_bytes"], 4)
        self.assertEqual(len(by_t["reg-vm"]["vm_detection"]["dispatcher_hubs"]), 1)

        for t_rep in rep["targets"]:
            self.assertTrue(t_rep["ok"])
            self.assertTrue(t_rep["pe32_checksum_ok"])
            for fn in t_rep["functions"]:
                self.assertTrue(fn["z3_cross_arch_x86_eq_x64"]["unsat"], fn["ir_func"])
                lv = fn["live_uc32"]
                self.assertTrue(lv["gcc_m32_ok"], fn["ir_func"])
                self.assertTrue(lv["mingw_pe32_ok"], fn["ir_func"])
                self.assertTrue(lv["parity_ok"], fn["ir_func"])
                self.assertTrue(lv["esp_ok"], fn["ir_func"])
                self.assertTrue(lv["callee_saved_ok"], fn["ir_func"])

        cvm = rep["z3_cross_vm_pe32"]
        self.assertTrue(cvm["pure_mix_stack_eq_reg"]["unsat"])
        self.assertTrue(cvm["bitwise_stack_eq_reg"]["unsat"])

    def test_custom_temp_out_dir_emission(self) -> None:
        """`--target reg-vm --out-dir` schreibt `.ll` & `.c` sauber in ein temporaeres Verzeichnis."""
        _ = devirt.VM_SPECS
        with tempfile.TemporaryDirectory(prefix="test_pe32_vm_out_") as td:
            tpath = Path(td)
            proc = subprocess.run(
                [sys.executable, "-B", str(TOOL), "--target", "reg-vm", "--out-dir", str(tpath), "--json"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            self.assertTrue((tpath / "pe32_reg_vm_pure_mix.ll").is_file())
            self.assertTrue((tpath / "pe32_reg_vm_pure_mix.c").is_file())
            self.assertTrue((tpath / "pe32_reg_vm_bitwise_merged.ll").is_file())
            self.assertTrue((tpath / "pe32_reg_vm_bitwise_merged.c").is_file())


if __name__ == "__main__":
    unittest.main()
