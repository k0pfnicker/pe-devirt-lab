#!/usr/bin/env python3
"""Unit-Tests fuer re_lab/pe_one_shot_triage.py (Stdlib + optionales .venv)."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import unittest

LAB_DIR = Path(__file__).resolve().parent
SCRIPT = LAB_DIR / "pe_one_shot_triage.py"

if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

import pe_one_shot_triage as pot  # noqa: E402


class TestPeOneShotTriage(unittest.TestCase):
    """Prueft Ein-Befehl-Triage-Dossiers, `--no-venv`, `--dynamic` und `--markdown`."""

    def test_01_no_glob_and_static_4dll_no_venv(self) -> None:
        """Prueft `0 glob/rglob` und vollständigen statischen `--no-venv`-Lauf auf 4 DLLs."""
        src = SCRIPT.read_text(encoding="utf-8")
        self.assertNotIn(".glob(", src)
        self.assertNotIn(".rglob(", src)
        self.assertEqual(len(pot.DEFAULT_4_DLLS), 4)

        proc = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--no-venv", "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        data = json.loads(proc.stdout)
        self.assertEqual(data["schema"], "re_lab.pe_one_shot_triage.v1")
        self.assertEqual(data["dll_count"], 4)
        self.assertTrue(data["all_clean"])
        self.assertFalse(data["pefile_checked"])

        by_dll = {d["identity"]["dll"]: d for d in data["dossiers"]}
        self.assertEqual(by_dll["toy_fwd_proxy.dll"]["directories"]["forwarders"], 2)
        self.assertEqual(by_dll["toy_fwd_proxy.dll"]["directories"]["delay_imports"], 1)
        self.assertIn("Own_ObfBench_CFF_DLL", by_dll["obf_bench.dll"]["yara_hits"])
        self.assertEqual(by_dll["obf_bench.dll"]["obfuscation"]["top_classification"], "CFF_OBFUSCATED")
        self.assertIn("Own_ToyStackVM_DLL", by_dll["toy_stack_vm.dll"]["yara_hits"])
        self.assertEqual(by_dll["toy_stack_vm.dll"]["obfuscation"]["top_classification"], "VM_DISPATCHER")
        self.assertEqual(by_dll["toy_tls_demo.dll"]["directories"]["tls_callbacks"], 4)

    @unittest.skipUnless(pot.find_venv_python() is not None, ".venv nicht vorhanden")
    def test_02_dynamic_4dll_with_venv(self) -> None:
        """Prueft `--dynamic --json` inkl. `STACK_VM_1B`, `NOT_A_VM` und Fehlertoleranz."""
        proc = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--dynamic", "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        data = json.loads(proc.stdout)
        self.assertTrue(data["all_clean"])
        self.assertTrue(data["pefile_checked"])
        self.assertTrue(data["unicorn_available"])

        by_dll = {d["identity"]["dll"]: d for d in data["dossiers"]}
        self.assertTrue(all(d["identity"]["imphash_match"] for d in data["dossiers"]))
        self.assertEqual(by_dll["toy_stack_vm.dll"]["dynamic_vm"]["architecture_label"], "STACK_VM_1B")
        self.assertTrue(by_dll["toy_stack_vm.dll"]["dynamic_vm"]["is_vm"])
        self.assertEqual(by_dll["obf_bench.dll"]["dynamic_vm"]["architecture_label"], "NOT_A_VM")
        self.assertEqual(by_dll["toy_tls_demo.dll"]["dynamic_vm"]["architecture_label"], "NOT_A_VM")
        # Delay-Import-Export wird fehlertolerant ohne Absturz behandelt
        self.assertEqual(by_dll["toy_fwd_proxy.dll"]["dynamic_vm"]["status"], "error_or_api_dependent")

    def test_03_single_dll_markdown_cli(self) -> None:
        """Prueft `--dll` und `--markdown` Ausgabe."""
        proc = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--no-venv", "--dll", "re_lab/obf_bench.dll", "--markdown"],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("### Dossier: `obf_bench.dll`", proc.stdout)
        self.assertIn("CFF_OBFUSCATED", proc.stdout)


if __name__ == "__main__":
    unittest.main()
