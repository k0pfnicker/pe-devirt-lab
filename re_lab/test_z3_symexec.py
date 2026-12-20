#!/usr/bin/env python3
"""Unit-Tests fuer re_lab/z3_opaque_and_symexec.py (delegiert via .venv)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

LAB_DIR = Path(__file__).resolve().parent
SCRIPT = LAB_DIR / "z3_opaque_and_symexec.py"
OBF_DLL = LAB_DIR / "obf_bench.dll"

if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

import z3_opaque_and_symexec as zo  # noqa: E402


def _sha256(path: Path) -> str:
    """Berechnet die SHA-256-Pruefsumme einer Datei."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


class TestZ3OpaqueAndSymexec(unittest.TestCase):
    """Prueft Opaque-Beweise, Negativsonden, Witnesses und Live-Emulation."""

    def test_01_no_venv_fallback(self) -> None:
        """Prueft das saubere JSON-Fallback-Verhalten mit `--no-venv`."""
        proc = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--no-venv", "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        data = json.loads(proc.stdout)
        self.assertIn("z3_available", data)
        self.assertIn("venv_found", data)

    @unittest.skipUnless(zo.find_z3_python() is not None, ".venv mit z3-solver nicht vorhanden")
    def test_02_opaque_proofs_witnesses_and_live_verify(self) -> None:
        """Prueft alle Z3-Beweise, Witnesses und Live-Paritaet auf `obf_bench.dll`."""
        before_sha = _sha256(OBF_DLL)
        proc = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--opaque", "--witnesses", "--verify-live", "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        after_sha = _sha256(OBF_DLL)
        self.assertEqual(before_sha, after_sha, "obf_bench.dll darf nicht veraendert werden!")

        data = json.loads(proc.stdout)
        self.assertTrue(data["z3_available"])
        self.assertEqual(data["schema"], "re_lab.z3_opaque_and_symexec.v1")

        # 1) Opaque-Predicate-Klassen (BV32 + BV64) & 19 Live-Stellen in obf_bench.dll
        opq = data["opaque"]
        self.assertEqual(opq["class_proofs_total"], 12)
        self.assertEqual(opq["class_proofs_unsat"], 12)
        self.assertEqual(opq["obf_bench_sites_total"], 19)
        self.assertEqual(opq["obf_bench_sites_proven"], 19)
        self.assertEqual(opq["obf_bench_decoys_pruned"]["cff_bitwise"], ["S5", "S6"])
        self.assertEqual(opq["obf_bench_decoys_pruned"]["cff_mix"], ["S7", "S8"])

        # Negativsonden: nicht-opake Praedikate muessen sat + verifiziertes Gegenbeispiel liefern
        self.assertEqual(opq["negative_probes_total"], 3)
        self.assertEqual(opq["negative_probes_sat"], 3)
        for neg in opq["negative_probes"]:
            self.assertEqual(neg["not_pred_status"], "sat", msg=neg)
            self.assertTrue(neg["counterexample_verified"], msg=neg)

        # 2) Z3-SymExec auf toy_stack_vm-Bytecode (mini_symexec.py)
        ws = data["witnesses"]
        vm_by_name = {v["name"]: v for v in ws["toy_stack_vm"]}
        self.assertEqual(vm_by_name["vm_pure_mix"]["reachable_count"], 1)
        self.assertEqual(vm_by_name["vm_pure_mix"]["pruned_count"], 0)
        self.assertEqual(vm_by_name["vm_bitwise_func"]["reachable_count"], 3)
        self.assertEqual(vm_by_name["vm_bitwise_func"]["pruned_count"], 0)
        self.assertEqual(vm_by_name["opaque_dead_branch_fixture"]["reachable_count"], 2)
        self.assertEqual(vm_by_name["opaque_dead_branch_fixture"]["pruned_count"], 3)
        self.assertTrue(all(v["all_verified_concrete"] for v in ws["toy_stack_vm"]))

        # Koeder-Zustaende in cff_bitwise sind formal unerreichbar (unsat)
        dr = ws["cff_bitwise_decoy_reachability"]
        self.assertTrue(dr["ST_BOGUS_A"]["unreachable_proven"])
        self.assertTrue(dr["ST_BOGUS_B"]["unreachable_proven"])

        # 3) Live-Emulation in obf_bench.dll @ 0x200000000
        lv = data["live_verify"]
        self.assertTrue(lv["all_parity_ok"], msg=lv)
        self.assertEqual(len(lv["cff_bitwise"]), 4)
        self.assertEqual(len(lv["cff_mix"]), 2)
        for row in lv["cff_bitwise"]:
            self.assertTrue(row["parity_ok"], msg=row)
            self.assertTrue(row["bogus_avoided"], msg=row)
            self.assertTrue(row["callee_saved_ok"], msg=row)
            self.assertEqual(row["clean_hex"], row["mba_hex"])
            self.assertEqual(row["mba_hex"], row["cff_hex"])
        for row in lv["cff_mix"]:
            self.assertTrue(row["parity_ok"], msg=row)
            self.assertTrue(row["bogus_avoided"], msg=row)
            self.assertTrue(row["callee_saved_ok"], msg=row)

    @unittest.skipUnless(zo.find_z3_python() is not None, ".venv mit z3-solver nicht vorhanden")
    def test_03_text_cli_smoke(self) -> None:
        """Prueft kompakte Textausgabe und Exit-Code 0 ohne --json."""
        proc = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--opaque"],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("12/12 unsat", proc.stdout)
        self.assertIn("19/19 unsat", proc.stdout)
        self.assertIn("3/3 sat", proc.stdout)


if __name__ == "__main__":
    unittest.main()
