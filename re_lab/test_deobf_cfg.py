#!/usr/bin/env python3
"""unittest-Suite fuer re_lab/deobf_cfg_analyzer.py (nur Python-3-Stdlib)."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
ANALYZER = HERE / "deobf_cfg_analyzer.py"
OBF_DLL = HERE / "obf_bench.dll"
SDK_DLL = ROOT / "vmp_c_demo_sdk.dll"
VM_DLL = HERE / "toy_stack_vm.dll"


def _load_analyzer():
    spec = importlib.util.spec_from_file_location("deobf_cfg_analyzer", str(ANALYZER))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ana = _load_analyzer()


class TestDeobfCfgAnalyzer(unittest.TestCase):
    def test_dispatcher_detection_positives(self) -> None:
        cb = ana.analyze_deobf(str(OBF_DLL), "cff_bitwise")
        cm = ana.analyze_deobf(str(OBF_DLL), "cff_mix")
        vm = ana.analyze_deobf(str(VM_DLL), "vm_exec")

        self.assertTrue(cb["is_cff_or_dispatcher"])
        self.assertEqual(cb["dispatchers"][0]["kind"], "cff_dispatcher")
        self.assertEqual(cb["recovered_metrics"]["hoisted_jump_tables_recovered"], 1)
        self.assertEqual(cb["dispatchers"][0]["unique_case_targets"], 7)

        self.assertTrue(cm["is_cff_or_dispatcher"])
        self.assertEqual(cm["dispatchers"][0]["kind"], "cff_dispatcher")
        self.assertEqual(cm["recovered_metrics"]["hoisted_jump_tables_recovered"], 1)
        self.assertEqual(cm["dispatchers"][0]["unique_case_targets"], 9)

        self.assertTrue(vm["is_cff_or_dispatcher"])
        self.assertEqual(vm["dispatchers"][0]["kind"], "vm_interpreter_dispatcher")
        self.assertEqual(vm["dispatchers"][0]["unique_case_targets"], 14)

    def test_dispatcher_detection_negatives(self) -> None:
        negatives = [
            (OBF_DLL, "clean_bitwise"),
            (OBF_DLL, "clean_mix"),
            (OBF_DLL, "mba_bitwise"),
            (OBF_DLL, "mba_mix"),
            (SDK_DLL, "fn04_mix_disk_params"),
            (SDK_DLL, "fn07_fold_hwid_and_disk"),
        ]
        for dll, fn in negatives:
            with self.subTest(dll=dll.name, func=fn):
                rep = ana.analyze_deobf(str(dll), fn)
                self.assertFalse(rep["is_cff_or_dispatcher"])
                self.assertEqual(rep["dispatcher_count"], 0)
                self.assertIsNone(rep["unflattened"])

    def test_opaque_predicate_detection(self) -> None:
        for clean_dll, fn in (
            (OBF_DLL, "clean_bitwise"),
            (OBF_DLL, "clean_mix"),
            (SDK_DLL, "fn04_mix_disk_params"),
            (SDK_DLL, "fn07_fold_hwid_and_disk"),
            (VM_DLL, "vm_exec"),
        ):
            rep = ana.analyze_deobf(str(clean_dll), fn)
            self.assertEqual(rep["opaque_predicate_count"], 0)
            self.assertEqual(rep["opaque_zero_count"], 0)

        for fn in ("mba_bitwise", "mba_mix"):
            rep = ana.analyze_deobf(str(OBF_DLL), fn)
            self.assertEqual(rep["opaque_predicate_count"], 0)
            self.assertGreaterEqual(rep["opaque_zero_count"], 2)

        cb = ana.analyze_deobf(str(OBF_DLL), "cff_bitwise")
        cm = ana.analyze_deobf(str(OBF_DLL), "cff_mix")
        self.assertEqual(cb["opaque_predicate_count"], 7)
        self.assertEqual(cm["opaque_predicate_count"], 7)
        kinds_cb = {p["pattern"] for p in cb["opaque_predicates"]}
        kinds_cm = {p["pattern"] for p in cm["opaque_predicates"]}
        expected = {"OPQ_EVEN_PROD", "OPQ_TAUT_OR_NOT", "OPQ_SQ_MOD4_NE2"}
        self.assertEqual(kinds_cb, expected)
        self.assertEqual(kinds_cm, expected)

    def test_unflattened_cfg_reduction_and_decoys(self) -> None:
        cb = ana.analyze_deobf(str(OBF_DLL), "cff_bitwise")
        uf_b = cb["unflattened"]
        self.assertEqual(uf_b["mode"], "opaque_resolved")
        self.assertLess(uf_b["metrics_after"]["blocks"], uf_b["metrics_before"]["blocks"])
        self.assertLess(uf_b["metrics_after"]["edges"], uf_b["metrics_before"]["edges"])
        self.assertEqual(uf_b["metrics_after"]["blocks"], 8)
        self.assertEqual(uf_b["metrics_after"]["edges"], 9)
        self.assertEqual(uf_b["metrics_after"]["cc"], 3)
        self.assertEqual(uf_b["decoy_states_pruned"], ["S5", "S6"])

        cm = ana.analyze_deobf(str(OBF_DLL), "cff_mix")
        uf_m = cm["unflattened"]
        self.assertEqual(uf_m["mode"], "opaque_resolved")
        self.assertLess(uf_m["metrics_after"]["blocks"], uf_m["metrics_before"]["blocks"])
        self.assertLess(uf_m["metrics_after"]["edges"], uf_m["metrics_before"]["edges"])
        self.assertEqual(uf_m["metrics_after"]["blocks"], 10)
        self.assertEqual(uf_m["metrics_after"]["edges"], 9)
        self.assertEqual(uf_m["metrics_after"]["cc"], 1)
        self.assertEqual(uf_m["decoy_states_pruned"], ["S7", "S8"])

        vm = ana.analyze_deobf(str(VM_DLL), "vm_exec")
        uf_v = vm["unflattened"]
        self.assertEqual(uf_v["mode"], "structural_only")
        self.assertLess(uf_v["metrics_after"]["blocks"], uf_v["metrics_before"]["blocks"])
        self.assertLess(uf_v["metrics_after"]["edges"], uf_v["metrics_before"]["edges"])
        self.assertEqual(uf_v["decoy_states_pruned"], [])

    def test_cli_json_and_mermaid(self) -> None:
        raw = subprocess.check_output(
            [str(ANALYZER), "--dll", str(OBF_DLL), "--func", "cff_bitwise", "--json"],
            text=True,
        )
        rep = json.loads(raw)
        self.assertTrue(rep["is_cff_or_dispatcher"])
        self.assertEqual(rep["recovered_metrics"]["cc"], 12)
        mm = subprocess.check_output(
            [str(ANALYZER), "--dll", str(OBF_DLL), "--func", "cff_bitwise", "--mermaid"],
            text=True,
        )
        self.assertTrue(mm.startswith("flowchart TD\n"))
        self.assertIn("S_EXIT", mm)
        self.assertNotIn("S5", mm)
        self.assertNotIn("S6", mm)


if __name__ == "__main__":
    unittest.main()
