#!/usr/bin/env python3
"""Unit-Tests fuer re_lab/pe_obf_heuristic_scorer.py (Python-3-Stdlib)."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
TOOL = HERE / "pe_obf_heuristic_scorer.py"


def _load_mod(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


sc = _load_mod("pe_obf_heuristic_scorer", TOOL)


class TestObfScorer(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.dll_reports = {p.name: sc.score_dll(p) for p in sc.FIXED_W18_DLLS}
        cls.funcs = {
            (dr["dll"], f["function"]): f
            for dr in cls.dll_reports.values()
            for f in dr["functions"]
        }

    def test_fixed_fourteen_dll_list_no_glob(self) -> None:
        self.assertEqual(len(sc.FIXED_W18_DLLS), 14)
        src = TOOL.read_text(encoding="utf-8")
        self.assertNotIn(".glob(", src)
        self.assertNotIn(".rglob(", src)
        for p in sc.FIXED_W18_DLLS:
            self.assertTrue(p.is_file(), f"Fehlt: {p}")

    def test_clean_utilities_no_false_alarms(self) -> None:
        clean_cases = [
            ("vmp_c_demo_sdk.dll", "fn04_mix_disk_params"),
            ("re_lab/obf_bench.dll", "clean_mix"),
            ("re_lab/obf_bench.dll", "clean_bitwise"),
            ("re_lab/toy_fwd_provider.dll", "prov_hash_u32"),
            ("re_lab/toy_tls_demo.dll", "tls_get_count"),
        ]
        for key in clean_cases:
            with self.subTest(func=key):
                f = self.funcs[key]
                self.assertIn(f["classification"], {"CLEAN", "LIGHT_MATH"})
                self.assertNotIn(f["classification"], {"CFF_OBFUSCATED", "VM_DISPATCHER"})
                self.assertLess(f["score"], 15.0)

    def test_cff_mba_vm_api_and_packed_separation(self) -> None:
        # CFF
        for fn in ("cff_bitwise", "cff_mix"):
            f = self.funcs[("re_lab/obf_bench.dll", fn)]
            self.assertEqual(f["classification"], "CFF_OBFUSCATED")
            self.assertGreaterEqual(f["score"], 80.0)
            self.assertTrue(f["reasons"])

        # MBA
        for fn in ("mba_bitwise", "mba_mix"):
            f = self.funcs[("re_lab/obf_bench.dll", fn)]
            self.assertEqual(f["classification"], "MBA_HEAVY")

        # VM Dispatchers (1L Stack, 1L Reg, 2L Nested, Hybrid)
        vm_cases = [
            ("re_lab/toy_stack_vm.dll", "vm_exec"),
            ("re_lab/toy_reg_vm.dll", "reg_vm_exec"),
            ("re_lab/toy_nested_vm_demo.dll", "inner_stack_vm_exec"),
            ("re_lab/toy_nested_vm_demo.dll", "outer_reg_vm_exec"),
            ("re_lab/toy_vm_with_api_demo.dll", "vm_hybrid_exec"),
        ]
        for key in vm_cases:
            with self.subTest(vm=key):
                f = self.funcs[key]
                self.assertEqual(f["classification"], "VM_DISPATCHER")
                self.assertGreaterEqual(f["score"], 55.0)

        # API-Hash Utils
        for fn in ("demo_hash_fnv1a", "demo_hash_ror13"):
            f = self.funcs[("re_lab/api_hash_demo.dll", fn)]
            self.assertEqual(f["classification"], "API_HASH_UTIL")

        # Packed DLL hebt .payld-Section hervor
        pk = self.dll_reports["toy_packed_demo.dll"]
        self.assertTrue(pk["packed_flag"])
        self.assertIn(".payld", pk["custom_sections"])
        self.assertEqual(pk["top_classification"], "PACKED_STUB")

    def test_cli_single_dll_json_and_summary(self) -> None:
        js = json.loads(
            subprocess.check_output(
                [sys.executable, "-B", str(TOOL), "--dll", str(HERE / "obf_bench.dll"), "--min-score", "50", "--json"],
                text=True,
            )
        )
        self.assertEqual(js["dll_count"], 1)
        self.assertEqual(js["dlls"][0]["top_classification"], "CFF_OBFUSCATED")
        self.assertIn("weights", js)

        txt = subprocess.check_output(
            [sys.executable, "-B", str(TOOL), "--dll", str(HERE / "toy_stack_vm.dll"), "--summary"],
            text=True,
        )
        self.assertIn("VM_DISPATCHER", txt)
        self.assertIn("vm_exec", txt)


if __name__ == "__main__":
    unittest.main()
