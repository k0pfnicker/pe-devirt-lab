#!/usr/bin/env python3
"""Unit-Tests fuer re_lab/pe_exception_pdata_analyzer.py (Python-3-Stdlib)."""

from __future__ import annotations

import importlib.util
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
TOOL = HERE / "pe_exception_pdata_analyzer.py"


def _load_mod(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


pd_mod = _load_mod("pe_exception_pdata_analyzer", TOOL)

DLLS = [
    ROOT / "vmp_c_demo.dll",
    ROOT / "vmp_c_demo_sdk.dll",
    HERE / "toy_stack_vm.dll",
    HERE / "toy_reg_vm.dll",
    HERE / "obf_bench.dll",
    HERE / "api_hash_demo.dll",
    HERE / "toy_packed_demo.dll",
    HERE / "toy_dynload_demo.dll",
]


class TestPdataUnwind(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.reports = {p.name: pd_mod.analyze_pdata(str(p)) for p in DLLS}

    def test_all_eight_dlls_valid_and_sorted(self) -> None:
        for p in DLLS:
            with self.subTest(dll=p.name):
                r = self.reports[p.name]
                self.assertEqual(r["parse_error_count"], 0, r["parse_errors"])
                self.assertTrue(r["sorted_ok"])
                self.assertTrue(r["non_overlap_ok"])
                self.assertGreater(r["entry_count"], 30)
                self.assertEqual(r["boundary_eval"]["export_recovery_pct"], 100.0)

    def test_known_frames_and_nonvol_regs(self) -> None:
        sdk = {e["export_name"]: e for e in self.reports["vmp_c_demo_sdk.dll"]["functions"] if e["export_name"]}
        # fn01: push rbp (8) + sub 0x40 (64) = 72 B
        self.assertEqual(sdk["fn01_fetch_and_store_hwid"]["unwind"]["total_frame_bytes"], 72)
        self.assertEqual(sdk["fn01_fetch_and_store_hwid"]["unwind"]["saved_nonvol_regs"], ["rbp"])

        # fn06: save xmm6, xmm7 + push rbp + alloc 128 = 136 B
        self.assertEqual(sdk["fn06_fetch_system_score"]["unwind"]["total_frame_bytes"], 136)
        self.assertIn("xmm6", sdk["fn06_fetch_system_score"]["unwind"]["saved_nonvol_regs"])
        self.assertIn("xmm7", sdk["fn06_fetch_system_score"]["unwind"]["saved_nonvol_regs"])

        # fn07 SDK: 310 B, 72 B frame (alloc=32, push=40) vs. plain 262 B, 16 B frame
        self.assertEqual(sdk["fn07_fold_hwid_and_disk"]["size_bytes"], 310)
        self.assertEqual(sdk["fn07_fold_hwid_and_disk"]["unwind"]["total_frame_bytes"], 72)
        self.assertEqual(
            sdk["fn07_fold_hwid_and_disk"]["unwind"]["saved_nonvol_regs"],
            ["rbx", "rsi", "rdi", "r12", "rbp"],
        )
        plain = {e["export_name"]: e for e in self.reports["vmp_c_demo.dll"]["functions"] if e["export_name"]}
        self.assertEqual(plain["fn07_fold_hwid_and_disk"]["size_bytes"], 262)
        self.assertEqual(plain["fn07_fold_hwid_and_disk"]["unwind"]["total_frame_bytes"], 16)

        # fn08: UWOP_ALLOC_LARGE, 712 B frame (alloc=688, push=24)
        self.assertEqual(sdk["fn08_fetch_and_scramble_hostinfo"]["unwind"]["total_frame_bytes"], 712)

        # vm_exec: 568 B frame (alloc=504, push=64) inkl. xmm6 und aller 8 Int-NonVols
        svm = {e["export_name"]: e for e in self.reports["toy_stack_vm.dll"]["functions"] if e["export_name"]}
        self.assertEqual(svm["vm_exec"]["unwind"]["total_frame_bytes"], 568)
        self.assertIn("xmm6", svm["vm_exec"]["unwind"]["saved_nonvol_regs"])
        self.assertIn("r15", svm["vm_exec"]["unwind"]["saved_nonvol_regs"])

        # cff_bitwise: 232 B frame (alloc=208, push=24), rbx/rsi/rdi
        obf = {e["export_name"]: e for e in self.reports["obf_bench.dll"]["functions"] if e["export_name"]}
        self.assertEqual(obf["cff_bitwise"]["unwind"]["total_frame_bytes"], 232)
        self.assertEqual(obf["cff_bitwise"]["unwind"]["saved_nonvol_regs"], ["rbx", "rsi", "rdi"])

    def test_stripped_dll_identical_boundaries(self) -> None:
        orig = self.reports["vmp_c_demo_sdk.dll"]
        with tempfile.TemporaryDirectory() as td:
            stripped = Path(td) / "vmp_c_demo_sdk_stripped.dll"
            shutil.copy2(ROOT / "vmp_c_demo_sdk.dll", stripped)
            res = subprocess.run(
                ["x86_64-w64-mingw32-strip", "--strip-all", str(stripped)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            rep_s = pd_mod.analyze_pdata(str(stripped))
            self.assertFalse(rep_s["symbols_present"])
            self.assertEqual(rep_s["parse_error_count"], 0)
            self.assertEqual(rep_s["entry_count"], orig["entry_count"])
            orig_bounds = [
                (e["begin_rva"], e["end_rva"], e["unwind"]["total_frame_bytes"], e["unwind"]["saved_nonvol_regs"])
                for e in orig["functions"]
            ]
            strip_bounds = [
                (e["begin_rva"], e["end_rva"], e["unwind"]["total_frame_bytes"], e["unwind"]["saved_nonvol_regs"])
                for e in rep_s["functions"]
            ]
            self.assertEqual(strip_bounds, orig_bounds)

    def test_cli_json_and_func_filter(self) -> None:
        out = subprocess.check_output(
            [sys.executable, "-B", str(TOOL), "--dll", str(ROOT / "vmp_c_demo_sdk.dll"), "--func", "fn07_fold_hwid_and_disk", "--json"],
            text=True,
        )
        data = json.loads(out)
        self.assertEqual(data["parse_error_count"], 0)
        self.assertEqual(len(data["functions"]), 1)
        self.assertEqual(data["functions"][0]["unwind"]["total_frame_bytes"], 72)


if __name__ == "__main__":
    unittest.main()
