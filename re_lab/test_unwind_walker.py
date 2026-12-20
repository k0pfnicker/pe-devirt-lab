#!/usr/bin/env python3
"""Unit tests for PE64 SEH (UNW_FLAG_EHANDLER) & RtlVirtualUnwind emulator (Wave 18)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

RE_LAB = Path(__file__).resolve().parent
ROOT = RE_LAB.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(RE_LAB) not in sys.path:
    sys.path.insert(0, str(RE_LAB))

import analyze_artifact  # noqa: E402
from emu_unwind_walker import (  # noqa: E402
    parse_runtime_functions,
    run_seh_demo,
)

DLL_PATH = RE_LAB / "toy_eh_demo.dll"
SCRIPT_PATH = RE_LAB / "emu_unwind_walker.py"
TRACE_JSON = RE_LAB / "traces" / "seh_unwind_trace.json"


class UnwindWalkerTests(unittest.TestCase):
    def test_pe_metadata_and_real_ehandler_xdata(self) -> None:
        self.assertTrue(DLL_PATH.is_file(), f"Missing {DLL_PATH}")
        info = analyze_artifact.analyze_file(DLL_PATH)
        self.assertEqual(info["format"], "PE32+")
        self.assertEqual(info["arch"], "x86_64")
        self.assertEqual(info["image_base"], "0x180000000")
        self.assertTrue(info["checksum_valid"])
        self.assertEqual(info["total_exports"], 4)
        self.assertEqual(
            set(info["exports"].keys()),
            {"eh_inner", "eh_mid", "eh_outer", "eh_unhandled_entry"},
        )

        rfs = parse_runtime_functions(DLL_PATH.read_bytes())
        by_begin = {rf["begin_rva"]: rf for rf in rfs}
        outer = by_begin[0x14C0]
        self.assertTrue(outer["has_ehandler"])
        self.assertEqual(outer["flags"], 0x1)
        self.assertEqual(outer["eh_rva"], 0x1517)
        self.assertEqual(outer["handler_data_rva"], 0x7068)
        for non_eh_rva in (0x1450, 0x1490, 0x1500):
            self.assertFalse(by_begin[non_eh_rva]["has_ehandler"])
            self.assertEqual(by_begin[non_eh_rva]["flags"], 0x0)

    def test_normal_and_both_fault_recoveries(self) -> None:
        rep = run_seh_demo(DLL_PATH, 0x200000000)
        self.assertEqual(rep["loaded_base"], "0x200000000")
        self.assertEqual(rep["relocs_applied"], 24)
        self.assertFalse(rep["null_page_mapped"])
        self.assertEqual(rep["pdata_parse_errors"], 0)
        self.assertEqual(len(rep["ehandler_functions"]), 1)

        norm = rep["scenarios"]["normal"]
        self.assertEqual(norm["status"], "RETURNED_NORMAL")
        self.assertEqual(norm["result_u32"], 0x42 + 7 + 0x10 + 0x100)
        self.assertIsNone(norm["exception"])
        self.assertEqual(norm["unwind_frames"], [])
        self.assertTrue(norm["callee_saved_ok"])

        for key, exc_code, exc_kind, fault_rva, expected_res in (
            ("fault_access_violation", "0xc0000005", "EXCEPTION_ACCESS_VIOLATION", "0x1479", 0xEC000005 ^ 0xAAAA1111 ^ 0xBBBB2222 ^ 0xCCCC3333),
            ("fault_div_by_zero", "0xc0000094", "EXCEPTION_INT_DIVIDE_BY_ZERO", "0x1483", 0xEC000094 ^ 0xAAAA1111 ^ 0xBBBB2222 ^ 0xCCCC3333),
        ):
            sc = rep["scenarios"][key]
            self.assertEqual(sc["status"], "RECOVERED_BY_SEH", key)
            self.assertEqual(sc["result_u32"], expected_res, key)
            self.assertTrue(sc["callee_saved_ok"], key)
            self.assertEqual(sc["exception"]["code"], exc_code)
            self.assertEqual(sc["exception"]["kind"], exc_kind)
            self.assertEqual(sc["exception"]["fault_rva"], fault_rva)
            self.assertEqual([f["action"] for f in sc["unwind_frames"]], [
                "UNWOUND_SKIP",
                "UNWOUND_SKIP",
                "EHANDLER_FOUND",
            ])
            # Verify multi-frame non-volatile restore from stack
            f0, f1, f2 = sc["unwind_frames"]
            self.assertEqual(f0["restored_nonvol"]["rbx"], "0x1111aaaa")
            self.assertEqual(f1["restored_nonvol"]["rbx"], "0xaaaa1111")
            self.assertEqual(f1["restored_nonvol"]["r13"], "0x66778899aabbccdd")
            self.assertEqual(f2["live_regs_in_frame"], {
                "rbx": "0xaaaa1111",
                "rbp": "0xbbbb2222",
                "r12": "0xcccc3333",
            })
            self.assertEqual(sc["handler"]["resumed_rva"], "0x14e4")

    def test_unhandled_exception_negative(self) -> None:
        rep = run_seh_demo(DLL_PATH, 0x200000000)
        unh = rep["scenarios"]["unhandled_negative"]
        self.assertEqual(unh["status"], "UNHANDLED_EXCEPTION")
        self.assertEqual(unh["exception"]["kind"], "EXCEPTION_ACCESS_VIOLATION")
        self.assertEqual([f["action"] for f in unh["unwind_frames"]], [
            "UNWOUND_SKIP",
            "UNWOUND_SKIP",
        ])
        self.assertIsNone(unh["handler"])
        self.assertFalse(unh["callee_saved_ok"])

    def test_saved_json_and_cli(self) -> None:
        self.assertTrue(TRACE_JSON.is_file(), f"Missing {TRACE_JSON}")
        saved = json.loads(TRACE_JSON.read_text(encoding="utf-8"))
        live = run_seh_demo(DLL_PATH, 0x200000000)
        self.assertEqual(saved["schema"], "re_lab.seh_unwind_trace.v1")
        self.assertEqual(saved, live)

        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        proc = subprocess.run(
            [sys.executable, "-B", str(SCRIPT_PATH), "--json"],
            capture_output=True,
            text=True,
            check=False,
            env=env,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(json.loads(proc.stdout), saved)


if __name__ == "__main__":
    unittest.main()
