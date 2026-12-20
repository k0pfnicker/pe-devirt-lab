#!/usr/bin/env python3
"""Unit tests for PE64 TLS callback + DllMain loader emulation (Wave 16)."""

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
from emu_tls_loader import run_tls_loader  # noqa: E402

DLL_PATH = RE_LAB / "toy_tls_demo.dll"
SCRIPT_PATH = RE_LAB / "emu_tls_loader.py"
TRACE_JSON = RE_LAB / "traces" / "tls_init_timeline.json"


class TlsLoaderTests(unittest.TestCase):
    def test_pe_metadata_and_exports(self) -> None:
        self.assertTrue(DLL_PATH.is_file(), f"Missing {DLL_PATH}")
        info = analyze_artifact.analyze_file(DLL_PATH)
        self.assertEqual(info["format"], "PE32+")
        self.assertEqual(info["arch"], "x86_64")
        self.assertEqual(info["image_base"], "0x180000000")
        self.assertTrue(info["checksum_valid"])
        self.assertEqual(info["total_exports"], 2)
        self.assertEqual(info["named_exports"], 2)
        self.assertEqual(set(info["exports"].keys()), {"tls_get_count", "tls_get_log"})

    def test_callbacks_registered_and_order_12m(self) -> None:
        rep = run_tls_loader(DLL_PATH, 0x200000000)
        self.assertEqual(rep["loaded_base"], "0x200000000")
        self.assertEqual(rep["relocs_applied"], 26)
        self.assertFalse(rep["null_page_mapped"])
        self.assertTrue(rep["callee_saved_ok"])

        cbs = rep["tls_directory"]["callbacks"]
        self.assertEqual(len(cbs), 4)
        self.assertEqual([c["symbol"] for c in cbs], [
            "tls_cb_stage1",
            "tls_cb_stage2",
            "__dyn_tls_init",
            "__dyn_tls_dtor",
        ])
        self.assertEqual([c["origin"] for c in cbs], [
            "custom",
            "custom",
            "mingw_crt",
            "mingw_crt",
        ])
        self.assertEqual(rep["custom_callback_count"], 2)
        self.assertEqual(rep["crt_callback_count"], 2)

        # Verify stage-by-stage progression: callbacks BEFORE DllMain
        stages = rep["stages"]
        self.assertEqual(len(stages), 5)
        self.assertEqual(stages[0]["state"]["g_tls_log"], "1")
        self.assertEqual(stages[0]["state"]["thread_tls_val"], "0x10")
        self.assertEqual(stages[0]["state"]["g_dllmain_flag"], 0)

        self.assertEqual(stages[1]["state"]["g_tls_log"], "12")
        self.assertEqual(stages[1]["state"]["thread_tls_val"], "0x32")
        self.assertEqual(stages[1]["state"]["g_dllmain_flag"], 0)

        self.assertEqual(stages[2]["symbol"], "__dyn_tls_init")
        self.assertEqual(stages[2]["state"]["g_tls_log"], "12")
        self.assertEqual(stages[2]["state"]["g_dllmain_flag"], 0)
        self.assertIn("KERNEL32.dll!InitializeCriticalSection", stages[2]["crt_calls"])

        self.assertEqual(stages[3]["symbol"], "__dyn_tls_dtor")
        self.assertEqual(stages[3]["bss_mutated_byte_count"], 0)

        self.assertEqual(stages[4]["stage"], "dllmain")
        self.assertEqual(stages[4]["ret"], "0x1")
        self.assertEqual(stages[4]["state"]["g_tls_log"], "12M")
        self.assertEqual(stages[4]["state"]["thread_tls_val"], "0x37")
        self.assertEqual(stages[4]["state"]["g_dllmain_flag"], 1)

        self.assertEqual(rep["final_tls_count"], 3)
        self.assertEqual(rep["final_tls_log_len"], 3)
        self.assertEqual(rep["final_tls_log"], "12M")

    def test_saved_json_and_cli(self) -> None:
        self.assertTrue(TRACE_JSON.is_file(), f"Missing {TRACE_JSON}")
        saved = json.loads(TRACE_JSON.read_text(encoding="utf-8"))
        live = run_tls_loader(DLL_PATH, 0x200000000)
        self.assertEqual(saved["schema"], "re_lab.tls_init_timeline.v1")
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
