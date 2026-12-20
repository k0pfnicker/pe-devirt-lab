#!/usr/bin/env python3
"""Unit tests for PE64 .rsrc tree parser & live Win32 resource API emu (Wave 19)."""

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
from pe_rsrc_parser_and_emu import (  # noqa: E402
    parse_rsrc_tree,
    run_rsrc_demo,
)

DLL_PATH = RE_LAB / "toy_rsrc_demo.dll"
SCRIPT_PATH = RE_LAB / "pe_rsrc_parser_and_emu.py"
TRACE_JSON = RE_LAB / "traces" / "rsrc_api_timeline.json"


def _fnv1a_32(data: bytes) -> int:
    h = 0x811C9DC5
    for b in data:
        h = ((h ^ b) * 0x01000193) & 0xFFFFFFFF
    return h


class RsrcParserEmuTests(unittest.TestCase):
    def test_pe_metadata_and_rsrc_tree(self) -> None:
        self.assertTrue(DLL_PATH.is_file(), f"Missing {DLL_PATH}")
        info = analyze_artifact.analyze_file(DLL_PATH)
        self.assertEqual(info["format"], "PE32+")
        self.assertEqual(info["arch"], "x86_64")
        self.assertEqual(info["image_base"], "0x180000000")
        self.assertTrue(info["checksum_valid"])
        self.assertEqual(info["total_exports"], 2)
        self.assertEqual(set(info["exports"].keys()), {"rsrc_get_size", "rsrc_read_and_hash"})

        parsed = parse_rsrc_tree(DLL_PATH.read_bytes())
        self.assertEqual(parsed["leaf_count"], 4)
        self.assertEqual(parsed["named_entry_count"], 1)

        by_key = {(lf["type_key"], lf["name_key"]): lf for lf in parsed["leaves"]}
        self.assertIn((10, "LABINFO"), by_key)
        self.assertTrue(by_key[(10, "LABINFO")]["name_is_string"])
        self.assertEqual(by_key[(10, "LABINFO")]["size"], 16)

        rc101 = by_key[(10, 101)]
        self.assertFalse(rc101["name_is_string"])
        self.assertEqual(rc101["size"], 34)
        self.assertGreater(rc101["entropy"], 3.5)

        ver = by_key[(16, 1)]["decoded_version_info"]
        self.assertEqual(ver["fixed_file_info"]["signature"], "0xfeef04bd")
        self.assertEqual(ver["fixed_file_info"]["file_version"], "1.9.0.0")
        self.assertEqual(ver["string_file_info"]["ProductName"], "RE-Lab Resource Demo")
        self.assertEqual(ver["string_file_info"]["FileVersion"], "1.9.0.0")

        man = by_key[(24, 2)]["decoded_manifest"]
        self.assertEqual(man["assembly_identity"]["name"], "RELab.ToyRsrcDemo")
        self.assertEqual(man["assembly_identity"]["version"], "1.9.0.0")
        self.assertEqual(man["assembly_identity"]["processorArchitecture"], "amd64")

    def test_no_hardcoded_payload_in_parser(self) -> None:
        src = SCRIPT_PATH.read_text(encoding="utf-8")
        for forbidden in (
            "CFG|demo=1",
            "RE-Lab Resource Demo",
            "RELab.ToyRsrcDemo",
            "LABINFO",
            "ad1243b4",
            "7471704b",
        ):
            self.assertNotIn(forbidden, src, f"Hardcoded fixture token leaked: {forbidden}")

    def test_live_rsrc_api_emulation_and_missing_id(self) -> None:
        rep = run_rsrc_demo(DLL_PATH, 0x200000000)
        self.assertEqual(rep["loaded_base"], "0x200000000")
        self.assertEqual(rep["relocs_applied"], 24)
        self.assertFalse(rep["null_page_mapped"])
        self.assertTrue(rep["callee_saved_ok"])

        expected_hash = _fnv1a_32(b"CFG|demo=1|ver=19|mode=lab|ok=true")
        sz_call = rep["calls"]["rsrc_get_size_101"]
        self.assertEqual(sz_call["ret_u32"], 34)
        self.assertEqual([e["api"] for e in sz_call["api_timeline"]], ["FindResourceA", "SizeofResource"])

        hash_call = rep["calls"]["rsrc_read_and_hash_101"]
        self.assertEqual(hash_call["ret_u32"], expected_hash)
        self.assertEqual(hash_call["ret_hex"], f"0x{expected_hash:08x}")
        self.assertEqual(
            [e["api"] for e in hash_call["api_timeline"]],
            ["FindResourceA", "SizeofResource", "LoadResource", "LockResource"],
        )

        miss_sz = rep["calls"]["rsrc_get_size_999_missing"]
        miss_h = rep["calls"]["rsrc_read_and_hash_999_missing"]
        self.assertEqual(miss_sz["ret_u32"], 0)
        self.assertEqual(miss_h["ret_u32"], 0)
        self.assertEqual(miss_sz["api_timeline"][0]["ret"], "0x0")
        self.assertEqual(miss_h["api_timeline"][0]["ret"], "0x0")

    def test_saved_json_and_cli(self) -> None:
        self.assertTrue(TRACE_JSON.is_file(), f"Missing {TRACE_JSON}")
        saved = json.loads(TRACE_JSON.read_text(encoding="utf-8"))
        live = run_rsrc_demo(DLL_PATH, 0x200000000)
        self.assertEqual(saved["schema"], "re_lab.rsrc_api_timeline.v1")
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
