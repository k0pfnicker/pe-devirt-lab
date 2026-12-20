#!/usr/bin/env python3
"""Unit tests for dynamic LoadLibraryA/GetProcAddress emulation (Wave 15)."""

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
from emu_dynload_demo import (  # noqa: E402
    DYNLOAD_PROFILES,
    DYN_TRAP_BASE,
    DYN_TRAP_SIZE,
    probe_export,
    run_dynload_profile,
)
from win_pe_emu_harness import load_pe64_image  # noqa: E402

DLL_PATH = RE_LAB / "toy_dynload_demo.dll"
SCRIPT_PATH = RE_LAB / "emu_dynload_demo.py"
TRACE_JSON = RE_LAB / "traces" / "dynload_api.json"
HIDDEN_APIS = ("GetComputerNameA", "GetSystemInfo", "GetVolumeInformationA")


def _rotl32(x: int, r: int) -> int:
    r &= 31
    x &= 0xFFFFFFFF
    return ((x << r) | (x >> (32 - r))) & 0xFFFFFFFF if r else x


def _fnv1a_32(text: str) -> int:
    h = 0x811C9DC5
    for b in text.encode("ascii"):
        h = ((h ^ b) * 0x01000193) & 0xFFFFFFFF
    return h


def _ref_digest(name: str, cpus: int, page: int, serial: int) -> int:
    x = (0x811C9DC5 ^ _fnv1a_32(name)) & 0xFFFFFFFF
    x = _rotl32(x, 7)
    x = (x + (((cpus << 16) ^ page) & 0xFFFFFFFF)) & 0xFFFFFFFF
    x = _rotl32(x, 13)
    x = (x ^ (serial & 0xFFFFFFFF)) & 0xFFFFFFFF
    x = (x + 0x9E3779B9) & 0xFFFFFFFF
    return x


class DynLoadDemoTests(unittest.TestCase):
    def test_zero_static_imports_of_target_apis(self) -> None:
        self.assertTrue(DLL_PATH.is_file(), f"Missing {DLL_PATH}")
        info = analyze_artifact.analyze_file(DLL_PATH)
        self.assertEqual(info["format"], "PE32+")
        self.assertEqual(info["arch"], "x86_64")
        self.assertEqual(info["image_base"], "0x180000000")
        self.assertTrue(info["checksum_valid"])
        self.assertEqual(info["total_exports"], 2)
        self.assertEqual(info["named_exports"], 2)
        self.assertEqual(
            set(info["exports"].keys()),
            {"dyn_collect_host_digest", "dyn_probe_missing_export"},
        )

        pe = load_pe64_image(DLL_PATH, target_base=0x200000000)
        static_symbols = {t.symbol for t in pe.thunk_map.values()}
        for api in HIDDEN_APIS:
            self.assertNotIn(api, static_symbols, f"{api} must not be statically imported")
        for loader_api in ("LoadLibraryA", "GetModuleHandleA", "GetProcAddress"):
            self.assertIn(loader_api, static_symbols)

        objdump_out = subprocess.run(
            ["x86_64-w64-mingw32-objdump", "-p", str(DLL_PATH)],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        for api in HIDDEN_APIS:
            self.assertNotIn(api, objdump_out, f"{api} leaked into objdump -p import table")

    def test_profiles_dynamic_resolution_and_parity(self) -> None:
        digests = {}
        for name, cfg in DYNLOAD_PROFILES.items():
            rep = run_dynload_profile(DLL_PATH, name, 0x200000000)
            expected = _ref_digest(
                cfg["computer_name"],
                cfg["cpu_count"],
                cfg["page_size"],
                cfg["volume_serial"],
            )
            self.assertEqual(rep["loaded_base"], "0x200000000")
            self.assertEqual(rep["relocs_applied"], 24)
            self.assertFalse(rep["null_page_mapped"])
            self.assertTrue(rep["callee_saved_ok"])
            self.assertEqual(rep["exit_va"], "0x7fff00010000")
            self.assertEqual(rep["digest_u32"], expected)
            self.assertEqual(rep["digest_hex"], f"0x{expected:08x}")
            self.assertNotEqual(rep["static_iat_range"], rep["dyn_trap_range"])
            self.assertEqual(rep["dyn_resolve_count"], 3)
            self.assertEqual(rep["dyn_api_call_count"], 3)
            self.assertEqual(rep["timeline_len"], 7)

            for api in HIDDEN_APIS:
                self.assertFalse(any(s.endswith(f"!{api}") for s in rep["static_kernel32_imports"]))

            tl = rep["timeline"]
            self.assertEqual([ev["seq"] for ev in tl], list(range(1, 8)))
            self.assertEqual([ev["step"] for ev in tl], sorted(ev["step"] for ev in tl))

            resolves = [ev for ev in tl if ev["kind"] == "dyn_resolve"]
            calls = [ev for ev in tl if ev["kind"] == "dyn_api_call"]
            self.assertEqual([ev["symbol"] for ev in resolves], list(HIDDEN_APIS))
            self.assertEqual([ev["symbol"] for ev in calls], list(HIDDEN_APIS))
            self.assertTrue(all(ev["status"] == "resolved" for ev in resolves))

            trap_vas = [int(ev["trap_va"], 16) for ev in resolves]
            self.assertEqual(len(set(trap_vas)), 3)
            for va in trap_vas:
                self.assertGreaterEqual(va, DYN_TRAP_BASE)
                self.assertLess(va, DYN_TRAP_BASE + DYN_TRAP_SIZE)
            self.assertEqual([ev["trap_va"] for ev in calls], [ev["trap_va"] for ev in resolves])
            self.assertEqual(calls[0]["outputs"]["name"], repr(cfg["computer_name"]))
            self.assertEqual(calls[0]["outputs"]["len"], len(cfg["computer_name"]))
            self.assertEqual(calls[1]["outputs"]["dwNumberOfProcessors"], cfg["cpu_count"])
            self.assertEqual(calls[1]["outputs"]["dwPageSize"], cfg["page_size"])
            self.assertEqual(calls[2]["outputs"]["serial"], f"0x{cfg['volume_serial']:08x}")
            digests[name] = rep["digest_u32"]
        self.assertNotEqual(digests["default"], digests["alt-host"])

    def test_missing_export_returns_null(self) -> None:
        miss = probe_export(DLL_PATH, "DoesNotExistAPI", 0x200000000)
        self.assertEqual(miss["resolved_va"], "0x0")
        self.assertFalse(miss["resolved_ok"])
        self.assertTrue(miss["callee_saved_ok"])
        self.assertEqual(len(miss["timeline"]), 2)
        self.assertEqual(miss["timeline"][0]["symbol"], "GetModuleHandleA")
        self.assertEqual(miss["timeline"][1]["symbol"], "DoesNotExistAPI")
        self.assertEqual(miss["timeline"][1]["status"], "not_found")

        hit = probe_export(DLL_PATH, "GetSystemInfo", 0x200000000)
        self.assertTrue(hit["resolved_ok"])
        self.assertTrue(hit["callee_saved_ok"])
        hit_va = int(hit["resolved_va"], 16)
        self.assertGreaterEqual(hit_va, DYN_TRAP_BASE)
        self.assertLess(hit_va, DYN_TRAP_BASE + DYN_TRAP_SIZE)

    def test_saved_json_and_cli(self) -> None:
        self.assertTrue(TRACE_JSON.is_file(), f"Missing {TRACE_JSON}")
        saved = json.loads(TRACE_JSON.read_text(encoding="utf-8"))
        self.assertEqual(saved["schema"], "re_lab.dynload_api_profiles.v1")
        for name in ("default", "alt-host"):
            self.assertEqual(saved["profiles"][name], run_dynload_profile(DLL_PATH, name, 0x200000000))
        self.assertEqual(saved["missing_export_probe"], probe_export(DLL_PATH, "DoesNotExistAPI", 0x200000000))

        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        p1 = subprocess.run(
            [sys.executable, "-B", str(SCRIPT_PATH), "--profile", "alt-host", "--json"],
            capture_output=True, text=True, check=False, env=env,
        )
        self.assertEqual(p1.returncode, 0, p1.stderr)
        self.assertEqual(json.loads(p1.stdout), saved["profiles"]["alt-host"])

        p2 = subprocess.run(
            [sys.executable, "-B", str(SCRIPT_PATH), "--probe", "DoesNotExistAPI", "--json"],
            capture_output=True, text=True, check=False, env=env,
        )
        self.assertEqual(p2.returncode, 0, p2.stderr)
        self.assertEqual(json.loads(p2.stdout), saved["missing_export_probe"])


if __name__ == "__main__":
    unittest.main()
