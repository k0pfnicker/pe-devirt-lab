#!/usr/bin/env python3
"""Unit tests for the hybrid VM + interleaved Win32 API tracer (Wave 13)."""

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
from emu_hybrid_vm_api import (  # noqa: E402
    HYBRID_PROFILES,
    run_hybrid_profile,
)

DLL_PATH = RE_LAB / "toy_vm_with_api_demo.dll"
SCRIPT_PATH = RE_LAB / "emu_hybrid_vm_api.py"
TRACE_JSON = RE_LAB / "traces" / "hybrid_vm_api.json"

EXPECTED_EXPORTS = {
    "vm_hybrid_exec",
    "vm_hybrid_opcode_name",
    "vm_run_sys_digest",
}
EXPECTED_VIPS = [
    "0x0000", "0x0005", "0x0007", "0x0008", "0x000d", "0x000e", "0x0010",
    "0x0011", "0x0016", "0x0017", "0x0019", "0x001a", "0x001f", "0x0020",
]
EXPECTED_SPS = [0, 1, 2, 1, 2, 1, 2, 1, 2, 1, 2, 1, 2, 1]
EXPECTED_OPS = [
    "OP_PUSH", "OP_CALL_API", "OP_XOR", "OP_PUSH", "OP_ROTL32",
    "OP_CALL_API", "OP_ADD", "OP_PUSH", "OP_ROTL32", "OP_CALL_API",
    "OP_XOR", "OP_PUSH", "OP_ADD", "OP_RET",
]
EXPECTED_APIS = [
    "GetComputerNameA",
    "GetSystemInfo",
    "GetVolumeInformationA",
]


def _rotl32(x: int, r: int) -> int:
    r &= 31
    x &= 0xFFFFFFFF
    return ((x << r) | (x >> (32 - r))) & 0xFFFFFFFF if r else x


def _fnv1a_32(text: str) -> int:
    h = 0x811C9DC5
    for b in text.encode("ascii"):
        h = ((h ^ b) * 0x01000193) & 0xFFFFFFFF
    return h


def _ref_sys_digest(computer_name: str, cpu_count: int, page_size: int, volume_serial: int) -> int:
    x = (0x811C9DC5 ^ _fnv1a_32(computer_name)) & 0xFFFFFFFF
    x = _rotl32(x, 7)
    si_pack = ((cpu_count << 16) ^ page_size) & 0xFFFFFFFF
    x = (x + si_pack) & 0xFFFFFFFF
    x = _rotl32(x, 13)
    x = (x ^ (volume_serial & 0xFFFFFFFF)) & 0xFFFFFFFF
    x = (x + 0x9E3779B9) & 0xFFFFFFFF
    return x


class HybridVmApiTests(unittest.TestCase):
    def test_pe_metadata_and_exports(self) -> None:
        self.assertTrue(DLL_PATH.is_file(), f"Missing {DLL_PATH}")
        info = analyze_artifact.analyze_file(DLL_PATH)
        self.assertEqual(info["format"], "PE32+")
        self.assertEqual(info["arch"], "x86_64")
        self.assertEqual(info["image_base"], "0x180000000")
        self.assertTrue(info["checksum_valid"])
        self.assertEqual(info["total_exports"], 3)
        self.assertEqual(info["named_exports"], 3)
        self.assertEqual(set(info["exports"].keys()), EXPECTED_EXPORTS)

    def test_emulated_profiles_match_reference_and_abi(self) -> None:
        digests = {}
        for name, cfg in HYBRID_PROFILES.items():
            rep = run_hybrid_profile(DLL_PATH, name, 0x200000000)
            expected = _ref_sys_digest(
                cfg["computer_name"],
                cfg["cpu_count"],
                cfg["page_size"],
                cfg["volume_serial"],
            )
            self.assertEqual(rep["loaded_base"], "0x200000000")
            self.assertEqual(rep["relocs_applied"], 24)
            self.assertFalse(rep["null_page_mapped"])
            self.assertTrue(rep["callee_saved_ok"])
            self.assertEqual(rep["vm_ops"], 14)
            self.assertEqual(rep["api_calls"], 3)
            self.assertEqual(rep["timeline_len"], 17)
            self.assertEqual(rep["digest_u32"], expected)
            self.assertEqual(rep["digest_hex"], f"0x{expected:08x}")
            self.assertEqual(rep["exit_va"], "0x7fff00010000")
            digests[name] = rep["digest_u32"]
        self.assertNotEqual(digests["default"], digests["alt-host"])

    def test_chronological_interleaving_and_opcodes(self) -> None:
        for name, cfg in HYBRID_PROFILES.items():
            rep = run_hybrid_profile(DLL_PATH, name, 0x200000000)
            tl = rep["timeline"]
            self.assertEqual([ev["seq"] for ev in tl], list(range(1, 18)))

            steps = [ev["step"] for ev in tl]
            self.assertEqual(steps, sorted(steps))

            vm_events = [ev for ev in tl if ev["kind"] == "vm_dispatch"]
            api_events = [ev for ev in tl if ev["kind"] == "win32_api"]
            self.assertEqual([ev["vip"] for ev in vm_events], EXPECTED_VIPS)
            self.assertEqual([ev["sp"] for ev in vm_events], EXPECTED_SPS)
            self.assertEqual([ev["opcode_name"] for ev in vm_events], EXPECTED_OPS)
            self.assertEqual([ev["symbol"] for ev in api_events], EXPECTED_APIS)
            self.assertTrue(all(ev["dll"] == "KERNEL32.dll" for ev in api_events))

            # Every Win32 API call must sit directly after OP_CALL_API and before the next dispatch.
            api_indices = [i for i, ev in enumerate(tl) if ev["kind"] == "win32_api"]
            self.assertEqual(len(api_indices), 3)
            for idx in api_indices:
                prev_ev = tl[idx - 1]
                api_ev = tl[idx]
                next_ev = tl[idx + 1]
                self.assertEqual(prev_ev["kind"], "vm_dispatch")
                self.assertEqual(prev_ev["opcode_name"], "OP_CALL_API")
                self.assertEqual(prev_ev["opcode"], "0x30")
                self.assertEqual(next_ev["kind"], "vm_dispatch")
                self.assertLessEqual(prev_ev["step"], api_ev["step"])
                self.assertLess(api_ev["step"], next_ev["step"])

            self.assertEqual(api_events[0]["outputs"]["name"], repr(cfg["computer_name"]))
            self.assertEqual(api_events[0]["outputs"]["len"], len(cfg["computer_name"]))
            self.assertEqual(api_events[1]["outputs"]["dwNumberOfProcessors"], cfg["cpu_count"])
            self.assertEqual(api_events[1]["outputs"]["dwPageSize"], cfg["page_size"])
            self.assertEqual(api_events[2]["outputs"]["serial"], f"0x{cfg['volume_serial']:08x}")

    def test_saved_json_trace_and_cli_alt_host(self) -> None:
        self.assertTrue(TRACE_JSON.is_file(), f"Missing {TRACE_JSON}")
        saved = json.loads(TRACE_JSON.read_text(encoding="utf-8"))
        self.assertEqual(saved["schema"], "re_lab.hybrid_vm_api_profiles.v1")
        self.assertEqual(saved["dll"], DLL_PATH.name)
        self.assertEqual(saved["loaded_base"], "0x200000000")
        self.assertEqual(set(saved["profiles"].keys()), {"default", "alt-host"})

        for name in ("default", "alt-host"):
            live = run_hybrid_profile(DLL_PATH, name, 0x200000000)
            self.assertEqual(saved["profiles"][name], live)

        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        proc = subprocess.run(
            [sys.executable, "-B", str(SCRIPT_PATH), "--profile", "alt-host", "--json"],
            capture_output=True,
            text=True,
            check=False,
            env=env,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        cli_payload = json.loads(proc.stdout)
        self.assertEqual(cli_payload, saved["profiles"]["alt-host"])


if __name__ == "__main__":
    unittest.main()
