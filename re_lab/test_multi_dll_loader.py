#!/usr/bin/env python3
"""Unit tests for multi-DLL export forwarding & delay-import emulation (Wave 17)."""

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
from emu_multi_dll_loader import (  # noqa: E402
    PROVIDER_BASE,
    PROXY_BASE,
    _norm_dll,
    parse_delay_imports,
    parse_pe_exports,
    ref_prov_hash_u32,
    ref_prov_mix_u64,
    resolve_export,
    run_multi_dll_demo,
)

PROXY_DLL = RE_LAB / "toy_fwd_proxy.dll"
PROVIDER_DLL = RE_LAB / "toy_fwd_provider.dll"
SCRIPT_PATH = RE_LAB / "emu_multi_dll_loader.py"
TRACE_JSON = RE_LAB / "traces" / "multi_dll_forward.json"


class MultiDllLoaderTests(unittest.TestCase):
    def test_pe_metadata_checksums_and_forwarder_ranges(self) -> None:
        for dll in (PROVIDER_DLL, PROXY_DLL):
            self.assertTrue(dll.is_file(), f"Missing {dll}")
            info = analyze_artifact.analyze_file(dll)
            self.assertEqual(info["format"], "PE32+")
            self.assertEqual(info["arch"], "x86_64")
            self.assertEqual(info["image_base"], "0x180000000")
            self.assertTrue(info["checksum_valid"], dll.name)

        proxy_bytes = PROXY_DLL.read_bytes()
        exp = parse_pe_exports(proxy_bytes, PROXY_BASE)
        lo = exp["export_dir_rva"]
        hi = lo + exp["export_dir_size"]
        self.assertGreater(exp["export_dir_size"], 40)

        for name, target in (
            ("fwd_hash_u32", "toy_fwd_provider.prov_hash_u32"),
            ("fwd_mix_u64", "toy_fwd_provider.prov_mix_u64"),
        ):
            ent = exp["by_name"][name]
            self.assertTrue(ent["is_forwarder"])
            self.assertGreaterEqual(ent["rva"], lo)
            self.assertLess(ent["rva"], hi)
            self.assertEqual(ent["forwarder"], target)

        lazy = exp["by_name"]["proxy_lazy_hash_u32"]
        self.assertFalse(lazy["is_forwarder"])
        self.assertEqual(lazy["va"], PROXY_BASE + 0x1450)

        delays = parse_delay_imports(proxy_bytes, PROXY_BASE)
        self.assertEqual(len(delays), 1)
        self.assertEqual(delays[0]["dll_name"], "toy_fwd_provider.dll")
        self.assertEqual(delays[0]["delay_dir_size"], 32)
        self.assertEqual(delays[0]["thunks"][0]["name"], "prov_hash_u32")

    def test_forwarder_and_delay_load_live_emulation(self) -> None:
        rep = run_multi_dll_demo(PROXY_DLL, PROVIDER_DLL)
        self.assertEqual(rep["proxy"]["loaded_base"], f"0x{PROXY_BASE:x}")
        self.assertEqual(rep["provider"]["loaded_base"], f"0x{PROVIDER_BASE:x}")
        self.assertEqual(rep["proxy"]["relocs_applied"], 27)
        self.assertEqual(rep["provider"]["relocs_applied"], 24)
        self.assertFalse(rep["null_page_mapped"])
        self.assertTrue(rep["callee_saved_ok"])

        fh = rep["forwarders"]["fwd_hash_u32"]
        self.assertTrue(fh["ok"])
        self.assertTrue(fh["is_forwarded"])
        self.assertEqual(fh["result"], f"0x{ref_prov_hash_u32(0x12345678):08x}")
        self.assertEqual(fh["chain"], [
            "toy_fwd_proxy.dll!fwd_hash_u32",
            "toy_fwd_provider.dll!prov_hash_u32",
        ])

        fm = rep["forwarders"]["fwd_mix_u64"]
        self.assertTrue(fm["ok"])
        self.assertTrue(fm["is_forwarded"])
        self.assertEqual(
            fm["result"],
            f"0x{ref_prov_mix_u64(0x1122334455667788, 0xCAFEBABEDEADBEEF):016x}",
        )

        dl = rep["delay_load"]
        self.assertEqual(dl["hmod_before"], "0x0")
        self.assertEqual(dl["hmod_after_cold"], f"0x{PROVIDER_BASE:x}")
        self.assertNotEqual(dl["iat_before"], dl["iat_after_cold"])
        self.assertEqual(dl["iat_after_cold"], f"0x{PROVIDER_BASE + 0x1450:x}")

        cold = dl["cold_call"]
        warm = dl["warm_call"]
        self.assertTrue(cold["ok"])
        self.assertTrue(warm["ok"])
        self.assertEqual(cold["result"], f"0x{ref_prov_hash_u32(0x12345678) ^ 0x5A5A5A5A:08x}")
        self.assertEqual(warm["result"], f"0x{ref_prov_hash_u32(0xDEADBEEF) ^ 0x5A5A5A5A:08x}")
        self.assertEqual([e["api"] for e in cold["resolver_events"]], ["LoadLibraryA", "GetProcAddress"])
        self.assertEqual(warm["resolver_events"], [])
        self.assertLess(warm["x64_steps"], cold["x64_steps"])

    def test_ordinal_forwarder_and_negative_cases(self) -> None:
        prov_exp = parse_pe_exports(PROVIDER_DLL.read_bytes(), PROVIDER_BASE)
        modules = {
            _norm_dll(prov_exp["dll_name"]): prov_exp,
            "ord_proxy.dll": {
                "dll_name": "ord_proxy.dll",
                "loaded_base": 0x220000000,
                "by_ordinal": {},
                "by_name": {
                    "ord_hash": {"name": "ord_hash", "ordinal": 1, "is_forwarder": True, "forwarder": "toy_fwd_provider.#1"},
                    "bad_dll": {"name": "bad_dll", "ordinal": 2, "is_forwarder": True, "forwarder": "no_such_dll.foo"},
                    "bad_sym": {"name": "bad_sym", "ordinal": 3, "is_forwarder": True, "forwarder": "toy_fwd_provider.no_such_fn"},
                    "cyc_a": {"name": "cyc_a", "ordinal": 4, "is_forwarder": True, "forwarder": "cyc_b.loop"},
                },
            },
            "cyc_b.dll": {
                "dll_name": "cyc_b.dll",
                "loaded_base": 0x230000000,
                "by_ordinal": {},
                "by_name": {
                    "loop": {"name": "loop", "ordinal": 1, "is_forwarder": True, "forwarder": "ord_proxy.cyc_a"},
                },
            },
        }
        ord_res = resolve_export(modules, "ord_proxy.dll", "ord_hash")
        self.assertTrue(ord_res["ok"])
        self.assertEqual(ord_res["va"], PROVIDER_BASE + 0x1450)
        self.assertEqual(ord_res["target_dll"], "toy_fwd_provider.dll")

        self.assertEqual(resolve_export(modules, "ord_proxy.dll", "bad_dll")["status"], "missing_dll")
        self.assertEqual(resolve_export(modules, "ord_proxy.dll", "bad_sym")["status"], "missing_export")
        cyc = resolve_export(modules, "ord_proxy.dll", "cyc_a")
        self.assertFalse(cyc["ok"])
        self.assertEqual(cyc["status"], "cycle_detected")

    def test_saved_json_and_cli(self) -> None:
        self.assertTrue(TRACE_JSON.is_file(), f"Missing {TRACE_JSON}")
        saved = json.loads(TRACE_JSON.read_text(encoding="utf-8"))
        live = run_multi_dll_demo(PROXY_DLL, PROVIDER_DLL)
        self.assertEqual(saved["schema"], "re_lab.multi_dll_forward_trace.v1")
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
