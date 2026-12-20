#!/usr/bin/env python3
"""Unit-Tests fuer re_lab/pe_metadata_triage.py (Python-3-Stdlib)."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import re
import struct
import subprocess
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
TOOL = HERE / "pe_metadata_triage.py"


def _load_mod(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


tm = _load_mod("pe_metadata_triage", TOOL)


class TestPeMetadataTriage(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.reports = [tm.triage_dll(p) for p in tm.FIXED_W17_DLLS]
        cls.by_name = {r["dll"]: r for r in cls.reports}
        cls.clusters = tm.build_imphash_clusters(cls.reports)

    def test_all_thirteen_w17_dlls_and_key_dirs(self) -> None:
        self.assertEqual(len(tm.FIXED_W17_DLLS), 13)
        for r in self.reports:
            with self.subTest(dll=r["dll"]):
                self.assertEqual(r["anomalies"], [])
                self.assertTrue(r["optional"]["checksum_valid"])
                self.assertTrue(r["optional"]["entry_point_executable"])
                self.assertEqual(r["optional"]["entry_point_section"], ".text")
                self.assertEqual(len(r["data_directories"]), 16)
                self.assertTrue(r["overlay"]["is_coff_symbol_tail"])

        proxy = self.by_name["re_lab/toy_fwd_proxy.dll"]
        self.assertEqual(proxy["export_count"], 3)
        self.assertEqual(proxy["export_forwarder_count"], 2)
        self.assertEqual(proxy["delay_import_count"], 1)
        self.assertEqual(proxy["delay_imports"][0]["dll"], "toy_fwd_provider.dll")
        self.assertEqual(proxy["data_directories"][13]["name"], "DelayImport")
        self.assertGreater(proxy["data_directories"][13]["size"], 0)

        tls_demo = self.by_name["re_lab/toy_tls_demo.dll"]
        self.assertEqual(tls_demo["tls_callback_count"], 4)

    def test_imphash_matches_objdump_and_clusters(self) -> None:
        out = subprocess.check_output(
            ["x86_64-w64-mingw32-objdump", "-p", str(HERE / "api_hash_demo.dll")],
            text=True,
        )
        dll_stem = None
        items = []
        for ln in out.splitlines():
            m = re.match(r"^\s*DLL Name:\s*(\S+)", ln)
            if m:
                d = m.group(1).lower()
                for ext in (".dll", ".ocx", ".sys"):
                    if d.endswith(ext):
                        d = d[: -len(ext)]
                        break
                dll_stem = d
                continue
            m2 = re.match(r"^\s+[0-9a-f]+\s+<none>\s+[0-9a-f]+\s+(\S+)\s*$", ln)
            if dll_stem and m2:
                items.append(f"{dll_stem}.{m2.group(1).lower()}")
        expected_md5 = hashlib.md5(",".join(items).encode("ascii")).hexdigest()
        self.assertEqual(expected_md5, "50978d96003b39f1fc0cbea5dacee1f1")
        self.assertEqual(self.by_name["re_lab/api_hash_demo.dll"]["imports"]["imphash_md5"], expected_md5)

        self.assertEqual(len(self.clusters["imphash_clusters"]), 5)
        top = self.clusters["imphash_clusters"][0]
        self.assertEqual(top["imphash_md5"], expected_md5)
        self.assertEqual(top["count"], 9)
        self.assertIn("re_lab/toy_dynload_demo.dll", top["dlls"])

    def test_synthetic_in_memory_mutations(self) -> None:
        raw = (HERE / "api_hash_demo.dll").read_bytes()
        base_rep = tm.triage_pe_bytes(raw, "base.dll")
        pe_off = struct.unpack_from("<I", raw, 0x3C)[0]
        coff_off = pe_off + 4
        opt_sz = struct.unpack_from("<H", raw, coff_off + 16)[0]
        opt_off = coff_off + 20
        sec_off = opt_off + opt_sz

        # 1. Angehaengter Overlay-Block (ohne PointerToSymbolTable -> echtes Overlay)
        b_ov = bytearray(raw)
        struct.pack_into("<I", b_ov, coff_off + 8, 0)  # PointerToSymbolTable = 0
        struct.pack_into("<I", b_ov, coff_off + 12, 0)  # NumberOfSymbols = 0
        b_ov.extend(bytes(range(256)))
        r_ov = tm.triage_pe_bytes(bytes(b_ov), "overlay.dll")
        self.assertIn("HAS_OVERLAY", r_ov["anomalies"])
        self.assertEqual(r_ov["overlay"]["size"], base_rep["overlay"]["size"] + 256)
        self.assertGreater(r_ov["overlay"]["entropy"], 0.0)

        # 2. Gesetztes W+X-Flag auf .text
        b_wx = bytearray(raw)
        chars0 = struct.unpack_from("<I", b_wx, sec_off + 36)[0]
        struct.pack_into("<I", b_wx, sec_off + 36, chars0 | 0x80000000 | 0x20000000)
        r_wx = tm.triage_pe_bytes(bytes(b_wx), "wx.dll")
        self.assertIn("WX_SECTION:.text", r_wx["anomalies"])

        # 3. EntryPoint in nicht-ausfuehrbarer .rdata sowie unmapped
        rdata_va = next(s["va"] for s in base_rep["sections"] if s["name"] == ".rdata")
        b_ep1 = bytearray(raw)
        struct.pack_into("<I", b_ep1, opt_off + 16, rdata_va)
        r_ep1 = tm.triage_pe_bytes(bytes(b_ep1), "ep_rdata.dll")
        self.assertIn("ENTRY_POINT_NON_EXEC:.rdata", r_ep1["anomalies"])
        self.assertFalse(r_ep1["optional"]["entry_point_executable"])

        b_ep2 = bytearray(raw)
        struct.pack_into("<I", b_ep2, opt_off + 16, 0x00FF0000)
        r_ep2 = tm.triage_pe_bytes(bytes(b_ep2), "ep_oob.dll")
        self.assertIn("ENTRY_POINT_UNMAPPED", r_ep2["anomalies"])

        # 4. TimeDateStamp == 0
        b_ts = bytearray(raw)
        struct.pack_into("<I", b_ts, coff_off + 4, 0)
        r_ts = tm.triage_pe_bytes(bytes(b_ts), "ts0.dll")
        self.assertIn("TIMESTAMP_ZERO", r_ts["anomalies"])

        # 5. Reproduzierbarer Imphash vs. modifizierter Importname
        r_same = tm.triage_pe_bytes(raw, "same.dll")
        self.assertEqual(r_same["imports"]["imphash_md5"], base_rep["imports"]["imphash_md5"])
        b_imp = bytearray(raw)
        idx = b_imp.find(b"DeleteCriticalSection\x00")
        self.assertNotEqual(idx, -1)
        b_imp[idx] = ord("X")
        r_imp = tm.triage_pe_bytes(bytes(b_imp), "mut_imp.dll")
        self.assertNotEqual(r_imp["imports"]["imphash_md5"], base_rep["imports"]["imphash_md5"])
        self.assertNotEqual(r_imp["imports"]["import_sha256_sorted"], base_rep["imports"]["import_sha256_sorted"])

    def test_cli_summary_imphash_path_json(self) -> None:
        txt = subprocess.check_output(
            [sys.executable, "-B", str(TOOL), "--summary", "--imphash"],
            text=True,
        )
        self.assertIn("13 feste W17-DLLs", txt)
        self.assertIn("50978d96003b39f1fc0cbea5dacee1f1 (9)", txt)

        js = json.loads(
            subprocess.check_output(
                [sys.executable, "-B", str(TOOL), "--path", str(HERE / "toy_fwd_proxy.dll"), "--json"],
                text=True,
            )
        )
        self.assertEqual(js["dll_count"], 1)
        self.assertEqual(js["reports"][0]["export_forwarder_count"], 2)
        self.assertEqual(js["reports"][0]["delay_import_count"], 1)


if __name__ == "__main__":
    unittest.main()
