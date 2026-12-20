#!/usr/bin/env python3
"""Unit-Tests fuer re_lab/pe_integrity_and_clone_cluster.py (Python-3-Stdlib)."""

from __future__ import annotations

import importlib.util
import json
import struct
import subprocess
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
TOOL = HERE / "pe_integrity_and_clone_cluster.py"


def _load_mod(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


mod = _load_mod("pe_integrity_and_clone_cluster", TOOL)


def _fix_checksum(buf: bytearray) -> bytes:
    hdr = mod._parse_headers(bytes(buf))
    cs_off = hdr["checksum_off"]
    struct.pack_into("<I", buf, cs_off, 0)
    new_cs = mod.aa_mod.pe_checksum(bytes(buf), cs_off)
    struct.pack_into("<I", buf, cs_off, new_cs)
    return bytes(buf)


class TestPeIntegrityAndClones(unittest.TestCase):
    def test_all_eleven_w16_dlls_clean(self) -> None:
        self.assertEqual(len(mod.FIXED_W16_DLLS), 11)
        for p in mod.FIXED_W16_DLLS:
            with self.subTest(dll=p.name):
                self.assertTrue(p.is_file(), f"Fehlt: {p}")
                r = mod.audit_dll(p)
                self.assertEqual(r["error_count"], 0, r["anomalies"])
                self.assertTrue(r["clean"])
                self.assertTrue(r["checksum_ok"])
                self.assertEqual(r["reloc_dup_count"], 0)
                if p.name == "toy_tls_demo.dll":
                    self.assertEqual(r["tls_callback_count"], 4)
                else:
                    self.assertEqual(r["tls_callback_count"], 2)

    def test_synthetic_in_memory_negative_mutations(self) -> None:
        base_bytes = (HERE / "api_hash_demo.dll").read_bytes()
        hdr = mod._parse_headers(base_bytes)
        secs = hdr["sections"]
        dirs = hdr["dirs"]

        # 1. Manipulierter CheckSum
        b_cs = bytearray(base_bytes)
        struct.pack_into("<I", b_cs, hdr["checksum_off"], hdr["stored_checksum"] ^ 0x1234)
        r_cs = mod.audit_pe_bytes(bytes(b_cs), "bad_checksum.dll")
        self.assertIn("CHECKSUM_MISMATCH", {a["code"] for a in r_cs["anomalies"]})

        # 2. Doppelte DIR64-.reloc-RVA
        rel_rva, _rel_sz = dirs[mod.harness.DD_BASERELOC]
        rel_off = mod._rva_to_off(secs, len(base_bytes), rel_rva)
        assert rel_off is not None
        b_dup = bytearray(base_bytes)
        e0 = struct.unpack_from("<H", b_dup, rel_off + 8)[0]
        struct.pack_into("<H", b_dup, rel_off + 10, e0)
        r_dup = mod.audit_pe_bytes(_fix_checksum(b_dup), "dup_reloc.dll")
        self.assertIn("RELOC_DUPLICATE_RVA", {a["code"] for a in r_dup["anomalies"]})

        # 3. OOB-.reloc-RVA (page_rva ausserhalb gemappter Sections)
        b_oob = bytearray(base_bytes)
        struct.pack_into("<I", b_oob, rel_off, 0x00FF0000)
        r_oob = mod.audit_pe_bytes(_fix_checksum(b_oob), "oob_reloc.dll")
        self.assertIn("RELOC_OOB", {a["code"] for a in r_oob["anomalies"]})

        # 4. Unsortierte Export-Namen
        exp_rva, exp_sz = dirs[mod.harness.DD_EXPORT]
        e_off = mod._rva_to_off(secs, len(base_bytes), exp_rva)
        assert e_off is not None
        _nf, _nn, funcs_rva, names_rva, ords_rva = struct.unpack_from("<IIIII", base_bytes, e_off + 20)
        n_off = mod._rva_to_off(secs, len(base_bytes), names_rva)
        o_off = mod._rva_to_off(secs, len(base_bytes), ords_rva)
        f_off = mod._rva_to_off(secs, len(base_bytes), funcs_rva)
        assert n_off is not None and o_off is not None and f_off is not None
        b_uns = bytearray(base_bytes)
        n0, n1 = struct.unpack_from("<II", b_uns, n_off)
        struct.pack_into("<II", b_uns, n_off, n1, n0)
        r_uns = mod.audit_pe_bytes(_fix_checksum(b_uns), "unsorted_exp.dll")
        self.assertIn("EXPORT_NAMES_UNSORTED", {a["code"] for a in r_uns["anomalies"]})

        # 5. Doppelter Ordinal-Index
        b_ord = bytearray(base_bytes)
        o0 = struct.unpack_from("<H", b_ord, o_off)[0]
        struct.pack_into("<H", b_ord, o_off + 2, o0)
        r_ord = mod.audit_pe_bytes(_fix_checksum(b_ord), "dup_ord.dll")
        self.assertIn("EXPORT_DUPLICATE_ORDINAL", {a["code"] for a in r_ord["anomalies"]})

        # 6. Forwarder-RVA innerhalb [ExportDir.RVA, ExportDir.RVA + ExportDir.Size)
        b_fwd = bytearray(base_bytes)
        target_str = b"other.foo\x00"
        fwd_rva = exp_rva + exp_sz - len(target_str)  # am Ende des Export-Verzeichnisbereichs (ohne Tabellen-Overlap)
        fwd_off = mod._rva_to_off(secs, len(base_bytes), fwd_rva)
        assert fwd_off is not None and exp_sz > 0x70
        first_ord = struct.unpack_from("<H", b_fwd, o_off)[0]
        assert first_ord < _nf
        b_fwd[fwd_off : fwd_off + len(target_str)] = target_str
        struct.pack_into("<I", b_fwd, f_off + first_ord * 4, fwd_rva)
        r_fwd = mod.audit_pe_bytes(_fix_checksum(b_fwd), "fwd_exp.dll")
        self.assertEqual(r_fwd["forwarder_count"], 1)
        self.assertEqual(r_fwd["forwarders"][0]["target"], "other.foo")
        self.assertIn("EXPORT_FORWARDER", {a["code"] for a in r_fwd["anomalies"]})

    def test_cross_dll_clone_clustering(self) -> None:
        cl = mod.cluster_exports(mod.FIXED_W16_DLLS, threshold=0.75)
        self.assertEqual(cl["exported_functions_analyzed"], 58)
        self.assertGreaterEqual(cl["cross_dll_cluster_count"], 12)
        member_sets = [set(c["members"]) for c in cl["clusters"]]
        self.assertIn(
            {
                "obf_bench.dll:clean_mix",
                "vmp_c_demo.dll:fn04_mix_disk_params",
                "vmp_c_demo_sdk.dll:fn04_mix_disk_params",
            },
            member_sets,
        )
        self.assertTrue(
            any(
                {"api_hash_demo.dll:demo_hash_fnv1a", "toy_packed_demo.dll:toy_verify_checksum"}.issubset(s)
                for s in member_sets
            )
        )
        self.assertTrue(
            any(
                {"toy_reg_vm.dll:reg_vm_opcode_name", "toy_stack_vm.dll:vm_opcode_name"}.issubset(s)
                for s in member_sets
            )
        )
        self.assertTrue(
            any(
                {"vmp_c_demo.dll:fn07_fold_hwid_and_disk", "vmp_c_demo_sdk.dll:fn07_fold_hwid_and_disk"}.issubset(s)
                for s in member_sets
            )
        )

    def test_cli_audit_clusters_json(self) -> None:
        out = subprocess.check_output(
            [sys.executable, "-B", str(TOOL), "--audit", "--clusters", "--threshold", "0.75", "--json"],
            text=True,
        )
        data = json.loads(out)
        self.assertEqual(len(data["audit"]), 11)
        self.assertTrue(all(r["clean"] for r in data["audit"]))
        self.assertEqual(data["clusters"]["exported_functions_analyzed"], 58)


if __name__ == "__main__":
    unittest.main()
