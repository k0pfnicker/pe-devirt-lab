#!/usr/bin/env python3
"""Unit-Tests fuer re_lab/pe_callgraph_and_xrefs.py (Python-3-Stdlib)."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
TOOL = HERE / "pe_callgraph_and_xrefs.py"


def _load_mod(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


cg = _load_mod("pe_callgraph_and_xrefs", TOOL)


class TestCallgraphAndXrefs(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.sdk = cg.analyze_dll_callgraph(str(ROOT / "vmp_c_demo_sdk.dll"))
        cls.stack_vm = cg.analyze_dll_callgraph(str(HERE / "toy_stack_vm.dll"))
        cls.reg_vm = cg.analyze_dll_callgraph(str(HERE / "toy_reg_vm.dll"))
        cls.obf = cg.analyze_dll_callgraph(str(HERE / "obf_bench.dll"))
        cls.apih = cg.analyze_dll_callgraph(str(HERE / "api_hash_demo.dll"))

    def test_vmp_sdk_edges_globals_and_iat(self) -> None:
        r = self.sdk
        self.assertEqual(r["function_count"], 13)
        self.assertEqual(r["export_count"], 10)
        self.assertEqual(r["max_call_depth"], 2)
        self.assertEqual(r["recursive_sccs"], [])

        edges = {(e["src"], e["dst"]) for e in r["call_edges"]}
        self.assertIn(("fn01_fetch_and_store_hwid", "read_reg_string_a"), edges)
        self.assertIn(("read_sys_resources_internal", "read_reg_string_a"), edges)
        self.assertIn(("fn06_fetch_system_score", "read_sys_resources_internal"), edges)
        self.assertIn(("fn09_fetch_cpu_ram_fingerprint", "read_sys_resources_internal"), edges)

        # Shared Global: fn01 WRITE, fn10 READ g_cached_hwid_hash
        shared = {g["symbol"]: g for g in r["shared_globals"]}
        self.assertIn("g_cached_hwid_hash", shared)
        self.assertNotIn("hex.0", shared)
        gh = shared["g_cached_hwid_hash"]
        self.assertEqual(gh["section"], ".bss")
        self.assertIn("fn01_fetch_and_store_hwid", gh["writers"])
        self.assertIn("fn10_update_session_state", gh["readers"])

        # Exakte READ/WRITE XRefs & fn07 VMProtect-Marker-Calls
        self.assertTrue(
            any(
                x["src"] == "fn01_fetch_and_store_hwid"
                and x["symbol"] == "g_cached_hwid_hash"
                and x["access"] == "WRITE"
                for x in r["data_xrefs"]
            )
        )
        self.assertTrue(
            any(
                x["src"] == "fn10_update_session_state"
                and x["symbol"] == "g_cached_hwid_hash"
                and x["access"] == "READ"
                for x in r["data_xrefs"]
            )
        )
        self.assertTrue(
            any(
                x["src"] == "fn07_fold_hwid_and_disk"
                and x["target_kind"] == "string"
                and x.get("string") == "fn07_fold_hwid_and_disk"
                for x in r["data_xrefs"]
            )
        )
        # Keine faelschliche String-Klassifikation bei mulsd/movsd-Double-Konstanten
        self.assertFalse(
            any(
                x["src"] == "fn06_fetch_system_score"
                and x["target_kind"] == "string"
                for x in r["data_xrefs"]
            )
        )
        fn07_iat = {e["api"] for e in r["iat_edges"] if e["src"] == "fn07_fold_hwid_and_disk"}
        self.assertIn("VMProtectSDK64.dll!VMProtectBeginVirtualization", fn07_iat)
        self.assertIn("VMProtectSDK64.dll!VMProtectEnd", fn07_iat)

        # CRT-Call separat erfasst
        self.assertTrue(
            any(e["src"] == "fn08_fetch_and_scramble_hostinfo" and e["dst"] == "snprintf" for e in r["crt_edges"])
        )

    def test_toy_stack_vm_and_reg_vm(self) -> None:
        rs = self.stack_vm
        edges_s = {(e["src"], e["dst"]) for e in rs["call_edges"]}
        self.assertIn(("vm_pure_mix", "vm_exec"), edges_s)
        self.assertIn(("vm_bitwise_func", "vm_exec"), edges_s)
        self.assertIn(("vm_exec", "read_le32"), edges_s)
        self.assertIn(("vm_exec", "vm_opcode_len"), edges_s)
        self.assertEqual(rs["indirect_call_count"], 1)
        shared_s = {g["symbol"]: g for g in rs["shared_globals"]}
        self.assertEqual(shared_s["g_trace_cb"]["writers"], ["vm_set_trace_hook"])
        self.assertEqual(shared_s["g_trace_cb"]["readers"], ["vm_bitwise_func", "vm_pure_mix"])
        jt_s = {jt["table_va"]: jt["entries"] for jt in rs["jump_tables"]}
        self.assertEqual(jt_s["0x180004194"], 8)
        self.assertEqual(jt_s["0x1800041b4"], 36)

        rr = self.reg_vm
        edges_r = {(e["src"], e["dst"]) for e in rr["call_edges"]}
        self.assertEqual(
            edges_r,
            {("reg_vm_pure_mix", "reg_vm_exec"), ("reg_vm_bitwise_func", "reg_vm_exec")},
        )
        self.assertEqual(rr["indirect_call_count"], 2)
        jt_r = {jt["table_va"]: jt["entries"] for jt in rr["jump_tables"]}
        self.assertEqual(jt_r["0x180004060"], 36)
        self.assertEqual(jt_r["0x1800041a4"], 36)
        self.assertEqual({g["symbol"] for g in rr["shared_globals"]}, {"k_reg_bitwise_code", "k_reg_pure_mix_code"})

    def test_obf_bench_and_api_hash_demo(self) -> None:
        ro = self.obf
        self.assertEqual(ro["function_count"], 8)
        edges_o = {(e["src"], e["dst"]) for e in ro["call_edges"]}
        self.assertEqual(
            edges_o,
            {
                ("mba_bitwise", "mba_xor32"),
                ("mba_mix", "mba_xor32"),
                ("cff_bitwise", "mba_xor32"),
                ("cff_mix", "mba_xor32"),
            },
        )
        jt_o = {(jt["function"], jt["section"], jt["table_va"]): jt["entries"] for jt in ro["jump_tables"]}
        self.assertEqual(jt_o[("cff_bitwise", ".rdata", "0x180005050")], 7)
        self.assertEqual(jt_o[("cff_mix", ".rdata", "0x18000506c")], 9)

        ra = self.apih
        self.assertEqual(ra["function_count"], 6)
        self.assertEqual(ra["call_edge_count"], 0)
        self.assertEqual(ra["data_xref_count"], 0)
        self.assertEqual(ra["iat_call_site_count"], 0)
        self.assertEqual(len(ra["leaf_functions"]), 6)

    def test_synthetic_scc_and_depth(self) -> None:
        adj = {"a": ["b"], "b": ["c"], "c": ["b"], "d": ["d"]}
        nodes = sorted(adj)
        sccs = cg._compute_sccs(nodes, adj)
        adj_set = {k: set(v) for k, v in adj.items()}
        rec = [c for c in sccs if len(c) > 1 or (len(c) == 1 and c[0] in adj_set[c[0]])]
        self.assertEqual(sorted(rec), [["b", "c"], ["d"]])
        depths = cg._compute_call_depths(nodes, adj, sccs)
        self.assertEqual(depths["a"], 1)
        self.assertEqual(depths["b"], 0)
        self.assertEqual(depths["c"], 0)
        self.assertEqual(depths["d"], 0)

    def test_cli_json_mermaid_and_text(self) -> None:
        r_json = subprocess.run(
            [sys.executable, "-B", str(TOOL), "--dll", str(ROOT / "vmp_c_demo_sdk.dll"), "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        data = json.loads(r_json.stdout)
        self.assertEqual(data["function_count"], 13)
        self.assertIn("shared_globals", data)
        self.assertIn("data_xrefs", data)

        r_mm = subprocess.run(
            [sys.executable, "-B", str(TOOL), "--dll", str(ROOT / "vmp_c_demo_sdk.dll"), "--mermaid"],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertTrue(r_mm.stdout.startswith("flowchart TD\n"))
        self.assertIn("g_cached_hwid_hash", r_mm.stdout)
        self.assertIn("-->|W|", r_mm.stdout)
        self.assertIn("-->|R|", r_mm.stdout)
        self.assertIn("VMProtectBeginVirtualization", r_mm.stdout)

        r_txt = subprocess.run(
            [sys.executable, "-B", str(TOOL), "--dll", str(HERE / "obf_bench.dll")],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("0x180005050 (7 entries)", r_txt.stdout)
        self.assertIn("mba_xor32", r_txt.stdout)


if __name__ == "__main__":
    unittest.main()
