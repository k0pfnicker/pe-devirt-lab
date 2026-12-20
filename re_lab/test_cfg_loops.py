#!/usr/bin/env python3
"""Unit-Tests fuer re_lab/pe_cfg_dominator_and_loops.py (Python-3-Stdlib)."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
TOOL = HERE / "pe_cfg_dominator_and_loops.py"


def _load_mod(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


dom_mod = _load_mod("pe_cfg_dominator_and_loops", TOOL)
pe_cfg = dom_mod.pe_cfg

TARGETS = [
    (ROOT / "vmp_c_demo_sdk.dll", "fn02_hash_hwid_param"),
    (ROOT / "vmp_c_demo_sdk.dll", "fn04_mix_disk_params"),
    (ROOT / "vmp_c_demo_sdk.dll", "fn07_fold_hwid_and_disk"),
    (ROOT / "vmp_c_demo_sdk.dll", "fn10_update_session_state"),
    (HERE / "obf_bench.dll", "clean_bitwise"),
    (HERE / "obf_bench.dll", "cff_bitwise"),
    (HERE / "obf_bench.dll", "cff_mix"),
    (HERE / "toy_stack_vm.dll", "vm_exec"),
]


class TestDominatorsAndLoops(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.reports = {}
        cls.graphs = {}
        for dll, fn in TARGETS:
            res = pe_cfg.analyze_function(str(dll), fn)
            dom_mod._attach_hoisted_jt_edges(str(dll), fn, res)
            rep = dom_mod.analyze_dominators_and_loops(str(dll), fn)
            cls.reports[(dll.name, fn)] = rep
            nodes = set(int(k) for k in rep["idom"])
            preds = {n: set() for n in nodes}
            succs = {n: set() for n in nodes}
            for e in res["edges"]:
                u, v = e["src"], e["dst"]
                if u in nodes and v in nodes:
                    succs[u].add(v)
                    preds[v].add(u)
            cls.graphs[(dll.name, fn)] = (nodes, preds, succs)

    def test_mathematical_invariants_all_targets(self) -> None:
        for dll, fn in TARGETS:
            key = (dll.name, fn)
            with self.subTest(target=key):
                rep = self.reports[key]
                nodes, preds, succs = self.graphs[key]
                idom = {int(k): v for k, v in rep["idom"].items()}
                dom_depth = {int(k): v for k, v in rep["dom_depth"].items()}
                df_map = {int(k): set(v) for k, v in rep["dom_frontiers"].items()}

                # 1. Entry 0 dominiert jeden erreichbaren Knoten + dom_depth exakt
                self.assertEqual(idom[0], 0)
                self.assertEqual(dom_depth[0], 0)
                for n in nodes:
                    self.assertTrue(dom_mod.dominates(idom, 0, n))
                    cur, steps = n, 0
                    while cur != 0:
                        cur = idom[cur]
                        steps += 1
                    self.assertEqual(dom_depth[n], steps)

                # 2. dom_tree_children konsistent mit idom
                rebuilt_idom = {0: 0}
                for parent_s, children in rep["dom_tree_children"].items():
                    parent = int(parent_s)
                    for ch in children:
                        rebuilt_idom[ch] = parent
                self.assertEqual(rebuilt_idom, idom)

                # 3. Post-Dominatoren: Kette bis VIRTUAL_EXIT + pdom_depth exakt
                ipdom = rep["ipdom"]
                pdom_depth = {int(k): v for k, v in rep["pdom_depth"].items()}
                for n in nodes:
                    cur = str(n)
                    steps = 0
                    seen = set()
                    while cur != "VIRTUAL_EXIT":
                        self.assertNotIn(cur, seen)
                        seen.add(cur)
                        self.assertIn(cur, ipdom)
                        nxt = ipdom[cur]
                        cur = nxt if nxt == "VIRTUAL_EXIT" else nxt[1:]
                        steps += 1
                    self.assertEqual(pdom_depth[n], steps)

                # 4. Exakte Cytron-Definition ueber alle Paare (x, y)
                for x in nodes:
                    for y in nodes:
                        has_dom_pred = any(dom_mod.dominates(idom, x, p) for p in preds[y])
                        strictly_dom = x != y and dom_mod.dominates(idom, x, y)
                        expected = has_dom_pred and not strictly_dom
                        self.assertEqual(
                            y in df_map[x],
                            expected,
                            f"{fn}: DF mismatch for (x=B{x}, y=B{y})",
                        )

                # 5. phi_placement_nodes == Vereinigung aller DF[x]
                phi_union = sorted({y for ys in df_map.values() for y in ys})
                self.assertEqual(rep["phi_placement_nodes"], phi_union)

                # 6. Jede Dominator-Back-Edge u -> h: h dominiert u und h in DF[u]
                for be in rep["dom_back_edges"]:
                    u, h = be["src"], be["dst"]
                    self.assertTrue(dom_mod.dominates(idom, h, u))
                    self.assertIn(h, df_map[u])

                # 7. Natural-Loop- und Nesting-Konsistenz
                for lp in rep["loops"]:
                    body = set(lp["body_blocks"])
                    self.assertIn(lp["header"], body)
                    self.assertEqual(len(body), lp["body_size"])
                    for t in lp["back_edge_tails"]:
                        self.assertIn(t, body)
                    for ex in lp["exit_edges"]:
                        self.assertIn(ex["src"], body)
                        self.assertNotIn(ex["dst"], body)
                        self.assertIn(ex["dst"], succs[ex["src"]])
                    self.assertEqual(len(lp["exit_edges"]), lp["exit_count"])

    def test_vmp_sdk_targets(self) -> None:
        r02 = self.reports[("vmp_c_demo_sdk.dll", "fn02_hash_hwid_param")]
        self.assertEqual((r02["reachable_blocks"], r02["total_blocks"]), (7, 7))
        self.assertEqual(r02["loop_count"], 1)
        self.assertEqual(r02["loops"][0]["header"], 3)
        self.assertEqual(r02["phi_placement_nodes"], [3, 5, 6])
        self.assertTrue(r02["reducible"])

        r04 = self.reports[("vmp_c_demo_sdk.dll", "fn04_mix_disk_params")]
        self.assertEqual((r04["reachable_blocks"], r04["total_blocks"]), (1, 1))
        self.assertEqual(r04["loop_count"], 0)
        self.assertEqual(r04["max_nesting_depth"], 0)
        self.assertEqual(r04["phi_placement_nodes"], [])
        self.assertTrue(r04["reducible"])

        r07 = self.reports[("vmp_c_demo_sdk.dll", "fn07_fold_hwid_and_disk")]
        self.assertEqual((r07["reachable_blocks"], r07["total_blocks"]), (17, 17))
        self.assertEqual(r07["loop_count"], 4)
        self.assertEqual(r07["max_nesting_depth"], 2)
        self.assertTrue(r07["reducible"])
        by_hdr = {lp["header"]: lp for lp in r07["loops"]}
        self.assertEqual(by_hdr[5]["parent_header"], None)
        self.assertEqual(by_hdr[5]["body_blocks"], [5, 6, 7])
        self.assertEqual(by_hdr[6]["parent_header"], 5)
        self.assertEqual(by_hdr[6]["nesting_depth"], 2)
        self.assertEqual(by_hdr[9]["parent_header"], None)
        self.assertEqual(by_hdr[9]["body_blocks"], [9, 10, 11])
        self.assertEqual(by_hdr[10]["parent_header"], 9)
        self.assertEqual(by_hdr[10]["nesting_depth"], 2)

        r10 = self.reports[("vmp_c_demo_sdk.dll", "fn10_update_session_state")]
        self.assertEqual((r10["reachable_blocks"], r10["total_blocks"]), (14, 15))
        self.assertEqual(r10["unreachable_blocks"], [14])
        self.assertEqual(r10["loop_count"], 2)
        self.assertEqual(r10["max_nesting_depth"], 1)
        self.assertTrue(r10["reducible"])

    def test_obf_bench_and_vm_targets(self) -> None:
        rc = self.reports[("obf_bench.dll", "clean_bitwise")]
        self.assertEqual((rc["reachable_blocks"], rc["total_blocks"]), (3, 3))
        self.assertEqual(rc["loop_count"], 0)
        self.assertEqual(rc["phi_placement_nodes"], [2])

        rcb = self.reports[("obf_bench.dll", "cff_bitwise")]
        self.assertEqual((rcb["reachable_blocks"], rcb["total_blocks"]), (31, 31))
        self.assertEqual(rcb["hoisted_jt_edges_added"], 7)
        self.assertEqual(rcb["loop_count"], 1)
        self.assertEqual(rcb["loops"][0]["header"], 16)
        self.assertEqual(rcb["loops"][0]["body_size"], 27)
        self.assertEqual(rcb["phi_placement_nodes"], [15, 16, 30])
        self.assertTrue(rcb["reducible"])

        rcm = self.reports[("obf_bench.dll", "cff_mix")]
        self.assertEqual((rcm["reachable_blocks"], rcm["total_blocks"]), (35, 35))
        self.assertEqual(rcm["hoisted_jt_edges_added"], 9)
        self.assertEqual(rcm["loop_count"], 1)
        self.assertEqual(rcm["loops"][0]["header"], 7)
        self.assertEqual(rcm["loops"][0]["body_size"], 31)
        self.assertEqual(rcm["phi_placement_nodes"], [4, 6, 7, 34])
        self.assertTrue(rcm["reducible"])

        rvm = self.reports[("toy_stack_vm.dll", "vm_exec")]
        self.assertEqual((rvm["reachable_blocks"], rvm["total_blocks"]), (123, 123))
        self.assertEqual(rvm["reachable_edges"], 200)
        self.assertEqual(rvm["cc"], 79)
        self.assertEqual(rvm["loop_count"], 3)
        self.assertEqual(rvm["max_nesting_depth"], 2)
        self.assertEqual(len(rvm["phi_placement_nodes"]), 22)
        self.assertTrue(rvm["reducible"])
        by_hdr = {lp["header"]: lp for lp in rvm["loops"]}
        self.assertEqual(by_hdr[61]["body_size"], 107)
        self.assertEqual(by_hdr[61]["exit_count"], 24)
        self.assertEqual(by_hdr[18]["parent_header"], 61)
        self.assertEqual(by_hdr[18]["nesting_depth"], 2)

    def test_synthetic_multi_exit_and_irreducible(self) -> None:
        # Multi-Return-CFG: 0 -> {1, 2}, beide terminieren (VIRTUAL_EXIT)
        rev_succs = {dom_mod.VIRTUAL_EXIT: [1, 2], 1: [0], 2: [0], 0: []}
        rev_preds = {dom_mod.VIRTUAL_EXIT: [], 1: [dom_mod.VIRTUAL_EXIT], 2: [dom_mod.VIRTUAL_EXIT], 0: [1, 2]}
        ipdom, _ = dom_mod.chk_dominators(dom_mod.VIRTUAL_EXIT, rev_succs, rev_preds)
        self.assertEqual(ipdom[0], dom_mod.VIRTUAL_EXIT)
        self.assertEqual(ipdom[1], dom_mod.VIRTUAL_EXIT)
        self.assertEqual(ipdom[2], dom_mod.VIRTUAL_EXIT)

        # Irreduzible Schleife: 0 -> 1, 0 -> 2, 1 <-> 2
        succs = {0: [1, 2], 1: [2], 2: [1]}
        preds = {0: [], 1: [0, 2], 2: [0, 1]}
        idom, rpo = dom_mod.chk_dominators(0, succs, preds)
        dfs_back = dom_mod._dfs_back_edges(0, succs)
        non_dom = [e for e in dfs_back if not dom_mod.dominates(idom, e[1], e[0])]
        self.assertEqual(rpo, [0, 1, 2])
        self.assertEqual(non_dom, [(2, 1)])

        df = dom_mod.compute_dominance_frontiers(rpo, preds, idom)
        self.assertEqual(df, {0: [], 1: [2], 2: [1]})

    def test_cli_json_mermaid_and_text(self) -> None:
        r_json = subprocess.run(
            [sys.executable, "-B", str(TOOL), "--dll", str(ROOT / "vmp_c_demo_sdk.dll"), "--func", "fn07_fold_hwid_and_disk", "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        data = json.loads(r_json.stdout)
        self.assertEqual(data["loop_count"], 4)
        self.assertEqual(data["max_nesting_depth"], 2)
        self.assertIn("dom_frontiers", data)
        self.assertIn("ipdom", data)

        r_mm = subprocess.run(
            [sys.executable, "-B", str(TOOL), "--dll", str(ROOT / "vmp_c_demo_sdk.dll"), "--func", "fn07_fold_hwid_and_disk", "--mermaid"],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertTrue(r_mm.stdout.startswith("flowchart TD\n"))
        self.assertIn("HDR d=2 sz=1, PHI", r_mm.stdout)
        self.assertIn("-.->|back|", r_mm.stdout)

        r_txt = subprocess.run(
            [sys.executable, "-B", str(TOOL), "--dll", str(HERE / "obf_bench.dll"), "--func", "cff_bitwise"],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("hoisted_jt_added=7", r_txt.stdout)
        self.assertIn("reducible=True", r_txt.stdout)


if __name__ == "__main__":
    unittest.main()
