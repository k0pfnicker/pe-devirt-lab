#!/usr/bin/env python3
"""Unit-Tests fuer re_lab/pe_control_dep_and_slice.py (Python-3-Stdlib)."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
TOOL = HERE / "pe_control_dep_and_slice.py"


def _load_mod(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


cdg_mod = _load_mod("pe_control_dep_and_slice", TOOL)

TARGETS = [
    (HERE / "obf_bench.dll", "clean_bitwise"),
    (HERE / "obf_bench.dll", "cff_bitwise"),
    (HERE / "obf_bench.dll", "clean_mix"),
    (HERE / "obf_bench.dll", "cff_mix"),
    (ROOT / "vmp_c_demo_sdk.dll", "fn02_hash_hwid_param"),
    (ROOT / "vmp_c_demo_sdk.dll", "fn04_mix_disk_params"),
    (ROOT / "vmp_c_demo_sdk.dll", "fn07_fold_hwid_and_disk"),
    (ROOT / "vmp_c_demo_sdk.dll", "fn10_update_session_state"),
    (HERE / "toy_stack_vm.dll", "vm_exec"),
    (HERE / "toy_reg_vm.dll", "reg_vm_exec"),
]


class TestCdgAndStaticSlice(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.reports = {}
        cls.succs = {}
        for dll, fn in TARGETS:
            rep = cdg_mod.analyze_cdg_and_slice(str(dll), fn)
            cls.reports[(dll.name, fn)] = rep
            res = cdg_mod.pe_cfg.analyze_function(str(dll), fn)
            cdg_mod._attach_hoisted_jt_edges_ext(str(dll), fn, res)
            nodes = set(int(k) for k in rep["cdg_depths"])
            sc = {n: [] for n in nodes}
            for e in res["edges"]:
                if e["src"] in nodes and e["dst"] in nodes:
                    sc[e["src"]].append(e["dst"])
            cls.succs[(dll.name, fn)] = sc

    def test_synthetic_diamond_and_self_loop_cdg(self) -> None:
        # Klassischer Diamond: 0 -> {1, 2}, 1 -> 3, 2 -> 3
        cdg_d = cdg_mod.compute_cdg([0, 1, 2, 3], {0: [1, 2], 1: [3], 2: [3], 3: []}, [3])
        edges_d = {(e["src"], e["dst"]) for e in cdg_d["cdg_edges"]}
        self.assertEqual(edges_d, {(0, 1), (0, 2)})
        # merge (3) ist NICHT kontrollabhaengig von entry (0)
        self.assertIn(3, cdg_d["cdg_roots"])
        self.assertIn(0, cdg_d["cdg_roots"])
        self.assertEqual(cdg_d["max_cdg_fan_out"], 2)
        self.assertEqual(cdg_d["max_cdg_depth"], 1)

        # Self-Loop: 0 -> 1, 1 -> {1, 2} => 1 -> 1 im CDG
        cdg_l = cdg_mod.compute_cdg([0, 1, 2], {0: [1], 1: [1, 2], 2: []}, [2])
        edges_l = {(e["src"], e["dst"]) for e in cdg_l["cdg_edges"]}
        self.assertEqual(edges_l, {(1, 1)})
        self.assertEqual(len(cdg_l["cdg_self_edges"]), 1)

    def test_formal_fow_invariant_all_targets(self) -> None:
        for dll, fn in TARGETS:
            key = (dll.name, fn)
            with self.subTest(target=key):
                rep = self.reports[key]
                nodes = sorted(int(k) for k in rep["cdg_depths"])
                succs = self.succs[key]
                ipdom_raw = {
                    int(k): (cdg_mod.VIRTUAL_EXIT if v == "VIRTUAL_EXIT" else int(v[1:]))
                    for k, v in rep["ipdom"].items()
                }
                ipdom_raw[cdg_mod.VIRTUAL_EXIT] = cdg_mod.VIRTUAL_EXIT
                got = {(e["src"], e["dst"]) for e in rep["cdg_edges"]}
                for x in nodes:
                    for y in nodes:
                        expected = any(cdg_mod.dom_mod.dominates(ipdom_raw, y, s) for s in succs[x]) and not (
                            y != x and cdg_mod.dom_mod.dominates(ipdom_raw, y, x)
                        )
                        self.assertEqual((x, y) in got, expected, f"{fn}: CDG mismatch ({x}->{y})")

                # Slice muss gueltige Teilmenge erreichbarer Bloecke sein und Zielblock enthalten
                sl = rep["slice"]
                self.assertIn(sl["target_block"], sl["slice_blocks"])
                self.assertTrue(set(sl["slice_blocks"]).issubset(set(nodes)))
                self.assertEqual(len(sl["slice_blocks"]) + len(sl["excluded_blocks"]), len(nodes))

    def test_fan_out_and_complexity_comparisons(self) -> None:
        r04 = self.reports[("vmp_c_demo_sdk.dll", "fn04_mix_disk_params")]
        self.assertEqual(r04["cdg_edge_count"], 0)
        self.assertEqual(r04["max_cdg_fan_out"], 0)
        self.assertEqual(r04["max_cdg_depth"], 0)

        rcb = self.reports[("obf_bench.dll", "clean_bitwise")]
        rfb = self.reports[("obf_bench.dll", "cff_bitwise")]
        rcm = self.reports[("obf_bench.dll", "clean_mix")]
        rfm = self.reports[("obf_bench.dll", "cff_mix")]
        rvm = self.reports[("toy_stack_vm.dll", "vm_exec")]
        rrv = self.reports[("toy_reg_vm.dll", "reg_vm_exec")]

        self.assertEqual(rcb["max_cdg_depth"], 1)
        self.assertEqual(rcm["cdg_edge_count"], 0)
        # CFF und VM-Interpreter haben massiv hoeheren CDG-Fan-out als Clean-Varianten
        self.assertGreater(rfb["max_cdg_fan_out"], rcb["max_cdg_fan_out"] * 5)
        self.assertGreater(rfm["max_cdg_fan_out"], rcm["max_cdg_fan_out"] + 10)
        self.assertGreater(rvm["max_cdg_fan_out"], 10)
        self.assertEqual(rrv["reachable_blocks"], 57)
        self.assertGreater(rrv["max_cdg_fan_out"], 10)

        # fn07: ret-Slice (konstant 0/-1) deutlich kleiner als Slice ab Ausgabeblock B12
        r07_ret = self.reports[("vmp_c_demo_sdk.dll", "fn07_fold_hwid_and_disk")]
        r07_b12 = cdg_mod.analyze_cdg_and_slice(str(ROOT / "vmp_c_demo_sdk.dll"), "fn07_fold_hwid_and_disk", slice_block=12)
        self.assertLess(r07_ret["slice"]["slice_size"], r07_b12["slice"]["slice_size"])
        self.assertEqual(r07_b12["slice"]["slice_size"], 13)

    def test_cli_mermaid_and_json(self) -> None:
        r_mm = subprocess.check_output(
            [sys.executable, "-B", str(TOOL), "--dll", str(HERE / "obf_bench.dll"), "--func", "cff_bitwise", "--mermaid"],
            text=True,
        )
        self.assertTrue(r_mm.startswith("flowchart TD\n"))
        self.assertIn("VIRTUAL_ENTRY", r_mm)
        self.assertIn("FO=14", r_mm)
        self.assertIn("-.->|loop|", r_mm)

        r_js = subprocess.check_output(
            [sys.executable, "-B", str(TOOL), "--dll", str(HERE / "toy_reg_vm.dll"), "--func", "reg_vm_exec", "--json"],
            text=True,
        )
        data = json.loads(r_js)
        self.assertEqual(data["reachable_blocks"], 57)
        self.assertEqual(data["hoisted_jt_edges_added"], 15)
        self.assertIn("cdg_edges", data)
        self.assertIn("slice", data)


if __name__ == "__main__":
    unittest.main()
