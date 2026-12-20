#!/usr/bin/env python3
"""Unit-Tests fuer re_lab/cff_multi_trace_merge.py (Multi-Trace-Merge -> SSA LLVM IR & Pseudo-C).

Rein Python-3-Standardbibliothek (unittest), importiert Parser/Validator/Interpreter
aus test_x64_lifter.py read-only. Keine externen Pakete, keine Ausfuehrung von
echten DLLs/SOs (Emulation erfolgt ausschliesslich im Python-Harness).
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import unittest

LAB_DIR = Path(__file__).resolve().parent
MERGED_LL = LAB_DIR / "out" / "obf_cff_bitwise_merged.ll"
MERGE_SCRIPT = LAB_DIR / "cff_multi_trace_merge.py"

if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

import cff_multi_trace_merge as cmm  # noqa: E402
import mba_trace_deobf as md  # noqa: E402
from test_x64_lifter import exec_llvm_ir, parse_llvm_ir, validate_typed_ssa  # noqa: E402

MASK32 = (1 << 32) - 1
MASK64 = (1 << 64) - 1


def clean_bitwise(a: int, b: int, flag: int) -> int:
    a32 = a & MASK32
    b32 = b & MASK32
    f32 = flag & MASK32
    if f32 == 0:
        return (a32 & b32) & MASK32
    if f32 == 1:
        return (a32 | b32) & MASK32
    return (a32 ^ b32) & MASK32


def count_ir_insts(ir_text: str) -> int:
    fn = parse_llvm_ir(ir_text)
    return sum(len(b.phis) + len(b.insts) + 1 for b in fn.blocks.values())


class CffMultiTraceMergeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.live = cmm.merge_live_function()
        cls.ll_text = MERGED_LL.read_text(encoding="utf-8")
        cls.fn = parse_llvm_ir(cls.ll_text)

    def test_01_merged_ir_ssa_structure_and_reproducibility(self) -> None:
        validate_typed_ssa(self.fn)
        self.assertEqual(self.fn.name, "obf_cff_bitwise_merged")
        self.assertEqual(self.fn.ret_ty, "i32")
        self.assertEqual(
            self.fn.params,
            [("i64", "%arg0"), ("i64", "%arg1"), ("i64", "%arg2")],
        )
        self.assertEqual(
            self.fn.order,
            ["entry", "if_eq0", "chk_eq1", "if_eq1", "else", "merge"],
        )
        self.assertEqual(len(self.fn.blocks["merge"].phis), 1)
        self.assertEqual(self.fn.blocks["merge"].phis[0].ty, "i32")
        self.assertEqual(
            {p for _, p in self.fn.blocks["merge"].phis[0].pairs},
            {"if_eq0", "if_eq1", "else"},
        )

        # Kernoperationen vorhanden, keinerlei CFF-/Opaque-/MBA-Reste
        for token in ("phi i32", "and i32", "or i32", "xor i32", "icmp eq i32", "trunc i64"):
            self.assertIn(token, self.ll_text)
        code_only = "\n".join(
            line.split(";", 1)[0] for line in self.ll_text.splitlines() if line.split(";", 1)[0].strip()
        )
        for forbidden in ("mul ", "sbb", "lshr", "shl", "0x200005050", "deadbeef", "cafebabe"):
            self.assertNotIn(forbidden, code_only.lower())

        inst_count = count_ir_insts(self.ll_text)
        self.assertEqual(inst_count, 15)
        self.assertLessEqual(inst_count, 20)

        # Byte-exakte Reproduzierbarkeit gegen frischen Live-Merge
        self.assertEqual(self.ll_text, self.live["ir_text"])

    def test_02_semantic_equivalence_edges_and_1500_random(self) -> None:
        # Exakte Live-Trace-Resultate
        self.assertEqual(exec_llvm_ir(self.fn, (0xF0F0AA55, 0x0FF055AA, 0)), 0x00F00000)
        self.assertEqual(exec_llvm_ir(self.fn, (0xF0F0AA55, 0x0FF055AA, 1)), 0xFFF0FFFF)
        self.assertEqual(exec_llvm_ir(self.fn, (0xF0F0AA55, 0x0FF055AA, 2)), 0xFF00FFFF)

        # Randwerte inkl. gesetzter oberer 32 Bits (prueft trunc i64 -> i32)
        edge_cases = [
            (0, 0, 0),
            (0, 0, 1),
            (0, 0, 2),
            (MASK32, MASK32, 0),
            (MASK32, 0, 1),
            (MASK32, 0xAAAAAAAA, 2),
            (0xDEADBEEF_F0F0AA55, 0xCAFEBABE_0FF055AA, 0x12345678_00000000),
            (0xFFFFFFFF_0F0F0F0F, 0x80000000_F0F0F0F0, 0xABCDEF01_00000001),
            (0x01020304_11223344, 0x05060708_55667788, 0xFFFFFFFF_00000002),
            (1 << 63, (1 << 63) | 0x1234, 1 << 32),
            (MASK64, 0, MASK64),
            (0, MASK64, 42),
            (0x13579BDF, 0x2468ACE0, 0xFFFFFFFF),
        ]
        for a, b, f in edge_cases:
            self.assertEqual(exec_llvm_ir(self.fn, (a, b, f)), clean_bitwise(a, b, f))

        # 1.500 deterministische Zufallstupel mit Flag-Zyklus {0, 1, 2, 3, 42, 0xFFFFFFFF}
        flag_cycle = (0, 1, 2, 3, 42, 0xFFFFFFFF)
        rng = random.Random(2026122006)
        for i in range(1500):
            a = rng.getrandbits(64)
            b = rng.getrandbits(64)
            base_flag = flag_cycle[i % len(flag_cycle)]
            upper = rng.getrandbits(32) << 32 if (i % 2 == 0) else 0
            f = upper | base_flag
            self.assertEqual(
                exec_llvm_ir(self.fn, (a, b, f)),
                clean_bitwise(a, b, f),
                msg=f"Mismatch bei i={i}, a={a:#x}, b={b:#x}, f={f:#x}",
            )

    def test_03_live_metrics_guards_and_error_handling(self) -> None:
        res = self.live
        self.assertTrue(res["all_match"])
        self.assertEqual(res["total_steps"], 713 + 948 + 1009)
        self.assertEqual(res["total_steps"], 2670)
        self.assertEqual(res["merged_ir_insts"], 15)
        self.assertLessEqual(res["merged_ir_insts"], 20)
        self.assertEqual([p["steps"] for p in res["paths"]], [713, 948, 1009])
        self.assertEqual([p["cff_iters"] for p in res["paths"]], [3, 4, 4])
        self.assertEqual([p["jt_dispatches"] for p in res["paths"]], [2, 3, 3])
        self.assertEqual([p["raw_tree_nodes"] for p in res["paths"]], [221, 442, 3499])
        self.assertEqual([p["raw_dag_nodes"] for p in res["paths"]], [53, 66, 145])
        self.assertEqual([p["simp_tree_nodes"] for p in res["paths"]], [5, 5, 5])
        self.assertEqual([p["simp_dag_nodes"] for p in res["paths"]], [5, 5, 5])
        self.assertEqual(res["total_opaque_folded_mba_deobf"], 2)
        self.assertEqual(res["total_opaque_sites_detected"], 10)
        self.assertEqual(
            [g["condition"] for g in res["guards_recovered"]],
            ["trunc32(arg2) == 0x0", "trunc32(arg2) == 0x1"],
        )
        self.assertEqual(
            [g["jcc_addr"] for g in res["guards_recovered"]],
            ["0x200001b84", "0x200001c09"],
        )

        # Widerspruechliche / nicht trennbare Pfade muessen laut fehlschlagen
        p0 = cmm.PathInfo(
            flag=0,
            label_hint="f0",
            args_vals=[1, 2, 0],
            metrics={},
            deobf=md.DeobfResult("a", "s", 1, 32, md.Const(32, 1), md.Const(32, 1), 1, [], [], 0, 1, 1, True, 0, 0),
            decisions=[],
            opaque_sites=[],
            raw_tree_nodes=1,
            raw_dag_nodes=1,
            simp_tree_nodes=1,
            simp_dag_nodes=1,
        )
        p1 = cmm.PathInfo(
            flag=1,
            label_hint="f1",
            args_vals=[1, 2, 1],
            metrics={},
            deobf=md.DeobfResult("b", "s", 1, 32, md.Const(32, 2), md.Const(32, 2), 1, [], [], 0, 2, 2, True, 0, 0),
            decisions=[],
            opaque_sites=[],
            raw_tree_nodes=1,
            raw_dag_nodes=1,
            simp_tree_nodes=1,
            simp_dag_nodes=1,
        )
        with self.assertRaises(ValueError):
            cmm.build_decision_tree([p0, p1])

    def test_04_cli_emit_c_and_json_modes(self) -> None:
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"

        # --emit-c
        proc_c = subprocess.run(
            [sys.executable, "-B", str(MERGE_SCRIPT), "--emit-c"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_c.returncode, 0, msg=proc_c.stderr)
        c_out = proc_c.stdout
        for snippet in (
            "#include <stdint.h>",
            "uint32_t obf_cff_bitwise_merged(uint64_t arg0, uint64_t arg1, uint64_t arg2)",
            "if ((uint32_t)arg2 == 0u)",
            "else if ((uint32_t)arg2 == 1u)",
            "return (uint32_t)arg0 & (uint32_t)arg1;",
            "return (uint32_t)arg0 | (uint32_t)arg1;",
            "return (uint32_t)arg0 ^ (uint32_t)arg1;",
        ):
            self.assertIn(snippet, c_out)

        # --json mit temporaeren Zieldateien
        with tempfile.TemporaryDirectory(prefix="test_cff_merge_") as td:
            out_ll = Path(td) / "merged.ll"
            out_c = Path(td) / "merged.c"
            proc_j = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(MERGE_SCRIPT),
                    "--json",
                    "--out",
                    str(out_ll),
                    "--out-c",
                    str(out_c),
                ],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_j.returncode, 0, msg=proc_j.stderr)
            info = json.loads(proc_j.stdout)
            self.assertTrue(info["all_match"])
            self.assertEqual(info["total_steps"], 2670)
            self.assertEqual(info["merged_ir_insts"], 15)
            self.assertEqual(info["output_ll"], str(out_ll))
            self.assertEqual(info["output_c"], str(out_c))
            validate_typed_ssa(parse_llvm_ir(out_ll.read_text(encoding="utf-8")))
            self.assertEqual(out_ll.read_text(encoding="utf-8"), self.ll_text)
            self.assertEqual(out_c.read_text(encoding="utf-8"), c_out)


if __name__ == "__main__":
    unittest.main()
