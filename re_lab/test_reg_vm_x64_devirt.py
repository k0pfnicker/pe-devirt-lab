#!/usr/bin/env python3
"""Unit-Tests fuer die Black-Box-Devirtualisierung der Register-VM (reg_vm_x64_devirt.py).

Rein Python-3-Standardbibliothek (unittest) + System-gcc (nur im TemporaryDirectory).
Prueft:
  1. Strikte Black-Box-Hygiene per AST (keine Referenzen auf toy_reg_vm.c,
     toy_reg_vm.h oder reg_vm_get_* im Code).
  2. SSA-/Dominator-/Phi-Validitaet und byte-exakte Reproduzierbarkeit beider
     erzeugten `.ll`-Dateien (keine neuen `.c`-Dateien in re_lab/out/!).
  3. Formale Cross-VM-Aequivalenz via equiv_checker_smt2.py:
       toy_reg_vm_x64_pure_mix.ll       == toy_vm_x64_pure_mix.ll
       toy_reg_vm_x64_bitwise_merged.ll == toy_vm_x64_bitwise_merged.ll
  4. `-Wpedantic`-C11-Compile des `--emit-c`-Outputs im TemporaryDirectory +
     bit-exakte Paritaet (.ll UND .c) auf 1.500 Zufallstupeln + Randwerten.
"""

from __future__ import annotations

import ast
import json
import os
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import unittest

LAB_DIR = Path(__file__).resolve().parent
OUT_DIR = LAB_DIR / "out"
SCRIPT = LAB_DIR / "reg_vm_x64_devirt.py"

if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

import equiv_checker_smt2 as eq  # noqa: E402
import ir_to_c_decompiler as ir2c  # noqa: E402
import reg_vm_x64_devirt as rvd  # noqa: E402
from test_cff_merge import clean_bitwise  # noqa: E402
from test_ir_to_c import ref_pure_mix  # noqa: E402
from test_toy_vm_x64_devirt import exec_ir_with_fshl32  # noqa: E402
from test_x64_lifter import validate_typed_ssa  # noqa: E402

MASK32 = (1 << 32) - 1
MASK64 = (1 << 64) - 1

HARNESS_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <string.h>

extern uint32_t toy_reg_vm_x64_pure_mix(uint64_t a0);
extern uint32_t toy_reg_vm_x64_bitwise_merged(uint64_t a0, uint64_t a1, uint64_t a2);

int main(void) {
    char cmd[16];
    unsigned long long a = 0, b = 0, c = 0;
    while (scanf("%15s", cmd) == 1) {
        if (strcmp(cmd, "pm") == 0) {
            if (scanf("%llx", &a) != 1) return 2;
            printf("%x\n", toy_reg_vm_x64_pure_mix((uint64_t)a));
        } else if (strcmp(cmd, "bw") == 0) {
            if (scanf("%llx %llx %llx", &a, &b, &c) != 3) return 2;
            printf("%x\n", toy_reg_vm_x64_bitwise_merged((uint64_t)a, (uint64_t)b, (uint64_t)c));
        } else {
            return 3;
        }
    }
    return 0;
}
"""


class RegVmX64DevirtTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.suite = rvd.run_reg_devirt_suite(write_outputs=False)
        cls.pm_ll = (OUT_DIR / "toy_reg_vm_x64_pure_mix.ll").read_text(encoding="utf-8")
        cls.bw_ll = (OUT_DIR / "toy_reg_vm_x64_bitwise_merged.ll").read_text(encoding="utf-8")
        cls.pm_fn = ir2c.parse_llvm_ir(cls.pm_ll)
        cls.bw_fn = ir2c.parse_llvm_ir(cls.bw_ll)

    def test_01_blackbox_hygiene_and_no_extra_c_in_out(self) -> None:
        src = SCRIPT.read_text(encoding="utf-8")
        tree = ast.parse(src)
        doc_node = tree.body[0].value if (tree.body and isinstance(tree.body[0], ast.Expr)) else None
        lits = " ".join(
            str(n.value) for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str) and n is not doc_node
        ) + " " + " ".join(n.id for n in ast.walk(tree) if isinstance(n, ast.Name))
        for forbidden in ("toy_reg_vm.c", "toy_reg_vm.h", "reg_vm_get_"):
            self.assertNotIn(forbidden, lits)

        # Keine persistierten .c-Dateien fuer toy_reg_vm_x64_* in re_lab/out/
        self.assertFalse((OUT_DIR / "toy_reg_vm_x64_pure_mix.c").exists())
        self.assertFalse((OUT_DIR / "toy_reg_vm_x64_bitwise_merged.c").exists())

        pm = self.suite["pure_mix"]
        bw = self.suite["bitwise_merged"]
        self.assertEqual(pm["steps_x64"], 758)
        self.assertEqual(pm["ir_insts"], 5)
        self.assertEqual(bw["total_steps_x64"], 326 + 431 + 437)
        self.assertEqual(bw["total_steps_x64"], 1194)
        self.assertEqual(bw["ir_insts"], 15)
        self.assertEqual([g["jcc_addr"] for g in bw["guards_recovered"]], ["0x2000017c3", "0x2000017c3"])
        self.assertEqual([g["cmp_addr"] for g in bw["guards_recovered"]], ["0x2000017be", "0x2000017be"])
        self.assertEqual([g["condition"] for g in bw["guards_recovered"]], ["trunc32(arg2) == 0x0", "trunc32(arg2) == 0x1"])
        self.assertEqual(self.pm_ll, pm["ir_text"])
        self.assertEqual(self.bw_ll, bw["ir_text"])

    def test_02_ssa_and_cross_vm_structural_equivalence(self) -> None:
        validate_typed_ssa(self.pm_fn)  # type: ignore[arg-type]
        validate_typed_ssa(self.bw_fn)  # type: ignore[arg-type]
        self.assertTrue(self.suite["cross_vm_equiv"]["pure_mix_reg_eq_stack_ast"])
        self.assertTrue(self.suite["cross_vm_equiv"]["bitwise_merged_reg_eq_stack_ast"])

        # Direkter Cross-Check gegen Stack-VM-IRs via equiv_checker_smt2
        stk_pm = ir2c.parse_llvm_ir((OUT_DIR / "toy_vm_x64_pure_mix.ll").read_text(encoding="utf-8"))
        stk_bw = ir2c.parse_llvm_ir((OUT_DIR / "toy_vm_x64_bitwise_merged.ll").read_text(encoding="utf-8"))
        self.assertEqual(eq.ir_func_to_sym(self.pm_fn), eq.ir_func_to_sym(stk_pm))
        self.assertEqual(eq.ir_func_to_sym(self.bw_fn), eq.ir_func_to_sym(stk_bw))
        self.assertEqual(self.bw_fn.order, ["entry", "if_eq0", "chk_eq1", "if_eq1", "else", "merge"])

    def test_03_parity_1500_random_ll_and_compiled_c11(self) -> None:
        rng = random.Random(2026122013)
        flag_cycle = (0, 1, 2, 3, 42, 0xFFFFFFFF)
        pm_inputs = [0x12345678, 0, MASK32, 0xDEADBEEF_12345678, MASK64]
        bw_inputs = [
            (0xF0F0AA55, 0x0FF055AA, 0),
            (0xF0F0AA55, 0x0FF055AA, 1),
            (0xF0F0AA55, 0x0FF055AA, 2),
            (0xDEADBEEF_F0F0AA55, 0xCAFEBABE_0FF055AA, 0x12345678_00000000),
            (0xFFFFFFFF_0F0F0F0F, 0x80000000_F0F0F0F0, 0xABCDEF01_00000001),
            (1 << 63, (1 << 63) | 0x55AA, 1 << 32),
            (0, MASK64, 42),
            (MASK64, 0x11223344, 0xFFFFFFFF),
        ]
        for i in range(1500):
            pm_inputs.append(rng.getrandbits(64))
            upper = (rng.getrandbits(32) << 32) if (i % 2 == 0) else 0
            bw_inputs.append((rng.getrandbits(64), rng.getrandbits(64), upper | flag_cycle[i % len(flag_cycle)]))

        for x in pm_inputs:
            self.assertEqual(exec_ir_with_fshl32(self.pm_fn, (x,)), ref_pure_mix(x & MASK32))
        for a, b, f in bw_inputs:
            self.assertEqual(exec_ir_with_fshl32(self.bw_fn, (a, b, f)), clean_bitwise(a, b, f))

        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        with tempfile.TemporaryDirectory(prefix="test_regvm_devirt_") as td_s:
            td = Path(td_s)
            objs = []
            for tgt, stem in (("pure_mix", "toy_reg_vm_x64_pure_mix"), ("bitwise", "toy_reg_vm_x64_bitwise_merged")):
                pc = subprocess.run(
                    [sys.executable, "-B", str(SCRIPT), "--target", tgt, "--emit-c", "--no-write"],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(pc.returncode, 0, msg=pc.stderr)
                c_p = td / f"{stem}.c"
                o_p = td / f"{stem}.o"
                c_p.write_text(pc.stdout, encoding="utf-8")
                pg = subprocess.run(
                    ["gcc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wpedantic", "-c", str(c_p), "-o", str(o_p)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(pg.returncode, 0, msg=pg.stderr)
                objs.append(str(o_p))

            hc = td / "h.c"
            hb = td / "h"
            hc.write_text(HARNESS_C, encoding="utf-8")
            pl = subprocess.run(
                ["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", str(hc), *objs, "-o", str(hb)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(pl.returncode, 0, msg=pl.stderr)
            cmds = [f"pm {x:x}" for x in pm_inputs] + [f"bw {a:x} {b:x} {f:x}" for a, b, f in bw_inputs]
            exps = [ref_pure_mix(x & MASK32) for x in pm_inputs] + [clean_bitwise(a, b, f) for a, b, f in bw_inputs]
            pr = subprocess.run([str(hb)], input="\n".join(cmds) + "\n", capture_output=True, text=True, check=False)
            self.assertEqual(pr.returncode, 0, msg=pr.stderr)
            got = [int(ln.strip(), 16) for ln in pr.stdout.splitlines() if ln.strip()]
            self.assertEqual(got, exps)

    def test_04_cli_json(self) -> None:
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        pj = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--json", "--no-write"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(pj.returncode, 0, msg=pj.stderr)
        data = json.loads(pj.stdout)
        self.assertTrue(data["cross_vm_equiv"]["pure_mix_reg_eq_stack_ast"])
        self.assertTrue(data["cross_vm_equiv"]["bitwise_merged_reg_eq_stack_ast"])


if __name__ == "__main__":
    unittest.main()
