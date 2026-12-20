#!/usr/bin/env python3
"""Unit-Tests fuer die Black-Box-Devirtualisierung re_lab/toy_vm_x64_devirt.py.

Prueft rein mit der Python-3-Standardbibliothek + vorhandenem System-gcc:
  1. Strikte Black-Box-Hygiene (keine Referenzen auf vm_get_*, toy_stack_vm.c,
     traces/pure_mix.trace o. ae. im Devirtualisierer).
  2. Strenge SSA-/Dominator-/Phi-Validierung beider .ll-Artefakte inkl. @llvm.fshl.i32
     sowie exakte Reduktionsziele (3.436 -> <=8, 8.344 -> <=20 IR-Insts) und
     Reproduzierbarkeit aller 4 re_lab/out/toy_vm_x64_*.{ll,c}-Dateien.
  3. Kompilieren beider C11-Dateien mit `gcc -std=c11 -Wall -Wextra -Werror -Wpedantic -c`
     und bit-exakte Laufzeitparitaet von `.ll` UND rekompiliertem `.c` auf
     Randwerten + 1.500 deterministischen Zufallstupeln (flag in {0,1,2,3,42,0xFFFFFFFF}).
  4. CLI `--json` und automatische Guard-Erkennung an vbraddr 0x200001ca3.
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
DEVIRT_SCRIPT = LAB_DIR / "toy_vm_x64_devirt.py"

if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

import ir_to_c_decompiler as ir2c  # noqa: E402
import toy_vm_x64_devirt as devirt  # noqa: E402
from test_cff_merge import clean_bitwise  # noqa: E402
from test_ir_to_c import ref_pure_mix  # noqa: E402
from test_x64_lifter import validate_typed_ssa  # noqa: E402

MASK32 = (1 << 32) - 1
MASK64 = (1 << 64) - 1
TY_BITS = {"i1": 1, "i8": 8, "i32": 32, "i64": 64, "i128": 128}

HARNESS_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <string.h>

extern uint32_t toy_vm_x64_pure_mix(uint64_t a0);
extern uint32_t toy_vm_x64_bitwise_merged(uint64_t a0, uint64_t a1, uint64_t a2);

int main(void) {
    char cmd[16];
    unsigned long long a = 0, b = 0, c = 0;
    while (scanf("%15s", cmd) == 1) {
        if (strcmp(cmd, "pm") == 0) {
            if (scanf("%llx", &a) != 1) return 2;
            printf("%x\n", toy_vm_x64_pure_mix((uint64_t)a));
        } else if (strcmp(cmd, "bw") == 0) {
            if (scanf("%llx %llx %llx", &a, &b, &c) != 3) return 2;
            printf("%x\n", toy_vm_x64_bitwise_merged((uint64_t)a, (uint64_t)b, (uint64_t)c));
        } else {
            return 3;
        }
    }
    return 0;
}
"""


def exec_ir_with_fshl32(fn: ir2c.IrFunc, args: tuple[int, ...]) -> int:
    """Direkter SSA-IR-Interpreter inkl. fshl_i32 fuer die Devirt-Artefakte."""
    env: dict[str, int] = {}
    for (ty, pname), val in zip(fn.params, args):
        env[pname] = val & ((1 << TY_BITS[ty]) - 1)

    def val_of(op: str, ty: str) -> int:
        if op.startswith("%"):
            return env[op]
        return int(op, 10) & ((1 << TY_BITS[ty]) - 1)

    prev_lbl: str | None = None
    cur_lbl = fn.entry
    for _ in range(1000):
        blk = fn.blocks[cur_lbl]
        if blk.phis:
            assert prev_lbl is not None
            updates = {}
            for phi in blk.phis:
                matches = [v for v, p in phi.pairs if p == prev_lbl]
                assert len(matches) == 1
                updates[phi.lhs] = val_of(matches[0], phi.ty)
            env.update(updates)
        for inst in blk.insts:
            op = inst.op
            if op in ("add", "sub", "mul", "xor", "and", "or", "shl", "lshr"):
                bits = TY_BITS[inst.ty]
                mask = (1 << bits) - 1
                a = val_of(inst.args[0], inst.ty)
                b = val_of(inst.args[1], inst.ty)
                if op == "add":
                    env[inst.lhs] = (a + b) & mask
                elif op == "sub":
                    env[inst.lhs] = (a - b) & mask
                elif op == "mul":
                    env[inst.lhs] = (a * b) & mask
                elif op == "xor":
                    env[inst.lhs] = (a ^ b) & mask
                elif op == "and":
                    env[inst.lhs] = (a & b) & mask
                elif op == "or":
                    env[inst.lhs] = (a | b) & mask
                elif op == "shl":
                    env[inst.lhs] = (a << (b & (bits - 1))) & mask
                elif op == "lshr":
                    env[inst.lhs] = (a >> (b & (bits - 1))) & mask
            elif op in ("trunc", "zext"):
                src_ty, src_val = inst.args
                env[inst.lhs] = val_of(src_val, src_ty) & ((1 << TY_BITS[inst.ty]) - 1)
            elif op == "icmp_eq":
                ity, lhs, rhs = inst.args
                env[inst.lhs] = 1 if val_of(lhs, ity) == val_of(rhs, ity) else 0
            elif op == "icmp_ult":
                ity, lhs, rhs = inst.args
                env[inst.lhs] = 1 if val_of(lhs, ity) < val_of(rhs, ity) else 0
            elif op == "fshl_i32":
                hi = val_of(inst.args[0], "i32")
                lo = val_of(inst.args[1], "i32")
                sh = val_of(inst.args[2], "i32") & 31
                env[inst.lhs] = hi if sh == 0 else (((hi << sh) | (lo >> (32 - sh))) & MASK32)
            elif op == "fshl_i64":
                hi = val_of(inst.args[0], "i64")
                lo = val_of(inst.args[1], "i64")
                sh = val_of(inst.args[2], "i64") & 63
                env[inst.lhs] = hi if sh == 0 else (((hi << sh) | (lo >> (64 - sh))) & MASK64)
            else:
                raise AssertionError(f"Unbekannte IR-Op: {op}")
        if blk.term_op == "br_uncond":
            prev_lbl, cur_lbl = cur_lbl, blk.term_args[0]
        elif blk.term_op == "br_cond":
            prev_lbl = cur_lbl
            cur_lbl = blk.term_args[1] if val_of(blk.term_args[0], "i1") else blk.term_args[2]
        elif blk.term_op == "ret":
            return val_of(blk.term_args[0], blk.term_ty)
    raise AssertionError("Schrittlimit ueberschritten")


class ToyVmX64DevirtTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.suite = devirt.run_devirt_suite(write_outputs=False)
        cls.pm_ll = (OUT_DIR / "toy_vm_x64_pure_mix.ll").read_text(encoding="utf-8")
        cls.bw_ll = (OUT_DIR / "toy_vm_x64_bitwise_merged.ll").read_text(encoding="utf-8")
        cls.pm_c = (OUT_DIR / "toy_vm_x64_pure_mix.c").read_text(encoding="utf-8")
        cls.bw_c = (OUT_DIR / "toy_vm_x64_bitwise_merged.c").read_text(encoding="utf-8")
        cls.pm_fn = ir2c.parse_llvm_ir(cls.pm_ll)
        cls.bw_fn = ir2c.parse_llvm_ir(cls.bw_ll)

    def test_01_blackbox_hygiene_and_metrics(self) -> None:
        # Keine Abkuerzungen ueber Bytecode-Exports, C-Quelle oder VM-Opcode-Traces (im AST-Code)
        src = DEVIRT_SCRIPT.read_text(encoding="utf-8")
        tree = ast.parse(src)
        code_nodes = [
            n for n in ast.walk(tree)
            if not (isinstance(n, ast.Constant) and tree.body and isinstance(tree.body[0], ast.Expr) and n is tree.body[0].value)
        ]
        code_lits = " ".join(
            str(n.value) for n in code_nodes if isinstance(n, ast.Constant) and isinstance(n.value, str)
        ) + " " + " ".join(
            n.id for n in code_nodes if isinstance(n, ast.Name)
        )
        for forbidden in ("vm_get_", "toy_stack_vm.c", "traces/pure_mix.trace", "bitwise_f0.trace"):
            self.assertNotIn(forbidden, code_lits)

        pm = self.suite["pure_mix"]
        bw = self.suite["bitwise_merged"]
        self.assertTrue(pm["match"])
        self.assertTrue(bw["all_match"])
        self.assertEqual(pm["steps_x64"], 3436)
        self.assertLessEqual(pm["ir_insts"], 8)
        self.assertEqual(pm["ir_insts"], 5)
        self.assertEqual(pm["expected_rax"], "0x971dd791")
        self.assertEqual(bw["total_steps_x64"], 2551 + 2856 + 2937)
        self.assertEqual(bw["total_steps_x64"], 8344)
        self.assertLessEqual(bw["ir_insts"], 20)
        self.assertEqual(bw["ir_insts"], 15)
        self.assertEqual(
            [g["jcc_addr"] for g in bw["guards_recovered"]],
            ["0x200001ca3", "0x200001ca3"],
        )
        self.assertEqual(
            [g["condition"] for g in bw["guards_recovered"]],
            ["trunc32(arg2) == 0x0", "trunc32(arg2) == 0x1"],
        )

        # Byte-exakte Reproduzierbarkeit aller 4 Ausgabedateien
        self.assertEqual(self.pm_ll, pm["ir_text"])
        self.assertEqual(self.bw_ll, bw["ir_text"])
        self.assertEqual(self.pm_c, pm["c_text"])
        self.assertEqual(self.bw_c, bw["c_text"])

    def test_02_ssa_validation_and_c11_idioms(self) -> None:
        validate_typed_ssa(self.pm_fn)  # type: ignore[arg-type]
        validate_typed_ssa(self.bw_fn)  # type: ignore[arg-type]
        self.assertIn("declare i32 @llvm.fshl.i32(i32, i32, i32)", self.pm_ll)
        self.assertIn("rotl32(", self.pm_c)
        self.assertIn("0xa3c59ac3u", self.pm_c)
        self.assertIn("0x9e3779b9u", self.pm_c)
        self.assertEqual(self.bw_fn.order, ["entry", "if_eq0", "chk_eq1", "if_eq1", "else", "merge"])
        self.assertIn("if ((uint32_t)arg2 == 0u)", self.bw_c)
        self.assertIn("} else if ((uint32_t)arg2 == 1u)", self.bw_c)
        self.assertIn("return (uint32_t)arg0 & (uint32_t)arg1;", self.bw_c)
        self.assertIn("return (uint32_t)arg0 | (uint32_t)arg1;", self.bw_c)
        self.assertIn("return (uint32_t)arg0 ^ (uint32_t)arg1;", self.bw_c)

    def test_03_ir_and_c11_parity_1500_random_vectors(self) -> None:
        rng = random.Random(2026122008)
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

        # 1) LLVM-IR-Paritaet
        for x in pm_inputs:
            self.assertEqual(exec_ir_with_fshl32(self.pm_fn, (x,)), ref_pure_mix(x & MASK32))
        for a, b, f in bw_inputs:
            self.assertEqual(exec_ir_with_fshl32(self.bw_fn, (a, b, f)), clean_bitwise(a, b, f))

        # 2) C11-Compile (-Wpedantic) + Laufzeitparitaet im TemporaryDirectory
        with tempfile.TemporaryDirectory(prefix="test_bb_devirt_") as td_s:
            td = Path(td_s)
            objs = []
            for stem in ("toy_vm_x64_pure_mix", "toy_vm_x64_bitwise_merged"):
                obj = td / f"{stem}.o"
                p = subprocess.run(
                    ["gcc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wpedantic", "-c", str(OUT_DIR / f"{stem}.c"), "-o", str(obj)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(p.returncode, 0, msg=p.stderr)
                objs.append(str(obj))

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
            got = [int(line.strip(), 16) for line in pr.stdout.splitlines() if line.strip()]
            self.assertEqual(got, exps)

    def test_04_cli_json_no_write(self) -> None:
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        proc = subprocess.run(
            [sys.executable, "-B", str(DEVIRT_SCRIPT), "--no-write", "--json"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        data = json.loads(proc.stdout)
        self.assertTrue(data["pure_mix"]["match"])
        self.assertTrue(data["bitwise_merged"]["all_match"])
        self.assertEqual(data["pure_mix"]["ir_insts"], 5)
        self.assertEqual(data["bitwise_merged"]["ir_insts"], 15)


if __name__ == "__main__":
    unittest.main()
