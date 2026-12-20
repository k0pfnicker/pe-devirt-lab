#!/usr/bin/env python3
"""Unit-Tests fuer re_lab/symexec_to_llvm_ir.py (mini_symexec -> LLVM IR -> C11).

Rein Python-3-Standardbibliothek (unittest) + System-gcc (nur im TemporaryDirectory).
Prueft:
  1. SSA-/Dominator-/Phi-Validitaet und Reproduzierbarkeit beider generierten
     Dateien (symexec_bitwise_merged.ll, symexec_opaque_pruned.ll).
  2. Negativtest: alle 3 geprunten UNSAT-/Koeder-Pfade (0xdeadbeef, 0xcafebabe,
     0xbad00001) tauchen im IR-Code & C11-Code von symexec_opaque_pruned NICHT auf.
  3. Kompilieren beider --emit-c-Ausgaben mit `gcc -std=c11 -Wall -Wextra -Werror -Wpedantic -c`
     und bit-exakte Laufzeitparitaet von `.ll` UND `.c` auf 1.500 Zufallstupeln +
     Randwerten (inkl. flag in {0, 1, 2, 3, 42, 0xFFFFFFFF} und oberer 32 Bits).
  4. CLI --json & --target pure_mix --emit-c.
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
OUT_DIR = LAB_DIR / "out"
SCRIPT = LAB_DIR / "symexec_to_llvm_ir.py"

if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

import ir_to_c_decompiler as ir2c  # noqa: E402
import symexec_to_llvm_ir as s2i  # noqa: E402
from test_cff_merge import clean_bitwise  # noqa: E402
from test_toy_vm_x64_devirt import exec_ir_with_fshl32  # noqa: E402
from test_x64_lifter import validate_typed_ssa  # noqa: E402

MASK32 = (1 << 32) - 1
MASK64 = (1 << 64) - 1


def ref_opaque_fixture(a: int, b: int, flag: int) -> int:
    a32, b32, f32 = a & MASK32, b & MASK32, flag & MASK32
    return (a32 & b32) if f32 == 0 else (a32 | b32)


HARNESS_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <string.h>

extern uint32_t symexec_bitwise_merged(uint64_t a0, uint64_t a1, uint64_t a2);
extern uint32_t symexec_opaque_pruned(uint64_t a0, uint64_t a1, uint64_t a2);

int main(void) {
    char cmd[16];
    unsigned long long a = 0, b = 0, f = 0;
    while (scanf("%15s %llx %llx %llx", cmd, &a, &b, &f) == 4) {
        if (strcmp(cmd, "bw") == 0) {
            printf("%x\n", symexec_bitwise_merged((uint64_t)a, (uint64_t)b, (uint64_t)f));
        } else if (strcmp(cmd, "op") == 0) {
            printf("%x\n", symexec_opaque_pruned((uint64_t)a, (uint64_t)b, (uint64_t)f));
        } else {
            return 2;
        }
    }
    return 0;
}
"""


class SymexecToLlvmIrTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.results = s2i.run_default_targets(write_outputs=False)
        cls.bw_ll = (OUT_DIR / "symexec_bitwise_merged.ll").read_text(encoding="utf-8")
        cls.op_ll = (OUT_DIR / "symexec_opaque_pruned.ll").read_text(encoding="utf-8")
        cls.bw_fn = ir2c.parse_llvm_ir(cls.bw_ll)
        cls.op_fn = ir2c.parse_llvm_ir(cls.op_ll)

    def test_01_ssa_validation_reproducibility_and_negative_pruning(self) -> None:
        validate_typed_ssa(self.bw_fn)  # type: ignore[arg-type]
        validate_typed_ssa(self.op_fn)  # type: ignore[arg-type]
        self.assertEqual(self.bw_ll, self.results["bitwise"]["ir_text"])
        self.assertEqual(self.op_ll, self.results["opaque"]["ir_text"])
        self.assertEqual(self.bw_fn.order, ["entry", "if_eq0", "chk_eq1", "if_eq1", "else", "merge"])
        self.assertEqual(self.op_fn.order, ["entry", "if_eq0", "else", "merge"])
        self.assertEqual(self.results["bitwise"]["ir_insts"], 15)
        self.assertEqual(self.results["opaque"]["ir_insts"], 11)
        self.assertEqual(self.results["opaque"]["pruned_count"], 3)

        # Negativtest: kein unerreichbarer UNSAT-/Koeder-Pfad im emittierten IR-Code oder C11
        op_code_only = "\n".join(
            ln.split(";", 1)[0] for ln in self.op_ll.splitlines() if ln.split(";", 1)[0].strip()
        ).lower()
        op_c = self.results["opaque"]["c_text"].lower()
        for forbidden in ("deadbeef", "3735928559", "cafebabe", "3405691582", "bad00001", "3134193665", "mul ", "xor "):
            self.assertNotIn(forbidden, op_code_only)
            self.assertNotIn(forbidden, op_c)

    def test_02_parity_1500_random_ll_and_compiled_c11(self) -> None:
        rng = random.Random(2026122012)
        flag_cycle = (0, 1, 2, 3, 42, 0xFFFFFFFF)
        cases = [
            (0xF0F0AA55, 0x0FF055AA, 0),
            (0xF0F0AA55, 0x0FF055AA, 1),
            (0xF0F0AA55, 0x0FF055AA, 2),
            (0xDEADBEEF_F0F0AA55, 0xCAFEBABE_0FF055AA, 0x12345678_00000000),
            (0xFFFFFFFF_0F0F0F0F, 0x80000000_F0F0F0F0, 0xABCDEF01_00000001),
            (0x01020304_11223344, 0x05060708_55667788, 0xFFFFFFFF_00000002),
            (1 << 63, (1 << 63) | 0x55AA, 1 << 32),
            (0, MASK64, 42),
            (MASK64, 0x11223344, 0xFFFFFFFF),
        ]
        for i in range(1500):
            upper = (rng.getrandbits(32) << 32) if (i % 2 == 0) else 0
            cases.append((rng.getrandbits(64), rng.getrandbits(64), upper | flag_cycle[i % len(flag_cycle)]))

        # 1) LLVM-IR-Paritaet
        for a, b, f in cases:
            self.assertEqual(exec_ir_with_fshl32(self.bw_fn, (a, b, f)), clean_bitwise(a, b, f))
            self.assertEqual(exec_ir_with_fshl32(self.op_fn, (a, b, f)), ref_opaque_fixture(a, b, f))

        # 2) --emit-c kompilieren (-Wpedantic) & Laufzeitparitaet pruefen
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        with tempfile.TemporaryDirectory(prefix="test_sym2ir_") as td_s:
            td = Path(td_s)
            objs = []
            for target, stem in (("bitwise", "symexec_bitwise_merged"), ("opaque", "symexec_opaque_pruned")):
                pc = subprocess.run(
                    [sys.executable, "-B", str(SCRIPT), "--target", target, "--emit-c", "--no-write"],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(pc.returncode, 0, msg=pc.stderr)
                c_path = td / f"{stem}.c"
                o_path = td / f"{stem}.o"
                c_path.write_text(pc.stdout, encoding="utf-8")
                pg = subprocess.run(
                    ["gcc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wpedantic", "-c", str(c_path), "-o", str(o_path)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(pg.returncode, 0, msg=pg.stderr)
                objs.append(str(o_path))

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

            cmds = []
            exps = []
            for a, b, f in cases:
                cmds.append(f"bw {a:x} {b:x} {f:x}")
                exps.append(clean_bitwise(a, b, f))
                cmds.append(f"op {a:x} {b:x} {f:x}")
                exps.append(ref_opaque_fixture(a, b, f))

            pr = subprocess.run([str(hb)], input="\n".join(cmds) + "\n", capture_output=True, text=True, check=False)
            self.assertEqual(pr.returncode, 0, msg=pr.stderr)
            got = [int(ln.strip(), 16) for ln in pr.stdout.splitlines() if ln.strip()]
            self.assertEqual(got, exps)

    def test_03_cli_json_and_pure_mix_emit_c(self) -> None:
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
        self.assertEqual(data["bitwise"]["reachable_count"], 3)
        self.assertEqual(data["opaque"]["pruned_count"], 3)
        self.assertTrue(data["bitwise"]["all_witnesses_verified"])
        self.assertTrue(data["opaque"]["all_witnesses_verified"])

        pp = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--target", "pure_mix", "--emit-c", "--no-write"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(pp.returncode, 0, msg=pp.stderr)
        self.assertIn("rotl32(", pp.stdout)
        self.assertIn("0xa3c59ac3u", pp.stdout)


if __name__ == "__main__":
    unittest.main()
