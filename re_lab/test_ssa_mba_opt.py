#!/usr/bin/env python3
"""Unit-Tests fuer re_lab/ssa_mba_optimizer.py (Mini-LLVM-opt SSA-Pass-Pipeline).

Rein Python-3-Standardbibliothek (unittest), keine externen Pakete.
Prueft:
  1. Alle 3 unoptimierten/obfuskierten Demo-Fixtures ueber 5-Pass- und 7-Pass-
     Phase-Ordering-Pipeline (exakte Pass-Deltas, Reduktion 29->4, 19->2, 19->8,
     strenge SSA-Validitaet nach jedem einzelnen Pass).
  2. Bit-exakte Aequivalenz (vorher vs. nachher vs. Referenzformel) auf 2.000
     deterministischen Zufallstupeln je Fixture.
  3. Alle 12 bestehenden re_lab/out/*.ll: SSA-Validitaet, Idempotenz, 0 Regressionen
     und Laufzeitaequivalenz (inkl. fn02 mit Pointer-Puffer & NULL/len==0).
  4. CLI-Modi: --demo --json, --all-out --json, --in/--out/--passes/--json.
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
from typing import Optional

LAB_DIR = Path(__file__).resolve().parent
OUT_DIR = LAB_DIR / "out"
OPT_SCRIPT = LAB_DIR / "ssa_mba_optimizer.py"

if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

import ssa_mba_optimizer as opt  # noqa: E402
from test_cff_merge import clean_bitwise  # noqa: E402
from test_ir_to_c import ref_pure_mix  # noqa: E402
from test_x64_lifter import ref_fn02, ref_fn04  # noqa: E402

MASK32 = (1 << 32) - 1
MASK64 = (1 << 64) - 1


def exec_opt_func(fn: opt.OptFunc, args: tuple, mem_buf: Optional[bytes] = None) -> int:
    """Direkter Interpreter fuer OptFunc inkl. alloca/store/load/phi/select/fshl."""
    base_ptr = 0x2000_0000
    next_slot = 0x4000_0000
    slots: dict[int, int] = {}
    env: dict[str, int] = {}
    for (ty, pname), val in zip(fn.params, args):
        if ty == "ptr":
            env[pname] = 0 if (val is None or val == 0) else base_ptr
        else:
            env[pname] = val & opt._mask(ty)

    def val_of(op: str, ty: str) -> int:
        if op == "null":
            return 0
        if op == "true":
            return 1
        if op == "false":
            return 0
        if op.startswith("%"):
            return env[op]
        return int(op, 10) & opt._mask(ty)

    prev_lbl: Optional[str] = None
    cur_lbl = fn.entry
    for _ in range(10000):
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
            if op == "alloca":
                assert inst.lhs is not None
                slots[next_slot] = 0
                env[inst.lhs] = next_slot
                next_slot += 16
            elif op == "store":
                vty, vop, pop = inst.args
                slots[val_of(pop, "ptr")] = val_of(vop, vty)
            elif op == "load":
                assert inst.lhs is not None
                addr = val_of(inst.args[0], "ptr")
                if addr in slots:
                    env[inst.lhs] = slots[addr]
                elif mem_buf is not None and base_ptr <= addr < base_ptr + len(mem_buf) and inst.ty == "i8":
                    env[inst.lhs] = mem_buf[addr - base_ptr]
                else:
                    raise AssertionError(f"Ungueltiger load @ 0x{addr:x}")
            elif op in ("add", "sub", "mul", "xor", "and", "or", "shl", "lshr"):
                assert inst.lhs is not None
                bits = opt.TY_BITS[inst.ty]
                m = (1 << bits) - 1
                a = val_of(inst.args[0], inst.ty)
                b = val_of(inst.args[1], inst.ty)
                if op == "add":
                    env[inst.lhs] = (a + b) & m
                elif op == "sub":
                    env[inst.lhs] = (a - b) & m
                elif op == "mul":
                    env[inst.lhs] = (a * b) & m
                elif op == "xor":
                    env[inst.lhs] = (a ^ b) & m
                elif op == "and":
                    env[inst.lhs] = (a & b) & m
                elif op == "or":
                    env[inst.lhs] = (a | b) & m
                elif op == "shl":
                    env[inst.lhs] = (a << (b & (bits - 1))) & m
                elif op == "lshr":
                    env[inst.lhs] = (a >> (b & (bits - 1))) & m
            elif op in ("trunc", "zext"):
                assert inst.lhs is not None
                env[inst.lhs] = val_of(inst.args[1], inst.args[0]) & opt._mask(inst.ty)
            elif op == "select":
                assert inst.lhs is not None
                c = val_of(inst.args[0], "i1")
                env[inst.lhs] = val_of(inst.args[1], inst.ty) if c else val_of(inst.args[2], inst.ty)
            elif op.startswith("icmp_"):
                assert inst.lhs is not None
                pred = op[5:]
                ity, la, ra = inst.args
                a = val_of(la, ity)
                b = val_of(ra, ity)
                if pred == "eq":
                    r = a == b
                elif pred == "ne":
                    r = a != b
                elif pred == "ult":
                    r = a < b
                elif pred == "ule":
                    r = a <= b
                elif pred == "ugt":
                    r = a > b
                else:
                    r = a >= b
                env[inst.lhs] = 1 if r else 0
            elif op == "gep_i8":
                assert inst.lhs is not None
                env[inst.lhs] = val_of(inst.args[0], "ptr") + val_of(inst.args[1], "i64")
            elif op == "fshl_i32":
                assert inst.lhs is not None
                hi, lo, sh = val_of(inst.args[0], "i32"), val_of(inst.args[1], "i32"), val_of(inst.args[2], "i32") & 31
                env[inst.lhs] = hi if sh == 0 else (((hi << sh) | (lo >> (32 - sh))) & MASK32)
            elif op == "fshl_i64":
                assert inst.lhs is not None
                hi, lo, sh = val_of(inst.args[0], "i64"), val_of(inst.args[1], "i64"), val_of(inst.args[2], "i64") & 63
                env[inst.lhs] = hi if sh == 0 else (((hi << sh) | (lo >> (64 - sh))) & MASK64)
            else:
                raise AssertionError(f"Unbekannte Op: {op}")
        if blk.term_op == "br_uncond":
            prev_lbl, cur_lbl = cur_lbl, blk.term_args[0]
        elif blk.term_op == "br_cond":
            prev_lbl = cur_lbl
            cur_lbl = blk.term_args[1] if val_of(blk.term_args[0], "i1") else blk.term_args[2]
        elif blk.term_op == "ret":
            return val_of(blk.term_args[0], blk.term_ty)
    raise AssertionError("Schrittlimit ueberschritten")


class SsaMbaOptimizerTests(unittest.TestCase):
    def test_01_demo_fixtures_deltas_and_2000_random_vectors(self) -> None:
        rng = random.Random(2026122010)
        full_passes = ("mem2reg", "instcombine", "gvn", "dce", "simplifycfg", "instcombine", "dce")

        # 1) fixture_mba_alloca_salat: 29 -> 7 (5 Passes) -> 4 (7 Passes), 3 -> 1 Block
        src1 = opt.DEMO_FIXTURES["fixture_mba_alloca_salat"]
        b1 = opt.parse_opt_ir(src1)
        a1_5, _, s1_5 = opt.run_pipeline(src1, passes=opt.ALL_PASSES, validate_each=True)
        self.assertEqual([s["pass"] for s in s1_5], list(opt.ALL_PASSES))
        self.assertEqual((b1.inst_count(), a1_5.inst_count(), len(a1_5.blocks)), (29, 7, 1))
        a1, ir1, _ = opt.run_pipeline(src1, passes=full_passes, validate_each=True)
        self.assertEqual((a1.inst_count(), len(a1.blocks)), (4, 1))
        self.assertNotIn("alloca ", ir1)
        for _ in range(2000):
            a, b, c = rng.getrandbits(32), rng.getrandbits(32), rng.getrandbits(32)
            ref = (a & (((a ^ b) + c) & MASK32)) & MASK32
            self.assertEqual(exec_opt_func(b1, (a, b, c)), ref)
            self.assertEqual(exec_opt_func(a1, (a, b, c)), ref)

        # 2) fixture_opaque_diamond: 19 -> 3 (5 Passes) -> 2 (7 Passes), 4 -> 1 Block
        src2 = opt.DEMO_FIXTURES["fixture_opaque_diamond"]
        b2 = opt.parse_opt_ir(src2)
        a2_5, _, _ = opt.run_pipeline(src2, passes=opt.ALL_PASSES, validate_each=True)
        self.assertEqual((b2.inst_count(), a2_5.inst_count(), len(a2_5.blocks)), (19, 3, 1))
        a2, ir2, _ = opt.run_pipeline(src2, passes=full_passes, validate_each=True)
        self.assertEqual((a2.inst_count(), len(a2.blocks)), (2, 1))
        self.assertIn("or i32", ir2)
        for _ in range(2000):
            x, y = rng.getrandbits(32), rng.getrandbits(32)
            ref = (x | y) & MASK32
            self.assertEqual(exec_opt_func(b2, (x, y)), ref)
            self.assertEqual(exec_opt_func(a2, (x, y)), ref)

        # 3) fixture_branch_mba_cse: 19 -> 8, 4 -> 4 Blocks, mem2reg erzeugt 1 phi i32
        src3 = opt.DEMO_FIXTURES["fixture_branch_mba_cse"]
        b3 = opt.parse_opt_ir(src3)
        a3, ir3, s3 = opt.run_pipeline(src3, passes=full_passes, validate_each=True)
        self.assertEqual((b3.inst_count(), a3.inst_count(), len(a3.blocks)), (19, 8, 4))
        self.assertIn("phi i32", ir3)
        self.assertEqual(s3[0]["inst_delta"], -3)  # mem2reg: alloca + 2 store + load -> +phi = -3
        flags = (0, 1, 2, 0xFFFFFFFF)
        for i in range(2000):
            a, b, f = rng.getrandbits(32), rng.getrandbits(32), flags[i % len(flags)]
            ref = (a ^ b) if f == 0 else (a | b)
            self.assertEqual(exec_opt_func(b3, (a, b, f)), ref)
            self.assertEqual(exec_opt_func(a3, (a, b, f)), ref)

    def test_02_all_12_out_ll_idempotent_no_regression_and_equiv(self) -> None:
        ll_files = sorted(OUT_DIR.glob("*.ll"))
        self.assertGreaterEqual(len(ll_files), 12)
        rng = random.Random(101010)
        for ll in ll_files:
            src = ll.read_text(encoding="utf-8")
            b_fn = opt.parse_opt_ir(src)
            a_fn, ir1, _ = opt.run_pipeline(src, validate_each=True)
            a2_fn, ir2, _ = opt.run_pipeline(ir1, validate_each=True)
            self.assertLessEqual(a_fn.inst_count(), b_fn.inst_count(), msg=ll.name)
            self.assertLessEqual(len(a_fn.blocks), len(b_fn.blocks), msg=ll.name)
            self.assertEqual(ir1, ir2, msg=f"Nicht idempotent: {ll.name}")
            self.assertEqual(a_fn.inst_count(), a2_fn.inst_count(), msg=ll.name)

            # Laufzeit-Spotchecks nach Optimierung
            if ll.stem in ("pure_mix", "toy_vm_x64_pure_mix"):
                for _ in range(100):
                    x = rng.getrandbits(32)
                    self.assertEqual(exec_opt_func(a_fn, (x,)), ref_pure_mix(x))
            elif ll.stem in ("bitwise_func", "obf_cff_bitwise_merged", "toy_vm_x64_bitwise_merged"):
                for f in (0, 1, 2, 42, 0xFFFFFFFF):
                    a, b = rng.getrandbits(32), rng.getrandbits(32)
                    self.assertEqual(exec_opt_func(a_fn, (a, b, f)), clean_bitwise(a, b, f))
            elif ll.stem == "fn04_mix_disk_params":
                for _ in range(100):
                    t, fr, fid = rng.getrandbits(64), rng.getrandbits(64), rng.getrandbits(64)
                    self.assertEqual(exec_opt_func(a_fn, (t, fr, fid)), ref_fn04(t, fr, fid))
            elif ll.stem == "fn02_hash_hwid_param":
                self.assertEqual(exec_opt_func(a_fn, (None, 0)), 0xDEAD0000BEEF)
                self.assertEqual(exec_opt_func(a_fn, (1, 0), b""), 0xDEAD0000BEEF)
                sample = b"TEST-HWID-1234"
                self.assertEqual(exec_opt_func(a_fn, (1, len(sample)), sample), ref_fn02(sample, len(sample)))

    def test_03_cli_json_and_temp_out(self) -> None:
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"

        p_demo = subprocess.run(
            [sys.executable, "-B", str(OPT_SCRIPT), "--demo", "--passes", "mem2reg,instcombine,gvn,dce,simplifycfg,instcombine,dce", "--json"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_demo.returncode, 0, msg=p_demo.stderr)
        demo_data = json.loads(p_demo.stdout)
        self.assertEqual([d["insts_after"] for d in demo_data], [4, 2, 8])

        p_all = subprocess.run(
            [sys.executable, "-B", str(OPT_SCRIPT), "--all-out", "--json"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_all.returncode, 0, msg=p_all.stderr)
        all_data = json.loads(p_all.stdout)
        self.assertGreaterEqual(len(all_data), 12)
        self.assertTrue(all(x["idempotent"] and x["no_regression"] for x in all_data))

        with tempfile.TemporaryDirectory(prefix="test_ssa_opt_") as td_s:
            in_ll = Path(td_s) / "in.ll"
            out_ll = Path(td_s) / "out.ll"
            in_ll.write_text(opt.DEMO_FIXTURES["fixture_opaque_diamond"], encoding="utf-8")
            p_io = subprocess.run(
                [sys.executable, "-B", str(OPT_SCRIPT), "--in", str(in_ll), "--out", str(out_ll), "--passes", "mem2reg,instcombine,gvn,dce,simplifycfg,instcombine,dce", "--json"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_io.returncode, 0, msg=p_io.stderr)
            info = json.loads(p_io.stdout)
            self.assertEqual(info["insts_before"], 19)
            self.assertEqual(info["insts_after"], 2)
            self.assertTrue(out_ll.is_file())


if __name__ == "__main__":
    unittest.main()
