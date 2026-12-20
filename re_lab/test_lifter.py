#!/usr/bin/env python3
"""Unit-Tests fuer re_lab/mini_lifter.py und die erzeugten SSA-LLVM-IR-Dateien.

Rein Python-3-Stdlib (unittest), keine Drittpakete, kein VMProtect-Disassembly.
Prueft:
  1. AST-Knotenreduktion & mathematische Aequivalenz (2.000 Zufallswerte + Randwerte)
     fuer pure_mix und alle 3 Pfade von bitwise_func.
  2. Allgemeinheit der MBA-/Algebra-Regeln (unabhaengig von Funktionsnamen/Konstanten).
  3. Strenger SSA-Struktur- und Dominator-Validator sowie direkter IR-Interpreter
     gegen re_lab/out/pure_mix.ll und re_lab/out/bitwise_func.ll (inkl. rotate-mode=shifts).
  4. CLI-Aufruf (--traces / --out / --json) in einem temporaeren Verzeichnis.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import random
import re
import subprocess
import sys
import tempfile
import unittest

LAB_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(LAB_DIR))

import mini_lifter as ml  # noqa: E402


MASK32 = 0xFFFFFFFF
EDGE_U32 = (
    0x00000000,
    0x00000001,
    0x00000002,
    0x7FFFFFFF,
    0x80000000,
    0xAAAAAAAA,
    0x55555555,
    0xFFFFFFFF,
)


def ref_pure_mix(x: int) -> int:
    t = (x ^ 0xA3C59AC3) & MASK32
    u = ml.rotl32(t, 7)
    return (u + 0x9E3779B9) & MASK32


def ref_bitwise(a: int, b: int, flag: int) -> int:
    a &= MASK32
    b &= MASK32
    flag &= MASK32
    if flag == 0:
        return a & b
    if flag == 1:
        return a | b
    return a ^ b


# ---------------------------------------------------------------------------
# Minimaler SSA-LLVM-IR-Parser, Validator & Interpreter (nur fuer unsere .ll)
# ---------------------------------------------------------------------------

@dataclass
class IrInst:
    lhs: str | None
    kind: str
    args: tuple


@dataclass
class IrBlock:
    label: str
    phis: list[tuple[str, list[tuple[str, str]]]]
    insts: list[IrInst]
    term_kind: str  # br_uncond, br_cond, ret
    term_args: tuple


@dataclass
class IrFunc:
    name: str
    params: list[str]
    blocks: dict[str, IrBlock]
    entry: str
    order: list[str]


def parse_llvm_ir(text: str) -> IrFunc:
    def_re = re.compile(r"^define\s+i32\s+@([A-Za-z_][A-Za-z0-9_]*)\(([^)]*)\)\s*\{$")
    lbl_re = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*):$")
    phi_re = re.compile(r"^(%[A-Za-z0-9_]+)\s*=\s*phi\s+i32\s+(.+)$")
    phi_pair_re = re.compile(r"\[\s*(%[A-Za-z0-9_]+|-?\d+)\s*,\s*%([A-Za-z0-9_]+)\s*\]")
    bin_re = re.compile(
        r"^(%[A-Za-z0-9_]+)\s*=\s*(add|sub|mul|xor|and|or|shl|lshr)\s+i32\s+"
        r"(%[A-Za-z0-9_]+|-?\d+),\s*(%[A-Za-z0-9_]+|-?\d+)$"
    )
    fshl_re = re.compile(
        r"^(%[A-Za-z0-9_]+)\s*=\s*call\s+i32\s+@llvm\.fshl\.i32\("
        r"i32\s+(%[A-Za-z0-9_]+|-?\d+),\s*i32\s+(%[A-Za-z0-9_]+|-?\d+),\s*i32\s+(%[A-Za-z0-9_]+|-?\d+)\)$"
    )
    icmp_re = re.compile(
        r"^(%[A-Za-z0-9_]+)\s*=\s*icmp\s+eq\s+i32\s+(%[A-Za-z0-9_]+|-?\d+),\s*(%[A-Za-z0-9_]+|-?\d+)$"
    )
    br_uncond_re = re.compile(r"^br\s+label\s+%([A-Za-z0-9_]+)$")
    br_cond_re = re.compile(
        r"^br\s+i1\s+(%[A-Za-z0-9_]+),\s*label\s+%([A-Za-z0-9_]+),\s*label\s+%([A-Za-z0-9_]+)$"
    )
    ret_re = re.compile(r"^ret\s+i32\s+(%[A-Za-z0-9_]+|-?\d+)$")

    func_name = ""
    params: list[str] = []
    blocks: dict[str, IrBlock] = {}
    order: list[str] = []
    cur_label: str | None = None
    cur_phis: list[tuple[str, list[tuple[str, str]]]] = []
    cur_insts: list[IrInst] = []
    cur_term: tuple[str, tuple] | None = None
    in_func = False

    def flush_block() -> None:
        nonlocal cur_label, cur_phis, cur_insts, cur_term
        if cur_label is None:
            return
        if cur_term is None:
            raise AssertionError(f"Block {cur_label!r} hat keinen Terminator")
        if cur_label in blocks:
            raise AssertionError(f"Doppelter Block-Name: {cur_label!r}")
        blocks[cur_label] = IrBlock(cur_label, cur_phis, cur_insts, cur_term[0], cur_term[1])
        order.append(cur_label)
        cur_label = None
        cur_phis = []
        cur_insts = []
        cur_term = None

    for raw in text.splitlines():
        line = raw.split(";", 1)[0].strip()
        if not line:
            continue
        if not in_func:
            if line.startswith("declare "):
                continue
            m = def_re.match(line)
            if not m:
                raise AssertionError(f"Unerwartete Top-Level-Zeile: {line!r}")
            func_name = m.group(1)
            raw_params = m.group(2).strip()
            if raw_params:
                for p in raw_params.split(","):
                    parts = p.strip().split()
                    if len(parts) != 2 or parts[0] != "i32" or not parts[1].startswith("%"):
                        raise AssertionError(f"Ungueltiger Parameter: {p!r}")
                    params.append(parts[1])
            in_func = True
            continue

        if line == "}":
            flush_block()
            in_func = False
            continue

        m = lbl_re.match(line)
        if m:
            flush_block()
            cur_label = m.group(1)
            continue

        if cur_label is None:
            raise AssertionError(f"Instruktion ausserhalb eines Blocks: {line!r}")
        if cur_term is not None:
            raise AssertionError(f"Instruktion nach Terminator in {cur_label!r}: {line!r}")

        m = phi_re.match(line)
        if m:
            if cur_insts:
                raise AssertionError(f"phi steht nicht am Blockanfang in {cur_label!r}")
            pairs = phi_pair_re.findall(m.group(2))
            if not pairs:
                raise AssertionError(f"Ungueltige phi-Syntax: {line!r}")
            cur_phis.append((m.group(1), pairs))
            continue
        m = bin_re.match(line)
        if m:
            cur_insts.append(IrInst(m.group(1), m.group(2), (m.group(3), m.group(4))))
            continue
        m = fshl_re.match(line)
        if m:
            cur_insts.append(IrInst(m.group(1), "fshl", (m.group(2), m.group(3), m.group(4))))
            continue
        m = icmp_re.match(line)
        if m:
            cur_insts.append(IrInst(m.group(1), "icmp_eq", (m.group(2), m.group(3))))
            continue
        m = br_uncond_re.match(line)
        if m:
            cur_term = ("br_uncond", (m.group(1),))
            continue
        m = br_cond_re.match(line)
        if m:
            cur_term = ("br_cond", (m.group(1), m.group(2), m.group(3)))
            continue
        m = ret_re.match(line)
        if m:
            cur_term = ("ret", (m.group(1),))
            continue
        raise AssertionError(f"Nicht unterstuetzte LLVM-IR-Zeile: {line!r}")

    if in_func or not blocks:
        raise AssertionError("Unvollstaendige LLVM-IR-Funktion")
    return IrFunc(func_name, params, blocks, order[0], order)


def validate_ssa(fn: IrFunc) -> None:
    # 1. Eindeutige Definitionen (Single Assignment)
    all_defs: set[str] = set()
    for p in fn.params:
        if p in all_defs:
            raise AssertionError(f"Doppelter Parameter: {p}")
        all_defs.add(p)

    preds: dict[str, set[str]] = {lbl: set() for lbl in fn.order}
    succs: dict[str, set[str]] = {lbl: set() for lbl in fn.order}
    for lbl, blk in fn.blocks.items():
        for lhs, _ in blk.phis:
            if lhs in all_defs:
                raise AssertionError(f"SSA-Verletzung: {lhs} doppelt definiert")
            all_defs.add(lhs)
        for inst in blk.insts:
            if inst.lhs is not None:
                if inst.lhs in all_defs:
                    raise AssertionError(f"SSA-Verletzung: {inst.lhs} doppelt definiert")
                all_defs.add(inst.lhs)
        if blk.term_kind == "br_uncond":
            tgt = blk.term_args[0]
            if tgt not in fn.blocks:
                raise AssertionError(f"Unbekanntes Sprungziel %{tgt} in {lbl}")
            succs[lbl].add(tgt)
            preds[tgt].add(lbl)
        elif blk.term_kind == "br_cond":
            for tgt in blk.term_args[1:]:
                if tgt not in fn.blocks:
                    raise AssertionError(f"Unbekanntes Sprungziel %{tgt} in {lbl}")
                succs[lbl].add(tgt)
                preds[tgt].add(lbl)

    # 2. Iterative Dominator-Berechnung
    all_nodes = set(fn.order)
    dom: dict[str, set[str]] = {
        lbl: ({fn.entry} if lbl == fn.entry else set(all_nodes)) for lbl in fn.order
    }
    changed = True
    while changed:
        changed = False
        for lbl in fn.order:
            if lbl == fn.entry:
                continue
            if not preds[lbl]:
                new_d = {lbl}
            else:
                new_d = set.intersection(*(dom[p] for p in preds[lbl])) | {lbl}
            if new_d != dom[lbl]:
                dom[lbl] = new_d
                changed = True

    # Block-Definitionen fuer Dominator-Pruefung sammeln
    defs_in_block: dict[str, set[str]] = {lbl: set() for lbl in fn.order}
    for lbl, blk in fn.blocks.items():
        for lhs, _ in blk.phis:
            defs_in_block[lbl].add(lhs)
        for inst in blk.insts:
            if inst.lhs is not None:
                defs_in_block[lbl].add(inst.lhs)

    def dominates_def(block_lbl: str, reg: str, seen_local: set[str]) -> bool:
        if reg in fn.params or reg in seen_local:
            return True
        for d in dom[block_lbl]:
            if d != block_lbl and reg in defs_in_block[d]:
                return True
        return False

    # 3. Use-before-Def & exakte phi-Predecessor-Pruefung
    for lbl, blk in fn.blocks.items():
        if blk.phis and not preds[lbl]:
            raise AssertionError(f"phi in Block {lbl} ohne Predecessor")
        for lhs, pairs in blk.phis:
            pair_preds = [p for _, p in pairs]
            if len(pair_preds) != len(set(pair_preds)):
                raise AssertionError(f"Doppelter phi-Predecessor in {lhs} ({lbl})")
            if set(pair_preds) != preds[lbl]:
                raise AssertionError(
                    f"phi-Predecessor-Mismatch in {lhs} ({lbl}): "
                    f"phi={set(pair_preds)} vs cfg={preds[lbl]}"
                )
            for val, inc_lbl in pairs:
                if val.startswith("%"):
                    if not dominates_def(inc_lbl, val, defs_in_block[inc_lbl]):
                        raise AssertionError(
                            f"phi-Wert {val} in {lbl} wird am Ende von {inc_lbl} nicht dominiert"
                        )
        seen_local = {lhs for lhs, _ in blk.phis}
        for inst in blk.insts:
            for op in inst.args:
                if op.startswith("%") and not dominates_def(lbl, op, seen_local):
                    raise AssertionError(f"Operand {op} vor Definition in {lbl} benutzt")
            if inst.lhs is not None:
                seen_local.add(inst.lhs)
        if blk.term_kind == "br_cond":
            cond = blk.term_args[0]
            if not dominates_def(lbl, cond, seen_local):
                raise AssertionError(f"Branch-Bedingung {cond} vor Definition in {lbl} benutzt")
        elif blk.term_kind == "ret":
            rv = blk.term_args[0]
            if rv.startswith("%") and not dominates_def(lbl, rv, seen_local):
                raise AssertionError(f"Return-Wert {rv} vor Definition in {lbl} benutzt")


def exec_llvm_ir(fn: IrFunc, args: tuple[int, ...]) -> int:
    env: dict[str, int] = {p: u32_arg & MASK32 for p, u32_arg in zip(fn.params, args)}

    def val_of(op: str) -> int:
        if op.startswith("%"):
            return env[op]
        return int(op, 10) & MASK32

    prev_lbl: str | None = None
    cur_lbl = fn.entry
    for _ in range(100):
        blk = fn.blocks[cur_lbl]
        if blk.phis:
            assert prev_lbl is not None
            updates = {}
            for lhs, pairs in blk.phis:
                match = [v for v, p in pairs if p == prev_lbl]
                if len(match) != 1:
                    raise AssertionError(f"phi {lhs} ohne eindeutigen Eintrag fuer {prev_lbl}")
                updates[lhs] = val_of(match[0])
            env.update(updates)
        for inst in blk.insts:
            assert inst.lhs is not None
            k = inst.kind
            if k == "add":
                env[inst.lhs] = (val_of(inst.args[0]) + val_of(inst.args[1])) & MASK32
            elif k == "sub":
                env[inst.lhs] = (val_of(inst.args[0]) - val_of(inst.args[1])) & MASK32
            elif k == "mul":
                env[inst.lhs] = (val_of(inst.args[0]) * val_of(inst.args[1])) & MASK32
            elif k == "xor":
                env[inst.lhs] = (val_of(inst.args[0]) ^ val_of(inst.args[1])) & MASK32
            elif k == "and":
                env[inst.lhs] = (val_of(inst.args[0]) & val_of(inst.args[1])) & MASK32
            elif k == "or":
                env[inst.lhs] = (val_of(inst.args[0]) | val_of(inst.args[1])) & MASK32
            elif k == "shl":
                env[inst.lhs] = (val_of(inst.args[0]) << (val_of(inst.args[1]) & 31)) & MASK32
            elif k == "lshr":
                env[inst.lhs] = (val_of(inst.args[0]) >> (val_of(inst.args[1]) & 31)) & MASK32
            elif k == "fshl":
                hi = val_of(inst.args[0])
                lo = val_of(inst.args[1])
                sh = val_of(inst.args[2]) & 31
                env[inst.lhs] = hi if sh == 0 else (((hi << sh) | (lo >> (32 - sh))) & MASK32)
            elif k == "icmp_eq":
                env[inst.lhs] = 1 if val_of(inst.args[0]) == val_of(inst.args[1]) else 0
            else:
                raise AssertionError(f"Unbekannte IR-Op: {k}")

        if blk.term_kind == "br_uncond":
            prev_lbl, cur_lbl = cur_lbl, blk.term_args[0]
        elif blk.term_kind == "br_cond":
            cond = val_of(blk.term_args[0])
            prev_lbl = cur_lbl
            cur_lbl = blk.term_args[1] if cond != 0 else blk.term_args[2]
        elif blk.term_kind == "ret":
            return val_of(blk.term_args[0])
    raise AssertionError("Schrittlimit im IR-Interpreter ueberschritten")


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

class MiniLifterTests(unittest.TestCase):
    def test_01_pure_mix_reduction_and_equivalence(self) -> None:
        trace = ml.parse_trace(LAB_DIR / "traces" / "pure_mix.trace")
        lifted = ml.lift_traces([trace])
        summary = ml.summarize_lifted(lifted)
        p = summary["paths"][0]
        self.assertGreater(p["raw_tree_nodes"], 50)
        self.assertEqual(p["simp_tree_nodes"], 7)
        self.assertEqual(p["simp_dag_nodes"], 7)
        self.assertTrue(p["match"])
        self.assertEqual(p["expected_hex"], "0x971dd791")

        raw_expr = lifted.results[0].ret_raw
        simp_expr, _ = ml.simplify(raw_expr)
        expected_ast = ml.BinOp(
            "add",
            ml.BinOp(
                "rotl32",
                ml.BinOp("xor", ml.Arg(0), ml.Const(0xA3C59AC3)),
                ml.Const(7),
            ),
            ml.Const(0x9E3779B9),
        )
        self.assertEqual(simp_expr, expected_ast)

        rng = random.Random(20261220)
        test_vals = [0x12345678, *EDGE_U32, *(rng.getrandbits(32) for _ in range(2000))]
        for x in test_vals:
            ref = ref_pure_mix(x)
            self.assertEqual(ml.eval_expr(raw_expr, (x,)), ref)
            self.assertEqual(ml.eval_expr(simp_expr, (x,)), ref)

    def test_02_bitwise_reduction_and_equivalence(self) -> None:
        traces = [
            ml.parse_trace(LAB_DIR / "traces" / name)
            for name in ("bitwise_f0.trace", "bitwise_f1.trace", "bitwise_f2.trace")
        ]
        lifted = ml.lift_traces(traces)
        summary = ml.summarize_lifted(lifted)
        expected_ops = ["and", "or", "xor"]
        expected_hex = ["0x00f00000", "0xfff0ffff", "0xff00ffff"]

        for p, res, op, exp_h in zip(summary["paths"], lifted.results, expected_ops, expected_hex):
            self.assertTrue(p["match"])
            self.assertEqual(p["expected_hex"], exp_h)
            self.assertEqual(p["simp_tree_nodes"], 3)
            self.assertGreater(p["raw_tree_nodes"], p["simp_tree_nodes"])
            simp_expr, _ = ml.simplify(res.ret_raw)
            self.assertEqual(simp_expr, ml.BinOp(op, ml.Arg(0), ml.Arg(1)))

        rng = random.Random(1337)
        for _ in range(2000):
            a = rng.getrandbits(32)
            b = rng.getrandbits(32)
            for res, op in zip(lifted.results, expected_ops):
                exp = ml.eval_expr(ml.BinOp(op, ml.Arg(0), ml.Arg(1)), (a, b))
                self.assertEqual(ml.eval_expr(res.ret_raw, (a, b)), exp)
                simp_expr, _ = ml.simplify(res.ret_raw)
                self.assertEqual(ml.eval_expr(simp_expr, (a, b)), exp)

    def test_03_general_mba_identities_without_hardcoding(self) -> None:
        x = ml.Arg(0)
        y = ml.Arg(1)
        cases = [
            # (x + y) - 2*(x & y) -> x ^ y
            (
                ml.BinOp("sub", ml.BinOp("add", y, x), ml.BinOp("mul", ml.Const(2), ml.BinOp("and", x, y))),
                ml.BinOp("xor", x, y),
            ),
            # 2*(x | y) - (x ^ y) -> x + y
            (
                ml.BinOp("sub", ml.BinOp("shl", ml.BinOp("or", y, x), ml.Const(1)), ml.BinOp("xor", x, y)),
                ml.BinOp("add", x, y),
            ),
            # (~x | y) - (~x) -> x & y
            (
                ml.BinOp("sub", ml.BinOp("or", ml.Not(x), y), ml.Not(x)),
                ml.BinOp("and", x, y),
            ),
            # (y + (x & ~y)) + (x & ~x) -> x | y
            (
                ml.BinOp("add", ml.BinOp("add", y, ml.BinOp("and", x, ml.Not(y))), ml.BinOp("and", x, ml.Not(x))),
                ml.BinOp("or", x, y),
            ),
            # (x | y) - ~(~x | ~y) -> x ^ y
            (
                ml.BinOp("sub", ml.BinOp("or", x, y), ml.Not(ml.BinOp("or", ml.Not(x), ml.Not(y)))),
                ml.BinOp("xor", x, y),
            ),
            # (x + y) - (x | y) -> x & y
            (
                ml.BinOp("sub", ml.BinOp("add", x, y), ml.BinOp("or", y, x)),
                ml.BinOp("and", x, y),
            ),
            # (x + y) - (x & y) -> x | y
            (
                ml.BinOp("sub", ml.BinOp("add", x, y), ml.BinOp("and", x, y)),
                ml.BinOp("or", x, y),
            ),
            # (x ^ y) + (x & y) -> x | y
            (
                ml.BinOp("add", ml.BinOp("xor", x, y), ml.BinOp("and", y, x)),
                ml.BinOp("or", x, y),
            ),
            # (x | y) & ~(x & y) -> x ^ y
            (
                ml.BinOp("and", ml.BinOp("or", x, y), ml.Not(ml.BinOp("and", x, y))),
                ml.BinOp("xor", x, y),
            ),
            # Opaque zero: ((x + ~x) + 1) + 7 -> 7
            (
                ml.BinOp("add", ml.BinOp("add", ml.BinOp("add", x, ml.Not(x)), ml.Const(1)), ml.Const(7)),
                ml.Const(7),
            ),
            # Assoziatives Konstantenfalten & Doppel-Negation
            (ml.Not(ml.Not(x)), x),
            (ml.BinOp("xor", ml.BinOp("xor", x, ml.Const(0x1234)), ml.Const(0x1234)), x),
            (ml.BinOp("add", ml.BinOp("add", x, ml.Const(10)), ml.Const(20)), ml.BinOp("add", x, ml.Const(30))),
        ]
        for raw, expected in cases:
            got, _ = ml.simplify(raw)
            self.assertEqual(got, expected, msg=f"raw={raw}")

    def test_04_ssa_validator_and_ir_interpreter_on_outputs(self) -> None:
        pure_ll = (LAB_DIR / "out" / "pure_mix.ll").read_text(encoding="utf-8")
        bit_ll = (LAB_DIR / "out" / "bitwise_func.ll").read_text(encoding="utf-8")

        pure_fn = parse_llvm_ir(pure_ll)
        bit_fn = parse_llvm_ir(bit_ll)
        validate_ssa(pure_fn)
        validate_ssa(bit_fn)

        self.assertEqual(pure_fn.name, "vm_pure_mix")
        self.assertEqual(pure_fn.params, ["%arg0"])
        self.assertIn("declare i32 @llvm.fshl.i32(i32, i32, i32)", pure_ll)

        self.assertEqual(bit_fn.name, "vm_bitwise_func")
        self.assertEqual(bit_fn.params, ["%arg0", "%arg1", "%arg2"])
        self.assertTrue(any(b.phis for b in bit_fn.blocks.values()))

        # Trace-Werte
        self.assertEqual(exec_llvm_ir(pure_fn, (0x12345678,)), 0x971DD791)
        self.assertEqual(exec_llvm_ir(bit_fn, (0xF0F0AA55, 0x0FF055AA, 0)), 0x00F00000)
        self.assertEqual(exec_llvm_ir(bit_fn, (0xF0F0AA55, 0x0FF055AA, 1)), 0xFFF0FFFF)
        self.assertEqual(exec_llvm_ir(bit_fn, (0xF0F0AA55, 0x0FF055AA, 2)), 0xFF00FFFF)

        # Je 2.000 deterministische Zufallswerte gegen die Referenzformeln
        rng = random.Random(424242)
        for x in (*(EDGE_U32), *(rng.getrandbits(32) for _ in range(2000))):
            self.assertEqual(exec_llvm_ir(pure_fn, (x,)), ref_pure_mix(x))

        flags = (0, 1, 2, 3, 42, 0xFFFFFFFF)
        for i in range(2000):
            a = rng.getrandbits(32)
            b = rng.getrandbits(32)
            f = flags[i % len(flags)]
            self.assertEqual(exec_llvm_ir(bit_fn, (a, b, f)), ref_bitwise(a, b, f))

    def test_05_rotate_mode_shifts_and_cli_json(self) -> None:
        trace = ml.parse_trace(LAB_DIR / "traces" / "pure_mix.trace")
        lifted = ml.lift_traces([trace])
        shifts_ll = ml.emit_llvm_ir(lifted, rotate_mode="shifts")
        self.assertNotIn("llvm.fshl.i32", shifts_ll)
        self.assertIn("shl i32", shifts_ll)
        self.assertIn("lshr i32", shifts_ll)
        fn = parse_llvm_ir(shifts_ll)
        validate_ssa(fn)
        rng = random.Random(999)
        for x in (0x12345678, *EDGE_U32, *(rng.getrandbits(32) for _ in range(2000))):
            self.assertEqual(exec_llvm_ir(fn, (x,)), ref_pure_mix(x))

        with tempfile.TemporaryDirectory(prefix="test_lifter_") as td:
            out_ll = Path(td) / "tmp_bit.ll"
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(LAB_DIR / "mini_lifter.py"),
                    "--traces",
                    str(LAB_DIR / "traces" / "bitwise_f0.trace"),
                    str(LAB_DIR / "traces" / "bitwise_f1.trace"),
                    str(LAB_DIR / "traces" / "bitwise_f2.trace"),
                    "--out",
                    str(out_ll),
                    "--func",
                    "custom_bit",
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            data = json.loads(proc.stdout)
            self.assertEqual(data[0]["function"], "custom_bit")
            self.assertTrue(all(p["match"] for p in data[0]["paths"]))
            fn_tmp = parse_llvm_ir(out_ll.read_text(encoding="utf-8"))
            validate_ssa(fn_tmp)


if __name__ == "__main__":
    unittest.main()
