#!/usr/bin/env python3
"""Strenger SSA-Validator & direkter IR-Interpreter fuer re_lab/x64_ir_lifter.py.

Rein Python-3-Stdlib (unittest), keine Drittpakete, kein VMProtect-Disassembly.
Prueft re_lab/out/fn04_mix_disk_params.ll und re_lab/out/fn02_hash_hwid_param.ll
gegen die exakten C-Referenzformeln aus sys_ops.c auf je 2.000 deterministischen
64-Bit-Zufallseingaben plus Randwerten (total<free, NULL, len==0, 0xFF..FF etc.).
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
from typing import Optional

LAB_DIR = Path(__file__).resolve().parent
REPO_ROOT = LAB_DIR.parent
sys.path.insert(0, str(LAB_DIR))

import x64_ir_lifter as xl  # noqa: E402


MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1
MASK128 = (1 << 128) - 1
TY_BITS = {"i1": 1, "i8": 8, "i32": 32, "i64": 64, "i128": 128}


def rotl64(x: int, r: int) -> int:
    x &= MASK64
    r &= 63
    return x if r == 0 else (((x << r) | (x >> (64 - r))) & MASK64)


def ref_fn04(total_bytes: int, free_bytes: int, fs_id: int) -> int:
    total_bytes &= MASK64
    free_bytes &= MASK64
    fs_id &= MASK64
    used = (total_bytes - free_bytes) if total_bytes >= free_bytes else 0
    hi = ((total_bytes >> 20) ^ (fs_id & MASK32)) & MASK32
    lo = ((used >> 16) ^ (fs_id >> 32)) & MASK32
    poly = (hi * 2654435761 + lo * 2246822519) & MASK64
    modv = (poly % 0xFFFFFFFB) & MASK32
    mixed = (modv ^ ((hi << 13) & MASK32) ^ (lo >> 7)) & MASK32
    mixed = (((mixed & 0x00FF00FF) << 8) | ((mixed & 0xFF00FF00) >> 8)) & MASK32
    mixed = ((mixed * 0x45D9F3B) ^ (mixed >> 16)) & MASK32
    return mixed


def ref_fn02(hwid: Optional[bytes], length: int) -> int:
    length &= MASK64
    if hwid is None or length == 0:
        return 0xDEAD0000BEEF
    acc = (length * 0x9E3779B97F4A7C15) & MASK64
    for i in range(length):
        c = hwid[i]
        lane = (((c << ((i & 7) * 8)) & MASK64) ^ ((c * 0x2545F4914F6CDD1D) & MASK64)) & MASK64
        acc = (rotl64(acc ^ lane, 11) + 0x94D049BB133111EB) & MASK64
    acc ^= acc >> 33
    acc = (acc * 0xFF51AFD7ED558CCD) & MASK64
    acc ^= acc >> 29
    acc = (acc * 0xC4CEB9FE1A85EC53) & MASK64
    acc ^= acc >> 32
    return acc & MASK64


# ---------------------------------------------------------------------------
# Typisierter SSA-LLVM-IR-Parser, Validator & Interpreter
# ---------------------------------------------------------------------------

@dataclass
class IrInst:
    lhs: Optional[str]
    ty: str
    op: str
    args: tuple


@dataclass
class IrPhi:
    lhs: str
    ty: str
    pairs: list[tuple[str, str]]


@dataclass
class IrBlock:
    label: str
    phis: list[IrPhi]
    insts: list[IrInst]
    term_op: str
    term_ty: str
    term_args: tuple


@dataclass
class IrFunc:
    name: str
    ret_ty: str
    params: list[tuple[str, str]]
    blocks: dict[str, IrBlock]
    order: list[str]

    @property
    def entry(self) -> str:
        return self.order[0]


DEF_RE = re.compile(r"^define\s+(i32|i64)\s+@([A-Za-z_][A-Za-z0-9_]*)\(([^)]*)\)\s*\{$")
LBL_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*):$")
PHI_RE = re.compile(r"^(%[A-Za-z0-9_]+)\s*=\s*phi\s+(i1|i8|i32|i64|i128|ptr)\s+(.+)$")
PHI_PAIR_RE = re.compile(r"\[\s*(%[A-Za-z0-9_]+|-?\d+|null)\s*,\s*%([A-Za-z0-9_]+)\s*\]")
BIN_RE = re.compile(
    r"^(%[A-Za-z0-9_]+)\s*=\s*(add|sub|mul|xor|and|or|shl|lshr)\s+(i8|i32|i64|i128)\s+"
    r"(%[A-Za-z0-9_]+|-?\d+),\s*(%[A-Za-z0-9_]+|-?\d+)$"
)
CAST_RE = re.compile(
    r"^(%[A-Za-z0-9_]+)\s*=\s*(trunc|zext)\s+(i8|i32|i64|i128)\s+(%[A-Za-z0-9_]+|-?\d+)\s+to\s+(i8|i32|i64|i128)$"
)
SEL_RE = re.compile(
    r"^(%[A-Za-z0-9_]+)\s*=\s*select\s+i1\s+(%[A-Za-z0-9_]+),\s+(i32|i64)\s+"
    r"(%[A-Za-z0-9_]+|-?\d+),\s+\3\s+(%[A-Za-z0-9_]+|-?\d+)$"
)
ICMP_RE = re.compile(
    r"^(%[A-Za-z0-9_]+)\s*=\s*icmp\s+(eq|ult)\s+(i32|i64|ptr)\s+"
    r"(%[A-Za-z0-9_]+|-?\d+|null),\s*(%[A-Za-z0-9_]+|-?\d+|null)$"
)
GEP_RE = re.compile(
    r"^(%[A-Za-z0-9_]+)\s*=\s*getelementptr\s+i8,\s*ptr\s+(%[A-Za-z0-9_]+|null),\s*i64\s+(%[A-Za-z0-9_]+|-?\d+)$"
)
LOAD_RE = re.compile(r"^(%[A-Za-z0-9_]+)\s*=\s*load\s+i8,\s*ptr\s+(%[A-Za-z0-9_]+)$")
FSHL_RE = re.compile(
    r"^(%[A-Za-z0-9_]+)\s*=\s*call\s+i64\s+@llvm\.fshl\.i64\("
    r"i64\s+(%[A-Za-z0-9_]+|-?\d+),\s*i64\s+(%[A-Za-z0-9_]+|-?\d+),\s*i64\s+(%[A-Za-z0-9_]+|-?\d+)\)$"
)
BR_U_RE = re.compile(r"^br\s+label\s+%([A-Za-z0-9_]+)$")
BR_C_RE = re.compile(r"^br\s+i1\s+(%[A-Za-z0-9_]+),\s*label\s+%([A-Za-z0-9_]+),\s*label\s+%([A-Za-z0-9_]+)$")
RET_RE = re.compile(r"^ret\s+(i32|i64)\s+(%[A-Za-z0-9_]+|-?\d+)$")


def parse_llvm_ir(text: str) -> IrFunc:
    name = ""
    ret_ty = ""
    params: list[tuple[str, str]] = []
    blocks: dict[str, IrBlock] = {}
    order: list[str] = []
    in_fn = False
    cur_lbl: Optional[str] = None
    cur_phis: list[IrPhi] = []
    cur_insts: list[IrInst] = []
    cur_term: Optional[tuple[str, str, tuple]] = None

    def flush() -> None:
        nonlocal cur_lbl, cur_phis, cur_insts, cur_term
        if cur_lbl is None:
            return
        if cur_term is None:
            raise AssertionError(f"Block {cur_lbl!r} ohne Terminator")
        if cur_lbl in blocks:
            raise AssertionError(f"Doppelter Block: {cur_lbl!r}")
        blocks[cur_lbl] = IrBlock(cur_lbl, cur_phis, cur_insts, cur_term[0], cur_term[1], cur_term[2])
        order.append(cur_lbl)
        cur_lbl = None
        cur_phis = []
        cur_insts = []
        cur_term = None

    for raw in text.splitlines():
        line = raw.split(";", 1)[0].strip()
        if not line:
            continue
        if not in_fn:
            if line.startswith("declare "):
                continue
            m = DEF_RE.match(line)
            if not m:
                raise AssertionError(f"Unerwartete Zeile: {line!r}")
            ret_ty, name = m.group(1), m.group(2)
            if m.group(3).strip():
                for part in m.group(3).split(","):
                    ty, pname = part.strip().split()
                    if ty not in ("i32", "i64", "ptr") or not pname.startswith("%"):
                        raise AssertionError(f"Ungueltiger Param: {part!r}")
                    params.append((ty, pname))
            in_fn = True
            continue
        if line == "}":
            flush()
            in_fn = False
            continue
        m = LBL_RE.match(line)
        if m:
            flush()
            cur_lbl = m.group(1)
            continue
        if cur_lbl is None:
            raise AssertionError(f"Instruktion ausserhalb Block: {line!r}")
        if cur_term is not None:
            raise AssertionError(f"Instruktion nach Terminator in {cur_lbl!r}: {line!r}")

        if (m := PHI_RE.match(line)):
            if cur_insts:
                raise AssertionError(f"phi nicht am Blockanfang in {cur_lbl!r}")
            pairs = PHI_PAIR_RE.findall(m.group(3))
            if not pairs:
                raise AssertionError(f"Ungueltige phi-Zeile: {line!r}")
            cur_phis.append(IrPhi(m.group(1), m.group(2), pairs))
        elif (m := BIN_RE.match(line)):
            cur_insts.append(IrInst(m.group(1), m.group(3), m.group(2), (m.group(4), m.group(5))))
        elif (m := CAST_RE.match(line)):
            cur_insts.append(IrInst(m.group(1), m.group(5), m.group(2), (m.group(3), m.group(4))))
        elif (m := SEL_RE.match(line)):
            cur_insts.append(IrInst(m.group(1), m.group(3), "select", (m.group(2), m.group(4), m.group(5))))
        elif (m := ICMP_RE.match(line)):
            cur_insts.append(IrInst(m.group(1), "i1", f"icmp_{m.group(2)}", (m.group(3), m.group(4), m.group(5))))
        elif (m := GEP_RE.match(line)):
            cur_insts.append(IrInst(m.group(1), "ptr", "gep_i8", (m.group(2), m.group(3))))
        elif (m := LOAD_RE.match(line)):
            cur_insts.append(IrInst(m.group(1), "i8", "load_i8", (m.group(2),)))
        elif (m := FSHL_RE.match(line)):
            cur_insts.append(IrInst(m.group(1), "i64", "fshl_i64", (m.group(2), m.group(3), m.group(4))))
        elif (m := BR_U_RE.match(line)):
            cur_term = ("br_uncond", "void", (m.group(1),))
        elif (m := BR_C_RE.match(line)):
            cur_term = ("br_cond", "void", (m.group(1), m.group(2), m.group(3)))
        elif (m := RET_RE.match(line)):
            cur_term = ("ret", m.group(1), (m.group(2),))
        else:
            raise AssertionError(f"Nicht unterstuetzte LLVM-IR-Zeile: {line!r}")

    if in_fn or not blocks:
        raise AssertionError("Unvollstaendige LLVM-Funktion")
    return IrFunc(name, ret_ty, params, blocks, order)


def validate_typed_ssa(fn: IrFunc) -> None:
    reg_ty: dict[str, str] = {}
    defs_in_blk: dict[str, set[str]] = {lbl: set() for lbl in fn.order}
    preds: dict[str, set[str]] = {lbl: set() for lbl in fn.order}

    for ty, pname in fn.params:
        if pname in reg_ty:
            raise AssertionError(f"Doppelter Param: {pname}")
        reg_ty[pname] = ty

    for lbl, blk in fn.blocks.items():
        for phi in blk.phis:
            if phi.lhs in reg_ty:
                raise AssertionError(f"Doppelte SSA-Def: {phi.lhs}")
            reg_ty[phi.lhs] = phi.ty
            defs_in_blk[lbl].add(phi.lhs)
        for inst in blk.insts:
            if inst.lhs is not None:
                if inst.lhs in reg_ty:
                    raise AssertionError(f"Doppelte SSA-Def: {inst.lhs}")
                reg_ty[inst.lhs] = inst.ty
                defs_in_blk[lbl].add(inst.lhs)
        if blk.term_op == "br_uncond":
            tgt = blk.term_args[0]
            if tgt not in fn.blocks:
                raise AssertionError(f"Unbekanntes Ziel {tgt} in {lbl}")
            preds[tgt].add(lbl)
        elif blk.term_op == "br_cond":
            for tgt in blk.term_args[1:]:
                if tgt not in fn.blocks:
                    raise AssertionError(f"Unbekanntes Ziel {tgt} in {lbl}")
                preds[tgt].add(lbl)

    # Iterative Dominatoren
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
            new_d = {lbl} if not preds[lbl] else (set.intersection(*(dom[p] for p in preds[lbl])) | {lbl})
            if new_d != dom[lbl]:
                dom[lbl] = new_d
                changed = True

    def check_op_ty(op: str, expected_ty: str, block_lbl: str, seen_local: set[str]) -> None:
        if op == "null":
            if expected_ty != "ptr":
                raise AssertionError(f"null erwartet ptr, nicht {expected_ty}")
            return
        if op.startswith("%"):
            if op not in reg_ty:
                raise AssertionError(f"Undefiniertes Register {op} in {block_lbl}")
            if reg_ty[op] != expected_ty:
                raise AssertionError(f"Typkonflikt fuer {op} in {block_lbl}: {reg_ty[op]} != {expected_ty}")
            if op in dict((p, t) for t, p in fn.params) or op in seen_local:
                return
            if not any(d != block_lbl and op in defs_in_blk[d] for d in dom[block_lbl]):
                raise AssertionError(f"Use-before-Def: {op} in {block_lbl}")
            return
        if expected_ty == "ptr":
            raise AssertionError(f"Integer-Literal {op!r} als ptr in {block_lbl}")

    for lbl, blk in fn.blocks.items():
        for phi in blk.phis:
            p_list = [p for _, p in phi.pairs]
            if len(p_list) != len(set(p_list)) or set(p_list) != preds[lbl]:
                raise AssertionError(f"phi-Predecessor-Fehler in {phi.lhs} ({lbl}): {p_list} vs {preds[lbl]}")
            for val, inc in phi.pairs:
                check_op_ty(val, phi.ty, inc, defs_in_blk[inc])

        seen = {phi.lhs for phi in blk.phis}
        for inst in blk.insts:
            op = inst.op
            if op in ("add", "sub", "mul", "xor", "and", "or", "shl", "lshr"):
                check_op_ty(inst.args[0], inst.ty, lbl, seen)
                check_op_ty(inst.args[1], inst.ty, lbl, seen)
            elif op in ("trunc", "zext"):
                src_ty, src_val = inst.args
                check_op_ty(src_val, src_ty, lbl, seen)
                if op == "trunc" and TY_BITS[inst.ty] >= TY_BITS[src_ty]:
                    raise AssertionError(f"Ungueltiges trunc {src_ty} -> {inst.ty}")
                if op == "zext" and TY_BITS[inst.ty] <= TY_BITS[src_ty]:
                    raise AssertionError(f"Ungueltiges zext {src_ty} -> {inst.ty}")
            elif op == "select":
                check_op_ty(inst.args[0], "i1", lbl, seen)
                check_op_ty(inst.args[1], inst.ty, lbl, seen)
                check_op_ty(inst.args[2], inst.ty, lbl, seen)
            elif op in ("icmp_eq", "icmp_ult"):
                ity, lhs, rhs = inst.args
                check_op_ty(lhs, ity, lbl, seen)
                check_op_ty(rhs, ity, lbl, seen)
            elif op == "gep_i8":
                check_op_ty(inst.args[0], "ptr", lbl, seen)
                check_op_ty(inst.args[1], "i64", lbl, seen)
            elif op == "load_i8":
                check_op_ty(inst.args[0], "ptr", lbl, seen)
            elif op == "fshl_i64":
                for arg in inst.args:
                    check_op_ty(arg, "i64", lbl, seen)
            if inst.lhs is not None:
                seen.add(inst.lhs)

        if blk.term_op == "br_cond":
            check_op_ty(blk.term_args[0], "i1", lbl, seen)
        elif blk.term_op == "ret":
            if blk.term_ty != fn.ret_ty:
                raise AssertionError(f"Return-Typ-Mismatch: {blk.term_ty} != {fn.ret_ty}")
            check_op_ty(blk.term_args[0], fn.ret_ty, lbl, seen)


def exec_llvm_ir(fn: IrFunc, args: tuple, mem_buf: Optional[bytes] = None) -> int:
    """Fuehrt den geparsten LLVM-IR-Text mit optionalem Pointer-Puffer aus."""
    base_ptr = 0x2000_0000
    env: dict[str, int] = {}
    for (ty, pname), val in zip(fn.params, args):
        if ty == "ptr":
            if val is None or val == 0:
                env[pname] = 0
            else:
                env[pname] = base_ptr
        else:
            env[pname] = val & ((1 << TY_BITS[ty]) - 1)

    def val_of(op: str, ty: str) -> int:
        if op == "null":
            return 0
        if op.startswith("%"):
            return env[op]
        if ty == "ptr":
            raise AssertionError(f"Konstanter Nicht-Null-Pointer: {op}")
        return int(op, 10) & ((1 << TY_BITS[ty]) - 1)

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
            assert inst.lhs is not None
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
            elif op == "select":
                c = val_of(inst.args[0], "i1")
                t_v = val_of(inst.args[1], inst.ty)
                f_v = val_of(inst.args[2], inst.ty)
                env[inst.lhs] = t_v if c else f_v
            elif op in ("icmp_eq", "icmp_ult"):
                ity, lhs, rhs = inst.args
                a = val_of(lhs, ity)
                b = val_of(rhs, ity)
                env[inst.lhs] = 1 if (a == b if op == "icmp_eq" else a < b) else 0
            elif op == "gep_i8":
                env[inst.lhs] = val_of(inst.args[0], "ptr") + val_of(inst.args[1], "i64")
            elif op == "load_i8":
                addr = val_of(inst.args[0], "ptr")
                if mem_buf is None or addr < base_ptr or addr >= base_ptr + len(mem_buf):
                    raise AssertionError(f"Ungueltiger Speicherzugriff @ 0x{addr:x}")
                env[inst.lhs] = mem_buf[addr - base_ptr]
            elif op == "fshl_i64":
                hi = val_of(inst.args[0], "i64")
                lo = val_of(inst.args[1], "i64")
                sh = val_of(inst.args[2], "i64") & 63
                env[inst.lhs] = hi if sh == 0 else (((hi << sh) | (lo >> (64 - sh))) & MASK64)
            else:
                raise AssertionError(f"Unbekannte Op: {op}")

        if blk.term_op == "br_uncond":
            prev_lbl, cur_lbl = cur_lbl, blk.term_args[0]
        elif blk.term_op == "br_cond":
            cond = val_of(blk.term_args[0], "i1")
            prev_lbl = cur_lbl
            cur_lbl = blk.term_args[1] if cond else blk.term_args[2]
        elif blk.term_op == "ret":
            return val_of(blk.term_args[0], blk.term_ty)
    raise AssertionError("Schrittlimit ueberschritten")


# ---------------------------------------------------------------------------
# Unit-Tests
# ---------------------------------------------------------------------------

class X64IrLifterTests(unittest.TestCase):
    def test_01_fn04_ssa_and_2000_random_vectors(self) -> None:
        ll_text = (LAB_DIR / "out" / "fn04_mix_disk_params.ll").read_text(encoding="utf-8")
        fn = parse_llvm_ir(ll_text)
        validate_typed_ssa(fn)
        self.assertEqual(fn.name, "fn04_mix_disk_params")
        self.assertEqual(fn.ret_ty, "i32")
        self.assertEqual(fn.params, [("i64", "%arg0"), ("i64", "%arg1"), ("i64", "%arg2")])
        self.assertIn("select i1", ll_text)
        self.assertIn("mul i128", ll_text)

        edge_cases = [
            (0, 0, 0),
            (0, 1, 0),
            (100, 200, 0x123456789ABCDEF0),
            (511033999360, 497145589760, 0x12345678),
            (MASK64, 0, MASK64),
            (0, MASK64, MASK64),
            (MASK64, MASK64, 0),
            (1 << 63, (1 << 63) + 1, 0xFFFFFFFF00000000),
            (0xFFFFFFFFFFFF0000, 0x000000000000FFFF, 0x00000000FFFFFFFF),
        ]
        rng = random.Random(20261220)
        for _ in range(2000):
            edge_cases.append((rng.getrandbits(64), rng.getrandbits(64), rng.getrandbits(64)))
        for t, f, fid in edge_cases:
            self.assertEqual(exec_llvm_ir(fn, (t, f, fid)), ref_fn04(t, f, fid))

    def test_02_fn02_ssa_loop_and_2000_random_buffers(self) -> None:
        ll_text = (LAB_DIR / "out" / "fn02_hash_hwid_param.ll").read_text(encoding="utf-8")
        fn = parse_llvm_ir(ll_text)
        validate_typed_ssa(fn)
        self.assertEqual(fn.name, "fn02_hash_hwid_param")
        self.assertEqual(fn.ret_ty, "i64")
        self.assertEqual(fn.params, [("ptr", "%arg0"), ("i64", "%arg1")])
        self.assertIn("declare i64 @llvm.fshl.i64(i64, i64, i64)", ll_text)
        self.assertIn("load i8, ptr", ll_text)
        self.assertNotIn("inttoptr", ll_text)
        self.assertEqual(sum(len(b.phis) for b in fn.blocks.values()), 3)

        # Randwerte inkl. NULL, len==0, TEST-HWID-1234, Binaerbytes
        self.assertEqual(exec_llvm_ir(fn, (None, 0), mem_buf=None), 0xDEAD0000BEEF)
        self.assertEqual(exec_llvm_ir(fn, (None, 10), mem_buf=None), 0xDEAD0000BEEF)
        self.assertEqual(exec_llvm_ir(fn, (1, 0), mem_buf=b""), 0xDEAD0000BEEF)
        self.assertEqual(exec_llvm_ir(fn, (1, 0), mem_buf=b"abc"), 0xDEAD0000BEEF)
        for sample in (b"A", b"TEST-HWID-1234", b"\x00\xff\x80\x7f\x01\x02\x03\x04\x05"):
            self.assertEqual(exec_llvm_ir(fn, (1, len(sample)), mem_buf=sample), ref_fn02(sample, len(sample)))

        rng = random.Random(133764)
        for i in range(2000):
            length = (i % 64) + 1
            buf = rng.randbytes(length)
            self.assertEqual(exec_llvm_ir(fn, (1, length), mem_buf=buf), ref_fn02(buf, length))

    def test_03_rotate_mode_shifts_and_strict_unknown_opcode(self) -> None:
        lifted = xl.lift_function_x64(REPO_ROOT / "vmp_c_demo_sdk.dll", "fn02_hash_hwid_param", rotate_mode="shifts")
        ll_shifts = xl.emit_llvm_ir(lifted, "vmp_c_demo_sdk.dll")
        self.assertNotIn("@llvm.fshl.i64", ll_shifts)
        self.assertIn("shl i64", ll_shifts)
        self.assertIn("lshr i64", ll_shifts)
        fn = parse_llvm_ir(ll_shifts)
        validate_typed_ssa(fn)
        rng = random.Random(777)
        for i in range(500):
            length = (i % 32) + 1
            buf = rng.randbytes(length)
            self.assertEqual(exec_llvm_ir(fn, (1, length), mem_buf=buf), ref_fn02(buf, length))

        # Unbekannte Instruktion muss laut fehlschlagen (kein stilles Raten)
        bad_insns = [xl.AsmInsn(0x1000, "0f 0b", "ud2", [], "ud2")]
        bad_blocks, bad_map = xl.build_basic_blocks(bad_insns)
        with self.assertRaises(xl.UnsupportedInstructionError):
            xl._compute_liveness(bad_blocks, bad_map)

    def test_04_cli_json_temp_output(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test_x64_lifter_") as td:
            out_ll = Path(td) / "fn04.ll"
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(LAB_DIR / "x64_ir_lifter.py"),
                    "--dll",
                    str(REPO_ROOT / "vmp_c_demo_sdk.dll"),
                    "--func",
                    "fn04_mix_disk_params",
                    "--out",
                    str(out_ll),
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            info = json.loads(proc.stdout)
            self.assertEqual(info[0]["function"], "fn04_mix_disk_params")
            self.assertEqual(info[0]["ret_type"], "i32")
            validate_typed_ssa(parse_llvm_ir(out_ll.read_text(encoding="utf-8")))


if __name__ == "__main__":
    unittest.main()
