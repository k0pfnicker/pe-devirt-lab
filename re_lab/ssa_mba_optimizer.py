#!/usr/bin/env python3
"""Mini-LLVM-opt SSA-Pass-Pipeline in reinem Python 3 (Python-3-Stdlib).

Modulare Optimierungspaesse direkt auf SSA-LLVM-IR (`.ll`):
  1. mem2reg     - promotet einfache nicht-escapende alloca/store/load in SSA + Phi
  2. instcombine - Constant Folding, Identitaeten, Shift-/Mask-Faltung & MBA-Rewrites
  3. gvn         - dominator-basiertes Global Value Numbering (CSE)
  4. dce         - Dead Code Elimination unbenutzter SSA-Werte & Phi-Knoten
  5. simplifycfg - konstante Branches, Dead-Block-Drop, Trivial-Phi, Merge/Trampolin

Verwendung:
  python3 -B re_lab/ssa_mba_optimizer.py --in <file.ll> [--passes mem2reg,instcombine,gvn,dce,simplifycfg] [--out <file.ll>] [--json]
  python3 -B re_lab/ssa_mba_optimizer.py --demo [--json]
  python3 -B re_lab/ssa_mba_optimizer.py --all-out [--json]
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import re
import sys
from typing import Any, Callable, Optional

LAB_DIR = Path(__file__).resolve().parent
OUT_DIR = LAB_DIR / "out"

TY_BITS: dict[str, int] = {"i1": 1, "i8": 8, "i32": 32, "i64": 64, "i128": 128}
ALL_PASSES = ("mem2reg", "instcombine", "gvn", "dce", "simplifycfg")
COMM_BIN_OPS = frozenset({"add", "mul", "and", "or", "xor"})
COMM_ICMP_OPS = frozenset({"icmp_eq", "icmp_ne"})


# ---------------------------------------------------------------------------
# 1. SSA-IR-Datenmodell, Parser, Emitter & strenger Validator
# ---------------------------------------------------------------------------

@dataclass
class OptInst:
    lhs: Optional[str]  # None bei store
    ty: str
    op: str
    args: tuple[str, ...]


@dataclass
class OptPhi:
    lhs: str
    ty: str
    pairs: list[tuple[str, str]]  # (val, pred_label)


@dataclass
class OptBlock:
    label: str
    phis: list[OptPhi]
    insts: list[OptInst]
    term_op: str  # "br_uncond" | "br_cond" | "ret"
    term_ty: str
    term_args: tuple[str, ...]


@dataclass
class OptFunc:
    name: str
    ret_ty: str
    params: list[tuple[str, str]]
    blocks: dict[str, OptBlock]
    order: list[str]
    declares: list[str]

    @property
    def entry(self) -> str:
        return self.order[0]

    def inst_count(self) -> int:
        return sum(len(b.phis) + len(b.insts) + 1 for b in self.blocks.values())

    def clone(self) -> OptFunc:
        return OptFunc(
            name=self.name,
            ret_ty=self.ret_ty,
            params=list(self.params),
            blocks={
                lbl: OptBlock(
                    label=b.label,
                    phis=[OptPhi(p.lhs, p.ty, list(p.pairs)) for p in b.phis],
                    insts=[OptInst(i.lhs, i.ty, i.op, tuple(i.args)) for i in b.insts],
                    term_op=b.term_op,
                    term_ty=b.term_ty,
                    term_args=tuple(b.term_args),
                )
                for lbl, b in self.blocks.items()
            },
            order=list(self.order),
            declares=list(self.declares),
        )


DEF_RE = re.compile(r"^define\s+(i1|i8|i32|i64|i128)\s+@([A-Za-z_][A-Za-z0-9_]*)\(([^)]*)\)\s*\{$")
LBL_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_.]*):$")
PHI_RE = re.compile(r"^(%[A-Za-z0-9_.]+)\s*=\s*phi\s+(i1|i8|i32|i64|i128|ptr)\s+(.+)$")
PHI_PAIR_RE = re.compile(r"\[\s*(%[A-Za-z0-9_.]+|-?\d+|true|false|null)\s*,\s*%([A-Za-z0-9_.]+)\s*\]")
ALLOCA_RE = re.compile(r"^(%[A-Za-z0-9_.]+)\s*=\s*alloca\s+(i1|i8|i32|i64|i128|ptr)(?:,\s*align\s+\d+)?$")
STORE_RE = re.compile(
    r"^store\s+(i1|i8|i32|i64|i128|ptr)\s+(%[A-Za-z0-9_.]+|-?\d+|true|false|null),\s*ptr\s+(%[A-Za-z0-9_.]+)(?:,\s*align\s+\d+)?$"
)
LOAD_RE = re.compile(
    r"^(%[A-Za-z0-9_.]+)\s*=\s*load\s+(i1|i8|i32|i64|i128|ptr),\s*ptr\s+(%[A-Za-z0-9_.]+)(?:,\s*align\s+\d+)?$"
)
BIN_RE = re.compile(
    r"^(%[A-Za-z0-9_.]+)\s*=\s*(add|sub|mul|xor|and|or|shl|lshr)\s+(i1|i8|i32|i64|i128)\s+"
    r"(%[A-Za-z0-9_.]+|-?\d+|true|false),\s*(%[A-Za-z0-9_.]+|-?\d+|true|false)$"
)
CAST_RE = re.compile(
    r"^(%[A-Za-z0-9_.]+)\s*=\s*(trunc|zext)\s+(i1|i8|i32|i64|i128)\s+"
    r"(%[A-Za-z0-9_.]+|-?\d+|true|false)\s+to\s+(i1|i8|i32|i64|i128)$"
)
SEL_RE = re.compile(
    r"^(%[A-Za-z0-9_.]+)\s*=\s*select\s+i1\s+(%[A-Za-z0-9_.]+|-?\d+|true|false),\s+"
    r"(i1|i8|i32|i64|i128|ptr)\s+(%[A-Za-z0-9_.]+|-?\d+|true|false|null),\s+\3\s+(%[A-Za-z0-9_.]+|-?\d+|true|false|null)$"
)
ICMP_RE = re.compile(
    r"^(%[A-Za-z0-9_.]+)\s*=\s*icmp\s+(eq|ne|ult|ule|ugt|uge)\s+(i1|i8|i32|i64|i128|ptr)\s+"
    r"(%[A-Za-z0-9_.]+|-?\d+|true|false|null),\s*(%[A-Za-z0-9_.]+|-?\d+|true|false|null)$"
)
GEP_RE = re.compile(
    r"^(%[A-Za-z0-9_.]+)\s*=\s*getelementptr\s+i8,\s*ptr\s+(%[A-Za-z0-9_.]+|null),\s*"
    r"i64\s+(%[A-Za-z0-9_.]+|-?\d+)$"
)
FSHL_RE = re.compile(
    r"^(%[A-Za-z0-9_.]+)\s*=\s*call\s+(i32|i64)\s+@llvm\.fshl\.\2\("
    r"\2\s+(%[A-Za-z0-9_.]+|-?\d+),\s*\2\s+(%[A-Za-z0-9_.]+|-?\d+),\s*\2\s+(%[A-Za-z0-9_.]+|-?\d+)\)$"
)
BR_U_RE = re.compile(r"^br\s+label\s+%([A-Za-z0-9_.]+)$")
BR_C_RE = re.compile(
    r"^br\s+i1\s+(%[A-Za-z0-9_.]+|-?\d+|true|false),\s*label\s+%([A-Za-z0-9_.]+),\s*label\s+%([A-Za-z0-9_.]+)$"
)
RET_RE = re.compile(r"^ret\s+(i1|i8|i32|i64|i128)\s+(%[A-Za-z0-9_.]+|-?\d+|true|false)$")


def _mask(ty: str) -> int:
    return (1 << TY_BITS[ty]) - 1


def _parse_int_lit(op: str, ty: str) -> Optional[int]:
    if op == "true":
        return 1
    if op == "false":
        return 0
    if op.startswith("%") or op == "null":
        return None
    try:
        return int(op, 10) & _mask(ty)
    except ValueError:
        return None


def _fmt_const(val: int, ty: str) -> str:
    if ty == "i1":
        return "true" if (val & 1) else "false"
    return str(val & _mask(ty))


def _is_const_val(op: str) -> bool:
    return not op.startswith("%")


def parse_opt_ir(text: str) -> OptFunc:
    name = ""
    ret_ty = ""
    params: list[tuple[str, str]] = []
    blocks: dict[str, OptBlock] = {}
    order: list[str] = []
    declares: list[str] = []
    in_fn = False
    cur_lbl: Optional[str] = None
    cur_phis: list[OptPhi] = []
    cur_insts: list[OptInst] = []
    cur_term: Optional[tuple[str, str, tuple[str, ...]]] = None

    def flush() -> None:
        nonlocal cur_lbl, cur_phis, cur_insts, cur_term
        if cur_lbl is None:
            return
        if cur_term is None:
            raise ValueError(f"Block {cur_lbl!r} ohne Terminator")
        if cur_lbl in blocks:
            raise ValueError(f"Doppelter Block: {cur_lbl!r}")
        blocks[cur_lbl] = OptBlock(cur_lbl, cur_phis, cur_insts, cur_term[0], cur_term[1], cur_term[2])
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
                declares.append(line)
                continue
            m = DEF_RE.match(line)
            if not m:
                raise ValueError(f"Unerwartete Zeile: {line!r}")
            ret_ty, name = m.group(1), m.group(2)
            if m.group(3).strip():
                for part in m.group(3).split(","):
                    ty, pname = part.strip().split()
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
        if cur_lbl is None or cur_term is not None:
            raise ValueError(f"Ungueltige Instruktionsposition: {line!r}")

        if (m := PHI_RE.match(line)):
            if cur_insts:
                raise ValueError(f"phi nicht am Blockanfang in {cur_lbl!r}")
            pairs = PHI_PAIR_RE.findall(m.group(3))
            if not pairs:
                raise ValueError(f"Ungueltiges phi: {line!r}")
            cur_phis.append(OptPhi(m.group(1), m.group(2), pairs))
        elif (m := ALLOCA_RE.match(line)):
            cur_insts.append(OptInst(m.group(1), "ptr", "alloca", (m.group(2),)))
        elif (m := STORE_RE.match(line)):
            cur_insts.append(OptInst(None, "void", "store", (m.group(1), m.group(2), m.group(3))))
        elif (m := LOAD_RE.match(line)):
            cur_insts.append(OptInst(m.group(1), m.group(2), "load", (m.group(3),)))
        elif (m := BIN_RE.match(line)):
            cur_insts.append(OptInst(m.group(1), m.group(3), m.group(2), (m.group(4), m.group(5))))
        elif (m := CAST_RE.match(line)):
            cur_insts.append(OptInst(m.group(1), m.group(5), m.group(2), (m.group(3), m.group(4))))
        elif (m := SEL_RE.match(line)):
            cur_insts.append(OptInst(m.group(1), m.group(3), "select", (m.group(2), m.group(4), m.group(5))))
        elif (m := ICMP_RE.match(line)):
            cur_insts.append(OptInst(m.group(1), "i1", f"icmp_{m.group(2)}", (m.group(3), m.group(4), m.group(5))))
        elif (m := GEP_RE.match(line)):
            cur_insts.append(OptInst(m.group(1), "ptr", "gep_i8", (m.group(2), m.group(3))))
        elif (m := FSHL_RE.match(line)):
            cur_insts.append(OptInst(m.group(1), m.group(2), f"fshl_{m.group(2)}", (m.group(3), m.group(4), m.group(5))))
        elif (m := BR_U_RE.match(line)):
            cur_term = ("br_uncond", "void", (m.group(1),))
        elif (m := BR_C_RE.match(line)):
            cur_term = ("br_cond", "void", (m.group(1), m.group(2), m.group(3)))
        elif (m := RET_RE.match(line)):
            cur_term = ("ret", m.group(1), (m.group(2),))
        else:
            raise ValueError(f"Nicht unterstuetzte Zeile: {line!r}")

    if in_fn or not blocks:
        raise ValueError("Unvollstaendige LLVM-Funktion")
    return OptFunc(name, ret_ty, params, blocks, order, declares)


def emit_opt_ir(fn: OptFunc, header_comments: Optional[list[str]] = None) -> str:
    lines: list[str] = []
    for c in header_comments or []:
        lines.append(f"; {c}")
    used_fshl = {
        inst.op for blk in fn.blocks.values() for inst in blk.insts if inst.op in ("fshl_i32", "fshl_i64")
    }
    for d in fn.declares:
        if "fshl.i32" in d and "fshl_i32" not in used_fshl:
            continue
        if "fshl.i64" in d and "fshl_i64" not in used_fshl:
            continue
        lines.append(d)
    params = ", ".join(f"{ty} {pname}" for ty, pname in fn.params)
    lines.append(f"define {fn.ret_ty} @{fn.name}({params}) {{")
    for lbl in fn.order:
        blk = fn.blocks[lbl]
        lines.append(f"{lbl}:")
        for phi in blk.phis:
            ps = ", ".join(f"[ {v}, %{p} ]" for v, p in phi.pairs)
            lines.append(f"  {phi.lhs} = phi {phi.ty} {ps}")
        for inst in blk.insts:
            op = inst.op
            if op == "alloca":
                lines.append(f"  {inst.lhs} = alloca {inst.args[0]}")
            elif op == "store":
                lines.append(f"  store {inst.args[0]} {inst.args[1]}, ptr {inst.args[2]}")
            elif op == "load":
                lines.append(f"  {inst.lhs} = load {inst.ty}, ptr {inst.args[0]}")
            elif op in ("add", "sub", "mul", "xor", "and", "or", "shl", "lshr"):
                lines.append(f"  {inst.lhs} = {op} {inst.ty} {inst.args[0]}, {inst.args[1]}")
            elif op in ("trunc", "zext"):
                lines.append(f"  {inst.lhs} = {op} {inst.args[0]} {inst.args[1]} to {inst.ty}")
            elif op == "select":
                lines.append(f"  {inst.lhs} = select i1 {inst.args[0]}, {inst.ty} {inst.args[1]}, {inst.ty} {inst.args[2]}")
            elif op.startswith("icmp_"):
                lines.append(f"  {inst.lhs} = icmp {op[5:]} {inst.args[0]} {inst.args[1]}, {inst.args[2]}")
            elif op == "gep_i8":
                lines.append(f"  {inst.lhs} = getelementptr i8, ptr {inst.args[0]}, i64 {inst.args[1]}")
            elif op == "fshl_i32":
                lines.append(f"  {inst.lhs} = call i32 @llvm.fshl.i32(i32 {inst.args[0]}, i32 {inst.args[1]}, i32 {inst.args[2]})")
            elif op == "fshl_i64":
                lines.append(f"  {inst.lhs} = call i64 @llvm.fshl.i64(i64 {inst.args[0]}, i64 {inst.args[1]}, i64 {inst.args[2]})")
            else:
                raise ValueError(f"Unbekannte Emit-Op: {inst}")
        if blk.term_op == "br_uncond":
            lines.append(f"  br label %{blk.term_args[0]}")
        elif blk.term_op == "br_cond":
            lines.append(f"  br i1 {blk.term_args[0]}, label %{blk.term_args[1]}, label %{blk.term_args[2]}")
        else:
            lines.append(f"  ret {blk.term_ty} {blk.term_args[0]}")
    lines.append("}")
    lines.append("")
    return "\n".join(lines)


def _compute_cfg(fn: OptFunc) -> tuple[dict[str, set[str]], dict[str, list[str]], dict[str, set[str]]]:
    preds: dict[str, set[str]] = {lbl: set() for lbl in fn.order}
    succs: dict[str, list[str]] = {lbl: [] for lbl in fn.order}
    for lbl in fn.order:
        b = fn.blocks[lbl]
        tgts = [b.term_args[0]] if b.term_op == "br_uncond" else ([b.term_args[1], b.term_args[2]] if b.term_op == "br_cond" else [])
        for t in tgts:
            if t not in succs[lbl]:
                succs[lbl].append(t)
            preds[t].add(lbl)
    all_n = set(fn.order)
    dom: dict[str, set[str]] = {lbl: ({fn.entry} if lbl == fn.entry else set(all_n)) for lbl in fn.order}
    changed = True
    while changed:
        changed = False
        for lbl in fn.order:
            if lbl == fn.entry:
                continue
            nd = {lbl} if not preds[lbl] else (set.intersection(*(dom[p] for p in preds[lbl])) | {lbl})
            if nd != dom[lbl]:
                dom[lbl] = nd
                changed = True
    return preds, succs, dom


def validate_opt_ssa(fn: OptFunc) -> None:
    """Strenger SSA-/Typ-/Dominator-/Phi-Validator nach jedem einzelnen Pass."""
    reg_ty: dict[str, str] = {}
    defs_in_blk: dict[str, set[str]] = {lbl: set() for lbl in fn.order}
    param_set = {p for _, p in fn.params}
    for ty, pname in fn.params:
        if pname in reg_ty:
            raise AssertionError(f"Doppelter Param: {pname}")
        reg_ty[pname] = ty
    for lbl in fn.order:
        b = fn.blocks[lbl]
        for phi in b.phis:
            if phi.lhs in reg_ty:
                raise AssertionError(f"Doppelte SSA-Def: {phi.lhs}")
            reg_ty[phi.lhs] = phi.ty
            defs_in_blk[lbl].add(phi.lhs)
        for inst in b.insts:
            if inst.lhs is not None:
                if inst.lhs in reg_ty:
                    raise AssertionError(f"Doppelte SSA-Def: {inst.lhs}")
                reg_ty[inst.lhs] = inst.ty
                defs_in_blk[lbl].add(inst.lhs)
        if b.term_op == "br_uncond" and b.term_args[0] not in fn.blocks:
            raise AssertionError(f"Unbekanntes Ziel {b.term_args[0]} in {lbl}")
        if b.term_op == "br_cond":
            for tgt in b.term_args[1:]:
                if tgt not in fn.blocks:
                    raise AssertionError(f"Unbekanntes Ziel {tgt} in {lbl}")

    preds, _, dom = _compute_cfg(fn)

    def check_op(op: str, exp_ty: str, lbl: str, seen: set[str]) -> None:
        if op == "null":
            if exp_ty != "ptr":
                raise AssertionError(f"null erwartet ptr, nicht {exp_ty}")
            return
        if op in ("true", "false"):
            if exp_ty != "i1":
                raise AssertionError(f"{op} erwartet i1, nicht {exp_ty}")
            return
        if op.startswith("%"):
            if op not in reg_ty:
                raise AssertionError(f"Undefiniertes Register {op} in {lbl}")
            if reg_ty[op] != exp_ty:
                raise AssertionError(f"Typkonflikt {op} in {lbl}: {reg_ty[op]} != {exp_ty}")
            if op in param_set or op in seen:
                return
            if not any(d != lbl and op in defs_in_blk[d] for d in dom[lbl]):
                raise AssertionError(f"Use-before-Def: {op} in {lbl}")
            return
        if exp_ty == "ptr":
            raise AssertionError(f"Int-Literal {op!r} als ptr in {lbl}")

    for lbl in fn.order:
        b = fn.blocks[lbl]
        for phi in b.phis:
            p_list = [p for _, p in phi.pairs]
            if len(p_list) != len(set(p_list)) or set(p_list) != preds[lbl]:
                raise AssertionError(f"phi-Preds falsch in {phi.lhs} ({lbl}): {p_list} vs {preds[lbl]}")
            for val, inc in phi.pairs:
                check_op(val, phi.ty, inc, defs_in_blk[inc])
        seen = {phi.lhs for phi in b.phis}
        for inst in b.insts:
            op = inst.op
            if op == "store":
                check_op(inst.args[1], inst.args[0], lbl, seen)
                check_op(inst.args[2], "ptr", lbl, seen)
            elif op == "load":
                check_op(inst.args[0], "ptr", lbl, seen)
            elif op in ("add", "sub", "mul", "xor", "and", "or", "shl", "lshr"):
                check_op(inst.args[0], inst.ty, lbl, seen)
                check_op(inst.args[1], inst.ty, lbl, seen)
            elif op in ("trunc", "zext"):
                check_op(inst.args[1], inst.args[0], lbl, seen)
            elif op == "select":
                check_op(inst.args[0], "i1", lbl, seen)
                check_op(inst.args[1], inst.ty, lbl, seen)
                check_op(inst.args[2], inst.ty, lbl, seen)
            elif op.startswith("icmp_"):
                check_op(inst.args[1], inst.args[0], lbl, seen)
                check_op(inst.args[2], inst.args[0], lbl, seen)
            elif op == "gep_i8":
                check_op(inst.args[0], "ptr", lbl, seen)
                check_op(inst.args[1], "i64", lbl, seen)
            elif op in ("fshl_i32", "fshl_i64"):
                for a in inst.args:
                    check_op(a, inst.ty, lbl, seen)
            if inst.lhs is not None:
                seen.add(inst.lhs)
        if b.term_op == "br_cond":
            check_op(b.term_args[0], "i1", lbl, seen)
        elif b.term_op == "ret":
            check_op(b.term_args[0], fn.ret_ty, lbl, seen)


# ---------------------------------------------------------------------------
# 2. Hilfsfunktionen fuer Substitution, Uses & Dominator-Preorder
# ---------------------------------------------------------------------------

def _replace_all_uses(fn: OptFunc, repl: dict[str, str]) -> int:
    if not repl:
        return 0

    def sub(op: str) -> str:
        cur = op
        seen: set[str] = set()
        while cur in repl and cur not in seen:
            seen.add(cur)
            cur = repl[cur]
        return cur

    changes = 0
    for b in fn.blocks.values():
        for phi in b.phis:
            new_pairs = []
            for v, p in phi.pairs:
                nv = sub(v)
                if nv != v:
                    changes += 1
                new_pairs.append((nv, p))
            phi.pairs = new_pairs
        for inst in b.insts:
            new_args = tuple(sub(a) if a.startswith("%") else a for a in inst.args)
            if new_args != inst.args:
                changes += 1
                inst.args = new_args
        if b.term_op == "br_cond":
            nv = sub(b.term_args[0])
            if nv != b.term_args[0]:
                changes += 1
                b.term_args = (nv, b.term_args[1], b.term_args[2])
        elif b.term_op == "ret":
            nv = sub(b.term_args[0])
            if nv != b.term_args[0]:
                changes += 1
                b.term_args = (nv,)
    return changes


def _use_counts(fn: OptFunc) -> dict[str, int]:
    counts: dict[str, int] = {}

    def inc(op: str) -> None:
        if op.startswith("%"):
            counts[op] = counts.get(op, 0) + 1

    for b in fn.blocks.values():
        for phi in b.phis:
            for v, _ in phi.pairs:
                inc(v)
        for inst in b.insts:
            for a in inst.args:
                inc(a)
        if b.term_op == "br_cond":
            inc(b.term_args[0])
        elif b.term_op == "ret":
            inc(b.term_args[0])
    return counts


def _dom_tree_children(fn: OptFunc, dom: dict[str, set[str]]) -> dict[str, list[str]]:
    children: dict[str, list[str]] = {lbl: [] for lbl in fn.order}
    for lbl in fn.order:
        if lbl == fn.entry:
            continue
        strict = dom[lbl] - {lbl}
        if not strict:
            continue
        # immediate dominator = der Dominator in strict mit groesster dom-Menge
        idom = max(strict, key=lambda d: len(dom[d]))
        children[idom].append(lbl)
    return children


def _fresh_name(fn: OptFunc, base: str) -> str:
    used = {p for _, p in fn.params}
    for b in fn.blocks.values():
        used.update(p.lhs for p in b.phis)
        used.update(i.lhs for i in b.insts if i.lhs is not None)
    idx = 0
    while f"%{base}_{idx}" in used:
        idx += 1
    return f"%{base}_{idx}"


# ---------------------------------------------------------------------------
# 3. Die 5 modularen SSA-Optimierungspaesse
# ---------------------------------------------------------------------------

def pass_mem2reg(fn: OptFunc) -> int:
    """Promotet einfache nicht-escapende alloca/store/load-Slots in SSA + Phi."""
    promotable: dict[str, str] = {}  # %slot -> scalar type
    for b in fn.blocks.values():
        for inst in b.insts:
            if inst.op == "alloca" and inst.lhs is not None:
                promotable[inst.lhs] = inst.args[0]
    if not promotable:
        return 0

    # Escape-Check: Slot darf nur als Ziel von store (args[2]) oder Quelle von load (args[0]) dienen
    escaped: set[str] = set()
    for b in fn.blocks.values():
        for phi in b.phis:
            for v, _ in phi.pairs:
                if v in promotable:
                    escaped.add(v)
        for inst in b.insts:
            if inst.op == "store":
                val_ty, val, ptr = inst.args
                if val in promotable:
                    escaped.add(val)
                if ptr in promotable and val_ty != promotable[ptr]:
                    escaped.add(ptr)
            elif inst.op == "load":
                ptr = inst.args[0]
                if ptr in promotable and inst.ty != promotable[ptr]:
                    escaped.add(ptr)
            else:
                for a in inst.args:
                    if a in promotable:
                        escaped.add(a)
        for a in b.term_args:
            if a in promotable:
                escaped.add(a)

    for e in escaped:
        promotable.pop(e, None)
    if not promotable:
        return 0

    preds, _succs, _dom = _compute_cfg(fn)
    # Nicht-schleifenartige / einfache Joins: iteratively compute block_out per slot
    slot_vals_out: dict[str, dict[str, str]] = {lbl: {} for lbl in fn.order}
    # Voranlegen von Phi-Knoten an Bloecken mit >=2 Predecessors, die einen Slot lesen bevor er lokal geschrieben wird
    slot_phis: dict[tuple[str, str], OptPhi] = {}

    def read_slot_before_write(slot: str, lbl: str) -> bool:
        for inst in fn.blocks[lbl].insts:
            if inst.op == "load" and inst.args[0] == slot:
                return True
            if inst.op == "store" and inst.args[2] == slot:
                return False
        return True

    # Konservativ: fuer jeden Block mit >=2 preds, wenn ein Slot irgendwo benutzt wird
    def undef_val(ty: str) -> str:
        if ty == "ptr":
            return "null"
        return _fmt_const(0, ty)

    for slot, sty in sorted(promotable.items()):
        # Pruefe ob Slot in einem Block mit >=2 preds von verschiedenen Werten kommt
        # Iterative RPO-Propagation; bei Bedarf Phi einfuegen
        changed = True
        iters = 0
        while changed and iters < 8:
            changed = False
            iters += 1
            for lbl in fn.order:
                b = fn.blocks[lbl]
                cur: Optional[str] = None
                if lbl == fn.entry:
                    cur = None
                elif len(preds[lbl]) == 1:
                    only_p = next(iter(preds[lbl]))
                    cur = slot_vals_out[only_p].get(slot)
                elif len(preds[lbl]) >= 2:
                    if (lbl, slot) in slot_phis:
                        phi = slot_phis[(lbl, slot)]
                        new_pairs = [(slot_vals_out[p].get(slot, undef_val(sty)), p) for p in sorted(preds[lbl])]
                        if new_pairs != phi.pairs:
                            phi.pairs = new_pairs
                            changed = True
                        cur = phi.lhs
                    else:
                        inc_vals = {slot_vals_out[p].get(slot) for p in preds[lbl]}
                        if len(inc_vals) == 1:
                            cur = next(iter(inc_vals))
                        elif read_slot_before_write(slot, lbl):
                            pname = _fresh_name(fn, f"phi_{slot.lstrip('%').replace('.', '_')}")
                            phi = OptPhi(pname, sty, [(slot_vals_out[p].get(slot, undef_val(sty)), p) for p in sorted(preds[lbl])])
                            b.phis.append(phi)
                            slot_phis[(lbl, slot)] = phi
                            cur = pname
                            changed = True

                for inst in b.insts:
                    if inst.op == "store" and inst.args[2] == slot:
                        cur = inst.args[1]
                    elif inst.op == "load" and inst.args[0] == slot and cur is None:
                        cur = undef_val(sty)
                if cur is not None and slot_vals_out[lbl].get(slot) != cur:
                    slot_vals_out[lbl][slot] = cur
                    changed = True

    # Finale Ersetzung aller loads und Entfernung von alloca/store/load auf promotable Slots
    repl: dict[str, str] = {}
    removed = 0
    for lbl in fn.order:
        b = fn.blocks[lbl]
        cur_map: dict[str, str] = {}
        if len(preds[lbl]) == 1:
            only_p = next(iter(preds[lbl]))
            cur_map.update(slot_vals_out[only_p])
        elif len(preds[lbl]) >= 2:
            for slot in promotable:
                if (lbl, slot) in slot_phis:
                    cur_map[slot] = slot_phis[(lbl, slot)].lhs
                else:
                    inc_vals = {slot_vals_out[p].get(slot) for p in preds[lbl]}
                    if len(inc_vals) == 1:
                        v = next(iter(inc_vals))
                        if v is not None:
                            cur_map[slot] = v
        new_insts: list[OptInst] = []
        for inst in b.insts:
            if inst.op == "alloca" and inst.lhs in promotable:
                removed += 1
                continue
            if inst.op == "store" and inst.args[2] in promotable:
                cur_map[inst.args[2]] = inst.args[1]
                removed += 1
                continue
            if inst.op == "load" and inst.args[0] in promotable:
                val = cur_map.get(inst.args[0], undef_val(inst.ty))
                assert inst.lhs is not None
                repl[inst.lhs] = val
                removed += 1
                continue
            new_insts.append(inst)
        b.insts = new_insts

    _replace_all_uses(fn, repl)
    return removed


def pass_instcombine(fn: OptFunc) -> int:
    """Constant Folding, Identitaeten, Shift-/Mask-Faltung & MBA-Rewrite-Regeln."""
    total_rewrites = 0
    already_replaced: set[str] = set()
    for _ in range(16):
        _, _, dom = _compute_cfg(fn)
        def_map: dict[str, tuple[str, OptInst]] = {}
        for lbl in fn.order:
            for inst in fn.blocks[lbl].insts:
                if inst.lhs is not None:
                    def_map[inst.lhs] = (lbl, inst)

        def get_def(op: str, cur_lbl: str) -> Optional[OptInst]:
            if op not in def_map:
                return None
            dlbl, dinst = def_map[op]
            if dlbl in dom[cur_lbl]:
                return dinst
            return None

        def as_not(op: str, ty: str, cur_lbl: str) -> Optional[str]:
            di = get_def(op, cur_lbl)
            if di is None or di.op != "xor" or di.ty != ty:
                return None
            m = _mask(ty)
            if _parse_int_lit(di.args[1], ty) == m:
                return di.args[0]
            if _parse_int_lit(di.args[0], ty) == m:
                return di.args[1]
            return None

        def as_bin(op: str, kind: str, ty: str, cur_lbl: str) -> Optional[tuple[str, str]]:
            di = get_def(op, cur_lbl)
            if di is None or di.op != kind or di.ty != ty:
                return None
            return di.args[0], di.args[1]

        def as_mul2(op: str, ty: str, cur_lbl: str) -> Optional[str]:
            di = get_def(op, cur_lbl)
            if di is None or di.ty != ty:
                return None
            if di.op == "mul":
                if _parse_int_lit(di.args[1], ty) == 2:
                    return di.args[0]
                if _parse_int_lit(di.args[0], ty) == 2:
                    return di.args[1]
            if di.op == "shl" and _parse_int_lit(di.args[1], ty) == 1:
                return di.args[0]
            if di.op == "add" and di.args[0] == di.args[1]:
                return di.args[0]
            return None

        def same_unord(p1: tuple[str, str], p2: tuple[str, str]) -> bool:
            return p1 == p2 or (p1[0] == p2[1] and p1[1] == p2[0])

        repl: dict[str, str] = {}
        rewrites = 0

        for lbl in fn.order:
            for inst in fn.blocks[lbl].insts:
                if inst.lhs is None or inst.lhs in already_replaced:
                    continue
                op = inst.op
                ty = inst.ty

                # Casts: Constant Folding + trunc(zext(x)) -> x
                if op in ("trunc", "zext"):
                    src_ty, src_v = inst.args
                    cv = _parse_int_lit(src_v, src_ty)
                    if cv is not None:
                        repl[inst.lhs] = _fmt_const(cv, ty)
                        rewrites += 1
                        continue
                    if op == "trunc":
                        di = get_def(src_v, lbl)
                        if di is not None and di.op == "zext" and di.args[0] == ty:
                            repl[inst.lhs] = di.args[1]
                            rewrites += 1
                            continue
                    continue

                if op == "select":
                    c_op, t_v, f_v = inst.args
                    cc = _parse_int_lit(c_op, "i1")
                    if cc is not None:
                        repl[inst.lhs] = t_v if cc else f_v
                        rewrites += 1
                    elif t_v == f_v:
                        repl[inst.lhs] = t_v
                        rewrites += 1
                    continue

                if op.startswith("icmp_"):
                    pred = op[5:]
                    ity, a, b = inst.args
                    ca = _parse_int_lit(a, ity)
                    cb = _parse_int_lit(b, ity)
                    if ca is not None and cb is not None:
                        if pred == "eq":
                            res = ca == cb
                        elif pred == "ne":
                            res = ca != cb
                        elif pred == "ult":
                            res = ca < cb
                        elif pred == "ule":
                            res = ca <= cb
                        elif pred == "ugt":
                            res = ca > cb
                        else:
                            res = ca >= cb
                        repl[inst.lhs] = "true" if res else "false"
                        rewrites += 1
                        continue
                    if a == b and pred in ("eq", "ne", "ult", "ule", "ugt", "uge"):
                        repl[inst.lhs] = "true" if pred in ("eq", "ule", "uge") else "false"
                        rewrites += 1
                        continue
                    # Opaque quadratic residue: ((x * x) & 3) != 2 -> true
                    if pred in ("eq", "ne") and ity in ("i32", "i64"):
                        for x_cand, c_cand in ((a, b), (b, a)):
                            if _parse_int_lit(c_cand, ity) == 2:
                                pand = as_bin(x_cand, "and", ity, lbl)
                                if pand:
                                    for m_cand, mask_cand in ((pand[0], pand[1]), (pand[1], pand[0])):
                                        if _parse_int_lit(mask_cand, ity) == 3:
                                            pmul = as_bin(m_cand, "mul", ity, lbl)
                                            if pmul and pmul[0] == pmul[1]:
                                                repl[inst.lhs] = "false" if pred == "eq" else "true"
                                                rewrites += 1
                                                break
                    continue

                if op not in ("add", "sub", "mul", "xor", "and", "or", "shl", "lshr"):
                    continue

                a, b = inst.args
                ca = _parse_int_lit(a, ty)
                cb = _parse_int_lit(b, ty)
                m = _mask(ty)
                bits = TY_BITS[ty]

                # 1) Constant Folding
                if ca is not None and cb is not None:
                    if op == "add":
                        rv = (ca + cb) & m
                    elif op == "sub":
                        rv = (ca - cb) & m
                    elif op == "mul":
                        rv = (ca * cb) & m
                    elif op == "xor":
                        rv = (ca ^ cb) & m
                    elif op == "and":
                        rv = (ca & cb) & m
                    elif op == "or":
                        rv = (ca | cb) & m
                    elif op == "shl":
                        rv = (ca << (cb & (bits - 1))) & m
                    else:
                        rv = (ca >> (cb & (bits - 1))) & m
                    repl[inst.lhs] = _fmt_const(rv, ty)
                    rewrites += 1
                    continue

                # 2) Identitaeten + Konstanten-Reassoziation
                if op == "add":
                    if cb == 0:
                        repl[inst.lhs] = a
                        rewrites += 1
                        continue
                    if ca == 0:
                        repl[inst.lhs] = b
                        rewrites += 1
                        continue
                    if as_not(a, ty, lbl) == b or as_not(b, ty, lbl) == a:
                        repl[inst.lhs] = _fmt_const(m, ty)
                        rewrites += 1
                        continue
                    # (x + c1) + c2 -> x + (c1 + c2)
                    if cb is not None:
                        pa = as_bin(a, "add", ty, lbl)
                        if pa and _parse_int_lit(pa[1], ty) is not None:
                            inst.args = (pa[0], _fmt_const(_parse_int_lit(pa[1], ty) + cb, ty))  # type: ignore[operator]
                            rewrites += 1
                            continue
                    # MBA: (x & y) + (x | y) -> x + y
                    for f, s in ((a, b), (b, a)):
                        pa = as_bin(f, "and", ty, lbl)
                        po = as_bin(s, "or", ty, lbl)
                        if pa and po and same_unord(pa, po):
                            inst.op = "add"
                            inst.args = (pa[0], pa[1])
                            rewrites += 1
                            break
                    else:
                        # MBA: (x ^ y) + 2*(x & y) -> x + y
                        for f, s in ((a, b), (b, a)):
                            px = as_bin(f, "xor", ty, lbl)
                            m2 = as_mul2(s, ty, lbl)
                            pa = as_bin(m2, "and", ty, lbl) if m2 else None
                            if px and pa and same_unord(px, pa):
                                inst.op = "add"
                                inst.args = (px[0], px[1])
                                rewrites += 1
                                break
                        else:
                            # MBA: (x & ~y) + y -> x | y
                            for f, s in ((a, b), (b, a)):
                                pa = as_bin(f, "and", ty, lbl)
                                if pa:
                                    if as_not(pa[1], ty, lbl) == s:
                                        inst.op = "or"
                                        inst.args = (pa[0], s)
                                        rewrites += 1
                                        break
                                    if as_not(pa[0], ty, lbl) == s:
                                        inst.op = "or"
                                        inst.args = (pa[1], s)
                                        rewrites += 1
                                        break
                                # MBA: x + (~y + 1) -> x - y
                                p_add = as_bin(s, "add", ty, lbl)
                                if p_add:
                                    for t1, t2 in ((p_add[0], p_add[1]), (p_add[1], p_add[0])):
                                        if _parse_int_lit(t2, ty) == 1:
                                            ny = as_not(t1, ty, lbl)
                                            if ny is not None:
                                                inst.op = "sub"
                                                inst.args = (f, ny)
                                                rewrites += 1
                                                break
                                    if inst.op == "sub":
                                        break
                    continue

                if op == "sub":
                    if cb == 0:
                        repl[inst.lhs] = a
                        rewrites += 1
                        continue
                    if a == b:
                        repl[inst.lhs] = _fmt_const(0, ty)
                        rewrites += 1
                        continue
                    # MBA: (x | y) - (x & y) -> x ^ y
                    po = as_bin(a, "or", ty, lbl)
                    pa = as_bin(b, "and", ty, lbl)
                    if po and pa and same_unord(po, pa):
                        inst.op = "xor"
                        inst.args = (po[0], po[1])
                        rewrites += 1
                        continue
                    # MBA: (x + y) - 2*(x & y) -> x ^ y
                    padd = as_bin(a, "add", ty, lbl)
                    m2 = as_mul2(b, ty, lbl)
                    pa2 = as_bin(m2, "and", ty, lbl) if m2 else None
                    if padd and pa2 and same_unord(padd, pa2):
                        inst.op = "xor"
                        inst.args = (padd[0], padd[1])
                        rewrites += 1
                        continue
                    continue

                if op == "mul":
                    if cb == 0 or ca == 0:
                        repl[inst.lhs] = _fmt_const(0, ty)
                        rewrites += 1
                        continue
                    if cb == 1:
                        repl[inst.lhs] = a
                        rewrites += 1
                        continue
                    if ca == 1:
                        repl[inst.lhs] = b
                        rewrites += 1
                        continue
                    continue

                if op == "xor":
                    if cb == 0:
                        repl[inst.lhs] = a
                        rewrites += 1
                        continue
                    if ca == 0:
                        repl[inst.lhs] = b
                        rewrites += 1
                        continue
                    if a == b:
                        repl[inst.lhs] = _fmt_const(0, ty)
                        rewrites += 1
                        continue
                    # ~~x -> x
                    if cb == m:
                        na = as_not(a, ty, lbl)
                        if na is not None:
                            repl[inst.lhs] = na
                            rewrites += 1
                            continue
                        # De Morgan: ~(~x | ~y) -> x & y, ~(~x & ~y) -> x | y
                        p_or = as_bin(a, "or", ty, lbl)
                        if p_or:
                            nx, ny = as_not(p_or[0], ty, lbl), as_not(p_or[1], ty, lbl)
                            if nx is not None and ny is not None:
                                inst.op = "and"
                                inst.args = (nx, ny)
                                rewrites += 1
                                continue
                        p_and = as_bin(a, "and", ty, lbl)
                        if p_and:
                            nx, ny = as_not(p_and[0], ty, lbl), as_not(p_and[1], ty, lbl)
                            if nx is not None and ny is not None:
                                inst.op = "or"
                                inst.args = (nx, ny)
                                rewrites += 1
                                continue
                    if as_not(a, ty, lbl) == b or as_not(b, ty, lbl) == a:
                        repl[inst.lhs] = _fmt_const(m, ty)
                        rewrites += 1
                        continue
                    # (x ^ c1) ^ c2 -> x ^ (c1 ^ c2)
                    if cb is not None:
                        px = as_bin(a, "xor", ty, lbl)
                        if px and _parse_int_lit(px[1], ty) is not None:
                            inst.args = (px[0], _fmt_const(_parse_int_lit(px[1], ty) ^ cb, ty))  # type: ignore[operator]
                            rewrites += 1
                            continue
                    # MBA: x ^ (~x & y) -> x | y
                    for f, s in ((a, b), (b, a)):
                        pa = as_bin(s, "and", ty, lbl)
                        if pa:
                            if as_not(pa[0], ty, lbl) == f:
                                inst.op = "or"
                                inst.args = (f, pa[1])
                                rewrites += 1
                                break
                            if as_not(pa[1], ty, lbl) == f:
                                inst.op = "or"
                                inst.args = (f, pa[0])
                                rewrites += 1
                                break
                    continue

                if op == "and":
                    if cb == 0 or ca == 0:
                        repl[inst.lhs] = _fmt_const(0, ty)
                        rewrites += 1
                        continue
                    if cb == m:
                        repl[inst.lhs] = a
                        rewrites += 1
                        continue
                    if ca == m:
                        repl[inst.lhs] = b
                        rewrites += 1
                        continue
                    if a == b:
                        repl[inst.lhs] = a
                        rewrites += 1
                        continue
                    if as_not(a, ty, lbl) == b or as_not(b, ty, lbl) == a:
                        repl[inst.lhs] = _fmt_const(0, ty)
                        rewrites += 1
                        continue
                    # Mask-Faltung: (x & m1) & m2 -> x & (m1 & m2)
                    if cb is not None:
                        pa = as_bin(a, "and", ty, lbl)
                        if pa and _parse_int_lit(pa[1], ty) is not None:
                            inst.args = (pa[0], _fmt_const(_parse_int_lit(pa[1], ty) & cb, ty))  # type: ignore[operator]
                            rewrites += 1
                            continue
                    # Opaque Parity: (x * (x + 1)) & 1 -> 0
                    for f, s in ((a, b), (b, a)):
                        if _parse_int_lit(s, ty) == 1:
                            pm = as_bin(f, "mul", ty, lbl)
                            if pm:
                                for x0, xp in ((pm[0], pm[1]), (pm[1], pm[0])):
                                    padd = as_bin(xp, "add", ty, lbl)
                                    if padd and (
                                        (padd[0] == x0 and _parse_int_lit(padd[1], ty) == 1)
                                        or (padd[1] == x0 and _parse_int_lit(padd[0], ty) == 1)
                                    ):
                                        repl[inst.lhs] = _fmt_const(0, ty)
                                        rewrites += 1
                                        break
                    # MBA: (x | y) & ~(x & y) -> x ^ y
                    if inst.lhs not in repl:
                        for f, s in ((a, b), (b, a)):
                            po = as_bin(f, "or", ty, lbl)
                            ns = as_not(s, ty, lbl)
                            pa = as_bin(ns, "and", ty, lbl) if ns else None
                            if po and pa and same_unord(po, pa):
                                inst.op = "xor"
                                inst.args = (po[0], po[1])
                                rewrites += 1
                                break
                    continue

                if op == "or":
                    if cb == m or ca == m:
                        repl[inst.lhs] = _fmt_const(m, ty)
                        rewrites += 1
                        continue
                    if cb == 0:
                        repl[inst.lhs] = a
                        rewrites += 1
                        continue
                    if ca == 0:
                        repl[inst.lhs] = b
                        rewrites += 1
                        continue
                    if a == b:
                        repl[inst.lhs] = a
                        rewrites += 1
                        continue
                    if as_not(a, ty, lbl) == b or as_not(b, ty, lbl) == a:
                        repl[inst.lhs] = _fmt_const(m, ty)
                        rewrites += 1
                        continue
                    if cb is not None:
                        po = as_bin(a, "or", ty, lbl)
                        if po and _parse_int_lit(po[1], ty) is not None:
                            inst.args = (po[0], _fmt_const(_parse_int_lit(po[1], ty) | cb, ty))  # type: ignore[operator]
                            rewrites += 1
                            continue
                    # MBA: (x & ~y) | (~x & y) -> x ^ y
                    pa1 = as_bin(a, "and", ty, lbl)
                    pa2 = as_bin(b, "and", ty, lbl)
                    if pa1 and pa2:
                        x1, y1 = pa1
                        x2, y2 = pa2
                        n_x1, n_y1 = as_not(x1, ty, lbl), as_not(y1, ty, lbl)
                        n_x2, n_y2 = as_not(x2, ty, lbl), as_not(y2, ty, lbl)
                        if (n_x1 == x2 and n_y2 == y1) or (n_y1 == y2 and n_x2 == x1):
                            inst.op = "xor"
                            inst.args = (n_x1 or x1, n_y1 or y1)
                            rewrites += 1
                            continue
                        if (n_x1 == y2 and n_x2 == y1) or (n_y1 == x2 and n_y2 == x1):
                            inst.op = "xor"
                            inst.args = (n_x1 or x1, n_y1 or y1)
                            rewrites += 1
                            continue
                    continue

                if op in ("shl", "lshr"):
                    if cb is not None:
                        amt = cb & (bits - 1)
                        if amt == 0:
                            repl[inst.lhs] = a
                            rewrites += 1
                            continue
                        ps = as_bin(a, op, ty, lbl)
                        if ps and _parse_int_lit(ps[1], ty) is not None:
                            tot = (_parse_int_lit(ps[1], ty) & (bits - 1)) + amt  # type: ignore[operator]
                            if tot >= bits:
                                repl[inst.lhs] = _fmt_const(0, ty)
                            else:
                                inst.args = (ps[0], _fmt_const(tot, ty))
                            rewrites += 1
                            continue
                    continue

        if repl:
            used_ch = _replace_all_uses(fn, repl)
            already_replaced.update(repl.keys())
        else:
            used_ch = 0
        inplace_rewrites = rewrites - len(repl)
        total_rewrites += used_ch + inplace_rewrites
        if used_ch == 0 and inplace_rewrites == 0:
            break
    return total_rewrites


def pass_gvn(fn: OptFunc) -> int:
    """Dominator-basiertes Global Value Numbering (CSE)."""
    _, _, dom = _compute_cfg(fn)
    children = _dom_tree_children(fn, dom)
    repl: dict[str, str] = {}
    removed = 0

    def walk(lbl: str, table: dict[tuple, str]) -> None:
        nonlocal removed
        local_tbl = dict(table)
        b = fn.blocks[lbl]
        new_phis: list[OptPhi] = []
        for phi in b.phis:
            vals = {v for v, _ in phi.pairs if v != phi.lhs}
            if len(vals) == 1:
                repl[phi.lhs] = next(iter(vals))
                removed += 1
                continue
            new_phis.append(phi)
        b.phis = new_phis

        new_insts: list[OptInst] = []
        for inst in b.insts:
            if inst.lhs is None or inst.op in ("alloca", "store", "load"):
                new_insts.append(inst)
                continue
            args = tuple(repl.get(a, a) for a in inst.args)
            inst.args = args
            if inst.op in COMM_BIN_OPS:
                canon_args: tuple[str, ...] = tuple(sorted(args))
            elif inst.op in COMM_ICMP_OPS:
                canon_args = (args[0],) + tuple(sorted(args[1:]))
            else:
                canon_args = args
            key = (inst.op, inst.ty, canon_args)
            if key in local_tbl:
                repl[inst.lhs] = local_tbl[key]
                removed += 1
                continue
            local_tbl[key] = inst.lhs
            new_insts.append(inst)
        b.insts = new_insts

        for child in children[lbl]:
            walk(child, local_tbl)

    walk(fn.entry, {})
    _replace_all_uses(fn, repl)
    return removed


def pass_dce(fn: OptFunc) -> int:
    """Eliminiert iterativ alle unbenutzten nebenwirkungsfreien Instruktionen & Phis."""
    removed = 0
    while True:
        uses = _use_counts(fn)
        step_rem = 0
        for b in fn.blocks.values():
            new_phis = []
            for phi in b.phis:
                if uses.get(phi.lhs, 0) == 0:
                    step_rem += 1
                else:
                    new_phis.append(phi)
            b.phis = new_phis
            new_insts = []
            for inst in b.insts:
                if inst.op != "store" and inst.lhs is not None and uses.get(inst.lhs, 0) == 0:
                    step_rem += 1
                else:
                    new_insts.append(inst)
            b.insts = new_insts
        removed += step_rem
        if step_rem == 0:
            break
    return removed


def pass_simplifycfg(fn: OptFunc) -> int:
    """Faltet konstante Branches, entfernt tote Bloecke, triviale Phis & Fallthrough-Joins."""
    total_changes = 0
    while True:
        changes = 0
        # 1) Konstante br i1 & identische Ziele
        for lbl in list(fn.order):
            b = fn.blocks[lbl]
            if b.term_op == "br_cond":
                cond, t_lbl, f_lbl = b.term_args
                cval = _parse_int_lit(cond, "i1")
                if t_lbl == f_lbl:
                    b.term_op = "br_uncond"
                    b.term_args = (t_lbl,)
                    changes += 1
                elif cval is not None:
                    keep, drop = (t_lbl, f_lbl) if cval else (f_lbl, t_lbl)
                    b.term_op = "br_uncond"
                    b.term_args = (keep,)
                    # Entferne lbl aus Phis in drop (falls lbl kein anderes Ziel in drop hat)
                    for phi in fn.blocks[drop].phis:
                        phi.pairs = [(v, p) for v, p in phi.pairs if p != lbl]
                    changes += 1

        # 2) Unerreichbare Bloecke entfernen
        _, succs, _ = _compute_cfg(fn)
        reach: set[str] = set()
        stack = [fn.entry]
        while stack:
            cur = stack.pop()
            if cur in reach:
                continue
            reach.add(cur)
            for s in succs[cur]:
                if s not in reach:
                    stack.append(s)
        dead = [lbl for lbl in fn.order if lbl not in reach]
        if dead:
            dead_set = set(dead)
            fn.order = [lbl for lbl in fn.order if lbl in reach]
            for d in dead:
                fn.blocks.pop(d, None)
            for b in fn.blocks.values():
                for phi in b.phis:
                    phi.pairs = [(v, p) for v, p in phi.pairs if p not in dead_set]
            changes += len(dead)

        # 3) Triviale Phis aufloesen
        repl: dict[str, str] = {}
        for b in fn.blocks.values():
            new_phis = []
            for phi in b.phis:
                uniq = {v for v, _ in phi.pairs if v != phi.lhs}
                if len(uniq) == 1:
                    repl[phi.lhs] = next(iter(uniq))
                    changes += 1
                elif len(phi.pairs) == 0:
                    changes += 1
                else:
                    new_phis.append(phi)
            b.phis = new_phis
        if repl:
            _replace_all_uses(fn, repl)

        # 4) Leere Trampolin-Bloecke ueberbruecken (wenn eindeutig & konfliktfrei)
        preds, _, _ = _compute_cfg(fn)
        for lbl in list(fn.order):
            if lbl == fn.entry or lbl not in fn.blocks:
                continue
            b = fn.blocks[lbl]
            if not b.phis and not b.insts and b.term_op == "br_uncond":
                tgt = b.term_args[0]
                if tgt == lbl or tgt not in fn.blocks:
                    continue
                b_preds = list(preds[lbl])
                if not b_preds:
                    continue
                tgt_blk = fn.blocks[tgt]
                existing_tgt_preds = preds[tgt]
                if any(p in existing_tgt_preds or p == tgt for p in b_preds):
                    continue
                # Umleiten aller Vorgaenger p -> lbl auf p -> tgt
                for p in b_preds:
                    pb = fn.blocks[p]
                    if pb.term_op == "br_uncond" and pb.term_args[0] == lbl:
                        pb.term_args = (tgt,)
                    elif pb.term_op == "br_cond":
                        c, tl, fl = pb.term_args
                        pb.term_args = (c, tgt if tl == lbl else tl, tgt if fl == lbl else fl)
                for phi in tgt_blk.phis:
                    new_pairs: list[tuple[str, str]] = []
                    for v, p in phi.pairs:
                        if p == lbl:
                            for bp in b_preds:
                                new_pairs.append((v, bp))
                        else:
                            new_pairs.append((v, p))
                    phi.pairs = new_pairs
                changes += 1
                break

        # 5) Fallthrough-Block-Merge: A -> B mit preds[B] == {A}
        preds, _, _ = _compute_cfg(fn)
        for lbl in list(fn.order):
            if lbl not in fn.blocks:
                continue
            b = fn.blocks[lbl]
            if b.term_op != "br_uncond":
                continue
            tgt = b.term_args[0]
            if tgt == lbl or tgt == fn.entry or tgt not in fn.blocks:
                continue
            if preds[tgt] == {lbl} and not fn.blocks[tgt].phis:
                tb = fn.blocks[tgt]
                b.insts.extend(tb.insts)
                b.term_op = tb.term_op
                b.term_ty = tb.term_ty
                b.term_args = tb.term_args
                # Redirect Phi-Eintraege die tgt als Vorgaenger nennen auf lbl
                for other in fn.blocks.values():
                    for phi in other.phis:
                        phi.pairs = [(v, lbl if p == tgt else p) for v, p in phi.pairs]
                fn.blocks.pop(tgt, None)
                fn.order = [x for x in fn.order if x != tgt]
                changes += 1
                break

        total_changes += changes
        if changes == 0:
            break
    return total_changes


PASS_REGISTRY: dict[str, Callable[[OptFunc], int]] = {
    "mem2reg": pass_mem2reg,
    "instcombine": pass_instcombine,
    "gvn": pass_gvn,
    "dce": pass_dce,
    "simplifycfg": pass_simplifycfg,
}


def run_pipeline(
    ir_text: str,
    passes: tuple[str, ...] = ALL_PASSES,
    validate_each: bool = True,
) -> tuple[OptFunc, str, list[dict[str, Any]]]:
    fn = parse_opt_ir(ir_text)
    if validate_each:
        validate_opt_ssa(fn)
    stats: list[dict[str, Any]] = []
    for pname in passes:
        if pname not in PASS_REGISTRY:
            raise ValueError(f"Unbekannter Pass: {pname!r} (erlaubt: {ALL_PASSES})")
        insts_before = fn.inst_count()
        blocks_before = len(fn.blocks)
        actions = PASS_REGISTRY[pname](fn)
        if validate_each:
            validate_opt_ssa(fn)
        insts_after = fn.inst_count()
        blocks_after = len(fn.blocks)
        stats.append(
            {
                "pass": pname,
                "actions": actions,
                "insts_before": insts_before,
                "insts_after": insts_after,
                "inst_delta": insts_after - insts_before,
                "blocks_before": blocks_before,
                "blocks_after": blocks_after,
                "block_delta": blocks_after - blocks_before,
            }
        )
    out_text = emit_opt_ir(
        fn,
        header_comments=[f"Optimiert von re_lab/ssa_mba_optimizer.py (Passes: {','.join(passes)})"],
    )
    return fn, out_text, stats


# ---------------------------------------------------------------------------
# 4. Drei selbst enthaltene Demo-Fixtures (unoptimiert + obfuskiert)
# ---------------------------------------------------------------------------

DEMO_FIXTURES: dict[str, str] = {
    "fixture_mba_alloca_salat": """\
define i32 @fixture_mba_alloca_salat(i32 %a, i32 %b, i32 %c) {
entry:
  %sa = alloca i32
  %sb = alloca i32
  %sc = alloca i32
  store i32 %a, ptr %sa
  store i32 %b, ptr %sb
  store i32 %c, ptr %sc
  %xa = load i32, ptr %sa
  %xb = load i32, ptr %sb
  %xc = load i32, ptr %sc
  %or1 = or i32 %xa, %xb
  %and1 = and i32 %xa, %xb
  %mba_xor = sub i32 %or1, %and1
  %xor2 = xor i32 %mba_xor, %xc
  %and2 = and i32 %mba_xor, %xc
  %two_and = mul i32 %and2, 2
  %mba_add = add i32 %xor2, %two_and
  %na = xor i32 %xa, 4294967295
  %nb = xor i32 %mba_add, 4294967295
  %nor = or i32 %na, %nb
  %dm_and = xor i32 %nor, 4294967295
  %dup_or = or i32 %na, %nb
  %dup_and = xor i32 %dup_or, 4294967295
  %cse_chk = xor i32 %dm_and, %dup_and
  %dead1 = add i32 %xa, 12345
  br i1 true, label %live, label %dead_blk
dead_blk:
  %bogus = xor i32 %dead1, 3735928559
  ret i32 %bogus
live:
  %out = xor i32 %dm_and, %cse_chk
  ret i32 %out
}
""",
    "fixture_opaque_diamond": """\
define i32 @fixture_opaque_diamond(i32 %x, i32 %y) {
entry:
  %acc = alloca i32
  %xp1 = add i32 %x, 1
  %prod = mul i32 %x, %xp1
  %par = and i32 %prod, 1
  %opq = icmp eq i32 %par, 0
  br i1 %opq, label %real_blk, label %fake_blk
real_blk:
  %ny = xor i32 %y, 4294967295
  %t1 = and i32 %x, %ny
  %mba_or = add i32 %t1, %y
  %t2 = and i32 %x, %ny
  %mba_or_dup = add i32 %t2, %y
  %z = and i32 %mba_or, %mba_or_dup
  store i32 %z, ptr %acc
  br label %exit
fake_blk:
  %bad = mul i32 %x, 3405691582
  store i32 %bad, ptr %acc
  br label %exit
exit:
  %res = load i32, ptr %acc
  ret i32 %res
}
""",
    "fixture_branch_mba_cse": """\
define i32 @fixture_branch_mba_cse(i32 %a, i32 %b, i32 %flag) {
entry:
  %res = alloca i32
  %cond = icmp eq i32 %flag, 0
  br i1 %cond, label %then_blk, label %else_blk
then_blk:
  %sum = add i32 %a, %b
  %ab = and i32 %a, %b
  %ab2 = shl i32 %ab, 1
  %x_mba = sub i32 %sum, %ab2
  %dead_t = or i32 %a, 4294967295
  store i32 %x_mba, ptr %res
  br label %join
else_blk:
  %na = xor i32 %a, 4294967295
  %nab = and i32 %na, %b
  %o_mba = xor i32 %a, %nab
  %nab_dup = and i32 %na, %b
  %dead_e = xor i32 %nab, %nab_dup
  store i32 %o_mba, ptr %res
  br label %join
join:
  %final = load i32, ptr %res
  ret i32 %final
}
""",
}


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Mini-LLVM-opt SSA-Pass-Pipeline")
    ap.add_argument("--in", dest="in_path", type=Path, default=None)
    ap.add_argument("--out", dest="out_path", type=Path, default=None)
    ap.add_argument("--passes", default=",".join(ALL_PASSES))
    ap.add_argument("--demo", action="store_true")
    ap.add_argument("--all-out", action="store_true")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    passes = tuple(p.strip() for p in args.passes.split(",") if p.strip())

    if args.demo:
        rows = []
        for fname, src in DEMO_FIXTURES.items():
            before_fn = parse_opt_ir(src)
            after_fn, opt_ir, pstats = run_pipeline(src, passes=passes, validate_each=True)
            rows.append(
                {
                    "fixture": fname,
                    "insts_before": before_fn.inst_count(),
                    "insts_after": after_fn.inst_count(),
                    "blocks_before": len(before_fn.blocks),
                    "blocks_after": len(after_fn.blocks),
                    "passes": pstats,
                    "optimized_ir": opt_ir,
                }
            )
        if args.json:
            print(json.dumps(rows, indent=2, ensure_ascii=False))
        else:
            for r in rows:
                print(
                    f"[+] {r['fixture']}: {r['insts_before']} -> {r['insts_after']} insts, "
                    f"{r['blocks_before']} -> {r['blocks_after']} blocks"
                )
                for ps in r["passes"]:
                    print(
                        f"    - {ps['pass']:<12s}: actions={ps['actions']:2d} | "
                        f"insts {ps['insts_before']:2d}->{ps['insts_after']:2d} ({ps['inst_delta']:+d}) | "
                        f"blk {ps['blocks_before']}->{ps['blocks_after']} ({ps['block_delta']:+d})"
                    )
        return 0

    if args.all_out:
        rows = []
        for ll in sorted(OUT_DIR.glob("*.ll")):
            src = ll.read_text(encoding="utf-8")
            b_fn = parse_opt_ir(src)
            a_fn, opt_ir, pstats = run_pipeline(src, passes=passes, validate_each=True)
            a2_fn, opt_ir2, _ = run_pipeline(opt_ir, passes=passes, validate_each=True)
            rows.append(
                {
                    "file": ll.name,
                    "insts_before": b_fn.inst_count(),
                    "insts_after": a_fn.inst_count(),
                    "blocks_before": len(b_fn.blocks),
                    "blocks_after": len(a_fn.blocks),
                    "idempotent": (opt_ir == opt_ir2 and a_fn.inst_count() == a2_fn.inst_count()),
                    "no_regression": (a_fn.inst_count() <= b_fn.inst_count() and len(a_fn.blocks) <= len(b_fn.blocks)),
                    "passes": pstats,
                }
            )
        if args.json:
            print(json.dumps(rows, indent=2, ensure_ascii=False))
        else:
            for r in rows:
                print(
                    f"[+] {r['file']:<30s}: {r['insts_before']:3d}->{r['insts_after']:3d} insts, "
                    f"{r['blocks_before']}->{r['blocks_after']} blk | idem={r['idempotent']} noreg={r['no_regression']}"
                )
        return 0 if all(r["idempotent"] and r["no_regression"] for r in rows) else 1

    if args.in_path is None:
        ap.error("Bitte --in <file.ll>, --demo oder --all-out angeben.")

    src = args.in_path.read_text(encoding="utf-8")
    b_fn = parse_opt_ir(src)
    a_fn, opt_ir, pstats = run_pipeline(src, passes=passes, validate_each=True)
    if args.out_path is not None:
        args.out_path.parent.mkdir(parents=True, exist_ok=True)
        args.out_path.write_text(opt_ir, encoding="utf-8")
    if args.json:
        print(
            json.dumps(
                {
                    "input": str(args.in_path),
                    "output": str(args.out_path) if args.out_path else None,
                    "function": a_fn.name,
                    "insts_before": b_fn.inst_count(),
                    "insts_after": a_fn.inst_count(),
                    "blocks_before": len(b_fn.blocks),
                    "blocks_after": len(a_fn.blocks),
                    "passes": pstats,
                },
                indent=2,
                ensure_ascii=False,
            )
        )
    elif args.out_path is None:
        print(opt_ir, end="")
    else:
        print(f"[+] {a_fn.name}: {b_fn.inst_count()}->{a_fn.inst_count()} insts -> {args.out_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
