#!/usr/bin/env python3
"""Allgemeiner SSA-LLVM-IR (.ll) -> Strukturierter C11-Decompiler (Python-3-Stdlib).

Parst typisiertes SSA-LLVM-IR (i1/i8/i32/i64/i128/ptr, phi, select, icmp,
getelementptr i8, load i8, @llvm.fshl.i32/i64, Branches und Back-Edge-Schleifen)
und rekonstruiert sauberes, mit `gcc -std=c11 -Wall -Wextra -Werror -c`
kompilierbares C11:
  - if / else if / else fuer Verzweigungen & phi-Merges
  - Early-Return-Guards fuer direkte Return-/Trampolin-Bloecke
  - echte while-Schleifen fuer Back-Edge-Loop-Header (mit parallelen Phi-Updates)
  - rotl32/rotl64-Hilfsfunktionen fuer @llvm.fshl.i32/i64
  - unsigned __int128 (u128_t) fuer i128-Arithmetik
  - optionales Single-Use-Expression-Inlining (--inline)

Verwendung:
  python3 -B re_lab/ir_to_c_decompiler.py --in re_lab/out/fn02_hash_hwid_param.ll --inline
  python3 -B re_lab/ir_to_c_decompiler.py --all --out-dir re_lab/out --inline
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import re
import sys
from typing import Optional

LAB_DIR = Path(__file__).resolve().parent
OUT_DIR = LAB_DIR / "out"

TY_BITS: dict[str, int] = {"i1": 1, "i8": 8, "i32": 32, "i64": 64, "i128": 128}
C_TYPE_MAP: dict[str, str] = {
    "i1": "bool",
    "i8": "uint8_t",
    "i32": "uint32_t",
    "i64": "uint64_t",
    "i128": "u128_t",
    "ptr": "const uint8_t *",
}

# Operator-Praezedenz (wie C, hoeher = bindet staerker)
PREC_ATOM = 100
PREC_POSTFIX = 95
PREC_UNARY = 90
PREC_MUL = 80
PREC_ADD = 70
PREC_SHIFT = 60
PREC_REL = 50
PREC_EQ = 40
PREC_BAND = 35
PREC_BXOR = 30
PREC_BOR = 25
PREC_TERNARY = 15

BIN_C_OP: dict[str, tuple[str, int]] = {
    "mul": ("*", PREC_MUL),
    "add": ("+", PREC_ADD),
    "sub": ("-", PREC_ADD),
    "shl": ("<<", PREC_SHIFT),
    "lshr": (">>", PREC_SHIFT),
    "and": ("&", PREC_BAND),
    "xor": ("^", PREC_BXOR),
    "or": ("|", PREC_BOR),
}

ICMP_C_OP: dict[str, tuple[str, int]] = {
    "eq": ("==", PREC_EQ),
    "ne": ("!=", PREC_EQ),
    "ult": ("<", PREC_REL),
    "ule": ("<=", PREC_REL),
    "ugt": (">", PREC_REL),
    "uge": (">=", PREC_REL),
}

NEG_ICMP: dict[str, str] = {
    "eq": "ne",
    "ne": "eq",
    "ult": "uge",
    "ule": "ugt",
    "ugt": "ule",
    "uge": "ult",
}


# ---------------------------------------------------------------------------
# 1. Allgemeiner SSA-LLVM-IR-Parser
# ---------------------------------------------------------------------------

@dataclass
class IrInst:
    lhs: str
    ty: str
    op: str
    args: tuple[str, ...]


@dataclass
class IrPhi:
    lhs: str
    ty: str
    pairs: list[tuple[str, str]]  # (val, pred_label)


@dataclass
class IrBlock:
    label: str
    phis: list[IrPhi]
    insts: list[IrInst]
    term_op: str  # "br_uncond" | "br_cond" | "ret"
    term_ty: str
    term_args: tuple[str, ...]


@dataclass
class IrFunc:
    name: str
    ret_ty: str
    params: list[tuple[str, str]]  # (ty, %name)
    blocks: dict[str, IrBlock]
    order: list[str]
    comments: list[str]

    @property
    def entry(self) -> str:
        return self.order[0]


DEF_RE = re.compile(r"^define\s+(i1|i8|i32|i64|i128)\s+@([A-Za-z_][A-Za-z0-9_]*)\(([^)]*)\)\s*\{$")
LBL_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_.]*):$")
PHI_RE = re.compile(r"^(%[A-Za-z0-9_.]+)\s*=\s*phi\s+(i1|i8|i32|i64|i128|ptr)\s+(.+)$")
PHI_PAIR_RE = re.compile(r"\[\s*(%[A-Za-z0-9_.]+|-?\d+|null)\s*,\s*%([A-Za-z0-9_.]+)\s*\]")
BIN_RE = re.compile(
    r"^(%[A-Za-z0-9_.]+)\s*=\s*(add|sub|mul|xor|and|or|shl|lshr)\s+(i8|i32|i64|i128)\s+"
    r"(%[A-Za-z0-9_.]+|-?\d+),\s*(%[A-Za-z0-9_.]+|-?\d+)$"
)
CAST_RE = re.compile(
    r"^(%[A-Za-z0-9_.]+)\s*=\s*(trunc|zext)\s+(i1|i8|i32|i64|i128)\s+"
    r"(%[A-Za-z0-9_.]+|-?\d+)\s+to\s+(i1|i8|i32|i64|i128)$"
)
SEL_RE = re.compile(
    r"^(%[A-Za-z0-9_.]+)\s*=\s*select\s+i1\s+(%[A-Za-z0-9_.]+|-?\d+),\s+"
    r"(i8|i32|i64|i128)\s+(%[A-Za-z0-9_.]+|-?\d+),\s+\3\s+(%[A-Za-z0-9_.]+|-?\d+)$"
)
ICMP_RE = re.compile(
    r"^(%[A-Za-z0-9_.]+)\s*=\s*icmp\s+(eq|ne|ult|ule|ugt|uge)\s+(i8|i32|i64|i128|ptr)\s+"
    r"(%[A-Za-z0-9_.]+|-?\d+|null),\s*(%[A-Za-z0-9_.]+|-?\d+|null)$"
)
GEP_RE = re.compile(
    r"^(%[A-Za-z0-9_.]+)\s*=\s*getelementptr\s+i8,\s*ptr\s+(%[A-Za-z0-9_.]+|null),\s*"
    r"i64\s+(%[A-Za-z0-9_.]+|-?\d+)$"
)
LOAD_RE = re.compile(r"^(%[A-Za-z0-9_.]+)\s*=\s*load\s+i8,\s*ptr\s+(%[A-Za-z0-9_.]+)$")
FSHL_RE = re.compile(
    r"^(%[A-Za-z0-9_.]+)\s*=\s*call\s+(i32|i64)\s+@llvm\.fshl\.\2\("
    r"\2\s+(%[A-Za-z0-9_.]+|-?\d+),\s*\2\s+(%[A-Za-z0-9_.]+|-?\d+),\s*\2\s+(%[A-Za-z0-9_.]+|-?\d+)\)$"
)
BR_U_RE = re.compile(r"^br\s+label\s+%([A-Za-z0-9_.]+)$")
BR_C_RE = re.compile(
    r"^br\s+i1\s+(%[A-Za-z0-9_.]+|-?\d+),\s*label\s+%([A-Za-z0-9_.]+),\s*label\s+%([A-Za-z0-9_.]+)$"
)
RET_RE = re.compile(r"^ret\s+(i1|i8|i32|i64|i128)\s+(%[A-Za-z0-9_.]+|-?\d+)$")


def parse_llvm_ir(text: str) -> IrFunc:
    name = ""
    ret_ty = ""
    params: list[tuple[str, str]] = []
    blocks: dict[str, IrBlock] = {}
    order: list[str] = []
    header_comments: list[str] = []
    in_fn = False
    cur_lbl: Optional[str] = None
    cur_phis: list[IrPhi] = []
    cur_insts: list[IrInst] = []
    cur_term: Optional[tuple[str, str, tuple[str, ...]]] = None

    def flush() -> None:
        nonlocal cur_lbl, cur_phis, cur_insts, cur_term
        if cur_lbl is None:
            return
        if cur_term is None:
            raise ValueError(f"Block {cur_lbl!r} ohne Terminator")
        if cur_lbl in blocks:
            raise ValueError(f"Doppelter Block: {cur_lbl!r}")
        blocks[cur_lbl] = IrBlock(cur_lbl, cur_phis, cur_insts, cur_term[0], cur_term[1], cur_term[2])
        order.append(cur_lbl)
        cur_lbl = None
        cur_phis = []
        cur_insts = []
        cur_term = None

    for raw in text.splitlines():
        if not in_fn and raw.lstrip().startswith(";"):
            header_comments.append(raw.lstrip()[1:].strip())
        line = raw.split(";", 1)[0].strip()
        if not line:
            continue
        if not in_fn:
            if line.startswith("declare "):
                continue
            m = DEF_RE.match(line)
            if not m:
                raise ValueError(f"Unerwartete LLVM-Zeile: {line!r}")
            ret_ty, name = m.group(1), m.group(2)
            if m.group(3).strip():
                for part in m.group(3).split(","):
                    ty, pname = part.strip().split()
                    if ty not in C_TYPE_MAP or not pname.startswith("%"):
                        raise ValueError(f"Ungueltiger Parameter: {part!r}")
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
            raise ValueError(f"Instruktion ausserhalb eines Blocks: {line!r}")
        if cur_term is not None:
            raise ValueError(f"Instruktion nach Terminator in {cur_lbl!r}: {line!r}")

        if (m := PHI_RE.match(line)):
            if cur_insts:
                raise ValueError(f"phi nicht am Blockanfang in {cur_lbl!r}")
            pairs = PHI_PAIR_RE.findall(m.group(3))
            if not pairs:
                raise ValueError(f"Ungueltige phi-Zeile: {line!r}")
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
            cur_insts.append(IrInst(m.group(1), m.group(2), f"fshl_{m.group(2)}", (m.group(3), m.group(4), m.group(5))))
        elif (m := BR_U_RE.match(line)):
            cur_term = ("br_uncond", "void", (m.group(1),))
        elif (m := BR_C_RE.match(line)):
            cur_term = ("br_cond", "void", (m.group(1), m.group(2), m.group(3)))
        elif (m := RET_RE.match(line)):
            cur_term = ("ret", m.group(1), (m.group(2),))
        else:
            raise ValueError(f"Nicht unterstuetzte LLVM-IR-Zeile: {line!r}")

    if in_fn or not blocks:
        raise ValueError("Unvollstaendige LLVM-Funktion")
    return IrFunc(name, ret_ty, params, blocks, order, header_comments)


# ---------------------------------------------------------------------------
# 2. CFG-Analyse (Predecessors, Successors, Dominatoren, Loops)
# ---------------------------------------------------------------------------

def compute_cfg(fn: IrFunc) -> tuple[dict[str, list[str]], dict[str, list[str]], dict[str, set[str]]]:
    succs: dict[str, list[str]] = {lbl: [] for lbl in fn.order}
    preds: dict[str, list[str]] = {lbl: [] for lbl in fn.order}
    for lbl in fn.order:
        blk = fn.blocks[lbl]
        if blk.term_op == "br_uncond":
            tgts = [blk.term_args[0]]
        elif blk.term_op == "br_cond":
            tgts = [blk.term_args[1], blk.term_args[2]]
        else:
            tgts = []
        for t in tgts:
            if t not in succs[lbl]:
                succs[lbl].append(t)
            if lbl not in preds[t]:
                preds[t].append(lbl)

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
    return preds, succs, dom


def find_natural_loops(
    fn: IrFunc,
    preds: dict[str, list[str]],
    dom: dict[str, set[str]],
) -> dict[str, list[tuple[str, set[str]]]]:
    """Findet fuer jeden Loop-Header alle (latch, body_nodes)-Back-Edges."""
    loops: dict[str, list[tuple[str, set[str]]]] = {}
    for lbl in fn.order:
        blk = fn.blocks[lbl]
        targets = (
            [blk.term_args[0]]
            if blk.term_op == "br_uncond"
            else ([blk.term_args[1], blk.term_args[2]] if blk.term_op == "br_cond" else [])
        )
        for tgt in targets:
            if tgt in dom[lbl]:
                # Back-Edge: lbl -> tgt
                body = {tgt}
                if lbl != tgt:
                    stack = [lbl]
                    body.add(lbl)
                    while stack:
                        cur = stack.pop()
                        for p in preds[cur]:
                            if p not in body:
                                body.add(p)
                                stack.append(p)
                loops.setdefault(tgt, []).append((lbl, body))
    return loops


def _reachable_without(start: str, succs: dict[str, list[str]], stop: set[str]) -> set[str]:
    seen: set[str] = set()
    stack = [start]
    while stack:
        cur = stack.pop()
        if cur in seen or cur in stop:
            continue
        seen.add(cur)
        for s in succs[cur]:
            if s not in seen and s not in stop:
                stack.append(s)
    return seen


def _find_merge_block(
    t_lbl: str,
    f_lbl: str,
    order: list[str],
    succs: dict[str, list[str]],
    stop: set[str],
) -> Optional[str]:
    """Findet den ersten gemeinsamen Nachfolgeblock hinter (t_lbl, f_lbl)."""
    r_t = _reachable_without(t_lbl, succs, stop)
    r_f = _reachable_without(f_lbl, succs, stop)
    common = r_t & r_f
    if not common:
        return None
    # Waehle den Knoten in common, der von keinem anderen Knoten in common dominiert wird
    # (naechster Join in topologischer Blockordnung)
    idx_map = {lbl: i for i, lbl in enumerate(order)}
    # Pruefe ob es einen gemeinsamen direkten Zielblock gibt
    t_succs = set(succs[t_lbl])
    f_succs = set(succs[f_lbl])
    direct = (t_succs & f_succs) & common
    if direct:
        return min(direct, key=lambda x: idx_map[x])
    # Ansonsten Knoten in common mit kleinster maximaler BFS-Distanz von t_lbl / f_lbl
    def bfs_dist(src: str) -> dict[str, int]:
        dist = {src: 0}
        q = [src]
        i = 0
        while i < len(q):
            cur = q[i]
            i += 1
            if cur in stop:
                continue
            for nxt in succs[cur]:
                if nxt not in dist and nxt not in stop:
                    dist[nxt] = dist[cur] + 1
                    q.append(nxt)
        return dist

    dt = bfs_dist(t_lbl)
    df = bfs_dist(f_lbl)
    return min(common, key=lambda x: (max(dt.get(x, 10**6), df.get(x, 10**6)), idx_map[x]))


# ---------------------------------------------------------------------------
# 3. C11-Ausdrucksformatierung mit Praezedenz & Typ-/UB-Sicherheit
# ---------------------------------------------------------------------------

def sanitize_c_ident(name: str) -> str:
    s = name.lstrip("%").replace(".", "_")
    if not s:
        return "v"
    if s[0].isdigit():
        s = f"v_{s}"
    return s


def fmt_c_const(raw: str, ty: str, prefer_hex: bool = False) -> str:
    if raw == "null":
        return "NULL"
    val = int(raw, 10)
    if ty == "i1":
        return "true" if val else "false"
    if ty == "ptr":
        return "NULL" if val == 0 else f"(const uint8_t *)(uintptr_t)0x{val:x}ULL"
    bits = TY_BITS[ty]
    val &= (1 << bits) - 1
    if ty == "i8":
        return f"0x{val:02x}u" if (prefer_hex or val >= 16) else f"{val}u"
    if ty == "i32":
        if prefer_hex or val >= 0x10000:
            return f"0x{val:08x}u" if val > 0xFFFF else f"0x{val:x}u"
        return f"{val}u"
    if ty == "i64":
        if prefer_hex or val >= 0x10000:
            return f"0x{val:016x}ULL" if val > 0xFFFFFFFF else f"0x{val:x}ULL"
        return f"{val}ULL"
    # i128
    if val <= 0xFFFFFFFFFFFFFFFF:
        if prefer_hex or val >= 0x10000:
            return f"(u128_t)0x{val:x}ULL"
        return f"(u128_t){val}ULL"
    hi = val >> 64
    lo = val & 0xFFFFFFFFFFFFFFFF
    return f"(((u128_t)0x{hi:x}ULL << 64) | (u128_t)0x{lo:x}ULL)"


def _wrap(expr_text: str, expr_prec: int, parent_prec: int, strict: bool = False) -> str:
    if expr_prec < parent_prec or (strict and expr_prec == parent_prec):
        return f"({expr_text})"
    return expr_text


def _needs_bitwise_paren(expr_text: str, expr_prec: int, parent_prec: int) -> bool:
    """Vermeidet GCC -Wparentheses bei &, |, ^ kombiniert mit +, -, ==, !=, <, >."""
    del expr_text
    if parent_prec in (PREC_ADD, PREC_MUL, PREC_SHIFT, PREC_REL, PREC_EQ) and expr_prec in (
        PREC_BAND,
        PREC_BXOR,
        PREC_BOR,
    ):
        return True
    if parent_prec in (PREC_BAND, PREC_BXOR, PREC_BOR) and expr_prec in (
        PREC_BAND,
        PREC_BXOR,
        PREC_BOR,
    ) and expr_prec != parent_prec:
        return True
    if parent_prec in (PREC_BAND, PREC_BXOR, PREC_BOR) and expr_prec in (PREC_ADD, PREC_REL, PREC_EQ, PREC_SHIFT):
        return True
    if parent_prec == PREC_SHIFT and expr_prec in (PREC_ADD, PREC_MUL):
        return True
    return False


def _fmt_child(pair: tuple[str, str], parent_prec: int, strict: bool = False) -> str:
    txt, p = pair
    if _needs_bitwise_paren(txt, p, parent_prec):
        return f"({txt})"
    return _wrap(txt, p, parent_prec, strict=strict)


# ---------------------------------------------------------------------------
# 4. Decompiler: SSA LLVM IR -> Strukturiertes C11
# ---------------------------------------------------------------------------

class IrToCDecompiler:
    def __init__(self, fn: IrFunc, inline: bool = False) -> None:
        self.fn = fn
        self.inline = inline
        self.preds, self.succs, self.dom = compute_cfg(fn)
        self.loops = find_natural_loops(fn, self.preds, self.dom)
        self.reg_ty: dict[str, str] = {}
        self.defs: dict[str, IrInst] = {}
        self.phi_defs: dict[str, IrPhi] = {}
        self.use_counts: dict[str, int] = {}
        self.used_helpers: set[str] = set()
        self.uses_i128 = fn.ret_ty == "i128" or any(t == "i128" for t, _ in fn.params)
        self.uses_bool = fn.ret_ty == "i1" or any(t == "i1" for t, _ in fn.params)
        self.uses_null = False
        self.tmp_counter = 0

        for ty, pname in fn.params:
            self.reg_ty[pname] = ty
        for blk in fn.blocks.values():
            for phi in blk.phis:
                self.reg_ty[phi.lhs] = phi.ty
                self.phi_defs[phi.lhs] = phi
                if phi.ty == "i128":
                    self.uses_i128 = True
                if phi.ty == "i1":
                    self.uses_bool = True
                for v, _ in phi.pairs:
                    self._count_use(v)
            for inst in blk.insts:
                self.reg_ty[inst.lhs] = inst.ty
                self.defs[inst.lhs] = inst
                if inst.ty == "i128":
                    self.uses_i128 = True
                for a in inst.args:
                    if a not in TY_BITS and a != "ptr" and a not in ICMP_C_OP:
                        self._count_use(a)
                if "null" in inst.args:
                    self.uses_null = True
            if blk.term_op == "br_cond":
                self._count_use(blk.term_args[0])
            elif blk.term_op == "ret":
                self._count_use(blk.term_args[0])

    def _count_use(self, op: str) -> None:
        if op.startswith("%"):
            self.use_counts[op] = self.use_counts.get(op, 0) + 1
        elif op == "null":
            self.uses_null = True

    def _fresh_tmp(self, prefix: str) -> str:
        self.tmp_counter += 1
        return f"{prefix}_{self.tmp_counter}"

    def _is_trivial_arg_cast(self, inst: IrInst) -> bool:
        return inst.op in ("trunc", "zext") and inst.args[1] in dict((p, t) for t, p in self.fn.params)

    def _can_inline_inst(self, inst: IrInst, block_defs: set[str], live_exprs: dict[str, tuple[str, int]]) -> bool:
        if not self.inline:
            return False
        if inst.lhs in self.phi_defs:
            return False
        if inst.op == "gep_i8":
            return True
        if self._is_trivial_arg_cast(inst):
            return True
        # Einzelverwendung innerhalb desselben Blocks
        if self.use_counts.get(inst.lhs, 0) == 1:
            if inst.op == "load_i8":
                return True
            if inst.lhs in block_defs or inst.lhs in live_exprs:
                return True
        return False

    def _val_expr(
        self,
        op: str,
        ty: str,
        env: dict[str, tuple[str, int]],
        prefer_hex: bool = False,
    ) -> tuple[str, int]:
        if op == "null":
            self.uses_null = True
            return ("NULL", PREC_ATOM)
        if not op.startswith("%"):
            return (fmt_c_const(op, ty, prefer_hex=prefer_hex), PREC_ATOM)
        if op in env:
            return env[op]
        return (sanitize_c_ident(op), PREC_ATOM)

    def _negate_expr(self, expr: tuple[str, int], raw_op: Optional[str], env: dict[str, tuple[str, int]]) -> str:
        if raw_op is not None and raw_op in self.defs:
            inst = self.defs[raw_op]
            if inst.op.startswith("icmp_") and (raw_op in env or self.use_counts.get(raw_op, 0) == 1):
                pred = inst.op[5:]
                ity, lhs, rhs = inst.args
                neg_pred = NEG_ICMP[pred]
                c_op, prec = ICMP_C_OP[neg_pred]
                le = self._val_expr(lhs, ity, env)
                re_ = self._val_expr(rhs, ity, env)
                return f"{_fmt_child(le, prec)} {c_op} {_fmt_child(re_, prec, strict=True)}"
        txt, prec = expr
        if prec < PREC_UNARY:
            return f"!({txt})"
        return f"!{txt}"

    def _format_inst_rhs(
        self,
        inst: IrInst,
        env: dict[str, tuple[str, int]],
    ) -> tuple[str, int]:
        op = inst.op
        if op in BIN_C_OP:
            c_op, prec = BIN_C_OP[op]
            prefer_hex = op in ("and", "or", "xor")
            if op == "xor" and inst.args[1].isdigit():
                bits = TY_BITS[inst.ty]
                if int(inst.args[1], 10) == (1 << bits) - 1:
                    inner = self._val_expr(inst.args[0], inst.ty, env)
                    return (f"~{_wrap(inner[0], inner[1], PREC_UNARY)}", PREC_UNARY)
            a = self._val_expr(inst.args[0], inst.ty, env, prefer_hex=prefer_hex and not inst.args[0].startswith("%"))
            if op in ("shl", "lshr"):
                bits = TY_BITS[inst.ty]
                if not inst.args[1].startswith("%"):
                    amt = int(inst.args[1], 10) & (bits - 1)
                    b = (f"{amt}u", PREC_ATOM)
                else:
                    b_raw = self._val_expr(inst.args[1], inst.ty, env)
                    b = (f"(unsigned int){_wrap(b_raw[0], b_raw[1], PREC_UNARY)} & {bits - 1}u", PREC_BAND)
            else:
                b = self._val_expr(inst.args[1], inst.ty, env, prefer_hex=prefer_hex and not inst.args[1].startswith("%"))
            # Bei nicht-assoziativem/nicht-kommutativem sub/shl/lshr rechte Seite strikt klammern
            strict_r = op in ("sub", "shl", "lshr")
            return (f"{_fmt_child(a, prec)} {c_op} {_fmt_child(b, prec, strict=strict_r)}", prec)

        if op in ("trunc", "zext"):
            src_ty, src_val = inst.args
            src_e = self._val_expr(src_val, src_ty, env)
            c_ty = C_TYPE_MAP[inst.ty]
            inner = _wrap(src_e[0], src_e[1], PREC_UNARY)
            return (f"({c_ty}){inner}", PREC_UNARY)

        if op == "select":
            cond_v, t_v, f_v = inst.args
            ce = self._val_expr(cond_v, "i1", env)
            te = self._val_expr(t_v, inst.ty, env)
            fe = self._val_expr(f_v, inst.ty, env)
            c_txt = _wrap(ce[0], ce[1], PREC_TERNARY, strict=True)
            t_txt = _wrap(te[0], te[1], PREC_TERNARY, strict=True)
            f_txt = _wrap(fe[0], fe[1], PREC_TERNARY, strict=True)
            return (f"{c_txt} ? {t_txt} : {f_txt}", PREC_TERNARY)

        if op.startswith("icmp_"):
            pred = op[5:]
            ity, lhs, rhs = inst.args
            c_op, prec = ICMP_C_OP[pred]
            le = self._val_expr(lhs, ity, env)
            re_ = self._val_expr(rhs, ity, env)
            return (f"{_fmt_child(le, prec)} {c_op} {_fmt_child(re_, prec, strict=True)}", prec)

        if op == "gep_i8":
            ptr_v, idx_v = inst.args
            pe = self._val_expr(ptr_v, "ptr", env)
            ie = self._val_expr(idx_v, "i64", env)
            return (f"{_fmt_child(pe, PREC_ADD)} + {_fmt_child(ie, PREC_ADD, strict=True)}", PREC_ADD)

        if op == "load_i8":
            ptr_v = inst.args[0]
            if ptr_v in self.defs and self.defs[ptr_v].op == "gep_i8":
                base_v, idx_v = self.defs[ptr_v].args
                be = self._val_expr(base_v, "ptr", env)
                ie = self._val_expr(idx_v, "i64", env)
                # idx als Dezimalzahl statt 0x..ULL ist beim Indexing besser lesbar
                idx_txt = str(int(idx_v, 10)) if idx_v.isdigit() else ie[0]
                return (f"{_wrap(be[0], be[1], PREC_POSTFIX)}[{idx_txt}]", PREC_POSTFIX)
            pe = self._val_expr(ptr_v, "ptr", env)
            return (f"*{_wrap(pe[0], pe[1], PREC_UNARY)}", PREC_UNARY)

        if op in ("fshl_i32", "fshl_i64"):
            bits = 32 if op == "fshl_i32" else 64
            hi_v, lo_v, sh_v = inst.args
            hi_e = self._val_expr(hi_v, f"i{bits}", env)
            sh_e = self._val_expr(sh_v, f"i{bits}", env)
            sh_txt = f"{int(sh_v, 10) & (bits - 1)}u" if sh_v.isdigit() else f"(unsigned int)({_wrap(sh_e[0], sh_e[1], PREC_UNARY)})"
            if hi_v == lo_v:
                helper = f"rotl{bits}"
                self.used_helpers.add(helper)
                return (f"{helper}({hi_e[0]}, {sh_txt})", PREC_POSTFIX)
            lo_e = self._val_expr(lo_v, f"i{bits}", env)
            helper = f"fshl{bits}"
            self.used_helpers.add(helper)
            return (f"{helper}({hi_e[0]}, {lo_e[0]}, {sh_txt})", PREC_POSTFIX)

        raise ValueError(f"Unbekannte Instruktion beim C-Emit: {inst}")

    def _resolve_pure_return(self, target_lbl: str, incoming_lbl: str) -> Optional[tuple[str, str]]:
        """Prueft, ob ein Sprung incoming_lbl -> target_lbl ohne Nebeneffekte sofort ret liefert."""
        cur = target_lbl
        prev = incoming_lbl
        seen: set[str] = set()
        while cur not in seen:
            seen.add(cur)
            blk = self.fn.blocks[cur]
            if blk.insts:
                return None
            phi_map: dict[str, str] = {}
            for phi in blk.phis:
                matches = [v for v, p in phi.pairs if p == prev]
                if len(matches) != 1:
                    return None
                phi_map[phi.lhs] = matches[0]
            if blk.term_op == "ret":
                rv = blk.term_args[0]
                rv = phi_map.get(rv, rv)
                return (blk.term_ty, rv)
            if blk.term_op == "br_uncond" and not phi_map:
                prev = cur
                cur = blk.term_args[0]
                continue
            return None
        return None

    def _is_pure_phi_ret_block(self, lbl: str) -> bool:
        blk = self.fn.blocks[lbl]
        return not blk.insts and blk.term_op == "ret" and (
            not blk.phis or all(p.lhs == blk.term_args[0] for p in blk.phis)
        )

    def _emit_block_insts(
        self,
        blk: IrBlock,
        env: dict[str, tuple[str, int]],
        out: list[str],
        indent: int,
        skip_regs: Optional[set[str]] = None,
    ) -> dict[str, tuple[str, int]]:
        """Emittiert Instruktionen eines Blocks (inline-faehige in env statt Statement)."""
        pad = " " * indent
        local_env = dict(env)
        block_defs = {inst.lhs for inst in blk.insts}
        skip = skip_regs or set()
        for inst in blk.insts:
            if inst.lhs in skip:
                continue
            # Bei load_i8 auf gep_i8: gep wird direkt als base[idx] verschmolzen
            if inst.op == "gep_i8" and self.use_counts.get(inst.lhs, 0) == 1:
                if any(other.op == "load_i8" and other.args[0] == inst.lhs for other in blk.insts):
                    continue
            rhs = self._format_inst_rhs(inst, local_env)
            if self._can_inline_inst(inst, block_defs, local_env):
                local_env[inst.lhs] = rhs
                continue
            if inst.op == "icmp_eq" and self.use_counts.get(inst.lhs, 0) == 1 and blk.term_op == "br_cond" and blk.term_args[0] == inst.lhs:
                local_env[inst.lhs] = rhs
                continue
            if inst.op.startswith("icmp_") and self.use_counts.get(inst.lhs, 0) == 1 and blk.term_op == "br_cond" and blk.term_args[0] == inst.lhs:
                local_env[inst.lhs] = rhs
                continue
            # In nicht-inline-Modus bleibt jede Variable erhalten; in --inline werden Multi-Use CSE-Werte als const deklariert
            c_ty = C_TYPE_MAP[inst.ty]
            ident = sanitize_c_ident(inst.lhs)
            if inst.ty == "i1":
                self.uses_bool = True
            out.append(f"{pad}{c_ty} {ident} = {rhs[0]};")
            local_env[inst.lhs] = (ident, PREC_ATOM)
        return local_env

    def _prove_entry_cond_true(
        self,
        header_lbl: str,
        preheader_lbls: list[str],
        cond_inst: IrInst,
        swap_cond: bool,
        guaranteed_nonzero: set[str],
    ) -> bool:
        """Prueft konservativ, ob die Schleifenbedingung bei Eintritt sicher wahr ist."""
        if len(preheader_lbls) != 1:
            return False
        pre = preheader_lbls[0]
        if not cond_inst.op.startswith("icmp_"):
            return False
        pred = NEG_ICMP[cond_inst.op[5:]] if swap_cond else cond_inst.op[5:]
        _ity, lhs, rhs = cond_inst.args

        def resolve_entry_val(op: str) -> str:
            if not op.startswith("%"):
                return op
            # Falls op der Latch-Ausdruck eines Header-Phis ist -> Startwert aus preheader
            for phi in self.fn.blocks[header_lbl].phis:
                for v, p in phi.pairs:
                    if p != pre and v == op:
                        init_matches = [iv for iv, ip in phi.pairs if ip == pre]
                        if len(init_matches) == 1:
                            return init_matches[0]
            return op

        lv = resolve_entry_val(lhs)
        rv = resolve_entry_val(rhs)
        if pred == "ult" and lv == "0" and rv in guaranteed_nonzero:
            return True
        if pred == "ult" and lv.isdigit() and rv.isdigit():
            return int(lv, 10) < int(rv, 10)
        if pred == "ne" and lv.isdigit() and rv.isdigit():
            return int(lv, 10) != int(rv, 10)
        if pred == "eq" and lv == rv:
            return True
        return False

    def _emit_natural_loop(
        self,
        header_lbl: str,
        latch_lbl: str,
        body_nodes: set[str],
        env: dict[str, tuple[str, int]],
        out: list[str],
        indent: int,
        stop_set: set[str],
        declared_phis: set[str],
        guaranteed_nonzero: set[str],
    ) -> tuple[Optional[str], dict[str, tuple[str, int]], set[str]]:
        """Emittiert eine echte while-Schleife fuer einen Back-Edge-Loop-Header."""
        pad = " " * indent
        header = self.fn.blocks[header_lbl]
        latch = self.fn.blocks[latch_lbl]
        if latch.term_op != "br_cond":
            return None, env, declared_phis

        cond_reg, t_lbl, f_lbl = latch.term_args
        if t_lbl == header_lbl:
            exit_lbl = f_lbl
            swap_cond = False
        elif f_lbl == header_lbl:
            exit_lbl = t_lbl
            swap_cond = True
        else:
            return None, env, declared_phis

        preheaders = [p for p in self.preds[header_lbl] if p not in body_nodes]
        if len(preheaders) != 1:
            return None, env, declared_phis
        pre = preheaders[0]

        loop_env = dict(env)
        for phi in header.phis:
            ident = sanitize_c_ident(phi.lhs)
            init_matches = [v for v, p in phi.pairs if p == pre]
            if len(init_matches) != 1:
                raise ValueError(f"Unklarer Preheader-Wert fuer {phi.lhs} in {header_lbl}")
            init_e = self._val_expr(init_matches[0], phi.ty, env)
            if phi.lhs not in declared_phis:
                out.append(f"{pad}{C_TYPE_MAP[phi.ty]} {ident} = {init_e[0]};")
                declared_phis.add(phi.lhs)
            else:
                out.append(f"{pad}{ident} = {init_e[0]};")
            loop_env[phi.lhs] = (ident, PREC_ATOM)

        cond_inst = self.defs.get(cond_reg)
        latch_map: dict[str, str] = {}
        for phi in header.phis:
            l_matches = [v for v, p in phi.pairs if p == latch_lbl]
            if len(l_matches) == 1:
                latch_map[l_matches[0]] = sanitize_c_ident(phi.lhs)

        provably_true = (
            len(body_nodes) == 1
            and cond_inst is not None
            and self._prove_entry_cond_true(header_lbl, preheaders, cond_inst, swap_cond, guaranteed_nonzero)
        )

        if provably_true and cond_inst is not None:
            # Kopfbedingung ueber die aktuellen Phi-Variablen formulieren
            pred = NEG_ICMP[cond_inst.op[5:]] if swap_cond else cond_inst.op[5:]
            ity, lhs, rhs = cond_inst.args
            c_op, prec = ICMP_C_OP[pred]
            lh_sym = latch_map.get(lhs, lhs)
            rh_sym = latch_map.get(rhs, rhs)
            le = (lh_sym, PREC_ATOM) if lh_sym in latch_map.values() else self._val_expr(lh_sym, ity, loop_env)
            re_ = (rh_sym, PREC_ATOM) if rh_sym in latch_map.values() else self._val_expr(rh_sym, ity, loop_env)
            out.append(f"{pad}while ({_fmt_child(le, prec)} {c_op} {_fmt_child(re_, prec, strict=True)}) {{")
            body_env = self._emit_block_insts(
                header,
                loop_env,
                out,
                indent + 4,
                skip_regs={cond_reg},
            )
            # Parallele Phi-Updates am Schleifenende (alle RHS vor der Zuweisung auswerten)
            updates: list[tuple[str, str]] = []
            for phi in header.phis:
                l_matches = [v for v, p in phi.pairs if p == latch_lbl]
                if len(l_matches) == 1:
                    ve = self._val_expr(l_matches[0], phi.ty, body_env)
                    updates.append((sanitize_c_ident(phi.lhs), ve[0]))
            if len(updates) == 1:
                out.append(f"{pad}    {updates[0][0]} = {updates[0][1]};")
            else:
                tmp_names = []
                for idx, (dst, src_txt) in enumerate(updates):
                    # Falls src_txt bereits ein lokaler SSA-Name ist (nicht selbst Ziel), direkt zuweisen
                    is_safe_ssa = src_txt not in {d for d, _ in updates}
                    if is_safe_ssa:
                        tmp_names.append((dst, src_txt))
                    else:
                        tname = self._fresh_tmp("next")
                        phi_ty = C_TYPE_MAP[header.phis[idx].ty]
                        out.append(f"{pad}    {phi_ty} {tname} = {src_txt};")
                        tmp_names.append((dst, tname))
                for dst, src_txt in tmp_names:
                    out.append(f"{pad}    {dst} = {src_txt};")
            out.append(f"{pad}}}")
        else:
            # Allgemeiner Fall: strukturierte while-Schleife mit explizitem Steuerflag
            flag_var = self._fresh_tmp("loop_go")
            self.uses_bool = True
            out.append(f"{pad}bool {flag_var} = true;")
            out.append(f"{pad}while ({flag_var}) {{")
            if len(body_nodes) == 1:
                body_env = self._emit_block_insts(header, loop_env, out, indent + 4)
            else:
                # Header bis zum Latch rekursiv emittieren
                body_env = self._emit_block_insts(header, loop_env, out, indent + 4)
                if header.term_op == "br_uncond" and header.term_args[0] == latch_lbl:
                    body_env = self._emit_block_insts(latch, body_env, out, indent + 4)
                else:
                    inner_stop = stop_set | {header_lbl, exit_lbl, latch_lbl}
                    self._emit_region(header.term_args[0] if header.term_op == "br_uncond" else header_lbl, inner_stop, loop_env, out, indent + 4, declared_phis, guaranteed_nonzero)
                    body_env = self._emit_block_insts(latch, body_env, out, indent + 4)

            if swap_cond:
                cond_txt = self._negate_expr(self._val_expr(cond_reg, "i1", body_env), cond_reg, body_env)
            else:
                cond_txt = self._val_expr(cond_reg, "i1", body_env)[0]
            updates = []
            for phi in header.phis:
                l_matches = [v for v, p in phi.pairs if p == latch_lbl]
                if len(l_matches) == 1:
                    ve = self._val_expr(l_matches[0], phi.ty, body_env)
                    updates.append((sanitize_c_ident(phi.lhs), ve[0]))
            out.append(f"{pad}    {flag_var} = ({cond_txt});")
            for dst, src_txt in updates:
                out.append(f"{pad}    {dst} = {src_txt};")
            out.append(f"{pad}}}")

        # Nach dem Exit zeigen Latch-Werte exakt auf die aktualisierten Phi-Variablen!
        post_env = dict(env)
        for phi in header.phis:
            ident = sanitize_c_ident(phi.lhs)
            post_env[phi.lhs] = (ident, PREC_ATOM)
            for v, p in phi.pairs:
                if p == latch_lbl and v.startswith("%"):
                    post_env[v] = (ident, PREC_ATOM)
        return exit_lbl, post_env, declared_phis

    def _emit_region(
        self,
        lbl: str,
        stop_set: set[str],
        env: dict[str, tuple[str, int]],
        out: list[str],
        indent: int,
        declared_phis: set[str],
        guaranteed_nonzero: set[str],
        direct_return_merge: Optional[str] = None,
        is_else_if: bool = False,
        incoming_from: Optional[str] = None,
    ) -> None:
        if lbl in stop_set:
            return

        pad = " " * indent

        # Back-Edge Loop-Header?
        if lbl in self.loops and len(self.loops[lbl]) == 1:
            latch_lbl, body_nodes = self.loops[lbl][0]
            exit_lbl, post_env, declared_phis = self._emit_natural_loop(
                lbl,
                latch_lbl,
                body_nodes,
                env,
                out,
                indent,
                stop_set,
                declared_phis,
                guaranteed_nonzero,
            )
            if exit_lbl is not None and exit_lbl not in stop_set:
                self._emit_region(
                    exit_lbl,
                    stop_set,
                    post_env,
                    out,
                    indent,
                    declared_phis,
                    guaranteed_nonzero,
                    direct_return_merge=direct_return_merge,
                    incoming_from=latch_lbl,
                )
            return

        blk = self.fn.blocks[lbl]
        # Falls wir einen nicht-direct-return-Merge-Block mit Phis betreten, nur bei fehlendem Vorgaenger aufloesen
        cur_env = self._emit_block_insts(blk, env, out, indent)

        if blk.term_op == "ret":
            rv = blk.term_args[0]
            if blk.phis and incoming_from is not None:
                for phi in blk.phis:
                    if phi.lhs == rv:
                        matches = [v for v, p in phi.pairs if p == incoming_from]
                        if len(matches) == 1:
                            rv = matches[0]
            ret_e = self._val_expr(rv, blk.term_ty, cur_env)
            out.append(f"{pad}return {ret_e[0]};")
            return

        if blk.term_op == "br_uncond":
            tgt = blk.term_args[0]
            if direct_return_merge is not None and tgt == direct_return_merge:
                pure = self._resolve_pure_return(tgt, lbl)
                if pure is not None:
                    rty, rv = pure
                    ret_e = self._val_expr(rv, rty, cur_env)
                    out.append(f"{pad}return {ret_e[0]};")
                    return
            if tgt in stop_set:
                # Phi-Zuweisungen fuer Join-Block vor dem Ausstieg setzen
                for phi in self.fn.blocks[tgt].phis:
                    matches = [v for v, p in phi.pairs if p == lbl]
                    if len(matches) == 1:
                        ve = self._val_expr(matches[0], phi.ty, cur_env)
                        out.append(f"{pad}{sanitize_c_ident(phi.lhs)} = {ve[0]};")
                return
            self._emit_region(
                tgt,
                stop_set,
                cur_env,
                out,
                indent,
                declared_phis,
                guaranteed_nonzero,
                direct_return_merge=direct_return_merge,
                incoming_from=lbl,
            )
            return

        # Conditional Branch
        cond_reg, t_lbl, f_lbl = blk.term_args
        cond_e = self._val_expr(cond_reg, "i1", cur_env)
        cond_inst = self.defs.get(cond_reg)

        def edge_nonzero_facts(is_true_edge: bool) -> set[str]:
            facts = set(guaranteed_nonzero)
            if cond_inst is not None and cond_inst.op == "icmp_eq" and not is_true_edge:
                _ity, l_op, r_op = cond_inst.args
                if r_op == "0" and l_op.startswith("%"):
                    facts.add(l_op)
                elif l_op == "0" and r_op.startswith("%"):
                    facts.add(r_op)
            elif cond_inst is not None and cond_inst.op == "icmp_ne" and is_true_edge:
                _ity, l_op, r_op = cond_inst.args
                if r_op == "0" and l_op.startswith("%"):
                    facts.add(l_op)
                elif l_op == "0" and r_op.startswith("%"):
                    facts.add(r_op)
            return facts

        t_pure = self._resolve_pure_return(t_lbl, lbl)
        f_pure = self._resolve_pure_return(f_lbl, lbl)

        # Fall 4a: Early-Return-Guard (nur eine Seite ist sofortiger Return/Trampolin)
        if not is_else_if and t_pure is not None and f_pure is None and f_lbl not in stop_set and direct_return_merge is None:
            rty, rv = t_pure
            out.append(f"{pad}if ({cond_e[0]}) {{")
            out.append(f"{pad}    return {self._val_expr(rv, rty, cur_env)[0]};")
            out.append(f"{pad}}}")
            self._emit_region(
                f_lbl,
                stop_set,
                cur_env,
                out,
                indent,
                declared_phis,
                edge_nonzero_facts(False),
                incoming_from=lbl,
            )
            return

        if not is_else_if and f_pure is not None and t_pure is None and t_lbl not in stop_set and direct_return_merge is None:
            rty, rv = f_pure
            neg_txt = self._negate_expr(cond_e, cond_reg, cur_env)
            out.append(f"{pad}if ({neg_txt}) {{")
            out.append(f"{pad}    return {self._val_expr(rv, rty, cur_env)[0]};")
            out.append(f"{pad}}}")
            self._emit_region(
                t_lbl,
                stop_set,
                cur_env,
                out,
                indent,
                declared_phis,
                edge_nonzero_facts(True),
                incoming_from=lbl,
            )
            return

        # Fall 4b: Strukturiertes if / else if / else (mit oder ohne gemeinsamen Join-Block)
        merge_lbl = direct_return_merge
        owns_merge = False
        if merge_lbl is None:
            cand = _find_merge_block(t_lbl, f_lbl, self.fn.order, self.succs, stop_set)
            if cand is not None:
                merge_lbl = cand
                owns_merge = True

        # Falls merge ein reiner phi+ret-Block ist -> direkt return in jedem Zweig emittieren
        use_direct_ret = merge_lbl is not None and self._is_pure_phi_ret_block(merge_lbl)

        if owns_merge and merge_lbl is not None and not use_direct_ret:
            for phi in self.fn.blocks[merge_lbl].phis:
                if phi.lhs not in declared_phis:
                    ident = sanitize_c_ident(phi.lhs)
                    init_zero = "NULL" if phi.ty == "ptr" else fmt_c_const("0", phi.ty)
                    out.append(f"{pad}{C_TYPE_MAP[phi.ty]} {ident} = {init_zero};")
                    declared_phis.add(phi.lhs)
                    cur_env[phi.lhs] = (ident, PREC_ATOM)

        branch_stop = (stop_set | {merge_lbl}) if merge_lbl is not None else stop_set
        sub_direct = merge_lbl if use_direct_ret else direct_return_merge

        kw = f"{pad}}} else if" if is_else_if else f"{pad}if"
        out.append(f"{kw} ({cond_e[0]}) {{")
        self._emit_region(
            t_lbl,
            branch_stop,
            cur_env,
            out,
            indent + 4,
            declared_phis,
            edge_nonzero_facts(True),
            direct_return_merge=sub_direct,
            incoming_from=lbl,
        )

        # Prüfen ob else-Zweig eine saubere else-if-Kette bildet (keine eigenen Vorab-Statements noetig)
        f_blk = self.fn.blocks[f_lbl]
        f_is_chain = (
            f_lbl not in branch_stop
            and f_lbl not in self.loops
            and f_blk.term_op == "br_cond"
            and all(
                (self._can_inline_inst(ins, {x.lhs for x in f_blk.insts}, cur_env) or (ins.op.startswith("icmp_") and ins.lhs == f_blk.term_args[0] and self.use_counts.get(ins.lhs, 0) == 1))
                for ins in f_blk.insts
            )
            and (sub_direct is not None or _find_merge_block(f_blk.term_args[1], f_blk.term_args[2], self.fn.order, self.succs, branch_stop) is None)
        )
        if f_is_chain:
            self._emit_region(
                f_lbl,
                branch_stop,
                cur_env,
                out,
                indent,
                declared_phis,
                edge_nonzero_facts(False),
                direct_return_merge=sub_direct,
                is_else_if=True,
                incoming_from=lbl,
            )
        else:
            out.append(f"{pad}}} else {{")
            self._emit_region(
                f_lbl,
                branch_stop,
                cur_env,
                out,
                indent + 4,
                declared_phis,
                edge_nonzero_facts(False),
                direct_return_merge=sub_direct,
                incoming_from=lbl,
            )
            out.append(f"{pad}}}")

        if owns_merge and merge_lbl is not None and not use_direct_ret:
            self._emit_region(
                merge_lbl,
                stop_set,
                cur_env,
                out,
                indent,
                declared_phis,
                guaranteed_nonzero,
                incoming_from=None,
            )

    def decompile(self, source_name: Optional[str] = None) -> tuple[str, dict]:
        init_env: dict[str, tuple[str, int]] = {
            pname: (sanitize_c_ident(pname), PREC_ATOM) for _, pname in self.fn.params
        }
        body_lines: list[str] = []
        self._emit_region(
            self.fn.entry,
            set(),
            init_env,
            body_lines,
            4,
            set(),
            set(),
        )

        # Pruefe unbenutzte Parameter (fuer -Wall -Wextra -Werror)
        unused_params = [
            sanitize_c_ident(pname)
            for _, pname in self.fn.params
            if self.use_counts.get(pname, 0) == 0
        ]
        if unused_params:
            body_lines = [f"    (void){p};" for p in unused_params] + body_lines

        includes = ["#include <stdint.h>"]
        if self.uses_null:
            includes.append("#include <stddef.h>")
        if self.uses_bool:
            includes.append("#include <stdbool.h>")

        header: list[str] = [
            f"/* Dekompiliert von re_lab/ir_to_c_decompiler.py aus {source_name or self.fn.name} */",
            f"/* Modus: {'inline (single-use + triviale Arg-Casts)' if self.inline else 'SSA-1:1 (explizite Temporaries)'} */",
        ]
        header.extend(includes)
        header.append("")

        if self.uses_i128:
            header.append("__extension__ typedef unsigned __int128 u128_t;")
            header.append("")

        if "rotl32" in self.used_helpers:
            header.extend(
                [
                    "static inline uint32_t rotl32(uint32_t x, unsigned int r) {",
                    "    r &= 31u;",
                    "    return r ? (uint32_t)((x << r) | (x >> (32u - r))) : x;",
                    "}",
                    "",
                ]
            )
        if "rotl64" in self.used_helpers:
            header.extend(
                [
                    "static inline uint64_t rotl64(uint64_t x, unsigned int r) {",
                    "    r &= 63u;",
                    "    return r ? (uint64_t)((x << r) | (x >> (64u - r))) : x;",
                    "}",
                    "",
                ]
            )
        if "fshl32" in self.used_helpers:
            header.extend(
                [
                    "static inline uint32_t fshl32(uint32_t hi, uint32_t lo, unsigned int r) {",
                    "    r &= 31u;",
                    "    return r ? (uint32_t)((hi << r) | (lo >> (32u - r))) : hi;",
                    "}",
                    "",
                ]
            )
        if "fshl64" in self.used_helpers:
            header.extend(
                [
                    "static inline uint64_t fshl64(uint64_t hi, uint64_t lo, unsigned int r) {",
                    "    r &= 63u;",
                    "    return r ? (uint64_t)((hi << r) | (lo >> (64u - r))) : hi;",
                    "}",
                    "",
                ]
            )

        def fmt_param(ty: str, pname: str) -> str:
            c_ty = C_TYPE_MAP[ty]
            ident = sanitize_c_ident(pname)
            return f"{c_ty}{ident}" if c_ty.endswith("*") else f"{c_ty} {ident}"

        params_sig = ", ".join(fmt_param(ty, pname) for ty, pname in self.fn.params) or "void"
        ret_c_ty = C_TYPE_MAP[self.fn.ret_ty]
        lines = header + [f"{ret_c_ty} {self.fn.name}({params_sig}) {{"] + body_lines + ["}", ""]
        c_code = "\n".join(lines)

        ir_insts = sum(len(b.phis) + len(b.insts) + 1 for b in self.fn.blocks.values())
        stats = {
            "source": source_name or self.fn.name,
            "function": self.fn.name,
            "ret_type": self.fn.ret_ty,
            "params": [f"{t} {p}" for t, p in self.fn.params],
            "blocks": len(self.fn.blocks),
            "loops": len(self.loops),
            "phis": sum(len(b.phis) for b in self.fn.blocks.values()),
            "ir_insts": ir_insts,
            "c_lines": len(c_code.splitlines()),
            "c_body_lines": len(body_lines),
            "c_bytes": len(c_code.encode("utf-8")),
            "helpers": sorted(self.used_helpers),
            "uses_i128": self.uses_i128,
            "inline": self.inline,
        }
        return c_code, stats


def decompile_file(in_path: Path, out_path: Optional[Path] = None, inline: bool = False) -> tuple[str, dict]:
    ir_text = in_path.read_text(encoding="utf-8")
    fn = parse_llvm_ir(ir_text)
    dec = IrToCDecompiler(fn, inline=inline)
    src_label = f"re_lab/out/{in_path.name}" if in_path.parent == OUT_DIR else str(in_path)
    c_code, stats = dec.decompile(source_name=src_label)
    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(c_code, encoding="utf-8")
        stats["output_c"] = str(out_path)
    else:
        stats["output_c"] = None
    return c_code, stats


# ---------------------------------------------------------------------------
# 5. CLI
# ---------------------------------------------------------------------------

def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Allgemeiner SSA-LLVM-IR -> C11-Decompiler")
    ap.add_argument("--in", dest="in_path", type=Path, default=None, help="Eingabe-.ll-Datei")
    ap.add_argument("--out", dest="out_path", type=Path, default=None, help="Ausgabe-.c-Datei")
    ap.add_argument("--all", action="store_true", help="Alle re_lab/out/*.ll dekompilieren")
    ap.add_argument("--out-dir", type=Path, default=OUT_DIR, help="Zielverzeichnis fuer --all")
    ap.add_argument("--inline", action="store_true", help="Single-Use-Expression-Inlining aktivieren")
    ap.add_argument("--json", action="store_true", help="Statistiken als JSON ausgeben")
    args = ap.parse_args(argv)

    if args.all:
        ll_files = sorted(OUT_DIR.glob("*.ll"))
        if not ll_files:
            print("Keine .ll-Dateien in re_lab/out/ gefunden.", file=sys.stderr)
            return 1
        summaries = []
        for ll in ll_files:
            out_c = args.out_dir / f"{ll.stem}.c"
            _, stats = decompile_file(ll, out_path=out_c, inline=args.inline)
            summaries.append(stats)
        if args.json:
            print(json.dumps(summaries, indent=2, ensure_ascii=False))
        else:
            for s in summaries:
                print(
                    f"[+] {s['function']:<26s} -> {Path(s['output_c']).name:<28s} | "
                    f"IR={s['ir_insts']:3d} insts ({s['blocks']} blk, {s['loops']} loop) -> "
                    f"C={s['c_body_lines']:3d} body-Z. | helpers={s['helpers']} i128={s['uses_i128']}"
                )
        return 0

    if args.in_path is None:
        ap.error("Bitte --in <file.ll> oder --all angeben.")

    c_code, stats = decompile_file(args.in_path, out_path=args.out_path, inline=args.inline)
    if args.json:
        print(json.dumps(stats, indent=2, ensure_ascii=False))
    elif args.out_path is None:
        print(c_code, end="")
    else:
        print(
            f"[+] {stats['function']} -> {args.out_path} | "
            f"IR={stats['ir_insts']} -> C={stats['c_body_lines']} body-Z. "
            f"({stats['c_lines']} gesamt)"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
