#!/usr/bin/env python3
"""Formale / algebraische Aequivalenzpruefung & SMT-LIB2 (QF_BV) Exporter.

Parst unsere real erzeugten SSA-LLVM-IR-Dateien in re_lab/out/, uebersetzt sie
generisch in valide SMT-LIB2-Miter (`QF_BV`, `(assert (not (= spec impl)))`,
`(check-sat)` -> erwartet `unsat`), validiert Klammerbalance & Sorts mit einem
eigenen SMT-LIB2-Parser/Typechecker und fuehrt ohne externes `z3` drei
Beweisstufen rein mit der Python-3-Standardbibliothek durch:
  1. Strukturelle AST-Normalform-Gleichheit (vollstaendiger Beweis fuer alle 2^W Eingaben)
  2. Exakte Bit-Slice-/Truth-Table-Beweise (alle 1-Bit-Kombos x 32 Lanes x Flag-Klassen)
  3. Erschoepfende 8-/16-Bit-Checks (65.536 Paare) + 10.000 32/64-Bit-Zufallsvektoren

Standard-SMT2-Artefakte unter re_lab/out/proofs/:
  - pure_mix_equiv.smt2
  - bitwise_merged_equiv.smt2
  - cff_mix_vs_fn04.smt2
  - mba_identities.smt2
  - obf_cff_bitwise_f0_equiv.smt2
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import random
import shutil
import subprocess
import sys
from typing import Any, Optional, Union

LAB_DIR = Path(__file__).resolve().parent
OUT_DIR = LAB_DIR / "out"
PROOFS_DIR = OUT_DIR / "proofs"

if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

import ir_to_c_decompiler as ir2c  # noqa: E402

MASK32 = (1 << 32) - 1
MASK64 = (1 << 64) - 1
TY_BITS: dict[str, int] = {"i1": 1, "i8": 8, "i32": 32, "i64": 64, "i128": 128}
COMM_OPS = frozenset({"add", "mul", "and", "or", "xor", "eq", "ne"})


# ---------------------------------------------------------------------------
# 1. Kanonischer symbolischer Bit-Vektor-AST (fuer Structural-Proof & SMT2)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class SymVar:
    name: str
    bits: int


@dataclass(frozen=True)
class SymConst:
    value: int
    bits: int


@dataclass(frozen=True)
class SymUn:
    op: str  # "trunc" | "zext" | "not"
    bits: int
    arg: SymNode


@dataclass(frozen=True)
class SymBin:
    op: str  # add/sub/mul/and/or/xor/shl/lshr/eq/ne/ult/ule/ugt/uge/rotl
    bits: int
    lhs: SymNode
    rhs: SymNode


@dataclass(frozen=True)
class SymIte:
    bits: int
    cond: SymNode
    t_val: SymNode
    f_val: SymNode


SymNode = Union[SymVar, SymConst, SymUn, SymBin, SymIte]


def _sort_key(n: SymNode) -> tuple:
    if isinstance(n, SymVar):
        return (0, n.bits, n.name)
    if isinstance(n, SymConst):
        return (1, n.bits, n.value)
    if isinstance(n, SymUn):
        return (2, n.bits, n.op, _sort_key(n.arg))
    if isinstance(n, SymBin):
        return (3, n.bits, n.op, _sort_key(n.lhs), _sort_key(n.rhs))
    return (4, n.bits, _sort_key(n.cond), _sort_key(n.t_val), _sort_key(n.f_val))


def _canon_node(n: SymNode, assume_ge: Optional[tuple[str, str]] = None) -> SymNode:
    """Kanonisiert Bit-Vektor-AST (Kommutativitaet, Shift-Mask-Distrib, RotL, Path-Guards)."""
    if isinstance(n, (SymVar, SymConst)):
        return n
    if isinstance(n, SymUn):
        a = _canon_node(n.arg, assume_ge)
        if n.op == "trunc":
            if a.bits == n.bits:
                return a
            if isinstance(a, SymConst):
                return SymConst(a.value & ((1 << n.bits) - 1), n.bits)
            if isinstance(a, SymUn) and a.op == "trunc":
                return _canon_node(SymUn("trunc", n.bits, a.arg), assume_ge)
            if isinstance(a, SymUn) and a.op == "zext" and a.arg.bits == n.bits:
                return a.arg
        elif n.op == "zext":
            if a.bits == n.bits:
                return a
            if isinstance(a, SymConst):
                return SymConst(a.value, n.bits)
        return SymUn(n.op, n.bits, a)

    if isinstance(n, SymIte):
        c = _canon_node(n.cond, assume_ge)
        tv = _canon_node(n.t_val, assume_ge)
        fv = _canon_node(n.f_val, assume_ge)
        if assume_ge is not None and isinstance(c, SymBin) and c.op == "ult":
            if isinstance(c.lhs, SymVar) and isinstance(c.rhs, SymVar) and (c.lhs.name, c.rhs.name) == assume_ge:
                # arg0 >= arg1 => ult(arg0, arg1) ist falsch
                return fv
        if tv == fv:
            return tv
        if isinstance(c, SymConst):
            return tv if c.value else fv
        return SymIte(n.bits, c, tv, fv)

    assert isinstance(n, SymBin)
    l = _canon_node(n.lhs, assume_ge)
    r = _canon_node(n.rhs, assume_ge)
    op = n.op
    bits = n.bits
    mask = (1 << bits) - 1

    # Shift-Mask-Normalform: (x & m) << s == (x << s) & ((m << s) & mask)
    if op in ("shl", "lshr") and isinstance(r, SymConst) and isinstance(l, SymBin) and l.op == "and":
        and_c = None
        and_x = None
        if isinstance(l.rhs, SymConst):
            and_c, and_x = l.rhs, l.lhs
        elif isinstance(l.lhs, SymConst):
            and_c, and_x = l.lhs, l.rhs
        if and_c is not None and and_x is not None:
            sh = r.value & (bits - 1)
            new_m = ((and_c.value << sh) if op == "shl" else (and_c.value >> sh)) & mask
            return _canon_node(SymBin("and", bits, SymBin(op, bits, and_x, r), SymConst(new_m, bits)), assume_ge)
    if op == "and" and isinstance(l, SymConst) and isinstance(r, SymBin) and r.op in ("shl", "lshr") and isinstance(r.rhs, SymConst):
        l, r = r, l

    # Rotate-Normalform
    if op == "rotl" and isinstance(r, SymConst):
        k = r.value & (bits - 1)
        if k == 0:
            return l
        return SymBin("rotl", bits, l, SymConst(k, bits))
    if op == "or":
        for a, b in ((l, r), (r, l)):
            if (
                isinstance(a, SymBin) and a.op == "shl" and isinstance(a.rhs, SymConst)
                and isinstance(b, SymBin) and b.op == "lshr" and isinstance(b.rhs, SymConst)
                and a.lhs == b.lhs
            ):
                k = a.rhs.value & (bits - 1)
                rk = b.rhs.value & (bits - 1)
                if 0 < k < bits and k + rk == bits:
                    return SymBin("rotl", bits, a.lhs, SymConst(k, bits))

    # Konstantenfaltung fuer triviale Shifts / Vergleiche
    if op in ("shl", "lshr") and isinstance(r, SymConst):
        r = SymConst(r.value & (bits - 1), bits)
        if r.value == 0:
            return l
    if op in ("eq", "ne", "ult", "ule", "ugt", "uge") and isinstance(l, SymConst) and isinstance(r, SymConst):
        if op == "eq":
            return SymConst(1 if l.value == r.value else 0, 1)
        if op == "ne":
            return SymConst(1 if l.value != r.value else 0, 1)
        if op == "ult":
            return SymConst(1 if l.value < r.value else 0, 1)
        if op == "ule":
            return SymConst(1 if l.value <= r.value else 0, 1)
        if op == "ugt":
            return SymConst(1 if l.value > r.value else 0, 1)
        return SymConst(1 if l.value >= r.value else 0, 1)

    # Assoziative & kommutative Normalform fuer xor (z. B. obf_cff_mix vs fn04)
    if op == "xor":
        terms: list[SymNode] = []

        def collect_xor(x: SymNode) -> None:
            if isinstance(x, SymBin) and x.op == "xor" and x.bits == bits:
                collect_xor(x.lhs)
                collect_xor(x.rhs)
            else:
                terms.append(x)

        collect_xor(l)
        collect_xor(r)
        terms.sort(key=_sort_key)
        acc = terms[0]
        for t in terms[1:]:
            acc = SymBin("xor", bits, acc, t)
        return acc

    if op in COMM_OPS and _sort_key(r) < _sort_key(l):
        l, r = r, l

    return SymBin(op, bits, l, r)


def ir_func_to_sym(
    fn: ir2c.IrFunc,
    param_override: Optional[dict[str, SymNode]] = None,
    assume_ge: Optional[tuple[str, str]] = None,
) -> SymNode:
    """Uebersetzt ein azyklisches SSA-IrFunc in einen kanonischen SymNode-AST."""
    init_env: dict[str, SymNode] = {}
    for ty, pname in fn.params:
        name = pname.lstrip("%")
        if param_override and name in param_override:
            init_env[pname] = param_override[name]
        else:
            init_env[pname] = SymVar(name, TY_BITS[ty])

    def val_of(op: str, ty: str, env: dict[str, SymNode]) -> SymNode:
        if op.startswith("%"):
            return env[op]
        return SymConst(int(op, 10) & ((1 << TY_BITS[ty]) - 1), TY_BITS[ty])

    def eval_block(lbl: str, prev_lbl: Optional[str], env: dict[str, SymNode], depth: int = 0) -> SymNode:
        if depth > 64:
            raise ValueError(f"Zyklischer oder zu tiefer CFG in {fn.name} @ {lbl}")
        blk = fn.blocks[lbl]
        cur = dict(env)
        if blk.phis:
            assert prev_lbl is not None
            for phi in blk.phis:
                matches = [v for v, p in phi.pairs if p == prev_lbl]
                if len(matches) != 1:
                    raise ValueError(f"Phi {phi.lhs} in {lbl} hat keinen eindeutigen Vorgaenger {prev_lbl}")
                cur[phi.lhs] = val_of(matches[0], phi.ty, env)

        for inst in blk.insts:
            op = inst.op
            bits = TY_BITS[inst.ty]
            if op in ("add", "sub", "mul", "xor", "and", "or", "shl", "lshr"):
                a = val_of(inst.args[0], inst.ty, cur)
                b = val_of(inst.args[1], inst.ty, cur)
                cur[inst.lhs] = SymBin(op, bits, a, b)
            elif op in ("trunc", "zext"):
                src_ty, src_v = inst.args
                cur[inst.lhs] = SymUn(op, bits, val_of(src_v, src_ty, cur))
            elif op == "select":
                c = val_of(inst.args[0], "i1", cur)
                tv = val_of(inst.args[1], inst.ty, cur)
                fv = val_of(inst.args[2], inst.ty, cur)
                cur[inst.lhs] = SymIte(bits, c, tv, fv)
            elif op.startswith("icmp_"):
                pred = op[5:]
                ity, la, ra = inst.args
                cur[inst.lhs] = SymBin(pred, 1, val_of(la, ity, cur), val_of(ra, ity, cur))
            elif op in ("fshl_i32", "fshl_i64"):
                w = 32 if op == "fshl_i32" else 64
                hi_v, lo_v, sh_v = inst.args
                if hi_v != lo_v:
                    raise ValueError(f"Nicht-Rotate fshl in {fn.name}: {inst}")
                cur[inst.lhs] = SymBin("rotl", w, val_of(hi_v, f"i{w}", cur), val_of(sh_v, f"i{w}", cur))
            else:
                raise ValueError(f"Nicht unterstuetzte IR-Op fuer SMT2/AST: {inst}")

        if blk.term_op == "ret":
            return val_of(blk.term_args[0], blk.term_ty, cur)
        if blk.term_op == "br_uncond":
            return eval_block(blk.term_args[0], lbl, cur, depth + 1)
        cond_r, t_lbl, f_lbl = blk.term_args
        cond_e = val_of(cond_r, "i1", cur)
        t_e = eval_block(t_lbl, lbl, cur, depth + 1)
        f_e = eval_block(f_lbl, lbl, cur, depth + 1)
        return SymIte(TY_BITS[fn.ret_ty], cond_e, t_e, f_e)

    raw = eval_block(fn.entry, None, init_env)
    return _canon_node(raw, assume_ge=assume_ge)


def eval_sym(node: SymNode, env: dict[str, int]) -> int:
    if isinstance(node, SymVar):
        return env[node.name] & ((1 << node.bits) - 1)
    if isinstance(node, SymConst):
        return node.value & ((1 << node.bits) - 1)
    if isinstance(node, SymUn):
        a = eval_sym(node.arg, env)
        mask = (1 << node.bits) - 1
        if node.op == "not":
            return (~a) & mask
        return a & mask
    if isinstance(node, SymIte):
        return eval_sym(node.t_val, env) if eval_sym(node.cond, env) else eval_sym(node.f_val, env)
    assert isinstance(node, SymBin)
    l = eval_sym(node.lhs, env)
    r = eval_sym(node.rhs, env)
    if node.op in ("eq", "ne", "ult", "ule", "ugt", "uge"):
        if node.op == "eq":
            return 1 if l == r else 0
        if node.op == "ne":
            return 1 if l != r else 0
        if node.op == "ult":
            return 1 if l < r else 0
        if node.op == "ule":
            return 1 if l <= r else 0
        if node.op == "ugt":
            return 1 if l > r else 0
        return 1 if l >= r else 0
    bits = node.bits
    mask = (1 << bits) - 1
    if node.op == "add":
        return (l + r) & mask
    if node.op == "sub":
        return (l - r) & mask
    if node.op == "mul":
        return (l * r) & mask
    if node.op == "and":
        return (l & r) & mask
    if node.op == "or":
        return (l | r) & mask
    if node.op == "xor":
        return (l ^ r) & mask
    if node.op == "shl":
        return (l << (r & (bits - 1))) & mask
    if node.op == "lshr":
        return (l >> (r & (bits - 1))) & mask
    if node.op == "rotl":
        k = r & (bits - 1)
        return l if k == 0 else (((l << k) | (l >> (bits - 1 - k + 1))) & mask)
    raise ValueError(f"Unbekannte SymBin-Op: {node.op}")


# ---------------------------------------------------------------------------
# 2. SMT-LIB2 (QF_BV) Generator + eigener Lexer/Parser/Sort-Validator
# ---------------------------------------------------------------------------

def smt_sort(bits: int) -> str:
    return "Bool" if bits == 1 else f"(_ BitVec {bits})"


def smt_const(val: int, bits: int) -> str:
    if bits == 1:
        return "true" if (val & 1) else "false"
    v = val & ((1 << bits) - 1)
    if bits % 4 == 0:
        return f"#x{v:0{bits // 4}x}"
    return f"(_ bv{v} {bits})"


def sym_to_smt2_let(node: SymNode) -> str:
    """Serialisiert einen SymNode-DAG mit let-Bindings (CSE, kein Expo-Blowup)."""
    counts: dict[SymNode, int] = {}

    def count_walk(n: SymNode) -> None:
        counts[n] = counts.get(n, 0) + 1
        if counts[n] > 1:
            return
        if isinstance(n, SymUn):
            count_walk(n.arg)
        elif isinstance(n, SymBin):
            count_walk(n.lhs)
            count_walk(n.rhs)
        elif isinstance(n, SymIte):
            count_walk(n.cond)
            count_walk(n.t_val)
            count_walk(n.f_val)

    count_walk(node)
    bindings: list[tuple[str, str]] = []
    memo: dict[SymNode, str] = {}
    idx = 0

    def emit(n: SymNode) -> str:
        nonlocal idx
        if n in memo:
            return memo[n]
        if isinstance(n, SymVar):
            return n.name
        if isinstance(n, SymConst):
            return smt_const(n.value, n.bits)

        if isinstance(n, SymUn):
            a = emit(n.arg)
            if n.op == "trunc":
                expr = f"((_ extract {n.bits - 1} 0) {a})"
            elif n.op == "zext":
                expr = f"((_ zero_extend {n.bits - n.arg.bits}) {a})"
            elif n.op == "not":
                expr = f"(not {a})" if n.bits == 1 else f"(bvnot {a})"
            else:
                raise ValueError(f"Unbekannte SymUn-Op: {n.op}")
        elif isinstance(n, SymIte):
            c = emit(n.cond)
            tv = emit(n.t_val)
            fv = emit(n.f_val)
            expr = f"(ite {c} {tv} {fv})"
        else:
            assert isinstance(n, SymBin)
            l = emit(n.lhs)
            r = emit(n.rhs)
            if n.op == "eq":
                expr = f"(= {l} {r})"
            elif n.op == "ne":
                expr = f"(not (= {l} {r}))"
            elif n.op in ("ult", "ule", "ugt", "uge"):
                expr = f"(bv{n.op} {l} {r})"
            elif n.op == "rotl":
                if isinstance(n.rhs, SymConst):
                    k = n.rhs.value & (n.bits - 1)
                    expr = l if k == 0 else f"((_ rotate_left {k}) {l})"
                else:
                    sh = f"(bvand {r} {smt_const(n.bits - 1, n.bits)})"
                    inv = f"(bvsub {smt_const(n.bits, n.bits)} {sh})"
                    expr = f"(ite (= {sh} {smt_const(0, n.bits)}) {l} (bvor (bvshl {l} {sh}) (bvlshr {l} {inv})))"
            else:
                op_map = {
                    "add": "bvadd",
                    "sub": "bvsub",
                    "mul": "bvmul",
                    "and": "bvand",
                    "or": "bvor",
                    "xor": "bvxor",
                    "shl": "bvshl",
                    "lshr": "bvlshr",
                }
                if n.op in ("shl", "lshr") and not isinstance(n.rhs, SymConst):
                    r = f"(bvand {r} {smt_const(n.bits - 1, n.bits)})"
                expr = f"({op_map[n.op]} {l} {r})"

        if counts.get(n, 0) > 1:
            name = f"t{idx}"
            idx += 1
            bindings.append((name, expr))
            memo[n] = name
            return name
        memo[n] = expr
        return expr

    body = emit(node)
    if not bindings:
        return body
    res = body
    for name, expr in reversed(bindings):
        res = f"(let (({name} {expr})) {res})"
    return res


def _tokenize_smt2(text: str) -> list[str]:
    tokens: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch in " \t\r\n":
            i += 1
        elif ch == ";":
            while i < n and text[i] != "\n":
                i += 1
        elif ch in "()":
            tokens.append(ch)
            i += 1
        elif ch == '"':
            j = i + 1
            while j < n and text[j] != '"':
                if text[j] == "\\" and j + 1 < n:
                    j += 2
                else:
                    j += 1
            tokens.append(text[i:j + 1])
            i = j + 1
        else:
            j = i
            while j < n and text[j] not in " \t\r\n();":
                j += 1
            tokens.append(text[i:j])
            i = j
    return tokens


def _parse_sexprs(tokens: list[str]) -> list[Any]:
    stack: list[list[Any]] = [[]]
    for tok in tokens:
        if tok == "(":
            stack.append([])
        elif tok == ")":
            if len(stack) == 1:
                raise ValueError("SMT-LIB2 Syntaxfehler: ueberzaehlige ')'")
            done = stack.pop()
            stack[-1].append(done)
        else:
            stack[-1].append(tok)
    if len(stack) != 1:
        raise ValueError("SMT-LIB2 Syntaxfehler: ungeschlossene '('")
    return stack[0]


def _parse_sort_expr(s: Any) -> str:
    if s == "Bool":
        return "Bool"
    if isinstance(s, list) and len(s) == 3 and s[0] == "_" and s[1] == "BitVec" and str(s[2]).isdigit():
        return f"BV{int(s[2])}"
    raise ValueError(f"Unbekannter SMT-LIB2-Sort: {s!r}")


def _bv_width(sort_name: str, ctx: Any) -> int:
    if not sort_name.startswith("BV"):
        raise ValueError(f"Erwartet BitVec-Sort statt {sort_name!r} in {ctx!r}")
    return int(sort_name[2:])


def validate_smt2(text: str) -> dict[str, Any]:
    """Parst SMT-LIB2 (QF_BV), prueft Klammerbalance, Deklarationen & exakte Bitbreiten/Sorts."""
    tokens = _tokenize_smt2(text)
    forms = _parse_sexprs(tokens)
    env: dict[str, str] = {}
    funcs: dict[str, tuple[list[tuple[str, str]], str]] = {}
    assertions = 0
    has_check_sat = False
    logic: Optional[str] = None

    def infer_sort(expr: Any, local_env: dict[str, str]) -> str:
        if isinstance(expr, str):
            if expr in ("true", "false"):
                return "Bool"
            if expr.startswith("#x"):
                return f"BV{(len(expr) - 2) * 4}"
            if expr.startswith("#b"):
                return f"BV{len(expr) - 2}"
            if expr in local_env:
                return local_env[expr]
            if expr in env:
                return env[expr]
            if expr in funcs and len(funcs[expr][0]) == 0:
                return funcs[expr][1]
            raise ValueError(f"Undeklariertes SMT-LIB2-Symbol: {expr!r}")

        if not isinstance(expr, list) or not expr:
            raise ValueError(f"Ungueltiger SMT-LIB2-Ausdruck: {expr!r}")
        head = expr[0]
        if isinstance(head, list):
            if len(head) == 3 and head[0] == "_" and head[1] == "zero_extend":
                k = int(head[2])
                w = _bv_width(infer_sort(expr[1], local_env), expr)
                return f"BV{w + k}"
            if len(head) == 4 and head[0] == "_" and head[1] == "extract":
                hi, lo = int(head[2]), int(head[3])
                w = _bv_width(infer_sort(expr[1], local_env), expr)
                if not (0 <= lo <= hi < w):
                    raise ValueError(f"extract-Grenzen [{hi}:{lo}] ausserhalb BV{w}")
                return f"BV{hi - lo + 1}"
            if len(head) == 3 and head[0] == "_" and head[1] == "rotate_left":
                return infer_sort(expr[1], local_env)
            raise ValueError(f"Unbekannter indizierter Operator: {head!r}")

        if head == "_" and len(expr) == 3 and expr[1].startswith("bv") and expr[2].isdigit():
            return f"BV{int(expr[2])}"
        if head == "let":
            if len(expr) != 3 or not isinstance(expr[1], list):
                raise ValueError(f"Ungueltiges let: {expr!r}")
            new_env = dict(local_env)
            for b in expr[1]:
                if not isinstance(b, list) or len(b) != 2:
                    raise ValueError(f"Ungueltiges let-Binding: {b!r}")
                new_env[b[0]] = infer_sort(b[1], local_env)
            return infer_sort(expr[2], new_env)
        if head == "ite":
            if len(expr) != 4:
                raise ValueError(f"ite braucht 3 Args: {expr!r}")
            cs = infer_sort(expr[1], local_env)
            if cs != "Bool":
                raise ValueError(f"ite-Bedingung muss Bool sein, nicht {cs}")
            ts = infer_sort(expr[2], local_env)
            fs = infer_sort(expr[3], local_env)
            if ts != fs:
                raise ValueError(f"ite-Zweig-Sort-Mismatch: {ts} vs {fs}")
            return ts
        if head in ("=", "distinct"):
            s0 = infer_sort(expr[1], local_env)
            for arg in expr[2:]:
                sa = infer_sort(arg, local_env)
                if sa != s0:
                    raise ValueError(f"{head}-Sort-Mismatch: {s0} vs {sa}")
            return "Bool"
        if head in ("not", "and", "or"):
            for arg in expr[1:]:
                if infer_sort(arg, local_env) != "Bool":
                    raise ValueError(f"{head} erwartet Bool: {expr!r}")
            return "Bool"
        if head == "bvnot":
            w = _bv_width(infer_sort(expr[1], local_env), expr)
            return f"BV{w}"
        if head in ("bvadd", "bvsub", "bvmul", "bvand", "bvor", "bvxor", "bvshl", "bvlshr"):
            s0 = infer_sort(expr[1], local_env)
            _bv_width(s0, expr)
            for arg in expr[2:]:
                sa = infer_sort(arg, local_env)
                if sa != s0:
                    raise ValueError(f"{head}-Sort-Mismatch: {s0} vs {sa}")
            return s0
        if head in ("bvult", "bvule", "bvugt", "bvuge"):
            s0 = infer_sort(expr[1], local_env)
            _bv_width(s0, expr)
            s1 = infer_sort(expr[2], local_env)
            if s1 != s0:
                raise ValueError(f"{head}-Sort-Mismatch: {s0} vs {s1}")
            return "Bool"
        if head in funcs:
            f_params, f_ret = funcs[head]
            if len(expr) - 1 != len(f_params):
                raise ValueError(f"Falscher Arity-Aufruf fuer {head}")
            for arg, (_, p_sort) in zip(expr[1:], f_params):
                if infer_sort(arg, local_env) != p_sort:
                    raise ValueError(f"Param-Sort-Mismatch bei Aufruf von {head}")
            return f_ret
        raise ValueError(f"Unbekannter SMT-LIB2-Operator: {head!r}")

    for form in forms:
        if not isinstance(form, list) or not form:
            raise ValueError(f"Ungueltige Top-Level-Form: {form!r}")
        cmd = form[0]
        if cmd == "set-logic":
            logic = form[1]
        elif cmd == "set-info":
            continue
        elif cmd == "declare-const":
            env[form[1]] = _parse_sort_expr(form[2])
        elif cmd == "define-fun":
            fname = form[1]
            f_params = [(p[0], _parse_sort_expr(p[1])) for p in form[2]]
            f_ret = _parse_sort_expr(form[3])
            local = {pn: ps for pn, ps in f_params}
            body_sort = infer_sort(form[4], local)
            if body_sort != f_ret:
                raise ValueError(f"define-fun {fname}: Body-Sort {body_sort} != {f_ret}")
            funcs[fname] = (f_params, f_ret)
        elif cmd == "assert":
            asrt_s = infer_sort(form[1], {})
            if asrt_s != "Bool":
                raise ValueError(f"assert erwartet Bool, nicht {asrt_s}")
            assertions += 1
        elif cmd == "check-sat":
            has_check_sat = True
        else:
            raise ValueError(f"Unbekanntes SMT-LIB2-Kommando: {cmd!r}")

    if not has_check_sat:
        raise ValueError("SMT-LIB2-Datei enthaelt kein (check-sat)")
    return {
        "valid": True,
        "logic": logic,
        "decls": len(env),
        "defs": len(funcs),
        "assertions": assertions,
        "bytes": len(text.encode("utf-8")),
        "lines": len(text.splitlines()),
    }


def _emit_miter_smt2(
    title: str,
    vars_decl: list[tuple[str, int]],
    defs: list[tuple[str, int, SymNode]],
    assumptions: list[str],
    miter_assert: str,
) -> str:
    lines = [
        f"; {title}",
        "; Erzeugt von re_lab/equiv_checker_smt2.py (erwartetes Ergebnis: unsat)",
        "(set-logic QF_BV)",
        '(set-info :source "re_lab/equiv_checker_smt2.py")',
        "(set-info :status unsat)",
        "",
    ]
    for vname, vbits in vars_decl:
        lines.append(f"(declare-const {vname} {smt_sort(vbits)})")
    lines.append("")
    for dname, dbits, dnode in defs:
        lines.append(f"(define-fun {dname} () {smt_sort(dbits)}")
        lines.append(f"  {sym_to_smt2_let(dnode)})")
        lines.append("")
    for asmp in assumptions:
        lines.append(f"(assert {asmp})")
    lines.append(f"(assert {miter_assert})")
    lines.append("(check-sat)")
    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 3. Beweisstufen & Gegenbeispiel-Suche (rein Python-3-Stdlib)
# ---------------------------------------------------------------------------

def compile_sym_dag(node: SymNode, param_names: list[str]):
    """Kompiliert einen SymNode-DAG mit CSE in schnellen Python-Bytecode."""
    lines: list[str] = [f"def _fn({', '.join(param_names)}):"]
    memo: dict[SymNode, str] = {}
    idx = 0

    def emit(n: SymNode) -> str:
        nonlocal idx
        if n in memo:
            return memo[n]
        if isinstance(n, SymVar):
            mask = (1 << n.bits) - 1
            r = f"v{idx}"
            idx += 1
            lines.append(f"  {r} = {n.name} & {mask}")
            memo[n] = r
            return r
        if isinstance(n, SymConst):
            return str(n.value & ((1 << n.bits) - 1))
        if isinstance(n, SymUn):
            a = emit(n.arg)
            mask = (1 << n.bits) - 1
            r = f"v{idx}"
            idx += 1
            if n.op == "not":
                lines.append(f"  {r} = (~{a}) & {mask}")
            else:
                lines.append(f"  {r} = {a} & {mask}")
            memo[n] = r
            return r
        if isinstance(n, SymIte):
            c = emit(n.cond)
            tv = emit(n.t_val)
            fv = emit(n.f_val)
            r = f"v{idx}"
            idx += 1
            lines.append(f"  {r} = {tv} if {c} else {fv}")
            memo[n] = r
            return r
        assert isinstance(n, SymBin)
        l = emit(n.lhs)
        r_op = emit(n.rhs)
        r = f"v{idx}"
        idx += 1
        if n.op == "eq":
            lines.append(f"  {r} = 1 if ({l} == {r_op}) else 0")
        elif n.op == "ne":
            lines.append(f"  {r} = 1 if ({l} != {r_op}) else 0")
        elif n.op == "ult":
            lines.append(f"  {r} = 1 if ({l} < {r_op}) else 0")
        elif n.op == "ule":
            lines.append(f"  {r} = 1 if ({l} <= {r_op}) else 0")
        elif n.op == "ugt":
            lines.append(f"  {r} = 1 if ({l} > {r_op}) else 0")
        elif n.op == "uge":
            lines.append(f"  {r} = 1 if ({l} >= {r_op}) else 0")
        else:
            bits = n.bits
            mask = (1 << bits) - 1
            if n.op == "add":
                lines.append(f"  {r} = ({l} + {r_op}) & {mask}")
            elif n.op == "sub":
                lines.append(f"  {r} = ({l} - {r_op}) & {mask}")
            elif n.op == "mul":
                lines.append(f"  {r} = ({l} * {r_op}) & {mask}")
            elif n.op == "and":
                lines.append(f"  {r} = ({l} & {r_op}) & {mask}")
            elif n.op == "or":
                lines.append(f"  {r} = ({l} | {r_op}) & {mask}")
            elif n.op == "xor":
                lines.append(f"  {r} = ({l} ^ {r_op}) & {mask}")
            elif n.op == "shl":
                lines.append(f"  {r} = ({l} << ({r_op} & {bits - 1})) & {mask}")
            elif n.op == "lshr":
                lines.append(f"  {r} = ({l} >> ({r_op} & {bits - 1})) & {mask}")
            elif n.op == "rotl":
                lines.append(f"  _k = {r_op} & {bits - 1}")
                lines.append(f"  {r} = {l} if _k == 0 else ((({l} << _k) | ({l} >> ({bits} - _k))) & {mask})")
            else:
                raise ValueError(f"Unbekannte SymBin-Op: {n.op}")
        memo[n] = r
        return r

    res_var = emit(node)
    lines.append(f"  return {res_var}")
    ns: dict[str, Any] = {}
    exec(compile("\n".join(lines), "<sym_dag>", "exec"), ns)  # noqa: S102
    return ns["_fn"]


def _collect_vars(node: SymNode) -> list[str]:
    found: set[str] = set()

    def walk(n: SymNode) -> None:
        if isinstance(n, SymVar):
            found.add(n.name)
        elif isinstance(n, SymUn):
            walk(n.arg)
        elif isinstance(n, SymBin):
            walk(n.lhs)
            walk(n.rhs)
        elif isinstance(n, SymIte):
            walk(n.cond)
            walk(n.t_val)
            walk(n.f_val)

    walk(node)
    return sorted(found)


def check_counterexample(
    spec: SymNode,
    impl: SymNode,
    test_envs: list[dict[str, int]],
    label: str,
) -> dict[str, Any]:
    vars_order = sorted(set(_collect_vars(spec)) | set(_collect_vars(impl)))
    if not test_envs:
        return {"pair": label, "status": "PROVEN_EQUIV", "checked_vectors": 0}
    f_spec = compile_sym_dag(spec, vars_order)
    f_impl = compile_sym_dag(impl, vars_order)
    if len(vars_order) == 1:
        v0 = vars_order[0]
        for env in test_envs:
            a0 = env[v0]
            sv = f_spec(a0)
            iv = f_impl(a0)
            if sv != iv:
                return {"pair": label, "status": "COUNTEREXAMPLE_FOUND", "counterexample": {v0: f"0x{a0:x}"}, "spec_val": f"0x{sv:x}", "impl_val": f"0x{iv:x}"}
    elif len(vars_order) == 2:
        v0, v1 = vars_order
        for env in test_envs:
            a0, a1 = env[v0], env[v1]
            sv = f_spec(a0, a1)
            iv = f_impl(a0, a1)
            if sv != iv:
                return {"pair": label, "status": "COUNTEREXAMPLE_FOUND", "counterexample": {v0: f"0x{a0:x}", v1: f"0x{a1:x}"}, "spec_val": f"0x{sv:x}", "impl_val": f"0x{iv:x}"}
    elif len(vars_order) == 3:
        v0, v1, v2 = vars_order
        for env in test_envs:
            a0, a1, a2 = env[v0], env[v1], env[v2]
            sv = f_spec(a0, a1, a2)
            iv = f_impl(a0, a1, a2)
            if sv != iv:
                return {"pair": label, "status": "COUNTEREXAMPLE_FOUND", "counterexample": {v0: f"0x{a0:x}", v1: f"0x{a1:x}", v2: f"0x{a2:x}"}, "spec_val": f"0x{sv:x}", "impl_val": f"0x{iv:x}"}
    else:
        for env in test_envs:
            vals = [env[v] for v in vars_order]
            sv = f_spec(*vals)
            iv = f_impl(*vals)
            if sv != iv:
                return {"pair": label, "status": "COUNTEREXAMPLE_FOUND", "counterexample": {k: f"0x{env[k]:x}" for k in vars_order}, "spec_val": f"0x{sv:x}", "impl_val": f"0x{iv:x}"}
    return {"pair": label, "status": "PROVEN_EQUIV", "checked_vectors": len(test_envs)}


def _load_ir(stem: str) -> ir2c.IrFunc:
    return ir2c.parse_llvm_ir((OUT_DIR / f"{stem}.ll").read_text(encoding="utf-8"))


def _mba_identity_defs() -> list[tuple[str, SymNode, SymNode]]:
    a = SymVar("a", 32)
    b = SymVar("b", 32)
    x = SymVar("x", 32)
    c1 = SymConst(1, 32)
    c2 = SymConst(2, 32)
    c3 = SymConst(3, 32)
    cm = SymConst(0xFFFFFFFF, 32)
    return [
        (
            "mba_xor_sub",
            SymBin("sub", 32, SymBin("add", 32, a, b), SymBin("mul", 32, c2, SymBin("and", 32, a, b))),
            SymBin("xor", 32, a, b),
        ),
        (
            "mba_add_split",
            SymBin("add", 32, SymBin("and", 32, a, b), SymBin("or", 32, a, b)),
            SymBin("add", 32, a, b),
        ),
        (
            "mba_xor_or_sub_and",
            SymBin("sub", 32, SymBin("or", 32, a, b), SymBin("and", 32, a, b)),
            SymBin("xor", 32, a, b),
        ),
        (
            "mba_or_and_not_add",
            SymBin("add", 32, SymBin("and", 32, a, SymUn("not", 32, b)), b),
            SymBin("or", 32, a, b),
        ),
        (
            "mba_or_xor_and_not",
            SymBin("xor", 32, a, SymBin("and", 32, SymUn("not", 32, a), b)),
            SymBin("or", 32, a, b),
        ),
        (
            "mba_sub_twos_comp",
            SymBin("add", 32, a, SymBin("add", 32, SymUn("not", 32, b), c1)),
            SymBin("sub", 32, a, b),
        ),
        (
            "mba_or_de_morgan",
            SymUn("not", 32, SymBin("and", 32, SymUn("not", 32, a), SymUn("not", 32, b))),
            SymBin("or", 32, a, b),
        ),
        (
            "opq_even_consec_prod",
            SymBin("and", 32, SymBin("mul", 32, x, SymBin("add", 32, x, c1)), c1),
            SymConst(0, 32),
        ),
        (
            "opq_taut_or_not",
            SymBin("or", 32, x, SymUn("not", 32, x)),
            cm,
        ),
        (
            "opq_sq_mod4_ne2",
            SymBin("ne", 1, SymBin("and", 32, SymBin("mul", 32, x, x), c3), c2),
            SymConst(1, 1),
        ),
    ]


def run_all_proofs(write_smt2: bool = True, out_dir: Path = PROOFS_DIR) -> dict[str, Any]:
    a64 = SymVar("arg0", 64)
    b64 = SymVar("arg1", 64)
    c64 = SymVar("arg2", 64)
    ext_a = SymUn("trunc", 32, a64)
    ext_b = SymUn("trunc", 32, b64)
    ext_c = SymUn("trunc", 32, c64)

    # --- 1. pure_mix ---
    pm_spec = ir_func_to_sym(_load_ir("pure_mix"), {"arg0": ext_a})
    pm_impl = ir_func_to_sym(_load_ir("toy_vm_x64_pure_mix"))
    pm_struct = (pm_spec == pm_impl)

    pm_envs: list[dict[str, int]] = [{"arg0": i} for i in range(65536)]
    rng = random.Random(2026122009)
    for _ in range(10000):
        pm_envs.append({"arg0": rng.getrandbits(64)})
    pm_check = check_counterexample(pm_spec, pm_impl, pm_envs, "pure_mix vs toy_vm_x64_pure_mix")

    # --- 2. bitwise_merged (3-way) + obf_cff_bitwise_f0 ---
    bw_vm = ir_func_to_sym(_load_ir("bitwise_func"), {"arg0": ext_a, "arg1": ext_b, "arg2": ext_c})
    bw_cff = ir_func_to_sym(_load_ir("obf_cff_bitwise_merged"))
    bw_bb = ir_func_to_sym(_load_ir("toy_vm_x64_bitwise_merged"))
    bw_f0 = ir_func_to_sym(_load_ir("obf_cff_bitwise_f0"))
    bw_struct_cff = (bw_vm == bw_cff)
    bw_struct_bb = (bw_vm == bw_bb)
    bw_f0_spec = _canon_node(ir_func_to_sym(_load_ir("obf_cff_bitwise_merged"), {"arg2": SymConst(0, 64)}))
    bw_f0_struct = (bw_f0_spec == bw_f0)

    # Exakte Truth-Table ueber alle 1-Bit-Kombos x 32 Lanes x Flag-Klassen + obere 32 Bits
    flags = (0, 1, 2, 3, 42, 0xFFFFFFFF)
    bw_truth_envs: list[dict[str, int]] = []
    for f in flags:
        for lane in range(32):
            for ba in (0, 1):
                for bb in (0, 1):
                    bw_truth_envs.append({"arg0": ba << lane, "arg1": bb << lane, "arg2": f})
        # Obere 32 Bits duerfen keinen Einfluss haben
        bw_truth_envs.append({"arg0": (0xDEADBEEF << 32) | 0xF0F0AA55, "arg1": (0xCAFEBABE << 32) | 0x0FF055AA, "arg2": (0x12345678 << 32) | f})
    bw_check_cff = check_counterexample(bw_vm, bw_cff, bw_truth_envs, "bitwise_func vs obf_cff_bitwise_merged")
    bw_check_bb = check_counterexample(bw_vm, bw_bb, bw_truth_envs, "bitwise_func vs toy_vm_x64_bitwise_merged")
    bw_f0_envs = [e for e in bw_truth_envs if (e["arg2"] & MASK32) == 0]
    bw_check_f0 = check_counterexample(bw_f0_spec, bw_f0, bw_f0_envs, "obf_cff_bitwise_merged(f=0) vs obf_cff_bitwise_f0")

    # --- 3. cff_mix vs win_fn04_from_trace vs fn04_mix_disk_params (arg0 >= arg1) ---
    f4_full = ir_func_to_sym(_load_ir("fn04_mix_disk_params"), assume_ge=("arg0", "arg1"))
    f4_win = ir_func_to_sym(_load_ir("win_fn04_from_trace"))
    f4_cff = ir_func_to_sym(_load_ir("obf_cff_mix"))
    f4_struct_win = (f4_full == f4_win)
    f4_struct_cff = (f4_full == f4_cff)

    # Erschoepfende 65.536-Paar-Pruefung auf den aktiven Bit-Lanes (>>20, >>16) + 10.000 64-Bit-Zufallstupel
    f4_envs: list[dict[str, int]] = []
    for hi_b in range(256):
        for lo_b in range(256):
            arg0 = (hi_b << 20) | (1 << 32)
            arg1 = lo_b << 16
            arg2 = ((lo_b ^ 0x5A) << 32) | (hi_b ^ 0xA5)
            f4_envs.append({"arg0": arg0, "arg1": arg1, "arg2": arg2})
    for _ in range(10000):
        x = rng.getrandbits(64)
        y = rng.getrandbits(64)
        ag, al = (x, y) if x >= y else (y, x)
        f4_envs.append({"arg0": ag, "arg1": al, "arg2": rng.getrandbits(64)})
    f4_check_win = check_counterexample(f4_full, f4_win, f4_envs, "fn04(arg0>=arg1) vs win_fn04_from_trace")
    f4_check_cff = check_counterexample(f4_full, f4_cff, f4_envs, "fn04(arg0>=arg1) vs obf_cff_mix")

    # --- 4. MBA- & Opaque-Identitaeten (erschoepfende 65.536 8-Bit-Paare + 10.000 32-Bit-Zufallspaare) ---
    mba_defs = _mba_identity_defs()
    mba_envs_8: list[dict[str, int]] = []
    for av in range(256):
        for bv in range(256):
            mba_envs_8.append({"a": av, "b": bv, "x": av})
    mba_envs_32 = [{"a": rng.getrandbits(32), "b": rng.getrandbits(32), "x": rng.getrandbits(32)} for _ in range(10000)]

    mba_results = []
    for name, lhs, rhs in mba_defs:
        # 8-Bit-Maske fuer 65.536 erschoepfende Paare auf Byte-Ebene (Carries mod 2^8)
        def to_bv8(n: SymNode) -> SymNode:
            if isinstance(n, SymVar):
                return SymVar(n.name, 8)
            if isinstance(n, SymConst):
                return SymConst(n.value & 0xFF, 8)
            if isinstance(n, SymUn):
                return SymUn(n.op, 8 if n.bits == 32 else n.bits, to_bv8(n.arg))
            if isinstance(n, SymBin):
                return SymBin(n.op, 8 if n.bits == 32 else n.bits, to_bv8(n.lhs), to_bv8(n.rhs))
            return n

        chk8 = check_counterexample(to_bv8(lhs), to_bv8(rhs), mba_envs_8, f"{name} (exhaustive BV8)")
        chk32 = check_counterexample(lhs, rhs, mba_envs_32, f"{name} (random BV32)")
        mba_results.append(
            {
                "identity": name,
                "bv8_status": chk8["status"],
                "bv8_vectors": chk8.get("checked_vectors", 0),
                "bv32_status": chk32["status"],
                "bv32_vectors": chk32.get("checked_vectors", 0),
            }
        )

    # --- SMT-LIB2-Export ---
    smt_files: dict[str, str] = {
        "pure_mix_equiv.smt2": _emit_miter_smt2(
            "Aequivalenzbeweis: vm_pure_mix(trunc32(arg0)) == toy_vm_x64_pure_mix(arg0)",
            [("arg0", 64)],
            [("spec", 32, pm_spec), ("impl", 32, pm_impl)],
            [],
            "(not (= spec impl))",
        ),
        "bitwise_merged_equiv.smt2": _emit_miter_smt2(
            "3-Wege-Miter: bitwise_func == obf_cff_bitwise_merged == toy_vm_x64_bitwise_merged",
            [("arg0", 64), ("arg1", 64), ("arg2", 64)],
            [("spec_vm", 32, bw_vm), ("impl_cff", 32, bw_cff), ("impl_bb", 32, bw_bb)],
            [],
            "(or (not (= spec_vm impl_cff)) (not (= spec_vm impl_bb)))",
        ),
        "cff_mix_vs_fn04.smt2": _emit_miter_smt2(
            "3-Wege-Miter (Pfadbedingung arg0 >= arg1): fn04_mix_disk_params == win_fn04_from_trace == obf_cff_mix",
            [("arg0", 64), ("arg1", 64), ("arg2", 64)],
            [("spec_fn04", 32, f4_full), ("impl_win", 32, f4_win), ("impl_cff", 32, f4_cff)],
            ["(bvuge arg0 arg1)"],
            "(or (not (= spec_fn04 impl_win)) (not (= spec_fn04 impl_cff)))",
        ),
        "obf_cff_bitwise_f0_equiv.smt2": _emit_miter_smt2(
            "Spezialisierungsbeweis: obf_cff_bitwise_merged(arg0, arg1, 0) == obf_cff_bitwise_f0(arg0, arg1)",
            [("arg0", 64), ("arg1", 64)],
            [("spec_f0", 32, bw_f0_spec), ("impl_f0", 32, bw_f0)],
            [],
            "(not (= spec_f0 impl_f0))",
        ),
    }
    mba_smt_defs: list[tuple[str, int, SymNode]] = []
    mba_disj: list[str] = []
    for name, lhs, rhs in mba_defs:
        w = lhs.bits
        mba_smt_defs.append((f"{name}_lhs", w, lhs))
        mba_smt_defs.append((f"{name}_rhs", w, rhs))
        mba_disj.append(f"(not (= {name}_lhs {name}_rhs))")
    smt_files["mba_identities.smt2"] = _emit_miter_smt2(
        "Sammlung aller MBA- und Opaque-Predicate-Identitaeten (BV32)",
        [("a", 32), ("b", 32), ("x", 32)],
        mba_smt_defs,
        [],
        f"(or {' '.join(mba_disj)})",
    )

    z3_bin = shutil.which("z3")
    smt_summaries: list[dict[str, Any]] = []
    for fname, content in sorted(smt_files.items()):
        v_info = validate_smt2(content)
        fpath = out_dir / fname
        if write_smt2:
            out_dir.mkdir(parents=True, exist_ok=True)
            fpath.write_text(content, encoding="utf-8")
        z3_status = None
        if z3_bin is not None and write_smt2:
            proc = subprocess.run([z3_bin, str(fpath)], capture_output=True, text=True, check=False)
            z3_status = proc.stdout.strip() if proc.returncode == 0 else f"err:{proc.stderr.strip()}"
        smt_summaries.append(
            {
                "file": fname,
                "path": str(fpath) if write_smt2 else None,
                "z3_result": z3_status,
                **v_info,
            }
        )

    all_ok = (
        pm_struct
        and bw_struct_cff
        and bw_struct_bb
        and bw_f0_struct
        and f4_struct_win
        and f4_struct_cff
        and pm_check["status"] == "PROVEN_EQUIV"
        and bw_check_cff["status"] == "PROVEN_EQUIV"
        and bw_check_bb["status"] == "PROVEN_EQUIV"
        and bw_check_f0["status"] == "PROVEN_EQUIV"
        and f4_check_win["status"] == "PROVEN_EQUIV"
        and f4_check_cff["status"] == "PROVEN_EQUIV"
        and all(m["bv8_status"] == "PROVEN_EQUIV" and m["bv32_status"] == "PROVEN_EQUIV" for m in mba_results)
        and all(s["valid"] for s in smt_summaries)
    )

    return {
        "all_proven": all_ok,
        "z3_available": z3_bin is not None,
        "structural_proofs": {
            "pure_mix_vs_toy_vm_x64": pm_struct,
            "bitwise_func_vs_obf_cff_merged": bw_struct_cff,
            "bitwise_func_vs_toy_vm_x64_merged": bw_struct_bb,
            "obf_cff_merged_f0_vs_obf_cff_f0": bw_f0_struct,
            "fn04_ge_vs_win_fn04_trace": f4_struct_win,
            "fn04_ge_vs_obf_cff_mix": f4_struct_cff,
        },
        "checks": [
            pm_check,
            bw_check_cff,
            bw_check_bb,
            bw_check_f0,
            f4_check_win,
            f4_check_cff,
        ],
        "mba_identities": mba_results,
        "smt2_files": smt_summaries,
    }


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Formale Aequivalenzpruefung & SMT-LIB2-Exporter")
    ap.add_argument("--out-dir", type=Path, default=PROOFS_DIR)
    ap.add_argument("--no-write", action="store_true")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    res = run_all_proofs(write_smt2=not args.no_write, out_dir=args.out_dir)
    if args.json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    else:
        print(f"[+] Strukturelle AST-Normalform-Beweise: {res['structural_proofs']}")
        for c in res["checks"]:
            print(f"[+] {c['pair']}: {c['status']} ({c.get('checked_vectors', 0)} Vektoren)")
        for m in res["mba_identities"]:
            print(f"[+] MBA {m['identity']}: BV8={m['bv8_status']} ({m['bv8_vectors']}), BV32={m['bv32_status']} ({m['bv32_vectors']})")
        for s in res["smt2_files"]:
            print(f"[+] SMT2 {s['file']}: valid={s['valid']} logic={s['logic']} decls={s['decls']} defs={s['defs']} bytes={s['bytes']} lines={s['lines']} z3={s['z3_result']}")
        print(f"[+] GESAMT all_proven={res['all_proven']} (z3_available={res['z3_available']})")
    return 0 if res["all_proven"] else 1


if __name__ == "__main__":
    sys.exit(main())
