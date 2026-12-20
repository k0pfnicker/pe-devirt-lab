#!/usr/bin/env python3
"""Rein statischer Trace-zu-LLVM-IR-Lifter & MBA-Simplifier (Python-3-Stdlib).

Setzt die hackyboiz-Pipeline (T' -> Symbolische Ausfuehrung -> Algebra/MBA-
Simplifikation -> Multi-Branch-CFG-Merge ueber vbraddr -> SSA LLVM IR) fuer
unsere eigene Lehr-Stack-VM (re_lab/toy_stack_vm.*) um.

Keine Drittpakete, kein pip-Install, kein VMProtect-Code/Disassembly.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import sys
from typing import Optional


MASK32 = 0xFFFFFFFF
LAB_DIR = Path(__file__).resolve().parent
TRACES_DIR = LAB_DIR / "traces"
OUT_DIR = LAB_DIR / "out"


# ---------------------------------------------------------------------------
# 1. Bitvektor-AST (32 Bit, unveraenderlich & hashbar)
# ---------------------------------------------------------------------------

def u32(val: int) -> int:
    return val & MASK32


def rotl32(x: int, r: int) -> int:
    x &= MASK32
    r &= 31
    if r == 0:
        return x
    return ((x << r) | (x >> (32 - r))) & MASK32


class Expr:
    """Basisklasse fuer unveraenderliche 32-Bit-Bitvektor-AST-Knoten."""

    def sort_key(self) -> tuple:
        raise NotImplementedError


@dataclass(frozen=True)
class Arg(Expr):
    index: int

    def sort_key(self) -> tuple:
        return (1, self.index)

    def __str__(self) -> str:
        return f"arg{self.index}"


@dataclass(frozen=True)
class Const(Expr):
    value: int

    def __post_init__(self) -> None:
        object.__setattr__(self, "value", u32(self.value))

    def sort_key(self) -> tuple:
        return (3, self.value)

    def __str__(self) -> str:
        return f"0x{self.value:08x}"


@dataclass(frozen=True)
class Not(Expr):
    x: Expr

    def sort_key(self) -> tuple:
        return (2, "not", self.x.sort_key())

    def __str__(self) -> str:
        return f"(~{self.x})"


@dataclass(frozen=True)
class BinOp(Expr):
    op: str  # add, sub, mul, xor, and, or, rotl32, shl, lshr
    lhs: Expr
    rhs: Expr

    def sort_key(self) -> tuple:
        return (2, self.op, self.lhs.sort_key(), self.rhs.sort_key())

    def __str__(self) -> str:
        sym = {
            "add": "+",
            "sub": "-",
            "mul": "*",
            "xor": "^",
            "and": "&",
            "or": "|",
            "shl": "<<",
            "lshr": ">>",
        }
        if self.op == "rotl32":
            return f"rotl32({self.lhs}, {self.rhs})"
        return f"({self.lhs} {sym[self.op]} {self.rhs})"


COMMUTATIVE_OPS = frozenset({"add", "mul", "xor", "and", "or"})
ASSOCIATIVE_COMMUTATIVE_OPS = frozenset({"add", "mul", "xor", "and", "or"})


def tree_node_count(expr: Expr) -> int:
    if isinstance(expr, (Arg, Const)):
        return 1
    if isinstance(expr, Not):
        return 1 + tree_node_count(expr.x)
    assert isinstance(expr, BinOp)
    return 1 + tree_node_count(expr.lhs) + tree_node_count(expr.rhs)


def dag_node_count(expr: Expr) -> int:
    seen: set[Expr] = set()

    def visit(e: Expr) -> None:
        if e in seen:
            return
        seen.add(e)
        if isinstance(e, Not):
            visit(e.x)
        elif isinstance(e, BinOp):
            visit(e.lhs)
            visit(e.rhs)

    visit(expr)
    return len(seen)


def max_arg_index(expr: Expr) -> int:
    if isinstance(expr, Arg):
        return expr.index
    if isinstance(expr, Const):
        return -1
    if isinstance(expr, Not):
        return max_arg_index(expr.x)
    assert isinstance(expr, BinOp)
    return max(max_arg_index(expr.lhs), max_arg_index(expr.rhs))


def eval_expr(expr: Expr, args: list[int] | tuple[int, ...]) -> int:
    if isinstance(expr, Arg):
        return u32(args[expr.index])
    if isinstance(expr, Const):
        return expr.value
    if isinstance(expr, Not):
        return u32(~eval_expr(expr.x, args))
    assert isinstance(expr, BinOp)
    a = eval_expr(expr.lhs, args)
    b = eval_expr(expr.rhs, args)
    if expr.op == "add":
        return u32(a + b)
    if expr.op == "sub":
        return u32(a - b)
    if expr.op == "mul":
        return u32(a * b)
    if expr.op == "xor":
        return u32(a ^ b)
    if expr.op == "and":
        return u32(a & b)
    if expr.op == "or":
        return u32(a | b)
    if expr.op == "rotl32":
        return rotl32(a, b)
    if expr.op == "shl":
        return u32(a << (b & 31))
    if expr.op == "lshr":
        return u32(a >> (b & 31))
    raise ValueError(f"Unbekannter Operator: {expr.op}")


# ---------------------------------------------------------------------------
# 2. Trace-Parser (r:/i:-Format + # META_JSON: + vbraddr)
# ---------------------------------------------------------------------------

@dataclass
class TraceEvent:
    step: int
    vip: int
    op: str
    code: int
    imm: Optional[int]
    val: Optional[int]
    lhs: Optional[int]
    rhs: Optional[int]
    res: Optional[int]
    ret: Optional[int]
    is_branch: bool
    vbraddr: Optional[int]
    fallthrough: Optional[int]
    taken: bool
    next_vip: int
    halted: bool
    regs_before: dict[int, int]
    zf_before: int


@dataclass
class ParsedTrace:
    path: Path
    meta: dict
    events: list[TraceEvent]


def _parse_kv(payload: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for item in payload.strip().split(";"):
        if not item:
            continue
        k, v = item.split("=", 1)
        out[k.strip()] = v.strip()
    return out


def _parse_int(val: Optional[str]) -> Optional[int]:
    if val is None:
        return None
    return int(val, 0)


def parse_trace(path: Path) -> ParsedTrace:
    meta: dict = {}
    events: list[TraceEvent] = []
    pending_r: Optional[dict[str, str]] = None

    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("# META_JSON:"):
            meta = json.loads(line.split(":", 1)[1].strip())
            continue
        if line.startswith("#"):
            continue
        if line.startswith("r:"):
            pending_r = _parse_kv(line[2:])
            continue
        if line.startswith("i:"):
            if pending_r is None:
                raise ValueError(f"{path}: i:-Zeile ohne vorangehende r:-Zeile: {line}")
            ikv = _parse_kv(line[2:])
            regs = {i: int(pending_r[f"r{i}"], 0) for i in range(8) if f"r{i}" in pending_r}
            events.append(
                TraceEvent(
                    step=int(pending_r["step"], 0),
                    vip=int(ikv["vip"], 0),
                    op=ikv["op"],
                    code=int(ikv["code"], 0),
                    imm=_parse_int(ikv.get("imm")),
                    val=_parse_int(ikv.get("val")),
                    lhs=_parse_int(ikv.get("lhs")),
                    rhs=_parse_int(ikv.get("rhs")),
                    res=_parse_int(ikv.get("res")),
                    ret=_parse_int(ikv.get("ret")),
                    is_branch=(ikv.get("is_branch", "0") == "1"),
                    vbraddr=_parse_int(ikv.get("vbraddr")),
                    fallthrough=_parse_int(ikv.get("fallthrough")),
                    taken=(ikv.get("taken", "0") == "1"),
                    next_vip=int(ikv["next_vip"], 0),
                    halted=(ikv.get("halted", "0") == "1"),
                    regs_before=regs,
                    zf_before=int(pending_r.get("zf", "0"), 0),
                )
            )
            pending_r = None
            continue
        raise ValueError(f"{path}: Unbekannte Trace-Zeile: {line}")

    if pending_r is not None:
        raise ValueError(f"{path}: Unabgeschlossenes r:/i:-Paar am Dateiende")
    if not events:
        raise ValueError(f"{path}: Trace enthaelt keine Instruktionen")
    return ParsedTrace(path=path, meta=meta, events=events)


# ---------------------------------------------------------------------------
# 3. Symbolische Stack-Ausfuehrung (T' -> symbolischer AST + Pfadbedingungen)
# ---------------------------------------------------------------------------

@dataclass
class BranchDecision:
    cmp_vip: int
    jz_vip: int
    lhs_raw: Expr
    rhs_raw: Expr
    target_vip: int
    fallthrough_vip: int
    taken: bool
    next_vip: int


@dataclass
class SymbolicTraceResult:
    trace: ParsedTrace
    ret_raw: Expr
    ret_vip: int
    branches: list[BranchDecision]
    argc: int
    op_stats: dict[str, int]


BINOP_MAP = {
    "OP_ADD": "add",
    "OP_SUB": "sub",
    "OP_MUL": "mul",
    "OP_XOR": "xor",
    "OP_AND": "and",
    "OP_OR": "or",
    "OP_ROTL32": "rotl32",
}


def execute_trace_symbolically(trace: ParsedTrace) -> SymbolicTraceResult:
    stack: list[Expr] = []
    regs: list[Expr] = [Const(0) for _ in range(8)]
    last_cmp: Optional[tuple[int, Expr, Expr]] = None
    branches: list[BranchDecision] = []
    ret_raw: Optional[Expr] = None
    ret_vip = 0
    op_stats: dict[str, int] = {}

    for ev in trace.events:
        op = ev.op
        op_stats[op] = op_stats.get(op, 0) + 1

        if op == "OP_PUSH":
            assert ev.imm is not None
            stack.append(Const(ev.imm))
        elif op == "OP_LOAD_ARG":
            assert ev.imm is not None
            stack.append(Arg(ev.imm))
        elif op == "OP_LOAD_REG":
            assert ev.imm is not None
            stack.append(regs[ev.imm])
        elif op == "OP_STORE_REG":
            assert ev.imm is not None
            regs[ev.imm] = stack.pop()
        elif op == "OP_DUP":
            stack.append(stack[-1])
        elif op == "OP_POP":
            stack.pop()
        elif op == "OP_NOP":
            pass
        elif op == "OP_NOT":
            x = stack.pop()
            stack.append(Not(x))
        elif op in BINOP_MAP:
            rhs = stack.pop()
            lhs = stack.pop()
            stack.append(BinOp(BINOP_MAP[op], lhs, rhs))
        elif op == "OP_CMP":
            rhs = stack.pop()
            lhs = stack.pop()
            last_cmp = (ev.vip, lhs, rhs)
        elif op == "OP_JZ":
            if last_cmp is None:
                raise ValueError(f"{trace.path}: OP_JZ @ 0x{ev.vip:04x} ohne vorangehendes OP_CMP")
            assert ev.vbraddr is not None and ev.fallthrough is not None
            branches.append(
                BranchDecision(
                    cmp_vip=last_cmp[0],
                    jz_vip=ev.vip,
                    lhs_raw=last_cmp[1],
                    rhs_raw=last_cmp[2],
                    target_vip=ev.vbraddr,
                    fallthrough_vip=ev.fallthrough,
                    taken=ev.taken,
                    next_vip=ev.next_vip,
                )
            )
        elif op == "OP_JMP":
            pass
        elif op == "OP_RET":
            ret_raw = stack.pop()
            ret_vip = ev.vip
            break
        else:
            raise ValueError(f"{trace.path}: Unbekannter Opcode {op!r} @ 0x{ev.vip:04x}")

    if ret_raw is None:
        raise ValueError(f"{trace.path}: Trace endet ohne OP_RET")

    meta_args = trace.meta.get("args", [])
    argc = max(len(meta_args), max_arg_index(ret_raw) + 1)
    for br in branches:
        argc = max(argc, max_arg_index(br.lhs_raw) + 1, max_arg_index(br.rhs_raw) + 1)

    return SymbolicTraceResult(
        trace=trace,
        ret_raw=ret_raw,
        ret_vip=ret_vip,
        branches=branches,
        argc=argc,
        op_stats=op_stats,
    )


# ---------------------------------------------------------------------------
# 4. Allgemeiner algebraischer & MBA-Fixpunkt-Simplifier (mod 2^32)
# ---------------------------------------------------------------------------

def _is_mul2(expr: Expr) -> Optional[Expr]:
    """Erkennt 2 * x, x * 2, x << 1 oder x + x."""
    if isinstance(expr, BinOp):
        if expr.op == "mul":
            if isinstance(expr.rhs, Const) and expr.rhs.value == 2:
                return expr.lhs
            if isinstance(expr.lhs, Const) and expr.lhs.value == 2:
                return expr.rhs
        if expr.op == "shl" and isinstance(expr.rhs, Const) and expr.rhs.value == 1:
            return expr.lhs
        if expr.op == "add" and expr.lhs == expr.rhs:
            return expr.lhs
    return None


def _as_pair(expr: Expr, op: str) -> Optional[tuple[Expr, Expr]]:
    if isinstance(expr, BinOp) and expr.op == op:
        return (expr.lhs, expr.rhs)
    return None


def _same_unordered(p1: tuple[Expr, Expr], p2: tuple[Expr, Expr]) -> bool:
    return (p1[0] == p2[0] and p1[1] == p2[1]) or (p1[0] == p2[1] and p1[1] == p2[0])


def _is_not_of(expr: Expr, target: Expr) -> bool:
    return (isinstance(expr, Not) and expr.x == target) or (
        isinstance(target, Not) and target.x == expr
    )


def _match_mba_add(lhs: Expr, rhs: Expr) -> Optional[Expr]:
    # (a | b) + (a & b) == a + b
    # (a ^ b) + 2*(a & b) == a + b
    # (a ^ b) + (a & b) == a | b
    # (a & ~b) + b == a | b  (und alle kommutativen Varianten)
    # (a - b) + b == a
    # (a + ~a) == 0xFFFFFFFF  (Zweierkomplement; loest Opaque Zero (t + ~t) + 1 automatisch!)
    if _is_not_of(lhs, rhs):
        return Const(MASK32)

    for first, second in ((lhs, rhs), (rhs, lhs)):
        p_or = _as_pair(first, "or")
        p_and = _as_pair(second, "and")
        if p_or and p_and and _same_unordered(p_or, p_and):
            return BinOp("add", p_or[0], p_or[1])

        p_xor = _as_pair(first, "xor")
        if p_xor and p_and and _same_unordered(p_xor, p_and):
            return BinOp("or", p_xor[0], p_xor[1])

        m2 = _is_mul2(second)
        if p_xor and m2 is not None:
            p_m2_and = _as_pair(m2, "and")
            if p_m2_and and _same_unordered(p_xor, p_m2_and):
                return BinOp("add", p_xor[0], p_xor[1])

        # (a & ~b) + b == a | b
        p_and_first = _as_pair(first, "and")
        if p_and_first:
            x, y = p_and_first
            if _is_not_of(y, second):
                return BinOp("or", x, second)
            if _is_not_of(x, second):
                return BinOp("or", y, second)

        # (a - b) + b == a
        p_sub = _as_pair(first, "sub")
        if p_sub and p_sub[1] == second:
            return p_sub[0]

    return None


def _match_mba_sub(lhs: Expr, rhs: Expr) -> Optional[Expr]:
    # (a + b) - 2*(a & b) == a ^ b
    # 2*(a | b) - (a ^ b) == a + b
    # (a | b) - (a & b)   == a ^ b
    # (a + b) - (a & b)   == a | b
    # (a + b) - (a | b)   == a & b
    # (~a | b) - (~a)     == a & b   (allgemein: (x | y) - x == ~x & y)
    # a - (a & ~b)        == a & b
    # (a + b) - a         == b
    p_lhs_add = _as_pair(lhs, "add")
    p_lhs_or = _as_pair(lhs, "or")
    p_rhs_and = _as_pair(rhs, "and")
    p_rhs_or = _as_pair(rhs, "or")
    p_rhs_xor = _as_pair(rhs, "xor")
    m2_lhs = _is_mul2(lhs)
    m2_rhs = _is_mul2(rhs)

    # (a + b) - 2*(a & b) == a ^ b
    if p_lhs_add and m2_rhs is not None:
        p_m2_and = _as_pair(m2_rhs, "and")
        if p_m2_and and _same_unordered(p_lhs_add, p_m2_and):
            return BinOp("xor", p_lhs_add[0], p_lhs_add[1])

    # 2*(a | b) - (a ^ b) == a + b
    if m2_lhs is not None and p_rhs_xor:
        p_m2_or = _as_pair(m2_lhs, "or")
        if p_m2_or and _same_unordered(p_m2_or, p_rhs_xor):
            return BinOp("add", p_rhs_xor[0], p_rhs_xor[1])

    # (a | b) - (a & b) == a ^ b
    if p_lhs_or and p_rhs_and and _same_unordered(p_lhs_or, p_rhs_and):
        return BinOp("xor", p_lhs_or[0], p_lhs_or[1])

    # (a + b) - (a & b) == a | b
    if p_lhs_add and p_rhs_and and _same_unordered(p_lhs_add, p_rhs_and):
        return BinOp("or", p_lhs_add[0], p_lhs_add[1])

    # (a + b) - (a | b) == a & b
    if p_lhs_add and p_rhs_or and _same_unordered(p_lhs_add, p_rhs_or):
        return BinOp("and", p_lhs_add[0], p_lhs_add[1])

    # (x | y) - x == ~x & y (und speziell (~a | b) - (~a) == a & b)
    if p_lhs_or:
        x, y = p_lhs_or
        if x == rhs:
            return BinOp("and", Not(rhs), y)
        if y == rhs:
            return BinOp("and", Not(rhs), x)

    # a - (a & ~b) == a & b
    if p_rhs_and:
        x, y = p_rhs_and
        if x == lhs:
            return BinOp("and", lhs, Not(y))
        if y == lhs:
            return BinOp("and", lhs, Not(x))

    # (a + b) - a == b
    if p_lhs_add:
        if p_lhs_add[0] == rhs:
            return p_lhs_add[1]
        if p_lhs_add[1] == rhs:
            return p_lhs_add[0]

    return None


def _simplify_once(expr: Expr) -> Expr:
    if isinstance(expr, (Arg, Const)):
        return expr

    if isinstance(expr, Not):
        x = _simplify_once(expr.x)
        if isinstance(x, Const):
            return Const(u32(~x.value))
        if isinstance(x, Not):
            return x.x
        # De-Morgan-Vereinfachungen, die mindestens eine Negation eliminieren
        if isinstance(x, BinOp) and x.op == "or":
            if isinstance(x.lhs, Not) and isinstance(x.rhs, Not):
                return BinOp("and", x.lhs.x, x.rhs.x)
        if isinstance(x, BinOp) and x.op == "and":
            if isinstance(x.lhs, Not) and isinstance(x.rhs, Not):
                return BinOp("or", x.lhs.x, x.rhs.x)
        return Not(x)

    assert isinstance(expr, BinOp)
    op = expr.op
    lhs = _simplify_once(expr.lhs)
    rhs = _simplify_once(expr.rhs)

    # Kommutative Kanonisierung (Konstanten wandern nach rechts)
    if op in COMMUTATIVE_OPS and lhs.sort_key() > rhs.sort_key():
        lhs, rhs = rhs, lhs

    # Konstantenfaltung
    if isinstance(lhs, Const) and isinstance(rhs, Const):
        return Const(eval_expr(BinOp(op, lhs, rhs), ()))

    # Assoziatives Konstantenfalten: (x op c1) op c2 -> x op (c1 op c2)
    if op in ASSOCIATIVE_COMMUTATIVE_OPS and isinstance(rhs, Const):
        if isinstance(lhs, BinOp) and lhs.op == op and isinstance(lhs.rhs, Const):
            folded = Const(eval_expr(BinOp(op, lhs.rhs, rhs), ()))
            return BinOp(op, lhs.lhs, folded)

    # Algebraische / Boolesche Identitaeten
    if op == "add":
        if isinstance(rhs, Const) and rhs.value == 0:
            return lhs
        mba = _match_mba_add(lhs, rhs)
        if mba is not None:
            return mba
    elif op == "sub":
        if isinstance(rhs, Const) and rhs.value == 0:
            return lhs
        if lhs == rhs:
            return Const(0)
        mba = _match_mba_sub(lhs, rhs)
        if mba is not None:
            return mba
    elif op == "mul":
        if isinstance(rhs, Const):
            if rhs.value == 0:
                return Const(0)
            if rhs.value == 1:
                return lhs
    elif op == "xor":
        if isinstance(rhs, Const):
            if rhs.value == 0:
                return lhs
            if rhs.value == MASK32:
                return Not(lhs)
        if lhs == rhs:
            return Const(0)
        if _is_not_of(lhs, rhs):
            return Const(MASK32)
    elif op == "and":
        if isinstance(rhs, Const):
            if rhs.value == 0:
                return Const(0)
            if rhs.value == MASK32:
                return lhs
        if lhs == rhs:
            return lhs
        if _is_not_of(lhs, rhs):
            return Const(0)
        # Absorption: a & (a | b) == a
        for first, second in ((lhs, rhs), (rhs, lhs)):
            p_or = _as_pair(second, "or")
            if p_or and (p_or[0] == first or p_or[1] == first):
                return first
    elif op == "or":
        if isinstance(rhs, Const):
            if rhs.value == 0:
                return lhs
            if rhs.value == MASK32:
                return Const(MASK32)
        if lhs == rhs:
            return lhs
        if _is_not_of(lhs, rhs):
            return Const(MASK32)
        # Absorption: a | (a & b) == a
        for first, second in ((lhs, rhs), (rhs, lhs)):
            p_and = _as_pair(second, "and")
            if p_and and (p_and[0] == first or p_and[1] == first):
                return first
        # (a | b) & ~(a & b) wird im and-Zweig erfasst; hier noch (~a) | (~b) bleibt erhalten
    elif op == "rotl32":
        if isinstance(rhs, Const):
            masked = rhs.value & 31
            if masked == 0:
                return lhs
            if masked != rhs.value:
                return BinOp("rotl32", lhs, Const(masked))
    elif op in ("shl", "lshr"):
        if isinstance(rhs, Const):
            masked = rhs.value & 31
            if masked == 0:
                return lhs
            if masked != rhs.value:
                return BinOp(op, lhs, Const(masked))

    # Zusatzregel: (a | b) & ~(a & b) == a ^ b
    if op == "and":
        for first, second in ((lhs, rhs), (rhs, lhs)):
            p_or = _as_pair(first, "or")
            if p_or and isinstance(second, Not):
                p_and = _as_pair(second.x, "and")
                if p_and and _same_unordered(p_or, p_and):
                    return BinOp("xor", p_or[0], p_or[1])

    return BinOp(op, lhs, rhs)


def simplify(expr: Expr, max_iters: int = 64) -> tuple[Expr, int]:
    cur = expr
    iters = 0
    while iters < max_iters:
        iters += 1
        nxt = _simplify_once(cur)
        if nxt == cur:
            return cur, iters
        cur = nxt
    return cur, iters


# ---------------------------------------------------------------------------
# 5. Multi-Branch-CFG-Merger (vbraddr / symbolische OP_CMP+OP_JZ-Baeume)
# ---------------------------------------------------------------------------

@dataclass
class CfgLeaf:
    label: str
    ret_expr_raw: Expr
    ret_expr: Expr
    ret_vip: int
    trace_name: str
    guard_desc: str


@dataclass
class CfgBranch:
    label: str
    jz_vip: int
    vbraddr: int
    fallthrough_vip: int
    lhs: Expr
    rhs: Expr
    true_node: CfgNode
    false_node: CfgNode


CfgNode = CfgLeaf | CfgBranch


@dataclass
class LiftedFunction:
    func_name: str
    argc: int
    root: CfgNode
    merge_label: Optional[str]
    merge_vip: Optional[int]
    results: list[SymbolicTraceResult]


def _merge_sub_cfg(
    items: list[tuple[SymbolicTraceResult, Expr, list[BranchDecision]]],
    depth: int,
    label_hint: str,
    guard_desc: str,
) -> CfgNode:
    # Keine weiteren Verzweigungen -> Leaf-Block
    if all(len(brs) <= depth for _, _, brs in items):
        res0, simp0, _ = items[0]
        return CfgLeaf(
            label=label_hint,
            ret_expr_raw=res0.ret_raw,
            ret_expr=simp0,
            ret_vip=res0.ret_vip,
            trace_name=res0.trace.path.name,
            guard_desc=guard_desc,
        )

    # Alle aktiven Traces teilen denselben naechsten OP_JZ-VIP (vbraddr-Punkt)
    pivot_candidates = [brs[depth] for _, _, brs in items if len(brs) > depth]
    first_br = pivot_candidates[0]
    for br in pivot_candidates[1:]:
        if br.jz_vip != first_br.jz_vip:
            raise ValueError(
                f"Uneinheitlicher Branch-VIP an Tiefe {depth}: "
                f"0x{first_br.jz_vip:04x} vs 0x{br.jz_vip:04x}"
            )

    lhs_s, _ = simplify(first_br.lhs_raw)
    rhs_s, _ = simplify(first_br.rhs_raw)
    taken_items = [it for it in items if len(it[2]) > depth and it[2][depth].taken]
    fall_items = [it for it in items if len(it[2]) > depth and not it[2][depth].taken]
    if not taken_items or not fall_items:
        raise ValueError(
            f"OP_JZ @ 0x{first_br.jz_vip:04x} wurde nur in einer Richtung beobachtet; "
            "fuer vollstaendigen CFG werden beide Pfade benoetigt."
        )

    true_label = f"bb_{first_br.target_vip:04x}"
    false_next_vip = fall_items[0][2][depth].next_vip
    # Falls Fallthrough selbst ein weiterer Branch ist, nutze dessen VIP; sonst den Ziel-Block des Else-Pfads
    if any(len(it[2]) > depth + 1 for it in fall_items):
        false_label = f"bb_{false_next_vip:04x}"
    else:
        # Nutze den Ziel-VIP eines direkten OP_JMP direkt nach OP_JZ falls vorhanden, sonst fallthrough_vip
        else_target = false_next_vip
        for ev in fall_items[0][0].trace.events:
            if ev.vip >= false_next_vip and ev.op == "OP_JMP" and ev.vbraddr is not None:
                else_target = ev.vbraddr
                break
        false_label = f"bb_{else_target:04x}"

    true_guard = f"{lhs_s} == {rhs_s}" if guard_desc == "entry" else f"{guard_desc} && {lhs_s} == {rhs_s}"
    false_guard = f"{lhs_s} != {rhs_s}" if guard_desc == "entry" else f"{guard_desc} && {lhs_s} != {rhs_s}"
    true_node = _merge_sub_cfg(
        taken_items, depth + 1, true_label, true_guard
    )
    false_node = _merge_sub_cfg(
        fall_items, depth + 1, false_label, false_guard
    )
    return CfgBranch(
        label=label_hint,
        jz_vip=first_br.jz_vip,
        vbraddr=first_br.target_vip,
        fallthrough_vip=first_br.fallthrough_vip,
        lhs=lhs_s,
        rhs=rhs_s,
        true_node=true_node,
        false_node=false_node,
    )


def lift_traces(traces: list[ParsedTrace], func_name: Optional[str] = None) -> LiftedFunction:
    results = [execute_trace_symbolically(t) for t in traces]
    items = [(r, simplify(r.ret_raw)[0], r.branches) for r in results]
    name = func_name or results[0].trace.meta.get("function", "lifted_fn")
    argc = max(r.argc for r in results)

    root = _merge_sub_cfg(items, 0, "entry", "entry")
    if isinstance(root, CfgLeaf):
        return LiftedFunction(name, argc, root, None, root.ret_vip, results)

    ret_vips = {r.ret_vip for r in results}
    merge_vip = next(iter(ret_vips)) if len(ret_vips) == 1 else None
    merge_label = f"merge_{merge_vip:04x}" if merge_vip is not None else "merge"
    return LiftedFunction(name, argc, root, merge_label, merge_vip, results)


# ---------------------------------------------------------------------------
# 6. SSA-LLVM-IR-Generator (.ll)
# ---------------------------------------------------------------------------

def _fmt_operand(val: str) -> str:
    return val


def emit_llvm_ir(lifted: LiftedFunction, rotate_mode: str = "fshl") -> str:
    if rotate_mode not in ("fshl", "shifts"):
        raise ValueError(f"Unbekannter rotate_mode: {rotate_mode}")

    lines: list[str] = []
    uses_fshl = False
    ssa_idx = 0

    def fresh_ssa(prefix: str = "v") -> str:
        nonlocal ssa_idx
        name = f"%{prefix}{ssa_idx}"
        ssa_idx += 1
        return name

    def emit_expr(expr: Expr, out_lines: list[str]) -> str:
        nonlocal uses_fshl
        if isinstance(expr, Arg):
            return f"%arg{expr.index}"
        if isinstance(expr, Const):
            return str(expr.value)
        if isinstance(expr, Not):
            x = emit_expr(expr.x, out_lines)
            reg = fresh_ssa()
            out_lines.append(f"  {reg} = xor i32 {x}, {MASK32}")
            return reg
        assert isinstance(expr, BinOp)
        a = emit_expr(expr.lhs, out_lines)
        b = emit_expr(expr.rhs, out_lines)
        reg = fresh_ssa()
        if expr.op == "rotl32":
            if rotate_mode == "fshl":
                uses_fshl = True
                out_lines.append(
                    f"  {reg} = call i32 @llvm.fshl.i32(i32 {a}, i32 {a}, i32 {b})"
                )
            else:
                sh_amt = b
                r_amt = fresh_ssa()
                lhs_sh = fresh_ssa()
                rhs_sh = fresh_ssa()
                if isinstance(expr.rhs, Const):
                    m = expr.rhs.value & 31
                    out_lines.append(f"  {lhs_sh} = shl i32 {a}, {m}")
                    out_lines.append(f"  {rhs_sh} = lshr i32 {a}, {(32 - m) & 31}")
                else:
                    sh_amt = fresh_ssa()
                    sub_amt = fresh_ssa()
                    out_lines.append(f"  {sh_amt} = and i32 {b}, 31")
                    out_lines.append(f"  {sub_amt} = sub i32 32, {sh_amt}")
                    out_lines.append(f"  {r_amt} = and i32 {sub_amt}, 31")
                    out_lines.append(f"  {lhs_sh} = shl i32 {a}, {sh_amt}")
                    out_lines.append(f"  {rhs_sh} = lshr i32 {a}, {r_amt}")
                out_lines.append(f"  {reg} = or i32 {lhs_sh}, {rhs_sh}")
            return reg
        out_lines.append(f"  {reg} = {expr.op} i32 {a}, {b}")
        return reg

    body: list[str] = []
    phi_incoming: list[tuple[str, str]] = []

    def emit_node(node: CfgNode) -> None:
        if isinstance(node, CfgLeaf):
            body.append(f"{node.label}: ; {node.trace_name} | guard: {node.guard_desc}")
            val = emit_expr(node.ret_expr, body)
            if lifted.merge_label is None:
                body.append(f"  ret i32 {val}")
            else:
                phi_incoming.append((val, node.label))
                body.append(f"  br label %{lifted.merge_label}")
            return

        body.append(
            f"{node.label}: ; OP_JZ @ 0x{node.jz_vip:04x} -> vbraddr 0x{node.vbraddr:04x}"
        )
        lhs_v = emit_expr(node.lhs, body)
        rhs_v = emit_expr(node.rhs, body)
        cond_reg = fresh_ssa("cmp")
        body.append(f"  {cond_reg} = icmp eq i32 {lhs_v}, {rhs_v}")
        body.append(
            f"  br i1 {cond_reg}, label %{node.true_node.label}, label %{node.false_node.label}"
        )
        emit_node(node.true_node)
        emit_node(node.false_node)

    emit_node(lifted.root)
    if lifted.merge_label is not None:
        body.append(f"{lifted.merge_label}: ; gemeinsamer OP_RET-Join")
        pairs = ", ".join(f"[ {_fmt_operand(v)}, %{lbl} ]" for v, lbl in phi_incoming)
        ret_reg = fresh_ssa("ret")
        body.append(f"  {ret_reg} = phi i32 {pairs}")
        body.append(f"  ret i32 {ret_reg}")

    params = ", ".join(f"i32 %arg{i}" for i in range(lifted.argc))
    src_names = ", ".join(r.trace.path.name for r in lifted.results)
    lines.append(f"; Automatisch geliftet von re_lab/mini_lifter.py aus: {src_names}")
    lines.append("; Pipeline: Trace (T') -> Symbolische Stack-VM -> MBA-Fixpunkt -> CFG-Merge -> SSA LLVM IR")
    if uses_fshl:
        lines.append("declare i32 @llvm.fshl.i32(i32, i32, i32)")
        lines.append("")
    lines.append(f"define i32 @{lifted.func_name}({params}) {{")
    lines.extend(body)
    lines.append("}")
    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 7. Zusammenfassung & CLI
# ---------------------------------------------------------------------------

def summarize_lifted(lifted: LiftedFunction) -> dict:
    leaves: list[CfgLeaf] = []

    def collect(node: CfgNode) -> None:
        if isinstance(node, CfgLeaf):
            leaves.append(node)
        else:
            collect(node.true_node)
            collect(node.false_node)

    collect(lifted.root)

    paths_info = []
    for leaf, res in zip(leaves, lifted.results):
        simp, iters = simplify(leaf.ret_expr_raw)
        args = res.trace.meta.get("args", [])
        expected = res.trace.meta.get("expected")
        raw_val = eval_expr(leaf.ret_expr_raw, args)
        simp_val = eval_expr(simp, args)
        paths_info.append(
            {
                "trace": leaf.trace_name,
                "guard": leaf.guard_desc,
                "t_prime_vm_ops": res.trace.meta.get("t_prime_vm_ops", len(res.trace.events)),
                "raw_tree_nodes": tree_node_count(leaf.ret_expr_raw),
                "raw_dag_nodes": dag_node_count(leaf.ret_expr_raw),
                "simp_tree_nodes": tree_node_count(simp),
                "simp_dag_nodes": dag_node_count(simp),
                "simplify_iters": iters,
                "simplified_expr": str(simp),
                "trace_args_hex": res.trace.meta.get("args_hex", []),
                "expected_hex": f"0x{expected:08x}" if expected is not None else None,
                "raw_eval_hex": f"0x{raw_val:08x}",
                "simp_eval_hex": f"0x{simp_val:08x}",
                "match": (expected is None or (raw_val == expected and simp_val == expected)),
            }
        )

    return {
        "function": lifted.func_name,
        "argc": lifted.argc,
        "merge_label": lifted.merge_label,
        "paths": paths_info,
    }


def _default_jobs() -> list[tuple[str, list[Path], Path]]:
    return [
        ("vm_pure_mix", [TRACES_DIR / "pure_mix.trace"], OUT_DIR / "pure_mix.ll"),
        (
            "vm_bitwise_func",
            [
                TRACES_DIR / "bitwise_f0.trace",
                TRACES_DIR / "bitwise_f1.trace",
                TRACES_DIR / "bitwise_f2.trace",
            ],
            OUT_DIR / "bitwise_func.ll",
        ),
    ]


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Symbolischer Trace->MBA->LLVM-IR Lifter")
    parser.add_argument("--traces", nargs="+", type=Path, help="Eine oder mehrere .trace-Dateien")
    parser.add_argument("--out", type=Path, help="Ziel-.ll-Datei")
    parser.add_argument("--func", type=str, help="LLVM-Funktionsname (Default: aus META_JSON)")
    parser.add_argument("--rotate-mode", choices=("fshl", "shifts"), default="fshl")
    parser.add_argument("--json", action="store_true", help="Zusammenfassung als JSON ausgeben")
    args = parser.parse_args(argv)

    if args.traces:
        if not args.out:
            parser.error("--out ist zusammen mit --traces erforderlich")
        jobs = [(args.func, args.traces, args.out)]
    else:
        jobs = _default_jobs()

    summaries = []
    for func_name, trace_paths, out_path in jobs:
        parsed = [parse_trace(p) for p in trace_paths]
        lifted = lift_traces(parsed, func_name=func_name)
        ir_text = emit_llvm_ir(lifted, rotate_mode=args.rotate_mode)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(ir_text, encoding="utf-8")
        summary = summarize_lifted(lifted)
        summary["output_ll"] = str(out_path)
        summaries.append(summary)

    if args.json:
        print(json.dumps(summaries, indent=2))
    else:
        for s in summaries:
            print(f"[+] {s['function']} -> {s['output_ll']}")
            for p in s["paths"]:
                print(
                    f"    {p['trace']} ({p['guard']}): "
                    f"T'={p['t_prime_vm_ops']} | "
                    f"AST Tree {p['raw_tree_nodes']} -> {p['simp_tree_nodes']} "
                    f"(DAG {p['raw_dag_nodes']} -> {p['simp_dag_nodes']}) | "
                    f"{p['simplified_expr']} | "
                    f"eval={p['simp_eval_hex']} match={p['match']}"
                )

    all_ok = all(p["match"] for s in summaries for p in s["paths"])
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
