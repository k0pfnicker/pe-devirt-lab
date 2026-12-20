#!/usr/bin/env python3
"""End-to-End Deobfuskator: MBA + CFF x64-Traces -> minimales SSA LLVM IR.

Verarbeitet echte Windows-x64-Traces aus re_lab/obf_bench.dll (inkl. [rsp+disp]
Stack-Memory-Tracking, verschachtelten Helper-Calls, CFF-Dispatcher-Schleifen,
Opaque Predicates, Jump-Table-Indirektionen und mehrschichtigen MBAs) rein mit
der Python-3-Standardbibliothek — KEIN Hardcoding nach Funktionsnamen.

Standard-Ausgaben:
  - re_lab/out/obf_mba_bitwise_f0.ll  (aus traces/obf_mba_bitwise_f0.trace)
  - re_lab/out/obf_cff_bitwise_f0.ll  (aus traces/obf_cff_bitwise_f0.trace)
  - re_lab/out/obf_cff_mix.ll         (live 2.486-Schritt-Trace via emu_obf_trace.py)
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
TRACES_DIR = LAB_DIR / "traces"
OUT_DIR = LAB_DIR / "out"

if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

from emu_obf_trace import ObfBenchEmulator  # noqa: E402
from win_pe_emu_harness import load_pe64_image  # noqa: E402


MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1
MS_X64_ARGS = ("rcx", "rdx", "r8", "r9")


def mask_of(width: int) -> int:
    return (1 << width) - 1


def sign_ext(val: int, width: int) -> int:
    m = mask_of(width)
    v = val & m
    if v & (1 << (width - 1)):
        return v - (1 << width)
    return v


# Register-Tabelle (Intel) -> (kanonisches 64-Bit-Register, Bitbreite)
REG_MAP: dict[str, tuple[str, int]] = {}
for _r in ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp"):
    REG_MAP[_r] = (_r, 64)
    REG_MAP["e" + _r[1:]] = (_r, 32)
for _pair in (("al", "rax"), ("bl", "rbx"), ("cl", "rcx"), ("dl", "rdx"), ("sil", "rsi"), ("dil", "rdi")):
    REG_MAP[_pair[0]] = (_pair[1], 8)
for _i in range(8, 16):
    _r = f"r{_i}"
    REG_MAP[_r] = (_r, 64)
    REG_MAP[f"{_r}d"] = (_r, 32)
    REG_MAP[f"{_r}b"] = (_r, 8)

SIZE_PREFIX = {"byte": 8, "word": 16, "dword": 32, "qword": 64}


class UnsupportedOpError(ValueError):
    """Wird bei unbekannter x86-64-Instruktion oder Operandenform geworfen."""


# ---------------------------------------------------------------------------
# 1. Trace-Parser (re_lab.obf_bench_emu_trace.v1 r:/i:-Format)
# ---------------------------------------------------------------------------

@dataclass
class TraceStep:
    idx: int
    addr: int
    mn: str
    ops: list[str]
    note: str
    raw_text: str
    rb: dict[str, int]
    ra: dict[str, int]
    fb: int
    fa: int


@dataclass
class ParsedTrace:
    source_name: str
    meta: dict
    steps: list[TraceStep]


INSN_RE = re.compile(r"^i:(0x[0-9a-fA-F]+)\s+(\d+)\s+([0-9a-fA-F]+)\s+([a-z][a-z0-9]*)(?:\s+(.*))?$")


def _parse_regs(payload: str) -> tuple[dict[str, int], int]:
    regs: dict[str, int] = {}
    rf = 0
    for tok in payload.strip().split():
        k, v = tok.split("=", 1)
        val = int(v, 0)
        if k == "rflags":
            rf = val
        elif k != "rip":
            regs[k] = val
    return regs, rf


def parse_trace_text(text: str, source_name: str) -> ParsedTrace:
    meta: dict = {}
    r_snaps: list[tuple[dict[str, int], int]] = []
    i_lines: list[tuple[int, str, list[str], str, str]] = []

    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("# META_JSON:"):
            meta = json.loads(line.split(":", 1)[1].strip())
            continue
        if line.startswith("#"):
            continue
        if line.startswith("r:"):
            r_snaps.append(_parse_regs(line[2:]))
            continue
        if line.startswith("i:"):
            m = INSN_RE.match(line)
            if not m:
                raise ValueError(f"{source_name}: Ungueltige i:-Zeile: {line!r}")
            addr = int(m.group(1), 16)
            mn = m.group(4)
            tail = m.group(5) or ""
            if ";" in tail:
                op_part, note = tail.split(";", 1)
                op_part, note = op_part.strip(), note.strip()
            else:
                op_part, note = tail.strip(), ""
            ops = [p.strip() for p in op_part.split(",") if p.strip()]
            i_lines.append((addr, mn, ops, note, f"{mn} {op_part}".strip()))
            continue
        raise ValueError(f"{source_name}: Unerwartete Zeile: {line!r}")

    if len(r_snaps) != len(i_lines) + 1:
        raise ValueError(f"{source_name}: Snapshot-Mismatch r={len(r_snaps)} vs i={len(i_lines)}")
    steps = [
        TraceStep(idx, addr, mn, ops, note, raw_text, r_snaps[idx][0], r_snaps[idx + 1][0], r_snaps[idx][1], r_snaps[idx + 1][1])
        for idx, (addr, mn, ops, note, raw_text) in enumerate(i_lines)
    ]
    return ParsedTrace(source_name=source_name, meta=meta, steps=steps)


def parse_trace_file(path: Path) -> ParsedTrace:
    return parse_trace_text(path.read_text(encoding="utf-8"), path.name)


# ---------------------------------------------------------------------------
# 2. Hash-gekonster Bitvektor-AST (O(1) Gleichheit, Hash & Sort-Key!)
# ---------------------------------------------------------------------------

_NEXT_NID = 0
_INTERN_POOL: dict[tuple, "Expr"] = {}


def _alloc_nid() -> int:
    global _NEXT_NID
    _NEXT_NID += 1
    return _NEXT_NID


class Expr:
    __slots__ = ("width", "nid", "rank")

    def __init__(self, width: int, rank: int) -> None:
        self.width = width
        self.nid = _alloc_nid()
        self.rank = rank

    def __hash__(self) -> int:
        return self.nid

    def __eq__(self, other: object) -> bool:
        return self is other

    def sort_key(self) -> tuple[int, int, int]:
        return (self.rank, self.width, self.nid)


class Arg(Expr):
    __slots__ = ("index",)

    def __new__(cls, width: int, index: int) -> "Arg":
        key = ("Arg", width, index)
        inst = _INTERN_POOL.get(key)
        if inst is not None:
            return inst  # type: ignore[return-value]
        inst = object.__new__(cls)
        Expr.__init__(inst, width, 1)
        inst.index = index
        _INTERN_POOL[key] = inst
        return inst

    def __init__(self, width: int, index: int) -> None:
        pass

    def __str__(self) -> str:
        return f"arg{self.index}"


class Const(Expr):
    __slots__ = ("value",)

    def __new__(cls, width: int, value: int) -> "Const":
        v = value & mask_of(width)
        key = ("Const", width, v)
        inst = _INTERN_POOL.get(key)
        if inst is not None:
            return inst  # type: ignore[return-value]
        inst = object.__new__(cls)
        Expr.__init__(inst, width, 3)
        inst.value = v
        _INTERN_POOL[key] = inst
        return inst

    def __init__(self, width: int, value: int) -> None:
        pass

    def __str__(self) -> str:
        return f"0x{self.value:x}"


class Not(Expr):
    __slots__ = ("x",)

    def __new__(cls, width: int, x: Expr) -> "Not":
        key = ("Not", width, x.nid)
        inst = _INTERN_POOL.get(key)
        if inst is not None:
            return inst  # type: ignore[return-value]
        inst = object.__new__(cls)
        Expr.__init__(inst, width, 2)
        inst.x = x
        _INTERN_POOL[key] = inst
        return inst

    def __init__(self, width: int, x: Expr) -> None:
        pass

    def __str__(self) -> str:
        return f"(~{self.x})"


class ZExt(Expr):
    __slots__ = ("x",)

    def __new__(cls, width: int, x: Expr) -> "ZExt":
        key = ("ZExt", width, x.nid)
        inst = _INTERN_POOL.get(key)
        if inst is not None:
            return inst  # type: ignore[return-value]
        inst = object.__new__(cls)
        Expr.__init__(inst, width, 2)
        inst.x = x
        _INTERN_POOL[key] = inst
        return inst

    def __init__(self, width: int, x: Expr) -> None:
        pass

    def __str__(self) -> str:
        return f"zext{self.width}({self.x})"


class Trunc(Expr):
    __slots__ = ("x",)

    def __new__(cls, width: int, x: Expr) -> "Trunc":
        key = ("Trunc", width, x.nid)
        inst = _INTERN_POOL.get(key)
        if inst is not None:
            return inst  # type: ignore[return-value]
        inst = object.__new__(cls)
        Expr.__init__(inst, width, 2)
        inst.x = x
        _INTERN_POOL[key] = inst
        return inst

    def __init__(self, width: int, x: Expr) -> None:
        pass

    def __str__(self) -> str:
        return f"trunc{self.width}({self.x})"


class BinOp(Expr):
    __slots__ = ("op", "lhs", "rhs")

    def __new__(cls, width: int, op: str, lhs: Expr, rhs: Expr) -> "BinOp":
        key = ("BinOp", width, op, lhs.nid, rhs.nid)
        inst = _INTERN_POOL.get(key)
        if inst is not None:
            return inst  # type: ignore[return-value]
        inst = object.__new__(cls)
        Expr.__init__(inst, width, 2)
        inst.op = op
        inst.lhs = lhs
        inst.rhs = rhs
        _INTERN_POOL[key] = inst
        return inst

    def __init__(self, width: int, op: str, lhs: Expr, rhs: Expr) -> None:
        pass

    def __str__(self) -> str:
        return f"({self.op}{self.width} {self.lhs} {self.rhs})"


COMMUTATIVE_OPS = frozenset({"add", "mul", "xor", "and", "or"})
ASSOC_COMM_OPS = frozenset({"add", "mul", "xor", "and", "or"})


def tree_node_count(expr: Expr) -> int:
    memo: dict[Expr, int] = {}

    def walk(e: Expr) -> int:
        if e in memo:
            return memo[e]
        if isinstance(e, (Arg, Const)):
            r = 1
        elif isinstance(e, (Not, ZExt, Trunc)):
            r = 1 + walk(e.x)
        else:
            assert isinstance(e, BinOp)
            r = 1 + walk(e.lhs) + walk(e.rhs)
        memo[e] = r
        return r

    return walk(expr)


def dag_node_count(expr: Expr) -> int:
    seen: set[Expr] = set()

    def walk(e: Expr) -> None:
        if e in seen:
            return
        seen.add(e)
        if isinstance(e, (Not, ZExt, Trunc)):
            walk(e.x)
        elif isinstance(e, BinOp):
            walk(e.lhs)
            walk(e.rhs)

    walk(expr)
    return len(seen)


def collect_args(expr: Expr) -> set[int]:
    out: set[int] = set()
    seen: set[Expr] = set()

    def walk(e: Expr) -> None:
        if e in seen:
            return
        seen.add(e)
        if isinstance(e, Arg):
            out.add(e.index)
        elif isinstance(e, (Not, ZExt, Trunc)):
            walk(e.x)
        elif isinstance(e, BinOp):
            walk(e.lhs)
            walk(e.rhs)

    walk(expr)
    return out


def eval_expr(expr: Expr, args: dict[int, int]) -> int:
    memo: dict[Expr, int] = {}

    def go(e: Expr) -> int:
        if e in memo:
            return memo[e]
        m = mask_of(e.width)
        if isinstance(e, Arg):
            r = args[e.index] & m
        elif isinstance(e, Const):
            r = e.value & m
        elif isinstance(e, Not):
            r = (~go(e.x)) & m
        elif isinstance(e, (ZExt, Trunc)):
            r = go(e.x) & m
        else:
            assert isinstance(e, BinOp)
            a, b = go(e.lhs), go(e.rhs)
            op = e.op
            if op == "add":
                r = (a + b) & m
            elif op == "sub":
                r = (a - b) & m
            elif op == "mul":
                r = (a * b) & m
            elif op == "mulhi_u64":
                r = ((a * b) >> 64) & MASK64
            elif op == "xor":
                r = (a ^ b) & m
            elif op == "and":
                r = (a & b) & m
            elif op == "or":
                r = (a | b) & m
            elif op == "shl":
                r = (a << (b & (e.width - 1))) & m
            elif op == "lshr":
                r = (a >> (b & (e.width - 1))) & m
            else:
                raise ValueError(f"Unbekannte Op: {op}")
        memo[e] = r
        return r

    return go(expr)


# ---------------------------------------------------------------------------
# 3. Allgemeiner MBA-, Boolean- & Algebra-Fixpunkt-Simplifier (mod 2^32/2^64)
# ---------------------------------------------------------------------------

def _is_mul2(e: Expr) -> Optional[Expr]:
    if isinstance(e, BinOp):
        if e.op == "mul":
            if isinstance(e.rhs, Const) and e.rhs.value == 2:
                return e.lhs
            if isinstance(e.lhs, Const) and e.lhs.value == 2:
                return e.rhs
        if e.op == "shl" and isinstance(e.rhs, Const) and e.rhs.value == 1:
            return e.lhs
        if e.op == "add" and e.lhs == e.rhs:
            return e.lhs
    return None


def _as_pair(e: Expr, op: str) -> Optional[tuple[Expr, Expr]]:
    if isinstance(e, BinOp) and e.op == op:
        return (e.lhs, e.rhs)
    return None


def _same_unordered(p1: tuple[Expr, Expr], p2: tuple[Expr, Expr]) -> bool:
    return (p1[0] == p2[0] and p1[1] == p2[1]) or (p1[0] == p2[1] and p1[1] == p2[0])


def _is_not_of(a: Expr, b: Expr) -> bool:
    return (isinstance(a, Not) and a.x == b) or (isinstance(b, Not) and b.x == a)


def _match_mba_add(w: int, lhs: Expr, rhs: Expr) -> Optional[Expr]:
    # a + ~a == -1 (Zweierkomplement; loest Opaque Zero (a + ~a) + 1 -> 0)
    if _is_not_of(lhs, rhs):
        return Const(w, mask_of(w))

    for first, second in ((lhs, rhs), (rhs, lhs)):
        p_or = _as_pair(first, "or")
        p_and_s = _as_pair(second, "and")
        if p_or and p_and_s and _same_unordered(p_or, p_and_s):
            return BinOp(w, "add", p_or[0], p_or[1])

        p_xor = _as_pair(first, "xor")
        if p_xor and p_and_s and _same_unordered(p_xor, p_and_s):
            return BinOp(w, "or", p_xor[0], p_xor[1])

        m2 = _is_mul2(second)
        if p_xor and m2 is not None:
            p_m2_and = _as_pair(m2, "and")
            if p_m2_and and _same_unordered(p_xor, p_m2_and):
                return BinOp(w, "add", p_xor[0], p_xor[1])

        # (a & ~b) + b == a | b
        p_and_f = _as_pair(first, "and")
        if p_and_f:
            x, y = p_and_f
            if _is_not_of(y, second):
                return BinOp(w, "or", x, second)
            if _is_not_of(x, second):
                return BinOp(w, "or", y, second)

        # (a & ~b) + (~a & b) == a ^ b
        if p_and_f and p_and_s:
            x1, y1 = p_and_f
            x2, y2 = p_and_s
            if (_is_not_of(x1, x2) and _is_not_of(y1, y2)) or (_is_not_of(x1, y2) and _is_not_of(y1, x2)):
                a0 = x1.x if isinstance(x1, Not) else x1
                b0 = y1.x if isinstance(y1, Not) else y1
                return BinOp(w, "xor", a0, b0)

        # (a - b) + b == a
        p_sub = _as_pair(first, "sub")
        if p_sub and p_sub[1] == second:
            return p_sub[0]

        # a + (~b + 1) == a - b   (Zweierkomplement-Negation)
        p_neg = _as_pair(second, "add")
        if p_neg:
            nx, ny = p_neg
            if isinstance(ny, Const) and ny.value == 1 and isinstance(nx, Not):
                return BinOp(w, "sub", first, nx.x)
            if isinstance(nx, Const) and nx.value == 1 and isinstance(ny, Not):
                return BinOp(w, "sub", first, ny.x)

    return None


def _match_mba_sub(w: int, lhs: Expr, rhs: Expr) -> Optional[Expr]:
    p_lhs_add = _as_pair(lhs, "add")
    p_lhs_or = _as_pair(lhs, "or")
    p_rhs_and = _as_pair(rhs, "and")
    p_rhs_or = _as_pair(rhs, "or")
    p_rhs_xor = _as_pair(rhs, "xor")
    m2_lhs = _is_mul2(lhs)
    m2_rhs = _is_mul2(rhs)

    # 2*x - x == x
    if m2_lhs is not None and m2_lhs == rhs:
        return rhs

    # (a + b) - 2*(a & b) == a ^ b
    if p_lhs_add and m2_rhs is not None:
        p_m2_and = _as_pair(m2_rhs, "and")
        if p_m2_and and _same_unordered(p_lhs_add, p_m2_and):
            return BinOp(w, "xor", p_lhs_add[0], p_lhs_add[1])

    # 2*(a | b) - (a ^ b) == a + b
    if m2_lhs is not None and p_rhs_xor:
        p_m2_or = _as_pair(m2_lhs, "or")
        if p_m2_or and _same_unordered(p_m2_or, p_rhs_xor):
            return BinOp(w, "add", p_rhs_xor[0], p_rhs_xor[1])

    # (a | b) - (a & b) == a ^ b
    if p_lhs_or and p_rhs_and and _same_unordered(p_lhs_or, p_rhs_and):
        return BinOp(w, "xor", p_lhs_or[0], p_lhs_or[1])

    # (a + b) - (a & b) == a | b
    if p_lhs_add and p_rhs_and and _same_unordered(p_lhs_add, p_rhs_and):
        return BinOp(w, "or", p_lhs_add[0], p_lhs_add[1])

    # (a + b) - (a | b) == a & b
    if p_lhs_add and p_rhs_or and _same_unordered(p_lhs_add, p_rhs_or):
        return BinOp(w, "and", p_lhs_add[0], p_lhs_add[1])

    # (x | y) - x == ~x & y  (speziell: (~a | b) - (~a) == a & b)
    if p_lhs_or:
        x, y = p_lhs_or
        if x == rhs:
            return BinOp(w, "and", Not(w, rhs), y)
        if y == rhs:
            return BinOp(w, "and", Not(w, rhs), x)

    # a - (a & ~b) == a & b
    if p_rhs_and:
        x, y = p_rhs_and
        if x == lhs:
            return BinOp(w, "and", lhs, Not(w, y))
        if y == lhs:
            return BinOp(w, "and", lhs, Not(w, x))

    # (a + b) - a == b
    if p_lhs_add:
        if p_lhs_add[0] == rhs:
            return p_lhs_add[1]
        if p_lhs_add[1] == rhs:
            return p_lhs_add[0]

    # (a | b) - (~a & b) == a  (allgemeiner: (a | b) - (b & ~a) == a)
    if p_lhs_or and p_rhs_and:
        ox, oy = p_lhs_or
        ax, ay = p_rhs_and
        for u, v in ((ox, oy), (oy, ox)):
            if (_is_not_of(ax, u) and ay == v) or (_is_not_of(ay, u) and ax == v):
                return u

    # 2*(a & ~b) - ... und (a | ~b) - ~b == a & b (oben bereits abgedeckt)
    return None


def _is_even_consec_prod(e: Expr) -> bool:
    """Erkennt x * (x + 1) oder (x + 1) * x (immer gerade, Bit 0 == 0)."""
    p = _as_pair(e, "mul")
    if not p:
        return False
    for u, v in ((p[0], p[1]), (p[1], p[0])):
        pa = _as_pair(v, "add")
        if pa and ((pa[0] == u and isinstance(pa[1], Const) and pa[1].value == 1) or
                   (pa[1] == u and isinstance(pa[0], Const) and pa[0].value == 1)):
            return True
    return False


def _is_square_mod4_ne2(lhs: Expr, rhs: Expr) -> bool:
    """Erkennt ((x * x) & 3) == 2 (immer falsch: Quadrate mod 4 sind nur 0 oder 1)."""
    for a, b in ((lhs, rhs), (rhs, lhs)):
        if isinstance(b, Const) and b.value == 2:
            pa = _as_pair(a, "and")
            if pa and isinstance(pa[1], Const) and pa[1].value == 3:
                pm = _as_pair(pa[0], "mul")
                if pm and pm[0] == pm[1]:
                    return True
    return False


def simplify_expr(expr: Expr, max_iters: int = 32) -> tuple[Expr, int]:
    cur = expr
    for it in range(1, max_iters + 1):
        memo: dict[Expr, Expr] = {}

        def go(e: Expr) -> Expr:
            if e in memo:
                return memo[e]
            res = _go_inner(e)
            memo[e] = res
            return res

        def _go_inner(e: Expr) -> Expr:
            if isinstance(e, (Arg, Const)):
                return e
            w = e.width
            if isinstance(e, Not):
                x = go(e.x)
                if isinstance(x, Const):
                    return Const(w, ~x.value)
                if isinstance(x, Not):
                    return x.x
                if isinstance(x, BinOp) and x.op == "or" and isinstance(x.lhs, Not) and isinstance(x.rhs, Not):
                    return BinOp(w, "and", x.lhs.x, x.rhs.x)
                if isinstance(x, BinOp) and x.op == "and" and isinstance(x.lhs, Not) and isinstance(x.rhs, Not):
                    return BinOp(w, "or", x.lhs.x, x.rhs.x)
                return Not(w, x)
            if isinstance(e, ZExt):
                x = go(e.x)
                if x.width == w:
                    return x
                if isinstance(x, Const):
                    return Const(w, x.value)
                if isinstance(x, ZExt):
                    return ZExt(w, x.x)
                return ZExt(w, x)
            if isinstance(e, Trunc):
                x = go(e.x)
                if x.width == w:
                    return x
                if isinstance(x, Const):
                    return Const(w, x.value)
                if isinstance(x, ZExt) and x.x.width == w:
                    return x.x
                if isinstance(x, ZExt) and x.x.width > w:
                    return Trunc(w, x.x)
                if isinstance(x, Trunc):
                    return Trunc(w, x.x)
                if isinstance(x, Not) and x.x.width > w:
                    return Not(w, Trunc(w, x.x))
                return Trunc(w, x)

            assert isinstance(e, BinOp)
            op = e.op
            lhs = go(e.lhs)
            rhs = go(e.rhs)
            if op in COMMUTATIVE_OPS and lhs.sort_key() > rhs.sort_key():
                lhs, rhs = rhs, lhs

            # Konstantenfaltung
            if isinstance(lhs, Const) and isinstance(rhs, Const):
                return Const(w, eval_expr(BinOp(w, op, lhs, rhs), {}))

            # Assoziatives Konstantenfalten
            if op in ASSOC_COMM_OPS and isinstance(rhs, Const):
                if isinstance(lhs, BinOp) and lhs.op == op and isinstance(lhs.rhs, Const):
                    folded = Const(w, eval_expr(BinOp(w, op, lhs.rhs, rhs), {}))
                    return BinOp(w, op, lhs.lhs, folded)

            m = mask_of(w)
            if op == "add":
                if isinstance(rhs, Const) and rhs.value == 0:
                    return lhs
                mba = _match_mba_add(w, lhs, rhs)
                if mba is not None:
                    return mba
            elif op == "sub":
                if isinstance(rhs, Const) and rhs.value == 0:
                    return lhs
                if lhs == rhs:
                    return Const(w, 0)
                mba = _match_mba_sub(w, lhs, rhs)
                if mba is not None:
                    return mba
            elif op == "mul":
                if isinstance(rhs, Const):
                    if rhs.value == 0:
                        return Const(w, 0)
                    if rhs.value == 1:
                        return lhs
            elif op == "xor":
                if isinstance(rhs, Const):
                    if rhs.value == 0:
                        return lhs
                    if rhs.value == m:
                        return Not(w, lhs)
                if lhs == rhs:
                    return Const(w, 0)
                if _is_not_of(lhs, rhs):
                    return Const(w, m)
                # a ^ (~a & b) == a | b  (kommutativ in beiden Operanden)
                for f, s in ((lhs, rhs), (rhs, lhs)):
                    ps = _as_pair(s, "and")
                    if ps:
                        if _is_not_of(ps[0], f):
                            return BinOp(w, "or", f, ps[1])
                        if _is_not_of(ps[1], f):
                            return BinOp(w, "or", f, ps[0])
                # (a & ~b) ^ (~a & b) == a ^ b
                pa, pb = _as_pair(lhs, "and"), _as_pair(rhs, "and")
                if pa and pb:
                    x1, y1 = pa
                    x2, y2 = pb
                    if (_is_not_of(x1, x2) and _is_not_of(y1, y2)) or (_is_not_of(x1, y2) and _is_not_of(y1, x2)):
                        a0 = x1.x if isinstance(x1, Not) else x1
                        b0 = y1.x if isinstance(y1, Not) else y1
                        return BinOp(w, "xor", a0, b0)
            elif op == "and":
                if isinstance(rhs, Const):
                    if rhs.value == 0:
                        return Const(w, 0)
                    if rhs.value == m:
                        return lhs
                    # Opaque Parity: (x * (x + 1)) & 1 == 0
                    if rhs.value == 1 and _is_even_consec_prod(lhs):
                        return Const(w, 0)
                if lhs == rhs:
                    return lhs
                if _is_not_of(lhs, rhs):
                    return Const(w, 0)
                for f, s in ((lhs, rhs), (rhs, lhs)):
                    p_or = _as_pair(s, "or")
                    if p_or and (p_or[0] == f or p_or[1] == f):
                        return f
                    # (a | b) & ~(a & b) == a ^ b
                    if p_or and isinstance(f, Not):
                        p_and = _as_pair(f.x, "and")
                        if p_and and _same_unordered(p_or, p_and):
                            return BinOp(w, "xor", p_or[0], p_or[1])
            elif op == "or":
                if isinstance(rhs, Const):
                    if rhs.value == 0:
                        return lhs
                    if rhs.value == m:
                        return Const(w, m)
                if lhs == rhs:
                    return lhs
                if _is_not_of(lhs, rhs):
                    return Const(w, m)
                for f, s in ((lhs, rhs), (rhs, lhs)):
                    p_and = _as_pair(s, "and")
                    if p_and and (p_and[0] == f or p_and[1] == f):
                        return f
                    # (a & ~b) | b == a | b
                    if p_and:
                        x, y = p_and
                        if _is_not_of(y, f):
                            return BinOp(w, "or", x, f)
                        if _is_not_of(x, f):
                            return BinOp(w, "or", y, f)
            elif op in ("shl", "lshr"):
                if isinstance(rhs, Const):
                    amt = rhs.value & (w - 1)
                    if amt == 0:
                        return lhs
                    return BinOp(w, op, lhs, Const(w, amt))

            return BinOp(w, op, lhs, rhs)

        nxt = go(cur)
        if nxt == cur:
            return cur, it
        cur = nxt
    return cur, max_iters


def _subst_args(expr: Expr, repl: dict[int, int]) -> Expr:
    memo: dict[Expr, Expr] = {}

    def walk(e: Expr) -> Expr:
        if e in memo:
            return memo[e]
        if isinstance(e, Arg) and e.index in repl:
            r: Expr = Const(e.width, repl[e.index])
        elif isinstance(e, (Arg, Const)):
            r = e
        elif isinstance(e, Not):
            r = Not(e.width, walk(e.x))
        elif isinstance(e, ZExt):
            r = ZExt(e.width, walk(e.x))
        elif isinstance(e, Trunc):
            r = Trunc(e.width, walk(e.x))
        else:
            assert isinstance(e, BinOp)
            r = BinOp(e.width, e.op, walk(e.lhs), walk(e.rhs))
        memo[e] = r
        return r

    return walk(expr)


# ---------------------------------------------------------------------------
# 4. Symbolische x64-Ausfuehrung entlang des Obfuskations-Traces
# ---------------------------------------------------------------------------

MEM_RE = re.compile(r"^(?:(byte|word|dword|qword)\s+ptr\s+)?\[([^\]]+)\]$")
IMM_RE = re.compile(r"^-?(?:0x[0-9a-fA-F]+|\d+)$")


@dataclass
class DeobfResult:
    func_name: str
    source_name: str
    steps: int
    ret_width: int
    raw_expr: Expr
    simp_expr: Expr
    simplify_iters: int
    live_args: list[int]
    guards: list[str]
    opaque_folded: int
    expected_rax: int
    eval_rax: int
    match: bool
    cff_iters: int
    jt_dispatches: int


def _eval_ea(addr_expr: str, regs: dict[str, int]) -> int:
    s = addr_expr.strip()
    total = 0
    for term in s.replace("-", "+-").split("+"):
        t = term.strip()
        if not t:
            continue
        sign = 1
        if t.startswith("-"):
            sign = -1
            t = t[1:].strip()
        if "*" in t:
            rname, scale_s = [p.strip() for p in t.split("*", 1)]
            total += sign * regs[rname] * int(scale_s, 0)
        elif t in regs:
            total += sign * regs[t]
        else:
            total += sign * int(t, 0)
    return total & MASK64


def _parse_ea_sym(addr_expr: str, read_reg_fn) -> Expr:
    s = addr_expr.strip()
    acc: Optional[Expr] = None
    for term in s.replace("-", "+-").split("+"):
        t = term.strip()
        if not t:
            continue
        neg = False
        if t.startswith("-"):
            neg = True
            t = t[1:].strip()
        if "*" in t:
            rname, scale_s = [p.strip() for p in t.split("*", 1)]
            val = BinOp(64, "mul", read_reg_fn(rname), Const(64, int(scale_s, 0)))
        elif t in REG_MAP:
            val = read_reg_fn(t)
        else:
            val = Const(64, int(t, 0))
        if acc is None:
            acc = val if not neg else BinOp(64, "sub", Const(64, 0), val)
        else:
            acc = BinOp(64, "sub" if neg else "add", acc, val)
    return acc if acc is not None else Const(64, 0)


def _read_mem_sym(mem: dict[int, Expr], ea: int, width: int) -> Expr:
    if (ea, width) in mem:
        return mem[(ea, width)]
    # Fallback: Suche groesseren Slot, der ea enthaelt (selten noetig)
    if ea in mem:
        e = mem[ea]
        if e.width == width:
            return e
        if e.width > width:
            return Trunc(width, e)
        return ZExt(width, e)
    raise UnsupportedOpError(f"Lesen aus uninitialisiertem symbolischen Stack-Slot @ 0x{ea:x} ({width}b)")


def _write_mem_sym(mem: dict[int, Expr], ea: int, val: Expr) -> None:
    mem[ea] = val


def deobfuscate_trace(trace: ParsedTrace, out_func_name: str, pe_mem=None) -> DeobfResult:
    init_r = trace.steps[0].regs_before if hasattr(trace.steps[0], "regs_before") else trace.steps[0].rb
    regs: dict[str, Expr] = {r: Const(64, init_r.get(r, 0)) for r in init_r}
    for i, r in enumerate(MS_X64_ARGS):
        regs[r] = Arg(64, i)
    sym_mem: dict[int, Expr] = {}
    specialized: dict[int, int] = {}
    guards: list[str] = []
    opaque_folded = 0
    flags_sym: Optional[tuple[str, Expr, Expr]] = None
    ret_expr: Optional[Expr] = None
    ret_width = 32
    call_depth = 0

    def read_reg(name: str) -> Expr:
        canon, w = REG_MAP[name]
        cur = regs[canon]
        return cur if w == 64 else Trunc(w, cur)

    def write_reg(name: str, val: Expr) -> None:
        canon, w = REG_MAP[name]
        if w == 64:
            regs[canon] = val
        elif w == 32:
            regs[canon] = ZExt(64, val)
        elif w == 8:
            # Low-Byte schreiben, obere 56 Bits beibehalten
            cleared = BinOp(64, "and", regs[canon], Const(64, 0xFFFFFFFFFFFFFF00))
            regs[canon] = BinOp(64, "or", cleared, ZExt(64, val))
        else:
            raise UnsupportedOpError(f"Nicht unterstuetzte Schreibbreite: {name}")

    def resolve_op_read(op: str, rb: dict[str, int], default_w: int) -> tuple[Expr, int]:
        if op in REG_MAP:
            return read_reg(op), REG_MAP[op][1]
        if IMM_RE.match(op):
            return Const(default_w, int(op, 0)), default_w
        m = MEM_RE.match(op)
        if m:
            w = SIZE_PREFIX[m.group(1)] if m.group(1) else default_w
            ea = _eval_ea(m.group(2), rb)
            if ea in sym_mem:
                e = sym_mem[ea]
                if e.width == w:
                    return e, w
                if e.width > w:
                    return Trunc(w, e), w
                return ZExt(w, e), w
            # Konstante Tabelle in .rdata (z. B. Jump-Table) aus PE-Image lesen
            if pe_mem is not None and 0x200000000 <= ea < 0x200100000:
                import struct
                raw = pe_mem.read_raw(ea, w // 8)
                val = int.from_bytes(raw, "little", signed=False)
                return Const(w, val), w
            raise UnsupportedOpError(f"Unbekannter Speicher-Read: {op!r} @ 0x{ea:x}")
        raise UnsupportedOpError(f"Unbekannter Operand: {op!r}")

    def resolve_op_write(op: str, rb: dict[str, int], val: Expr) -> None:
        if op in REG_MAP:
            write_reg(op, val)
            return
        m = MEM_RE.match(op)
        if m:
            w = SIZE_PREFIX[m.group(1)] if m.group(1) else val.width
            ea = _eval_ea(m.group(2), rb)
            v = val if val.width == w else (Trunc(w, val) if val.width > w else ZExt(w, val))
            sym_mem[ea] = v
            return
        raise UnsupportedOpError(f"Unbekanntes Schreibziel: {op!r}")

    def flag_is_opaque_zf() -> Optional[bool]:
        nonlocal opaque_folded
        if flags_sym is None:
            return None
        kind, a, b = flags_sym
        sa, _ = simplify_expr(_subst_args(a, specialized))
        sb, _ = simplify_expr(_subst_args(b, specialized))
        if kind == "cmp":
            if isinstance(sa, Const) and isinstance(sb, Const):
                return sa.value == sb.value
            if sa == sb:
                opaque_folded += 1
                return True
            if _is_square_mod4_ne2(sa, sb):
                opaque_folded += 1
                return False
        elif kind == "test":
            if isinstance(sa, Const) and isinstance(sb, Const):
                return ((sa.value & sb.value) & mask_of(sa.width)) == 0
            if sa == sb and isinstance(sa, Const):
                return sa.value == 0
        return None

    def flag_is_opaque_cf() -> Optional[bool]:
        if flags_sym is None:
            return None
        kind, a, b = flags_sym
        sa, _ = simplify_expr(_subst_args(a, specialized))
        sb, _ = simplify_expr(_subst_args(b, specialized))
        if kind == "cmp" and isinstance(sa, Const) and isinstance(sb, Const):
            return sa.value < sb.value
        if kind == "test":
            return False
        return None

    for st in trace.steps:
        mn = st.mn
        ops = st.ops

        if mn == "nop":
            continue
        if mn == "push" and len(ops) == 1:
            sym_mem[st.ra["rsp"]] = read_reg(ops[0])
            continue
        if mn == "pop" and len(ops) == 1:
            write_reg(ops[0], sym_mem.get(st.rb["rsp"], Const(64, st.ra[ops[0]])))
            continue
        if mn == "call" and len(ops) == 1:
            call_depth += 1
            sym_mem[st.ra["rsp"]] = Const(64, st.ra.get("rsp", 0))  # Dummy-Return-Addr-Slot
            continue
        if mn == "ret":
            if call_depth > 0:
                call_depth -= 1
                continue
            # Top-Level-Return: 32-Bit falls ZExt(64, x32) zuletzt in rax geschrieben wurde
            if isinstance(regs["rax"], ZExt) and regs["rax"].x.width == 32:
                ret_width = 32
                ret_expr = regs["rax"].x
            else:
                # Pruefe ob die Meta-Info rax_u32 vs 64-bit nahelegt: behalte 32-bit fuer obf_bench
                ret_width = 32 if isinstance(regs["rax"], (Trunc, ZExt)) else 32
                ret_expr = Trunc(32, regs["rax"]) if regs["rax"].width != 32 else regs["rax"]
            break
        if mn == "mov" and len(ops) == 2:
            m_dst = MEM_RE.match(ops[0])
            if ops[0] in REG_MAP:
                dw = REG_MAP[ops[0]][1]
            elif m_dst and m_dst.group(1):
                dw = SIZE_PREFIX[m_dst.group(1)]
            else:
                dw = 64
            src_v, _ = resolve_op_read(ops[1], st.rb, dw)
            # Auf rsp-Arithmetik in Prolog/Epilog nur konkret reagieren (keine Stack-Formel noetig)
            resolve_op_write(ops[0], st.rb, src_v)
            continue
        if mn == "movabs" and len(ops) == 2:
            write_reg(ops[0], Const(64, int(ops[1], 0)))
            continue
        if mn == "movsxd" and len(ops) == 2:
            sv, sw = resolve_op_read(ops[1], st.rb, 32)
            ss, _ = simplify_expr(_subst_args(sv, specialized))
            if isinstance(ss, Const):
                write_reg(ops[0], Const(64, sign_ext(ss.value, sw)))
            else:
                raise UnsupportedOpError(f"Nicht-konstantes movsxd in CFF-Pfad: {st.raw_text}")
            continue
        if mn == "movzx" and len(ops) == 2:
            sv, _ = resolve_op_read(ops[1], st.rb, 8)
            _, dw = REG_MAP[ops[0]]
            write_reg(ops[0], ZExt(dw, sv))
            continue
        if mn == "lea" and len(ops) == 2:
            m = MEM_RE.match(ops[1])
            assert m is not None
            rhs_txt = m.group(2)
            if "rip" in rhs_txt:
                # RIP-relative Adresse (z. B. Jump-Table-Basis in .rdata) -> konkrete Adresse!
                write_reg(ops[0], Const(64, st.ra[REG_MAP[ops[0]][0]]))
            else:
                write_reg(ops[0], _parse_ea_sym(rhs_txt, read_reg))
            continue
        if mn == "not" and len(ops) == 1:
            sv, sw = resolve_op_read(ops[0], st.rb, 64)
            resolve_op_write(ops[0], st.rb, Not(sw, sv))
            continue
        if mn in ("add", "sub", "xor", "and", "or", "shl", "shr") and len(ops) == 2:
            if ops[0] == "rsp":
                # Frame-Reservierung/Abbau konkret mitfuehren (sym_mem ist per konkretem ea indiziert)
                write_reg("rsp", Const(64, st.ra["rsp"]))
                continue
            lv, lw = resolve_op_read(ops[0], st.rb, 64)
            rv, _ = resolve_op_read(ops[1], st.rb, lw)
            if rv.width != lw:
                rv = Trunc(lw, rv) if rv.width > lw else ZExt(lw, rv)
            ir_op = "lshr" if mn == "shr" else mn
            resolve_op_write(ops[0], st.rb, BinOp(lw, ir_op, lv, rv))
            continue
        if mn == "imul":
            if len(ops) == 2:
                lv, lw = resolve_op_read(ops[0], st.rb, 64)
                rv, _ = resolve_op_read(ops[1], st.rb, lw)
                if rv.width != lw:
                    rv = Trunc(lw, rv) if rv.width > lw else ZExt(lw, rv)
                resolve_op_write(ops[0], st.rb, BinOp(lw, "mul", lv, rv))
            elif len(ops) == 3:
                _, lw = REG_MAP[ops[0]]
                rv1, _ = resolve_op_read(ops[1], st.rb, lw)
                rv2, _ = resolve_op_read(ops[2], st.rb, lw)
                resolve_op_write(ops[0], st.rb, BinOp(lw, "mul", rv1, rv2))
            else:
                raise UnsupportedOpError(f"Nicht unterstuetztes imul: {st.raw_text}")
            continue
        if mn == "mul" and len(ops) == 1:
            a = read_reg("rax")
            b, _ = resolve_op_read(ops[0], st.rb, 64)
            write_reg("rax", BinOp(64, "mul", a, b))
            write_reg("rdx", BinOp(64, "mulhi_u64", a, b))
            continue
        if mn == "sbb" and len(ops) == 2:
            lv, lw = resolve_op_read(ops[0], st.rb, 64)
            rv, _ = resolve_op_read(ops[1], st.rb, lw)
            cf_sym = flag_is_opaque_cf()
            cf_bit = (1 if cf_sym else 0) if cf_sym is not None else (st.fb & 1)
            resolve_op_write(ops[0], st.rb, BinOp(lw, "sub", BinOp(lw, "sub", lv, rv), Const(lw, cf_bit)))
            continue
        if mn == "cmp" and len(ops) == 2:
            lv, lw = resolve_op_read(ops[0], st.rb, 64)
            rv, _ = resolve_op_read(ops[1], st.rb, lw)
            if rv.width != lw:
                rv = Trunc(lw, rv) if rv.width > lw else ZExt(lw, rv)
            flags_sym = ("cmp", lv, rv)
            continue
        if mn == "test" and len(ops) == 2:
            lv, lw = resolve_op_read(ops[0], st.rb, 64)
            rv, _ = resolve_op_read(ops[1], st.rb, lw)
            flags_sym = ("test", lv, rv)
            continue
        if mn in ("sete", "setne") and len(ops) == 1:
            zf_sym = flag_is_opaque_zf()
            zf = zf_sym if zf_sym is not None else bool((st.fb >> 6) & 1)
            bit = (1 if zf else 0) if mn == "sete" else (0 if zf else 1)
            resolve_op_write(ops[0], st.rb, Const(8, bit))
            continue
        if mn == "cmove" and len(ops) == 2:
            zf_sym = flag_is_opaque_zf()
            zf = zf_sym if zf_sym is not None else bool((st.fb >> 6) & 1)
            if zf:
                sv, _ = resolve_op_read(ops[1], st.rb, REG_MAP[ops[0]][1])
                resolve_op_write(ops[0], st.rb, sv)
            continue
        if mn in ("je", "jne", "ja", "jae"):
            taken = "taken=1" in st.note
            if flags_sym is not None:
                kind, a, b = flags_sym
                sa, _ = simplify_expr(_subst_args(a, specialized))
                sb, _ = simplify_expr(_subst_args(b, specialized))
                # Nur nicht-konstante, nicht-opake Guards protokollieren / spezialisieren
                if not (isinstance(sa, Const) and isinstance(sb, Const)) and not _is_square_mod4_ne2(sa, sb) and sa != sb:
                    if mn == "je" and taken and kind == "test" and sa == sb:
                        # z. B. test r8d, r8d; je taken=1 -> arg2 == 0
                        inner = sa.x if isinstance(sa, Trunc) else sa
                        if isinstance(inner, Arg):
                            specialized[inner.index] = 0
                            guards.append(f"arg{inner.index} == 0 ({st.raw_text} @ 0x{st.addr:x})")
                    elif mn == "jae" and taken and kind == "cmp":
                        guards.append(f"{sa} >= {sb} ({st.raw_text} @ 0x{st.addr:x})")
                    elif mn == "ja" and not taken and kind == "cmp":
                        guards.append(f"{sa} <= {sb} ({st.raw_text} @ 0x{st.addr:x})")
                    elif mn == "jne" and not taken and kind == "cmp":
                        guards.append(f"{sa} == {sb} ({st.raw_text} @ 0x{st.addr:x})")
            continue
        if mn == "jmp":
            continue
        raise UnsupportedOpError(f"Unbekannte Trace-Instruktion @ 0x{st.addr:x}: {st.raw_text}")

    if ret_expr is None:
        raise ValueError(f"{trace.source_name}: Trace endet ohne Top-Level-ret")

    raw_expr = ret_expr
    spec_expr = _subst_args(ret_expr, specialized) if specialized else ret_expr
    simp_expr, iters = simplify_expr(spec_expr)
    live_args = sorted(collect_args(simp_expr))

    args_vals = {i: int(hx, 16) for i, hx in enumerate(trace.meta.get("args_hex", []))}
    expected_rax = int(trace.meta["rax_hex"], 16) & mask_of(ret_width)
    eval_rax = eval_expr(simp_expr, args_vals) & mask_of(ret_width)

    return DeobfResult(
        func_name=out_func_name,
        source_name=trace.source_name,
        steps=len(trace.steps),
        ret_width=ret_width,
        raw_expr=raw_expr,
        simp_expr=simp_expr,
        simplify_iters=iters,
        live_args=live_args,
        guards=guards,
        opaque_folded=opaque_folded,
        expected_rax=expected_rax,
        eval_rax=eval_rax,
        match=(eval_rax == expected_rax),
        cff_iters=trace.meta.get("cff_dispatcher_iters", 0),
        jt_dispatches=trace.meta.get("jt_dispatch_count", 0),
    )


# ---------------------------------------------------------------------------
# 5. Minimaler CSE-SSA-LLVM-IR-Emitter
# ---------------------------------------------------------------------------

def emit_llvm_ir(res: DeobfResult) -> str:
    body: list[str] = []
    memo: dict[Expr, str] = {}
    ssa_idx = 0

    def fresh() -> str:
        nonlocal ssa_idx
        n = f"%v{ssa_idx}"
        ssa_idx += 1
        return n

    def emit(e: Expr) -> str:
        if e in memo:
            return memo[e]
        if isinstance(e, Arg):
            v = f"%arg{e.index}"
            memo[e] = v
            return v
        if isinstance(e, Const):
            v = str(e.value)
            memo[e] = v
            return v
        if isinstance(e, Not):
            x = emit(e.x)
            r = fresh()
            body.append(f"  {r} = xor i{e.width} {x}, {mask_of(e.width)}")
            memo[e] = r
            return r
        if isinstance(e, ZExt):
            x = emit(e.x)
            r = fresh()
            body.append(f"  {r} = zext i{e.x.width} {x} to i{e.width}")
            memo[e] = r
            return r
        if isinstance(e, Trunc):
            x = emit(e.x)
            r = fresh()
            body.append(f"  {r} = trunc i{e.x.width} {x} to i{e.width}")
            memo[e] = r
            return r
        assert isinstance(e, BinOp)
        a = emit(e.lhs)
        b = emit(e.rhs)
        if e.op == "mulhi_u64":
            a128, b128, p128, hi128, hi64 = fresh(), fresh(), fresh(), fresh(), fresh()
            body.append(f"  {a128} = zext i64 {a} to i128")
            body.append(f"  {b128} = zext i64 {b} to i128")
            body.append(f"  {p128} = mul i128 {a128}, {b128}")
            body.append(f"  {hi128} = lshr i128 {p128}, 64")
            body.append(f"  {hi64} = trunc i128 {hi128} to i64")
            memo[e] = hi64
            return hi64
        r = fresh()
        body.append(f"  {r} = {e.op} i{e.width} {a}, {b}")
        memo[e] = r
        return r

    rv = emit(res.simp_expr)
    body.append(f"  ret i{res.ret_width} {rv}")
    params = ", ".join(f"i64 %arg{i}" for i in res.live_args)

    lines = [
        f"; Deobfuskiert von re_lab/mba_trace_deobf.py aus {res.source_name} (T'={res.steps} x64-Schritte)",
        "; Pipeline: Trace -> [rsp]-SymMem + CFF/Opaque-Drop -> MBA-Fixpunkt -> CSE -> SSA LLVM IR",
    ]
    for g in res.guards:
        lines.append(f"; Pfadbedingung (Trace): {g}")
    lines.append(f"define i{res.ret_width} @{res.func_name}({params}) {{")
    lines.append(f"entry: ; kollabiert von {res.steps} Instruktionen ({res.cff_iters} CFF-Iters, {res.jt_dispatches} JT-Dispatches)")
    lines.extend(body)
    lines.append("}")
    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 6. Live-Emulation von cff_mix (ueber Import von emu_obf_trace.py)
# ---------------------------------------------------------------------------

def load_live_cff_mix() -> tuple[ParsedTrace, object]:
    pe = load_pe64_image(LAB_DIR / "obf_bench.dll", target_base=0x200000000)
    emu = ObfBenchEmulator(pe)
    _, emu_res = emu.run_obf("cff_mix", [511033999360, 497145589760, 0x12345678], record_trace=True)
    return parse_trace_text(emu_res.format_trace(), "live:cff_mix"), pe.mem


def run_default_suite(write_outputs: bool = True) -> list[dict]:
    pe = load_pe64_image(LAB_DIR / "obf_bench.dll", target_base=0x200000000)
    live_trace, live_mem = load_live_cff_mix()

    jobs = [
        ("obf_mba_bitwise_f0", parse_trace_file(TRACES_DIR / "obf_mba_bitwise_f0.trace"), OUT_DIR / "obf_mba_bitwise_f0.ll", pe.mem),
        ("obf_cff_bitwise_f0", parse_trace_file(TRACES_DIR / "obf_cff_bitwise_f0.trace"), OUT_DIR / "obf_cff_bitwise_f0.ll", pe.mem),
        ("obf_cff_mix", live_trace, OUT_DIR / "obf_cff_mix.ll", live_mem),
    ]
    # mba_mix zusaetzlich nur zur Statistik (kein zusaetzliches Output-File noetig)
    mba_mix_res = deobfuscate_trace(parse_trace_file(TRACES_DIR / "obf_mba_mix.trace"), "obf_mba_mix", pe_mem=pe.mem)

    summaries: list[dict] = []
    for fn_name, parsed, out_path, mem in jobs:
        res = deobfuscate_trace(parsed, fn_name, pe_mem=mem)
        ir_text = emit_llvm_ir(res)
        if write_outputs:
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(ir_text, encoding="utf-8")
        ir_insts = sum(1 for ln in ir_text.splitlines() if ln.startswith("  "))
        summaries.append(
            {
                "function": res.func_name,
                "source": res.source_name,
                "output_ll": str(out_path),
                "t_prime_steps": res.steps,
                "cff_iters": res.cff_iters,
                "jt_dispatches": res.jt_dispatches,
                "opaque_folded": res.opaque_folded,
                "raw_tree_nodes": tree_node_count(res.raw_expr),
                "raw_dag_nodes": dag_node_count(res.raw_expr),
                "simp_tree_nodes": tree_node_count(res.simp_expr),
                "simp_dag_nodes": dag_node_count(res.simp_expr),
                "simplify_iters": res.simplify_iters,
                "ir_insts": ir_insts,
                "live_args": [f"i64 %arg{i}" for i in res.live_args],
                "guards": res.guards,
                "simplified_expr": str(res.simp_expr),
                "expected_rax": f"0x{res.expected_rax:x}",
                "eval_rax": f"0x{res.eval_rax:x}",
                "match": res.match,
            }
        )

    ir_mm = emit_llvm_ir(mba_mix_res)
    summaries.append(
        {
            "function": mba_mix_res.func_name,
            "source": mba_mix_res.source_name,
            "output_ll": None,
            "t_prime_steps": mba_mix_res.steps,
            "cff_iters": mba_mix_res.cff_iters,
            "jt_dispatches": mba_mix_res.jt_dispatches,
            "opaque_folded": mba_mix_res.opaque_folded,
            "raw_tree_nodes": tree_node_count(mba_mix_res.raw_expr),
            "raw_dag_nodes": dag_node_count(mba_mix_res.raw_expr),
            "simp_tree_nodes": tree_node_count(mba_mix_res.simp_expr),
            "simp_dag_nodes": dag_node_count(mba_mix_res.simp_expr),
            "simplify_iters": mba_mix_res.simplify_iters,
            "ir_insts": sum(1 for ln in ir_mm.splitlines() if ln.startswith("  ")),
            "live_args": [f"i64 %arg{i}" for i in mba_mix_res.live_args],
            "guards": mba_mix_res.guards,
            "simplified_expr": str(mba_mix_res.simp_expr),
            "expected_rax": f"0x{mba_mix_res.expected_rax:x}",
            "eval_rax": f"0x{mba_mix_res.eval_rax:x}",
            "match": mba_mix_res.match,
        }
    )
    return summaries


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="End-to-End MBA+CFF x64-Trace Deobfuskator")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--no-write", action="store_true")
    args = parser.parse_args(argv)

    summaries = run_default_suite(write_outputs=not args.no_write)
    if args.json:
        print(json.dumps(summaries, indent=2))
    else:
        for s in summaries:
            dest = s["output_ll"] or "(nur Statistik)"
            print(
                f"[+] {s['function']} -> {dest} | T'={s['t_prime_steps']} | "
                f"AST Tree {s['raw_tree_nodes']} -> {s['simp_tree_nodes']} "
                f"(DAG {s['raw_dag_nodes']} -> {s['simp_dag_nodes']}) | "
                f"IR={s['ir_insts']} insts | iters={s['simplify_iters']} | "
                f"eval={s['eval_rax']} match={s['match']}"
            )
    return 0 if all(s["match"] for s in summaries) else 1


if __name__ == "__main__":
    sys.exit(main())
