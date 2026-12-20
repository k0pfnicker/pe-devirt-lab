#!/usr/bin/env python3
"""Dynamischer Windows-x64-Trace -> Symbolischer AST -> SSA-LLVM-IR Lifter.

Liest ausschliesslich echte r:/i:-Traces (re_lab/traces/win_fn*_x64.trace) —
KEIN Zugriff auf vmp_c_demo_sdk.dll oder objdump. Rekonstruiert symbolische
64-Bit-Bitvektor-Ausdruecke entlang des konkreten Ausfuehrungspfads (T'),
erfasst Pfadbedingungen (cmovb/je/jb), simplifiziert per Fixpunkt und gibt
kompaktes, CSE-dedupliziertes SSA LLVM IR (.ll) aus.

Rein Python-3-Stdlib, kein pip-Install, kein VMProtect-Disassembly.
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

MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1


def mask_of(width: int) -> int:
    return (1 << width) - 1


def rotl_w(x: int, r: int, width: int) -> int:
    m = mask_of(width)
    x &= m
    r &= width - 1
    if r == 0:
        return x
    return ((x << r) | (x >> (width - r))) & m


# Register-Mapping (Intel-Syntax) -> (kanonisches 64-Bit-Register, Bitbreite)
REG_MAP: dict[str, tuple[str, int]] = {}
for _r in ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp"):
    REG_MAP[_r] = (_r, 64)
    REG_MAP["e" + _r[1:]] = (_r, 32)
for _pair in (("al", "rax"), ("bl", "rbx"), ("cl", "rcx"), ("dl", "rdx")):
    REG_MAP[_pair[0]] = (_pair[1], 8)
for _i in range(8, 16):
    _r = f"r{_i}"
    REG_MAP[_r] = (_r, 64)
    REG_MAP[f"{_r}d"] = (_r, 32)
    REG_MAP[f"{_r}b"] = (_r, 8)

MS_X64_ARGS = ("rcx", "rdx", "r8", "r9")
CALLEE_SAVED = frozenset({"rbp", "rbx", "rsi", "rdi", "r12", "r13", "r14", "r15"})


class UnsupportedTraceOpError(ValueError):
    """Wird bei nicht unterstuetzter Trace-Instruktion ausgeloest."""


# ---------------------------------------------------------------------------
# 1. Trace-Parser (re_lab.win_x64_emu_trace.v1 r:/i:-Format)
# ---------------------------------------------------------------------------

@dataclass
class TraceStep:
    step_idx: int
    addr: int
    size: int
    raw_bytes: str
    mnemonic: str
    operands: list[str]
    note: str
    raw_text: str
    regs_before: dict[str, int]
    regs_after: dict[str, int]
    rflags_before: int
    rflags_after: int


@dataclass
class ParsedX64Trace:
    path: Path
    meta: dict
    steps: list[TraceStep]


INSN_RE = re.compile(r"^i:(0x[0-9a-fA-F]+)\s+(\d+)\s+([0-9a-fA-F]+)\s+([a-z][a-z0-9]*)(?:\s+(.*))?$")


def _parse_regs_line(payload: str) -> tuple[dict[str, int], int]:
    regs: dict[str, int] = {}
    rflags = 0
    for tok in payload.strip().split():
        k, v = tok.split("=", 1)
        val = int(v, 0)
        if k == "rflags":
            rflags = val
        elif k != "rip":
            regs[k] = val
    return regs, rflags


def _split_intel_ops(op_str: str) -> list[str]:
    if not op_str:
        return []
    return [p.strip() for p in op_str.split(",") if p.strip()]


def parse_x64_trace(path: Path) -> ParsedX64Trace:
    meta: dict = {}
    r_snaps: list[tuple[dict[str, int], int]] = []
    i_lines: list[tuple[int, int, str, str, list[str], str, str]] = []

    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("# META_JSON:"):
            meta = json.loads(line.split(":", 1)[1].strip())
            continue
        if line.startswith("#"):
            continue
        if line.startswith("r:"):
            r_snaps.append(_parse_regs_line(line[2:]))
            continue
        if line.startswith("i:"):
            m = INSN_RE.match(line)
            if not m:
                raise ValueError(f"{path}: Ungueltige i:-Zeile: {line!r}")
            addr = int(m.group(1), 16)
            size = int(m.group(2), 10)
            raw_bytes = m.group(3)
            mn = m.group(4)
            tail = m.group(5) or ""
            if ";" in tail:
                op_part, note = tail.split(";", 1)
                op_part = op_part.strip()
                note = note.strip()
            else:
                op_part, note = tail.strip(), ""
            ops = _split_intel_ops(op_part)
            raw_text = f"{mn} {op_part}".strip()
            i_lines.append((addr, size, raw_bytes, mn, ops, note, raw_text))
            continue
        raise ValueError(f"{path}: Unerwartete Zeile: {line!r}")

    if len(r_snaps) != len(i_lines) + 1:
        raise ValueError(
            f"{path}: Erwartet {len(i_lines) + 1} r:-Snapshots fuer {len(i_lines)} i:-Zeilen, gefunden: {len(r_snaps)}"
        )

    steps: list[TraceStep] = []
    for idx, (addr, size, raw_bytes, mn, ops, note, raw_text) in enumerate(i_lines):
        rb, fb = r_snaps[idx]
        ra, fa = r_snaps[idx + 1]
        steps.append(TraceStep(idx, addr, size, raw_bytes, mn, ops, note, raw_text, rb, ra, fb, fa))
    return ParsedX64Trace(path=path, meta=meta, steps=steps)


# ---------------------------------------------------------------------------
# 2. Symbolischer Bitvektor-AST (unveraenderlich, hashbar, typisiert)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Expr:
    width: int


@dataclass(frozen=True)
class Arg(Expr):
    index: int

    def __str__(self) -> str:
        return f"arg{self.index}"


@dataclass(frozen=True)
class Const(Expr):
    value: int

    def __post_init__(self) -> None:
        object.__setattr__(self, "value", self.value & mask_of(self.width))

    def __str__(self) -> str:
        return f"0x{self.value:x}"


@dataclass(frozen=True)
class LoadByte(Expr):
    base: Expr
    offset: Expr

    def __str__(self) -> str:
        return f"byte[{self.base}+{self.offset}]"


@dataclass(frozen=True)
class ZExt(Expr):
    x: Expr

    def __str__(self) -> str:
        return f"zext{self.width}({self.x})"


@dataclass(frozen=True)
class Trunc(Expr):
    x: Expr

    def __str__(self) -> str:
        return f"trunc{self.width}({self.x})"


@dataclass(frozen=True)
class BinOp(Expr):
    op: str  # add, sub, mul, mulhi_u64, xor, and, or, shl, lshr, rol
    lhs: Expr
    rhs: Expr

    def __str__(self) -> str:
        return f"({self.op}{self.width} {self.lhs} {self.rhs})"


def tree_node_count(expr: Expr) -> int:
    memo: dict[Expr, int] = {}

    def walk(e: Expr) -> int:
        if e in memo:
            return memo[e]
        if isinstance(e, (Arg, Const)):
            res = 1
        elif isinstance(e, (ZExt, Trunc)):
            res = 1 + walk(e.x)
        elif isinstance(e, LoadByte):
            res = 1 + walk(e.base) + walk(e.offset)
        else:
            assert isinstance(e, BinOp)
            res = 1 + walk(e.lhs) + walk(e.rhs)
        memo[e] = res
        return res

    return walk(expr)


def dag_node_count(expr: Expr) -> int:
    seen: set[Expr] = set()

    def walk(e: Expr) -> None:
        if e in seen:
            return
        seen.add(e)
        if isinstance(e, (ZExt, Trunc)):
            walk(e.x)
        elif isinstance(e, LoadByte):
            walk(e.base)
            walk(e.offset)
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
        elif isinstance(e, (ZExt, Trunc)):
            walk(e.x)
        elif isinstance(e, LoadByte):
            walk(e.base)
            walk(e.offset)
        elif isinstance(e, BinOp):
            walk(e.lhs)
            walk(e.rhs)

    walk(expr)
    return out


def collect_ptr_args(expr: Expr) -> set[int]:
    out: set[int] = set()
    seen: set[Expr] = set()

    def walk(e: Expr) -> None:
        if e in seen:
            return
        seen.add(e)
        if isinstance(e, LoadByte):
            if isinstance(e.base, Arg):
                out.add(e.base.index)
            walk(e.base)
            walk(e.offset)
        elif isinstance(e, (ZExt, Trunc)):
            walk(e.x)
        elif isinstance(e, BinOp):
            walk(e.lhs)
            walk(e.rhs)

    walk(expr)
    return out


def eval_expr(expr: Expr, args: dict[int, int], mem: Optional[dict[int, bytes]] = None) -> int:
    memo: dict[Expr, int] = {}

    def go(e: Expr) -> int:
        if e in memo:
            return memo[e]
        m = mask_of(e.width)
        if isinstance(e, Arg):
            res = args[e.index] & m
        elif isinstance(e, Const):
            res = e.value & m
        elif isinstance(e, ZExt):
            res = go(e.x) & m
        elif isinstance(e, Trunc):
            res = go(e.x) & m
        elif isinstance(e, LoadByte):
            assert isinstance(e.base, Arg) and mem is not None
            off = go(e.offset)
            res = mem[e.base.index][off] & 0xFF
        else:
            assert isinstance(e, BinOp)
            a = go(e.lhs)
            b = go(e.rhs)
            op = e.op
            if op == "add":
                res = (a + b) & m
            elif op == "sub":
                res = (a - b) & m
            elif op == "mul":
                res = (a * b) & m
            elif op == "mulhi_u64":
                res = ((a * b) >> 64) & MASK64
            elif op == "xor":
                res = (a ^ b) & m
            elif op == "and":
                res = (a & b) & m
            elif op == "or":
                res = (a | b) & m
            elif op == "shl":
                res = (a << (b & (e.width - 1))) & m
            elif op == "lshr":
                res = (a >> (b & (e.width - 1))) & m
            elif op == "rol":
                res = rotl_w(a, b, e.width)
            else:
                raise ValueError(f"Unbekannte Op: {op}")
        memo[e] = res
        return res

    return go(expr)


# ---------------------------------------------------------------------------
# 3. Allgemeiner Fixpunkt-Simplifier (Constant Folding, Copy/ZExt/Trunc-Clean)
# ---------------------------------------------------------------------------

def _subst_args(expr: Expr, repl: dict[int, int]) -> Expr:
    memo: dict[Expr, Expr] = {}

    def walk(e: Expr) -> Expr:
        if e in memo:
            return memo[e]
        if isinstance(e, Arg) and e.index in repl:
            res: Expr = Const(e.width, repl[e.index])
        elif isinstance(e, (Arg, Const)):
            res = e
        elif isinstance(e, ZExt):
            res = ZExt(e.width, walk(e.x))
        elif isinstance(e, Trunc):
            res = Trunc(e.width, walk(e.x))
        elif isinstance(e, LoadByte):
            res = LoadByte(e.width, walk(e.base), walk(e.offset))
        else:
            assert isinstance(e, BinOp)
            res = BinOp(e.width, e.op, walk(e.lhs), walk(e.rhs))
        memo[e] = res
        return res

    return walk(expr)


def simplify_expr(expr: Expr, max_iters: int = 16) -> tuple[Expr, int]:
    cur = expr
    for it in range(1, max_iters + 1):
        memo: dict[Expr, Expr] = {}

        def step(e: Expr) -> Expr:
            if e in memo:
                return memo[e]
            res: Expr
            if isinstance(e, (Arg, Const)):
                res = e
            elif isinstance(e, LoadByte):
                res = LoadByte(e.width, step(e.base), step(e.offset))
            elif isinstance(e, ZExt):
                x = step(e.x)
                if x.width == e.width:
                    res = x
                elif isinstance(x, Const):
                    res = Const(e.width, x.value)
                elif isinstance(x, ZExt):
                    res = ZExt(e.width, x.x)
                else:
                    res = ZExt(e.width, x)
            elif isinstance(e, Trunc):
                x = step(e.x)
                if x.width == e.width:
                    res = x
                elif isinstance(x, Const):
                    res = Const(e.width, x.value)
                elif isinstance(x, ZExt) and x.x.width == e.width:
                    res = x.x
                elif isinstance(x, ZExt) and x.x.width > e.width:
                    res = Trunc(e.width, x.x)
                elif isinstance(x, Trunc):
                    res = Trunc(e.width, x.x)
                else:
                    res = Trunc(e.width, x)
            else:
                assert isinstance(e, BinOp)
                op = e.op
                w = e.width
                a = step(e.lhs)
                b = step(e.rhs)
                if isinstance(a, Const) and isinstance(b, Const):
                    res = Const(w, eval_expr(BinOp(w, op, a, b), {}))
                elif op in ("add", "xor", "or") and isinstance(b, Const) and b.value == 0:
                    res = a
                elif op in ("add", "xor", "or") and isinstance(a, Const) and a.value == 0:
                    res = b
                elif op == "sub" and isinstance(b, Const) and b.value == 0:
                    res = a
                elif op == "sub" and a == b:
                    res = Const(w, 0)
                elif op == "xor" and a == b:
                    res = Const(w, 0)
                elif op == "and" and isinstance(b, Const) and b.value == 0:
                    res = Const(w, 0)
                elif op == "and" and isinstance(a, Const) and a.value == 0:
                    res = Const(w, 0)
                elif op == "and" and isinstance(b, Const) and b.value == mask_of(w):
                    res = a
                elif op == "and" and isinstance(a, Const) and a.value == mask_of(w):
                    res = b
                elif op == "mul" and isinstance(b, Const) and b.value == 1:
                    res = a
                elif op == "mul" and isinstance(a, Const) and a.value == 1:
                    res = b
                elif op == "mul" and ((isinstance(b, Const) and b.value == 0) or (isinstance(a, Const) and a.value == 0)):
                    res = Const(w, 0)
                elif op in ("shl", "lshr", "rol") and isinstance(b, Const):
                    amt = b.value & (w - 1)
                    if amt == 0:
                        res = a
                    else:
                        res = BinOp(w, op, a, Const(w, amt))
                else:
                    res = BinOp(w, op, a, b)
            memo[e] = res
            return res

        nxt = step(cur)
        if nxt == cur:
            return cur, it
        cur = nxt
    return cur, max_iters


# ---------------------------------------------------------------------------
# 4. Symbolische Ausfuehrung entlang des echten x64-Traces
# ---------------------------------------------------------------------------

MEM_PTR_RE = re.compile(r"^(?:byte\s+ptr\s+)?\[([^\]]+)\]$")


@dataclass
class PathGuard:
    step_idx: int
    addr: int
    desc: str
    kind: str  # "ineq" | "eq_arg" | "non_null" | "non_zero"


@dataclass
class TraceLiftResult:
    func_name: str
    trace_path: Path
    steps: int
    ret_width: int
    raw_expr: Expr
    simp_expr: Expr
    simplify_iters: int
    live_args: list[int]
    ptr_args: set[int]
    guards: list[PathGuard]
    specialized_args: dict[int, int]
    expected_rax: int
    eval_rax: int
    match: bool
    opcode_hist: dict[str, int]
    byte_loads: int


def _parse_addr_expr(expr_str: str, read_reg_fn) -> tuple[Expr, Expr]:
    """Zerlegt [r10+rdx*1] oder [rax+r11*1] oder [rsp] in (base_expr, index_expr)."""
    s = expr_str.strip()
    if "+" in s:
        lhs, rhs = [p.strip() for p in s.split("+", 1)]
        if "*" in rhs:
            idx_reg, scale_s = [p.strip() for p in rhs.split("*", 1)]
            scale = int(scale_s, 0)
            idx_e = read_reg_fn(idx_reg)
            if scale != 1:
                idx_e = BinOp(64, "mul", idx_e, Const(64, scale))
        else:
            idx_e = read_reg_fn(rhs)
        return read_reg_fn(lhs), idx_e
    return read_reg_fn(s), Const(64, 0)


def lift_x64_trace(trace: ParsedX64Trace, func_name: Optional[str] = None) -> TraceLiftResult:
    init_regs = trace.steps[0].regs_before
    # Start-Symbole fuer Microsoft-x64-Argumente (rcx, rdx, r8, r9)
    regs: dict[str, Expr] = {r: Const(64, init_regs.get(r, 0)) for r in init_regs}
    for i, r in enumerate(MS_X64_ARGS):
        regs[r] = Arg(64, i)
    mem_stack: dict[int, Expr] = {}
    flags: Optional[tuple[str, Expr, Expr]] = None
    guards: list[PathGuard] = []
    specialized_args: dict[int, int] = {}
    ret_expr: Optional[Expr] = None
    ret_width = 64
    opcode_hist: dict[str, int] = {}

    def read_reg(name: str) -> Expr:
        canon, w = REG_MAP[name]
        cur = regs[canon]
        if w == 64:
            return cur
        return Trunc(w, cur)

    def write_reg(name: str, val: Expr) -> None:
        canon, w = REG_MAP[name]
        if w == 64:
            regs[canon] = val
        elif w == 32:
            # x86-64 zero-extended 32-Bit-Schreibzugriffe implizit auf 64 Bit
            regs[canon] = ZExt(64, val)
        else:
            raise UnsupportedTraceOpError(f"Nicht unterstuetzte Schreibbreite: {name}")

    def read_src(op: str, width: int) -> Expr:
        if op in REG_MAP:
            return read_reg(op)
        if op.startswith("0x") or op.isdigit() or (op.startswith("-") and op[1:].isdigit()):
            return Const(width, int(op, 0))
        raise UnsupportedTraceOpError(f"Nicht unterstuetzter Quelloperand: {op!r}")

    for st in trace.steps:
        mn = st.mnemonic
        ops = st.operands
        opcode_hist[mn] = opcode_hist.get(mn, 0) + 1

        if mn == "nop":
            continue
        if mn == "push" and len(ops) == 1:
            mem_stack[st.regs_after["rsp"]] = read_reg(ops[0])
            continue
        if mn == "pop" and len(ops) == 1:
            sp = st.regs_before["rsp"]
            write_reg(ops[0], mem_stack.get(sp, Const(64, init_regs.get(ops[0], 0))))
            continue
        if mn == "mov" and len(ops) == 2:
            _, w = REG_MAP[ops[0]]
            write_reg(ops[0], read_src(ops[1], w))
            continue
        if mn == "movabs" and len(ops) == 2:
            write_reg(ops[0], Const(64, int(ops[1], 0)))
            continue
        if mn == "movzx" and len(ops) == 2:
            m = MEM_PTR_RE.match(ops[1])
            if not m:
                raise UnsupportedTraceOpError(f"Nicht unterstuetztes movzx: {st.raw_text}")
            base_e, off_e = _parse_addr_expr(m.group(1), read_reg)
            byte_e = LoadByte(8, base_e, off_e)
            _, dw = REG_MAP[ops[0]]
            write_reg(ops[0], ZExt(dw, byte_e))
            continue
        if mn == "lea" and len(ops) == 2:
            m = MEM_PTR_RE.match(ops[1])
            if not m:
                raise UnsupportedTraceOpError(f"Nicht unterstuetztes lea: {st.raw_text}")
            base_e, off_e = _parse_addr_expr(m.group(1), read_reg)
            val = base_e if isinstance(off_e, Const) and off_e.value == 0 else BinOp(64, "add", base_e, off_e)
            write_reg(ops[0], val)
            continue
        if mn == "cmp" and len(ops) == 2:
            _, w = REG_MAP[ops[0]]
            flags = ("cmp", read_reg(ops[0]), read_src(ops[1], w))
            continue
        if mn == "test" and len(ops) == 2:
            _, w = REG_MAP[ops[0]]
            flags = ("test", read_reg(ops[0]), read_src(ops[1], w))
            continue
        if mn == "cmovb" and len(ops) == 2:
            assert flags is not None and flags[0] == "cmp"
            cf = st.rflags_before & 1
            if cf == 1:
                write_reg(ops[0], read_reg(ops[1]))
                guards.append(PathGuard(st.step_idx, st.addr, f"{flags[1]} < {flags[2]} (cmovb taken)", "ineq"))
            else:
                guards.append(PathGuard(st.step_idx, st.addr, f"{flags[1]} >= {flags[2]} (cmovb not taken)", "ineq"))
            continue
        if mn in ("add", "sub", "xor", "and", "or", "shl", "shr", "rol") and len(ops) == 2:
            _, w = REG_MAP[ops[0]]
            lhs = read_reg(ops[0])
            if mn in ("shl", "shr", "rol") and ops[1] == "cl":
                rhs = ZExt(w, read_reg("cl"))
            else:
                rhs = read_src(ops[1], w)
            ir_op = "lshr" if mn == "shr" else mn
            write_reg(ops[0], BinOp(w, ir_op, lhs, rhs))
            continue
        if mn == "imul":
            if len(ops) == 2:
                _, w = REG_MAP[ops[0]]
                write_reg(ops[0], BinOp(w, "mul", read_reg(ops[0]), read_src(ops[1], w)))
            elif len(ops) == 3:
                _, w = REG_MAP[ops[0]]
                write_reg(ops[0], BinOp(w, "mul", read_reg(ops[1]), read_src(ops[2], w)))
            else:
                raise UnsupportedTraceOpError(f"Nicht unterstuetztes imul: {st.raw_text}")
            continue
        if mn == "mul" and len(ops) == 1:
            a = read_reg("rax")
            b = read_reg(ops[0])
            write_reg("rax", BinOp(64, "mul", a, b))
            write_reg("rdx", BinOp(64, "mulhi_u64", a, b))
            continue
        if mn == "je" and len(ops) == 1:
            assert flags is not None
            taken = "taken=1" in st.note
            if flags[0] == "test" and flags[1] == flags[2]:
                if taken:
                    if isinstance(flags[1], Arg):
                        specialized_args[flags[1].index] = 0
                    guards.append(PathGuard(st.step_idx, st.addr, f"{flags[1]} == 0 (je taken)", "eq_arg"))
                else:
                    guards.append(PathGuard(st.step_idx, st.addr, f"{flags[1]} != 0 (je not taken)", "non_zero"))
            continue
        if mn == "jb" and len(ops) == 1:
            assert flags is not None and flags[0] == "cmp"
            taken = "taken=1" in st.note
            zf = (st.rflags_before >> 6) & 1
            if not taken and zf == 1:
                # Exakte Schleifenabbruch-Bedingung: lhs == rhs (spezialisiert arg_k auf beobachtete Laenge)
                l_s, _ = simplify_expr(flags[1])
                r_s, _ = simplify_expr(flags[2])
                if isinstance(l_s, Const) and isinstance(r_s, Arg):
                    specialized_args[r_s.index] = l_s.value
                    guards.append(PathGuard(st.step_idx, st.addr, f"{r_s} == {l_s.value} (loop exit ZF=1)", "eq_arg"))
                elif isinstance(r_s, Const) and isinstance(l_s, Arg):
                    specialized_args[l_s.index] = r_s.value
                    guards.append(PathGuard(st.step_idx, st.addr, f"{l_s} == {r_s.value} (loop exit ZF=1)", "eq_arg"))
            continue
        if mn == "jmp":
            continue
        if mn == "ret":
            # Bestimme Rueckgabebreite: 32 Bit falls letztes Write an rax ein ZExt(64, ...) war
            if isinstance(regs["rax"], ZExt) and regs["rax"].x.width == 32:
                ret_width = 32
                ret_expr = regs["rax"].x
            else:
                ret_width = 64
                ret_expr = regs["rax"]
            break
        raise UnsupportedTraceOpError(f"Unbekannte Trace-Instruktion: {st.raw_text}")

    if ret_expr is None:
        raise ValueError(f"{trace.path}: Trace endet ohne ret")

    # Pfadbedingungs-Spezialisierung (z. B. Loop-Exit arg1 == 14) anwenden & simplifizieren
    raw_for_stats = ret_expr
    spec_expr = _subst_args(ret_expr, specialized_args) if specialized_args else ret_expr
    simp_expr, iters = simplify_expr(spec_expr)

    live_args = sorted(collect_args(simp_expr))
    ptr_args = collect_ptr_args(simp_expr)
    byte_loads = sum(1 for e in _all_unique_nodes(simp_expr) if isinstance(e, LoadByte))

    # Konkrete Pruefung gegen META_JSON rax_hex
    args_vals: dict[int, int] = {}
    mem_vals: dict[int, bytes] = {}
    meta_args_hex = trace.meta.get("args_hex", [])
    for i, hx in enumerate(meta_args_hex):
        args_vals[i] = int(hx, 16)
    hwid_match = re.search(r'hwid="([^"]*)"', trace.meta.get("inputs_desc", ""))
    if ptr_args and hwid_match:
        pidx = next(iter(ptr_args))
        mem_vals[pidx] = hwid_match.group(1).encode("latin1")

    expected_rax = int(trace.meta["rax_hex"], 16) & mask_of(ret_width)
    eval_rax = eval_expr(simp_expr, args_vals, mem_vals) & mask_of(ret_width)
    name = func_name or f"trace_{trace.meta.get('function', trace.path.stem)}"

    return TraceLiftResult(
        func_name=name,
        trace_path=trace.path,
        steps=len(trace.steps),
        ret_width=ret_width,
        raw_expr=raw_for_stats,
        simp_expr=simp_expr,
        simplify_iters=iters,
        live_args=live_args,
        ptr_args=ptr_args,
        guards=guards,
        specialized_args=specialized_args,
        expected_rax=expected_rax,
        eval_rax=eval_rax,
        match=(eval_rax == expected_rax),
        opcode_hist=opcode_hist,
        byte_loads=byte_loads,
    )


def _all_unique_nodes(expr: Expr) -> list[Expr]:
    seen: set[Expr] = set()
    out: list[Expr] = []

    def walk(e: Expr) -> None:
        if e in seen:
            return
        seen.add(e)
        if isinstance(e, (ZExt, Trunc)):
            walk(e.x)
        elif isinstance(e, LoadByte):
            walk(e.base)
            walk(e.offset)
        elif isinstance(e, BinOp):
            walk(e.lhs)
            walk(e.rhs)
        out.append(e)

    walk(expr)
    return out


# ---------------------------------------------------------------------------
# 5. SSA-LLVM-IR-Emitter mit CSE-Memoisierung
# ---------------------------------------------------------------------------

def emit_llvm_ir(res: TraceLiftResult, rotate_mode: str = "fshl") -> str:
    if rotate_mode not in ("fshl", "shifts"):
        raise ValueError(f"Unbekannter rotate_mode: {rotate_mode}")

    body: list[str] = []
    memo: dict[Expr, str] = {}
    ssa_idx = 0
    uses_fshl_64 = False

    def fresh(prefix: str = "v") -> str:
        nonlocal ssa_idx
        name = f"%{prefix}{ssa_idx}"
        ssa_idx += 1
        return name

    def emit(e: Expr) -> str:
        nonlocal uses_fshl_64
        if e in memo:
            return memo[e]
        if isinstance(e, Arg):
            val = f"%arg{e.index}"
            memo[e] = val
            return val
        if isinstance(e, Const):
            val = str(e.value)
            memo[e] = val
            return val
        if isinstance(e, ZExt):
            x = emit(e.x)
            reg = fresh()
            body.append(f"  {reg} = zext i{e.x.width} {x} to i{e.width}")
            memo[e] = reg
            return reg
        if isinstance(e, Trunc):
            x = emit(e.x)
            reg = fresh()
            body.append(f"  {reg} = trunc i{e.x.width} {x} to i{e.width}")
            memo[e] = reg
            return reg
        if isinstance(e, LoadByte):
            base = emit(e.base)
            off = emit(e.offset)
            gep = fresh("p")
            ld = fresh("b")
            body.append(f"  {gep} = getelementptr i8, ptr {base}, i64 {off}")
            body.append(f"  {ld} = load i8, ptr {gep}")
            memo[e] = ld
            return ld
        assert isinstance(e, BinOp)
        a = emit(e.lhs)
        b = emit(e.rhs)
        if e.op == "mulhi_u64":
            a128 = fresh()
            b128 = fresh()
            p128 = fresh()
            hi128 = fresh()
            hi64 = fresh()
            body.append(f"  {a128} = zext i64 {a} to i128")
            body.append(f"  {b128} = zext i64 {b} to i128")
            body.append(f"  {p128} = mul i128 {a128}, {b128}")
            body.append(f"  {hi128} = lshr i128 {p128}, 64")
            body.append(f"  {hi64} = trunc i128 {hi128} to i64")
            memo[e] = hi64
            return hi64
        if e.op == "rol" and e.width == 64:
            reg = fresh()
            if rotate_mode == "fshl":
                uses_fshl_64 = True
                body.append(f"  {reg} = call i64 @llvm.fshl.i64(i64 {a}, i64 {a}, i64 {b})")
            else:
                if isinstance(e.rhs, Const):
                    m = e.rhs.value & 63
                    lsh = fresh()
                    rsh = fresh()
                    body.append(f"  {lsh} = shl i64 {a}, {m}")
                    body.append(f"  {rsh} = lshr i64 {a}, {(64 - m) & 63}")
                    body.append(f"  {reg} = or i64 {lsh}, {rsh}")
                else:
                    sh = fresh()
                    sub = fresh()
                    rsh_amt = fresh()
                    lsh = fresh()
                    rsh = fresh()
                    body.append(f"  {sh} = and i64 {b}, 63")
                    body.append(f"  {sub} = sub i64 64, {sh}")
                    body.append(f"  {rsh_amt} = and i64 {sub}, 63")
                    body.append(f"  {lsh} = shl i64 {a}, {sh}")
                    body.append(f"  {rsh} = lshr i64 {a}, {rsh_amt}")
                    body.append(f"  {reg} = or i64 {lsh}, {rsh}")
            memo[e] = reg
            return reg
        reg = fresh()
        body.append(f"  {reg} = {e.op} i{e.width} {a}, {b}")
        memo[e] = reg
        return reg

    ret_val = emit(res.simp_expr)
    body.append(f"  ret i{res.ret_width} {ret_val}")

    params = ", ".join(
        f"{'ptr' if idx in res.ptr_args else 'i64'} %arg{idx}" for idx in res.live_args
    )
    guard_lines = [f"; Pfadbedingung (Trace): {g.desc} @ 0x{g.addr:x}" for g in res.guards]
    lines: list[str] = [
        f"; Automatisch geliftet von re_lab/x64_trace_to_ir.py direkt aus {res.trace_path.name} (T'={res.steps} Schritte)",
        "; Pipeline: r:/i:-Trace -> Symbolischer Pfad-AST -> Fixpunkt-Simplifikation -> CSE -> SSA LLVM IR",
        *guard_lines,
    ]
    if res.specialized_args:
        spec_txt = ", ".join(f"arg{k}={v}" for k, v in sorted(res.specialized_args.items()))
        lines.append(f"; Spezialisierte Trace-Konstanten (aus Loop-Exit ZF=1): {spec_txt}")
    if uses_fshl_64:
        lines.append("declare i64 @llvm.fshl.i64(i64, i64, i64)")
        lines.append("")
    lines.append(f"define i{res.ret_width} @{res.func_name}({params}) {{")
    lines.append(f"entry: ; einzelner beobachteter Ausfuehrungspfad ({res.steps} x64-Schritte)")
    lines.extend(body)
    lines.append("}")
    lines.append("")
    return "\n".join(lines)


def _default_jobs() -> list[tuple[Path, str, Path]]:
    return [
        (TRACES_DIR / "win_fn04_x64.trace", "win_fn04_from_trace", OUT_DIR / "win_fn04_from_trace.ll"),
        (TRACES_DIR / "win_fn02_x64.trace", "win_fn02_from_trace", OUT_DIR / "win_fn02_from_trace.ll"),
    ]


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Dynamischer x64-Trace -> SSA-LLVM-IR Lifter")
    parser.add_argument("--trace", type=Path, help="Einzelne .trace-Datei")
    parser.add_argument("--out", type=Path, help="Ziel-.ll-Datei")
    parser.add_argument("--func", type=str, help="LLVM-Funktionsname")
    parser.add_argument("--rotate-mode", choices=("fshl", "shifts"), default="fshl")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    if args.trace:
        if not args.out:
            parser.error("--out ist zusammen mit --trace erforderlich")
        jobs = [(args.trace, args.func or args.trace.stem, args.out)]
    else:
        jobs = _default_jobs()

    summaries = []
    for trace_path, func_name, out_path in jobs:
        parsed = parse_x64_trace(trace_path)
        res = lift_x64_trace(parsed, func_name=func_name)
        ir_text = emit_llvm_ir(res, rotate_mode=args.rotate_mode)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(ir_text, encoding="utf-8")
        ir_insts = sum(1 for ln in ir_text.splitlines() if ln.startswith("  "))
        summaries.append(
            {
                "function": res.func_name,
                "trace": trace_path.name,
                "output_ll": str(out_path),
                "t_prime_steps": res.steps,
                "raw_tree_nodes": tree_node_count(res.raw_expr),
                "raw_dag_nodes": dag_node_count(res.raw_expr),
                "simp_tree_nodes": tree_node_count(res.simp_expr),
                "simp_dag_nodes": dag_node_count(res.simp_expr),
                "simplify_iters": res.simplify_iters,
                "ir_insts": ir_insts,
                "byte_loads": res.byte_loads,
                "live_args": [f"{'ptr' if i in res.ptr_args else 'i64'} %arg{i}" for i in res.live_args],
                "ret_type": f"i{res.ret_width}",
                "specialized_args": res.specialized_args,
                "guards": [g.desc for g in res.guards],
                "expected_rax": f"0x{res.expected_rax:x}",
                "eval_rax": f"0x{res.eval_rax:x}",
                "match": res.match,
            }
        )

    if args.json:
        print(json.dumps(summaries, indent=2))
    else:
        for s in summaries:
            print(
                f"[+] {s['function']} -> {s['output_ll']} | T'={s['t_prime_steps']} | "
                f"AST Tree {s['raw_tree_nodes']} -> {s['simp_tree_nodes']} "
                f"(DAG {s['raw_dag_nodes']} -> {s['simp_dag_nodes']}) | "
                f"IR={s['ir_insts']} insts | byte_loads={s['byte_loads']} | "
                f"eval={s['eval_rax']} match={s['match']}"
            )
    return 0 if all(s["match"] for s in summaries) else 1


if __name__ == "__main__":
    sys.exit(main())
