#!/usr/bin/env python3
"""Echter Black-Box-Devirtualisierer: native x86-64-VM-Interpreter -> SSA LLVM IR -> C11.

Verarbeitet AUSSCHLIESSLICH die nativen x86-64-Instruktionen (live i:/r:-Trace aus
emu_toy_vm_x64.ToyVmX64Emulator auf re_lab/toy_stack_vm.dll @ 0x200000000).
Liest WEDER vm_get_*_bytecode NOCH toy_stack_vm.c-Bytecode-Arrays NOCH virtuelle
Opcode-Traces (traces/pure_mix.trace o. ae.)!

Eigenschaften:
  - Byte-genauer symbolischer Speicher (ByteSymMem mit Fast-Path-Word-Cache +
    16-Byte movaps-Zeroing + konkrete .rdata-Reads fuer den Interpreter-Lauf)
  - SymCond-Propagation durch sete/setne -> Speicher -> test -> cmovne/cmove
    (entdeckt virtuelle Branches wie vbraddr @ 0x200001ca3 rein black-box!)
  - Wiederverwendung von mba_trace_deobf.py, cff_multi_trace_merge.py und
    ir_to_c_decompiler.py (alle read-only importiert)
  - Automatische @llvm.fshl.i32/i64-Erkennung aus (x << k) | (x >> (w - k))
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import sys
from typing import Optional, Union

LAB_DIR = Path(__file__).resolve().parent
OUT_DIR = LAB_DIR / "out"
DEFAULT_DLL = LAB_DIR / "toy_stack_vm.dll"

if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

import cff_multi_trace_merge as cmm  # noqa: E402
import emu_toy_vm_x64 as etv  # noqa: E402
import ir_to_c_decompiler as ir2c  # noqa: E402
import mba_trace_deobf as md  # noqa: E402
from win_pe_emu_harness import load_pe64_image  # noqa: E402


# ---------------------------------------------------------------------------
# 1. Symbolisches Vergleichs-Token (fuer sete/setne -> Stack -> test -> cmov*)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class SymCond:
    """Repraesentiert ein ueber sete/setne materialisiertes 1-Bit-Praedikat."""

    width: int
    pred: str  # "eq" | "ne" | "ult" | "ule"
    lhs: md.Expr
    rhs: md.Expr
    cmp_addr: int
    set_addr: int


SymVal = Union[md.Expr, SymCond]


def _is_expr(v: SymVal) -> bool:
    return not isinstance(v, SymCond)


def _as_expr_width(v: SymVal) -> int:
    return v.width


def _cond_with_width(c: SymCond, new_w: int) -> SymCond:
    return SymCond(new_w, c.pred, c.lhs, c.rhs, c.cmp_addr, c.set_addr)


def _normalize_cond_outcome(c: SymCond, is_nonzero: bool) -> tuple[str, md.Expr, md.Expr, bool]:
    lhs, rhs = c.lhs, c.rhs
    if c.pred in ("eq", "ne") and isinstance(lhs, md.Const) and not isinstance(rhs, md.Const):
        lhs, rhs = rhs, lhs
    if c.pred == "eq":
        return "eq", lhs, rhs, is_nonzero
    if c.pred == "ne":
        return "eq", lhs, rhs, not is_nonzero
    if c.pred == "ult":
        return "ult", lhs, rhs, is_nonzero
    # ule(a, b) <=> !(b < a)
    return "ult", rhs, lhs, not is_nonzero


# ---------------------------------------------------------------------------
# 2. Byte-genauer symbolischer Speicher (inkl. 16-Byte movaps-Zeroing)
# ---------------------------------------------------------------------------

class ByteSymMem:
    """Byte-adressierter symbolischer Speicher mit exaktem Word-Cache."""

    def __init__(self, pe_mem=None, pe_lo: int = 0x200000000, pe_hi: int = 0x200100000) -> None:
        self.pe_mem = pe_mem
        self.pe_lo = pe_lo
        self.pe_hi = pe_hi
        self.bytes_mem: dict[int, SymVal] = {}
        self.word_cache: dict[tuple[int, int], SymVal] = {}
        # Track Intervalle fuer schnelle Invalidierung: ea -> nbytes
        self._cached_spans: dict[tuple[int, int], int] = {}

    def _invalidate_range(self, ea: int, nbytes: int) -> None:
        hi = ea + nbytes
        dead = [
            k for k, sz in self._cached_spans.items()
            if k[0] < hi and (k[0] + sz) > ea
        ]
        for k in dead:
            self.word_cache.pop(k, None)
            self._cached_spans.pop(k, None)

    def write(self, ea: int, width: int, val: SymVal) -> None:
        nbytes = max(1, width // 8)
        self._invalidate_range(ea, nbytes)
        if isinstance(val, SymCond):
            v_sized = _cond_with_width(val, width)
            self.word_cache[(ea, width)] = v_sized
            self._cached_spans[(ea, width)] = nbytes
            self.bytes_mem[ea] = _cond_with_width(val, 8)
            for i in range(1, nbytes):
                self.bytes_mem[ea + i] = md.Const(8, 0)
            return

        if val.width != width:
            val = md.Trunc(width, val) if val.width > width else md.ZExt(width, val)
        self.word_cache[(ea, width)] = val
        self._cached_spans[(ea, width)] = nbytes
        if isinstance(val, md.Const):
            raw = val.value & md.mask_of(width)
            for i in range(nbytes):
                self.bytes_mem[ea + i] = md.Const(8, (raw >> (8 * i)) & 0xFF)
        else:
            for i in range(nbytes):
                if i == 0:
                    b_expr: md.Expr = md.Trunc(8, val) if width > 8 else val
                else:
                    b_expr = md.Trunc(8, md.BinOp(width, "lshr", val, md.Const(width, 8 * i)))
                self.bytes_mem[ea + i] = b_expr

    def write_zero_16(self, ea: int) -> None:
        self._invalidate_range(ea, 16)
        z8 = md.Const(8, 0)
        for i in range(16):
            self.bytes_mem[ea + i] = z8

    def read(self, ea: int, width: int) -> SymVal:
        if (ea, width) in self.word_cache:
            return self.word_cache[(ea, width)]

        nbytes = max(1, width // 8)
        # Fast-Path fuer SymCond-Lowbyte-Read
        if nbytes >= 1 and isinstance(self.bytes_mem.get(ea), SymCond):
            upper_zero = True
            for i in range(1, nbytes):
                b = self.bytes_mem.get(ea + i)
                if not (isinstance(b, md.Const) and b.value == 0):
                    upper_zero = False
                    break
            if upper_zero:
                return _cond_with_width(self.bytes_mem[ea], width)  # type: ignore[arg-type]

        # Byte-fuer-Byte zusammensetzen (aus sym bytes oder konkreter PE-.rdata)
        parts: list[md.Expr] = []
        all_const = True
        const_val = 0
        for i in range(nbytes):
            cur_ea = ea + i
            if cur_ea in self.bytes_mem:
                be = self.bytes_mem[cur_ea]
                if isinstance(be, SymCond):
                    raise md.UnsupportedOpError(
                        f"Gemischter Teil-Read ueber SymCond @ 0x{cur_ea:x} ({width}b)"
                    )
                if isinstance(be, md.Const):
                    const_val |= (be.value & 0xFF) << (8 * i)
                else:
                    all_const = False
                parts.append(be)
            elif self.pe_mem is not None and self.pe_lo <= cur_ea < self.pe_hi:
                raw_b = self.pe_mem.read_raw(cur_ea, 1)[0]
                const_val |= raw_b << (8 * i)
                parts.append(md.Const(8, raw_b))
            else:
                raise md.UnsupportedOpError(
                    f"Uninitialisierter Speicher-Read @ 0x{cur_ea:x} ({width}b)"
                )

        if all_const:
            return md.Const(width, const_val)

        acc: md.Expr = parts[0] if width == 8 else md.ZExt(width, parts[0])
        for i in range(1, nbytes):
            p = parts[i]
            if isinstance(p, md.Const) and p.value == 0:
                continue
            shifted = md.BinOp(width, "shl", md.ZExt(width, p), md.Const(width, 8 * i))
            acc = md.BinOp(width, "or", acc, shifted)
        return acc


# ---------------------------------------------------------------------------
# 3. Erweiterter MBA-/Bool-Fixpunkt-Simplifier (auf Basis von mba_trace_deobf)
# ---------------------------------------------------------------------------

def _as_not(e: md.Expr) -> Optional[md.Expr]:
    return e.x if isinstance(e, md.Not) else None


def simplify_vm_expr(expr: md.Expr, max_iters: int = 24) -> tuple[md.Expr, int]:
    """Ruft mba_trace_deobf.simplify_expr und ergaenzt De-Morgan-/Bool-Regeln."""
    cur, total = md.simplify_expr(expr, max_iters=max_iters)
    for it in range(1, max_iters + 1):
        memo: dict[md.Expr, md.Expr] = {}

        def go(e: md.Expr) -> md.Expr:
            if e in memo:
                return memo[e]
            if isinstance(e, (md.Arg, md.Const)):
                r: md.Expr = e
            elif isinstance(e, md.Not):
                x = go(e.x)
                # De Morgan: ~(~a | ~b) -> a & b, ~(~a & ~b) -> a | b
                p_or = md._as_pair(x, "or")
                p_and = md._as_pair(x, "and")
                if p_or and _as_not(p_or[0]) is not None and _as_not(p_or[1]) is not None:
                    r = md.BinOp(e.width, "and", _as_not(p_or[0]), _as_not(p_or[1]))  # type: ignore[arg-type]
                elif p_and and _as_not(p_and[0]) is not None and _as_not(p_and[1]) is not None:
                    r = md.BinOp(e.width, "or", _as_not(p_and[0]), _as_not(p_and[1]))  # type: ignore[arg-type]
                else:
                    r = md.Not(e.width, x)
            elif isinstance(e, md.ZExt):
                r = md.ZExt(e.width, go(e.x))
            elif isinstance(e, md.Trunc):
                ix = go(e.x)
                # Modulo-2^w-Homomorphismus: trunc_w(op_W(a, b)) == op_w(trunc_w(a), trunc_w(b))
                if isinstance(ix, md.BinOp) and ix.op in ("add", "sub", "mul", "and", "or", "xor"):
                    r = md.BinOp(
                        e.width,
                        ix.op,
                        md.Trunc(e.width, ix.lhs),
                        md.Trunc(e.width, ix.rhs),
                    )
                elif isinstance(ix, md.Not):
                    r = md.Not(e.width, md.Trunc(e.width, ix.x))
                elif isinstance(ix, md.ZExt) and ix.x.width == e.width:
                    r = ix.x
                elif isinstance(ix, md.Const):
                    r = md.Const(e.width, ix.value & md.mask_of(e.width))
                else:
                    r = md.Trunc(e.width, ix)
            else:
                assert isinstance(e, md.BinOp)
                lhs = go(e.lhs)
                rhs = go(e.rhs)
                if e.op == "add" and md._is_not_of(lhs, rhs):
                    r = md.Const(e.width, md.mask_of(e.width))
                elif e.op == "and":
                    # (~a | ~b) & ... oder (a | b) & (~a | ~b) -> a ^ b
                    pa = md._as_pair(lhs, "or")
                    pb = md._as_pair(rhs, "or")
                    if pa and pb:
                        for po, pn in ((pa, pb), (pb, pa)):
                            na = _as_not(pn[0])
                            nb = _as_not(pn[1])
                            if na is not None and nb is not None and md._same_unordered(po, (na, nb)):
                                r = md.BinOp(e.width, "xor", po[0], po[1])
                                break
                        else:
                            r = md.BinOp(e.width, e.op, lhs, rhs)
                    else:
                        r = md.BinOp(e.width, e.op, lhs, rhs)
                elif e.op == "or":
                    # (a & ~b) | (~a & b) -> a ^ b
                    pa = md._as_pair(lhs, "and")
                    pb = md._as_pair(rhs, "and")
                    if pa and pb:
                        x1, y1 = pa
                        x2, y2 = pb
                        if (md._is_not_of(x1, x2) and md._is_not_of(y1, y2)) or (
                            md._is_not_of(x1, y2) and md._is_not_of(y1, x2)
                        ):
                            a0 = x1.x if isinstance(x1, md.Not) else x1
                            b0 = y1.x if isinstance(y1, md.Not) else y1
                            r = md.BinOp(e.width, "xor", a0, b0)
                        else:
                            r = md.BinOp(e.width, e.op, lhs, rhs)
                    else:
                        r = md.BinOp(e.width, e.op, lhs, rhs)
                else:
                    r = md.BinOp(e.width, e.op, lhs, rhs)
            memo[e] = r
            return r

        nxt = go(cur)
        if nxt == cur:
            return cur, total + it - 1
        nxt2, extra = md.simplify_expr(nxt, max_iters=max_iters)
        total += extra + 1
        if nxt2 == cur:
            return cur, total
        cur = nxt2
    return cur, total


# ---------------------------------------------------------------------------
# 4. Black-Box symbolischer x86-64-VM-Trace-Executor
# ---------------------------------------------------------------------------

@dataclass
class VmPathResult:
    target_func: str
    args_vals: list[int]
    steps: int
    meta: dict
    raw_expr: md.Expr
    simp_expr: md.Expr
    ret_width: int
    simplify_iters: int
    decisions: list[cmm.BranchDecision]
    vbraddr_decisions: list[dict]
    raw_tree_nodes: int
    raw_dag_nodes: int
    simp_tree_nodes: int
    simp_dag_nodes: int
    expected_rax: int
    eval_rax: int
    match: bool


def _collect_live_trace(emu: etv.ToyVmX64Emulator, func_name: str, args: list[int]) -> tuple[md.ParsedTrace, dict]:
    """Erzeugt live r:/i:-Trace ausschliesslich aus ToyVmX64Emulator."""
    run = emu.run_vm(func_name, args, record_trace=True)
    meta = run["meta"]
    lines = ["# META_JSON: " + json.dumps(meta, separators=(",", ":"))]
    for ev in run["events"]:
        r_line, i_line = ev.format_pair()
        lines.append(r_line)
        lines.append(i_line)
    final_parts = [f"{n}=0x{run['final_regs'][n]:x}" for n in etv.REG64_NAMES]
    final_parts.append(f"rip={meta['exit_va']}")
    final_parts.append(f"rflags=0x{run['final_rflags']:08x}")
    lines.append("r:" + " ".join(final_parts))
    parsed = md.parse_trace_text("\n".join(lines), f"live_x64:{func_name}")
    return parsed, meta


def _is_concrete_zero_xmm(xmm_state: dict[str, int], reg_name: str) -> bool:
    return xmm_state.get(reg_name, -1) == 0


def symbolic_exec_x64_vm_trace(
    trace: md.ParsedTrace,
    meta: dict,
    pe_mem,
    target_func: str,
    args_vals: list[int],
) -> VmPathResult:
    """Fuehrt einen nativen x86-64-VM-Interpreter-Trace rein black-box symbolisch aus."""
    init_r = trace.steps[0].rb
    regs: dict[str, SymVal] = {r: md.Const(64, init_r.get(r, 0)) for r in init_r}
    for i, r in enumerate(md.MS_X64_ARGS):
        if i < len(args_vals):
            regs[r] = md.Arg(64, i)
    mem = ByteSymMem(pe_mem=pe_mem)
    xmm_concrete: dict[str, int] = {}
    xmm_saved_slots: dict[int, int] = {}
    flags_sym: Optional[tuple[str, int, str, SymVal, SymVal]] = None
    decisions: list[cmm.BranchDecision] = []
    vbraddr_decisions: list[dict] = []
    call_depth = 0
    ret_expr: Optional[md.Expr] = None
    ret_width = 32

    def read_reg(name: str) -> SymVal:
        canon, w = md.REG_MAP[name]
        cur = regs[canon]
        if isinstance(cur, SymCond):
            return _cond_with_width(cur, w)
        return cur if w == 64 else md.Trunc(w, cur)

    def write_reg(name: str, val: SymVal) -> None:
        canon, w = md.REG_MAP[name]
        if isinstance(val, SymCond):
            if w in (8, 32, 64):
                regs[canon] = _cond_with_width(val, 64)
                return
            raise md.UnsupportedOpError(f"Unbekannte SymCond-Schreibbreite: {name}")
        if w == 64:
            regs[canon] = val
        elif w == 32:
            regs[canon] = md.ZExt(64, val) if val.width == 32 else md.ZExt(64, md.Trunc(32, val))
        elif w == 8:
            base = regs[canon]
            if isinstance(base, SymCond):
                base = md.Const(64, 0)
            cleared = md.BinOp(64, "and", base, md.Const(64, 0xFFFFFFFFFFFFFF00))
            v8 = val if val.width == 8 else md.Trunc(8, val)
            regs[canon] = md.BinOp(64, "or", cleared, md.ZExt(64, v8))
        else:
            raise md.UnsupportedOpError(f"Nicht unterstuetzte Schreibbreite: {name}")

    def resolve_op_read(op: str, rb: dict[str, int], default_w: int) -> tuple[SymVal, int]:
        if op in md.REG_MAP:
            return read_reg(op), md.REG_MAP[op][1]
        if md.IMM_RE.match(op):
            return md.Const(default_w, int(op, 0)), default_w
        m = md.MEM_RE.match(op)
        if m:
            w = md.SIZE_PREFIX[m.group(1)] if m.group(1) else default_w
            ea = md._eval_ea(m.group(2), rb)
            return mem.read(ea, w), w
        raise md.UnsupportedOpError(f"Unbekannter Operand: {op!r}")

    def resolve_op_write(op: str, rb: dict[str, int], val: SymVal) -> None:
        if op in md.REG_MAP:
            write_reg(op, val)
            return
        m = md.MEM_RE.match(op)
        if m:
            w = md.SIZE_PREFIX[m.group(1)] if m.group(1) else val.width
            ea = md._eval_ea(m.group(2), rb)
            mem.write(ea, w, val)
            return
        raise md.UnsupportedOpError(f"Unbekanntes Schreibziel: {op!r}")

    def require_expr(v: SymVal, ctx: str) -> md.Expr:
        if isinstance(v, SymCond):
            raise md.UnsupportedOpError(f"Unerwartetes SymCond in arithmetischem Kontext ({ctx})")
        return v

    for st in trace.steps:
        mn = st.mn
        ops = st.ops

        if mn == "nop" or mn == "jmp":
            continue

        # XMM Frame-Sicherung / 16-Byte Zeroing (nur konkret)
        if mn == "pxor" and len(ops) == 2 and ops[0] == ops[1] and ops[0].startswith("xmm"):
            xmm_concrete[ops[0]] = 0
            continue
        if mn == "movdqa" and len(ops) == 2 and ops[0].startswith("xmm") and ops[1].startswith("xmm"):
            if ops[1] in xmm_concrete:
                xmm_concrete[ops[0]] = xmm_concrete[ops[1]]
            continue
        if mn == "movaps" and len(ops) == 2:
            if ops[0].startswith("xmmword ptr [") and ops[1].startswith("xmm"):
                m = re_match_xmm_mem(ops[0])
                assert m is not None
                ea = md._eval_ea(m, st.rb)
                if _is_concrete_zero_xmm(xmm_concrete, ops[1]):
                    mem.write_zero_16(ea)
                else:
                    xmm_saved_slots[ea] = xmm_concrete.get(ops[1], 0)
                continue
            if ops[0].startswith("xmm") and ops[1].startswith("xmmword ptr ["):
                m = re_match_xmm_mem(ops[1])
                assert m is not None
                ea = md._eval_ea(m, st.rb)
                if ea in xmm_saved_slots:
                    xmm_concrete[ops[0]] = xmm_saved_slots[ea]
                continue
            raise md.UnsupportedOpError(f"Unbekanntes movaps: {st.raw_text}")

        if mn == "push" and len(ops) == 1:
            mem.write(st.ra["rsp"], 64, read_reg(ops[0]))
            continue
        if mn == "pop" and len(ops) == 1:
            try:
                val = mem.read(st.rb["rsp"], 64)
            except md.UnsupportedOpError:
                val = md.Const(64, st.ra[md.REG_MAP[ops[0]][0]])
            write_reg(ops[0], val)
            continue
        if mn == "call" and len(ops) == 1:
            call_depth += 1
            mem.write(st.ra["rsp"], 64, md.Const(64, st.ra.get("rsp", 0)))
            continue
        if mn == "ret":
            if call_depth > 0:
                call_depth -= 1
                continue
            rax_v = require_expr(regs["rax"], "ret")
            if isinstance(rax_v, md.ZExt) and rax_v.x.width == 32:
                ret_width = 32
                ret_expr = rax_v.x
            else:
                ret_width = 32
                ret_expr = md.Trunc(32, rax_v) if rax_v.width != 32 else rax_v
            break

        if mn == "mov" and len(ops) == 2:
            m_dst = md.MEM_RE.match(ops[0])
            if ops[0] in md.REG_MAP:
                dw = md.REG_MAP[ops[0]][1]
            elif m_dst and m_dst.group(1):
                dw = md.SIZE_PREFIX[m_dst.group(1)]
            else:
                dw = 64
            if "rip" in ops[1] and ops[0] in md.REG_MAP:
                canon, r_w = md.REG_MAP[ops[0]]
                write_reg(ops[0], md.Const(r_w, st.ra[canon] & md.mask_of(r_w)))
                continue
            src_v, _ = resolve_op_read(ops[1], st.rb, dw)
            resolve_op_write(ops[0], st.rb, src_v)
            continue
        if mn == "movabs" and len(ops) == 2:
            write_reg(ops[0], md.Const(64, int(ops[1], 0)))
            continue
        if mn == "cdqe" and len(ops) == 0:
            v32 = require_expr(read_reg("eax"), "cdqe")
            s32, _ = simplify_vm_expr(v32)
            if isinstance(s32, md.Const):
                write_reg("rax", md.Const(64, md.sign_ext(s32.value, 32) & md.MASK64))
            else:
                raise md.UnsupportedOpError(f"Nicht-konstantes cdqe: {st.raw_text}")
            continue
        if mn == "movsxd" and len(ops) == 2:
            sv, sw = resolve_op_read(ops[1], st.rb, 32)
            ss, _ = simplify_vm_expr(require_expr(sv, "movsxd"))
            if isinstance(ss, md.Const):
                write_reg(ops[0], md.Const(64, md.sign_ext(ss.value, sw) & md.MASK64))
            else:
                raise md.UnsupportedOpError(f"Nicht-konstantes movsxd: {st.raw_text}")
            continue
        if mn == "movzx" and len(ops) == 2:
            m_src = md.MEM_RE.match(ops[1])
            sw_def = md.SIZE_PREFIX[m_src.group(1)] if (m_src and m_src.group(1)) else 8
            sv, _ = resolve_op_read(ops[1], st.rb, sw_def)
            _, dw = md.REG_MAP[ops[0]]
            if isinstance(sv, SymCond):
                write_reg(ops[0], _cond_with_width(sv, dw))
            else:
                if sv.width == dw:
                    write_reg(ops[0], sv)
                elif sv.width < dw:
                    write_reg(ops[0], md.ZExt(dw, sv))
                else:
                    write_reg(ops[0], md.Trunc(dw, sv))
            continue
        if mn == "lea" and len(ops) == 2:
            m = md.MEM_RE.match(ops[1])
            assert m is not None
            rhs_txt = m.group(2)
            if "rip" in rhs_txt:
                write_reg(ops[0], md.Const(64, st.ra[md.REG_MAP[ops[0]][0]]))
            else:
                ea_sym = md._parse_ea_sym(rhs_txt, lambda rn: require_expr(read_reg(rn), f"lea {rn}"))
                ea_simp, _ = simplify_vm_expr(ea_sym)
                if isinstance(ea_simp, md.Const):
                    write_reg(ops[0], ea_simp)
                else:
                    # Falls nur Stack/Frame-Register beteiligt: konkretes Ergebnis uebernehmen
                    write_reg(ops[0], ea_simp if md.collect_args(ea_simp) else md.Const(64, st.ra[md.REG_MAP[ops[0]][0]]))
            continue
        if mn == "not" and len(ops) == 1:
            sv, sw = resolve_op_read(ops[0], st.rb, 64)
            resolve_op_write(ops[0], st.rb, md.Not(sw, require_expr(sv, "not")))
            continue
        if mn in ("add", "sub", "xor", "and", "or", "shl", "shr") and len(ops) == 2:
            if ops[0] == "rsp":
                write_reg("rsp", md.Const(64, st.ra["rsp"]))
                continue
            lv_raw, lw = resolve_op_read(ops[0], st.rb, 64)
            rv_raw, _ = resolve_op_read(ops[1], st.rb, lw)
            # Sonderfall: and/or/xor mit SymCond auf Konstante 0/1/mask oder sich selbst
            if isinstance(lv_raw, SymCond) or isinstance(rv_raw, SymCond):
                if mn == "and" and isinstance(lv_raw, SymCond) and isinstance(rv_raw, md.Const) and (rv_raw.value & 1) == 1:
                    resolve_op_write(ops[0], st.rb, _cond_with_width(lv_raw, lw))
                    continue
                if mn == "and" and isinstance(rv_raw, SymCond) and isinstance(lv_raw, md.Const) and (lv_raw.value & 1) == 1:
                    resolve_op_write(ops[0], st.rb, _cond_with_width(rv_raw, lw))
                    continue
                if mn == "or" and isinstance(lv_raw, SymCond) and isinstance(rv_raw, md.Const) and rv_raw.value == 0:
                    resolve_op_write(ops[0], st.rb, _cond_with_width(lv_raw, lw))
                    continue
                raise md.UnsupportedOpError(f"Nicht unterstuetzte SymCond-Alu-Op: {st.raw_text}")
            lv = lv_raw
            rv = rv_raw
            if rv.width != lw:
                rv = md.Trunc(lw, rv) if rv.width > lw else md.ZExt(lw, rv)
            ir_op = "lshr" if mn == "shr" else mn
            resolve_op_write(ops[0], st.rb, md.BinOp(lw, ir_op, lv, rv))
            continue
        if mn == "rol" and len(ops) == 2:
            lv_raw, lw = resolve_op_read(ops[0], st.rb, 32)
            rv_raw, _ = resolve_op_read(ops[1], st.rb, 8)
            lv = require_expr(lv_raw, "rol")
            rv_s, _ = simplify_vm_expr(require_expr(rv_raw, "rol amt"))
            if not isinstance(rv_s, md.Const):
                raise md.UnsupportedOpError(f"Symbolische Rotate-Weite nicht unterstuetzt: {st.raw_text} (rv_s={rv_s})")
            amt = rv_s.value & (lw - 1)
            if amt == 0:
                resolve_op_write(ops[0], st.rb, lv)
            else:
                rot_e = md.BinOp(
                    lw,
                    "or",
                    md.BinOp(lw, "shl", lv, md.Const(lw, amt)),
                    md.BinOp(lw, "lshr", lv, md.Const(lw, lw - amt)),
                )
                resolve_op_write(ops[0], st.rb, rot_e)
            continue
        if mn == "imul":
            if len(ops) == 2:
                lv_raw, lw = resolve_op_read(ops[0], st.rb, 64)
                rv_raw, _ = resolve_op_read(ops[1], st.rb, lw)
                lv = require_expr(lv_raw, "imul")
                rv = require_expr(rv_raw, "imul")
                if rv.width != lw:
                    rv = md.Trunc(lw, rv) if rv.width > lw else md.ZExt(lw, rv)
                resolve_op_write(ops[0], st.rb, md.BinOp(lw, "mul", lv, rv))
            elif len(ops) == 3:
                _, lw = md.REG_MAP[ops[0]]
                rv1 = require_expr(resolve_op_read(ops[1], st.rb, lw)[0], "imul")
                rv2 = require_expr(resolve_op_read(ops[2], st.rb, lw)[0], "imul")
                resolve_op_write(ops[0], st.rb, md.BinOp(lw, "mul", rv1, rv2))
            else:
                raise md.UnsupportedOpError(f"Nicht unterstuetztes imul: {st.raw_text}")
            continue
        if mn == "cmp" and len(ops) == 2:
            lv_raw, lw = resolve_op_read(ops[0], st.rb, 64)
            rv_raw, _ = resolve_op_read(ops[1], st.rb, lw)
            if isinstance(rv_raw, md.Expr) and isinstance(lv_raw, md.Expr) and rv_raw.width != lw:  # type: ignore[arg-type]
                rv_raw = md.Trunc(lw, rv_raw) if rv_raw.width > lw else md.ZExt(lw, rv_raw)
            flags_sym = ("cmp", st.addr, st.raw_text, lv_raw, rv_raw)
            continue
        if mn == "test" and len(ops) == 2:
            lv_raw, lw = resolve_op_read(ops[0], st.rb, 64)
            rv_raw, _ = resolve_op_read(ops[1], st.rb, lw)
            flags_sym = ("test", st.addr, st.raw_text, lv_raw, rv_raw)
            continue
        if mn in ("sete", "setne") and len(ops) == 1:
            zf_concrete = bool((st.fb >> 6) & 1)
            conc_bit = (1 if zf_concrete else 0) if mn == "sete" else (0 if zf_concrete else 1)
            if flags_sym is not None:
                kind, cmp_addr, _ctext, a, b = flags_sym
                if kind == "cmp" and _is_expr(a) and _is_expr(b):
                    sa, _ = simplify_vm_expr(a)  # type: ignore[arg-type]
                    sb, _ = simplify_vm_expr(b)  # type: ignore[arg-type]
                    if not (isinstance(sa, md.Const) and isinstance(sb, md.Const)) and sa != sb and not md._is_square_mod4_ne2(sa, sb):
                        pred = "eq" if mn == "sete" else "ne"
                        resolve_op_write(ops[0], st.rb, SymCond(8, pred, sa, sb, cmp_addr, st.addr))
                        continue
            resolve_op_write(ops[0], st.rb, md.Const(8, conc_bit))
            continue
        if mn in ("cmove", "cmovne") and len(ops) == 2:
            zf_concrete = bool((st.fb >> 6) & 1)
            cond_taken = zf_concrete if mn == "cmove" else (not zf_concrete)
            if flags_sym is not None:
                kind, cmp_addr, cmp_text, a, b = flags_sym
                if kind == "test" and isinstance(a, SymCond):
                    is_nonzero = not zf_concrete
                    pred, lhs, rhs, outcome = _normalize_cond_outcome(a, is_nonzero)
                    key = cmm.GuardKey(st.addr, a.cmp_addr, pred, lhs, rhs)
                    decisions.append(cmm.BranchDecision(key, outcome, cmp_text, st.raw_text))
                    if "vbraddr=" in st.note:
                        vbraddr_decisions.append(
                            {
                                "step": st.idx,
                                "va": f"0x{st.addr:x}",
                                "condition": key.format_expr(False),
                                "outcome": outcome,
                                "cmov_taken": cond_taken,
                                "note": st.note,
                            }
                        )
                    # Zielregister (hier konkreter VIP!) auf konkreten Nach-Zustand setzen
                    _, dw = md.REG_MAP[ops[0]]
                    write_reg(ops[0], md.Const(dw, st.ra[md.REG_MAP[ops[0]][0]] & md.mask_of(dw)))
                    continue
                if kind == "cmp" and _is_expr(a) and _is_expr(b):
                    sa, _ = simplify_vm_expr(a)  # type: ignore[arg-type]
                    sb, _ = simplify_vm_expr(b)  # type: ignore[arg-type]
                    if not (isinstance(sa, md.Const) and isinstance(sb, md.Const)) and sa != sb and not md._is_square_mod4_ne2(sa, sb):
                        outcome = zf_concrete
                        key = cmm.GuardKey(st.addr, cmp_addr, "eq", sa, sb)
                        decisions.append(cmm.BranchDecision(key, outcome, cmp_text, st.raw_text))
                        _, dw = md.REG_MAP[ops[0]]
                        write_reg(ops[0], md.Const(dw, st.ra[md.REG_MAP[ops[0]][0]] & md.mask_of(dw)))
                        continue
            if cond_taken:
                sv, _ = resolve_op_read(ops[1], st.rb, md.REG_MAP[ops[0]][1])
                resolve_op_write(ops[0], st.rb, sv)
            continue
        if mn in ("je", "jne", "ja", "jae", "jb", "jbe", "jg", "jle"):
            # Native Interpreter-Sprünge sind konkret (Dispatcher/Bounds), ausser es liegt eine
            # symbolische Bedingung vor (nicht-konstant, nicht-opak).
            if flags_sym is not None:
                kind, cmp_addr, cmp_text, a, b = flags_sym
                if kind == "test" and isinstance(a, SymCond):
                    taken = "taken=1" in st.note
                    if mn in ("je", "jne"):
                        is_nz = (not taken) if mn == "je" else taken
                        pred, lhs, rhs, outcome = _normalize_cond_outcome(a, is_nz)
                        key = cmm.GuardKey(st.addr, a.cmp_addr, pred, lhs, rhs)
                        decisions.append(cmm.BranchDecision(key, outcome, cmp_text, st.raw_text))
            continue

        raise md.UnsupportedOpError(f"Unbekannte x64-VM-Trace-Instruktion @ 0x{st.addr:x}: {st.raw_text}")

    if ret_expr is None:
        raise ValueError(f"{target_func}: x64-VM-Trace endet ohne Top-Level-ret")

    raw_expr = ret_expr
    simp_expr, simp_iters = simplify_vm_expr(raw_expr)
    args_map = {i: v & md.MASK64 for i, v in enumerate(args_vals)}
    expected_rax = int(meta["rax_hex"], 16) & md.mask_of(ret_width)
    eval_rax = md.eval_expr(simp_expr, args_map) & md.mask_of(ret_width)

    return VmPathResult(
        target_func=target_func,
        args_vals=list(args_vals),
        steps=len(trace.steps),
        meta=meta,
        raw_expr=raw_expr,
        simp_expr=simp_expr,
        ret_width=ret_width,
        simplify_iters=simp_iters,
        decisions=decisions,
        vbraddr_decisions=vbraddr_decisions,
        raw_tree_nodes=md.tree_node_count(raw_expr),
        raw_dag_nodes=md.dag_node_count(raw_expr),
        simp_tree_nodes=md.tree_node_count(simp_expr),
        simp_dag_nodes=md.dag_node_count(simp_expr),
        expected_rax=expected_rax,
        eval_rax=eval_rax,
        match=(eval_rax == expected_rax),
    )


def re_match_xmm_mem(op: str) -> Optional[str]:
    prefix = "xmmword ptr ["
    if op.startswith(prefix) and op.endswith("]"):
        return op[len(prefix):-1]
    return None


# ---------------------------------------------------------------------------
# 5. LLVM-IR-Emitter mit automatischer @llvm.fshl.i32/i64-Erkennung
# ---------------------------------------------------------------------------

def _match_rotl(e: md.Expr) -> Optional[tuple[md.Expr, int, int]]:
    """Erkennt (x << k) | (x >> (w - k)) -> (x, w, k)."""
    if not isinstance(e, md.BinOp) or e.op != "or" or e.width not in (32, 64):
        return None
    w = e.width
    for a, b in ((e.lhs, e.rhs), (e.rhs, e.lhs)):
        if (
            isinstance(a, md.BinOp)
            and a.op == "shl"
            and isinstance(a.rhs, md.Const)
            and isinstance(b, md.BinOp)
            and b.op == "lshr"
            and isinstance(b.rhs, md.Const)
            and a.lhs == b.lhs
        ):
            k = a.rhs.value & (w - 1)
            r = b.rhs.value & (w - 1)
            if 0 < k < w and k + r == w:
                return a.lhs, w, k
    return None


def _emit_expr_llvm(
    e: md.Expr,
    dom_env: dict[md.Expr, str],
    local_memo: dict[md.Expr, str],
    out_lines: list[str],
    fresh,
    used_fshl: set[int],
) -> str:
    if e in dom_env:
        return dom_env[e]
    if e in local_memo:
        return local_memo[e]
    if isinstance(e, md.Arg):
        v = f"%arg{e.index}"
        local_memo[e] = v
        return v
    if isinstance(e, md.Const):
        v = str(e.value)
        local_memo[e] = v
        return v
    rot = _match_rotl(e)
    if rot is not None:
        inner, w, k = rot
        iv = _emit_expr_llvm(inner, dom_env, local_memo, out_lines, fresh, used_fshl)
        r = fresh("v")
        used_fshl.add(w)
        out_lines.append(f"  {r} = call i{w} @llvm.fshl.i{w}(i{w} {iv}, i{w} {iv}, i{w} {k})")
        local_memo[e] = r
        return r
    if isinstance(e, md.Not):
        x = _emit_expr_llvm(e.x, dom_env, local_memo, out_lines, fresh, used_fshl)
        r = fresh("v")
        out_lines.append(f"  {r} = xor i{e.width} {x}, {md.mask_of(e.width)}")
        local_memo[e] = r
        return r
    if isinstance(e, md.ZExt):
        x = _emit_expr_llvm(e.x, dom_env, local_memo, out_lines, fresh, used_fshl)
        r = fresh("v")
        out_lines.append(f"  {r} = zext i{e.x.width} {x} to i{e.width}")
        local_memo[e] = r
        return r
    if isinstance(e, md.Trunc):
        x = _emit_expr_llvm(e.x, dom_env, local_memo, out_lines, fresh, used_fshl)
        r = fresh("v")
        out_lines.append(f"  {r} = trunc i{e.x.width} {x} to i{e.width}")
        local_memo[e] = r
        return r
    assert isinstance(e, md.BinOp)
    a = _emit_expr_llvm(e.lhs, dom_env, local_memo, out_lines, fresh, used_fshl)
    b = _emit_expr_llvm(e.rhs, dom_env, local_memo, out_lines, fresh, used_fshl)
    r = fresh("v")
    out_lines.append(f"  {r} = {e.op} i{e.width} {a}, {b}")
    local_memo[e] = r
    return r


def _emit_single_path_ir(res: VmPathResult, ir_func_name: str) -> tuple[str, int]:
    live_args = sorted(md.collect_args(res.simp_expr))
    counters = {"v": 0}
    used_fshl: set[int] = set()

    def fresh(prefix: str) -> str:
        name = f"%{prefix}{counters[prefix]}"
        counters[prefix] += 1
        return name

    body: list[str] = []
    rv = _emit_expr_llvm(res.simp_expr, {}, {}, body, fresh, used_fshl)
    body.append(f"  ret i{res.ret_width} {rv}")
    params = ", ".join(f"i64 %arg{i}" for i in live_args)
    header = [
        f"; Black-Box-Devirtualisierung von re_lab/toy_vm_x64_devirt.py aus re_lab/toy_stack_vm.dll ({res.target_func})",
        f"; Kollabiert von T'_x64={res.steps} nativen x86-64-Interpreter-Instruktionen -> {len(body)} LLVM-IR-Insts",
        "; Pipeline: Live-x64-Trace -> ByteSymMem + SymCond -> MBA-Fixpunkt -> @llvm.fshl -> SSA LLVM IR",
    ]
    for w in sorted(used_fshl):
        header.append(f"declare i{w} @llvm.fshl.i{w}(i{w}, i{w}, i{w})")
    header.append(f"define i{res.ret_width} @{ir_func_name}({params}) {{")
    header.append(
        f"entry: ; {res.meta.get('t_vm_ops', '?')} VM-Opcodes, {res.meta.get('alu_jt_total_hits', 0)} ALU-JT-Hits"
    )
    header.extend(body)
    header.append("}")
    header.append("")
    return "\n".join(header), len(body)


def _emit_merged_ir(
    tree: cmm.CfgNode,
    ir_func_name: str,
    target_func: str,
    path_results: list[VmPathResult],
) -> tuple[str, int]:
    live_args, ret_width = cmm._collect_live_args_and_widths(tree)
    hoisted = cmm._collect_hoistable_arg_casts(tree)
    total_steps = sum(r.steps for r in path_results)

    used_labels: set[str] = {"entry", "merge"}
    blk_counter = 0
    counters = {"t": 0, "c": 0, "v": 0}
    dom_env: dict[md.Expr, str] = {}
    used_fshl: set[int] = set()
    blocks: list[tuple[str, str, list[str]]] = []
    leaf_incomings: list[tuple[str, str]] = []
    path_comments: list[str] = []

    def fresh(prefix: str) -> str:
        name = f"%{prefix}{counters[prefix]}"
        counters[prefix] += 1
        return name

    def emit_node(node: cmm.CfgNode, cur_label: str, prelude: list[str], cond_chain: list[str]) -> None:
        nonlocal blk_counter
        if isinstance(node, cmm.CfgLeaf):
            pr: VmPathResult = node.path.extra  # type: ignore[attr-defined]
            lines = list(prelude)
            rv = _emit_expr_llvm(node.path.deobf.simp_expr, dom_env, {}, lines, fresh, used_fshl)
            lines.append("  br label %merge")
            leaf_incomings.append((rv, cur_label))
            blocks.append((cur_label, f"flag={node.path.flag} ({pr.steps} x64-Schritte)", lines))
            cond_txt = " && ".join(cond_chain) if cond_chain else "unbedingt"
            path_comments.append(f"  {cur_label}: {cond_txt} -> {node.path.deobf.simp_expr}")
            return

        blk_counter += 1
        k = node.key
        lines = list(prelude)
        lv = _emit_expr_llvm(k.lhs, dom_env, {}, lines, fresh, used_fshl)
        rv = _emit_expr_llvm(k.rhs, dom_env, {}, lines, fresh, used_fshl)
        cv = fresh("c")
        lines.append(f"  {cv} = icmp {k.pred} i{k.lhs.width} {lv}, {rv}")
        t_lbl = (
            cmm._label_for_key_leaf(k, blk_counter, used_labels)
            if isinstance(node.true_branch, cmm.CfgLeaf)
            else cmm._label_for_key_chk(node.true_branch.key, blk_counter, used_labels)
        )
        f_lbl = (
            cmm._label_for_else(used_labels)
            if isinstance(node.false_branch, cmm.CfgLeaf)
            else cmm._label_for_key_chk(node.false_branch.key, blk_counter, used_labels)
        )
        lines.append(f"  br i1 {cv}, label %{t_lbl}, label %{f_lbl}")
        blocks.append((cur_label, f"vbraddr Guard @ 0x{k.jcc_addr:x} (cmp @ 0x{k.cmp_addr:x}): {k.format_expr(False)}", lines))
        emit_node(node.true_branch, t_lbl, [], cond_chain + [k.format_expr(False)])
        emit_node(node.false_branch, f_lbl, [], cond_chain + [k.format_expr(True)])

    entry_lines: list[str] = []
    for cast_e in hoisted:
        assert isinstance(cast_e, (md.Trunc, md.ZExt)) and isinstance(cast_e.x, md.Arg)
        op_name = "trunc" if isinstance(cast_e, md.Trunc) else "zext"
        reg = fresh("t")
        entry_lines.append(f"  {reg} = {op_name} i{cast_e.x.width} %arg{cast_e.x.index} to i{cast_e.width}")
        dom_env[cast_e] = reg

    emit_node(tree, "entry", entry_lines, [])
    incoming_str = ", ".join(f"[ {val}, %{lbl} ]" for val, lbl in leaf_incomings)
    blocks.append(
        ("merge", f"gemeinsamer Exit-Join ({len(leaf_incomings)} Pfade)", [f"  %ret = phi i{ret_width} {incoming_str}", f"  ret i{ret_width} %ret"])
    )

    ir_insts = sum(len(lines) for _, _, lines in blocks)
    params = ", ".join(f"i64 %arg{i}" for i in live_args)
    pfad_txt = ", ".join(f"flag={r.args_vals[2]} ({r.steps})" for r in path_results)
    header = [
        f"; Black-Box-Multi-Trace-Devirtualisierung von re_lab/toy_vm_x64_devirt.py aus re_lab/toy_stack_vm.dll ({target_func})",
        f"; Pfade: {pfad_txt} -> gesamt T'_x64={total_steps} -> {ir_insts} LLVM-IR-Instruktionen",
        "; Pipeline: 3x Live-x64-Trace -> ByteSymMem + SymCond(vbraddr) -> CFG-Merge -> SSA LLVM IR",
        "; Pfadbedingungen:",
    ]
    header.extend(f";{c}" for c in path_comments)
    for w in sorted(used_fshl):
        header.append(f"declare i{w} @llvm.fshl.i{w}(i{w}, i{w}, i{w})")
    header.append(f"define i{ret_width} @{ir_func_name}({params}) {{")
    body: list[str] = []
    for lbl, comment, lines in blocks:
        body.append(f"{lbl}: ; {comment}")
        body.extend(lines)
    body.append("}")
    body.append("")
    return "\n".join(header + body), ir_insts


# ---------------------------------------------------------------------------
# 6. End-to-End-Orchestrierung: x64-VM -> .ll -> .c
# ---------------------------------------------------------------------------

def run_devirt_suite(dll_path: Path = DEFAULT_DLL, write_outputs: bool = True) -> dict:
    pe = load_pe64_image(dll_path, target_base=0x200000000)
    emu = etv.ToyVmX64Emulator(pe)

    # 1) vm_pure_mix
    pm_trace, pm_meta = _collect_live_trace(emu, "vm_pure_mix", [0x12345678])
    pm_res = symbolic_exec_x64_vm_trace(pm_trace, pm_meta, pe.mem, "vm_pure_mix", [0x12345678])
    pm_ir, pm_ir_insts = _emit_single_path_ir(pm_res, "toy_vm_x64_pure_mix")
    pm_ll_path = OUT_DIR / "toy_vm_x64_pure_mix.ll"
    pm_c_path = OUT_DIR / "toy_vm_x64_pure_mix.c"
    if write_outputs:
        pm_ll_path.parent.mkdir(parents=True, exist_ok=True)
        pm_ll_path.write_text(pm_ir, encoding="utf-8")
        pm_c, pm_c_stats = ir2c.decompile_file(pm_ll_path, out_path=pm_c_path, inline=True)
    else:
        pm_fn = ir2c.parse_llvm_ir(pm_ir)
        pm_c, pm_c_stats = ir2c.IrToCDecompiler(pm_fn, inline=True).decompile("re_lab/out/toy_vm_x64_pure_mix.ll")

    # 2) vm_bitwise_func (alle 3 Pfade flag=0, 1, 2)
    bw_results: list[VmPathResult] = []
    bw_paths: list[cmm.PathInfo] = []
    for flag in (0, 1, 2):
        args_vals = [0xF0F0AA55, 0x0FF055AA, flag]
        tr, meta = _collect_live_trace(emu, "vm_bitwise_func", args_vals)
        pr = symbolic_exec_x64_vm_trace(tr, meta, pe.mem, "vm_bitwise_func", args_vals)
        bw_results.append(pr)
        deobf = md.DeobfResult(
            func_name=f"vm_bitwise_f{flag}",
            source_name=f"live_x64:vm_bitwise_func:f{flag}",
            steps=pr.steps,
            ret_width=pr.ret_width,
            raw_expr=pr.raw_expr,
            simp_expr=pr.simp_expr,
            simplify_iters=pr.simplify_iters,
            live_args=sorted(md.collect_args(pr.simp_expr)),
            guards=[d.format() for d in pr.decisions],
            opaque_folded=0,
            expected_rax=pr.expected_rax,
            eval_rax=pr.eval_rax,
            match=pr.match,
            cff_iters=meta.get("main_jt_total_hits", 0),
            jt_dispatches=meta.get("alu_jt_total_hits", 0),
        )
        pi = cmm.PathInfo(
            flag=flag,
            label_hint=f"f{flag}",
            args_vals=args_vals,
            metrics=meta,
            deobf=deobf,
            decisions=pr.decisions,
            opaque_sites=[],
            raw_tree_nodes=pr.raw_tree_nodes,
            raw_dag_nodes=pr.raw_dag_nodes,
            simp_tree_nodes=pr.simp_tree_nodes,
            simp_dag_nodes=pr.simp_dag_nodes,
        )
        pi.extra = pr  # type: ignore[attr-defined]
        bw_paths.append(pi)

    tree = cmm.build_decision_tree(bw_paths)
    bw_ir, bw_ir_insts = _emit_merged_ir(tree, "toy_vm_x64_bitwise_merged", "vm_bitwise_func", bw_results)
    bw_ll_path = OUT_DIR / "toy_vm_x64_bitwise_merged.ll"
    bw_c_path = OUT_DIR / "toy_vm_x64_bitwise_merged.c"
    if write_outputs:
        bw_ll_path.write_text(bw_ir, encoding="utf-8")
        bw_c, bw_c_stats = ir2c.decompile_file(bw_ll_path, out_path=bw_c_path, inline=True)
    else:
        bw_fn = ir2c.parse_llvm_ir(bw_ir)
        bw_c, bw_c_stats = ir2c.IrToCDecompiler(bw_fn, inline=True).decompile("re_lab/out/toy_vm_x64_bitwise_merged.ll")

    bw_total_steps = sum(r.steps for r in bw_results)
    guards_recovered: list[dict] = []

    def walk_guards(node: cmm.CfgNode) -> None:
        if isinstance(node, cmm.CfgBranch):
            guards_recovered.append(
                {
                    "jcc_addr": f"0x{node.key.jcc_addr:x}",
                    "cmp_addr": f"0x{node.key.cmp_addr:x}",
                    "condition": node.key.format_expr(False),
                }
            )
            walk_guards(node.true_branch)
            walk_guards(node.false_branch)

    walk_guards(tree)

    return {
        "pure_mix": {
            "function": "toy_vm_x64_pure_mix",
            "steps_x64": pm_res.steps,
            "t_vm_ops": pm_res.meta.get("t_vm_ops"),
            "alu_jt_hits": pm_res.meta.get("alu_jt_total_hits"),
            "raw_tree_nodes": pm_res.raw_tree_nodes,
            "raw_dag_nodes": pm_res.raw_dag_nodes,
            "simp_tree_nodes": pm_res.simp_tree_nodes,
            "simp_dag_nodes": pm_res.simp_dag_nodes,
            "simplify_iters": pm_res.simplify_iters,
            "simplified_expr": str(pm_res.simp_expr),
            "ir_insts": pm_ir_insts,
            "c_body_lines": pm_c_stats["c_body_lines"],
            "c_lines": pm_c_stats["c_lines"],
            "reduction_x64_to_ir_pct": round((1.0 - pm_ir_insts / pm_res.steps) * 100.0, 2),
            "expected_rax": f"0x{pm_res.expected_rax:x}",
            "eval_rax": f"0x{pm_res.eval_rax:x}",
            "match": pm_res.match,
            "output_ll": str(pm_ll_path) if write_outputs else None,
            "output_c": str(pm_c_path) if write_outputs else None,
            "ir_text": pm_ir,
            "c_text": pm_c,
        },
        "bitwise_merged": {
            "function": "toy_vm_x64_bitwise_merged",
            "total_steps_x64": bw_total_steps,
            "total_t_vm_ops": sum(r.meta.get("t_vm_ops", 0) for r in bw_results),
            "total_alu_jt_hits": sum(r.meta.get("alu_jt_total_hits", 0) for r in bw_results),
            "total_raw_tree_nodes": sum(r.raw_tree_nodes for r in bw_results),
            "total_raw_dag_nodes": sum(r.raw_dag_nodes for r in bw_results),
            "total_simp_tree_nodes": sum(r.simp_tree_nodes for r in bw_results),
            "total_simp_dag_nodes": sum(r.simp_dag_nodes for r in bw_results),
            "ir_insts": bw_ir_insts,
            "c_body_lines": bw_c_stats["c_body_lines"],
            "c_lines": bw_c_stats["c_lines"],
            "reduction_x64_to_ir_pct": round((1.0 - bw_ir_insts / bw_total_steps) * 100.0, 2),
            "guards_recovered": guards_recovered,
            "all_match": all(r.match for r in bw_results),
            "paths": [
                {
                    "flag": r.args_vals[2],
                    "steps_x64": r.steps,
                    "t_vm_ops": r.meta.get("t_vm_ops"),
                    "alu_jt_hits": r.meta.get("alu_jt_total_hits"),
                    "raw_tree_nodes": r.raw_tree_nodes,
                    "raw_dag_nodes": r.raw_dag_nodes,
                    "simp_tree_nodes": r.simp_tree_nodes,
                    "simp_dag_nodes": r.simp_dag_nodes,
                    "simplify_iters": r.simplify_iters,
                    "simplified_expr": str(r.simp_expr),
                    "vbraddr_decisions": r.vbraddr_decisions,
                    "expected_rax": f"0x{r.expected_rax:x}",
                    "eval_rax": f"0x{r.eval_rax:x}",
                    "match": r.match,
                }
                for r in bw_results
            ],
            "output_ll": str(bw_ll_path) if write_outputs else None,
            "output_c": str(bw_c_path) if write_outputs else None,
            "ir_text": bw_ir,
            "c_text": bw_c,
        },
    }


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Black-Box x64-VM-Interpreter -> LLVM IR -> C11")
    ap.add_argument("--dll", type=Path, default=DEFAULT_DLL)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--no-write", action="store_true")
    args = ap.parse_args(argv)

    suite = run_devirt_suite(dll_path=args.dll, write_outputs=not args.no_write)
    if args.json:
        clean = {
            k: {sk: sv for sk, sv in v.items() if sk not in ("ir_text", "c_text")}
            for k, v in suite.items()
        }
        print(json.dumps(clean, indent=2, ensure_ascii=False))
    else:
        pm = suite["pure_mix"]
        bw = suite["bitwise_merged"]
        print(
            f"[+] {pm['function']}: T'_x64={pm['steps_x64']} -> AST {pm['raw_tree_nodes']}->{pm['simp_tree_nodes']} "
            f"(DAG {pm['raw_dag_nodes']}->{pm['simp_dag_nodes']}) -> IR={pm['ir_insts']} (-{pm['reduction_x64_to_ir_pct']}%) "
            f"-> C={pm['c_body_lines']} body-Z. | match={pm['match']}"
        )
        print(
            f"[+] {bw['function']}: T'_x64={bw['total_steps_x64']} -> AST {bw['total_raw_tree_nodes']}->{bw['total_simp_tree_nodes']} "
            f"(DAG {bw['total_raw_dag_nodes']}->{bw['total_simp_dag_nodes']}) -> IR={bw['ir_insts']} (-{bw['reduction_x64_to_ir_pct']}%) "
            f"-> C={bw['c_body_lines']} body-Z. | guards={len(bw['guards_recovered'])} | match={bw['all_match']}"
        )
    ok = suite["pure_mix"]["match"] and suite["bitwise_merged"]["all_match"]
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
