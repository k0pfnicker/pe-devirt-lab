#!/usr/bin/env python3
"""Dynamischer x64-Trace-Loop-Reroller & Induktionsvariablen-/Phi-Recovery-Lifter.

Faltet flach abgerollte native x86-64-Schleifen-Traces (`r:`/`i:`-Format)
rein generisch und ohne Hardcoding von Hash-Konstanten oder Adressen zurueck
in laengenunabhaengiges SSA-LLVM-IR (`entry -> loop.hdr [phi] -> loop.body ->
loop.exit`) und warnungsfreies C11 (`do { ... } while (...);`).

Unterstuetzte Ziele (alle Altmodule & Traces rein lesend!):
  - `fn02`:  `re_lab/traces/win_fn02_x64.trace` (`vmp_c_demo_sdk.dll:fn02_hash_hwid_param`,
             gezaehlte Schleife `i < len`, `N=14`)
  - `fnv1a`: live-emulierter Trace aus `re_lab/api_hash_demo.dll:demo_hash_fnv1a`
             (nullterminierte Byte-Schleife `byte != 0`, `N=13`)
  - `--trace <path>`: beliebiger `r:`/`i:`-Trace (z. B. Negativtest `win_fn04_x64.trace`
             -> `loops_detected=0`, `status="no_loop"`).

Default-Ausgabe: `TemporaryDirectory` (NICHTS nach `re_lab/out/` schreiben!).
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import random
import re
import subprocess
import sys
import tempfile
from typing import Any, Optional, Union

LAB_DIR = Path(__file__).resolve().parent
TRACES_DIR = LAB_DIR / "traces"

if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

import mba_trace_deobf as md  # noqa: E402
from mini_x64_emu import MiniX64Emulator  # noqa: E402
from win_pe_emu_harness import load_pe64_image  # noqa: E402

MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1
HEX_IMM_RE = re.compile(r"^-?(?:0x[0-9a-fA-F]+|\d+)$")
HEX_ADDR_RE = re.compile(r"^(0x[0-9a-fA-F]+)$")
MEM_OP_RE = re.compile(r"^(?:(byte|word|dword|qword)\s+ptr\s+)?\[(.+)\]$")
COND_JMPS = frozenset({"jb", "jbe", "ja", "jae", "je", "jne", "jl", "jle", "jg", "jge"})


# ---------------------------------------------------------------------------
# 1. Generischer symbolischer Loop-AST (mit PhiVar + LoadByte)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class SConst:
    w: int
    v: int

    def __post_init__(self) -> None:
        object.__setattr__(self, "v", self.v & ((1 << self.w) - 1))


@dataclass(frozen=True)
class SArg:
    w: int
    idx: int  # 0=arg0, 1=arg1, ...


@dataclass(frozen=True)
class SPhi:
    w: int
    name: str  # kanonischer Register-Name (z. B. "rdx", "rsi", "rcx", "rax")


@dataclass(frozen=True)
class SLoad8:
    addr: "SExpr"

    @property
    def w(self) -> int:
        return 8


@dataclass(frozen=True)
class SUnary:
    w: int
    op: str  # "not" | "trunc" | "zext"
    x: "SExpr"


@dataclass(frozen=True)
class SBin:
    w: int
    op: str  # add/sub/mul/xor/and/or/shl/lshr/rotl/ror
    lhs: "SExpr"
    rhs: "SExpr"


SExpr = Union[SConst, SArg, SPhi, SLoad8, SUnary, SBin]


def _width(e: SExpr) -> int:
    return e.w


def _coerce(e: SExpr, target_w: int) -> SExpr:
    if e.w == target_w:
        return e
    if e.w > target_w:
        return _simp(SUnary(target_w, "trunc", e))
    return _simp(SUnary(target_w, "zext", e))


def _simp(e: SExpr) -> SExpr:
    if isinstance(e, (SConst, SArg, SPhi)):
        return e
    if isinstance(e, SLoad8):
        return SLoad8(_simp(e.addr))
    if isinstance(e, SUnary):
        x = _simp(e.x)
        m = (1 << e.w) - 1
        if e.op == "trunc":
            if x.w == e.w:
                return x
            if isinstance(x, SConst):
                return SConst(e.w, x.v & m)
            if isinstance(x, SUnary) and x.op == "zext" and x.x.w <= e.w:
                return _coerce(x.x, e.w)
            if isinstance(x, SUnary) and x.op == "trunc":
                return _simp(SUnary(e.w, "trunc", x.x))
            return SUnary(e.w, "trunc", x)
        if e.op == "zext":
            if x.w == e.w:
                return x
            if isinstance(x, SConst):
                return SConst(e.w, x.v)
            if isinstance(x, SUnary) and x.op == "zext":
                return SUnary(e.w, "zext", x.x)
            return SUnary(e.w, "zext", x)
        if e.op == "not":
            if isinstance(x, SConst):
                return SConst(e.w, (~x.v) & m)
            if isinstance(x, SUnary) and x.op == "not":
                return x.x
            return SUnary(e.w, "not", x)
    assert isinstance(e, SBin)
    l = _simp(e.lhs)
    r = _simp(e.rhs)
    w = e.w
    m = (1 << w) - 1
    op = e.op
    if isinstance(l, SConst) and isinstance(r, SConst):
        if op == "add":
            return SConst(w, l.v + r.v)
        if op == "sub":
            return SConst(w, l.v - r.v)
        if op == "mul":
            return SConst(w, l.v * r.v)
        if op == "xor":
            return SConst(w, l.v ^ r.v)
        if op == "and":
            return SConst(w, l.v & r.v)
        if op == "or":
            return SConst(w, l.v | r.v)
        if op == "shl":
            return SConst(w, (l.v << (r.v & (w - 1))) & m)
        if op == "lshr":
            return SConst(w, (l.v >> (r.v & (w - 1))) & m)
        if op == "rotl":
            k = r.v & (w - 1)
            return SConst(w, l.v if k == 0 else ((l.v << k) | (l.v >> (w - k))) & m)
        if op == "ror":
            k = r.v & (w - 1)
            return SConst(w, l.v if k == 0 else ((l.v >> k) | (l.v << (w - k))) & m)
    if op == "add":
        if isinstance(l, SConst) and l.v == 0:
            return r
        if isinstance(r, SConst) and r.v == 0:
            return l
    if op == "sub" and isinstance(r, SConst) and r.v == 0:
        return l
    if op == "xor":
        if isinstance(l, SConst) and l.v == 0:
            return r
        if isinstance(r, SConst) and r.v == 0:
            return l
    if op in ("shl", "lshr", "rotl", "ror") and isinstance(r, SConst) and (r.v & (w - 1)) == 0:
        return l
    if op == "and":
        if (isinstance(l, SConst) and l.v == 0) or (isinstance(r, SConst) and r.v == 0):
            return SConst(w, 0)
        if isinstance(r, SConst) and r.v == m:
            return l
        if isinstance(l, SConst) and l.v == m:
            return r
    return SBin(w, op, l, r)


def _collect_phis(e: SExpr) -> set[str]:
    out: set[str] = set()
    if isinstance(e, SPhi):
        out.add(e.name)
    elif isinstance(e, SLoad8):
        out |= _collect_phis(e.addr)
    elif isinstance(e, SUnary):
        out |= _collect_phis(e.x)
    elif isinstance(e, SBin):
        out |= _collect_phis(e.lhs) | _collect_phis(e.rhs)
    return out


def _collect_args(e: SExpr) -> set[int]:
    out: set[int] = set()
    if isinstance(e, SArg):
        out.add(e.idx)
    elif isinstance(e, SLoad8):
        out |= _collect_args(e.addr)
    elif isinstance(e, SUnary):
        out |= _collect_args(e.x)
    elif isinstance(e, SBin):
        out |= _collect_args(e.lhs) | _collect_args(e.rhs)
    return out


def _subst_phis(e: SExpr, mapping: dict[str, SExpr]) -> SExpr:
    if isinstance(e, SPhi):
        return mapping.get(e.name, e)
    if isinstance(e, (SConst, SArg)):
        return e
    if isinstance(e, SLoad8):
        return SLoad8(_subst_phis(e.addr, mapping))
    if isinstance(e, SUnary):
        return _simp(SUnary(e.w, e.op, _subst_phis(e.x, mapping)))
    return _simp(SBin(e.w, e.op, _subst_phis(e.lhs, mapping), _subst_phis(e.rhs, mapping)))


def _parse_ea_sym(expr_s: str, read_reg) -> SExpr:
    s = expr_s.strip()
    if "rip" in s:
        raise ValueError("RIP-relative EA nicht unterstuetzt")
    parts: list[tuple[int, str]] = []
    cur = ""
    sign = 1
    for ch in s:
        if ch in "+-":
            if cur.strip():
                parts.append((sign, cur.strip()))
            sign = 1 if ch == "+" else -1
            cur = ""
        else:
            cur += ch
    if cur.strip():
        parts.append((sign, cur.strip()))

    acc: Optional[SExpr] = None
    for sgn, tok in parts:
        if "*" in tok:
            l_s, r_s = tok.split("*", 1)
            term = _simp(SBin(64, "mul", read_reg(l_s.strip()), SConst(64, int(r_s.strip(), 0))))
        elif tok in md.REG_MAP:
            term = _coerce(read_reg(tok), 64)
        else:
            term = SConst(64, int(tok, 0))
        if acc is None:
            acc = term if sgn > 0 else _simp(SBin(64, "sub", SConst(64, 0), term))
        else:
            acc = _simp(SBin(64, "add" if sgn > 0 else "sub", acc, term))
    assert acc is not None
    return acc


# ---------------------------------------------------------------------------
# 2. Dynamische Schleifen-Erkennung & Rollen-Klassifikation
# ---------------------------------------------------------------------------

def detect_loops(trace: md.ParsedTrace) -> list[dict[str, Any]]:
    """Erkennt Back-Edges (bedingte Rueckwaertsspruenge taken=1) und Trip-Counts."""
    steps = trace.steps
    raw_iters: dict[tuple[int, int], list[tuple[int, int]]] = {}
    last_seen: dict[int, int] = {}

    for idx, st in enumerate(steps):
        if st.mn in COND_JMPS and "taken=1" in st.note and st.ops:
            m = HEX_ADDR_RE.match(st.ops[0])
            if m:
                tgt = int(m.group(1), 16)
                if tgt <= st.addr and tgt in last_seen:
                    h_idx = last_seen[tgt]
                    raw_iters.setdefault((tgt, st.addr), []).append((h_idx, idx))
        last_seen[st.addr] = idx

    if not raw_iters:
        return []

    loops: list[dict[str, Any]] = []
    for (hdr_pc, back_pc), iters in sorted(raw_iters.items(), key=lambda kv: kv[1][0][0]):
        # Finde abschliessende Iteration (Back-Edge mit taken=0 direkt nach dem Zyklus)
        first_s = iters[0][0]
        last_e = iters[-1][1]
        # Letzte Iteration laeuft vom letzten genommenen Back-Edge+1 bis zum naechsten back_pc
        final_end = None
        if last_e + 1 < len(steps) and steps[last_e + 1].addr == hdr_pc:
            for k in range(last_e + 1, len(steps)):
                if steps[k].addr == back_pc:
                    final_end = k
                    break
        all_iters = list(iters)
        if final_end is not None:
            all_iters.append((last_e + 1, final_end))

        # Rollenklassifikation ueber alle Iterations-Eingangssnapshots (+ Exit-Snapshot)
        snaps = [steps[s].rb for s, _ in all_iters]
        snaps.append(steps[all_iters[-1][1]].ra)

        all_regs = sorted(snaps[0].keys())
        invariants: list[str] = []
        induction_vars: dict[str, int] = {}
        varying_regs: list[str] = []
        for r in all_regs:
            vals = [sn.get(r, 0) for sn in snaps]
            if len(set(vals)) == 1:
                invariants.append(r)
                continue
            deltas = {(vals[i + 1] - vals[i]) & MASK64 for i in range(len(vals) - 1)}
            if len(deltas) == 1:
                step_val = next(iter(deltas))
                if step_val != 0:
                    induction_vars[r] = step_val if step_val < (1 << 63) else step_val - (1 << 64)
                    continue
            varying_regs.append(r)

        loops.append(
            {
                "header_va": hdr_pc,
                "back_edge_va": back_pc,
                "back_edge_mn": steps[all_iters[0][1]].mn,
                "trip_count": len(all_iters),
                "taken_back_edges": len(iters),
                "preheader_end": first_s,
                "body_start": all_iters[0][0],
                "body_end": all_iters[0][1],
                "body_len": all_iters[0][1] - all_iters[0][0] + 1,
                "postheader_start": all_iters[-1][1] + 1,
                "flat_loop_steps": all_iters[-1][1] - first_s + 1,
                "invariants": invariants,
                "induction_vars": induction_vars,
                "varying_regs": varying_regs,
            }
        )
    return loops


# ---------------------------------------------------------------------------
# 3. Generische symbolische Ausfuehrung: Preheader / Body / Postheader
# ---------------------------------------------------------------------------

def _sym_exec_segment(
    steps: list[md.TraceStep],
    init_regs: dict[str, SExpr],
    stop_on_ret: bool = False,
) -> tuple[dict[str, SExpr], list[dict[str, Any]], Optional[tuple[str, SExpr, SExpr]], Optional[SExpr]]:
    regs = dict(init_regs)
    flags: Optional[tuple[str, SExpr, SExpr]] = None
    guards: list[dict[str, Any]] = []
    ret_expr: Optional[SExpr] = None

    def rreg(name: str) -> SExpr:
        canon, w = md.REG_MAP[name]
        return _coerce(regs[canon], w)

    def wreg(name: str, val: SExpr) -> None:
        canon, w = md.REG_MAP[name]
        if w == 64:
            regs[canon] = _simp(_coerce(val, 64))
        elif w == 32:
            regs[canon] = _simp(SUnary(64, "zext", _coerce(val, 32)))
        elif w == 8:
            cleared = _simp(SBin(64, "and", regs[canon], SConst(64, 0xFFFFFFFFFFFFFF00)))
            regs[canon] = _simp(SBin(64, "or", cleared, SUnary(64, "zext", _coerce(val, 8))))
        else:
            raise ValueError(f"Unbekannte Breite: {name}")

    def read_op(op: str, default_w: int) -> tuple[SExpr, int]:
        if op in md.REG_MAP:
            return rreg(op), md.REG_MAP[op][1]
        if HEX_IMM_RE.match(op):
            return SConst(default_w, int(op, 0)), default_w
        m = MEM_OP_RE.match(op)
        if m:
            sw = md.SIZE_PREFIX[m.group(1)] if m.group(1) else default_w
            if sw != 8:
                raise ValueError(f"Nur 8-Bit-Speicher-Loads im Loop-Lifter unterstuetzt: {op!r}")
            ea = _parse_ea_sym(m.group(2), rreg)
            return SLoad8(ea), 8
        raise ValueError(f"Unbekannter Operand: {op!r}")

    for st in steps:
        mn = st.mn
        ops = st.ops
        if mn in ("nop", "push", "pop"):
            continue
        if mn == "ret":
            if stop_on_ret:
                ret_expr = rreg("rax")
                break
            continue
        if mn == "mov" and len(ops) == 2:
            dw = md.REG_MAP[ops[0]][1] if ops[0] in md.REG_MAP else 64
            sv, _ = read_op(ops[1], dw)
            wreg(ops[0], sv)
            continue
        if mn == "movabs" and len(ops) == 2:
            wreg(ops[0], SConst(64, int(ops[1], 0)))
            continue
        if mn == "movzx" and len(ops) == 2:
            _, dw = md.REG_MAP[ops[0]]
            m = MEM_OP_RE.match(ops[1])
            sw = md.SIZE_PREFIX[m.group(1)] if (m and m.group(1)) else 8
            sv, _ = read_op(ops[1], sw)
            wreg(ops[0], _coerce(sv, dw))
            continue
        if mn == "lea" and len(ops) == 2:
            m = MEM_OP_RE.match(ops[1])
            assert m is not None
            if ops[0] in ("rbp", "rsp"):
                continue
            wreg(ops[0], _parse_ea_sym(m.group(2), rreg))
            continue
        if mn in ("add", "sub", "xor", "and", "or", "shl", "shr") and len(ops) == 2:
            lv = rreg(ops[0])
            rv, _ = read_op(ops[1], lv.w)
            rv = _coerce(rv, lv.w)
            iop = "lshr" if mn == "shr" else mn
            wreg(ops[0], _simp(SBin(lv.w, iop, lv, rv)))
            continue
        if mn in ("rol", "ror") and len(ops) == 2:
            lv = rreg(ops[0])
            rv, _ = read_op(ops[1], lv.w)
            rv = _coerce(rv, lv.w)
            iop = "rotl" if mn == "rol" else "ror"
            wreg(ops[0], _simp(SBin(lv.w, iop, lv, rv)))
            continue
        if mn == "imul":
            if len(ops) == 2:
                lv = rreg(ops[0])
                rv, _ = read_op(ops[1], lv.w)
                wreg(ops[0], _simp(SBin(lv.w, "mul", lv, _coerce(rv, lv.w))))
            elif len(ops) == 3:
                _, dw = md.REG_MAP[ops[0]]
                v1, _ = read_op(ops[1], dw)
                v2, _ = read_op(ops[2], dw)
                wreg(ops[0], _simp(SBin(dw, "mul", _coerce(v1, dw), _coerce(v2, dw))))
            continue
        if mn == "cmp" and len(ops) == 2:
            lv, lw = read_op(ops[0], 64)
            rv, _ = read_op(ops[1], lw)
            flags = ("cmp", _simp(lv), _simp(_coerce(rv, lw)))
            continue
        if mn == "test" and len(ops) == 2:
            lv, lw = read_op(ops[0], 64)
            rv, _ = read_op(ops[1], lw)
            flags = ("test", _simp(lv), _simp(_coerce(rv, lw)))
            continue
        if mn in COND_JMPS:
            taken = "taken=1" in st.note
            if flags is not None:
                fk, fa, fb = flags
                guards.append(
                    {
                        "va": f"0x{st.addr:x}",
                        "mn": mn,
                        "taken": taken,
                        "target": ops[0] if ops else "",
                        "flag_kind": fk,
                        "lhs": fa,
                        "rhs": fb,
                    }
                )
            continue
        raise ValueError(f"Nicht unterstuetzte Loop-Instruktion @ 0x{st.addr:x}: {st.raw_text}")

    return regs, guards, flags, ret_expr


def _discover_early_returns(
    guards: list[dict[str, Any]],
    dll_path: Optional[Path],
    export_name: Optional[str],
    sample_args: list[int],
) -> list[dict[str, Any]]:
    """Bestimmt die Rueckgabewerte nicht-genommener Preheader-Guards dynamisch per Boundary-Probe."""
    out: list[dict[str, Any]] = []
    pe = load_pe64_image(dll_path, target_base=0x200000000) if (dll_path and export_name) else None
    emu = MiniX64Emulator(pe) if pe is not None else None

    for g in guards:
        if g["taken"]:
            continue
        lhs = g["lhs"]
        early_val = 0
        cond_desc = ""
        if g["mn"] == "je" and g["flag_kind"] == "test" and lhs == g["rhs"]:
            if isinstance(lhs, SArg):
                cond_desc = f"arg{lhs.idx} == 0"
                if emu is not None and pe is not None and export_name is not None:
                    b_args = list(sample_args)
                    b_args[lhs.idx] = 0
                    r = emu.call_export(export_name, b_args, record_trace=False, reset_heap=False, max_steps=200)
                    early_val = r.rax & MASK64
            elif isinstance(lhs, SUnary) and lhs.op == "trunc" and isinstance(lhs.x, SLoad8):
                cond_desc = "load8(arg0) == 0"
                if emu is not None and pe is not None and export_name is not None:
                    empty_va = 0x8000010000
                    pe.mem.write(empty_va, b"\x00")
                    b_args = list(sample_args)
                    b_args[0] = empty_va
                    r = emu.call_export(export_name, b_args, record_trace=False, reset_heap=False, max_steps=200)
                    early_val = r.rax & MASK64
            elif isinstance(lhs, SLoad8):
                cond_desc = "load8(arg0) == 0"
                if emu is not None and pe is not None and export_name is not None:
                    empty_va = 0x8000010000
                    pe.mem.write(empty_va, b"\x00")
                    b_args = list(sample_args)
                    b_args[0] = empty_va
                    r = emu.call_export(export_name, b_args, record_trace=False, reset_heap=False, max_steps=200)
                    early_val = r.rax & MASK64
        if cond_desc:
            out.append({"cond": cond_desc, "expr": lhs, "early_ret": early_val})
    return out


# ---------------------------------------------------------------------------
# 4. SSA-LLVM-IR- & C11-Emitter (vollstaendig generisch aus Recovered-AST)
# ---------------------------------------------------------------------------

def _fmt_c(e: SExpr, phi_names: dict[str, str], arg_types: dict[int, str], parens: bool = True) -> str:
    if isinstance(e, SConst):
        if e.w == 64:
            return f"0x{e.v:x}ULL"
        return f"0x{e.v:x}u"
    if isinstance(e, SArg):
        return f"arg{e.idx}"
    if isinstance(e, SPhi):
        return phi_names[e.name]
    if isinstance(e, SLoad8):
        return f"(uint8_t)(*(const uint8_t *)(uintptr_t)({_fmt_c(e.addr, phi_names, arg_types, False)}))"
    if isinstance(e, SUnary):
        inner = _fmt_c(e.x, phi_names, arg_types, True)
        if e.op == "trunc":
            return f"(uint{e.w}_t){inner}"
        if e.op == "zext":
            return f"(uint{e.w}_t){inner}"
        return f"(~{inner})"
    op = e.op
    if op == "rotl":
        return f"rotl{e.w}({_fmt_c(e.lhs, phi_names, arg_types, False)}, (unsigned int)({_fmt_c(e.rhs, phi_names, arg_types, False)}))"
    if op == "ror":
        return f"rotr{e.w}({_fmt_c(e.lhs, phi_names, arg_types, False)}, (unsigned int)({_fmt_c(e.rhs, phi_names, arg_types, False)}))"
    sym = {"add": "+", "sub": "-", "mul": "*", "xor": "^", "and": "&", "or": "|", "shl": "<<", "lshr": ">>"}[op]
    ls = _fmt_c(e.lhs, phi_names, arg_types, True)
    rs = _fmt_c(e.rhs, phi_names, arg_types, True)
    if op in ("shl", "lshr"):
        rs = f"((unsigned int)({rs}) & {e.w - 1}u)"
    body = f"{ls} {sym} {rs}"
    return f"({body})" if parens else body


def _emit_llvm_val(
    e: SExpr,
    lines: list[str],
    counter: list[int],
    phi_ssa: dict[str, str],
) -> str:
    def fresh(prefix: str = "t") -> str:
        idx = counter[0]
        counter[0] += 1
        return f"%{prefix}{idx}"

    if isinstance(e, SConst):
        return str(e.v)
    if isinstance(e, SArg):
        return f"%arg{e.idx}"
    if isinstance(e, SPhi):
        return phi_ssa[e.name]
    if isinstance(e, SLoad8):
        addr_v = _emit_llvm_val(e.addr, lines, counter, phi_ssa)
        ptr_r = fresh("p")
        val_r = fresh("b")
        lines.append(f"  {ptr_r} = inttoptr i64 {addr_v} to ptr")
        lines.append(f"  {val_r} = load i8, ptr {ptr_r}")
        return val_r
    if isinstance(e, SUnary):
        xv = _emit_llvm_val(e.x, lines, counter, phi_ssa)
        if e.op == "trunc":
            r = fresh("tr")
            lines.append(f"  {r} = trunc i{e.x.w} {xv} to i{e.w}")
            return r
        if e.op == "zext":
            r = fresh("zx")
            lines.append(f"  {r} = zext i{e.x.w} {xv} to i{e.w}")
            return r
        r = fresh("nt")
        lines.append(f"  {r} = xor i{e.w} {xv}, {(1 << e.w) - 1}")
        return r
    lv = _emit_llvm_val(e.lhs, lines, counter, phi_ssa)
    rv = _emit_llvm_val(e.rhs, lines, counter, phi_ssa)
    r = fresh("v")
    if e.op in ("rotl", "ror"):
        intrinsic = "llvm.fshl" if e.op == "rotl" else "llvm.fshr"
        lines.append(f"  {r} = call i{e.w} @{intrinsic}.i{e.w}(i{e.w} {lv}, i{e.w} {lv}, i{e.w} {rv})")
        return r
    if e.op == "shl":
        rv_m = fresh("sm")
        lines.append(f"  {rv_m} = and i{e.w} {rv}, {e.w - 1}")
        lines.append(f"  {r} = shl i{e.w} {lv}, {rv_m}")
        return r
    lines.append(f"  {r} = {e.op} i{e.w} {lv}, {rv}")
    return r


def reroll_trace(
    trace: md.ParsedTrace,
    func_name: str,
    dll_path: Optional[Path] = None,
    export_name: Optional[str] = None,
    sample_args: Optional[list[int]] = None,
    ret_bits: int = 64,
    num_args: int = 2,
) -> dict[str, Any]:
    """Erkennt eine Schleife im Trace, hebt sie symbolisch an und erzeugt gerolltes IR + C11."""
    loops = detect_loops(trace)
    if not loops:
        return {
            "func": func_name,
            "source": trace.source_name,
            "status": "no_loop",
            "loops_detected": 0,
            "total_trace_steps": len(trace.steps),
        }

    lp = loops[0]
    steps = trace.steps
    pre_steps = steps[: lp["preheader_end"]]
    body_steps = steps[lp["body_start"] : lp["body_end"] + 1]
    post_steps = steps[lp["postheader_start"] :]

    init_entry_regs: dict[str, SExpr] = {r: SConst(64, steps[0].rb.get(r, 0)) for r in steps[0].rb}
    for i, rname in enumerate(md.MS_X64_ARGS[:num_args]):
        init_entry_regs[rname] = SArg(64, i)

    pre_regs, pre_guards_raw, _pre_f, _pre_ret = _sym_exec_segment(pre_steps, init_entry_regs)
    s_args = sample_args if sample_args is not None else [int(a, 0) for a in trace.meta.get("args_hex", ["0"] * num_args)]
    pre_guards = _discover_early_returns(pre_guards_raw, dll_path, export_name, s_args)

    # Starte 1-Iterations-Ausfuehrung: alle variierenden/IV-Register sind Phi-Variablen,
    # Invarianten behalten ihre symbolischen Preheader-Ausdruecke!
    loop_vars = sorted(set(lp["induction_vars"].keys()) | set(lp["varying_regs"]))
    body_init: dict[str, SExpr] = {}
    for r in steps[lp["body_start"]].rb:
        if r in loop_vars:
            body_init[r] = SPhi(64, r)
        else:
            body_init[r] = pre_regs.get(r, SConst(64, steps[lp["body_start"]].rb[r]))

    body_out, body_guards, _bf, _bret = _sym_exec_segment(body_steps, body_init)
    if not body_guards:
        raise ValueError(f"{func_name}: Back-Edge ohne erkannten Exit-Guard")
    bg = body_guards[-1]
    exit_mn = bg["mn"]
    exit_lhs = bg["lhs"]
    exit_rhs = bg["rhs"]
    exit_kind = bg["flag_kind"]

    # Postheader mit Phi-Ausgabewerten (nach letzter Iteration: body_out!)
    post_init: dict[str, SExpr] = {}
    for r in steps[lp["postheader_start"]].rb:
        if r in loop_vars:
            post_init[r] = SPhi(64, f"{r}_next")
        else:
            post_init[r] = pre_regs.get(r, SConst(64, steps[lp["postheader_start"]].rb[r]))
    _post_regs, _pg, _pf, ret_raw = _sym_exec_segment(post_steps, post_init, stop_on_ret=True)
    if ret_raw is None:
        raise ValueError(f"{func_name}: Postheader ohne ret")
    ret_expr = _coerce(ret_raw, ret_bits)

    # Liveness-Closure: behalte nur echt benoetigte Loop-Carried Phis
    needed_next = {p[:-5] for p in _collect_phis(ret_expr) if p.endswith("_next")}
    work = set(needed_next) | _collect_phis(exit_lhs) | _collect_phis(exit_rhs)
    live_phis: set[str] = set()
    while work:
        r = work.pop()
        if r in live_phis or r not in loop_vars:
            continue
        live_phis.add(r)
        nxt = body_out[r]
        work |= _collect_phis(nxt)
        work |= _collect_phis(pre_regs[r])

    phi_order = sorted(live_phis)
    phi_c_names = {r: f"phi_{r}" for r in phi_order}
    next_c_names = {r: f"next_{r}" for r in phi_order}
    next_map_c = {**phi_c_names, **{f"{r}_next": next_c_names[r] for r in phi_order}}

    # C11-Ausgabe (kompiliert mit -std=c11 -Wall -Wextra -Werror -Wpedantic)
    arg_types = {i: "uint64_t" for i in range(num_args)}
    c_lines: list[str] = [
        f"/* Automatisch gerollt von re_lab/trace_loop_reroller.py aus {trace.source_name} */",
        f"/* Back-Edge: 0x{lp['back_edge_va']:x} -> 0x{lp['header_va']:x} (Trip-Count im Trace: {lp['trip_count']}) */",
        "#include <stdint.h>",
        "",
    ]
    uses_rotl64 = "rotl64" in str(body_out) or any("rotl" in repr(body_out[r]) for r in phi_order)
    if uses_rotl64:
        c_lines.extend(
            [
                "static inline uint64_t rotl64(uint64_t x, unsigned int r) {",
                "    r &= 63u;",
                "    return r ? (uint64_t)((x << r) | (x >> (64u - r))) : x;",
                "}",
                "",
            ]
        )
    params_c = ", ".join(f"uint64_t arg{i}" for i in range(num_args))
    c_lines.append(f"uint{ret_bits}_t {func_name}({params_c}) {{")
    for g in pre_guards:
        c_cond = f"arg{g['expr'].idx} == 0ULL" if isinstance(g["expr"], SArg) else f"{_fmt_c(g['expr'], phi_c_names, arg_types, False)} == 0u"
        c_ret = f"0x{g['early_ret']:x}ULL" if ret_bits == 64 else f"0x{g['early_ret']:x}u"
        c_lines.append(f"    if ({c_cond}) return {c_ret};")
    for r in phi_order:
        c_lines.append(f"    uint64_t {phi_c_names[r]} = {_fmt_c(pre_regs[r], phi_c_names, arg_types, False)};")
    for r in phi_order:
        c_lines.append(f"    uint64_t {next_c_names[r]} = 0ULL;")
    c_lines.append("    int loop_cont = 0;")
    c_lines.append("    do {")
    for r in phi_order:
        c_lines.append(f"        {next_c_names[r]} = {_fmt_c(body_out[r], phi_c_names, arg_types, False)};")
    if exit_kind == "cmp" and exit_mn == "jb":
        c_loop_cond = f"{_fmt_c(exit_lhs, phi_c_names, arg_types, False)} < {_fmt_c(exit_rhs, phi_c_names, arg_types, False)}"
    elif exit_kind == "test" and exit_mn == "jne" and exit_lhs == exit_rhs:
        c_loop_cond = f"{_fmt_c(exit_lhs, phi_c_names, arg_types, False)} != 0u"
    elif exit_kind == "cmp" and exit_mn == "jne":
        c_loop_cond = f"{_fmt_c(exit_lhs, phi_c_names, arg_types, False)} != {_fmt_c(exit_rhs, phi_c_names, arg_types, False)}"
    else:
        raise ValueError(f"Nicht unterstuetzte Loop-Exit-Bedingung: {exit_kind} {exit_mn}")
    c_lines.append(f"        loop_cont = ({c_loop_cond});")
    for r in phi_order:
        c_lines.append(f"        {phi_c_names[r]} = {next_c_names[r]};")
    c_lines.append("    } while (loop_cont);")
    # Im C-Body wurde phi_r bereits auf next_r gesetzt -> nutze phi_r fuer den Return!
    ret_map_c = {f"{r}_next": phi_c_names[r] for r in phi_order}
    c_lines.append(f"    return {_fmt_c(ret_expr, ret_map_c, arg_types, False)};")
    c_lines.append("}")
    c_text = "\n".join(c_lines) + "\n"

    # SSA-LLVM-IR-Ausgabe (entry -> guard* -> loop.hdr [phi] -> loop.exit)
    counter = [0]
    ir_decls = ["declare i64 @llvm.fshl.i64(i64, i64, i64)"] if uses_rotl64 else []
    ir_lines: list[str] = [
        f"; Automatisch gerollt von re_lab/trace_loop_reroller.py aus {trace.source_name}",
        f"; Trace-Schritte: {len(trace.steps)} (Loop flach: {lp['flat_loop_steps']} = {lp['trip_count']} x {lp['body_len']})",
        *ir_decls,
        f"define i{ret_bits} @{func_name}({', '.join(f'i64 %arg{i}' for i in range(num_args))}) {{",
    ]

    entry_inits: dict[str, str] = {}
    if not pre_guards:
        ir_lines.append("entry:")
        for r in phi_order:
            entry_inits[r] = _emit_llvm_val(pre_regs[r], ir_lines, counter, {})
        ir_lines.append("  br label %loop.hdr")
        last_pred = "entry"
    else:
        for gi, g in enumerate(pre_guards):
            lbl = "entry" if gi == 0 else f"guard.{gi}"
            next_lbl = f"guard.{gi + 1}" if gi + 1 < len(pre_guards) else "loop.prehdr"
            ret_lbl = f"early.ret.{gi}"
            ir_lines.append(f"{lbl}:")
            lhs_v = _emit_llvm_val(g["expr"], ir_lines, counter, {})
            cmp_r = f"%gcmp{gi}"
            ir_lines.append(f"  {cmp_r} = icmp eq i{g['expr'].w} {lhs_v}, 0")
            ir_lines.append(f"  br i1 {cmp_r}, label %{ret_lbl}, label %{next_lbl}")
            ir_lines.append(f"{ret_lbl}:")
            ir_lines.append(f"  ret i{ret_bits} {g['early_ret']}")
        ir_lines.append("loop.prehdr:")
        for r in phi_order:
            entry_inits[r] = _emit_llvm_val(pre_regs[r], ir_lines, counter, {})
        ir_lines.append("  br label %loop.hdr")
        last_pred = "loop.prehdr"

    ir_lines.append("loop.hdr:")
    phi_ssa_in = {r: f"%phi.{r}" for r in phi_order}
    next_ssa = {r: f"%next.{r}" for r in phi_order}
    for r in phi_order:
        ir_lines.append(f"  {phi_ssa_in[r]} = phi i64 [ {entry_inits[r]}, %{last_pred} ], [ {next_ssa[r]}, %loop.body ]")
    ir_lines.append("  br label %loop.body")

    ir_lines.append("loop.body:")
    body_start_line = len(ir_lines)
    for r in phi_order:
        val_r = _emit_llvm_val(body_out[r], ir_lines, counter, phi_ssa_in)
        ir_lines.append(f"  {next_ssa[r]} = add i64 {val_r}, 0")
    # Exit-Bedingung bezieht sich auf die Registerwerte NACH den Body-Updates -> ersetze Phi-Namen durch next_ssa
    # Achtung: im Trace wurden cmp/test NACH den Updates im selben Body ausgefuehrt (daher body_out-Werte!).
    body_cond_map = {r: SPhi(64, f"__body_next_{r}") for r in phi_order}
    phi_ssa_cond = {**phi_ssa_in, **{f"__body_next_{r}": next_ssa[r] for r in phi_order}}
    # In body_guards sind lhs/rhs bereits ueber body_out-Ausdruecke ausgedrueckt!
    cl_v = _emit_llvm_val(exit_lhs, ir_lines, counter, phi_ssa_in)
    if exit_kind == "cmp" and exit_mn == "jb":
        cr_v = _emit_llvm_val(exit_rhs, ir_lines, counter, phi_ssa_in)
        ir_lines.append(f"  %lcond = icmp ult i{exit_lhs.w} {cl_v}, {cr_v}")
    elif exit_kind == "test" and exit_mn == "jne" and exit_lhs == exit_rhs:
        ir_lines.append(f"  %lcond = icmp ne i{exit_lhs.w} {cl_v}, 0")
    else:
        cr_v = _emit_llvm_val(exit_rhs, ir_lines, counter, phi_ssa_in)
        ir_lines.append(f"  %lcond = icmp ne i{exit_lhs.w} {cl_v}, {cr_v}")
    ir_lines.append("  br i1 %lcond, label %loop.hdr, label %loop.exit")
    body_ir_insts = len(ir_lines) - body_start_line

    ir_lines.append("loop.exit:")
    ret_phi_map = {f"{r}_next": next_ssa[r] for r in phi_order}
    ret_v = _emit_llvm_val(ret_expr, ir_lines, counter, ret_phi_map)
    ir_lines.append(f"  ret i{ret_bits} {ret_v}")
    ir_lines.append("}")
    ir_text = "\n".join(ir_lines) + "\n"

    total_ir_insts = sum(1 for ln in ir_lines if ln.startswith("  "))
    _ = (next_map_c, body_cond_map, phi_ssa_cond)

    return {
        "func": func_name,
        "source": trace.source_name,
        "status": "loop_rerolled",
        "loops_detected": len(loops),
        "header_va": f"0x{lp['header_va']:x}",
        "back_edge_va": f"0x{lp['back_edge_va']:x}",
        "exit_condition": f"{exit_kind} {exit_mn}",
        "trip_count": lp["trip_count"],
        "total_trace_steps": len(trace.steps),
        "flat_loop_steps": lp["flat_loop_steps"],
        "body_x64_insns": lp["body_len"],
        "invariants": [r for r in lp["invariants"] if r in pre_regs and r not in ("rsp", "rbp")],
        "induction_vars": lp["induction_vars"],
        "phi_regs": phi_order,
        "preheader_guards": [{"cond": g["cond"], "early_ret": hex(g["early_ret"])} for g in pre_guards],
        "body_ir_insts": body_ir_insts,
        "total_ir_insts": total_ir_insts,
        "ir_lines": len(ir_lines),
        "flat_to_body_reduction_pct": round(100.0 * (lp["flat_loop_steps"] - lp["body_len"]) / lp["flat_loop_steps"], 2),
        "trace_to_ir_reduction_pct": round(100.0 * (len(trace.steps) - total_ir_insts) / len(trace.steps), 2),
        "ir_text": ir_text,
        "c_text": c_text,
    }


# ---------------------------------------------------------------------------
# 5. Orakel, Live-FNV1a-Trace & Generalisierungspruefung ueber viele Laengen
# ---------------------------------------------------------------------------

def _ref_fn02(data: Optional[bytes]) -> int:
    if data is None or len(data) == 0:
        return 0xDEAD0000BEEF
    h = (0x9E3779B97F4A7C15 * len(data)) & MASK64
    for i, b in enumerate(data):
        t = (((b << ((i & 7) * 8)) & MASK64) ^ ((b * 0x2545F4914F6CDD1D) & MASK64) ^ h) & MASK64
        r = ((t << 11) | (t >> 53)) & MASK64
        h = (r + 0x94D049BB133111EB) & MASK64
    h ^= h >> 33
    h = (h * 0xFF51AFD7ED558CCD) & MASK64
    h ^= h >> 29
    h = (h * 0xC4CEB9FE1A85EC53) & MASK64
    h ^= h >> 32
    return h


def _ref_fnv1a(data: Optional[bytes]) -> int:
    if data is None:
        return 0
    h = 0x811C9DC5
    for b in data:
        h = ((h ^ b) * 0x01000193) & MASK32
    return h


def _capture_live_fnv1a_trace(probe_str: bytes = b"GetSystemInfo") -> md.ParsedTrace:
    pe = load_pe64_image(LAB_DIR / "api_hash_demo.dll", target_base=0x200000000)
    s_va = 0x8000000000
    pe.mem.write(s_va, probe_str + b"\x00")
    emu = MiniX64Emulator(pe)
    run = emu.call_export("demo_hash_fnv1a", [s_va], record_trace=True, reset_heap=False, max_steps=1000)
    return md.parse_trace_text(run.format_trace(), source_name=f"live:api_hash_demo.dll:demo_hash_fnv1a({probe_str.decode()!r})")


def _verify_c_generalization(res: dict[str, Any], kind: str, work_dir: Path) -> dict[str, Any]:
    fn = res["func"]
    c_path = work_dir / f"{fn}.c"
    obj_path = work_dir / f"{fn}.o"
    h_path = work_dir / f"{fn}_gen.c"
    bin_path = work_dir / f"{fn}_gen"
    c_path.write_text(res["c_text"], encoding="utf-8")

    p_c = subprocess.run(
        ["gcc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wpedantic", "-c", str(c_path), "-o", str(obj_path)],
        capture_output=True,
        text=True,
    )
    if p_c.returncode != 0:
        return {"gcc_ok": False, "generalization_ok": False, "error": p_c.stderr.strip(), "cases_checked": 0}

    rng = random.Random(20261226)
    lengths = [0, 1, 3, 7, 13, 14, 16, 32, 64]
    cases: list[tuple[Optional[bytes], int]] = [(None, 0xDEAD0000BEEF)]
    if kind == "fn02":
        cases.append((b"TEST-HWID-1234", _ref_fn02(b"TEST-HWID-1234")))
        for n in lengths:
            buf = bytes(rng.randrange(1, 256) for _ in range(n))
            cases.append((buf, _ref_fn02(buf)))
        h_src = (
            f"#include <stdint.h>\n#include <stdio.h>\n#include <stdlib.h>\n"
            f"extern uint64_t {fn}(uint64_t ptr, uint64_t len);\n"
            f"static int hv(char c){{return c>='0'&&c<='9'?c-'0':c>='a'&&c<='f'?c-'a'+10:c-'A'+10;}}\n"
            f"int main(void){{int is_null; size_t n; char hx[512]; uint8_t buf[256];"
            f"while(scanf(\"%d %zu %511s\",&is_null,&n,hx)==3){{"
            f"for(size_t i=0;i<n;++i)buf[i]=(uint8_t)((hv(hx[i*2])<<4)|hv(hx[i*2+1]));"
            f"printf(\"%llx\\n\",(unsigned long long){fn}(is_null?0ULL:(uint64_t)(uintptr_t)buf,(uint64_t)n));}}return 0;}}\n"
        )
        inp_lines = []
        for buf, _ in cases:
            if buf is None:
                inp_lines.append("1 0 00")
            else:
                inp_lines.append(f"0 {len(buf)} {buf.hex() if buf else '00'}")
    else:
        cases = [(None, 0), (b"", _ref_fnv1a(b"")), (b"GetSystemInfo", _ref_fnv1a(b"GetSystemInfo"))]
        for n in (1, 3, 7, 16, 32, 64):
            buf = bytes(rng.randrange(33, 126) for _ in range(n))
            cases.append((buf, _ref_fnv1a(buf)))
        h_src = (
            f"#include <stdint.h>\n#include <stdio.h>\n"
            f"extern uint32_t {fn}(uint64_t ptr);\n"
            f"static int hv(char c){{return c>='0'&&c<='9'?c-'0':c>='a'&&c<='f'?c-'a'+10:c-'A'+10;}}\n"
            f"int main(void){{int is_null; size_t n; char hx[512]; uint8_t buf[256];"
            f"while(scanf(\"%d %zu %511s\",&is_null,&n,hx)==3){{"
            f"for(size_t i=0;i<n;++i)buf[i]=(uint8_t)((hv(hx[i*2])<<4)|hv(hx[i*2+1]));"
            f"buf[n]=0; printf(\"%x\\n\",{fn}(is_null?0ULL:(uint64_t)(uintptr_t)buf));}}return 0;}}\n"
        )
        inp_lines = []
        for buf, _ in cases:
            if buf is None:
                inp_lines.append("1 0 00")
            else:
                inp_lines.append(f"0 {len(buf)} {buf.hex() if buf else '00'}")

    h_path.write_text(h_src, encoding="utf-8")
    subprocess.run(
        ["gcc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wpedantic", str(h_path), str(obj_path), "-o", str(bin_path)],
        check=True,
        capture_output=True,
        text=True,
    )
    p_run = subprocess.run([str(bin_path)], input="\n".join(inp_lines) + "\n", capture_output=True, text=True, check=True)
    got = [int(ln.strip(), 16) for ln in p_run.stdout.splitlines() if ln.strip()]
    exp = [e for _, e in cases]
    return {
        "gcc_ok": True,
        "generalization_ok": (got == exp),
        "cases_checked": len(cases),
        "lengths_tested": sorted({len(b) for b, _ in cases if b is not None}),
    }


def run_suite(target: str = "all", out_dir: Optional[Path] = None) -> dict[str, Any]:
    def execute_in(work_dir: Path) -> dict[str, Any]:
        results: list[dict[str, Any]] = []
        if target in ("fn02", "all"):
            tr02 = md.parse_trace_file(TRACES_DIR / "win_fn02_x64.trace")
            r02 = reroll_trace(
                tr02,
                func_name="rerolled_fn02_hash",
                dll_path=LAB_DIR.parent / "vmp_c_demo_sdk.dll",
                export_name="fn02_hash_hwid_param",
                sample_args=[0x8000000000, 14],
                ret_bits=64,
                num_args=2,
            )
            ver02 = _verify_c_generalization(r02, "fn02", work_dir)
            r02["verify"] = ver02
            (work_dir / "rerolled_fn02_hash.ll").write_text(r02["ir_text"], encoding="utf-8")
            results.append(r02)

        if target in ("fnv1a", "all"):
            tr_fnv = _capture_live_fnv1a_trace(b"GetSystemInfo")
            rfnv = reroll_trace(
                tr_fnv,
                func_name="rerolled_demo_fnv1a",
                dll_path=LAB_DIR / "api_hash_demo.dll",
                export_name="demo_hash_fnv1a",
                sample_args=[0x8000000000],
                ret_bits=32,
                num_args=1,
            )
            ver_f = _verify_c_generalization(rfnv, "fnv1a", work_dir)
            rfnv["verify"] = ver_f
            (work_dir / "rerolled_demo_fnv1a.ll").write_text(rfnv["ir_text"], encoding="utf-8")
            results.append(rfnv)

        neg = None
        if target == "all":
            tr04 = md.parse_trace_file(TRACES_DIR / "win_fn04_x64.trace")
            neg = reroll_trace(tr04, func_name="fn04_loopless")

        for r in results:
            if out_dir is None:
                r["persisted_dir"] = None
            else:
                r["persisted_dir"] = str(out_dir)

        return {
            "schema": "re_lab.trace_loop_reroller.v1",
            "target": target,
            "persisted_out_dir": str(out_dir) if out_dir is not None else None,
            "results": results,
            "negative_loopless": neg,
            "summary": {
                "rerolled_count": len(results),
                "all_rerolled": all(r["status"] == "loop_rerolled" for r in results),
                "all_gcc_ok": all(r["verify"]["gcc_ok"] for r in results),
                "all_generalization_ok": all(r["verify"]["generalization_ok"] for r in results),
                "negative_zero_loops": (neg["loops_detected"] == 0 and neg["status"] == "no_loop") if neg else None,
            },
        }

    if out_dir is not None:
        out_dir.mkdir(parents=True, exist_ok=True)
        return execute_in(out_dir)
    with tempfile.TemporaryDirectory(prefix="re_lab_loop_") as td:
        return execute_in(Path(td))


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Dynamic x64 trace loop reroller & phi recovery lifter.")
    ap.add_argument("--trace", type=Path, default=None, help="Einzelner r:/i:-Trace")
    ap.add_argument("--target", choices=("fn02", "fnv1a", "all"), default="all")
    ap.add_argument("--out-dir", type=Path, default=None, help="Optionales Ausgabeverzeichnis (Standard: TemporaryDirectory)")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    if args.trace is not None:
        tr = md.parse_trace_file(args.trace)
        res = reroll_trace(tr, func_name=args.trace.stem)
        if args.json:
            print(json.dumps(res, indent=2, ensure_ascii=False))
        else:
            print(f"{res['func']}: status={res['status']} loops={res['loops_detected']} steps={res['total_trace_steps']}")
            if res["status"] == "loop_rerolled":
                print(res["ir_text"], end="")
        return 0

    rep = run_suite(target=args.target, out_dir=args.out_dir)
    if args.json:
        print(json.dumps(rep, indent=2, ensure_ascii=False))
    else:
        print(f"=== Trace Loop Reroller & Phi Recovery (target={rep['target']}) ===")
        for r in rep["results"]:
            v = r["verify"]
            print(
                f"  {r['func']:<22} {r['total_trace_steps']:3d} steps (loop {r['flat_loop_steps']:3d} = {r['trip_count']}x{r['body_x64_insns']}) "
                f"-> {r['total_ir_insts']:2d} IR (-{r['trace_to_ir_reduction_pct']:.1f}%) | "
                f"phis={r['phi_regs']} iv={r['induction_vars']} | gcc={v['gcc_ok']} gen={v['generalization_ok']} lens={v['lengths_tested']}"
            )
        if rep["negative_loopless"]:
            n = rep["negative_loopless"]
            print(f"  [NEG] {n['func']}: status={n['status']} loops={n['loops_detected']} steps={n['total_trace_steps']}")
    s = rep["summary"]
    return 0 if (s["all_rerolled"] and s["all_gcc_ok"] and s["all_generalization_ok"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
