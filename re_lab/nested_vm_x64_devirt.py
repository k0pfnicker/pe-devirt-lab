#!/usr/bin/env python3
"""Strikt black-box 2-Layer-Nested-VM-Devirtualizer (native x86-64-Traces -> SSA LLVM IR -> C11 -> QF_BV).

Fuehrt `re_lab/toy_nested_vm_demo.dll` live im Emulator (`NestedVmX64Emulator`
aus `emu_nested_vm.py`, rein lesend importiert) aus, zeichnet die rohen
`r:`/`i:`-x86-64-Traces auf und trennt die beiden verschachtelten VM-Ebenen
(Outer VM vs. Inner VM) **ausschließlich dynamisch** ueber die `call`/`ret`-
Tiefe und heisse indirekte `jmp <reg>`-Dispatch-PCs — OHNE Quellcode-, Header-,
Bytecode- oder RVA-Peeking!

Wiederverwendete Module (alle rein lesend importiert):
  - emu_nested_vm.py          (nur NestedVmX64Emulator fuer die CPU-Schritte)
  - win_pe_emu_harness.py     (load_pe64_image)
  - mini_x64_emu.py           (REG64_NAMES)
  - mba_trace_deobf.py        (Trace-Parser, Expr-AST, eval_expr, Knotenzaehler)
  - toy_vm_x64_devirt.py      (ByteSymMem, SymCond, simplify_vm_expr, IR-Emitter)
  - cff_multi_trace_merge.py  (GuardKey, BranchDecision, PathInfo, build_decision_tree)
  - ssa_mba_optimizer.py      (mem2reg/instcombine/gvn/dce/simplifycfg Fixpunkt-Pass)
  - ir_to_c_decompiler.py     (parse_llvm_ir, IrToCDecompiler -> C11)
  - equiv_checker_smt2.py     (ir_func_to_sym, sym_to_smt2_let, validate_smt2)
  - magic_div_and_const_pass.py (Pruefung auf versteckte Magic-Multiplier im IR)

Ausgaben (ueber --emit-ir / --emit-c / --emit-smt2):
  - re_lab/out/toy_nested_vm_x64_pure_mix.{ll,c}
  - re_lab/out/toy_nested_vm_x64_bitwise_merged.{ll,c}
  - re_lab/out/proofs/nested_vm_pure_mix_equiv.smt2
  - re_lab/out/proofs/nested_vm_bitwise_merged_equiv.smt2
"""

from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path
import sys
from typing import Any, Optional

LAB_DIR = Path(__file__).resolve().parent
OUT_DIR = LAB_DIR / "out"
PROOFS_DIR = OUT_DIR / "proofs"
DEFAULT_DLL = LAB_DIR / "toy_nested_vm_demo.dll"

if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

import cff_multi_trace_merge as cmm  # noqa: E402
import emu_nested_vm as env  # noqa: E402
import equiv_checker_smt2 as eq  # noqa: E402
import ir_to_c_decompiler as ir2c  # noqa: E402
import magic_div_and_const_pass as mdiv  # noqa: E402
import mba_linear_solver as simba  # noqa: E402
import mba_trace_deobf as md  # noqa: E402
import poly_mba_and_affine_solver as poly_mba  # noqa: E402
import ssa_mba_optimizer as ssa_opt  # noqa: E402
import toy_vm_x64_devirt as tvd  # noqa: E402
from mini_x64_emu import REG64_NAMES  # noqa: E402
from win_pe_emu_harness import load_pe64_image  # noqa: E402


# Ausschliesslich Export-Namen & neutrale Probe-Eingaben (keine RVAs, keine erwarteten Ergebnisse)
PROBE_MIX_INPUTS = (
    ("nested_vm_mix", [0x12345678]),
)
PROBE_BW_INPUTS = (
    (0, [0xF0F0AA55, 0x0FF055AA, 0]),
    (1, [0xF0F0AA55, 0x0FF055AA, 1]),
    (2, [0xF0F0AA55, 0x0FF055AA, 2]),
)


# ---------------------------------------------------------------------------
# 1. Live-Trace-Aufzeichnung & black-box Layer-Erkennung (call-depth + jmp <reg>)
# ---------------------------------------------------------------------------

def capture_live_trace(
    emu: env.NestedVmX64Emulator,
    pe,
    export_name: str,
    args_vals: list[int],
    label: str,
    max_steps: int = 10000,
) -> md.ParsedTrace:
    """Fuehrt einen DLL-Export live aus und liefert den r:/i:-Trace rein black-box."""
    if export_name not in pe.exports:
        raise ValueError(f"Export nicht gefunden: {export_name}")
    emu.regs = {name: 0 for name in REG64_NAMES}
    emu.rflags = 0x202
    emu.xmm = [0] * 16
    emu.opcodes_seen = {}

    for rn, val in zip(("rcx", "rdx", "r8", "r9"), args_vals):
        emu.regs[rn] = val & 0xFFFFFFFF

    rsp_start = pe.initial_rsp
    emu.regs["rsp"] = rsp_start
    pe.mem.write_u64(rsp_start, pe.ret_sentinel)
    emu.rip = pe.exports[export_name]
    emu.full_env.current_fn = export_name

    lines: list[str] = [
        "# re_lab nested_vm_x64_devirt live trace (black-box r:/i:)",
    ]
    body_lines: list[str] = []
    steps = 0
    while emu.rip != pe.ret_sentinel:
        if steps >= max_steps:
            raise RuntimeError(f"Step-Limit {max_steps} in {label} ueberschritten")
        ev = emu.step(steps, record_trace=True)
        if ev is not None:
            r_line, i_line = ev.format_pair()
            body_lines.append(r_line)
            body_lines.append(i_line)
        steps += 1

    rax_u32 = emu.regs["rax"] & 0xFFFFFFFF
    meta = {
        "fn": export_name,
        "label": label,
        "args": [hex(a & 0xFFFFFFFF) for a in args_vals],
        "steps": steps,
        "rax_hex": hex(rax_u32),
    }
    lines.append("# META_JSON: " + json.dumps(meta, separators=(",", ":")))
    lines.extend(body_lines)
    final_parts = [f"{name}=0x{emu.regs[name]:x}" for name in REG64_NAMES]
    final_parts.append(f"rip=0x{emu.rip:x}")
    final_parts.append(f"rflags=0x{emu.rflags:08x}")
    lines.append("r:" + " ".join(final_parts))
    return md.parse_trace_text("\n".join(lines) + "\n", source_name=label)


def detect_vm_layers_blackbox(trace: md.ParsedTrace) -> dict[str, Any]:
    """Erkennt Outer- und Inner-VM-Ebenen rein ueber Laufzeit-call-Tiefe & jmp <reg>-Dispatch-PCs."""
    depth = 0
    steps_by_depth: Counter[int] = Counter()
    pcs_by_depth: dict[int, set[int]] = {}
    indirect_jmps: dict[int, Counter[int]] = {}
    entry_pc_by_depth: dict[int, int] = {}
    calls_into_depth: Counter[int] = Counter()

    for st in trace.steps:
        steps_by_depth[depth] += 1
        pcs_by_depth.setdefault(depth, set()).add(st.addr)
        entry_pc_by_depth.setdefault(depth, st.addr)

        if st.mn == "jmp" and st.ops and st.ops[0] in md.REG_MAP:
            indirect_jmps.setdefault(depth, Counter())[st.addr] += 1

        if st.mn == "call":
            depth += 1
            calls_into_depth[depth] += 1
        elif st.mn == "ret" and depth > 0:
            depth -= 1

    total = len(trace.steps)
    layers: list[dict[str, Any]] = []
    for d in sorted(steps_by_depth.keys()):
        pcs = pcs_by_depth[d]
        disp = indirect_jmps.get(d, Counter())
        if d == 0:
            role = "wrapper_export"
        elif d == 1:
            role = "outer_vm_loop" if disp else "outer_helper"
        else:
            role = "inner_vm_loop" if disp else f"nested_depth_{d}"
        layers.append(
            {
                "call_depth": d,
                "role": role,
                "entry_va": f"0x{entry_pc_by_depth[d]:x}",
                "pc_min": f"0x{min(pcs):x}",
                "pc_max": f"0x{max(pcs):x}",
                "unique_pcs": len(pcs),
                "calls_entered": calls_into_depth.get(d, 0),
                "x64_steps": steps_by_depth[d],
                "pct_of_trace": round(100.0 * steps_by_depth[d] / total, 2) if total else 0.0,
                "dispatch_sites": {f"0x{pc:x}": cnt for pc, cnt in sorted(disp.items())},
                "dispatch_count": sum(disp.values()),
            }
        )

    outer_disp = sum(l["dispatch_count"] for l in layers if l["call_depth"] == 1)
    inner_disp = sum(l["dispatch_count"] for l in layers if l["call_depth"] >= 2)
    return {
        "total_x64_steps": total,
        "max_call_depth": max(steps_by_depth.keys()) if steps_by_depth else 0,
        "detected_two_vm_layers": (outer_disp > 0 and inner_disp > 0),
        "outer_dispatch_count": outer_disp,
        "inner_dispatch_count": inner_disp,
        "layers": layers,
    }


# ---------------------------------------------------------------------------
# 2. Generischer symbolischer x64-Executor fuer mehrschichtige VM-Traces
# ---------------------------------------------------------------------------

def _eval_cmova_taken(rflags: int) -> bool:
    cf = bool(rflags & 1)
    zf = bool((rflags >> 6) & 1)
    return (not cf) and (not zf)


def symbolic_exec_nested_vm_trace(
    trace: md.ParsedTrace,
    pe_mem,
    target_name: str,
    args_vals: list[int],
) -> tvd.VmPathResult:
    """Fuehrt einen verschachtelten nativen x64-VM-Trace rein black-box symbolisch aus."""
    init_r = trace.steps[0].rb
    regs: dict[str, tvd.SymVal] = {r: md.Const(64, init_r.get(r, 0)) for r in init_r}
    for i, r in enumerate(md.MS_X64_ARGS):
        if i < len(args_vals):
            regs[r] = md.Arg(64, i)
    mem = tvd.ByteSymMem(pe_mem=pe_mem)
    xmm_concrete: dict[str, int] = {}
    xmm_saved_slots: dict[int, int] = {}
    flags_sym: Optional[tuple[str, int, str, tvd.SymVal, tvd.SymVal]] = None
    decisions: list[cmm.BranchDecision] = []
    call_depth = 0
    ret_expr: Optional[md.Expr] = None
    ret_width = 32

    def read_reg(name: str) -> tvd.SymVal:
        canon, w = md.REG_MAP[name]
        cur = regs[canon]
        if isinstance(cur, tvd.SymCond):
            return tvd._cond_with_width(cur, w)
        return cur if w == 64 else md.Trunc(w, cur)

    def write_reg(name: str, val: tvd.SymVal) -> None:
        canon, w = md.REG_MAP[name]
        if isinstance(val, tvd.SymCond):
            regs[canon] = tvd._cond_with_width(val, 64)
            return
        if w == 64:
            regs[canon] = val
        elif w == 32:
            regs[canon] = md.ZExt(64, val) if val.width == 32 else md.ZExt(64, md.Trunc(32, val))
        elif w == 8:
            base = regs[canon] if not isinstance(regs[canon], tvd.SymCond) else md.Const(64, 0)
            cleared = md.BinOp(64, "and", base, md.Const(64, 0xFFFFFFFFFFFFFF00))
            v8 = val if val.width == 8 else md.Trunc(8, val)
            regs[canon] = md.BinOp(64, "or", cleared, md.ZExt(64, v8))
        else:
            raise md.UnsupportedOpError(f"Nicht unterstuetzte Schreibbreite: {name}")

    def resolve_op_read(op: str, rb: dict[str, int], default_w: int) -> tuple[tvd.SymVal, int]:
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

    def resolve_op_write(op: str, rb: dict[str, int], val: tvd.SymVal) -> None:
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

    def require_expr(v: tvd.SymVal, ctx: str) -> md.Expr:
        if isinstance(v, tvd.SymCond):
            raise md.UnsupportedOpError(f"Unerwartetes SymCond in {ctx}")
        return v

    for st in trace.steps:
        mn = st.mn
        ops = st.ops

        if mn in ("nop", "jmp"):
            continue
        if mn == "pxor" and len(ops) == 2 and ops[0] == ops[1] and ops[0].startswith("xmm"):
            xmm_concrete[ops[0]] = 0
            continue
        if mn == "movdqa" and len(ops) == 2 and ops[0].startswith("xmm") and ops[1].startswith("xmm"):
            if ops[1] in xmm_concrete:
                xmm_concrete[ops[0]] = xmm_concrete[ops[1]]
            continue
        if mn == "movaps" and len(ops) == 2:
            if ops[0].startswith("xmmword ptr [") and ops[1].startswith("xmm"):
                ea_s = tvd.re_match_xmm_mem(ops[0])
                assert ea_s is not None
                ea = md._eval_ea(ea_s, st.rb)
                if xmm_concrete.get(ops[1], -1) == 0:
                    mem.write_zero_16(ea)
                else:
                    xmm_saved_slots[ea] = xmm_concrete.get(ops[1], 0)
                continue
            if ops[0].startswith("xmm") and ops[1].startswith("xmmword ptr ["):
                ea_s = tvd.re_match_xmm_mem(ops[1])
                assert ea_s is not None
                ea = md._eval_ea(ea_s, st.rb)
                if ea in xmm_saved_slots:
                    xmm_concrete[ops[0]] = xmm_saved_slots[ea]
                continue
            raise md.UnsupportedOpError(f"Unbekanntes movaps: {st.raw_text}")

        if mn == "cdqe":
            ev_s, _ = tvd.simplify_vm_expr(require_expr(read_reg("eax"), "cdqe"))
            if isinstance(ev_s, md.Const):
                write_reg("rax", md.Const(64, md.sign_ext(ev_s.value, 32) & md.MASK64))
            else:
                write_reg("rax", md.Const(64, st.ra["rax"]))
            continue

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
        if mn == "movsxd" and len(ops) == 2:
            sv, sw = resolve_op_read(ops[1], st.rb, 32)
            ss, _ = tvd.simplify_vm_expr(require_expr(sv, "movsxd"))
            if isinstance(ss, md.Const):
                write_reg(ops[0], md.Const(64, md.sign_ext(ss.value, sw) & md.MASK64))
            else:
                write_reg(ops[0], md.Const(64, st.ra[md.REG_MAP[ops[0]][0]]))
            continue
        if mn == "movzx" and len(ops) == 2:
            m_src = md.MEM_RE.match(ops[1])
            sw_def = md.SIZE_PREFIX[m_src.group(1)] if (m_src and m_src.group(1)) else 8
            sv, _ = resolve_op_read(ops[1], st.rb, sw_def)
            _, dw = md.REG_MAP[ops[0]]
            if isinstance(sv, tvd.SymCond):
                write_reg(ops[0], tvd._cond_with_width(sv, dw))
            else:
                write_reg(ops[0], sv if sv.width == dw else (md.ZExt(dw, sv) if sv.width < dw else md.Trunc(dw, sv)))
            continue
        if mn == "lea" and len(ops) == 2:
            m = md.MEM_RE.match(ops[1])
            assert m is not None
            rhs_txt = m.group(2)
            if "rip" in rhs_txt:
                write_reg(ops[0], md.Const(64, st.ra[md.REG_MAP[ops[0]][0]]))
            else:
                ea_sym = md._parse_ea_sym(rhs_txt, lambda rn: require_expr(read_reg(rn), f"lea {rn}"))
                ea_s, _ = tvd.simplify_vm_expr(ea_sym)
                if isinstance(ea_s, md.Const):
                    write_reg(ops[0], ea_s)
                else:
                    write_reg(ops[0], ea_s if md.collect_args(ea_s) else md.Const(64, st.ra[md.REG_MAP[ops[0]][0]]))
            continue
        if mn == "not" and len(ops) == 1:
            sv, sw = resolve_op_read(ops[0], st.rb, 64)
            resolve_op_write(ops[0], st.rb, md.Not(sw, require_expr(sv, "not")))
            continue
        if mn in ("add", "sub", "xor", "and", "or", "shl", "shr") and len(ops) == 2:
            if ops[0] == "rsp":
                write_reg("rsp", md.Const(64, st.ra["rsp"]))
                continue
            lv = require_expr(resolve_op_read(ops[0], st.rb, 64)[0], mn)
            lw = lv.width
            rv = require_expr(resolve_op_read(ops[1], st.rb, lw)[0], mn)
            if rv.width != lw:
                rv = md.Trunc(lw, rv) if rv.width > lw else md.ZExt(lw, rv)
            ir_op = "lshr" if mn == "shr" else mn
            resolve_op_write(ops[0], st.rb, md.BinOp(lw, ir_op, lv, rv))
            continue
        if mn == "rol" and len(ops) == 2:
            lv = require_expr(resolve_op_read(ops[0], st.rb, 32)[0], "rol")
            lw = lv.width
            rv_s, _ = tvd.simplify_vm_expr(require_expr(resolve_op_read(ops[1], st.rb, 8)[0], "rol amt"))
            if not isinstance(rv_s, md.Const):
                raise md.UnsupportedOpError(f"Symbolische Rotate-Weite: {st.raw_text}")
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
                lv = require_expr(resolve_op_read(ops[0], st.rb, 64)[0], "imul")
                lw = lv.width
                rv = require_expr(resolve_op_read(ops[1], st.rb, lw)[0], "imul")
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
            lv_r, lw = resolve_op_read(ops[0], st.rb, 64)
            rv_r, _ = resolve_op_read(ops[1], st.rb, lw)
            if isinstance(rv_r, md.Expr) and isinstance(lv_r, md.Expr) and rv_r.width != lw:  # type: ignore[arg-type]
                rv_r = md.Trunc(lw, rv_r) if rv_r.width > lw else md.ZExt(lw, rv_r)
            flags_sym = ("cmp", st.addr, st.raw_text, lv_r, rv_r)
            continue
        if mn == "test" and len(ops) == 2:
            lv_r, lw = resolve_op_read(ops[0], st.rb, 64)
            rv_r, _ = resolve_op_read(ops[1], st.rb, lw)
            flags_sym = ("test", st.addr, st.raw_text, lv_r, rv_r)
            continue
        if mn in ("sete", "setne") and len(ops) == 1:
            zf_c = bool((st.fb >> 6) & 1)
            bit = (1 if zf_c else 0) if mn == "sete" else (0 if zf_c else 1)
            if flags_sym is not None:
                kind, caddr, _ct, a, b = flags_sym
                if kind == "cmp" and tvd._is_expr(a) and tvd._is_expr(b):
                    sa, _ = tvd.simplify_vm_expr(a)  # type: ignore[arg-type]
                    sb, _ = tvd.simplify_vm_expr(b)  # type: ignore[arg-type]
                    if not (isinstance(sa, md.Const) and isinstance(sb, md.Const)) and sa != sb and not md._is_square_mod4_ne2(sa, sb):
                        resolve_op_write(ops[0], st.rb, tvd.SymCond(8, "eq" if mn == "sete" else "ne", sa, sb, caddr, st.addr))
                        continue
            resolve_op_write(ops[0], st.rb, md.Const(8, bit))
            continue
        if mn in ("cmove", "cmovne", "cmova") and len(ops) == 2:
            zf_c = bool((st.fb >> 6) & 1)
            if mn == "cmova":
                cond_taken = _eval_cmova_taken(st.fb)
            elif mn == "cmove":
                cond_taken = zf_c
            else:
                cond_taken = not zf_c
            if flags_sym is not None and mn in ("cmove", "cmovne"):
                kind, caddr, ctext, a, b = flags_sym
                if kind == "test" and isinstance(a, tvd.SymCond):
                    is_nz = (not cond_taken) if mn == "cmove" else cond_taken
                    pred, lhs, rhs, outcome = tvd._normalize_cond_outcome(a, is_nz)
                    key = cmm.GuardKey(st.addr, a.cmp_addr, pred, lhs, rhs)
                    decisions.append(cmm.BranchDecision(key, outcome, ctext, st.raw_text))
                elif kind == "cmp" and tvd._is_expr(a) and tvd._is_expr(b):
                    sa, _ = tvd.simplify_vm_expr(a)  # type: ignore[arg-type]
                    sb, _ = tvd.simplify_vm_expr(b)  # type: ignore[arg-type]
                    if not (isinstance(sa, md.Const) and isinstance(sb, md.Const)) and sa != sb and not md._is_square_mod4_ne2(sa, sb):
                        if isinstance(sa, md.Const) and not isinstance(sb, md.Const):
                            sa, sb = sb, sa
                        outcome = cond_taken if mn == "cmove" else (not cond_taken)
                        key = cmm.GuardKey(st.addr, caddr, "eq", sa, sb)
                        decisions.append(cmm.BranchDecision(key, outcome, ctext, st.raw_text))
            if cond_taken:
                sv, _ = resolve_op_read(ops[1], st.rb, md.REG_MAP[ops[0]][1])
                resolve_op_write(ops[0], st.rb, sv)
            continue
        if mn in ("je", "jne", "ja", "jae", "jb", "jbe", "jg", "jge", "jl", "jle"):
            if flags_sym is not None:
                kind, caddr, ctext, a, b = flags_sym
                taken = "taken=1" in st.note
                if kind == "cmp" and tvd._is_expr(a) and tvd._is_expr(b) and mn in ("je", "jne"):
                    sa, _ = tvd.simplify_vm_expr(a)  # type: ignore[arg-type]
                    sb, _ = tvd.simplify_vm_expr(b)  # type: ignore[arg-type]
                    if not (isinstance(sa, md.Const) and isinstance(sb, md.Const)) and sa != sb and not md._is_square_mod4_ne2(sa, sb):
                        if isinstance(sa, md.Const) and not isinstance(sb, md.Const):
                            sa, sb = sb, sa
                        outcome = taken if mn == "je" else (not taken)
                        key = cmm.GuardKey(st.addr, caddr, "eq", sa, sb)
                        decisions.append(cmm.BranchDecision(key, outcome, ctext, st.raw_text))
                elif kind == "test" and isinstance(a, tvd.SymCond) and mn in ("je", "jne"):
                    is_nz = (not taken) if mn == "je" else taken
                    pred, lhs, rhs, outcome = tvd._normalize_cond_outcome(a, is_nz)
                    key = cmm.GuardKey(st.addr, a.cmp_addr, pred, lhs, rhs)
                    decisions.append(cmm.BranchDecision(key, outcome, ctext, st.raw_text))
            continue
        raise md.UnsupportedOpError(f"Unbekannte Nested-VM-Trace-Instruktion @ 0x{st.addr:x}: {st.raw_text}")

    if ret_expr is None:
        raise ValueError(f"{target_name}: Trace endet ohne Top-Level-ret")

    simp_expr, simp_iters = tvd.simplify_vm_expr(ret_expr)
    simp_expr = _simba_polish_md_expr(simp_expr)
    args_map = {i: v & md.MASK64 for i, v in enumerate(args_vals)}
    expected_rax = int(trace.meta["rax_hex"], 16) & md.mask_of(ret_width)
    eval_rax = md.eval_expr(simp_expr, args_map) & md.mask_of(ret_width)

    return tvd.VmPathResult(
        target_func=target_name,
        args_vals=list(args_vals),
        steps=len(trace.steps),
        meta=trace.meta,
        raw_expr=ret_expr,
        simp_expr=simp_expr,
        ret_width=ret_width,
        simplify_iters=simp_iters,
        decisions=decisions,
        vbraddr_decisions=[
            {
                "jcc_va": f"0x{d.key.jcc_addr:x}",
                "cmp_va": f"0x{d.key.cmp_addr:x}",
                "condition": d.key.format_expr(False),
                "outcome": d.outcome,
            }
            for d in decisions
        ],
        raw_tree_nodes=md.tree_node_count(ret_expr),
        raw_dag_nodes=md.dag_node_count(ret_expr),
        simp_tree_nodes=md.tree_node_count(simp_expr),
        simp_dag_nodes=md.dag_node_count(simp_expr),
        expected_rax=expected_rax,
        eval_rax=eval_rax,
        match=(eval_rax == expected_rax),
    )


# ---------------------------------------------------------------------------
# 3. Orchestrierung: IR + SSA-Opt + C11 + QF_BV-SMT2 + Cross-VM-Beweis
# ---------------------------------------------------------------------------

def _md_to_simba_expr(e: md.Expr) -> Optional[simba.Expr]:
    if isinstance(e, md.Const):
        return simba.Const(e.value & ((1 << e.width) - 1))
    if isinstance(e, md.Arg):
        return simba.Var(f"arg{e.index}")
    if isinstance(e, md.Trunc):
        # Nur reine 32-Bit-Truncation eines Arguments transparent durchreichen
        if isinstance(e.x, md.Arg) and e.width == 32:
            return simba.Var(f"arg{e.x.index}")
        return None
    if isinstance(e, md.Not):
        inner = _md_to_simba_expr(e.x)
        return simba.Unary("not", inner) if inner is not None else None
    if isinstance(e, md.BinOp):
        l = _md_to_simba_expr(e.lhs)
        r = _md_to_simba_expr(e.rhs)
        if l is None or r is None:
            return None
        return simba.Binary(e.op, l, r)
    return None


def _simba_to_md_expr(e: simba.Expr, width: int, arg_widths: dict[int, int]) -> md.Expr:
    if isinstance(e, simba.Const):
        return md.Const(width, e.value & ((1 << width) - 1))
    if isinstance(e, simba.Var):
        idx = int(e.name[3:])
        aw = arg_widths.get(idx, width)
        a: md.Expr = md.Arg(aw, idx)
        return a if aw == width else md.Trunc(width, a)
    if isinstance(e, simba.Unary):
        arg = _simba_to_md_expr(e.arg, width, arg_widths)
        if e.op == "not":
            return md.Not(width, arg)
        return md.BinOp(width, "sub", md.Const(width, 0), arg)
    l = _simba_to_md_expr(e.lhs, width, arg_widths)
    r = _simba_to_md_expr(e.rhs, width, arg_widths)
    return md.BinOp(width, e.op, l, r)


def _simba_polish_md_expr(expr: md.Expr) -> md.Expr:
    """Nutzt Wave-14/15-SiMBA (inkl. Subtree-Abstraktion), um innere VM-MBAs ohne Mustertabelle aufzuloesen."""
    arg_widths: dict[int, int] = {}

    def collect_aw(e: md.Expr) -> None:
        if isinstance(e, md.Arg):
            arg_widths[e.index] = e.width
        elif isinstance(e, (md.Not, md.Trunc, md.ZExt)):
            collect_aw(e.x)
        elif isinstance(e, md.BinOp):
            collect_aw(e.lhs)
            collect_aw(e.rhs)

    collect_aw(expr)
    if expr.width != 32:
        return expr
    s_expr = _md_to_simba_expr(expr)
    if s_expr is None:
        return expr

    # Erkenne zueinander komplementaere Bitmasken (c2 == ~c1 mod 2^32) rein algebraisch,
    # damit die Subtree-Abstraktion (_t0, _t1) gemeinsame Masken erkennt (ohne Mustertabelle!).
    consts: set[int] = set()

    def gather_consts(n: simba.Expr) -> None:
        if isinstance(n, simba.Const):
            consts.add(n.value & 0xFFFFFFFF)
        elif isinstance(n, simba.Unary):
            gather_consts(n.arg)
        elif isinstance(n, simba.Binary):
            gather_consts(n.lhs)
            gather_consts(n.rhs)

    gather_consts(s_expr)
    comp_map: dict[int, int] = {}
    for c in sorted(consts):
        nc = (~c) & 0xFFFFFFFF
        if c not in (0, 0xFFFFFFFF) and nc in consts and c not in comp_map and nc not in comp_map:
            # Behalte die Maske mit dem hoeheren MSB bzw. mehr Vorkommen (hier symmetrisch: groessere Konstante)
            hi_c, lo_c = (c, nc) if c > nc else (nc, c)
            comp_map[lo_c] = hi_c

    def rewrite_comp(n: simba.Expr) -> simba.Expr:
        if isinstance(n, simba.Var):
            return n
        if isinstance(n, simba.Const):
            v = n.value & 0xFFFFFFFF
            if v in comp_map:
                return simba.Unary("not", simba.Const(comp_map[v]))
            return n
        if isinstance(n, simba.Unary):
            return simba.Unary(n.op, rewrite_comp(n.arg))
        return simba.Binary(n.op, rewrite_comp(n.lhs), rewrite_comp(n.rhs))

    def try_polish(cand_expr: simba.Expr) -> Optional[md.Expr]:
        # Bei komplementaeren Masken: ersetze jede komplementierte Maske konsistent als Variable
        # im Teilbaum, damit mba_linear_solver auf (arg_i, __m_k) direkt den linearen MBA loest.
        if comp_map:
            mask_vars = {hi_c: f"__m{idx}" for idx, hi_c in enumerate(sorted(set(comp_map.values())))}
            inv_mask_vars = {v: k for k, v in mask_vars.items()}

            def replace_mask(n: simba.Expr) -> simba.Expr:
                if isinstance(n, simba.Var):
                    return n
                if isinstance(n, simba.Const):
                    v = n.value & 0xFFFFFFFF
                    if v in mask_vars:
                        return simba.Var(mask_vars[v])
                    return n
                if isinstance(n, simba.Unary):
                    return simba.Unary(n.op, replace_mask(n.arg))
                return simba.Binary(n.op, replace_mask(n.lhs), replace_mask(n.rhs))

            def restore_mask(n: simba.Expr) -> simba.Expr:
                if isinstance(n, simba.Var) and n.name in inv_mask_vars:
                    return simba.Const(inv_mask_vars[n.name])
                if isinstance(n, (simba.Const, simba.Var)):
                    return n
                if isinstance(n, simba.Unary):
                    return simba.Unary(n.op, restore_mask(n.arg))
                return simba.Binary(n.op, restore_mask(n.lhs), restore_mask(n.rhs))

            def walk_masked(n: simba.Expr) -> simba.Expr:
                if isinstance(n, (simba.Const, simba.Var)):
                    return n
                if isinstance(n, simba.Unary):
                    cur_n: simba.Expr = simba.Unary(n.op, walk_masked(n.arg))
                else:
                    cur_n = simba.Binary(n.op, walk_masked(n.lhs), walk_masked(n.rhs))
                m_vs = simba.collect_vars(cur_n)
                if 1 <= len(m_vs) <= 4 and simba.analyze_syntactic_linearity(cur_n, 32)[0]:
                    s_res = simba.solve_mba(simba.format_expr(cur_n), var_names=m_vs, bits=32)
                    if s_res["status"] == "linear_mba_solved" and s_res["simplified_nodes"] < s_res["raw_nodes"]:
                        return simba.parse_expr(s_res["simplified"])
                return cur_n

            restored = restore_mask(walk_masked(replace_mask(cand_expr)))
            if simba.ast_node_count(restored) < simba.ast_node_count(cand_expr):
                rebuilt = _simba_to_md_expr(restored, 32, arg_widths)
                rebuilt, _ = tvd.simplify_vm_expr(rebuilt)
                return rebuilt

        res = poly_mba.simplify_nested_mba(simba.format_expr(cand_expr), bits=32, verify_samples=2000)
        if res["verified"] and res["simplified_nodes"] < res["raw_nodes"]:
            rebuilt = _simba_to_md_expr(simba.parse_expr(res["simplified"]), 32, arg_widths)
            rebuilt, _ = tvd.simplify_vm_expr(rebuilt)
            return rebuilt
        return None

    # 1) Standard-Durchlauf (loest z. B. bitwise:1 und bitwise:2)
    r_plain = try_polish(s_expr)
    if r_plain is not None and md.tree_node_count(r_plain) < md.tree_node_count(expr):
        return r_plain
    # 2) Durchlauf mit komplementaerer Masken-Normalisierung (c2 == ~c1)
    if comp_map:
        r_comp = try_polish(rewrite_comp(s_expr))
        if r_comp is not None and md.tree_node_count(r_comp) < md.tree_node_count(expr):
            return r_comp
    return expr


def _optimize_ssa_ir(ir_text: str) -> tuple[str, dict[str, Any]]:
    """Wendet ssa_mba_optimizer.py (run_pipeline + SSA-Validation) auf das geliftete IR an."""
    fn_before = ssa_opt.parse_opt_ir(ir_text)
    before_insts = fn_before.inst_count()
    before_blocks = len(fn_before.blocks)
    fn_opt, opt_text, pass_stats = ssa_opt.run_pipeline(ir_text, validate_each=True)
    changed_total = sum(int(st.get("changes", 0)) for st in pass_stats)
    after_insts = fn_opt.inst_count()
    after_blocks = len(fn_opt.blocks)
    return (opt_text if changed_total > 0 else ir_text), {
        "passes": list(ssa_opt.ALL_PASSES),
        "changed_ops": changed_total,
        "before_insts": before_insts,
        "after_insts": after_insts,
        "before_blocks": before_blocks,
        "after_blocks": after_blocks,
        "idempotent": (changed_total == 0 or ssa_opt.run_pipeline(opt_text, validate_each=True)[1] == opt_text),
    }


def _build_cross_vm_smt2(
    title: str,
    vars_decl: list[tuple[str, int]],
    nested_sym: eq.SymNode,
    stack_sym: eq.SymNode,
    reg_sym: eq.SymNode,
    ret_bits: int,
) -> tuple[str, dict[str, Any]]:
    """Erzeugt einen validierten QF_BV-SMT-LIB2-Miter: Nested 2L == Stack 1L == Reg 1L."""
    s_ret = eq.smt_sort(ret_bits)
    lines = [
        f"; {title}",
        "; Beweist: 2-Layer Nested VM (toy_nested_vm_demo.dll) == 1L Stack VM == 1L Reg VM",
        "(set-logic QF_BV)",
        '(set-info :source "re_lab/nested_vm_x64_devirt.py")',
        "(set-info :status unsat)",
        "",
    ]
    for vn, vb in vars_decl:
        lines.append(f"(declare-const {vn} {eq.smt_sort(vb)})")
    lines.append("")
    lines.append(f"(define-fun nested_2l () {s_ret}")
    lines.append(f"  {eq.sym_to_smt2_let(nested_sym)})")
    lines.append(f"(define-fun stack_1l () {s_ret}")
    lines.append(f"  {eq.sym_to_smt2_let(stack_sym)})")
    lines.append(f"(define-fun reg_1l () {s_ret}")
    lines.append(f"  {eq.sym_to_smt2_let(reg_sym)})")
    lines.append("")
    lines.append("(assert (or (not (= nested_2l stack_1l)) (not (= nested_2l reg_1l))))")
    lines.append("(check-sat)")
    text = "\n".join(lines) + "\n"
    return text, eq.validate_smt2(text)


def run_nested_devirt_suite(
    dll_path: Path = DEFAULT_DLL,
    emit_ir: bool = False,
    emit_c: bool = False,
    emit_smt2: bool = False,
) -> dict[str, Any]:
    pe = load_pe64_image(dll_path, target_base=0x200000000)
    emu = env.NestedVmX64Emulator(pe)

    # 1) pure_mix live trace -> layer discovery -> black-box symexec -> IR -> Opt -> C11
    pm_fn, pm_args = PROBE_MIX_INPUTS[0]
    pm_trace = capture_live_trace(emu, pe, pm_fn, pm_args, label="nested_vm_mix")
    pm_layers = detect_vm_layers_blackbox(pm_trace)
    pm_res = symbolic_exec_nested_vm_trace(pm_trace, pe.mem, pm_fn, pm_args)
    pm_raw_ir, _ = tvd._emit_single_path_ir(pm_res, "toy_nested_vm_x64_pure_mix")
    pm_raw_ir = pm_raw_ir.replace("toy_vm_x64_devirt.py", "nested_vm_x64_devirt.py").replace(
        "toy_stack_vm.dll", "toy_nested_vm_demo.dll"
    )
    pm_raw_ir = pm_raw_ir.replace(
        "? VM-Opcodes, 0 ALU-JT-Hits",
        f"outer_disp={pm_layers['outer_dispatch_count']}, inner_disp={pm_layers['inner_dispatch_count']} (black-box)",
    )
    pm_ir, pm_opt = _optimize_ssa_ir(pm_raw_ir)
    pm_ir_fn = ir2c.parse_llvm_ir(pm_ir)
    pm_ir_insts = sum(len(b.phis) + len(b.insts) + 1 for b in pm_ir_fn.blocks.values())
    pm_c, pm_c_stats = ir2c.IrToCDecompiler(pm_ir_fn, inline=True).decompile("re_lab/out/toy_nested_vm_x64_pure_mix.ll")

    # 2) bitwise (3 Pfade) live traces -> layer discovery -> merge -> IR -> Opt -> C11
    bw_results: list[tvd.VmPathResult] = []
    bw_paths: list[cmm.PathInfo] = []
    bw_layer_reports: list[dict[str, Any]] = []
    for flag, bw_args in PROBE_BW_INPUTS:
        tr = capture_live_trace(emu, pe, "nested_vm_bitwise", bw_args, label=f"nested_vm_bitwise:{flag}")
        bw_layer_reports.append({"flag": flag, **detect_vm_layers_blackbox(tr)})
        pr = symbolic_exec_nested_vm_trace(tr, pe.mem, "nested_vm_bitwise", bw_args)
        bw_results.append(pr)
        lay = bw_layer_reports[-1]
        deobf = md.DeobfResult(
            func_name=f"nested_vm_bitwise_f{flag}",
            source_name=f"live:nested_vm_bitwise:{flag}",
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
            cff_iters=lay["outer_dispatch_count"] + lay["inner_dispatch_count"],
            jt_dispatches=lay["outer_dispatch_count"] + lay["inner_dispatch_count"],
        )
        pi = cmm.PathInfo(
            flag=flag,
            label_hint=f"f{flag}",
            args_vals=bw_args,
            metrics=tr.meta,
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
    bw_raw_ir, _ = tvd._emit_merged_ir(tree, "toy_nested_vm_x64_bitwise_merged", "nested_vm_bitwise", bw_results)
    bw_raw_ir = bw_raw_ir.replace("toy_vm_x64_devirt.py", "nested_vm_x64_devirt.py").replace(
        "toy_stack_vm.dll", "toy_nested_vm_demo.dll"
    )
    bw_raw_ir = bw_raw_ir.replace("vbraddr Guard", "Nested-VM Guard")
    bw_ir, bw_opt = _optimize_ssa_ir(bw_raw_ir)
    bw_ir_fn = ir2c.parse_llvm_ir(bw_ir)
    bw_ir_insts = sum(len(b.phis) + len(b.insts) + 1 for b in bw_ir_fn.blocks.values())
    bw_c, bw_c_stats = ir2c.IrToCDecompiler(bw_ir_fn, inline=True).decompile(
        "re_lab/out/toy_nested_vm_x64_bitwise_merged.ll"
    )

    pm_ll_path = OUT_DIR / "toy_nested_vm_x64_pure_mix.ll"
    pm_c_path = OUT_DIR / "toy_nested_vm_x64_pure_mix.c"
    bw_ll_path = OUT_DIR / "toy_nested_vm_x64_bitwise_merged.ll"
    bw_c_path = OUT_DIR / "toy_nested_vm_x64_bitwise_merged.c"

    if emit_ir:
        OUT_DIR.mkdir(parents=True, exist_ok=True)
        pm_ll_path.write_text(pm_ir, encoding="utf-8")
        bw_ll_path.write_text(bw_ir, encoding="utf-8")
    if emit_c:
        OUT_DIR.mkdir(parents=True, exist_ok=True)
        pm_c_path.write_text(pm_c, encoding="utf-8")
        bw_c_path.write_text(bw_c, encoding="utf-8")

    # 3) Optionale Pruefung auf versteckte Magic-Multiplier (aus magic_div_and_const_pass.py)
    magic_findings = 0
    if pm_ll_path.exists() and bw_ll_path.exists():
        magic_findings = (
            mdiv.recover_magic_in_ll_file(pm_ll_path)["finding_count"]
            + mdiv.recover_magic_in_ll_file(bw_ll_path)["finding_count"]
        )

    # 4) Formale Cross-VM-Aequivalenz (Nested 2L == Stack 1L == Reg 1L) + QF_BV SMT2
    stk_pm_fn = ir2c.parse_llvm_ir((OUT_DIR / "toy_vm_x64_pure_mix.ll").read_text(encoding="utf-8"))
    stk_bw_fn = ir2c.parse_llvm_ir((OUT_DIR / "toy_vm_x64_bitwise_merged.ll").read_text(encoding="utf-8"))
    reg_pm_fn = ir2c.parse_llvm_ir((OUT_DIR / "toy_reg_vm_x64_pure_mix.ll").read_text(encoding="utf-8"))
    reg_bw_fn = ir2c.parse_llvm_ir((OUT_DIR / "toy_reg_vm_x64_bitwise_merged.ll").read_text(encoding="utf-8"))

    pm_sym_n = eq.ir_func_to_sym(pm_ir_fn)
    pm_sym_s = eq.ir_func_to_sym(stk_pm_fn)
    pm_sym_r = eq.ir_func_to_sym(reg_pm_fn)

    bw_sym_n = eq.ir_func_to_sym(bw_ir_fn)
    bw_sym_s = eq.ir_func_to_sym(stk_bw_fn)
    bw_sym_r = eq.ir_func_to_sym(reg_bw_fn)

    pm_smt, pm_smt_chk = _build_cross_vm_smt2(
        "nested_vm_pure_mix_equiv",
        [("arg0", 64)],
        pm_sym_n,
        pm_sym_s,
        pm_sym_r,
        32,
    )
    bw_smt, bw_smt_chk = _build_cross_vm_smt2(
        "nested_vm_bitwise_merged_equiv",
        [("arg0", 64), ("arg1", 64), ("arg2", 64)],
        bw_sym_n,
        bw_sym_s,
        bw_sym_r,
        32,
    )
    pm_smt_path = PROOFS_DIR / "nested_vm_pure_mix_equiv.smt2"
    bw_smt_path = PROOFS_DIR / "nested_vm_bitwise_merged_equiv.smt2"
    if emit_smt2:
        PROOFS_DIR.mkdir(parents=True, exist_ok=True)
        pm_smt_path.write_text(pm_smt, encoding="utf-8")
        bw_smt_path.write_text(bw_smt, encoding="utf-8")

    bw_total_x64 = sum(r.steps for r in bw_results)
    total_x64 = pm_res.steps + bw_total_x64
    total_ir = pm_ir_insts + bw_ir_insts
    pm_c_lines = pm_c_stats["c_body_lines"]
    bw_c_lines = bw_c_stats["c_body_lines"]
    total_c_body = pm_c_lines + bw_c_lines

    return {
        "schema": "re_lab.nested_vm_x64_devirt.v1",
        "dll": dll_path.name,
        "black_box": True,
        "pure_mix": {
            "x64_steps": pm_res.steps,
            "raw_tree_nodes": pm_res.raw_tree_nodes,
            "simp_tree_nodes": pm_res.simp_tree_nodes,
            "ir_insts": pm_ir_insts,
            "ir_blocks": len(pm_ir_fn.blocks),
            "c_body_lines": pm_c_lines,
            "x64_to_ir_reduction_pct": round(100.0 * (pm_res.steps - pm_ir_insts) / pm_res.steps, 2),
            "simp_expr": str(pm_res.simp_expr),
            "match_live_rax": pm_res.match,
            "ssa_opt": pm_opt,
            "layers": pm_layers,
            "eq_stack_1l_ast": (pm_sym_n == pm_sym_s),
            "eq_reg_1l_ast": (pm_sym_n == pm_sym_r),
            "smt2_valid": pm_smt_chk["valid"],
            "ir_path": str(pm_ll_path) if emit_ir else None,
            "c_path": str(pm_c_path) if emit_c else None,
            "smt2_path": str(pm_smt_path) if emit_smt2 else None,
        },
        "bitwise_merged": {
            "x64_steps_per_flag": {str(r.args_vals[2]): r.steps for r in bw_results},
            "x64_steps_total": bw_total_x64,
            "ir_insts": bw_ir_insts,
            "ir_blocks": len(bw_ir_fn.blocks),
            "c_body_lines": bw_c_lines,
            "x64_to_ir_reduction_pct": round(100.0 * (bw_total_x64 - bw_ir_insts) / bw_total_x64, 2),
            "branches": [
                {
                    "flag": r.args_vals[2],
                    "x64_steps": r.steps,
                    "raw_tree_nodes": r.raw_tree_nodes,
                    "simp_expr": str(r.simp_expr),
                    "match_live_rax": r.match,
                    "guards": r.vbraddr_decisions,
                }
                for r in bw_results
            ],
            "ssa_opt": bw_opt,
            "layers_per_flag": bw_layer_reports,
            "eq_stack_1l_ast": (bw_sym_n == bw_sym_s),
            "eq_reg_1l_ast": (bw_sym_n == bw_sym_r),
            "smt2_valid": bw_smt_chk["valid"],
            "ir_path": str(bw_ll_path) if emit_ir else None,
            "c_path": str(bw_c_path) if emit_c else None,
            "smt2_path": str(bw_smt_path) if emit_smt2 else None,
        },
        "magic_div_findings": magic_findings,
        "summary": {
            "total_x64_steps": total_x64,
            "total_ir_insts": total_ir,
            "total_c_body_lines": total_c_body,
            "overall_x64_to_ir_reduction_pct": round(100.0 * (total_x64 - total_ir) / total_x64, 2),
            "all_matches": pm_res.match and all(r.match for r in bw_results),
            "all_two_layers_detected": pm_layers["detected_two_vm_layers"] and all(
                l["detected_two_vm_layers"] for l in bw_layer_reports
            ),
            "all_cross_vm_ast_equiv": (
                pm_sym_n == pm_sym_s and pm_sym_n == pm_sym_r
                and bw_sym_n == bw_sym_s and bw_sym_n == bw_sym_r
            ),
            "all_smt2_valid": pm_smt_chk["valid"] and bw_smt_chk["valid"],
        },
    }


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Black-box 2-layer nested VM devirtualizer.")
    ap.add_argument("--dll", type=Path, default=DEFAULT_DLL)
    ap.add_argument("--emit-ir", action="store_true", help="Schreibt re_lab/out/toy_nested_vm_x64_*.ll")
    ap.add_argument("--emit-c", action="store_true", help="Schreibt re_lab/out/toy_nested_vm_x64_*.c")
    ap.add_argument("--emit-smt2", action="store_true", help="Schreibt re_lab/out/proofs/nested_vm_*_equiv.smt2")
    ap.add_argument("--json", action="store_true", help="Ausgabe als JSON")
    args = ap.parse_args(argv)

    rep = run_nested_devirt_suite(
        dll_path=args.dll,
        emit_ir=args.emit_ir,
        emit_c=args.emit_c,
        emit_smt2=args.emit_smt2,
    )
    if args.json:
        print(json.dumps(rep, indent=2, ensure_ascii=False))
    else:
        s = rep["summary"]
        pm = rep["pure_mix"]
        bw = rep["bitwise_merged"]
        print(f"=== Black-Box 2-Layer Nested VM Devirtualizer ({rep['dll']}) ===")
        print(
            f"  pure_mix      : {pm['x64_steps']} x64 -> {pm['ir_insts']} IR -> {pm['c_body_lines']} C L "
            f"(-{pm['x64_to_ir_reduction_pct']:.2f}%) | {pm['simp_expr']} | "
            f"2L={pm['layers']['detected_two_vm_layers']} eq1L=({pm['eq_stack_1l_ast']},{pm['eq_reg_1l_ast']})"
        )
        print(
            f"  bitwise_merged: {bw['x64_steps_total']} x64 -> {bw['ir_insts']} IR ({bw['ir_blocks']} blk) -> "
            f"{bw['c_body_lines']} C L (-{bw['x64_to_ir_reduction_pct']:.2f}%) | "
            f"eq1L=({bw['eq_stack_1l_ast']},{bw['eq_reg_1l_ast']})"
        )
        print(
            f"  GESAMT        : {s['total_x64_steps']} x64 -> {s['total_ir_insts']} IR -> {s['total_c_body_lines']} C L "
            f"(-{s['overall_x64_to_ir_reduction_pct']:.2f}%) | all_equiv={s['all_cross_vm_ast_equiv']} smt2={s['all_smt2_valid']}"
        )
    return 0 if rep["summary"]["all_matches"] and rep["summary"]["all_cross_vm_ast_equiv"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
