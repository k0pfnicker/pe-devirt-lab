#!/usr/bin/env python3
"""Echte Black-Box-Devirtualisierung der Register-VM (native x86-64-Traces -> SSA LLVM IR).

Verarbeitet AUSSCHLIESSLICH die 4 gespeicherten, vollstaendigen nativen x86-64-
`r:`/`i:`-Traces aus `re_lab/traces/toy_reg_vm_x64_*.trace` (758/326/431/437 Schritte).
Liest WEDER Quellcode noch Header noch Bytecode-Export-Funktionen!

Wiederverwendete Module (alle read-only importiert):
  - toy_vm_x64_devirt.py  (ByteSymMem, SymCond, simplify_vm_expr, IR-Emitter)
  - mba_trace_deobf.py    (parse_trace_file, Expr, eval_expr, tree/dag counts)
  - cff_multi_trace_merge.py (GuardKey, BranchDecision, PathInfo, build_decision_tree)
  - equiv_checker_smt2.py (ir_func_to_sym fuer strukturellen AST-Normalform-Beweis)
  - ir_to_c_decompiler.py (parse_llvm_ir, IrToCDecompiler fuer --emit-c)
  - win_pe_emu_harness.py (konkretes .rdata PE-Image fuer den Interpreter-Lauf)

Standard-Ausgaben (keine neuen .c-Dateien in re_lab/out/):
  - re_lab/out/toy_reg_vm_x64_pure_mix.ll
  - re_lab/out/toy_reg_vm_x64_bitwise_merged.ll
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any, Optional

LAB_DIR = Path(__file__).resolve().parent
TRACES_DIR = LAB_DIR / "traces"
OUT_DIR = LAB_DIR / "out"
DEFAULT_DLL = LAB_DIR / "toy_reg_vm.dll"

if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

import cff_multi_trace_merge as cmm  # noqa: E402
import equiv_checker_smt2 as eq  # noqa: E402
import ir_to_c_decompiler as ir2c  # noqa: E402
import mba_trace_deobf as md  # noqa: E402
import toy_vm_x64_devirt as tvd  # noqa: E402
from win_pe_emu_harness import load_pe64_image  # noqa: E402


# ---------------------------------------------------------------------------
# 1. Generischer symbolischer x64-Executor (mit cmova + direktem cmp/Jcc-Guard)
# ---------------------------------------------------------------------------

def _eval_cmova_taken(rflags: int) -> bool:
    cf = bool(rflags & 1)
    zf = bool((rflags >> 6) & 1)
    return (not cf) and (not zf)


def symbolic_exec_reg_vm_trace(
    trace: md.ParsedTrace,
    pe_mem,
    target_name: str,
    args_vals: list[int],
) -> tvd.VmPathResult:
    """Fuehrt einen nativen x64-Register-VM-Trace rein black-box symbolisch aus."""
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
                raise md.UnsupportedOpError(f"Nicht-konstantes movsxd: {st.raw_text}")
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
                raise md.UnsupportedOpError(f"Symbolische Rotate-Weite: {st.raw_text} (rv_s={rv_s})")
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
            if cond_taken:
                sv, _ = resolve_op_read(ops[1], st.rb, md.REG_MAP[ops[0]][1])
                resolve_op_write(ops[0], st.rb, sv)
            continue
        if mn in ("je", "jne", "ja", "jae", "jb", "jbe"):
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
        raise md.UnsupportedOpError(f"Unbekannte Reg-VM-Trace-Instruktion @ 0x{st.addr:x}: {st.raw_text}")

    if ret_expr is None:
        raise ValueError(f"{target_name}: Trace endet ohne Top-Level-ret")

    simp_expr, simp_iters = tvd.simplify_vm_expr(ret_expr)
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
# 2. Orchestrierung: 4 gespeicherte Traces -> 2 .ll + Cross-VM-Beweis
# ---------------------------------------------------------------------------

def run_reg_devirt_suite(
    dll_path: Path = DEFAULT_DLL,
    write_outputs: bool = True,
) -> dict[str, Any]:
    pe = load_pe64_image(dll_path, target_base=0x200000000)

    # 1) pure_mix (aus gespeichertem Trace, 758 Schritte)
    pm_tr = md.parse_trace_file(TRACES_DIR / "toy_reg_vm_x64_pure_mix.trace")
    pm_res = symbolic_exec_reg_vm_trace(pm_tr, pe.mem, "reg_vm_pure_mix", [0x12345678])
    pm_ir, pm_ir_insts = tvd._emit_single_path_ir(pm_res, "toy_reg_vm_x64_pure_mix")
    pm_ir = pm_ir.replace("toy_vm_x64_devirt.py", "reg_vm_x64_devirt.py").replace("toy_stack_vm.dll", "toy_reg_vm.dll")
    pm_ir = pm_ir.replace("? VM-Opcodes, 0 ALU-JT-Hits", f"{pm_res.meta.get('t_reg_vm_ops', '?')} Reg-VM-Opcodes, {pm_res.meta.get('reg_jt_total_hits', 0)} Reg-JT-Hits")
    pm_ll_path = OUT_DIR / "toy_reg_vm_x64_pure_mix.ll"
    pm_c, pm_c_stats = ir2c.IrToCDecompiler(ir2c.parse_llvm_ir(pm_ir), inline=True).decompile("re_lab/out/toy_reg_vm_x64_pure_mix.ll")

    # 2) bitwise (alle 3 gespeicherten Traces: 326 + 431 + 437 = 1.194 Schritte)
    bw_results: list[tvd.VmPathResult] = []
    bw_paths: list[cmm.PathInfo] = []
    for flag, fname in (
        (0, "toy_reg_vm_x64_bitwise_f0.trace"),
        (1, "toy_reg_vm_x64_bitwise_f1.trace"),
        (2, "toy_reg_vm_x64_bitwise_f2.trace"),
    ):
        tr = md.parse_trace_file(TRACES_DIR / fname)
        args_vals = [0xF0F0AA55, 0x0FF055AA, flag]
        pr = symbolic_exec_reg_vm_trace(tr, pe.mem, "reg_vm_bitwise_func", args_vals)
        bw_results.append(pr)
        deobf = md.DeobfResult(
            func_name=f"reg_vm_bitwise_f{flag}",
            source_name=f"trace:{fname}",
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
            cff_iters=tr.meta.get("reg_jt_total_hits", 0),
            jt_dispatches=tr.meta.get("reg_jt_total_hits", 0),
        )
        pi = cmm.PathInfo(
            flag=flag,
            label_hint=f"f{flag}",
            args_vals=args_vals,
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
    bw_ir, bw_ir_insts = tvd._emit_merged_ir(tree, "toy_reg_vm_x64_bitwise_merged", "reg_vm_bitwise_func", bw_results)
    bw_ir = bw_ir.replace("toy_vm_x64_devirt.py", "reg_vm_x64_devirt.py").replace("toy_stack_vm.dll", "toy_reg_vm.dll")
    bw_ir = bw_ir.replace("vbraddr Guard", "Reg-VM Guard")
    bw_ll_path = OUT_DIR / "toy_reg_vm_x64_bitwise_merged.ll"
    bw_c, bw_c_stats = ir2c.IrToCDecompiler(ir2c.parse_llvm_ir(bw_ir), inline=True).decompile("re_lab/out/toy_reg_vm_x64_bitwise_merged.ll")

    if write_outputs:
        OUT_DIR.mkdir(parents=True, exist_ok=True)
        pm_ll_path.write_text(pm_ir, encoding="utf-8")
        bw_ll_path.write_text(bw_ir, encoding="utf-8")

    # 3) Formale Cross-VM-Aequivalenz via equiv_checker_smt2.py (Register-VM == Stack-VM!)
    stack_pm_fn = ir2c.parse_llvm_ir((OUT_DIR / "toy_vm_x64_pure_mix.ll").read_text(encoding="utf-8"))
    stack_bw_fn = ir2c.parse_llvm_ir((OUT_DIR / "toy_vm_x64_bitwise_merged.ll").read_text(encoding="utf-8"))
    reg_pm_fn = ir2c.parse_llvm_ir(pm_ir)
    reg_bw_fn = ir2c.parse_llvm_ir(bw_ir)

    pm_sym_reg = eq.ir_func_to_sym(reg_pm_fn)
    pm_sym_stk = eq.ir_func_to_sym(stack_pm_fn)
    bw_sym_reg = eq.ir_func_to_sym(reg_bw_fn)
    bw_sym_stk = eq.ir_func_to_sym(stack_bw_fn)

    cross_vm_equiv = {
        "pure_mix_reg_eq_stack_ast": (pm_sym_reg == pm_sym_stk),
        "bitwise_merged_reg_eq_stack_ast": (bw_sym_reg == bw_sym_stk),
    }

    bw_total_steps = sum(r.steps for r in bw_results)
    guards_recovered: list[dict] = []

    def walk_g(node: cmm.CfgNode) -> None:
        if isinstance(node, cmm.CfgBranch):
            guards_recovered.append(
                {
                    "jcc_addr": f"0x{node.key.jcc_addr:x}",
                    "cmp_addr": f"0x{node.key.cmp_addr:x}",
                    "condition": node.key.format_expr(False),
                }
            )
            walk_g(node.true_branch)
            walk_g(node.false_branch)

    walk_g(tree)

    return {
        "pure_mix": {
            "function": "toy_reg_vm_x64_pure_mix",
            "steps_x64": pm_res.steps,
            "t_reg_vm_ops": pm_res.meta.get("t_reg_vm_ops"),
            "reg_jt_hits": pm_res.meta.get("reg_jt_total_hits"),
            "raw_tree_nodes": pm_res.raw_tree_nodes,
            "raw_dag_nodes": pm_res.raw_dag_nodes,
            "simp_tree_nodes": pm_res.simp_tree_nodes,
            "simp_dag_nodes": pm_res.simp_dag_nodes,
            "simplify_iters": pm_res.simplify_iters,
            "simplified_expr": str(pm_res.simp_expr),
            "ir_insts": pm_ir_insts,
            "c_body_lines": pm_c_stats["c_body_lines"],
            "reduction_x64_to_ir_pct": round((1.0 - pm_ir_insts / pm_res.steps) * 100.0, 2),
            "expected_rax": f"0x{pm_res.expected_rax:x}",
            "eval_rax": f"0x{pm_res.eval_rax:x}",
            "match": pm_res.match,
            "output_ll": str(pm_ll_path) if write_outputs else None,
            "ir_text": pm_ir,
            "c_text": pm_c,
        },
        "bitwise_merged": {
            "function": "toy_reg_vm_x64_bitwise_merged",
            "total_steps_x64": bw_total_steps,
            "total_t_reg_vm_ops": sum(r.meta.get("t_reg_vm_ops", 0) for r in bw_results),
            "total_reg_jt_hits": sum(r.meta.get("reg_jt_total_hits", 0) for r in bw_results),
            "total_raw_tree_nodes": sum(r.raw_tree_nodes for r in bw_results),
            "total_raw_dag_nodes": sum(r.raw_dag_nodes for r in bw_results),
            "total_simp_tree_nodes": sum(r.simp_tree_nodes for r in bw_results),
            "total_simp_dag_nodes": sum(r.simp_dag_nodes for r in bw_results),
            "ir_insts": bw_ir_insts,
            "c_body_lines": bw_c_stats["c_body_lines"],
            "reduction_x64_to_ir_pct": round((1.0 - bw_ir_insts / bw_total_steps) * 100.0, 2),
            "guards_recovered": guards_recovered,
            "all_match": all(r.match for r in bw_results),
            "paths": [
                {
                    "flag": r.args_vals[2],
                    "steps_x64": r.steps,
                    "t_reg_vm_ops": r.meta.get("t_reg_vm_ops"),
                    "reg_jt_hits": r.meta.get("reg_jt_total_hits"),
                    "raw_tree_nodes": r.raw_tree_nodes,
                    "raw_dag_nodes": r.raw_dag_nodes,
                    "simp_tree_nodes": r.simp_tree_nodes,
                    "simp_dag_nodes": r.simp_dag_nodes,
                    "simplify_iters": r.simplify_iters,
                    "simplified_expr": str(r.simp_expr),
                    "guards": r.vbraddr_decisions,
                    "expected_rax": f"0x{r.expected_rax:x}",
                    "eval_rax": f"0x{r.eval_rax:x}",
                    "match": r.match,
                }
                for r in bw_results
            ],
            "output_ll": str(bw_ll_path) if write_outputs else None,
            "ir_text": bw_ir,
            "c_text": bw_c,
        },
        "cross_vm_equiv": cross_vm_equiv,
    }


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Black-Box Register-VM x64-Traces -> SSA LLVM IR")
    ap.add_argument("--dll", type=Path, default=DEFAULT_DLL)
    ap.add_argument("--emit-c", action="store_true")
    ap.add_argument("--target", choices=("all", "pure_mix", "bitwise"), default="all")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--no-write", action="store_true")
    args = ap.parse_args(argv)

    write = (not args.no_write) and (not args.emit_c) and (not args.json)
    suite = run_reg_devirt_suite(dll_path=args.dll, write_outputs=write)
    if args.json:
        clean = {
            "pure_mix": {k: v for k, v in suite["pure_mix"].items() if k not in ("ir_text", "c_text")},
            "bitwise_merged": {k: v for k, v in suite["bitwise_merged"].items() if k not in ("ir_text", "c_text")},
            "cross_vm_equiv": suite["cross_vm_equiv"],
        }
        print(json.dumps(clean, indent=2, ensure_ascii=False))
    elif args.emit_c:
        if args.target in ("all", "pure_mix"):
            print(suite["pure_mix"]["c_text"], end="")
        if args.target in ("all", "bitwise"):
            print(suite["bitwise_merged"]["c_text"], end="")
    else:
        pm = suite["pure_mix"]
        bw = suite["bitwise_merged"]
        print(
            f"[+] {pm['function']}: T'_x64={pm['steps_x64']} -> AST {pm['raw_tree_nodes']}->{pm['simp_tree_nodes']} "
            f"(DAG {pm['raw_dag_nodes']}->{pm['simp_dag_nodes']}) -> IR={pm['ir_insts']} (-{pm['reduction_x64_to_ir_pct']}%) | "
            f"eq_stack={suite['cross_vm_equiv']['pure_mix_reg_eq_stack_ast']} | match={pm['match']}"
        )
        print(
            f"[+] {bw['function']}: T'_x64={bw['total_steps_x64']} -> AST {bw['total_raw_tree_nodes']}->{bw['total_simp_tree_nodes']} "
            f"(DAG {bw['total_raw_dag_nodes']}->{bw['total_simp_dag_nodes']}) -> IR={bw['ir_insts']} (-{bw['reduction_x64_to_ir_pct']}%) | "
            f"guards={len(bw['guards_recovered'])} | eq_stack={suite['cross_vm_equiv']['bitwise_merged_reg_eq_stack_ast']} | match={bw['all_match']}"
        )
    ok = (
        suite["pure_mix"]["match"]
        and suite["bitwise_merged"]["all_match"]
        and all(suite["cross_vm_equiv"].values())
    )
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
