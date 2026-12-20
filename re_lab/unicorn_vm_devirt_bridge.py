#!/usr/bin/env python3
"""End-to-End Unicorn-2 VM-Devirtualisierungs- & Z3-Verifikations-Bridge (Welle 26).

Verkettet strikt black-box alle Analyse-, Lifting-, Optimierungs- und
Verifikationsstufen fuer unsere 3 eigenen VM-DLLs (`toy_stack_vm.dll`,
`toy_reg_vm.dll`, `toy_nested_vm_demo.dll`; `pure_mix` & `bitwise` = 6 Funktionen):
  1. Auto-Architektur-Erkennung & Bytecode-Dump via `auto_vm_dumper_and_disasm.py`,
  2. Schnelles `UC_HOOK_CODE` + Capstone-5 `r:/i:`-Tracing in Unicorn 2.1.4
     (inkl. Schrittzahl-Paritaet `0` Divergenz & Wall-Time vs. Pure-Python),
  3. Einspeisen der Unicorn-Traces in die bestehenden Black-Box-Devirtualizer
     (`toy_vm_x64_devirt.py`, `reg_vm_x64_devirt.py`, `nested_vm_x64_devirt.py`),
  4. SSA-MBA-Fixpunkt-Optimierung (`ssa_mba_optimizer.py`) -> C11-Dekompilation
     (`ir_to_c_decompiler.py`) -> `gcc -std=c11 -Wall -Wextra -Werror -Wpedantic`
     samt Paritaet gegen Python-Orakel UND live Unicorn-2-DLL-Ausfuehrung,
  5. Echtes Z3 `QF_BV` `unsat` (frischer `z3.Context()` je `.smt2`-Miter) und
     3-Wege-kanonische AST-Aequivalenz (`stack == reg == nested`).

Standardmaessig laufen alle Zwischenartefakte im `TemporaryDirectory` (optional
`--out-dir <dir>`); **`re_lab/out/`**, alle Altmodule, DLLs und `.venv/` bleiben
rein lesend. Delegiert unter System-`python3` automatisch an `.venv/bin/python -B`
(abschaltbar per `--no-venv`).
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import time
from typing import Any, Optional

LAB_DIR = Path(__file__).resolve().parent
ROOT_DIR = LAB_DIR.parent
VENV_PYTHON = ROOT_DIR / ".venv" / "bin" / "python"
OUT_DIR_READONLY = LAB_DIR / "out"

if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

try:
    import capstone  # type: ignore
    import unicorn  # type: ignore
    import z3  # type: ignore

    BACKEND_AVAILABLE = True
except ImportError:
    capstone = None  # type: ignore
    unicorn = None  # type: ignore
    z3 = None  # type: ignore
    BACKEND_AVAILABLE = False

import auto_vm_dumper_and_disasm as avd  # noqa: E402
import cff_multi_trace_merge as cmm  # noqa: E402
import devirt_pipeline as dp  # noqa: E402
import equiv_checker_smt2 as eq  # noqa: E402
import ir_to_c_decompiler as ir2c  # noqa: E402
import mba_trace_deobf as md  # noqa: E402
import nested_vm_x64_devirt as nvd  # noqa: E402
import reg_vm_x64_devirt as rvd  # noqa: E402
import ssa_mba_optimizer as ssa_opt  # noqa: E402
import toy_vm_x64_devirt as tvd  # noqa: E402
import unicorn_capstone_backend as ucb  # noqa: E402
from win_pe_emu_harness import LoadedPE64, load_pe64_image  # noqa: E402

LOAD_BASE = ucb.LOAD_BASE
VM_TARGETS = ("stack-vm", "reg-vm", "nested-vm")
MIX_INPUT = [0x12345678]
BW_INPUTS = (
    (0, [0xF0F0AA55, 0x0FF055AA, 0]),
    (1, [0xF0F0AA55, 0x0FF055AA, 1]),
    (2, [0xF0F0AA55, 0x0FF055AA, 2]),
)
EXPECTED_ARCH = {
    "stack-vm": "STACK_VM_1B",
    "reg-vm": "REG_VM_4B",
    "nested-vm": "NESTED_2L_REG_STACK",
}
VM_CONFIGS: dict[str, dict[str, Any]] = {
    "stack-vm": {
        "dll": LAB_DIR / "toy_stack_vm.dll",
        "mix_export": "vm_pure_mix",
        "bw_export": "vm_bitwise_func",
        "mix_func": "uc_stack_vm_pure_mix",
        "bw_func": "uc_stack_vm_bitwise_merged",
    },
    "reg-vm": {
        "dll": LAB_DIR / "toy_reg_vm.dll",
        "mix_export": "reg_vm_pure_mix",
        "bw_export": "reg_vm_bitwise_func",
        "mix_func": "uc_reg_vm_pure_mix",
        "bw_func": "uc_reg_vm_bitwise_merged",
    },
    "nested-vm": {
        "dll": LAB_DIR / "toy_nested_vm_demo.dll",
        "mix_export": "nested_vm_mix",
        "bw_export": "nested_vm_bitwise",
        "mix_func": "uc_nested_vm_pure_mix",
        "bw_func": "uc_nested_vm_bitwise_merged",
    },
}


def find_backend_python() -> Optional[Path]:
    """Gibt den Interpreter mit Unicorn, Capstone und Z3 zurueck."""
    if BACKEND_AVAILABLE:
        return Path(sys.executable)
    if VENV_PYTHON.is_file():
        return VENV_PYTHON
    return None


def _capture_unicorn_trace(
    pe: LoadedPE64,
    export_name: str,
    args_vals: list[int],
    label: str,
    max_steps: int = 50000,
) -> tuple[md.ParsedTrace, dict[str, Any], str, float]:
    """Zeichnet einen `r:/i:`-kompatiblen Trace via Unicorn 2 (`UC_HOOK_CODE`) + Capstone 5 auf."""
    mu = ucb.map_loaded_pe_to_unicorn(pe)
    rmap = ucb._uc_reg_map()
    ucb._reset_uc_state(mu, pe, args_vals, rmap)
    md_cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    raw_steps: list[tuple[str, int, int, str, str]] = []
    steps = 0

    def hook_code(uc: Any, address: int, size: int, _user: Any) -> None:
        """Speichert Register-Vorzustand und Capstone-5-Instruktion fuer das `r:/i:`-Format."""
        nonlocal steps
        steps += 1
        code = bytes(uc.mem_read(address, max(1, min(size, 15))))
        insns = list(md_cs.disasm(code, address, count=1))
        r_parts = [f"{rn}=0x{uc.reg_read(rmap[rn]):x}" for rn in ucb.REG_ORDER]
        r_parts.append(f"rip=0x{address:x}")
        r_parts.append(f"rflags=0x{uc.reg_read(rmap['rflags']):08x}")
        r_line = "r:" + " ".join(r_parts)
        if insns:
            ins = insns[0]
            mn = ins.mnemonic.lower()
            mn_ops = f"{ins.mnemonic} {ins.op_str}".strip()
            raw_steps.append((r_line, address, len(ins.bytes), ins.bytes.hex(), mn + "\t" + mn_ops))
        else:
            raw_steps.append((r_line, address, len(code), code.hex(), "db\tdb"))

    h_code = mu.hook_add(unicorn.UC_HOOK_CODE, hook_code)
    t0 = time.perf_counter()
    mu.emu_start(pe.exports[export_name], pe.ret_sentinel, count=max_steps)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    mu.hook_del(h_code)

    final_rip = mu.reg_read(rmap["rip"])
    body_lines: list[str] = []
    for idx, (r_line, addr, ilen, hex_b, packed_mn) in enumerate(raw_steps):
        mn, mn_ops = packed_mn.split("\t", 1)
        note = ""
        if mn.startswith("j") and mn != "jmp":
            next_va = raw_steps[idx + 1][1] if idx + 1 < len(raw_steps) else final_rip
            taken = 1 if next_va != addr + ilen else 0
            note = f" ; taken={taken}"
        body_lines.append(r_line)
        body_lines.append(f"i:0x{addr:x} {ilen} {hex_b} {mn_ops}{note}")

    r_fin = [f"{rn}=0x{mu.reg_read(rmap[rn]):x}" for rn in ucb.REG_ORDER]
    r_fin.append(f"rip=0x{mu.reg_read(rmap['rip']):x}")
    r_fin.append(f"rflags=0x{mu.reg_read(rmap['rflags']):08x}")
    rax_u32 = mu.reg_read(rmap["rax"]) & 0xFFFFFFFF
    meta = {
        "fn": export_name,
        "label": label,
        "args": [hex(a & 0xFFFFFFFF) for a in args_vals],
        "steps": steps,
        "rax_hex": hex(rax_u32),
    }
    trace_text = (
        "# re_lab unicorn_vm_devirt_bridge trace (r:/i:)\n"
        + "# META_JSON: "
        + json.dumps(meta, separators=(",", ":"))
        + "\n"
        + "\n".join(body_lines)
        + "\nr:"
        + " ".join(r_fin)
        + "\n"
    )
    parsed = md.parse_trace_text(trace_text, source_name=label)
    return parsed, meta, trace_text, elapsed_ms


def _capture_stdlib_steps_and_time(
    target: str,
    pe: LoadedPE64,
    export_name: str,
    args_vals: list[int],
    label: str,
) -> tuple[int, float]:
    """Misst die reine Pure-Python-Trace-Aufnahme fuer Paritaets- und Laufzeitvergleich."""
    if target == "stack-vm":
        from emu_toy_vm_x64 import ToyVmX64Emulator

        emu = ToyVmX64Emulator(pe)
        t0 = time.perf_counter()
        res = emu.run_vm(export_name, args_vals, record_trace=True, max_steps=50000)
        dt_ms = (time.perf_counter() - t0) * 1000.0
        return int(res["meta"]["t_x64_steps"]), dt_ms
    if target == "reg-vm":
        from emu_toy_reg_vm_x64 import ToyRegVmX64Emulator

        emu = ToyRegVmX64Emulator(pe)
        t0 = time.perf_counter()
        res = emu.run_reg_vm(export_name, args_vals, record_trace=True, max_steps=50000)
        dt_ms = (time.perf_counter() - t0) * 1000.0
        return int(res["meta"]["t_x64_reg_steps"]), dt_ms
    from emu_nested_vm import NestedVmX64Emulator

    emu = NestedVmX64Emulator(pe)
    t0 = time.perf_counter()
    tr = nvd.capture_live_trace(emu, pe, export_name, args_vals, label=label, max_steps=50000)
    dt_ms = (time.perf_counter() - t0) * 1000.0
    return len(tr.steps), dt_ms


def _sym_exec_for_target(
    target: str,
    trace: md.ParsedTrace,
    meta: dict[str, Any],
    pe: LoadedPE64,
    export_name: str,
    args_vals: list[int],
) -> tvd.VmPathResult:
    """Leitet einen Unicorn-Trace in den passenden bestehenden Black-Box-Devirtualizer weiter."""
    if target == "stack-vm":
        return tvd.symbolic_exec_x64_vm_trace(trace, meta, pe.mem, export_name, args_vals)
    if target == "reg-vm":
        return rvd.symbolic_exec_reg_vm_trace(trace, pe.mem, export_name, args_vals)
    return nvd.symbolic_exec_nested_vm_trace(trace, pe.mem, export_name, args_vals)


def _verify_smt2_with_z3(smt_text: str) -> dict[str, Any]:
    """Prueft einen `.smt2`-Miter mit frischem `z3.Context()` auf echtes `QF_BV` `unsat`."""
    ctx = z3.Context()
    solver = z3.Solver(ctx=ctx)
    solver.set("timeout", 5000)
    solver.from_string(smt_text)
    t0 = time.perf_counter()
    check_res = solver.check()
    dt_ms = (time.perf_counter() - t0) * 1000.0
    return {
        "result": str(check_res),
        "unsat": (check_res == z3.unsat),
        "z3_ms": round(dt_ms, 2),
    }


def _check_live_dll_with_unicorn(
    pe: LoadedPE64,
    export_name: str,
    vectors: list[list[int]],
    c_bin: Path,
    kind: str,
) -> dict[str, Any]:
    """Vergleicht die kompilierte C11-Bin direkt gegen live Unicorn-2-Aufrufe der echten DLL."""
    mu = ucb.map_loaded_pe_to_unicorn(pe)
    rmap = ucb._uc_reg_map()
    entry = pe.exports[export_name]
    uc_out: list[int] = []
    for vec in vectors:
        ucb._reset_uc_state(mu, pe, vec, rmap)
        mu.emu_start(entry, pe.ret_sentinel, count=50000)
        uc_out.append(mu.reg_read(rmap["rax"]) & 0xFFFFFFFF)

    if kind == "pure_mix":
        inp = "\n".join(f"{v[0]:x}" for v in vectors) + "\n"
    else:
        inp = "\n".join(f"{v[0]:x} {v[1]:x} {v[2]:x}" for v in vectors) + "\n"
    p_run = subprocess.run([str(c_bin)], input=inp, capture_output=True, text=True, check=True)
    c_out = [int(ln.strip(), 16) for ln in p_run.stdout.splitlines() if ln.strip()]
    return {
        "vectors": len(vectors),
        "parity_ok": (c_out == uc_out),
    }


def _build_vm_bridge_entry(
    target: str,
    work_dir: Path,
    ref_pm_sym: eq.SymNode,
    ref_bw_sym: eq.SymNode,
    rng: random.Random,
) -> tuple[list[dict[str, Any]], dict[str, eq.SymNode], dict[str, Any]]:
    """Fuehrt Erkennung, Tracing, Devirt, Opt, C11, GCC, Z3 & Live-Paritaet fuer eine VM aus."""
    cfg = VM_CONFIGS[target]
    dll_path: Path = cfg["dll"]
    pe = load_pe64_image(dll_path, target_base=LOAD_BASE)
    trace_dir = work_dir / "traces"
    ir_dir = work_dir / "ir"
    c_dir = work_dir / "c"
    smt_dir = work_dir / "proofs"
    bld_dir = work_dir / "build"
    for d in (trace_dir, ir_dir, c_dir, smt_dir, bld_dir):
        d.mkdir(parents=True, exist_ok=True)

    # 1) Auto-Architektur-Erkennung (read-only aus auto_vm_dumper_and_disasm.py)
    detect_info = avd.analyze_export_blackbox(dll_path, cfg["mix_export"], MIX_INPUT, ret_bits=32, expected_group=target)
    arch_ok = (detect_info["architecture_label"] == EXPECTED_ARCH[target] and detect_info["is_vm"])

    # 2) Pure-Mix: Unicorn-Trace vs. Pure-Python-Trace
    pm_tr, pm_meta, pm_txt, pm_uc_ms = _capture_unicorn_trace(pe, cfg["mix_export"], MIX_INPUT, f"{target}:mix")
    (trace_dir / f"{target}_mix.trace").write_text(pm_txt, encoding="utf-8")
    pm_py_steps, pm_py_ms = _capture_stdlib_steps_and_time(target, pe, cfg["mix_export"], MIX_INPUT, f"{target}:mix")
    pm_res = _sym_exec_for_target(target, pm_tr, pm_meta, pe, cfg["mix_export"], MIX_INPUT)
    pm_ir_raw, _ = tvd._emit_single_path_ir(pm_res, cfg["mix_func"])

    # 3) Bitwise (f0/f1/f2): Unicorn-Traces vs. Pure-Python-Traces + Decision-Tree-Merge
    bw_results: list[tvd.VmPathResult] = []
    bw_paths: list[cmm.PathInfo] = []
    bw_uc_ms = 0.0
    bw_py_ms = 0.0
    bw_uc_steps = 0
    bw_py_steps = 0
    for flag, bargs in BW_INPUTS:
        lbl = f"{target}:bw{flag}"
        tr, meta, txt, u_ms = _capture_unicorn_trace(pe, cfg["bw_export"], bargs, lbl)
        (trace_dir / f"{target}_bw{flag}.trace").write_text(txt, encoding="utf-8")
        p_steps, p_ms = _capture_stdlib_steps_and_time(target, pe, cfg["bw_export"], bargs, lbl)
        bw_uc_ms += u_ms
        bw_py_ms += p_ms
        bw_uc_steps += len(tr.steps)
        bw_py_steps += p_steps
        pr = _sym_exec_for_target(target, tr, meta, pe, cfg["bw_export"], bargs)
        bw_results.append(pr)
        deobf = md.DeobfResult(
            func_name=f"{cfg['bw_export']}_f{flag}",
            source_name=f"unicorn:{lbl}",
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
            cff_iters=1,
            jt_dispatches=1,
        )
        pi = cmm.PathInfo(
            flag=flag,
            label_hint=f"f{flag}",
            args_vals=bargs,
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
    bw_ir_raw, _ = tvd._emit_merged_ir(tree, cfg["bw_func"], cfg["bw_export"], bw_results)

    # 4) SSA-Opt -> C11 -> GCC -Wpedantic -> Live-DLL-Paritaet -> Z3 unsat
    entries_spec = [
        ("pure_mix", cfg["mix_func"], cfg["mix_export"], pm_ir_raw, ref_pm_sym, pm_res.match, len(pm_tr.steps), pm_py_steps, pm_uc_ms, pm_py_ms),
        ("bitwise", cfg["bw_func"], cfg["bw_export"], bw_ir_raw, ref_bw_sym, all(r.match for r in bw_results), bw_uc_steps, bw_py_steps, bw_uc_ms, bw_py_ms),
    ]
    rows: list[dict[str, Any]] = []
    syms: dict[str, eq.SymNode] = {}
    live_mix_vecs = [[0], [1], [0xFFFFFFFF], [0x80000000], [0x12345678]] + [[rng.getrandbits(32)] for _ in range(19)]
    live_bw_vecs = [
        [0xF0F0AA55, 0x0FF055AA, 0],
        [0xF0F0AA55, 0x0FF055AA, 1],
        [0xF0F0AA55, 0x0FF055AA, 2],
        [0xF0F0AA55, 0x0FF055AA, 9],
    ] + [[rng.getrandbits(32), rng.getrandbits(32), rng.choice([0, 1, 2, 3, 7])] for _ in range(20)]

    for kind, fn_name, exp_name, raw_ir, spec_sym, sym_match, u_steps, p_steps, u_ms, p_ms in entries_spec:
        fn_before = ssa_opt.parse_opt_ir(raw_ir)
        ir_before = fn_before.inst_count()
        fn_opt, opt_ir, pass_stats = ssa_opt.run_pipeline(raw_ir, validate_each=True)
        opt_changes = sum(int(st.get("changes", 0)) for st in pass_stats)
        final_ir = opt_ir if opt_changes > 0 else raw_ir
        ir_after = fn_opt.inst_count()

        ll_path = ir_dir / f"{fn_name}.ll"
        ll_path.write_text(final_ir, encoding="utf-8")

        ir_fn = ir2c.parse_llvm_ir(final_ir)
        impl_sym = eq.ir_func_to_sym(ir_fn)
        syms[kind] = impl_sym

        smt_text, smt_chk = dp._build_self_smt2(fn_name, ir_fn, spec_sym, impl_sym, assume_ge=None)
        smt_path = smt_dir / f"{fn_name}.smt2"
        smt_path.write_text(smt_text, encoding="utf-8")
        z3_res = _verify_smt2_with_z3(smt_text)

        c_text, c_stats = ir2c.IrToCDecompiler(ir_fn, inline=True).decompile(str(ll_path))
        c_path = c_dir / f"{fn_name}.c"
        c_path.write_text(c_text, encoding="utf-8")

        rows.append({
            "target": target,
            "func": fn_name,
            "export": exp_name,
            "kind": kind,
            "uc_steps": u_steps,
            "stdlib_steps": p_steps,
            "trace_divergence": u_steps - p_steps,
            "uc_trace_ms": round(u_ms, 2),
            "stdlib_trace_ms": round(p_ms, 2),
            "sym_match": sym_match,
            "ir_before": ir_before,
            "ir_after": ir_after,
            "c_body_lines": c_stats["c_body_lines"],
            "ast_eq_spec": (impl_sym == spec_sym),
            "smt2_valid": bool(smt_chk["valid"]),
            "z3_result": z3_res["result"],
            "z3_unsat": z3_res["unsat"],
            "z3_ms": z3_res["z3_ms"],
            "c_path": str(c_path),
            "ll_path": str(ll_path),
            "smt2_path": str(smt_path),
        })

    # GCC -Wpedantic + Oracle-Paritaet (505/504 Vektoren) wiederverwenden
    dp._compile_and_verify_c(rows, bld_dir)
    for row in rows:
        c_bin = bld_dir / f"{row['func']}_chk"
        vecs = live_mix_vecs if row["kind"] == "pure_mix" else live_bw_vecs
        live_chk = _check_live_dll_with_unicorn(pe, row["export"], vecs, c_bin, row["kind"])
        row["live_dll_vectors"] = live_chk["vectors"]
        row["live_dll_parity_ok"] = live_chk["parity_ok"]

    detect_summary = {
        "target": target,
        "dll": dll_path.name,
        "architecture_label": detect_info["architecture_label"],
        "arch_match": arch_ok,
        "active_dispatch_depths": detect_info["active_dispatch_depths"],
        "bytecode_span_count": len(detect_info["bytecode_spans"]),
        "handler_count": detect_info["handler_count"],
    }
    return rows, syms, detect_summary


def run_bridge(target: str = "all", out_dir: Optional[Path] = None) -> dict[str, Any]:
    """Fuehrt die End-to-End Unicorn-2 VM-Devirtualisierungs- & Z3-Bridge aus."""
    selected = list(VM_TARGETS) if target == "all" else [target]
    ctx_mgr = tempfile.TemporaryDirectory(prefix="vmp_uc_vm_bridge_") if out_dir is None else None
    work_dir = Path(ctx_mgr.name) if ctx_mgr is not None else out_dir
    assert work_dir is not None
    work_dir.mkdir(parents=True, exist_ok=True)
    rng = random.Random(20261226)

    ref_pm_sym = eq.ir_func_to_sym(
        ir2c.parse_llvm_ir((OUT_DIR_READONLY / "pure_mix.ll").read_text(encoding="utf-8")),
        param_override={"arg0": eq.SymUn("trunc", 32, eq.SymVar("arg0", 64))},
    )
    ref_bw_sym = eq.ir_func_to_sym(
        ir2c.parse_llvm_ir((OUT_DIR_READONLY / "bitwise_func.ll").read_text(encoding="utf-8")),
        param_override={
            "arg0": eq.SymUn("trunc", 32, eq.SymVar("arg0", 64)),
            "arg1": eq.SymUn("trunc", 32, eq.SymVar("arg1", 64)),
            "arg2": eq.SymUn("trunc", 32, eq.SymVar("arg2", 64)),
        },
    )

    all_rows: list[dict[str, Any]] = []
    syms_by_target: dict[str, dict[str, eq.SymNode]] = {}
    detections: list[dict[str, Any]] = []

    try:
        for t in selected:
            rows, syms, det = _build_vm_bridge_entry(t, work_dir, ref_pm_sym, ref_bw_sym, rng)
            all_rows.extend(rows)
            syms_by_target[t] = syms
            detections.append(det)
    finally:
        if ctx_mgr is not None:
            ctx_mgr.cleanup()

    # 3-Wege-kanonische AST-Aequivalenz (stack == reg == nested)
    cross_vm: dict[str, Optional[bool]] = {
        "pure_mix_stack_eq_reg": None,
        "pure_mix_reg_eq_nested": None,
        "pure_mix_3way_ok": None,
        "bitwise_stack_eq_reg": None,
        "bitwise_reg_eq_nested": None,
        "bitwise_3way_ok": None,
    }
    if all(k in syms_by_target for k in VM_TARGETS):
        pm_sr = (syms_by_target["stack-vm"]["pure_mix"] == syms_by_target["reg-vm"]["pure_mix"])
        pm_rn = (syms_by_target["reg-vm"]["pure_mix"] == syms_by_target["nested-vm"]["pure_mix"])
        bw_sr = (syms_by_target["stack-vm"]["bitwise"] == syms_by_target["reg-vm"]["bitwise"])
        bw_rn = (syms_by_target["reg-vm"]["bitwise"] == syms_by_target["nested-vm"]["bitwise"])
        cross_vm = {
            "pure_mix_stack_eq_reg": pm_sr,
            "pure_mix_reg_eq_nested": pm_rn,
            "pure_mix_3way_ok": (pm_sr and pm_rn),
            "bitwise_stack_eq_reg": bw_sr,
            "bitwise_reg_eq_nested": bw_rn,
            "bitwise_3way_ok": (bw_sr and bw_rn),
        }

    total_uc_ms = round(sum(r["uc_trace_ms"] for r in all_rows), 2)
    total_py_ms = round(sum(r["stdlib_trace_ms"] for r in all_rows), 2)
    all_ok = (
        all(d["arch_match"] for d in detections)
        and all(
            r["trace_divergence"] == 0
            and r["sym_match"]
            and r["ast_eq_spec"]
            and r["smt2_valid"]
            and r["z3_unsat"]
            and r["gcc_ok"]
            and r["parity_ok"]
            and r["live_dll_parity_ok"]
            for r in all_rows
        )
        and (
            len(selected) < 3
            or (bool(cross_vm["pure_mix_3way_ok"]) and bool(cross_vm["bitwise_3way_ok"]))
        )
    )

    return {
        "status": "ok",
        "all_ok": all_ok,
        "unicorn_version": unicorn.__version__,
        "capstone_version": capstone.__version__,
        "z3_version": z3.get_version_string(),
        "function_count": len(all_rows),
        "detections": detections,
        "functions": all_rows,
        "cross_vm_equivalence": cross_vm,
        "totals": {
            "total_steps": sum(r["uc_steps"] for r in all_rows),
            "total_trace_divergence": sum(abs(r["trace_divergence"]) for r in all_rows),
            "total_uc_trace_ms": total_uc_ms,
            "total_stdlib_trace_ms": total_py_ms,
            "total_oracle_vectors": sum(r.get("parity_vectors", 0) for r in all_rows),
            "total_live_dll_vectors": sum(r.get("live_dll_vectors", 0) for r in all_rows),
            "z3_unsat_count": sum(1 for r in all_rows if r["z3_unsat"]),
        },
    }


def _print_text_report(report: dict[str, Any]) -> None:
    """Gibt eine kompakte tabellarische End-to-End-Zusammenfassung auf stdout aus."""
    print(f"Unicorn {report['unicorn_version']} + Capstone {report['capstone_version']} + Z3 {report['z3_version']} | all_ok={report['all_ok']}")
    for d in report["detections"]:
        print(f"[detect ] {d['target']:9s} ({d['dll']}) -> {d['architecture_label']} depths={d['active_dispatch_depths']} bc_spans={d['bytecode_span_count']} ok={d['arch_match']}")
    for r in report["functions"]:
        print(
            f"[devirt ] {r['func']:28s} | steps={r['uc_steps']:4d} (div={r['trace_divergence']}) | "
            f"uc={r['uc_trace_ms']:6.2f}ms py={r['stdlib_trace_ms']:6.2f}ms | "
            f"IR={r['ir_before']}->{r['ir_after']} C={r['c_body_lines']}L | "
            f"Z3={r['z3_result']}({r['z3_ms']}ms) | gcc={r['gcc_ok']} "
            f"orc={r['parity_vectors']}({r['parity_ok']}) live={r['live_dll_vectors']}({r['live_dll_parity_ok']})"
        )
    cv = report["cross_vm_equivalence"]
    if cv["pure_mix_3way_ok"] is not None:
        print(f"[3-way  ] pure_mix={cv['pure_mix_3way_ok']} | bitwise={cv['bitwise_3way_ok']}")
    tot = report["totals"]
    print(
        f"[totals ] funcs={report['function_count']} steps={tot['total_steps']} div={tot['total_trace_divergence']} "
        f"uc_trace={tot['total_uc_trace_ms']}ms py_trace={tot['total_stdlib_trace_ms']}ms "
        f"z3_unsat={tot['z3_unsat_count']}/{report['function_count']} "
        f"oracle={tot['total_oracle_vectors']} live_dll={tot['total_live_dll_vectors']}"
    )


def main(argv: Optional[list[str]] = None) -> int:
    """CLI-Einstiegspunkt mit automatischer `.venv`-Delegation und `--no-venv`-Fallback."""
    parser = argparse.ArgumentParser(description="Unicorn-2 VM-Devirtualisierungs- & Z3-Verifikations-Bridge")
    parser.add_argument("--target", choices=("all",) + VM_TARGETS, default="all", help="Ziel-VM")
    parser.add_argument("--out-dir", type=Path, default=None, help="Ausgabeverzeichnis (Default: TemporaryDirectory)")
    parser.add_argument("--json", action="store_true", help="JSON-Ausgabe statt Textbericht")
    parser.add_argument("--no-venv", action="store_true", help="Keine Delegation an .venv/bin/python")
    args = parser.parse_args(argv)

    if not BACKEND_AVAILABLE:
        if not args.no_venv and VENV_PYTHON.is_file():
            cmd = [str(VENV_PYTHON), "-B", str(Path(__file__).resolve())]
            cmd.extend(sys.argv[1:] if argv is None else argv)
            proc = subprocess.run(cmd, check=False)
            return proc.returncode
        fallback = {
            "status": "unavailable",
            "reason": "unicorn/capstone/z3 nicht im aktuellen Interpreter verfuegbar (--no-venv gesetzt oder .venv fehlt)",
            "backend_python": str(find_backend_python() or ""),
        }
        if args.json:
            print(json.dumps(fallback, indent=2))
        else:
            print(f"[unavailable] {fallback['reason']}")
        return 0

    report = run_bridge(target=args.target, out_dir=args.out_dir)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        _print_text_report(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
