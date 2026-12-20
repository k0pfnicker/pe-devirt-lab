#!/usr/bin/env python3
"""Einheitliche End-to-End Devirtualisierungs- & Deobfuskations-CLI-Pipeline.

Vereint alle bestehenden Black-Box-Lifter, SSA-Optimizer, Magic-Div-Recovery,
SMT-LIB2-Miter-Validierung, C11-Dekompilation und GCC-Paritaetspruefung unter
einem einzigen Kommando — rein lesend auf allen Altmodulen und standardmaessig
ohne jegliches Schreiben nach `re_lab/out/` (`TemporaryDirectory` oder `--out-dir`).

Aufruf:
  PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/devirt_pipeline.py --target all
  PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/devirt_pipeline.py --target nested-vm --json
  PYTHONDONTWRITEBYTECODE=1 python3 -B re_lab/devirt_pipeline.py --target obf-cff --out-dir /tmp/my_out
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
OUT_DIR_READONLY = LAB_DIR / "out"

if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

import cff_multi_trace_merge as cmm  # noqa: E402
import emu_nested_vm as env  # noqa: E402
import equiv_checker_smt2 as eq  # noqa: E402
import ir_to_c_decompiler as ir2c  # noqa: E402
import magic_div_and_const_pass as mdiv  # noqa: E402
import mba_trace_deobf as md  # noqa: E402
import nested_vm_x64_devirt as nvd  # noqa: E402
import reg_vm_x64_devirt as rvd  # noqa: E402
import ssa_mba_optimizer as ssa_opt  # noqa: E402
import toy_vm_x64_devirt as tvd  # noqa: E402
from win_pe_emu_harness import load_pe64_image  # noqa: E402

MASK32 = 0xFFFFFFFF
MASK64 = 0xFFFFFFFFFFFFFFFF
TARGETS = ("stack-vm", "reg-vm", "nested-vm", "obf-cff")


# ---------------------------------------------------------------------------
# 1. Unabhaengige Python-Orakel fuer die GCC-C11-Laufzeit-Paritaetspruefung
# ---------------------------------------------------------------------------

def _rotl32(x: int, r: int) -> int:
    x &= MASK32
    r &= 31
    return ((x << r) | (x >> (32 - r))) & MASK32 if r else x


def _ref_pure_mix(x: int) -> int:
    return (_rotl32((x ^ 0xA3C59AC3) & MASK32, 7) + 0x9E3779B9) & MASK32


def _ref_bitwise(a: int, b: int, f: int) -> int:
    a &= MASK32
    b &= MASK32
    f &= MASK32
    if f == 0:
        return a & b
    if f == 1:
        return a | b
    return a ^ b


def _ref_fn04(total: int, free_b: int, fs_id: int) -> int:
    total &= MASK64
    free_b &= MASK64
    fs_id &= MASK64
    used = (total - free_b) if total >= free_b else 0
    hi = ((total >> 20) ^ (fs_id & MASK32)) & MASK32
    lo = ((used >> 16) ^ (fs_id >> 32)) & MASK32
    poly = ((hi * 2654435761) + (lo * 2246822519)) & MASK64
    modv = poly % 0xFFFFFFFB
    mixed = (modv ^ ((hi << 13) & MASK32) ^ (lo >> 7)) & MASK32
    mixed = (((mixed & 0x00FF00FF) << 8) | ((mixed & 0xFF00FF00) >> 8)) & MASK32
    mixed = (((mixed * 0x45D9F3B) & MASK32) ^ (mixed >> 16)) & MASK32
    return mixed


# ---------------------------------------------------------------------------
# 2. Target-Sammler (alle rein im Speicher, write_outputs=False)
# ---------------------------------------------------------------------------

def _collect_stack_vm() -> list[dict[str, Any]]:
    t0 = time.perf_counter()
    res = tvd.run_devirt_suite(write_outputs=False)
    dt_ms = (time.perf_counter() - t0) * 1000.0
    pm = res["pure_mix"]
    bw = res["bitwise_merged"]
    return [
        {
            "target": "stack-vm",
            "func": "toy_vm_x64_pure_mix",
            "kind": "pure_mix",
            "clean_ops": 3,
            "vm_ops": pm.get("t_vm_ops"),
            "x64_steps": pm["steps_x64"],
            "raw_ir_text": pm["ir_text"],
            "all_match_trace": pm["match"],
            "elapsed_ms": round(dt_ms * pm["steps_x64"] / max(1, pm["steps_x64"] + bw["total_steps_x64"]), 2),
        },
        {
            "target": "stack-vm",
            "func": "toy_vm_x64_bitwise_merged",
            "kind": "bitwise",
            "clean_ops": 2,
            "vm_ops": bw.get("total_t_vm_ops"),
            "x64_steps": bw["total_steps_x64"],
            "raw_ir_text": bw["ir_text"],
            "all_match_trace": bw["all_match"],
            "elapsed_ms": round(dt_ms * bw["total_steps_x64"] / max(1, pm["steps_x64"] + bw["total_steps_x64"]), 2),
        },
    ]


def _collect_reg_vm() -> list[dict[str, Any]]:
    t0 = time.perf_counter()
    res = rvd.run_reg_devirt_suite(write_outputs=False)
    dt_ms = (time.perf_counter() - t0) * 1000.0
    pm = res["pure_mix"]
    bw = res["bitwise_merged"]
    return [
        {
            "target": "reg-vm",
            "func": "toy_reg_vm_x64_pure_mix",
            "kind": "pure_mix",
            "clean_ops": 3,
            "vm_ops": pm.get("t_reg_vm_ops"),
            "x64_steps": pm["steps_x64"],
            "raw_ir_text": pm["ir_text"],
            "all_match_trace": pm["match"],
            "elapsed_ms": round(dt_ms * pm["steps_x64"] / max(1, pm["steps_x64"] + bw["total_steps_x64"]), 2),
        },
        {
            "target": "reg-vm",
            "func": "toy_reg_vm_x64_bitwise_merged",
            "kind": "bitwise",
            "clean_ops": 2,
            "vm_ops": bw.get("total_t_reg_vm_ops"),
            "x64_steps": bw["total_steps_x64"],
            "raw_ir_text": bw["ir_text"],
            "all_match_trace": bw["all_match"],
            "elapsed_ms": round(dt_ms * bw["total_steps_x64"] / max(1, pm["steps_x64"] + bw["total_steps_x64"]), 2),
        },
    ]


def _collect_nested_vm() -> list[dict[str, Any]]:
    t0 = time.perf_counter()
    pe = load_pe64_image(nvd.DEFAULT_DLL, target_base=0x200000000)
    emu = env.NestedVmX64Emulator(pe)

    pm_fn, pm_args = nvd.PROBE_MIX_INPUTS[0]
    pm_trace = nvd.capture_live_trace(emu, pe, pm_fn, pm_args, label="nested_vm_mix")
    pm_layers = nvd.detect_vm_layers_blackbox(pm_trace)
    pm_res = nvd.symbolic_exec_nested_vm_trace(pm_trace, pe.mem, pm_fn, pm_args)
    pm_ir, _ = tvd._emit_single_path_ir(pm_res, "toy_nested_vm_x64_pure_mix")
    pm_ir = pm_ir.replace("toy_vm_x64_devirt.py", "devirt_pipeline.py").replace(
        "toy_stack_vm.dll", "toy_nested_vm_demo.dll"
    )
    pm_vm_ops = pm_layers["outer_dispatch_count"] + pm_layers["inner_dispatch_count"]
    t_pm = (time.perf_counter() - t0) * 1000.0

    t1 = time.perf_counter()
    bw_results: list[tvd.VmPathResult] = []
    bw_paths: list[cmm.PathInfo] = []
    bw_vm_ops = 0
    for flag, bw_args in nvd.PROBE_BW_INPUTS:
        tr = nvd.capture_live_trace(emu, pe, "nested_vm_bitwise", bw_args, label=f"nested_vm_bitwise:{flag}")
        lay = nvd.detect_vm_layers_blackbox(tr)
        bw_vm_ops += lay["outer_dispatch_count"] + lay["inner_dispatch_count"]
        pr = nvd.symbolic_exec_nested_vm_trace(tr, pe.mem, "nested_vm_bitwise", bw_args)
        bw_results.append(pr)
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
    bw_ir, _ = tvd._emit_merged_ir(tree, "toy_nested_vm_x64_bitwise_merged", "nested_vm_bitwise", bw_results)
    bw_ir = bw_ir.replace("toy_vm_x64_devirt.py", "devirt_pipeline.py").replace(
        "toy_stack_vm.dll", "toy_nested_vm_demo.dll"
    )
    t_bw = (time.perf_counter() - t1) * 1000.0

    return [
        {
            "target": "nested-vm",
            "func": "toy_nested_vm_x64_pure_mix",
            "kind": "pure_mix",
            "clean_ops": 3,
            "vm_ops": pm_vm_ops,
            "x64_steps": pm_res.steps,
            "raw_ir_text": pm_ir,
            "all_match_trace": pm_res.match,
            "elapsed_ms": round(t_pm, 2),
        },
        {
            "target": "nested-vm",
            "func": "toy_nested_vm_x64_bitwise_merged",
            "kind": "bitwise",
            "clean_ops": 2,
            "vm_ops": bw_vm_ops,
            "x64_steps": sum(r.steps for r in bw_results),
            "raw_ir_text": bw_ir,
            "all_match_trace": all(r.match for r in bw_results),
            "elapsed_ms": round(t_bw, 2),
        },
    ]


def _collect_obf_cff() -> list[dict[str, Any]]:
    t0 = time.perf_counter()
    bw_res = cmm.merge_live_function()
    t_bw = (time.perf_counter() - t0) * 1000.0

    t1 = time.perf_counter()
    live_trace, live_mem = md.load_live_cff_mix()
    mix_res = md.deobfuscate_trace(live_trace, "obf_cff_mix", pe_mem=live_mem)
    mix_ir = md.emit_llvm_ir(mix_res)
    t_mix = (time.perf_counter() - t1) * 1000.0

    return [
        {
            "target": "obf-cff",
            "func": "obf_cff_bitwise_merged",
            "kind": "bitwise",
            "clean_ops": 2,
            "vm_ops": None,
            "x64_steps": bw_res["total_steps"],
            "raw_ir_text": bw_res["ir_text"],
            "all_match_trace": bw_res["all_match"],
            "elapsed_ms": round(t_bw, 2),
        },
        {
            "target": "obf-cff",
            "func": "obf_cff_mix",
            "kind": "fn04_ge",
            "clean_ops": None,
            "vm_ops": None,
            "x64_steps": mix_res.steps,
            "raw_ir_text": mix_ir,
            "all_match_trace": mix_res.match,
            "elapsed_ms": round(t_mix, 2),
        },
    ]


# ---------------------------------------------------------------------------
# 3. Verarbeitungs-Stufen: SSA-Opt -> Magic-Div -> SMT2 -> C11 -> GCC + Paritaet
# ---------------------------------------------------------------------------

def _build_self_smt2(
    func_name: str,
    ir_fn: ir2c.IrFunc,
    spec_sym: eq.SymNode,
    impl_sym: eq.SymNode,
    assume_ge: Optional[tuple[str, str]] = None,
) -> tuple[str, dict[str, Any]]:
    s_ret = eq.smt_sort(eq.TY_BITS[ir_fn.ret_ty])
    lines = [
        f"; devirt_pipeline.py Miter: {func_name}",
        "(set-logic QF_BV)",
        '(set-info :source "re_lab/devirt_pipeline.py")',
        "(set-info :status unsat)",
        "",
    ]
    for pty, pname in ir_fn.params:
        lines.append(f"(declare-const {pname.lstrip('%')} {eq.smt_sort(eq.TY_BITS[pty])})")
    lines.append("")
    lines.append(f"(define-fun spec_fn () {s_ret}")
    lines.append(f"  {eq.sym_to_smt2_let(spec_sym)})")
    lines.append(f"(define-fun impl_fn () {s_ret}")
    lines.append(f"  {eq.sym_to_smt2_let(impl_sym)})")
    lines.append("")
    if assume_ge is not None:
        lines.append(f"(assert (bvuge {assume_ge[0]} {assume_ge[1]}))")
    lines.append("(assert (not (= spec_fn impl_fn)))")
    lines.append("(check-sat)")
    text = "\n".join(lines) + "\n"
    return text, eq.validate_smt2(text)


def _compile_and_verify_c(rows: list[dict[str, Any]], out_dir: Path) -> None:
    """Kompiliert alle generierten C11-Dateien mit -Wpedantic und prueft Paritaet."""
    rng = random.Random(20261225)
    mix_vecs = [0, 1, 0xFFFFFFFF, 0x80000000, 0x12345678] + [rng.getrandbits(32) for _ in range(500)]
    bw_vecs = [
        (0xF0F0AA55, 0x0FF055AA, 0),
        (0xF0F0AA55, 0x0FF055AA, 1),
        (0xF0F0AA55, 0x0FF055AA, 2),
        (0xF0F0AA55, 0x0FF055AA, 9),
    ] + [(rng.getrandbits(32), rng.getrandbits(32), rng.choice([0, 1, 2, 3, 0xFFFFFFFF])) for _ in range(500)]
    f4_vecs = [
        (1000000, 200000, 0x1122334455667788),
        (0xFFFFFFFFFFFFFFFF, 0, 0xDEADBEEFCAFEBABE),
        (42, 42, 0),
    ]
    for _ in range(500):
        a = rng.getrandbits(64)
        b = rng.getrandbits(64)
        if a < b:
            a, b = b, a
        f4_vecs.append((a, b, rng.getrandbits(64)))

    for row in rows:
        c_path = Path(row["c_path"])
        obj_path = out_dir / f"{row['func']}.o"
        bin_path = out_dir / f"{row['func']}_chk"
        harness_path = out_dir / f"{row['func']}_harness.c"

        # 1) Strikter C11-Compile-Check
        p_obj = subprocess.run(
            ["gcc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wpedantic", "-c", str(c_path), "-o", str(obj_path)],
            capture_output=True,
            text=True,
        )
        row["gcc_ok"] = (p_obj.returncode == 0)
        if not row["gcc_ok"]:
            row["parity_ok"] = False
            row["gcc_error"] = p_obj.stderr.strip()
            continue

        # 2) Host-Paritaets-Testbinary (nur im out_dir / TempDir)
        fn = row["func"]
        kind = row["kind"]
        if kind == "pure_mix":
            harness_src = (
                f"#include <stdint.h>\n#include <stdio.h>\n"
                f"extern uint32_t {fn}(uint64_t a);\n"
                f"int main(void) {{ unsigned long long a; "
                f"while (scanf(\"%llx\", &a) == 1) printf(\"%x\\n\", {fn}((uint64_t)a)); return 0; }}\n"
            )
            inp = "\n".join(f"{x:x}" for x in mix_vecs) + "\n"
            exp = [_ref_pure_mix(x) for x in mix_vecs]
        elif kind == "bitwise":
            harness_src = (
                f"#include <stdint.h>\n#include <stdio.h>\n"
                f"extern uint32_t {fn}(uint64_t a, uint64_t b, uint64_t c);\n"
                f"int main(void) {{ unsigned long long a, b, c; "
                f"while (scanf(\"%llx %llx %llx\", &a, &b, &c) == 3) printf(\"%x\\n\", {fn}((uint64_t)a, (uint64_t)b, (uint64_t)c)); return 0; }}\n"
            )
            inp = "\n".join(f"{a:x} {b:x} {f:x}" for a, b, f in bw_vecs) + "\n"
            exp = [_ref_bitwise(a, b, f) for a, b, f in bw_vecs]
        else:
            harness_src = (
                f"#include <stdint.h>\n#include <stdio.h>\n"
                f"extern uint32_t {fn}(uint64_t a, uint64_t b, uint64_t c);\n"
                f"int main(void) {{ unsigned long long a, b, c; "
                f"while (scanf(\"%llx %llx %llx\", &a, &b, &c) == 3) printf(\"%x\\n\", {fn}((uint64_t)a, (uint64_t)b, (uint64_t)c)); return 0; }}\n"
            )
            inp = "\n".join(f"{a:x} {b:x} {c:x}" for a, b, c in f4_vecs) + "\n"
            exp = [_ref_fn04(a, b, c) for a, b, c in f4_vecs]

        harness_path.write_text(harness_src, encoding="utf-8")
        subprocess.run(
            ["gcc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wpedantic", str(harness_path), str(obj_path), "-o", str(bin_path)],
            check=True,
            capture_output=True,
            text=True,
        )
        p_run = subprocess.run([str(bin_path)], input=inp, capture_output=True, text=True, check=True)
        got = [int(ln.strip(), 16) for ln in p_run.stdout.splitlines() if ln.strip()]
        row["parity_ok"] = (got == exp)
        row["parity_vectors"] = len(exp)


def run_pipeline(
    target: str = "all",
    out_dir: Optional[Path] = None,
) -> dict[str, Any]:
    t_start = time.perf_counter()
    selected = list(TARGETS) if target == "all" else [target]

    items: list[dict[str, Any]] = []
    for t in selected:
        if t == "stack-vm":
            items.extend(_collect_stack_vm())
        elif t == "reg-vm":
            items.extend(_collect_reg_vm())
        elif t == "nested-vm":
            items.extend(_collect_nested_vm())
        elif t == "obf-cff":
            items.extend(_collect_obf_cff())
        else:
            raise ValueError(f"Unbekanntes Target: {t!r}")

    def execute_in(work_dir: Path) -> dict[str, Any]:
        ir_dir = work_dir / "ir"
        c_dir = work_dir / "c"
        smt_dir = work_dir / "proofs"
        chk_dir = work_dir / "build"
        for d in (ir_dir, c_dir, smt_dir, chk_dir):
            d.mkdir(parents=True, exist_ok=True)

        # Referenz-Spezifikationen (rein lesend aus re_lab/out/)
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
        ref_f4_sym = eq.ir_func_to_sym(
            ir2c.parse_llvm_ir((OUT_DIR_READONLY / "fn04_mix_disk_params.ll").read_text(encoding="utf-8")),
            assume_ge=("arg0", "arg1"),
        )

        rows: list[dict[str, Any]] = []
        sym_by_key: dict[tuple[str, str], eq.SymNode] = {}

        for it in items:
            t_post = time.perf_counter()
            raw_ir = it["raw_ir_text"]
            fn_before = ssa_opt.parse_opt_ir(raw_ir)
            ir_before = fn_before.inst_count()

            fn_opt, opt_ir, pass_stats = ssa_opt.run_pipeline(raw_ir, validate_each=True)
            opt_changes = sum(int(st.get("changes", 0)) for st in pass_stats)
            final_ir = opt_ir if opt_changes > 0 else raw_ir
            ir_after = fn_opt.inst_count()

            ll_path = ir_dir / f"{it['func']}.ll"
            ll_path.write_text(final_ir, encoding="utf-8")

            magic_res = mdiv.recover_magic_in_ll_file(ll_path, verify_samples=2000)
            magic_divisors = [f["recovered_divisor_hex"] for f in magic_res["findings"]]

            ir_fn = ir2c.parse_llvm_ir(final_ir)
            impl_sym = eq.ir_func_to_sym(ir_fn)
            sym_by_key[(it["target"], it["kind"])] = impl_sym

            if it["kind"] == "pure_mix":
                spec_sym, assume = ref_pm_sym, None
            elif it["kind"] == "bitwise":
                spec_sym, assume = ref_bw_sym, None
            else:
                spec_sym, assume = ref_f4_sym, ("arg0", "arg1")

            ast_eq_spec = (impl_sym == spec_sym)
            smt_text, smt_chk = _build_self_smt2(it["func"], ir_fn, spec_sym, impl_sym, assume_ge=assume)
            smt_path = smt_dir / f"{it['func']}.smt2"
            smt_path.write_text(smt_text, encoding="utf-8")

            c_text, c_stats = ir2c.IrToCDecompiler(ir_fn, inline=True).decompile(str(ll_path))
            c_path = c_dir / f"{it['func']}.c"
            c_path.write_text(c_text, encoding="utf-8")

            post_ms = (time.perf_counter() - t_post) * 1000.0
            total_ms = round(it["elapsed_ms"] + post_ms, 2)
            x64 = it["x64_steps"]
            clean = it["clean_ops"]

            rows.append(
                {
                    "target": it["target"],
                    "func": it["func"],
                    "kind": it["kind"],
                    "x64_steps": x64,
                    "clean_ops": clean,
                    "vm_ops": it["vm_ops"],
                    "t_prime_per_t": round(x64 / clean, 2) if clean else None,
                    "ir_before": ir_before,
                    "ir_after": ir_after,
                    "opt_changes": opt_changes,
                    "magic_div_hits": magic_res["finding_count"],
                    "magic_divisors": magic_divisors,
                    "c_body_lines": c_stats["c_body_lines"],
                    "reduction_x64_to_ir_pct": round(100.0 * (x64 - ir_after) / x64, 2) if x64 else 0.0,
                    "elapsed_ms": total_ms,
                    "match_trace": it["all_match_trace"],
                    "ast_eq_spec": ast_eq_spec,
                    "smt2_valid": bool(smt_chk["valid"]),
                    "ll_path": str(ll_path),
                    "c_path": str(c_path),
                    "smt2_path": str(smt_path),
                }
            )

        _compile_and_verify_c(rows, chk_dir)

        cross_vm: dict[str, Optional[bool]] = {
            "pure_mix_stack_eq_reg": None,
            "pure_mix_stack_eq_nested": None,
            "pure_mix_reg_eq_nested": None,
            "bitwise_stack_eq_reg": None,
            "bitwise_stack_eq_nested": None,
            "bitwise_reg_eq_nested": None,
            "obf_cff_bw_eq_stack_bw": None,
        }
        if ("stack-vm", "pure_mix") in sym_by_key and ("reg-vm", "pure_mix") in sym_by_key:
            cross_vm["pure_mix_stack_eq_reg"] = sym_by_key[("stack-vm", "pure_mix")] == sym_by_key[("reg-vm", "pure_mix")]
        if ("stack-vm", "pure_mix") in sym_by_key and ("nested-vm", "pure_mix") in sym_by_key:
            cross_vm["pure_mix_stack_eq_nested"] = sym_by_key[("stack-vm", "pure_mix")] == sym_by_key[("nested-vm", "pure_mix")]
        if ("reg-vm", "pure_mix") in sym_by_key and ("nested-vm", "pure_mix") in sym_by_key:
            cross_vm["pure_mix_reg_eq_nested"] = sym_by_key[("reg-vm", "pure_mix")] == sym_by_key[("nested-vm", "pure_mix")]
        if ("stack-vm", "bitwise") in sym_by_key and ("reg-vm", "bitwise") in sym_by_key:
            cross_vm["bitwise_stack_eq_reg"] = sym_by_key[("stack-vm", "bitwise")] == sym_by_key[("reg-vm", "bitwise")]
        if ("stack-vm", "bitwise") in sym_by_key and ("nested-vm", "bitwise") in sym_by_key:
            cross_vm["bitwise_stack_eq_nested"] = sym_by_key[("stack-vm", "bitwise")] == sym_by_key[("nested-vm", "bitwise")]
        if ("reg-vm", "bitwise") in sym_by_key and ("nested-vm", "bitwise") in sym_by_key:
            cross_vm["bitwise_reg_eq_nested"] = sym_by_key[("reg-vm", "bitwise")] == sym_by_key[("nested-vm", "bitwise")]
        if ("obf-cff", "bitwise") in sym_by_key and ("stack-vm", "bitwise") in sym_by_key:
            cross_vm["obf_cff_bw_eq_stack_bw"] = sym_by_key[("obf-cff", "bitwise")] == sym_by_key[("stack-vm", "bitwise")]

        non_null_equiv = [v for v in cross_vm.values() if v is not None]
        # Bei TempDir keine fluechtigen Temp-Pfade als persistent ausweisen
        if out_dir is None:
            for r in rows:
                r["ll_path"] = None
                r["c_path"] = None
                r["smt2_path"] = None

        return {
            "schema": "re_lab.devirt_pipeline.v1",
            "target": target,
            "persisted_out_dir": str(out_dir) if out_dir is not None else None,
            "total_elapsed_ms": round((time.perf_counter() - t_start) * 1000.0, 2),
            "rows": rows,
            "cross_vm_equiv": cross_vm,
            "summary": {
                "function_count": len(rows),
                "total_x64_steps": sum(r["x64_steps"] for r in rows),
                "total_ir_before": sum(r["ir_before"] for r in rows),
                "total_ir_after": sum(r["ir_after"] for r in rows),
                "total_c_body_lines": sum(r["c_body_lines"] for r in rows),
                "total_magic_div_hits": sum(r["magic_div_hits"] for r in rows),
                "all_match_trace": all(r["match_trace"] for r in rows),
                "all_ast_eq_spec": all(r["ast_eq_spec"] for r in rows),
                "all_smt2_valid": all(r["smt2_valid"] for r in rows),
                "all_gcc_ok": all(r["gcc_ok"] for r in rows),
                "all_parity_ok": all(r["parity_ok"] for r in rows),
                "all_cross_vm_ok": all(non_null_equiv),
            },
        }

    if out_dir is not None:
        out_dir.mkdir(parents=True, exist_ok=True)
        return execute_in(out_dir)
    with tempfile.TemporaryDirectory(prefix="re_lab_devirt_") as td:
        return execute_in(Path(td))


def _print_matrix(rep: dict[str, Any]) -> None:
    print(f"=== Einheitliche Devirtualisierungs- & Deobfuskations-Pipeline (target={rep['target']}) ===")
    hdr = f"{'Target/Funktion':<44} {'x64':>6} {'T\'/T':>7} {'IR':>7} {'Magic':>13} {'C L':>3} {'Red.%':>7} {'ms':>7}  Checks"
    print(hdr)
    print("-" * len(hdr))
    for r in rep["rows"]:
        tp = f"{r['t_prime_per_t']:.1f}x" if r["t_prime_per_t"] is not None else "   - "
        ir_s = f"{r['ir_before']}->{r['ir_after']}"
        chk = f"ast={int(r['ast_eq_spec'])} smt={int(r['smt2_valid'])} gcc={int(r['gcc_ok'])} par={int(r['parity_ok'])}"
        md_s = f"{r['magic_div_hits']}" + (f"({','.join(r['magic_divisors'])})" if r["magic_divisors"] else "")
        print(
            f"{r['target'] + '/' + r['func']:<44} {r['x64_steps']:6d} {tp:>7} {ir_s:>7} "
            f"{md_s:>13} {r['c_body_lines']:3d} {r['reduction_x64_to_ir_pct']:6.2f}% {r['elapsed_ms']:7.1f}  {chk}"
        )
    s = rep["summary"]
    print(
        f"\nGesamt: {s['total_x64_steps']} x64 -> {s['total_ir_before']}->{s['total_ir_after']} IR -> "
        f"{s['total_c_body_lines']} C L | MagicDiv={s['total_magic_div_hits']} | "
        f"CrossVM={s['all_cross_vm_ok']} SMT2={s['all_smt2_valid']} GCC={s['all_gcc_ok']} Parity={s['all_parity_ok']} "
        f"({rep['total_elapsed_ms']:.1f} ms)"
    )


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Unified End-to-End Devirtualization & Deobfuscation CLI.")
    ap.add_argument("--target", choices=("stack-vm", "reg-vm", "nested-vm", "obf-cff", "all"), default="all")
    ap.add_argument("--out-dir", type=Path, default=None, help="Optionales Ausgabeverzeichnis (Standard: TemporaryDirectory)")
    ap.add_argument("--json", action="store_true", help="Strukturierte JSON-Ausgabe")
    args = ap.parse_args(argv)

    rep = run_pipeline(target=args.target, out_dir=args.out_dir)
    if args.json:
        print(json.dumps(rep, indent=2, ensure_ascii=False))
    else:
        _print_matrix(rep)
    s = rep["summary"]
    ok = (
        s["all_match_trace"]
        and s["all_ast_eq_spec"]
        and s["all_smt2_valid"]
        and s["all_gcc_ok"]
        and s["all_parity_ok"]
        and s["all_cross_vm_ok"]
    )
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
