#!/usr/bin/env python3
"""Meilenstein-Benchmark der 3 unabhaengigen VM-Devirtualisierungs-Paradigmen (Welle 30).

Vergleicht alle 3 im RE-Lab aufgebauten Paradigmen auf allen 6 VM-Funktionen
(`toy_stack_vm.dll`, `toy_reg_vm.dll`, `toy_nested_vm_demo.dll` x
`pure_mix` / `bitwise`) — ohne Schreiben in `re_lab/out/` (Default:
`TemporaryDirectory`, optional `--out-dir <dir>`) und ohne Veraendern von
Altmodulen oder DLLs:
  - **Paradigma A (Pure-Python Trace-Lifting):** `devirt_pipeline.py` (`21_`/`36_`/`48_`)
  - **Paradigma B (Unicorn-2 Auto-Dumped Trace-Bridge):** `unicorn_vm_devirt_bridge.py` (`75_`)
  - **Paradigma C (Zero-Source Handler-Semantics-Lifting):**
    `learned_vm_ir_lifter.py` (`81_`) & `nested_vm_sem_lifter.py` (`84_`)

Beweist formale **Z3 `QF_BV` `unsat`**-Aequivalenz ueber **alle 3 Paare je
Funktion (`A == B`, `B == C`, `A == C` = `18/18` Paar-Beweise)** mit frischem
`z3.Context()`, prueft live Unicorn-2-DLL-Paritaet und vergleicht ehrlich
Wall-Time (`ms`), IR-Instruktionen, C11-Zeilen, Z3-Beweiszeit (`ms`),
Code-Abhaengigkeit und Generalisierbarkeit.

Delegiert unter System-`python3` automatisch an `.venv/bin/python -B`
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

if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

try:
    import unicorn  # type: ignore  # noqa: F401
    import z3  # type: ignore

    BACKEND_AVAILABLE = True
except ImportError:
    z3 = None  # type: ignore
    BACKEND_AVAILABLE = False

import devirt_pipeline as dp  # noqa: E402
import equiv_checker_smt2 as eq  # noqa: E402
import ir_to_c_decompiler as ir2c  # noqa: E402
import learned_vm_ir_lifter as lv  # noqa: E402
import nested_vm_sem_lifter as nsl  # noqa: E402
import unicorn_capstone_backend as ucb  # noqa: E402
import unicorn_vm_devirt_bridge as uvdb  # noqa: E402
from win_pe_emu_harness import load_pe64_image  # noqa: E402

TARGETS = ("stack-vm", "reg-vm", "nested-vm")
U32_MASK = 0xFFFFFFFF

# Einheitliche Zuordnung der 6 VM-Funktionen auf die Artefakte der 3 Paradigmen
FUNC_MAP: list[dict[str, Any]] = [
    {
        "target": "stack-vm",
        "kind": "pure_mix",
        "dll": LAB_DIR / "toy_stack_vm.dll",
        "export": "vm_pure_mix",
        "fn_a": "toy_vm_x64_pure_mix",
        "fn_b": "uc_stack_vm_pure_mix",
        "fn_c": "learned_stack_vm_pure_mix",
    },
    {
        "target": "stack-vm",
        "kind": "bitwise",
        "dll": LAB_DIR / "toy_stack_vm.dll",
        "export": "vm_bitwise_func",
        "fn_a": "toy_vm_x64_bitwise_merged",
        "fn_b": "uc_stack_vm_bitwise_merged",
        "fn_c": "learned_stack_vm_bitwise_merged",
    },
    {
        "target": "reg-vm",
        "kind": "pure_mix",
        "dll": LAB_DIR / "toy_reg_vm.dll",
        "export": "reg_vm_pure_mix",
        "fn_a": "toy_reg_vm_x64_pure_mix",
        "fn_b": "uc_reg_vm_pure_mix",
        "fn_c": "learned_reg_vm_pure_mix",
    },
    {
        "target": "reg-vm",
        "kind": "bitwise",
        "dll": LAB_DIR / "toy_reg_vm.dll",
        "export": "reg_vm_bitwise_func",
        "fn_a": "toy_reg_vm_x64_bitwise_merged",
        "fn_b": "uc_reg_vm_bitwise_merged",
        "fn_c": "learned_reg_vm_bitwise_merged",
    },
    {
        "target": "nested-vm",
        "kind": "pure_mix",
        "dll": LAB_DIR / "toy_nested_vm_demo.dll",
        "export": "nested_vm_mix",
        "fn_a": "toy_nested_vm_x64_pure_mix",
        "fn_b": "uc_nested_vm_pure_mix",
        "fn_c": "learned_nested_pure_mix",
    },
    {
        "target": "nested-vm",
        "kind": "bitwise",
        "dll": LAB_DIR / "toy_nested_vm_demo.dll",
        "export": "nested_vm_bitwise",
        "fn_a": "toy_nested_vm_x64_bitwise_merged",
        "fn_b": "uc_nested_vm_bitwise_merged",
        "fn_c": "learned_nested_bitwise_merged",
    },
]


def find_backend_python() -> Optional[Path]:
    """Gibt den Interpreter mit Unicorn, Capstone und Z3 zurueck."""
    if BACKEND_AVAILABLE:
        return Path(sys.executable)
    if VENV_PYTHON.is_file():
        return VENV_PYTHON
    return None


def _z3_prove_ll_pair(ll_text_1: str, ll_text_2: str) -> dict[str, Any]:
    """Beweist `ll_text_1 == ll_text_2` formal ueber alle BV32/BV64 per Z3 `QF_BV`."""
    fn1 = ir2c.parse_llvm_ir(ll_text_1)
    fn2 = ir2c.parse_llvm_ir(ll_text_2)
    sym1 = eq.ir_func_to_sym(fn1)
    sym2 = eq.ir_func_to_sym(fn2)

    s_ret = eq.smt_sort(eq.TY_BITS[fn1.ret_ty])
    lines = ["(set-logic QF_BV)"]
    for pty, pname in fn1.params:
        lines.append(f"(declare-const {pname.lstrip('%')} {eq.smt_sort(eq.TY_BITS[pty])})")
    lines.append(f"(define-fun p1_fn () {s_ret} {eq.sym_to_smt2_let(sym1)})")
    lines.append(f"(define-fun p2_fn () {s_ret} {eq.sym_to_smt2_let(sym2)})")
    lines.append("(assert (not (= p1_fn p2_fn)))")
    lines.append("(check-sat)")
    smt_text = "\n".join(lines) + "\n"

    ctx = z3.Context()
    solver = z3.Solver(ctx=ctx)
    solver.set("timeout", 5000)
    solver.from_string(smt_text)
    t0 = time.perf_counter()
    res = solver.check()
    dt_ms = (time.perf_counter() - t0) * 1000.0
    return {
        "result": str(res),
        "unsat": (res == z3.unsat),
        "z3_ms": round(dt_ms, 3),
    }


def _check_live_dll_with_ir_oracle(
    dll_path: Path,
    export_name: str,
    kind: str,
    rng: random.Random,
) -> dict[str, Any]:
    """Vergleicht live Unicorn-2-Ausfuehrung der echten DLL gegen das Referenz-Orakel."""
    pe = load_pe64_image(dll_path, target_base=ucb.LOAD_BASE)
    mu = ucb.map_loaded_pe_to_unicorn(pe)
    rmap = ucb._uc_reg_map()
    entry = pe.exports[export_name]
    if kind == "pure_mix":
        vecs = [[0], [1], [0xFFFFFFFF], [0x80000000], [0x12345678]] + [[rng.getrandbits(32)] for _ in range(19)]
        exp = [dp._ref_pure_mix(v[0]) for v in vecs]
    else:
        vecs = [
            [0xF0F0AA55, 0x0FF055AA, 0],
            [0xF0F0AA55, 0x0FF055AA, 1],
            [0xF0F0AA55, 0x0FF055AA, 2],
            [0xF0F0AA55, 0x0FF055AA, 9],
        ] + [[rng.getrandbits(32), rng.getrandbits(32), rng.choice([0, 1, 2, 3, 0xFFFFFFFF])] for _ in range(20)]
        exp = [dp._ref_bitwise(v[0], v[1], v[2]) for v in vecs]

    got: list[int] = []
    for vec in vecs:
        ucb._reset_uc_state(mu, pe, vec, rmap)
        mu.emu_start(entry, pe.ret_sentinel, count=50000)
        got.append(mu.reg_read(rmap["rax"]) & U32_MASK)
    return {"vectors": len(vecs), "live_parity_ok": (got == exp)}


def run_benchmark(target: str = "all", out_dir: Optional[Path] = None) -> dict[str, Any]:
    """Fuehrt alle 3 Paradigmen auf den gewaehlten VMs aus und beweist 3×6=18 Z3-Paare."""
    selected = list(TARGETS) if target == "all" else [target]
    selected_specs = [s for s in FUNC_MAP if s["target"] in selected]
    ctx_mgr = tempfile.TemporaryDirectory(prefix="vmp_3paradigm_") if out_dir is None else None
    work_dir = Path(ctx_mgr.name) if ctx_mgr is not None else out_dir
    assert work_dir is not None
    dir_a = work_dir / "paradigm_a"
    dir_b = work_dir / "paradigm_b"
    dir_c = work_dir / "paradigm_c"
    for d in (dir_a, dir_b, dir_c):
        d.mkdir(parents=True, exist_ok=True)
    rng = random.Random(20261230)

    try:
        # 1) Paradigma A: Pure-Python Trace-Lifting (devirt_pipeline.py)
        rows_a: dict[str, dict[str, Any]] = {}
        t_a_by_target: dict[str, float] = {}
        for t in selected:
            ta0 = time.perf_counter()
            rep_a = dp.run_pipeline(target=t, out_dir=dir_a / t)
            t_a_by_target[t] = (time.perf_counter() - ta0) * 1000.0
            for r in rep_a["rows"]:
                ll_txt = Path(r["ll_path"]).read_text(encoding="utf-8")
                rows_a[r["func"]] = {
                    "ir_insts": r["ir_after"],
                    "c_lines": r["c_body_lines"],
                    "gcc_ok": bool(r["gcc_ok"]),
                    "parity_ok": bool(r["parity_ok"]),
                    "ll_text": ll_txt,
                    "wall_ms_target": round(t_a_by_target[t], 1),
                }

        # 2) Paradigma B: Unicorn-2 Auto-Dumped Trace-Bridge (unicorn_vm_devirt_bridge.py)
        rows_b: dict[str, dict[str, Any]] = {}
        t_b_by_target: dict[str, float] = {}
        for t in selected:
            tb0 = time.perf_counter()
            rep_b = uvdb.run_bridge(target=t, out_dir=dir_b / t)
            t_b_by_target[t] = (time.perf_counter() - tb0) * 1000.0
            for r in rep_b["functions"]:
                ll_txt = Path(r["ll_path"]).read_text(encoding="utf-8")
                rows_b[r["func"]] = {
                    "ir_insts": r["ir_after"],
                    "c_lines": r["c_body_lines"],
                    "gcc_ok": bool(r["gcc_ok"]),
                    "parity_ok": bool(r["parity_ok"] and r["live_dll_parity_ok"]),
                    "ll_text": ll_txt,
                    "wall_ms_target": round(t_b_by_target[t], 1),
                }

        # 3) Paradigma C: Zero-Source Handler-Semantics-Lifting (learned_vm_ir_lifter & nested_vm_sem_lifter)
        rows_c: dict[str, dict[str, Any]] = {}
        t_c_by_target: dict[str, float] = {}
        for t in selected:
            tc0 = time.perf_counter()
            if t in ("stack-vm", "reg-vm"):
                rep_c = lv.run_lifter(target=t, out_dir=dir_c / t)
            else:
                rep_c = nsl.run_nested_lifter(target="all", out_dir=dir_c / t)
            t_c_by_target[t] = (time.perf_counter() - tc0) * 1000.0
            for r in rep_c["functions"]:
                ll_path = dir_c / t / f"{r['func']}.ll"
                rows_c[r["func"]] = {
                    "ir_insts": r["ir_insts"],
                    "c_lines": r["c_body_lines"],
                    "gcc_ok": bool(r["gcc_ok"]),
                    "parity_ok": bool(r["live_parity_ok"]),
                    "ll_text": ll_path.read_text(encoding="utf-8"),
                    "wall_ms_target": round(t_c_by_target[t], 1),
                }

        # 4) 3-Paar-Z3-QF_BV-Beweise pro Funktion (A==B, B==C, A==C -> 18/18 bei --target all)
        comparison_rows: list[dict[str, Any]] = []
        total_pairs = 0
        unsat_pairs = 0
        total_live_vecs = 0
        all_live_ok = True
        for sp in selected_specs:
            ra = rows_a[sp["fn_a"]]
            rb = rows_b[sp["fn_b"]]
            rc = rows_c[sp["fn_c"]]
            p_ab = _z3_prove_ll_pair(ra["ll_text"], rb["ll_text"])
            p_bc = _z3_prove_ll_pair(rb["ll_text"], rc["ll_text"])
            p_ac = _z3_prove_ll_pair(ra["ll_text"], rc["ll_text"])
            total_pairs += 3
            unsat_pairs += sum(1 for p in (p_ab, p_bc, p_ac) if p["unsat"])
            live = _check_live_dll_with_ir_oracle(sp["dll"], sp["export"], sp["kind"], rng)
            total_live_vecs += live["vectors"]
            all_live_ok = all_live_ok and live["live_parity_ok"]

            comparison_rows.append({
                "target": sp["target"],
                "kind": sp["kind"],
                "dll": sp["dll"].name,
                "export": sp["export"],
                "paradigm_a": {"func": sp["fn_a"], "ir_insts": ra["ir_insts"], "c_lines": ra["c_lines"], "gcc_ok": ra["gcc_ok"], "parity_ok": ra["parity_ok"]},
                "paradigm_b": {"func": sp["fn_b"], "ir_insts": rb["ir_insts"], "c_lines": rb["c_lines"], "gcc_ok": rb["gcc_ok"], "parity_ok": rb["parity_ok"]},
                "paradigm_c": {"func": sp["fn_c"], "ir_insts": rc["ir_insts"], "c_lines": rc["c_lines"], "gcc_ok": rc["gcc_ok"], "parity_ok": rc["parity_ok"]},
                "z3_pairs": {"A_eq_B": p_ab, "B_eq_C": p_bc, "A_eq_C": p_ac},
                "live_dll_vectors": live["vectors"],
                "live_dll_parity_ok": live["live_parity_ok"],
            })
    finally:
        if ctx_mgr is not None:
            ctx_mgr.cleanup()

    all_ok = (
        unsat_pairs == total_pairs
        and all_live_ok
        and all(
            r[pk]["gcc_ok"] and r[pk]["parity_ok"]
            for r in comparison_rows
            for pk in ("paradigm_a", "paradigm_b", "paradigm_c")
        )
    )
    return {
        "status": "ok",
        "all_ok": all_ok,
        "z3_version": z3.get_version_string(),
        "targets_evaluated": selected,
        "function_count": len(comparison_rows),
        "wall_ms_by_paradigm": {
            "A_pure_python_trace": round(sum(t_a_by_target.values()), 1),
            "B_unicorn_trace_bridge": round(sum(t_b_by_target.values()), 1),
            "C_zero_source_semantics": round(sum(t_c_by_target.values()), 1),
        },
        "wall_ms_per_target": {
            t: {
                "A": round(t_a_by_target[t], 1),
                "B": round(t_b_by_target[t], 1),
                "C": round(t_c_by_target[t], 1),
            }
            for t in selected
        },
        "z3_pairs_unsat": unsat_pairs,
        "z3_pairs_total": total_pairs,
        "live_dll_vectors": total_live_vecs,
        "all_live_dll_ok": all_live_ok,
        "functions": comparison_rows,
    }


def _print_text_report(report: dict[str, Any]) -> None:
    """Gibt die 3×6-Vergleichsmatrix und Z3-Paar-Beweise kompakt auf stdout aus."""
    wm = report["wall_ms_by_paradigm"]
    print(
        f"3-Paradigm-Devirt-Benchmark | Z3 {report['z3_version']} | all_ok={report['all_ok']} | "
        f"pairs={report['z3_pairs_unsat']}/{report['z3_pairs_total']} unsat | "
        f"live={report['live_dll_vectors']}({report['all_live_dll_ok']})"
    )
    print(
        f"[wall_ms] A(Pure-Py Trace)={wm['A_pure_python_trace']}ms | "
        f"B(Unicorn Trace)={wm['B_unicorn_trace_bridge']}ms | "
        f"C(Zero-Src Sem)={wm['C_zero_source_semantics']}ms"
    )
    for r in report["functions"]:
        pa, pb, pc = r["paradigm_a"], r["paradigm_b"], r["paradigm_c"]
        zp = r["z3_pairs"]
        print(
            f"[{r['target']:9s}:{r['kind']:8s}] "
            f"A(IR={pa['ir_insts']:2d},C={pa['c_lines']}L) | "
            f"B(IR={pb['ir_insts']:2d},C={pb['c_lines']}L) | "
            f"C(IR={pc['ir_insts']:2d},C={pc['c_lines']}L) | "
            f"Z3:AB={zp['A_eq_B']['result']}({zp['A_eq_B']['z3_ms']}ms) "
            f"BC={zp['B_eq_C']['result']}({zp['B_eq_C']['z3_ms']}ms) "
            f"AC={zp['A_eq_C']['result']}({zp['A_eq_C']['z3_ms']}ms)"
        )


def main(argv: Optional[list[str]] = None) -> int:
    """CLI-Einstiegspunkt mit automatischer `.venv`-Delegation und `--no-venv`-Fallback."""
    parser = argparse.ArgumentParser(description="Meilenstein-Benchmark: 3 VM-Devirtualisierungs-Paradigmen")
    parser.add_argument("--target", choices=("all",) + TARGETS, default="all", help="Ziel-VM")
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

    report = run_benchmark(target=args.target, out_dir=args.out_dir)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        _print_text_report(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
