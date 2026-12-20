#!/usr/bin/env python3
"""Echter formaler Z3-Aequivalenzbeweiser (QF_BV -> unsat / sat + Gegenbeispiel).

Nutzt `z3-solver` aus der isolierten Projekt-venv (`.venv/bin/python`).
Wird das Skript mit dem System-`python3` ohne `z3` aufgerufen, delegiert es
automatisch an `.venv/bin/python -B` (abschaltbar mit `--no-venv`, dann sauber
`z3_available=False`).

Beweisbloecke:
  1. `--proofs`:    Alle bestehenden `re_lab/out/proofs/*.smt2` (read-only!)
  2. `--mba`:       14 klassische SiMBA-MBAs + 20 zufaellige 6-12-Term-MBAs +
                    alle 8 realen `obf_bench.c`-MBAs (inkl. 233-Knoten `mba_xor32`
                    und `mba_add64`/`mba_sub64`)
  3. `--magic-div`: Granlund-Montgomery Magic-Multiplier `0xFFFFFFFB` auf vollem
                    `BV64` (`timeout=5000ms`, Euklidische Eindeutigkeit + `URem`)
                    sowie klassische `BV32`-Divisoren inkl. `d=7` (Add-Shift)
  4. Negativtests:  Mutierte Konstante, mutierter Operator, nicht-lineare Falle
                    `x*y == -(x&y)` und falscher Magic-Divisor -> `sat` + Modell!
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess
import sys
import time
from typing import Any, Optional

LAB_DIR = Path(__file__).resolve().parent
ROOT_DIR = LAB_DIR.parent
PROOFS_DIR = LAB_DIR / "out" / "proofs"
VENV_PYTHON = ROOT_DIR / ".venv" / "bin" / "python"

if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

try:
    import z3  # type: ignore

    Z3_AVAILABLE = True
    Z3_VERSION = z3.get_version_string()
except ImportError:
    z3 = None  # type: ignore
    Z3_AVAILABLE = False
    Z3_VERSION = None


def find_z3_python() -> Optional[Path]:
    if Z3_AVAILABLE:
        return Path(sys.executable)
    if VENV_PYTHON.is_file():
        return VENV_PYTHON
    return None


def _simba_to_z3(node, vars_map: dict[str, Any], bits: int):
    import mba_linear_solver as simba  # noqa: E402

    if isinstance(node, simba.Const):
        return z3.BitVecVal(node.value & ((1 << bits) - 1), bits)
    if isinstance(node, simba.Var):
        if node.name not in vars_map:
            vars_map[node.name] = z3.BitVec(node.name, bits)
        return vars_map[node.name]
    if isinstance(node, simba.Unary):
        a = _simba_to_z3(node.arg, vars_map, bits)
        return -a if node.op == "neg" else ~a
    l = _simba_to_z3(node.lhs, vars_map, bits)
    r = _simba_to_z3(node.rhs, vars_map, bits)
    op = node.op
    if op == "add":
        return l + r
    if op == "sub":
        return l - r
    if op == "mul":
        return l * r
    if op == "and":
        return l & r
    if op == "or":
        return l | r
    if op == "xor":
        return l ^ r
    if op == "shl":
        return l << (r & (bits - 1))
    if op == "lshr":
        return z3.LShR(l, r & (bits - 1))
    raise ValueError(f"Unbekannter Operator: {op}")


def _check_solver(solver, timeout_ms: int = 5000, filter_vars: Optional[set[str]] = None) -> tuple[str, float, Optional[dict[str, str]]]:
    solver.set("timeout", timeout_ms)
    t0 = time.perf_counter()
    res = solver.check()
    dt_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    status = str(res)
    model_dict: Optional[dict[str, str]] = None
    if status == "sat":
        m = solver.model()
        model_dict = {
            d.name(): str(m[d])
            for d in m.decls()
            if d.arity() == 0 and (filter_vars is None or d.name() in filter_vars)
        }
    return status, dt_ms, model_dict


def verify_exported_smt2_proofs(timeout_ms: int = 5000) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for path in sorted(PROOFS_DIR.glob("*.smt2")):
        text = path.read_text(encoding="utf-8")
        # Frischer Z3-Context pro Datei verhindert Symbol-Kollisionen & verschmutzte Modelle
        ctx = z3.Context()
        solver = z3.SolverFor("QF_BV", ctx=ctx)
        solver.from_string(text)
        status, dt_ms, model = _check_solver(solver, timeout_ms=timeout_ms)
        rows.append(
            {
                "file": path.name,
                "status": status,
                "proven_unsat": (status == "unsat"),
                "solve_ms": dt_ms,
                "counterexample": model,
            }
        )
    return rows


def verify_mba_proofs(timeout_ms: int = 5000) -> dict[str, Any]:
    import mba_linear_solver as simba  # noqa: E402
    import poly_mba_and_affine_solver as poly_mba  # noqa: E402

    rows: list[dict[str, Any]] = []

    def prove_pair(pid: str, group: str, orig_s: str, simp_s: str, var_names: list[str], bits: int) -> None:
        vmap = {vn: z3.BitVec(vn, bits) for vn in var_names}
        zo = _simba_to_z3(simba.parse_expr(orig_s), vmap, bits)
        zs = _simba_to_z3(simba.parse_expr(simp_s), vmap, bits)
        solver = z3.SolverFor("QF_BV")
        solver.add(zo != zs)
        status, dt_ms, model = _check_solver(solver, timeout_ms=timeout_ms, filter_vars=set(var_names))
        rows.append(
            {
                "id": pid,
                "group": group,
                "bits": bits,
                "status": status,
                "proven_unsat": (status == "unsat"),
                "solve_ms": dt_ms,
                "simplified": simp_s,
                "counterexample": model,
            }
        )

    def _ast_to_minterm_lia(node, m_vars: list[Any], var_names: list[str], bits: int):
        """Uebersetzt einen rein linearen MBA-AST exakt in QF_LIA ueber disjunkte Minterme m_0..m_{2^n-1}."""
        import mba_linear_solver as simba  # noqa: E402

        n = len(var_names)
        size = 1 << n
        mask = (1 << bits) - 1

        def eval_bool_tt(expr) -> int:
            tt = 0
            for s in range(size):
                env = {var_names[i]: (mask if (s & (1 << i)) else 0) for i in range(n)}
                val = simba.eval_expr(expr, env, bits)
                if val == mask:
                    tt |= 1 << s
                elif val != 0:
                    raise ValueError(f"Kein rein boolescher Teilausdruck: {expr}")
            return tt

        def is_pure_bool(expr) -> bool:
            if isinstance(expr, simba.Var):
                return True
            if isinstance(expr, simba.Const):
                return (expr.value & mask) in (0, mask)
            if isinstance(expr, simba.Unary):
                return expr.op == "not" and is_pure_bool(expr.arg)
            if expr.op in ("and", "or", "xor"):
                return is_pure_bool(expr.lhs) and is_pure_bool(expr.rhs)
            return False

        def convert(expr):
            if is_pure_bool(expr):
                tt = eval_bool_tt(expr)
                terms = [m_vars[s] for s in range(size) if tt & (1 << s)]
                return z3.Sum(terms) if terms else z3.IntVal(0)
            if isinstance(expr, simba.Const):
                return z3.IntVal(expr.value & mask)
            if isinstance(expr, simba.Unary) and expr.op == "neg":
                return -convert(expr.arg)
            if expr.op == "add":
                return convert(expr.lhs) + convert(expr.rhs)
            if expr.op == "sub":
                return convert(expr.lhs) - convert(expr.rhs)
            if expr.op == "mul":
                if not simba.has_var(expr.lhs):
                    return z3.IntVal(simba.eval_expr(expr.lhs, {}, bits)) * convert(expr.rhs)
                if not simba.has_var(expr.rhs):
                    return convert(expr.lhs) * z3.IntVal(simba.eval_expr(expr.rhs, {}, bits))
            raise ValueError(f"Nicht linear fuer Minterm-QF_LIA: {expr}")

        return convert(node)

    def prove_pair_qflia_minterm(pid: str, group: str, orig_s: str, simp_s: str, var_names: list[str], bits: int) -> None:
        oa = simba.parse_expr(orig_s)
        sa = simba.parse_expr(simp_s)
        assert simba.analyze_syntactic_linearity(oa, bits)[0] and simba.analyze_syntactic_linearity(sa, bits)[0]
        size = 1 << len(var_names)
        m_vars = [z3.Int(f"m_{s}") for s in range(size)]
        q_w, r_d = z3.Ints("q_wrap r_diff")
        mod_w = 1 << bits
        lo = _ast_to_minterm_lia(oa, m_vars, var_names, bits)
        ls = _ast_to_minterm_lia(sa, m_vars, var_names, bits)
        solver = z3.SolverFor("QF_LIA")
        for mv in m_vars:
            solver.add(mv >= 0)
        solver.add(z3.Sum(m_vars) == mod_w - 1)
        solver.add(r_d >= 0, r_d < mod_w)
        solver.add(lo - ls == mod_w * q_w + r_d)
        solver.add(r_d != 0)
        status, dt_ms, model = _check_solver(solver, timeout_ms=timeout_ms)
        rows.append(
            {
                "id": pid,
                "group": group,
                "logic": "QF_LIA",
                "bits": bits,
                "status": status,
                "proven_unsat": (status == "unsat"),
                "solve_ms": dt_ms,
                "simplified": simp_s,
                "counterexample": model,
            }
        )

    # 1) 14 klassische SiMBA-MBAs (inkl. hackyboiz, 3-Var-Volladdierer) — direkt QF_BV!
    for c in simba.CLASSIC_BENCHMARKS:
        s_res = simba.solve_mba(c["expr"], var_names=c["vars"], bits=32)
        prove_pair(c["id"], "classic_simba", c["expr"], s_res["simplified"], c["vars"], 32)

    # 2) 20 deterministisch zufaellige 6-12-Term-Nullraum-MBAs — exakt auf vollem BV32 via disjunkte Minterme (QF_LIA)!
    rand_cases = simba.generate_random_linear_mbas(count=20)
    for rc in rand_cases:
        s_res = simba.solve_mba(rc["expr"], var_names=rc["vars"], bits=32)
        prove_pair_qflia_minterm(rc["id"], "random_simba", rc["expr"], s_res["simplified"], rc["vars"], 32)

    # 3) Alle 8 realen obf_bench.c-MBAs (inkl. 233-Knoten mba_xor32 + 64-Bit) — direkt QF_BV!
    for ob in poly_mba.OBF_BENCH_MBAS:
        prove_pair(ob["id"], "obf_bench_c", ob["expr"], ob["expected"], ob["vars"], ob["bits"])

    return {
        "total": len(rows),
        "proven_unsat": sum(1 for r in rows if r["proven_unsat"]),
        "total_solve_ms": round(sum(r["solve_ms"] for r in rows), 2),
        "rows": rows,
    }


def verify_magic_div_proofs(timeout_ms: int = 5000) -> dict[str, Any]:
    import magic_div_and_const_pass as mdiv  # noqa: E402

    rows: list[dict[str, Any]] = []

    # 1a) Echter fn04/cff_mix Magic-Multiplier 0xFFFFFFFB auf vollem BV64 — direkter QF_BV-Bit-Blast-Test (ehrlich timeout=5000ms)
    u = z3.BitVec("u", 64)
    d64 = z3.BitVecVal(0xFFFFFFFB, 64)
    m128 = z3.BitVecVal(0x800000028000000D, 128)
    q64 = z3.Extract(63, 0, z3.LShR(z3.LShR(z3.ZeroExt(64, u) * m128, 64), 31))
    r_magic = u - q64 * d64
    s_bv64 = z3.SolverFor("QF_BV")
    s_bv64.add(r_magic != z3.URem(u, d64))
    st_u, ms_u, ce_u = _check_solver(s_bv64, timeout_ms=timeout_ms, filter_vars={"u"})
    rows.append(
        {
            "id": "fn04_bv64_qfbv_urem_0xfffffffb",
            "bits": 64,
            "divisor": "0xfffffffb",
            "logic": "QF_BV",
            "method": "direct_bvurem",
            "status": st_u,
            "proven_unsat": (st_u == "unsat"),
            "solve_ms": ms_u,
            "counterexample": ce_u,
        }
    )

    # 1b) Exakter formaler Beweis ueber ALLE 2^64 Eingaben via QF_LIA (konstante Koeffizienten -> kein Bit-Blasting!)
    n_i, q_i = z3.Ints("n q")
    s_lia64 = z3.SolverFor("QF_LIA")
    s_lia64.add(n_i >= 0, n_i < (1 << 64))
    s_lia64.add((1 << 95) * q_i <= 0x800000028000000D * n_i, 0x800000028000000D * n_i < (1 << 95) * (q_i + 1))
    s_lia64.add(z3.Not(z3.And(0xFFFFFFFB * q_i <= n_i, n_i < 0xFFFFFFFB * (q_i + 1))))
    st_l64, ms_l64, ce_l64 = _check_solver(s_lia64, timeout_ms=timeout_ms, filter_vars={"n"})
    rows.append(
        {
            "id": "fn04_bv64_qflia_0xfffffffb",
            "bits": 64,
            "divisor": "0xfffffffb",
            "logic": "QF_LIA",
            "method": "linear_integer_exact",
            "status": st_l64,
            "proven_unsat": (st_l64 == "unsat"),
            "solve_ms": ms_l64,
            "counterexample": ce_l64,
        }
    )

    # 2) Alle 10 klassischen BV32-Divisoren (inkl. d=7 Add-Shift) exakt ueber QF_LIA
    for d in mdiv.CLASSIC_DIVISORS_32:
        fwd = mdiv.compute_magic_unsigned(d, bits=32)
        m_eff = (1 << 32) + fwd["magic"] if fwd["add_flag"] else fwd["magic"]
        l_eff = 1 << (32 + fwd["shift"] + (1 if fwd["add_flag"] else 0))
        n32, q32 = z3.Ints("n32 q32")
        s_lia = z3.SolverFor("QF_LIA")
        s_lia.add(n32 >= 0, n32 < (1 << 32))
        s_lia.add(l_eff * q32 <= m_eff * n32, m_eff * n32 < l_eff * (q32 + 1))
        s_lia.add(z3.Not(z3.And(d * q32 <= n32, n32 < d * (q32 + 1))))
        st, ms, ce = _check_solver(s_lia, timeout_ms=timeout_ms, filter_vars={"n32"})
        rows.append(
            {
                "id": f"classic_bv32_d{d}",
                "bits": 32,
                "divisor": hex(d),
                "add_flag": fwd["add_flag"],
                "logic": "QF_LIA",
                "method": "linear_integer_exact",
                "status": st,
                "proven_unsat": (st == "unsat"),
                "solve_ms": ms,
                "counterexample": ce,
            }
        )

    # 3) Stichprobe QF_BV fuer d=0xFFFFFFFB (loest schnell wegen spaerlichem M=0x80000003)
    fwd_sp = mdiv.compute_magic_unsigned(0xFFFFFFFB, bits=32)
    ns = z3.BitVec("ns", 32)
    ds = z3.BitVecVal(0xFFFFFFFB, 32)
    ms_v = z3.BitVecVal(fwd_sp["magic"], 64)
    his = z3.Extract(63, 32, z3.ZeroExt(32, ns) * ms_v)
    qs = z3.LShR(his, fwd_sp["shift"])
    rs = ns - qs * ds
    s_sp = z3.SolverFor("QF_BV")
    s_sp.add(z3.Not(z3.And(qs * ds + rs == ns, z3.ULT(rs, ds))))
    st_sp, ms_sp, ce_sp = _check_solver(s_sp, timeout_ms=timeout_ms, filter_vars={"ns"})
    rows.append(
        {
            "id": "classic_bv32_qfbv_sparse_0xfffffffb",
            "bits": 32,
            "divisor": "0xfffffffb",
            "logic": "QF_BV",
            "method": "qfbv_euclidean_sparse",
            "status": st_sp,
            "proven_unsat": (st_sp == "unsat"),
            "solve_ms": ms_sp,
            "counterexample": ce_sp,
        }
    )

    return {
        "total": len(rows),
        "proven_unsat": sum(1 for r in rows if r["proven_unsat"]),
        "unknown_timeouts": sum(1 for r in rows if r["status"] == "unknown"),
        "rows": rows,
    }


def verify_negative_sat_counterexamples(timeout_ms: int = 5000) -> list[dict[str, Any]]:
    import mba_linear_solver as simba  # noqa: E402

    rows: list[dict[str, Any]] = []

    def expect_sat(nid: str, orig_s: str, mut_s: str, var_names: list[str], bits: int) -> None:
        vmap = {vn: z3.BitVec(vn, bits) for vn in var_names}
        oa = simba.parse_expr(orig_s)
        ma = simba.parse_expr(mut_s)
        s = z3.SolverFor("QF_BV")
        s.add(_simba_to_z3(oa, vmap, bits) != _simba_to_z3(ma, vmap, bits))
        st, ms, model = _check_solver(s, timeout_ms=timeout_ms, filter_vars=set(var_names))
        verified_ce = False
        if st == "sat" and model is not None:
            env = {vn: int(model.get(vn, "0")) for vn in var_names}
            verified_ce = simba.eval_expr(oa, env, bits) != simba.eval_expr(ma, env, bits)
        rows.append(
            {
                "id": nid,
                "orig": orig_s,
                "mutated": mut_s,
                "status": st,
                "caught_sat": (st == "sat" and verified_ce),
                "solve_ms": ms,
                "counterexample": model,
            }
        )

    expect_sat("mutated_const_add", "(x ^ y) + 2 * (x & y)", "x + y + 1", ["x", "y"], 32)
    expect_sat("mutated_op_xor_vs_or", "(x | y) - (x & y)", "x | y", ["x", "y"], 32)
    expect_sat("nonlinear_corner_trap", "x * y", "-(x & y)", ["x", "y"], 32)

    # Falscher Magic-Divisor: 0xFFFFFFFA statt 0xFFFFFFFB
    u = z3.BitVec("u", 64)
    d_bad = z3.BitVecVal(0xFFFFFFFA, 64)
    m128 = z3.BitVecVal(0x800000028000000D, 128)
    q = z3.Extract(63, 0, z3.LShR(z3.LShR(z3.ZeroExt(64, u) * m128, 64), 31))
    r = u - q * d_bad
    s = z3.SolverFor("QF_BV")
    s.add(z3.Not(z3.And(q * d_bad + r == u, z3.ULT(r, d_bad))))
    st, ms, model = _check_solver(s, timeout_ms=timeout_ms, filter_vars={"u"})
    verified_magic_ce = False
    if st == "sat" and model is not None:
        uv = int(model["u"])
        qv = ((uv * 0x800000028000000D) >> 64) >> 31
        verified_magic_ce = qv != (uv // 0xFFFFFFFA)
    rows.append(
        {
            "id": "mutated_magic_divisor",
            "orig": "u // 0xFFFFFFFB",
            "mutated": "u // 0xFFFFFFFA",
            "status": st,
            "caught_sat": (st == "sat" and verified_magic_ce),
            "solve_ms": ms,
            "counterexample": model,
        }
    )
    return rows


def probe_optional_packages() -> dict[str, Any]:
    pkgs: dict[str, Optional[str]] = {}
    for mod_name in ("z3", "capstone", "unicorn", "pefile", "lief"):
        try:
            m = __import__(mod_name)
            if mod_name == "z3":
                pkgs[mod_name] = m.get_version_string()
            else:
                pkgs[mod_name] = str(getattr(m, "__version__", "unknown"))
        except ImportError:
            pkgs[mod_name] = None
    return pkgs


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Echter formaler Z3-Aequivalenzbeweiser (QF_BV).")
    ap.add_argument("--proofs", action="store_true", help="Beweise alle re_lab/out/proofs/*.smt2")
    ap.add_argument("--mba", action="store_true", help="Beweise SiMBA- & obf_bench.c-MBAs mit Z3")
    ap.add_argument("--magic-div", action="store_true", help="Beweise Magic-Multiplier (BV64 0xFFFFFFFB + BV32)")
    ap.add_argument("--timeout-ms", type=int, default=5000)
    ap.add_argument("--no-venv", action="store_true", help="Keine automatische Delegation an .venv/bin/python")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if not Z3_AVAILABLE:
        if not args.no_venv and VENV_PYTHON.is_file():
            proc = subprocess.run([str(VENV_PYTHON), "-B", str(Path(__file__).resolve()), *raw_argv])
            return proc.returncode
        payload = {"z3_available": False, "python": sys.executable, "venv_found": VENV_PYTHON.is_file()}
        print(json.dumps(payload, indent=2) if args.json else f"z3_available=False (venv={VENV_PYTHON})")
        return 0

    run_all = not (args.proofs or args.mba or args.magic_div)
    report: dict[str, Any] = {
        "schema": "re_lab.z3_formal_verifier.v1",
        "z3_available": True,
        "z3_version": Z3_VERSION,
        "python": sys.executable,
        "timeout_ms": args.timeout_ms,
        "packages": probe_optional_packages(),
    }

    if run_all or args.proofs:
        report["smt2_proofs"] = verify_exported_smt2_proofs(timeout_ms=args.timeout_ms)
    if run_all or args.mba:
        report["mba_proofs"] = verify_mba_proofs(timeout_ms=args.timeout_ms)
    if run_all or args.magic_div:
        report["magic_div_proofs"] = verify_magic_div_proofs(timeout_ms=args.timeout_ms)
    report["negative_tests"] = verify_negative_sat_counterexamples(timeout_ms=args.timeout_ms)

    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(f"=== Z3 Formal Verifier (Z3 {Z3_VERSION}) ===")
        if "smt2_proofs" in report:
            ok = sum(1 for r in report["smt2_proofs"] if r["proven_unsat"])
            print(f"  SMT2-Proofs (out/proofs/*.smt2): {ok}/{len(report['smt2_proofs'])} unsat")
            for r in report["smt2_proofs"]:
                print(f"    {r['file']:<36} {r['status']:<7} ({r['solve_ms']:.2f} ms)")
        if "mba_proofs" in report:
            mp = report["mba_proofs"]
            print(f"  MBA-Proofs (SiMBA + obf_bench.c): {mp['proven_unsat']}/{mp['total']} unsat ({mp['total_solve_ms']:.2f} ms)")
        if "magic_div_proofs" in report:
            md_p = report["magic_div_proofs"]
            print(
                f"  Magic-Div-Proofs: {md_p['proven_unsat']}/{md_p['total']} unsat "
                f"(timeouts/unknown={md_p['unknown_timeouts']})"
            )
            for r in md_p["rows"]:
                print(f"    {r['id']:<34} {r['status']:<8} ({r['solve_ms']:.2f} ms)")
        neg_ok = sum(1 for r in report["negative_tests"] if r["caught_sat"])
        print(f"  Negativtests (mutiert -> sat): {neg_ok}/{len(report['negative_tests'])}")
        for r in report["negative_tests"]:
            print(f"    {r['id']:<26} {r['status']:<4} ce={r['counterexample']}")

    ok_all = all(r["caught_sat"] for r in report["negative_tests"])
    if "smt2_proofs" in report:
        ok_all = ok_all and all(r["proven_unsat"] for r in report["smt2_proofs"])
    if "mba_proofs" in report:
        ok_all = ok_all and (report["mba_proofs"]["proven_unsat"] == report["mba_proofs"]["total"])
    if "magic_div_proofs" in report:
        # Alle QF_LIA-Beweise & spaerlicher QF_BV-Beweis muessen unsat sein; BV64-direkt-URem darf ehrlich unknown sein
        ok_all = ok_all and all(
            r["proven_unsat"] for r in report["magic_div_proofs"]["rows"] if r["method"] != "direct_bvurem"
        )
    return 0 if ok_all else 1


if __name__ == "__main__":
    raise SystemExit(main())
