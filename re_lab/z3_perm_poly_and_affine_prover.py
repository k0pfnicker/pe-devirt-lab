#!/usr/bin/env python3
"""Z3-Beweiser fuer Permutationspolynome, affine Mod-2^w-Inversen & Hash-Finalizer.

Prueft rein formal ueber `z3-solver` (`.venv/bin/python`, read-only):
  1. **Bijektivitaet affiner Abbildungen** `a*x + b mod 2^w` (`BV32`/`BV64`):
     `a` ungerade -> `exists x != y: P(x) == P(y)` ist `unsat`; beide
     Roundtrips `P_inv(P(x)) == x` und `P(P_inv(x)) == x` sind `unsat`.
     `a` gerade -> `sat` mit verifiziertem Kollisionspaar `(x, y)`.
  2. **Rivest/Klimov-Shamir-Permutationspolynome** `a0 + a1*x + a2*x^2 + a3*x^3 mod 2^w`:
     bijektive Instanzen -> `unsat` (inkl. Hensel-Lifting-Preimage-Eindeutigkeit);
     verletzte Kriterien (`a1` gerade, `a2` ungerade, `a2+a3` ungerade) -> `sat`
     mit konkretem Kollisionspaar `(x, y)`.
  3. **Reversible Hash-Finalizer-Inversion** (`Murmur3 fmix32`,
     `toy_fwd_provider.dll:prov_hash_u32`, `SplitMix64` / `prov_mix_u64`):
     Z3 loest `f(x) == y_target` nach `x`, beweist Eindeutigkeit
     (`f(x') == y_target && x' != x -> unsat`) und gleicht gegen die
     geschlossene algebraische Inverse (`modinv_pow2` + Xorshift-Unwind) ab.

Bei Aufruf mit System-`python3` erfolgt eine automatische Delegation an
`.venv/bin/python -B` (abschaltbar mit `--no-venv`).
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
    """Liefert den Python-Interpreter mit verfuegbarem `z3-solver` oder `None`."""
    if Z3_AVAILABLE:
        return Path(sys.executable)
    if VENV_PYTHON.is_file():
        return VENV_PYTHON
    return None


def _check_solver(
    solver: Any,
    timeout_ms: int = 8000,
    vars_only: Optional[dict[str, Any]] = None,
) -> tuple[str, float, Optional[dict[str, int]]]:
    """Fuehrt `solver.check()` mit Timeout aus und extrahiert ggf. ein Int-Modell."""
    solver.set("timeout", timeout_ms)
    t0 = time.perf_counter()
    res = solver.check()
    dt_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    status = str(res)
    model_vals: Optional[dict[str, int]] = None
    if status == "sat":
        m = solver.model()
        if vars_only is not None:
            model_vals = {
                k: m.eval(v, model_completion=True).as_long()
                for k, v in vars_only.items()
            }
        else:
            model_vals = {
                d.name(): m[d].as_long()
                for d in m.decls()
                if d.arity() == 0
            }
    return status, dt_ms, model_vals


def _eval_poly_py(coeffs: list[int], x: int, bits: int) -> int:
    """Horner-Auswertung eines Polynoms modulo `2^bits` in Python."""
    mask = (1 << bits) - 1
    acc = 0
    for c in reversed(coeffs):
        acc = (acc * x + c) & mask
    return acc


def _eval_poly_z3(coeffs: list[int], x: Any, bits: int, ctx: Any) -> Any:
    """Horner-Konstruktion eines Polynoms modulo `2^bits` als Z3-Bitvektor."""
    acc = z3.BitVecVal(0, bits, ctx=ctx)
    for c in reversed(coeffs):
        acc = acc * x + z3.BitVecVal(c & ((1 << bits) - 1), bits, ctx=ctx)
    return acc


def prove_affine_maps(timeout_ms: int = 8000) -> list[dict[str, Any]]:
    """Beweist Bijektivitaet, Roundtrip-Inversen und Kollisionen affiner Abbildungen."""
    import poly_mba_and_affine_solver as pma  # noqa: E402

    specs = [
        ("aff32_obf_mix_odd", 32, 0x45D9F3B, 0x12345678, True),
        ("aff64_golden_odd", 64, 0x9E3779B97F4A7C15, 0xBF58476D1CE4E5B9, True),
        ("aff32_even_a", 32, 0x45D9F3A, 0x12345678, False),
        ("aff32_even_10002", 32, 0x10002, 0x33, False),
    ]
    rows: list[dict[str, Any]] = []
    for name, bits, a, b, expect_bij in specs:
        mask = (1 << bits) - 1
        a_m = a & mask
        b_m = b & mask
        ctx = z3.Context()
        x = z3.BitVec("x", bits, ctx=ctx)
        y = z3.BitVec("y", bits, ctx=ctx)
        az = z3.BitVecVal(a_m, bits, ctx=ctx)
        bz = z3.BitVecVal(b_m, bits, ctx=ctx)
        s_bij = z3.SolverFor("QF_BV", ctx=ctx)
        s_bij.add(x != y, (az * x + bz) == (az * y + bz))
        st_bij, ms_bij, model = _check_solver(s_bij, timeout_ms=timeout_ms, vars_only={"x": x, "y": y})

        inv_info = pma.invert_affine(a_m, b_m, bits=bits, verify_samples=0)
        entry: dict[str, Any] = {
            "name": name,
            "bits": bits,
            "a_hex": f"0x{a_m:x}",
            "b_hex": f"0x{b_m:x}",
            "expected_bijective": expect_bij,
            "bijectivity_status": st_bij,
            "bij_ms": ms_bij,
            "a_inv_hex": inv_info["a_inv"],
            "b_inv_hex": inv_info["b_inv"],
            "inv_comp_status": None,
            "enc_comp_status": None,
            "collision": None,
            "collision_verified": False,
        }
        if inv_info["invertible"]:
            a_inv = inv_info["a_inv_dec"]
            b_inv = inv_info["b_inv_dec"]
            aiz = z3.BitVecVal(a_inv, bits, ctx=ctx)
            biz = z3.BitVecVal(b_inv, bits, ctx=ctx)
            s_rt1 = z3.SolverFor("QF_BV", ctx=ctx)
            s_rt1.add((aiz * (az * x + bz) + biz) != x)
            st_rt1, ms_rt1, _ = _check_solver(s_rt1, timeout_ms=timeout_ms)
            s_rt2 = z3.SolverFor("QF_BV", ctx=ctx)
            s_rt2.add((az * (aiz * x + biz) + bz) != x)
            st_rt2, ms_rt2, _ = _check_solver(s_rt2, timeout_ms=timeout_ms)
            entry["inv_comp_status"] = st_rt1
            entry["enc_comp_status"] = st_rt2
            entry["roundtrip_ms"] = round(ms_rt1 + ms_rt2, 2)
            entry["passed"] = (expect_bij and st_bij == "unsat" and st_rt1 == "unsat" and st_rt2 == "unsat")
        else:
            if model is not None:
                cx, cy = model["x"], model["y"]
                vx = (a_m * cx + b_m) & mask
                vy = (a_m * cy + b_m) & mask
                ok_col = (cx != cy) and (vx == vy)
                entry["collision"] = {"x_hex": f"0x{cx:x}", "y_hex": f"0x{cy:x}", "p_val_hex": f"0x{vx:x}"}
                entry["collision_verified"] = ok_col
            entry["passed"] = (not expect_bij and st_bij == "sat" and entry["collision_verified"])
        rows.append(entry)

    # Mehrstufige 2-Stage affine Kette aus poly_mba_and_affine_solver.invert_affine_chain
    stages = [(0x45D9F3B, 0x12345678), (0x1B873593, 0xDEADBEEF)]
    chain = pma.invert_affine_chain(stages, bits=32)
    ca = int(chain["composed_a"], 16)
    cb = int(chain["composed_b"], 16)
    ai = int(chain["a_inv"], 16)
    bi = int(chain["b_inv"], 16)
    ctx = z3.Context()
    x = z3.BitVec("x", 32, ctx=ctx)
    s_ch = z3.SolverFor("QF_BV", ctx=ctx)
    y_st = z3.BitVecVal(0x1B873593, 32, ctx=ctx) * (z3.BitVecVal(0x45D9F3B, 32, ctx=ctx) * x + z3.BitVecVal(0x12345678, 32, ctx=ctx)) + z3.BitVecVal(0xDEADBEEF, 32, ctx=ctx)
    s_ch.add((z3.BitVecVal(ai, 32, ctx=ctx) * y_st + z3.BitVecVal(bi, 32, ctx=ctx)) != x)
    st_ch, ms_ch, _ = _check_solver(s_ch, timeout_ms=timeout_ms)
    rows.append(
        {
            "name": "aff32_chain_2stage",
            "bits": 32,
            "a_hex": f"0x{ca:x}",
            "b_hex": f"0x{cb:x}",
            "expected_bijective": True,
            "bijectivity_status": st_ch,
            "bij_ms": ms_ch,
            "a_inv_hex": chain["a_inv"],
            "b_inv_hex": chain["b_inv"],
            "inv_comp_status": st_ch,
            "enc_comp_status": st_ch,
            "collision": None,
            "collision_verified": False,
            "passed": (st_ch == "unsat"),
        }
    )
    return rows


def _eval_poly_deriv_z3(coeffs: list[int], x: Any, bits: int, ctx: Any) -> Any:
    """Konstruiert die formale Ableitung `P'(x)` modulo `2^bits` als Z3-Bitvektor."""
    mask = (1 << bits) - 1
    acc = z3.BitVecVal(0, bits, ctx=ctx)
    for deg in range(1, len(coeffs)):
        term = z3.BitVecVal((deg * coeffs[deg]) & mask, bits, ctx=ctx)
        for _ in range(deg - 1):
            term = term * x
        acc = acc + term
    return acc


def prove_permutation_polynomials(timeout_ms: int = 8000) -> list[dict[str, Any]]:
    """Beweist Rivest/Klimov-Shamir-Permutationspolynome (direkt, Hensel-Induktion, Kollision)."""
    import poly_mba_and_affine_solver as pma  # noqa: E402

    specs = [
        ("poly8_ks_quad", 8, [0, 1, 2], True, "direct_qfbv"),
        ("poly16_ks_quad", 16, [0, 1, 2], True, "direct_qfbv"),
        ("poly32_ks_quad", 32, [0, 1, 2], True, "hensel_induction_qfbv"),
        ("poly8_rivest_cubic", 8, [5, 3, 2, 4], True, "direct_qfbv"),
        ("poly16_rivest_cubic", 16, [5, 3, 2, 4], True, "direct_qfbv"),
        ("poly32_rivest_cubic", 32, [5, 3, 2, 4], True, "hensel_induction_qfbv"),
        ("poly64_rivest_cubic", 64, [5, 3, 2, 4], True, "hensel_induction_qfbv"),
        ("poly32_bad_a1_even", 32, [1, 2, 2, 4], False, "direct_qfbv"),
        ("poly32_bad_a2_odd", 32, [1, 3, 3, 4], False, "direct_qfbv"),
        ("poly32_bad_a2_plus_a3_odd", 32, [1, 3, 2, 3], False, "deriv_guided_qfbv"),
    ]
    rows: list[dict[str, Any]] = []
    for name, bits, coeffs, expect_bij, method in specs:
        riv = pma.is_permutation_poly_mod2w(coeffs, bits=bits)
        ctx = z3.Context()
        x = z3.BitVec("x", bits, ctx=ctx)
        y = z3.BitVec("y", bits, ctx=ctx)
        status = "unknown"
        dt_ms = 0.0
        model: Optional[dict[str, int]] = None
        hensel_steps: Optional[dict[str, str]] = None

        if method == "direct_qfbv":
            s = z3.SolverFor("QF_BV", ctx=ctx)
            s.add(x != y, _eval_poly_z3(coeffs, x, bits, ctx) == _eval_poly_z3(coeffs, y, bits, ctx))
            status, dt_ms, model = _check_solver(s, timeout_ms=timeout_ms, vars_only={"x": x, "y": y})
        elif method == "hensel_induction_qfbv":
            # Exakte Hensel-Induktion: (1) bijektiv mod 4 (BV2) UND (2) P'(x) ungerade fuer alle x in BV{bits}
            t0 = time.perf_counter()
            a2, b2 = z3.BitVec("a2", 2, ctx=ctx), z3.BitVec("b2", 2, ctx=ctx)
            s2 = z3.SolverFor("QF_BV", ctx=ctx)
            s2.add(a2 != b2, _eval_poly_z3(coeffs, a2, 2, ctx) == _eval_poly_z3(coeffs, b2, 2, ctx))
            st_mod4, _, _ = _check_solver(s2, timeout_ms=timeout_ms)
            sd = z3.SolverFor("QF_BV", ctx=ctx)
            sd.add((_eval_poly_deriv_z3(coeffs, x, bits, ctx) & z3.BitVecVal(1, bits, ctx=ctx)) == z3.BitVecVal(0, bits, ctx=ctx))
            st_deriv, _, _ = _check_solver(sd, timeout_ms=timeout_ms)
            dt_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            hensel_steps = {"mod4_bij": st_mod4, "deriv_odd": st_deriv}
            status = "unsat" if (st_mod4 == "unsat" and st_deriv == "unsat") else "sat"
        else:
            # Zuerst Z3-Zeugen x0 mit gerader Ableitung P'(x0) == 0 mod 2 suchen, dann echte BV32-Kollision
            t0 = time.perf_counter()
            sd = z3.SolverFor("QF_BV", ctx=ctx)
            sd.add((_eval_poly_deriv_z3(coeffs, x, bits, ctx) & z3.BitVecVal(1, bits, ctx=ctx)) == z3.BitVecVal(0, bits, ctx=ctx))
            st_d, _, md = _check_solver(sd, timeout_ms=timeout_ms, vars_only={"x": x})
            if st_d == "sat" and md is not None:
                x0 = md["x"]
                sc = z3.SolverFor("QF_BV", ctx=ctx)
                x0_z = z3.BitVecVal(x0, bits, ctx=ctx)
                sc.add(y != x0_z, _eval_poly_z3(coeffs, y, bits, ctx) == _eval_poly_z3(coeffs, x0_z, bits, ctx))
                st_c, _, mc = _check_solver(sc, timeout_ms=timeout_ms, vars_only={"y": y})
                dt_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                status = st_c
                if st_c == "sat" and mc is not None:
                    model = {"x": x0, "y": mc["y"]}
                hensel_steps = {"deriv_even_seed": f"0x{x0:x}"}
            else:
                dt_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        entry: dict[str, Any] = {
            "name": name,
            "bits": bits,
            "coeffs": coeffs,
            "method": method,
            "rivest_bijective": riv["bijective"],
            "expected_bijective": expect_bij,
            "bijectivity_status": status,
            "bij_ms": dt_ms,
            "hensel_steps": hensel_steps,
            "collision": None,
            "collision_verified": False,
            "hensel_preimage_hex": None,
            "hensel_unique_status": None,
        }
        if expect_bij:
            y_tgt = (0xCAFEBABEDEADBEEF if bits == 64 else (0xCAFEBABE if bits == 32 else 0xBEEF)) & ((1 << bits) - 1)
            x_h = pma.invert_perm_poly_hensel(coeffs, y_tgt, bits=bits)
            if x_h is not None and _eval_poly_py(coeffs, x_h, bits) == y_tgt:
                entry["hensel_preimage_hex"] = f"0x{x_h:x}"
                s_u = z3.SolverFor("QF_BV", ctx=ctx)
                s_u.add(
                    _eval_poly_z3(coeffs, x, bits, ctx) == z3.BitVecVal(y_tgt, bits, ctx=ctx),
                    x != z3.BitVecVal(x_h, bits, ctx=ctx),
                )
                st_u, ms_u, _ = _check_solver(s_u, timeout_ms=timeout_ms)
                entry["hensel_unique_status"] = st_u
                entry["hensel_unique_ms"] = ms_u
            entry["passed"] = (
                riv["bijective"]
                and status == "unsat"
                and entry["hensel_unique_status"] == "unsat"
            )
        else:
            if model is not None:
                cx, cy = model["x"], model["y"]
                vx = _eval_poly_py(coeffs, cx, bits)
                vy = _eval_poly_py(coeffs, cy, bits)
                ok_col = (cx != cy) and (vx == vy)
                entry["collision"] = {"x_hex": f"0x{cx:x}", "y_hex": f"0x{cy:x}", "p_val_hex": f"0x{vx:x}"}
                entry["collision_verified"] = ok_col
            entry["passed"] = (not riv["bijective"] and status == "sat" and entry["collision_verified"])
        rows.append(entry)
    return rows


def _inv_xorshift_r(y: int, shift: int, bits: int) -> int:
    """Invertiert exakt `y = x ^ (x >> shift)` modulo `2^bits` durch Bit-Propagation."""
    mask = (1 << bits) - 1
    x = y & mask
    cur = shift
    while cur < bits:
        x ^= x >> cur
        cur *= 2
    return x & mask


def _apply_finalizer_py(x: int, steps: list[tuple[str, int]], bits: int) -> int:
    """Wendet eine Sequenz aus `('xr', s)` und `('mul', c)` modulo `2^bits` an."""
    mask = (1 << bits) - 1
    v = x & mask
    for kind, param in steps:
        if kind == "xr":
            v = (v ^ (v >> param)) & mask
        else:
            v = (v * param) & mask
    return v


def _invert_finalizer_alg(y: int, steps: list[tuple[str, int]], bits: int) -> int:
    """Geschlossene algebraische Inverse ueber `modinv_pow2` und Xorshift-Unwind."""
    import poly_mba_and_affine_solver as pma  # noqa: E402

    mask = (1 << bits) - 1
    v = y & mask
    for kind, param in reversed(steps):
        if kind == "xr":
            v = _inv_xorshift_r(v, param, bits)
        else:
            c_inv = pma.modinv_pow2(param, bits)
            if c_inv is None:
                raise ValueError(f"Gerader Multiplikator nicht invertierbar: {param:#x}")
            v = (v * c_inv) & mask
    return v


def _apply_finalizer_z3(x: Any, steps: list[tuple[str, int]], bits: int, ctx: Any) -> Any:
    """Baut einen reversiblen Hash-Finalizer als Z3-Bitvektor-Ausdruck."""
    v = x
    for kind, param in steps:
        if kind == "xr":
            v = v ^ z3.LShR(v, z3.BitVecVal(param, bits, ctx=ctx))
        else:
            v = v * z3.BitVecVal(param & ((1 << bits) - 1), bits, ctx=ctx)
    return v


def prove_hash_finalizer_inversions(timeout_ms: int = 8000) -> list[dict[str, Any]]:
    """Invertiert Murmur3 `fmix32`, `prov_hash_u32` und SplitMix64 via Z3 & Algebra."""
    specs = [
        {
            "name": "murmur3_fmix32",
            "bits": 32,
            "x_true": 0x13579BDF,
            "steps": [("xr", 16), ("mul", 0x85EBCA6B), ("xr", 13), ("mul", 0xC2B2AE35), ("xr", 16)],
            "source": "MurmurHash3 fmix32",
        },
        {
            "name": "prov_hash_u32",
            "bits": 32,
            "x_true": 0xDEADBEEF,
            "steps": [("xr", 16), ("mul", 0x7FEB352D), ("xr", 15), ("mul", 0x846CA68B), ("xr", 16)],
            "source": "re_lab/toy_fwd_provider.c:prov_hash_u32",
        },
        {
            "name": "splitmix64_prov_mix",
            "bits": 64,
            "x_true": 0x0123456789ABCDEF,
            "steps": [
                ("xr", 30),
                ("mul", 0xBF58476D1CE4E5B9),
                ("xr", 27),
                ("mul", 0x94D049BB133111EB),
                ("xr", 31),
            ],
            "source": "SplitMix64 / re_lab/toy_fwd_provider.c:prov_mix_u64",
        },
    ]
    rows: list[dict[str, Any]] = []
    for sp in specs:
        bits = sp["bits"]
        steps = sp["steps"]
        x_true = sp["x_true"]
        y_target = _apply_finalizer_py(x_true, steps, bits)
        x_alg = _invert_finalizer_alg(y_target, steps, bits)
        alg_ok = (x_alg == x_true)

        # Stufe-fuer-Stufe-Z3-Inversion vs. End-to-End-Z3-Inversion ehrlich messen
        ctx = z3.Context()
        x_sym = z3.BitVec("x", bits, ctx=ctx)
        y_val = z3.BitVecVal(y_target, bits, ctx=ctx)
        f_z3 = _apply_finalizer_z3(x_sym, steps, bits, ctx)

        s_pre = z3.SolverFor("QF_BV", ctx=ctx)
        s_pre.add(f_z3 == y_val)
        st_pre, ms_pre, m_pre = _check_solver(s_pre, timeout_ms=timeout_ms, vars_only={"x": x_sym})
        z3_x = m_pre["x"] if m_pre is not None else None

        # Eindeutigkeitsbeweis: f(x') == y_target && x' != x_true -> unsat
        st_uniq, ms_uniq = "skipped", 0.0
        if st_pre == "sat" and z3_x == x_true:
            s_u = z3.SolverFor("QF_BV", ctx=ctx)
            s_u.add(f_z3 == y_val, x_sym != z3.BitVecVal(x_true, bits, ctx=ctx))
            st_uniq, ms_uniq, _ = _check_solver(s_u, timeout_ms=timeout_ms)

        # Fallback-Transparenz: Falls End-to-End-64-Bit-Bitblast > Timeout, stufenweise per Z3 beweisen
        staged_ok = False
        staged_ms = 0.0
        if st_pre != "sat" or st_uniq != "unsat":
            cur_y = y_target
            staged_ms_acc = 0.0
            all_stages = True
            for kind, param in reversed(steps):
                ctx_st = z3.Context()
                v_s = z3.BitVec("v", bits, ctx=ctx_st)
                expr_s = _apply_finalizer_z3(v_s, [(kind, param)], bits, ctx_st)
                tgt_s = z3.BitVecVal(cur_y, bits, ctx=ctx_st)
                sp_s = z3.SolverFor("QF_BV", ctx=ctx_st)
                sp_s.add(expr_s == tgt_s)
                st_p, ms_p, mp = _check_solver(sp_s, timeout_ms=timeout_ms, vars_only={"v": v_s})
                staged_ms_acc += ms_p
                if st_p != "sat" or mp is None:
                    all_stages = False
                    break
                v_sol = mp["v"]
                su_s = z3.SolverFor("QF_BV", ctx=ctx_st)
                su_s.add(expr_s == tgt_s, v_s != z3.BitVecVal(v_sol, bits, ctx=ctx_st))
                st_us, ms_us, _ = _check_solver(su_s, timeout_ms=timeout_ms)
                staged_ms_acc += ms_us
                if st_us != "unsat":
                    all_stages = False
                    break
                cur_y = v_sol
            staged_ms = round(staged_ms_acc, 2)
            staged_ok = all_stages and (cur_y == x_true)

        rows.append(
            {
                "name": sp["name"],
                "source": sp["source"],
                "bits": bits,
                "x_true_hex": f"0x{x_true:x}",
                "y_target_hex": f"0x{y_target:x}",
                "alg_preimage_hex": f"0x{x_alg:x}",
                "alg_matches_true": alg_ok,
                "z3_e2e_status": st_pre,
                "z3_e2e_ms": ms_pre,
                "z3_preimage_hex": f"0x{z3_x:x}" if z3_x is not None else None,
                "z3_e2e_unique_status": st_uniq,
                "z3_e2e_unique_ms": ms_uniq,
                "z3_staged_fallback_used": (st_pre != "sat" or st_uniq != "unsat"),
                "z3_staged_unique_ok": staged_ok,
                "z3_staged_ms": staged_ms,
                "passed": (alg_ok and ((st_pre == "sat" and z3_x == x_true and st_uniq == "unsat") or staged_ok)),
            }
        )
    return rows


def _print_text_report(report: dict[str, Any]) -> None:
    """Gibt eine kompakte tabellarische Zusammenfassung auf stdout aus."""
    print(f"=== Z3 Affine / PermPoly / Hash-Finalizer Prover (Z3 {report['z3_version']}) ===")
    if "affine" in report:
        print("[1] Affine Abbildungen:")
        for r in report["affine"]:
            print(
                f"    {r['name']:<20} BV{r['bits']:<2} bij={r['bijectivity_status']:<5} "
                f"rt=({r['inv_comp_status']},{r['enc_comp_status']}) col={r['collision']} "
                f"ms={r['bij_ms']:.2f} ok={r['passed']}"
            )
    if "perm_poly" in report:
        print("[2] Permutationspolynome (Rivest / Klimov-Shamir):")
        for r in report["perm_poly"]:
            print(
                f"    {r['name']:<26} BV{r['bits']:<2} bij={r['bijectivity_status']:<7} "
                f"hensel_u={r['hensel_unique_status']} col={r['collision']} "
                f"ms={r['bij_ms']:.2f} ok={r['passed']}"
            )
    if "hash_inversions" in report:
        print("[3] Hash-Finalizer-Inversion:")
        for r in report["hash_inversions"]:
            print(
                f"    {r['name']:<20} BV{r['bits']:<2} e2e={r['z3_e2e_status']}({r['z3_e2e_ms']:.2f}ms) "
                f"uniq={r['z3_e2e_unique_status']} staged={r['z3_staged_unique_ok']}({r['z3_staged_ms']:.2f}ms) "
                f"alg_ok={r['alg_matches_true']} ok={r['passed']}"
            )


def main(argv: Optional[list[str]] = None) -> int:
    """CLI-Einstiegspunkt mit automatischer Delegation an `.venv/bin/python -B`."""
    ap = argparse.ArgumentParser(
        description="Z3-Beweiser fuer affine Abbildungen, Permutationspolynome & Hash-Finalizer."
    )
    ap.add_argument("--bench", action="store_true", help="Pruefe affine Abbildungen & Permutationspolynome")
    ap.add_argument("--invert-hash", action="store_true", help="Invertiere Murmur3/prov_hash_u32/SplitMix64")
    ap.add_argument("--timeout-ms", type=int, default=8000, help="Z3-Timeout je Solver-Aufruf in ms")
    ap.add_argument("--no-venv", action="store_true", help="Keine Delegation an .venv/bin/python")
    ap.add_argument("--json", action="store_true", help="Strukturierte JSON-Ausgabe")
    args = ap.parse_args(argv)

    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if not Z3_AVAILABLE:
        if not args.no_venv and VENV_PYTHON.is_file():
            proc = subprocess.run([str(VENV_PYTHON), "-B", str(Path(__file__).resolve()), *raw_argv])
            return proc.returncode
        payload = {"z3_available": False, "python": sys.executable, "venv_found": VENV_PYTHON.is_file()}
        print(json.dumps(payload, indent=2) if args.json else f"z3_available=False (venv={VENV_PYTHON})")
        return 0

    run_all = not (args.bench or args.invert_hash)
    report: dict[str, Any] = {
        "schema": "re_lab.z3_perm_poly_and_affine_prover.v1",
        "z3_available": True,
        "z3_version": Z3_VERSION,
        "python": sys.executable,
    }
    ok_all = True
    if run_all or args.bench:
        aff = prove_affine_maps(timeout_ms=args.timeout_ms)
        pp = prove_permutation_polynomials(timeout_ms=args.timeout_ms)
        report["affine"] = aff
        report["perm_poly"] = pp
        ok_all = ok_all and all(r["passed"] for r in aff) and all(r["passed"] for r in pp)
    if run_all or args.invert_hash:
        hi = prove_hash_finalizer_inversions(timeout_ms=args.timeout_ms)
        report["hash_inversions"] = hi
        ok_all = ok_all and all(r["passed"] for r in hi)
    report["all_passed"] = ok_all

    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        _print_text_report(report)
    return 0 if ok_all else 1


if __name__ == "__main__":
    raise SystemExit(main())
