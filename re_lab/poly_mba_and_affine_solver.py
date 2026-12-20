#!/usr/bin/env python3
"""Nested-/Semi-Linear-MBA-Simplifier & Mod-2^w-Affine-/Permutation-Inverter.

Rein mit der Python-3-Standardbibliothek. Importiert rein lesend:
  - re_lab/mba_linear_solver.py (SiMBA-Synthese auf {0, -1}^n)
  - re_lab/equiv_checker_smt2.py (QF_BV SMT-LIB2 Export & Sort-Validator)
  - re_lab/mini_lifter.py (optionaler Peephole-Vergleich auf obf_bench.c)

Faehigkeiten:
  1. Bottom-Up Nested-MBA-Simplifier:
     - Loest lineare Teilbaeume innerhalb nicht-linearer Ausdruecke via SiMBA.
     - Abstrahiert nicht-boolesche Operanden unter Bit-/Arithmetik-Operatoren
       zu temporaeren Variablen t0, t1, ... (Subtree-Abstraktion), sodass auch
       verschachtelte Formen wie `mba_xor32` aus obf_bench.c ohne Mustertabelle
       im Fixpunkt komplett auf `x ^ y` kollabieren.
  2. Mod-2^w-Affine- & Permutation-Polynomial-Solver:
     - Erweiterter Euklidischer Algorithmus (egcd / modinv) fuer y = a*x + b (mod 2^w).
     - Mehrstufige affine Ketten und Rivest/Klimov-Shamir-Bijektivitaetstest
       fuer Polynome P(x) = sum(a_i * x^i) mod 2^w inkl. Hensel-Lifting-Inversion.
  3. Echter Peephole-vs.-SiMBA-Vergleich auf den MBA-Bausteinen aus obf_bench.c.
  4. Validierter QF_BV-SMT-LIB2-Miter-Export (`--smt2`) und `--json`.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import math
from pathlib import Path
import random
import sys
from typing import Any, Optional

LAB_DIR = Path(__file__).resolve().parent
if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

import equiv_checker_smt2 as eq_smt  # noqa: E402
import mba_linear_solver as simba  # noqa: E402
import mini_lifter as ml  # noqa: E402


# ---------------------------------------------------------------------------
# 1. Reale MBA-Bausteine aus re_lab/obf_bench.c (Zeilen 13-70)
# ---------------------------------------------------------------------------

def _obf_zero32(x: str) -> str:
    return f"(({x} + ~({x})) + 1)"


def _obf_add32(x: str, y: str) -> str:
    return f"((2 * (({x}) | ({y}))) - (({x}) ^ ({y})))"


def _obf_sub32(x: str, y: str) -> str:
    return _obf_add32(x, _obf_add32(f"~({y})", "1"))


def _obf_and32(x: str, y: str) -> str:
    core = f"((~({x}) | ({y})) - ~({x}))"
    z = _obf_zero32(x)
    return f"((({core}) + ({z})) - (2 * (({core}) & ({z}))))"


def _obf_or32(x: str, y: str) -> str:
    t0 = f"(({x}) & ~({y}))"
    core = _obf_add32(t0, y)
    z = f"(({x}) & ~({x}))"
    return _obf_add32(core, z)


def _obf_xor32(x: str, y: str) -> str:
    return _obf_sub32(_obf_or32(x, y), _obf_and32(x, y))


def _obf_add64(x: str, y: str) -> str:
    return f"((({x}) ^ ({y})) + (2 * (({x}) & ({y}))))"


def _obf_sub64(x: str, y: str) -> str:
    return _obf_add64(x, _obf_add64(f"~({y})", "1"))


OBF_BENCH_MBAS: list[dict[str, Any]] = [
    {"id": "mba_zero32", "bits": 32, "vars": ["x"], "expr": _obf_zero32("x"), "expected": "0"},
    {"id": "mba_add32", "bits": 32, "vars": ["x", "y"], "expr": _obf_add32("x", "y"), "expected": "x + y"},
    {"id": "mba_sub32", "bits": 32, "vars": ["x", "y"], "expr": _obf_sub32("x", "y"), "expected": "x - y"},
    {"id": "mba_and32", "bits": 32, "vars": ["x", "y"], "expr": _obf_and32("x", "y"), "expected": "x & y"},
    {"id": "mba_or32", "bits": 32, "vars": ["x", "y"], "expr": _obf_or32("x", "y"), "expected": "x | y"},
    {"id": "mba_xor32", "bits": 32, "vars": ["x", "y"], "expr": _obf_xor32("x", "y"), "expected": "x ^ y"},
    {"id": "mba_add64", "bits": 64, "vars": ["x", "y"], "expr": _obf_add64("x", "y"), "expected": "x + y"},
    {"id": "mba_sub64", "bits": 64, "vars": ["x", "y"], "expr": _obf_sub64("x", "y"), "expected": "x - y"},
]


NESTED_BENCHMARKS: list[dict[str, Any]] = [
    {
        "id": "mul_of_add_and_xor",
        "vars": ["x", "y"],
        "expr": "((x ^ y) + 2 * (x & y)) * ((x | y) - (x & y))",
        "expected": "(x + y) * (x ^ y)",
    },
    {
        "id": "xor_of_demorgan_and_sub",
        "vars": ["x", "y"],
        "expr": "((~(~x | ~y)) + 16) ^ (((x | y) - (x & y)) + 0)",
        "expected": "((x & y) + 16) ^ (x ^ y)",
    },
    {
        "id": "affine_wrapped_mba_x",
        "vars": ["x"],
        "expr": "(((x + ~x) + 1) + x) * 0x45D9F3B + 0x12345678",
        "expected": "x * 0x45D9F3B + 0x12345678",
    },
    {
        "id": "square_of_mba_xor",
        "vars": ["x", "y"],
        "expr": "((x + y) - 2 * (x & y)) * ((x | y) - (x & y))",
        "expected": "(x ^ y) * (x ^ y)",
    },
    {
        "id": "nested_3var_shift_mix",
        "vars": ["x", "y", "z"],
        "expr": "(((x & y) + (x | y) + z - (x ^ y) - 2 * (x & y)) << 3) + (2 * (x | y) - (x ^ y)) * z",
        "expected": "(z << 3) + (x + y) * z",
    },
    {
        "id": "masked_poly_of_mbas",
        "vars": ["x", "y", "z"],
        "expr": "((~(~x & ~y)) * (3 * (x & y) + 2 * (x ^ y) - (x | y))) ^ ((x & ~x) | z)",
        "expected": "((x | y) * (x + y)) ^ z",
    },
    {
        "id": "pure_nonlinear_limit",
        "vars": ["x", "y"],
        "expr": "(x ^ y) * (x ^ y)",
        "expected": "(x ^ y) * (x ^ y)",
    },
]


# ---------------------------------------------------------------------------
# 2. Bottom-Up Nested-MBA-Simplifier (mit Subtree-Abstraktion + Fixpunkt)
# ---------------------------------------------------------------------------

def _node_score(node: simba.Expr, bits: int) -> tuple[int, int, int, str]:
    n_nodes = simba.ast_node_count(node)
    n_ops = simba.op_cost(node)
    has_nl = 0 if simba.analyze_syntactic_linearity(node, bits)[0] else 1
    return (n_nodes, has_nl, n_ops, simba.format_expr(node))


def _substitute_vars(node: simba.Expr, mapping: dict[str, simba.Expr]) -> simba.Expr:
    if isinstance(node, simba.Const):
        return node
    if isinstance(node, simba.Var):
        return mapping.get(node.name, node)
    if isinstance(node, simba.Unary):
        return simba.Unary(node.op, _substitute_vars(node.arg, mapping))
    return simba.Binary(
        node.op,
        _substitute_vars(node.lhs, mapping),
        _substitute_vars(node.rhs, mapping),
    )


def _fold_basic_identities(node: simba.Expr, bits: int) -> simba.Expr:
    """Konstantenfaltung & neutrale/absorbierende Ring-Identitaeten (ohne MBA-Muster)."""
    mask = (1 << bits) - 1
    if isinstance(node, simba.Const):
        return simba.Const(node.value & mask)
    if isinstance(node, simba.Var):
        return node
    if isinstance(node, simba.Unary):
        a = node.arg
        if isinstance(a, simba.Const):
            v = (-a.value) & mask if node.op == "neg" else (~a.value) & mask
            return simba.Const(v)
        if isinstance(a, simba.Unary) and a.op == node.op:
            return a.arg
        return node

    l, r, op = node.lhs, node.rhs, node.op
    if isinstance(l, simba.Const) and isinstance(r, simba.Const):
        return simba.Const(simba.eval_expr(node, {}, bits))

    lc = l.value & mask if isinstance(l, simba.Const) else None
    rc = r.value & mask if isinstance(r, simba.Const) else None

    if op == "add":
        if lc == 0:
            return r
        if rc == 0:
            return l
    elif op == "sub":
        if rc == 0:
            return l
        if l == r:
            return simba.Const(0)
        if lc == 0:
            return simba.Unary("neg", r)
    elif op == "mul":
        if lc == 0 or rc == 0:
            return simba.Const(0)
        if lc == 1:
            return r
        if rc == 1:
            return l
    elif op == "and":
        if lc == 0 or rc == 0:
            return simba.Const(0)
        if lc == mask:
            return r
        if rc == mask:
            return l
        if l == r:
            return l
    elif op == "or":
        if lc == 0:
            return r
        if rc == 0:
            return l
        if lc == mask or rc == mask:
            return simba.Const(mask)
        if l == r:
            return l
    elif op == "xor":
        if lc == 0:
            return r
        if rc == 0:
            return l
        if lc == mask:
            return simba.Unary("not", r)
        if rc == mask:
            return simba.Unary("not", l)
        if l == r:
            return simba.Const(0)
    elif op == "shl":
        if lc == 0:
            return simba.Const(0)
        if rc is not None:
            sh = rc & (bits - 1) if (bits & (bits - 1)) == 0 else rc % bits
            if sh == 0:
                return l
    elif op == "lshr":
        if lc == 0:
            return simba.Const(0)
        if rc is not None:
            sh = rc & (bits - 1) if (bits & (bits - 1)) == 0 else rc % bits
            if sh == 0:
                return l
    return node


def _abstract_for_simba(
    node: simba.Expr,
    bits: int,
    max_vars: int = 4,
) -> Optional[tuple[simba.Expr, dict[str, simba.Expr]]]:
    """Ersetzt opake Teilbaeume unter Bit-/Linear-Ops durch synthetische Variablen _t0.._t3.

    Beispiel: `2 * (A | B) - (A ^ B)` mit arithmetischem B=`~(x&y)+1` wird zu
    `2 * (_t0 | _t1) - (_t0 ^ _t1)` -> SiMBA liefert `_t0 + _t1` -> ruecksubstituiert `A + B`.
    """
    mask = (1 << bits) - 1
    expr_to_var: dict[simba.Expr, str] = {}
    var_to_expr: dict[str, simba.Expr] = {}

    def get_sym(sub: simba.Expr) -> Optional[str]:
        if sub in expr_to_var:
            return expr_to_var[sub]
        if len(var_to_expr) >= max_vars:
            return None
        name = f"_t{len(var_to_expr)}"
        expr_to_var[sub] = name
        var_to_expr[name] = sub
        return name

    def abstr_bool(n: simba.Expr) -> Optional[simba.Expr]:
        if isinstance(n, simba.Const):
            v = n.value & mask
            if v in (0, mask):
                return simba.Const(v)
            vn = get_sym(n)
            return simba.Var(vn) if vn else None
        if isinstance(n, simba.Var):
            vn = get_sym(n)
            return simba.Var(vn) if vn else None
        if isinstance(n, simba.Unary) and n.op == "not":
            inner = abstr_bool(n.arg)
            return simba.Unary("not", inner) if inner else None
        if isinstance(n, simba.Binary) and n.op in ("and", "or", "xor"):
            la = abstr_bool(n.lhs)
            ra = abstr_bool(n.rhs)
            if la and ra:
                return simba.Binary(n.op, la, ra)
            return None
        # Arithmetischer oder shift-haltiger Teilbaum wird als atomare Variable abstrahiert
        vn = get_sym(n)
        return simba.Var(vn) if vn else None

    def abstr_lin(n: simba.Expr) -> Optional[simba.Expr]:
        if isinstance(n, simba.Const):
            return simba.Const(n.value & mask)
        if isinstance(n, simba.Var):
            vn = get_sym(n)
            return simba.Var(vn) if vn else None
        if isinstance(n, simba.Unary):
            if n.op == "neg":
                inner = abstr_lin(n.arg)
                return simba.Unary("neg", inner) if inner else None
            inner = abstr_bool(n.arg)
            return simba.Unary("not", inner) if inner else None
        if n.op in ("add", "sub"):
            la = abstr_lin(n.lhs)
            ra = abstr_lin(n.rhs)
            return simba.Binary(n.op, la, ra) if (la and ra) else None
        if n.op == "mul":
            lv = simba.has_var(n.lhs)
            rv = simba.has_var(n.rhs)
            if not lv:
                ra = abstr_lin(n.rhs)
                return simba.Binary("mul", n.lhs, ra) if ra else None
            if not rv:
                la = abstr_lin(n.lhs)
                return simba.Binary("mul", la, n.rhs) if la else None
            vn = get_sym(n)
            return simba.Var(vn) if vn else None
        if n.op in ("and", "or", "xor"):
            return abstr_bool(n)
        vn = get_sym(n)
        return simba.Var(vn) if vn else None

    res = abstr_lin(node)
    if res is None or not var_to_expr:
        return None
    # Nicht trivial (nicht nur _t0 == gesamter Knoten)
    if isinstance(res, simba.Var) and var_to_expr.get(res.name) == node:
        return None
    return res, var_to_expr


def _try_simba_on_node(
    node: simba.Expr,
    bits: int,
    stats: dict[str, int],
    max_vars: int = 4,
) -> simba.Expr:
    best = node
    best_sc = _node_score(node, bits)

    # 1) Direkter SiMBA-Aufruf, falls syntaktisch linear und <= max_vars
    vs = simba.collect_vars(node)
    if len(vs) <= max_vars and simba.analyze_syntactic_linearity(node, bits)[0]:
        stats["simba_direct_calls"] += 1
        sig = simba.evaluate_hypercube_signature(node, vs, bits)
        cand, _method, _ct, _mob = simba.synthesize_sparse_linear(sig, vs, bits)
        sc = _node_score(cand, bits)
        if sc < best_sc and simba.verify_equivalence(node, cand, vs, bits, seed=42)["ok"]:
            best = cand
            best_sc = sc
            stats["simba_direct_hits"] += 1
            return best

    # 2) Subtree-Abstraktion fuer verschachtelte semi-lineare Formen (z. B. obf_bench mba_xor32)
    abs_pair = _abstract_for_simba(node, bits, max_vars=max_vars)
    if abs_pair is not None:
        abs_expr, mapping = abs_pair
        abs_vars = sorted(mapping.keys())
        if len(abs_vars) <= max_vars and simba.analyze_syntactic_linearity(abs_expr, bits)[0]:
            stats["simba_abstract_calls"] += 1
            sig = simba.evaluate_hypercube_signature(abs_expr, abs_vars, bits)
            cand_abs, _method, _ct, _mob = simba.synthesize_sparse_linear(sig, abs_vars, bits)
            if simba.verify_equivalence(abs_expr, cand_abs, abs_vars, bits, seed=77)["ok"]:
                restored = _substitute_vars(cand_abs, mapping)
                sc = _node_score(restored, bits)
                if sc < best_sc:
                    best = restored
                    best_sc = sc
                    stats["simba_abstract_hits"] += 1

    return best


def _simplify_once(node: simba.Expr, bits: int, stats: dict[str, int], max_vars: int = 4) -> simba.Expr:
    if isinstance(node, (simba.Const, simba.Var)):
        return node
    if isinstance(node, simba.Unary):
        arg = _simplify_once(node.arg, bits, stats, max_vars=max_vars)
        cur: simba.Expr = simba.Unary(node.op, arg)
    else:
        lhs = _simplify_once(node.lhs, bits, stats, max_vars=max_vars)
        rhs = _simplify_once(node.rhs, bits, stats, max_vars=max_vars)
        cur = simba.Binary(node.op, lhs, rhs)

    cur = _fold_basic_identities(cur, bits)
    if isinstance(cur, (simba.Const, simba.Var)):
        return cur
    cur2 = _try_simba_on_node(cur, bits, stats, max_vars=max_vars)
    return _fold_basic_identities(cur2, bits)


def simplify_nested_mba(
    expr_text: str,
    var_names: Optional[list[str]] = None,
    bits: int = 32,
    max_iters: int = 8,
    emit_smt2: bool = False,
    verify_samples: int = 5000,
    seed: int = 20261221,
) -> dict[str, Any]:
    """Vereinfacht verschachtelte (nicht-lineare + lineare) MBAs bottom-up im Fixpunkt."""
    orig_ast = simba.parse_expr(expr_text)
    vars_used = var_names if var_names is not None else simba.collect_vars(orig_ast)
    stats = {
        "iterations": 0,
        "simba_direct_calls": 0,
        "simba_direct_hits": 0,
        "simba_abstract_calls": 0,
        "simba_abstract_hits": 0,
    }

    cur = orig_ast
    for _ in range(max_iters):
        stats["iterations"] += 1
        nxt = _simplify_once(cur, bits, stats)
        if nxt == cur:
            break
        cur = nxt

    orig_nodes = simba.ast_node_count(orig_ast)
    simp_nodes = simba.ast_node_count(cur)
    orig_linear, orig_flags = simba.analyze_syntactic_linearity(orig_ast, bits)
    simp_linear, simp_flags = simba.analyze_syntactic_linearity(cur, bits)

    # Explizite Verifikation (BV8 exhaustiv bei <=2 Vars + verify_samples BV{bits}-Zufallsvektoren)
    rng = random.Random(seed)
    mask = (1 << bits) - 1
    checked = 0
    counterexample: Optional[dict[str, Any]] = None

    def check_w(w: int, vecs: Any) -> bool:
        nonlocal checked, counterexample
        fo = simba.compile_expr_fn(orig_ast, vars_used, w)
        fc = simba.compile_expr_fn(cur, vars_used, w)
        for tup in vecs:
            checked += 1
            vo = fo(tup)
            vc = fc(tup)
            if vo != vc:
                counterexample = {
                    "bits": w,
                    "inputs": {vars_used[i]: hex(tup[i]) for i in range(len(vars_used))},
                    "orig": hex(vo),
                    "simplified": hex(vc),
                }
                return False
        return True

    ok = True
    if len(vars_used) == 0:
        ok = check_w(bits, [()])
    elif len(vars_used) == 1:
        w_ex = min(bits, 8)
        ok = check_w(w_ex, ((a,) for a in range(1 << w_ex)))
    elif len(vars_used) == 2:
        w_ex = min(bits, 8)
        ok = check_w(w_ex, ((a, b) for a in range(1 << w_ex) for b in range(1 << w_ex)))
    if ok and vars_used:
        edges = [0, 1, mask, 1 << (bits - 1), (1 << (bits - 1)) - 1]
        edge_tups = [tuple(edges[(i + j) % len(edges)] for j in range(len(vars_used))) for i in range(len(edges))]
        rand_tups = (tuple(rng.getrandbits(bits) for _ in vars_used) for _ in range(verify_samples))
        ok = check_w(bits, edge_tups) and check_w(bits, rand_tups)

    if orig_linear and simp_nodes < orig_nodes:
        status = "linear_mba_simplified"
    elif not orig_linear and simp_nodes < orig_nodes:
        status = "nested_mba_simplified"
    elif not orig_linear and simp_nodes == orig_nodes:
        status = "non_linear_residual"
    else:
        status = "already_minimal"

    out: dict[str, Any] = {
        "expr": expr_text,
        "vars": vars_used,
        "bits": bits,
        "status": status,
        "simplified": simba.format_expr(cur),
        "raw_nodes": orig_nodes,
        "simplified_nodes": simp_nodes,
        "node_reduction_pct": round(100.0 * (orig_nodes - simp_nodes) / orig_nodes, 2) if orig_nodes else 0.0,
        "orig_linear": orig_linear,
        "orig_flags": orig_flags,
        "simplified_linear": simp_linear,
        "simplified_flags": simp_flags,
        "verified": ok,
        "verified_vectors": checked,
        "counterexample": counterexample,
        "stats": stats,
    }
    if emit_smt2 and ok:
        smt_text, smt_check = simba.build_smt2_miter(
            orig_ast,
            cur,
            vars_used,
            bits,
            title=f"Nested-MBA-Check: {expr_text} == {out['simplified']}",
        )
        out["smt2"] = smt_text
        out["smt2_check"] = smt_check
    return out


# ---------------------------------------------------------------------------
# 3. Mod-2^w Affine-/Multiplicative-Inverse- & Permutation-Polynomial-Solver
# ---------------------------------------------------------------------------

def egcd(a: int, b: int) -> tuple[int, int, int]:
    """Erweiterter Euklidischer Algorithmus: liefert (g, x, y) mit a*x + b*y = g."""
    old_r, r = a, b
    old_s, s = 1, 0
    old_t, t = 0, 1
    while r != 0:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_s, s = s, old_s - q * s
        old_t, t = t, old_t - q * t
    return old_r, old_s, old_t


def modinv_pow2(a: int, bits: int = 32) -> Optional[int]:
    """Berechnet a^{-1} mod 2^bits per egcd (None falls a gerade)."""
    mod = 1 << bits
    a_m = a % mod
    g, x, _ = egcd(a_m, mod)
    if g != 1:
        return None
    return x % mod


def invert_affine(a: int, b: int, bits: int = 32, verify_samples: int = 2000, seed: int = 20261222) -> dict[str, Any]:
    """Invertiert y = a * x + b (mod 2^w) -> x = a_inv * y + b_inv (mod 2^w)."""
    mod = 1 << bits
    mask = mod - 1
    a_m = a & mask
    b_m = b & mask
    g = math.gcd(a_m, mod)
    a_inv = modinv_pow2(a_m, bits)
    if a_inv is None:
        return {
            "status": "not_invertible",
            "invertible": False,
            "reason": "even_multiplier",
            "bits": bits,
            "a": hex(a_m),
            "b": hex(b_m),
            "gcd_mod": g,
            "a_inv": None,
            "b_inv": None,
            "inverse_formula": None,
            "verified": False,
            "verified_vectors": 0,
        }

    b_inv = (-a_inv * b_m) & mask
    assert ((a_m * a_inv) & mask) == 1

    # Roundtrip-Check dec(enc(x)) == x und enc(dec(y)) == y
    rng = random.Random(seed)
    edges = [0, 1, 2, mask, mask - 1, 1 << (bits - 1), (1 << (bits - 1)) - 1]
    samples = edges + [rng.getrandbits(bits) for _ in range(verify_samples)]
    ok = True
    for x in samples:
        y = (a_m * x + b_m) & mask
        x_back = (a_inv * (y - b_m)) & mask
        x_back2 = (a_inv * y + b_inv) & mask
        y_back = (a_m * x_back + b_m) & mask
        if x_back != (x & mask) or x_back2 != (x & mask) or y_back != y:
            ok = False
            break

    return {
        "status": "invertible",
        "invertible": True,
        "reason": "odd_multiplier_coprime_2w",
        "bits": bits,
        "a": hex(a_m),
        "b": hex(b_m),
        "gcd_mod": g,
        "a_inv": hex(a_inv),
        "b_inv": hex(b_inv),
        "a_inv_dec": a_inv,
        "b_inv_dec": b_inv,
        "inverse_formula": f"(({hex(a_inv)}) * (y - {hex(b_m)})) & {hex(mask)}",
        "canonical_inverse": f"{hex(a_inv)} * y + {hex(b_inv)} (mod 2^{bits})",
        "verified": ok,
        "verified_vectors": len(samples),
    }


def invert_affine_chain(stages: list[tuple[int, int]], bits: int = 32) -> dict[str, Any]:
    """Komponiert & invertiert eine mehrstufige affine Kette y_i = a_i * y_{i-1} + b_i."""
    mask = (1 << bits) - 1
    comp_a = 1
    comp_b = 0
    for idx, (a, b) in enumerate(stages):
        inv = invert_affine(a, b, bits=bits, verify_samples=200)
        if not inv["invertible"]:
            return {
                "status": "not_invertible",
                "invertible": False,
                "failed_stage": idx,
                "reason": inv["reason"],
                "bits": bits,
            }
        comp_a = (a * comp_a) & mask
        comp_b = (a * comp_b + b) & mask

    closed = invert_affine(comp_a, comp_b, bits=bits, verify_samples=2000)
    return {
        "status": closed["status"],
        "invertible": closed["invertible"],
        "bits": bits,
        "stage_count": len(stages),
        "composed_a": hex(comp_a),
        "composed_b": hex(comp_b),
        "a_inv": closed["a_inv"],
        "b_inv": closed["b_inv"],
        "inverse_stages": [
            {
                "a_inv": invert_affine(a, b, bits=bits, verify_samples=0)["a_inv"],
                "b_inv": invert_affine(a, b, bits=bits, verify_samples=0)["b_inv"],
            }
            for a, b in reversed(stages)
        ],
        "verified": closed["verified"],
        "verified_vectors": closed["verified_vectors"],
    }


def eval_poly_mod(coeffs: list[int], x: int, bits: int) -> int:
    """Horner-Auswertung P(x) = sum(coeffs[i] * x^i) mod 2^bits."""
    mask = (1 << bits) - 1
    acc = 0
    for c in reversed(coeffs):
        acc = (acc * x + c) & mask
    return acc


def is_permutation_poly_mod2w(coeffs: list[int], bits: int = 32) -> dict[str, Any]:
    """Rivest (1999) / Klimov-Shamir (2002) Bijektivitaetstest fuer P(x) mod 2^w."""
    if bits < 2:
        raise ValueError("Permutation-Polynomial-Kriterium erfordert bits >= 2")
    a1 = coeffs[1] if len(coeffs) > 1 else 0
    even_sum = sum(coeffs[i] for i in range(2, len(coeffs), 2))
    odd_ge3_sum = sum(coeffs[i] for i in range(3, len(coeffs), 2))
    c_a1_odd = (a1 & 1) == 1
    c_even_sum = (even_sum & 1) == 0
    c_odd_sum = (odd_ge3_sum & 1) == 0
    bijective = c_a1_odd and c_even_sum and c_odd_sum
    return {
        "coeffs": coeffs,
        "bits": bits,
        "bijective": bijective,
        "status": "bijective_permutation_poly" if bijective else "not_invertible",
        "conditions": {
            "a1_odd": c_a1_odd,
            "sum_even_deg_ge2_even": c_even_sum,
            "sum_odd_deg_ge3_even": c_odd_sum,
        },
    }


def invert_perm_poly_hensel(coeffs: list[int], y: int, bits: int = 32) -> Optional[int]:
    """Invertiert ein bijektives Polynom P(x) == y (mod 2^bits) bitweise per Hensel-Lifting."""
    check = is_permutation_poly_mod2w(coeffs, bits=bits)
    if not check["bijective"]:
        return None
    # Bei a1 ungerade, sum_even gerade, sum_odd>=3 gerade ist jedes Bit eindeutig bestimmt
    x = 0
    for k in range(1, bits + 1):
        m = (1 << k) - 1
        bit = 1 << (k - 1)
        val0 = eval_poly_mod(coeffs, x, k)
        if val0 != (y & m):
            x |= bit
            val1 = eval_poly_mod(coeffs, x, k)
            if val1 != (y & m):
                return None
    return x


def affine_smt2_miter(a: int, b: int, bits: int = 32) -> tuple[str, dict[str, Any]]:
    inv = invert_affine(a, b, bits=bits, verify_samples=100)
    if not inv["invertible"]:
        raise ValueError(f"Nicht invertierbar: a={hex(a)} mod 2^{bits}")
    mask = (1 << bits) - 1
    a_m = a & mask
    b_m = b & mask
    a_inv = inv["a_inv_dec"]
    b_inv = inv["b_inv_dec"]
    sort_str = eq_smt.smt_sort(bits)
    lines = [
        f"; Affine-Inversion mod 2^{bits}: dec(enc(x)) == x",
        f"; enc(x) = {hex(a_m)} * x + {hex(b_m)}",
        f"; dec(y) = {hex(a_inv)} * y + {hex(b_inv)}",
        "(set-logic QF_BV)",
        '(set-info :source "re_lab/poly_mba_and_affine_solver.py")',
        "(set-info :status unsat)",
        "",
        f"(declare-const x {sort_str})",
        f"(define-fun aff_enc ((v {sort_str})) {sort_str}",
        f"  (bvadd (bvmul {eq_smt.smt_const(a_m, bits)} v) {eq_smt.smt_const(b_m, bits)}))",
        f"(define-fun aff_dec ((v {sort_str})) {sort_str}",
        f"  (bvadd (bvmul {eq_smt.smt_const(a_inv, bits)} v) {eq_smt.smt_const(b_inv, bits)}))",
        "",
        "(assert (not (= (aff_dec (aff_enc x)) x)))",
        "(check-sat)",
    ]
    smt_text = "\n".join(lines) + "\n"
    return smt_text, eq_smt.validate_smt2(smt_text)


# ---------------------------------------------------------------------------
# 4. Peephole (mini_lifter.py) vs. SiMBA Vergleich auf obf_bench.c
# ---------------------------------------------------------------------------

def _to_ml_expr(node: simba.Expr, var_idx: dict[str, int]) -> ml.Expr:
    if isinstance(node, simba.Const):
        return ml.Const(node.value)
    if isinstance(node, simba.Var):
        return ml.Arg(var_idx[node.name])
    if isinstance(node, simba.Unary):
        if node.op == "not":
            return ml.Not(_to_ml_expr(node.arg, var_idx))
        return ml.BinOp("sub", ml.Const(0), _to_ml_expr(node.arg, var_idx))
    return ml.BinOp(node.op, _to_ml_expr(node.lhs, var_idx), _to_ml_expr(node.rhs, var_idx))


def _ml_node_count(expr: ml.Expr) -> int:
    return ml.tree_node_count(expr)


def compare_peephole_vs_simba_obf_bench() -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for item in OBF_BENCH_MBAS:
        bits = item["bits"]
        vs = item["vars"]
        orig_ast = simba.parse_expr(item["expr"])
        exp_ast = simba.parse_expr(item["expected"])
        raw_nodes = simba.ast_node_count(orig_ast)

        # Peephole (mini_lifter ist 32-Bit)
        peep_str: Optional[str] = None
        peep_nodes: Optional[int] = None
        peep_exact = False
        if bits == 32:
            vmap = {v: i for i, v in enumerate(vs)}
            ml_orig = _to_ml_expr(orig_ast, vmap)
            ml_simp, _peep_iters = ml.simplify(ml_orig)
            peep_str = str(ml_simp)
            peep_nodes = _ml_node_count(ml_simp)
            ml_exp, _exp_iters = ml.simplify(_to_ml_expr(exp_ast, vmap))
            peep_exact = ml_simp == ml_exp

        # Nested SiMBA (funktioniert fuer 32- und 64-Bit!)
        res = simplify_nested_mba(item["expr"], var_names=vs, bits=bits, emit_smt2=True)
        sim_ast = simba.parse_expr(res["simplified"])
        sim_exact = simba.verify_equivalence(exp_ast, sim_ast, vs, bits)["ok"] and (
            res["simplified_nodes"] <= simba.ast_node_count(exp_ast)
        )
        rows.append(
            {
                "id": item["id"],
                "bits": bits,
                "vars": vs,
                "raw_nodes": raw_nodes,
                "expected": item["expected"],
                "peephole_result": peep_str,
                "peephole_nodes": peep_nodes,
                "peephole_exact": peep_exact if bits == 32 else None,
                "simba_nested_result": res["simplified"],
                "simba_nested_nodes": res["simplified_nodes"],
                "simba_nested_exact": sim_exact,
                "simba_verified": res["verified"],
                "simba_verified_vectors": res["verified_vectors"],
                "simba_node_reduction_pct": res["node_reduction_pct"],
                "smt2_valid": bool(res.get("smt2_check", {}).get("valid", False)),
            }
        )
    return rows


# ---------------------------------------------------------------------------
# 5. Benchmark-Suite & CLI
# ---------------------------------------------------------------------------

AFFINE_TEST_CONSTANTS: list[tuple[int, int]] = [
    (0x45D9F3B, 0x12345678),
    (2654435761, 1013904223),
    (2246822519, 3266489917),
    (1664525, 1013904223),
    (1103515245, 12345),
    (0x27D4EB2D, 0x165667B1),
    (0x01000193, 0x811C9DC5),
    (0x5BD1E995, 0xDEADBEEF),
    (3, 7),
    (0xFFFFFFFD, 0x55AA55AA),
]


def run_benchmark() -> dict[str, Any]:
    nested_rows: list[dict[str, Any]] = []
    for nc in NESTED_BENCHMARKS:
        res = simplify_nested_mba(nc["expr"], var_names=nc["vars"], bits=32, emit_smt2=True)
        exp_ast = simba.parse_expr(nc["expected"])
        sim_ast = simba.parse_expr(res["simplified"])
        sem_ok = simba.verify_equivalence(exp_ast, sim_ast, nc["vars"], 32)["ok"]
        nested_rows.append(
            {
                "id": nc["id"],
                "expr": nc["expr"],
                "expected": nc["expected"],
                "simplified": res["simplified"],
                "status": res["status"],
                "raw_nodes": res["raw_nodes"],
                "simplified_nodes": res["simplified_nodes"],
                "node_reduction_pct": res["node_reduction_pct"],
                "verified": res["verified"],
                "semantic_expected_match": sem_ok,
                "smt2_valid": bool(res.get("smt2_check", {}).get("valid", False)),
            }
        )

    affine_rows = [invert_affine(a, b, bits=32, verify_samples=2000) for a, b in AFFINE_TEST_CONSTANTS]
    affine_neg = invert_affine(0x12345678, 7, bits=32, verify_samples=200)
    chain = invert_affine_chain([(0x45D9F3B, 0x13579BDF), (2654435761, 0x2468ACE0)], bits=32)

    poly_bij = is_permutation_poly_mod2w([1, 1, 2], bits=8)  # 2*x^2 + x + 1
    poly_bij_ok = True
    seen = set()
    for x in range(256):
        y = eval_poly_mod([1, 1, 2], x, 8)
        seen.add(y)
        xb = invert_perm_poly_hensel([1, 1, 2], y, 8)
        if xb != x:
            poly_bij_ok = False
            break
    poly_nonbij = is_permutation_poly_mod2w([1, 1, 1], bits=8)  # x^2 + x + 1
    poly_bij["exhaustive_bv8_bijective"] = len(seen) == 256 and poly_bij_ok

    obf_cmp = compare_peephole_vs_simba_obf_bench()

    return {
        "nested_total": len(nested_rows),
        "nested_verified": sum(1 for r in nested_rows if r["verified"] and r["semantic_expected_match"]),
        "nested": nested_rows,
        "obf_bench_total": len(obf_cmp),
        "obf_bench_simba_exact": sum(1 for r in obf_cmp if r["simba_nested_exact"]),
        "obf_bench_peephole_32_exact": sum(1 for r in obf_cmp if r["peephole_exact"] is True),
        "obf_bench_comparison": obf_cmp,
        "affine_total": len(affine_rows),
        "affine_verified": sum(1 for r in affine_rows if r["invertible"] and r["verified"]),
        "affine_samples": affine_rows,
        "affine_even_negative": affine_neg,
        "affine_chain": chain,
        "perm_poly_bijective": poly_bij,
        "perm_poly_non_bijective": poly_nonbij,
    }


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Nested-/Semi-Linear-MBA & Mod-2^w Affine-/Permutation-Solver.")
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--expr", type=str, help="Verschachtelter MBA-Ausdruck (Bottom-Up SiMBA)")
    mode.add_argument("--invert-affine", action="store_true", help="Invertiert y = a * x + b (mod 2^bits)")
    mode.add_argument("--bench", action="store_true", help="Fuehrt die gesamte Benchmark-/Vergleichssuite aus")
    ap.add_argument("--vars", type=str, default=None, help="Kommagetrennte Variablenliste")
    ap.add_argument("--a", type=lambda s: int(s, 0), default=None, help="Multiplikator a fuer --invert-affine")
    ap.add_argument("--b", type=lambda s: int(s, 0), default=0, help="Offset b fuer --invert-affine")
    ap.add_argument("--bits", type=int, default=32, help="Bitbreite (Standard: 32)")
    ap.add_argument("--smt2", action="store_true", help="Erzeugt validierten QF_BV SMT-LIB2-Miter")
    ap.add_argument("--json", action="store_true", help="Ausgabe als JSON")
    args = ap.parse_args(argv)

    if args.bench:
        b = run_benchmark()
        if args.json:
            print(json.dumps(b, indent=2, ensure_ascii=False))
        else:
            print(f"Nested MBAs: {b['nested_verified']}/{b['nested_total']} verifiziert")
            for r in b["nested"]:
                print(f"  [{r['status']:<21}] {r['id']:<24} {r['raw_nodes']:2d}n->{r['simplified_nodes']:2d}n | {r['simplified']}")
            print(
                f"\nobf_bench.c: SiMBA-Nested {b['obf_bench_simba_exact']}/{b['obf_bench_total']} exakt | "
                f"Peephole (32-Bit) {b['obf_bench_peephole_32_exact']}/6 exakt"
            )
            for r in b["obf_bench_comparison"]:
                print(
                    f"  {r['id']:<11} ({r['bits']}b) raw={r['raw_nodes']:2d}n | "
                    f"peep={str(r['peephole_nodes']):>4}n (ok={str(r['peephole_exact']):<5}) | "
                    f"simba={r['simba_nested_nodes']:2d}n -> {r['simba_nested_result']}"
                )
            print(f"\nAffine Inversion: {b['affine_verified']}/{b['affine_total']} OK | Negativtest={b['affine_even_negative']['status']}")
            print(f"Affine Chain: {b['affine_chain']['status']} verified={b['affine_chain']['verified']}")
            print(
                f"PermPoly: 2x^2+x+1 bijective={b['perm_poly_bijective']['bijective']} "
                f"(BV8={b['perm_poly_bijective']['exhaustive_bv8_bijective']}) | "
                f"x^2+x+1 bijective={b['perm_poly_non_bijective']['bijective']}"
            )
        return 0

    if args.invert_affine:
        if args.a is None:
            ap.error("--invert-affine benoetigt --a")
        res = invert_affine(args.a, args.b, bits=args.bits)
        if args.smt2 and res["invertible"]:
            smt_text, smt_chk = affine_smt2_miter(args.a, args.b, bits=args.bits)
            res["smt2"] = smt_text
            res["smt2_check"] = smt_chk
        if args.json:
            print(json.dumps(res, indent=2, ensure_ascii=False))
        elif args.smt2 and res.get("smt2"):
            print(res["smt2"], end="")
        else:
            print(f"status={res['status']} invertible={res['invertible']} a_inv={res['a_inv']} b_inv={res['b_inv']}")
        return 0

    vlist = [v.strip() for v in args.vars.split(",") if v.strip()] if args.vars else None
    res = simplify_nested_mba(args.expr, var_names=vlist, bits=args.bits, emit_smt2=args.smt2)
    if args.json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    elif args.smt2 and res.get("smt2"):
        print(res["smt2"], end="")
    else:
        print(
            f"status={res['status']} {res['raw_nodes']}n->{res['simplified_nodes']}n "
            f"(-{res['node_reduction_pct']:.2f}%) verified={res['verified']} -> {res['simplified']}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
