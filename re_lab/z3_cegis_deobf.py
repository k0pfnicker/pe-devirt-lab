#!/usr/bin/env python3
"""Z3-getriebener CEGIS-Synthesizer fuer bitvektor-aequivalente minimale MBAs.

Implementiert eine echte Counterexample-Guided-Inductive-Synthesis-(CEGIS-)Schleife
ohne Nachschlagetabelle oder fest kodierte Simplifikationsregeln:
  - **Learner:** Bottom-up-AST-Enumeration mit Beobachtungsaequivalenz
    (Observational Equivalence) streng auf dem aktuellen Gegenbeispiel-Set `E`
    ueber der `BV32`-Grammatik `{x, y, 0, 1, ~, -, +, -, &, |, ^}` nach
    aufsteigender AST-Knotenzahl.
  - **Oracle:**  Z3-`QF_BV`-Verifier prueft `target(x, y) != cand(x, y)` ueber
    alle `2^64` `(x, y)`-Paare: `sat` liefert ein neues Gegenbeispiel `(cx, cy)`
    fuer `E`; `unsat` beweist formal die minimale Aequivalenz in der Grammatik.

Nutzt `z3-solver` ausschliesslich read-only aus der Projekt-`.venv`. Bei Aufruf
mit System-`python3` erfolgt eine automatische Delegation an `.venv/bin/python -B`
(abschaltbar mit `--no-venv`).
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import subprocess
import sys
import time
from typing import Any, Optional

LAB_DIR = Path(__file__).resolve().parent
ROOT_DIR = LAB_DIR.parent
VENV_PYTHON = ROOT_DIR / ".venv" / "bin" / "python"
MASK32 = 0xFFFFFFFF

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


# ---------------------------------------------------------------------------
# 1. Kompakte AST-Repraesentation (Tree-Knotenzahl, Python-Eval, Z3-Builder)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Expr:
    """Unveraenderlicher Bitvektor-AST-Knoten fuer Learner und Target-Ausdruecke."""

    op: str  # "var" | "const" | "not" | "neg" | "add" | "sub" | "mul" | "and" | "or" | "xor" | "shl"
    arg: Any = None
    lhs: Optional[Expr] = None
    rhs: Optional[Expr] = None

    def size(self) -> int:
        """Berechnet die AST-Baumknotenzahl (Tree-Size)."""
        if self.op in ("var", "const"):
            return 1
        if self.op in ("not", "neg"):
            assert self.lhs is not None
            return 1 + self.lhs.size()
        assert self.lhs is not None and self.rhs is not None
        return 1 + self.lhs.size() + self.rhs.size()

    def eval_py(self, x: int, y: int) -> int:
        """Wertet den Ausdruck exakt modulo `2^32` in Python aus."""
        if self.op == "var":
            return (x if self.arg == "x" else y) & MASK32
        if self.op == "const":
            return int(self.arg) & MASK32
        if self.op == "not":
            assert self.lhs is not None
            return (~self.lhs.eval_py(x, y)) & MASK32
        if self.op == "neg":
            assert self.lhs is not None
            return (-self.lhs.eval_py(x, y)) & MASK32
        assert self.lhs is not None and self.rhs is not None
        l = self.lhs.eval_py(x, y)
        r = self.rhs.eval_py(x, y)
        if self.op == "add":
            return (l + r) & MASK32
        if self.op == "sub":
            return (l - r) & MASK32
        if self.op == "mul":
            return (l * r) & MASK32
        if self.op == "and":
            return l & r
        if self.op == "or":
            return l | r
        if self.op == "xor":
            return l ^ r
        if self.op == "shl":
            return (l << (r & 31)) & MASK32
        raise ValueError(f"Unbekannter AST-Operator: {self.op}")

    def to_z3(self, x_sym: Any, y_sym: Any, ctx: Any, memo: Optional[dict[int, Any]] = None) -> Any:
        """Uebersetzt den AST als geteilten DAG in einen Z3-`BitVec(32)`-Ausdruck."""
        if memo is None:
            memo = {}
        key = id(self)
        if key in memo:
            return memo[key]
        if self.op == "var":
            res = x_sym if self.arg == "x" else y_sym
        elif self.op == "const":
            res = z3.BitVecVal(int(self.arg) & MASK32, 32, ctx=ctx)
        elif self.op == "not":
            assert self.lhs is not None
            res = ~self.lhs.to_z3(x_sym, y_sym, ctx, memo)
        elif self.op == "neg":
            assert self.lhs is not None
            res = -self.lhs.to_z3(x_sym, y_sym, ctx, memo)
        else:
            assert self.lhs is not None and self.rhs is not None
            l = self.lhs.to_z3(x_sym, y_sym, ctx, memo)
            r = self.rhs.to_z3(x_sym, y_sym, ctx, memo)
            if self.op == "add":
                res = l + r
            elif self.op == "sub":
                res = l - r
            elif self.op == "mul":
                res = l * r
            elif self.op == "and":
                res = l & r
            elif self.op == "or":
                res = l | r
            elif self.op == "xor":
                res = l ^ r
            elif self.op == "shl":
                res = l << (r & z3.BitVecVal(31, 32, ctx=ctx))
            else:
                raise ValueError(f"Unbekannter AST-Operator: {self.op}")
        memo[key] = res
        return res

    def format(self) -> str:
        """Gibt eine lesbare Infix-Darstellung des AST aus."""
        if self.op == "var":
            return str(self.arg)
        if self.op == "const":
            return str(int(self.arg))
        if self.op == "not":
            assert self.lhs is not None
            return f"~{self.lhs.format()}"
        if self.op == "neg":
            assert self.lhs is not None
            return f"-({self.lhs.format()})" if self.lhs.op not in ("var", "const") else f"-{self.lhs.format()}"
        assert self.lhs is not None and self.rhs is not None
        sym = {"add": "+", "sub": "-", "mul": "*", "and": "&", "or": "|", "xor": "^", "shl": "<<"}[self.op]
        return f"({self.lhs.format()} {sym} {self.rhs.format()})"


# Kompakte Konstruktoren fuer die Benchmark-Zielausdruecke
_X = Expr("var", "x")
_Y = Expr("var", "y")


def _c(v: int) -> Expr:
    """Konstruiert einen 32-Bit-Konstantenknoten."""
    return Expr("const", v & MASK32)


def _not(a: Expr) -> Expr:
    """Konstruiert eine bitweise Negation."""
    return Expr("not", lhs=a)


def _add(a: Expr, b: Expr) -> Expr:
    """Konstruiert eine Addition modulo `2^32`."""
    return Expr("add", lhs=a, rhs=b)


def _sub(a: Expr, b: Expr) -> Expr:
    """Konstruiert eine Subtraktion modulo `2^32`."""
    return Expr("sub", lhs=a, rhs=b)


def _mul(a: Expr, b: Expr) -> Expr:
    """Konstruiert eine Multiplikation modulo `2^32`."""
    return Expr("mul", lhs=a, rhs=b)


def _and(a: Expr, b: Expr) -> Expr:
    """Konstruiert ein bitweises UND."""
    return Expr("and", lhs=a, rhs=b)


def _or(a: Expr, b: Expr) -> Expr:
    """Konstruiert ein bitweises ODER."""
    return Expr("or", lhs=a, rhs=b)


def _xor(a: Expr, b: Expr) -> Expr:
    """Konstruiert ein bitweises XOR."""
    return Expr("xor", lhs=a, rhs=b)


def _shl(a: Expr, b: Expr) -> Expr:
    """Konstruiert einen Links-Shift."""
    return Expr("shl", lhs=a, rhs=b)


# Exakte Nachbildung der Hilfsfunktionen aus re_lab/obf_bench.c (Z. 13-56)
def _obf_zero32(vx: Expr) -> Expr:
    """Exakte AST-Nachbildung von `obf_bench.c:mba_zero32`."""
    return _add(_add(vx, _not(vx)), _c(1))


def _obf_add32(vx: Expr, vy: Expr) -> Expr:
    """Exakte AST-Nachbildung von `obf_bench.c:mba_add32`."""
    return _sub(_mul(_c(2), _or(vx, vy)), _xor(vx, vy))


def _obf_sub32(vx: Expr, vy: Expr) -> Expr:
    """Exakte AST-Nachbildung von `obf_bench.c:mba_sub32`."""
    return _obf_add32(vx, _obf_add32(_not(vy), _c(1)))


def _obf_and32(vx: Expr, vy: Expr) -> Expr:
    """Exakte AST-Nachbildung von `obf_bench.c:mba_and32` (`mba_bitwise f0`)."""
    core = _sub(_or(_not(vx), vy), _not(vx))
    z = _obf_zero32(vx)
    return _sub(_add(core, z), _mul(_c(2), _and(core, z)))


def _obf_or32(vx: Expr, vy: Expr) -> Expr:
    """Exakte AST-Nachbildung von `obf_bench.c:mba_or32` (`mba_bitwise f1`)."""
    t0 = _and(vx, _not(vy))
    core = _obf_add32(t0, vy)
    z = _and(vx, _not(vx))
    return _obf_add32(core, z)


def _obf_xor32(vx: Expr, vy: Expr) -> Expr:
    """Exakte AST-Nachbildung von `obf_bench.c:mba_xor32` (`mba_bitwise f2`)."""
    return _obf_sub32(_obf_or32(vx, vy), _obf_and32(vx, vy))


def build_benchmark_catalog() -> list[dict[str, Any]]:
    """Liefert 12 positive MBA-Ziele (inkl. `obf_bench.c`) sowie 2 Grammatik-Negativtests."""
    return [
        {
            "name": "mba_add_xor_and",
            "group": "classic",
            "expr": _add(_xor(_X, _Y), _mul(_c(2), _and(_X, _Y))),
            "expect_status": "proven_unsat",
            "max_size": 5,
        },
        {
            "name": "mba_add_or_xor",
            "group": "classic",
            "expr": _sub(_mul(_c(2), _or(_X, _Y)), _xor(_X, _Y)),
            "expect_status": "proven_unsat",
            "max_size": 5,
        },
        {
            "name": "mba_add_or_and",
            "group": "classic",
            "expr": _add(_or(_X, _Y), _and(_X, _Y)),
            "expect_status": "proven_unsat",
            "max_size": 5,
        },
        {
            "name": "mba_xor_or_minus_and",
            "group": "classic",
            "expr": _sub(_or(_X, _Y), _and(_X, _Y)),
            "expect_status": "proven_unsat",
            "max_size": 5,
        },
        {
            "name": "mba_demorgan_or",
            "group": "classic",
            "expr": _not(_and(_not(_X), _not(_Y))),
            "expect_status": "proven_unsat",
            "max_size": 5,
        },
        {
            "name": "mba_sub_add_not",
            "group": "classic",
            "expr": _add(_add(_X, _not(_Y)), _c(1)),
            "expect_status": "proven_unsat",
            "max_size": 5,
        },
        {
            "name": "mba_neg_xor",
            "group": "classic",
            "expr": _add(_xor(_X, _not(_Y)), _c(1)),
            "expect_status": "proven_unsat",
            "max_size": 5,
        },
        {
            "name": "mba_absorb_y",
            "group": "classic",
            "expr": _add(_and(_X, _Y), _and(_not(_X), _Y)),
            "expect_status": "proven_unsat",
            "max_size": 5,
        },
        {
            "name": "mba_and_sub_diff",
            "group": "classic",
            "expr": _sub(_or(_not(_X), _Y), _not(_X)),
            "expect_status": "proven_unsat",
            "max_size": 5,
        },
        {
            "name": "obf_mba_and32_f0",
            "group": "obf_bench.c",
            "expr": _obf_and32(_X, _Y),
            "expect_status": "proven_unsat",
            "max_size": 5,
        },
        {
            "name": "obf_mba_or32_f1",
            "group": "obf_bench.c",
            "expr": _obf_or32(_X, _Y),
            "expect_status": "proven_unsat",
            "max_size": 5,
        },
        {
            "name": "obf_mba_xor32_f2",
            "group": "obf_bench.c",
            "expr": _obf_xor32(_X, _Y),
            "expect_status": "proven_unsat",
            "max_size": 5,
        },
        {
            "name": "neg_nonlinear_mul",
            "group": "out_of_grammar",
            "expr": _mul(_X, _Y),
            "expect_status": "budget_exhausted",
            "max_size": 5,
        },
        {
            "name": "neg_shift_plus_7",
            "group": "out_of_grammar",
            "expr": _add(_shl(_xor(_X, _Y), _c(3)), _c(7)),
            "expect_status": "budget_exhausted",
            "max_size": 5,
        },
    ]


# ---------------------------------------------------------------------------
# 2. Echte CEGIS-Schleife: Observational-Equivalence-Learner + Z3-Oracle
# ---------------------------------------------------------------------------

def _eval_vec_unary(op: str, vec: tuple[int, ...]) -> tuple[int, ...]:
    """Wendet eine unaere Bitvektor-Operation elementweise auf den Signaturvektor an."""
    if op == "not":
        return tuple((~v) & MASK32 for v in vec)
    return tuple((-v) & MASK32 for v in vec)


def _eval_vec_binary(op: str, lv: tuple[int, ...], rv: tuple[int, ...]) -> tuple[int, ...]:
    """Wendet eine binaere Bitvektor-Operation elementweise auf zwei Signaturvektoren an."""
    if op == "add":
        return tuple((a + b) & MASK32 for a, b in zip(lv, rv))
    if op == "sub":
        return tuple((a - b) & MASK32 for a, b in zip(lv, rv))
    if op == "and":
        return tuple(a & b for a, b in zip(lv, rv))
    if op == "or":
        return tuple(a | b for a, b in zip(lv, rv))
    return tuple(a ^ b for a, b in zip(lv, rv))


def synthesize_consistent_candidate(
    target_sig: tuple[int, ...],
    examples: list[tuple[int, int]],
    *,
    max_size: int = 5,
    max_candidates: int = 50000,
) -> tuple[Optional[Expr], int, bool]:
    """Synthetisiert den kleinsten AST (Gr. `<= max_size`), der auf `examples` zu `target_sig` passt.

    Verwendet ausschliesslich Bottom-up-Beobachtungsaequivalenz ueber dem
    aktuellen Gegenbeispiel-Set `E` — ohne Ziel-AST oder Lookup-Regeln.
    """
    seen_sigs: set[tuple[int, ...]] = set()
    by_size: dict[int, list[tuple[Expr, tuple[int, ...]]]] = {s: [] for s in range(1, max_size + 1)}
    generated = 0

    def register(size: int, expr: Expr, sig: tuple[int, ...]) -> Optional[Expr]:
        """Speichert einen Kandidaten bei neuer Signatur; meldet Treffer sofort zurueck."""
        nonlocal generated
        generated += 1
        if sig == target_sig:
            return expr
        if sig not in seen_sigs:
            seen_sigs.add(sig)
            by_size[size].append((expr, sig))
        return None

    # Groesse 1: Terminale {x, y, 0, 1}
    base_terms = [_X, _Y, _c(0), _c(1)]
    for term in base_terms:
        sig = tuple(term.eval_py(cx, cy) for cx, cy in examples)
        hit = register(1, term, sig)
        if hit is not None:
            return hit, generated, False

    comm_ops = ("add", "and", "or", "xor")
    noncomm_ops = ("sub",)
    unary_ops = ("not", "neg")

    for size in range(2, max_size + 1):
        # Unaere Konstrukte: size = 1 + (size - 1)
        for sub_expr, sub_sig in by_size[size - 1]:
            for uop in unary_ops:
                if generated >= max_candidates:
                    return None, generated, True
                hit = register(size, Expr(uop, lhs=sub_expr), _eval_vec_unary(uop, sub_sig))
                if hit is not None:
                    return hit, generated, False

        # Binaere Konstrukte: size = 1 + ls + rs
        rem = size - 1
        for ls in range(1, rem):
            rs = rem - ls
            left_list = by_size[ls]
            right_list = by_size[rs]
            if ls <= rs:
                for i, (le, lsig) in enumerate(left_list):
                    start_j = i if ls == rs else 0
                    for re_expr, rsig in right_list[start_j:]:
                        for bop in comm_ops:
                            if generated >= max_candidates:
                                return None, generated, True
                            hit = register(size, Expr(bop, lhs=le, rhs=re_expr), _eval_vec_binary(bop, lsig, rsig))
                            if hit is not None:
                                return hit, generated, False
            # Nicht-kommutative Operatoren in beiden Richtungen (ls, rs)
            for le, lsig in left_list:
                for re_expr, rsig in right_list:
                    for bop in noncomm_ops:
                        if generated >= max_candidates:
                            return None, generated, True
                        hit = register(size, Expr(bop, lhs=le, rhs=re_expr), _eval_vec_binary(bop, lsig, rsig))
                        if hit is not None:
                            return hit, generated, False

    return None, generated, False


def verify_candidate_z3(
    target: Expr,
    cand: Expr,
    timeout_ms: int = 5000,
) -> tuple[str, float, Optional[tuple[int, int]]]:
    """Prueft mit Z3 `QF_BV`, ob `target(x, y) != cand(x, y)` ueber `BV32` erfuellbar ist."""
    ctx = z3.Context()
    x_sym = z3.BitVec("x", 32, ctx=ctx)
    y_sym = z3.BitVec("y", 32, ctx=ctx)
    t_z3 = target.to_z3(x_sym, y_sym, ctx)
    c_z3 = cand.to_z3(x_sym, y_sym, ctx)
    solver = z3.SolverFor("QF_BV", ctx=ctx)
    solver.set("timeout", timeout_ms)
    solver.add(t_z3 != c_z3)
    t0 = time.perf_counter()
    res = solver.check()
    dt_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    status = str(res)
    if status == "sat":
        m = solver.model()
        cx = m.eval(x_sym, model_completion=True).as_long()
        cy = m.eval(y_sym, model_completion=True).as_long()
        return status, dt_ms, (cx, cy)
    return status, dt_ms, None


def run_cegis(
    name: str,
    target: Expr,
    *,
    group: str = "custom",
    max_size: int = 5,
    max_iters: int = 24,
    max_candidates: int = 50000,
    timeout_ms: int = 5000,
) -> dict[str, Any]:
    """Fuehrt die vollstaendige CEGIS-Schleife fuer ein `BV32`-Ziel aus."""
    t_start = time.perf_counter()
    examples: list[tuple[int, int]] = []
    example_set: set[tuple[int, int]] = set()
    target_cache: dict[tuple[int, int], int] = {}
    z3_total_ms = 0.0
    total_candidates = 0
    trace: list[dict[str, Any]] = []
    orig_nodes = target.size()

    for it in range(1, max_iters + 1):
        target_sig = tuple(target_cache[pt] for pt in examples)
        cand, n_cand, hit_cap = synthesize_consistent_candidate(
            target_sig,
            examples,
            max_size=max_size,
            max_candidates=max_candidates,
        )
        total_candidates += n_cand
        if cand is None:
            total_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
            return {
                "name": name,
                "group": group,
                "status": "budget_exhausted" if hit_cap else "out_of_grammar",
                "proven_unsat": False,
                "iterations": it,
                "counterexamples_count": len(examples),
                "counterexamples_hex": [[f"0x{a:x}", f"0x{b:x}"] for a, b in examples],
                "orig_ast_nodes": orig_nodes,
                "synth_ast_nodes": None,
                "reduction_pct": None,
                "synthesized": None,
                "candidates_checked": total_candidates,
                "z3_time_ms": round(z3_total_ms, 2),
                "total_time_ms": total_ms,
                "trace": trace,
            }

        verdict, dt_z3, ce = verify_candidate_z3(target, cand, timeout_ms=timeout_ms)
        z3_total_ms += dt_z3
        if verdict == "unsat":
            synth_nodes = cand.size()
            red_pct = round(100.0 * (orig_nodes - synth_nodes) / max(orig_nodes, 1), 1)
            total_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
            trace.append({"iter": it, "candidate": cand.format(), "oracle": "unsat", "z3_ms": dt_z3})
            return {
                "name": name,
                "group": group,
                "status": "proven_unsat",
                "proven_unsat": True,
                "iterations": it,
                "counterexamples_count": len(examples),
                "counterexamples_hex": [[f"0x{a:x}", f"0x{b:x}"] for a, b in examples],
                "orig_ast_nodes": orig_nodes,
                "synth_ast_nodes": synth_nodes,
                "reduction_pct": red_pct,
                "synthesized": cand.format(),
                "candidates_checked": total_candidates,
                "z3_time_ms": round(z3_total_ms, 2),
                "total_time_ms": total_ms,
                "trace": trace,
            }

        if verdict != "sat" or ce is None:
            total_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
            return {
                "name": name,
                "group": group,
                "status": f"oracle_{verdict}",
                "proven_unsat": False,
                "iterations": it,
                "counterexamples_count": len(examples),
                "counterexamples_hex": [[f"0x{a:x}", f"0x{b:x}"] for a, b in examples],
                "orig_ast_nodes": orig_nodes,
                "synth_ast_nodes": None,
                "reduction_pct": None,
                "synthesized": None,
                "candidates_checked": total_candidates,
                "z3_time_ms": round(z3_total_ms, 2),
                "total_time_ms": total_ms,
                "trace": trace,
            }

        cx, cy = ce
        tv = target.eval_py(cx, cy)
        cv = cand.eval_py(cx, cy)
        if tv == cv:
            raise RuntimeError(f"Interner Oracle-Mismatch in {name}: ({cx:#x}, {cy:#x})")
        trace.append(
            {
                "iter": it,
                "candidate": cand.format(),
                "oracle": "sat",
                "ce_hex": [f"0x{cx:x}", f"0x{cy:x}"],
                "z3_ms": dt_z3,
            }
        )
        if ce in example_set:
            break
        example_set.add(ce)
        examples.append(ce)
        target_cache[ce] = tv

    total_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
    return {
        "name": name,
        "group": group,
        "status": "budget_exhausted",
        "proven_unsat": False,
        "iterations": max_iters,
        "counterexamples_count": len(examples),
        "counterexamples_hex": [[f"0x{a:x}", f"0x{b:x}"] for a, b in examples],
        "orig_ast_nodes": orig_nodes,
        "synth_ast_nodes": None,
        "reduction_pct": None,
        "synthesized": None,
        "candidates_checked": total_candidates,
        "z3_time_ms": round(z3_total_ms, 2),
        "total_time_ms": total_ms,
        "trace": trace,
    }


def _print_text_summary(report: dict[str, Any]) -> None:
    """Gibt eine kompakte tabellarische CEGIS-Zusammenfassung auf stdout aus."""
    print(f"=== Z3 CEGIS MBA Synthesizer (Z3 {report['z3_version']}) ===")
    print(f"{'Name':<22} {'Status':<16} {'It':>2} {'CE':>2} {'Nodes':>11} {'Red%':>6} {'Z3ms':>7} {'Totms':>7}  Synthesized")
    for r in report["results"]:
        nodes = f"{r['orig_ast_nodes']}->{r['synth_ast_nodes']}" if r["synth_ast_nodes"] is not None else f"{r['orig_ast_nodes']}->-"
        red = f"{r['reduction_pct']:.1f}%" if r["reduction_pct"] is not None else "-"
        syn = r["synthesized"] if r["synthesized"] is not None else "(out of grammar)"
        print(
            f"{r['name']:<22} {r['status']:<16} {r['iterations']:>2} {r['counterexamples_count']:>2} "
            f"{nodes:>11} {red:>6} {r['z3_time_ms']:>7.2f} {r['total_time_ms']:>7.2f}  {syn}"
        )


def main(argv: Optional[list[str]] = None) -> int:
    """CLI-Einstiegspunkt mit automatischer Delegation an `.venv/bin/python -B`."""
    ap = argparse.ArgumentParser(description="Z3-getriebener CEGIS-Synthesizer fuer minimale BV32-MBAs.")
    ap.add_argument("--bench", action="store_true", help="Fuehre den kompletten 14-Ziel-Benchmark aus")
    ap.add_argument("--expr", type=str, default=None, help="Fuehre genau ein benanntes Ziel aus dem Katalog aus")
    ap.add_argument("--max-size", type=int, default=5, help="Maximale AST-Knotenzahl des Learners")
    ap.add_argument("--max-iters", type=int, default=24, help="Maximale CEGIS-Iterationen")
    ap.add_argument("--timeout-ms", type=int, default=5000, help="Z3-Timeout je Oracle-Aufruf in ms")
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

    catalog = build_benchmark_catalog()
    if args.expr is not None:
        selected = [c for c in catalog if c["name"] == args.expr]
        if not selected:
            avail = ", ".join(c["name"] for c in catalog)
            print(f"[ERROR] Unbekanntes Ziel '{args.expr}'. Verfuegbar: {avail}", file=sys.stderr)
            return 2
    else:
        selected = catalog

    results: list[dict[str, Any]] = []
    all_as_expected = True
    for item in selected:
        res = run_cegis(
            item["name"],
            item["expr"],
            group=item["group"],
            max_size=min(args.max_size, item["max_size"]) if args.expr is None else args.max_size,
            max_iters=args.max_iters,
            timeout_ms=args.timeout_ms,
        )
        res["expected_status"] = item["expect_status"]
        if item["expect_status"] == "proven_unsat":
            ok = res["proven_unsat"]
        else:
            ok = res["status"] in ("out_of_grammar", "budget_exhausted")
        res["matched_expectation"] = ok
        all_as_expected = all_as_expected and ok
        results.append(res)

    pos = [r for r in results if r["expected_status"] == "proven_unsat"]
    neg = [r for r in results if r["expected_status"] != "proven_unsat"]
    report = {
        "schema": "re_lab.z3_cegis_deobf.v1",
        "z3_available": True,
        "z3_version": Z3_VERSION,
        "python": sys.executable,
        "positive_total": len(pos),
        "positive_proven_unsat": sum(1 for r in pos if r["proven_unsat"]),
        "negative_total": len(neg),
        "negative_caught": sum(1 for r in neg if r["status"] in ("out_of_grammar", "budget_exhausted")),
        "all_matched": all_as_expected,
        "results": results,
    }
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        _print_text_summary(report)
    return 0 if all_as_expected else 1


if __name__ == "__main__":
    raise SystemExit(main())
