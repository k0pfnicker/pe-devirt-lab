#!/usr/bin/env python3
"""Formale Z3-Opaque-Predicate-Beweise, SymExec-Witnesses & Live-Verifikation.

Nutzt `z3-solver` ausschliesslich aus der bestehenden Projekt-`.venv`
(`.venv/bin/python`, read-only). Wird das Skript mit dem System-`python3`
aufgerufen, delegiert es automatisch an `.venv/bin/python -B` (abschaltbar
mit `--no-venv`).

Funktionsbloecke:
  1. `--opaque`:      Beweist alle Opaque-Predicate-Klassen aus `mini_symexec.py`,
                      `obf_bench.c` und `deobf_cfg_analyzer.py` formal ueber
                      `BV32` und `BV64` (`unsat`), ordnet alle live erkannten
                      Stellen in `obf_bench.dll` (`cff_bitwise`, `cff_mix`) zu
                      und prueft 3 nicht-opake Negativsonden (`sat` + Modell).
  2. `--witnesses`:   Fuehrt echte Z3-backed symbolische Pfadexploration auf
                      `toy_stack_vm`-Bytecode (`mini_symexec.py`) sowie
                      Branch-Witness-Synthese fuer `cff_bitwise` (`f0/f1/f2`
                      inkl. `flag >= 2`) und `cff_mix` (`used > 0` /
                      `total < free_b`) aus.
  3. `--verify-live`: Fuettert alle Z3-Witnesses live in `re_lab/obf_bench.dll`
                      (via `emu_obf_trace.ObfBenchEmulator`, read-only) sowie
                      `exec_concrete_vm` und prueft 100% Erreichbarkeits-,
                      CFF-Zustands-, `callee_saved_ok`- und Rueckgabewert-Paritaet.
"""

from __future__ import annotations

import argparse
from collections import deque
from dataclasses import dataclass
import json
from pathlib import Path
import struct
import subprocess
import sys
import time
from typing import Any, Optional

LAB_DIR = Path(__file__).resolve().parent
ROOT_DIR = LAB_DIR.parent
OBF_DLL = LAB_DIR / "obf_bench.dll"
TRACES_DIR = LAB_DIR / "traces"
VENV_PYTHON = ROOT_DIR / ".venv" / "bin" / "python"
MASK32 = 0xFFFFFFFF
MASK64 = 0xFFFFFFFFFFFFFFFF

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
    timeout_ms: int = 5000,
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
                name: m.eval(expr, model_completion=True).as_long()
                for name, expr in vars_only.items()
            }
        else:
            model_vals = {
                d.name(): m[d].as_long()
                for d in m.decls()
                if d.arity() == 0
            }
    return status, dt_ms, model_vals


def _eval_pred_py(pattern: str, val: int, bits: int) -> bool:
    """Referenz-Auswertung der Praedikatklassen in nativem Python-Integer-Rechnen."""
    mask = MASK32 if bits == 32 else MASK64
    x = val & mask
    if pattern == "OPQ_EVEN_PROD":
        return (((x * ((x + 1) & mask)) & mask) & 1) == 0
    if pattern == "OPQ_TAUT_OR_NOT":
        return (x | ((~x) & mask)) == mask
    if pattern == "OPQ_SQ_MOD4_NE2":
        return (((x * x) & mask) & 3) != 2
    if pattern == "OPQ_ZERO_ADD_NOT":
        return (((x + ((~x) & mask)) + 1) & mask) == 0
    if pattern == "OPQ_ZERO_AND_NOT":
        return (x & ((~x) & mask)) == 0
    if pattern == "NON_OPQ_SQ_MOD4_NE1":
        return (((x * x) & mask) & 3) != 1
    if pattern == "NON_OPQ_EVEN_BIT":
        return (x & 1) == 0
    if pattern == "NON_OPQ_CONSEC_MOD4":
        return (((x * ((x + 1) & mask)) & mask) & 3) == 0
    raise ValueError(f"Unbekanntes Praedikatmuster: {pattern}")


def _build_predicate_expr(pattern: str, x: Any, bits: int, ctx: Any) -> tuple[Any, Any]:
    """Baut `(always_true_pred, dead_branch_cond)` als Z3-Bitvektor-Ausdruecke."""
    mask = (1 << bits) - 1
    one = z3.BitVecVal(1, bits, ctx=ctx)
    zero = z3.BitVecVal(0, bits, ctx=ctx)
    two = z3.BitVecVal(2, bits, ctx=ctx)
    three = z3.BitVecVal(3, bits, ctx=ctx)
    all_ones = z3.BitVecVal(mask, bits, ctx=ctx)
    if pattern == "OPQ_EVEN_PROD":
        lhs = (x * (x + one)) & one
        return lhs == zero, lhs == one
    if pattern == "OPQ_TAUT_OR_NOT":
        lhs = x | (~x)
        return lhs == all_ones, lhs == zero
    if pattern == "OPQ_SQ_MOD4_NE2":
        lhs = (x * x) & three
        return lhs != two, lhs == two
    if pattern == "OPQ_ZERO_ADD_NOT":
        lhs = (x + (~x)) + one
        return lhs == zero, lhs != zero
    if pattern == "OPQ_ZERO_AND_NOT":
        lhs = x & (~x)
        return lhs == zero, lhs != zero
    if pattern == "NON_OPQ_SQ_MOD4_NE1":
        lhs = (x * x) & three
        return lhs != one, lhs == one
    if pattern == "NON_OPQ_EVEN_BIT":
        lhs = x & one
        return lhs == zero, lhs == one
    if pattern == "NON_OPQ_CONSEC_MOD4":
        lhs = (x * (x + one)) & three
        return lhs == zero, lhs != zero
    raise ValueError(f"Unbekanntes Praedikatmuster: {pattern}")


def prove_opaque_classes(timeout_ms: int = 5000) -> dict[str, Any]:
    """Beweist alle Opaque-Predicate-Klassen (`BV32`/`BV64`) sowie Negativsonden."""
    opaque_specs = [
        ("OPQ_EVEN_PROD", "((x * (x + 1)) & 1) == 0", "dead: == 1"),
        ("OPQ_TAUT_OR_NOT", "(y | ~y) == ~0", "dead: == 0"),
        ("OPQ_SQ_MOD4_NE2", "((x * x) & 3) != 2", "dead: == 2"),
        ("OPQ_ZERO_ADD_NOT", "(x + ~x) + 1 == 0", "dead: != 0"),
        ("OPQ_ZERO_AND_NOT", "(x & ~x) == 0", "dead: != 0"),
    ]
    class_rows: list[dict[str, Any]] = []
    for pattern, expr_txt, dead_txt in opaque_specs:
        for bits in (32, 64):
            ctx = z3.Context()
            x = z3.BitVec("x", bits, ctx=ctx)
            pred, dead = _build_predicate_expr(pattern, x, bits, ctx)
            s_dead = z3.SolverFor("QF_BV", ctx=ctx)
            s_notp = z3.SolverFor("QF_BV", ctx=ctx)
            s_dead.add(dead)
            s_notp.add(z3.Not(pred))
            st_dead, ms_dead, _ = _check_solver(s_dead, timeout_ms=timeout_ms)
            st_notp, ms_notp, _ = _check_solver(s_notp, timeout_ms=timeout_ms)
            class_rows.append(
                {
                    "pattern": pattern,
                    "bits": bits,
                    "expression": expr_txt,
                    "dead_branch": dead_txt,
                    "dead_branch_status": st_dead,
                    "not_pred_status": st_notp,
                    "dead_ms": ms_dead,
                    "not_pred_ms": ms_notp,
                    "proven_opaque": (st_dead == "unsat" and st_notp == "unsat"),
                }
            )

    # Pfadwiderspruch aus mini_symexec.py (opaque_dead_branch_fixture @ 0x0048)
    for bits in (32, 64):
        ctx = z3.Context()
        arg2 = z3.BitVec("arg2", bits, ctx=ctx)
        s = z3.SolverFor("QF_BV", ctx=ctx)
        s.add(arg2 == z3.BitVecVal(0, bits, ctx=ctx), arg2 == z3.BitVecVal(1, bits, ctx=ctx))
        st, dt, _ = _check_solver(s, timeout_ms=timeout_ms)
        class_rows.append(
            {
                "pattern": "PATH_CONTRA_EQ_EQ",
                "bits": bits,
                "expression": "(arg2 == 0) && (arg2 == 1)",
                "dead_branch": "arg2 == 1 under arg2 == 0",
                "dead_branch_status": st,
                "not_pred_status": st,
                "dead_ms": dt,
                "not_pred_ms": dt,
                "proven_opaque": (st == "unsat"),
            }
        )

    # Negativsonden: nicht-opake Praedikate -> muessen sat + verifiziertes Gegenbeispiel liefern
    neg_specs = [
        ("NON_OPQ_SQ_MOD4_NE1", "((x * x) & 3) != 1"),
        ("NON_OPQ_EVEN_BIT", "(x & 1) == 0"),
        ("NON_OPQ_CONSEC_MOD4", "((x * (x + 1)) & 3) == 0"),
    ]
    neg_rows: list[dict[str, Any]] = []
    for pattern, expr_txt in neg_specs:
        ctx = z3.Context()
        x = z3.BitVec("x", 32, ctx=ctx)
        pred, _ = _build_predicate_expr(pattern, x, 32, ctx)
        s = z3.SolverFor("QF_BV", ctx=ctx)
        s.add(z3.Not(pred))
        st, dt, model = _check_solver(s, timeout_ms=timeout_ms, vars_only={"x": x})
        ce_x = model["x"] if model is not None else None
        ce_verified = (ce_x is not None) and (not _eval_pred_py(pattern, ce_x, 32))
        neg_rows.append(
            {
                "pattern": pattern,
                "bits": 32,
                "expression": expr_txt,
                "not_pred_status": st,
                "solve_ms": dt,
                "counterexample": {"x": ce_x, "x_hex": f"0x{ce_x:x}"} if ce_x is not None else None,
                "counterexample_verified": ce_verified,
                "caught_non_opaque": (st == "sat" and ce_verified),
            }
        )

    # Live-Stellen aus obf_bench.dll ueber deobf_cfg_analyzer (read-only) abbilden
    import deobf_cfg_analyzer as dca  # noqa: E402

    class_lookup = {r["pattern"]: r for r in class_rows if r["bits"] == 32}
    dll_sites: list[dict[str, Any]] = []
    decoys_pruned: dict[str, list[str]] = {}
    for fn_name in ("cff_bitwise", "cff_mix"):
        res = dca.analyze_deobf(str(OBF_DLL), fn_name)
        decoys_pruned[fn_name] = list(res["unflattened"]["decoy_states_pruned"])
        for opq in res["opaque_predicates"]:
            pat = opq["pattern"]
            dll_sites.append(
                {
                    "function": fn_name,
                    "kind": "branch_opaque",
                    "block": opq["block"],
                    "va": opq["va"],
                    "pattern": pat,
                    "expression": opq["expression"],
                    "z3_bv32_status": class_lookup[pat]["dead_branch_status"],
                    "proven_unsat": class_lookup[pat]["proven_opaque"],
                }
            )
        for zid in res["opaque_zero_identities"]:
            pat = zid["pattern"]
            dll_sites.append(
                {
                    "function": fn_name,
                    "kind": "zero_identity",
                    "block": zid["block"],
                    "va": zid["va"],
                    "pattern": pat,
                    "expression": zid["expression"],
                    "z3_bv32_status": class_lookup[pat]["not_pred_status"],
                    "proven_unsat": class_lookup[pat]["proven_opaque"],
                }
            )

    return {
        "class_proofs_total": len(class_rows),
        "class_proofs_unsat": sum(1 for r in class_rows if r["proven_opaque"]),
        "class_proofs": class_rows,
        "negative_probes_total": len(neg_rows),
        "negative_probes_sat": sum(1 for r in neg_rows if r["caught_non_opaque"]),
        "negative_probes": neg_rows,
        "obf_bench_sites_total": len(dll_sites),
        "obf_bench_sites_proven": sum(1 for r in dll_sites if r["proven_unsat"]),
        "obf_bench_decoys_pruned": decoys_pruned,
        "obf_bench_sites": dll_sites,
    }


@dataclass
class _Z3VMState:
    """Symbolischer Ausfuehrungszustand fuer `toy_stack_vm`-Bytecode unter Z3."""

    vip: int
    stack: tuple[Any, ...]
    regs: tuple[Any, ...]
    zf_cond: Optional[tuple[Any, Any]]
    constraints: tuple[Any, ...]
    constraint_texts: tuple[str, ...]
    steps: int


def z3_explore_stack_vm(
    code: bytes,
    n_args: int,
    name: str,
    *,
    max_states: int = 128,
    max_steps_per_path: int = 512,
    timeout_ms: int = 5000,
    discriminate_outputs: bool = False,
) -> dict[str, Any]:
    """Symbolische Worklist-Exploration fuer `toy_stack_vm` mit echtem Z3-`QF_BV`-Pruning."""
    import mini_symexec as ms  # noqa: E402

    arg_syms = [z3.BitVec(f"arg{i}", 32) for i in range(n_args)]
    arg_map = {f"arg{i}": arg_syms[i] for i in range(n_args)}
    init = _Z3VMState(
        vip=0,
        stack=(),
        regs=tuple(z3.BitVecVal(0, 32) for _ in range(8)),
        zf_cond=None,
        constraints=(),
        constraint_texts=(),
        steps=0,
    )
    worklist: deque[_Z3VMState] = deque([init])
    reachable: list[dict[str, Any]] = []
    pruned: list[dict[str, Any]] = []
    states_explored = 0
    forks = 0
    n_code = len(code)

    while worklist:
        st = worklist.popleft()
        states_explored += 1
        if states_explored > max_states:
            raise ms.StepLimitError(f"Max Zustandsanzahl ({max_states}) ueberschritten in {name}")

        cur_vip = st.vip
        cur_stack = list(st.stack)
        cur_regs = list(st.regs)
        cur_zf = st.zf_cond
        cur_steps = st.steps

        while True:
            cur_steps += 1
            if cur_steps > max_steps_per_path:
                raise ms.StepLimitError(f"Max Schritte ({max_steps_per_path}) ueberschritten @ 0x{cur_vip:04x}")
            if not (0 <= cur_vip < n_code):
                raise ValueError(f"OOB VIP @ 0x{cur_vip:04x}")
            op = code[cur_vip]
            if op == ms.OP_PUSH:
                imm = struct.unpack_from("<I", code, cur_vip + 1)[0]
                cur_stack.append(z3.BitVecVal(imm, 32))
                cur_vip += 5
            elif op == ms.OP_LOAD_ARG:
                cur_stack.append(arg_syms[code[cur_vip + 1]])
                cur_vip += 2
            elif op == ms.OP_LOAD_REG:
                cur_stack.append(cur_regs[code[cur_vip + 1]])
                cur_vip += 2
            elif op == ms.OP_STORE_REG:
                cur_regs[code[cur_vip + 1]] = cur_stack.pop()
                cur_vip += 2
            elif op == ms.OP_DUP:
                cur_stack.append(cur_stack[-1])
                cur_vip += 1
            elif op == ms.OP_POP:
                cur_stack.pop()
                cur_vip += 1
            elif op == ms.OP_NOP:
                cur_vip += 1
            elif op in (ms.OP_ADD, ms.OP_SUB, ms.OP_XOR, ms.OP_AND, ms.OP_OR, ms.OP_ROTL32, ms.OP_MUL):
                r = cur_stack.pop()
                l = cur_stack.pop()
                if op == ms.OP_ADD:
                    cur_stack.append(l + r)
                elif op == ms.OP_SUB:
                    cur_stack.append(l - r)
                elif op == ms.OP_XOR:
                    cur_stack.append(l ^ r)
                elif op == ms.OP_AND:
                    cur_stack.append(l & r)
                elif op == ms.OP_OR:
                    cur_stack.append(l | r)
                elif op == ms.OP_MUL:
                    cur_stack.append(l * r)
                else:
                    cur_stack.append(z3.RotateLeft(l, r & z3.BitVecVal(31, 32)))
                cur_vip += 1
            elif op == ms.OP_NOT:
                cur_stack.append(~cur_stack.pop())
                cur_vip += 1
            elif op == ms.OP_CMP:
                r = cur_stack.pop()
                l = cur_stack.pop()
                cur_zf = (l, r)
                cur_vip += 1
            elif op == ms.OP_JMP:
                cur_vip = struct.unpack_from("<I", code, cur_vip + 1)[0]
            elif op == ms.OP_JZ:
                tgt = struct.unpack_from("<I", code, cur_vip + 1)[0]
                fall = cur_vip + 5
                if cur_zf is None:
                    raise ValueError(f"OP_JZ ohne OP_CMP @ 0x{cur_vip:04x}")
                forks += 1
                lhs_s, rhs_s = z3.simplify(cur_zf[0]), z3.simplify(cur_zf[1])
                c_eq = cur_zf[0] == cur_zf[1]
                c_ne = cur_zf[0] != cur_zf[1]
                for is_taken, nxt_vip, cond, sym_txt in (
                    (True, tgt, c_eq, f"({lhs_s}) == ({rhs_s})"),
                    (False, fall, c_ne, f"({lhs_s}) != ({rhs_s})"),
                ):
                    s = z3.SolverFor("QF_BV")
                    s.add(*st.constraints, cond)
                    status, dt_ms, _ = _check_solver(s, timeout_ms=timeout_ms, vars_only=arg_map)
                    if status == "unsat":
                        pruned.append(
                            {
                                "vip": f"0x{cur_vip:04x}",
                                "target_vip": f"0x{nxt_vip:04x}",
                                "branch": "taken" if is_taken else "fallthrough",
                                "z3_status": status,
                                "solve_ms": dt_ms,
                                "guard": sym_txt,
                            }
                        )
                    else:
                        worklist.append(
                            _Z3VMState(
                                vip=nxt_vip,
                                stack=tuple(cur_stack),
                                regs=tuple(cur_regs),
                                zf_cond=cur_zf,
                                constraints=st.constraints + (cond,),
                                constraint_texts=st.constraint_texts + (sym_txt,),
                                steps=cur_steps,
                            )
                        )
                break
            elif op == ms.OP_RET:
                ret_expr = z3.simplify(cur_stack.pop())
                s = z3.SolverFor("QF_BV")
                s.add(*st.constraints)
                # Optionale Diskriminierungs-Constraints erzwingen nicht-triviale Witnesses
                if discriminate_outputs and n_args >= 2:
                    a0, a1 = arg_syms[0], arg_syms[1]
                    s.add(a0 != a1, a0 != 0, a1 != 0)
                    s.add((a0 & a1) != 0, (a0 & a1) != (a0 | a1), (a0 | a1) != (a0 ^ a1))
                elif n_args == 1:
                    s.add(arg_syms[0] != 0)
                status, dt_ms, model = _check_solver(s, timeout_ms=timeout_ms, vars_only=arg_map)
                if status != "sat" or model is None:
                    raise RuntimeError(f"Unerwarteter Z3-Status {status} am erreichbaren RET in {name}")
                witness = [model[f"arg{i}"] for i in range(n_args)]
                eval_s = z3.SolverFor("QF_BV")
                for i, v in enumerate(witness):
                    eval_s.add(arg_syms[i] == z3.BitVecVal(v, 32))
                assert eval_s.check() == z3.sat
                z3_ret = eval_s.model().eval(ret_expr, model_completion=True).as_long()
                conc_vm = ms.exec_concrete_vm(code, tuple(witness))
                reachable.append(
                    {
                        "path_id": len(reachable),
                        "steps": cur_steps,
                        "guards": list(st.constraint_texts),
                        "simplified_expr": str(ret_expr),
                        "z3_status": status,
                        "solve_ms": dt_ms,
                        "witness": witness,
                        "witness_hex": [f"0x{v:x}" for v in witness],
                        "z3_eval_hex": f"0x{z3_ret:x}",
                        "concrete_vm_hex": f"0x{conc_vm:x}",
                        "match": (z3_ret == conc_vm),
                    }
                )
                break
            else:
                raise ms.UnknownOpcodeError(f"Unbekannter Opcode 0x{op:02x} @ 0x{cur_vip:04x}")

    return {
        "name": name,
        "bytecode_len": n_code,
        "n_args": n_args,
        "states_explored": states_explored,
        "forks": forks,
        "reachable_count": len(reachable),
        "pruned_count": len(pruned),
        "all_verified_concrete": all(r["match"] for r in reachable),
        "reachable_paths": reachable,
        "pruned_paths": pruned,
    }


def synthesize_all_witnesses(timeout_ms: int = 5000) -> dict[str, Any]:
    """Synthetisiert Z3-Witnesses fuer `toy_stack_vm`, `cff_bitwise` und `cff_mix`."""
    import mini_symexec as ms  # noqa: E402

    # 1) mini_symexec.py Bytecode-Targets (echtes Z3-backed SymExec)
    vm_results = [
        z3_explore_stack_vm(
            ms.load_bytecode_from_trace(TRACES_DIR / "pure_mix.trace"),
            n_args=1,
            name="vm_pure_mix",
            timeout_ms=timeout_ms,
        ),
        z3_explore_stack_vm(
            ms.load_bytecode_from_trace(TRACES_DIR / "bitwise_f0.trace"),
            n_args=3,
            name="vm_bitwise_func",
            timeout_ms=timeout_ms,
            discriminate_outputs=True,
        ),
        z3_explore_stack_vm(
            ms.build_opaque_fixture_bytecode(),
            n_args=3,
            name="opaque_dead_branch_fixture",
            timeout_ms=timeout_ms,
            discriminate_outputs=True,
        ),
    ]

    # 2) obf_bench.dll: cff_bitwise (3 Semantik-Zweige + default flag >= 2 + Koeder-UNSAT)
    cff_bw_witnesses: list[dict[str, Any]] = []
    bw_specs = [
        ("f0_and", "flag == 0", ["ST_ENTRY", "ST_AND", "ST_EXIT"], "and"),
        ("f1_or", "flag == 1", ["ST_ENTRY", "ST_CHK_F1", "ST_OR", "ST_EXIT"], "or"),
        ("f2_xor", "flag == 2", ["ST_ENTRY", "ST_CHK_F1", "ST_XOR", "ST_EXIT"], "xor"),
        ("f_default_xor", "flag > 2", ["ST_ENTRY", "ST_CHK_F1", "ST_XOR", "ST_EXIT"], "xor"),
    ]
    for label, flag_rule, expected_states, op_name in bw_specs:
        ctx = z3.Context()
        a = z3.BitVec("a", 32, ctx=ctx)
        b = z3.BitVec("b", 32, ctx=ctx)
        flag = z3.BitVec("flag", 32, ctx=ctx)
        zero = z3.BitVecVal(0, 32, ctx=ctx)
        one = z3.BitVecVal(1, 32, ctx=ctx)
        two = z3.BitVecVal(2, 32, ctx=ctx)
        three = z3.BitVecVal(3, 32, ctx=ctx)
        all_ones = z3.BitVecVal(MASK32, 32, ctx=ctx)

        s = z3.SolverFor("QF_BV", ctx=ctx)
        # Diskriminierung erzwingt unterscheidbare Werte fuer &, | und ^
        s.add(a != b, a != zero, b != zero)
        s.add((a & b) != zero, (a & b) != (a | b), (a | b) != (a ^ b), (a & b) != (a ^ b))

        if flag_rule == "flag == 0":
            s.add(flag == zero)
            # Inlined opake Bedingung aus ST_ENTRY: opq_even_prod(a) muss wahr sein
            s.add(((a * (a + one)) & one) == zero)
            exp_expr = a & b
        elif flag_rule == "flag == 1":
            s.add(flag != zero, (b | (~b)) == all_ones, flag == one)
            s.add((((a ^ b) * (a ^ b)) & three) != two)
            exp_expr = a | b
        elif flag_rule == "flag == 2":
            s.add(flag != zero, (b | (~b)) == all_ones, flag == two)
            s.add(((b * (b + one)) & one) == zero)
            exp_expr = a ^ b
        else:
            s.add(z3.UGT(flag, two), z3.ULT(flag, z3.BitVecVal(0x100, 32, ctx=ctx)))
            s.add((b | (~b)) == all_ones, ((b * (b + one)) & one) == zero)
            exp_expr = a ^ b

        status, dt_ms, model = _check_solver(
            s,
            timeout_ms=timeout_ms,
            vars_only={"a": a, "b": b, "flag": flag, "expected": exp_expr},
        )
        assert status == "sat" and model is not None
        cff_bw_witnesses.append(
            {
                "branch": label,
                "flag_rule": flag_rule,
                "op": op_name,
                "expected_states": expected_states,
                "z3_status": status,
                "solve_ms": dt_ms,
                "args": [model["a"], model["b"], model["flag"]],
                "args_hex": [f"0x{model['a']:x}", f"0x{model['b']:x}", f"0x{model['flag']:x}"],
                "expected_hex": f"0x{model['expected']:x}",
            }
        )

    # Z3-Beweis: ST_BOGUS_A und ST_BOGUS_B sind ueber alle 2^96 Eingabetripel unerreichbar
    ctx_d = z3.Context()
    da = z3.BitVec("a", 32, ctx=ctx_d)
    db = z3.BitVec("b", 32, ctx=ctx_d)
    df = z3.BitVec("flag", 32, ctx=ctx_d)
    d0 = z3.BitVecVal(0, 32, ctx=ctx_d)
    d1 = z3.BitVecVal(1, 32, ctx=ctx_d)
    d2 = z3.BitVecVal(2, 32, ctx=ctx_d)
    d3 = z3.BitVecVal(3, 32, ctx=ctx_d)
    dmax = z3.BitVecVal(MASK32, 32, ctx=ctx_d)
    sd_a = z3.SolverFor("QF_BV", ctx=ctx_d)
    sd_a.add(
        z3.Or(
            z3.And(df == d0, ((da * (da + d1)) & d1) != d0),
            z3.And(df != d0, df != d1, ((db * (db + d1)) & d1) != d0),
            (((da & db) | (~(da & db))) != dmax),
            ((((da ^ db) * (da ^ db)) & d3) == d2),
        )
    )
    sd_b = z3.SolverFor("QF_BV", ctx=ctx_d)
    sd_b.add(
        z3.Or(
            z3.And(df != d0, (db | (~db)) != dmax),
            z3.And(df == d1, (((da ^ db) * (da ^ db)) & d3) == d2),
            (((da | db) * ((da | db) + d1)) & d1) != d0,
        )
    )
    st_ba, ms_ba, _ = _check_solver(sd_a, timeout_ms=timeout_ms)
    st_bb, ms_bb, _ = _check_solver(sd_b, timeout_ms=timeout_ms)

    # 3) obf_bench.dll: cff_mix beide Datenpfade (total >= free_b und total < free_b)
    cff_mix_witnesses: list[dict[str, Any]] = []
    for label, cond_kind in (("used_positive", "ge"), ("used_clamped_zero", "lt")):
        ctx = z3.Context()
        total = z3.BitVec("total", 64, ctx=ctx)
        free_b = z3.BitVec("free_b", 64, ctx=ctx)
        fs_id = z3.BitVec("fs_id", 64, ctx=ctx)
        s = z3.SolverFor("QF_BV", ctx=ctx)
        s.add(z3.UGT(total, z3.BitVecVal(0x1000000, 64, ctx=ctx)))
        s.add(z3.UGT(free_b, z3.BitVecVal(0x1000000, 64, ctx=ctx)))
        s.add(z3.ULT(total, z3.BitVecVal(0x10000000000, 64, ctx=ctx)))
        s.add(z3.ULT(free_b, z3.BitVecVal(0x10000000000, 64, ctx=ctx)))
        s.add(fs_id != z3.BitVecVal(0, 64, ctx=ctx))
        if cond_kind == "ge":
            s.add(z3.UGT(total, free_b))
            s.add(z3.UGT(total - free_b, z3.BitVecVal(0x100000, 64, ctx=ctx)))
        else:
            s.add(z3.ULT(total, free_b))
        status, dt_ms, model = _check_solver(
            s,
            timeout_ms=timeout_ms,
            vars_only={"total": total, "free_b": free_b, "fs_id": fs_id},
        )
        assert status == "sat" and model is not None
        exp_val = _ref_mix_py(model["total"], model["free_b"], model["fs_id"])
        cff_mix_witnesses.append(
            {
                "branch": label,
                "z3_status": status,
                "solve_ms": dt_ms,
                "args": [model["total"], model["free_b"], model["fs_id"]],
                "args_hex": [
                    f"0x{model['total']:x}",
                    f"0x{model['free_b']:x}",
                    f"0x{model['fs_id']:x}",
                ],
                "expected_hex": f"0x{exp_val:x}",
                "expected_states": [
                    "ST_USED",
                    "ST_SPLIT",
                    "ST_POLY",
                    "ST_MOD",
                    "ST_MIX",
                    "ST_BSWAP",
                    "ST_FINAL",
                    "ST_DONE",
                ],
            }
        )

    return {
        "toy_stack_vm": vm_results,
        "cff_bitwise": cff_bw_witnesses,
        "cff_bitwise_decoy_reachability": {
            "ST_BOGUS_A": {"status": st_ba, "solve_ms": ms_ba, "unreachable_proven": st_ba == "unsat"},
            "ST_BOGUS_B": {"status": st_bb, "solve_ms": ms_bb, "unreachable_proven": st_bb == "unsat"},
        },
        "cff_mix": cff_mix_witnesses,
    }


def _ref_mix_py(total: int, free_b: int, fs_id: int) -> int:
    """Exakte Python-Referenzimplementierung von `obf_bench.c:clean_mix`."""
    total &= MASK64
    free_b &= MASK64
    fs_id &= MASK64
    used = (total - free_b) if total >= free_b else 0
    hi = ((total >> 20) ^ (fs_id & MASK32)) & MASK32
    lo = ((used >> 16) ^ (fs_id >> 32)) & MASK32
    poly = (hi * 2654435761 + lo * 2246822519) & MASK64
    modv = poly % 0xFFFFFFFB
    mixed = (modv ^ ((hi << 13) & MASK32) ^ (lo >> 7)) & MASK32
    mixed = (((mixed & 0x00FF00FF) << 8) | ((mixed & 0xFF00FF00) >> 8)) & MASK32
    mixed = (((mixed * 0x45D9F3B) & MASK32) ^ (mixed >> 16)) & MASK32
    return mixed


def verify_witnesses_live(witness_bundle: dict[str, Any]) -> dict[str, Any]:
    """Fuettert alle Z3-Witnesses live in `re_lab/obf_bench.dll` und prueft volle Paritaet."""
    import emu_obf_trace as eot  # noqa: E402
    from win_pe_emu_harness import load_pe64_image  # noqa: E402

    pe = load_pe64_image(OBF_DLL, target_base=0x200000000)
    emu = eot.ObfBenchEmulator(pe)

    bw_rows: list[dict[str, Any]] = []
    for w in witness_bundle["cff_bitwise"]:
        args = w["args"]
        m_clean, _ = emu.run_obf("clean_bitwise", args, record_trace=False)
        m_mba, _ = emu.run_obf("mba_bitwise", args, record_trace=False)
        m_cff, _ = emu.run_obf("cff_bitwise", args, record_trace=False)
        exp = int(w["expected_hex"], 16)
        r_clean = m_clean.rax & MASK32
        r_mba = m_mba.rax & MASK32
        r_cff = m_cff.rax & MASK32
        states_ok = m_cff.cff_state_names == w["expected_states"]
        bogus_avoided = ("ST_BOGUS_A" not in m_cff.cff_state_names) and ("ST_BOGUS_B" not in m_cff.cff_state_names)
        callee_ok = m_clean.callee_saved_ok and m_mba.callee_saved_ok and m_cff.callee_saved_ok
        val_ok = (r_clean == exp) and (r_mba == exp) and (r_cff == exp)
        bw_rows.append(
            {
                "branch": w["branch"],
                "args_hex": w["args_hex"],
                "expected_hex": w["expected_hex"],
                "clean_hex": f"0x{r_clean:x}",
                "mba_hex": f"0x{r_mba:x}",
                "cff_hex": f"0x{r_cff:x}",
                "cff_steps": m_cff.steps,
                "clean_steps": m_clean.steps,
                "cff_state_names": m_cff.cff_state_names,
                "states_ok": states_ok,
                "bogus_avoided": bogus_avoided,
                "callee_saved_ok": callee_ok,
                "parity_ok": (val_ok and states_ok and bogus_avoided and callee_ok),
            }
        )

    mix_rows: list[dict[str, Any]] = []
    for w in witness_bundle["cff_mix"]:
        args = w["args"]
        m_clean, _ = emu.run_obf("clean_mix", args, record_trace=False)
        m_mba, _ = emu.run_obf("mba_mix", args, record_trace=False)
        m_cff, _ = emu.run_obf("cff_mix", args, record_trace=False)
        exp = int(w["expected_hex"], 16)
        r_clean = m_clean.rax & MASK32
        r_mba = m_mba.rax & MASK32
        r_cff = m_cff.rax & MASK32
        states_ok = m_cff.cff_state_names == w["expected_states"]
        bogus_avoided = ("ST_BOGUS_1" not in m_cff.cff_state_names) and ("ST_BOGUS_2" not in m_cff.cff_state_names)
        callee_ok = m_clean.callee_saved_ok and m_mba.callee_saved_ok and m_cff.callee_saved_ok
        val_ok = (r_clean == exp) and (r_mba == exp) and (r_cff == exp)
        mix_rows.append(
            {
                "branch": w["branch"],
                "args_hex": w["args_hex"],
                "expected_hex": w["expected_hex"],
                "clean_hex": f"0x{r_clean:x}",
                "mba_hex": f"0x{r_mba:x}",
                "cff_hex": f"0x{r_cff:x}",
                "cff_steps": m_cff.steps,
                "clean_steps": m_clean.steps,
                "cff_state_names": m_cff.cff_state_names,
                "states_ok": states_ok,
                "bogus_avoided": bogus_avoided,
                "callee_saved_ok": callee_ok,
                "parity_ok": (val_ok and states_ok and bogus_avoided and callee_ok),
            }
        )

    vm_ok = all(v["all_verified_concrete"] for v in witness_bundle["toy_stack_vm"])
    all_ok = (
        vm_ok
        and all(r["parity_ok"] for r in bw_rows)
        and all(r["parity_ok"] for r in mix_rows)
    )
    return {
        "dll": "re_lab/obf_bench.dll",
        "loaded_base": "0x200000000",
        "relocs_applied": pe.relocs_applied,
        "toy_stack_vm_verified": vm_ok,
        "cff_bitwise": bw_rows,
        "cff_mix": mix_rows,
        "all_parity_ok": all_ok,
    }


def _print_text_report(report: dict[str, Any]) -> None:
    """Gibt eine kompakte menschenlesbare Zusammenfassung auf stdout aus."""
    print(f"=== Z3 Opaque-Predicate & SymExec Verifier (Z3 {report['z3_version']}) ===")
    if "opaque" in report:
        opq = report["opaque"]
        print(
            f"[1] Opaque-Predicate-Klassen: {opq['class_proofs_unsat']}/{opq['class_proofs_total']} unsat (BV32+BV64) | "
            f"obf_bench.dll Stellen: {opq['obf_bench_sites_proven']}/{opq['obf_bench_sites_total']} unsat | "
            f"Negativsonden: {opq['negative_probes_sat']}/{opq['negative_probes_total']} sat"
        )
        for r in opq["class_proofs"]:
            print(
                f"    {r['pattern']:<20} BV{r['bits']:<2} dead={r['dead_branch_status']:<5} "
                f"notP={r['not_pred_status']:<5} ({r['dead_ms']:.2f} ms)"
            )
        for n in opq["negative_probes"]:
            print(
                f"    NEG {n['pattern']:<22} notP={n['not_pred_status']:<4} "
                f"ce={n['counterexample']['x_hex'] if n['counterexample'] else None} verified={n['counterexample_verified']}"
            )
    if "witnesses" in report:
        ws = report["witnesses"]
        print("[2] Z3-SymExec & Branch-Witness-Synthese:")
        for v in ws["toy_stack_vm"]:
            print(
                f"    VM {v['name']:<27} reach={v['reachable_count']} pruned_unsat={v['pruned_count']} "
                f"concrete_ok={v['all_verified_concrete']}"
            )
        for b in ws["cff_bitwise"]:
            print(f"    cff_bitwise.{b['branch']:<14} args={b['args_hex']} -> {b['expected_hex']} ({b['solve_ms']:.2f} ms)")
        dr = ws["cff_bitwise_decoy_reachability"]
        print(
            f"    cff_bitwise Koeder: ST_BOGUS_A={dr['ST_BOGUS_A']['status']} ({dr['ST_BOGUS_A']['solve_ms']:.2f} ms), "
            f"ST_BOGUS_B={dr['ST_BOGUS_B']['status']} ({dr['ST_BOGUS_B']['solve_ms']:.2f} ms)"
        )
        for m in ws["cff_mix"]:
            print(f"    cff_mix.{m['branch']:<18} args={m['args_hex']} -> {m['expected_hex']} ({m['solve_ms']:.2f} ms)")
    if "live_verify" in report:
        lv = report["live_verify"]
        print(
            f"[3] Live-Emulation ({lv['dll']} @ {lv['loaded_base']}, {lv['relocs_applied']} DIR64): "
            f"all_parity_ok={lv['all_parity_ok']}"
        )
        for r in lv["cff_bitwise"]:
            print(
                f"    cff_bitwise.{r['branch']:<14} ret={r['cff_hex']} clean/mba/cff={r['parity_ok']} "
                f"steps={r['clean_steps']}->{r['cff_steps']} states={r['cff_state_names']}"
            )
        for r in lv["cff_mix"]:
            print(
                f"    cff_mix.{r['branch']:<18} ret={r['cff_hex']} clean/mba/cff={r['parity_ok']} "
                f"steps={r['clean_steps']}->{r['cff_steps']}"
            )


def main(argv: Optional[list[str]] = None) -> int:
    """CLI-Einstiegspunkt mit automatischer Delegation an die Projekt-`.venv`."""
    ap = argparse.ArgumentParser(
        description="Formale Z3-Opaque-Predicate-Beweise, Branch-Witnesses & Live-Verifikation."
    )
    ap.add_argument("--opaque", action="store_true", help="Beweise alle Opaque-Predicate-Klassen & obf_bench-Stellen")
    ap.add_argument("--witnesses", action="store_true", help="Synthetisiere Z3-Witnesses fuer VM & obf_bench")
    ap.add_argument("--verify-live", action="store_true", help="Verifiziere Witnesses live in obf_bench.dll")
    ap.add_argument("--timeout-ms", type=int, default=5000, help="Z3-Timeout je Solver-Aufruf in ms")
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

    run_all = not (args.opaque or args.witnesses or args.verify_live)
    report: dict[str, Any] = {
        "schema": "re_lab.z3_opaque_and_symexec.v1",
        "z3_available": True,
        "z3_version": Z3_VERSION,
        "python": sys.executable,
    }
    ok_all = True
    if run_all or args.opaque:
        opq = prove_opaque_classes(timeout_ms=args.timeout_ms)
        report["opaque"] = opq
        ok_all = (
            ok_all
            and opq["class_proofs_unsat"] == opq["class_proofs_total"]
            and opq["negative_probes_sat"] == opq["negative_probes_total"]
            and opq["obf_bench_sites_proven"] == opq["obf_bench_sites_total"]
        )
    if run_all or args.witnesses or args.verify_live:
        ws = synthesize_all_witnesses(timeout_ms=args.timeout_ms)
        if run_all or args.witnesses:
            report["witnesses"] = ws
        dr = ws["cff_bitwise_decoy_reachability"]
        ok_all = (
            ok_all
            and all(v["all_verified_concrete"] for v in ws["toy_stack_vm"])
            and dr["ST_BOGUS_A"]["unreachable_proven"]
            and dr["ST_BOGUS_B"]["unreachable_proven"]
        )
        if run_all or args.verify_live:
            lv = verify_witnesses_live(ws)
            report["live_verify"] = lv
            ok_all = ok_all and lv["all_parity_ok"]

    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        _print_text_report(report)
    return 0 if ok_all else 1


if __name__ == "__main__":
    raise SystemExit(main())
