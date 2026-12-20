#!/usr/bin/env python3
"""Mini-angr: Worklist-basierte symbolische Pfadexploration fuer toy_stack_vm.

Rein Python-3-Standardbibliothek (importiert AST & Simplifier aus mini_lifter.py
read-only). Liest Bytecode direkt ueber bytecode_hex aus re_lab/traces/*.trace
(oder ein eigenes synthetisches Opaque-Fixture im identischen toy_stack_vm-Format),
forkt an OP_CMP/OP_JZ symbolische Pfade, prunt UNSAT-/opake tote Pfade algebraisch,
synthetisiert konkrete Input-Witnesses, verifiziert sie gegen einen konkreten
VM-Ausfuehrer und emittiert Mermaid-Pfadbaeume sowie JSON.

Verwendung:
  python3 -B re_lab/mini_symexec.py
  python3 -B re_lab/mini_symexec.py --mermaid
  python3 -B re_lab/mini_symexec.py --json
"""

from __future__ import annotations

import argparse
from collections import deque
from dataclasses import dataclass
import json
from pathlib import Path
import struct
import sys
from typing import Any, Optional

LAB_DIR = Path(__file__).resolve().parent
TRACES_DIR = LAB_DIR / "traces"

if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

import mini_lifter as ml  # noqa: E402

MASK32 = 0xFFFFFFFF

# Opcode-Konstanten gemaess re_lab/toy_stack_vm.h
OP_PUSH = 0x01
OP_LOAD_ARG = 0x02
OP_LOAD_REG = 0x03
OP_STORE_REG = 0x04
OP_DUP = 0x05
OP_POP = 0x06
OP_NOP = 0x07
OP_ADD = 0x10
OP_SUB = 0x11
OP_XOR = 0x12
OP_AND = 0x13
OP_OR = 0x14
OP_NOT = 0x15
OP_ROTL32 = 0x16
OP_MUL = 0x17
OP_CMP = 0x20
OP_JZ = 0x21
OP_JMP = 0x22
OP_RET = 0x23


class UnknownOpcodeError(ValueError):
    """Unbekannter VM-Opcode waehrend symbolischer oder konkreter Ausfuehrung."""


class StepLimitError(RuntimeError):
    """Maximale Schrittzahl oder Zustandsanzahl ueberschritten."""


# ---------------------------------------------------------------------------
# 1. Bytecode-Lader & konkreter Referenz-VM-Ausfuehrer (Witness-Verifikation)
# ---------------------------------------------------------------------------

def load_bytecode_from_trace(trace_path: Path) -> bytes:
    for line in trace_path.read_text(encoding="utf-8").splitlines():
        if line.startswith("# META_JSON:"):
            meta = json.loads(line.split(":", 1)[1].strip())
            return bytes.fromhex(meta["bytecode_hex"])
    raise ValueError(f"Kein META_JSON/bytecode_hex in {trace_path}")


def exec_concrete_vm(
    code: bytes,
    args: tuple[int, ...],
    max_steps: int = 4096,
) -> int:
    vip = 0
    stack: list[int] = []
    regs = [0] * 8
    zf = 0
    n = len(code)
    for _ in range(max_steps):
        if not (0 <= vip < n):
            raise ValueError(f"OOB VIP: 0x{vip:04x}")
        op = code[vip]
        if op == OP_PUSH:
            imm = struct.unpack_from("<I", code, vip + 1)[0]
            stack.append(imm)
            vip += 5
        elif op == OP_LOAD_ARG:
            stack.append(args[code[vip + 1]] & MASK32)
            vip += 2
        elif op == OP_LOAD_REG:
            stack.append(regs[code[vip + 1]] & MASK32)
            vip += 2
        elif op == OP_STORE_REG:
            regs[code[vip + 1]] = stack.pop() & MASK32
            vip += 2
        elif op == OP_DUP:
            stack.append(stack[-1])
            vip += 1
        elif op == OP_POP:
            stack.pop()
            vip += 1
        elif op == OP_NOP:
            vip += 1
        elif op in (OP_ADD, OP_SUB, OP_XOR, OP_AND, OP_OR, OP_ROTL32, OP_MUL):
            r = stack.pop() & MASK32
            l = stack.pop() & MASK32
            if op == OP_ADD:
                stack.append((l + r) & MASK32)
            elif op == OP_SUB:
                stack.append((l - r) & MASK32)
            elif op == OP_XOR:
                stack.append((l ^ r) & MASK32)
            elif op == OP_AND:
                stack.append((l & r) & MASK32)
            elif op == OP_OR:
                stack.append((l | r) & MASK32)
            elif op == OP_MUL:
                stack.append((l * r) & MASK32)
            else:
                stack.append(ml.rotl32(l, r))
            vip += 1
        elif op == OP_NOT:
            stack.append((~stack.pop()) & MASK32)
            vip += 1
        elif op == OP_CMP:
            r = stack.pop() & MASK32
            l = stack.pop() & MASK32
            zf = 1 if l == r else 0
            vip += 1
        elif op == OP_JZ:
            tgt = struct.unpack_from("<I", code, vip + 1)[0]
            vip = tgt if zf else (vip + 5)
        elif op == OP_JMP:
            vip = struct.unpack_from("<I", code, vip + 1)[0]
        elif op == OP_RET:
            return stack.pop() & MASK32
        else:
            raise UnknownOpcodeError(f"Unbekannter Opcode 0x{op:02x} @ 0x{vip:04x}")
    raise StepLimitError(f"Konkretes VM-Schrittlimit ({max_steps}) ueberschritten")


# ---------------------------------------------------------------------------
# 2. Erweiterter Ausdrucks-Simplifier & algebraischer UNSAT-Solver
# ---------------------------------------------------------------------------

def _is_even_consec_prod(e: ml.Expr) -> bool:
    """Erkennt (x * (x + 1)) in kommutativer Reihenfolge."""
    if not isinstance(e, ml.BinOp) or e.op != "mul":
        return False
    for a, b in ((e.lhs, e.rhs), (e.rhs, e.lhs)):
        if isinstance(b, ml.BinOp) and b.op == "add":
            if (b.lhs == a and isinstance(b.rhs, ml.Const) and b.rhs.value == 1) or (
                b.rhs == a and isinstance(b.lhs, ml.Const) and b.lhs.value == 1
            ):
                return True
    return False


def _is_square_mod4(e: ml.Expr) -> bool:
    """Erkennt (x * x) & 3."""
    if not isinstance(e, ml.BinOp) or e.op != "and":
        return False
    for a, b in ((e.lhs, e.rhs), (e.rhs, e.lhs)):
        if isinstance(b, ml.Const) and b.value == 3:
            if isinstance(a, ml.BinOp) and a.op == "mul" and a.lhs == a.rhs:
                return True
    return False


def simplify_sym(expr: ml.Expr) -> tuple[ml.Expr, int]:
    cur, iters = ml.simplify(expr)
    # Zusaetzlich opake Paritaet ((x * (x + 1)) & 1) -> 0 und x | ~x -> 0xFFFFFFFF
    def fold_opaque(e: ml.Expr) -> ml.Expr:
        if isinstance(e, (ml.Arg, ml.Const)):
            return e
        if isinstance(e, ml.Not):
            return ml.Not(fold_opaque(e.x))
        assert isinstance(e, ml.BinOp)
        l = fold_opaque(e.lhs)
        r = fold_opaque(e.rhs)
        if e.op == "and":
            for a, b in ((l, r), (r, l)):
                if isinstance(b, ml.Const) and b.value == 1 and _is_even_consec_prod(a):
                    return ml.Const(0)
        if e.op == "or" and ml._is_not_of(l, r):
            return ml.Const(MASK32)
        if e.op == "and" and ml._is_not_of(l, r):
            return ml.Const(0)
        if e.op == "add" and ml._is_not_of(l, r):
            return ml.Const(MASK32)
        return ml.BinOp(e.op, l, r)

    nxt = fold_opaque(cur)
    if nxt != cur:
        nxt2, extra = ml.simplify(nxt)
        return nxt2, iters + extra + 1
    return cur, iters


@dataclass(frozen=True)
class PathConstraint:
    vip: int
    pred: str  # "eq" | "ne"
    lhs: ml.Expr
    rhs: ml.Expr

    def format(self) -> str:
        op = "==" if self.pred == "eq" else "!="
        ls = str(self.lhs)
        rs = f"0x{self.rhs.value:x}" if isinstance(self.rhs, ml.Const) else str(self.rhs)
        return f"{ls} {op} {rs}"


def _canonical_constraint(vip: int, pred: str, raw_l: ml.Expr, raw_r: ml.Expr) -> tuple[PathConstraint, Optional[str]]:
    """Normalisiert Constraint und meldet ggf. opakes Praedikat als Hinweis."""
    opaque_tag: Optional[str] = None
    for a, b in ((raw_l, raw_r), (raw_r, raw_l)):
        if isinstance(a, ml.BinOp) and a.op == "or" and ml._is_not_of(a.lhs, a.rhs):
            opaque_tag = "opaque_taut_or_not"
    l_raw_s, _ = ml.simplify(raw_l)
    r_raw_s, _ = ml.simplify(raw_r)
    for a, b in ((l_raw_s, r_raw_s), (r_raw_s, l_raw_s)):
        if isinstance(a, ml.BinOp) and a.op == "and":
            for x, y in ((a.lhs, a.rhs), (a.rhs, a.lhs)):
                if isinstance(y, ml.Const) and y.value == 1 and _is_even_consec_prod(x):
                    opaque_tag = "opaque_even_consec_prod"
        if isinstance(a, ml.BinOp) and a.op == "or" and ml._is_not_of(a.lhs, a.rhs):
            opaque_tag = "opaque_taut_or_not"
        if _is_square_mod4(a) and isinstance(b, ml.Const) and b.value == 2:
            opaque_tag = "opaque_sq_mod4_ne2"

    ls, _ = simplify_sym(raw_l)
    rs, _ = simplify_sym(raw_r)
    if isinstance(ls, ml.Const) and not isinstance(rs, ml.Const):
        ls, rs = rs, ls
    return PathConstraint(vip, pred, ls, rs), opaque_tag


def check_sat_and_witness(
    constraints: tuple[PathConstraint, ...],
    n_args: int,
    default_data: tuple[int, ...] = (0xF0F0AA55, 0x0FF055AA, 0x12345678, 0xA5A55A5A),
) -> tuple[bool, Optional[tuple[int, ...]], str]:
    """Algebraischer Constraint-Solver mit UNSAT-Pruning & Witness-Synthese."""
    eq_vals: dict[int, int] = {}
    ne_vals: dict[int, set[int]] = {}

    for c in constraints:
        l, r = c.lhs, c.rhs
        # 1) Konstantenvergleich
        if isinstance(l, ml.Const) and isinstance(r, ml.Const):
            holds = (l.value == r.value) if c.pred == "eq" else (l.value != r.value)
            if not holds:
                return False, None, "const_false"
            continue
        # 2) Selbstvergleich
        if l == r:
            if c.pred == "ne":
                return False, None, "self_ne_contradiction"
            continue
        # 3) Quadratischer Rest mod 4 != 2
        if _is_square_mod4(l) and isinstance(r, ml.Const) and r.value == 2:
            if c.pred == "eq":
                return False, None, "opaque_sq_mod4_ne2"
            continue
        if _is_square_mod4(r) and isinstance(l, ml.Const) and l.value == 2:
            if c.pred == "eq":
                return False, None, "opaque_sq_mod4_ne2"
            continue
        # 4) Lineare Einzelvariablen-Grenzen: arg_i == k / arg_i != k
        if isinstance(l, ml.Arg) and isinstance(r, ml.Const):
            idx = l.index
            k = r.value & MASK32
            if c.pred == "eq":
                if idx in eq_vals and eq_vals[idx] != k:
                    return False, None, "contradiction_eq_eq"
                if k in ne_vals.get(idx, set()):
                    return False, None, "contradiction_eq_ne"
                eq_vals[idx] = k
            else:
                if idx in eq_vals and eq_vals[idx] == k:
                    return False, None, "contradiction_eq_ne"
                ne_vals.setdefault(idx, set()).add(k)

    # Witness synthetisieren
    witness: list[int] = []
    for i in range(n_args):
        if i in eq_vals:
            witness.append(eq_vals[i])
        elif i in ne_vals:
            cand = 0
            while cand in ne_vals[i]:
                cand += 1
            witness.append(cand)
        else:
            witness.append(default_data[i % len(default_data)])

    wt = tuple(witness)
    # Abschliessende Verifikation aller Constraints auf dem Witness
    for c in constraints:
        lv = ml.eval_expr(c.lhs, wt)
        rv = ml.eval_expr(c.rhs, wt)
        ok = (lv == rv) if c.pred == "eq" else (lv != rv)
        if not ok:
            return False, None, "witness_verify_failed"
    return True, wt, "sat"


# ---------------------------------------------------------------------------
# 3. Worklist-Explorer (Mini-angr)
# ---------------------------------------------------------------------------

@dataclass
class SymState:
    state_id: int
    vip: int
    stack: tuple[ml.Expr, ...]
    regs: tuple[ml.Expr, ...]
    zf_cond: Optional[tuple[ml.Expr, ml.Expr]]
    constraints: tuple[PathConstraint, ...]
    steps: int
    graph_node: str


def explore_bytecode(
    code: bytes,
    n_args: int,
    name: str,
    *,
    max_states: int = 128,
    max_steps_per_path: int = 512,
    default_data: tuple[int, ...] = (0xF0F0AA55, 0x0FF055AA, 0x12345678, 0xA5A55A5A),
) -> dict[str, Any]:
    next_id = 1
    root_node = "N0"
    init_state = SymState(
        state_id=0,
        vip=0,
        stack=(),
        regs=tuple(ml.Const(0) for _ in range(8)),
        zf_cond=None,
        constraints=(),
        steps=0,
        graph_node=root_node,
    )
    worklist: deque[SymState] = deque([init_state])
    graph_nodes: list[tuple[str, str, str]] = [(root_node, f"Entry vip=0x0000 ({name})", "entry")]
    graph_edges: list[tuple[str, str, str, bool]] = []  # (src, dst, label, is_pruned)
    reachable: list[dict[str, Any]] = []
    pruned: list[dict[str, Any]] = []
    forks = 0
    states_explored = 0
    n_code = len(code)

    while worklist:
        st = worklist.popleft()
        states_explored += 1
        if states_explored > max_states:
            raise StepLimitError(f"Max Zustandsanzahl ({max_states}) ueberschritten in {name}")

        cur_vip = st.vip
        cur_stack = list(st.stack)
        cur_regs = list(st.regs)
        cur_zf = st.zf_cond
        cur_steps = st.steps

        while True:
            cur_steps += 1
            if cur_steps > max_steps_per_path:
                raise StepLimitError(f"Max Schritte ({max_steps_per_path}) ueberschritten @ 0x{cur_vip:04x}")
            if not (0 <= cur_vip < n_code):
                raise ValueError(f"OOB VIP @ 0x{cur_vip:04x}")

            op = code[cur_vip]
            if op == OP_PUSH:
                imm = struct.unpack_from("<I", code, cur_vip + 1)[0]
                cur_stack.append(ml.Const(imm))
                cur_vip += 5
            elif op == OP_LOAD_ARG:
                idx = code[cur_vip + 1]
                cur_stack.append(ml.Arg(idx))
                cur_vip += 2
            elif op == OP_LOAD_REG:
                cur_stack.append(cur_regs[code[cur_vip + 1]])
                cur_vip += 2
            elif op == OP_STORE_REG:
                cur_regs[code[cur_vip + 1]] = cur_stack.pop()
                cur_vip += 2
            elif op == OP_DUP:
                cur_stack.append(cur_stack[-1])
                cur_vip += 1
            elif op == OP_POP:
                cur_stack.pop()
                cur_vip += 1
            elif op == OP_NOP:
                cur_vip += 1
            elif op in (OP_ADD, OP_SUB, OP_XOR, OP_AND, OP_OR, OP_ROTL32, OP_MUL):
                r = cur_stack.pop()
                l = cur_stack.pop()
                op_name = {
                    OP_ADD: "add",
                    OP_SUB: "sub",
                    OP_XOR: "xor",
                    OP_AND: "and",
                    OP_OR: "or",
                    OP_ROTL32: "rotl32",
                    OP_MUL: "mul",
                }[op]
                cur_stack.append(ml.BinOp(op_name, l, r))
                cur_vip += 1
            elif op == OP_NOT:
                cur_stack.append(ml.Not(cur_stack.pop()))
                cur_vip += 1
            elif op == OP_CMP:
                r = cur_stack.pop()
                l = cur_stack.pop()
                cur_zf = (l, r)
                cur_vip += 1
            elif op == OP_JMP:
                cur_vip = struct.unpack_from("<I", code, cur_vip + 1)[0]
            elif op == OP_JZ:
                tgt = struct.unpack_from("<I", code, cur_vip + 1)[0]
                fall = cur_vip + 5
                if cur_zf is None:
                    raise ValueError(f"OP_JZ ohne vorheriges OP_CMP @ 0x{cur_vip:04x}")
                forks += 1
                fork_id = f"F{forks}"
                c_taken, opq_t = _canonical_constraint(cur_vip, "eq", cur_zf[0], cur_zf[1])
                c_fall, opq_f = _canonical_constraint(cur_vip, "ne", cur_zf[0], cur_zf[1])
                graph_nodes.append((fork_id, f"OP_JZ @ 0x{cur_vip:04x}: {c_taken.format()}", "fork"))
                graph_edges.append((st.graph_node, fork_id, "", False))

                for is_taken, nxt_vip, cond, opq_hint in (
                    (True, tgt, c_taken, opq_t),
                    (False, fall, c_fall, opq_f),
                ):
                    new_cs = st.constraints + (cond,)
                    is_sat, _w, reason = check_sat_and_witness(new_cs, n_args, default_data=default_data)
                    edge_lbl = f"T: {cond.format()}" if is_taken else f"F: {cond.format()}"
                    if not is_sat:
                        final_reason = opq_hint if (opq_hint and reason == "const_false") else reason
                        p_id = f"U{len(pruned) + 1}"
                        graph_nodes.append((p_id, f"UNSAT ({final_reason}) vip=0x{nxt_vip:04x}", "unsat"))
                        graph_edges.append((fork_id, p_id, edge_lbl, True))
                        pruned.append(
                            {
                                "vip": f"0x{cur_vip:04x}",
                                "target_vip": f"0x{nxt_vip:04x}",
                                "branch": "taken" if is_taken else "fallthrough",
                                "guard": cond.format(),
                                "reason": final_reason,
                            }
                        )
                    else:
                        child_node = f"N{next_id}"
                        next_id += 1
                        graph_edges.append((fork_id, child_node, edge_lbl, False))
                        worklist.append(
                            SymState(
                                state_id=next_id - 1,
                                vip=nxt_vip,
                                stack=tuple(cur_stack),
                                regs=tuple(cur_regs),
                                zf_cond=cur_zf,
                                constraints=new_cs,
                                steps=cur_steps,
                                graph_node=child_node,
                            )
                        )
                break
            elif op == OP_RET:
                raw_ret = cur_stack.pop()
                simp_ret, simp_iters = simplify_sym(raw_ret)
                is_sat, witness, _ = check_sat_and_witness(st.constraints, n_args, default_data=default_data)
                assert is_sat and witness is not None
                conc_vm = exec_concrete_vm(code, witness)
                sym_eval = ml.eval_expr(simp_ret, witness)
                leaf_id = f"R{len(reachable) + 1}"
                w_txt = ", ".join(f"arg{i}=0x{v:x}" for i, v in enumerate(witness))
                graph_nodes.append((leaf_id, f"RET: {simp_ret} | {w_txt} | val=0x{conc_vm:x}", "ret"))
                graph_edges.append((st.graph_node, leaf_id, f"{cur_steps} ops", False))
                reachable.append(
                    {
                        "path_id": len(reachable),
                        "steps": cur_steps,
                        "constraints": [c.format() for c in st.constraints],
                        "raw_tree_nodes": ml.tree_node_count(raw_ret),
                        "raw_dag_nodes": ml.dag_node_count(raw_ret),
                        "simp_tree_nodes": ml.tree_node_count(simp_ret),
                        "simp_iters": simp_iters,
                        "simplified_expr": str(simp_ret),
                        "witness": list(witness),
                        "witness_hex": [f"0x{v:x}" for v in witness],
                        "concrete_vm_val": f"0x{conc_vm:x}",
                        "symbolic_eval_val": f"0x{sym_eval:x}",
                        "match": (conc_vm == sym_eval),
                    }
                )
                break
            else:
                raise UnknownOpcodeError(f"Unbekannter Opcode 0x{op:02x} @ 0x{cur_vip:04x}")

    # Leere Zwischenknoten N1..Nk mit genau 1 eingehender und 1 ausgehender Kante glätten
    res_dict = {
        "name": name,
        "bytecode_len": n_code,
        "n_args": n_args,
        "states_explored": states_explored,
        "forks": forks,
        "reachable_count": len(reachable),
        "pruned_count": len(pruned),
        "all_witnesses_verified": all(p["match"] for p in reachable),
        "reachable_paths": reachable,
        "pruned_paths": pruned,
    }
    res_dict["mermaid"] = _emit_mermaid(graph_nodes, graph_edges)
    return res_dict


def _emit_mermaid(
    nodes: list[tuple[str, str, str]],
    edges: list[tuple[str, str, str, bool]],
) -> str:
    # Weiterleitungs-Knoten (die nur Entry->Fork oder Fork->Ret verbinden) aufloesen
    defined_ids = {n[0] for n in nodes}
    alias: dict[str, str] = {}
    out_map: dict[str, list[tuple[str, str, bool]]] = {}
    for src, dst, lbl, pr in edges:
        out_map.setdefault(src, []).append((dst, lbl, pr))
    clean_edges: list[tuple[str, str, str, bool]] = []
    for src, dst, lbl, pr in edges:
        if src not in defined_ids:
            continue
        cur_dst = dst
        cur_lbl = lbl
        cur_pr = pr
        while cur_dst not in defined_ids and cur_dst in out_map and len(out_map[cur_dst]) == 1:
            nxt_dst, nxt_lbl, nxt_pr = out_map[cur_dst][0]
            cur_dst = nxt_dst
            if not cur_lbl:
                cur_lbl = nxt_lbl
            cur_pr = cur_pr or nxt_pr
        if cur_dst in defined_ids:
            clean_edges.append((src, cur_dst, cur_lbl, cur_pr))
    del alias

    lines = ["flowchart TD"]
    for nid, label, kind in nodes:
        safe = label.replace('"', "'")
        if kind == "fork":
            lines.append(f'    {nid}{{"{safe}"}}')
        elif kind == "unsat":
            lines.append(f'    {nid}["{safe}"]:::unsat')
        elif kind == "ret":
            lines.append(f'    {nid}["{safe}"]:::ret')
        else:
            lines.append(f'    {nid}["{safe}"]')
    for src, dst, lbl, pr in clean_edges:
        arrow = "-.->" if pr else "-->"
        if lbl:
            sl = lbl.replace('"', "'")
            lines.append(f'    {src} {arrow}|"{sl}"| {dst}')
        else:
            lines.append(f"    {src} {arrow} {dst}")
    lines.append("    classDef unsat fill:#fee2e2,stroke:#b91c1c,stroke-dasharray: 4 3")
    lines.append("    classDef ret fill:#dcfce7,stroke:#15803d")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 4. Synthetisches Opaque-Dead-Branch-Fixture (echter toy_stack_vm-Bytecode)
# ---------------------------------------------------------------------------

def build_opaque_fixture_bytecode() -> bytes:
    """Baut ein kompaktes Bytecode-Programm mit 3 UNSAT-/opaken toten Zweigen."""
    buf = bytearray()
    fixups: list[tuple[int, str]] = []
    labels: dict[str, int] = {}

    def mark(lbl: str) -> None:
        labels[lbl] = len(buf)

    def emit(op: int) -> None:
        buf.append(op)

    def emit_u8(op: int, v: int) -> None:
        buf.extend((op, v & 0xFF))

    def emit_u32(op: int, v: int) -> None:
        buf.append(op)
        buf.extend(struct.pack("<I", v & MASK32))

    def emit_jmp_lbl(op: int, lbl: str) -> None:
        buf.append(op)
        fixups.append((len(buf), lbl))
        buf.extend(b"\x00\x00\x00\x00")

    # 1) Opaker Branch A: ((arg0 * (arg0 + 1)) & 1) == 1 -> UNSAT (opaque_even_consec_prod)
    emit_u8(OP_LOAD_ARG, 0)
    emit_u8(OP_LOAD_ARG, 0)
    emit_u32(OP_PUSH, 1)
    emit(OP_ADD)
    emit(OP_MUL)
    emit_u32(OP_PUSH, 1)
    emit(OP_AND)
    emit_u32(OP_PUSH, 1)
    emit(OP_CMP)
    emit_jmp_lbl(OP_JZ, "dead_opq_1")

    # 2) Opaker Branch B: (arg1 | ~arg1) == 0 -> UNSAT (opaque_taut_or_not)
    emit_u8(OP_LOAD_ARG, 1)
    emit_u8(OP_LOAD_ARG, 1)
    emit(OP_NOT)
    emit(OP_OR)
    emit_u32(OP_PUSH, 0)
    emit(OP_CMP)
    emit_jmp_lbl(OP_JZ, "dead_opq_2")

    # 3) Echter Branch: arg2 == 0
    emit_u8(OP_LOAD_ARG, 2)
    emit_u32(OP_PUSH, 0)
    emit(OP_CMP)
    emit_jmp_lbl(OP_JZ, "is_zero")

    # arg2 != 0 -> return arg0 | arg1
    emit_u8(OP_LOAD_ARG, 0)
    emit_u8(OP_LOAD_ARG, 1)
    emit(OP_OR)
    emit(OP_RET)

    # arg2 == 0: verschachtelter widerspruechlicher Branch arg2 == 1 -> UNSAT!
    mark("is_zero")
    emit_u8(OP_LOAD_ARG, 2)
    emit_u32(OP_PUSH, 1)
    emit(OP_CMP)
    emit_jmp_lbl(OP_JZ, "dead_contra")
    emit_u8(OP_LOAD_ARG, 0)
    emit_u8(OP_LOAD_ARG, 1)
    emit(OP_AND)
    emit(OP_RET)

    mark("dead_opq_1")
    emit_u32(OP_PUSH, 0xDEADBEEF)
    emit(OP_RET)

    mark("dead_opq_2")
    emit_u32(OP_PUSH, 0xCAFEBABE)
    emit(OP_RET)

    mark("dead_contra")
    emit_u32(OP_PUSH, 0xBAD00001)
    emit(OP_RET)

    for pos, lbl in fixups:
        struct.pack_into("<I", buf, pos, labels[lbl])
    return bytes(buf)


def run_default_suite() -> dict[str, Any]:
    pm_code = load_bytecode_from_trace(TRACES_DIR / "pure_mix.trace")
    bw_code = load_bytecode_from_trace(TRACES_DIR / "bitwise_f0.trace")
    op_code = build_opaque_fixture_bytecode()

    pm = explore_bytecode(pm_code, n_args=1, name="vm_pure_mix", default_data=(0x12345678,))
    bw = explore_bytecode(bw_code, n_args=3, name="vm_bitwise_func")
    op = explore_bytecode(op_code, n_args=3, name="opaque_dead_branch_fixture")
    return {
        "vm_pure_mix": pm,
        "vm_bitwise_func": bw,
        "opaque_dead_branch_fixture": op,
        "all_verified": pm["all_witnesses_verified"] and bw["all_witnesses_verified"] and op["all_witnesses_verified"],
    }


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Mini-angr symbolische Pfadexploration fuer toy_stack_vm")
    ap.add_argument("--mermaid", action="store_true", help="Mermaid-Pfadbaeume ausgeben")
    ap.add_argument("--json", action="store_true", help="Ausgabe als JSON")
    args = ap.parse_args(argv)

    suite = run_default_suite()
    if args.json:
        print(json.dumps(suite, indent=2, ensure_ascii=False))
    elif args.mermaid:
        for key in ("vm_pure_mix", "vm_bitwise_func", "opaque_dead_branch_fixture"):
            print(f"### {key}\n```mermaid\n{suite[key]['mermaid']}\n```\n")
    else:
        for key in ("vm_pure_mix", "vm_bitwise_func", "opaque_dead_branch_fixture"):
            r = suite[key]
            print(
                f"[+] {r['name']}: {r['bytecode_len']} B | states={r['states_explored']} forks={r['forks']} | "
                f"reachable={r['reachable_count']} pruned_UNSAT={r['pruned_count']} | verified={r['all_witnesses_verified']}"
            )
            for p in r["reachable_paths"]:
                print(
                    f"    - P{p['path_id']}: {p['simplified_expr']} | guards={p['constraints']} | "
                    f"witness={p['witness_hex']} -> {p['concrete_vm_val']}"
                )
            for u in r["pruned_paths"]:
                print(f"    x UNSAT @ {u['vip']} ({u['branch']}): {u['guard']} [{u['reason']}]")
    return 0 if suite["all_verified"] else 1


if __name__ == "__main__":
    sys.exit(main())
