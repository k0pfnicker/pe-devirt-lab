#!/usr/bin/env python3
"""Vollautomatische angr + hackyboiz-Bruecke: mini_symexec -> SSA LLVM IR -> C11.

Uebernimmt OHNE manuelle Traces und OHNE manuelle vbraddr-Angaben die von
re_lab/mini_symexec.py erkundeten erreichbaren Pfade (inkl. symbolischer
PathConstraints und bereits simplifizierter End-ASTs; UNSAT-/opake tote
Zweige sind schon geprunt!), entfernt tautologische & redundante Guards,
verschmilzt die Pfade ueber cff_multi_trace_merge.build_decision_tree zu
einem Entscheidungs-CFG, emittiert streng typisiertes SSA LLVM IR (`.ll`)
und optional C11 ueber ir_to_c_decompiler.py (`--emit-c`).

Standard-Ausgaben:
  - re_lab/out/symexec_bitwise_merged.ll  (vm_bitwise_func: 3 Pfade &, |, ^)
  - re_lab/out/symexec_opaque_pruned.ll   (opaque_dead_branch_fixture: 2 Pfade, 3 UNSAT geprunt)
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys
from typing import Any, Optional

LAB_DIR = Path(__file__).resolve().parent
TRACES_DIR = LAB_DIR / "traces"
OUT_DIR = LAB_DIR / "out"

if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

import cff_multi_trace_merge as cmm  # noqa: E402
import ir_to_c_decompiler as ir2c  # noqa: E402
import mba_trace_deobf as md  # noqa: E402
import mini_symexec as sx  # noqa: E402


# ---------------------------------------------------------------------------
# 1. Verlustfreier Parser fuer mini_symexec-Ausdruecke -> mba_trace_deobf.Expr
# ---------------------------------------------------------------------------

TOK_RE = re.compile(r"\s*(0x[0-9a-fA-F]+|\d+|arg\d+|rotl32|[()&,|^+\-*~])")


def _tokenize_expr(s: str) -> list[str]:
    pos = 0
    out: list[str] = []
    while pos < len(s):
        if s[pos].isspace():
            pos += 1
            continue
        m = TOK_RE.match(s, pos)
        if not m:
            raise ValueError(f"Unbekanntes Token in SymExec-Ausdruck {s!r} @ {pos}")
        out.append(m.group(1))
        pos = m.end()
    return out


def parse_sym_expr_to_md(s: str, promote_args_i64: bool = True) -> md.Expr:
    """Parst mini_lifter/mini_symexec-String-AST in hash-consed md.Expr (32-Bit)."""
    toks = _tokenize_expr(s)
    idx = 0

    def peek() -> Optional[str]:
        return toks[idx] if idx < len(toks) else None

    def consume() -> str:
        nonlocal idx
        t = toks[idx]
        idx += 1
        return t

    def parse_atom() -> md.Expr:
        t = consume()
        if t == "(":
            e = parse_expr()
            if peek() != ")":
                raise ValueError(f"Erwartet ')' in {s!r}")
            consume()
            return e
        if t == "~":
            return md.Not(32, parse_atom())
        if t == "rotl32":
            if consume() != "(":
                raise ValueError(f"Erwartet '(' nach rotl32 in {s!r}")
            x = parse_expr()
            if consume() != ",":
                raise ValueError(f"Erwartet ',' in rotl32 in {s!r}")
            sh = parse_expr()
            if consume() != ")":
                raise ValueError(f"Erwartet ')' nach rotl32 in {s!r}")
            if not isinstance(sh, md.Const):
                raise ValueError(f"Nicht-konstante Rotate-Weite in {s!r}")
            k = sh.value & 31
            if k == 0:
                return x
            return md.BinOp(
                32,
                "or",
                md.BinOp(32, "shl", x, md.Const(32, k)),
                md.BinOp(32, "lshr", x, md.Const(32, 32 - k)),
            )
        if t.startswith("arg"):
            a_idx = int(t[3:], 10)
            return md.Trunc(32, md.Arg(64, a_idx)) if promote_args_i64 else md.Arg(32, a_idx)
        return md.Const(32, int(t, 0) & md.MASK32)

    def parse_expr() -> md.Expr:
        lhs = parse_atom()
        while peek() in ("&", "|", "^", "+", "-", "*"):
            op = consume()
            rhs = parse_atom()
            ir_op = {
                "&": "and",
                "|": "or",
                "^": "xor",
                "+": "add",
                "-": "sub",
                "*": "mul",
            }[op]
            lhs = md.BinOp(32, ir_op, lhs, rhs)
        return lhs

    res = parse_expr()
    if idx != len(toks):
        raise ValueError(f"Unerwartete Rest-Tokens in {s!r}: {toks[idx:]}")
    return res


def parse_constraint_str(c_str: str) -> tuple[md.Expr, md.Expr, bool]:
    """Parst '<lhs> == <rhs>' bzw. '<lhs> != <rhs>' -> (lhs, rhs, outcome_eq)."""
    if " == " in c_str:
        l_s, r_s = c_str.split(" == ", 1)
        outcome = True
    elif " != " in c_str:
        l_s, r_s = c_str.split(" != ", 1)
        outcome = False
    else:
        raise ValueError(f"Nicht unterstuetzte Guard-Form: {c_str!r}")
    lhs = parse_sym_expr_to_md(l_s, promote_args_i64=True)
    rhs = parse_sym_expr_to_md(r_s, promote_args_i64=True)
    if isinstance(lhs, md.Const) and not isinstance(rhs, md.Const):
        lhs, rhs = rhs, lhs
    return lhs, rhs, outcome


def _filter_tautological_and_redundant(
    raw_constraints: list[str],
) -> tuple[list[tuple[md.Expr, md.Expr, bool]], list[str]]:
    """Entfernt konstante Tautologien & durch eq implizierte ne-Guards."""
    parsed = [parse_constraint_str(c) for c in raw_constraints]
    eq_facts: dict[md.Expr, int] = {}
    kept: list[tuple[md.Expr, md.Expr, bool]] = []
    dropped: list[str] = []

    for raw_s, (lhs, rhs, eq_outcome) in zip(raw_constraints, parsed):
        if isinstance(lhs, md.Const) and isinstance(rhs, md.Const):
            holds = (lhs.value == rhs.value) if eq_outcome else (lhs.value != rhs.value)
            if not holds:
                raise ValueError(f"UNSAT-Constraint in erreichbarem Pfad: {raw_s!r}")
            dropped.append(raw_s)
            continue
        if lhs == rhs and eq_outcome:
            dropped.append(raw_s)
            continue
        if isinstance(rhs, md.Const):
            if eq_outcome:
                if lhs in eq_facts and eq_facts[lhs] == rhs.value:
                    dropped.append(raw_s)
                    continue
                eq_facts[lhs] = rhs.value
            else:
                if lhs in eq_facts and eq_facts[lhs] != rhs.value:
                    dropped.append(raw_s)
                    continue
        kept.append((lhs, rhs, eq_outcome))
    return kept, dropped


# ---------------------------------------------------------------------------
# 2. Brücke: mini_symexec -> Decision-Tree -> SSA LLVM IR -> C11
# ---------------------------------------------------------------------------

def _emit_symexec_ir(
    tree: cmm.CfgNode,
    func_name: str,
    sym_res: dict[str, Any],
    dropped_guards: list[str],
) -> tuple[str, int]:
    """Emittiert SSA LLVM IR ueber cff_multi_trace_merge (+ optional @llvm.fshl.i32)."""
    if isinstance(tree, cmm.CfgLeaf):
        # Ein-Pfad-Programm (z. B. vm_pure_mix): direkt mit @llvm.fshl.i32-Unterstuetzung
        expr = tree.path.deobf.simp_expr
        live_args = sorted(md.collect_args(expr))
        used_fshl: set[int] = set()
        counters = {"v": 0}

        def fresh(prefix: str) -> str:
            n = f"%{prefix}{counters[prefix]}"
            counters[prefix] += 1
            return n

        def _match_rotl(e: md.Expr) -> Optional[tuple[md.Expr, int, int]]:
            if not isinstance(e, md.BinOp) or e.op != "or" or e.width not in (32, 64):
                return None
            w = e.width
            for a, b in ((e.lhs, e.rhs), (e.rhs, e.lhs)):
                if (
                    isinstance(a, md.BinOp)
                    and a.op == "shl"
                    and isinstance(a.rhs, md.Const)
                    and isinstance(b, md.BinOp)
                    and b.op == "lshr"
                    and isinstance(b.rhs, md.Const)
                    and a.lhs == b.lhs
                ):
                    k = a.rhs.value & (w - 1)
                    rk = b.rhs.value & (w - 1)
                    if 0 < k < w and k + rk == w:
                        return a.lhs, w, k
            return None

        memo: dict[md.Expr, str] = {}
        body: list[str] = []

        def emit_e(e: md.Expr) -> str:
            if e in memo:
                return memo[e]
            if isinstance(e, md.Arg):
                return f"%arg{e.index}"
            if isinstance(e, md.Const):
                return str(e.value)
            rot = _match_rotl(e)
            if rot is not None:
                inner, w, k = rot
                iv = emit_e(inner)
                r = fresh("v")
                used_fshl.add(w)
                body.append(f"  {r} = call i{w} @llvm.fshl.i{w}(i{w} {iv}, i{w} {iv}, i{w} {k})")
                memo[e] = r
                return r
            if isinstance(e, md.Not):
                r = fresh("v")
                body.append(f"  {r} = xor i{e.width} {emit_e(e.x)}, {md.mask_of(e.width)}")
                memo[e] = r
                return r
            if isinstance(e, md.Trunc):
                r = fresh("v")
                body.append(f"  {r} = trunc i{e.x.width} {emit_e(e.x)} to i{e.width}")
                memo[e] = r
                return r
            assert isinstance(e, md.BinOp)
            r = fresh("v")
            body.append(f"  {r} = {e.op} i{e.width} {emit_e(e.lhs)}, {emit_e(e.rhs)}")
            memo[e] = r
            return r

        rv = emit_e(expr)
        body.append(f"  ret i32 {rv}")
        params = ", ".join(f"i64 %arg{i}" for i in live_args)
        hdr = [
            f"; Vollautomatisch aus mini_symexec von re_lab/symexec_to_llvm_ir.py ({sym_res['name']})",
            f"; SymExec: states={sym_res['states_explored']}, forks={sym_res['forks']}, reachable={sym_res['reachable_count']}, pruned_UNSAT={sym_res['pruned_count']}",
        ]
        for w in sorted(used_fshl):
            hdr.append(f"declare i{w} @llvm.fshl.i{w}(i{w}, i{w}, i{w})")
        hdr.append(f"define i32 @{func_name}({params}) {{")
        hdr.append("entry: ; einziger erreichbarer Pfad")
        return "\n".join(hdr + body + ["}", ""]), len(body)

    # Multi-Path-CFG ueber cff_multi_trace_merge.emit_merged_llvm_ir wiederverwenden!
    dummy_paths: list[cmm.PathInfo] = []

    def collect_leaves(node: cmm.CfgNode) -> None:
        if isinstance(node, cmm.CfgLeaf):
            dummy_paths.append(node.path)
        else:
            collect_leaves(node.true_branch)
            collect_leaves(node.false_branch)

    collect_leaves(tree)
    ir_text, ir_insts = cmm.emit_merged_llvm_ir(
        tree,
        func_name=func_name,
        target_func=sym_res["name"],
        dll_name="mini_symexec",
        paths=dummy_paths,
    )
    # Kompakten SymExec-Header voranstellen (inkl. UNSAT-Pruning-Anzahl)
    pruned_txt = "; ".join(f"{u['guard']} [{u['reason']}]" for u in sym_res["pruned_paths"]) or "keine"
    extra_hdr = [
        f"; Vollautomatisch via re_lab/symexec_to_llvm_ir.py (mini_symexec -> UNSAT-Pruning -> CFG-Merge -> SSA LLVM IR)",
        f"; SymExec: states={sym_res['states_explored']}, forks={sym_res['forks']}, reachable={sym_res['reachable_count']}, pruned_UNSAT={sym_res['pruned_count']}",
        f"; Geprunte UNSAT-Zweige: {pruned_txt}",
    ]
    if dropped_guards:
        extra_hdr.append(f"; Gefilterte tautologische/redundante Guards: {', '.join(dropped_guards)}")
    lines = ir_text.splitlines()
    # Ersetze generische Trace-Headerzeilen oberhalb von `define`
    def_idx = next(i for i, ln in enumerate(lines) if ln.startswith("define "))
    keep_pfad = [ln for ln in lines[:def_idx] if ln.startswith("; Pfadbedingungen") or ln.startswith(";  ")]
    out = extra_hdr + keep_pfad + lines[def_idx:] + [""]
    return "\n".join(out), ir_insts


def build_ir_from_symexec(
    sym_res: dict[str, Any],
    func_name: str,
) -> dict[str, Any]:
    """Wandelt ein mini_symexec.explore_bytecode-Ergebnis vollautomatisch in IR + C11 um."""
    if not sym_res["all_witnesses_verified"]:
        raise ValueError(f"Unverifizierte Witnesses in {sym_res['name']}")

    path_infos: list[cmm.PathInfo] = []
    all_dropped: list[str] = []
    key_registry: dict[tuple[str, md.Expr, md.Expr], cmm.GuardKey] = {}

    for rp in sym_res["reachable_paths"]:
        expr = parse_sym_expr_to_md(rp["simplified_expr"], promote_args_i64=True)
        kept_cs, dropped_cs = _filter_tautological_and_redundant(rp["constraints"])
        all_dropped.extend(d for d in dropped_cs if d not in all_dropped)

        decisions: list[cmm.BranchDecision] = []
        for idx, (lhs, rhs, eq_outcome) in enumerate(kept_cs):
            k_id = ("eq", lhs, rhs)
            if k_id not in key_registry:
                key_registry[k_id] = cmm.GuardKey(idx, idx, "eq", lhs, rhs)
            gk = key_registry[k_id]
            decisions.append(cmm.BranchDecision(gk, eq_outcome, "", ""))

        witness_flag = rp["witness"][2] if len(rp["witness"]) >= 3 else 0
        deobf = md.DeobfResult(
            func_name=f"{func_name}_p{rp['path_id']}",
            source_name=f"symexec:{sym_res['name']}:p{rp['path_id']}",
            steps=rp["steps"],
            ret_width=32,
            raw_expr=expr,
            simp_expr=expr,
            simplify_iters=rp["simp_iters"],
            live_args=sorted(md.collect_args(expr)),
            guards=[d.format() for d in decisions],
            opaque_folded=0,
            expected_rax=int(rp["concrete_vm_val"], 16),
            eval_rax=int(rp["symbolic_eval_val"], 16),
            match=rp["match"],
            cff_iters=0,
            jt_dispatches=0,
        )
        path_infos.append(
            cmm.PathInfo(
                flag=witness_flag,
                label_hint=f"p{rp['path_id']}",
                args_vals=list(rp["witness"]),
                metrics={"cff_state_names": [f"P{rp['path_id']}"]},
                deobf=deobf,
                decisions=decisions,
                opaque_sites=[],
                raw_tree_nodes=rp["raw_tree_nodes"],
                raw_dag_nodes=rp["raw_dag_nodes"],
                simp_tree_nodes=rp["simp_tree_nodes"],
                simp_dag_nodes=rp["simp_tree_nodes"],
            )
        )

    tree = cmm.build_decision_tree(path_infos)
    ir_text, ir_insts = _emit_symexec_ir(tree, func_name, sym_res, all_dropped)
    parsed_fn = ir2c.parse_llvm_ir(ir_text)
    c_text, c_stats = ir2c.IrToCDecompiler(parsed_fn, inline=True).decompile(source_name=f"re_lab/out/{func_name}.ll")

    return {
        "function": func_name,
        "source_program": sym_res["name"],
        "bytecode_len": sym_res["bytecode_len"],
        "states_explored": sym_res["states_explored"],
        "forks": sym_res["forks"],
        "reachable_count": sym_res["reachable_count"],
        "pruned_count": sym_res["pruned_count"],
        "pruned_paths": sym_res["pruned_paths"],
        "dropped_taut_or_redundant_guards": all_dropped,
        "ir_insts": ir_insts,
        "blocks": len(parsed_fn.blocks),
        "c_body_lines": c_stats["c_body_lines"],
        "c_lines": c_stats["c_lines"],
        "all_witnesses_verified": sym_res["all_witnesses_verified"],
        "ir_text": ir_text,
        "c_text": c_text,
    }


def run_default_targets(write_outputs: bool = True, out_dir: Path = OUT_DIR) -> dict[str, dict[str, Any]]:
    bw_code = sx.load_bytecode_from_trace(TRACES_DIR / "bitwise_f0.trace")
    op_code = sx.build_opaque_fixture_bytecode()
    pm_code = sx.load_bytecode_from_trace(TRACES_DIR / "pure_mix.trace")

    bw_sym = sx.explore_bytecode(bw_code, n_args=3, name="vm_bitwise_func")
    op_sym = sx.explore_bytecode(op_code, n_args=3, name="opaque_dead_branch_fixture")
    pm_sym = sx.explore_bytecode(pm_code, n_args=1, name="vm_pure_mix", default_data=(0x12345678,))

    results = {
        "bitwise": build_ir_from_symexec(bw_sym, "symexec_bitwise_merged"),
        "opaque": build_ir_from_symexec(op_sym, "symexec_opaque_pruned"),
        "pure_mix": build_ir_from_symexec(pm_sym, "symexec_pure_mix"),
    }
    if write_outputs:
        out_dir.mkdir(parents=True, exist_ok=True)
        for key in ("bitwise", "opaque"):
            r = results[key]
            p = out_dir / f"{r['function']}.ll"
            p.write_text(r["ir_text"], encoding="utf-8")
            r["output_ll"] = str(p)
        results["pure_mix"]["output_ll"] = None
    else:
        for r in results.values():
            r["output_ll"] = None
    return results


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Vollautomatische mini_symexec -> SSA LLVM IR -> C11 Bruecke")
    ap.add_argument("--target", choices=("all", "bitwise", "opaque", "pure_mix"), default="all")
    ap.add_argument("--out-dir", type=Path, default=OUT_DIR)
    ap.add_argument("--emit-c", action="store_true")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--no-write", action="store_true")
    args = ap.parse_args(argv)

    write = (not args.no_write) and (not args.emit_c) and (not args.json or args.out_dir != OUT_DIR)
    if args.no_write:
        write = False
    results = run_default_targets(write_outputs=write, out_dir=args.out_dir)

    keys = ("bitwise", "opaque") if args.target == "all" else (args.target,)
    if args.json:
        payload = {
            k: {sk: sv for sk, sv in results[k].items() if sk not in ("ir_text", "c_text")}
            for k in keys
        }
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    elif args.emit_c:
        for k in keys:
            print(results[k]["c_text"], end="")
    else:
        for k in keys:
            r = results[k]
            print(
                f"[+] {r['function']} -> {r['output_ll'] or '(nicht geschrieben)'} | "
                f"reachable={r['reachable_count']} pruned_UNSAT={r['pruned_count']} | "
                f"IR={r['ir_insts']} insts ({r['blocks']} blk) -> C={r['c_body_lines']} body-Z. | "
                f"verified={r['all_witnesses_verified']}"
            )
    return 0 if all(results[k]["all_witnesses_verified"] for k in keys) else 1


if __name__ == "__main__":
    sys.exit(main())
