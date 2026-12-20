#!/usr/bin/env python3
"""Dominatoren (CHK), Post-Dominatoren, Dominance Frontiers & Natural Loops (re_lab).

Nutzt ausschliesslich Python-3-Stdlib und importiert re_lab/pe_disasm_cfg.py.
Analysiert nur EIGENE ungeschuetzte Windows-x64-DLLs (kein VMProtect-Disassembly).
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import sys
from collections import defaultdict
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple

HERE = Path(__file__).resolve().parent
VIRTUAL_EXIT = -1


def _load_pe_cfg():
    spec = importlib.util.spec_from_file_location("pe_disasm_cfg", str(HERE / "pe_disasm_cfg.py"))
    if spec is None or spec.loader is None:
        raise RuntimeError("Kann pe_disasm_cfg.py nicht laden")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


pe_cfg = _load_pe_cfg()


def _attach_hoisted_jt_edges(dll_path: str, func_name: str, res: dict) -> int:
    """Ergaenzt loop-invariant gehoistete RIP-relative Jump-Table-Kanten (wie in cff_*)."""
    pe = pe_cfg.PeImageInfo(dll_path)
    _resolved, insns = pe_cfg.disassemble_function(dll_path, func_name)
    if not insns:
        return 0
    func_start = insns[0]["addr"]
    func_end = insns[-1]["addr"]
    func_addrs = {i["addr"] for i in insns}
    addr_to_idx = {i["addr"]: idx for idx, i in enumerate(insns)}
    addr_to_bb: Dict[int, int] = {}
    for b in res["blocks"]:
        s_i = addr_to_idx[int(b["start"], 16)]
        e_i = addr_to_idx[int(b["end"], 16)]
        for ins in insns[s_i : e_i + 1]:
            addr_to_bb[ins["addr"]] = b["id"]

    existing_jmps = {int(jt["jmp_addr"], 16) for jt in res["jump_tables"]}
    rip_tbl_defs: Dict[str, List[Tuple[int, int]]] = defaultdict(list)
    for ins in insns:
        if ins["mnemonic"] in {"lea", "leaq"}:
            lm = pe_cfg.RIP_LEA_RE.match(ins["operands"])
            if lm and ins["comment_addr"] is not None:
                reg = pe_cfg.norm_reg(lm.group(1))
                if reg:
                    rip_tbl_defs[reg].append((ins["addr"], ins["comment_addr"]))

    seen = {(e["src"], e["dst"]) for e in res["edges"]}
    added = 0
    for i, ins in enumerate(insns):
        if ins["mnemonic"] not in pe_cfg.UNCOND_JMP or ins["addr"] in existing_jmps:
            continue
        jm = pe_cfg.JMP_IND_RE.match(ins["operands"])
        if not jm:
            continue
        target_reg = pe_cfg.norm_reg(jm.group(1))
        if not target_reg:
            continue
        base_reg = None
        add_idx = None
        for k in range(i - 1, max(-1, i - 6), -1):
            p = insns[k]
            if p["mnemonic"] in {"add", "addq"}:
                am = pe_cfg.ADD_TBL_RE.match(p["operands"])
                if am and pe_cfg.norm_reg(am.group(2)) == target_reg:
                    base_reg = pe_cfg.norm_reg(am.group(1))
                    add_idx = k
                    break
        if not base_reg or add_idx is None:
            continue
        mov_idx = None
        idx_reg = None
        for k in range(add_idx - 1, max(-1, add_idx - 6), -1):
            p = insns[k]
            if p["mnemonic"] == "movslq":
                mm = pe_cfg.MOVSLQ_TBL_RE.match(p["operands"])
                if mm and pe_cfg.norm_reg(mm.group(1)) == base_reg and pe_cfg.norm_reg(mm.group(3)) == target_reg:
                    idx_reg = pe_cfg.norm_reg(mm.group(2))
                    mov_idx = k
                    break
        if mov_idx is None or not idx_reg:
            continue
        defs = [d for d in rip_tbl_defs.get(base_reg, []) if d[0] < ins["addr"]]
        if not defs:
            continue
        lea_addr, table_va = defs[-1]
        if any(base_reg in pe_cfg.analyze_insn_reg_effects(insns[k]["mnemonic"], insns[k]["operands"])[0]
               for k in range(addr_to_idx[lea_addr] + 1, i)):
            continue
        max_entries = 256
        for k in range(mov_idx - 1, max(-1, mov_idx - 10), -1):
            p = insns[k]
            if p["mnemonic"] in {"cmp", "cmpb", "cmpl", "cmpq"}:
                cops = pe_cfg.split_operands(p["operands"])
                if len(cops) == 2 and cops[0].startswith("$") and idx_reg in pe_cfg.regs_in_text(cops[1]):
                    try:
                        bv = int(cops[0][1:], 0)
                        if 0 <= bv < 256:
                            max_entries = bv + 1
                            break
                    except ValueError:
                        pass
        src_bb = addr_to_bb[ins["addr"]]
        for slot in range(max_entries):
            rel = pe.read_i32_va(table_va + slot * 4)
            if rel is None:
                break
            tgt = table_va + rel
            if not (func_start <= tgt <= func_end) or tgt not in func_addrs:
                break
            dst_bb = addr_to_bb[tgt]
            if (src_bb, dst_bb) not in seen:
                seen.add((src_bb, dst_bb))
                res["edges"].append({"src": src_bb, "dst": dst_bb, "kind": "indirect_jmp", "is_back_edge": False})
                added += 1
    return added


def _compute_rpo(entry: int, succs: Dict[int, List[int]]) -> List[int]:
    """Iteratives DFS fuer Reverse Postorder (vermeidet RecursionError)."""
    visited: Set[int] = set()
    postorder: List[int] = []
    stack: List[Tuple[int, int]] = [(entry, 0)]
    visited.add(entry)
    while stack:
        node, idx = stack[-1]
        children = succs.get(node, [])
        if idx < len(children):
            stack[-1] = (node, idx + 1)
            nx = children[idx]
            if nx not in visited:
                visited.add(nx)
                stack.append((nx, 0))
        else:
            stack.pop()
            postorder.append(node)
    postorder.reverse()
    return postorder


def chk_dominators(
    entry: int,
    succs: Dict[int, List[int]],
    preds: Dict[int, List[int]],
) -> Tuple[Dict[int, int], List[int]]:
    """Cooper-Harvey-Kennedy-Algorithmus: liefert (idom, rpo_order)."""
    rpo = _compute_rpo(entry, succs)
    rpo_set = set(rpo)
    rpo_num = {n: i for i, n in enumerate(rpo)}
    idom: Dict[int, int] = {entry: entry}

    def intersect(b1: int, b2: int) -> int:
        f1, f2 = b1, b2
        while f1 != f2:
            while rpo_num[f1] > rpo_num[f2]:
                f1 = idom[f1]
            while rpo_num[f2] > rpo_num[f1]:
                f2 = idom[f2]
        return f1

    changed = True
    while changed:
        changed = False
        for b in rpo[1:]:
            processed = [p for p in preds.get(b, []) if p in rpo_set and p in idom]
            if not processed:
                continue
            new_idom = processed[0]
            for p in processed[1:]:
                new_idom = intersect(p, new_idom)
            if idom.get(b) != new_idom:
                idom[b] = new_idom
                changed = True
    return idom, rpo


def dominates(idom: Dict[int, int], a: int, b: int) -> bool:
    """True genau dann, wenn a Knoten b dominiert."""
    if a not in idom or b not in idom:
        return False
    cur = b
    while True:
        if cur == a:
            return True
        nxt = idom[cur]
        if nxt == cur:
            return False
        cur = nxt


def _compute_depths(root: int, idom: Dict[int, int]) -> Tuple[Dict[int, int], Dict[int, List[int]]]:
    children: Dict[int, List[int]] = defaultdict(list)
    for n, parent in idom.items():
        if n != root:
            children[parent].append(n)
    for k in children:
        children[k].sort()
    depths: Dict[int, int] = {root: 0}
    stack = [root]
    while stack:
        cur = stack.pop()
        for ch in children.get(cur, []):
            depths[ch] = depths[cur] + 1
            stack.append(ch)
    return depths, {k: v for k, v in sorted(children.items())}


def compute_dominance_frontiers(
    nodes: List[int],
    preds: Dict[int, List[int]],
    idom: Dict[int, int],
) -> Dict[int, List[int]]:
    """Cytron et al.: exakte Dominance Frontiers DF[b] (SSA-phi-Platzierungspunkte)."""
    node_set = set(nodes)
    df: Dict[int, Set[int]] = {n: set() for n in nodes}
    for b in nodes:
        r_preds = [p for p in preds.get(b, []) if p in node_set]
        if len(r_preds) >= 2:
            for p in r_preds:
                runner = p
                while runner != idom[b]:
                    df[runner].add(b)
                    if runner == idom[runner]:
                        break
                    runner = idom[runner]
    return {n: sorted(df[n]) for n in sorted(nodes)}


def _dfs_back_edges(entry: int, succs: Dict[int, List[int]]) -> List[Tuple[int, int]]:
    """Bestimmt alle DFS-Back-Edges (u -> v mit v aktuell auf Rekursionsstack)."""
    color: Dict[int, int] = {}  # 0/unseen, 1=gray, 2=black
    back: List[Tuple[int, int]] = []
    stack: List[Tuple[int, int]] = [(entry, 0)]
    color[entry] = 1
    while stack:
        u, idx = stack[-1]
        ch = succs.get(u, [])
        if idx < len(ch):
            stack[-1] = (u, idx + 1)
            v = ch[idx]
            st = color.get(v, 0)
            if st == 0:
                color[v] = 1
                stack.append((v, 0))
            elif st == 1:
                back.append((u, v))
        else:
            stack.pop()
            color[u] = 2
    return back


def _natural_loop_body(header: int, tails: List[int], preds: Dict[int, List[int]], reachable: Set[int]) -> List[int]:
    body: Set[int] = {header}
    work: List[int] = []
    for t in tails:
        if t != header and t not in body:
            body.add(t)
            work.append(t)
    while work:
        cur = work.pop()
        for p in preds.get(cur, []):
            if p in reachable and p not in body:
                body.add(p)
                work.append(p)
    return sorted(body)


def analyze_dominators_and_loops(dll_path: str, func_name: str) -> dict:
    res = pe_cfg.analyze_function(dll_path, func_name)
    hoisted_added = _attach_hoisted_jt_edges(dll_path, func_name, res)

    succs_s: Dict[int, Set[int]] = defaultdict(set)
    preds_s: Dict[int, Set[int]] = defaultdict(set)
    all_nodes = [b["id"] for b in res["blocks"]]
    for e in res["edges"]:
        u, v = e["src"], e["dst"]
        succs_s[u].add(v)
        preds_s[v].add(u)
    succs = {n: sorted(succs_s[n]) for n in all_nodes}
    preds = {n: sorted(preds_s[n]) for n in all_nodes}

    # 1. Cooper-Harvey-Kennedy Dominatoren
    idom, rpo = chk_dominators(0, succs, preds)
    reachable = set(rpo)
    dom_depth, dom_children = _compute_depths(0, idom)

    # 2. Dominance Frontiers (Cytron et al.)
    df = compute_dominance_frontiers(rpo, preds, idom)
    phi_nodes = sorted({target for targets in df.values() for target in targets})

    # 3. Post-Dominatoren (mit virtuellem Exit-Knoten VIRTUAL_EXIT = -1)
    exit_candidates = sorted(
        {
            b["id"]
            for b in res["blocks"]
            if b["id"] in reachable and (b["is_ret"] or not succs[b["id"]])
        }
    )
    rev_succs: Dict[int, List[int]] = defaultdict(list)
    rev_preds: Dict[int, List[int]] = defaultdict(list)
    rev_succs[VIRTUAL_EXIT] = list(exit_candidates)
    for ex in exit_candidates:
        rev_preds[ex].append(VIRTUAL_EXIT)
    for u in rpo:
        for v in succs[u]:
            if v in reachable:
                rev_succs[v].append(u)
                rev_preds[u].append(v)
    rev_succs_sorted = {k: sorted(set(v)) for k, v in rev_succs.items()}
    rev_preds_sorted = {k: sorted(set(v)) for k, v in rev_preds.items()}
    ipdom_raw, _prpo = chk_dominators(VIRTUAL_EXIT, rev_succs_sorted, rev_preds_sorted)
    pdom_depth_raw, _ = _compute_depths(VIRTUAL_EXIT, ipdom_raw)
    ipdom = {
        str(n): ("VIRTUAL_EXIT" if p == VIRTUAL_EXIT else f"B{p}")
        for n, p in sorted(ipdom_raw.items())
        if n != VIRTUAL_EXIT
    }

    # 4. Back-Edges, Reduzibilitaet & Natural Loops inkl. Schachtelungstiefe
    dfs_back = _dfs_back_edges(0, succs)
    dom_back: List[Tuple[int, int]] = []
    non_dom_back: List[Tuple[int, int]] = []
    for u in rpo:
        for v in succs[u]:
            if v in reachable and dominates(idom, v, u):
                dom_back.append((u, v))
    dom_back_set = set(dom_back)
    for edge in dfs_back:
        if edge not in dom_back_set:
            non_dom_back.append(edge)
    reducible = len(non_dom_back) == 0

    by_header: Dict[int, List[int]] = defaultdict(list)
    for u, h in dom_back:
        by_header[h].append(u)

    loops: List[dict] = []
    b_by_id = {b["id"]: b for b in res["blocks"]}
    for h, tails in sorted(by_header.items()):
        body = _natural_loop_body(h, tails, preds, reachable)
        body_set = set(body)
        exit_edges = [
            {"src": u, "dst": w}
            for u in body
            for w in succs[u]
            if w not in body_set
        ]
        loops.append(
            {
                "header": h,
                "header_label": f"B{h}",
                "header_addr": b_by_id[h]["start"],
                "back_edge_tails": sorted(set(tails)),
                "body_blocks": body,
                "body_size": len(body),
                "exit_edges": exit_edges,
                "exit_count": len(exit_edges),
            }
        )

    # Schachtelungstiefe & unmittelbar umschliessender Parent-Loop
    for lp in loops:
        h = lp["header"]
        bs = set(lp["body_blocks"])
        enclosing = [
            other
            for other in loops
            if other["header"] != h and bs.issubset(set(other["body_blocks"]))
        ]
        lp["nesting_depth"] = 1 + len(enclosing)
        if enclosing:
            enclosing.sort(key=lambda o: o["body_size"])
            lp["parent_header"] = enclosing[0]["header"]
        else:
            lp["parent_header"] = None

    max_nesting = max((lp["nesting_depth"] for lp in loops), default=0)
    unique_edges = len({(e["src"], e["dst"]) for e in res["edges"] if e["src"] in reachable and e["dst"] in reachable})

    return {
        "dll": str(Path(dll_path).name),
        "function": res["function"],
        "start_addr": res["start_addr"],
        "end_addr": res["end_addr"],
        "total_blocks": len(all_nodes),
        "reachable_blocks": len(reachable),
        "unreachable_blocks": sorted(set(all_nodes) - reachable),
        "reachable_edges": unique_edges,
        "cc": unique_edges - len(reachable) + 2,
        "hoisted_jt_edges_added": hoisted_added,
        "virtual_exit_preds": exit_candidates,
        "idom": {str(n): p for n, p in sorted(idom.items())},
        "dom_depth": {str(n): d for n, d in sorted(dom_depth.items())},
        "dom_tree_children": {str(n): ch for n, ch in dom_children.items()},
        "ipdom": ipdom,
        "pdom_depth": {str(n): d for n, d in sorted(pdom_depth_raw.items()) if n != VIRTUAL_EXIT},
        "dom_frontiers": {str(n): v for n, v in df.items()},
        "phi_placement_nodes": phi_nodes,
        "dfs_back_edges": [{"src": u, "dst": v} for u, v in dfs_back],
        "dom_back_edges": [{"src": u, "dst": v} for u, v in dom_back],
        "non_dom_back_edges": [{"src": u, "dst": v} for u, v in non_dom_back],
        "reducible": reducible,
        "loop_count": len(loops),
        "max_nesting_depth": max_nesting,
        "loops": loops,
    }


def render_mermaid(rep: dict) -> str:
    """Rendert Dominator-Baum + Loop-Nesting + SSA-phi-Markierungen als Mermaid flowchart TD."""
    lines = ["flowchart TD"]
    idom = {int(k): v for k, v in rep["idom"].items()}
    phi_set = set(rep["phi_placement_nodes"])
    loop_hdrs = {lp["header"]: lp for lp in rep["loops"]}
    node_set = sorted(idom)

    # Gruppiere Schleifen verschachtelt in subgraphs (oder Knoten mit Badges + Back-Edges)
    for n in node_set:
        tags = []
        if n == 0:
            tags.append("ENTRY")
        if n in loop_hdrs:
            tags.append(f"HDR d={loop_hdrs[n]['nesting_depth']} sz={loop_hdrs[n]['body_size']}")
        if n in phi_set:
            tags.append("PHI")
        tag_s = f" [{', '.join(tags)}]" if tags else ""
        lines.append(f'    B{n}["B{n}{tag_s}"]')

    for n in node_set:
        parent = idom[n]
        if parent != n:
            lines.append(f"    B{parent} --> B{n}")

    for be in rep["dom_back_edges"]:
        lines.append(f'    B{be["src"]} -.->|back| B{be["dst"]}')
    return "\n".join(lines)


def render_text(rep: dict) -> str:
    lines = [
        f"DLL: {rep['dll']} | Funktion: {rep['function']} ({rep['start_addr']}..{rep['end_addr']})",
        (
            f"CFG: blocks={rep['reachable_blocks']}/{rep['total_blocks']} (hoisted_jt_added={rep['hoisted_jt_edges_added']}), "
            f"edges={rep['reachable_edges']}, CC={rep['cc']}, reducible={rep['reducible']}, "
            f"loops={rep['loop_count']} (max_depth={rep['max_nesting_depth']})"
        ),
        f"Exits -> VIRTUAL_EXIT: {[f'B{x}' for x in rep['virtual_exit_preds']]}",
        f"SSA-phi-Orte (DF-Vereinigung): {[f'B{x}' for x in rep['phi_placement_nodes']]}",
    ]
    if rep["loops"]:
        lines.append("Natural Loops:")
        for lp in rep["loops"]:
            lines.append(
                f"  header=B{lp['header']} ({lp['header_addr']}) depth={lp['nesting_depth']} "
                f"parent={lp['parent_header']} tails={[f'B{t}' for t in lp['back_edge_tails']]} "
                f"body={lp['body_size']} exits={lp['exit_count']}"
            )
    return "\n".join(lines)


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="CHK-Dominatoren, Post-Dominatoren, DF & Natural Loops")
    ap.add_argument("--dll", required=True, help="Pfad zur eigenen ungeschuetzten Windows-x64-DLL")
    ap.add_argument("--func", required=True, help="Funktionsname")
    ap.add_argument("--json", action="store_true", help="JSON-Ausgabe")
    ap.add_argument("--mermaid", action="store_true", help="Mermaid-Dominatorbaum + Back-Edges")
    args = ap.parse_args(argv)

    rep = analyze_dominators_and_loops(args.dll, args.func)
    if args.json:
        print(json.dumps(rep, indent=2, ensure_ascii=False))
    elif args.mermaid:
        print(render_mermaid(rep))
    else:
        print(render_text(rep))
    return 0


if __name__ == "__main__":
    sys.exit(main())
