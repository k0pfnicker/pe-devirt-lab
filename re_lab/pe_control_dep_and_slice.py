#!/usr/bin/env python3
"""Control-Dependence-Graph (CDG via PostDom-Frontiers) & Statisches Backward-Slicing (re_lab).

Nutzt ausschliesslich Python-3-Stdlib und importiert re_lab/pe_disasm_cfg.py sowie
re_lab/pe_cfg_dominator_and_loops.py read-only.
Analysiert nur EIGENE ungeschuetzte Windows-x64-DLLs (kein VMProtect-Disassembly).
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
import sys
from collections import defaultdict
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple

HERE = Path(__file__).resolve().parent
VIRTUAL_EXIT = -1

MOVSLQ_OPT_DISP_RE = re.compile(
    r"^\s*(?:0x0+|0)?\s*\(\s*%([a-z0-9]+)\s*,\s*%([a-z0-9]+)\s*,\s*4\s*\)\s*,\s*%([a-z0-9]+)\s*$"
)
FRAME_SLOT_RE = re.compile(
    r"^\s*([-+]?(?:0x[0-9a-fA-F]+|[0-9]+))?\s*\(\s*%(rsp|rbp)\s*\)\s*$"
)


def _load_mod(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, str(HERE / filename))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Kann {filename} nicht laden")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


pe_cfg = _load_mod("pe_disasm_cfg", "pe_disasm_cfg.py")
dom_mod = _load_mod("pe_cfg_dominator_and_loops", "pe_cfg_dominator_and_loops.py")


def _attach_hoisted_jt_edges_ext(dll_path: str, func_name: str, res: dict) -> int:
    """Erweitert dom_mod._attach_hoisted_jt_edges um 'movslq 0x0(%base,%idx,4),%dst' (wie reg_vm_exec)."""
    added = dom_mod._attach_hoisted_jt_edges(dll_path, func_name, res)
    pe = pe_cfg.PeImageInfo(dll_path)
    _resolved, insns = pe_cfg.disassemble_function(dll_path, func_name)
    if not insns:
        return added
    func_start = insns[0]["addr"]
    func_end = insns[-1]["addr"]
    func_addrs = {i["addr"] for i in insns}
    addr_to_idx = {i["addr"]: idx for idx, i in enumerate(insns)}
    addr_to_bb: Dict[int, int] = {}
    for b in res["blocks"]:
        si = addr_to_idx[int(b["start"], 16)]
        ei = addr_to_idx[int(b["end"], 16)]
        for ins in insns[si : ei + 1]:
            addr_to_bb[ins["addr"]] = b["id"]

    rip_tbl_defs: Dict[str, List[Tuple[int, int]]] = defaultdict(list)
    for ins in insns:
        if ins["mnemonic"] in {"lea", "leaq"}:
            lm = pe_cfg.RIP_LEA_RE.match(ins["operands"])
            if lm and ins["comment_addr"] is not None:
                reg = pe_cfg.norm_reg(lm.group(1))
                if reg:
                    rip_tbl_defs[reg].append((ins["addr"], ins["comment_addr"]))

    seen = {(e["src"], e["dst"]) for e in res["edges"]}
    for i, ins in enumerate(insns):
        if ins["mnemonic"] not in pe_cfg.UNCOND_JMP:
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
        for k in range(add_idx - 1, max(-1, add_idx - 6), -1):
            p = insns[k]
            if p["mnemonic"] == "movslq":
                mm = MOVSLQ_OPT_DISP_RE.match(p["operands"])
                if mm and pe_cfg.norm_reg(mm.group(1)) == base_reg and pe_cfg.norm_reg(mm.group(3)) == target_reg:
                    mov_idx = k
                    break
        if mov_idx is None:
            continue
        defs = [d for d in rip_tbl_defs.get(base_reg, []) if d[0] < ins["addr"]]
        if not defs:
            continue
        lea_addr, table_va = defs[-1]
        if any(
            base_reg in pe_cfg.analyze_insn_reg_effects(insns[k]["mnemonic"], insns[k]["operands"])[0]
            for k in range(addr_to_idx[lea_addr] + 1, i)
        ):
            continue
        # Bound aus nahem cmp $imm, ... extrahieren (z.B. cmp $0x23, %al)
        max_entries = 128
        for k in range(mov_idx - 1, max(-1, mov_idx - 12), -1):
            p = insns[k]
            if p["mnemonic"] in {"cmp", "cmpb", "cmpl", "cmpq"}:
                cops = pe_cfg.split_operands(p["operands"])
                if len(cops) == 2 and cops[0].startswith("$"):
                    try:
                        bv = int(cops[0][1:], 0)
                        if 0 <= bv < 128:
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


def compute_cdg(
    nodes: Sequence[int],
    succs: Dict[int, List[int]],
    exit_candidates: Sequence[int],
) -> dict:
    """Berechnet exakten CDG via Post-Dominators & Post-Dominance Frontiers (FOW 1987).

    Invariante: x -> y im CDG  <=>  x in PDF[y]
                               <=>  (existiert s in succ(x): y pdom s) und nicht (y spdom x).
    """
    node_set = set(nodes)
    rev_succs: Dict[int, List[int]] = defaultdict(list)
    rev_preds: Dict[int, List[int]] = defaultdict(list)
    exits = sorted({e for e in exit_candidates if e in node_set})
    rev_succs[VIRTUAL_EXIT] = list(exits)
    for ex in exits:
        rev_preds[ex].append(VIRTUAL_EXIT)
    for u in nodes:
        for v in succs.get(u, []):
            if v in node_set:
                rev_succs[v].append(u)
                rev_preds[u].append(v)
    rev_succs_s = {k: sorted(set(v)) for k, v in rev_succs.items()}
    rev_preds_s = {k: sorted(set(v)) for k, v in rev_preds.items()}

    ipdom, prpo = dom_mod.chk_dominators(VIRTUAL_EXIT, rev_succs_s, rev_preds_s)
    pdf = dom_mod.compute_dominance_frontiers(prpo, rev_preds_s, ipdom)

    # CDG-Kanten: ctrl_node (x in PDF[y]) -> dependent_node (y)
    cdg_succs: Dict[int, Set[int]] = {n: set() for n in nodes}
    cdg_preds: Dict[int, Set[int]] = {n: set() for n in nodes}
    edges: List[Tuple[int, int]] = []
    for y in sorted(nodes):
        for x in pdf.get(y, []):
            if x != VIRTUAL_EXIT and x in node_set:
                cdg_succs[x].add(y)
                cdg_preds[y].add(x)
                edges.append((x, y))
    edges.sort()

    cdg_succs_l = {n: sorted(cdg_succs[n]) for n in sorted(nodes)}
    cdg_preds_l = {n: sorted(cdg_preds[n]) for n in sorted(nodes)}
    roots = sorted(n for n in nodes if not cdg_preds_l[n])
    fan_out = {n: len(cdg_succs_l[n]) for n in sorted(nodes)}
    max_fo_node = max(sorted(nodes), key=lambda n: (fan_out[n], -n)) if nodes else 0
    max_fo = fan_out.get(max_fo_node, 0)

    # SCC-kondensierte CDG-Kontrolltiefe (laengster azyklischer Pfad ab Root)
    depth = _longest_dag_depth(sorted(nodes), cdg_succs_l)
    max_depth = max(depth.values(), default=0)

    return {
        "ipdom": {str(n): ("VIRTUAL_EXIT" if p == VIRTUAL_EXIT else f"B{p}") for n, p in sorted(ipdom.items()) if n != VIRTUAL_EXIT},
        "pdf": {str(n): v for n, v in pdf.items() if n != VIRTUAL_EXIT},
        "cdg_edges": [{"src": u, "dst": v} for u, v in edges],
        "cdg_edge_count": len(edges),
        "cdg_self_edges": [{"src": u, "dst": v} for u, v in edges if u == v],
        "cdg_roots": roots,
        "cdg_succs": cdg_succs_l,
        "cdg_preds": cdg_preds_l,
        "max_cdg_fan_out": max_fo,
        "max_cdg_fan_out_block": max_fo_node,
        "top_fan_out_blocks": [
            {"block": n, "fan_out": fan_out[n]}
            for n in sorted(nodes, key=lambda x: (-fan_out[x], x))[:5]
            if fan_out[n] > 0
        ],
        "max_cdg_depth": max_depth,
        "cdg_depths": {str(n): depth[n] for n in sorted(nodes)},
    }


def _longest_dag_depth(nodes: List[int], adj: Dict[int, List[int]]) -> Dict[int, int]:
    """Berechnet maximale Kontrolltiefe auf dem SCC-kondensierten CDG-DAG (Blatt=0)."""
    idx_c = [0]
    indices: Dict[int, int] = {}
    low: Dict[int, int] = {}
    st: List[int] = []
    on_st: Set[int] = set()
    sccs: List[List[int]] = []

    def sc(v: int) -> None:
        indices[v] = idx_c[0]
        low[v] = idx_c[0]
        idx_c[0] += 1
        st.append(v)
        on_st.add(v)
        for w in adj.get(v, []):
            if w not in indices:
                sc(w)
                low[v] = min(low[v], low[w])
            elif w in on_st:
                low[v] = min(low[v], indices[w])
        if low[v] == indices[v]:
            comp: List[int] = []
            while True:
                w = st.pop()
                on_st.remove(w)
                comp.append(w)
                if w == v:
                    break
            sccs.append(comp)

    for n in nodes:
        if n not in indices:
            sc(n)

    node_scc = {n: cid for cid, comp in enumerate(sccs) for n in comp}
    dag: Dict[int, Set[int]] = {cid: set() for cid in range(len(sccs))}
    for u in nodes:
        cu = node_scc[u]
        for v in adj.get(u, []):
            cv = node_scc[v]
            if cu != cv:
                dag[cu].add(cv)

    memo: Dict[int, int] = {}

    def d(cid: int) -> int:
        if cid in memo:
            return memo[cid]
        if not dag[cid]:
            memo[cid] = 0
            return 0
        val = 1 + max(d(nx) for nx in dag[cid])
        memo[cid] = val
        return val

    return {n: d(node_scc[n]) for n in nodes}


def _block_def_use(b_insns: List[dict], include_frame_regs: bool) -> Tuple[Set[str], Set[str]]:
    """Liefert (defs, ue_uses) eines Basic Blocks inkl. einfacher rsp/rbp-Stack-Slots."""
    skip_regs = set() if include_frame_regs else {"rsp", "rbp"}
    defs: Set[str] = set()
    ue_uses: Set[str] = set()

    for ins in b_insns:
        mn = ins["mnemonic"].lower()
        ops_str = ins["operands"]
        if mn in pe_cfg.NOP_OPS:
            continue
        r_defs, r_uses = pe_cfg.analyze_insn_reg_effects(mn, ops_str)
        r_defs = {r for r in r_defs if r not in skip_regs}
        r_uses = {r for r in r_uses if r not in skip_regs}

        # Einfache Frame-Stack-Slots (z.B. 0xc8(%rsp), -0x10(%rbp)) fuer CFF-Spills
        s_defs: Set[str] = set()
        s_uses: Set[str] = set()
        ops = pe_cfg.split_operands(ops_str)
        if mn not in {"lea", "leaq", "leal"} and len(ops) == 2:
            sm = FRAME_SLOT_RE.match(ops[0])
            dm = FRAME_SLOT_RE.match(ops[1])
            if sm:
                disp = int(sm.group(1), 0) if sm.group(1) else 0
                s_uses.add(f"slot:{sm.group(2)}:{disp:#x}")
            if dm:
                disp = int(dm.group(1), 0) if dm.group(1) else 0
                key = f"slot:{dm.group(2)}:{disp:#x}"
                if mn in pe_cfg.USE_ONLY_2OP:
                    s_uses.add(key)
                elif mn in pe_cfg.DEF_ONLY_2OP:
                    s_defs.add(key)
                else:
                    s_uses.add(key)
                    s_defs.add(key)

        for v in r_uses | s_uses:
            if v not in defs:
                ue_uses.add(v)
        defs |= r_defs | s_defs
    return defs, ue_uses


def _static_backward_slice(
    target: int,
    nodes: List[int],
    succs: Dict[int, List[int]],
    preds: Dict[int, List[int]],
    cdg_preds: Dict[int, List[int]],
    block_insns: Dict[int, List[dict]],
    is_ret_map: Dict[int, bool],
    include_frame_regs: bool,
) -> dict:
    """Block-basiertes statisches rueckwaertiges Programm-Slice (CDG + Reaching-Defs)."""
    b_defs: Dict[int, Set[str]] = {}
    b_ue: Dict[int, Set[str]] = {}
    all_defs_of: Dict[str, Set[int]] = defaultdict(set)
    for n in nodes:
        d, u = _block_def_use(block_insns[n], include_frame_regs=include_frame_regs)
        b_defs[n] = d
        b_ue[n] = u
        for v in d:
            all_defs_of[v].add(n)

    # Vorwaerts Reaching Definitions: RD_in/RD_out als {(var, block_id)}
    rd_in: Dict[int, Set[Tuple[str, int]]] = {n: set() for n in nodes}
    rd_out: Dict[int, Set[Tuple[str, int]]] = {n: {(v, n) for v in b_defs[n]} for n in nodes}
    changed = True
    while changed:
        changed = False
        for n in nodes:
            new_in: Set[Tuple[str, int]] = set()
            for p in preds.get(n, []):
                new_in |= rd_out[p]
            if new_in != rd_in[n]:
                rd_in[n] = new_in
            killed = b_defs[n]
            new_out = {(v, db) for (v, db) in rd_in[n] if v not in killed} | {(v, n) for v in killed}
            if new_out != rd_out[n]:
                rd_out[n] = new_out
                changed = True

    # Rueckwaerts-Worklist ab target
    slice_set: Set[int] = {target}
    ctrl_added: Set[int] = set()
    data_added: Set[int] = set()
    needed: Dict[int, Set[str]] = defaultdict(set)

    seed_vars = set(b_ue[target])
    if is_ret_map.get(target):
        if "rax" not in b_defs[target]:
            seed_vars.add("rax")
        # Wenn Block xmm0 nutzt/zurueckgibt
        if any("xmm0" in ins["operands"] for ins in block_insns[target]) and "xmm0" not in b_defs[target]:
            seed_vars.add("xmm0")
    needed[target] |= seed_vars
    work: List[int] = [target]
    seen_state: Set[Tuple[int, str]] = {(target, v) for v in seed_vars}
    ctrl_expanded: Set[int] = set()

    while work:
        b = work.pop(0)
        # 1. Control-Dependence-Abschluss
        if b not in ctrl_expanded:
            ctrl_expanded.add(b)
            for cp in cdg_preds.get(b, []):
                if cp not in slice_set:
                    slice_set.add(cp)
                    ctrl_added.add(cp)
                    work.append(cp)
                for v in b_ue[cp]:
                    if (cp, v) not in seen_state:
                        seen_state.add((cp, v))
                        needed[cp].add(v)
                        if cp not in work:
                            work.append(cp)

        # 2. Data-Dependence-Abschluss (Reaching Definitions)
        for v in list(needed[b]):
            for rv, db in rd_in[b]:
                if rv == v:
                    if db not in slice_set:
                        slice_set.add(db)
                        data_added.add(db)
                        work.append(db)
                    for uv in b_ue[db]:
                        if (db, uv) not in seen_state:
                            seen_state.add((db, uv))
                            needed[db].add(uv)
                            if db not in work:
                                work.append(db)

    slice_sorted = sorted(slice_set)
    excl = sorted(set(nodes) - slice_set)
    return {
        "target_block": target,
        "include_frame_regs": include_frame_regs,
        "seed_vars": sorted(seed_vars),
        "slice_blocks": slice_sorted,
        "slice_size": len(slice_sorted),
        "total_reachable_blocks": len(nodes),
        "slice_ratio": round(len(slice_sorted) / len(nodes), 4) if nodes else 0.0,
        "ctrl_contributed_blocks": sorted(ctrl_added),
        "data_contributed_blocks": sorted(data_added),
        "excluded_blocks": excl,
    }


def analyze_cdg_and_slice(
    dll_path: str,
    func_name: str,
    slice_block: Optional[int] = None,
    include_frame_regs: bool = False,
) -> dict:
    res = pe_cfg.analyze_function(dll_path, func_name)
    hoisted_added = _attach_hoisted_jt_edges_ext(dll_path, func_name, res)
    _resolved, insns = pe_cfg.disassemble_function(dll_path, func_name)
    addr_to_idx = {ins["addr"]: i for i, ins in enumerate(insns)}

    all_nodes = [b["id"] for b in res["blocks"]]
    succs_s: Dict[int, Set[int]] = defaultdict(set)
    preds_s: Dict[int, Set[int]] = defaultdict(set)
    for e in res["edges"]:
        succs_s[e["src"]].add(e["dst"])
        preds_s[e["dst"]].add(e["src"])
    succs_all = {n: sorted(succs_s[n]) for n in all_nodes}
    preds_all = {n: sorted(preds_s[n]) for n in all_nodes}

    _idom, rpo = dom_mod.chk_dominators(0, succs_all, preds_all)
    nodes = sorted(rpo)
    node_set = set(nodes)
    succs = {n: [v for v in succs_all[n] if v in node_set] for n in nodes}
    preds = {n: [u for u in preds_all[n] if u in node_set] for n in nodes}

    b_by_id = {b["id"]: b for b in res["blocks"]}
    block_insns = {
        n: insns[addr_to_idx[int(b_by_id[n]["start"], 16)] : addr_to_idx[int(b_by_id[n]["end"], 16)] + 1]
        for n in nodes
    }
    is_ret_map = {n: bool(b_by_id[n]["is_ret"]) for n in nodes}
    exit_candidates = sorted(n for n in nodes if is_ret_map[n] or not succs[n])

    cdg = compute_cdg(nodes, succs, exit_candidates)

    if slice_block is None:
        ret_blocks = [n for n in nodes if is_ret_map[n]]
        target = ret_blocks[0] if ret_blocks else (exit_candidates[0] if exit_candidates else 0)
    else:
        if slice_block not in node_set:
            raise ValueError(f"slice-block B{slice_block} ist nicht erreichbar in {func_name}")
        target = slice_block

    sl = _static_backward_slice(
        target,
        nodes,
        succs,
        preds,
        cdg["cdg_preds"],
        block_insns,
        is_ret_map,
        include_frame_regs=include_frame_regs,
    )

    return {
        "dll": str(Path(dll_path).name),
        "function": res["function"],
        "start_addr": res["start_addr"],
        "end_addr": res["end_addr"],
        "total_blocks": len(all_nodes),
        "reachable_blocks": len(nodes),
        "hoisted_jt_edges_added": hoisted_added,
        "exit_candidates": exit_candidates,
        **cdg,
        "slice": sl,
    }


def render_mermaid(rep: dict) -> str:
    lines = ["flowchart TD"]
    lines.append('    ENTRY(["VIRTUAL_ENTRY"])')
    slice_set = set(rep["slice"]["slice_blocks"])
    tgt = rep["slice"]["target_block"]
    max_fo_b = rep["max_cdg_fan_out_block"] if rep["max_cdg_fan_out"] > 0 else None

    for n in sorted(int(k) for k in rep["cdg_depths"]):
        tags = []
        if n == tgt:
            tags.append("TARGET")
        elif n in slice_set:
            tags.append("SLICE")
        if n == max_fo_b:
            tags.append(f"FO={rep['max_cdg_fan_out']}")
        tag_s = f" [{', '.join(tags)}]" if tags else ""
        lines.append(f'    B{n}["B{n}{tag_s}"]')

    for r in rep["cdg_roots"]:
        lines.append(f"    ENTRY --> B{r}")
    for e in rep["cdg_edges"]:
        if e["src"] == e["dst"]:
            lines.append(f"    B{e['src']} -.->|loop| B{e['dst']}")
        else:
            lines.append(f"    B{e['src']} --> B{e['dst']}")
    return "\n".join(lines)


def render_text(rep: dict) -> str:
    sl = rep["slice"]
    lines = [
        f"DLL: {rep['dll']} | Funktion: {rep['function']} ({rep['start_addr']}..{rep['end_addr']})",
        (
            f"CFG: {rep['reachable_blocks']}/{rep['total_blocks']} (hoisted_jt_added={rep['hoisted_jt_edges_added']}), "
            f"CDG: edges={rep['cdg_edge_count']} (self={len(rep['cdg_self_edges'])}), "
            f"max_fan_out={rep['max_cdg_fan_out']} (B{rep['max_cdg_fan_out_block']}), "
            f"max_depth={rep['max_cdg_depth']}, roots={[f'B{r}' for r in rep['cdg_roots']]}"
        ),
        (
            f"Static Slice @ B{sl['target_block']}: {sl['slice_size']}/{sl['total_reachable_blocks']} "
            f"({sl['slice_ratio']*100:.1f}%), seed={sl['seed_vars']}, excluded={[f'B{x}' for x in sl['excluded_blocks']]}"
        ),
    ]
    if rep["top_fan_out_blocks"]:
        lines.append(f"Top CDG Fan-out: {rep['top_fan_out_blocks']}")
    return "\n".join(lines)


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="CDG (PostDom-Frontiers) & Statisches Backward-Slicing")
    ap.add_argument("--dll", required=True, help="Pfad zur eigenen ungeschuetzten Windows-x64-DLL")
    ap.add_argument("--func", required=True, help="Funktionsname")
    ap.add_argument("--slice-block", type=int, help="Zielblock-ID fuer statisches Backward-Slice")
    ap.add_argument("--include-frame-regs", action="store_true", help="rsp/rbp in Def-Use einbeziehen")
    ap.add_argument("--mermaid", action="store_true", help="Mermaid-CDG-Ausgabe")
    ap.add_argument("--json", action="store_true", help="JSON-Ausgabe")
    args = ap.parse_args(argv)

    rep = analyze_cdg_and_slice(
        args.dll,
        args.func,
        slice_block=args.slice_block,
        include_frame_regs=args.include_frame_regs,
    )
    if args.json:
        print(json.dumps(rep, indent=2, ensure_ascii=False))
    elif args.mermaid:
        print(render_mermaid(rep))
    else:
        print(render_text(rep))
    return 0


if __name__ == "__main__":
    sys.exit(main())
