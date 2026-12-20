#!/usr/bin/env python3
"""Automatisierter CFF-Dispatcher- & Opaque-Predicate-Analyzer (re_lab).

Nutzt ausschliesslich Python-3-Stdlib und importiert re_lab/pe_disasm_cfg.py.
Analysiert nur EIGENE ungeschuetzte Windows-x64-DLLs (kein VMProtect-Disassembly).
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
import sys
from collections import defaultdict, deque
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple

HERE = Path(__file__).resolve().parent


def _load_pe_cfg():
    spec = importlib.util.spec_from_file_location("pe_disasm_cfg", str(HERE / "pe_disasm_cfg.py"))
    if spec is None or spec.loader is None:
        raise RuntimeError("Kann pe_disasm_cfg.py nicht laden")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


pe_cfg = _load_pe_cfg()

MASK32 = 0xFFFFFFFF
IMM_RE = re.compile(r"^\$(-?(?:0x[0-9a-fA-F]+|[0-9]+))$")
LEA_DISP_RE = re.compile(r"^(-?(?:0x[0-9a-fA-F]+|[0-9]+))?\((?:%([a-z0-9]+))?(?:,%([a-z0-9]+)(?:,([1248]))?)?\)$")
MOV_REG_RE = re.compile(r"^%([a-z0-9]+)$")


def _parse_imm(tok: str) -> Optional[int]:
    m = IMM_RE.match(tok.strip())
    if not m:
        return None
    return int(m.group(1), 0) & MASK32


def _same_loc(a: str, b: str) -> bool:
    return a.strip().lower() == b.strip().lower()


def _is_reg(tok: str) -> bool:
    return bool(MOV_REG_RE.match(tok.strip()))


def recover_hoisted_jump_tables(
    dll_path: str,
    func_name: str,
) -> Tuple[dict, List[dict], Dict[int, dict], List[dict]]:
    """Erweitert pe_disasm_cfg um loop-invariant gehoistete RIP-relative Jump-Tables."""
    pe = pe_cfg.PeImageInfo(dll_path)
    _resolved, insns = pe_cfg.disassemble_function(dll_path, func_name)
    base_res = pe_cfg.analyze_function(dll_path, func_name)

    func_start = insns[0]["addr"]
    func_end = insns[-1]["addr"]
    func_addrs = {ins["addr"] for ins in insns}
    addr_to_idx = {ins["addr"]: i for i, ins in enumerate(insns)}

    # Basis-Blocks + Instruktionen pro Block rekonstruieren
    block_insns: Dict[int, List[dict]] = {}
    addr_to_bb: Dict[int, int] = {}
    for b in base_res["blocks"]:
        s_i = addr_to_idx[int(b["start"], 16)]
        e_i = addr_to_idx[int(b["end"], 16)]
        bl = insns[s_i : e_i + 1]
        block_insns[b["id"]] = bl
        for ins in bl:
            addr_to_bb[ins["addr"]] = b["id"]

    # Gehoistete lea table(%rip), %base sammeln (alle eindeutigen Zuweisungen im Prolog/Funktion)
    rip_tbl_defs: Dict[str, List[Tuple[int, int]]] = defaultdict(list)
    reg_writes: Dict[str, int] = defaultdict(int)
    for ins in insns:
        mn = ins["mnemonic"]
        ops = pe_cfg.split_operands(ins["operands"])
        if mn in {"lea", "leaq"} and len(ops) == 2:
            lm = pe_cfg.RIP_LEA_RE.match(ins["operands"])
            if lm and ins["comment_addr"] is not None:
                reg = pe_cfg.norm_reg(lm.group(1))
                if reg:
                    rip_tbl_defs[reg].append((ins["addr"], ins["comment_addr"]))
                    reg_writes[reg] += 1
                    continue
        d_regs, _u_regs = pe_cfg.analyze_insn_reg_effects(mn, ins["operands"])
        for dr in d_regs:
            reg_writes[dr] += 1

    # Bereits von pe_disasm_cfg erkannte Tabellen uebernehmen
    existing_jmps = {int(jt["jmp_addr"], 16) for jt in base_res["jump_tables"]}
    all_jts: List[dict] = list(base_res["jump_tables"])
    recovered_new_edges: List[dict] = []

    for i, ins in enumerate(insns):
        if ins["mnemonic"] not in pe_cfg.UNCOND_JMP:
            continue
        jm = pe_cfg.JMP_IND_RE.match(ins["operands"])
        if not jm or ins["addr"] in existing_jmps:
            continue
        target_reg = pe_cfg.norm_reg(jm.group(1))
        if not target_reg:
            continue

        # Suche add %base, %target und movslq (%base, %idx, 4), %target kurz davor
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

        # Pruefe gehoistete Definition (genau 1 lea (%rip) -> %base vor diesem jmp, z. B. im Prolog)
        defs = [d for d in rip_tbl_defs.get(base_reg, []) if d[0] < ins["addr"]]
        if not defs:
            continue
        lea_addr, table_va = defs[-1]
        # Stelle sicher, dass %base zwischen lea_addr und ins["addr"] nicht ueberschrieben wurde
        clobbered = False
        for k in range(addr_to_idx[lea_addr] + 1, i):
            d_regs, _ = pe_cfg.analyze_insn_reg_effects(insns[k]["mnemonic"], insns[k]["operands"])
            if base_reg in d_regs:
                clobbered = True
                break
        if clobbered:
            continue

        # Schranke aus cmp $bound, %idx im selben oder vorangehenden Block
        max_entries = 256
        for k in range(mov_idx - 1, max(-1, mov_idx - 10), -1):
            p = insns[k]
            if p["mnemonic"] in {"cmp", "cmpb", "cmpl", "cmpq"}:
                cops = pe_cfg.split_operands(p["operands"])
                if len(cops) == 2 and cops[0].startswith("$"):
                    if idx_reg in pe_cfg.regs_in_text(cops[1]):
                        bval = _parse_imm(cops[0])
                        if bval is not None and 0 <= bval < 256:
                            max_entries = bval + 1
                            break

        entries: List[int] = []
        for slot in range(max_entries):
            rel = pe.read_i32_va(table_va + slot * 4)
            if rel is None:
                break
            tgt = table_va + rel
            if not (func_start <= tgt <= func_end) or tgt not in func_addrs:
                break
            entries.append(tgt)

        if entries:
            unique_targets = sorted(set(entries), key=lambda a: addr_to_idx[a])
            src_bb = addr_to_bb[ins["addr"]]
            slot_to_bb = {slot: addr_to_bb[t] for slot, t in enumerate(entries)}
            jt_info = {
                "jmp_addr": f"0x{ins['addr']:x}",
                "table_va": f"0x{table_va:x}",
                "index_reg": idx_reg,
                "base_reg": base_reg,
                "base_lea_addr": f"0x{lea_addr:x}",
                "hoisted": True,
                "num_entries": len(entries),
                "unique_targets": len(unique_targets),
                "targets": [f"0x{t:x}" for t in unique_targets],
                "slot_to_bb": slot_to_bb,
            }
            all_jts.append(jt_info)
            for tgt in unique_targets:
                dst_bb = addr_to_bb[tgt]
                recovered_new_edges.append(
                    {"src": src_bb, "dst": dst_bb, "kind": "indirect_jmp", "is_back_edge": False, "hoisted": True}
                )

    # Kanten, Dominatoren & Loops bei neu aufgeloesten Tabellen aktualisieren
    edges = [dict(e) for e in base_res["edges"]]
    seen_edges = {(e["src"], e["dst"], e["kind"]) for e in edges}
    for ne in recovered_new_edges:
        key = (ne["src"], ne["dst"], ne["kind"])
        if key not in seen_edges:
            seen_edges.add(key)
            edges.append(ne)

    if recovered_new_edges:
        node_ids = [b["id"] for b in base_res["blocks"]]
        preds: Dict[int, Set[int]] = defaultdict(set)
        succs: Dict[int, Set[int]] = defaultdict(set)
        for e in edges:
            preds[e["dst"]].add(e["src"])
            succs[e["src"]].add(e["dst"])
        dom = pe_cfg.compute_dominators(0, node_ids, preds)
        back_edges = []
        loop_map: Dict[int, dict] = {}
        for e in edges:
            u, v = e["src"], e["dst"]
            if u in dom and v in dom[u]:
                e["is_back_edge"] = True
                back_edges.append({"src": u, "dst": v, "kind": e["kind"]})
                body = pe_cfg.natural_loop_nodes(v, u, preds)
                if v not in loop_map:
                    loop_map[v] = {
                        "header": v,
                        "header_addr": base_res["blocks"][v]["start"],
                        "back_edge_tails": [],
                        "body_blocks": set(),
                    }
                loop_map[v]["back_edge_tails"].append(u)
                loop_map[v]["body_blocks"] |= body
            else:
                e["is_back_edge"] = False

        base_res["edges"] = edges
        base_res["back_edges"] = back_edges
        base_res["loops"] = [
            {
                "header": info["header"],
                "header_addr": info["header_addr"],
                "back_edge_tails": sorted(set(info["back_edge_tails"])),
                "body_blocks": sorted(info["body_blocks"]),
            }
            for _h, info in sorted(loop_map.items())
        ]
        for b in base_res["blocks"]:
            bid = b["id"]
            b["preds"] = sorted(preds[bid])
            b["succs"] = sorted(succs[bid])
            b["is_loop_header"] = bid in loop_map

    # Auch fuer bereits erkannte Tabellen (z. B. vm_exec) slot_to_bb ergaenzen
    for jt in all_jts:
        if "slot_to_bb" not in jt:
            tva = int(jt["table_va"], 16)
            slot_to_bb = {}
            for slot in range(jt["num_entries"]):
                rel = pe.read_i32_va(tva + slot * 4)
                if rel is None:
                    break
                tgt = tva + rel
                if tgt in addr_to_bb:
                    slot_to_bb[slot] = addr_to_bb[tgt]
            jt["slot_to_bb"] = slot_to_bb

    unique_pairs = {(e["src"], e["dst"]) for e in base_res["edges"]}
    n_b = len(base_res["blocks"])
    recovered_metrics = {
        "insns": base_res["metrics"]["insns"],
        "blocks": n_b,
        "edges": len(base_res["edges"]),
        "unique_edges": len(unique_pairs),
        "cc": len(unique_pairs) - n_b + 2,
        "loops": len(base_res["loops"]),
        "back_edges": len(base_res["back_edges"]),
        "indirect_jmps": base_res["metrics"]["indirect_jmps"],
        "jump_tables_base": base_res["metrics"]["jump_tables"],
        "jump_tables_recovered": len(all_jts),
        "hoisted_jump_tables_recovered": sum(1 for jt in all_jts if jt.get("hoisted")),
    }
    base_res["recovered_metrics"] = recovered_metrics
    return base_res, insns, block_insns, all_jts


def _follow_spill(insns: List[dict], idx: int, reg: str) -> Tuple[int, str, str]:
    """Folgt optionalem `mov %reg, slot; mov slot, %reg2` nach Berechnung."""
    cur_reg = reg
    slot = ""
    j = idx
    if j + 2 < len(insns):
        a = insns[j + 1]
        b = insns[j + 2]
        aops = pe_cfg.split_operands(a["operands"])
        bops = pe_cfg.split_operands(b["operands"])
        if (
            a["mnemonic"] in {"mov", "movl"}
            and b["mnemonic"] in {"mov", "movl"}
            and len(aops) == 2
            and len(bops) == 2
            and pe_cfg.norm_reg(aops[0].lstrip("%")) == cur_reg
            and _is_reg(aops[0])
            and "(" in aops[1]
            and _same_loc(aops[1], bops[0])
            and _is_reg(bops[1])
        ):
            slot = aops[1]
            cur_reg = pe_cfg.norm_reg(bops[1].lstrip("%")) or cur_reg
            j += 2
    return j, cur_reg, slot


def detect_opaque_patterns(
    block_insns: Dict[int, List[dict]],
) -> Tuple[List[dict], List[dict]]:
    """Erkennt opake Praedikate (Branch-/State-Wahl) und opake Null-Identitaeten."""
    predicates: List[dict] = []
    zeros: List[dict] = []

    for bid in sorted(block_insns):
        ins = block_insns[bid]
        n = len(ins)
        i = 0
        while i < n:
            matched = False
            # 1) OPQ_EVEN_PROD: mov S, r; add $1, r; imul S, r [spill] and $1, r2
            if i + 3 < n:
                o0 = pe_cfg.split_operands(ins[i]["operands"])
                o1 = pe_cfg.split_operands(ins[i + 1]["operands"])
                o2 = pe_cfg.split_operands(ins[i + 2]["operands"])
                if (
                    ins[i]["mnemonic"] in {"mov", "movl"}
                    and len(o0) == 2
                    and _is_reg(o0[1])
                    and ins[i + 1]["mnemonic"] in {"add", "addl"}
                    and len(o1) == 2
                    and _parse_imm(o1[0]) == 1
                    and _same_loc(o1[1], o0[1])
                    and ins[i + 2]["mnemonic"] in {"imul", "imull"}
                    and len(o2) == 2
                    and _same_loc(o2[0], o0[0])
                    and _same_loc(o2[1], o0[1])
                ):
                    r0 = pe_cfg.norm_reg(o0[1].lstrip("%")) or ""
                    j, r_and, _ = _follow_spill(ins, i + 2, r0)
                    if j + 1 < n and ins[j + 1]["mnemonic"] in {"and", "andl"}:
                        oa = pe_cfg.split_operands(ins[j + 1]["operands"])
                        if len(oa) == 2 and _parse_imm(oa[0]) == 1 and pe_cfg.norm_reg(oa[1].lstrip("%")) == r_and:
                            predicates.append(
                                {
                                    "block_id": bid,
                                    "block": f"B{bid}",
                                    "va": f"0x{ins[i]['addr']:x}",
                                    "end_va": f"0x{ins[j + 1]['addr']:x}",
                                    "start_idx": i,
                                    "end_idx": j + 1,
                                    "result_reg": r_and,
                                    "pattern": "OPQ_EVEN_PROD",
                                    "expression": "((x * (x + 1)) & 1) == 0",
                                    "always_value": True,
                                    "raw_bit_value": 0,
                                }
                            )
                            i = j + 2
                            matched = True
            if matched:
                continue

            # 2) OPQ_TAUT_OR_NOT: mov S, r; not r; or S, r [cmp $0xffffffff, r]
            if i + 2 < n:
                o0 = pe_cfg.split_operands(ins[i]["operands"])
                o1 = pe_cfg.split_operands(ins[i + 1]["operands"])
                o2 = pe_cfg.split_operands(ins[i + 2]["operands"])
                if (
                    ins[i]["mnemonic"] in {"mov", "movl"}
                    and len(o0) == 2
                    and _is_reg(o0[1])
                    and ins[i + 1]["mnemonic"] in {"not", "notl"}
                    and len(o1) == 1
                    and _same_loc(o1[0], o0[1])
                    and ins[i + 2]["mnemonic"] in {"or", "orl"}
                    and len(o2) == 2
                    and _same_loc(o2[0], o0[0])
                    and _same_loc(o2[1], o0[1])
                ):
                    r0 = pe_cfg.norm_reg(o0[1].lstrip("%")) or ""
                    end_idx = i + 2
                    if i + 3 < n and ins[i + 3]["mnemonic"] in {"cmp", "cmpl"}:
                        oc = pe_cfg.split_operands(ins[i + 3]["operands"])
                        if len(oc) == 2 and _parse_imm(oc[0]) == 0xFFFFFFFF and _same_loc(oc[1], o0[1]):
                            end_idx = i + 3
                    predicates.append(
                        {
                            "block_id": bid,
                            "block": f"B{bid}",
                            "va": f"0x{ins[i]['addr']:x}",
                            "end_va": f"0x{ins[end_idx]['addr']:x}",
                            "start_idx": i,
                            "end_idx": end_idx,
                            "result_reg": r0,
                            "pattern": "OPQ_TAUT_OR_NOT",
                            "expression": "(y | ~y) == 0xffffffff",
                            "always_value": True,
                            "raw_bit_value": 1,
                        }
                    )
                    i = end_idx + 1
                    continue

            # 3) OPQ_SQ_MOD4_NE2: mov S, r; imul S, r [spill] and $3, r2 [cmp $2, r2]
            if i + 2 < n:
                o0 = pe_cfg.split_operands(ins[i]["operands"])
                o1 = pe_cfg.split_operands(ins[i + 1]["operands"])
                if (
                    ins[i]["mnemonic"] in {"mov", "movl"}
                    and len(o0) == 2
                    and _is_reg(o0[1])
                    and ins[i + 1]["mnemonic"] in {"imul", "imull"}
                    and len(o1) == 2
                    and _same_loc(o1[0], o0[0])
                    and _same_loc(o1[1], o0[1])
                ):
                    r0 = pe_cfg.norm_reg(o0[1].lstrip("%")) or ""
                    j, r_and, _ = _follow_spill(ins, i + 1, r0)
                    if j + 1 < n and ins[j + 1]["mnemonic"] in {"and", "andl"}:
                        oa = pe_cfg.split_operands(ins[j + 1]["operands"])
                        if len(oa) == 2 and _parse_imm(oa[0]) == 3 and pe_cfg.norm_reg(oa[1].lstrip("%")) == r_and:
                            end_idx = j + 1
                            if j + 2 < n and ins[j + 2]["mnemonic"] in {"cmp", "cmpl"}:
                                oc = pe_cfg.split_operands(ins[j + 2]["operands"])
                                if len(oc) == 2 and _parse_imm(oc[0]) == 2 and pe_cfg.norm_reg(oc[1].lstrip("%")) == r_and:
                                    end_idx = j + 2
                            predicates.append(
                                {
                                    "block_id": bid,
                                    "block": f"B{bid}",
                                    "va": f"0x{ins[i]['addr']:x}",
                                    "end_va": f"0x{ins[end_idx]['addr']:x}",
                                    "start_idx": i,
                                    "end_idx": end_idx,
                                    "result_reg": r_and,
                                    "pattern": "OPQ_SQ_MOD4_NE2",
                                    "expression": "((x * x) & 3) != 2",
                                    "always_value": True,
                                    "raw_bit_value": 0,  # (sq & 3) == 2 ist immer falsch
                                }
                            )
                            i = end_idx + 1
                            continue

            # 4) OPQ_ZERO_AND_NOT: mov S, r; not r; and S, r  -> immer 0
            if i + 2 < n:
                o0 = pe_cfg.split_operands(ins[i]["operands"])
                o1 = pe_cfg.split_operands(ins[i + 1]["operands"])
                o2 = pe_cfg.split_operands(ins[i + 2]["operands"])
                if (
                    ins[i]["mnemonic"] in {"mov", "movl"}
                    and len(o0) == 2
                    and _is_reg(o0[1])
                    and ins[i + 1]["mnemonic"] in {"not", "notl"}
                    and len(o1) == 1
                    and _same_loc(o1[0], o0[1])
                    and ins[i + 2]["mnemonic"] in {"and", "andl"}
                    and len(o2) == 2
                    and _same_loc(o2[0], o0[0])
                    and _same_loc(o2[1], o0[1])
                ):
                    zeros.append(
                        {
                            "block_id": bid,
                            "block": f"B{bid}",
                            "va": f"0x{ins[i]['addr']:x}",
                            "pattern": "OPQ_ZERO_AND_NOT",
                            "expression": "x & ~x == 0",
                        }
                    )
                    i += 3
                    continue

            # 5) OPQ_ZERO_ADD_NOT: mov S, r; not r; mov r, S2; mov S, r; add S2, r; add $1, r -> immer 0
            if i + 5 < n:
                o = [pe_cfg.split_operands(ins[i + k]["operands"]) for k in range(6)]
                m = [ins[i + k]["mnemonic"] for k in range(6)]
                if (
                    m[0] in {"mov", "movl"} and len(o[0]) == 2 and _is_reg(o[0][1])
                    and m[1] in {"not", "notl"} and len(o[1]) == 1 and _same_loc(o[1][0], o[0][1])
                    and m[2] in {"mov", "movl"} and len(o[2]) == 2 and _same_loc(o[2][0], o[0][1])
                    and m[3] in {"mov", "movl"} and len(o[3]) == 2 and _same_loc(o[3][0], o[0][0]) and _same_loc(o[3][1], o[0][1])
                    and m[4] in {"add", "addl"} and len(o[4]) == 2 and _same_loc(o[4][0], o[2][1]) and _same_loc(o[4][1], o[0][1])
                    and m[5] in {"add", "addl"} and len(o[5]) == 2 and _parse_imm(o[5][0]) == 1 and _same_loc(o[5][1], o[0][1])
                ):
                    zeros.append(
                        {
                            "block_id": bid,
                            "block": f"B{bid}",
                            "va": f"0x{ins[i]['addr']:x}",
                            "pattern": "OPQ_ZERO_ADD_NOT",
                            "expression": "(x + ~x) + 1 == 0",
                        }
                    )
                    i += 6
                    continue

            i += 1

    return predicates, zeros


def _eval_lea_expr(expr: str, regs: Dict[str, Optional[int]]) -> Optional[int]:
    m = LEA_DISP_RE.match(expr.strip())
    if not m:
        return None
    disp = int(m.group(1), 0) if m.group(1) else 0
    base_name = pe_cfg.norm_reg(m.group(2)) if m.group(2) else None
    idx_name = pe_cfg.norm_reg(m.group(3)) if m.group(3) else None
    scale = int(m.group(4)) if m.group(4) else 1
    val = disp
    if base_name:
        bv = regs.get(base_name)
        if bv is None:
            return None
        val += bv
    if idx_name:
        iv = regs.get(idx_name)
        if iv is None:
            return None
        val += iv * scale
    return val & MASK32


def eval_opaque_state_selector(
    bl: List[dict],
    pred: dict,
    invariant_consts: Optional[Dict[str, int]] = None,
) -> Optional[int]:
    """Wertet den kurzen Zweig-/Zustands-Selektor nach einem opaken Praedikat in %ecx aus."""
    regs: Dict[str, Optional[int]] = dict(invariant_consts) if invariant_consts else {}
    cf: Optional[int] = None
    zf: Optional[int] = None

    pat = pred["pattern"]
    start_idx = pred["start_idx"]
    end_idx = pred["end_idx"]
    r_res = pred["result_reg"]
    # Konstante mov $imm, %reg vor dem OPQ-Block (z. B. mov $7, %esi in GCC-Code) mitnehmen
    for k in range(0, start_idx):
        ins = bl[k]
        mn = ins["mnemonic"]
        ops = pe_cfg.split_operands(ins["operands"])
        if mn in {"mov", "movl"} and len(ops) == 2 and _is_reg(ops[1]):
            dr = pe_cfg.norm_reg(ops[1].lstrip("%"))
            if dr:
                imm = _parse_imm(ops[0])
                regs[dr] = imm
        else:
            d_regs, _ = pe_cfg.analyze_insn_reg_effects(mn, ins["operands"])
            for dr in d_regs:
                regs[dr] = None
    if pat == "OPQ_EVEN_PROD":
        # (x*(x+1)) & 1 == 0 -> Ergebnisregister enthaelt immer 0
        regs[r_res] = 0
    elif pat == "OPQ_TAUT_OR_NOT":
        regs[r_res] = 0xFFFFFFFF
        if bl[end_idx]["mnemonic"] in {"cmp", "cmpl"}:
            zf = 1
            cf = 0
    elif pat == "OPQ_SQ_MOD4_NE2":
        # ((x*x)&3) != 2 -> cmp $2 liefert ZF=0 (nie gleich 2)
        if bl[end_idx]["mnemonic"] in {"cmp", "cmpl"}:
            zf = 0
            cf = None

    for k in range(end_idx + 1, len(bl)):
        ins = bl[k]
        mn = ins["mnemonic"]
        ops = pe_cfg.split_operands(ins["operands"])
        if mn in pe_cfg.CALL_OPS:
            return regs.get("rcx")
        if mn in {"cmp", "cmpl"} and len(ops) == 2:
            imm = _parse_imm(ops[0])
            dst_r = pe_cfg.norm_reg(ops[1].lstrip("%")) if _is_reg(ops[1]) else None
            dv = regs.get(dst_r) if dst_r else None
            if imm is not None and dv is not None:
                zf = 1 if dv == imm else 0
                cf = 1 if dv < imm else 0
        elif mn in {"sbb", "sbbl"} and len(ops) == 2 and _same_loc(ops[0], ops[1]) and _is_reg(ops[0]):
            dr = pe_cfg.norm_reg(ops[0].lstrip("%"))
            if dr and cf is not None:
                regs[dr] = MASK32 if cf else 0
                zf = 1 if regs[dr] == 0 else 0
        elif mn == "sete" and len(ops) == 1 and _is_reg(ops[0]):
            dr = pe_cfg.norm_reg(ops[0].lstrip("%"))
            if dr and zf is not None:
                regs[dr] = 1 if zf else 0
        elif mn == "setne" and len(ops) == 1 and _is_reg(ops[0]):
            dr = pe_cfg.norm_reg(ops[0].lstrip("%"))
            if dr and zf is not None:
                regs[dr] = 0 if zf else 1
        elif mn in {"movzbl", "movzb", "movzwl"} and len(ops) == 2 and _is_reg(ops[0]) and _is_reg(ops[1]):
            sr = pe_cfg.norm_reg(ops[0].lstrip("%"))
            dr = pe_cfg.norm_reg(ops[1].lstrip("%"))
            if sr and dr:
                v = regs.get(sr)
                regs[dr] = (v & 0xFF) if v is not None else None
        elif mn in {"mov", "movl"} and len(ops) == 2 and _is_reg(ops[1]):
            dr = pe_cfg.norm_reg(ops[1].lstrip("%"))
            if not dr:
                continue
            imm = _parse_imm(ops[0])
            if imm is not None:
                regs[dr] = imm
            elif _is_reg(ops[0]):
                sr = pe_cfg.norm_reg(ops[0].lstrip("%"))
                regs[dr] = regs.get(sr) if sr else None
            else:
                regs[dr] = None
        elif mn in {"cmove", "cmovz"} and len(ops) == 2 and _is_reg(ops[0]) and _is_reg(ops[1]):
            sr = pe_cfg.norm_reg(ops[0].lstrip("%"))
            dr = pe_cfg.norm_reg(ops[1].lstrip("%"))
            if sr and dr and zf is not None:
                if zf == 1:
                    regs[dr] = regs.get(sr)
        elif mn in {"cmovne", "cmovnz"} and len(ops) == 2 and _is_reg(ops[0]) and _is_reg(ops[1]):
            sr = pe_cfg.norm_reg(ops[0].lstrip("%"))
            dr = pe_cfg.norm_reg(ops[1].lstrip("%"))
            if sr and dr and zf is not None:
                if zf == 0:
                    regs[dr] = regs.get(sr)
        elif mn in {"and", "andl"} and len(ops) == 2 and _is_reg(ops[1]):
            dr = pe_cfg.norm_reg(ops[1].lstrip("%"))
            imm = _parse_imm(ops[0])
            dv = regs.get(dr) if dr else None
            if dr and imm is not None and dv is not None:
                regs[dr] = (dv & imm) & MASK32
                zf = 1 if regs[dr] == 0 else 0
                cf = 0
        elif mn in {"add", "addl"} and len(ops) == 2 and _is_reg(ops[1]):
            dr = pe_cfg.norm_reg(ops[1].lstrip("%"))
            imm = _parse_imm(ops[0])
            dv = regs.get(dr) if dr else None
            if dr and imm is not None and dv is not None:
                regs[dr] = (dv + imm) & MASK32
                zf = 1 if regs[dr] == 0 else 0
                cf = 1 if (dv + imm) > MASK32 else 0
        elif mn in {"sub", "subl"} and len(ops) == 2 and _is_reg(ops[1]):
            dr = pe_cfg.norm_reg(ops[1].lstrip("%"))
            if dr:
                dv = regs.get(dr)
                sv = _parse_imm(ops[0])
                if sv is None and _is_reg(ops[0]):
                    sr = pe_cfg.norm_reg(ops[0].lstrip("%"))
                    sv = regs.get(sr) if sr else None
                if dv is not None and sv is not None:
                    regs[dr] = (dv - sv) & MASK32
        elif mn in {"lea", "leaq", "leal"} and len(ops) == 2 and _is_reg(ops[1]):
            dr = pe_cfg.norm_reg(ops[1].lstrip("%"))
            if dr:
                regs[dr] = _eval_lea_expr(ops[0], regs)
        else:
            # Unbekannte Schreib-Instruktion invalidiert nur ihr Zielregister
            d_regs, _ = pe_cfg.analyze_insn_reg_effects(mn, ins["operands"])
            for dr in d_regs:
                regs[dr] = None
    return regs.get("rcx")


def _detect_direct_state_call(bl: List[dict]) -> Optional[int]:
    """Liest konstantes `mov $STATE, %ecx; call ...` falls kein opakes Praedikat vorliegt."""
    for k, ins in enumerate(bl):
        if ins["mnemonic"] in pe_cfg.CALL_OPS:
            for p in range(k - 1, max(-1, k - 5), -1):
                pm = bl[p]["mnemonic"]
                pops = pe_cfg.split_operands(bl[p]["operands"])
                if pm in {"mov", "movl"} and len(pops) == 2 and pe_cfg.norm_reg(pops[1].lstrip("%")) == "rcx":
                    return _parse_imm(pops[0])
    return None


def _detect_running_zero_store(bl: List[dict]) -> bool:
    """Erkennt `movl $0, offset(%rsp)` bzw. Setzen eines Loop-Exit-Flags."""
    for ins in bl:
        if ins["mnemonic"] in {"movl", "mov"}:
            ops = pe_cfg.split_operands(ins["operands"])
            if len(ops) == 2 and _parse_imm(ops[0]) == 0 and "(" in ops[1]:
                return True
    return False


def _detect_initial_state_in_prologue(prologue_blocks: List[int], block_insns: Dict[int, List[dict]]) -> Optional[int]:
    """Findet konstanten Initialzustand `mov $N, %ecx` vor dem letzten Call im Prolog."""
    for bid in reversed(prologue_blocks):
        val = _detect_direct_state_call(block_insns[bid])
        if val is not None:
            return val
    return None


def detect_cff_dispatchers(
    res: dict,
    block_insns: Dict[int, List[dict]],
    jump_tables: List[dict],
) -> List[dict]:
    """Erkennt CFF-/VM-Dispatcher-Schleifen rein struktur- und graphbasiert."""
    blocks = res["blocks"]
    b_by_id = {b["id"]: b for b in blocks}
    edges = res["edges"]
    jt_by_jmp = {int(jt["jmp_addr"], 16): jt for jt in jump_tables}

    dispatchers: List[dict] = []
    for lp in res["loops"]:
        header = lp["header"]
        body: Set[int] = set(lp["body_blocks"])
        if len(body) < 4:
            continue
        tails: Set[int] = set(lp["back_edge_tails"])

        # Finde indirekte Jump-Sites (mit aufgeloesten Jump-Tables) im Loop-Koerper
        loop_ind_blocks: List[Tuple[int, Optional[dict]]] = []
        for bid in sorted(body):
            last = block_insns[bid][-1]
            if last["mnemonic"] in pe_cfg.UNCOND_JMP and last["operands"].startswith("*"):
                jt = jt_by_jmp.get(last["addr"])
                loop_ind_blocks.append((bid, jt))

        if not loop_ind_blocks:
            continue

        # Primaerer Dispatcher-Switch = groesste Jump-Table im Loop
        loop_ind_blocks.sort(key=lambda pair: (pair[1]["unique_targets"] if pair[1] else 0), reverse=True)
        disp_bid, main_jt = loop_ind_blocks[0]
        fan_out = main_jt["unique_targets"] if main_jt else 0
        if fan_out < 3:
            continue

        # Pruefe Hub-/Stern-Struktur: mindestens 2 Loop-interne Vorgaenger am Latch oder Header
        hub_candidates = sorted(tails | {header}, key=lambda bid: len([p for p in b_by_id[bid]["preds"] if p in body]), reverse=True)
        latch = hub_candidates[0]
        in_deg_latch = len([p for p in b_by_id[latch]["preds"] if p in body])
        if in_deg_latch < 2:
            continue

        # Optionale Bounds-Check- und Default-Exit-Bloecke identifizieren
        disp_blocks: Set[int] = {header, latch, disp_bid}
        default_block: Optional[int] = None
        for p in b_by_id[disp_bid]["preds"]:
            if p in body and b_by_id[p]["term"].startswith(("ja ", "jbe ", "jg ", "jle ")):
                disp_blocks.add(p)
                for s in b_by_id[p]["succs"]:
                    if s != disp_bid and s in body:
                        default_block = s
        # Falls Header -> Bounds-Check -> Dispatch existiert, auch Zwischenglieder markieren
        for bid in sorted(body):
            if bid in disp_blocks:
                continue
            if header in b_by_id[bid]["preds"] and any(s in disp_blocks for s in b_by_id[bid]["succs"]):
                if len(b_by_id[bid]["succs"]) <= 2 and block_insns[bid][-1]["mnemonic"] in pe_cfg.COND_JCC:
                    disp_blocks.add(bid)

        # Case-Einstiegsbloecke aus der primaeren Jump-Table
        slot_to_bb: Dict[int, int] = main_jt["slot_to_bb"] if main_jt else {}
        case_entry_blocks: Dict[int, int] = {}
        for slot, cbid in sorted(slot_to_bb.items()):
            case_entry_blocks[slot] = cbid

        # Loop-Exit-Ziele (Epilogue/Ret) ausserhalb des Loops
        exit_targets = sorted(
            {
                e["dst"]
                for e in edges
                if e["src"] in body and e["dst"] not in body
            }
        )
        # Epilog zuerst bestimmen, damit Early-Exit-Kanten (wie je B30) nicht in den Prolog rutschen
        epilogue: Set[int] = set()
        q = deque(exit_targets)
        while q:
            cur = q.popleft()
            if cur in epilogue or cur in body:
                continue
            epilogue.add(cur)
            for s in b_by_id[cur]["succs"]:
                if s not in body and s not in epilogue:
                    q.append(s)

        # Prolog = von Entry B0 erreichbar ohne Loop-Header, Epilog oder Ret zu betreten
        prologue: Set[int] = set()
        ret_set = set(res["ret_blocks"])
        q = deque([0])
        while q:
            cur = q.popleft()
            if cur in prologue or cur in body or cur in epilogue or cur in ret_set:
                continue
            prologue.add(cur)
            for s in b_by_id[cur]["succs"]:
                if s not in body and s not in prologue and s not in epilogue and s not in ret_set:
                    q.append(s)

        # Pruefe ob es sich um einen klassischen State-CFF-Dispatcher oder VM-Interpreter handelt
        # Indikator: CFF hat typischerweise einen dominierenden Latch/Header mit Ruecksprung aus
        # praktisch allen Cases und KEINE read_le32/opcode-fetch-Semantik (beide werden erkannt!)
        kind = "cff_or_vm_dispatcher"
        if any(c["target"].startswith("vm_opcode") for b in blocks for c in b["calls"]):
            kind = "vm_interpreter_dispatcher"
        elif any("mba_" in c["target"] for b in blocks for c in b["calls"]) or fan_out >= 3:
            kind = "cff_dispatcher"

        dispatchers.append(
            {
                "kind": kind,
                "header": header,
                "header_addr": b_by_id[header]["start"],
                "latch": latch,
                "latch_addr": b_by_id[latch]["start"],
                "latch_in_degree": in_deg_latch,
                "dispatch_block": disp_bid,
                "dispatch_addr": b_by_id[disp_bid]["start"],
                "table_va": main_jt["table_va"] if main_jt else None,
                "table_entries": main_jt["num_entries"] if main_jt else 0,
                "unique_case_targets": fan_out,
                "hoisted_table": bool(main_jt and main_jt.get("hoisted")),
                "secondary_indirect_jmps": [
                    {"block": bid, "table_va": jt["table_va"] if jt else None, "unique_targets": jt["unique_targets"] if jt else 0}
                    for bid, jt in loop_ind_blocks[1:]
                ],
                "dispatcher_blocks": sorted(disp_blocks),
                "default_block": default_block,
                "case_slot_to_block": {str(k): v for k, v in sorted(case_entry_blocks.items())},
                "loop_body_blocks": sorted(body),
                "prologue_blocks": sorted(prologue),
                "epilogue_blocks": sorted(epilogue),
                "exit_targets": exit_targets,
            }
        )

    return dispatchers


def classify_blocks(
    res: dict,
    dispatchers: List[dict],
    opaque_preds: List[dict],
) -> Dict[int, str]:
    """Klassifiziert jeden Block in prologue/dispatcher/opaque_check/case_block/epilogue/ret."""
    roles: Dict[int, str] = {}
    opq_blocks = {p["block_id"] for p in opaque_preds}
    ret_set = set(res["ret_blocks"])

    if not dispatchers:
        for b in res["blocks"]:
            bid = b["id"]
            if bid in ret_set:
                roles[bid] = "ret"
            elif bid in opq_blocks:
                roles[bid] = "opaque_check"
            elif bid == 0:
                roles[bid] = "prologue"
            else:
                roles[bid] = "code"
        return roles

    d = dispatchers[0]
    disp_set = set(d["dispatcher_blocks"])
    pro_set = set(d["prologue_blocks"])
    epi_set = set(d["epilogue_blocks"])
    body_set = set(d["loop_body_blocks"])

    for b in res["blocks"]:
        bid = b["id"]
        if bid in ret_set:
            roles[bid] = "ret"
        elif bid in disp_set:
            roles[bid] = "dispatcher"
        elif bid in pro_set:
            roles[bid] = "prologue"
        elif bid in epi_set:
            roles[bid] = "epilogue"
        elif bid in body_set:
            roles[bid] = "opaque_check" if bid in opq_blocks else "case_block"
        else:
            roles[bid] = "code"
    return roles


def unflatten_cff(
    res: dict,
    block_insns: Dict[int, List[dict]],
    dispatchers: List[dict],
    opaque_preds: List[dict],
    roles: Dict[int, str],
) -> Optional[dict]:
    """Erzeugt eine entflachte Block-Projektion (Vorher/Nachher + Mermaid)."""
    if not dispatchers:
        return None

    d = dispatchers[0]
    b_by_id = {b["id"]: b for b in res["blocks"]}
    disp_set = set(d["dispatcher_blocks"])
    body_set = set(d["loop_body_blocks"])
    slot_to_bb = {int(k): v for k, v in d["case_slot_to_block"].items()}
    bb_to_slots: Dict[int, List[int]] = defaultdict(list)
    for slot, cbid in sorted(slot_to_bb.items()):
        bb_to_slots[cbid].append(slot)
    default_bb = d["default_block"]

    preds_by_bb: Dict[int, List[dict]] = defaultdict(list)
    for p in opaque_preds:
        preds_by_bb[p["block_id"]].append(p)

    # Gruppiere zusammenhaengende Case-Bloecke pro Case-Einstieg (bis Dispatcher/Latch)
    case_entries = sorted(set(slot_to_bb.values()) | ({default_bb} if default_bb is not None else set()))
    case_chains: Dict[int, List[int]] = {}
    for entry in case_entries:
        visited: Set[int] = set()
        order: List[int] = []
        q = deque([entry])
        while q:
            cur = q.popleft()
            if cur in visited or cur in disp_set or cur not in body_set:
                continue
            visited.add(cur)
            order.append(cur)
            for s in b_by_id[cur]["succs"]:
                if s in body_set and s not in disp_set and s not in visited and s not in case_entries:
                    q.append(s)
        case_chains[entry] = order

    # Bestimme, ob opake Praedikat-Selektoren eine exakte State-Aufloesung erlauben
    mode = "opaque_resolved" if opaque_preds and d["kind"] == "cff_dispatcher" else "structural_only"

    nodes: List[dict] = []
    edges: List[Tuple[str, str, str]] = []
    decoy_states: List[str] = []

    if mode == "opaque_resolved":
        pro_blocks = d["prologue_blocks"]
        epi_blocks = d["epilogue_blocks"]
        entry_state = _detect_initial_state_in_prologue(pro_blocks, block_insns)

        # Invariante Callee-Saved-Konstanten aus dem Prolog sammeln (z. B. mov $7, %esi neben lea tbl,%rbx)
        callee_saved = {"rbx", "rsi", "rdi", "r12", "r13", "r14", "r15"}
        pro_consts: Dict[str, Optional[int]] = {}
        for pbid in pro_blocks:
            for ins in block_insns[pbid]:
                mn = ins["mnemonic"]
                ops = pe_cfg.split_operands(ins["operands"])
                if mn in {"mov", "movl"} and len(ops) == 2 and _is_reg(ops[1]):
                    dr = pe_cfg.norm_reg(ops[1].lstrip("%"))
                    if dr in callee_saved:
                        pro_consts[dr] = _parse_imm(ops[0])
                elif mn not in pe_cfg.CALL_OPS:
                    d_regs, _ = pe_cfg.analyze_insn_reg_effects(mn, ins["operands"])
                    for dr in d_regs:
                        if dr in callee_saved:
                            pro_consts[dr] = None
        # Verwerfe Register, die im Loop-Koerper ueberschrieben werden
        invariant_consts: Dict[str, int] = {}
        for reg, val in pro_consts.items():
            if val is None:
                continue
            clobbered = any(
                reg in pe_cfg.analyze_insn_reg_effects(ins["mnemonic"], ins["operands"])[0]
                for bid in d["loop_body_blocks"]
                for ins in block_insns[bid]
            )
            if not clobbered:
                invariant_consts[reg] = val

        # State-ID -> logischer Knotenname
        state_to_node: Dict[int, str] = {}
        exit_state_ids: Set[int] = set()
        # Wenn default_bb running=0 setzt, entspricht der bounds-check-Zielzustand dem Exit-Zustand
        default_node_id = "S_EXIT" if (default_bb is not None and _detect_running_zero_store(block_insns[default_bb])) else f"C_B{default_bb}"

        for entry_bb in case_entries:
            if entry_bb == default_bb:
                continue
            slots = bb_to_slots.get(entry_bb, [])
            nid = f"S{slots[0]}" if len(slots) == 1 else f"C_B{entry_bb}"
            for sl in slots:
                state_to_node[sl] = nid

        # Ermittle reale Nachfolge-Zustaende pro Case-Einstieg via abstrakter OPQ-Auswertung
        raw_state_edges: Dict[str, List[Tuple[str, str]]] = defaultdict(list)
        all_case_nodes: Dict[str, dict] = {}

        for entry_bb in case_entries:
            if entry_bb == default_bb:
                all_case_nodes[default_node_id] = {
                    "id": default_node_id,
                    "label": f"{default_node_id} [EXIT-STATE] ({b_by_id[entry_bb]['start']}, running=0)",
                    "blocks": case_chains[entry_bb],
                    "role": "case_exit",
                }
                if epi_blocks:
                    raw_state_edges[default_node_id].append(("EPILOGUE", "exit"))
                continue

            slots = bb_to_slots.get(entry_bb, [])
            nid = state_to_node[slots[0]]
            chain = case_chains[entry_bb]
            has_opq = any(bid in preds_by_bb for bid in chain)
            label_slots = ",".join(str(s) for s in slots)
            all_case_nodes[nid] = {
                "id": nid,
                "label": f"S{label_slots} ({b_by_id[entry_bb]['start']}, {len(chain)} Bloecke{', OPQ' if has_opq else ''})",
                "blocks": chain,
                "role": "case_block",
            }

            # Sammle alle Exit-Kanten der Case-Kette (auch wenn ein OPQ-Block per call+mov -> jmp Latch geht)
            targets: List[Tuple[Optional[int], str]] = []
            entry_is_branch = b_by_id[entry_bb]["term"].startswith(("je ", "jne ", "cmp ", "cmpl ")) and len(b_by_id[entry_bb]["succs"]) == 2
            opq_in_chain = [bid for bid in chain if bid in preds_by_bb]
            if opq_in_chain:
                for bid in opq_in_chain:
                    tgt_st = eval_opaque_state_selector(block_insns[bid], preds_by_bb[bid][-1], invariant_consts)
                    lbl = "branch" if entry_is_branch else "next"
                    targets.append((tgt_st, lbl))
            else:
                for bid in reversed(chain):
                    tgt_st = _detect_direct_state_call(block_insns[bid])
                    if tgt_st is not None:
                        targets.append((tgt_st, "next"))
                        break

            for tgt_st, lbl in targets:
                if tgt_st is None:
                    continue
                if tgt_st in state_to_node:
                    raw_state_edges[nid].append((state_to_node[tgt_st], lbl))
                else:
                    exit_state_ids.add(tgt_st)
                    raw_state_edges[nid].append((default_node_id, lbl))

        # Bestimme erreichbare Knoten ab PROLOGUE -> entry_state (prunt ST_BOGUS_* automatisch!)
        start_nid = state_to_node.get(entry_state) if entry_state is not None else None
        if start_nid is None and entry_state is not None and entry_state not in state_to_node:
            # Gepeelter Einstiegszustand (wie ST_USED in cff_mix, der schon im Prolog ausgefuehrt wird!)
            # Suche opakes Praedikat im Prolog
            for pbid in pro_blocks:
                if pbid in preds_by_bb:
                    peeled_tgt = eval_opaque_state_selector(block_insns[pbid], preds_by_bb[pbid][-1])
                    if peeled_tgt in state_to_node:
                        start_nid = state_to_node[peeled_tgt]
                        break
        if start_nid is None and slot_to_bb:
            # Fallback: erster Slot
            start_nid = state_to_node[min(slot_to_bb)]

        reachable: Set[str] = set()
        if start_nid is not None:
            q = deque([start_nid])
            while q:
                cur = q.popleft()
                if cur in reachable or cur == "EPILOGUE":
                    continue
                reachable.add(cur)
                for dst, _lbl in raw_state_edges.get(cur, []):
                    if dst not in reachable and dst != "EPILOGUE":
                        q.append(dst)

        for nid in sorted(all_case_nodes):
            if nid not in reachable:
                decoy_states.append(nid)

        if pro_blocks:
            nodes.append(
                {
                    "id": "PROLOGUE",
                    "label": f"PROLOGUE [ENTRY] ({len(pro_blocks)} Bloecke)",
                    "blocks": pro_blocks,
                    "role": "prologue",
                }
            )
            if start_nid:
                edges.append(("PROLOGUE", start_nid, "entry"))

        for nid in sorted(reachable, key=lambda x: (x == default_node_id, x)):
            if nid in all_case_nodes:
                nodes.append(all_case_nodes[nid])

        if epi_blocks:
            nodes.append(
                {
                    "id": "EPILOGUE",
                    "label": f"EPILOGUE [RET] ({len(epi_blocks)} Bloecke)",
                    "blocks": epi_blocks,
                    "role": "epilogue",
                }
            )

        edge_seen: Set[Tuple[str, str]] = set()
        for src in sorted(reachable):
            for dst, lbl in raw_state_edges.get(src, []):
                if (dst in reachable or dst == "EPILOGUE") and (src, dst) not in edge_seen:
                    edge_seen.add((src, dst))
                    edges.append((src, dst, lbl))
    else:
        # Konservative strukturelle Projektion (z. B. vm_exec mit dynamischem vip)
        pro_blocks = d["prologue_blocks"]
        epi_blocks = d["epilogue_blocks"]
        if pro_blocks:
            nodes.append({"id": "PROLOGUE", "label": f"PROLOGUE [ENTRY] ({len(pro_blocks)} Bloecke)", "blocks": pro_blocks, "role": "prologue"})
        nodes.append({"id": "DISPATCH", "label": f"DISPATCH ({len(disp_set)} Bloecke, tbl {d['table_va']})", "blocks": sorted(disp_set), "role": "dispatcher"})
        if pro_blocks:
            edges.append(("PROLOGUE", "DISPATCH", "enter"))
        for entry_bb in case_entries:
            slots = bb_to_slots.get(entry_bb, [])
            nid = f"C_B{entry_bb}"
            nodes.append(
                {
                    "id": nid,
                    "label": f"Handler B{entry_bb} ({len(slots)} Slots, {len(case_chains[entry_bb])} Bloecke)",
                    "blocks": case_chains[entry_bb],
                    "role": "case_block",
                }
            )
            edges.append(("DISPATCH", nid, "case"))
            if any(s in disp_set for bid in case_chains[entry_bb] for s in b_by_id[bid]["succs"]):
                edges.append((nid, "DISPATCH", "loop"))
            if any(s in epi_blocks for bid in case_chains[entry_bb] for s in b_by_id[bid]["succs"]):
                edges.append((nid, "EPILOGUE", "exit"))
        if epi_blocks:
            nodes.append({"id": "EPILOGUE", "label": f"EPILOGUE [RET] ({len(epi_blocks)} Bloecke)", "blocks": epi_blocks, "role": "epilogue"})
            edges.append(("DISPATCH", "EPILOGUE", "exit"))

    n_after = len(nodes)
    e_after = len({(u, v) for u, v, _ in edges})
    cc_after = e_after - n_after + 2

    # Mermaid flowchart TD erzeugen
    mm = ["flowchart TD"]
    for nd in nodes:
        lbl = nd["label"].replace('"', "'")
        mm.append(f'    {nd["id"]}["{lbl}"]')
    for u, v, lbl in edges:
        if lbl in {"entry", "next", "exit", "enter"}:
            mm.append(f"    {u} --> {v}")
        elif lbl == "loop":
            mm.append(f"    {u} ==>|back| {v}")
        else:
            mm.append(f"    {u} -->|{lbl}| {v}")

    return {
        "mode": mode,
        "decoy_states_pruned": decoy_states,
        "metrics_before": {
            "blocks": res["recovered_metrics"]["blocks"],
            "edges": res["recovered_metrics"]["unique_edges"],
            "cc": res["recovered_metrics"]["cc"],
        },
        "metrics_after": {
            "blocks": n_after,
            "edges": e_after,
            "cc": cc_after,
        },
        "nodes": nodes,
        "edges": [{"src": u, "dst": v, "label": lbl} for u, v, lbl in edges],
        "mermaid": "\n".join(mm),
    }


def analyze_deobf(dll_path: str, func_name: str) -> dict:
    res, _insns, block_insns, jump_tables = recover_hoisted_jump_tables(dll_path, func_name)
    opaque_preds, opaque_zeros = detect_opaque_patterns(block_insns)
    dispatchers = detect_cff_dispatchers(res, block_insns, jump_tables)
    roles = classify_blocks(res, dispatchers, opaque_preds)
    unflattened = unflatten_cff(res, block_insns, dispatchers, opaque_preds, roles)

    role_counts: Dict[str, int] = defaultdict(int)
    for r in roles.values():
        role_counts[r] += 1

    # Entferne interne Felder (start_idx/end_idx/result_reg/slot_to_bb) fuer sauberes JSON
    clean_preds = [
        {k: p[k] for k in ("block_id", "block", "va", "end_va", "pattern", "expression", "always_value")}
        for p in opaque_preds
    ]
    clean_jts = [
        {k: v for k, v in jt.items() if k != "slot_to_bb"}
        for jt in jump_tables
    ]

    return {
        "dll": dll_path,
        "function": res["function"],
        "start_addr": res["start_addr"],
        "end_addr": res["end_addr"],
        "base_metrics": res["metrics"],
        "recovered_metrics": res["recovered_metrics"],
        "jump_tables": clean_jts,
        "is_cff_or_dispatcher": len(dispatchers) > 0,
        "dispatcher_count": len(dispatchers),
        "dispatchers": dispatchers,
        "block_role_counts": dict(sorted(role_counts.items())),
        "block_roles": {f"B{bid}": role for bid, role in sorted(roles.items())},
        "opaque_predicate_count": len(clean_preds),
        "opaque_predicates": clean_preds,
        "opaque_zero_count": len(opaque_zeros),
        "opaque_zero_identities": opaque_zeros,
        "unflattened": unflattened,
    }


def render_text(rep: dict) -> str:
    rm = rep["recovered_metrics"]
    bm = rep["base_metrics"]
    lines = [
        f"DLL:        {rep['dll']}",
        f"Funktion:   {rep['function']} ({rep['start_addr']}..{rep['end_addr']})",
        (
            f"CFG (Basis->Recovered): blocks={bm['blocks']}->{rm['blocks']}, "
            f"edges={bm['unique_edges']}->{rm['unique_edges']}, "
            f"CC={bm['cyclomatic_complexity']}->{rm['cc']}, "
            f"loops={rm['loops']}, JTs={bm['jump_tables']}->{rm['jump_tables_recovered']} "
            f"(hoisted={rm['hoisted_jump_tables_recovered']})"
        ),
        f"Dispatcher: {rep['is_cff_or_dispatcher']} (count={rep['dispatcher_count']})",
        f"Rollen:     {rep['block_role_counts']}",
        f"Opake Praedikate: {rep['opaque_predicate_count']}, Opake Nullen: {rep['opaque_zero_count']}",
    ]
    for d in rep["dispatchers"]:
        lines.append(
            f"  [{d['kind']}] header=B{d['header']}({d['header_addr']}) latch=B{d['latch']} "
            f"dispatch=B{d['dispatch_block']} tbl={d['table_va']} ({d['table_entries']}->{d['unique_case_targets']} Ziele, "
            f"hoisted={d['hoisted_table']})"
        )
    for p in rep["opaque_predicates"]:
        lines.append(f"  [{p['pattern']}] {p['block']} @ {p['va']}..{p['end_va']}: {p['expression']}")
    if rep["unflattened"]:
        uf = rep["unflattened"]
        mb, ma = uf["metrics_before"], uf["metrics_after"]
        lines.append(
            f"Unflattened ({uf['mode']}): blocks {mb['blocks']}->{ma['blocks']}, "
            f"edges {mb['edges']}->{ma['edges']}, CC {mb['cc']}->{ma['cc']}, "
            f"pruned_decoys={uf['decoy_states_pruned']}"
        )
    return "\n".join(lines)


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Automatisierter CFF-Dispatcher- & Opaque-Predicate-Analyzer")
    ap.add_argument("--dll", required=True, help="Pfad zur eigenen ungeschuetzten Windows-x64-DLL")
    ap.add_argument("--func", required=True, help="Funktionsname")
    ap.add_argument("--json", action="store_true", help="Ausgabe als JSON")
    ap.add_argument("--mermaid", action="store_true", help="Unflattened Mermaid flowchart TD ausgeben")
    args = ap.parse_args(argv)

    rep = analyze_deobf(args.dll, args.func)
    if args.json:
        print(json.dumps(rep, indent=2, ensure_ascii=False))
    elif args.mermaid:
        if rep["unflattened"]:
            print(rep["unflattened"]["mermaid"])
        else:
            print("flowchart TD\n    NO_CFF[\"Kein CFF-Dispatcher erkannt\"]")
    else:
        print(render_text(rep))
    return 0


if __name__ == "__main__":
    sys.exit(main())
