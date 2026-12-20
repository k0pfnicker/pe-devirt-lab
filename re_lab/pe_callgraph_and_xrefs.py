#!/usr/bin/env python3
"""Interprozeduraler Windows-PE64-Call-Graph & RIP-Relative Data-XRefs (re_lab).

Nutzt ausschliesslich Python-3-Stdlib und importiert re_lab/pe_disasm_cfg.py.
Analysiert nur EIGENE ungeschuetzte Windows-x64-DLLs (kein VMProtect-Disassembly).
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
import struct
import subprocess
import sys
from collections import defaultdict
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

CRT_STARTUP_NAMES = {
    "_CRT_INIT",
    "DllMainCRTStartup",
    "atexit",
    "__gcc_register_frame",
    "__gcc_deregister_frame",
}

CRT_TAIL_MARKERS = {
    "__do_global_dtors",
    "__do_global_ctors",
    "__main",
    "__dyn_tls_dtor",
    "__dyn_tls_init",
    "_fpreset",
    "fpreset",
    "_amsg_exit",
}

RIP_OP_RE = re.compile(r"\(%rip\)")
TARGET_HEX_START_RE = re.compile(r"^\s*(?:0x)?([0-9a-fA-F]+)\b")
JMP_RIP_RE = re.compile(r"^\s*\*[-+]?(?:0x[0-9a-fA-F]+|[0-9]+)\(%rip\)\s*$")
DEF_ONLY_2OP_EXTRA = {"movb", "movw", "movl", "movq", "mov", "movabs", "movabsq", "movups", "movaps", "movdqu", "movdqa", "movss", "movsd"}
USE_DEF_1OP = {"inc", "incl", "incq", "incb", "incw", "dec", "decl", "decq", "decb", "decw", "neg", "negl", "negq", "not", "notl", "notq"}
WRITE_ONLY_1OP = {"pop", "popq", "popl"}
READ_ONLY_1OP = {"push", "pushq", "pushl"}


def _parse_exports(pe) -> Set[str]:
    exports: Set[str] = set()
    b = pe.data
    pe_off = struct.unpack_from("<I", b, 0x3C)[0]
    opt_off = pe_off + 24
    exp_rva, exp_sz = struct.unpack_from("<II", b, opt_off + 112)
    if not exp_rva or not exp_sz:
        return exports
    off = pe.rva_to_off(exp_rva)
    if off is None or off + 40 > len(b):
        return exports
    num_names = struct.unpack_from("<I", b, off + 24)[0]
    names_rva = struct.unpack_from("<I", b, off + 32)[0]
    names_off = pe.rva_to_off(names_rva)
    if names_off is None:
        return exports
    for i in range(num_names):
        if names_off + (i + 1) * 4 > len(b):
            break
        n_rva = struct.unpack_from("<I", b, names_off + i * 4)[0]
        exports.add(pe._read_cstr_rva(n_rva))
    return exports


def _section_for_va(pe, va: int) -> Optional[str]:
    rva = va - pe.image_base
    if rva < 0:
        return None
    for name, sec_va, vsize, _raw, rsize in pe.sections:
        span = max(vsize, rsize)
        if sec_va <= rva < sec_va + span:
            return name
    return None


def _read_printable_cstr(pe, va: int, max_len: int = 96) -> Optional[str]:
    sec = _section_for_va(pe, va)
    if sec not in {".rdata", ".data"}:
        return None
    off = pe.va_to_off(va)
    if off is None or off >= len(pe.data):
        return None
    chunk = pe.data[off : min(len(pe.data), off + max_len + 1)]
    nul = chunk.find(b"\x00")
    if nul == -1 or nul < 2:
        return None
    raw = chunk[:nul]
    if not all(32 <= c <= 126 or c in (9, 10, 13) for c in raw):
        return None
    return raw.decode("ascii")


def _probe_jump_table(pe, table_va: int, func_start: int, func_end: int, stop_vas: Set[int]) -> int:
    """Prueft, ob an table_va eine int32-relative Jump-Table in [func_start, func_end] liegt."""
    sec = _section_for_va(pe, table_va)
    if sec != ".rdata":
        return 0
    count = 0
    seen_any = False
    for slot in range(128):
        cur_va = table_va + slot * 4
        if slot > 0 and cur_va in stop_vas:
            break
        rel = pe.read_i32_va(cur_va)
        if rel is None:
            break
        tgt = table_va + rel
        if func_start <= tgt < func_end:
            count += 1
            seen_any = True
        else:
            break
    return count if seen_any and count >= 3 else 0


def _load_nm_symbols(dll_path: str) -> Tuple[List[Tuple[int, str, str]], List[Tuple[int, str, str]]]:
    """Liefert (text_syms, data_syms) sortiert nach VA aus x86_64-w64-mingw32-nm."""
    res = subprocess.run([pe_cfg.NM, "-n", dll_path], capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"nm fehlgeschlagen fuer {dll_path}: {res.stderr.strip()}")
    text_by_addr: Dict[int, Tuple[str, str]] = {}
    data_by_addr: Dict[int, Tuple[str, str]] = {}
    for line in res.stdout.splitlines():
        parts = line.strip().split()
        if len(parts) < 3 or not re.fullmatch(r"[0-9a-fA-F]+", parts[0]):
            continue
        addr = int(parts[0], 16)
        sym_type = parts[1]
        name = parts[2]
        if addr == 0 or sym_type == "N" or name.startswith(".") or name in {"__IAT_start__", "__IAT_end__", "__image_base__"}:
            continue
        if sym_type in {"T", "t"}:
            prev = text_by_addr.get(addr)
            if prev is None or (sym_type == "T" and prev[0] == "t"):
                text_by_addr[addr] = (sym_type, name)
        elif sym_type in {"D", "d", "B", "b", "R", "r"}:
            if name.startswith(("__imp_", "__RUNTIME_PSEUDO_RELOC")):
                continue
            prev = data_by_addr.get(addr)
            if prev is None or (sym_type.isupper() and prev[0].islower()):
                data_by_addr[addr] = (sym_type, name)
    text_syms = [(a, t, n) for a, (t, n) in sorted(text_by_addr.items())]
    data_syms = [(a, t, n) for a, (t, n) in sorted(data_by_addr.items())]
    return text_syms, data_syms


def _disassemble_all_text(dll_path: str) -> List[dict]:
    res = subprocess.run([pe_cfg.OBJDUMP, "-d", "--no-show-raw-insn", dll_path], capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"objdump fehlgeschlagen fuer {dll_path}: {res.stderr.strip()}")
    insns: List[dict] = []
    for line in res.stdout.splitlines():
        im = pe_cfg.INSN_RE.match(line)
        if not im:
            continue
        addr = int(im.group(1), 16)
        mn, ops = pe_cfg.strip_prefixes(im.group(2), (im.group(3) or "").strip())
        insns.append(
            {
                "addr": addr,
                "mnemonic": mn,
                "operands": ops,
                "comment_addr": int(im.group(4), 16) if im.group(4) else None,
                "comment_sym": im.group(5) or "",
            }
        )
    return insns


def _resolve_iat_label(pe, iat_va: int) -> Tuple[str, str, str]:
    raw_sym = pe.iat_map[iat_va]
    dll_name = pe.iat_dll_map.get(iat_va, "unknown.dll")
    api_name = raw_sym[6:] if raw_sym.startswith("__imp_") else raw_sym
    return dll_name, api_name, f"{dll_name}!{api_name}"


def _classify_rip_access(mnemonic: str, operands: str) -> str:
    mn = mnemonic.lower()
    if mn in {"lea", "leaq", "leal"}:
        return "LEA"
    ops = pe_cfg.split_operands(operands)
    if len(ops) == 2:
        src, dst = ops[0], ops[1]
        src_rip = bool(RIP_OP_RE.search(src))
        dst_rip = bool(RIP_OP_RE.search(dst))
        if dst_rip:
            if mn in pe_cfg.USE_ONLY_2OP:
                return "READ"
            if mn in pe_cfg.DEF_ONLY_2OP or mn in DEF_ONLY_2OP_EXTRA:
                return "WRITE"
            if mn in pe_cfg.USE_DEF_2OP or mn.startswith(("xadd", "cmpxchg", "xchg")):
                return "READ_WRITE"
            return "WRITE"
        if src_rip:
            return "READ"
    elif len(ops) == 1:
        if mn in WRITE_ONLY_1OP or mn.startswith("set"):
            return "WRITE"
        if mn in READ_ONLY_1OP:
            return "READ"
        if mn in USE_DEF_1OP:
            return "READ_WRITE"
    return "READ"


def _resolve_data_symbol(pe, va: int, data_syms: List[Tuple[int, str, str]]) -> Tuple[Optional[str], int]:
    sec = _section_for_va(pe, va)
    if sec is None:
        return None, 0
    best_va = None
    best_name = None
    for s_va, _st, s_name in data_syms:
        if s_va > va:
            break
        if _section_for_va(pe, s_va) == sec:
            best_va = s_va
            best_name = s_name
    if best_name is None or best_va is None:
        return None, 0
    off = va - best_va
    # .rdata enthaelt anonyme Konstanten/Strings zwischen Symbolen -> nur exakte Treffer
    if sec == ".rdata" and off != 0:
        return None, 0
    if sec == ".data" and off > 0x100:
        return None, 0
    if sec == ".bss" and off > 0x200:
        return None, 0
    return best_name, off


def _compute_sccs(nodes: List[str], adj: Dict[str, List[str]]) -> List[List[str]]:
    index_counter = [0]
    indices: Dict[str, int] = {}
    lowlink: Dict[str, int] = {}
    stack: List[str] = []
    on_stack: Set[str] = set()
    sccs: List[List[str]] = []

    def strongconnect(v: str) -> None:
        indices[v] = index_counter[0]
        lowlink[v] = index_counter[0]
        index_counter[0] += 1
        stack.append(v)
        on_stack.add(v)
        for w in adj.get(v, []):
            if w not in indices:
                strongconnect(w)
                lowlink[v] = min(lowlink[v], lowlink[w])
            elif w in on_stack:
                lowlink[v] = min(lowlink[v], indices[w])
        if lowlink[v] == indices[v]:
            comp: List[str] = []
            while True:
                w = stack.pop()
                on_stack.remove(w)
                comp.append(w)
                if w == v:
                    break
            sccs.append(sorted(comp))

    for n in sorted(nodes):
        if n not in indices:
            strongconnect(n)
    return sccs


def _compute_call_depths(nodes: List[str], adj: Dict[str, List[str]], sccs: List[List[str]]) -> Dict[str, int]:
    """Maximale Aufruftiefe (laengster Pfad im SCC-Kondensations-DAG, Blatt=0)."""
    node_to_scc: Dict[str, int] = {}
    for cid, comp in enumerate(sccs):
        for n in comp:
            node_to_scc[n] = cid
    dag: Dict[int, Set[int]] = {cid: set() for cid in range(len(sccs))}
    for u in nodes:
        cu = node_to_scc[u]
        for v in adj.get(u, []):
            if v in node_to_scc:
                cv = node_to_scc[v]
                if cu != cv:
                    dag[cu].add(cv)
    memo: Dict[int, int] = {}

    def depth(cid: int) -> int:
        if cid in memo:
            return memo[cid]
        if not dag[cid]:
            memo[cid] = 0
            return 0
        val = 1 + max(depth(nxt) for nxt in dag[cid])
        memo[cid] = val
        return val

    return {n: depth(node_to_scc[n]) for n in sorted(nodes)}


def _is_user_function(name: str, addr: int, crt_tail_start: Optional[int], exports: Set[str]) -> bool:
    if name in exports:
        return True
    if name in CRT_STARTUP_NAMES or name in CRT_TAIL_MARKERS:
        return False
    if name.startswith(("__", "_pei386", "_FindPE", "_GetPE", "_IsNonwritable", "mark_section", "restore_modified")):
        return False
    if crt_tail_start is not None and addr >= crt_tail_start:
        return False
    return True


def analyze_dll_callgraph(dll_path: str, include_crt: bool = False) -> dict:
    pe = pe_cfg.PeImageInfo(dll_path)
    exports = _parse_exports(pe)
    text_syms, data_syms = _load_nm_symbols(dll_path)
    all_insns = _disassemble_all_text(dll_path)

    # Grenzen der .text-Section bestimmen
    text_sec = next((s for s in pe.sections if s[0] == ".text"), None)
    text_end = pe.image_base + text_sec[1] + text_sec[2] if text_sec else (all_insns[-1]["addr"] + 1 if all_insns else 0)

    # Instruktionen pro Symbol-Intervall zuschneiden
    func_insns: Dict[int, List[dict]] = {}
    addr_to_end: Dict[int, int] = {}
    idx = 0
    for s_i, (s_va, _st, _s_name) in enumerate(text_syms):
        end_va = text_syms[s_i + 1][0] if s_i + 1 < len(text_syms) else text_end
        addr_to_end[s_va] = end_va
        while idx < len(all_insns) and all_insns[idx]["addr"] < s_va:
            idx += 1
        bucket: List[dict] = []
        while idx < len(all_insns) and all_insns[idx]["addr"] < end_va:
            bucket.append(all_insns[idx])
            idx += 1
        func_insns[s_va] = bucket

    # Import-Thunks (einzelner jmp *disp(%rip) auf pe.iat_map) erkennen
    iat_thunks: Dict[int, int] = {}
    for s_va, _st, _s_name in text_syms:
        ins_list = [ins for ins in func_insns.get(s_va, []) if ins["mnemonic"] not in pe_cfg.NOP_OPS]
        if len(ins_list) == 1:
            ins = ins_list[0]
            if ins["mnemonic"] in pe_cfg.UNCOND_JMP and JMP_RIP_RE.match(ins["operands"]):
                if ins["comment_addr"] in pe.iat_map:
                    iat_thunks[s_va] = ins["comment_addr"]

    # CRT-Tail-Grenze: erstes Symbol nach DllMain / CRT-Marker
    crt_tail_start: Optional[int] = None
    for s_va, _st, s_name in text_syms:
        if s_va in iat_thunks or s_name in CRT_TAIL_MARKERS:
            if crt_tail_start is None or s_va < crt_tail_start:
                crt_tail_start = s_va

    sym_by_addr: Dict[int, str] = {s_va: s_name for s_va, _st, s_name in text_syms}
    selected_syms: List[Tuple[int, str]] = []
    for s_va, _st, s_name in text_syms:
        if s_va in iat_thunks:
            continue
        if include_crt or _is_user_function(s_name, s_va, crt_tail_start, exports):
            selected_syms.append((s_va, s_name))
    selected_names: Set[str] = {n for _a, n in selected_syms}

    functions: List[dict] = []
    call_edges: List[dict] = []
    call_edges_seen: Set[Tuple[str, str, str]] = set()
    crt_edges: List[dict] = []
    iat_edges: List[dict] = []
    indirect_calls: List[dict] = []
    data_xrefs: List[dict] = []

    adj: Dict[str, List[str]] = {n: [] for _a, n in selected_syms}
    adj_set: Dict[str, Set[str]] = {n: set() for _a, n in selected_syms}
    in_deg: Dict[str, int] = {n: 0 for _a, n in selected_syms}
    iat_callers: Dict[str, Set[str]] = defaultdict(set)
    iat_counts: Dict[str, int] = defaultdict(int)
    global_access: Dict[str, dict] = {}
    jump_tables_found: List[dict] = []
    jt_seen: Set[Tuple[str, int]] = set()

    for f_va, f_name in selected_syms:
        f_end = addr_to_end[f_va]
        ins_list = func_insns.get(f_va, [])
        # Alle .rdata-LEA-Ziele der Funktion sammeln, damit benachbarte Jump-Tables getrennt bleiben
        lea_rdata_vas: Set[int] = {
            ins["comment_addr"]
            for ins in ins_list
            if ins["mnemonic"] in {"lea", "leaq", "leal"}
            and RIP_OP_RE.search(ins["operands"])
            and ins["comment_addr"] is not None
            and _section_for_va(pe, ins["comment_addr"]) == ".rdata"
        }
        f_calls: Set[str] = set()
        f_crt: Set[str] = set()
        f_iat: Set[str] = set()
        f_ind = 0
        f_xrefs = 0

        for ins in ins_list:
            mn = ins["mnemonic"]
            ops = ins["operands"]
            c_addr = ins["comment_addr"]

            # 1. Direkte & indirekte Calls
            if mn in pe_cfg.CALL_OPS:
                if pe_cfg.CALL_RIP_RE.match(ops) and c_addr in pe.iat_map:
                    dll_n, api_n, full = _resolve_iat_label(pe, c_addr)
                    iat_edges.append({"src": f_name, "api": full, "dll": dll_n, "name": api_n, "iat_va": hex(c_addr), "site": hex(ins["addr"]), "via_thunk": False, "kind": "call"})
                    iat_callers[full].add(f_name)
                    iat_counts[full] += 1
                    f_iat.add(full)
                    continue
                if ops.startswith("*"):
                    indirect_calls.append({"src": f_name, "site": hex(ins["addr"]), "operands": ops})
                    f_ind += 1
                    continue
                tm = TARGET_HEX_START_RE.match(ops)
                if tm:
                    tgt = int(tm.group(1), 16)
                    if tgt in iat_thunks:
                        iat_va = iat_thunks[tgt]
                        dll_n, api_n, full = _resolve_iat_label(pe, iat_va)
                        iat_edges.append({"src": f_name, "api": full, "dll": dll_n, "name": api_n, "iat_va": hex(iat_va), "site": hex(ins["addr"]), "via_thunk": True, "kind": "call"})
                        iat_callers[full].add(f_name)
                        iat_counts[full] += 1
                        f_iat.add(full)
                    elif tgt in sym_by_addr:
                        tgt_name = sym_by_addr[tgt]
                        if tgt_name in selected_names:
                            key = (f_name, tgt_name, "call")
                            if key not in call_edges_seen:
                                call_edges_seen.add(key)
                                call_edges.append({"src": f_name, "dst": tgt_name, "kind": "call", "site": hex(ins["addr"])})
                            f_calls.add(tgt_name)
                            if tgt_name not in adj_set[f_name]:
                                adj_set[f_name].add(tgt_name)
                                adj[f_name].append(tgt_name)
                                in_deg[tgt_name] += 1
                        else:
                            crt_edges.append({"src": f_name, "dst": tgt_name, "kind": "call", "site": hex(ins["addr"])})
                            f_crt.add(tgt_name)
                continue

            # 2. Tail-Jumps (jmp / jcc ausserhalb [f_va, f_end))
            if (mn in pe_cfg.UNCOND_JMP or mn in pe_cfg.COND_JCC) and not ops.startswith("*"):
                tm = TARGET_HEX_START_RE.match(ops)
                if tm:
                    tgt = int(tm.group(1), 16)
                    if not (f_va <= tgt < f_end):
                        if tgt in iat_thunks:
                            iat_va = iat_thunks[tgt]
                            dll_n, api_n, full = _resolve_iat_label(pe, iat_va)
                            iat_edges.append({"src": f_name, "api": full, "dll": dll_n, "name": api_n, "iat_va": hex(iat_va), "site": hex(ins["addr"]), "via_thunk": True, "kind": "tail_jmp"})
                            iat_callers[full].add(f_name)
                            iat_counts[full] += 1
                            f_iat.add(full)
                        elif tgt in sym_by_addr:
                            tgt_name = sym_by_addr[tgt]
                            if tgt_name in selected_names:
                                key = (f_name, tgt_name, "tail_jmp")
                                if key not in call_edges_seen:
                                    call_edges_seen.add(key)
                                    call_edges.append({"src": f_name, "dst": tgt_name, "kind": "tail_jmp", "site": hex(ins["addr"])})
                                f_calls.add(tgt_name)
                                if tgt_name not in adj_set[f_name]:
                                    adj_set[f_name].add(tgt_name)
                                    adj[f_name].append(tgt_name)
                                    in_deg[tgt_name] += 1
                            else:
                                crt_edges.append({"src": f_name, "dst": tgt_name, "kind": "tail_jmp", "site": hex(ins["addr"])})
                                f_crt.add(tgt_name)
                continue

            # 3. RIP-relative Daten-XRefs
            if RIP_OP_RE.search(ops) and c_addr is not None:
                sec = _section_for_va(pe, c_addr)
                if sec is None or sec == ".idata":
                    continue
                access = _classify_rip_access(mn, ops)
                sym_name, sym_off = _resolve_data_symbol(pe, c_addr, data_syms)
                jt_entries = _probe_jump_table(pe, c_addr, f_va, f_end, lea_rdata_vas) if mn in {"lea", "leaq", "leal"} else 0
                cstr = _read_printable_cstr(pe, c_addr) if (mn in {"lea", "leaq", "leal"} and jt_entries == 0 and sym_name is None) else None

                if jt_entries > 0:
                    target_kind = "jump_table"
                    if (f_name, c_addr) not in jt_seen:
                        jt_seen.add((f_name, c_addr))
                        jump_tables_found.append({"function": f_name, "section": sec, "table_va": hex(c_addr), "entries": jt_entries, "site": hex(ins["addr"])})
                elif sym_name is not None:
                    target_kind = "symbol"
                elif cstr is not None:
                    target_kind = "string"
                else:
                    target_kind = "data"

                xref = {
                    "src": f_name,
                    "site": hex(ins["addr"]),
                    "mnemonic": mn,
                    "access": access,
                    "target_va": hex(c_addr),
                    "section": sec,
                    "target_kind": target_kind,
                    "symbol": sym_name,
                    "symbol_offset": sym_off,
                }
                if jt_entries > 0:
                    xref["jt_entries"] = jt_entries
                if cstr is not None:
                    xref["string"] = cstr if len(cstr) <= 64 else cstr[:61] + "..."
                data_xrefs.append(xref)
                f_xrefs += 1

                if sym_name is not None and sec in {".data", ".bss", ".rdata"}:
                    entry = global_access.setdefault(
                        sym_name,
                        {
                            "symbol": sym_name,
                            "section": sec,
                            "base_va": hex(next(a for a, _t, n in data_syms if n == sym_name)),
                            "writers": set(),
                            "readers": set(),
                            "leas": set(),
                            "functions": set(),
                            "xref_count": 0,
                        },
                    )
                    entry["functions"].add(f_name)
                    entry["xref_count"] += 1
                    if access == "WRITE":
                        entry["writers"].add(f_name)
                    elif access == "READ":
                        entry["readers"].add(f_name)
                    elif access == "READ_WRITE":
                        entry["readers"].add(f_name)
                        entry["writers"].add(f_name)
                    elif access == "LEA":
                        entry["leas"].add(f_name)

        functions.append(
            {
                "name": f_name,
                "start_addr": hex(f_va),
                "end_addr": hex(f_end),
                "insn_count": len(ins_list),
                "exported": f_name in exports,
                "callees": sorted(f_calls),
                "crt_callees": sorted(f_crt),
                "iat_calls": sorted(f_iat),
                "indirect_call_count": f_ind,
                "data_xref_count": f_xrefs,
            }
        )

    for k in adj:
        adj[k].sort()

    nodes = [n for _a, n in selected_syms]
    sccs = _compute_sccs(nodes, adj)
    depths = _compute_call_depths(nodes, adj, sccs)
    recursive_sccs = [c for c in sccs if len(c) > 1 or (len(c) == 1 and c[0] in adj_set[c[0]])]

    for fn in functions:
        nm = fn["name"]
        fn["callers_count"] = in_deg[nm]
        fn["call_depth"] = depths[nm]
        fn["is_leaf"] = len(fn["callees"]) == 0
        fn["is_strict_leaf"] = len(fn["callees"]) == 0 and len(fn["iat_calls"]) == 0 and len(fn["crt_callees"]) == 0 and fn["indirect_call_count"] == 0

    api_hubs = sorted(
        [
            {"api": api, "caller_count": len(callers), "call_sites": iat_counts[api], "callers": sorted(callers)}
            for api, callers in iat_callers.items()
        ],
        key=lambda x: (-x["caller_count"], -x["call_sites"], x["api"]),
    )

    shared_globals = []
    all_globals = []
    for sym_name, info in sorted(global_access.items()):
        rec = {
            "symbol": sym_name,
            "section": info["section"],
            "base_va": info["base_va"],
            "writers": sorted(info["writers"]),
            "readers": sorted(info["readers"]),
            "leas": sorted(info["leas"]),
            "functions": sorted(info["functions"]),
            "xref_count": info["xref_count"],
        }
        all_globals.append(rec)
        if len(info["functions"]) >= 2:
            shared_globals.append(rec)

    leaf_funcs = sorted(f["name"] for f in functions if f["is_leaf"])
    max_depth = max((f["call_depth"] for f in functions), default=0)

    return {
        "dll": str(Path(dll_path).name),
        "image_base": hex(pe.image_base),
        "include_crt": include_crt,
        "function_count": len(functions),
        "export_count": len(exports),
        "iat_thunk_count": len(iat_thunks),
        "call_edge_count": len(call_edges),
        "iat_call_site_count": len(iat_edges),
        "crt_call_site_count": len(crt_edges),
        "indirect_call_count": len(indirect_calls),
        "data_xref_count": len(data_xrefs),
        "jump_tables": jump_tables_found,
        "max_call_depth": max_depth,
        "leaf_functions": leaf_funcs,
        "recursive_sccs": recursive_sccs,
        "api_hubs": api_hubs,
        "shared_globals": shared_globals,
        "all_globals": all_globals,
        "functions": functions,
        "call_edges": call_edges,
        "iat_edges": iat_edges,
        "crt_edges": crt_edges,
        "indirect_calls": indirect_calls,
        "data_xrefs": data_xrefs,
    }


def _mm_id(prefix: str, name: str) -> str:
    return f"{prefix}_{re.sub(r'[^a-zA-Z0-9_]', '_', name)}"


def render_mermaid(rep: dict) -> str:
    lines = ["flowchart TD"]
    for fn in rep["functions"]:
        nid = _mm_id("F", fn["name"])
        badges = []
        if fn["exported"]:
            badges.append("EXP")
        if fn["is_leaf"]:
            badges.append("LEAF")
        badge_s = f" [{', '.join(badges)}]" if badges else ""
        lines.append(f'    {nid}["{fn["name"]}{badge_s}"]')

    for e in rep["call_edges"]:
        s = _mm_id("F", e["src"])
        d = _mm_id("F", e["dst"])
        if e["kind"] == "tail_jmp":
            lines.append(f"    {s} -.->|tail| {d}")
        else:
            lines.append(f"    {s} --> {d}")

    for g in rep["shared_globals"]:
        gid = _mm_id("G", g["symbol"])
        lines.append(f'    {gid}[("{g["symbol"]} ({g["section"]})")]')
        for w in g["writers"]:
            lines.append(f"    {_mm_id('F', w)} -->|W| {gid}")
        for r in g["readers"]:
            lines.append(f"    {gid} -->|R| {_mm_id('F', r)}")
        for l in g["leas"]:
            if l not in g["writers"] and l not in g["readers"]:
                lines.append(f"    {_mm_id('F', l)} -.->|LEA| {gid}")

    # Kompakter Auszug fuer nicht-CRT-API-Hubs oder Top-5-Hubs
    selected_hubs = [h for h in rep["api_hubs"] if not h["api"].startswith("api-ms-win-crt-")] or rep["api_hubs"][:5]
    for h in selected_hubs:
        aid = _mm_id("A", h["api"])
        lines.append(f'    {aid}(["{h["api"]}"])')
        for caller in h["callers"]:
            lines.append(f"    {_mm_id('F', caller)} -.->|IAT| {aid}")

    return "\n".join(lines)


def render_text(rep: dict) -> str:
    lines = [
        f"DLL: {rep['dll']} (ImageBase={rep['image_base']}, Exports={rep['export_count']}, IAT-Thunks={rep['iat_thunk_count']})",
        (
            f"Funktionen={rep['function_count']}, Call-Edges={rep['call_edge_count']}, "
            f"IAT-Sites={rep['iat_call_site_count']}, CRT-Sites={rep['crt_call_site_count']}, "
            f"Indirect-Calls={rep['indirect_call_count']}, Data-XRefs={rep['data_xref_count']}, "
            f"max_depth={rep['max_call_depth']}, SCCs/Rek={len(rep['recursive_sccs'])}"
        ),
        f"Leaves ({len(rep['leaf_functions'])}): {', '.join(rep['leaf_functions']) or '-'}",
    ]
    if rep["call_edges"]:
        lines.append("Call-Edges:")
        for e in rep["call_edges"]:
            lines.append(f"  {e['src']} --[{e['kind']}]--> {e['dst']} @ {e['site']}")
    if rep["shared_globals"]:
        lines.append("Shared Globals:")
        for g in rep["shared_globals"]:
            lines.append(
                f"  {g['symbol']} ({g['section']} {g['base_va']}): W={g['writers']} R={g['readers']} LEA={g['leas']}"
            )
    if rep["jump_tables"]:
        lines.append("Jump-Tables:")
        for jt in rep["jump_tables"]:
            lines.append(f"  {jt['function']} -> {jt['section']} {jt['table_va']} ({jt['entries']} entries)")
    if rep["api_hubs"]:
        lines.append("Top IAT-Hubs:")
        for h in rep["api_hubs"][:8]:
            lines.append(f"  {h['api']}: callers={h['caller_count']} ({h['callers']}), sites={h['call_sites']}")
    return "\n".join(lines)


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Interprozeduraler PE64-Call-Graph & RIP-Relative Data-XRefs")
    ap.add_argument("--dll", required=True, help="Pfad zur eigenen ungeschuetzten Windows-x64-DLL")
    ap.add_argument("--include-crt", action="store_true", help="Auch MinGW/CRT-Hilfsfunktionen analysieren")
    ap.add_argument("--json", action="store_true", help="JSON-Ausgabe")
    ap.add_argument("--mermaid", action="store_true", help="Mermaid-flowchart TD")
    args = ap.parse_args(argv)

    rep = analyze_dll_callgraph(args.dll, include_crt=args.include_crt)
    if args.json:
        print(json.dumps(rep, indent=2, ensure_ascii=False))
    elif args.mermaid:
        print(render_mermaid(rep))
    else:
        print(render_text(rep))
    return 0


if __name__ == "__main__":
    sys.exit(main())
