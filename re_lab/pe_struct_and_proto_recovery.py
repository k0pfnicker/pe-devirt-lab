#!/usr/bin/env python3
"""MS-x64-ABI Parameter-, Rueckgabetyp- & Struct-Offset-Recovery (re_lab).

Rein aus dem x86-64-Disassembly EIGENER ungeschuetzter Windows-DLLs
(kein Parsen/Hardcoden von Headern, kein VMProtect-Disassembly, nur Python-3-Stdlib).
Importiert re_lab/pe_disasm_cfg.py.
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

INT_ARG_REGS = ["rcx", "rdx", "r8", "r9"]
FLT_ARG_REGS = ["xmm0", "xmm1", "xmm2", "xmm3"]
CALLER_SAVED = {"rax", "rcx", "rdx", "r8", "r9", "r10", "r11", "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5"}
CALLEE_SAVED = {"rbx", "rbp", "rdi", "rsi", "rsp", "r12", "r13", "r14", "r15"}

CRT_SKIP = {
    "_CRT_INIT",
    "DllMainCRTStartup",
    "atexit",
    "__gcc_register_frame",
    "__gcc_deregister_frame",
    "__do_global_dtors",
    "__do_global_ctors",
    "__main",
    "__dyn_tls_dtor",
    "__dyn_tls_init",
    "_fpreset",
    "fpreset",
    "_amsg_exit",
}

MEM_FULL_RE = re.compile(
    r"^\s*([-+]?(?:0x[0-9a-fA-F]+|[0-9]+))?\s*\(\s*%([a-z0-9]+)(?:\s*,\s*%([a-z0-9]+)(?:\s*,\s*([1248]))?)?\s*\)\s*$"
)
IMM_RE = re.compile(r"^\$([-+]?(?:0x[0-9a-fA-F]+|[0-9]+))$")
TARGET_HEX_RE = re.compile(r"^\s*(?:0x)?([0-9a-fA-F]+)\b")
JMP_RIP_RE = re.compile(r"^\s*\*[-+]?(?:0x[0-9a-fA-F]+|[0-9]+)\(%rip\)\s*$")
REG_ONLY_RE = re.compile(r"^%([a-z0-9]+)$")

FP_DOUBLE_OPS = {"movsd", "addsd", "subsd", "mulsd", "divsd", "sqrtsd", "minsd", "maxsd", "cvtsi2sd", "cvtsi2sdq", "cvtsi2sdl", "cvtss2sd", "ucomisd", "comisd"}
FP_FLOAT_OPS = {"movss", "addss", "subss", "mulss", "divss", "sqrtss", "minss", "maxss", "cvtsi2ss", "cvtsi2ssq", "cvtsi2ssl", "cvtsd2ss", "ucomiss", "comiss"}
FP_MATH_DOUBLE_APIS = {"log2", "log", "log10", "exp", "pow", "sin", "cos", "tan", "sqrt", "floor", "ceil", "fabs"}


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


def _load_text_symbols(dll_path: str) -> List[Tuple[int, str, str]]:
    res = subprocess.run([pe_cfg.NM, "-n", dll_path], capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"nm fehlgeschlagen fuer {dll_path}: {res.stderr.strip()}")
    by_addr: Dict[int, Tuple[str, str]] = {}
    for line in res.stdout.splitlines():
        parts = line.strip().split()
        if len(parts) < 3 or not re.fullmatch(r"[0-9a-fA-F]+", parts[0]):
            continue
        addr = int(parts[0], 16)
        st, name = parts[1], parts[2]
        if addr == 0 or st not in {"T", "t"} or name.startswith(".") or name in {"__IAT_start__", "__IAT_end__", "__image_base__"}:
            continue
        prev = by_addr.get(addr)
        if prev is None or (st == "T" and prev[0] == "t"):
            by_addr[addr] = (st, name)
    return [(a, t, n) for a, (t, n) in sorted(by_addr.items())]


def _disassemble_all(dll_path: str) -> List[dict]:
    res = subprocess.run([pe_cfg.OBJDUMP, "-d", "--no-show-raw-insn", dll_path], capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"objdump fehlgeschlagen fuer {dll_path}: {res.stderr.strip()}")
    insns: List[dict] = []
    for line in res.stdout.splitlines():
        im = pe_cfg.INSN_RE.match(line)
        if not im:
            continue
        mn, ops = pe_cfg.strip_prefixes(im.group(2), (im.group(3) or "").strip())
        insns.append(
            {
                "addr": int(im.group(1), 16),
                "mnemonic": mn,
                "operands": ops,
                "comment_addr": int(im.group(4), 16) if im.group(4) else None,
            }
        )
    return insns


def _reg_width_bytes(reg_raw: str) -> int:
    r = reg_raw.lower()
    if r.startswith("xmm"):
        return 16
    if r.startswith(("r",)) and r[1:].isdigit():
        return 8
    if r.endswith("d") and r[1:-1].isdigit():
        return 4
    if r.endswith("w") and r[1:-1].isdigit():
        return 2
    if r.endswith("b") and r[1:-1].isdigit():
        return 1
    if r in {"rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp"}:
        return 8
    if r in {"eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp"}:
        return 4
    if r in {"ax", "bx", "cx", "dx", "si", "di", "bp", "sp"}:
        return 2
    if r in {"al", "ah", "bl", "bh", "cl", "ch", "dl", "dh", "sil", "dil", "bpl", "spl"}:
        return 1
    return 8


def _mem_width_bytes(mn: str, partner_op: Optional[str]) -> int:
    m = mn.lower()
    if m.startswith(("movzbl", "movsbl", "movzbq", "movsbq", "set")):
        return 1
    if m.startswith(("movzwl", "movswl", "movzwq", "movswq")):
        return 2
    if m == "movslq":
        return 4
    if m.endswith("sd") and m in FP_DOUBLE_OPS:
        return 8
    if m.endswith("ss") and m in FP_FLOAT_OPS:
        return 4
    if m in {"movaps", "movups", "movapd", "movupd", "movdqa", "movdqu"}:
        return 16
    if m.endswith("b") and m not in {"sub", "jb"}:
        return 1
    if m.endswith("w"):
        return 2
    if m.endswith("l") and m not in {"call", "mul", "imul", "rol", "shl", "sal", "cmpl"}:
        return 4
    if m == "cmpl":
        return 4
    if m.endswith("q"):
        return 8
    if partner_op:
        rm = REG_ONLY_RE.match(partner_op)
        if rm:
            return _reg_width_bytes(rm.group(1))
    return 8


def _build_local_cfg(insns: List[dict], pe=None) -> Tuple[List[dict], Dict[int, List[int]]]:
    """Zerlegt Funktionsinstruktionen in Basic Blocks (id -> insns, id -> succs), inkl. gehoisteter JTs."""
    if not insns:
        return [], {}
    addrs = {i["addr"] for i in insns}
    addr_to_idx = {i["addr"]: idx for idx, i in enumerate(insns)}
    func_start = insns[0]["addr"]
    func_end = insns[-1]["addr"]
    # Optionale gehoistete RIP-relative Jump-Table-Ziele vorab finden (z.B. cff_mix)
    jt_targets_by_jmp: Dict[int, List[int]] = {}
    if pe is not None:
        rdata_leas: List[int] = [
            ins["comment_addr"]
            for ins in insns
            if ins["mnemonic"] in {"lea", "leaq", "leal"}
            and "(%rip)" in ins["operands"]
            and ins["comment_addr"] is not None
        ]
        # Nur fuer Funktionen mit indirektem jmp *%reg aktivieren
        has_ind_jmp = any(ins["mnemonic"] in pe_cfg.UNCOND_JMP and pe_cfg.JMP_IND_RE.match(ins["operands"]) for ins in insns)
        if has_ind_jmp and rdata_leas:
            for i, ins in enumerate(insns):
                if ins["mnemonic"] not in pe_cfg.UNCOND_JMP or not pe_cfg.JMP_IND_RE.match(ins["operands"]):
                    continue
                target_reg = pe_cfg.norm_reg(pe_cfg.JMP_IND_RE.match(ins["operands"]).group(1))
                base_reg = None
                for k in range(i - 1, max(-1, i - 6), -1):
                    p = insns[k]
                    if p["mnemonic"] in {"add", "addq"}:
                        am = pe_cfg.ADD_TBL_RE.match(p["operands"])
                        if am and pe_cfg.norm_reg(am.group(2)) == target_reg:
                            base_reg = pe_cfg.norm_reg(am.group(1))
                            break
                if not base_reg:
                    continue
                tbl_va = None
                for k in range(i - 1, -1, -1):
                    p = insns[k]
                    if p["mnemonic"] in {"lea", "leaq"}:
                        lm = pe_cfg.RIP_LEA_RE.match(p["operands"])
                        if lm and pe_cfg.norm_reg(lm.group(1)) == base_reg and p["comment_addr"] is not None:
                            tbl_va = p["comment_addr"]
                            break
                if tbl_va is None:
                    continue
                tgts: List[int] = []
                for slot in range(64):
                    rel = pe.read_i32_va(tbl_va + slot * 4)
                    if rel is None:
                        break
                    tgt = tbl_va + rel
                    if func_start <= tgt <= func_end and tgt in addrs:
                        tgts.append(tgt)
                    else:
                        break
                if tgts:
                    jt_targets_by_jmp[ins["addr"]] = sorted(set(tgts))

    leaders: Set[int] = {insns[0]["addr"]}
    for idx, ins in enumerate(insns):
        mn = ins["mnemonic"]
        if mn in pe_cfg.COND_JCC or mn in pe_cfg.UNCOND_JMP:
            tm = TARGET_HEX_RE.match(ins["operands"])
            if tm:
                tgt = int(tm.group(1), 16)
                if tgt in addrs:
                    leaders.add(tgt)
            for tgt in jt_targets_by_jmp.get(ins["addr"], []):
                leaders.add(tgt)
            if idx + 1 < len(insns):
                leaders.add(insns[idx + 1]["addr"])
        elif mn in pe_cfg.RET_OPS or mn in pe_cfg.TERM_ONLY_OPS:
            if idx + 1 < len(insns):
                leaders.add(insns[idx + 1]["addr"])
    s_leaders = sorted(leaders)
    addr_to_bid: Dict[int, int] = {}
    blocks: List[dict] = []
    for bid, start in enumerate(s_leaders):
        si = addr_to_idx[start]
        ei = addr_to_idx[s_leaders[bid + 1]] if bid + 1 < len(s_leaders) else len(insns)
        b_ins = insns[si:ei]
        for ins in b_ins:
            addr_to_bid[ins["addr"]] = bid
        blocks.append({"id": bid, "insns": b_ins})
    succs: Dict[int, List[int]] = {}
    for b in blocks:
        last = b["insns"][-1]
        mn = last["mnemonic"]
        nxt_id = b["id"] + 1 if b["id"] + 1 < len(blocks) else None
        out: List[int] = []
        if mn in pe_cfg.RET_OPS or mn in pe_cfg.TERM_ONLY_OPS:
            pass
        elif mn in pe_cfg.UNCOND_JMP:
            if last["addr"] in jt_targets_by_jmp:
                for tgt in jt_targets_by_jmp[last["addr"]]:
                    if tgt in addr_to_bid:
                        out.append(addr_to_bid[tgt])
            else:
                tm = TARGET_HEX_RE.match(last["operands"])
                if tm:
                    tgt = int(tm.group(1), 16)
                    if tgt in addr_to_bid:
                        out.append(addr_to_bid[tgt])
        elif mn in pe_cfg.COND_JCC:
            tm = TARGET_HEX_RE.match(last["operands"])
            if tm:
                tgt = int(tm.group(1), 16)
                if tgt in addr_to_bid:
                    out.append(addr_to_bid[tgt])
            if nxt_id is not None:
                out.append(nxt_id)
        else:
            if nxt_id is not None:
                out.append(nxt_id)
        succs[b["id"]] = sorted(set(out))
    return blocks, succs


def _widen_prov(dst_set: Set[tuple], src_set: Set[tuple]) -> bool:
    """Lattice-Widening: kollabiert verschiedene Offsets desselben Arg-Slots auf None (Array/Buffer-Zeiger)."""
    if not src_set:
        return False
    before = set(dst_set)
    by_key: Dict[Tuple[str, int], Set[Optional[int]]] = defaultdict(set)
    for k, sl, off in dst_set | src_set:
        by_key[(k, sl)].add(off)
    merged: Set[tuple] = set()
    for (k, sl), offs in by_key.items():
        if None in offs or len(offs) > 1:
            merged.add((k, sl, None))
        else:
            merged.add((k, sl, next(iter(offs))))
    if merged != before:
        dst_set.clear()
        dst_set.update(merged)
        return True
    return False


def _merge_state(dst: dict, src: dict) -> bool:
    changed = False
    for reg, vals in src["regs"].items():
        if vals:
            cur = dst["regs"].setdefault(reg, set())
            if _widen_prov(cur, vals):
                changed = True
    for slot, vals in src["stack"].items():
        if vals:
            cur = dst["stack"].setdefault(slot, set())
            if _widen_prov(cur, vals):
                changed = True
    for k in ("ret_int", "ret_flt", "ret_int_w", "ret_last"):
        # konservative Vereinigung fuer Return-Pfade
        if k == "ret_int" and src["ret_int"] and not dst["ret_int"]:
            dst["ret_int"] = True
            changed = True
        elif k == "ret_flt" and src["ret_flt"] and not dst["ret_flt"]:
            dst["ret_flt"] = True
            changed = True
        elif k == "ret_int_w" and src["ret_int_w"] > dst["ret_int_w"]:
            dst["ret_int_w"] = src["ret_int_w"]
            changed = True
        elif k == "ret_last" and src["ret_last"] != dst["ret_last"]:
            if dst["ret_last"] is None:
                dst["ret_last"] = src["ret_last"]
                changed = True
    return changed


def _clone_state(st: dict) -> dict:
    return {
        "regs": {k: set(v) for k, v in st["regs"].items() if v},
        "stack": {k: set(v) for k, v in st["stack"].items() if v},
        "ret_int": st["ret_int"],
        "ret_flt": st["ret_flt"],
        "ret_int_w": st["ret_int_w"],
        "ret_last": st["ret_last"],
    }


def _analyze_single_func(
    f_name: str,
    f_va: int,
    f_end: int,
    insns: List[dict],
    is_exported: bool,
    pe,
    iat_thunks: Dict[int, int],
    sym_by_addr: Dict[int, str],
    callee_summaries: Dict[str, dict],
) -> dict:
    blocks, succs = _build_local_cfg(insns, pe=pe)
    if not blocks:
        return {"name": f_name, "exported": is_exported, "params": [], "return_type": "void"}

    # Pro Parameter-Slot (0..3 int/ptr, 10..13 float) gesammelte Evidenz
    used_int_slots: Set[int] = set()
    used_flt_slots: Set[int] = set()
    slot_widths: Dict[int, Set[int]] = defaultdict(set)
    slot_is_ptr: Set[int] = set()
    slot_is_array: Set[int] = set()
    slot_array_width: Dict[int, int] = {}
    slot_fields: Dict[int, Dict[int, dict]] = defaultdict(dict)
    slot_modes: Dict[int, Set[str]] = defaultdict(set)
    slot_null_checked: Set[int] = set()
    ret_int_paths = 0
    ret_flt_paths = 0
    ret_none_paths = 0
    ret_widths: Set[int] = set()
    ret_last_kinds: Set[str] = set()

    # Initialzustand: MS-x64 ABI
    entry_state = {
        "regs": {
            "rcx": {("i", 0, 0)},
            "rdx": {("i", 1, 0)},
            "r8": {("i", 2, 0)},
            "r9": {("i", 3, 0)},
            "xmm0": {("f", 0, 0)},
            "xmm1": {("f", 1, 0)},
            "xmm2": {("f", 2, 0)},
            "xmm3": {("f", 3, 0)},
        },
        "stack": {},
        "ret_int": False,
        "ret_flt": False,
        "ret_int_w": 0,
        "ret_last": None,
    }

    in_states: Dict[int, dict] = {0: _clone_state(entry_state)}
    work: List[int] = [0]
    iterations = 0
    max_iters = max(200, len(blocks) * 20)

    def mark_use(prov_set: Set[tuple], width_hint: Optional[int] = None) -> None:
        for p in prov_set:
            kind, slot, _off = p
            if kind == "i":
                used_int_slots.add(slot)
                if width_hint:
                    slot_widths[slot].add(width_hint)
            elif kind == "f":
                used_flt_slots.add(slot)

    def record_mem(prov_set: Set[tuple], disp: int, indexed: bool, width: int, mode: str) -> None:
        for kind, slot, base_off in prov_set:
            if kind != "i":
                continue
            used_int_slots.add(slot)
            slot_is_ptr.add(slot)
            slot_modes[slot].add(mode)
            if indexed:
                slot_is_array.add(slot)
                slot_array_width[slot] = max(slot_array_width.get(slot, 0), width)
                continue
            if base_off is None:
                slot_is_array.add(slot)
                slot_array_width[slot] = max(slot_array_width.get(slot, 0), width)
                continue
            eff = base_off + disp
            if eff < 0:
                continue
            rec = slot_fields[slot].get(eff)
            if rec is None:
                slot_fields[slot][eff] = {"offset": eff, "width": width, "modes": {mode}}
            else:
                rec["width"] = max(rec["width"], width)
                rec["modes"].add(mode)

    def _resolve_call_name(ins: dict) -> Optional[str]:
        ops = ins["operands"]
        if pe_cfg.CALL_RIP_RE.match(ops) and ins["comment_addr"] in pe.iat_map:
            sym = pe.iat_map[ins["comment_addr"]]
            return sym[6:] if sym.startswith("__imp_") else sym
        tm = TARGET_HEX_RE.match(ops)
        if tm:
            tgt = int(tm.group(1), 16)
            if tgt in iat_thunks:
                sym = pe.iat_map[iat_thunks[tgt]]
                return sym[6:] if sym.startswith("__imp_") else sym
            if tgt in sym_by_addr:
                return sym_by_addr[tgt]
        return None

    while work and iterations < max_iters:
        iterations += 1
        bid = work.pop(0)
        st = _clone_state(in_states[bid])
        b_ins = blocks[bid]["insns"]

        for ins in b_ins:
            mn = ins["mnemonic"].lower()
            ops_str = ins["operands"]
            if mn in pe_cfg.NOP_OPS:
                continue
            ops = pe_cfg.split_operands(ops_str)

            # Frame-Pointer/Stack-Pointer-Modifikationen ignorieren fuer Provenance (ausser mov %rsp,%rbp)
            if mn in pe_cfg.RET_OPS:
                if st["ret_last"] == "flt":
                    ret_flt_paths += 1
                elif st["ret_last"] == "int":
                    ret_int_paths += 1
                    if st["ret_int_w"]:
                        ret_widths.add(st["ret_int_w"])
                elif st["ret_flt"] and not st["ret_int"]:
                    ret_flt_paths += 1
                elif st["ret_int"]:
                    ret_int_paths += 1
                    if st["ret_int_w"]:
                        ret_widths.add(st["ret_int_w"])
                else:
                    ret_none_paths += 1
                if st["ret_last"]:
                    ret_last_kinds.add(st["ret_last"])
                continue

            if mn in pe_cfg.CALL_OPS:
                callee = _resolve_call_name(ins)
                csum = callee_summaries.get(callee) if callee else None
                if csum:
                    for cp in csum["params"]:
                        if cp["class"] == "int_or_ptr" and cp["slot"] < 4:
                            aregs = st["regs"].get(INT_ARG_REGS[cp["slot"]], set())
                            if aregs:
                                mark_use(aregs, cp.get("width_bytes"))
                                if cp.get("is_ptr"):
                                    for f in cp.get("fields", []):
                                        record_mem(aregs, f["offset"], False, f["width"], f["mode"])
                                    if cp.get("is_array"):
                                        record_mem(aregs, 0, True, cp.get("elem_width", 1), "R")
                        elif cp["class"] == "float" and cp["slot"] < 4:
                            fregs = st["regs"].get(FLT_ARG_REGS[cp["slot"]], set())
                            if fregs:
                                mark_use(fregs)
                else:
                    # Unbekannter/externer Call: potenzieller Gebrauch uebergebener Argumente ignorieren,
                    # ausser bei klaren direkten Weiterreichungen? Nein, konservativ keine falschen Params!
                    pass
                for r in CALLER_SAVED:
                    st["regs"].pop(r, None)
                if callee and callee in FP_MATH_DOUBLE_APIS:
                    st["ret_flt"] = True
                    st["ret_last"] = "flt"
                elif csum and csum["return_type"] in {"double", "float"}:
                    st["ret_flt"] = True
                    st["ret_last"] = "flt"
                elif csum and csum["return_type"] != "void":
                    st["ret_int"] = True
                    st["ret_int_w"] = 64 if "64" in csum["return_type"] else 32
                    st["ret_last"] = "int"
                else:
                    # API-Call (z.B. GetDiskFreeSpaceExA) setzt EAX; nicht allein als Return werten,
                    # ausser spaeter explizit benutzt/zurueckgegeben
                    st["ret_int"] = True
                    st["ret_int_w"] = max(st["ret_int_w"], 32)
                continue

            if mn in {"push", "pushq", "pushl"}:
                continue
            if mn in {"pop", "popq", "popl"}:
                if ops:
                    rm = REG_ONLY_RE.match(ops[0])
                    if rm:
                        nr = pe_cfg.norm_reg(rm.group(1))
                        if nr:
                            st["regs"].pop(nr, None)
                continue

            # Zwei Operanden (AT&T: src, dst)
            if len(ops) == 2:
                src, dst = ops[0], ops[1]
                src_m = MEM_FULL_RE.match(src)
                dst_m = MEM_FULL_RE.match(dst)
                src_r = REG_ONLY_RE.match(src)
                dst_r = REG_ONLY_RE.match(dst)
                src_imm = IMM_RE.match(src)

                # Sonderfall: mov reg, reg (reine Alias-Kopie -> kein voreiliges mark_use)
                if mn in {"mov", "movq", "movl", "movw", "movb", "movabs", "movabsq", "movapd", "movaps", "movsd", "movss"} and src_r and dst_r:
                    sn = pe_cfg.norm_reg(src_r.group(1))
                    dn = pe_cfg.norm_reg(dst_r.group(1))
                    if sn and dn:
                        if sn in st["regs"]:
                            w = _reg_width_bytes(src_r.group(1))
                            # Merke schmalere Nutzung (z.B. mov %edx, %ecx -> 32-bit Hinweis)
                            if w == 4 and not dn.startswith("xmm"):
                                mark_use(st["regs"][sn], 4)
                            st["regs"][dn] = set(st["regs"][sn])
                        else:
                            st["regs"].pop(dn, None)
                        if dn == "rax":
                            st["ret_int"] = True
                            st["ret_int_w"] = _reg_width_bytes(dst_r.group(1)) * 8
                            st["ret_last"] = "int"
                        elif dn == "xmm0" and mn in FP_DOUBLE_OPS | FP_FLOAT_OPS | {"movapd", "movaps"}:
                            st["ret_flt"] = True
                            st["ret_last"] = "flt"
                    continue

                # Sonderfall: xor %reg, %reg (Zero-Idiom)
                if mn in pe_cfg.IDIOM_ZERO_OPS and src_r and dst_r and src_r.group(1) == dst_r.group(1):
                    dn = pe_cfg.norm_reg(dst_r.group(1))
                    if dn:
                        st["regs"].pop(dn, None)
                        if dn == "rax":
                            st["ret_int"] = True
                            st["ret_int_w"] = _reg_width_bytes(dst_r.group(1)) * 8
                            st["ret_last"] = "int"
                        elif dn == "xmm0":
                            st["ret_flt"] = True
                            st["ret_last"] = "flt"
                    continue

                # LEA: Offsets propagieren, aber NICHT dereferenzieren
                if mn in {"lea", "leaq", "leal"} and dst_r:
                    dn = pe_cfg.norm_reg(dst_r.group(1))
                    if src_m and dn:
                        disp = int(src_m.group(1), 0) if src_m.group(1) else 0
                        base = pe_cfg.norm_reg(src_m.group(2))
                        idx_r = pe_cfg.norm_reg(src_m.group(3)) if src_m.group(3) else None
                        if base in {"rsp", "rbp"}:
                            st["regs"].pop(dn, None)
                        elif base and base in st["regs"]:
                            out_p: Set[tuple] = set()
                            for k, sl, boff in st["regs"][base]:
                                if idx_r is not None or boff is None:
                                    out_p.add((k, sl, None))
                                else:
                                    out_p.add((k, sl, boff + disp))
                            st["regs"][dn] = out_p
                        else:
                            st["regs"].pop(dn, None)
                    elif dn:
                        st["regs"].pop(dn, None)
                    if dn == "rax":
                        st["ret_int"] = True
                        st["ret_int_w"] = _reg_width_bytes(dst_r.group(1)) * 8
                        st["ret_last"] = "int"
                    continue

                # Spill auf Stack-Slot: mov %arg, disp(%rsp/%rbp)
                if mn in {"mov", "movq", "movl", "movsd", "movss"} and src_r and dst_m:
                    base = pe_cfg.norm_reg(dst_m.group(2))
                    disp = int(dst_m.group(1), 0) if dst_m.group(1) else 0
                    sn = pe_cfg.norm_reg(src_r.group(1))
                    if base in {"rsp", "rbp"} and not dst_m.group(3) and sn:
                        slot_key = (base, disp)
                        if sn in st["regs"]:
                            st["stack"][slot_key] = set(st["regs"][sn])
                        else:
                            st["stack"].pop(slot_key, None)
                        continue

                # Reload von Stack-Slot: mov disp(%rsp/%rbp), %reg
                if mn in {"mov", "movq", "movl", "movsd", "movss"} and src_m and dst_r:
                    base = pe_cfg.norm_reg(src_m.group(2))
                    disp = int(src_m.group(1), 0) if src_m.group(1) else 0
                    dn = pe_cfg.norm_reg(dst_r.group(1))
                    if base in {"rsp", "rbp"} and not src_m.group(3) and dn:
                        slot_key = (base, disp)
                        if slot_key in st["stack"]:
                            st["regs"][dn] = set(st["stack"][slot_key])
                        else:
                            st["regs"].pop(dn, None)
                        continue

                # Pointer-Dereferenz im Source-Operanden
                if src_m:
                    disp = int(src_m.group(1), 0) if src_m.group(1) else 0
                    base = pe_cfg.norm_reg(src_m.group(2))
                    indexed = src_m.group(3) is not None
                    if base and base not in {"rsp", "rbp", "rip"} and base in st["regs"]:
                        w = _mem_width_bytes(mn, dst)
                        record_mem(st["regs"][base], disp, indexed, w, "R")

                # Pointer-Dereferenz im Ziel-Operanden
                if dst_m:
                    disp = int(dst_m.group(1), 0) if dst_m.group(1) else 0
                    base = pe_cfg.norm_reg(dst_m.group(2))
                    indexed = dst_m.group(3) is not None
                    if base and base not in {"rsp", "rbp", "rip"} and base in st["regs"]:
                        w = _mem_width_bytes(mn, src)
                        if mn in pe_cfg.USE_ONLY_2OP:
                            mode = "R"
                        elif mn in pe_cfg.DEF_ONLY_2OP:
                            mode = "W"
                        else:
                            mode = "RW"
                        record_mem(st["regs"][base], disp, indexed, w, mode)

                # test %r, %r / cmp $imm, %r -> Parameter genutzt (+ Null-Check-Hinweis)
                if mn in pe_cfg.USE_ONLY_2OP:
                    for op in (src, dst):
                        rm = REG_ONLY_RE.match(op)
                        if rm:
                            rn = pe_cfg.norm_reg(rm.group(1))
                            if rn and rn in st["regs"]:
                                mark_use(st["regs"][rn], _reg_width_bytes(rm.group(1)))
                                if mn.startswith("test") or (src_imm and int(src_imm.group(1), 0) == 0):
                                    for k, sl, _o in st["regs"][rn]:
                                        if k == "i":
                                            slot_null_checked.add(sl)
                    continue

                # Arithmetik / Bitops / Shift / mov-from-imm
                if src_r:
                    sn = pe_cfg.norm_reg(src_r.group(1))
                    if sn and sn in st["regs"]:
                        mark_use(st["regs"][sn], _reg_width_bytes(src_r.group(1)))
                if dst_r:
                    dn = pe_cfg.norm_reg(dst_r.group(1))
                    if dn:
                        if mn in pe_cfg.USE_DEF_2OP or mn.startswith("cmov"):
                            if dn in st["regs"]:
                                mark_use(st["regs"][dn], _reg_width_bytes(dst_r.group(1)))
                            # Zeiger-Inkrement (z.B. add $1, %rcx): Offset aktualisieren
                            if mn in {"add", "addq"} and src_imm and dn in st["regs"]:
                                inc_v = int(src_imm.group(1), 0)
                                new_p: Set[tuple] = set()
                                for k, sl, boff in st["regs"][dn]:
                                    new_p.add((k, sl, (boff + inc_v) if boff is not None else None))
                                st["regs"][dn] = new_p
                            else:
                                st["regs"].pop(dn, None)
                        elif mn in pe_cfg.DEF_ONLY_2OP:
                            st["regs"].pop(dn, None)

                        if dn == "rax":
                            st["ret_int"] = True
                            st["ret_int_w"] = _reg_width_bytes(dst_r.group(1)) * 8
                            st["ret_last"] = "int"
                        elif dn == "xmm0" and (mn in FP_DOUBLE_OPS or mn in FP_FLOAT_OPS):
                            st["ret_flt"] = True
                            st["ret_last"] = "flt"
                continue

            # Ein Operand (neg, not, inc, dec, mul, div, set*)
            if len(ops) == 1:
                op0 = ops[0]
                rm = REG_ONLY_RE.match(op0)
                mm = MEM_FULL_RE.match(op0)
                if mm:
                    base = pe_cfg.norm_reg(mm.group(2))
                    disp = int(mm.group(1), 0) if mm.group(1) else 0
                    if base and base not in {"rsp", "rbp", "rip"} and base in st["regs"]:
                        mode = "W" if mn.startswith("set") else "RW"
                        record_mem(st["regs"][base], disp, mm.group(3) is not None, _mem_width_bytes(mn, None), mode)
                elif rm:
                    rn = pe_cfg.norm_reg(rm.group(1))
                    if rn and rn in st["regs"]:
                        mark_use(st["regs"][rn], _reg_width_bytes(rm.group(1)))
                    if mn in {"mul", "mull", "mulq", "div", "divl", "divq", "idiv", "idivl", "idivq"}:
                        st["regs"].pop("rax", None)
                        st["regs"].pop("rdx", None)
                        st["ret_int"] = True
                        st["ret_int_w"] = _reg_width_bytes(rm.group(1)) * 8
                        st["ret_last"] = "int"
                    elif rn:
                        if rn == "rax":
                            st["ret_int"] = True
                            st["ret_int_w"] = _reg_width_bytes(rm.group(1)) * 8
                            st["ret_last"] = "int"
                        st["regs"].pop(rn, None)
                continue

            # Drei Operanden (z.B. imul $imm, %src, %dst)
            if len(ops) == 3:
                for op in ops[:2]:
                    rm = REG_ONLY_RE.match(op)
                    if rm:
                        rn = pe_cfg.norm_reg(rm.group(1))
                        if rn and rn in st["regs"]:
                            mark_use(st["regs"][rn], _reg_width_bytes(rm.group(1)))
                rm_d = REG_ONLY_RE.match(ops[2])
                if rm_d:
                    dn = pe_cfg.norm_reg(rm_d.group(1))
                    if dn:
                        st["regs"].pop(dn, None)
                        if dn == "rax":
                            st["ret_int"] = True
                            st["ret_int_w"] = _reg_width_bytes(rm_d.group(1)) * 8
                            st["ret_last"] = "int"

        for nxt in succs.get(bid, []):
            if nxt not in in_states:
                in_states[nxt] = _clone_state(st)
                work.append(nxt)
            else:
                if _merge_state(in_states[nxt], st):
                    work.append(nxt)

    # Parameter zusammenstellen (MS-x64 belegt Slots 0..max_slot positionell)
    used_all = used_int_slots | used_flt_slots
    params: List[dict] = []
    if used_all:
        max_slot = max(used_all)
        for slot in range(max_slot + 1):
            if slot in used_flt_slots and slot not in used_int_slots:
                params.append(
                    {
                        "slot": slot,
                        "reg": FLT_ARG_REGS[slot],
                        "class": "float",
                        "c_type": "double",
                        "is_ptr": False,
                        "is_array": False,
                        "fields": [],
                    }
                )
            else:
                is_ptr = slot in slot_is_ptr
                is_arr = slot in slot_is_array
                fields_raw = slot_fields.get(slot, {})
                fields_out = []
                for off in sorted(fields_raw):
                    fr = fields_raw[off]
                    modes = sorted(fr["modes"])
                    mode = "RW" if ("RW" in modes or ("R" in modes and "W" in modes)) else modes[0]
                    fields_out.append({"offset": off, "offset_hex": hex(off), "width": fr["width"], "mode": mode})
                all_byte_walk = is_arr and all(f["width"] == 1 for f in fields_out)
                has_struct = bool(fields_out) and not all_byte_walk and (len(fields_out) >= 2 or (len(fields_out) == 1 and fields_out[0]["offset"] > 0))
                all_modes = slot_modes.get(slot, set())
                is_const = bool(all_modes) and all_modes == {"R"}
                min_size = max((f["offset"] + f["width"] for f in fields_out), default=0)
                if has_struct:
                    ctype = f"recovered_{f_name}_arg{slot}_t *"
                    if is_const:
                        ctype = "const " + ctype
                elif is_ptr:
                    ew = fields_out[0]["width"] if (fields_out and not is_arr) else slot_array_width.get(slot, 1)
                    base_t = {1: "uint8_t", 2: "uint16_t", 4: "uint32_t", 8: "uint64_t", 16: "uint8_t"}.get(ew, "uint8_t")
                    ctype = ("const " if is_const else "") + base_t + " *"
                else:
                    ws = slot_widths.get(slot, set())
                    if ws and max(ws) <= 4:
                        ctype = "uint32_t"
                        wb = 4
                    else:
                        ctype = "uint64_t"
                        wb = 8
                    params.append(
                        {
                            "slot": slot,
                            "reg": INT_ARG_REGS[slot],
                            "class": "int_or_ptr",
                            "c_type": ctype,
                            "width_bytes": wb,
                            "is_ptr": False,
                            "is_array": False,
                            "null_checked": slot in slot_null_checked,
                            "fields": [],
                        }
                    )
                    continue
                params.append(
                    {
                        "slot": slot,
                        "reg": INT_ARG_REGS[slot],
                        "class": "int_or_ptr",
                        "c_type": ctype,
                        "width_bytes": 8,
                        "is_ptr": True,
                        "is_struct": has_struct,
                        "is_array": is_arr,
                        "elem_width": slot_array_width.get(slot, fields_out[0]["width"] if fields_out else 1),
                        "read_only": is_const,
                        "null_checked": slot in slot_null_checked,
                        "min_struct_size": min_size,
                        "fields": fields_out,
                    }
                )

    # Rueckgabetyp bestimmen
    if ret_flt_paths > 0 and ("flt" in ret_last_kinds or ret_int_paths == 0):
        ret_type = "double"
    elif ret_int_paths > 0:
        rw = max(ret_widths) if ret_widths else 64
        ret_type = "uint32_t" if rw <= 32 else "uint64_t"
    else:
        ret_type = "void"

    return {
        "name": f_name,
        "start_addr": hex(f_va),
        "end_addr": hex(f_end),
        "insn_count": len(insns),
        "exported": is_exported,
        "param_count": len(params),
        "params": params,
        "return_type": ret_type,
        "ret_paths": {"int": ret_int_paths, "float": ret_flt_paths, "unwritten": ret_none_paths},
        "ret_written_all_paths": ret_none_paths == 0 or (ret_int_paths == 0 and ret_flt_paths == 0),
    }


def analyze_dll_protos(dll_path: str, func_filter: Optional[str] = None) -> dict:
    pe = pe_cfg.PeImageInfo(dll_path)
    exports = _parse_exports(pe)
    text_syms = _load_text_symbols(dll_path)
    all_insns = _disassemble_all(dll_path)
    text_sec = next((s for s in pe.sections if s[0] == ".text"), None)
    text_end = pe.image_base + text_sec[1] + text_sec[2] if text_sec else (all_insns[-1]["addr"] + 1 if all_insns else 0)

    func_insns: Dict[int, List[dict]] = {}
    addr_to_end: Dict[int, int] = {}
    idx = 0
    for s_i, (s_va, _st, _sn) in enumerate(text_syms):
        end_va = text_syms[s_i + 1][0] if s_i + 1 < len(text_syms) else text_end
        addr_to_end[s_va] = end_va
        while idx < len(all_insns) and all_insns[idx]["addr"] < s_va:
            idx += 1
        bucket: List[dict] = []
        while idx < len(all_insns) and all_insns[idx]["addr"] < end_va:
            bucket.append(all_insns[idx])
            idx += 1
        func_insns[s_va] = bucket

    iat_thunks: Dict[int, int] = {}
    for s_va, _st, _sn in text_syms:
        ins_list = [i for i in func_insns.get(s_va, []) if i["mnemonic"] not in pe_cfg.NOP_OPS]
        if len(ins_list) == 1 and ins_list[0]["mnemonic"] in pe_cfg.UNCOND_JMP and JMP_RIP_RE.match(ins_list[0]["operands"]):
            if ins_list[0]["comment_addr"] in pe.iat_map:
                iat_thunks[s_va] = ins_list[0]["comment_addr"]

    crt_tail_start: Optional[int] = None
    for s_va, _st, s_name in text_syms:
        if s_va in iat_thunks or s_name in {"__do_global_dtors", "__do_global_ctors", "_fpreset"}:
            if crt_tail_start is None or s_va < crt_tail_start:
                crt_tail_start = s_va

    sym_by_addr = {a: n for a, _t, n in text_syms}
    user_syms: List[Tuple[int, str]] = []
    for s_va, _st, s_name in text_syms:
        if s_va in iat_thunks:
            continue
        if s_name in exports or (
            s_name not in CRT_SKIP
            and not s_name.startswith(("__", "_pei386", "_FindPE", "_GetPE", "_IsNonwritable", "mark_section", "restore_modified"))
            and (crt_tail_start is None or s_va < crt_tail_start)
        ):
            user_syms.append((s_va, s_name))

    # 2-Pass-Fixpunkt fuer interprozedurale Argument-/Struct-Weitergabe (z.B. Wrapper -> Helper)
    summaries: Dict[str, dict] = {}
    for _pass in range(2):
        new_summaries: Dict[str, dict] = {}
        for f_va, f_name in user_syms:
            new_summaries[f_name] = _analyze_single_func(
                f_name,
                f_va,
                addr_to_end[f_va],
                func_insns.get(f_va, []),
                f_name in exports,
                pe,
                iat_thunks,
                sym_by_addr,
                summaries,
            )
        summaries = new_summaries

    ordered = [summaries[n] for _a, n in user_syms]
    if func_filter:
        ordered = [f for f in ordered if f["name"] == func_filter]
        if not ordered:
            raise ValueError(f"Funktion '{func_filter}' nicht gefunden in {dll_path}")

    return {
        "dll": str(Path(dll_path).name),
        "image_base": hex(pe.image_base),
        "function_count": len(ordered),
        "functions": ordered,
    }


def _c_field_type(width: int) -> Tuple[str, str]:
    if width == 1:
        return "uint8_t", ""
    if width == 2:
        return "uint16_t", ""
    if width == 4:
        return "uint32_t", ""
    if width == 8:
        return "uint64_t", ""
    return "uint8_t", f"[{width}]"


def render_header(rep: dict) -> str:
    guard = re.sub(r"[^A-Z0-9]", "_", rep["dll"].upper()) + "_RECOVERED_H"
    lines = [
        f"#ifndef {guard}",
        f"#define {guard}",
        "",
        "/* Automatisch rekonstruiert aus x86-64-Disassembly (MS-x64 ABI). */",
        "#include <stddef.h>",
        "#include <stdint.h>",
        "",
    ]
    protos: List[str] = []
    for fn in rep["functions"]:
        fn_name = fn["name"]
        arg_decls: List[str] = []
        for p in fn["params"]:
            if p.get("is_struct"):
                sname = f"recovered_{fn_name}_arg{p['slot']}_t"
                lines.append(f"/* min_size = {p['min_struct_size']} B (0x{p['min_struct_size']:x}) */")
                lines.append(f"typedef struct recovered_{fn_name}_arg{p['slot']}_s {{")
                cursor = 0
                for fld in p["fields"]:
                    off = fld["offset"]
                    w = fld["width"]
                    if off > cursor:
                        gap = off - cursor
                        lines.append(f"    uint8_t _pad_0x{cursor:x}[{gap}];")
                        cursor = off
                    if off < cursor:
                        continue
                    ty, arr = _c_field_type(w)
                    lines.append(f"    {ty} field_0x{off:x}{arr}; /* {fld['mode']}, {w} B */")
                    cursor = off + w
                lines.append(f"}} {sname};")
                lines.append("")
                qual = "const " if p.get("read_only") else ""
                arg_decls.append(f"{qual}{sname} *arg{p['slot']}")
            else:
                arg_decls.append(f"{p['c_type']} arg{p['slot']}" if not p["c_type"].endswith("*") else f"{p['c_type']}arg{p['slot']}")
        params_s = ", ".join(arg_decls) if arg_decls else "void"
        protos.append(f"{fn['return_type']} {fn_name}({params_s});")

    lines.extend(protos)
    lines.extend(["", f"#endif /* {guard} */"])
    return "\n".join(lines)


def render_text(rep: dict) -> str:
    lines = [f"DLL: {rep['dll']} (ImageBase={rep['image_base']}, Funktionen={rep['function_count']})"]
    for fn in rep["functions"]:
        ps = ", ".join(f"{p['reg']}:{p['c_type']}" for p in fn["params"]) or "void"
        partial = "" if fn["ret_written_all_paths"] else " [partial]"
        exp = " [EXP]" if fn["exported"] else ""
        lines.append(f"  {fn['name']}{exp}: {fn['return_type']}{partial} ({ps})")
        for p in fn["params"]:
            if p.get("fields"):
                fs = ", ".join(f"+0x{f['offset']:02x}:{f['width']}B:{f['mode']}" for f in p["fields"])
                lines.append(f"    arg{p['slot']} ({p['reg']}) min={p['min_struct_size']}B: {fs}")
    return "\n".join(lines)


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="MS-x64-ABI Parameter- & Struct-Offset-Recovery")
    ap.add_argument("--dll", required=True, help="Pfad zur eigenen ungeschuetzten Windows-x64-DLL")
    ap.add_argument("--func", help="Optionaler Funktionsname")
    ap.add_argument("--emit-header", action="store_true", help="Rekonstruierten C11-Header ausgeben")
    ap.add_argument("--json", action="store_true", help="JSON-Ausgabe")
    args = ap.parse_args(argv)

    rep = analyze_dll_protos(args.dll, func_filter=args.func)
    if args.json:
        print(json.dumps(rep, indent=2, ensure_ascii=False))
    elif args.emit_header:
        print(render_header(rep))
    else:
        print(render_text(rep))
    return 0


if __name__ == "__main__":
    sys.exit(main())
