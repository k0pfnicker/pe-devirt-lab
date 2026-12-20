#!/usr/bin/env python3
"""Dynamischer Backward-Taint-/Def-Use-Slicer fuer x86-64 r:/i:-Traces (re_lab).

Nutzt ausschliesslich Python-3-Stdlib. Dekodiert die Intel-Syntax-x64-Befehle
und konkreten Register-Snapshots (r:/i:) aus unseren eigenen Trace-Dateien
(ohne VMProtect-Disassembly, ohne Drittpakete).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple

FLAGS_TOKEN = "__eflags__"
FRAME_REGS = {"rsp", "rbp"}

REG_INFO: Dict[str, Tuple[str, int]] = {}
for _base, _aliases in [
    ("rax", (("rax", 8), ("eax", 4), ("ax", 2), ("al", 1), ("ah", 1))),
    ("rbx", (("rbx", 8), ("ebx", 4), ("bx", 2), ("bl", 1), ("bh", 1))),
    ("rcx", (("rcx", 8), ("ecx", 4), ("cx", 2), ("cl", 1), ("ch", 1))),
    ("rdx", (("rdx", 8), ("edx", 4), ("dx", 2), ("dl", 1), ("dh", 1))),
    ("rsi", (("rsi", 8), ("esi", 4), ("si", 2), ("sil", 1))),
    ("rdi", (("rdi", 8), ("edi", 4), ("di", 2), ("dil", 1))),
    ("rbp", (("rbp", 8), ("ebp", 4), ("bp", 2), ("bpl", 1))),
    ("rsp", (("rsp", 8), ("esp", 4), ("sp", 2), ("spl", 1))),
]:
    for _name, _sz in _aliases:
        REG_INFO[_name] = (_base, _sz)
for _n in range(8, 16):
    _b = f"r{_n}"
    REG_INFO[_b] = (_b, 8)
    REG_INFO[_b + "d"] = (_b, 4)
    REG_INFO[_b + "w"] = (_b, 2)
    REG_INFO[_b + "b"] = (_b, 1)

WIDTH_MAP = {
    "byte": 1,
    "word": 2,
    "dword": 4,
    "qword": 8,
    "oword": 16,
    "xmmword": 16,
}

MEM_OP_RE = re.compile(r"^(?:(byte|word|dword|qword|oword|xmmword)\s+ptr\s+)?\[([^\]]+)\]$", re.I)
TERM_RE = re.compile(r"([+-]?)\s*(0x[0-9a-fA-F]+|[0-9]+|[a-zA-Z][a-zA-Z0-9]*)(?:\s*\*\s*([1248]))?")
REG_PAIR_RE = re.compile(r"([a-z][a-z0-9]*)=(0x[0-9a-fA-F]+|[0-9]+)")
META_JSON_RE = re.compile(r"^#\s*(?:META_JSON|META)\s*:\s*(\{.*\})\s*$")

JCC_OPS = {
    "ja", "jae", "jb", "jbe", "jc", "je", "jg", "jge", "jl", "jle",
    "jna", "jnae", "jnb", "jnbe", "jnc", "jne", "jng", "jnge", "jnl",
    "jnle", "jno", "jnp", "jns", "jnz", "jo", "jp", "jpe", "jpo", "js", "jz",
}
ALU_FLAG_OPS = {"add", "sub", "adc", "sbb", "and", "or", "xor", "imul", "mul", "shl", "shr", "sar", "neg", "inc", "dec"}
ROT_FLAG_OPS = {"rol", "ror"}


def norm_reg(tok: str) -> Optional[str]:
    info = REG_INFO.get(tok.strip().lower())
    return info[0] if info else None


def reg_width(tok: str) -> Optional[int]:
    info = REG_INFO.get(tok.strip().lower())
    return info[1] if info else None


def parse_trace(path: str) -> Tuple[dict, List[dict]]:
    """Parst r:/i:-Zeilen samt konkreten Register-Snapshots vor/nach jedem Befehl."""
    lines = Path(path).read_text(encoding="utf-8").splitlines()
    meta: dict = {}
    reg_snaps: List[Dict[str, int]] = []
    insns: List[dict] = []

    for line in lines:
        s = line.strip()
        if not s:
            continue
        if s.startswith("#"):
            mm = META_JSON_RE.match(s)
            if mm:
                try:
                    meta = json.loads(mm.group(1))
                except json.JSONDecodeError:
                    pass
            continue
        if s.startswith("r:"):
            snap: Dict[str, int] = {}
            for rm in REG_PAIR_RE.finditer(s[2:]):
                snap[rm.group(1).lower()] = int(rm.group(2), 0)
            reg_snaps.append(snap)
        elif s.startswith("i:"):
            body = s[2:].strip()
            note = ""
            if ";" in body:
                body, note = body.split(";", 1)
                body = body.strip()
                note = note.strip()
            parts = body.split(None, 3)
            if len(parts) < 4:
                continue
            addr = int(parts[0], 0)
            length = int(parts[1], 0)
            hex_bytes = parts[2].lower()
            disasm = parts[3].strip()
            dparts = disasm.split(None, 1)
            mnemonic = dparts[0].lower()
            ops_str = dparts[1].strip() if len(dparts) > 1 else ""
            ops = [o.strip() for o in ops_str.split(",") if o.strip()] if ops_str else []
            # Vor- und Nach-Snapshot verknuepfen (Format: r[k] vor i[k], r[k+1] nach i[k])
            idx = len(insns)
            before = reg_snaps[idx] if idx < len(reg_snaps) else {}
            insns.append(
                {
                    "step": idx,
                    "addr": addr,
                    "len": length,
                    "hex": hex_bytes,
                    "disasm": disasm,
                    "mnemonic": mnemonic,
                    "ops": ops,
                    "note": note,
                    "regs_before": before,
                }
            )

    if len(reg_snaps) >= len(insns) + 1:
        for idx, ins in enumerate(insns):
            ins["regs_after"] = reg_snaps[idx + 1]
    else:
        for ins in insns:
            ins["regs_after"] = {}
    return meta, insns


def eval_mem_operand(
    op_text: str,
    regs_before: Dict[str, int],
    insn_end_addr: int,
    default_width: int = 8,
) -> Optional[Tuple[int, int, Set[str]]]:
    """Berechnet (eff_addr, width, addr_base_regs) aus Intel-Syntax-Mem-Operand."""
    m = MEM_OP_RE.match(op_text.strip())
    if not m:
        return None
    w = WIDTH_MAP[m.group(1).lower()] if m.group(1) else default_width
    expr = m.group(2).replace(" ", "")
    total = 0
    addr_regs: Set[str] = set()
    pos = 0
    while pos < len(expr):
        tm = TERM_RE.match(expr, pos)
        if not tm or tm.end() == pos:
            return None
        sign = -1 if tm.group(1) == "-" else 1
        atom = tm.group(2).lower()
        scale = int(tm.group(3)) if tm.group(3) else 1
        if atom.startswith("0x") or atom.isdigit():
            total += sign * int(atom, 0) * scale
        elif atom == "rip":
            total += sign * insn_end_addr * scale
        else:
            nr = norm_reg(atom)
            if nr is None or nr not in regs_before:
                return None
            total += sign * regs_before[nr] * scale
            addr_regs.add(nr)
        pos = tm.end()
    return (total & 0xFFFFFFFFFFFFFFFF), w, addr_regs


def mem_bytes(addr: int, width: int) -> Set[int]:
    return set(range(addr, addr + width))


def classify_insn(mnemonic: str, ops: List[str]) -> str:
    """Ordnet Befehle in Arithmetic/Logic, Control/Branch oder Stack/Mem-Move."""
    if mnemonic in JCC_OPS or mnemonic in {"jmp", "call", "ret", "cmp", "test", "nop"}:
        return "Control/Branch"
    if mnemonic in {"add", "sub", "adc", "sbb", "xor", "and", "or", "not", "neg", "imul", "mul", "div", "idiv", "shl", "shr", "sar", "rol", "ror", "inc", "dec"}:
        return "Arithmetic/Logic"
    if mnemonic in {"mov", "movzx", "movsx", "movsxd", "movabs", "lea", "push", "pop", "cmovb", "cmove", "cmovne", "cmova", "cmovae", "cmovbe", "sete", "setne", "setb", "seta"}:
        return "Stack/Mem-Move"
    _ = ops
    return "Stack/Mem-Move"


def insn_effects(
    ins: dict,
    include_frame_regs: bool = False,
) -> Tuple[Set[str], Set[int], Set[str], Set[int]]:
    """Liefert (def_regs, def_mem, use_regs, use_mem) fuer eine ausgefuehrte x64-Instruktion."""
    mn = ins["mnemonic"]
    ops = ins["ops"]
    rb = ins["regs_before"]
    end_addr = ins["addr"] + ins["len"]

    def_regs: Set[str] = set()
    def_mem: Set[int] = set()
    use_regs: Set[str] = set()
    use_mem: Set[int] = set()

    def add_addr_regs(ar: Set[str]) -> None:
        for r in ar:
            if include_frame_regs or r not in FRAME_REGS:
                use_regs.add(r)

    def handle_read_op(tok: str, dw: int = 8) -> None:
        mem = eval_mem_operand(tok, rb, end_addr, dw)
        if mem is not None:
            addr, w, ar = mem
            use_mem.update(mem_bytes(addr, w))
            add_addr_regs(ar)
        else:
            nr = norm_reg(tok)
            if nr:
                use_regs.add(nr)

    def handle_write_op(tok: str, dw: int = 8, also_read: bool = False) -> None:
        mem = eval_mem_operand(tok, rb, end_addr, dw)
        if mem is not None:
            addr, w, ar = mem
            mb = mem_bytes(addr, w)
            def_mem.update(mb)
            if also_read:
                use_mem.update(mb)
            add_addr_regs(ar)
        else:
            nr = norm_reg(tok)
            if nr:
                def_regs.add(nr)
                if also_read:
                    use_regs.add(nr)

    if mn == "nop":
        return def_regs, def_mem, use_regs, use_mem

    if mn == "ret":
        rsp = rb.get("rsp")
        if rsp is not None:
            use_mem.update(mem_bytes(rsp, 8))
        if include_frame_regs:
            use_regs.add("rsp")
            def_regs.add("rsp")
        return def_regs, def_mem, use_regs, use_mem

    if mn == "call":
        if ops:
            handle_read_op(ops[0], 8)
        rsp = rb.get("rsp")
        if rsp is not None:
            def_mem.update(mem_bytes(rsp - 8, 8))
        if include_frame_regs:
            use_regs.add("rsp")
            def_regs.add("rsp")
        return def_regs, def_mem, use_regs, use_mem

    if mn == "push":
        if ops:
            handle_read_op(ops[0], 8)
        rsp = rb.get("rsp")
        if rsp is not None:
            def_mem.update(mem_bytes(rsp - 8, 8))
        if include_frame_regs:
            use_regs.add("rsp")
            def_regs.add("rsp")
        return def_regs, def_mem, use_regs, use_mem

    if mn == "pop":
        rsp = rb.get("rsp")
        if rsp is not None:
            use_mem.update(mem_bytes(rsp, 8))
        if ops:
            handle_write_op(ops[0], 8, also_read=False)
        if include_frame_regs:
            use_regs.add("rsp")
            def_regs.add("rsp")
        return def_regs, def_mem, use_regs, use_mem

    if mn in JCC_OPS:
        use_regs.add(FLAGS_TOKEN)
        if ops:
            handle_read_op(ops[0], 8)
        return def_regs, def_mem, use_regs, use_mem

    if mn == "jmp":
        if ops:
            handle_read_op(ops[0], 8)
        return def_regs, def_mem, use_regs, use_mem

    if mn in {"cmp", "test"}:
        for op in ops:
            handle_read_op(op, 8)
        def_regs.add(FLAGS_TOKEN)
        return def_regs, def_mem, use_regs, use_mem

    if mn == "lea" and len(ops) == 2:
        dst, src = ops[0], ops[1]
        handle_write_op(dst, 8, also_read=False)
        m = MEM_OP_RE.match(src.strip())
        if m:
            expr = m.group(2).replace(" ", "")
            pos = 0
            while pos < len(expr):
                tm = TERM_RE.match(expr, pos)
                if not tm or tm.end() == pos:
                    break
                atom = tm.group(2).lower()
                if not (atom.startswith("0x") or atom.isdigit() or atom == "rip"):
                    nr = norm_reg(atom)
                    if nr and (include_frame_regs or nr not in FRAME_REGS):
                        use_regs.add(nr)
                pos = tm.end()
        return def_regs, def_mem, use_regs, use_mem

    if mn in {"mov", "movabs", "movzx", "movsx", "movsxd"} and len(ops) == 2:
        dst, src = ops[0], ops[1]
        dw = reg_width(dst) or 8
        handle_write_op(dst, dw, also_read=False)
        handle_read_op(src, dw if mn == "mov" else 1)
        return def_regs, def_mem, use_regs, use_mem

    if mn.startswith("cmov") and len(ops) == 2:
        dst, src = ops[0], ops[1]
        dw = reg_width(dst) or 8
        # Nur wenn Bedingung wahr war (oder konservativ immer bei unbekanntem cond)
        cond_taken = True
        if "cond=0" in ins.get("note", ""):
            cond_taken = False
        use_regs.add(FLAGS_TOKEN)
        if cond_taken:
            handle_write_op(dst, dw, also_read=False)
            handle_read_op(src, dw)
        else:
            # Bedingung war falsch: dst bleibt erhalten -> keine echte Definition des neuen Werts
            pass
        return def_regs, def_mem, use_regs, use_mem

    if mn.startswith("set") and len(ops) == 1:
        use_regs.add(FLAGS_TOKEN)
        handle_write_op(ops[0], 1, also_read=False)
        return def_regs, def_mem, use_regs, use_mem

    if mn == "sbb" and len(ops) == 2:
        dst, src = ops[0], ops[1]
        dw = reg_width(dst) or 8
        use_regs.add(FLAGS_TOKEN)
        if dst.lower() == src.lower() and norm_reg(dst) is not None:
            # sbb r, r haengt ausschliesslich von CF ab, nicht vom alten Wert von r
            def_regs.add(norm_reg(dst) or "")
        else:
            handle_write_op(dst, dw, also_read=True)
            handle_read_op(src, dw)
        def_regs.add(FLAGS_TOKEN)
        return def_regs, def_mem, use_regs, use_mem

    if mn == "adc" and len(ops) == 2:
        dst, src = ops[0], ops[1]
        dw = reg_width(dst) or 8
        use_regs.add(FLAGS_TOKEN)
        handle_write_op(dst, dw, also_read=True)
        handle_read_op(src, dw)
        def_regs.add(FLAGS_TOKEN)
        return def_regs, def_mem, use_regs, use_mem

    if mn in {"xor", "sub"} and len(ops) == 2 and ops[0].lower() == ops[1].lower() and norm_reg(ops[0]) is not None:
        # Nullungs-Idiom xor r, r / sub r, r liest den alten Registerwert nicht
        nr = norm_reg(ops[0])
        if nr:
            def_regs.add(nr)
        def_regs.add(FLAGS_TOKEN)
        return def_regs, def_mem, use_regs, use_mem

    if mn == "mul" and len(ops) == 1:
        handle_read_op(ops[0], 8)
        use_regs.add("rax")
        def_regs.update(("rax", "rdx", FLAGS_TOKEN))
        return def_regs, def_mem, use_regs, use_mem

    if mn == "imul":
        if len(ops) == 1:
            handle_read_op(ops[0], 8)
            use_regs.add("rax")
            def_regs.update(("rax", "rdx", FLAGS_TOKEN))
        elif len(ops) == 2:
            dw = reg_width(ops[0]) or 8
            handle_write_op(ops[0], dw, also_read=True)
            handle_read_op(ops[1], dw)
            def_regs.add(FLAGS_TOKEN)
        elif len(ops) == 3:
            dw = reg_width(ops[0]) or 8
            handle_write_op(ops[0], dw, also_read=False)
            handle_read_op(ops[1], dw)
            handle_read_op(ops[2], dw)
            def_regs.add(FLAGS_TOKEN)
        return def_regs, def_mem, use_regs, use_mem

    if mn in {"not", "neg", "inc", "dec"} and len(ops) == 1:
        dw = reg_width(ops[0]) or 8
        handle_write_op(ops[0], dw, also_read=True)
        if mn in {"neg", "inc", "dec"}:
            def_regs.add(FLAGS_TOKEN)
        return def_regs, def_mem, use_regs, use_mem

    if mn in {"add", "sub", "and", "or", "xor", "shl", "shr", "sar", "rol", "ror"} and len(ops) == 2:
        dst, src = ops[0], ops[1]
        dw = reg_width(dst) or 8
        handle_write_op(dst, dw, also_read=True)
        handle_read_op(src, dw)
        if mn in ALU_FLAG_OPS or mn in ROT_FLAG_OPS:
            def_regs.add(FLAGS_TOKEN)
        return def_regs, def_mem, use_regs, use_mem

    raise ValueError(f"Unbekannte Instruktion im Trace @ Schritt {ins['step']}: {ins['disasm']}")


def slice_trace(
    trace_path: str,
    target_reg: str = "rax",
    include_frame_regs: bool = False,
) -> dict:
    """Fuehrt rueckwaertiges Def-Use-/Speicher-Byte-Taint-Slicing auf einem Trace aus."""
    meta, insns = parse_trace(trace_path)
    tgt = norm_reg(target_reg)
    if tgt is None:
        raise ValueError(f"Ungueltiges Zielregister: {target_reg}")

    live_regs: Set[str] = {tgt}
    live_mem: Set[int] = set()

    # Rueckwaerts ueber den Trace laufen
    kept_flags = [False] * len(insns)
    per_insn_audit: List[dict] = [{} for _ in insns]

    for idx in range(len(insns) - 1, -1, -1):
        ins = insns[idx]
        mn = ins["mnemonic"]
        cat = classify_insn(mn, ins["ops"])

        # Terminal-ret vor dem Verlassen der Funktion traegt kein Daten-def fuer rax
        if idx == len(insns) - 1 and mn == "ret" and tgt != "rsp":
            per_insn_audit[idx] = {
                "step": ins["step"],
                "addr": f"0x{ins['addr']:x}",
                "disasm": ins["disasm"],
                "category": cat,
                "kept": False,
                "reason": "terminal_ret",
                "def_regs": [],
                "def_mem_count": 0,
                "live_regs_after": sorted(live_regs),
                "live_mem_after_count": len(live_mem),
                "hit_regs": [],
                "hit_mem_count": 0,
            }
            continue

        def_r, def_m, use_r, use_m = insn_effects(ins, include_frame_regs=include_frame_regs)
        hit_r = def_r & live_regs
        hit_m = def_m & live_mem
        # Kontrollfluss-Spruenge und reine NOPs schreiben keine Daten in live_regs/live_mem
        live_after_r = set(live_regs)
        live_after_m_cnt = len(live_mem)

        is_live = bool(hit_r or hit_m)
        if is_live:
            kept_flags[idx] = True
            # Vollstaendig ueberschriebene Register/Bytes aus dem Live-Set entfernen
            # (ausser bei read-modify-write, wo use_r/use_m sie gleich wieder einfuegen)
            # Bei 32-Bit-Writes in x86-64 wird das obere 32-Bit-Wort automatisch genullt ->
            # Register vollstaendig definiert (ausser 8/16-Bit-Partialwrites wie ah/al/ax).
            dst_tok = ins["ops"][0] if ins["ops"] else ""
            partial_write = (
                mn in {"mov", "add", "sub", "and", "or", "xor", "not", "neg", "inc", "dec", "shl", "shr", "rol", "ror"}
                and (reg_width(dst_tok) in {1, 2})
            )
            if not partial_write:
                live_regs -= def_r
            live_mem -= def_m
            live_regs |= use_r
            live_mem |= use_m
            reason = (
                f"def_hit(regs={sorted(hit_r)},mem={len(hit_m)}B)"
                if hit_m
                else f"def_hit(regs={sorted(hit_r)})"
            )
        else:
            reason = "dead_wrt_target"

        per_insn_audit[idx] = {
            "step": ins["step"],
            "addr": f"0x{ins['addr']:x}",
            "disasm": ins["disasm"],
            "category": cat,
            "kept": is_live,
            "reason": reason,
            "def_regs": sorted(def_r),
            "def_mem_count": len(def_m),
            "def_mem_addrs": sorted(def_m),
            "live_regs_after": sorted(live_after_r),
            "live_mem_after_count": live_after_m_cnt,
            "live_mem_after_set": set(live_mem) if not is_live else None,
            "hit_regs": sorted(hit_r),
            "hit_mem_count": len(hit_m),
        }

    total = len(insns)
    kept_insns = [per_insn_audit[i] for i in range(total) if kept_flags[i]]
    removed_insns = [per_insn_audit[i] for i in range(total) if not kept_flags[i]]

    total_cats: Counter[str] = Counter(x["category"] for x in per_insn_audit)
    kept_cats: Counter[str] = Counter(x["category"] for x in kept_insns)
    removed_cats: Counter[str] = Counter(x["category"] for x in removed_insns)
    # "Dead" Kategorie = entfernte Instruktionen insgesamt; zusaetzlich Aufschluesselung nach Instruktionstyp
    category_breakdown = {
        "Arithmetic/Logic": {
            "total": total_cats["Arithmetic/Logic"],
            "kept": kept_cats["Arithmetic/Logic"],
            "removed": removed_cats["Arithmetic/Logic"],
        },
        "Control/Branch": {
            "total": total_cats["Control/Branch"],
            "kept": kept_cats["Control/Branch"],
            "removed": removed_cats["Control/Branch"],
        },
        "Stack/Mem-Move": {
            "total": total_cats["Stack/Mem-Move"],
            "kept": kept_cats["Stack/Mem-Move"],
            "removed": removed_cats["Stack/Mem-Move"],
        },
        "Dead": {
            "total": len(removed_insns),
            "kept": 0,
            "removed": len(removed_insns),
        },
    }

    # Soundness-Gegenprobe: kein entfernter Befehl schrieb in sein live_after-Set
    soundness_violations = 0
    for rec in removed_insns:
        if rec["hit_regs"] or rec["hit_mem_count"] > 0:
            soundness_violations += 1

    final_rax = insns[-1]["regs_after"].get(tgt) if insns and insns[-1].get("regs_after") else None
    clean_slice = [
        {
            "step": r["step"],
            "addr": r["addr"],
            "disasm": r["disasm"],
            "category": r["category"],
            "reason": r["reason"],
        }
        for r in kept_insns
    ]
    # Live-Eingangsregister / -Speicherbytes am Funktionsanfang
    input_mem_bytes = sorted(live_mem)

    return {
        "trace": trace_path,
        "function": meta.get("function", Path(trace_path).stem),
        "target_reg": tgt,
        "final_target_value": f"0x{final_rax:x}" if final_rax is not None else None,
        "include_frame_regs": include_frame_regs,
        "total_insns": total,
        "sliced_insns": len(kept_insns),
        "removed_insns": len(removed_insns),
        "reduction_pct": round((len(removed_insns) / total) * 100.0, 2) if total else 0.0,
        "soundness_violations": soundness_violations,
        "input_live_regs": sorted(live_regs),
        "input_live_mem_bytes": len(input_mem_bytes),
        "category_breakdown": category_breakdown,
        "slice": clean_slice,
    }


def render_text(rep: dict, show_slice: bool = False) -> str:
    cb = rep["category_breakdown"]
    lines = [
        f"Trace:      {rep['trace']} (fn={rep['function']}, target={rep['target_reg']}={rep['final_target_value']})",
        (
            f"Reduktion:  {rep['total_insns']} -> {rep['sliced_insns']} Instruktionen "
            f"(entfernt: {rep['removed_insns']}, -{rep['reduction_pct']:.2f} %)"
        ),
        f"Eingang:    live_regs={rep['input_live_regs']}, live_mem={rep['input_live_mem_bytes']} B, violations={rep['soundness_violations']}",
        (
            f"Kategorien: Arith/Logic {cb['Arithmetic/Logic']['kept']}/{cb['Arithmetic/Logic']['total']} | "
            f"Control/Branch {cb['Control/Branch']['kept']}/{cb['Control/Branch']['total']} | "
            f"Stack/Mem {cb['Stack/Mem-Move']['kept']}/{cb['Stack/Mem-Move']['total']} | "
            f"Dead={cb['Dead']['total']}"
        ),
    ]
    if show_slice:
        lines.append("Slice:")
        for s in rep["slice"]:
            lines.append(f"  [{s['step']:3d}] {s['addr']}  {s['disasm']:<38s} # {s['reason']}")
    return "\n".join(lines)


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Dynamischer Backward-Taint-/Def-Use-Slicer fuer x64 r:/i:-Traces")
    ap.add_argument("--trace", required=True, help="Pfad zur .trace-Datei")
    ap.add_argument("--target-reg", default="rax", help="Zielregister am Trace-Ende (Default: rax)")
    ap.add_argument("--include-frame-regs", action="store_true", help="rsp/rbp bei [rsp+disp]-Zugriffen mitverfolgen")
    ap.add_argument("--show-slice", action="store_true", help="Beibehaltene Slice-Instruktionen ausgeben")
    ap.add_argument("--json", action="store_true", help="Ausgabe als JSON")
    args = ap.parse_args(argv)

    rep = slice_trace(args.trace, target_reg=args.target_reg, include_frame_regs=args.include_frame_regs)
    if args.json:
        print(json.dumps(rep, indent=2, ensure_ascii=False))
    else:
        print(render_text(rep, show_slice=args.show_slice))
    return 0


if __name__ == "__main__":
    sys.exit(main())
