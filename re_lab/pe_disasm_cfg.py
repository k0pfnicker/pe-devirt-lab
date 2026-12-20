#!/usr/bin/env python3
"""Statischer Windows-PE-x64-Disassembly- und CFG-Analyzer (re_lab).

Nutzt ausschliesslich Python-3-Stdlib sowie x86_64-w64-mingw32-objdump / -nm
und PE-Importtabellen-Parsing (struct) fuer EIGENE ungeschuetzte Windows-DLLs.
Kein VMProtect-Disassembly, keine Drittpakete.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
import struct
import subprocess
import sys
from collections import defaultdict
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple

OBJDUMP = "x86_64-w64-mingw32-objdump"
NM = "x86_64-w64-mingw32-nm"

INSN_RE = re.compile(
    r"^\s*([0-9a-fA-F]+):\s+([a-z][a-z0-9]*)(?:\s+(.*?))?(?:\s+#\s*([0-9a-fA-F]+)\s*(?:<([^>]*)>)?)?\s*$"
)
FUNC_HDR_RE = re.compile(r"^([0-9a-fA-F]+)\s+<([^>]+)>:\s*$")
TARGET_HEX_RE = re.compile(r"\b([0-9a-fA-F]+)\b")
MEM_RE = re.compile(r"\(([^)]*)\)")
REG_RE = re.compile(r"%([a-z0-9]+)")
RIP_LEA_RE = re.compile(r"^\s*(?:[-+]?0x[0-9a-fA-F]+|[-+]?[0-9]+)?\(%rip\)\s*,\s*%([a-z0-9]+)\s*$")
MOVSLQ_TBL_RE = re.compile(
    r"^\s*\(%([a-z0-9]+)\s*,\s*%([a-z0-9]+)\s*,\s*4\)\s*,\s*%([a-z0-9]+)\s*$"
)
ADD_TBL_RE = re.compile(r"^\s*%([a-z0-9]+)\s*,\s*%([a-z0-9]+)\s*$")
JMP_IND_RE = re.compile(r"^\s*\*%([a-z0-9]+)\s*$")
CALL_RIP_RE = re.compile(r"^\s*\*[-+]?(?:0x[0-9a-fA-F]+|[0-9]+)\(%rip\)\s*$")

COND_JCC = {
    "ja", "jae", "jb", "jbe", "jc", "jcxz", "jecxz", "jrcxz",
    "je", "jg", "jge", "jl", "jle", "jna", "jnae", "jnb", "jnbe",
    "jnc", "jne", "jng", "jnge", "jnl", "jnle", "jno", "jnp",
    "jns", "jnz", "jo", "jp", "jpe", "jpo", "js", "jz",
}

UNCOND_JMP = {"jmp", "jmpq"}
RET_OPS = {"ret", "retq", "lret", "lretq", "iret", "iretq"}
TERM_ONLY_OPS = {"ud2", "hlt", "int3"}
CALL_OPS = {"call", "callq"}
NOP_OPS = {"nop", "nopl", "nopw", "nopq"}

DEF_ONLY_2OP = {
    "mov", "movb", "movw", "movl", "movq", "movabs", "movabsq",
    "movzb", "movzbl", "movzbq", "movzw", "movzwl", "movzwq",
    "movsb", "movsbl", "movsbq", "movsw", "movswl", "movswq",
    "movslq", "lea", "leaq", "leal",
    "movdqa", "movdqu", "movaps", "movups", "movapd", "movupd",
    "movss", "movsd", "cvtsi2sd", "cvtsi2sdq", "cvtsi2sdl",
    "cvtsi2ss", "cvttsd2si", "cvttss2si", "cvtss2sd", "cvtsd2ss",
}
USE_ONLY_2OP = {"cmp", "cmpb", "cmpw", "cmpl", "cmpq", "test", "testb", "testw", "testl", "testq", "ucomisd", "comisd"}
USE_DEF_2OP = {
    "add", "addb", "addw", "addl", "addq",
    "sub", "subb", "subw", "subl", "subq",
    "adc", "adcl", "adcq", "sbb", "sbbl", "sbbq",
    "xor", "xorb", "xorw", "xorl", "xorq",
    "and", "andb", "andw", "andl", "andq",
    "or", "orb", "orw", "orl", "orq",
    "imul", "imull", "imulq",
    "shl", "shll", "shlq", "shr", "shrl", "shrq",
    "sar", "sarl", "sarq", "rol", "roll", "rolq", "ror", "rorl", "rorq",
    "addsd", "subsd", "mulsd", "divsd", "xorpd", "andpd", "orpd",
    "pxor", "pand", "por",
}
IDIOM_ZERO_OPS = {
    "xor", "xorb", "xorw", "xorl", "xorq",
    "sub", "subb", "subw", "subl", "subq",
    "pxor", "xorpd", "xorps",
}

REG_NORM_MAP: Dict[str, str] = {}
for _base, _aliases in [
    ("rax", ("rax", "eax", "ax", "al", "ah")),
    ("rbx", ("rbx", "ebx", "bx", "bl", "bh")),
    ("rcx", ("rcx", "ecx", "cx", "cl", "ch")),
    ("rdx", ("rdx", "edx", "dx", "dl", "dh")),
    ("rsi", ("rsi", "esi", "si", "sil")),
    ("rdi", ("rdi", "edi", "di", "dil")),
    ("rbp", ("rbp", "ebp", "bp", "bpl")),
    ("rsp", ("rsp", "esp", "sp", "spl")),
]:
    for _a in _aliases:
        REG_NORM_MAP[_a] = _base
for _n in range(8, 16):
    _b = f"r{_n}"
    for _suf in ("", "d", "w", "b"):
        REG_NORM_MAP[_b + _suf] = _b


def norm_reg(reg: str) -> Optional[str]:
    r = reg.lower()
    if r in REG_NORM_MAP:
        return REG_NORM_MAP[r]
    if r.startswith(("xmm", "ymm", "zmm")):
        return r
    return None


def strip_prefixes(mnemonic: str, operands: str) -> Tuple[str, str]:
    """Entfernt optionale AT&T-Befehlspraefixe wie data16/cs/rep/lock."""
    parts = (mnemonic + (" " + operands if operands else "")).split()
    prefixes = {"data16", "cs", "ds", "es", "fs", "gs", "ss", "lock", "rep", "repe", "repz", "repne", "repnz"}
    idx = 0
    while idx < len(parts) - 1 and parts[idx] in prefixes:
        idx += 1
    mn = parts[idx]
    ops = " ".join(parts[idx + 1 :]) if idx + 1 < len(parts) else ""
    return mn, ops


def split_operands(ops: str) -> List[str]:
    """Teilt AT&T-Operanden auf oberster Klammerebene an Kommas."""
    if not ops:
        return []
    out: List[str] = []
    cur: List[str] = []
    depth = 0
    for ch in ops:
        if ch == "(":
            depth += 1
        elif ch == ")" and depth > 0:
            depth -= 1
        if ch == "," and depth == 0:
            out.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    if cur:
        out.append("".join(cur).strip())
    return [o for o in out if o]


def regs_in_text(text: str) -> Set[str]:
    out: Set[str] = set()
    for m in REG_RE.finditer(text):
        nr = norm_reg(m.group(1))
        if nr is not None:
            out.add(nr)
    return out


def analyze_insn_reg_effects(mnemonic: str, operands: str) -> Tuple[Set[str], Set[str]]:
    """Liefert (def_regs, use_regs) fuer eine x64-AT&T-Instruktion."""
    defs: Set[str] = set()
    uses: Set[str] = set()
    mn = mnemonic.lower()

    if mn in NOP_OPS or mn in TERM_ONLY_OPS:
        return defs, uses

    ops = split_operands(operands)
    if mn in RET_OPS:
        uses.add("rsp")
        return defs, uses
    if mn in COND_JCC or mn in UNCOND_JMP:
        for op in ops:
            uses |= regs_in_text(op)
        return defs, uses
    if mn in CALL_OPS:
        for op in ops:
            uses |= regs_in_text(op)
        uses.add("rsp")
        defs.add("rsp")
        return defs, uses
    if mn in {"push", "pushq", "pushl"}:
        for op in ops:
            uses |= regs_in_text(op)
        uses.add("rsp")
        defs.add("rsp")
        return defs, uses
    if mn in {"pop", "popq", "popl"}:
        uses.add("rsp")
        defs.add("rsp")
        if ops:
            dst = ops[0]
            if "(" in dst:
                uses |= regs_in_text(dst)
            else:
                defs |= regs_in_text(dst)
        return defs, uses
    if mn.startswith("set"):
        if ops:
            dst = ops[0]
            if "(" in dst:
                uses |= regs_in_text(dst)
            else:
                defs |= regs_in_text(dst)
        return defs, uses
    if mn in {"mul", "mull", "mulq", "div", "divl", "divq", "idiv", "idivl", "idivq"}:
        uses.add("rax")
        if mn.startswith(("div", "idiv")):
            uses.add("rdx")
        if ops:
            uses |= regs_in_text(ops[0])
        defs.update(("rax", "rdx"))
        return defs, uses
    if mn in {"neg", "negl", "negq", "not", "notl", "notq", "inc", "incl", "incq", "dec", "decl", "decq", "bswap", "bswapl", "bswapq"}:
        if ops:
            dst = ops[0]
            if "(" in dst:
                uses |= regs_in_text(dst)
            else:
                r = regs_in_text(dst)
                uses |= r
                defs |= r
        return defs, uses
    if mn in {"cdq", "cqo", "cltd", "cqto"}:
        uses.add("rax")
        defs.add("rdx")
        return defs, uses

    if len(ops) == 2:
        src, dst = ops[0], ops[1]
        src_regs = regs_in_text(src)
        dst_is_mem = "(" in dst
        dst_regs = regs_in_text(dst)

        if mn in USE_ONLY_2OP:
            uses |= src_regs | dst_regs
            return defs, uses
        if mn in DEF_ONLY_2OP:
            uses |= src_regs
            if dst_is_mem:
                uses |= dst_regs
            else:
                defs |= dst_regs
            return defs, uses
        if mn in USE_DEF_2OP or mn.startswith("cmov"):
            if mn in IDIOM_ZERO_OPS and not dst_is_mem and src == dst:
                defs |= dst_regs
            else:
                uses |= src_regs | dst_regs
                if not dst_is_mem:
                    defs |= dst_regs
            return defs, uses

    if len(ops) == 3 and mn in {"imul", "imull", "imulq"}:
        uses |= regs_in_text(ops[0]) | regs_in_text(ops[1])
        if "(" in ops[2]:
            uses |= regs_in_text(ops[2])
        else:
            defs |= regs_in_text(ops[2])
        return defs, uses

    # Generischer Fallback: alle Operanden als verwendet markieren
    for op in ops:
        uses |= regs_in_text(op)
    return defs, uses


class PeImageInfo:
    """Minimales PE32+-Parser-Hilfsobjekt fuer IAT-Aufloesung und Jump-Table-Reads."""

    def __init__(self, path: str) -> None:
        self.path = path
        self.data = Path(path).read_bytes()
        self.image_base = 0
        self.sections: List[Tuple[str, int, int, int, int]] = []
        self.iat_map: Dict[int, str] = {}
        self.iat_dll_map: Dict[int, str] = {}
        self._parse()

    def _parse(self) -> None:
        b = self.data
        if b[:2] != b"MZ":
            raise ValueError(f"Keine gueltige MZ/PE-Datei: {self.path}")
        pe_off = struct.unpack_from("<I", b, 0x3C)[0]
        if b[pe_off : pe_off + 4] != b"PE\x00\x00":
            raise ValueError(f"Keine gueltige PE-Signatur: {self.path}")
        num_sec = struct.unpack_from("<H", b, pe_off + 6)[0]
        opt_size = struct.unpack_from("<H", b, pe_off + 20)[0]
        opt_off = pe_off + 24
        magic = struct.unpack_from("<H", b, opt_off)[0]
        if magic != 0x20B:
            raise ValueError(f"Erwartet PE32+ (0x20B), gefunden: 0x{magic:x}")
        self.image_base = struct.unpack_from("<Q", b, opt_off + 24)[0]
        sec_off = opt_off + opt_size
        for i in range(num_sec):
            s = sec_off + i * 40
            name = b[s : s + 8].rstrip(b"\x00").decode("ascii", errors="replace")
            vsize, va, rsize, raw = struct.unpack_from("<IIII", b, s + 8)
            self.sections.append((name, va, vsize, raw, rsize))

        imp_rva, imp_sz = struct.unpack_from("<II", b, opt_off + 120)
        if imp_rva and imp_sz:
            self._parse_imports(imp_rva)

    def rva_to_off(self, rva: int) -> Optional[int]:
        for _name, va, vsize, raw, rsize in self.sections:
            span = max(vsize, rsize)
            if raw > 0 and va <= rva < va + span:
                off = raw + (rva - va)
                if off < len(self.data):
                    return off
        return None

    def va_to_off(self, va: int) -> Optional[int]:
        if va < self.image_base:
            return None
        return self.rva_to_off(va - self.image_base)

    def read_i32_va(self, va: int) -> Optional[int]:
        off = self.va_to_off(va)
        if off is None or off + 4 > len(self.data):
            return None
        return struct.unpack_from("<i", self.data, off)[0]

    def _read_cstr_rva(self, rva: int) -> str:
        off = self.rva_to_off(rva)
        if off is None:
            return f"rva_0x{rva:x}"
        end = self.data.find(b"\x00", off)
        if end == -1:
            end = len(self.data)
        return self.data[off:end].decode("ascii", errors="replace")

    def _parse_imports(self, imp_rva: int) -> None:
        off = self.rva_to_off(imp_rva)
        if off is None:
            return
        pos = off
        while pos + 20 <= len(self.data):
            oft, _ts, _fwd, name_rva, ft = struct.unpack_from("<IIIII", self.data, pos)
            if oft == 0 and name_rva == 0 and ft == 0:
                break
            dll_name = self._read_cstr_rva(name_rva)
            thunk_rva = oft if oft != 0 else ft
            idx = 0
            while True:
                t_off = self.rva_to_off(thunk_rva + idx * 8)
                if t_off is None or t_off + 8 > len(self.data):
                    break
                entry = struct.unpack_from("<Q", self.data, t_off)[0]
                if entry == 0:
                    break
                iat_va = self.image_base + ft + idx * 8
                if entry & (1 << 63):
                    sym_name = f"ord_{entry & 0xFFFF}"
                else:
                    hn_off = self.rva_to_off(int(entry & 0x7FFFFFFF))
                    if hn_off is None or hn_off + 2 >= len(self.data):
                        sym_name = f"imp_0x{entry:x}"
                    else:
                        end = self.data.find(b"\x00", hn_off + 2)
                        sym_name = self.data[hn_off + 2 : end].decode("ascii", errors="replace")
                self.iat_map[iat_va] = f"__imp_{sym_name}"
                self.iat_dll_map[iat_va] = dll_name
                idx += 1
            pos += 20


def load_symbols(dll_path: str) -> Dict[int, str]:
    """Liest Symboladressen via x86_64-w64-mingw32-nm (ohne Section-Namen wie .text)."""
    syms: Dict[int, str] = {}
    res = subprocess.run([NM, "-n", dll_path], capture_output=True, text=True)
    if res.returncode != 0:
        return syms
    for line in res.stdout.splitlines():
        parts = line.strip().split()
        if len(parts) < 3 or not re.fullmatch(r"[0-9a-fA-F]+", parts[0]):
            continue
        addr = int(parts[0], 16)
        sym_type = parts[1]
        name = parts[2]
        if addr == 0 or sym_type == "N" or name.startswith("."):
            continue
        if addr not in syms or (sym_type in {"T", "I"} and syms[addr].startswith("_")):
            syms[addr] = name
    return syms


def disassemble_function(dll_path: str, func_name: str) -> Tuple[str, List[dict]]:
    """Disassembliert eine Funktion via x86_64-w64-mingw32-objdump."""
    res = subprocess.run(
        [OBJDUMP, "-d", "--no-show-raw-insn", f"--disassemble={func_name}", dll_path],
        capture_output=True,
        text=True,
    )
    if res.returncode != 0:
        raise RuntimeError(f"objdump fehlgeschlagen fuer {func_name}: {res.stderr.strip()}")

    resolved_name = ""
    insns: List[dict] = []
    in_func = False
    for line in res.stdout.splitlines():
        hm = FUNC_HDR_RE.match(line)
        if hm:
            if in_func:
                break
            resolved_name = hm.group(2)
            in_func = True
            continue
        if not in_func:
            continue
        im = INSN_RE.match(line)
        if not im:
            continue
        addr = int(im.group(1), 16)
        raw_mn = im.group(2)
        raw_ops = (im.group(3) or "").strip()
        mn, ops = strip_prefixes(raw_mn, raw_ops)
        comment_addr = int(im.group(4), 16) if im.group(4) else None
        comment_sym = im.group(5) or ""
        insns.append(
            {
                "addr": addr,
                "raw_mnemonic": raw_mn,
                "mnemonic": mn,
                "operands": ops,
                "comment_addr": comment_addr,
                "comment_sym": comment_sym,
            }
        )

    if not insns:
        raise ValueError(f"Funktion '{func_name}' nicht gefunden oder leer in {dll_path}")
    return resolved_name, insns


def resolve_jump_tables(
    insns: List[dict],
    pe: PeImageInfo,
    func_addrs: Set[int],
    func_start: int,
    func_end: int,
) -> Dict[int, dict]:
    """Erkennt GCC-RIP-relative int32-Jump-Tables fuer indirekte jmp *%reg."""
    tables: Dict[int, dict] = {}
    addr_to_idx = {ins["addr"]: i for i, ins in enumerate(insns)}
    # Verfolge die letzten lea/movslq/add-Muster pro Instruktion (einfache Rueckwaertssuche im Fenster)
    for i, ins in enumerate(insns):
        if ins["mnemonic"] not in UNCOND_JMP:
            continue
        jm = JMP_IND_RE.match(ins["operands"])
        if not jm:
            continue
        target_reg = norm_reg(jm.group(1))
        if target_reg is None:
            continue
        # Erwartetes Muster (rueckwaerts in kleinem Fenster <= 6 Instruktionen):
        #   lea disp(%rip), %base  # <table_va>
        #   movslq (%base, %idx, 4), %off
        #   add %base, %off
        #   jmp *%off
        base_reg = None
        add_idx = None
        for k in range(i - 1, max(-1, i - 6), -1):
            p = insns[k]
            if p["mnemonic"] in {"add", "addq"}:
                am = ADD_TBL_RE.match(p["operands"])
                if am and norm_reg(am.group(2)) == target_reg:
                    base_reg = norm_reg(am.group(1))
                    add_idx = k
                    break
        if base_reg is None or add_idx is None:
            continue
        mov_idx = None
        idx_reg = None
        for k in range(add_idx - 1, max(-1, add_idx - 6), -1):
            p = insns[k]
            if p["mnemonic"] == "movslq":
                mm = MOVSLQ_TBL_RE.match(p["operands"])
                if mm and norm_reg(mm.group(1)) == base_reg and norm_reg(mm.group(3)) == target_reg:
                    idx_reg = norm_reg(mm.group(2))
                    mov_idx = k
                    break
        if mov_idx is None:
            continue
        table_va = None
        lea_idx = None
        for k in range(mov_idx - 1, max(-1, mov_idx - 8), -1):
            p = insns[k]
            if p["mnemonic"] in {"lea", "leaq"}:
                lm = RIP_LEA_RE.match(p["operands"])
                if lm and norm_reg(lm.group(1)) == base_reg and p["comment_addr"] is not None:
                    table_va = p["comment_addr"]
                    lea_idx = k
                    break
        if table_va is None or lea_idx is None:
            continue

        # Bestimme optionale Schranke (cmp $imm, %idx; ja ...) kurz vor lea/movslq
        max_entries = 256
        for k in range(lea_idx - 1, max(-1, lea_idx - 8), -1):
            p = insns[k]
            if p["mnemonic"] in {"cmp", "cmpb", "cmpl", "cmpq"}:
                cops = split_operands(p["operands"])
                if len(cops) == 2 and cops[0].startswith("$"):
                    c_regs = regs_in_text(cops[1])
                    if idx_reg in c_regs:
                        try:
                            bound = int(cops[0][1:], 0)
                            if 0 <= bound < 256:
                                max_entries = bound + 1
                                break
                        except ValueError:
                            pass

        entries: List[int] = []
        for idx in range(max_entries):
            rel = pe.read_i32_va(table_va + idx * 4)
            if rel is None:
                break
            tgt = table_va + rel
            if not (func_start <= tgt <= func_end) or tgt not in func_addrs:
                break
            entries.append(tgt)

        if entries:
            unique_targets = sorted(set(entries), key=lambda a: addr_to_idx[a])
            tables[ins["addr"]] = {
                "jmp_addr": f"0x{ins['addr']:x}",
                "table_va": f"0x{table_va:x}",
                "index_reg": idx_reg,
                "num_entries": len(entries),
                "unique_targets": len(unique_targets),
                "targets": [f"0x{t:x}" for t in unique_targets],
                "target_ints": unique_targets,
            }
    return tables


def parse_direct_target(operands: str, func_addrs: Set[int]) -> Optional[int]:
    """Extrahiert direktes Hex-Sprung-/Call-Ziel."""
    s = operands.strip()
    if s.startswith("*") or "(" in s:
        return None
    m = TARGET_HEX_RE.match(s)
    if not m:
        return None
    addr = int(m.group(1), 16)
    return addr if addr in func_addrs or len(m.group(1)) >= 6 else None


def resolve_call_target(ins: dict, pe: PeImageInfo, syms: Dict[int, str]) -> dict:
    mn = ins["mnemonic"]
    ops = ins["operands"]
    if CALL_RIP_RE.match(ops) and ins["comment_addr"] is not None:
        va = ins["comment_addr"]
        api = pe.iat_map.get(va)
        dll = pe.iat_dll_map.get(va, "")
        label = api or syms.get(va) or ins["comment_sym"] or f"0x{va:x}"
        kind = "iat_import" if api else "indirect_mem"
        return {
            "at": f"0x{ins['addr']:x}",
            "kind": kind,
            "target_va": f"0x{va:x}",
            "target": label,
            "dll": dll,
        }
    if ops.startswith("*"):
        return {
            "at": f"0x{ins['addr']:x}",
            "kind": "indirect_reg",
            "target_va": None,
            "target": ops,
            "dll": "",
        }
    m = TARGET_HEX_RE.match(ops.strip())
    if m:
        va = int(m.group(1), 16)
        sym_match = re.search(r"<([^>]+)>", ops)
        obj_sym = sym_match.group(1) if sym_match else ""
        label = (
            syms.get(va)
            or (obj_sym if obj_sym and not obj_sym.startswith(".") else "")
            or ins["comment_sym"]
            or f"0x{va:x}"
        )
        return {
            "at": f"0x{ins['addr']:x}",
            "kind": "direct",
            "target_va": f"0x{va:x}",
            "target": label,
            "dll": "",
        }
    return {
        "at": f"0x{ins['addr']:x}",
        "kind": mn,
        "target_va": None,
        "target": ops,
        "dll": "",
    }


def compute_dominators(entry: int, nodes: List[int], preds: Dict[int, Set[int]]) -> Dict[int, Set[int]]:
    """Standard-Datenfluss-Dominatorberechnung ueber erreichbare Knoten."""
    reachable: Set[int] = set()
    succs: Dict[int, Set[int]] = defaultdict(set)
    for b, ps in preds.items():
        for p in ps:
            succs[p].add(b)
    stack = [entry]
    while stack:
        cur = stack.pop()
        if cur in reachable:
            continue
        reachable.add(cur)
        for nx in succs[cur]:
            if nx not in reachable:
                stack.append(nx)

    all_r = set(reachable)
    dom: Dict[int, Set[int]] = {}
    for n in nodes:
        if n in reachable:
            dom[n] = {entry} if n == entry else set(all_r)

    changed = True
    while changed:
        changed = False
        for n in nodes:
            if n not in reachable or n == entry:
                continue
            r_preds = [p for p in preds[n] if p in reachable]
            if not r_preds:
                continue
            new_dom = set.intersection(*(dom[p] for p in r_preds)) | {n}
            if new_dom != dom[n]:
                dom[n] = new_dom
                changed = True
    return dom


def natural_loop_nodes(header: int, tail: int, preds: Dict[int, Set[int]]) -> Set[int]:
    body = {header}
    if tail == header:
        return body
    work = [tail]
    body.add(tail)
    while work:
        cur = work.pop()
        for p in preds[cur]:
            if p not in body:
                body.add(p)
                work.append(p)
    return body


def analyze_function(dll_path: str, func_name: str) -> dict:
    pe = PeImageInfo(dll_path)
    syms = load_symbols(dll_path)
    resolved_name, insns = disassemble_function(dll_path, func_name)

    func_start = insns[0]["addr"]
    func_end = insns[-1]["addr"]
    func_addrs = {ins["addr"] for ins in insns}
    addr_to_idx = {ins["addr"]: i for i, ins in enumerate(insns)}

    jump_tables = resolve_jump_tables(insns, pe, func_addrs, func_start, func_end)

    # 1. Leader-Erkennung (Entry, Sprungziele, Jump-Table-Ziele, Instruktion nach Branch/Call/Ret/Term)
    leaders: Set[int] = {insns[0]["addr"]}
    for i, ins in enumerate(insns):
        mn = ins["mnemonic"]
        nxt_addr = insns[i + 1]["addr"] if i + 1 < len(insns) else None
        if mn in COND_JCC or mn in UNCOND_JMP:
            if ins["operands"].startswith("*"):
                if ins["addr"] in jump_tables:
                    for tgt in jump_tables[ins["addr"]]["target_ints"]:
                        leaders.add(tgt)
            else:
                tgt = parse_direct_target(ins["operands"], func_addrs)
                if tgt in func_addrs:
                    leaders.add(tgt)
            if nxt_addr is not None:
                leaders.add(nxt_addr)
        elif mn in CALL_OPS or mn in RET_OPS or mn in TERM_ONLY_OPS:
            if nxt_addr is not None:
                leaders.add(nxt_addr)

    sorted_leaders = sorted(leaders, key=lambda a: addr_to_idx[a])
    addr_to_bb: Dict[int, int] = {}
    blocks: List[dict] = []
    for bb_id, start_addr in enumerate(sorted_leaders):
        start_i = addr_to_idx[start_addr]
        end_i = addr_to_idx[sorted_leaders[bb_id + 1]] if bb_id + 1 < len(sorted_leaders) else len(insns)
        bb_insns = insns[start_i:end_i]
        for ins in bb_insns:
            addr_to_bb[ins["addr"]] = bb_id

        bb_defs: Set[str] = set()
        bb_uses: Set[str] = set()
        bb_calls: List[dict] = []
        nop_count = 0
        for ins in bb_insns:
            if ins["mnemonic"] in NOP_OPS:
                nop_count += 1
            d, u = analyze_insn_reg_effects(ins["mnemonic"], ins["operands"])
            bb_defs |= d
            bb_uses |= u
            if ins["mnemonic"] in CALL_OPS:
                bb_calls.append(resolve_call_target(ins, pe, syms))

        blocks.append(
            {
                "id": bb_id,
                "label": f"B{bb_id}",
                "start": f"0x{bb_insns[0]['addr']:x}",
                "end": f"0x{bb_insns[-1]['addr']:x}",
                "start_int": bb_insns[0]["addr"],
                "end_int": bb_insns[-1]["addr"],
                "insn_count": len(bb_insns),
                "nop_count": nop_count,
                "term_mnemonic": bb_insns[-1]["mnemonic"],
                "term_operands": bb_insns[-1]["operands"],
                "calls": bb_calls,
                "def_regs": sorted(bb_defs),
                "use_regs": sorted(bb_uses),
                "insns": bb_insns,
            }
        )

    # 2. CFG-Kanten aufbauen
    edges: List[dict] = []
    edge_seen: Set[Tuple[int, int, str]] = set()
    preds: Dict[int, Set[int]] = defaultdict(set)
    succs: Dict[int, Set[int]] = defaultdict(set)
    indirect_jmp_sites = 0
    ret_blocks: List[int] = []
    tail_calls: List[dict] = []
    all_calls: List[dict] = []

    def add_edge(src: int, dst: int, kind: str) -> None:
        key = (src, dst, kind)
        if key not in edge_seen:
            edge_seen.add(key)
            edges.append({"src": src, "dst": dst, "kind": kind})
        preds[dst].add(src)
        succs[src].add(dst)

    for bb in blocks:
        bid = bb["id"]
        last = bb["insns"][-1]
        mn = last["mnemonic"]
        all_calls.extend(bb["calls"])
        nxt_bb = bid + 1 if bid + 1 < len(blocks) else None

        if mn in COND_JCC:
            tgt = parse_direct_target(last["operands"], func_addrs)
            if tgt in addr_to_bb:
                add_edge(bid, addr_to_bb[tgt], "cond_jmp")
            if nxt_bb is not None:
                add_edge(bid, nxt_bb, "fallthrough")
        elif mn in UNCOND_JMP:
            if last["operands"].startswith("*"):
                indirect_jmp_sites += 1
                jt = jump_tables.get(last["addr"])
                if jt:
                    for tgt in jt["target_ints"]:
                        add_edge(bid, addr_to_bb[tgt], "indirect_jmp")
            else:
                tgt = parse_direct_target(last["operands"], func_addrs)
                if tgt in addr_to_bb:
                    add_edge(bid, addr_to_bb[tgt], "uncond_jmp")
                else:
                    # Tail-Call / externer Sprung
                    tc = resolve_call_target(last, pe, syms)
                    tc["kind"] = "tail_jmp"
                    tail_calls.append(tc)
        elif mn in RET_OPS:
            ret_blocks.append(bid)
        elif mn in TERM_ONLY_OPS:
            pass
        else:
            if nxt_bb is not None:
                add_edge(bid, nxt_bb, "fallthrough")

    # 3. Dominatoren, Back-Edges & natuerliche Schleifen
    node_ids = [b["id"] for b in blocks]
    dom = compute_dominators(0, node_ids, preds)
    back_edges: List[dict] = []
    loop_map: Dict[int, dict] = {}
    for e in edges:
        u, v = e["src"], e["dst"]
        if u in dom and v in dom[u]:
            e["is_back_edge"] = True
            back_edges.append({"src": u, "dst": v, "kind": e["kind"]})
            body = natural_loop_nodes(v, u, preds)
            if v not in loop_map:
                loop_map[v] = {
                    "header": v,
                    "header_addr": blocks[v]["start"],
                    "back_edge_tails": [],
                    "body_blocks": set(),
                }
            loop_map[v]["back_edge_tails"].append(u)
            loop_map[v]["body_blocks"] |= body
        else:
            e["is_back_edge"] = False

    loops = [
        {
            "header": info["header"],
            "header_addr": info["header_addr"],
            "back_edge_tails": sorted(set(info["back_edge_tails"])),
            "body_blocks": sorted(info["body_blocks"]),
        }
        for _hdr, info in sorted(loop_map.items())
    ]

    # Zyklomatische Komplexitaet auf eindeutigen gerichteten Block-Kanten (E - N + 2)
    unique_edge_pairs = {(e["src"], e["dst"]) for e in edges}
    n_blocks = len(blocks)
    n_edges = len(edges)
    n_unique_edges = len(unique_edge_pairs)
    cc_unique = n_unique_edges - n_blocks + 2
    cc_multi = n_edges - n_blocks + 2
    total_insns = len(insns)
    total_nops = sum(b["nop_count"] for b in blocks)
    edge_counts_by_kind: Dict[str, int] = defaultdict(int)
    for e in edges:
        edge_counts_by_kind[e["kind"]] += 1

    # Aufrufe inkl. __imp_-Klassifikation
    iat_calls = [c for c in all_calls if c["kind"] == "iat_import"]
    vmp_markers = [
        c for c in all_calls if "VMProtect" in c["target"]
    ]
    win32_apis = [
        c for c in iat_calls if "VMProtect" not in c["target"]
    ]

    clean_blocks = []
    for bb in blocks:
        clean_blocks.append(
            {
                "id": bb["id"],
                "label": bb["label"],
                "start": bb["start"],
                "end": bb["end"],
                "insn_count": bb["insn_count"],
                "nop_count": bb["nop_count"],
                "term": f"{bb['term_mnemonic']} {bb['term_operands']}".strip(),
                "calls": bb["calls"],
                "def_regs": bb["def_regs"],
                "use_regs": bb["use_regs"],
                "is_ret": bb["id"] in ret_blocks,
                "is_loop_header": bb["id"] in loop_map,
                "preds": sorted(preds[bb["id"]]),
                "succs": sorted(succs[bb["id"]]),
            }
        )

    clean_jts = [
        {k: v for k, v in jt.items() if k != "target_ints"}
        for jt in jump_tables.values()
    ]

    return {
        "dll": dll_path,
        "image_base": f"0x{pe.image_base:x}",
        "function": resolved_name,
        "start_addr": f"0x{func_start:x}",
        "end_addr": f"0x{func_end:x}",
        "metrics": {
            "insns": total_insns,
            "insns_no_nop": total_insns - total_nops,
            "nops": total_nops,
            "blocks": n_blocks,
            "edges": n_edges,
            "unique_edges": n_unique_edges,
            "cyclomatic_complexity": cc_unique,
            "cyclomatic_complexity_multiedge": cc_multi,
            "back_edges": len(back_edges),
            "loops": len(loops),
            "calls": len(all_calls),
            "iat_calls": len(iat_calls),
            "win32_api_calls": len(win32_apis),
            "vmp_marker_calls": len(vmp_markers),
            "indirect_jmps": indirect_jmp_sites,
            "jump_tables": len(clean_jts),
            "ret_blocks": len(ret_blocks),
            "tail_jmps": len(tail_calls),
            "edges_by_kind": dict(sorted(edge_counts_by_kind.items())),
        },
        "calls": all_calls,
        "tail_jmps": tail_calls,
        "jump_tables": clean_jts,
        "back_edges": back_edges,
        "loops": loops,
        "ret_blocks": ret_blocks,
        "blocks": clean_blocks,
        "edges": edges,
    }


def _mm_escape(text: str) -> str:
    return text.replace('"', "'").replace("<", "[").replace(">", "]")


def render_mermaid(result: dict, max_nodes: int = 80) -> str:
    """Erzeugt ein valides Mermaid flowchart TD (Labels in Anfuehrungszeichen)."""
    blocks = result["blocks"]
    edges = result["edges"]
    out: List[str] = ["flowchart TD"]
    shown = {b["id"] for b in blocks[:max_nodes]}

    for b in blocks:
        if b["id"] not in shown:
            continue
        tags = []
        if b["id"] == 0:
            tags.append("ENTRY")
        if b["is_loop_header"]:
            tags.append("LOOP")
        if b["is_ret"]:
            tags.append("RET")
        tag_s = f" [{','.join(tags)}]" if tags else ""
        call_s = ""
        if b["calls"]:
            names = ", ".join(c["target"].replace("__imp_", "") for c in b["calls"][:2])
            if len(b["calls"]) > 2:
                names += f", +{len(b['calls']) - 2}"
            call_s = f" | call {names}"
        lbl = _mm_escape(
            f"{b['label']} {b['start']}{tag_s} ({b['insn_count']}i) {b['term']}{call_s}"
        )
        out.append(f'    B{b["id"]}["{lbl}"]')

    if len(blocks) > max_nodes:
        out.append(f'    TRUNC["... +{len(blocks) - max_nodes} weitere Bloecke ausgeblendet"]')

    style_map = {
        "fallthrough": "-->",
        "cond_jmp": "-->|jcc|",
        "uncond_jmp": "-->|jmp|",
        "indirect_jmp": "-.->|tbl|",
    }
    for e in edges:
        if e["src"] not in shown or e["dst"] not in shown:
            continue
        if e["is_back_edge"]:
            out.append(f'    B{e["src"]} ==>|back| B{e["dst"]}')
        else:
            arrow = style_map.get(e["kind"], "-->")
            out.append(f'    B{e["src"]} {arrow} B{e["dst"]}')

    return "\n".join(out)


def render_text(result: dict) -> str:
    m = result["metrics"]
    lines = [
        f"DLL:       {result['dll']} (ImageBase {result['image_base']})",
        f"Funktion:  {result['function']} ({result['start_addr']}..{result['end_addr']})",
        (
            f"Metriken:  insns={m['insns']} (ohne NOP={m['insns_no_nop']}, nop={m['nops']}), "
            f"blocks={m['blocks']}, edges={m['edges']} (unique={m['unique_edges']}), "
            f"CC={m['cyclomatic_complexity']}, loops={m['loops']} (back_edges={m['back_edges']}), "
            f"calls={m['calls']} (iat={m['iat_calls']}, vmp={m['vmp_marker_calls']}), "
            f"indirect_jmps={m['indirect_jmps']} (tables={m['jump_tables']}), ret_blocks={m['ret_blocks']}"
        ),
        f"Kanten:    {m['edges_by_kind']}",
    ]
    if result["calls"]:
        lines.append("Calls:")
        for c in result["calls"]:
            dll_s = f" [{c['dll']}]" if c["dll"] else ""
            lines.append(f"  {c['at']} -> {c['target']}{dll_s} ({c['kind']})")
    if result["tail_jmps"]:
        lines.append("Tail-Jumps:")
        for tc in result["tail_jmps"]:
            dll_s = f" [{tc['dll']}]" if tc["dll"] else ""
            lines.append(f"  {tc['at']} -> {tc['target']}{dll_s}")
    if result["jump_tables"]:
        lines.append("Jump-Tables:")
        for jt in result["jump_tables"]:
            lines.append(
                f"  jmp@{jt['jmp_addr']} table@{jt['table_va']} idx={jt['index_reg']} "
                f"entries={jt['num_entries']} unique_targets={jt['unique_targets']}"
            )
    if result["loops"]:
        lines.append("Loops:")
        for lp in result["loops"]:
            lines.append(
                f"  header=B{lp['header']} ({lp['header_addr']}) "
                f"tails={[f'B{t}' for t in lp['back_edge_tails']]} "
                f"body={len(lp['body_blocks'])} Bloecke"
            )
    lines.append("Basic Blocks:")
    for b in result["blocks"]:
        flags = []
        if b["is_loop_header"]:
            flags.append("LOOP")
        if b["is_ret"]:
            flags.append("RET")
        fs = f" [{' '.join(flags)}]" if flags else ""
        lines.append(
            f"  {b['label']:>3} {b['start']}..{b['end']} ({b['insn_count']:2d}i){fs} "
            f"term='{b['term']}' preds={b['preds']} succs={b['succs']} "
            f"def={b['def_regs']} use={b['use_regs']}"
        )
    return "\n".join(lines)


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        description="Statischer Windows-PE-x64-Disassembly- & CFG-Analyzer (eigene ungeschuetzte DLLs)"
    )
    ap.add_argument("--dll", required=True, help="Pfad zur eigenen ungeschuetzten Windows-x64-DLL")
    ap.add_argument("--func", required=True, help="Symbol-/Funktionsname (z. B. fn07_fold_hwid_and_disk)")
    ap.add_argument("--json", action="store_true", help="Ausgabe als JSON")
    ap.add_argument("--mermaid", action="store_true", help="Ausgabe als Mermaid flowchart TD")
    ap.add_argument("--max-mermaid-nodes", type=int, default=80, help="Limit fuer Mermaid-Knoten")
    args = ap.parse_args(argv)

    result = analyze_function(args.dll, args.func)
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    elif args.mermaid:
        print(render_mermaid(result, max_nodes=args.max_mermaid_nodes))
    else:
        print(render_text(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
