#!/usr/bin/env python3
"""Strikt black-box VM-Handler-Semantik-Klassifizierer & Bytecode-Disassembler.

Startet ausschliesslich von den durch `auto_vm_dumper_and_disasm.py` (`69_`,
rein lesend) dynamisch entdeckten Dispatcher-Hubs, `handler_rva`s und
`.rdata`-Bytecode-Spans. Es werden keinerlei Quell-/Headerdateien (`*.c`/`*.h`)
gelesen und keinerlei Opcode-Nummern oder Handler-RVAs festverdrahtet.

Kombiniert:
  - **Unicorn 2.1.4** (`UC_HOOK_CODE`, `UC_HOOK_MEM_READ`/`WRITE`) zur
    dynamischen Handler-Slice- und `Δvsp`/`Δvip`-Erfassung,
  - **Capstone 5.0.9** (`detail=True`) fuer Disassembly & Operanden-Analyse,
  - **Z3 5.5.0 (`QF_BV`)** zur symbolischen 32-Bit-Ausfuehrung jedes
    ALU-Handlers und formalen `unsat`-Aequivalenzpruefung gegen kanonische
    ISA-Operationen (`ADD`, `SUB`, `MUL`, `XOR`, `AND`, `OR`, `NOT`, `NEG`,
    `SHL`, `SHR`, `SAR`, `ROL`, `ROR`).

Unbekannte/komplexe Handler (wie der synthetische Negativtest `rol(a, 5) ^ b`)
werden ehrlich als `UNKNOWN_COMPLEX` klassifiziert (`z3_verified = False`).

Delegiert unter System-`python3` automatisch an `.venv/bin/python -B`
(abschaltbar per `--no-venv`). Alle Altmodule und DLLs bleiben unveraendert.
"""

from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import dataclass, field
import json
from pathlib import Path
import struct
import subprocess
import sys
import time
from typing import Any, Optional

LAB_DIR = Path(__file__).resolve().parent
ROOT_DIR = LAB_DIR.parent
VENV_PYTHON = ROOT_DIR / ".venv" / "bin" / "python"

if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

try:
    import capstone  # type: ignore
    from capstone import x86 as cs_x86  # type: ignore
    import unicorn  # type: ignore
    import z3  # type: ignore

    BACKEND_AVAILABLE = True
except ImportError:
    capstone = None  # type: ignore
    cs_x86 = None  # type: ignore
    unicorn = None  # type: ignore
    z3 = None  # type: ignore
    BACKEND_AVAILABLE = False

import auto_vm_dumper_and_disasm as avd  # noqa: E402
import unicorn_capstone_backend as ucb  # noqa: E402
from win_pe_emu_harness import LoadedPE64, load_pe64_image  # noqa: E402

LOAD_BASE = ucb.LOAD_BASE
BW_A = ucb.BW_A
BW_B = ucb.BW_B
VM_INPUT = 0x12345678
TARGETS = ("stack-vm", "reg-vm")

REG_MAP_SUB: dict[str, tuple[str, int]] = {}
for _base, _names in [
    ("rax", (("rax", 64), ("eax", 32), ("ax", 16), ("al", 8))),
    ("rbx", (("rbx", 64), ("ebx", 32), ("bx", 16), ("bl", 8))),
    ("rcx", (("rcx", 64), ("ecx", 32), ("cx", 16), ("cl", 8))),
    ("rdx", (("rdx", 64), ("edx", 32), ("dx", 16), ("dl", 8))),
    ("rsi", (("rsi", 64), ("esi", 32), ("si", 16), ("sil", 8))),
    ("rdi", (("rdi", 64), ("edi", 32), ("di", 16), ("dil", 8))),
    ("rbp", (("rbp", 64), ("ebp", 32), ("bp", 16), ("bpl", 8))),
    ("rsp", (("rsp", 64), ("esp", 32), ("sp", 16), ("spl", 8))),
]:
    for _n, _w in _names:
        REG_MAP_SUB[_n] = (_base, _w)
for _idx in range(8, 16):
    _b = f"r{_idx}"
    REG_MAP_SUB[_b] = (_b, 64)
    REG_MAP_SUB[_b + "d"] = (_b, 32)
    REG_MAP_SUB[_b + "w"] = (_b, 16)
    REG_MAP_SUB[_b + "b"] = (_b, 8)


@dataclass
class SliceInsn:
    """Ein ausgefuehrter x86-64-Befehl innerhalb einer Handler-Instanz."""

    va: int
    size: int
    raw_bytes: bytes
    mnemonic: str
    op_str: str
    regs_before: dict[str, int]
    mem_reads: list[tuple[int, int, int, str]] = field(default_factory=list)
    mem_writes: list[tuple[int, int, int, str]] = field(default_factory=list)
    is_ind_jmp: bool = False
    is_call: bool = False
    is_ret: bool = False


@dataclass
class HandlerInstance:
    """Eine komplette dynamisch beobachtete Ausfuehrung eines VM-Handlers."""

    index: int
    hub_rva: int
    handler_rva: int
    pc_rdata_off: Optional[int]
    next_pc_rdata_off: Optional[int]
    fetch_byte_hex: str
    bc_bytes_read: list[tuple[int, bytes]] = field(default_factory=list)
    insns: list[SliceInsn] = field(default_factory=list)
    vm_arr_reads: list[tuple[int, int]] = field(default_factory=list)
    vm_arr_writes: list[tuple[int, int]] = field(default_factory=list)
    local_reads: int = 0
    local_writes: int = 0
    ext_reads: int = 0
    ext_writes: int = 0
    enters_subhub: bool = False
    exits_vm: bool = False
    vsp_before: Optional[int] = None
    vsp_after: Optional[int] = None
    has_cond_branch_on_operand: bool = False
    has_cmp_eq_pattern: bool = False
    in_sym_env: dict[str, Any] = field(default_factory=dict)
    out_sym_env: dict[str, Any] = field(default_factory=dict)


def find_backend_python() -> Optional[Path]:
    """Gibt den Interpreter mit Unicorn, Capstone und Z3 zurueck."""
    if BACKEND_AVAILABLE:
        return Path(sys.executable)
    if VENV_PYTHON.is_file():
        return VENV_PYTHON
    return None


def _norm_reg(name: str) -> tuple[str, int]:
    """Normalisiert ein Register auf `(kanonischer_64bit_name, breite_in_bit)`."""
    return REG_MAP_SUB.get(name.lower(), (name.lower(), 64))


def _canonical_alu_specs(ctx: Any, a: Any, b: Any) -> list[tuple[str, str, Any]]:
    """Liefert kanonische 32-Bit-ISA-Gleichungen fuer die formale Z3-`QF_BV`-Pruefung."""
    sh_b = b & z3.BitVecVal(31, 32, ctx=ctx)
    sh_a = a & z3.BitVecVal(31, 32, ctx=ctx)
    return [
        ("ADD", "a,b", a + b),
        ("SUB", "a,b", a - b),
        ("SUB", "b,a", b - a),
        ("MUL", "a,b", a * b),
        ("XOR", "a,b", a ^ b),
        ("AND", "a,b", a & b),
        ("OR", "a,b", a | b),
        ("SHL", "a,b", a << sh_b),
        ("SHL", "b,a", b << sh_a),
        ("SHR", "a,b", z3.LShR(a, sh_b)),
        ("SHR", "b,a", z3.LShR(b, sh_a)),
        ("SAR", "a,b", a >> sh_b),
        ("SAR", "b,a", b >> sh_a),
        ("ROL", "a,b", z3.RotateLeft(a, sh_b)),
        ("ROL", "b,a", z3.RotateLeft(b, sh_a)),
        ("ROR", "a,b", z3.RotateRight(a, sh_b)),
        ("ROR", "b,a", z3.RotateRight(b, sh_a)),
    ]


def _canonical_unary_specs(ctx: Any, a: Any) -> list[tuple[str, str, Any]]:
    """Liefert kanonische unaere 32-Bit-ISA-Gleichungen fuer die formale Z3-Pruefung."""
    return [
        ("NOT", "a", ~a),
        ("NEG", "a", -a),
        ("COPY", "a", a),
    ]


def classify_symbolic_expr_z3(ctx: Any, expr: Any, sym_a: Any, sym_b: Any, used_a: bool, used_b: bool) -> dict[str, Any]:
    """Prueft eine symbolische `BitVec(32)`-Ausgabe formal per Z3 `QF_BV` gegen ISA-Templates."""
    if not used_a and not used_b:
        return {"mnemonic": "UNKNOWN_COMPLEX", "z3_verified": False, "operand_order": "", "expr": str(expr)}
    candidates = _canonical_alu_specs(ctx, sym_a, sym_b) if (used_a and used_b) else _canonical_unary_specs(ctx, sym_a if used_a else sym_b)
    for mn, order, spec in candidates:
        solver = z3.Solver(ctx=ctx)
        solver.set("timeout", 2000)
        solver.add(expr != spec)
        if solver.check() == z3.unsat:
            return {
                "mnemonic": mn,
                "z3_verified": True,
                "operand_order": order,
                "z3_status": "unsat",
                "expr": str(z3.simplify(expr)),
            }
    return {
        "mnemonic": "UNKNOWN_COMPLEX",
        "z3_verified": False,
        "operand_order": "",
        "z3_status": "sat_all_templates",
        "expr": str(z3.simplify(expr)),
    }


def _to_bv32(ctx: Any, val: Any) -> Any:
    """Konvertiert Integer oder Z3-Wert sauber in `BitVec(32)`."""
    if isinstance(val, int):
        return z3.BitVecVal(val & 0xFFFFFFFF, 32, ctx=ctx)
    if val.size() == 32:
        return val
    if val.size() > 32:
        return z3.Extract(31, 0, val)
    return z3.ZeroExt(32 - val.size(), val)


def _is_sym(val: Any) -> bool:
    """Prueft, ob ein Register-/Speicherwert einen symbolischen Z3-Ausdruck traegt."""
    return not isinstance(val, int)


def _eval_slice_z3(
    md: Any,
    insns: list[SliceInsn],
    stack_slot_reads: list[tuple[int, int]],
    preset_reg_syms: Optional[dict[str, Any]] = None,
    use_stack_order: bool = True,
) -> tuple[Optional[dict[str, Any]], dict[str, Any], Optional[Any]]:
    """Fuehrt einen einzelnen Handler-Slice symbolisch in Z3 `BitVec(32)` aus."""
    ctx = z3.Context()
    sym_a = z3.BitVec("a", 32, ctx=ctx)
    sym_b = z3.BitVec("b", 32, ctx=ctx)
    reg_env: dict[str, Any] = {}
    if preset_reg_syms:
        # Vorbelegte Register-Symbole aus einem vorgelagerten `BINOP_DISPATCH` uebertragen
        for rname, tag in preset_reg_syms.items():
            if tag == "a":
                reg_env[rname] = sym_a
            elif tag == "b":
                reg_env[rname] = sym_b

    # Eindeutige gelesene VM-Array-Slots auf (a, b) abbilden (Stack-VM: niedrigerer Index = a, hoeherer = b)
    uniq_addrs: list[int] = []
    for addr, _val in stack_slot_reads:
        if addr not in uniq_addrs:
            uniq_addrs.append(addr)
    addr_to_sym: dict[int, Any] = {}
    used_a = False
    used_b = False
    if preset_reg_syms:
        used_a = "a" in preset_reg_syms.values()
        used_b = "b" in preset_reg_syms.values()
    elif len(uniq_addrs) == 1:
        addr_to_sym[uniq_addrs[0]] = sym_a
        used_a = True
    elif len(uniq_addrs) >= 2:
        if use_stack_order:
            ordered = sorted(uniq_addrs[:2])
            addr_to_sym[ordered[0]] = sym_a
            addr_to_sym[ordered[1]] = sym_b
        else:
            addr_to_sym[uniq_addrs[0]] = sym_a
            addr_to_sym[uniq_addrs[1]] = sym_b
        used_a = True
        used_b = True

    def read_op(ins: Any, op: Any, si: SliceInsn, read_cursor: list[int]) -> Any:
        """Liest den konkreten oder symbolischen 32-Bit-Wert eines Capstone-Operanden."""
        if op.type == cs_x86.X86_OP_IMM:
            return int(op.imm) & 0xFFFFFFFF
        if op.type == cs_x86.X86_OP_REG:
            rn, _w = _norm_reg(ins.reg_name(op.reg))
            if rn in reg_env:
                return reg_env[rn]
            return si.regs_before.get(rn, 0) & 0xFFFFFFFF
        if op.type == cs_x86.X86_OP_MEM:
            if read_cursor[0] < len(si.mem_reads):
                addr, _sz, val, _rn = si.mem_reads[read_cursor[0]]
                read_cursor[0] += 1
                if addr in addr_to_sym:
                    return addr_to_sym[addr]
                return val & 0xFFFFFFFF
        return 0

    def write_reg(ins: Any, op: Any, val: Any) -> None:
        """Schreibt einen konkreten oder symbolischen Wert in `reg_env`."""
        if op.type == cs_x86.X86_OP_REG:
            rn, _w = _norm_reg(ins.reg_name(op.reg))
            if _is_sym(val):
                reg_env[rn] = _to_bv32(ctx, val)
            else:
                reg_env.pop(rn, None)

    out_expr: Optional[Any] = None
    out_reg_tags: dict[str, Any] = {}
    for si in insns:
        dec = list(md.disasm(si.raw_bytes, si.va, count=1))
        if not dec:
            continue
        ins = dec[0]
        mn = ins.mnemonic.lower()
        ops = ins.operands
        rcur = [0]

        if mn == "mov" and len(ops) == 2:
            src_v = read_op(ins, ops[1], si, rcur)
            if ops[0].type == cs_x86.X86_OP_REG:
                write_reg(ins, ops[0], src_v)
            elif ops[0].type == cs_x86.X86_OP_MEM and _is_sym(src_v):
                out_expr = _to_bv32(ctx, src_v)
                break
        elif mn in ("movzx", "movsx", "movsxd", "cdqe") and len(ops) >= 1:
            if len(ops) == 2:
                src_v = read_op(ins, ops[1], si, rcur)
                write_reg(ins, ops[0], src_v)
        elif mn == "lea" and len(ops) == 2 and ops[1].type == cs_x86.X86_OP_MEM:
            # `lea eax, [rcx + r8]` als 32-Bit-Addition behandeln (GCC-Idiom!)
            m = ops[1].mem
            if m.base != 0 and m.index != 0 and m.scale == 1 and m.disp == 0:
                rb, _ = _norm_reg(ins.reg_name(m.base))
                ri, _ = _norm_reg(ins.reg_name(m.index))
                vb = reg_env.get(rb)
                vi = reg_env.get(ri)
                if vb is not None or vi is not None:
                    b_sym = _to_bv32(ctx, vb if vb is not None else si.regs_before.get(rb, 0))
                    i_sym = _to_bv32(ctx, vi if vi is not None else si.regs_before.get(ri, 0))
                    write_reg(ins, ops[0], b_sym + i_sym)
        elif mn in ("add", "sub", "xor", "and", "or", "imul") and len(ops) == 2:
            lv = read_op(ins, ops[0], si, rcur)
            rv = read_op(ins, ops[1], si, rcur)
            if _is_sym(lv) or _is_sym(rv):
                ls = _to_bv32(ctx, lv)
                rs = _to_bv32(ctx, rv)
                if mn == "add":
                    res = ls + rs
                elif mn == "sub":
                    res = ls - rs
                elif mn == "xor":
                    res = ls ^ rs
                elif mn == "and":
                    res = ls & rs
                elif mn == "or":
                    res = ls | rs
                else:
                    res = ls * rs
                write_reg(ins, ops[0], res)
        elif mn in ("not", "neg") and len(ops) == 1:
            lv = read_op(ins, ops[0], si, rcur)
            if _is_sym(lv):
                ls = _to_bv32(ctx, lv)
                write_reg(ins, ops[0], (~ls) if mn == "not" else (-ls))
        elif mn in ("shl", "shr", "sar", "rol", "ror") and len(ops) == 2:
            lv = read_op(ins, ops[0], si, rcur)
            rv = read_op(ins, ops[1], si, rcur)
            if _is_sym(lv) or _is_sym(rv):
                ls = _to_bv32(ctx, lv)
                rs = _to_bv32(ctx, rv) & z3.BitVecVal(31, 32, ctx=ctx)
                if mn == "shl":
                    res = ls << rs
                elif mn == "shr":
                    res = z3.LShR(ls, rs)
                elif mn == "sar":
                    res = ls >> rs
                elif mn == "rol":
                    res = z3.RotateLeft(ls, rs)
                else:
                    res = z3.RotateRight(ls, rs)
                write_reg(ins, ops[0], res)
        elif mn == "jmp" and ops and ops[0].type == cs_x86.X86_OP_REG:
            # Falls wir einen Sub-Dispatch erreichen, aktive Register-Tags weitergeben
            for rn, val in reg_env.items():
                if val is sym_a:
                    out_reg_tags[rn] = "a"
                elif val is sym_b:
                    out_reg_tags[rn] = "b"
            break

    if out_expr is None:
        return None, out_reg_tags, None

    cls = classify_symbolic_expr_z3(ctx, out_expr, sym_a, sym_b, used_a, used_b)
    return cls, out_reg_tags, out_expr


def _capture_handler_instances(
    dll_path: Path,
    export_name: str,
    args: list[int],
    is_stack_vm: bool,
) -> tuple[list[HandlerInstance], dict[str, Any], int]:
    """Zeichnet alle dynamischen Handler-Ausfuehrungen eines VM-Exports in Unicorn 2 auf."""
    pe: LoadedPE64 = load_pe64_image(dll_path, target_base=LOAD_BASE)
    mu = ucb.map_loaded_pe_to_unicorn(pe)
    rmap = ucb._uc_reg_map()
    ucb._reset_uc_state(mu, pe, args, rmap)

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    regions = [(r.base, r.base + r.size, r.name) for r in pe.mem.regions]

    def resolve_sec(addr: int) -> str:
        """Liefert den PE-Abschnittsnamen fuer eine virtuelle Adresse."""
        for base, end, rname in regions:
            if base <= addr < end:
                return rname
        return "other"

    instances: list[HandlerInstance] = []
    cur_inst: Optional[HandlerInstance] = None
    pending_insn: Optional[SliceInsn] = None
    pending_ind_jmp: Optional[tuple[int, int]] = None
    pending_bc_reads: list[tuple[int, bytes, int]] = []
    jt_rips: set[int] = set()
    last_rdata_4b_rip: Optional[int] = None
    last_rdata_step = -99
    step_idx = 0
    in_handler_sub_call = 0

    def snap_regs(uc: Any) -> dict[str, int]:
        """Liest den aktuellen 64-Bit-Registerzustand aus Unicorn 2."""
        return {rn: uc.reg_read(rmap[rn]) for rn in ucb.REG_ORDER}

    def hook_code(uc: Any, address: int, size: int, _user: Any) -> None:
        """Trennt Handler-Instanzen entlang indirekter `jmp reg`-Hubs und sammelt Slices."""
        nonlocal cur_inst, pending_insn, pending_ind_jmp, last_rdata_4b_rip, step_idx, in_handler_sub_call
        step_idx += 1
        rva = address - LOAD_BASE

        if pending_ind_jmp is not None:
            hub_rva, prev_jt_rip = pending_ind_jmp
            pending_ind_jmp = None
            if prev_jt_rip != -1:
                jt_rips.add(prev_jt_rip)
            clean_bc = [(off, rb, rip) for off, rb, rip in pending_bc_reads if rip not in jt_rips]
            pending_bc_reads.clear()
            pc_off = clean_bc[-1][0] if clean_bc else None
            fetch_hex = clean_bc[-1][1].hex() if clean_bc else ""
            if cur_inst is not None:
                # Falls der vorige Handler direkt in einen Sub-Hub sprang, markieren
                if in_handler_sub_call == 0 and len(cur_inst.insns) <= 25 and cur_inst.vm_arr_reads and not cur_inst.vm_arr_writes:
                    cur_inst.enters_subhub = True
                cur_inst.next_pc_rdata_off = pc_off
                instances.append(cur_inst)
            cur_inst = HandlerInstance(
                index=len(instances),
                hub_rva=hub_rva,
                handler_rva=rva,
                pc_rdata_off=pc_off,
                next_pc_rdata_off=None,
                fetch_byte_hex=fetch_hex,
                bc_bytes_read=[(o, rb) for o, rb, _r in clean_bc],
            )
            in_handler_sub_call = 0

        raw = bytes(uc.mem_read(address, max(1, min(size, 15))))
        dec = list(md.disasm(raw, address, count=1))
        mn = dec[0].mnemonic.lower() if dec else "db"
        ops = dec[0].op_str if dec else ""
        is_ind_jmp = bool(dec and mn == "jmp" and dec[0].operands and dec[0].operands[0].type == cs_x86.X86_OP_REG)
        is_call = (mn == "call")
        is_ret = (mn == "ret")

        si = SliceInsn(
            va=address,
            size=size,
            raw_bytes=raw,
            mnemonic=mn,
            op_str=ops,
            regs_before=snap_regs(uc),
            is_ind_jmp=is_ind_jmp,
            is_call=is_call,
            is_ret=is_ret,
        )
        pending_insn = si
        if cur_inst is not None:
            cur_inst.insns.append(si)
            if is_call:
                in_handler_sub_call += 1
            elif is_ret and in_handler_sub_call > 0:
                in_handler_sub_call -= 1
            elif is_ret and in_handler_sub_call == 0:
                cur_inst.exits_vm = True
        if is_ind_jmp:
            jt_rip = last_rdata_4b_rip if (last_rdata_4b_rip is not None and (step_idx - last_rdata_step) <= 8) else -1
            pending_ind_jmp = (rva, jt_rip)

    # Korrekten .rdata-Basisoffset berechnen (nicht festverdrahtet!)
    rdata_base = next(r.base for r in pe.mem.regions if r.name == ".rdata")

    def hook_mem_clean(uc: Any, access: int, address: int, size: int, value: int, _user: Any) -> None:
        """Erfasst Speicherzugriffe mit exaktem `.rdata`-Offset."""
        nonlocal last_rdata_4b_rip, last_rdata_step
        sec = resolve_sec(address)
        is_read = (access == unicorn.UC_MEM_READ)
        val = int.from_bytes(bytes(uc.mem_read(address, size)), "little") if is_read else (value & ((1 << (8 * size)) - 1))
        if pending_insn is not None:
            if is_read:
                pending_insn.mem_reads.append((address, size, val, sec))
            else:
                pending_insn.mem_writes.append((address, size, val, sec))
        if sec == ".rdata" and is_read:
            rip_rva = (pending_insn.va - LOAD_BASE) if pending_insn else 0
            raw_b = bytes(uc.mem_read(address, size))
            pending_bc_reads.append((address - rdata_base, raw_b, rip_rva))
            if len(pending_bc_reads) > 24:
                del pending_bc_reads[:-24]
            if size in (4, 8):
                last_rdata_4b_rip = rip_rva
                last_rdata_step = step_idx

    h_code = mu.hook_add(unicorn.UC_HOOK_CODE, hook_code)
    h_mem = mu.hook_add(unicorn.UC_HOOK_MEM_READ | unicorn.UC_HOOK_MEM_WRITE, hook_mem_clean)
    mu.emu_start(pe.exports[export_name], pe.ret_sentinel, count=50000)
    mu.hook_del(h_code)
    mu.hook_del(h_mem)
    if cur_inst is not None:
        instances.append(cur_inst)

    # Nachbearbeitung: exakte JT-RIPs aus allen Instanzen bereinigen & Stack/Regfile-Zugriffe zaehlen
    for inst in instances:
        # Nur echte VM-Array-Slots (4-Byte-Zugriffe auf STACK im Handler-Kern vor dem naechsten Dispatch)
        indexed_stack_reads: list[tuple[int, int]] = []
        indexed_stack_writes: list[tuple[int, int]] = []
        for si in inst.insns:
            dec = list(md.disasm(si.raw_bytes, si.va, count=1))
            if not dec:
                continue
            ins = dec[0]
            has_idx_scale4 = any(
                op.type == cs_x86.X86_OP_MEM and op.mem.scale == 4
                for op in ins.operands
            )
            if has_idx_scale4:
                for addr, sz, val, sec in si.mem_reads:
                    if sec == "STACK" and sz == 4:
                        indexed_stack_reads.append((addr, val))
                for addr, sz, val, sec in si.mem_writes:
                    if sec == "STACK" and sz == 4:
                        indexed_stack_writes.append((addr, val))
            else:
                for _addr, sz, _val, sec in si.mem_reads:
                    if sec == "STACK" and sz == 4:
                        inst.local_reads += 1
                    elif sec == "STACK" and sz == 8:
                        inst.ext_reads += 1
                for _addr, sz, _val, sec in si.mem_writes:
                    if sec == "STACK" and sz == 4:
                        inst.local_writes += 1
                    elif sec == "STACK" and sz == 8:
                        inst.ext_writes += 1
        inst.vm_arr_reads = indexed_stack_reads
        inst.vm_arr_writes = indexed_stack_writes
        # `ret`-Schreiben auf den Caller-Ausgabepuffer erkennen (mov dword ptr [rdi], eax)
        if inst.insns and any("dword ptr [rdi]" in si.op_str or "dword ptr [rsi]" in si.op_str for si in inst.insns):
            if inst.exits_vm or (not is_stack_vm and inst.insns[-1].mnemonic == "ret"):
                inst.exits_vm = True
        # Fuer Stack-VM `ebx` (SP) Delta nur aus echten indizierten Zugriffen ableiten
        inst.vsp_before = len(indexed_stack_reads)
        inst.vsp_after = len(indexed_stack_writes)

    rax_u32 = mu.reg_read(rmap["rax"]) & 0xFFFFFFFF
    meta = {"dll": dll_path.name, "export": export_name, "rax_hex": f"0x{rax_u32:08x}", "is_stack_vm": is_stack_vm}
    return instances, meta, rax_u32


def _analyze_vm_export(
    dll_path: Path,
    export_name: str,
    args: list[int],
    group: str,
) -> dict[str, Any]:
    """Klassifiziert alle Handler eines VM-Exports strikt black-box und disassembliert den Stream."""
    is_stack_vm = (group == "stack-vm")
    det = avd.analyze_export_blackbox(dll_path, export_name, args, ret_bits=32, expected_group=group)
    instances, _meta, rax_u32 = _capture_handler_instances(dll_path, export_name, args, is_stack_vm=is_stack_vm)

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True

    # Dominantes `[base + idx*4 + disp]`-Displacement als Virt-Stack vs. Local-Array lernen (rein black-box!)
    disp_counts: Counter[tuple[str, int]] = Counter()
    for inst in instances:
        for si in inst.insns:
            dec = list(md.disasm(si.raw_bytes, si.va, count=1))
            if not dec:
                continue
            ins = dec[0]
            for op in ins.operands:
                if op.type == cs_x86.X86_OP_MEM and op.mem.scale == 4 and op.mem.base != 0:
                    bname, _ = _norm_reg(ins.reg_name(op.mem.base))
                    if bname in ("rbp", "rsp"):
                        disp_counts[(bname, int(op.mem.disp))] += 1
    vstack_key = disp_counts.most_common(1)[0][0] if disp_counts else None

    def _slot_roles(inst_obj: HandlerInstance) -> tuple[int, int, int, int, int]:
        """Zaehlt (vstack_r, vstack_w, local_r, local_w, ext_arr_r) einer Handler-Instanz."""
        vr = vw = lr = lw = er = 0
        for si in inst_obj.insns:
            dec = list(md.disasm(si.raw_bytes, si.va, count=1))
            if not dec:
                continue
            ins = dec[0]
            for op in ins.operands:
                if op.type != cs_x86.X86_OP_MEM or op.mem.scale != 4 or op.mem.base == 0:
                    continue
                bname, _ = _norm_reg(ins.reg_name(op.mem.base))
                key_d = (bname, int(op.mem.disp))
                is_r = bool(op.access & capstone.CS_AC_READ)
                is_w = bool(op.access & capstone.CS_AC_WRITE)
                if bname not in ("rbp", "rsp"):
                    # Sprungtabellen-Reads in .rdata nicht als Caller-Argument-Array zaehlen
                    is_rdata_jt = any(
                        sec == ".rdata" for _a, _sz, _v, sec in si.mem_reads
                    )
                    if is_r and not is_rdata_jt:
                        er += 1
                elif vstack_key is not None and key_d == vstack_key:
                    if is_r:
                        vr += 1
                    if is_w:
                        vw += 1
                else:
                    if is_r:
                        lr += 1
                    if is_w:
                        lw += 1
        return vr, vw, lr, lw, er

    def _extract_operands(inst_obj: HandlerInstance, mn_label: str) -> str:
        """Formatiert die dynamisch gelesenen Bytecode-Operanden fuer das Pseudo-Disassembly."""
        if not is_stack_vm:
            rb = inst_obj.fetch_byte_hex
            if len(rb) == 8:
                raw_b = bytes.fromhex(rb)
                if mn_label == "LOAD_IMM":
                    imm_reads = [
                        val for si in inst_obj.insns
                        for addr, sz, val, sec in si.mem_reads
                        if sec == ".rdata" and sz == 4
                    ]
                    # Erster 4-B-.rdata-Read im Handler-Body ist das Immediate-Wort (vor dem JT-Read am Ende)
                    imm_s = f", imm=0x{imm_reads[0]:08x}" if imm_reads else ""
                    return f"rd=r{raw_b[1]}{imm_s}"
                if mn_label == "NOT":
                    return f"rd=r{raw_b[1]}, rs=r{raw_b[2]}"
                if mn_label == "RET_HALT":
                    return f"rs=r{raw_b[2]}"
                if mn_label == "CMP_EQ":
                    return f"rs1=r{raw_b[2]}, rs2=r{raw_b[3]}"
                if mn_label == "BRANCH_COND":
                    return f"target_rel={raw_b[1]}"
                return f"rd=r{raw_b[1]}, rs1=r{raw_b[2]}, rs2=r{raw_b[3]}"
            return ""
        if mn_label == "PUSH_IMM":
            imm4 = [b for _o, b in inst_obj.bc_bytes_read if len(b) == 4]
            if imm4:
                return f"0x{int.from_bytes(imm4[0], 'little'):08x}"
        if mn_label in ("LOAD_ARG", "LOAD_LOCAL", "STORE_LOCAL"):
            # Naechstes 1-Byte-Operandenfeld aus den gelesenen Bytecode-Bytes nach dem Opcode
            if inst_obj.pc_rdata_off is not None:
                for off, b in inst_obj.bc_bytes_read:
                    if off == inst_obj.pc_rdata_off + 1 and len(b) == 1:
                        prefix = "arg" if mn_label == "LOAD_ARG" else "loc"
                        return f"{prefix}[{b[0]}]"
        return ""

    # Durchlauf 1: jeden Handler symbolisch in Z3 `BitVec(32)` pruefen (inkl. Sub-Hub-Weitergabe!)
    handler_results: dict[tuple[int, int], dict[str, Any]] = {}
    disasm_lines: list[dict[str, Any]] = []
    pending_parent_tags: dict[str, Any] = {}
    pending_parent_pc: Optional[int] = None
    pending_parent_raw = ""

    for inst in instances:
        key = (inst.hub_rva, inst.handler_rva)
        preset = pending_parent_tags if (pending_parent_tags and inst.hub_rva != instances[0].hub_rva) else None
        if not is_stack_vm:
            preset = None

        z3_cls, out_tags, _expr = _eval_slice_z3(
            md,
            inst.insns,
            inst.vm_arr_reads,
            preset_reg_syms=preset,
            use_stack_order=is_stack_vm,
        )

        # Verhalten fuer nicht-symbolische / strukturelle VM-Handler bestimmen
        mn_set = {si.mnemonic for si in inst.insns}
        has_rdata_4b = any(
            sz == 4 and sec == ".rdata"
            for si in inst.insns for _a, sz, _v, sec in si.mem_reads
        )
        has_ext_call = any(si.is_call for si in inst.insns)
        has_out_write = any(
            sec == "STACK" and sz == 4 and ("rdi" in si.op_str)
            for si in inst.insns for _a, sz, _v, sec in si.mem_writes
        )
        bc_read_cnt = len(inst.bc_bytes_read)
        arr_r = len(inst.vm_arr_reads)
        arr_w = len(inst.vm_arr_writes)
        vr, vw, lr, lw, er = _slot_roles(inst)
        delta_vsp = (vw - vr) if is_stack_vm else (arr_w - arr_r)
        is_copy = bool(z3_cls is not None and z3_cls["z3_verified"] and z3_cls["mnemonic"] == "COPY")

        if inst.exits_vm or (has_out_write and inst.exits_vm):
            learned = "RET_HALT"
            z3_info = {"mnemonic": "RET_HALT", "z3_verified": False, "z3_status": "control_flow"}
        elif is_stack_vm and out_tags and arr_r >= 2 and arr_w == 0:
            learned = "BINOP_DISPATCH"
            z3_info = {"mnemonic": "BINOP_DISPATCH", "z3_verified": False, "z3_status": "sub_dispatch"}
        elif is_stack_vm and is_copy:
            # Z3 hat Identitaetskopie bewiesen -> reine Datenbewegungsrolle aus Virt-Stack/Local/Arg ableiten
            if er >= 1 and vw >= 1:
                learned = "LOAD_ARG"
            elif lr >= 1 and vw >= 1:
                learned = "LOAD_LOCAL"
            elif vr >= 1 and lw >= 1:
                learned = "STORE_LOCAL"
            elif vr >= 1 and vw >= 1:
                learned = "DUP"
            else:
                learned = "COPY"
            z3_info = {"mnemonic": learned, "z3_verified": True, "z3_status": "unsat_copy", "expr": z3_cls["expr"], "operand_order": "a"}
        elif z3_cls is not None and z3_cls["z3_verified"]:
            learned = z3_cls["mnemonic"]
            z3_info = z3_cls
        elif is_stack_vm:
            # Struktur-Signale der Stack-VM (rein verhaltensbasiert)
            if has_ext_call and vw == 1 and vr == 0 and has_rdata_4b:
                learned = "PUSH_IMM"
            elif has_ext_call and ("test" in mn_set) and has_rdata_4b and any(si.mnemonic == "mov" and "dword ptr [rbp - 0x" in si.op_str for si in inst.insns):
                learned = "BRANCH_COND" if (vr >= 1 or any(si.mnemonic == "sub" and "ebx" in si.op_str for si in inst.insns)) else "JMP"
            elif vr >= 2 and ("cmp" in mn_set):
                learned = "CMP_EQ"
            elif has_ext_call and has_rdata_4b:
                learned = "JMP"
            elif vr == 1 and vw == 0 and not has_out_write:
                learned = "POP"
            elif er >= 1 and vw == 1:
                learned = "LOAD_ARG"
            elif lr >= 1 and vw == 1:
                learned = "LOAD_LOCAL"
            elif vr == 1 and lw == 1:
                learned = "STORE_LOCAL"
            elif vr == 0 and vw == 0:
                learned = "JMP_NEXT"
            else:
                learned = "UNKNOWN_COMPLEX"
            z3_info = {"mnemonic": learned, "z3_verified": False, "z3_status": "behavioral"}
        else:
            # Struktur-Signale der Register-VM (rein verhaltensbasiert)
            if has_out_write or inst.exits_vm:
                learned = "RET_HALT"
            elif has_rdata_4b and arr_w == 1 and arr_r == 0:
                learned = "LOAD_IMM"
            elif arr_r == 2 and arr_w == 0 and ("cmp" in mn_set):
                learned = "CMP_EQ"
            elif arr_r == 0 and arr_w == 0 and ("test" in mn_set or "jne" in mn_set or "je" in mn_set):
                learned = "BRANCH_COND"
            else:
                learned = "UNKNOWN_COMPLEX"
            z3_info = {"mnemonic": learned, "z3_verified": False, "z3_status": "behavioral"}

        if learned == "BINOP_DISPATCH":
            pending_parent_tags = dict(out_tags)
            pending_parent_pc = inst.pc_rdata_off
            pending_parent_raw = inst.fetch_byte_hex
        else:
            used_pc = pending_parent_pc if preset else inst.pc_rdata_off
            used_raw = pending_parent_raw if preset else inst.fetch_byte_hex
            ops_txt = _extract_operands(inst, learned) if not preset else ""
            pending_parent_tags = {}
            pending_parent_pc = None
            pending_parent_raw = ""
            if len(disasm_lines) < 60:
                disasm_lines.append({
                    "pc_rdata_off": hex(used_pc) if used_pc is not None else None,
                    "raw_bytes": used_raw or None,
                    "handler_rva": hex(inst.handler_rva),
                    "hub_rva": hex(inst.hub_rva),
                    "learned_mnemonic": learned,
                    "operands": ops_txt,
                    "z3_verified": bool(z3_info.get("z3_verified")),
                    "delta_stack_rw": delta_vsp,
                })

        entry = handler_results.setdefault(key, {
            "hub_rva": hex(inst.hub_rva),
            "handler_rva": hex(inst.handler_rva),
            "hits": 0,
            "learned_mnemonic": learned,
            "z3_verified": bool(z3_info.get("z3_verified")),
            "z3_status": z3_info.get("z3_status", "behavioral"),
            "z3_expr": z3_info.get("expr"),
            "operand_order": z3_info.get("operand_order", ""),
            "delta_vsp_observed": delta_vsp,
            "avg_insns": 0.0,
            "insn_sum": 0,
            "bc_reads_sample": bc_read_cnt,
            "disasm_preview": [f"{si.mnemonic} {si.op_str}".strip() for si in inst.insns[:5]],
        })
        entry["hits"] += 1
        entry["insn_sum"] += len(inst.insns)
        # Bevorzuge Z3-verifizierte Klassifikation, falls ein Handler einmalig verzweigte
        if z3_info.get("z3_verified") and not entry["z3_verified"]:
            entry["learned_mnemonic"] = learned
            entry["z3_verified"] = True
            entry["z3_status"] = z3_info.get("z3_status", "unsat")
            entry["z3_expr"] = z3_info.get("expr")
            entry["operand_order"] = z3_info.get("operand_order", "")

    handlers_out: list[dict[str, Any]] = []
    for _k, h in sorted(handler_results.items(), key=lambda it: (-it[1]["hits"], it[1]["handler_rva"])):
        h["avg_insns"] = round(h["insn_sum"] / max(1, h["hits"]), 1)
        del h["insn_sum"]
        handlers_out.append(h)

    z3_verified_cnt = sum(1 for h in handlers_out if h["z3_verified"])
    unknown_cnt = sum(1 for h in handlers_out if h["learned_mnemonic"] == "UNKNOWN_COMPLEX")
    return {
        "group": group,
        "dll": dll_path.name,
        "export": export_name,
        "rax_hex": f"0x{rax_u32:08x}",
        "arch_label": det["architecture_label"],
        "bytecode_spans": det["bytecode_spans"],
        "handler_count": len(handlers_out),
        "z3_verified_handlers": z3_verified_cnt,
        "unknown_complex_handlers": unknown_cnt,
        "handlers": handlers_out,
        "disassembly": disasm_lines,
    }


def run_negative_unknown_complex_test() -> dict[str, Any]:
    """Negativtest: synthetischer Handler `rol(a, 5) ^ b` muss `UNKNOWN_COMPLEX` ergeben."""
    # x86-64: mov eax, ecx; rol eax, 5; xor eax, edx; ret
    code = (
        b"\x89\xc8"        # mov eax, ecx
        b"\xc1\xc0\x05"    # rol eax, 5
        b"\x31\xd0"        # xor eax, edx
        b"\xc3"            # ret
    )
    code_va = 0x200001000
    stack_va = 0x7000000000
    rsp0 = stack_va + 0xFFC0
    ret_va = 0x7fff00010000

    mu = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64)
    mu.mem_map(code_va, 0x1000, unicorn.UC_PROT_READ | unicorn.UC_PROT_EXEC)
    mu.mem_write(code_va, code)
    mu.mem_map(stack_va, 0x10000, unicorn.UC_PROT_READ | unicorn.UC_PROT_WRITE)
    mu.mem_write(rsp0, ret_va.to_bytes(8, "little"))
    mu.mem_map(ret_va, 0x1000, unicorn.UC_PROT_READ | unicorn.UC_PROT_EXEC)
    mu.mem_write(ret_va, b"\x90" * 16)

    rmap = ucb._uc_reg_map()
    mu.reg_write(rmap["rcx"], 0x12345678)
    mu.reg_write(rmap["rdx"], 0x0F0F0F0F)
    mu.reg_write(rmap["rsp"], rsp0)

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    insns: list[SliceInsn] = []

    def hk(uc: Any, address: int, size: int, _user: Any) -> None:
        """Zeichnet Instruktionen des synthetischen Negativtest-Handlers auf."""
        raw = bytes(uc.mem_read(address, max(1, min(size, 15))))
        dec = list(md.disasm(raw, address, count=1))
        if dec:
            insns.append(SliceInsn(address, size, raw, dec[0].mnemonic.lower(), dec[0].op_str, {}))

    mu.hook_add(unicorn.UC_HOOK_CODE, hk)
    mu.emu_start(code_va, ret_va, count=16)

    # Symbolische Z3-Pruefung mit (rcx = a, rdx = b)
    ctx = z3.Context()
    sym_a = z3.BitVec("a", 32, ctx=ctx)
    sym_b = z3.BitVec("b", 32, ctx=ctx)
    reg_env: dict[str, Any] = {"rcx": sym_a, "rdx": sym_b}
    for si in insns:
        dec = list(md.disasm(si.raw_bytes, si.va, count=1))
        if not dec:
            continue
        ins = dec[0]
        mn = ins.mnemonic.lower()
        ops = ins.operands
        if mn == "mov" and len(ops) == 2 and ops[0].type == cs_x86.X86_OP_REG and ops[1].type == cs_x86.X86_OP_REG:
            rn_dst, _ = _norm_reg(ins.reg_name(ops[0].reg))
            rn_src, _ = _norm_reg(ins.reg_name(ops[1].reg))
            reg_env[rn_dst] = reg_env[rn_src]
        elif mn == "rol" and len(ops) == 2:
            rn_dst, _ = _norm_reg(ins.reg_name(ops[0].reg))
            reg_env[rn_dst] = z3.RotateLeft(reg_env[rn_dst], int(ops[1].imm) & 31)
        elif mn == "xor" and len(ops) == 2:
            rn_dst, _ = _norm_reg(ins.reg_name(ops[0].reg))
            rn_src, _ = _norm_reg(ins.reg_name(ops[1].reg))
            reg_env[rn_dst] = reg_env[rn_dst] ^ reg_env[rn_src]

    cls = classify_symbolic_expr_z3(ctx, reg_env["rax"], sym_a, sym_b, True, True)
    return {
        "name": "synthetic_rol5_xor_b",
        "learned_mnemonic": cls["mnemonic"],
        "z3_verified": cls["z3_verified"],
        "z3_status": cls["z3_status"],
        "z3_expr": cls["expr"],
        "passed": (cls["mnemonic"] == "UNKNOWN_COMPLEX" and not cls["z3_verified"]),
    }


def _target_specs() -> list[dict[str, Any]]:
    """Definiert die 4 eigenen VM-Exporte fuer Welle 27 (rein als Black-Box-Eingaben)."""
    return [
        {"group": "stack-vm", "dll": LAB_DIR / "toy_stack_vm.dll", "export": "vm_pure_mix", "args": [VM_INPUT]},
        {"group": "stack-vm", "dll": LAB_DIR / "toy_stack_vm.dll", "export": "vm_bitwise_func", "args": [BW_A, BW_B, 0]},
        {"group": "reg-vm", "dll": LAB_DIR / "toy_reg_vm.dll", "export": "reg_vm_pure_mix", "args": [VM_INPUT]},
        {"group": "reg-vm", "dll": LAB_DIR / "toy_reg_vm.dll", "export": "reg_vm_bitwise_func", "args": [BW_A, BW_B, 0]},
    ]


def run_semantics_analysis(target: str = "all") -> dict[str, Any]:
    """Fuehrt die black-box Handler-Semantik-Analyse, Z3-Pruefung und Negativprobe aus."""
    specs = _target_specs() if target == "all" else [s for s in _target_specs() if s["group"] == target]
    t0 = time.perf_counter()
    results = [_analyze_vm_export(s["dll"], s["export"], s["args"], s["group"]) for s in specs]
    neg = run_negative_unknown_complex_test()
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return {
        "status": "ok",
        "black_box_mode": True,
        "unicorn_version": unicorn.__version__,
        "capstone_version": capstone.__version__,
        "z3_version": z3.get_version_string(),
        "elapsed_ms": round(elapsed_ms, 1),
        "results": results,
        "negative_test": neg,
    }


def _print_text_report(report: dict[str, Any]) -> None:
    """Gibt Handler-Semantik-Tabellen und Bytecode-Disassembly-Auszuege aus."""
    print(
        f"Black-Box Handler-Semantik | Unicorn {report['unicorn_version']} + "
        f"Capstone {report['capstone_version']} + Z3 {report['z3_version']} ({report['elapsed_ms']} ms)"
    )
    for r in report["results"]:
        print(
            f"\n=== {r['dll']}:{r['export']} [{r['arch_label']}] | "
            f"handlers={r['handler_count']} z3_verified={r['z3_verified_handlers']} "
            f"unknown={r['unknown_complex_handlers']} rax={r['rax_hex']} ==="
        )
        for h in r["handlers"]:
            mark = "Z3:unsat" if h["z3_verified"] else h["z3_status"]
            print(
                f"  {h['hub_rva']} -> {h['handler_rva']} ({h['hits']:2d}x, dvsp={h['delta_vsp_observed']:+d}, "
                f"{h['avg_insns']:4.1f}i) => {h['learned_mnemonic']:15s} [{mark}]"
            )
        print("  -- Bytecode-Disassembly (erste 10 Instruktionen) --")
        for line in r["disassembly"][:10]:
            ops_s = f" {line['operands']}" if line.get("operands") else ""
            print(
                f"    pc={str(line['pc_rdata_off']):6s} raw={str(line['raw_bytes']):10s} "
                f"h={line['handler_rva']}  {line['learned_mnemonic']}{ops_s}"
            )
    neg = report["negative_test"]
    print(
        f"\n[negtest] {neg['name']} -> {neg['learned_mnemonic']} "
        f"(z3_verified={neg['z3_verified']}, passed={neg['passed']})"
    )


def main(argv: Optional[list[str]] = None) -> int:
    """CLI-Einstiegspunkt mit automatischer `.venv`-Delegation und `--no-venv`-Fallback."""
    parser = argparse.ArgumentParser(description="Black-Box Z3 VM-Handler-Semantik-Klassifizierer")
    parser.add_argument("--target", choices=("all",) + TARGETS, default="all", help="Ziel-VM")
    parser.add_argument("--json", action="store_true", help="JSON-Ausgabe statt Textbericht")
    parser.add_argument("--no-venv", action="store_true", help="Keine Delegation an .venv/bin/python")
    args = parser.parse_args(argv)

    if not BACKEND_AVAILABLE:
        if not args.no_venv and VENV_PYTHON.is_file():
            cmd = [str(VENV_PYTHON), "-B", str(Path(__file__).resolve())]
            cmd.extend(sys.argv[1:] if argv is None else argv)
            proc = subprocess.run(cmd, check=False)
            return proc.returncode
        fallback = {
            "status": "unavailable",
            "reason": "unicorn/capstone/z3 nicht im aktuellen Interpreter verfuegbar (--no-venv gesetzt oder .venv fehlt)",
            "backend_python": str(find_backend_python() or ""),
        }
        if args.json:
            print(json.dumps(fallback, indent=2))
        else:
            print(f"[unavailable] {fallback['reason']}")
        return 0

    report = run_semantics_analysis(target=args.target)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        _print_text_report(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
