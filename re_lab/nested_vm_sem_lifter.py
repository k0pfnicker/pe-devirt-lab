#!/usr/bin/env python3
"""Strikt black-box 2-Layer-Nested-VM Semantik-Lifter (`69_ -> 78_ -> 84_`).

Dehnt die Zero-Source-Handler-Semantik->LLVM-IR-Kette (`81_`) auf unsere
verschachtelte 2-Ebenen-VM (`re_lab/toy_nested_vm_demo.dll`: Outer Register-VM
@ Depth 1 -> Inner Stack-VM @ Depth 2) aus:
  - KEIN Lesen/Importieren von `toy_nested_vm_demo.{c,h}`,
  - KEIN Import von `nested_vm_x64_devirt.py`, `toy_vm_x64_devirt.py` oder
    `reg_vm_x64_devirt.py`,
  - KEINE hartcodierten Handler-RVAs, Opcodes oder Bytecode-Adressen.

Ablauf:
  1. Auto-Erkennung via `auto_vm_dumper_and_disasm.py` (`69_`, `depths=[1, 2]`),
  2. Unicorn-2 + Capstone-5 Handler-Slice-Mitschnitt auf beiden Ebenen inkl.
     Bridge-Op (`CALL_INNER`) + **Z3 `QF_BV`**-Klassifikation aller Outer-
     und Inner-ALU-Handler,
  3. Fusioniertes symbolisches Lifting ueber beide Schichten hinweg direkt aus
     dem gelernten Disassembly -> **SiMBA**-MBA-Reduktion -> **SSA-LLVM-IR**
     -> `ssa_mba_optimizer.py` -> **C11 (`gcc -std=c11 -Wall -Wextra -Werror -Wpedantic`)**,
  4. Formale Verifikation per **Z3 `QF_BV` `unsat`** gegen
     `re_lab/out/toy_nested_vm_x64_{pure_mix,bitwise_merged}.ll` (`48_`, read-only!)
     und **24/24 live Unicorn-2-DLL-Paritaetschecks** je Funktion.

Alle Zwischenartefakte entstehen standardmaessig im `TemporaryDirectory`
(optional `--out-dir <dir>`); `re_lab/out/`, Altmodule, DLLs und `.venv/`
bleiben unveraendert. Delegiert unter System-`python3` automatisch an
`.venv/bin/python -B` (abschaltbar per `--no-venv`).
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import json
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import time
from typing import Any, Optional

LAB_DIR = Path(__file__).resolve().parent
ROOT_DIR = LAB_DIR.parent
VENV_PYTHON = ROOT_DIR / ".venv" / "bin" / "python"
OUT_DIR_READONLY = LAB_DIR / "out"
TARGET_DLL = LAB_DIR / "toy_nested_vm_demo.dll"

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
import auto_vm_handler_semantics as avs  # noqa: E402
import ir_to_c_decompiler as ir2c  # noqa: E402
import learned_vm_ir_lifter as lv  # noqa: E402
import ssa_mba_optimizer as ssa_opt  # noqa: E402
import unicorn_capstone_backend as ucb  # noqa: E402
from win_pe_emu_harness import LoadedPE64, load_pe64_image  # noqa: E402

LOAD_BASE = ucb.LOAD_BASE
U32_MASK = 0xFFFFFFFF
TARGETS = ("pure_mix", "bitwise")
MIX_INPUT = [0x12345678]
BW_INPUTS = (
    (0, [0xF0F0AA55, 0x0FF055AA, 0]),
    (1, [0xF0F0AA55, 0x0FF055AA, 1]),
    (2, [0xF0F0AA55, 0x0FF055AA, 2]),
)
OUTER_SUPPORTED = {
    "OUTER_LOAD_ARG", "CALL_INNER", "OUTER_CMP_EQ", "OUTER_BRANCH_COND",
    "OUTER_RET_HALT", "ADD", "SUB", "MUL", "XOR", "AND", "OR", "NOT", "NEG",
    "ROL", "ROR", "SHL", "SHR",
}
INNER_SUPPORTED = {
    "INNER_LOAD_ARG", "INNER_PUSH_IMM", "INNER_RET_HALT",
    "ADD", "SUB", "MUL", "XOR", "AND", "OR", "NOT", "NEG",
    "ROL", "ROR", "SHL", "SHR",
}


@dataclass
class LayerSlice:
    """Ein dynamisch erfasster Handler-Slice auf Outer- (Depth 1) oder Inner-Ebene (Depth 2)."""

    depth: int
    hub_rva: int
    handler_rva: int
    insns: list[avs.SliceInsn] = field(default_factory=list)
    inner_children: list[LayerSlice] = field(default_factory=list)
    exits_layer: bool = False
    made_depth2_call: bool = False


def find_backend_python() -> Optional[Path]:
    """Gibt den Interpreter mit Unicorn, Capstone und Z3 zurueck."""
    if BACKEND_AVAILABLE:
        return Path(sys.executable)
    if VENV_PYTHON.is_file():
        return VENV_PYTHON
    return None


def _eval_slice_z3_inplace(
    md: Any,
    insns: list[avs.SliceInsn],
    is_stack_vm: bool,
) -> tuple[Optional[dict[str, Any]], int, int]:
    """Fuehrt einen Outer-/Inner-Handler-Slice symbolisch in Z3 `BitVec(32)` aus.

    Unterstuetzt sowohl Register-Ziele (`rol eax, cl; mov [rsp+...], eax`) als auch
    In-Place-Speicher-ALU (`and [rsp+rax*4], edx`, `not [rsp+rdx*4]`).
    """
    ctx = z3.Context()
    sym_a = z3.BitVec("a", 32, ctx=ctx)
    sym_b = z3.BitVec("b", 32, ctx=ctx)

    # Eindeutige 4-Byte-VM-Slot-Reads vor dem ersten Schreibzugriff in Reihenfolge sammeln
    slot_reads: list[int] = []
    slot_writes: list[int] = []
    slot_write_order: list[int] = []
    for si in insns:
        dec = list(md.disasm(si.raw_bytes, si.va, count=1))
        if not dec:
            continue
        ins = dec[0]
        for op in ins.operands:
            if op.type == cs_x86.X86_OP_MEM and op.mem.scale == 4 and op.mem.base != 0:
                bn, _ = avs._norm_reg(ins.reg_name(op.mem.base))
                if bn not in ("rsp", "rbp"):
                    continue
                for addr, sz, _v, sec in si.mem_reads:
                    if sec == "STACK" and sz == 4 and addr not in slot_reads and (op.access & capstone.CS_AC_READ):
                        slot_reads.append(addr)
                for addr, sz, _v, sec in si.mem_writes:
                    if sec == "STACK" and sz == 4 and (op.access & capstone.CS_AC_WRITE):
                        slot_writes.append(addr)
                        if addr not in slot_write_order:
                            slot_write_order.append(addr)

    addr_to_sym: dict[int, Any] = {}
    used_a = False
    used_b = False
    if len(slot_reads) == 1:
        addr_to_sym[slot_reads[0]] = sym_a
        used_a = True
    elif len(slot_reads) >= 2:
        # Stack-VM: niedrigerer Slot-Index ist NOS (`a`), hoeherer ist TOS (`b`)
        ordered = sorted(slot_reads[:2]) if is_stack_vm else slot_reads[:2]
        addr_to_sym[ordered[0]] = sym_a
        addr_to_sym[ordered[1]] = sym_b
        used_a = True
        used_b = True

    reg_env: dict[str, Any] = {}
    mem_env: dict[int, Any] = dict(addr_to_sym)
    out_expr: Optional[Any] = None

    def to_bv32(v: Any) -> Any:
        """Wandelt Integer oder Z3-Wert sauber in `BitVec(32)` um."""
        if isinstance(v, int):
            return z3.BitVecVal(v & U32_MASK, 32, ctx=ctx)
        if v.size() == 32:
            return v
        if v.size() > 32:
            return z3.Extract(31, 0, v)
        return z3.ZeroExt(32 - v.size(), v)

    def read_op(ins: Any, op: Any, si: avs.SliceInsn, cur: list[int]) -> Any:
        """Liest symbolischen oder konkreten 32-Bit-Operandenwert."""
        if op.type == cs_x86.X86_OP_IMM:
            return int(op.imm) & U32_MASK
        if op.type == cs_x86.X86_OP_REG:
            rn, _ = avs._norm_reg(ins.reg_name(op.reg))
            return reg_env[rn] if rn in reg_env else (si.regs_before.get(rn, 0) & U32_MASK)
        if op.type == cs_x86.X86_OP_MEM and cur[0] < len(si.mem_reads):
            addr, _sz, val, _sec = si.mem_reads[cur[0]]
            cur[0] += 1
            return mem_env[addr] if addr in mem_env else (val & U32_MASK)
        return 0

    def write_op(ins: Any, op: Any, si: avs.SliceInsn, wcur: list[int], val: Any) -> None:
        """Schreibt symbolischen oder konkreten Wert in Register oder VM-Slot."""
        nonlocal out_expr
        if op.type == cs_x86.X86_OP_REG:
            rn, _ = avs._norm_reg(ins.reg_name(op.reg))
            if not isinstance(val, int):
                reg_env[rn] = to_bv32(val)
            else:
                reg_env.pop(rn, None)
        elif op.type == cs_x86.X86_OP_MEM and wcur[0] < len(si.mem_writes):
            addr, sz, _v, sec = si.mem_writes[wcur[0]]
            wcur[0] += 1
            if sec == "STACK" and sz == 4 and not isinstance(val, int):
                bv = to_bv32(val)
                mem_env[addr] = bv
                out_expr = bv

    for si in insns:
        dec = list(md.disasm(si.raw_bytes, si.va, count=1))
        if not dec:
            continue
        ins = dec[0]
        mn = ins.mnemonic.lower()
        ops = ins.operands
        rcur = [0]
        wcur = [0]
        if mn in ("mov", "movzx", "movsx", "movsxd") and len(ops) == 2:
            src_v = read_op(ins, ops[1], si, rcur)
            write_op(ins, ops[0], si, wcur, src_v)
            if out_expr is not None and ops[0].type == cs_x86.X86_OP_MEM:
                break
        elif mn in ("add", "sub", "xor", "and", "or", "imul") and len(ops) == 2:
            lv = read_op(ins, ops[0], si, rcur)
            rv = read_op(ins, ops[1], si, rcur)
            if not isinstance(lv, int) or not isinstance(rv, int):
                ls, rs = to_bv32(lv), to_bv32(rv)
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
                write_op(ins, ops[0], si, wcur, res)
                if ops[0].type == cs_x86.X86_OP_MEM:
                    break
        elif mn in ("not", "neg") and len(ops) == 1:
            lv = read_op(ins, ops[0], si, rcur)
            if not isinstance(lv, int):
                ls = to_bv32(lv)
                write_op(ins, ops[0], si, wcur, (~ls) if mn == "not" else (-ls))
                if ops[0].type == cs_x86.X86_OP_MEM:
                    break
        elif mn in ("shl", "shr", "sar", "rol", "ror") and len(ops) == 2:
            lv = read_op(ins, ops[0], si, rcur)
            rv = read_op(ins, ops[1], si, rcur)
            if not isinstance(lv, int) or not isinstance(rv, int):
                ls = to_bv32(lv)
                rs = to_bv32(rv) & z3.BitVecVal(31, 32, ctx=ctx)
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
                write_op(ins, ops[0], si, wcur, res)
                if ops[0].type == cs_x86.X86_OP_MEM:
                    break

    if out_expr is None:
        return None, len(slot_reads), len(slot_writes)
    cls = avs.classify_symbolic_expr_z3(ctx, out_expr, sym_a, sym_b, used_a, used_b)
    return cls, len(slot_reads), len(slot_writes)


def _capture_nested_slices(
    dll_path: Path,
    export_name: str,
    args: list[int],
) -> tuple[list[LayerSlice], int, int]:
    """Zeichnet Outer- (Depth 1) und eingebettete Inner-Handler-Slices (Depth 2) in Unicorn 2 auf."""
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

    outer_slices: list[LayerSlice] = []
    cur_outer: Optional[LayerSlice] = None
    cur_inner: Optional[LayerSlice] = None
    pending_insn: Optional[avs.SliceInsn] = None
    pending_ind_depth: Optional[tuple[int, int]] = None
    call_depth = 0

    def snap_regs(uc: Any) -> dict[str, int]:
        """Liest alle 64-Bit-GPR-Register aus Unicorn 2."""
        return {rn: uc.reg_read(rmap[rn]) for rn in ucb.REG_ORDER}

    def hook_code(uc: Any, address: int, size: int, _user: Any) -> None:
        """Ordnet Instruktionen dynamisch Outer- und Inner-Handlern ueber `call_depth` zu."""
        nonlocal cur_outer, cur_inner, pending_insn, pending_ind_depth, call_depth
        rva = address - LOAD_BASE

        if pending_ind_depth is not None:
            hub_rva, d_lvl = pending_ind_depth
            pending_ind_depth = None
            if d_lvl == 1:
                if cur_outer is not None:
                    outer_slices.append(cur_outer)
                cur_outer = LayerSlice(depth=1, hub_rva=hub_rva, handler_rva=rva)
            elif d_lvl == 2 and cur_outer is not None:
                if cur_inner is not None:
                    cur_outer.inner_children.append(cur_inner)
                cur_inner = LayerSlice(depth=2, hub_rva=hub_rva, handler_rva=rva)

        raw = bytes(uc.mem_read(address, max(1, min(size, 15))))
        dec = list(md.disasm(raw, address, count=1))
        mn = dec[0].mnemonic.lower() if dec else "db"
        ops = dec[0].op_str if dec else ""
        is_ind_jmp = bool(dec and mn == "jmp" and dec[0].operands and dec[0].operands[0].type == cs_x86.X86_OP_REG)
        is_call = (mn == "call")
        is_ret = (mn == "ret")

        si = avs.SliceInsn(address, size, raw, mn, ops, snap_regs(uc), is_ind_jmp=is_ind_jmp, is_call=is_call, is_ret=is_ret)
        pending_insn = si

        if call_depth == 1 and cur_outer is not None:
            cur_outer.insns.append(si)
            if is_call:
                cur_outer.made_depth2_call = True
            elif is_ret:
                cur_outer.exits_layer = True
        elif call_depth == 2 and cur_inner is not None:
            cur_inner.insns.append(si)
            if is_ret:
                cur_inner.exits_layer = True

        if is_call:
            call_depth += 1
        elif is_ret:
            if call_depth == 2 and cur_inner is not None and cur_outer is not None:
                cur_outer.inner_children.append(cur_inner)
                cur_inner = None
            call_depth = max(0, call_depth - 1)
        elif is_ind_jmp and call_depth in (1, 2):
            pending_ind_depth = (rva, call_depth)

    def hook_mem(uc: Any, access: int, address: int, size: int, value: int, _user: Any) -> None:
        """Speichert konkrete Lese-/Schreibzugriffe samt PE-Abschnitt am laufenden Befehl."""
        if pending_insn is None:
            return
        sec = resolve_sec(address)
        is_read = (access == unicorn.UC_MEM_READ)
        val = int.from_bytes(bytes(uc.mem_read(address, size)), "little") if is_read else (value & ((1 << (8 * size)) - 1))
        if is_read:
            pending_insn.mem_reads.append((address, size, val, sec))
        else:
            pending_insn.mem_writes.append((address, size, val, sec))

    h_code = mu.hook_add(unicorn.UC_HOOK_CODE, hook_code)
    h_mem = mu.hook_add(unicorn.UC_HOOK_MEM_READ | unicorn.UC_HOOK_MEM_WRITE, hook_mem)
    mu.emu_start(pe.exports[export_name], pe.ret_sentinel, count=50000)
    mu.hook_del(h_code)
    mu.hook_del(h_mem)
    if cur_outer is not None:
        if cur_inner is not None:
            cur_outer.inner_children.append(cur_inner)
        outer_slices.append(cur_outer)

    rax_u32 = mu.reg_read(rmap["rax"]) & U32_MASK
    return outer_slices, rax_u32, pe.initial_rsp


def _extract_slot_indices(md: Any, insns: list[avs.SliceInsn], is_write: bool) -> list[int]:
    """Extrahiert die dynamischen VM-Slot-Indizes aus `[base + idx*4 + disp]`-Zugriffen."""
    out: list[int] = []
    for si in insns:
        dec = list(md.disasm(si.raw_bytes, si.va, count=1))
        if not dec:
            continue
        ins = dec[0]
        for op in ins.operands:
            if op.type != cs_x86.X86_OP_MEM or op.mem.scale != 4 or op.mem.index == 0:
                continue
            acc = op.access & (capstone.CS_AC_WRITE if is_write else capstone.CS_AC_READ)
            if not acc:
                continue
            iname, _ = avs._norm_reg(ins.reg_name(op.mem.index))
            out.append(si.regs_before.get(iname, 0) & 0xFF)
    return out


def _classify_inner_slice(md: Any, sl: LayerSlice) -> dict[str, Any]:
    """Klassifiziert einen Inner-Stack-VM-Handler (Depth 2) strikt black-box + Z3."""
    if sl.exits_layer:
        return {"learned_mnemonic": "INNER_RET_HALT", "z3_verified": False, "z3_status": "control_flow"}

    # 1) Pruefe auf 4-Byte-Bytecode-Immediate-Push (4 x 1-Byte-.rdata-Reads hintereinander)
    rdata_1b = [val for si in sl.insns for _a, sz, val, sec in si.mem_reads if sec == ".rdata" and sz == 1]
    if len(rdata_1b) >= 4:
        # Byte 0..3 bilden Little-Endian-Immediate (aus Shift-Rekonstruktion in den 1-B-Reads)
        imm_val = 0
        # Extrahiere exakt den geschriebenen 32-Bit-Wert aus dem finalen 4-B-Stack-Write
        stk_w = [val for si in sl.insns for _a, sz, val, sec in si.mem_writes if sec == "STACK" and sz == 4]
        imm_val = (stk_w[0] & U32_MASK) if stk_w else 0
        return {"learned_mnemonic": "INNER_PUSH_IMM", "imm": imm_val, "z3_verified": False, "z3_status": "behavioral"}

    # 2) Z3 `QF_BV` symbolische Pruefung (erkennt AND/OR/XOR/ADD/SUB/MUL/NOT/ROL in-place!)
    z3_cls, n_r, n_w = _eval_slice_z3_inplace(md, sl.insns, is_stack_vm=True)
    if z3_cls is not None and z3_cls["z3_verified"] and z3_cls["mnemonic"] != "COPY":
        return {
            "learned_mnemonic": z3_cls["mnemonic"],
            "z3_verified": True,
            "z3_status": z3_cls["z3_status"],
            "operand_order": z3_cls.get("operand_order", ""),
        }

    # 3) Inner-Argument-Load: 1-Byte-.rdata-Index + externer Array-Read -> 1 VM-Stack-Write
    if n_r == 0 and n_w == 1 and len(rdata_1b) >= 1:
        # `rdata_1b` kann mehrere Bytes vom Fetch-Epilog enthalten; erstes Byte vor dem Load ist `arg_idx`
        arg_idx = rdata_1b[0] & 0xFF
        return {"learned_mnemonic": "INNER_LOAD_ARG", "arg_index": arg_idx, "z3_verified": False, "z3_status": "behavioral"}

    return {"learned_mnemonic": "UNKNOWN_COMPLEX", "z3_verified": False, "z3_status": "unclassified"}


def _classify_outer_slice(md: Any, sl: LayerSlice) -> dict[str, Any]:
    """Klassifiziert einen Outer-Register-VM-Handler (Depth 1) inkl. `CALL_INNER` + Z3."""
    if sl.exits_layer:
        r_slots = _extract_slot_indices(md, sl.insns, is_write=False)
        return {"learned_mnemonic": "OUTER_RET_HALT", "rs": r_slots[0] if r_slots else 0, "z3_verified": False, "z3_status": "control_flow"}

    if sl.made_depth2_call and sl.inner_children:
        r_slots = _extract_slot_indices(md, sl.insns, is_write=False)
        w_slots = _extract_slot_indices(md, sl.insns, is_write=True)
        inner_ops = []
        for ch in sl.inner_children:
            info = _classify_inner_slice(md, ch)
            info["handler_rva"] = hex(ch.handler_rva)
            inner_ops.append(info)
        return {
            "learned_mnemonic": "CALL_INNER",
            "src_slots": r_slots[:2],
            "dst_slot": w_slots[-1] if w_slots else 0,
            "inner_disasm": inner_ops,
            "z3_verified": False,
            "z3_status": "bridge_depth1_to_depth2",
        }

    # Z3 `QF_BV` symbolische Pruefung (erkennt Outer ROL/ADD/SUB/XOR/AND/OR/MUL/NOT!)
    z3_cls, n_r, n_w = _eval_slice_z3_inplace(md, sl.insns, is_stack_vm=False)
    if z3_cls is not None and z3_cls["z3_verified"] and z3_cls["mnemonic"] != "COPY":
        r_slots = _extract_slot_indices(md, sl.insns, is_write=False)
        w_slots = _extract_slot_indices(md, sl.insns, is_write=True)
        order = z3_cls.get("operand_order", "a,b")
        if z3_cls["mnemonic"] == "NOT":
            rs1, rs2 = (r_slots[0] if r_slots else 0), 0
        elif len(r_slots) >= 2:
            rs1, rs2 = (r_slots[0], r_slots[1]) if order == "a,b" else (r_slots[1], r_slots[0])
        else:
            rs1, rs2 = (r_slots[0] if r_slots else 0), 0
        return {
            "learned_mnemonic": z3_cls["mnemonic"],
            "rd": w_slots[0] if w_slots else 0,
            "rs1": rs1,
            "rs2": rs2,
            "operand_order": order,
            "z3_verified": True,
            "z3_status": z3_cls["z3_status"],
        }

    mn_set = {si.mnemonic for si in sl.insns}
    r_slots = _extract_slot_indices(md, sl.insns, is_write=False)
    w_slots = _extract_slot_indices(md, sl.insns, is_write=True)

    # Outer LOAD_ARG: liest aus externem Caller-Pointer (`base != rsp/rbp`, scale=4) -> schreibt vreg
    has_ext_arg_read = False
    ext_arg_idx = 0
    ext_arg_val = 0
    for si in sl.insns:
        if has_ext_arg_read:
            break
        dec = list(md.disasm(si.raw_bytes, si.va, count=1))
        if not dec:
            continue
        rc = 0
        for op in dec[0].operands:
            if op.type == cs_x86.X86_OP_MEM and op.mem.scale == 4 and op.mem.base != 0:
                bn, _ = avs._norm_reg(dec[0].reg_name(op.mem.base))
                if bn not in ("rsp", "rbp") and (op.access & capstone.CS_AC_READ):
                    has_ext_arg_read = True
                    if op.mem.index != 0:
                        inm, _ = avs._norm_reg(dec[0].reg_name(op.mem.index))
                        ext_arg_idx = si.regs_before.get(inm, 0) & 0xFF
                    if rc < len(si.mem_reads):
                        ext_arg_val = si.mem_reads[rc][2] & U32_MASK
                    break
                rc += 1
    if has_ext_arg_read and w_slots:
        return {
            "learned_mnemonic": "OUTER_LOAD_ARG",
            "dst_slot": w_slots[0],
            "arg_index": ext_arg_idx,
            "observed_val": ext_arg_val,
            "z3_verified": False,
            "z3_status": "behavioral",
        }

    if ("sete" in mn_set or "cmp" in mn_set) and len(r_slots) >= 2 and n_w == 0:
        return {"learned_mnemonic": "OUTER_CMP_EQ", "rs1": r_slots[0], "rs2": r_slots[1], "z3_verified": False, "z3_status": "behavioral"}
    if "cmovne" in mn_set or "cmove" in mn_set:
        return {"learned_mnemonic": "OUTER_BRANCH_COND", "z3_verified": False, "z3_status": "behavioral"}
    return {"learned_mnemonic": "UNKNOWN_COMPLEX", "z3_verified": False, "z3_status": "unclassified"}


def lift_inner_program_to_expr(
    inner_disasm: list[dict[str, Any]],
    arg_exprs: list[lv.SymExpr],
) -> tuple[lv.SymExpr, int, int]:
    """Hebt ein gelerntes Inner-Stack-VM-Programm symbolisch auf einen vereinfachten `SymExpr`."""
    stack: list[lv.SymExpr] = []
    ret_expr: Optional[lv.SymExpr] = None
    for idx, op in enumerate(inner_disasm):
        mn = op["learned_mnemonic"]
        if mn not in INNER_SUPPORTED:
            raise ValueError(f"Unbekanntes Inner-VM-Mnemonic an Position {idx}: {mn!r}")
        if mn == "INNER_LOAD_ARG":
            ai = int(op["arg_index"])
            stack.append(arg_exprs[ai] if ai < len(arg_exprs) else lv.SymConst(0))
        elif mn == "INNER_PUSH_IMM":
            stack.append(lv.SymConst(int(op["imm"]) & U32_MASK))
        elif mn in ("ADD", "SUB", "MUL", "XOR", "AND", "OR", "ROL", "ROR", "SHL", "SHR"):
            b = stack.pop()
            a = stack.pop()
            stack.append(lv._fold_expr(lv.SymBin(mn.lower(), a, b)))
        elif mn == "NOT":
            stack.append(lv._fold_expr(lv.SymUnary("not", stack.pop())))
        elif mn == "NEG":
            stack.append(lv._fold_expr(lv.SymUnary("neg", stack.pop())))
        elif mn == "INNER_RET_HALT":
            ret_expr = stack.pop()
            break
    if ret_expr is None:
        raise ValueError("Inner-VM-Disassembly endet ohne INNER_RET_HALT.")
    raw_n = lv._ast_size(ret_expr)
    simp, _ = lv._simplify_with_simba(ret_expr)
    return simp, raw_n, lv._ast_size(simp)


def lift_nested_program_to_expr(
    outer_disasm: list[dict[str, Any]],
    caller_args: Optional[list[int]] = None,
) -> tuple[lv.SymExpr, int, int, int]:
    """Fusioniert Outer-Reg- & Inner-Stack-Disassembly symbolisch zu einem `SymExpr`."""
    vregs: dict[int, lv.SymExpr] = {}
    ret_expr: Optional[lv.SymExpr] = None
    inner_raw_total = 0

    for idx, op in enumerate(outer_disasm):
        mn = op["learned_mnemonic"]
        if mn not in OUTER_SUPPORTED:
            raise ValueError(f"Unbekanntes Outer-VM-Mnemonic an Position {idx}: {mn!r}")
        if mn == "OUTER_LOAD_ARG":
            # Nur Werte, die mit den Export-Parametern uebereinstimmen, sind symbolisch;
            # die uebrigen Wrapper-Slots sind konstante Immediates (z. B. 0xa3c59ac3, 7, 0x9e3779b9)
            obs = int(op.get("observed_val", 0)) & U32_MASK
            ai = int(op["arg_index"])
            if caller_args is not None and ai < len(caller_args) and (caller_args[ai] & U32_MASK) == obs:
                vregs[int(op["dst_slot"])] = lv.SymArg(ai)
            elif caller_args is not None:
                vregs[int(op["dst_slot"])] = lv.SymConst(obs)
            else:
                vregs[int(op["dst_slot"])] = lv.SymArg(ai)
        elif mn == "CALL_INNER":
            srcs = [vregs.get(int(s), lv.SymConst(0)) for s in op["src_slots"]]
            in_expr, in_raw, _in_simp = lift_inner_program_to_expr(op["inner_disasm"], srcs)
            inner_raw_total += in_raw
            vregs[int(op["dst_slot"])] = in_expr
        elif mn in ("ADD", "SUB", "MUL", "XOR", "AND", "OR", "ROL", "ROR", "SHL", "SHR"):
            lv_e = vregs[int(op["rs1"])]
            rv_e = vregs[int(op["rs2"])]
            vregs[int(op["rd"])] = lv._fold_expr(lv.SymBin(mn.lower(), lv_e, rv_e))
        elif mn == "NOT":
            vregs[int(op["rd"])] = lv._fold_expr(lv.SymUnary("not", vregs[int(op["rs1"])]))
        elif mn == "NEG":
            vregs[int(op["rd"])] = lv._fold_expr(lv.SymUnary("neg", vregs[int(op["rs1"])]))
        elif mn in ("OUTER_CMP_EQ", "OUTER_BRANCH_COND"):
            continue
        elif mn == "OUTER_RET_HALT":
            ret_expr = vregs[int(op["rs"])]
            break

    if ret_expr is None:
        raise ValueError("Outer-VM-Disassembly endet ohne OUTER_RET_HALT.")
    raw_n = max(lv._ast_size(ret_expr), inner_raw_total)
    simp, _ = lv._simplify_with_simba(ret_expr)
    return simp, raw_n, lv._ast_size(simp), len(outer_disasm)


def _extract_learned_nested(export_name: str, args: list[int]) -> tuple[list[dict[str, Any]], dict[str, Any], int]:
    """Fuehrt `69_` Auto-Detection + Unicorn-2-Slicing + Z3-Klassifikation fuer beide Ebenen aus."""
    det = avd.analyze_export_blackbox(TARGET_DLL, export_name, args, ret_bits=32, expected_group="nested-vm")
    outer_slices, rax_u32, _rsp = _capture_nested_slices(TARGET_DLL, export_name, args)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True

    outer_disasm: list[dict[str, Any]] = []
    for sl in outer_slices:
        info = _classify_outer_slice(md, sl)
        info["handler_rva"] = hex(sl.handler_rva)
        outer_disasm.append(info)
    return outer_disasm, det, rax_u32


def _handler_stats(outer_disasm: list[dict[str, Any]]) -> dict[str, int]:
    """Zaehlt Outer-/Inner-Handler, Z3-Beweise und `UNKNOWN_COMPLEX`-Treffer."""
    o_z3 = sum(1 for x in outer_disasm if x.get("z3_verified"))
    o_unk = sum(1 for x in outer_disasm if x["learned_mnemonic"] == "UNKNOWN_COMPLEX")
    i_ops = [ch for x in outer_disasm for ch in x.get("inner_disasm", [])]
    i_z3 = sum(1 for ch in i_ops if ch.get("z3_verified"))
    i_unk = sum(1 for ch in i_ops if ch["learned_mnemonic"] == "UNKNOWN_COMPLEX")
    return {
        "outer_insns": len(outer_disasm),
        "outer_z3_verified": o_z3,
        "outer_unknown": o_unk,
        "inner_insns": len(i_ops),
        "inner_z3_verified": i_z3,
        "inner_unknown": i_unk,
    }


def _run_negative_tests() -> dict[str, Any]:
    """Negativtests: `UNKNOWN_COMPLEX` auf Outer- UND Inner-Ebene muessen `ValueError` werfen."""
    outer_bad = False
    try:
        lift_nested_program_to_expr([{"learned_mnemonic": "UNKNOWN_COMPLEX"}])
    except ValueError:
        outer_bad = True
    inner_bad = False
    try:
        lift_inner_program_to_expr([{"learned_mnemonic": "UNKNOWN_COMPLEX"}], [lv.SymArg(0)])
    except ValueError:
        inner_bad = True
    return {
        "outer_unknown_raises_value_error": outer_bad,
        "inner_unknown_raises_value_error": inner_bad,
        "passed": (outer_bad and inner_bad),
    }


def run_nested_lifter(target: str = "all", out_dir: Optional[Path] = None) -> dict[str, Any]:
    """Fuehrt den vollstaendigen 2-Layer-Black-Box-Semantics-Lift (`69_ -> 78_ -> 84_`) aus."""
    selected = list(TARGETS) if target == "all" else [target]
    ctx_mgr = tempfile.TemporaryDirectory(prefix="vmp_nested_sem_") if out_dir is None else None
    work_dir = Path(ctx_mgr.name) if ctx_mgr is not None else out_dir
    assert work_dir is not None
    work_dir.mkdir(parents=True, exist_ok=True)
    rng = random.Random(20261229)
    t0 = time.perf_counter()

    rows: list[dict[str, Any]] = []
    det_arch = ""
    det_depths: list[int] = []
    try:
        if "pure_mix" in selected:
            o_dis, det, _rax = _extract_learned_nested("nested_vm_mix", MIX_INPUT)
            det_arch = det["architecture_label"]
            det_depths = det["active_dispatch_depths"]
            expr_pm, raw_n, simp_n, _olen = lift_nested_program_to_expr(o_dis, caller_args=MIX_INPUT)
            hstats = _handler_stats(o_dis)
            raw_ir = lv._emit_pure_mix_ir("learned_nested_pure_mix", expr_pm, TARGET_DLL.name)
            fn_opt, opt_ir, pass_stats = ssa_opt.run_pipeline(raw_ir, validate_each=True)
            final_ir = opt_ir if sum(int(s.get("changes", 0)) for s in pass_stats) > 0 else raw_ir
            ir_path = work_dir / "learned_nested_pure_mix.ll"
            ir_path.write_text(final_ir, encoding="utf-8")
            c_text, c_stats = ir2c.IrToCDecompiler(ir2c.parse_llvm_ir(final_ir), inline=True).decompile(str(ir_path))
            c_path = work_dir / "learned_nested_pure_mix.c"
            c_path.write_text(c_text, encoding="utf-8")
            z3_res = lv._verify_against_ref_ll_z3(final_ir, OUT_DIR_READONLY / "toy_nested_vm_x64_pure_mix.ll")
            chk = lv._compile_and_live_check("learned_nested_pure_mix", "pure_mix", ir_path, c_path, TARGET_DLL, "nested_vm_mix", work_dir, rng)
            rows.append({
                "func": "learned_nested_pure_mix",
                "export": "nested_vm_mix",
                "kind": "pure_mix",
                "handler_stats": hstats,
                "ast_nodes_raw": raw_n,
                "ast_nodes_simba": simp_n,
                "simplified_expr": lv._format_sym(expr_pm),
                "ir_insts": fn_opt.inst_count(),
                "c_body_lines": c_stats["c_body_lines"],
                "ref_ll": z3_res["ref_ll"],
                "z3_result": z3_res["z3_result"],
                "z3_unsat": z3_res["z3_unsat"],
                "z3_ms": z3_res["z3_ms"],
                "gcc_ok": chk["gcc_ok"],
                "live_parity_ok": chk["live_parity_ok"],
                "live_vectors": chk["vectors"],
            })

        if "bitwise" in selected:
            bw_exprs: list[lv.SymExpr] = []
            raw_sum = 0
            simp_sum = 0
            agg_stats = {"outer_insns": 0, "outer_z3_verified": 0, "outer_unknown": 0, "inner_insns": 0, "inner_z3_verified": 0, "inner_unknown": 0}
            for _flag, bargs in BW_INPUTS:
                o_dis, det, _rax = _extract_learned_nested("nested_vm_bitwise", bargs)
                if not det_arch:
                    det_arch = det["architecture_label"]
                    det_depths = det["active_dispatch_depths"]
                hs = _handler_stats(o_dis)
                for k in agg_stats:
                    agg_stats[k] += hs[k]
                e_bw, rn, sn, _olen = lift_nested_program_to_expr(o_dis, caller_args=bargs)
                bw_exprs.append(e_bw)
                raw_sum += rn
                simp_sum += sn
            raw_ir = lv._emit_bitwise_merged_ir("learned_nested_bitwise_merged", bw_exprs[0], bw_exprs[1], bw_exprs[2], TARGET_DLL.name)
            fn_opt, opt_ir, pass_stats = ssa_opt.run_pipeline(raw_ir, validate_each=True)
            final_ir = opt_ir if sum(int(s.get("changes", 0)) for s in pass_stats) > 0 else raw_ir
            ir_path = work_dir / "learned_nested_bitwise_merged.ll"
            ir_path.write_text(final_ir, encoding="utf-8")
            c_text, c_stats = ir2c.IrToCDecompiler(ir2c.parse_llvm_ir(final_ir), inline=True).decompile(str(ir_path))
            c_path = work_dir / "learned_nested_bitwise_merged.c"
            c_path.write_text(c_text, encoding="utf-8")
            z3_res = lv._verify_against_ref_ll_z3(final_ir, OUT_DIR_READONLY / "toy_nested_vm_x64_bitwise_merged.ll")
            chk = lv._compile_and_live_check("learned_nested_bitwise_merged", "bitwise", ir_path, c_path, TARGET_DLL, "nested_vm_bitwise", work_dir, rng)
            rows.append({
                "func": "learned_nested_bitwise_merged",
                "export": "nested_vm_bitwise",
                "kind": "bitwise",
                "handler_stats": agg_stats,
                "ast_nodes_raw": raw_sum,
                "ast_nodes_simba": simp_sum,
                "simplified_expr": " | ".join(lv._format_sym(e) for e in bw_exprs),
                "ir_insts": fn_opt.inst_count(),
                "c_body_lines": c_stats["c_body_lines"],
                "ref_ll": z3_res["ref_ll"],
                "z3_result": z3_res["z3_result"],
                "z3_unsat": z3_res["z3_unsat"],
                "z3_ms": z3_res["z3_ms"],
                "gcc_ok": chk["gcc_ok"],
                "live_parity_ok": chk["live_parity_ok"],
                "live_vectors": chk["vectors"],
            })

        neg = _run_negative_tests()
    finally:
        if ctx_mgr is not None:
            ctx_mgr.cleanup()

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    all_ok = (
        all(r["z3_unsat"] and r["gcc_ok"] and r["live_parity_ok"] for r in rows)
        and neg["passed"]
    )
    return {
        "status": "ok",
        "all_ok": all_ok,
        "black_box_mode": True,
        "dll": TARGET_DLL.name,
        "detected_arch": det_arch,
        "detected_depths": det_depths,
        "z3_version": z3.get_version_string(),
        "elapsed_ms": round(elapsed_ms, 1),
        "function_count": len(rows),
        "functions": rows,
        "negative_test": neg,
    }


def _print_text_report(report: dict[str, Any]) -> None:
    """Gibt eine kompakte tabellarische Zusammenfassung auf stdout aus."""
    print(
        f"Nested-VM-Semantik-Lifter (69_->78_->84_) | {report['dll']} [{report['detected_arch']} "
        f"depths={report['detected_depths']}] | Z3 {report['z3_version']} | all_ok={report['all_ok']} ({report['elapsed_ms']} ms)"
    )
    for r in report["functions"]:
        hs = r["handler_stats"]
        print(
            f"[{r['kind']:8s}] {r['func']:30s} | O={hs['outer_insns']}({hs['outer_z3_verified']}z3/{hs['outer_unknown']}unk) "
            f"I={hs['inner_insns']}({hs['inner_z3_verified']}z3/{hs['inner_unknown']}unk) | "
            f"AST={r['ast_nodes_raw']}->{r['ast_nodes_simba']} IR={r['ir_insts']} C={r['c_body_lines']}L | "
            f"Z3={r['z3_result']}({r['z3_ms']}ms) vs {r['ref_ll']} | gcc={r['gcc_ok']} live={r['live_vectors']}({r['live_parity_ok']})"
        )
        print(f"    expr: {r['simplified_expr']}")
    neg = report["negative_test"]
    print(f"[negtest ] outer_bad={neg['outer_unknown_raises_value_error']} inner_bad={neg['inner_unknown_raises_value_error']} passed={neg['passed']}")


def main(argv: Optional[list[str]] = None) -> int:
    """CLI-Einstiegspunkt mit automatischer `.venv`-Delegation und `--no-venv`-Fallback."""
    parser = argparse.ArgumentParser(description="Black-Box 2-Layer-Nested-VM Semantik -> SSA-IR -> Z3 Lifter")
    parser.add_argument("--target", choices=("all",) + TARGETS, default="all", help="Ziel-Funktion")
    parser.add_argument("--out-dir", type=Path, default=None, help="Ausgabeverzeichnis (Default: TemporaryDirectory)")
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

    report = run_nested_lifter(target=args.target, out_dir=args.out_dir)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        _print_text_report(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
