#!/usr/bin/env python3
"""Strikt black-box Full-Devirtualizer fuer die Encrypted-Bytecode-VM (`88_ -> 90_`).

Startet ausschliesslich von `unicorn_enc_vm_extractor.extract_encrypted_vm()`
(`88_`, rein lesend!) — dem Peak-Epoch entschlüsselten RAM-Bytecode (trotz `0`
Klartext auf Disk und `0x00`-Wipe am Funktionsende!), dem dynamisch erkannten
Dispatcher-Hub und den beobachteten Handler-RVAs:
  - KEIN Lesen/Importieren von `toy_enc_vm_demo.{c,h}`,
  - KEINE festverdrahteten Keys, Opcodes, Bytecode-Bytes oder Handler-RVAs,
  - KEIN Schreiben in `re_lab/out/` (Default: `TemporaryDirectory`, optional `--out-dir`).

Phasen:
  1. Behavioral + Z3 `QF_BV` Handler-Semantik-Lernen in Unicorn 2 + Capstone 5
     (erkennt `HALT_WIPE` verhaltensbasiert ueber `zero_writes >= 16` + `ret`
     und behebt damit den statischen `OP_SUB`-Fehlfund aus `88_`!),
  2. Dynamische Erfassung der Prolog-Initialisierung `vreg[0..3]` ueber
     kontrollierte `(a, b, mode)`-Proben in Unicorn 2,
  3. Lifting des Peak-Epoch-Bytecodes -> SSA-LLVM-IR -> `ssa_mba_optimizer`
     -> C11 (`gcc -std=c11 -Wall -Wextra -Werror -Wpedantic`),
  4. Formale **Z3 `QF_BV` `unsat`**-Beweise (lifted == opt, `run == mode_run(0)`,
     und gegen die gelernte algebraische Normalform), **64 live Unicorn-2-DLL-
     Paritaetschecks** sowie Negativtest (`UNKNOWN_COMPLEX -> ValueError`).

Delegiert unter System-`python3` automatisch an `.venv/bin/python -B`
(abschaltbar per `--no-venv`).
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
TARGET_DLL = LAB_DIR / "toy_enc_vm_demo.dll"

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

import auto_vm_handler_semantics as avs  # noqa: E402
import equiv_checker_smt2 as eq  # noqa: E402
import ir_to_c_decompiler as ir2c  # noqa: E402
import ssa_mba_optimizer as ssa_opt  # noqa: E402
import unicorn_capstone_backend as ucb  # noqa: E402
import unicorn_enc_vm_extractor as uex  # noqa: E402
from win_pe_emu_harness import LoadedPE64, load_pe64_image  # noqa: E402

LOAD_BASE = ucb.LOAD_BASE
U32_MASK = 0xFFFFFFFF


@dataclass
class LearnedHandler:
    """Dynamisch klassifizierte Semantik eines Handlers der Encrypted-Bytecode-VM."""

    handler_rva: int
    mnemonic: str
    z3_verified: bool
    z3_status: str
    formula_desc: str
    hits: int = 0
    zero_writes: int = 0
    exits_via_ret: bool = False
    kind: str = "unknown"
    mul_const: Optional[int] = None
    sample_op_str: list[str] = field(default_factory=list)


def find_backend_python() -> Optional[Path]:
    """Gibt den Interpreter mit Unicorn, Capstone und Z3 zurueck."""
    if BACKEND_AVAILABLE:
        return Path(sys.executable)
    if VENV_PYTHON.is_file():
        return VENV_PYTHON
    return None


def _capture_handler_slices(
    pe: LoadedPE64,
    hub_rva: int,
    export_name: str,
    args: list[int],
) -> tuple[dict[int, list[avs.SliceInsn]], dict[int, int], dict[int, bool]]:
    """Zeichnet je Handler-RVA den ersten ausgefuehrten Slice, Zero-Writes und Ret-Flag auf."""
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

    slices: dict[int, list[avs.SliceInsn]] = {}
    zero_counts: dict[int, int] = {}
    ret_flags: dict[int, bool] = {}
    cur_h: Optional[int] = None
    cur_buf: list[avs.SliceInsn] = []
    cur_zeros = 0
    pending_insn: Optional[avs.SliceInsn] = None
    pending_dispatch = False

    def hook_code(uc: Any, address: int, size: int, _user: Any) -> None:
        """Trennt Handler-Slices entlang des dynamisch erkannten Dispatcher-Hubs."""
        nonlocal cur_h, cur_buf, cur_zeros, pending_insn, pending_dispatch
        rva = address - LOAD_BASE
        if pending_dispatch:
            pending_dispatch = False
            if cur_h is not None and cur_h not in slices:
                slices[cur_h] = list(cur_buf)
                zero_counts[cur_h] = cur_zeros
                ret_flags[cur_h] = False
            cur_h = rva
            cur_buf = []
            cur_zeros = 0

        raw = bytes(uc.mem_read(address, max(1, min(size, 15))))
        dec = list(md.disasm(raw, address, count=1))
        mn = dec[0].mnemonic.lower() if dec else "db"
        ops = dec[0].op_str if dec else ""
        regs_now = {rn: uc.reg_read(rmap[rn]) for rn in ucb.REG_ORDER}
        si = avs.SliceInsn(address, size, raw, mn, ops, regs_now, is_ret=(mn == "ret"))
        pending_insn = si
        if cur_h is not None:
            cur_buf.append(si)

        if rva == hub_rva:
            pending_dispatch = True
        elif mn == "ret" and cur_h is not None:
            if cur_h not in slices:
                slices[cur_h] = list(cur_buf)
                zero_counts[cur_h] = cur_zeros
                ret_flags[cur_h] = True
            cur_h = None
            cur_buf = []
            cur_zeros = 0

    def hook_mem(uc: Any, access: int, address: int, size: int, value: int, _user: Any) -> None:
        """Protokolliert Speicherzugriffe und zaehlt `0x00`-Wipe-Schreibvorgaenge."""
        nonlocal cur_zeros
        sec = resolve_sec(address)
        is_read = (access == unicorn.UC_MEM_READ)
        val = int.from_bytes(bytes(uc.mem_read(address, size)), "little") if is_read else (value & ((1 << (8 * size)) - 1))
        if pending_insn is not None:
            if is_read:
                pending_insn.mem_reads.append((address, size, val, sec))
            else:
                pending_insn.mem_writes.append((address, size, val, sec))
        if (not is_read) and cur_h is not None and sec in (".bss", ".data") and val == 0:
            cur_zeros += size

    h_code = mu.hook_add(unicorn.UC_HOOK_CODE, hook_code)
    h_mem = mu.hook_add(unicorn.UC_HOOK_MEM_READ | unicorn.UC_HOOK_MEM_WRITE, hook_mem)
    mu.emu_start(pe.exports[export_name], pe.ret_sentinel, count=50000)
    mu.hook_del(h_code)
    mu.hook_del(h_mem)
    if cur_h is not None and cur_h not in slices:
        slices[cur_h] = list(cur_buf)
        zero_counts[cur_h] = cur_zeros
        ret_flags[cur_h] = False
    return slices, zero_counts, ret_flags


def _classify_enc_vm_handler(
    md: Any,
    handler_rva: int,
    insns: list[avs.SliceInsn],
    zero_writes: int,
    exits_via_ret: bool,
    hits: int,
) -> LearnedHandler:
    """Klassifiziert einen Handler verhaltensbasiert + symbolisch mit Z3 `QF_BV`."""
    # 1) Verhaltensbasierte HALT_WIPE-Erkennung (behebt den statischen OP_SUB-Fehlfund aus 88_!)
    if exits_via_ret and zero_writes >= 16:
        return LearnedHandler(
            handler_rva=handler_rva,
            mnemonic="HALT_WIPE",
            z3_verified=False,
            z3_status="behavioral_wipe_exit",
            formula_desc=f"ret r[rd]; wipe {zero_writes}B -> 0x00",
            hits=hits,
            zero_writes=zero_writes,
            exits_via_ret=True,
            kind="halt_wipe",
            sample_op_str=[f"{si.mnemonic} {si.op_str}".strip() for si in insns[:5]],
        )

    # 2) Symbolische Z3-`BitVec(32)`-Ausfuehrung des Handler-Kerns bis zum ersten vreg-Write
    ctx = z3.Context()
    sym_d = z3.BitVec("d", 32, ctx=ctx)
    sym_s = z3.BitVec("s", 32, ctx=ctx)
    sym_imm = z3.BitVec("imm", 32, ctx=ctx)

    # Dispatcher-Register bei Eintritt: rsi=rd, rcx=rs, rdi=imm (via movzx/mov identifiziert)
    reg_env: dict[str, Any] = {"rdi": sym_imm}
    mem_env: dict[int, Any] = {}
    slot_addrs: list[int] = []
    dst_addr: Optional[int] = None
    out_expr: Optional[Any] = None
    mul_consts: list[int] = []

    def to_bv32(v: Any) -> Any:
        """Wandelt Integer oder Z3-Ausdruck sauber in `BitVec(32)` um."""
        if isinstance(v, int):
            return z3.BitVecVal(v & U32_MASK, 32, ctx=ctx)
        if v.size() == 32:
            return v
        if v.size() > 32:
            return z3.Extract(31, 0, v)
        return z3.ZeroExt(32 - v.size(), v)

    def bind_mem_read(addr: int, val: int, si: avs.SliceInsn, ins: Any, op: Any) -> Any:
        """Bindet gelesene vreg-Slots auf `sym_d` / `sym_s` anhand des Indexregisters."""
        if addr in mem_env:
            return mem_env[addr]
        # Welches Register war die Quelle des Slot-Index? (normalisiert ueber mov rcx, rsi / mov rax, rsi)
        if op.type == cs_x86.X86_OP_MEM and op.mem.scale == 4 and op.mem.index != 0:
            if addr not in slot_addrs:
                slot_addrs.append(addr)
            # In der ersten Dispatch-Slice-Phase vergleichen wir mit dem ersten gelesenen Index-Tag
            idx_rn, _ = avs._norm_reg(ins.reg_name(op.mem.index))
            idx_val = si.regs_before.get(idx_rn, 0) & 3
            rd_val = si.regs_before.get("rsi", 0) & 3
            rs_val = si.regs_before.get("rcx", 0) & 3
            if idx_val == rd_val and sym_d not in mem_env.values():
                mem_env[addr] = sym_d
                return sym_d
            if idx_val == rs_val and sym_s not in mem_env.values():
                mem_env[addr] = sym_s
                return sym_s
            mem_env[addr] = sym_s if len(slot_addrs) >= 2 else sym_d
            return mem_env[addr]
        return val & U32_MASK

    def read_op(ins: Any, op: Any, si: avs.SliceInsn, rcur: list[int]) -> Any:
        """Liest symbolischen oder konkreten 32-Bit-Operandenwert."""
        if op.type == cs_x86.X86_OP_IMM:
            return int(op.imm) & U32_MASK
        if op.type == cs_x86.X86_OP_REG:
            rn, _ = avs._norm_reg(ins.reg_name(op.reg))
            if rn in reg_env:
                return reg_env[rn]
            return si.regs_before.get(rn, 0) & U32_MASK
        if op.type == cs_x86.X86_OP_MEM and rcur[0] < len(si.mem_reads):
            addr, sz, val, sec = si.mem_reads[rcur[0]]
            rcur[0] += 1
            if sec == "STACK" and sz == 4:
                return bind_mem_read(addr, val, si, ins, op)
            return val & U32_MASK
        return 0

    # Stoppe beim ersten Schreibzugriff in den vreg-Stack (danach beginnt der Dispatcher-Loop!)
    for si in insns:
        dec = list(md.disasm(si.raw_bytes, si.va, count=1))
        if not dec:
            continue
        ins = dec[0]
        mn = ins.mnemonic.lower()
        ops = ins.operands
        rcur = [0]

        if mn == "jmp":
            break
        if mn == "and" and len(ops) == 2 and ops[1].type == cs_x86.X86_OP_IMM and ops[1].imm == 3:
            # Index-Maskierung `and idx, 3` ueberspringen (kein Datenfluss!)
            continue
        if mn in ("mov", "movzx", "movsx", "movsxd") and len(ops) == 2:
            if ops[0].type == cs_x86.X86_OP_REG and ops[1].type == cs_x86.X86_OP_REG:
                dst_r, _ = avs._norm_reg(ins.reg_name(ops[0].reg))
                src_r, _ = avs._norm_reg(ins.reg_name(ops[1].reg))
                if src_r in reg_env:
                    reg_env[dst_r] = reg_env[src_r]
                else:
                    reg_env.pop(dst_r, None)
                continue
            sv = read_op(ins, ops[1], si, rcur)
            if ops[0].type == cs_x86.X86_OP_REG:
                dst_r, _ = avs._norm_reg(ins.reg_name(ops[0].reg))
                if isinstance(sv, int):
                    reg_env.pop(dst_r, None)
                else:
                    reg_env[dst_r] = to_bv32(sv)
            elif ops[0].type == cs_x86.X86_OP_MEM and si.mem_writes:
                dst_addr = si.mem_writes[0][0]
                out_expr = to_bv32(sv)
                break
        elif mn in ("add", "sub", "xor", "and", "or", "rol", "ror", "shl", "shr") and len(ops) == 2:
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
                elif mn == "rol":
                    res = z3.RotateLeft(ls, rs & z3.BitVecVal(31, 32, ctx=ctx))
                elif mn == "ror":
                    res = z3.RotateRight(ls, rs & z3.BitVecVal(31, 32, ctx=ctx))
                elif mn == "shl":
                    res = ls << (rs & z3.BitVecVal(31, 32, ctx=ctx))
                else:
                    res = z3.LShR(ls, rs & z3.BitVecVal(31, 32, ctx=ctx))
                if ops[0].type == cs_x86.X86_OP_REG:
                    dst_r, _ = avs._norm_reg(ins.reg_name(ops[0].reg))
                    reg_env[dst_r] = res
                elif ops[0].type == cs_x86.X86_OP_MEM and si.mem_writes:
                    dst_addr = si.mem_writes[0][0]
                    out_expr = res
                    break
        elif mn == "imul" and len(ops) == 3 and ops[2].type == cs_x86.X86_OP_IMM:
            # 3-Operanden `imul eax, eax, imm` -> Multiplikationskonstante direkt extrahieren!
            sv = read_op(ins, ops[1], si, rcur)
            cval = int(ops[2].imm) & U32_MASK
            mul_consts.append(cval)
            dst_r, _ = avs._norm_reg(ins.reg_name(ops[0].reg))
            reg_env[dst_r] = to_bv32(sv) * z3.BitVecVal(cval, 32, ctx=ctx)

    # 3) Formale Z3-`QF_BV`-`unsat`-Pruefung gegen kanonische Templates (und gelernten MIX_MUL_IMM!)
    if out_expr is None:
        return LearnedHandler(
            handler_rva=handler_rva,
            mnemonic="UNKNOWN_COMPLEX",
            z3_verified=False,
            z3_status="no_output_expr",
            formula_desc="",
            hits=hits,
            zero_writes=zero_writes,
            exits_via_ret=exits_via_ret,
        )

    templates: list[tuple[str, str, str, Any]] = [
        ("XOR_IMM", "xor_imm", "r[rd] ^= imm", sym_d ^ sym_imm),
        ("ADD_IMM", "add_imm", "r[rd] += imm", sym_d + sym_imm),
        ("SUB_IMM", "sub_imm", "r[rd] -= imm", sym_d - sym_imm),
        ("ROL_IMM", "rol_imm", "r[rd] = rol32(r[rd], imm & 31)", z3.RotateLeft(sym_d, sym_imm & z3.BitVecVal(31, 32, ctx=ctx))),
        ("ROR_IMM", "ror_imm", "r[rd] = ror32(r[rd], imm & 31)", z3.RotateRight(sym_d, sym_imm & z3.BitVecVal(31, 32, ctx=ctx))),
        ("XOR_REG", "xor_reg", "r[rd] ^= r[rs]", sym_d ^ sym_s),
        ("ADD_REG", "add_reg", "r[rd] += r[rs]", sym_d + sym_s),
        ("SUB_REG", "sub_reg", "r[rd] -= r[rs]", sym_d - sym_s),
        ("SUB_REG_REV", "sub_reg_rev", "r[rd] = r[rs] - r[rd]", sym_s - sym_d),
        ("MOV_REG", "mov_reg", "r[rd] = r[rs]", sym_s),
    ]
    if len(mul_consts) == 1:
        mc = mul_consts[0]
        mc_bv = z3.BitVecVal(mc, 32, ctx=ctx)
        templates.append(("MIX_MUL_IMM", "mix_mul_imm", f"r[rd] = (r[rd] ^ (r[rs] + imm)) * 0x{mc:08x}", (sym_d ^ (sym_s + sym_imm)) * mc_bv))
        templates.append(("MIX_MUL_IMM", "mix_mul_imm_rev", f"r[rd] = (r[rs] ^ (r[rd] + imm)) * 0x{mc:08x}", (sym_s ^ (sym_d + sym_imm)) * mc_bv))

    for mn_lbl, kind_k, desc, spec in templates:
        solver = z3.Solver(ctx=ctx)
        solver.set("timeout", 2000)
        solver.add(out_expr != spec)
        if solver.check() == z3.unsat:
            _ = dst_addr
            return LearnedHandler(
                handler_rva=handler_rva,
                mnemonic=mn_lbl,
                z3_verified=True,
                z3_status="unsat",
                formula_desc=desc,
                hits=hits,
                zero_writes=zero_writes,
                exits_via_ret=exits_via_ret,
                kind=kind_k,
                mul_const=mul_consts[0] if (kind_k.startswith("mix_mul_imm") and mul_consts) else None,
                sample_op_str=[f"{si.mnemonic} {si.op_str}".strip() for si in insns[:5]],
            )

    return LearnedHandler(
        handler_rva=handler_rva,
        mnemonic="UNKNOWN_COMPLEX",
        z3_verified=False,
        z3_status="sat_all_templates",
        formula_desc=str(z3.simplify(out_expr)),
        hits=hits,
        zero_writes=zero_writes,
        exits_via_ret=exits_via_ret,
    )


def _probe_initial_vregs(pe: LoadedPE64, hub_rva: int) -> dict[str, Any]:
    """Lernt die initiale `vreg[0..3]`-Belegung von `enc_vm_mode_run` rein dynamisch."""
    def snap(args: list[int]) -> list[int]:
        """Fuehrt `enc_vm_mode_run` bis zum ersten Dispatch aus und liest `vreg[0..3]`."""
        mu = ucb.map_loaded_pe_to_unicorn(pe)
        rmap = ucb._uc_reg_map()
        ucb._reset_uc_state(mu, pe, args, rmap)
        out: list[int] = []

        def hk(uc: Any, address: int, _size: int, _user: Any) -> None:
            """Liest die 4 32-Bit-Slots bei `[rsp]` beim ersten Erreichen von `hub_rva`."""
            if (address - LOAD_BASE) == hub_rva and not out:
                rsp = uc.reg_read(rmap["rsp"])
                for i in range(4):
                    out.append(int.from_bytes(bytes(uc.mem_read(rsp + i * 4, 4)), "little"))
                uc.emu_stop()

        mu.hook_add(unicorn.UC_HOOK_CODE, hk)
        mu.emu_start(pe.exports["enc_vm_mode_run"], pe.ret_sentinel, count=5000)
        return out

    v_m0_a = snap([0x11111111, 0x22222222, 0])
    v_m0_b = snap([0x33334444, 0x55556666, 0])
    v_m1 = snap([0x11111111, 0x22222222, 1])
    v_m2 = snap([0x11111111, 0x22222222, 2])
    v_m7 = snap([0x11111111, 0x22222222, 7])
    assert v_m0_a[0] == 0x11111111 and v_m0_b[0] == 0x33334444
    assert v_m0_a[1] == 0x22222222 and v_m0_b[1] == 0x55556666
    # Pruefe dynamisch, ob r2 ueber `mode & 1` umschaltet und r3 = m0_r3 ^ (mode * k) folgt
    r2_is_and1 = (v_m2[2] == v_m0_a[2] and v_m7[2] == v_m1[2])
    r3_mul_k = v_m0_a[3] ^ v_m1[3]
    r3_is_xor_mul = (
        v_m2[3] == (v_m0_a[3] ^ ((2 * r3_mul_k) & U32_MASK))
        and v_m7[3] == (v_m0_a[3] ^ ((7 * r3_mul_k) & U32_MASK))
    )
    return {
        "mode_predicate": "and_1" if r2_is_and1 else "ne_zero",
        "m0_r2": v_m0_a[2],
        "m0_r3": v_m0_a[3],
        "m1_r2": v_m1[2],
        "m1_r3": v_m1[3],
        "r3_is_xor_mul": r3_is_xor_mul,
        "r3_xor_mul_k": r3_mul_k,
    }


def lift_enc_vm_to_ir(
    disassembly: list[dict[str, Any]],
    handler_table: dict[int, LearnedHandler],
    func_name: str,
    init_r2: int,
    init_r3: int,
    mode_branch_info: Optional[dict[str, Any]] = None,
) -> str:
    """Hebt den Peak-Epoch-Bytecode ueber die gelernte Handler-Tabelle direkt in SSA-LLVM-IR."""
    lines: list[str] = []
    cnt = [0]

    def emit(op: str, rest: str) -> str:
        """Allokiert ein SSA-Register `%tN` und haengt die LLVM-IR-Instruktion an."""
        name = f"%t{cnt[0]}"
        cnt[0] += 1
        lines.append(f"  {name} = {op} {rest}")
        return name

    def emit_program(r2_val: str, r3_val: str, tag: str) -> str:
        """Emittiert eine vollstaendige Bytecode-Sequenz ausgehend von `(arg0, arg1, r2, r3)`."""
        vregs = ["%arg0", "%arg1", r2_val, r3_val]
        for idx, ins in enumerate(disassembly):
            hrva = int(ins["handler_rva"], 16)
            hl = handler_table.get(hrva)
            if hl is None or hl.mnemonic == "UNKNOWN_COMPLEX":
                raise ValueError(f"Unbekannter/nicht liftbarer Handler @ {hex(hrva)} (Zeile {idx}, tag={tag})")
            rd, rs, imm = ins["operands"]
            rd &= 3
            rs &= 3
            imm &= 0xFF
            k = hl.kind
            if k == "xor_imm":
                vregs[rd] = emit("xor", f"i32 {vregs[rd]}, {imm}")
            elif k == "add_imm":
                vregs[rd] = emit("add", f"i32 {vregs[rd]}, {imm}")
            elif k == "sub_imm":
                vregs[rd] = emit("sub", f"i32 {vregs[rd]}, {imm}")
            elif k == "rol_imm":
                sh = imm & 31
                if sh != 0:
                    s1 = emit("shl", f"i32 {vregs[rd]}, {sh}")
                    s2 = emit("lshr", f"i32 {vregs[rd]}, {32 - sh}")
                    vregs[rd] = emit("or", f"i32 {s1}, {s2}")
            elif k == "ror_imm":
                sh = imm & 31
                if sh != 0:
                    s1 = emit("lshr", f"i32 {vregs[rd]}, {sh}")
                    s2 = emit("shl", f"i32 {vregs[rd]}, {32 - sh}")
                    vregs[rd] = emit("or", f"i32 {s1}, {s2}")
            elif k == "xor_reg":
                vregs[rd] = emit("xor", f"i32 {vregs[rd]}, {vregs[rs]}")
            elif k == "add_reg":
                vregs[rd] = emit("add", f"i32 {vregs[rd]}, {vregs[rs]}")
            elif k == "sub_reg":
                vregs[rd] = emit("sub", f"i32 {vregs[rd]}, {vregs[rs]}")
            elif k == "mov_reg":
                vregs[rd] = vregs[rs]
            elif k in ("mix_mul_imm", "mix_mul_imm_rev"):
                assert hl.mul_const is not None
                if k == "mix_mul_imm":
                    t_add = emit("add", f"i32 {vregs[rs]}, {imm}")
                    t_xor = emit("xor", f"i32 {vregs[rd]}, {t_add}")
                else:
                    t_add = emit("add", f"i32 {vregs[rd]}, {imm}")
                    t_xor = emit("xor", f"i32 {vregs[rs]}, {t_add}")
                vregs[rd] = emit("mul", f"i32 {t_xor}, {hl.mul_const}")
            elif k == "halt_wipe":
                return vregs[rd]
            else:
                raise ValueError(f"Nicht unterstuetzte Handler-Art: {k!r}")
        raise ValueError("Bytecode-Sequenz endet ohne HALT_WIPE.")

    if mode_branch_info is None:
        ret_v = emit_program(str(init_r2 & U32_MASK), str(init_r3 & U32_MASK), "mode0")
        header = [
            "; enc_vm_devirt_lifter.py (black-box 88_ -> 90_)",
            f"define i32 @{func_name}(i32 %arg0, i32 %arg1) {{",
            "entry:",
        ]
        return "\n".join(header + lines + [f"  ret i32 {ret_v}", "}"]) + "\n"

    # Branch-gemergte `enc_vm_mode_run(a, b, mode)`-Funktion (dynamisch gelernt!)
    if mode_branch_info.get("r3_is_xor_mul"):
        r3_off = emit("mul", f"i32 %arg2, {mode_branch_info['r3_xor_mul_k'] & U32_MASK}")
        r3_init = emit("xor", f"i32 {mode_branch_info['m0_r3'] & U32_MASK}, {r3_off}")
        r3_m0, r3_m1 = r3_init, r3_init
    else:
        r3_m0 = str(mode_branch_info["m0_r3"] & U32_MASK)
        r3_m1 = str(mode_branch_info["m1_r3"] & U32_MASK)
    if mode_branch_info["mode_predicate"] == "ne_zero":
        cond = emit("icmp eq", "i32 %arg2, 0")
    else:
        masked = emit("and", "i32 %arg2, 1")
        cond = emit("icmp eq", f"i32 {masked}, 0")
    lines.append(f"  br i1 {cond}, label %m0, label %m1")
    lines.append("m0:")
    r0 = emit_program(str(mode_branch_info["m0_r2"] & U32_MASK), r3_m0, "m0")
    lines.append(f"  ret i32 {r0}")
    lines.append("m1:")
    r1 = emit_program(str(mode_branch_info["m1_r2"] & U32_MASK), r3_m1, "m1")
    lines.append(f"  ret i32 {r1}")
    header = [
        "; enc_vm_devirt_lifter.py (black-box 88_ -> 90_)",
        f"define i32 @{func_name}(i32 %arg0, i32 %arg1, i32 %arg2) {{",
        "entry:",
    ]
    return "\n".join(header + lines + ["}"]) + "\n"


def _dce_llvm_ir(ir_text: str) -> tuple[str, int]:
    """Entfernt tote SSA-Definitionen (`%tN` ohne Verwendung) iterativ bis zum Fixpunkt."""
    import re

    lines = ir_text.splitlines()
    removed = 0
    while True:
        # Alle Verwendungen (`%tN` auf rechten Seiten / `ret` / `br`) zaehlen
        uses: dict[str, int] = {}
        for ln in lines:
            rhs = ln.split("=", 1)[1] if (" = " in ln) else ln
            for tok in re.findall(r"%t\d+", rhs):
                uses[tok] = uses.get(tok, 0) + 1
        new_lines: list[str] = []
        changed = False
        for ln in lines:
            m = re.match(r"^\s*(%t\d+)\s*=", ln)
            if m and uses.get(m.group(1), 0) == 0:
                changed = True
                removed += 1
                continue
            new_lines.append(ln)
        lines = new_lines
        if not changed:
            break
    return "\n".join(lines) + "\n", removed


def _z3_prove_ir_equiv(ir_a: str, ir_b: str) -> dict[str, Any]:
    """Beweist formale Gleichheit `ir_a == ir_b` ueber alle BV32-Inputs per Z3 `QF_BV`."""
    fa = ir2c.parse_llvm_ir(ir_a)
    fb = ir2c.parse_llvm_ir(ir_b)
    sa = eq.ir_func_to_sym(fa)
    sb = eq.ir_func_to_sym(fb)

    s_ret = eq.smt_sort(eq.TY_BITS[fa.ret_ty])
    lines = ["(set-logic QF_BV)"]
    for pty, pname in fa.params:
        lines.append(f"(declare-const {pname.lstrip('%')} {eq.smt_sort(eq.TY_BITS[pty])})")
    lines.append(f"(define-fun f_a () {s_ret} {eq.sym_to_smt2_let(sa)})")
    lines.append(f"(define-fun f_b () {s_ret} {eq.sym_to_smt2_let(sb)})")
    lines.append("(assert (not (= f_a f_b)))")
    lines.append("(check-sat)")
    smt_text = "\n".join(lines) + "\n"

    ctx = z3.Context()
    solver = z3.Solver(ctx=ctx)
    solver.set("timeout", 5000)
    solver.from_string(smt_text)
    t0 = time.perf_counter()
    res = solver.check()
    dt_ms = (time.perf_counter() - t0) * 1000.0
    return {"result": str(res), "unsat": (res == z3.unsat), "z3_ms": round(dt_ms, 3)}


def _z3_prove_run_eq_mode0(ir_run: str, ir_mode: str) -> dict[str, Any]:
    """Beweist formal `enc_vm_run_lifted(a, b) == enc_vm_mode_run_lifted(a, b, 0)`."""
    fr = ir2c.parse_llvm_ir(ir_run)
    fm = ir2c.parse_llvm_ir(ir_mode)
    sr = eq.ir_func_to_sym(fr)
    sm = eq.ir_func_to_sym(fm)

    s_ret = eq.smt_sort(eq.TY_BITS[fr.ret_ty])
    lines = [
        "(set-logic QF_BV)",
        "(declare-const arg0 (_ BitVec 32))",
        "(declare-const arg1 (_ BitVec 32))",
        "(declare-const arg2 (_ BitVec 32))",
        f"(define-fun f_run () {s_ret} {eq.sym_to_smt2_let(sr)})",
        f"(define-fun f_mode () {s_ret} {eq.sym_to_smt2_let(sm)})",
        "(assert (= arg2 (_ bv0 32)))",
        "(assert (not (= f_run f_mode)))",
        "(check-sat)",
    ]
    ctx = z3.Context()
    solver = z3.Solver(ctx=ctx)
    solver.set("timeout", 5000)
    solver.from_string("\n".join(lines) + "\n")
    t0 = time.perf_counter()
    res = solver.check()
    dt_ms = (time.perf_counter() - t0) * 1000.0
    return {"result": str(res), "unsat": (res == z3.unsat), "z3_ms": round(dt_ms, 3)}


def _compile_and_verify_live(
    pe: LoadedPE64,
    func_name: str,
    export_name: str,
    c_path: Path,
    work_dir: Path,
    vectors: list[list[int]],
) -> dict[str, Any]:
    """Kompiliert das C11-File mit `-Wpedantic` und vergleicht gegen live Unicorn-2-DLL-Aufrufe."""
    obj_path = work_dir / f"{func_name}.o"
    h_path = work_dir / f"{func_name}_h.c"
    bin_path = work_dir / f"{func_name}_chk"
    p_obj = subprocess.run(
        ["gcc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wpedantic", "-c", str(c_path), "-o", str(obj_path)],
        capture_output=True,
        text=True,
    )
    if p_obj.returncode != 0:
        return {"gcc_ok": False, "gcc_error": p_obj.stderr.strip(), "parity_ok": False, "callee_saved_ok": False, "vectors": 0}

    n_args = len(vectors[0])
    if n_args == 2:
        h_src = (
            f"#include <stdint.h>\n#include <stdio.h>\nextern uint32_t {func_name}(uint32_t a, uint32_t b);\n"
            f"int main(void){{unsigned int a,b; while(scanf(\"%x %x\",&a,&b)==2) printf(\"%x\\n\",{func_name}(a,b)); return 0;}}\n"
        )
        inp = "\n".join(f"{v[0]:x} {v[1]:x}" for v in vectors) + "\n"
    else:
        h_src = (
            f"#include <stdint.h>\n#include <stdio.h>\nextern uint32_t {func_name}(uint32_t a, uint32_t b, uint32_t c);\n"
            f"int main(void){{unsigned int a,b,c; while(scanf(\"%x %x %x\",&a,&b,&c)==3) printf(\"%x\\n\",{func_name}(a,b,c)); return 0;}}\n"
        )
        inp = "\n".join(f"{v[0]:x} {v[1]:x} {v[2]:x}" for v in vectors) + "\n"

    h_path.write_text(h_src, encoding="utf-8")
    subprocess.run(
        ["gcc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wpedantic", str(h_path), str(obj_path), "-o", str(bin_path)],
        check=True,
        capture_output=True,
        text=True,
    )
    p_run = subprocess.run([str(bin_path)], input=inp, capture_output=True, text=True, check=True)
    c_out = [int(ln.strip(), 16) for ln in p_run.stdout.splitlines() if ln.strip()]

    mu = ucb.map_loaded_pe_to_unicorn(pe)
    rmap = ucb._uc_reg_map()
    entry = pe.exports[export_name]
    uc_out: list[int] = []
    callee_ok_all = True
    for vec in vectors:
        rsp0 = ucb._reset_uc_state(mu, pe, vec, rmap)
        mu.emu_start(entry, pe.ret_sentinel, count=50000)
        uc_out.append(mu.reg_read(rmap["rax"]) & U32_MASK)
        ok_c = (
            all(mu.reg_read(rmap[k]) == v for k, v in ucb.CALLEE_INIT.items())
            and mu.reg_read(rmap["rsp"]) == rsp0 + 8
        )
        callee_ok_all = callee_ok_all and ok_c

    return {
        "gcc_ok": True,
        "parity_ok": (c_out == uc_out),
        "callee_saved_ok": callee_ok_all,
        "vectors": len(vectors),
    }


def _run_negative_unknown_test() -> dict[str, Any]:
    """Negativtest: `UNKNOWN_COMPLEX` im Lifter wirft sauber `ValueError`."""
    bad_handler = LearnedHandler(handler_rva=0x9999, mnemonic="UNKNOWN_COMPLEX", z3_verified=False, z3_status="unclassified", formula_desc="")
    raised = False
    msg = ""
    try:
        lift_enc_vm_to_ir(
            [{"handler_rva": "0x9999", "operands": [0, 0, 0]}],
            {0x9999: bad_handler},
            "bad_fn",
            0,
            0,
        )
    except ValueError as exc:
        raised = True
        msg = str(exc)
    return {"raised_value_error": raised, "error_message": msg, "passed": (raised and "0x9999" in msg)}


def run_enc_vm_devirt(out_dir: Optional[Path] = None) -> dict[str, Any]:
    """Fuehrt die gesamte black-box Encrypted-VM-Devirtualisierung (`88_ -> 90_`) aus."""
    t0 = time.perf_counter()
    # 1) Peak-Epoch-Bytecode & Dispatcher aus `unicorn_enc_vm_extractor.py` (`88_`, read-only!)
    ext = uex.extract_encrypted_vm()
    hub_rva = int(ext["dispatcher_hubs"][0]["rva"], 16)
    hits_map = {int(h["handler_rva"], 16): int(h["hits"]) for h in ext["handlers"]["observed"]}
    disasm = ext["disassembly"]

    pe = load_pe64_image(TARGET_DLL, target_base=LOAD_BASE)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True

    # 2) Handler-Slices aufzeichnen & verhaltensbasiert + mit Z3 `QF_BV` klassifizieren
    slices, zero_counts, ret_flags = _capture_handler_slices(pe, hub_rva, "enc_vm_mode_run", [0x11223344, 0x55667788, 1])
    handler_table: dict[int, LearnedHandler] = {}
    handlers_report: list[dict[str, Any]] = []
    for hrva in sorted(hits_map.keys()):
        hl = _classify_enc_vm_handler(
            md,
            hrva,
            slices.get(hrva, []),
            zero_counts.get(hrva, 0),
            ret_flags.get(hrva, False),
            hits_map[hrva],
        )
        handler_table[hrva] = hl
        handlers_report.append({
            "handler_rva": hex(hrva),
            "hits": hl.hits,
            "learned_mnemonic": hl.mnemonic,
            "z3_verified": hl.z3_verified,
            "z3_status": hl.z3_status,
            "formula": hl.formula_desc,
            "zero_writes": hl.zero_writes,
            "exits_via_ret": hl.exits_via_ret,
        })

    # 3) Prolog-Initialisierung `vreg[0..3]` dynamisch lernen
    mode_info = _probe_initial_vregs(pe, hub_rva)

    ctx_mgr = tempfile.TemporaryDirectory(prefix="vmp_enc_vm_lift_") if out_dir is None else None
    work_dir = Path(ctx_mgr.name) if ctx_mgr is not None else out_dir
    assert work_dir is not None
    work_dir.mkdir(parents=True, exist_ok=True)
    rng = random.Random(20261231)

    try:
        # 4) SSA-LLVM-IR emittieren -> SSA-Opt -> C11 -> Z3 -> 64 Live-Unicorn-2-Checks
        raw_run_ir = lift_enc_vm_to_ir(disasm, handler_table, "enc_vm_run_lifted", mode_info["m0_r2"], mode_info["m0_r3"], None)
        raw_mode_ir = lift_enc_vm_to_ir(disasm, handler_table, "enc_vm_mode_run_lifted", 0, 0, mode_info)

        fn_run_opt, opt_run_ir, st_run = ssa_opt.run_pipeline(raw_run_ir, validate_each=True)
        cand_run_ir = opt_run_ir if sum(int(s.get("changes", 0)) for s in st_run) > 0 else raw_run_ir
        final_run_ir, dce_run = _dce_llvm_ir(cand_run_ir)
        fn_run_final = ssa_opt.parse_opt_ir(final_run_ir)

        fn_mode_opt, opt_mode_ir, st_mode = ssa_opt.run_pipeline(raw_mode_ir, validate_each=True)
        cand_mode_ir = opt_mode_ir if sum(int(s.get("changes", 0)) for s in st_mode) > 0 else raw_mode_ir
        final_mode_ir, dce_mode = _dce_llvm_ir(cand_mode_ir)
        fn_mode_final = ssa_opt.parse_opt_ir(final_mode_ir)
        _ = (fn_run_opt, fn_mode_opt)

        ll_run = work_dir / "enc_vm_run_lifted.ll"
        ll_mode = work_dir / "enc_vm_mode_run_lifted.ll"
        ll_run.write_text(final_run_ir, encoding="utf-8")
        ll_mode.write_text(final_mode_ir, encoding="utf-8")

        c_run_txt, c_run_st = ir2c.IrToCDecompiler(ir2c.parse_llvm_ir(final_run_ir), inline=True).decompile(str(ll_run))
        c_mode_txt, c_mode_st = ir2c.IrToCDecompiler(ir2c.parse_llvm_ir(final_mode_ir), inline=True).decompile(str(ll_mode))
        c_run = work_dir / "enc_vm_run_lifted.c"
        c_mode = work_dir / "enc_vm_mode_run_lifted.c"
        c_run.write_text(c_run_txt, encoding="utf-8")
        c_mode.write_text(c_mode_txt, encoding="utf-8")

        z3_run_opt = _z3_prove_ir_equiv(raw_run_ir, final_run_ir)
        z3_mode_opt = _z3_prove_ir_equiv(raw_mode_ir, final_mode_ir)
        z3_run_eq_mode0 = _z3_prove_run_eq_mode0(final_run_ir, final_mode_ir)

        run_vecs = [[0, 0], [1, 2], [0xFFFFFFFF, 1], [0x80000000, 0x7FFFFFFF], [0x11223344, 0x55667788]] + [
            [rng.getrandbits(32), rng.getrandbits(32)] for _ in range(27)
        ]
        mode_vecs = [
            [0, 0, 0], [0, 0, 1], [1, 2, 0], [1, 2, 1], [0x11223344, 0x55667788, 2], [0x11223344, 0x55667788, 0xFFFFFFFF],
        ] + [[rng.getrandbits(32), rng.getrandbits(32), rng.choice([0, 1, 2, 3, 7, 0xFFFFFFFF])] for _ in range(26)]

        chk_run = _compile_and_verify_live(pe, "enc_vm_run_lifted", "enc_vm_run", c_run, work_dir, run_vecs)
        chk_mode = _compile_and_verify_live(pe, "enc_vm_mode_run_lifted", "enc_vm_mode_run", c_mode, work_dir, mode_vecs)
        neg = _run_negative_unknown_test()
    finally:
        if ctx_mgr is not None:
            ctx_mgr.cleanup()

    halt_handlers = [h for h in handlers_report if h["learned_mnemonic"] == "HALT_WIPE"]
    z3_handler_cnt = sum(1 for h in handlers_report if h["z3_verified"])
    unk_cnt = sum(1 for h in handlers_report if h["learned_mnemonic"] == "UNKNOWN_COMPLEX")
    all_ok = (
        ext["wipe_check"]["bytecode_wiped_at_exit"]
        and unk_cnt == 0
        and len(halt_handlers) == 1
        and z3_run_opt["unsat"]
        and z3_mode_opt["unsat"]
        and z3_run_eq_mode0["unsat"]
        and chk_run["gcc_ok"] and chk_run["parity_ok"] and chk_run["callee_saved_ok"]
        and chk_mode["gcc_ok"] and chk_mode["parity_ok"] and chk_mode["callee_saved_ok"]
        and neg["passed"]
    )

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return {
        "status": "ok",
        "all_ok": all_ok,
        "black_box_mode": True,
        "dll": TARGET_DLL.name,
        "z3_version": z3.get_version_string(),
        "elapsed_ms": round(elapsed_ms, 1),
        "hub_rva": hex(hub_rva),
        "bytecode_wiped_at_exit": bool(ext["wipe_check"]["bytecode_wiped_at_exit"]),
        "peak_sha256": ext["bytecode"]["peak_sha256"],
        "mode_init_learned": {
            "predicate": mode_info["mode_predicate"],
            "m0_r2": hex(mode_info["m0_r2"]),
            "m0_r3": hex(mode_info["m0_r3"]),
            "m1_r2": hex(mode_info["m1_r2"]),
            "r3_is_xor_mul": bool(mode_info["r3_is_xor_mul"]),
            "r3_xor_mul_k": hex(mode_info["r3_xor_mul_k"]),
        },
        "handler_count": len(handlers_report),
        "z3_verified_handlers": z3_handler_cnt,
        "unknown_complex_handlers": unk_cnt,
        "handlers": handlers_report,
        "functions": [
            {
                "func": "enc_vm_run_lifted",
                "export": "enc_vm_run",
                "ir_insts_raw": ssa_opt.parse_opt_ir(raw_run_ir).inst_count(),
                "ir_insts": fn_run_final.inst_count(),
                "dce_removed": dce_run,
                "c_body_lines": c_run_st["c_body_lines"],
                "z3_raw_eq_opt": z3_run_opt,
                "gcc_ok": chk_run["gcc_ok"],
                "live_parity_ok": chk_run["parity_ok"],
                "callee_saved_ok": chk_run["callee_saved_ok"],
                "live_vectors": chk_run["vectors"],
            },
            {
                "func": "enc_vm_mode_run_lifted",
                "export": "enc_vm_mode_run",
                "ir_insts_raw": ssa_opt.parse_opt_ir(raw_mode_ir).inst_count(),
                "ir_insts": fn_mode_final.inst_count(),
                "dce_removed": dce_mode,
                "c_body_lines": c_mode_st["c_body_lines"],
                "z3_raw_eq_opt": z3_mode_opt,
                "gcc_ok": chk_mode["gcc_ok"],
                "live_parity_ok": chk_mode["parity_ok"],
                "callee_saved_ok": chk_mode["callee_saved_ok"],
                "live_vectors": chk_mode["vectors"],
            },
        ],
        "z3_run_eq_mode0": z3_run_eq_mode0,
        "total_live_vectors": chk_run["vectors"] + chk_mode["vectors"],
        "negative_test": neg,
    }


def _print_text_report(report: dict[str, Any]) -> None:
    """Gibt Handler-Semantik-Tabelle, Z3-Beweise und Paritaetsstatus auf stdout aus."""
    print(
        f"Enc-VM-Full-Devirt (88_->90_) | {report['dll']} | hub={report['hub_rva']} | "
        f"wiped={report['bytecode_wiped_at_exit']} | Z3 {report['z3_version']} | "
        f"all_ok={report['all_ok']} ({report['elapsed_ms']} ms)"
    )
    for h in report["handlers"]:
        tag = "Z3:unsat" if h["z3_verified"] else h["z3_status"]
        print(f"  {h['handler_rva']} ({h['hits']}x) => {h['learned_mnemonic']:12s} [{tag}] | {h['formula']}")
    for fn in report["functions"]:
        print(
            f"[{fn['func']:24s}] IR={fn['ir_insts']:2d} C={fn['c_body_lines']:2d}L | "
            f"Z3(raw==opt)={fn['z3_raw_eq_opt']['result']}({fn['z3_raw_eq_opt']['z3_ms']}ms) | "
            f"gcc={fn['gcc_ok']} live={fn['live_vectors']}({fn['live_parity_ok']}) callee={fn['callee_saved_ok']}"
        )
    zm = report["z3_run_eq_mode0"]
    print(f"[z3-eq  ] enc_vm_run == enc_vm_mode_run(mode=0) -> {zm['result']} ({zm['z3_ms']}ms)")
    print(f"[negtest] unknown_handler_raises_value_error={report['negative_test']['raised_value_error']} passed={report['negative_test']['passed']}")


def main(argv: Optional[list[str]] = None) -> int:
    """CLI-Einstiegspunkt mit automatischer `.venv`-Delegation und `--no-venv`-Fallback."""
    parser = argparse.ArgumentParser(description="Black-Box Full-Devirt der Encrypted-Bytecode-VM (88_ -> 90_)")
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

    report = run_enc_vm_devirt(out_dir=args.out_dir)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        _print_text_report(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
