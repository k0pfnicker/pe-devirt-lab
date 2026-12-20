#!/usr/bin/env python3
"""Pure Python 3 stdlib x86-64 machine-code emulator on top of win_pe_emu_harness.

Loads our own unprotected Windows PE32+ DLLs via win_pe_emu_harness.load_pe64_image()
(strict R/W/X memory map, NO null-page mapping, real DIR64 base relocations,
synthetic IAT_TRAP dispatch into Win32MockEnv), executes real x86-64 machine bytes
from virtual memory using the Microsoft x64 ABI, and emits hackyboiz-compatible
r:/i: execution traces.

No VMProtect disassembly, no anti-debug bypasses, no third-party packages.
"""

from __future__ import annotations

import argparse
import json
import struct
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

from win_pe_emu_harness import (  # noqa: E402
    HarnessError,
    LoadedPE64,
    MemoryAccessViolation,
    MockCallContext,
    PROT_X,
    Win32MockEnv,
    load_pe64_image,
)

U64_MASK = (1 << 64) - 1
U32_MASK = (1 << 32) - 1
U16_MASK = (1 << 16) - 1
U8_MASK = 0xFF

# RFLAGS bit positions
RF_CF = 0
RF_PF = 2
RF_ZF = 6
RF_SF = 7
RF_OF = 11

REG64_NAMES = [
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
]
REG32_NAMES = [
    "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi",
    "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d",
]
REG16_NAMES = [
    "ax", "cx", "dx", "bx", "sp", "bp", "si", "di",
    "r8w", "r9w", "r10w", "r11w", "r12w", "r13w", "r14w", "r15w",
]
REG8_REX_NAMES = [
    "al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil",
    "r8b", "r9b", "r10b", "r11b", "r12b", "r13b", "r14b", "r15b",
]
REG8_LEGACY_NAMES = ["al", "cl", "dl", "bl", "ah", "ch", "dh", "bh"]

COND_NAMES = [
    "o", "no", "b", "ae", "e", "ne", "be", "a",
    "s", "ns", "p", "np", "l", "ge", "le", "g",
]

ALU_OPS = {
    0: "add",
    1: "or",
    4: "and",
    5: "sub",
    6: "xor",
    7: "cmp",
}

SHIFT_OPS = {
    0: "rol",
    4: "shl",
    5: "shr",
}


class UnsupportedInstructionError(HarnessError):
    """Raised loudly when encountering an unimplemented x86-64 encoding."""


class EmulationLimitError(HarnessError):
    """Raised when execution exceeds max_steps."""


def _parity8(value: int) -> int:
    b = value & 0xFF
    ones = b.bit_count()
    return 1 if (ones % 2 == 0) else 0


def _sign_ext(value: int, bits: int) -> int:
    sign_bit = 1 << (bits - 1)
    mask = (1 << bits) - 1
    v = value & mask
    return v - (1 << bits) if (v & sign_bit) else v


def _width_mask(bits: int) -> int:
    return (1 << bits) - 1


def _reg_name(idx: int, bits: int, has_rex: bool) -> str:
    if bits == 64:
        return REG64_NAMES[idx]
    if bits == 32:
        return REG32_NAMES[idx]
    if bits == 16:
        return REG16_NAMES[idx]
    if bits == 8:
        return REG8_REX_NAMES[idx] if has_rex else REG8_LEGACY_NAMES[idx]
    raise HarnessError(f"Unsupported register width: {bits}")


@dataclass
class MemOperand:
    """Decoded x86-64 memory operand (effective address already computed)."""

    addr: int
    bits: int
    text: str


@dataclass
class RegOperand:
    """Decoded x86-64 GPR operand."""

    idx: int
    bits: int
    has_rex: bool

    @property
    def text(self) -> str:
        return _reg_name(self.idx, self.bits, self.has_rex)


@dataclass
class TraceEvent:
    step: int
    rip: int
    raw_bytes: bytes
    text: str
    regs_before: Dict[str, int]
    rflags_before: int
    note: str = ""

    def format_pair(self) -> Tuple[str, str]:
        reg_parts = [f"{name}=0x{self.regs_before[name]:x}" for name in REG64_NAMES]
        reg_parts.append(f"rip=0x{self.rip:x}")
        reg_parts.append(f"rflags=0x{self.rflags_before:08x}")
        r_line = "r:" + " ".join(reg_parts)
        note_suffix = f" ; {self.note}" if self.note else ""
        i_line = f"i:0x{self.rip:x} {len(self.raw_bytes)} {self.raw_bytes.hex()} {self.text}{note_suffix}"
        return r_line, i_line


@dataclass
class EmulationResult:
    function: str
    entry_va: int
    exit_va: int
    rax: int
    steps: int
    final_regs: Dict[str, int]
    final_rflags: int
    callee_saved_ok: bool
    opcodes_seen: Dict[str, int]
    api_calls: List[str]
    marker_events: List[str]
    trace_events: List[TraceEvent] = field(default_factory=list)
    meta: Dict[str, Any] = field(default_factory=dict)

    def format_trace(self) -> str:
        lines = [
            "# re_lab mini_x64_emu trace (hackyboiz r:/i:-compatible, relocated PE64)",
            "# META_JSON: " + json.dumps(self.meta, separators=(",", ":")),
        ]
        for ev in self.trace_events:
            r_line, i_line = ev.format_pair()
            lines.append(r_line)
            lines.append(i_line)
        final_parts = [f"{name}=0x{self.final_regs[name]:x}" for name in REG64_NAMES]
        final_parts.append(f"rip=0x{self.exit_va:x}")
        final_parts.append(f"rflags=0x{self.final_rflags:08x}")
        lines.append("r:" + " ".join(final_parts))
        return "\n".join(lines) + "\n"


class MiniX64Emulator:
    """Compact, exact, strict x86-64 emulator over LoadedPE64."""

    CALLEE_SAVED = ("rbx", "rbp", "rdi", "rsi", "rsp", "r12", "r13", "r14", "r15")

    def __init__(self, pe: LoadedPE64, env: Optional[Win32MockEnv] = None) -> None:
        self.pe = pe
        self.mem = pe.mem
        self.env = env if env is not None else Win32MockEnv()
        self.regs: Dict[str, int] = {name: 0 for name in REG64_NAMES}
        self.rip: int = 0
        self.rflags: int = 0x202  # reserved bit 1 + IF bit 9
        self.opcodes_seen: Dict[str, int] = {}

    # ------------------------------------------------------------------
    # Register & flag helpers
    # ------------------------------------------------------------------

    def get_reg(self, idx: int, bits: int = 64, has_rex: bool = True) -> int:
        if bits == 8 and not has_rex and 4 <= idx <= 7:
            return (self.regs[REG64_NAMES[idx - 4]] >> 8) & 0xFF
        val = self.regs[REG64_NAMES[idx]]
        return val & _width_mask(bits)

    def set_reg(self, idx: int, value: int, bits: int = 64, has_rex: bool = True) -> None:
        if bits == 64:
            self.regs[REG64_NAMES[idx]] = value & U64_MASK
        elif bits == 32:
            # x86-64 rule: 32-bit GPR writes zero-extend to 64 bits
            self.regs[REG64_NAMES[idx]] = value & U32_MASK
        elif bits == 16:
            name = REG64_NAMES[idx]
            self.regs[name] = (self.regs[name] & ~U16_MASK) | (value & U16_MASK)
        elif bits == 8:
            if not has_rex and 4 <= idx <= 7:
                name = REG64_NAMES[idx - 4]
                self.regs[name] = (self.regs[name] & ~0xFF00) | ((value & 0xFF) << 8)
            else:
                name = REG64_NAMES[idx]
                self.regs[name] = (self.regs[name] & ~U8_MASK) | (value & U8_MASK)
        else:
            raise HarnessError(f"Unsupported register write width: {bits}")

    def _get_flag(self, bit: int) -> int:
        return (self.rflags >> bit) & 1

    def _set_flag(self, bit: int, cond: bool) -> None:
        if cond:
            self.rflags |= 1 << bit
        else:
            self.rflags &= ~(1 << bit)

    def _set_szp(self, result: int, bits: int) -> None:
        mask = _width_mask(bits)
        r = result & mask
        sign_bit = 1 << (bits - 1)
        self._set_flag(RF_ZF, r == 0)
        self._set_flag(RF_SF, (r & sign_bit) != 0)
        self._set_flag(RF_PF, _parity8(r) == 1)

    def _eval_cc(self, cc: int) -> bool:
        cf = self._get_flag(RF_CF)
        zf = self._get_flag(RF_ZF)
        sf = self._get_flag(RF_SF)
        of = self._get_flag(RF_OF)
        pf = self._get_flag(RF_PF)
        if cc == 0x0:
            return of == 1
        if cc == 0x1:
            return of == 0
        if cc == 0x2:
            return cf == 1
        if cc == 0x3:
            return cf == 0
        if cc == 0x4:
            return zf == 1
        if cc == 0x5:
            return zf == 0
        if cc == 0x6:
            return cf == 1 or zf == 1
        if cc == 0x7:
            return cf == 0 and zf == 0
        if cc == 0x8:
            return sf == 1
        if cc == 0x9:
            return sf == 0
        if cc == 0xA:
            return pf == 1
        if cc == 0xB:
            return pf == 0
        if cc == 0xC:
            return sf != of
        if cc == 0xD:
            return sf == of
        if cc == 0xE:
            return zf == 1 or sf != of
        if cc == 0xF:
            return zf == 0 and sf == of
        raise HarnessError(f"Invalid condition code: 0x{cc:x}")

    # ------------------------------------------------------------------
    # Memory & stack helpers
    # ------------------------------------------------------------------

    def _read_op(self, op: RegOperand | MemOperand) -> int:
        if isinstance(op, RegOperand):
            return self.get_reg(op.idx, op.bits, op.has_rex)
        nbytes = op.bits // 8
        raw = self.mem.read(op.addr, nbytes)
        return int.from_bytes(raw, "little")

    def _write_op(self, op: RegOperand | MemOperand, value: int) -> None:
        if isinstance(op, RegOperand):
            self.set_reg(op.idx, value, op.bits, op.has_rex)
            return
        nbytes = op.bits // 8
        self.mem.write(op.addr, (value & _width_mask(op.bits)).to_bytes(nbytes, "little"))

    def _push64(self, value: int) -> None:
        new_rsp = (self.regs["rsp"] - 8) & U64_MASK
        self.mem.write_u64(new_rsp, value & U64_MASK)
        self.regs["rsp"] = new_rsp

    def _pop64(self) -> int:
        val = self.mem.read_u64(self.regs["rsp"])
        self.regs["rsp"] = (self.regs["rsp"] + 8) & U64_MASK
        return val

    def _fetch_window(self, va: int) -> bytes:
        region = self.mem.find_region(va, 1)
        if region is None:
            raise MemoryAccessViolation(f"Unmapped EXEC at 0x{va:x}")
        if (region.perms & PROT_X) != PROT_X:
            raise MemoryAccessViolation(f"Non-executable EXEC at 0x{va:x} in {region.name}")
        avail = min(15, region.end - va)
        return self.mem.fetch(va, avail)

    # ------------------------------------------------------------------
    # ALU / Shift / Rotate semantics
    # ------------------------------------------------------------------

    def _exec_alu(self, op_name: str, lhs: int, rhs: int, bits: int) -> int:
        mask = _width_mask(bits)
        sign_bit = 1 << (bits - 1)
        a = lhs & mask
        b = rhs & mask
        if op_name == "add":
            full = a + b
            res = full & mask
            self._set_flag(RF_CF, full > mask)
            self._set_flag(RF_OF, ((~(a ^ b)) & (a ^ res) & sign_bit) != 0)
            self._set_szp(res, bits)
            return res
        if op_name in ("sub", "cmp"):
            full = a - b
            res = full & mask
            self._set_flag(RF_CF, a < b)
            self._set_flag(RF_OF, ((a ^ b) & (a ^ res) & sign_bit) != 0)
            self._set_szp(res, bits)
            return res
        if op_name == "and":
            res = a & b
            self._set_flag(RF_CF, False)
            self._set_flag(RF_OF, False)
            self._set_szp(res, bits)
            return res
        if op_name == "or":
            res = a | b
            self._set_flag(RF_CF, False)
            self._set_flag(RF_OF, False)
            self._set_szp(res, bits)
            return res
        if op_name == "xor":
            res = a ^ b
            self._set_flag(RF_CF, False)
            self._set_flag(RF_OF, False)
            self._set_szp(res, bits)
            return res
        raise HarnessError(f"Unsupported ALU op: {op_name}")

    def _exec_shift(self, op_name: str, value: int, raw_count: int, bits: int) -> int:
        mask = _width_mask(bits)
        count_mask = 63 if bits == 64 else 31
        count = raw_count & count_mask
        val = value & mask
        if count == 0:
            return val
        sign_bit = 1 << (bits - 1)
        if op_name == "shl":
            if count <= bits:
                cf = ((val >> (bits - count)) & 1) == 1
            else:
                cf = False
            res = (val << count) & mask
            self._set_flag(RF_CF, cf)
            if count == 1:
                self._set_flag(RF_OF, (((res & sign_bit) != 0) ^ cf))
            self._set_szp(res, bits)
            return res
        if op_name == "shr":
            if count <= bits:
                cf = ((val >> (count - 1)) & 1) == 1
            else:
                cf = False
            res = (val >> count) & mask
            self._set_flag(RF_CF, cf)
            if count == 1:
                self._set_flag(RF_OF, (val & sign_bit) != 0)
            self._set_szp(res, bits)
            return res
        if op_name == "rol":
            eff = count % bits
            if eff != 0:
                res = ((val << eff) | (val >> (bits - eff))) & mask
            else:
                res = val
            cf = (res & 1) == 1
            self._set_flag(RF_CF, cf)
            if count == 1:
                self._set_flag(RF_OF, (((res & sign_bit) != 0) ^ cf))
            return res
        raise HarnessError(f"Unsupported shift op: {op_name}")

    def _exec_imul_trunc(self, a: int, b: int, bits: int) -> int:
        sa = _sign_ext(a, bits)
        sb = _sign_ext(b, bits)
        full = sa * sb
        res = full & _width_mask(bits)
        overflow = _sign_ext(res, bits) != full
        self._set_flag(RF_CF, overflow)
        self._set_flag(RF_OF, overflow)
        return res

    # ------------------------------------------------------------------
    # ModRM / SIB / Displacement decoder
    # ------------------------------------------------------------------

    def _decode_modrm(
        self,
        buf: bytes,
        pos: int,
        instr_va: int,
        rex_r: int,
        rex_x: int,
        rex_b: int,
        op_bits: int,
        has_rex: bool,
        mem_bits: Optional[int] = None,
    ) -> Tuple[int, int, RegOperand | MemOperand, int]:
        if pos >= len(buf):
            raise UnsupportedInstructionError(f"Truncated ModRM at 0x{instr_va:x}")
        modrm = buf[pos]
        pos += 1
        mod = (modrm >> 6) & 3
        reg = ((modrm >> 3) & 7) | (rex_r << 3)
        rm_low = modrm & 7
        rm_full = rm_low | (rex_b << 3)
        m_bits = op_bits if mem_bits is None else mem_bits

        if mod == 3:
            return reg, mod, RegOperand(rm_full, m_bits, has_rex), pos

        # Memory operand calculation
        disp_val = 0
        parts: List[str] = []
        addr = 0
        is_rip_rel = False
        sib_base_idx: Optional[int] = None

        if rm_low == 4:
            if pos >= len(buf):
                raise UnsupportedInstructionError(f"Truncated SIB at 0x{instr_va:x}")
            sib = buf[pos]
            pos += 1
            scale = 1 << ((sib >> 6) & 3)
            idx_low = (sib >> 3) & 7
            idx_full = idx_low | (rex_x << 3)
            base_low = sib & 7
            base_full = base_low | (rex_b << 3)
            if mod == 0 and base_low == 5:
                sib_base_idx = None
            else:
                sib_base_idx = base_full
                addr += self.regs[REG64_NAMES[base_full]]
                parts.append(REG64_NAMES[base_full])
            if idx_full != 4:
                addr += self.regs[REG64_NAMES[idx_full]] * scale
                parts.append(f"{REG64_NAMES[idx_full]}*{scale}")
        elif mod == 0 and rm_low == 5:
            is_rip_rel = True
        else:
            addr += self.regs[REG64_NAMES[rm_full]]
            parts.append(REG64_NAMES[rm_full])

        if mod == 1:
            if pos + 1 > len(buf):
                raise UnsupportedInstructionError(f"Truncated disp8 at 0x{instr_va:x}")
            disp_val = struct.unpack_from("<b", buf, pos)[0]
            pos += 1
        elif mod == 2 or is_rip_rel or (rm_low == 4 and sib_base_idx is None):
            if pos + 4 > len(buf):
                raise UnsupportedInstructionError(f"Truncated disp32 at 0x{instr_va:x}")
            disp_val = struct.unpack_from("<i", buf, pos)[0]
            pos += 4

        if is_rip_rel:
            # Caller adds instruction length to get final RIP-relative target.
            # We store disp_val in addr temporarily and mark text clearly.
            disp_str = f"+0x{disp_val:x}" if disp_val >= 0 else f"-0x{-disp_val:x}"
            return reg, mod, MemOperand(addr=disp_val, bits=m_bits, text=f"[rip{disp_str}]"), pos

        addr = (addr + disp_val) & U64_MASK
        expr = "+".join(parts)
        if disp_val != 0:
            sign = "+" if disp_val > 0 else "-"
            expr = f"{expr}{sign}0x{abs(disp_val):x}" if expr else f"0x{addr:x}"
        if not expr:
            expr = f"0x{addr:x}"
        return reg, mod, MemOperand(addr=addr, bits=m_bits, text=f"[{expr}]"), pos

    @staticmethod
    def _mem_ptr_prefix(bits: int) -> str:
        return {8: "byte ptr ", 16: "word ptr ", 32: "dword ptr ", 64: "qword ptr "}[bits]

    def _op_text(self, op: RegOperand | MemOperand, with_size: bool = True) -> str:
        if isinstance(op, RegOperand):
            return op.text
        if with_size:
            return self._mem_ptr_prefix(op.bits) + op.text
        return op.text

    def _finalize_rip_mem(self, op: RegOperand | MemOperand, next_rip: int) -> RegOperand | MemOperand:
        if isinstance(op, MemOperand) and op.text.startswith("[rip"):
            return MemOperand(addr=(next_rip + op.addr) & U64_MASK, bits=op.bits, text=op.text)
        return op

    # ------------------------------------------------------------------
    # IAT trap dispatch (Microsoft x64 ABI)
    # ------------------------------------------------------------------

    def _dispatch_iat_trap(self, target_va: int) -> str:
        thunk = self.pe.thunk_map.get(target_va)
        if thunk is None:
            raise HarnessError(f"Unrecognized IAT trap address 0x{target_va:x}")
        # Validate target page is executable
        self.mem.fetch(target_va, 1)

        def get_arg(index: int) -> int:
            if index == 0:
                return self.regs["rcx"]
            if index == 1:
                return self.regs["rdx"]
            if index == 2:
                return self.regs["r8"]
            if index == 3:
                return self.regs["r9"]
            return self.mem.read_u64((self.regs["rsp"] + 0x28 + (index - 4) * 8) & U64_MASK)

        def set_ret(value: int) -> None:
            self.regs["rax"] = value & U64_MASK

        ctx = MockCallContext(mem=self.mem, get_arg=get_arg, set_ret=set_ret, env=self.env)
        self.env.dispatch(thunk.dll, thunk.symbol, ctx)
        ret_va = self._pop64()
        self.rip = ret_va
        return f"api={thunk.dll}!{thunk.symbol} ret=0x{self.regs['rax']:x}"

    # ------------------------------------------------------------------
    # Single-step decode + execute
    # ------------------------------------------------------------------

    def _record_op(self, mnemonic: str) -> None:
        self.opcodes_seen[mnemonic] = self.opcodes_seen.get(mnemonic, 0) + 1

    def step(self, step_idx: int, record_trace: bool) -> Optional[TraceEvent]:
        instr_va = self.rip
        buf = self._fetch_window(instr_va)
        regs_before = dict(self.regs) if record_trace else {}
        rflags_before = self.rflags if record_trace else 0

        pos = 0
        p66 = False
        has_rex = False
        rex_w = rex_r = rex_x = rex_b = 0

        # Legacy prefixes (only explicitly supported ones!)
        while pos < len(buf):
            b = buf[pos]
            if b == 0x66:
                p66 = True
                pos += 1
            elif b == 0x2E:
                # CS segment override (used in multi-byte NOP encodings)
                pos += 1
            else:
                break

        # Optional REX prefix (0x40..0x4F)
        if pos < len(buf) and 0x40 <= buf[pos] <= 0x4F:
            rex = buf[pos]
            has_rex = True
            rex_w = (rex >> 3) & 1
            rex_r = (rex >> 2) & 1
            rex_x = (rex >> 1) & 1
            rex_b = rex & 1
            pos += 1

        if pos >= len(buf):
            raise UnsupportedInstructionError(f"Truncated instruction at 0x{instr_va:x}: {buf.hex()}")

        op = buf[pos]
        pos += 1
        op_bits = 64 if rex_w else (16 if p66 else 32)
        note = ""
        text = ""
        next_rip = instr_va  # updated below

        def fail_unknown(extra: str = "") -> None:
            detail = f" ({extra})" if extra else ""
            raise UnsupportedInstructionError(
                f"Unsupported x86-64 opcode 0x{op:02x}{detail} at 0x{instr_va:x}, bytes={buf.hex()}"
            )

        # ---- 1-byte opcodes ----
        if 0x50 <= op <= 0x57:
            reg = (op - 0x50) | (rex_b << 3)
            val = self.get_reg(reg, 64)
            self._push64(val)
            next_rip = instr_va + pos
            text = f"push {REG64_NAMES[reg]}"
            self._record_op("push")

        elif 0x58 <= op <= 0x5F:
            reg = (op - 0x58) | (rex_b << 3)
            val = self._pop64()
            self.set_reg(reg, val, 64)
            next_rip = instr_va + pos
            text = f"pop {REG64_NAMES[reg]}"
            self._record_op("pop")

        elif op == 0x90:
            next_rip = instr_va + pos
            text = "nop"
            self._record_op("nop")

        elif op == 0xC3:
            target = self._pop64()
            next_rip = target
            text = "ret"
            self._record_op("ret")

        elif 0xB8 <= op <= 0xBF:
            reg = (op - 0xB8) | (rex_b << 3)
            imm_bytes = 8 if rex_w else (2 if p66 else 4)
            if pos + imm_bytes > len(buf):
                fail_unknown("truncated mov imm")
            imm = int.from_bytes(buf[pos:pos + imm_bytes], "little")
            pos += imm_bytes
            self.set_reg(reg, imm, op_bits)
            next_rip = instr_va + pos
            mnem = "movabs" if rex_w else "mov"
            text = f"{mnem} {_reg_name(reg, op_bits, has_rex)}, 0x{imm:x}"
            self._record_op(mnem)

        elif op == 0x89:
            reg, _, dst, pos = self._decode_modrm(buf, pos, instr_va, rex_r, rex_x, rex_b, op_bits, has_rex)
            next_rip = instr_va + pos
            dst = self._finalize_rip_mem(dst, next_rip)
            val = self.get_reg(reg, op_bits, has_rex)
            self._write_op(dst, val)
            text = f"mov {self._op_text(dst)}, {_reg_name(reg, op_bits, has_rex)}"
            self._record_op("mov")

        elif op == 0x8B:
            reg, _, src, pos = self._decode_modrm(buf, pos, instr_va, rex_r, rex_x, rex_b, op_bits, has_rex)
            next_rip = instr_va + pos
            src = self._finalize_rip_mem(src, next_rip)
            val = self._read_op(src)
            self.set_reg(reg, val, op_bits, has_rex)
            text = f"mov {_reg_name(reg, op_bits, has_rex)}, {self._op_text(src)}"
            self._record_op("mov")

        elif op == 0x8D:
            reg, mod, src, pos = self._decode_modrm(buf, pos, instr_va, rex_r, rex_x, rex_b, op_bits, has_rex)
            if mod == 3 or not isinstance(src, MemOperand):
                fail_unknown("lea requires memory operand")
            next_rip = instr_va + pos
            src = self._finalize_rip_mem(src, next_rip)
            assert isinstance(src, MemOperand)
            self.set_reg(reg, src.addr, op_bits, has_rex)
            text = f"lea {_reg_name(reg, op_bits, has_rex)}, {src.text}"
            self._record_op("lea")

        elif op == 0x84:
            reg, _, dst, pos = self._decode_modrm(buf, pos, instr_va, rex_r, rex_x, rex_b, 8, has_rex)
            next_rip = instr_va + pos
            dst = self._finalize_rip_mem(dst, next_rip)
            a = self._read_op(dst)
            b = self.get_reg(reg, 8, has_rex)
            self._exec_alu("and", a, b, 8)
            text = f"test {self._op_text(dst)}, {_reg_name(reg, 8, has_rex)}"
            self._record_op("test")

        elif op == 0x85:
            reg, _, dst, pos = self._decode_modrm(buf, pos, instr_va, rex_r, rex_x, rex_b, op_bits, has_rex)
            next_rip = instr_va + pos
            dst = self._finalize_rip_mem(dst, next_rip)
            a = self._read_op(dst)
            b = self.get_reg(reg, op_bits, has_rex)
            self._exec_alu("and", a, b, op_bits)
            text = f"test {self._op_text(dst)}, {_reg_name(reg, op_bits, has_rex)}"
            self._record_op("test")

        elif op == 0x08:
            reg, _, dst, pos = self._decode_modrm(buf, pos, instr_va, rex_r, rex_x, rex_b, 8, has_rex)
            next_rip = instr_va + pos
            dst = self._finalize_rip_mem(dst, next_rip)
            res = self._exec_alu("or", self._read_op(dst), self.get_reg(reg, 8, has_rex), 8)
            self._write_op(dst, res)
            text = f"or {self._op_text(dst)}, {_reg_name(reg, 8, has_rex)}"
            self._record_op("or")

        elif op in (0x01, 0x09, 0x21, 0x29, 0x31, 0x39):
            alu_map = {0x01: "add", 0x09: "or", 0x21: "and", 0x29: "sub", 0x31: "xor", 0x39: "cmp"}
            mnem = alu_map[op]
            reg, _, dst, pos = self._decode_modrm(buf, pos, instr_va, rex_r, rex_x, rex_b, op_bits, has_rex)
            next_rip = instr_va + pos
            dst = self._finalize_rip_mem(dst, next_rip)
            res = self._exec_alu(mnem, self._read_op(dst), self.get_reg(reg, op_bits, has_rex), op_bits)
            if mnem != "cmp":
                self._write_op(dst, res)
            text = f"{mnem} {self._op_text(dst)}, {_reg_name(reg, op_bits, has_rex)}"
            self._record_op(mnem)

        elif op == 0x33:
            reg, _, src, pos = self._decode_modrm(buf, pos, instr_va, rex_r, rex_x, rex_b, op_bits, has_rex)
            next_rip = instr_va + pos
            src = self._finalize_rip_mem(src, next_rip)
            res = self._exec_alu("xor", self.get_reg(reg, op_bits, has_rex), self._read_op(src), op_bits)
            self.set_reg(reg, res, op_bits, has_rex)
            text = f"xor {_reg_name(reg, op_bits, has_rex)}, {self._op_text(src)}"
            self._record_op("xor")

        elif op == 0x25:
            imm_bytes = 2 if (p66 and not rex_w) else 4
            if pos + imm_bytes > len(buf):
                fail_unknown("truncated and rax/eax imm")
            imm_raw = int.from_bytes(buf[pos:pos + imm_bytes], "little")
            pos += imm_bytes
            imm = _sign_ext(imm_raw, imm_bytes * 8) & _width_mask(op_bits) if rex_w else imm_raw
            res = self._exec_alu("and", self.get_reg(0, op_bits, has_rex), imm, op_bits)
            self.set_reg(0, res, op_bits, has_rex)
            next_rip = instr_va + pos
            text = f"and {_reg_name(0, op_bits, has_rex)}, 0x{imm:x}"
            self._record_op("and")

        elif op in (0x81, 0x83):
            reg_ext, _, dst, pos = self._decode_modrm(buf, pos, instr_va, 0, rex_x, rex_b, op_bits, has_rex)
            sub_op = reg_ext & 7
            if sub_op not in ALU_OPS:
                fail_unknown(f"81/83 /{sub_op}")
            mnem = ALU_OPS[sub_op]
            if op == 0x83:
                if pos + 1 > len(buf):
                    fail_unknown("truncated imm8")
                imm_s = struct.unpack_from("<b", buf, pos)[0]
                pos += 1
                imm = imm_s & _width_mask(op_bits)
            else:
                imm_bytes = 2 if (p66 and not rex_w) else 4
                if pos + imm_bytes > len(buf):
                    fail_unknown("truncated imm32")
                imm_raw = int.from_bytes(buf[pos:pos + imm_bytes], "little")
                pos += imm_bytes
                imm = _sign_ext(imm_raw, imm_bytes * 8) & _width_mask(op_bits) if rex_w else imm_raw
            next_rip = instr_va + pos
            dst = self._finalize_rip_mem(dst, next_rip)
            res = self._exec_alu(mnem, self._read_op(dst), imm, op_bits)
            if mnem != "cmp":
                self._write_op(dst, res)
            text = f"{mnem} {self._op_text(dst)}, 0x{imm:x}"
            self._record_op(mnem)

        elif op in (0x69, 0x6B):
            reg, _, src, pos = self._decode_modrm(buf, pos, instr_va, rex_r, rex_x, rex_b, op_bits, has_rex)
            if op == 0x6B:
                if pos + 1 > len(buf):
                    fail_unknown("truncated imul imm8")
                imm_s = struct.unpack_from("<b", buf, pos)[0]
                pos += 1
            else:
                imm_bytes = 2 if (p66 and not rex_w) else 4
                if pos + imm_bytes > len(buf):
                    fail_unknown("truncated imul imm32")
                imm_s = _sign_ext(int.from_bytes(buf[pos:pos + imm_bytes], "little"), imm_bytes * 8)
                pos += imm_bytes
            next_rip = instr_va + pos
            src = self._finalize_rip_mem(src, next_rip)
            res = self._exec_imul_trunc(self._read_op(src), imm_s, op_bits)
            self.set_reg(reg, res, op_bits, has_rex)
            text = f"imul {_reg_name(reg, op_bits, has_rex)}, {self._op_text(src)}, 0x{imm_s & _width_mask(op_bits):x}"
            self._record_op("imul")

        elif op in (0xC1, 0xD1, 0xD3):
            reg_ext, _, dst, pos = self._decode_modrm(buf, pos, instr_va, 0, rex_x, rex_b, op_bits, has_rex)
            sub_op = reg_ext & 7
            if sub_op not in SHIFT_OPS:
                fail_unknown(f"shift 0x{op:02x} /{sub_op}")
            mnem = SHIFT_OPS[sub_op]
            if op == 0xC1:
                if pos + 1 > len(buf):
                    fail_unknown("truncated shift imm8")
                cnt = buf[pos]
                pos += 1
                cnt_txt = f"0x{cnt:x}"
            elif op == 0xD1:
                cnt = 1
                cnt_txt = "1"
            else:
                cnt = self.get_reg(1, 8, False)  # CL
                cnt_txt = "cl"
            next_rip = instr_va + pos
            dst = self._finalize_rip_mem(dst, next_rip)
            res = self._exec_shift(mnem, self._read_op(dst), cnt, op_bits)
            self._write_op(dst, res)
            text = f"{mnem} {self._op_text(dst)}, {cnt_txt}"
            self._record_op(mnem)

        elif op == 0xF7:
            reg_ext, _, dst, pos = self._decode_modrm(buf, pos, instr_va, 0, rex_x, rex_b, op_bits, has_rex)
            sub_op = reg_ext & 7
            next_rip = instr_va + pos
            dst = self._finalize_rip_mem(dst, next_rip)
            src_val = self._read_op(dst)
            if sub_op == 2:  # NOT (flags unchanged)
                res = (~src_val) & _width_mask(op_bits)
                self._write_op(dst, res)
                text = f"not {self._op_text(dst)}"
                self._record_op("not")
            elif sub_op == 3:  # NEG
                res = self._exec_alu("sub", 0, src_val, op_bits)
                self._set_flag(RF_CF, src_val != 0)
                self._write_op(dst, res)
                text = f"neg {self._op_text(dst)}"
                self._record_op("neg")
            elif sub_op == 4:  # MUL (unsigned full-width into RDX:RAX / EDX:EAX)
                mask = _width_mask(op_bits)
                acc = self.get_reg(0, op_bits, has_rex)
                full = acc * src_val
                lo = full & mask
                hi = (full >> op_bits) & mask
                self.set_reg(0, lo, op_bits, has_rex)
                self.set_reg(2, hi, op_bits, has_rex)
                self._set_flag(RF_CF, hi != 0)
                self._set_flag(RF_OF, hi != 0)
                text = f"mul {self._op_text(dst)}"
                self._record_op("mul")
            else:
                fail_unknown(f"F7 /{sub_op}")

        elif op == 0xEB:
            if pos + 1 > len(buf):
                fail_unknown("truncated jmp rel8")
            rel = struct.unpack_from("<b", buf, pos)[0]
            pos += 1
            next_rip = (instr_va + pos + rel) & U64_MASK
            text = f"jmp 0x{next_rip:x}"
            self._record_op("jmp")

        elif op == 0xE9:
            if pos + 4 > len(buf):
                fail_unknown("truncated jmp rel32")
            rel = struct.unpack_from("<i", buf, pos)[0]
            pos += 4
            next_rip = (instr_va + pos + rel) & U64_MASK
            text = f"jmp 0x{next_rip:x}"
            self._record_op("jmp")

        elif 0x70 <= op <= 0x7F:
            if pos + 1 > len(buf):
                fail_unknown("truncated jcc rel8")
            rel = struct.unpack_from("<b", buf, pos)[0]
            pos += 1
            cc = op & 0xF
            fallthrough = instr_va + pos
            target = (fallthrough + rel) & U64_MASK
            taken = self._eval_cc(cc)
            next_rip = target if taken else fallthrough
            mnem = f"j{COND_NAMES[cc]}"
            text = f"{mnem} 0x{target:x}"
            note = f"taken={int(taken)}"
            self._record_op(mnem)

        elif op == 0xFF:
            reg_ext, _, dst, pos = self._decode_modrm(buf, pos, instr_va, 0, rex_x, rex_b, 64, True)
            if (reg_ext & 7) != 2:
                fail_unknown(f"FF /{reg_ext & 7}")
            fallthrough = instr_va + pos
            dst = self._finalize_rip_mem(dst, fallthrough)
            target = self._read_op(dst)
            text = f"call {self._op_text(dst)}"
            self._record_op("call")
            self._push64(fallthrough)
            if target in self.pe.thunk_map:
                # Commit instruction fetch bytes first via rip update after dispatch
                self.mem.fetch(instr_va, pos)
                note = self._dispatch_iat_trap(target)
                next_rip = self.rip
            else:
                next_rip = target
                note = f"target=0x{target:x}"

        # ---- 2-byte opcodes (0x0F xx) ----
        elif op == 0x0F:
            if pos >= len(buf):
                fail_unknown("truncated 0F escape")
            op2 = buf[pos]
            pos += 1

            if op2 == 0x1F:
                _, _, _, pos = self._decode_modrm(buf, pos, instr_va, 0, rex_x, rex_b, op_bits, has_rex)
                next_rip = instr_va + pos
                text = "nop"
                self._record_op("nop")

            elif 0x40 <= op2 <= 0x4F:
                cc = op2 & 0xF
                reg, _, src, pos = self._decode_modrm(buf, pos, instr_va, rex_r, rex_x, rex_b, op_bits, has_rex)
                next_rip = instr_va + pos
                src = self._finalize_rip_mem(src, next_rip)
                cond = self._eval_cc(cc)
                if cond:
                    self.set_reg(reg, self._read_op(src), op_bits, has_rex)
                elif op_bits == 32:
                    # x86-64 architectural rule: 32-bit CMOVcc clears upper 32 bits even if not taken
                    self.set_reg(reg, self.get_reg(reg, 32, has_rex), 32, has_rex)
                mnem = f"cmov{COND_NAMES[cc]}"
                text = f"{mnem} {_reg_name(reg, op_bits, has_rex)}, {self._op_text(src)}"
                note = f"cond={int(cond)}"
                self._record_op(mnem)

            elif 0x80 <= op2 <= 0x8F:
                if pos + 4 > len(buf):
                    fail_unknown("truncated jcc rel32")
                rel = struct.unpack_from("<i", buf, pos)[0]
                pos += 4
                cc = op2 & 0xF
                fallthrough = instr_va + pos
                target = (fallthrough + rel) & U64_MASK
                taken = self._eval_cc(cc)
                next_rip = target if taken else fallthrough
                mnem = f"j{COND_NAMES[cc]}"
                text = f"{mnem} 0x{target:x}"
                note = f"taken={int(taken)}"
                self._record_op(mnem)

            elif 0x90 <= op2 <= 0x9F:
                cc = op2 & 0xF
                _, _, dst, pos = self._decode_modrm(buf, pos, instr_va, 0, rex_x, rex_b, 8, has_rex)
                next_rip = instr_va + pos
                dst = self._finalize_rip_mem(dst, next_rip)
                val = 1 if self._eval_cc(cc) else 0
                self._write_op(dst, val)
                mnem = f"set{COND_NAMES[cc]}"
                text = f"{mnem} {self._op_text(dst)}"
                self._record_op(mnem)

            elif op2 == 0xAF:
                reg, _, src, pos = self._decode_modrm(buf, pos, instr_va, rex_r, rex_x, rex_b, op_bits, has_rex)
                next_rip = instr_va + pos
                src = self._finalize_rip_mem(src, next_rip)
                res = self._exec_imul_trunc(self.get_reg(reg, op_bits, has_rex), self._read_op(src), op_bits)
                self.set_reg(reg, res, op_bits, has_rex)
                text = f"imul {_reg_name(reg, op_bits, has_rex)}, {self._op_text(src)}"
                self._record_op("imul")

            elif op2 == 0xB6:
                reg, _, src, pos = self._decode_modrm(
                    buf, pos, instr_va, rex_r, rex_x, rex_b, op_bits, has_rex, mem_bits=8
                )
                next_rip = instr_va + pos
                src = self._finalize_rip_mem(src, next_rip)
                val = self._read_op(src) & 0xFF
                self.set_reg(reg, val, op_bits, has_rex)
                text = f"movzx {_reg_name(reg, op_bits, has_rex)}, {self._op_text(src)}"
                self._record_op("movzx")

            else:
                raise UnsupportedInstructionError(
                    f"Unsupported 2-byte opcode 0x0f 0x{op2:02x} at 0x{instr_va:x}, bytes={buf.hex()}"
                )
        else:
            fail_unknown()

        raw_bytes = buf[:pos]
        self.rip = next_rip
        if record_trace:
            return TraceEvent(
                step=step_idx,
                rip=instr_va,
                raw_bytes=raw_bytes,
                text=text,
                regs_before=regs_before,
                rflags_before=rflags_before,
                note=note,
            )
        return None

    # ------------------------------------------------------------------
    # Execution entry point
    # ------------------------------------------------------------------

    def call_export(
        self,
        func_name: str,
        args: List[int],
        *,
        record_trace: bool = False,
        max_steps: int = 10000,
        reset_heap: bool = True,
        extra_meta: Optional[Dict[str, Any]] = None,
    ) -> EmulationResult:
        if func_name not in self.pe.exports:
            raise HarnessError(f"Export not found: {func_name}")
        entry_va = self.pe.exports[func_name]

        # Fresh deterministic register state & return frame
        self.regs = {name: 0 for name in REG64_NAMES}
        self.rflags = 0x202
        self.opcodes_seen = {}
        self.env.call_log.clear()
        self.env.marker_events.clear()
        if reset_heap:
            self.env.heap_cursor = self.pe.heap_base

        # Seed sentinel values in callee-saved regs so we verify ABI preservation
        saved_init = {
            "rbx": 0x1122334455667788,
            "rbp": 0x2233445566778899,
            "rdi": 0x33445566778899AA,
            "rsi": 0x445566778899AABB,
            "r12": 0x5566778899AABBCC,
            "r13": 0x66778899AABBCCDD,
            "r14": 0x778899AABBCCDDEE,
            "r15": 0x8899AABBCCDDEEFF,
        }
        for k, v in saved_init.items():
            self.regs[k] = v

        # Microsoft x64 ABI stack frame: initial_rsp holds RET_SENTINEL_BASE
        rsp_start = self.pe.initial_rsp
        self.regs["rsp"] = rsp_start
        self.mem.write_u64(rsp_start, self.pe.ret_sentinel)

        # Pass up to 4 register args + stack args (>=5th at [rsp+0x28+...])
        arg_regs = ("rcx", "rdx", "r8", "r9")
        for idx, val in enumerate(args):
            if idx < 4:
                self.regs[arg_regs[idx]] = val & U64_MASK
            else:
                slot = (rsp_start + 0x28 + (idx - 4) * 8) & U64_MASK
                self.mem.write_u64(slot, val & U64_MASK)

        self.rip = entry_va
        events: List[TraceEvent] = []
        steps = 0
        while self.rip != self.pe.ret_sentinel:
            if steps >= max_steps:
                raise EmulationLimitError(
                    f"Exceeded {max_steps} steps in {func_name} (last RIP=0x{self.rip:x})"
                )
            ev = self.step(steps, record_trace=record_trace)
            if ev is not None:
                events.append(ev)
            steps += 1

        callee_ok = all(self.regs[k] == v for k, v in saved_init.items()) and (
            self.regs["rsp"] == rsp_start + 8
        )
        meta: Dict[str, Any] = {
            "schema": "re_lab.win_x64_emu_trace.v1",
            "dll": str(self.pe.path.name),
            "original_base": f"0x{self.pe.original_base:x}",
            "loaded_base": f"0x{self.pe.loaded_base:x}",
            "reloc_delta": f"{self.pe.reloc_delta:+#x}",
            "relocs_applied": self.pe.relocs_applied,
            "function": func_name,
            "entry_va": f"0x{entry_va:x}",
            "exit_va": f"0x{self.rip:x}",
            "args_hex": [f"0x{a & U64_MASK:x}" for a in args],
            "rax_hex": f"0x{self.regs['rax']:x}",
            "steps": steps,
            "callee_saved_ok": callee_ok,
            "null_page_mapped": self.mem.find_region(0, 1) is not None,
            "api_calls": list(self.env.call_log),
            "marker_events": list(self.env.marker_events),
        }
        if extra_meta:
            meta.update(extra_meta)

        return EmulationResult(
            function=func_name,
            entry_va=entry_va,
            exit_va=self.rip,
            rax=self.regs["rax"],
            steps=steps,
            final_regs=dict(self.regs),
            final_rflags=self.rflags,
            callee_saved_ok=callee_ok,
            opcodes_seen=dict(sorted(self.opcodes_seen.items())),
            api_calls=list(self.env.call_log),
            marker_events=list(self.env.marker_events),
            trace_events=events,
            meta=meta,
        )


def _parse_int(s: str) -> int:
    return int(s, 0)


def _run_preset(
    dll_path: Path,
    base: int,
    func_name: str,
    *,
    write_trace: Optional[Path] = None,
    as_json: bool = False,
) -> EmulationResult:
    pe = load_pe64_image(dll_path, target_base=base)
    env = Win32MockEnv()
    emu = MiniX64Emulator(pe, env)
    extra_meta: Dict[str, Any] = {}

    if func_name == "fn04_mix_disk_params":
        args = [511033999360, 497145589760, 0x12345678]
        extra_meta["inputs_desc"] = "total=511033999360, free=497145589760, fs_id=0x12345678"
    elif func_name == "fn02_hash_hwid_param":
        payload = b"TEST-HWID-1234"
        ptr = env.heap_alloc(pe.mem, len(payload) + 1, zero=True)
        pe.mem.write(ptr, payload)
        args = [ptr, len(payload)]
        extra_meta["inputs_desc"] = 'hwid="TEST-HWID-1234", len=14'
        extra_meta["hwid_ptr"] = f"0x{ptr:x}"
    elif func_name == "fn07_fold_hwid_and_disk":
        payload = b"TEST-HWID-1234\x00"
        ptr = env.heap_alloc(pe.mem, len(payload), zero=True)
        pe.mem.write(ptr, payload)
        out_crc_ptr = env.heap_alloc(pe.mem, 8, zero=True)
        out_fold_ptr = env.heap_alloc(pe.mem, 8, zero=True)
        args = [ptr, 511033999360, out_crc_ptr, out_fold_ptr]
        extra_meta["inputs_desc"] = 'hwid="TEST-HWID-1234", total=511033999360'
        res = emu.call_export(
            func_name,
            args,
            record_trace=True,
            reset_heap=False,
            extra_meta=extra_meta,
        )
        crc_val = struct.unpack("<I", pe.mem.read(out_crc_ptr, 4))[0]
        folded_val = pe.mem.read_u64(out_fold_ptr)
        res.meta["out_crc_hex"] = f"0x{crc_val:08x}"
        res.meta["out_folded_hex"] = f"0x{folded_val:016x}"
        if write_trace is not None:
            write_trace.parent.mkdir(parents=True, exist_ok=True)
            write_trace.write_text(res.format_trace(), encoding="utf-8")
        if as_json:
            print(json.dumps({**res.meta, "opcodes_seen": res.opcodes_seen}, indent=2))
        return res
    else:
        raise HarnessError(f"No preset for function: {func_name}")

    res = emu.call_export(
        func_name,
        args,
        record_trace=True,
        reset_heap=False,
        extra_meta=extra_meta,
    )
    if write_trace is not None:
        write_trace.parent.mkdir(parents=True, exist_ok=True)
        write_trace.write_text(res.format_trace(), encoding="utf-8")
    if as_json:
        print(json.dumps({**res.meta, "opcodes_seen": res.opcodes_seen}, indent=2))
    return res


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Pure-Python x64 emulator over win_pe_emu_harness")
    p.add_argument("--dll", type=Path, required=True, help="Path to unprotected PE32+ DLL")
    p.add_argument("--base", type=_parse_int, default=0x200000000, help="Relocated ImageBase (default 0x200000000)")
    p.add_argument("--func", type=str, required=True, help="Exported function name")
    p.add_argument("--preset", action="store_true", help="Use deterministic built-in inputs for fn04/fn02/fn07")
    p.add_argument("--args", type=str, default="", help="Comma-separated integer arguments (rcx,rdx,r8,r9,...)")
    p.add_argument("--arg0-str", type=str, default=None, help="Copy ASCII/UTF-8 string to heap and pass pointer as RCX")
    p.add_argument("--write-trace", type=Path, default=None, help="Write hackyboiz r:/i: trace file")
    p.add_argument("--json", action="store_true", help="Print JSON summary")
    p.add_argument("--max-steps", type=int, default=10000, help="Safety instruction limit")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        if args.preset:
            res = _run_preset(
                args.dll,
                args.base,
                args.func,
                write_trace=args.write_trace,
                as_json=args.json,
            )
        else:
            pe = load_pe64_image(args.dll, target_base=args.base)
            env = Win32MockEnv()
            emu = MiniX64Emulator(pe, env)
            call_args: List[int] = []
            if args.arg0_str is not None:
                data = args.arg0_str.encode("utf-8")
                ptr = env.heap_alloc(pe.mem, len(data) + 1, zero=True)
                pe.mem.write(ptr, data)
                call_args.append(ptr)
            if args.args.strip():
                for tok in args.args.split(","):
                    call_args.append(_parse_int(tok.strip()))
            res = emu.call_export(
                args.func,
                call_args,
                record_trace=args.write_trace is not None,
                max_steps=args.max_steps,
                reset_heap=False,
            )
            if args.write_trace is not None:
                args.write_trace.parent.mkdir(parents=True, exist_ok=True)
                args.write_trace.write_text(res.format_trace(), encoding="utf-8")
            if args.json:
                print(json.dumps({**res.meta, "opcodes_seen": res.opcodes_seen}, indent=2))
        if not args.json:
            print(f"=== mini_x64_emu: {res.function} ===")
            print(f"DLL         : {res.meta['dll']} ({res.meta['original_base']} -> {res.meta['loaded_base']}, {res.meta['relocs_applied']} DIR64)")
            print(f"Entry/Exit  : 0x{res.entry_va:x} -> 0x{res.exit_va:x}")
            print(f"Steps       : {res.steps}")
            print(f"RAX         : 0x{res.rax:x} ({res.rax})")
            print(f"CalleeSaved : {'OK' if res.callee_saved_ok else 'MISMATCH'}")
            if "out_crc_hex" in res.meta:
                print(f"Out CRC/Fold: {res.meta['out_crc_hex']} / {res.meta['out_folded_hex']}")
            if res.api_calls:
                print(f"API calls   : {', '.join(res.api_calls)}")
            if res.marker_events:
                print(f"Markers     : {', '.join(res.marker_events)}")
            if args.write_trace is not None:
                print(f"Trace       : {args.write_trace} ({len(res.trace_events)} insns)")
        return 0
    except HarnessError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
