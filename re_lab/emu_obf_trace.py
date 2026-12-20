#!/usr/bin/env python3
"""Pure Python 3 stdlib x86-64 emulator & T'/T tracer for re_lab/obf_bench.dll.

Imports win_pe_emu_harness.py and subclasses mini_x64_emu.MiniX64Emulator
(without modifying either file!) to add the extra x86-64 encodings emitted by
MinGW-w64 GCC -O1 for clean/mba/cff functions:
  - 0x03 add r, r/m       - 0x0B or  r, r/m       - 0x19 sbb r/m, r
  - 0x23 and r, r/m       - 0x2B sub r, r/m       - 0x63 movsxd r64, r/m32
  - 0xC7 /0 mov r/m, imm  - 0xE8 call rel32       - 0xFF /4 jmp r/m64

Tracks exact dynamic T'/T metrics: executed instructions, unique VAs,
memory reads/writes, stack depth, helper calls (mba_xor32), CFF dispatcher
iterations, runtime jump-table targets, and decoded CFF state sequences.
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

from mini_x64_emu import (  # noqa: E402
    EmulationLimitError,
    EmulationResult,
    MiniX64Emulator,
    REG64_NAMES,
    RF_CF,
    RF_OF,
    TraceEvent,
    U64_MASK,
    UnsupportedInstructionError,
    _reg_name,
    _sign_ext,
    _width_mask,
)
from win_pe_emu_harness import (  # noqa: E402
    HarnessError,
    LoadedPE64,
    VirtualMemoryMap,
    Win32MockEnv,
    load_pe64_image,
)

# Max raw trace bytes before writing a compact summary trace instead of every r:/i: step
COMPACT_THRESHOLD_BYTES = 500_000

STATE_NAMES_BITWISE = {
    0: "ST_ENTRY",
    1: "ST_CHK_F1",
    2: "ST_AND",
    3: "ST_OR",
    4: "ST_XOR",
    5: "ST_BOGUS_A",
    6: "ST_BOGUS_B",
    7: "ST_EXIT",
}
STATE_NAMES_MIX = {
    0: "ST_USED",
    1: "ST_SPLIT",
    2: "ST_POLY",
    3: "ST_MOD",
    4: "ST_MIX",
    5: "ST_BSWAP",
    6: "ST_FINAL",
    7: "ST_BOGUS_1",
    8: "ST_BOGUS_2",
    9: "ST_DONE",
}


class CountingMemoryProxy:
    """Thin proxy over VirtualMemoryMap counting runtime data reads/writes."""

    def __init__(self, inner: VirtualMemoryMap) -> None:
        self._inner = inner
        self.read_ops: int = 0
        self.read_bytes: int = 0
        self.write_ops: int = 0
        self.write_bytes: int = 0
        self.jt_reads: List[Tuple[int, int]] = []  # (addr, s32_disp)
        self.active_jt_bases: Dict[int, int] = {}  # relocated_base -> entry_count

    def reset_counters(self) -> None:
        self.read_ops = 0
        self.read_bytes = 0
        self.write_ops = 0
        self.write_bytes = 0
        self.jt_reads.clear()

    @property
    def regions(self):
        return self._inner.regions

    def find_region(self, va: int, size: int = 1):
        return self._inner.find_region(va, size)

    def fetch(self, va: int, size: int) -> bytes:
        return self._inner.fetch(va, size)

    def read_raw(self, va: int, size: int) -> bytes:
        return self._inner.read_raw(va, size)

    def write_raw(self, va: int, payload: bytes) -> None:
        self._inner.write_raw(va, payload)

    def read_cstr(self, va: int, max_len: int = 4096) -> str:
        return self._inner.read_cstr(va, max_len)

    def read(self, va: int, size: int) -> bytes:
        data = self._inner.read(va, size)
        self.read_ops += 1
        self.read_bytes += size
        if size == 4:
            for jt_base, cnt in self.active_jt_bases.items():
                if jt_base <= va < jt_base + cnt * 4 and (va - jt_base) % 4 == 0:
                    disp = struct.unpack("<i", data)[0]
                    self.jt_reads.append((va, disp))
                    break
        return data

    def write(self, va: int, payload: bytes) -> None:
        self._inner.write(va, payload)
        self.write_ops += 1
        self.write_bytes += len(payload)

    def read_u64(self, va: int) -> int:
        return struct.unpack("<Q", self.read(va, 8))[0]

    def write_u32(self, va: int, value: int) -> None:
        self.write(va, struct.pack("<I", value & 0xFFFFFFFF))

    def write_u64(self, va: int, value: int) -> None:
        self.write(va, struct.pack("<Q", value & 0xFFFFFFFFFFFFFFFF))


@dataclass
class ObfMetrics:
    function: str
    args: List[int]
    entry_va: int
    exit_va: int
    rax: int
    steps: int
    unique_addrs: int
    read_ops: int
    read_bytes: int
    write_ops: int
    write_bytes: int
    max_stack_depth: int
    helper_calls: int
    callee_saved_ok: bool
    cff_state_seq: List[int] = field(default_factory=list)
    cff_state_names: List[str] = field(default_factory=list)
    jt_base_va: Optional[str] = None
    jt_dispatches: List[Dict[str, Any]] = field(default_factory=list)
    indirect_jmps: int = 0
    opcodes_seen: Dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "function": self.function,
            "args_hex": [f"0x{a & U64_MASK:x}" for a in self.args],
            "entry_va": f"0x{self.entry_va:x}",
            "exit_va": f"0x{self.exit_va:x}",
            "rax_hex": f"0x{self.rax:x}",
            "rax_u32": self.rax & 0xFFFFFFFF,
            "steps": self.steps,
            "unique_addrs": self.unique_addrs,
            "read_ops": self.read_ops,
            "read_bytes": self.read_bytes,
            "write_ops": self.write_ops,
            "write_bytes": self.write_bytes,
            "max_stack_depth": self.max_stack_depth,
            "helper_calls": self.helper_calls,
            "callee_saved_ok": self.callee_saved_ok,
            "cff_dispatcher_iters": len(self.cff_state_seq),
            "cff_state_seq": self.cff_state_seq,
            "cff_state_names": self.cff_state_names,
            "jt_base_va": self.jt_base_va,
            "jt_dispatch_count": len(self.jt_dispatches),
            "jt_dispatches": self.jt_dispatches,
            "indirect_jmps": self.indirect_jmps,
            "opcodes_seen": self.opcodes_seen,
        }


class ObfBenchEmulator(MiniX64Emulator):
    """Subclass of MiniX64Emulator supporting obf_bench.dll GCC -O1 encodings."""

    # Known .rdata jump-table RVAs in obf_bench.dll (relocated dynamically via loaded_base)
    JT_SPECS_RVA: Dict[str, Tuple[int, int, Dict[int, str]]] = {
        "cff_bitwise": (0x5050, 7, STATE_NAMES_BITWISE),
        "cff_mix": (0x506C, 9, STATE_NAMES_MIX),
    }

    def __init__(self, pe: LoadedPE64, env: Optional[Win32MockEnv] = None) -> None:
        super().__init__(pe, env)
        self.counting_mem = CountingMemoryProxy(pe.mem)
        self.mem = self.counting_mem  # type: ignore[assignment]
        self._last_indirect_jmp: Optional[int] = None
        self._helper_calls: int = 0
        self._indirect_jmps: int = 0
        self._jt_dispatches: List[Dict[str, Any]] = []
        self._pending_jt_read: Optional[Tuple[int, int, int, int]] = None  # (jt_base, idx, disp, target)
        self._awaiting_state_ret_va: Optional[int] = None
        self._cff_state_seq: List[int] = []

    def _exec_sbb(self, lhs: int, rhs: int, bits: int) -> int:
        mask = _width_mask(bits)
        cf_in = self._get_flag(RF_CF)
        a = lhs & mask
        b = rhs & mask
        res = (a - b - cf_in) & mask
        signed_full = _sign_ext(a, bits) - _sign_ext(b, bits) - cf_in
        self._set_flag(RF_CF, a < (b + cf_in))
        self._set_flag(RF_OF, _sign_ext(res, bits) != signed_full)
        self._set_szp(res, bits)
        return res

    def step(self, step_idx: int, record_trace: bool) -> Optional[TraceEvent]:
        instr_va = self.rip
        buf = self._fetch_window(instr_va)
        regs_before = dict(self.regs) if record_trace else {}
        rflags_before = self.rflags if record_trace else 0

        pos = 0
        p66 = False
        has_rex = False
        rex_w = rex_r = rex_x = rex_b = 0

        while pos < len(buf):
            b = buf[pos]
            if b == 0x66:
                p66 = True
                pos += 1
            elif b == 0x2E:
                pos += 1
            else:
                break

        if pos < len(buf) and 0x40 <= buf[pos] <= 0x4F:
            rex = buf[pos]
            has_rex = True
            rex_w = (rex >> 3) & 1
            rex_r = (rex >> 2) & 1
            rex_x = (rex >> 1) & 1
            rex_b = rex & 1
            pos += 1

        if pos >= len(buf):
            return super().step(step_idx, record_trace)

        op = buf[pos]
        pos += 1
        op_bits = 64 if rex_w else (16 if p66 else 32)
        note = ""
        text = ""
        next_rip = instr_va

        # Handle the 9 extra GCC -O1 encodings cleanly; delegate everything else
        if op in (0x03, 0x0B, 0x23, 0x2B):
            alu_map = {0x03: "add", 0x0B: "or", 0x23: "and", 0x2B: "sub"}
            mnem = alu_map[op]
            reg, _, src, pos = self._decode_modrm(buf, pos, instr_va, rex_r, rex_x, rex_b, op_bits, has_rex)
            next_rip = instr_va + pos
            src = self._finalize_rip_mem(src, next_rip)
            res = self._exec_alu(mnem, self.get_reg(reg, op_bits, has_rex), self._read_op(src), op_bits)
            self.set_reg(reg, res, op_bits, has_rex)
            text = f"{mnem} {_reg_name(reg, op_bits, has_rex)}, {self._op_text(src)}"
            self._record_op(mnem)

        elif op == 0x19:
            reg, _, dst, pos = self._decode_modrm(buf, pos, instr_va, rex_r, rex_x, rex_b, op_bits, has_rex)
            next_rip = instr_va + pos
            dst = self._finalize_rip_mem(dst, next_rip)
            res = self._exec_sbb(self._read_op(dst), self.get_reg(reg, op_bits, has_rex), op_bits)
            self._write_op(dst, res)
            text = f"sbb {self._op_text(dst)}, {_reg_name(reg, op_bits, has_rex)}"
            self._record_op("sbb")

        elif op == 0x63:
            # movsxd reg, r/m32 (sign-extend 32-bit source to op_bits)
            reg, _, src, pos = self._decode_modrm(
                buf, pos, instr_va, rex_r, rex_x, rex_b, op_bits, has_rex, mem_bits=32
            )
            next_rip = instr_va + pos
            src = self._finalize_rip_mem(src, next_rip)
            raw32 = self._read_op(src)
            sext = _sign_ext(raw32, 32) & _width_mask(op_bits)
            self.set_reg(reg, sext, op_bits, has_rex)
            text = f"movsxd {_reg_name(reg, op_bits, has_rex)}, {self._op_text(src)}"
            self._record_op("movsxd")
            # Detect jump-table displacement load if it came from an active JT base
            if self.counting_mem.jt_reads:
                jt_addr, disp = self.counting_mem.jt_reads.pop()
                for jt_base, _ in self.counting_mem.active_jt_bases.items():
                    if jt_base <= jt_addr:
                        idx = (jt_addr - jt_base) // 4
                        target = (jt_base + disp) & U64_MASK
                        self._pending_jt_read = (jt_base, idx, disp, target)
                        note = f"jt_idx={idx} jt_target=0x{target:x}"
                        break

        elif op == 0xC7:
            reg_ext, _, dst, pos = self._decode_modrm(buf, pos, instr_va, 0, rex_x, rex_b, op_bits, has_rex)
            if (reg_ext & 7) != 0:
                raise UnsupportedInstructionError(
                    f"Unsupported C7 /{reg_ext & 7} at 0x{instr_va:x}, bytes={buf.hex()}"
                )
            imm_bytes = 2 if (p66 and not rex_w) else 4
            if pos + imm_bytes > len(buf):
                raise UnsupportedInstructionError(f"Truncated C7 imm at 0x{instr_va:x}")
            imm_raw = int.from_bytes(buf[pos:pos + imm_bytes], "little")
            pos += imm_bytes
            imm = _sign_ext(imm_raw, imm_bytes * 8) & _width_mask(op_bits) if rex_w else imm_raw
            next_rip = instr_va + pos
            dst = self._finalize_rip_mem(dst, next_rip)
            self._write_op(dst, imm)
            text = f"mov {self._op_text(dst)}, 0x{imm:x}"
            self._record_op("mov")

        elif op == 0xE8:
            if pos + 4 > len(buf):
                raise UnsupportedInstructionError(f"Truncated call rel32 at 0x{instr_va:x}")
            rel = struct.unpack_from("<i", buf, pos)[0]
            pos += 4
            fallthrough = instr_va + pos
            target = (fallthrough + rel) & U64_MASK
            self._push64(fallthrough)
            next_rip = target
            text = f"call 0x{target:x}"
            note = f"target=0x{target:x}"
            self._record_op("call")
            self._helper_calls += 1
            if self._pending_dispatcher_check:
                self._awaiting_state_ret_va = fallthrough

        elif op == 0xFF:
            reg_ext, _, dst, pos = self._decode_modrm(buf, pos, instr_va, 0, rex_x, rex_b, 64, True)
            sub = reg_ext & 7
            if sub == 4:
                fallthrough = instr_va + pos
                dst = self._finalize_rip_mem(dst, fallthrough)
                target = self._read_op(dst)
                next_rip = target
                text = f"jmp {self._op_text(dst)}"
                self._record_op("jmp")
                self._indirect_jmps += 1
                self._last_indirect_jmp = target
                if self._pending_jt_read is not None:
                    jt_base, idx, disp, exp_target = self._pending_jt_read
                    self._pending_jt_read = None
                    self._jt_dispatches.append({
                        "jmp_va": f"0x{instr_va:x}",
                        "jt_base": f"0x{jt_base:x}",
                        "state_idx": idx,
                        "disp": disp,
                        "target_va": f"0x{target:x}",
                        "target_matches_disp": (target == exp_target),
                    })
                    note = f"indirect_jt=0x{jt_base:x}[{idx}]->0x{target:x}"
                else:
                    note = f"indirect_target=0x{target:x}"
            else:
                return super().step(step_idx, record_trace)
        else:
            return super().step(step_idx, record_trace)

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

    def run_obf(
        self,
        func_name: str,
        args: List[int],
        *,
        record_trace: bool = False,
        max_steps: int = 50000,
    ) -> Tuple[ObfMetrics, EmulationResult]:
        if func_name not in self.pe.exports:
            raise HarnessError(f"Export not found: {func_name}")
        entry_va = self.pe.exports[func_name]

        # Register relocated jump-table base for this function if applicable
        self.counting_mem.active_jt_bases.clear()
        jt_base_va_str: Optional[str] = None
        state_name_map: Dict[int, str] = {}
        # Dispatcher calls mba_xor32 to decode state_enc right before cmp eax, N
        # Identify dispatcher call site dynamically from function's JT spec
        jt_spec = self.JT_SPECS_RVA.get(func_name)
        if jt_spec is not None:
            jt_rva, jt_cnt, state_name_map = jt_spec
            jt_base = self.pe.loaded_base + jt_rva
            self.counting_mem.active_jt_bases[jt_base] = jt_cnt
            jt_base_va_str = f"0x{jt_base:x}"

        # Reset register state & MS x64 ABI stack frame
        self.regs = {name: 0 for name in REG64_NAMES}
        self.rflags = 0x202
        self.opcodes_seen = {}
        self._helper_calls = 0
        self._indirect_jmps = 0
        self._jt_dispatches = []
        self._pending_jt_read = None
        self._awaiting_state_ret_va = None
        self._cff_state_seq = []
        self._pending_dispatcher_check = jt_spec is not None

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

        rsp_start = self.pe.initial_rsp
        self.regs["rsp"] = rsp_start
        self.pe.mem.write_u64(rsp_start, self.pe.ret_sentinel)

        arg_regs = ("rcx", "rdx", "r8", "r9")
        for idx, val in enumerate(args):
            if idx < 4:
                self.regs[arg_regs[idx]] = val & U64_MASK
            else:
                slot = (rsp_start + 0x28 + (idx - 4) * 8) & U64_MASK
                self.pe.mem.write_u64(slot, val & U64_MASK)

        # Reset counters strictly after ABI frame setup
        self.counting_mem.reset_counters()
        self.rip = entry_va
        unique_addrs: set[int] = set()
        min_rsp = rsp_start
        events: List[TraceEvent] = []
        steps = 0

        # Track whether we are inside a CFF dispatcher state-decode call:
        # In both cff_bitwise and cff_mix, the key (0x5a / 0x3c) is passed in EDX
        # to mba_xor32; any other call passes general 32-bit operands.
        # Even more general: record decoded state_id whenever returning from a call
        # whose immediate next instruction is `cmp eax, imm8` (`83 f8 ..`).
        while self.rip != self.pe.ret_sentinel:
            if steps >= max_steps:
                raise EmulationLimitError(
                    f"Exceeded {max_steps} steps in {func_name} (last RIP=0x{self.rip:x})"
                )
            unique_addrs.add(self.rip)
            if self._awaiting_state_ret_va is not None and self.rip == self._awaiting_state_ret_va:
                self._awaiting_state_ret_va = None
                peek = self.mem.fetch(self.rip, 2)
                if peek == b"\x83\xf8":
                    self._cff_state_seq.append(self.regs["rax"] & 0xFFFFFFFF)
            ev = self.step(steps, record_trace=record_trace)
            if self.regs["rsp"] < min_rsp:
                min_rsp = self.regs["rsp"]
            if ev is not None:
                events.append(ev)
            steps += 1

        callee_ok = all(self.regs[k] == v for k, v in saved_init.items()) and (
            self.regs["rsp"] == rsp_start + 8
        )
        state_names = [state_name_map.get(s, f"ST_{s}") for s in self._cff_state_seq]
        metrics = ObfMetrics(
            function=func_name,
            args=list(args),
            entry_va=entry_va,
            exit_va=self.rip,
            rax=self.regs["rax"],
            steps=steps,
            unique_addrs=len(unique_addrs),
            read_ops=self.counting_mem.read_ops,
            read_bytes=self.counting_mem.read_bytes,
            write_ops=self.counting_mem.write_ops,
            write_bytes=self.counting_mem.write_bytes,
            max_stack_depth=rsp_start - min_rsp,
            helper_calls=self._helper_calls,
            callee_saved_ok=callee_ok,
            cff_state_seq=list(self._cff_state_seq),
            cff_state_names=state_names,
            jt_base_va=jt_base_va_str,
            jt_dispatches=list(self._jt_dispatches),
            indirect_jmps=self._indirect_jmps,
            opcodes_seen=dict(sorted(self.opcodes_seen.items())),
        )
        meta: Dict[str, Any] = {
            "schema": "re_lab.obf_bench_emu_trace.v1",
            "dll": str(self.pe.path.name),
            "original_base": f"0x{self.pe.original_base:x}",
            "loaded_base": f"0x{self.pe.loaded_base:x}",
            "reloc_delta": f"{self.pe.reloc_delta:+#x}",
            "relocs_applied": self.pe.relocs_applied,
            "null_page_mapped": self.pe.mem.find_region(0, 1) is not None,
            **metrics.to_dict(),
        }
        emu_res = EmulationResult(
            function=func_name,
            entry_va=entry_va,
            exit_va=self.rip,
            rax=self.regs["rax"],
            steps=steps,
            final_regs=dict(self.regs),
            final_rflags=self.rflags,
            callee_saved_ok=callee_ok,
            opcodes_seen=metrics.opcodes_seen,
            api_calls=[],
            marker_events=[],
            trace_events=events,
            meta=meta,
        )
        return metrics, emu_res


def _write_trace_or_compact(path: Path, emu_res: EmulationResult) -> Tuple[int, bool]:
    path.parent.mkdir(parents=True, exist_ok=True)
    full_text = emu_res.format_trace()
    full_bytes = full_text.encode("utf-8")
    if len(full_bytes) <= COMPACT_THRESHOLD_BYTES:
        path.write_bytes(full_bytes)
        return len(full_bytes), False

    # Compact representation keeping head (30), tail (30), and all JT/call events
    lines = [
        "# re_lab emu_obf_trace COMPACT summary (full trace > 500 KB)",
        "# META_JSON: " + json.dumps({**emu_res.meta, "compact": True, "full_bytes": len(full_bytes)}, separators=(",", ":")),
    ]
    evs = emu_res.trace_events
    n = len(evs)
    keep_idx: set[int] = set(range(min(30, n))) | set(range(max(0, n - 30), n))
    for i, ev in enumerate(evs):
        if "indirect_jt=" in ev.note or "jt_idx=" in ev.note or ev.text.startswith("call "):
            keep_idx.add(i)
    prev = -1
    for i in sorted(keep_idx):
        if prev >= 0 and i > prev + 1:
            lines.append(f"# ... ({i - prev - 1} steps omitted) ...")
        r_line, i_line = evs[i].format_pair()
        lines.append(r_line)
        lines.append(i_line)
        prev = i
    final_parts = [f"{name}=0x{emu_res.final_regs[name]:x}" for name in REG64_NAMES]
    final_parts.append(f"rip=0x{emu_res.exit_va:x}")
    final_parts.append(f"rflags=0x{emu_res.final_rflags:08x}")
    lines.append("r:" + " ".join(final_parts))
    compact_bytes = ("\n".join(lines) + "\n").encode("utf-8")
    path.write_bytes(compact_bytes)
    return len(compact_bytes), True


BENCH_SUITE = [
    ("obf_clean_bitwise_f0.trace", "clean_bitwise", [0xF0F0AA55, 0x0FF055AA, 0], True),
    ("obf_clean_bitwise_f1.trace", "clean_bitwise", [0xF0F0AA55, 0x0FF055AA, 1], True),
    ("obf_clean_bitwise_f2.trace", "clean_bitwise", [0xF0F0AA55, 0x0FF055AA, 2], True),
    ("obf_mba_bitwise_f0.trace", "mba_bitwise", [0xF0F0AA55, 0x0FF055AA, 0], True),
    ("obf_mba_bitwise_f1.trace", "mba_bitwise", [0xF0F0AA55, 0x0FF055AA, 1], False),
    ("obf_mba_bitwise_f2.trace", "mba_bitwise", [0xF0F0AA55, 0x0FF055AA, 2], False),
    ("obf_cff_bitwise_f0.trace", "cff_bitwise", [0xF0F0AA55, 0x0FF055AA, 0], True),
    ("obf_cff_bitwise_f1.trace", "cff_bitwise", [0xF0F0AA55, 0x0FF055AA, 1], False),
    ("obf_cff_bitwise_f2.trace", "cff_bitwise", [0xF0F0AA55, 0x0FF055AA, 2], False),
    ("obf_clean_mix.trace", "clean_mix", [511033999360, 497145589760, 0x12345678], True),
    ("obf_mba_mix.trace", "mba_mix", [511033999360, 497145589760, 0x12345678], True),
    ("obf_cff_mix.trace", "cff_mix", [511033999360, 497145589760, 0x12345678], True),
]


def _parse_int(s: str) -> int:
    return int(s, 0)


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(description="Emulate obf_bench.dll and measure T'/T expansion")
    p.add_argument("--dll", type=Path, default=_THIS_DIR / "obf_bench.dll")
    p.add_argument("--base", type=_parse_int, default=0x200000000)
    p.add_argument("--suite", action="store_true", help="Run all 12 benchmark cases & emit 8 obf_*.trace files")
    p.add_argument("--trace-dir", type=Path, default=_THIS_DIR / "traces")
    p.add_argument("--func", type=str, default=None)
    p.add_argument("--args", type=str, default="")
    p.add_argument("--write-trace", type=Path, default=None)
    p.add_argument("--json", action="store_true")
    args = p.parse_args(argv)

    try:
        pe = load_pe64_image(args.dll, target_base=args.base)
        emu = ObfBenchEmulator(pe)

        if args.suite:
            rows: List[Dict[str, Any]] = []
            baselines: Dict[str, int] = {}
            for trace_name, fn, fn_args, emit in BENCH_SUITE:
                metrics, res = emu.run_obf(fn, fn_args, record_trace=emit)
                row = metrics.to_dict()
                if fn.startswith("clean_"):
                    key = f"{fn}:{fn_args[2]}" if "bitwise" in fn else fn
                    baselines[key] = metrics.steps
                    t_base = metrics.steps
                else:
                    base_fn = fn.replace("mba_", "clean_").replace("cff_", "clean_")
                    key = f"{base_fn}:{fn_args[2]}" if "bitwise" in fn else base_fn
                    t_base = baselines[key]
                row["t_ratio"] = round(metrics.steps / t_base, 2)
                if emit:
                    out_path = args.trace_dir / trace_name
                    written_bytes, compact = _write_trace_or_compact(out_path, res)
                    row["trace_file"] = trace_name
                    row["trace_bytes"] = written_bytes
                    row["trace_compact"] = compact
                rows.append(row)

            if args.json:
                print(json.dumps({"dll": str(args.dll), "base": f"0x{args.base:x}", "results": rows}, indent=2))
            else:
                print(f"=== obf_bench.dll Emulation Suite (base=0x{args.base:x}, {pe.relocs_applied} DIR64) ===")
                print(f"{'Function':15s} {'Arg2/Mode':10s} {'RAX':12s} {'T_steps':>7s} {'T/T0':>7s} {'Uniq':>5s} {'R/W ops':>11s} {'Stack':>6s} {'Calls':>5s} {'CFF it':>6s} {'States'}")
                for r in rows:
                    mode = str(int(r["args_hex"][2], 16)) if "bitwise" in r["function"] else "mix"
                    rw = f"{r['read_ops']}/{r['write_ops']}"
                    st = "->".join(str(s) for s in r["cff_state_seq"]) if r["cff_state_seq"] else "-"
                    print(
                        f"{r['function']:15s} {mode:10s} {r['rax_hex']:12s} {r['steps']:7d} "
                        f"{r['t_ratio']:6.2f}x {r['unique_addrs']:5d} {rw:>11s} {r['max_stack_depth']:5d}B "
                        f"{r['helper_calls']:5d} {r['cff_dispatcher_iters']:6d} {st}"
                    )
                    if "trace_file" in r:
                        tag = " [compact]" if r["trace_compact"] else ""
                        print(f"   -> trace: {r['trace_file']} ({r['trace_bytes']} B){tag}")
            return 0

        if not args.func:
            raise HarnessError("Specify --suite or --func")
        call_args = [_parse_int(tok.strip()) for tok in args.args.split(",") if tok.strip()]
        metrics, res = emu.run_obf(args.func, call_args, record_trace=args.write_trace is not None)
        out_dict = metrics.to_dict()
        if args.write_trace is not None:
            wb, compact = _write_trace_or_compact(args.write_trace, res)
            out_dict["trace_bytes"] = wb
            out_dict["trace_compact"] = compact
        if args.json:
            print(json.dumps(out_dict, indent=2))
        else:
            print(f"{metrics.function}: RAX=0x{metrics.rax:x}, steps={metrics.steps}, unique={metrics.unique_addrs}, "
                  f"R/W={metrics.read_ops}/{metrics.write_ops}, stack={metrics.max_stack_depth} B, "
                  f"calls={metrics.helper_calls}, callee_ok={metrics.callee_saved_ok}")
            if metrics.cff_state_seq:
                print(f"  CFF states: {metrics.cff_state_seq} ({metrics.cff_state_names})")
        return 0
    except HarnessError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
