#!/usr/bin/env python3
"""Live Windows x64 SEH (UNW_FLAG_EHANDLER) & RtlVirtualUnwind emulator (Wave 18).

Loads our own harmless re_lab/toy_eh_demo.dll at relocated base 0x200000000
(DIR64 relocations applied, Null-Page unmapped), executes real nested frames
eh_outer -> eh_mid -> eh_inner, catches genuine CPU/memory faults:
  - mode=0: normal return (no exception)
  - mode=1: NULL dereference on unmapped Null-Page -> EXCEPTION_ACCESS_VIOLATION (0xC0000005)
  - mode=2: unsigned div by zero -> EXCEPTION_INT_DIVIDE_BY_ZERO (0xC0000094)
  - eh_unhandled_entry: fault without EHANDLER -> UNHANDLED_EXCEPTION

Performs RtlLookupFunctionEntry + RtlVirtualUnwind strictly from binary PE64
.pdata/.xdata UNWIND_CODEs (UWOP_PUSH_NONVOL, UWOP_ALLOC_SMALL, UWOP_ALLOC_LARGE,
UWOP_SAVE_NONVOL[_FAR]), allocates EXCEPTION_RECORD + CONTEXT + DISPATCHER_CONTEXT
in emulator RAM, invokes the relocated ExceptionHandler LIVE on x86-64, and
resumes execution at the updated CONTEXT.Rip with restored non-volatile regs.

Zero VMProtect disassembly, zero offensive APIs, zero anti-debug tricks, zero pip.
"""

from __future__ import annotations

import argparse
import json
import struct
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

from mini_x64_emu import (  # noqa: E402
    EmulationLimitError,
    MiniX64Emulator,
    REG64_NAMES,
    U64_MASK,
    _sign_ext,
)
from pe_exception_pdata_analyzer import (  # noqa: E402
    UNW_FLAG_CHAININFO,
    UNW_FLAG_EHANDLER,
    UWOP_NAMES,
    analyze_pdata,
)
from win_pe_emu_harness import (  # noqa: E402
    HarnessError,
    LoadedPE64,
    MemoryAccessViolation,
    Win32MockEnv,
    load_pe64_image,
)

EXCEPTION_ACCESS_VIOLATION = 0xC0000005
EXCEPTION_INT_DIVIDE_BY_ZERO = 0xC0000094
EXCEPTION_CONTINUE_EXECUTION = 0
EXCEPTION_CONTINUE_SEARCH = 1

# Exact Windows x64 CONTEXT GPR & RIP offsets
CTX_OFFSETS = {
    "rax": 0x78, "rcx": 0x80, "rdx": 0x88, "rbx": 0x90,
    "rsp": 0x98, "rbp": 0xA0, "rsi": 0xA8, "rdi": 0xB0,
    "r8":  0xB8, "r9":  0xC0, "r10": 0xC8, "r11": 0xD0,
    "r12": 0xD8, "r13": 0xE0, "r14": 0xE8, "r15": 0xF0,
    "rip": 0xF8,
}
EXC_REC_SIZE = 0x98
CTX_SIZE = 0x4D0
DISP_CTX_SIZE = 0x50
REG_BY_OPINFO = REG64_NAMES  # matches AMD64 unwind op_info encoding 0..15


def _pe_sections(data: bytes) -> List[Tuple[int, int, int, int]]:
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    nsec = struct.unpack_from("<H", data, e_lfanew + 6)[0]
    opt_sz = struct.unpack_from("<H", data, e_lfanew + 20)[0]
    sh_off = e_lfanew + 24 + opt_sz
    out = []
    for i in range(nsec):
        vsize, va, rsize, roff = struct.unpack_from("<IIII", data, sh_off + i * 40 + 8)
        out.append((va, vsize, roff, rsize))
    return out


def _rva_to_off(sections: List[Tuple[int, int, int, int]], rva: int) -> int:
    for va, vsize, roff, rsize in sections:
        if va <= rva < va + max(vsize, rsize):
            off = roff + (rva - va)
            if off < roff + rsize:
                return off
    raise HarnessError(f"Unmapped RVA 0x{rva:x}")


def parse_runtime_functions(dll_bytes: bytes) -> List[Dict[str, Any]]:
    """Parses raw PE64 .pdata RUNTIME_FUNCTION table + .xdata UNWIND_INFO."""
    e_lfanew = struct.unpack_from("<I", dll_bytes, 0x3C)[0]
    opt_off = e_lfanew + 24
    dd_off = opt_off + 112
    pdata_rva, pdata_sz = struct.unpack_from("<II", dll_bytes, dd_off + 3 * 8)
    if pdata_rva == 0 or pdata_sz < 12:
        return []
    secs = _pe_sections(dll_bytes)
    poff = _rva_to_off(secs, pdata_rva)
    entries = []
    for i in range(pdata_sz // 12):
        begin_rva, end_rva, unwind_rva = struct.unpack_from("<III", dll_bytes, poff + i * 12)
        if begin_rva == 0 and end_rva == 0:
            break
        if unwind_rva & 1:
            unwind_rva &= ~1
        uoff = _rva_to_off(secs, unwind_rva)
        ver_flags, prolog_sz, count_codes, frame_byte = struct.unpack_from("<BBBB", dll_bytes, uoff)
        ver = ver_flags & 0x7
        flags = ver_flags >> 3
        codes_raw = []
        idx = 0
        while idx < count_codes:
            c_off, op_byte = struct.unpack_from("<BB", dll_bytes, uoff + 4 + idx * 2)
            uwop = op_byte & 0x0F
            op_info = op_byte >> 4
            extra = None
            slots = 1
            if uwop == 1:  # UWOP_ALLOC_LARGE
                if op_info == 0:
                    extra = struct.unpack_from("<H", dll_bytes, uoff + 4 + (idx + 1) * 2)[0] * 8
                    slots = 2
                else:
                    extra = struct.unpack_from("<I", dll_bytes, uoff + 4 + (idx + 1) * 2)[0]
                    slots = 3
            elif uwop == 4:  # UWOP_SAVE_NONVOL
                extra = struct.unpack_from("<H", dll_bytes, uoff + 4 + (idx + 1) * 2)[0] * 8
                slots = 2
            elif uwop == 5:  # UWOP_SAVE_NONVOL_FAR
                extra = struct.unpack_from("<I", dll_bytes, uoff + 4 + (idx + 1) * 2)[0]
                slots = 3
            elif uwop == 8:  # UWOP_SAVE_XMM128
                extra = struct.unpack_from("<H", dll_bytes, uoff + 4 + (idx + 1) * 2)[0] * 16
                slots = 2
            elif uwop == 9:  # UWOP_SAVE_XMM128_FAR
                extra = struct.unpack_from("<I", dll_bytes, uoff + 4 + (idx + 1) * 2)[0]
                slots = 3
            codes_raw.append({
                "code_offset": c_off,
                "uwop": uwop,
                "uwop_name": UWOP_NAMES.get(uwop, f"UWOP_{uwop}"),
                "op_info": op_info,
                "extra": extra,
            })
            idx += slots

        aligned_slots = (count_codes + 1) & ~1
        after_rva = unwind_rva + 4 + aligned_slots * 2
        eh_rva = None
        handler_data_rva = None
        if flags & (UNW_FLAG_EHANDLER | 0x2) and not (flags & UNW_FLAG_CHAININFO):
            after_off = _rva_to_off(secs, after_rva)
            eh_rva = struct.unpack_from("<I", dll_bytes, after_off)[0]
            handler_data_rva = after_rva + 4

        entries.append({
            "index": i,
            "begin_rva": begin_rva,
            "end_rva": end_rva,
            "unwind_rva": unwind_rva,
            "version": ver,
            "flags": flags,
            "has_ehandler": bool(flags & UNW_FLAG_EHANDLER),
            "prolog_size": prolog_sz,
            "count_codes": count_codes,
            "frame_reg": frame_byte & 0x0F,
            "frame_offset": (frame_byte >> 4) * 16,
            "unwind_codes": codes_raw,
            "eh_rva": eh_rva,
            "handler_data_rva": handler_data_rva,
        })
    return entries


def rtl_lookup_function_entry(
    runtime_fns: List[Dict[str, Any]],
    loaded_base: int,
    rip: int,
) -> Optional[Dict[str, Any]]:
    if rip < loaded_base:
        return None
    rva = rip - loaded_base
    for rf in runtime_fns:
        if rf["begin_rva"] <= rva < rf["end_rva"]:
            return rf
    return None


def rtl_virtual_unwind_step(
    pe: LoadedPE64,
    rf: Dict[str, Any],
    regs: Dict[str, int],
    rip: int,
) -> Dict[str, Any]:
    """Unwinds one x64 frame strictly using binary .xdata UNWIND_CODEs."""
    rva_offset = (rip - pe.loaded_base) - rf["begin_rva"]
    restored_regs: Dict[str, str] = {}
    rsp = regs["rsp"]
    frame_base = rsp

    for code in rf["unwind_codes"]:
        if rva_offset < rf["prolog_size"] and code["code_offset"] > rva_offset:
            continue
        uwop = code["uwop"]
        op_info = code["op_info"]
        if uwop == 0:  # UWOP_PUSH_NONVOL
            reg_name = REG_BY_OPINFO[op_info]
            val = pe.mem.read_u64(rsp)
            regs[reg_name] = val
            restored_regs[reg_name] = f"0x{val:x}"
            rsp += 8
        elif uwop == 1:  # UWOP_ALLOC_LARGE
            rsp += int(code["extra"])
        elif uwop == 2:  # UWOP_ALLOC_SMALL
            rsp += op_info * 8 + 8
        elif uwop == 4 or uwop == 5:  # UWOP_SAVE_NONVOL[_FAR]
            reg_name = REG_BY_OPINFO[op_info]
            val = pe.mem.read_u64(frame_base + int(code["extra"]))
            regs[reg_name] = val
            restored_regs[reg_name] = f"0x{val:x}"
        elif uwop == 3:  # UWOP_SET_FPREG
            fp_reg = REG_BY_OPINFO[rf["frame_reg"]]
            rsp = regs[fp_reg] - rf["frame_offset"]

    ret_rip = pe.mem.read_u64(rsp)
    rsp += 8
    regs["rsp"] = rsp
    return {
        "begin_rva": f"0x{rf['begin_rva']:x}",
        "end_rva": f"0x{rf['end_rva']:x}",
        "unwind_rva": f"0x{rf['unwind_rva']:x}",
        "flags": f"0x{rf['flags']:x}",
        "fault_or_call_rip": f"0x{rip:x}",
        "caller_rip": f"0x{ret_rip:x}",
        "caller_rsp": f"0x{rsp:x}",
        "restored_nonvol": restored_regs,
        "_ret_rip": ret_rip,
    }


class SehX64Emulator(MiniX64Emulator):
    """Extends MiniX64Emulator with `F7 /6` unsigned div r/m32 (raising ZeroDivisionError)."""

    def step(self, step_idx: int, record_trace: bool) -> Any:
        instr_va = self.rip
        buf = self._fetch_window(instr_va)
        pos = 0
        rex_w = rex_r = rex_x = rex_b = 0
        has_rex = False
        if len(buf) >= 2 and 0x40 <= buf[0] <= 0x4F:
            rex = buf[0]
            has_rex = True
            rex_w = (rex >> 3) & 1
            rex_r = (rex >> 2) & 1
            rex_x = (rex >> 1) & 1
            rex_b = rex & 1
            pos = 1
        if pos < len(buf) and buf[pos] == 0x03:
            op_bits = 64 if rex_w else 32
            reg_idx, _, src_op, next_pos = self._decode_modrm(
                buf, pos + 1, instr_va, rex_r, rex_x, rex_b, op_bits, has_rex
            )
            next_rip = instr_va + next_pos
            src_op = self._finalize_rip_mem(src_op, next_rip)
            lhs = self.get_reg(reg_idx, op_bits, has_rex)
            rhs = self._read_op(src_op)
            self.mem.fetch(instr_va, next_pos)
            res = self._exec_alu("add", lhs, rhs, op_bits)
            self.regs[REG64_NAMES[reg_idx]] = res if op_bits == 64 else (res & 0xFFFFFFFF)
            self.rip = next_rip
            return None
        if pos == 0 and len(buf) >= 5 and buf[0] == 0xE8:
            rel32 = _sign_ext(struct.unpack_from("<I", buf, 1)[0], 32)
            fallthrough = instr_va + 5
            self.mem.fetch(instr_va, 5)
            self._push64(fallthrough)
            self.rip = (fallthrough + rel32) & U64_MASK
            return None
        if pos == 0 and len(buf) >= 5 and buf[0] == 0x05:
            imm32 = struct.unpack_from("<I", buf, 1)[0]
            self.mem.fetch(instr_va, 5)
            self.regs["rax"] = self._exec_alu("add", self.regs["rax"] & 0xFFFFFFFF, imm32, 32)
            self.rip = instr_va + 5
            return None
        if pos == 0 and len(buf) >= 5 and buf[0] == 0x3D:
            imm32 = struct.unpack_from("<I", buf, 1)[0]
            self.mem.fetch(instr_va, 5)
            self._exec_alu("cmp", self.regs["rax"] & 0xFFFFFFFF, imm32, 32)
            self.rip = instr_va + 5
            return None
        if pos < len(buf) and buf[pos] == 0xF7 and not rex_w:
            reg_ext, _, src_op, next_pos = self._decode_modrm(buf, pos + 1, instr_va, 0, rex_x, rex_b, 32, has_rex)
            if (reg_ext & 7) == 6:  # div r/m32
                next_rip = instr_va + next_pos
                src_op = self._finalize_rip_mem(src_op, next_rip)
                divisor = self._read_op(src_op) & 0xFFFFFFFF
                self.mem.fetch(instr_va, next_pos)
                if divisor == 0:
                    raise ZeroDivisionError(f"div by zero at 0x{instr_va:x}")
                dividend = ((self.regs["rdx"] & 0xFFFFFFFF) << 32) | (self.regs["rax"] & 0xFFFFFFFF)
                self.regs["rax"] = (dividend // divisor) & 0xFFFFFFFF
                self.regs["rdx"] = (dividend % divisor) & 0xFFFFFFFF
                self.rip = next_rip
                return None
        return super().step(step_idx, record_trace)

    def _run_with_seh(
        self,
        runtime_fns: List[Dict[str, Any]],
        entry_va: int,
        args: Tuple[int, ...],
        *,
        max_steps: int = 5000,
    ) -> Dict[str, Any]:
        self.regs = {name: 0 for name in REG64_NAMES}
        self.rflags = 0x202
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
        for rname, val in zip(("rcx", "rdx", "r8", "r9"), args):
            self.regs[rname] = val & U64_MASK
        rsp_start = self.pe.initial_rsp
        self.regs["rsp"] = rsp_start
        self.pe.mem.write_u64(rsp_start, self.pe.ret_sentinel)

        self.rip = entry_va
        steps = 0
        unwind_log: List[Dict[str, Any]] = []
        exception_info: Optional[Dict[str, Any]] = None
        handler_info: Optional[Dict[str, Any]] = None
        status = "RETURNED_NORMAL"

        while self.rip != self.pe.ret_sentinel:
            if steps >= max_steps:
                raise EmulationLimitError(f"Exceeded {max_steps} steps")
            try:
                self.step(steps, record_trace=False)
                steps += 1
            except (MemoryAccessViolation, ZeroDivisionError) as exc:
                fault_rip = self.rip
                if isinstance(exc, MemoryAccessViolation):
                    exc_code = EXCEPTION_ACCESS_VIOLATION
                    exc_kind = "EXCEPTION_ACCESS_VIOLATION"
                else:
                    exc_code = EXCEPTION_INT_DIVIDE_BY_ZERO
                    exc_kind = "EXCEPTION_INT_DIVIDE_BY_ZERO"

                exception_info = {
                    "code": f"0x{exc_code:08x}",
                    "kind": exc_kind,
                    "fault_rip": f"0x{fault_rip:x}",
                    "fault_rva": f"0x{fault_rip - self.pe.loaded_base:x}",
                    "detail": str(exc),
                }

                # Walk frames via RtlLookupFunctionEntry + RtlVirtualUnwind
                cur_rip = fault_rip
                found_handler_rf = None
                est_frame = 0
                for _depth in range(16):
                    rf = rtl_lookup_function_entry(runtime_fns, self.pe.loaded_base, cur_rip)
                    if rf is None:
                        break
                    if rf["has_ehandler"] and rf["eh_rva"] is not None:
                        found_handler_rf = rf
                        est_frame = self.regs["rsp"]
                        unwind_log.append({
                            "action": "EHANDLER_FOUND",
                            "begin_rva": f"0x{rf['begin_rva']:x}",
                            "end_rva": f"0x{rf['end_rva']:x}",
                            "unwind_rva": f"0x{rf['unwind_rva']:x}",
                            "flags": f"0x{rf['flags']:x}",
                            "eh_va": f"0x{self.pe.loaded_base + rf['eh_rva']:x}",
                            "establisher_frame": f"0x{est_frame:x}",
                            "live_regs_in_frame": {
                                "rbx": f"0x{self.regs['rbx']:x}",
                                "rbp": f"0x{self.regs['rbp']:x}",
                                "r12": f"0x{self.regs['r12']:x}",
                            },
                        })
                        break
                    step_rec = rtl_virtual_unwind_step(self.pe, rf, self.regs, cur_rip)
                    cur_rip = step_rec.pop("_ret_rip")
                    unwind_log.append({"action": "UNWOUND_SKIP", **step_rec})

                if found_handler_rf is None:
                    status = "UNHANDLED_EXCEPTION"
                    break

                # Allocate EXCEPTION_RECORD, CONTEXT, DISPATCHER_CONTEXT in emulator heap
                exc_va = self.pe.heap_base
                ctx_va = exc_va + 0x100
                disp_va = ctx_va + 0x500
                self.pe.mem.write(exc_va, b"\x00" * EXC_REC_SIZE)
                self.pe.mem.write(exc_va, struct.pack("<I", exc_code))
                self.pe.mem.write_u64(exc_va + 0x10, fault_rip)

                self.pe.mem.write(ctx_va, b"\x00" * CTX_SIZE)
                for reg_name, off in CTX_OFFSETS.items():
                    val = cur_rip if reg_name == "rip" else self.regs[reg_name]
                    self.pe.mem.write_u64(ctx_va + off, val)

                handler_va = self.pe.loaded_base + found_handler_rf["eh_rva"]
                handler_data_va = self.pe.loaded_base + found_handler_rf["handler_data_rva"]
                self.pe.mem.write(disp_va, b"\x00" * DISP_CTX_SIZE)
                self.pe.mem.write_u64(disp_va + 0x00, cur_rip)
                self.pe.mem.write_u64(disp_va + 0x08, self.pe.loaded_base)
                self.pe.mem.write_u64(disp_va + 0x18, est_frame)
                self.pe.mem.write_u64(disp_va + 0x28, ctx_va)
                self.pe.mem.write_u64(disp_va + 0x30, handler_va)
                self.pe.mem.write_u64(disp_va + 0x38, handler_data_va)

                # Execute relocated ExceptionHandler LIVE on x86-64!
                outer_saved_regs = dict(self.regs)
                handler_rsp = (self.regs["rsp"] - 0x40) & ~0xF
                handler_rsp -= 8  # MS x64 ABI entry alignment
                self.pe.mem.write_u64(handler_rsp, self.pe.ret_sentinel)
                self.regs["rsp"] = handler_rsp
                self.regs["rcx"] = exc_va
                self.regs["rdx"] = est_frame
                self.regs["r8"] = ctx_va
                self.regs["r9"] = disp_va
                self.rip = handler_va
                handler_steps = 0
                while self.rip != self.pe.ret_sentinel:
                    if handler_steps >= 1000:
                        raise EmulationLimitError("Handler exceeded 1000 steps")
                    self.step(steps + handler_steps, record_trace=False)
                    handler_steps += 1
                disposition = self.regs["rax"] & 0xFFFFFFFF
                steps += handler_steps

                if disposition != EXCEPTION_CONTINUE_EXECUTION:
                    status = "UNHANDLED_EXCEPTION"
                    handler_info = {
                        "handler_va": f"0x{handler_va:x}",
                        "disposition": disposition,
                        "handler_steps": handler_steps,
                    }
                    break

                # Restore updated CONTEXT and continue live execution at landing pad!
                self.regs = outer_saved_regs
                for reg_name, off in CTX_OFFSETS.items():
                    if reg_name != "rip":
                        self.regs[reg_name] = self.pe.mem.read_u64(ctx_va + off)
                new_rip = self.pe.mem.read_u64(ctx_va + CTX_OFFSETS["rip"])
                handler_info = {
                    "handler_va": f"0x{handler_va:x}",
                    "handler_data_va": f"0x{handler_data_va:x}",
                    "disposition": "ExceptionContinueExecution (0)",
                    "handler_steps": handler_steps,
                    "resumed_rip": f"0x{new_rip:x}",
                    "resumed_rva": f"0x{new_rip - self.pe.loaded_base:x}",
                    "recovery_rax": f"0x{self.regs['rax']:x}",
                }
                self.rip = new_rip
                status = "RECOVERED_BY_SEH"

        callee_ok = (status != "UNHANDLED_EXCEPTION") and all(
            self.regs[k] == v for k, v in saved_init.items()
        ) and (self.regs["rsp"] == rsp_start + 8)
        return {
            "status": status,
            "entry_va": f"0x{entry_va:x}",
            "exit_va": f"0x{self.rip:x}",
            "result_u32": self.regs["rax"] & 0xFFFFFFFF,
            "result_hex": f"0x{self.regs['rax'] & 0xFFFFFFFF:08x}",
            "x64_steps": steps,
            "callee_saved_ok": callee_ok,
            "exception": exception_info,
            "unwind_frames": unwind_log,
            "handler": handler_info,
        }


def run_seh_demo(dll_path: Path = _THIS_DIR / "toy_eh_demo.dll", base: int = 0x200000000) -> Dict[str, Any]:
    dll_bytes = dll_path.read_bytes()
    pe = load_pe64_image(dll_path, target_base=base)
    runtime_fns = parse_runtime_functions(dll_bytes)
    pdata_report = analyze_pdata(str(dll_path), compare_nm=False)
    emu = SehX64Emulator(pe, Win32MockEnv())

    eh_outer_va = pe.exports["eh_outer"]
    eh_unhandled_va = pe.exports["eh_unhandled_entry"]

    scenarios = {
        "normal": emu._run_with_seh(runtime_fns, eh_outer_va, (0, 0x42)),
        "fault_access_violation": emu._run_with_seh(runtime_fns, eh_outer_va, (1, 0x42)),
        "fault_div_by_zero": emu._run_with_seh(runtime_fns, eh_outer_va, (2, 0x42)),
        "unhandled_negative": emu._run_with_seh(runtime_fns, eh_unhandled_va, (0x42,)),
    }
    return {
        "schema": "re_lab.seh_unwind_trace.v1",
        "dll": dll_path.name,
        "loaded_base": f"0x{pe.loaded_base:x}",
        "relocs_applied": pe.relocs_applied,
        "null_page_mapped": pe.mem.find_region(0, 1) is not None,
        "pdata_entry_count": len(runtime_fns),
        "pdata_parse_errors": len(pdata_report.get("parse_errors", [])),
        "ehandler_functions": [
            {
                "begin_rva": f"0x{rf['begin_rva']:x}",
                "end_rva": f"0x{rf['end_rva']:x}",
                "unwind_rva": f"0x{rf['unwind_rva']:x}",
                "flags": f"0x{rf['flags']:x}",
                "eh_rva": f"0x{rf['eh_rva']:x}",
                "handler_data_rva": f"0x{rf['handler_data_rva']:x}",
            }
            for rf in runtime_fns
            if rf["has_ehandler"]
        ],
        "scenarios": scenarios,
    }


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(description="Windows x64 SEH & RtlVirtualUnwind emulator")
    p.add_argument("--dll", type=Path, default=_THIS_DIR / "toy_eh_demo.dll")
    p.add_argument("--base", type=lambda s: int(s, 0), default=0x200000000)
    p.add_argument("--write-json", type=Path, default=None)
    p.add_argument("--json", action="store_true")
    args = p.parse_args(argv)

    try:
        rep = run_seh_demo(args.dll, args.base)
        if args.write_json is not None:
            args.write_json.parent.mkdir(parents=True, exist_ok=True)
            args.write_json.write_text(json.dumps(rep, indent=2) + "\n", encoding="utf-8")
        if args.json:
            print(json.dumps(rep, indent=2))
        else:
            print(
                f"=== SEH Unwind Walker ({rep['dll']}) base={rep['loaded_base']} "
                f"relocs={rep['relocs_applied']} pdata={rep['pdata_entry_count']} "
                f"ehandlers={len(rep['ehandler_functions'])} ==="
            )
            for name, sc in rep["scenarios"].items():
                exc = sc["exception"]["kind"] if sc["exception"] else "none"
                resumed = sc["handler"]["resumed_rip"] if (sc["handler"] and "resumed_rip" in sc["handler"]) else "-"
                print(
                    f"  {name:<24} status={sc['status']:<19} result={sc['result_hex']} "
                    f"exc={exc} frames={len(sc['unwind_frames'])} resumed={resumed} "
                    f"steps={sc['x64_steps']} callee={'OK' if sc['callee_saved_ok'] else 'N/A'}"
                )
        return 0
    except HarnessError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
