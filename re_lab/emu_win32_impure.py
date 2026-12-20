#!/usr/bin/env python3
"""Pure Python 3 stdlib emulator for impure Win32-API functions in vmp_c_demo_sdk.dll.

Imports win_pe_emu_harness.py and subclasses mini_x64_emu.MiniX64Emulator
(without modifying either file!) to execute fn01 -> fn03 -> fn08 -> fn10
sequentially inside the SAME relocated virtual memory space (0x200000000):
  - fn01_fetch_and_store_hwid       (Registry -> fallback GetComputerNameA -> .bss cache)
  - fn03_fetch_disk_into_struct     (GetDiskFreeSpaceExA + GetVolumeInformationA -> DiskMetrics)
  - fn08_fetch_and_scramble_hostinfo (GetComputerNameA + GetNativeSystemInfo + snprintf -> hex)
  - fn10_update_session_state       (reads g_cached_hwid_hash written by fn01 from .bss!)

Every Win32/UCRT/SDK IAT_TRAP call is logged in plaintext with arguments,
dereferenced strings, output buffers, and return value. Unknown APIs still
fail loudly via UnimplementedApiError. No VMProtect disassembly, no pip packages.
"""

from __future__ import annotations

import argparse
import json
import struct
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

from mini_x64_emu import (  # noqa: E402
    ALU_OPS,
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
    ERROR_SUCCESS,
    HarnessError,
    LoadedPE64,
    MockCallContext,
    PROCESSOR_ARCHITECTURE_AMD64,
    UnimplementedApiError,
    Win32MockEnv,
    load_pe64_image,
)

# Deterministic default mock environment values (match Welle-5 spec)
DEFAULT_MACHINE_GUID = "00112233-4455-6677-8899-aabbccddeeff"
DEFAULT_COMPUTER_NAME = "DEMO-WIN64"
DEFAULT_VOLUME_SERIAL = 0xAABBCCDD
DEFAULT_DISK_TOTAL = 512 * 1024 * 1024 * 1024
DEFAULT_DISK_FREE = 256 * 1024 * 1024 * 1024

# Known .bss symbol RVAs inside vmp_c_demo_sdk.dll (for post-run inspection only)
BSS_CACHED_HWID_RAW_RVA = 0x9080
BSS_CACHED_HWID_HASH_RVA = 0x9100


@dataclass
class ApiCallRecord:
    seq: int
    caller_fn: str
    call_va: str
    dll: str
    symbol: str
    args: Dict[str, Any]
    outputs: Dict[str, Any]
    ret: str

    def format_line(self) -> str:
        args_s = ", ".join(f"{k}={v}" for k, v in self.args.items())
        out_s = ", ".join(f"{k}={v}" for k, v in self.outputs.items())
        out_part = f" | out: {out_s}" if out_s else ""
        return (
            f"[{self.seq:02d}] {self.caller_fn} @ {self.call_va} -> "
            f"{self.dll}!{self.symbol}({args_s}) => {self.ret}{out_part}"
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "seq": self.seq,
            "caller_fn": self.caller_fn,
            "call_va": self.call_va,
            "dll": self.dll,
            "symbol": self.symbol,
            "args": self.args,
            "outputs": self.outputs,
            "ret": self.ret,
        }


def _format_ucrt_vsprintf(fmt: str, va_list_va: int, ctx: MockCallContext) -> str:
    """Minimal safe formatter supporting %s, %u, %d, %x, %X, %% for UCRT va_list."""
    out: List[str] = []
    i = 0
    arg_idx = 0

    def next_arg() -> int:
        nonlocal arg_idx
        if va_list_va == 0:
            raise HarnessError("va_list is NULL while formatting directive")
        val = ctx.mem.read_u64((va_list_va + arg_idx * 8) & U64_MASK)
        arg_idx += 1
        return val

    while i < len(fmt):
        if fmt[i] != "%" or i + 1 >= len(fmt):
            out.append(fmt[i])
            i += 1
            continue
        spec = fmt[i + 1]
        i += 2
        if spec == "%":
            out.append("%")
        elif spec == "s":
            ptr = next_arg()
            out.append(ctx.mem.read_cstr(ptr) if ptr else "(null)")
        elif spec == "u":
            out.append(str(next_arg() & 0xFFFFFFFF))
        elif spec == "d":
            out.append(str(_sign_ext(next_arg(), 32)))
        elif spec == "x":
            out.append(f"{next_arg() & 0xFFFFFFFF:x}")
        elif spec == "X":
            out.append(f"{next_arg() & 0xFFFFFFFF:X}")
        else:
            raise HarnessError(f"Unsupported format specifier '%{spec}' in __stdio_common_vsprintf")
    return "".join(out)


class LoggingWin32MockEnv(Win32MockEnv):
    """Win32MockEnv wrapper with plaintext API call logging + UCRT vsprintf mock."""

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.current_fn: str = "<init>"
        self.current_call_va: int = 0
        self.api_trace: List[ApiCallRecord] = []

    def _root_name(self, hkey: int) -> Optional[str]:
        # On Win64, HKEY_LOCAL_MACHINE is sign-extended to 0xffffffff80000002.
        if hkey in (0x80000002, 0xFFFFFFFF80000002):
            return "HKLM"
        return self.open_keys.get(hkey)

    def _safe_cstr(self, ctx: MockCallContext, va: int) -> str:
        if va == 0:
            return "NULL"
        return repr(ctx.mem.read_cstr(va))

    def _handle_vsprintf(self, ctx: MockCallContext) -> tuple[Dict[str, Any], Dict[str, Any]]:
        opts = ctx.get_arg(0)
        buf_va = ctx.get_arg(1)
        buf_cap = ctx.get_arg(2)
        fmt_va = ctx.get_arg(3)
        va_list_va = ctx.get_arg(5)
        fmt = ctx.mem.read_cstr(fmt_va) if fmt_va else ""
        rendered = _format_ucrt_vsprintf(fmt, va_list_va, ctx)
        encoded = rendered.encode("ascii", errors="replace")
        if buf_va != 0 and buf_cap > 0:
            to_write = encoded[: buf_cap - 1]
            ctx.mem.write(buf_va, to_write + b"\x00")
        ctx.set_ret(len(encoded))
        return (
            {"options": f"0x{opts:x}", "buf": f"0x{buf_va:x}", "cap": buf_cap, "fmt": repr(fmt)},
            {"rendered": repr(rendered)},
        )

    def dispatch(self, dll: str, symbol: str, ctx: MockCallContext) -> None:
        low_dll = dll.lower()
        ret_holder = {"val": 0}
        orig_set_ret = ctx.set_ret

        def capturing_set_ret(val: int) -> None:
            ret_holder["val"] = val & U64_MASK
            orig_set_ret(val)

        ctx_wrapped = MockCallContext(
            mem=ctx.mem,
            get_arg=ctx.get_arg,
            set_ret=capturing_set_ret,
            env=self,
        )
        args_info: Dict[str, Any] = {}
        outs_info: Dict[str, Any] = {}

        # Capture plaintext inputs before executing handler
        if low_dll == "advapi32.dll" and symbol == "RegOpenKeyExA":
            root = ctx.get_arg(0)
            args_info = {
                "hKey": f"0x{root:x}" + (" (HKLM)" if root in (0x80000002, 0xFFFFFFFF80000002) else ""),
                "subkey": self._safe_cstr(ctx, ctx.get_arg(1)),
                "samDesired": f"0x{ctx.get_arg(3):x}",
                "phkResult": f"0x{ctx.get_arg(4):x}",
            }
        elif low_dll == "advapi32.dll" and symbol == "RegQueryValueExA":
            cb_ptr = ctx.get_arg(5)
            cap_in = struct.unpack("<I", ctx.mem.read(cb_ptr, 4))[0] if cb_ptr else 0
            args_info = {
                "hKey": f"0x{ctx.get_arg(0):x}",
                "valueName": self._safe_cstr(ctx, ctx.get_arg(1)),
                "lpData": f"0x{ctx.get_arg(4):x}",
                "cbIn": cap_in,
            }
        elif low_dll == "advapi32.dll" and symbol == "RegCloseKey":
            args_info = {"hKey": f"0x{ctx.get_arg(0):x}"}
        elif low_dll == "kernel32.dll" and symbol == "GetDiskFreeSpaceExA":
            args_info = {
                "root": self._safe_cstr(ctx, ctx.get_arg(0)),
                "lpAvail": f"0x{ctx.get_arg(1):x}",
                "lpTotal": f"0x{ctx.get_arg(2):x}",
                "lpTotalFree": f"0x{ctx.get_arg(3):x}",
            }
        elif low_dll == "kernel32.dll" and symbol == "GetVolumeInformationA":
            args_info = {
                "root": self._safe_cstr(ctx, ctx.get_arg(0)),
                "lpSerial": f"0x{ctx.get_arg(3):x}",
            }
        elif low_dll == "kernel32.dll" and symbol == "GetComputerNameA":
            size_va = ctx.get_arg(1)
            cap_in = struct.unpack("<I", ctx.mem.read(size_va, 4))[0] if size_va else 0
            args_info = {"lpBuffer": f"0x{ctx.get_arg(0):x}", "nSizeIn": cap_in}
        elif low_dll == "kernel32.dll" and symbol == "GetNativeSystemInfo":
            args_info = {"lpSystemInfo": f"0x{ctx.get_arg(0):x}"}
        elif low_dll == "api-ms-win-crt-string-l1-1-0.dll" and symbol == "strlen":
            args_info = {"str": self._safe_cstr(ctx, ctx.get_arg(0))}
        elif low_dll == "vmprotectsdk64.dll" and symbol.startswith("VMProtectBegin"):
            args_info = {"marker": self._safe_cstr(ctx, ctx.get_arg(0))}
        elif low_dll == "vmprotectsdk64.dll" and symbol == "VMProtectEnd":
            args_info = {}

        # Dispatch (__stdio_common_vsprintf handled here; all others via parent MOCK_HANDLERS)
        if low_dll == "api-ms-win-crt-stdio-l1-1-0.dll" and symbol == "__stdio_common_vsprintf":
            self.call_log.append(f"{dll}!{symbol}")
            args_info, outs_info = self._handle_vsprintf(ctx_wrapped)
        else:
            super().dispatch(dll, symbol, ctx_wrapped)

        # Capture plaintext output buffers after handler succeeded
        rc = ret_holder["val"]
        if low_dll == "advapi32.dll" and symbol == "RegOpenKeyExA" and rc == ERROR_SUCCESS:
            phk = ctx.get_arg(4)
            if phk:
                outs_info["hKeyOut"] = f"0x{ctx.mem.read_u64(phk):x}"
        elif low_dll == "advapi32.dll" and symbol == "RegQueryValueExA" and rc == ERROR_SUCCESS:
            lp_data = ctx.get_arg(4)
            cb_ptr = ctx.get_arg(5)
            if lp_data:
                outs_info["data"] = repr(ctx.mem.read_cstr(lp_data))
            if cb_ptr:
                outs_info["cbOut"] = struct.unpack("<I", ctx.mem.read(cb_ptr, 4))[0]
        elif low_dll == "kernel32.dll" and symbol == "GetDiskFreeSpaceExA" and rc != 0:
            avail_va, total_va = ctx.get_arg(1), ctx.get_arg(2)
            if total_va:
                outs_info["total_bytes"] = ctx.mem.read_u64(total_va)
            if avail_va:
                outs_info["free_avail"] = ctx.mem.read_u64(avail_va)
        elif low_dll == "kernel32.dll" and symbol == "GetVolumeInformationA" and rc != 0:
            ser_va = ctx.get_arg(3)
            if ser_va:
                outs_info["serial"] = f"0x{struct.unpack('<I', ctx.mem.read(ser_va, 4))[0]:08x}"
        elif low_dll == "kernel32.dll" and symbol == "GetComputerNameA" and rc != 0:
            buf_va, size_va = ctx.get_arg(0), ctx.get_arg(1)
            if buf_va:
                outs_info["name"] = repr(ctx.mem.read_cstr(buf_va))
            if size_va:
                outs_info["len"] = struct.unpack("<I", ctx.mem.read(size_va, 4))[0]
        elif low_dll == "kernel32.dll" and symbol == "GetNativeSystemInfo":
            si_va = ctx.get_arg(0)
            if si_va:
                arch = struct.unpack("<H", ctx.mem.read(si_va, 2))[0]
                outs_info["wProcessorArchitecture"] = f"{arch} ({'AMD64' if arch == PROCESSOR_ARCHITECTURE_AMD64 else 'OTHER'})"
        elif low_dll == "api-ms-win-crt-string-l1-1-0.dll" and symbol == "strlen":
            outs_info["len"] = rc

        self.api_trace.append(
            ApiCallRecord(
                seq=len(self.api_trace) + 1,
                caller_fn=self.current_fn,
                call_va=f"0x{self.current_call_va:x}",
                dll=dll,
                symbol=symbol,
                args=args_info,
                outputs=outs_info,
                ret=f"0x{rc:x}",
            )
        )


def make_default_mock_env(*, registry_enabled: bool = True) -> LoggingWin32MockEnv:
    reg = {}
    if registry_enabled:
        reg = {
            r"HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid": DEFAULT_MACHINE_GUID,
            r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\CurrentBuild": "26100",
            r"HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0\ProcessorNameString": "Virtual x86_64 Lab CPU",
        }
    return LoggingWin32MockEnv(
        computer_name=DEFAULT_COMPUTER_NAME,
        volume_serial=DEFAULT_VOLUME_SERIAL,
        disk_total=DEFAULT_DISK_TOTAL,
        disk_free=DEFAULT_DISK_FREE,
        registry=reg,
    )


class ImpureWin32Emulator(MiniX64Emulator):
    """Extends MiniX64Emulator with extra encodings for fn01/fn03/fn08/fn10 + CRT."""

    def __init__(self, pe: LoadedPE64, env: LoggingWin32MockEnv) -> None:
        super().__init__(pe, env)
        self.log_env = env
        self.xmm: List[int] = [0] * 16

    def _exec_shift_ext(self, op_name: str, value: int, raw_count: int, bits: int) -> int:
        if op_name != "ror":
            return self._exec_shift(op_name, value, raw_count, bits)
        mask = _width_mask(bits)
        count_mask = 63 if bits == 64 else 31
        count = raw_count & count_mask
        val = value & mask
        if count == 0:
            return val
        eff = count % bits
        res = ((val >> eff) | (val << (bits - eff))) & mask if eff else val
        sign_bit = 1 << (bits - 1)
        cf = ((res & sign_bit) != 0)
        self._set_flag(RF_CF, cf)
        if count == 1:
            self._set_flag(RF_OF, (((res >> (bits - 1)) ^ (res >> (bits - 2))) & 1) == 1)
        return res

    def step(self, step_idx: int, record_trace: bool) -> Optional[TraceEvent]:
        instr_va = self.rip
        self.log_env.current_call_va = instr_va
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

        if op == 0x3C:
            if pos + 1 > len(buf):
                raise UnsupportedInstructionError(f"Truncated cmp al, imm8 at 0x{instr_va:x}")
            imm = buf[pos]
            pos += 1
            self._exec_alu("cmp", self.get_reg(0, 8, False), imm, 8)
            next_rip = instr_va + pos
            text = f"cmp al, 0x{imm:x}"
            self._record_op("cmp")

        elif op == 0x80:
            reg_ext, _, dst, pos = self._decode_modrm(buf, pos, instr_va, 0, rex_x, rex_b, 8, has_rex)
            sub_op = reg_ext & 7
            if sub_op not in ALU_OPS or pos + 1 > len(buf):
                raise UnsupportedInstructionError(f"Unsupported 0x80 /{sub_op} at 0x{instr_va:x}")
            imm = buf[pos]
            pos += 1
            mnem = ALU_OPS[sub_op]
            next_rip = instr_va + pos
            dst = self._finalize_rip_mem(dst, next_rip)
            res = self._exec_alu(mnem, self._read_op(dst), imm, 8)
            if mnem != "cmp":
                self._write_op(dst, res)
            text = f"{mnem} {self._op_text(dst)}, 0x{imm:x}"
            self._record_op(mnem)

        elif op == 0x88:
            reg, _, dst, pos = self._decode_modrm(buf, pos, instr_va, rex_r, rex_x, rex_b, 8, has_rex)
            next_rip = instr_va + pos
            dst = self._finalize_rip_mem(dst, next_rip)
            self._write_op(dst, self.get_reg(reg, 8, has_rex))
            text = f"mov {self._op_text(dst)}, {_reg_name(reg, 8, has_rex)}"
            self._record_op("mov")

        elif op == 0xC0 or (op == 0xC1 and ((buf[pos] >> 3) & 7) == 1 if pos < len(buf) else False):
            bits = 8 if op == 0xC0 else op_bits
            smap = {0: "rol", 1: "ror", 4: "shl", 5: "shr"}
            reg_ext, _, dst, pos = self._decode_modrm(buf, pos, instr_va, 0, rex_x, rex_b, bits, has_rex)
            sub_op = reg_ext & 7
            if sub_op not in smap or pos + 1 > len(buf):
                raise UnsupportedInstructionError(f"Unsupported shift 0x{op:02x} /{sub_op} at 0x{instr_va:x}")
            cnt = buf[pos]
            pos += 1
            mnem = smap[sub_op]
            next_rip = instr_va + pos
            dst = self._finalize_rip_mem(dst, next_rip)
            res = self._exec_shift_ext(mnem, self._read_op(dst), cnt, bits)
            self._write_op(dst, res)
            text = f"{mnem} {self._op_text(dst)}, 0x{cnt:x}"
            self._record_op(mnem)

        elif op == 0xC6:
            reg_ext, _, dst, pos = self._decode_modrm(buf, pos, instr_va, 0, rex_x, rex_b, 8, has_rex)
            if (reg_ext & 7) != 0 or pos + 1 > len(buf):
                raise UnsupportedInstructionError(f"Unsupported 0xC6 /{reg_ext & 7} at 0x{instr_va:x}")
            imm = buf[pos]
            pos += 1
            next_rip = instr_va + pos
            dst = self._finalize_rip_mem(dst, next_rip)
            self._write_op(dst, imm)
            text = f"mov {self._op_text(dst)}, 0x{imm:x}"
            self._record_op("mov")

        elif op == 0xC7:
            reg_ext, _, dst, pos = self._decode_modrm(buf, pos, instr_va, 0, rex_x, rex_b, op_bits, has_rex)
            if (reg_ext & 7) != 0:
                raise UnsupportedInstructionError(f"Unsupported 0xC7 /{reg_ext & 7} at 0x{instr_va:x}")
            imm_bytes = 2 if (p66 and not rex_w) else 4
            if pos + imm_bytes > len(buf):
                raise UnsupportedInstructionError(f"Truncated 0xC7 imm at 0x{instr_va:x}")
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
            self._record_op("call")

        elif op == 0xF6:
            reg_ext, _, dst, pos = self._decode_modrm(buf, pos, instr_va, 0, rex_x, rex_b, 8, has_rex)
            if (reg_ext & 7) != 0 or pos + 1 > len(buf):
                raise UnsupportedInstructionError(f"Unsupported 0xF6 /{reg_ext & 7} at 0x{instr_va:x}")
            imm = buf[pos]
            pos += 1
            next_rip = instr_va + pos
            dst = self._finalize_rip_mem(dst, next_rip)
            self._exec_alu("and", self._read_op(dst), imm, 8)
            text = f"test {self._op_text(dst)}, 0x{imm:x}"
            self._record_op("test")

        elif op == 0xFF:
            reg_ext, _, dst, pos = self._decode_modrm(buf, pos, instr_va, 0, rex_x, rex_b, 64, True)
            if (reg_ext & 7) == 4:
                fallthrough = instr_va + pos
                dst = self._finalize_rip_mem(dst, fallthrough)
                target = self._read_op(dst)
                text = f"jmp {self._op_text(dst)}"
                self._record_op("jmp")
                if target in self.pe.thunk_map:
                    # Tail-call IAT stub (e.g., strlen / __stdio_common_vsprintf):
                    # caller return address is already on [RSP].
                    self.mem.fetch(instr_va, pos)
                    note = self._dispatch_iat_trap(target)
                    next_rip = self.rip
                else:
                    next_rip = target
            else:
                return super().step(step_idx, record_trace)

        elif op == 0x0F and pos < len(buf) and buf[pos] in (0x29, 0xA3, 0xB7, 0xEF):
            op2 = buf[pos]
            pos += 1
            if op2 == 0xEF and p66:
                reg, mod, src, pos = self._decode_modrm(buf, pos, instr_va, rex_r, rex_x, rex_b, 64, True)
                next_rip = instr_va + pos
                if mod == 3:
                    self.xmm[reg] ^= self.xmm[src.idx]  # type: ignore[union-attr]
                    text = f"pxor xmm{reg}, xmm{src.idx}"  # type: ignore[union-attr]
                else:
                    src = self._finalize_rip_mem(src, next_rip)
                    val = int.from_bytes(self.mem.read(src.addr, 16), "little")  # type: ignore[union-attr]
                    self.xmm[reg] ^= val
                    text = f"pxor xmm{reg}, xmmword ptr {src.text}"
                self._record_op("pxor")
            elif op2 == 0x29 and not p66:
                reg, mod, dst, pos = self._decode_modrm(buf, pos, instr_va, rex_r, rex_x, rex_b, 64, True)
                next_rip = instr_va + pos
                if mod == 3:
                    self.xmm[dst.idx] = self.xmm[reg]  # type: ignore[union-attr]
                    text = f"movaps xmm{dst.idx}, xmm{reg}"  # type: ignore[union-attr]
                else:
                    dst = self._finalize_rip_mem(dst, next_rip)
                    self.mem.write(dst.addr, self.xmm[reg].to_bytes(16, "little"))  # type: ignore[union-attr]
                    text = f"movaps xmmword ptr {dst.text}, xmm{reg}"
                self._record_op("movaps")
            elif op2 == 0xA3:
                reg, _, dst, pos = self._decode_modrm(buf, pos, instr_va, rex_r, rex_x, rex_b, op_bits, has_rex)
                next_rip = instr_va + pos
                dst = self._finalize_rip_mem(dst, next_rip)
                bit_idx = self.get_reg(reg, op_bits, has_rex) & (op_bits - 1)
                val = self._read_op(dst)
                self._set_flag(RF_CF, ((val >> bit_idx) & 1) == 1)
                text = f"bt {self._op_text(dst)}, {_reg_name(reg, op_bits, has_rex)}"
                self._record_op("bt")
            elif op2 == 0xB7:
                reg, _, src, pos = self._decode_modrm(
                    buf, pos, instr_va, rex_r, rex_x, rex_b, op_bits, has_rex, mem_bits=16
                )
                next_rip = instr_va + pos
                src = self._finalize_rip_mem(src, next_rip)
                val = self._read_op(src) & 0xFFFF
                self.set_reg(reg, val, op_bits, has_rex)
                text = f"movzx {_reg_name(reg, op_bits, has_rex)}, {self._op_text(src)}"
                self._record_op("movzx")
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

    def call_impure(
        self,
        func_name: str,
        args: List[int],
        *,
        max_steps: int = 20000,
    ) -> EmulationResult:
        self.log_env.current_fn = func_name
        return self.call_export(
            func_name,
            args,
            record_trace=False,
            max_steps=max_steps,
            reset_heap=False,
        )


def run_sequence(
    dll_path: Path,
    base: int = 0x200000000,
    *,
    registry_enabled: bool = True,
    extra_rounds: int = 4,
) -> Dict[str, Any]:
    """Run fn01 -> fn03 -> fn08 -> fn10 sequentially in one shared PE64 memory image."""
    pe = load_pe64_image(dll_path, target_base=base)
    env = make_default_mock_env(registry_enabled=registry_enabled)
    emu = ImpureWin32Emulator(pe, env)

    # 1) fn01_fetch_and_store_hwid() -> fills .bss g_cached_hwid_raw / g_cached_hwid_hash
    res01 = emu.call_impure("fn01_fetch_and_store_hwid", [])
    cached_raw = pe.mem.read_cstr(base + BSS_CACHED_HWID_RAW_RVA)
    cached_hash = pe.mem.read_u64(base + BSS_CACHED_HWID_HASH_RVA)

    # 2) fn03_fetch_disk_into_struct(&disk)
    disk_ptr = env.heap_alloc(pe.mem, 40, zero=True)
    res03 = emu.call_impure("fn03_fetch_disk_into_struct", [disk_ptr])
    disk_vals = struct.unpack("<QQQQQ", pe.mem.read(disk_ptr, 40))
    disk_out = {
        "total_bytes": disk_vals[0],
        "free_bytes": disk_vals[1],
        "fs_id": f"0x{disk_vals[2]:x}",
        "raw_block_sectors": disk_vals[3],
        "derived_tag": f"0x{disk_vals[4]:016x}",
    }

    # 3) fn08_fetch_and_scramble_hostinfo(out_buf, 64)
    host_buf_ptr = env.heap_alloc(pe.mem, 64, zero=True)
    res08 = emu.call_impure("fn08_fetch_and_scramble_hostinfo", [host_buf_ptr, 64])
    scrambled_host = pe.mem.read_cstr(host_buf_ptr)

    # 4) fn10_update_session_state(&state, extra_rounds) — reads g_cached_hwid_hash from .bss!
    state_ptr = env.heap_alloc(pe.mem, 88, zero=True)
    seed_hwid_hash = 0x1122334455667788
    seed_disk_mix = 0xB45B88F5
    seed_hwid_crc = 0xDF902D17
    seed_folded = 0xBCC48B8819F9232F
    seed_cpu_fp = 0xCAFEBABEDEADBEEF
    pe.mem.write_u64(state_ptr + 0x00, seed_hwid_hash)
    pe.mem.write(state_ptr + 0x08, pe.mem.read(disk_ptr, 40))
    pe.mem.write_u32(state_ptr + 0x30, seed_disk_mix)
    pe.mem.write_u32(state_ptr + 0x34, seed_hwid_crc)
    pe.mem.write_u64(state_ptr + 0x38, seed_folded)
    pe.mem.write_u64(state_ptr + 0x40, seed_cpu_fp)

    res10 = emu.call_impure("fn10_update_session_state", [state_ptr, extra_rounds])
    session_token = pe.mem.read_u64(state_ptr + 0x48)
    checksum, flags = struct.unpack("<II", pe.mem.read(state_ptr + 0x50, 8))

    return {
        "schema": "re_lab.win32_impure_emu.v1",
        "dll": dll_path.name,
        "original_base": f"0x{pe.original_base:x}",
        "loaded_base": f"0x{pe.loaded_base:x}",
        "relocs_applied": pe.relocs_applied,
        "null_page_mapped": pe.mem.find_region(0, 1) is not None,
        "registry_enabled": registry_enabled,
        "extra_rounds": extra_rounds,
        "fn01": {
            "steps": res01.steps,
            "callee_saved_ok": res01.callee_saved_ok,
            "bss_raw_va": f"0x{base + BSS_CACHED_HWID_RAW_RVA:x}",
            "bss_hash_va": f"0x{base + BSS_CACHED_HWID_HASH_RVA:x}",
            "cached_hwid_raw": cached_raw,
            "cached_hwid_hash": f"0x{cached_hash:016x}",
        },
        "fn03": {
            "steps": res03.steps,
            "callee_saved_ok": res03.callee_saved_ok,
            "disk_metrics": disk_out,
        },
        "fn08": {
            "steps": res08.steps,
            "callee_saved_ok": res08.callee_saved_ok,
            "scrambled_host": scrambled_host,
        },
        "fn10": {
            "steps": res10.steps,
            "callee_saved_ok": res10.callee_saved_ok,
            "popcount_ret": res10.rax,
            "session_token": f"0x{session_token:016x}",
            "checksum": f"0x{checksum:08x}",
            "flags": f"0x{flags:02x}",
            "flags_int": flags,
        },
        "api_call_count": len(env.api_trace),
        "api_calls": [rec.to_dict() for rec in env.api_trace],
        "api_log_lines": [rec.format_line() for rec in env.api_trace],
    }


def _parse_int(s: str) -> int:
    return int(s, 0)


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(description="Emulate impure Win32 functions fn01->fn03->fn08->fn10")
    p.add_argument("--dll", type=Path, default=_THIS_DIR.parent / "vmp_c_demo_sdk.dll")
    p.add_argument("--base", type=_parse_int, default=0x200000000)
    p.add_argument("--no-registry", action="store_true", help="Simulate ERROR_FILE_NOT_FOUND fallback")
    p.add_argument("--extra-rounds", type=int, default=4)
    p.add_argument("--write-log", type=Path, default=None, help="Write plaintext API call log")
    p.add_argument("--json", action="store_true")
    args = p.parse_args(argv)

    try:
        report = run_sequence(
            args.dll,
            args.base,
            registry_enabled=not args.no_registry,
            extra_rounds=args.extra_rounds,
        )
        if args.write_log is not None:
            args.write_log.parent.mkdir(parents=True, exist_ok=True)
            header = [
                f"# re_lab Win32 impure API call trace ({report['dll']} @ {report['loaded_base']}, {report['relocs_applied']} DIR64)",
                f"# registry_enabled={report['registry_enabled']} null_page_mapped={report['null_page_mapped']} extra_rounds={report['extra_rounds']}",
                f"# fn01: cached_hwid_raw={report['fn01']['cached_hwid_raw']!r} cached_hwid_hash={report['fn01']['cached_hwid_hash']} steps={report['fn01']['steps']}",
                f"# fn03: total={report['fn03']['disk_metrics']['total_bytes']} free={report['fn03']['disk_metrics']['free_bytes']} serial={report['fn03']['disk_metrics']['fs_id']} derived_tag={report['fn03']['disk_metrics']['derived_tag']} steps={report['fn03']['steps']}",
                f"# fn08: scrambled_host={report['fn08']['scrambled_host']!r} steps={report['fn08']['steps']}",
                f"# fn10: token={report['fn10']['session_token']} checksum={report['fn10']['checksum']} flags={report['fn10']['flags']} popcount={report['fn10']['popcount_ret']} steps={report['fn10']['steps']}",
                f"# total_api_calls={report['api_call_count']}",
            ]
            body = report["api_log_lines"]
            args.write_log.write_text("\n".join(header + body) + "\n", encoding="utf-8")

        if args.json:
            print(json.dumps(report, indent=2))
        else:
            print(f"=== emu_win32_impure: {report['dll']} @ {report['loaded_base']} ({report['relocs_applied']} DIR64) ===")
            print(f"fn01 ({report['fn01']['steps']:4d} steps): raw={report['fn01']['cached_hwid_raw']!r} hash={report['fn01']['cached_hwid_hash']}")
            print(f"fn03 ({report['fn03']['steps']:4d} steps): disk={report['fn03']['disk_metrics']}")
            print(f"fn08 ({report['fn08']['steps']:4d} steps): scrambled_host={report['fn08']['scrambled_host']!r}")
            print(f"fn10 ({report['fn10']['steps']:4d} steps): token={report['fn10']['session_token']} checksum={report['fn10']['checksum']} flags={report['fn10']['flags']} popcount={report['fn10']['popcount_ret']}")
            print(f"--- API Call Log ({report['api_call_count']} calls) ---")
            for ln in report["api_log_lines"]:
                print(ln)
        return 0
    except HarnessError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
