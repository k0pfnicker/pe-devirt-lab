#!/usr/bin/env python3
"""Pure Python 3 stdlib emulator executing ALL 10/10 exports of vmp_c_demo_sdk.dll.

Imports win_pe_emu_harness.py, mini_x64_emu.py, and emu_win32_impure.py
(without modifying any of them!) and adds:
  - 0xD2 /0 rol r/m8, cl        (fn05)
  - 0xF7 /6 div r/m64           (fn09)
  - SSE2 double & XMM ops       (fn06: movups, movaps, movapd, movsd,
                                 cvtsi2sd, sqrtsd, addsd, mulsd, divsd)
  - UCRT math `log2` IAT mock   (MS x64 FP ABI: XMM0 -> XMM0)
  - GetSystemInfo / GlobalMemoryStatusEx plaintext API logging
  - 3 deterministic hardware profiles: default | minimal-vm | high-spec

Executes fn01 -> fn10 sequentially inside ONE shared relocated PE64 image
(0x200000000, 24 DIR64, Null-Page unmapped), passing outputs from earlier calls
into later ones (including .bss cache fn01 -> fn10 and VMProtect SDK IAT_TRAP
markers in fn07). Zero VMProtect disassembly, zero anti-debug bypasses, zero pip.
"""

from __future__ import annotations

import argparse
import json
import math
import struct
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

from emu_win32_impure import (  # noqa: E402
    ApiCallRecord,
    BSS_CACHED_HWID_HASH_RVA,
    BSS_CACHED_HWID_RAW_RVA,
    ImpureWin32Emulator,
    LoggingWin32MockEnv,
)
from mini_x64_emu import (  # noqa: E402
    MemOperand,
    MockCallContext,
    TraceEvent,
    U64_MASK,
    UnsupportedInstructionError,
    _reg_name,
    _sign_ext,
)
from win_pe_emu_harness import (  # noqa: E402
    HarnessError,
    LoadedPE64,
    load_pe64_image,
)

U128_MASK = (1 << 128) - 1
KEY_INPLACE_SEED_BYTES = b"RELAB-DEMO-KEY16"
FN09_SALT = 0x13579BDF
FN10_EXTRA_ROUNDS = 4

PROFILES: Dict[str, Dict[str, Any]] = {
    "default": {
        "computer_name": "DEMO-WIN64",
        "volume_serial": 0xAABBCCDD,
        "disk_total": 512 * 1024 * 1024 * 1024,
        "disk_free": 256 * 1024 * 1024 * 1024,
        "cpu_count": 8,
        "page_size": 4096,
        "ram_total": 16 * 1024 * 1024 * 1024,
        "ram_avail": 10 * 1024 * 1024 * 1024,
        "registry": {
            r"HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid": "00112233-4455-6677-8899-aabbccddeeff",
            r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\CurrentBuild": "26100",
            r"HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0\ProcessorNameString": "Virtual x86_64 Lab CPU",
        },
    },
    "minimal-vm": {
        "computer_name": "MIN-VM-01",
        "volume_serial": 0x11223344,
        "disk_total": 64 * 1024 * 1024 * 1024,
        "disk_free": 8 * 1024 * 1024 * 1024,
        "cpu_count": 2,
        "page_size": 4096,
        "ram_total": 4 * 1024 * 1024 * 1024,
        "ram_avail": 1 * 1024 * 1024 * 1024,
        "registry": {
            r"HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid": "aaaaaaaa-bbbb-cccc-dddd-000000000001",
            r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\CurrentBuild": "19045",
            r"HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0\ProcessorNameString": "TinyVM 2-Core vCPU",
        },
    },
    "high-spec": {
        "computer_name": "HI-WS-64",
        "volume_serial": 0xFEEDFACE,
        "disk_total": 4 * 1024 * 1024 * 1024 * 1024,
        "disk_free": 3 * 1024 * 1024 * 1024 * 1024,
        "cpu_count": 32,
        "page_size": 4096,
        "ram_total": 128 * 1024 * 1024 * 1024,
        "ram_avail": 100 * 1024 * 1024 * 1024,
        "registry": {
            r"HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid": "99999999-8888-7777-6666-555555555555",
            r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\CurrentBuild": "26200",
            r"HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0\ProcessorNameString": "Workstation 32-Core Xeon Lab",
        },
    },
}


def _u64_to_f64(bits: int) -> float:
    return struct.unpack("<d", struct.pack("<Q", bits & U64_MASK))[0]


def _f64_to_u64(val: float) -> int:
    return struct.unpack("<Q", struct.pack("<d", val))[0]


class FullLoggingWin32MockEnv(LoggingWin32MockEnv):
    """Extends LoggingWin32MockEnv with GetSystemInfo/GlobalMemoryStatusEx logs and log2."""

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.xmm0_in: int = 0
        self.xmm0_out: Optional[int] = None

    def dispatch(self, dll: str, symbol: str, ctx: MockCallContext) -> None:
        low_dll = dll.lower()
        self.xmm0_out = None

        if low_dll == "api-ms-win-crt-math-l1-1-0.dll" and symbol == "log2":
            x = _u64_to_f64(self.xmm0_in)
            if x <= 0.0:
                raise HarnessError(f"log2 domain error for x={x}")
            y = math.log2(x)
            self.xmm0_out = _f64_to_u64(y)
            self.call_log.append(f"{dll}!{symbol}")
            self.api_trace.append(
                ApiCallRecord(
                    seq=len(self.api_trace) + 1,
                    caller_fn=self.current_fn,
                    call_va=f"0x{self.current_call_va:x}",
                    dll=dll,
                    symbol=symbol,
                    args={"xmm0_x": f"{x:.12g}"},
                    outputs={"xmm0_log2": f"{y:.12g}"},
                    ret=f"xmm0={y:.12g}",
                )
            )
            return

        before_len = len(self.api_trace)
        super().dispatch(dll, symbol, ctx)
        if len(self.api_trace) == before_len + 1:
            rec = self.api_trace[-1]
            if low_dll == "kernel32.dll" and symbol == "GetSystemInfo":
                si_va = ctx.get_arg(0)
                if si_va:
                    si = ctx.mem.read(si_va, 48)
                    page_sz = struct.unpack_from("<I", si, 4)[0]
                    cpus = struct.unpack_from("<I", si, 32)[0]
                    rec.args = {"lpSystemInfo": f"0x{si_va:x}"}
                    rec.outputs = {"dwNumberOfProcessors": cpus, "dwPageSize": page_sz}
            elif low_dll == "kernel32.dll" and symbol == "GlobalMemoryStatusEx":
                ms_va = ctx.get_arg(0)
                if ms_va:
                    ms = ctx.mem.read(ms_va, 64)
                    dw_len = struct.unpack_from("<I", ms, 0)[0]
                    ull_total = struct.unpack_from("<Q", ms, 8)[0]
                    rec.args = {"lpBuffer": f"0x{ms_va:x}", "dwLength": dw_len}
                    rec.outputs = {"ullTotalPhys": ull_total}


def make_profile_env(profile_name: str) -> FullLoggingWin32MockEnv:
    if profile_name not in PROFILES:
        raise HarnessError(f"Unknown hardware profile: {profile_name}")
    cfg = PROFILES[profile_name]
    return FullLoggingWin32MockEnv(
        computer_name=cfg["computer_name"],
        volume_serial=cfg["volume_serial"],
        disk_total=cfg["disk_total"],
        disk_free=cfg["disk_free"],
        cpu_count=cfg["cpu_count"],
        page_size=cfg["page_size"],
        ram_total=cfg["ram_total"],
        ram_avail=cfg["ram_avail"],
        registry=dict(cfg["registry"]),
    )


class All10Win32Emulator(ImpureWin32Emulator):
    """Adds SSE2 double ops, rol r/m8,cl, div r/m64, and XMM0 FP IAT dispatch."""

    def __init__(self, pe: LoadedPE64, env: FullLoggingWin32MockEnv) -> None:
        super().__init__(pe, env)
        self.full_env = env

    def _set_xmm_low64(self, idx: int, bits64: int, zero_upper: bool = False) -> None:
        if zero_upper:
            self.xmm[idx] = bits64 & U64_MASK
        else:
            self.xmm[idx] = (self.xmm[idx] & ~U64_MASK) | (bits64 & U64_MASK)

    def _dispatch_iat_trap(self, target_va: int) -> str:
        self.full_env.xmm0_in = self.xmm[0] & U64_MASK
        note = super()._dispatch_iat_trap(target_va)
        if self.full_env.xmm0_out is not None:
            self._set_xmm_low64(0, self.full_env.xmm0_out, zero_upper=False)
            note += f" xmm0={_u64_to_f64(self.xmm[0]):.12g}"
        return note

    def step(self, step_idx: int, record_trace: bool) -> Optional[TraceEvent]:
        instr_va = self.rip
        self.full_env.current_call_va = instr_va
        buf = self._fetch_window(instr_va)
        regs_before = dict(self.regs) if record_trace else {}
        rflags_before = self.rflags if record_trace else 0

        pos = 0
        p66 = False
        pf2 = False
        pf3 = False
        has_rex = False
        rex_w = rex_r = rex_x = rex_b = 0

        while pos < len(buf):
            b = buf[pos]
            if b == 0x66:
                p66 = True
                pos += 1
            elif b == 0xF2:
                pf2 = True
                pos += 1
            elif b == 0xF3:
                pf3 = True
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
        text = ""
        note = ""
        next_rip = instr_va

        # ---- 0xD2 /0 rol r/m8, cl ----
        if op == 0xD2 and not (pf2 or pf3):
            reg_ext, _, dst, pos = self._decode_modrm(buf, pos, instr_va, 0, rex_x, rex_b, 8, has_rex)
            if (reg_ext & 7) != 0:
                raise UnsupportedInstructionError(f"Unsupported 0xD2 /{reg_ext & 7} at 0x{instr_va:x}")
            next_rip = instr_va + pos
            dst = self._finalize_rip_mem(dst, next_rip)
            cnt = self.get_reg(1, 8, False)
            res = self._exec_shift_ext("rol", self._read_op(dst), cnt, 8)
            self._write_op(dst, res)
            text = f"rol {self._op_text(dst)}, cl"
            self._record_op("rol")

        # ---- 0xF7 /6 unsigned div r/m ----
        elif op == 0xF7 and not (pf2 or pf3) and pos < len(buf) and ((buf[pos] >> 3) & 7) == 6:
            _, _, dst, pos = self._decode_modrm(buf, pos, instr_va, 0, rex_x, rex_b, op_bits, has_rex)
            next_rip = instr_va + pos
            dst = self._finalize_rip_mem(dst, next_rip)
            divisor = self._read_op(dst)
            if divisor == 0:
                raise HarnessError(f"Divide by zero at 0x{instr_va:x}")
            lo = self.get_reg(0, op_bits, has_rex)
            hi = self.get_reg(2, op_bits, has_rex)
            dividend = (hi << op_bits) | lo
            quot, rem = divmod(dividend, divisor)
            if quot >= (1 << op_bits):
                raise HarnessError(f"Division overflow at 0x{instr_va:x}")
            self.set_reg(0, quot, op_bits, has_rex)
            self.set_reg(2, rem, op_bits, has_rex)
            text = f"div {self._op_text(dst)}"
            self._record_op("div")

        # ---- 0x0F SSE2 subset ----
        elif op == 0x0F and pos < len(buf):
            op2 = buf[pos]
            pos += 1
            if op2 == 0x11 and not (p66 or pf2 or pf3):  # movups m128, xmm
                reg, mod, dst, pos = self._decode_modrm(buf, pos, instr_va, rex_r, rex_x, rex_b, 64, True)
                next_rip = instr_va + pos
                if mod == 3:
                    self.xmm[dst.idx] = self.xmm[reg]  # type: ignore[union-attr]
                    text = f"movups xmm{dst.idx}, xmm{reg}"  # type: ignore[union-attr]
                else:
                    dst = self._finalize_rip_mem(dst, next_rip)
                    self.mem.write(dst.addr, (self.xmm[reg] & U128_MASK).to_bytes(16, "little"))  # type: ignore[union-attr]
                    text = f"movups xmmword ptr {dst.text}, xmm{reg}"
                self._record_op("movups")

            elif op2 == 0x28 and not (pf2 or pf3):  # movaps / movapd xmm, xmm/m128
                reg, mod, src, pos = self._decode_modrm(buf, pos, instr_va, rex_r, rex_x, rex_b, 64, True)
                next_rip = instr_va + pos
                mnem = "movapd" if p66 else "movaps"
                if mod == 3:
                    self.xmm[reg] = self.xmm[src.idx]  # type: ignore[union-attr]
                    text = f"{mnem} xmm{reg}, xmm{src.idx}"  # type: ignore[union-attr]
                else:
                    src = self._finalize_rip_mem(src, next_rip)
                    val = int.from_bytes(self.mem.read(src.addr, 16), "little")  # type: ignore[union-attr]
                    self.xmm[reg] = val
                    text = f"{mnem} xmm{reg}, xmmword ptr {src.text}"
                self._record_op(mnem)

            elif op2 == 0x10 and pf2:  # movsd xmm, xmm/m64
                reg, mod, src, pos = self._decode_modrm(
                    buf, pos, instr_va, rex_r, rex_x, rex_b, 64, True, mem_bits=64
                )
                next_rip = instr_va + pos
                if mod == 3:
                    self._set_xmm_low64(reg, self.xmm[src.idx], zero_upper=False)  # type: ignore[union-attr]
                    text = f"movsd xmm{reg}, xmm{src.idx}"  # type: ignore[union-attr]
                else:
                    src = self._finalize_rip_mem(src, next_rip)
                    self._set_xmm_low64(reg, self.mem.read_u64(src.addr), zero_upper=True)  # type: ignore[union-attr]
                    text = f"movsd xmm{reg}, qword ptr {src.text}"
                self._record_op("movsd")

            elif op2 == 0x11 and pf2:  # movsd xmm/m64, xmm
                reg, mod, dst, pos = self._decode_modrm(
                    buf, pos, instr_va, rex_r, rex_x, rex_b, 64, True, mem_bits=64
                )
                next_rip = instr_va + pos
                if mod == 3:
                    self._set_xmm_low64(dst.idx, self.xmm[reg], zero_upper=False)  # type: ignore[union-attr]
                    text = f"movsd xmm{dst.idx}, xmm{reg}"  # type: ignore[union-attr]
                else:
                    dst = self._finalize_rip_mem(dst, next_rip)
                    self.mem.write_u64(dst.addr, self.xmm[reg] & U64_MASK)  # type: ignore[union-attr]
                    text = f"movsd qword ptr {dst.text}, xmm{reg}"
                self._record_op("movsd")

            elif op2 == 0x2A and pf2:  # cvtsi2sd xmm, r/m32|r/m64
                int_bits = 64 if rex_w else 32
                reg, _, src, pos = self._decode_modrm(
                    buf, pos, instr_va, rex_r, rex_x, rex_b, int_bits, has_rex, mem_bits=int_bits
                )
                next_rip = instr_va + pos
                src = self._finalize_rip_mem(src, next_rip)
                sval = _sign_ext(self._read_op(src), int_bits)
                self._set_xmm_low64(reg, _f64_to_u64(float(sval)), zero_upper=False)
                text = f"cvtsi2sd xmm{reg}, {self._op_text(src)}"
                self._record_op("cvtsi2sd")

            elif op2 in (0x51, 0x58, 0x59, 0x5E) and pf2:  # sqrtsd, addsd, mulsd, divsd
                reg, mod, src, pos = self._decode_modrm(
                    buf, pos, instr_va, rex_r, rex_x, rex_b, 64, True, mem_bits=64
                )
                next_rip = instr_va + pos
                if mod == 3:
                    rhs = _u64_to_f64(self.xmm[src.idx])  # type: ignore[union-attr]
                    src_txt = f"xmm{src.idx}"  # type: ignore[union-attr]
                else:
                    src = self._finalize_rip_mem(src, next_rip)
                    assert isinstance(src, MemOperand)
                    rhs = _u64_to_f64(self.mem.read_u64(src.addr))
                    src_txt = f"qword ptr {src.text}"
                lhs = _u64_to_f64(self.xmm[reg])
                if op2 == 0x51:
                    if rhs < 0.0:
                        raise HarnessError(f"sqrtsd domain error ({rhs}) at 0x{instr_va:x}")
                    res_f = math.sqrt(rhs)
                    mnem = "sqrtsd"
                elif op2 == 0x58:
                    res_f = lhs + rhs
                    mnem = "addsd"
                elif op2 == 0x59:
                    res_f = lhs * rhs
                    mnem = "mulsd"
                else:
                    res_f = lhs / rhs
                    mnem = "divsd"
                self._set_xmm_low64(reg, _f64_to_u64(res_f), zero_upper=False)
                text = f"{mnem} xmm{reg}, {src_txt}"
                self._record_op(mnem)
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


def run_all_10(dll_path: Path, profile_name: str = "default", base: int = 0x200000000) -> Dict[str, Any]:
    pe = load_pe64_image(dll_path, target_base=base)
    env = make_profile_env(profile_name)
    emu = All10Win32Emulator(pe, env)
    cfg = PROFILES[profile_name]
    guid_str = cfg["registry"][r"HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid"]
    guid_bytes = guid_str.encode("ascii")

    def rec_meta(fn: str, res, extra: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "steps": res.steps,
            "callee_saved_ok": res.callee_saved_ok,
            "marker_events": list(res.marker_events),
            **extra,
        }

    # 1) fn01 -> populates .bss cache (g_cached_hwid_raw / g_cached_hwid_hash)
    r01 = emu.call_impure("fn01_fetch_and_store_hwid", [])
    cached_raw = pe.mem.read_cstr(base + BSS_CACHED_HWID_RAW_RVA)
    cached_hash = pe.mem.read_u64(base + BSS_CACHED_HWID_HASH_RVA)

    # 2) fn02 -> hashes MachineGuid buffer from heap
    guid_ptr = env.heap_alloc(pe.mem, len(guid_bytes) + 1, zero=True)
    pe.mem.write(guid_ptr, guid_bytes)
    r02 = emu.call_impure("fn02_hash_hwid_param", [guid_ptr, len(guid_bytes)])
    fn02_hash = r02.rax

    # 3) fn03 -> fills DiskMetrics struct via Win32 disk APIs
    disk_ptr = env.heap_alloc(pe.mem, 40, zero=True)
    r03 = emu.call_impure("fn03_fetch_disk_into_struct", [disk_ptr])
    d_total, d_free, d_fs_id, d_sectors, d_tag = struct.unpack("<QQQQQ", pe.mem.read(disk_ptr, 40))

    # 4) fn04 -> mixes DiskMetrics values from fn03
    r04 = emu.call_impure("fn04_mix_disk_params", [d_total, d_free, d_fs_id])
    fn04_mix = r04.rax & 0xFFFFFFFF

    # 5) fn05 -> derives 16-byte key in-place using fn03's derived_tag
    key_ptr = env.heap_alloc(pe.mem, len(KEY_INPLACE_SEED_BYTES), zero=True)
    pe.mem.write(key_ptr, KEY_INPLACE_SEED_BYTES)
    r05 = emu.call_impure("fn05_derive_hwid_key_inplace", [key_ptr, len(KEY_INPLACE_SEED_BYTES), d_tag])
    fn05_out_hex = pe.mem.read(key_ptr, len(KEY_INPLACE_SEED_BYTES)).hex()

    # 6) fn06 -> system score (double returned in XMM0!)
    emu.xmm[0] = 0
    r06 = emu.call_impure("fn06_fetch_system_score", [])
    fn06_score = _u64_to_f64(emu.xmm[0])

    # 7) fn07 -> folds MachineGuid + total_bytes (triggers real VMProtect SDK IAT_TRAP markers!)
    crc_ptr = env.heap_alloc(pe.mem, 8, zero=True)
    fold_ptr = env.heap_alloc(pe.mem, 8, zero=True)
    r07 = emu.call_impure("fn07_fold_hwid_and_disk", [guid_ptr, d_total, crc_ptr, fold_ptr])
    fn07_crc = struct.unpack("<I", pe.mem.read(crc_ptr, 4))[0]
    fn07_folded = pe.mem.read_u64(fold_ptr)

    # 8) fn08 -> host info scramble
    host_buf = env.heap_alloc(pe.mem, 64, zero=True)
    r08 = emu.call_impure("fn08_fetch_and_scramble_hostinfo", [host_buf, 64])
    fn08_scrambled = pe.mem.read_cstr(host_buf)

    # 9) fn09 -> CPU/RAM fingerprint (4 Feistel rounds)
    r09 = emu.call_impure("fn09_fetch_cpu_ram_fingerprint", [FN09_SALT])
    fn09_fp = r09.rax

    # 10) fn10 -> reads .bss cache from fn01 + outputs of fn02, fn03, fn04, fn07, fn09
    state_ptr = env.heap_alloc(pe.mem, 88, zero=True)
    pe.mem.write_u64(state_ptr + 0x00, fn02_hash)
    pe.mem.write(state_ptr + 0x08, pe.mem.read(disk_ptr, 40))
    pe.mem.write_u32(state_ptr + 0x30, fn04_mix)
    pe.mem.write_u32(state_ptr + 0x34, fn07_crc)
    pe.mem.write_u64(state_ptr + 0x38, fn07_folded)
    pe.mem.write_u64(state_ptr + 0x40, fn09_fp)
    r10 = emu.call_impure("fn10_update_session_state", [state_ptr, FN10_EXTRA_ROUNDS])
    fn10_token = pe.mem.read_u64(state_ptr + 0x48)
    fn10_checksum, fn10_flags = struct.unpack("<II", pe.mem.read(state_ptr + 0x50, 8))

    fn_results = {
        "fn01_fetch_and_store_hwid": rec_meta("fn01", r01, {
            "cached_hwid_raw": cached_raw,
            "cached_hwid_hash": f"0x{cached_hash:016x}",
        }),
        "fn02_hash_hwid_param": rec_meta("fn02", r02, {
            "hash": f"0x{fn02_hash:016x}",
        }),
        "fn03_fetch_disk_into_struct": rec_meta("fn03", r03, {
            "total_bytes": d_total,
            "free_bytes": d_free,
            "fs_id": f"0x{d_fs_id:08x}",
            "raw_block_sectors": d_sectors,
            "derived_tag": f"0x{d_tag:016x}",
        }),
        "fn04_mix_disk_params": rec_meta("fn04", r04, {
            "mix": f"0x{fn04_mix:08x}",
        }),
        "fn05_derive_hwid_key_inplace": rec_meta("fn05", r05, {
            "seed_ascii": KEY_INPLACE_SEED_BYTES.decode("ascii"),
            "derived_hex": fn05_out_hex,
        }),
        "fn06_fetch_system_score": rec_meta("fn06", r06, {
            "score": fn06_score,
        }),
        "fn07_fold_hwid_and_disk": rec_meta("fn07", r07, {
            "ret": r07.rax,
            "out_crc": f"0x{fn07_crc:08x}",
            "out_folded": f"0x{fn07_folded:016x}",
        }),
        "fn08_fetch_and_scramble_hostinfo": rec_meta("fn08", r08, {
            "scrambled_host": fn08_scrambled,
        }),
        "fn09_fetch_cpu_ram_fingerprint": rec_meta("fn09", r09, {
            "salt": f"0x{FN09_SALT:08x}",
            "fingerprint": f"0x{fn09_fp:016x}",
        }),
        "fn10_update_session_state": rec_meta("fn10", r10, {
            "extra_rounds": FN10_EXTRA_ROUNDS,
            "popcount_ret": r10.rax,
            "session_token": f"0x{fn10_token:016x}",
            "checksum": f"0x{fn10_checksum:08x}",
            "flags": f"0x{fn10_flags:02x}",
        }),
    }
    total_steps = sum(v["steps"] for v in fn_results.values())
    all_callee_ok = all(v["callee_saved_ok"] for v in fn_results.values())
    return {
        "schema": "re_lab.win_all10_emu.v1",
        "dll": dll_path.name,
        "profile": profile_name,
        "loaded_base": f"0x{pe.loaded_base:x}",
        "relocs_applied": pe.relocs_applied,
        "null_page_mapped": pe.mem.find_region(0, 1) is not None,
        "exports_executed": len(fn_results),
        "total_steps": total_steps,
        "all_callee_saved_ok": all_callee_ok,
        "api_call_count": len(env.api_trace),
        "functions": fn_results,
        "api_calls": [rec.to_dict() for rec in env.api_trace],
    }


def _parse_int(s: str) -> int:
    return int(s, 0)


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(description="Emulate all 10/10 functions of vmp_c_demo_sdk.dll")
    p.add_argument("--dll", type=Path, default=_THIS_DIR.parent / "vmp_c_demo_sdk.dll")
    p.add_argument("--base", type=_parse_int, default=0x200000000)
    p.add_argument("--profile", choices=sorted(PROFILES.keys()), default="default")
    p.add_argument("--all-profiles", action="store_true", help="Run default, minimal-vm, and high-spec")
    p.add_argument("--write-json", type=Path, default=None, help="Write compact JSON output")
    p.add_argument("--json", action="store_true")
    args = p.parse_args(argv)

    try:
        if args.all_profiles:
            payload: Dict[str, Any] = {
                "schema": "re_lab.win_all10_emu_profiles.v1",
                "dll": args.dll.name,
                "loaded_base": f"0x{args.base:x}",
                "profiles": {
                    name: run_all_10(args.dll, name, args.base)
                    for name in ("default", "minimal-vm", "high-spec")
                },
            }
        else:
            payload = run_all_10(args.dll, args.profile, args.base)

        if args.write_json is not None:
            args.write_json.parent.mkdir(parents=True, exist_ok=True)
            args.write_json.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

        if args.json:
            print(json.dumps(payload, indent=2))
        elif args.all_profiles:
            print(f"=== All 10/10 WinPE64 Emulation ({args.dll.name} @ 0x{args.base:x}) ===")
            for pname, rep in payload["profiles"].items():
                f = rep["functions"]
                print(
                    f"[{pname:10s}] steps={rep['total_steps']:5d} api={rep['api_call_count']:2d} "
                    f"callee={'OK' if rep['all_callee_saved_ok'] else 'BAD'} "
                    f"score={f['fn06_fetch_system_score']['score']:.6f} "
                    f"fp={f['fn09_fetch_cpu_ram_fingerprint']['fingerprint']} "
                    f"tok={f['fn10_update_session_state']['session_token']} "
                    f"flags={f['fn10_update_session_state']['flags']}"
                )
        else:
            rep = payload
            print(f"=== All 10/10 WinPE64 Emulation: profile={rep['profile']} ({rep['total_steps']} steps, {rep['api_call_count']} API calls) ===")
            for name, v in rep["functions"].items():
                print(f"  {name:34s} steps={v['steps']:4d} callee={'OK' if v['callee_saved_ok'] else 'BAD'} -> { {k: x for k, x in v.items() if k not in ('steps','callee_saved_ok')} }")
        return 0
    except HarnessError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
