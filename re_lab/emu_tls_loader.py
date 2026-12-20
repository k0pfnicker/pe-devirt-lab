#!/usr/bin/env python3
"""Live Windows-loader-order emulator for PE64 TLS callbacks (Wave 16).

Loads our own harmless re_lab/toy_tls_demo.dll at relocated base 0x200000000
(DIR64 relocations applied, Null-Page unmapped), parses IMAGE_TLS_DIRECTORY64
and its relocated AddressOfCallBacks array via struct, provisions a minimal
GS:[0x58] TEB.ThreadLocalStoragePointer slot for native .tls access, and runs:
  Callback[0] -> Callback[1] -> ... -> DllMain(DLL_PROCESS_ATTACH)
  -> tls_get_count() -> tls_get_log(buf, 16)

Distinguishes custom callbacks (tls_cb_stage1, tls_cb_stage2) from MinGW-CRT
callbacks (__dyn_tls_init, __dyn_tls_dtor) and records per-stage .bss / TLS
snapshots into re_lab/traces/tls_init_timeline.json.

Zero VMProtect disassembly, zero anti-debug/evasion tricks, zero pip packages.
"""

from __future__ import annotations

import argparse
import json
import re
import struct
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

from mini_x64_emu import (  # noqa: E402
    EmulationLimitError,
    MiniX64Emulator,
    MockCallContext,
    REG64_NAMES,
    U64_MASK,
    _sign_ext,
)
from win_pe_emu_harness import (  # noqa: E402
    HarnessError,
    LoadedPE64,
    PROT_R,
    PROT_W,
    Win32MockEnv,
    load_pe64_image,
)

DLL_PROCESS_ATTACH = 1
GS_TLS_BASE = 0x00007FFF00300000
GS_TLS_SIZE = 0x1000
GS_TLS_SLOT_OFFSET = 0x100


class TlsMockEnv(Win32MockEnv):
    """Minimal safe mocks for MinGW CRT critical-section calls in __dyn_tls_init."""

    def __init__(self) -> None:
        super().__init__()
        self.crt_calls: List[str] = []

    def dispatch(self, dll: str, symbol: str, ctx: MockCallContext) -> None:
        if dll.lower() == "kernel32.dll" and symbol in (
            "InitializeCriticalSection",
            "DeleteCriticalSection",
            "EnterCriticalSection",
            "LeaveCriticalSection",
        ):
            self.crt_calls.append(f"{dll}!{symbol}")
            self.call_log.append(f"{dll}!{symbol}")
            ctx.set_ret(0)
            return
        if dll.lower() == "kernel32.dll" and symbol == "GetLastError":
            self.crt_calls.append(f"{dll}!{symbol}")
            self.call_log.append(f"{dll}!{symbol}")
            ctx.set_ret(0)
            return
        super().dispatch(dll, symbol, ctx)


def _load_nm_symbols(dll_path: Path) -> Dict[int, str]:
    """Optional read-only symbol labels from mingw nm (gracefully empty if stripped)."""
    try:
        out = subprocess.run(
            ["x86_64-w64-mingw32-nm", str(dll_path)],
            capture_output=True,
            text=True,
            check=False,
        ).stdout
    except OSError:
        return {}
    syms: Dict[int, str] = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 3 and re.fullmatch(r"[0-9a-fA-F]+", parts[0]):
            addr = int(parts[0], 16)
            sym = parts[2]
            if sym.startswith("."):
                continue
            # Prefer real uppercase exported/global symbols over local duplicates
            if addr not in syms or parts[1].isupper():
                syms[addr] = sym
    return syms


def parse_tls_directory64(dll_path: Path, pe: LoadedPE64) -> Dict[str, Any]:
    """Parses DataDirectory[9] (IMAGE_TLS_DIRECTORY64) and relocated callbacks."""
    data = dll_path.read_bytes()
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    opt_off = e_lfanew + 4 + 20
    opt_magic = struct.unpack_from("<H", data, opt_off)[0]
    if opt_magic != 0x20B:
        raise HarnessError(f"Expected PE32+ (0x20b), got 0x{opt_magic:x}")
    entry_rva = struct.unpack_from("<I", data, opt_off + 16)[0]
    image_base_disk = struct.unpack_from("<Q", data, opt_off + 24)[0]
    dd_off = opt_off + 112
    tls_rva, tls_size = struct.unpack_from("<II", data, dd_off + 9 * 8)
    if tls_rva == 0 or tls_size < 40:
        raise HarnessError(f"Missing/invalid TLS directory: rva=0x{tls_rva:x}, size=0x{tls_size:x}")

    tls_va = pe.loaded_base + tls_rva
    raw_start, raw_end, addr_idx, addr_cbs, zero_fill, chars = struct.unpack(
        "<QQQQII", pe.mem.read(tls_va, 40)
    )
    if raw_end < raw_start:
        raise HarnessError("Invalid TLS raw data range")

    # Collect DIR64 relocations hitting IMAGE_TLS_DIRECTORY64 or callback array
    cb_ptrs: List[Dict[str, Any]] = []
    idx = 0
    while idx < 64:
        slot_va = addr_cbs + idx * 8
        ptr = pe.mem.read_u64(slot_va)
        if ptr == 0:
            break
        rva = ptr - pe.loaded_base
        cb_ptrs.append({
            "index": idx,
            "slot_va": f"0x{slot_va:x}",
            "slot_rva": f"0x{slot_va - pe.loaded_base:x}",
            "callback_va": f"0x{ptr:x}",
            "callback_rva": f"0x{rva:x}",
            "callback_va_int": ptr,
            "callback_rva_int": rva,
        })
        idx += 1

    return {
        "image_base_disk": f"0x{image_base_disk:x}",
        "entry_point_rva": f"0x{entry_rva:x}",
        "tls_dir_rva": f"0x{tls_rva:x}",
        "tls_dir_size": tls_size,
        "tls_dir_va": f"0x{tls_va:x}",
        "start_of_raw_data_va": f"0x{raw_start:x}",
        "end_of_raw_data_va": f"0x{raw_end:x}",
        "raw_data_len": raw_end - raw_start,
        "address_of_index_va": f"0x{addr_idx:x}",
        "address_of_index_rva": f"0x{addr_idx - pe.loaded_base:x}",
        "address_of_callbacks_va": f"0x{addr_cbs:x}",
        "address_of_callbacks_rva": f"0x{addr_cbs - pe.loaded_base:x}",
        "size_of_zero_fill": zero_fill,
        "characteristics": f"0x{chars:x}",
        "callbacks": cb_ptrs,
        "_raw_start": raw_start,
        "_raw_end": raw_end,
        "_addr_idx": addr_idx,
        "_zero_fill": zero_fill,
    }


def _find_section_zero_ranges(dll_path: Path) -> Dict[str, Tuple[int, int]]:
    data = dll_path.read_bytes()
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    nsec = struct.unpack_from("<H", data, e_lfanew + 6)[0]
    opt_size = struct.unpack_from("<H", data, e_lfanew + 20)[0]
    sh_off = e_lfanew + 4 + 20 + opt_size
    out: Dict[str, Tuple[int, int]] = {}
    for i in range(nsec):
        off = sh_off + i * 40
        name = data[off : off + 8].split(b"\x00", 1)[0].decode("ascii", errors="replace")
        vsize, va = struct.unpack_from("<II", data, off + 8)
        out[name] = (va, va + vsize)
    return out


class TlsLoaderEmulator(MiniX64Emulator):
    """Extends MiniX64Emulator with GS:[0x58] native Win64 TLS slot access."""

    def __init__(self, pe: LoadedPE64, tls_info: Dict[str, Any], env: TlsMockEnv) -> None:
        super().__init__(pe, env)
        self.tls_env = env
        self.tls_slot_va = GS_TLS_BASE + GS_TLS_SLOT_OFFSET
        pe.mem.map_region(GS_TLS_BASE, GS_TLS_SIZE, PROT_R | PROT_W, "TEB_TLS_ARRAY")
        # Slot[0] points to the per-thread copy of .tls template bytes.
        pe.mem.write_u64(GS_TLS_BASE, self.tls_slot_va)
        raw_len = tls_info["_raw_end"] - tls_info["_raw_start"]
        if raw_len > 0:
            template = pe.mem.read(tls_info["_raw_start"], raw_len)
            pe.mem.write(self.tls_slot_va, template)
        pe.mem.write(tls_info["_addr_idx"], struct.pack("<I", 0))

    def step(self, step_idx: int, record_trace: bool) -> Any:
        instr_va = self.rip
        buf = self._fetch_window(instr_va)
        # Handle `65 48 8b <modrm> 25 58 00 00 00` (`mov reg64, QWORD PTR gs:0x58`)
        if (
            len(buf) >= 9
            and buf[0] == 0x65
            and buf[1] == 0x48
            and buf[2] == 0x8B
            and (buf[3] & 0xC7) == 0x04
            and buf[4] == 0x25
            and struct.unpack_from("<I", buf, 5)[0] == 0x58
        ):
            reg_idx = (buf[3] >> 3) & 7
            self.mem.fetch(instr_va, 9)
            self.regs[REG64_NAMES[reg_idx]] = GS_TLS_BASE
            self._record_op("mov")
            self.rip = instr_va + 9
            return None
        # Handle `E8 rel32` (`call rel32`)
        if len(buf) >= 5 and buf[0] == 0xE8:
            rel32 = _sign_ext(struct.unpack_from("<I", buf, 1)[0], 32)
            fallthrough = instr_va + 5
            self.mem.fetch(instr_va, 5)
            self._push64(fallthrough)
            self._record_op("call")
            self.rip = (fallthrough + rel32) & U64_MASK
            return None
        # Handle `C6 /0` (`mov r/m8, imm8`), `88 /r` (`mov r/m8, r8`), `C7 /0` (`mov r/m32/64, imm32`)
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
        if pos < len(buf) and buf[pos] == 0x88:
            reg_idx, _, dst, next_pos = self._decode_modrm(
                buf, pos + 1, instr_va, rex_r, rex_x, rex_b, 8, has_rex
            )
            next_rip = instr_va + next_pos
            dst = self._finalize_rip_mem(dst, next_rip)
            val = self.get_reg(reg_idx, 8, has_rex)
            self.mem.fetch(instr_va, next_pos)
            self._write_op(dst, val & 0xFF)
            self._record_op("mov")
            self.rip = next_rip
            return None
        if pos < len(buf) and buf[pos] == 0xC6:
            reg_ext, _, dst, next_pos = self._decode_modrm(
                buf, pos + 1, instr_va, 0, rex_x, rex_b, 8, has_rex
            )
            if (reg_ext & 7) == 0 and next_pos + 1 <= len(buf):
                imm8 = buf[next_pos]
                next_pos += 1
                next_rip = instr_va + next_pos
                dst = self._finalize_rip_mem(dst, next_rip)
                self.mem.fetch(instr_va, next_pos)
                self._write_op(dst, imm8)
                self._record_op("mov")
                self.rip = next_rip
                return None
        if pos < len(buf) and buf[pos] == 0xC7:
            op_bits = 64 if rex_w else 32
            reg_ext, _, dst, next_pos = self._decode_modrm(
                buf, pos + 1, instr_va, 0, rex_x, rex_b, op_bits, has_rex
            )
            if (reg_ext & 7) == 0 and next_pos + 4 <= len(buf):
                imm_raw = struct.unpack_from("<I", buf, next_pos)[0]
                next_pos += 4
                next_rip = instr_va + next_pos
                dst = self._finalize_rip_mem(dst, next_rip)
                val = (_sign_ext(imm_raw, 32) & U64_MASK) if op_bits == 64 else imm_raw
                self.mem.fetch(instr_va, next_pos)
                self._write_op(dst, val)
                self._record_op("mov")
                self.rip = next_rip
                return None
        return super().step(step_idx, record_trace)

    def call_x64(self, entry_va: int, args: Tuple[int, ...] = (), max_steps: int = 5000) -> Dict[str, Any]:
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
        arg_regs = ("rcx", "rdx", "r8", "r9")
        for rname, val in zip(arg_regs, args):
            self.regs[rname] = val & U64_MASK
        rsp_start = self.pe.initial_rsp
        self.regs["rsp"] = rsp_start
        self.pe.mem.write_u64(rsp_start, self.pe.ret_sentinel)

        self.rip = entry_va
        steps = 0
        while self.rip != self.pe.ret_sentinel:
            if steps >= max_steps:
                raise EmulationLimitError(f"Exceeded {max_steps} steps at 0x{entry_va:x}")
            self.step(steps, record_trace=False)
            steps += 1

        callee_ok = all(self.regs[k] == v for k, v in saved_init.items()) and (
            self.regs["rsp"] == rsp_start + 8
        )
        return {
            "entry_va": f"0x{entry_va:x}",
            "exit_va": f"0x{self.rip:x}",
            "rax_u64": self.regs["rax"] & U64_MASK,
            "rax_u32": self.regs["rax"] & 0xFFFFFFFF,
            "x64_steps": steps,
            "callee_saved_ok": callee_ok,
        }


def _snapshot_bss_and_tls(
    pe: LoadedPE64,
    emu: TlsLoaderEmulator,
    bss_addrs: Dict[str, Optional[int]],
    tls_val_offset: int = 8,
) -> Dict[str, Any]:
    snap: Dict[str, Any] = {
        "thread_tls_val": f"0x{struct.unpack('<I', pe.mem.read(emu.tls_slot_va + tls_val_offset, 4))[0]:x}",
    }
    if bss_addrs.get("g_tls_log") is not None:
        raw_log = pe.mem.read(bss_addrs["g_tls_log"], 16)
        snap["g_tls_log"] = raw_log.split(b"\x00", 1)[0].decode("ascii", errors="replace")
    if bss_addrs.get("g_tls_count") is not None:
        snap["g_tls_count"] = struct.unpack("<I", pe.mem.read(bss_addrs["g_tls_count"], 4))[0]
    if bss_addrs.get("g_dllmain_flag") is not None:
        snap["g_dllmain_flag"] = struct.unpack("<I", pe.mem.read(bss_addrs["g_dllmain_flag"], 4))[0]
    if bss_addrs.get("g_tls_val_snapshot") is not None:
        snap["g_tls_val_snapshot"] = f"0x{struct.unpack('<I', pe.mem.read(bss_addrs['g_tls_val_snapshot'], 4))[0]:x}"
    return snap


def run_tls_loader(dll_path: Path, base: int = 0x200000000) -> Dict[str, Any]:
    pe = load_pe64_image(dll_path, target_base=base)
    tls_info = parse_tls_directory64(dll_path, pe)
    env = TlsMockEnv()
    emu = TlsLoaderEmulator(pe, tls_info, env)

    nm_syms = _load_nm_symbols(dll_path)
    disk_base = int(tls_info["image_base_disk"], 16)
    sym_by_rva = {addr - disk_base: name for addr, name in nm_syms.items() if addr >= disk_base}

    name_to_rva = {s: r for r, s in sym_by_rva.items()}
    bss_addrs = {
        key: (pe.loaded_base + name_to_rva[key]) if key in name_to_rva else None
        for key in ("g_tls_log", "g_tls_count", "g_dllmain_flag", "g_tls_val_snapshot")
    }
    sections = _find_section_zero_ranges(dll_path)
    bss_range = sections.get(".bss")
    dllmain_rva = name_to_rva.get("DllMain")
    if dllmain_rva is None:
        raise HarnessError("Could not locate DllMain symbol in toy_tls_demo.dll")

    # Classify callbacks and emulate full Windows loader order
    stages: List[Dict[str, Any]] = []
    callbacks_meta: List[Dict[str, Any]] = []

    def snapshot_bss_bytes() -> bytes:
        if not bss_range:
            return b""
        return pe.mem.read(pe.loaded_base + bss_range[0], bss_range[1] - bss_range[0])

    all_callee_ok = True
    for cb in tls_info["callbacks"]:
        rva = cb["callback_rva_int"]
        va = cb["callback_va_int"]
        sym = sym_by_rva.get(rva, f"sub_{rva:x}")
        origin = "mingw_crt" if sym.startswith("__dyn_tls_") or sym.startswith("__mingw_") else "custom"
        crt_before = len(env.crt_calls)
        bss_before = snapshot_bss_bytes()
        run = emu.call_x64(va, args=(pe.loaded_base, DLL_PROCESS_ATTACH, 0))
        bss_after = snapshot_bss_bytes()
        mutated_offsets = [
            f"0x{bss_range[0] + i:x}"
            for i in range(len(bss_before))
            if bss_before[i] != bss_after[i]
        ] if bss_range else []
        all_callee_ok = all_callee_ok and run["callee_saved_ok"]
        cb_entry = {
            "index": cb["index"],
            "slot_va": cb["slot_va"],
            "slot_rva": cb["slot_rva"],
            "callback_va": cb["callback_va"],
            "callback_rva": cb["callback_rva"],
            "symbol": sym,
            "origin": origin,
        }
        callbacks_meta.append(cb_entry)
        stages.append({
            "stage": f"tls_callback_{cb['index']}",
            "kind": "tls_callback",
            "origin": origin,
            "symbol": sym,
            "va": cb["callback_va"],
            "rva": cb["callback_rva"],
            "reason": "DLL_PROCESS_ATTACH (1)",
            "x64_steps": run["x64_steps"],
            "callee_saved_ok": run["callee_saved_ok"],
            "crt_calls": env.crt_calls[crt_before:],
            "bss_mutated_byte_count": len(mutated_offsets),
            "bss_mutated_rvas_sample": mutated_offsets[:12],
            "state": _snapshot_bss_and_tls(pe, emu, bss_addrs),
        })

    # DllMain(hinstDLL, DLL_PROCESS_ATTACH, NULL)
    bss_before = snapshot_bss_bytes()
    dm_run = emu.call_x64(pe.loaded_base + dllmain_rva, args=(pe.loaded_base, DLL_PROCESS_ATTACH, 0))
    bss_after = snapshot_bss_bytes()
    dm_mutated = [
        f"0x{bss_range[0] + i:x}"
        for i in range(len(bss_before))
        if bss_before[i] != bss_after[i]
    ] if bss_range else []
    all_callee_ok = all_callee_ok and dm_run["callee_saved_ok"]
    stages.append({
        "stage": "dllmain",
        "kind": "dllmain",
        "origin": "custom",
        "symbol": "DllMain",
        "va": f"0x{pe.loaded_base + dllmain_rva:x}",
        "rva": f"0x{dllmain_rva:x}",
        "reason": "DLL_PROCESS_ATTACH (1)",
        "ret": f"0x{dm_run['rax_u32']:x}",
        "x64_steps": dm_run["x64_steps"],
        "callee_saved_ok": dm_run["callee_saved_ok"],
        "crt_calls": [],
        "bss_mutated_byte_count": len(dm_mutated),
        "bss_mutated_rvas_sample": dm_mutated[:12],
        "state": _snapshot_bss_and_tls(pe, emu, bss_addrs),
    })

    # Export verification: tls_get_count() and tls_get_log(buf, 16)
    cnt_run = emu.call_x64(pe.exports["tls_get_count"])
    all_callee_ok = all_callee_ok and cnt_run["callee_saved_ok"]
    out_buf_va = pe.heap_base
    pe.mem.write(out_buf_va, b"\x00" * 16)
    log_run = emu.call_x64(pe.exports["tls_get_log"], args=(out_buf_va, 16))
    all_callee_ok = all_callee_ok and log_run["callee_saved_ok"]
    final_log = pe.mem.read_cstr(out_buf_va)

    tls_dir_public = {k: v for k, v in tls_info.items() if not k.startswith("_") and k != "callbacks"}
    tls_dir_public["callbacks"] = callbacks_meta

    return {
        "schema": "re_lab.tls_init_timeline.v1",
        "dll": dll_path.name,
        "loaded_base": f"0x{pe.loaded_base:x}",
        "relocs_applied": pe.relocs_applied,
        "null_page_mapped": pe.mem.find_region(0, 1) is not None,
        "gs_tls_base": f"0x{GS_TLS_BASE:x}",
        "tls_directory": tls_dir_public,
        "custom_callback_count": sum(1 for c in callbacks_meta if c["origin"] == "custom"),
        "crt_callback_count": sum(1 for c in callbacks_meta if c["origin"] == "mingw_crt"),
        "stages": stages,
        "final_tls_count": cnt_run["rax_u32"],
        "final_tls_log_len": log_run["rax_u32"],
        "final_tls_log": final_log,
        "total_x64_steps": sum(s["x64_steps"] for s in stages) + cnt_run["x64_steps"] + log_run["x64_steps"],
        "callee_saved_ok": all_callee_ok,
    }


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(description="PE64 TLS callback + DllMain startup emulator")
    p.add_argument("--dll", type=Path, default=_THIS_DIR / "toy_tls_demo.dll")
    p.add_argument("--base", type=lambda s: int(s, 0), default=0x200000000)
    p.add_argument("--write-json", type=Path, default=None)
    p.add_argument("--json", action="store_true")
    args = p.parse_args(argv)

    try:
        payload = run_tls_loader(args.dll, args.base)
        if args.write_json is not None:
            args.write_json.parent.mkdir(parents=True, exist_ok=True)
            args.write_json.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            print(
                f"=== TLS Loader ({payload['dll']}) base={payload['loaded_base']} "
                f"relocs={payload['relocs_applied']} custom={payload['custom_callback_count']} "
                f"crt={payload['crt_callback_count']} log={payload['final_tls_log']!r} "
                f"count={payload['final_tls_count']} callee={'OK' if payload['callee_saved_ok'] else 'BAD'} ==="
            )
            for s in payload["stages"]:
                st = s["state"]
                print(
                    f"  [{s['stage']:<14}] {s['origin']:<9} {s['symbol']:<16} @ {s['va']} "
                    f"steps={s['x64_steps']:3d} mut={s['bss_mutated_byte_count']:2d}B "
                    f"log={st.get('g_tls_log', '?')!r} cnt={st.get('g_tls_count', '?')} "
                    f"tls_val={st.get('thread_tls_val', '?')} dm_flag={st.get('g_dllmain_flag', '?')}"
                )
        return 0
    except HarnessError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
