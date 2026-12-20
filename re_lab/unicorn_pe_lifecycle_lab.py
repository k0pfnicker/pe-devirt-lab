#!/usr/bin/env python3
"""Unified Unicorn-2 PE64 lifecycle harness (TLS, Forward/Delay, SEH, `.rsrc`).

Combines four Windows PE64 loader scenarios inside ONE reusable Unicorn 2.1.4
engine (`UnicornPeLifecycleEngine`, `DIR64` relocations, unmapped Null-Page,
strict `R/W/X` mapping, `IAT_TRAP` -> existing MockEnv dispatch, native
`GS_BASE` TLS segment, hardware `#DE`/AV fault capture, and full 8-register
callee-saved verification):
  1. `tls`:       `toy_tls_demo.dll` @ `0x200000000` (`gs:[0x58]` native TLS,
                  `tls_cb_stage1 -> tls_cb_stage2 -> __dyn_tls_init ->
                  __dyn_tls_dtor -> DllMain`, `count=3`, `log='12M'`).
  2. `fwd-delay`: `toy_fwd_proxy.dll` @ `0x200000000` + `toy_fwd_provider.dll`
                  @ `0x210000000` (export forwarders + `Entry 13` cold/warm
                  delay-load patching `hmod` and delay-IAT live).
  3. `seh`:       `toy_eh_demo.dll` @ `0x200000000` (normal `0x159`, real
                  Unicorn AV `0xc0000005` -> `0x31dd0005`, real Unicorn `#DE`
                  Div0 `0xc0000094` -> `0x31dd0094`, plus unhandled negative).
  4. `rsrc`:      `toy_rsrc_demo.dll` @ `0x200000000` (`FindResourceA`/
                  `SizeofResource`/`LoadResource`/`LockResource` from parsed
                  `.rsrc` tree -> `size(101)=34`, `hash(101)=0xad1243b4`,
                  negative `res_id=999 -> 0`).

Cross-validates all 4/4 scenarios bit-for-bit against the pure-Python reference
labs (`emu_tls_loader.py`, `emu_multi_dll_loader.py`, `emu_unwind_walker.py`,
`pe_rsrc_parser_and_emu.py`, read-only) and measures wall-time speedup.

Zero VMProtect disassembly, zero offensive/anti-debug APIs, zero pip installs.
"""

from __future__ import annotations

import argparse
import json
import os
import struct
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

_THIS_DIR = Path(__file__).resolve().parent
_ROOT_DIR = _THIS_DIR.parent
_VENV_PY = _ROOT_DIR / ".venv" / "bin" / "python"
U64_MASK = (1 << 64) - 1
U32_MASK = 0xFFFFFFFF


def _ensure_venv(argv: Optional[Sequence[str]] = None) -> Optional[int]:
    """Re-executes via project `.venv/bin/python -B` when Unicorn is absent."""
    if os.environ.get("RE_LAB_NO_VENV_REEXEC") == "1":
        return None
    try:
        import unicorn  # noqa: F401
        return None
    except ImportError:
        if not _VENV_PY.is_file():
            return None
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["RE_LAB_NO_VENV_REEXEC"] = "1"
        args = list(sys.argv[1:] if argv is None else argv)
        proc = subprocess.run([str(_VENV_PY), "-B", str(__file__), *args], env=env, check=False)
        return proc.returncode


@dataclass(frozen=True)
class CpuFault:
    """Represents a captured hardware/memory exception raised inside Unicorn 2."""

    code: int
    kind: str
    fault_rip: int
    detail: str


class UnicornMemoryView:
    """Adapts a live Unicorn `Uc` address space to the `MockCallContext.mem` API."""

    def __init__(self, mu: Any) -> None:
        """Wraps a Unicorn engine instance for direct read/write access."""
        self.mu = mu

    def read(self, va: int, size: int) -> bytes:
        """Reads `size` raw bytes from Unicorn virtual memory at `va`."""
        return bytes(self.mu.mem_read(va, size))

    def read_u64(self, va: int) -> int:
        """Reads a little-endian 64-bit integer from Unicorn memory."""
        return struct.unpack("<Q", self.mu.mem_read(va, 8))[0]

    def read_u32(self, va: int) -> int:
        """Reads a little-endian 32-bit integer from Unicorn memory."""
        return struct.unpack("<I", self.mu.mem_read(va, 4))[0]

    def read_cstr(self, va: int, max_len: int = 4096) -> str:
        """Reads a null-terminated ASCII string from Unicorn memory."""
        out = bytearray()
        for i in range(max_len):
            b = bytes(self.mu.mem_read(va + i, 1))[0]
            if b == 0:
                break
            out.append(b)
        return out.decode("ascii", errors="replace")

    def write(self, va: int, data: bytes) -> None:
        """Writes non-empty raw bytes into Unicorn memory at `va`."""
        if data:
            self.mu.mem_write(va, data)

    def write_u64(self, va: int, value: int) -> None:
        """Writes a little-endian 64-bit integer into Unicorn memory."""
        self.mu.mem_write(va, struct.pack("<Q", value & U64_MASK))

    def write_u32(self, va: int, value: int) -> None:
        """Writes a little-endian 32-bit integer into Unicorn memory."""
        self.mu.mem_write(va, struct.pack("<I", value & U32_MASK))


class _PeView:
    """Minimal read-only shim pairing `loaded_base` with `UnicornMemoryView`."""

    def __init__(self, loaded_base: int, mem: UnicornMemoryView) -> None:
        self.loaded_base = loaded_base
        self.mem = mem


class UnicornPeLifecycleEngine:
    """Shared Unicorn-2 PE64 loader supporting multi-DLL, TLS, SEH, and `IAT_TRAP`."""

    def __init__(
        self,
        dll_path: Path,
        *,
        base: int = 0x200000000,
        env: Any = None,
        extra_dlls: Sequence[Tuple[Path, int]] = (),
        capture_faults: bool = False,
    ) -> None:
        """Maps primary (and optional secondary) PE64 DLLs with strict R/W/X perms."""
        if str(_THIS_DIR) not in sys.path:
            sys.path.insert(0, str(_THIS_DIR))
        from unicorn import (
            UC_ARCH_X86,
            UC_HOOK_CODE,
            UC_HOOK_INTR,
            UC_HOOK_MEM_FETCH_UNMAPPED,
            UC_HOOK_MEM_READ_UNMAPPED,
            UC_HOOK_MEM_WRITE_UNMAPPED,
            UC_MODE_64,
            UC_PROT_EXEC,
            UC_PROT_READ,
            UC_PROT_WRITE,
            Uc,
        )
        from unicorn.x86_const import (
            UC_X86_REG_GS_BASE,
            UC_X86_REG_R10,
            UC_X86_REG_R11,
            UC_X86_REG_R12,
            UC_X86_REG_R13,
            UC_X86_REG_R14,
            UC_X86_REG_R15,
            UC_X86_REG_R8,
            UC_X86_REG_R9,
            UC_X86_REG_RAX,
            UC_X86_REG_RBP,
            UC_X86_REG_RBX,
            UC_X86_REG_RCX,
            UC_X86_REG_RDI,
            UC_X86_REG_RDX,
            UC_X86_REG_RIP,
            UC_X86_REG_RSI,
            UC_X86_REG_RSP,
        )
        from win_pe_emu_harness import PROT_R, PROT_W, PROT_X, Win32MockEnv, load_pe64_image

        self.pe = load_pe64_image(dll_path, target_base=base)
        self.base = base
        self.env = Win32MockEnv() if env is None else env
        self.mu = Uc(UC_ARCH_X86, UC_MODE_64)
        self.mem = UnicornMemoryView(self.mu)
        self.pe_view = _PeView(base, self.mem)
        self.capture_faults = capture_faults
        self.pending_fault: Optional[CpuFault] = None
        self.fatal_api_error: Optional[Exception] = None
        self.extra_pes: List[Any] = []

        def _uprot(perms: int) -> int:
            return (
                (UC_PROT_READ if perms & PROT_R else 0)
                | (UC_PROT_WRITE if perms & PROT_W else 0)
                | (UC_PROT_EXEC if perms & PROT_X else 0)
            )

        for r in self.pe.mem.regions:
            self.mu.mem_map(r.base, r.size, _uprot(r.perms))
            self.mu.mem_write(r.base, bytes(r.data))

        for sec_path, sec_base in extra_dlls:
            sec_pe = load_pe64_image(sec_path, target_base=sec_base)
            self.extra_pes.append(sec_pe)
            sec_end = sec_base + sec_pe.size_of_image
            for r in sec_pe.mem.regions:
                if sec_base <= r.base < sec_end:
                    self.mu.mem_map(r.base, r.size, _uprot(r.perms))
                    self.mu.mem_write(r.base, bytes(r.data))

        self._regs = {
            "rax": UC_X86_REG_RAX,
            "rcx": UC_X86_REG_RCX,
            "rdx": UC_X86_REG_RDX,
            "rbx": UC_X86_REG_RBX,
            "rsp": UC_X86_REG_RSP,
            "rbp": UC_X86_REG_RBP,
            "rsi": UC_X86_REG_RSI,
            "rdi": UC_X86_REG_RDI,
            "r8": UC_X86_REG_R8,
            "r9": UC_X86_REG_R9,
            "r10": UC_X86_REG_R10,
            "r11": UC_X86_REG_R11,
            "r12": UC_X86_REG_R12,
            "r13": UC_X86_REG_R13,
            "r14": UC_X86_REG_R14,
            "r15": UC_X86_REG_R15,
            "rip": UC_X86_REG_RIP,
            "gs_base": UC_X86_REG_GS_BASE,
        }
        self._saved_init = (
            ("rbx", 0x1122334455667788),
            ("rbp", 0x2233445566778899),
            ("rdi", 0x33445566778899AA),
            ("rsi", 0x445566778899AABB),
            ("r12", 0x5566778899AABBCC),
            ("r13", 0x66778899AABBCCDD),
            ("r14", 0x778899AABBCCDDEE),
            ("r15", 0x8899AABBCCDDEEFF),
        )
        self._ret_bytes = struct.pack("<Q", self.pe.ret_sentinel)

        self.mu.hook_add(
            UC_HOOK_CODE,
            self._on_iat_trap,
            begin=self.pe.iat_trap_base,
            end=self.pe.iat_trap_base + self.pe.iat_trap_size - 1,
        )
        if capture_faults:
            self.mu.hook_add(UC_HOOK_MEM_READ_UNMAPPED, self._on_unmapped)
            self.mu.hook_add(UC_HOOK_MEM_WRITE_UNMAPPED, self._on_unmapped)
            self.mu.hook_add(UC_HOOK_MEM_FETCH_UNMAPPED, self._on_unmapped)
            self.mu.hook_add(UC_HOOK_INTR, self._on_intr)

    def provision_tls(self, teb_va: int, tls_array_va: int, size: int, template: bytes, slot_off: int, addr_idx_va: int) -> int:
        """Maps TEB + TLS slot array and writes `GS_BASE` for native `gs:[0x58]` reads."""
        from unicorn import UC_PROT_READ, UC_PROT_WRITE

        slot_va = tls_array_va + slot_off
        self.mu.mem_map(teb_va, size, UC_PROT_READ | UC_PROT_WRITE)
        self.mu.mem_map(tls_array_va, size, UC_PROT_READ | UC_PROT_WRITE)
        self.mem.write_u64(teb_va + 0x58, tls_array_va)
        self.mem.write_u64(tls_array_va, slot_va)
        if template:
            self.mem.write(slot_va, template)
        self.mem.write_u32(addr_idx_va, 0)
        self.mu.reg_write(self._regs["gs_base"], teb_va)
        return slot_va

    def _on_iat_trap(self, uc: Any, address: int, _size: int, _ud: Any) -> None:
        """Dispatches `IAT_TRAP` calls into `self.env` and simulates `ret`."""
        from win_pe_emu_harness import MockCallContext

        thunk = self.pe.thunk_map.get(address)
        if thunk is None:
            self.fatal_api_error = RuntimeError(f"Unrecognized IAT trap at 0x{address:x}")
            uc.emu_stop()
            return
        rsp = uc.reg_read(self._regs["rsp"])

        def get_arg(index: int) -> int:
            if index == 0:
                return uc.reg_read(self._regs["rcx"])
            if index == 1:
                return uc.reg_read(self._regs["rdx"])
            if index == 2:
                return uc.reg_read(self._regs["r8"])
            if index == 3:
                return uc.reg_read(self._regs["r9"])
            return self.mem.read_u64((rsp + 0x28 + (index - 4) * 8) & U64_MASK)

        def set_ret(val: int) -> None:
            uc.reg_write(self._regs["rax"], val & U64_MASK)

        ctx = MockCallContext(mem=self.mem, get_arg=get_arg, set_ret=set_ret, env=self.env)
        try:
            self.env.dispatch(thunk.dll, thunk.symbol, ctx)
        except Exception as exc:
            self.fatal_api_error = exc
            uc.emu_stop()
            return
        ret_va = self.mem.read_u64(rsp)
        uc.reg_write(self._regs["rsp"], (rsp + 8) & U64_MASK)
        uc.reg_write(self._regs["rip"], ret_va)

    def _on_unmapped(self, uc: Any, _access: int, addr: int, size: int, _val: int, _ud: Any) -> bool:
        """Captures unmapped-memory access violations (e.g. Null-Page dereferences)."""
        rip = uc.reg_read(self._regs["rip"])
        self.pending_fault = CpuFault(
            code=0xC0000005,
            kind="EXCEPTION_ACCESS_VIOLATION",
            fault_rip=rip,
            detail=f"Unmapped access at 0x{addr:x} (size={size}) from 0x{rip:x}",
        )
        return False

    def _on_intr(self, uc: Any, intno: int, _ud: Any) -> None:
        """Captures hardware `#DE` (`intno == 0`) divide-by-zero traps cleanly."""
        if intno == 0:
            rip = uc.reg_read(self._regs["rip"])
            self.pending_fault = CpuFault(
                code=0xC0000094,
                kind="EXCEPTION_INT_DIVIDE_BY_ZERO",
                fault_rip=rip,
                detail=f"div by zero at 0x{rip:x}",
            )
            uc.emu_stop()

    def snapshot_gprs(self) -> Dict[str, int]:
        """Reads all 16 general-purpose registers from Unicorn."""
        return {name: self.mu.reg_read(self._regs[name]) & U64_MASK for name in self._regs if name not in ("rip", "gs_base")}

    def restore_gprs(self, regs: Dict[str, int]) -> None:
        """Writes all 16 general-purpose registers back into Unicorn."""
        for name, val in regs.items():
            if name in self._regs and name not in ("rip", "gs_base"):
                self.mu.reg_write(self._regs[name], val & U64_MASK)

    def call_va(self, entry_va: int, args: Sequence[int] = ()) -> Dict[str, Any]:
        """Invokes `entry_va` via MS x64 ABI and verifies all callee-saved registers."""
        self.pending_fault = None
        self.fatal_api_error = None
        for rname in ("rax", "rcx", "rdx", "r8", "r9", "r10", "r11"):
            self.mu.reg_write(self._regs[rname], 0)
        for rname, val in self._saved_init:
            self.mu.reg_write(self._regs[rname], val)
        for rname, val in zip(("rcx", "rdx", "r8", "r9"), args):
            self.mu.reg_write(self._regs[rname], val & U64_MASK)
        rsp_start = self.pe.initial_rsp
        self.mu.mem_write(rsp_start, self._ret_bytes)
        self.mu.reg_write(self._regs["rsp"], rsp_start)

        self.mu.emu_start(entry_va, self.pe.ret_sentinel)
        if self.fatal_api_error is not None:
            raise self.fatal_api_error

        callee_ok = all(self.mu.reg_read(self._regs[k]) == v for k, v in self._saved_init) and (
            self.mu.reg_read(self._regs["rsp"]) == rsp_start + 8
        )
        rax = self.mu.reg_read(self._regs["rax"]) & U64_MASK
        return {
            "rax_u64": rax,
            "rax_u32": rax & U32_MASK,
            "callee_saved_ok": callee_ok,
        }

    def call_with_seh(
        self,
        runtime_fns: List[Dict[str, Any]],
        entry_va: int,
        args: Sequence[int] = (),
    ) -> Dict[str, Any]:
        """Executes `entry_va` with live `.pdata/.xdata` SEH unwinding and handler replay."""
        from unicorn import UcError
        from emu_unwind_walker import (
            CTX_OFFSETS,
            CTX_SIZE,
            DISP_CTX_SIZE,
            EXCEPTION_CONTINUE_EXECUTION,
            EXC_REC_SIZE,
            rtl_lookup_function_entry,
            rtl_virtual_unwind_step,
        )

        self.pending_fault = None
        self.fatal_api_error = None
        for rname in ("rax", "rcx", "rdx", "r8", "r9", "r10", "r11"):
            self.mu.reg_write(self._regs[rname], 0)
        for rname, val in self._saved_init:
            self.mu.reg_write(self._regs[rname], val)
        for rname, val in zip(("rcx", "rdx", "r8", "r9"), args):
            self.mu.reg_write(self._regs[rname], val & U64_MASK)
        rsp_start = self.pe.initial_rsp
        self.mu.mem_write(rsp_start, self._ret_bytes)
        self.mu.reg_write(self._regs["rsp"], rsp_start)

        cur_entry = entry_va
        status = "RETURNED_NORMAL"
        exception_info: Optional[Dict[str, Any]] = None
        handler_info: Optional[Dict[str, Any]] = None
        unwind_frames: List[Dict[str, Any]] = []

        for _attempt in range(4):
            self.pending_fault = None
            try:
                self.mu.emu_start(cur_entry, self.pe.ret_sentinel)
            except UcError:
                if self.pending_fault is None:
                    raise
            if self.fatal_api_error is not None:
                raise self.fatal_api_error
            if self.pending_fault is None:
                break

            fault = self.pending_fault
            exception_info = {
                "code": f"0x{fault.code:08x}",
                "kind": fault.kind,
                "fault_rip": f"0x{fault.fault_rip:x}",
                "fault_rva": f"0x{fault.fault_rip - self.base:x}",
                "detail": fault.detail,
            }
            regs = self.snapshot_gprs()
            cur_rip = fault.fault_rip
            found_rf = None
            est_frame = 0
            for _depth in range(16):
                rf = rtl_lookup_function_entry(runtime_fns, self.base, cur_rip)
                if rf is None:
                    break
                if rf["has_ehandler"] and rf["eh_rva"] is not None:
                    found_rf = rf
                    est_frame = regs["rsp"]
                    unwind_frames.append({"action": "EHANDLER_FOUND", "begin_rva": f"0x{rf['begin_rva']:x}"})
                    break
                step_rec = rtl_virtual_unwind_step(self.pe_view, rf, regs, cur_rip)
                cur_rip = step_rec.pop("_ret_rip")
                unwind_frames.append({"action": "UNWOUND_SKIP", "begin_rva": step_rec["begin_rva"]})

            if found_rf is None:
                status = "UNHANDLED_EXCEPTION"
                break

            exc_va = self.pe.heap_base
            ctx_va = exc_va + 0x100
            disp_va = ctx_va + 0x500
            self.mem.write(exc_va, b"\x00" * EXC_REC_SIZE)
            self.mem.write_u32(exc_va, fault.code)
            self.mem.write_u64(exc_va + 0x10, fault.fault_rip)

            self.mem.write(ctx_va, b"\x00" * CTX_SIZE)
            for reg_name, off in CTX_OFFSETS.items():
                self.mem.write_u64(ctx_va + off, cur_rip if reg_name == "rip" else regs[reg_name])

            handler_va = self.base + found_rf["eh_rva"]
            handler_data_va = self.base + found_rf["handler_data_rva"]
            self.mem.write(disp_va, b"\x00" * DISP_CTX_SIZE)
            self.mem.write_u64(disp_va + 0x00, cur_rip)
            self.mem.write_u64(disp_va + 0x08, self.base)
            self.mem.write_u64(disp_va + 0x18, est_frame)
            self.mem.write_u64(disp_va + 0x28, ctx_va)
            self.mem.write_u64(disp_va + 0x30, handler_va)
            self.mem.write_u64(disp_va + 0x38, handler_data_va)

            handler_rsp = ((regs["rsp"] - 0x40) & ~0xF) - 8
            self.mem.write_u64(handler_rsp, self.pe.ret_sentinel)
            self.mu.reg_write(self._regs["rsp"], handler_rsp)
            self.mu.reg_write(self._regs["rcx"], exc_va)
            self.mu.reg_write(self._regs["rdx"], est_frame)
            self.mu.reg_write(self._regs["r8"], ctx_va)
            self.mu.reg_write(self._regs["r9"], disp_va)
            self.pending_fault = None
            self.mu.emu_start(handler_va, self.pe.ret_sentinel)
            disposition = self.mu.reg_read(self._regs["rax"]) & U32_MASK
            if disposition != EXCEPTION_CONTINUE_EXECUTION:
                status = "UNHANDLED_EXCEPTION"
                handler_info = {"handler_va": f"0x{handler_va:x}", "disposition": disposition}
                break

            updated = dict(regs)
            for reg_name, off in CTX_OFFSETS.items():
                if reg_name != "rip":
                    updated[reg_name] = self.mem.read_u64(ctx_va + off)
            new_rip = self.mem.read_u64(ctx_va + CTX_OFFSETS["rip"])
            self.restore_gprs(updated)
            handler_info = {
                "handler_va": f"0x{handler_va:x}",
                "disposition": "ExceptionContinueExecution (0)",
                "resumed_rip": f"0x{new_rip:x}",
                "recovery_rax": f"0x{updated['rax']:x}",
            }
            cur_entry = new_rip
            status = "RECOVERED_BY_SEH"

        rax = self.mu.reg_read(self._regs["rax"]) & U32_MASK
        callee_ok = (status != "UNHANDLED_EXCEPTION") and all(
            self.mu.reg_read(self._regs[k]) == v for k, v in self._saved_init
        ) and (self.mu.reg_read(self._regs["rsp"]) == rsp_start + 8)
        return {
            "status": status,
            "result_u32": rax,
            "result_hex": f"0x{rax:08x}",
            "callee_saved_ok": callee_ok,
            "exception": exception_info,
            "unwind_frame_count": len(unwind_frames),
            "handler": handler_info,
        }


def run_tls_unicorn() -> Dict[str, Any]:
    """Runs `toy_tls_demo.dll` TLS callback + `DllMain` startup order natively in Unicorn 2."""
    from emu_tls_loader import (
        DLL_PROCESS_ATTACH,
        GS_TLS_BASE,
        GS_TLS_SIZE,
        GS_TLS_SLOT_OFFSET,
        TlsMockEnv,
        _load_nm_symbols,
        parse_tls_directory64,
    )

    dll_path = _THIS_DIR / "toy_tls_demo.dll"
    t0 = time.perf_counter()
    env = TlsMockEnv()
    eng = UnicornPeLifecycleEngine(dll_path, base=0x200000000, env=env)
    tls_info = parse_tls_directory64(dll_path, eng.pe)
    raw_len = tls_info["_raw_end"] - tls_info["_raw_start"]
    template = eng.mem.read(tls_info["_raw_start"], raw_len) if raw_len > 0 else b""
    eng.provision_tls(
        teb_va=GS_TLS_BASE,
        tls_array_va=GS_TLS_BASE + 0x2000,
        size=GS_TLS_SIZE,
        template=template,
        slot_off=GS_TLS_SLOT_OFFSET,
        addr_idx_va=tls_info["_addr_idx"],
    )
    nm_syms = _load_nm_symbols(dll_path)
    disk_base = int(tls_info["image_base_disk"], 16)
    sym_by_rva = {addr - disk_base: name for addr, name in nm_syms.items() if addr >= disk_base}
    name_to_rva = {s: r for r, s in sym_by_rva.items()}
    dllmain_rva = name_to_rva["DllMain"]
    g_log_va = eng.base + name_to_rva["g_tls_log"]

    stage_logs: List[Dict[str, Any]] = []
    callee_ok = True
    for cb in tls_info["callbacks"]:
        r = eng.call_va(cb["callback_va_int"], (eng.base, DLL_PROCESS_ATTACH, 0))
        callee_ok = callee_ok and r["callee_saved_ok"]
        stage_logs.append({"symbol": sym_by_rva.get(cb["callback_rva_int"], "?"), "log": eng.mem.read_cstr(g_log_va, 16)})

    dm = eng.call_va(eng.base + dllmain_rva, (eng.base, DLL_PROCESS_ATTACH, 0))
    callee_ok = callee_ok and dm["callee_saved_ok"]
    stage_logs.append({"symbol": "DllMain", "log": eng.mem.read_cstr(g_log_va, 16)})

    cnt = eng.call_va(eng.pe.exports["tls_get_count"])
    out_buf = eng.pe.heap_base
    eng.mem.write(out_buf, b"\x00" * 16)
    lg = eng.call_va(eng.pe.exports["tls_get_log"], (out_buf, 16))
    callee_ok = callee_ok and cnt["callee_saved_ok"] and lg["callee_saved_ok"]
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return {
        "scenario": "tls",
        "dll": dll_path.name,
        "loaded_base": f"0x{eng.base:x}",
        "relocs_applied": eng.pe.relocs_applied,
        "null_page_mapped": eng.pe.mem.find_region(0, 1) is not None,
        "stages": stage_logs,
        "final_tls_count": cnt["rax_u32"],
        "final_tls_log": eng.mem.read_cstr(out_buf, 16),
        "final_tls_log_len": lg["rax_u32"],
        "callee_saved_ok": callee_ok,
        "wall_ms": round(elapsed_ms, 2),
    }


def run_fwd_delay_unicorn() -> Dict[str, Any]:
    """Runs `toy_fwd_proxy.dll` + `toy_fwd_provider.dll` forwarders & delay-load in Unicorn 2."""
    from emu_multi_dll_loader import (
        PROVIDER_BASE,
        PROXY_BASE,
        MultiDllMockEnv,
        _norm_dll,
        parse_delay_imports,
        parse_pe_exports,
        resolve_export,
    )

    proxy_path = _THIS_DIR / "toy_fwd_proxy.dll"
    prov_path = _THIS_DIR / "toy_fwd_provider.dll"
    t0 = time.perf_counter()
    proxy_bytes = proxy_path.read_bytes()
    prov_bytes = prov_path.read_bytes()
    proxy_exp = parse_pe_exports(proxy_bytes, PROXY_BASE)
    prov_exp = parse_pe_exports(prov_bytes, PROVIDER_BASE)
    modules = {_norm_dll(proxy_exp["dll_name"]): proxy_exp, _norm_dll(prov_exp["dll_name"]): prov_exp}
    delay_descs = parse_delay_imports(proxy_bytes, PROXY_BASE)
    d0 = delay_descs[0]
    va_hmod = int(d0["va_hmod"], 16)
    va_iat = int(d0["va_iat"], 16)
    env = MultiDllMockEnv(modules)
    eng = UnicornPeLifecycleEngine(proxy_path, base=PROXY_BASE, env=env, extra_dlls=[(prov_path, PROVIDER_BASE)])

    res_h = resolve_export(modules, "toy_fwd_proxy.dll", "fwd_hash_u32")
    res_m = resolve_export(modules, "toy_fwd_proxy.dll", "fwd_mix_u64")
    c_h = eng.call_va(res_h["va"], (0x12345678,))
    c_m = eng.call_va(res_m["va"], (0x1122334455667788, 0xCAFEBABEDEADBEEF))

    lazy_va = eng.pe.exports["proxy_lazy_hash_u32"]
    hmod_before = eng.mem.read_u64(va_hmod)
    iat_before = eng.mem.read_u64(va_iat)
    ev0 = len(env.events)
    c_cold = eng.call_va(lazy_va, (0x12345678,))
    cold_ev = len(env.events) - ev0
    hmod_after = eng.mem.read_u64(va_hmod)
    iat_after = eng.mem.read_u64(va_iat)

    ev1 = len(env.events)
    c_warm = eng.call_va(lazy_va, (0xDEADBEEF,))
    warm_ev = len(env.events) - ev1
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    callee_ok = all(r["callee_saved_ok"] for r in (c_h, c_m, c_cold, c_warm))
    return {
        "scenario": "fwd-delay",
        "loaded_base": f"0x{PROXY_BASE:x}",
        "provider_base": f"0x{PROVIDER_BASE:x}",
        "relocs_applied": eng.pe.relocs_applied,
        "provider_relocs_applied": eng.extra_pes[0].relocs_applied,
        "null_page_mapped": eng.pe.mem.find_region(0, 1) is not None,
        "fwd_hash_u32": f"0x{c_h['rax_u32']:08x}",
        "fwd_mix_u64": f"0x{c_m['rax_u64']:016x}",
        "hmod_before": f"0x{hmod_before:x}",
        "hmod_after_cold": f"0x{hmod_after:x}",
        "iat_before": f"0x{iat_before:x}",
        "iat_after_cold": f"0x{iat_after:x}",
        "cold_result": f"0x{c_cold['rax_u32']:08x}",
        "cold_events": cold_ev,
        "warm_result": f"0x{c_warm['rax_u32']:08x}",
        "warm_events": warm_ev,
        "callee_saved_ok": callee_ok,
        "wall_ms": round(elapsed_ms, 2),
    }


def run_seh_unicorn() -> Dict[str, Any]:
    """Runs `toy_eh_demo.dll` normal/AV/Div0/unhandled SEH cases live in Unicorn 2."""
    from emu_unwind_walker import parse_runtime_functions

    dll_path = _THIS_DIR / "toy_eh_demo.dll"
    t0 = time.perf_counter()
    dll_bytes = dll_path.read_bytes()
    runtime_fns = parse_runtime_functions(dll_bytes)
    eng = UnicornPeLifecycleEngine(dll_path, base=0x200000000, capture_faults=True)
    eh_outer = eng.pe.exports["eh_outer"]
    eh_unhandled = eng.pe.exports["eh_unhandled_entry"]
    cases = {
        "normal": eng.call_with_seh(runtime_fns, eh_outer, (0, 0x42)),
        "fault_access_violation": eng.call_with_seh(runtime_fns, eh_outer, (1, 0x42)),
        "fault_div_by_zero": eng.call_with_seh(runtime_fns, eh_outer, (2, 0x42)),
        "unhandled_negative": eng.call_with_seh(runtime_fns, eh_unhandled, (0x42,)),
    }
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    callee_ok = all(cases[k]["callee_saved_ok"] for k in ("normal", "fault_access_violation", "fault_div_by_zero"))
    return {
        "scenario": "seh",
        "dll": dll_path.name,
        "loaded_base": f"0x{eng.base:x}",
        "relocs_applied": eng.pe.relocs_applied,
        "null_page_mapped": eng.pe.mem.find_region(0, 1) is not None,
        "cases": cases,
        "callee_saved_ok": callee_ok,
        "wall_ms": round(elapsed_ms, 2),
    }


def run_rsrc_unicorn() -> Dict[str, Any]:
    """Runs `toy_rsrc_demo.dll` live Win32 resource API calls against parsed `.rsrc` tree."""
    from pe_rsrc_parser_and_emu import RsrcMockEnv, parse_rsrc_tree

    dll_path = _THIS_DIR / "toy_rsrc_demo.dll"
    t0 = time.perf_counter()
    dll_bytes = dll_path.read_bytes()
    parsed = parse_rsrc_tree(dll_bytes)
    env = RsrcMockEnv(0x200000000, parsed)
    eng = UnicornPeLifecycleEngine(dll_path, base=0x200000000, env=env)
    get_size_va = eng.pe.exports["rsrc_get_size"]
    insns = eng.mem.read(get_size_va, 0x20)
    disp = struct.unpack_from("<i", insns, 0x10)[0]
    g_hinst_va = get_size_va + 0x14 + disp
    eng.mem.write_u64(g_hinst_va, eng.base)

    calls = {
        "rsrc_get_size_101": eng.call_va(eng.pe.exports["rsrc_get_size"], (101,)),
        "rsrc_read_and_hash_101": eng.call_va(eng.pe.exports["rsrc_read_and_hash"], (101,)),
        "rsrc_get_size_999_missing": eng.call_va(eng.pe.exports["rsrc_get_size"], (999,)),
        "rsrc_read_and_hash_999_missing": eng.call_va(eng.pe.exports["rsrc_read_and_hash"], (999,)),
    }
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    callee_ok = all(c["callee_saved_ok"] for c in calls.values())
    return {
        "scenario": "rsrc",
        "dll": dll_path.name,
        "loaded_base": f"0x{eng.base:x}",
        "relocs_applied": eng.pe.relocs_applied,
        "null_page_mapped": eng.pe.mem.find_region(0, 1) is not None,
        "leaf_count": parsed["leaf_count"],
        "api_call_count": len(env.timeline),
        "calls": {k: {"ret_hex": f"0x{v['rax_u32']:08x}", "ret_u32": v["rax_u32"], "callee_saved_ok": v["callee_saved_ok"]} for k, v in calls.items()},
        "callee_saved_ok": callee_ok,
        "wall_ms": round(elapsed_ms, 2),
    }


def _compare_one(name: str, uc_res: Dict[str, Any]) -> Tuple[Dict[str, Any], float, bool]:
    """Cross-validates one Unicorn scenario against its pure-Python reference module."""
    if name == "tls":
        from emu_tls_loader import run_tls_loader
        t0 = time.perf_counter()
        ref = run_tls_loader(_THIS_DIR / "toy_tls_demo.dll", base=0x200000000)
        std_ms = (time.perf_counter() - t0) * 1000.0
        ok = (
            uc_res["final_tls_count"] == ref["final_tls_count"] == 3
            and uc_res["final_tls_log"] == ref["final_tls_log"] == "12M"
            and uc_res["final_tls_log_len"] == ref["final_tls_log_len"]
            and [s["log"] for s in uc_res["stages"]] == [s["state"]["g_tls_log"] for s in ref["stages"]]
            and uc_res["callee_saved_ok"]
        )
        return {"final_tls_count": ref["final_tls_count"], "final_tls_log": ref["final_tls_log"]}, std_ms, ok

    if name == "fwd-delay":
        from emu_multi_dll_loader import run_multi_dll_demo
        t0 = time.perf_counter()
        ref = run_multi_dll_demo()
        std_ms = (time.perf_counter() - t0) * 1000.0
        dl = ref["delay_load"]
        ok = (
            uc_res["fwd_hash_u32"] == ref["forwarders"]["fwd_hash_u32"]["result"]
            and uc_res["fwd_mix_u64"] == ref["forwarders"]["fwd_mix_u64"]["result"]
            and uc_res["hmod_before"] == dl["hmod_before"]
            and uc_res["hmod_after_cold"] == dl["hmod_after_cold"]
            and uc_res["iat_before"] == dl["iat_before"]
            and uc_res["iat_after_cold"] == dl["iat_after_cold"]
            and uc_res["cold_result"] == dl["cold_call"]["result"]
            and uc_res["cold_events"] == len(dl["cold_call"]["resolver_events"])
            and uc_res["warm_result"] == dl["warm_call"]["result"]
            and uc_res["warm_events"] == len(dl["warm_call"]["resolver_events"]) == 0
            and uc_res["callee_saved_ok"]
        )
        return {"cold_result": dl["cold_call"]["result"], "warm_result": dl["warm_call"]["result"], "warm_events": len(dl["warm_call"]["resolver_events"])}, std_ms, ok

    if name == "seh":
        from emu_unwind_walker import run_seh_demo
        t0 = time.perf_counter()
        ref = run_seh_demo()
        std_ms = (time.perf_counter() - t0) * 1000.0
        ok = True
        for k in ("normal", "fault_access_violation", "fault_div_by_zero", "unhandled_negative"):
            u = uc_res["cases"][k]
            r = ref["scenarios"][k]
            if u["status"] != r["status"] or u["result_hex"] != r["result_hex"]:
                ok = False
        ok = ok and uc_res["callee_saved_ok"]
        return {k: ref["scenarios"][k]["result_hex"] for k in ("normal", "fault_access_violation", "fault_div_by_zero", "unhandled_negative")}, std_ms, ok

    if name == "rsrc":
        from pe_rsrc_parser_and_emu import run_rsrc_demo
        t0 = time.perf_counter()
        ref = run_rsrc_demo()
        std_ms = (time.perf_counter() - t0) * 1000.0
        ok = all(
            uc_res["calls"][k]["ret_hex"] == ref["calls"][k]["ret_hex"]
            and uc_res["calls"][k]["ret_u32"] == ref["calls"][k]["ret_u32"]
            for k in uc_res["calls"]
        ) and uc_res["callee_saved_ok"]
        return {k: ref["calls"][k]["ret_hex"] for k in ref["calls"]}, std_ms, ok

    raise ValueError(f"Unknown scenario: {name}")


def run_scenarios(scenarios: Sequence[str], *, compare_stdlib: bool = True) -> Dict[str, Any]:
    """Executes requested Unicorn-2 lifecycle scenarios and optional stdlib cross-checks."""
    if str(_THIS_DIR) not in sys.path:
        sys.path.insert(0, str(_THIS_DIR))
    import unicorn  # noqa: F401  (warm-up import outside per-scenario timing)

    runners = {
        "tls": run_tls_unicorn,
        "fwd-delay": run_fwd_delay_unicorn,
        "seh": run_seh_unicorn,
        "rsrc": run_rsrc_unicorn,
    }
    rows: List[Dict[str, Any]] = []
    tot_uc = 0.0
    tot_std = 0.0
    all_ok = True
    for name in scenarios:
        uc_res = runners[name]()
        tot_uc += uc_res["wall_ms"]
        row: Dict[str, Any] = {"scenario": name, "unicorn": uc_res}
        if compare_stdlib:
            ref_sum, std_ms, ok = _compare_one(name, uc_res)
            tot_std += std_ms
            all_ok = all_ok and ok
            row["stdlib_summary"] = ref_sum
            row["stdlib_ms"] = round(std_ms, 2)
            row["speedup"] = round(std_ms / uc_res["wall_ms"], 1) if uc_res["wall_ms"] > 0 else 0.0
            row["parity_ok"] = ok
        else:
            all_ok = all_ok and uc_res["callee_saved_ok"]
        rows.append(row)

    return {
        "schema": "re_lab.unicorn_pe_lifecycle_lab.v1",
        "scenarios_run": list(scenarios),
        "all_parity_ok": all_ok,
        "total_unicorn_ms": round(tot_uc, 2),
        "total_stdlib_ms": round(tot_std, 2) if compare_stdlib else None,
        "overall_speedup": round(tot_std / tot_uc, 1) if (compare_stdlib and tot_uc > 0) else None,
        "results": rows,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI entry point supporting `--scenario`, `--compare-stdlib`, `--json`, and `--no-venv`."""
    if "--no-venv" not in (argv if argv is not None else sys.argv[1:]):
        reexec_rc = _ensure_venv(argv)
        if reexec_rc is not None:
            return reexec_rc

    p = argparse.ArgumentParser(description="Unified Unicorn-2 PE64 lifecycle harness")
    p.add_argument("--scenario", choices=("all", "tls", "fwd-delay", "seh", "rsrc"), default="all")
    p.add_argument("--compare-stdlib", action="store_true", help="Cross-check against pure-Python refs")
    p.add_argument("--no-venv", action="store_true", help="Do not re-exec via project .venv")
    p.add_argument("--json", action="store_true", help="Emit JSON report")
    args = p.parse_args(argv)

    names = ("tls", "fwd-delay", "seh", "rsrc") if args.scenario == "all" else (args.scenario,)
    rep = run_scenarios(names, compare_stdlib=args.compare_stdlib)
    if args.json:
        print(json.dumps(rep, indent=2))
    else:
        sp = f" | stdlib={rep['total_stdlib_ms']:.2f}ms ({rep['overall_speedup']:.1f}x)" if rep["total_stdlib_ms"] is not None else ""
        print(
            f"=== Unicorn-2 PE64 Lifecycle Lab ({len(names)}/4) | parity={rep['all_parity_ok']} "
            f"| uc={rep['total_unicorn_ms']:.2f}ms{sp} ==="
        )
        for row in rep["results"]:
            u = row["unicorn"]
            std_s = f" vs stdlib={row['stdlib_ms']:.2f}ms ({row['speedup']:.1f}x) ok={row['parity_ok']}" if "stdlib_ms" in row else ""
            print(f"  [{row['scenario']:<9}] callee={u['callee_saved_ok']} uc={u['wall_ms']:.2f}ms{std_s}")
    return 0 if rep["all_parity_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
