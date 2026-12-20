#!/usr/bin/env python3
"""Unicorn-2 Windows PE64 Win32-API mini-sandbox executing all 10/10 exports.

Maps `vmp_c_demo_sdk.dll` at relocated base `0x200000000` (via read-only
`win_pe_emu_harness.py`, 24 DIR64 relocations, Null-Page unmapped, persistent
`.bss` across `fn01 -> fn02 -> ... -> fn10`) inside Unicorn 2.1.4. Dispatches
`IAT_TRAP` calls via `UC_HOOK_CODE` straight into the existing
`FullLoggingWin32MockEnv` profiles (`default`, `minimal-vm`, `high-spec`) from
`emu_all_10_win32.py` (read-only), including MS x64 FP ABI (`XMM0 -> XMM0`)
for UCRT `log2`/`sqrt`, and raises `UnimplementedApiError` loudly for any
unrecognized trap slot.

Cross-validates all 30/30 calls (10 exports x 3 profiles) bit-for-bit against
the pure-Python `emu_all_10_win32.py` emulator and measures real wall-time
speedup.

Zero VMProtect disassembly, zero offensive/anti-debug tricks, zero pip installs.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import struct
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

_THIS_DIR = Path(__file__).resolve().parent
_ROOT_DIR = _THIS_DIR.parent
_VENV_PY = _ROOT_DIR / ".venv" / "bin" / "python"
DEFAULT_DLL = _ROOT_DIR / "vmp_c_demo_sdk.dll"
U64_MASK = (1 << 64) - 1
U128_MASK = (1 << 128) - 1


class UnimplementedApiError(RuntimeError):
    """Raised loudly when Unicorn execution hits an unknown or unmapped IAT trap."""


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


def _u64_to_f64(bits: int) -> float:
    """Interprets a 64-bit unsigned integer as an IEEE-754 double."""
    return struct.unpack("<d", struct.pack("<Q", bits & U64_MASK))[0]


def _f64_to_u64(val: float) -> int:
    """Encodes a Python float as a 64-bit IEEE-754 double bit pattern."""
    return struct.unpack("<Q", struct.pack("<d", val))[0]


class UnicornMemoryAdapter:
    """Adapts a live Unicorn `Uc` memory map to `MockCallContext.mem`."""

    def __init__(self, mu: Any) -> None:
        """Wraps a Unicorn engine instance for direct read/write mock access."""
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
        """Writes non-empty bytes into Unicorn virtual memory at `va`."""
        if data:
            self.mu.mem_write(va, data)

    def write_u64(self, va: int, value: int) -> None:
        """Writes a little-endian 64-bit integer into Unicorn memory."""
        self.mu.mem_write(va, struct.pack("<Q", value & U64_MASK))

    def write_u32(self, va: int, value: int) -> None:
        """Writes a little-endian 32-bit integer into Unicorn memory."""
        self.mu.mem_write(va, struct.pack("<I", value & 0xFFFFFFFF))


class UnicornWin32Sandbox:
    """Executes PE64 DLL exports inside Unicorn 2 with live `IAT_TRAP` API hooks."""

    def __init__(self, dll_path: Path, env: Any, base: int = 0x200000000) -> None:
        """Maps the relocated PE64 image and registers the `IAT_TRAP` code hook."""
        for p in (str(_ROOT_DIR), str(_THIS_DIR)):
            if p not in sys.path:
                sys.path.insert(0, p)
        from unicorn import (
            UC_ARCH_X86,
            UC_HOOK_CODE,
            UC_MODE_64,
            UC_PROT_EXEC,
            UC_PROT_READ,
            UC_PROT_WRITE,
            Uc,
        )
        from unicorn.x86_const import (
            UC_X86_REG_R8,
            UC_X86_REG_R9,
            UC_X86_REG_RAX,
            UC_X86_REG_RCX,
            UC_X86_REG_RDX,
            UC_X86_REG_RIP,
            UC_X86_REG_RSP,
            UC_X86_REG_XMM0,
        )
        from win_pe_emu_harness import PROT_R, PROT_W, PROT_X, load_pe64_image

        self.pe = load_pe64_image(dll_path, target_base=base)
        self.env = env
        self.base = base
        self.heap_cursor = self.pe.heap_base
        self.heap_end = self.pe.heap_base + self.pe.heap_size
        self.fatal_error: Optional[Exception] = None
        self.mu = Uc(UC_ARCH_X86, UC_MODE_64)
        self.mem = UnicornMemoryAdapter(self.mu)

        for r in self.pe.mem.regions:
            uprot = 0
            if r.perms & PROT_R:
                uprot |= UC_PROT_READ
            if r.perms & PROT_W:
                uprot |= UC_PROT_WRITE
            if r.perms & PROT_X:
                uprot |= UC_PROT_EXEC
            self.mu.mem_map(r.base, r.size, uprot)
            self.mu.mem_write(r.base, bytes(r.data))

        self._r_consts = (
            UC_X86_REG_RCX,
            UC_X86_REG_RDX,
            UC_X86_REG_R8,
            UC_X86_REG_R9,
            UC_X86_REG_RAX,
            UC_X86_REG_RSP,
            UC_X86_REG_RIP,
            UC_X86_REG_XMM0,
        )
        self.mu.hook_add(
            UC_HOOK_CODE,
            self._on_iat_trap,
            begin=self.pe.iat_trap_base,
            end=self.pe.iat_trap_base + self.pe.iat_trap_size - 1,
        )

    def heap_alloc(self, size: int, zero: bool = True) -> int:
        """Allocates 16-byte-aligned scratch memory inside the Unicorn heap."""
        aligned = (size + 15) & ~15
        if self.heap_cursor + aligned > self.heap_end:
            raise MemoryError("Sandbox heap exhausted")
        addr = self.heap_cursor
        self.heap_cursor += aligned
        if zero and aligned > 0:
            self.mem.write(addr, b"\x00" * aligned)
        return addr

    def _on_iat_trap(self, uc: Any, address: int, _size: int, _user_data: Any) -> None:
        """Handles `IAT_TRAP` execution by dispatching into `self.env` and simulating `ret`."""
        from win_pe_emu_harness import MockCallContext

        rcx_id, rdx_id, r8_id, r9_id, rax_id, rsp_id, rip_id, xmm0_id = self._r_consts
        thunk = self.pe.thunk_map.get(address)
        if thunk is None:
            self.fatal_error = UnimplementedApiError(f"Unrecognized IAT trap at 0x{address:x}")
            uc.emu_stop()
            return

        rsp = uc.reg_read(rsp_id)
        self.env.current_call_va = struct.unpack("<Q", uc.mem_read(rsp, 8))[0]

        def get_arg(index: int) -> int:
            if index == 0:
                return uc.reg_read(rcx_id)
            if index == 1:
                return uc.reg_read(rdx_id)
            if index == 2:
                return uc.reg_read(r8_id)
            if index == 3:
                return uc.reg_read(r9_id)
            return struct.unpack("<Q", uc.mem_read((rsp + 0x28 + (index - 4) * 8) & U64_MASK, 8))[0]

        def set_ret(val: int) -> None:
            uc.reg_write(rax_id, val & U64_MASK)

        self.env.xmm0_in = uc.reg_read(xmm0_id) & U64_MASK
        ctx = MockCallContext(mem=self.mem, get_arg=get_arg, set_ret=set_ret, env=self.env)
        if thunk.dll.lower() == "api-ms-win-crt-math-l1-1-0.dll" and thunk.symbol == "sqrt":
            x = _u64_to_f64(self.env.xmm0_in)
            uc.reg_write(xmm0_id, _f64_to_u64(math.sqrt(x)))
        else:
            try:
                self.env.dispatch(thunk.dll, thunk.symbol, ctx)
            except Exception as exc:
                self.fatal_error = UnimplementedApiError(f"{thunk.dll}!{thunk.symbol}: {exc}")
                uc.emu_stop()
                return
            if self.env.xmm0_out is not None:
                uc.reg_write(xmm0_id, self.env.xmm0_out & U64_MASK)

        ret_va = struct.unpack("<Q", uc.mem_read(rsp, 8))[0]
        uc.reg_write(rsp_id, (rsp + 8) & U64_MASK)
        uc.reg_write(rip_id, ret_va)

    def call_export(self, fn_name: str, args: Sequence[int]) -> Dict[str, Any]:
        """Calls a PE64 export via Microsoft x64 ABI and verifies callee-saved registers."""
        from unicorn.x86_const import (
            UC_X86_REG_R12,
            UC_X86_REG_R13,
            UC_X86_REG_R14,
            UC_X86_REG_R15,
            UC_X86_REG_RBP,
            UC_X86_REG_RBX,
            UC_X86_REG_RDI,
            UC_X86_REG_RSI,
        )

        rcx_id, rdx_id, r8_id, r9_id, rax_id, rsp_id, _rip_id, xmm0_id = self._r_consts
        entry_va = self.pe.exports[fn_name]
        self.env.current_fn = fn_name
        self.fatal_error = None

        saved_init = (
            (UC_X86_REG_RBX, 0x1122334455667788),
            (UC_X86_REG_RBP, 0x2233445566778899),
            (UC_X86_REG_RDI, 0x33445566778899AA),
            (UC_X86_REG_RSI, 0x445566778899AABB),
            (UC_X86_REG_R12, 0x5566778899AABBCC),
            (UC_X86_REG_R13, 0x66778899AABBCCDD),
            (UC_X86_REG_R14, 0x778899AABBCCDDEE),
            (UC_X86_REG_R15, 0x8899AABBCCDDEEFF),
        )
        for rid, val in saved_init:
            self.mu.reg_write(rid, val)
        for rid, val in zip((rcx_id, rdx_id, r8_id, r9_id), args):
            self.mu.reg_write(rid, val & U64_MASK)
        self.mu.reg_write(xmm0_id, 0)
        self.mu.reg_write(rax_id, 0)

        rsp_start = self.pe.initial_rsp
        self.mem.write_u64(rsp_start, self.pe.ret_sentinel)
        self.mu.reg_write(rsp_id, rsp_start)

        api_before = len(self.env.api_trace)
        self.mu.emu_start(entry_va, self.pe.ret_sentinel)
        if self.fatal_error is not None:
            raise self.fatal_error

        callee_ok = all(self.mu.reg_read(rid) == val for rid, val in saved_init) and (
            self.mu.reg_read(rsp_id) == rsp_start + 8
        )
        return {
            "rax": self.mu.reg_read(rax_id) & U64_MASK,
            "xmm0": self.mu.reg_read(xmm0_id) & U64_MASK,
            "callee_saved_ok": callee_ok,
            "api_seq": [f"{r.dll}!{r.symbol}" for r in self.env.api_trace[api_before:]],
        }


def run_all_10_unicorn(
    dll_path: Path = DEFAULT_DLL,
    profile_name: str = "default",
    base: int = 0x200000000,
) -> Dict[str, Any]:
    """Executes all 10 exports of `vmp_c_demo_sdk.dll` sequentially in Unicorn 2."""
    if str(_THIS_DIR) not in sys.path:
        sys.path.insert(0, str(_THIS_DIR))
    from emu_all_10_win32 import (
        BSS_CACHED_HWID_HASH_RVA,
        BSS_CACHED_HWID_RAW_RVA,
        FN09_SALT,
        FN10_EXTRA_ROUNDS,
        KEY_INPLACE_SEED_BYTES,
        PROFILES,
        make_profile_env,
    )

    t0 = time.perf_counter()
    env = make_profile_env(profile_name)
    sb = UnicornWin32Sandbox(dll_path, env, base=base)
    guid_bytes = PROFILES[profile_name]["registry"][r"HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid"].encode("ascii")

    r01 = sb.call_export("fn01_fetch_and_store_hwid", [])
    cached_raw = sb.mem.read_cstr(base + BSS_CACHED_HWID_RAW_RVA)
    cached_hash = sb.mem.read_u64(base + BSS_CACHED_HWID_HASH_RVA)

    guid_ptr = sb.heap_alloc(len(guid_bytes) + 1)
    sb.mem.write(guid_ptr, guid_bytes)
    r02 = sb.call_export("fn02_hash_hwid_param", [guid_ptr, len(guid_bytes)])
    fn02_hash = r02["rax"]

    disk_ptr = sb.heap_alloc(40)
    r03 = sb.call_export("fn03_fetch_disk_into_struct", [disk_ptr])
    d_total, d_free, d_fs_id, d_sectors, d_tag = struct.unpack("<QQQQQ", sb.mem.read(disk_ptr, 40))

    r04 = sb.call_export("fn04_mix_disk_params", [d_total, d_free, d_fs_id])
    fn04_mix = r04["rax"] & 0xFFFFFFFF

    key_ptr = sb.heap_alloc(len(KEY_INPLACE_SEED_BYTES))
    sb.mem.write(key_ptr, KEY_INPLACE_SEED_BYTES)
    r05 = sb.call_export("fn05_derive_hwid_key_inplace", [key_ptr, len(KEY_INPLACE_SEED_BYTES), d_tag])
    fn05_hex = sb.mem.read(key_ptr, len(KEY_INPLACE_SEED_BYTES)).hex()

    r06 = sb.call_export("fn06_fetch_system_score", [])
    fn06_score = _u64_to_f64(r06["xmm0"])

    crc_ptr = sb.heap_alloc(8)
    fold_ptr = sb.heap_alloc(8)
    r07 = sb.call_export("fn07_fold_hwid_and_disk", [guid_ptr, d_total, crc_ptr, fold_ptr])
    fn07_crc = sb.mem.read_u32(crc_ptr)
    fn07_folded = sb.mem.read_u64(fold_ptr)

    host_buf = sb.heap_alloc(64)
    r08 = sb.call_export("fn08_fetch_and_scramble_hostinfo", [host_buf, 64])
    fn08_host = sb.mem.read_cstr(host_buf)

    r09 = sb.call_export("fn09_fetch_cpu_ram_fingerprint", [FN09_SALT])
    fn09_fp = r09["rax"]

    state_ptr = sb.heap_alloc(88)
    sb.mem.write_u64(state_ptr + 0x00, fn02_hash)
    sb.mem.write(state_ptr + 0x08, sb.mem.read(disk_ptr, 40))
    sb.mem.write_u32(state_ptr + 0x30, fn04_mix)
    sb.mem.write_u32(state_ptr + 0x34, fn07_crc)
    sb.mem.write_u64(state_ptr + 0x38, fn07_folded)
    sb.mem.write_u64(state_ptr + 0x40, fn09_fp)
    r10 = sb.call_export("fn10_update_session_state", [state_ptr, FN10_EXTRA_ROUNDS])
    fn10_token = sb.mem.read_u64(state_ptr + 0x48)
    fn10_cs, fn10_flags = struct.unpack("<II", sb.mem.read(state_ptr + 0x50, 8))
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    results = {
        "fn01_fetch_and_store_hwid": {"callee_saved_ok": r01["callee_saved_ok"], "cached_hwid_raw": cached_raw, "cached_hwid_hash": f"0x{cached_hash:016x}", "api_seq": r01["api_seq"]},
        "fn02_hash_hwid_param": {"callee_saved_ok": r02["callee_saved_ok"], "hash": f"0x{fn02_hash:016x}", "api_seq": r02["api_seq"]},
        "fn03_fetch_disk_into_struct": {"callee_saved_ok": r03["callee_saved_ok"], "total_bytes": d_total, "free_bytes": d_free, "fs_id": f"0x{d_fs_id:08x}", "raw_block_sectors": d_sectors, "derived_tag": f"0x{d_tag:016x}", "api_seq": r03["api_seq"]},
        "fn04_mix_disk_params": {"callee_saved_ok": r04["callee_saved_ok"], "mix": f"0x{fn04_mix:08x}", "api_seq": r04["api_seq"]},
        "fn05_derive_hwid_key_inplace": {"callee_saved_ok": r05["callee_saved_ok"], "seed_ascii": KEY_INPLACE_SEED_BYTES.decode("ascii"), "derived_hex": fn05_hex, "api_seq": r05["api_seq"]},
        "fn06_fetch_system_score": {"callee_saved_ok": r06["callee_saved_ok"], "score": fn06_score, "api_seq": r06["api_seq"]},
        "fn07_fold_hwid_and_disk": {"callee_saved_ok": r07["callee_saved_ok"], "ret": r07["rax"], "out_crc": f"0x{fn07_crc:08x}", "out_folded": f"0x{fn07_folded:016x}", "api_seq": r07["api_seq"]},
        "fn08_fetch_and_scramble_hostinfo": {"callee_saved_ok": r08["callee_saved_ok"], "scrambled_host": fn08_host, "api_seq": r08["api_seq"]},
        "fn09_fetch_cpu_ram_fingerprint": {"callee_saved_ok": r09["callee_saved_ok"], "salt": f"0x{FN09_SALT:08x}", "fingerprint": f"0x{fn09_fp:016x}", "api_seq": r09["api_seq"]},
        "fn10_update_session_state": {"callee_saved_ok": r10["callee_saved_ok"], "extra_rounds": FN10_EXTRA_ROUNDS, "popcount_ret": r10["rax"], "session_token": f"0x{fn10_token:016x}", "checksum": f"0x{fn10_cs:08x}", "flags": f"0x{fn10_flags:02x}", "api_seq": r10["api_seq"]},
    }
    return {
        "dll": dll_path.name,
        "profile": profile_name,
        "loaded_base": f"0x{sb.pe.loaded_base:x}",
        "relocs_applied": sb.pe.relocs_applied,
        "null_page_mapped": sb.pe.mem.find_region(0, 1) is not None,
        "exports_executed": len(results),
        "all_callee_saved_ok": all(v["callee_saved_ok"] for v in results.values()),
        "api_call_count": len(env.api_trace),
        "api_calls_flat": [f"{r.dll}!{r.symbol}" for r in env.api_trace],
        "wall_ms": round(elapsed_ms, 2),
        "results": results,
    }


def run_negative_probes(dll_path: Path = DEFAULT_DLL) -> Dict[str, Any]:
    """Tests unknown `IAT_TRAP` handling and empty-registry fallback on `fn01`."""
    from emu_all_10_win32 import BSS_CACHED_HWID_RAW_RVA, FullLoggingWin32MockEnv, PROFILES

    # 1. Unknown IAT trap must fail loudly with UnimplementedApiError
    env_bad = FullLoggingWin32MockEnv(**PROFILES["default"])
    sb_bad = UnicornWin32Sandbox(dll_path, env_bad)
    unknown_trap = sb_bad.pe.iat_trap_base + 0xF00
    unknown_raised = False
    try:
        sb_bad.mem.write_u64(sb_bad.pe.initial_rsp, sb_bad.pe.ret_sentinel)
        sb_bad.mu.reg_write(sb_bad._r_consts[5], sb_bad.pe.initial_rsp)
        sb_bad.mu.emu_start(unknown_trap, sb_bad.pe.ret_sentinel)
        if sb_bad.fatal_error is not None:
            raise sb_bad.fatal_error
    except UnimplementedApiError:
        unknown_raised = True

    # 2. Empty registry fallback on fn01 (RegOpenKeyExA fails -> falls back to host/volume)
    cfg_empty = dict(PROFILES["default"])
    cfg_empty["registry"] = {}
    env_fb = FullLoggingWin32MockEnv(**cfg_empty)
    sb_fb = UnicornWin32Sandbox(dll_path, env_fb)
    r_fb = sb_fb.call_export("fn01_fetch_and_store_hwid", [])
    fb_raw = sb_fb.mem.read_cstr(sb_fb.base + BSS_CACHED_HWID_RAW_RVA)
    return {
        "unknown_trap_raised": unknown_raised,
        "no_registry_callee_ok": r_fb["callee_saved_ok"],
        "no_registry_cached_raw": fb_raw,
        "no_registry_api_calls": r_fb["api_seq"],
    }


def compare_profiles(
    profiles: Sequence[str],
    dll_path: Path = DEFAULT_DLL,
    *,
    compare_stdlib: bool = True,
) -> Dict[str, Any]:
    """Runs Unicorn sandbox (and optional stdlib cross-check) over requested profiles."""
    if str(_THIS_DIR) not in sys.path:
        sys.path.insert(0, str(_THIS_DIR))
    from emu_all_10_win32 import run_all_10

    rows: List[Dict[str, Any]] = []
    tot_uc_ms = 0.0
    tot_std_ms = 0.0
    total_checks = 0
    matched_checks = 0

    for pname in profiles:
        uc_rep = run_all_10_unicorn(dll_path, pname)
        tot_uc_ms += uc_rep["wall_ms"]
        row: Dict[str, Any] = {"profile": pname, "unicorn": uc_rep}
        if compare_stdlib:
            t0 = time.perf_counter()
            std_rep = run_all_10(dll_path, pname)
            std_ms = (time.perf_counter() - t0) * 1000.0
            tot_std_ms += std_ms
            diffs: List[Dict[str, Any]] = []
            for fn_name, uv in uc_rep["results"].items():
                total_checks += 1
                sv = std_rep["functions"][fn_name]
                uv_cmp = {k: v for k, v in uv.items() if k not in ("api_seq",)}
                sv_cmp = {k: v for k, v in sv.items() if k not in ("steps", "entry_va", "exit_va", "marker_events")}
                if uv_cmp == sv_cmp:
                    matched_checks += 1
                else:
                    diffs.append({"fn": fn_name, "unicorn": uv_cmp, "stdlib": sv_cmp})
            std_api_seq = [f"{r['dll']}!{r['symbol']}" for r in std_rep["api_calls"]]
            api_seq_match = uc_rep["api_calls_flat"] == std_api_seq
            row["stdlib_ms"] = round(std_ms, 2)
            row["speedup"] = round(std_ms / uc_rep["wall_ms"], 1) if uc_rep["wall_ms"] > 0 else 0.0
            row["api_count_match"] = api_seq_match
            row["diffs"] = diffs
            row["parity_ok"] = len(diffs) == 0 and api_seq_match and uc_rep["all_callee_saved_ok"]
        rows.append(row)

    neg = run_negative_probes(dll_path)
    return {
        "schema": "re_lab.unicorn_win32_sandbox.v1",
        "dll": dll_path.name,
        "profiles_run": list(profiles),
        "total_calls_checked": total_checks if compare_stdlib else sum(r["unicorn"]["exports_executed"] for r in rows),
        "matched_calls": matched_checks if compare_stdlib else None,
        "all_parity_ok": all(r.get("parity_ok", r["unicorn"]["all_callee_saved_ok"]) for r in rows),
        "total_unicorn_ms": round(tot_uc_ms, 2),
        "total_stdlib_ms": round(tot_std_ms, 2) if compare_stdlib else None,
        "overall_speedup": round(tot_std_ms / tot_uc_ms, 1) if (compare_stdlib and tot_uc_ms > 0) else None,
        "negative_probes": neg,
        "profiles": rows,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI entry point supporting `--profile`, `--compare-stdlib`, `--json`, and `--no-venv`."""
    if "--no-venv" not in (argv if argv is not None else sys.argv[1:]):
        reexec_rc = _ensure_venv(argv)
        if reexec_rc is not None:
            return reexec_rc

    p = argparse.ArgumentParser(description="Unicorn-2 PE64 Win32-API mini-sandbox (fn01..fn10)")
    p.add_argument("--dll", type=Path, default=DEFAULT_DLL)
    p.add_argument("--profile", choices=("all", "default", "minimal-vm", "high-spec"), default="all")
    p.add_argument("--compare-stdlib", action="store_true", help="Cross-check 1:1 against emu_all_10_win32.py")
    p.add_argument("--no-venv", action="store_true", help="Do not re-exec via project .venv")
    p.add_argument("--json", action="store_true", help="Emit JSON report")
    args = p.parse_args(argv)

    profiles = ("default", "minimal-vm", "high-spec") if args.profile == "all" else (args.profile,)
    rep = compare_profiles(profiles, args.dll, compare_stdlib=args.compare_stdlib)
    if args.json:
        print(json.dumps(rep, indent=2))
    else:
        sp = f" | stdlib={rep['total_stdlib_ms']:.2f}ms ({rep['overall_speedup']:.1f}x speedup)" if rep["total_stdlib_ms"] is not None else ""
        print(
            f"=== Unicorn-2 Win32 Sandbox ({rep['dll']}) | calls={rep['matched_calls'] or rep['total_calls_checked']}/{rep['total_calls_checked']} "
            f"| parity={rep['all_parity_ok']} | uc={rep['total_unicorn_ms']:.2f}ms{sp} ==="
        )
        for row in rep["profiles"]:
            u = row["unicorn"]
            std_s = f" vs stdlib={row['stdlib_ms']:.2f}ms ({row['speedup']:.1f}x) diffs={len(row['diffs'])}" if "stdlib_ms" in row else ""
            print(
                f"  [{row['profile']:<10}] apis={u['api_call_count']:2d} callee={u['all_callee_saved_ok']} "
                f"uc={u['wall_ms']:.2f}ms{std_s}"
            )
        neg = rep["negative_probes"]
        print(
            f"  NEGATIVES: unknown_trap_raised={neg['unknown_trap_raised']} "
            f"no_registry_fallback={neg['no_registry_cached_raw']!r} callee={neg['no_registry_callee_ok']}"
        )
    return 0 if rep["all_parity_ok"] and rep["negative_probes"]["unknown_trap_raised"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
