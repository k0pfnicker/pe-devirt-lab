#!/usr/bin/env python3
"""Unicorn-2 32-Bit Windows x86 (PE32) Win32-API-Sandbox fuer alle 10/10 Exporte (Welle 34).

Mappt `re_lab/vmp_c_demo_x86.dll` @ `0x20000000` (via `pe32_emu_harness.py`
read-only: `275` `HIGHLOW`-Relokationen, Null-Page unmapped, persistentes `.bss`
ueber `fn01 -> fn02 -> ... -> fn10` je Hardware-Profil) in Unicorn `UC_MODE_32`.

Behandelt alle 32-Bit-i386-ABI-Besonderheiten explizit:
  - Win32-`stdcall`-APIs (`ret 4*N`, Callee raeumt Argumente vom Stack ab,
    36-Byte `SYSTEM_INFO`, 4-Byte `HKEY`-Handles),
  - UCRT- & `libgcc_s_dw2-1.dll`-`cdecl`-Funktionen (`ret 0`, Caller raeumt ab:
    `__udivdi3`/`__umoddi3` 64-Bit-Arithmetik in `EDX:EAX`, 4-Byte `va_list`
    in `__stdio_common_vsprintf`),
  - x87-FPU-`ST(0)`-`double`-Rueckgaben fuer `log2` und `fn06_fetch_system_score`
    ueber echte `fldl`/`fstpl`-Trampoline auf einer eigenen Helper-Page.

Kreuzvalidiert alle `30/30` Aufrufe (`10 fn x 3 Profile`) gegen die 64-Bit-Sandbox
`unicorn_win32_sandbox.py` (read-only). Kein VMProtect-Disassembly, kein `pip`.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import json
import math
import os
from pathlib import Path
import struct
import subprocess
import sys
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

_THIS_DIR = Path(__file__).resolve().parent
_ROOT_DIR = _THIS_DIR.parent
_VENV_PY = _ROOT_DIR / ".venv" / "bin" / "python"
DEFAULT_X86_DLL = _THIS_DIR / "vmp_c_demo_x86.dll"
DEFAULT_X64_DLL = _ROOT_DIR / "vmp_c_demo_sdk.dll"

U32_MASK = 0xFFFFFFFF
U64_MASK = 0xFFFFFFFFFFFFFFFF

ERROR_SUCCESS = 0
ERROR_FILE_NOT_FOUND = 2
ERROR_INVALID_HANDLE = 6
ERROR_INVALID_PARAMETER = 87
ERROR_INSUFFICIENT_BUFFER = 122
ERROR_MORE_DATA = 234
REG_SZ = 1
HKEY_LOCAL_MACHINE_32 = 0x80000002
PROCESSOR_ARCHITECTURE_INTEL = 0
PROCESSOR_ARCHITECTURE_AMD64 = 9

X87_HELPER_BASE = 0x7D000000
X87_HELPER_SIZE = 0x1000
X87_FLD_RET_VA = X87_HELPER_BASE + 0x000
X87_FSTP_ENTRY_VA = X87_HELPER_BASE + 0x020
X87_FSTP_STOP_VA = X87_HELPER_BASE + 0x026
X87_SCRATCH_VA = X87_HELPER_BASE + 0x100

FALLBACK_BSS_RAW_RVA = 0x7040
FALLBACK_BSS_HASH_RVA = 0x70C0


class UnimplementedApiError(RuntimeError):
    """Wird laut geworfen, wenn ein unbekannter oder nicht gemockter `IAT_TRAP` erreicht wird."""


def _ensure_venv(argv: Optional[Sequence[str]] = None) -> Optional[int]:
    """Delegiert automatisch an `.venv/bin/python -B`, falls `unicorn` im aktuellen Python fehlt."""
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
        proc = subprocess.run([str(_VENV_PY), "-B", str(Path(__file__).resolve()), *args], env=env, check=False)
        return proc.returncode


def _unicorn_available() -> bool:
    """Prueft, ob das `unicorn`-Paket im aktuellen Interpreter importierbar ist."""
    try:
        import unicorn  # noqa: F401

        return True
    except ImportError:
        return False


def _f64_to_u64(val: float) -> int:
    """Kodiert ein Python-`float` als IEEE-754-`double`-64-Bit-Muster."""
    return struct.unpack("<Q", struct.pack("<d", val))[0]


def _u64_to_f64(bits: int) -> float:
    """Dekodiert ein 64-Bit-Muster als IEEE-754-`double`."""
    return struct.unpack("<d", struct.pack("<Q", bits & U64_MASK))[0]


def _sign_ext32(val: int) -> int:
    """Vorzeichenerweitert einen 32-Bit-Wert auf Python-`int`."""
    v = val & U32_MASK
    return v - 0x100000000 if (v & 0x80000000) else v


def split_u64_dwords(val: int) -> Tuple[int, int]:
    """Zerlegt ein `uint64_t` in zwei Little-Endian-32-Bit-Stack-Dwords `(lo32, hi32)`."""
    v = val & U64_MASK
    return (v & U32_MASK, (v >> 32) & U32_MASK)


def resolve_bss_cache_rvas(dll_path: Path) -> Tuple[int, int]:
    """Liest die `.bss`-RVAs fuer `_g_cached_hwid_raw` und `_g_cached_hwid_hash` aus der COFF-Symtab."""
    raw = dll_path.read_bytes()
    if len(raw) < 0x40 or raw[:2] != b"MZ":
        return (FALLBACK_BSS_RAW_RVA, FALLBACK_BSS_HASH_RVA)
    pe_off = struct.unpack_from("<I", raw, 0x3C)[0]
    if pe_off + 24 > len(raw) or raw[pe_off : pe_off + 4] != b"PE\x00\x00":
        return (FALLBACK_BSS_RAW_RVA, FALLBACK_BSS_HASH_RVA)
    _mach, nsec, _ts, sym_ptr, nsyms, opt_sz, _ch = struct.unpack_from("<HHIIIHH", raw, pe_off + 4)
    if sym_ptr == 0 or nsyms == 0:
        return (FALLBACK_BSS_RAW_RVA, FALLBACK_BSS_HASH_RVA)
    sec_off = pe_off + 24 + opt_sz
    sec_vas: List[int] = []
    for i in range(nsec):
        soff = sec_off + i * 40
        if soff + 40 > len(raw):
            return (FALLBACK_BSS_RAW_RVA, FALLBACK_BSS_HASH_RVA)
        va = struct.unpack_from("<I", raw, soff + 12)[0]
        sec_vas.append(va)
    str_off = sym_ptr + nsyms * 18
    if str_off + 4 > len(raw):
        return (FALLBACK_BSS_RAW_RVA, FALLBACK_BSS_HASH_RVA)
    str_sz = struct.unpack_from("<I", raw, str_off)[0]
    strtab = raw[str_off : min(len(raw), str_off + str_sz)]

    raw_rva = FALLBACK_BSS_RAW_RVA
    hash_rva = FALLBACK_BSS_HASH_RVA
    idx = 0
    while idx < nsyms:
        off = sym_ptr + idx * 18
        if off + 18 > len(raw):
            break
        nb = raw[off : off + 8]
        val, snum, _stype, _scls, naux = struct.unpack_from("<IhHBB", raw, off + 8)
        if nb[:4] == b"\x00\x00\x00\x00":
            so = struct.unpack_from("<I", nb, 4)[0]
            end = strtab.find(b"\x00", so)
            name = strtab[so : (len(strtab) if end == -1 else end)].decode("ascii", errors="replace")
        else:
            name = nb.split(b"\x00", 1)[0].decode("ascii", errors="replace")
        if 1 <= snum <= len(sec_vas):
            if name in ("_g_cached_hwid_raw", "g_cached_hwid_raw"):
                raw_rva = sec_vas[snum - 1] + val
            elif name in ("_g_cached_hwid_hash", "g_cached_hwid_hash"):
                hash_rva = sec_vas[snum - 1] + val
        idx += 1 + naux
    return (raw_rva, hash_rva)


class UnicornMemoryAdapter32:
    """Kapselt Lese-/Schreibzugriffe auf den 32-Bit-Unicorn-Adressraum."""

    def __init__(self, mu: Any) -> None:
        """Initialisiert den Speicheradapter mit einer `Uc`-Instanz."""
        self.mu = mu

    def read(self, va: int, size: int) -> bytes:
        """Liest `size` Bytes ab `va`."""
        return bytes(self.mu.mem_read(va & U32_MASK, size))

    def read_u32(self, va: int) -> int:
        """Liest ein 32-Bit-Little-Endian-Wort ab `va`."""
        return struct.unpack("<I", self.mu.mem_read(va & U32_MASK, 4))[0]

    def read_u64(self, va: int) -> int:
        """Liest ein 64-Bit-Little-Endian-Wort ab `va`."""
        return struct.unpack("<Q", self.mu.mem_read(va & U32_MASK, 8))[0]

    def read_f64(self, va: int) -> float:
        """Liest ein IEEE-754-`double` (8 Byte) ab `va`."""
        return struct.unpack("<d", self.mu.mem_read(va & U32_MASK, 8))[0]

    def read_cstr(self, va: int, max_len: int = 4096) -> str:
        """Liest einen nullterminierten ASCII-String ab `va`."""
        addr = va & U32_MASK
        out = bytearray()
        for i in range(max_len):
            b = bytes(self.mu.mem_read(addr + i, 1))[0]
            if b == 0:
                break
            out.append(b)
        return out.decode("ascii", errors="replace")

    def write(self, va: int, data: bytes) -> None:
        """Schreibt `data` an die virtuelle Adresse `va`."""
        if data:
            self.mu.mem_write(va & U32_MASK, data)

    def write_u32(self, va: int, value: int) -> None:
        """Schreibt ein 32-Bit-Little-Endian-Wort nach `va`."""
        self.mu.mem_write(va & U32_MASK, struct.pack("<I", value & U32_MASK))

    def write_u64(self, va: int, value: int) -> None:
        """Schreibt ein 64-Bit-Little-Endian-Wort nach `va`."""
        self.mu.mem_write(va & U32_MASK, struct.pack("<Q", value & U64_MASK))

    def write_f64(self, va: int, value: float) -> None:
        """Schreibt ein IEEE-754-`double` nach `va`."""
        self.mu.mem_write(va & U32_MASK, struct.pack("<d", value))


@dataclass
class ApiCallRecord32:
    """Protokolliert einen 32-Bit-IAT-Aufruf inkl. Calling-Convention und Stack-Cleanup."""

    seq: int
    caller_fn: str
    call_va: str
    dll: str
    symbol: str
    convention: str
    stack_pop_bytes: int
    ret_summary: str


@dataclass
class ApiReturnSpec32:
    """Beschreibt Rueckgaberegister und Stack-Bereinigung eines 32-Bit-API-Mocks."""

    convention: str
    pop_bytes: int = 0
    eax: int = 0
    edx: Optional[int] = None
    st0_f64: Optional[float] = None


@dataclass
class Win32MockEnv32:
    """Deterministische 32-Bit-Win32-, UCRT- und `libgcc`-Mock-Umgebung."""

    computer_name: str
    volume_serial: int
    disk_total: int
    disk_free: int
    cpu_count: int
    page_size: int
    ram_total: int
    ram_avail: int
    registry: Dict[str, str] = field(default_factory=dict)
    native_arch: int = PROCESSOR_ARCHITECTURE_AMD64
    last_error: int = 0
    next_hkey: int = 0x1000
    open_keys: Dict[int, str] = field(default_factory=dict)
    current_fn: str = "<init>"
    current_call_va: int = 0
    api_trace: List[ApiCallRecord32] = field(default_factory=list)

    def _root_name(self, hkey: int) -> Optional[str]:
        """Loest `HKEY_LOCAL_MACHINE` (`0x80000002`) oder geoeffnete Handles auf."""
        hk = hkey & U32_MASK
        if hk == HKEY_LOCAL_MACHINE_32:
            return "HKLM"
        return self.open_keys.get(hk)

    def _format_vsprintf32(self, fmt: str, va_list_va: int, mem: UnicornMemoryAdapter32) -> str:
        """Formatiert `%s`, `%u`, `%d`, `%x`, `%X`, `%%` ueber eine 4-Byte-x86-`va_list`."""
        out: List[str] = []
        i = 0
        arg_idx = 0
        while i < len(fmt):
            if fmt[i] != "%" or i + 1 >= len(fmt):
                out.append(fmt[i])
                i += 1
                continue
            spec = fmt[i + 1]
            i += 2
            if spec == "%":
                out.append("%")
                continue
            if va_list_va == 0:
                raise UnimplementedApiError("NULL va_list in 32-bit __stdio_common_vsprintf")
            raw_arg = mem.read_u32(va_list_va + arg_idx * 4)
            arg_idx += 1
            if spec == "s":
                out.append(mem.read_cstr(raw_arg) if raw_arg else "(null)")
            elif spec == "u":
                out.append(str(raw_arg))
            elif spec == "d":
                out.append(str(_sign_ext32(raw_arg)))
            elif spec == "x":
                out.append(f"{raw_arg:x}")
            elif spec == "X":
                out.append(f"{raw_arg:X}")
            else:
                raise UnimplementedApiError(f"Unsupported format specifier '%{spec}' in 32-bit vsprintf")
        return "".join(out)

    def _write_system_info_32(self, mem: UnicornMemoryAdapter32, si_va: int, arch: int) -> None:
        """Schreibt ein echtes 36-Byte 32-Bit-`SYSTEM_INFO`-Struct (`dwNumberOfProcessors` @ `+20`)."""
        if si_va == 0:
            return
        si = bytearray(36)
        mask = ((1 << min(self.cpu_count, 32)) - 1) & U32_MASK
        struct.pack_into("<HH", si, 0, arch & 0xFFFF, 0)
        struct.pack_into("<I", si, 4, self.page_size & U32_MASK)
        struct.pack_into("<I", si, 8, 0x00010000)
        struct.pack_into("<I", si, 12, 0x7FFEFFFF)
        struct.pack_into("<I", si, 16, mask)
        struct.pack_into("<I", si, 20, self.cpu_count & U32_MASK)
        struct.pack_into("<I", si, 24, 586)
        struct.pack_into("<I", si, 28, 0x00010000)
        struct.pack_into("<HH", si, 32, 6, 0)
        mem.write(si_va, bytes(si))

    def dispatch(
        self,
        dll: str,
        symbol: str,
        mem: UnicornMemoryAdapter32,
        esp: int,
        get_arg: Callable[[int], int],
    ) -> ApiReturnSpec32:
        """Fuehrt einen 32-Bit-Mock-Aufruf aus und protokolliert Calling-Convention & Ergebnis."""
        low_dll = dll.lower()
        spec: ApiReturnSpec32

        if low_dll == "advapi32.dll" and symbol == "RegOpenKeyExA":
            hroot, subkey_va, phk = get_arg(0), get_arg(1), get_arg(4)
            root = self._root_name(hroot)
            if root is None or subkey_va == 0 or phk == 0:
                rc = ERROR_INVALID_PARAMETER
            else:
                full = f"{root}\\{mem.read_cstr(subkey_va)}"
                pref = (full + "\\").lower()
                if not any(k.lower().startswith(pref) for k in self.registry):
                    rc = ERROR_FILE_NOT_FOUND
                else:
                    handle = self.next_hkey
                    self.next_hkey += 1
                    self.open_keys[handle] = full
                    mem.write_u32(phk, handle)
                    rc = ERROR_SUCCESS
            spec = ApiReturnSpec32("stdcall", pop_bytes=20, eax=rc)

        elif low_dll == "advapi32.dll" and symbol == "RegQueryValueExA":
            hkey, val_va, lp_type, lp_data, lpcb = get_arg(0), get_arg(1), get_arg(3), get_arg(4), get_arg(5)
            key_path = self.open_keys.get(hkey)
            if key_path is None:
                rc = ERROR_INVALID_HANDLE
            else:
                vname = mem.read_cstr(val_va) if val_va else ""
                lookup = f"{key_path}\\{vname}".lower()
                matched = next((v for k, v in self.registry.items() if k.lower() == lookup), None)
                if matched is None:
                    rc = ERROR_FILE_NOT_FOUND
                elif lpcb == 0:
                    rc = ERROR_INVALID_PARAMETER
                else:
                    encoded = matched.encode("ascii") + b"\x00"
                    if lp_type:
                        mem.write_u32(lp_type, REG_SZ)
                    cap = mem.read_u32(lpcb)
                    if lp_data == 0:
                        mem.write_u32(lpcb, len(encoded))
                        rc = ERROR_SUCCESS
                    elif cap < len(encoded):
                        mem.write_u32(lpcb, len(encoded))
                        rc = ERROR_MORE_DATA
                    else:
                        mem.write(lp_data, encoded)
                        mem.write_u32(lpcb, len(encoded))
                        rc = ERROR_SUCCESS
            spec = ApiReturnSpec32("stdcall", pop_bytes=24, eax=rc)

        elif low_dll == "advapi32.dll" and symbol == "RegCloseKey":
            hkey = get_arg(0)
            rc = ERROR_SUCCESS if self.open_keys.pop(hkey, None) is not None else ERROR_INVALID_HANDLE
            spec = ApiReturnSpec32("stdcall", pop_bytes=4, eax=rc)

        elif low_dll == "kernel32.dll" and symbol == "GetComputerNameA":
            buf_va, size_va = get_arg(0), get_arg(1)
            if buf_va == 0 or size_va == 0 or not self.computer_name:
                self.last_error = ERROR_INVALID_PARAMETER
                rc = 0
            else:
                cap = mem.read_u32(size_va)
                nb = self.computer_name.encode("ascii")
                if cap < len(nb) + 1:
                    mem.write_u32(size_va, len(nb) + 1)
                    self.last_error = ERROR_INSUFFICIENT_BUFFER
                    rc = 0
                else:
                    mem.write(buf_va, nb + b"\x00")
                    mem.write_u32(size_va, len(nb))
                    rc = 1
            spec = ApiReturnSpec32("stdcall", pop_bytes=8, eax=rc)

        elif low_dll == "kernel32.dll" and symbol == "GetDiskFreeSpaceExA":
            avail_va, total_va, tfree_va = get_arg(1), get_arg(2), get_arg(3)
            if avail_va:
                mem.write_u64(avail_va, self.disk_free)
            if total_va:
                mem.write_u64(total_va, self.disk_total)
            if tfree_va:
                mem.write_u64(tfree_va, self.disk_free)
            spec = ApiReturnSpec32("stdcall", pop_bytes=16, eax=1)

        elif low_dll == "kernel32.dll" and symbol == "GetVolumeInformationA":
            serial_va = get_arg(3)
            if serial_va:
                mem.write_u32(serial_va, self.volume_serial)
            spec = ApiReturnSpec32("stdcall", pop_bytes=32, eax=1)

        elif low_dll == "kernel32.dll" and symbol == "GetSystemInfo":
            self._write_system_info_32(mem, get_arg(0), PROCESSOR_ARCHITECTURE_INTEL)
            spec = ApiReturnSpec32("stdcall", pop_bytes=4, eax=0)

        elif low_dll == "kernel32.dll" and symbol == "GetNativeSystemInfo":
            self._write_system_info_32(mem, get_arg(0), self.native_arch)
            spec = ApiReturnSpec32("stdcall", pop_bytes=4, eax=0)

        elif low_dll == "kernel32.dll" and symbol == "GlobalMemoryStatusEx":
            ms_va = get_arg(0)
            if ms_va == 0 or mem.read_u32(ms_va) < 64:
                self.last_error = ERROR_INVALID_PARAMETER
                rc = 0
            else:
                ms = bytearray(64)
                struct.pack_into(
                    "<IIQQQQQQQ",
                    ms,
                    0,
                    64,
                    38,
                    self.ram_total,
                    self.ram_avail,
                    self.ram_total,
                    self.ram_avail,
                    0x80000000,
                    0x7FFE0000,
                    0,
                )
                mem.write(ms_va, bytes(ms))
                rc = 1
            spec = ApiReturnSpec32("stdcall", pop_bytes=4, eax=rc)

        elif low_dll == "kernel32.dll" and symbol == "DisableThreadLibraryCalls":
            spec = ApiReturnSpec32("stdcall", pop_bytes=4, eax=1)

        elif low_dll == "kernel32.dll" and symbol == "GetLastError":
            spec = ApiReturnSpec32("stdcall", pop_bytes=0, eax=self.last_error)

        elif low_dll == "libgcc_s_dw2-1.dll" and symbol in ("__udivdi3", "__umoddi3"):
            dividend = (get_arg(1) << 32) | get_arg(0)
            divisor = (get_arg(3) << 32) | get_arg(2)
            if divisor == 0:
                raise UnimplementedApiError(f"Division by zero in {dll}!{symbol}")
            res64 = (dividend // divisor) if symbol == "__udivdi3" else (dividend % divisor)
            spec = ApiReturnSpec32(
                "cdecl",
                pop_bytes=0,
                eax=res64 & U32_MASK,
                edx=(res64 >> 32) & U32_MASK,
            )

        elif low_dll == "api-ms-win-crt-math-l1-1-0.dll" and symbol in ("log2", "sqrt"):
            x = mem.read_f64(esp + 4)
            if symbol == "log2":
                if x <= 0.0:
                    raise UnimplementedApiError(f"log2 domain error for x={x}")
                y = math.log2(x)
            else:
                if x < 0.0:
                    raise UnimplementedApiError(f"sqrt domain error for x={x}")
                y = math.sqrt(x)
            spec = ApiReturnSpec32("cdecl", pop_bytes=0, st0_f64=y)

        elif low_dll == "api-ms-win-crt-string-l1-1-0.dll" and symbol == "strlen":
            s_va = get_arg(0)
            n = len(mem.read_cstr(s_va)) if s_va else 0
            spec = ApiReturnSpec32("cdecl", pop_bytes=0, eax=n)

        elif low_dll == "api-ms-win-crt-string-l1-1-0.dll" and symbol == "strncmp":
            a_va, b_va, n = get_arg(0), get_arg(1), get_arg(2)
            sa = mem.read_cstr(a_va, max_len=max(n + 1, 1))[:n]
            sb = mem.read_cstr(b_va, max_len=max(n + 1, 1))[:n]
            cmp_rc = -1 if sa < sb else (1 if sa > sb else 0)
            spec = ApiReturnSpec32("cdecl", pop_bytes=0, eax=cmp_rc & U32_MASK)

        elif low_dll == "api-ms-win-crt-private-l1-1-0.dll" and symbol == "memcpy":
            dst_va, src_va, n = get_arg(0), get_arg(1), get_arg(2)
            if n > 0:
                mem.write(dst_va, mem.read(src_va, n))
            spec = ApiReturnSpec32("cdecl", pop_bytes=0, eax=dst_va)

        elif low_dll == "api-ms-win-crt-stdio-l1-1-0.dll" and symbol == "__stdio_common_vsprintf":
            # Stack slots: [0..1]=uint64 _Options, [2]=_Buffer, [3]=_BufferCount, [4]=_Format, [5]=_Locale, [6]=_ArgList
            buf_va, buf_cap, fmt_va, va_list_va = get_arg(2), get_arg(3), get_arg(4), get_arg(6)
            fmt = mem.read_cstr(fmt_va) if fmt_va else ""
            rendered = self._format_vsprintf32(fmt, va_list_va, mem)
            encoded = rendered.encode("ascii", errors="replace")
            if buf_va != 0 and buf_cap > 0:
                mem.write(buf_va, encoded[: buf_cap - 1] + b"\x00")
            spec = ApiReturnSpec32("cdecl", pop_bytes=0, eax=len(encoded))

        else:
            raise UnimplementedApiError(f"Unmocked 32-bit API called: {dll}!{symbol}")

        if spec.st0_f64 is not None:
            ret_str = f"st0={spec.st0_f64:.12g}"
        elif spec.edx is not None:
            ret_str = f"edx:eax=0x{((spec.edx << 32) | (spec.eax & U32_MASK)):016x}"
        else:
            ret_str = f"eax=0x{spec.eax & U32_MASK:x}"

        self.api_trace.append(
            ApiCallRecord32(
                seq=len(self.api_trace) + 1,
                caller_fn=self.current_fn,
                call_va=f"0x{self.current_call_va:08x}",
                dll=dll,
                symbol=symbol,
                convention=spec.convention,
                stack_pop_bytes=spec.pop_bytes,
                ret_summary=ret_str,
            )
        )
        return spec


def make_profile_env32(profile_name: str, *, registry_enabled: bool = True) -> Win32MockEnv32:
    """Erzeugt eine `Win32MockEnv32`-Instanz aus den gemeinsamen `emu_all_10_win32.PROFILES`."""
    if str(_THIS_DIR) not in sys.path:
        sys.path.insert(0, str(_THIS_DIR))
    from emu_all_10_win32 import PROFILES

    if profile_name not in PROFILES:
        raise ValueError(f"Unknown hardware profile: {profile_name}")
    cfg = PROFILES[profile_name]
    return Win32MockEnv32(
        computer_name=cfg["computer_name"],
        volume_serial=cfg["volume_serial"],
        disk_total=cfg["disk_total"],
        disk_free=cfg["disk_free"],
        cpu_count=cfg["cpu_count"],
        page_size=cfg["page_size"],
        ram_total=cfg["ram_total"],
        ram_avail=cfg["ram_avail"],
        registry=dict(cfg["registry"]) if registry_enabled else {},
    )


class UnicornPe32Win32Sandbox:
    """Fuehrt PE32-DLL-Exporte in Unicorn `UC_MODE_32` mit `stdcall`/`cdecl`/`ST(0)`-Support aus."""

    def __init__(self, dll_path: Path, env: Win32MockEnv32, base: int = 0x20000000) -> None:
        """Mappt das relozierte PE32-Image, die x87-Trampolin-Page und den `IAT_TRAP`-Hook."""
        if str(_THIS_DIR) not in sys.path:
            sys.path.insert(0, str(_THIS_DIR))
        from pe32_emu_harness import PROT_R, PROT_W, PROT_X, load_pe32_image
        from unicorn import (
            UC_ARCH_X86,
            UC_HOOK_CODE,
            UC_MODE_32,
            UC_PROT_EXEC,
            UC_PROT_READ,
            UC_PROT_WRITE,
            Uc,
        )
        from unicorn.x86_const import (
            UC_X86_REG_EAX,
            UC_X86_REG_EBP,
            UC_X86_REG_EBX,
            UC_X86_REG_EDI,
            UC_X86_REG_EDX,
            UC_X86_REG_EIP,
            UC_X86_REG_ESI,
            UC_X86_REG_ESP,
        )

        self.pe = load_pe32_image(dll_path, target_base=base)
        self.bss_raw_rva, self.bss_hash_rva = resolve_bss_cache_rvas(dll_path)
        self.env = env
        self.base = base
        self.heap_cursor = self.pe.heap_base
        self.heap_end = self.pe.heap_base + self.pe.heap_size
        self.fatal_error: Optional[Exception] = None
        self.mu = Uc(UC_ARCH_X86, UC_MODE_32)
        self.mem = UnicornMemoryAdapter32(self.mu)

        for r in self.pe.regions:
            uprot = 0
            if r.perms & PROT_R:
                uprot |= UC_PROT_READ
            if r.perms & PROT_W:
                uprot |= UC_PROT_WRITE
            if r.perms & PROT_X:
                uprot |= UC_PROT_EXEC
            self.mu.mem_map(r.base, r.size, uprot)
            self.mu.mem_write(r.base, bytes(r.data))

        # Eigene x87-Trampolin-Page fuer echte `fldl [scratch]; ret` und `fstpl [scratch]` Semantik
        self.mu.mem_map(X87_HELPER_BASE, X87_HELPER_SIZE, UC_PROT_READ | UC_PROT_WRITE | UC_PROT_EXEC)
        fld_ret_code = b"\xdd\x05" + struct.pack("<I", X87_SCRATCH_VA) + b"\xc3"
        fstp_stop_code = b"\xdd\x1d" + struct.pack("<I", X87_SCRATCH_VA) + b"\x90"
        self.mu.mem_write(X87_FLD_RET_VA, fld_ret_code)
        self.mu.mem_write(X87_FSTP_ENTRY_VA, fstp_stop_code)

        self._reg_ids = (
            UC_X86_REG_EAX,
            UC_X86_REG_EDX,
            UC_X86_REG_ESP,
            UC_X86_REG_EIP,
            UC_X86_REG_EBX,
            UC_X86_REG_ESI,
            UC_X86_REG_EDI,
            UC_X86_REG_EBP,
        )
        self.mu.hook_add(
            UC_HOOK_CODE,
            self._on_iat_trap,
            begin=self.pe.iat_trap_base,
            end=self.pe.iat_trap_base + self.pe.iat_trap_size - 1,
        )

    def heap_alloc(self, size: int, zero: bool = True) -> int:
        """Alloziert 16-Byte-ausgerichteten Scratch-Speicher im 32-Bit-Heap."""
        aligned = max(16, (size + 15) & ~15)
        if self.heap_cursor + aligned > self.heap_end:
            raise MemoryError("32-bit sandbox heap exhausted")
        addr = self.heap_cursor
        self.heap_cursor += aligned
        if zero:
            self.mem.write(addr, b"\x00" * aligned)
        return addr

    def _on_iat_trap(self, uc: Any, address: int, _size: int, _user_data: Any) -> None:
        """Behandelt `IAT_TRAP`-Aufrufe inkl. `stdcall`-`ret 4*N`, `cdecl`, `EDX:EAX` und `ST(0)`."""
        eax_id, edx_id, esp_id, eip_id = self._reg_ids[:4]
        thunk = self.pe.thunk_map.get(address)
        if thunk is None or thunk.symbol is None:
            self.fatal_error = UnimplementedApiError(f"Unrecognized 32-bit IAT trap at 0x{address:08x}")
            uc.emu_stop()
            return

        esp = uc.reg_read(esp_id) & U32_MASK
        ret_va = self.mem.read_u32(esp)
        self.env.current_call_va = ret_va

        def get_stack_arg(index: int) -> int:
            """Liest das `index`-te 32-Bit-Stack-Argument ab `[ESP + 4 + 4*index]`."""
            return self.mem.read_u32(esp + 4 + index * 4)

        try:
            spec = self.env.dispatch(thunk.dll, thunk.symbol, self.mem, esp, get_stack_arg)
        except Exception as exc:
            self.fatal_error = exc if isinstance(exc, UnimplementedApiError) else UnimplementedApiError(
                f"{thunk.dll}!{thunk.symbol}: {exc}"
            )
            uc.emu_stop()
            return

        if spec.st0_f64 is not None:
            # Schreibe IEEE-754 double in Scratch-Slot und springe in `fldl [scratch]; ret`
            self.mem.write_f64(X87_SCRATCH_VA, spec.st0_f64)
            uc.reg_write(eip_id, X87_FLD_RET_VA)
            return

        uc.reg_write(eax_id, spec.eax & U32_MASK)
        if spec.edx is not None:
            uc.reg_write(edx_id, spec.edx & U32_MASK)
        uc.reg_write(esp_id, (esp + 4 + spec.pop_bytes) & U32_MASK)
        uc.reg_write(eip_id, ret_va)

    def call_export(
        self,
        fn_name: str,
        stack_dwords: Sequence[int],
        *,
        ret64: bool = False,
        ret_f64: bool = False,
    ) -> Dict[str, Any]:
        """Ruft einen `cdecl`-PE32-Export auf und prueft `EBX/ESI/EDI/EBP` sowie `ESP`-Delta."""
        eax_id, edx_id, esp_id, _eip_id, ebx_id, esi_id, edi_id, ebp_id = self._reg_ids
        if fn_name not in self.pe.exports:
            raise KeyError(f"Missing PE32 export: {fn_name}")
        entry_va = self.pe.exports[fn_name]
        self.env.current_fn = fn_name
        self.fatal_error = None

        saved_init = (
            (ebx_id, 0x11223344),
            (esi_id, 0x22334455),
            (edi_id, 0x33445566),
            (ebp_id, 0x44556677),
        )
        for rid, val in saved_init:
            self.mu.reg_write(rid, val)
        self.mu.reg_write(eax_id, 0)
        self.mu.reg_write(edx_id, 0)

        frame_bytes = 4 * (1 + len(stack_dwords))
        esp_call = (self.pe.initial_esp - ((frame_bytes + 15) & ~15)) & U32_MASK
        ret_addr = X87_FSTP_ENTRY_VA if ret_f64 else self.pe.ret_sentinel
        stop_addr = X87_FSTP_STOP_VA if ret_f64 else self.pe.ret_sentinel

        self.mem.write_u32(esp_call, ret_addr)
        for i, dword in enumerate(stack_dwords):
            self.mem.write_u32(esp_call + 4 + i * 4, dword & U32_MASK)
        self.mu.reg_write(esp_id, esp_call)
        if ret_f64:
            self.mem.write_u64(X87_SCRATCH_VA, 0)

        api_before = len(self.env.api_trace)
        self.mu.emu_start(entry_va, stop_addr)
        if self.fatal_error is not None:
            raise self.fatal_error

        esp_after = self.mu.reg_read(esp_id) & U32_MASK
        esp_ok = esp_after == ((esp_call + 4) & U32_MASK)
        callee_ok = esp_ok and all((self.mu.reg_read(rid) & U32_MASK) == val for rid, val in saved_init)

        eax = self.mu.reg_read(eax_id) & U32_MASK
        edx = self.mu.reg_read(edx_id) & U32_MASK
        slice_trace = self.env.api_trace[api_before:]
        out: Dict[str, Any] = {
            "eax": eax,
            "edx": edx,
            "u64": ((edx << 32) | eax) if ret64 else eax,
            "f64": self.mem.read_f64(X87_SCRATCH_VA) if ret_f64 else None,
            "esp_delta": (esp_after - esp_call) & U32_MASK,
            "callee_saved_ok": callee_ok,
            "api_seq": [f"{r.dll}!{r.symbol}" for r in slice_trace],
        }
        return out


def run_all_10_pe32(
    dll_path: Path = DEFAULT_X86_DLL,
    profile_name: str = "default",
    base: int = 0x20000000,
    *,
    registry_enabled: bool = True,
) -> Dict[str, Any]:
    """Fuehrt `fn01..fn10` sequenziell mit persistentem `.bss` in Unicorn `UC_MODE_32` aus."""
    if str(_THIS_DIR) not in sys.path:
        sys.path.insert(0, str(_THIS_DIR))
    from emu_all_10_win32 import (
        FN09_SALT,
        FN10_EXTRA_ROUNDS,
        KEY_INPLACE_SEED_BYTES,
        PROFILES,
    )

    t0 = time.perf_counter()
    env = make_profile_env32(profile_name, registry_enabled=registry_enabled)
    sb = UnicornPe32Win32Sandbox(dll_path, env, base=base)
    guid_bytes = PROFILES[profile_name]["registry"][r"HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid"].encode("ascii")

    r01 = sb.call_export("fn01_fetch_and_store_hwid", [])
    cached_raw = sb.mem.read_cstr(base + sb.bss_raw_rva)
    cached_hash = sb.mem.read_u64(base + sb.bss_hash_rva)

    guid_ptr = sb.heap_alloc(len(guid_bytes) + 1)
    sb.mem.write(guid_ptr, guid_bytes)
    r02 = sb.call_export("fn02_hash_hwid_param", [guid_ptr, len(guid_bytes)], ret64=True)
    fn02_hash = r02["u64"]

    disk_ptr = sb.heap_alloc(40)
    r03 = sb.call_export("fn03_fetch_disk_into_struct", [disk_ptr])
    d_total, d_free, d_fs_id, d_sectors, d_tag = struct.unpack("<QQQQQ", sb.mem.read(disk_ptr, 40))

    r04 = sb.call_export(
        "fn04_mix_disk_params",
        [*split_u64_dwords(d_total), *split_u64_dwords(d_free), *split_u64_dwords(d_fs_id)],
    )
    fn04_mix = r04["eax"]

    key_ptr = sb.heap_alloc(len(KEY_INPLACE_SEED_BYTES))
    sb.mem.write(key_ptr, KEY_INPLACE_SEED_BYTES)
    r05 = sb.call_export(
        "fn05_derive_hwid_key_inplace",
        [key_ptr, len(KEY_INPLACE_SEED_BYTES), *split_u64_dwords(d_tag)],
    )
    fn05_hex = sb.mem.read(key_ptr, len(KEY_INPLACE_SEED_BYTES)).hex()

    r06 = sb.call_export("fn06_fetch_system_score", [], ret_f64=True)
    fn06_score = float(r06["f64"])

    crc_ptr = sb.heap_alloc(8)
    fold_ptr = sb.heap_alloc(8)
    r07 = sb.call_export(
        "fn07_fold_hwid_and_disk",
        [guid_ptr, *split_u64_dwords(d_total), crc_ptr, fold_ptr],
    )
    fn07_crc = sb.mem.read_u32(crc_ptr)
    fn07_folded = sb.mem.read_u64(fold_ptr)

    host_buf = sb.heap_alloc(64)
    r08 = sb.call_export("fn08_fetch_and_scramble_hostinfo", [host_buf, 64])
    fn08_host = sb.mem.read_cstr(host_buf)

    r09 = sb.call_export("fn09_fetch_cpu_ram_fingerprint", [FN09_SALT], ret64=True)
    fn09_fp = r09["u64"]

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

    results: Dict[str, Any] = {
        "fn01_fetch_and_store_hwid": {
            "callee_saved_ok": r01["callee_saved_ok"],
            "cached_hwid_raw": cached_raw,
            "cached_hwid_hash": f"0x{cached_hash:016x}",
            "api_seq": r01["api_seq"],
        },
        "fn02_hash_hwid_param": {
            "callee_saved_ok": r02["callee_saved_ok"],
            "hash": f"0x{fn02_hash:016x}",
            "api_seq": r02["api_seq"],
        },
        "fn03_fetch_disk_into_struct": {
            "callee_saved_ok": r03["callee_saved_ok"],
            "total_bytes": d_total,
            "free_bytes": d_free,
            "fs_id": f"0x{d_fs_id:08x}",
            "raw_block_sectors": d_sectors,
            "derived_tag": f"0x{d_tag:016x}",
            "api_seq": r03["api_seq"],
        },
        "fn04_mix_disk_params": {
            "callee_saved_ok": r04["callee_saved_ok"],
            "mix": f"0x{fn04_mix:08x}",
            "api_seq": r04["api_seq"],
        },
        "fn05_derive_hwid_key_inplace": {
            "callee_saved_ok": r05["callee_saved_ok"],
            "seed_ascii": KEY_INPLACE_SEED_BYTES.decode("ascii"),
            "derived_hex": fn05_hex,
            "api_seq": r05["api_seq"],
        },
        "fn06_fetch_system_score": {
            "callee_saved_ok": r06["callee_saved_ok"],
            "score": fn06_score,
            "score_f64_hex": f"0x{_f64_to_u64(fn06_score):016x}",
            "api_seq": r06["api_seq"],
        },
        "fn07_fold_hwid_and_disk": {
            "callee_saved_ok": r07["callee_saved_ok"],
            "ret": _sign_ext32(r07["eax"]),
            "out_crc": f"0x{fn07_crc:08x}",
            "out_folded": f"0x{fn07_folded:016x}",
            "api_seq": r07["api_seq"],
        },
        "fn08_fetch_and_scramble_hostinfo": {
            "callee_saved_ok": r08["callee_saved_ok"],
            "scrambled_host": fn08_host,
            "api_seq": r08["api_seq"],
        },
        "fn09_fetch_cpu_ram_fingerprint": {
            "callee_saved_ok": r09["callee_saved_ok"],
            "salt": f"0x{FN09_SALT:08x}",
            "fingerprint": f"0x{fn09_fp:016x}",
            "api_seq": r09["api_seq"],
        },
        "fn10_update_session_state": {
            "callee_saved_ok": r10["callee_saved_ok"],
            "extra_rounds": FN10_EXTRA_ROUNDS,
            "popcount_ret": _sign_ext32(r10["eax"]),
            "session_token": f"0x{fn10_token:016x}",
            "checksum": f"0x{fn10_cs:08x}",
            "flags": f"0x{fn10_flags:02x}",
            "api_seq": r10["api_seq"],
        },
    }

    stdcall_count = sum(1 for r in env.api_trace if r.convention == "stdcall")
    cdecl_count = sum(1 for r in env.api_trace if r.convention == "cdecl")
    libgcc_count = sum(1 for r in env.api_trace if r.dll.lower() == "libgcc_s_dw2-1.dll")

    return {
        "dll": dll_path.name,
        "profile": profile_name,
        "loaded_base": f"0x{sb.pe.loaded_base:08x}",
        "relocs_applied": sb.pe.relocs_applied,
        "checksum_ok": sb.pe.checksum_ok,
        "null_page_mapped": sb.pe.null_page_mapped,
        "bss_rvas": {
            "cached_hwid_raw": f"0x{sb.bss_raw_rva:04x}",
            "cached_hwid_hash": f"0x{sb.bss_hash_rva:04x}",
        },
        "exports_executed": len(results),
        "all_callee_saved_ok": all(v["callee_saved_ok"] for v in results.values()),
        "api_call_count": len(env.api_trace),
        "stdcall_api_calls": stdcall_count,
        "cdecl_api_calls": cdecl_count,
        "libgcc_helper_calls": libgcc_count,
        "api_calls_flat": [f"{r.dll}!{r.symbol}" for r in env.api_trace],
        "wall_ms": round(elapsed_ms, 2),
        "results": results,
    }


def run_negative_probes_pe32(dll_path: Path = DEFAULT_X86_DLL) -> Dict[str, Any]:
    """Prueft `UnimplementedApiError` bei fremdem `IAT_TRAP` sowie `--no-registry`-Fallback auf `fn01`."""
    env_bad = make_profile_env32("default")
    sb_bad = UnicornPe32Win32Sandbox(dll_path, env_bad)
    unknown_trap = sb_bad.pe.iat_trap_base + 0xF00
    unknown_raised = False
    try:
        sb_bad.mem.write_u32(sb_bad.pe.initial_esp, sb_bad.pe.ret_sentinel)
        sb_bad.mu.reg_write(sb_bad._reg_ids[2], sb_bad.pe.initial_esp)
        sb_bad.mu.emu_start(unknown_trap, sb_bad.pe.ret_sentinel)
        if sb_bad.fatal_error is not None:
            raise sb_bad.fatal_error
    except UnimplementedApiError:
        unknown_raised = True

    env_fb = make_profile_env32("default", registry_enabled=False)
    sb_fb = UnicornPe32Win32Sandbox(dll_path, env_fb)
    r_fb = sb_fb.call_export("fn01_fetch_and_store_hwid", [])
    fb_raw = sb_fb.mem.read_cstr(sb_fb.base + sb_fb.bss_raw_rva)
    fb_hash = sb_fb.mem.read_u64(sb_fb.base + sb_fb.bss_hash_rva)

    return {
        "unknown_trap_raised": unknown_raised,
        "no_registry_callee_ok": r_fb["callee_saved_ok"],
        "no_registry_cached_raw": fb_raw,
        "no_registry_cached_hash": f"0x{fb_hash:016x}",
        "no_registry_api_calls": r_fb["api_seq"],
    }


def _compare_single_fn_x86_vs_x64(fn_name: str, x86_val: Dict[str, Any], x64_val: Dict[str, Any]) -> Dict[str, Any]:
    """Vergleicht ein einzelnes Funktionsergebnis zwischen PE32 (`x86`) und PE32+ (`x64`)."""
    ignore = {"api_seq", "score_f64_hex"}
    if fn_name == "fn06_fetch_system_score":
        s32 = float(x86_val["score"])
        s64 = float(x64_val["score"])
        b32 = _f64_to_u64(s32)
        b64 = _f64_to_u64(s64)
        ulp_diff = abs(b32 - b64)
        close_ok = math.isclose(s32, s64, rel_tol=1e-12, abs_tol=1e-12) and bool(x86_val["callee_saved_ok"]) and bool(
            x64_val["callee_saved_ok"]
        )
        return {
            "fn": fn_name,
            "match": close_ok,
            "bit_exact": b32 == b64,
            "f64_ulp_diff": ulp_diff,
            "x86_f64_hex": f"0x{b32:016x}",
            "x64_f64_hex": f"0x{b64:016x}",
        }

    lhs = {k: v for k, v in x86_val.items() if k not in ignore}
    rhs = {k: v for k, v in x64_val.items() if k not in ignore}
    eq = lhs == rhs
    info: Dict[str, Any] = {"fn": fn_name, "match": eq, "bit_exact": eq}
    if not eq:
        info["x86"] = lhs
        info["x64"] = rhs
    return info


def run_sandbox_suite(
    profiles: Sequence[str],
    dll_path: Path = DEFAULT_X86_DLL,
    *,
    compare_x64: bool = False,
    registry_enabled: bool = True,
) -> Dict[str, Any]:
    """Fuehrt die 32-Bit-Win32-Sandbox ueber `profiles` aus und vergleicht optional gegen x64."""
    if str(_THIS_DIR) not in sys.path:
        sys.path.insert(0, str(_THIS_DIR))

    if not _unicorn_available():
        from pe32_emu_harness import load_pe32_image

        pe_static = load_pe32_image(dll_path, target_base=0x20000000)
        raw_rva, hash_rva = resolve_bss_cache_rvas(dll_path)
        return {
            "schema": "re_lab.pe32_win32_sandbox_all10.v1",
            "status": "unavailable",
            "reason": "unicorn unavailable (--no-venv)",
            "dll": dll_path.name,
            "static_pe32_ok": pe_static.checksum_ok and not pe_static.null_page_mapped and len(pe_static.exports) == 10,
            "relocs_applied": pe_static.relocs_applied,
            "exports_found": len(pe_static.exports),
            "imports_found": len(pe_static.imports),
            "bss_rvas": {"cached_hwid_raw": f"0x{raw_rva:04x}", "cached_hwid_hash": f"0x{hash_rva:04x}"},
        }

    from unicorn_win32_sandbox import run_all_10_unicorn

    rows: List[Dict[str, Any]] = []
    tot_x86_ms = 0.0
    tot_x64_ms = 0.0
    total_calls = 0
    matched_calls = 0
    bit_exact_calls = 0

    for pname in profiles:
        rep32 = run_all_10_pe32(dll_path, pname, registry_enabled=registry_enabled)
        tot_x86_ms += rep32["wall_ms"]
        row: Dict[str, Any] = {"profile": pname, "pe32": rep32}

        if compare_x64 and registry_enabled:
            rep64 = run_all_10_unicorn(DEFAULT_X64_DLL, pname)
            tot_x64_ms += rep64["wall_ms"]
            fn_cmps: List[Dict[str, Any]] = []
            for fn_name, v32 in rep32["results"].items():
                total_calls += 1
                cmp_res = _compare_single_fn_x86_vs_x64(fn_name, v32, rep64["results"][fn_name])
                if cmp_res["match"]:
                    matched_calls += 1
                if cmp_res["bit_exact"]:
                    bit_exact_calls += 1
                fn_cmps.append(cmp_res)

            core_apis_32 = [a for a in rep32["api_calls_flat"] if not a.lower().startswith("libgcc_s_dw2-1.dll!")]
            core_apis_64 = [a for a in rep64["api_calls_flat"] if not a.lower().startswith("vmprotectsdk64.dll!")]
            core_api_match = core_apis_32 == core_apis_64
            bss_match = (
                rep32["results"]["fn01_fetch_and_store_hwid"]["cached_hwid_raw"]
                == rep64["results"]["fn01_fetch_and_store_hwid"]["cached_hwid_raw"]
                and rep32["results"]["fn01_fetch_and_store_hwid"]["cached_hwid_hash"]
                == rep64["results"]["fn01_fetch_and_store_hwid"]["cached_hwid_hash"]
            )
            row["x64_wall_ms"] = rep64["wall_ms"]
            row["x64_api_call_count"] = rep64["api_call_count"]
            row["win32_ucrt_core_api_count"] = len(core_apis_32)
            row["win32_ucrt_core_api_seq_match"] = core_api_match
            row["bss_state_match"] = bss_match
            row["fn_comparisons"] = fn_cmps
            row["diffs"] = [c for c in fn_cmps if not c["match"]]
            row["parity_ok"] = (
                all(c["match"] for c in fn_cmps)
                and core_api_match
                and bss_match
                and rep32["all_callee_saved_ok"]
                and rep64["all_callee_saved_ok"]
            )
        rows.append(row)

    neg = run_negative_probes_pe32(dll_path)
    neg_ok = (
        neg["unknown_trap_raised"]
        and neg["no_registry_callee_ok"]
        and neg["no_registry_cached_raw"] == "DEMO-WIN64"
    )
    all_ok = neg_ok and all(r.get("parity_ok", r["pe32"]["all_callee_saved_ok"]) for r in rows)

    return {
        "schema": "re_lab.pe32_win32_sandbox_all10.v1",
        "status": "ok",
        "dll": dll_path.name,
        "x64_reference_dll": DEFAULT_X64_DLL.name if (compare_x64 and registry_enabled) else None,
        "profiles_run": list(profiles),
        "registry_enabled": registry_enabled,
        "total_calls_checked": total_calls if (compare_x64 and registry_enabled) else sum(
            r["pe32"]["exports_executed"] for r in rows
        ),
        "matched_calls": matched_calls if (compare_x64 and registry_enabled) else None,
        "bit_exact_calls": bit_exact_calls if (compare_x64 and registry_enabled) else None,
        "all_parity_ok": all_ok,
        "total_pe32_ms": round(tot_x86_ms, 2),
        "total_x64_ms": round(tot_x64_ms, 2) if (compare_x64 and registry_enabled) else None,
        "negative_probes": neg,
        "profiles": rows,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI-Einstiegspunkt fuer `--profile`, `--compare-x64`, `--no-registry`, `--json` und `--no-venv`."""
    raw_args = list(sys.argv[1:] if argv is None else argv)
    if "--no-venv" not in raw_args:
        reexec_rc = _ensure_venv(raw_args)
        if reexec_rc is not None:
            return reexec_rc

    parser = argparse.ArgumentParser(description="Unicorn-2 PE32 (x86-32) Win32-API-Sandbox (fn01..fn10)")
    parser.add_argument("--dll", type=Path, default=DEFAULT_X86_DLL, help="Pfad zur 32-Bit-PE32-DLL")
    parser.add_argument("--profile", choices=("all", "default", "minimal-vm", "high-spec"), default="all")
    parser.add_argument("--compare-x64", action="store_true", help="30/30-Kreuzvalidierung gegen x64-Unicorn-Sandbox")
    parser.add_argument("--no-registry", action="store_true", help="Leere Registry fuer Fallback-Test auf fn01")
    parser.add_argument("--no-venv", action="store_true", help="Keine automatische `.venv`-Delegation")
    parser.add_argument("--json", action="store_true", help="Vollstaendigen JSON-Bericht ausgeben")
    args = parser.parse_args(raw_args)

    profiles = ("default", "minimal-vm", "high-spec") if args.profile == "all" else (args.profile,)
    rep = run_sandbox_suite(
        profiles,
        args.dll,
        compare_x64=args.compare_x64,
        registry_enabled=not args.no_registry,
    )
    if args.json:
        print(json.dumps(rep, indent=2))
        return 0 if (rep["status"] == "unavailable" and rep["static_pe32_ok"]) or rep.get("all_parity_ok") else 1

    if rep["status"] == "unavailable":
        print(
            f"=== PE32 Win32 Sandbox ({rep['dll']}) | status=unavailable ({rep['reason']}) "
            f"| static_pe32_ok={rep['static_pe32_ok']} relocs={rep['relocs_applied']} ==="
        )
        return 0 if rep["static_pe32_ok"] else 1

    cmp_txt = ""
    if rep["matched_calls"] is not None:
        cmp_txt = (
            f" | x64_match={rep['matched_calls']}/{rep['total_calls_checked']} "
            f"(bit_exact={rep['bit_exact_calls']}/{rep['total_calls_checked']})"
        )
    print(
        f"=== Unicorn-2 PE32 Win32 Sandbox ({rep['dll']}) | calls={rep['total_calls_checked']}"
        f"{cmp_txt} | ok={rep['all_parity_ok']} | pe32={rep['total_pe32_ms']:.2f}ms ==="
    )
    for row in rep["profiles"]:
        p32 = row["pe32"]
        extra = ""
        if "win32_ucrt_core_api_seq_match" in row:
            fn06_cmp = next(c for c in row["fn_comparisons"] if c["fn"] == "fn06_fetch_system_score")
            extra = (
                f" | core_apis={row['win32_ucrt_core_api_count']}/34(match={row['win32_ucrt_core_api_seq_match']})"
                f" bss_eq={row['bss_state_match']} fn06_ulp={fn06_cmp['f64_ulp_diff']} diffs={len(row['diffs'])}"
            )
        print(
            f"  [{row['profile']:<10}] apis={p32['api_call_count']:2d} "
            f"(stdcall={p32['stdcall_api_calls']}, cdecl={p32['cdecl_api_calls']}, libgcc={p32['libgcc_helper_calls']}) "
            f"callee={p32['all_callee_saved_ok']} {p32['wall_ms']:.2f}ms{extra}"
        )
    neg = rep["negative_probes"]
    print(
        f"  NEGATIVES: unknown_trap_raised={neg['unknown_trap_raised']} "
        f"no_registry_fallback={neg['no_registry_cached_raw']!r} callee={neg['no_registry_callee_ok']}"
    )
    return 0 if rep["all_parity_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
