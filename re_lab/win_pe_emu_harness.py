#!/usr/bin/env python3
"""Clean Windows PE32+ (x64) emulation harness for our own unprotected DLLs.

Works today with Python 3 standard library only (`--dry-run`, `--json`).
Optional `--run` backend uses Unicorn Engine if installed (never auto-maps
RWX pages on unmapped accesses, never silently ignores unknown Win32 APIs,
and contains zero anti-debug / VMProtect bypass hacks).
"""

from __future__ import annotations

import argparse
import json
import struct
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

# Memory protection flags
PROT_R = 1
PROT_W = 2
PROT_X = 4

# Fixed virtual layout constants (deliberately far from 0x0!)
MIN_VALID_VA = 0x10000
STACK_BASE = 0x0000007000000000
STACK_SIZE = 0x00100000  # 1 MiB
HEAP_BASE = 0x0000008000000000
HEAP_SIZE = 0x00100000   # 1 MiB
IAT_TRAP_BASE = 0x00007FFF00000000
IAT_TRAP_STRIDE = 16
RET_SENTINEL_BASE = 0x00007FFF00010000
RET_SENTINEL_SIZE = 0x1000

# Win32 constants
ERROR_SUCCESS = 0
ERROR_FILE_NOT_FOUND = 2
ERROR_INVALID_HANDLE = 6
ERROR_INVALID_PARAMETER = 87
ERROR_INSUFFICIENT_BUFFER = 122
ERROR_MORE_DATA = 234
REG_SZ = 1
REG_EXPAND_SZ = 2
HKEY_LOCAL_MACHINE = 0x80000002
PROCESSOR_ARCHITECTURE_AMD64 = 9

# PE DataDirectory indices
DD_EXPORT = 0
DD_IMPORT = 1
DD_RESOURCE = 2
DD_EXCEPTION = 3
DD_SECURITY = 4
DD_BASERELOC = 5
DD_DEBUG = 6
DD_TLS = 9
DD_IAT = 12

IMAGE_REL_BASED_ABSOLUTE = 0
IMAGE_REL_BASED_DIR64 = 10
IMAGE_SCN_MEM_DISCARDABLE = 0x02000000
IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_READ = 0x40000000
IMAGE_SCN_MEM_WRITE = 0x80000000

DATA_DIR_NAMES = [
    "Export", "Import", "Resource", "Exception", "Security", "BaseReloc",
    "Debug", "Architecture", "GlobalPtr", "TLS", "LoadConfig", "BoundImport",
    "IAT", "DelayImport", "CLR", "Reserved",
]


class HarnessError(RuntimeError):
    """Base error raised by the PE emulation harness."""


class MemoryAccessViolation(HarnessError):
    """Raised on unmapped access or R/W/X permission violation."""


class UnimplementedApiError(HarnessError):
    """Raised loudly when an unmocked Win32/CRT API is invoked."""


def page_align_up(value: int, align: int = 0x1000) -> int:
    return (value + align - 1) & ~(align - 1)


def perm_str(perms: int) -> str:
    return (
        ("R" if perms & PROT_R else "-")
        + ("W" if perms & PROT_W else "-")
        + ("X" if perms & PROT_X else "-")
    )


def _read_cstr(data: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(data):
        return ""
    end = data.find(b"\x00", offset)
    if end == -1:
        end = len(data)
    return data[offset:end].decode("ascii", errors="replace")


@dataclass
class MemoryRegion:
    base: int
    size: int
    perms: int
    name: str
    data: bytearray

    @property
    def end(self) -> int:
        return self.base + self.size

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "base": f"0x{self.base:x}",
            "end": f"0x{self.end:x}",
            "size": self.size,
            "perms": perm_str(self.perms),
            "perms_mask": self.perms,
        }


class VirtualMemoryMap:
    """Strict paged virtual memory map with explicit R/W/X flags.

    Never auto-maps RWX pages on fault and forbids null-page mappings.
    """

    def __init__(self) -> None:
        self.regions: List[MemoryRegion] = []

    def map_region(
        self,
        base: int,
        size: int,
        perms: int,
        name: str,
        initial_bytes: bytes = b"",
    ) -> MemoryRegion:
        if base < MIN_VALID_VA:
            raise HarnessError(f"Refusing to map low/null address 0x{base:x} ({name})")
        if size <= 0:
            raise HarnessError(f"Invalid region size {size} for {name}")
        aligned = page_align_up(size)
        end = base + aligned
        if len(initial_bytes) > aligned:
            raise HarnessError(f"Initial data ({len(initial_bytes)} B) exceeds {aligned} B for {name}")
        for r in self.regions:
            if not (end <= r.base or base >= r.end):
                raise HarnessError(
                    f"Region overlap: {name} [0x{base:x}, 0x{end:x}) overlaps "
                    f"{r.name} [0x{r.base:x}, 0x{r.end:x})"
                )
        buf = bytearray(aligned)
        if initial_bytes:
            buf[:len(initial_bytes)] = initial_bytes
        region = MemoryRegion(base=base, size=aligned, perms=perms, name=name, data=buf)
        self.regions.append(region)
        self.regions.sort(key=lambda r: r.base)
        return region

    def find_region(self, va: int, size: int = 1) -> Optional[MemoryRegion]:
        if size <= 0:
            return None
        for r in self.regions:
            if r.base <= va and va + size <= r.end:
                return r
        return None

    def _check(self, va: int, size: int, need_perm: int, op: str) -> MemoryRegion:
        region = self.find_region(va, size)
        if region is None:
            raise MemoryAccessViolation(f"Unmapped {op} at 0x{va:x} ({size} B)")
        if (region.perms & need_perm) != need_perm:
            raise MemoryAccessViolation(
                f"Permission denied for {op} at 0x{va:x} ({size} B) in {region.name} "
                f"(have {perm_str(region.perms)}, need {perm_str(need_perm)})"
            )
        return region

    def read(self, va: int, size: int) -> bytes:
        r = self._check(va, size, PROT_R, "READ")
        off = va - r.base
        return bytes(r.data[off:off + size])

    def write(self, va: int, payload: bytes) -> None:
        r = self._check(va, len(payload), PROT_W, "WRITE")
        off = va - r.base
        r.data[off:off + len(payload)] = payload

    def fetch(self, va: int, size: int) -> bytes:
        r = self._check(va, size, PROT_X, "EXEC")
        off = va - r.base
        return bytes(r.data[off:off + size])

    def write_raw(self, va: int, payload: bytes) -> None:
        """Loader-only write (used strictly for relocations / IAT patching)."""
        r = self.find_region(va, len(payload))
        if r is None:
            raise MemoryAccessViolation(f"Loader write to unmapped 0x{va:x} ({len(payload)} B)")
        off = va - r.base
        r.data[off:off + len(payload)] = payload

    def read_raw(self, va: int, size: int) -> bytes:
        r = self.find_region(va, size)
        if r is None:
            raise MemoryAccessViolation(f"Loader read from unmapped 0x{va:x} ({size} B)")
        off = va - r.base
        return bytes(r.data[off:off + size])

    def read_cstr(self, va: int, max_len: int = 4096) -> str:
        r = self._check(va, 1, PROT_R, "READ_CSTR")
        off = va - r.base
        limit = min(r.end - va, max_len)
        end = r.data.find(b"\x00", off, off + limit)
        if end == -1:
            end = off + limit
        return r.data[off:end].decode("ascii", errors="replace")

    def read_u64(self, va: int) -> int:
        return struct.unpack("<Q", self.read(va, 8))[0]

    def write_u32(self, va: int, value: int) -> None:
        self.write(va, struct.pack("<I", value & 0xFFFFFFFF))

    def write_u64(self, va: int, value: int) -> None:
        self.write(va, struct.pack("<Q", value & 0xFFFFFFFFFFFFFFFF))


@dataclass
class ImportThunk:
    thunk_va: int
    iat_slot_va: int
    dll: str
    symbol: str
    mocked: bool


@dataclass
class LoadedPE64:
    path: Path
    original_base: int
    loaded_base: int
    reloc_delta: int
    entry_point_rva: int
    entry_point_va: int
    size_of_image: int
    size_of_headers: int
    coff_characteristics: int
    dll_characteristics: int
    mem: VirtualMemoryMap
    sections: List[Dict[str, Any]]
    exports: Dict[str, int]
    exports_by_ordinal: Dict[int, int]
    imports: List[ImportThunk]
    thunk_map: Dict[int, ImportThunk]
    relocs_applied: int
    relocs_skipped_abs: int
    reloc_samples: List[Dict[str, str]]
    tls: Optional[Dict[str, Any]]
    data_dirs: Dict[str, Dict[str, int]]
    iat_trap_base: int
    iat_trap_size: int
    stack_base: int
    stack_size: int
    initial_rsp: int
    heap_base: int
    heap_size: int
    ret_sentinel: int

    def summary(self, focus_func: Optional[str] = None) -> Dict[str, Any]:
        mocked_cnt = sum(1 for t in self.imports if t.mocked)
        unmocked = sorted({f"{t.dll}!{t.symbol}" for t in self.imports if not t.mocked})
        out: Dict[str, Any] = {
            "dll": str(self.path),
            "format": "PE32+",
            "original_base": f"0x{self.original_base:x}",
            "loaded_base": f"0x{self.loaded_base:x}",
            "reloc_delta": f"{self.reloc_delta:+#x}",
            "entry_point_rva": f"0x{self.entry_point_rva:x}",
            "entry_point_va": f"0x{self.entry_point_va:x}",
            "size_of_image": self.size_of_image,
            "coff_characteristics": f"0x{self.coff_characteristics:04x}",
            "dll_characteristics": f"0x{self.dll_characteristics:04x}",
            "regions": [r.to_dict() for r in self.mem.regions],
            "relocs_applied": self.relocs_applied,
            "relocs_skipped_abs": self.relocs_skipped_abs,
            "reloc_samples": self.reloc_samples,
            "exports_named_count": len(self.exports),
            "exports_total_count": len(self.exports_by_ordinal),
            "exports": {k: f"0x{v:x}" for k, v in sorted(self.exports.items())},
            "imports_total": len(self.imports),
            "imports_mocked": mocked_cnt,
            "imports_unmocked": unmocked,
            "iat_trap_range": f"0x{self.iat_trap_base:x}..0x{self.iat_trap_base + self.iat_trap_size:x}",
            "stack_range": f"0x{self.stack_base:x}..0x{self.stack_base + self.stack_size:x}",
            "initial_rsp": f"0x{self.initial_rsp:x}",
            "heap_range": f"0x{self.heap_base:x}..0x{self.heap_base + self.heap_size:x}",
            "ret_sentinel": f"0x{self.ret_sentinel:x}",
            "null_page_mapped": self.mem.find_region(0, 1) is not None,
            "tls": self.tls,
        }
        if focus_func is not None:
            va = self.exports.get(focus_func)
            out["focus_func"] = {
                "name": focus_func,
                "found": va is not None,
                "va": f"0x{va:x}" if va is not None else None,
            }
        return out


# ---------------------------------------------------------------------------
# Microsoft x64 ABI mock environment (deterministic, loudly failing)
# ---------------------------------------------------------------------------

@dataclass
class MockCallContext:
    mem: VirtualMemoryMap
    get_arg: Callable[[int], int]
    set_ret: Callable[[int], None]
    env: "Win32MockEnv"


@dataclass
class Win32MockEnv:
    """Explicit, deterministic Win32/SDK mock state for our own DLLs."""

    computer_name: str = "RELAB-EMU-WIN64"
    volume_serial: int = 0x5A17C0DE
    disk_total: int = 512 * 1024 * 1024 * 1024
    disk_free: int = 256 * 1024 * 1024 * 1024
    cpu_count: int = 8
    page_size: int = 4096
    ram_total: int = 16 * 1024 * 1024 * 1024
    ram_avail: int = 10 * 1024 * 1024 * 1024
    last_error: int = 0
    heap_cursor: int = HEAP_BASE
    heap_end: int = HEAP_BASE + HEAP_SIZE
    next_hkey: int = 0x1000
    open_keys: Dict[int, str] = field(default_factory=dict)
    registry: Dict[str, str] = field(default_factory=lambda: {
        r"HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid": "11111111-2222-3333-4444-555555555555",
        r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\CurrentBuild": "26100",
        r"HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0\ProcessorNameString": "Virtual x86_64 Lab CPU",
    })
    call_log: List[str] = field(default_factory=list)
    marker_events: List[str] = field(default_factory=list)

    def _root_name(self, hkey: int) -> Optional[str]:
        if hkey == HKEY_LOCAL_MACHINE:
            return "HKLM"
        return self.open_keys.get(hkey)

    def heap_alloc(self, mem: VirtualMemoryMap, nbytes: int, zero: bool = True) -> int:
        aligned = (nbytes + 15) & ~15
        if aligned <= 0:
            aligned = 16
        if self.heap_cursor + aligned > self.heap_end:
            raise HarnessError("Mock heap exhausted")
        addr = self.heap_cursor
        self.heap_cursor += aligned
        if zero:
            mem.write(addr, b"\x00" * aligned)
        return addr

    def dispatch(self, dll: str, symbol: str, ctx: MockCallContext) -> None:
        key = (dll.lower(), symbol)
        handler = MOCK_HANDLERS.get(key)
        self.call_log.append(f"{dll}!{symbol}")
        if handler is None:
            raise UnimplementedApiError(
                f"Unmocked API called: {dll}!{symbol} (refusing silent STATUS_SUCCESS)"
            )
        handler(ctx)


def _mock_reg_open_key_ex_a(ctx: MockCallContext) -> None:
    hroot = ctx.get_arg(0)
    subkey_va = ctx.get_arg(1)
    phk_result = ctx.get_arg(4)
    root = ctx.env._root_name(hroot)
    if root is None or subkey_va == 0 or phk_result == 0:
        ctx.set_ret(ERROR_INVALID_PARAMETER)
        return
    subkey = ctx.mem.read_cstr(subkey_va)
    full = f"{root}\\{subkey}"
    # Check exact prefix match in mock registry
    prefix = full + "\\"
    if not any(k.lower().startswith(prefix.lower()) for k in ctx.env.registry):
        ctx.set_ret(ERROR_FILE_NOT_FOUND)
        return
    handle = ctx.env.next_hkey
    ctx.env.next_hkey += 1
    ctx.env.open_keys[handle] = full
    ctx.mem.write_u64(phk_result, handle)
    ctx.set_ret(ERROR_SUCCESS)


def _mock_reg_query_value_ex_a(ctx: MockCallContext) -> None:
    hkey = ctx.get_arg(0)
    val_name_va = ctx.get_arg(1)
    lp_type = ctx.get_arg(3)
    lp_data = ctx.get_arg(4)
    lpcb_data = ctx.get_arg(5)
    key_path = ctx.env.open_keys.get(hkey)
    if key_path is None:
        ctx.set_ret(ERROR_INVALID_HANDLE)
        return
    val_name = ctx.mem.read_cstr(val_name_va) if val_name_va else ""
    lookup = f"{key_path}\\{val_name}".lower()
    matched = None
    for k, v in ctx.env.registry.items():
        if k.lower() == lookup:
            matched = v
            break
    if matched is None:
        ctx.set_ret(ERROR_FILE_NOT_FOUND)
        return
    encoded = matched.encode("ascii") + b"\x00"
    if lp_type:
        ctx.mem.write_u32(lp_type, REG_SZ)
    if lpcb_data == 0:
        ctx.set_ret(ERROR_INVALID_PARAMETER)
        return
    cap = struct.unpack("<I", ctx.mem.read(lpcb_data, 4))[0]
    if lp_data == 0:
        ctx.mem.write_u32(lpcb_data, len(encoded))
        ctx.set_ret(ERROR_SUCCESS)
        return
    if cap < len(encoded):
        ctx.mem.write_u32(lpcb_data, len(encoded))
        ctx.set_ret(ERROR_MORE_DATA)
        return
    ctx.mem.write(lp_data, encoded)
    ctx.mem.write_u32(lpcb_data, len(encoded))
    ctx.set_ret(ERROR_SUCCESS)


def _mock_reg_close_key(ctx: MockCallContext) -> None:
    hkey = ctx.get_arg(0)
    if hkey in ctx.env.open_keys:
        del ctx.env.open_keys[hkey]
        ctx.set_ret(ERROR_SUCCESS)
    else:
        ctx.set_ret(ERROR_INVALID_HANDLE)


def _mock_get_computer_name_a(ctx: MockCallContext) -> None:
    buf_va = ctx.get_arg(0)
    size_va = ctx.get_arg(1)
    if buf_va == 0 or size_va == 0:
        ctx.env.last_error = ERROR_INVALID_PARAMETER
        ctx.set_ret(0)
        return
    cap = struct.unpack("<I", ctx.mem.read(size_va, 4))[0]
    name_b = ctx.env.computer_name.encode("ascii")
    if cap < len(name_b) + 1:
        ctx.mem.write_u32(size_va, len(name_b) + 1)
        ctx.env.last_error = ERROR_INSUFFICIENT_BUFFER
        ctx.set_ret(0)
        return
    ctx.mem.write(buf_va, name_b + b"\x00")
    ctx.mem.write_u32(size_va, len(name_b))
    ctx.set_ret(1)


def _mock_get_disk_free_space_ex_a(ctx: MockCallContext) -> None:
    avail_va = ctx.get_arg(1)
    total_va = ctx.get_arg(2)
    tfree_va = ctx.get_arg(3)
    if avail_va:
        ctx.mem.write_u64(avail_va, ctx.env.disk_free)
    if total_va:
        ctx.mem.write_u64(total_va, ctx.env.disk_total)
    if tfree_va:
        ctx.mem.write_u64(tfree_va, ctx.env.disk_free)
    ctx.set_ret(1)


def _mock_get_volume_information_a(ctx: MockCallContext) -> None:
    serial_va = ctx.get_arg(3)
    if serial_va:
        ctx.mem.write_u32(serial_va, ctx.env.volume_serial)
    ctx.set_ret(1)


def _mock_get_system_info(ctx: MockCallContext) -> None:
    si_va = ctx.get_arg(0)
    if si_va == 0:
        return
    # SYSTEM_INFO on x64 is 48 bytes
    si = bytearray(48)
    struct.pack_into("<H", si, 0, PROCESSOR_ARCHITECTURE_AMD64)
    struct.pack_into("<I", si, 4, ctx.env.page_size)
    struct.pack_into("<Q", si, 8, 0x10000)
    struct.pack_into("<Q", si, 16, 0x7FFFFFFEFFFF)
    struct.pack_into("<Q", si, 24, (1 << ctx.env.cpu_count) - 1)
    struct.pack_into("<I", si, 32, ctx.env.cpu_count)
    struct.pack_into("<I", si, 36, 8664)
    struct.pack_into("<I", si, 40, 0x10000)
    ctx.mem.write(si_va, bytes(si))
    ctx.set_ret(0)


def _mock_global_memory_status_ex(ctx: MockCallContext) -> None:
    ms_va = ctx.get_arg(0)
    if ms_va == 0:
        ctx.env.last_error = ERROR_INVALID_PARAMETER
        ctx.set_ret(0)
        return
    dw_len = struct.unpack("<I", ctx.mem.read(ms_va, 4))[0]
    if dw_len < 64:
        ctx.env.last_error = ERROR_INVALID_PARAMETER
        ctx.set_ret(0)
        return
    ms = bytearray(64)
    struct.pack_into("<IIQQQQQQQ", ms, 0, 64, 38, ctx.env.ram_total, ctx.env.ram_avail,
                     ctx.env.ram_total, ctx.env.ram_avail, 0x800000000000, 0x7FFFFF000000, 0)
    ctx.mem.write(ms_va, bytes(ms))
    ctx.set_ret(1)


def _mock_ret_true(ctx: MockCallContext) -> None:
    ctx.set_ret(1)


def _mock_ret_zero(ctx: MockCallContext) -> None:
    ctx.set_ret(0)


def _mock_get_last_error(ctx: MockCallContext) -> None:
    ctx.set_ret(ctx.env.last_error)


def _mock_vmp_begin(ctx: MockCallContext) -> None:
    name_va = ctx.get_arg(0)
    label = ctx.mem.read_cstr(name_va) if name_va else "<unnamed>"
    ctx.env.marker_events.append(f"BEGIN:{label}")
    ctx.set_ret(0)


def _mock_vmp_end(ctx: MockCallContext) -> None:
    ctx.env.marker_events.append("END")
    ctx.set_ret(0)


def _mock_calloc(ctx: MockCallContext) -> None:
    count = ctx.get_arg(0)
    elem = ctx.get_arg(1)
    ctx.set_ret(ctx.env.heap_alloc(ctx.mem, count * elem, zero=True))


def _mock_free(ctx: MockCallContext) -> None:
    ctx.set_ret(0)


def _mock_strlen(ctx: MockCallContext) -> None:
    s_va = ctx.get_arg(0)
    ctx.set_ret(len(ctx.mem.read_cstr(s_va)) if s_va else 0)


def _mock_memcpy(ctx: MockCallContext) -> None:
    dst = ctx.get_arg(0)
    src = ctx.get_arg(1)
    n = ctx.get_arg(2)
    if n > 0:
        ctx.mem.write(dst, ctx.mem.read(src, n))
    ctx.set_ret(dst)


MOCK_HANDLERS: Dict[Tuple[str, str], Callable[[MockCallContext], None]] = {
    ("advapi32.dll", "RegOpenKeyExA"): _mock_reg_open_key_ex_a,
    ("advapi32.dll", "RegQueryValueExA"): _mock_reg_query_value_ex_a,
    ("advapi32.dll", "RegCloseKey"): _mock_reg_close_key,
    ("kernel32.dll", "GetComputerNameA"): _mock_get_computer_name_a,
    ("kernel32.dll", "GetDiskFreeSpaceExA"): _mock_get_disk_free_space_ex_a,
    ("kernel32.dll", "GetVolumeInformationA"): _mock_get_volume_information_a,
    ("kernel32.dll", "GetSystemInfo"): _mock_get_system_info,
    ("kernel32.dll", "GetNativeSystemInfo"): _mock_get_system_info,
    ("kernel32.dll", "GlobalMemoryStatusEx"): _mock_global_memory_status_ex,
    ("kernel32.dll", "DisableThreadLibraryCalls"): _mock_ret_true,
    ("kernel32.dll", "GetLastError"): _mock_get_last_error,
    ("kernel32.dll", "InitializeCriticalSection"): _mock_ret_zero,
    ("kernel32.dll", "EnterCriticalSection"): _mock_ret_zero,
    ("kernel32.dll", "LeaveCriticalSection"): _mock_ret_zero,
    ("kernel32.dll", "DeleteCriticalSection"): _mock_ret_zero,
    ("kernel32.dll", "TlsGetValue"): _mock_ret_zero,
    ("kernel32.dll", "Sleep"): _mock_ret_zero,
    ("api-ms-win-crt-heap-l1-1-0.dll", "calloc"): _mock_calloc,
    ("api-ms-win-crt-heap-l1-1-0.dll", "free"): _mock_free,
    ("api-ms-win-crt-string-l1-1-0.dll", "strlen"): _mock_strlen,
    ("api-ms-win-crt-private-l1-1-0.dll", "memcpy"): _mock_memcpy,
    # Unprotected SDK marker stubs (not a bypass of any protected runtime!)
    ("vmprotectsdk64.dll", "VMProtectBeginVirtualization"): _mock_vmp_begin,
    ("vmprotectsdk64.dll", "VMProtectBeginMutation"): _mock_vmp_begin,
    ("vmprotectsdk64.dll", "VMProtectBeginUltra"): _mock_vmp_begin,
    ("vmprotectsdk64.dll", "VMProtectBegin"): _mock_vmp_begin,
    ("vmprotectsdk64.dll", "VMProtectEnd"): _mock_vmp_end,
}


# ---------------------------------------------------------------------------
# PE32+ parser & strict virtual loader
# ---------------------------------------------------------------------------

def _section_perms(chars: int) -> int:
    perms = 0
    if chars & IMAGE_SCN_MEM_READ:
        perms |= PROT_R
    if chars & IMAGE_SCN_MEM_WRITE:
        perms |= PROT_W
    if chars & IMAGE_SCN_MEM_EXECUTE:
        perms |= PROT_X
    return perms


def load_pe64_image(path: Path, target_base: Optional[int] = None) -> LoadedPE64:
    if not path.is_file():
        raise HarnessError(f"PE file not found: {path}")
    raw = path.read_bytes()
    if len(raw) < 0x40 or raw[:2] != b"MZ":
        raise HarnessError(f"Not a valid MZ/PE file: {path}")
    pe_off = struct.unpack_from("<I", raw, 0x3C)[0]
    if pe_off + 24 > len(raw) or raw[pe_off:pe_off + 4] != b"PE\x00\x00":
        raise HarnessError(f"Invalid PE signature: {path}")

    coff_off = pe_off + 4
    machine, nsec, _, sym_ptr, num_syms, oh_sz, coff_chars = struct.unpack_from("<HHIIIHH", raw, coff_off)
    if machine != 0x8664:
        raise HarnessError(f"Expected x86-64 (0x8664), got 0x{machine:04x}")
    opt_off = coff_off + 20
    if opt_off + 112 > len(raw):
        raise HarnessError("Truncated OptionalHeader")
    magic = struct.unpack_from("<H", raw, opt_off)[0]
    if magic != 0x20B:
        raise HarnessError(f"Expected PE32+ (0x20B), got 0x{magic:04x}")

    entry_rva = struct.unpack_from("<I", raw, opt_off + 16)[0]
    image_base = struct.unpack_from("<Q", raw, opt_off + 24)[0]
    size_of_image, size_of_headers = struct.unpack_from("<II", raw, opt_off + 56)
    dll_chars = struct.unpack_from("<H", raw, opt_off + 70)[0]
    num_dd = struct.unpack_from("<I", raw, opt_off + 108)[0]

    data_dirs: Dict[str, Dict[str, int]] = {}
    for i in range(min(num_dd, len(DATA_DIR_NAMES))):
        rva, sz = struct.unpack_from("<II", raw, opt_off + 112 + i * 8)
        data_dirs[DATA_DIR_NAMES[i]] = {"rva": rva, "size": sz}

    loaded_base = image_base if target_base is None else target_base
    if loaded_base < MIN_VALID_VA or (loaded_base & 0xFFF) != 0:
        raise HarnessError(f"Invalid page-aligned target base: 0x{loaded_base:x}")
    reloc_delta = loaded_base - image_base

    mem = VirtualMemoryMap()
    # Map PE headers read-only
    hdr_bytes = raw[:min(size_of_headers, len(raw))]
    mem.map_region(loaded_base, max(size_of_headers, 0x1000), PROT_R, "PE_HEADERS", hdr_bytes)

    def resolve_sec_name(raw8: bytes) -> str:
        s = raw8.rstrip(b"\x00").decode("ascii", errors="replace")
        if s.startswith("/") and s[1:].isdigit() and sym_ptr and num_syms:
            strtab_off = sym_ptr + num_syms * 18
            return _read_cstr(raw, strtab_off + int(s[1:]))
        return s

    sec_off = opt_off + oh_sz
    sections: List[Dict[str, Any]] = []
    for i in range(nsec):
        off = sec_off + i * 40
        raw8, vsize, vaddr, raw_sz, raw_ptr, _, _, _, _, s_chars = struct.unpack_from("<8sIIIIIIHHI", raw, off)
        name = resolve_sec_name(raw8)
        perms = _section_perms(s_chars)
        sec_info = {
            "idx": i,
            "name": name,
            "vaddr": vaddr,
            "vsize": vsize,
            "raw_size": raw_sz,
            "raw_ptr": raw_ptr,
            "characteristics": s_chars,
            "perms": perm_str(perms),
        }
        sections.append(sec_info)
        # Skip non-runtime DWARF debug sections
        if name.startswith(".debug_"):
            continue
        span = max(vsize, raw_sz)
        if vaddr == 0 or span == 0:
            continue
        sec_bytes = raw[raw_ptr:raw_ptr + raw_sz] if (raw_sz > 0 and raw_ptr > 0) else b""
        # Keep non-discardable runtime sections (plus .reloc as read-only)
        mem.map_region(loaded_base + vaddr, span, perms or PROT_R, name, sec_bytes)

    def rva_sec_name(rva: int) -> str:
        r = mem.find_region(loaded_base + rva, 1)
        return r.name if r else "<unmapped>"

    # Apply DIR64 base relocations when rebasing
    relocs_applied = 0
    relocs_skipped_abs = 0
    reloc_samples: List[Dict[str, str]] = []
    reloc_dd = data_dirs.get("BaseReloc", {"rva": 0, "size": 0})
    if reloc_dd["rva"] and reloc_dd["size"]:
        cur = loaded_base + reloc_dd["rva"]
        end = cur + reloc_dd["size"]
        while cur + 8 <= end:
            page_rva, block_sz = struct.unpack("<II", mem.read_raw(cur, 8))
            if block_sz == 0:
                break
            if block_sz < 8 or cur + block_sz > end:
                raise HarnessError(f"Malformed BaseReloc block at 0x{cur:x} (size={block_sz})")
            n_entries = (block_sz - 8) // 2
            entries = mem.read_raw(cur + 8, n_entries * 2)
            for ei in range(n_entries):
                entry = struct.unpack_from("<H", entries, ei * 2)[0]
                rtype = entry >> 12
                roff = entry & 0x0FFF
                if rtype == IMAGE_REL_BASED_ABSOLUTE:
                    relocs_skipped_abs += 1
                elif rtype == IMAGE_REL_BASED_DIR64:
                    target_rva = page_rva + roff
                    slot_va = loaded_base + target_rva
                    old_va = struct.unpack("<Q", mem.read_raw(slot_va, 8))[0]
                    new_va = (old_va + reloc_delta) & 0xFFFFFFFFFFFFFFFF
                    if reloc_delta != 0:
                        mem.write_raw(slot_va, struct.pack("<Q", new_va))
                    relocs_applied += 1
                    if len(reloc_samples) < 5:
                        reloc_samples.append({
                            "rva": f"0x{target_rva:x}",
                            "old_va": f"0x{old_va:x}",
                            "new_va": f"0x{new_va:x}",
                        })
                else:
                    raise HarnessError(f"Unsupported relocation type {rtype} at page 0x{page_rva:x}")
            cur += block_sz

    # Parse Exports (named + ordinal-only)
    exports: Dict[str, int] = {}
    exports_by_ordinal: Dict[int, int] = {}
    exp_dd = data_dirs.get("Export", {"rva": 0, "size": 0})
    if exp_dd["rva"] and exp_dd["size"]:
        eo = loaded_base + exp_dd["rva"]
        _, _, _, _, ord_base, n_funcs, n_names, af_rva, an_rva, ao_rva = struct.unpack("<IIIIIIIIII", mem.read_raw(eo, 40))
        for idx in range(n_funcs):
            frva = struct.unpack("<I", mem.read_raw(loaded_base + af_rva + idx * 4, 4))[0]
            if frva:
                exports_by_ordinal[ord_base + idx] = loaded_base + frva
        for i in range(n_names):
            nrva = struct.unpack("<I", mem.read_raw(loaded_base + an_rva + i * 4, 4))[0]
            oidx = struct.unpack("<H", mem.read_raw(loaded_base + ao_rva + i * 2, 2))[0]
            name = mem.read_cstr(loaded_base + nrva)
            va = exports_by_ordinal.get(ord_base + oidx)
            if va is not None:
                exports[name] = va

    # Parse Imports and populate synthetic X-only IAT trap region
    raw_imports: List[Tuple[int, str, str]] = []
    imp_dd = data_dirs.get("Import", {"rva": 0, "size": 0})
    if imp_dd["rva"] and imp_dd["size"]:
        io = loaded_base + imp_dd["rva"]
        idx = 0
        while True:
            ilt_rva, _, _, name_rva, iat_rva = struct.unpack("<IIIII", mem.read_raw(io + idx * 20, 20))
            if not (ilt_rva or name_rva or iat_rva):
                break
            dll_name = mem.read_cstr(loaded_base + name_rva)
            thunk_rva = ilt_rva if ilt_rva else iat_rva
            tidx = 0
            while True:
                val = struct.unpack("<Q", mem.read_raw(loaded_base + thunk_rva + tidx * 8, 8))[0]
                if val == 0:
                    break
                if val & (1 << 63):
                    sym = f"#{val & 0xFFFF}"
                else:
                    sym = mem.read_cstr(loaded_base + (val & 0x7FFFFFFF) + 2)
                raw_imports.append((loaded_base + iat_rva + tidx * 8, dll_name, sym))
                tidx += 1
            idx += 1

    iat_trap_size = page_align_up(max(len(raw_imports) * IAT_TRAP_STRIDE, 0x1000))
    mem.map_region(IAT_TRAP_BASE, iat_trap_size, PROT_X, "IAT_TRAP", b"\xCC" * iat_trap_size)

    imports: List[ImportThunk] = []
    thunk_map: Dict[int, ImportThunk] = {}
    for slot_idx, (iat_slot_va, dll_name, sym) in enumerate(raw_imports):
        thunk_va = IAT_TRAP_BASE + slot_idx * IAT_TRAP_STRIDE
        mem.write_raw(iat_slot_va, struct.pack("<Q", thunk_va))
        mocked = (dll_name.lower(), sym) in MOCK_HANDLERS
        th = ImportThunk(thunk_va=thunk_va, iat_slot_va=iat_slot_va, dll=dll_name, symbol=sym, mocked=mocked)
        imports.append(th)
        thunk_map[thunk_va] = th

    # Parse TLS directory (after relocations!)
    tls_info: Optional[Dict[str, Any]] = None
    tls_dd = data_dirs.get("TLS", {"rva": 0, "size": 0})
    if tls_dd["rva"] and tls_dd["size"] >= 40:
        to = loaded_base + tls_dd["rva"]
        start_raw, end_raw, addr_idx, addr_cbs, zero_fill, tls_chars = struct.unpack("<QQQQII", mem.read_raw(to, 40))
        callbacks: List[Dict[str, str]] = []
        if addr_cbs and mem.find_region(addr_cbs, 8) is not None:
            ci = 0
            while ci < 64:
                cb_va = struct.unpack("<Q", mem.read_raw(addr_cbs + ci * 8, 8))[0]
                if cb_va == 0:
                    break
                cb_r = mem.find_region(cb_va, 1)
                callbacks.append({
                    "index": str(ci),
                    "va": f"0x{cb_va:x}",
                    "section": cb_r.name if cb_r else "<unmapped>",
                })
                ci += 1
        tls_info = {
            "rva": f"0x{tls_dd['rva']:x}",
            "start_raw_va": f"0x{start_raw:x}",
            "end_raw_va": f"0x{end_raw:x}",
            "raw_data_bytes": max(0, end_raw - start_raw),
            "address_of_index_va": f"0x{addr_idx:x}",
            "address_of_callbacks_va": f"0x{addr_cbs:x}",
            "size_of_zero_fill": zero_fill,
            "characteristics": f"0x{tls_chars:08x}",
            "callbacks": callbacks,
        }

    # Map stack, heap and return sentinel (explicit permissions, NO null page!)
    mem.map_region(STACK_BASE, STACK_SIZE, PROT_R | PROT_W, "STACK")
    mem.map_region(HEAP_BASE, HEAP_SIZE, PROT_R | PROT_W, "HEAP")
    mem.map_region(RET_SENTINEL_BASE, RET_SENTINEL_SIZE, PROT_X, "RET_SENTINEL", b"\xCC" * RET_SENTINEL_SIZE)
    # 16-byte aligned RSP before pushing return address (simulated `call` frame + 32 B shadow space)
    initial_rsp = STACK_BASE + STACK_SIZE - 0x28
    mem.write_raw(initial_rsp, struct.pack("<Q", RET_SENTINEL_BASE))

    return LoadedPE64(
        path=path,
        original_base=image_base,
        loaded_base=loaded_base,
        reloc_delta=reloc_delta,
        entry_point_rva=entry_rva,
        entry_point_va=loaded_base + entry_rva,
        size_of_image=size_of_image,
        size_of_headers=size_of_headers,
        coff_characteristics=coff_chars,
        dll_characteristics=dll_chars,
        mem=mem,
        sections=sections,
        exports=exports,
        exports_by_ordinal=exports_by_ordinal,
        imports=imports,
        thunk_map=thunk_map,
        relocs_applied=relocs_applied,
        relocs_skipped_abs=relocs_skipped_abs,
        reloc_samples=reloc_samples,
        tls=tls_info,
        data_dirs=data_dirs,
        iat_trap_base=IAT_TRAP_BASE,
        iat_trap_size=iat_trap_size,
        stack_base=STACK_BASE,
        stack_size=STACK_SIZE,
        initial_rsp=initial_rsp,
        heap_base=HEAP_BASE,
        heap_size=HEAP_SIZE,
        ret_sentinel=RET_SENTINEL_BASE,
    )


# ---------------------------------------------------------------------------
# Optional Unicorn Engine backend (strict permissions, no anti-debug hacks)
# ---------------------------------------------------------------------------

def run_with_unicorn(img: LoadedPE64, func_name: str, args: List[int], env: Win32MockEnv, max_insns: int = 200_000) -> int:
    try:
        from unicorn import UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_64, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE, Uc
        from unicorn.x86_const import (
            UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RAX,
            UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSP,
        )
    except ImportError:
        sys.stderr.write(
            "Fehler: Optionales Backend 'unicorn' ist nicht installiert.\n"
            "Installation in isolierter venv:\n"
            "  python3 -m venv ~/venv-relab && source ~/venv-relab/bin/activate\n"
            "  pip install unicorn\n"
            "Ohne unicorn kann '--dry-run' direkt mit Python-3-Stdlib genutzt werden.\n"
        )
        raise SystemExit(2)

    if func_name not in img.exports:
        raise HarnessError(f"Export not found: {func_name}")
    target_va = img.exports[func_name]

    mu = Uc(UC_ARCH_X86, UC_MODE_64)
    for r in img.mem.regions:
        uc_perm = 0
        if r.perms & PROT_R:
            uc_perm |= UC_PROT_READ
        if r.perms & PROT_W:
            uc_perm |= UC_PROT_WRITE
        if r.perms & PROT_X:
            uc_perm |= UC_PROT_EXEC
        mu.mem_map(r.base, r.size, uc_perm)
        mu.mem_write(r.base, bytes(r.data))

    # Populate Microsoft x64 ABI arguments (RCX, RDX, R8, R9, stack[RSP+0x28..])
    reg_args = [UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9]
    mu.reg_write(UC_X86_REG_RSP, img.initial_rsp)
    for i, val in enumerate(args):
        if i < 4:
            mu.reg_write(reg_args[i], val & 0xFFFFFFFFFFFFFFFF)
        else:
            slot = img.initial_rsp + 0x28 + (i - 4) * 8
            mu.mem_write(slot, struct.pack("<Q", val & 0xFFFFFFFFFFFFFFFF))

    # Sync helper bridges Unicorn memory into our strict VirtualMemoryMap for mocks
    class _UcMemAdapter(VirtualMemoryMap):
        def read(self, va: int, size: int) -> bytes:
            return bytes(mu.mem_read(va, size))

        def write(self, va: int, payload: bytes) -> None:
            mu.mem_write(va, payload)

        def read_cstr(self, va: int, max_len: int = 4096) -> str:
            buf = bytearray()
            for off in range(max_len):
                b = bytes(mu.mem_read(va + off, 1))[0]
                if b == 0:
                    break
                buf.append(b)
            return buf.decode("ascii", errors="replace")

    uc_mem = _UcMemAdapter()
    uc_mem.regions = img.mem.regions

    def get_arg(idx: int) -> int:
        if idx < 4:
            return int(mu.reg_read(reg_args[idx]))
        rsp = int(mu.reg_read(UC_X86_REG_RSP))
        return struct.unpack("<Q", mu.mem_read(rsp + 0x28 + (idx - 4) * 8, 8))[0]

    def set_ret(val: int) -> None:
        mu.reg_write(UC_X86_REG_RAX, val & 0xFFFFFFFFFFFFFFFF)

    def hook_iat(uc: Any, address: int, _size: int, _user: Any) -> None:
        if address == img.ret_sentinel:
            uc.emu_stop()
            return
        th = img.thunk_map.get(address)
        if th is None:
            return
        ctx = MockCallContext(mem=uc_mem, get_arg=get_arg, set_ret=set_ret, env=env)
        env.dispatch(th.dll, th.symbol, ctx)
        # Simulate x64 `ret` from synthetic IAT thunk
        rsp = int(uc.reg_read(UC_X86_REG_RSP))
        ret_va = struct.unpack("<Q", uc.mem_read(rsp, 8))[0]
        uc.reg_write(UC_X86_REG_RSP, rsp + 8)
        uc.reg_write(UC_X86_REG_RIP, ret_va)

    mu.hook_add(UC_HOOK_CODE, hook_iat, begin=img.iat_trap_base, end=img.ret_sentinel + RET_SENTINEL_SIZE)
    mu.emu_start(target_va, img.ret_sentinel, count=max_insns)
    return int(mu.reg_read(UC_X86_REG_RAX))


def _print_text_summary(summary: Dict[str, Any]) -> None:
    print(f"=== PE64 Emulation Harness (dry-run) ===")
    print(f"DLL         : {summary['dll']}")
    print(f"ImageBase   : {summary['original_base']} -> {summary['loaded_base']} (delta {summary['reloc_delta']})")
    print(f"EntryPoint  : RVA {summary['entry_point_rva']} -> VA {summary['entry_point_va']}")
    print(f"Null-Page   : {'MAPPED (BUG!)' if summary['null_page_mapped'] else 'unmapped (OK)'}")
    print(f"Relocations : {summary['relocs_applied']} DIR64 angewandt, {summary['relocs_skipped_abs']} ABSOLUTE uebersprungen")
    print(f"Exports     : {summary['exports_named_count']} benannt / {summary['exports_total_count']} gesamt")
    print(f"Imports/IAT : {summary['imports_total']} Thunks ({summary['imports_mocked']} gemockt, {len(summary['imports_unmocked'])} ungemockt)")
    if summary["imports_unmocked"]:
        print(f"  Ungemockt : {', '.join(summary['imports_unmocked'])}")
    print(f"Trap-Region : {summary['iat_trap_range']} (X)")
    print(f"Stack/Heap  : {summary['stack_range']} (RSP={summary['initial_rsp']}) | {summary['heap_range']}")
    if summary["tls"]:
        print(f"TLS         : RVA {summary['tls']['rva']}, Raw={summary['tls']['raw_data_bytes']} B, Callbacks={len(summary['tls']['callbacks'])}")
    print("Speicher-Regionen:")
    for r in summary["regions"]:
        print(f"  {r['perms']:<3}  {r['base']:>18} .. {r['end']:<18}  {r['size']:>9} B  {r['name']}")
    if "focus_func" in summary:
        ff = summary["focus_func"]
        print(f"Focus-Func  : {ff['name']} -> {ff['va'] if ff['found'] else 'NICHT GEFUNDEN'}")


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Clean Windows PE64 emulation harness (stdlib dry-run + optional unicorn).")
    parser.add_argument("--dll", required=True, help="Path to our own unprotected PE32+ DLL.")
    parser.add_argument("--base", default=None, help="Target load base (hex or int, e.g. 0x200000000).")
    parser.add_argument("--func", default=None, help="Exported function name to resolve (or run with --run).")
    parser.add_argument("--arg", action="append", default=[], help="Integer argument for --run (repeatable, hex/int).")
    parser.add_argument("--dry-run", action="store_true", help="Inspect mapping, relocations, IAT and TLS without executing.")
    parser.add_argument("--run", action="store_true", help="Execute --func using optional Unicorn backend.")
    parser.add_argument("--json", action="store_true", help="Output summary as JSON.")
    args = parser.parse_args(argv)

    target_base = int(args.base, 0) if args.base is not None else None
    try:
        img = load_pe64_image(Path(args.dll), target_base=target_base)
    except (HarnessError, ValueError, OSError) as exc:
        sys.stderr.write(f"Fehler: {exc}\n")
        return 1

    if args.run:
        if not args.func:
            sys.stderr.write("Fehler: '--run' erfordert '--func <export_name>'.\n")
            return 1
        call_args = [int(a, 0) for a in args.arg]
        ret = run_with_unicorn(img, args.func, call_args, Win32MockEnv())
        if args.json:
            print(json.dumps({"func": args.func, "ret": f"0x{ret:x}", "ret_dec": ret}, indent=2))
        else:
            print(f"{args.func} -> 0x{ret:x} ({ret})")
        return 0

    summary = img.summary(focus_func=args.func)
    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        _print_text_summary(summary)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
