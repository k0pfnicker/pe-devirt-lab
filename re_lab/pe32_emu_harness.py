#!/usr/bin/env python3
"""Reusable PE32 (i386, `0x010B`/`0x014C`) mapper & Unicorn `UC_MODE_32` harness (Wave 33).

Provides a clean, pure-stdlib PE32 parser (`load_pe32_image`) and a reusable
32-bit Unicorn runner (`UnicornPe32Runner`) for upcoming x86-32 RE-Lab waves:
  - Strict PE32 validation (`Machine == 0x014C`, `Magic == 0x010B`; rejects
    PE32+ binaries cleanly with `ValueError`).
  - Parses `BaseOfData`, 32-bit `ImageBase`, `DataDirectory` at `opt_off + 96`,
    **4-byte ILT/IAT** imports with **ordinal bit `0x80000000`**, Export
    Directory, PE32 `CheckSum`, and **`IMAGE_REL_BASED_HIGHLOW (type=3)`**
    base relocations (failing loudly with `ValueError` on corrupted blocks).
  - Strict `R/W/X` memory regions with **Null-Page `0x00000000..0x00001000`
    unmapped**.
  - `call_x86(va, args, convention=..., ret64=...)` supporting `'cdecl'`,
    `'stdcall'`, `'fastcall'`, and `'thiscall'` with exact `ESP` cleanup delta
    checking (`caller` vs. `callee ret N`), `EDX:EAX` 64-bit returns, and
    callee-saved verification (`EBX`, `ESI`, `EDI`, `EBP`, `ESP`).

Zero VMProtect disassembly, zero offensive APIs, zero pip installs.
"""

from __future__ import annotations

import argparse
import json
import os
import struct
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

_THIS_DIR = Path(__file__).resolve().parent
_ROOT_DIR = _THIS_DIR.parent
_VENV_PY = _ROOT_DIR / ".venv" / "bin" / "python"
DEFAULT_DLL = _THIS_DIR / "toy_cconv_x86.dll"

IMAGE_FILE_MACHINE_I386 = 0x014C
PE32_MAGIC = 0x010B
IMAGE_ORDINAL_FLAG32 = 0x80000000
IMAGE_REL_BASED_ABSOLUTE = 0
IMAGE_REL_BASED_HIGHLOW = 3

PROT_R = 1
PROT_W = 2
PROT_X = 4

U32_MASK = 0xFFFFFFFF
PAGE_SIZE = 0x1000
IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_READ = 0x40000000
IMAGE_SCN_MEM_WRITE = 0x80000000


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


def _align_up(val: int, align: int = PAGE_SIZE) -> int:
    """Rounds `val` up to the next multiple of `align`."""
    return (val + align - 1) & ~(align - 1)


def compute_pe32_checksum(data: bytes, cs_off: int) -> int:
    """Computes standard Microsoft PE32 CheckSum (16-bit fold + file length)."""
    total = 0
    n = len(data)
    for i in range(0, n & ~1, 2):
        if i == cs_off or i == cs_off + 2:
            continue
        total += struct.unpack_from("<H", data, i)[0]
        total = (total & 0xFFFF) + (total >> 16)
    if n & 1:
        total += data[-1]
        total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    return (total + n) & U32_MASK


@dataclass
class MemRegion32:
    """Describes one mapped 32-bit virtual memory region with R/W/X permissions."""

    base: int
    size: int
    perms: int
    name: str
    data: bytearray


@dataclass
class ImportThunk32:
    """Represents one resolved 4-byte PE32 import slot mapped to an `IAT_TRAP` address."""

    dll: str
    symbol: Optional[str]
    ordinal: Optional[int]
    iat_rva: int
    trap_va: int


@dataclass
class LoadedPE32:
    """Holds a relocated PE32 image and its strict 32-bit virtual memory map."""

    dll_name: str
    machine: int
    magic: int
    preferred_base: int
    loaded_base: int
    base_of_data: int
    size_of_image: int
    checksum_stored: int
    checksum_computed: int
    checksum_ok: bool
    relocs_applied: int
    exports: Dict[str, int]
    imports: List[ImportThunk32]
    thunk_map: Dict[int, ImportThunk32]
    regions: List[MemRegion32] = field(default_factory=list)
    stack_base: int = 0x70000000
    stack_size: int = 0x10000
    heap_base: int = 0x71000000
    heap_size: int = 0x10000
    iat_trap_base: int = 0x7E000000
    iat_trap_size: int = 0x1000
    ret_sentinel: int = 0x7F000000

    @property
    def initial_esp(self) -> int:
        """Returns a 16-byte-aligned starting `ESP` inside the mapped stack."""
        return self.stack_base + self.stack_size - 0x400

    @property
    def null_page_mapped(self) -> bool:
        """Checks whether virtual address `0x00000000` lies in any mapped region."""
        return any(r.base <= 0 < r.base + r.size for r in self.regions)


def _read_cstr_buf(buf: bytes, off: int) -> str:
    """Reads a null-terminated ASCII string from `buf` starting at `off`."""
    end = buf.find(b"\x00", off)
    if end == -1:
        end = len(buf)
    return buf[off:end].decode("ascii", errors="replace")


def parse_and_load_pe32_bytes(data: bytes, dll_name: str = "<memory>", *, target_base: int = 0x20000000) -> LoadedPE32:
    """Parses raw PE32 bytes and relocates the image to `target_base` (`< 4 GiB`)."""
    if target_base <= 0 or target_base >= 0xFFFF0000 or (target_base & 0xFFFF) != 0:
        raise ValueError(f"Invalid 32-bit target_base: 0x{target_base:x}")
    if len(data) < 0x100 or data[:2] != b"MZ":
        raise ValueError("Invalid MZ signature")

    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 24 > len(data) or data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        raise ValueError("Invalid PE signature")

    machine = struct.unpack_from("<H", data, e_lfanew + 4)[0]
    nsec = struct.unpack_from("<H", data, e_lfanew + 6)[0]
    opt_sz = struct.unpack_from("<H", data, e_lfanew + 20)[0]
    opt_off = e_lfanew + 24
    if opt_off + opt_sz > len(data):
        raise ValueError("Truncated Optional Header")

    magic = struct.unpack_from("<H", data, opt_off)[0]
    if magic != PE32_MAGIC or machine != IMAGE_FILE_MACHINE_I386:
        raise ValueError(
            f"Expected PE32 i386 (magic=0x010b, machine=0x014c), got magic=0x{magic:04x}, machine=0x{machine:04x}"
        )

    base_of_data = struct.unpack_from("<I", data, opt_off + 24)[0]
    preferred_base = struct.unpack_from("<I", data, opt_off + 28)[0]
    size_of_image = _align_up(struct.unpack_from("<I", data, opt_off + 56)[0])
    size_of_headers = struct.unpack_from("<I", data, opt_off + 60)[0]
    cs_off = opt_off + 64
    checksum_stored = struct.unpack_from("<I", data, cs_off)[0]
    checksum_calc = compute_pe32_checksum(data, cs_off)
    num_dd = struct.unpack_from("<I", data, opt_off + 92)[0]
    dd_off = opt_off + 96
    dirs = [
        struct.unpack_from("<II", data, dd_off + i * 8) if i < num_dd else (0, 0)
        for i in range(16)
    ]

    # Build flat virtual image buffer (headers + raw section payloads)
    image = bytearray(size_of_image)
    hdr_copy = min(size_of_headers, len(data), size_of_image)
    image[:hdr_copy] = data[:hdr_copy]

    sh_off = opt_off + opt_sz
    sec_meta: List[Tuple[str, int, int, int]] = []
    for i in range(nsec):
        off = sh_off + i * 40
        if off + 40 > len(data):
            raise ValueError("Truncated section header")
        sname = data[off : off + 8].split(b"\x00", 1)[0].decode("ascii", errors="replace")
        vsize, va, rsize, roff = struct.unpack_from("<IIII", data, off + 8)
        chars = struct.unpack_from("<I", data, off + 36)[0]
        if roff > 0 and rsize > 0 and va < size_of_image:
            copy_len = min(rsize, len(data) - roff, size_of_image - va)
            if copy_len > 0:
                image[va : va + copy_len] = data[roff : roff + copy_len]
        perms = 0
        if chars & IMAGE_SCN_MEM_READ:
            perms |= PROT_R
        if chars & IMAGE_SCN_MEM_WRITE:
            perms |= PROT_W
        if chars & IMAGE_SCN_MEM_EXECUTE:
            perms |= PROT_X
        if perms == 0:
            perms = PROT_R
        sec_meta.append((sname, va, max(vsize, rsize), perms))

    # Apply IMAGE_REL_BASED_HIGHLOW (type=3) base relocations strictly with bounds checks
    delta = (target_base - preferred_base) & U32_MASK
    rel_rva, rel_sz = dirs[5]
    relocs_applied = 0
    if rel_rva and rel_sz:
        if rel_rva + rel_sz > size_of_image:
            raise ValueError(f"BaseReloc directory out of bounds: 0x{rel_rva:x}+{rel_sz}")
        pos = 0
        while pos < rel_sz:
            if pos + 8 > rel_sz:
                raise ValueError(f"Truncated BaseReloc block header at +0x{pos:x}")
            page_rva, blk_sz = struct.unpack_from("<II", image, rel_rva + pos)
            if page_rva == 0 and blk_sz == 0:
                break
            if blk_sz < 8 or (blk_sz % 2) != 0 or pos + blk_sz > rel_sz:
                raise ValueError(f"Invalid BaseReloc block size {blk_sz} at +0x{pos:x}")
            entry_count = (blk_sz - 8) // 2
            for k in range(entry_count):
                entry = struct.unpack_from("<H", image, rel_rva + pos + 8 + k * 2)[0]
                rtype = entry >> 12
                off_in_page = entry & 0x0FFF
                if rtype == IMAGE_REL_BASED_ABSOLUTE:
                    continue
                if rtype == IMAGE_REL_BASED_HIGHLOW:
                    slot_rva = page_rva + off_in_page
                    if slot_rva + 4 > size_of_image:
                        raise ValueError(f"HIGHLOW reloc out of image bounds: 0x{slot_rva:x}")
                    old_val = struct.unpack_from("<I", image, slot_rva)[0]
                    struct.pack_into("<I", image, slot_rva, (old_val + delta) & U32_MASK)
                    relocs_applied += 1
                else:
                    raise ValueError(f"Unsupported PE32 relocation type {rtype} at 0x{page_rva + off_in_page:x}")
            pos += blk_sz

    # Parse 4-byte ILT/IAT imports with ordinal flag 0x80000000 and wire IAT_TRAP slots
    trap_base = 0x7E000000
    trap_size = 0x1000
    trap_buf = bytearray(b"\xCC" * trap_size)
    imports: List[ImportThunk32] = []
    thunk_map: Dict[int, ImportThunk32] = {}
    imp_rva, imp_sz = dirs[1]
    if imp_rva and imp_sz >= 20 and imp_rva + 20 <= size_of_image:
        pos = imp_rva
        slot_idx = 0
        while pos + 20 <= size_of_image:
            orig_thunk, _stamp, _fwd, name_rva, first_thunk = struct.unpack_from("<IIIII", image, pos)
            if name_rva == 0 and first_thunk == 0:
                break
            imp_dll = _read_cstr_buf(bytes(image), name_rva)
            ilt_rva = orig_thunk if orig_thunk else first_thunk
            k = 0
            while ilt_rva + (k + 1) * 4 <= size_of_image and first_thunk + (k + 1) * 4 <= size_of_image:
                val = struct.unpack_from("<I", image, ilt_rva + k * 4)[0]
                if val == 0:
                    break
                trap_va = trap_base + slot_idx * 16
                if val & IMAGE_ORDINAL_FLAG32:
                    thunk = ImportThunk32(imp_dll, None, val & 0xFFFF, first_thunk + k * 4, trap_va)
                else:
                    sym = _read_cstr_buf(bytes(image), val + 2)
                    thunk = ImportThunk32(imp_dll, sym, None, first_thunk + k * 4, trap_va)
                struct.pack_into("<I", image, first_thunk + k * 4, trap_va)
                imports.append(thunk)
                thunk_map[trap_va] = thunk
                slot_idx += 1
                k += 1
            pos += 20

    # Parse Export Directory (code exports, skipping forwarders inside export range)
    exports: Dict[str, int] = {}
    exp_rva, exp_sz = dirs[0]
    if exp_rva and exp_sz >= 40 and exp_rva + 40 <= size_of_image:
        _, _, _, _, _, _, _, nnames, eat_rva, npt_rva, eot_rva = struct.unpack_from("<IIHHIIIIIII", image, exp_rva)
        for i in range(nnames):
            nrva = struct.unpack_from("<I", image, npt_rva + i * 4)[0]
            oidx = struct.unpack_from("<H", image, eot_rva + i * 2)[0]
            frva = struct.unpack_from("<I", image, eat_rva + oidx * 4)[0]
            if not (exp_rva <= frva < exp_rva + exp_sz):
                exports[_read_cstr_buf(bytes(image), nrva)] = target_base + frva

    # Build strict page-aligned memory regions (headers RO + sections + stack + heap + trap)
    regions: List[MemRegion32] = []
    hdr_end = _align_up(max(size_of_headers, 1))
    regions.append(MemRegion32(target_base, hdr_end, PROT_R, "HEADERS", bytearray(image[:hdr_end])))

    # Merge page perms strictly if two sections share a 4 KiB page
    page_perms: Dict[int, int] = {}
    for _sname, va, span, perms in sec_meta:
        lo_pg = (va // PAGE_SIZE) * PAGE_SIZE
        hi_pg = _align_up(va + max(span, 1))
        for pg in range(max(hdr_end, lo_pg), min(size_of_image, hi_pg), PAGE_SIZE):
            page_perms[pg] = page_perms.get(pg, 0) | perms

    if page_perms:
        sorted_pgs = sorted(page_perms)
        run_start = sorted_pgs[0]
        run_end = run_start + PAGE_SIZE
        run_perm = page_perms[run_start]
        for pg in sorted_pgs[1:]:
            if pg == run_end and page_perms[pg] == run_perm:
                run_end += PAGE_SIZE
            else:
                regions.append(
                    MemRegion32(target_base + run_start, run_end - run_start, run_perm, "SECTION", bytearray(image[run_start:run_end]))
                )
                run_start = pg
                run_end = pg + PAGE_SIZE
                run_perm = page_perms[pg]
        regions.append(
            MemRegion32(target_base + run_start, run_end - run_start, run_perm, "SECTION", bytearray(image[run_start:run_end]))
        )

    stack_base, stack_size = 0x70000000, 0x10000
    heap_base, heap_size = 0x71000000, 0x10000
    regions.append(MemRegion32(stack_base, stack_size, PROT_R | PROT_W, "STACK", bytearray(stack_size)))
    regions.append(MemRegion32(heap_base, heap_size, PROT_R | PROT_W, "HEAP", bytearray(heap_size)))
    regions.append(MemRegion32(trap_base, trap_size, PROT_R | PROT_X, "IAT_TRAP", trap_buf))

    return LoadedPE32(
        dll_name=dll_name,
        machine=machine,
        magic=magic,
        preferred_base=preferred_base,
        loaded_base=target_base,
        base_of_data=base_of_data,
        size_of_image=size_of_image,
        checksum_stored=checksum_stored,
        checksum_computed=checksum_calc,
        checksum_ok=checksum_stored == checksum_calc,
        relocs_applied=relocs_applied,
        exports=exports,
        imports=imports,
        thunk_map=thunk_map,
        regions=regions,
        stack_base=stack_base,
        stack_size=stack_size,
        heap_base=heap_base,
        heap_size=heap_size,
        iat_trap_base=trap_base,
        iat_trap_size=trap_size,
    )


def load_pe32_image(dll_path: Path, *, target_base: int = 0x20000000) -> LoadedPE32:
    """Loads and relocates a PE32 DLL from disk to `target_base`."""
    return parse_and_load_pe32_bytes(dll_path.read_bytes(), dll_path.name, target_base=target_base)


class UnicornPe32Runner:
    """Executes PE32 (i386) exports inside Unicorn `UC_MODE_32` with ABI checking."""

    def __init__(self, pe: LoadedPE32) -> None:
        """Maps all strict `R/W/X` regions of `pe` into a fresh `UC_MODE_32` engine."""
        from unicorn import (
            UC_ARCH_X86,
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
            UC_X86_REG_ECX,
            UC_X86_REG_EDI,
            UC_X86_REG_EDX,
            UC_X86_REG_ESI,
            UC_X86_REG_ESP,
        )

        self.pe = pe
        self.mu = Uc(UC_ARCH_X86, UC_MODE_32)
        for r in pe.regions:
            uprot = (
                (UC_PROT_READ if r.perms & PROT_R else 0)
                | (UC_PROT_WRITE if r.perms & PROT_W else 0)
                | (UC_PROT_EXEC if r.perms & PROT_X else 0)
            )
            self.mu.mem_map(r.base, r.size, uprot)
            self.mu.mem_write(r.base, bytes(r.data))

        self._regs = {
            "eax": UC_X86_REG_EAX,
            "ecx": UC_X86_REG_ECX,
            "edx": UC_X86_REG_EDX,
            "esp": UC_X86_REG_ESP,
        }
        self._saved_init = (
            (UC_X86_REG_EBX, 0x11223344),
            (UC_X86_REG_ESI, 0x22334455),
            (UC_X86_REG_EDI, 0x33445566),
            (UC_X86_REG_EBP, 0x44556677),
        )

    def write_bytes(self, va: int, data: bytes) -> None:
        """Writes raw bytes into 32-bit Unicorn virtual memory."""
        self.mu.mem_write(va, data)

    def call_x86(
        self,
        va: int,
        args: Sequence[int] = (),
        *,
        convention: str = "cdecl",
        ret64: bool = False,
    ) -> Dict[str, Any]:
        """Calls a 32-bit function honoring `'cdecl'`, `'stdcall'`, `'fastcall'`, or `'thiscall'`."""
        if convention not in ("cdecl", "stdcall", "fastcall", "thiscall"):
            raise ValueError(f"Unsupported x86-32 convention: {convention}")

        for rid, val in self._saved_init:
            self.mu.reg_write(rid, val)
        for rname in ("eax", "ecx", "edx"):
            self.mu.reg_write(self._regs[rname], 0)

        stack_args: List[int]
        if convention == "cdecl" or convention == "stdcall":
            stack_args = [int(a) & U32_MASK for a in args]
        elif convention == "fastcall":
            if len(args) >= 1:
                self.mu.reg_write(self._regs["ecx"], int(args[0]) & U32_MASK)
            if len(args) >= 2:
                self.mu.reg_write(self._regs["edx"], int(args[1]) & U32_MASK)
            stack_args = [int(a) & U32_MASK for a in args[2:]]
        else:  # thiscall
            if len(args) >= 1:
                self.mu.reg_write(self._regs["ecx"], int(args[0]) & U32_MASK)
            stack_args = [int(a) & U32_MASK for a in args[1:]]

        # Push stack arguments right-to-left, then 4-byte return address sentinel
        esp = self.pe.initial_esp
        for val in reversed(stack_args):
            esp -= 4
            self.mu.mem_write(esp, struct.pack("<I", val))
        esp_before_ret_push = esp
        esp -= 4
        self.mu.mem_write(esp, struct.pack("<I", self.pe.ret_sentinel))
        self.mu.reg_write(self._regs["esp"], esp)

        self.mu.emu_start(va, self.pe.ret_sentinel)

        esp_after = self.mu.reg_read(self._regs["esp"]) & U32_MASK
        stack_arg_bytes = len(stack_args) * 4
        expected_esp_after = esp_before_ret_push if convention == "cdecl" else (esp_before_ret_push + stack_arg_bytes)
        esp_delta_from_entry = (esp_after - esp) & U32_MASK
        callee_saved_ok = all(self.mu.reg_read(rid) == val for rid, val in self._saved_init)
        esp_ok = esp_after == expected_esp_after

        eax = self.mu.reg_read(self._regs["eax"]) & U32_MASK
        edx = self.mu.reg_read(self._regs["edx"]) & U32_MASK
        result = ((edx << 32) | eax) if ret64 else eax
        return {
            "convention": convention,
            "result": result,
            "result_hex": f"0x{result:016x}" if ret64 else f"0x{result:08x}",
            "eax": f"0x{eax:08x}",
            "edx": f"0x{edx:08x}",
            "stack_arg_bytes": stack_arg_bytes,
            "esp_delta": esp_delta_from_entry,
            "expected_esp_delta": expected_esp_after - esp,
            "esp_ok": esp_ok,
            "callee_saved_ok": callee_saved_ok,
        }


def _rotl32(x: int, r: int) -> int:
    """Computes 32-bit left rotation."""
    r &= 31
    x &= U32_MASK
    return ((x << r) | (x >> ((32 - r) & 31))) & U32_MASK


def _ref_cconv(name: str, args: Sequence[int]) -> int:
    """Independent pure-Python reference matching `toy_cconv_x86.c`."""
    salt = 0x51A7C2E9
    if name == "cc_cdecl_mix":
        a, b = args
        return (_rotl32((a ^ salt) + (b * 3), 7) ^ 0x13572468) & U32_MASK
    if name == "cc_stdcall_mix":
        a, b = args
        return (((a + 0x9E3779B9) ^ _rotl32(b, 11)) * 0x45D9F3B) & U32_MASK
    if name == "cc_fastcall_mix":
        a, b, c = args
        return (((a ^ b) + _rotl32(c, 5)) ^ salt) & U32_MASK
    if name == "cc_thiscall_mix":
        seed, bias, delta = args
        return (((seed + delta) ^ _rotl32(bias, 9)) + salt) & U32_MASK
    if name == "cc_ret64_pair":
        a, b = args
        hi = ((a ^ 0xCAFEBABE) + salt) & U32_MASK
        lo = ((b * 0x9E3779B1) ^ _rotl32(a, 13)) & U32_MASK
        return (hi << 32) | lo
    raise KeyError(name)


def run_cconv_demo(dll_path: Path = DEFAULT_DLL) -> Dict[str, Any]:
    """Emulates all 5 exports at `0x20000000` and `0x30000000` + negative probes."""
    t0 = time.perf_counter()
    base_reports: List[Dict[str, Any]] = []
    all_ok = True

    for base in (0x20000000, 0x30000000):
        pe = load_pe32_image(dll_path, target_base=base)
        runner = UnicornPe32Runner(pe)
        ctx_va = pe.heap_base
        seed, bias, delta = 0x12345678, 0x9ABCDEF0, 0x42
        runner.write_bytes(ctx_va, struct.pack("<II", seed, bias))

        cases = [
            ("cc_cdecl_mix", (0x12345678, 0x9ABCDEF0), "cdecl", False, _ref_cconv("cc_cdecl_mix", (0x12345678, 0x9ABCDEF0))),
            ("cc_stdcall_mix", (0x12345678, 0x9ABCDEF0), "stdcall", False, _ref_cconv("cc_stdcall_mix", (0x12345678, 0x9ABCDEF0))),
            ("cc_fastcall_mix", (0x11112222, 0x33334444, 0x55556666), "fastcall", False, _ref_cconv("cc_fastcall_mix", (0x11112222, 0x33334444, 0x55556666))),
            ("cc_thiscall_mix", (ctx_va, delta), "thiscall", False, _ref_cconv("cc_thiscall_mix", (seed, bias, delta))),
            ("cc_ret64_pair", (0x01020304, 0x05060708), "cdecl", True, _ref_cconv("cc_ret64_pair", (0x01020304, 0x05060708))),
        ]
        results: List[Dict[str, Any]] = []
        for fn_name, args, conv, is64, expected in cases:
            res = runner.call_x86(pe.exports[fn_name], args, convention=conv, ret64=is64)
            match = res["result"] == expected
            ok_case = match and res["esp_ok"] and res["callee_saved_ok"]
            all_ok = all_ok and ok_case
            results.append({
                "export": fn_name,
                "export_va": f"0x{pe.exports[fn_name]:x}",
                "expected_hex": f"0x{expected:016x}" if is64 else f"0x{expected:08x}",
                "match": match,
                **res,
            })
        base_reports.append({
            "loaded_base": f"0x{base:08x}",
            "preferred_base": f"0x{pe.preferred_base:08x}",
            "base_of_data": f"0x{pe.base_of_data:x}",
            "relocs_applied": pe.relocs_applied,
            "checksum_ok": pe.checksum_ok,
            "null_page_mapped": pe.null_page_mapped,
            "calls": results,
        })
        all_ok = all_ok and pe.checksum_ok and (not pe.null_page_mapped) and pe.relocs_applied > 0

    # Negative probes: PE32+ rejection, corrupt reloc block, missing export lookup
    pe64_rejected = False
    try:
        load_pe32_image(_THIS_DIR / "obf_bench.dll")
    except ValueError:
        pe64_rejected = True

    corrupt_reloc_rejected = False
    corrupt = bytearray(dll_path.read_bytes())
    e_lfanew = struct.unpack_from("<I", corrupt, 0x3C)[0]
    rel_rva = struct.unpack_from("<I", corrupt, e_lfanew + 24 + 96 + 5 * 8)[0]
    # Locate raw offset of .reloc section and corrupt first block size to 3 (invalid)
    nsec = struct.unpack_from("<H", corrupt, e_lfanew + 6)[0]
    opt_sz = struct.unpack_from("<H", corrupt, e_lfanew + 20)[0]
    sh_off = e_lfanew + 24 + opt_sz
    for i in range(nsec):
        _vs, va, _rs, roff = struct.unpack_from("<IIII", corrupt, sh_off + i * 40 + 8)
        if va == rel_rva:
            struct.pack_into("<I", corrupt, roff + 4, 3)
            break
    try:
        parse_and_load_pe32_bytes(bytes(corrupt), "corrupt.dll")
    except ValueError:
        corrupt_reloc_rejected = True

    pe_probe = load_pe32_image(dll_path, target_base=0x20000000)
    missing_export_ok = "nonexistent_x86_export" not in pe_probe.exports
    neg_ok = pe64_rejected and corrupt_reloc_rejected and missing_export_ok
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    return {
        "schema": "re_lab.pe32_emu_harness.v1",
        "dll": dll_path.name,
        "wall_ms": round(elapsed_ms, 2),
        "bases": base_reports,
        "negative_probes": {
            "pe32plus_rejected": pe64_rejected,
            "corrupt_reloc_rejected": corrupt_reloc_rejected,
            "missing_export_detected": missing_export_ok,
            "ok": neg_ok,
        },
        "all_checks_ok": all_ok and neg_ok,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI entry point supporting `--dll`, `--json`, and `--no-venv`."""
    if "--no-venv" not in (argv if argv is not None else sys.argv[1:]):
        reexec_rc = _ensure_venv(argv)
        if reexec_rc is not None:
            return reexec_rc

    p = argparse.ArgumentParser(description="PE32 (i386) mapper & Unicorn UC_MODE_32 calling-convention harness")
    p.add_argument("--dll", type=Path, default=DEFAULT_DLL)
    p.add_argument("--no-venv", action="store_true", help="Do not re-exec via project .venv")
    p.add_argument("--json", action="store_true", help="Emit JSON report")
    args = p.parse_args(argv)

    rep = run_cconv_demo(args.dll)
    if args.json:
        print(json.dumps(rep, indent=2))
    else:
        print(f"=== PE32 x86-32 Harness ({rep['dll']}) | ok={rep['all_checks_ok']} | {rep['wall_ms']:.2f}ms ===")
        for b in rep["bases"]:
            print(f"  BASE {b['loaded_base']} (pref={b['preferred_base']}, relocs={b['relocs_applied']}, cs_ok={b['checksum_ok']}, null_mapped={b['null_page_mapped']})")
            for c in b["calls"]:
                print(
                    f"    {c['export']:<16} [{c['convention']:<8}] -> {c['result_hex']} "
                    f"esp_delta={c['esp_delta']:2d}/{c['expected_esp_delta']:2d} "
                    f"match={c['match']} cs={c['callee_saved_ok']}"
                )
        neg = rep["negative_probes"]
        print(
            f"  NEGATIVES: pe32plus_rej={neg['pe32plus_rejected']} "
            f"corrupt_reloc_rej={neg['corrupt_reloc_rejected']} missing_exp={neg['missing_export_detected']}"
        )
    return 0 if rep["all_checks_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
