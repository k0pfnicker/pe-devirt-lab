#!/usr/bin/env python3
"""32-bit Windows x86 `FS:[0x00]` SEH-chain & `call $+5; pop` PIC emulator (Wave 34 / Report #100).

Implements the classic 32-bit-x86-exclusive counterpart to x64 `.pdata`/`.xdata`
table-based unwinding (`52_`), reusing `pe32_emu_harness.py` (`96_`) read-only:
  1. Empirical `UC_MODE_32` `FS:[0]` mechanism check (`probe_fs_base_vs_gdt`):
     demonstrates that `UC_X86_REG_FS_BASE` is a no-op in 32-bit protected mode
     (no `IA32_FS_BASE` MSR on i386), whereas a real 32-bit GDT descriptor
     loaded via `UC_X86_REG_GDTR` + Ring-3 selector `FS = 0x13` maps `FS:[0]`
     natively to `TEB_BASE` (`0x7FFDF000`).
  2. Static `CS_MODE_32` scanner (`scan_pe32_pic_and_seh`): locates `call $+5;
     pop reg` delta-PIC idioms (handling inline PIC data tables behind short
     jumps) and `fs:[0x00]` SEH prologues/epilogues without `objdump`, plus
     verifies `0` `HIGHLOW` relocations inside the PIC lookup function.
  3. Live Dual-Base (`@ 0x20000000` & `@ 0x30000000`) `FS:[0]` SEH execution on
     `re_lab/toy_seh_pic_x86.dll`:
       - `x86_pic_lookup(0..3, x)` bit-exact across bases,
       - `x86_seh_guarded(mode=0/1/2)` (normal, Null-Page AV `0xC0000005`,
         hardware `#DE` Div0 `0xC0000094`) walking the live stack-linked
         `EXCEPTION_REGISTRATION_RECORD` list at `FS:[0x00]`, invoking the
         `__cdecl` handler, restoring 32-bit `CONTEXT` (`EIP`/`EAX`/`ESP`/`EBP`),
         and confirming `FS:[0x00] == 0xFFFFFFFF` is restored before `ret`,
       - `x86_seh_unhandled` negative probe (`FS:[0x00] == 0xFFFFFFFF` ->
         `UNHANDLED_EXCEPTION`).

Zero VMProtect disassembly, zero anti-debug/evasion tricks, zero pip installs.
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
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

_THIS_DIR = Path(__file__).resolve().parent
_ROOT_DIR = _THIS_DIR.parent
_VENV_PY = _ROOT_DIR / ".venv" / "bin" / "python"
DEFAULT_DLL = _THIS_DIR / "toy_seh_pic_x86.dll"

GDT_BASE = 0x7D000000
GDT_SIZE = 0x1000
TEB32_BASE = 0x7FFDF000
TEB32_SIZE = 0x1000
FLAT_DATA_SEL = 0x10  # GDT index 2, TI=0, RPL=0 (Unicorn UC_MODE_32 runs at CPL=0)
FS_TEB_SEL = 0x18     # GDT index 3, TI=0, RPL=0 -> TEB32_BASE
SEH_CHAIN_END = 0xFFFFFFFF

EXCEPTION_ACCESS_VIOLATION = 0xC0000005
EXCEPTION_INT_DIVIDE_BY_ZERO = 0xC0000094
EXCEPTION_CONTINUE_EXECUTION = 0

# Standard 32-bit Windows i386 CONTEXT offsets (size 0x2CC)
CTX32_SIZE = 0x2CC
CTX32_OFFSETS: Dict[str, int] = {
    "edi": 0x9C,
    "esi": 0xA0,
    "ebx": 0xA4,
    "edx": 0xA8,
    "ecx": 0xAC,
    "eax": 0xB0,
    "ebp": 0xB4,
    "eip": 0xB8,
    "eflags": 0xC0,
    "esp": 0xC4,
}
EXC_REC32_SIZE = 0x50
U32_MASK = 0xFFFFFFFF


def _ensure_venv(argv: Optional[Sequence[str]] = None) -> Optional[int]:
    """Re-executes via project `.venv/bin/python -B` when Capstone/Unicorn is absent."""
    if os.environ.get("RE_LAB_NO_VENV_REEXEC") == "1":
        return None
    try:
        import capstone  # noqa: F401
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


def make_x86_gdt_entry(base: int, limit: int, access: int = 0xF3, flags: int = 0x4) -> bytes:
    """Encodes an 8-byte 32-bit protected-mode x86 GDT segment descriptor."""
    lo = (limit & 0xFFFF) | ((base & 0xFFFF) << 16)
    hi = (
        ((base >> 16) & 0xFF)
        | ((access & 0xFF) << 8)
        | (((limit >> 16) & 0x0F) << 16)
        | ((flags & 0x0F) << 20)
        | (((base >> 24) & 0xFF) << 24)
    )
    return struct.pack("<II", lo & U32_MASK, hi & U32_MASK)


def probe_fs_base_vs_gdt() -> Dict[str, Any]:
    """Empirically compares `UC_X86_REG_FS_BASE` vs. GDT+`FS` in `UC_MODE_32`."""
    from unicorn import UC_ARCH_X86, UC_MODE_32, Uc, UcError
    from unicorn.x86_const import (
        UC_X86_REG_EAX,
        UC_X86_REG_FS,
        UC_X86_REG_FS_BASE,
        UC_X86_REG_GDTR,
    )

    prev_ignore = os.environ.get("UC_IGNORE_REG_BREAK")
    os.environ["UC_IGNORE_REG_BREAK"] = "1"
    try:
        # 1. Test UC_X86_REG_FS_BASE alone (expected to fail on unmapped 0x0 in UC_MODE_32)
        mu_msr = Uc(UC_ARCH_X86, UC_MODE_32)
        mu_msr.mem_map(0x10000, 0x1000)
        mu_msr.mem_map(0x20000, 0x1000)
        mu_msr.mem_write(0x20000, struct.pack("<I", 0xCAFEBABE))
        mu_msr.mem_write(0x10000, b"\x64\xa1\x00\x00\x00\x00")
        fs_base_ok = False
        fs_base_err = ""
        try:
            mu_msr.reg_write(UC_X86_REG_FS_BASE, 0x20000)
            mu_msr.emu_start(0x10000, 0x10006)
            fs_base_ok = mu_msr.reg_read(UC_X86_REG_EAX) == 0xCAFEBABE
        except UcError as exc:
            fs_base_err = str(exc)
    finally:
        if prev_ignore is None:
            os.environ.pop("UC_IGNORE_REG_BREAK", None)
        else:
            os.environ["UC_IGNORE_REG_BREAK"] = prev_ignore

    # 2. Test real 32-bit GDT + GDTR + flat DS/ES/SS=0x10 + FS=0x18 (CPL=0)
    from unicorn.x86_const import UC_X86_REG_DS, UC_X86_REG_ES, UC_X86_REG_SS

    mu_gdt = Uc(UC_ARCH_X86, UC_MODE_32)
    mu_gdt.mem_map(0x10000, 0x1000)
    mu_gdt.mem_map(0x20000, 0x1000)
    mu_gdt.mem_map(0x30000, 0x1000)
    mu_gdt.mem_write(0x20000, struct.pack("<I", 0xCAFEBABE))
    gdt = (
        make_x86_gdt_entry(0, 0, 0, 0)
        + make_x86_gdt_entry(0x00000000, 0xFFFFF, 0x9B, 0xC)
        + make_x86_gdt_entry(0x00000000, 0xFFFFF, 0x93, 0xC)
        + make_x86_gdt_entry(0x00020000, 0x00FFF, 0x93, 0x4)
    )
    mu_gdt.mem_write(0x30000, gdt)
    mu_gdt.reg_write(UC_X86_REG_GDTR, (0, 0x30000, len(gdt) - 1, 0x0))
    mu_gdt.reg_write(UC_X86_REG_DS, FLAT_DATA_SEL)
    mu_gdt.reg_write(UC_X86_REG_ES, FLAT_DATA_SEL)
    mu_gdt.reg_write(UC_X86_REG_SS, FLAT_DATA_SEL)
    mu_gdt.reg_write(UC_X86_REG_FS, FS_TEB_SEL)
    mu_gdt.mem_write(0x10000, b"\x64\xa1\x00\x00\x00\x00\x64\xc7\x05\x00\x00\x00\x00\x44\x33\x22\x11")
    mu_gdt.emu_start(0x10000, 0x10011)
    gdt_read_val = mu_gdt.reg_read(UC_X86_REG_EAX) & U32_MASK
    gdt_written_val = struct.unpack("<I", mu_gdt.mem_read(0x20000, 4))[0]
    return {
        "fs_base_msr_works_in_uc_mode_32": fs_base_ok,
        "fs_base_msr_error": fs_base_err,
        "gdt_fs_selector_works_in_uc_mode_32": (gdt_read_val == 0xCAFEBABE and gdt_written_val == 0x11223344),
        "cpl0_selectors": {"ds_es_ss": f"0x{FLAT_DATA_SEL:02x}", "fs": f"0x{FS_TEB_SEL:02x}"},
        "gdt_read_hex": f"0x{gdt_read_val:08x}",
        "gdt_write_hex": f"0x{gdt_written_val:08x}",
    }


def _collect_pe32_layout_and_relocs(data: bytes) -> Dict[str, Any]:
    """Parses PE32 sections, exports, COFF `.text` bounds, and `HIGHLOW` reloc RVAs."""
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    nsec = struct.unpack_from("<H", data, e_lfanew + 6)[0]
    ptr_sym, num_sym = struct.unpack_from("<II", data, e_lfanew + 12)
    opt_sz = struct.unpack_from("<H", data, e_lfanew + 20)[0]
    opt_off = e_lfanew + 24
    image_base = struct.unpack_from("<I", data, opt_off + 28)[0]
    exp_rva, exp_sz = struct.unpack_from("<II", data, opt_off + 96)
    rel_rva, rel_sz = struct.unpack_from("<II", data, opt_off + 96 + 5 * 8)

    sh_off = opt_off + opt_sz
    sections: List[Dict[str, Any]] = []
    for i in range(nsec):
        off = sh_off + i * 40
        name = data[off : off + 8].split(b"\x00", 1)[0].decode("ascii", errors="replace")
        vsize, va, rsize, roff = struct.unpack_from("<IIII", data, off + 8)
        sections.append({"name": name, "va": va, "vsize": vsize, "roff": roff, "rsize": rsize})

    def rva_to_off(rva: int) -> Optional[int]:
        """Maps a PE32 RVA to a raw file offset."""
        for s in sections:
            if s["roff"] > 0 and s["va"] <= rva < s["va"] + max(s["vsize"], s["rsize"]):
                off_val = s["roff"] + (rva - s["va"])
                if off_val < s["roff"] + s["rsize"]:
                    return off_val
        return None

    exports: Dict[str, int] = {}
    if exp_rva and exp_sz >= 40:
        eoff = rva_to_off(exp_rva)
        if eoff is not None:
            _, _, _, _, _, _, _, nnames, eat_rva, npt_rva, eot_rva = struct.unpack_from("<IIHHIIIIIII", data, eoff)
            eat_off, npt_off, eot_off = rva_to_off(eat_rva), rva_to_off(npt_rva), rva_to_off(eot_rva)
            if eat_off is not None and npt_off is not None and eot_off is not None:
                for i in range(nnames):
                    nrva = struct.unpack_from("<I", data, npt_off + i * 4)[0]
                    oidx = struct.unpack_from("<H", data, eot_off + i * 2)[0]
                    frva = struct.unpack_from("<I", data, eat_off + oidx * 4)[0]
                    noff = rva_to_off(nrva)
                    if noff is not None and not (exp_rva <= frva < exp_rva + exp_sz):
                        end = data.find(b"\x00", noff)
                        exports[data[noff:end].decode("ascii", errors="replace")] = frva

    # Collect COFF .text function start RVAs for clean function-bound slicing
    text_starts: Set[int] = set(exports.values())
    if ptr_sym > 0 and num_sym > 0 and ptr_sym + num_sym * 18 <= len(data):
        idx = 0
        while idx < num_sym:
            _rn, val, sec_num, sym_type, sclass, num_aux = struct.unpack_from("<8sIhHBB", data, ptr_sym + idx * 18)
            if 1 <= sec_num <= len(sections) and sections[sec_num - 1]["name"] == ".text":
                if ((sym_type & 0xF0) == 0x20) and sclass in (2, 3):
                    text_starts.add(sections[sec_num - 1]["va"] + val)
            idx += 1 + num_aux

    highlow_rvas: Set[int] = set()
    if rel_rva and rel_sz:
        roff = rva_to_off(rel_rva)
        if roff is not None:
            pos = 0
            while pos + 8 <= rel_sz:
                page_rva, blk_sz = struct.unpack_from("<II", data, roff + pos)
                if page_rva == 0 and blk_sz == 0:
                    break
                for k in range((blk_sz - 8) // 2):
                    ent = struct.unpack_from("<H", data, roff + pos + 8 + k * 2)[0]
                    if (ent >> 12) == 3:
                        highlow_rvas.add(page_rva + (ent & 0xFFF))
                pos += blk_sz

    return {
        "image_base": image_base,
        "sections": sections,
        "exports": exports,
        "sorted_text_starts": sorted(text_starts),
        "highlow_rvas": highlow_rvas,
        "rva_to_off": rva_to_off,
    }


def scan_pe32_pic_and_seh(data: bytes) -> Dict[str, Any]:
    """Statically detects `call $+5; pop reg` PIC idioms & `fs:[0]` SEH ops via `CS_MODE_32`."""
    from capstone import CS_ARCH_X86, CS_MODE_32, Cs
    from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_FS

    meta = _collect_pe32_layout_and_relocs(data)
    text_sec = next(s for s in meta["sections"] if s["name"] == ".text")
    starts = meta["sorted_text_starts"]
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True

    pic_sites: List[Dict[str, Any]] = []
    fs0_ops: List[Dict[str, Any]] = []
    export_bounds: Dict[str, Tuple[int, int]] = {}

    for fn_name, begin_rva in sorted(meta["exports"].items()):
        end_rva = text_sec["va"] + text_sec["vsize"]
        for cand in starts:
            if cand > begin_rva:
                end_rva = cand
                break
        export_bounds[fn_name] = (begin_rva, end_rva)
        off = meta["rva_to_off"](begin_rva)
        if off is None:
            continue
        code = data[off : off + (end_rva - begin_rva)]

        # Follow short unconditional jumps over inline PIC tables cleanly
        insns: List[Any] = []
        cursor = 0
        while cursor < len(code):
            decoded = list(md.disasm(code[cursor:], begin_rva + cursor))
            if not decoded:
                cursor += 1
                continue
            jumped_over_data = False
            for ins in decoded:
                insns.append(ins)
                if ins.mnemonic == "jmp" and ins.operands and ins.operands[0].type == X86_OP_IMM:
                    tgt_rva = int(ins.operands[0].imm) & U32_MASK
                    next_rva = ins.address + ins.size
                    if next_rva < tgt_rva < end_rva:
                        cursor = tgt_rva - begin_rva
                        jumped_over_data = True
                        break
            if not jumped_over_data:
                break

        for i, ins in enumerate(insns):
            # 1. `call $+5; pop reg` delta-PIC detection
            if (
                ins.mnemonic == "call"
                and ins.operands
                and ins.operands[0].type == X86_OP_IMM
                and (int(ins.operands[0].imm) & U32_MASK) == ins.address + ins.size
                and i + 1 < len(insns)
                and insns[i + 1].mnemonic == "pop"
                and insns[i + 1].operands
                and insns[i + 1].operands[0].type == X86_OP_REG
            ):
                pop_ins = insns[i + 1]
                pic_sites.append({
                    "export": fn_name,
                    "call_rva": f"0x{ins.address:x}",
                    "pop_rva": f"0x{pop_ins.address:x}",
                    "base_reg": pop_ins.reg_name(pop_ins.operands[0].reg),
                })

            # 2. `fs:[0x00]` SEH chain read/write detection
            for op_idx, op in enumerate(ins.operands):
                if op.type == X86_OP_MEM and op.mem.segment == X86_REG_FS:
                    if op.mem.base == 0 and op.mem.index == 0 and op.mem.disp == 0:
                        access_kind = "FS0_WRITE" if (op_idx == 0 and ins.mnemonic == "mov") else "FS0_READ"
                        fs0_ops.append({
                            "export": fn_name,
                            "rva": f"0x{ins.address:x}",
                            "kind": access_kind,
                            "insn": f"{ins.mnemonic} {ins.op_str}",
                        })

    pic_lo, pic_hi = export_bounds["x86_pic_lookup"]
    pic_relocs = [
        f"0x{r:x}" for r in sorted(meta["highlow_rvas"]) if pic_lo <= r < pic_hi
    ]
    seh_lo, seh_hi = export_bounds["x86_seh_guarded"]
    seh_relocs = [
        f"0x{r:x}" for r in sorted(meta["highlow_rvas"]) if seh_lo <= r < seh_hi
    ]
    return {
        "pic_call_pop_sites": pic_sites,
        "fs0_seh_instructions": fs0_ops,
        "x86_pic_lookup_highlow_relocs": pic_relocs,
        "x86_seh_guarded_highlow_relocs": seh_relocs,
    }


@dataclass(frozen=True)
class Fault32:
    """Represents a 32-bit hardware/memory exception captured inside `UC_MODE_32`."""

    code: int
    kind: str
    fault_eip: int
    detail: str


class Pe32SehPicEmulator:
    """Executes PE32 functions with a real GDT-backed `FS:[0x00]` SEH chain in `UC_MODE_32`."""

    def __init__(self, dll_path: Path, *, target_base: int = 0x20000000) -> None:
        """Loads `dll_path` via `pe32_emu_harness`, sets up GDT/TEB, and hooks faults."""
        if str(_THIS_DIR) not in sys.path:
            sys.path.insert(0, str(_THIS_DIR))
        from unicorn import (
            UC_HOOK_INTR,
            UC_HOOK_MEM_FETCH_UNMAPPED,
            UC_HOOK_MEM_READ_UNMAPPED,
            UC_HOOK_MEM_WRITE_UNMAPPED,
            UC_PROT_READ,
            UC_PROT_WRITE,
        )
        from unicorn.x86_const import (
            UC_X86_REG_DS,
            UC_X86_REG_EAX,
            UC_X86_REG_EBP,
            UC_X86_REG_EBX,
            UC_X86_REG_ECX,
            UC_X86_REG_EDI,
            UC_X86_REG_EDX,
            UC_X86_REG_EFLAGS,
            UC_X86_REG_EIP,
            UC_X86_REG_ES,
            UC_X86_REG_ESI,
            UC_X86_REG_ESP,
            UC_X86_REG_FS,
            UC_X86_REG_GDTR,
            UC_X86_REG_SS,
        )
        from pe32_emu_harness import UnicornPe32Runner, load_pe32_image

        self.pe = load_pe32_image(dll_path, target_base=target_base)
        self.runner = UnicornPe32Runner(self.pe)
        self.mu = self.runner.mu
        self.pending_fault: Optional[Fault32] = None

        self._reg_ids = {
            "eax": UC_X86_REG_EAX,
            "ecx": UC_X86_REG_ECX,
            "edx": UC_X86_REG_EDX,
            "ebx": UC_X86_REG_EBX,
            "esp": UC_X86_REG_ESP,
            "ebp": UC_X86_REG_EBP,
            "esi": UC_X86_REG_ESI,
            "edi": UC_X86_REG_EDI,
            "eip": UC_X86_REG_EIP,
            "eflags": UC_X86_REG_EFLAGS,
        }
        self._saved_init = (
            ("ebx", 0x11223344),
            ("esi", 0x22334455),
            ("edi", 0x33445566),
            ("ebp", 0x44556677),
        )

        # Provision 32-bit GDT + TEB32 (`DS=ES=SS=0x10`, `FS=0x18 -> TEB32_BASE` at CPL=0)
        self.mu.mem_map(GDT_BASE, GDT_SIZE, UC_PROT_READ | UC_PROT_WRITE)
        self.mu.mem_map(TEB32_BASE, TEB32_SIZE, UC_PROT_READ | UC_PROT_WRITE)
        gdt = (
            make_x86_gdt_entry(0, 0, 0, 0)
            + make_x86_gdt_entry(0x00000000, 0xFFFFF, 0x9B, 0xC)
            + make_x86_gdt_entry(0x00000000, 0xFFFFF, 0x93, 0xC)
            + make_x86_gdt_entry(TEB32_BASE, 0x00FFF, 0x93, 0x4)
        )
        self.mu.mem_write(GDT_BASE, gdt)
        self.mu.reg_write(UC_X86_REG_GDTR, (0, GDT_BASE, len(gdt) - 1, 0x0))
        self.mu.reg_write(UC_X86_REG_DS, FLAT_DATA_SEL)
        self.mu.reg_write(UC_X86_REG_ES, FLAT_DATA_SEL)
        self.mu.reg_write(UC_X86_REG_SS, FLAT_DATA_SEL)
        self.mu.reg_write(UC_X86_REG_FS, FS_TEB_SEL)
        self.reset_teb()

        self.mu.hook_add(UC_HOOK_MEM_READ_UNMAPPED, self._on_unmapped)
        self.mu.hook_add(UC_HOOK_MEM_WRITE_UNMAPPED, self._on_unmapped)
        self.mu.hook_add(UC_HOOK_MEM_FETCH_UNMAPPED, self._on_unmapped)
        self.mu.hook_add(UC_HOOK_INTR, self._on_intr)

    def reset_teb(self) -> None:
        """Resets `NT_TIB32` inside `TEB32_BASE` (`FS:[0x00] = 0xFFFFFFFF`)."""
        self.write_u32(TEB32_BASE + 0x00, SEH_CHAIN_END)
        self.write_u32(TEB32_BASE + 0x04, self.pe.stack_base + self.pe.stack_size)
        self.write_u32(TEB32_BASE + 0x08, self.pe.stack_base)
        self.write_u32(TEB32_BASE + 0x18, TEB32_BASE)

    def read_u32(self, va: int) -> int:
        """Reads a 32-bit little-endian integer from Unicorn memory."""
        return struct.unpack("<I", self.mu.mem_read(va, 4))[0]

    def write_u32(self, va: int, val: int) -> None:
        """Writes a 32-bit little-endian integer into Unicorn memory."""
        self.mu.mem_write(va, struct.pack("<I", val & U32_MASK))

    def _on_unmapped(self, uc: Any, _access: int, addr: int, size: int, _val: int, _ud: Any) -> bool:
        """Captures 32-bit memory access violations (e.g. Null-Page reads)."""
        eip = uc.reg_read(self._reg_ids["eip"]) & U32_MASK
        self.pending_fault = Fault32(
            code=EXCEPTION_ACCESS_VIOLATION,
            kind="EXCEPTION_ACCESS_VIOLATION",
            fault_eip=eip,
            detail=f"Unmapped access at 0x{addr:x} (size={size}) from 0x{eip:x}",
        )
        return False

    def _on_intr(self, uc: Any, intno: int, _ud: Any) -> None:
        """Captures 32-bit `#DE` (`intno == 0`) integer divide-by-zero traps."""
        if intno == 0:
            eip = uc.reg_read(self._reg_ids["eip"]) & U32_MASK
            self.pending_fault = Fault32(
                code=EXCEPTION_INT_DIVIDE_BY_ZERO,
                kind="EXCEPTION_INT_DIVIDE_BY_ZERO",
                fault_eip=eip,
                detail=f"div by zero at 0x{eip:x}",
            )
            uc.emu_stop()

    def call_with_fs0_seh(self, export_name: str, args: Sequence[int]) -> Dict[str, Any]:
        """Calls a `__cdecl` export while dispatching faults along the live `FS:[0]` chain."""
        from unicorn import UcError

        self.reset_teb()
        self.pending_fault = None
        for rname in ("eax", "ecx", "edx"):
            self.mu.reg_write(self._reg_ids[rname], 0)
        for rname, val in self._saved_init:
            self.mu.reg_write(self._reg_ids[rname], val)

        esp = self.pe.initial_esp
        for val in reversed(args):
            esp -= 4
            self.write_u32(esp, int(val))
        esp_before_ret = esp
        esp -= 4
        self.write_u32(esp, self.pe.ret_sentinel)
        self.mu.reg_write(self._reg_ids["esp"], esp)

        cur_entry = self.pe.exports[export_name]
        status = "RETURNED_NORMAL"
        exc_report: Optional[Dict[str, Any]] = None
        chain_walk: List[Dict[str, Any]] = []

        for _step in range(4):
            self.pending_fault = None
            try:
                self.mu.emu_start(cur_entry, self.pe.ret_sentinel)
            except UcError:
                if self.pending_fault is None:
                    raise
            if self.pending_fault is None:
                break

            fault = self.pending_fault
            snap = {k: self.mu.reg_read(rid) & U32_MASK for k, rid in self._reg_ids.items()}
            fs0_head = self.read_u32(TEB32_BASE + 0x00)
            exc_report = {
                "code": f"0x{fault.code:08x}",
                "kind": fault.kind,
                "fault_eip": f"0x{fault.fault_eip:08x}",
                "fault_rva": f"0x{fault.fault_eip - self.pe.loaded_base:x}",
                "fs0_at_fault": f"0x{fs0_head:08x}",
            }

            recovered = False
            cur_reg = fs0_head
            stack_hi = self.pe.stack_base + self.pe.stack_size
            for _depth in range(8):
                if cur_reg == SEH_CHAIN_END:
                    chain_walk.append({"frame_va": "0xffffffff", "action": "CHAIN_END"})
                    break
                if not (self.pe.stack_base <= cur_reg <= stack_hi - 8):
                    chain_walk.append({"frame_va": f"0x{cur_reg:08x}", "action": "OUT_OF_STACK_BOUNDS"})
                    break
                next_ptr, handler_va = struct.unpack("<II", self.mu.mem_read(cur_reg, 8))

                # Build ExceptionRecord32 + Context32 on heap
                exc_va = self.pe.heap_base
                ctx_va = exc_va + 0x100
                disp_va = ctx_va + 0x300
                self.mu.mem_write(exc_va, b"\x00" * EXC_REC32_SIZE)
                self.write_u32(exc_va + 0x00, fault.code)
                self.write_u32(exc_va + 0x0C, fault.fault_eip)

                self.mu.mem_write(ctx_va, b"\x00" * CTX32_SIZE)
                for rname, off in CTX32_OFFSETS.items():
                    val = fault.fault_eip if rname == "eip" else snap[rname]
                    self.write_u32(ctx_va + off, val)

                # Invoke __cdecl handler(exc_va, EstablisherFrame=cur_reg, ctx_va, disp_va)
                h_esp = (snap["esp"] - 0x40) & ~0xF
                for h_arg in reversed((exc_va, cur_reg, ctx_va, disp_va)):
                    h_esp -= 4
                    self.write_u32(h_esp, h_arg)
                h_esp -= 4
                self.write_u32(h_esp, self.pe.ret_sentinel)
                self.mu.reg_write(self._reg_ids["esp"], h_esp)
                self.pending_fault = None
                self.mu.emu_start(handler_va, self.pe.ret_sentinel)
                disp = self.mu.reg_read(self._reg_ids["eax"]) & U32_MASK

                if disp == EXCEPTION_CONTINUE_EXECUTION:
                    for rname, off in CTX32_OFFSETS.items():
                        if rname != "eip":
                            self.mu.reg_write(self._reg_ids[rname], self.read_u32(ctx_va + off))
                    new_eip = self.read_u32(ctx_va + CTX32_OFFSETS["eip"])
                    chain_walk.append({
                        "frame_va": f"0x{cur_reg:08x}",
                        "next_va": f"0x{next_ptr:08x}",
                        "handler_va": f"0x{handler_va:08x}",
                        "disposition": "ExceptionContinueExecution (0)",
                        "resumed_eip": f"0x{new_eip:08x}",
                    })
                    cur_entry = new_eip
                    status = "RECOVERED_BY_FS0_SEH"
                    recovered = True
                    break

                chain_walk.append({
                    "frame_va": f"0x{cur_reg:08x}",
                    "next_va": f"0x{next_ptr:08x}",
                    "handler_va": f"0x{handler_va:08x}",
                    "disposition": f"ContinueSearch ({disp})",
                })
                cur_reg = next_ptr

            if not recovered:
                status = "UNHANDLED_EXCEPTION"
                break

        eax = self.mu.reg_read(self._reg_ids["eax"]) & U32_MASK
        esp_end = self.mu.reg_read(self._reg_ids["esp"]) & U32_MASK
        fs0_after = self.read_u32(TEB32_BASE + 0x00)
        callee_ok = (
            status != "UNHANDLED_EXCEPTION"
            and esp_end == esp_before_ret
            and all(self.mu.reg_read(self._reg_ids[k]) == v for k, v in self._saved_init)
        )
        return {
            "status": status,
            "result_u32": eax,
            "result_hex": f"0x{eax:08x}",
            "fs0_after": f"0x{fs0_after:08x}",
            "fs0_restored_ok": (fs0_after == SEH_CHAIN_END) if status != "UNHANDLED_EXCEPTION" else True,
            "callee_saved_ok": callee_ok,
            "exception": exc_report,
            "seh_chain_walk": chain_walk,
        }


def _rotl32(x: int, r: int) -> int:
    """Computes 32-bit left rotation."""
    r &= 31
    x &= U32_MASK
    return ((x << r) | (x >> ((32 - r) & 31))) & U32_MASK


def _ref_pic_lookup(idx: int, x: int) -> int:
    """Pure-Python reference for `x86_pic_lookup`."""
    consts = (0x13579BDF, 0x2468ACE0, 0x9E3779B9, 0x517CC1B7)
    return ((consts[idx & 3] ^ (x & U32_MASK)) + _rotl32(x, 7)) & U32_MASK


def run_seh_pic_lab(dll_path: Path = DEFAULT_DLL) -> Dict[str, Any]:
    """Runs GDT probe, static `CS_MODE_32` scan, and Dual-Base SEH+PIC emulation."""
    t0 = time.perf_counter()
    gdt_probe = probe_fs_base_vs_gdt()
    static_scan = scan_pe32_pic_and_seh(dll_path.read_bytes())

    base_runs: List[Dict[str, Any]] = []
    all_ok = (
        (not gdt_probe["fs_base_msr_works_in_uc_mode_32"])
        and gdt_probe["gdt_fs_selector_works_in_uc_mode_32"]
        and len(static_scan["pic_call_pop_sites"]) >= 2
        and len(static_scan["fs0_seh_instructions"]) >= 3
        and static_scan["x86_pic_lookup_highlow_relocs"] == []
    )

    for base in (0x20000000, 0x30000000):
        emu = Pe32SehPicEmulator(dll_path, target_base=base)
        pic_checks: List[Dict[str, Any]] = []
        for idx in range(4):
            res = emu.runner.call_x86(emu.pe.exports["x86_pic_lookup"], (idx, 0x12345678), convention="cdecl")
            exp = _ref_pic_lookup(idx, 0x12345678)
            ok_p = res["result"] == exp and res["esp_ok"] and res["callee_saved_ok"]
            all_ok = all_ok and ok_p
            pic_checks.append({"idx": idx, "result_hex": res["result_hex"], "expected_hex": f"0x{exp:08x}", "ok": ok_p})

        c_norm = emu.call_with_fs0_seh("x86_seh_guarded", (0, 0x42, 0x10))
        c_av = emu.call_with_fs0_seh("x86_seh_guarded", (1, 0x42, 0x10))
        c_div0 = emu.call_with_fs0_seh("x86_seh_guarded", (2, 0x42, 0x10))
        c_unh = emu.call_with_fs0_seh("x86_seh_unhandled", (0x42,))

        exp_norm = (((0x42 + 0x10 * 5) ^ 0x13572468) + 0x42) & U32_MASK
        exp_av = (0x5E400005 + 0x42) & U32_MASK
        exp_div0 = (0x5E400094 + 0x42) & U32_MASK
        seh_ok = (
            c_norm["status"] == "RETURNED_NORMAL"
            and c_norm["result_u32"] == exp_norm
            and c_norm["fs0_restored_ok"]
            and c_norm["callee_saved_ok"]
            and c_av["status"] == "RECOVERED_BY_FS0_SEH"
            and c_av["result_u32"] == exp_av
            and c_av["fs0_restored_ok"]
            and c_av["callee_saved_ok"]
            and c_div0["status"] == "RECOVERED_BY_FS0_SEH"
            and c_div0["result_u32"] == exp_div0
            and c_div0["fs0_restored_ok"]
            and c_div0["callee_saved_ok"]
            and c_unh["status"] == "UNHANDLED_EXCEPTION"
            and c_unh["exception"]["fs0_at_fault"] == "0xffffffff"
        )
        all_ok = all_ok and seh_ok and emu.pe.checksum_ok and (not emu.pe.null_page_mapped)
        base_runs.append({
            "loaded_base": f"0x{base:08x}",
            "relocs_applied": emu.pe.relocs_applied,
            "checksum_ok": emu.pe.checksum_ok,
            "null_page_mapped": emu.pe.null_page_mapped,
            "pic_checks": pic_checks,
            "seh_cases": {
                "normal": c_norm,
                "fault_access_violation": c_av,
                "fault_div_by_zero": c_div0,
                "unhandled_negative": c_unh,
            },
        })

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return {
        "schema": "re_lab.pe32_seh_pic_emulator.v1",
        "dll": dll_path.name,
        "wall_ms": round(elapsed_ms, 2),
        "uc_mode_32_fs_probe": gdt_probe,
        "static_scan": static_scan,
        "bases": base_runs,
        "all_checks_ok": all_ok,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI entry point supporting `--dll`, `--json`, and `--no-venv`."""
    if "--no-venv" not in (argv if argv is not None else sys.argv[1:]):
        reexec_rc = _ensure_venv(argv)
        if reexec_rc is not None:
            return reexec_rc

    p = argparse.ArgumentParser(description="32-bit x86 FS:[0] SEH-chain & call/pop PIC emulator")
    p.add_argument("--dll", type=Path, default=DEFAULT_DLL)
    p.add_argument("--no-venv", action="store_true", help="Do not re-exec via project .venv")
    p.add_argument("--json", action="store_true", help="Emit JSON report")
    args = p.parse_args(argv)

    rep = run_seh_pic_lab(args.dll)
    if args.json:
        print(json.dumps(rep, indent=2))
    else:
        fp = rep["uc_mode_32_fs_probe"]
        st = rep["static_scan"]
        print(
            f"=== x86-32 FS:[0] SEH & PIC Lab ({rep['dll']}) | ok={rep['all_checks_ok']} "
            f"| gdt_fs={fp['gdt_fs_selector_works_in_uc_mode_32']} (fs_base_msr={fp['fs_base_msr_works_in_uc_mode_32']}) "
            f"| pic_sites={len(st['pic_call_pop_sites'])} fs0_insns={len(st['fs0_seh_instructions'])} "
            f"| pic_relocs={len(st['x86_pic_lookup_highlow_relocs'])} | {rep['wall_ms']:.2f}ms ==="
        )
        for b in rep["bases"]:
            sc = b["seh_cases"]
            print(
                f"  BASE {b['loaded_base']} (relocs={b['relocs_applied']}): "
                f"PIC={all(x['ok'] for x in b['pic_checks'])} | "
                f"normal={sc['normal']['result_hex']} | "
                f"AV={sc['fault_access_violation']['result_hex']} (fs0={sc['fault_access_violation']['fs0_after']}) | "
                f"Div0={sc['fault_div_by_zero']['result_hex']} (fs0={sc['fault_div_by_zero']['fs0_after']}) | "
                f"unh={sc['unhandled_negative']['status']}"
            )
    return 0 if rep["all_checks_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
