#!/usr/bin/env python3
"""Selbstaendiger PE32 (x86-32) Capstone-5-CFG-, Jump-Table- & Arch-Diff-Analyzer.

Analysiert unsere 32-Bit-DLL `re_lab/obf_bench_x86.dll` (PE32, `0x010B`, `0x014C`)
vollstaendig ohne `objdump` und ohne Abhaengigkeit von `pe32_emu_harness.py`:
  1. Reiner Stdlib-PE32-Parser (Exports, COFF-Symtab, `.reloc` `HIGHLOW`, Imports,
     CheckSum, kein `.pdata` -> Funktionsgrenzen aus Exports + COFF-Symbolen).
  2. `Capstone 5 (CS_MODE_32, detail=True)` CFG-Builder inkl. Dekodierung von
     32-Bit-Absolute-VA-Jump-Tables (`jmp dword ptr [reg*4 + 0x1000xxxx]`) mit
     echter `IMAGE_REL_BASED_HIGHLOW`-Relokationspruefung.
  3. Vergleich aller 6 Exporte (`clean_bitwise`, `mba_bitwise`, `cff_bitwise`,
     `clean_mix`, `mba_mix`, `cff_mix`) gegen x64 `re_lab/obf_bench.dll`
     (`capstone_cfg_builder.py`, read-only).
  4. Live-Verifikation aller 6/6 Exporte in Unicorn `UC_MODE_32` @ `0x20000000`
     (und zweiter Basis `0x30000000` fuer echte `HIGHLOW`-Pruefung) mit
     bit-exakter Paritaet `clean == mba == cff` und zu x64 `obf_bench.dll`
     (`win_pe_emu_harness.py`, read-only) inkl. `__cdecl`-`ESP`- &
     Callee-Saved-Check.

Verwendung:
  python3 -B re_lab/pe32_cfg_and_arch_diff.py --summary
  python3 -B re_lab/pe32_cfg_and_arch_diff.py --json
  python3 -B re_lab/pe32_cfg_and_arch_diff.py --json --no-venv
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import struct
import sys
import time
from typing import Any, Optional

LAB_DIR = Path(__file__).resolve().parent
ROOT_DIR = LAB_DIR.parent
VENV_PY = ROOT_DIR / ".venv" / "bin" / "python"
X86_DLL = LAB_DIR / "obf_bench_x86.dll"
X64_DLL = LAB_DIR / "obf_bench.dll"

TARGET_FUNCS = (
    "clean_bitwise",
    "mba_bitwise",
    "cff_bitwise",
    "clean_mix",
    "mba_mix",
    "cff_mix",
)

BITWISE_VECTORS: tuple[tuple[int, int, int], ...] = (
    (0x12345678, 0xA5A55A5A, 0),
    (0x12345678, 0xA5A55A5A, 1),
    (0x12345678, 0xA5A55A5A, 2),
    (0xFFFFFFFF, 0x0F0F0F0F, 0),
    (0x00000000, 0xCAFEBABE, 1),
    (0x80000001, 0x7FFFFFFE, 9),
)
MIX_VECTORS: tuple[tuple[int, int, int], ...] = (
    (0x00000080_00000000, 0x00000040_00000000, 0x0000005A_17C0DE01),
    (0x00000010_00001234, 0x00000020_00005678, 0x11223344_55667788),
    (0x00000000_00000000, 0x00000000_00000000, 0x00000000_00000000),
    (0xFFFFFFFF_FFFFFFFF, 0x00000000_FFFFFFFF, 0xDEADBEEF_CAFEBABE),
    (0x00000001_00000000, 0x00000001_00000000, 0x01234567_89ABCDEF),
)

LOAD_BASE_32 = 0x20000000
ALT_BASE_32 = 0x30000000
STACK_BASE_32 = 0x1F000000
STACK_SIZE_32 = 0x00020000
STUB_PAGE_32 = 0x0F000000
RET_SENTINEL_32 = 0x0E000000
IMAGE_REL_BASED_ABSOLUTE = 0
IMAGE_REL_BASED_HIGHLOW = 3
IMAGE_REL_BASED_DIR64 = 10
PAGE_SIZE = 0x1000
U32_MASK = 0xFFFFFFFF
U64_MASK = 0xFFFFFFFFFFFFFFFF


def _ensure_venv(no_venv: bool) -> bool:
    """Delegiert bei fehlendem `capstone`/`unicorn` automatisch an `.venv/bin/python -B`."""
    try:
        import capstone as _cs  # noqa: F401
        import unicorn as _uc  # noqa: F401
        return True
    except ImportError:
        if no_venv or not VENV_PY.is_file():
            return False
        if os.environ.get("VMP_PE32_CFG_DELEGATED") == "1":
            return False
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["VMP_PE32_CFG_DELEGATED"] = "1"
        os.execve(
            str(VENV_PY),
            [str(VENV_PY), "-B", str(Path(__file__).resolve()), *sys.argv[1:]],
            env,
        )
    return False


def _align_up(val: int, align: int = PAGE_SIZE) -> int:
    """Rundet eine Groesse auf das naechste Vielfache von `align` auf."""
    return (val + align - 1) & ~(align - 1)


def _compute_pe_checksum(data: bytes, checksum_off: int) -> int:
    """Berechnet die Standard-PE-CheckSum (RFC-1071-16-Bit-Faltung + Dateilaenge)."""
    total = 0
    limit = len(data)
    i = 0
    while i < limit:
        if i == checksum_off or i == checksum_off + 2:
            word = 0
        elif i + 1 < limit:
            word = data[i] | (data[i + 1] << 8)
        else:
            word = data[i]
        total += word
        total = (total & 0xFFFF) + (total >> 16)
        i += 2
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (total + limit) & U32_MASK


def _read_cstr(data: bytes, off: int) -> str:
    """Liest einen nullterminierten ASCII-String ab Datei-Offset `off`."""
    end = data.find(b"\x00", off)
    if end < 0:
        return ""
    return data[off:end].decode("ascii", errors="replace")


# ---------------------------------------------------------------------------
# Reiner Stdlib-PE32-Parser (0 objdump, 0 Abhaengigkeit von pe32_emu_harness)
# ---------------------------------------------------------------------------


@dataclass
class PESection:
    """Beschreibt eine PE-Section inklusive aufgeloestem Namen."""

    name: str
    virtual_size: int
    virtual_address: int
    raw_size: int
    raw_offset: int
    characteristics: int

    @property
    def span_size(self) -> int:
        """Liefert die gemappte Groesse `max(virtual_size, raw_size)`."""
        return max(self.virtual_size, self.raw_size)


@dataclass
class PE32Image:
    """Geparste PE32-Datei (`0x010B` / `0x014C`) mit Exports, Symtab, Imports und Relocs."""

    raw: bytes
    machine: int
    magic: int
    image_base: int
    size_of_image: int
    size_of_headers: int
    checksum_header: int
    checksum_computed: int
    has_pdata: bool
    sections: list[PESection]
    exports: dict[str, int]
    text_symbols: list[tuple[int, str]]
    iat_imports: dict[int, tuple[str, str]]
    highlow_relocs: set[int]
    reloc_padding_count: int
    reloc_other_count: int
    reloc_block_count: int

    @property
    def checksum_ok(self) -> bool:
        """Gibt `True` zurueck, wenn die Header-CheckSum der berechneten entspricht."""
        return self.checksum_header == self.checksum_computed

    def rva_to_off(self, rva: int) -> Optional[int]:
        """Rechnet eine RVA in den entsprechenden Datei-Offset um."""
        if rva < self.size_of_headers:
            return rva
        for s in self.sections:
            if s.virtual_address <= rva < s.virtual_address + s.raw_size:
                return s.raw_offset + (rva - s.virtual_address)
        return None

    def section_for_rva(self, rva: int) -> Optional[PESection]:
        """Sucht die Section, die `rva` enthaelt."""
        for s in self.sections:
            if s.virtual_address <= rva < s.virtual_address + s.span_size:
                return s
        return None

    def read_rva(self, rva: int, size: int) -> bytes:
        """Liest `size` Bytes ab `rva` aus der Datei (zero-padded in uninitialisiertem Bereich)."""
        sec = self.section_for_rva(rva)
        if sec is not None:
            rel = rva - sec.virtual_address
            raw_end = sec.raw_size
            out = bytearray(size)
            if rel < raw_end:
                take = min(size, raw_end - rel)
                src_off = sec.raw_offset + rel
                out[:take] = self.raw[src_off : src_off + take]
            return bytes(out)
        off = self.rva_to_off(rva)
        if off is None or off + size > len(self.raw):
            raise ValueError(f"RVA ausserhalb der Datei: {hex(rva)} (+{size})")
        return self.raw[off : off + size]

    def read_u32_rva(self, rva: int) -> int:
        """Liest einen 32-Bit Little-Endian-Wert an `rva`."""
        return struct.unpack("<I", self.read_rva(rva, 4))[0]

    def function_bounds(self, func_name: str) -> tuple[int, int]:
        """Bestimmt `[start_rva, end_rva)` rein aus Exports + COFF-Symtab (kein `.pdata`)."""
        if func_name not in self.exports:
            raise KeyError(f"Export nicht gefunden: {func_name}")
        start_rva = self.exports[func_name]
        text_sec = self.section_for_rva(start_rva)
        if text_sec is None:
            raise ValueError(f"Export-RVA {hex(start_rva)} liegt in keiner Section.")
        text_end = text_sec.virtual_address + text_sec.span_size
        starts = sorted({rva for rva in self.exports.values()} | {rva for rva, _ in self.text_symbols})
        for cand in starts:
            if cand > start_rva and cand <= text_end:
                return start_rva, cand
        return start_rva, text_end


def parse_pe32(data: bytes) -> PE32Image:
    """Parst ein PE32-Binary (`Magic=0x010B`, `Machine=0x014C`) mit reiner Python-Stdlib."""
    if data[:2] != b"MZ":
        raise ValueError("Kein gueltiger MZ-Header.")
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe_off : pe_off + 4] != b"PE\x00\x00":
        raise ValueError("Keine gueltige PE-Signatur.")
    coff_off = pe_off + 4
    machine, num_secs, _ts, symtab_off, num_syms, opt_size, _chars = struct.unpack_from(
        "<HHIIIHH", data, coff_off
    )
    if machine != 0x014C:
        raise ValueError(f"Erwartet x86-32 Machine=0x014C, erhalten {hex(machine)}")
    opt_off = coff_off + 20
    magic = struct.unpack_from("<H", data, opt_off)[0]
    if magic != 0x010B:
        raise ValueError(f"Erwartet PE32 Magic=0x010B, erhalten {hex(magic)}")

    image_base = struct.unpack_from("<I", data, opt_off + 28)[0]
    size_of_image = struct.unpack_from("<I", data, opt_off + 56)[0]
    size_of_headers = struct.unpack_from("<I", data, opt_off + 60)[0]
    checksum_hdr = struct.unpack_from("<I", data, opt_off + 64)[0]
    checksum_calc = _compute_pe_checksum(data, opt_off + 64)
    num_rva_sizes = struct.unpack_from("<I", data, opt_off + 92)[0]
    dd_off = opt_off + 96
    data_dirs: list[tuple[int, int]] = []
    for i in range(min(num_rva_sizes, 16)):
        data_dirs.append(struct.unpack_from("<II", data, dd_off + i * 8))
    while len(data_dirs) < 16:
        data_dirs.append((0, 0))
    has_pdata = data_dirs[3][1] > 0

    strtab_off = symtab_off + num_syms * 18 if (symtab_off and num_syms) else 0
    sec_off = opt_off + opt_size
    sections: list[PESection] = []
    for idx in range(num_secs):
        raw_name, vsize, va, rsize, roff, _pr, _pl, _nr, _nl, schars = struct.unpack_from(
            "<8sIIIIIIHHI", data, sec_off + idx * 40
        )
        sname = raw_name.rstrip(b"\x00").decode("ascii", errors="replace")
        if sname.startswith("/") and strtab_off:
            try:
                so = int(sname[1:])
                sname = _read_cstr(data, strtab_off + so)
            except ValueError:
                pass
        sections.append(PESection(sname, vsize, va, rsize, roff, schars))

    def rva_to_file_off(rva: int) -> Optional[int]:
        """Rechnet `rva` waehrend des Parsens in einen Datei-Offset um."""
        if rva < size_of_headers:
            return rva
        for s in sections:
            if s.virtual_address <= rva < s.virtual_address + s.raw_size:
                return s.raw_offset + (rva - s.virtual_address)
        return None

    # Exports
    exports: dict[str, int] = {}
    exp_rva, exp_size = data_dirs[0]
    if exp_rva and exp_size:
        eo = rva_to_file_off(exp_rva)
        if eo is not None:
            _ef, _ts, _mj, _mn, _nm, _ord_base, _n_fn, n_names, addr_rva, names_rva, ord_rva = (
                struct.unpack_from("<IIHHIIIIIII", data, eo)
            )
            ao = rva_to_file_off(addr_rva)
            no = rva_to_file_off(names_rva)
            oo = rva_to_file_off(ord_rva)
            if ao is not None and no is not None and oo is not None:
                for i in range(n_names):
                    nrva = struct.unpack_from("<I", data, no + i * 4)[0]
                    oidx = struct.unpack_from("<H", data, oo + i * 2)[0]
                    frva = struct.unpack_from("<I", data, ao + oidx * 4)[0]
                    n_off = rva_to_file_off(nrva)
                    if n_off is not None:
                        exports[_read_cstr(data, n_off)] = frva

    # COFF-Symtab (`.text`-Funktionsstarts als obere Grenze ohne `.pdata`)
    text_symbols: list[tuple[int, str]] = []
    text_idx = next((i + 1 for i, s in enumerate(sections) if s.name == ".text"), -1)
    if symtab_off and num_syms and text_idx > 0:
        text_base_rva = sections[text_idx - 1].virtual_address
        i = 0
        while i < num_syms:
            ent = symtab_off + i * 18
            sname_raw, val, sec_num, sym_type, sclass, n_aux = struct.unpack_from(
                "<8sIhHBB", data, ent
            )
            if sec_num == text_idx and sclass in (2, 3) and (sym_type & 0xF0) == 0x20:
                if sname_raw[:4] == b"\x00\x00\x00\x00" and strtab_off:
                    soff = struct.unpack_from("<I", sname_raw, 4)[0]
                    name = _read_cstr(data, strtab_off + soff)
                else:
                    name = sname_raw.rstrip(b"\x00").decode("ascii", errors="replace")
                if name:
                    text_symbols.append((text_base_rva + val, name))
            i += 1 + n_aux

    # Imports (4-Byte PE32 ILT/IAT mit Ordinal-Bit 0x80000000)
    iat_imports: dict[int, tuple[str, str]] = {}
    imp_rva, imp_size = data_dirs[1]
    if imp_rva and imp_size:
        io = rva_to_file_off(imp_rva)
        if io is not None:
            pos = io
            while pos + 20 <= len(data):
                orig_ft, _ts, _fc, dll_rva, ft_rva = struct.unpack_from("<IIIII", data, pos)
                if orig_ft == 0 and dll_rva == 0 and ft_rva == 0:
                    break
                doff = rva_to_file_off(dll_rva)
                dll_name = _read_cstr(data, doff) if doff is not None else ""
                thunk_rva = orig_ft if orig_ft else ft_rva
                idx = 0
                while True:
                    to = rva_to_file_off(thunk_rva + idx * 4)
                    if to is None:
                        break
                    val = struct.unpack_from("<I", data, to)[0]
                    if val == 0:
                        break
                    slot_rva = ft_rva + idx * 4
                    if val & 0x80000000:
                        iat_imports[slot_rva] = (dll_name, f"ord#{val & 0xFFFF}")
                    else:
                        ho = rva_to_file_off(val)
                        fname = _read_cstr(data, ho + 2) if ho is not None else ""
                        iat_imports[slot_rva] = (dll_name, fname)
                    idx += 1
                pos += 20

    # Base Relocations (`HIGHLOW`, type=3)
    highlow: set[int] = set()
    pad_cnt = 0
    other_cnt = 0
    blk_cnt = 0
    rel_rva, rel_size = data_dirs[5]
    if rel_rva and rel_size:
        ro = rva_to_file_off(rel_rva)
        if ro is not None:
            cur = ro
            end = ro + rel_size
            while cur + 8 <= end:
                page_rva, blk_sz = struct.unpack_from("<II", data, cur)
                if blk_sz < 8:
                    break
                blk_cnt += 1
                n_ent = (blk_sz - 8) // 2
                for j in range(n_ent):
                    ent = struct.unpack_from("<H", data, cur + 8 + j * 2)[0]
                    rtype = ent >> 12
                    roff = ent & 0x0FFF
                    if rtype == IMAGE_REL_BASED_HIGHLOW:
                        highlow.add(page_rva + roff)
                    elif rtype == IMAGE_REL_BASED_ABSOLUTE:
                        pad_cnt += 1
                    else:
                        other_cnt += 1
                cur += blk_sz

    return PE32Image(
        raw=data,
        machine=machine,
        magic=magic,
        image_base=image_base,
        size_of_image=size_of_image,
        size_of_headers=size_of_headers,
        checksum_header=checksum_hdr,
        checksum_computed=checksum_calc,
        has_pdata=has_pdata,
        sections=sections,
        exports=exports,
        text_symbols=text_symbols,
        iat_imports=iat_imports,
        highlow_relocs=highlow,
        reloc_padding_count=pad_cnt,
        reloc_other_count=other_cnt,
        reloc_block_count=blk_cnt,
    )


def inspect_pe64_meta(data: bytes) -> dict[str, Any]:
    """Liest PE32+-Metadaten (`has_pdata`, `relocs_dir64`, `.pdata`-Funktionsgroessen) via Stdlib."""
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    coff_off = pe_off + 4
    machine, num_secs, _ts, _st, _ns, opt_size, _ch = struct.unpack_from("<HHIIIHH", data, coff_off)
    opt_off = coff_off + 20
    magic = struct.unpack_from("<H", data, opt_off)[0]
    if machine != 0x8664 or magic != 0x020B:
        raise ValueError("Erwartet PE32+ x86-64 fuer Vergleichs-DLL.")
    image_base = struct.unpack_from("<Q", data, opt_off + 24)[0]
    num_dd = struct.unpack_from("<I", data, opt_off + 108)[0]
    dd_off = opt_off + 112
    dds = [struct.unpack_from("<II", data, dd_off + i * 8) for i in range(min(num_dd, 16))]
    sec_off = opt_off + opt_size
    secs = []
    for i in range(num_secs):
        rn, vs, va, rs, ro, _pr, _pl, _nr, _nl, _sc = struct.unpack_from("<8sIIIIIIHHI", data, sec_off + i * 40)
        secs.append((rn.rstrip(b"\x00").decode("ascii", errors="replace"), vs, va, rs, ro))

    def r2o(rva: int) -> Optional[int]:
        """Rechnet eine PE32+-RVA in einen Datei-Offset um."""
        for _n, _vs, va, rs, ro in secs:
            if va <= rva < va + rs:
                return ro + (rva - va)
        return None

    # Exports
    exps: dict[str, int] = {}
    er, es = dds[0]
    if er and es:
        eo = r2o(er)
        if eo is not None:
            _ef, _ts, _mj, _mn, _nm, _ob, _nf, nn, ar, nr, orr = struct.unpack_from("<IIHHIIIIIII", data, eo)
            ao, no, oo = r2o(ar), r2o(nr), r2o(orr)
            if ao is not None and no is not None and oo is not None:
                for i in range(nn):
                    n_rva = struct.unpack_from("<I", data, no + i * 4)[0]
                    o_idx = struct.unpack_from("<H", data, oo + i * 2)[0]
                    f_rva = struct.unpack_from("<I", data, ao + o_idx * 4)[0]
                    n_off = r2o(n_rva)
                    if n_off is not None:
                        exps[_read_cstr(data, n_off)] = f_rva

    # `.pdata`-Eintraege (`RUNTIME_FUNCTION`: begin, end, unwind)
    pdata_spans: dict[int, int] = {}
    pr, ps = dds[3]
    if pr and ps:
        po = r2o(pr)
        if po is not None:
            for off in range(po, po + ps - 11, 12):
                b_rva, e_rva, _u = struct.unpack_from("<III", data, off)
                if b_rva and e_rva > b_rva:
                    pdata_spans[b_rva] = e_rva - b_rva

    # `DIR64`-Relocs
    dir64 = 0
    rr, rs = dds[5]
    if rr and rs:
        ro = r2o(rr)
        if ro is not None:
            cur = ro
            while cur + 8 <= ro + rs:
                _p, bs = struct.unpack_from("<II", data, cur)
                if bs < 8:
                    break
                for j in range((bs - 8) // 2):
                    ent = struct.unpack_from("<H", data, cur + 8 + j * 2)[0]
                    if (ent >> 12) == IMAGE_REL_BASED_DIR64:
                        dir64 += 1
                cur += bs

    # Import-DLLs fuer Vergleich (`libgcc_s_dw2-1.dll` vs inline)
    import_dlls: list[str] = []
    ir, isz = dds[1]
    if ir and isz:
        io = r2o(ir)
        if io is not None:
            pos = io
            while pos + 20 <= len(data):
                oft, _ts, _fc, dr, ft = struct.unpack_from("<IIIII", data, pos)
                if oft == 0 and dr == 0 and ft == 0:
                    break
                doff = r2o(dr)
                if doff is not None:
                    import_dlls.append(_read_cstr(data, doff))
                pos += 20

    return {
        "machine": hex(machine),
        "magic": hex(magic),
        "image_base": hex(image_base),
        "has_pdata": bool(pr and ps),
        "relocs_dir64": dir64,
        "exports": exps,
        "pdata_spans": pdata_spans,
        "import_dlls": import_dlls,
    }


# ---------------------------------------------------------------------------
# Capstone 5 (CS_MODE_32, detail=True) CFG- und Jump-Table-Builder
# ---------------------------------------------------------------------------


def _count_loops_dfs(entry: int, adj: dict[int, list[int]]) -> tuple[int, list[tuple[int, int]]]:
    """Zaehlt Rueckwaertskanten (Loops) per iterativem 3-Farben-DFS ab `entry`."""
    state: dict[int, int] = {}
    back_edges: list[tuple[int, int]] = []
    stack: list[tuple[int, int]] = [(entry, 0)]
    state[entry] = 1
    while stack:
        node, idx = stack[-1]
        nbrs = adj.get(node, [])
        if idx < len(nbrs):
            stack[-1] = (node, idx + 1)
            nxt = nbrs[idx]
            st = state.get(nxt, 0)
            if st == 0:
                state[nxt] = 1
                stack.append((nxt, 0))
            elif st == 1:
                back_edges.append((node, nxt))
        else:
            state[node] = 2
            stack.pop()
    return len(back_edges), back_edges


def _is_abs_jmptable_operand(insn: Any, x86_op_mem: int) -> Optional[tuple[str, int]]:
    """Erkennt `jmp dword ptr [reg*4 + abs_va]` und gibt `(index_reg_name, table_va)` zurueck."""
    if insn.mnemonic != "jmp" or len(insn.operands) != 1:
        return None
    op = insn.operands[0]
    if op.type != x86_op_mem:
        return None
    mem = op.mem
    if mem.base != 0 or mem.index == 0 or mem.scale != 4 or mem.disp == 0:
        return None
    return insn.reg_name(mem.index), mem.disp & U32_MASK


def _decode_abs_jump_table(
    pe: PE32Image,
    insn: Any,
    recent_insns: list[Any],
    func_start_va: int,
    func_end_va: int,
    x86_op_mem: int,
    x86_op_reg: int,
    x86_op_imm: int,
) -> Optional[dict[str, Any]]:
    """Dekodiert eine 32-Bit-Absolute-VA-Jump-Table inkl. `HIGHLOW`-Relokationscheck."""
    parsed = _is_abs_jmptable_operand(insn, x86_op_mem)
    if parsed is None:
        return None
    idx_reg, table_va = parsed
    table_rva = table_va - pe.image_base
    sec = pe.section_for_rva(table_rva)
    if sec is None:
        return None

    # Pruefe, ob das `disp32`-Feld der `jmp`-Instruktion selbst eine `HIGHLOW`-Reloc traegt
    insn_rva = insn.address - pe.image_base
    disp_relocs = [
        r for r in range(insn_rva, insn_rva + insn.size) if r in pe.highlow_relocs
    ]

    # Suche Bounds-Guard `cmp idx_reg, max_imm; ja default` in den letzten Instruktionen
    bound: Optional[int] = None
    guard_va: Optional[int] = None
    for k in range(len(recent_insns) - 1, -1, -1):
        prev = recent_insns[k]
        if prev.mnemonic in ("ja", "jnbe") and k > 0:
            cmp_ins = recent_insns[k - 1]
            if (
                cmp_ins.mnemonic == "cmp"
                and len(cmp_ins.operands) == 2
                and cmp_ins.operands[0].type == x86_op_reg
                and cmp_ins.operands[1].type == x86_op_imm
                and cmp_ins.reg_name(cmp_ins.operands[0].reg) == idx_reg
            ):
                bound = (cmp_ins.operands[1].imm & U32_MASK) + 1
                guard_va = cmp_ins.address
                break

    targets: list[int] = []
    entry_relocs = 0
    max_scan = bound if bound is not None else 64
    for i in range(max_scan):
        slot_rva = table_rva + i * 4
        if slot_rva + 4 > sec.virtual_address + sec.raw_size:
            break
        has_rel = slot_rva in pe.highlow_relocs
        tva = pe.read_u32_rva(slot_rva)
        in_func = func_start_va <= tva < func_end_va
        if bound is None and (not has_rel or not in_func):
            break
        if in_func:
            targets.append(tva)
            if has_rel:
                entry_relocs += 1
    if not targets:
        return None
    return {
        "jmp_va": hex(insn.address),
        "guard_va": hex(guard_va) if guard_va is not None else None,
        "index_reg": idx_reg,
        "table_va": hex(table_va),
        "table_rva": hex(table_rva),
        "table_section": sec.name,
        "entry_count": len(targets),
        "disp_has_highlow_reloc": bool(disp_relocs),
        "disp_reloc_rvas": [hex(r) for r in disp_relocs],
        "entry_highlow_relocs": entry_relocs,
        "unique_targets": len(set(targets)),
        "targets": [hex(t) for t in targets],
    }


def build_pe32_cfg(pe: PE32Image, func_name: str) -> dict[str, Any]:
    """Baut den CFG einer PE32-Funktion rein mit `Capstone 5 (CS_MODE_32, detail=True)`."""
    import capstone
    from capstone import x86_const

    start_rva, end_rva = pe.function_bounds(func_name)
    start_va = pe.image_base + start_rva
    end_va = pe.image_base + end_rva
    code = pe.read_rva(start_rva, end_rva - start_rva)

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.detail = True

    def disasm_one(va: int) -> Optional[Any]:
        """Disassembliert genau eine Instruktion an `va` innerhalb `[start_va, end_va)`."""
        if not (start_va <= va < end_va):
            return None
        off = va - start_va
        for ins in md.disasm(code[off : min(len(code), off + 16)], va, count=1):
            return ins
        return None

    insns_by_va: dict[int, Any] = {}
    succ_map: dict[int, list[int]] = {}
    leaders: set[int] = {start_va}
    jump_tables: list[dict[str, Any]] = []
    seen_jt_vas: set[int] = set()
    calls: list[dict[str, Any]] = []
    indirect_jmps = 0
    seen_calls: set[int] = set()

    worklist: list[int] = [start_va]
    # Merke lineare Vorgaenger-Historie pro Block-Durchlauf fuer Bounds-Guard-Erkennung
    block_history: dict[int, list[Any]] = {start_va: []}

    while worklist:
        cur_va = worklist.pop(0)
        if cur_va in insns_by_va or not (start_va <= cur_va < end_va):
            continue
        hist = list(block_history.get(cur_va, []))
        while start_va <= cur_va < end_va and cur_va not in insns_by_va:
            ins = disasm_one(cur_va)
            if ins is None:
                break
            insns_by_va[cur_va] = ins
            hist = (hist + [ins])[-8:]
            nxt_va = cur_va + ins.size
            mnem = ins.mnemonic
            is_ret = mnem.startswith("ret")
            is_call = mnem == "call"
            is_jmp = mnem == "jmp"
            is_jcc = (mnem.startswith("j") and not is_jmp) or mnem in ("loop", "loope", "loopne", "jecxz")

            if is_call and cur_va not in seen_calls:
                seen_calls.add(cur_va)
                t_info: dict[str, Any] = {"va": hex(cur_va), "target": None, "external": None}
                if len(ins.operands) == 1 and ins.operands[0].type == x86_const.X86_OP_IMM:
                    tgt = ins.operands[0].imm & U32_MASK
                    t_info["target"] = hex(tgt)
                    # Pruefe, ob Ziel ein IAT-Thunk `jmp dword ptr [iat_va]` ist
                    t_rva = tgt - pe.image_base
                    if 0 <= t_rva < pe.size_of_image:
                        try:
                            stub_b = pe.read_rva(t_rva, 6)
                            if stub_b[:2] == b"\xff\x25":
                                iat_va = struct.unpack_from("<I", stub_b, 2)[0]
                                imp = pe.iat_imports.get(iat_va - pe.image_base)
                                if imp is not None:
                                    t_info["external"] = f"{imp[0]}!{imp[1]}"
                        except ValueError:
                            pass
                calls.append(t_info)

            if is_ret:
                succ_map[cur_va] = []
                break
            if is_jmp:
                if len(ins.operands) == 1 and ins.operands[0].type == x86_const.X86_OP_IMM:
                    tgt = ins.operands[0].imm & U32_MASK
                    succ_map[cur_va] = [tgt] if start_va <= tgt < end_va else []
                    if start_va <= tgt < end_va:
                        leaders.add(tgt)
                        if tgt not in insns_by_va:
                            block_history[tgt] = []
                            worklist.append(tgt)
                else:
                    indirect_jmps += 1
                    jt = None
                    if cur_va not in seen_jt_vas:
                        jt = _decode_abs_jump_table(
                            pe,
                            ins,
                            hist[:-1],
                            start_va,
                            end_va,
                            x86_const.X86_OP_MEM,
                            x86_const.X86_OP_REG,
                            x86_const.X86_OP_IMM,
                        )
                    if jt is not None:
                        seen_jt_vas.add(cur_va)
                        jump_tables.append(jt)
                        uniq_t = sorted({int(t, 16) for t in jt["targets"]})
                        succ_map[cur_va] = uniq_t
                        for t in uniq_t:
                            leaders.add(t)
                            if t not in insns_by_va:
                                block_history[t] = []
                                worklist.append(t)
                    else:
                        succ_map[cur_va] = []
                break
            if is_jcc:
                succs: list[int] = []
                if len(ins.operands) == 1 and ins.operands[0].type == x86_const.X86_OP_IMM:
                    tgt = ins.operands[0].imm & U32_MASK
                    if start_va <= tgt < end_va:
                        succs.append(tgt)
                        leaders.add(tgt)
                        if tgt not in insns_by_va:
                            block_history[tgt] = []
                            worklist.append(tgt)
                if start_va <= nxt_va < end_va:
                    succs.append(nxt_va)
                    leaders.add(nxt_va)
                    if nxt_va not in insns_by_va:
                        block_history[nxt_va] = list(hist)
                        worklist.append(nxt_va)
                succ_map[cur_va] = succs
                break
            succ_map[cur_va] = [nxt_va] if start_va <= nxt_va < end_va else []
            cur_va = nxt_va

    sorted_vas = sorted(insns_by_va.keys())
    # Basic-Blocks aus `leaders` schneiden
    leader_set = {v for v in leaders if v in insns_by_va}
    blocks: list[list[int]] = []
    block_of: dict[int, int] = {}
    for va in sorted_vas:
        if va in leader_set or not blocks:
            blocks.append([va])
        else:
            prev_va = blocks[-1][-1]
            prev_ins = insns_by_va[prev_va]
            prev_end = prev_va + prev_ins.size
            prev_is_term = (
                prev_ins.mnemonic.startswith("ret")
                or prev_ins.mnemonic.startswith("j")
                or prev_ins.mnemonic in ("loop", "loope", "loopne", "jecxz")
            )
            if prev_is_term or prev_end != va:
                blocks.append([va])
            else:
                blocks[-1].append(va)
        block_of[va] = blocks[-1][0]

    adj: dict[int, list[int]] = {}
    raw_edge_count = 0
    for blk in blocks:
        b_head = blk[0]
        b_tail = blk[-1]
        targets = succ_map.get(b_tail, [])
        uniq_b_targets: list[int] = []
        for t in targets:
            if t in block_of:
                bt = block_of[t]
                raw_edge_count += 1
                if bt not in uniq_b_targets:
                    uniq_b_targets.append(bt)
        adj[b_head] = uniq_b_targets

    unique_edge_count = sum(len(vs) for vs in adj.values())
    loop_back_count, back_edges = _count_loops_dfs(start_va, adj)
    loop_hdrs = sorted({hdr for _, hdr in back_edges})
    code_bytes = sum(insns_by_va[v].size for v in sorted_vas)
    relocs_in_code = sum(1 for r in range(start_rva, end_rva) if r in pe.highlow_relocs)
    relocs_in_jt = sum(jt["entry_highlow_relocs"] for jt in jump_tables)
    ext_calls = sorted({c["external"] for c in calls if c["external"]})

    return {
        "function": func_name,
        "start_rva": hex(start_rva),
        "end_rva_bound": hex(end_rva),
        "bounds_source": "exports_plus_coff_symtab",
        "has_pdata": pe.has_pdata,
        "insns": len(sorted_vas),
        "blocks": len(blocks),
        "edges": raw_edge_count,
        "unique_edges": unique_edge_count,
        "cyclomatic_complexity": unique_edge_count - len(blocks) + 2,
        "loops": len(loop_hdrs),
        "loop_headers": [hex(h) for h in loop_hdrs],
        "back_edges_count": loop_back_count,
        "back_edges": [[hex(a), hex(b)] for a, b in back_edges],
        "calls": len(calls),
        "external_calls": ext_calls,
        "indirect_jmps": indirect_jmps,
        "jump_tables": len(jump_tables),
        "jump_table_details": jump_tables,
        "code_bytes": code_bytes,
        "linear_span_bytes": end_rva - start_rva,
        "relocs_code_highlow": relocs_in_code,
        "relocs_jt_entries_highlow": relocs_in_jt,
        "relocs_total_highlow": relocs_in_code + relocs_in_jt,
    }


# ---------------------------------------------------------------------------
# Live-Unicorn-2 UC_MODE_32 Emulator & Bit-exakte x86-32 vs x64 Paritaet
# ---------------------------------------------------------------------------


def _py_ref_bitwise(a: int, b: int, flag: int) -> int:
    """Reine Python-Referenz fuer `clean_bitwise`/`mba_bitwise`/`cff_bitwise`."""
    if flag == 0:
        return (a & b) & U32_MASK
    if flag == 1:
        return (a | b) & U32_MASK
    return (a ^ b) & U32_MASK


def _py_ref_mix(total: int, free_b: int, fs_id: int) -> int:
    """Reine Python-Referenz fuer `clean_mix`/`mba_mix`/`cff_mix`."""
    used = (total - free_b) if total >= free_b else 0
    hi = ((total >> 20) ^ (fs_id & U32_MASK)) & U32_MASK
    lo = ((used >> 16) ^ ((fs_id >> 32) & U32_MASK)) & U32_MASK
    poly = ((hi * 2654435761) + (lo * 2246822519)) & U64_MASK
    modv = poly % 0xFFFFFFFB
    mixed = (modv ^ ((hi << 13) & U32_MASK) ^ (lo >> 7)) & U32_MASK
    mixed = (((mixed & 0x00FF00FF) << 8) | ((mixed & 0xFF00FF00) >> 8)) & U32_MASK
    mixed = (((mixed * 0x45D9F3B) & U32_MASK) ^ (mixed >> 16)) & U32_MASK
    return mixed


def _create_uc32_runner(pe: PE32Image, load_base: int) -> tuple[Any, int, list[str]]:
    """Mappt die PE32-DLL mit `HIGHLOW`-Relocs und `__umoddi3`-IAT-Stub in Unicorn `UC_MODE_32`."""
    from unicorn import UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_32, UC_PROT_ALL, Uc
    from unicorn.x86_const import (
        UC_X86_REG_EAX,
        UC_X86_REG_EDX,
        UC_X86_REG_ESP,
    )

    uc = Uc(UC_ARCH_X86, UC_MODE_32)
    img_sz = _align_up(pe.size_of_image)
    buf = bytearray(img_sz)
    buf[: pe.size_of_headers] = pe.raw[: pe.size_of_headers]
    for sec in pe.sections:
        if sec.raw_size:
            dst = sec.virtual_address
            take = min(sec.raw_size, img_sz - dst)
            buf[dst : dst + take] = pe.raw[sec.raw_offset : sec.raw_offset + take]

    delta = (load_base - pe.image_base) & U32_MASK
    relocs_applied = 0
    for rva in pe.highlow_relocs:
        if 0 <= rva <= img_sz - 4:
            old_v = struct.unpack_from("<I", buf, rva)[0]
            struct.pack_into("<I", buf, rva, (old_v + delta) & U32_MASK)
            relocs_applied += 1

    # Stub-Seite fuer `__umoddi3` (aus `libgcc_s_dw2-1.dll`)
    uc.mem_map(STUB_PAGE_32, PAGE_SIZE, UC_PROT_ALL)
    uc.mem_write(STUB_PAGE_32, b"\xc3")  # `ret` (`__cdecl`)
    hooked_imports: list[str] = []
    for slot_rva, (dll_name, fn_name) in pe.iat_imports.items():
        if fn_name == "__umoddi3":
            struct.pack_into("<I", buf, slot_rva, STUB_PAGE_32)
            hooked_imports.append(f"{dll_name}!{fn_name}@{hex(slot_rva)}")

    uc.mem_map(load_base, img_sz, UC_PROT_ALL)
    uc.mem_write(load_base, bytes(buf))
    uc.mem_map(STACK_BASE_32, STACK_SIZE_32, UC_PROT_ALL)
    uc.mem_map(RET_SENTINEL_32, PAGE_SIZE, UC_PROT_ALL)
    uc.mem_write(RET_SENTINEL_32, b"\x90\x90\x90\x90")

    def _on_stub(emu: Any, addr: int, _size: int, _ud: Any) -> None:
        """Emuliert `libgcc_s_dw2-1.dll!__umoddi3` (`__cdecl`, 2x `uint64_t` -> `EDX:EAX`)."""
        if addr == STUB_PAGE_32:
            esp = emu.reg_read(UC_X86_REG_ESP)
            n_lo, n_hi, d_lo, d_hi = struct.unpack("<IIII", bytes(emu.mem_read(esp + 4, 16)))
            num = n_lo | (n_hi << 32)
            den = d_lo | (d_hi << 32)
            rem = (num % den) if den != 0 else 0
            emu.reg_write(UC_X86_REG_EAX, rem & U32_MASK)
            emu.reg_write(UC_X86_REG_EDX, (rem >> 32) & U32_MASK)

    uc.hook_add(UC_HOOK_CODE, _on_stub, begin=STUB_PAGE_32, end=STUB_PAGE_32 + 1)
    return uc, relocs_applied, hooked_imports


def _call_cdecl32(uc: Any, func_va: int, dword_args: list[int]) -> tuple[int, bool, bool]:
    """Ruft eine `__cdecl`-Funktion auf `UC_MODE_32` auf und prueft `ESP` & Callee-Saved."""
    from unicorn.x86_const import (
        UC_X86_REG_EAX,
        UC_X86_REG_EBP,
        UC_X86_REG_EBX,
        UC_X86_REG_EDI,
        UC_X86_REG_ESI,
        UC_X86_REG_ESP,
    )

    init_ebx = 0x11112222
    init_esi = 0x33334444
    init_edi = 0x55556666
    init_ebp = STACK_BASE_32 + STACK_SIZE_32 - 0x400
    sp = init_ebp - 0x100
    for arg in reversed(dword_args):
        sp -= 4
        uc.mem_write(sp, struct.pack("<I", arg & U32_MASK))
    sp -= 4
    uc.mem_write(sp, struct.pack("<I", RET_SENTINEL_32))
    uc.reg_write(UC_X86_REG_EBX, init_ebx)
    uc.reg_write(UC_X86_REG_ESI, init_esi)
    uc.reg_write(UC_X86_REG_EDI, init_edi)
    uc.reg_write(UC_X86_REG_EBP, init_ebp)
    uc.reg_write(UC_X86_REG_ESP, sp)
    uc.emu_start(func_va, RET_SENTINEL_32, count=500000)

    ret_val = uc.reg_read(UC_X86_REG_EAX) & U32_MASK
    esp_after = uc.reg_read(UC_X86_REG_ESP) & U32_MASK
    # Bei `__cdecl` hat `ret` genau die 4-Byte-Ruecksprungadresse entfernt
    esp_ok = esp_after == (sp + 4)
    cs_ok = (
        uc.reg_read(UC_X86_REG_EBX) == init_ebx
        and uc.reg_read(UC_X86_REG_ESI) == init_esi
        and uc.reg_read(UC_X86_REG_EDI) == init_edi
        and uc.reg_read(UC_X86_REG_EBP) == init_ebp
    )
    return ret_val, esp_ok, cs_ok


def _verify_live_parity(pe32: PE32Image) -> dict[str, Any]:
    """Prueft 6/6 Exporte live in Unicorn `UC_MODE_32` (`0x20000000` & `0x30000000`) vs x64."""
    if str(LAB_DIR) not in sys.path:
        sys.path.insert(0, str(LAB_DIR))
    import win_pe_emu_harness as x64h  # type: ignore[import-not-found]

    uc_main, rel_main, hooks_main = _create_uc32_runner(pe32, LOAD_BASE_32)
    uc_alt, rel_alt, _hooks_alt = _create_uc32_runner(pe32, ALT_BASE_32)
    img64 = x64h.load_pe64_image(X64_DLL, target_base=0x200000000)
    env64 = x64h.Win32MockEnv()

    total_checks = 0
    mismatches: list[str] = []
    esp_all_ok = True
    cs_all_ok = True
    alt_base_all_ok = True

    for a, b, fl in BITWISE_VECTORS:
        ref = _py_ref_bitwise(a, b, fl)
        vals32: dict[str, int] = {}
        vals64: dict[str, int] = {}
        for fn in ("clean_bitwise", "mba_bitwise", "cff_bitwise"):
            va32 = LOAD_BASE_32 + pe32.exports[fn]
            va32_alt = ALT_BASE_32 + pe32.exports[fn]
            v32, e_ok, c_ok = _call_cdecl32(uc_main, va32, [a, b, fl])
            v32_alt, ea_ok, ca_ok = _call_cdecl32(uc_alt, va32_alt, [a, b, fl])
            v64 = x64h.run_with_unicorn(img64, fn, [a, b, fl], env64) & U32_MASK
            esp_all_ok = esp_all_ok and e_ok and ea_ok
            cs_all_ok = cs_all_ok and c_ok and ca_ok
            alt_base_all_ok = alt_base_all_ok and (v32 == v32_alt)
            vals32[fn] = v32
            vals64[fn] = v64
            total_checks += 1
            if not (v32 == ref == v64 == v32_alt):
                mismatches.append(f"{fn}({hex(a)},{hex(b)},{fl}): x86={hex(v32)} alt={hex(v32_alt)} x64={hex(v64)} ref={hex(ref)}")
        if len(set(vals32.values())) != 1:
            mismatches.append(f"bitwise_family_mismatch: {vals32}")

    for tot, free_b, fs_id in MIX_VECTORS:
        ref = _py_ref_mix(tot, free_b, fs_id)
        dwords = [
            tot & U32_MASK, (tot >> 32) & U32_MASK,
            free_b & U32_MASK, (free_b >> 32) & U32_MASK,
            fs_id & U32_MASK, (fs_id >> 32) & U32_MASK,
        ]
        vals32 = {}
        for fn in ("clean_mix", "mba_mix", "cff_mix"):
            va32 = LOAD_BASE_32 + pe32.exports[fn]
            va32_alt = ALT_BASE_32 + pe32.exports[fn]
            v32, e_ok, c_ok = _call_cdecl32(uc_main, va32, dwords)
            v32_alt, ea_ok, ca_ok = _call_cdecl32(uc_alt, va32_alt, dwords)
            v64 = x64h.run_with_unicorn(img64, fn, [tot, free_b, fs_id], env64) & U32_MASK
            esp_all_ok = esp_all_ok and e_ok and ea_ok
            cs_all_ok = cs_all_ok and c_ok and ca_ok
            alt_base_all_ok = alt_base_all_ok and (v32 == v32_alt)
            vals32[fn] = v32
            total_checks += 1
            if not (v32 == ref == v64 == v32_alt):
                mismatches.append(f"{fn}({hex(tot)},{hex(free_b)},{hex(fs_id)}): x86={hex(v32)} alt={hex(v32_alt)} x64={hex(v64)} ref={hex(ref)}")
        if len(set(vals32.values())) != 1:
            mismatches.append(f"mix_family_mismatch: {vals32}")

    return {
        "load_base_primary": hex(LOAD_BASE_32),
        "load_base_alt": hex(ALT_BASE_32),
        "null_page_mapped": False,
        "highlow_relocs_applied_primary": rel_main,
        "highlow_relocs_applied_alt": rel_alt,
        "hooked_iat_stubs": hooks_main,
        "total_calls_per_base": total_checks,
        "bitwise_vectors": len(BITWISE_VECTORS),
        "mix_vectors": len(MIX_VECTORS),
        "esp_cleanup_ok": esp_all_ok,
        "callee_saved_ok": cs_all_ok,
        "alt_base_parity_ok": alt_base_all_ok,
        "x86_eq_x64_eq_ref": len(mismatches) == 0,
        "mismatches": mismatches,
    }


def analyze_all() -> dict[str, Any]:
    """Fuehrt PE32-CFG-Analyse, x86-32-vs-x64-Vergleich und Live-Unicorn-Paritaet aus."""
    t0 = time.perf_counter()
    if str(LAB_DIR) not in sys.path:
        sys.path.insert(0, str(LAB_DIR))
    import capstone_cfg_builder as ccb  # type: ignore[import-not-found]

    x86_bytes = X86_DLL.read_bytes()
    x64_bytes = X64_DLL.read_bytes()
    pe32 = parse_pe32(x86_bytes)
    pe64_meta = inspect_pe64_meta(x64_bytes)

    comparison: list[dict[str, Any]] = []
    for fn in TARGET_FUNCS:
        cfg32 = build_pe32_cfg(pe32, fn)
        cfg64_full = ccb.build_cfg_from_pe_bytes(x64_bytes, fn, resolve_hoisted_jt=True)
        c64 = cfg64_full["metrics"]
        rva64 = pe64_meta["exports"][fn]
        code64_bytes = pe64_meta["pdata_spans"].get(rva64, 0)
        jt64_details = cfg64_full.get("jump_tables", [])
        comparison.append({
            "function": fn,
            "x86_32": cfg32,
            "x86_64": {
                "start_rva": hex(rva64),
                "has_pdata": pe64_meta["has_pdata"],
                "insns": c64["insns"],
                "blocks": c64["blocks"],
                "edges": c64["edges"],
                "cyclomatic_complexity": c64["cyclomatic_complexity"],
                "loops": c64["loops"],
                "calls": c64["calls"],
                "indirect_jmps": c64["indirect_jmps"],
                "jump_tables": c64["jump_tables"],
                "jump_table_details": jt64_details,
                "code_bytes": code64_bytes,
                "relocs_mode": "RIP-relative (0 JT-entry relocs)",
            },
            "delta_x86_minus_x64": {
                "insns": cfg32["insns"] - c64["insns"],
                "blocks": cfg32["blocks"] - c64["blocks"],
                "edges": cfg32["edges"] - c64["edges"],
                "cc": cfg32["cyclomatic_complexity"] - c64["cyclomatic_complexity"],
                "loops": cfg32["loops"] - c64["loops"],
                "code_bytes": cfg32["code_bytes"] - code64_bytes,
            },
        })

    parity = _verify_live_parity(pe32)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    all_ok = (
        pe32.checksum_ok
        and not pe32.has_pdata
        and pe64_meta["has_pdata"]
        and sum(r["x86_32"]["jump_tables"] for r in comparison) == 2
        and all(
            jt["disp_has_highlow_reloc"] and jt["entry_highlow_relocs"] == jt["entry_count"]
            for r in comparison
            for jt in r["x86_32"]["jump_table_details"]
        )
        and parity["x86_eq_x64_eq_ref"]
        and parity["esp_cleanup_ok"]
        and parity["callee_saved_ok"]
        and parity["alt_base_parity_ok"]
    )
    return {
        "status": "ok",
        "all_ok": all_ok,
        "objdump_used": False,
        "elapsed_ms": round(elapsed_ms, 1),
        "pe32": {
            "path": "re_lab/obf_bench_x86.dll",
            "bytes": len(x86_bytes),
            "magic": hex(pe32.magic),
            "machine": hex(pe32.machine),
            "image_base": hex(pe32.image_base),
            "checksum_header": hex(pe32.checksum_header),
            "checksum_ok": pe32.checksum_ok,
            "has_pdata": pe32.has_pdata,
            "highlow_relocs": len(pe32.highlow_relocs),
            "reloc_padding": pe32.reloc_padding_count,
            "reloc_blocks": pe32.reloc_block_count,
            "exports": sorted(pe32.exports.keys()),
            "import_dlls": sorted({d for d, _ in pe32.iat_imports.values()}),
            "sections": [s.name for s in pe32.sections],
        },
        "pe64": {
            "path": "re_lab/obf_bench.dll",
            "bytes": len(x64_bytes),
            "magic": pe64_meta["magic"],
            "machine": pe64_meta["machine"],
            "image_base": pe64_meta["image_base"],
            "has_pdata": pe64_meta["has_pdata"],
            "dir64_relocs": pe64_meta["relocs_dir64"],
            "import_dlls": sorted(set(pe64_meta["import_dlls"])),
        },
        "functions": comparison,
        "unicorn_parity": parity,
    }


def _print_summary(rep: dict[str, Any]) -> None:
    """Gibt eine kompakte x86-32-vs-x64-Vergleichstabelle auf stdout aus."""
    p32, p64 = rep["pe32"], rep["pe64"]
    print(
        f"PE32 obf_bench_x86.dll ({p32['bytes']} B, {p32['magic']}/{p32['machine']}, "
        f"cs_ok={p32['checksum_ok']}, has_pdata={p32['has_pdata']}, "
        f"HIGHLOW={p32['highlow_relocs']}) vs "
        f"PE32+ obf_bench.dll ({p64['bytes']} B, {p64['magic']}/{p64['machine']}, "
        f"has_pdata={p64['has_pdata']}, DIR64={p64['dir64_relocs']}) | "
        f"all_ok={rep['all_ok']} ({rep['elapsed_ms']} ms)"
    )
    print(f"  {'func':14s} | {'x86 ins/blk/edg/cc/lp/jt/B/rel':30s} | {'x64 ins/blk/edg/cc/lp/jt/B':26s}")
    for row in rep["functions"]:
        a, b = row["x86_32"], row["x86_64"]
        s32 = (
            f"{a['insns']:3d}/{a['blocks']:2d}/{a['edges']:2d}/{a['cyclomatic_complexity']:2d}/"
            f"{a['loops']}/{a['jump_tables']}/{a['code_bytes']:4d}/{a['relocs_total_highlow']:2d}"
        )
        s64 = (
            f"{b['insns']:3d}/{b['blocks']:2d}/{b['edges']:2d}/{b['cyclomatic_complexity']:2d}/"
            f"{b['loops']}/{b['jump_tables']}/{b['code_bytes']:4d}"
        )
        print(f"  {row['function']:14s} | {s32:30s} | {s64:26s}")
        for jt in a["jump_table_details"]:
            print(
                f"    JT {jt['jmp_va']} -> {jt['table_va']} ({jt['table_section']}) "
                f"entries={jt['entry_count']} uniq={jt['unique_targets']} "
                f"disp_reloc={jt['disp_has_highlow_reloc']} entry_relocs={jt['entry_highlow_relocs']}"
            )
    par = rep["unicorn_parity"]
    print(
        f"  Unicorn UC_MODE_32 @ {par['load_base_primary']} & {par['load_base_alt']}: "
        f"calls={par['total_calls_per_base']}/base x86==x64==ref={par['x86_eq_x64_eq_ref']} "
        f"esp_ok={par['esp_cleanup_ok']} cs_ok={par['callee_saved_ok']} "
        f"alt_ok={par['alt_base_parity_ok']} hooks={par['hooked_iat_stubs']}"
    )


def main() -> int:
    """CLI-Einstiegspunkt fuer `--summary`, `--json` und `--no-venv`."""
    ap = argparse.ArgumentParser(
        description="PE32 Capstone-5-CFG-, Jump-Table- & x86-32-vs-x64-Vergleichs-Analyzer."
    )
    ap.add_argument("--summary", action="store_true", help="Gibt eine kompakte Vergleichstabelle aus.")
    ap.add_argument("--json", action="store_true", help="Gibt strukturiertes JSON aus.")
    ap.add_argument("--no-venv", action="store_true", help="Keine automatische Delegation an .venv/bin/python.")
    args = ap.parse_args()

    if not _ensure_venv(args.no_venv):
        payload = {
            "status": "unavailable",
            "reason": "capstone_or_unicorn_not_installed",
            "hint": "Fuehre das Skript ohne --no-venv oder mit .venv/bin/python -B aus.",
        }
        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            print(f"status=unavailable reason={payload['reason']}")
        return 0

    rep = analyze_all()
    if args.json:
        print(json.dumps(rep, indent=2))
    else:
        _print_summary(rep)
    return 0 if rep["all_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
