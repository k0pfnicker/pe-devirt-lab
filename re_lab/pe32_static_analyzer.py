#!/usr/bin/env python3
"""Dual-Format PE32 (x86-32) vs. PE32+ (x86-64) Statik-Analyzer (Welle 33).

Parst PE32 (`Magic=0x010B`, `Machine=0x014C`) und PE32+ (`Magic=0x020B`,
`Machine=0x8664`) rein mit Python-3-Stdlib und vergleicht Paare strukturiert:
  - `OptionalHeader` (96 B vs. 112 B vor DataDirectories, `SizeOfOptionalHeader`),
  - `BaseOfData` (nur PE32), `ImageBase` (4 B vs. 8 B),
    `SizeOfStackReserve`/`Commit` & `SizeOfHeapReserve`/`Commit` (4 B vs. 8 B),
  - 16 `DataDirectories` (insb. Exception/`.pdata` Entry 3),
  - Relocations (`HIGHLOW (3)` vs. `DIR64 (10)`),
  - Imports (`4 B`-ILT/IAT & Ordinal-Bit `0x80000000` vs. `8 B` &
    `0x8000000000000000`), `Imphash`, `CheckSum`,
  - COFF-Symboltabellen-Prefix (`_`-Dekoration auf x86-32),
  - `.text`-Groesse & Shannon-Entropie.

Ohne `--no-venv` kreuzvalidiert das Skript optional gegen `pefile` und `LIEF`
aus `.venv/`. Keine `glob()`/`rglob()`-Aufrufe, alle Eingaben rein lesend.
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import math
import os
from pathlib import Path
import struct
import subprocess
import sys
from typing import Any, Optional

LAB_DIR = Path(__file__).resolve().parent
ROOT_DIR = LAB_DIR.parent
VENV_PYTHON = ROOT_DIR / ".venv" / "bin" / "python"

DEFAULT_PAIRS: tuple[tuple[str, str], ...] = (
    ("re_lab/toy_stack_vm_x86.dll", "re_lab/toy_stack_vm.dll"),
    ("re_lab/vmp_c_demo_x86.dll", "vmp_c_demo.dll"),
)

DATA_DIR_NAMES: tuple[str, ...] = (
    "EXPORT",
    "IMPORT",
    "RESOURCE",
    "EXCEPTION",
    "SECURITY",
    "BASERELOC",
    "DEBUG",
    "ARCHITECTURE",
    "GLOBALPTR",
    "TLS",
    "LOAD_CONFIG",
    "BOUND_IMPORT",
    "IAT",
    "DELAY_IMPORT",
    "CLR_RUNTIME",
    "RESERVED",
)

RELOC_TYPE_NAMES: dict[int, str] = {
    0: "ABSOLUTE",
    1: "HIGH",
    2: "LOW",
    3: "HIGHLOW",
    4: "HIGHADJ",
    5: "MIPS_JMPADDR",
    10: "DIR64",
}

MACHINE_NAMES: dict[int, str] = {
    0x014C: "IMAGE_FILE_MACHINE_I386",
    0x8664: "IMAGE_FILE_MACHINE_AMD64",
}

try:
    import pefile  # type: ignore

    PEFILE_AVAILABLE = True
    PEFILE_VERSION: Optional[str] = getattr(pefile, "__version__", "unknown")
except ImportError:
    pefile = None  # type: ignore
    PEFILE_AVAILABLE = False
    PEFILE_VERSION = None

try:
    import lief  # type: ignore

    LIEF_AVAILABLE = True
    LIEF_VERSION: Optional[str] = getattr(lief, "__version__", "unknown")
except ImportError:
    lief = None  # type: ignore
    LIEF_AVAILABLE = False
    LIEF_VERSION = None


def shannon_entropy(data: bytes) -> float:
    """Berechnet die Shannon-Entropie (0.0..8.0 Bit/Byte) fuer `data`."""
    if not data:
        return 0.0
    length = len(data)
    counts = Counter(data)
    ent = 0.0
    for count in counts.values():
        p = count / length
        ent -= p * math.log2(p)
    return round(ent, 4)


def compute_pe_checksum(raw: bytes, checksum_offset: int) -> int:
    """Berechnet die kanonische PE-`CheckSum` (identisch fuer PE32 und PE32+)."""
    length = len(raw)
    acc = 0
    for off in range(0, length - (length % 4), 4):
        if off == checksum_offset:
            continue
        word = struct.unpack_from("<I", raw, off)[0]
        acc += word
        acc = (acc & 0xFFFFFFFF) + (acc >> 32)
    tail_len = length % 4
    if tail_len:
        tail = raw[length - tail_len :] + b"\x00" * (4 - tail_len)
        word = struct.unpack("<I", tail)[0]
        acc += word
        acc = (acc & 0xFFFFFFFF) + (acc >> 32)
    acc = (acc & 0xFFFF) + (acc >> 16)
    acc = (acc & 0xFFFF) + (acc >> 16)
    return (acc + length) & 0xFFFFFFFF


def _rva_to_offset(rva: int, sections: list[dict[str, Any]], size_of_headers: int) -> Optional[int]:
    """Bildet eine RVA auf ihren Datei-Offset ab (inkl. Header-Bereich)."""
    if rva < size_of_headers:
        return rva
    for sec in sections:
        va = sec["virtual_address"]
        span = max(sec["virtual_size"], sec["size_of_raw_data"])
        if va <= rva < va + span:
            delta = rva - va
            if delta < sec["size_of_raw_data"]:
                return sec["pointer_to_raw_data"] + delta
            return None
    return None


def _rva_to_section_name(rva: int, sections: list[dict[str, Any]]) -> Optional[str]:
    """Liefert den Namen der Section, die `rva` enthaelt, oder `None`."""
    if rva == 0:
        return None
    for sec in sections:
        va = sec["virtual_address"]
        span = max(sec["virtual_size"], sec["size_of_raw_data"])
        if va <= rva < va + span:
            return sec["name"]
    return None


def _read_cstr(raw: bytes, offset: Optional[int], max_len: int = 512) -> str:
    """Liest einen nullterminierten ASCII-String ab `offset`."""
    if offset is None or offset < 0 or offset >= len(raw):
        return ""
    end = raw.find(b"\x00", offset, min(len(raw), offset + max_len))
    if end == -1:
        end = min(len(raw), offset + max_len)
    return raw[offset:end].decode("ascii", errors="replace")


def _compute_imphash(entries: list[tuple[str, str]]) -> str:
    """Berechnet den `pefile`-kompatiblen MD5-`Imphash` aus `(dll, sym)`-Paaren."""
    if not entries:
        return ""
    tokens: list[str] = []
    for dll_name, sym in entries:
        low_dll = dll_name.lower()
        for ext in (".ocx", ".sys", ".dll"):
            if low_dll.endswith(ext):
                low_dll = low_dll[: -len(ext)]
                break
        tokens.append(f"{low_dll}.{sym.lower()}")
    return hashlib.md5(",".join(tokens).encode("ascii", errors="replace")).hexdigest()


def _parse_exports(
    raw: bytes,
    export_dir: dict[str, Any],
    sections: list[dict[str, Any]],
    size_of_headers: int,
) -> dict[str, Any]:
    """Parst das PE Export Directory (Entry 0) fuer PE32 und PE32+."""
    rva = export_dir["rva"]
    size = export_dir["size"]
    if rva == 0 or size == 0:
        return {"present": False, "ordinal_base": 0, "count": 0, "names": [], "forwarders": []}
    off = _rva_to_offset(rva, sections, size_of_headers)
    if off is None or off + 40 > len(raw):
        return {"present": False, "ordinal_base": 0, "count": 0, "names": [], "forwarders": []}
    ordinal_base, num_funcs, num_names, addr_funcs_rva, addr_names_rva, addr_ords_rva = struct.unpack_from(
        "<IIIIII", raw, off + 16
    )
    funcs_off = _rva_to_offset(addr_funcs_rva, sections, size_of_headers)
    names_off = _rva_to_offset(addr_names_rva, sections, size_of_headers)
    ords_off = _rva_to_offset(addr_ords_rva, sections, size_of_headers)
    names: list[dict[str, Any]] = []
    forwarders: list[str] = []
    if funcs_off is not None and names_off is not None and ords_off is not None:
        for i in range(num_names):
            name_rva = struct.unpack_from("<I", raw, names_off + i * 4)[0]
            ord_idx = struct.unpack_from("<H", raw, ords_off + i * 2)[0]
            if ord_idx >= num_funcs:
                continue
            fn_rva = struct.unpack_from("<I", raw, funcs_off + ord_idx * 4)[0]
            name = _read_cstr(raw, _rva_to_offset(name_rva, sections, size_of_headers))
            is_fwd = rva <= fn_rva < rva + size
            entry: dict[str, Any] = {
                "name": name,
                "ordinal": ordinal_base + ord_idx,
                "rva": fn_rva,
                "is_forwarder": is_fwd,
            }
            if is_fwd:
                target = _read_cstr(raw, _rva_to_offset(fn_rva, sections, size_of_headers))
                entry["forwarder"] = target
                forwarders.append(f"{name}->{target}")
            names.append(entry)
    return {
        "present": True,
        "ordinal_base": ordinal_base,
        "num_functions": num_funcs,
        "count": len(names),
        "names": names,
        "forwarders": forwarders,
    }


def _parse_imports(
    raw: bytes,
    import_dir: dict[str, Any],
    sections: list[dict[str, Any]],
    size_of_headers: int,
    is_pe32_plus: bool,
) -> dict[str, Any]:
    """Parst das PE Import Directory mit `4 B`- bzw. `8 B`-Thunks und Ordinal-Bit."""
    thunk_size = 8 if is_pe32_plus else 4
    thunk_fmt = "<Q" if is_pe32_plus else "<I"
    ordinal_flag = 0x8000000000000000 if is_pe32_plus else 0x80000000

    rva = import_dir["rva"]
    if rva == 0 or import_dir["size"] == 0:
        return {
            "thunk_size": thunk_size,
            "ordinal_flag_hex": hex(ordinal_flag),
            "dll_count": 0,
            "total_imports": 0,
            "ordinal_imports": 0,
            "imphash_md5": "",
            "dlls": [],
        }

    off = _rva_to_offset(rva, sections, size_of_headers)
    if off is None:
        return {
            "thunk_size": thunk_size,
            "ordinal_flag_hex": hex(ordinal_flag),
            "dll_count": 0,
            "total_imports": 0,
            "ordinal_imports": 0,
            "imphash_md5": "",
            "dlls": [],
        }

    dlls: list[dict[str, Any]] = []
    imphash_entries: list[tuple[str, str]] = []
    ordinal_imports = 0
    total_imports = 0

    pos = off
    while pos + 20 <= len(raw):
        orig_first, timestamp, fwd_chain, name_rva, first_thunk = struct.unpack_from("<IIIII", raw, pos)
        if orig_first == 0 and timestamp == 0 and fwd_chain == 0 and name_rva == 0 and first_thunk == 0:
            break
        dll_name = _read_cstr(raw, _rva_to_offset(name_rva, sections, size_of_headers))
        ilt_rva = orig_first if orig_first != 0 else first_thunk
        ilt_off = _rva_to_offset(ilt_rva, sections, size_of_headers)
        symbols: list[str] = []
        ord_count = 0
        if ilt_off is not None:
            tpos = ilt_off
            while tpos + thunk_size <= len(raw):
                thunk = struct.unpack_from(thunk_fmt, raw, tpos)[0]
                if thunk == 0:
                    break
                if thunk & ordinal_flag:
                    ord_num = thunk & 0xFFFF
                    sym = f"ord{ord_num}"
                    ord_count += 1
                    ordinal_imports += 1
                else:
                    hn_off = _rva_to_offset(thunk & 0x7FFFFFFF, sections, size_of_headers)
                    sym = _read_cstr(raw, hn_off + 2 if hn_off is not None else None)
                symbols.append(sym)
                imphash_entries.append((dll_name, sym))
                total_imports += 1
                tpos += thunk_size
        dlls.append(
            {
                "name": dll_name,
                "count": len(symbols),
                "ordinal_count": ord_count,
                "symbols": symbols,
                "ilt_rva": orig_first,
                "iat_rva": first_thunk,
            }
        )
        pos += 20

    return {
        "thunk_size": thunk_size,
        "ordinal_flag_hex": hex(ordinal_flag),
        "dll_count": len(dlls),
        "total_imports": total_imports,
        "ordinal_imports": ordinal_imports,
        "imphash_md5": _compute_imphash(imphash_entries),
        "dlls": dlls,
    }


def _parse_relocs(
    raw: bytes,
    reloc_dir: dict[str, Any],
    sections: list[dict[str, Any]],
    size_of_headers: int,
) -> dict[str, Any]:
    """Parst das Base-Relocation-Directory (Entry 5) und zaehlt Typen (`HIGHLOW`, `DIR64`, ...)."""
    rva = reloc_dir["rva"]
    size = reloc_dir["size"]
    if rva == 0 or size == 0:
        return {"present": False, "blocks": 0, "total_entries": 0, "active_entries": 0, "by_type": {}}
    start = _rva_to_offset(rva, sections, size_of_headers)
    if start is None:
        return {"present": False, "blocks": 0, "total_entries": 0, "active_entries": 0, "by_type": {}}

    counts: Counter[str] = Counter()
    blocks = 0
    pos = start
    end = min(len(raw), start + size)
    while pos + 8 <= end:
        page_rva, block_size = struct.unpack_from("<II", raw, pos)
        if block_size < 8 or pos + block_size > end:
            break
        blocks += 1
        num_entries = (block_size - 8) // 2
        for i in range(num_entries):
            item = struct.unpack_from("<H", raw, pos + 8 + i * 2)[0]
            rtype = item >> 12
            rname = RELOC_TYPE_NAMES.get(rtype, f"TYPE_{rtype}")
            counts[rname] += 1
        if page_rva == 0 and block_size == 0:
            break
        pos += block_size

    total = sum(counts.values())
    active = total - counts.get("ABSOLUTE", 0)
    return {
        "present": True,
        "blocks": blocks,
        "total_entries": total,
        "active_entries": active,
        "by_type": dict(sorted(counts.items())),
    }


def _parse_coff_symbols(
    raw: bytes,
    ptr_symtab: int,
    num_symbols: int,
    sections: list[dict[str, Any]],
) -> dict[str, Any]:
    """Parst COFF-Symbole inkl. Stringtabelle und misst fuehrende `_`-Praefixe."""
    if ptr_symtab == 0 or num_symbols == 0:
        return {
            "present": False,
            "total_symbols": 0,
            "text_func_symbols": 0,
            "underscore_prefixed_funcs": 0,
            "underscore_ratio_pct": 0.0,
            "sample_text_funcs": [],
        }
    strtab_off = ptr_symtab + num_symbols * 18
    if strtab_off + 4 > len(raw):
        return {
            "present": False,
            "total_symbols": num_symbols,
            "text_func_symbols": 0,
            "underscore_prefixed_funcs": 0,
            "underscore_ratio_pct": 0.0,
            "sample_text_funcs": [],
        }
    strtab_size = struct.unpack_from("<I", raw, strtab_off)[0]
    strtab = raw[strtab_off : min(len(raw), strtab_off + strtab_size)]

    text_funcs: list[str] = []
    idx = 0
    while idx < num_symbols:
        off = ptr_symtab + idx * 18
        if off + 18 > len(raw):
            break
        name_bytes = raw[off : off + 8]
        _value, sec_num, sym_type, storage_class, num_aux = struct.unpack_from("<IhHBB", raw, off + 8)
        if name_bytes[:4] == b"\x00\x00\x00\x00":
            str_off = struct.unpack_from("<I", name_bytes, 4)[0]
            end = strtab.find(b"\x00", str_off)
            if end == -1:
                end = len(strtab)
            name = strtab[str_off:end].decode("ascii", errors="replace")
        else:
            name = name_bytes.split(b"\x00", 1)[0].decode("ascii", errors="replace")

        if 1 <= sec_num <= len(sections) and sections[sec_num - 1]["name"] == ".text":
            if sym_type == 0x20 and storage_class in (2, 3) and name:
                text_funcs.append(name)
        idx += 1 + num_aux

    prefixed = sum(1 for n in text_funcs if n.startswith("_"))
    ratio = round((prefixed / len(text_funcs)) * 100.0, 2) if text_funcs else 0.0
    return {
        "present": True,
        "total_symbols": num_symbols,
        "text_func_symbols": len(text_funcs),
        "underscore_prefixed_funcs": prefixed,
        "underscore_ratio_pct": ratio,
        "sample_text_funcs": sorted(text_funcs)[:10],
    }


def parse_pe_stdlib(path: Path) -> dict[str, Any]:
    """Parst eine PE32- oder PE32+-Datei rein mit Python-3-Stdlib."""
    raw = path.read_bytes()
    if len(raw) < 0x40 or raw[:2] != b"MZ":
        raise ValueError(f"Keine gueltige MZ/PE-Datei: {path}")
    pe_off = struct.unpack_from("<I", raw, 0x3C)[0]
    if pe_off + 24 > len(raw) or raw[pe_off : pe_off + 4] != b"PE\x00\x00":
        raise ValueError(f"Ungueltige PE-Signatur: {path}")

    coff_off = pe_off + 4
    machine, num_sections, timestamp, ptr_symtab, num_symbols, size_opt_hdr, characteristics = struct.unpack_from(
        "<HHIIIHH", raw, coff_off
    )
    opt_off = coff_off + 20
    if opt_off + size_opt_hdr > len(raw) or size_opt_hdr < 96:
        raise ValueError(f"Unvollstaendiger OptionalHeader: {path}")

    magic = struct.unpack_from("<H", raw, opt_off)[0]
    if magic == 0x010B:
        is_pe32_plus = False
        format_name = "PE32"
        fixed_opt_size = 96
    elif magic == 0x020B:
        is_pe32_plus = True
        format_name = "PE32+"
        fixed_opt_size = 112
    else:
        raise ValueError(f"Unbekanntes OptionalHeader Magic {hex(magic)}: {path}")

    major_linker, minor_linker, size_code, size_init, size_uninit, entry_point, base_code = struct.unpack_from(
        "<BBIIIII", raw, opt_off + 2
    )

    if is_pe32_plus:
        base_of_data: Optional[int] = None
        image_base = struct.unpack_from("<Q", raw, opt_off + 24)[0]
        image_base_size = 8
        stack_field_size = 8
        sec_align, file_align = struct.unpack_from("<II", raw, opt_off + 32)
        size_of_image, size_of_headers, checksum_stored, subsystem, dll_chars = struct.unpack_from(
            "<IIIHH", raw, opt_off + 56
        )
        stack_reserve, stack_commit, heap_reserve, heap_commit = struct.unpack_from("<QQQQ", raw, opt_off + 72)
        loader_flags, num_rva_and_sizes = struct.unpack_from("<II", raw, opt_off + 104)
        dd_off = opt_off + 112
    else:
        base_of_data = struct.unpack_from("<I", raw, opt_off + 24)[0]
        image_base = struct.unpack_from("<I", raw, opt_off + 28)[0]
        image_base_size = 4
        stack_field_size = 4
        sec_align, file_align = struct.unpack_from("<II", raw, opt_off + 32)
        size_of_image, size_of_headers, checksum_stored, subsystem, dll_chars = struct.unpack_from(
            "<IIIHH", raw, opt_off + 56
        )
        stack_reserve, stack_commit, heap_reserve, heap_commit = struct.unpack_from("<IIII", raw, opt_off + 72)
        loader_flags, num_rva_and_sizes = struct.unpack_from("<II", raw, opt_off + 88)
        dd_off = opt_off + 96

    checksum_offset = opt_off + 64
    checksum_computed = compute_pe_checksum(raw, checksum_offset)

    sec_table_off = opt_off + size_opt_hdr
    sections: list[dict[str, Any]] = []
    for i in range(num_sections):
        soff = sec_table_off + i * 40
        if soff + 40 > len(raw):
            raise ValueError(f"Abgeschnittener Section-Header #{i}: {path}")
        raw_name = raw[soff : soff + 8].split(b"\x00", 1)[0].decode("ascii", errors="replace")
        vsize, va, rsize, rptr, _ptr_rel, _ptr_ln, _n_rel, _n_ln, schars = struct.unpack_from("<IIIIIIHHI", raw, soff + 8)
        sec_bytes = raw[rptr : min(len(raw), rptr + rsize)] if rsize and rptr < len(raw) else b""
        sections.append(
            {
                "name": raw_name,
                "virtual_address": va,
                "virtual_size": vsize,
                "size_of_raw_data": rsize,
                "pointer_to_raw_data": rptr,
                "characteristics": schars,
                "characteristics_hex": hex(schars),
                "entropy": shannon_entropy(sec_bytes),
            }
        )

    data_dirs: list[dict[str, Any]] = []
    count_dd = min(num_rva_and_sizes, 16)
    for i in range(count_dd):
        doff = dd_off + i * 8
        if doff + 8 > len(raw):
            break
        drva, dsize = struct.unpack_from("<II", raw, doff)
        data_dirs.append(
            {
                "index": i,
                "name": DATA_DIR_NAMES[i] if i < len(DATA_DIR_NAMES) else f"DIR_{i}",
                "rva": drva,
                "size": dsize,
                "section": _rva_to_section_name(drva, sections) if drva else None,
            }
        )

    dd_by_name = {d["name"]: d for d in data_dirs}
    exports = _parse_exports(raw, dd_by_name.get("EXPORT", {"rva": 0, "size": 0}), sections, size_of_headers)
    imports = _parse_imports(
        raw,
        dd_by_name.get("IMPORT", {"rva": 0, "size": 0}),
        sections,
        size_of_headers,
        is_pe32_plus=is_pe32_plus,
    )
    relocs = _parse_relocs(raw, dd_by_name.get("BASERELOC", {"rva": 0, "size": 0}), sections, size_of_headers)
    coff_syms = _parse_coff_symbols(raw, ptr_symtab, num_symbols, sections)

    text_sec = next((s for s in sections if s["name"] == ".text"), None)
    pdata_dir = dd_by_name.get("EXCEPTION", {"rva": 0, "size": 0})
    has_pdata = bool(pdata_dir["rva"] and pdata_dir["size"]) or any(s["name"] == ".pdata" for s in sections)

    rel_display = str(path.resolve().relative_to(ROOT_DIR)) if path.resolve().is_relative_to(ROOT_DIR) else str(path)
    return {
        "file": path.name,
        "path": rel_display,
        "size_bytes": len(raw),
        "sha256_12": hashlib.sha256(raw).hexdigest()[:12],
        "format": format_name,
        "is_pe32_plus": is_pe32_plus,
        "coff": {
            "machine": machine,
            "machine_hex": hex(machine),
            "machine_name": MACHINE_NAMES.get(machine, f"UNKNOWN_{hex(machine)}"),
            "number_of_sections": num_sections,
            "timestamp": timestamp,
            "pointer_to_symbol_table": ptr_symtab,
            "number_of_symbols": num_symbols,
            "size_of_optional_header": size_opt_hdr,
            "characteristics": characteristics,
            "characteristics_hex": hex(characteristics),
        },
        "optional_header": {
            "magic": magic,
            "magic_hex": hex(magic),
            "fixed_size_bytes": fixed_opt_size,
            "linker_version": f"{major_linker}.{minor_linker}",
            "size_of_code": size_code,
            "size_of_initialized_data": size_init,
            "size_of_uninitialized_data": size_uninit,
            "address_of_entry_point": entry_point,
            "entry_point_hex": hex(entry_point),
            "base_of_code": base_code,
            "base_of_code_hex": hex(base_code),
            "base_of_data": base_of_data,
            "base_of_data_hex": hex(base_of_data) if base_of_data is not None else None,
            "image_base": image_base,
            "image_base_hex": hex(image_base),
            "image_base_field_bytes": image_base_size,
            "section_alignment": sec_align,
            "file_alignment": file_align,
            "size_of_image": size_of_image,
            "size_of_headers": size_of_headers,
            "checksum_stored": checksum_stored,
            "checksum_stored_hex": f"0x{checksum_stored:08x}",
            "checksum_computed": checksum_computed,
            "checksum_computed_hex": f"0x{checksum_computed:08x}",
            "checksum_valid": checksum_stored == checksum_computed,
            "subsystem": subsystem,
            "dll_characteristics": dll_chars,
            "dll_characteristics_hex": hex(dll_chars),
            "stack_heap_field_bytes": stack_field_size,
            "size_of_stack_reserve": stack_reserve,
            "size_of_stack_commit": stack_commit,
            "size_of_heap_reserve": heap_reserve,
            "size_of_heap_commit": heap_commit,
            "loader_flags": loader_flags,
            "number_of_rva_and_sizes": num_rva_and_sizes,
        },
        "data_directories": data_dirs,
        "has_pdata": has_pdata,
        "sections": sections,
        "text_section": text_sec,
        "exports": exports,
        "imports": imports,
        "relocations": relocs,
        "coff_symbols": coff_syms,
    }


def _crosscheck_with_pefile(path: Path, stdlib: dict[str, Any]) -> dict[str, Any]:
    """Kreuzvalidiert einen Stdlib-Parse-Bericht gegen `pefile`."""
    if not PEFILE_AVAILABLE:
        return {"status": "unavailable"}
    raw = path.read_bytes()
    pe = pefile.PE(data=raw)
    try:
        opt = pe.OPTIONAL_HEADER
        pe_reloc_counts: Counter[str] = Counter()
        for blk in getattr(pe, "DIRECTORY_ENTRY_BASERELOC", []):
            for ent in blk.entries:
                rname = RELOC_TYPE_NAMES.get(ent.type, f"TYPE_{ent.type}")
                pe_reloc_counts[rname] += 1
        pe_imp_dlls = len(getattr(pe, "DIRECTORY_ENTRY_IMPORT", []))
        pe_imp_syms = sum(len(d.imports) for d in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []))
        pe_exp_cnt = len(getattr(pe, "DIRECTORY_ENTRY_EXPORT", None).symbols) if hasattr(pe, "DIRECTORY_ENTRY_EXPORT") else 0
        pe_imphash = pe.get_imphash()
        pe_has_pdata = bool(opt.DATA_DIRECTORY[3].VirtualAddress and opt.DATA_DIRECTORY[3].Size)
        pe_checksum_calc = pe.generate_checksum()

        checks = {
            "magic": opt.Magic == stdlib["optional_header"]["magic"],
            "machine": pe.FILE_HEADER.Machine == stdlib["coff"]["machine"],
            "size_of_optional_header": pe.FILE_HEADER.SizeOfOptionalHeader == stdlib["coff"]["size_of_optional_header"],
            "image_base": opt.ImageBase == stdlib["optional_header"]["image_base"],
            "entry_point": opt.AddressOfEntryPoint == stdlib["optional_header"]["address_of_entry_point"],
            "base_of_data": getattr(opt, "BaseOfData", None) == stdlib["optional_header"]["base_of_data"],
            "stack_reserve": opt.SizeOfStackReserve == stdlib["optional_header"]["size_of_stack_reserve"],
            "checksum_stored": opt.CheckSum == stdlib["optional_header"]["checksum_stored"],
            "checksum_computed": pe_checksum_calc == stdlib["optional_header"]["checksum_computed"],
            "sections_count": len(pe.sections) == len(stdlib["sections"]),
            "has_pdata": pe_has_pdata == stdlib["has_pdata"],
            "exports_count": pe_exp_cnt == stdlib["exports"]["count"],
            "import_dlls": pe_imp_dlls == stdlib["imports"]["dll_count"],
            "import_syms": pe_imp_syms == stdlib["imports"]["total_imports"],
            "imphash": pe_imphash == stdlib["imports"]["imphash_md5"],
            "relocs_by_type": dict(sorted(pe_reloc_counts.items())) == stdlib["relocations"]["by_type"],
        }
        return {
            "status": "ok",
            "version": PEFILE_VERSION,
            "all_match": all(checks.values()),
            "checks": checks,
            "pefile_imphash": pe_imphash,
            "pefile_checksum_computed": f"0x{pe_checksum_calc:08x}",
            "pefile_relocs_by_type": dict(sorted(pe_reloc_counts.items())),
        }
    finally:
        pe.close()


def _crosscheck_with_lief(path: Path, stdlib: dict[str, Any]) -> dict[str, Any]:
    """Kreuzvalidiert einen Stdlib-Parse-Bericht gegen `LIEF`."""
    if not LIEF_AVAILABLE:
        return {"status": "unavailable"}
    binary = lief.PE.parse(str(path))
    if binary is None:
        return {"status": "error", "error": "lief.PE.parse returned None"}

    opt = binary.optional_header
    hdr = binary.header
    lief_reloc_counts: Counter[str] = Counter()
    for blk in binary.relocations:
        for ent in blk.entries:
            rtype = int(ent.type)
            lief_reloc_counts[RELOC_TYPE_NAMES.get(rtype, f"TYPE_{rtype}")] += 1

    lief_imp_dlls = len(binary.imports)
    lief_imp_syms = sum(len(imp.entries) for imp in binary.imports)
    lief_exp_cnt = len(binary.get_export().entries) if binary.has_exports else 0
    lief_magic = 0x020B if opt.magic == lief.PE.PE_TYPE.PE32_PLUS else 0x010B
    lief_machine = int(hdr.machine)
    lief_base_of_data = getattr(opt, "baseof_data", None) if lief_magic == 0x010B else None

    checks = {
        "magic": lief_magic == stdlib["optional_header"]["magic"],
        "machine": lief_machine == stdlib["coff"]["machine"],
        "size_of_optional_header": hdr.sizeof_optional_header == stdlib["coff"]["size_of_optional_header"],
        "image_base": opt.imagebase == stdlib["optional_header"]["image_base"],
        "entry_point": opt.addressof_entrypoint == stdlib["optional_header"]["address_of_entry_point"],
        "base_of_data": lief_base_of_data == stdlib["optional_header"]["base_of_data"],
        "stack_reserve": opt.sizeof_stack_reserve == stdlib["optional_header"]["size_of_stack_reserve"],
        "checksum_stored": opt.checksum == stdlib["optional_header"]["checksum_stored"],
        "sections_count": len(binary.sections) == len(stdlib["sections"]),
        "exports_count": lief_exp_cnt == stdlib["exports"]["count"],
        "import_dlls": lief_imp_dlls == stdlib["imports"]["dll_count"],
        "import_syms": lief_imp_syms == stdlib["imports"]["total_imports"],
        "relocs_by_type": dict(sorted(lief_reloc_counts.items())) == stdlib["relocations"]["by_type"],
    }
    return {
        "status": "ok",
        "version": LIEF_VERSION,
        "all_match": all(checks.values()),
        "checks": checks,
        "lief_relocs_by_type": dict(sorted(lief_reloc_counts.items())),
    }


def _run_pair_comparison(pe32_path: Path, pe64_path: Path, no_venv: bool) -> dict[str, Any]:
    """Analysiert und vergleicht ein PE32-/PE32+-DLL-Paar."""
    left = parse_pe_stdlib(pe32_path)
    right = parse_pe_stdlib(pe64_path)

    if no_venv:
        left["crosscheck"] = {"pefile": {"status": "skipped(--no-venv)"}, "lief": {"status": "skipped(--no-venv)"}}
        right["crosscheck"] = {"pefile": {"status": "skipped(--no-venv)"}, "lief": {"status": "skipped(--no-venv)"}}
    else:
        left["crosscheck"] = {
            "pefile": _crosscheck_with_pefile(pe32_path, left),
            "lief": _crosscheck_with_lief(pe32_path, left),
        }
        right["crosscheck"] = {
            "pefile": _crosscheck_with_pefile(pe64_path, right),
            "lief": _crosscheck_with_lief(pe64_path, right),
        }

    left_imp_names = {d["name"].lower() for d in left["imports"]["dlls"]}
    right_imp_names = {d["name"].lower() for d in right["imports"]["dlls"]}
    left_exp_names = {e["name"] for e in left["exports"]["names"]}
    right_exp_names = {e["name"] for e in right["exports"]["names"]}

    lt = left["text_section"] or {"virtual_size": 0, "size_of_raw_data": 0, "entropy": 0.0}
    rt = right["text_section"] or {"virtual_size": 0, "size_of_raw_data": 0, "entropy": 0.0}

    return {
        "pair_label": f"{left['file']} vs {right['file']}",
        "pe32": left,
        "pe64": right,
        "diff": {
            "optional_header_fixed_bytes": [
                left["optional_header"]["fixed_size_bytes"],
                right["optional_header"]["fixed_size_bytes"],
            ],
            "size_of_optional_header": [
                left["coff"]["size_of_optional_header"],
                right["coff"]["size_of_optional_header"],
            ],
            "base_of_data_pe32_only": left["optional_header"]["base_of_data_hex"],
            "image_base_field_bytes": [
                left["optional_header"]["image_base_field_bytes"],
                right["optional_header"]["image_base_field_bytes"],
            ],
            "stack_heap_field_bytes": [
                left["optional_header"]["stack_heap_field_bytes"],
                right["optional_header"]["stack_heap_field_bytes"],
            ],
            "iat_thunk_bytes": [left["imports"]["thunk_size"], right["imports"]["thunk_size"]],
            "ordinal_flags": [left["imports"]["ordinal_flag_hex"], right["imports"]["ordinal_flag_hex"]],
            "has_pdata": [left["has_pdata"], right["has_pdata"]],
            "reloc_highlow_vs_dir64": {
                "pe32_highlow": left["relocations"]["by_type"].get("HIGHLOW", 0),
                "pe32_dir64": left["relocations"]["by_type"].get("DIR64", 0),
                "pe64_highlow": right["relocations"]["by_type"].get("HIGHLOW", 0),
                "pe64_dir64": right["relocations"]["by_type"].get("DIR64", 0),
            },
            "exports_identical": left_exp_names == right_exp_names,
            "exports_only_pe32": sorted(left_exp_names - right_exp_names),
            "exports_only_pe64": sorted(right_exp_names - left_exp_names),
            "imports_only_pe32": sorted(left_imp_names - right_imp_names),
            "imports_only_pe64": sorted(right_imp_names - left_imp_names),
            "text_virtual_size": [lt["virtual_size"], rt["virtual_size"]],
            "text_raw_size": [lt["size_of_raw_data"], rt["size_of_raw_data"]],
            "text_entropy": [lt["entropy"], rt["entropy"]],
            "underscore_ratio_pct": [
                left["coff_symbols"]["underscore_ratio_pct"],
                right["coff_symbols"]["underscore_ratio_pct"],
            ],
        },
    }


def analyze_pairs(pairs: list[tuple[Path, Path]], no_venv: bool = False) -> dict[str, Any]:
    """Fuehrt die Dual-Format-Analyse ueber alle angegebenen DLL-Paare aus."""
    results = [_run_pair_comparison(p32, p64, no_venv=no_venv) for p32, p64 in pairs]
    crosscheck_ok = True
    crosscheck_mode = "skipped(--no-venv)" if no_venv else "stdlib-only"
    if not no_venv and (PEFILE_AVAILABLE or LIEF_AVAILABLE):
        parts: list[str] = []
        if PEFILE_AVAILABLE:
            parts.append(f"pefile={PEFILE_VERSION}")
        if LIEF_AVAILABLE:
            parts.append(f"lief={LIEF_VERSION}")
        crosscheck_mode = ", ".join(parts)
        for item in results:
            for side in ("pe32", "pe64"):
                for lib in ("pefile", "lief"):
                    cc = item[side]["crosscheck"][lib]
                    if cc["status"] == "ok" and not cc["all_match"]:
                        crosscheck_ok = False
                    elif cc["status"] == "error":
                        crosscheck_ok = False
    return {
        "pair_count": len(results),
        "crosscheck_mode": crosscheck_mode,
        "crosscheck_ok": crosscheck_ok,
        "pairs": results,
    }


def format_summary(report: dict[str, Any]) -> str:
    """Formatiert eine kompakte Text-Zusammenfassung fuer die CLI."""
    lines = [
        f"=== PE32 vs. PE32+ Dual-Format Analyzer ({report['pair_count']} Paare) ===",
        f"  crosscheck={report['crosscheck_mode']} all_ok={report['crosscheck_ok']}",
    ]
    for item in report["pairs"]:
        p32 = item["pe32"]
        p64 = item["pe64"]
        diff = item["diff"]
        t32 = p32["text_section"] or {"virtual_size": 0, "entropy": 0.0}
        t64 = p64["text_section"] or {"virtual_size": 0, "entropy": 0.0}
        lines.append(f"\n[{item['pair_label']}]")
        lines.append(
            f"  Format/Machine : {p32['format']} ({p32['coff']['machine_hex']}) vs. "
            f"{p64['format']} ({p64['coff']['machine_hex']})"
        )
        lines.append(
            f"  OptHeader      : fixed {p32['optional_header']['fixed_size_bytes']} B / total "
            f"{p32['coff']['size_of_optional_header']} B vs. fixed "
            f"{p64['optional_header']['fixed_size_bytes']} B / total "
            f"{p64['coff']['size_of_optional_header']} B"
        )
        lines.append(
            f"  BaseOfData     : {p32['optional_header']['base_of_data_hex']} vs. None (entfaellt in PE32+)"
        )
        lines.append(
            f"  ImageBase      : {p32['optional_header']['image_base_hex']} "
            f"({p32['optional_header']['image_base_field_bytes']} B) vs. "
            f"{p64['optional_header']['image_base_hex']} "
            f"({p64['optional_header']['image_base_field_bytes']} B)"
        )
        lines.append(
            f"  Stack/Heap Res : {hex(p32['optional_header']['size_of_stack_reserve'])} / "
            f"{hex(p32['optional_header']['size_of_heap_reserve'])} "
            f"({p32['optional_header']['stack_heap_field_bytes']} B) vs. "
            f"{hex(p64['optional_header']['size_of_stack_reserve'])} / "
            f"{hex(p64['optional_header']['size_of_heap_reserve'])} "
            f"({p64['optional_header']['stack_heap_field_bytes']} B)"
        )
        lines.append(
            f"  .pdata (Dir 3) : {p32['has_pdata']} vs. {p64['has_pdata']} | "
            f"Relocs: HIGHLOW={diff['reloc_highlow_vs_dir64']['pe32_highlow']} vs. "
            f"DIR64={diff['reloc_highlow_vs_dir64']['pe64_dir64']}"
        )
        lines.append(
            f"  IAT / Ordinal  : {p32['imports']['thunk_size']} B ({p32['imports']['ordinal_flag_hex']}) vs. "
            f"{p64['imports']['thunk_size']} B ({p64['imports']['ordinal_flag_hex']})"
        )
        lines.append(
            f"  CheckSum       : {p32['optional_header']['checksum_stored_hex']} "
            f"(ok={p32['optional_header']['checksum_valid']}) vs. "
            f"{p64['optional_header']['checksum_stored_hex']} "
            f"(ok={p64['optional_header']['checksum_valid']})"
        )
        lines.append(
            f"  Imphash        : {p32['imports']['imphash_md5']} vs. {p64['imports']['imphash_md5']}"
        )
        lines.append(
            f"  Exports        : {p32['exports']['count']} vs. {p64['exports']['count']} "
            f"(identisch={diff['exports_identical']})"
        )
        lines.append(
            f"  Imports-Delta  : only_pe32={diff['imports_only_pe32']} only_pe64={diff['imports_only_pe64']}"
        )
        lines.append(
            f"  COFF _-Prefix  : {p32['coff_symbols']['underscore_prefixed_funcs']}/"
            f"{p32['coff_symbols']['text_func_symbols']} "
            f"({p32['coff_symbols']['underscore_ratio_pct']}%) vs. "
            f"{p64['coff_symbols']['underscore_prefixed_funcs']}/"
            f"{p64['coff_symbols']['text_func_symbols']} "
            f"({p64['coff_symbols']['underscore_ratio_pct']}%)"
        )
        lines.append(
            f"  .text VSize/H  : {t32['virtual_size']} B / H={t32['entropy']} vs. "
            f"{t64['virtual_size']} B / H={t64['entropy']}"
        )
        for side, obj in (("PE32", p32), ("PE32+", p64)):
            pef = obj["crosscheck"]["pefile"]
            lif = obj["crosscheck"]["lief"]
            lines.append(
                f"  CrossCheck {side:5s}: pefile={pef['status']}"
                f"{'(match=' + str(pef['all_match']) + ')' if pef['status'] == 'ok' else ''} | "
                f"lief={lif['status']}"
                f"{'(match=' + str(lif['all_match']) + ')' if lif['status'] == 'ok' else ''}"
            )
    return "\n".join(lines)


def _resolve_pair_arg(pair_spec: str) -> tuple[Path, Path]:
    """Loest ein `PE32:PE64`-CLI-Argument in zwei absolute Dateipfade auf."""
    parts = pair_spec.split(":", 1)
    if len(parts) != 2 or not parts[0] or not parts[1]:
        raise ValueError(f"Ungueltiges --pair Format (erwartet PE32:PE64): {pair_spec}")
    resolved: list[Path] = []
    for raw_p in parts:
        cand = Path(raw_p)
        if not cand.is_absolute():
            cand = ROOT_DIR / cand
        if not cand.is_file():
            raise FileNotFoundError(f"DLL nicht gefunden: {raw_p}")
        resolved.append(cand.resolve())
    return (resolved[0], resolved[1])


def _maybe_delegate_to_venv(argv: list[str], no_venv: bool) -> Optional[int]:
    """Delegiert optional an `.venv/bin/python -B`, wenn `pefile`/`LIEF` fehlen."""
    if no_venv or os.environ.get("PE32_ANALYZER_NO_REEXEC") == "1":
        return None
    if PEFILE_AVAILABLE and LIEF_AVAILABLE:
        return None
    if not VENV_PYTHON.is_file():
        return None
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PE32_ANALYZER_NO_REEXEC"] = "1"
    proc = subprocess.run([str(VENV_PYTHON), "-B", str(Path(__file__).resolve()), *argv], env=env, check=False)
    return proc.returncode


def main(argv: Optional[list[str]] = None) -> int:
    """CLI-Einstiegspunkt fuer `--pair`, `--summary`, `--json` und `--no-venv`."""
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    parser = argparse.ArgumentParser(description="Dual-Format PE32 vs. PE32+ Statik-Analyzer")
    parser.add_argument(
        "--pair",
        action="append",
        dest="pairs",
        help="DLL-Paar als PE32_PATH:PE64_PATH (mehrfach angebbar; Standard: beide W33-Paare)",
    )
    parser.add_argument("--summary", action="store_true", help="Kompakte Text-Zusammenfassung ausgeben")
    parser.add_argument("--json", action="store_true", help="Vollstaendigen JSON-Bericht ausgeben")
    parser.add_argument("--no-venv", action="store_true", help="Kein `.venv/` fuer `pefile`/`LIEF` nutzen")
    args = parser.parse_args(raw_argv)

    rc = _maybe_delegate_to_venv(raw_argv, no_venv=args.no_venv)
    if rc is not None:
        return rc

    if args.pairs:
        pairs = [_resolve_pair_arg(spec) for spec in args.pairs]
    else:
        pairs = []
        for p32_rel, p64_rel in DEFAULT_PAIRS:
            p32 = ROOT_DIR / p32_rel
            p64 = ROOT_DIR / p64_rel
            if not p32.is_file() or not p64.is_file():
                raise FileNotFoundError(f"Standard-Paar fehlt: {p32_rel} / {p64_rel}")
            pairs.append((p32, p64))

    report = analyze_pairs(pairs, no_venv=args.no_venv)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(format_summary(report))
    return 0 if report["crosscheck_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
