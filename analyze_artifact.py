#!/usr/bin/env python3
"""Rein statischer PE32+- und ELF64-Artefakt-Analysator (nur Python-Standardbibliothek).

Fuehrt KEINE untersuchten Binaries aus und disassembliert keinen Code.
Liest ausschliesslich Header, Sections/Segmente, DataDirectories/.dynamic,
Exports/Imports, Entropie/zlib-9/Null-Anteil sowie bekannte sys_ops.c-Strings.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import struct
import sys
import zlib
from collections import Counter
from pathlib import Path
from typing import Any

FN_NAMES = [
    "fn01_fetch_and_store_hwid",
    "fn02_hash_hwid_param",
    "fn03_fetch_disk_into_struct",
    "fn04_mix_disk_params",
    "fn05_derive_hwid_key_inplace",
    "fn06_fetch_system_score",
    "fn07_fold_hwid_and_disk",
    "fn08_fetch_and_scramble_hostinfo",
    "fn09_fetch_cpu_ram_fingerprint",
    "fn10_update_session_state",
]

SYS_OPS_STRINGS = [
    "MachineGuid",
    "SOFTWARE\\Microsoft\\Cryptography",
    "ProcessorNameString",
    "CurrentBuild",
    "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
    "HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0",
    "C:\\",
    "fallback-win-0000",
    "/etc/machine-id",
    "/var/lib/dbus/machine-id",
    "/sys/block",
    "/proc/cpuinfo",
    "0123456789ABCDEF",
    *FN_NAMES,
]

PE_MACHINES = {
    0x014C: "x86",
    0x8664: "x86_64",
    0xAA64: "arm64",
}

PE_DD_NAMES = [
    "Export", "Import", "Resource", "Exception", "Security", "BaseReloc",
    "Debug", "Architecture", "GlobalPtr", "TLS", "LoadConfig", "BoundImport",
    "IAT", "DelayImport", "CLR", "Reserved",
]

ELF_MACHINES = {
    3: "x86",
    62: "x86_64",
    183: "arm64",
}

ELF_TYPES = {
    1: "ET_REL",
    2: "ET_EXEC",
    3: "ET_DYN",
    4: "ET_CORE",
}

PE_COFF_FLAGS: list[tuple[int, str]] = [
    (0x0001, "RELOCS_STRIPPED"),
    (0x0002, "EXECUTABLE_IMAGE"),
    (0x0004, "LINE_NUMS_STRIPPED"),
    (0x0008, "LOCAL_SYMS_STRIPPED"),
    (0x0020, "LARGE_ADDRESS_AWARE"),
    (0x0200, "DEBUG_STRIPPED"),
    (0x2000, "DLL"),
]

PE_DLL_FLAGS: list[tuple[int, str]] = [
    (0x0020, "HIGH_ENTROPY_VA"),
    (0x0040, "DYNAMIC_BASE/ASLR"),
    (0x0080, "FORCE_INTEGRITY"),
    (0x0100, "NX_COMPAT/DEP"),
    (0x0200, "NO_ISOLATION"),
    (0x0400, "NO_SEH"),
    (0x0800, "NO_BIND"),
    (0x1000, "APPCONTAINER"),
    (0x4000, "GUARD_CF/CFG"),
    (0x8000, "TERMINAL_SERVER_AWARE"),
]

DT_NAMES = {
    1: "DT_NEEDED",
    2: "DT_PLTRELSZ",
    4: "DT_HASH",
    5: "DT_STRTAB",
    6: "DT_SYMTAB",
    7: "DT_RELA",
    8: "DT_RELASZ",
    10: "DT_STRSZ",
    11: "DT_SYMENT",
    12: "DT_INIT",
    13: "DT_FINI",
    14: "DT_SONAME",
    15: "DT_RPATH",
    20: "DT_PLTREL",
    22: "DT_TEXTREL",
    23: "DT_JMPREL",
    25: "DT_INIT_ARRAY",
    26: "DT_FINI_ARRAY",
    27: "DT_INIT_ARRAYSZ",
    28: "DT_FINI_ARRAYSZ",
    29: "DT_RUNPATH",
    30: "DT_FLAGS",
    0x6FFFFEF5: "DT_GNU_HASH",
    0x6FFFFFF0: "DT_VERSYM",
    0x6FFFFFF9: "DT_RELACOUNT",
    0x6FFFFFFE: "DT_VERNEED",
    0x6FFFFFFF: "DT_VERNEEDNUM",
    0x6FFFFFFB: "DT_FLAGS_1",
}


def decode_bitflags(val: int, table: list[tuple[int, str]]) -> list[str]:
    return [name for bit, name in table if val & bit]


class ArtifactError(ValueError):
    """Fehler bei Format- oder Header-Validierung."""


def byte_stats(blob: bytes) -> dict[str, Any]:
    n = len(blob)
    if n == 0:
        return {"entropy": 0.0, "zlib9_ratio": 0.0, "null_pct": 0.0}
    counts = Counter(blob)
    ent = 0.0
    for c in counts.values():
        p = c / n
        ent -= p * math.log2(p)
    comp_len = len(zlib.compress(blob, level=9))
    return {
        "entropy": round(ent, 4),
        "zlib9_ratio": round(comp_len / n, 4),
        "null_pct": round(100.0 * counts.get(0, 0) / n, 2),
    }


def pe_flags_str(chars: int) -> str:
    flags = []
    if chars & 0x40000000:
        flags.append("R")
    if chars & 0x80000000:
        flags.append("W")
    if chars & 0x20000000:
        flags.append("X")
    if chars & 0x08000000:
        flags.append("NP")
    if chars & 0x02000000:
        flags.append("DISC")
    return "".join(flags) or "-"


def elf_flags_str(flags: int) -> str:
    return (
        ("R" if flags & 4 else "-")
        + ("W" if flags & 2 else "-")
        + ("X" if flags & 1 else "-")
    )


def pe_checksum(data: bytes, checksum_offset: int) -> int:
    total = 0
    length = len(data)
    limit = length & ~1
    for off in range(0, limit, 2):
        if off == checksum_offset or off == checksum_offset + 2:
            continue
        word = struct.unpack_from("<H", data, off)[0]
        total += word
        total = (total & 0xFFFF) + (total >> 16)
    if length & 1:
        total += data[-1]
        total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    return (total + length) & 0xFFFFFFFF


def read_cstr(data: bytes, offset: int | None, limit: int = 512) -> str:
    if offset is None or offset < 0 or offset >= len(data):
        return ""
    end = data.find(b"\x00", offset, min(len(data), offset + limit))
    if end == -1:
        end = min(len(data), offset + limit)
    return data[offset:end].decode("ascii", errors="replace")


def find_all_offsets(data: bytes, needle: bytes) -> list[int]:
    offs: list[int] = []
    pos = 0
    while True:
        idx = data.find(needle, pos)
        if idx == -1:
            break
        offs.append(idx)
        pos = idx + 1
    return offs


def scan_strings(data: bytes) -> list[dict[str, Any]]:
    hits = []
    for s in SYS_OPS_STRINGS:
        ascii_offs = find_all_offsets(data, s.encode("ascii"))
        utf16_offs = find_all_offsets(data, s.encode("utf-16le"))
        hits.append({
            "string": s,
            "ascii_count": len(ascii_offs),
            "utf16le_count": len(utf16_offs),
            "ascii_offsets": [hex(o) for o in ascii_offs[:5]],
        })
    return hits


def parse_pe32plus(path: Path, data: bytes) -> dict[str, Any]:
    if len(data) < 0x40:
        raise ArtifactError("Datei zu kurz fuer DOS-Header.")
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off + 24 > len(data) or data[pe_off:pe_off + 4] != b"PE\x00\x00":
        raise ArtifactError("Ungueltige PE-Signatur.")

    coff_off = pe_off + 4
    machine, nsec, timestamp, sym_ptr, num_syms, opt_sz, coff_chars = struct.unpack_from(
        "<HHIIIHH", data, coff_off
    )
    opt_off = coff_off + 20
    if opt_off + opt_sz > len(data) or opt_sz < 112:
        raise ArtifactError("Unvollstaendiger PE-OptionalHeader.")
    magic = struct.unpack_from("<H", data, opt_off)[0]
    if magic != 0x20B:
        raise ArtifactError(f"Nur PE32+ (0x20b) unterstuetzt, gefunden: {hex(magic)}.")

    entry_rva = struct.unpack_from("<I", data, opt_off + 16)[0]
    image_base = struct.unpack_from("<Q", data, opt_off + 24)[0]
    size_of_image = struct.unpack_from("<I", data, opt_off + 56)[0]
    checksum_hdr = struct.unpack_from("<I", data, opt_off + 64)[0]
    checksum_calc = pe_checksum(data, opt_off + 64)
    dll_chars = struct.unpack_from("<H", data, opt_off + 70)[0]
    num_rva = struct.unpack_from("<I", data, opt_off + 108)[0]

    dd_off = opt_off + 112
    data_dirs: list[dict[str, Any]] = []
    dd_map: dict[str, tuple[int, int]] = {}
    for i in range(min(num_rva, 16)):
        if dd_off + (i + 1) * 8 > opt_off + opt_sz:
            break
        rva, sz = struct.unpack_from("<II", data, dd_off + i * 8)
        name = PE_DD_NAMES[i]
        dd_map[name] = (rva, sz)
        if rva or sz:
            data_dirs.append({"name": name, "rva": hex(rva), "size": sz})

    sec_off = opt_off + opt_sz
    if sec_off + nsec * 40 > len(data):
        raise ArtifactError("Section-Tabelle abgeschnitten.")

    strtab = sym_ptr + num_syms * 18 if sym_ptr and num_syms else 0
    sections: list[dict[str, Any]] = []
    for i in range(nsec):
        off = sec_off + i * 40
        raw_name = data[off:off + 8].split(b"\x00", 1)[0].decode("ascii", errors="replace")
        vsize, va, rsize, rptr, _, _, _, _, schars = struct.unpack_from("<IIIIIIHHI", data, off + 8)
        resolved = raw_name
        if raw_name.startswith("/") and strtab and raw_name[1:].isdigit():
            so = strtab + int(raw_name[1:])
            if so < len(data):
                resolved = read_cstr(data, so)
        truncated = False
        if rsize > 0:
            if rptr + rsize > len(data):
                truncated = True
                blob = data[rptr:] if rptr < len(data) else b""
            else:
                blob = data[rptr:rptr + rsize]
        else:
            blob = b""
        st = byte_stats(blob)
        sections.append({
            "name": raw_name,
            "resolved": resolved,
            "va": hex(va),
            "va_int": va,
            "vsize": vsize,
            "raw_size": rsize,
            "raw_ptr": hex(rptr),
            "chars": hex(schars),
            "flags": pe_flags_str(schars),
            "truncated": truncated,
            **st,
        })

    def sec_of(rva: int) -> str | None:
        for s in sections:
            span = max(s["vsize"], s["raw_size"])
            if s["va_int"] <= rva < s["va_int"] + span:
                return s["name"]
        return None

    def rva_to_off(rva: int) -> int | None:
        for s in sections:
            span = max(s["vsize"], s["raw_size"])
            if s["va_int"] <= rva < s["va_int"] + span:
                delta = rva - s["va_int"]
                rptr = int(s["raw_ptr"], 16)
                if delta < s["raw_size"] and rptr + delta < len(data):
                    return rptr + delta
                return None
        return None

    for dd in data_dirs:
        dd["section"] = sec_of(int(dd["rva"], 16))

    exports: dict[str, dict[str, Any]] = {}
    export_base = 0
    named_exports = 0
    ordinal_only_exports = 0
    exp_rva, exp_sz = dd_map.get("Export", (0, 0))
    if exp_rva and exp_sz:
        eo = rva_to_off(exp_rva)
        if eo is not None and eo + 40 <= len(data):
            _, _, _, _, base, n_funcs, n_names, af, an, ao = struct.unpack_from("<IIIIIIIIII", data, eo)
            export_base = base
            afo = rva_to_off(af)
            ano = rva_to_off(an) if (n_names > 0 and an != 0) else None
            aoo = rva_to_off(ao) if (n_names > 0 and ao != 0) else None
            ord_to_name: dict[int, str] = {}
            if n_names > 0 and ano is not None and aoo is not None:
                for i in range(n_names):
                    if ano + (i + 1) * 4 > len(data) or aoo + (i + 1) * 2 > len(data):
                        break
                    name_rva = struct.unpack_from("<I", data, ano + i * 4)[0]
                    ord_idx = struct.unpack_from("<H", data, aoo + i * 2)[0]
                    nm = read_cstr(data, rva_to_off(name_rva))
                    if nm:
                        ord_to_name[ord_idx] = nm
            if afo is not None:
                for ord_idx in range(n_funcs):
                    if afo + (ord_idx + 1) * 4 > len(data):
                        break
                    func_rva = struct.unpack_from("<I", data, afo + ord_idx * 4)[0]
                    if func_rva == 0:
                        continue
                    ordinal = base + ord_idx
                    if ord_idx in ord_to_name:
                        nm = ord_to_name[ord_idx]
                        exports[nm] = {"ordinal": ordinal, "rva": hex(func_rva), "section": sec_of(func_rva), "named": True}
                        named_exports += 1
                    else:
                        exports[f"ord#{ordinal}"] = {"ordinal": ordinal, "rva": hex(func_rva), "section": sec_of(func_rva), "named": False}
                        ordinal_only_exports += 1

    imports: list[dict[str, Any]] = []
    imp_rva, imp_sz = dd_map.get("Import", (0, 0))
    if imp_rva and imp_sz:
        io = rva_to_off(imp_rva)
        if io is not None:
            idx = 0
            while io + (idx + 1) * 20 <= len(data):
                oft, _, _, name_rva, ft = struct.unpack_from("<IIIII", data, io + idx * 20)
                if oft == 0 and name_rva == 0 and ft == 0:
                    break
                dll = read_cstr(data, rva_to_off(name_rva))
                thunk_rva = oft if oft != 0 else ft
                to = rva_to_off(thunk_rva)
                fcount = 0
                if to is not None:
                    while to + (fcount + 1) * 8 <= len(data):
                        val = struct.unpack_from("<Q", data, to + fcount * 8)[0]
                        if val == 0:
                            break
                        fcount += 1
                imports.append({"dll": dll, "count": fcount})
                idx += 1

    entry_loc = sec_of(entry_rva)
    # va_int nur intern benoetigt
    for s in sections:
        del s["va_int"]

    return {
        "file": str(path),
        "name": path.name,
        "format": "PE32+",
        "arch": PE_MACHINES.get(machine, f"0x{machine:x}"),
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "image_base": hex(image_base),
        "size_of_image": hex(size_of_image),
        "timestamp": hex(timestamp),
        "checksum": hex(checksum_hdr),
        "checksum_valid": checksum_hdr == checksum_calc,
        "coff_characteristics": hex(coff_chars),
        "coff_characteristics_flags": decode_bitflags(coff_chars, PE_COFF_FLAGS),
        "dll_characteristics": hex(dll_chars),
        "dll_characteristics_flags": decode_bitflags(dll_chars, PE_DLL_FLAGS),
        "num_symbols": num_syms,
        "entry_point": hex(entry_rva),
        "entry_location": entry_loc,
        "sections": sections,
        "data_directories": data_dirs,
        "export_base": export_base,
        "exports": exports,
        "total_exports": named_exports + ordinal_only_exports,
        "named_exports": named_exports,
        "ordinal_only_exports": ordinal_only_exports,
        "fn_exports_ok": sum(1 for fn in FN_NAMES if fn in exports),
        "imports": imports,
        "import_dll_count": len(imports),
        "import_func_count": sum(im["count"] for im in imports),
    }


def parse_elf64(path: Path, data: bytes) -> dict[str, Any]:
    if len(data) < 64:
        raise ArtifactError("Datei zu kurz fuer ELF64-Header.")
    ei_class, ei_data = data[4], data[5]
    if ei_class != 2 or ei_data != 1:
        raise ArtifactError(f"Nur ELF64 Little-Endian unterstuetzt (class={ei_class}, data={ei_data}).")

    e_type, e_machine, _, e_entry, e_phoff, e_shoff, _, _, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = (
        struct.unpack_from("<HHIQQQIHHHHHH", data, 16)
    )
    if e_phnum > 0 and e_phentsize < 56:
        raise ArtifactError(f"Ungueltiges ELF64 e_phentsize={e_phentsize} (erwartet >= 56).")
    if e_phoff + e_phnum * e_phentsize > len(data):
        raise ArtifactError("ELF-Program-Header-Tabelle abgeschnitten.")
    if e_shnum > 0 and e_shentsize < 64:
        raise ArtifactError(f"Ungueltiges ELF64 e_shentsize={e_shentsize} (erwartet >= 64).")
    if e_shnum > 0 and e_shoff + e_shnum * e_shentsize > len(data):
        raise ArtifactError("ELF-Section-Header-Tabelle abgeschnitten.")

    loads: list[dict[str, Any]] = []
    dyn_info: tuple[int, int] | None = None
    load_idx = 0
    for i in range(e_phnum):
        po = e_phoff + i * e_phentsize
        p_type, p_flags, p_offset, p_vaddr, _, p_filesz, p_memsz, _ = struct.unpack_from("<IIQQQQQQ", data, po)
        if p_type == 1:  # PT_LOAD
            truncated = False
            if p_filesz > 0:
                if p_offset + p_filesz > len(data):
                    truncated = True
                    blob = data[p_offset:] if p_offset < len(data) else b""
                else:
                    blob = data[p_offset:p_offset + p_filesz]
            else:
                blob = b""
            st = byte_stats(blob)
            loads.append({
                "name": f"LOAD[{load_idx}]",
                "va": hex(p_vaddr),
                "va_int": p_vaddr,
                "vsize": p_memsz,
                "raw_size": p_filesz,
                "raw_ptr": hex(p_offset),
                "flags": elf_flags_str(p_flags),
                "truncated": truncated,
                **st,
            })
            load_idx += 1
        elif p_type == 2:  # PT_DYNAMIC
            dyn_info = (p_offset, p_filesz)

    def load_of(vaddr: int) -> str | None:
        for seg in loads:
            if seg["va_int"] <= vaddr < seg["va_int"] + seg["vsize"]:
                return seg["name"]
        return None

    def vaddr_to_off(vaddr: int) -> int | None:
        for seg in loads:
            if seg["va_int"] <= vaddr < seg["va_int"] + seg["raw_size"]:
                off = int(seg["raw_ptr"], 16) + (vaddr - seg["va_int"])
                if off < len(data):
                    return off
        return None

    dynamic_entries: dict[str, Any] = {}
    needed: list[str] = []
    if dyn_info is not None:
        doff, dsz = dyn_info
        raw_dyn: list[tuple[int, int]] = []
        for pos in range(doff, min(len(data), doff + dsz), 16):
            if pos + 16 > len(data):
                break
            d_tag, d_val = struct.unpack_from("<qQ", data, pos)
            if d_tag == 0:
                break
            raw_dyn.append((d_tag, d_val))
        dyn_map = {}
        for t, v in raw_dyn:
            dyn_map.setdefault(t, []).append(v)
        strtab_off = vaddr_to_off(dyn_map[5][0]) if 5 in dyn_map else None
        for v in dyn_map.get(1, []):
            if strtab_off is not None:
                needed.append(read_cstr(data, strtab_off + v))
        for tag, key in DT_NAMES.items():
            if tag == 1 or tag not in dyn_map:
                continue
            val = dyn_map[tag][0]
            if tag in (14, 15, 29) and strtab_off is not None:
                dynamic_entries[key] = read_cstr(data, strtab_off + val)
            elif tag in (2, 8, 10, 11, 22, 27, 28, 30, 0x6FFFFFF9, 0x6FFFFFFB, 0x6FFFFFFF):
                dynamic_entries[key] = hex(val) if tag in (22, 30, 0x6FFFFFFB) else val
            else:
                dynamic_entries[key] = hex(val)
        dynamic_entries["DT_NEEDED"] = needed

        # .dynsym-Anzahl aus DT_HASH (nchain) oder DT_GNU_HASH ermitteln
        symtab_off = vaddr_to_off(dyn_map[6][0]) if 6 in dyn_map else None
        sym_count = 0
        if 4 in dyn_map:  # DT_HASH
            ho = vaddr_to_off(dyn_map[4][0])
            if ho is not None and ho + 8 <= len(data):
                _, nchain = struct.unpack_from("<II", data, ho)
                sym_count = nchain
        elif 0x6FFFFEF5 in dyn_map:  # DT_GNU_HASH
            go = vaddr_to_off(dyn_map[0x6FFFFEF5][0])
            if go is not None and go + 16 <= len(data):
                nbuckets, symoffset, bloom_sz, _ = struct.unpack_from("<IIII", data, go)
                b_off = go + 16 + bloom_sz * 8
                max_sym = 0
                if b_off + nbuckets * 4 <= len(data):
                    buckets = struct.unpack_from(f"<{nbuckets}I", data, b_off)
                    max_sym = max(buckets) if buckets else 0
                if max_sym >= symoffset:
                    idx = max_sym
                    chain_base = b_off + nbuckets * 4
                    while chain_base + (idx - symoffset + 1) * 4 <= len(data):
                        val = struct.unpack_from("<I", data, chain_base + (idx - symoffset) * 4)[0]
                        idx += 1
                        if val & 1:
                            break
                    sym_count = idx
                else:
                    sym_count = symoffset

        exports: dict[str, dict[str, Any]] = {}
        undef_count = 0
        if symtab_off is not None and strtab_off is not None and sym_count > 0:
            for i in range(sym_count):
                so = symtab_off + i * 24
                if so + 24 > len(data):
                    break
                st_name, st_info, _, st_shndx, st_value, _ = struct.unpack_from("<IBBHQQ", data, so)
                if i == 0:
                    continue
                nm = read_cstr(data, strtab_off + st_name)
                if st_shndx == 0:
                    undef_count += 1
                else:
                    bind = st_info >> 4
                    if bind in (1, 2) and nm:
                        exports[nm] = {"rva": hex(st_value), "section": load_of(st_value)}
    else:
        sym_count = 0
        undef_count = 0
        exports = {}

    entry_loc = load_of(e_entry)
    for seg in loads:
        del seg["va_int"]

    return {
        "file": str(path),
        "name": path.name,
        "format": "ELF64",
        "arch": ELF_MACHINES.get(e_machine, f"0x{e_machine:x}"),
        "e_type": ELF_TYPES.get(e_type, f"0x{e_type:x}"),
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "e_phnum": e_phnum,
        "e_shnum": e_shnum,
        "entry_point": hex(e_entry),
        "entry_location": entry_loc,
        "sections": loads,
        "dynamic": dynamic_entries,
        "dynsym_count": sym_count,
        "undef_sym_count": undef_count,
        "exports": exports,
        "total_exports": len(exports),
        "named_exports": len(exports),
        "ordinal_only_exports": 0,
        "fn_exports_ok": sum(1 for fn in FN_NAMES if fn in exports),
        "imports": [{"dll": n, "count": None} for n in needed],
        "import_dll_count": len(needed),
        "import_func_count": undef_count,
    }


def analyze_file(path: Path, include_strings: bool = False) -> dict[str, Any]:
    if not path.exists():
        raise ArtifactError(f"Datei nicht gefunden: {path}")
    if not path.is_file():
        raise ArtifactError(f"Kein regulaeres File: {path}")
    data = path.read_bytes()
    if data[:2] == b"MZ":
        info = parse_pe32plus(path, data)
    elif data[:4] == b"\x7fELF":
        info = parse_elf64(path, data)
    else:
        raise ArtifactError(f"Unbekanntes Format (weder PE/MZ noch ELF): {path}")
    if include_strings:
        info["strings"] = scan_strings(data)
    return info


def fmt_info_markdown(info: dict[str, Any]) -> str:
    lines: list[str] = []
    lines.append(f"### {info['name']}")
    lines.append("")
    lines.append("| Eigenschaft | Wert |")
    lines.append("|---|---|")
    lines.append(f"| Format / Architektur | {info['format']} / {info['arch']} |")
    lines.append(f"| Groesse | {info['size']} Bytes |")
    lines.append(f"| SHA-256 | `{info['sha256']}` |")
    if info["format"] == "PE32+":
        lines.append(f"| ImageBase / SizeOfImage | `{info['image_base']}` / `{info['size_of_image']}` |")
        coff_fl = ", ".join(info["coff_characteristics_flags"]) or "-"
        dll_fl = ", ".join(info["dll_characteristics_flags"]) or "-"
        lines.append(f"| CheckSum | `{info['checksum']}` ({'gueltig' if info['checksum_valid'] else 'ungueltig'}) |")
        lines.append(f"| COFF-Characteristics | `{info['coff_characteristics']}` ({coff_fl}) |")
        lines.append(f"| DllCharacteristics | `{info['dll_characteristics']}` ({dll_fl}) |")
        lines.append(f"| COFF-Symbole | {info['num_symbols']} |")
    else:
        lines.append(f"| e_type | {info['e_type']} |")
        lines.append(f"| Program / Section Headers | {info['e_phnum']} / {info['e_shnum']} |")
    lines.append(f"| EntryPoint | `{info['entry_point']}` ({info['entry_location'] or 'ausserhalb'}) |")
    lines.append(f"| Exporte gesamt | {info['total_exports']} ({info['named_exports']} benannt, {info['ordinal_only_exports']} ordinal-only) |")
    lines.append(f"| `fn01..fn10`-Exporte | {info['fn_exports_ok']} / 10 |")
    if info["format"] == "PE32+":
        lines.append(f"| Importe | {info['import_dll_count']} Deskriptoren / {info['import_func_count']} Funktionen |")
    else:
        lines.append(f"| DT_NEEDED / UND-Symbole | {info['import_dll_count']} / {info['undef_sym_count']} (`.dynsym`: {info['dynsym_count']}) |")

    lines.append("")
    sec_label = "Sections" if info["format"] == "PE32+" else "PT_LOAD-Segmente"
    lines.append(f"**{sec_label}:**")
    lines.append("")
    lines.append("| Name | VAddr | VSize | RawSize | Flags | Entropie | zlib-9 | Null-% |")
    lines.append("|---|---|---:|---:|---|---:|---:|---:|")
    for s in info["sections"]:
        name_disp = s["name"] if s["name"] != "" else "(leer)"
        if s.get("truncated"):
            name_disp += " [TRUNC]"
        lines.append(
            f"| `{name_disp}` | `{s['va']}` | {s['vsize']} | {s['raw_size']} | "
            f"{s['flags']} | {s['entropy']:.4f} | {s['zlib9_ratio']:.4f} | {s['null_pct']:.2f}% |"
        )

    if info["format"] == "PE32+" and info["data_directories"]:
        lines.append("")
        lines.append("**DataDirectories:**")
        lines.append("")
        lines.append("| Directory | RVA | Size | Section |")
        lines.append("|---|---|---:|---|")
        for dd in info["data_directories"]:
            lines.append(f"| {dd['name']} | `{dd['rva']}` | {dd['size']} | `{dd['section'] or '-'}` |")
        lines.append("")
        imp_summary = ", ".join(f"{im['dll']} ({im['count']})" for im in info["imports"])
        lines.append(f"**Import-DLLs:** {imp_summary or '-'}")
    elif info["format"] == "ELF64":
        lines.append("")
        dyn_items = []
        for k, v in info["dynamic"].items():
            if k == "DT_NEEDED":
                dyn_items.append(f"`DT_NEEDED`: {', '.join(v) if v else '-'}")
            else:
                dyn_items.append(f"`{k}`=`{v}`")
        lines.append("**`.dynamic`:** " + "; ".join(dyn_items))

    fn_present = [f"`{fn}`=`{info['exports'][fn]['rva']}` ({info['exports'][fn]['section']})" for fn in FN_NAMES if fn in info["exports"]]
    if fn_present:
        lines.append("")
        lines.append("**`fn01..fn10`:** " + ", ".join(fn_present))

    if "strings" in info:
        lines.append("")
        lines.append("**`sys_ops.c`-Strings:**")
        lines.append("")
        lines.append("| String | ASCII | UTF-16LE | Beispiel-Offsets |")
        lines.append("|---|---:|---:|---|")
        for h in info["strings"]:
            if h["ascii_count"] or h["utf16le_count"]:
                lines.append(f"| `{h['string']}` | {h['ascii_count']} | {h['utf16le_count']} | {', '.join(h['ascii_offsets']) or '-'} |")
        missing = [h["string"] for h in info["strings"] if not h["ascii_count"] and not h["utf16le_count"]]
        if missing:
            lines.append(f"\nNicht gefunden ({len(missing)}): " + ", ".join(f"`{m}`" for m in missing))

    return "\n".join(lines)


def _keyed_sections(sections: list[dict[str, Any]], dup_names: set[str]) -> dict[str, dict[str, Any]]:
    counts: Counter[str] = Counter()
    out: dict[str, dict[str, Any]] = {}
    for s in sections:
        nm = s["name"]
        label = nm if nm != "" else "(leer)"
        if nm in dup_names:
            counts[nm] += 1
            key = f"{label}#{counts[nm]}"
        else:
            key = label
        out[key] = s
    return out


def build_compare(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    b_cnt = Counter(s["name"] for s in before["sections"])
    a_cnt = Counter(s["name"] for s in after["sections"])
    dup_names = {n for n, c in b_cnt.items() if c > 1} | {n for n, c in a_cnt.items() if c > 1}
    b_secs = _keyed_sections(before["sections"], dup_names)
    a_secs = _keyed_sections(after["sections"], dup_names)
    all_sec_names = list(dict.fromkeys([*b_secs.keys(), *a_secs.keys()]))
    sec_diffs = []
    for n in all_sec_names:
        bs, as_ = b_secs.get(n), a_secs.get(n)
        sec_diffs.append({
            "name": n,
            "before_vsize": bs["vsize"] if bs else None,
            "after_vsize": as_["vsize"] if as_ else None,
            "before_raw": bs["raw_size"] if bs else None,
            "after_raw": as_["raw_size"] if as_ else None,
            "before_ent": bs["entropy"] if bs else None,
            "after_ent": as_["entropy"] if as_ else None,
        })

    fn_diffs = []
    for fn in FN_NAMES:
        be = before["exports"].get(fn)
        ae = after["exports"].get(fn)
        fn_diffs.append({
            "name": fn,
            "before": f"{be['rva']} ({be['section']})" if be else "-",
            "after": f"{ae['rva']} ({ae['section']})" if ae else "-",
            "same": (be is not None and ae is not None and be["rva"] == ae["rva"]),
        })

    b_str = {h["string"]: h for h in before.get("strings", [])}
    a_str = {h["string"]: h for h in after.get("strings", [])}
    surviving = [s for s in SYS_OPS_STRINGS if a_str.get(s, {}).get("ascii_count", 0) > 0 or a_str.get(s, {}).get("utf16le_count", 0) > 0]
    removed = [
        s for s in SYS_OPS_STRINGS
        if (b_str.get(s, {}).get("ascii_count", 0) > 0 or b_str.get(s, {}).get("utf16le_count", 0) > 0)
        and s not in surviving
    ]

    return {
        "before": before["name"],
        "after": after["name"],
        "format": f"{before['format']} -> {after['format']}",
        "size_before": before["size"],
        "size_after": after["size"],
        "size_delta": after["size"] - before["size"],
        "entry_before": f"{before['entry_point']} ({before['entry_location'] or 'ausserhalb'})",
        "entry_after": f"{after['entry_point']} ({after['entry_location'] or 'ausserhalb'})",
        "imports_before": f"{before['import_dll_count']} / {before['import_func_count']}",
        "imports_after": f"{after['import_dll_count']} / {after['import_func_count']}",
        "import_dlls_before": [im["dll"] for im in before["imports"]],
        "import_dlls_after": [im["dll"] for im in after["imports"]],
        "sections": sec_diffs,
        "fn_exports": fn_diffs,
        "strings_removed": removed,
        "strings_surviving": surviving,
    }


def fmt_compare_markdown(diff: dict[str, Any]) -> str:
    lines = [
        f"### Vergleich: `{diff['before']}` -> `{diff['after']}`",
        "",
        "| Metrik | Vorher | Nachher | Delta |",
        "|---|---:|---:|---:|",
        f"| Format | {diff['format'].split(' -> ')[0]} | {diff['format'].split(' -> ')[1]} | - |",
        f"| Groesse (Bytes) | {diff['size_before']} | {diff['size_after']} | {diff['size_delta']:+d} |",
        f"| EntryPoint | `{diff['entry_before']}` | `{diff['entry_after']}` | - |",
        f"| Importe (DLLs / Syms) | {diff['imports_before']} | {diff['imports_after']} | - |",
        f"| Import-DLL-Liste vorher | {', '.join(diff['import_dlls_before']) or '-'} | - | - |",
        f"| Import-DLL-Liste nachher | - | {', '.join(diff['import_dlls_after']) or '-'} | - |",
        "",
        "**Sections / `PT_LOAD`:**",
        "",
        "| Name | VSize (vorher -> nachher) | RawSize (vorher -> nachher) | Entropie (vorher -> nachher) |",
        "|---|---|---|---|",
    ]
    for s in diff["sections"]:
        bv = "-" if s["before_vsize"] is None else str(s["before_vsize"])
        av = "-" if s["after_vsize"] is None else str(s["after_vsize"])
        br = "-" if s["before_raw"] is None else str(s["before_raw"])
        ar = "-" if s["after_raw"] is None else str(s["after_raw"])
        be = "-" if s["before_ent"] is None else f"{s['before_ent']:.4f}"
        ae = "-" if s["after_ent"] is None else f"{s['after_ent']:.4f}"
        lines.append(f"| `{s['name']}` | {bv} -> {av} | {br} -> {ar} | {be} -> {ae} |")

    same_cnt = sum(1 for f in diff["fn_exports"] if f["same"])
    lines.append("")
    lines.append(f"**Exporte `fn01..fn10` unveraendert (RVA):** {same_cnt} / 10")
    changed = [f for f in diff["fn_exports"] if not f["same"]]
    if changed:
        for f in changed:
            lines.append(f"- `{f['name']}`: {f['before']} -> {f['after']}")

    lines.append("")
    lines.append(f"**Entfernte `sys_ops.c`-Strings ({len(diff['strings_removed'])}):** " + (", ".join(f"`{s}`" for s in diff["strings_removed"]) or "-"))
    lines.append(f"**Ueberlebende `sys_ops.c`-Strings ({len(diff['strings_surviving'])}):** " + (", ".join(f"`{s}`" for s in diff["strings_surviving"]) or "-"))
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Statischer PE32+-/ELF64-Analysator (ohne Ausfuehrung oder Disassembly)."
    )
    parser.add_argument("files", nargs="*", help="Pfad(e) zu PE32+- oder ELF64-Dateien.")
    parser.add_argument("--compare", nargs=2, metavar=("BEFORE", "AFTER"), help="Vergleicht zwei Artefakte.")
    parser.add_argument("--strings", action="store_true", help="Sucht bekannte sys_ops.c-Klartext-Strings.")
    parser.add_argument("--json", action="store_true", help="Ausgabe im JSON-Format.")
    args = parser.parse_args()

    try:
        if args.compare:
            if args.files:
                parser.error("--compare kann nicht mit zusaetzlichen Positionsargumenten kombiniert werden.")
            b = analyze_file(Path(args.compare[0]), include_strings=True)
            a = analyze_file(Path(args.compare[1]), include_strings=True)
            diff = build_compare(b, a)
            if args.json:
                print(json.dumps(diff, indent=2, ensure_ascii=False))
            else:
                print(fmt_compare_markdown(diff))
            return 0

        if not args.files:
            parser.error("Mindestens eine Datei oder --compare angeben.")

        results = [analyze_file(Path(f), include_strings=args.strings) for f in args.files]
        if args.json:
            payload: Any = results[0] if len(results) == 1 else results
            print(json.dumps(payload, indent=2, ensure_ascii=False))
        else:
            print("\n\n".join(fmt_info_markdown(r) for r in results))
        return 0
    except ArtifactError as exc:
        print(f"Fehler: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"E/A-Fehler: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
