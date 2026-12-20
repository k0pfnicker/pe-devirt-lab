#!/usr/bin/env python3
"""Pure-stdlib PE/COFF symbol & string table parser + `strip` survival analysis (Wave 31).

Parses PE32+ COFF symbol tables (`PointerToSymbolTable`, `NumberOfSymbols`,
18-byte `IMAGE_SYMBOL` records, auxiliary-record skipping, `ShortName` vs.
`LongName` COFF string-table offsets, `SectionNumber -> RVA`, `StorageClass`,
and `Type` `0x20` function flags) strictly using Python 3 stdlib `struct` —
**ZERO `subprocess`, `nm`, or `objdump` calls inside the parser itself!**

Uses an explicit fixed list of 7 own PE64 DLLs (ZERO `glob()`/`rglob()`):
  - `vmp_c_demo_sdk.dll`
  - `re_lab/obf_bench.dll`
  - `re_lab/toy_enc_vm_demo.dll`
  - `re_lab/toy_fwd_proxy.dll`
  - `re_lab/toy_tls_demo.dll`
  - `re_lab/toy_rsrc_demo.dll`
  - `re_lab/toy_eh_demo.dll`

Optional verification helpers (`crosscheck_with_nm`, `run_strip_diff`) are
cleanly separated from `parse_coff_symbols` and validate:
  - 100% parity against `x86_64-w64-mingw32-nm` (including long names `> 8` chars),
  - `unstripped` vs. `strip --strip-debug` / `--strip-unneeded` / `--strip-all`
    in a `TemporaryDirectory` (source DLLs untouched!), including PE `CheckSum`
    behavior and 100% survival of export bounds via `pe_exception_pdata_analyzer.py`.

Zero VMProtect disassembly, zero offensive APIs, zero pip installs.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

_THIS_DIR = Path(__file__).resolve().parent
_ROOT_DIR = _THIS_DIR.parent

FIXED_TARGET_DLLS: Tuple[Path, ...] = (
    _ROOT_DIR / "vmp_c_demo_sdk.dll",
    _THIS_DIR / "obf_bench.dll",
    _THIS_DIR / "toy_enc_vm_demo.dll",
    _THIS_DIR / "toy_fwd_proxy.dll",
    _THIS_DIR / "toy_tls_demo.dll",
    _THIS_DIR / "toy_rsrc_demo.dll",
    _THIS_DIR / "toy_eh_demo.dll",
)

STORAGE_CLASS_NAMES: Dict[int, str] = {
    0: "NULL",
    1: "AUTOMATIC",
    2: "EXTERNAL",
    3: "STATIC",
    4: "REGISTER",
    5: "EXTERNAL_DEF",
    6: "LABEL",
    7: "UNDEFINED_LABEL",
    8: "MEMBER_OF_STRUCT",
    9: "ARGUMENT",
    10: "STRUCT_TAG",
    100: "BLOCK",
    101: "FUNCTION",
    102: "END_OF_STRUCT",
    103: "FILE",
    104: "SECTION",
    105: "WEAK_EXTERNAL",
    107: "CLR_TOKEN",
}


def _sha256(data: bytes) -> str:
    """Returns lowercase hex SHA-256 digest of raw bytes."""
    return hashlib.sha256(data).hexdigest()


def _compute_pe_checksum(data: bytes, cs_off: int) -> int:
    """Computes standard Microsoft PE32+ CheckSum purely with stdlib `struct`."""
    total = 0
    length = len(data)
    limit = length & ~1
    for i in range(0, limit, 2):
        if i == cs_off or i == cs_off + 2:
            continue
        total += struct.unpack_from("<H", data, i)[0]
        total = (total & 0xFFFF) + (total >> 16)
    if length & 1:
        total += data[-1]
        total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    return (total + length) & 0xFFFFFFFF


def _read_coff_string(data: bytes, str_off: int, str_size: int, rel_off: int) -> str:
    """Reads a null-terminated string at `str_off + rel_off` within the COFF string table."""
    if str_off <= 0 or rel_off < 4 or rel_off >= str_size:
        return ""
    start = str_off + rel_off
    end_limit = min(len(data), str_off + str_size)
    if start >= end_limit:
        return ""
    end = data.find(b"\x00", start, end_limit)
    if end == -1:
        end = end_limit
    return data[start:end].decode("ascii", errors="replace")


def parse_coff_symbols(data: bytes) -> Dict[str, Any]:
    """Parses PE32+ headers, sections, exports, and COFF symbol/string tables via `struct`."""
    if len(data) < 0x100 or data[:2] != b"MZ":
        raise ValueError("Invalid MZ header")
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 24 > len(data) or data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        raise ValueError("Invalid PE signature")

    nsec = struct.unpack_from("<H", data, e_lfanew + 6)[0]
    ptr_sym, num_sym = struct.unpack_from("<II", data, e_lfanew + 12)
    opt_sz = struct.unpack_from("<H", data, e_lfanew + 20)[0]
    opt_off = e_lfanew + 24
    if struct.unpack_from("<H", data, opt_off)[0] != 0x20B:
        raise ValueError("Expected PE32+ (0x20B)")

    image_base = struct.unpack_from("<Q", data, opt_off + 24)[0]
    cs_off = opt_off + 64
    checksum_stored = struct.unpack_from("<I", data, cs_off)[0]
    checksum_calc = _compute_pe_checksum(data, cs_off)
    dd_off = opt_off + 112
    exp_rva, exp_sz = struct.unpack_from("<II", data, dd_off)
    pdata_rva, pdata_sz = struct.unpack_from("<II", data, dd_off + 3 * 8)
    reloc_rva, reloc_sz = struct.unpack_from("<II", data, dd_off + 5 * 8)
    dbg_rva, dbg_sz = struct.unpack_from("<II", data, dd_off + 6 * 8)

    # Locate COFF string table immediately after the symbol table (18 bytes per entry)
    str_off = 0
    str_size = 0
    if ptr_sym > 0 and num_sym > 0 and ptr_sym + num_sym * 18 <= len(data):
        str_off = ptr_sym + num_sym * 18
        if str_off + 4 <= len(data):
            str_size = struct.unpack_from("<I", data, str_off)[0]
            if str_off + str_size > len(data):
                str_size = len(data) - str_off

    sh_off = opt_off + opt_sz
    sections: List[Dict[str, Any]] = []
    for i in range(nsec):
        off = sh_off + i * 40
        raw_name = data[off : off + 8].split(b"\x00", 1)[0].decode("ascii", errors="replace")
        if raw_name.startswith("/") and raw_name[1:].isdigit() and str_size >= 4:
            name = _read_coff_string(data, str_off, str_size, int(raw_name[1:]))
        else:
            name = raw_name
        vsize, va, rsize, roff = struct.unpack_from("<IIII", data, off + 8)
        chars = struct.unpack_from("<I", data, off + 36)[0]
        sections.append({
            "index": i + 1,
            "name": name,
            "va": va,
            "vsize": vsize,
            "roff": roff,
            "rsize": rsize,
            "chars": chars,
        })

    def rva_to_off(rva: int) -> Optional[int]:
        """Maps a PE RVA to a raw file offset inside mapped sections."""
        for sec in sections:
            span = max(sec["vsize"], sec["rsize"])
            if sec["roff"] > 0 and sec["va"] <= rva < sec["va"] + span:
                off_val = sec["roff"] + (rva - sec["va"])
                if off_val < sec["roff"] + sec["rsize"]:
                    return off_val
        return None

    def read_cstr_rva(rva: int) -> str:
        """Reads a null-terminated ASCII string from a PE RVA."""
        off_val = rva_to_off(rva)
        if off_val is None:
            return ""
        end = data.find(b"\x00", off_val)
        return data[off_val : end if end != -1 else len(data)].decode("ascii", errors="replace")

    # Parse code exports (excluding forwarders inside Export Directory range)
    exports: List[Dict[str, Any]] = []
    if exp_rva and exp_sz >= 40:
        eoff = rva_to_off(exp_rva)
        if eoff is not None:
            _, _, _, _, _, _, _, nnames, eat_rva, npt_rva, eot_rva = struct.unpack_from("<IIHHIIIIIII", data, eoff)
            eat_off = rva_to_off(eat_rva)
            npt_off = rva_to_off(npt_rva)
            eot_off = rva_to_off(eot_rva)
            if eat_off is not None and npt_off is not None and eot_off is not None:
                for i in range(nnames):
                    nrva = struct.unpack_from("<I", data, npt_off + i * 4)[0]
                    oidx = struct.unpack_from("<H", data, eot_off + i * 2)[0]
                    frva = struct.unpack_from("<I", data, eat_off + oidx * 4)[0]
                    if not (exp_rva <= frva < exp_rva + exp_sz):
                        exports.append({"name": read_cstr_rva(nrva), "rva": frva})

    # Parse 18-byte IMAGE_SYMBOL entries, honoring NumberOfAuxSymbols
    symbols: List[Dict[str, Any]] = []
    aux_skipped = 0
    short_names = 0
    long_names = 0
    storage_counts: Dict[str, int] = {}
    if ptr_sym > 0 and num_sym > 0 and ptr_sym + num_sym * 18 <= len(data):
        idx = 0
        while idx < num_sym:
            off = ptr_sym + idx * 18
            raw_name, val, sec_num, sym_type, sclass, num_aux = struct.unpack_from("<8sIhHBB", data, off)
            if raw_name[:4] == b"\x00\x00\x00\x00":
                rel_off = struct.unpack_from("<I", raw_name, 4)[0]
                name = _read_coff_string(data, str_off, str_size, rel_off)
                is_long = True
                long_names += 1
            else:
                name = raw_name.split(b"\x00", 1)[0].decode("ascii", errors="replace")
                is_long = False
                short_names += 1

            sec_name = sections[sec_num - 1]["name"] if 1 <= sec_num <= len(sections) else None
            rva = (sections[sec_num - 1]["va"] + val) if 1 <= sec_num <= len(sections) else None
            is_func = (sym_type & 0x00F0) == 0x0020
            s_label = STORAGE_CLASS_NAMES.get(sclass, f"CLASS_{sclass}")
            storage_counts[s_label] = storage_counts.get(s_label, 0) + 1
            symbols.append({
                "index": idx,
                "name": name,
                "is_long_name": is_long,
                "value": val,
                "section_number": sec_num,
                "section": sec_name,
                "rva": rva,
                "rva_hex": f"0x{rva:x}" if rva is not None else None,
                "type": sym_type,
                "is_function": is_func,
                "storage_class": sclass,
                "storage_name": s_label,
                "num_aux": num_aux,
            })
            aux_skipped += num_aux
            idx += 1 + num_aux

    text_func_symbols = [
        s
        for s in symbols
        if s["section"] == ".text"
        and s["is_function"]
        and s["storage_class"] in (2, 3)
        and s["name"]
    ]
    debug_sections = [s["name"] for s in sections if s["name"].startswith(".debug")]
    sec_names = {s["name"] for s in sections}
    return {
        "file_size": len(data),
        "image_base": f"0x{image_base:x}",
        "checksum_stored": f"0x{checksum_stored:08x}",
        "checksum_computed": f"0x{checksum_calc:08x}",
        "checksum_ok": checksum_stored == checksum_calc,
        "ptr_to_symtab": f"0x{ptr_sym:x}",
        "ptr_to_symtab_int": ptr_sym,
        "num_symbols": num_sym,
        "primary_symbol_count": len(symbols),
        "aux_symbols_skipped": aux_skipped,
        "string_table_size": str_size,
        "short_name_count": short_names,
        "long_name_count": long_names,
        "storage_counts": storage_counts,
        "section_count": len(sections),
        "section_names": [s["name"] for s in sections],
        "debug_sections": debug_sections,
        "has_rdata": ".rdata" in sec_names,
        "has_pdata": pdata_rva > 0 and pdata_sz > 0 and ".pdata" in sec_names,
        "has_reloc": reloc_rva > 0 and reloc_sz > 0 and ".reloc" in sec_names,
        "has_debug_dir": dbg_rva > 0 and dbg_sz > 0,
        "export_count": len(exports),
        "exports": exports,
        "text_function_count": len(text_func_symbols),
        "text_functions": text_func_symbols,
        "all_symbols": symbols,
    }


def _run_nm_text_symbols(dll_path: Path, image_base: int) -> Set[Tuple[int, str]]:
    """Collects `.text` code symbols `(rva, name)` from `x86_64-w64-mingw32-nm`."""
    proc = subprocess.run(
        ["x86_64-w64-mingw32-nm", "-n", str(dll_path)],
        capture_output=True,
        text=True,
        check=True,
    )
    out: Set[Tuple[int, str]] = set()
    for line in proc.stdout.splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[1] in ("T", "t"):
            va = int(parts[0], 16)
            sym = parts[2]
            if sym == ".text" or va < image_base:
                continue
            out.add((va - image_base, sym))
    return out


def crosscheck_with_nm(dll_path: Path) -> Dict[str, Any]:
    """Cross-checks parsed `.text` COFF functions against `x86_64-w64-mingw32-nm`."""
    data = dll_path.read_bytes()
    parsed = parse_coff_symbols(data)
    image_base = int(parsed["image_base"], 16)

    coff_funcs: Set[Tuple[int, str]] = {
        (int(s["rva"]), s["name"]) for s in parsed["text_functions"] if s["rva"] is not None
    }
    nm_funcs = _run_nm_text_symbols(dll_path, image_base)

    # Compare every COFF .text symbol (`EXTERNAL`/`STATIC`, non-dot) as well for strict parity
    coff_all_text_syms: Set[Tuple[int, str]] = {
        (int(s["rva"]), s["name"])
        for s in parsed["all_symbols"]
        if s["section"] == ".text"
        and s["storage_class"] in (2, 3)
        and s["rva"] is not None
        and s["name"] != ".text"
    }
    matched_funcs = coff_funcs & nm_funcs
    missing_in_nm = sorted(coff_funcs - nm_funcs)
    long_func_names = sorted(s["name"] for s in parsed["text_functions"] if s["is_long_name"])
    extra_in_nm = sorted(nm_funcs - coff_all_text_syms)
    parity_pct = (len(matched_funcs) / len(coff_funcs) * 100.0) if coff_funcs else 100.0
    return {
        "dll": dll_path.name,
        "coff_text_func_count": len(coff_funcs),
        "coff_all_text_sym_count": len(coff_all_text_syms),
        "nm_text_sym_count": len(nm_funcs),
        "matched_coff_funcs_in_nm": len(matched_funcs),
        "missing_in_nm": missing_in_nm,
        "extra_in_nm_vs_coff_text": extra_in_nm,
        "long_func_sample": long_func_names[:6],
        "long_func_count": len(long_func_names),
        "parity_pct": round(parity_pct, 2),
        "parity_ok": len(missing_in_nm) == 0 and len(extra_in_nm) == 0,
    }


def _export_bounds_survival(dll_path: Path, exports: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """Checks how many code exports retain exact `.pdata` `[begin, end)` bounds."""
    if str(_THIS_DIR) not in sys.path:
        sys.path.insert(0, str(_THIS_DIR))
    import pe_exception_pdata_analyzer as ep

    rep = ep.analyze_pdata(str(dll_path), compare_nm=False)
    pdata_begins = {int(fn["begin_rva"], 16) for fn in rep.get("functions", [])}
    survived = sum(1 for e in exports if int(e["rva"]) in pdata_begins)
    total = len(exports)
    pct = (survived / total * 100.0) if total else 100.0
    return {
        "pdata_entry_count": rep.get("entry_count", 0),
        "export_count": total,
        "exports_with_pdata_bounds": survived,
        "export_bounds_survival_pct": round(pct, 2),
    }


def run_strip_diff(dll_path: Path) -> Dict[str, Any]:
    """Compares `unstripped` vs. `strip` modes inside a `TemporaryDirectory`."""
    src_bytes = dll_path.read_bytes()
    sha_before = _sha256(src_bytes)
    modes: Sequence[Tuple[str, Tuple[str, ...]]] = (
        ("unstripped", ()),
        ("strip-debug", ("--strip-debug",)),
        ("strip-unneeded", ("--strip-unneeded",)),
        ("strip-all", ("--strip-all",)),
    )
    rows: List[Dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="re_coff_strip_") as tmp:
        tmp_dir = Path(tmp)
        for label, flags in modes:
            target = tmp_dir / f"{label}_{dll_path.name}"
            shutil.copy2(dll_path, target)
            if flags:
                subprocess.run(["x86_64-w64-mingw32-strip", *flags, str(target)], check=True)
            data = target.read_bytes()
            parsed = parse_coff_symbols(data)
            pdata = _export_bounds_survival(target, parsed["exports"])
            rows.append({
                "mode": label,
                "file_size": parsed["file_size"],
                "ptr_to_symtab": parsed["ptr_to_symtab"],
                "num_symbols": parsed["num_symbols"],
                "string_table_size": parsed["string_table_size"],
                "debug_section_count": len(parsed["debug_sections"]),
                "has_rdata": parsed["has_rdata"],
                "has_pdata": parsed["has_pdata"],
                "has_reloc": parsed["has_reloc"],
                "export_count": parsed["export_count"],
                "checksum_stored": parsed["checksum_stored"],
                "checksum_computed": parsed["checksum_computed"],
                "checksum_ok": parsed["checksum_ok"],
                "pdata_entry_count": pdata["pdata_entry_count"],
                "exports_with_pdata_bounds": pdata["exports_with_pdata_bounds"],
                "export_bounds_survival_pct": pdata["export_bounds_survival_pct"],
            })

    sha_after = _sha256(dll_path.read_bytes())
    unstripped_cs = rows[0]["checksum_stored"]
    strip_all = rows[-1]
    strip_updates_checksum = strip_all["checksum_ok"] and strip_all["checksum_stored"] != unstripped_cs
    return {
        "dll": dll_path.name,
        "source_unchanged": sha_before == sha_after,
        "strip_updates_pe_checksum": strip_updates_checksum,
        "all_exports_survive_strip_all": strip_all["export_bounds_survival_pct"] == 100.0,
        "variants": rows,
    }


def analyze_fixed_dlls(*, include_strip: bool = True) -> Dict[str, Any]:
    """Runs pure-stdlib COFF parsing, `nm` cross-checks, and optional `strip` matrix."""
    dll_rows: List[Dict[str, Any]] = []
    strip_rows: List[Dict[str, Any]] = []
    all_nm_ok = True
    all_strip_ok = True

    for path in FIXED_TARGET_DLLS:
        parsed = parse_coff_symbols(path.read_bytes())
        nm_chk = crosscheck_with_nm(path)
        all_nm_ok = all_nm_ok and nm_chk["parity_ok"]
        dll_rows.append({
            "dll": path.name,
            "file_size": parsed["file_size"],
            "ptr_to_symtab": parsed["ptr_to_symtab"],
            "num_symbols": parsed["num_symbols"],
            "primary_symbol_count": parsed["primary_symbol_count"],
            "aux_symbols_skipped": parsed["aux_symbols_skipped"],
            "string_table_size": parsed["string_table_size"],
            "short_name_count": parsed["short_name_count"],
            "long_name_count": parsed["long_name_count"],
            "text_function_count": parsed["text_function_count"],
            "export_count": parsed["export_count"],
            "debug_sections": parsed["debug_sections"],
            "checksum_ok": parsed["checksum_ok"],
            "nm_crosscheck": nm_chk,
        })
        if include_strip:
            sdiff = run_strip_diff(path)
            strip_rows.append(sdiff)
            all_strip_ok = all_strip_ok and sdiff["source_unchanged"] and sdiff["all_exports_survive_strip_all"]

    return {
        "schema": "re_lab.pe_coff_symtab_analyzer.v1",
        "dll_count": len(dll_rows),
        "all_nm_parity_ok": all_nm_ok,
        "all_strip_survival_ok": all_strip_ok if include_strip else None,
        "dlls": dll_rows,
        "strip_diffs": strip_rows if include_strip else None,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI entry point supporting `--dll`, `--summary`, `--strip-diff`, and `--json`."""
    p = argparse.ArgumentParser(description="Pure-stdlib PE/COFF symbol table parser & strip analyzer")
    p.add_argument("--dll", type=Path, default=None, help="Inspect one specific PE64 DLL")
    p.add_argument("--summary", action="store_true", help="Analyze all 7 fixed project DLLs")
    p.add_argument("--strip-diff", action="store_true", help="Include strip survival matrix")
    p.add_argument("--json", action="store_true", help="Emit JSON output")
    args = p.parse_args(argv)

    if args.dll is not None:
        parsed = parse_coff_symbols(args.dll.read_bytes())
        nm_chk = crosscheck_with_nm(args.dll)
        sdiff = run_strip_diff(args.dll) if args.strip_diff else None
        out = {
            "dll": args.dll.name,
            "file_size": parsed["file_size"],
            "checksum_stored": parsed["checksum_stored"],
            "checksum_ok": parsed["checksum_ok"],
            "ptr_to_symtab": parsed["ptr_to_symtab"],
            "num_symbols": parsed["num_symbols"],
            "primary_symbol_count": parsed["primary_symbol_count"],
            "aux_symbols_skipped": parsed["aux_symbols_skipped"],
            "string_table_size": parsed["string_table_size"],
            "short_name_count": parsed["short_name_count"],
            "long_name_count": parsed["long_name_count"],
            "text_function_count": parsed["text_function_count"],
            "debug_sections": parsed["debug_sections"],
            "nm_crosscheck": nm_chk,
            "strip_diff": sdiff,
        }
        if args.json:
            print(json.dumps(out, indent=2))
        else:
            print(
                f"=== COFF Symtab ({out['dll']}) | syms={out['num_symbols']} (aux={out['aux_symbols_skipped']}) "
                f"| strtab={out['string_table_size']}B | short/long={out['short_name_count']}/{out['long_name_count']} "
                f"| text_funcs={out['text_function_count']} | nm_parity={nm_chk['parity_pct']:.1f}% ({nm_chk['parity_ok']}) ==="
            )
            if sdiff is not None:
                for v in sdiff["variants"]:
                    print(
                        f"  [{v['mode']:<14}] size={v['file_size']:6d}B syms={v['num_symbols']:4d} "
                        f"dbg={v['debug_section_count']} cs_ok={str(v['checksum_ok']):<5} "
                        f"pdata={v['pdata_entry_count']:2d} exp_surv={v['export_bounds_survival_pct']:.1f}%"
                    )
        return 0 if nm_chk["parity_ok"] else 1

    rep = analyze_fixed_dlls(include_strip=(args.strip_diff or not args.summary))
    if args.json:
        print(json.dumps(rep, indent=2))
    else:
        print(
            f"=== PE/COFF Symtab Analyzer ({rep['dll_count']} fixed DLLs) "
            f"| nm_parity_all={rep['all_nm_parity_ok']} | strip_survival_all={rep['all_strip_survival_ok']} ==="
        )
        for row in rep["dlls"]:
            nm = row["nm_crosscheck"]
            print(
                f"  {row['dll']:<22} size={row['file_size']:6d}B syms={row['num_symbols']:4d} "
                f"(aux={row['aux_symbols_skipped']:3d}) str={row['string_table_size']:5d}B "
                f"long={row['long_name_count']:3d} fn={row['text_function_count']:2d} "
                f"nm={nm['matched_coff_funcs_in_nm']}/{nm['coff_text_func_count']} ({nm['parity_ok']})"
            )
        if rep["strip_diffs"]:
            for sd in rep["strip_diffs"]:
                sa = sd["variants"][-1]
                print(
                    f"  STRIP {sd['dll']:<20} {sd['variants'][0]['file_size']:6d}B -> {sa['file_size']:6d}B "
                    f"syms={sa['num_symbols']} dbg={sa['debug_section_count']} "
                    f"upd_cs={sd['strip_updates_pe_checksum']} exp_surv={sa['export_bounds_survival_pct']:.1f}%"
                )
    return 0 if rep["all_nm_parity_ok"] and (rep["all_strip_survival_ok"] is not False) else 1


if __name__ == "__main__":
    raise SystemExit(main())
