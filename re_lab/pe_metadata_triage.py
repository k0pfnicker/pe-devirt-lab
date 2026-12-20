#!/usr/bin/env python3
"""PE64 Forensik-Metadaten-, 16-DataDirectory-, Overlay- & Imphash-Triage (re_lab).

Explizite feste Liste der 13 Welle-17-DLLs (kein blindes glob, race-frei).
Rein Python-3-Stdlib + read-only Imports von analyze_artifact.py.
Kein VMProtect-Disassembly, keine Drittpakete.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import struct
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent


def _load_mod(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Kann {path.name} nicht laden")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


aa = _load_mod("analyze_artifact", ROOT / "analyze_artifact.py")

# Explizite feste DLL-Liste (Stand Welle 17 — race-frei gegen parallele W18-Builds)
FIXED_W17_DLLS: List[Path] = [
    ROOT / "vmp_c_demo.dll",
    ROOT / "vmp_c_demo_sdk.dll",
    HERE / "toy_stack_vm.dll",
    HERE / "toy_reg_vm.dll",
    HERE / "obf_bench.dll",
    HERE / "api_hash_demo.dll",
    HERE / "toy_packed_demo.dll",
    HERE / "toy_vm_with_api_demo.dll",
    HERE / "toy_nested_vm_demo.dll",
    HERE / "toy_dynload_demo.dll",
    HERE / "toy_tls_demo.dll",
    HERE / "toy_fwd_provider.dll",
    HERE / "toy_fwd_proxy.dll",
]

SUBSYSTEM_NAMES = {
    0: "UNKNOWN",
    1: "NATIVE",
    2: "WINDOWS_GUI",
    3: "WINDOWS_CUI",
    9: "WINDOWS_CE_GUI",
    10: "EFI_APPLICATION",
    16: "WINDOWS_BOOT_APPLICATION",
}

DD_NAMES = [
    "Export", "Import", "Resource", "Exception", "Security", "BaseReloc",
    "Debug", "Architecture", "GlobalPtr", "TLS", "LoadConfig", "BoundImport",
    "IAT", "DelayImport", "CLR", "Reserved",
]

DEBUG_TYPES = {
    0: "UNKNOWN",
    1: "COFF",
    2: "CODEVIEW",
    3: "FPO",
    4: "MISC",
    12: "VC_FEATURE",
    13: "POGO",
    16: "REPRO",
}


def _find_sec(sections: List[dict], rva: int) -> Optional[dict]:
    for s in sections:
        span = max(s["vsize"], s["raw_size"])
        if s["va"] <= rva < s["va"] + span:
            return s
    return None


def _rva_to_off(sections: List[dict], data_len: int, rva: int) -> Optional[int]:
    for s in sections:
        span = max(s["vsize"], s["raw_size"])
        if s["raw_ptr_int"] > 0 and s["va"] <= rva < s["va"] + span:
            off = s["raw_ptr_int"] + (rva - s["va"])
            if off < data_len:
                return off
    return None


def _read_cstr_rva(data: bytes, sections: List[dict], rva: int, limit: int = 256) -> str:
    off = _rva_to_off(sections, len(data), rva)
    if off is None:
        return ""
    end = data.find(b"\x00", off, min(len(data), off + limit))
    if end == -1:
        end = min(len(data), off + limit)
    return data[off:end].decode("ascii", errors="replace")


def _imphash_dll_stem(dll_name: str) -> str:
    low = dll_name.lower()
    for ext in (".dll", ".ocx", ".sys"):
        if low.endswith(ext):
            return low[: -len(ext)]
    return low


def _parse_imports_and_imphash(data: bytes, sections: List[dict], imp_rva: int, imp_sz: int) -> dict:
    """Klassischer Mandiant-Imphash (MD5) + reihenfolgeunabhaengiger SHA-256-Import-Fingerprint."""
    items: List[str] = []
    dlls: List[dict] = []
    if imp_rva and imp_sz:
        base_off = _rva_to_off(sections, len(data), imp_rva)
        if base_off is not None:
            pos = base_off
            while pos + 20 <= len(data):
                oft, _ts, _fwd, name_rva, ft = struct.unpack_from("<IIIII", data, pos)
                if oft == 0 and name_rva == 0 and ft == 0:
                    break
                dll_name = _read_cstr_rva(data, sections, name_rva)
                stem = _imphash_dll_stem(dll_name)
                thunk_rva = oft if oft != 0 else ft
                funcs: List[str] = []
                idx = 0
                while True:
                    t_off = _rva_to_off(sections, len(data), thunk_rva + idx * 8)
                    if t_off is None or t_off + 8 > len(data):
                        break
                    ent = struct.unpack_from("<Q", data, t_off)[0]
                    if ent == 0:
                        break
                    if ent & (1 << 63):
                        fn_tok = f"ord{ent & 0xFFFF}"
                        funcs.append(f"#{ent & 0xFFFF}")
                    else:
                        hn_off = _rva_to_off(sections, len(data), int(ent & 0x7FFFFFFF))
                        if hn_off is None or hn_off + 2 >= len(data):
                            fn_tok = f"rva_{ent & 0x7FFFFFFF:x}"
                            funcs.append(fn_tok)
                        else:
                            end = data.find(b"\x00", hn_off + 2)
                            fn_name = data[hn_off + 2 : (len(data) if end == -1 else end)].decode("ascii", errors="replace")
                            fn_tok = fn_name.lower()
                            funcs.append(fn_name)
                    items.append(f"{stem}.{fn_tok}")
                    idx += 1
                dlls.append({"dll": dll_name, "count": len(funcs), "functions": funcs})
                pos += 20

    joined = ",".join(items)
    joined_sorted = ",".join(sorted(items))
    return {
        "dll_count": len(dlls),
        "func_count": len(items),
        "imphash_md5": hashlib.md5(joined.encode("ascii")).hexdigest(),
        "import_sha256_sorted": hashlib.sha256(joined_sorted.encode("ascii")).hexdigest(),
        "imphash_items": items,
        "dlls": dlls,
    }


def _parse_delay_imports(data: bytes, sections: List[dict], base: int, delay_rva: int, delay_sz: int) -> List[dict]:
    out: List[dict] = []
    if not delay_rva or not delay_sz:
        return out
    off = _rva_to_off(sections, len(data), delay_rva)
    if off is None:
        return out
    pos = off
    while pos + 32 <= len(data):
        attrs, name_val, hmod_val, iat_val, int_val, biat_val, uiat_val, ts = struct.unpack_from("<IIIIIIII", data, pos)
        if attrs == 0 and name_val == 0 and hmod_val == 0 and iat_val == 0:
            break
        # grAttrs & 1 => RVAs, sonst VAs (32-bit-Abstand nur bei PE32; in PE32+ stets RVA-Flag=1)
        is_rva = bool(attrs & 1)
        name_rva = name_val if is_rva else max(0, name_val - (base & 0xFFFFFFFF))
        dll_name = _read_cstr_rva(data, sections, name_rva) if name_rva else ""
        out.append(
            {
                "dll": dll_name,
                "attrs": hex(attrs),
                "is_rva": is_rva,
                "int_rva": hex(int_val),
                "iat_rva": hex(iat_val),
                "hmod_rva": hex(hmod_val),
                "timestamp": ts,
            }
        )
        pos += 32
    return out


def _parse_debug_dir(data: bytes, sections: List[dict], dbg_rva: int, dbg_sz: int) -> List[dict]:
    out: List[dict] = []
    if not dbg_rva or not dbg_sz:
        return out
    off = _rva_to_off(sections, len(data), dbg_rva)
    if off is None:
        return out
    count = dbg_sz // 28
    for i in range(count):
        eo = off + i * 28
        if eo + 28 > len(data):
            break
        chars, ts, maj, mn, dtype, sz, addr_raw, ptr_raw = struct.unpack_from("<IIHHIIII", data, eo)
        out.append(
            {
                "index": i,
                "type_id": dtype,
                "type": DEBUG_TYPES.get(dtype, f"TYPE_{dtype}"),
                "timestamp": ts,
                "size_of_data": sz,
                "rva": hex(addr_raw),
                "raw_ptr": hex(ptr_raw),
            }
        )
    return out


def _count_export_forwarders(data: bytes, sections: List[dict], exp_rva: int, exp_sz: int) -> Tuple[int, int]:
    if not exp_rva or not exp_sz:
        return 0, 0
    off = _rva_to_off(sections, len(data), exp_rva)
    if off is None or off + 40 > len(data):
        return 0, 0
    num_funcs, num_names, funcs_rva, _names_rva, ords_rva = struct.unpack_from("<IIIII", data, off + 20)
    f_off = _rva_to_off(sections, len(data), funcs_rva)
    o_off = _rva_to_off(sections, len(data), ords_rva)
    if f_off is None or o_off is None:
        return 0, 0
    fwd = 0
    for i in range(num_names):
        oi = struct.unpack_from("<H", data, o_off + i * 2)[0]
        if oi < num_funcs:
            fn_rva = struct.unpack_from("<I", data, f_off + oi * 4)[0]
            if exp_rva <= fn_rva < exp_rva + exp_sz:
                fwd += 1
    return num_names, fwd


def _count_tls_callbacks(data: bytes, sections: List[dict], base: int, tls_rva: int, tls_sz: int) -> int:
    if not tls_rva or not tls_sz:
        return 0
    off = _rva_to_off(sections, len(data), tls_rva)
    if off is None or off + 40 > len(data):
        return 0
    _s, _e, _i, cb_va, _z, _c = struct.unpack_from("<QQQQII", data, off)
    if cb_va == 0 or cb_va < base:
        return 0
    cb_off = _rva_to_off(sections, len(data), cb_va - base)
    if cb_off is None:
        return 0
    cnt = 0
    while cb_off + (cnt + 1) * 8 <= len(data):
        if struct.unpack_from("<Q", data, cb_off + cnt * 8)[0] == 0:
            break
        cnt += 1
    return cnt


def _count_pdata_entries(data: bytes, sections: List[dict], pdata_rva: int, pdata_sz: int) -> int:
    if not pdata_rva or not pdata_sz:
        return 0
    off = _rva_to_off(sections, len(data), pdata_rva)
    if off is None:
        return 0
    cnt = 0
    for i in range(pdata_sz // 12):
        eo = off + i * 12
        if eo + 12 > len(data):
            break
        b, e, u = struct.unpack_from("<III", data, eo)
        if b or e or u:
            cnt += 1
    return cnt


def triage_pe_bytes(data: bytes, label: str) -> dict:
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ValueError(f"Keine gueltige MZ/PE-Datei: {label}")
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off + 24 > len(data) or data[pe_off : pe_off + 4] != b"PE\x00\x00":
        raise ValueError(f"Ungueltige PE-Signatur: {label}")

    coff_off = pe_off + 4
    machine, nsec, timestamp, sym_ptr, num_syms, opt_sz, coff_chars = struct.unpack_from("<HHIIIHH", data, coff_off)
    opt_off = coff_off + 20
    magic = struct.unpack_from("<H", data, opt_off)[0]
    if magic != 0x20B:
        raise ValueError(f"Erwartet PE32+ (0x20B), gefunden: 0x{magic:x}")

    maj_lnk, min_lnk = struct.unpack_from("<BB", data, opt_off + 2)
    entry_rva = struct.unpack_from("<I", data, opt_off + 16)[0]
    image_base = struct.unpack_from("<Q", data, opt_off + 24)[0]
    size_of_image = struct.unpack_from("<I", data, opt_off + 56)[0]
    size_of_headers = struct.unpack_from("<I", data, opt_off + 60)[0]
    checksum_off = opt_off + 64
    stored_cs = struct.unpack_from("<I", data, checksum_off)[0]
    calc_cs = aa.pe_checksum(data, checksum_off)
    subsystem = struct.unpack_from("<H", data, opt_off + 68)[0]
    dll_chars = struct.unpack_from("<H", data, opt_off + 70)[0]

    dd_off = opt_off + 112
    raw_dirs = [struct.unpack_from("<II", data, dd_off + i * 8) for i in range(16)]

    sec_off = opt_off + opt_sz
    sections: List[dict] = []
    anomalies: List[str] = []
    last_sec_end = size_of_headers
    for i in range(nsec):
        s = sec_off + i * 40
        name = data[s : s + 8].rstrip(b"\x00").decode("ascii", errors="replace")
        vsize, va, rsize, rptr, _pr, _pl, _nr, _nl, chars = struct.unpack_from("<IIIIIIHHI", data, s + 8)
        flags = aa.pe_flags_str(chars)
        is_wx = bool((chars & 0x80000000) and (chars & 0x20000000))
        if is_wx:
            anomalies.append(f"WX_SECTION:{name}")
        blob = data[rptr : rptr + rsize] if rsize > 0 and rptr + rsize <= len(data) else b""
        bstats = aa.byte_stats(blob)
        if rsize > 0 and rptr + rsize > last_sec_end:
            last_sec_end = rptr + rsize
        sections.append(
            {
                "name": name,
                "va": va,
                "va_hex": hex(va),
                "vsize": vsize,
                "raw_ptr_int": rptr,
                "raw_ptr": hex(rptr),
                "raw_size": rsize,
                "raw_vs_virtual_slack": rsize - vsize,
                "chars": hex(chars),
                "flags": flags,
                "is_wx": is_wx,
                "entropy": bstats["entropy"],
                "null_pct": bstats["null_pct"],
            }
        )

    # Alle 16 DataDirectories mit Ziel-Section
    data_dirs: List[dict] = []
    for idx, (rva, sz) in enumerate(raw_dirs):
        sec = _find_sec(sections, rva) if (rva and idx != 4) else None  # Security (4) nutzt Datei-Offset!
        data_dirs.append(
            {
                "index": idx,
                "name": DD_NAMES[idx],
                "rva": hex(rva),
                "size": sz,
                "target_section": sec["name"] if sec else None,
            }
        )

    # EntryPoint-Section & Ausfuehrbarkeit
    ep_sec = _find_sec(sections, entry_rva) if entry_rva else None
    ep_exec = False
    if entry_rva == 0:
        ep_exec = True  # optionale DLL ohne EntryPoint
    elif ep_sec is None:
        anomalies.append("ENTRY_POINT_UNMAPPED")
    else:
        ep_exec = bool(int(ep_sec["chars"], 16) & 0x20000000)
        if not ep_exec:
            anomalies.append(f"ENTRY_POINT_NON_EXEC:{ep_sec['name']}")

    if stored_cs != calc_cs:
        anomalies.append("CHECKSUM_MISMATCH")
    if timestamp == 0:
        anomalies.append("TIMESTAMP_ZERO")

    # Overlay-Erkennung (Bytes nach letzter Section; beachte COFF-Symboltabelle in ungestrippten MinGW-DLLs!)
    overlay_size = max(0, len(data) - last_sec_end)
    overlay_blob = data[last_sec_end:] if overlay_size > 0 else b""
    overlay_stats = aa.byte_stats(overlay_blob)
    overlay_is_coff_syms = sym_ptr > 0 and sym_ptr >= last_sec_end and sym_ptr < len(data)
    if overlay_size > 0 and not overlay_is_coff_syms:
        anomalies.append("HAS_OVERLAY")

    # Spezifische Verzeichnisse
    exp_count, fwd_count = _count_export_forwarders(data, sections, *raw_dirs[0])
    imp = _parse_imports_and_imphash(data, sections, *raw_dirs[1])
    pdata_cnt = _count_pdata_entries(data, sections, *raw_dirs[3])
    debug_entries = _parse_debug_dir(data, sections, *raw_dirs[6])
    tls_cb_cnt = _count_tls_callbacks(data, sections, image_base, *raw_dirs[9])
    delay_imports = _parse_delay_imports(data, sections, image_base, *raw_dirs[13])

    ts_iso = datetime.fromtimestamp(timestamp, tz=timezone.utc).isoformat() if timestamp > 0 else None

    return {
        "dll": label,
        "size": len(data),
        "coff": {
            "machine": hex(machine),
            "machine_name": aa.PE_MACHINES.get(machine, "unknown"),
            "number_of_sections": nsec,
            "timestamp": timestamp,
            "timestamp_utc": ts_iso,
            "pointer_to_symbol_table": hex(sym_ptr),
            "number_of_symbols": num_syms,
            "size_of_optional_header": opt_sz,
            "characteristics": hex(coff_chars),
            "characteristics_flags": aa.decode_bitflags(coff_chars, aa.PE_COFF_FLAGS),
        },
        "optional": {
            "linker_version": f"{maj_lnk}.{min_lnk}",
            "image_base": hex(image_base),
            "entry_point_rva": hex(entry_rva),
            "entry_point_section": ep_sec["name"] if ep_sec else None,
            "entry_point_executable": ep_exec,
            "size_of_image": size_of_image,
            "size_of_headers": size_of_headers,
            "subsystem": subsystem,
            "subsystem_name": SUBSYSTEM_NAMES.get(subsystem, f"SUB_{subsystem}"),
            "dll_characteristics": hex(dll_chars),
            "dll_characteristics_flags": aa.decode_bitflags(dll_chars, aa.PE_DLL_FLAGS),
            "checksum_stored": hex(stored_cs),
            "checksum_computed": hex(calc_cs),
            "checksum_valid": stored_cs == calc_cs,
        },
        "data_directories": data_dirs,
        "sections": sections,
        "overlay": {
            "has_overlay": overlay_size > 0,
            "offset": hex(last_sec_end),
            "size": overlay_size,
            "entropy": overlay_stats["entropy"],
            "is_coff_symbol_tail": overlay_is_coff_syms,
        },
        "debug_count": len(debug_entries),
        "debug_entries": debug_entries,
        "delay_import_count": len(delay_imports),
        "delay_imports": delay_imports,
        "export_count": exp_count,
        "export_forwarder_count": fwd_count,
        "tls_callback_count": tls_cb_cnt,
        "pdata_count": pdata_cnt,
        "imports": {
            "dll_count": imp["dll_count"],
            "func_count": imp["func_count"],
            "imphash_md5": imp["imphash_md5"],
            "import_sha256_sorted": imp["import_sha256_sorted"],
        },
        "anomalies": anomalies,
    }


def triage_dll(path: Path) -> dict:
    rel = str(path.resolve().relative_to(ROOT.resolve())) if path.resolve().is_relative_to(ROOT.resolve()) else str(path)
    return triage_pe_bytes(path.read_bytes(), rel)


def build_imphash_clusters(reports: Sequence[dict]) -> dict:
    by_md5: Dict[str, List[str]] = defaultdict(list)
    by_sha: Dict[str, List[str]] = defaultdict(list)
    for r in reports:
        by_md5[r["imports"]["imphash_md5"]].append(r["dll"])
        by_sha[r["imports"]["import_sha256_sorted"]].append(r["dll"])
    md5_clusters = sorted(
        [{"imphash_md5": k, "count": len(v), "dlls": sorted(v)} for k, v in by_md5.items()],
        key=lambda c: (-c["count"], c["imphash_md5"]),
    )
    sha_clusters = sorted(
        [{"import_sha256_sorted": k, "count": len(v), "dlls": sorted(v)} for k, v in by_sha.items()],
        key=lambda c: (-c["count"], c["import_sha256_sorted"]),
    )
    return {"imphash_clusters": md5_clusters, "sorted_import_clusters": sha_clusters}


def render_summary(reports: Sequence[dict], clusters: dict, show_imphash: bool) -> str:
    lines = [f"=== PE64 Forensik-Triage ({len(reports)} feste W17-DLLs) ==="]
    hdr = f"{'DLL':34s} {'Size':>7s} {'Lnk':>4s} {'EP':>6s} {'Exp/Fwd':>7s} {'Dly':>3s} {'TLS':>3s} {'PD':>3s} {'Ovly':>6s} {'Imphash[:12]':>12s}  Anomalien"
    lines.append(hdr)
    lines.append("-" * len(hdr))
    for r in reports:
        ov = f"{r['overlay']['size']}" + ("S" if r["overlay"]["is_coff_symbol_tail"] else "")
        an = ",".join(r["anomalies"]) if r["anomalies"] else "-"
        lines.append(
            f"{r['dll']:34s} {r['size']:7d} {r['optional']['linker_version']:>4s} "
            f"{(r['optional']['entry_point_section'] or '-'):>6s} "
            f"{r['export_count']:>3d}/{r['export_forwarder_count']:<3d} "
            f"{r['delay_import_count']:3d} {r['tls_callback_count']:3d} {r['pdata_count']:3d} "
            f"{ov:>6s} {r['imports']['imphash_md5'][:12]:>12s}  {an}"
        )
    if show_imphash:
        lines.append("")
        lines.append("=== Imphash-Cluster (MD5) ===")
        for c in clusters["imphash_clusters"]:
            lines.append(f"  {c['imphash_md5']} ({c['count']}): {', '.join(c['dlls'])}")
    return "\n".join(lines)


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="PE64 Forensik-Metadaten-, Overlay- & Imphash-Triage")
    ap.add_argument("--path", help="Einzelne DLL analysieren")
    ap.add_argument("--summary", action="store_true", help="Kompakte Uebersichtstabelle")
    ap.add_argument("--imphash", action="store_true", help="Imphash-Cluster anzeigen")
    ap.add_argument("--json", action="store_true", help="JSON-Ausgabe")
    args = ap.parse_args(argv)

    paths = [Path(args.path)] if args.path else FIXED_W17_DLLS
    reports = [triage_dll(p) for p in paths]
    clusters = build_imphash_clusters(reports)

    if args.json:
        out = {
            "dll_count": len(reports),
            "dll_list": [r["dll"] for r in reports],
            **clusters,
            "reports": reports,
        }
        print(json.dumps(out, indent=2, ensure_ascii=False))
    else:
        print(render_summary(reports, clusters, show_imphash=args.imphash or not args.summary))
    return 0


if __name__ == "__main__":
    sys.exit(main())
