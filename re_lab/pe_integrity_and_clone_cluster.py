#!/usr/bin/env python3
"""PE64-Integritaets-/Anomalie-Audit & Cross-DLL Function-Clone-Clustering (re_lab).

Nutzt eine EXPLIZITE feste DLL-Liste (Stand Welle 16, kein blindes glob),
rein Python-3-Stdlib + read-only Imports von win_pe_emu_harness.py,
pe_patch_and_diff.py und pe_exception_pdata_analyzer.py.
Kein VMProtect-Disassembly, keine Drittpakete.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import struct
import sys
from collections import defaultdict
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple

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


harness = _load_mod("win_pe_emu_harness", HERE / "win_pe_emu_harness.py")
pe_diff = _load_mod("pe_patch_and_diff", HERE / "pe_patch_and_diff.py")
pdata_mod = _load_mod("pe_exception_pdata_analyzer", HERE / "pe_exception_pdata_analyzer.py")
aa_mod = _load_mod("analyze_artifact", ROOT / "analyze_artifact.py")

# Explizite feste DLL-Liste (Stand Welle 16 — race-frei gegen parallele Welle-17-Builds)
# Hinweis: realer W16-Dateiname der Hybrid-VM-DLL ist 'toy_vm_with_api_demo.dll'.
FIXED_W16_DLLS: List[Path] = [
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
]


def _parse_headers(data: bytes) -> dict:
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ValueError("Keine gueltige MZ/PE-Datei")
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off + 24 > len(data) or data[pe_off : pe_off + 4] != b"PE\x00\x00":
        raise ValueError("Ungueltige PE-Signatur")
    num_sec = struct.unpack_from("<H", data, pe_off + 6)[0]
    opt_size = struct.unpack_from("<H", data, pe_off + 20)[0]
    opt_off = pe_off + 24
    magic = struct.unpack_from("<H", data, opt_off)[0]
    if magic != 0x20B:
        raise ValueError(f"Erwartet PE32+ (0x20B), gefunden: 0x{magic:x}")
    image_base = struct.unpack_from("<Q", data, opt_off + 24)[0]
    checksum_off = opt_off + 64
    stored_checksum = struct.unpack_from("<I", data, checksum_off)[0]
    dd_off = opt_off + 112
    dirs = [struct.unpack_from("<II", data, dd_off + i * 8) for i in range(16)]
    sec_off = opt_off + opt_size
    sections = []
    for i in range(num_sec):
        s = sec_off + i * 40
        name = data[s : s + 8].rstrip(b"\x00").decode("ascii", errors="replace")
        vsize, va, rsize, raw, _pr, _pl, _nr, _nl, chars = struct.unpack_from("<IIIIIIHHI", data, s + 8)
        sections.append({"name": name, "va": va, "vsize": vsize, "raw": raw, "rsize": rsize, "chars": chars})
    return {
        "image_base": image_base,
        "checksum_off": checksum_off,
        "stored_checksum": stored_checksum,
        "dirs": dirs,
        "sections": sections,
    }


def _find_sec(sections: List[dict], rva: int) -> Optional[dict]:
    for s in sections:
        span = max(s["vsize"], s["rsize"])
        if s["va"] <= rva < s["va"] + span:
            return s
    return None


def _rva_to_off(sections: List[dict], data_len: int, rva: int) -> Optional[int]:
    for s in sections:
        span = max(s["vsize"], s["rsize"])
        if s["raw"] > 0 and s["va"] <= rva < s["va"] + span:
            off = s["raw"] + (rva - s["va"])
            if off < data_len:
                return off
    return None


def _read_cstr_checked(data: bytes, sections: List[dict], rva: int, limit: int = 256) -> Tuple[Optional[str], bool]:
    off = _rva_to_off(sections, len(data), rva)
    if off is None:
        return None, False
    end = data.find(b"\x00", off, min(len(data), off + limit))
    if end == -1:
        return None, False
    raw = data[off:end]
    return raw.decode("ascii", errors="replace"), True


def audit_pe_bytes(data: bytes, label: str, pdata_path: Optional[Path] = None) -> dict:
    """Fuehrt das vollstaendige PE64-Integritaets- und Anomalie-Audit auf rohen Bytes aus."""
    hdr = _parse_headers(data)
    secs = hdr["sections"]
    base = hdr["image_base"]
    dirs = hdr["dirs"]
    anomalies: List[dict] = []

    def add_err(code: str, detail: str) -> None:
        anomalies.append({"code": code, "severity": "error", "detail": detail})

    def add_info(code: str, detail: str) -> None:
        anomalies.append({"code": code, "severity": "info", "detail": detail})

    # 1. CheckSum
    calc_cs = aa_mod.pe_checksum(data, hdr["checksum_off"])
    checksum_ok = hdr["stored_checksum"] == calc_cs
    if not checksum_ok:
        add_err("CHECKSUM_MISMATCH", f"stored=0x{hdr['stored_checksum']:x} != calc=0x{calc_cs:x}")

    # 2. .reloc (BaseReloc)
    rel_rva, rel_sz = dirs[harness.DD_BASERELOC]
    reloc_rvas: Set[int] = set()
    reloc_dup_count = 0
    reloc_dir64_count = 0
    reloc_block_count = 0
    if rel_rva and rel_sz:
        base_off = _rva_to_off(secs, len(data), rel_rva)
        if base_off is None or base_off + rel_sz > len(data):
            add_err("RELOC_DIR_OOB", f"BaseReloc 0x{rel_rva:x}+{rel_sz} ausserhalb Datei")
        else:
            pos = 0
            while pos < rel_sz:
                if pos + 8 > rel_sz:
                    add_err("RELOC_BAD_BLOCK_SIZE", f"Abgeschnittener Block-Header @ +0x{pos:x}")
                    break
                page_rva, blk_sz = struct.unpack_from("<II", data, base_off + pos)
                if page_rva == 0 and blk_sz == 0:
                    break
                reloc_block_count += 1
                if page_rva % 0x1000 != 0:
                    add_err("RELOC_PAGE_UNALIGNED", f"page_rva=0x{page_rva:x}")
                if blk_sz < 8 or (blk_sz % 2) != 0 or pos + blk_sz > rel_sz:
                    add_err("RELOC_BAD_BLOCK_SIZE", f"blk_sz={blk_sz} @ +0x{pos:x}")
                    break
                n_ent = (blk_sz - 8) // 2
                for i in range(n_ent):
                    val = struct.unpack_from("<H", data, base_off + pos + 8 + i * 2)[0]
                    rtype = val >> 12
                    roff = val & 0x0FFF
                    if rtype == harness.IMAGE_REL_BASED_ABSOLUTE:
                        continue
                    if rtype != harness.IMAGE_REL_BASED_DIR64:
                        add_err("RELOC_UNEXPECTED_TYPE", f"type={rtype} @ page 0x{page_rva:x}+0x{roff:x}")
                        continue
                    tgt_rva = page_rva + roff
                    reloc_dir64_count += 1
                    if tgt_rva in reloc_rvas:
                        reloc_dup_count += 1
                        add_err("RELOC_DUPLICATE_RVA", f"doppelte DIR64-RVA 0x{tgt_rva:x}")
                    reloc_rvas.add(tgt_rva)
                    sec = _find_sec(secs, tgt_rva)
                    if sec is None:
                        add_err("RELOC_OOB", f"DIR64-Ziel 0x{tgt_rva:x} nicht in gemappter Section")
                    else:
                        sec_end = sec["va"] + max(sec["vsize"], sec["rsize"])
                        if tgt_rva + 8 > sec_end:
                            add_err("RELOC_STRADDLES_SECTION", f"DIR64 0x{tgt_rva:x}+8 > {sec['name']} end 0x{sec_end:x}")
                pos += blk_sz

    # 3. Export Directory
    exp_rva, exp_sz = dirs[harness.DD_EXPORT]
    exports: List[dict] = []
    forwarders: List[dict] = []
    if exp_rva and exp_sz:
        e_off = _rva_to_off(secs, len(data), exp_rva)
        if e_off is None or e_off + 40 > len(data):
            add_err("EXPORT_DIR_OOB", f"ExportDir 0x{exp_rva:x}+{exp_sz} ausserhalb Datei")
        else:
            num_funcs, num_names, funcs_rva, names_rva, ords_rva = struct.unpack_from("<IIIII", data, e_off + 20)
            f_off = _rva_to_off(secs, len(data), funcs_rva)
            n_off = _rva_to_off(secs, len(data), names_rva)
            o_off = _rva_to_off(secs, len(data), ords_rva)
            if None in (f_off, n_off, o_off):
                add_err("EXPORT_TABLE_OOB", "Export-Untertabellen nicht abbildbar")
            else:
                prev_name: Optional[str] = None
                seen_names: Set[str] = set()
                seen_ords: Set[int] = set()
                for i in range(num_names):
                    nr = struct.unpack_from("<I", data, n_off + i * 4)[0]
                    oi = struct.unpack_from("<H", data, o_off + i * 2)[0]
                    nm, ok_nm = _read_cstr_checked(data, secs, nr)
                    if not ok_nm or nm is None:
                        add_err("EXPORT_BAD_NAME", f"Name[{i}] @ rva=0x{nr:x} nicht NUL-terminiert")
                        continue
                    if prev_name is not None and nm < prev_name:
                        add_err("EXPORT_NAMES_UNSORTED", f"'{prev_name}' > '{nm}' (Index {i})")
                    prev_name = nm
                    if nm in seen_names:
                        add_err("EXPORT_DUPLICATE_NAME", f"Doppelter Exportname '{nm}'")
                    seen_names.add(nm)
                    if oi >= num_funcs:
                        add_err("EXPORT_ORDINAL_OOB", f"'{nm}' ordinal_idx={oi} >= num_funcs={num_funcs}")
                        continue
                    if oi in seen_ords:
                        add_err("EXPORT_DUPLICATE_ORDINAL", f"Doppelter Ordinal-Index {oi} ('{nm}')")
                    seen_ords.add(oi)
                    fn_rva = struct.unpack_from("<I", data, f_off + oi * 4)[0]
                    if exp_rva <= fn_rva < exp_rva + exp_sz:
                        fwd, ok_f = _read_cstr_checked(data, secs, fn_rva)
                        forwarders.append({"name": nm, "rva": hex(fn_rva), "target": fwd if ok_f else None})
                        add_info("EXPORT_FORWARDER", f"{nm} -> {fwd}")
                        exports.append({"name": nm, "rva": hex(fn_rva), "ordinal_idx": oi, "is_forwarder": True, "forward_target": fwd})
                    else:
                        sec = _find_sec(secs, fn_rva)
                        if sec is None or not (sec["chars"] & harness.IMAGE_SCN_MEM_EXECUTE):
                            add_err("EXPORT_NON_EXEC_SECTION", f"'{nm}' @ 0x{fn_rva:x} in nicht-ausfuehrbarer Section {sec['name'] if sec else 'NONE'}")
                        exports.append({"name": nm, "rva": hex(fn_rva), "ordinal_idx": oi, "is_forwarder": False, "section": sec["name"] if sec else None})

    # 4. Import Directory
    imp_rva, imp_sz = dirs[harness.DD_IMPORT]
    import_dlls: List[str] = []
    if imp_rva and imp_sz:
        i_off = _rva_to_off(secs, len(data), imp_rva)
        if i_off is None:
            add_err("IMPORT_DIR_OOB", f"ImportDir 0x{imp_rva:x} nicht abbildbar")
        else:
            pos = i_off
            while pos + 20 <= len(data):
                oft, _ts, _fwd, name_rva, ft = struct.unpack_from("<IIIII", data, pos)
                if oft == 0 and name_rva == 0 and ft == 0:
                    break
                dll_n, ok_d = _read_cstr_checked(data, secs, name_rva)
                if not ok_d or not dll_n:
                    add_err("IMPORT_BAD_DLL_NAME", f"Import-DLL-Name @ rva=0x{name_rva:x} nicht NUL-terminiert/leer")
                else:
                    import_dlls.append(dll_n)
                if oft != 0 and (oft % 8) != 0:
                    add_err("IMPORT_UNALIGNED_THUNK", f"ILT oft=0x{oft:x} nicht 8B-aligned")
                if ft != 0 and (ft % 8) != 0:
                    add_err("IMPORT_UNALIGNED_THUNK", f"IAT ft=0x{ft:x} nicht 8B-aligned")
                thunk_rva = oft if oft != 0 else ft
                idx_t = 0
                while True:
                    t_off = _rva_to_off(secs, len(data), thunk_rva + idx_t * 8)
                    if t_off is None or t_off + 8 > len(data):
                        add_err("IMPORT_THUNK_OOB", f"Thunk abgeschnitten bei {dll_n}[{idx_t}]")
                        break
                    ent = struct.unpack_from("<Q", data, t_off)[0]
                    if ent == 0:
                        break
                    idx_t += 1
                    if idx_t > 4096:
                        add_err("IMPORT_THUNK_RUNAWAY", f"Zu viele Thunks bei {dll_n}")
                        break
                pos += 20

    # 5. TLS Directory (optional)
    tls_rva, tls_sz = dirs[harness.DD_TLS]
    tls_callbacks: List[str] = []
    if tls_rva and tls_sz:
        t_off = _rva_to_off(secs, len(data), tls_rva)
        if t_off is None or t_off + 40 > len(data):
            add_err("TLS_DIR_OOB", f"TLS-Dir 0x{tls_rva:x} nicht abbildbar")
        else:
            _s_va, _e_va, _idx_va, cb_va, _zf, _ch = struct.unpack_from("<QQQQII", data, t_off)
            if cb_va != 0:
                if cb_va < base:
                    add_err("TLS_CALLBACK_ARRAY_UNMAPPED", f"AddressOfCallBacks=0x{cb_va:x} < ImageBase")
                else:
                    cb_arr_rva = cb_va - base
                    cb_off = _rva_to_off(secs, len(data), cb_arr_rva)
                    if cb_off is None:
                        add_err("TLS_CALLBACK_ARRAY_UNMAPPED", f"cb_arr_rva=0x{cb_arr_rva:x}")
                    else:
                        slot = 0
                        while cb_off + (slot + 1) * 8 <= len(data):
                            fn_va = struct.unpack_from("<Q", data, cb_off + slot * 8)[0]
                            if fn_va == 0:
                                break
                            slot_rva = cb_arr_rva + slot * 8
                            if slot_rva not in reloc_rvas:
                                add_err("TLS_CALLBACK_NOT_RELOCATED", f"TLS-Slot[{slot}] rva=0x{slot_rva:x} ohne DIR64")
                            fn_rva = fn_va - base
                            sec = _find_sec(secs, fn_rva) if fn_va >= base else None
                            if sec is None or not (sec["chars"] & harness.IMAGE_SCN_MEM_EXECUTE):
                                add_err("TLS_CALLBACK_NON_EXEC", f"TLS-Callback[{slot}]=0x{fn_va:x} nicht ausfuehrbar")
                            tls_callbacks.append(hex(fn_va))
                            slot += 1

    # 6. .pdata Konsistenz (optional)
    pdata_summary = None
    if pdata_path is not None and pdata_path.is_file():
        pr = pdata_mod.analyze_pdata(str(pdata_path), compare_nm=False)
        if pr["pdata_size"] % 12 != 0:
            add_err("PDATA_UNALIGNED_SIZE", f"pdata_size={pr['pdata_size']}")
        if not pr["sorted_ok"]:
            add_err("PDATA_UNSORTED", ".pdata Eintraege unsortiert")
        if not pr["non_overlap_ok"]:
            add_err("PDATA_OVERLAP", ".pdata Eintraege ueberlappen")
        if pr["parse_error_count"] > 0:
            add_err("PDATA_UNWIND_ERROR", f"{pr['parse_error_count']} UNWIND_INFO Fehler")
        pdata_summary = {"entries": pr["entry_count"], "sorted": pr["sorted_ok"], "non_overlap": pr["non_overlap_ok"], "errors": pr["parse_error_count"]}

    error_count = sum(1 for a in anomalies if a["severity"] == "error")
    return {
        "dll": label,
        "size": len(data),
        "image_base": hex(base),
        "checksum_stored": hex(hdr["stored_checksum"]),
        "checksum_computed": hex(calc_cs),
        "checksum_ok": checksum_ok,
        "reloc_blocks": reloc_block_count,
        "reloc_dir64_count": reloc_dir64_count,
        "reloc_dup_count": reloc_dup_count,
        "export_count": len(exports),
        "forwarder_count": len(forwarders),
        "forwarders": forwarders,
        "exports": exports,
        "import_dll_count": len(import_dlls),
        "tls_callback_count": len(tls_callbacks),
        "tls_callbacks": tls_callbacks,
        "pdata": pdata_summary,
        "error_count": error_count,
        "clean": error_count == 0,
        "anomalies": anomalies,
    }


def audit_dll(path: Path) -> dict:
    rel = str(path.resolve().relative_to(ROOT.resolve())) if path.resolve().is_relative_to(ROOT.resolve()) else str(path)
    return audit_pe_bytes(path.read_bytes(), rel, pdata_path=path)


def cluster_exports(dll_paths: Sequence[Path], threshold: float = 0.75) -> dict:
    """Cross-DLL Clone-Clustering via pe_patch_and_diff (Union-Find Connected Components)."""
    entries: List[Tuple[str, str, dict]] = []
    for p in dll_paths:
        rep = audit_pe_bytes(p.read_bytes(), p.name, pdata_path=None)
        for ex in rep["exports"]:
            if ex["is_forwarder"]:
                continue
            fn_name = ex["name"]
            try:
                feat = pe_diff.extract_features(str(p), fn_name)
                entries.append((p.name, fn_name, feat))
            except Exception:
                continue

    n = len(entries)
    parent = list(range(n))

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: int, b: int) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra

    pairs_above: List[dict] = []
    cross_dll_pairs: List[dict] = []
    for i in range(n):
        da, fa_n, fa = entries[i]
        for j in range(i + 1, n):
            db, fb_n, fb = entries[j]
            cmp = pe_diff.compare_features(fa, fb)
            sc = cmp["score"]
            if sc >= threshold:
                union(i, j)
                rec = {
                    "a": f"{da}:{fa_n}",
                    "b": f"{db}:{fb_n}",
                    "same_dll": da == db,
                    "score": sc,
                    "ngram": cmp["ngram_score"],
                    "const": cmp["const_jaccard"],
                    "cfg": cmp["cfg_similarity"],
                    "classification": cmp["classification"],
                }
                pairs_above.append(rec)
                if da != db:
                    cross_dll_pairs.append(rec)

    comps: Dict[int, List[str]] = defaultdict(list)
    for i in range(n):
        comps[find(i)].append(f"{entries[i][0]}:{entries[i][1]}")
    clusters = sorted(
        [{"size": len(m), "members": sorted(m)} for m in comps.values() if len(m) >= 2],
        key=lambda c: (-c["size"], c["members"][0]),
    )
    cross_dll_clusters = [c for c in clusters if len({m.split(":", 1)[0] for m in c["members"]}) >= 2]
    cross_dll_pairs.sort(key=lambda r: (-r["score"], r["a"], r["b"]))

    return {
        "threshold": threshold,
        "exported_functions_analyzed": n,
        "total_pairs_checked": n * (n - 1) // 2,
        "pairs_above_threshold": len(pairs_above),
        "cross_dll_pairs_count": len(cross_dll_pairs),
        "cluster_count": len(clusters),
        "cross_dll_cluster_count": len(cross_dll_clusters),
        "clusters": clusters,
        "top_cross_dll_pairs": cross_dll_pairs[:20],
    }


def render_text(rep: dict) -> str:
    lines: List[str] = []
    if "audit" in rep:
        au = rep["audit"]
        lines.append(f"=== PE64-Integritaets-Audit ({len(au)} feste W16-DLLs) ===")
        for r in au:
            st = "CLEAN" if r["clean"] else f"ANOMALIES({r['error_count']})"
            pd_s = f"pdata={r['pdata']['entries']}" if r["pdata"] else "pdata=-"
            lines.append(
                f"  {r['dll']:34s} {st:14s} cs={'OK' if r['checksum_ok'] else 'BAD'} "
                f"reloc={r['reloc_dir64_count']:2d} exp={r['export_count']:2d} "
                f"imp={r['import_dll_count']:2d} tls={r['tls_callback_count']:1d} {pd_s}"
            )
    if "clusters" in rep:
        cl = rep["clusters"]
        lines.append("")
        lines.append(
            f"=== Cross-DLL Clone-Clustering (thr={cl['threshold']}, funcs={cl['exported_functions_analyzed']}, "
            f"pairs={cl['total_pairs_checked']}, hits={cl['pairs_above_threshold']}, "
            f"clusters={cl['cluster_count']}, cross_dll={cl['cross_dll_cluster_count']}) ==="
        )
        for idx, c in enumerate(cl["clusters"], 1):
            lines.append(f"  C{idx} ({c['size']}): {', '.join(c['members'])}")
    return "\n".join(lines)


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="PE64-Integritaets-/Anomalie-Audit & Cross-DLL Clone-Clustering")
    ap.add_argument("--audit", action="store_true", help="PE64-Strukturaudit auf festem W16-DLL-Set")
    ap.add_argument("--clusters", action="store_true", help="Cross-DLL Clone-Clustering auf festem W16-DLL-Set")
    ap.add_argument("--threshold", type=float, default=0.75, help="Aehnlichkeits-Schwellwert (Default: 0.75)")
    ap.add_argument("--json", action="store_true", help="JSON-Ausgabe")
    args = ap.parse_args(argv)

    run_audit = args.audit or (not args.audit and not args.clusters)
    run_clusters = args.clusters or (not args.audit and not args.clusters)

    out: dict = {"dll_list": [str(p.relative_to(ROOT)) for p in FIXED_W16_DLLS]}
    if run_audit:
        out["audit"] = [audit_dll(p) for p in FIXED_W16_DLLS]
    if run_clusters:
        out["clusters"] = cluster_exports(FIXED_W16_DLLS, threshold=args.threshold)

    if args.json:
        print(json.dumps(out, indent=2, ensure_ascii=False))
    else:
        print(render_text(out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
