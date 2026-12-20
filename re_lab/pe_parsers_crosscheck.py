#!/usr/bin/env python3
"""Cross-validates our pure-Python stdlib PE64 parsers against pefile and LIEF.

Compares four read-only stdlib modules (`pe_metadata_triage.py`,
`pe_exception_pdata_analyzer.py`, `pe_rsrc_parser_and_emu.py`,
`pe_integrity_and_clone_cluster.py`) against `pefile==2024.8.26` and
`lief==1.0.0` (from the isolated project `.venv`, read-only) over the fixed
corpus of 15 Wave-19 Windows PE32+ DLLs (no glob/rglob).

Checks headers, section tables, CheckSum generation/verification, import counts
and Mandiant Imphash (`pefile.get_imphash()` vs. `pe_metadata_triage.py`),
exports/forwarders, Entry #13 delay imports, TLS callback counts, `.pdata`
counts & `UNW_FLAG_EHANDLER`, `.rsrc` leaf counts, and `.reloc` DIR64 counts.

Zero VMProtect disassembly, zero offensive APIs, zero pip installs.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

_THIS_DIR = Path(__file__).resolve().parent
_ROOT_DIR = _THIS_DIR.parent
_VENV_PY = _ROOT_DIR / ".venv" / "bin" / "python"

# Explicit fixed list of all 15 Wave-19 own Windows DLLs (no glob/rglob).
FIXED_W19_DLLS: Sequence[str] = (
    "vmp_c_demo.dll",
    "vmp_c_demo_sdk.dll",
    "re_lab/toy_stack_vm.dll",
    "re_lab/toy_reg_vm.dll",
    "re_lab/obf_bench.dll",
    "re_lab/api_hash_demo.dll",
    "re_lab/toy_packed_demo.dll",
    "re_lab/toy_vm_with_api_demo.dll",
    "re_lab/toy_nested_vm_demo.dll",
    "re_lab/toy_dynload_demo.dll",
    "re_lab/toy_tls_demo.dll",
    "re_lab/toy_fwd_provider.dll",
    "re_lab/toy_fwd_proxy.dll",
    "re_lab/toy_eh_demo.dll",
    "re_lab/toy_rsrc_demo.dll",
)


def _ensure_venv_if_needed(argv: Optional[Sequence[str]] = None) -> Optional[int]:
    """Re-execs via the project `.venv/bin/python -B` if pefile/lief are absent."""
    if os.environ.get("RE_LAB_NO_VENV_REEXEC") == "1":
        return None
    try:
        import lief  # noqa: F401
        import pefile  # noqa: F401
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


def _count_pefile_rsrc_leaves(dir_data: Any) -> int:
    """Recursively counts leaf data entries in a pefile resource directory."""
    total = 0
    for entry in getattr(dir_data, "entries", []):
        if hasattr(entry, "directory"):
            total += _count_pefile_rsrc_leaves(entry.directory)
        elif hasattr(entry, "data"):
            total += 1
    return total


def _count_lief_rsrc_leaves(node: Any) -> int:
    """Recursively counts leaf data entries in a LIEF resource tree."""
    if node.is_data:
        return 1
    return sum(_count_lief_rsrc_leaves(child) for child in node.childs)


def _extract_stdlib(dll_path: Path) -> Dict[str, Any]:
    """Collects PE64 metrics from our four existing stdlib modules (read-only)."""
    for p in (str(_ROOT_DIR), str(_THIS_DIR)):
        if p not in sys.path:
            sys.path.insert(0, p)

    import pe_exception_pdata_analyzer as pep
    import pe_integrity_and_clone_cluster as pic
    import pe_metadata_triage as pmt
    import pe_rsrc_parser_and_emu as prr

    triage = pmt.triage_dll(dll_path)
    audit = pic.audit_dll(dll_path)
    pdata = pep.analyze_pdata(str(dll_path), compare_nm=False)
    raw = dll_path.read_bytes()
    rsrc_leaves = 0
    if any(dd["index"] == 2 and dd["rva"] not in ("0x0", 0) and dd["size"] > 0 for dd in triage["data_directories"]):
        rsrc_leaves = prr.parse_rsrc_tree(raw)["leaf_count"]

    opt = triage["optional"]
    coff = triage["coff"]
    eh_count = sum(
        1
        for fn in pdata["functions"]
        if "EHANDLER" in fn.get("unwind", {}).get("flags", [])
    )
    sections = [
        (
            s["name"],
            s["va"],
            s["vsize"],
            s["raw_ptr_int"],
            s["raw_size"],
            int(s["chars"], 16),
        )
        for s in triage["sections"]
    ]
    return {
        "image_base": int(opt["image_base"], 16),
        "entry_point": int(opt["entry_point_rva"], 16),
        "size_of_image": int(opt["size_of_image"]),
        "checksum_stored": int(opt["checksum_stored"], 16),
        "checksum_computed": int(opt["checksum_computed"], 16),
        "checksum_valid": bool(opt["checksum_valid"]),
        "num_sections": int(coff["number_of_sections"]),
        "sections": sections,
        "import_dll_count": int(triage["imports"]["dll_count"]),
        "import_func_count": int(triage["imports"]["func_count"]),
        "imphash": str(triage["imports"]["imphash_md5"]).lower(),
        "export_count": int(triage["export_count"]),
        "forwarder_count": int(triage["export_forwarder_count"]),
        "delay_import_count": int(triage["delay_import_count"]),
        "tls_callback_count": int(triage["tls_callback_count"]),
        "pdata_count": int(pdata["entry_count"]),
        "ehandler_count": eh_count,
        "rsrc_leaf_count": rsrc_leaves,
        "reloc_dir64_count": int(audit["reloc_dir64_count"]),
    }


def _extract_pefile(dll_path: Path) -> Dict[str, Any]:
    """Collects PE64 metrics using pefile==2024.8.26."""
    import pefile

    pe = pefile.PE(str(dll_path), fast_load=False)
    try:
        opt = pe.OPTIONAL_HEADER
        sections = [
            (
                s.Name.split(b"\x00", 1)[0].decode("ascii", errors="replace"),
                int(s.VirtualAddress),
                int(s.Misc_VirtualSize),
                int(s.PointerToRawData),
                int(s.SizeOfRawData),
                int(s.Characteristics),
            )
            for s in pe.sections
        ]
        imp_entries = getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])
        imp_func_count = sum(len(entry.imports) for entry in imp_entries)

        exp_dir = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
        exp_syms = exp_dir.symbols if exp_dir else []
        fwd_count = sum(1 for sym in exp_syms if sym.forwarder)

        delay_count = len(getattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT", []))

        tls_cbs = 0
        tls_dir = getattr(pe, "DIRECTORY_ENTRY_TLS", None)
        if tls_dir is not None:
            cb_va = int(tls_dir.struct.AddressOfCallBacks)
            if cb_va:
                cb_rva = cb_va - int(opt.ImageBase)
                while pe.get_qword_at_rva(cb_rva + tls_cbs * 8) != 0:
                    tls_cbs += 1

        exc_entries = getattr(pe, "DIRECTORY_ENTRY_EXCEPTION", [])
        eh_count = 0
        for ent in exc_entries:
            u_rva = int(ent.struct.UnwindData)
            if u_rva & 1:
                continue
            raw_b = pe.get_data(u_rva, 1)
            if raw_b and ((raw_b[0] >> 3) & 0x1):
                eh_count += 1

        rsrc_dir = getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None)
        rsrc_leaves = _count_pefile_rsrc_leaves(rsrc_dir) if rsrc_dir else 0

        dir64_count = sum(
            1
            for br in getattr(pe, "DIRECTORY_ENTRY_BASERELOC", [])
            for entry in br.entries
            if int(entry.type) == 10
        )

        return {
            "image_base": int(opt.ImageBase),
            "entry_point": int(opt.AddressOfEntryPoint),
            "size_of_image": int(opt.SizeOfImage),
            "checksum_stored": int(opt.CheckSum),
            "checksum_computed": int(pe.generate_checksum()),
            "checksum_valid": bool(pe.verify_checksum()),
            "num_sections": int(pe.FILE_HEADER.NumberOfSections),
            "sections": sections,
            "import_dll_count": len(imp_entries),
            "import_func_count": imp_func_count,
            "imphash": str(pe.get_imphash()).lower(),
            "export_count": len(exp_syms),
            "forwarder_count": fwd_count,
            "delay_import_count": delay_count,
            "tls_callback_count": tls_cbs,
            "pdata_count": len(exc_entries),
            "ehandler_count": eh_count,
            "rsrc_leaf_count": rsrc_leaves,
            "reloc_dir64_count": dir64_count,
        }
    finally:
        pe.close()


def _extract_lief(dll_path: Path) -> Dict[str, Any]:
    """Collects PE64 metrics using lief==1.0.0 with parse_exceptions=True."""
    import lief

    lief.logging.disable()
    cfg = lief.PE.ParserConfig()
    cfg.parse_exceptions = True
    binary = lief.PE.parse(str(dll_path), cfg)
    if binary is None:
        raise RuntimeError(f"LIEF failed to parse {dll_path}")

    opt = binary.optional_header
    sections = [
        (
            str(s.name),
            int(s.virtual_address),
            int(s.virtual_size),
            int(s.pointerto_raw_data),
            int(s.sizeof_raw_data),
            int(s.characteristics),
        )
        for s in binary.sections
    ]
    imp_dlls = list(binary.imports)
    imp_func_count = sum(len(list(imp.entries)) for imp in imp_dlls)

    exp = binary.get_export() if binary.has_exports else None
    exp_entries = list(exp.entries) if exp else []
    fwd_count = sum(1 for e in exp_entries if e.is_forwarded)

    delay_list = list(binary.delay_imports)
    tls_cbs = len(binary.tls.callbacks) if binary.has_tls else 0

    exc_list = list(binary.exceptions)
    eh_count = 0
    for ent in exc_list:
        uinfo = getattr(ent, "unwind_info", None)
        if uinfo is not None and (int(getattr(uinfo, "flags", 0)) & 0x1):
            eh_count += 1

    rsrc_leaves = _count_lief_rsrc_leaves(binary.resources) if binary.has_resources else 0
    dir64_count = sum(
        1
        for rel in binary.relocations
        for entry in rel.entries
        if int(entry.type.value) == 10
    )

    cs_stored = int(opt.checksum)
    cs_computed = int(binary.compute_checksum())
    return {
        "image_base": int(opt.imagebase),
        "entry_point": int(opt.addressof_entrypoint),
        "size_of_image": int(opt.sizeof_image),
        "checksum_stored": cs_stored,
        "checksum_computed": cs_computed,
        "checksum_valid": cs_stored == cs_computed,
        "num_sections": int(binary.header.numberof_sections),
        "sections": sections,
        "import_dll_count": len(imp_dlls),
        "import_func_count": imp_func_count,
        "imphash": None,  # LIEF does not compute Mandiant Imphash natively
        "export_count": len(exp_entries),
        "forwarder_count": fwd_count,
        "delay_import_count": len(delay_list),
        "tls_callback_count": tls_cbs,
        "pdata_count": len(exc_list),
        "ehandler_count": eh_count,
        "rsrc_leaf_count": rsrc_leaves,
        "reloc_dir64_count": dir64_count,
    }


def _fmt_metrics(m: Dict[str, Any]) -> Dict[str, Any]:
    """Formats raw integer metrics cleanly for JSON reports (omitting raw tuples)."""
    return {
        "image_base": f"0x{m['image_base']:x}",
        "entry_point": f"0x{m['entry_point']:x}",
        "size_of_image": f"0x{m['size_of_image']:x}",
        "checksum_stored": f"0x{m['checksum_stored']:x}",
        "checksum_computed": f"0x{m['checksum_computed']:x}",
        "checksum_valid": m["checksum_valid"],
        "num_sections": m["num_sections"],
        "import_dll_count": m["import_dll_count"],
        "import_func_count": m["import_func_count"],
        "imphash": m["imphash"],
        "export_count": m["export_count"],
        "forwarder_count": m["forwarder_count"],
        "delay_import_count": m["delay_import_count"],
        "tls_callback_count": m["tls_callback_count"],
        "pdata_count": m["pdata_count"],
        "ehandler_count": m["ehandler_count"],
        "rsrc_leaf_count": m["rsrc_leaf_count"],
        "reloc_dir64_count": m["reloc_dir64_count"],
    }


def crosscheck_dll(dll_path: Path) -> Dict[str, Any]:
    """Cross-validates a single PE64 DLL across stdlib, pefile, and LIEF."""
    std = _extract_stdlib(dll_path)
    pef = _extract_pefile(dll_path)
    lif = _extract_lief(dll_path)

    fields_all = (
        "image_base",
        "entry_point",
        "size_of_image",
        "checksum_stored",
        "checksum_computed",
        "checksum_valid",
        "num_sections",
        "sections",
        "import_dll_count",
        "import_func_count",
        "export_count",
        "forwarder_count",
        "delay_import_count",
        "tls_callback_count",
        "pdata_count",
        "ehandler_count",
        "rsrc_leaf_count",
        "reloc_dir64_count",
    )
    mismatches: List[Dict[str, Any]] = []
    for fld in fields_all:
        if not (std[fld] == pef[fld] == lif[fld]):
            mismatches.append({
                "field": fld,
                "stdlib": std[fld],
                "pefile": pef[fld],
                "lief": lif[fld],
            })
    imphash_match = std["imphash"] == pef["imphash"]
    if not imphash_match:
        mismatches.append({
            "field": "imphash",
            "stdlib": std["imphash"],
            "pefile": pef["imphash"],
            "lief": None,
        })

    notes: List[str] = []
    if std["delay_import_count"] > 0:
        notes.append("lief_delay_import_read_error_warning_emitted_but_parsed_1_entry")
    if dll_path.name == "toy_eh_demo.dll":
        notes.append("lief_requires_parse_exceptions_true_for_pdata")

    return {
        "dll": str(dll_path.relative_to(_ROOT_DIR)) if dll_path.is_relative_to(_ROOT_DIR) else dll_path.name,
        "all_agree": len(mismatches) == 0,
        "imphash_match": imphash_match,
        "mismatches": mismatches,
        "notes": notes,
        "stdlib": _fmt_metrics(std),
        "pefile": _fmt_metrics(pef),
        "lief": _fmt_metrics(lif),
    }


def crosscheck_corpus(dll_paths: Optional[Sequence[Path]] = None) -> Dict[str, Any]:
    """Cross-validates the fixed 15-DLL Wave-19 corpus (or an explicit list)."""
    import lief
    import pefile

    targets = [_ROOT_DIR / rel for rel in FIXED_W19_DLLS] if dll_paths is None else list(dll_paths)
    results = [crosscheck_dll(p) for p in targets]
    return {
        "schema": "re_lab.pe_parsers_crosscheck.v1",
        "versions": {
            "python": sys.version.split()[0],
            "pefile": pefile.__version__,
            "lief": lief.__version__,
        },
        "dll_count": len(results),
        "all_agree_count": sum(1 for r in results if r["all_agree"]),
        "imphash_match_count": sum(1 for r in results if r["imphash_match"]),
        "total_mismatches": sum(len(r["mismatches"]) for r in results),
        "all_ok": all(r["all_agree"] for r in results),
        "results": results,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI entry point for `--summary`, `--dll <path>`, and `--json`."""
    reexec_rc = _ensure_venv_if_needed(argv)
    if reexec_rc is not None:
        return reexec_rc

    p = argparse.ArgumentParser(description="Cross-validate stdlib PE64 parsers vs pefile & LIEF")
    p.add_argument("--dll", type=Path, default=None, help="Check a single PE64 DLL instead of the fixed 15-DLL corpus")
    p.add_argument("--summary", action="store_true", help="Print compact corpus summary table")
    p.add_argument("--json", action="store_true", help="Emit full JSON report")
    args = p.parse_args(argv)

    rep = crosscheck_corpus([args.dll.resolve()]) if args.dll is not None else crosscheck_corpus()
    if args.json:
        print(json.dumps(rep, indent=2))
    else:
        v = rep["versions"]
        print(
            f"=== PE64 Parser Crosscheck (stdlib vs pefile {v['pefile']} vs LIEF {v['lief']}) "
            f"| agree={rep['all_agree_count']}/{rep['dll_count']} "
            f"| imphash={rep['imphash_match_count']}/{rep['dll_count']} "
            f"| mismatches={rep['total_mismatches']} ==="
        )
        for r in rep["results"]:
            s = r["stdlib"]
            status = "OK" if r["all_agree"] else f"DIFF({len(r['mismatches'])})"
            print(
                f"  {r['dll']:<34} {status:<6} secs={s['num_sections']:2d} "
                f"imp={s['import_dll_count']}/{s['import_func_count']:2d} "
                f"exp={s['export_count']:2d}/fwd={s['forwarder_count']} "
                f"dly={s['delay_import_count']} tls={s['tls_callback_count']} "
                f"pdata={s['pdata_count']:2d}/eh={s['ehandler_count']} "
                f"rsrc={s['rsrc_leaf_count']} d64={s['reloc_dir64_count']:2d} "
                f"imphash={s['imphash']}"
            )
            for m in r["mismatches"]:
                print(f"      MISMATCH {m['field']}: stdlib={m['stdlib']} pefile={m['pefile']} lief={m['lief']}")
    return 0 if rep["all_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
