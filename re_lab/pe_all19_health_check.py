#!/usr/bin/env python3
"""19-DLL Gesundheits-, Imphash- & COFF-Paritaets-Check (Stand Welle 31/32).

Prueft rein lesend ueber die explizite feste Liste aller **19 W31-DLLs**
(16 W27-DLLs aus `pe_all16_regression_matrix.FIXED_16_DLLS` + 3 neue DLLs:
`toy_str_enc_demo.dll`, `toy_vtable_demo.dll`, `toy_enc_vm_demo.dll`;
bewusst ohne `glob()`/`rglob()`):
  - Integritaet, `CheckSum`, Anomalien vs. Info-Hinweise (`pe_integrity_and_clone_cluster`),
  - `Imphash`-Paritaet (`pe_metadata_triage` vs. optional `.venv` `pefile`),
  - COFF-vs-`nm`-Paritaet auf allen 19 DLLs (`pe_coff_symtab_analyzer`),
  - `.pdata`/`EHANDLER`, `.rsrc`, `DIR64`, Peak-Entropie, Code-Caves & `feature_tags`.
"""

from __future__ import annotations

import argparse
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from typing import Any, Optional

LAB_DIR = Path(__file__).resolve().parent
ROOT_DIR = LAB_DIR.parent
VENV_PYTHON = ROOT_DIR / ".venv" / "bin" / "python"

if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

import pe_all16_regression_matrix as pm16  # noqa: E402

NEW_3_W28_W30_DLLS: tuple[str, ...] = (
    "re_lab/toy_str_enc_demo.dll",
    "re_lab/toy_vtable_demo.dll",
    "re_lab/toy_enc_vm_demo.dll",
)

FIXED_19_DLLS: tuple[str, ...] = pm16.FIXED_16_DLLS + NEW_3_W28_W30_DLLS

try:
    import pefile  # type: ignore

    PEFILE_AVAILABLE = True
    PEFILE_VERSION = getattr(pefile, "__version__", "unknown")
except ImportError:
    pefile = None  # type: ignore
    PEFILE_AVAILABLE = False
    PEFILE_VERSION = None


def find_pefile_python() -> Optional[Path]:
    """Liefert den Python-Interpreter mit verfuegbarem `pefile` oder `None`."""
    if PEFILE_AVAILABLE:
        return Path(sys.executable)
    if VENV_PYTHON.is_file():
        return VENV_PYTHON
    return None


def _derive_tags_19(row: dict[str, Any], sec_names: set[str], has_sdk_imp: bool) -> list[str]:
    """Leitet beschreibende Feature-Tags fuer jede der 19 DLLs ab."""
    tags = list(pm16._derive_feature_tags(row, sec_names, has_sdk_imp))
    if row["dll"] == "toy_str_enc_demo.dll":
        tags.append("STRING_ENC")
    elif row["dll"] == "toy_vtable_demo.dll":
        tags.append("VTABLE_DEMO")
    elif row["dll"] == "toy_enc_vm_demo.dll":
        tags.append("ENC_VM_WIPE")
    return tags


def run_all19_health_check() -> dict[str, Any]:
    """Fuehrt den vollstaendigen 19-DLL Gesundheits-, Imphash- und COFF-Paritaets-Check aus."""
    import pe_coff_symtab_analyzer as pcs  # noqa: E402
    import pe_exception_pdata_analyzer as pep  # noqa: E402
    import pe_integrity_and_clone_cluster as pic  # noqa: E402
    import pe_metadata_triage as pmt  # noqa: E402
    import pe_rsrc_parser_and_emu as prr  # noqa: E402
    import pe_section_entropy_atlas as pea  # noqa: E402

    rows: list[dict[str, Any]] = []
    imphash_checked = 0
    imphash_matches = 0
    imphash_clusters: dict[str, list[str]] = defaultdict(list)

    for rel in FIXED_19_DLLS:
        path = ROOT_DIR / rel
        if not path.is_file():
            raise FileNotFoundError(f"Pflicht-DLL fehlt: {rel}")
        raw = path.read_bytes()
        sha12 = hashlib.sha256(raw).hexdigest()[:12]

        integ = pic.audit_dll(path)
        tri = pmt.triage_dll(path)
        pd = pep.analyze_pdata(path)
        ent = pea.analyze_pe_bytes(raw, path.name, window=256, min_cave=16)
        coff = pcs.crosscheck_with_nm(path)

        sec_names = {s["name"] for s in ent["sections"]}
        rsrc_leaves = len(prr.parse_rsrc_tree(raw).get("leaves", [])) if ".rsrc" in sec_names else 0

        stdlib_imphash = tri["imports"]["imphash_md5"]
        imphash_clusters[stdlib_imphash].append(path.name)
        pefile_imphash: Optional[str] = None
        imphash_match: Optional[bool] = None
        has_sdk_imp = False
        if PEFILE_AVAILABLE:
            pe = pefile.PE(data=raw)
            pefile_imphash = pe.get_imphash()
            imphash_match = (pefile_imphash == stdlib_imphash)
            imphash_checked += 1
            if imphash_match:
                imphash_matches += 1
            for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
                if entry.dll.decode("ascii", errors="replace").lower() == "vmprotectsdk64.dll":
                    has_sdk_imp = True
                    break
        else:
            has_sdk_imp = b"VMProtectSDK64.dll" in raw

        largest_cave = max((c["size"] for c in ent["exec_caves"]), default=0)
        peak = ent["peak_section"] or {"section": "-", "entropy": 0.0, "sliding_max": 0.0}

        row: dict[str, Any] = {
            "dll": path.name,
            "path": rel,
            "is_new_since_83": rel in NEW_3_W28_W30_DLLS,
            "size": len(raw),
            "sha256_prefix": sha12,
            "checksum": integ["checksum_stored"],
            "checksum_ok": bool(integ["checksum_ok"]),
            "clean": bool(integ["clean"]),
            "anomalies": list(integ["anomalies"]),
            "exports": int(integ["export_count"]),
            "forwarders": int(integ["forwarder_count"]),
            "delay_imports": int(tri["delay_import_count"]),
            "tls_callbacks": int(integ["tls_callback_count"]),
            "pdata_entries": int(pd["entry_count"]),
            "ehandler_count": int(pd["handler_count"]),
            "rsrc_leaves": rsrc_leaves,
            "dir64_relocs": int(integ["reloc_dir64_count"]),
            "imphash_md5": stdlib_imphash,
            "pefile_imphash_md5": pefile_imphash,
            "imphash_match": imphash_match,
            "coff_text_funcs": int(coff["coff_text_func_count"]),
            "coff_matched_nm": int(coff["matched_coff_funcs_in_nm"]),
            "coff_parity_pct": float(coff["parity_pct"]),
            "coff_parity_ok": bool(coff["parity_ok"]),
            "peak_section": peak["section"],
            "peak_section_h": peak["entropy"],
            "peak_win_h": peak["sliding_max"],
            "largest_code_cave_bytes": largest_cave,
        }
        row["feature_tags"] = _derive_tags_19(row, sec_names, has_sdk_imp)
        rows.append(row)

    clean_count = sum(1 for r in rows if r["clean"])
    cs_ok_count = sum(1 for r in rows if r["checksum_ok"])
    coff_ok_count = sum(1 for r in rows if r["coff_parity_ok"])
    err_warn = sum(1 for r in rows for a in r["anomalies"] if a.get("severity") != "info")
    infos = sum(1 for r in rows for a in r["anomalies"] if a.get("severity") == "info")
    new_3_names = {Path(p).name for p in NEW_3_W28_W30_DLLS}
    return {
        "schema": "re_lab.pe_all19_health_check.v1",
        "dll_count": len(rows),
        "clean_count": clean_count,
        "checksum_ok_count": cs_ok_count,
        "error_warn_anomalies": err_warn,
        "info_notices": infos,
        "pefile_checked": PEFILE_AVAILABLE,
        "pefile_version": PEFILE_VERSION,
        "imphash_checked": imphash_checked,
        "imphash_matches": imphash_matches,
        "imphash_cluster_count": len(imphash_clusters),
        "imphash_clusters": {k: sorted(v) for k, v in sorted(imphash_clusters.items())},
        "coff_parity_ok_count": coff_ok_count,
        "all_clean": (clean_count == len(rows) and err_warn == 0 and cs_ok_count == len(rows)),
        "all_coff_parity_ok": (coff_ok_count == len(rows)),
        "all_imphash_match": (imphash_checked == len(rows) and imphash_matches == len(rows)) if PEFILE_AVAILABLE else None,
        "new_3_delta": [r for r in rows if r["dll"] in new_3_names],
        "dlls": rows,
    }


def render_markdown_table(report: dict[str, Any]) -> str:
    """Rendert die 19-DLL-Gesundheits- und COFF-Paritaetsmatrix als Markdown-Tabelle."""
    lines = [
        "| DLL | Größe (B) | SHA-256 | `CheckSum` | Clean | Exp/Fwd | Dly | TLS | `.pdata`/EH | `.rsrc` | `DIR64` | COFF/`nm` | Peak-H | Cave | Tags |",
        "|---|---:|---|---|---|---:|---:|---:|---:|---:|---:|---|---:|---:|---|",
    ]
    for r in report["dlls"]:
        tags = ", ".join(f"`{t}`" for t in r["feature_tags"]) or "–"
        new_mark = " *(neu)*" if r["is_new_since_83"] else ""
        lines.append(
            f"| `{r['dll']}`{new_mark} | `{r['size']}` | `{r['sha256_prefix']}` | `{r['checksum']}` | "
            f"`{'OK' if r['clean'] else 'ERR'}` | `{r['exports']}/{r['forwarders']}` | `{r['delay_imports']}` | "
            f"`{r['tls_callbacks']}` | `{r['pdata_entries']}/{r['ehandler_count']}` | `{r['rsrc_leaves']}` | "
            f"`{r['dir64_relocs']}` | `{r['coff_matched_nm']}/{r['coff_text_funcs']}` | "
            f"`{r['peak_section']}:{r['peak_section_h']:.2f}` | `{r['largest_code_cave_bytes']}` | {tags} |"
        )
    return "\n".join(lines)


def _print_summary(report: dict[str, Any]) -> None:
    """Gibt eine kompakte Terminal-Zusammenfassung aller 19 DLLs aus."""
    ih_txt = (
        f"pefile-imphash={report['imphash_matches']}/{report['imphash_checked']}"
        if report["pefile_checked"]
        else "pefile=skipped(--no-venv)"
    )
    print(
        f"=== PE64 19-DLL Health Check ({report['dll_count']} DLLs) ===\n"
        f"  clean={report['clean_count']}/{report['dll_count']}, cs_ok={report['checksum_ok_count']}/{report['dll_count']}, "
        f"err_warn={report['error_warn_anomalies']}, info={report['info_notices']}, "
        f"coff_nm={report['coff_parity_ok_count']}/{report['dll_count']}, {ih_txt}, clusters={report['imphash_cluster_count']}"
    )
    print(f"  {'DLL':<26} {'Size':>7} {'CS':<9} {'OK':<3} {'COFF':>6} {'D64':>3} {'PeakH':>6} {'Cave':>4}  Tags")
    for r in report["dlls"]:
        flag = "*" if r["is_new_since_83"] else " "
        print(
            f" {flag}{r['dll']:<26} {r['size']:>7} {r['checksum']:<9} {'OK' if r['clean'] else 'ERR':<3} "
            f"{r['coff_matched_nm']:>2}/{r['coff_text_funcs']:<3} {r['dir64_relocs']:>3} "
            f"{r['peak_section_h']:>6.2f} {r['largest_code_cave_bytes']:>4}  {','.join(r['feature_tags'])}"
        )


def main(argv: Optional[list[str]] = None) -> int:
    """CLI-Einstiegspunkt mit optionaler Delegation an `.venv/bin/python -B`."""
    ap = argparse.ArgumentParser(description="19-DLL Gesundheits-, Imphash- & COFF-Paritaets-Check.")
    ap.add_argument("--summary", action="store_true", help="Kompakte Texttabelle ausgeben")
    ap.add_argument("--markdown", action="store_true", help="Markdown-Tabelle ausgeben")
    ap.add_argument("--no-venv", action="store_true", help="Stdlib-Modus ohne .venv/pefile")
    ap.add_argument("--json", action="store_true", help="Strukturierte JSON-Ausgabe")
    args = ap.parse_args(argv)

    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if not PEFILE_AVAILABLE and not args.no_venv and VENV_PYTHON.is_file():
        proc = subprocess.run([str(VENV_PYTHON), "-B", str(Path(__file__).resolve()), *raw_argv])
        return proc.returncode

    report = run_all19_health_check()
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    elif args.markdown:
        print(render_markdown_table(report))
    else:
        _print_summary(report)
    ok = (
        report["all_clean"]
        and report["all_coff_parity_ok"]
        and (report["all_imphash_match"] in (True, None))
    )
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
