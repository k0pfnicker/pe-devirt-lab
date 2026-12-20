#!/usr/bin/env python3
"""16-DLL Gesundheits-, Feature- & Regressions-Matrix (Stand Welle 27/28).

Aggregiert rein lesend ueber die feste Liste aller **16 W27-DLLs** (15 W19-DLLs
+ `toy_multistage_demo.dll`, bewusst ohne `glob()`/`rglob()`) unsere
bestehenden Analyzer:
  - `pe_integrity_and_clone_cluster.py` (CheckSum, Anomalien, Exports, DIR64),
  - `pe_metadata_triage.py` (Delay-Imports, Imphash),
  - `pe_exception_pdata_analyzer.py` (`.pdata`-Eintraege, `UNW_FLAG_EHANDLER`),
  - `pe_rsrc_parser_and_emu.py` (`.rsrc`-Blaetter),
  - `pe_section_entropy_atlas.py` (Peak-Section-Entropie, groesster Code-Cave),
  - optional `pefile` aus `.venv/` fuer unabhaengige `get_imphash()`-Paritaet.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from typing import Any, Optional

LAB_DIR = Path(__file__).resolve().parent
ROOT_DIR = LAB_DIR.parent
VENV_PYTHON = ROOT_DIR / ".venv" / "bin" / "python"

# Feste 16-DLL-Liste (15 W19-DLLs + toy_multistage_demo.dll) — kein glob()/rglob()!
FIXED_16_DLLS: tuple[str, ...] = (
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
    "re_lab/toy_multistage_demo.dll",
)

if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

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


def _derive_feature_tags(rec: dict[str, Any], sec_names: set[str], has_sdk_imp: bool) -> list[str]:
    """Leitet aussagekraeftige Feature-Tags aus den gemessenen PE-Merkmalen ab."""
    tags: list[str] = []
    if rec["tls_callbacks"] > 2:
        tags.append("TLS_CUSTOM")
    if rec["delay_imports"] > 0:
        tags.append("DELAY_IMPORT")
    if rec["forwarders"] > 0:
        tags.append("FORWARDER")
    if rec["ehandler_count"] > 0:
        tags.append("SEH_EHANDLER")
    if rec["rsrc_leaves"] > 0:
        tags.append("RSRC")
    if has_sdk_imp:
        tags.append("SDK_MARKERS")
    if ".payld" in sec_names:
        tags.append("PACKED_PAYLD")
    if rec["largest_code_cave_bytes"] >= 16:
        tags.append("CODE_CAVE")
    if rec["dll"] == "toy_multistage_demo.dll":
        tags.append("MULTISTAGE_WIPE")
    return tags


def build_all16_matrix() -> dict[str, Any]:
    """Erstellt die vollstaendige 16-DLL-Gesundheits-, Feature- und Regressions-Matrix."""
    import pe_exception_pdata_analyzer as pep  # noqa: E402
    import pe_integrity_and_clone_cluster as pic  # noqa: E402
    import pe_metadata_triage as pmt  # noqa: E402
    import pe_rsrc_parser_and_emu as prr  # noqa: E402
    import pe_section_entropy_atlas as pea  # noqa: E402

    rows: list[dict[str, Any]] = []
    imphash_matches = 0
    imphash_checked = 0

    for rel in FIXED_16_DLLS:
        path = ROOT_DIR / rel
        if not path.is_file():
            raise FileNotFoundError(f"Pflicht-DLL fehlt: {rel}")
        raw = path.read_bytes()
        sha12 = hashlib.sha256(raw).hexdigest()[:12]

        integ = pic.audit_dll(path)
        tri = pmt.triage_dll(path)
        pd = pep.analyze_pdata(path)
        ent = pea.analyze_pe_bytes(raw, path.name, window=256, min_cave=16)

        sec_names = {s["name"] for s in ent["sections"]}
        rsrc_leaves = 0
        if ".rsrc" in sec_names:
            rsrc_res = prr.parse_rsrc_tree(raw)
            rsrc_leaves = len(rsrc_res.get("leaves", []))

        stdlib_imphash = tri["imports"]["imphash_md5"]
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
            "peak_section": peak["section"],
            "peak_section_h": peak["entropy"],
            "peak_win_h": peak["sliding_max"],
            "largest_code_cave_bytes": largest_cave,
        }
        row["feature_tags"] = _derive_feature_tags(row, sec_names, has_sdk_imp)
        rows.append(row)

    clean_count = sum(1 for r in rows if r["clean"])
    error_warn_anomalies = sum(
        1 for r in rows for a in r["anomalies"] if a.get("severity") != "info"
    )
    info_notices = sum(
        1 for r in rows for a in r["anomalies"] if a.get("severity") == "info"
    )
    return {
        "schema": "re_lab.pe_all16_regression_matrix.v1",
        "dll_count": len(rows),
        "clean_count": clean_count,
        "error_warn_anomalies": error_warn_anomalies,
        "info_notices": info_notices,
        "pefile_checked": PEFILE_AVAILABLE,
        "pefile_version": PEFILE_VERSION,
        "imphash_checked": imphash_checked,
        "imphash_matches": imphash_matches,
        "all_clean": (clean_count == len(rows) and error_warn_anomalies == 0),
        "all_imphash_match": (imphash_checked == len(rows) and imphash_matches == len(rows)) if PEFILE_AVAILABLE else None,
        "dlls": rows,
    }


def render_markdown_table(matrix: dict[str, Any]) -> str:
    """Rendert die 16-DLL-Matrix als kompakte GitHub-Markdown-Tabelle."""
    lines = [
        "| DLL | Größe (B) | SHA-256 | `CheckSum` | Clean | Exp/Fwd | Dly | TLS | `.pdata`/EH | `.rsrc` | `DIR64` | Peak-H | Cave (B) | Feature-Tags |",
        "|---|---:|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|",
    ]
    for r in matrix["dlls"]:
        tags = ", ".join(f"`{t}`" for t in r["feature_tags"]) or "–"
        lines.append(
            f"| `{r['dll']}` | `{r['size']}` | `{r['sha256_prefix']}` | `{r['checksum']}` | "
            f"`{'OK' if r['clean'] else 'ERR'}` | `{r['exports']}/{r['forwarders']}` | `{r['delay_imports']}` | "
            f"`{r['tls_callbacks']}` | `{r['pdata_entries']}/{r['ehandler_count']}` | `{r['rsrc_leaves']}` | "
            f"`{r['dir64_relocs']}` | `{r['peak_section']}:{r['peak_section_h']:.2f}` | "
            f"`{r['largest_code_cave_bytes']}` | {tags} |"
        )
    return "\n".join(lines)


def _print_summary(matrix: dict[str, Any]) -> None:
    """Gibt eine kompakte tabellarische Terminal-Uebersicht aus."""
    ih_info = (
        f"pefile-imphash={matrix['imphash_matches']}/{matrix['imphash_checked']}"
        if matrix["pefile_checked"]
        else "pefile=skipped(--no-venv)"
    )
    print(
        f"=== PE64 16-DLL Regression Matrix ({matrix['dll_count']} DLLs) ===\n"
        f"  clean={matrix['clean_count']}/{matrix['dll_count']}, "
        f"err_warn={matrix['error_warn_anomalies']}, info={matrix['info_notices']}, {ih_info}"
    )
    print(f"  {'DLL':<26} {'Size':>7} {'CS':<9} {'OK':<4} {'E/F':>5} {'Dly':>3} {'TLS':>3} {'PD/EH':>6} {'RS':>2} {'D64':>3} {'PeakH':>6} {'Cave':>4}  Tags")
    for r in matrix["dlls"]:
        print(
            f"  {r['dll']:<26} {r['size']:>7} {r['checksum']:<9} {'OK' if r['clean'] else 'ERR':<4} "
            f"{r['exports']}/{r['forwarders']:<3} {r['delay_imports']:>3} {r['tls_callbacks']:>3} "
            f"{r['pdata_entries']:>2}/{r['ehandler_count']:<3} {r['rsrc_leaves']:>2} {r['dir64_relocs']:>3} "
            f"{r['peak_section_h']:>6.2f} {r['largest_code_cave_bytes']:>4}  {','.join(r['feature_tags'])}"
        )


def main(argv: Optional[list[str]] = None) -> int:
    """CLI-Einstiegspunkt mit optionaler Delegation an `.venv/bin/python -B`."""
    ap = argparse.ArgumentParser(description="16-DLL Gesundheits-, Feature- & Regressions-Matrix.")
    ap.add_argument("--summary", action="store_true", help="Kompakte Texttabelle ausgeben")
    ap.add_argument("--markdown", action="store_true", help="Markdown-Tabelle ausgeben")
    ap.add_argument("--no-venv", action="store_true", help="Stdlib-Modus ohne .venv/pefile")
    ap.add_argument("--json", action="store_true", help="Strukturierte JSON-Ausgabe")
    args = ap.parse_args(argv)

    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if not PEFILE_AVAILABLE and not args.no_venv and VENV_PYTHON.is_file():
        proc = subprocess.run([str(VENV_PYTHON), "-B", str(Path(__file__).resolve()), *raw_argv])
        return proc.returncode

    matrix = build_all16_matrix()
    if args.json:
        print(json.dumps(matrix, indent=2, ensure_ascii=False))
    elif args.markdown:
        print(render_markdown_table(matrix))
    else:
        _print_summary(matrix)
    ok = matrix["all_clean"] and (matrix["all_imphash_match"] in (True, None))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
