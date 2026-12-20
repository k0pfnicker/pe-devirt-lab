#!/usr/bin/env python3
"""Ein-Befehl-Analysten-Triage-CLI fuer eigene Windows-PE64-DLLs.

Erzeugt fuer eine oder mehrere explizit uebergebene PE64-DLLs (Default: 4
repraesentative Demo-DLLs, bewusst ohne `glob()`/`rglob()`) ein kompaktes
Analysten-Dossier aus bestehenden Read-Only-Analyzern:
  1. Identitaet (`size`, `SHA-256`, `CheckSum`, `Imphash` + optional `pefile`),
  2. Struktur-Audit (`clean`, Fehler-/Warn- vs. Info-Hinweise),
  3. DataDir-Highlights (`Exports`/`Forwarders`/`Delay`/`TLS`/`.pdata`/`EHANDLER`/`.rsrc`/`DIR64`),
  4. Entropie & Code-Caves (`pe_section_entropy_atlas.py`),
  5. Defensive YARA-Style-Signaturtreffer (`pe_yara_style_rules.py`),
  6. Obfuskations-/VM-Top-Funktionen (`pe_obf_heuristic_scorer.py`),
  7. Optional `--dynamic`: Black-Box-VM-Einordnung via `auto_vm_dumper_and_disasm.py`
     (`.venv/`, fehlertolerant bei API-/Delay-Import-abhaengigen Exporten).

Alle DLLs und Altmodule bleiben unveraendert. Im statischen Pfad laeuft das
Werkzeug vollstaendig mit `--no-venv` auf Python-3-Stdlib.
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

# Feste Default-Auswahl (4 verschiedene Archetypen) — kein glob()/rglob()!
DEFAULT_4_DLLS: tuple[str, ...] = (
    "re_lab/toy_fwd_proxy.dll",
    "re_lab/obf_bench.dll",
    "re_lab/toy_stack_vm.dll",
    "re_lab/toy_tls_demo.dll",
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

try:
    import unicorn  # type: ignore  # noqa: F401

    UNICORN_AVAILABLE = True
except ImportError:
    UNICORN_AVAILABLE = False


def find_venv_python() -> Optional[Path]:
    """Liefert `.venv/bin/python`, falls vorhanden, sonst `None`."""
    return VENV_PYTHON if VENV_PYTHON.is_file() else None


def _resolve_dll(spec: str) -> Path:
    """Loest einen uebergebenen DLL-Pfad eindeutig gegen CWD, Root oder `re_lab/` auf."""
    p = Path(spec)
    if p.is_file():
        return p
    if (ROOT_DIR / spec).is_file():
        return ROOT_DIR / spec
    if (LAB_DIR / spec).is_file():
        return LAB_DIR / spec
    raise FileNotFoundError(f"DLL nicht gefunden: {spec}")


def _pick_dynamic_export_and_args(
    exports: list[dict[str, Any]],
    requested_func: Optional[str],
) -> tuple[Optional[str], list[int]]:
    """Waehlt einen nicht-forwarded Export samt sicheren Standard-Argumenten fuer `--dynamic`."""
    non_fwd = [e["name"] for e in exports if not e.get("is_forwarder") and e.get("name")]
    if requested_func:
        target = requested_func
    elif "vm_pure_mix" in non_fwd:
        target = "vm_pure_mix"
    elif "clean_mix" in non_fwd:
        target = "clean_mix"
    elif "tls_get_count" in non_fwd:
        target = "tls_get_count"
    elif non_fwd:
        target = non_fwd[0]
    else:
        return None, []

    if target in ("clean_mix", "mba_mix", "cff_mix", "fn04_mix_disk_params"):
        return target, [511033999360, 497145589760, 0x12345678]
    if target in ("vm_pure_mix", "reg_vm_pure_mix", "nested_vm_mix"):
        return target, [0x12345678]
    if target in ("tls_get_count", "tls_get_log"):
        return target, []
    return target, [0x12345678, 0x23456789, 0]


def _run_dynamic_vm_probe(
    dll_path: Path,
    exports: list[dict[str, Any]],
    requested_func: Optional[str],
) -> dict[str, Any]:
    """Fuehrt optional die Black-Box-VM-Klassifikation via Unicorn 2 fehlertolerant aus."""
    if not UNICORN_AVAILABLE:
        return {
            "status": "unavailable_no_venv",
            "export": None,
            "architecture_label": None,
            "is_vm": None,
            "steps": 0,
            "note": "Unicorn nicht verfuegbar (--no-venv oder fehlende .venv).",
        }
    target, probe_args = _pick_dynamic_export_and_args(exports, requested_func)
    if target is None:
        return {
            "status": "no_non_forwarder_export",
            "export": None,
            "architecture_label": None,
            "is_vm": None,
            "steps": 0,
            "note": "Keine direkt aufrufbare Exportfunktion vorhanden.",
        }
    try:
        import auto_vm_dumper_and_disasm as avd  # noqa: E402

        res = avd.analyze_export_blackbox(dll_path, target, probe_args, max_steps=25000)
        return {
            "status": "ok",
            "export": target,
            "probe_args_hex": [f"0x{a:x}" for a in probe_args],
            "architecture_label": res["architecture_label"],
            "is_vm": bool(res["is_vm"]),
            "steps": int(res["steps"]),
            "total_dispatches": int(res["total_dispatches"]),
            "bytecode_span_count": len(res["bytecode_spans"]),
            "callee_saved_ok": bool(res["callee_saved_ok"]),
            "note": res.get("classification_reason", ""),
        }
    except Exception as exc:  # noqa: BLE001 — bewusste Fehlertoleranz fuer API-/Delay-Exporte
        return {
            "status": "error_or_api_dependent",
            "export": target,
            "architecture_label": None,
            "is_vm": None,
            "steps": 0,
            "note": f"{type(exc).__name__}: {exc}",
        }


def build_dll_dossier(
    dll_path: Path,
    *,
    run_dynamic: bool = False,
    dynamic_func: Optional[str] = None,
) -> dict[str, Any]:
    """Erstellt ein vollstaendiges Analysten-Dossier fuer eine einzelne PE64-DLL."""
    import pe_exception_pdata_analyzer as pep  # noqa: E402
    import pe_integrity_and_clone_cluster as pic  # noqa: E402
    import pe_metadata_triage as pmt  # noqa: E402
    import pe_obf_heuristic_scorer as pobf  # noqa: E402
    import pe_rsrc_parser_and_emu as prr  # noqa: E402
    import pe_section_entropy_atlas as pea  # noqa: E402
    import pe_yara_style_rules as pyara  # noqa: E402

    raw = dll_path.read_bytes()
    sha256_full = hashlib.sha256(raw).hexdigest()
    integ = pic.audit_dll(dll_path)
    tri = pmt.triage_dll(dll_path)
    pd = pep.analyze_pdata(dll_path)
    ent = pea.analyze_pe_bytes(raw, dll_path.name, window=256, min_cave=16)
    yara = pyara.scan_file(dll_path)
    obf = pobf.score_dll(dll_path)

    sec_names = {s["name"] for s in ent["sections"]}
    rsrc_leaves = len(prr.parse_rsrc_tree(raw).get("leaves", [])) if ".rsrc" in sec_names else 0

    stdlib_imphash = tri["imports"]["imphash_md5"]
    pefile_imphash: Optional[str] = None
    imphash_match: Optional[bool] = None
    if PEFILE_AVAILABLE:
        pefile_imphash = pefile.PE(data=raw).get_imphash()
        imphash_match = (pefile_imphash == stdlib_imphash)

    err_warn = [a for a in integ["anomalies"] if a.get("severity") != "info"]
    infos = [a for a in integ["anomalies"] if a.get("severity") == "info"]
    top_funcs = [
        {
            "function": f["function"],
            "score": f["score"],
            "classification": f["classification"],
            "exported": bool(f["exported"]),
        }
        for f in sorted(obf["functions"], key=lambda x: x["score"], reverse=True)[:3]
    ]
    largest_cave = max((c["size"] for c in ent["exec_caves"]), default=0)

    dossier: dict[str, Any] = {
        "identity": {
            "dll": dll_path.name,
            "path": str(dll_path),
            "size": len(raw),
            "sha256_prefix": sha256_full[:16],
            "checksum": integ["checksum_stored"],
            "checksum_ok": bool(integ["checksum_ok"]),
            "imphash_md5": stdlib_imphash,
            "pefile_imphash_md5": pefile_imphash,
            "imphash_match": imphash_match,
        },
        "audit": {
            "clean": bool(integ["clean"]),
            "error_warn_count": len(err_warn),
            "info_count": len(infos),
            "anomalies": list(integ["anomalies"]),
        },
        "directories": {
            "exports": int(integ["export_count"]),
            "forwarders": int(integ["forwarder_count"]),
            "delay_imports": int(tri["delay_import_count"]),
            "tls_callbacks": int(integ["tls_callback_count"]),
            "pdata_entries": int(pd["entry_count"]),
            "ehandler_count": int(pd["handler_count"]),
            "rsrc_leaves": rsrc_leaves,
            "dir64_relocs": int(integ["reloc_dir64_count"]),
        },
        "entropy_and_caves": {
            "peak_section": ent["peak_section"]["section"] if ent["peak_section"] else "-",
            "peak_section_h": ent["peak_section"]["entropy"] if ent["peak_section"] else 0.0,
            "peak_win_h": ent["peak_section"]["sliding_max"] if ent["peak_section"] else 0.0,
            "exec_cave_count": int(ent["exec_cave_count"]),
            "exec_cave_total_bytes": int(ent["exec_cave_total_bytes"]),
            "largest_code_cave_bytes": largest_cave,
        },
        "yara_hits": list(yara["matched_rules"]),
        "obfuscation": {
            "dll_score": obf["dll_score"],
            "top_function": obf["top_function"],
            "top_classification": obf["top_classification"],
            "function_count": int(obf["function_count"]),
            "top_functions": top_funcs,
        },
    }
    if run_dynamic:
        dossier["dynamic_vm"] = _run_dynamic_vm_probe(dll_path, integ["exports"], dynamic_func)
    return dossier


def render_dossier_markdown(dossier: dict[str, Any]) -> str:
    """Rendert ein einzelnes Analysten-Dossier als uebersichtlichen Markdown-Abschnitt."""
    ident = dossier["identity"]
    aud = dossier["audit"]
    dd = dossier["directories"]
    ec = dossier["entropy_and_caves"]
    obf = dossier["obfuscation"]
    yara = ", ".join(f"`{r}`" for r in dossier["yara_hits"]) or "*(keine)*"
    top_str = "; ".join(
        f"`{f['function']}`={f['score']:.1f} (`{f['classification']}`)" for f in obf["top_functions"]
    )
    ih_txt = f"`{ident['imphash_md5']}`"
    if ident["imphash_match"] is True:
        ih_txt += " (`pefile` OK)"

    lines = [
        f"### Dossier: `{ident['dll']}`",
        "",
        "| Sektion | Befund |",
        "|---|---|",
        f"| **Identität** | `{ident['size']} B`, `SHA-256={ident['sha256_prefix']}…`, `CheckSum={ident['checksum']}` (`ok={ident['checksum_ok']}`), `Imphash`={ih_txt} |",
        f"| **Struktur-Audit** | `clean={aud['clean']}`, `err_warn={aud['error_warn_count']}`, `info={aud['info_count']}` |",
        f"| **DataDirectories** | `Exp/Fwd={dd['exports']}/{dd['forwarders']}`, `Delay={dd['delay_imports']}`, `TLS={dd['tls_callbacks']}`, `.pdata/EH={dd['pdata_entries']}/{dd['ehandler_count']}`, `.rsrc={dd['rsrc_leaves']}`, `DIR64={dd['dir64_relocs']}` |",
        f"| **Entropie / Caves** | Peak `{ec['peak_section']}`: `H={ec['peak_section_h']:.4f}` (`win_max={ec['peak_win_h']:.4f}`), Caves=`{ec['exec_cave_count']}` (`{ec['exec_cave_total_bytes']} B`, max `{ec['largest_code_cave_bytes']} B`) |",
        f"| **YARA-Signaturen** | {yara} |",
        f"| **Obf-/VM-Scorer** | `dll_score={obf['dll_score']}` (`{obf['top_classification']}`): {top_str} |",
    ]
    if "dynamic_vm" in dossier:
        dv = dossier["dynamic_vm"]
        if dv["status"] == "ok":
            lines.append(
                f"| **Dynamic VM (`--dynamic`)** | `{dv['export']}` → **`{dv['architecture_label']}`** (`is_vm={dv['is_vm']}`, `steps={dv['steps']}`, `dispatches={dv['total_dispatches']}`, `bc_spans={dv['bytecode_span_count']}`) |"
            )
        else:
            lines.append(f"| **Dynamic VM (`--dynamic`)** | `{dv['status']}` (`{dv['export']}`): `{dv['note']}` |")
    return "\n".join(lines)


def _print_text_dossier(dossier: dict[str, Any]) -> None:
    """Gibt ein kompaktes Analysten-Dossier im Terminal-Textformat aus."""
    ident = dossier["identity"]
    aud = dossier["audit"]
    dd = dossier["directories"]
    ec = dossier["entropy_and_caves"]
    obf = dossier["obfuscation"]
    print(f"=== Dossier: {ident['dll']} ({ident['size']} B, CS={ident['checksum']}, SHA={ident['sha256_prefix']}...) ===")
    print(
        f"  Audit: clean={aud['clean']} err_warn={aud['error_warn_count']} info={aud['info_count']} | "
        f"Imphash={ident['imphash_md5']} (pefile_match={ident['imphash_match']})"
    )
    print(
        f"  Dirs:  Exp/Fwd={dd['exports']}/{dd['forwarders']} Delay={dd['delay_imports']} TLS={dd['tls_callbacks']} "
        f".pdata/EH={dd['pdata_entries']}/{dd['ehandler_count']} .rsrc={dd['rsrc_leaves']} DIR64={dd['dir64_relocs']}"
    )
    print(
        f"  Ent:   {ec['peak_section']} H={ec['peak_section_h']:.4f} (win_max={ec['peak_win_h']:.4f}) | "
        f"Caves={ec['exec_cave_count']} ({ec['exec_cave_total_bytes']} B, max {ec['largest_code_cave_bytes']} B)"
    )
    print(f"  YARA:  {dossier['yara_hits']}")
    print(f"  Score: {obf['dll_score']} ({obf['top_classification']}, top={obf['top_function']})")
    if "dynamic_vm" in dossier:
        dv = dossier["dynamic_vm"]
        print(
            f"  DynVM: status={dv['status']} export={dv['export']} label={dv['architecture_label']} "
            f"is_vm={dv['is_vm']} steps={dv['steps']}"
        )


def main(argv: Optional[list[str]] = None) -> int:
    """CLI-Einstiegspunkt mit optionaler Delegation an `.venv/bin/python -B`."""
    ap = argparse.ArgumentParser(description="Ein-Befehl-Analysten-Triage-CLI fuer eigene PE64-DLLs.")
    ap.add_argument("--dll", action="append", default=None, help="Pfad zur PE64-DLL (mehrfach angebbar)")
    ap.add_argument("--dynamic", action="store_true", help="Zusaetzlich Black-Box-VM-Probe via Unicorn 2 ausfuehren")
    ap.add_argument("--dynamic-func", type=str, default=None, help="Optionaler Exportname fuer --dynamic")
    ap.add_argument("--markdown", action="store_true", help="Ausgabe als Markdown-Dossiers")
    ap.add_argument("--no-venv", action="store_true", help="Reiner Stdlib-Modus ohne .venv-Delegation")
    ap.add_argument("--json", action="store_true", help="Strukturierte JSON-Ausgabe")
    args = ap.parse_args(argv)

    raw_argv = list(sys.argv[1:] if argv is None else argv)
    need_venv = (not PEFILE_AVAILABLE) or (args.dynamic and not UNICORN_AVAILABLE)
    if need_venv and not args.no_venv and VENV_PYTHON.is_file():
        proc = subprocess.run([str(VENV_PYTHON), "-B", str(Path(__file__).resolve()), *raw_argv])
        return proc.returncode

    targets = args.dll if args.dll else list(DEFAULT_4_DLLS)
    dossiers = [
        build_dll_dossier(_resolve_dll(t), run_dynamic=args.dynamic, dynamic_func=args.dynamic_func)
        for t in targets
    ]
    report = {
        "schema": "re_lab.pe_one_shot_triage.v1",
        "dll_count": len(dossiers),
        "dynamic_requested": bool(args.dynamic),
        "pefile_checked": PEFILE_AVAILABLE,
        "unicorn_available": UNICORN_AVAILABLE,
        "all_clean": all(d["audit"]["clean"] for d in dossiers),
        "dossiers": dossiers,
    }
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    elif args.markdown:
        print("\n\n".join(render_dossier_markdown(d) for d in dossiers))
    else:
        for d in dossiers:
            _print_text_dossier(d)
    return 0 if report["all_clean"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
