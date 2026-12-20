#!/usr/bin/env python3
"""4-Signal-Funktionsgrenzen-Konsens & P/R/F1-Analyzer fuer gestrippte PE64-DLLs.

Extrahiert rein symbolfrei (nur PE-Bytes + `Capstone 5`, ohne COFF-Symtab und
ohne `nm` in den Signalen) vier unabhaengige Start-RVA-Signale im `.text`-Bereich:
  - `S1`: **Export Directory** (Code-Exporte, ohne Forwarder),
  - `S2`: **`.pdata`** (`RUNTIME_FUNCTION.BeginAddress`),
  - `S3`: **Direkte `call rel32`-Ziele** in `.text` (via `Capstone 5`),
  - `S4`: **`.reloc` `DIR64`-Codezeiger** (VTables, TLS-Callbacks, Handler).

Bewertet `S1..S4`, `UNION (S1|S2|S3|S4)` und `CONSENSUS (>= 2 Signale)` per
Precision / Recall / F1 gegen das read-only `x86_64-w64-mingw32-nm`-Orakel
(nur fuer die Metrikberechnung!). Beweist mit `--strip-check` in einem
`TemporaryDirectory`, dass alle 4 Signale `strip --strip-all` mit `Delta = 0`
ueberleben.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
from typing import Any, Optional

LAB_DIR = Path(__file__).resolve().parent
ROOT_DIR = LAB_DIR.parent
VENV_PYTHON = ROOT_DIR / ".venv" / "bin" / "python"

# Feste 8-DLL-Liste aus Welle 31 (#333) — bewusst ohne glob()/rglob()!
FIXED_8_DLLS: tuple[str, ...] = (
    "vmp_c_demo_sdk.dll",
    "re_lab/obf_bench.dll",
    "re_lab/toy_stack_vm.dll",
    "re_lab/toy_reg_vm.dll",
    "re_lab/toy_nested_vm_demo.dll",
    "re_lab/toy_vtable_demo.dll",
    "re_lab/toy_tls_demo.dll",
    "re_lab/toy_eh_demo.dll",
)

STRIP_CHECK_DLLS: tuple[str, ...] = (
    "vmp_c_demo_sdk.dll",
    "re_lab/toy_vtable_demo.dll",
)

if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

try:
    import capstone  # type: ignore

    CAPSTONE_AVAILABLE = True
    CAPSTONE_VERSION = capstone.__version__
except ImportError:
    capstone = None  # type: ignore
    CAPSTONE_AVAILABLE = False
    CAPSTONE_VERSION = None


def find_capstone_python() -> Optional[Path]:
    """Liefert den Python-Interpreter mit verfuegbarem `capstone` oder `None`."""
    if CAPSTONE_AVAILABLE:
        return Path(sys.executable)
    if VENV_PYTHON.is_file():
        return VENV_PYTHON
    return None


def _parse_pe_sections_and_dirs(data: bytes) -> dict[str, Any]:
    """Parst PE32+-Header, Sections und benoetigte DataDirectories rein mit `struct`."""
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    nsec = struct.unpack_from("<H", data, e_lfanew + 6)[0]
    opt_sz = struct.unpack_from("<H", data, e_lfanew + 20)[0]
    opt_off = e_lfanew + 24
    image_base = struct.unpack_from("<Q", data, opt_off + 24)[0]
    dd_off = opt_off + 112
    exp_rva, exp_sz = struct.unpack_from("<II", data, dd_off)
    pdata_rva, pdata_sz = struct.unpack_from("<II", data, dd_off + 3 * 8)
    reloc_rva, reloc_sz = struct.unpack_from("<II", data, dd_off + 5 * 8)

    sh_off = opt_off + opt_sz
    sections: list[dict[str, Any]] = []
    for i in range(nsec):
        off = sh_off + i * 40
        name = data[off : off + 8].split(b"\x00", 1)[0].decode("ascii", errors="replace")
        vsize, va, rsize, roff = struct.unpack_from("<IIII", data, off + 8)
        sections.append({"name": name, "vsize": vsize, "va": va, "rsize": rsize, "roff": roff})

    text_sec = next((s for s in sections if s["name"] == ".text"), None)
    if text_sec is None:
        raise ValueError("Keine .text-Section gefunden")

    def rva_to_off(rva: int) -> Optional[int]:
        """Rechnet eine RVA in einen gueltigen Datei-Offset um."""
        for s in sections:
            if s["va"] <= rva < s["va"] + max(s["vsize"], s["rsize"]):
                cand = s["roff"] + (rva - s["va"])
                if cand < s["roff"] + s["rsize"] and cand < len(data):
                    return cand
        return None

    return {
        "image_base": image_base,
        "exp_rva": exp_rva,
        "exp_sz": exp_sz,
        "pdata_rva": pdata_rva,
        "pdata_sz": pdata_sz,
        "reloc_rva": reloc_rva,
        "reloc_sz": reloc_sz,
        "text_sec": text_sec,
        "text_lo": text_sec["va"],
        "text_hi": text_sec["va"] + text_sec["vsize"],
        "rva_to_off": rva_to_off,
    }


def extract_signals_symbol_free(data: bytes) -> dict[str, Any]:
    """Extrahiert die 4 symbolfreien Start-RVA-Signale `S1..S4` aus rohen PE64-Bytes."""
    pe = _parse_pe_sections_and_dirs(data)
    image_base = pe["image_base"]
    text_lo = pe["text_lo"]
    text_hi = pe["text_hi"]
    rva_to_off = pe["rva_to_off"]
    ts = pe["text_sec"]

    # S1: Export Directory (Code-Exporte ohne Forwarder)
    s1: set[int] = set()
    if pe["exp_rva"] and pe["exp_sz"]:
        eoff = rva_to_off(pe["exp_rva"])
        if eoff is not None and eoff + 40 <= len(data):
            n_funcs, _n_names, addr_f = struct.unpack_from("<III", data, eoff + 20)
            # addr_f liegt bei Offset +28 im IMAGE_EXPORT_DIRECTORY (bereits ueber <III ab +20: +20=nF, +24=nN, +28=aF)
            foff = rva_to_off(addr_f)
            if foff is not None:
                for i in range(n_funcs):
                    if foff + (i + 1) * 4 > len(data):
                        break
                    frva = struct.unpack_from("<I", data, foff + i * 4)[0]
                    if frva and not (pe["exp_rva"] <= frva < pe["exp_rva"] + pe["exp_sz"]):
                        if text_lo <= frva < text_hi:
                            s1.add(frva)

    # S2: .pdata RUNTIME_FUNCTION.BeginAddress
    s2: set[int] = set()
    if pe["pdata_rva"] and pe["pdata_sz"]:
        poff = rva_to_off(pe["pdata_rva"])
        if poff is not None:
            for off in range(poff, min(poff + pe["pdata_sz"], len(data) - 11), 12):
                begin_rva = struct.unpack_from("<I", data, off)[0]
                if text_lo <= begin_rva < text_hi:
                    s2.add(begin_rva)

    # S3: Direkte call rel32-Ziele in .text (via Capstone 5; Fallback: konservativer 0xE8-Scan)
    s3: set[int] = set()
    code_bytes = data[ts["roff"] : ts["roff"] + ts["vsize"]]
    if CAPSTONE_AVAILABLE:
        from capstone import CS_ARCH_X86, CS_GRP_CALL, CS_MODE_64, Cs
        from capstone.x86 import X86_OP_IMM

        md = Cs(CS_ARCH_X86, CS_MODE_64)
        md.detail = True
        # Linearer Disassembly-Start an bekannten S1/S2-Grenzen + Fallback bei Luecken
        for ins in md.disasm(code_bytes, image_base + text_lo):
            if CS_GRP_CALL in ins.groups and ins.operands and ins.operands[0].type == X86_OP_IMM:
                tgt_rva = int(ins.operands[0].imm) - image_base
                if text_lo <= tgt_rva < text_hi:
                    s3.add(tgt_rva)
        mode_s3 = f"capstone-{CAPSTONE_VERSION}"
    else:
        for i in range(len(code_bytes) - 5):
            if code_bytes[i] == 0xE8:
                rel = struct.unpack_from("<i", code_bytes, i + 1)[0]
                tgt_rva = text_lo + i + 5 + rel
                if text_lo <= tgt_rva < text_hi:
                    s3.add(tgt_rva)
        mode_s3 = "stdlib_e8_fallback"

    # S4: .reloc DIR64-Codezeiger (VTables, TLS-Callbacks, Handler, ...)
    s4: set[int] = set()
    if pe["reloc_rva"] and pe["reloc_sz"]:
        roff = rva_to_off(pe["reloc_rva"])
        if roff is not None:
            cur = roff
            end = min(roff + pe["reloc_sz"], len(data))
            while cur + 8 <= end:
                page_rva, blk_sz = struct.unpack_from("<II", data, cur)
                if blk_sz < 8 or cur + blk_sz > end:
                    break
                for ent_off in range(cur + 8, cur + blk_sz, 2):
                    ent = struct.unpack_from("<H", data, ent_off)[0]
                    rtype = ent >> 12
                    rdelta = ent & 0x0FFF
                    if rtype == 10:  # IMAGE_REL_BASED_DIR64
                        slot_rva = page_rva + rdelta
                        soff = rva_to_off(slot_rva)
                        if soff is not None and soff + 8 <= len(data):
                            ptr = struct.unpack_from("<Q", data, soff)[0]
                            tgt_rva = ptr - image_base
                            if text_lo <= tgt_rva < text_hi:
                                s4.add(tgt_rva)
                cur += blk_sz

    union = s1 | s2 | s3 | s4
    votes: dict[int, int] = {}
    for sig in (s1, s2, s3, s4):
        for rva in sig:
            votes[rva] = votes.get(rva, 0) + 1
    consensus = {rva for rva, cnt in votes.items() if cnt >= 2}

    return {
        "image_base": f"0x{image_base:x}",
        "text_range": [f"0x{text_lo:x}", f"0x{text_hi:x}"],
        "s3_mode": mode_s3,
        "S1_exports": sorted(s1),
        "S2_pdata": sorted(s2),
        "S3_calls": sorted(s3),
        "S4_reloc_dir64": sorted(s4),
        "UNION": sorted(union),
        "CONSENSUS_GE2": sorted(consensus),
    }


def load_nm_ground_truth(dll_path: Path, image_base: int, text_lo: int, text_hi: int) -> tuple[set[int], dict[int, str]]:
    """Liest read-only die `.text`-Funktionsstarts via `nm` (ausschliesslich als Bewertungs-Orakel)."""
    proc = subprocess.run(
        ["x86_64-w64-mingw32-nm", "-n", str(dll_path)],
        capture_output=True,
        text=True,
        check=True,
    )
    gt: set[int] = set()
    names: dict[int, str] = {}
    for line in proc.stdout.splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        addr_hex, sym_type, sym_name = parts[0], parts[1], parts[2]
        if sym_type not in ("T", "t"):
            continue
        if sym_name == ".text" or sym_name.startswith(".weak."):
            continue
        rva = int(addr_hex, 16) - image_base
        if text_lo <= rva < text_hi:
            gt.add(rva)
            if rva not in names or sym_type == "T":
                names[rva] = sym_name
    return gt, names


def compute_prf1(pred: set[int], truth: set[int]) -> dict[str, Any]:
    """Berechnet TP, FP, FN, Precision, Recall und F1 fuer eine Start-RVA-Menge."""
    tp = len(pred & truth)
    fp = len(pred - truth)
    fn = len(truth - pred)
    prec = tp / (tp + fp) if (tp + fp) else 1.0
    rec = tp / (tp + fn) if (tp + fn) else 1.0
    f1 = (2.0 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
    return {
        "pred": len(pred),
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1": round(f1, 4),
    }


def evaluate_dll(dll_path: Path) -> dict[str, Any]:
    """Bewertet alle 4 Signale, Union und Consensus gegen das `nm`-Orakel fuer eine DLL."""
    raw = dll_path.read_bytes()
    pe = _parse_pe_sections_and_dirs(raw)
    sigs = extract_signals_symbol_free(raw)
    gt, gt_names = load_nm_ground_truth(dll_path, pe["image_base"], pe["text_lo"], pe["text_hi"])

    metrics: dict[str, Any] = {}
    for key in ("S1_exports", "S2_pdata", "S3_calls", "S4_reloc_dir64", "UNION", "CONSENSUS_GE2"):
        metrics[key] = compute_prf1(set(sigs[key]), gt)

    union_set = set(sigs["UNION"])
    missed = [
        {"rva": f"0x{r:x}", "name": gt_names.get(r, "?")}
        for r in sorted(gt - union_set)
    ]
    fps = [f"0x{r:x}" for r in sorted(union_set - gt)]
    return {
        "dll": dll_path.name,
        "path": str(dll_path),
        "s3_mode": sigs["s3_mode"],
        "ground_truth_count": len(gt),
        "metrics": metrics,
        "missed_in_union": missed,
        "false_positives_in_union": fps,
    }


def run_strip_check() -> list[dict[str, Any]]:
    """Beweist im `TemporaryDirectory`, dass `S1..S4` `strip --strip-all` mit `Delta=0` ueberleben."""
    rows: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="re_lab_strip_") as td:
        td_path = Path(td)
        for rel in STRIP_CHECK_DLLS:
            src = ROOT_DIR / rel
            dst = td_path / src.name
            shutil.copy2(src, dst)
            before = extract_signals_symbol_free(src.read_bytes())
            subprocess.run(["x86_64-w64-mingw32-strip", "--strip-all", str(dst)], check=True)
            after = extract_signals_symbol_free(dst.read_bytes())
            diffs: dict[str, int] = {}
            for key in ("S1_exports", "S2_pdata", "S3_calls", "S4_reloc_dir64", "UNION", "CONSENSUS_GE2"):
                diffs[key] = len(set(before[key]) ^ set(after[key]))
            rows.append({
                "dll": src.name,
                "size_before": src.stat().st_size,
                "size_after": dst.stat().st_size,
                "union_count": len(before["UNION"]),
                "symmetric_diffs": diffs,
                "delta_zero": all(v == 0 for v in diffs.values()),
            })
    return rows


def _aggregate_micro(dll_rows: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Aggregiert Micro-P/R/F1 ueber alle ausgewerteten DLLs."""
    agg: dict[str, dict[str, Any]] = {}
    for key in ("S1_exports", "S2_pdata", "S3_calls", "S4_reloc_dir64", "UNION", "CONSENSUS_GE2"):
        tp = sum(r["metrics"][key]["tp"] for r in dll_rows)
        fp = sum(r["metrics"][key]["fp"] for r in dll_rows)
        fn = sum(r["metrics"][key]["fn"] for r in dll_rows)
        prec = tp / (tp + fp) if (tp + fp) else 1.0
        rec = tp / (tp + fn) if (tp + fn) else 1.0
        f1 = (2.0 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
        agg[key] = {
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "precision": round(prec, 4),
            "recall": round(rec, 4),
            "f1": round(f1, 4),
        }
    return agg


def _print_summary(report: dict[str, Any]) -> None:
    """Gibt eine kompakte P/R/F1- und Strip-Check-Uebersicht aus."""
    print(
        f"=== PE64 4-Signal Function Boundary Consensus ({report['dll_count']} DLLs, "
        f"s3={report['s3_mode']}, GT={report['total_ground_truth']} Funktionen) ==="
    )
    print(f"  {'Signal':<16} {'TP':>4} {'FP':>4} {'FN':>4} {'Prec':>7} {'Rec':>7} {'F1':>7}")
    for key, m in report["micro_metrics"].items():
        print(
            f"  {key:<16} {m['tp']:>4} {m['fp']:>4} {m['fn']:>4} "
            f"{m['precision']:>7.4f} {m['recall']:>7.4f} {m['f1']:>7.4f}"
        )
    if "strip_check" in report:
        print("  Strip-Check (strip --strip-all):")
        for sc in report["strip_check"]:
            print(
                f"    {sc['dll']:<22} {sc['size_before']:>6} -> {sc['size_after']:>6} B | "
                f"union={sc['union_count']} | delta_zero={sc['delta_zero']} {sc['symmetric_diffs']}"
            )


def main(argv: Optional[list[str]] = None) -> int:
    """CLI-Einstiegspunkt mit optionaler Delegation an `.venv/bin/python -B`."""
    ap = argparse.ArgumentParser(description="4-Signal-Funktionsgrenzen-Konsens fuer gestrippte PE64-DLLs.")
    ap.add_argument("--dll", action="append", default=None, help="Explizite DLL-Pfade (Default: 8 feste DLLs)")
    ap.add_argument("--summary", action="store_true", help="Kompakte Texttabelle ausgeben")
    ap.add_argument("--strip-check", action="store_true", help="Delta=0-Beweis nach strip --strip-all")
    ap.add_argument("--no-venv", action="store_true", help="Stdlib-Modus ohne .venv/Capstone")
    ap.add_argument("--json", action="store_true", help="Strukturierte JSON-Ausgabe")
    args = ap.parse_args(argv)

    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if not CAPSTONE_AVAILABLE and not args.no_venv and VENV_PYTHON.is_file():
        proc = subprocess.run([str(VENV_PYTHON), "-B", str(Path(__file__).resolve()), *raw_argv])
        return proc.returncode

    paths = [Path(p) if Path(p).is_file() else (ROOT_DIR / p) for p in (args.dll or FIXED_8_DLLS)]
    dll_rows = [evaluate_dll(p) for p in paths]
    micro = _aggregate_micro(dll_rows)
    strip_res = run_strip_check() if args.strip_check else None

    report: dict[str, Any] = {
        "schema": "re_lab.pe_func_boundary_consensus.v1",
        "dll_count": len(dll_rows),
        "s3_mode": dll_rows[0]["s3_mode"] if dll_rows else "none",
        "total_ground_truth": sum(r["ground_truth_count"] for r in dll_rows),
        "micro_metrics": micro,
        "dlls": dll_rows,
    }
    if strip_res is not None:
        report["strip_check"] = strip_res
        report["strip_all_delta_zero"] = all(s["delta_zero"] for s in strip_res)

    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        _print_summary(report)
    ok = (strip_res is None) or all(s["delta_zero"] for s in strip_res)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
