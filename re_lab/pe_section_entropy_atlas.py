#!/usr/bin/env python3
"""15-DLL Sliding-Window-Entropie-, Chi2-, Byte-Klassen- & Code-Cave-Atlas.

Reine Python-3-Standardbibliothek (kein `glob()`/`rglob()`, keine externen
Abhaengigkeiten, alle DLLs rein lesend). Analysiert exakt die feste Liste
der 15 eigenen W19-DLLs (#291) pro Section sowie ueber konfigurierbare
gleitende Fenster (`--window`, Default `256` B):
  - Shannon-Entropie (`whole`, `min`, `avg`, `max` inkl. Peak-RVA/-Offset),
  - Chi2-Zufallswert gegen Gleichverteilung (`0.0` bei idealer Uniformitaet),
  - Byte-Klassen-Anteile (`zero`, `ascii_printable`, `high_byte_or_code`),
  - Ausfuehrbare Code-Caves (`0x00`/`0x90`/`0xCC`-Laeufe >= `--min-cave` sowie
    expliziter Trailing-Slack hinter `VirtualSize` bis `SizeOfRawData`).
"""

from __future__ import annotations

import argparse
from collections import Counter
import json
import math
from pathlib import Path
import struct
import sys
from typing import Any, Optional

ROOT_DIR = Path(__file__).resolve().parent.parent

# Feste 15-DLL-Liste aus Welle 26 (#291) — bewusst ohne glob()/rglob()!
FIXED_15_DLLS: tuple[str, ...] = (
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

IMAGE_SCN_MEM_EXECUTE = 0x20000000
CAVE_FILLERS: dict[int, str] = {0x00: "0x00", 0x90: "0x90", 0xCC: "0xcc"}


def compute_entropy_and_chi2(data: bytes) -> tuple[float, float]:
    """Berechnet Shannon-Entropie (`[0, 8]`) und Chi2-Abweichung von Gleichverteilung."""
    n = len(data)
    if n == 0:
        return 0.0, 0.0
    counts = Counter(data)
    ent = 0.0
    for cnt in counts.values():
        p = cnt / n
        ent -= p * math.log2(p)
    expected = n / 256.0
    chi2 = 0.0
    for b in range(256):
        diff = counts.get(b, 0) - expected
        chi2 += (diff * diff) / expected
    return round(ent, 4), round(chi2, 2)


def compute_byte_classes(data: bytes) -> dict[str, float]:
    """Berechnet die Anteile von `zero`, `ascii_printable` und `high_byte_or_code`."""
    n = len(data)
    if n == 0:
        return {"zero": 0.0, "ascii_printable": 0.0, "high_byte_or_code": 0.0}
    zero = 0
    printable = 0
    for b in data:
        if b == 0:
            zero += 1
        elif (0x20 <= b <= 0x7E) or b in (0x09, 0x0A, 0x0D):
            printable += 1
    other = n - zero - printable
    return {
        "zero": round(zero / n, 4),
        "ascii_printable": round(printable / n, 4),
        "high_byte_or_code": round(other / n, 4),
    }


def compute_sliding_entropy(
    data: bytes,
    base_rva: int,
    base_raw_off: int,
    window: int = 256,
) -> dict[str, Any]:
    """Berechnet `min`/`avg`/`max`-Entropie und Peak-Position ueber gleitende Fenster."""
    n = len(data)
    if n == 0:
        return {
            "window_bytes": window,
            "window_count": 0,
            "min": 0.0,
            "avg": 0.0,
            "max": 0.0,
            "peak_rva": f"0x{base_rva:x}",
            "peak_raw_off": f"0x{base_raw_off:x}",
            "peak_chi2": 0.0,
        }
    if n <= window:
        ent, chi2 = compute_entropy_and_chi2(data)
        return {
            "window_bytes": window,
            "window_count": 1,
            "min": ent,
            "avg": ent,
            "max": ent,
            "peak_rva": f"0x{base_rva:x}",
            "peak_raw_off": f"0x{base_raw_off:x}",
            "peak_chi2": chi2,
        }

    stride = max(1, window // 2)
    offsets = list(range(0, n - window + 1, stride))
    tail_off = n - window
    if offsets[-1] != tail_off:
        offsets.append(tail_off)

    min_e = 9.0
    max_e = -1.0
    sum_e = 0.0
    peak_off = 0
    peak_chi2 = 0.0
    for off in offsets:
        chunk = data[off : off + window]
        ent, chi2 = compute_entropy_and_chi2(chunk)
        sum_e += ent
        if ent < min_e:
            min_e = ent
        if ent > max_e:
            max_e = ent
            peak_off = off
            peak_chi2 = chi2

    return {
        "window_bytes": window,
        "window_count": len(offsets),
        "min": round(min_e, 4),
        "avg": round(sum_e / len(offsets), 4),
        "max": round(max_e, 4),
        "peak_rva": f"0x{base_rva + peak_off:x}",
        "peak_raw_off": f"0x{base_raw_off + peak_off:x}",
        "peak_chi2": peak_chi2,
    }


def find_code_caves(
    data: bytes,
    base_rva: int,
    base_raw_off: int,
    vsize: int,
    min_cave: int = 16,
) -> tuple[Optional[dict[str, Any]], list[dict[str, Any]]]:
    """Findet Trailing-Slack hinter `VirtualSize` sowie eingebettete Caves (`>= min_cave`)."""
    raw_len = len(data)
    trailing: Optional[dict[str, Any]] = None
    if raw_len > vsize:
        slack = data[vsize:raw_len]
        if len(slack) >= min_cave and len(set(slack)) == 1 and slack[0] in CAVE_FILLERS:
            trailing = {
                "kind": "trailing_slack",
                "rva": f"0x{base_rva + vsize:x}",
                "raw_off": f"0x{base_raw_off + vsize:x}",
                "size": len(slack),
                "fill_byte": CAVE_FILLERS[slack[0]],
            }

    caves: list[dict[str, Any]] = []
    i = 0
    while i < raw_len:
        b = data[i]
        if b in CAVE_FILLERS:
            j = i + 1
            while j < raw_len and data[j] == b:
                j += 1
            run_len = j - i
            if run_len >= min_cave:
                kind = "trailing_run" if (i <= vsize and j == raw_len and raw_len > vsize) else "interior"
                caves.append({
                    "kind": kind,
                    "rva": f"0x{base_rva + i:x}",
                    "raw_off": f"0x{base_raw_off + i:x}",
                    "size": run_len,
                    "fill_byte": CAVE_FILLERS[b],
                })
            i = j
        else:
            i += 1
    return trailing, caves


def analyze_pe_bytes(
    data: bytes,
    label: str,
    *,
    window: int = 256,
    min_cave: int = 16,
) -> dict[str, Any]:
    """Analysiert alle PE32+-Sections einer In-Memory-DLL auf Entropie, Chi2 und Caves."""
    if len(data) < 0x100 or data[:2] != b"MZ":
        raise ValueError(f"Ungueltiger MZ-Header in {label}")
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        raise ValueError(f"Fehlende PE-Signatur in {label}")
    nsec = struct.unpack_from("<H", data, e_lfanew + 6)[0]
    opt_sz = struct.unpack_from("<H", data, e_lfanew + 20)[0]
    opt_off = e_lfanew + 24
    sh_off = opt_off + opt_sz

    sections: list[dict[str, Any]] = []
    exec_caves: list[dict[str, Any]] = []
    peak_sec: Optional[dict[str, Any]] = None

    for idx in range(nsec):
        off = sh_off + idx * 40
        sec_name = data[off : off + 8].split(b"\x00", 1)[0].decode("ascii", errors="replace")
        vsize, va, rsize, roff = struct.unpack_from("<IIII", data, off + 8)
        chars = struct.unpack_from("<I", data, off + 36)[0]
        is_exec = bool(chars & IMAGE_SCN_MEM_EXECUTE)
        blob = data[roff : roff + rsize] if (roff and rsize and roff + rsize <= len(data)) else b""

        ent, chi2 = compute_entropy_and_chi2(blob)
        bcls = compute_byte_classes(blob)
        win_stats = compute_sliding_entropy(blob, va, roff, window=window)
        trailing_slack: Optional[dict[str, Any]] = None
        caves: list[dict[str, Any]] = []
        if is_exec and blob:
            trailing_slack, caves = find_code_caves(blob, va, roff, vsize, min_cave=min_cave)
            for cv in caves:
                exec_caves.append({"dll": label, "section": sec_name, **cv})

        sec_entry = {
            "name": sec_name,
            "rva": f"0x{va:x}",
            "vsize": vsize,
            "raw_off": f"0x{roff:x}",
            "raw_size": rsize,
            "executable": is_exec,
            "entropy": ent,
            "chi2": chi2,
            "byte_classes": bcls,
            "sliding": win_stats,
            "trailing_slack": trailing_slack,
            "code_cave_count": len(caves),
            "code_caves": caves,
        }
        sections.append(sec_entry)
        if blob and (peak_sec is None or win_stats["max"] > peak_sec["sliding_max"]):
            peak_sec = {
                "section": sec_name,
                "entropy": ent,
                "chi2": chi2,
                "sliding_max": win_stats["max"],
                "peak_rva": win_stats["peak_rva"],
            }

    return {
        "dll": label,
        "size": len(data),
        "section_count": nsec,
        "peak_section": peak_sec,
        "exec_cave_count": len(exec_caves),
        "exec_cave_total_bytes": sum(c["size"] for c in exec_caves),
        "exec_caves": exec_caves,
        "sections": sections,
    }


def analyze_fixed_15_atlas(*, window: int = 256, min_cave: int = 16) -> dict[str, Any]:
    """Erstellt den vollstaendigen Entropie- und Code-Cave-Atlas ueber die 15 festen DLLs."""
    dll_rows: list[dict[str, Any]] = []
    all_caves: list[dict[str, Any]] = []
    global_peak: Optional[dict[str, Any]] = None

    for rel in FIXED_15_DLLS:
        path = ROOT_DIR / rel
        if not path.is_file():
            raise FileNotFoundError(f"Pflicht-DLL fehlt: {rel}")
        rec = analyze_pe_bytes(path.read_bytes(), path.name, window=window, min_cave=min_cave)
        rec["path"] = rel
        dll_rows.append(rec)
        all_caves.extend(rec["exec_caves"])
        ps = rec["peak_section"]
        if ps is not None and (global_peak is None or ps["sliding_max"] > global_peak["sliding_max"]):
            global_peak = {"dll": path.name, **ps}

    return {
        "schema": "re_lab.pe_section_entropy_atlas.v1",
        "dll_count": len(dll_rows),
        "window_bytes": window,
        "min_cave_bytes": min_cave,
        "global_peak": global_peak,
        "total_exec_caves": len(all_caves),
        "total_exec_cave_bytes": sum(c["size"] for c in all_caves),
        "dlls": dll_rows,
    }


def _print_summary(atlas: dict[str, Any], *, show_caves: bool) -> None:
    """Gibt eine kompakte tabellarische Atlas-Uebersicht auf stdout aus."""
    print(
        f"=== PE64 Entropy & Code-Cave Atlas ({atlas['dll_count']} DLLs, "
        f"window={atlas['window_bytes']} B, min_cave={atlas['min_cave_bytes']} B) ==="
    )
    gp = atlas["global_peak"]
    if gp:
        print(
            f"  Globaler Peak: {gp['dll']}:{gp['section']} "
            f"(sec_H={gp['entropy']:.4f}, win_max={gp['sliding_max']:.4f} @ {gp['peak_rva']}, chi2={gp['chi2']:.1f})"
        )
    print(f"  Exec-Code-Caves gesamt: {atlas['total_exec_caves']} ({atlas['total_exec_cave_bytes']} B)")
    print(f"  {'DLL':<26} {'Secs':>4} {'PeakSec':<8} {'SecH':>6} {'WinMax':>6} {'Chi2':>8} {'Caves(B)':>12}")
    for d in atlas["dlls"]:
        ps = d["peak_section"]
        cinfo = f"{d['exec_cave_count']} ({d['exec_cave_total_bytes']})"
        print(
            f"  {d['dll']:<26} {d['section_count']:>4} {ps['section']:<8} "
            f"{ps['entropy']:>6.4f} {ps['sliding_max']:>6.4f} {ps['chi2']:>8.1f} {cinfo:>12}"
        )
    if show_caves:
        print("\n  Trailing-Slack-Caves in ausfuehrbaren Sections (.text):")
        for d in atlas["dlls"]:
            for s in d["sections"]:
                ts = s["trailing_slack"]
                if ts is not None:
                    print(
                        f"    {d['dll']:<26} {s['name']:<6} rva={ts['rva']:<8} "
                        f"raw={ts['raw_off']:<8} size={ts['size']:>4} B fill={ts['fill_byte']}"
                    )


def main(argv: Optional[list[str]] = None) -> int:
    """CLI-Einstiegspunkt des reinen Stdlib-PE64-Entropie- und Cave-Atlas."""
    ap = argparse.ArgumentParser(description="15-DLL Sliding-Window-Entropie-, Chi2- & Code-Cave-Atlas.")
    ap.add_argument("--window", type=int, default=256, help="Fenstergroesse in Bytes (Default: 256)")
    ap.add_argument("--min-cave", type=int, default=16, help="Minimale Code-Cave-Groesse in Bytes (Default: 16)")
    ap.add_argument("--summary", action="store_true", help="Kompakte 15-DLL-Tabelle ausgeben")
    ap.add_argument("--caves", action="store_true", help="Ausfuehrbare Trailing-Slack-Caves auflisten")
    ap.add_argument("--json", action="store_true", help="Strukturierte JSON-Ausgabe")
    args = ap.parse_args(argv)

    atlas = analyze_fixed_15_atlas(window=args.window, min_cave=args.min_cave)
    if args.json:
        print(json.dumps(atlas, indent=2, ensure_ascii=False))
    else:
        _print_summary(atlas, show_caves=args.caves)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
