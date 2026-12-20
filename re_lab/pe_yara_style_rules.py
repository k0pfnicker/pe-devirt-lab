#!/usr/bin/env python3
"""Defensiver YARA-artiger Wildcard-/Entropie-Signaturscanner fuer eigene DLLs (re_lab).

Rein deskriptive/defensive Regeln fuer unser eigenes Lab-Korpus (keine Malware-/AV-Evasion-Regeln,
kein VMProtect-Disassembly, keine Drittpakete). Importiert analyze_artifact.py read-only.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
import struct
import sys
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent


def _load_analyze_artifact():
    """Laedt das Root-Modul `analyze_artifact.py` rein lesend."""
    spec = importlib.util.spec_from_file_location("analyze_artifact", str(ROOT / "analyze_artifact.py"))
    if spec is None or spec.loader is None:
        raise RuntimeError("Kann analyze_artifact.py nicht laden")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


aa = _load_analyze_artifact()


def compile_hex_pattern(pattern: str) -> re.Pattern[bytes]:
    """Kompiliert ein Hex-Pattern mit '??'-Wildcards in ein Byte-Regex."""
    tokens = pattern.strip().split()
    if not tokens:
        raise ValueError("Leeres Hex-Pattern")
    parts: List[bytes] = []
    for tok in tokens:
        t = tok.upper()
        if t == "??":
            parts.append(b".")
        elif re.fullmatch(r"[0-9A-F]{2}", t):
            parts.append(re.escape(bytes.fromhex(t)))
        else:
            raise ValueError(f"Ungueltiges Hex-Token: {tok!r}")
    return re.compile(b"".join(parts), re.DOTALL)


def match_pattern(blob: bytes, spec: dict, max_hits: int = 5) -> List[int]:
    """Sucht ein ASCII-, UTF-16LE- oder Wildcard-Hex-Pattern in `blob`."""
    kind = spec["kind"]
    val = spec["value"]
    if kind == "ascii":
        needle = val.encode("ascii")
        return aa.find_all_offsets(blob, needle)[:max_hits]
    if kind == "utf16le":
        needle = val.encode("utf-16le")
        return aa.find_all_offsets(blob, needle)[:max_hits]
    if kind == "hex":
        rx = compile_hex_pattern(val)
        offs: List[int] = []
        for m in rx.finditer(blob):
            offs.append(m.start())
            if len(offs) >= max_hits:
                break
        return offs
    raise ValueError(f"Unbekannter Pattern-Typ: {kind}")


def _pe32_rva_to_offset(rva: int, sections: Sequence[dict], size_of_headers: int) -> Optional[int]:
    """Bildet eine RVA einer PE32-Datei auf ihren Datei-Offset ab."""
    if rva < size_of_headers:
        return rva if rva < size_of_headers else None
    for sec in sections:
        va = sec["va"]
        span = max(sec["vsize"], sec["raw_size"])
        if va <= rva < va + span:
            delta = rva - va
            if delta < sec["raw_size"]:
                return sec["raw_ptr"] + delta
            return None
    return None


def _parse_pe32_fallback(blob: bytes) -> dict:
    """Reiner Stdlib-PE32-Fallback (`0x010b`) fuer Sections, Entropie und Import-DLLs."""
    if len(blob) < 0x40 or blob[:2] != b"MZ":
        raise aa.ArtifactError("Datei zu kurz oder kein MZ-Header.")
    pe_off = struct.unpack_from("<I", blob, 0x3C)[0]
    if pe_off + 24 > len(blob) or blob[pe_off : pe_off + 4] != b"PE\x00\x00":
        raise aa.ArtifactError("Ungueltige PE-Signatur.")
    coff_off = pe_off + 4
    _machine, nsec, _ts, _sym_ptr, _nsyms, opt_sz, _chars = struct.unpack_from("<HHIIIHH", blob, coff_off)
    opt_off = coff_off + 20
    if opt_off + opt_sz > len(blob) or opt_sz < 96:
        raise aa.ArtifactError("Unvollstaendiger PE32-OptionalHeader.")
    magic = struct.unpack_from("<H", blob, opt_off)[0]
    if magic != 0x010B:
        raise aa.ArtifactError(f"Erwartet PE32 (0x10b), gefunden: {hex(magic)}.")

    size_of_headers = struct.unpack_from("<I", blob, opt_off + 60)[0]
    num_rva = struct.unpack_from("<I", blob, opt_off + 92)[0]
    imp_rva, imp_size = (0, 0)
    if num_rva >= 2 and opt_sz >= 112 and opt_off + 112 <= len(blob):
        imp_rva, imp_size = struct.unpack_from("<II", blob, opt_off + 104)

    sec_off = opt_off + opt_sz
    sections: List[dict] = []
    for i in range(nsec):
        soff = sec_off + i * 40
        if soff + 40 > len(blob):
            raise aa.ArtifactError(f"Abgeschnittener PE32-Section-Header #{i}.")
        name = blob[soff : soff + 8].split(b"\x00", 1)[0].decode("ascii", errors="replace")
        vsize, va, rsize, rptr = struct.unpack_from("<IIII", blob, soff + 8)
        sec_bytes = blob[rptr : min(len(blob), rptr + rsize)] if rsize > 0 and rptr < len(blob) else b""
        sections.append(
            {
                "name": name,
                "va": va,
                "vsize": vsize,
                "raw_size": rsize,
                "raw_ptr": rptr,
                "entropy": aa.byte_stats(sec_bytes)["entropy"],
            }
        )

    imports: List[dict] = []
    if imp_rva and imp_size:
        pos = _pe32_rva_to_offset(imp_rva, sections, size_of_headers)
        if pos is not None:
            while pos + 20 <= len(blob):
                orig_ft, ts, fwd, name_rva, ft = struct.unpack_from("<IIIII", blob, pos)
                if orig_ft == 0 and ts == 0 and fwd == 0 and name_rva == 0 and ft == 0:
                    break
                dll_name = aa.read_cstr(blob, _pe32_rva_to_offset(name_rva, sections, size_of_headers))
                if dll_name:
                    imports.append({"dll": dll_name})
                pos += 20

    return {"format": "PE32", "sections": sections, "imports": imports}


def _analyze_pe_compat(path: Path, blob: bytes) -> dict:
    """Analysiert PE32 (`0x010b`) per Stdlib-Fallback und PE32+ (`0x020b`) via `analyze_artifact`."""
    if len(blob) >= 0x40 and blob[:2] == b"MZ":
        pe_off = struct.unpack_from("<I", blob, 0x3C)[0]
        if pe_off + 26 <= len(blob) and blob[pe_off : pe_off + 4] == b"PE\x00\x00":
            magic = struct.unpack_from("<H", blob, pe_off + 24)[0]
            if magic == 0x010B:
                return _parse_pe32_fallback(blob)
    return aa.analyze_file(path)


def compute_pe_metrics(rep: dict) -> dict:
    """Extrahiert Section-, RawSize=0-, Entropie- und Import-Metriken aus `rep`."""
    sections = rep.get("sections", [])
    non_bss = [s for s in sections if s["name"] != ".bss" and not s["name"].startswith("/")]
    raw_zero = sum(1 for s in non_bss if s["raw_size"] == 0)
    raw_zero_ratio = round(raw_zero / len(non_bss), 4) if non_bss else 0.0
    max_ent = max((s["entropy"] for s in sections if s["raw_size"] > 0), default=0.0)
    import_dlls = sorted({im["dll"] for im in rep.get("imports", [])})
    return {
        "section_names": [s["name"] for s in sections],
        "non_bss_count": len(non_bss),
        "raw_zero_non_bss": raw_zero,
        "raw_zero_ratio": raw_zero_ratio,
        "max_section_entropy": round(max_ent, 4),
        "import_dlls": import_dlls,
    }


def eval_condition(cond: str, matched_count: int, total_count: int) -> bool:
    """Wertet `all`, `any` oder `N of` fuer die Anzahl getroffener Patterns aus."""
    c = cond.strip().lower()
    if c == "all":
        return total_count > 0 and matched_count == total_count
    if c == "any":
        return matched_count >= 1
    m = re.fullmatch(r"(\d+)\s+of", c)
    if m:
        return matched_count >= int(m.group(1))
    raise ValueError(f"Unbekannte Condition: {cond!r}")


# 7 deklarative, rein deskriptive/defensive Regeln fuer unser eigenes Lab-Korpus
BUILTIN_RULES: List[dict] = [
    {
        "name": "Own_ToyStackVM_DLL",
        "description": "Eigene Stack-VM-Demo-DLL (re_lab/toy_stack_vm.dll)",
        "category": "lab_vm",
        "condition": "all",
        "patterns": [
            {"id": "s_load_arg", "kind": "ascii", "value": "OP_LOAD_ARG"},
            {"id": "s_rotl", "kind": "ascii", "value": "OP_ROTL32"},
            {"id": "h_mix_xor", "kind": "hex", "value": "00 01 C3 9A C5 A3 ?? 03 00 01"},
            {"id": "h_mix_add", "kind": "hex", "value": "02 01 B9 79 37 9E ?? 01 02 00"},
            {"id": "s_exp", "kind": "ascii", "value": "vm_opcode_len"},
        ],
        "structural": {},
    },
    {
        "name": "Own_ToyRegVM_DLL",
        "description": "Eigene 8-Register-3-Operanden-VM-Demo-DLL (re_lab/toy_reg_vm.dll)",
        "category": "lab_vm",
        "condition": "all",
        "patterns": [
            {"id": "s_reg_load", "kind": "ascii", "value": "REG_OP_LOAD_IMM"},
            {"id": "s_reg_sub", "kind": "ascii", "value": "REG_OP_SUB"},
            {"id": "h_mix_pair", "kind": "hex", "value": "C3 9A C5 A3 01 05 00 00 B9 79 37 9E 01 06 00 00"},
            {"id": "s_exp", "kind": "ascii", "value": "reg_vm_exec"},
        ],
        "structural": {},
    },
    {
        "name": "Own_ObfBench_CFF_DLL",
        "description": "Eigene Obfuskations-Benchmark-DLL Clean/MBA/CFF (re_lab/obf_bench.dll)",
        "category": "lab_bench",
        "condition": "all",
        "patterns": [
            {"id": "h_cff_seed", "kind": "hex", "value": "BA 5A 00 00 00 B9 00 00 00 00 E8 ?? ?? ?? ??"},
            {"id": "s_cff_bw", "kind": "ascii", "value": "cff_bitwise"},
            {"id": "s_cff_mx", "kind": "ascii", "value": "cff_mix"},
            {"id": "s_mba_mx", "kind": "ascii", "value": "mba_mix"},
        ],
        "structural": {},
    },
    {
        "name": "Own_ApiHash_Demo_DLL",
        "description": "Eigenes harmloses API-Hash-/Stack-String-Labor (re_lab/api_hash_demo.dll)",
        "category": "lab_demo",
        "condition": "all",
        "patterns": [
            {"id": "h_fnv_basis", "kind": "hex", "value": "B8 C5 9D 1C 81"},
            {"id": "h_fnv_prime", "kind": "hex", "value": "69 C0 93 01 00 01"},
            {"id": "h_ror13_loop", "kind": "hex", "value": "48 83 C1 01 C1 C8 0D 0F B6 D2 01 D0"},
            {"id": "s_exp_fnv", "kind": "ascii", "value": "demo_hash_fnv1a"},
            {"id": "s_exp_ror", "kind": "ascii", "value": "demo_hash_ror13"},
        ],
        "structural": {},
    },
    {
        "name": "Own_PackedDemo_Payld",
        "description": "Eigene harmlose .payld-Packer-Demo-DLL (re_lab/toy_packed_demo.dll)",
        "category": "lab_packer",
        "condition": "all",
        "patterns": [
            {"id": "s_marker", "kind": "ascii", "value": "PACKED_SECTION_2026"},
            {"id": "s_exp", "kind": "ascii", "value": "toy_unpack_stub"},
            {"id": "h_fnv_prime", "kind": "hex", "value": "69 C0 93 01 00 01"},
        ],
        "structural": {
            "section_name_prefix": ".payld",
        },
    },
    {
        "name": "Own_VmpDemo_SDK_Ref",
        "description": "Ungeschuetzte Demo-DLL mit VMProtectSDK64.dll-Importreferenz",
        "category": "lab_sdk_unpacked",
        "condition": "3 of",
        "patterns": [
            {"id": "s_guid", "kind": "ascii", "value": "MachineGuid"},
            {"id": "s_regpath", "kind": "ascii", "value": "SOFTWARE\\Microsoft\\Cryptography"},
            {"id": "s_fn07", "kind": "ascii", "value": "fn07_fold_hwid_and_disk"},
            {"id": "s_fn01", "kind": "ascii", "value": "fn01_fetch_and_store_hwid"},
        ],
        "structural": {
            "import_dll": "VMProtectSDK64.dll",
        },
    },
    {
        "name": "Own_Packed_PE_Structure",
        "description": "Strukturelle Erkennung eigener gepackter PE32+-DLLs (.vmp*, RawSize=0, Entropie)",
        "category": "structural_packed",
        "condition": "structural_only",
        "patterns": [],
        "structural": {
            "section_name_prefix": ".vmp",
            "min_raw_zero_ratio": 0.50,
            "min_entropy": 7.20,
        },
    },
]


def evaluate_rule(rule: dict, blob: bytes, metrics: dict) -> dict:
    """Prueft eine einzelne YARA-Style-Regel gegen `blob` und `metrics`."""
    hits: Dict[str, List[str]] = {}
    matched_ids: List[str] = []
    for pspec in rule.get("patterns", []):
        offs = match_pattern(blob, pspec)
        if offs:
            matched_ids.append(pspec["id"])
            hits[pspec["id"]] = [hex(o) for o in offs]

    cond = rule["condition"]
    if cond == "structural_only":
        pat_ok = True
    else:
        pat_ok = eval_condition(cond, len(matched_ids), len(rule.get("patterns", [])))

    st = rule.get("structural", {})
    st_checks: Dict[str, bool] = {}
    if "section_name_prefix" in st:
        pref = st["section_name_prefix"]
        st_checks["section_name_prefix"] = any(n.startswith(pref) for n in metrics["section_names"])
    if "min_raw_zero_ratio" in st:
        st_checks["min_raw_zero_ratio"] = metrics["raw_zero_ratio"] >= st["min_raw_zero_ratio"]
    if "min_entropy" in st:
        st_checks["min_entropy"] = metrics["max_section_entropy"] >= st["min_entropy"]
    if "import_dll" in st:
        want = st["import_dll"].lower()
        st_checks["import_dll"] = any(d.lower() == want for d in metrics["import_dlls"])

    st_ok = all(st_checks.values()) if st_checks else True
    return {
        "rule": rule["name"],
        "category": rule["category"],
        "matched": pat_ok and st_ok,
        "pattern_ok": pat_ok,
        "structural_ok": st_ok,
        "matched_patterns": matched_ids,
        "pattern_hits": hits,
        "structural_checks": st_checks,
    }


def scan_file(path: Path, rules: Optional[Sequence[dict]] = None) -> dict:
    """Scannt eine einzelne PE32- oder PE32+-Datei gegen `rules`."""
    use_rules = list(rules) if rules is not None else BUILTIN_RULES
    blob = path.read_bytes()
    rep = _analyze_pe_compat(path, blob)
    metrics = compute_pe_metrics(rep)
    evals = [evaluate_rule(r, blob, metrics) for r in use_rules]
    rel = str(path.resolve().relative_to(ROOT.resolve())) if path.resolve().is_relative_to(ROOT.resolve()) else str(path)
    return {
        "file": rel,
        "name": path.name,
        "size": len(blob),
        "metrics": metrics,
        "matched_rules": [e["rule"] for e in evals if e["matched"]],
        "rule_results": evals,
    }


def discover_repo_dlls() -> List[Path]:
    """Sammelt alle Windows-DLLs in Projekt-Root, `dist_win/` und `re_lab/`."""
    paths: List[Path] = []
    paths.extend(sorted(ROOT.glob("vmp_c_demo*.dll")))
    dist_win = ROOT / "dist_win"
    if dist_win.is_dir():
        paths.extend(sorted(dist_win.glob("*.dll")))
    paths.extend(sorted(HERE.glob("*.dll")))
    return paths


def scan_paths(paths: Sequence[Path], rules: Optional[Sequence[dict]] = None) -> dict:
    """Scannt eine Sequenz von PE-Pfaden und gruppiert Treffer pro Regel."""
    use_rules = list(rules) if rules is not None else BUILTIN_RULES
    results = [scan_file(p, use_rules) for p in paths]
    summary_by_rule: Dict[str, List[str]] = {r["name"]: [] for r in use_rules}
    for fr in results:
        for rn in fr["matched_rules"]:
            summary_by_rule[rn].append(fr["file"])
    return {
        "rule_count": len(use_rules),
        "file_count": len(results),
        "rules": [r["name"] for r in use_rules],
        "matches_by_rule": summary_by_rule,
        "results": results,
    }


def render_text(report: dict) -> str:
    """Formatiert den Scan-Bericht als lesbare Textausgabe."""
    lines = [f"Scan: {report['file_count']} DLL(s), {report['rule_count']} Regel(n)"]
    for fr in report["results"]:
        m = fr["metrics"]
        hits_s = ", ".join(fr["matched_rules"]) if fr["matched_rules"] else "-"
        lines.append(
            f"  {fr['file']} ({fr['size']} B, maxEnt={m['max_section_entropy']}, "
            f"rawZero={m['raw_zero_ratio']:.2f}): [{hits_s}]"
        )
    lines.append("Treffer pro Regel:")
    for rn, files in report["matches_by_rule"].items():
        lines.append(f"  {rn}: {files if files else '[]'}")
    return "\n".join(lines)


def main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI-Einstiegspunkt fuer `--scan`, `--scan-repo` und `--json`."""
    ap = argparse.ArgumentParser(description="Defensiver YARA-artiger Wildcard-/Entropie-Signaturscanner")
    grp = ap.add_mutually_exclusive_group(required=True)
    grp.add_argument("--scan", nargs="+", help="Zu scannende PE32-/PE32+-Dateien")
    grp.add_argument("--scan-repo", action="store_true", help="Alle eigenen Windows-DLLs im Repo scannen")
    ap.add_argument("--json", action="store_true", help="JSON-Ausgabe")
    args = ap.parse_args(argv)

    paths = discover_repo_dlls() if args.scan_repo else [Path(p) for p in args.scan]
    report = scan_paths(paths)
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(render_text(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
