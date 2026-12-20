#!/usr/bin/env python3
"""Harmloses Stack-String- & API-Hash-Recovery-Lab (re_lab).

Nutzt ausschliesslich Python-3-Stdlib + x86_64-w64-mingw32-objdump auf unserer
eigenen Bildungs-DLL re_lab/api_hash_demo.dll (nur Standard-System-Info-APIs,
kein VMProtect-Disassembly, keine offensiven APIs).
"""

from __future__ import annotations

import argparse
import json
import re
import struct
import subprocess
import sys
from collections import defaultdict
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple

HERE = Path(__file__).resolve().parent
DEFAULT_DLL = HERE / "api_hash_demo.dll"
OBJDUMP = "x86_64-w64-mingw32-objdump"

# Rein harmloser Katalog aus Standard-System-Info-Win32-APIs
BENIGN_WIN32_API_CATALOG = [
    "GetComputerNameA",
    "GetComputerNameW",
    "GetSystemInfo",
    "GetNativeSystemInfo",
    "GlobalMemoryStatusEx",
    "RegOpenKeyExA",
    "RegQueryValueExA",
    "RegCloseKey",
    "GetDiskFreeSpaceExA",
    "GetVolumeInformationA",
    "GetVersionExA",
    "GetTickCount",
    "GetTickCount64",
    "GetCurrentProcessId",
    "GetCurrentThreadId",
    "GetModuleHandleA",
    "GetLastError",
    "GetSystemDirectoryA",
    "GetWindowsDirectoryA",
    "DisableThreadLibraryCalls",
]

FUNC_HDR_RE = re.compile(r"^([0-9a-fA-F]+)\s+<([^>]+)>:\s*$")
INSN_RE = re.compile(r"^\s*([0-9a-fA-F]+):\s+([a-z][a-z0-9]*)\s+(.*?)(?:\s+#.*)?$")
STACK_STORE_RE = re.compile(
    r"^\$(-?(?:0x[0-9a-fA-F]+|[0-9]+))\s*,\s*(-?(?:0x[0-9a-fA-F]+|[0-9]+))?\(%(rsp|rbp)\)$"
)
IMM32_RE = re.compile(r"\$0x([0-9a-fA-F]{7,8})\b")

STORE_WIDTHS = {
    "movb": 1,
    "movw": 2,
    "movl": 4,
    "movq": 8,
}
IDENT_CHARS = set(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-.:/ ")


def fnv1a_32(text: str) -> int:
    h = 0x811C9DC5
    for b in text.encode("ascii"):
        h = ((h ^ b) * 0x01000193) & 0xFFFFFFFF
    return h


def ror13_32(text: str) -> int:
    h = 0
    for b in text.encode("ascii"):
        h = ((((h >> 13) | (h << 19)) & 0xFFFFFFFF) + b) & 0xFFFFFFFF
    return h


def djb2_32(text: str) -> int:
    h = 5381
    for b in text.encode("ascii"):
        h = (((h << 5) + h) + b) & 0xFFFFFFFF
    return h


def build_hash_lookup(catalog: Sequence[str] = BENIGN_WIN32_API_CATALOG) -> Dict[int, List[Tuple[str, str]]]:
    lookup: Dict[int, List[Tuple[str, str]]] = defaultdict(list)
    for api in catalog:
        lookup[fnv1a_32(api)].append(("FNV-1a-32", api))
        lookup[ror13_32(api)].append(("ROR13", api))
        lookup[djb2_32(api)].append(("DJB2", api))
    return lookup


def read_pe_section_bytes(dll_path: str, sec_name: str) -> bytes:
    """Liest den Rohinhalt einer PE32+-Section rein per struct."""
    b = Path(dll_path).read_bytes()
    pe = struct.unpack_from("<I", b, 0x3C)[0]
    nsec = struct.unpack_from("<H", b, pe + 6)[0]
    optsz = struct.unpack_from("<H", b, pe + 20)[0]
    opt = pe + 24
    sec_off = opt + optsz
    for i in range(nsec):
        s = sec_off + i * 40
        nm = b[s : s + 8].rstrip(b"\x00").decode("ascii", errors="replace")
        if nm == sec_name:
            vsize, _va, rsize, raw = struct.unpack_from("<IIII", b, s + 8)
            return b[raw : raw + min(rsize, max(vsize, rsize))]
    return b""


def _score_decoded_ascii(raw: bytes) -> Tuple[float, str, bool]:
    """Bewertet einen Kandidaten-Bytepuffer (bevorzugt NUL-terminierte ASCII-Identifier)."""
    nul = raw.find(b"\x00")
    has_nul = nul != -1
    sbytes = raw[:nul] if has_nul else raw
    if len(sbytes) < 6:
        return -1.0, "", False
    if not all(c in IDENT_CHARS for c in sbytes):
        return -1.0, "", False
    # Bonus fuer NUL-Terminator, Grossbuchstaben/Unterstriche/Ziffern und volle Laenge
    upper_or_dig = sum(1 for c in sbytes if (65 <= c <= 90) or (48 <= c <= 57) or c == 95)
    ratio = upper_or_dig / len(sbytes)
    coverage = len(sbytes) / max(1, len(raw) - (1 if has_nul else 0))
    score = (2.0 if has_nul else 0.0) + ratio * 2.0 + coverage * 1.5 + len(sbytes) * 0.05
    return score, sbytes.decode("ascii"), has_nul


def _decode_contiguous_region(raw: bytes) -> Optional[dict]:
    """Versucht zuerst Klartext, danach Single-Byte-XOR (inkl. 1-Byte-Key-Prefix)."""
    # 1) Klartext
    sc, txt, has_nul = _score_decoded_ascii(raw)
    if sc >= 0:
        return {
            "encoding": "plain",
            "xor_key": None,
            "string": txt,
            "nul_terminated": has_nul,
            "raw_len": len(raw),
            "prefix_key_skipped": False,
        }

    # 2) Single-Byte-XOR-Auto-Detect auf Gesamtpuffer sowie nach optionalem 1-Byte-Key-Prefix
    best = None
    best_score = -1.0
    for skip in (0, 1):
        buf = raw[skip:]
        if len(buf) < 6:
            continue
        pref_byte = raw[0] if skip == 1 else None
        keys = [pref_byte] if (pref_byte is not None and 1 <= pref_byte <= 255) else list(range(1, 256))
        for k in keys:
            dec = bytes(b ^ k for b in buf)
            dsc, dtxt, dnul = _score_decoded_ascii(dec)
            if dsc > best_score and dnul:
                # Bevorzuge echte Identifier (mindestens 2 Buchstaben, nicht nur Sonderzeichen)
                letters = sum(1 for ch in dtxt if ch.isalpha())
                if letters >= 4:
                    best_score = dsc
                    best = {
                        "encoding": "xor_single_byte",
                        "xor_key": f"0x{k:02x}",
                        "string": dtxt,
                        "nul_terminated": dnul,
                        "raw_len": len(buf),
                        "prefix_key_skipped": skip == 1,
                    }
    return best


def _disassemble_all(dll_path: str) -> List[Tuple[str, List[Tuple[int, str, str]]]]:
    out = subprocess.check_output([OBJDUMP, "-d", "--no-show-raw-insn", dll_path], text=True)
    funcs: List[Tuple[str, List[Tuple[int, str, str]]]] = []
    cur_name = ""
    cur_insns: List[Tuple[int, str, str]] = []
    for line in out.splitlines():
        hm = FUNC_HDR_RE.match(line)
        if hm:
            if cur_name and cur_insns:
                funcs.append((cur_name, cur_insns))
            cur_name = hm.group(2)
            cur_insns = []
            continue
        im = INSN_RE.match(line)
        if cur_name and im:
            cur_insns.append((int(im.group(1), 16), im.group(2), im.group(3).strip()))
    if cur_name and cur_insns:
        funcs.append((cur_name, cur_insns))
    return funcs


def extract_stack_strings(funcs: List[Tuple[str, List[Tuple[int, str, str]]]]) -> List[dict]:
    """Rekonstruiert zusammenhaengende Stack-Stores zu Klartext- bzw. XOR-Strings."""
    findings: List[dict] = []
    for fname, insns in funcs:
        by_base: Dict[str, Dict[int, int]] = defaultdict(dict)
        base_vas: Dict[str, List[int]] = defaultdict(list)
        for va, mn, ops in insns:
            w = STORE_WIDTHS.get(mn)
            if w is None:
                continue
            sm = STACK_STORE_RE.match(ops)
            if not sm:
                continue
            val = int(sm.group(1), 0) & ((1 << (w * 8)) - 1)
            disp = int(sm.group(2), 0) if sm.group(2) else 0
            reg = sm.group(3)
            raw = val.to_bytes(w, "little")
            for idx, bval in enumerate(raw):
                by_base[reg][disp + idx] = bval
            base_vas[reg].append(va)

        for reg, bmap in sorted(by_base.items()):
            offsets = sorted(bmap)
            if not offsets:
                continue
            # Zusammenhaengende Byte-Bereiche bilden
            groups: List[List[int]] = [[offsets[0]]]
            for off in offsets[1:]:
                if off == groups[-1][-1] + 1:
                    groups[-1].append(off)
                else:
                    groups.append([off])
            for grp in groups:
                if len(grp) < 6:
                    continue
                raw = bytes(bmap[o] for o in grp)
                dec = _decode_contiguous_region(raw)
                if dec is not None:
                    findings.append(
                        {
                            "function": fname,
                            "base_reg": reg,
                            "offset_start": grp[0],
                            "offset_end": grp[-1],
                            "first_store_va": f"0x{min(base_vas[reg]):x}",
                            **dec,
                        }
                    )
    return findings


def resolve_api_hashes(
    funcs: List[Tuple[str, List[Tuple[int, str, str]]]],
    lookup: Dict[int, List[Tuple[str, str]]],
) -> List[dict]:
    """Loest 32-Bit-Immediate-Hashes im Disassembly gegen den harmlosen API-Katalog auf."""
    resolved: List[dict] = []
    seen: Set[Tuple[str, int, str, str]] = set()
    for fname, insns in funcs:
        for va, mn, ops in insns:
            for hm in IMM32_RE.finditer(ops):
                hval = int(hm.group(1), 16)
                for algo, api_name in lookup.get(hval, []):
                    key = (fname, hval, algo, api_name)
                    if key in seen:
                        continue
                    seen.add(key)
                    resolved.append(
                        {
                            "function": fname,
                            "va": f"0x{va:x}",
                            "mnemonic": mn,
                            "hash_hex": f"0x{hval:08x}",
                            "algorithm": algo,
                            "api_name": api_name,
                        }
                    )
    return resolved


def check_rdata_leakage(dll_path: str, needles: Sequence[str]) -> Dict[str, int]:
    rdata = read_pe_section_bytes(dll_path, ".rdata")
    return {s: rdata.count(s.encode("ascii")) for s in needles}


def analyze_dll(dll_path: str) -> dict:
    funcs = _disassemble_all(dll_path)
    lookup = build_hash_lookup()
    stack_strings = extract_stack_strings(funcs)
    api_hashes = resolve_api_hashes(funcs, lookup)
    needles = [
        "STACK_DEMO_TAG_2026",
        "XOR_DECODED_HOST_KEY",
        "GetComputerNameA",
        "GetSystemInfo",
        "GlobalMemoryStatusEx",
        "RegOpenKeyExA",
        "GetVolumeInformationA",
    ]
    rdata_hits = check_rdata_leakage(dll_path, needles)
    return {
        "dll": str(Path(dll_path).name),
        "functions_scanned": len(funcs),
        "stack_strings": stack_strings,
        "api_hashes_resolved": api_hashes,
        "rdata_plaintext_hits": rdata_hits,
        "rdata_total_hits": sum(rdata_hits.values()),
    }


def render_text(rep: dict) -> str:
    lines = [
        f"DLL: {rep['dll']} (gescannte Funktionen: {rep['functions_scanned']}, .rdata-Klartext-Treffer: {rep['rdata_total_hits']})",
        "Stack-Strings:",
    ]
    for s in rep["stack_strings"]:
        xk = f", xor_key={s['xor_key']}" if s["xor_key"] else ""
        lines.append(
            f"  [{s['encoding']}{xk}] {s['function']} @ [{s['base_reg']}+{s['offset_start']}..{s['offset_end']}] -> {s['string']!r}"
        )
    lines.append("Aufgeloeste API-Hashes:")
    for h in rep["api_hashes_resolved"]:
        lines.append(
            f"  [{h['algorithm']:<9s}] {h['function']} @ {h['va']} ({h['mnemonic']} {h['hash_hex']}) -> {h['api_name']}"
        )
    lines.append(f".rdata-Pruefung: {rep['rdata_plaintext_hits']}")
    return "\n".join(lines)


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Harmloses Stack-String- & API-Hash-Recovery-Lab")
    ap.add_argument("--dll", default=str(DEFAULT_DLL), help="Pfad zur eigenen DLL (Default: re_lab/api_hash_demo.dll)")
    ap.add_argument("--json", action="store_true", help="Ausgabe als JSON")
    args = ap.parse_args(argv)

    rep = analyze_dll(args.dll)
    if args.json:
        print(json.dumps(rep, indent=2, ensure_ascii=False))
    else:
        print(render_text(rep))
    return 0


if __name__ == "__main__":
    sys.exit(main())
