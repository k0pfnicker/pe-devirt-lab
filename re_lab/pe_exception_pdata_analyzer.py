#!/usr/bin/env python3
"""Windows-x64 .pdata/.xdata UNWIND_INFO- & Stack-Frame-Reconstructor (re_lab).

Rein via Python-3-Stdlib (struct) auf EIGENEN ungeschuetzten Windows-DLLs.
Kein VMProtect-Disassembly, keine Drittpakete.
"""

from __future__ import annotations

import argparse
import json
import re
import struct
import subprocess
import sys
from collections import Counter
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple

INT_REGS = [
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
]

UWOP_NAMES = {
    0: "UWOP_PUSH_NONVOL",
    1: "UWOP_ALLOC_LARGE",
    2: "UWOP_ALLOC_SMALL",
    3: "UWOP_SET_FPREG",
    4: "UWOP_SAVE_NONVOL",
    5: "UWOP_SAVE_NONVOL_FAR",
    6: "UWOP_EPILOG",
    7: "UWOP_SPARE_CODE",
    8: "UWOP_SAVE_XMM128",
    9: "UWOP_SAVE_XMM128_FAR",
    10: "UWOP_PUSH_MACHFRAME",
}

UNW_FLAG_EHANDLER = 0x1
UNW_FLAG_UHANDLER = 0x2
UNW_FLAG_CHAININFO = 0x4


class PePdataParser:
    """Minimaler PE32+-Parser fuer .pdata/.xdata, Exports und Optional-Header."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.data = path.read_bytes()
        self.image_base = 0
        self.sections: List[Tuple[str, int, int, int, int]] = []
        self.pdata_rva = 0
        self.pdata_size = 0
        self.exports_by_rva: Dict[int, str] = {}
        self.parse_errors: List[str] = []
        self._parse()

    def _parse(self) -> None:
        b = self.data
        if len(b) < 0x40 or b[:2] != b"MZ":
            raise ValueError(f"Keine gueltige MZ/PE-Datei: {self.path}")
        pe_off = struct.unpack_from("<I", b, 0x3C)[0]
        if pe_off + 24 > len(b) or b[pe_off : pe_off + 4] != b"PE\x00\x00":
            raise ValueError(f"Keine gueltige PE-Signatur: {self.path}")
        num_sec = struct.unpack_from("<H", b, pe_off + 6)[0]
        opt_size = struct.unpack_from("<H", b, pe_off + 20)[0]
        opt_off = pe_off + 24
        magic = struct.unpack_from("<H", b, opt_off)[0]
        if magic != 0x20B:
            raise ValueError(f"Erwartet PE32+ (0x20B), gefunden: 0x{magic:x}")
        self.image_base = struct.unpack_from("<Q", b, opt_off + 24)[0]
        dd_off = opt_off + 112
        exp_rva, exp_sz = struct.unpack_from("<II", b, dd_off)
        self.pdata_rva, self.pdata_size = struct.unpack_from("<II", b, dd_off + 3 * 8)

        sec_off = opt_off + opt_size
        for i in range(num_sec):
            s = sec_off + i * 40
            name = b[s : s + 8].rstrip(b"\x00").decode("ascii", errors="replace")
            vsize, va, rsize, raw = struct.unpack_from("<IIII", b, s + 8)
            self.sections.append((name, va, vsize, raw, rsize))

        if exp_rva and exp_sz:
            self._parse_exports(exp_rva)

    def rva_to_off(self, rva: int) -> Optional[int]:
        for _name, va, vsize, raw, rsize in self.sections:
            if raw > 0 and va <= rva < va + max(vsize, rsize):
                off = raw + (rva - va)
                if off < len(self.data):
                    return off
        return None

    def _read_cstr_rva(self, rva: int) -> str:
        off = self.rva_to_off(rva)
        if off is None:
            return ""
        end = self.data.find(b"\x00", off)
        return self.data[off : (len(self.data) if end == -1 else end)].decode("ascii", errors="replace")

    def _parse_exports(self, exp_rva: int) -> None:
        off = self.rva_to_off(exp_rva)
        if off is None or off + 40 > len(self.data):
            return
        num_funcs, num_names, funcs_rva, names_rva, ords_rva = struct.unpack_from("<IIIII", self.data, off + 20)
        f_off = self.rva_to_off(funcs_rva)
        n_off = self.rva_to_off(names_rva)
        o_off = self.rva_to_off(ords_rva)
        if None in (f_off, n_off, o_off):
            return
        for i in range(num_names):
            n_rva = struct.unpack_from("<I", self.data, n_off + i * 4)[0]
            ord_idx = struct.unpack_from("<H", self.data, o_off + i * 2)[0]
            if ord_idx < num_funcs:
                fn_rva = struct.unpack_from("<I", self.data, f_off + ord_idx * 4)[0]
                self.exports_by_rva[fn_rva] = self._read_cstr_rva(n_rva)

    def decode_unwind_info(self, unwind_rva: int, seen: Optional[Set[int]] = None) -> dict:
        if seen is None:
            seen = set()
        if unwind_rva in seen:
            self.parse_errors.append(f"Zyklus in UNWIND_INFO @ rva=0x{unwind_rva:x}")
            return {"error": "cycle", "version": 0, "flags": [], "codes": [], "stack_alloc_bytes": 0, "push_bytes": 0, "saved_nonvol_regs": [], "chained": False}
        seen.add(unwind_rva)

        if unwind_rva & 1:
            # Indirekter RUNTIME_FUNCTION-Zeiger
            rf_off = self.rva_to_off(unwind_rva & ~1)
            if rf_off is None or rf_off + 12 > len(self.data):
                self.parse_errors.append(f"Ungueltiger indirekter Unwind-Zeiger 0x{unwind_rva:x}")
                return {"error": "bad_indirect", "version": 0, "flags": [], "codes": [], "stack_alloc_bytes": 0, "push_bytes": 0, "saved_nonvol_regs": [], "chained": True}
            _b, _e, next_uw = struct.unpack_from("<III", self.data, rf_off)
            return self.decode_unwind_info(next_uw, seen)

        off = self.rva_to_off(unwind_rva)
        if off is None or off + 4 > len(self.data):
            self.parse_errors.append(f"UNWIND_INFO ausserhalb Datei @ rva=0x{unwind_rva:x}")
            return {"error": "oob", "version": 0, "flags": [], "codes": [], "stack_alloc_bytes": 0, "push_bytes": 0, "saved_nonvol_regs": [], "chained": False}

        ver_flags, size_prolog, count_codes, frame_reg_off = struct.unpack_from("<BBBB", self.data, off)
        version = ver_flags & 0x7
        flags_val = (ver_flags >> 3) & 0x1F
        flags: List[str] = []
        if flags_val & UNW_FLAG_EHANDLER:
            flags.append("EHANDLER")
        if flags_val & UNW_FLAG_UHANDLER:
            flags.append("UHANDLER")
        if flags_val & UNW_FLAG_CHAININFO:
            flags.append("CHAININFO")
        frame_reg_id = frame_reg_off & 0xF
        frame_reg = INT_REGS[frame_reg_id] if frame_reg_id != 0 else None
        frame_offset = ((frame_reg_off >> 4) & 0xF) * 16

        codes_off = off + 4
        if codes_off + count_codes * 2 > len(self.data):
            self.parse_errors.append(f"UNWIND_CODE abgeschnitten @ rva=0x{unwind_rva:x}")
            return {"error": "codes_oob", "version": version, "flags": flags, "codes": [], "stack_alloc_bytes": 0, "push_bytes": 0, "saved_nonvol_regs": [], "chained": bool(flags_val & UNW_FLAG_CHAININFO)}

        codes: List[dict] = []
        stack_alloc = 0
        push_bytes = 0
        saved_regs: List[str] = []
        i = 0
        while i < count_codes:
            c_off, op_info_b = struct.unpack_from("<BB", self.data, codes_off + i * 2)
            op = op_info_b & 0xF
            info = (op_info_b >> 4) & 0xF
            op_name = UWOP_NAMES.get(op, f"UWOP_UNKNOWN_{op}")
            entry: dict = {"prolog_offset": c_off, "op": op_name, "op_id": op, "info": info}

            if op == 0:  # UWOP_PUSH_NONVOL
                reg = INT_REGS[info]
                entry["reg"] = reg
                entry["size_bytes"] = 8
                saved_regs.append(reg)
                push_bytes += 8
                i += 1
            elif op == 1:  # UWOP_ALLOC_LARGE
                if info == 0:
                    if i + 1 >= count_codes:
                        self.parse_errors.append(f"UWOP_ALLOC_LARGE(0) abgeschnitten @ rva=0x{unwind_rva:x}")
                        break
                    scaled = struct.unpack_from("<H", self.data, codes_off + (i + 1) * 2)[0]
                    sz = scaled * 8
                    entry["size_bytes"] = sz
                    stack_alloc += sz
                    i += 2
                elif info == 1:
                    if i + 2 >= count_codes:
                        self.parse_errors.append(f"UWOP_ALLOC_LARGE(1) abgeschnitten @ rva=0x{unwind_rva:x}")
                        break
                    sz = struct.unpack_from("<I", self.data, codes_off + (i + 1) * 2)[0]
                    entry["size_bytes"] = sz
                    stack_alloc += sz
                    i += 3
                else:
                    self.parse_errors.append(f"Unbekanntes UWOP_ALLOC_LARGE info={info} @ rva=0x{unwind_rva:x}")
                    i += 1
            elif op == 2:  # UWOP_ALLOC_SMALL
                sz = info * 8 + 8
                entry["size_bytes"] = sz
                stack_alloc += sz
                i += 1
            elif op == 3:  # UWOP_SET_FPREG
                entry["reg"] = frame_reg
                entry["frame_offset"] = frame_offset
                i += 1
            elif op == 4:  # UWOP_SAVE_NONVOL
                if i + 1 >= count_codes:
                    self.parse_errors.append(f"UWOP_SAVE_NONVOL abgeschnitten @ rva=0x{unwind_rva:x}")
                    break
                slot = struct.unpack_from("<H", self.data, codes_off + (i + 1) * 2)[0]
                reg = INT_REGS[info]
                entry["reg"] = reg
                entry["frame_offset"] = slot * 8
                saved_regs.append(reg)
                i += 2
            elif op == 5:  # UWOP_SAVE_NONVOL_FAR
                if i + 2 >= count_codes:
                    self.parse_errors.append(f"UWOP_SAVE_NONVOL_FAR abgeschnitten @ rva=0x{unwind_rva:x}")
                    break
                slot = struct.unpack_from("<I", self.data, codes_off + (i + 1) * 2)[0]
                reg = INT_REGS[info]
                entry["reg"] = reg
                entry["frame_offset"] = slot
                saved_regs.append(reg)
                i += 3
            elif op == 8:  # UWOP_SAVE_XMM128
                if i + 1 >= count_codes:
                    self.parse_errors.append(f"UWOP_SAVE_XMM128 abgeschnitten @ rva=0x{unwind_rva:x}")
                    break
                slot = struct.unpack_from("<H", self.data, codes_off + (i + 1) * 2)[0]
                reg = f"xmm{info}"
                entry["reg"] = reg
                entry["frame_offset"] = slot * 16
                saved_regs.append(reg)
                i += 2
            elif op == 9:  # UWOP_SAVE_XMM128_FAR
                if i + 2 >= count_codes:
                    self.parse_errors.append(f"UWOP_SAVE_XMM128_FAR abgeschnitten @ rva=0x{unwind_rva:x}")
                    break
                slot = struct.unpack_from("<I", self.data, codes_off + (i + 1) * 2)[0]
                reg = f"xmm{info}"
                entry["reg"] = reg
                entry["frame_offset"] = slot
                saved_regs.append(reg)
                i += 3
            elif op == 10:  # UWOP_PUSH_MACHFRAME
                sz = 48 if info == 1 else 40
                entry["size_bytes"] = sz
                stack_alloc += sz
                i += 1
            else:
                i += 1
            codes.append(entry)

        aligned_slots = count_codes + (count_codes & 1)
        tail_off = codes_off + aligned_slots * 2
        chained = bool(flags_val & UNW_FLAG_CHAININFO)
        handler_rva: Optional[int] = None
        chain_parent: Optional[dict] = None
        if chained and tail_off + 12 <= len(self.data):
            cb, ce, cuw = struct.unpack_from("<III", self.data, tail_off)
            chain_parent = self.decode_unwind_info(cuw, seen)
            stack_alloc += chain_parent["stack_alloc_bytes"]
            push_bytes += chain_parent["push_bytes"]
            saved_regs.extend(chain_parent["saved_nonvol_regs"])
            if not frame_reg and chain_parent.get("frame_register"):
                frame_reg = chain_parent["frame_register"]
                frame_offset = chain_parent["frame_offset"]
        elif (flags_val & (UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER)) and tail_off + 4 <= len(self.data):
            handler_rva = struct.unpack_from("<I", self.data, tail_off)[0]

        # Duplikate bei bewahrter Reihenfolge entfernen
        uniq_regs: List[str] = []
        for r in saved_regs:
            if r not in uniq_regs:
                uniq_regs.append(r)

        return {
            "version": version,
            "flags": flags,
            "size_of_prolog": size_prolog,
            "count_of_codes": count_codes,
            "frame_register": frame_reg,
            "frame_offset": frame_offset,
            "chained": chained,
            "handler_rva": hex(handler_rva) if handler_rva is not None else None,
            "codes": codes,
            "stack_alloc_bytes": stack_alloc,
            "push_bytes": push_bytes,
            "total_frame_bytes": stack_alloc + push_bytes,
            "saved_nonvol_regs": uniq_regs,
        }


def _load_nm_ground_truth(dll_path: Path, image_base: int) -> List[Tuple[int, str]]:
    """Liest .text-Symbole via nm -n als Ground-Truth fuer die Recovery-Quote (optional, nie fuers Parsing)."""
    res = subprocess.run(["x86_64-w64-mingw32-nm", "-n", str(dll_path)], capture_output=True, text=True)
    if res.returncode != 0:
        return []
    syms: Dict[int, str] = {}
    for line in res.stdout.splitlines():
        parts = line.strip().split()
        if len(parts) < 3 or not re.fullmatch(r"[0-9a-fA-F]+", parts[0]):
            continue
        addr = int(parts[0], 16)
        st, name = parts[1], parts[2]
        if addr == 0 or st not in {"T", "t"} or name.startswith(".") or name in {"__IAT_start__", "__IAT_end__", "__image_base__"}:
            continue
        if addr not in syms or (st == "T" and syms[addr].startswith("_")):
            syms[addr] = name
    return [(a - image_base, n) for a, n in sorted(syms.items()) if a >= image_base]


def analyze_pdata(dll_path: str, func_filter: Optional[str] = None, compare_nm: bool = True) -> dict:
    p = Path(dll_path)
    pe = PePdataParser(p)
    entries: List[dict] = []
    op_hist: Counter[str] = Counter()

    if pe.pdata_rva and pe.pdata_size:
        off = pe.rva_to_off(pe.pdata_rva)
        if off is None:
            pe.parse_errors.append(f".pdata RVA 0x{pe.pdata_rva:x} nicht abbildbar")
        else:
            count = pe.pdata_size // 12
            for idx in range(count):
                eo = off + idx * 12
                if eo + 12 > len(pe.data):
                    pe.parse_errors.append(f"RUNTIME_FUNCTION[{idx}] abgeschnitten")
                    break
                begin_rva, end_rva, unwind_rva = struct.unpack_from("<III", pe.data, eo)
                if begin_rva == 0 and end_rva == 0 and unwind_rva == 0:
                    continue
                if end_rva <= begin_rva:
                    pe.parse_errors.append(f"RUNTIME_FUNCTION[{idx}] ungueltig: 0x{begin_rva:x}..0x{end_rva:x}")
                    continue
                uw = pe.decode_unwind_info(unwind_rva)
                for c in uw["codes"]:
                    op_hist[c["op"]] += 1
                entries.append(
                    {
                        "index": idx,
                        "begin_rva": hex(begin_rva),
                        "end_rva": hex(end_rva),
                        "begin_va": hex(pe.image_base + begin_rva),
                        "end_va": hex(pe.image_base + end_rva),
                        "size_bytes": end_rva - begin_rva,
                        "unwind_rva": hex(unwind_rva),
                        "export_name": pe.exports_by_rva.get(begin_rva),
                        "unwind": uw,
                    }
                )

    # Sortierungs- & Ueberlappungspruefung
    sorted_ok = True
    non_overlap_ok = True
    prev_end = -1
    prev_begin = -1
    for e in entries:
        b = int(e["begin_rva"], 16)
        en = int(e["end_rva"], 16)
        if b < prev_begin:
            sorted_ok = False
        if b < prev_end:
            non_overlap_ok = False
        prev_begin = b
        prev_end = max(prev_end, en)

    # Optionale Ground-Truth-Bewertung gegen nm (rein evaluativ; funktioniert auch auf gestrippten DLLs -> nm leer)
    nm_syms = _load_nm_ground_truth(p, pe.image_base) if compare_nm else []
    pdata_begins = {int(e["begin_rva"], 16) for e in entries}
    nm_by_rva = {rva: nm for rva, nm in nm_syms}
    for e in entries:
        e["nm_symbol"] = nm_by_rva.get(int(e["begin_rva"], 16))

    boundary_eval = None
    if nm_syms:
        # Filtere ein-Befehls-Import-Thunks & CRT-Daten-Labels raus; zaehle benannte Exporte & User-Funktionen
        matched_all = [(rva, nm) for rva, nm in nm_syms if rva in pdata_begins]
        exp_rvas = set(pe.exports_by_rva.keys())
        matched_exp = [rva for rva in exp_rvas if rva in pdata_begins]
        missing_exp = [pe.exports_by_rva[rva] for rva in sorted(exp_rvas) if rva not in pdata_begins]
        boundary_eval = {
            "nm_text_symbols": len(nm_syms),
            "pdata_entries": len(entries),
            "matched_nm_symbols": len(matched_all),
            "nm_match_pct": round(100.0 * len(matched_all) / len(nm_syms), 2),
            "named_exports": len(exp_rvas),
            "matched_exports": len(matched_exp),
            "export_recovery_pct": round(100.0 * len(matched_exp) / len(exp_rvas), 2) if exp_rvas else 0.0,
            "missing_exports_likely_leaf": missing_exp,
        }

    filtered = entries
    if func_filter:
        filtered = [e for e in entries if e["export_name"] == func_filter or e.get("nm_symbol") == func_filter]
        if not filtered:
            raise ValueError(f"Funktion '{func_filter}' nicht in .pdata gefunden in {dll_path}")

    return {
        "dll": p.name,
        "image_base": hex(pe.image_base),
        "pdata_rva": hex(pe.pdata_rva),
        "pdata_size": pe.pdata_size,
        "entry_count": len(entries),
        "sorted_ok": sorted_ok,
        "non_overlap_ok": non_overlap_ok,
        "parse_error_count": len(pe.parse_errors),
        "parse_errors": pe.parse_errors,
        "chained_count": sum(1 for e in entries if e["unwind"]["chained"]),
        "handler_count": sum(1 for e in entries if e["unwind"]["handler_rva"] is not None),
        "unwind_op_counts": dict(sorted(op_hist.items())),
        "symbols_present": len(nm_syms) > 0,
        "boundary_eval": boundary_eval,
        "functions": filtered,
    }


def render_text(rep: dict) -> str:
    lines = [
        f"DLL: {rep['dll']} (ImageBase={rep['image_base']}, .pdata={rep['pdata_rva']} size={rep['pdata_size']} B)",
        (
            f"RUNTIME_FUNCTION={rep['entry_count']}, sorted={rep['sorted_ok']}, non_overlap={rep['non_overlap_ok']}, "
            f"errors={rep['parse_error_count']}, chained={rep['chained_count']}, handlers={rep['handler_count']}, "
            f"symbols_present={rep['symbols_present']}"
        ),
        f"UNWIND_CODEs: {rep['unwind_op_counts']}",
    ]
    if rep["boundary_eval"]:
        be = rep["boundary_eval"]
        lines.append(
            f"Boundary-Eval: exports={be['matched_exports']}/{be['named_exports']} ({be['export_recovery_pct']}%), "
            f"missing_leaf={be['missing_exports_likely_leaf']}, nm_all={be['matched_nm_symbols']}/{be['nm_text_symbols']} ({be['nm_match_pct']}%)"
        )
    for e in rep["functions"]:
        lbl = e["export_name"] or e.get("nm_symbol") or f"sub_{int(e['begin_va'], 16):x}"
        uw = e["unwind"]
        if e["export_name"] or len(rep["functions"]) <= 15:
            lines.append(
                f"  {lbl}: {e['begin_va']}..{e['end_va']} ({e['size_bytes']} B) "
                f"frame={uw['total_frame_bytes']}B (alloc={uw['stack_alloc_bytes']}, push={uw['push_bytes']}) "
                f"regs={uw['saved_nonvol_regs']} fpreg={uw['frame_register']} chained={uw['chained']} flags={uw['flags']}"
            )
    return "\n".join(lines)


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Windows-x64 .pdata/.xdata UNWIND_INFO- & Stack-Frame-Reconstructor")
    ap.add_argument("--dll", required=True, help="Pfad zur eigenen ungeschuetzten Windows-x64-DLL")
    ap.add_argument("--func", help="Optionaler Funktionsname (Export oder nm-Symbol)")
    ap.add_argument("--json", action="store_true", help="JSON-Ausgabe")
    args = ap.parse_args(argv)

    rep = analyze_pdata(args.dll, func_filter=args.func)
    if args.json:
        print(json.dumps(rep, indent=2, ensure_ascii=False))
    else:
        print(render_text(rep))
    return 0


if __name__ == "__main__":
    sys.exit(main())
