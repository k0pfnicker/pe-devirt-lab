#!/usr/bin/env python3
"""VM-Interpreter-Execution-Profiler & Backward-Slice auf toy_stack_vm.dll (re_lab).

Nutzt ausschliesslich Python-3-Stdlib und importiert emu_toy_vm_x64.py,
pe_disasm_cfg.py sowie win_pe_taint_slicer.py (ohne Altdateien zu aendern).
Profiliert 100 % unsere eigene re_lab/toy_stack_vm.dll (kein VMProtect-Disassembly).
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

HERE = Path(__file__).resolve().parent
VM_DLL = HERE / "toy_stack_vm.dll"
ORIG_BASE = 0x180000000
TARGET_BASE = 0x200000000
RELOC_DELTA = TARGET_BASE - ORIG_BASE

OPCODE_NAMES = {
    0x01: "OP_PUSH",
    0x02: "OP_LOAD_ARG",
    0x03: "OP_LOAD_REG",
    0x04: "OP_STORE_REG",
    0x05: "OP_DUP",
    0x06: "OP_POP",
    0x07: "OP_NOP",
    0x10: "OP_ADD",
    0x11: "OP_SUB",
    0x12: "OP_XOR",
    0x13: "OP_AND",
    0x14: "OP_OR",
    0x15: "OP_NOT",
    0x16: "OP_ROTL32",
    0x17: "OP_MUL",
    0x20: "OP_CMP",
    0x21: "OP_JZ",
    0x22: "OP_JMP",
    0x23: "OP_RET",
}

# Block-Klassen in vm_exec (abgeleitet aus pe_disasm_cfg.py auf unserer eigenen DLL)
FETCH_DECODE_DISPATCH_BLOCKS = (
    set(range(60, 66))
    | {50, 51, 76, 77, 107}
    | set(range(112, 122))
)
STACK_MEM_PLUMBING_BLOCKS = (
    set(range(0, 11))
    | set(range(20, 49))
    | set(range(102, 107))
    | {111, 122}
)
ALU_CORE_BLOCKS = {49, 52, 53} | set(range(78, 88))
VM_CF_BLOCKS = set(range(88, 102))
ALU_PAYLOAD_BLOCKS = ALU_CORE_BLOCKS | VM_CF_BLOCKS

DEFAULT_CASES = [
    ("vm_pure_mix", "vm_pure_mix", [0x12345678]),
    ("vm_bitwise_func:0", "vm_bitwise_func", [0xF0F0AA55, 0x0FF055AA, 0]),
    ("vm_bitwise_func:1", "vm_bitwise_func", [0xF0F0AA55, 0x0FF055AA, 1]),
    ("vm_bitwise_func:2", "vm_bitwise_func", [0xF0F0AA55, 0x0FF055AA, 2]),
]


def _load_mod(name: str, filename: str):
    if str(HERE) not in sys.path:
        sys.path.insert(0, str(HERE))
    spec = importlib.util.spec_from_file_location(name, str(HERE / filename))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Kann {filename} nicht laden")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


et = _load_mod("emu_toy_vm_x64", "emu_toy_vm_x64.py")
pc = _load_mod("pe_disasm_cfg", "pe_disasm_cfg.py")
ts = _load_mod("win_pe_taint_slicer", "win_pe_taint_slicer.py")
wph = _load_mod("win_pe_emu_harness", "win_pe_emu_harness.py")


def _load_symbol_ranges() -> List[Tuple[int, int, str]]:
    """Liest die Funktionsbereiche unserer Hilfsfunktionen via pe_disasm_cfg."""
    ranges: List[Tuple[int, int, str]] = []
    for fn in ("vm_pure_mix", "vm_bitwise_func", "vm_opcode_len", "read_le32", "vm_exec"):
        try:
            d = pc.analyze_function(str(VM_DLL), fn)
            ranges.append((int(d["start_addr"], 16) + RELOC_DELTA, int(d["end_addr"], 16) + RELOC_DELTA, fn))
        except Exception:
            pass
    return ranges


def _classify_location(label: str) -> Tuple[str, str]:
    """Ordnet einen Block oder Callee einer Hauptkategorie und Unterkategorie zu."""
    if label == "fn:vm_opcode_len":
        return "fetch_decode_dispatch", "vm_opcode_len"
    if label in {"fn:read_le32", "fn:vm_pure_mix", "fn:vm_bitwise_func"}:
        return "stack_mem_plumbing", label[3:]
    if label.startswith("B"):
        bid = int(label[1:])
        if bid in FETCH_DECODE_DISPATCH_BLOCKS:
            if bid in {50, 51}:
                return "fetch_decode_dispatch", "inner_alu_dispatch"
            if bid in {76, 77}:
                return "fetch_decode_dispatch", "outer_opcode_dispatch"
            if bid in {107} or 112 <= bid <= 121:
                return "fetch_decode_dispatch", "tail_trampoline"
            return "fetch_decode_dispatch", "fetch_bounds_step"
        if bid in STACK_MEM_PLUMBING_BLOCKS:
            if bid <= 10 or bid in {111, 122}:
                return "stack_mem_plumbing", "vm_exec_prologue_epilogue"
            if 20 <= bid <= 48:
                return "stack_mem_plumbing", "stack_reg_handlers"
            return "stack_mem_plumbing", "nop_ret_handlers"
        if bid in ALU_CORE_BLOCKS:
            return "alu_payload_handler", "alu_math_handlers"
        if bid in VM_CF_BLOCKS:
            return "alu_payload_handler", "vm_cf_handlers"
    return "other", label


def _adapter_insn_effects(ins: dict, include_frame_regs: bool = False):
    """Duenner Adapter fuer die 4 in win_pe_taint_slicer.py fehlenden Mnemonics."""
    mn = ins["mnemonic"]
    ops = ins["ops"]
    rb = ins["regs_before"]
    end_addr = ins["addr"] + ins["len"]
    if mn == "cdqe":
        return {"rax"}, set(), {"rax"}, set()
    if mn in {"pxor", "movdqa", "movaps"} and len(ops) == 2:
        def_r: set[str] = set()
        def_m: set[int] = set()
        use_r: set[str] = set()
        use_m: set[int] = set()
        dst, src = ops[0].strip(), ops[1].strip()
        dst_l, src_l = dst.lower(), src.lower()
        if mn == "pxor" and dst_l == src_l and dst_l.startswith("xmm"):
            return {dst_l}, set(), set(), set()
        dm = ts.eval_mem_operand(dst, rb, end_addr, 16)
        if dm is not None:
            def_m.update(ts.mem_bytes(dm[0], dm[1]))
            for ar in dm[2]:
                if include_frame_regs or ar not in ts.FRAME_REGS:
                    use_r.add(ar)
        elif dst_l.startswith("xmm"):
            def_r.add(dst_l)
            if mn == "pxor":
                use_r.add(dst_l)
        sm = ts.eval_mem_operand(src, rb, end_addr, 16)
        if sm is not None:
            use_m.update(ts.mem_bytes(sm[0], sm[1]))
            for ar in sm[2]:
                if include_frame_regs or ar not in ts.FRAME_REGS:
                    use_r.add(ar)
        elif src_l.startswith("xmm"):
            use_r.add(src_l)
        return def_r, def_m, use_r, use_m
    return ts.insn_effects(ins, include_frame_regs=include_frame_regs)


def _measure_taint_slicer_on_trace(run: dict) -> dict:
    """Prueft rohe Decoder-Abdeckung von win_pe_taint_slicer.py und fuehrt Slice via Adapter aus."""
    lines: List[str] = []
    for ev in run["events"]:
        rl, il = ev.format_pair()
        lines.append(rl)
        lines.append(il)
    final_parts = [f"{n}=0x{run['final_regs'][n]:x}" for n in et.REG64_NAMES]
    lines.append("r:" + " ".join(final_parts))

    with tempfile.TemporaryDirectory(prefix="vm_prof_slice_") as td:
        tp = Path(td) / "live_vm.trace"
        tp.write_text("\n".join(lines) + "\n", encoding="utf-8")
        _meta, insns = ts.parse_trace(str(tp))

        # 1. Rohe Abdeckung des unveraenderten win_pe_taint_slicer.py
        raw_ok = 0
        raw_fail_counts: Counter[str] = Counter()
        raw_fail_samples: Dict[str, str] = {}
        for ins in insns:
            try:
                ts.insn_effects(ins, include_frame_regs=False)
                raw_ok += 1
            except ValueError:
                raw_fail_counts[ins["mnemonic"]] += 1
                raw_fail_samples.setdefault(ins["mnemonic"], ins["disasm"])

        # 2. Backward-Slice mit Minimal-Adapter (nur pxor/movdqa/movaps/cdqe ergaenzt)
        live_r = {"rax"}
        live_m: set[int] = set()
        kept = 0
        violations = 0
        kept_by_cat: Counter[str] = Counter()
        for idx in range(len(insns) - 1, -1, -1):
            ins = insns[idx]
            if idx == len(insns) - 1 and ins["mnemonic"] == "ret":
                continue
            def_r, def_m, use_r, use_m = _adapter_insn_effects(ins, include_frame_regs=False)
            hit_r = def_r & live_r
            hit_m = def_m & live_m
            if hit_r or hit_m:
                kept += 1
                kept_by_cat[ts.classify_insn(ins["mnemonic"], ins["ops"])] += 1
                dst_tok = ins["ops"][0] if ins["ops"] else ""
                partial = ins["mnemonic"] in {
                    "mov", "add", "sub", "and", "or", "xor", "not", "neg",
                    "inc", "dec", "shl", "shr", "rol", "ror",
                } and (ts.reg_width(dst_tok) in {1, 2})
                if not partial:
                    live_r -= def_r
                live_m -= def_m
                live_r |= use_r
                live_m |= use_m
            else:
                if (def_r & live_r) or (def_m & live_m):
                    violations += 1

    total = len(insns)
    return {
        "raw_supported": raw_ok,
        "raw_total": total,
        "raw_coverage_pct": round((raw_ok / total) * 100.0, 2) if total else 0.0,
        "raw_unsupported_mnemonics": dict(sorted(raw_fail_counts.items())),
        "raw_unsupported_samples": raw_fail_samples,
        "adapter_added_mnemonics": ["cdqe", "movaps", "movdqa", "pxor"],
        "adapter_sliced_insns": kept,
        "adapter_removed_insns": total - kept,
        "adapter_reduction_pct": round(((total - kept) / total) * 100.0, 2) if total else 0.0,
        "adapter_soundness_violations": violations,
        "adapter_input_live_regs": sorted(live_r),
        "adapter_input_live_mem_bytes": len(live_m),
        "adapter_kept_by_category": dict(sorted(kept_by_cat.items())),
    }


def _decode_opcode_hist(jt_hits: Dict[str, int]) -> Dict[str, int]:
    """Wandelt main_jt_hits ({'0x01': 14, ...}) in benannte Opcodes um."""
    out: Dict[str, int] = {}
    for k, v in jt_hits.items():
        try:
            code = int(str(k).split(":")[0], 0)
        except ValueError:
            code = -1
        nm = OPCODE_NAMES.get(code, f"OP_0x{code:02x}" if code >= 0 else str(k))
        out[nm] = out.get(nm, 0) + int(v)
    return dict(sorted(out.items(), key=lambda kv: (-kv[1], kv[0])))


def profile_all(run_slicer: bool = True) -> dict:
    pe = wph.load_pe64_image(VM_DLL, target_base=TARGET_BASE)
    emu = et.ToyVmX64Emulator(pe)

    cfg = pc.analyze_function(str(VM_DLL), "vm_exec")
    vm_blocks: List[Tuple[int, int, str, str]] = [
        (int(b["start"], 16) + RELOC_DELTA, int(b["end"], 16) + RELOC_DELTA, b["label"], b["term"])
        for b in cfg["blocks"]
    ]
    sym_ranges = [r for r in _load_symbol_ranges() if r[2] != "vm_exec"]

    def resolve_loc(va: int) -> Tuple[str, str]:
        for s, e, lbl, term in vm_blocks:
            if s <= va <= e:
                return lbl, term
        for s, e, fn in sym_ranges:
            if s <= va <= e:
                return f"fn:{fn}", fn
        return f"unmapped:0x{va:x}", "unknown"

    results: List[dict] = []
    for case_id, fn, args in DEFAULT_CASES:
        run = emu.run_vm(fn, args, record_trace=True)
        meta = run["meta"]
        total = len(run["events"])
        blk_counts: Counter[str] = Counter()
        blk_terms: Dict[str, str] = {}
        cat_counts: Counter[str] = Counter()
        sub_counts: Counter[str] = Counter()
        vm_exec_insns = 0
        mapped_total = 0

        for ev in run["events"]:
            lbl, term = resolve_loc(ev.rip)
            blk_counts[lbl] += 1
            blk_terms[lbl] = term
            if lbl.startswith("B"):
                vm_exec_insns += 1
                mapped_total += 1
            elif lbl.startswith("fn:"):
                mapped_total += 1
            cat, sub = _classify_location(lbl)
            cat_counts[cat] += 1
            sub_counts[sub] += 1

        top10 = [
            {
                "block": lbl,
                "insns": cnt,
                "pct": round((cnt / total) * 100.0, 2),
                "category": _classify_location(lbl)[0],
                "subcategory": _classify_location(lbl)[1],
                "term": blk_terms[lbl],
            }
            for lbl, cnt in blk_counts.most_common(10)
        ]

        categories = {
            k: {"insns": cat_counts[k], "pct": round((cat_counts[k] / total) * 100.0, 2)}
            for k in ("fetch_decode_dispatch", "stack_mem_plumbing", "alu_payload_handler", "other")
            if cat_counts[k] > 0 or k != "other"
        }

        entry = {
            "case_id": case_id,
            "function": fn,
            "args_hex": meta["args_hex"],
            "rax_hex": meta["rax_hex"],
            "total_insns": total,
            "vm_exec_insns": vm_exec_insns,
            "vm_exec_pct": round((vm_exec_insns / total) * 100.0, 2),
            "mapped_insns": mapped_total,
            "mapped_pct": round((mapped_total / total) * 100.0, 2),
            "t_semantic_ops": meta["t_semantic_ops"],
            "t_vm_ops": meta["t_vm_ops"],
            "main_jt_hits_total": meta["main_jt_total_hits"],
            "alu_jt_hits_total": meta["alu_jt_total_hits"],
            "x64_per_vm_op": meta["x64_per_vm_op"],
            "callee_saved_ok": meta["callee_saved_ok"],
            "categories": categories,
            "subcategories": dict(sorted(sub_counts.items())),
            "top_10_blocks": top10,
            "opcode_distribution": _decode_opcode_hist(meta["main_jt_hits"]),
            "alu_jt_hits_raw": meta["alu_jt_hits"],
        }
        if run_slicer and case_id in {"vm_pure_mix", "vm_bitwise_func:0"}:
            entry["taint_slice"] = _measure_taint_slicer_on_trace(run)
        results.append(entry)

    return {
        "dll": str(VM_DLL.name),
        "original_base": f"0x{ORIG_BASE:x}",
        "loaded_base": f"0x{TARGET_BASE:x}",
        "reloc_delta": f"0x{RELOC_DELTA:x}",
        "jump_tables": cfg["jump_tables"],
        "vm_exec_static_blocks": cfg["metrics"]["blocks"],
        "cases": results,
    }


def render_text(rep: dict) -> str:
    lines = [
        f"DLL: {rep['dll']} (orig={rep['original_base']} -> relo={rep['loaded_base']}, delta=+{rep['reloc_delta']})",
        f"vm_exec statische Bloecke: {rep['vm_exec_static_blocks']}, Jump-Tables: {len(rep['jump_tables'])}",
    ]
    for c in rep["cases"]:
        cats = c["categories"]
        lines += [
            "",
            f"=== {c['case_id']} (RAX={c['rax_hex']}, total={c['total_insns']}, T'_vm={c['t_vm_ops']}, main_jt={c['main_jt_hits_total']}, alu_jt={c['alu_jt_hits_total']}, mapped={c['mapped_pct']:.1f} %) ===",
            (
                f"  Fetch/Decode/Dispatch: {cats['fetch_decode_dispatch']['insns']:4d} ({cats['fetch_decode_dispatch']['pct']:5.2f} %) | "
                f"Stack/Mem-Plumbing: {cats['stack_mem_plumbing']['insns']:4d} ({cats['stack_mem_plumbing']['pct']:5.2f} %) | "
                f"ALU/Payload-Handler: {cats['alu_payload_handler']['insns']:4d} ({cats['alu_payload_handler']['pct']:5.2f} %)"
            ),
            f"  Top-5 Bloecke: " + ", ".join(f"{b['block']}={b['insns']}({b['pct']:.1f}%)" for b in c["top_10_blocks"][:5]),
            f"  Opcodes: {c['opcode_distribution']}",
        ]
        if "taint_slice" in c:
            tsr = c["taint_slice"]
            lines.append(
                f"  Taint-Slicer: raw={tsr['raw_supported']}/{tsr['raw_total']} ({tsr['raw_coverage_pct']:.2f} %, fehlt={tsr['raw_unsupported_mnemonics']}) | "
                f"Adapter-Slice={tsr['raw_total']}->{tsr['adapter_sliced_insns']} (-{tsr['adapter_reduction_pct']:.2f} %, viol={tsr['adapter_soundness_violations']})"
            )
    return "\n".join(lines)


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="VM-Interpreter-Execution-Profiler fuer re_lab/toy_stack_vm.dll")
    ap.add_argument("--json", action="store_true", help="Ausgabe als JSON")
    ap.add_argument("--no-slice", action="store_true", help="Taint-Slicer-Analyse ueberspringen")
    args = ap.parse_args(argv)

    rep = profile_all(run_slicer=not args.no_slice)
    if args.json:
        print(json.dumps(rep, indent=2, ensure_ascii=False))
    else:
        print(render_text(rep))
    return 0


if __name__ == "__main__":
    sys.exit(main())
