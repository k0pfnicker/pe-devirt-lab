#!/usr/bin/env python3
"""Static `.rdata` DIR64 VTable detector & Unicorn-2 indirect-call resolver (Wave 29).

Recovers function-pointer VTables and closes indirect-call edges inside
`re_lab/toy_vtable_demo.dll` **without reading `toy_vtable_demo.c` and without
hardcoded RVAs or callsites**:
  1. Static phase (PE32+ headers + `BaseReloc` `DIR64` + `.pdata`): scans
     `.rdata` for contiguous runs of 8-byte `DIR64`-relocated pointers
     (`>= min_slots`, default `3`). Accepts runs whose targets ALL land on
     executable `.text` `.pdata` `RUNTIME_FUNCTION` start RVAs (`2 x 3`
     VTables), and explicitly rejects contiguous non-code pointer arrays (e.g.
     string-pointer tables and table-of-tables pointers) with `0` false alarms.
  2. Dynamic phase (Unicorn 2.1.4 + Capstone 5 `detail=True`): disassembles
     `vtable_dispatch` and `vtable_chain_fold` in-process to find indirect
     `call` instructions, attaches `UC_HOOK_CODE` at each callsite, resolves
     every live `(callsite_rva -> resolved_target_rva)` edge from Unicorn
     registers/memory, checks bit-exact parity against Python references, verifies
     `callee_saved_ok=True`, and proves `6/6` VTable edge closure.
  3. Negative probes: out-of-range `tbl_id`/`slot` return `0` without fault,
     and non-code `.rdata` pointer tables are rejected (`rejected >= 1`).

Zero VMProtect disassembly, zero anti-debug/evasion tricks, zero pip installs.
"""

from __future__ import annotations

import argparse
import json
import os
import struct
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

_THIS_DIR = Path(__file__).resolve().parent
_ROOT_DIR = _THIS_DIR.parent
_VENV_PY = _ROOT_DIR / ".venv" / "bin" / "python"
DEFAULT_DLL = _THIS_DIR / "toy_vtable_demo.dll"
U32_MASK = 0xFFFFFFFF
U64_MASK = (1 << 64) - 1


def _ensure_venv(argv: Optional[Sequence[str]] = None) -> Optional[int]:
    """Re-executes via project `.venv/bin/python -B` when Capstone/Unicorn is absent."""
    if os.environ.get("RE_LAB_NO_VENV_REEXEC") == "1":
        return None
    try:
        import capstone  # noqa: F401
        import unicorn  # noqa: F401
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


def _rotl32(x: int, r: int) -> int:
    """32-bit left rotation."""
    r &= 31
    x &= U32_MASK
    return ((x << r) | (x >> ((32 - r) & 31))) & U32_MASK


def _ref_ops(tbl_id: int, slot: int, a: int, b: int) -> int:
    """Independent pure-Python reference for `OpsA` (tbl 0) and `OpsB` (tbl 1)."""
    a &= U32_MASK
    b &= U32_MASK
    if tbl_id == 0:
        if slot == 0:
            return ((a + b * 3) ^ 0x11223344) & U32_MASK
        if slot == 1:
            return ((a ^ b) + 0x9E3779B9) & U32_MASK
        if slot == 2:
            return (_rotl32(a + 0x517CC1B7, (b & 15) + 3) ^ b) & U32_MASK
    if tbl_id == 1:
        if slot == 0:
            return ((a - b * 5) ^ 0x55667788) & U32_MASK
        if slot == 1:
            return ((a | (b ^ 0x0F0F0F0F)) + 0x7F4A7C15) & U32_MASK
        if slot == 2:
            return (a * 0x45D9F3B + b + 0x13579BDF) & U32_MASK
    return 0


def _collect_dir64_relocs(data: bytes, pe: Dict[str, Any]) -> List[int]:
    """Returns sorted RVAs of all `IMAGE_REL_BASED_DIR64` entries in `data`."""
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    opt_off = e_lfanew + 24
    rel_rva, rel_sz = struct.unpack_from("<II", data, opt_off + 112 + 5 * 8)
    if rel_rva == 0 or rel_sz == 0:
        return []
    roff = pe["rva_to_off"](rel_rva)
    if roff is None:
        return []
    rvas: Set[int] = set()
    pos = 0
    while pos + 8 <= rel_sz:
        page_rva, blk_sz = struct.unpack_from("<II", data, roff + pos)
        if page_rva == 0 and blk_sz == 0:
            break
        for k in range((blk_sz - 8) // 2):
            ent = struct.unpack_from("<H", data, roff + pos + 8 + k * 2)[0]
            if (ent >> 12) == 10:  # DIR64
                rvas.add(page_rva + (ent & 0xFFF))
        pos += blk_sz
    return sorted(rvas)


def scan_rdata_vtables(data: bytes, *, min_slots: int = 3) -> Dict[str, Any]:
    """Statically recovers `.rdata` DIR64 VTables and rejects non-code pointer tables."""
    if str(_THIS_DIR) not in sys.path:
        sys.path.insert(0, str(_THIS_DIR))
    import capstone_cfg_builder as ccb

    pe = ccb._parse_pe_layout(data)
    base = pe["image_base"]
    rdata = next((s for s in pe["sections"] if s["name"] == ".rdata"), None)
    text = next((s for s in pe["sections"] if s["name"] == ".text"), None)
    if rdata is None or text is None:
        raise ValueError("Missing .rdata or .text section")
    rdata_lo, rdata_hi = rdata["va"], rdata["va"] + rdata["vsize"]
    text_lo, text_hi = text["va"], text["va"] + text["vsize"]
    pdata_starts = {b for b, _ in pe["pdata_ranges"]}

    rdata_relocs = [r for r in _collect_dir64_relocs(data, pe) if rdata_lo <= r < rdata_hi]
    # Group contiguous 8-byte DIR64 slots AND partition into homogeneous
    # code-pointer (`.text` + `.pdata` start) vs. non-code sub-runs so adjacent
    # metadata tables (e.g. a pointer-to-VTable array right before a VTable)
    # never mask a genuine VTable.
    raw_runs: List[List[Tuple[int, Dict[str, Any], bool]]] = []
    for slot_rva in rdata_relocs:
        off = pe["rva_to_off"](slot_rva)
        if off is None or off + 8 > len(data):
            continue
        tgt_va = struct.unpack_from("<Q", data, off)[0]
        tgt_rva = tgt_va - base
        tgt_sec = pe["section_for_rva"](tgt_rva) or "unmapped"
        in_text = text_lo <= tgt_rva < text_hi
        is_pdata = tgt_rva in pdata_starts
        is_code = in_text and is_pdata
        slot_info = {
            "slot_rva": f"0x{slot_rva:x}",
            "target_rva": f"0x{tgt_rva:x}",
            "target_section": tgt_sec,
            "is_pdata_start": is_pdata,
        }
        if raw_runs and slot_rva == raw_runs[-1][-1][0] + 8 and is_code == raw_runs[-1][-1][2]:
            raw_runs[-1].append((slot_rva, slot_info, is_code))
        else:
            raw_runs.append([(slot_rva, slot_info, is_code)])

    vtables: List[Dict[str, Any]] = []
    rejected: List[Dict[str, Any]] = []
    for run in raw_runs:
        if len(run) < 2:
            continue
        slots = [item[1] for item in run]
        is_code_run = run[0][2]
        if is_code_run and len(run) >= min_slots:
            vtables.append({
                "table_rva": f"0x{run[0][0]:x}",
                "slot_count": len(run),
                "slots": slots,
            })
        elif not is_code_run:
            # Preview printable ASCII if pointing to .rdata strings
            sample_preview: Optional[str] = None
            first_tgt_rva = int(slots[0]["target_rva"], 16)
            first_off = pe["rva_to_off"](first_tgt_rva)
            if first_off is not None and slots[0]["target_section"] == ".rdata":
                end = data.find(b"\x00", first_off, min(len(data), first_off + 32))
                if end > first_off:
                    cand = data[first_off:end]
                    if all(0x20 <= b <= 0x7E for b in cand):
                        sample_preview = cand.decode("ascii")
            rejected.append({
                "table_rva": f"0x{run[0][0]:x}",
                "slot_count": len(run),
                "reason": "targets_not_text_pdata_starts",
                "target_sections": sorted({s["target_section"] for s in slots}),
                "sample_string": sample_preview,
            })

    all_static_targets = sorted({s["target_rva"] for vt in vtables for s in vt["slots"]})
    return {
        "image_base_disk": f"0x{base:x}",
        "rdata_dir64_count": len(rdata_relocs),
        "vtable_count": len(vtables),
        "vtables": vtables,
        "static_target_rvas": all_static_targets,
        "rejected_non_code_tables": rejected,
    }


def _find_indirect_calls_in_export(data: bytes, func_name: str) -> List[Dict[str, Any]]:
    """Uses Capstone 5 (`detail=True`) to locate indirect `call` sites inside `func_name`."""
    from capstone import CS_ARCH_X86, CS_GRP_CALL, CS_MODE_64, Cs
    from capstone.x86 import X86_OP_IMM
    import capstone_cfg_builder as ccb

    pe = ccb._parse_pe_layout(data)
    _label, b_rva, e_rva = ccb._resolve_func_bounds(pe, func_name)
    off = pe["rva_to_off"](b_rva)
    if off is None:
        raise ValueError(f"Unmapped export RVA 0x{b_rva:x}")
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    sites: List[Dict[str, Any]] = []
    for ins in md.disasm(data[off : off + (e_rva - b_rva)], b_rva):
        if CS_GRP_CALL in ins.groups and ins.operands and ins.operands[0].type != X86_OP_IMM:
            sites.append({
                "rva": ins.address,
                "size": ins.size,
                "mnemonic": ins.mnemonic,
                "op_str": ins.op_str,
                "insn": ins,
            })
    return sites


def _cap_reg_to_uc(cap_reg_name: str) -> int:
    """Maps a Capstone x86-64 register name to its Unicorn register constant."""
    from unicorn import x86_const as uc_x86

    return getattr(uc_x86, f"UC_X86_REG_{cap_reg_name.upper()}")


def _resolve_operand_target(uc: Any, ins: Any, rip_va: int) -> int:
    """Evaluates an indirect `call` operand target directly from Unicorn state."""
    from capstone.x86 import X86_OP_MEM, X86_OP_REG, X86_REG_RIP

    op = ins.operands[0]
    if op.type == X86_OP_REG:
        return uc.reg_read(_cap_reg_to_uc(ins.reg_name(op.reg))) & U64_MASK
    if op.type == X86_OP_MEM:
        mem = op.mem
        eff = mem.disp
        if mem.base == X86_REG_RIP:
            eff += rip_va + ins.size
        elif mem.base != 0:
            eff += uc.reg_read(_cap_reg_to_uc(ins.reg_name(mem.base)))
        if mem.index != 0:
            eff += uc.reg_read(_cap_reg_to_uc(ins.reg_name(mem.index))) * mem.scale
        return struct.unpack("<Q", uc.mem_read(eff & U64_MASK, 8))[0]
    raise RuntimeError(f"Unsupported indirect call operand at 0x{rip_va:x}: {ins.op_str}")


def trace_indirect_calls(dll_path: Path = DEFAULT_DLL, base: int = 0x200000000) -> Dict[str, Any]:
    """Traces indirect calls dynamically in Unicorn 2 and cross-checks static VTables."""
    if str(_THIS_DIR) not in sys.path:
        sys.path.insert(0, str(_THIS_DIR))
    from unicorn import (
        UC_ARCH_X86,
        UC_HOOK_CODE,
        UC_MODE_64,
        UC_PROT_EXEC,
        UC_PROT_READ,
        UC_PROT_WRITE,
        Uc,
    )
    from unicorn.x86_const import (
        UC_X86_REG_R12,
        UC_X86_REG_R13,
        UC_X86_REG_R14,
        UC_X86_REG_R15,
        UC_X86_REG_R8,
        UC_X86_REG_R9,
        UC_X86_REG_RAX,
        UC_X86_REG_RBP,
        UC_X86_REG_RBX,
        UC_X86_REG_RCX,
        UC_X86_REG_RDI,
        UC_X86_REG_RDX,
        UC_X86_REG_RSI,
        UC_X86_REG_RSP,
    )
    from win_pe_emu_harness import PROT_R, PROT_W, PROT_X, load_pe64_image

    t0 = time.perf_counter()
    raw = dll_path.read_bytes()
    static = scan_rdata_vtables(raw, min_slots=3)

    sites_by_rva: Dict[int, Any] = {}
    export_sites: Dict[str, List[Dict[str, str]]] = {}
    for fn in ("vtable_dispatch", "vtable_chain_fold"):
        found = _find_indirect_calls_in_export(raw, fn)
        export_sites[fn] = [
            {"callsite_rva": f"0x{s['rva']:x}", "insn": f"{s['mnemonic']} {s['op_str']}"}
            for s in found
        ]
        for s in found:
            sites_by_rva[s["rva"]] = s["insn"]

    pe = load_pe64_image(dll_path, target_base=base)
    mu = Uc(UC_ARCH_X86, UC_MODE_64)
    for r in pe.mem.regions:
        uprot = (
            (UC_PROT_READ if r.perms & PROT_R else 0)
            | (UC_PROT_WRITE if r.perms & PROT_W else 0)
            | (UC_PROT_EXEC if r.perms & PROT_X else 0)
        )
        mu.mem_map(r.base, r.size, uprot)
        mu.mem_write(r.base, bytes(r.data))

    saved_init = (
        (UC_X86_REG_RBX, 0x1122334455667788),
        (UC_X86_REG_RBP, 0x2233445566778899),
        (UC_X86_REG_RDI, 0x33445566778899AA),
        (UC_X86_REG_RSI, 0x445566778899AABB),
        (UC_X86_REG_R12, 0x5566778899AABBCC),
        (UC_X86_REG_R13, 0x66778899AABBCCDD),
        (UC_X86_REG_R14, 0x778899AABBCCDDEE),
        (UC_X86_REG_R15, 0x8899AABBCCDDEEFF),
    )
    ret_bytes = struct.pack("<Q", pe.ret_sentinel)
    current_fn: List[str] = [""]
    edge_counts: Dict[Tuple[str, str, str], int] = {}

    def on_icall(uc: Any, address: int, _size: int, _ud: Any) -> None:
        """Resolves and counts each live indirect call target fired inside Unicorn."""
        rva = address - base
        ins = sites_by_rva.get(rva)
        if ins is not None:
            tgt_va = _resolve_operand_target(uc, ins, address)
            key = (current_fn[0], f"0x{rva:x}", f"0x{tgt_va - base:x}")
            edge_counts[key] = edge_counts.get(key, 0) + 1

    for site_rva in sites_by_rva:
        va = base + site_rva
        mu.hook_add(UC_HOOK_CODE, on_icall, begin=va, end=va)

    def call_u32(fn_name: str, args: Sequence[int]) -> Tuple[int, bool]:
        """Invokes a PE64 export via MS x64 ABI and verifies callee-saved registers."""
        current_fn[0] = fn_name
        for rid, val in saved_init:
            mu.reg_write(rid, val)
        for rid in (UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9):
            mu.reg_write(rid, 0)
        for rid, val in zip((UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9), args):
            mu.reg_write(rid, val & U64_MASK)
        mu.mem_write(pe.initial_rsp, ret_bytes)
        mu.reg_write(UC_X86_REG_RSP, pe.initial_rsp)
        mu.emu_start(pe.exports[fn_name], pe.ret_sentinel)
        callee_ok = all(mu.reg_read(rid) == val for rid, val in saved_init) and (
            mu.reg_read(UC_X86_REG_RSP) == pe.initial_rsp + 8
        )
        return mu.reg_read(UC_X86_REG_RAX) & U32_MASK, callee_ok

    dispatch_results: List[Dict[str, Any]] = []
    fold_results: List[Dict[str, Any]] = []
    all_callee_ok = True
    all_parity_ok = True

    test_pairs = ((0x12345678, 0x9ABCDEF0), (0xCAFEBABE, 0x0000002A))
    for tbl in (0, 1):
        for slot in (0, 1, 2):
            for a, b in test_pairs:
                got, ok_cs = call_u32("vtable_dispatch", (tbl, slot, a, b))
                exp = (_ref_ops(tbl, slot, a, b) ^ 0xA5A55A5A) & U32_MASK
                all_callee_ok = all_callee_ok and ok_cs
                all_parity_ok = all_parity_ok and (got == exp)
                dispatch_results.append({"tbl": tbl, "slot": slot, "ret_hex": f"0x{got:08x}", "match": got == exp})

    for tbl in (0, 1):
        for a, b in test_pairs:
            got, ok_cs = call_u32("vtable_chain_fold", (tbl, a, b))
            acc = a
            for s in range(3):
                acc = _ref_ops(tbl, s, acc, b + s)
            all_callee_ok = all_callee_ok and ok_cs
            all_parity_ok = all_parity_ok and (got == acc)
            fold_results.append({"tbl": tbl, "ret_hex": f"0x{got:08x}", "match": got == acc})

    # Negative probes: invalid table/slot indices return 0 cleanly without fault
    neg_tbl, ok1 = call_u32("vtable_dispatch", (99, 0, 1, 2))
    neg_slot, ok2 = call_u32("vtable_dispatch", (0, 99, 1, 2))
    neg_fold, ok3 = call_u32("vtable_chain_fold", (99, 1, 2))
    lbl_lens = [call_u32("vtable_label_len", (i,))[0] for i in (0, 1, 2, 99)]
    all_callee_ok = all_callee_ok and ok1 and ok2 and ok3

    resolved_edges = [
        {"export": fn, "callsite_rva": cs, "target_rva": tgt, "hits": cnt}
        for (fn, cs, tgt), cnt in sorted(edge_counts.items())
    ]
    dyn_targets = sorted({e["target_rva"] for e in resolved_edges})
    static_set = set(static["static_target_rvas"])
    dyn_set = set(dyn_targets)
    closed_targets = sorted(static_set & dyn_set)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    neg_ok = (
        neg_tbl == 0
        and neg_slot == 0
        and neg_fold == 0
        and lbl_lens == [15, 14, 15, 0]
        and len(static["rejected_non_code_tables"]) >= 1
    )
    all_ok = (
        all_parity_ok
        and all_callee_ok
        and neg_ok
        and static["vtable_count"] == 2
        and len(closed_targets) == len(static_set) == 6
    )
    return {
        "schema": "re_lab.pe_vtable_and_icall_tracer.v1",
        "dll": dll_path.name,
        "loaded_base": f"0x{base:x}",
        "relocs_applied": pe.relocs_applied,
        "null_page_mapped": pe.mem.find_region(0, 1) is not None,
        "callee_saved_ok": all_callee_ok,
        "wall_ms": round(elapsed_ms, 2),
        "static_analysis": static,
        "indirect_callsites": export_sites,
        "dynamic_edges": resolved_edges,
        "dynamic_unique_targets": dyn_targets,
        "closure": {
            "static_slot_targets": len(static_set),
            "dynamic_targets_hit": len(dyn_set),
            "closed_targets": len(closed_targets),
            "coverage_ratio": round(len(closed_targets) / len(static_set), 4) if static_set else 0.0,
            "missing_static_targets": sorted(static_set - dyn_set),
            "extra_dynamic_targets": sorted(dyn_set - static_set),
        },
        "parity": {
            "dispatch_checks": len(dispatch_results),
            "fold_checks": len(fold_results),
            "all_parity_ok": all_parity_ok,
        },
        "negative_probes": {
            "invalid_tbl_ret": neg_tbl,
            "invalid_slot_ret": neg_slot,
            "invalid_fold_ret": neg_fold,
            "label_lengths_0_1_2_99": lbl_lens,
            "rejected_non_code_count": len(static["rejected_non_code_tables"]),
            "ok": neg_ok,
        },
        "all_checks_ok": all_ok,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI entry point supporting `--dll`, `--base`, `--json`, and `--no-venv`."""
    if "--no-venv" not in (argv if argv is not None else sys.argv[1:]):
        reexec_rc = _ensure_venv(argv)
        if reexec_rc is not None:
            return reexec_rc

    p = argparse.ArgumentParser(description="Static DIR64 VTable detector & Unicorn-2 indirect-call resolver")
    p.add_argument("--dll", type=Path, default=DEFAULT_DLL)
    p.add_argument("--base", type=lambda s: int(s, 0), default=0x200000000)
    p.add_argument("--no-venv", action="store_true", help="Do not re-exec via project .venv")
    p.add_argument("--json", action="store_true", help="Emit JSON report")
    args = p.parse_args(argv)

    rep = trace_indirect_calls(args.dll, base=args.base)
    if args.json:
        print(json.dumps(rep, indent=2))
    else:
        st = rep["static_analysis"]
        cl = rep["closure"]
        print(
            f"=== PE64 VTable & Indirect-Call Tracer ({rep['dll']}) | vtables={st['vtable_count']} "
            f"| rejected={len(st['rejected_non_code_tables'])} | closed={cl['closed_targets']}/{cl['static_slot_targets']} "
            f"| parity={rep['parity']['all_parity_ok']} | callee={rep['callee_saved_ok']} "
            f"| ok={rep['all_checks_ok']} | {rep['wall_ms']:.2f}ms ==="
        )
        for vt in st["vtables"]:
            tgts = [s["target_rva"] for s in vt["slots"]]
            print(f"  VTABLE @ {vt['table_rva']} ({vt['slot_count']} slots) -> {tgts}")
        for rj in st["rejected_non_code_tables"]:
            print(f"  REJECT @ {rj['table_rva']} ({rj['slot_count']} slots) sec={rj['target_sections']} sample={rj['sample_string']!r}")
        for ed in rep["dynamic_edges"]:
            print(f"  EDGE   {ed['export']:<18} {ed['callsite_rva']} -> {ed['target_rva']} (hits={ed['hits']})")
    return 0 if rep["all_checks_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
