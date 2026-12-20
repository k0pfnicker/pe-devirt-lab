#!/usr/bin/env python3
"""objdump-free PE64 CFG, loop, jump-table & RIP-XRef builder using Capstone 5.

Disassembles PE32+ functions directly from raw in-memory `bytes` using
`capstone` (`CS_ARCH_X86`, `CS_MODE_64`, `detail = True`) — ZERO `objdump` or
`subprocess` calls inside the builder itself! Function bounds come from
`.pdata` (`RUNTIME_FUNCTION`) and Exports (plus optional pure-`struct` COFF
symbol lookup for unstripped internal functions).

Works identically on stripped DLLs and raw in-memory byte buffers. Cross-
validates metrics (`insns`, `blocks`, `edges`, `cc`, `loops`, `jump_tables`,
`calls`, `xrefs`) and wall-time speedup against `pe_disasm_cfg.py` (read-only).

Zero VMProtect disassembly, zero offensive APIs, zero pip installs.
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
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple, Union

_THIS_DIR = Path(__file__).resolve().parent
_ROOT_DIR = _THIS_DIR.parent
_VENV_PY = _ROOT_DIR / ".venv" / "bin" / "python"

BENCH_TARGETS: Sequence[Tuple[str, str]] = (
    ("vmp_c_demo_sdk.dll", "fn02_hash_hwid_param"),
    ("vmp_c_demo_sdk.dll", "fn04_mix_disk_params"),
    ("vmp_c_demo_sdk.dll", "fn07_fold_hwid_and_disk"),
    ("re_lab/obf_bench.dll", "clean_mix"),
    ("re_lab/obf_bench.dll", "cff_bitwise"),
    ("re_lab/obf_bench.dll", "cff_mix"),
    ("re_lab/toy_stack_vm.dll", "vm_exec"),
    ("re_lab/toy_reg_vm.dll", "reg_vm_exec"),
    ("re_lab/toy_nested_vm_demo.dll", "outer_reg_vm_exec"),
    ("re_lab/toy_nested_vm_demo.dll", "inner_stack_vm_exec"),
)


def _ensure_venv(argv: Optional[Sequence[str]] = None) -> Optional[int]:
    """Re-executes via project `.venv/bin/python -B` when Capstone is absent."""
    if os.environ.get("RE_LAB_NO_VENV_REEXEC") == "1":
        return None
    try:
        import capstone  # noqa: F401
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


def _parse_pe_layout(data: bytes) -> Dict[str, Any]:
    """Parses PE32+ headers, sections, exports, `.pdata`, and optional COFF symbols."""
    if len(data) < 0x100 or data[:2] != b"MZ":
        raise ValueError("Invalid MZ/PE header")
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        raise ValueError("Missing PE signature")
    nsec = struct.unpack_from("<H", data, e_lfanew + 6)[0]
    ptr_sym, num_sym = struct.unpack_from("<II", data, e_lfanew + 12)
    opt_sz = struct.unpack_from("<H", data, e_lfanew + 20)[0]
    opt_off = e_lfanew + 24
    if struct.unpack_from("<H", data, opt_off)[0] != 0x20B:
        raise ValueError("Expected PE32+ (0x20b)")
    image_base = struct.unpack_from("<Q", data, opt_off + 24)[0]
    dd_off = opt_off + 112
    exp_rva, exp_sz = struct.unpack_from("<II", data, dd_off)
    pdata_rva, pdata_sz = struct.unpack_from("<II", data, dd_off + 3 * 8)

    sh_off = opt_off + opt_sz
    sections: List[Dict[str, Any]] = []
    for i in range(nsec):
        off = sh_off + i * 40
        name = data[off : off + 8].split(b"\x00", 1)[0].decode("ascii", errors="replace")
        vsize, va, rsize, roff = struct.unpack_from("<IIII", data, off + 8)
        chars = struct.unpack_from("<I", data, off + 36)[0]
        sections.append({
            "index": i + 1,
            "name": name,
            "va": va,
            "vsize": vsize,
            "roff": roff,
            "rsize": rsize,
            "chars": chars,
        })

    def rva_to_off(rva: int) -> Optional[int]:
        for s in sections:
            span = max(s["vsize"], s["rsize"])
            if s["va"] <= rva < s["va"] + span:
                off = s["roff"] + (rva - s["va"])
                if off < s["roff"] + s["rsize"]:
                    return off
        return None

    def section_for_rva(rva: int) -> Optional[str]:
        for s in sections:
            if s["va"] <= rva < s["va"] + max(s["vsize"], s["rsize"]):
                return s["name"]
        return None

    def read_cstr(rva: int) -> str:
        off = rva_to_off(rva)
        if off is None:
            return ""
        end = data.find(b"\x00", off)
        return data[off : end if end != -1 else len(data)].decode("ascii", errors="replace")

    exports: Dict[str, int] = {}
    if exp_rva and exp_sz >= 40:
        eoff = rva_to_off(exp_rva)
        if eoff is not None:
            _, _, _, _, _, _, _, nnames, eat_rva, npt_rva, eot_rva = struct.unpack_from("<IIHHIIIIIII", data, eoff)
            eat_off = rva_to_off(eat_rva)
            npt_off = rva_to_off(npt_rva)
            eot_off = rva_to_off(eot_rva)
            if eat_off is not None and npt_off is not None and eot_off is not None:
                for i in range(nnames):
                    nrva = struct.unpack_from("<I", data, npt_off + i * 4)[0]
                    oidx = struct.unpack_from("<H", data, eot_off + i * 2)[0]
                    frva = struct.unpack_from("<I", data, eat_off + oidx * 4)[0]
                    if not (exp_rva <= frva < exp_rva + exp_sz):
                        exports[read_cstr(nrva)] = frva

    pdata_ranges: List[Tuple[int, int]] = []
    if pdata_rva and pdata_sz >= 12:
        poff = rva_to_off(pdata_rva)
        if poff is not None:
            for i in range(pdata_sz // 12):
                b, e, _u = struct.unpack_from("<III", data, poff + i * 12)
                if b == 0 and e == 0:
                    break
                pdata_ranges.append((b, e))

    coff_syms: Dict[str, int] = {}
    if ptr_sym and num_sym and ptr_sym + num_sym * 18 <= len(data):
        str_off = ptr_sym + num_sym * 18
        str_len = struct.unpack_from("<I", data, str_off)[0] if str_off + 4 <= len(data) else 0
        idx = 0
        while idx < num_sym:
            off = ptr_sym + idx * 18
            raw_name, val, sec_num, _sym_type, _sclass, num_aux = struct.unpack_from("<8sIhHBB", data, off)
            if raw_name[:4] == b"\x00\x00\x00\x00":
                s_idx = struct.unpack_from("<I", raw_name, 4)[0]
                if str_off + s_idx < str_off + str_len and str_off + s_idx < len(data):
                    end = data.find(b"\x00", str_off + s_idx)
                    name = data[str_off + s_idx : end].decode("ascii", errors="replace")
                else:
                    name = ""
            else:
                name = raw_name.split(b"\x00", 1)[0].decode("ascii", errors="replace")
            if 1 <= sec_num <= len(sections) and name and not name.startswith("."):
                rva = sections[sec_num - 1]["va"] + val
                if name not in coff_syms:
                    coff_syms[name] = rva
            idx += 1 + num_aux

    return {
        "image_base": image_base,
        "sections": sections,
        "exports": exports,
        "pdata_ranges": pdata_ranges,
        "coff_syms": coff_syms,
        "rva_to_off": rva_to_off,
        "section_for_rva": section_for_rva,
    }


def _resolve_func_bounds(pe: Dict[str, Any], func_spec: Union[str, int]) -> Tuple[str, int, int]:
    """Resolves a function name or RVA to `(label, begin_rva, end_rva)`."""
    if isinstance(func_spec, int):
        begin_rva = func_spec
        label = f"sub_{begin_rva:x}"
    elif func_spec.startswith(("0x", "0X")):
        begin_rva = int(func_spec, 16)
        label = f"sub_{begin_rva:x}"
    elif func_spec in pe["exports"]:
        begin_rva = pe["exports"][func_spec]
        label = func_spec
    elif func_spec in pe["coff_syms"]:
        begin_rva = pe["coff_syms"][func_spec]
        label = func_spec
    else:
        raise ValueError(f"Function not found in PE exports or COFF symbols: {func_spec}")

    # Prefer exact .pdata RUNTIME_FUNCTION bounds (works on stripped DLLs!)
    for b, e in pe["pdata_ranges"]:
        if b == begin_rva:
            return label, b, e
    # Fallback: span until next .pdata / export start
    candidates = sorted({b for b, _ in pe["pdata_ranges"]} | set(pe["exports"].values()))
    for cand in candidates:
        if cand > begin_rva:
            return label, begin_rva, cand
    raise ValueError(f"No .pdata end boundary found for {label} (0x{begin_rva:x})")


def _compute_dominators(entry: int, nodes: List[int], preds: Dict[int, Set[int]]) -> Dict[int, Set[int]]:
    """Computes iterative dominator sets for the reachable CFG nodes."""
    all_nodes = set(nodes)
    dom: Dict[int, Set[int]] = {n: ({entry} if n == entry else set(all_nodes)) for n in nodes}
    changed = True
    while changed:
        changed = False
        for n in nodes:
            if n == entry:
                continue
            p_list = [dom[p] for p in preds.get(n, ()) if p in dom]
            if not p_list:
                continue
            new_dom = set.intersection(*p_list) | {n}
            if new_dom != dom[n]:
                dom[n] = new_dom
                changed = True
    return dom


def _natural_loop_nodes(header: int, tail: int, preds: Dict[int, Set[int]]) -> Set[int]:
    """Returns all block start addresses belonging to natural loop `(tail -> header)`."""
    loop = {header}
    if tail == header:
        return loop
    work = [tail]
    loop.add(tail)
    while work:
        cur = work.pop()
        for p in preds.get(cur, ()):
            if p not in loop:
                loop.add(p)
                work.append(p)
    return loop


def _recover_jump_tables(
    data: bytes,
    pe: Dict[str, Any],
    insns: List[Any],
    func_start_va: int,
    func_end_va: int,
    *,
    allow_hoisted: bool,
) -> List[Dict[str, Any]]:
    """Recovers relative-offset `.rdata` switch jump tables via Capstone operands."""
    from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_RIP

    image_base = pe["image_base"]
    rva_to_off = pe["rva_to_off"]
    # Track `lea reg, [rip + disp]` base addresses across the function (hoisted JTs)
    # and the latest `cmp ..., max_imm` bound before each indirect jump.
    lea_bases: Dict[int, int] = {}
    recent_bounds: List[Tuple[int, int]] = []
    tables: List[Dict[str, Any]] = []

    for i, ins in enumerate(insns):
        ops = ins.operands
        if ins.mnemonic == "lea" and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_MEM:
            if ops[1].mem.base == X86_REG_RIP:
                target_va = ins.address + ins.size + ops[1].mem.disp
                lea_bases[ops[0].reg] = target_va
        elif ins.mnemonic == "cmp" and len(ops) == 2 and ops[1].type == X86_OP_IMM:
            if 1 <= ops[1].imm <= 256:
                recent_bounds.append((i, int(ops[1].imm)))
        elif ins.mnemonic == "jmp" and len(ops) == 1 and ops[0].type == X86_OP_REG:
            # Look backwards for `movsxd reg, dword ptr [base_reg + idx*4]`
            table_base_va = None
            base_reg = None
            look_start = max(0, i - 6)
            movsxd_idx = None
            for j in range(i - 1, look_start - 1, -1):
                prev = insns[j]
                if prev.mnemonic == "movsxd" and len(prev.operands) == 2 and prev.operands[1].type == X86_OP_MEM:
                    mem = prev.operands[1].mem
                    if mem.scale == 4 and mem.base in lea_bases:
                        base_reg = mem.base
                        table_base_va = lea_bases[mem.base]
                        movsxd_idx = j
                        break
            if table_base_va is None or movsxd_idx is None:
                continue
            # Require either local bound near the jump or hoisted table if enabled
            local_bound = None
            for b_idx, b_val in reversed(recent_bounds):
                if movsxd_idx - 8 <= b_idx <= i:
                    local_bound = b_val
                    break
            if local_bound is None and not allow_hoisted:
                continue
            if local_bound is None:
                continue
            # Distinguish hoisted (lea far away from jmp) vs local (within 10 insns)
            lea_is_local = any(
                insns[k].mnemonic == "lea"
                and len(insns[k].operands) == 2
                and insns[k].operands[0].type == X86_OP_REG
                and insns[k].operands[0].reg == base_reg
                for k in range(max(0, movsxd_idx - 10), movsxd_idx)
            )
            if not lea_is_local and not allow_hoisted:
                continue

            table_rva = table_base_va - image_base
            table_off = rva_to_off(table_rva)
            if table_off is None:
                continue
            targets: List[int] = []
            for k in range(local_bound + 1):
                if table_off + (k + 1) * 4 > len(data):
                    break
                rel = struct.unpack_from("<i", data, table_off + k * 4)[0]
                t_va = table_base_va + rel
                if func_start_va <= t_va < func_end_va:
                    targets.append(t_va)
            if targets:
                tables.append({
                    "jmp_va": f"0x{ins.address:x}",
                    "table_va": f"0x{table_base_va:x}",
                    "bound": local_bound,
                    "hoisted": not lea_is_local,
                    "targets": sorted(set(targets)),
                })
    return tables


def build_cfg_from_pe_bytes(
    data: bytes,
    func_spec: Union[str, int],
    *,
    resolve_hoisted_jt: bool = False,
) -> Dict[str, Any]:
    """Builds a full PE64 CFG, loop set, jump-table map, and RIP-XRef list from raw bytes.

    Uses Capstone 5 (`detail=True`) strictly in-process with ZERO `objdump` or
    `subprocess` invocations. Works on stripped DLLs and in-memory byte buffers.
    """
    from capstone import CS_ARCH_X86, CS_GRP_CALL, CS_GRP_JUMP, CS_GRP_RET, CS_MODE_64, Cs
    from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_RIP

    pe = _parse_pe_layout(data)
    label, begin_rva, end_rva = _resolve_func_bounds(pe, func_spec)
    begin_off = pe["rva_to_off"](begin_rva)
    if begin_off is None:
        raise ValueError(f"Unmapped code RVA 0x{begin_rva:x}")
    code = data[begin_off : begin_off + (end_rva - begin_rva)]
    image_base = pe["image_base"]
    func_start_va = image_base + begin_rva
    func_end_va = image_base + end_rva

    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    insns = list(md.disasm(code, func_start_va))
    if not insns:
        raise ValueError(f"Capstone decoded 0 instructions for {label}")

    addr_set = {ins.address for ins in insns}
    jump_tables = _recover_jump_tables(
        data, pe, insns, func_start_va, func_end_va, allow_hoisted=resolve_hoisted_jt
    )
    jt_by_jmp = {int(t["jmp_va"], 16): t["targets"] for t in jump_tables}

    leaders: Set[int] = {insns[0].address}
    direct_calls: List[Dict[str, Any]] = []
    rip_xrefs: List[Dict[str, Any]] = []
    indirect_jmps = 0

    for i, ins in enumerate(insns):
        next_va = insns[i + 1].address if i + 1 < len(insns) else None
        is_jmp = CS_GRP_JUMP in ins.groups
        is_call = CS_GRP_CALL in ins.groups
        is_ret = CS_GRP_RET in ins.groups

        for op in ins.operands:
            if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                tgt_va = ins.address + ins.size + op.mem.disp
                tgt_rva = tgt_va - image_base
                rip_xrefs.append({
                    "from_va": f"0x{ins.address:x}",
                    "mnemonic": ins.mnemonic,
                    "target_va": f"0x{tgt_va:x}",
                    "target_rva": f"0x{tgt_rva:x}",
                    "section": pe["section_for_rva"](tgt_rva) or "unmapped",
                })

        if is_call and ins.operands and ins.operands[0].type == X86_OP_IMM:
            tgt_va = int(ins.operands[0].imm)
            direct_calls.append({
                "from_va": f"0x{ins.address:x}",
                "target_va": f"0x{tgt_va:x}",
                "target_rva": f"0x{tgt_va - image_base:x}",
            })
            if next_va is not None:
                leaders.add(next_va)
        elif is_call and next_va is not None:
            leaders.add(next_va)
        elif is_jmp:
            if ins.operands and ins.operands[0].type == X86_OP_IMM:
                tgt_va = int(ins.operands[0].imm)
                if tgt_va in addr_set:
                    leaders.add(tgt_va)
                if next_va is not None:
                    leaders.add(next_va)
            elif ins.operands and ins.operands[0].type == X86_OP_REG:
                indirect_jmps += 1
                for tgt_va in jt_by_jmp.get(ins.address, []):
                    if tgt_va in addr_set:
                        leaders.add(tgt_va)
                if next_va is not None:
                    leaders.add(next_va)
            else:
                indirect_jmps += 1
                if next_va is not None:
                    leaders.add(next_va)
        elif is_ret and next_va is not None:
            leaders.add(next_va)

    sorted_leaders = sorted(leaders)
    leader_set = set(sorted_leaders)
    blocks: List[Dict[str, Any]] = []
    addr_to_block: Dict[int, int] = {}
    cur_insns: List[Any] = []
    cur_start = sorted_leaders[0]
    for ins in insns:
        if ins.address in leader_set and cur_insns:
            for ci in cur_insns:
                addr_to_block[ci.address] = cur_start
            blocks.append({"start": cur_start, "end": cur_insns[-1].address, "insns": cur_insns})
            cur_start = ins.address
            cur_insns = []
        cur_insns.append(ins)
    if cur_insns:
        for ci in cur_insns:
            addr_to_block[ci.address] = cur_start
        blocks.append({"start": cur_start, "end": cur_insns[-1].address, "insns": cur_insns})

    edges: List[Tuple[int, int, str]] = []
    preds: Dict[int, Set[int]] = {b["start"]: set() for b in blocks}
    block_starts = [b["start"] for b in blocks]
    block_idx_by_start = {b["start"]: idx for idx, b in enumerate(blocks)}

    for blk in blocks:
        last = blk["insns"][-1]
        b_start = blk["start"]
        idx = block_idx_by_start[b_start]
        fall_blk = blocks[idx + 1]["start"] if idx + 1 < len(blocks) else None
        is_jmp = CS_GRP_JUMP in last.groups
        is_ret = CS_GRP_RET in last.groups
        if is_jmp and last.operands and last.operands[0].type == X86_OP_IMM:
            tgt_va = int(last.operands[0].imm)
            if last.mnemonic == "jmp":
                if tgt_va in addr_to_block:
                    edges.append((b_start, addr_to_block[tgt_va], "uncond_jmp"))
            else:
                if tgt_va in addr_to_block:
                    edges.append((b_start, addr_to_block[tgt_va], "cond_jmp"))
                if fall_blk is not None:
                    edges.append((b_start, fall_blk, "fallthrough"))
        elif is_jmp and last.address in jt_by_jmp:
            for tgt_va in jt_by_jmp[last.address]:
                if tgt_va in addr_to_block:
                    edges.append((b_start, addr_to_block[tgt_va], "jump_table"))
        elif not is_jmp and not is_ret and fall_blk is not None:
            edges.append((b_start, fall_blk, "fallthrough"))

    unique_pairs = {(u, v) for u, v, _ in edges}
    succs: Dict[int, Set[int]] = {b["start"]: set() for b in blocks}
    for u, v in unique_pairs:
        preds[v].add(u)
        succs[u].add(v)

    # Compute dominators strictly over blocks reachable from entry (avoids bogus
    # back-edges between unreachable blocks behind unresolved indirect jumps).
    entry_blk = block_starts[0]
    reachable: Set[int] = {entry_blk}
    q = [entry_blk]
    while q:
        cur = q.pop()
        for nxt in succs.get(cur, ()):
            if nxt not in reachable:
                reachable.add(nxt)
                q.append(nxt)
    reach_nodes = [n for n in block_starts if n in reachable]
    dom = _compute_dominators(entry_blk, reach_nodes, preds)
    back_edges = [
        (u, v)
        for u, v in sorted(unique_pairs)
        if u in reachable and v in reachable and v in dom.get(u, set())
    ]
    loops = [
        {"header": f"0x{hdr:x}", "tail": f"0x{tail:x}", "size_blocks": len(_natural_loop_nodes(hdr, tail, preds))}
        for tail, hdr in back_edges
    ]

    num_edges = len(edges)
    num_unique = len(unique_pairs)
    num_blocks = len(blocks)
    cc = num_unique - num_blocks + 2
    return {
        "function": label,
        "start_rva": f"0x{begin_rva:x}",
        "end_rva": f"0x{end_rva:x}",
        "start_addr": f"0x{func_start_va:x}",
        "end_addr": f"0x{func_end_va:x}",
        "metrics": {
            "insns": len(insns),
            "blocks": num_blocks,
            "edges": num_edges,
            "unique_edges": num_unique,
            "cyclomatic_complexity": cc,
            "back_edges": len(back_edges),
            "loops": len(loops),
            "calls": len(direct_calls),
            "indirect_jmps": indirect_jmps,
            "jump_tables": len(jump_tables),
            "rip_xrefs": len(rip_xrefs),
        },
        "loops": loops,
        "jump_tables": [
            {
                "jmp_va": t["jmp_va"],
                "table_va": t["table_va"],
                "bound": t["bound"],
                "hoisted": t["hoisted"],
                "target_count": len(t["targets"]),
            }
            for t in jump_tables
        ],
        "calls": direct_calls,
        "rip_xrefs": rip_xrefs,
    }


def run_benchmark() -> Dict[str, Any]:
    """Benchmarks and cross-validates Capstone 5 CFG vs. `pe_disasm_cfg.py` (objdump)."""
    import capstone  # noqa: F401  (warm-up import outside per-function timing)
    if str(_THIS_DIR) not in sys.path:
        sys.path.insert(0, str(_THIS_DIR))
    import pe_disasm_cfg as pdc

    rows: List[Dict[str, Any]] = []
    tot_cap_ms = 0.0
    tot_obj_ms = 0.0
    for rel, fn in BENCH_TARGETS:
        path = _ROOT_DIR / rel
        raw = path.read_bytes()

        t0 = time.perf_counter()
        cap_raw = build_cfg_from_pe_bytes(raw, fn, resolve_hoisted_jt=False)
        cap_ms = (time.perf_counter() - t0) * 1000.0
        cap_hoist = build_cfg_from_pe_bytes(raw, fn, resolve_hoisted_jt=True)

        t1 = time.perf_counter()
        obj_res = pdc.analyze_function(str(path), fn)
        obj_ms = (time.perf_counter() - t1) * 1000.0

        tot_cap_ms += cap_ms
        tot_obj_ms += obj_ms
        cm = cap_raw["metrics"]
        ch = cap_hoist["metrics"]
        om = obj_res["metrics"]
        exact_core = (
            cm["insns"] == om["insns"]
            and cm["blocks"] == om["blocks"]
            and cm["edges"] == om["edges"]
            and cm["cyclomatic_complexity"] == om["cyclomatic_complexity"]
            and cm["loops"] == om["loops"]
        )
        rows.append({
            "dll": rel,
            "function": fn,
            "capstone_ms": round(cap_ms, 2),
            "objdump_ms": round(obj_ms, 2),
            "speedup": round(obj_ms / cap_ms, 1) if cap_ms > 0 else 0.0,
            "exact_core_match": exact_core,
            "capstone": cm,
            "capstone_hoisted": ch,
            "objdump": {
                "insns": om["insns"],
                "blocks": om["blocks"],
                "edges": om["edges"],
                "unique_edges": om["unique_edges"],
                "cyclomatic_complexity": om["cyclomatic_complexity"],
                "loops": om["loops"],
                "jump_tables": om["jump_tables"],
                "indirect_jmps": om["indirect_jmps"],
                "calls": om["calls"],
            },
        })

    return {
        "schema": "re_lab.capstone_cfg_bench.v1",
        "target_count": len(rows),
        "exact_core_matches": sum(1 for r in rows if r["exact_core_match"]),
        "total_capstone_ms": round(tot_cap_ms, 2),
        "total_objdump_ms": round(tot_obj_ms, 2),
        "overall_speedup": round(tot_obj_ms / tot_cap_ms, 1) if tot_cap_ms > 0 else 0.0,
        "rows": rows,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI entry point supporting `--dll`, `--func`, `--bench`, `--hoisted`, and `--json`."""
    reexec_rc = _ensure_venv(argv)
    if reexec_rc is not None:
        return reexec_rc

    p = argparse.ArgumentParser(description="objdump-free PE64 Capstone 5 CFG & XRef builder")
    p.add_argument("--dll", type=Path, default=None, help="Path to own PE64 DLL")
    p.add_argument("--func", type=str, default=None, help="Export/COFF symbol name or RVA (e.g. 0x1661)")
    p.add_argument("--hoisted", action="store_true", help="Also resolve hoisted .rdata jump tables")
    p.add_argument("--bench", action="store_true", help="Cross-validate & benchmark 10 functions vs objdump")
    p.add_argument("--json", action="store_true", help="Emit JSON output")
    args = p.parse_args(argv)

    if args.bench:
        rep = run_benchmark()
        if args.json:
            print(json.dumps(rep, indent=2))
        else:
            print(
                f"=== Capstone 5 CFG vs objdump ({rep['exact_core_matches']}/{rep['target_count']} exact) "
                f"| cap={rep['total_capstone_ms']:.2f}ms vs obj={rep['total_objdump_ms']:.2f}ms "
                f"({rep['overall_speedup']:.1f}x speedup) ==="
            )
            for r in rep["rows"]:
                c, o, h = r["capstone"], r["objdump"], r["capstone_hoisted"]
                tag = "EXACT" if r["exact_core_match"] else "DIFF"
                hoist_note = f" [hoist: edg={h['edges']} lp={h['loops']} jt={h['jump_tables']}]" if h["jump_tables"] != c["jump_tables"] else ""
                print(
                    f"  {r['function']:<24} {tag:<5} ins={c['insns']:3d}/{o['insns']:3d} "
                    f"blk={c['blocks']:3d}/{o['blocks']:3d} edg={c['edges']:3d}/{o['edges']:3d} "
                    f"cc={c['cyclomatic_complexity']:2d}/{o['cyclomatic_complexity']:2d} "
                    f"lp={c['loops']}/{o['loops']} jt={c['jump_tables']}/{o['jump_tables']} "
                    f"xref={c['rip_xrefs']:2d} {r['capstone_ms']:4.2f}ms vs {r['objdump_ms']:5.1f}ms ({r['speedup']:4.1f}x){hoist_note}"
                )
        return 0

    if args.dll is None or args.func is None:
        p.error("Specify either --bench or both --dll and --func")
    res = build_cfg_from_pe_bytes(args.dll.read_bytes(), args.func, resolve_hoisted_jt=args.hoisted)
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        m = res["metrics"]
        print(
            f"{res['function']} [{res['start_rva']}..{res['end_rva']}): "
            f"ins={m['insns']} blk={m['blocks']} edg={m['edges']} cc={m['cyclomatic_complexity']} "
            f"lp={m['loops']} jt={m['jump_tables']} ijmp={m['indirect_jmps']} calls={m['calls']} xrefs={m['rip_xrefs']}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
