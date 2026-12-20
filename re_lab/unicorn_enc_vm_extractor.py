#!/usr/bin/env python3
"""Strictly black-box Unicorn-2 + Capstone-5 encrypted-bytecode VM extractor (Wave 30).

Analyzes `re_lab/toy_enc_vm_demo.dll` at relocated base `0x200000000` (`DIR64`,
Null-Page unmapped, strict `R/W/X`, full 8-register callee-saved checks) with
**ZERO source access, ZERO hardcoded keys, ZERO hardcoded bytecode, ZERO
hardcoded RVAs, and ZERO hardcoded opcode tables**:
  1. Static phase (Capstone 5 `detail=True`): discovers indirect jump hubs
     inside the target export (`enc_vm_mode_run`).
  2. Dynamic phase (Unicorn 2.1.4 `UC_HOOK_MEM_WRITE` + `UC_HOOK_MEM_READ` +
     `UC_HOOK_CODE`):
       - Dynamically records the encrypted `.rdata` reads during the initial
         `WRITE` phase (`rdata_enc` entropy).
       - Tracks the decrypted RAM buffer through `WRITE -> READ -> ZERO_WIPE`,
         freezing the peak plaintext bytecode BEFORE the `0x00` wipe (`ram_dec`
         entropy vs. `wiped_0` entropy).
       - Hooks the discovered dispatcher jump hub to measure dispatch count,
         unique observed `handler_rva`s with hit counts, and effective fetch
         stride (`1 B` or `4 B`).
       - Generates a readable pseudo-disassembly learned strictly from each
         observed handler body's Capstone-5 instructions.
  3. Post-mortem negative check: scans the entire mapped address space (`.rdata`,
     `.bss`, `.data`, heap, stack) at exit to prove `bytecode_wiped_at_exit=True`
     (`0` plaintext hits in RAM and `.rdata`).

Zero VMProtect disassembly, zero anti-debug/evasion tricks, zero pip installs.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import struct
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

_THIS_DIR = Path(__file__).resolve().parent
_ROOT_DIR = _THIS_DIR.parent
_VENV_PY = _ROOT_DIR / ".venv" / "bin" / "python"
DEFAULT_DLL = _THIS_DIR / "toy_enc_vm_demo.dll"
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


def shannon_entropy(data: bytes) -> float:
    """Computes Shannon entropy in bits/byte rounded to 4 decimals."""
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return round(-sum((c / n) * math.log2(c / n) for c in counts.values()), 4) + 0.0


def sha256_hex(data: bytes) -> str:
    """Returns lowercase hex SHA-256 digest of `data`."""
    return hashlib.sha256(data).hexdigest()


def _cap_reg_to_uc(name: str) -> int:
    """Maps a Capstone x86-64 register name to its Unicorn constant."""
    from unicorn import x86_const as uc_x86

    return getattr(uc_x86, f"UC_X86_REG_{name.upper()}")


def _discover_indirect_jumps(data: bytes, func_name: str) -> Tuple[int, int, int, List[Dict[str, Any]]]:
    """Uses Capstone 5 (`detail=True`) to locate indirect `jmp reg` hub sites."""
    if str(_THIS_DIR) not in sys.path:
        sys.path.insert(0, str(_THIS_DIR))
    from capstone import CS_ARCH_X86, CS_GRP_JUMP, CS_MODE_64, Cs
    from capstone.x86 import X86_OP_REG
    import capstone_cfg_builder as ccb

    pe = ccb._parse_pe_layout(data)
    _label, b_rva, e_rva = ccb._resolve_func_bounds(pe, func_name)
    off = pe["rva_to_off"](b_rva)
    if off is None:
        raise ValueError(f"Unmapped function RVA 0x{b_rva:x}")
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    hubs: List[Dict[str, Any]] = []
    for ins in md.disasm(data[off : off + (e_rva - b_rva)], b_rva):
        if CS_GRP_JUMP in ins.groups and ins.operands and ins.operands[0].type == X86_OP_REG:
            hubs.append({
                "rva": ins.address,
                "reg_name": ins.reg_name(ins.operands[0].reg),
                "insn": f"{ins.mnemonic} {ins.op_str}",
            })
    return pe["image_base"], b_rva, e_rva, hubs


def _summarize_handler_hint(data: bytes, pe: Dict[str, Any], handler_rva: int, end_rva: int) -> str:
    """Derives a black-box mnemonic hint from a handler body's Capstone instructions."""
    from capstone import CS_ARCH_X86, CS_GRP_JUMP, CS_GRP_RET, CS_MODE_64, Cs

    off = pe["rva_to_off"](handler_rva)
    if off is None:
        return "UNKNOWN"
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    span = min(64, max(0, end_rva - handler_rva))
    mnems: List[str] = []
    non_rsp_ops: Set[str] = set()
    for ins in md.disasm(data[off : off + span], handler_rva):
        mnems.append(ins.mnemonic)
        if not ins.op_str.startswith("rsp"):
            non_rsp_ops.add(ins.mnemonic)
        if CS_GRP_JUMP in ins.groups or CS_GRP_RET in ins.groups or len(mnems) >= 14:
            break
    if "imul" in non_rsp_ops or "mul" in non_rsp_ops:
        return "OP_MIX_MUL"
    if "rol" in non_rsp_ops or "ror" in non_rsp_ops:
        return "OP_ROL"
    if "xor" in non_rsp_ops and not (len(mnems) <= 6 and mnems[0] == "mov" and "ret" in non_rsp_ops):
        return "OP_XOR"
    if "sub" in non_rsp_ops:
        return "OP_SUB"
    if "add" in non_rsp_ops:
        return "OP_ADD"
    if "ret" in non_rsp_ops or ("cmp" in non_rsp_ops and ("jne" in non_rsp_ops or "je" in non_rsp_ops)):
        return "OP_HALT_OR_EXIT"
    if "mov" in non_rsp_ops:
        return "OP_MOV"
    return "OP_HANDLER"


def _infer_stride(op_read_offsets: List[int]) -> int:
    """Infers bytecode fetch stride (`1` or `4` bytes) from consecutive dispatch reads."""
    if len(op_read_offsets) < 2:
        return 1
    deltas = [
        op_read_offsets[i + 1] - op_read_offsets[i]
        for i in range(len(op_read_offsets) - 1)
        if op_read_offsets[i + 1] > op_read_offsets[i]
    ]
    if not deltas:
        return 1
    return Counter(deltas).most_common(1)[0][0]


def extract_encrypted_vm(
    dll_path: Path = DEFAULT_DLL,
    *,
    base: int = 0x200000000,
    target_export: str = "enc_vm_mode_run",
) -> Dict[str, Any]:
    """Runs black-box extraction, handler profiling, disassembly, and wipe checks."""
    if str(_THIS_DIR) not in sys.path:
        sys.path.insert(0, str(_THIS_DIR))
    from unicorn import (
        UC_ARCH_X86,
        UC_HOOK_CODE,
        UC_HOOK_MEM_READ,
        UC_HOOK_MEM_WRITE,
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
        UC_X86_REG_RAX,
        UC_X86_REG_RBP,
        UC_X86_REG_RBX,
        UC_X86_REG_RCX,
        UC_X86_REG_RDI,
        UC_X86_REG_RDX,
        UC_X86_REG_RSI,
        UC_X86_REG_RSP,
    )
    import capstone_cfg_builder as ccb
    from win_pe_emu_harness import PROT_R, PROT_W, PROT_X, load_pe64_image

    t0 = time.perf_counter()
    raw = dll_path.read_bytes()
    pe_meta = ccb._parse_pe_layout(raw)
    _disk_base, _fn_b_rva, fn_e_rva, hubs = _discover_indirect_jumps(raw, target_export)
    if not hubs:
        raise RuntimeError(f"No indirect jump dispatcher hub found in {target_export}")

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
    img_end = base + pe.size_of_image - 1
    rdata_sec = next((s for s in pe_meta["sections"] if s["name"] == ".rdata"), None)
    rdata_lo = base + rdata_sec["va"] if rdata_sec else 0
    rdata_hi = rdata_lo + rdata_sec["vsize"] if rdata_sec else 0

    hub_by_rva = {h["rva"]: h for h in hubs}
    state: Dict[str, Any] = {
        "track": False,
        "shadow": {},
        "epochs": [],
        "last_mode": None,
        "peak_bytes": None,
        "peak_trigger": None,
        "rdata_read_addrs": set(),
        "ram_read_addrs": [],
        "fetch_batch": [],
        "write_events": 0,
        "read_events": 0,
        "zero_wipe_events": 0,
        "handler_hits": Counter(),
        "dispatch_events": [],
        "last_ram_read_addr": None,
    }

    def emit_epoch(mode: str) -> None:
        """Appends a new epoch transition when the buffer phase changes."""
        if state["last_mode"] != mode:
            state["epochs"].append(mode)
            state["last_mode"] = mode

    def freeze_peak(trigger: str) -> None:
        """Snapshots the shadowed RAM bytecode once before any zero-wipe overwrite."""
        if state["peak_bytes"] is None and state["shadow"]:
            lo = min(state["shadow"])
            hi = max(state["shadow"]) + 1
            state["peak_range"] = (lo, hi)
            state["peak_bytes"] = bytes(state["shadow"].get(a, 0) for a in range(lo, hi))
            state["peak_trigger"] = trigger

    def on_write(_uc: Any, _acc: int, addr: int, size: int, value: int, _ud: Any) -> None:
        """Tracks `WRITE` and `ZERO_WIPE` operations on the decrypted RAM buffer."""
        if not state["track"] or size <= 0:
            return
        chunk = (value & ((1 << (size * 8)) - 1)).to_bytes(size, "little")
        shadow = state["shadow"]
        all_zero = all(b == 0 for b in chunk)
        overwrites_nz = any(chunk[i] == 0 and shadow.get(addr + i, 0) != 0 for i in range(size))
        if overwrites_nz and state["last_mode"] in ("WRITE", "READ"):
            freeze_peak("PRE_ZERO_WIPE")
            state["zero_wipe_events"] += 1
            emit_epoch("ZERO_WIPE")
        elif all_zero and state["last_mode"] == "ZERO_WIPE":
            state["zero_wipe_events"] += 1
        else:
            state["write_events"] += 1
            emit_epoch("WRITE")
        for i, b in enumerate(chunk):
            shadow[addr + i] = b

    def on_read(_uc: Any, _acc: int, addr: int, size: int, _val: int, _ud: Any) -> None:
        """Captures `.rdata` ciphertext reads and decrypted `.bss` bytecode fetches."""
        if not state["track"] or size <= 0:
            return
        if rdata_lo <= addr < rdata_hi and state["last_mode"] in (None, "WRITE"):
            for i in range(size):
                state["rdata_read_addrs"].add(addr + i)
        if addr in state["shadow"]:
            state["read_events"] += 1
            if state["last_mode"] == "WRITE":
                freeze_peak("FIRST_READ_AFTER_WRITE")
            emit_epoch("READ")
            state["ram_read_addrs"].append(addr)
            state["fetch_batch"].append(addr)
            state["last_ram_read_addr"] = addr

    def on_hub(uc: Any, address: int, _size: int, _ud: Any) -> None:
        """Records each live indirect jump target executed by the VM dispatcher hub."""
        if not state["track"]:
            return
        hub = hub_by_rva.get(address - base)
        if hub is None:
            return
        tgt_va = uc.reg_read(_cap_reg_to_uc(hub["reg_name"])) & U64_MASK
        tgt_rva = tgt_va - base
        batch = list(state["fetch_batch"])
        state["fetch_batch"].clear()
        state["handler_hits"][tgt_rva] += 1
        state["dispatch_events"].append({
            "step": len(state["dispatch_events"]),
            "hub_rva": f"0x{hub['rva']:x}",
            "handler_rva": f"0x{tgt_rva:x}",
            "fetch_min_va": min(batch) if batch else None,
            "fetch_width": (max(batch) - min(batch) + 1) if batch else 0,
        })

    mu.hook_add(UC_HOOK_MEM_WRITE, on_write, begin=base, end=img_end)
    mu.hook_add(UC_HOOK_MEM_READ, on_read, begin=base, end=img_end)
    for h in hubs:
        hva = base + h["rva"]
        mu.hook_add(UC_HOOK_CODE, on_hub, begin=hva, end=hva)

    def call_u32(fn_name: str, args: Sequence[int], *, track: bool = False) -> Tuple[int, bool]:
        """Executes a PE64 export in Unicorn 2 with MS x64 callee-saved checks."""
        for rid, val in saved_init:
            mu.reg_write(rid, val)
        for rid in (UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8):
            mu.reg_write(rid, 0)
        for rid, val in zip((UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8), args):
            mu.reg_write(rid, val & U64_MASK)
        mu.mem_write(pe.initial_rsp, ret_bytes)
        mu.reg_write(UC_X86_REG_RSP, pe.initial_rsp)
        prev = state["track"]
        state["track"] = track
        try:
            mu.emu_start(pe.exports[fn_name], pe.ret_sentinel)
        finally:
            state["track"] = prev
        callee_ok = all(mu.reg_read(rid) == val for rid, val in saved_init) and (
            mu.reg_read(UC_X86_REG_RSP) == pe.initial_rsp + 8
        )
        return mu.reg_read(UC_X86_REG_RAX) & U32_MASK, callee_ok

    # First tracked run captures encrypted .rdata reads, peak RAM bytecode, wipe & dispatch
    first_ret, first_cs = call_u32(target_export, (0x12345678, 0x9ABCDEF0, 0), track=True)
    peak_bytes: bytes = state["peak_bytes"] or b""
    peak_lo, peak_hi = state["peak_range"]
    exit_ram_bytes = bytes(mu.mem_read(peak_lo, len(peak_bytes)))
    rdata_addrs: List[int] = sorted(state["rdata_read_addrs"])
    rdata_enc = bytes(mu.mem_read(a, 1)[0] for a in rdata_addrs) if rdata_addrs else b""

    # Infer bytecode fetch stride directly from per-dispatch fetch batch starts
    op_offsets = [
        ev["fetch_min_va"] - peak_lo
        for ev in state["dispatch_events"]
        if ev["fetch_min_va"] is not None
    ]
    stride = _infer_stride(op_offsets)
    if stride not in (1, 2, 4, 8):
        stride = 4 if len(peak_bytes) % 4 == 0 else 1

    # Summarize observed handlers dynamically
    handler_hints: Dict[int, str] = {}
    handler_rows: List[Dict[str, Any]] = []
    for h_rva, hits in sorted(state["handler_hits"].items()):
        hint = _summarize_handler_hint(raw, pe_meta, h_rva, fn_e_rva)
        handler_hints[h_rva] = hint
        handler_rows.append({
            "handler_rva": f"0x{h_rva:x}",
            "hits": hits,
            "learned_hint": hint,
        })

    # Pair each dispatch event with its decrypted RAM instruction slot
    disasm_rows: List[Dict[str, Any]] = []
    for idx, ev in enumerate(state["dispatch_events"]):
        off = idx * stride
        if off + stride > len(peak_bytes):
            break
        raw_ins = peak_bytes[off : off + stride]
        h_rva = int(ev["handler_rva"], 16)
        disasm_rows.append({
            "pc": idx,
            "offset": f"0x{off:02x}",
            "raw_hex": raw_ins.hex(),
            "opcode": f"0x{raw_ins[0]:02x}",
            "operands": list(raw_ins[1:]),
            "handler_rva": ev["handler_rva"],
            "learned_mnemonic": handler_hints.get(h_rva, "OP_HANDLER"),
        })

    # Post-mortem negative scan across ALL mapped regions + disk bytes
    ram_full_hits = 0
    ram_prefix16_hits = 0
    for r in pe.mem.regions:
        dump = bytes(mu.mem_read(r.base, r.size))
        ram_full_hits += dump.count(peak_bytes) if peak_bytes else 0
        ram_prefix16_hits += dump.count(peak_bytes[:16]) if len(peak_bytes) >= 16 else 0
    disk_full_hits = raw.count(peak_bytes) if peak_bytes else 0
    disk_prefix16_hits = raw.count(peak_bytes[:16]) if len(peak_bytes) >= 16 else 0
    bytecode_wiped_at_exit = (
        exit_ram_bytes == b"\x00" * len(peak_bytes)
        and ram_full_hits == 0
        and ram_prefix16_hits == 0
        and disk_full_hits == 0
        and disk_prefix16_hits == 0
    )

    # Multi-vector live execution checks (10 vectors across mode=0/1/2/3 + enc_vm_run wrapper)
    vectors = [
        (0x12345678, 0x9ABCDEF0, 0),
        (0x12345678, 0x9ABCDEF0, 1),
        (0x00000000, 0x00000000, 0),
        (0x00000000, 0x00000000, 1),
        (0xFFFFFFFF, 0xFFFFFFFF, 0),
        (0xDEADBEEF, 0xCAFEBABE, 1),
        (0x01020304, 0x05060708, 2),
        (0x01020304, 0x05060708, 3),
        (0x13579BDF, 0x2468ACE0, 0),
        (0xA5A5A5A5, 0x5A5A5A5A, 1),
    ]
    vec_results: List[Dict[str, Any]] = []
    all_callee_ok = first_cs
    wrapper_match = True
    for a, b, mode in vectors:
        val, ok_cs = call_u32(target_export, (a, b, mode), track=False)
        all_callee_ok = all_callee_ok and ok_cs
        if mode == 0:
            w_val, w_cs = call_u32("enc_vm_run", (a, b), track=False)
            all_callee_ok = all_callee_ok and w_cs
            wrapper_match = wrapper_match and (w_val == val)
        vec_results.append({
            "a": f"0x{a:08x}",
            "b": f"0x{b:08x}",
            "mode": mode,
            "ret_u32": val,
            "ret_hex": f"0x{val:08x}",
        })

    # Verify determinism & mode sensitivity
    rep_val, _ = call_u32(target_export, (0x12345678, 0x9ABCDEF0, 0), track=False)
    deterministic = rep_val == first_ret
    mode_diff = vec_results[0]["ret_u32"] != vec_results[1]["ret_u32"]
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    all_ok = (
        len(peak_bytes) > 0
        and len(handler_rows) >= 6
        and bytecode_wiped_at_exit
        and all_callee_ok
        and wrapper_match
        and deterministic
        and mode_diff
        and shannon_entropy(rdata_enc) > shannon_entropy(peak_bytes)
        and shannon_entropy(exit_ram_bytes) == 0.0
    )
    return {
        "schema": "re_lab.unicorn_enc_vm_extractor.v1",
        "dll": dll_path.name,
        "loaded_base": f"0x{base:x}",
        "relocs_applied": pe.relocs_applied,
        "null_page_mapped": pe.mem.find_region(0, 1) is not None,
        "callee_saved_ok": all_callee_ok,
        "wall_ms": round(elapsed_ms, 2),
        "black_box_mode": True,
        "dispatcher_hubs": [
            {"rva": f"0x{h['rva']:x}", "reg": h["reg_name"], "insn": h["insn"]}
            for h in hubs
        ],
        "bytecode": {
            "rdata_rva_range": f"0x{rdata_addrs[0] - base:x}..0x{rdata_addrs[-1] + 1 - base:x}" if rdata_addrs else None,
            "ram_rva_range": f"0x{peak_lo - base:x}..0x{peak_hi - base:x}",
            "size_bytes": len(peak_bytes),
            "fetch_stride_bytes": stride,
            "peak_trigger": state["peak_trigger"],
            "epochs": state["epochs"],
            "write_events": state["write_events"],
            "read_events": state["read_events"],
            "zero_wipe_events": state["zero_wipe_events"],
            "entropy_rdata_enc": shannon_entropy(rdata_enc),
            "entropy_ram_dec": shannon_entropy(peak_bytes),
            "entropy_wiped_exit": shannon_entropy(exit_ram_bytes),
            "peak_sha256": sha256_hex(peak_bytes),
            "rdata_enc_sha256": sha256_hex(rdata_enc),
            "peak_hex": peak_bytes.hex(),
        },
        "handlers": {
            "dispatch_count": len(state["dispatch_events"]),
            "unique_handler_count": len(handler_rows),
            "observed": handler_rows,
        },
        "disassembly": disasm_rows,
        "wipe_check": {
            "bytecode_wiped_at_exit": bytecode_wiped_at_exit,
            "exit_ram_all_zero": exit_ram_bytes == b"\x00" * len(peak_bytes),
            "ram_full_hits": ram_full_hits,
            "ram_prefix16_hits": ram_prefix16_hits,
            "disk_full_hits": disk_full_hits,
            "disk_prefix16_hits": disk_prefix16_hits,
        },
        "vector_runs": vec_results,
        "wrapper_match": wrapper_match,
        "deterministic": deterministic,
        "mode_sensitive": mode_diff,
        "all_checks_ok": all_ok,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI entry point supporting `--dll`, `--base`, `--json`, and `--no-venv`."""
    if "--no-venv" not in (argv if argv is not None else sys.argv[1:]):
        reexec_rc = _ensure_venv(argv)
        if reexec_rc is not None:
            return reexec_rc

    p = argparse.ArgumentParser(description="Black-box Unicorn-2 encrypted-bytecode VM extractor")
    p.add_argument("--dll", type=Path, default=DEFAULT_DLL)
    p.add_argument("--base", type=lambda s: int(s, 0), default=0x200000000)
    p.add_argument("--no-venv", action="store_true", help="Do not re-exec via project .venv")
    p.add_argument("--json", action="store_true", help="Emit JSON report")
    args = p.parse_args(argv)

    rep = extract_encrypted_vm(args.dll, base=args.base)
    if args.json:
        print(json.dumps(rep, indent=2))
    else:
        bc = rep["bytecode"]
        hd = rep["handlers"]
        wc = rep["wipe_check"]
        print(
            f"=== Black-Box Encrypted-VM Extractor ({rep['dll']}) | ok={rep['all_checks_ok']} "
            f"| hub={rep['dispatcher_hubs'][0]['rva']} | stride={bc['fetch_stride_bytes']}B "
            f"| handlers={hd['unique_handler_count']} ({hd['dispatch_count']} disp) "
            f"| wiped={wc['bytecode_wiped_at_exit']} | callee={rep['callee_saved_ok']} | {rep['wall_ms']:.2f}ms ==="
        )
        print(
            f"  BC {bc['ram_rva_range']} ({bc['size_bytes']}B) epochs={' -> '.join(bc['epochs'])} "
            f"| H: {bc['entropy_rdata_enc']:.4f} -> {bc['entropy_ram_dec']:.4f} -> {bc['entropy_wiped_exit']:.4f}"
        )
        for row in hd["observed"]:
            print(f"  HANDLER {row['handler_rva']} hits={row['hits']:2d} hint={row['learned_hint']}")
        for d in rep["disassembly"]:
            print(f"  PC {d['pc']:02d} ({d['offset']}): {d['raw_hex']}  {d['learned_mnemonic']:<14} op={d['opcode']} args={d['operands']} -> {d['handler_rva']}")
    return 0 if rep["all_checks_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
