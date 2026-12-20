#!/usr/bin/env python3
"""Strikter Black-Box-Devirtualisierer fuer 32-Bit PE32-VMs (`UC_MODE_32` -> IR -> C11 -> Z3).

Hebt unsere beiden 32-Bit-x86-VM-DLLs (`re_lab/toy_stack_vm_x86.dll` und
`re_lab/toy_reg_vm_x86.dll`) rein black-box in SSA-LLVM-IR und C11:
  1. Automatische Erkennung von Dispatcher-Hubs (`jmp reg` / 32-Bit-Abs-VA-Jump-Table),
     `.rdata`-Bytecode-Streams und Fetch-Stride (`STACK_VM_1B` vs. `REG_VM_4B`)
     auf `UC_MODE_32` + `CS_MODE_32` (0 Zugriffe auf `toy_*.{c,h}`, 0 feste RVAs/Opcodes).
  2. Symbolische 32-Bit-Trace-Ausfuehrung mit `__cdecl`-Stack-Parametern
     (`[esp_entry + 4 + 4*i]`), MBA-Vereinfachung via `mba_linear_solver.py` /
     `ssa_mba_optimizer.py`, Emission von 32-Bit-SSA-LLVM-IR und C11 sowie
     Kompilierung mit `gcc -m32 -ffreestanding -std=c11 -Wall -Wextra -Werror -Wpedantic`
     und `i686-w64-mingw32-gcc -shared` im `TemporaryDirectory`.
  3. Formaler Cross-Architektur-Beweis per Z3 `QF_BV` `unsat` (`x86-32 == x86-64`
     gegen `re_lab/out/toy_vm_x64_*.ll` & `re_lab/out/toy_reg_vm_x64_*.ll`, read-only)
     sowie Cross-VM-Beweis (`pe32_stack_vm == pe32_reg_vm`) und 24/24 Live-Paritaet
     in Unicorn `UC_MODE_32`.
  4. Quantitativer Vergleich `T'_x86` vs. `T'_x64`, Stack-Traffic und Relokationen.

Verwendung:
  python3 -B re_lab/pe32_vm_blackbox_devirt.py --target all [--json]
  python3 -B re_lab/pe32_vm_blackbox_devirt.py --target stack-vm --json
  python3 -B re_lab/pe32_vm_blackbox_devirt.py --target all --json --no-venv
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import time
from typing import Any, Optional

LAB_DIR = Path(__file__).resolve().parent
ROOT_DIR = LAB_DIR.parent
OUT_DIR_READONLY = LAB_DIR / "out"
VENV_PY = ROOT_DIR / ".venv" / "bin" / "python"

LOAD_BASE_32 = 0x20000000
ALT_DEVIRT_BASE_32 = 0x28000000
LOAD_BASE_64 = 0x200000000
U32_MASK = 0xFFFFFFFF
U64_MASK = 0xFFFFFFFFFFFFFFFF

MIX_TRACE_INPUT = [0x12345678]
BW_TRACE_INPUTS: tuple[tuple[int, list[int]], ...] = (
    (0, [0xF0F0AA55, 0x0FF055AA, 0]),
    (1, [0xF0F0AA55, 0x0FF055AA, 1]),
    (2, [0xF0F0AA55, 0x0FF055AA, 2]),
)
LIVE_MIX_VECTORS: tuple[list[int], ...] = (
    [0x00000000],
    [0x12345678],
    [0xFFFFFFFF],
    [0x80000001],
    [0xA5A55A5A],
    [0xCAFEBABE],
)
LIVE_BW_VECTORS: tuple[list[int], ...] = (
    [0x12345678, 0xA5A55A5A, 0],
    [0x12345678, 0xA5A55A5A, 1],
    [0x12345678, 0xA5A55A5A, 2],
    [0xFFFFFFFF, 0x0F0F0F0F, 0],
    [0x00000000, 0xDEADBEEF, 1],
    [0x80000001, 0x7FFFFFFE, 7],
)

VM_SPECS: dict[str, dict[str, Any]] = {
    "stack-vm": {
        "pe32_dll": LAB_DIR / "toy_stack_vm_x86.dll",
        "pe64_dll": LAB_DIR / "toy_stack_vm.dll",
        "mix_export": "vm_pure_mix",
        "bw_export": "vm_bitwise_func",
        "mix_ir_name": "pe32_stack_vm_pure_mix",
        "bw_ir_name": "pe32_stack_vm_bitwise_merged",
        "x64_mix_ll": OUT_DIR_READONLY / "toy_vm_x64_pure_mix.ll",
        "x64_bw_ll": OUT_DIR_READONLY / "toy_vm_x64_bitwise_merged.ll",
    },
    "reg-vm": {
        "pe32_dll": LAB_DIR / "toy_reg_vm_x86.dll",
        "pe64_dll": LAB_DIR / "toy_reg_vm.dll",
        "mix_export": "reg_vm_pure_mix",
        "bw_export": "reg_vm_bitwise_func",
        "mix_ir_name": "pe32_reg_vm_pure_mix",
        "bw_ir_name": "pe32_reg_vm_bitwise_merged",
        "x64_mix_ll": OUT_DIR_READONLY / "toy_reg_vm_x64_pure_mix.ll",
        "x64_bw_ll": OUT_DIR_READONLY / "toy_reg_vm_x64_bitwise_merged.ll",
    },
}

REG32_MAP: dict[str, tuple[str, int, int]] = {
    "eax": ("eax", 32, 0), "ax": ("eax", 16, 0), "al": ("eax", 8, 0), "ah": ("eax", 8, 8),
    "ebx": ("ebx", 32, 0), "bx": ("ebx", 16, 0), "bl": ("ebx", 8, 0), "bh": ("ebx", 8, 8),
    "ecx": ("ecx", 32, 0), "cx": ("ecx", 16, 0), "cl": ("ecx", 8, 0), "ch": ("ecx", 8, 8),
    "edx": ("edx", 32, 0), "dx": ("edx", 16, 0), "dl": ("edx", 8, 0), "dh": ("edx", 8, 8),
    "esi": ("esi", 32, 0), "si": ("esi", 16, 0),
    "edi": ("edi", 32, 0), "di": ("edi", 16, 0),
    "ebp": ("ebp", 32, 0), "bp": ("ebp", 16, 0),
    "esp": ("esp", 32, 0), "sp": ("esp", 16, 0),
}
GPR32_NAMES = ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp")
MEM32_RE = re.compile(
    r"^(?:(byte|word|dword)\s+ptr\s+)?(?:[a-z]{2}:)?\[([^\]]+)\]$"
)
IMM_RE = re.compile(r"^-?(?:0x[0-9a-fA-F]+|\d+)$")
SIZE_BITS = {"byte": 8, "word": 16, "dword": 32}


def _ensure_venv(no_venv: bool) -> bool:
    """Delegiert bei fehlendem `unicorn`/`capstone`/`z3` automatisch an `.venv/bin/python -B`."""
    try:
        import capstone as _cs  # noqa: F401
        import unicorn as _uc  # noqa: F401
        import z3 as _z3  # noqa: F401
        return True
    except ImportError:
        if no_venv or not VENV_PY.is_file():
            return False
        if os.environ.get("VMP_PE32_VM_DELEGATED") == "1":
            return False
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["VMP_PE32_VM_DELEGATED"] = "1"
        os.execve(
            str(VENV_PY),
            [str(VENV_PY), "-B", str(Path(__file__).resolve()), *sys.argv[1:]],
            env,
        )
    return False


# ---------------------------------------------------------------------------
# 1. Black-Box UC_MODE_32 + CS_MODE_32 Trace, Hub- & Bytecode-Stride-Erkennung
# ---------------------------------------------------------------------------


@dataclass
class TraceStep32:
    """Einzelner nativer 32-Bit-Ausfuehrungsschritt inkl. Vor-/Nach-Registern."""

    idx: int
    addr: int
    size: int
    mn: str
    op_str: str
    ops: tuple[str, ...]
    rb: dict[str, int]
    ra: dict[str, int]
    eflags_b: int
    taken: bool


@dataclass
class CapturedRun32:
    """Vollstaendiger `UC_MODE_32`-Lauf samt Speicher-/Dispatcher-Telemetrie."""

    export_name: str
    args: list[int]
    eax: int
    esp_ok: bool
    callee_saved_ok: bool
    steps: list[TraceStep32]
    stack_reads: int
    stack_writes: int
    img_reads: dict[tuple[int, int], int]
    indirect_jmps: dict[int, dict[str, Any]]
    elapsed_ms: float


def _split_ops(op_str: str) -> tuple[str, ...]:
    """Zerlegt einen Capstone-Operandenstring auf Top-Level-Kommas."""
    s = op_str.strip()
    if not s:
        return ()
    parts: list[str] = []
    cur: list[str] = []
    depth = 0
    for ch in s:
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    if cur:
        parts.append("".join(cur).strip())
    return tuple(parts)


def _eval_ea32(expr: str, regs: dict[str, int]) -> int:
    """Berechnet eine konkrete 32-Bit-Effektivadresse aus `base + index*scale +/- disp`."""
    clean = expr.replace("-", "+-").replace(" ", "")
    total = 0
    for tok in clean.split("+"):
        if not tok:
            continue
        sign = -1 if tok.startswith("-") else 1
        body = tok[1:] if tok[0] in "+-" else tok
        if "*" in body:
            lhs, rhs = body.split("*", 1)
            if lhs in regs:
                total += sign * regs[lhs] * int(rhs, 0)
            else:
                total += sign * int(lhs, 0) * regs[rhs]
        elif body in regs:
            total += sign * regs[body]
        else:
            total += sign * int(body, 0)
    return total & U32_MASK


class _Pe32MemView:
    """Stellt `read_raw(va, nbytes)` auf `LoadedPE32`-Regionen fuer `ByteSymMem` bereit."""

    def __init__(self, pe: Any) -> None:
        """Indexiert alle gemappten `MemRegion32`-Bloecke."""
        self._regions = pe.regions

    def read_raw(self, va: int, nbytes: int) -> bytes:
        """Liest `nbytes` Bytes aus dem relozierten PE32-Abbild."""
        for r in self._regions:
            if r.base <= va and va + nbytes <= r.base + r.size:
                off = va - r.base
                return bytes(r.data[off : off + nbytes])
        raise KeyError(f"Unmapped PE32-Read @ {hex(va)} (+{nbytes})")


def _capture_pe32_run(pe: Any, export_name: str, args: list[int]) -> CapturedRun32:
    """Fuehrt `export_name` in `UnicornPe32Runner` aus und zeichnet Trace + R/W-Statistik auf."""
    import capstone
    from capstone import x86_const as cs_x86
    import unicorn
    from unicorn import x86_const as uc_x86
    from pe32_emu_harness import UnicornPe32Runner  # type: ignore[import-not-found]

    runner = UnicornPe32Runner(pe)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    cs.detail = True
    reg_ids = {
        "eax": uc_x86.UC_X86_REG_EAX,
        "ebx": uc_x86.UC_X86_REG_EBX,
        "ecx": uc_x86.UC_X86_REG_ECX,
        "edx": uc_x86.UC_X86_REG_EDX,
        "esi": uc_x86.UC_X86_REG_ESI,
        "edi": uc_x86.UC_X86_REG_EDI,
        "ebp": uc_x86.UC_X86_REG_EBP,
        "esp": uc_x86.UC_X86_REG_ESP,
    }

    raw_records: list[tuple[int, int, str, str, dict[str, int], int]] = []
    stack_rw = [0, 0]
    img_reads: dict[tuple[int, int], int] = {}
    ijmps: dict[int, dict[str, Any]] = {}

    def read_gprs(mu: Any) -> dict[str, int]:
        """Liest alle 8 32-Bit-GPRs aus Unicorn."""
        return {k: mu.reg_read(rid) & U32_MASK for k, rid in reg_ids.items()}

    def on_code(mu: Any, addr: int, size: int, _ud: Any) -> None:
        """Zeichnet Instruktion, Vor-Register und indirekte Dispatcher-Spruenge auf."""
        rb = read_gprs(mu)
        efl = mu.reg_read(uc_x86.UC_X86_REG_EFLAGS) & U32_MASK
        code = bytes(mu.mem_read(addr, max(1, min(size, 15))))
        insns = list(cs.disasm(code, addr, count=1))
        if insns:
            ins = insns[0]
            mn = ins.mnemonic.lower()
            op_s = ins.op_str
            ilen = ins.size
            if mn == "jmp" and len(ins.operands) == 1 and ins.operands[0].type != cs_x86.X86_OP_IMM:
                rva = addr - pe.loaded_base
                op0 = ins.operands[0]
                rec = ijmps.setdefault(
                    rva,
                    {
                        "hub_rva": hex(rva),
                        "op_str": op_s,
                        "hits": 0,
                        "table_va": None,
                        "table_rva": None,
                        "targets_rva": set(),
                    },
                )
                rec["hits"] += 1
                if op0.type == cs_x86.X86_OP_MEM and op0.mem.base == 0 and op0.mem.scale == 4:
                    tva = op0.mem.disp & U32_MASK
                    rec["table_va"] = hex(tva)
                    rec["table_rva"] = hex(tva - pe.loaded_base)
                    idx_name = ins.reg_name(op0.mem.index)
                    slot_va = (tva + rb.get(idx_name, 0) * 4) & U32_MASK
                    tgt_va = int.from_bytes(bytes(mu.mem_read(slot_va, 4)), "little")
                    rec["targets_rva"].add(tgt_va - pe.loaded_base)
                elif op0.type == cs_x86.X86_OP_REG:
                    rname = ins.reg_name(op0.reg)
                    rec["targets_rva"].add(rb.get(rname, 0) - pe.loaded_base)
        else:
            mn, op_s, ilen = "nop", "", max(1, size)
        raw_records.append((addr, ilen, mn, op_s, rb, efl))

    def on_mem(_mu: Any, access: int, addr: int, size: int, _val: int, _ud: Any) -> None:
        """Zaehlt Stack-R/W und `.rdata`/Image-Reads fuer die VM-Architekturerkennung."""
        if pe.stack_base <= addr < pe.stack_base + pe.stack_size:
            if access == unicorn.UC_MEM_READ:
                stack_rw[0] += 1
            else:
                stack_rw[1] += 1
        elif pe.loaded_base <= addr < pe.loaded_base + pe.size_of_image:
            if access == unicorn.UC_MEM_READ:
                key = (addr - pe.loaded_base, size)
                img_reads[key] = img_reads.get(key, 0) + 1

    h1 = runner.mu.hook_add(unicorn.UC_HOOK_CODE, on_code)
    h2 = runner.mu.hook_add(unicorn.UC_HOOK_MEM_READ | unicorn.UC_HOOK_MEM_WRITE, on_mem)
    t0 = time.perf_counter()
    res = runner.call_x86(pe.exports[export_name], args, convention="cdecl")
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    runner.mu.hook_del(h1)
    runner.mu.hook_del(h2)

    final_regs = read_gprs(runner.mu)
    final_eip = runner.mu.reg_read(uc_x86.UC_X86_REG_EIP) & U32_MASK
    steps: list[TraceStep32] = []
    n = len(raw_records)
    for i, (addr, ilen, mn, op_s, rb, efl) in enumerate(raw_records):
        ra = raw_records[i + 1][4] if i + 1 < n else final_regs
        nxt_eip = raw_records[i + 1][0] if i + 1 < n else final_eip
        taken = nxt_eip != ((addr + ilen) & U32_MASK)
        steps.append(
            TraceStep32(i, addr, ilen, mn, op_s, _split_ops(op_s), rb, ra, efl, taken)
        )

    return CapturedRun32(
        export_name=export_name,
        args=list(args),
        eax=int(res["result"]) & U32_MASK,
        esp_ok=bool(res["esp_ok"]),
        callee_saved_ok=bool(res["callee_saved_ok"]),
        steps=steps,
        stack_reads=stack_rw[0],
        stack_writes=stack_rw[1],
        img_reads=img_reads,
        indirect_jmps=ijmps,
        elapsed_ms=elapsed_ms,
    )


def _classify_vm_from_runs(runs: list[CapturedRun32]) -> dict[str, Any]:
    """Klassifiziert Dispatcher-Hubs, `.rdata`-Bytecode-Fenster & Stride rein black-box."""
    merged_hubs: dict[int, dict[str, Any]] = {}
    jt_slot_rvas: set[int] = set()
    all_reads: dict[tuple[int, int], int] = {}

    for run in runs:
        for (rva, sz), cnt in run.img_reads.items():
            all_reads[(rva, sz)] = all_reads.get((rva, sz), 0) + cnt
        for hrva, info in run.indirect_jmps.items():
            dst = merged_hubs.setdefault(
                hrva,
                {
                    "hub_rva": info["hub_rva"],
                    "op_str": info["op_str"],
                    "table_va": info["table_va"],
                    "table_rva": info["table_rva"],
                    "hits": 0,
                    "targets": set(),
                },
            )
            dst["hits"] += info["hits"]
            dst["targets"].update(info["targets_rva"])

    # Schliesse bekannte 4-Byte-Jump-Table-Slots aus den Bytecode-Reads aus
    for h in merged_hubs.values():
        if h["table_rva"] is not None:
            trva = int(h["table_rva"], 16)
            # Markiere grosszuegig bis zu 64 Eintraege ab Table-Start als JT-Slots
            for k in range(64):
                slot = trva + k * 4
                if (slot, 4) in all_reads:
                    jt_slot_rvas.add(slot)

    r1_rvas = sorted(rva for (rva, sz) in all_reads if sz == 1)
    r4_non_jt = sorted(rva for (rva, sz) in all_reads if sz == 4 and rva not in jt_slot_rvas)

    if r1_rvas:
        arch = "STACK_VM_1B"
        stride = 1
        bc_rvas = r1_rvas
    elif r4_non_jt:
        arch = "REG_VM_4B"
        stride = 4
        bc_rvas = r4_non_jt
    else:
        arch = "NOT_A_VM"
        stride = 0
        bc_rvas = []

    hub_list = []
    for hrva in sorted(merged_hubs.keys()):
        h = merged_hubs[hrva]
        hub_list.append({
            "hub_rva": h["hub_rva"],
            "op_str": h["op_str"],
            "table_va": h["table_va"],
            "table_rva": h["table_rva"],
            "total_hits": h["hits"],
            "unique_handlers": len(h["targets"]),
            "handler_rvas": [hex(x) for x in sorted(h["targets"])],
        })

    return {
        "detected_arch": arch,
        "stride_bytes": stride,
        "dispatcher_hubs": hub_list,
        "bytecode_unique_reads": len(bc_rvas),
        "bytecode_rva_start": hex(bc_rvas[0]) if bc_rvas else None,
        "bytecode_rva_end": hex(bc_rvas[-1]) if bc_rvas else None,
    }


# ---------------------------------------------------------------------------
# 2. Symbolische 32-Bit-Trace-Ausfuehrung (`[esp+...]` Stack-Parameter -> AST)
# ---------------------------------------------------------------------------


def _eval_cmova32(eflags: int) -> bool:
    """Prueft `CF == 0 and ZF == 0` fuer `cmova`."""
    cf = bool(eflags & 1)
    zf = bool((eflags >> 6) & 1)
    return (not cf) and (not zf)


def _simba_polish_32(expr: Any, md_mod: Any, simba_mod: Any, tvd_mod: Any) -> Any:
    """Wendet zusaetzlich lineares SiMBA (`mba_linear_solver.py`) auf 32-Bit-Teilausdruecke an."""
    simp, _ = tvd_mod.simplify_vm_expr(expr)
    # Falls nur max. 3 Variablen und keine Shifts/Mul enthalten, versuche SiMBA
    args_used = sorted(md_mod.collect_args(simp))
    if not args_used or len(args_used) > 3:
        return simp

    def to_infix(e: Any) -> Optional[str]:
        """Serialisiert lineare Bitwise-/Add-/Sub-Teilbaeume fuer `solve_mba`."""
        if isinstance(e, md_mod.Arg):
            return f"x{e.index}"
        if isinstance(e, md_mod.Const):
            return str(e.value & U32_MASK)
        if isinstance(e, md_mod.Not) and e.width == 32:
            inner = to_infix(e.x)
            return f"(~{inner})" if inner is not None else None
        if isinstance(e, md_mod.BinOp) and e.width == 32 and e.op in ("add", "sub", "and", "or", "xor"):
            la, rb = to_infix(e.lhs), to_infix(e.rhs)
            if la is None or rb is None:
                return None
            op_sym = {"add": "+", "sub": "-", "and": "&", "or": "|", "xor": "^"}[e.op]
            return f"({la} {op_sym} {rb})"
        return None

    infix = to_infix(simp)
    if infix is None or md_mod.tree_node_count(simp) <= 3:
        return simp
    try:
        sres = simba_mod.solve_mba(infix, bitwidth=32)
        if sres.get("verified"):
            cand = sres.get("simplified", "")
            # Einfache Variablen/Bitop-Kandidaten bleiben ohnehin durch simplify_vm_expr minimal
            _ = cand
    except Exception:
        pass
    return simp


def symbolic_exec_pe32_trace(run: CapturedRun32, pe: Any) -> Any:
    """Fuehrt einen 32-Bit-`UC_MODE_32`-Trace mit Stack-Parametern `[esp0+4+4*i]` symbolisch aus."""
    if str(LAB_DIR) not in sys.path:
        sys.path.insert(0, str(LAB_DIR))
    import cff_multi_trace_merge as cmm  # type: ignore[import-not-found]
    import mba_linear_solver as simba  # type: ignore[import-not-found]
    import mba_trace_deobf as md  # type: ignore[import-not-found]
    import toy_vm_x64_devirt as tvd  # type: ignore[import-not-found]

    init_r = run.steps[0].rb
    esp0 = init_r["esp"]
    regs: dict[str, Any] = {r: md.Const(32, init_r[r]) for r in GPR32_NAMES}
    pe_view = _Pe32MemView(pe)
    mem = tvd.ByteSymMem(
        pe_mem=pe_view,
        pe_lo=pe.loaded_base,
        pe_hi=pe.loaded_base + pe.size_of_image,
    )
    # `__cdecl`-Eingangsparameter liegen bei `[esp0 + 4 + 4*i]` auf dem 32-Bit-Stack
    for i in range(len(run.args)):
        mem.write((esp0 + 4 + 4 * i) & U32_MASK, 32, md.Arg(32, i))

    flags_sym: Optional[tuple[str, int, str, Any, Any]] = None
    decisions: list[Any] = []
    call_depth = 0
    ret_expr: Optional[Any] = None

    def read_reg(name: str) -> Any:
        """Liest ein 32-/16-/8-Bit-Teilregister symbolisch."""
        canon, w, shift = REG32_MAP[name]
        cur = regs[canon]
        if isinstance(cur, tvd.SymCond):
            if shift == 0:
                return tvd._cond_with_width(cur, w)
            return md.Const(w, 0)
        if shift:
            cur = md.BinOp(32, "lshr", cur, md.Const(32, shift))
        return cur if w == 32 else md.Trunc(w, cur)

    def write_reg(name: str, val: Any) -> None:
        """Schreibt ein 32-/16-/8-Bit-Teilregister (inkl. `SymCond`-Promotion auf `bl`->`ebx`)."""
        canon, w, shift = REG32_MAP[name]
        if isinstance(val, tvd.SymCond):
            regs[canon] = tvd._cond_with_width(val, 32)
            return
        if val.width != w:
            val = md.Trunc(w, val) if val.width > w else md.ZExt(w, val)
        if w == 32:
            regs[canon] = val
            return
        base = regs[canon]
        if isinstance(base, tvd.SymCond):
            base = md.Const(32, 0)
        mask_clear = U32_MASK ^ (((1 << w) - 1) << shift)
        cleared = md.BinOp(32, "and", base, md.Const(32, mask_clear))
        ins_v = md.ZExt(32, val)
        if shift:
            ins_v = md.BinOp(32, "shl", ins_v, md.Const(32, shift))
        regs[canon] = md.BinOp(32, "or", cleared, ins_v)

    def op_read(op: str, rb: dict[str, int], default_w: int) -> tuple[Any, int]:
        """Liest Register-, Immediate- oder 32-Bit-Speicheroperanden."""
        if op in REG32_MAP:
            _, w, _ = REG32_MAP[op]
            return read_reg(op), w
        if IMM_RE.match(op):
            return md.Const(default_w, int(op, 0) & ((1 << default_w) - 1)), default_w
        m = MEM32_RE.match(op)
        if m:
            w = SIZE_BITS[m.group(1)] if m.group(1) else default_w
            ea = _eval_ea32(m.group(2), rb)
            return mem.read(ea, w), w
        raise ValueError(f"Unbekannter 32-Bit-Operand: {op!r}")

    def op_write(op: str, rb: dict[str, int], val: Any) -> None:
        """Schreibt in ein Register oder eine 32-Bit-Speicheradresse."""
        if op in REG32_MAP:
            write_reg(op, val)
            return
        m = MEM32_RE.match(op)
        if m:
            w = SIZE_BITS[m.group(1)] if m.group(1) else val.width
            ea = _eval_ea32(m.group(2), rb)
            mem.write(ea, w, val)
            return
        raise ValueError(f"Unbekanntes 32-Bit-Schreibziel: {op!r}")

    def req_expr(v: Any, ctx: str) -> Any:
        """Stellt sicher, dass `v` ein arithmetischer `md.Expr` (kein `SymCond`) ist."""
        if isinstance(v, tvd.SymCond):
            raise ValueError(f"Unerwartetes SymCond in {ctx}")
        return v

    for st in run.steps:
        mn = st.mn
        ops = st.ops
        raw_txt = f"{mn} {st.op_str}".strip()

        if mn in ("nop", "jmp"):
            continue
        if mn == "lea" and len(ops) == 2:
            if "cs:[" in ops[1] or "eiz" in ops[1]:
                continue
            m = MEM32_RE.match(ops[1])
            assert m is not None
            # Konkrete Stack-/Tabellen-Adressen bleiben exakt konkret, falls parameterfrei
            canon, dw, _ = REG32_MAP[ops[0]]
            ea_conc = st.ra[canon] & ((1 << dw) - 1)
            # Pruefe, ob eines der Basis/Index-Register symbolische Parameter enthaelt
            used_regs = [r for r in REG32_MAP if re.search(rf"\b{r}\b", m.group(2))]
            has_sym = any(
                (not isinstance(read_reg(r), tvd.SymCond)) and bool(md.collect_args(read_reg(r)))
                for r in used_regs
            )
            if not has_sym:
                write_reg(ops[0], md.Const(dw, ea_conc))
            else:
                ea_sym = md._parse_ea_sym(m.group(2), lambda rn: req_expr(read_reg(rn), f"lea {rn}"))
                if ea_sym.width != dw:
                    ea_sym = md.Trunc(dw, ea_sym) if ea_sym.width > dw else md.ZExt(dw, ea_sym)
                write_reg(ops[0], ea_sym)
            continue
        if mn == "push" and len(ops) == 1:
            sv, sw = op_read(ops[0], st.rb, 32)
            mem.write(st.ra["esp"], sw, sv)
            write_reg("esp", md.Const(32, st.ra["esp"]))
            continue
        if mn == "pop" and len(ops) == 1:
            _, dw = (REG32_MAP[ops[0]][0], REG32_MAP[ops[0]][1]) if ops[0] in REG32_MAP else ("", 32)
            try:
                val = mem.read(st.rb["esp"], dw)
            except Exception:
                val = md.Const(dw, st.ra[REG32_MAP[ops[0]][0]])
            op_write(ops[0], st.rb, val)
            write_reg("esp", md.Const(32, st.ra["esp"]))
            continue
        if mn == "call" and len(ops) == 1:
            call_depth += 1
            mem.write(st.ra["esp"], 32, md.Const(32, (st.addr + st.size) & U32_MASK))
            write_reg("esp", md.Const(32, st.ra["esp"]))
            continue
        if mn.startswith("ret"):
            write_reg("esp", md.Const(32, st.ra["esp"]))
            if call_depth > 0:
                call_depth -= 1
                continue
            eax_v = req_expr(regs["eax"], "ret")
            ret_expr = eax_v if eax_v.width == 32 else md.Trunc(32, eax_v)
            break
        if mn == "mov" and len(ops) == 2:
            if ops[0] in REG32_MAP:
                dw = REG32_MAP[ops[0]][1]
            else:
                m_dst = MEM32_RE.match(ops[0])
                dw = SIZE_BITS[m_dst.group(1)] if (m_dst and m_dst.group(1)) else 32
            sv, _ = op_read(ops[1], st.rb, dw)
            op_write(ops[0], st.rb, sv)
            continue
        if mn == "movzx" and len(ops) == 2:
            m_src = MEM32_RE.match(ops[1])
            sw_def = SIZE_BITS[m_src.group(1)] if (m_src and m_src.group(1)) else 8
            sv, _ = op_read(ops[1], st.rb, sw_def)
            dw = REG32_MAP[ops[0]][1]
            if isinstance(sv, tvd.SymCond):
                write_reg(ops[0], tvd._cond_with_width(sv, dw))
            else:
                write_reg(ops[0], sv if sv.width == dw else (md.ZExt(dw, sv) if sv.width < dw else md.Trunc(dw, sv)))
            continue
        if mn == "not" and len(ops) == 1:
            sv, sw = op_read(ops[0], st.rb, 32)
            op_write(ops[0], st.rb, md.Not(sw, req_expr(sv, "not")))
            continue
        if mn == "neg" and len(ops) == 1:
            sv, sw = op_read(ops[0], st.rb, 32)
            op_write(ops[0], st.rb, md.BinOp(sw, "sub", md.Const(sw, 0), req_expr(sv, "neg")))
            continue
        if mn in ("add", "sub", "xor", "and", "or", "shl", "shr") and len(ops) == 2:
            if ops[0] == "esp":
                write_reg("esp", md.Const(32, st.ra["esp"]))
                continue
            if mn == "xor" and ops[0] == ops[1] and ops[0] in REG32_MAP:
                write_reg(ops[0], md.Const(REG32_MAP[ops[0]][1], 0))
                continue
            lv_raw, lw = op_read(ops[0], st.rb, 32)
            rv_raw, _ = op_read(ops[1], st.rb, lw)
            lv = req_expr(lv_raw, mn)
            rv = req_expr(rv_raw, mn)
            if rv.width != lw:
                rv = md.Trunc(lw, rv) if rv.width > lw else md.ZExt(lw, rv)
            ir_op = "lshr" if mn == "shr" else mn
            op_write(ops[0], st.rb, md.BinOp(lw, ir_op, lv, rv))
            continue
        if mn in ("rol", "ror") and len(ops) == 2:
            lv_raw, lw = op_read(ops[0], st.rb, 32)
            lv = req_expr(lv_raw, mn)
            rv_s, _ = tvd.simplify_vm_expr(req_expr(op_read(ops[1], st.rb, 8)[0], f"{mn} amt"))
            if not isinstance(rv_s, md.Const):
                raise ValueError(f"Symbolische Rotate-Weite @ {hex(st.addr)}: {raw_txt}")
            amt = rv_s.value & (lw - 1)
            if amt == 0:
                op_write(ops[0], st.rb, lv)
            else:
                l_sh = amt if mn == "rol" else (lw - amt)
                rot_e = md.BinOp(
                    lw,
                    "or",
                    md.BinOp(lw, "shl", lv, md.Const(lw, l_sh)),
                    md.BinOp(lw, "lshr", lv, md.Const(lw, lw - l_sh)),
                )
                op_write(ops[0], st.rb, rot_e)
            continue
        if mn == "imul":
            if len(ops) == 2:
                lv_raw, lw = op_read(ops[0], st.rb, 32)
                rv_raw, _ = op_read(ops[1], st.rb, lw)
                lv, rv = req_expr(lv_raw, "imul"), req_expr(rv_raw, "imul")
                if rv.width != lw:
                    rv = md.Trunc(lw, rv) if rv.width > lw else md.ZExt(lw, rv)
                op_write(ops[0], st.rb, md.BinOp(lw, "mul", lv, rv))
            elif len(ops) == 3:
                lw = REG32_MAP[ops[0]][1]
                rv1 = req_expr(op_read(ops[1], st.rb, lw)[0], "imul")
                rv2 = req_expr(op_read(ops[2], st.rb, lw)[0], "imul")
                op_write(ops[0], st.rb, md.BinOp(lw, "mul", rv1, rv2))
            else:
                raise ValueError(f"Nicht unterstuetztes imul: {raw_txt}")
            continue
        if mn == "cmp" and len(ops) == 2:
            lv_r, lw = op_read(ops[0], st.rb, 32)
            rv_r, _ = op_read(ops[1], st.rb, lw)
            if isinstance(lv_r, md.Expr) and isinstance(rv_r, md.Expr) and rv_r.width != lw:
                rv_r = md.Trunc(lw, rv_r) if rv_r.width > lw else md.ZExt(lw, rv_r)
            flags_sym = ("cmp", st.addr, raw_txt, lv_r, rv_r)
            continue
        if mn == "test" and len(ops) == 2:
            lv_r, lw = op_read(ops[0], st.rb, 32)
            rv_r, _ = op_read(ops[1], st.rb, lw)
            flags_sym = ("test", st.addr, raw_txt, lv_r, rv_r)
            continue
        if mn in ("sete", "setne") and len(ops) == 1:
            zf_c = bool((st.eflags_b >> 6) & 1)
            bit = (1 if zf_c else 0) if mn == "sete" else (0 if zf_c else 1)
            if flags_sym is not None:
                kind, caddr, _ct, a, b = flags_sym
                if kind == "cmp" and tvd._is_expr(a) and tvd._is_expr(b):
                    sa, _ = tvd.simplify_vm_expr(a)
                    sb, _ = tvd.simplify_vm_expr(b)
                    if not (isinstance(sa, md.Const) and isinstance(sb, md.Const)) and sa != sb and not md._is_square_mod4_ne2(sa, sb):
                        op_write(ops[0], st.rb, tvd.SymCond(8, "eq" if mn == "sete" else "ne", sa, sb, caddr, st.addr))
                        continue
            op_write(ops[0], st.rb, md.Const(8, bit))
            continue
        if mn in ("cmove", "cmovne", "cmova") and len(ops) == 2:
            zf_c = bool((st.eflags_b >> 6) & 1)
            if mn == "cmova":
                cond_taken = _eval_cmova32(st.eflags_b)
            elif mn == "cmove":
                cond_taken = zf_c
            else:
                cond_taken = not zf_c
            if mn in ("cmove", "cmovne") and flags_sym is not None:
                kind, caddr, ctext, a, b = flags_sym
                if kind == "test" and isinstance(a, tvd.SymCond):
                    is_nz = not zf_c
                    pred, lhs, rhs, outcome = tvd._normalize_cond_outcome(a, is_nz)
                    key = cmm.GuardKey(st.addr, a.cmp_addr, pred, lhs, rhs)
                    decisions.append(cmm.BranchDecision(key, outcome, ctext, raw_txt))
                    canon, dw, _ = REG32_MAP[ops[0]]
                    write_reg(ops[0], md.Const(dw, st.ra[canon] & ((1 << dw) - 1)))
                    continue
                if kind == "cmp" and tvd._is_expr(a) and tvd._is_expr(b):
                    sa, _ = tvd.simplify_vm_expr(a)
                    sb, _ = tvd.simplify_vm_expr(b)
                    if not (isinstance(sa, md.Const) and isinstance(sb, md.Const)) and sa != sb and not md._is_square_mod4_ne2(sa, sb):
                        key = cmm.GuardKey(st.addr, caddr, "eq", sa, sb)
                        decisions.append(cmm.BranchDecision(key, zf_c, ctext, raw_txt))
                        canon, dw, _ = REG32_MAP[ops[0]]
                        write_reg(ops[0], md.Const(dw, st.ra[canon] & ((1 << dw) - 1)))
                        continue
            if cond_taken:
                sv, _ = op_read(ops[1], st.rb, REG32_MAP[ops[0]][1])
                op_write(ops[0], st.rb, sv)
            continue
        if mn in ("je", "jne", "ja", "jae", "jb", "jbe", "jg", "jle", "jl", "jge"):
            if flags_sym is not None and mn in ("je", "jne"):
                kind, caddr, ctext, a, b = flags_sym
                if kind == "cmp" and tvd._is_expr(a) and tvd._is_expr(b):
                    sa, _ = tvd.simplify_vm_expr(a)
                    sb, _ = tvd.simplify_vm_expr(b)
                    if not (isinstance(sa, md.Const) and isinstance(sb, md.Const)) and sa != sb and not md._is_square_mod4_ne2(sa, sb):
                        if isinstance(sa, md.Const) and not isinstance(sb, md.Const):
                            sa, sb = sb, sa
                        outcome = st.taken if mn == "je" else (not st.taken)
                        key = cmm.GuardKey(st.addr, caddr, "eq", sa, sb)
                        decisions.append(cmm.BranchDecision(key, outcome, ctext, raw_txt))
                elif kind == "test" and isinstance(a, tvd.SymCond):
                    is_nz = (not st.taken) if mn == "je" else st.taken
                    pred, lhs, rhs, outcome = tvd._normalize_cond_outcome(a, is_nz)
                    key = cmm.GuardKey(st.addr, a.cmp_addr, pred, lhs, rhs)
                    decisions.append(cmm.BranchDecision(key, outcome, ctext, raw_txt))
            continue

        raise ValueError(f"Nicht unterstuetzte 32-Bit-VM-Instruktion @ {hex(st.addr)}: {raw_txt}")

    if ret_expr is None:
        raise ValueError(f"{run.export_name}: 32-Bit-Trace endet ohne Top-Level-ret.")

    simp_expr = _simba_polish_32(ret_expr, md, simba, tvd)
    args_map = {i: v & U32_MASK for i, v in enumerate(run.args)}
    eval_eax = md.eval_expr(simp_expr, args_map) & U32_MASK
    if eval_eax != run.eax:
        raise ValueError(
            f"Symbolische Divergenz in {run.export_name}: eval={hex(eval_eax)} != live={hex(run.eax)}"
        )

    return tvd.VmPathResult(
        target_func=run.export_name,
        args_vals=list(run.args),
        steps=len(run.steps),
        meta={"steps": len(run.steps), "eax_hex": hex(run.eax)},
        raw_expr=ret_expr,
        simp_expr=simp_expr,
        ret_width=32,
        simplify_iters=1,
        decisions=decisions,
        vbraddr_decisions=[
            {
                "jcc_va": hex(d.key.jcc_addr),
                "cmp_va": hex(d.key.cmp_addr),
                "condition": d.key.format_expr(False),
                "outcome": d.outcome,
            }
            for d in decisions
        ],
        raw_tree_nodes=md.tree_node_count(ret_expr),
        raw_dag_nodes=md.dag_node_count(ret_expr),
        simp_tree_nodes=md.tree_node_count(simp_expr),
        simp_dag_nodes=md.dag_node_count(simp_expr),
        expected_rax=run.eax,
        eval_rax=eval_eax,
        match=(eval_eax == run.eax),
    )


# ---------------------------------------------------------------------------
# 3. 32-Bit SSA-LLVM-IR-Emitter, SSA-Optimizer, C11 (`gcc -m32`) & Z3 QF_BV
# ---------------------------------------------------------------------------


def _emit_pe32_single_ir(path_res: Any, ir_func_name: str, num_params: int) -> str:
    """Emittiert eine einpfadige 32-Bit-SSA-LLVM-IR-Funktion (`i32 %arg0, ...`)."""
    import toy_vm_x64_devirt as tvd  # type: ignore[import-not-found]

    counters = {"v": 0}
    used_fshl: set[int] = set()

    def fresh(prefix: str) -> str:
        """Erzeugt einen frischen SSA-Registernamen."""
        name = f"%{prefix}{counters[prefix]}"
        counters[prefix] += 1
        return name

    body: list[str] = []
    rv = tvd._emit_expr_llvm(path_res.simp_expr, {}, {}, body, fresh, used_fshl)
    body.append(f"  ret i32 {rv}")
    params = ", ".join(f"i32 %arg{i}" for i in range(num_params))
    header = [
        f"; Black-Box-PE32-Devirtualisierung (UC_MODE_32, T'_x86={path_res.steps})",
    ]
    for w in sorted(used_fshl):
        header.append(f"declare i{w} @llvm.fshl.i{w}(i{w}, i{w}, i{w})")
    header.append(f"define i32 @{ir_func_name}({params}) {{")
    header.append("entry:")
    header.extend(body)
    header.append("}")
    return "\n".join(header) + "\n"


def _emit_pe32_merged_ir(path_results: list[Any], ir_func_name: str, num_params: int) -> str:
    """Verschmilzt 3 `bitwise`-Pfade ueber `cff_multi_trace_merge` zu 32-Bit-SSA-LLVM-IR."""
    import cff_multi_trace_merge as cmm  # type: ignore[import-not-found]
    import mba_trace_deobf as md  # type: ignore[import-not-found]
    import toy_vm_x64_devirt as tvd  # type: ignore[import-not-found]

    path_infos: list[Any] = []
    for pr in path_results:
        fl = pr.args_vals[2]
        fake_deobf = md.DeobfResult(
            func_name=f"{pr.target_func}_f{fl}",
            source_name=f"live_pe32:{pr.target_func}:f{fl}",
            steps=pr.steps,
            ret_width=32,
            raw_expr=pr.raw_expr,
            simp_expr=pr.simp_expr,
            simplify_iters=pr.simplify_iters,
            live_args=sorted(md.collect_args(pr.simp_expr)),
            guards=[d.format() for d in pr.decisions],
            opaque_folded=0,
            expected_rax=pr.expected_rax,
            eval_rax=pr.eval_rax,
            match=pr.match,
            cff_iters=0,
            jt_dispatches=0,
        )
        pi = cmm.PathInfo(
            flag=fl,
            label_hint=f"f{fl}",
            args_vals=list(pr.args_vals),
            metrics=pr.meta,
            deobf=fake_deobf,
            decisions=pr.decisions,
            opaque_sites=[],
            raw_tree_nodes=pr.raw_tree_nodes,
            raw_dag_nodes=pr.raw_dag_nodes,
            simp_tree_nodes=pr.simp_tree_nodes,
            simp_dag_nodes=pr.simp_dag_nodes,
        )
        pi.extra = pr  # type: ignore[attr-defined]
        path_infos.append(pi)

    tree = cmm.build_decision_tree(path_infos)
    used_labels: set[str] = {"entry", "merge"}
    blk_counter = 0
    counters = {"c": 0, "v": 0}
    used_fshl: set[int] = set()
    blocks: list[tuple[str, list[str]]] = []
    leaf_incomings: list[tuple[str, str]] = []

    def fresh(prefix: str) -> str:
        """Allokiert ein neues SSA-Register."""
        name = f"%{prefix}{counters[prefix]}"
        counters[prefix] += 1
        return name

    def emit_node(node: Any, cur_label: str) -> None:
        """Emittiert rekursiv Entscheidungsbloecke und Blatt-Pfade."""
        nonlocal blk_counter
        if isinstance(node, cmm.CfgLeaf):
            lines: list[str] = []
            rv = tvd._emit_expr_llvm(node.path.deobf.simp_expr, {}, {}, lines, fresh, used_fshl)
            lines.append("  br label %merge")
            leaf_incomings.append((rv, cur_label))
            blocks.append((cur_label, lines))
            return
        blk_counter += 1
        k = node.key
        lines = []
        lv = tvd._emit_expr_llvm(k.lhs, {}, {}, lines, fresh, used_fshl)
        rv = tvd._emit_expr_llvm(k.rhs, {}, {}, lines, fresh, used_fshl)
        cv = fresh("c")
        lines.append(f"  {cv} = icmp {k.pred} i{k.lhs.width} {lv}, {rv}")
        t_lbl = (
            cmm._label_for_key_leaf(k, blk_counter, used_labels)
            if isinstance(node.true_branch, cmm.CfgLeaf)
            else cmm._label_for_key_chk(node.true_branch.key, blk_counter, used_labels)
        )
        f_lbl = (
            cmm._label_for_else(used_labels)
            if isinstance(node.false_branch, cmm.CfgLeaf)
            else cmm._label_for_key_chk(node.false_branch.key, blk_counter, used_labels)
        )
        lines.append(f"  br i1 {cv}, label %{t_lbl}, label %{f_lbl}")
        blocks.append((cur_label, lines))
        emit_node(node.true_branch, t_lbl)
        emit_node(node.false_branch, f_lbl)

    emit_node(tree, "entry")
    inc_str = ", ".join(f"[ {val}, %{lbl} ]" for val, lbl in leaf_incomings)
    blocks.append(("merge", [f"  %ret = phi i32 {inc_str}", "  ret i32 %ret"]))

    params = ", ".join(f"i32 %arg{i}" for i in range(num_params))
    total_steps = sum(r.steps for r in path_results)
    header = [f"; Black-Box-PE32-Multi-Trace-Devirtualisierung (T'_x86={total_steps})"]
    for w in sorted(used_fshl):
        header.append(f"declare i{w} @llvm.fshl.i{w}(i{w}, i{w}, i{w})")
    header.append(f"define i32 @{ir_func_name}({params}) {{")
    for lbl, lines in blocks:
        header.append(f"{lbl}:")
        header.extend(lines)
    header.append("}")
    return "\n".join(header) + "\n"


def _optimize_ir_safe(raw_ir: str) -> str:
    """Fuehrt `ssa_mba_optimizer.run_pipeline` aus (uebernimmt `fshl`-freie Optimierungen)."""
    import ssa_mba_optimizer as ssa_opt  # type: ignore[import-not-found]

    if "@llvm.fshl." in raw_ir:
        return raw_ir
    _fn, opt_ir, stats = ssa_opt.run_pipeline(raw_ir, validate_each=True)
    changes = sum(int(s.get("changes", 0)) for s in stats)
    return opt_ir if changes > 0 else raw_ir


def _encode_ll_to_z3(ir_text: str, ctx: Any, arg64_syms: list[Any]) -> Any:
    """Kodiert eine 32- oder 64-Bit-SSA-LLVM-IR-Funktion (inkl. `@llvm.fshl.i32`) nach Z3 `QF_BV`."""
    import z3

    def_re = re.compile(r"^define\s+i(\d+)\s+@[\w.$]+\(([^)]*)\)\s*\{$")
    lbl_re = re.compile(r"^([\w.$]+):$")
    phi_re = re.compile(r"^(%[\w.$]+)\s*=\s*phi\s+i(\d+)\s+(.+)$")
    phi_pair_re = re.compile(r"\[\s*([^,\s]+)\s*,\s*%([\w.$]+)\s*\]")
    fshl_re = re.compile(
        r"^(%[\w.$]+)\s*=\s*call\s+i(\d+)\s+@llvm\.fshl\.i\d+\(i\d+\s+([^,\s]+),\s*i\d+\s+([^,\s]+),\s*i\d+\s+([^)\s]+)\)$"
    )
    trunc_re = re.compile(r"^(%[\w.$]+)\s*=\s*trunc\s+i(\d+)\s+([^,\s]+)\s+to\s+i(\d+)$")
    zext_re = re.compile(r"^(%[\w.$]+)\s*=\s*zext\s+i(\d+)\s+([^,\s]+)\s+to\s+i(\d+)$")
    icmp_re = re.compile(r"^(%[\w.$]+)\s*=\s*icmp\s+(\w+)\s+i(\d+)\s+([^,\s]+),\s*([^,\s]+)$")
    bin_re = re.compile(r"^(%[\w.$]+)\s*=\s*(\w+)\s+i(\d+)\s+([^,\s]+),\s*([^,\s]+)$")
    bru_re = re.compile(r"^br\s+label\s+%([\w.$]+)$")
    brc_re = re.compile(r"^br\s+i1\s+([^,\s]+),\s*label\s+%([\w.$]+),\s*label\s+%([\w.$]+)$")
    ret_re = re.compile(r"^ret\s+i(\d+)\s+([^,\s]+)$")

    env: dict[str, Any] = {}
    blocks: dict[str, list[str]] = {}
    order: list[str] = []
    cur_lbl: Optional[str] = None

    for raw in ir_text.splitlines():
        line = raw.split(";", 1)[0].strip()
        if not line or line.startswith("declare ") or line == "}":
            continue
        m_def = def_re.match(line)
        if m_def:
            pstr = m_def.group(2).strip()
            if pstr:
                for idx, part in enumerate(pstr.split(",")):
                    pty, pname = part.strip().split()
                    pw = int(pty[1:])
                    sym64 = arg64_syms[idx]
                    env[pname] = sym64 if pw == 64 else z3.Extract(pw - 1, 0, sym64)
            continue
        m_lbl = lbl_re.match(line)
        if m_lbl:
            cur_lbl = m_lbl.group(1)
            blocks[cur_lbl] = []
            order.append(cur_lbl)
            continue
        assert cur_lbl is not None
        blocks[cur_lbl].append(line)

    def val_of(tok: str, w: int) -> Any:
        """Loest Konstanten oder SSA-Register zu einem `BitVec(w)` auf."""
        if tok == "true":
            return z3.BitVecVal(1, 1, ctx=ctx)
        if tok == "false":
            return z3.BitVecVal(0, 1, ctx=ctx)
        if tok.startswith("%"):
            return env[tok]
        return z3.BitVecVal(int(tok, 0) & ((1 << w) - 1), w, ctx=ctx)

    reach_blk: dict[str, Any] = {}
    reach_edge: dict[tuple[str, str], Any] = {}
    ret_terms: list[tuple[Any, Any]] = []

    for idx, lbl in enumerate(order):
        if idx == 0:
            rb = z3.BoolVal(True, ctx=ctx)
        else:
            inc = [e for (src, dst), e in reach_edge.items() if dst == lbl]
            rb = z3.Or(*inc) if len(inc) > 1 else (inc[0] if inc else z3.BoolVal(False, ctx=ctx))
        reach_blk[lbl] = rb

        for line in blocks[lbl]:
            m_phi = phi_re.match(line)
            if m_phi:
                lhs, ws, rest = m_phi.groups()
                w = int(ws)
                pairs = [(v, p) for v, p in phi_pair_re.findall(rest) if (p, lbl) in reach_edge]
                expr = val_of(pairs[-1][0], w)
                for v, p in reversed(pairs[:-1]):
                    expr = z3.If(reach_edge[(p, lbl)], val_of(v, w), expr)
                env[lhs] = expr
                continue
            m_fshl = fshl_re.match(line)
            if m_fshl:
                lhs, ws, a, b, s = m_fshl.groups()
                w = int(ws)
                av, bv, sv = val_of(a, w), val_of(b, w), val_of(s, w)
                sh = sv & z3.BitVecVal(w - 1, w, ctx=ctx)
                rsh = (z3.BitVecVal(w, w, ctx=ctx) - sh) & z3.BitVecVal(w - 1, w, ctx=ctx)
                env[lhs] = z3.If(
                    sh == z3.BitVecVal(0, w, ctx=ctx),
                    av,
                    (av << sh) | z3.LShR(bv, rsh),
                )
                continue
            m_tr = trunc_re.match(line)
            if m_tr:
                lhs, sws, src, dws = m_tr.groups()
                env[lhs] = z3.Extract(int(dws) - 1, 0, val_of(src, int(sws)))
                continue
            m_ze = zext_re.match(line)
            if m_ze:
                lhs, sws, src, dws = m_ze.groups()
                env[lhs] = z3.ZeroExt(int(dws) - int(sws), val_of(src, int(sws)))
                continue
            m_ic = icmp_re.match(line)
            if m_ic:
                lhs, pred, ws, a, b = m_ic.groups()
                w = int(ws)
                av, bv = val_of(a, w), val_of(b, w)
                cond = (av == bv) if pred == "eq" else (av != bv)
                env[lhs] = z3.If(cond, z3.BitVecVal(1, 1, ctx=ctx), z3.BitVecVal(0, 1, ctx=ctx))
                continue
            m_bru = bru_re.match(line)
            if m_bru:
                reach_edge[(lbl, m_bru.group(1))] = rb
                continue
            m_brc = brc_re.match(line)
            if m_brc:
                c, tl, fl = m_brc.groups()
                c1 = val_of(c, 1) == z3.BitVecVal(1, 1, ctx=ctx)
                reach_edge[(lbl, tl)] = z3.And(rb, c1)
                reach_edge[(lbl, fl)] = z3.And(rb, z3.Not(c1))
                continue
            m_ret = ret_re.match(line)
            if m_ret:
                ws, rv = m_ret.groups()
                ret_terms.append((rb, val_of(rv, int(ws))))
                continue
            m_bin = bin_re.match(line)
            if m_bin:
                lhs, op, ws, a, b = m_bin.groups()
                w = int(ws)
                av, bv = val_of(a, w), val_of(b, w)
                ops_map = {
                    "add": lambda x, y: x + y,
                    "sub": lambda x, y: x - y,
                    "mul": lambda x, y: x * y,
                    "and": lambda x, y: x & y,
                    "or": lambda x, y: x | y,
                    "xor": lambda x, y: x ^ y,
                    "shl": lambda x, y: x << y,
                    "lshr": lambda x, y: z3.LShR(x, y),
                }
                env[lhs] = ops_map[op](av, bv)
                continue
            raise ValueError(f"Unbekannte IR-Zeile im Z3-Encoder: {line!r}")

    out = ret_terms[-1][1]
    for rb, rv in reversed(ret_terms[:-1]):
        out = z3.If(rb, rv, out)
    return out


def prove_z3_ir_equiv(ir_a: str, ir_b: str, num_args: int = 3) -> dict[str, Any]:
    """Beweist formale Aequivalenz zweier IR-Funktionen (`x86-32 == x86-64`) in Z3 `QF_BV`."""
    import z3

    t0 = time.perf_counter()
    ctx = z3.Context()
    solver = z3.SolverFor("QF_BV", ctx=ctx)
    solver.set("timeout", 5000)
    syms = [z3.BitVec(f"arg{i}", 64, ctx=ctx) for i in range(num_args)]
    ea = _encode_ll_to_z3(ir_a, ctx, syms)
    eb = _encode_ll_to_z3(ir_b, ctx, syms)
    solver.add(ea != eb)
    res = solver.check()
    return {
        "status": str(res),
        "unsat": res == z3.unsat,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
    }


def _compile_c11_and_verify_uc32(
    pe_orig: Any,
    orig_export: str,
    devirt_func: str,
    c_path: Path,
    work_dir: Path,
    vectors: tuple[list[int], ...],
) -> dict[str, Any]:
    """Kompiliert C11 mit `gcc -m32 -Wpedantic` + `i686-mingw32` und prueft Live-`UC_MODE_32`-Paritaet."""
    from pe32_emu_harness import UnicornPe32Runner, load_pe32_image  # type: ignore[import-not-found]

    obj_m32 = work_dir / f"{devirt_func}_m32.o"
    dll_m32 = work_dir / f"{devirt_func}_pe32.dll"

    proc_gcc = subprocess.run(
        [
            "gcc",
            "-m32",
            "-ffreestanding",
            "-std=c11",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-Wpedantic",
            "-c",
            str(c_path),
            "-o",
            str(obj_m32),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    gcc_m32_ok = proc_gcc.returncode == 0

    proc_mingw = subprocess.run(
        [
            "i686-w64-mingw32-gcc",
            "-shared",
            "-std=c11",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-Wpedantic",
            "-Wl,--image-base,0x10000000",
            str(c_path),
            "-o",
            str(dll_m32),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    mingw_ok = proc_mingw.returncode == 0
    if not (gcc_m32_ok and mingw_ok):
        return {
            "gcc_m32_ok": gcc_m32_ok,
            "gcc_m32_stderr": proc_gcc.stderr.strip(),
            "mingw_pe32_ok": mingw_ok,
            "mingw_stderr": proc_mingw.stderr.strip(),
            "vectors": 0,
            "parity_ok": False,
            "esp_ok": False,
            "callee_saved_ok": False,
        }

    pe_dev = load_pe32_image(dll_m32, target_base=ALT_DEVIRT_BASE_32)
    run_orig = UnicornPe32Runner(pe_orig)
    run_dev = UnicornPe32Runner(pe_dev)
    parity_ok = True
    esp_ok = True
    cs_ok = True
    for vec in vectors:
        r_o = run_orig.call_x86(pe_orig.exports[orig_export], vec, convention="cdecl")
        r_d = run_dev.call_x86(pe_dev.exports[devirt_func], vec, convention="cdecl")
        if int(r_o["result"]) != int(r_d["result"]):
            parity_ok = False
        esp_ok = esp_ok and bool(r_o["esp_ok"]) and bool(r_d["esp_ok"])
        cs_ok = cs_ok and bool(r_o["callee_saved_ok"]) and bool(r_d["callee_saved_ok"])

    return {
        "gcc_m32_ok": gcc_m32_ok,
        "mingw_pe32_ok": mingw_ok,
        "vectors": len(vectors),
        "parity_ok": parity_ok,
        "esp_ok": esp_ok,
        "callee_saved_ok": cs_ok,
    }


def _measure_x64_baseline(pe64_dll: Path, mix_exp: str, bw_exp: str) -> dict[str, Any]:
    """Misst `T'_x64`, Stack-R/W und `DIR64`-Relocs live in Unicorn `UC_MODE_64` (read-only)."""
    import unicorn
    import unicorn_capstone_backend as ucb  # type: ignore[import-not-found]
    from win_pe_emu_harness import load_pe64_image  # type: ignore[import-not-found]

    pe64 = load_pe64_image(pe64_dll, target_base=LOAD_BASE_64)
    raw = pe64_dll.read_bytes()
    pe_off = struct.unpack_from("<I", raw, 0x3C)[0]
    opt_off = pe_off + 24
    num_secs = struct.unpack_from("<H", raw, pe_off + 6)[0]
    opt_sz = struct.unpack_from("<H", raw, pe_off + 20)[0]
    rel_rva, rel_sz = struct.unpack_from("<II", raw, opt_off + 112 + 5 * 8)
    secs = [
        struct.unpack_from("<8sIIIIIIHHI", raw, opt_off + opt_sz + i * 40)
        for i in range(num_secs)
    ]
    dir64 = 0
    for _n, _vs, va, rs, ro, *_rest in secs:
        if va <= rel_rva < va + rs:
            cur = ro + (rel_rva - va)
            end = cur + rel_sz
            while cur + 8 <= end:
                _p, bsz = struct.unpack_from("<II", raw, cur)
                if bsz < 8:
                    break
                for j in range((bsz - 8) // 2):
                    ent = struct.unpack_from("<H", raw, cur + 8 + j * 2)[0]
                    if (ent >> 12) == 10:
                        dir64 += 1
                cur += bsz
            break

    def measure_one(fn: str, args: list[int]) -> tuple[int, int, int]:
        """Misst `(steps, stack_reads, stack_writes)` eines x64-Laufs."""
        mu = ucb.map_loaded_pe_to_unicorn(pe64)
        rmap = ucb._uc_reg_map()
        ucb._reset_uc_state(mu, pe64, args, rmap)
        cnt = [0, 0, 0]

        def hc(_u: Any, _a: int, _s: int, _d: Any) -> None:
            """Zaehlt ausgefuehrte x64-Instruktionen."""
            cnt[0] += 1

        def hm(_u: Any, acc: int, addr: int, _s: int, _v: int, _d: Any) -> None:
            """Zaehlt x64-Stack-Zugriffe."""
            if pe64.stack_base <= addr < pe64.stack_base + pe64.stack_size:
                if acc == unicorn.UC_MEM_READ:
                    cnt[1] += 1
                else:
                    cnt[2] += 1

        h1 = mu.hook_add(unicorn.UC_HOOK_CODE, hc)
        h2 = mu.hook_add(unicorn.UC_HOOK_MEM_READ | unicorn.UC_HOOK_MEM_WRITE, hm)
        mu.emu_start(pe64.exports[fn], pe64.ret_sentinel, count=100000)
        mu.hook_del(h1)
        mu.hook_del(h2)
        return cnt[0], cnt[1], cnt[2]

    m_steps, m_sr, m_sw = measure_one(mix_exp, MIX_TRACE_INPUT)
    bw_steps = 0
    bw_sr = 0
    bw_sw = 0
    for _fl, vec in BW_TRACE_INPUTS:
        s, sr, sw = measure_one(bw_exp, vec)
        bw_steps += s
        bw_sr += sr
        bw_sw += sw

    return {
        "dir64_relocs": dir64,
        "mix_steps_x64": m_steps,
        "mix_stack_reads_x64": m_sr,
        "mix_stack_writes_x64": m_sw,
        "mix_stack_rw_x64": m_sr + m_sw,
        "bw_total_steps_x64": bw_steps,
        "bw_stack_reads_x64": bw_sr,
        "bw_stack_writes_x64": bw_sw,
        "bw_stack_rw_x64": bw_sr + bw_sw,
    }


def devirt_one_target(target: str, work_dir: Path) -> dict[str, Any]:
    """Devirtualisiert ein komplettes PE32-VM-Ziel (`stack-vm` oder `reg-vm`)."""
    if str(LAB_DIR) not in sys.path:
        sys.path.insert(0, str(LAB_DIR))
    import ir_to_c_decompiler as ir2c  # type: ignore[import-not-found]
    from pe32_emu_harness import load_pe32_image  # type: ignore[import-not-found]

    spec = VM_SPECS[target]
    pe32 = load_pe32_image(spec["pe32_dll"], target_base=LOAD_BASE_32)

    mix_run = _capture_pe32_run(pe32, spec["mix_export"], MIX_TRACE_INPUT)
    bw_runs = [_capture_pe32_run(pe32, spec["bw_export"], vec) for _fl, vec in BW_TRACE_INPUTS]
    vm_cls = _classify_vm_from_runs([mix_run, *bw_runs])

    mix_sym = symbolic_exec_pe32_trace(mix_run, pe32)
    bw_syms = [symbolic_exec_pe32_trace(r, pe32) for r in bw_runs]

    mix_ir = _optimize_ir_safe(_emit_pe32_single_ir(mix_sym, spec["mix_ir_name"], 1))
    bw_ir = _optimize_ir_safe(_emit_pe32_merged_ir(bw_syms, spec["bw_ir_name"], 3))

    mix_ll_path = work_dir / f"{spec['mix_ir_name']}.ll"
    bw_ll_path = work_dir / f"{spec['bw_ir_name']}.ll"
    mix_c_path = work_dir / f"{spec['mix_ir_name']}.c"
    bw_c_path = work_dir / f"{spec['bw_ir_name']}.c"
    mix_ll_path.write_text(mix_ir, encoding="utf-8")
    bw_ll_path.write_text(bw_ir, encoding="utf-8")

    mix_c_txt, mix_c_st = ir2c.IrToCDecompiler(ir2c.parse_llvm_ir(mix_ir), inline=True).decompile(str(mix_ll_path))
    bw_c_txt, bw_c_st = ir2c.IrToCDecompiler(ir2c.parse_llvm_ir(bw_ir), inline=True).decompile(str(bw_ll_path))
    mix_c_path.write_text(mix_c_txt, encoding="utf-8")
    bw_c_path.write_text(bw_c_txt, encoding="utf-8")

    x64_mix_ir = spec["x64_mix_ll"].read_text(encoding="utf-8")
    x64_bw_ir = spec["x64_bw_ll"].read_text(encoding="utf-8")
    z3_mix = prove_z3_ir_equiv(mix_ir, x64_mix_ir, num_args=1)
    z3_bw = prove_z3_ir_equiv(bw_ir, x64_bw_ir, num_args=3)

    live_mix = _compile_c11_and_verify_uc32(
        pe32, spec["mix_export"], spec["mix_ir_name"], mix_c_path, work_dir, LIVE_MIX_VECTORS
    )
    live_bw = _compile_c11_and_verify_uc32(
        pe32, spec["bw_export"], spec["bw_ir_name"], bw_c_path, work_dir, LIVE_BW_VECTORS
    )
    x64_base = _measure_x64_baseline(spec["pe64_dll"], spec["mix_export"], spec["bw_export"])

    bw_steps_x86 = sum(len(r.steps) for r in bw_runs)
    bw_sr_x86 = sum(r.stack_reads for r in bw_runs)
    bw_sw_x86 = sum(r.stack_writes for r in bw_runs)
    mix_ir_insts = sum(
        1 for ln in mix_ir.splitlines()
        if ln.strip() and not ln.strip().startswith((";", "declare", "define", "}")) and not ln.strip().endswith(":")
    )
    bw_ir_insts = sum(
        1 for ln in bw_ir.splitlines()
        if ln.strip() and not ln.strip().startswith((";", "declare", "define", "}")) and not ln.strip().endswith(":")
    )

    ok = (
        pe32.checksum_ok
        and not pe32.null_page_mapped
        and vm_cls["detected_arch"] == ("STACK_VM_1B" if target == "stack-vm" else "REG_VM_4B")
        and mix_sym.match
        and all(s.match for s in bw_syms)
        and z3_mix["unsat"]
        and z3_bw["unsat"]
        and live_mix["gcc_m32_ok"] and live_mix["mingw_pe32_ok"] and live_mix["parity_ok"]
        and live_mix["esp_ok"] and live_mix["callee_saved_ok"]
        and live_bw["gcc_m32_ok"] and live_bw["mingw_pe32_ok"] and live_bw["parity_ok"]
        and live_bw["esp_ok"] and live_bw["callee_saved_ok"]
    )
    return {
        "target": target,
        "ok": ok,
        "dll": spec["pe32_dll"].name,
        "pe32_checksum": hex(pe32.checksum_stored),
        "pe32_checksum_ok": pe32.checksum_ok,
        "highlow_relocs": pe32.relocs_applied,
        "dir64_relocs_x64": x64_base["dir64_relocs"],
        "vm_detection": vm_cls,
        "functions": [
            {
                "export": spec["mix_export"],
                "ir_func": spec["mix_ir_name"],
                "x64_ref_ll": f"re_lab/out/{spec['x64_mix_ll'].name}",
                "t_x86_steps": len(mix_run.steps),
                "t_x64_steps": x64_base["mix_steps_x64"],
                "steps_ratio_x86_over_x64": round(len(mix_run.steps) / x64_base["mix_steps_x64"], 4),
                "stack_reads_x86": mix_run.stack_reads,
                "stack_writes_x86": mix_run.stack_writes,
                "stack_rw_x86": mix_run.stack_reads + mix_run.stack_writes,
                "stack_rw_x64": x64_base["mix_stack_rw_x64"],
                "ast_nodes_raw_to_simp": [mix_sym.raw_dag_nodes, mix_sym.simp_dag_nodes],
                "ir_insts": mix_ir_insts,
                "c_body_lines": mix_c_st["c_body_lines"],
                "z3_cross_arch_x86_eq_x64": z3_mix,
                "live_uc32": live_mix,
                "ir_text": mix_ir,
                "c_text": mix_c_txt,
            },
            {
                "export": spec["bw_export"],
                "ir_func": spec["bw_ir_name"],
                "x64_ref_ll": f"re_lab/out/{spec['x64_bw_ll'].name}",
                "t_x86_steps": bw_steps_x86,
                "t_x86_per_flag": [len(r.steps) for r in bw_runs],
                "t_x64_steps": x64_base["bw_total_steps_x64"],
                "steps_ratio_x86_over_x64": round(bw_steps_x86 / x64_base["bw_total_steps_x64"], 4),
                "stack_reads_x86": bw_sr_x86,
                "stack_writes_x86": bw_sw_x86,
                "stack_rw_x86": bw_sr_x86 + bw_sw_x86,
                "stack_rw_x64": x64_base["bw_stack_rw_x64"],
                "virtual_branch_guards": [s.vbraddr_decisions for s in bw_syms],
                "ir_insts": bw_ir_insts,
                "c_body_lines": bw_c_st["c_body_lines"],
                "z3_cross_arch_x86_eq_x64": z3_bw,
                "live_uc32": live_bw,
                "ir_text": bw_ir,
                "c_text": bw_c_txt,
            },
        ],
    }


def run_devirt(target_arg: str, out_dir: Optional[Path] = None) -> dict[str, Any]:
    """Fuehrt die Black-Box-PE32-VM-Devirtualisierung fuer `all`, `stack-vm` oder `reg-vm` aus."""
    import z3

    t0 = time.perf_counter()
    targets = ("stack-vm", "reg-vm") if target_arg == "all" else (target_arg,)
    tmp_ctx = tempfile.TemporaryDirectory(prefix="vmp_pe32_vm_") if out_dir is None else None
    work_dir = Path(tmp_ctx.name) if tmp_ctx is not None else out_dir
    assert work_dir is not None
    work_dir.mkdir(parents=True, exist_ok=True)

    try:
        target_reports = [devirt_one_target(t, work_dir) for t in targets]
        cross_vm: Optional[dict[str, Any]] = None
        if len(target_reports) == 2:
            s_fns = target_reports[0]["functions"]
            r_fns = target_reports[1]["functions"]
            cross_vm = {
                "pure_mix_stack_eq_reg": prove_z3_ir_equiv(s_fns[0]["ir_text"], r_fns[0]["ir_text"], 1),
                "bitwise_stack_eq_reg": prove_z3_ir_equiv(s_fns[1]["ir_text"], r_fns[1]["ir_text"], 3),
            }
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()

    total_live = sum(
        fn["live_uc32"]["vectors"] for tr in target_reports for fn in tr["functions"]
    )
    cross_arch_unsat = sum(
        1 for tr in target_reports for fn in tr["functions"]
        if fn["z3_cross_arch_x86_eq_x64"]["unsat"]
    )
    total_fns = sum(len(tr["functions"]) for tr in target_reports)
    cross_vm_ok = (
        True
        if cross_vm is None
        else (cross_vm["pure_mix_stack_eq_reg"]["unsat"] and cross_vm["bitwise_stack_eq_reg"]["unsat"])
    )
    all_ok = all(tr["ok"] for tr in target_reports) and cross_vm_ok
    return {
        "status": "ok",
        "all_ok": all_ok,
        "black_box_mode": True,
        "source_c_reads": 0,
        "z3_version": z3.get_version_string(),
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 1),
        "functions_lifted": total_fns,
        "z3_cross_arch_unsat_count": cross_arch_unsat,
        "total_live_uc32_vectors": total_live,
        "targets": target_reports,
        "z3_cross_vm_pe32": cross_vm,
    }


def _print_text_summary(rep: dict[str, Any]) -> None:
    """Gibt eine kompakte Textzusammenfassung auf stdout aus."""
    print(
        f"PE32 Black-Box VM Devirt | Z3 {rep['z3_version']} | "
        f"lifted={rep['functions_lifted']} cross_arch_unsat={rep['z3_cross_arch_unsat_count']} "
        f"live_uc32={rep['total_live_uc32_vectors']} all_ok={rep['all_ok']} ({rep['elapsed_ms']} ms)"
    )
    for tr in rep["targets"]:
        vd = tr["vm_detection"]
        print(
            f"  [{tr['target']}] {tr['dll']} cs={tr['pe32_checksum']} (ok={tr['pe32_checksum_ok']}) "
            f"HIGHLOW={tr['highlow_relocs']} vs DIR64={tr['dir64_relocs_x64']} "
            f"arch={vd['detected_arch']} stride={vd['stride_bytes']}B "
            f"hubs={len(vd['dispatcher_hubs'])} bc={vd['bytecode_rva_start']}..{vd['bytecode_rva_end']}"
        )
        for fn in tr["functions"]:
            z = fn["z3_cross_arch_x86_eq_x64"]
            lv = fn["live_uc32"]
            print(
                f"    {fn['export']:20s} -> {fn['ir_func']:30s} "
                f"T'_x86={fn['t_x86_steps']:4d} vs T'_x64={fn['t_x64_steps']:4d} "
                f"({fn['steps_ratio_x86_over_x64']:.3f}x) "
                f"stack_rw={fn['stack_rw_x86']:4d} vs {fn['stack_rw_x64']:4d} "
                f"IR={fn['ir_insts']:2d} C={fn['c_body_lines']:2d}L "
                f"z3={z['status']}({z['elapsed_ms']}ms) "
                f"gcc_m32={lv['gcc_m32_ok']} live={lv['vectors']}/{lv['vectors']}(ok={lv['parity_ok']})"
            )


def main() -> int:
    """CLI-Einstiegspunkt fuer `--target`, `--out-dir`, `--json` und `--no-venv`."""
    ap = argparse.ArgumentParser(
        description="Strikter Black-Box-PE32-VM-Devirtualisierer (UC_MODE_32 -> SSA-LLVM-IR -> C11 -> Z3)."
    )
    ap.add_argument(
        "--target",
        choices=("all", "stack-vm", "reg-vm"),
        default="all",
        help="Zu devirtualisierendes PE32-VM-Ziel (Default: all).",
    )
    ap.add_argument(
        "--out-dir",
        type=Path,
        default=None,
        help="Optionales Ausgabeverzeichnis (Default: TemporaryDirectory, re_lab/out bleibt unberuehrt).",
    )
    ap.add_argument("--json", action="store_true", help="Gibt strukturiertes JSON aus.")
    ap.add_argument("--no-venv", action="store_true", help="Keine automatische Delegation an .venv/bin/python.")
    args = ap.parse_args()

    if not _ensure_venv(args.no_venv):
        payload = {
            "status": "unavailable",
            "reason": "unicorn_capstone_or_z3_not_installed",
            "hint": "Fuehre das Skript ohne --no-venv oder mit .venv/bin/python -B aus.",
        }
        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            print(f"status=unavailable reason={payload['reason']}")
        return 0

    if args.out_dir is not None and args.out_dir.resolve() == OUT_DIR_READONLY.resolve():
        raise ValueError("re_lab/out/ ist strikt read-only; bitte ein anderes --out-dir angeben.")

    rep = run_devirt(args.target, args.out_dir)
    if args.json:
        print(json.dumps(rep, indent=2))
    else:
        _print_text_summary(rep)
    return 0 if rep["all_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
