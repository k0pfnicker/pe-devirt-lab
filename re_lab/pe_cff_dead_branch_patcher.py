#!/usr/bin/env python3
"""Binary-level CFF dead-branch `0xCC` trap patcher & Unicorn-2 verifier.

Analyzes `re_lab/obf_bench.dll` (`cff_bitwise` and `cff_mix`) dynamically and
structurally without ANY hardcoded addresses or block indices:
  1. Recovers PE64 function bounds, hoisted `.rdata` jump tables, and CFG basic
     blocks using `capstone_cfg_builder.py` (Wave 23, read-only, zero `objdump`).
  2. Profiles block execution inside Unicorn 2.1.4 via `UC_HOOK_BLOCK` over N
     seeded fuzz inputs (default: 5,000) to locate unreached decoy blocks.
  3. Patches ONLY a temporary copy (in `--out` or `TemporaryDirectory`, NEVER
     mutating `obf_bench.dll`) by filling dead-block instruction bytes with
     `0xCC` (`INT3`) traps, recomputes PE32+ `CheckSum`, and validates structural
     integrity via `pe_integrity_and_clone_cluster.py` (read-only).
  4. Re-verifies the patched copy in Unicorn 2 on a DIFFERENT verification seed
     (at both default base `0x180000000` and relocated base `0x300000000`):
     0 `INT3` traps hit, 0 return-value mismatches vs. original, all callee-saved
     registers intact.
  5. Negative test: dynamically isolates a live `flag == 0`-exclusive block of
     `cff_bitwise`, traps it with `0xCC` in a second temp copy, and confirms
     Unicorn catches `INT3` immediately with a concrete counterexample.

Zero VMProtect disassembly, zero offensive/anti-debug APIs, zero pip installs.
"""

from __future__ import annotations

import argparse
import bisect
import hashlib
import json
import os
import random
import struct
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

_THIS_DIR = Path(__file__).resolve().parent
_ROOT_DIR = _THIS_DIR.parent
_VENV_PY = _ROOT_DIR / ".venv" / "bin" / "python"
DEFAULT_DLL = _THIS_DIR / "obf_bench.dll"
TARGET_FUNCTIONS: Tuple[str, ...] = ("cff_bitwise", "cff_mix")
U32_MASK = 0xFFFFFFFF
U64_MASK = (1 << 64) - 1


def _ensure_venv(argv: Optional[Sequence[str]] = None) -> Optional[int]:
    """Re-executes via project `.venv/bin/python -B` when Unicorn/Capstone is absent."""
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


@dataclass(frozen=True)
class BlockInfo:
    """Represents one recovered CFG basic block inside a PE64 function."""

    index: int
    start_va: int
    end_va: int
    insn_count: int
    byte_ranges: Tuple[Tuple[int, int], ...]

    @property
    def label(self) -> str:
        """Returns the canonical block label (e.g. `B0`)."""
        return f"B{self.index}"

    @property
    def size_bytes(self) -> int:
        """Returns the total number of instruction bytes in this block."""
        return sum(hi - lo for lo, hi in self.byte_ranges)


@dataclass(frozen=True)
class FunctionCfgBlocks:
    """Holds PE layout metadata, CFG metrics, and ordered blocks for one export."""

    name: str
    image_base: int
    start_rva: int
    end_rva: int
    metrics: Dict[str, Any]
    jump_tables: List[Dict[str, Any]]
    blocks: List[BlockInfo]


class TrapHitError(RuntimeError):
    """Raised when Unicorn execution triggers an `INT3` (`0xCC`) trap."""

    def __init__(self, intno: int, trap_va: int, args: Tuple[int, ...], fn_name: str) -> None:
        """Captures the interrupt number, trap address, export name, and inputs."""
        self.intno = intno
        self.trap_va = trap_va
        self.args = args
        self.fn_name = fn_name
        super().__init__(f"{fn_name}: INT{intno} trap hit at 0x{trap_va:x} with args={args}")


def _sha256(data: bytes) -> str:
    """Returns the lowercase hex SHA-256 digest of raw bytes."""
    return hashlib.sha256(data).hexdigest()


def _parse_reloc_rvas(data: bytes) -> Set[int]:
    """Collects all DIR64/relocation slot RVAs from PE32+ BaseReloc directory."""
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    opt_off = e_lfanew + 24
    opt_sz = struct.unpack_from("<H", data, e_lfanew + 20)[0]
    nsec = struct.unpack_from("<H", data, e_lfanew + 6)[0]
    rel_rva, rel_sz = struct.unpack_from("<II", data, opt_off + 112 + 5 * 8)
    if rel_rva == 0 or rel_sz == 0:
        return set()
    sh_off = opt_off + opt_sz
    secs: List[Tuple[int, int, int, int]] = []
    for i in range(nsec):
        vsize, va, rsize, roff = struct.unpack_from("<IIII", data, sh_off + i * 40 + 8)
        secs.append((va, max(vsize, rsize), roff, rsize))

    def rva_to_off(rva: int) -> Optional[int]:
        for va, span, roff, rsize in secs:
            if va <= rva < va + span:
                off = roff + (rva - va)
                if off < roff + rsize:
                    return off
        return None

    base_off = rva_to_off(rel_rva)
    if base_off is None:
        return set()
    out: Set[int] = set()
    pos = 0
    while pos + 8 <= rel_sz:
        page_rva, blk_sz = struct.unpack_from("<II", data, base_off + pos)
        if page_rva == 0 and blk_sz == 0:
            break
        count = (blk_sz - 8) // 2
        for k in range(count):
            entry = struct.unpack_from("<H", data, base_off + pos + 8 + k * 2)[0]
            rtype = entry >> 12
            if rtype == 10:  # IMAGE_REL_BASED_DIR64 (8 bytes)
                slot = page_rva + (entry & 0xFFF)
                out.update(range(slot, slot + 8))
            elif rtype != 0:
                slot = page_rva + (entry & 0xFFF)
                out.update(range(slot, slot + 4))
        pos += blk_sz
    return out


def extract_cfg_blocks(data: bytes, func_name: str) -> FunctionCfgBlocks:
    """Extracts ordered CFG basic blocks via `capstone_cfg_builder.py` (`--hoisted`)."""
    if str(_THIS_DIR) not in sys.path:
        sys.path.insert(0, str(_THIS_DIR))
    from capstone import CS_ARCH_X86, CS_GRP_CALL, CS_GRP_JUMP, CS_GRP_RET, CS_MODE_64, Cs
    from capstone.x86 import X86_OP_IMM
    import capstone_cfg_builder as ccb

    cfg_meta = ccb.build_cfg_from_pe_bytes(data, func_name, resolve_hoisted_jt=True)
    pe = ccb._parse_pe_layout(data)
    _label, begin_rva, end_rva = ccb._resolve_func_bounds(pe, func_name)
    begin_off = pe["rva_to_off"](begin_rva)
    if begin_off is None:
        raise ValueError(f"Unmapped code RVA 0x{begin_rva:x}")
    base = pe["image_base"]
    func_start_va = base + begin_rva
    func_end_va = base + end_rva

    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    insns = list(md.disasm(data[begin_off : begin_off + (end_rva - begin_rva)], func_start_va))
    addr_set = {ins.address for ins in insns}
    jts = ccb._recover_jump_tables(data, pe, insns, func_start_va, func_end_va, allow_hoisted=True)
    jt_by_jmp = {int(t["jmp_va"], 16): t["targets"] for t in jts}

    leaders: Set[int] = {insns[0].address}
    for i, ins in enumerate(insns):
        next_va = insns[i + 1].address if i + 1 < len(insns) else None
        is_jmp = CS_GRP_JUMP in ins.groups
        is_call = CS_GRP_CALL in ins.groups
        is_ret = CS_GRP_RET in ins.groups
        if is_call and next_va is not None:
            leaders.add(next_va)
        elif is_jmp:
            if ins.operands and ins.operands[0].type == X86_OP_IMM:
                tgt_va = int(ins.operands[0].imm)
                if tgt_va in addr_set:
                    leaders.add(tgt_va)
                if next_va is not None:
                    leaders.add(next_va)
            else:
                for tgt_va in jt_by_jmp.get(ins.address, []):
                    if tgt_va in addr_set:
                        leaders.add(tgt_va)
                if next_va is not None:
                    leaders.add(next_va)
        elif is_ret and next_va is not None:
            leaders.add(next_va)

    blocks: List[BlockInfo] = []
    cur_insns: List[Any] = []
    cur_start = insns[0].address
    for ins in insns:
        if ins.address in leaders and cur_insns:
            blocks.append(
                BlockInfo(
                    index=len(blocks),
                    start_va=cur_start,
                    end_va=cur_insns[-1].address + cur_insns[-1].size,
                    insn_count=len(cur_insns),
                    byte_ranges=tuple((ci.address, ci.address + ci.size) for ci in cur_insns),
                )
            )
            cur_start = ins.address
            cur_insns = []
        cur_insns.append(ins)
    if cur_insns:
        blocks.append(
            BlockInfo(
                index=len(blocks),
                start_va=cur_start,
                end_va=cur_insns[-1].address + cur_insns[-1].size,
                insn_count=len(cur_insns),
                byte_ranges=tuple((ci.address, ci.address + ci.size) for ci in cur_insns),
            )
        )

    if len(blocks) != cfg_meta["metrics"]["blocks"]:
        raise RuntimeError(
            f"{func_name}: block count mismatch ({len(blocks)} vs {cfg_meta['metrics']['blocks']})"
        )
    return FunctionCfgBlocks(
        name=func_name,
        image_base=base,
        start_rva=begin_rva,
        end_rva=end_rva,
        metrics=cfg_meta["metrics"],
        jump_tables=cfg_meta["jump_tables"],
        blocks=blocks,
    )


def _generate_inputs(func_name: str, count: int, seed: int) -> List[Tuple[int, int, int]]:
    """Generates reproducible fuzz inputs exercising all switch arms and edge cases."""
    rng = random.Random(seed)
    inputs: List[Tuple[int, int, int]] = []
    if func_name == "cff_bitwise":
        # Guarantee boundary cases + balanced coverage of flag==0, flag==1, flag>=2
        seed_cases = [
            (0, 0, 0),
            (0, 0, 1),
            (0, 0, 2),
            (U32_MASK, U32_MASK, 0),
            (U32_MASK, U32_MASK, 1),
            (U32_MASK, U32_MASK, 2),
            (0x12345678, 0x9ABCDEF0, 0),
            (0x12345678, 0x9ABCDEF0, 1),
            (0x12345678, 0x9ABCDEF0, 2),
            (0xDEADBEEF, 0xCAFEBABE, U32_MASK),
        ]
        for case in seed_cases:
            if len(inputs) < count:
                inputs.append(case)
        while len(inputs) < count:
            a = rng.getrandbits(32)
            b = rng.getrandbits(32)
            mode = len(inputs) % 4
            if mode in (0, 1, 2):
                flag = mode
            else:
                flag = rng.getrandbits(32)
            inputs.append((a, b, flag))
    elif func_name == "cff_mix":
        seed_cases = [
            (0, 0, 0),
            (U64_MASK, U64_MASK, U64_MASK),
            (549755813888, 274877906944, 0xAABBCCDD),
            (68719476736, 8589934592, 0x11223344),
            (4398046511104, 3298534883328, 0xFEEDFACE),
        ]
        for case in seed_cases:
            if len(inputs) < count:
                inputs.append(case)
        while len(inputs) < count:
            inputs.append((rng.getrandbits(64), rng.getrandbits(64), rng.getrandbits(64)))
    else:
        raise ValueError(f"Unsupported export for fuzzing: {func_name}")
    return inputs


class UnicornRunner:
    """Executes PE64 exports inside Unicorn 2 with `INT3` & optional block hooks."""

    def __init__(self, dll_path: Path, base: int) -> None:
        """Maps the relocated PE64 image into Unicorn 2 and attaches `UC_HOOK_INTR`."""
        if str(_THIS_DIR) not in sys.path:
            sys.path.insert(0, str(_THIS_DIR))
        from unicorn import (
            UC_ARCH_X86,
            UC_HOOK_INTR,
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
            UC_X86_REG_RIP,
            UC_X86_REG_RSI,
            UC_X86_REG_RSP,
        )
        from win_pe_emu_harness import PROT_R, PROT_W, PROT_X, load_pe64_image

        self.pe = load_pe64_image(dll_path, target_base=base)
        self.base = base
        self.mu = Uc(UC_ARCH_X86, UC_MODE_64)
        for r in self.pe.mem.regions:
            uprot = (
                (UC_PROT_READ if r.perms & PROT_R else 0)
                | (UC_PROT_WRITE if r.perms & PROT_W else 0)
                | (UC_PROT_EXEC if r.perms & PROT_X else 0)
            )
            self.mu.mem_map(r.base, r.size, uprot)
            self.mu.mem_write(r.base, bytes(r.data))

        self._rcx = UC_X86_REG_RCX
        self._rdx = UC_X86_REG_RDX
        self._r8 = UC_X86_REG_R8
        self._rax = UC_X86_REG_RAX
        self._rsp = UC_X86_REG_RSP
        self._rip = UC_X86_REG_RIP
        self._saved_init = (
            (UC_X86_REG_RBX, 0x1122334455667788),
            (UC_X86_REG_RBP, 0x2233445566778899),
            (UC_X86_REG_RDI, 0x33445566778899AA),
            (UC_X86_REG_RSI, 0x445566778899AABB),
            (UC_X86_REG_R12, 0x5566778899AABBCC),
            (UC_X86_REG_R13, 0x66778899AABBCCDD),
            (UC_X86_REG_R14, 0x778899AABBCCDDEE),
            (UC_X86_REG_R15, 0x8899AABBCCDDEEFF),
        )
        self._ret_bytes = struct.pack("<Q", self.pe.ret_sentinel)
        self._pending_trap: Optional[Tuple[int, int]] = None
        self.mu.hook_add(UC_HOOK_INTR, self._on_intr)

    def _on_intr(self, uc: Any, intno: int, _user_data: Any) -> None:
        """Records `INT3` (or any CPU interrupt) and stops emulation immediately."""
        rip = uc.reg_read(self._rip)
        trap_va = rip - 1 if intno == 3 else rip
        self._pending_trap = (intno, trap_va)
        uc.emu_stop()

    def add_block_hook(
        self,
        cfg: FunctionCfgBlocks,
        on_hit: Callable[[int], None],
    ) -> Any:
        """Attaches `UC_HOOK_BLOCK` marking every CFG block intersecting a QEMU TB."""
        from unicorn import UC_HOOK_BLOCK

        delta = self.base - cfg.image_base
        starts = [b.start_va + delta for b in cfg.blocks]
        ends = [b.end_va + delta for b in cfg.blocks]
        fn_start = cfg.image_base + cfg.start_rva + delta
        fn_end = cfg.image_base + cfg.end_rva + delta

        def _hook(_uc: Any, addr: int, size: int, _ud: Any) -> None:
            tb_end = addr + max(size, 1)
            idx = bisect.bisect_right(starts, tb_end - 1) - 1
            while idx >= 0 and ends[idx] > addr:
                on_hit(idx)
                idx -= 1

        return self.mu.hook_add(UC_HOOK_BLOCK, _hook, begin=fn_start, end=fn_end - 1)

    def remove_hook(self, handle: Any) -> None:
        """Detaches a previously registered Unicorn hook handle."""
        self.mu.hook_del(handle)

    def call_u32(self, fn_name: str, args: Tuple[int, int, int], *, check_callee: bool = True) -> Tuple[int, bool]:
        """Calls a 3-argument PE64 export returning `uint32_t` via MS x64 ABI."""
        entry_va = self.pe.exports[fn_name]
        self._pending_trap = None
        if check_callee:
            for rid, val in self._saved_init:
                self.mu.reg_write(rid, val)
        self.mu.reg_write(self._rcx, args[0] & U64_MASK)
        self.mu.reg_write(self._rdx, args[1] & U64_MASK)
        self.mu.reg_write(self._r8, args[2] & U64_MASK)
        self.mu.reg_write(self._rax, 0)
        rsp_start = self.pe.initial_rsp
        self.mu.mem_write(rsp_start, self._ret_bytes)
        self.mu.reg_write(self._rsp, rsp_start)

        self.mu.emu_start(entry_va, self.pe.ret_sentinel)
        if self._pending_trap is not None:
            intno, trap_va = self._pending_trap
            raise TrapHitError(intno, trap_va, args, fn_name)

        ret = self.mu.reg_read(self._rax) & U32_MASK
        if check_callee:
            callee_ok = all(self.mu.reg_read(rid) == val for rid, val in self._saved_init) and (
                self.mu.reg_read(self._rsp) == rsp_start + 8
            )
        else:
            callee_ok = self.mu.reg_read(self._rsp) == rsp_start + 8
        return ret, callee_ok


def profile_function_blocks(
    runner: UnicornRunner,
    cfg: FunctionCfgBlocks,
    runs: int,
    seed: int,
) -> Dict[str, Any]:
    """Profiles `cfg` across `runs` seeded Unicorn executions using `UC_HOOK_BLOCK`."""
    visited: Set[int] = set()
    by_flag: Dict[int, Set[int]] = {0: set(), 1: set(), 2: set()}
    current_flag: List[int] = [0]

    def on_hit(idx: int) -> None:
        visited.add(idx)
        if cfg.name == "cff_bitwise":
            bucket = current_flag[0] if current_flag[0] in (0, 1) else 2
            by_flag[bucket].add(idx)

    hook = runner.add_block_hook(cfg, on_hit)
    inputs = _generate_inputs(cfg.name, runs, seed)
    t0 = time.perf_counter()
    callee_ok = True
    try:
        for i, args in enumerate(inputs):
            current_flag[0] = args[2]
            _val, ok = runner.call_u32(cfg.name, args, check_callee=(i < 32 or i % 250 == 0))
            if not ok:
                callee_ok = False
    finally:
        runner.remove_hook(hook)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    dead = [b for b in cfg.blocks if b.index not in visited]
    flag0_only: List[int] = []
    if cfg.name == "cff_bitwise":
        flag0_only = sorted(by_flag[0] - by_flag[1] - by_flag[2])

    return {
        "visited_indices": sorted(visited),
        "dead_blocks": dead,
        "flag0_exclusive_indices": flag0_only,
        "callee_saved_ok": callee_ok,
        "profile_ms": round(elapsed_ms, 2),
    }


def patch_blocks_with_int3(
    src_bytes: bytes,
    block_groups: Sequence[Tuple[FunctionCfgBlocks, Sequence[BlockInfo]]],
) -> Tuple[bytearray, Dict[str, Any]]:
    """Fills instruction bytes of specified blocks with `0xCC` and updates PE CheckSum."""
    if str(_THIS_DIR) not in sys.path:
        sys.path.insert(0, str(_THIS_DIR))
    import capstone_cfg_builder as ccb
    from pe_detour_and_patcher import compute_pe_checksum

    pe = ccb._parse_pe_layout(src_bytes)
    reloc_rvas = _parse_reloc_rvas(src_bytes)
    buf = bytearray(src_bytes)
    patched_ranges: List[Dict[str, Any]] = []
    total_bytes = 0
    reloc_overlaps = 0

    for cfg, blocks in block_groups:
        for blk in blocks:
            if not (cfg.image_base + cfg.start_rva <= blk.start_va < blk.end_va <= cfg.image_base + cfg.end_rva):
                raise ValueError(f"{cfg.name} {blk.label} outside .pdata function bounds")
            for lo_va, hi_va in blk.byte_ranges:
                rva = lo_va - cfg.image_base
                size = hi_va - lo_va
                off = pe["rva_to_off"](rva)
                if off is None or off + size > len(buf):
                    raise ValueError(f"Unmapped patch range 0x{lo_va:x}..0x{hi_va:x}")
                if any((rva + k) in reloc_rvas for k in range(size)):
                    reloc_overlaps += 1
                buf[off : off + size] = b"\xCC" * size
                total_bytes += size
            patched_ranges.append({
                "function": cfg.name,
                "block": blk.label,
                "start_va": f"0x{blk.start_va:x}",
                "end_va": f"0x{blk.end_va:x}",
                "size_bytes": blk.size_bytes,
                "insns": blk.insn_count,
            })

    if reloc_overlaps != 0:
        raise RuntimeError(f"Refusing to patch across {reloc_overlaps} relocation bytes")

    e_lfanew = struct.unpack_from("<I", buf, 0x3C)[0]
    cs_off = e_lfanew + 24 + 64
    new_cs = compute_pe_checksum(bytes(buf))
    struct.pack_into("<I", buf, cs_off, new_cs)

    diff_positions = [i for i, (a, b) in enumerate(zip(src_bytes, buf)) if a != b]
    unexpected = [i for i in diff_positions if not (cs_off <= i < cs_off + 4) and buf[i] != 0xCC]
    if unexpected:
        raise RuntimeError(f"Unexpected non-0xCC/non-CheckSum byte diffs at offsets {unexpected[:5]}")

    return buf, {
        "patched_block_count": len(patched_ranges),
        "bytes_patched": total_bytes,
        "reloc_overlaps": reloc_overlaps,
        "checksum_offset": f"0x{cs_off:x}",
        "new_checksum": f"0x{new_cs:08x}",
        "patched_blocks": patched_ranges,
    }


def verify_patched_function(
    orig_runner: UnicornRunner,
    patched_runner: UnicornRunner,
    func_name: str,
    inputs: Sequence[Tuple[int, int, int]],
) -> Dict[str, Any]:
    """Compares patched vs. original export outputs across all verification inputs."""
    t0 = time.perf_counter()
    trap_hits = 0
    mismatches = 0
    callee_ok = True
    first_failure: Optional[Dict[str, Any]] = None
    for i, args in enumerate(inputs):
        check_cs = i < 64 or i % 250 == 0
        expected, ok_orig = orig_runner.call_u32(func_name, args, check_callee=check_cs)
        try:
            actual, ok_patch = patched_runner.call_u32(func_name, args, check_callee=check_cs)
        except TrapHitError as exc:
            trap_hits += 1
            if first_failure is None:
                first_failure = {"type": "trap", "intno": exc.intno, "trap_va": f"0x{exc.trap_va:x}", "args": list(args)}
            break
        if not ok_orig or not ok_patch:
            callee_ok = False
        if actual != expected:
            mismatches += 1
            if first_failure is None:
                first_failure = {"type": "mismatch", "args": list(args), "expected": expected, "actual": actual}
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return {
        "runs": len(inputs),
        "trap_hits": trap_hits,
        "mismatches": mismatches,
        "callee_saved_ok": callee_ok,
        "verify_ms": round(elapsed_ms, 2),
        "first_failure": first_failure,
    }


def run_negative_live_trap(
    src_bytes: bytes,
    cfg: FunctionCfgBlocks,
    live_block: BlockInfo,
    out_dir: Path,
    base: int = 0x180000000,
) -> Dict[str, Any]:
    """Patches one live `flag == 0` block with `0xCC` and confirms Unicorn traps it."""
    neg_bytes, neg_meta = patch_blocks_with_int3(src_bytes, [(cfg, [live_block])])
    neg_path = out_dir / "obf_bench_live_trap_neg.dll"
    neg_path.write_bytes(neg_bytes)
    runner = UnicornRunner(neg_path, base=base)
    probe_args = (0x12345678, 0x9ABCDEF0, 0)
    trap_hit = False
    trap_info: Dict[str, Any] = {}
    try:
        runner.call_u32(cfg.name, probe_args, check_callee=True)
    except TrapHitError as exc:
        trap_hit = exc.intno == 3 and (live_block.start_va <= exc.trap_va < live_block.end_va)
        trap_info = {
            "intno": exc.intno,
            "trap_va": f"0x{exc.trap_va:x}",
            "in_target_block": live_block.start_va <= exc.trap_va < live_block.end_va,
            "counterexample_args": [f"0x{probe_args[0]:08x}", f"0x{probe_args[1]:08x}", probe_args[2]],
        }
    return {
        "function": cfg.name,
        "target_block": live_block.label,
        "target_va_range": f"0x{live_block.start_va:x}..0x{live_block.end_va:x}",
        "bytes_patched": neg_meta["bytes_patched"],
        "trap_hit": trap_hit,
        **trap_info,
    }


def _execute_in_dir(
    dll_path: Path,
    runs: int,
    seed: int,
    out_dir: Path,
) -> Dict[str, Any]:
    """Runs the complete discover -> patch -> audit -> verify -> negative pipeline."""
    if str(_THIS_DIR) not in sys.path:
        sys.path.insert(0, str(_THIS_DIR))
    from pe_integrity_and_clone_cluster import audit_pe_bytes

    src_bytes = dll_path.read_bytes()
    sha_before = _sha256(src_bytes)
    verify_seed = (seed ^ 0xA5A51337) & U32_MASK
    if verify_seed == seed:
        verify_seed = seed + 1337

    orig_runner_default = UnicornRunner(dll_path, base=0x180000000)
    block_groups: List[Tuple[FunctionCfgBlocks, Sequence[BlockInfo]]] = []
    profiles: Dict[str, Any] = {}
    cfgs: Dict[str, FunctionCfgBlocks] = {}
    flag0_block: Optional[BlockInfo] = None

    for fn in TARGET_FUNCTIONS:
        cfg = extract_cfg_blocks(src_bytes, fn)
        cfgs[fn] = cfg
        prof = profile_function_blocks(orig_runner_default, cfg, runs=runs, seed=seed)
        dead: List[BlockInfo] = prof["dead_blocks"]
        block_groups.append((cfg, dead))
        if fn == "cff_bitwise":
            # Choose the first live block hit exclusively when flag == 0 (prefer non-trivial case body)
            cand_indices = prof["flag0_exclusive_indices"]
            if not cand_indices:
                raise RuntimeError("Failed to dynamically locate a flag==0-exclusive live block")
            flag0_block = cfg.blocks[cand_indices[0]]
        profiles[fn] = {
            "start_rva": f"0x{cfg.start_rva:x}",
            "end_rva": f"0x{cfg.end_rva:x}",
            "cfg_metrics": cfg.metrics,
            "hoisted_jump_tables": cfg.jump_tables,
            "total_blocks": len(cfg.blocks),
            "visited_blocks": len(prof["visited_indices"]),
            "dead_block_count": len(dead),
            "dead_labels": [b.label for b in dead],
            "dead_bytes": sum(b.size_bytes for b in dead),
            "dead_va_range": f"0x{dead[0].start_va:x}..0x{dead[-1].end_va:x}" if dead else None,
            "flag0_exclusive_labels": [cfg.blocks[i].label for i in prof["flag0_exclusive_indices"]],
            "profile_ms": prof["profile_ms"],
            "callee_saved_ok": prof["callee_saved_ok"],
        }

    patched_bytes, patch_meta = patch_blocks_with_int3(src_bytes, block_groups)
    patched_path = out_dir / "obf_bench_dead_trapped.dll"
    patched_path.write_bytes(patched_bytes)
    audit = audit_pe_bytes(bytes(patched_bytes), patched_path.name)

    patched_default = UnicornRunner(patched_path, base=0x180000000)
    patched_reloc = UnicornRunner(patched_path, base=0x300000000)

    verification: Dict[str, Any] = {}
    for fn in TARGET_FUNCTIONS:
        v_inputs = _generate_inputs(fn, runs, verify_seed)
        verification[fn] = {
            "base_0x180000000": verify_patched_function(orig_runner_default, patched_default, fn, v_inputs),
            "reloc_0x300000000": verify_patched_function(orig_runner_default, patched_reloc, fn, v_inputs),
        }

    assert flag0_block is not None
    negative = run_negative_live_trap(src_bytes, cfgs["cff_bitwise"], flag0_block, out_dir)
    sha_after = _sha256(dll_path.read_bytes())

    all_verify_ok = all(
        v["trap_hits"] == 0 and v["mismatches"] == 0 and v["callee_saved_ok"]
        for fn_res in verification.values()
        for v in fn_res.values()
    )
    ok = (
        sha_before == sha_after
        and audit["clean"]
        and audit["checksum_ok"]
        and audit["anomalies"] == []
        and patch_meta["reloc_overlaps"] == 0
        and all_verify_ok
        and negative["trap_hit"]
    )
    return {
        "schema": "re_lab.pe_cff_dead_branch_patcher.v1",
        "dll": dll_path.name,
        "source_sha256_before": sha_before,
        "source_sha256_after": sha_after,
        "source_unchanged": sha_before == sha_after,
        "runs_per_phase": runs,
        "profile_seed": seed,
        "verify_seed": verify_seed,
        "relocs_applied_0x300000000": patched_reloc.pe.relocs_applied,
        "profiles": profiles,
        "patch": patch_meta,
        "integrity_audit": {
            "clean": audit["clean"],
            "checksum_stored": audit["checksum_stored"],
            "checksum_computed": audit["checksum_computed"],
            "checksum_ok": audit["checksum_ok"],
            "error_count": audit["error_count"],
            "anomalies": audit["anomalies"],
            "reloc_dir64_count": audit["reloc_dir64_count"],
        },
        "verification": verification,
        "negative_live_trap": negative,
        "all_checks_ok": ok,
    }


def run_pipeline(
    dll_path: Path = DEFAULT_DLL,
    *,
    runs: int = 5000,
    seed: int = 20250101,
    out_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """Runs the CFF dead-branch trap pipeline in `out_dir` or a `TemporaryDirectory`."""
    if out_dir is not None:
        out_dir.mkdir(parents=True, exist_ok=True)
        return _execute_in_dir(dll_path, runs, seed, out_dir)
    with tempfile.TemporaryDirectory(prefix="re_cff_trap_") as tmp:
        return _execute_in_dir(dll_path, runs, seed, Path(tmp))


def main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI entry point supporting `--runs`, `--seed`, `--out`, `--json`, and `--no-venv`."""
    if "--no-venv" not in (argv if argv is not None else sys.argv[1:]):
        reexec_rc = _ensure_venv(argv)
        if reexec_rc is not None:
            return reexec_rc

    p = argparse.ArgumentParser(description="Binary-level CFF dead-branch INT3 trap patcher & Unicorn-2 verifier")
    p.add_argument("--dll", type=Path, default=DEFAULT_DLL)
    p.add_argument("--runs", type=int, default=5000, help="Fuzz runs per profiling and verification phase")
    p.add_argument("--seed", type=int, default=20250101, help="Seed for dynamic block profiling")
    p.add_argument("--out", type=Path, default=None, help="Output directory (default: TemporaryDirectory)")
    p.add_argument("--no-venv", action="store_true", help="Do not re-exec via project .venv")
    p.add_argument("--json", action="store_true", help="Emit JSON report")
    args = p.parse_args(argv)

    rep = run_pipeline(args.dll, runs=args.runs, seed=args.seed, out_dir=args.out)
    if args.json:
        print(json.dumps(rep, indent=2))
    else:
        print(
            f"=== CFF Dead-Branch INT3 Trap Patcher ({rep['dll']}) | runs={rep['runs_per_phase']} "
            f"| ok={rep['all_checks_ok']} | src_unchanged={rep['source_unchanged']} ==="
        )
        for fn, pr in rep["profiles"].items():
            v0 = rep["verification"][fn]["base_0x180000000"]
            vr = rep["verification"][fn]["reloc_0x300000000"]
            print(
                f"  [{fn:<11}] blk={pr['visited_blocks']}/{pr['total_blocks']} dead={pr['dead_labels']} "
                f"({pr['dead_bytes']} B, {pr['dead_va_range']}) | "
                f"verify@180M: traps={v0['trap_hits']} mis={v0['mismatches']} ({v0['verify_ms']:.1f}ms) | "
                f"verify@300M: traps={vr['trap_hits']} mis={vr['mismatches']} ({vr['verify_ms']:.1f}ms)"
            )
        aud = rep["integrity_audit"]
        print(
            f"  PATCH: blocks={rep['patch']['patched_block_count']} bytes={rep['patch']['bytes_patched']} "
            f"reloc_ovl={rep['patch']['reloc_overlaps']} cs={rep['patch']['new_checksum']} "
            f"clean={aud['clean']} anomalies={len(aud['anomalies'])}"
        )
        neg = rep["negative_live_trap"]
        print(
            f"  NEGATIVE: fn={neg['function']} block={neg['target_block']} ({neg['target_va_range']}) "
            f"trap_hit={neg['trap_hit']} trap_va={neg.get('trap_va')} args={neg.get('counterexample_args')}"
        )
    return 0 if rep["all_checks_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
