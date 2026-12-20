#!/usr/bin/env python3
"""Unicorn-2 dynamic write-epoch & wipe tracer for 2-stage rolling-key data demo.

Emulates `re_lab/toy_multistage_demo.dll` at relocated base `0x200000000`
(`DIR64` relocations applied, Null-Page unmapped, full callee-saved checks)
with `UC_HOOK_MEM_WRITE` and `UC_HOOK_MEM_READ` tracking live `WRITE -> READ ->
ZERO_WIPE` epochs across `.bss` WITHOUT any hardcoded buffer RVAs.

Automatically captures peak-plaintext snapshots of:
  - Stage 1 (ephemeral `.bss` buffer captured BEFORE the explicit `0x00` wipe),
  - Stage 2 (persistent `.bss` buffer decrypted using the seed read from Stage 1),
records exact Shannon entropy curves (`packed -> peak_plaintext -> wiped`),
write offset ranges, and SHA-256 / FNV-1a parity against the pure-Python LCG
reference. Demonstrates via a full post-mortem RAM scan at function exit that
`stage1_wiped_at_exit=True` (`0` plaintext hits) while the epoch dumper achieves
`stage1_recovered=True`.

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
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

_THIS_DIR = Path(__file__).resolve().parent
_ROOT_DIR = _THIS_DIR.parent
_VENV_PY = _ROOT_DIR / ".venv" / "bin" / "python"
DEFAULT_DLL = _THIS_DIR / "toy_multistage_demo.dll"
STAGE1_SEED = 0x13579BDF
U32_MASK = 0xFFFFFFFF
U64_MASK = (1 << 64) - 1


def _ensure_venv(argv: Optional[Sequence[str]] = None) -> Optional[int]:
    """Re-executes via project `.venv/bin/python -B` when Unicorn is absent."""
    if os.environ.get("RE_LAB_NO_VENV_REEXEC") == "1":
        return None
    try:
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


def fnv1a_32(data: bytes) -> int:
    """Computes standard 32-bit FNV-1a checksum over `data`."""
    h = 0x811C9DC5
    for b in data:
        h ^= b
        h = (h * 0x01000193) & U32_MASK
    return h


def sha256_hex(data: bytes) -> str:
    """Returns lowercase hex SHA-256 digest of `data`."""
    return hashlib.sha256(data).hexdigest()


def lcg_xor_reference(data: bytes, seed: int) -> bytes:
    """Pure-Python rolling LCG XOR stream matching `toy_multistage_demo.c`."""
    st = seed & U32_MASK
    out = bytearray()
    for ch in data:
        st = (st * 1664525 + 1013904223) & U32_MASK
        out.append(ch ^ ((st >> 16) & 0xFF))
    return bytes(out)


@dataclass
class _RegionTracker:
    """Tracks live `WRITE -> READ -> ZERO_WIPE` transitions for one buffer range."""

    base_va: int
    shadow: Dict[int, int] = field(default_factory=dict)
    epochs: List[str] = field(default_factory=list)
    peak_snapshot: Optional[bytes] = None
    peak_range: Optional[Tuple[int, int]] = None
    peak_trigger: Optional[str] = None
    write_events: int = 0
    read_events: int = 0
    zero_wipe_events: int = 0
    _last_mode: Optional[str] = None

    def _emit_epoch(self, mode: str) -> None:
        if self._last_mode != mode:
            self.epochs.append(mode)
            self._last_mode = mode

    def current_bytes(self) -> Tuple[int, int, bytes]:
        """Returns `(lo_va, hi_excl_va, contiguous_bytes)` of shadowed writes."""
        lo = min(self.shadow)
        hi = max(self.shadow) + 1
        return lo, hi, bytes(self.shadow.get(a, 0) for a in range(lo, hi))

    def snapshot_peak(self, trigger: str) -> None:
        """Captures a plaintext peak snapshot once if not already frozen."""
        if self.peak_snapshot is None and self.shadow:
            lo, hi, raw = self.current_bytes()
            self.peak_range = (lo, hi)
            self.peak_snapshot = raw
            self.peak_trigger = trigger


class MultistageEpochTracer:
    """Executes a PE64 DLL in Unicorn 2 while capturing ephemeral write epochs."""

    def __init__(self, dll_path: Path = DEFAULT_DLL, base: int = 0x200000000) -> None:
        """Maps `dll_path` at `base` and initializes dynamic epoch tracking hooks."""
        if str(_THIS_DIR) not in sys.path:
            sys.path.insert(0, str(_THIS_DIR))
        from unicorn import (
            UC_ARCH_X86,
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

        self.dll_path = dll_path
        self.base = base
        self.pe = load_pe64_image(dll_path, target_base=base)
        self.mu = Uc(UC_ARCH_X86, UC_MODE_64)
        for r in self.pe.mem.regions:
            uprot = (
                (UC_PROT_READ if r.perms & PROT_R else 0)
                | (UC_PROT_WRITE if r.perms & PROT_W else 0)
                | (UC_PROT_EXEC if r.perms & PROT_X else 0)
            )
            self.mu.mem_map(r.base, r.size, uprot)
            self.mu.mem_write(r.base, bytes(r.data))

        self._regs = {
            "rax": UC_X86_REG_RAX,
            "rcx": UC_X86_REG_RCX,
            "rdx": UC_X86_REG_RDX,
            "r8": UC_X86_REG_R8,
            "r9": UC_X86_REG_R9,
            "rsp": UC_X86_REG_RSP,
        }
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
        self._regions: List[_RegionTracker] = []
        self._addr_to_region: Dict[int, _RegionTracker] = {}
        self._tracking_active = False
        self._timeline: List[Dict[str, Any]] = []
        self._event_seq = 0
        self._rdata_reads: Set[int] = set()

        img_end = base + self.pe.size_of_image - 1
        self.mu.hook_add(UC_HOOK_MEM_WRITE, self._on_write, begin=base, end=img_end)
        self.mu.hook_add(UC_HOOK_MEM_READ, self._on_read, begin=base, end=img_end)

    def _find_or_create_region(self, addr: int) -> _RegionTracker:
        """Clusters strictly contiguous writes in the active burst without merging adjacent buffers."""
        if addr in self._addr_to_region:
            return self._addr_to_region[addr]
        for reg in self._regions:
            if reg._last_mode == "WRITE" and reg.shadow:
                lo = min(reg.shadow)
                hi = max(reg.shadow)
                if lo - 1 <= addr <= hi + 1:
                    self._addr_to_region[addr] = reg
                    return reg
        reg = _RegionTracker(base_va=addr)
        self._regions.append(reg)
        self._addr_to_region[addr] = reg
        return reg

    def _on_write(self, _uc: Any, _access: int, addr: int, size: int, value: int, _ud: Any) -> None:
        """Records `WRITE` and `ZERO_WIPE` transitions, snapshotting before zeroing."""
        if not self._tracking_active or size <= 0:
            return
        raw = (value & ((1 << (size * 8)) - 1)).to_bytes(size, "little")
        reg = self._find_or_create_region(addr)
        all_zero = all(b == 0 for b in raw)
        overwrites_with_zero = any(
            raw[i] == 0 and reg.shadow.get(addr + i, 0) != 0
            for i in range(size)
        )
        if overwrites_with_zero and reg._last_mode in ("WRITE", "READ"):
            reg.snapshot_peak("PRE_ZERO_WIPE")
            reg.zero_wipe_events += 1
            lo, hi, cur = reg.current_bytes()
            self._event_seq += 1
            self._timeline.append({
                "seq": self._event_seq,
                "epoch": "ZERO_WIPE_START",
                "region_rva": f"0x{lo - self.base:x}..0x{hi - self.base:x}",
                "bytes": len(cur),
                "entropy_before": shannon_entropy(cur),
            })
            reg._emit_epoch("ZERO_WIPE")
        elif all_zero and reg._last_mode == "ZERO_WIPE":
            reg.zero_wipe_events += 1
        else:
            was_empty = not reg.shadow
            reg.write_events += 1
            reg._emit_epoch("WRITE")
            if was_empty:
                self._event_seq += 1
                self._timeline.append({
                    "seq": self._event_seq,
                    "epoch": "WRITE_START",
                    "region_rva": f"0x{addr - self.base:x}",
                })

        for i in range(size):
            reg.shadow[addr + i] = raw[i]
            self._addr_to_region[addr + i] = reg

    def _on_read(self, _uc: Any, _access: int, addr: int, size: int, _val: int, _ud: Any) -> None:
        """Records `READ` epochs on previously written dynamic buffers and snapshots peak."""
        if not self._tracking_active or size <= 0:
            return
        reg = self._addr_to_region.get(addr)
        if reg is not None:
            reg.read_events += 1
            if reg._last_mode == "WRITE":
                reg.snapshot_peak("FIRST_READ_AFTER_WRITE")
                lo, hi, cur = reg.current_bytes()
                self._event_seq += 1
                self._timeline.append({
                    "seq": self._event_seq,
                    "epoch": "READ_PEAK_SNAPSHOT",
                    "region_rva": f"0x{lo - self.base:x}..0x{hi - self.base:x}",
                    "bytes": len(cur),
                    "entropy": shannon_entropy(cur),
                })
            reg._emit_epoch("READ")
        else:
            for i in range(size):
                self._rdata_reads.add(addr + i)

    def _call_export(self, fn_name: str, args: Sequence[int], *, track: bool = False) -> Tuple[int, bool]:
        """Calls a PE64 export via MS x64 ABI and verifies all 8 callee-saved regs."""
        entry_va = self.pe.exports[fn_name]
        for rname in ("rax", "rcx", "rdx", "r8", "r9"):
            self.mu.reg_write(self._regs[rname], 0)
        for rid, val in self._saved_init:
            self.mu.reg_write(rid, val)
        for rname, val in zip(("rcx", "rdx", "r8", "r9"), args):
            self.mu.reg_write(self._regs[rname], val & U64_MASK)
        rsp_start = self.pe.initial_rsp
        self.mu.mem_write(rsp_start, self._ret_bytes)
        self.mu.reg_write(self._regs["rsp"], rsp_start)

        prev = self._tracking_active
        self._tracking_active = track
        try:
            self.mu.emu_start(entry_va, self.pe.ret_sentinel)
        finally:
            self._tracking_active = prev

        callee_ok = all(self.mu.reg_read(rid) == val for rid, val in self._saved_init) and (
            self.mu.reg_read(self._regs["rsp"]) == rsp_start + 8
        )
        return self.mu.reg_read(self._regs["rax"]) & U32_MASK, callee_ok

    def run_trace(self, stage1_seed: int = STAGE1_SEED) -> Dict[str, Any]:
        """Runs `ms_run_demo`, captures peak epochs, and contrasts against post-mortem RAM."""
        t0 = time.perf_counter()
        out_fnv1 = self.pe.heap_base
        out_fnv2 = out_fnv1 + 8
        self.mu.mem_write(out_fnv1, b"\x00" * 16)

        ret_fnv2, ok_run = self._call_export("ms_run_demo", (stage1_seed, out_fnv1, out_fnv2), track=True)
        c_s1_fnv = struct.unpack("<I", self.mu.mem_read(out_fnv1, 4))[0]
        c_s2_fnv = struct.unpack("<I", self.mu.mem_read(out_fnv2, 4))[0]

        # Query exported buffer pointers solely for post-hoc verification (epoch discovery above was dynamic!)
        ptrs_base = out_fnv2 + 16
        self.mu.mem_write(ptrs_base, b"\x00" * 32)
        _sz, ok_ptrs = self._call_export(
            "ms_get_buffer_ptrs",
            (ptrs_base, ptrs_base + 8, ptrs_base + 16, ptrs_base + 24),
            track=False,
        )
        enc1_va, enc2_va, s1_va, s2_va = struct.unpack("<QQQQ", self.mu.mem_read(ptrs_base, 32))
        enc1 = bytes(self.mu.mem_read(enc1_va, 64))
        enc2 = bytes(self.mu.mem_read(enc2_va, 64))
        s1_exit = bytes(self.mu.mem_read(s1_va, 64))
        s2_exit = bytes(self.mu.mem_read(s2_va, 64))

        # Reference decryption in pure Python for strict SHA-256 & FNV-1a parity
        ref_s1 = lcg_xor_reference(enc1, stage1_seed)
        ref_seed2 = struct.unpack_from("<I", ref_s1, 56)[0]
        ref_s2 = lcg_xor_reference(enc2, ref_seed2)

        # Build summaries for every dynamically tracked region (sorted chronologically)
        region_reports: List[Dict[str, Any]] = []
        recovered_stage1: Optional[bytes] = None
        recovered_stage2: Optional[bytes] = None
        for idx, reg in enumerate(self._regions):
            lo, hi, exit_bytes = reg.current_bytes()
            peak = reg.peak_snapshot if reg.peak_snapshot is not None else exit_bytes
            if peak == ref_s1:
                recovered_stage1 = peak
            if peak == ref_s2:
                recovered_stage2 = peak
            region_reports.append({
                "region_id": idx,
                "rva_range": f"0x{lo - self.base:x}..0x{hi - self.base:x}",
                "va_range": f"0x{lo:x}..0x{hi:x}",
                "size_bytes": len(exit_bytes),
                "epochs": reg.epochs,
                "write_events": reg.write_events,
                "read_events": reg.read_events,
                "zero_wipe_events": reg.zero_wipe_events,
                "peak_trigger": reg.peak_trigger or "EXIT_SNAPSHOT",
                "peak_entropy": shannon_entropy(peak),
                "exit_entropy": shannon_entropy(exit_bytes),
                "peak_fnv1a": f"0x{fnv1a_32(peak):08x}",
                "peak_sha256": sha256_hex(peak),
                "exit_is_all_zero": exit_bytes == b"\x00" * len(exit_bytes),
                "ascii_preview": peak.split(b"\x00", 1)[0].decode("ascii", errors="replace"),
            })

        # Naive post-mortem RAM scan across the ENTIRE mapped DLL image + heap + stack
        marker1 = b"RELAB_STAGE1_OK"
        marker2 = b"RELAB_STAGE2_DONE"
        s1_hits_exit = 0
        s2_hits_exit = 0
        for r in self.pe.mem.regions:
            dump = bytes(self.mu.mem_read(r.base, r.size))
            s1_hits_exit += dump.count(marker1)
            s2_hits_exit += dump.count(marker2)

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        stage1_recovered = recovered_stage1 is not None and recovered_stage1 == ref_s1
        stage2_recovered = recovered_stage2 is not None and recovered_stage2 == ref_s2
        stage1_wiped_at_exit = (s1_exit == b"\x00" * 64) and (s1_hits_exit == 0)
        parity_ok = (
            stage1_recovered
            and stage2_recovered
            and c_s1_fnv == fnv1a_32(ref_s1)
            and c_s2_fnv == fnv1a_32(ref_s2) == ret_fnv2
            and s2_exit == ref_s2
            and stage1_wiped_at_exit
            and s2_hits_exit == 1
            and ok_run
            and ok_ptrs
        )
        return {
            "schema": "re_lab.unicorn_multistage_tracer.v1",
            "dll": self.dll_path.name,
            "loaded_base": f"0x{self.base:x}",
            "relocs_applied": self.pe.relocs_applied,
            "null_page_mapped": self.pe.mem.find_region(0, 1) is not None,
            "callee_saved_ok": ok_run and ok_ptrs,
            "wall_ms": round(elapsed_ms, 2),
            "stage1": {
                "seed": f"0x{stage1_seed:08x}",
                "rdata_entropy": shannon_entropy(enc1),
                "rdata_sha256": sha256_hex(enc1),
                "peak_entropy": shannon_entropy(recovered_stage1 or b""),
                "peak_sha256": sha256_hex(recovered_stage1 or b""),
                "ref_sha256": sha256_hex(ref_s1),
                "exit_entropy": shannon_entropy(s1_exit),
                "c_fnv1a": f"0x{c_s1_fnv:08x}",
                "ref_fnv1a": f"0x{fnv1a_32(ref_s1):08x}",
                "extracted_stage2_seed": f"0x{ref_seed2:08x}",
                "recovered_by_epoch_dumper": stage1_recovered,
                "wiped_at_exit": stage1_wiped_at_exit,
                "post_mortem_hits_in_ram": s1_hits_exit,
                "plaintext_preview": (recovered_stage1 or b"").split(b"\x00", 1)[0].decode("ascii", errors="replace"),
            },
            "stage2": {
                "seed": f"0x{ref_seed2:08x}",
                "rdata_entropy": shannon_entropy(enc2),
                "rdata_sha256": sha256_hex(enc2),
                "peak_entropy": shannon_entropy(recovered_stage2 or b""),
                "peak_sha256": sha256_hex(recovered_stage2 or b""),
                "ref_sha256": sha256_hex(ref_s2),
                "exit_entropy": shannon_entropy(s2_exit),
                "c_fnv1a": f"0x{c_s2_fnv:08x}",
                "ret_fnv1a": f"0x{ret_fnv2:08x}",
                "ref_fnv1a": f"0x{fnv1a_32(ref_s2):08x}",
                "recovered_by_epoch_dumper": stage2_recovered,
                "post_mortem_hits_in_ram": s2_hits_exit,
                "plaintext_preview": (recovered_stage2 or b"").split(b"\x00", 1)[0].decode("ascii", errors="replace"),
            },
            "dynamic_regions": region_reports,
            "epoch_timeline": self._timeline,
            "stage1_recovered": stage1_recovered,
            "stage1_wiped_at_exit": stage1_wiped_at_exit,
            "all_checks_ok": parity_ok,
        }


def run_multistage_demo(dll_path: Path = DEFAULT_DLL, base: int = 0x200000000) -> Dict[str, Any]:
    """Convenience wrapper executing the full 2-stage epoch-tracing run."""
    tracer = MultistageEpochTracer(dll_path, base=base)
    return tracer.run_trace()


def main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI entry point supporting `--dll`, `--base`, `--json`, and `--no-venv`."""
    if "--no-venv" not in (argv if argv is not None else sys.argv[1:]):
        reexec_rc = _ensure_venv(argv)
        if reexec_rc is not None:
            return reexec_rc

    p = argparse.ArgumentParser(description="Unicorn-2 2-stage rolling-key write-epoch & wipe dumper")
    p.add_argument("--dll", type=Path, default=DEFAULT_DLL)
    p.add_argument("--base", type=lambda s: int(s, 0), default=0x200000000)
    p.add_argument("--no-venv", action="store_true", help="Do not re-exec via project .venv")
    p.add_argument("--json", action="store_true", help="Emit JSON report")
    args = p.parse_args(argv)

    rep = run_multistage_demo(args.dll, base=args.base)
    if args.json:
        print(json.dumps(rep, indent=2))
    else:
        s1, s2 = rep["stage1"], rep["stage2"]
        print(
            f"=== Unicorn-2 Multistage Epoch Tracer ({rep['dll']}) | ok={rep['all_checks_ok']} "
            f"| base={rep['loaded_base']} relocs={rep['relocs_applied']} callee={rep['callee_saved_ok']} "
            f"| {rep['wall_ms']:.2f}ms ==="
        )
        print(
            f"  [Stage 1] H: {s1['rdata_entropy']:.4f} -> {s1['peak_entropy']:.4f} -> {s1['exit_entropy']:.4f} "
            f"| fnv1a={s1['c_fnv1a']} | epoch_recovered={s1['recovered_by_epoch_dumper']} "
            f"| wiped_at_exit={s1['wiped_at_exit']} (ram_hits={s1['post_mortem_hits_in_ram']})"
        )
        print(
            f"  [Stage 2] H: {s2['rdata_entropy']:.4f} -> {s2['peak_entropy']:.4f} -> {s2['exit_entropy']:.4f} "
            f"| fnv1a={s2['c_fnv1a']} | epoch_recovered={s2['recovered_by_epoch_dumper']} "
            f"| ram_hits={s2['post_mortem_hits_in_ram']}"
        )
        for reg in rep["dynamic_regions"]:
            print(f"  [Region {reg['region_id']}] {reg['rva_range']} ({reg['size_bytes']}B) epochs={' -> '.join(reg['epochs'])} trigger={reg['peak_trigger']}")
    return 0 if rep["all_checks_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
