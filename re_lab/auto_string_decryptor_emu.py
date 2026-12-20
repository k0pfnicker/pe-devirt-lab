#!/usr/bin/env python3
"""Automatic Unicorn-2 write-hook string harvester & ASCII/entropy filter (Wave 28).

Emulates all exports of `re_lab/toy_str_enc_demo.dll` at relocated base
`0x200000000` (`DIR64` relocations applied, Null-Page unmapped, strict `R/W/X`,
full 8-register callee-saved checks) with **ZERO hardcoded keys or expected
strings**:
  - Hooks `UC_HOOK_MEM_WRITE` over BOTH the active stack region and the caller
    output buffer (`heap`) to record every byte written during execution.
  - Segments contiguous written address runs into null-terminated C-string
    candidates and filters them via a printable-ASCII + Shannon-entropy
    heuristic (`classify_string_candidate`).
  - Scans the raw on-disk bytes of `toy_str_enc_demo.dll` for every harvested
    plaintext string to prove `0/5` plaintext presence on disk.
  - Includes negative probes: `str_table_decode(99, ...)` returning `0` with
    zero harvested strings, and a synthetic high-entropy random buffer rejected
    with `is_string=False`.

Zero VMProtect disassembly, zero anti-debug/evasion tricks, zero pip installs.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import random
import string
import struct
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

_THIS_DIR = Path(__file__).resolve().parent
_ROOT_DIR = _THIS_DIR.parent
_VENV_PY = _ROOT_DIR / ".venv" / "bin" / "python"
DEFAULT_DLL = _THIS_DIR / "toy_str_enc_demo.dll"
_ALLOWED_ID_BYTES = frozenset((string.ascii_letters + string.digits + "_-. /:=").encode("ascii"))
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
    """Computes Shannon entropy in bits/byte rounded to 4 decimal places."""
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return round(-sum((c / n) * math.log2(c / n) for c in counts.values()), 4) + 0.0


def classify_string_candidate(raw: bytes, *, min_len: int = 6) -> Dict[str, Any]:
    """Evaluates whether `raw` looks like a genuine printable ASCII config string."""
    if len(raw) < min_len:
        return {
            "is_string": False,
            "length": len(raw),
            "entropy": shannon_entropy(raw),
            "printable_ratio": 0.0,
            "reason": "too_short",
        }
    printable = sum(1 for b in raw if 0x20 <= b <= 0x7E)
    ratio = printable / len(raw)
    ent = shannon_entropy(raw)
    if ratio < 1.0:
        return {
            "is_string": False,
            "length": len(raw),
            "entropy": ent,
            "printable_ratio": round(ratio, 4),
            "reason": "non_printable_bytes",
        }
    alnum_or_sep = sum(1 for b in raw if b in _ALLOWED_ID_BYTES)
    if (alnum_or_sep / len(raw)) < 0.8:
        return {
            "is_string": False,
            "length": len(raw),
            "entropy": ent,
            "printable_ratio": round(ratio, 4),
            "reason": "low_identifier_ratio",
        }
    if ent < 1.5 or ent > 5.5:
        return {
            "is_string": False,
            "length": len(raw),
            "entropy": ent,
            "printable_ratio": round(ratio, 4),
            "reason": "entropy_out_of_range",
        }
    return {
        "is_string": True,
        "text": raw.decode("ascii"),
        "length": len(raw),
        "entropy": ent,
        "printable_ratio": round(ratio, 4),
        "reason": "accepted",
    }


def extract_null_terminated_runs(
    shadow: Dict[int, int],
    region_name: str,
    write_counts: Dict[int, int],
) -> List[Dict[str, Any]]:
    """Segments contiguous shadowed writes into null-terminated string candidates."""
    if not shadow:
        return []
    addrs = sorted(shadow)
    segments: List[List[int]] = []
    cur = [addrs[0]]
    for a in addrs[1:]:
        if a == cur[-1] + 1:
            cur.append(a)
        else:
            segments.append(cur)
            cur = [a]
    segments.append(cur)

    harvested: List[Dict[str, Any]] = []
    for seg in segments:
        buf = bytearray()
        seg_start = seg[0]
        seg_writes = 0
        for a in seg:
            b = shadow[a]
            if b == 0:
                if buf:
                    verdict = classify_string_candidate(bytes(buf))
                    if verdict["is_string"]:
                        harvested.append({
                            "text": verdict["text"],
                            "region": region_name,
                            "address": f"0x{seg_start:x}",
                            "length": verdict["length"],
                            "entropy": verdict["entropy"],
                            "write_count": seg_writes + write_counts.get(a, 0),
                            "null_terminated": True,
                        })
                buf.clear()
                seg_start = a + 1
                seg_writes = 0
            else:
                if not buf:
                    seg_start = a
                buf.append(b)
                seg_writes += write_counts.get(a, 0)
        if buf:
            verdict = classify_string_candidate(bytes(buf))
            if verdict["is_string"]:
                harvested.append({
                    "text": verdict["text"],
                    "region": region_name,
                    "address": f"0x{seg_start:x}",
                    "length": verdict["length"],
                    "entropy": verdict["entropy"],
                    "write_count": seg_writes,
                    "null_terminated": False,
                })
    return harvested


class UnicornStringHarvester:
    """Executes PE64 string-decoding exports while harvesting live memory writes."""

    def __init__(self, dll_path: Path = DEFAULT_DLL, base: int = 0x200000000) -> None:
        """Maps `dll_path` at `base` and hooks `UC_HOOK_MEM_WRITE` on stack + heap."""
        if str(_THIS_DIR) not in sys.path:
            sys.path.insert(0, str(_THIS_DIR))
        from unicorn import (
            UC_ARCH_X86,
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
        self._out_base = self.pe.heap_base
        self._out_cap = 128
        self._stack_lo = self.pe.stack_base
        self._stack_hi = self.pe.stack_base + self.pe.stack_size
        self._active = False
        self._shadow_stack: Dict[int, int] = {}
        self._shadow_out: Dict[int, int] = {}
        self._wcnt_stack: Dict[int, int] = {}
        self._wcnt_out: Dict[int, int] = {}

        self.mu.hook_add(
            UC_HOOK_MEM_WRITE,
            self._on_write_stack,
            begin=self._stack_lo,
            end=self._stack_hi - 1,
        )
        self.mu.hook_add(
            UC_HOOK_MEM_WRITE,
            self._on_write_out,
            begin=self._out_base,
            end=self._out_base + self._out_cap - 1,
        )

    def _on_write_stack(self, _uc: Any, _access: int, addr: int, size: int, value: int, _ud: Any) -> None:
        """Records every byte written inside the active call's stack frame."""
        if not self._active or size <= 0:
            return
        raw = (value & ((1 << (size * 8)) - 1)).to_bytes(size, "little")
        for i, b in enumerate(raw):
            self._shadow_stack[addr + i] = b
            self._wcnt_stack[addr + i] = self._wcnt_stack.get(addr + i, 0) + 1

    def _on_write_out(self, _uc: Any, _access: int, addr: int, size: int, value: int, _ud: Any) -> None:
        """Records every byte written inside the caller output buffer."""
        if not self._active or size <= 0:
            return
        raw = (value & ((1 << (size * 8)) - 1)).to_bytes(size, "little")
        for i, b in enumerate(raw):
            self._shadow_out[addr + i] = b
            self._wcnt_out[addr + i] = self._wcnt_out.get(addr + i, 0) + 1

    def invoke_and_harvest(self, fn_name: str, extra_args: Sequence[int] = ()) -> Dict[str, Any]:
        """Invokes `fn_name` with an output buffer and returns all harvested strings."""
        self._shadow_stack.clear()
        self._shadow_out.clear()
        self._wcnt_stack.clear()
        self._wcnt_out.clear()
        self.mu.mem_write(self._out_base, b"\x00" * self._out_cap)

        entry_va = self.pe.exports[fn_name]
        args = (*extra_args, self._out_base, self._out_cap)
        for rname in ("rax", "rcx", "rdx", "r8"):
            self.mu.reg_write(self._regs[rname], 0)
        for rid, val in self._saved_init:
            self.mu.reg_write(rid, val)
        for rname, val in zip(("rcx", "rdx", "r8"), args):
            self.mu.reg_write(self._regs[rname], val & U64_MASK)
        rsp_start = self.pe.initial_rsp
        self.mu.mem_write(rsp_start, self._ret_bytes)
        self.mu.reg_write(self._regs["rsp"], rsp_start)

        self._active = True
        try:
            self.mu.emu_start(entry_va, self.pe.ret_sentinel)
        finally:
            self._active = False

        ret_val = self.mu.reg_read(self._regs["rax"]) & U32_MASK
        callee_ok = all(self.mu.reg_read(rid) == val for rid, val in self._saved_init) and (
            self.mu.reg_read(self._regs["rsp"]) == rsp_start + 8
        )
        stack_hits = extract_null_terminated_runs(self._shadow_stack, "stack", self._wcnt_stack)
        out_hits = extract_null_terminated_runs(self._shadow_out, "out_buffer", self._wcnt_out)
        return {
            "export": fn_name,
            "extra_args": list(extra_args),
            "ret_len": ret_val,
            "callee_saved_ok": callee_ok,
            "stack_write_bytes": len(self._shadow_stack),
            "out_write_bytes": len(self._shadow_out),
            "harvested": [*stack_hits, *out_hits],
        }


def run_harvest_demo(dll_path: Path = DEFAULT_DLL, base: int = 0x200000000) -> Dict[str, Any]:
    """Runs blind Unicorn-2 string harvesting across all 4 idioms + negative probes."""
    t0 = time.perf_counter()
    harvester = UnicornStringHarvester(dll_path, base=base)
    probe_plan: Sequence[Tuple[str, Tuple[int, ...]]] = (
        ("str_stack_build", ()),
        ("str_xor_single", ()),
        ("str_xor_rolling", ()),
        ("str_table_decode", (0,)),
        ("str_table_decode", (1,)),
        ("str_table_decode", (99,)),
    )
    calls = [harvester.invoke_and_harvest(fn, extra) for fn, extra in probe_plan]

    raw_dll = dll_path.read_bytes()
    unique_by_text: Dict[str, Dict[str, Any]] = {}
    for call in calls:
        for item in call["harvested"]:
            txt = item["text"]
            entry = unique_by_text.setdefault(
                txt,
                {
                    "text": txt,
                    "length": item["length"],
                    "entropy": item["entropy"],
                    "regions": [],
                    "sources": [],
                    "on_disk_present": txt.encode("ascii") in raw_dll,
                },
            )
            if item["region"] not in entry["regions"]:
                entry["regions"].append(item["region"])
            src = f"{call['export']}({','.join(map(str, call['extra_args']))})"
            if src not in entry["sources"]:
                entry["sources"].append(src)

    # Negative probe: synthetic high-entropy random buffer must be rejected
    rng = random.Random(2028)
    rand_buf = bytes(rng.getrandbits(8) for _ in range(32))
    rand_verdict = classify_string_candidate(rand_buf)
    neg_call = calls[-1]
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    recovered_list = list(unique_by_text.values())
    on_disk_hits = sum(1 for item in recovered_list if item["on_disk_present"])
    all_callee_ok = all(c["callee_saved_ok"] for c in calls)
    ok = (
        len(recovered_list) == 5
        and on_disk_hits == 0
        and all_callee_ok
        and neg_call["ret_len"] == 0
        and len(neg_call["harvested"]) == 0
        and not rand_verdict["is_string"]
    )
    return {
        "schema": "re_lab.auto_string_decryptor_emu.v1",
        "dll": dll_path.name,
        "loaded_base": f"0x{base:x}",
        "relocs_applied": harvester.pe.relocs_applied,
        "null_page_mapped": harvester.pe.mem.find_region(0, 1) is not None,
        "callee_saved_ok": all_callee_ok,
        "wall_ms": round(elapsed_ms, 2),
        "unique_recovered_count": len(recovered_list),
        "on_disk_plaintext_hits": on_disk_hits,
        "recovered_strings": recovered_list,
        "calls": calls,
        "negative_probes": {
            "unknown_table_id_99_ret": neg_call["ret_len"],
            "unknown_table_id_99_harvested": len(neg_call["harvested"]),
            "random_buffer_entropy": rand_verdict["entropy"],
            "random_buffer_is_string": rand_verdict["is_string"],
            "random_buffer_reason": rand_verdict["reason"],
        },
        "all_checks_ok": ok,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI entry point supporting `--dll`, `--base`, `--json`, and `--no-venv`."""
    if "--no-venv" not in (argv if argv is not None else sys.argv[1:]):
        reexec_rc = _ensure_venv(argv)
        if reexec_rc is not None:
            return reexec_rc

    p = argparse.ArgumentParser(description="Blind Unicorn-2 write-hook string harvester")
    p.add_argument("--dll", type=Path, default=DEFAULT_DLL)
    p.add_argument("--base", type=lambda s: int(s, 0), default=0x200000000)
    p.add_argument("--no-venv", action="store_true", help="Do not re-exec via project .venv")
    p.add_argument("--json", action="store_true", help="Emit JSON report")
    args = p.parse_args(argv)

    rep = run_harvest_demo(args.dll, base=args.base)
    if args.json:
        print(json.dumps(rep, indent=2))
    else:
        print(
            f"=== Blind Unicorn-2 String Harvester ({rep['dll']}) | recovered={rep['unique_recovered_count']} "
            f"| on_disk_hits={rep['on_disk_plaintext_hits']} | callee={rep['callee_saved_ok']} "
            f"| ok={rep['all_checks_ok']} | {rep['wall_ms']:.2f}ms ==="
        )
        for item in rep["recovered_strings"]:
            print(
                f"  {item['text']!r:<20} len={item['length']:2d} H={item['entropy']:.4f} "
                f"disk={item['on_disk_present']} regions={item['regions']} src={item['sources']}"
            )
        neg = rep["negative_probes"]
        print(
            f"  NEGATIVES: id99_ret={neg['unknown_table_id_99_ret']} id99_hits={neg['unknown_table_id_99_harvested']} "
            f"rand_is_string={neg['random_buffer_is_string']} ({neg['random_buffer_reason']}, H={neg['random_buffer_entropy']:.4f})"
        )
    return 0 if rep["all_checks_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
