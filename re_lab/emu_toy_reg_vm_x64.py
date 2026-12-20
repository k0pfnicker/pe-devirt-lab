#!/usr/bin/env python3
"""Pure Python 3 stdlib x86-64 emulator executing re_lab/toy_reg_vm.dll.

Loads our own unprotected toy_reg_vm.dll via win_pe_emu_harness.py at
relocated base 0x200000000 (24 DIR64, Null-Page unmapped) and executes the
REAL compiled x86-64 reg_vm_exec interpreter loop (without trace_hook) for:
  - reg_vm_pure_mix(0x12345678)
  - reg_vm_bitwise_func(0xF0F0AA55, 0x0FF055AA, 0|1|2)

Instruments the hoisted .rdata jump table at 0x200004060 (36 entries for
opcodes 0x00..0x23) and prints a direct head-to-head comparison against the
Stack-VM x86-64 interpreter metrics from 18_emulating_toy_vm_x64_dll.md.
Zero VMProtect disassembly, zero anti-debug bypasses, zero pip packages.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

from emu_toy_vm_x64 import ToyVmX64Emulator  # noqa: E402
from mini_x64_emu import (  # noqa: E402
    EmulationLimitError,
    REG64_NAMES,
    TraceEvent,
    U64_MASK,
    _reg_name,
)
from win_pe_emu_harness import (  # noqa: E402
    HarnessError,
    LoadedPE64,
    load_pe64_image,
)

# Relocated hoisted jump-table offset inside toy_reg_vm.dll (original base 0x180000000)
REG_JT_RVA = 0x4060
REG_JT_COUNT = 36

# Reference metrics from Wave 7 (18_emulating_toy_vm_x64_dll.md) & Wave 11 (31_register_vm_vs_stack_vm.md)
REG_META = {
    "reg_vm_pure_mix": {"t_sem": 3, "t_reg_vm": 19, "t_stack_vm": 53, "t_x64_stack": 3436},
    "reg_vm_bitwise_func:0": {"t_sem": 2, "t_reg_vm": 7, "t_stack_vm": 40, "t_x64_stack": 2551},
    "reg_vm_bitwise_func:1": {"t_sem": 2, "t_reg_vm": 10, "t_stack_vm": 45, "t_x64_stack": 2856},
    "reg_vm_bitwise_func:2": {"t_sem": 2, "t_reg_vm": 10, "t_stack_vm": 46, "t_x64_stack": 2937},
}

FULL_TRACE_LIMIT_BYTES = 500_000


class ToyRegVmX64Emulator(ToyVmX64Emulator):
    """Adds 0x0B/0x23/0x2B (or/and/sub r, r/m) and tracks hoisted JT 0x200004060."""

    def __init__(self, pe: LoadedPE64) -> None:
        super().__init__(pe)
        self.reg_jt_base = pe.loaded_base + REG_JT_RVA
        self.counting_mem.active_jt_bases = {self.reg_jt_base: REG_JT_COUNT}
        self._reg_jt_hits: Counter[str] = Counter()

    def step(self, step_idx: int, record_trace: bool) -> Optional[TraceEvent]:
        instr_va = self.rip
        self.full_env.current_call_va = instr_va
        buf = self._fetch_window(instr_va)
        regs_before = dict(self.regs) if record_trace else {}
        rflags_before = self.rflags if record_trace else 0

        pos = 0
        p66 = False
        pf2 = False
        pf3 = False
        has_rex = False
        rex_w = rex_r = rex_x = rex_b = 0

        while pos < len(buf):
            b = buf[pos]
            if b == 0x66:
                p66 = True
                pos += 1
            elif b == 0xF2:
                pf2 = True
                pos += 1
            elif b == 0xF3:
                pf3 = True
                pos += 1
            elif b == 0x2E:
                pos += 1
            else:
                break

        if pos < len(buf) and 0x40 <= buf[pos] <= 0x4F:
            rex = buf[pos]
            has_rex = True
            rex_w = (rex >> 3) & 1
            rex_r = (rex >> 2) & 1
            rex_x = (rex >> 1) & 1
            rex_b = rex & 1
            pos += 1

        if pos >= len(buf):
            return super().step(step_idx, record_trace)

        op = buf[pos]
        pos += 1
        op_bits = 64 if rex_w else (16 if p66 else 32)
        text = ""
        note = ""
        next_rip = instr_va

        if op in (0x0B, 0x23, 0x2B) and not (pf2 or pf3):
            mnem = {0x0B: "or", 0x23: "and", 0x2B: "sub"}[op]
            reg, _, src, pos = self._decode_modrm(buf, pos, instr_va, rex_r, rex_x, rex_b, op_bits, has_rex)
            next_rip = instr_va + pos
            src = self._finalize_rip_mem(src, next_rip)
            res = self._exec_alu(mnem, self.get_reg(reg, op_bits, has_rex), self._read_op(src), op_bits)
            self.set_reg(reg, res, op_bits, has_rex)
            text = f"{mnem} {_reg_name(reg, op_bits, has_rex)}, {self._op_text(src)}"
            self._record_op(mnem)

        elif op == 0x63 and not (pf2 or pf3):
            reg, _, src, pos = self._decode_modrm(
                buf, pos, instr_va, rex_r, rex_x, rex_b, op_bits, has_rex, mem_bits=32
            )
            next_rip = instr_va + pos
            src = self._finalize_rip_mem(src, next_rip)
            raw32 = self._read_op(src)
            sext = (raw32 - (1 << 32) if (raw32 & 0x80000000) else raw32) & ((1 << op_bits) - 1)
            self.set_reg(reg, sext, op_bits, has_rex)
            text = f"movsxd {_reg_name(reg, op_bits, has_rex)}, {self._op_text(src)}"
            self._record_op("movsxd")
            if self.counting_mem.jt_reads:
                jt_addr, disp = self.counting_mem.jt_reads.pop()
                if self.reg_jt_base <= jt_addr < self.reg_jt_base + REG_JT_COUNT * 4:
                    idx = (jt_addr - self.reg_jt_base) // 4
                    target = (self.reg_jt_base + disp) & U64_MASK
                    self._reg_jt_hits[f"{idx}:0x{target:x}"] += 1
                    note = f"reg_jt[{idx}]->0x{target:x}"
        else:
            return super().step(step_idx, record_trace)

        raw_bytes = buf[:pos]
        self.rip = next_rip
        if record_trace:
            return TraceEvent(
                step=step_idx,
                rip=instr_va,
                raw_bytes=raw_bytes,
                text=text,
                regs_before=regs_before,
                rflags_before=rflags_before,
                note=note,
            )
        return None

    def run_reg_vm(
        self,
        func_name: str,
        args: List[int],
        *,
        record_trace: bool = False,
        max_steps: int = 20000,
    ) -> Dict[str, Any]:
        if func_name not in self.pe.exports:
            raise HarnessError(f"Export not found: {func_name}")
        entry_va = self.pe.exports[func_name]

        self.regs = {name: 0 for name in REG64_NAMES}
        self.rflags = 0x202
        self.opcodes_seen = {}
        self.xmm = [0] * 16
        self._reg_jt_hits = Counter()

        saved_init = {
            "rbx": 0x1122334455667788,
            "rbp": 0x2233445566778899,
            "rdi": 0x33445566778899AA,
            "rsi": 0x445566778899AABB,
            "r12": 0x5566778899AABBCC,
            "r13": 0x66778899AABBCCDD,
            "r14": 0x778899AABBCCDDEE,
            "r15": 0x8899AABBCCDDEEFF,
        }
        for k, v in saved_init.items():
            self.regs[k] = v

        rsp_start = self.pe.initial_rsp
        self.regs["rsp"] = rsp_start
        self.pe.mem.write_u64(rsp_start, self.pe.ret_sentinel)
        arg_regs = ("rcx", "rdx", "r8", "r9")
        for idx, val in enumerate(args):
            if idx < 4:
                self.regs[arg_regs[idx]] = val & U64_MASK
            else:
                self.pe.mem.write_u64(rsp_start + 0x28 + (idx - 4) * 8, val & U64_MASK)

        self.counting_mem.reset_counters()
        self.rip = entry_va
        unique_addrs: set[int] = set()
        events: List[TraceEvent] = []
        steps = 0
        while self.rip != self.pe.ret_sentinel:
            if steps >= max_steps:
                raise EmulationLimitError(
                    f"Exceeded {max_steps} steps in {func_name} (last RIP=0x{self.rip:x})"
                )
            unique_addrs.add(self.rip)
            ev = self.step(steps, record_trace=record_trace)
            if ev is not None:
                events.append(ev)
            steps += 1

        callee_ok = all(self.regs[k] == v for k, v in saved_init.items()) and (
            self.regs["rsp"] == rsp_start + 8
        )
        key = func_name if func_name == "reg_vm_pure_mix" else f"{func_name}:{args[2]}"
        ref = REG_META.get(key)
        t_vm = ref["t_reg_vm"] if ref else None
        t_sem = ref["t_sem"] if ref else None
        t_stack_vm = ref["t_stack_vm"] if ref else None
        t_x64_stack = ref["t_x64_stack"] if ref else None
        meta: Dict[str, Any] = {
            "schema": "re_lab.toy_reg_vm_x64_trace.v1",
            "dll": self.pe.path.name,
            "original_base": f"0x{self.pe.original_base:x}",
            "loaded_base": f"0x{self.pe.loaded_base:x}",
            "relocs_applied": self.pe.relocs_applied,
            "null_page_mapped": self.pe.mem.find_region(0, 1) is not None,
            "function": func_name,
            "args_hex": [f"0x{a & U64_MASK:x}" for a in args],
            "entry_va": f"0x{entry_va:x}",
            "exit_va": f"0x{self.rip:x}",
            "rax_hex": f"0x{self.regs['rax']:x}",
            "rax_u32": self.regs["rax"] & 0xFFFFFFFF,
            "callee_saved_ok": callee_ok,
            "t_semantic_ops": t_sem,
            "t_reg_vm_ops": t_vm,
            "t_x64_reg_steps": steps,
            "x64_per_reg_vm_op": round(steps / t_vm, 2) if t_vm else None,
            "x64_reg_per_sem_op": round(steps / t_sem, 2) if t_sem else None,
            "t_stack_vm_ops": t_stack_vm,
            "t_x64_stack_steps": t_x64_stack,
            "speedup_vs_stack_x64": round(t_x64_stack / steps, 2) if t_x64_stack else None,
            "unique_addrs": len(unique_addrs),
            "read_ops": self.counting_mem.read_ops,
            "write_ops": self.counting_mem.write_ops,
            "reg_jt_base": f"0x{self.reg_jt_base:x}",
            "reg_jt_total_hits": sum(self._reg_jt_hits.values()),
            "reg_jt_hits": dict(sorted(self._reg_jt_hits.items())),
        }
        return {
            "meta": meta,
            "events": events,
            "final_regs": dict(self.regs),
            "final_rflags": self.rflags,
        }


def _write_trace(path: Path, run: Dict[str, Any]) -> Tuple[int, bool]:
    path.parent.mkdir(parents=True, exist_ok=True)
    meta = run["meta"]
    events: List[TraceEvent] = run["events"]
    lines = [
        "# re_lab toy_reg_vm.dll REAL x86-64 interpreter trace (hackyboiz r:/i:-compatible)",
        "# META_JSON: " + json.dumps(meta, separators=(",", ":")),
    ]
    for ev in events:
        r_line, i_line = ev.format_pair()
        lines.append(r_line)
        lines.append(i_line)
    final_parts = [f"{n}=0x{run['final_regs'][n]:x}" for n in REG64_NAMES]
    final_parts.append(f"rip={meta['exit_va']}")
    final_parts.append(f"rflags=0x{run['final_rflags']:08x}")
    lines.append("r:" + " ".join(final_parts))
    full_bytes = ("\n".join(lines) + "\n").encode("utf-8")

    if len(full_bytes) <= FULL_TRACE_LIMIT_BYTES:
        path.write_bytes(full_bytes)
        return len(full_bytes), False

    c_meta = {**meta, "compact": True, "full_bytes": len(full_bytes)}
    c_lines = [
        "# re_lab toy_reg_vm.dll COMPACT x86-64 trace (full > 500 KB)",
        "# META_JSON: " + json.dumps(c_meta, separators=(",", ":")),
    ]
    n = len(events)
    keep: set[int] = set(range(min(30, n))) | set(range(max(0, n - 30), n))
    for i, ev in enumerate(events):
        if "reg_jt[" in ev.note or ev.text.startswith("call "):
            keep.add(i)
    prev = -1
    for i in sorted(keep):
        if prev >= 0 and i > prev + 1:
            c_lines.append(f"# ... ({i - prev - 1} steps omitted) ...")
        r_line, i_line = events[i].format_pair()
        c_lines.append(r_line)
        c_lines.append(i_line)
        prev = i
    c_lines.append("r:" + " ".join(final_parts))
    c_bytes = ("\n".join(c_lines) + "\n").encode("utf-8")
    path.write_bytes(c_bytes)
    return len(c_bytes), True


SUITE = [
    ("toy_reg_vm_x64_pure_mix.trace", "reg_vm_pure_mix", [0x12345678]),
    ("toy_reg_vm_x64_bitwise_f0.trace", "reg_vm_bitwise_func", [0xF0F0AA55, 0x0FF055AA, 0]),
    ("toy_reg_vm_x64_bitwise_f1.trace", "reg_vm_bitwise_func", [0xF0F0AA55, 0x0FF055AA, 1]),
    ("toy_reg_vm_x64_bitwise_f2.trace", "reg_vm_bitwise_func", [0xF0F0AA55, 0x0FF055AA, 2]),
]


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(description="Emulate toy_reg_vm.dll x86-64 interpreter")
    p.add_argument("--dll", type=Path, default=_THIS_DIR / "toy_reg_vm.dll")
    p.add_argument("--base", type=lambda s: int(s, 0), default=0x200000000)
    p.add_argument("--suite", action="store_true")
    p.add_argument("--trace-dir", type=Path, default=_THIS_DIR / "traces")
    p.add_argument("--json", action="store_true")
    args = p.parse_args(argv)

    try:
        pe = load_pe64_image(args.dll, target_base=args.base)
        emu = ToyRegVmX64Emulator(pe)
        if not args.suite:
            raise HarnessError("Specify --suite")
        rows = []
        for fname, fn, fn_args in SUITE:
            run = emu.run_reg_vm(fn, fn_args, record_trace=True)
            wb, compact = _write_trace(args.trace_dir / fname, run)
            rows.append({**run["meta"], "trace_file": fname, "trace_bytes": wb, "trace_compact": compact})
        if args.json:
            print(json.dumps({"dll": args.dll.name, "base": f"0x{args.base:x}", "results": rows}, indent=2))
        else:
            print(f"=== toy_reg_vm.dll REAL x86-64 Emulation (base=0x{args.base:x}, {pe.relocs_applied} DIR64) ===")
            for r in rows:
                print(
                    f"{r['function']:20s} args={r['args_hex']} -> RAX={r['rax_hex']} | "
                    f"T={r['t_semantic_ops']} -> T'_reg={r['t_reg_vm_ops']} -> T'_x64={r['t_x64_reg_steps']} "
                    f"({r['x64_per_reg_vm_op']} x64/op, vs stack {r['t_x64_stack_steps']} = {r['speedup_vs_stack_x64']}x faster!) | "
                    f"jt_hits={r['reg_jt_total_hits']} uniq={r['unique_addrs']} callee={'OK' if r['callee_saved_ok'] else 'BAD'}"
                )
                print(f"   -> {r['trace_file']} ({r['trace_bytes']} B, compact={r['trace_compact']})")
        return 0
    except HarnessError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
