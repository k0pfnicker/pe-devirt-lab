#!/usr/bin/env python3
"""Pure Python 3 stdlib x86-64 emulator executing re_lab/toy_stack_vm.dll.

Loads our own unprotected toy_stack_vm.dll via win_pe_emu_harness.py at
relocated base 0x200000000 (24 DIR64, Null-Page unmapped) and executes the
REAL compiled x86-64 vm_exec interpreter loop for:
  - vm_pure_mix(0x12345678)
  - vm_bitwise_func(0xF0F0AA55, 0x0FF055AA, 0|1|2)

Tracks the 3-stage expansion T -> T'_vm -> T'_x64, both relocated jump tables
(0x200004194 ALU 8-entry, 0x2000041b4 main 36-entry), and vbraddr hits at
0x200001ca3 (cmovne esi, eax). Reuses existing Wave-2..6 modules read-only!
Zero VMProtect disassembly, zero anti-debug bypasses, zero pip packages.
"""

from __future__ import annotations

import argparse
import json
import struct
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

from emu_all_10_win32 import All10Win32Emulator, FullLoggingWin32MockEnv  # noqa: E402
from emu_obf_trace import CountingMemoryProxy  # noqa: E402
from mini_x64_emu import (  # noqa: E402
    EmulationLimitError,
    REG64_NAMES,
    TraceEvent,
    U64_MASK,
    UnsupportedInstructionError,
    _reg_name,
    _sign_ext,
)
from win_pe_emu_harness import (  # noqa: E402
    HarnessError,
    LoadedPE64,
    load_pe64_image,
)

# Relocated offsets inside toy_stack_vm.dll (original ImageBase = 0x180000000)
ALU_JT_RVA = 0x4194
ALU_JT_COUNT = 8
MAIN_JT_RVA = 0x41B4
MAIN_JT_COUNT = 36
VBRADDR_RVA = 0x1CA3  # cmovne esi, eax inside vm_exec OP_JZ handler

# T (semantic minimum ops) and T'_vm (measured from re_lab/traces/*.trace)
VM_META = {
    "vm_pure_mix": {"t_sem": 3, "t_vm": 53},
    "vm_bitwise_func:0": {"t_sem": 2, "t_vm": 40},
    "vm_bitwise_func:1": {"t_sem": 2, "t_vm": 45},
    "vm_bitwise_func:2": {"t_sem": 2, "t_vm": 46},
}

FULL_TRACE_LIMIT_BYTES = 500_000


class ToyVmX64Emulator(All10Win32Emulator):
    """Adds 0x03, 0x3B, 0x63, 0x98, 0xA8, 66/F3 0F 6F needed by toy_stack_vm.dll."""

    def __init__(self, pe: LoadedPE64) -> None:
        env = FullLoggingWin32MockEnv()
        super().__init__(pe, env)
        self.counting_mem = CountingMemoryProxy(pe.mem)
        self.mem = self.counting_mem  # type: ignore[assignment]
        self.alu_jt_base = pe.loaded_base + ALU_JT_RVA
        self.main_jt_base = pe.loaded_base + MAIN_JT_RVA
        self.vbraddr_va = pe.loaded_base + VBRADDR_RVA
        self.counting_mem.active_jt_bases = {
            self.alu_jt_base: ALU_JT_COUNT,
            self.main_jt_base: MAIN_JT_COUNT,
        }
        self._jt_hits: Dict[str, Counter[str]] = {"alu_jt": Counter(), "main_jt": Counter()}
        self._pending_jt: Optional[Tuple[str, int, int, int]] = None  # (name, idx, disp, target)
        self._vbr_events: List[Dict[str, Any]] = []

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

        if op in (0x03, 0x3B) and not (pf2 or pf3):
            mnem = "add" if op == 0x03 else "cmp"
            reg, _, src, pos = self._decode_modrm(buf, pos, instr_va, rex_r, rex_x, rex_b, op_bits, has_rex)
            next_rip = instr_va + pos
            src = self._finalize_rip_mem(src, next_rip)
            res = self._exec_alu(mnem, self.get_reg(reg, op_bits, has_rex), self._read_op(src), op_bits)
            if mnem != "cmp":
                self.set_reg(reg, res, op_bits, has_rex)
            text = f"{mnem} {_reg_name(reg, op_bits, has_rex)}, {self._op_text(src)}"
            self._record_op(mnem)

        elif op == 0x63 and not (pf2 or pf3):
            reg, _, src, pos = self._decode_modrm(
                buf, pos, instr_va, rex_r, rex_x, rex_b, op_bits, has_rex, mem_bits=32
            )
            next_rip = instr_va + pos
            src = self._finalize_rip_mem(src, next_rip)
            sext = _sign_ext(self._read_op(src), 32) & ((1 << op_bits) - 1)
            self.set_reg(reg, sext, op_bits, has_rex)
            text = f"movsxd {_reg_name(reg, op_bits, has_rex)}, {self._op_text(src)}"
            self._record_op("movsxd")
            if self.counting_mem.jt_reads:
                jt_addr, disp = self.counting_mem.jt_reads.pop()
                if self.alu_jt_base <= jt_addr < self.alu_jt_base + ALU_JT_COUNT * 4:
                    idx = (jt_addr - self.alu_jt_base) // 4
                    target = (self.alu_jt_base + disp) & U64_MASK
                    self._pending_jt = ("alu_jt", idx, disp, target)
                    self._jt_hits["alu_jt"][f"{idx}:0x{target:x}"] += 1
                    note = f"alu_jt[{idx}]->0x{target:x}"
                elif self.main_jt_base <= jt_addr < self.main_jt_base + MAIN_JT_COUNT * 4:
                    idx = (jt_addr - self.main_jt_base) // 4
                    target = (self.main_jt_base + disp) & U64_MASK
                    self._pending_jt = ("main_jt", idx, disp, target)
                    self._jt_hits["main_jt"][f"{idx}:0x{target:x}"] += 1
                    note = f"main_jt[{idx}]->0x{target:x}"

        elif op == 0x98 and not (pf2 or pf3):
            if rex_w:
                self.set_reg(0, _sign_ext(self.get_reg(0, 32), 32) & U64_MASK, 64)
                text = "cdqe"
            elif p66:
                self.set_reg(0, _sign_ext(self.get_reg(0, 8, False), 8) & 0xFFFF, 16)
                text = "cbw"
            else:
                self.set_reg(0, _sign_ext(self.get_reg(0, 16), 16) & 0xFFFFFFFF, 32)
                text = "cwde"
            next_rip = instr_va + pos
            self._record_op(text)

        elif op == 0xA8 and not (pf2 or pf3):
            if pos + 1 > len(buf):
                raise UnsupportedInstructionError(f"Truncated test al, imm8 at 0x{instr_va:x}")
            imm = buf[pos]
            pos += 1
            self._exec_alu("and", self.get_reg(0, 8, False), imm, 8)
            next_rip = instr_va + pos
            text = f"test al, 0x{imm:x}"
            self._record_op("test")

        elif op == 0x0F and pos < len(buf) and buf[pos] == 0x6F and (p66 or pf3):
            pos += 1
            mnem = "movdqu" if pf3 else "movdqa"
            reg, mod, src, pos = self._decode_modrm(buf, pos, instr_va, rex_r, rex_x, rex_b, 64, True)
            next_rip = instr_va + pos
            if mod == 3:
                self.xmm[reg] = self.xmm[src.idx]  # type: ignore[union-attr]
                text = f"{mnem} xmm{reg}, xmm{src.idx}"  # type: ignore[union-attr]
            else:
                src = self._finalize_rip_mem(src, next_rip)
                val = int.from_bytes(self.mem.read(src.addr, 16), "little")  # type: ignore[union-attr]
                self.xmm[reg] = val
                text = f"{mnem} xmm{reg}, xmmword ptr {src.text}"
            self._record_op(mnem)

        else:
            ev = super().step(step_idx, record_trace)
            if instr_va == self.vbraddr_va:
                taken = (self.regs["rsi"] & 0xFFFFFFFF) == (self.regs["rax"] & 0xFFFFFFFF)
                # Note: ev.regs_before has edi (vm zf) and eax (branch target)
                self._vbr_events.append({
                    "step": step_idx,
                    "va": f"0x{instr_va:x}",
                    "taken": taken,
                    "target_vip": self.regs["rax"] & 0xFFFFFFFF,
                })
                if ev is not None:
                    ev.note = (ev.note + " " if ev.note else "") + f"vbraddr=0x{instr_va:x} vip_target=0x{self.regs['rax'] & 0xFFFFFFFF:x}"
            return ev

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

    def run_vm(
        self,
        func_name: str,
        args: List[int],
        *,
        record_trace: bool = False,
        max_steps: int = 50000,
    ) -> Dict[str, Any]:
        if func_name not in self.pe.exports:
            raise HarnessError(f"Export not found: {func_name}")
        entry_va = self.pe.exports[func_name]

        self.regs = {name: 0 for name in REG64_NAMES}
        self.rflags = 0x202
        self.opcodes_seen = {}
        self.xmm = [0] * 16
        self._jt_hits = {"alu_jt": Counter(), "main_jt": Counter()}
        self._pending_jt = None
        self._vbr_events = []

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
        key = func_name if func_name == "vm_pure_mix" else f"{func_name}:{args[2]}"
        vm_info = VM_META.get(key, {"t_sem": None, "t_vm": None})
        t_vm = vm_info["t_vm"]
        t_sem = vm_info["t_sem"]
        meta: Dict[str, Any] = {
            "schema": "re_lab.toy_vm_x64_trace.v1",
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
            "t_vm_ops": t_vm,
            "t_x64_steps": steps,
            "x64_per_vm_op": round(steps / t_vm, 2) if t_vm else None,
            "x64_per_sem_op": round(steps / t_sem, 2) if t_sem else None,
            "unique_addrs": len(unique_addrs),
            "read_ops": self.counting_mem.read_ops,
            "write_ops": self.counting_mem.write_ops,
            "alu_jt_base": f"0x{self.alu_jt_base:x}",
            "alu_jt_total_hits": sum(self._jt_hits["alu_jt"].values()),
            "alu_jt_hits": dict(sorted(self._jt_hits["alu_jt"].items())),
            "main_jt_base": f"0x{self.main_jt_base:x}",
            "main_jt_total_hits": sum(self._jt_hits["main_jt"].values()),
            "main_jt_hits": dict(sorted(self._jt_hits["main_jt"].items())),
            "vbraddr_va": f"0x{self.vbraddr_va:x}",
            "vbraddr_events": list(self._vbr_events),
        }
        return {
            "meta": meta,
            "events": events,
            "final_regs": dict(self.regs),
            "final_rflags": self.rflags,
        }


def _write_trace(path: Path, run: Dict[str, Any], force_compact: bool = False) -> Tuple[int, bool]:
    path.parent.mkdir(parents=True, exist_ok=True)
    meta = run["meta"]
    events: List[TraceEvent] = run["events"]
    lines = [
        "# re_lab toy_stack_vm.dll REAL x86-64 interpreter trace (hackyboiz r:/i:-compatible)",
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

    if not force_compact and len(full_bytes) <= FULL_TRACE_LIMIT_BYTES:
        path.write_bytes(full_bytes)
        return len(full_bytes), False

    # Compact trace keeping head(30), tail(30), and all JT / vbraddr / call events
    c_meta = {**meta, "compact": True, "full_bytes": len(full_bytes)}
    c_lines = [
        "# re_lab toy_stack_vm.dll COMPACT x86-64 trace (full > 500 KB)",
        "# META_JSON: " + json.dumps(c_meta, separators=(",", ":")),
    ]
    n = len(events)
    keep: set[int] = set(range(min(30, n))) | set(range(max(0, n - 30), n))
    for i, ev in enumerate(events):
        if any(tag in ev.note for tag in ("alu_jt[", "main_jt[", "vbraddr=")) or ev.text.startswith("call "):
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
    ("toy_vm_x64_pure_mix.trace", "vm_pure_mix", [0x12345678]),
    ("toy_vm_x64_bitwise_f0.trace", "vm_bitwise_func", [0xF0F0AA55, 0x0FF055AA, 0]),
    ("toy_vm_x64_bitwise_f1.trace", "vm_bitwise_func", [0xF0F0AA55, 0x0FF055AA, 1]),
    ("toy_vm_x64_bitwise_f2.trace", "vm_bitwise_func", [0xF0F0AA55, 0x0FF055AA, 2]),
]


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(description="Emulate toy_stack_vm.dll x86-64 interpreter")
    p.add_argument("--dll", type=Path, default=_THIS_DIR / "toy_stack_vm.dll")
    p.add_argument("--base", type=lambda s: int(s, 0), default=0x200000000)
    p.add_argument("--suite", action="store_true", help="Run all 4 toy VM cases and emit traces")
    p.add_argument("--trace-dir", type=Path, default=_THIS_DIR / "traces")
    p.add_argument("--json", action="store_true")
    args = p.parse_args(argv)

    try:
        pe = load_pe64_image(args.dll, target_base=args.base)
        emu = ToyVmX64Emulator(pe)
        if not args.suite:
            raise HarnessError("Use --suite to execute the 4 toy_stack_vm.dll interpreter runs")
        rows = []
        for fname, fn, fn_args in SUITE:
            run = emu.run_vm(fn, fn_args, record_trace=True)
            wb, compact = _write_trace(args.trace_dir / fname, run)
            row = {**run["meta"], "trace_file": fname, "trace_bytes": wb, "trace_compact": compact}
            rows.append(row)
        if args.json:
            print(json.dumps({"dll": args.dll.name, "base": f"0x{args.base:x}", "results": rows}, indent=2))
        else:
            print(f"=== toy_stack_vm.dll REAL x86-64 Emulation (base=0x{args.base:x}, {pe.relocs_applied} DIR64) ===")
            for r in rows:
                tag = f" [compact, full={r['trace_bytes']}<-?]" if r["trace_compact"] else ""
                print(
                    f"{r['function']:16s} args={r['args_hex']} -> RAX={r['rax_hex']} | "
                    f"T={r['t_semantic_ops']} -> T'_vm={r['t_vm_ops']} -> T'_x64={r['t_x64_steps']} "
                    f"({r['x64_per_vm_op']} x64/vm, {r['x64_per_sem_op']}x total) | "
                    f"uniq={r['unique_addrs']} main_jt={r['main_jt_total_hits']} alu_jt={r['alu_jt_total_hits']} "
                    f"vbr={len(r['vbraddr_events'])} callee={'OK' if r['callee_saved_ok'] else 'BAD'}"
                )
                print(f"   -> {r['trace_file']} ({r['trace_bytes']} B, compact={r['trace_compact']})")
        return 0
    except HarnessError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
