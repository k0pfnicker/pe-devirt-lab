#!/usr/bin/env python3
"""Pure Python 3 stdlib x86-64 emulator for 2-layer re_lab/toy_nested_vm_demo.dll.

Executes BOTH nested compiled x86-64 VM interpreters live at relocated base
0x200000000 (Null-Page unmapped):
  - Outer VM: 4-register VM (outer_reg_vm_exec, RVAs 0x1661..0x18a3,
    dispatch fetch @ 0x2000017e4)
  - Inner VM: stack VM running MBA identities (inner_stack_vm_exec,
    RVAs 0x1450..0x1661, dispatch fetch @ 0x200001594)

Measures the 4-stage expansion:
  T (clean semantic ops) -> T'_outer (Outer RegVM ops) -> T'_inner (Inner StackVM ops) -> T'_x64
and breaks down native x86-64 steps into outer-loop %, inner-loop %, and wrapper %.

Zero VMProtect disassembly, zero offensive APIs, zero pip packages.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

from emu_toy_reg_vm_x64 import ToyRegVmX64Emulator  # noqa: E402
from mini_x64_emu import (  # noqa: E402
    EmulationLimitError,
    REG64_NAMES,
)
from win_pe_emu_harness import (  # noqa: E402
    HarnessError,
    LoadedPE64,
    load_pe64_image,
)

# Exact RVAs from toy_nested_vm_demo.dll (preferred ImageBase 0x180000000)
INNER_START_RVA = 0x1450
INNER_END_RVA = 0x1661
INNER_DISPATCH_RVA = 0x1594  # movsxd r9, dword ptr [rsi+r9*4]

OUTER_START_RVA = 0x1661
OUTER_END_RVA = 0x18A3
OUTER_DISPATCH_RVA = 0x17E4  # movsxd rax, dword ptr [rdi+rax*4]

OUTER_OPCODE_NAMES = {
    0x01: "O_OP_LOAD_ARG",
    0x02: "O_OP_CALL_INNER",
    0x03: "O_OP_ROTL32",
    0x04: "O_OP_ADD",
    0x05: "O_OP_CMP_EQ",
    0x06: "O_OP_JNZ",
    0x07: "O_OP_RET",
}

INNER_OPCODE_NAMES = {
    0x01: "S_PUSH",
    0x02: "S_LOAD",
    0x10: "S_AND",
    0x11: "S_OR",
    0x12: "S_NOT",
    0x13: "S_SUB",
    0x14: "S_XOR",
    0x23: "S_RET",
}

# Reference 1-layer baselines from Wave 7 (18_*) & Wave 12 (33_*)
SINGLE_LAYER_REF = {
    "nested_vm_mix": {
        "clean_ops": 3,
        "stack_1l_vm_ops": 53,
        "stack_1l_x64_steps": 3436,
        "reg_1l_vm_ops": 19,
        "reg_1l_x64_steps": 758,
    },
    "nested_vm_bitwise:0": {
        "clean_ops": 2,
        "stack_1l_vm_ops": 40,
        "stack_1l_x64_steps": 2551,
        "reg_1l_vm_ops": 7,
        "reg_1l_x64_steps": 326,
    },
    "nested_vm_bitwise:1": {
        "clean_ops": 2,
        "stack_1l_vm_ops": 45,
        "stack_1l_x64_steps": 2856,
        "reg_1l_vm_ops": 10,
        "reg_1l_x64_steps": 431,
    },
    "nested_vm_bitwise:2": {
        "clean_ops": 2,
        "stack_1l_vm_ops": 46,
        "stack_1l_x64_steps": 2937,
        "reg_1l_vm_ops": 10,
        "reg_1l_x64_steps": 437,
    },
}

DEFAULT_CASES: List[Dict[str, Any]] = [
    {"label": "nested_vm_mix", "fn": "nested_vm_mix", "args": [0x12345678], "expected": 0x971DD791},
    {"label": "nested_vm_bitwise:0", "fn": "nested_vm_bitwise", "args": [0xF0F0AA55, 0x0FF055AA, 0], "expected": 0x00F00000},
    {"label": "nested_vm_bitwise:1", "fn": "nested_vm_bitwise", "args": [0xF0F0AA55, 0x0FF055AA, 1], "expected": 0xFFF0FFFF},
    {"label": "nested_vm_bitwise:2", "fn": "nested_vm_bitwise", "args": [0xF0F0AA55, 0x0FF055AA, 2], "expected": 0xFF00FFFF},
]


def _rotl32(x: int, r: int) -> int:
    r &= 31
    x &= 0xFFFFFFFF
    return ((x << r) | (x >> (32 - r))) & 0xFFFFFFFF if r else x


def ref_nested_mix(x: int) -> int:
    return (_rotl32((x ^ 0xA3C59AC3) & 0xFFFFFFFF, 7) + 0x9E3779B9) & 0xFFFFFFFF


def ref_nested_bitwise(a: int, b: int, flag: int) -> int:
    a &= 0xFFFFFFFF
    b &= 0xFFFFFFFF
    if flag == 0:
        return a & b
    if flag == 1:
        return a | b
    return a ^ b


class NestedVmX64Emulator(ToyRegVmX64Emulator):
    """Emulates toy_nested_vm_demo.dll with outer/inner layer instrumentation."""

    def __init__(self, pe: LoadedPE64) -> None:
        super().__init__(pe)
        # Do not attribute reads to toy_reg_vm's jump-table address
        self.counting_mem.active_jt_bases = {}
        self.inner_start_va = pe.loaded_base + INNER_START_RVA
        self.inner_end_va = pe.loaded_base + INNER_END_RVA
        self.inner_dispatch_va = pe.loaded_base + INNER_DISPATCH_RVA
        self.outer_start_va = pe.loaded_base + OUTER_START_RVA
        self.outer_end_va = pe.loaded_base + OUTER_END_RVA
        self.outer_dispatch_va = pe.loaded_base + OUTER_DISPATCH_RVA

    def run_case(
        self,
        fn: str,
        args: List[int],
        *,
        label: Optional[str] = None,
        max_steps: int = 20000,
    ) -> Dict[str, Any]:
        if fn not in self.pe.exports:
            raise HarnessError(f"Export not found: {fn}")
        case_label = label or fn
        entry_va = self.pe.exports[fn]
        self.full_env.current_fn = fn

        self.regs = {name: 0 for name in REG64_NAMES}
        self.rflags = 0x202
        self.opcodes_seen = {}
        self.xmm = [0] * 16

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

        arg_regs = ("rcx", "rdx", "r8", "r9")
        for reg_name, val in zip(arg_regs, args):
            self.regs[reg_name] = val & 0xFFFFFFFF

        rsp_start = self.pe.initial_rsp
        self.regs["rsp"] = rsp_start
        self.pe.mem.write_u64(rsp_start, self.pe.ret_sentinel)
        self.counting_mem.reset_counters()

        outer_x64 = 0
        inner_x64 = 0
        wrapper_x64 = 0
        outer_ops: Counter[str] = Counter()
        inner_ops: Counter[str] = Counter()
        total_steps = 0

        self.rip = entry_va
        while self.rip != self.pe.ret_sentinel:
            if total_steps >= max_steps:
                raise EmulationLimitError(f"Exceeded {max_steps} steps in {case_label}")
            va = self.rip
            if self.inner_start_va <= va < self.inner_end_va:
                inner_x64 += 1
                if va == self.inner_dispatch_va:
                    op = self.regs["r9"] & 0xFF
                    inner_ops[INNER_OPCODE_NAMES.get(op, f"0x{op:02x}")] += 1
            elif self.outer_start_va <= va < self.outer_end_va:
                outer_x64 += 1
                if va == self.outer_dispatch_va:
                    op = self.regs["rax"] & 0xFF
                    outer_ops[OUTER_OPCODE_NAMES.get(op, f"0x{op:02x}")] += 1
            else:
                wrapper_x64 += 1

            self.step(total_steps, record_trace=False)
            total_steps += 1

        callee_ok = all(self.regs[k] == v for k, v in saved_init.items()) and (
            self.regs["rsp"] == rsp_start + 8
        )
        result_u32 = self.regs["rax"] & 0xFFFFFFFF
        outer_vm_steps = sum(outer_ops.values())
        inner_vm_steps = sum(inner_ops.values())
        meta = SINGLE_LAYER_REF.get(case_label, {})
        clean_ops = meta.get("clean_ops", 0)

        return {
            "label": case_label,
            "fn": fn,
            "args": [f"0x{a & 0xFFFFFFFF:x}" for a in args],
            "entry_va": f"0x{entry_va:x}",
            "exit_va": f"0x{self.rip:x}",
            "result_u32": result_u32,
            "result_hex": f"0x{result_u32:08x}",
            "callee_saved_ok": callee_ok,
            "clean_ops": clean_ops,
            "outer_steps": outer_vm_steps,
            "inner_steps": inner_vm_steps,
            "x64_steps": total_steps,
            "outer_x64_steps": outer_x64,
            "inner_x64_steps": inner_x64,
            "wrapper_x64_steps": wrapper_x64,
            "outer_x64_pct": round((100.0 * outer_x64) / total_steps, 2) if total_steps else 0.0,
            "inner_x64_pct": round((100.0 * inner_x64) / total_steps, 2) if total_steps else 0.0,
            "wrapper_x64_pct": round((100.0 * wrapper_x64) / total_steps, 2) if total_steps else 0.0,
            "expansion_vs_clean": {
                "outer_per_clean": round(outer_vm_steps / clean_ops, 2) if clean_ops else 0.0,
                "inner_per_clean": round(inner_vm_steps / clean_ops, 2) if clean_ops else 0.0,
                "x64_per_clean": round(total_steps / clean_ops, 2) if clean_ops else 0.0,
                "x64_per_inner_op": round(inner_x64 / inner_vm_steps, 2) if inner_vm_steps else 0.0,
                "x64_per_outer_op": round(outer_x64 / outer_vm_steps, 2) if outer_vm_steps else 0.0,
            },
            "single_layer_ref": meta,
            "outer_op_hist": dict(sorted(outer_ops.items())),
            "inner_op_hist": dict(sorted(inner_ops.items())),
        }


def run_all_default_cases(dll_path: Path, base: int = 0x200000000) -> Dict[str, Any]:
    pe = load_pe64_image(dll_path, target_base=base)
    emu = NestedVmX64Emulator(pe)
    results = []
    for case in DEFAULT_CASES:
        rep = emu.run_case(case["fn"], case["args"], label=case["label"])
        rep["expected_hex"] = f"0x{case['expected']:08x}"
        rep["matches_expected"] = rep["result_u32"] == case["expected"]
        results.append(rep)
    return {
        "schema": "re_lab.nested_vm_summary.v1",
        "dll": dll_path.name,
        "loaded_base": f"0x{pe.loaded_base:x}",
        "relocs_applied": pe.relocs_applied,
        "null_page_mapped": pe.mem.find_region(0, 1) is not None,
        "dispatch_sites": {
            "outer_range": [f"0x{pe.loaded_base + OUTER_START_RVA:x}", f"0x{pe.loaded_base + OUTER_END_RVA:x}"],
            "outer_dispatch_va": f"0x{pe.loaded_base + OUTER_DISPATCH_RVA:x}",
            "inner_range": [f"0x{pe.loaded_base + INNER_START_RVA:x}", f"0x{pe.loaded_base + INNER_END_RVA:x}"],
            "inner_dispatch_va": f"0x{pe.loaded_base + INNER_DISPATCH_RVA:x}",
        },
        "cases": results,
    }


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(description="2-layer nested VM x86-64 emulator")
    p.add_argument("--dll", type=Path, default=_THIS_DIR / "toy_nested_vm_demo.dll")
    p.add_argument("--base", type=lambda s: int(s, 0), default=0x200000000)
    p.add_argument("--write-json", type=Path, default=None)
    p.add_argument("--json", action="store_true")
    args = p.parse_args(argv)

    try:
        summary = run_all_default_cases(args.dll, args.base)
        if args.write_json is not None:
            args.write_json.parent.mkdir(parents=True, exist_ok=True)
            args.write_json.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

        if args.json:
            print(json.dumps(summary, indent=2))
        else:
            print(
                f"=== Nested 2-Layer VM ({summary['dll']}) base={summary['loaded_base']} "
                f"relocs={summary['relocs_applied']} null_page={summary['null_page_mapped']} ==="
            )
            for c in summary["cases"]:
                ok = "OK" if (c["matches_expected"] and c["callee_saved_ok"]) else "FAIL"
                print(
                    f"  {c['label']:<20} -> {c['result_hex']} [{ok}] | "
                    f"T={c['clean_ops']} -> outer={c['outer_steps']} -> inner={c['inner_steps']} -> x64={c['x64_steps']} "
                    f"(outer {c['outer_x64_steps']}={c['outer_x64_pct']:.2f}%, "
                    f"inner {c['inner_x64_steps']}={c['inner_x64_pct']:.2f}%, "
                    f"wrap {c['wrapper_x64_steps']}={c['wrapper_x64_pct']:.2f}%)"
                )
        return 0
    except HarnessError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
