#!/usr/bin/env python3
"""Interleaved VM-dispatch + Win32-API tracer for re_lab/toy_vm_with_api_demo.dll.

Loads our own harmless demo DLL via win_pe_emu_harness.py at relocated base
0x200000000 (24 DIR64, Null-Page unmapped), executes vm_run_sys_digest() live
through the real compiled x86-64 vm_hybrid_exec interpreter, and emits a
single chronologically interleaved timeline combining:
  - `vm_dispatch` events at relocated site 0x200001597 (vip, sp, opcode, name)
  - `win32_api` events fired from OP_CALL_API via real IAT_TRAP dispatch
    (GetComputerNameA, GetSystemInfo, GetVolumeInformationA)

Zero VMProtect disassembly, zero offensive APIs, zero anti-debug tricks, zero pip.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

from emu_all_10_win32 import FullLoggingWin32MockEnv  # noqa: E402
from emu_toy_vm_x64 import ToyVmX64Emulator  # noqa: E402
from mini_x64_emu import (  # noqa: E402
    EmulationLimitError,
    MockCallContext,
    REG64_NAMES,
    U64_MASK,
)
from win_pe_emu_harness import (  # noqa: E402
    HarnessError,
    LoadedPE64,
    load_pe64_image,
)

DISPATCH_FETCH_RVA = 0x1597  # movsxd rdx, dword ptr [r14+rdx*4] in vm_hybrid_exec
OPCODE_NAMES = {
    0x01: "OP_PUSH",
    0x10: "OP_ADD",
    0x12: "OP_XOR",
    0x16: "OP_ROTL32",
    0x23: "OP_RET",
    0x30: "OP_CALL_API",
}

HYBRID_PROFILES: Dict[str, Dict[str, Any]] = {
    "default": {
        "computer_name": "DEMO-WIN64",
        "cpu_count": 8,
        "page_size": 4096,
        "volume_serial": 0xAABBCCDD,
    },
    "alt-host": {
        "computer_name": "LAB-NODE-99",
        "cpu_count": 16,
        "page_size": 4096,
        "volume_serial": 0x1234EF56,
    },
}


class TimelineMockEnv(FullLoggingWin32MockEnv):
    """Appends every Win32 IAT_TRAP call straight onto the shared VM+API timeline."""

    def __init__(self, timeline: List[Dict[str, Any]], step_ref: List[int], **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._timeline = timeline
        self._step_ref = step_ref

    def dispatch(self, dll: str, symbol: str, ctx: MockCallContext) -> None:
        super().dispatch(dll, symbol, ctx)
        rec = self.api_trace[-1]
        self._timeline.append({
            "seq": len(self._timeline) + 1,
            "kind": "win32_api",
            "step": self._step_ref[0],
            "call_va": rec.call_va,
            "dll": rec.dll,
            "symbol": rec.symbol,
            "args": rec.args,
            "outputs": rec.outputs,
            "ret": rec.ret,
        })


class HybridVmApiEmulator(ToyVmX64Emulator):
    """Runs toy_vm_with_api_demo.dll while recording interleaved VM+API timeline."""

    def __init__(self, pe: LoadedPE64, env: TimelineMockEnv, timeline: List[Dict[str, Any]], step_ref: List[int]) -> None:
        super().__init__(pe)
        # Swap in the timeline-aware mock environment without altering parent class
        self.env = env
        self.log_env = env
        self.full_env = env
        self.counting_mem.active_jt_bases = {}
        self._timeline = timeline
        self._step_ref = step_ref
        self.dispatch_va = pe.loaded_base + DISPATCH_FETCH_RVA

    def run_digest(self, *, max_steps: int = 10000) -> Dict[str, Any]:
        fn = "vm_run_sys_digest"
        if fn not in self.pe.exports:
            raise HarnessError(f"Export not found: {fn}")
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
        rsp_start = self.pe.initial_rsp
        self.regs["rsp"] = rsp_start
        self.pe.mem.write_u64(rsp_start, self.pe.ret_sentinel)
        self.counting_mem.reset_counters()

        self.rip = entry_va
        steps = 0
        vm_ops = 0
        while self.rip != self.pe.ret_sentinel:
            if steps >= max_steps:
                raise EmulationLimitError(f"Exceeded {max_steps} steps in {fn}")
            self._step_ref[0] = steps
            if self.rip == self.dispatch_va:
                vip = self.regs["rbp"] & 0xFFFFFFFF
                sp = self.regs["rbx"] & 0xFFFFFFFF
                op = self.regs["rdx"] & 0xFF
                vm_ops += 1
                self._timeline.append({
                    "seq": len(self._timeline) + 1,
                    "kind": "vm_dispatch",
                    "step": steps,
                    "va": f"0x{self.rip:x}",
                    "vip": f"0x{vip:04x}",
                    "sp": sp,
                    "opcode": f"0x{op:02x}",
                    "opcode_name": OPCODE_NAMES.get(op, "OP_UNKNOWN"),
                })
            self.step(steps, record_trace=False)
            steps += 1

        callee_ok = all(self.regs[k] == v for k, v in saved_init.items()) and (
            self.regs["rsp"] == rsp_start + 8
        )
        return {
            "entry_va": f"0x{entry_va:x}",
            "exit_va": f"0x{self.rip:x}",
            "digest_hex": f"0x{self.regs['rax'] & 0xFFFFFFFF:08x}",
            "digest_u32": self.regs["rax"] & 0xFFFFFFFF,
            "x64_steps": steps,
            "vm_ops": vm_ops,
            "api_calls": len(self.full_env.api_trace),
            "callee_saved_ok": callee_ok,
        }


def run_hybrid_profile(dll_path: Path, profile_name: str = "default", base: int = 0x200000000) -> Dict[str, Any]:
    if profile_name not in HYBRID_PROFILES:
        raise HarnessError(f"Unknown profile: {profile_name}")
    cfg = HYBRID_PROFILES[profile_name]
    pe = load_pe64_image(dll_path, target_base=base)
    timeline: List[Dict[str, Any]] = []
    step_ref = [0]
    env = TimelineMockEnv(
        timeline,
        step_ref,
        computer_name=cfg["computer_name"],
        cpu_count=cfg["cpu_count"],
        page_size=cfg["page_size"],
        volume_serial=cfg["volume_serial"],
    )
    emu = HybridVmApiEmulator(pe, env, timeline, step_ref)
    summary = emu.run_digest()
    return {
        "schema": "re_lab.hybrid_vm_api_trace.v1",
        "dll": dll_path.name,
        "profile": profile_name,
        "hardware": cfg,
        "loaded_base": f"0x{pe.loaded_base:x}",
        "relocs_applied": pe.relocs_applied,
        "null_page_mapped": pe.mem.find_region(0, 1) is not None,
        **summary,
        "timeline_len": len(timeline),
        "timeline": timeline,
    }


def _format_timeline_lines(timeline: List[Dict[str, Any]]) -> List[str]:
    lines = []
    for ev in timeline:
        if ev["kind"] == "vm_dispatch":
            lines.append(
                f"[{ev['seq']:02d}] step={ev['step']:4d} VM_DISPATCH {ev['va']} vip={ev['vip']} sp={ev['sp']} {ev['opcode_name']} ({ev['opcode']})"
            )
        else:
            out_s = ", ".join(f"{k}={v}" for k, v in ev["outputs"].items())
            lines.append(
                f"[{ev['seq']:02d}] step={ev['step']:4d} WIN32_API   {ev['call_va']} -> {ev['dll']}!{ev['symbol']} => {ev['ret']} | {out_s}"
            )
    return lines


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(description="Hybrid VM + interleaved Win32 API tracer")
    p.add_argument("--dll", type=Path, default=_THIS_DIR / "toy_vm_with_api_demo.dll")
    p.add_argument("--base", type=lambda s: int(s, 0), default=0x200000000)
    p.add_argument("--profile", choices=sorted(HYBRID_PROFILES.keys()), default="default")
    p.add_argument("--all-profiles", action="store_true")
    p.add_argument("--write-json", type=Path, default=None)
    p.add_argument("--json", action="store_true")
    args = p.parse_args(argv)

    try:
        if args.all_profiles:
            payload: Dict[str, Any] = {
                "schema": "re_lab.hybrid_vm_api_profiles.v1",
                "dll": args.dll.name,
                "loaded_base": f"0x{args.base:x}",
                "profiles": {
                    name: run_hybrid_profile(args.dll, name, args.base)
                    for name in ("default", "alt-host")
                },
            }
        else:
            payload = run_hybrid_profile(args.dll, args.profile, args.base)

        if args.write_json is not None:
            args.write_json.parent.mkdir(parents=True, exist_ok=True)
            args.write_json.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

        if args.json:
            print(json.dumps(payload, indent=2))
        elif args.all_profiles:
            for name, rep in payload["profiles"].items():
                print(f"=== Hybrid VM+API [{name}] digest={rep['digest_hex']} steps={rep['x64_steps']} vm_ops={rep['vm_ops']} apis={rep['api_calls']} callee={'OK' if rep['callee_saved_ok'] else 'BAD'} ===")
                for ln in _format_timeline_lines(rep["timeline"]):
                    print("  " + ln)
        else:
            rep = payload
            print(f"=== Hybrid VM+API [{rep['profile']}] digest={rep['digest_hex']} steps={rep['x64_steps']} vm_ops={rep['vm_ops']} apis={rep['api_calls']} ===")
            for ln in _format_timeline_lines(rep["timeline"]):
                print("  " + ln)
        return 0
    except HarnessError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
