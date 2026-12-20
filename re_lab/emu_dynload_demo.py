#!/usr/bin/env python3
"""Emulates runtime API resolution (LoadLibraryA/GetModuleHandleA/GetProcAddress)
for our own harmless re_lab/toy_dynload_demo.dll at relocated base 0x200000000.

Maps a dedicated executable DYN_TRAP region (0x7fff00100000, PROT_X) completely
separate from the static IAT_TRAP region (0x7fff00000000). Synthetic
GetProcAddress returns fresh dynamic trap-thunk addresses for the three harmless
system-info APIs (GetComputerNameA, GetSystemInfo, GetVolumeInformationA), and
returns NULL (0) for unknown names. Every indirect `call reg` targeting DYN_TRAP
is intercepted, executed via FullLoggingWin32MockEnv, and recorded with plaintext
arguments, output buffers, call-site VA, and trap VA.

Zero VMProtect disassembly, zero offensive APIs, zero anti-debug tricks, zero pip.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

from emu_all_10_win32 import All10Win32Emulator, FullLoggingWin32MockEnv  # noqa: E402
from mini_x64_emu import (  # noqa: E402
    EmulationLimitError,
    MockCallContext,
    REG64_NAMES,
    U64_MASK,
)
from win_pe_emu_harness import (  # noqa: E402
    HarnessError,
    LoadedPE64,
    PROT_X,
    load_pe64_image,
)

DYN_TRAP_BASE = 0x00007FFF00100000
DYN_TRAP_SIZE = 0x1000
DYN_TRAP_STRIDE = 0x10
SYNTH_KERNEL32_HMOD = 0x00007FFF00200000

ALLOWED_DYN_APIS = {
    "KERNEL32.dll": frozenset({
        "GetComputerNameA",
        "GetSystemInfo",
        "GetVolumeInformationA",
    }),
}

DYNLOAD_PROFILES: Dict[str, Dict[str, Any]] = {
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


@dataclass(frozen=True)
class DynThunk:
    dll: str
    symbol: str
    trap_va: int


class DynLoadMockEnv(FullLoggingWin32MockEnv):
    """Adds synthetic LoadLibraryA, GetModuleHandleA, and GetProcAddress mocks."""

    def __init__(self, loaded_base: int, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.loaded_base = loaded_base
        self.modules_by_handle: Dict[int, str] = {SYNTH_KERNEL32_HMOD: "KERNEL32.dll"}
        self.dyn_thunk_map: Dict[int, DynThunk] = {}
        self.next_dyn_slot = 0
        self.static_api_events: List[Dict[str, Any]] = []
        self.dyn_resolve_events: List[Dict[str, Any]] = []
        self.dyn_api_events: List[Dict[str, Any]] = []
        self.timeline: List[Dict[str, Any]] = []
        self.step_ref: List[int] = [0]
        self.current_call_site_va = 0

    def _alloc_dyn_thunk(self, dll: str, symbol: str) -> int:
        va = DYN_TRAP_BASE + self.next_dyn_slot * DYN_TRAP_STRIDE
        if va >= DYN_TRAP_BASE + DYN_TRAP_SIZE:
            raise HarnessError("Exhausted DYN_TRAP thunk slots")
        self.next_dyn_slot += 1
        self.dyn_thunk_map[va] = DynThunk(dll=dll, symbol=symbol, trap_va=va)
        return va

    def _lookup_module_handle(self, name: str) -> int:
        norm = name.strip().lower()
        if norm in ("kernel32.dll", "kernel32"):
            return SYNTH_KERNEL32_HMOD
        return 0

    def _append_timeline(self, entry: Dict[str, Any]) -> None:
        rec = {"seq": len(self.timeline) + 1, "step": self.step_ref[0], **entry}
        self.timeline.append(rec)

    def dispatch(self, dll: str, symbol: str, ctx: MockCallContext) -> None:
        low_dll = dll.lower()
        if low_dll == "kernel32.dll" and symbol in ("LoadLibraryA", "GetModuleHandleA", "GetProcAddress"):
            self.call_log.append(f"{dll}!{symbol}")
            if symbol == "LoadLibraryA":
                name_ptr = ctx.get_arg(0)
                mod_name = ctx.mem.read_cstr(name_ptr) if name_ptr else ""
                hmod = self._lookup_module_handle(mod_name) if name_ptr else 0
                ctx.set_ret(hmod)
                ev = {
                    "kind": "static_iat",
                    "call_site_va": f"0x{self.current_call_va:x}",
                    "dll": dll,
                    "symbol": symbol,
                    "args": {"lpLibFileName": repr(mod_name) if name_ptr else "NULL"},
                    "ret": f"0x{hmod:x}",
                }
                self.static_api_events.append(ev)
                self._append_timeline(ev)
                return

            if symbol == "GetModuleHandleA":
                name_ptr = ctx.get_arg(0)
                if name_ptr == 0:
                    mod_name = None
                    hmod = self.loaded_base
                else:
                    mod_name = ctx.mem.read_cstr(name_ptr)
                    hmod = self._lookup_module_handle(mod_name)
                ctx.set_ret(hmod)
                ev = {
                    "kind": "static_iat",
                    "call_site_va": f"0x{self.current_call_va:x}",
                    "dll": dll,
                    "symbol": symbol,
                    "args": {"lpModuleName": repr(mod_name) if mod_name is not None else "NULL"},
                    "ret": f"0x{hmod:x}",
                }
                self.static_api_events.append(ev)
                self._append_timeline(ev)
                return

            # GetProcAddress(hModule, lpProcName)
            hmod = ctx.get_arg(0) & U64_MASK
            name_ptr = ctx.get_arg(1) & U64_MASK
            mod_name = self.modules_by_handle.get(hmod)
            if name_ptr < 0x10000:
                proc_label = f"#ordinal({name_ptr})"
                proc_va = 0
                status = "unsupported_ordinal"
            else:
                proc_name = ctx.mem.read_cstr(name_ptr)
                proc_label = proc_name
                if mod_name and proc_name in ALLOWED_DYN_APIS.get(mod_name, frozenset()):
                    proc_va = self._alloc_dyn_thunk(mod_name, proc_name)
                    status = "resolved"
                else:
                    proc_va = 0
                    status = "not_found"
            ctx.set_ret(proc_va)
            ev = {
                "kind": "dyn_resolve",
                "call_site_va": f"0x{self.current_call_va:x}",
                "dll": mod_name or f"unknown(0x{hmod:x})",
                "symbol": proc_label,
                "trap_va": f"0x{proc_va:x}",
                "status": status,
            }
            self.dyn_resolve_events.append(ev)
            self._append_timeline(ev)
            return

        super().dispatch(dll, symbol, ctx)

    def dispatch_dynamic(
        self,
        thunk: DynThunk,
        ctx: MockCallContext,
        call_site_va: int,
    ) -> None:
        self.current_call_va = call_site_va
        before = len(self.api_trace)
        super().dispatch(thunk.dll, thunk.symbol, ctx)
        if len(self.api_trace) > before:
            rec = self.api_trace[-1]
            ev = {
                "kind": "dyn_api_call",
                "call_site_va": f"0x{call_site_va:x}",
                "trap_va": f"0x{thunk.trap_va:x}",
                "dll": rec.dll,
                "symbol": rec.symbol,
                "args": rec.args,
                "outputs": rec.outputs,
                "ret": rec.ret,
            }
            self.dyn_api_events.append(ev)
            self._append_timeline(ev)


class DynLoadX64Emulator(All10Win32Emulator):
    """Executes toy_dynload_demo.dll with a separate DYN_TRAP executable region."""

    def __init__(self, pe: LoadedPE64, env: DynLoadMockEnv) -> None:
        super().__init__(pe, env)
        self.env = env
        self.log_env = env
        self.full_env = env
        self.dyn_env = env
        pe.mem.map_region(
            DYN_TRAP_BASE,
            DYN_TRAP_SIZE,
            PROT_X,
            "DYN_TRAP",
            b"\xCC" * DYN_TRAP_SIZE,
        )

    def step(self, step_idx: int, record_trace: bool) -> Any:
        instr_va = self.rip
        buf = self._fetch_window(instr_va)
        # GCC -O1 folds `x + 0x9E3779B9` into `2d 47 86 c8 61` (`sub eax, 0x61c88647`).
        if len(buf) >= 5 and buf[0] == 0x2D:
            imm32 = int.from_bytes(buf[1:5], "little")
            self.mem.fetch(instr_va, 5)
            res = self._exec_alu("sub", self.regs["rax"] & 0xFFFFFFFF, imm32, 32)
            self.regs["rax"] = res & 0xFFFFFFFF
            self._record_op("sub")
            self.rip = instr_va + 5
            return None
        return super().step(step_idx, record_trace)

    def _dispatch_dyn_trap(self, target_va: int, call_site_va: int) -> None:
        thunk = self.dyn_env.dyn_thunk_map.get(target_va)
        if thunk is None:
            raise HarnessError(f"Unrecognized DYN_TRAP address 0x{target_va:x}")
        self.mem.fetch(target_va, 1)

        def get_arg(index: int) -> int:
            if index == 0:
                return self.regs["rcx"]
            if index == 1:
                return self.regs["rdx"]
            if index == 2:
                return self.regs["r8"]
            if index == 3:
                return self.regs["r9"]
            return self.mem.read_u64((self.regs["rsp"] + 0x28 + (index - 4) * 8) & U64_MASK)

        def set_ret(value: int) -> None:
            self.regs["rax"] = value & U64_MASK

        ctx = MockCallContext(mem=self.mem, get_arg=get_arg, set_ret=set_ret, env=self.dyn_env)
        self.dyn_env.dispatch_dynamic(thunk, ctx, call_site_va)
        ret_va = self._pop64()
        self.rip = ret_va

    def _run_export(self, fn: str, arg_ptrs: Tuple[int, ...] = (), max_steps: int = 10000) -> Dict[str, Any]:
        if fn not in self.pe.exports:
            raise HarnessError(f"Export not found: {fn}")
        entry_va = self.pe.exports[fn]
        self.dyn_env.current_fn = fn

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
        for reg_name, val in zip(arg_regs, arg_ptrs):
            self.regs[reg_name] = val & U64_MASK

        rsp_start = self.pe.initial_rsp
        self.regs["rsp"] = rsp_start
        self.pe.mem.write_u64(rsp_start, self.pe.ret_sentinel)

        self.rip = entry_va
        last_instr_va = entry_va
        steps = 0
        while self.rip != self.pe.ret_sentinel:
            if steps >= max_steps:
                raise EmulationLimitError(f"Exceeded {max_steps} steps in {fn}")
            self.dyn_env.step_ref[0] = steps
            if self.rip in self.dyn_env.dyn_thunk_map:
                self._dispatch_dyn_trap(self.rip, last_instr_va)
            else:
                last_instr_va = self.rip
                self.dyn_env.current_call_site_va = self.rip
                self.step(steps, record_trace=False)
            steps += 1

        callee_ok = all(self.regs[k] == v for k, v in saved_init.items()) and (
            self.regs["rsp"] == rsp_start + 8
        )
        return {
            "entry_va": f"0x{entry_va:x}",
            "exit_va": f"0x{self.rip:x}",
            "ret_u64": self.regs["rax"] & U64_MASK,
            "ret_u32": self.regs["rax"] & 0xFFFFFFFF,
            "ret_hex": f"0x{self.regs['rax'] & 0xFFFFFFFF:08x}",
            "x64_steps": steps,
            "callee_saved_ok": callee_ok,
        }


def run_dynload_profile(dll_path: Path, profile_name: str = "default", base: int = 0x200000000) -> Dict[str, Any]:
    if profile_name not in DYNLOAD_PROFILES:
        raise HarnessError(f"Unknown profile: {profile_name}")
    cfg = DYNLOAD_PROFILES[profile_name]
    pe = load_pe64_image(dll_path, target_base=base)
    env = DynLoadMockEnv(
        loaded_base=pe.loaded_base,
        computer_name=cfg["computer_name"],
        cpu_count=cfg["cpu_count"],
        page_size=cfg["page_size"],
        volume_serial=cfg["volume_serial"],
    )
    emu = DynLoadX64Emulator(pe, env)
    summary = emu._run_export("dyn_collect_host_digest")
    static_iat_names = sorted({f"{t.dll}!{t.symbol}" for t in pe.thunk_map.values()})
    return {
        "schema": "re_lab.dynload_api_trace.v1",
        "dll": dll_path.name,
        "profile": profile_name,
        "hardware": cfg,
        "loaded_base": f"0x{pe.loaded_base:x}",
        "relocs_applied": pe.relocs_applied,
        "null_page_mapped": pe.mem.find_region(0, 1) is not None,
        "static_iat_range": f"0x{pe.iat_trap_base:x}..0x{pe.iat_trap_base + pe.iat_trap_size:x}",
        "dyn_trap_range": f"0x{DYN_TRAP_BASE:x}..0x{DYN_TRAP_BASE + DYN_TRAP_SIZE:x}",
        "static_kernel32_imports": sorted(s for s in static_iat_names if s.lower().startswith("kernel32.dll!")),
        "entry_va": summary["entry_va"],
        "exit_va": summary["exit_va"],
        "digest_u32": summary["ret_u32"],
        "digest_hex": summary["ret_hex"],
        "x64_steps": summary["x64_steps"],
        "callee_saved_ok": summary["callee_saved_ok"],
        "dyn_resolve_count": len(env.dyn_resolve_events),
        "dyn_api_call_count": len(env.dyn_api_events),
        "timeline_len": len(env.timeline),
        "timeline": env.timeline,
    }


def probe_export(dll_path: Path, export_name: str, base: int = 0x200000000) -> Dict[str, Any]:
    pe = load_pe64_image(dll_path, target_base=base)
    cfg = DYNLOAD_PROFILES["default"]
    env = DynLoadMockEnv(
        loaded_base=pe.loaded_base,
        computer_name=cfg["computer_name"],
        cpu_count=cfg["cpu_count"],
        page_size=cfg["page_size"],
        volume_serial=cfg["volume_serial"],
    )
    emu = DynLoadX64Emulator(pe, env)
    name_va = pe.heap_base
    pe.mem.write(name_va, export_name.encode("ascii") + b"\x00")
    summary = emu._run_export("dyn_probe_missing_export", arg_ptrs=(name_va,))
    return {
        "export_name": export_name,
        "resolved_va": f"0x{summary['ret_u64']:x}",
        "resolved_ok": summary["ret_u64"] != 0,
        "x64_steps": summary["x64_steps"],
        "callee_saved_ok": summary["callee_saved_ok"],
        "timeline": env.timeline,
    }


def _format_timeline(timeline: List[Dict[str, Any]]) -> List[str]:
    lines = []
    for ev in timeline:
        kind = ev["kind"]
        if kind == "static_iat":
            args_s = ", ".join(f"{k}={v}" for k, v in ev["args"].items())
            lines.append(
                f"[{ev['seq']:02d}] step={ev['step']:3d} STATIC_IAT  {ev['call_site_va']} -> {ev['dll']}!{ev['symbol']}({args_s}) => {ev['ret']}"
            )
        elif kind == "dyn_resolve":
            lines.append(
                f"[{ev['seq']:02d}] step={ev['step']:3d} DYN_RESOLVE {ev['call_site_va']} -> GetProcAddress({ev['dll']}, {ev['symbol']!r}) => {ev['trap_va']} [{ev['status']}]"
            )
        else:
            out_s = ", ".join(f"{k}={v}" for k, v in ev["outputs"].items())
            lines.append(
                f"[{ev['seq']:02d}] step={ev['step']:3d} DYN_API     {ev['call_site_va']} -> {ev['trap_va']} ({ev['dll']}!{ev['symbol']}) => {ev['ret']} | {out_s}"
            )
    return lines


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(description="Dynamic LoadLibraryA/GetProcAddress emulator")
    p.add_argument("--dll", type=Path, default=_THIS_DIR / "toy_dynload_demo.dll")
    p.add_argument("--base", type=lambda s: int(s, 0), default=0x200000000)
    p.add_argument("--profile", choices=sorted(DYNLOAD_PROFILES.keys()), default="default")
    p.add_argument("--all-profiles", action="store_true")
    p.add_argument("--probe", type=str, default=None)
    p.add_argument("--write-json", type=Path, default=None)
    p.add_argument("--json", action="store_true")
    args = p.parse_args(argv)

    try:
        if args.probe is not None:
            payload: Dict[str, Any] = probe_export(args.dll, args.probe, args.base)
        elif args.all_profiles:
            payload = {
                "schema": "re_lab.dynload_api_profiles.v1",
                "dll": args.dll.name,
                "loaded_base": f"0x{args.base:x}",
                "profiles": {
                    name: run_dynload_profile(args.dll, name, args.base)
                    for name in ("default", "alt-host")
                },
                "missing_export_probe": probe_export(args.dll, "DoesNotExistAPI", args.base),
            }
        else:
            payload = run_dynload_profile(args.dll, args.profile, args.base)

        if args.write_json is not None:
            args.write_json.parent.mkdir(parents=True, exist_ok=True)
            args.write_json.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

        if args.json:
            print(json.dumps(payload, indent=2))
        elif args.probe is not None:
            print(f"=== Probe {payload['export_name']} -> {payload['resolved_va']} (ok={payload['resolved_ok']}) ===")
            for ln in _format_timeline(payload["timeline"]):
                print("  " + ln)
        elif args.all_profiles:
            for name, rep in payload["profiles"].items():
                print(
                    f"=== DynLoad [{name}] digest={rep['digest_hex']} steps={rep['x64_steps']} "
                    f"resolves={rep['dyn_resolve_count']} dyn_calls={rep['dyn_api_call_count']} "
                    f"callee={'OK' if rep['callee_saved_ok'] else 'BAD'} ==="
                )
                for ln in _format_timeline(rep["timeline"]):
                    print("  " + ln)
            pr = payload["missing_export_probe"]
            print(f"=== Missing Export Probe [{pr['export_name']}] -> {pr['resolved_va']} (callee={'OK' if pr['callee_saved_ok'] else 'BAD'}) ===")
            for ln in _format_timeline(pr["timeline"]):
                print("  " + ln)
        else:
            rep = payload
            print(
                f"=== DynLoad [{rep['profile']}] digest={rep['digest_hex']} steps={rep['x64_steps']} "
                f"resolves={rep['dyn_resolve_count']} dyn_calls={rep['dyn_api_call_count']} ==="
            )
            for ln in _format_timeline(rep["timeline"]):
                print("  " + ln)
        return 0
    except HarnessError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
