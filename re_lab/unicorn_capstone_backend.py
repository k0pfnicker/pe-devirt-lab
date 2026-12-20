#!/usr/bin/env python3
"""Unicorn-2-JIT- & Capstone-5-Disassembly-Backend mit Stdlib-Paritaetsvergleich.

Nutzt `unicorn==2.1.4` und `capstone==5.0.9` aus der isolierten Projekt-venv
(`.venv/bin/python`). Wird das Skript unter System-`python3` gestartet,
delegiert es automatisch an `.venv/bin/python -B` (abschaltbar mit `--no-venv`).

Vergleicht Rueckgabewerte, `callee_saved_ok`, exakte Instruktionszahlen und
Laufzeiten (Pure-Python vs. Unicorn ohne Hook vs. Unicorn mit `UC_HOOK_CODE` +
Capstone-5-`r:`/`i:`-Tracing) auf 5 eigenen PE64-DLLs (14 Testfaelle):
  - `vmp_c_demo_sdk.dll`     (`fn04_mix_disk_params`, `fn02_hash_hwid_param`)
  - `obf_bench.dll`          (`cff_bitwise` f0/f1/f2, `cff_mix`)
  - `toy_stack_vm.dll`       (`vm_pure_mix`, `vm_bitwise_func` f0/f1/f2)
  - `toy_reg_vm.dll`         (`reg_vm_pure_mix`, `reg_vm_bitwise_func` f0/f1/f2)
  - `toy_nested_vm_demo.dll` (`nested_vm_mix`, `nested_vm_bitwise` f0/f1/f2)

Alle bestehenden Module und DLLs werden ausschliesslich lesend verwendet.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess
import sys
import time
from typing import Any, Callable, Optional

LAB_DIR = Path(__file__).resolve().parent
ROOT_DIR = LAB_DIR.parent
VENV_PYTHON = ROOT_DIR / ".venv" / "bin" / "python"

if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

try:
    import capstone  # type: ignore
    import unicorn  # type: ignore
    from unicorn import x86_const as uc_x86  # type: ignore

    UC_CS_AVAILABLE = True
except ImportError:
    capstone = None  # type: ignore
    unicorn = None  # type: ignore
    uc_x86 = None  # type: ignore
    UC_CS_AVAILABLE = False

from win_pe_emu_harness import (  # noqa: E402
    LoadedPE64,
    PROT_R,
    PROT_W,
    PROT_X,
    load_pe64_image,
)

LOAD_BASE = 0x200000000
HEAP_STR_VA = 0x8000000000
HWID_BYTES = b"TEST-HWID-1234"
DISK_ARGS = [500_000_000_000, 120_000_000_000, 0x1122334455667788]
BW_A = 0xF0F0AA55
BW_B = 0x0FF055AA
CALLEE_INIT = {
    "rbx": 0x1122334455667788,
    "rbp": 0x2233445566778899,
    "rdi": 0x33445566778899AA,
    "rsi": 0x445566778899AABB,
    "r12": 0x5566778899AABBCC,
    "r13": 0x66778899AABBCCDD,
    "r14": 0x778899AABBCCDDEE,
    "r15": 0x8899AABBCCDDEEFF,
}
REG_ORDER = (
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
)
TARGET_GROUPS = ("fn04", "fn02", "cff", "stack-vm", "reg-vm", "nested-vm")


def find_backend_python() -> Optional[Path]:
    """Gibt den Interpreter mit installiertem Unicorn & Capstone zurueck."""
    if UC_CS_AVAILABLE:
        return Path(sys.executable)
    if VENV_PYTHON.is_file():
        return VENV_PYTHON
    return None


def _uc_reg_map() -> dict[str, int]:
    """Liefert das Mapping von Register-Namen auf Unicorn-x86-64-Konstanten."""
    return {
        "rax": uc_x86.UC_X86_REG_RAX,
        "rcx": uc_x86.UC_X86_REG_RCX,
        "rdx": uc_x86.UC_X86_REG_RDX,
        "rbx": uc_x86.UC_X86_REG_RBX,
        "rsp": uc_x86.UC_X86_REG_RSP,
        "rbp": uc_x86.UC_X86_REG_RBP,
        "rsi": uc_x86.UC_X86_REG_RSI,
        "rdi": uc_x86.UC_X86_REG_RDI,
        "r8": uc_x86.UC_X86_REG_R8,
        "r9": uc_x86.UC_X86_REG_R9,
        "r10": uc_x86.UC_X86_REG_R10,
        "r11": uc_x86.UC_X86_REG_R11,
        "r12": uc_x86.UC_X86_REG_R12,
        "r13": uc_x86.UC_X86_REG_R13,
        "r14": uc_x86.UC_X86_REG_R14,
        "r15": uc_x86.UC_X86_REG_R15,
        "rip": uc_x86.UC_X86_REG_RIP,
        "rflags": uc_x86.UC_X86_REG_EFLAGS,
    }


def _perms_to_uc(perms: int) -> int:
    """Konvertiert `win_pe_emu_harness`-Flags (`R/W/X`) in Unicorn-Schutzflags."""
    out = 0
    if perms & PROT_R:
        out |= unicorn.UC_PROT_READ
    if perms & PROT_W:
        out |= unicorn.UC_PROT_WRITE
    if perms & PROT_X:
        out |= unicorn.UC_PROT_EXEC
    return out


def map_loaded_pe_to_unicorn(pe: LoadedPE64) -> Any:
    """Mappt alle relozierten Regionen eines `LoadedPE64` in Unicorn 2 (Null-Page bleibt unmapped)."""
    mu = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64)
    for reg in pe.mem.regions:
        if reg.base == 0:
            raise ValueError("Null-Page darf nicht in Unicorn gemappt werden")
        mu.mem_map(reg.base, reg.size, _perms_to_uc(reg.perms))
        mu.mem_write(reg.base, bytes(reg.data))

    # Sentinel-Stop-Seite als RX mappen, falls noch nicht abgedeckt
    ret_page = pe.ret_sentinel & ~0xFFF
    if pe.mem.find_region(ret_page, 0x1000) is None:
        mu.mem_map(ret_page, 0x1000, unicorn.UC_PROT_READ | unicorn.UC_PROT_EXEC)
        mu.mem_write(ret_page, b"\x90" * 16)
    return mu


def _reset_uc_state(mu: Any, pe: LoadedPE64, args: list[int], reg_map: dict[str, int]) -> int:
    """Initialisiert Register und Ruecksprungadresse fuer einen sauberen MS-x64-Aufruf."""
    for name in REG_ORDER:
        mu.reg_write(reg_map[name], 0)
    for name, val in CALLEE_INIT.items():
        mu.reg_write(reg_map[name], val)
    for name, val in zip(("rcx", "rdx", "r8", "r9"), args):
        mu.reg_write(reg_map[name], val & 0xFFFFFFFFFFFFFFFF)
    mu.reg_write(reg_map["rflags"], 0x202)
    rsp = pe.initial_rsp
    mu.reg_write(reg_map["rsp"], rsp)
    mu.mem_write(rsp, pe.ret_sentinel.to_bytes(8, "little"))
    return rsp


def run_unicorn_case(
    pe: LoadedPE64,
    export_name: str,
    args: list[int],
    ret_bits: int = 32,
    bench_iters: int = 100,
    max_steps: int = 50000,
) -> dict[str, Any]:
    """Fuehrt einen Export in Unicorn 2 ohne Hook (JIT-Zeit) und mit Capstone-Trace-Hook aus."""
    reg_map = _uc_reg_map()
    entry_va = pe.exports[export_name]
    mask = (1 << ret_bits) - 1

    # 1) Schnelle JIT-Ausfuehrung ohne UC_HOOK_CODE (Einzelaufruf + Batch-Mittelwert)
    mu_fast = map_loaded_pe_to_unicorn(pe)
    rsp0 = _reset_uc_state(mu_fast, pe, args, reg_map)
    t0 = time.perf_counter()
    mu_fast.emu_start(entry_va, pe.ret_sentinel, count=max_steps)
    single_ms = (time.perf_counter() - t0) * 1000.0
    rax_fast = mu_fast.reg_read(reg_map["rax"]) & mask
    callee_ok_fast = (
        all(mu_fast.reg_read(reg_map[k]) == v for k, v in CALLEE_INIT.items())
        and mu_fast.reg_read(reg_map["rsp"]) == rsp0 + 8
    )

    t_b0 = time.perf_counter()
    for _ in range(bench_iters):
        _reset_uc_state(mu_fast, pe, args, reg_map)
        mu_fast.emu_start(entry_va, pe.ret_sentinel, count=max_steps)
    batch_ms_per_call = ((time.perf_counter() - t_b0) * 1000.0) / max(1, bench_iters)

    # 2) Ausfuehrung mit UC_HOOK_CODE + Capstone-5 r:/i:-Tracing
    mu_tr = map_loaded_pe_to_unicorn(pe)
    _reset_uc_state(mu_tr, pe, args, reg_map)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    trace_lines: list[str] = []
    step_count = 0

    def hook_code(uc: Any, address: int, size: int, _user: Any) -> None:
        nonlocal step_count
        step_count += 1
        code = bytes(uc.mem_read(address, max(1, min(size, 15))))
        insns = list(md.disasm(code, address, count=1))
        if insns:
            ins = insns[0]
            mn_ops = f"{ins.mnemonic} {ins.op_str}".strip()
            hex_b = ins.bytes.hex()
        else:
            mn_ops = "db"
            hex_b = code.hex()
        if len(trace_lines) < 12:
            r_parts = [f"{rn}=0x{uc.reg_read(reg_map[rn]):x}" for rn in REG_ORDER]
            r_parts.append(f"rip=0x{address:x}")
            r_parts.append(f"rflags=0x{uc.reg_read(reg_map['rflags']):08x}")
            trace_lines.append("r:" + " ".join(r_parts))
            trace_lines.append(f"i:0x{address:x} {len(code)} {hex_b} {mn_ops}")

    h = mu_tr.hook_add(unicorn.UC_HOOK_CODE, hook_code)
    t_tr0 = time.perf_counter()
    mu_tr.emu_start(entry_va, pe.ret_sentinel, count=max_steps)
    traced_ms = (time.perf_counter() - t_tr0) * 1000.0
    mu_tr.hook_del(h)

    rax_tr = mu_tr.reg_read(reg_map["rax"]) & mask
    callee_ok_tr = (
        all(mu_tr.reg_read(reg_map[k]) == v for k, v in CALLEE_INIT.items())
        and mu_tr.reg_read(reg_map["rsp"]) == rsp0 + 8
    )

    return {
        "rax": rax_fast,
        "rax_hex": f"0x{rax_fast:0{ret_bits // 4}x}",
        "rax_traced_match": (rax_fast == rax_tr),
        "callee_saved_ok": (callee_ok_fast and callee_ok_tr),
        "uc_steps": step_count,
        "uc_jit_single_ms": round(single_ms, 4),
        "uc_jit_batch_ms": round(batch_ms_per_call, 4),
        "uc_traced_ms": round(traced_ms, 4),
        "trace_sample": trace_lines[:4],
    }


def _run_stdlib_baseline(
    group: str,
    pe: LoadedPE64,
    export_name: str,
    args: list[int],
    ret_bits: int,
) -> dict[str, Any]:
    """Fuehrt denselben Export im passenden Pure-Python-Emulator (read-only) aus."""
    mask = (1 << ret_bits) - 1
    if group in ("fn04", "fn02"):
        from mini_x64_emu import MiniX64Emulator  # noqa: E402

        emu = MiniX64Emulator(pe)
        t0 = time.perf_counter()
        res = emu.call_export(export_name, args, record_trace=False, reset_heap=False, max_steps=50000)
        dt_ms = (time.perf_counter() - t0) * 1000.0
        return {
            "rax": res.rax & mask,
            "rax_hex": f"0x{res.rax & mask:0{ret_bits // 4}x}",
            "callee_saved_ok": res.callee_saved_ok,
            "stdlib_steps": res.steps,
            "stdlib_ms": round(dt_ms, 4),
        }
    if group == "cff":
        from emu_obf_trace import ObfBenchEmulator  # noqa: E402

        emu = ObfBenchEmulator(pe)
        t0 = time.perf_counter()
        _metrics, res = emu.run_obf(export_name, args, record_trace=False, max_steps=50000)
        dt_ms = (time.perf_counter() - t0) * 1000.0
        return {
            "rax": res.rax & mask,
            "rax_hex": f"0x{res.rax & mask:0{ret_bits // 4}x}",
            "callee_saved_ok": res.callee_saved_ok,
            "stdlib_steps": res.steps,
            "stdlib_ms": round(dt_ms, 4),
        }
    if group == "stack-vm":
        from emu_toy_vm_x64 import ToyVmX64Emulator  # noqa: E402

        emu = ToyVmX64Emulator(pe)
        t0 = time.perf_counter()
        res = emu.run_vm(export_name, args, record_trace=False, max_steps=50000)
        dt_ms = (time.perf_counter() - t0) * 1000.0
        meta = res["meta"]
        rax_v = res["final_regs"]["rax"] & mask
        return {
            "rax": rax_v,
            "rax_hex": f"0x{rax_v:0{ret_bits // 4}x}",
            "callee_saved_ok": meta["callee_saved_ok"],
            "stdlib_steps": meta["t_x64_steps"],
            "stdlib_ms": round(dt_ms, 4),
        }
    if group == "reg-vm":
        from emu_toy_reg_vm_x64 import ToyRegVmX64Emulator  # noqa: E402

        emu = ToyRegVmX64Emulator(pe)
        t0 = time.perf_counter()
        res = emu.run_reg_vm(export_name, args, record_trace=False, max_steps=50000)
        dt_ms = (time.perf_counter() - t0) * 1000.0
        meta = res["meta"]
        rax_v = res["final_regs"]["rax"] & mask
        return {
            "rax": rax_v,
            "rax_hex": f"0x{rax_v:0{ret_bits // 4}x}",
            "callee_saved_ok": meta["callee_saved_ok"],
            "stdlib_steps": meta["t_x64_reg_steps"],
            "stdlib_ms": round(dt_ms, 4),
        }
    from emu_nested_vm import NestedVmX64Emulator  # noqa: E402

    emu = NestedVmX64Emulator(pe)
    t0 = time.perf_counter()
    res = emu.run_case(export_name, args, max_steps=50000)
    dt_ms = (time.perf_counter() - t0) * 1000.0
    return {
        "rax": res["result_u32"] & mask,
        "rax_hex": f"0x{res['result_u32'] & mask:0{ret_bits // 4}x}",
        "callee_saved_ok": res["callee_saved_ok"],
        "stdlib_steps": res["x64_steps"],
        "stdlib_ms": round(dt_ms, 4),
    }


def _build_cases() -> list[dict[str, Any]]:
    """Erstellt die 14 Benchmark-Faelle ueber 5 eigene Windows-PE64-DLLs."""
    return [
        {"group": "fn04", "label": "fn04_mix_disk_params", "dll": ROOT_DIR / "vmp_c_demo_sdk.dll", "fn": "fn04_mix_disk_params", "args": DISK_ARGS, "bits": 32, "write_hwid": False},
        {"group": "fn02", "label": "fn02_hash_hwid_param", "dll": ROOT_DIR / "vmp_c_demo_sdk.dll", "fn": "fn02_hash_hwid_param", "args": [HEAP_STR_VA, len(HWID_BYTES)], "bits": 64, "write_hwid": True},
        {"group": "cff", "label": "cff_bitwise:f0", "dll": LAB_DIR / "obf_bench.dll", "fn": "cff_bitwise", "args": [BW_A, BW_B, 0], "bits": 32, "write_hwid": False},
        {"group": "cff", "label": "cff_bitwise:f1", "dll": LAB_DIR / "obf_bench.dll", "fn": "cff_bitwise", "args": [BW_A, BW_B, 1], "bits": 32, "write_hwid": False},
        {"group": "cff", "label": "cff_bitwise:f2", "dll": LAB_DIR / "obf_bench.dll", "fn": "cff_bitwise", "args": [BW_A, BW_B, 2], "bits": 32, "write_hwid": False},
        {"group": "cff", "label": "cff_mix", "dll": LAB_DIR / "obf_bench.dll", "fn": "cff_mix", "args": DISK_ARGS, "bits": 32, "write_hwid": False},
        {"group": "stack-vm", "label": "vm_pure_mix", "dll": LAB_DIR / "toy_stack_vm.dll", "fn": "vm_pure_mix", "args": [0x12345678], "bits": 32, "write_hwid": False},
        {"group": "stack-vm", "label": "vm_bitwise:f0", "dll": LAB_DIR / "toy_stack_vm.dll", "fn": "vm_bitwise_func", "args": [BW_A, BW_B, 0], "bits": 32, "write_hwid": False},
        {"group": "stack-vm", "label": "vm_bitwise:f1", "dll": LAB_DIR / "toy_stack_vm.dll", "fn": "vm_bitwise_func", "args": [BW_A, BW_B, 1], "bits": 32, "write_hwid": False},
        {"group": "stack-vm", "label": "vm_bitwise:f2", "dll": LAB_DIR / "toy_stack_vm.dll", "fn": "vm_bitwise_func", "args": [BW_A, BW_B, 2], "bits": 32, "write_hwid": False},
        {"group": "reg-vm", "label": "reg_vm_pure_mix", "dll": LAB_DIR / "toy_reg_vm.dll", "fn": "reg_vm_pure_mix", "args": [0x12345678], "bits": 32, "write_hwid": False},
        {"group": "reg-vm", "label": "reg_vm_bitwise:f0", "dll": LAB_DIR / "toy_reg_vm.dll", "fn": "reg_vm_bitwise_func", "args": [BW_A, BW_B, 0], "bits": 32, "write_hwid": False},
        {"group": "reg-vm", "label": "reg_vm_bitwise:f1", "dll": LAB_DIR / "toy_reg_vm.dll", "fn": "reg_vm_bitwise_func", "args": [BW_A, BW_B, 1], "bits": 32, "write_hwid": False},
        {"group": "reg-vm", "label": "reg_vm_bitwise:f2", "dll": LAB_DIR / "toy_reg_vm.dll", "fn": "reg_vm_bitwise_func", "args": [BW_A, BW_B, 2], "bits": 32, "write_hwid": False},
        {"group": "nested-vm", "label": "nested_vm_mix", "dll": LAB_DIR / "toy_nested_vm_demo.dll", "fn": "nested_vm_mix", "args": [0x12345678], "bits": 32, "write_hwid": False},
        {"group": "nested-vm", "label": "nested_vm_bitwise:f0", "dll": LAB_DIR / "toy_nested_vm_demo.dll", "fn": "nested_vm_bitwise", "args": [BW_A, BW_B, 0], "bits": 32, "write_hwid": False},
        {"group": "nested-vm", "label": "nested_vm_bitwise:f1", "dll": LAB_DIR / "toy_nested_vm_demo.dll", "fn": "nested_vm_bitwise", "args": [BW_A, BW_B, 1], "bits": 32, "write_hwid": False},
        {"group": "nested-vm", "label": "nested_vm_bitwise:f2", "dll": LAB_DIR / "toy_nested_vm_demo.dll", "fn": "nested_vm_bitwise", "args": [BW_A, BW_B, 2], "bits": 32, "write_hwid": False},
    ]


def compare_capstone_vs_pe_disasm_cfg() -> dict[str, Any]:
    """Vergleicht Capstone-5-Disassembly gegen `pe_disasm_cfg.py` (`objdump`) auf `obf_bench.dll`."""
    import pe_disasm_cfg as pdc  # noqa: E402

    dll_path = LAB_DIR / "obf_bench.dll"
    pe = load_pe64_image(dll_path, target_base=LOAD_BASE)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    func_names = ("clean_bitwise", "clean_mix", "cff_bitwise", "cff_mix")
    rows: list[dict[str, Any]] = []

    def norm_mn(m: str) -> str:
        # Bekannte objdump-AT&T vs. Intel/Capstone-Aliase getrennt dokumentieren
        return m.lower().strip()

    for fn in func_names:
        _resolved, insns = pdc.disassemble_function(str(dll_path), fn)
        exact_mn = 0
        raw_exact_mn = 0
        diffs: list[dict[str, str]] = []
        for ins in insns:
            va_rel = ins["addr"] - 0x180000000 + LOAD_BASE
            reg = pe.mem.find_region(va_rel, 1)
            if reg is None:
                diffs.append({"va": hex(va_rel), "objdump": ins["mnemonic"], "objdump_raw": ins["raw_mnemonic"], "capstone": "<unmapped>"})
                continue
            off = va_rel - reg.base
            raw_b = bytes(reg.data[off : off + 15])
            cs_list = list(md.disasm(raw_b, va_rel, count=1))
            if not cs_list:
                diffs.append({"va": hex(va_rel), "objdump": ins["mnemonic"], "objdump_raw": ins["raw_mnemonic"], "capstone": "<decode_fail>"})
                continue
            cs_mn = cs_list[0].mnemonic
            if norm_mn(ins["raw_mnemonic"]) == norm_mn(cs_mn):
                raw_exact_mn += 1
            if norm_mn(ins["mnemonic"]) == norm_mn(cs_mn):
                exact_mn += 1
            else:
                diffs.append({"va": hex(va_rel), "objdump": ins["mnemonic"], "objdump_raw": ins["raw_mnemonic"], "capstone": cs_mn})

        total = len(insns)
        rows.append(
            {
                "func": fn,
                "insn_count": total,
                "exact_mnemonic_matches": exact_mn,
                "raw_mnemonic_matches": raw_exact_mn,
                "mnemonic_diff_count": len(diffs),
                "match_pct": round(100.0 * exact_mn / total, 2) if total else 0.0,
                "sample_diffs": diffs[:8],
            }
        )

    tot_i = sum(r["insn_count"] for r in rows)
    tot_eq = sum(r["exact_mnemonic_matches"] for r in rows)
    return {
        "dll": dll_path.name,
        "total_insns": tot_i,
        "total_exact_matches": tot_eq,
        "total_diffs": tot_i - tot_eq,
        "overall_match_pct": round(100.0 * tot_eq / tot_i, 2) if tot_i else 0.0,
        "functions": rows,
    }


def run_benchmark(target: str = "all", compare_stdlib: bool = True) -> dict[str, Any]:
    """Fuehrt die gewaehlten Unicorn/Capstone-Benchmarks (optional mit Stdlib-Abgleich) aus."""
    selected = _build_cases() if target == "all" else [c for c in _build_cases() if c["group"] == target]
    rows: list[dict[str, Any]] = []
    pe_cache: dict[Path, LoadedPE64] = {}

    for c in selected:
        dll_p: Path = c["dll"]
        if dll_p not in pe_cache:
            pe_cache[dll_p] = load_pe64_image(dll_p, target_base=LOAD_BASE)
        pe = pe_cache[dll_p]
        if c["write_hwid"]:
            pe.mem.write(HEAP_STR_VA, HWID_BYTES)

        uc_res = run_unicorn_case(pe, c["fn"], c["args"], ret_bits=c["bits"], bench_iters=100)
        row: dict[str, Any] = {
            "group": c["group"],
            "label": c["label"],
            "dll": dll_p.name,
            "fn": c["fn"],
            "uc_rax_hex": uc_res["rax_hex"],
            "uc_rax_traced_match": uc_res["rax_traced_match"],
            "uc_callee_ok": uc_res["callee_saved_ok"],
            "uc_steps": uc_res["uc_steps"],
            "uc_jit_single_ms": uc_res["uc_jit_single_ms"],
            "uc_jit_batch_ms": uc_res["uc_jit_batch_ms"],
            "uc_traced_ms": uc_res["uc_traced_ms"],
            "trace_sample": uc_res["trace_sample"],
        }
        if compare_stdlib:
            py_res = _run_stdlib_baseline(c["group"], pe, c["fn"], c["args"], c["bits"])
            row["stdlib_rax_hex"] = py_res["rax_hex"]
            row["stdlib_callee_ok"] = py_res["callee_saved_ok"]
            row["stdlib_steps"] = py_res["stdlib_steps"]
            row["stdlib_ms"] = py_res["stdlib_ms"]
            row["rax_parity"] = (uc_res["rax"] == py_res["rax"])
            row["steps_parity"] = (uc_res["uc_steps"] == py_res["stdlib_steps"])
            row["speedup_jit_vs_stdlib"] = round(py_res["stdlib_ms"] / uc_res["uc_jit_batch_ms"], 1) if uc_res["uc_jit_batch_ms"] > 0 else None
            row["speedup_traced_vs_stdlib"] = round(py_res["stdlib_ms"] / uc_res["uc_traced_ms"], 2) if uc_res["uc_traced_ms"] > 0 else None
        rows.append(row)

    disasm_cmp = compare_capstone_vs_pe_disasm_cfg()
    return {
        "schema": "re_lab.unicorn_capstone_backend.v1",
        "available": True,
        "unicorn_version": unicorn.__version__,
        "capstone_version": capstone.__version__,
        "target": target,
        "compare_stdlib": compare_stdlib,
        "rows": rows,
        "disasm_compare": disasm_cmp,
        "summary": {
            "case_count": len(rows),
            "all_uc_callee_ok": all(r["uc_callee_ok"] for r in rows),
            "all_uc_trace_match": all(r["uc_rax_traced_match"] for r in rows),
            "all_rax_parity": all(r["rax_parity"] for r in rows) if compare_stdlib else None,
            "all_steps_parity": all(r["steps_parity"] for r in rows) if compare_stdlib else None,
            "total_uc_steps": sum(r["uc_steps"] for r in rows),
            "total_stdlib_ms": round(sum(r["stdlib_ms"] for r in rows), 2) if compare_stdlib else None,
            "total_uc_jit_batch_ms": round(sum(r["uc_jit_batch_ms"] for r in rows), 3),
            "total_uc_traced_ms": round(sum(r["uc_traced_ms"] for r in rows), 2),
            "overall_jit_speedup": (
                round(sum(r["stdlib_ms"] for r in rows) / sum(r["uc_jit_batch_ms"] for r in rows), 1)
                if compare_stdlib and sum(r["uc_jit_batch_ms"] for r in rows) > 0
                else None
            ),
        },
    }


def _print_text(rep: dict[str, Any]) -> None:
    """Gibt die Benchmark-Matrix lesbar auf stdout aus."""
    print(f"=== Unicorn {rep['unicorn_version']} + Capstone {rep['capstone_version']} vs. Stdlib ===")
    hdr = f"{'Fall':<22} {'Steps':>6} {'Stdlib ms':>10} {'UC JIT ms':>10} {'UC Tr ms':>9} {'Speedup':>8}  Parity"
    print(hdr)
    print("-" * len(hdr))
    for r in rep["rows"]:
        sp = f"{r['speedup_jit_vs_stdlib']:.1f}x" if r.get("speedup_jit_vs_stdlib") is not None else "-"
        sm = f"{r['stdlib_ms']:.3f}" if "stdlib_ms" in r else "-"
        par = f"rax={int(r.get('rax_parity', True))} stp={int(r.get('steps_parity', True))} abi={int(r['uc_callee_ok'])}"
        print(f"{r['label']:<22} {r['uc_steps']:6d} {sm:>10} {r['uc_jit_batch_ms']:10.4f} {r['uc_traced_ms']:9.3f} {sp:>8}  {par}")
    dc = rep["disasm_compare"]
    print(f"\nCapstone vs. pe_disasm_cfg (obf_bench.dll): {dc['total_exact_matches']}/{dc['total_insns']} exakte Mnemonics ({dc['overall_match_pct']:.2f}%)")
    for f in dc["functions"]:
        print(f"  {f['func']:<14} {f['exact_mnemonic_matches']}/{f['insn_count']} ({f['match_pct']:.2f}%) diffs={f['mnemonic_diff_count']}")
    s = rep["summary"]
    print(f"\nGesamt: {s['case_count']} Faelle | total_steps={s['total_uc_steps']} | jit_speedup={s['overall_jit_speedup']}x | rax_parity={s['all_rax_parity']} steps_parity={s['all_steps_parity']}")


def main(argv: Optional[list[str]] = None) -> int:
    """CLI-Einstiegspunkt mit automatischer Delegation an `.venv/bin/python -B`."""
    ap = argparse.ArgumentParser(description="Unicorn-2-JIT & Capstone-5 Backend vs. Stdlib-Emulator.")
    ap.add_argument("--target", choices=("all",) + TARGET_GROUPS, default="all")
    ap.add_argument("--compare-stdlib", action="store_true", help="Vergleicht gegen Pure-Python-Emulatoren")
    ap.add_argument("--no-venv", action="store_true", help="Keine automatische Delegation an .venv/bin/python")
    ap.add_argument("--json", action="store_true", help="Strukturierte JSON-Ausgabe")
    args = ap.parse_args(argv)

    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if not UC_CS_AVAILABLE:
        if not args.no_venv and VENV_PYTHON.is_file():
            return subprocess.run([str(VENV_PYTHON), "-B", str(Path(__file__).resolve()), *raw_argv]).returncode
        payload = {"available": False, "python": sys.executable, "venv_found": VENV_PYTHON.is_file()}
        print(json.dumps(payload, indent=2) if args.json else "unicorn/capstone nicht verfuegbar")
        return 0

    rep = run_benchmark(target=args.target, compare_stdlib=args.compare_stdlib)
    if args.json:
        print(json.dumps(rep, indent=2, ensure_ascii=False))
    else:
        _print_text(rep)
    s = rep["summary"]
    ok = s["all_uc_callee_ok"] and s["all_uc_trace_match"]
    if args.compare_stdlib:
        ok = ok and bool(s["all_rax_parity"]) and bool(s["all_steps_parity"])
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
