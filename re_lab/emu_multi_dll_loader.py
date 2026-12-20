#!/usr/bin/env python3
"""Multi-DLL PE32+ export-forwarding and delay-import emulator (Wave 17).

Maps two of our own harmless Windows PE32+ DLLs inside ONE shared strict R/W/X
address space (Null-Page unmapped, separate DIR64 relocations):
  - toy_fwd_proxy.dll    @ 0x200000000 (real export forwarders + real Entry #13)
  - toy_fwd_provider.dll @ 0x210000000 (pure math/hash exports)

Parses real PE32+ Export Directories (detecting Forwarder RVAs strictly inside
[ExportDir.RVA, ExportDir.RVA + ExportDir.Size)), resolves name & ordinal (#N)
forwarders with cycle detection, parses real IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT
(DataDirectory[13] emitted by MinGW dlltool --output-delaylib), and executes
both forwarded exports AND cold/warm calls through proxy_lazy_hash_u32() live
on x86-64 (showing the real delay-IAT slot and hmod patch!).

Zero VMProtect disassembly, zero offensive APIs, zero anti-debug tricks, zero pip.
"""

from __future__ import annotations

import argparse
import json
import struct
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

from mini_x64_emu import (  # noqa: E402
    EmulationLimitError,
    MiniX64Emulator,
    MockCallContext,
    REG64_NAMES,
    U64_MASK,
    _sign_ext,
)
from win_pe_emu_harness import (  # noqa: E402
    HarnessError,
    LoadedPE64,
    Win32MockEnv,
    load_pe64_image,
)

PROXY_BASE = 0x200000000
PROVIDER_BASE = 0x210000000
U128_MASK = (1 << 128) - 1


def _pe_sections(data: bytes) -> List[Tuple[int, int, int, int]]:
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    nsec = struct.unpack_from("<H", data, e_lfanew + 6)[0]
    opt_sz = struct.unpack_from("<H", data, e_lfanew + 20)[0]
    sh_off = e_lfanew + 24 + opt_sz
    out = []
    for i in range(nsec):
        vsize, va, rsize, roff = struct.unpack_from("<IIII", data, sh_off + i * 40 + 8)
        out.append((va, vsize, roff, rsize))
    return out


def _rva_to_off(sections: List[Tuple[int, int, int, int]], rva: int) -> int:
    for va, vsize, roff, rsize in sections:
        span = max(vsize, rsize)
        if va <= rva < va + span:
            off = roff + (rva - va)
            if off < roff + rsize:
                return off
    raise HarnessError(f"Unmapped RVA 0x{rva:x}")


def _read_cstr_bytes(data: bytes, off: int) -> str:
    end = data.index(b"\x00", off)
    return data[off:end].decode("ascii", errors="replace")


def parse_pe_exports(data: bytes, loaded_base: int) -> Dict[str, Any]:
    """Parses PE32+ Export Directory (DataDirectory[0]) including forwarder RVAs."""
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    opt_off = e_lfanew + 24
    if struct.unpack_from("<H", data, opt_off)[0] != 0x20B:
        raise HarnessError("Expected PE32+ binary")
    dd_off = opt_off + 112
    exp_rva, exp_size = struct.unpack_from("<II", data, dd_off)
    if exp_rva == 0 or exp_size < 40:
        return {
            "dll_name": "",
            "loaded_base": loaded_base,
            "export_dir_rva": 0,
            "export_dir_size": 0,
            "ordinal_base": 1,
            "by_name": {},
            "by_ordinal": {},
        }
    secs = _pe_sections(data)
    off = _rva_to_off(secs, exp_rva)
    (
        _chars,
        _stamp,
        _maj,
        _min,
        name_rva,
        ord_base,
        num_funcs,
        num_names,
        eat_rva,
        npt_rva,
        eot_rva,
    ) = struct.unpack_from("<IIHHIIIIIII", data, off)
    dll_name = _read_cstr_bytes(data, _rva_to_off(secs, name_rva))
    eat_off = _rva_to_off(secs, eat_rva)
    npt_off = _rva_to_off(secs, npt_rva) if num_names else 0
    eot_off = _rva_to_off(secs, eot_rva) if num_names else 0

    ord_to_name: Dict[int, str] = {}
    for i in range(num_names):
        n_rva = struct.unpack_from("<I", data, npt_off + i * 4)[0]
        ord_idx = struct.unpack_from("<H", data, eot_off + i * 2)[0]
        ord_to_name[ord_base + ord_idx] = _read_cstr_bytes(data, _rva_to_off(secs, n_rva))

    by_name: Dict[str, Dict[str, Any]] = {}
    by_ordinal: Dict[int, Dict[str, Any]] = {}
    for idx in range(num_funcs):
        fn_rva = struct.unpack_from("<I", data, eat_off + idx * 4)[0]
        if fn_rva == 0:
            continue
        ordinal = ord_base + idx
        is_fwd = exp_rva <= fn_rva < (exp_rva + exp_size)
        entry: Dict[str, Any] = {
            "name": ord_to_name.get(ordinal),
            "ordinal": ordinal,
            "rva": fn_rva,
            "rva_hex": f"0x{fn_rva:x}",
            "is_forwarder": is_fwd,
            "forwarder": _read_cstr_bytes(data, _rva_to_off(secs, fn_rva)) if is_fwd else None,
            "va": None if is_fwd else loaded_base + fn_rva,
            "va_hex": None if is_fwd else f"0x{loaded_base + fn_rva:x}",
        }
        by_ordinal[ordinal] = entry
        if entry["name"]:
            by_name[entry["name"]] = entry

    return {
        "dll_name": dll_name,
        "loaded_base": loaded_base,
        "export_dir_rva": exp_rva,
        "export_dir_size": exp_size,
        "ordinal_base": ord_base,
        "by_name": by_name,
        "by_ordinal": by_ordinal,
    }


def _norm_dll(name: str) -> str:
    low = name.strip().lower()
    return low if low.endswith(".dll") else f"{low}.dll"


def resolve_export(
    modules: Dict[str, Dict[str, Any]],
    dll_name: str,
    target: Union[str, int],
    _visited: Optional[Set[Tuple[str, str]]] = None,
) -> Dict[str, Any]:
    """Resolves exports across DLLs including chained name/ordinal forwarders."""
    visited = set() if _visited is None else _visited
    norm_dll = _norm_dll(dll_name)
    key_spec = f"#{target}" if isinstance(target, int) else target
    node = (norm_dll, key_spec.lower() if not isinstance(target, int) else key_spec)
    if node in visited:
        return {
            "ok": False,
            "status": "cycle_detected",
            "chain": [f"{norm_dll}!{key_spec}"],
            "va": 0,
            "va_hex": "0x0",
        }
    visited.add(node)

    mod = modules.get(norm_dll)
    if mod is None:
        return {
            "ok": False,
            "status": "missing_dll",
            "chain": [f"{norm_dll}!{key_spec}"],
            "va": 0,
            "va_hex": "0x0",
        }

    entry = mod["by_ordinal"].get(target) if isinstance(target, int) else mod["by_name"].get(target)
    if entry is None:
        return {
            "ok": False,
            "status": "missing_export",
            "chain": [f"{mod['dll_name']}!{key_spec}"],
            "va": 0,
            "va_hex": "0x0",
        }

    step_label = f"{mod['dll_name']}!{entry['name'] or f'#{entry['ordinal']}'}"
    if not entry["is_forwarder"]:
        return {
            "ok": True,
            "status": "resolved",
            "is_forwarded": len(visited) > 1,
            "chain": [step_label],
            "target_dll": mod["dll_name"],
            "target_ordinal": entry["ordinal"],
            "target_rva": entry["rva_hex"],
            "va": entry["va"],
            "va_hex": entry["va_hex"],
        }

    fwd = entry["forwarder"]
    if "." not in fwd:
        return {
            "ok": False,
            "status": "malformed_forwarder",
            "chain": [f"{step_label} -> {fwd}"],
            "va": 0,
            "va_hex": "0x0",
        }
    next_dll, next_sym = fwd.rsplit(".", 1)
    next_target: Union[str, int]
    if next_sym.startswith("#") and next_sym[1:].isdigit():
        next_target = int(next_sym[1:])
    else:
        next_target = next_sym

    sub = resolve_export(modules, next_dll, next_target, visited)
    return {**sub, "chain": [step_label, *sub["chain"]]}


def parse_delay_imports(data: bytes, loaded_base: int) -> List[Dict[str, Any]]:
    """Parses real IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT (DataDirectory[13])."""
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    opt_off = e_lfanew + 24
    dd_off = opt_off + 112
    delay_rva, delay_size = struct.unpack_from("<II", data, dd_off + 13 * 8)
    if delay_rva == 0 or delay_size < 32:
        return []
    secs = _pe_sections(data)
    off = _rva_to_off(secs, delay_rva)
    descs = []
    while off + 32 <= len(data):
        gr_attrs, rva_name, rva_hmod, rva_iat, rva_int, rva_biat, rva_uiat, stamp = struct.unpack_from(
            "<IIIIIIII", data, off
        )
        if rva_name == 0 and rva_iat == 0:
            break
        if gr_attrs & 1:
            dll_name = _read_cstr_bytes(data, _rva_to_off(secs, rva_name))
            int_off = _rva_to_off(secs, rva_int)
            thunks = []
            idx = 0
            while int_off + (idx + 1) * 8 <= len(data):
                val = struct.unpack_from("<Q", data, int_off + idx * 8)[0]
                if val == 0:
                    break
                if val & (1 << 63):
                    thunks.append({"index": idx, "by_ordinal": True, "ordinal": val & 0xFFFF, "iat_slot_va": f"0x{loaded_base + rva_iat + idx * 8:x}"})
                else:
                    name = _read_cstr_bytes(data, _rva_to_off(secs, val + 2))
                    thunks.append({"index": idx, "by_ordinal": False, "name": name, "iat_slot_va": f"0x{loaded_base + rva_iat + idx * 8:x}"})
                idx += 1
            descs.append({
                "delay_dir_rva": f"0x{delay_rva:x}",
                "delay_dir_size": delay_size,
                "gr_attrs": gr_attrs,
                "dll_name": dll_name,
                "rva_hmod": f"0x{rva_hmod:x}",
                "va_hmod": f"0x{loaded_base + rva_hmod:x}",
                "rva_iat": f"0x{rva_iat:x}",
                "va_iat": f"0x{loaded_base + rva_iat:x}",
                "rva_int": f"0x{rva_int:x}",
                "thunks": thunks,
            })
        off += 32
    return descs


def ref_prov_hash_u32(x: int) -> int:
    x &= 0xFFFFFFFF
    x ^= x >> 16
    x = (x * 0x7FEB352D) & 0xFFFFFFFF
    x ^= x >> 15
    x = (x * 0x846CA68B) & 0xFFFFFFFF
    x ^= x >> 16
    return x


def ref_prov_mix_u64(a: int, b: int) -> int:
    m = 0xFFFFFFFFFFFFFFFF
    h = ((a & m) ^ (((b & m) * 0x9E3779B97F4A7C15) & m)) & m
    h ^= h >> 30
    h = (h * 0xBF58476D1CE4E5B9) & m
    h ^= h >> 27
    h = (h * 0x94D049BB133111EB) & m
    h ^= h >> 31
    return h


class MultiDllMockEnv(Win32MockEnv):
    """Handles LoadLibraryA / GetProcAddress across mapped PE32+ modules."""

    def __init__(self, modules: Dict[str, Dict[str, Any]]) -> None:
        super().__init__()
        self.modules = modules
        self.base_to_name = {m["loaded_base"]: m["dll_name"] for m in modules.values()}
        self.events: List[Dict[str, Any]] = []

    def dispatch(self, dll: str, symbol: str, ctx: MockCallContext) -> None:
        if dll.lower() == "kernel32.dll" and symbol == "LoadLibraryA":
            name_ptr = ctx.get_arg(0)
            name = ctx.mem.read_cstr(name_ptr) if name_ptr else ""
            mod = self.modules.get(_norm_dll(name)) if name else None
            ret = mod["loaded_base"] if mod else 0
            self.call_log.append(f"{dll}!{symbol}({name})")
            self.events.append({"api": "LoadLibraryA", "dll": name, "ret": f"0x{ret:x}"})
            ctx.set_ret(ret)
            return

        if dll.lower() == "kernel32.dll" and symbol == "GetProcAddress":
            hmod = ctx.get_arg(0) & U64_MASK
            sym_ptr = ctx.get_arg(1) & U64_MASK
            dll_name = self.base_to_name.get(hmod, "")
            target: Union[str, int]
            if sym_ptr < 0x10000:
                target = sym_ptr
            else:
                target = ctx.mem.read_cstr(sym_ptr)
            res = resolve_export(self.modules, dll_name, target) if dll_name else {"ok": False, "status": "unknown_hmod", "va": 0, "va_hex": "0x0", "chain": []}
            self.call_log.append(f"{dll}!{symbol}({dll_name},{target})")
            self.events.append({
                "api": "GetProcAddress",
                "dll": dll_name,
                "symbol": f"#{target}" if isinstance(target, int) else target,
                "status": res["status"],
                "ret": res["va_hex"],
                "chain": res["chain"],
            })
            ctx.set_ret(res["va"])
            return

        if dll.lower() == "kernel32.dll" and symbol == "GetLastError":
            ctx.set_ret(0)
            return

        super().dispatch(dll, symbol, ctx)


class MultiDllX64Emulator(MiniX64Emulator):
    """Adds minimal opcodes used by MinGW __tailMerge / __delayLoadHelper2 & prov_mix_u64."""

    def __init__(self, pe: LoadedPE64, env: MultiDllMockEnv) -> None:
        super().__init__(pe, env)
        self.multi_env = env
        self.xmm = [0] * 16

    def _read_xmm_or_mem128(self, buf: bytes, pos: int, instr_va: int, rex_r: int, rex_x: int, rex_b: int) -> Tuple[int, Any, int]:
        reg_idx, _, op_rm, next_pos = self._decode_modrm(buf, pos, instr_va, rex_r, rex_x, rex_b, 64, True)
        next_rip = instr_va + next_pos
        op_rm = self._finalize_rip_mem(op_rm, next_rip)
        return reg_idx, op_rm, next_pos

    def step(self, step_idx: int, record_trace: bool) -> Any:
        instr_va = self.rip
        buf = self._fetch_window(instr_va)
        pos = 0
        p66 = False
        while pos < len(buf) and buf[pos] == 0x66:
            p66 = True
            pos += 1
        rex_w = rex_r = rex_x = rex_b = 0
        has_rex = False
        if pos < len(buf) and 0x40 <= buf[pos] <= 0x4F:
            rex = buf[pos]
            has_rex = True
            rex_w = (rex >> 3) & 1
            rex_r = (rex >> 2) & 1
            rex_x = (rex >> 1) & 1
            rex_b = rex & 1
            pos += 1

        if pos < len(buf):
            op = buf[pos]
            # 66 0F EF /r: pxor xmm, xmm/m128
            if p66 and op == 0x0F and pos + 1 < len(buf) and buf[pos + 1] == 0xEF:
                dst_idx, src_op, next_pos = self._read_xmm_or_mem128(buf, pos + 2, instr_va, rex_r, rex_x, rex_b)
                next_rip = instr_va + next_pos
                if hasattr(src_op, "addr"):
                    src_val = int.from_bytes(self.mem.read(src_op.addr, 16), "little")
                else:
                    src_val = self.xmm[src_op.idx]
                self.mem.fetch(instr_va, next_pos)
                self.xmm[dst_idx] = (self.xmm[dst_idx] ^ src_val) & U128_MASK
                self.rip = next_rip
                return None
            # 0F 29 /r (movaps m128, xmm) | 0F 11 /r (movups m128, xmm)
            if op == 0x0F and pos + 1 < len(buf) and buf[pos + 1] in (0x29, 0x11):
                src_idx, dst_op, next_pos = self._read_xmm_or_mem128(buf, pos + 2, instr_va, rex_r, rex_x, rex_b)
                next_rip = instr_va + next_pos
                self.mem.fetch(instr_va, next_pos)
                if hasattr(dst_op, "addr"):
                    self.mem.write(dst_op.addr, self.xmm[src_idx].to_bytes(16, "little"))
                else:
                    self.xmm[dst_op.idx] = self.xmm[src_idx]
                self.rip = next_rip
                return None
            # 0F 28 /r (movaps xmm, m128) | 0F 10 /r (movups xmm, m128)
            if op == 0x0F and pos + 1 < len(buf) and buf[pos + 1] in (0x28, 0x10):
                dst_idx, src_op, next_pos = self._read_xmm_or_mem128(buf, pos + 2, instr_va, rex_r, rex_x, rex_b)
                next_rip = instr_va + next_pos
                self.mem.fetch(instr_va, next_pos)
                if hasattr(src_op, "addr"):
                    self.xmm[dst_idx] = int.from_bytes(self.mem.read(src_op.addr, 16), "little")
                else:
                    self.xmm[dst_idx] = self.xmm[src_op.idx]
                self.rip = next_rip
                return None
            # 48 87 /r: xchg r/m64, r64
            if op == 0x87 and has_rex and rex_w:
                reg_idx, _, dst_op, next_pos = self._decode_modrm(buf, pos + 1, instr_va, rex_r, rex_x, rex_b, 64, True)
                next_rip = instr_va + next_pos
                dst_op = self._finalize_rip_mem(dst_op, next_rip)
                self.mem.fetch(instr_va, next_pos)
                old_dst = self._read_op(dst_op)
                old_reg = self.get_reg(reg_idx, 64, True)
                self._write_op(dst_op, old_reg)
                self.regs[REG64_NAMES[reg_idx]] = old_dst & U64_MASK
                self.rip = next_rip
                return None
            # F6 /0 ib: test r/m8, imm8
            if op == 0xF6:
                reg_ext, _, dst_op, next_pos = self._decode_modrm(buf, pos + 1, instr_va, 0, rex_x, rex_b, 8, has_rex)
                if (reg_ext & 7) == 0 and next_pos + 1 <= len(buf):
                    imm8 = buf[next_pos]
                    next_pos += 1
                    next_rip = instr_va + next_pos
                    dst_op = self._finalize_rip_mem(dst_op, next_rip)
                    self.mem.fetch(instr_va, next_pos)
                    self._exec_alu("and", self._read_op(dst_op) & 0xFF, imm8, 8)
                    self.rip = next_rip
                    return None
            # C7 /0 id: mov r/m32/64, imm32
            if op == 0xC7 and not p66:
                op_bits = 64 if rex_w else 32
                reg_ext, _, dst_op, next_pos = self._decode_modrm(buf, pos + 1, instr_va, 0, rex_x, rex_b, op_bits, has_rex)
                if (reg_ext & 7) == 0 and next_pos + 4 <= len(buf):
                    imm32 = struct.unpack_from("<I", buf, next_pos)[0]
                    next_pos += 4
                    next_rip = instr_va + next_pos
                    dst_op = self._finalize_rip_mem(dst_op, next_rip)
                    val = (_sign_ext(imm32, 32) & U64_MASK) if op_bits == 64 else imm32
                    self.mem.fetch(instr_va, next_pos)
                    self._write_op(dst_op, val)
                    self.rip = next_rip
                    return None
            # E8 rel32: call rel32
            if op == 0xE8 and pos == 0 and len(buf) >= 5:
                rel32 = _sign_ext(struct.unpack_from("<I", buf, 1)[0], 32)
                fallthrough = instr_va + 5
                self.mem.fetch(instr_va, 5)
                self._push64(fallthrough)
                self.rip = (fallthrough + rel32) & U64_MASK
                return None
            # 0F AF /r: imul r, r/m
            if op == 0x0F and pos + 1 < len(buf) and buf[pos + 1] == 0xAF and not p66:
                op_bits = 64 if rex_w else 32
                mask = (1 << op_bits) - 1
                reg_idx, _, src_op, next_pos = self._decode_modrm(buf, pos + 2, instr_va, rex_r, rex_x, rex_b, op_bits, has_rex)
                next_rip = instr_va + next_pos
                src_op = self._finalize_rip_mem(src_op, next_rip)
                lhs = self.get_reg(reg_idx, op_bits, has_rex)
                rhs = self._read_op(src_op)
                res = (lhs * rhs) & mask
                self.mem.fetch(instr_va, next_pos)
                self.regs[REG64_NAMES[reg_idx]] = res if op_bits == 64 else (res & 0xFFFFFFFF)
                self.rip = next_rip
                return None
            # F7 /2: not r/m
            if op == 0xF7 and not p66:
                op_bits = 64 if rex_w else 32
                mask = (1 << op_bits) - 1
                reg_ext, _, dst_op, next_pos = self._decode_modrm(buf, pos + 1, instr_va, 0, rex_x, rex_b, op_bits, has_rex)
                if (reg_ext & 7) == 2:
                    next_rip = instr_va + next_pos
                    dst_op = self._finalize_rip_mem(dst_op, next_rip)
                    self.mem.fetch(instr_va, next_pos)
                    self._write_op(dst_op, (~self._read_op(dst_op)) & mask)
                    self.rip = next_rip
                    return None
            # 25 imm32: and eax, imm32 | 35 imm32: xor eax, imm32
            if op in (0x25, 0x35) and pos == 0 and len(buf) >= 5:
                imm32 = struct.unpack_from("<I", buf, 1)[0]
                self.mem.fetch(instr_va, 5)
                alu = "and" if op == 0x25 else "xor"
                self.regs["rax"] = self._exec_alu(alu, self.regs["rax"] & 0xFFFFFFFF, imm32, 32)
                self.rip = instr_va + 5
                return None
            # FF /4: jmp r/m64 (delay-import thunk `jmp [rip+disp]`)
            if op == 0xFF and not p66:
                reg_ext, _, dst_op, next_pos = self._decode_modrm(buf, pos + 1, instr_va, 0, rex_x, rex_b, 64, True)
                if (reg_ext & 7) == 4:
                    next_rip = instr_va + next_pos
                    dst_op = self._finalize_rip_mem(dst_op, next_rip)
                    target = self._read_op(dst_op) & U64_MASK
                    self.mem.fetch(instr_va, next_pos)
                    self.rip = target
                    return None
        return super().step(step_idx, record_trace)

    def call_va(self, entry_va: int, args: Tuple[int, ...] = (), max_steps: int = 5000) -> Dict[str, Any]:
        self.regs = {name: 0 for name in REG64_NAMES}
        self.rflags = 0x202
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
        for rname, val in zip(("rcx", "rdx", "r8", "r9"), args):
            self.regs[rname] = val & U64_MASK
        rsp_start = self.pe.initial_rsp
        self.regs["rsp"] = rsp_start
        self.pe.mem.write_u64(rsp_start, self.pe.ret_sentinel)

        self.rip = entry_va
        steps = 0
        while self.rip != self.pe.ret_sentinel:
            if steps >= max_steps:
                raise EmulationLimitError(f"Exceeded {max_steps} steps at 0x{entry_va:x}")
            self.step(steps, record_trace=False)
            steps += 1

        callee_ok = all(self.regs[k] == v for k, v in saved_init.items()) and (
            self.regs["rsp"] == rsp_start + 8
        )
        return {
            "entry_va": f"0x{entry_va:x}",
            "exit_va": f"0x{self.rip:x}",
            "rax_u64": self.regs["rax"] & U64_MASK,
            "rax_u32": self.regs["rax"] & 0xFFFFFFFF,
            "x64_steps": steps,
            "callee_saved_ok": callee_ok,
        }


def run_multi_dll_demo(
    proxy_path: Path = _THIS_DIR / "toy_fwd_proxy.dll",
    provider_path: Path = _THIS_DIR / "toy_fwd_provider.dll",
    proxy_base: int = PROXY_BASE,
    provider_base: int = PROVIDER_BASE,
) -> Dict[str, Any]:
    proxy_bytes = proxy_path.read_bytes()
    prov_bytes = provider_path.read_bytes()

    proxy_pe = load_pe64_image(proxy_path, target_base=proxy_base)
    prov_pe = load_pe64_image(provider_path, target_base=provider_base)

    # Map provider DLL sections into proxy_pe's single shared R/W/X address space
    prov_end = provider_base + prov_pe.size_of_image
    mapped_prov_regions = 0
    for r in prov_pe.mem.regions:
        if provider_base <= r.base < prov_end:
            proxy_pe.mem.map_region(r.base, r.size, r.perms, f"prov:{r.name}", bytes(r.data))
            mapped_prov_regions += 1

    proxy_exports = parse_pe_exports(proxy_bytes, proxy_base)
    prov_exports = parse_pe_exports(prov_bytes, provider_base)
    modules = {
        _norm_dll(proxy_exports["dll_name"]): proxy_exports,
        _norm_dll(prov_exports["dll_name"]): prov_exports,
    }
    delay_descs = parse_delay_imports(proxy_bytes, proxy_base)
    if not delay_descs:
        raise HarnessError("Expected real IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT in toy_fwd_proxy.dll")
    d0 = delay_descs[0]
    va_hmod = int(d0["va_hmod"], 16)
    va_iat = int(d0["va_iat"], 16)

    env = MultiDllMockEnv(modules)
    emu = MultiDllX64Emulator(proxy_pe, env)

    # 1. Direct export forwarders resolved across DLL boundary
    res_hash = resolve_export(modules, "toy_fwd_proxy.dll", "fwd_hash_u32")
    res_mix = resolve_export(modules, "toy_fwd_proxy.dll", "fwd_mix_u64")
    if not (res_hash["ok"] and res_mix["ok"]):
        raise HarnessError(f"Forwarder resolution failed: {res_hash}, {res_mix}")

    arg_h = 0x12345678
    call_fwd_hash = emu.call_va(res_hash["va"], args=(arg_h,))
    arg_a, arg_b = 0x1122334455667788, 0xCAFEBABEDEADBEEF
    call_fwd_mix = emu.call_va(res_mix["va"], args=(arg_a, arg_b))

    # 2. Delay-load wrapper: cold call (triggers __tailMerge -> __delayLoadHelper2 -> patch)
    lazy_entry = proxy_pe.exports["proxy_lazy_hash_u32"]
    hmod_before = proxy_pe.mem.read_u64(va_hmod)
    iat_before = proxy_pe.mem.read_u64(va_iat)
    ev_before = len(env.events)
    arg_c1 = 0x12345678
    call_lazy_cold = emu.call_va(lazy_entry, args=(arg_c1,))
    cold_events = env.events[ev_before:]
    hmod_after_cold = proxy_pe.mem.read_u64(va_hmod)
    iat_after_cold = proxy_pe.mem.read_u64(va_iat)

    # 3. Delay-load wrapper: warm call (uses patched delay-IAT slot directly!)
    ev_mid = len(env.events)
    arg_c2 = 0xDEADBEEF
    call_lazy_warm = emu.call_va(lazy_entry, args=(arg_c2,))
    warm_events = env.events[ev_mid:]

    exp_hash = ref_prov_hash_u32(arg_h)
    exp_mix = ref_prov_mix_u64(arg_a, arg_b)
    exp_lazy_1 = ref_prov_hash_u32(arg_c1) ^ 0x5A5A5A5A
    exp_lazy_2 = ref_prov_hash_u32(arg_c2) ^ 0x5A5A5A5A

    return {
        "schema": "re_lab.multi_dll_forward_trace.v1",
        "proxy": {
            "dll": proxy_path.name,
            "loaded_base": f"0x{proxy_base:x}",
            "relocs_applied": proxy_pe.relocs_applied,
            "export_dir_rva": f"0x{proxy_exports['export_dir_rva']:x}",
            "export_dir_size": proxy_exports["export_dir_size"],
            "delay_imports": delay_descs,
        },
        "provider": {
            "dll": provider_path.name,
            "loaded_base": f"0x{provider_base:x}",
            "relocs_applied": prov_pe.relocs_applied,
            "mapped_regions": mapped_prov_regions,
            "export_dir_rva": f"0x{prov_exports['export_dir_rva']:x}",
            "export_dir_size": prov_exports["export_dir_size"],
        },
        "null_page_mapped": proxy_pe.mem.find_region(0, 1) is not None,
        "forwarders": {
            "fwd_hash_u32": {
                **res_hash,
                "arg": f"0x{arg_h:x}",
                "result": f"0x{call_fwd_hash['rax_u32']:08x}",
                "expected": f"0x{exp_hash:08x}",
                "ok": call_fwd_hash["rax_u32"] == exp_hash,
                "x64_steps": call_fwd_hash["x64_steps"],
                "callee_saved_ok": call_fwd_hash["callee_saved_ok"],
            },
            "fwd_mix_u64": {
                **res_mix,
                "args": [f"0x{arg_a:016x}", f"0x{arg_b:016x}"],
                "result": f"0x{call_fwd_mix['rax_u64']:016x}",
                "expected": f"0x{exp_mix:016x}",
                "ok": call_fwd_mix["rax_u64"] == exp_mix,
                "x64_steps": call_fwd_mix["x64_steps"],
                "callee_saved_ok": call_fwd_mix["callee_saved_ok"],
            },
        },
        "delay_load": {
            "wrapper_export": "proxy_lazy_hash_u32",
            "wrapper_va": f"0x{lazy_entry:x}",
            "hmod_slot_va": f"0x{va_hmod:x}",
            "iat_slot_va": f"0x{va_iat:x}",
            "hmod_before": f"0x{hmod_before:x}",
            "iat_before": f"0x{iat_before:x}",
            "hmod_after_cold": f"0x{hmod_after_cold:x}",
            "iat_after_cold": f"0x{iat_after_cold:x}",
            "cold_call": {
                "arg": f"0x{arg_c1:x}",
                "result": f"0x{call_lazy_cold['rax_u32']:08x}",
                "expected": f"0x{exp_lazy_1:08x}",
                "ok": call_lazy_cold["rax_u32"] == exp_lazy_1,
                "x64_steps": call_lazy_cold["x64_steps"],
                "callee_saved_ok": call_lazy_cold["callee_saved_ok"],
                "resolver_events": cold_events,
            },
            "warm_call": {
                "arg": f"0x{arg_c2:x}",
                "result": f"0x{call_lazy_warm['rax_u32']:08x}",
                "expected": f"0x{exp_lazy_2:08x}",
                "ok": call_lazy_warm["rax_u32"] == exp_lazy_2,
                "x64_steps": call_lazy_warm["x64_steps"],
                "callee_saved_ok": call_lazy_warm["callee_saved_ok"],
                "resolver_events": warm_events,
            },
        },
        "callee_saved_ok": all((
            call_fwd_hash["callee_saved_ok"],
            call_fwd_mix["callee_saved_ok"],
            call_lazy_cold["callee_saved_ok"],
            call_lazy_warm["callee_saved_ok"],
        )),
    }


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(description="Multi-DLL PE32+ forwarder & delay-load emulator")
    p.add_argument("--proxy", type=Path, default=_THIS_DIR / "toy_fwd_proxy.dll")
    p.add_argument("--provider", type=Path, default=_THIS_DIR / "toy_fwd_provider.dll")
    p.add_argument("--write-json", type=Path, default=None)
    p.add_argument("--json", action="store_true")
    args = p.parse_args(argv)

    try:
        rep = run_multi_dll_demo(args.proxy, args.provider)
        if args.write_json is not None:
            args.write_json.parent.mkdir(parents=True, exist_ok=True)
            args.write_json.write_text(json.dumps(rep, indent=2) + "\n", encoding="utf-8")
        if args.json:
            print(json.dumps(rep, indent=2))
        else:
            dl = rep["delay_load"]
            print(
                f"=== Multi-DLL Forward & Delay-Load | proxy={rep['proxy']['loaded_base']} "
                f"(relocs={rep['proxy']['relocs_applied']}) | provider={rep['provider']['loaded_base']} "
                f"(relocs={rep['provider']['relocs_applied']}) | callee={'OK' if rep['callee_saved_ok'] else 'BAD'} ==="
            )
            for name, f in rep["forwarders"].items():
                print(f"  FWD  {name}: {' -> '.join(f['chain'])} = {f['result']} [ok={f['ok']}] steps={f['x64_steps']}")
            print(f"  DELAY slot {dl['iat_slot_va']}: {dl['iat_before']} -> {dl['iat_after_cold']} (hmod {dl['hmod_before']} -> {dl['hmod_after_cold']})")
            print(f"  COLD  proxy_lazy_hash_u32({dl['cold_call']['arg']}) = {dl['cold_call']['result']} [ok={dl['cold_call']['ok']}] steps={dl['cold_call']['x64_steps']} events={len(dl['cold_call']['resolver_events'])}")
            print(f"  WARM  proxy_lazy_hash_u32({dl['warm_call']['arg']}) = {dl['warm_call']['result']} [ok={dl['warm_call']['ok']}] steps={dl['warm_call']['x64_steps']} events={len(dl['warm_call']['resolver_events'])}")
        return 0
    except HarnessError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
