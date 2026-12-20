#!/usr/bin/env python3
"""PE64 code-cave & .patch-section detour patcher with live re-emulation (Wave 20).

Patches a copy of our own harmless source DLL (default: toy_fwd_provider.dll,
export `prov_hash_u32` — NEVER mutating the source file!) in two modes:
  - `cave`:    places a 25-byte RIP-relative trampoline inside the real zero-byte
               code cave at the end of `.text` (extending VirtualSize strictly
               within SizeOfRawData).
  - `section`: appends a properly aligned executable `.patch` section (RX, no W+X!)
               at the 512-byte-aligned end of file (preserving COFF symbols).

Installs a 5-byte `jmp rel32` detour on a verified non-RIP-relative instruction
boundary, increments an 8-byte call counter in `.data` writable slack while
preserving RCX/RDX/R8/R9/RFLAGS, replays the displaced prologue bytes, and jumps
back to the continuation. Recalculates PE CheckSum, audits integrity via
pe_integrity_and_clone_cluster.py (read-only), and re-emulates Original vs. Patched
LIVE on x86-64 at BOTH 0x200000000 and relocated 0x300000000.

Zero VMProtect disassembly, zero offensive/anti-debug tricks, zero pip packages.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

from mini_x64_emu import (  # noqa: E402
    EmulationLimitError,
    MiniX64Emulator,
    REG64_NAMES,
    U64_MASK,
)
from pe_integrity_and_clone_cluster import audit_pe_bytes  # noqa: E402
from win_pe_emu_harness import (  # noqa: E402
    HarnessError,
    LoadedPE64,
    Win32MockEnv,
    load_pe64_image,
)

DEFAULT_DLL = _THIS_DIR / "toy_fwd_provider.dll"
DEFAULT_FUNC = "prov_hash_u32"
TEST_INPUTS = (0x12345678, 0xDEADBEEF, 0x00000001, 0xCAFEBABE)


class DetourError(HarnessError):
    """Raised cleanly when detour preconditions fail (cave, boundary, RIP-rel)."""


def _align_up(val: int, align: int) -> int:
    return (val + align - 1) & ~(align - 1)


def compute_pe_checksum(data: bytes) -> int:
    """Computes standard Microsoft PE32+ CheckSum (16-bit fold + file length)."""
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    cs_off = e_lfanew + 24 + 64
    total = 0
    length = len(data)
    limit = length & ~1
    for i in range(0, limit, 2):
        if i == cs_off or i == cs_off + 2:
            continue
        total += struct.unpack_from("<H", data, i)[0]
        total = (total & 0xFFFF) + (total >> 16)
    if length & 1:
        total += data[-1]
        total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    return (total + length) & 0xFFFFFFFF


def _parse_pe(data: bytes) -> Dict[str, Any]:
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    opt_off = e_lfanew + 24
    if struct.unpack_from("<H", data, opt_off)[0] != 0x20B:
        raise DetourError("Expected PE32+ binary")
    nsec = struct.unpack_from("<H", data, e_lfanew + 6)[0]
    opt_sz = struct.unpack_from("<H", data, e_lfanew + 20)[0]
    sec_align, file_align = struct.unpack_from("<II", data, opt_off + 32)
    size_of_image = struct.unpack_from("<I", data, opt_off + 56)[0]
    size_of_headers = struct.unpack_from("<I", data, opt_off + 60)[0]
    cs_off = opt_off + 64
    sh_off = opt_off + opt_sz
    sections = []
    for i in range(nsec):
        off = sh_off + i * 40
        name = data[off : off + 8].split(b"\x00", 1)[0].decode("ascii", errors="replace")
        vsize, va, rsize, roff = struct.unpack_from("<IIII", data, off + 8)
        chars = struct.unpack_from("<I", data, off + 36)[0]
        sections.append({
            "index": i,
            "hdr_off": off,
            "name": name,
            "vsize": vsize,
            "va": va,
            "rsize": rsize,
            "roff": roff,
            "chars": chars,
        })
    return {
        "e_lfanew": e_lfanew,
        "opt_off": opt_off,
        "nsec": nsec,
        "sh_off": sh_off,
        "sh_end": sh_off + nsec * 40,
        "sec_align": sec_align,
        "file_align": file_align,
        "size_of_image": size_of_image,
        "size_of_headers": size_of_headers,
        "cs_off": cs_off,
        "sections": sections,
    }


def _rva_to_off(sections: List[Dict[str, Any]], rva: int) -> int:
    for s in sections:
        if s["va"] <= rva < s["va"] + max(s["vsize"], s["rsize"]):
            off = s["roff"] + (rva - s["va"])
            if off < s["roff"] + s["rsize"]:
                return off
    raise DetourError(f"Unmapped RVA 0x{rva:x}")


def _find_export_rva(data: bytes, pe_info: Dict[str, Any], export_name: str) -> int:
    opt_off = pe_info["opt_off"]
    exp_rva, exp_sz = struct.unpack_from("<II", data, opt_off + 112)
    if exp_rva == 0 or exp_sz < 40:
        raise DetourError("No export directory")
    secs = pe_info["sections"]
    off = _rva_to_off(secs, exp_rva)
    _, _, _, _, _, ord_base, _nfuncs, nnames, eat_rva, npt_rva, eot_rva = struct.unpack_from(
        "<IIHHIIIIIII", data, off
    )
    eat_off = _rva_to_off(secs, eat_rva)
    npt_off = _rva_to_off(secs, npt_rva)
    eot_off = _rva_to_off(secs, eot_rva)
    for i in range(nnames):
        n_rva = struct.unpack_from("<I", data, npt_off + i * 4)[0]
        n_off = _rva_to_off(secs, n_rva)
        end = data.index(b"\x00", n_off)
        name = data[n_off:end].decode("ascii", errors="replace")
        if name == export_name:
            ord_idx = struct.unpack_from("<H", data, eot_off + i * 2)[0]
            fn_rva = struct.unpack_from("<I", data, eat_off + ord_idx * 4)[0]
            if exp_rva <= fn_rva < exp_rva + exp_sz:
                raise DetourError(f"Export {export_name} is a forwarder, cannot detour")
            return fn_rva
    raise DetourError(f"Export not found: {export_name}")


def _decode_safe_prologue(code: bytes, min_bytes: int = 5) -> Tuple[int, List[str]]:
    """Checks instruction boundaries & forbids RIP-relative ops inside detour slice.

    Supports common x86-64 prologue encodings (push reg, mov r/m, r, shift r/m, imm8,
    sub rsp, imm8, lea r, [rm]). Fails loudly on unknown or RIP-relative instructions.
    """
    pos = 0
    notes: List[str] = []
    while pos < min_bytes:
        if pos >= len(code):
            raise DetourError("bad_instruction_boundary: truncated prologue")
        start = pos
        has_rex = False
        if 0x40 <= code[pos] <= 0x4F:
            has_rex = True
            pos += 1
        if pos >= len(code):
            raise DetourError("bad_instruction_boundary: dangling REX prefix")
        op = code[pos]
        pos += 1
        if 0x50 <= op <= 0x57:
            notes.append(f"push@{start}")
        elif op in (0x89, 0x8B, 0x8D, 0x31, 0x33, 0x01, 0x29, 0x09, 0x21):
            if pos >= len(code):
                raise DetourError("bad_instruction_boundary: missing ModRM")
            modrm = code[pos]
            pos += 1
            mod = modrm >> 6
            rm = modrm & 7
            if mod == 0 and rm == 5:
                raise DetourError(f"rip_relative_in_prolog at +{start} (op=0x{op:02x})")
            if mod != 3 and rm == 4:
                pos += 1  # SIB byte
            if mod == 1:
                pos += 1
            elif mod == 2 or (mod == 0 and rm == 5):
                pos += 4
            notes.append(f"alu_or_mov_0x{op:02x}@{start}")
        elif op in (0xC1, 0x83):
            if pos + 1 >= len(code):
                raise DetourError("bad_instruction_boundary: missing ModRM/imm8")
            modrm = code[pos]
            pos += 1
            mod = modrm >> 6
            rm = modrm & 7
            if mod == 0 and rm == 5:
                raise DetourError(f"rip_relative_in_prolog at +{start} (op=0x{op:02x})")
            if mod != 3 and rm == 4:
                pos += 1
            if mod == 1:
                pos += 1
            elif mod == 2:
                pos += 4
            pos += 1  # imm8
            notes.append(f"imm8_0x{op:02x}@{start}")
        elif op == 0x90 and not has_rex:
            notes.append(f"nop@{start}")
        else:
            raise DetourError(f"bad_instruction_boundary: unsupported prologue op 0x{op:02x} at +{start}")
    if pos > len(code):
        raise DetourError("bad_instruction_boundary: instruction crosses buffer end")
    return pos, notes


def _build_trampoline(
    tramp_rva: int,
    counter_rva: int,
    displaced_bytes: bytes,
    resume_rva: int,
) -> bytes:
    """Builds 100% position-independent (RIP-relative) counter+replay trampoline."""
    buf = bytearray()
    buf += b"\x9C"  # pushfq
    buf += b"\x50"  # push rax
    lea_end_rva = tramp_rva + len(buf) + 7
    disp_cnt = counter_rva - lea_end_rva
    buf += b"\x48\x8D\x05" + struct.pack("<i", disp_cnt)  # lea rax, [rip + disp_cnt]
    buf += b"\x48\x83\x00\x01"  # add qword ptr [rax], 1
    buf += b"\x58"  # pop rax
    buf += b"\x9D"  # popfq
    buf += displaced_bytes
    jmp_end_rva = tramp_rva + len(buf) + 5
    disp_back = resume_rva - jmp_end_rva
    buf += b"\xE9" + struct.pack("<i", disp_back)  # jmp resume_rva
    return bytes(buf)


def patch_pe_detour(
    src_bytes: bytes,
    *,
    mode: str = "cave",
    export_name: str = DEFAULT_FUNC,
    min_cave_bytes: int = 32,
) -> Tuple[bytes, Dict[str, Any]]:
    """Returns (patched_bytes, metadata) without touching any file on disk."""
    if mode not in ("cave", "section"):
        raise DetourError(f"Unknown mode: {mode}")
    buf = bytearray(src_bytes)
    pe = _parse_pe(bytes(buf))
    func_rva = _find_export_rva(bytes(buf), pe, export_name)
    func_off = _rva_to_off(pe["sections"], func_rva)

    displaced_len, prolog_notes = _decode_safe_prologue(bytes(buf[func_off : func_off + 16]), min_bytes=5)
    displaced_bytes = bytes(buf[func_off : func_off + displaced_len])

    # Locate writable zero slack in .data for 8-byte instrumentation counter (no W+X!)
    data_sec = next((s for s in pe["sections"] if s["name"] == ".data"), None)
    if data_sec is None:
        raise DetourError("Missing .data section for instrumentation counter")
    data_slack_start = _align_up(data_sec["vsize"], 8)
    data_slack_avail = data_sec["rsize"] - data_slack_start
    if data_slack_avail < 8:
        raise DetourError(f"Insufficient .data slack for counter: {data_slack_avail} B")
    counter_rva = data_sec["va"] + data_slack_start
    counter_off = data_sec["roff"] + data_slack_start
    if any(buf[counter_off : counter_off + 8]):
        raise DetourError(".data slack bytes are not zero")
    # Extend .data VirtualSize strictly inside SizeOfRawData
    new_data_vs = max(data_sec["vsize"], data_slack_start + 8)
    struct.pack_into("<I", buf, data_sec["hdr_off"] + 8, new_data_vs)

    text_sec = next((s for s in pe["sections"] if s["name"] == ".text"), None)
    if text_sec is None:
        raise DetourError("Missing .text section")

    cave_avail = max(0, text_sec["rsize"] - text_sec["vsize"])
    if mode == "cave":
        cave_rel = _align_up(text_sec["vsize"], 16)
        cave_avail = max(0, text_sec["rsize"] - cave_rel)
        if cave_avail < min_cave_bytes:
            raise DetourError(
                f"insufficient_code_cave: need {min_cave_bytes} B, have {cave_avail} B in .text"
            )
        tramp_rva = text_sec["va"] + cave_rel
        tramp_off = text_sec["roff"] + cave_rel
        tramp_bytes = _build_trampoline(tramp_rva, counter_rva, displaced_bytes, func_rva + displaced_len)
        if len(tramp_bytes) > cave_avail:
            raise DetourError(f"insufficient_code_cave: trampoline {len(tramp_bytes)} B > {cave_avail} B")
        if any(buf[tramp_off : tramp_off + len(tramp_bytes)]):
            raise DetourError(".text code cave contains non-zero bytes")
        buf[tramp_off : tramp_off + len(tramp_bytes)] = tramp_bytes
        new_text_vs = max(text_sec["vsize"], cave_rel + len(tramp_bytes))
        struct.pack_into("<I", buf, text_sec["hdr_off"] + 8, new_text_vs)
        placement = {
            "section": ".text",
            "cave_available_bytes": cave_avail,
            "new_text_virtual_size": f"0x{new_text_vs:x}",
        }
    else:
        # Append RX `.patch` section after the file tail (preserves COFF symbol table!)
        if pe["sh_end"] + 40 > pe["size_of_headers"]:
            raise DetourError("No free PE section header slot before SizeOfHeaders")
        new_va = _align_up(pe["size_of_image"], pe["sec_align"])
        new_roff = _align_up(len(buf), pe["file_align"])
        if new_roff > len(buf):
            buf += b"\x00" * (new_roff - len(buf))
        tramp_rva = new_va
        tramp_off = new_roff
        tramp_bytes = _build_trampoline(tramp_rva, counter_rva, displaced_bytes, func_rva + displaced_len)
        raw_sz = _align_up(len(tramp_bytes), pe["file_align"])
        padded = tramp_bytes + b"\x00" * (raw_sz - len(tramp_bytes))
        buf += padded

        # Write 40-byte IMAGE_SECTION_HEADER for `.patch` (RX: 0x60000020)
        hdr = struct.pack(
            "<8sIIIIIIHHI",
            b".patch\x00\x00",
            len(tramp_bytes),
            new_va,
            raw_sz,
            new_roff,
            0,
            0,
            0,
            0,
            0x60000020,
        )
        buf[pe["sh_end"] : pe["sh_end"] + 40] = hdr
        new_nsec = pe["nsec"] + 1
        new_soi = _align_up(new_va + len(tramp_bytes), pe["sec_align"])
        struct.pack_into("<H", buf, pe["e_lfanew"] + 6, new_nsec)
        struct.pack_into("<I", buf, pe["opt_off"] + 56, new_soi)
        placement = {
            "section": ".patch",
            "new_number_of_sections": new_nsec,
            "new_size_of_image": f"0x{new_soi:x}",
            "patch_raw_offset": f"0x{new_roff:x}",
            "patch_raw_size": raw_sz,
            "patch_characteristics": "0x60000020",
        }

    # Install 5-byte `jmp rel32` (+ NOPs if displaced_len > 5) at function prologue
    rel32 = tramp_rva - (func_rva + 5)
    detour_bytes = b"\xE9" + struct.pack("<i", rel32) + b"\x90" * (displaced_len - 5)
    buf[func_off : func_off + displaced_len] = detour_bytes

    # Recalculate and store PE32+ CheckSum
    checksum = compute_pe_checksum(bytes(buf))
    struct.pack_into("<I", buf, pe["cs_off"], checksum)

    meta = {
        "mode": mode,
        "export": export_name,
        "func_rva": f"0x{func_rva:x}",
        "displaced_len": displaced_len,
        "displaced_hex": displaced_bytes.hex(),
        "prolog_instructions": prolog_notes,
        "detour_hex": detour_bytes.hex(),
        "trampoline_rva": f"0x{tramp_rva:x}",
        "trampoline_len": len(tramp_bytes),
        "trampoline_hex": tramp_bytes.hex(),
        "resume_rva": f"0x{func_rva + displaced_len:x}",
        "counter_rva": f"0x{counter_rva:x}",
        "patched_checksum": f"0x{checksum:x}",
        "patched_size": len(buf),
        "placement": placement,
    }
    return bytes(buf), meta


class DetourVerifierEmulator(MiniX64Emulator):
    """Adds pushfq (0x9C), popfq (0x9D), and `add qword [r], imm8` (48 83 /0)."""

    def step(self, step_idx: int, record_trace: bool) -> Any:
        instr_va = self.rip
        buf = self._fetch_window(instr_va)
        if buf and buf[0] == 0x9C:
            self.mem.fetch(instr_va, 1)
            self._push64(self.rflags)
            self.rip = instr_va + 1
            return None
        if buf and buf[0] == 0x9D:
            self.mem.fetch(instr_va, 1)
            self.rflags = self._pop64()
            self.rip = instr_va + 1
            return None
        return super().step(step_idx, record_trace)

    def call_u32(self, entry_va: int, arg: int, max_steps: int = 2000) -> Dict[str, Any]:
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
        self.regs["rcx"] = arg & 0xFFFFFFFF
        rsp_start = self.pe.initial_rsp
        self.regs["rsp"] = rsp_start
        self.pe.mem.write_u64(rsp_start, self.pe.ret_sentinel)

        self.rip = entry_va
        steps = 0
        while self.rip != self.pe.ret_sentinel:
            if steps >= max_steps:
                raise EmulationLimitError(f"Exceeded {max_steps} steps")
            self.step(steps, record_trace=False)
            steps += 1

        callee_ok = all(self.regs[k] == v for k, v in saved_init.items()) and (
            self.regs["rsp"] == rsp_start + 8
        )
        return {
            "arg": f"0x{arg & 0xFFFFFFFF:08x}",
            "result": f"0x{self.regs['rax'] & 0xFFFFFFFF:08x}",
            "result_u32": self.regs["rax"] & 0xFFFFFFFF,
            "steps": steps,
            "callee_saved_ok": callee_ok,
        }


def verify_patched_dll(
    orig_path: Path,
    patched_path: Path,
    export_name: str,
    counter_rva: int,
    base: int,
    inputs: Tuple[int, ...] = TEST_INPUTS,
) -> Dict[str, Any]:
    orig_pe = load_pe64_image(orig_path, target_base=base)
    pat_pe = load_pe64_image(patched_path, target_base=base)
    orig_emu = DetourVerifierEmulator(orig_pe, Win32MockEnv())
    pat_emu = DetourVerifierEmulator(pat_pe, Win32MockEnv())

    counter_va = base + counter_rva
    cnt_series = [pat_pe.mem.read_u64(counter_va)]
    results = []
    for x in inputs:
        o = orig_emu.call_u32(orig_pe.exports[export_name], x)
        p = pat_emu.call_u32(pat_pe.exports[export_name], x)
        cnt_after = pat_pe.mem.read_u64(counter_va)
        cnt_series.append(cnt_after)
        results.append({
            "arg": o["arg"],
            "orig": o["result"],
            "patched": p["result"],
            "match": o["result_u32"] == p["result_u32"],
            "orig_steps": o["steps"],
            "patched_steps": p["steps"],
            "callee_saved_ok": o["callee_saved_ok"] and p["callee_saved_ok"],
            "counter_after": cnt_after,
        })
    return {
        "base": f"0x{base:x}",
        "orig_relocs": orig_pe.relocs_applied,
        "patched_relocs": pat_pe.relocs_applied,
        "null_page_mapped": pat_pe.mem.find_region(0, 1) is not None,
        "counter_va": f"0x{counter_va:x}",
        "counter_series": cnt_series,
        "counter_ok": cnt_series == list(range(len(inputs) + 1)),
        "all_match": all(r["match"] for r in results),
        "all_callee_ok": all(r["callee_saved_ok"] for r in results),
        "calls": results,
    }


def run_detour_pipeline(
    src_dll: Path = DEFAULT_DLL,
    *,
    mode: str = "cave",
    export_name: str = DEFAULT_FUNC,
    out_path: Optional[Path] = None,
) -> Dict[str, Any]:
    src_bytes = src_dll.read_bytes()
    src_sha256 = hashlib.sha256(src_bytes).hexdigest()
    patched_bytes, meta = patch_pe_detour(src_bytes, mode=mode, export_name=export_name)
    counter_rva = int(meta["counter_rva"], 16)

    def _finish(target_path: Path) -> Dict[str, Any]:
        target_path.write_bytes(patched_bytes)
        audit = audit_pe_bytes(patched_bytes, target_path.name)
        v_200 = verify_patched_dll(src_dll, target_path, export_name, counter_rva, 0x200000000)
        v_300 = verify_patched_dll(src_dll, target_path, export_name, counter_rva, 0x300000000)
        src_unchanged = hashlib.sha256(src_dll.read_bytes()).hexdigest() == src_sha256
        return {
            "schema": "re_lab.pe_detour_verify.v1",
            "source_dll": src_dll.name,
            "source_sha256": src_sha256,
            "source_unchanged": src_unchanged,
            "patch": meta,
            "integrity_audit": {
                "anomalies": audit["anomalies"],
                "checksum_valid": audit["checksum_ok"],
                "clean": audit["clean"],
            },
            "verify_0x200000000": v_200,
            "verify_0x300000000": v_300,
            "ok": (
                src_unchanged
                and len(audit["anomalies"]) == 0
                and v_200["all_match"] and v_200["counter_ok"] and v_200["all_callee_ok"]
                and v_300["all_match"] and v_300["counter_ok"] and v_300["all_callee_ok"]
            ),
        }

    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        return _finish(out_path)
    with tempfile.TemporaryDirectory(prefix="re_lab_detour_") as td:
        return _finish(Path(td) / f"{src_dll.stem}_{mode}.dll")


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(description="PE64 code-cave / .patch-section detour patcher")
    p.add_argument("--dll", type=Path, default=DEFAULT_DLL)
    p.add_argument("--func", type=str, default=DEFAULT_FUNC)
    p.add_argument("--mode", choices=("cave", "section"), default="cave")
    p.add_argument("--out", type=Path, default=None)
    p.add_argument("--json", action="store_true")
    args = p.parse_args(argv)

    try:
        rep = run_detour_pipeline(args.dll, mode=args.mode, export_name=args.func, out_path=args.out)
        if args.json:
            print(json.dumps(rep, indent=2))
        else:
            pt = rep["patch"]
            print(
                f"=== PE64 Detour [{pt['mode']}] {rep['source_dll']}!{pt['export']} "
                f"tramp={pt['trampoline_rva']} ({pt['trampoline_len']}B in {pt['placement']['section']}) "
                f"cs={pt['patched_checksum']} clean={rep['integrity_audit']['clean']} "
                f"ok={rep['ok']} ==="
            )
            for key in ("verify_0x200000000", "verify_0x300000000"):
                v = rep[key]
                print(
                    f"  @ {v['base']}: match={v['all_match']} callee={v['all_callee_ok']} "
                    f"counter={v['counter_series']} steps={v['calls'][0]['orig_steps']}->{v['calls'][0]['patched_steps']}"
                )
        return 0 if rep["ok"] else 1
    except HarnessError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
