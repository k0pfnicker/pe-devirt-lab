#!/usr/bin/env python3
"""PE64 .rsrc tree parser (RT_VERSION/RT_MANIFEST/RT_RCDATA) & live Win32 API
emulator (FindResourceA / SizeofResource / LoadResource / LockResource) — Wave 19.

Parses the real 3-level binary IMAGE_RESOURCE_DIRECTORY tree via Python 3 stdlib
(struct), decodes VS_FIXEDFILEINFO + StringFileInfo, RT_MANIFEST XML, and
RT_RCDATA metadata/entropy, and serves FindResourceA/SizeofResource/LoadResource/
LockResource EXCLUSIVELY from that parsed tree (zero hardcoded payload bytes!).

Zero VMProtect disassembly, zero offensive APIs, zero anti-debug tricks, zero pip.
"""

from __future__ import annotations

import argparse
import json
import math
import re
import struct
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

from mini_x64_emu import (  # noqa: E402
    EmulationLimitError,
    MiniX64Emulator,
    MockCallContext,
    REG64_NAMES,
    U64_MASK,
)
from win_pe_emu_harness import (  # noqa: E402
    HarnessError,
    LoadedPE64,
    Win32MockEnv,
    load_pe64_image,
)

RT_NAMES = {
    1: "RT_CURSOR",
    2: "RT_BITMAP",
    3: "RT_ICON",
    4: "RT_MENU",
    5: "RT_DIALOG",
    6: "RT_STRING",
    9: "RT_ACCELERATOR",
    10: "RT_RCDATA",
    11: "RT_MESSAGETABLE",
    12: "RT_GROUP_CURSOR",
    14: "RT_GROUP_ICON",
    16: "RT_VERSION",
    24: "RT_MANIFEST",
}

HRSRC_BASE = 0x00007FFF00400000
DLL_PROCESS_ATTACH = 1


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    ent = -sum((c / n) * math.log2(c / n) for c in counts.values())
    return round(ent, 4) + 0.0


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
        if va <= rva < va + max(vsize, rsize):
            off = roff + (rva - va)
            if off < roff + rsize:
                return off
    raise HarnessError(f"Unmapped RVA 0x{rva:x}")


def _align4(val: int) -> int:
    return (val + 3) & ~3


def _read_utf16z(buf: bytes, off: int, end: int) -> Tuple[str, int]:
    pos = off
    while pos + 2 <= end:
        ch = struct.unpack_from("<H", buf, pos)[0]
        pos += 2
        if ch == 0:
            return buf[off : pos - 2].decode("utf-16le", errors="replace"), pos
    return buf[off:end].decode("utf-16le", errors="replace"), end


def parse_version_info(blob: bytes) -> Dict[str, Any]:
    """Decodes Windows VS_VERSIONINFO (VS_FIXEDFILEINFO + StringFileInfo)."""
    if len(blob) < 6:
        return {}
    w_len, w_val_len, _w_type = struct.unpack_from("<HHH", blob, 0)
    end = min(len(blob), w_len)
    key, pos = _read_utf16z(blob, 6, end)
    if key != "VS_VERSION_INFO":
        return {"root_key": key}
    pos = _align4(pos)
    fixed: Dict[str, Any] = {}
    if w_val_len >= 52 and pos + 52 <= end:
        sig, struc_ver, fv_ms, fv_ls, pv_ms, pv_ls = struct.unpack_from("<IIIIII", blob, pos)
        if sig == 0xFEEF04BD:
            fixed = {
                "signature": f"0x{sig:08x}",
                "struct_version": f"{struc_ver >> 16}.{struc_ver & 0xFFFF}",
                "file_version": f"{fv_ms >> 16}.{fv_ms & 0xFFFF}.{fv_ls >> 16}.{fv_ls & 0xFFFF}",
                "product_version": f"{pv_ms >> 16}.{pv_ms & 0xFFFF}.{pv_ls >> 16}.{pv_ls & 0xFFFF}",
            }
        pos = _align4(pos + w_val_len)

    strings: Dict[str, str] = {}
    while pos + 6 <= end:
        c_len, c_val_len, _c_type = struct.unpack_from("<HHH", blob, pos)
        if c_len < 6:
            break
        c_end = min(end, pos + c_len)
        c_key, c_pos = _read_utf16z(blob, pos + 6, c_end)
        c_pos = _align4(c_pos)
        if c_key == "StringFileInfo":
            t_pos = c_pos
            while t_pos + 6 <= c_end:
                t_len, _t_vlen, _t_type = struct.unpack_from("<HHH", blob, t_pos)
                if t_len < 6:
                    break
                t_end = min(c_end, t_pos + t_len)
                _lang, s_pos = _read_utf16z(blob, t_pos + 6, t_end)
                s_pos = _align4(s_pos)
                while s_pos + 6 <= t_end:
                    s_len, s_vlen, _s_type = struct.unpack_from("<HHH", blob, s_pos)
                    if s_len < 6:
                        break
                    s_end = min(t_end, s_pos + s_len)
                    sk, v_pos = _read_utf16z(blob, s_pos + 6, s_end)
                    v_pos = _align4(v_pos)
                    if s_vlen > 0 and v_pos < s_end:
                        val_bytes = blob[v_pos : min(s_end, v_pos + s_vlen * 2)]
                        sv = val_bytes.decode("utf-16le", errors="replace").rstrip("\x00")
                    else:
                        sv = ""
                    strings[sk] = sv
                    s_pos = _align4(s_end)
                t_pos = _align4(t_end)
        pos = _align4(c_end)
    return {"fixed_file_info": fixed, "string_file_info": strings}


def parse_manifest_excerpt(blob: bytes) -> Dict[str, Any]:
    text = blob.decode("utf-8", errors="replace").strip()
    m_id = re.search(r"<assemblyIdentity\b([^>]+)/?>", text)
    attrs: Dict[str, str] = {}
    if m_id:
        for k, v in re.findall(r'(\w+)="([^"]*)"', m_id.group(1)):
            attrs[k] = v
    return {
        "length": len(blob),
        "assembly_identity": attrs,
        "xml_excerpt": text[:240],
    }


def _read_dir_string(data: bytes, rsrc_off: int, rel_off: int) -> str:
    off = rsrc_off + rel_off
    char_len = struct.unpack_from("<H", data, off)[0]
    raw = data[off + 2 : off + 2 + char_len * 2]
    return raw.decode("utf-16le", errors="replace")


def parse_rsrc_tree(dll_bytes: bytes) -> Dict[str, Any]:
    """Parses the real 3-level binary PE64 .rsrc IMAGE_RESOURCE_DIRECTORY tree."""
    e_lfanew = struct.unpack_from("<I", dll_bytes, 0x3C)[0]
    opt_off = e_lfanew + 24
    if struct.unpack_from("<H", dll_bytes, opt_off)[0] != 0x20B:
        raise HarnessError("Expected PE32+ binary")
    rsrc_rva, rsrc_size = struct.unpack_from("<II", dll_bytes, opt_off + 112 + 2 * 8)
    if rsrc_rva == 0 or rsrc_size < 16:
        raise HarnessError("Missing or empty .rsrc directory")
    secs = _pe_sections(dll_bytes)
    rsrc_off = _rva_to_off(secs, rsrc_rva)

    leaves: List[Dict[str, Any]] = []
    named_entry_count = 0

    def walk(dir_rel: int, path: List[Union[int, str]], is_named_flags: List[bool]) -> Dict[str, Any]:
        nonlocal named_entry_count
        off = rsrc_off + dir_rel
        chars, stamp, maj, minor, num_named, num_ids = struct.unpack_from("<IIHHHH", dll_bytes, off)
        total = num_named + num_ids
        children = []
        for idx in range(total):
            name_or_id, offset_to_data = struct.unpack_from("<II", dll_bytes, off + 16 + idx * 8)
            is_named = bool(name_or_id & 0x80000000)
            if is_named:
                named_entry_count += 1
                key: Union[int, str] = _read_dir_string(dll_bytes, rsrc_off, name_or_id & 0x7FFFFFFF)
            else:
                key = name_or_id
            is_dir = bool(offset_to_data & 0x80000000)
            target_rel = offset_to_data & 0x7FFFFFFF
            if is_dir:
                children.append({
                    "key": key,
                    "name_is_string": is_named,
                    "is_directory": True,
                    "node": walk(target_rel, [*path, key], [*is_named_flags, is_named]),
                })
            else:
                leaf_off = rsrc_off + target_rel
                data_rva, data_sz, code_page, reserved = struct.unpack_from("<IIII", dll_bytes, leaf_off)
                raw_off = _rva_to_off(secs, data_rva)
                blob = dll_bytes[raw_off : raw_off + data_sz]
                r_type = path[0] if len(path) >= 1 else None
                r_name = path[1] if len(path) >= 2 else None
                r_lang = key
                leaf_info: Dict[str, Any] = {
                    "type_key": r_type,
                    "type_name": RT_NAMES.get(r_type, str(r_type)) if isinstance(r_type, int) else str(r_type),
                    "name_key": r_name,
                    "name_is_string": is_named_flags[1] if len(is_named_flags) >= 2 else False,
                    "lang_id": r_lang,
                    "data_rva": data_rva,
                    "data_rva_hex": f"0x{data_rva:x}",
                    "size": data_sz,
                    "code_page": code_page,
                    "reserved": reserved,
                    "entropy": _shannon_entropy(blob),
                    "raw_hex_preview": blob[:16].hex(),
                }
                if r_type == 16:
                    leaf_info["decoded_version_info"] = parse_version_info(blob)
                elif r_type == 24:
                    leaf_info["decoded_manifest"] = parse_manifest_excerpt(blob)
                leaves.append(leaf_info)
                children.append({
                    "key": key,
                    "name_is_string": is_named,
                    "is_directory": False,
                    "data_entry": leaf_info,
                })
        return {
            "dir_offset": f"0x{dir_rel:x}",
            "num_named": num_named,
            "num_ids": num_ids,
            "version": f"{maj}.{minor}",
            "children": children,
        }

    tree = walk(0, [], [])
    return {
        "rsrc_rva": f"0x{rsrc_rva:x}",
        "rsrc_size": rsrc_size,
        "named_entry_count": named_entry_count,
        "leaf_count": len(leaves),
        "leaves": leaves,
        "tree": tree,
    }


def _norm_key(val: Union[int, str]) -> Union[int, str]:
    return val.upper() if isinstance(val, str) else int(val)


class RsrcMockEnv(Win32MockEnv):
    """Serves FindResourceA/SizeofResource/LoadResource/LockResource strictly
    from the parsed PE64 .rsrc directory tree (no hardcoded payload bytes!)."""

    def __init__(self, loaded_base: int, parsed_rsrc: Dict[str, Any]) -> None:
        super().__init__()
        self.loaded_base = loaded_base
        self.by_type_name: Dict[Tuple[Union[int, str], Union[int, str]], Dict[str, Any]] = {}
        self.handles: Dict[int, Dict[str, Any]] = {}
        self.timeline: List[Dict[str, Any]] = []
        self.step_ref: List[int] = [0]
        for idx, leaf in enumerate(parsed_rsrc["leaves"]):
            t_key = _norm_key(leaf["type_key"])
            n_key = _norm_key(leaf["name_key"])
            if (t_key, n_key) not in self.by_type_name:
                hrsrc = HRSRC_BASE + idx * 0x10
                rec = {**leaf, "hrsrc": hrsrc, "data_va": loaded_base + leaf["data_rva"]}
                self.by_type_name[(t_key, n_key)] = rec
                self.handles[hrsrc] = rec

    def _decode_res_arg(self, ctx: MockCallContext, val: int) -> Union[int, str]:
        if val < 0x10000:
            return val & 0xFFFF
        return ctx.mem.read_cstr(val)

    def _log(self, api: str, args: Dict[str, Any], ret: int) -> None:
        self.call_log.append(f"KERNEL32.dll!{api}")
        self.timeline.append({
            "seq": len(self.timeline) + 1,
            "step": self.step_ref[0],
            "api": api,
            "args": args,
            "ret": f"0x{ret:x}",
        })

    def dispatch(self, dll: str, symbol: str, ctx: MockCallContext) -> None:
        if dll.lower() == "kernel32.dll" and symbol == "FindResourceA":
            hmod = ctx.get_arg(0)
            lp_name = self._decode_res_arg(ctx, ctx.get_arg(1))
            lp_type = self._decode_res_arg(ctx, ctx.get_arg(2))
            leaf = self.by_type_name.get((_norm_key(lp_type), _norm_key(lp_name)))
            ret = leaf["hrsrc"] if leaf else 0
            self._log(symbol, {"hModule": f"0x{hmod:x}", "lpName": lp_name, "lpType": lp_type}, ret)
            ctx.set_ret(ret)
            return

        if dll.lower() == "kernel32.dll" and symbol == "SizeofResource":
            hmod = ctx.get_arg(0)
            hrsrc = ctx.get_arg(1)
            leaf = self.handles.get(hrsrc)
            ret = leaf["size"] if leaf else 0
            self._log(symbol, {"hModule": f"0x{hmod:x}", "hResInfo": f"0x{hrsrc:x}"}, ret)
            ctx.set_ret(ret)
            return

        if dll.lower() == "kernel32.dll" and symbol == "LoadResource":
            hmod = ctx.get_arg(0)
            hrsrc = ctx.get_arg(1)
            leaf = self.handles.get(hrsrc)
            ret = leaf["data_va"] if leaf else 0
            self._log(symbol, {"hModule": f"0x{hmod:x}", "hResInfo": f"0x{hrsrc:x}"}, ret)
            ctx.set_ret(ret)
            return

        if dll.lower() == "kernel32.dll" and symbol == "LockResource":
            hglob = ctx.get_arg(0)
            self._log(symbol, {"hResData": f"0x{hglob:x}"}, hglob)
            ctx.set_ret(hglob)
            return

        super().dispatch(dll, symbol, ctx)


class RsrcEmulator(MiniX64Emulator):
    def __init__(self, pe: LoadedPE64, env: RsrcMockEnv) -> None:
        super().__init__(pe, env)
        self.rsrc_env = env

    def step(self, step_idx: int, record_trace: bool) -> Any:
        instr_va = self.rip
        buf = self._fetch_window(instr_va)
        pos = 0
        rex_w = rex_r = rex_x = rex_b = 0
        has_rex = False
        if len(buf) >= 2 and 0x40 <= buf[0] <= 0x4F:
            rex = buf[0]
            has_rex = True
            rex_w = (rex >> 3) & 1
            rex_r = (rex >> 2) & 1
            rex_x = (rex >> 1) & 1
            rex_b = rex & 1
            pos = 1
        # 0F B7 /r: movzx r32/64, r/m16 (`MAKEINTRESOURCEA`)
        if pos + 2 <= len(buf) and buf[pos] == 0x0F and buf[pos + 1] == 0xB7:
            reg_idx, _, src_op, next_pos = self._decode_modrm(
                buf, pos + 2, instr_va, rex_r, rex_x, rex_b, 16, has_rex
            )
            next_rip = instr_va + next_pos
            src_op = self._finalize_rip_mem(src_op, next_rip)
            val = self._read_op(src_op) & 0xFFFF
            self.mem.fetch(instr_va, next_pos)
            self.regs[REG64_NAMES[reg_idx]] = val
            self.rip = next_rip
            return None
        return super().step(step_idx, record_trace)

    def call_export(self, entry_va: int, args: Tuple[int, ...] = (), max_steps: int = 5000) -> Dict[str, Any]:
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

        tl_start = len(self.rsrc_env.timeline)
        self.rip = entry_va
        steps = 0
        while self.rip != self.pe.ret_sentinel:
            if steps >= max_steps:
                raise EmulationLimitError(f"Exceeded {max_steps} steps at 0x{entry_va:x}")
            self.rsrc_env.step_ref[0] = steps
            self.step(steps, record_trace=False)
            steps += 1

        callee_ok = all(self.regs[k] == v for k, v in saved_init.items()) and (
            self.regs["rsp"] == rsp_start + 8
        )
        return {
            "entry_va": f"0x{entry_va:x}",
            "exit_va": f"0x{self.rip:x}",
            "ret_u32": self.regs["rax"] & 0xFFFFFFFF,
            "ret_hex": f"0x{self.regs['rax'] & 0xFFFFFFFF:08x}",
            "x64_steps": steps,
            "callee_saved_ok": callee_ok,
            "api_timeline": self.rsrc_env.timeline[tl_start:],
        }


def run_rsrc_demo(dll_path: Path = _THIS_DIR / "toy_rsrc_demo.dll", base: int = 0x200000000) -> Dict[str, Any]:
    dll_bytes = dll_path.read_bytes()
    parsed = parse_rsrc_tree(dll_bytes)
    pe = load_pe64_image(dll_path, target_base=base)
    env = RsrcMockEnv(pe.loaded_base, parsed)
    emu = RsrcEmulator(pe, env)

    # Locate DllMain from PE AddressOfEntryPoint or known minimal entry; here invoke DllMain directly via symbol-free .pdata or g_hinst setup:
    e_lfanew = struct.unpack_from("<I", dll_bytes, 0x3C)[0]
    ep_rva = struct.unpack_from("<I", dll_bytes, e_lfanew + 24 + 16)[0]
    # Run DllMain via .pdata / g_hinst (entry_point is DllMainCRTStartup, DllMain sets g_hinst)
    # Locate g_hinst address straight from rsrc_get_size's RIP-relative load: `mov rcx, [rip+disp]` at +0x0d
    get_size_va = pe.exports["rsrc_get_size"]
    insns = pe.mem.read(get_size_va, 0x20)
    disp = struct.unpack_from("<i", insns, 0x10)[0]
    g_hinst_va = get_size_va + 0x14 + disp
    pe.mem.write_u64(g_hinst_va, pe.loaded_base)

    calls = {
        "rsrc_get_size_101": emu.call_export(pe.exports["rsrc_get_size"], (101,)),
        "rsrc_read_and_hash_101": emu.call_export(pe.exports["rsrc_read_and_hash"], (101,)),
        "rsrc_get_size_999_missing": emu.call_export(pe.exports["rsrc_get_size"], (999,)),
        "rsrc_read_and_hash_999_missing": emu.call_export(pe.exports["rsrc_read_and_hash"], (999,)),
    }

    # Public copy without massive nested tree indentation bloat
    return {
        "schema": "re_lab.rsrc_api_timeline.v1",
        "dll": dll_path.name,
        "loaded_base": f"0x{pe.loaded_base:x}",
        "entry_point_rva": f"0x{ep_rva:x}",
        "g_hinst_va": f"0x{g_hinst_va:x}",
        "relocs_applied": pe.relocs_applied,
        "null_page_mapped": pe.mem.find_region(0, 1) is not None,
        "rsrc": {
            "rsrc_rva": parsed["rsrc_rva"],
            "rsrc_size": parsed["rsrc_size"],
            "named_entry_count": parsed["named_entry_count"],
            "leaf_count": parsed["leaf_count"],
            "leaves": parsed["leaves"],
        },
        "calls": calls,
        "callee_saved_ok": all(c["callee_saved_ok"] for c in calls.values()),
    }


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(description="PE64 .rsrc parser & live Win32 API emulator")
    p.add_argument("--dll", type=Path, default=_THIS_DIR / "toy_rsrc_demo.dll")
    p.add_argument("--base", type=lambda s: int(s, 0), default=0x200000000)
    p.add_argument("--write-json", type=Path, default=None)
    p.add_argument("--json", action="store_true")
    args = p.parse_args(argv)

    try:
        rep = run_rsrc_demo(args.dll, args.base)
        if args.write_json is not None:
            args.write_json.parent.mkdir(parents=True, exist_ok=True)
            args.write_json.write_text(json.dumps(rep, indent=2) + "\n", encoding="utf-8")
        if args.json:
            print(json.dumps(rep, indent=2))
        else:
            r = rep["rsrc"]
            print(
                f"=== PE64 .rsrc Parser & API Emu ({rep['dll']}) rsrc={r['rsrc_rva']} "
                f"({r['rsrc_size']} B) leaves={r['leaf_count']} named={r['named_entry_count']} "
                f"callee={'OK' if rep['callee_saved_ok'] else 'BAD'} ==="
            )
            for lf in r["leaves"]:
                print(
                    f"  LEAF {lf['type_name']:<12} name={lf['name_key']!r:<10} "
                    f"named={str(lf['name_is_string']):<5} lang=0x{lf['lang_id']:04x} "
                    f"rva={lf['data_rva_hex']} size={lf['size']:3d}B ent={lf['entropy']:.4f}"
                )
            for k, c in rep["calls"].items():
                print(
                    f"  CALL {k:<30} -> {c['ret_hex']} ({c['ret_u32']}) "
                    f"apis={len(c['api_timeline'])} steps={c['x64_steps']} "
                    f"callee={'OK' if c['callee_saved_ok'] else 'BAD'}"
                )
        return 0
    except HarnessError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
