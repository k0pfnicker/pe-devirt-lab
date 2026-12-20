#!/usr/bin/env python3
"""Generic `.rdata` lookup-table & `.text` hash-constant scanner + Unicorn-2 check (Wave 32).

Detects standard and near-match lookup tables purely algorithmically (NO
hardcoded 256-entry blobs, ZERO `glob()`/`rglob()`):
  - `CRC32_IEEE` (`0xEDB88320`, 1024 B) & `CRC32_IEEE_MODIFIED` (`1..4` diffs
    with exact diff index, stored/expected words, and XOR mask).
  - `CRC32C_CASTAGNOLI` (`0x82F63B78`, 1024 B) & `CRC32C_MODIFIED`.
  - `BASE64_STD` (64-byte RFC 4648 alphabet).
  - `.text` immediate constants via **Capstone 5** (`detail=True`), e.g.
    `FNV-1a` (`0x811c9dc5`, `0x01000193`, 64-bit variants), CRC polynomials,
    and golden-ratio / mixing primes.

Also runs live **Unicorn 2.1.4** verification on `re_lab/toy_tables_demo.dll`
@ `0x200000000` (`DIR64`, Null-Page unmapped, `callee_saved_ok=True`):
  - `calc_crc32("123456789") == 0xCBF43926`
  - `calc_crc32c("123456789") == 0xE3069283`
  - `calc_crc32_mod("123456789") == 0x075E39B8` (`!= 0xCBF43926`)
  - `encode_b64("RE-Lab!") == "UkUtTGFiIQ=="`
and confirms `0` false positives on the 1-KB pseudorandom decoy table.

Zero VMProtect disassembly, zero offensive APIs, zero pip installs.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import struct
import subprocess
import sys
import time
import zlib
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

_THIS_DIR = Path(__file__).resolve().parent
_ROOT_DIR = _THIS_DIR.parent
_VENV_PY = _ROOT_DIR / ".venv" / "bin" / "python"
DEFAULT_DLL = _THIS_DIR / "toy_tables_demo.dll"

FIXED_SUMMARY_DLLS: Tuple[Path, ...] = (
    _THIS_DIR / "toy_tables_demo.dll",
    _THIS_DIR / "api_hash_demo.dll",
    _THIS_DIR / "toy_rsrc_demo.dll",
    _ROOT_DIR / "vmp_c_demo_sdk.dll",
)

KNOWN_TEXT_CONSTANTS: Dict[int, str] = {
    0x811C9DC5: "FNV1A_32_OFFSET_BASIS",
    0x01000193: "FNV1A_32_PRIME",
    0xCBF29CE484222325: "FNV1A_64_OFFSET_BASIS",
    0x100000001B3: "FNV1A_64_PRIME",
    0xEDB88320: "CRC32_IEEE_POLY",
    0x82F63B78: "CRC32C_CASTAGNOLI_POLY",
    0x9E3779B9: "GOLDEN_RATIO_32",
    0x9E3779B1: "MIX_PRIME_32",
}

BASE64_STD = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
U32_MASK = 0xFFFFFFFF
U64_MASK = (1 << 64) - 1


def _ensure_venv(argv: Optional[Sequence[str]] = None) -> Optional[int]:
    """Re-executes via project `.venv/bin/python -B` when Capstone/Unicorn is absent."""
    if os.environ.get("RE_LAB_NO_VENV_REEXEC") == "1":
        return None
    try:
        import capstone  # noqa: F401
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


def generate_crc32_table(poly: int) -> List[int]:
    """Generates the standard 256-entry reflected CRC32 table for `poly`."""
    tbl: List[int] = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = ((c >> 1) ^ poly) if (c & 1) else (c >> 1)
        tbl.append(c & U32_MASK)
    return tbl


def run_crc_ref(table: Sequence[int], data: bytes) -> int:
    """Computes reflected CRC32 over `data` using a 256-entry lookup table."""
    c = U32_MASK
    for b in data:
        c = table[(c ^ b) & 0xFF] ^ (c >> 8)
    return (c ^ U32_MASK) & U32_MASK


def scan_rdata_tables(data: bytes, *, max_diffs: int = 4) -> List[Dict[str, Any]]:
    """Scans `.rdata` for exact and near-match CRC32/CRC32C tables and Base64 alphabets."""
    if str(_THIS_DIR) not in sys.path:
        sys.path.insert(0, str(_THIS_DIR))
    import capstone_cfg_builder as ccb

    pe = ccb._parse_pe_layout(data)
    rdata = next((s for s in pe["sections"] if s["name"] == ".rdata"), None)
    if rdata is None or rdata["rsize"] == 0:
        return []
    raw_start = rdata["roff"]
    raw_end = min(len(data), raw_start + rdata["rsize"])
    blob = data[raw_start:raw_end]
    rdata_rva = rdata["va"]

    refs: Sequence[Tuple[str, List[int], int]] = (
        ("CRC32_IEEE", generate_crc32_table(0xEDB88320), 0xEDB88320),
        ("CRC32C_CASTAGNOLI", generate_crc32_table(0x82F63B78), 0x82F63B78),
    )

    findings: List[Dict[str, Any]] = []
    tbl_bytes = 256 * 4
    # Quick anchor scan: compare 4-byte-aligned 1024-byte windows using first 4 words as prefilter
    for off in range(0, max(0, len(blob) - tbl_bytes + 1), 4):
        w0, w1, w2, w3 = struct.unpack_from("<4I", blob, off)
        for label, ref_tbl, poly in refs:
            # At least 2 of the first 4 words must match to pass fast prefilter
            hits4 = (
                (w0 == ref_tbl[0])
                + (w1 == ref_tbl[1])
                + (w2 == ref_tbl[2])
                + (w3 == ref_tbl[3])
            )
            if hits4 < 2:
                continue
            words = struct.unpack_from("<256I", blob, off)
            diffs = [
                {
                    "index": idx,
                    "expected": f"0x{ref_tbl[idx]:08x}",
                    "stored": f"0x{words[idx]:08x}",
                    "xor_mask": f"0x{(words[idx] ^ ref_tbl[idx]):08x}",
                }
                for idx in range(256)
                if words[idx] != ref_tbl[idx]
            ]
            if len(diffs) == 0:
                findings.append({
                    "kind": label,
                    "exact": True,
                    "polynomial": f"0x{poly:08x}",
                    "section": ".rdata",
                    "rva": f"0x{rdata_rva + off:x}",
                    "file_offset": f"0x{raw_start + off:x}",
                    "size_bytes": tbl_bytes,
                    "diff_count": 0,
                    "diffs": [],
                })
            elif len(diffs) <= max_diffs:
                findings.append({
                    "kind": f"{label}_MODIFIED",
                    "exact": False,
                    "polynomial": f"0x{poly:08x}",
                    "section": ".rdata",
                    "rva": f"0x{rdata_rva + off:x}",
                    "file_offset": f"0x{raw_start + off:x}",
                    "size_bytes": tbl_bytes,
                    "diff_count": len(diffs),
                    "diffs": diffs,
                })

    # Standard Base64 alphabet scan inside .rdata
    pos = blob.find(BASE64_STD)
    while pos != -1:
        findings.append({
            "kind": "BASE64_ALPHABET",
            "exact": True,
            "section": ".rdata",
            "rva": f"0x{rdata_rva + pos:x}",
            "file_offset": f"0x{raw_start + pos:x}",
            "size_bytes": len(BASE64_STD),
            "diff_count": 0,
            "diffs": [],
        })
        pos = blob.find(BASE64_STD, pos + 1)
    return findings


def scan_text_constants(data: bytes) -> List[Dict[str, Any]]:
    """Uses Capstone 5 (`detail=True`) to detect well-known hash/crypto immediates in `.text`."""
    if str(_THIS_DIR) not in sys.path:
        sys.path.insert(0, str(_THIS_DIR))
    from capstone import CS_ARCH_X86, CS_MODE_64, Cs
    from capstone.x86 import X86_OP_IMM
    import capstone_cfg_builder as ccb

    pe = ccb._parse_pe_layout(data)
    text_sec = next((s for s in pe["sections"] if s["name"] == ".text"), None)
    if text_sec is None or text_sec["rsize"] == 0:
        return []
    raw_start = text_sec["roff"]
    code = data[raw_start : min(len(data), raw_start + text_sec["vsize"])]
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True

    seen: Dict[str, Dict[str, Any]] = {}
    for ins in md.disasm(code, text_sec["va"]):
        for op in ins.operands:
            if op.type != X86_OP_IMM:
                continue
            imm64 = int(op.imm) & U64_MASK
            imm32 = int(op.imm) & U32_MASK
            label = KNOWN_TEXT_CONSTANTS.get(imm64)
            key_val = imm64
            if label is None and imm32 in KNOWN_TEXT_CONSTANTS:
                label = KNOWN_TEXT_CONSTANTS[imm32]
                key_val = imm32
            if label is not None:
                entry = seen.setdefault(
                    label,
                    {
                        "name": label,
                        "value": f"0x{key_val:x}",
                        "hit_count": 0,
                        "sample_rvas": [],
                    },
                )
                entry["hit_count"] += 1
                if len(entry["sample_rvas"]) < 5:
                    entry["sample_rvas"].append(f"0x{ins.address:x}")
    return sorted(seen.values(), key=lambda x: x["name"])


def verify_tables_in_unicorn(dll_path: Path = DEFAULT_DLL, base: int = 0x200000000) -> Dict[str, Any]:
    """Executes `toy_tables_demo.dll` exports live in Unicorn 2 and checks standard vectors."""
    if str(_THIS_DIR) not in sys.path:
        sys.path.insert(0, str(_THIS_DIR))
    from unicorn import (
        UC_ARCH_X86,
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
        UC_X86_REG_R9,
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

    pe = load_pe64_image(dll_path, target_base=base)
    mu = Uc(UC_ARCH_X86, UC_MODE_64)
    for r in pe.mem.regions:
        uprot = (
            (UC_PROT_READ if r.perms & PROT_R else 0)
            | (UC_PROT_WRITE if r.perms & PROT_W else 0)
            | (UC_PROT_EXEC if r.perms & PROT_X else 0)
        )
        mu.mem_map(r.base, r.size, uprot)
        mu.mem_write(r.base, bytes(r.data))

    saved_init = (
        (UC_X86_REG_RBX, 0x1122334455667788),
        (UC_X86_REG_RBP, 0x2233445566778899),
        (UC_X86_REG_RDI, 0x33445566778899AA),
        (UC_X86_REG_RSI, 0x445566778899AABB),
        (UC_X86_REG_R12, 0x5566778899AABBCC),
        (UC_X86_REG_R13, 0x66778899AABBCCDD),
        (UC_X86_REG_R14, 0x778899AABBCCDDEE),
        (UC_X86_REG_R15, 0x8899AABBCCDDEEFF),
    )
    ret_bytes = struct.pack("<Q", pe.ret_sentinel)

    def call_u32(fn_name: str, args: Sequence[int]) -> Tuple[int, bool]:
        """Invokes a PE64 export via MS x64 ABI and verifies callee-saved registers."""
        for rid, val in saved_init:
            mu.reg_write(rid, val)
        for rid in (UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9):
            mu.reg_write(rid, 0)
        for rid, val in zip((UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9), args):
            mu.reg_write(rid, val & U64_MASK)
        mu.mem_write(pe.initial_rsp, ret_bytes)
        mu.reg_write(UC_X86_REG_RSP, pe.initial_rsp)
        mu.emu_start(pe.exports[fn_name], pe.ret_sentinel)
        callee_ok = all(mu.reg_read(rid) == val for rid, val in saved_init) and (
            mu.reg_read(UC_X86_REG_RSP) == pe.initial_rsp + 8
        )
        return mu.reg_read(UC_X86_REG_RAX) & U32_MASK, callee_ok

    in_va = pe.heap_base
    out_va = in_va + 0x100
    msg_crc = b"123456789"
    mu.mem_write(in_va, msg_crc)
    c32, ok1 = call_u32("calc_crc32", (in_va, len(msg_crc)))
    c32c, ok2 = call_u32("calc_crc32c", (in_va, len(msg_crc)))
    c32m, ok3 = call_u32("calc_crc32_mod", (in_va, len(msg_crc)))

    msg_b64 = b"RE-Lab!"
    mu.mem_write(in_va, msg_b64)
    mu.mem_write(out_va, b"\x00" * 64)
    b64_len, ok4 = call_u32("encode_b64", (in_va, len(msg_b64), out_va, 64))
    b64_str = bytes(mu.mem_read(out_va, b64_len)).decode("ascii", errors="replace")
    decoy_val, ok5 = call_u32("decoy_fold", (0,))

    t_ieee = generate_crc32_table(0xEDB88320)
    t_cast = generate_crc32_table(0x82F63B78)
    t_mod = list(t_ieee)
    t_mod[206] ^= 1
    exp_c32 = zlib.crc32(msg_crc) & U32_MASK
    exp_c32c = run_crc_ref(t_cast, msg_crc)
    exp_c32m = run_crc_ref(t_mod, msg_crc)
    exp_b64 = base64.b64encode(msg_b64).decode("ascii")

    all_callee_ok = ok1 and ok2 and ok3 and ok4 and ok5
    vectors_ok = (
        c32 == exp_c32 == 0xCBF43926
        and c32c == exp_c32c == 0xE3069283
        and c32m == exp_c32m
        and c32m != 0xCBF43926
        and b64_str == exp_b64 == "UkUtTGFiIQ=="
    )
    return {
        "dll": dll_path.name,
        "loaded_base": f"0x{base:x}",
        "relocs_applied": pe.relocs_applied,
        "null_page_mapped": pe.mem.find_region(0, 1) is not None,
        "callee_saved_ok": all_callee_ok,
        "calc_crc32": f"0x{c32:08x}",
        "calc_crc32c": f"0x{c32c:08x}",
        "calc_crc32_mod": f"0x{c32m:08x}",
        "encode_b64": b64_str,
        "encode_b64_len": b64_len,
        "decoy_fold_0": f"0x{decoy_val:08x}",
        "vectors_ok": vectors_ok and all_callee_ok,
    }


def scan_dll(dll_path: Path, *, verify_unicorn: bool = False) -> Dict[str, Any]:
    """Scans one PE64 DLL for `.rdata` lookup tables and `.text` hash constants."""
    t0 = time.perf_counter()
    raw = dll_path.read_bytes()
    tables = scan_rdata_tables(raw)
    constants = scan_text_constants(raw)
    uc_check = verify_tables_in_unicorn(dll_path) if verify_unicorn else None
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return {
        "dll": dll_path.name,
        "file_size": len(raw),
        "table_count": len(tables),
        "tables": tables,
        "text_constant_count": len(constants),
        "text_constants": constants,
        "unicorn_verification": uc_check,
        "wall_ms": round(elapsed_ms, 2),
    }


def run_summary() -> Dict[str, Any]:
    """Scans the fixed 4-DLL benchmark list plus live Unicorn-2 verification."""
    rows: List[Dict[str, Any]] = []
    for path in FIXED_SUMMARY_DLLS:
        rows.append(scan_dll(path, verify_unicorn=(path.name == "toy_tables_demo.dll")))

    demo = rows[0]
    kinds = [t["kind"] for t in demo["tables"]]
    mod_entries = [t for t in demo["tables"] if t["kind"] == "CRC32_IEEE_MODIFIED"]
    uc = demo["unicorn_verification"]
    decoy_fp = max(0, len(demo["tables"]) - 4)
    all_ok = (
        set(kinds) == {"CRC32_IEEE", "CRC32C_CASTAGNOLI", "CRC32_IEEE_MODIFIED", "BASE64_ALPHABET"}
        and len(demo["tables"]) == 4
        and decoy_fp == 0
        and len(mod_entries) == 1
        and mod_entries[0]["diff_count"] == 1
        and uc is not None
        and uc["vectors_ok"]
    )
    return {
        "schema": "re_lab.pe_rdata_table_scanner.v1",
        "dll_count": len(rows),
        "decoy_fp": decoy_fp,
        "all_checks_ok": all_ok,
        "dlls": rows,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI entry point supporting `--dll`, `--summary`, `--json`, and `--no-venv`."""
    if "--no-venv" not in (argv if argv is not None else sys.argv[1:]):
        reexec_rc = _ensure_venv(argv)
        if reexec_rc is not None:
            return reexec_rc

    p = argparse.ArgumentParser(description="Generic .rdata lookup-table & .text constant scanner")
    p.add_argument("--dll", type=Path, default=None)
    p.add_argument("--summary", action="store_true", help="Scan the 4 fixed project DLLs + Unicorn check")
    p.add_argument("--no-venv", action="store_true", help="Do not re-exec via project .venv")
    p.add_argument("--json", action="store_true", help="Emit JSON output")
    args = p.parse_args(argv)

    if args.dll is not None:
        rep = scan_dll(args.dll, verify_unicorn=(args.dll.name == "toy_tables_demo.dll"))
        if args.json:
            print(json.dumps(rep, indent=2))
        else:
            print(
                f"=== Table Scanner ({rep['dll']}) | tables={rep['table_count']} "
                f"| text_consts={rep['text_constant_count']} | {rep['wall_ms']:.2f}ms ==="
            )
            for t in rep["tables"]:
                extra = f" diffs={t['diffs']}" if t["diffs"] else ""
                print(f"  TABLE {t['kind']:<22} rva={t['rva']} off={t['file_offset']} sz={t['size_bytes']}B{extra}")
            for c in rep["text_constants"]:
                print(f"  CONST {c['name']:<24} val={c['value']} hits={c['hit_count']}")
        return 0

    rep = run_summary()
    if args.json:
        print(json.dumps(rep, indent=2))
    else:
        print(f"=== PE .rdata Table & Constant Scanner ({rep['dll_count']} fixed DLLs) | decoy_fp={rep['decoy_fp']} | ok={rep['all_checks_ok']} ===")
        for row in rep["dlls"]:
            tk = [t["kind"] for t in row["tables"]]
            ck = [c["name"] for c in row["text_constants"]]
            print(f"  {row['dll']:<22} tables={tk} consts={ck} ({row['wall_ms']:.1f}ms)")
        uc = rep["dlls"][0]["unicorn_verification"]
        if uc is not None:
            print(
                f"  UNICORN toy_tables_demo.dll: crc32={uc['calc_crc32']} crc32c={uc['calc_crc32c']} "
                f"crc32_mod={uc['calc_crc32_mod']} b64={uc['encode_b64']!r} callee={uc['callee_saved_ok']} ok={uc['vectors_ok']}"
            )
    return 0 if rep["all_checks_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
