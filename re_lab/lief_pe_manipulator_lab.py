#!/usr/bin/env python3
"""LIEF 1.0.0 `PE.Builder` vs. Stdlib PE64-Rebuild & Unicorn-2 Re-Emulation Lab.

Compares adding an executable detour section (`.patch` vs. `.liefp`) to a copy
of our own harmless `re_lab/toy_fwd_provider.dll` (and checks DataDir
preservation on `toy_tls_demo.dll`, `toy_eh_demo.dll`, and `toy_rsrc_demo.dll`)
without EVER mutating any source DLL on disk:
  1. `stdlib_patch`:      `pe_detour_and_patcher.py --mode section`
  2. `lief_default`:      `lief.PE.Builder` with default `config_t()`
  3. `lief_fixed`:        `lief_default` + fixed `CheckSum` & `PointerToSymbolTable`
  4. `lief_full_rebuild`: `lief.PE.Builder` with `imports=True, exports=True`

Audits every variant with `pe_integrity_and_clone_cluster.py` and `pefile`,
verifies COFF symbol-table validity, DataDirs (`.pdata`, `.reloc`, exports,
TLS callbacks, `.rsrc`), and re-emulates `prov_hash_u32` LIVE in Unicorn 2.1.4
at both `0x200000000` and relocated `0x300000000`.

Zero VMProtect disassembly, zero offensive APIs, zero pip installs.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

_THIS_DIR = Path(__file__).resolve().parent
_ROOT_DIR = _THIS_DIR.parent
_VENV_PY = _ROOT_DIR / ".venv" / "bin" / "python"

SRC_MAIN = _THIS_DIR / "toy_fwd_provider.dll"
SRC_PRESERVATION = (
    _THIS_DIR / "toy_tls_demo.dll",
    _THIS_DIR / "toy_eh_demo.dll",
    _THIS_DIR / "toy_rsrc_demo.dll",
)
TEST_INPUTS = (0x12345678, 0xDEADBEEF, 0x00000001, 0xCAFEBABE)
RET_SENTINEL = 0x7FFF00010000


def _ensure_venv(argv: Optional[Sequence[str]] = None) -> Optional[int]:
    """Re-executes via project `.venv/bin/python -B` when lief/unicorn/pefile are absent."""
    if os.environ.get("RE_LAB_NO_VENV_REEXEC") == "1":
        return None
    try:
        import lief  # noqa: F401
        import pefile  # noqa: F401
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


def _ref_prov_hash_u32(x: int) -> int:
    """Reference implementation matching `toy_fwd_provider.dll:prov_hash_u32`."""
    x &= 0xFFFFFFFF
    x ^= x >> 16
    x = (x * 0x7FEB352D) & 0xFFFFFFFF
    x ^= x >> 15
    x = (x * 0x846CA68B) & 0xFFFFFFFF
    x ^= x >> 16
    return x


def _count_pefile_rsrc_leaves(dir_data: Any) -> int:
    """Recursively counts leaf entries inside a pefile resource directory."""
    total = 0
    for entry in getattr(dir_data, "entries", []):
        if hasattr(entry, "directory"):
            total += _count_pefile_rsrc_leaves(entry.directory)
        elif hasattr(entry, "data"):
            total += 1
    return total


def _inspect_pe_metrics(dll_bytes: bytes, orig_coff_prefix: Optional[bytes], label: str) -> Dict[str, Any]:
    """Audits a PE64 byte buffer using both our stdlib auditor and pefile."""
    if str(_THIS_DIR) not in sys.path:
        sys.path.insert(0, str(_THIS_DIR))
    import pefile
    import pe_integrity_and_clone_cluster as pic

    audit = pic.audit_pe_bytes(dll_bytes, label)
    pe = pefile.PE(data=dll_bytes)
    try:
        ptr_sym = int(pe.FILE_HEADER.PointerToSymbolTable)
        num_sym = int(pe.FILE_HEADER.NumberOfSymbols)
        coff_ok = None
        if orig_coff_prefix is not None and ptr_sym > 0 and ptr_sym + len(orig_coff_prefix) <= len(dll_bytes):
            coff_ok = dll_bytes[ptr_sym : ptr_sym + len(orig_coff_prefix)] == orig_coff_prefix
        exc_count = len(getattr(pe, "DIRECTORY_ENTRY_EXCEPTION", []))
        rsrc_dir = getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None)
        rsrc_leaves = _count_pefile_rsrc_leaves(rsrc_dir) if rsrc_dir else 0
        tls_cbs = 0
        tls_dir = getattr(pe, "DIRECTORY_ENTRY_TLS", None)
        if tls_dir is not None and tls_dir.struct.AddressOfCallBacks:
            cb_rva = int(tls_dir.struct.AddressOfCallBacks) - int(pe.OPTIONAL_HEADER.ImageBase)
            while pe.get_qword_at_rva(cb_rva + tls_cbs * 8) != 0:
                tls_cbs += 1
        return {
            "size": len(dll_bytes),
            "num_sections": int(pe.FILE_HEADER.NumberOfSections),
            "size_of_image": f"0x{int(pe.OPTIONAL_HEADER.SizeOfImage):x}",
            "checksum_stored": audit["checksum_stored"],
            "checksum_computed": audit["checksum_computed"],
            "checksum_ok": bool(audit["checksum_ok"]) and bool(pe.verify_checksum()),
            "pointer_to_symbol_table": f"0x{ptr_sym:x}",
            "number_of_symbols": num_sym,
            "coff_tail_intact_at_ptr": coff_ok,
            "pdata_count": exc_count,
            "reloc_dir64_count": int(audit["reloc_dir64_count"]),
            "export_count": int(audit["export_count"]),
            "tls_callback_count": tls_cbs,
            "rsrc_leaf_count": rsrc_leaves,
            "last_section": pe.sections[-1].Name.rstrip(b"\x00").decode("ascii", errors="replace"),
            "anomalies": audit["anomalies"],
            "clean": bool(audit["clean"]) and (coff_ok is not False),
        }
    finally:
        pe.close()


def _emulate_unicorn(
    dll_path: Path,
    base: int,
    counter_rva: Optional[int],
    inputs: Tuple[int, ...] = TEST_INPUTS,
) -> Dict[str, Any]:
    """Re-emulates `prov_hash_u32` live in Unicorn 2.1.4 at relocated `base`."""
    if str(_THIS_DIR) not in sys.path:
        sys.path.insert(0, str(_THIS_DIR))
    from unicorn import UC_ARCH_X86, UC_MODE_64, UC_PROT_ALL, Uc
    from unicorn.x86_const import (
        UC_X86_REG_R12,
        UC_X86_REG_R13,
        UC_X86_REG_R14,
        UC_X86_REG_R15,
        UC_X86_REG_RAX,
        UC_X86_REG_RBP,
        UC_X86_REG_RBX,
        UC_X86_REG_RCX,
        UC_X86_REG_RDI,
        UC_X86_REG_RIP,
        UC_X86_REG_RSI,
        UC_X86_REG_RSP,
    )
    from win_pe_emu_harness import load_pe64_image

    pe = load_pe64_image(dll_path, target_base=base)
    entry_va = pe.exports["prov_hash_u32"]
    mu = Uc(UC_ARCH_X86, UC_MODE_64)
    for region in pe.mem.regions:
        mu.mem_map(region.base, region.size, UC_PROT_ALL)
        mu.mem_write(region.base, bytes(region.data))

    saved_regs = (
        (UC_X86_REG_RBX, 0x1122334455667788),
        (UC_X86_REG_RBP, 0x2233445566778899),
        (UC_X86_REG_RDI, 0x33445566778899AA),
        (UC_X86_REG_RSI, 0x445566778899AABB),
        (UC_X86_REG_R12, 0x5566778899AABBCC),
        (UC_X86_REG_R13, 0x66778899AABBCCDD),
        (UC_X86_REG_R14, 0x778899AABBCCDDEE),
        (UC_X86_REG_R15, 0x8899AABBCCDDEEFF),
    )
    counter_va = (base + counter_rva) if counter_rva is not None else None
    cnt_series: List[int] = []
    if counter_va is not None:
        cnt_series.append(struct.unpack("<Q", mu.mem_read(counter_va, 8))[0])

    all_match = True
    all_callee_ok = True
    rsp_start = pe.initial_rsp
    for x in inputs:
        mu.mem_write(rsp_start, struct.pack("<Q", RET_SENTINEL))
        mu.reg_write(UC_X86_REG_RSP, rsp_start)
        mu.reg_write(UC_X86_REG_RCX, x & 0xFFFFFFFF)
        for rid, val in saved_regs:
            mu.reg_write(rid, val)
        mu.emu_start(entry_va, RET_SENTINEL)
        got = mu.reg_read(UC_X86_REG_RAX) & 0xFFFFFFFF
        all_match = all_match and (got == _ref_prov_hash_u32(x))
        callee_ok = all(mu.reg_read(rid) == val for rid, val in saved_regs) and (
            mu.reg_read(UC_X86_REG_RSP) == rsp_start + 8
        )
        all_callee_ok = all_callee_ok and callee_ok
        if counter_va is not None:
            cnt_series.append(struct.unpack("<Q", mu.mem_read(counter_va, 8))[0])

    return {
        "base": f"0x{base:x}",
        "relocs_applied": pe.relocs_applied,
        "all_match": all_match,
        "all_callee_ok": all_callee_ok,
        "counter_series": cnt_series if counter_va is not None else None,
        "counter_ok": (cnt_series == list(range(len(inputs) + 1))) if counter_va is not None else None,
        "exit_va": f"0x{mu.reg_read(UC_X86_REG_RIP):x}",
    }


def _build_lief_detour(
    src_path: Path,
    out_path: Path,
    *,
    full_rebuild: bool,
    fix_headers: bool,
) -> Tuple[bytes, int]:
    """Rebuilds a copy of `toy_fwd_provider.dll` with a LIEF `.liefp` detour section."""
    if str(_THIS_DIR) not in sys.path:
        sys.path.insert(0, str(_THIS_DIR))
    import lief
    from pe_detour_and_patcher import _build_trampoline, compute_pe_checksum

    lief.logging.disable()
    src_bytes = src_path.read_bytes()
    cfg_p = lief.PE.ParserConfig()
    cfg_p.parse_exceptions = True
    binary = lief.PE.parse(str(src_path), cfg_p)

    func_rva = 0x1450
    counter_rva = 0x3070
    displaced = bytes.fromhex("89c8c1e810")
    new_va = 0x22000

    # Extend .data virtual size in-place? Counter sits inside .data's zero raw slack.
    tramp = _build_trampoline(new_va, counter_rva, displaced, func_rva + 5)
    sec = lief.PE.Section(".liefp")
    sec.content = list(tramp)
    sec.characteristics = 0x60000020
    added = binary.add_section(sec)
    if int(added.virtual_address) != new_va:
        # Rebuild trampoline at the actual VA assigned by LIEF
        new_va = int(added.virtual_address)
        tramp = _build_trampoline(new_va, counter_rva, displaced, func_rva + 5)
        added.content = list(tramp)

    detour_jmp = b"\xE9" + struct.pack("<i", new_va - (func_rva + 5))
    text_sec = binary.get_section(".text")
    text_data = bytearray(text_sec.content)
    rel_fn = func_rva - int(text_sec.virtual_address)
    text_data[rel_fn : rel_fn + 5] = detour_jmp
    text_sec.content = list(text_data)

    b_cfg = lief.PE.Builder.config_t()
    if full_rebuild:
        b_cfg.imports = True
        b_cfg.exports = True
    builder = lief.PE.Builder(binary, b_cfg)
    builder.build()
    builder.write(str(out_path))

    raw = bytearray(out_path.read_bytes())
    if fix_headers:
        # Repair stale PointerToSymbolTable caused by LIEF inserting `.liefp` before COFF tail
        e_lfanew = struct.unpack_from("<I", raw, 0x3C)[0]
        old_ptr_sym = struct.unpack_from("<I", raw, e_lfanew + 12)[0]
        raw_delta = len(raw) - len(src_bytes)
        struct.pack_into("<I", raw, e_lfanew + 12, old_ptr_sym + raw_delta)
        # Recompute CheckSum (LIEF Builder leaves the pre-rebuild CheckSum untouched)
        cs_off = e_lfanew + 24 + 64
        struct.pack_into("<I", raw, cs_off, compute_pe_checksum(bytes(raw)))
        out_path.write_bytes(bytes(raw))
    return bytes(raw), counter_rva


def _run_preservation_check(out_dir: Path) -> List[Dict[str, Any]]:
    """Checks DataDir preservation (TLS, `.pdata`, `.rsrc`, CheckSum, COFF) under LIEF default."""
    import lief

    lief.logging.disable()
    rows = []
    for src in SRC_PRESERVATION:
        orig_bytes = src.read_bytes()
        e_orig = struct.unpack_from("<I", orig_bytes, 0x3C)[0]
        ptr_orig = struct.unpack_from("<I", orig_bytes, e_orig + 12)[0]
        coff_prefix = orig_bytes[ptr_orig : ptr_orig + 16] if ptr_orig else None

        cfg_p = lief.PE.ParserConfig()
        cfg_p.parse_exceptions = True
        binary = lief.PE.parse(str(src), cfg_p)
        sec = lief.PE.Section(".liefp")
        sec.content = list(b"\x90\x90\x90\xC3")
        sec.characteristics = 0x60000020
        binary.add_section(sec)
        out_p = out_dir / f"lief_preserve_{src.name}"
        builder = lief.PE.Builder(binary, lief.PE.Builder.config_t())
        builder.build()
        builder.write(str(out_p))

        m_orig = _inspect_pe_metrics(orig_bytes, coff_prefix, src.name)
        m_lief = _inspect_pe_metrics(out_p.read_bytes(), coff_prefix, out_p.name)
        rows.append({
            "dll": src.name,
            "orig": m_orig,
            "lief_default": m_lief,
            "preserved": {
                "exports": m_orig["export_count"] == m_lief["export_count"],
                "pdata": m_orig["pdata_count"] == m_lief["pdata_count"],
                "reloc_dir64": m_orig["reloc_dir64_count"] == m_lief["reloc_dir64_count"],
                "tls_callbacks": m_orig["tls_callback_count"] == m_lief["tls_callback_count"],
                "rsrc_leaves": m_orig["rsrc_leaf_count"] == m_lief["rsrc_leaf_count"],
                "checksum": m_lief["checksum_ok"],
                "coff_tail_at_ptr": bool(m_lief["coff_tail_intact_at_ptr"]),
            },
        })
    return rows


def run_lief_rebuild_lab(out_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Runs the full Stdlib vs. LIEF PE64 rebuild comparison and Unicorn-2 checks."""
    if str(_THIS_DIR) not in sys.path:
        sys.path.insert(0, str(_THIS_DIR))
    import lief
    import pefile
    from pe_detour_and_patcher import patch_pe_detour

    src_bytes = SRC_MAIN.read_bytes()
    src_sha256 = hashlib.sha256(src_bytes).hexdigest()
    e_orig = struct.unpack_from("<I", src_bytes, 0x3C)[0]
    ptr_orig = struct.unpack_from("<I", src_bytes, e_orig + 12)[0]
    coff_prefix = src_bytes[ptr_orig : ptr_orig + 16]

    def _exec(work: Path) -> Dict[str, Any]:
        work.mkdir(parents=True, exist_ok=True)
        variants: Dict[str, Dict[str, Any]] = {}

        # 1. Stdlib `.patch` section detour
        std_bytes, std_meta = patch_pe_detour(src_bytes, mode="section", export_name="prov_hash_u32")
        std_path = work / "stdlib_patch.dll"
        std_path.write_bytes(std_bytes)
        std_cnt = int(std_meta["counter_rva"], 16)
        variants["stdlib_patch"] = {
            "metrics": _inspect_pe_metrics(std_bytes, coff_prefix, std_path.name),
            "unicorn_0x200000000": _emulate_unicorn(std_path, 0x200000000, std_cnt),
            "unicorn_0x300000000": _emulate_unicorn(std_path, 0x300000000, std_cnt),
        }

        # 2. LIEF default config_t()
        l1_path = work / "lief_default.dll"
        l1_bytes, l1_cnt = _build_lief_detour(SRC_MAIN, l1_path, full_rebuild=False, fix_headers=False)
        variants["lief_default"] = {
            "metrics": _inspect_pe_metrics(l1_bytes, coff_prefix, l1_path.name),
            "unicorn_0x200000000": _emulate_unicorn(l1_path, 0x200000000, l1_cnt),
            "unicorn_0x300000000": _emulate_unicorn(l1_path, 0x300000000, l1_cnt),
        }

        # 3. LIEF default + post-rebuild header repair (CheckSum + PointerToSymbolTable)
        l2_path = work / "lief_fixed.dll"
        l2_bytes, l2_cnt = _build_lief_detour(SRC_MAIN, l2_path, full_rebuild=False, fix_headers=True)
        variants["lief_fixed"] = {
            "metrics": _inspect_pe_metrics(l2_bytes, coff_prefix, l2_path.name),
            "unicorn_0x200000000": _emulate_unicorn(l2_path, 0x200000000, l2_cnt),
            "unicorn_0x300000000": _emulate_unicorn(l2_path, 0x300000000, l2_cnt),
        }

        # 4. LIEF full rebuild (imports=True, exports=True)
        l3_path = work / "lief_full_rebuild.dll"
        l3_bytes, l3_cnt = _build_lief_detour(SRC_MAIN, l3_path, full_rebuild=True, fix_headers=False)
        variants["lief_full_rebuild"] = {
            "metrics": _inspect_pe_metrics(l3_bytes, coff_prefix, l3_path.name),
            "unicorn_0x200000000": _emulate_unicorn(l3_path, 0x200000000, l3_cnt),
            "unicorn_0x300000000": _emulate_unicorn(l3_path, 0x300000000, l3_cnt),
        }

        preservation = _run_preservation_check(work)
        src_unchanged = hashlib.sha256(SRC_MAIN.read_bytes()).hexdigest() == src_sha256
        return {
            "schema": "re_lab.lief_pe_rebuild_lab.v1",
            "versions": {
                "python": sys.version.split()[0],
                "lief": lief.__version__,
                "pefile": pefile.__version__,
            },
            "source_dll": SRC_MAIN.name,
            "source_sha256": src_sha256,
            "source_unchanged": src_unchanged,
            "orig_metrics": _inspect_pe_metrics(src_bytes, coff_prefix, SRC_MAIN.name),
            "variants": variants,
            "preservation": preservation,
        }

    if out_dir is not None:
        return _exec(out_dir)
    with tempfile.TemporaryDirectory(prefix="re_lab_lief_") as td:
        return _exec(Path(td))


def main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI entry point supporting `--out-dir` and `--json`."""
    reexec_rc = _ensure_venv(argv)
    if reexec_rc is not None:
        return reexec_rc

    p = argparse.ArgumentParser(description="LIEF 1.0.0 vs stdlib PE64 rebuild & Unicorn-2 lab")
    p.add_argument("--out-dir", type=Path, default=None, help="Optional output directory (default: TemporaryDirectory)")
    p.add_argument("--json", action="store_true", help="Emit full JSON comparison report")
    args = p.parse_args(argv)

    rep = run_lief_rebuild_lab(args.out_dir)
    if args.json:
        print(json.dumps(rep, indent=2))
    else:
        v = rep["versions"]
        print(f"=== LIEF {v['lief']} vs Stdlib PE64 Rebuild ({rep['source_dll']}, unchanged={rep['source_unchanged']}) ===")
        for name, item in rep["variants"].items():
            m = item["metrics"]
            u2 = item["unicorn_0x200000000"]
            u3 = item["unicorn_0x300000000"]
            print(
                f"  {name:<18} size={m['size']:6d} secs={m['num_sections']} soi={m['size_of_image']} "
                f"cs_ok={str(m['checksum_ok']):<5} coff_ok={str(m['coff_tail_intact_at_ptr']):<5} "
                f"clean={str(m['clean']):<5} uc2={u2['all_match']}/{u2['counter_ok']} uc3={u3['all_match']}/{u3['counter_ok']} "
                f"anom={[a['code'] for a in m['anomalies']]}"
            )
        print("  --- DataDir Preservation (LIEF default) ---")
        for row in rep["preservation"]:
            print(f"  {row['dll']:<20} {row['preserved']}")
    return 0 if rep["source_unchanged"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
