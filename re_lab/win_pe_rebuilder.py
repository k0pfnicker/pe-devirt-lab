#!/usr/bin/env python3
"""True Windows PE64 memory-dump rebuilder (re_lab/win_pe_rebuilder.py).

Closes the gap left by raw memory dumpers (e.g. pickle snapshots): takes a
section-aligned virtual PE64 image dump produced at a relocated base
(0x200000000) after in-memory unpacking, and rebuilds a fully valid,
disk-aligned PE32+ DLL at the original ImageBase (0x180000000):
  1. Drops non-runtime DWARF `.debug_*` headers (absent from virtual memory)
     and clears dangling COFF symbol-table pointers.
  2. Unmaps every runtime section from `VirtualAddress` back to
     `FileAlignment` (0x200) disk layout (`PointerToRawData`/`SizeOfRawData`).
  3. Restores IAT (`FirstThunk`) entries from ILT (`OriginalFirstThunk`) so
     synthetic emulator `IAT_TRAP` pointers (0x7fff00000000+) are eliminated.
  4. Reverse-rebases all `IMAGE_REL_BASED_DIR64` relocations back to
     `target_base` (0x180000000) and updates `OptionalHeader.ImageBase`.
  5. Recomputes `SizeOfImage` and PE32+ `OptionalHeader.CheckSum`.
  6. Double-verifies the rebuilt DLL via `analyze_artifact.analyze_pe()`,
     `x86_64-w64-mingw32-objdump -p -h`, AND fresh re-emulation of
     `toy_verify_checksum` at BOTH 0x180000000 and 0x300000000!

Operates strictly on our own harmless demo DLL (re_lab/toy_packed_demo.dll).
No VMProtect code, no anti-debug bypasses, no third-party packages.
"""

from __future__ import annotations

import argparse
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

_THIS_DIR = Path(__file__).resolve().parent
_REPO_ROOT = _THIS_DIR.parent
for _p in (str(_THIS_DIR), str(_REPO_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import analyze_artifact  # noqa: E402
from win_pe_emu_harness import (  # noqa: E402
    HarnessError,
    IMAGE_REL_BASED_ABSOLUTE,
    IMAGE_REL_BASED_DIR64,
    load_pe64_image,
    page_align_up,
)
from win_pe_packer_sim import (  # noqa: E402
    DEFAULT_KEY,
    MARKER_BYTES,
    PackerStubEmulator,
    compute_pe_checksum,
    find_pe_section,
    fnv1a_32,
    pack_pe_section,
    sha256_hex,
    unpack_and_dump,
)

U64_MASK = (1 << 64) - 1
U32_MASK = 0xFFFFFFFF


def _align_up(value: int, align: int) -> int:
    if align <= 1:
        return value
    return (value + align - 1) & ~(align - 1)


def _rva_to_raw(rva: int, sec_table: List[Dict[str, int]]) -> Optional[int]:
    for s in sec_table:
        span = max(s["vsize"], s["raw_sz"])
        if s["raw_ptr"] > 0 and s["raw_sz"] > 0 and s["vaddr"] <= rva < s["vaddr"] + span:
            off = rva - s["vaddr"]
            if off < s["raw_sz"]:
                return s["raw_ptr"] + off
    return None


def rebuild_pe64_from_virtual_dump(
    dump_bytes: bytes,
    *,
    dump_loaded_base: int,
    target_image_base: int = 0x180000000,
    out_dll: Optional[Path] = None,
) -> Tuple[bytes, Dict[str, Any]]:
    """Rebuild a valid, disk-aligned PE32+ DLL from a SizeOfImage memory dump."""
    if len(dump_bytes) < 0x100 or dump_bytes[:2] != b"MZ":
        raise HarnessError("Truncated or invalid MZ header in virtual dump")
    pe_off = struct.unpack_from("<I", dump_bytes, 0x3C)[0]
    if pe_off + 24 > len(dump_bytes) or dump_bytes[pe_off:pe_off + 4] != b"PE\x00\x00":
        raise HarnessError("Invalid PE signature in virtual dump")

    coff_off = pe_off + 4
    machine, nsec, _, sym_ptr, num_syms, oh_sz, coff_chars = struct.unpack_from(
        "<HHIIIHH", dump_bytes, coff_off
    )
    if machine != 0x8664:
        raise HarnessError(f"Expected x86-64 (0x8664), got 0x{machine:04x}")
    opt_off = coff_off + 20
    if opt_off + oh_sz > len(dump_bytes):
        raise HarnessError("Truncated OptionalHeader in virtual dump")
    magic = struct.unpack_from("<H", dump_bytes, opt_off)[0]
    if magic != 0x20B:
        raise HarnessError(f"Expected PE32+ (0x20B), got 0x{magic:04x}")

    sec_align, file_align = struct.unpack_from("<II", dump_bytes, opt_off + 32)
    old_size_of_image, size_of_headers = struct.unpack_from("<II", dump_bytes, opt_off + 56)
    checksum_off = opt_off + 64
    num_dd = struct.unpack_from("<I", dump_bytes, opt_off + 108)[0]
    if len(dump_bytes) < size_of_headers:
        raise HarnessError("Virtual dump truncated inside PE headers")
    if len(dump_bytes) < old_size_of_image:
        # Check if dump covers at least all runtime sections; reject truncated dumps!
        raise HarnessError(
            f"Virtual dump truncated: have {len(dump_bytes)} B, need SizeOfImage={old_size_of_image} B"
        )

    sec_table_off = opt_off + oh_sz
    if sec_table_off + nsec * 40 > size_of_headers:
        raise HarnessError("Section table extends beyond SizeOfHeaders")

    # Parse section headers; keep runtime sections only (drop discardable .debug_*).
    # Long COFF names `/digits` refer to the string table removed with debug sections;
    # keep non-discardable runtime sections (e.g., `/4` == `.eh_frame`) under a safe
    # 8-byte short name so no dangling `/digits` pointer remains when num_syms=0.
    IMAGE_SCN_MEM_DISCARDABLE = 0x02000000
    kept_headers: List[Tuple[bytes, int, int, int, int, int, int, int, int, int, str]] = []
    dropped_debug: List[str] = []
    for i in range(nsec):
        off = sec_table_off + i * 40
        fields = struct.unpack_from("<8sIIIIIIHHI", dump_bytes, off)
        raw8 = fields[0]
        chars = fields[9]
        name = raw8.rstrip(b"\x00").decode("ascii", errors="replace")
        is_discardable = (chars & IMAGE_SCN_MEM_DISCARDABLE) != 0
        if name.startswith(".debug_") or (name.startswith("/") and is_discardable):
            dropped_debug.append(name)
            continue
        if name.startswith("/"):
            safe_name = ".eh_frm" if (chars & 0x80000000) else f".rt{i}"
            raw8 = safe_name.encode("ascii").ljust(8, b"\x00")[:8]
            name = safe_name
            fields = (raw8, *fields[1:])
        kept_headers.append((*fields, name))

    if not kept_headers:
        raise HarnessError("No runtime sections found in virtual dump")

    # Unmap each runtime section from VA -> FileAlignment (0x200) disk layout
    header_buf = bytearray(dump_bytes[:size_of_headers])
    # Clear entire old section table before writing compacted headers
    header_buf[sec_table_off:sec_table_off + nsec * 40] = b"\x00" * (nsec * 40)

    body = bytearray()
    cur_file_off = _align_up(size_of_headers, file_align)
    if cur_file_off > len(header_buf):
        header_buf.extend(b"\x00" * (cur_file_off - len(header_buf)))

    rebuilt_secs: List[Dict[str, Any]] = []
    max_va_end = size_of_headers
    for idx, (raw8, vsize, vaddr, old_raw_sz, old_raw_ptr, _, _, _, _, chars, name) in enumerate(kept_headers):
        is_bss = (old_raw_ptr == 0 or old_raw_sz == 0)
        if is_bss:
            new_raw_ptr = 0
            new_raw_sz = 0
            span = vsize
        else:
            copy_span = max(vsize, old_raw_sz)
            if vaddr + copy_span > len(dump_bytes):
                raise HarnessError(
                    f"Virtual dump truncated inside section {name}: 0x{vaddr:x}+0x{copy_span:x} > 0x{len(dump_bytes):x}"
                )
            sec_slice = dump_bytes[vaddr:vaddr + copy_span]
            # Respect original RawSize when larger than VSize; pad to FileAlignment
            new_raw_sz = _align_up(old_raw_sz if old_raw_sz >= vsize else vsize, file_align)
            padded = sec_slice[:new_raw_sz] + b"\x00" * max(0, new_raw_sz - len(sec_slice))
            new_raw_ptr = cur_file_off
            body.extend(padded)
            cur_file_off += new_raw_sz
            span = max(vsize, new_raw_sz)

        if vaddr + span > max_va_end:
            max_va_end = vaddr + span

        struct.pack_into(
            "<8sIIIIIIHHI",
            header_buf,
            sec_table_off + idx * 40,
            raw8,
            vsize,
            vaddr,
            new_raw_sz,
            new_raw_ptr,
            0,
            0,
            0,
            0,
            chars,
        )
        rebuilt_secs.append({
            "name": name,
            "vaddr": vaddr,
            "vsize": vsize,
            "raw_ptr": new_raw_ptr,
            "raw_sz": new_raw_sz,
            "chars": chars,
        })

    out_buf = bytearray(header_buf)
    out_buf.extend(body)

    # Update COFF NumberOfSections & clear stale symbol table metadata
    struct.pack_into("<H", out_buf, coff_off + 2, len(rebuilt_secs))
    struct.pack_into("<II", out_buf, coff_off + 8, 0, 0)

    # Compute clean SizeOfImage aligned to SectionAlignment (0x1000)
    new_size_of_image = page_align_up(max_va_end, sec_align)
    struct.pack_into("<I", out_buf, opt_off + 56, new_size_of_image)

    # Restore data directory table references
    dd_map: Dict[int, Tuple[int, int]] = {}
    for i in range(min(num_dd, 16)):
        rva, sz = struct.unpack_from("<II", out_buf, opt_off + 112 + i * 8)
        dd_map[i] = (rva, sz)

    # Restore IAT (FirstThunk) entries from ILT (OriginalFirstThunk) to remove 0x7fff... traps
    iat_restored_slots = 0
    imp_rva, imp_sz = dd_map.get(1, (0, 0))
    if imp_rva and imp_sz:
        imp_off = _rva_to_raw(imp_rva, rebuilt_secs)
        if imp_off is None:
            raise HarnessError("Import Directory RVA not mapped in rebuilt sections")
        idx = 0
        while True:
            oft_rva, _, _, name_rva, ft_rva = struct.unpack_from("<IIIII", out_buf, imp_off + idx * 20)
            if not (oft_rva or name_rva or ft_rva):
                break
            if oft_rva and ft_rva:
                oft_off = _rva_to_raw(oft_rva, rebuilt_secs)
                ft_off = _rva_to_raw(ft_rva, rebuilt_secs)
                if oft_off is None or ft_off is None:
                    raise HarnessError("Import thunk table RVA unmapped in rebuilt sections")
                tidx = 0
                while True:
                    val = struct.unpack_from("<Q", out_buf, oft_off + tidx * 8)[0]
                    struct.pack_into("<Q", out_buf, ft_off + tidx * 8, val)
                    if val == 0:
                        break
                    iat_restored_slots += 1
                    tidx += 1
            idx += 1

    # Reverse-rebase DIR64 relocations from dump_loaded_base -> target_image_base
    reloc_delta = target_image_base - dump_loaded_base
    relocs_reversed = 0
    relocs_skipped_abs = 0
    reloc_rva, reloc_sz = dd_map.get(5, (0, 0))
    if reloc_rva and reloc_sz:
        cur_off = _rva_to_raw(reloc_rva, rebuilt_secs)
        if cur_off is None:
            raise HarnessError("BaseReloc Directory RVA unmapped in rebuilt sections")
        end_off = cur_off + reloc_sz
        while cur_off + 8 <= end_off:
            page_rva, block_sz = struct.unpack_from("<II", out_buf, cur_off)
            if block_sz == 0:
                break
            if block_sz < 8 or cur_off + block_sz > end_off:
                raise HarnessError(f"Malformed BaseReloc block at raw 0x{cur_off:x}")
            n_entries = (block_sz - 8) // 2
            for ei in range(n_entries):
                entry = struct.unpack_from("<H", out_buf, cur_off + 8 + ei * 2)[0]
                rtype = entry >> 12
                roff = entry & 0x0FFF
                if rtype == IMAGE_REL_BASED_ABSOLUTE:
                    relocs_skipped_abs += 1
                elif rtype == IMAGE_REL_BASED_DIR64:
                    slot_rva = page_rva + roff
                    slot_off = _rva_to_raw(slot_rva, rebuilt_secs)
                    if slot_off is None or slot_off + 8 > len(out_buf):
                        raise HarnessError(f"DIR64 relocation target RVA 0x{slot_rva:x} unmapped")
                    old_va = struct.unpack_from("<Q", out_buf, slot_off)[0]
                    new_va = (old_va + reloc_delta) & U64_MASK
                    struct.pack_into("<Q", out_buf, slot_off, new_va)
                    relocs_reversed += 1
                else:
                    raise HarnessError(f"Unsupported relocation type {rtype}")
            cur_off += block_sz

    # Write restored ImageBase and recompute PE32+ CheckSum
    struct.pack_into("<Q", out_buf, opt_off + 24, target_image_base)
    struct.pack_into("<I", out_buf, checksum_off, 0)
    new_csum = compute_pe_checksum(bytes(out_buf), checksum_off)
    struct.pack_into("<I", out_buf, checksum_off, new_csum)

    # Validate key data directories point into mapped runtime sections
    dir_names = {0: "Export", 1: "Import", 3: "Exception", 5: "BaseReloc", 9: "TLS", 12: "IAT"}
    dir_checks: Dict[str, bool] = {}
    for didx, dname in dir_names.items():
        rva, sz = dd_map.get(didx, (0, 0))
        if rva == 0 and sz == 0:
            dir_checks[dname] = True
            continue
        start_off = _rva_to_raw(rva, rebuilt_secs)
        end_off = _rva_to_raw(rva + max(sz - 1, 0), rebuilt_secs)
        dir_checks[dname] = (start_off is not None and end_off is not None)
    if not all(dir_checks.values()):
        raise HarnessError(f"Directory validation failed: {dir_checks}")

    rebuilt_bytes = bytes(out_buf)
    if out_dll is not None:
        out_dll.parent.mkdir(parents=True, exist_ok=True)
        out_dll.write_bytes(rebuilt_bytes)

    meta = {
        "dump_loaded_base": f"0x{dump_loaded_base:x}",
        "target_image_base": f"0x{target_image_base:x}",
        "reverse_reloc_delta": f"{reloc_delta:+#x}",
        "rebuilt_size_bytes": len(rebuilt_bytes),
        "rebuilt_size_of_image": f"0x{new_size_of_image:x}",
        "old_size_of_image": f"0x{old_size_of_image:x}",
        "runtime_sections_kept": len(rebuilt_secs),
        "debug_sections_dropped": len(dropped_debug),
        "iat_slots_restored": iat_restored_slots,
        "dir64_reversed": relocs_reversed,
        "abs_relocs_skipped": relocs_skipped_abs,
        "rebuilt_checksum": f"0x{new_csum:08x}",
        "rebuilt_sha256": sha256_hex(rebuilt_bytes),
        "directory_checks": dir_checks,
        "old_sym_ptr": f"0x{sym_ptr:x}",
        "old_num_syms": num_syms,
    }
    return rebuilt_bytes, meta


def _verify_rebuilt_dll(rebuilt_path: Path, orig_dll: Path) -> Dict[str, Any]:
    """Double-proof: static analyze_artifact/objdump + re-emulation @ 0x180000000 & 0x300000000."""
    orig_raw = orig_dll.read_bytes()
    o_ptr, o_sz, _, o_vsz, _ = find_pe_section(orig_raw, ".payld")
    orig_payld = orig_raw[o_ptr:o_ptr + min(o_vsz, o_sz)]
    orig_payld_sha = sha256_hex(orig_payld)
    orig_fnv = fnv1a_32(orig_payld)

    reb_raw = rebuilt_path.read_bytes()
    r_ptr, r_sz, _, r_vsz, _ = find_pe_section(reb_raw, ".payld")
    reb_payld = reb_raw[r_ptr:r_ptr + min(r_vsz, r_sz)]
    reb_payld_sha = sha256_hex(reb_payld)

    # 1a) analyze_artifact.py static inspection
    art = analyze_artifact.analyze_file(rebuilt_path)
    # 1b) objdump -p -h readability
    obj = subprocess.run(
        ["x86_64-w64-mingw32-objdump", "-p", "-h", str(rebuilt_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    obj_ok = (obj.returncode == 0 and "toy_verify_checksum" in obj.stdout and ".payld" in obj.stdout)

    # 2) Dynamic re-emulation at BOTH 0x180000000 (0 delta) AND 0x300000000 (+0x180000000 delta)
    reemu: Dict[str, Any] = {}
    for base in (0x180000000, 0x300000000):
        pe = load_pe64_image(rebuilt_path, target_base=base)
        emu = PackerStubEmulator(pe)
        r_p = emu.call_impure("toy_get_payload_ptr", [])
        r_s = emu.call_impure("toy_get_payload_size", [])
        r_c = emu.call_impure("toy_verify_checksum", [r_p.rax, r_s.rax & U32_MASK])
        crc = r_c.rax & U32_MASK
        reemu[f"0x{base:x}"] = {
            "relocs_applied": pe.relocs_applied,
            "reloc_delta": f"{pe.reloc_delta:+#x}",
            "payld_va": f"0x{r_p.rax:x}",
            "payld_size": r_s.rax & U32_MASK,
            "fnv1a": f"0x{crc:08x}",
            "fnv1a_ok": crc == orig_fnv,
            "steps_verify": r_c.steps,
            "callee_saved_ok": r_p.callee_saved_ok and r_s.callee_saved_ok and r_c.callee_saved_ok,
        }

    # Verify zero synthetic 0x7fff0000xxxx..0x7fff0001xxxx trap pointers remain in IAT slots
    trap_hits = 0
    pe_off = struct.unpack_from("<I", reb_raw, 0x3C)[0]
    _, r_nsec, _, _, _, r_oh_sz, _ = struct.unpack_from("<HHIIIHH", reb_raw, pe_off + 4)
    r_opt = pe_off + 24
    r_secs = []
    for i in range(r_nsec):
        raw8, vsize, vaddr, raw_sz, raw_ptr = struct.unpack_from("<8sIIII", reb_raw, r_opt + r_oh_sz + i * 40)
        r_secs.append({"vaddr": vaddr, "vsize": vsize, "raw_sz": raw_sz, "raw_ptr": raw_ptr})
    imp_rva, imp_sz = struct.unpack_from("<II", reb_raw, r_opt + 112 + 1 * 8)
    if imp_rva and imp_sz:
        imp_off = _rva_to_raw(imp_rva, r_secs)
        idx = 0
        while imp_off is not None:
            oft_rva, _, _, name_rva, ft_rva = struct.unpack_from("<IIIII", reb_raw, imp_off + idx * 20)
            if not (oft_rva or name_rva or ft_rva):
                break
            ft_off = _rva_to_raw(ft_rva, r_secs)
            tidx = 0
            while ft_off is not None:
                slot_val = struct.unpack_from("<Q", reb_raw, ft_off + tidx * 8)[0]
                if slot_val == 0:
                    break
                if 0x7FFF00000000 <= slot_val < 0x7FFF00020000:
                    trap_hits += 1
                tidx += 1
            idx += 1
    return {
        "static_analyze_artifact": {
            "format": art["format"],
            "image_base": art["image_base"],
            "checksum": art["checksum"],
            "checksum_valid": art["checksum_valid"],
            "total_exports": art["total_exports"],
            "export_names": sorted(art["exports"].keys()),
            "import_dll_count": len(art["imports"]),
            "num_sections": len(art["sections"]),
        },
        "objdump_ok": obj_ok,
        "marker_hits_in_rebuilt_disk": reb_raw.count(MARKER_BYTES),
        "payld_sha256_match": reb_payld_sha == orig_payld_sha,
        "orig_payld_sha256": orig_payld_sha,
        "rebuilt_payld_sha256": reb_payld_sha,
        "orig_fnv1a": f"0x{orig_fnv:08x}",
        "trap_ptr_hits_on_disk": trap_hits,
        "re_emulation": reemu,
    }


def run_pack_dump_rebuild(
    src_dll: Path,
    *,
    key: int = DEFAULT_KEY,
    dump_base: int = 0x200000000,
    target_base: int = 0x180000000,
    out_dll: Optional[Path] = None,
) -> Dict[str, Any]:
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        packed = td_p / "packed.dll"
        dump_dir = td_p / "dump"
        rebuilt = out_dll if out_dll is not None else (td_p / "rebuilt.dll")

        pack_rep = pack_pe_section(src_dll, packed, key=key)
        dump_rep = unpack_and_dump(
            packed,
            base=dump_base,
            key=key,
            orig_dll=src_dll,
            dump_dir=dump_dir,
        )
        dump_bytes = (dump_dir / "dumped_image.bin").read_bytes()
        _, rebuild_meta = rebuild_pe64_from_virtual_dump(
            dump_bytes,
            dump_loaded_base=dump_base,
            target_image_base=target_base,
            out_dll=rebuilt,
        )
        verify_rep = _verify_rebuilt_dll(rebuilt, src_dll)
        return {
            "schema": "re_lab.winpe_rebuilder.v1",
            "src_dll": str(src_dll),
            "out_dll": str(out_dll) if out_dll is not None else "<temp>",
            "pack": pack_rep,
            "unpack_dump": dump_rep,
            "rebuild": rebuild_meta,
            "verify": verify_rep,
        }


def _parse_int(s: str) -> int:
    return int(s, 0)


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(description="Rebuild disk-aligned PE64 DLL from virtual memory dump")
    p.add_argument("--pack-dump-rebuild", action="store_true", required=True)
    p.add_argument("--src", type=Path, default=_THIS_DIR / "toy_packed_demo.dll")
    p.add_argument("--key", type=_parse_int, default=DEFAULT_KEY)
    p.add_argument("--dump-base", type=_parse_int, default=0x200000000)
    p.add_argument("--target-base", type=_parse_int, default=0x180000000)
    p.add_argument("--out", type=Path, default=None)
    p.add_argument("--json", action="store_true")
    args = p.parse_args(argv)

    try:
        rep = run_pack_dump_rebuild(
            args.src,
            key=args.key,
            dump_base=args.dump_base,
            target_base=args.target_base,
            out_dll=args.out,
        )
        if args.json:
            print(json.dumps(rep, indent=2))
        else:
            pk = rep["pack"]
            rb = rep["rebuild"]
            vf = rep["verify"]
            sa = vf["static_analyze_artifact"]
            print("=== PE64 Memory-Dump Rebuilder (5-Stage Cycle) ===")
            print(f"1. Pack    : entropy {pk['orig_entropy']:.4f} -> {pk['packed_entropy']:.4f}, marker={pk['packed_marker_hits_on_disk']} on disk")
            print(f"2. Dump    : {rep['unpack_dump']['loaded_base']} -> aligned virtual dump {rep['unpack_dump']['dumped_image_size']} B (steps={rep['unpack_dump']['steps_unpack_stub']})")
            print(f"3. Rebuild : {rb['rebuilt_size_bytes']} B disk-aligned, {rb['runtime_sections_kept']} runtime secs ({rb['debug_sections_dropped']} debug dropped), "
                  f"IAT restored={rb['iat_slots_restored']}, DIR64 reversed={rb['dir64_reversed']}, ImageBase={rb['target_image_base']}, CheckSum={rb['rebuilt_checksum']}")
            print(f"4. Static  : analyze_artifact valid_csum={sa['checksum_valid']}, exports={sa['total_exports']}, objdump_ok={vf['objdump_ok']}, "
                  f"marker={vf['marker_hits_in_rebuilt_disk']}, payld_sha256_match={vf['payld_sha256_match']}")
            for b, info in vf["re_emulation"].items():
                print(f"5. Re-emu  : base={b} ({info['reloc_delta']}) -> payld={info['payld_va']}, FNV-1a={info['fnv1a']} (ok={info['fnv1a_ok']})")
        return 0
    except HarnessError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
