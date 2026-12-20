#!/usr/bin/env python3
"""Harmless educational Windows PE64 section packer & emulation memory dumper.

Operates strictly on our own demo DLL (re_lab/toy_packed_demo.dll) with a custom
writable `.payld` section. Uses Python 3 stdlib only, imports
win_pe_emu_harness.py and emu_win32_impure.py (read-only!), and contains ZERO
VMProtect code, ZERO anti-debug / anti-VM / AV-evasion logic.

Modes:
  --pack        Encrypts `.payld` on disk with a deterministic XOR keystream and
                reports Shannon entropy & plaintext marker removal.
  --unpack-dump Loads the packed PE64 DLL at relocated base 0x200000000 (DIR64),
                emulates `toy_unpack_stub` in-memory to RET_SENTINEL, verifies
                FNV-1a & SHA-256 parity, and optionally dumps `.payld` + an
                aligned virtual PE image snapshot (JSON manifest, no pickle!).
  --roundtrip   Runs pack + unpack-dump end-to-end (temp dir unless paths given).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import struct
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

from emu_win32_impure import ImpureWin32Emulator, LoggingWin32MockEnv  # noqa: E402
from mini_x64_emu import TraceEvent, _reg_name  # noqa: E402
from win_pe_emu_harness import (  # noqa: E402
    HarnessError,
    LoadedPE64,
    load_pe64_image,
)

MARKER_BYTES = b"HELLO_FROM_PACKED_SECTION_2026"
DEFAULT_KEY = 0x5A17C0DE
U32_MASK = 0xFFFFFFFF


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fnv1a_32(data: bytes) -> int:
    h = 0x811C9DC5
    for b in data:
        h ^= b
        h = (h * 0x01000193) & U32_MASK
    return h


def keystream_byte(key: int, idx: int) -> int:
    x = (key ^ ((idx * 0x9E3779B9 + 0x7F4A7C15) & U32_MASK)) & U32_MASK
    x ^= x >> 13
    x = (x * 0x85EBCA6B) & U32_MASK
    x ^= x >> 16
    return x & 0xFF


def xor_transform(data: bytes, key: int) -> bytes:
    return bytes(b ^ keystream_byte(key, i) for i, b in enumerate(data))


def find_pe_section(raw: bytes, sec_name: str) -> Tuple[int, int, int, int, int]:
    """Return (raw_ptr, raw_size, vaddr, vsize, checksum_off) for a PE32+ section."""
    if len(raw) < 0x40 or raw[:2] != b"MZ":
        raise HarnessError("Not a valid MZ/PE file")
    pe_off = struct.unpack_from("<I", raw, 0x3C)[0]
    if pe_off + 24 > len(raw) or raw[pe_off:pe_off + 4] != b"PE\x00\x00":
        raise HarnessError("Invalid PE signature")
    coff_off = pe_off + 4
    machine, nsec, _, _, _, oh_sz, _ = struct.unpack_from("<HHIIIHH", raw, coff_off)
    if machine != 0x8664:
        raise HarnessError(f"Expected x86-64 (0x8664), got 0x{machine:04x}")
    opt_off = coff_off + 20
    if struct.unpack_from("<H", raw, opt_off)[0] != 0x20B:
        raise HarnessError("Expected PE32+ OptionalHeader")
    checksum_off = opt_off + 64
    sec_off = opt_off + oh_sz
    for i in range(nsec):
        off = sec_off + i * 40
        raw8, vsize, vaddr, raw_sz, raw_ptr = struct.unpack_from("<8sIIII", raw, off)
        name = raw8.rstrip(b"\x00").decode("ascii", errors="replace")
        if name == sec_name:
            return raw_ptr, raw_sz, vaddr, vsize, checksum_off
    raise HarnessError(f"Section not found: {sec_name}")


def compute_pe_checksum(buf: bytes, checksum_off: int) -> int:
    total = 0
    padded = buf + (b"\x00" if len(buf) % 2 else b"")
    for off in range(0, len(padded), 2):
        if off == checksum_off or off == checksum_off + 2:
            continue
        total += struct.unpack_from("<H", padded, off)[0]
        total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    return (total + len(buf)) & U32_MASK


def pack_pe_section(
    src_dll: Path,
    dst_dll: Path,
    *,
    section_name: str = ".payld",
    key: int = DEFAULT_KEY,
    marker: bytes = MARKER_BYTES,
) -> Dict[str, Any]:
    raw = bytearray(src_dll.read_bytes())
    raw_ptr, raw_sz, vaddr, vsize, csum_off = find_pe_section(bytes(raw), section_name)
    span = min(vsize, raw_sz) if vsize > 0 else raw_sz
    if span <= 0 or raw_ptr + span > len(raw):
        raise HarnessError(f"Invalid section bounds for {section_name}")

    orig_payload = bytes(raw[raw_ptr:raw_ptr + span])
    orig_entropy = shannon_entropy(orig_payload)
    orig_marker_hits = bytes(raw).count(marker)
    packed_payload = xor_transform(orig_payload, key)
    packed_entropy = shannon_entropy(packed_payload)

    raw[raw_ptr:raw_ptr + span] = packed_payload
    struct.pack_into("<I", raw, csum_off, 0)
    new_csum = compute_pe_checksum(bytes(raw), csum_off)
    struct.pack_into("<I", raw, csum_off, new_csum)
    packed_marker_hits = bytes(raw).count(marker)

    dst_dll.parent.mkdir(parents=True, exist_ok=True)
    dst_dll.write_bytes(bytes(raw))
    return {
        "src_dll": str(src_dll),
        "dst_dll": str(dst_dll),
        "section": section_name,
        "key_hex": f"0x{key & U32_MASK:08x}",
        "section_rva": f"0x{vaddr:x}",
        "file_offset": f"0x{raw_ptr:x}",
        "payload_bytes": span,
        "orig_entropy": round(orig_entropy, 4),
        "packed_entropy": round(packed_entropy, 4),
        "entropy_delta": round(packed_entropy - orig_entropy, 4),
        "orig_sha256": sha256_hex(orig_payload),
        "packed_sha256": sha256_hex(packed_payload),
        "orig_fnv1a": f"0x{fnv1a_32(orig_payload):08x}",
        "orig_marker_hits_on_disk": orig_marker_hits,
        "packed_marker_hits_on_disk": packed_marker_hits,
        "pe_checksum": f"0x{new_csum:08x}",
    }


class PackerStubEmulator(ImpureWin32Emulator):
    """Adds 0x30 (`xor r/m8, r8`) needed by toy_unpack_stub."""

    def __init__(self, pe: LoadedPE64) -> None:
        super().__init__(pe, LoggingWin32MockEnv())

    def step(self, step_idx: int, record_trace: bool) -> Optional[TraceEvent]:
        instr_va = self.rip
        buf = self._fetch_window(instr_va)
        pos = 0
        has_rex = False
        rex_r = rex_x = rex_b = 0
        while pos < len(buf) and buf[pos] in (0x66, 0x2E):
            pos += 1
        if pos < len(buf) and 0x40 <= buf[pos] <= 0x4F:
            rex = buf[pos]
            has_rex = True
            rex_r = (rex >> 2) & 1
            rex_x = (rex >> 1) & 1
            rex_b = rex & 1
            pos += 1
        if pos < len(buf) and buf[pos] == 0x30:
            pos += 1
            reg, _, dst, pos = self._decode_modrm(buf, pos, instr_va, rex_r, rex_x, rex_b, 8, has_rex)
            next_rip = instr_va + pos
            dst = self._finalize_rip_mem(dst, next_rip)
            res = self._exec_alu("xor", self._read_op(dst), self.get_reg(reg, 8, has_rex), 8)
            self._write_op(dst, res)
            self._record_op("xor")
            self.rip = next_rip
            if record_trace:
                return TraceEvent(
                    step=step_idx,
                    rip=instr_va,
                    raw_bytes=buf[:pos],
                    text=f"xor {self._op_text(dst)}, {_reg_name(reg, 8, has_rex)}",
                    regs_before=dict(self.regs),
                    rflags_before=self.rflags,
                )
            return None
        return super().step(step_idx, record_trace)


def _dump_aligned_pe_image(pe: LoadedPE64) -> bytes:
    """Build a section-aligned virtual PE64 image snapshot (no pickle!)."""
    img = bytearray(pe.size_of_image)
    base = pe.loaded_base
    for r in pe.mem.regions:
        if r.base >= base and r.end <= base + pe.size_of_image:
            off = r.base - base
            copy_len = min(r.size, pe.size_of_image - off)
            img[off:off + copy_len] = r.data[:copy_len]
    return bytes(img)


def unpack_and_dump(
    packed_dll: Path,
    *,
    base: int = 0x200000000,
    key: int = DEFAULT_KEY,
    section_name: str = ".payld",
    orig_dll: Optional[Path] = None,
    dump_dir: Optional[Path] = None,
    marker: bytes = MARKER_BYTES,
) -> Dict[str, Any]:
    pe = load_pe64_image(packed_dll, target_base=base)
    emu = PackerStubEmulator(pe)

    r_ptr = emu.call_impure("toy_get_payload_ptr", [])
    r_sz = emu.call_impure("toy_get_payload_size", [])
    payld_va = r_ptr.rax
    payld_sz = r_sz.rax & U32_MASK

    pre_bytes = pe.mem.read(payld_va, payld_sz)
    pre_marker_hits = pre_bytes.count(marker)
    pre_entropy = shannon_entropy(pre_bytes)

    # Emulate real x86-64 unpack stub in-place until RET_SENTINEL ("OEP")
    r_unp = emu.call_impure("toy_unpack_stub", [payld_va, payld_sz, key & U32_MASK])
    stub_crc = r_unp.rax & U32_MASK

    dumped_payld = pe.mem.read(payld_va, payld_sz)
    post_marker_hits = dumped_payld.count(marker)
    post_entropy = shannon_entropy(dumped_payld)
    dumped_sha = sha256_hex(dumped_payld)

    # Verify checksum inside the SAME emulated memory image
    r_chk = emu.call_impure("toy_verify_checksum", [payld_va, payld_sz])
    verify_crc = r_chk.rax & U32_MASK

    image_dump = _dump_aligned_pe_image(pe)
    payld_region = pe.mem.find_region(payld_va, payld_sz)
    result: Dict[str, Any] = {
        "schema": "re_lab.winpe_packer_dump.v1",
        "packed_dll": str(packed_dll),
        "loaded_base": f"0x{pe.loaded_base:x}",
        "relocs_applied": pe.relocs_applied,
        "null_page_mapped": pe.mem.find_region(0, 1) is not None,
        "section": section_name,
        "payld_va": f"0x{payld_va:x}",
        "payld_region_perms": payld_region.to_dict()["perms"] if payld_region else None,
        "payld_size": payld_sz,
        "key_hex": f"0x{key & U32_MASK:08x}",
        "steps_get_ptr": r_ptr.steps,
        "steps_get_size": r_sz.steps,
        "steps_unpack_stub": r_unp.steps,
        "steps_verify_checksum": r_chk.steps,
        "all_callee_saved_ok": (
            r_ptr.callee_saved_ok
            and r_sz.callee_saved_ok
            and r_unp.callee_saved_ok
            and r_chk.callee_saved_ok
        ),
        "pre_unpack_entropy": round(pre_entropy, 4),
        "post_unpack_entropy": round(post_entropy, 4),
        "pre_unpack_marker_hits": pre_marker_hits,
        "post_unpack_marker_hits": post_marker_hits,
        "stub_fnv1a": f"0x{stub_crc:08x}",
        "verify_fnv1a": f"0x{verify_crc:08x}",
        "fnv1a_match": stub_crc == verify_crc,
        "dumped_payld_sha256": dumped_sha,
        "dumped_image_size": len(image_dump),
        "dumped_image_sha256": sha256_hex(image_dump),
        "dumped_image_marker_hits": image_dump.count(marker),
    }

    if orig_dll is not None:
        orig_raw = orig_dll.read_bytes()
        o_ptr, o_sz, _, o_vsz, _ = find_pe_section(orig_raw, section_name)
        orig_payld = orig_raw[o_ptr:o_ptr + min(o_vsz, o_sz)]
        result["orig_payld_sha256"] = sha256_hex(orig_payld)
        result["orig_fnv1a"] = f"0x{fnv1a_32(orig_payld):08x}"
        result["sha256_parity"] = (dumped_sha == result["orig_payld_sha256"])
        result["fnv1a_parity_with_orig"] = (verify_crc == fnv1a_32(orig_payld))

    if dump_dir is not None:
        dump_dir.mkdir(parents=True, exist_ok=True)
        (dump_dir / "dumped_payld.bin").write_bytes(dumped_payld)
        (dump_dir / "dumped_image.bin").write_bytes(image_dump)
        (dump_dir / "dump_manifest.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        result["dump_dir"] = str(dump_dir)

    return result


def _parse_int(s: str) -> int:
    return int(s, 0)


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(description="Harmless PE64 section packer & emulation dumper")
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--pack", action="store_true")
    mode.add_argument("--unpack-dump", action="store_true")
    mode.add_argument("--roundtrip", action="store_true")
    p.add_argument("--src", type=Path, default=_THIS_DIR / "toy_packed_demo.dll")
    p.add_argument("--out-packed", type=Path, default=None)
    p.add_argument("--packed", type=Path, default=None)
    p.add_argument("--orig", type=Path, default=None)
    p.add_argument("--dump-dir", type=Path, default=None)
    p.add_argument("--base", type=_parse_int, default=0x200000000)
    p.add_argument("--key", type=_parse_int, default=DEFAULT_KEY)
    p.add_argument("--json", action="store_true")
    args = p.parse_args(argv)

    try:
        if args.pack:
            if args.out_packed is None:
                raise HarnessError("--pack requires --out-packed")
            out: Dict[str, Any] = pack_pe_section(args.src, args.out_packed, key=args.key)
        elif args.unpack_dump:
            if args.packed is None:
                raise HarnessError("--unpack-dump requires --packed")
            out = unpack_and_dump(
                args.packed,
                base=args.base,
                key=args.key,
                orig_dll=args.orig,
                dump_dir=args.dump_dir,
            )
        else:
            with tempfile.TemporaryDirectory() as td:
                td_p = Path(td)
                packed_path = args.out_packed if args.out_packed else (td_p / "packed_demo.dll")
                pack_rep = pack_pe_section(args.src, packed_path, key=args.key)
                dump_rep = unpack_and_dump(
                    packed_path,
                    base=args.base,
                    key=args.key,
                    orig_dll=args.src,
                    dump_dir=args.dump_dir,
                )
                out = {"pack": pack_rep, "unpack_dump": dump_rep}

        if args.json:
            print(json.dumps(out, indent=2))
        elif args.roundtrip:
            pk = out["pack"]
            ud = out["unpack_dump"]
            print(f"=== PE64 Packer + Emulation OEP Dumper (roundtrip) ===")
            print(f"Pack   : .payld {pk['payload_bytes']} B @ {pk['section_rva']} (off {pk['file_offset']}), key={pk['key_hex']}")
            print(f"Entropy: {pk['orig_entropy']:.4f} -> {pk['packed_entropy']:.4f} (delta {pk['entropy_delta']:+.4f} bits/B)")
            print(f"Marker : orig={pk['orig_marker_hits_on_disk']} -> packed={pk['packed_marker_hits_on_disk']} on disk")
            print(f"Unpack : {ud['loaded_base']} ({ud['relocs_applied']} DIR64), payld_va={ud['payld_va']} ({ud['payld_region_perms']}), steps={ud['steps_unpack_stub']}")
            print(f"Verify : marker_after={ud['post_unpack_marker_hits']}, FNV-1a={ud['verify_fnv1a']} (match={ud['fnv1a_parity_with_orig']}), SHA-256 parity={ud['sha256_parity']}")
            print(f"Dump   : aligned image {ud['dumped_image_size']} B, sha256={ud['dumped_image_sha256'][:16]}...")
        else:
            print(json.dumps(out, indent=2))
        return 0
    except HarnessError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
