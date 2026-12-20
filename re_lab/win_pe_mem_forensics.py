#!/usr/bin/env python3
"""Defensive Windows PE64 memory forensics, 4-KB page diff & IAT hook scanner.

Strictly analyzes our own unprotected/demo PE64 images (toy_packed_demo.dll and
vmp_c_demo_sdk.dll) inside win_pe_emu_harness.py at relocated base 0x200000000:
  - 4-KB page-granular pre- vs. post-execution diff (changed bytes, Shannon
    entropy delta, unexpected `.text` modifications)
  - Newly materialized ASCII string carving (`len >= 6`) across PE pages + HEAP
  - Live IAT integrity scanner comparing every in-memory IAT slot against its
    expected loader thunk (plus clean hook-simulation helper for tests)

Pure Python 3 stdlib; imports win_pe_packer_sim.py, emu_all_10_win32.py, and
win_pe_emu_harness.py read-only. Zero VMProtect code, zero anti-debug tricks.
"""

from __future__ import annotations

import argparse
import json
import re
import struct
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

_THIS_DIR = Path(__file__).resolve().parent
_REPO_ROOT = _THIS_DIR.parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

from emu_all_10_win32 import (  # noqa: E402
    All10Win32Emulator,
    FN09_SALT,
    FN10_EXTRA_ROUNDS,
    KEY_INPLACE_SEED_BYTES,
    PROFILES,
    make_profile_env,
)
from win_pe_emu_harness import (  # noqa: E402
    HarnessError,
    LoadedPE64,
    load_pe64_image,
    perm_str,
)
from win_pe_packer_sim import (  # noqa: E402
    DEFAULT_KEY,
    PackerStubEmulator,
    pack_pe_section,
    shannon_entropy,
)

PAGE_SIZE = 0x1000
ASCII_RE = re.compile(rb"[\x20-\x7e]{6,}")


def _extract_ascii_strings(data: bytes) -> List[str]:
    return [m.group(0).decode("ascii") for m in ASCII_RE.finditer(data)]


def snapshot_pe_pages(pe: LoadedPE64) -> Dict[int, Tuple[str, str, bytes]]:
    """Capture 4-KB pages inside the loaded PE image keyed by page RVA."""
    snap: Dict[int, Tuple[str, str, bytes]] = {}
    base = pe.loaded_base
    img_end = base + pe.size_of_image
    for r in pe.mem.regions:
        if r.base < base or r.base >= img_end:
            continue
        p_str = perm_str(r.perms)
        for va in range(r.base, min(r.end, img_end), PAGE_SIZE):
            off = va - r.base
            chunk = bytes(r.data[off:off + PAGE_SIZE])
            snap[va - base] = (r.name, p_str, chunk)
    return snap


def expected_iat_map(pe: LoadedPE64) -> Dict[int, Tuple[str, str, int]]:
    """Map iat_slot_va -> (dll, symbol, expected_thunk_va)."""
    return {th.iat_slot_va: (th.dll, th.symbol, th.thunk_va) for th in pe.imports}


def scan_iat_integrity(
    pe: LoadedPE64,
    expected: Dict[int, Tuple[str, str, int]],
) -> Dict[str, Any]:
    """Compare every live in-memory IAT slot against the expected loader thunk."""
    hooks: List[Dict[str, Any]] = []
    trap_start = pe.iat_trap_base
    trap_end = pe.iat_trap_base + pe.iat_trap_size
    for slot_va, (dll, symbol, exp_va) in sorted(expected.items()):
        actual_va = struct.unpack("<Q", pe.mem.read_raw(slot_va, 8))[0]
        if actual_va != exp_va:
            reg = pe.mem.find_region(actual_va, 1)
            in_trap = trap_start <= actual_va < trap_end
            hooks.append({
                "slot_va": f"0x{slot_va:x}",
                "slot_rva": f"0x{slot_va - pe.loaded_base:x}",
                "dll": dll,
                "symbol": symbol,
                "expected_va": f"0x{exp_va:x}",
                "actual_va": f"0x{actual_va:x}",
                "actual_region": reg.name if reg else "<unmapped>",
                "severity": "REDIRECTED_THUNK" if in_trap else "CRITICAL_IAT_HOOK",
            })
    return {
        "total_slots_checked": len(expected),
        "hooks_found": len(hooks),
        "clean": len(hooks) == 0,
        "hooks": hooks,
    }


def simulate_iat_hook(pe: LoadedPE64, symbol: str, fake_target_va: int) -> int:
    """Test helper: overwrite one IAT slot in memory to simulate a hook."""
    for th in pe.imports:
        if th.symbol == symbol:
            pe.mem.write_raw(th.iat_slot_va, struct.pack("<Q", fake_target_va))
            return th.iat_slot_va
    raise HarnessError(f"IAT symbol not found for hook simulation: {symbol}")


def diff_page_snapshots(
    before: Dict[int, Tuple[str, str, bytes]],
    after: Dict[int, Tuple[str, str, bytes]],
    loaded_base: int,
    *,
    payload_slice_by_rva: Optional[Dict[int, Tuple[int, int]]] = None,
) -> Dict[str, Any]:
    """Compute 4-KB page diff, entropy deltas, and newly materialized ASCII strings."""
    before_all_strings: set[str] = set()
    for _, _, b_data in before.values():
        before_all_strings.update(_extract_ascii_strings(b_data))

    modified_pages: List[Dict[str, Any]] = []
    text_modified = 0
    total_changed_bytes = 0
    all_new_strings: List[Dict[str, str]] = []

    for page_rva in sorted(before.keys()):
        sec_name, perms, b_data = before[page_rva]
        _, _, a_data = after[page_rva]
        if b_data == a_data:
            continue
        changed = sum(1 for x, y in zip(b_data, a_data) if x != y)
        total_changed_bytes += changed
        if sec_name == ".text":
            text_modified += 1

        ent_b = shannon_entropy(b_data)
        ent_a = shannon_entropy(a_data)
        b_strs = set(_extract_ascii_strings(b_data))
        a_strs = _extract_ascii_strings(a_data)
        new_strs = [s for s in a_strs if s not in b_strs and s not in before_all_strings]
        for s in new_strs:
            all_new_strings.append({"section": sec_name, "page_rva": f"0x{page_rva:x}", "string": s})

        row: Dict[str, Any] = {
            "page_rva": f"0x{page_rva:x}",
            "page_va": f"0x{loaded_base + page_rva:x}",
            "section": sec_name,
            "perms": perms,
            "changed_bytes": changed,
            "page_entropy_before": round(ent_b, 4) + 0.0,
            "page_entropy_after": round(ent_a, 4) + 0.0,
            "page_entropy_delta": round(ent_a - ent_b, 4) + 0.0,
            "new_ascii_strings": new_strs,
        }
        if payload_slice_by_rva and page_rva in payload_slice_by_rva:
            off, span = payload_slice_by_rva[page_rva]
            sub_b = shannon_entropy(b_data[off:off + span])
            sub_a = shannon_entropy(a_data[off:off + span])
            row["slice_span_bytes"] = span
            row["slice_entropy_before"] = round(sub_b, 4)
            row["slice_entropy_after"] = round(sub_a, 4)
            row["slice_entropy_delta"] = round(sub_a - sub_b, 4)
        modified_pages.append(row)

    return {
        "total_pages_scanned": len(before),
        "modified_pages_count": len(modified_pages),
        "text_pages_modified": text_modified,
        "total_changed_bytes": total_changed_bytes,
        "modified_pages": modified_pages,
        "new_ascii_strings": all_new_strings,
    }


def _carve_new_heap_strings(before_heap: bytes, after_heap: bytes) -> List[str]:
    b_strs = set(_extract_ascii_strings(before_heap))
    seen: set[str] = set()
    out: List[str] = []
    for s in _extract_ascii_strings(after_heap):
        if s not in b_strs and s not in seen:
            seen.add(s)
            out.append(s)
    return out


def analyze_packer_target(
    demo_dll: Path,
    *,
    base: int = 0x200000000,
    key: int = DEFAULT_KEY,
) -> Dict[str, Any]:
    with tempfile.TemporaryDirectory() as td:
        packed = Path(td) / "packed_demo.dll"
        pk = pack_pe_section(demo_dll, packed, key=key)
        pe = load_pe64_image(packed, target_base=base)
        iat_exp = expected_iat_map(pe)
        before_pages = snapshot_pe_pages(pe)
        before_heap = pe.mem.read_raw(pe.heap_base, pe.heap_size)

        emu = PackerStubEmulator(pe)
        r_p = emu.call_impure("toy_get_payload_ptr", [])
        r_s = emu.call_impure("toy_get_payload_size", [])
        payld_va = r_p.rax
        payld_sz = r_s.rax & 0xFFFFFFFF
        r_u = emu.call_impure("toy_unpack_stub", [payld_va, payld_sz, key & 0xFFFFFFFF])

        after_pages = snapshot_pe_pages(pe)
        after_heap = pe.mem.read_raw(pe.heap_base, pe.heap_size)
        payld_rva = payld_va - base
        page_rva = payld_rva & ~(PAGE_SIZE - 1)
        diff = diff_page_snapshots(
            before_pages,
            after_pages,
            base,
            payload_slice_by_rva={page_rva: (payld_rva - page_rva, payld_sz)},
        )
        iat_scan = scan_iat_integrity(pe, iat_exp)
        return {
            "target": "packer",
            "dll": demo_dll.name,
            "loaded_base": f"0x{base:x}",
            "relocs_applied": pe.relocs_applied,
            "null_page_mapped": pe.mem.find_region(0, 1) is not None,
            "pack_entropy_orig": pk["orig_entropy"],
            "pack_entropy_packed": pk["packed_entropy"],
            "steps_unpack_stub": r_u.steps,
            "unpack_fnv1a": f"0x{r_u.rax & 0xFFFFFFFF:08x}",
            "diff": diff,
            "new_heap_strings": _carve_new_heap_strings(before_heap, after_heap),
            "iat_scan": iat_scan,
        }


def analyze_all10_target(
    sdk_dll: Path,
    *,
    base: int = 0x200000000,
    profile: str = "default",
) -> Dict[str, Any]:
    pe = load_pe64_image(sdk_dll, target_base=base)
    iat_exp = expected_iat_map(pe)
    before_pages = snapshot_pe_pages(pe)
    before_heap = pe.mem.read_raw(pe.heap_base, pe.heap_size)

    env = make_profile_env(profile)
    emu = All10Win32Emulator(pe, env)
    guid_b = PROFILES[profile]["registry"][r"HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid"].encode("ascii")

    steps = 0
    steps += emu.call_impure("fn01_fetch_and_store_hwid", []).steps
    guid_ptr = env.heap_alloc(pe.mem, len(guid_b) + 1, zero=True)
    pe.mem.write(guid_ptr, guid_b)
    r02 = emu.call_impure("fn02_hash_hwid_param", [guid_ptr, len(guid_b)])
    steps += r02.steps
    disk_ptr = env.heap_alloc(pe.mem, 40, zero=True)
    steps += emu.call_impure("fn03_fetch_disk_into_struct", [disk_ptr]).steps
    d_total, d_free, d_fs_id, _, d_tag = struct.unpack("<QQQQQ", pe.mem.read(disk_ptr, 40))
    r04 = emu.call_impure("fn04_mix_disk_params", [d_total, d_free, d_fs_id])
    steps += r04.steps
    key_ptr = env.heap_alloc(pe.mem, len(KEY_INPLACE_SEED_BYTES), zero=True)
    pe.mem.write(key_ptr, KEY_INPLACE_SEED_BYTES)
    steps += emu.call_impure("fn05_derive_hwid_key_inplace", [key_ptr, len(KEY_INPLACE_SEED_BYTES), d_tag]).steps
    emu.xmm[0] = 0
    steps += emu.call_impure("fn06_fetch_system_score", []).steps
    crc_ptr = env.heap_alloc(pe.mem, 8, zero=True)
    fold_ptr = env.heap_alloc(pe.mem, 8, zero=True)
    steps += emu.call_impure("fn07_fold_hwid_and_disk", [guid_ptr, d_total, crc_ptr, fold_ptr]).steps
    host_buf = env.heap_alloc(pe.mem, 64, zero=True)
    steps += emu.call_impure("fn08_fetch_and_scramble_hostinfo", [host_buf, 64]).steps
    scrambled_host = pe.mem.read_cstr(host_buf)
    r09 = emu.call_impure("fn09_fetch_cpu_ram_fingerprint", [FN09_SALT])
    steps += r09.steps
    state_ptr = env.heap_alloc(pe.mem, 88, zero=True)
    pe.mem.write_u64(state_ptr + 0x00, r02.rax)
    pe.mem.write(state_ptr + 0x08, pe.mem.read(disk_ptr, 40))
    pe.mem.write_u32(state_ptr + 0x30, r04.rax & 0xFFFFFFFF)
    pe.mem.write_u32(state_ptr + 0x34, struct.unpack("<I", pe.mem.read(crc_ptr, 4))[0])
    pe.mem.write_u64(state_ptr + 0x38, pe.mem.read_u64(fold_ptr))
    pe.mem.write_u64(state_ptr + 0x40, r09.rax)
    steps += emu.call_impure("fn10_update_session_state", [state_ptr, FN10_EXTRA_ROUNDS]).steps

    after_pages = snapshot_pe_pages(pe)
    after_heap = pe.mem.read_raw(pe.heap_base, pe.heap_size)
    diff = diff_page_snapshots(before_pages, after_pages, base)
    iat_scan = scan_iat_integrity(pe, iat_exp)
    return {
        "target": "all10",
        "dll": sdk_dll.name,
        "profile": profile,
        "loaded_base": f"0x{base:x}",
        "relocs_applied": pe.relocs_applied,
        "null_page_mapped": pe.mem.find_region(0, 1) is not None,
        "total_steps": steps,
        "api_call_count": len(env.api_trace),
        "scrambled_host": scrambled_host,
        "diff": diff,
        "new_heap_strings": _carve_new_heap_strings(before_heap, after_heap),
        "iat_scan": iat_scan,
    }


def _parse_int(s: str) -> int:
    return int(s, 0)


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(description="PE64 memory forensics, 4-KB page diff & IAT hook scanner")
    p.add_argument("--target", choices=("packer", "all10", "both"), default="both")
    p.add_argument("--base", type=_parse_int, default=0x200000000)
    p.add_argument("--profile", choices=sorted(PROFILES.keys()), default="default")
    p.add_argument("--json", action="store_true")
    args = p.parse_args(argv)

    try:
        reports: Dict[str, Any] = {}
        if args.target in ("packer", "both"):
            reports["packer"] = analyze_packer_target(_THIS_DIR / "toy_packed_demo.dll", base=args.base)
        if args.target in ("all10", "both"):
            reports["all10"] = analyze_all10_target(_REPO_ROOT / "vmp_c_demo_sdk.dll", base=args.base, profile=args.profile)

        if args.json:
            print(json.dumps(reports if args.target == "both" else reports[args.target], indent=2))
        else:
            for name, rep in reports.items():
                d = rep["diff"]
                ia = rep["iat_scan"]
                print(f"=== Memory Forensics: {name} ({rep['dll']} @ {rep['loaded_base']}) ===")
                print(f"Pages : {d['modified_pages_count']}/{d['total_pages_scanned']} modified, "
                      f"changed={d['total_changed_bytes']} B, .text_modified={d['text_pages_modified']}")
                for mp in d["modified_pages"]:
                    extra = ""
                    if "slice_entropy_before" in mp:
                        extra = f" | slice({mp['slice_span_bytes']}B): {mp['slice_entropy_before']:.4f}->{mp['slice_entropy_after']:.4f}"
                    print(f"  {mp['section']:8s} {mp['page_rva']} ({mp['perms']}) {mp['changed_bytes']:4d} B | "
                          f"page_ent: {mp['page_entropy_before']:.4f}->{mp['page_entropy_after']:.4f}{extra}")
                    if mp["new_ascii_strings"]:
                        print(f"    new_pe_strings : {mp['new_ascii_strings']}")
                if rep["new_heap_strings"]:
                    print(f"  new_heap_strings : {rep['new_heap_strings']}")
                print(f"IAT   : checked={ia['total_slots_checked']}, hooks={ia['hooks_found']}, clean={ia['clean']}")
        return 0
    except HarnessError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
