#!/usr/bin/env python3
"""End-to-End Unicorn-2 Unpack-, OEP-Dump-, PE-Rebuild-, Capstone-CFG- & Re-Emu-Pipeline.

Fuehrt auf `re_lab/toy_packed_demo.dll` (rein lesend!) in einem geschlossenen
Workflow alle Schritte ohne temporaere Reste im Repo aus (Default: `TemporaryDirectory`,
optional `--out-dir <dir>`):
  1. Temporäres Packen von `.payld` via `win_pe_packer_sim.py` (read-only Import),
  2. Laden @ `0x200000000` in **Unicorn 2.1.4** + `UC_HOOK_MEM_WRITE`-Ueberwachung
     der Entschluesselung (`packed -> unpacked` Entropie-Abfall & Schreib-Range),
  3. Live-Dump aus dem Unicorn-RAM & Rebuild einer disk-aligned PE32+-DLL
     @ `0x180000000` via `win_pe_rebuilder.py` (read-only Import),
  4. Doppelvalidierung via **`pefile`** (`.venv`) und
     **`pe_integrity_and_clone_cluster.py`**,
  5. `objdump`-freie Disassembly/CFG-Analyse via **`capstone_cfg_builder.py`**,
  6. Duale Unicorn-2-Re-Emulation @ `0x180000000` & `0x300000000` (`0xbe4bcb10`),
  7. Optionaler Laufzeitvergleich vs. Pure-Python (`--compare-stdlib`) samt
     SHA-256-Paritaet & 1-Byte-Tamper-Negativtest.

Delegiert unter System-`python3` automatisch an `.venv/bin/python -B`
(abschaltbar per `--no-venv`). Alle Altmodule und Quell-DLLs bleiben unveraendert.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time
from typing import Any, Optional

LAB_DIR = Path(__file__).resolve().parent
ROOT_DIR = LAB_DIR.parent
VENV_PYTHON = ROOT_DIR / ".venv" / "bin" / "python"
SRC_DLL = LAB_DIR / "toy_packed_demo.dll"

if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

try:
    import capstone  # type: ignore  # noqa: F401
    import pefile  # type: ignore
    import unicorn  # type: ignore

    BACKEND_AVAILABLE = True
except ImportError:
    pefile = None  # type: ignore
    unicorn = None  # type: ignore
    BACKEND_AVAILABLE = False

from capstone_cfg_builder import build_cfg_from_pe_bytes  # noqa: E402
import pe_integrity_and_clone_cluster as pe_integrity  # noqa: E402
import unicorn_capstone_backend as ucb  # noqa: E402
from win_pe_emu_harness import LoadedPE64, load_pe64_image  # noqa: E402
from win_pe_packer_sim import (  # noqa: E402
    DEFAULT_KEY,
    MARKER_BYTES,
    compute_pe_checksum,
    find_pe_section,
    fnv1a_32,
    pack_pe_section,
    sha256_hex,
    shannon_entropy,
    unpack_and_dump,
)
from win_pe_rebuilder import rebuild_pe64_from_virtual_dump  # noqa: E402

UNPACK_BASE = 0x200000000
REBUILD_BASE = 0x180000000
ALT_RELOC_BASE = 0x300000000
EXPECTED_FNV1A = 0xBE4BCB10
U32_MASK = 0xFFFFFFFF


def find_backend_python() -> Optional[Path]:
    """Gibt den Interpreter mit Unicorn, Capstone und pefile zurueck."""
    if BACKEND_AVAILABLE:
        return Path(sys.executable)
    if VENV_PYTHON.is_file():
        return VENV_PYTHON
    return None


def _file_sha256(path: Path) -> str:
    """Berechnet den SHA-256-Hash einer Datei auf Platte."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _call_uc_export(
    mu: Any,
    pe: LoadedPE64,
    rmap: dict[str, int],
    export_name: str,
    args: list[int],
    max_steps: int = 50000,
) -> tuple[int, bool, float]:
    """Ruft einen Export in Unicorn 2 auf und liefert `(rax, callee_ok, elapsed_ms)`."""
    rsp0 = ucb._reset_uc_state(mu, pe, args, rmap)
    entry = pe.exports[export_name]
    t0 = time.perf_counter()
    mu.emu_start(entry, pe.ret_sentinel, count=max_steps)
    dt_ms = (time.perf_counter() - t0) * 1000.0
    rax = mu.reg_read(rmap["rax"])
    callee_ok = (
        all(mu.reg_read(rmap[k]) == v for k, v in ucb.CALLEE_INIT.items())
        and mu.reg_read(rmap["rsp"]) == rsp0 + 8
    )
    return rax, callee_ok, dt_ms


def _dump_virtual_image_from_unicorn(mu: Any, pe: LoadedPE64) -> bytes:
    """Dumpt das vollstaendige `SizeOfImage`-Abbild direkt aus dem Unicorn-2-RAM."""
    img = bytearray(pe.size_of_image)
    base = pe.loaded_base
    for reg in pe.mem.regions:
        if reg.base >= base and reg.base + reg.size <= base + pe.size_of_image:
            off = reg.base - base
            chunk = bytes(mu.mem_read(reg.base, reg.size))
            img[off : off + len(chunk)] = chunk
    return bytes(img)


def _unpack_with_unicorn(
    packed_dll: Path,
    key: int = DEFAULT_KEY,
    base: int = UNPACK_BASE,
    bench_iters: int = 20,
) -> tuple[bytes, bytes, dict[str, Any]]:
    """Entpackt `.payld` live in Unicorn 2 mit `UC_HOOK_MEM_WRITE`-Ueberwachung."""
    pe = load_pe64_image(packed_dll, target_base=base)
    mu = ucb.map_loaded_pe_to_unicorn(pe)
    rmap = ucb._uc_reg_map()

    payld_va, ok_ptr, _ = _call_uc_export(mu, pe, rmap, "toy_get_payload_ptr", [])
    payld_sz_raw, ok_sz, _ = _call_uc_export(mu, pe, rmap, "toy_get_payload_size", [])
    payld_sz = payld_sz_raw & U32_MASK

    pre_bytes = bytes(mu.mem_read(payld_va, payld_sz))
    pre_entropy = shannon_entropy(pre_bytes)
    pre_marker_hits = pre_bytes.count(MARKER_BYTES)

    # UC_HOOK_MEM_WRITE ueberwacht die realen Entschluesselungsschreibzugriffe in .payld
    min_wr = payld_va + payld_sz
    max_wr_end = payld_va
    wr_count = 0
    wr_bytes = 0
    unique_wr_addrs: set[int] = set()

    def hook_write(_uc: Any, _access: int, address: int, size: int, _value: int, _user: Any) -> None:
        """Protokolliert jeden Schreibzugriff innerhalb des `.payld`-Adressbereichs."""
        nonlocal min_wr, max_wr_end, wr_count, wr_bytes
        if payld_va <= address < payld_va + payld_sz:
            wr_count += 1
            wr_bytes += size
            if address < min_wr:
                min_wr = address
            if address + size > max_wr_end:
                max_wr_end = address + size
            for off in range(address, address + size):
                unique_wr_addrs.add(off)

    h_wr = mu.hook_add(unicorn.UC_HOOK_MEM_WRITE, hook_write)
    stub_crc_raw, ok_unp, single_ms = _call_uc_export(
        mu, pe, rmap, "toy_unpack_stub", [payld_va, payld_sz, key & U32_MASK]
    )
    mu.hook_del(h_wr)
    stub_crc = stub_crc_raw & U32_MASK

    post_bytes = bytes(mu.mem_read(payld_va, payld_sz))
    post_entropy = shannon_entropy(post_bytes)
    post_marker_hits = post_bytes.count(MARKER_BYTES)

    verify_crc_raw, ok_chk, verify_ms = _call_uc_export(
        mu, pe, rmap, "toy_verify_checksum", [payld_va, payld_sz]
    )
    verify_crc = verify_crc_raw & U32_MASK

    dump_bytes = _dump_virtual_image_from_unicorn(mu, pe)

    # Schneller Warm-JIT-Benchmark ohne Hook (auf separater gepackter Instanz-Kopie pro Iteration)
    warm_ms_total = 0.0
    if bench_iters > 0:
        for _ in range(bench_iters):
            mu.mem_write(payld_va, pre_bytes)
            _r, _ok, dt = _call_uc_export(
                mu, pe, rmap, "toy_unpack_stub", [payld_va, payld_sz, key & U32_MASK]
            )
            warm_ms_total += dt
    warm_ms_avg = (warm_ms_total / bench_iters) if bench_iters > 0 else single_ms

    info = {
        "loaded_base": hex(pe.loaded_base),
        "relocs_applied": pe.relocs_applied,
        "null_page_mapped": pe.mem.find_region(0, 1) is not None,
        "payld_va": hex(payld_va),
        "payld_size": payld_sz,
        "write_hook_count": wr_count,
        "write_hook_bytes": wr_bytes,
        "unique_bytes_written": len(unique_wr_addrs),
        "write_range_start": hex(min_wr) if wr_count else None,
        "write_range_end": hex(max_wr_end) if wr_count else None,
        "pre_entropy": round(pre_entropy, 4),
        "post_entropy": round(post_entropy, 4),
        "entropy_drop": round(pre_entropy - post_entropy, 4),
        "pre_marker_hits": pre_marker_hits,
        "post_marker_hits": post_marker_hits,
        "stub_fnv1a": f"0x{stub_crc:08x}",
        "verify_fnv1a": f"0x{verify_crc:08x}",
        "fnv1a_match": (stub_crc == verify_crc),
        "dumped_payld_sha256": sha256_hex(post_bytes),
        "dumped_image_size": len(dump_bytes),
        "dumped_image_sha256": sha256_hex(dump_bytes),
        "callee_saved_ok": (ok_ptr and ok_sz and ok_unp and ok_chk),
        "uc_unpack_hooked_ms": round(single_ms, 4),
        "uc_unpack_warm_ms": round(warm_ms_avg, 4),
        "uc_verify_ms": round(verify_ms, 4),
    }
    return post_bytes, dump_bytes, info


def _validate_with_pefile(rebuilt_bytes: bytes) -> dict[str, Any]:
    """Validiert eine rekonstruierte PE32+-DLL mit `pefile` aus `.venv/`."""
    pe_obj = pefile.PE(data=rebuilt_bytes, fast_load=False)
    try:
        stored_cs = int(pe_obj.OPTIONAL_HEADER.CheckSum)
        calc_cs = int(pe_obj.generate_checksum())
        sec_names = [s.Name.rstrip(b"\x00").decode("ascii", errors="replace") for s in pe_obj.sections]
        exports = []
        if hasattr(pe_obj, "DIRECTORY_ENTRY_EXPORT"):
            exports = [e.name.decode("ascii", errors="replace") for e in pe_obj.DIRECTORY_ENTRY_EXPORT.symbols if e.name]
        imports = []
        if hasattr(pe_obj, "DIRECTORY_ENTRY_IMPORT"):
            imports = [d.dll.decode("ascii", errors="replace") for d in pe_obj.DIRECTORY_ENTRY_IMPORT]
        reloc_entries = 0
        if hasattr(pe_obj, "DIRECTORY_ENTRY_BASERELOC"):
            for blk in pe_obj.DIRECTORY_ENTRY_BASERELOC:
                reloc_entries += sum(1 for e in blk.entries if e.type == 10)
        return {
            "pefile_version": pefile.__version__,
            "image_base": hex(int(pe_obj.OPTIONAL_HEADER.ImageBase)),
            "size_of_image": int(pe_obj.OPTIONAL_HEADER.SizeOfImage),
            "stored_checksum": hex(stored_cs),
            "calculated_checksum": hex(calc_cs),
            "checksum_valid": (stored_cs == calc_cs),
            "num_sections": len(sec_names),
            "sections": sec_names,
            "export_count": len(exports),
            "exports": exports,
            "import_dll_count": len(imports),
            "import_dlls": imports,
            "dir64_relocs": reloc_entries,
        }
    finally:
        pe_obj.close()


def _reemulate_rebuilt(rebuilt_path: Path, base: int) -> dict[str, Any]:
    """Re-emuliert `toy_verify_checksum` der rekonstruierten DLL in Unicorn 2 bei Zielbasis `base`."""
    pe = load_pe64_image(rebuilt_path, target_base=base)
    mu = ucb.map_loaded_pe_to_unicorn(pe)
    rmap = ucb._uc_reg_map()
    payld_va, ok_ptr, _ = _call_uc_export(mu, pe, rmap, "toy_get_payload_ptr", [])
    payld_sz_raw, ok_sz, _ = _call_uc_export(mu, pe, rmap, "toy_get_payload_size", [])
    payld_sz = payld_sz_raw & U32_MASK
    payld_bytes = bytes(mu.mem_read(payld_va, payld_sz))
    chk_raw, ok_chk, dt_ms = _call_uc_export(mu, pe, rmap, "toy_verify_checksum", [payld_va, payld_sz])
    chk = chk_raw & U32_MASK
    return {
        "base": hex(base),
        "relocs_applied": pe.relocs_applied,
        "payld_va": hex(payld_va),
        "payld_sha256": sha256_hex(payld_bytes),
        "fnv1a_hex": f"0x{chk:08x}",
        "expected_match": (chk == EXPECTED_FNV1A),
        "callee_saved_ok": (ok_ptr and ok_sz and ok_chk),
        "elapsed_ms": round(dt_ms, 4),
    }


def _run_tamper_negative_test(packed_dll: Path, orig_payld_sha: str, work_dir: Path) -> dict[str, Any]:
    """Negativtest: kippt 1 Byte im gepackten `.payld` und weist sichere Fehlererkennung nach."""
    tampered_path = work_dir / "toy_packed_tampered.dll"
    raw = bytearray(packed_dll.read_bytes())
    raw_ptr, _raw_sz, _vaddr, _vsize, csum_off = find_pe_section(bytes(raw), ".payld")
    orig_byte = raw[raw_ptr]
    raw[raw_ptr] ^= 0x01
    struct.pack_into("<I", raw, csum_off, 0)
    new_cs = compute_pe_checksum(bytes(raw), csum_off)
    struct.pack_into("<I", raw, csum_off, new_cs)
    tampered_path.write_bytes(bytes(raw))

    tampered_payld, _dump, info = _unpack_with_unicorn(tampered_path, bench_iters=0)
    tampered_sha = sha256_hex(tampered_payld)
    crc_mismatch = (int(info["stub_fnv1a"], 16) != EXPECTED_FNV1A)
    sha_mismatch = (tampered_sha != orig_payld_sha)
    return {
        "flipped_file_offset": hex(raw_ptr),
        "byte_change": f"0x{orig_byte:02x} -> 0x{raw[raw_ptr]:02x}",
        "stub_fnv1a": info["stub_fnv1a"],
        "expected_fnv1a": f"0x{EXPECTED_FNV1A:08x}",
        "crc_mismatch": crc_mismatch,
        "sha256_mismatch": sha_mismatch,
        "tamper_detected": (crc_mismatch and sha_mismatch),
    }


def run_pipeline(out_dir: Optional[Path] = None, compare_stdlib: bool = True) -> dict[str, Any]:
    """Fuehrt die gesamte End-to-End Unpack-/Dump-/Rebuild-/CFG-/Re-Emu-Pipeline aus."""
    src_sha_before = _file_sha256(SRC_DLL)
    orig_raw = SRC_DLL.read_bytes()
    o_ptr, o_sz, _, o_vsz, _ = find_pe_section(orig_raw, ".payld")
    orig_payld = orig_raw[o_ptr : o_ptr + min(o_vsz, o_sz)]
    orig_payld_sha = sha256_hex(orig_payld)
    orig_fnv1a = fnv1a_32(orig_payld)

    ctx_mgr = tempfile.TemporaryDirectory(prefix="vmp_uc_unpack_") if out_dir is None else None
    work_dir = Path(ctx_mgr.name) if ctx_mgr is not None else out_dir
    assert work_dir is not None
    work_dir.mkdir(parents=True, exist_ok=True)
    try:
        packed_path = work_dir / "toy_packed_temp.dll"
        rebuilt_path = work_dir / "toy_rebuilt_from_uc.dll"

        # 1) Temporaer packen (nur im TempDir/OutDir, Quelle unveraendert)
        pack_info = pack_pe_section(SRC_DLL, packed_path, section_name=".payld", key=DEFAULT_KEY)

        # 2) Unicorn-2 Live-Unpack mit UC_HOOK_MEM_WRITE & RAM-Dump
        uc_payld, dump_bytes, uc_info = _unpack_with_unicorn(packed_path, key=DEFAULT_KEY, base=UNPACK_BASE)

        # 3) Disk-aligned PE64-Rebuild @ 0x180000000
        rebuilt_bytes, rebuild_info = rebuild_pe64_from_virtual_dump(
            dump_bytes,
            dump_loaded_base=UNPACK_BASE,
            target_image_base=REBUILD_BASE,
            out_dll=rebuilt_path,
        )

        # 4) Doppelvalidierung: pefile + pe_integrity_and_clone_cluster
        pefile_info = _validate_with_pefile(rebuilt_bytes)
        integ_raw = pe_integrity.audit_pe_bytes(rebuilt_bytes, rebuilt_path.name)
        integrity_info = {
            "clean": bool(integ_raw.get("clean", False)),
            "error_count": int(integ_raw.get("error_count", 0)),
            "anomalies": integ_raw.get("anomalies", []),
            "checksum_ok": bool(integ_raw.get("checksum_ok", False)),
            "checksum_stored": integ_raw.get("checksum_stored"),
            "checksum_computed": integ_raw.get("checksum_computed"),
            "export_count": integ_raw.get("export_count"),
            "import_dll_count": integ_raw.get("import_dll_count"),
            "reloc_dir64_count": integ_raw.get("reloc_dir64_count"),
        }

        # 5) objdump-freier Capstone-5 CFG auf der rekonstruierten DLL
        cfg_verify = build_cfg_from_pe_bytes(rebuilt_bytes, "toy_verify_checksum")
        cfg_unpack = build_cfg_from_pe_bytes(rebuilt_bytes, "toy_unpack_stub")
        cfg_summary = {
            "toy_verify_checksum": {
                "insns": cfg_verify["metrics"]["insns"],
                "blocks": cfg_verify["metrics"]["blocks"],
                "edges": cfg_verify["metrics"]["edges"],
                "cc": cfg_verify["metrics"]["cyclomatic_complexity"],
                "loops": cfg_verify["metrics"]["loops"],
                "xrefs": cfg_verify["metrics"]["rip_xrefs"],
            },
            "toy_unpack_stub": {
                "insns": cfg_unpack["metrics"]["insns"],
                "blocks": cfg_unpack["metrics"]["blocks"],
                "edges": cfg_unpack["metrics"]["edges"],
                "cc": cfg_unpack["metrics"]["cyclomatic_complexity"],
                "loops": cfg_unpack["metrics"]["loops"],
                "xrefs": cfg_unpack["metrics"]["rip_xrefs"],
            },
        }

        # 6) Duale Re-Emulation @ 0x180000000 und @ 0x300000000
        reemu_180 = _reemulate_rebuilt(rebuilt_path, REBUILD_BASE)
        reemu_300 = _reemulate_rebuilt(rebuilt_path, ALT_RELOC_BASE)

        # 7) Optionaler Vergleich gegen Pure-Python win_pe_packer_sim.unpack_and_dump
        stdlib_cmp: Optional[dict[str, Any]] = None
        if compare_stdlib:
            from win_pe_packer_sim import PackerStubEmulator

            t_py0 = time.perf_counter()
            py_res = unpack_and_dump(packed_path, base=UNPACK_BASE, key=DEFAULT_KEY, orig_dll=SRC_DLL)
            py_total_ms = (time.perf_counter() - t_py0) * 1000.0
            # Isolierte Stub-Laufzeit fuer fairen Apples-to-Apples-Vergleich
            pe_py = load_pe64_image(packed_path, target_base=UNPACK_BASE)
            emu_py = PackerStubEmulator(pe_py)
            va_py = emu_py.call_impure("toy_get_payload_ptr", []).rax
            sz_py = emu_py.call_impure("toy_get_payload_size", []).rax & U32_MASK
            t_st0 = time.perf_counter()
            emu_py.call_impure("toy_unpack_stub", [va_py, sz_py, DEFAULT_KEY & U32_MASK])
            py_stub_ms = (time.perf_counter() - t_st0) * 1000.0
            uc_warm = uc_info["uc_unpack_warm_ms"]
            uc_hooked = uc_info["uc_unpack_hooked_ms"]
            stdlib_cmp = {
                "stdlib_total_ms": round(py_total_ms, 2),
                "stdlib_stub_ms": round(py_stub_ms, 2),
                "stdlib_steps_unpack_stub": py_res["steps_unpack_stub"],
                "stdlib_payld_sha256": py_res["dumped_payld_sha256"],
                "uc_unpack_hooked_ms": uc_hooked,
                "uc_unpack_warm_ms": uc_warm,
                "speedup_stub_warm_vs_stdlib": round(py_stub_ms / uc_warm, 1) if uc_warm > 0 else 0.0,
                "speedup_stub_hooked_vs_stdlib": round(py_stub_ms / uc_hooked, 1) if uc_hooked > 0 else 0.0,
                "sha256_parity_with_stdlib": (uc_info["dumped_payld_sha256"] == py_res["dumped_payld_sha256"]),
                "sha256_parity_with_orig": (uc_info["dumped_payld_sha256"] == orig_payld_sha),
            }

        # 8) Negativtest (1-Byte-Tamper im gepackten .payld)
        neg_test = _run_tamper_negative_test(packed_path, orig_payld_sha, work_dir)
    finally:
        if ctx_mgr is not None:
            ctx_mgr.cleanup()

    src_sha_after = _file_sha256(SRC_DLL)
    all_ok = (
        src_sha_before == src_sha_after
        and sha256_hex(uc_payld) == orig_payld_sha
        and orig_fnv1a == EXPECTED_FNV1A
        and uc_info["fnv1a_match"]
        and uc_info["callee_saved_ok"]
        and uc_info["post_entropy"] < uc_info["pre_entropy"]
        and pefile_info["checksum_valid"]
        and integrity_info["clean"]
        and reemu_180["expected_match"]
        and reemu_300["expected_match"]
        and reemu_180["callee_saved_ok"]
        and reemu_300["callee_saved_ok"]
        and neg_test["tamper_detected"]
        and (stdlib_cmp is None or stdlib_cmp["sha256_parity_with_stdlib"])
    )

    return {
        "status": "ok",
        "all_ok": all_ok,
        "unicorn_version": unicorn.__version__,
        "pefile_version": pefile.__version__,
        "src_dll": SRC_DLL.name,
        "src_sha256": src_sha_before,
        "source_dll_unchanged": (src_sha_before == src_sha_after),
        "orig_payld_sha256": orig_payld_sha,
        "orig_fnv1a": f"0x{orig_fnv1a:08x}",
        "pack": {
            "payload_bytes": pack_info["payload_bytes"],
            "orig_entropy": pack_info["orig_entropy"],
            "packed_entropy": pack_info["packed_entropy"],
            "orig_marker_hits": pack_info["orig_marker_hits_on_disk"],
            "packed_marker_hits": pack_info["packed_marker_hits_on_disk"],
        },
        "unicorn_unpack": uc_info,
        "rebuild": {
            "rebuilt_size_bytes": len(rebuilt_bytes),
            "runtime_sections_kept": rebuild_info["runtime_sections_kept"],
            "debug_sections_dropped": rebuild_info["debug_sections_dropped"],
            "iat_slots_restored": rebuild_info["iat_slots_restored"],
            "dir64_reversed": rebuild_info["dir64_reversed"],
            "rebuilt_checksum": rebuild_info["rebuilt_checksum"],
            "rebuilt_size_of_image": rebuild_info["rebuilt_size_of_image"],
            "old_size_of_image": rebuild_info["old_size_of_image"],
            "rebuilt_sha256": rebuild_info["rebuilt_sha256"],
            "directory_checks": rebuild_info["directory_checks"],
        },
        "pefile_validation": pefile_info,
        "integrity_audit": integrity_info,
        "capstone_cfg": cfg_summary,
        "reemulation": {"base_180": reemu_180, "base_300": reemu_300},
        "stdlib_comparison": stdlib_cmp,
        "negative_test": neg_test,
    }


def _print_text_report(report: dict[str, Any]) -> None:
    """Gibt eine kompakte Zusammenfassung der 8 Pipeline-Stufen auf stdout aus."""
    uc = report["unicorn_unpack"]
    rb = report["rebuild"]
    pf = report["pefile_validation"]
    ig = report["integrity_audit"]
    r1 = report["reemulation"]["base_180"]
    r3 = report["reemulation"]["base_300"]
    nt = report["negative_test"]
    print(f"Unicorn {report['unicorn_version']} + pefile {report['pefile_version']} | all_ok={report['all_ok']} | src_unchanged={report['source_dll_unchanged']}")
    print(f"[pack+uc] .payld {uc['payld_size']}B @ {uc['payld_va']} | write_hook={uc['write_hook_count']}w/{uc['write_hook_bytes']}B ({uc['write_range_start']}..{uc['write_range_end']})")
    print(f"[entropy] packed={uc['pre_entropy']:.4f} -> unpacked={uc['post_entropy']:.4f} (drop={uc['entropy_drop']:.4f}) | markers {uc['pre_marker_hits']} -> {uc['post_marker_hits']}")
    print(f"[rebuild] {rb['rebuilt_size_bytes']}B | pefile_cs_ok={pf['checksum_valid']} | integrity_clean={ig['clean']} (anomalies={len(ig['anomalies'])}) | secs={pf['num_sections']} relocs={pf['dir64_relocs']}")
    print(f"[cfg    ] verify={report['capstone_cfg']['toy_verify_checksum']} | unpack={report['capstone_cfg']['toy_unpack_stub']}")
    print(f"[re-emu ] @0x180000000={r1['fnv1a_hex']}({r1['expected_match']}) | @0x300000000={r3['fnv1a_hex']}({r3['expected_match']})")
    if report["stdlib_comparison"]:
        sc = report["stdlib_comparison"]
        print(
            f"[speed  ] stdlib_stub={sc['stdlib_stub_ms']}ms (total={sc['stdlib_total_ms']}ms) "
            f"vs uc_hooked={sc['uc_unpack_hooked_ms']}ms / uc_warm={sc['uc_unpack_warm_ms']}ms "
            f"({sc['speedup_stub_warm_vs_stdlib']}x warm, {sc['speedup_stub_hooked_vs_stdlib']}x hooked) | "
            f"sha_parity={sc['sha256_parity_with_stdlib']}"
        )
    print(f"[negtest] {nt['byte_change']} @ {nt['flipped_file_offset']} -> fnv1a={nt['stub_fnv1a']} detected={nt['tamper_detected']}")


def main(argv: Optional[list[str]] = None) -> int:
    """CLI-Einstiegspunkt mit automatischer `.venv`-Delegation und `--no-venv`-Fallback."""
    parser = argparse.ArgumentParser(description="End-to-End Unicorn-2 Unpack-, Rebuild- & Re-Emu-Pipeline")
    parser.add_argument("--out-dir", type=Path, default=None, help="Ausgabeverzeichnis (Default: TemporaryDirectory)")
    parser.add_argument("--compare-stdlib", action="store_true", help="Vergleiche Wall-Time & SHA-256 gegen win_pe_packer_sim.py")
    parser.add_argument("--json", action="store_true", help="JSON-Ausgabe statt Textbericht")
    parser.add_argument("--no-venv", action="store_true", help="Keine Delegation an .venv/bin/python")
    args = parser.parse_args(argv)

    if not BACKEND_AVAILABLE:
        if not args.no_venv and VENV_PYTHON.is_file():
            cmd = [str(VENV_PYTHON), "-B", str(Path(__file__).resolve())]
            cmd.extend(sys.argv[1:] if argv is None else argv)
            proc = subprocess.run(cmd, check=False)
            return proc.returncode
        fallback = {
            "status": "unavailable",
            "reason": "unicorn/capstone/pefile nicht im aktuellen Interpreter verfuegbar (--no-venv gesetzt oder .venv fehlt)",
            "backend_python": str(find_backend_python() or ""),
        }
        if args.json:
            print(json.dumps(fallback, indent=2))
        else:
            print(f"[unavailable] {fallback['reason']}")
        return 0

    report = run_pipeline(out_dir=args.out_dir, compare_stdlib=args.compare_stdlib)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        _print_text_report(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
