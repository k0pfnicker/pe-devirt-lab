#!/usr/bin/env python3
"""Smoke- & Paritätstest für alle 10 exportierten Funktionen (ohne Extra-EXE)."""

import ctypes
import json
import os
import subprocess
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))

SAMPLE_HWID = b"TEST-HWID-1234"
SAMPLE_TOTAL = 511033999360
SAMPLE_FREE = 497145589760
SAMPLE_FS_ID = 0x12345678
SAMPLE_SALT = 0xCAFEBABE
SAMPLE_SEED = 0x0123456789ABCDEF


class DiskMetrics(ctypes.Structure):
    _fields_ = [
        ("total_bytes", ctypes.c_uint64),
        ("free_bytes", ctypes.c_uint64),
        ("fs_id", ctypes.c_uint64),
        ("raw_block_sectors", ctypes.c_uint64),
        ("derived_tag", ctypes.c_uint64),
    ]


class SessionState(ctypes.Structure):
    _fields_ = [
        ("hwid_hash", ctypes.c_uint64),
        ("disk", DiskMetrics),
        ("disk_mix", ctypes.c_uint32),
        ("hwid_crc", ctypes.c_uint32),
        ("folded_pair", ctypes.c_uint64),
        ("cpu_ram_fp", ctypes.c_uint64),
        ("session_token", ctypes.c_uint64),
        ("checksum", ctypes.c_uint32),
        ("flags", ctypes.c_uint32),
    ]


def run_library(path: str) -> dict:
    lib = ctypes.CDLL(path)
    lib.fn01_fetch_and_store_hwid.restype = None
    lib.fn02_hash_hwid_param.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
    lib.fn02_hash_hwid_param.restype = ctypes.c_uint64
    lib.fn03_fetch_disk_into_struct.argtypes = [ctypes.POINTER(DiskMetrics)]
    lib.fn04_mix_disk_params.argtypes = [ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64]
    lib.fn04_mix_disk_params.restype = ctypes.c_uint32
    lib.fn05_derive_hwid_key_inplace.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_uint64]
    lib.fn06_fetch_system_score.restype = ctypes.c_double
    lib.fn07_fold_hwid_and_disk.argtypes = [
        ctypes.c_char_p,
        ctypes.c_uint64,
        ctypes.POINTER(ctypes.c_uint32),
        ctypes.POINTER(ctypes.c_uint64),
    ]
    lib.fn07_fold_hwid_and_disk.restype = ctypes.c_int
    lib.fn08_fetch_and_scramble_hostinfo.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
    lib.fn09_fetch_cpu_ram_fingerprint.argtypes = [ctypes.c_uint32]
    lib.fn09_fetch_cpu_ram_fingerprint.restype = ctypes.c_uint64
    lib.fn10_update_session_state.argtypes = [ctypes.POINTER(SessionState), ctypes.c_uint32]
    lib.fn10_update_session_state.restype = ctypes.c_int

    # Fehlerpfade prüfen
    assert lib.fn02_hash_hwid_param(None, 0) == 0xDEAD0000BEEF
    assert lib.fn07_fold_hwid_and_disk(None, 0, None, None) == -1
    assert lib.fn10_update_session_state(None, 4) == -1

    st = SessionState()
    lib.fn01_fetch_and_store_hwid()
    st.hwid_hash = lib.fn02_hash_hwid_param(SAMPLE_HWID, len(SAMPLE_HWID))
    lib.fn03_fetch_disk_into_struct(ctypes.byref(st.disk))
    assert st.disk.total_bytes > 0

    st.disk_mix = lib.fn04_mix_disk_params(SAMPLE_TOTAL, SAMPLE_FREE, SAMPLE_FS_ID)
    buf = ctypes.create_string_buffer(b"0123456789ABCDEF", 16)
    lib.fn05_derive_hwid_key_inplace(buf, 16, SAMPLE_SEED)
    score = lib.fn06_fetch_system_score()
    assert score > 0.0

    crc = ctypes.c_uint32()
    folded = ctypes.c_uint64()
    rc7 = lib.fn07_fold_hwid_and_disk(SAMPLE_HWID, SAMPLE_TOTAL, ctypes.byref(crc), ctypes.byref(folded))
    assert rc7 == 0
    st.hwid_crc = crc.value
    st.folded_pair = folded.value

    host_buf = ctypes.create_string_buffer(64)
    lib.fn08_fetch_and_scramble_hostinfo(host_buf, 64)
    host_hex = host_buf.value.decode("ascii")
    assert len(host_hex) >= 2 and len(host_hex) % 2 == 0

    st.cpu_ram_fp = lib.fn09_fetch_cpu_ram_fingerprint(SAMPLE_SALT)

    # Deterministisches SessionState für Paritätsvergleich
    det_state = SessionState()
    det_state.hwid_hash = st.hwid_hash
    det_state.disk.total_bytes = SAMPLE_TOTAL
    det_state.disk.free_bytes = SAMPLE_FREE
    det_state.disk.fs_id = SAMPLE_FS_ID
    det_state.disk.derived_tag = SAMPLE_SEED
    det_state.disk_mix = st.disk_mix
    det_state.hwid_crc = st.hwid_crc
    det_state.folded_pair = st.folded_pair
    det_state.cpu_ram_fp = st.cpu_ram_fp
    bits = lib.fn10_update_session_state(ctypes.byref(det_state), 12)
    assert bits >= 0 and (det_state.flags & 0x03) == 0x03

    return {
        "fn02": hex(st.hwid_hash),
        "fn04": hex(st.disk_mix),
        "fn05": buf.raw.hex().upper(),
        "fn07_rc": rc7,
        "fn07_crc": hex(st.hwid_crc),
        "fn07_folded": hex(st.folded_pair),
        "fn08": host_hex,
        "fn09": hex(st.cpu_ram_fp),
        "fn10_bits": bits,
        "fn10_token": hex(det_state.session_token),
        "fn10_checksum": hex(det_state.checksum),
        "fn10_flags": hex(det_state.flags),
    }


def run_isolated(path: str) -> dict:
    proc = subprocess.run(
        [sys.executable, __file__, "--single", path],
        capture_output=True,
        text=True,
        check=True,
    )
    prefix = "RESULT_JSON:"
    for line in proc.stdout.splitlines():
        if line.startswith(prefix):
            return json.loads(line[len(prefix):])
    raise RuntimeError(f"Keine RESULT_JSON-Zeile für {path}:\n{proc.stdout}\n{proc.stderr}")


def main() -> int:
    if len(sys.argv) == 3 and sys.argv[1] == "--single":
        print("RESULT_JSON:" + json.dumps(run_library(sys.argv[2])), flush=True)
        return 0

    candidates = [
        "libvmp_c_demo.so",
        "libvmp_c_demo_sdk.so",
        "libvmp_c_demo_sdk_all.so",
        "dist/libvmp_c_demo_sdk_protected.so",
    ]
    existing = [os.path.join(SCRIPT_DIR, c) for c in candidates if os.path.exists(os.path.join(SCRIPT_DIR, c))]
    if not existing:
        print("[-] Keine .so-Dateien gefunden. Bitte erst 'make' ausführen.", file=sys.stderr)
        return 1

    baseline = None
    for path in existing:
        rel = os.path.relpath(path, SCRIPT_DIR)
        res = run_isolated(path)
        if baseline is None:
            baseline = res
            print(f"[OK] {rel} (Referenz): fn07_crc={res['fn07_crc']} fn10_token={res['fn10_token']}")
        else:
            assert res == baseline, f"Abweichung in {rel}:\n  erwartet: {baseline}\n  erhalten: {res}"
            print(f"[OK] {rel} (identisch mit Referenz)")

    print(f"\nAlle {len(existing)} Shared-Library-Varianten erfolgreich geprüft.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
