#!/usr/bin/env python3
"""Unit tests for the black-box encrypted-bytecode VM extractor (Wave 30)."""

from __future__ import annotations

import ast
import hashlib
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

_THIS_DIR = Path(__file__).resolve().parent
_ROOT_DIR = _THIS_DIR.parent
_VENV_PY = _ROOT_DIR / ".venv" / "bin" / "python"
_DLL = _THIS_DIR / "toy_enc_vm_demo.dll"
_SCRIPT = _THIS_DIR / "unicorn_enc_vm_extractor.py"

_EXPECTED_BC = bytes([
    0x03, 0, 2, 0, 0x06, 0, 0, 19, 0x05, 0, 0, 7, 0x02, 1, 0, 0,
    0x07, 1, 0, 90, 0x08, 3, 1, 13, 0x04, 2, 3, 0, 0x05, 2, 0, 11,
    0x03, 0, 3, 0, 0x01, 1, 2, 0, 0x02, 0, 1, 0, 0x06, 3, 0, 41,
    0x08, 0, 2, 29, 0x07, 0, 0, 165, 0x05, 0, 0, 5, 0x00, 0, 0, 0,
])


def _rotl32(x: int, r: int) -> int:
    """Computes a 32-bit left rotation."""
    r &= 31
    x &= 0xFFFFFFFF
    return ((x << r) | (x >> ((32 - r) & 31))) & 0xFFFFFFFF


def _ref_enc_vm_mode_run(a: int, b: int, mode: int) -> int:
    """Independent pure-Python reference matching `toy_enc_vm_demo.c`."""
    r = [
        a & 0xFFFFFFFF,
        b & 0xFFFFFFFF,
        0x5A5A3C3C if (mode & 1) else 0x13579BDF,
        (0x2468ACE0 ^ (mode * 0x01010101)) & 0xFFFFFFFF,
    ]
    out = 0
    for pc in range(16):
        op, dst, src, imm = _EXPECTED_BC[pc * 4 : pc * 4 + 4]
        dst &= 3
        src &= 3
        if op == 0:
            out = r[dst]
            break
        if op == 1:
            r[dst] = r[src]
        elif op == 2:
            r[dst] = (r[dst] + r[src]) & 0xFFFFFFFF
        elif op == 3:
            r[dst] = (r[dst] ^ r[src]) & 0xFFFFFFFF
        elif op == 4:
            r[dst] = (r[dst] - r[src]) & 0xFFFFFFFF
        elif op == 5:
            r[dst] = _rotl32(r[dst], imm)
        elif op == 6:
            r[dst] = (r[dst] + imm) & 0xFFFFFFFF
        elif op == 7:
            r[dst] = (r[dst] ^ imm) & 0xFFFFFFFF
        elif op == 8:
            r[dst] = ((r[dst] ^ ((r[src] + imm) & 0xFFFFFFFF)) * 0x9E3779B1) & 0xFFFFFFFF
    return out


class EncryptedVmExtractorTests(unittest.TestCase):
    """Verifies black-box peak bytecode extraction, exit wipe, parity, and PE hygiene."""

    def test_blackbox_extraction_wipe_and_10_vector_parity(self) -> None:
        """Runs `unicorn_enc_vm_extractor.py --json` and validates parity and wipe invariants."""
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        proc = subprocess.run(
            [sys.executable, "-B", str(_SCRIPT), "--dll", str(_DLL), "--json"],
            capture_output=True,
            text=True,
            check=True,
            env=env,
        )
        rep = json.loads(proc.stdout)
        self.assertTrue(rep["all_checks_ok"])
        self.assertTrue(rep["black_box_mode"])
        self.assertTrue(rep["callee_saved_ok"])
        self.assertFalse(rep["null_page_mapped"])
        self.assertTrue(rep["wrapper_match"])
        self.assertTrue(rep["deterministic"])
        self.assertTrue(rep["mode_sensitive"])

        bc = rep["bytecode"]
        self.assertEqual(bc["size_bytes"], 64)
        self.assertEqual(bc["fetch_stride_bytes"], 4)
        self.assertEqual(bc["epochs"], ["WRITE", "READ", "ZERO_WIPE"])
        self.assertEqual(bc["peak_sha256"], hashlib.sha256(_EXPECTED_BC).hexdigest())
        self.assertGreater(bc["entropy_rdata_enc"], bc["entropy_ram_dec"])
        self.assertEqual(bc["entropy_wiped_exit"], 0.0)

        self.assertEqual(rep["handlers"]["dispatch_count"], 16)
        self.assertEqual(rep["handlers"]["unique_handler_count"], 9)
        self.assertEqual(len(rep["disassembly"]), 16)

        wc = rep["wipe_check"]
        self.assertTrue(wc["bytecode_wiped_at_exit"])
        self.assertTrue(wc["exit_ram_all_zero"])
        self.assertEqual(wc["ram_full_hits"], 0)
        self.assertEqual(wc["ram_prefix16_hits"], 0)
        self.assertEqual(wc["disk_full_hits"], 0)
        self.assertEqual(wc["disk_prefix16_hits"], 0)

        self.assertGreaterEqual(len(rep["vector_runs"]), 8)
        for v in rep["vector_runs"]:
            exp = _ref_enc_vm_mode_run(int(v["a"], 16), int(v["b"], 16), v["mode"])
            self.assertEqual(v["ret_u32"], exp)

    def test_dll_integrity_blackbox_source_and_no_venv_flag(self) -> None:
        """Checks valid PE CheckSum, zero hardcoded keys/RVAs/source reads, and `--no-venv`."""
        if str(_THIS_DIR) not in sys.path:
            sys.path.insert(0, str(_THIS_DIR))
        from pe_integrity_and_clone_cluster import audit_pe_bytes

        aud = audit_pe_bytes(_DLL.read_bytes(), _DLL.name)
        self.assertTrue(aud["clean"])
        self.assertTrue(aud["checksum_ok"])
        self.assertEqual(aud["anomalies"], [])

        src = _SCRIPT.read_text(encoding="utf-8")
        tree = ast.parse(src)
        forbidden_ints = (0xC0FFEE11, 1664525, 1013904223, 0x9E3779B1, 0x1559, 0x8080, 0x40A0)
        bad_ints = [
            (node.lineno, hex(node.value))
            for node in ast.walk(tree)
            if isinstance(node, ast.Constant) and isinstance(node.value, int) and node.value in forbidden_ints
        ]
        self.assertEqual(bad_ints, [])
        self.assertNotIn("toy_enc_vm_demo.c", src.split('"""', 2)[2])
        self.assertNotIn("toy_enc_vm_demo.h", src.split('"""', 2)[2])

        py_exe = str(_VENV_PY) if _VENV_PY.is_file() else sys.executable
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        proc = subprocess.run(
            [py_exe, "-B", str(_SCRIPT), "--dll", str(_DLL), "--no-venv", "--json"],
            capture_output=True,
            text=True,
            check=True,
            env=env,
        )
        rep = json.loads(proc.stdout)
        self.assertTrue(rep["all_checks_ok"])


if __name__ == "__main__":
    unittest.main()
