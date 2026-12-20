#!/usr/bin/env python3
"""Strict stdlib unittest suite for re_lab/win_pe_packer_sim.py.

Tests packing (entropy jump, 0 plaintext marker hits on disk, valid PE checksum),
real x86-64 emulation unpacking of toy_unpack_stub at relocated base 0x200000000,
wrong-key negative check, aligned PE image dumping (no pickle!), SHA-256 parity
against original `.payld`, FNV-1a parity, and CLI --roundtrip --json.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

RE_LAB = Path(__file__).resolve().parent
DEMO_DLL = RE_LAB / "toy_packed_demo.dll"
SCRIPT = RE_LAB / "win_pe_packer_sim.py"

if str(RE_LAB) not in sys.path:
    sys.path.insert(0, str(RE_LAB))

from win_pe_packer_sim import (  # noqa: E402
    DEFAULT_KEY,
    MARKER_BYTES,
    compute_pe_checksum,
    find_pe_section,
    pack_pe_section,
    sha256_hex,
    unpack_and_dump,
)

TARGET_BASE = 0x200000000


class TestToyPackerAndDumper(unittest.TestCase):
    def test_pack_unpack_dump_roundtrip_two_keys(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            for key in (DEFAULT_KEY, 0xDEADBEEF):
                packed = td_p / f"packed_{key:x}.dll"
                dump_dir = td_p / f"dump_{key:x}"
                pk = pack_pe_section(DEMO_DLL, packed, key=key)
                self.assertEqual(pk["payload_bytes"], 256)
                self.assertEqual(pk["orig_marker_hits_on_disk"], 1)
                self.assertEqual(pk["packed_marker_hits_on_disk"], 0)
                self.assertGreater(pk["entropy_delta"], 3.5)
                self.assertNotIn(MARKER_BYTES, packed.read_bytes())

                # Verify recomputed PE32+ CheckSum on packed DLL
                p_raw = packed.read_bytes()
                _, _, _, _, csum_off = find_pe_section(p_raw, ".payld")
                self.assertEqual(
                    int(pk["pe_checksum"], 16),
                    compute_pe_checksum(p_raw, csum_off),
                )

                # Emulate toy_unpack_stub at relocated base 0x200000000 & dump
                ud = unpack_and_dump(
                    packed,
                    base=TARGET_BASE,
                    key=key,
                    orig_dll=DEMO_DLL,
                    dump_dir=dump_dir,
                )
                self.assertEqual(ud["loaded_base"], "0x200000000")
                self.assertEqual(ud["relocs_applied"], 24)
                self.assertFalse(ud["null_page_mapped"])
                self.assertEqual(ud["payld_va"], "0x200004000")
                self.assertEqual(ud["payld_region_perms"], "RW-")
                self.assertTrue(ud["all_callee_saved_ok"])
                self.assertEqual(ud["pre_unpack_marker_hits"], 0)
                self.assertEqual(ud["post_unpack_marker_hits"], 1)
                self.assertEqual(ud["dumped_image_marker_hits"], 1)
                self.assertTrue(ud["fnv1a_match"])
                self.assertTrue(ud["fnv1a_parity_with_orig"])
                self.assertTrue(ud["sha256_parity"])
                self.assertEqual(ud["dumped_payld_sha256"], pk["orig_sha256"])

                # Check dumped artifacts (section-aligned image, JSON manifest, no pickle)
                dp = (dump_dir / "dumped_payld.bin").read_bytes()
                di = (dump_dir / "dumped_image.bin").read_bytes()
                mf = json.loads((dump_dir / "dump_manifest.json").read_text(encoding="utf-8"))
                self.assertEqual(len(dp), 256)
                self.assertEqual(sha256_hex(dp), pk["orig_sha256"])
                self.assertTrue(di[0x4000:0x4000 + len(MARKER_BYTES)] == MARKER_BYTES)
                self.assertEqual(mf["dumped_payld_sha256"], pk["orig_sha256"])

    def test_wrong_key_fails_checksum_and_sha256(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            packed = Path(td) / "packed.dll"
            pack_pe_section(DEMO_DLL, packed, key=DEFAULT_KEY)
            ud = unpack_and_dump(packed, base=TARGET_BASE, key=0x12345678, orig_dll=DEMO_DLL)
            self.assertEqual(ud["post_unpack_marker_hits"], 0)
            self.assertFalse(ud["sha256_parity"])
            self.assertFalse(ud["fnv1a_parity_with_orig"])
            self.assertTrue(ud["fnv1a_match"])  # verify_checksum still matches stub return!

    def test_cli_roundtrip_json(self) -> None:
        cp = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--roundtrip", "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(cp.returncode, 0, cp.stderr)
        data = json.loads(cp.stdout)
        self.assertEqual(data["pack"]["packed_marker_hits_on_disk"], 0)
        self.assertTrue(data["unpack_dump"]["sha256_parity"])
        self.assertTrue(data["unpack_dump"]["fnv1a_parity_with_orig"])


if __name__ == "__main__":
    unittest.main()
