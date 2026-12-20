#!/usr/bin/env python3
"""Unit-Tests fuer re_lab/pe_section_entropy_atlas.py (Python-3-Stdlib)."""

from __future__ import annotations

import json
from pathlib import Path
import struct
import subprocess
import sys
import unittest

LAB_DIR = Path(__file__).resolve().parent
SCRIPT = LAB_DIR / "pe_section_entropy_atlas.py"

if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

import pe_section_entropy_atlas as pea  # noqa: E402


class TestPeSectionEntropyAtlas(unittest.TestCase):
    """Prueft Entropie-, Chi2-, Byte-Klassen-, Code-Cave-Logik und 15-DLL-Atlas."""

    def test_01_no_glob_and_synthetic_distributions(self) -> None:
        """Prueft `0 glob/rglob`, all-zero (`H=0`), uniform (`H=8, Chi2=0`) & 64-B-Cave."""
        src = SCRIPT.read_text(encoding="utf-8")
        self.assertNotIn(".glob(", src)
        self.assertNotIn(".rglob(", src)
        self.assertEqual(len(pea.FIXED_15_DLLS), 15)

        # All-zero: H=0.0, zero=1.0
        zeros = b"\x00" * 256
        h0, c0 = pea.compute_entropy_and_chi2(zeros)
        self.assertEqual(h0, 0.0)
        self.assertEqual(c0, 255.0 * 256.0)
        self.assertEqual(pea.compute_byte_classes(zeros)["zero"], 1.0)

        # Uniform 256 Bytes: H=8.0, Chi2=0.0
        uni = bytes(range(256))
        hu, cu = pea.compute_entropy_and_chi2(uni)
        self.assertEqual(hu, 8.0)
        self.assertEqual(cu, 0.0)

        # Synthetischer 64-B-Code-Cave (0x90) in ansonsten zufaelligem/strukturiertem Block
        blob = uni[:100] + (b"\x90" * 64) + uni[100:160]
        trailing, caves = pea.find_code_caves(blob, 0x1000, 0x400, len(blob), min_cave=32)
        self.assertIsNone(trailing)
        self.assertEqual(len(caves), 1)
        self.assertEqual(caves[0]["rva"], hex(0x1000 + 100))
        self.assertEqual(caves[0]["size"], 64)
        self.assertEqual(caves[0]["fill_byte"], "0x90")

        # Synthetischer PE-Header mit Trailing-Slack-Cave
        pe_buf = bytearray(0x600)
        pe_buf[0:2] = b"MZ"
        struct.pack_into("<I", pe_buf, 0x3C, 0x80)
        pe_buf[0x80:0x84] = b"PE\x00\x00"
        struct.pack_into("<H", pe_buf, 0x86, 1)
        struct.pack_into("<H", pe_buf, 0x94, 0xF0)
        sh = 0x80 + 24 + 0xF0
        pe_buf[sh : sh + 5] = b".text"
        struct.pack_into("<IIII", pe_buf, sh + 8, 128, 0x1000, 256, 0x400)
        struct.pack_into("<I", pe_buf, sh + 36, pea.IMAGE_SCN_MEM_EXECUTE)
        pe_buf[0x400 : 0x480] = uni[:128]
        pe_buf[0x480 : 0x500] = b"\x00" * 128
        syn = pea.analyze_pe_bytes(bytes(pe_buf), "synthetic.dll", window=128, min_cave=16)
        self.assertEqual(syn["sections"][0]["trailing_slack"]["size"], 128)
        self.assertEqual(syn["sections"][0]["trailing_slack"]["rva"], "0x1080")

    def test_02_fixed_15_dlls_json_and_known_landmarks(self) -> None:
        """Prueft 15-DLL-Atlas inkl. `toy_fwd_provider.dll` (`368 B`) & `.payld`."""
        proc = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        data = json.loads(proc.stdout)
        self.assertEqual(data["schema"], "re_lab.pe_section_entropy_atlas.v1")
        self.assertEqual(data["dll_count"], 15)
        self.assertEqual(data["window_bytes"], 256)
        self.assertEqual(data["total_exec_caves"], 18)

        by_dll = {d["dll"]: d for d in data["dlls"]}
        # Abgleich gegen 58_pe_code_cave_detour_and_patch_verify.md: 368 B @ 0x2490
        fwd_text = next(s for s in by_dll["toy_fwd_provider.dll"]["sections"] if s["name"] == ".text")
        self.assertEqual(fwd_text["trailing_slack"]["size"], 368)
        self.assertEqual(fwd_text["trailing_slack"]["rva"], "0x2490")
        self.assertEqual(fwd_text["trailing_slack"]["fill_byte"], "0x00")

        # toy_packed_demo.dll:.payld (ungeschuetzte Quelle auf Platte!)
        payld = next(s for s in by_dll["toy_packed_demo.dll"]["sections"] if s["name"] == ".payld")
        self.assertAlmostEqual(payld["sliding"]["max"], 3.1589, places=3)
        self.assertEqual(payld["rva"], "0x4000")

    def test_03_text_cli_smoke(self) -> None:
        """Prueft `--summary --caves` im Textmodus."""
        proc = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--summary", "--caves"],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("toy_fwd_provider.dll", proc.stdout)
        self.assertIn("368 B", proc.stdout)
        self.assertIn("Globaler Peak:", proc.stdout)


if __name__ == "__main__":
    unittest.main()
