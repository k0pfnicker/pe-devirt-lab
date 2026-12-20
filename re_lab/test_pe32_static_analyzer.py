#!/usr/bin/env python3
"""Unittests fuer den Dual-Format PE32-vs-PE32+ Statik-Analyzer (Welle 33)."""

from __future__ import annotations

import ast
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

LAB_DIR = Path(__file__).resolve().parent
ROOT_DIR = LAB_DIR.parent
VENV_PYTHON = ROOT_DIR / ".venv" / "bin" / "python"
ANALYZER = LAB_DIR / "pe32_static_analyzer.py"

if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

import pe32_static_analyzer as psa  # noqa: E402


class TestPe32StaticAnalyzer(unittest.TestCase):
    """Prueft Stdlib-Parsing, Dual-Format-Deltas, `pefile`/`LIEF`-Paritaet und CLI."""

    def test_01_no_glob_and_invalid_input(self) -> None:
        """Prueft `0 glob/rglob` im Analyzer sowie sauberen `ValueError` bei Muell-Bytes."""
        src = ANALYZER.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=str(ANALYZER))
        hits = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and node.attr in ("glob", "rglob"):
                hits.append(f"{node.lineno}:{node.attr}")
            elif isinstance(node, ast.Name) and node.id in ("glob", "rglob"):
                hits.append(f"{node.lineno}:{node.id}")
        self.assertEqual(hits, [])

        with tempfile.TemporaryDirectory() as tmpdir:
            bad = Path(tmpdir) / "bad.dll"
            bad.write_bytes(b"NOT_A_PE_FILE")
            with self.assertRaises(ValueError):
                psa.parse_pe_stdlib(bad)

    def test_02_dual_format_anatomy_and_nm_prefix(self) -> None:
        """Prueft PE32-vs-PE32+-Felder, Relocs, IAT, `CheckSum`, `Imphash` und `_`-Praefix."""
        pairs = [(ROOT_DIR / a, ROOT_DIR / b) for a, b in psa.DEFAULT_PAIRS]
        report = psa.analyze_pairs(pairs, no_venv=True)
        self.assertEqual(report["pair_count"], 2)
        self.assertTrue(report["crosscheck_ok"])

        toy_pair, vmp_pair = report["pairs"]
        for item in (toy_pair, vmp_pair):
            p32 = item["pe32"]
            p64 = item["pe64"]
            diff = item["diff"]

            self.assertEqual(p32["format"], "PE32")
            self.assertEqual(p32["optional_header"]["magic"], 0x010B)
            self.assertEqual(p32["coff"]["machine"], 0x014C)
            self.assertEqual(p32["optional_header"]["fixed_size_bytes"], 96)
            self.assertEqual(p32["coff"]["size_of_optional_header"], 224)
            self.assertIsNotNone(p32["optional_header"]["base_of_data"])
            self.assertEqual(p32["optional_header"]["image_base_field_bytes"], 4)
            self.assertEqual(p32["optional_header"]["stack_heap_field_bytes"], 4)
            self.assertEqual(p32["imports"]["thunk_size"], 4)
            self.assertEqual(p32["imports"]["ordinal_flag_hex"], "0x80000000")
            self.assertFalse(p32["has_pdata"])
            self.assertTrue(p32["optional_header"]["checksum_valid"])
            self.assertGreater(p32["relocations"]["by_type"].get("HIGHLOW", 0), 0)
            self.assertEqual(p32["relocations"]["by_type"].get("DIR64", 0), 0)
            self.assertEqual(p32["coff_symbols"]["underscore_ratio_pct"], 100.0)

            self.assertEqual(p64["format"], "PE32+")
            self.assertEqual(p64["optional_header"]["magic"], 0x020B)
            self.assertEqual(p64["coff"]["machine"], 0x8664)
            self.assertEqual(p64["optional_header"]["fixed_size_bytes"], 112)
            self.assertEqual(p64["coff"]["size_of_optional_header"], 240)
            self.assertIsNone(p64["optional_header"]["base_of_data"])
            self.assertEqual(p64["optional_header"]["image_base_field_bytes"], 8)
            self.assertEqual(p64["optional_header"]["stack_heap_field_bytes"], 8)
            self.assertEqual(p64["imports"]["thunk_size"], 8)
            self.assertEqual(p64["imports"]["ordinal_flag_hex"], "0x8000000000000000")
            self.assertTrue(p64["has_pdata"])
            self.assertTrue(p64["optional_header"]["checksum_valid"])
            self.assertGreater(p64["relocations"]["by_type"].get("DIR64", 0), 0)
            self.assertEqual(p64["relocations"]["by_type"].get("HIGHLOW", 0), 0)
            self.assertLess(p64["coff_symbols"]["underscore_ratio_pct"], 100.0)

            self.assertTrue(diff["exports_identical"])
            self.assertEqual(p32["crosscheck"]["pefile"]["status"], "skipped(--no-venv)")
            self.assertEqual(p32["crosscheck"]["lief"]["status"], "skipped(--no-venv)")

        self.assertEqual(
            toy_pair["pe32"]["imports"]["imphash_md5"],
            toy_pair["pe64"]["imports"]["imphash_md5"],
        )
        self.assertEqual(toy_pair["diff"]["imports_only_pe32"], [])
        self.assertIn("libgcc_s_dw2-1.dll", vmp_pair["diff"]["imports_only_pe32"])
        self.assertNotEqual(
            vmp_pair["pe32"]["imports"]["imphash_md5"],
            vmp_pair["pe64"]["imports"]["imphash_md5"],
        )

        if shutil.which("i686-w64-mingw32-nm"):
            nm_out = subprocess.check_output(
                ["i686-w64-mingw32-nm", str(ROOT_DIR / "re_lab/toy_stack_vm_x86.dll")],
                text=True,
            )
            self.assertIn(" T _vm_exec\n", nm_out)
            nm_vmp = subprocess.check_output(
                ["i686-w64-mingw32-nm", str(ROOT_DIR / "re_lab/vmp_c_demo_x86.dll")],
                text=True,
            )
            self.assertIn(" T _fn04_mix_disk_params\n", nm_vmp)

    def test_03_cli_json_summary_and_venv_crosscheck(self) -> None:
        """Prueft `--no-venv --summary`, `--pair` sowie `pefile`/`LIEF`-Paritaet via `.venv/`."""
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"

        proc_sum = subprocess.run(
            [sys.executable, "-B", str(ANALYZER), "--no-venv", "--summary"],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertEqual(proc_sum.returncode, 0, proc_sum.stderr)
        self.assertIn("skipped(--no-venv)", proc_sum.stdout)
        self.assertIn("toy_stack_vm_x86.dll vs toy_stack_vm.dll", proc_sum.stdout)
        self.assertIn("vmp_c_demo_x86.dll vs vmp_c_demo.dll", proc_sum.stdout)

        proc_pair = subprocess.run(
            [
                sys.executable,
                "-B",
                str(ANALYZER),
                "--no-venv",
                "--pair",
                "re_lab/toy_stack_vm_x86.dll:re_lab/toy_stack_vm.dll",
                "--json",
            ],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertEqual(proc_pair.returncode, 0, proc_pair.stderr)
        data_pair = json.loads(proc_pair.stdout)
        self.assertEqual(data_pair["pair_count"], 1)

        if VENV_PYTHON.is_file():
            proc_venv = subprocess.run(
                [sys.executable, "-B", str(ANALYZER), "--json"],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(proc_venv.returncode, 0, proc_venv.stderr)
            data = json.loads(proc_venv.stdout)
            self.assertTrue(data["crosscheck_ok"])
            for item in data["pairs"]:
                for side in ("pe32", "pe64"):
                    self.assertEqual(item[side]["crosscheck"]["pefile"]["status"], "ok")
                    self.assertTrue(item[side]["crosscheck"]["pefile"]["all_match"])
                    self.assertEqual(item[side]["crosscheck"]["lief"]["status"], "ok")
                    self.assertTrue(item[side]["crosscheck"]["lief"]["all_match"])


if __name__ == "__main__":
    unittest.main()
