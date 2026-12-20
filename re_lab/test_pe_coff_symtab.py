#!/usr/bin/env python3
"""Unit tests for the pure-stdlib PE/COFF symbol table parser & strip analyzer (Wave 31)."""

from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

_THIS_DIR = Path(__file__).resolve().parent
_ROOT_DIR = _THIS_DIR.parent
_SCRIPT = _THIS_DIR / "pe_coff_symtab_analyzer.py"


class PeCoffSymtabAnalyzerTests(unittest.TestCase):
    """Verifies 100% COFF-vs-`nm` parity, strip survival, and parser purity."""

    def test_all_7_dlls_nm_parity_and_strip_survival(self) -> None:
        """Runs `--summary --strip-diff --json` and asserts 7/7 parity and 100% survival."""
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        proc = subprocess.run(
            [sys.executable, "-B", str(_SCRIPT), "--summary", "--strip-diff", "--json"],
            capture_output=True,
            text=True,
            check=True,
            env=env,
        )
        rep = json.loads(proc.stdout)
        self.assertEqual(rep["dll_count"], 7)
        self.assertTrue(rep["all_nm_parity_ok"])
        self.assertTrue(rep["all_strip_survival_ok"])

        for row in rep["dlls"]:
            nm = row["nm_crosscheck"]
            self.assertTrue(nm["parity_ok"])
            self.assertEqual(nm["parity_pct"], 100.0)
            self.assertEqual(nm["missing_in_nm"], [])
            self.assertEqual(nm["extra_in_nm_vs_coff_text"], [])
            self.assertGreater(nm["long_func_count"], 0)
            self.assertTrue(row["checksum_ok"])

        for sd in rep["strip_diffs"]:
            self.assertTrue(sd["source_unchanged"])
            self.assertTrue(sd["all_exports_survive_strip_all"])
            self.assertTrue(sd["strip_updates_pe_checksum"])
            modes = {v["mode"]: v for v in sd["variants"]}
            self.assertEqual(set(modes.keys()), {"unstripped", "strip-debug", "strip-unneeded", "strip-all"})
            self.assertEqual(modes["strip-debug"]["debug_section_count"], 0)
            self.assertEqual(modes["strip-all"]["num_symbols"], 0)
            self.assertEqual(modes["strip-all"]["export_bounds_survival_pct"], 100.0)
            self.assertTrue(modes["strip-all"]["checksum_ok"])
            self.assertTrue(modes["strip-all"]["has_pdata"])
            self.assertTrue(modes["strip-all"]["has_reloc"])

    def test_long_symbol_name_present_in_vmp_sdk(self) -> None:
        """Confirms COFF string-table decoding resolves long names like `fn04_mix_disk_params`."""
        if str(_THIS_DIR) not in sys.path:
            sys.path.insert(0, str(_THIS_DIR))
        from pe_coff_symtab_analyzer import parse_coff_symbols

        parsed = parse_coff_symbols((_ROOT_DIR / "vmp_c_demo_sdk.dll").read_bytes())
        names = {s["name"] for s in parsed["text_functions"]}
        self.assertIn("fn04_mix_disk_params", names)
        self.assertIn("fn01_fetch_and_store_hwid", names)
        self.assertGreater(parsed["aux_symbols_skipped"], 0)
        self.assertGreater(parsed["long_name_count"], 0)

    def test_parser_purity_no_subprocess_or_glob(self) -> None:
        """Confirms `parse_coff_symbols` uses zero `subprocess`/`nm`/`objdump` and zero `glob`."""
        tree = ast.parse(_SCRIPT.read_text(encoding="utf-8"))
        glob_hits = [
            node.lineno
            for node in ast.walk(tree)
            if isinstance(node, ast.Attribute) and node.attr in ("glob", "rglob")
        ]
        self.assertEqual(glob_hits, [])

        parser_fn = next(
            node
            for node in tree.body
            if isinstance(node, ast.FunctionDef) and node.name == "parse_coff_symbols"
        )
        bad_names = []
        for node in ast.walk(parser_fn):
            if isinstance(node, ast.Name) and node.id == "subprocess":
                bad_names.append((node.lineno, node.id))
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                if "mingw32-nm" in node.value or "objdump" in node.value or "mingw32-strip" in node.value:
                    bad_names.append((node.lineno, node.value))
        self.assertEqual(bad_names, [])


if __name__ == "__main__":
    unittest.main()
