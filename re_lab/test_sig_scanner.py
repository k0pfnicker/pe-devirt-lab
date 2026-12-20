#!/usr/bin/env python3
"""Unit-Tests fuer re_lab/pe_yara_style_rules.py (PE32 & PE32+, Python-3-Stdlib)."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import unittest
from pathlib import Path
from typing import Dict, Set, Tuple

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
TOOL = HERE / "pe_yara_style_rules.py"

REQUIRED_MATCHES_BY_RULE: Dict[str, Set[str]] = {
    "Own_ToyStackVM_DLL": {"re_lab/toy_stack_vm.dll", "re_lab/toy_stack_vm_x86.dll"},
    "Own_ToyRegVM_DLL": {"re_lab/toy_reg_vm.dll"},
    "Own_ObfBench_CFF_DLL": {"re_lab/obf_bench.dll"},
    "Own_ApiHash_Demo_DLL": {"re_lab/api_hash_demo.dll"},
    "Own_PackedDemo_Payld": {"re_lab/toy_packed_demo.dll"},
    "Own_VmpDemo_SDK_Ref": {"vmp_c_demo_sdk.dll", "vmp_c_demo_sdk_all.dll"},
    "Own_Packed_PE_Structure": {
        "dist_win/vmp_c_demo_sdk_all_protected.dll",
        "dist_win/vmp_c_demo_sdk_protected.dll",
    },
}

ALLOWED_X86_PREFIXES_BY_RULE: Dict[str, Tuple[str, ...]] = {
    "Own_ToyStackVM_DLL": ("re_lab/toy_stack_vm",),
    "Own_ToyRegVM_DLL": ("re_lab/toy_reg_vm",),
    "Own_ObfBench_CFF_DLL": ("re_lab/obf_bench",),
    "Own_ApiHash_Demo_DLL": ("re_lab/api_hash",),
    "Own_PackedDemo_Payld": ("re_lab/toy_packed",),
    "Own_VmpDemo_SDK_Ref": ("vmp_c_demo_sdk", "re_lab/vmp_c_demo_sdk"),
    "Own_Packed_PE_Structure": ("dist_win/vmp_c_demo_sdk",),
}


def _load_mod(name: str, path: Path):
    """Laedt ein Python-Modul dynamisch ueber seinen Dateipfad."""
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


scanner = _load_mod("pe_yara_style_rules", TOOL)


class TestSigScanner(unittest.TestCase):
    """Prueft Pattern-Matching, PE32/PE32+-Kompatibilitaet und 0 False-Positives."""

    def _assert_rule_matches_valid(self, matches_by_rule: Dict[str, list]) -> None:
        """Prueft Pflicht-Treffer pro Regel und erlaubt nur legitime `*_x86*.dll`-Pendants."""
        self.assertEqual(set(matches_by_rule.keys()), set(REQUIRED_MATCHES_BY_RULE.keys()))
        for rule_name, req_set in REQUIRED_MATCHES_BY_RULE.items():
            matched = set(matches_by_rule[rule_name])
            self.assertTrue(
                req_set.issubset(matched),
                f"{rule_name}: Pflicht-Treffer fehlen: {sorted(req_set - matched)}",
            )
            extras = matched - req_set
            prefixes = ALLOWED_X86_PREFIXES_BY_RULE[rule_name]
            for extra in extras:
                is_legit_x86 = (
                    extra.endswith(".dll")
                    and "_x86" in Path(extra).stem
                    and extra.startswith(prefixes)
                )
                self.assertTrue(
                    is_legit_x86,
                    f"Unerwarteter False-Positive-Treffer fuer {rule_name}: {extra!r}",
                )

    def test_wildcard_hex_utf16le_and_conditions(self) -> None:
        """Prueft Hex-Wildcards, UTF-16LE-Suche und Boolesche Regel-Conditions."""
        blob = b"\x00\x01\xba\x5a\x00\x00\x00\xb9\x00\x00\x00\x00\xe8\x12\x34\x56\x78" + "HelloLab".encode("utf-16le")
        self.assertEqual(
            scanner.match_pattern(blob, {"kind": "hex", "value": "BA 5A 00 00 00 B9 00 00 00 00 E8 ?? ?? ?? ??"}),
            [2],
        )
        self.assertEqual(
            scanner.match_pattern(blob, {"kind": "utf16le", "value": "HelloLab"}),
            [17],
        )
        self.assertEqual(
            scanner.match_pattern(blob, {"kind": "utf16le", "value": "Nope"}),
            [],
        )
        self.assertTrue(scanner.eval_condition("all", 3, 3))
        self.assertFalse(scanner.eval_condition("all", 2, 3))
        self.assertTrue(scanner.eval_condition("any", 1, 3))
        self.assertFalse(scanner.eval_condition("any", 0, 3))
        self.assertTrue(scanner.eval_condition("2 of", 2, 4))
        self.assertFalse(scanner.eval_condition("3 of", 2, 4))

    def test_zero_false_positives_matrix(self) -> None:
        """Prueft alle Repo-DLLs (PE32 & PE32+) auf Pflicht-Treffer und 0 False-Positives."""
        paths = scanner.discover_repo_dlls()
        self.assertGreaterEqual(len(paths), 15)
        report = scanner.scan_paths(paths)
        self.assertEqual(report["rule_count"], 7)
        self._assert_rule_matches_valid(report["matches_by_rule"])

        by_file = {r["file"]: r for r in report["results"]}
        for benign in (
            "vmp_c_demo.dll",
            "re_lab/vmp_c_demo_x86.dll",
            "re_lab/toy_cconv_x86.dll",
            "re_lab/toy_vm_with_api_demo.dll",
        ):
            self.assertIn(benign, by_file)
            self.assertEqual(by_file[benign]["matched_rules"], [])

        for opt_benign in (
            "re_lab/toy_nested_vm_demo.dll",
            "re_lab/toy_nested_vm_x86.dll",
            "re_lab/toy_nested_vm_demo_x86.dll",
            "re_lab/toy_tables_demo.dll",
            "re_lab/toy_rsrc_demo.dll",
            "re_lab/toy_tls_demo.dll",
            "re_lab/toy_eh_demo.dll",
        ):
            if opt_benign in by_file:
                self.assertEqual(by_file[opt_benign]["matched_rules"], [])

    def test_cli_scan_and_json(self) -> None:
        """Prueft `--scan-repo --json` sowie Einzel-Scans auf PE64- und PE32-DLLs."""
        out = subprocess.check_output(
            [sys.executable, "-B", str(TOOL), "--scan-repo", "--json"],
            text=True,
        )
        data = json.loads(out)
        self.assertEqual(data["rule_count"], 7)
        self._assert_rule_matches_valid(data["matches_by_rule"])

        single_pe64 = subprocess.check_output(
            [sys.executable, "-B", str(TOOL), "--scan", str(HERE / "api_hash_demo.dll")],
            text=True,
        )
        self.assertIn("[Own_ApiHash_Demo_DLL]", single_pe64)
        self.assertIn("Own_ToyStackVM_DLL: []", single_pe64)

        single_pe32 = subprocess.check_output(
            [sys.executable, "-B", str(TOOL), "--scan", str(HERE / "toy_stack_vm_x86.dll")],
            text=True,
        )
        self.assertIn("[Own_ToyStackVM_DLL]", single_pe32)
        self.assertIn("Own_ApiHash_Demo_DLL: []", single_pe32)


if __name__ == "__main__":
    unittest.main()
