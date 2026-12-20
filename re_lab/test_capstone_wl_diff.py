#!/usr/bin/env python3
"""Unit-Tests fuer re_lab/capstone_wl_cfg_diff.py (delegiert via .venv)."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import unittest

LAB_DIR = Path(__file__).resolve().parent
SCRIPT = LAB_DIR / "capstone_wl_cfg_diff.py"

if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

import capstone_wl_cfg_diff as cw  # noqa: E402


class TestCapstoneWLCfgDiff(unittest.TestCase):
    """Prueft WL-CFG-BinDiff, N-Gram-Vergleich, Invarianz und statische Hygiene."""

    def test_01_no_glob_or_objdump_and_no_venv_fallback(self) -> None:
        """Prueft `0 glob/rglob/objdump`-Nutzung sowie sauberes `--no-venv`-Fallback."""
        src = SCRIPT.read_text(encoding="utf-8")
        self.assertNotIn(".glob(", src)
        self.assertNotIn(".rglob(", src)
        self.assertNotIn('"objdump"', src)

        proc = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--no-venv", "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        data = json.loads(proc.stdout)
        self.assertIn("capstone_available", data)
        self.assertIn("venv_found", data)

    @unittest.skipUnless(cw.find_capstone_python() is not None, ".venv mit capstone nicht vorhanden")
    def test_02_bench_pairs_and_invariance(self) -> None:
        """Prueft alle 10 festen Paare, Identitaet, Trennschaerfe und Invarianz."""
        proc = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--bench", "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        data = json.loads(proc.stdout)
        self.assertTrue(data["capstone_available"])
        self.assertEqual(data["schema"], "re_lab.capstone_wl_cfg_diff.v1")
        self.assertTrue(data["all_ok"], msg=data)
        self.assertEqual(len(data["pairs"]), 10)

        by_tag = {r["tag"]: r for r in data["pairs"]}
        # Identischer Algorithmus in zwei DLLs -> exakt 1.0000
        self.assertEqual(by_tag["same_algo_cross_dll"]["wl_cosine"], 1.0)
        self.assertEqual(by_tag["same_algo_cross_dll"]["wl_jaccard"], 1.0)
        # Unterschiedliche Hash-Algorithmen -> sehr niedrig
        self.assertLess(by_tag["different_hash_algos"]["wl_cosine"], 0.2)
        # CFF-Flattening stark von Clean/MBA getrennt
        self.assertLess(by_tag["cff_flattened_bw"]["wl_cosine"], 0.1)
        self.assertLess(by_tag["cff_flattened_mix"]["wl_cosine"], 0.1)
        # Standalone-vs-Nested VM teilt in Runde 0 mehr als Stack-vs-Reg
        self.assertGreater(
            by_tag["stack_vs_nested_inner"]["per_round_cosine"][0],
            by_tag["stack_vs_reg_vm"]["per_round_cosine"][0],
        )

        # Invarianz (Permutation/Renaming == 1.0, Branch-Mutation < 1.0)
        inv = data["invariance"]
        self.assertTrue(inv["all_invariance_ok"], msg=inv)
        self.assertEqual(inv["synthetic_permuted_wl_cos"], 1.0)
        self.assertEqual(inv["synthetic_permuted_wl_jac"], 1.0)
        self.assertEqual(inv["real_fn07_shuffled_wl_cos"], 1.0)
        self.assertEqual(inv["real_fn07_shuffled_wl_jac"], 1.0)
        self.assertLess(inv["synthetic_branch_added_wl_cos"], 1.0)
        self.assertLess(inv["synthetic_branch_added_wl_jac"], 1.0)

    @unittest.skipUnless(cw.find_capstone_python() is not None, ".venv mit capstone nicht vorhanden")
    def test_03_single_pair_text_cli(self) -> None:
        """Prueft `--pair` im kompakten Textmodus."""
        proc = subprocess.run(
            [
                sys.executable,
                "-B",
                str(SCRIPT),
                "--pair",
                "obf_bench.dll:clean_mix",
                "vmp_c_demo_sdk.dll:fn04_mix_disk_params",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("1.0000", proc.stdout)


if __name__ == "__main__":
    unittest.main()
