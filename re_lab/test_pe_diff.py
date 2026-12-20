#!/usr/bin/env python3
"""unittest-Suite fuer re_lab/pe_patch_and_diff.py (nur Python-3-Stdlib)."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
DIFF_TOOL = HERE / "pe_patch_and_diff.py"
BASE_DLL = str(ROOT / "vmp_c_demo.dll")
SDK_DLL = str(ROOT / "vmp_c_demo_sdk.dll")
SDK_ALL_DLL = str(ROOT / "vmp_c_demo_sdk_all.dll")
OBF_DLL = str(HERE / "obf_bench.dll")
VM_DLL = str(HERE / "toy_stack_vm.dll")


def _load_diff():
    spec = importlib.util.spec_from_file_location("pe_patch_and_diff", str(DIFF_TOOL))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


pd = _load_diff()


class TestPeDiff(unittest.TestCase):
    def test_self_similarity_is_exact_one(self) -> None:
        for dll, fn in (
            (OBF_DLL, "clean_bitwise"),
            (OBF_DLL, "cff_mix"),
            (SDK_DLL, "fn04_mix_disk_params"),
            (VM_DLL, "vm_exec"),
        ):
            r = pd.diff_functions(dll, fn, dll, fn)
            self.assertEqual(r["score"], 1.0)
            self.assertEqual(r["unigram_cosine"], 1.0)
            self.assertEqual(r["bigram_jaccard"], 1.0)
            self.assertEqual(r["trigram_jaccard"], 1.0)
            self.assertEqual(r["const_jaccard"], 1.0)
            self.assertEqual(r["cfg_similarity"], 1.0)
            self.assertEqual(r["classification"], "identical")

    def test_base_vs_sdk_marker_detection(self) -> None:
        r04 = pd.diff_functions(BASE_DLL, "fn04_mix_disk_params", SDK_DLL, "fn04_mix_disk_params")
        self.assertEqual(r04["score"], 1.0)
        self.assertEqual(r04["classification"], "identical")

        r07 = pd.diff_functions(BASE_DLL, "fn07_fold_hwid_and_disk", SDK_DLL, "fn07_fold_hwid_and_disk")
        self.assertLess(r07["score"], 1.0)
        self.assertEqual(r07["classification"], "patched_marker")

        r07_sa = pd.diff_functions(SDK_DLL, "fn07_fold_hwid_and_disk", SDK_ALL_DLL, "fn07_fold_hwid_and_disk")
        self.assertEqual(r07_sa["score"], 1.0)
        self.assertEqual(r07_sa["classification"], "identical")

    def test_obf_bench_and_cross_dll(self) -> None:
        r_cross = pd.diff_functions(OBF_DLL, "clean_mix", SDK_DLL, "fn04_mix_disk_params")
        self.assertEqual(r_cross["score"], 1.0)
        self.assertEqual(r_cross["classification"], "identical")

        r_mba_bw = pd.diff_functions(OBF_DLL, "clean_bitwise", OBF_DLL, "mba_bitwise")
        self.assertEqual(r_mba_bw["classification"], "mba_rewritten")
        self.assertLess(r_mba_bw["ngram_score"], 0.4)

        r_cff_bw = pd.diff_functions(OBF_DLL, "clean_bitwise", OBF_DLL, "cff_bitwise")
        self.assertEqual(r_cff_bw["classification"], "cff_flattened")
        self.assertLess(r_cff_bw["score"], 0.3)
        self.assertLess(r_cff_bw["cfg_similarity"], r_mba_bw["cfg_similarity"])

        r_mba_mx = pd.diff_functions(OBF_DLL, "clean_mix", OBF_DLL, "mba_mix")
        self.assertEqual(r_mba_mx["classification"], "mba_rewritten")
        self.assertGreater(r_mba_mx["const_jaccard"], 0.7)

        r_cff_mx = pd.diff_functions(OBF_DLL, "clean_mix", OBF_DLL, "cff_mix")
        self.assertEqual(r_cff_mx["classification"], "cff_flattened")
        self.assertLess(r_cff_mx["cfg_similarity"], r_mba_mx["cfg_similarity"])

        r_unrel = pd.diff_functions(SDK_DLL, "fn04_mix_disk_params", VM_DLL, "vm_exec")
        self.assertEqual(r_unrel["classification"], "unrelated")
        self.assertLess(r_unrel["score"], 0.25)

    def test_cli_single_and_matrix_json(self) -> None:
        raw_pair = subprocess.check_output(
            [
                str(DIFF_TOOL),
                "--dll-a", BASE_DLL, "--func-a", "fn07_fold_hwid_and_disk",
                "--dll-b", SDK_DLL, "--func-b", "fn07_fold_hwid_and_disk",
                "--json",
            ],
            text=True,
        )
        dp = json.loads(raw_pair)
        self.assertEqual(dp["classification"], "patched_marker")
        self.assertLess(dp["score"], 1.0)

        raw_mat = subprocess.check_output([str(DIFF_TOOL), "--matrix", "--json"], text=True)
        dm = json.loads(raw_mat)
        self.assertEqual(len(dm["base_vs_sdk"]), 10)
        self.assertEqual(sum(1 for x in dm["base_vs_sdk"] if x["classification"] == "identical"), 9)
        self.assertEqual(sum(1 for x in dm["base_vs_sdk_all"] if x["classification"] == "patched_marker"), 10)
        self.assertEqual(sum(1 for x in dm["sdk_vs_sdk_all"] if x["classification"] == "identical"), 1)


if __name__ == "__main__":
    unittest.main()
