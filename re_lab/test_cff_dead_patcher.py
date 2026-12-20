#!/usr/bin/env python3
"""Unit tests for the binary-level CFF dead-branch `0xCC` trap patcher (Wave 25)."""

from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

_THIS_DIR = Path(__file__).resolve().parent
_ROOT_DIR = _THIS_DIR.parent
_VENV_PY = _ROOT_DIR / ".venv" / "bin" / "python"
_SCRIPT = _THIS_DIR / "pe_cff_dead_branch_patcher.py"


class CffDeadBranchPatcherTests(unittest.TestCase):
    """Verifies dynamic dead-block trapping, relocation parity, and live-trap catching."""

    def test_default_5000_runs_and_negative_live_trap(self) -> None:
        """Runs `--runs 5000 --json` and verifies 0 traps, 0 mismatches, and live-trap hit."""
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        proc = subprocess.run(
            [sys.executable, "-B", str(_SCRIPT), "--runs", "5000", "--json"],
            capture_output=True,
            text=True,
            check=True,
            env=env,
        )
        rep = json.loads(proc.stdout)
        self.assertTrue(rep["all_checks_ok"])
        self.assertTrue(rep["source_unchanged"])
        self.assertNotEqual(rep["profile_seed"], rep["verify_seed"])
        self.assertEqual(rep["relocs_applied_0x300000000"], 24)

        bw = rep["profiles"]["cff_bitwise"]
        mx = rep["profiles"]["cff_mix"]
        self.assertEqual(bw["dead_labels"], ["B24", "B25", "B26", "B27", "B28"])
        self.assertEqual(bw["dead_bytes"], 168)
        self.assertEqual(mx["dead_labels"], ["B28", "B29", "B30", "B31", "B32"])
        self.assertEqual(mx["dead_bytes"], 168)

        patch = rep["patch"]
        self.assertEqual(patch["patched_block_count"], 10)
        self.assertEqual(patch["bytes_patched"], 336)
        self.assertEqual(patch["reloc_overlaps"], 0)

        aud = rep["integrity_audit"]
        self.assertTrue(aud["clean"])
        self.assertTrue(aud["checksum_ok"])
        self.assertEqual(aud["anomalies"], [])

        for fn in ("cff_bitwise", "cff_mix"):
            for base_key in ("base_0x180000000", "reloc_0x300000000"):
                ver = rep["verification"][fn][base_key]
                self.assertEqual(ver["runs"], 5000)
                self.assertEqual(ver["trap_hits"], 0)
                self.assertEqual(ver["mismatches"], 0)
                self.assertTrue(ver["callee_saved_ok"])

        neg = rep["negative_live_trap"]
        self.assertTrue(neg["trap_hit"])
        self.assertEqual(neg["intno"], 3)
        self.assertTrue(neg["in_target_block"])

    def test_custom_out_dir_seed_and_no_venv_flag(self) -> None:
        """Verifies `--out`, `--seed`, and direct `--no-venv` execution inside `.venv`."""
        py_exe = str(_VENV_PY) if _VENV_PY.is_file() else sys.executable
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        with tempfile.TemporaryDirectory(prefix="test_cff_out_") as tmp:
            out_dir = Path(tmp) / "artifacts"
            proc = subprocess.run(
                [
                    py_exe,
                    "-B",
                    str(_SCRIPT),
                    "--runs",
                    "200",
                    "--seed",
                    "42",
                    "--out",
                    str(out_dir),
                    "--no-venv",
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=True,
                env=env,
            )
            rep = json.loads(proc.stdout)
            self.assertTrue(rep["all_checks_ok"])
            self.assertTrue(rep["source_unchanged"])
            self.assertEqual(rep["profile_seed"], 42)
            self.assertNotEqual(rep["verify_seed"], 42)
            self.assertTrue((out_dir / "obf_bench_dead_trapped.dll").is_file())
            self.assertTrue((out_dir / "obf_bench_live_trap_neg.dll").is_file())

    def test_no_hardcoded_dead_addrs_or_labels_in_code(self) -> None:
        """Confirms dead-block discovery contains no hardcoded decoy VAs or labels."""
        src = _SCRIPT.read_text(encoding="utf-8")
        tree = ast.parse(src)
        forbidden_tokens = ("0x180001eee", "0x1800026ac", "0x180001f96", "0x180002754", "B24", "B28", "B32")
        hits = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, (str, int)):
                text = hex(node.value) if isinstance(node.value, int) else node.value
                for tok in forbidden_tokens:
                    if tok.lower() in text.lower():
                        hits.append((node.lineno, tok))
        self.assertEqual(hits, [])


if __name__ == "__main__":
    unittest.main()
