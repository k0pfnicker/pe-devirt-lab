#!/usr/bin/env python3
"""Unit tests for the Unicorn-2 2-stage rolling-key epoch & wipe tracer (Wave 27)."""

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
_VENV_PY = _ROOT_DIR / ".venv" / "bin" / "python"
_DLL = _THIS_DIR / "toy_multistage_demo.dll"
_SCRIPT = _THIS_DIR / "unicorn_multistage_tracer.py"


class MultistageEpochTracerTests(unittest.TestCase):
    """Verifies ephemeral Stage-1 epoch recovery, exit wipe, Stage-2 parity, and DLL integrity."""

    def test_epoch_dumper_recovers_both_stages_and_exit_misses_stage1(self) -> None:
        """Runs `unicorn_multistage_tracer.py --json` and verifies all invariants."""
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        proc = subprocess.run(
            [sys.executable, "-B", str(_SCRIPT), "--json"],
            capture_output=True,
            text=True,
            check=True,
            env=env,
        )
        rep = json.loads(proc.stdout)
        self.assertTrue(rep["all_checks_ok"])
        self.assertTrue(rep["callee_saved_ok"])
        self.assertFalse(rep["null_page_mapped"])
        self.assertEqual(rep["relocs_applied"], 24)
        self.assertTrue(rep["stage1_recovered"])
        self.assertTrue(rep["stage1_wiped_at_exit"])

        s1, s2 = rep["stage1"], rep["stage2"]
        self.assertEqual(s1["peak_sha256"], s1["ref_sha256"])
        self.assertEqual(s1["c_fnv1a"], s1["ref_fnv1a"])
        self.assertEqual(s1["exit_entropy"], 0.0)
        self.assertEqual(s1["post_mortem_hits_in_ram"], 0)
        self.assertGreater(s1["rdata_entropy"], s1["peak_entropy"])

        self.assertEqual(s2["peak_sha256"], s2["ref_sha256"])
        self.assertEqual(s2["c_fnv1a"], s2["ref_fnv1a"])
        self.assertEqual(s2["ret_fnv1a"], s2["ref_fnv1a"])
        self.assertEqual(s2["post_mortem_hits_in_ram"], 1)
        self.assertGreater(s2["rdata_entropy"], s2["peak_entropy"])

        regs = rep["dynamic_regions"]
        self.assertEqual(len(regs), 2)
        self.assertEqual(regs[0]["epochs"], ["WRITE", "READ", "ZERO_WIPE"])
        self.assertEqual(regs[0]["size_bytes"], 64)
        self.assertTrue(regs[0]["exit_is_all_zero"])
        self.assertEqual(regs[1]["epochs"], ["WRITE", "READ"])
        self.assertEqual(regs[1]["size_bytes"], 64)
        self.assertFalse(regs[1]["exit_is_all_zero"])

    def test_dll_integrity_and_no_plaintext_leak_plus_no_venv(self) -> None:
        """Checks valid PE CheckSum, absent plaintext strings, and direct `--no-venv` run."""
        if str(_THIS_DIR) not in sys.path:
            sys.path.insert(0, str(_THIS_DIR))
        from pe_integrity_and_clone_cluster import audit_pe_bytes

        raw = _DLL.read_bytes()
        aud = audit_pe_bytes(raw, _DLL.name)
        self.assertTrue(aud["clean"])
        self.assertTrue(aud["checksum_ok"])
        self.assertEqual(aud["anomalies"], [])
        self.assertNotIn(b"RELAB_STAGE1_OK", raw)
        self.assertNotIn(b"RELAB_STAGE2_DONE", raw)

        py_exe = str(_VENV_PY) if _VENV_PY.is_file() else sys.executable
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        proc = subprocess.run(
            [py_exe, "-B", str(_SCRIPT), "--no-venv", "--json"],
            capture_output=True,
            text=True,
            check=True,
            env=env,
        )
        rep = json.loads(proc.stdout)
        self.assertTrue(rep["all_checks_ok"])

    def test_no_hardcoded_bss_rvas_in_tracer(self) -> None:
        """Ensures buffer discovery relies on `UC_HOOK_MEM_*`, not hardcoded `.bss` RVAs."""
        tree = ast.parse(_SCRIPT.read_text(encoding="utf-8"))
        forbidden = (0x8080, 0x80C0, 0x8100)
        hits = [
            node.lineno
            for node in ast.walk(tree)
            if isinstance(node, ast.Constant) and isinstance(node.value, int) and node.value in forbidden
        ]
        self.assertEqual(hits, [])


if __name__ == "__main__":
    unittest.main()
