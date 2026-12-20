#!/usr/bin/env python3
"""Unit tests for the objdump-free Capstone 5 PE64 CFG & XRef builder (Wave 23)."""

from __future__ import annotations

import ast
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

RE_LAB = Path(__file__).resolve().parent
ROOT = RE_LAB.parent
VENV_PY = ROOT / ".venv" / "bin" / "python"
SCRIPT_PATH = RE_LAB / "capstone_cfg_builder.py"


@unittest.skipUnless(VENV_PY.is_file(), "Optional project .venv is not installed")
class CapstoneCfgBuilderTests(unittest.TestCase):
    """Validates exact parity vs. `pe_disasm_cfg.py`, speedup, and stripped analysis."""

    def test_bench_10_of_10_exact_and_hoisted_jts(self) -> None:
        """Checks 10/10 exact core CFG parity, real speedup, and hoisted JT recovery."""
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        proc = subprocess.run(
            [sys.executable, "-B", str(SCRIPT_PATH), "--bench", "--json"],
            capture_output=True,
            text=True,
            check=False,
            env=env,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        rep = json.loads(proc.stdout)
        self.assertEqual(rep["schema"], "re_lab.capstone_cfg_bench.v1")
        self.assertEqual(rep["target_count"], 10)
        self.assertEqual(rep["exact_core_matches"], 10)
        self.assertLess(rep["total_capstone_ms"], rep["total_objdump_ms"])
        self.assertGreater(rep["overall_speedup"], 2.0)

        by_fn = {r["function"]: r for r in rep["rows"]}
        self.assertEqual(by_fn["vm_exec"]["capstone"]["jump_tables"], 2)
        for hoisted_fn in (
            "cff_bitwise",
            "cff_mix",
            "reg_vm_exec",
            "outer_reg_vm_exec",
            "inner_stack_vm_exec",
        ):
            self.assertEqual(by_fn[hoisted_fn]["capstone"]["jump_tables"], 0)
            self.assertEqual(by_fn[hoisted_fn]["capstone_hoisted"]["jump_tables"], 1)
            self.assertGreater(
                by_fn[hoisted_fn]["capstone_hoisted"]["edges"],
                by_fn[hoisted_fn]["capstone"]["edges"],
            )

    def test_stripped_in_memory_bytes_identical(self) -> None:
        """Verifies identical CFGs on `strip --strip-all` DLLs passed as raw bytes."""
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        with tempfile.TemporaryDirectory(prefix="re_lab_strip_cfg_") as td:
            sdk_src = ROOT / "vmp_c_demo_sdk.dll"
            sdk_stripped = Path(td) / "sdk_stripped.dll"
            shutil.copy2(sdk_src, sdk_stripped)
            subprocess.run(["x86_64-w64-mingw32-strip", "--strip-all", str(sdk_stripped)], check=True)

            nst_src = RE_LAB / "toy_nested_vm_demo.dll"
            nst_stripped = Path(td) / "nst_stripped.dll"
            shutil.copy2(nst_src, nst_stripped)
            subprocess.run(["x86_64-w64-mingw32-strip", "--strip-all", str(nst_stripped)], check=True)

            inline = (
                "import json, sys; from pathlib import Path; "
                f"sys.path.insert(0, {str(RE_LAB)!r}); "
                "import capstone_cfg_builder as c; "
                f"s0 = Path({str(sdk_src)!r}).read_bytes(); s1 = Path({str(sdk_stripped)!r}).read_bytes(); "
                f"n0 = Path({str(nst_src)!r}).read_bytes(); n1 = Path({str(nst_stripped)!r}).read_bytes(); "
                "assert c._parse_pe_layout(s1)['coff_syms'] == {}; "
                "assert c._parse_pe_layout(n1)['coff_syms'] == {}; "
                "a = c.build_cfg_from_pe_bytes(s0, 'fn07_fold_hwid_and_disk'); "
                "b = c.build_cfg_from_pe_bytes(s1, 'fn07_fold_hwid_and_disk'); "
                "o0 = c.build_cfg_from_pe_bytes(n0, 'outer_reg_vm_exec', resolve_hoisted_jt=True); "
                "o1 = c.build_cfg_from_pe_bytes(n1, '0x1661', resolve_hoisted_jt=True); "
                "print(json.dumps({'sdk_eq': a['metrics'] == b['metrics'], 'nst_eq': o0['metrics'] == o1['metrics'], 'sdk_m': b['metrics'], 'nst_m': o1['metrics']}))"
            )
            proc = subprocess.run(
                [str(VENV_PY), "-B", "-c", inline],
                capture_output=True,
                text=True,
                check=False,
                env=env,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            res = json.loads(proc.stdout)
            self.assertTrue(res["sdk_eq"])
            self.assertTrue(res["nst_eq"])
            self.assertEqual(res["sdk_m"]["blocks"], 17)
            self.assertEqual(res["nst_m"]["jump_tables"], 1)

    def test_builder_has_zero_objdump_or_subprocess_calls(self) -> None:
        """AST-verifies the builder functions never invoke `subprocess` or `objdump`."""
        src = SCRIPT_PATH.read_text(encoding="utf-8")
        tree = ast.parse(src)
        target_fns = {
            "_parse_pe_layout",
            "_resolve_func_bounds",
            "_compute_dominators",
            "_natural_loop_nodes",
            "_recover_jump_tables",
            "build_cfg_from_pe_bytes",
        }
        for node in tree.body:
            if isinstance(node, ast.FunctionDef) and node.name in target_fns:
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Name):
                        self.assertNotEqual(sub.id, "subprocess", node.name)
                    if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
                        # Skip function docstring node
                        if sub is node.body[0].value if isinstance(node.body[0], ast.Expr) else False:
                            continue
                        self.assertNotIn("objdump", sub.value.lower(), node.name)


if __name__ == "__main__":
    unittest.main()
