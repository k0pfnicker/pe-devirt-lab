#!/usr/bin/env python3
"""Unittests fuer die 32-Bit Windows x86 (PE32) Win32-API-Sandbox (Welle 34)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import unittest

LAB_DIR = Path(__file__).resolve().parent
ROOT_DIR = LAB_DIR.parent
VENV_PYTHON = ROOT_DIR / ".venv" / "bin" / "python"
SANDBOX = LAB_DIR / "pe32_win32_sandbox_all10.py"

if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

import pe32_win32_sandbox_all10 as pws  # noqa: E402


class TestPe32Win32SandboxAll10(unittest.TestCase):
    """Prueft `--no-venv`, `30/30` x86-vs-x64-Paritaet, Dual-Base und Negativproben."""

    def test_01_static_no_venv_and_bss_rvas(self) -> None:
        """Prueft COFF-`.bss`-Aufloesung, 64-Bit-Dword-Split und `--no-venv` Exit 0."""
        raw_rva, hash_rva = pws.resolve_bss_cache_rvas(pws.DEFAULT_X86_DLL)
        self.assertEqual(raw_rva, 0x7040)
        self.assertEqual(hash_rva, 0x70C0)
        self.assertEqual(pws.split_u64_dwords(0x1122334455667788), (0x55667788, 0x11223344))

        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        proc = subprocess.run(
            [sys.executable, "-B", str(SANDBOX), "--no-venv", "--json"],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        if data["status"] == "unavailable":
            self.assertTrue(data["static_pe32_ok"])
            self.assertEqual(data["relocs_applied"], 275)
            self.assertEqual(data["exports_found"], 10)
        else:
            self.assertTrue(data["all_parity_ok"])

    @unittest.skipUnless(VENV_PYTHON.is_file(), "Projekt-.venv nicht vorhanden")
    def test_02_all10_3profiles_and_x64_parity(self) -> None:
        """Prueft `30/30` Aufrufe (`10 fn x 3 Profile`), `stdcall`/`cdecl`/`ST(0)` und x64-Abgleich."""
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        proc = subprocess.run(
            [sys.executable, "-B", str(SANDBOX), "--profile", "all", "--compare-x64", "--json"],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        rep = json.loads(proc.stdout)
        self.assertEqual(rep["status"], "ok")
        self.assertTrue(rep["all_parity_ok"])
        self.assertEqual(rep["total_calls_checked"], 30)
        self.assertEqual(rep["matched_calls"], 30)
        self.assertEqual(rep["bit_exact_calls"], 29)

        for row in rep["profiles"]:
            p32 = row["pe32"]
            self.assertEqual(p32["relocs_applied"], 275)
            self.assertTrue(p32["checksum_ok"])
            self.assertFalse(p32["null_page_mapped"])
            self.assertTrue(p32["all_callee_saved_ok"])
            self.assertEqual(p32["api_call_count"], 36)
            self.assertEqual(p32["stdcall_api_calls"], 25)
            self.assertEqual(p32["cdecl_api_calls"], 11)
            self.assertEqual(p32["libgcc_helper_calls"], 2)
            self.assertEqual(row["win32_ucrt_core_api_count"], 34)
            self.assertTrue(row["win32_ucrt_core_api_seq_match"])
            self.assertTrue(row["bss_state_match"])
            self.assertEqual(row["diffs"], [])

            for cmp_entry in row["fn_comparisons"]:
                if cmp_entry["fn"] != "fn06_fetch_system_score":
                    self.assertTrue(cmp_entry["bit_exact"], f"{row['profile']}:{cmp_entry['fn']}")
                elif row["profile"] in ("default", "minimal-vm"):
                    self.assertTrue(cmp_entry["bit_exact"])
                    self.assertEqual(cmp_entry["f64_ulp_diff"], 0)
                else:
                    self.assertEqual(cmp_entry["f64_ulp_diff"], 1)

        neg = rep["negative_probes"]
        self.assertTrue(neg["unknown_trap_raised"])
        self.assertTrue(neg["no_registry_callee_ok"])
        self.assertEqual(neg["no_registry_cached_raw"], "DEMO-WIN64")

    @unittest.skipUnless(VENV_PYTHON.is_file(), "Projekt-.venv nicht vorhanden")
    def test_03_no_registry_cli_and_dual_base(self) -> None:
        """Prueft `--no-registry` CLI-Fallback sowie Dual-Base-Paritaet `@ 0x20000000` vs. `@ 0x30000000`."""
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        proc_nr = subprocess.run(
            [sys.executable, "-B", str(SANDBOX), "--profile", "default", "--no-registry", "--json"],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertEqual(proc_nr.returncode, 0, proc_nr.stderr)
        data_nr = json.loads(proc_nr.stdout)
        fn01_nr = data_nr["profiles"][0]["pe32"]["results"]["fn01_fetch_and_store_hwid"]
        self.assertEqual(fn01_nr["cached_hwid_raw"], "DEMO-WIN64")
        self.assertTrue(fn01_nr["callee_saved_ok"])

        code = (
            "import json, sys; sys.path.insert(0, 're_lab'); "
            "import pe32_win32_sandbox_all10 as s; "
            "a = s.run_all_10_pe32(profile_name='default', base=0x20000000); "
            "b = s.run_all_10_pe32(profile_name='default', base=0x30000000); "
            "print(json.dumps({'eq': a['results'] == b['results'], 'cs': b['all_callee_saved_ok']}))"
        )
        proc_db = subprocess.run(
            [str(VENV_PYTHON), "-B", "-c", code],
            cwd=str(ROOT_DIR),
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertEqual(proc_db.returncode, 0, proc_db.stderr)
        db = json.loads(proc_db.stdout)
        self.assertTrue(db["eq"])
        self.assertTrue(db["cs"])


if __name__ == "__main__":
    unittest.main()
