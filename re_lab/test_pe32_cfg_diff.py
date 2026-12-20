#!/usr/bin/env python3
"""Unit-Tests fuer `re_lab/pe32_cfg_and_arch_diff.py` inkl. `i686-objdump`-Kreuzcheck."""

from __future__ import annotations

import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import unittest

LAB_DIR = Path(__file__).resolve().parent
TOOL = LAB_DIR / "pe32_cfg_and_arch_diff.py"
X86_DLL = LAB_DIR / "obf_bench_x86.dll"


def _objdump_real_insns(start_va: int, end_va: int) -> list[str]:
    """Extrahiert echte (nicht-Alignment-Padding-)Instruktionen via `i686-w64-mingw32-objdump`."""
    out = subprocess.check_output(
        [
            "i686-w64-mingw32-objdump",
            "-d",
            f"--start-address={hex(start_va)}",
            f"--stop-address={hex(end_va)}",
            str(X86_DLL),
        ],
        text=True,
    )
    insns: list[str] = []
    line_re = re.compile(r"^\s*[0-9a-f]+:\s+(?:[0-9a-f]{2}\s)+\s*(.+)$")
    for raw in out.splitlines():
        m = line_re.match(raw)
        if not m:
            continue
        asm = m.group(1).strip()
        if asm in ("nop", "xchg   %ax,%ax"):
            continue
        if asm.startswith("lea") and (",%esi" in asm or ",%edi" in asm) and "0x0(" in asm:
            continue
        insns.append(asm)
    return insns


class TestPe32CfgAndArchDiff(unittest.TestCase):
    """Prueft PE32-Parser, Capstone-CFG, Jump-Tables, Unicorn-Paritaet und objdump-Kreuzcheck."""

    def test_no_venv_fallback(self) -> None:
        """`--no-venv` liefert sauberes JSON und Exit 0."""
        proc = subprocess.run(
            [sys.executable, "-B", str(TOOL), "--json", "--no-venv"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertIn(data["status"], ("unavailable", "ok"))
        if data["status"] == "unavailable":
            self.assertEqual(data["reason"], "capstone_or_unicorn_not_installed")

    def test_builder_uses_zero_objdump_and_no_forbidden_apis(self) -> None:
        """Stellt sicher, dass `pe32_cfg_and_arch_diff.py` ohne `subprocess`/`objdump`/`pickle` arbeitet."""
        src = TOOL.read_text(encoding="utf-8")
        self.assertNotIn("subprocess", src)
        self.assertNotIn("pickle", src)
        self.assertNotIn("rglob(", src)
        self.assertNotIn(".glob(", src)

    def test_full_arch_diff_and_unicorn_parity(self) -> None:
        """`--json` beweist PE32-Header, 2 HIGHLOW-Jump-Tables und 6/6 Unicorn-Paritaet zu x64."""
        proc = subprocess.run(
            [sys.executable, "-B", str(TOOL), "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        rep = json.loads(proc.stdout)
        self.assertEqual(rep["status"], "ok")
        self.assertTrue(rep["all_ok"])
        self.assertFalse(rep["objdump_used"])

        p32, p64 = rep["pe32"], rep["pe64"]
        self.assertEqual(p32["magic"], "0x10b")
        self.assertEqual(p32["machine"], "0x14c")
        self.assertTrue(p32["checksum_ok"])
        self.assertFalse(p32["has_pdata"])
        self.assertEqual(p64["magic"], "0x20b")
        self.assertEqual(p64["machine"], "0x8664")
        self.assertTrue(p64["has_pdata"])
        self.assertGreater(p32["highlow_relocs"], p64["dir64_relocs"])
        self.assertIn("libgcc_s_dw2-1.dll", p32["import_dlls"])
        self.assertNotIn("libgcc_s_dw2-1.dll", p64["import_dlls"])

        by_fn = {r["function"]: r for r in rep["functions"]}
        self.assertEqual(set(by_fn.keys()), {
            "clean_bitwise", "mba_bitwise", "cff_bitwise", "clean_mix", "mba_mix", "cff_mix"
        })
        jt_bw = by_fn["cff_bitwise"]["x86_32"]["jump_table_details"]
        jt_mx = by_fn["cff_mix"]["x86_32"]["jump_table_details"]
        self.assertEqual(len(jt_bw), 1)
        self.assertEqual(jt_bw[0]["entry_count"], 7)
        self.assertTrue(jt_bw[0]["disp_has_highlow_reloc"])
        self.assertEqual(jt_bw[0]["entry_highlow_relocs"], 7)
        self.assertEqual(len(jt_mx), 1)
        self.assertEqual(jt_mx[0]["entry_count"], 9)
        self.assertTrue(jt_mx[0]["disp_has_highlow_reloc"])
        self.assertEqual(jt_mx[0]["entry_highlow_relocs"], 9)
        self.assertIn("libgcc_s_dw2-1.dll!__umoddi3", by_fn["clean_mix"]["x86_32"]["external_calls"])

        par = rep["unicorn_parity"]
        self.assertTrue(par["x86_eq_x64_eq_ref"])
        self.assertTrue(par["esp_cleanup_ok"])
        self.assertTrue(par["callee_saved_ok"])
        self.assertTrue(par["alt_base_parity_ok"])
        self.assertFalse(par["null_page_mapped"])
        self.assertEqual(par["mismatches"], [])
        self.assertEqual(par["total_calls_per_base"], 33)

    def test_objdump_x86_crosscheck(self) -> None:
        """Kreuzvalidiert Capstone-Ergebnisse extern gegen `i686-w64-mingw32-objdump`."""
        if shutil.which("i686-w64-mingw32-objdump") is None:
            self.skipTest("i686-w64-mingw32-objdump nicht verfuegbar")
        proc = subprocess.run(
            [sys.executable, "-B", str(TOOL), "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        rep = json.loads(proc.stdout)
        by_fn = {r["function"]: r["x86_32"] for r in rep["functions"]}

        # Exakte Instruktionsanzahl ohne Alignment-Padding pruefen
        base = int(rep["pe32"]["image_base"], 16)
        for fn in ("clean_bitwise", "clean_mix"):
            start = base + int(by_fn[fn]["start_rva"], 16)
            end = base + int(by_fn[fn]["end_rva_bound"], 16)
            obj_insns = _objdump_real_insns(start, end)
            self.assertEqual(by_fn[fn]["insns"], len(obj_insns), f"{fn}: Capstone vs objdump")

        # Jump-Table-Instruktionen & Zieltabellen-VAs gegen `objdump -d` abgleichen
        full_dis = subprocess.check_output(
            ["i686-w64-mingw32-objdump", "-d", str(X86_DLL)], text=True
        )
        for fn in ("cff_bitwise", "cff_mix"):
            jt = by_fn[fn]["jump_table_details"][0]
            jmp_hex = jt["jmp_va"][2:]
            tbl_hex = jt["table_va"][2:]
            pattern = rf"{jmp_hex}:.*jmp\s+\*0x{tbl_hex}\("
            self.assertRegex(full_dis, pattern, f"{fn} JT mismatch in objdump")


if __name__ == "__main__":
    unittest.main()
