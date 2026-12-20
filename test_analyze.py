#!/usr/bin/env python3
"""Rein statische unittest-Suite fuer analyze_artifact.py.

Laedt KEINE .so/.dll ausfuehrbar in den Speicher (kein ctypes/dlopen);
alle Pruefungen lesen ausschliesslich Dateien statisch als Bytes.
"""

from __future__ import annotations

import json
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parent
TOOL = ROOT / "analyze_artifact.py"

PE_UNPROT = ROOT / "vmp_c_demo_sdk.dll"
PE_PROT = ROOT / "dist_win" / "vmp_c_demo_sdk_protected.dll"
ELF_UNPROT = ROOT / "libvmp_c_demo_sdk.so"
ELF_PROT = ROOT / "dist" / "libvmp_c_demo_sdk_protected.so"


def run_tool(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-B", str(TOOL), *args],
        capture_output=True,
        text=True,
        check=False,
    )


class TestAnalyzeArtifact(unittest.TestCase):
    def test_pe_unprotected_json_schema(self) -> None:
        proc = run_tool("--json", str(PE_UNPROT))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertIsInstance(data, dict)
        self.assertEqual(data["format"], "PE32+")
        self.assertEqual(data["arch"], "x86_64")
        self.assertEqual(data["size"], 137291)
        self.assertTrue(data["checksum_valid"])
        self.assertEqual(data["entry_point"], "0x11f0")
        self.assertEqual(data["entry_location"], ".text")
        self.assertEqual(data["fn_exports_ok"], 10)
        self.assertEqual(data["import_dll_count"], 9)
        self.assertEqual(data["import_func_count"], 41)
        self.assertEqual(len(data["sections"]), 20)
        dlls = [im["dll"] for im in data["imports"]]
        self.assertIn("VMProtectSDK64.dll", dlls)
        for sec in data["sections"]:
            for key in ("name", "va", "vsize", "raw_size", "flags", "entropy", "zlib9_ratio", "null_pct"):
                self.assertIn(key, sec)

    def test_pe_protected_json_and_vmp2_flags(self) -> None:
        proc = run_tool("--json", str(PE_PROT))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertEqual(data["format"], "PE32+")
        self.assertEqual(data["size"], 1108992)
        self.assertTrue(data["checksum_valid"])
        self.assertEqual(data["entry_point"], "0x268eaf")
        self.assertEqual(data["entry_location"], ".vmp2")
        self.assertEqual(data["fn_exports_ok"], 10)
        self.assertEqual(data["import_dll_count"], 10)
        self.assertEqual(data["import_func_count"], 15)
        self.assertEqual(len(data["sections"]), 14)
        dlls = [im["dll"] for im in data["imports"]]
        self.assertNotIn("VMProtectSDK64.dll", dlls)
        self.assertEqual(dlls.count("KERNEL32.dll"), 3)
        secs = {s["name"]: s for s in data["sections"]}
        self.assertEqual(secs[".vmp2"]["chars"], "0x68000060")
        self.assertEqual(secs[".vmp2"]["flags"], "RXNP")
        self.assertGreater(secs[".vmp2"]["entropy"], 7.5)

    def test_elf_unprotected_and_protected_json(self) -> None:
        proc = run_tool("--json", str(ELF_UNPROT), str(ELF_PROT))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        arr = json.loads(proc.stdout)
        self.assertIsInstance(arr, list)
        self.assertEqual(len(arr), 2)

        unprot, prot = arr
        self.assertEqual(unprot["format"], "ELF64")
        self.assertEqual(unprot["arch"], "x86_64")
        self.assertEqual(unprot["size"], 48112)
        self.assertEqual(unprot["entry_location"], "LOAD[0]")
        self.assertEqual(len(unprot["sections"]), 4)
        self.assertEqual(unprot["import_dll_count"], 3)
        self.assertEqual(unprot["undef_sym_count"], 23)
        self.assertEqual(unprot["dynsym_count"], 37)
        self.assertEqual(unprot["fn_exports_ok"], 10)

        self.assertEqual(prot["format"], "ELF64")
        self.assertEqual(prot["size"], 938352)
        self.assertEqual(prot["entry_point"], "0x1872f3")
        self.assertEqual(prot["entry_location"], "LOAD[5]")
        self.assertEqual(len(prot["sections"]), 8)
        self.assertEqual(prot["e_shnum"], 4)
        self.assertEqual(prot["import_dll_count"], 5)
        self.assertEqual(prot["undef_sym_count"], 116)
        self.assertEqual(prot["dynsym_count"], 130)
        self.assertEqual(prot["fn_exports_ok"], 10)
        self.assertNotIn("libVMProtectSDK64.so", prot["dynamic"]["DT_NEEDED"])

    def test_strings_scan_pe(self) -> None:
        proc_u = run_tool("--json", "--strings", str(PE_UNPROT))
        self.assertEqual(proc_u.returncode, 0, proc_u.stderr)
        su = {h["string"]: h for h in json.loads(proc_u.stdout)["strings"]}
        self.assertEqual(su["MachineGuid"]["ascii_count"], 1)
        self.assertEqual(su["MachineGuid"]["utf16le_count"], 0)
        self.assertEqual(su["fallback-win-0000"]["ascii_count"], 0)
        self.assertEqual(su["fn07_fold_hwid_and_disk"]["ascii_count"], 4)

        proc_p = run_tool("--json", "--strings", str(PE_PROT))
        self.assertEqual(proc_p.returncode, 0, proc_p.stderr)
        sp = {h["string"]: h for h in json.loads(proc_p.stdout)["strings"]}
        self.assertEqual(sp["MachineGuid"]["ascii_count"], 0)
        self.assertEqual(sp["fn07_fold_hwid_and_disk"]["ascii_count"], 1)

    def test_compare_pe_and_elf(self) -> None:
        pe_md = run_tool("--compare", str(PE_UNPROT), str(PE_PROT))
        self.assertEqual(pe_md.returncode, 0, pe_md.stderr)
        self.assertIn("Vergleich: `vmp_c_demo_sdk.dll` -> `vmp_c_demo_sdk_protected.dll`", pe_md.stdout)
        self.assertIn("10 / 10", pe_md.stdout)

        pe_j = run_tool("--json", "--compare", str(PE_UNPROT), str(PE_PROT))
        self.assertEqual(pe_j.returncode, 0, pe_j.stderr)
        diff_pe = json.loads(pe_j.stdout)
        self.assertEqual(diff_pe["size_delta"], 1108992 - 137291)
        self.assertEqual(len(diff_pe["strings_removed"]), 8)
        self.assertEqual(len(diff_pe["strings_surviving"]), 10)
        self.assertTrue(all(f["same"] for f in diff_pe["fn_exports"]))

        elf_j = run_tool("--json", "--compare", str(ELF_UNPROT), str(ELF_PROT))
        self.assertEqual(elf_j.returncode, 0, elf_j.stderr)
        diff_elf = json.loads(elf_j.stdout)
        self.assertEqual(diff_elf["size_delta"], 938352 - 48112)
        self.assertEqual(len(diff_elf["strings_removed"]), 5)
        self.assertEqual(len(diff_elf["strings_surviving"]), 10)
        self.assertTrue(all(f["same"] for f in diff_elf["fn_exports"]))

    def _make_pe32plus(
        self,
        sections: list[tuple[bytes, int, int, int, int, int]],
        body: bytes = b"",
        coff_chars: int = 0x2026,
        dll_chars: int = 0x0160,
        entry_rva: int = 0x1000,
        export_dd: tuple[int, int] = (0, 0),
    ) -> bytes:
        pe_off = 0x80
        buf = bytearray(0x400)
        buf[0:2] = b"MZ"
        struct.pack_into("<I", buf, 0x3C, pe_off)
        buf[pe_off:pe_off + 4] = b"PE\x00\x00"
        struct.pack_into("<HHIIIHH", buf, pe_off + 4, 0x8664, len(sections), 0, 0, 0, 0xF0, coff_chars)
        opt_off = pe_off + 24
        struct.pack_into("<H", buf, opt_off, 0x20B)
        struct.pack_into("<I", buf, opt_off + 16, entry_rva)
        struct.pack_into("<Q", buf, opt_off + 24, 0x180000000)
        struct.pack_into("<I", buf, opt_off + 56, 0x10000)
        struct.pack_into("<H", buf, opt_off + 70, dll_chars)
        struct.pack_into("<I", buf, opt_off + 108, 16)
        if export_dd != (0, 0):
            struct.pack_into("<II", buf, opt_off + 112, export_dd[0], export_dd[1])
        sec_off = opt_off + 0xF0
        for i, (nm, vs, va, rs, rp, sch) in enumerate(sections):
            struct.pack_into("<8sIIIIIIHHI", buf, sec_off + 40 * i, nm, vs, va, rs, rp, 0, 0, 0, 0, sch)
        if body:
            buf.extend(body)
        return bytes(buf)

    def _make_elf64_dyn(self, dyn_entries: list[tuple[int, int]], phentsize: int = 56, shentsize: int = 64, shnum: int = 0) -> bytes:
        dyn_bytes = b"".join(struct.pack("<qQ", t, v) for t, v in dyn_entries)
        phoff = 64
        data_off = 0x200
        total = data_off + len(dyn_bytes)
        buf = bytearray(total)
        buf[0:4] = b"\x7fELF"
        buf[4] = 2  # ELFCLASS64
        buf[5] = 1  # ELFDATA2LSB
        buf[6] = 1
        struct.pack_into(
            "<HHIQQQIHHHHHH", buf, 16,
            3, 62, 1, 0, phoff, 0 if shnum == 0 else data_off, 0, 64, phentsize, 2, shentsize, shnum, 0,
        )
        if phentsize >= 56:
            # PT_LOAD covering file offset 0..total at vaddr 0
            struct.pack_into("<IIQQQQQQ", buf, phoff, 1, 5, 0, 0, 0, total, total, 0x1000)
            # PT_DYNAMIC pointing to data_off
            struct.pack_into("<IIQQQQQQ", buf, phoff + phentsize, 2, 6, data_off, data_off, data_off, len(dyn_bytes), len(dyn_bytes), 8)
        buf[data_off:data_off + len(dyn_bytes)] = dyn_bytes
        return bytes(buf)

    def test_a01_compare_duplicate_and_empty_section_names(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p1 = Path(td) / "b.dll"
            p2 = Path(td) / "a.dll"
            p1.write_bytes(self._make_pe32plus([
                (b".text\x00\x00\x00", 100, 0x1000, 0, 0, 0x60000020),
            ]))
            p2.write_bytes(self._make_pe32plus([
                (b".text\x00\x00\x00", 100, 0x1000, 0, 0, 0x60000020),
                (b".customv", 111, 0x2000, 0, 0, 0x60000020),
                (b".customv", 222, 0x3000, 0, 0, 0xC0000040),
                (b".customv", 333, 0x4000, 0, 0, 0x68000060),
                (b"\x00" * 8, 444, 0x5000, 0, 0, 0x40000040),
                (b"\x00" * 8, 555, 0x6000, 0, 0, 0x40000040),
            ]))
            proc = run_tool("--json", "--compare", str(p1), str(p2))
            self.assertEqual(proc.returncode, 0, proc.stderr)
            diff = json.loads(proc.stdout)
            by_name = {s["name"]: s for s in diff["sections"]}
            self.assertEqual(by_name[".customv#1"]["after_vsize"], 111)
            self.assertEqual(by_name[".customv#2"]["after_vsize"], 222)
            self.assertEqual(by_name[".customv#3"]["after_vsize"], 333)
            self.assertEqual(by_name["(leer)#1"]["after_vsize"], 444)
            self.assertEqual(by_name["(leer)#2"]["after_vsize"], 555)

    def test_a02_noname_ordinal_only_exports(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            # Build .edata at file offset 0x400, RVA 0x2000: ExportDir (40 B) + EAT (10*4=40 B)
            exp_body = bytearray(80)
            struct.pack_into("<IIHHIIIIIII", exp_body, 0, 0, 0, 0, 0, 0, 1, 10, 0, 0x2028, 0, 0)
            for i in range(10):
                struct.pack_into("<I", exp_body, 40 + 4 * i, 0x1000 + i * 0x10)
            p = Path(td) / "noname.dll"
            p.write_bytes(self._make_pe32plus(
                [
                    (b".text\x00\x00\x00", 0x200, 0x1000, 0, 0, 0x60000020),
                    (b".edata\x00\x00", len(exp_body), 0x2000, len(exp_body), 0x400, 0x40000040),
                ],
                body=bytes(exp_body),
                export_dd=(0x2000, len(exp_body)),
            ))
            proc = run_tool("--json", str(p))
            self.assertEqual(proc.returncode, 0, proc.stderr)
            info = json.loads(proc.stdout)
            self.assertEqual(info["export_base"], 1)
            self.assertEqual(info["total_exports"], 10)
            self.assertEqual(info["named_exports"], 0)
            self.assertEqual(info["ordinal_only_exports"], 10)
            self.assertIn("ord#1", info["exports"])
            self.assertIn("ord#10", info["exports"])
            self.assertFalse(info["exports"]["ord#1"]["named"])
            self.assertEqual(info["exports"]["ord#7"]["rva"], "0x1060")

            proc_md = run_tool(str(p))
            self.assertEqual(proc_md.returncode, 0, proc_md.stderr)
            self.assertIn("10 (0 benannt, 10 ordinal-only)", proc_md.stdout)

    def test_a03_coff_and_dll_characteristics_flags(self) -> None:
        proc = run_tool("--json", str(PE_UNPROT))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertEqual(data["coff_characteristics"], "0x2026")
        self.assertIn("DLL", data["coff_characteristics_flags"])
        self.assertIn("EXECUTABLE_IMAGE", data["coff_characteristics_flags"])
        self.assertNotIn("RELOCS_STRIPPED", data["coff_characteristics_flags"])
        self.assertIn("HIGH_ENTROPY_VA", data["dll_characteristics_flags"])
        self.assertIn("DYNAMIC_BASE/ASLR", data["dll_characteristics_flags"])
        self.assertIn("NX_COMPAT/DEP", data["dll_characteristics_flags"])

        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "stripped.exe"
            p.write_bytes(self._make_pe32plus(
                [(b".text\x00\x00\x00", 0x100, 0x1000, 0, 0, 0x60000020)],
                coff_chars=0x0027,
                dll_chars=0x0120,
            ))
            proc2 = run_tool("--json", str(p))
            self.assertEqual(proc2.returncode, 0, proc2.stderr)
            info = json.loads(proc2.stdout)
            self.assertIn("RELOCS_STRIPPED", info["coff_characteristics_flags"])
            self.assertNotIn("DLL", info["coff_characteristics_flags"])
            self.assertNotIn("DYNAMIC_BASE/ASLR", info["dll_characteristics_flags"])
            self.assertIn("HIGH_ENTROPY_VA", info["dll_characteristics_flags"])

    def test_a04_truncated_pe_section_flagged(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "trunc.dll"
            p.write_bytes(self._make_pe32plus(
                [(b".text\x00\x00\x00", 0x200, 0x1000, 0x400, 0x3F0, 0x60000020)],
            ))
            proc = run_tool("--json", str(p))
            self.assertEqual(proc.returncode, 0, proc.stderr)
            info = json.loads(proc.stdout)
            self.assertTrue(info["sections"][0]["truncated"])
            proc_md = run_tool(str(p))
            self.assertIn("[TRUNC]", proc_md.stdout)

    def test_a05_elf_bad_phentsize_and_shentsize(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bad_ph = Path(td) / "bad_ph.so"
            bad_ph.write_bytes(self._make_elf64_dyn([(0, 0)], phentsize=40))
            proc = run_tool(str(bad_ph))
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("e_phentsize", proc.stderr)
            self.assertNotIn("Traceback", proc.stderr)

            bad_sh = Path(td) / "bad_sh.so"
            bad_sh.write_bytes(self._make_elf64_dyn([(0, 0)], phentsize=56, shentsize=32, shnum=1))
            proc2 = run_tool(str(bad_sh))
            self.assertNotEqual(proc2.returncode, 0)
            self.assertIn("e_shentsize", proc2.stderr)
            self.assertNotIn("Traceback", proc2.stderr)

    def test_a06_dt_names_textrel_and_relacount(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "dyn.so"
            p.write_bytes(self._make_elf64_dyn([
                (22, 0),            # DT_TEXTREL
                (0x6FFFFFF9, 20),   # DT_RELACOUNT
                (0, 0),
            ]))
            proc = run_tool("--json", str(p))
            self.assertEqual(proc.returncode, 0, proc.stderr)
            info = json.loads(proc.stdout)
            self.assertEqual(info["dynamic"]["DT_TEXTREL"], "0x0")
            self.assertEqual(info["dynamic"]["DT_RELACOUNT"], 20)

    def test_a07_compare_entry_outside_label(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p1 = Path(td) / "e1.dll"
            p2 = Path(td) / "e2.dll"
            p1.write_bytes(self._make_pe32plus([(b".text\x00\x00\x00", 0x100, 0x1000, 0, 0, 0x60000020)], entry_rva=0x9000))
            p2.write_bytes(self._make_pe32plus([(b".text\x00\x00\x00", 0x100, 0x1000, 0, 0, 0x60000020)], entry_rva=0x1000))
            proc = run_tool("--json", "--compare", str(p1), str(p2))
            self.assertEqual(proc.returncode, 0, proc.stderr)
            diff = json.loads(proc.stdout)
            self.assertEqual(diff["entry_before"], "0x9000 (ausserhalb)")
            self.assertNotIn("None", diff["entry_before"])

    def test_error_handling(self) -> None:
        bad = run_tool(str(ROOT / "README.md"))
        self.assertNotEqual(bad.returncode, 0)
        self.assertTrue(bad.stderr.strip())

        missing = run_tool(str(ROOT / "nonexistent_file.dll"))
        self.assertNotEqual(missing.returncode, 0)
        self.assertTrue(missing.stderr.strip())

        directory = run_tool(str(ROOT / "dist_win"))
        self.assertNotEqual(directory.returncode, 0)
        self.assertTrue(directory.stderr.strip())

        conflict = run_tool("--compare", str(PE_UNPROT), str(PE_PROT), str(ELF_UNPROT))
        self.assertNotEqual(conflict.returncode, 0)


if __name__ == "__main__":
    unittest.main()
