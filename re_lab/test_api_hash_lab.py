#!/usr/bin/env python3
"""unittest-Suite fuer re_lab/api_hash_demo.* und pe_strings_and_api_hash_lab.py."""

from __future__ import annotations

import importlib.util
import json
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEMO_C = HERE / "api_hash_demo.c"
DEMO_DLL = HERE / "api_hash_demo.dll"
LAB_TOOL = HERE / "pe_strings_and_api_hash_lab.py"

EXPECTED_EXPORTS = {
    "demo_stack_string_a",
    "demo_stack_string_xor",
    "demo_hash_fnv1a",
    "demo_hash_ror13",
    "demo_check_known_hashes",
}

EXPECTED_APIS = {
    "GetComputerNameA": ("FNV-1a-32", "0x446eaa3c", 1),
    "GetSystemInfo": ("FNV-1a-32", "0xb6fb6126", 2),
    "GlobalMemoryStatusEx": ("FNV-1a-32", "0x845ddef6", 3),
    "RegOpenKeyExA": ("ROR13", "0xa84aeb81", 4),
    "GetVolumeInformationA": ("ROR13", "0x8ab241a0", 5),
}

HOST_DRIVER_C = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "api_hash_demo.h"

int main(void) {
    char buf1[32] = {0};
    char buf2[32] = {0};
    size_t n1 = demo_stack_string_a(buf1, sizeof(buf1));
    size_t n2 = demo_stack_string_xor(buf2, sizeof(buf2));
    if (n1 != 19 || strcmp(buf1, "STACK_DEMO_TAG_2026") != 0) {
        fprintf(stderr, "buf1 mismatch: %zu '%s'\n", n1, buf1);
        return 2;
    }
    if (n2 != 20 || strcmp(buf2, "XOR_DECODED_HOST_KEY") != 0) {
        fprintf(stderr, "buf2 mismatch: %zu '%s'\n", n2, buf2);
        return 3;
    }
    if (demo_stack_string_a(buf1, 5) != 0 || demo_stack_string_xor(NULL, 32) != 0) {
        return 4;
    }
    if (demo_check_known_hashes(demo_hash_fnv1a("GetComputerNameA")) != 1) return 5;
    if (demo_check_known_hashes(demo_hash_fnv1a("GetSystemInfo")) != 2) return 6;
    if (demo_check_known_hashes(demo_hash_fnv1a("GlobalMemoryStatusEx")) != 3) return 7;
    if (demo_check_known_hashes(demo_hash_ror13("RegOpenKeyExA")) != 4) return 8;
    if (demo_check_known_hashes(demo_hash_ror13("GetVolumeInformationA")) != 5) return 9;
    if (demo_check_known_hashes(0xDEADBEEFu) != 0) return 10;
    printf("OK fnv=%08x ror=%08x\n",
           demo_hash_fnv1a("GetComputerNameA"),
           demo_hash_ror13("RegOpenKeyExA"));
    return 0;
}
"""


def _load_lab():
    spec = importlib.util.spec_from_file_location("pe_strings_and_api_hash_lab", str(LAB_TOOL))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


lab = _load_lab()


def _parse_exports(dll_path: Path) -> tuple[int, set[str]]:
    b = dll_path.read_bytes()
    pe = struct.unpack_from("<I", b, 0x3C)[0]
    nsec = struct.unpack_from("<H", b, pe + 6)[0]
    optsz = struct.unpack_from("<H", b, pe + 20)[0]
    opt = pe + 24
    image_base = struct.unpack_from("<Q", b, opt + 24)[0]
    exp_rva, _ = struct.unpack_from("<II", b, opt + 112)
    secs = []
    for i in range(nsec):
        s = opt + optsz + i * 40
        vsz, va, rsz, raw = struct.unpack_from("<IIII", b, s + 8)
        secs.append((va, vsz, raw, rsz))

    def rva2off(rva: int) -> int:
        for va, vsz, raw, rsz in secs:
            if va <= rva < va + max(vsz, rsz):
                return raw + (rva - va)
        raise AssertionError(f"Unmapped RVA 0x{rva:x}")

    eoff = rva2off(exp_rva)
    _fl, _ts, _mj, _mn, _nr, _bs, _nfn, nname, _fr, nm_rva, _or = struct.unpack_from(
        "<IIHHIIIIIII", b, eoff
    )
    out = set()
    for i in range(nname):
        nr = struct.unpack_from("<I", b, rva2off(nm_rva) + i * 4)[0]
        no = rva2off(nr)
        out.add(b[no : b.index(b"\x00", no)].decode("ascii"))
    return image_base, out


class TestApiHashLab(unittest.TestCase):
    def test_dll_exports_and_zero_plaintext_in_rdata_and_file(self) -> None:
        self.assertTrue(DEMO_DLL.is_file())
        imgbase, exports = _parse_exports(DEMO_DLL)
        self.assertEqual(imgbase, 0x180000000)
        self.assertEqual(exports, EXPECTED_EXPORTS)

        raw = DEMO_DLL.read_bytes()
        rdata = lab.read_pe_section_bytes(str(DEMO_DLL), ".rdata")
        for needle in ["STACK_DEMO_TAG_2026", "XOR_DECODED_HOST_KEY", *EXPECTED_APIS.keys()]:
            nb = needle.encode("ascii")
            self.assertEqual(rdata.count(nb), 0, f"Plaintext leaked in .rdata: {needle}")
            self.assertEqual(raw.count(nb), 0, f"Plaintext leaked in DLL bytes: {needle}")

    def test_recovery_exact_stack_strings_and_hashes(self) -> None:
        rep = lab.analyze_dll(str(DEMO_DLL))
        self.assertEqual(rep["rdata_total_hits"], 0)

        ss = {s["string"]: s for s in rep["stack_strings"]}
        self.assertEqual(set(ss), {"STACK_DEMO_TAG_2026", "XOR_DECODED_HOST_KEY"})
        self.assertEqual(ss["STACK_DEMO_TAG_2026"]["encoding"], "plain")
        self.assertEqual(ss["XOR_DECODED_HOST_KEY"]["encoding"], "xor_single_byte")
        self.assertEqual(ss["XOR_DECODED_HOST_KEY"]["xor_key"], "0x5a")

        hh = {h["api_name"]: h for h in rep["api_hashes_resolved"]}
        self.assertEqual(set(hh), set(EXPECTED_APIS))
        for api, (exp_algo, exp_hex, _id) in EXPECTED_APIS.items():
            self.assertEqual(hh[api]["algorithm"], exp_algo)
            self.assertEqual(hh[api]["hash_hex"], exp_hex)

    def test_host_c_runtime_parity(self) -> None:
        with tempfile.TemporaryDirectory(prefix="api_hash_test_") as td:
            drv_c = Path(td) / "driver.c"
            drv_bin = Path(td) / "driver"
            drv_c.write_text(HOST_DRIVER_C, encoding="utf-8")
            subprocess.check_call(
                [
                    "gcc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O1",
                    "-I", str(HERE),
                    "-o", str(drv_bin),
                    str(drv_c), str(DEMO_C),
                ]
            )
            out = subprocess.check_output([str(drv_bin)], text=True).strip()
            self.assertEqual(
                out,
                f"OK fnv={lab.fnv1a_32('GetComputerNameA'):08x} ror={lab.ror13_32('RegOpenKeyExA'):08x}",
            )

    def test_cli_json_output(self) -> None:
        raw = subprocess.check_output([str(LAB_TOOL), "--dll", str(DEMO_DLL), "--json"], text=True)
        d = json.loads(raw)
        self.assertEqual(d["dll"], "api_hash_demo.dll")
        self.assertEqual(d["rdata_total_hits"], 0)
        self.assertEqual(len(d["stack_strings"]), 2)
        self.assertEqual(len(d["api_hashes_resolved"]), 5)


if __name__ == "__main__":
    unittest.main()
