#!/usr/bin/env python3
"""unittest-Verifikation fuer re_lab/obf_bench.{h,c,dll} (nur Stdlib + gcc)."""

from __future__ import annotations

import json
import os
import re
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
BENCH_C = HERE / "obf_bench.c"
BENCH_H = HERE / "obf_bench.h"
BENCH_DLL = HERE / "obf_bench.dll"
CFG_TOOL = HERE / "pe_disasm_cfg.py"

EXPECTED_EXPORTS = {
    "clean_bitwise",
    "clean_mix",
    "mba_bitwise",
    "mba_mix",
    "cff_bitwise",
    "cff_mix",
}

HOST_HARNESS_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include "obf_bench.h"

static uint64_t xs64(uint64_t *state) {
    uint64_t x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    return x;
}

static uint32_t ref_bitwise(uint32_t a, uint32_t b, uint32_t flag) {
    if (flag == 0u) return a & b;
    if (flag == 1u) return a | b;
    return a ^ b;
}

static uint32_t ref_mix(uint64_t total, uint64_t free_b, uint64_t fs_id) {
    uint64_t used = (total >= free_b) ? (total - free_b) : 0ULL;
    uint32_t hi = (uint32_t)((total >> 20) ^ (fs_id & 0xFFFFFFFFULL));
    uint32_t lo = (uint32_t)((used >> 16) ^ (fs_id >> 32));
    uint64_t poly = ((uint64_t)hi * 2654435761ULL) + ((uint64_t)lo * 2246822519ULL);
    uint32_t modv = (uint32_t)(poly % 0xFFFFFFFBULL);
    uint32_t mixed = modv ^ (hi << 13) ^ (lo >> 7);
    mixed = ((mixed & 0x00FF00FFu) << 8) | ((mixed & 0xFF00FF00u) >> 8);
    return (mixed * 0x45D9F3Bu) ^ (mixed >> 16);
}

static void check_bw(uint32_t a, uint32_t b, uint32_t f, int *count) {
    uint32_t r0 = ref_bitwise(a, b, f);
    uint32_t rc = clean_bitwise(a, b, f);
    uint32_t rm = mba_bitwise(a, b, f);
    uint32_t rf = cff_bitwise(a, b, f);
    if (rc != r0 || rm != r0 || rf != r0) {
        fprintf(stderr, "BW FAIL a=0x%08x b=0x%08x f=%u ref=0x%08x clean=0x%08x mba=0x%08x cff=0x%08x\n",
                a, b, f, r0, rc, rm, rf);
        exit(2);
    }
    (*count)++;
}

static void check_mx(uint64_t t, uint64_t fr, uint64_t id, int *count) {
    uint32_t r0 = ref_mix(t, fr, id);
    uint32_t rc = clean_mix(t, fr, id);
    uint32_t rm = mba_mix(t, fr, id);
    uint32_t rf = cff_mix(t, fr, id);
    if (rc != r0 || rm != r0 || rf != r0) {
        fprintf(stderr, "MIX FAIL t=0x%016llx fr=0x%016llx id=0x%016llx ref=0x%08x clean=0x%08x mba=0x%08x cff=0x%08x\n",
                (unsigned long long)t, (unsigned long long)fr, (unsigned long long)id, r0, rc, rm, rf);
        exit(3);
    }
    (*count)++;
}

int main(void) {
    static const uint32_t bw_edges[] = {
        0u, 1u, 0x7FFFFFFFu, 0x80000000u, 0xAAAAAAAAu, 0x55555555u, 0xFFFFFFFFu
    };
    static const uint32_t flags[] = {0u, 1u, 2u, 3u, 0xFFFFFFFFu};
    static const uint64_t mx_edges[][3] = {
        {0ULL, 0ULL, 0ULL},
        {100ULL, 200ULL, 0x123456789ABCDEF0ULL},
        {511033999360ULL, 497145589760ULL, 0x12345678ULL},
        {0xFFFFFFFFFFFFFFFFULL, 0ULL, 0xFFFFFFFFFFFFFFFFULL},
        {0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL, 0ULL},
        {0x8000000000000000ULL, 0x7FFFFFFFFFFFFFFFULL, 0xA5A5A5A55A5A5A5AULL}
    };
    uint64_t st = 0xD1B54A32D192ED03ULL;
    int bw_cnt = 0, mx_cnt = 0;
    size_t i, j, k;

    for (i = 0; i < sizeof(bw_edges) / sizeof(bw_edges[0]); i++) {
        for (j = 0; j < sizeof(bw_edges) / sizeof(bw_edges[0]); j++) {
            for (k = 0; k < sizeof(flags) / sizeof(flags[0]); k++) {
                check_bw(bw_edges[i], bw_edges[j], flags[k], &bw_cnt);
            }
        }
    }
    for (i = 0; i < sizeof(mx_edges) / sizeof(mx_edges[0]); i++) {
        check_mx(mx_edges[i][0], mx_edges[i][1], mx_edges[i][2], &mx_cnt);
    }

    for (i = 0; i < 5000; i++) {
        uint64_t r1 = xs64(&st);
        uint64_t r2 = xs64(&st);
        uint64_t r3 = xs64(&st);
        uint32_t f = (i % 4 == 3) ? (uint32_t)(r3 & 0xFFu) : (uint32_t)(i % 3);
        check_bw((uint32_t)r1, (uint32_t)r2, f, &bw_cnt);
        check_mx(r1, r2, r3, &mx_cnt);
    }

    printf("OK bw=%d mx=%d\n", bw_cnt, mx_cnt);
    return 0;
}
"""


def parse_pe_info(path: Path) -> tuple[int, list[tuple[str, int, int, int, int]], set[str]]:
    b = path.read_bytes()
    pe = struct.unpack_from("<I", b, 0x3C)[0]
    nsec = struct.unpack_from("<H", b, pe + 6)[0]
    optsz = struct.unpack_from("<H", b, pe + 20)[0]
    opt = pe + 24
    magic = struct.unpack_from("<H", b, opt)[0]
    if magic != 0x20B:
        raise AssertionError(f"Expected PE32+, got 0x{magic:x}")
    image_base = struct.unpack_from("<Q", b, opt + 24)[0]
    exp_rva, _exp_sz = struct.unpack_from("<II", b, opt + 112)
    secs: list[tuple[str, int, int, int, int]] = []
    for i in range(nsec):
        s = opt + optsz + i * 40
        nm = b[s : s + 8].rstrip(b"\x00").decode("ascii")
        vsz, va, rsz, raw = struct.unpack_from("<IIII", b, s + 8)
        secs.append((nm, va, vsz, raw, rsz))

    def rva2off(rva: int) -> int:
        for _nm, va, vsz, raw, rsz in secs:
            if va <= rva < va + max(vsz, rsz):
                return raw + (rva - va)
        raise AssertionError(f"Unmapped RVA 0x{rva:x}")

    eoff = rva2off(exp_rva)
    _fl, _ts, _mj, _mn, _nrva, _base, _nfn, nname, _frva, nm_rva, _orva = struct.unpack_from(
        "<IIHHIIIIIII", b, eoff
    )
    exports: set[str] = set()
    for i in range(nname):
        nrva = struct.unpack_from("<I", b, rva2off(nm_rva) + i * 4)[0]
        noff = rva2off(nrva)
        exports.add(b[noff : b.index(b"\x00", noff)].decode("ascii"))
    return image_base, secs, exports


def run_cfg(func: str) -> dict:
    out = subprocess.check_output(
        [str(CFG_TOOL), "--dll", str(BENCH_DLL), "--func", func, "--json"],
        text=True,
    )
    return json.loads(out)


class TestObfBench(unittest.TestCase):
    def test_semantic_equivalence_5000_random_and_edges(self) -> None:
        with tempfile.TemporaryDirectory(prefix="obf_bench_test_") as td:
            driver_c = Path(td) / "driver.c"
            driver_bin = Path(td) / "driver"
            driver_c.write_text(HOST_HARNESS_C, encoding="utf-8")
            subprocess.check_call(
                [
                    "gcc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O1",
                    "-I", str(HERE),
                    "-o", str(driver_bin),
                    str(driver_c), str(BENCH_C),
                ]
            )
            res = subprocess.check_output([str(driver_bin)], text=True).strip()
            self.assertEqual(res, "OK bw=5245 mx=5006")

    def test_dll_pe_headers_and_exports(self) -> None:
        self.assertTrue(BENCH_DLL.is_file())
        image_base, _secs, exports = parse_pe_info(BENCH_DLL)
        self.assertEqual(image_base, 0x180000000)
        self.assertEqual(exports, EXPECTED_EXPORTS)

    def test_cfg_obfuscation_survives_o1(self) -> None:
        cb = run_cfg("clean_bitwise")["metrics"]
        mb = run_cfg("mba_bitwise")["metrics"]
        fb = run_cfg("cff_bitwise")["metrics"]
        cm = run_cfg("clean_mix")["metrics"]
        mm = run_cfg("mba_mix")["metrics"]
        fm = run_cfg("cff_mix")["metrics"]

        self.assertEqual(cb["loops"], 0)
        self.assertEqual(cm["blocks"], 1)
        self.assertEqual(cm["cyclomatic_complexity"], 1)

        self.assertGreater(mb["insns"], 5 * cb["insns"])
        self.assertGreater(fb["insns"], 20 * cb["insns"])
        self.assertGreater(fb["blocks"], cb["blocks"])
        self.assertGreaterEqual(fb["loops"], 1)
        self.assertGreaterEqual(fb["indirect_jmps"], 1)

        self.assertGreater(mm["insns"], 3 * cm["insns"])
        self.assertGreater(fm["insns"], 7 * cm["insns"])
        self.assertGreater(fm["blocks"], cm["blocks"])
        self.assertGreaterEqual(fm["loops"], 1)
        self.assertGreaterEqual(fm["indirect_jmps"], 1)

    def test_hoisted_cff_jump_tables_in_rdata(self) -> None:
        b = BENCH_DLL.read_bytes()
        imgbase, secs, _ex = parse_pe_info(BENCH_DLL)

        def va2off(va: int) -> int:
            rva = va - imgbase
            for _nm, sva, vsz, raw, rsz in secs:
                if sva <= rva < sva + max(vsz, rsz):
                    return raw + (rva - sva)
            raise AssertionError(f"Unmapped VA 0x{va:x}")

        for fn, expected_n in (("cff_bitwise", 7), ("cff_mix", 9)):
            dis = subprocess.check_output(
                ["x86_64-w64-mingw32-objdump", "-d", "--no-show-raw-insn", f"--disassemble={fn}", str(BENCH_DLL)],
                text=True,
            )
            m = re.search(r"lea\s+[^,]+,\s*%rbx\s+#\s*([0-9a-fA-F]+)", dis)
            self.assertIsNotNone(m, f"No hoisted table lea in {fn}")
            tva = int(m.group(1), 16)
            toff = va2off(tva)
            addrs = {
                int(am.group(1), 16)
                for line in dis.splitlines()
                if (am := re.match(r"^\s+([0-9a-fA-F]+):", line))
            }
            targets = [tva + struct.unpack_from("<i", b, toff + 4 * i)[0] for i in range(expected_n)]
            self.assertEqual(len(set(targets)), expected_n)
            for t in targets:
                self.assertIn(t, addrs, f"Target 0x{t:x} not inside {fn}")


if __name__ == "__main__":
    unittest.main()
