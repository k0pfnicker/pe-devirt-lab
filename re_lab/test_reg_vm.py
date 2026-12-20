#!/usr/bin/env python3
"""Strict stdlib unittest suite for re_lab/toy_reg_vm.dll vs. toy_stack_vm.dll.

Verifies:
  1. PE32+ headers, valid CheckSum, ImageBase 0x180000000, and 6/6 named exports
  2. Host C compilation (in TemporaryDirectory) testing 1.000 random inputs for
     reg_vm_pure_mix and 1.000 random inputs for reg_vm_bitwise_func bit-exact
     against toy_stack_vm semantics, plus exact error-code handling
  3. Bytecode size & virtual step count comparison: T'_reg < T'_stack on all 4 runs
  4. Native CFG comparison via pe_disasm_cfg.py: reg_vm_exec < vm_exec
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

RE_LAB = Path(__file__).resolve().parent
REPO_ROOT = RE_LAB.parent
REG_DLL = RE_LAB / "toy_reg_vm.dll"
REG_C = RE_LAB / "toy_reg_vm.c"
STACK_DLL = RE_LAB / "toy_stack_vm.dll"
CFG_SCRIPT = RE_LAB / "pe_disasm_cfg.py"

for _p in (str(RE_LAB), str(REPO_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import analyze_artifact  # noqa: E402

HOST_DRIVER = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include "toy_reg_vm.h"

static uint32_t ref_rotl32(uint32_t x, uint32_t r) {
    r &= 31U;
    return r ? ((x << r) | (x >> (32U - r))) : x;
}
static uint32_t ref_pure_mix(uint32_t x) {
    return ref_rotl32(x ^ 0xA3C59AC3U, 7U) + 0x9E3779B9U;
}
static uint32_t ref_bitwise(uint32_t a, uint32_t b, uint32_t f) {
    if (f == 0U) return a & b;
    if (f == 1U) return a | b;
    return a ^ b;
}
static uint64_t rng_state = 0x20261220ULL;
static uint32_t next_u32(void) {
    uint64_t x = rng_state;
    x ^= x >> 12; x ^= x << 25; x ^= x >> 27;
    rng_state = x;
    return (uint32_t)((x * 0x2545F4914F6CDD1DULL) >> 32);
}

int main(void) {
    size_t pm_words = 0, bw_words = 0;
    const uint32_t *pm_code = reg_vm_get_pure_mix_code(&pm_words);
    const uint32_t *bw_code = reg_vm_get_bitwise_code(&bw_words);

    uint32_t out = 0, vops_pm = 0, vops_f0 = 0, vops_f1 = 0, vops_f2 = 0;
    uint32_t init1[1] = {0x12345678U};
    if (reg_vm_exec(pm_code, pm_words, init1, 1, NULL, NULL, &out, &vops_pm) != REG_VM_OK || out != 0x971DD791U) return 2;

    uint32_t init_f0[3] = {0xF0F0AA55U, 0x0FF055AAU, 0U};
    uint32_t init_f1[3] = {0xF0F0AA55U, 0x0FF055AAU, 1U};
    uint32_t init_f2[3] = {0xF0F0AA55U, 0x0FF055AAU, 2U};
    if (reg_vm_exec(bw_code, bw_words, init_f0, 3, NULL, NULL, &out, &vops_f0) != REG_VM_OK || out != 0x00F00000U) return 3;
    if (reg_vm_exec(bw_code, bw_words, init_f1, 3, NULL, NULL, &out, &vops_f1) != REG_VM_OK || out != 0xFFF0FFFFU) return 4;
    if (reg_vm_exec(bw_code, bw_words, init_f2, 3, NULL, NULL, &out, &vops_f2) != REG_VM_OK || out != 0xFF00FFFFU) return 5;

    /* 1000 random pure_mix tests */
    uint32_t edges[5] = {0U, 1U, 0x12345678U, 0xA3C59AC3U, 0xFFFFFFFFU};
    for (int i = 0; i < 5; ++i) {
        if (reg_vm_pure_mix(edges[i]) != ref_pure_mix(edges[i])) return 10;
    }
    for (int i = 0; i < 1000; ++i) {
        uint32_t x = next_u32();
        if (reg_vm_pure_mix(x) != ref_pure_mix(x)) return 11;
    }

    /* 1000 random bitwise_func tests */
    uint32_t flags[6] = {0U, 1U, 2U, 3U, 42U, 0xFFFFFFFFU};
    for (int i = 0; i < 1000; ++i) {
        uint32_t a = next_u32();
        uint32_t b = next_u32();
        uint32_t f = flags[next_u32() % 6U];
        if (reg_vm_bitwise_func(a, b, f) != ref_bitwise(a, b, f)) return 12;
    }

    /* Error path checks */
    uint32_t bad_op = 0x000000FFU;
    uint32_t bad_reg = 0x00000902U; /* MOV r9, r0 */
    uint32_t trunc_imm = 0x00000001U; /* LOAD_IMM without imm word */
    if (reg_vm_exec(NULL, 1, NULL, 0, NULL, NULL, &out, NULL) != REG_VM_ERR_NULL) return 20;
    if (reg_vm_exec(&bad_op, 1, NULL, 0, NULL, NULL, &out, NULL) != REG_VM_ERR_BAD_OPCODE) return 21;
    if (reg_vm_exec(&bad_reg, 1, NULL, 0, NULL, NULL, &out, NULL) != REG_VM_ERR_BAD_REG) return 22;
    if (reg_vm_exec(&trunc_imm, 1, NULL, 0, NULL, NULL, &out, NULL) != REG_VM_ERR_OOB_PC) return 23;

    printf("{\"pm_bytes\":%zu,\"pm_words\":%zu,\"bw_bytes\":%zu,\"bw_words\":%zu,\"vops_pm\":%u,\"vops_f0\":%u,\"vops_f1\":%u,\"vops_f2\":%u}\n",
           pm_words * 4U, pm_words, bw_words * 4U, bw_words, vops_pm, vops_f0, vops_f1, vops_f2);
    return 0;
}
"""


class TestRegisterVmVsStackVm(unittest.TestCase):
    def test_pe_headers_and_exports(self) -> None:
        art = analyze_artifact.analyze_file(REG_DLL)
        self.assertEqual(art["format"], "PE32+")
        self.assertEqual(art["image_base"], "0x180000000")
        self.assertTrue(art["checksum_valid"])
        exp_names = {
            "reg_vm_exec",
            "reg_vm_pure_mix",
            "reg_vm_bitwise_func",
            "reg_vm_opcode_name",
            "reg_vm_get_pure_mix_code",
            "reg_vm_get_bitwise_code",
        }
        self.assertEqual(set(art["exports"].keys()), exp_names)

    def test_c_parity_1000_random_and_t_reg_less_than_stack(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            drv_c = td_p / "drv.c"
            drv_bin = td_p / "drv"
            drv_c.write_text(HOST_DRIVER, encoding="utf-8")
            cp = subprocess.run(
                [
                    "gcc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O1",
                    f"-I{RE_LAB}", str(REG_C), str(drv_c), "-o", str(drv_bin),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(cp.returncode, 0, cp.stderr)
            run = subprocess.run([str(drv_bin)], capture_output=True, text=True, check=False)
            self.assertEqual(run.returncode, 0, f"rc={run.returncode} stdout={run.stdout} stderr={run.stderr}")
            m = json.loads(run.stdout)

            # Strictly fewer virtual ops & smaller bytecode than toy_stack_vm
            self.assertLess(m["pm_bytes"], 126)
            self.assertLess(m["bw_bytes"], 175)
            self.assertLess(m["vops_pm"], 53)
            self.assertLess(m["vops_f0"], 40)
            self.assertLess(m["vops_f1"], 45)
            self.assertLess(m["vops_f2"], 46)

    def test_cfg_comparison_reg_smaller_than_stack(self) -> None:
        def get_cfg(dll: Path, fn: str) -> dict:
            cp = subprocess.run(
                [sys.executable, "-B", str(CFG_SCRIPT), "--dll", str(dll), "--func", fn, "--json"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(cp.returncode, 0, cp.stderr)
            return json.loads(cp.stdout)

        r = get_cfg(REG_DLL, "reg_vm_exec")["metrics"]
        s = get_cfg(STACK_DLL, "vm_exec")["metrics"]
        self.assertLess(r["insns"], s["insns"])
        self.assertLess(r["blocks"], s["blocks"])
        self.assertLess(r["edges"], s["edges"])
        self.assertLess(r["cyclomatic_complexity"], s["cyclomatic_complexity"])


if __name__ == "__main__":
    unittest.main()
