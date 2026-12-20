#!/usr/bin/env python3
"""Unit-Tests fuer re_lab/nested_vm_x64_devirt.py und re_lab/out/toy_nested_vm_x64_*.{ll,c}."""

from __future__ import annotations

import ast
import json
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import unittest

LAB_DIR = Path(__file__).resolve().parent
OUT_DIR = LAB_DIR / "out"
PROOFS_DIR = OUT_DIR / "proofs"
SCRIPT = LAB_DIR / "nested_vm_x64_devirt.py"

if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

import emu_nested_vm as env  # noqa: E402
import equiv_checker_smt2 as eq  # noqa: E402
import nested_vm_x64_devirt as nvd  # noqa: E402
from win_pe_emu_harness import load_pe64_image  # noqa: E402


HARNESS_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <string.h>

extern uint32_t toy_nested_vm_x64_pure_mix(uint64_t arg0);
extern uint32_t toy_nested_vm_x64_bitwise_merged(uint64_t arg0, uint64_t arg1, uint64_t arg2);

int main(void) {
    char op[16];
    unsigned long long a = 0, b = 0, c = 0;
    while (scanf("%15s", op) == 1) {
        if (strcmp(op, "m") == 0) {
            if (scanf("%llx", &a) != 1) return 2;
            printf("%x\n", toy_nested_vm_x64_pure_mix((uint64_t)a));
        } else if (strcmp(op, "b") == 0) {
            if (scanf("%llx %llx %llx", &a, &b, &c) != 3) return 2;
            printf("%x\n", toy_nested_vm_x64_bitwise_merged((uint64_t)a, (uint64_t)b, (uint64_t)c));
        } else {
            return 3;
        }
    }
    return 0;
}
"""


class TestNestedVmDevirt(unittest.TestCase):
    def test_01_strict_blackbox_ast_check(self) -> None:
        tree = ast.parse(SCRIPT.read_text(encoding="utf-8"), filename=str(SCRIPT))
        forbidden_tokens = (
            "toy_nested_vm_demo.c",
            "OUTER_START_RVA",
            "OUTER_END_RVA",
            "INNER_START_RVA",
            "INNER_END_RVA",
            "OUTER_DISPATCH_RVA",
            "INNER_DISPATCH_RVA",
            "ref_nested_",
            "SINGLE_LAYER_REF",
            "DEFAULT_CASES",
            "0xa3c59ac3",
            "0x9e3779b9",
        )
        forbidden_ints = {0x1450, 0x1661, 0x1594, 0x17E4, 0x18A3, 0x1902, 0xA3C59AC3, 0x9E3779B9}
        for node in ast.walk(tree):
            # Docstrings ignorieren (nur Code-Literale / Bezeichner pruefen)
            if isinstance(node, ast.Name):
                for tok in forbidden_tokens:
                    self.assertNotIn(tok, node.id)
            elif isinstance(node, ast.Attribute):
                for tok in forbidden_tokens:
                    self.assertNotIn(tok, node.attr)
            elif isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
                self.assertNotIn(node.value & 0xFFFFFFFF, forbidden_ints, f"Hardcodierter RVA/Magic: {hex(node.value)}")

    def test_02_two_layer_discovery_and_cross_vm_equiv(self) -> None:
        rep = nvd.run_nested_devirt_suite(emit_ir=False, emit_c=False, emit_smt2=False)
        s = rep["summary"]
        self.assertTrue(s["all_matches"])
        self.assertTrue(s["all_two_layers_detected"])
        self.assertTrue(s["all_cross_vm_ast_equiv"])
        self.assertTrue(s["all_smt2_valid"])
        self.assertEqual(s["total_x64_steps"], 2662)
        self.assertEqual(s["total_ir_insts"], 20)
        self.assertEqual(s["total_c_body_lines"], 9)

        pm = rep["pure_mix"]
        self.assertEqual(pm["x64_steps"], 610)
        self.assertEqual(pm["ir_insts"], 5)
        self.assertTrue(pm["eq_stack_1l_ast"])
        self.assertTrue(pm["eq_reg_1l_ast"])
        by_d = {l["call_depth"]: l for l in pm["layers"]["layers"]}
        self.assertEqual((by_d[0]["x64_steps"], by_d[1]["x64_steps"], by_d[2]["x64_steps"]), (18, 275, 317))
        self.assertIn("0x2000017eb", by_d[1]["dispatch_sites"])
        self.assertIn("0x20000159b", by_d[2]["dispatch_sites"])

        bw = rep["bitwise_merged"]
        self.assertEqual(bw["x64_steps_total"], 2052)
        self.assertEqual(bw["ir_insts"], 15)
        self.assertEqual(bw["ir_blocks"], 6)
        self.assertTrue(bw["eq_stack_1l_ast"])
        self.assertTrue(bw["eq_reg_1l_ast"])
        expected_depths = {0: (19, 268, 354), 1: (19, 348, 364), 2: (19, 348, 313)}
        for lr in bw["layers_per_flag"]:
            bd = {l["call_depth"]: l["x64_steps"] for l in lr["layers"]}
            self.assertEqual((bd[0], bd[1], bd[2]), expected_depths[lr["flag"]])

        # Persistierte Artefakte vorhanden & valide
        for p in (
            OUT_DIR / "toy_nested_vm_x64_pure_mix.ll",
            OUT_DIR / "toy_nested_vm_x64_pure_mix.c",
            OUT_DIR / "toy_nested_vm_x64_bitwise_merged.ll",
            OUT_DIR / "toy_nested_vm_x64_bitwise_merged.c",
            PROOFS_DIR / "nested_vm_pure_mix_equiv.smt2",
            PROOFS_DIR / "nested_vm_bitwise_merged_equiv.smt2",
        ):
            self.assertTrue(p.is_file(), f"Fehlt: {p}")

        for smt_p in (
            PROOFS_DIR / "nested_vm_pure_mix_equiv.smt2",
            PROOFS_DIR / "nested_vm_bitwise_merged_equiv.smt2",
        ):
            text = smt_p.read_text(encoding="utf-8")
            self.assertEqual(text.count("("), text.count(")"))
            chk = eq.validate_smt2(text)
            self.assertTrue(chk["valid"])
            self.assertEqual(chk["logic"], "QF_BV")
            self.assertIn("(check-sat)", text)

    def test_03_c11_compile_and_parity_vs_live_dll(self) -> None:
        pm_c = OUT_DIR / "toy_nested_vm_x64_pure_mix.c"
        bw_c = OUT_DIR / "toy_nested_vm_x64_bitwise_merged.c"

        rng = random.Random(20261224)
        mix_inputs = [0, 1, 0xFFFFFFFF, 0x80000000, 0x12345678] + [rng.getrandbits(32) for _ in range(1500)]
        bw_inputs = [
            (0xF0F0AA55, 0x0FF055AA, 0),
            (0xF0F0AA55, 0x0FF055AA, 1),
            (0xF0F0AA55, 0x0FF055AA, 2),
            (0xF0F0AA55, 0x0FF055AA, 7),
            (0, 0xFFFFFFFF, 0),
            (0x80000000, 0x7FFFFFFF, 1),
        ] + [(rng.getrandbits(32), rng.getrandbits(32), rng.choice([0, 1, 2, 3, 99, 0xFFFFFFFF])) for _ in range(1500)]

        # Kompilieren mit -Wall -Wextra -Werror -Wpedantic und gegen Oracle + echte DLL testen
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            harness_c = td_path / "harness.c"
            harness_bin = td_path / "harness"
            harness_c.write_text(HARNESS_C, encoding="utf-8")
            for src in (pm_c, bw_c):
                obj = td_path / (src.stem + ".o")
                subprocess.run(
                    ["gcc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wpedantic", "-c", str(src), "-o", str(obj)],
                    check=True,
                )
            subprocess.run(
                ["gcc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wpedantic", str(harness_c), str(pm_c), str(bw_c), "-o", str(harness_bin)],
                check=True,
            )

            stdin_lines: list[str] = []
            expected_outs: list[int] = []
            for x in mix_inputs:
                stdin_lines.append(f"m {x:x}")
                expected_outs.append(env.ref_nested_mix(x))
            for a, b, f in bw_inputs:
                stdin_lines.append(f"b {a:x} {b:x} {f:x}")
                expected_outs.append(env.ref_nested_bitwise(a, b, f))

            proc = subprocess.run(
                [str(harness_bin)],
                input="\n".join(stdin_lines) + "\n",
                capture_output=True,
                text=True,
                check=True,
            )
            got_outs = [int(line.strip(), 16) for line in proc.stdout.splitlines() if line.strip()]
            self.assertEqual(got_outs, expected_outs)

            # Zusaetzlich 60 Stichproben direkt gegen die ECHTE live emulierte toy_nested_vm_demo.dll
            pe = load_pe64_image(LAB_DIR / "toy_nested_vm_demo.dll", target_base=0x200000000)
            emu = env.NestedVmX64Emulator(pe)
            live_lines: list[str] = []
            live_exp: list[int] = []
            for x in mix_inputs[:25]:
                r = emu.run_case("nested_vm_mix", [x])
                self.assertTrue(r["callee_saved_ok"])
                live_lines.append(f"m {x:x}")
                live_exp.append(r["result_u32"])
            for a, b, f in bw_inputs[:35]:
                r = emu.run_case("nested_vm_bitwise", [a, b, f])
                self.assertTrue(r["callee_saved_ok"])
                live_lines.append(f"b {a:x} {b:x} {f:x}")
                live_exp.append(r["result_u32"])

            proc_live = subprocess.run(
                [str(harness_bin)],
                input="\n".join(live_lines) + "\n",
                capture_output=True,
                text=True,
                check=True,
            )
            got_live = [int(line.strip(), 16) for line in proc_live.stdout.splitlines() if line.strip()]
            self.assertEqual(got_live, live_exp)

    def test_04_cli_json(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        data = json.loads(proc.stdout)
        self.assertEqual(data["schema"], "re_lab.nested_vm_x64_devirt.v1")
        self.assertTrue(data["black_box"])
        self.assertTrue(data["summary"]["all_matches"])
        self.assertTrue(data["summary"]["all_two_layers_detected"])
        self.assertTrue(data["summary"]["all_cross_vm_ast_equiv"])
        self.assertTrue(data["summary"]["all_smt2_valid"])
        self.assertEqual(data["magic_div_findings"], 0)


if __name__ == "__main__":
    unittest.main()
