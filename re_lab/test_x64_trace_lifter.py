#!/usr/bin/env python3
"""Unit-Tests fuer re_lab/x64_trace_to_ir.py und out/win_fn*_from_trace.ll.

Nutzt den strengen typisierten SSA-Validator und IR-Interpreter aus
test_x64_lifter.py (lesender Import) und vergleicht die aus den dynamischen
r:/i:-Traces gelifteten .ll-Dateien bit-exakt gegen die statischen CFG-IRs
(out/fn04_mix_disk_params.ll, out/fn02_hash_hwid_param.ll) und sys_ops.c.
"""

from __future__ import annotations

import json
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import unittest

LAB_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(LAB_DIR))

import test_x64_lifter as txl  # noqa: E402
import x64_trace_to_ir as xt  # noqa: E402


MASK64 = (1 << 64) - 1


class X64TraceToIrTests(unittest.TestCase):
    def test_01_fn04_trace_ssa_and_2000_tuples(self) -> None:
        trace_ll_text = (LAB_DIR / "out" / "win_fn04_from_trace.ll").read_text(encoding="utf-8")
        static_ll_text = (LAB_DIR / "out" / "fn04_mix_disk_params.ll").read_text(encoding="utf-8")

        trace_fn = txl.parse_llvm_ir(trace_ll_text)
        static_fn = txl.parse_llvm_ir(static_ll_text)
        txl.validate_typed_ssa(trace_fn)
        txl.validate_typed_ssa(static_fn)

        self.assertEqual(trace_fn.name, "win_fn04_from_trace")
        self.assertEqual(trace_fn.ret_ty, "i32")
        self.assertEqual(trace_fn.params, [("i64", "%arg0"), ("i64", "%arg1"), ("i64", "%arg2")])
        self.assertIn("arg0 >= arg1", trace_ll_text)
        self.assertNotIn("select i1", trace_ll_text)

        # Randwerte auf demselben Pfad total >= free
        cases = [
            (0, 0, 0),
            (1, 0, 0),
            (1, 1, MASK64),
            (511033999360, 497145589760, 0x12345678),
            (MASK64, 0, MASK64),
            (MASK64, MASK64, 0),
            (MASK64, 1, 0x0123456789ABCDEF),
            (0x8000000000000000, 0x7FFFFFFFFFFFFFFF, 0xFFFFFFFF00000000),
        ]
        rng = random.Random(20261220)
        for _ in range(2000):
            a = rng.getrandbits(64)
            b = rng.getrandbits(64)
            total, free = (a, b) if a >= b else (b, a)
            cases.append((total, free, rng.getrandbits(64)))

        for total, free, fs_id in cases:
            got_trace = txl.exec_llvm_ir(trace_fn, (total, free, fs_id))
            got_static = txl.exec_llvm_ir(static_fn, (total, free, fs_id))
            ref = txl.ref_fn04(total, free, fs_id)
            self.assertEqual(got_trace, ref)
            self.assertEqual(got_trace, got_static)

        self.assertEqual(txl.exec_llvm_ir(trace_fn, (511033999360, 497145589760, 0x12345678)), 0xB45B88F5)

        # Kontroll-Nachweis fuer Einpfad-Spezialisierung: bei total < free weicht der Trace-Pfad erwartungsgemaess ab
        self.assertNotEqual(
            txl.exec_llvm_ir(trace_fn, (100, 200, 0x12345678)),
            txl.exec_llvm_ir(static_fn, (100, 200, 0x12345678)),
        )

    def test_02_fn02_trace_ssa_and_500_random_14b_buffers(self) -> None:
        trace_ll_text = (LAB_DIR / "out" / "win_fn02_from_trace.ll").read_text(encoding="utf-8")
        static_ll_text = (LAB_DIR / "out" / "fn02_hash_hwid_param.ll").read_text(encoding="utf-8")

        trace_fn = txl.parse_llvm_ir(trace_ll_text)
        static_fn = txl.parse_llvm_ir(static_ll_text)
        txl.validate_typed_ssa(trace_fn)
        txl.validate_typed_ssa(static_fn)

        self.assertEqual(trace_fn.name, "win_fn02_from_trace")
        self.assertEqual(trace_fn.ret_ty, "i64")
        self.assertEqual(trace_fn.params, [("ptr", "%arg0")])
        self.assertIn("arg1 == 14", trace_ll_text)
        self.assertIn("declare i64 @llvm.fshl.i64(i64, i64, i64)", trace_ll_text)
        self.assertEqual(trace_ll_text.count("load i8, ptr"), 14)

        buffers = [
            b"TEST-HWID-1234",
            b"\x00" * 14,
            b"\xff" * 14,
            bytes(range(14)),
            bytes(range(242, 256)),
        ]
        rng = random.Random(140014)
        for _ in range(500):
            buffers.append(rng.randbytes(14))

        for buf in buffers:
            got_trace = txl.exec_llvm_ir(trace_fn, (1,), mem_buf=buf)
            got_static = txl.exec_llvm_ir(static_fn, (1, 14), mem_buf=buf)
            ref = txl.ref_fn02(buf, 14)
            self.assertEqual(got_trace, ref)
            self.assertEqual(got_trace, got_static)

        self.assertEqual(
            txl.exec_llvm_ir(trace_fn, (1,), mem_buf=b"TEST-HWID-1234"),
            0x45E11F44ABA47AE8,
        )

    def test_03_rotate_mode_shifts_and_cli_json(self) -> None:
        parsed = xt.parse_x64_trace(LAB_DIR / "traces" / "win_fn02_x64.trace")
        res = xt.lift_x64_trace(parsed, func_name="fn02_trace_shifts")
        ll_shifts = xt.emit_llvm_ir(res, rotate_mode="shifts")
        self.assertNotIn("@llvm.fshl.i64", ll_shifts)
        self.assertIn("shl i64", ll_shifts)
        self.assertIn("lshr i64", ll_shifts)
        fn = txl.parse_llvm_ir(ll_shifts)
        txl.validate_typed_ssa(fn)

        rng = random.Random(9090)
        for _ in range(100):
            buf = rng.randbytes(14)
            self.assertEqual(txl.exec_llvm_ir(fn, (1,), mem_buf=buf), txl.ref_fn02(buf, 14))

        with tempfile.TemporaryDirectory(prefix="test_x64_trace_") as td:
            out_ll = Path(td) / "fn04_t.ll"
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(LAB_DIR / "x64_trace_to_ir.py"),
                    "--trace",
                    str(LAB_DIR / "traces" / "win_fn04_x64.trace"),
                    "--out",
                    str(out_ll),
                    "--func",
                    "custom_fn04",
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            info = json.loads(proc.stdout)
            self.assertEqual(info[0]["function"], "custom_fn04")
            self.assertTrue(info[0]["match"])
            txl.validate_typed_ssa(txl.parse_llvm_ir(out_ll.read_text(encoding="utf-8")))


if __name__ == "__main__":
    unittest.main()
