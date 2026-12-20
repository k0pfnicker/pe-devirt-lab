#!/usr/bin/env python3
"""Unit-Tests fuer re_lab/pe_struct_and_proto_recovery.py (Python-3-Stdlib)."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
TOOL = HERE / "pe_struct_and_proto_recovery.py"


def _load_mod(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


rec = _load_mod("pe_struct_and_proto_recovery", TOOL)


class TestStructAndProtoRecovery(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.sdk = rec.analyze_dll_protos(str(ROOT / "vmp_c_demo_sdk.dll"))
        cls.sdk_by = {f["name"]: f for f in cls.sdk["functions"]}
        cls.obf = rec.analyze_dll_protos(str(HERE / "obf_bench.dll"))
        cls.obf_by = {f["name"]: f for f in cls.obf["functions"]}
        cls.packed = rec.analyze_dll_protos(str(HERE / "toy_packed_demo.dll"))
        cls.packed_by = {f["name"]: f for f in cls.packed["functions"]}
        cls.apih = rec.analyze_dll_protos(str(HERE / "api_hash_demo.dll"))
        cls.apih_by = {f["name"]: f for f in cls.apih["functions"]}

    def test_no_header_hardcoding(self) -> None:
        src = TOOL.read_text(encoding="utf-8")
        self.assertNotIn("sys_ops.h", src)
        self.assertNotIn("DiskMetrics", src)
        self.assertNotIn("SessionState", src)

    def test_vmp_sdk_signatures_and_structs(self) -> None:
        # fn02: (const uint8_t *, uint64_t) -> uint64_t
        f02 = self.sdk_by["fn02_hash_hwid_param"]
        self.assertEqual(f02["return_type"], "uint64_t")
        self.assertEqual(f02["param_count"], 2)
        self.assertEqual(f02["params"][0]["c_type"], "const uint8_t *")
        self.assertEqual(f02["params"][1]["c_type"], "uint64_t")

        # fn03: DiskMetrics 5 x 8 B (0x00..0x20) = 40 B
        f03 = self.sdk_by["fn03_fetch_disk_into_struct"]
        self.assertEqual(f03["param_count"], 1)
        self.assertFalse(f03["ret_written_all_paths"])
        p0 = f03["params"][0]
        self.assertTrue(p0["is_struct"])
        self.assertEqual(p0["min_struct_size"], 40)
        self.assertEqual([(f["offset"], f["width"]) for f in p0["fields"]], [(0, 8), (8, 8), (16, 8), (24, 8), (32, 8)])

        # fn04: 3 int64 params -> uint32_t
        f04 = self.sdk_by["fn04_mix_disk_params"]
        self.assertEqual(f04["return_type"], "uint32_t")
        self.assertEqual(f04["param_count"], 3)

        # fn05: (uint8_t *, uint64_t, uint64_t)
        f05 = self.sdk_by["fn05_derive_hwid_key_inplace"]
        self.assertEqual(f05["param_count"], 3)
        self.assertEqual(f05["params"][0]["c_type"], "uint8_t *")

        # fn06: double (void)
        f06 = self.sdk_by["fn06_fetch_system_score"]
        self.assertEqual(f06["return_type"], "double")
        self.assertEqual(f06["param_count"], 0)

        # fn07: 4 params, arg2 4B W, arg3 8B W, uint32_t ret
        f07 = self.sdk_by["fn07_fold_hwid_and_disk"]
        self.assertEqual(f07["return_type"], "uint32_t")
        self.assertEqual(f07["param_count"], 4)
        self.assertEqual(f07["params"][0]["c_type"], "const uint8_t *")
        self.assertEqual(f07["params"][1]["c_type"], "uint64_t")
        self.assertEqual(f07["params"][2]["c_type"], "uint32_t *")
        self.assertEqual(f07["params"][2]["fields"][0]["mode"], "W")
        self.assertEqual(f07["params"][3]["c_type"], "uint64_t *")
        self.assertEqual(f07["params"][3]["fields"][0]["mode"], "W")

        # fn08: (uint8_t *, uint64_t)
        f08 = self.sdk_by["fn08_fetch_and_scramble_hostinfo"]
        self.assertEqual(f08["param_count"], 2)
        self.assertEqual(f08["params"][0]["c_type"], "uint8_t *")

        # fn09: (uint32_t) -> uint64_t
        f09 = self.sdk_by["fn09_fetch_cpu_ram_fingerprint"]
        self.assertEqual(f09["return_type"], "uint64_t")
        self.assertEqual([p["c_type"] for p in f09["params"]], ["uint32_t"])

        # fn10: SessionState 88 B (0x58) + extra_rounds (uint32_t) -> uint32_t
        f10 = self.sdk_by["fn10_update_session_state"]
        self.assertEqual(f10["return_type"], "uint32_t")
        self.assertEqual(f10["param_count"], 2)
        self.assertEqual(f10["params"][1]["c_type"], "uint32_t")
        s10 = f10["params"][0]
        self.assertTrue(s10["is_struct"])
        self.assertEqual(s10["min_struct_size"], 88)
        self.assertEqual(
            [(f["offset"], f["width"], f["mode"]) for f in s10["fields"]],
            [
                (0x00, 8, "R"),
                (0x08, 8, "R"),
                (0x28, 8, "R"),
                (0x30, 4, "R"),
                (0x34, 4, "R"),
                (0x38, 8, "R"),
                (0x40, 8, "R"),
                (0x48, 8, "W"),
                (0x50, 4, "W"),
                (0x54, 4, "RW"),
            ],
        )

    def test_other_three_dlls(self) -> None:
        # CFF-/MBA-/Clean-Varianten stimmen nach Hoisted-JT-Recovery exakt ueberein
        bw_sigs = {
            (self.obf_by[n]["return_type"], tuple(p["c_type"] for p in self.obf_by[n]["params"]))
            for n in ("clean_bitwise", "mba_bitwise", "cff_bitwise")
        }
        self.assertEqual(bw_sigs, {("uint32_t", ("uint32_t", "uint32_t", "uint32_t"))})

        mx_sigs = {
            (self.obf_by[n]["return_type"], tuple(p["c_type"] for p in self.obf_by[n]["params"]))
            for n in ("clean_mix", "mba_mix", "cff_mix")
        }
        self.assertEqual(mx_sigs, {("uint32_t", ("uint64_t", "uint64_t", "uint64_t"))})

        self.assertEqual(self.packed_by["toy_get_payload_ptr"]["return_type"], "uint64_t")
        self.assertEqual(self.packed_by["toy_get_payload_size"]["return_type"], "uint32_t")
        self.assertEqual(self.packed_by["toy_verify_checksum"]["param_count"], 2)
        self.assertEqual(self.packed_by["toy_unpack_stub"]["param_count"], 3)

        self.assertEqual(self.apih_by["demo_hash_fnv1a"]["params"][0]["c_type"], "const uint8_t *")
        self.assertEqual(self.apih_by["demo_hash_ror13"]["params"][0]["c_type"], "const uint8_t *")
        self.assertEqual(self.apih_by["demo_check_known_hashes"]["params"][0]["c_type"], "uint32_t")

    def test_emit_header_c11_syntax_and_sizeof(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            for dll in (
                ROOT / "vmp_c_demo_sdk.dll",
                HERE / "toy_packed_demo.dll",
                HERE / "obf_bench.dll",
                HERE / "api_hash_demo.dll",
            ):
                hdr = subprocess.check_output(
                    [sys.executable, "-B", str(TOOL), "--dll", str(dll), "--emit-header"],
                    text=True,
                )
                hp = tdp / f"{dll.stem}.h"
                hp.write_text(hdr, encoding="utf-8")
                chk = tdp / f"check_{dll.stem}.c"
                extra = ""
                if dll.name == "vmp_c_demo_sdk.dll":
                    extra = (
                        '_Static_assert(sizeof(recovered_fn03_fetch_disk_into_struct_arg0_t) == 40, "DiskMetrics");\n'
                        '_Static_assert(sizeof(recovered_fn10_update_session_state_arg0_t) == 88, "SessionState");\n'
                        '_Static_assert(offsetof(recovered_fn10_update_session_state_arg0_t, field_0x48) == 0x48, "token");\n'
                        '_Static_assert(offsetof(recovered_fn10_update_session_state_arg0_t, field_0x54) == 0x54, "flags");\n'
                    )
                chk.write_text(f'#include "{hp.name}"\n{extra}', encoding="utf-8")
                res = subprocess.run(
                    ["gcc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-fsyntax-only", str(chk)],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(res.returncode, 0, f"{dll.name}: {res.stderr}")

    def test_cli_json_and_func_filter(self) -> None:
        out = subprocess.check_output(
            [sys.executable, "-B", str(TOOL), "--dll", str(ROOT / "vmp_c_demo_sdk.dll"), "--func", "fn03_fetch_disk_into_struct", "--json"],
            text=True,
        )
        data = json.loads(out)
        self.assertEqual(data["function_count"], 1)
        self.assertEqual(data["functions"][0]["name"], "fn03_fetch_disk_into_struct")
        self.assertEqual(data["functions"][0]["params"][0]["min_struct_size"], 40)


if __name__ == "__main__":
    unittest.main()
