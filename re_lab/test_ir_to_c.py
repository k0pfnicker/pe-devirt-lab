#!/usr/bin/env python3
"""Unit-Tests fuer re_lab/ir_to_c_decompiler.py und alle 10 dekompilierten re_lab/out/*.c.

Prueft rein mit der Python-3-Standardbibliothek + vorhandenem System-gcc:
  1. Alle 10 re_lab/out/*.c (inline & non-inline) kompilieren warnungs-/fehlerfrei
     mit `gcc -std=c11 -Wall -Wextra -Werror -Wpedantic -c` in TemporaryDirectory.
  2. Strukturelle C11-Eigenschaften (if/else if/else, while-Loop, rotl32/rotl64,
     u128_t, kompaktes --inline-Ergebnis, byte-exakte Reproduzierbarkeit).
  3. Bit-exakte Laufzeitparitaet aller 10 rekompilierten C11-Funktionen (via
     temporaerem Host-Testbinary in TemporaryDirectory — keine echten DLLs/SOs!)
     gegen die Original-Referenzformeln auf Randwerten + je 1.000 Zufallseingaben.
  4. CLI-Modi (--in, --inline, --json, --all --out-dir).
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import unittest

LAB_DIR = Path(__file__).resolve().parent
OUT_DIR = LAB_DIR / "out"
DECOMPILER = LAB_DIR / "ir_to_c_decompiler.py"

if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

import ir_to_c_decompiler as dec  # noqa: E402
from test_cff_merge import clean_bitwise  # noqa: E402
from test_x64_lifter import ref_fn02, ref_fn04  # noqa: E402

MASK32 = (1 << 32) - 1
MASK64 = (1 << 64) - 1

EXPECTED_STEMS = (
    "bitwise_func",
    "fn02_hash_hwid_param",
    "fn04_mix_disk_params",
    "obf_cff_bitwise_f0",
    "obf_cff_bitwise_merged",
    "obf_cff_mix",
    "obf_mba_bitwise_f0",
    "pure_mix",
    "win_fn02_from_trace",
    "win_fn04_from_trace",
)


def ref_pure_mix(x: int) -> int:
    v = (x ^ 0xA3C59AC3) & MASK32
    r = ((v << 7) | (v >> 25)) & MASK32
    return (r + 0x9E3779B9) & MASK32


HARNESS_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <string.h>

extern uint32_t vm_pure_mix(uint32_t a);
extern uint32_t vm_bitwise_func(uint32_t a, uint32_t b, uint32_t f);
extern uint32_t fn04_mix_disk_params(uint64_t a, uint64_t b, uint64_t c);
extern uint64_t fn02_hash_hwid_param(const uint8_t *p, uint64_t n);
extern uint32_t win_fn04_from_trace(uint64_t a, uint64_t b, uint64_t c);
extern uint64_t win_fn02_from_trace(const uint8_t *p);
extern uint32_t obf_mba_bitwise_f0(uint64_t a, uint64_t b);
extern uint32_t obf_cff_bitwise_f0(uint64_t a, uint64_t b);
extern uint32_t obf_cff_mix(uint64_t a, uint64_t b, uint64_t c);
extern uint32_t obf_cff_bitwise_merged(uint64_t a, uint64_t b, uint64_t f);

static int hexval(char ch) {
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
    return 0;
}

int main(void) {
    char cmd[32];
    char hexbuf[256];
    uint8_t buf[128];
    unsigned long long a = 0, b = 0, c = 0;

    while (scanf("%31s", cmd) == 1) {
        if (strcmp(cmd, "pm") == 0) {
            if (scanf("%llx", &a) != 1) return 2;
            printf("%x\n", vm_pure_mix((uint32_t)a));
        } else if (strcmp(cmd, "bw") == 0) {
            if (scanf("%llx %llx %llx", &a, &b, &c) != 3) return 2;
            printf("%x\n", vm_bitwise_func((uint32_t)a, (uint32_t)b, (uint32_t)c));
        } else if (strcmp(cmd, "f4") == 0) {
            if (scanf("%llx %llx %llx", &a, &b, &c) != 3) return 2;
            printf("%x\n", fn04_mix_disk_params((uint64_t)a, (uint64_t)b, (uint64_t)c));
        } else if (strcmp(cmd, "wf4") == 0) {
            if (scanf("%llx %llx %llx", &a, &b, &c) != 3) return 2;
            printf("%x\n", win_fn04_from_trace((uint64_t)a, (uint64_t)b, (uint64_t)c));
        } else if (strcmp(cmd, "cm") == 0) {
            if (scanf("%llx %llx %llx", &a, &b, &c) != 3) return 2;
            printf("%x\n", obf_cff_mix((uint64_t)a, (uint64_t)b, (uint64_t)c));
        } else if (strcmp(cmd, "mb0") == 0) {
            if (scanf("%llx %llx", &a, &b) != 2) return 2;
            printf("%x\n", obf_mba_bitwise_f0((uint64_t)a, (uint64_t)b));
        } else if (strcmp(cmd, "cb0") == 0) {
            if (scanf("%llx %llx", &a, &b) != 2) return 2;
            printf("%x\n", obf_cff_bitwise_f0((uint64_t)a, (uint64_t)b));
        } else if (strcmp(cmd, "cbm") == 0) {
            if (scanf("%llx %llx %llx", &a, &b, &c) != 3) return 2;
            printf("%x\n", obf_cff_bitwise_merged((uint64_t)a, (uint64_t)b, (uint64_t)c));
        } else if (strcmp(cmd, "f2") == 0 || strcmp(cmd, "wf2") == 0) {
            int is_null = 0;
            size_t len = 0;
            if (scanf("%d %zu %255s", &is_null, &len, hexbuf) != 3) return 2;
            for (size_t i = 0; i < len && i < sizeof(buf); ++i) {
                buf[i] = (uint8_t)((hexval(hexbuf[i * 2]) << 4) | hexval(hexbuf[i * 2 + 1]));
            }
            const uint8_t *ptr = is_null ? NULL : buf;
            if (strcmp(cmd, "f2") == 0) {
                printf("%llx\n", (unsigned long long)fn02_hash_hwid_param(ptr, (uint64_t)len));
            } else {
                printf("%llx\n", (unsigned long long)win_fn02_from_trace(ptr));
            }
        } else {
            return 3;
        }
    }
    return 0;
}
"""


def _build_vectors(n_rand: int, seed: int) -> tuple[list[str], list[int]]:
    cmds: list[str] = []
    expected: list[int] = []
    rng = random.Random(seed)
    flag_cycle = (0, 1, 2, 3, 42, 0xFFFFFFFF)

    # 1. vm_pure_mix
    pm_cases = [0x12345678, 0, MASK32, 0xDEADBEEF] + [rng.getrandbits(32) for _ in range(n_rand)]
    for x in pm_cases:
        cmds.append(f"pm {x:x}")
        expected.append(ref_pure_mix(x))

    # 2. vm_bitwise_func
    bw_cases = [(0xF0F0AA55, 0x0FF055AA, 0), (0xF0F0AA55, 0x0FF055AA, 1), (0xF0F0AA55, 0x0FF055AA, 2)]
    for i in range(n_rand):
        bw_cases.append((rng.getrandbits(32), rng.getrandbits(32), flag_cycle[i % len(flag_cycle)]))
    for a, b, f in bw_cases:
        cmds.append(f"bw {a:x} {b:x} {f:x}")
        expected.append(clean_bitwise(a, b, f))

    # 3. fn04_mix_disk_params (inkl. total < free!)
    f4_cases = [
        (0, 0, 0),
        (0, 1, 0),
        (100, 200, 0x123456789ABCDEF0),
        (511033999360, 497145589760, 0x12345678),
        (MASK64, 0, MASK64),
        (0, MASK64, MASK64),
        (MASK64, MASK64, 0),
    ]
    for _ in range(n_rand):
        f4_cases.append((rng.getrandbits(64), rng.getrandbits(64), rng.getrandbits(64)))
    for a, b, c in f4_cases:
        cmds.append(f"f4 {a:x} {b:x} {c:x}")
        expected.append(ref_fn04(a, b, c))

    # 4. win_fn04_from_trace & 5. obf_cff_mix (Pfadbedingung arg0 >= arg1)
    ge_cases = [
        (0, 0, 0),
        (511033999360, 497145589760, 0x12345678),
        (MASK64, 0, MASK64),
        (MASK64, MASK64, 0xABCDEF0123456789),
    ]
    for _ in range(n_rand):
        x = rng.getrandbits(64)
        y = rng.getrandbits(64)
        a, b = (x, y) if x >= y else (y, x)
        ge_cases.append((a, b, rng.getrandbits(64)))
    for a, b, c in ge_cases:
        exp = ref_fn04(a, b, c)
        cmds.append(f"wf4 {a:x} {b:x} {c:x}")
        expected.append(exp)
        cmds.append(f"cm {a:x} {b:x} {c:x}")
        expected.append(exp)

    # 6. obf_mba_bitwise_f0 & 7. obf_cff_bitwise_f0 (inkl. oberer 32 Bits)
    bw0_cases = [
        (0xF0F0AA55, 0x0FF055AA),
        (0xDEADBEEF_F0F0AA55, 0xCAFEBABE_0FF055AA),
        (0, MASK64),
        (MASK64, MASK64),
    ]
    for _ in range(n_rand):
        bw0_cases.append((rng.getrandbits(64), rng.getrandbits(64)))
    for a, b in bw0_cases:
        exp = clean_bitwise(a, b, 0)
        cmds.append(f"mb0 {a:x} {b:x}")
        expected.append(exp)
        cmds.append(f"cb0 {a:x} {b:x}")
        expected.append(exp)

    # 8. obf_cff_bitwise_merged (Flag-Zyklus + obere 32 Bits)
    cbm_cases = [
        (0xF0F0AA55, 0x0FF055AA, 0),
        (0xF0F0AA55, 0x0FF055AA, 1),
        (0xF0F0AA55, 0x0FF055AA, 2),
        (0xDEADBEEF_F0F0AA55, 0xCAFEBABE_0FF055AA, 0x12345678_00000000),
        (0xFFFFFFFF_0F0F0F0F, 0x80000000_F0F0F0F0, 0xABCDEF01_00000001),
        (0x13579BDF, 0x2468ACE0, 0xFFFFFFFF),
    ]
    for i in range(n_rand):
        upper = (rng.getrandbits(32) << 32) if (i % 2 == 0) else 0
        cbm_cases.append((rng.getrandbits(64), rng.getrandbits(64), upper | flag_cycle[i % len(flag_cycle)]))
    for a, b, f in cbm_cases:
        cmds.append(f"cbm {a:x} {b:x} {f:x}")
        expected.append(clean_bitwise(a, b, f))

    # 9. fn02_hash_hwid_param (inkl. NULL, len==0, TEST-HWID-1234, Binaerbytes)
    cmds.append("f2 1 0 -")
    expected.append(ref_fn02(None, 0))
    cmds.append("f2 1 10 -")
    expected.append(ref_fn02(None, 10))
    cmds.append("f2 0 0 -")
    expected.append(ref_fn02(b"", 0))
    for sample in (b"A", b"TEST-HWID-1234", b"\x00\xff\x80\x7f\x01\x02\x03\x04\x05"):
        cmds.append(f"f2 0 {len(sample)} {sample.hex()}")
        expected.append(ref_fn02(sample, len(sample)))
    for i in range(n_rand):
        ln = (i % 64) + 1
        buf = rng.randbytes(ln)
        cmds.append(f"f2 0 {ln} {buf.hex()}")
        expected.append(ref_fn02(buf, ln))

    # 10. win_fn02_from_trace (Pfadbedingung len == 14)
    sample14 = b"TEST-HWID-1234"
    cmds.append(f"wf2 0 14 {sample14.hex()}")
    expected.append(ref_fn02(sample14, 14))
    for _ in range(n_rand):
        buf = rng.randbytes(14)
        cmds.append(f"wf2 0 14 {buf.hex()}")
        expected.append(ref_fn02(buf, 14))

    return cmds, expected


class IrToCDecompilerTests(unittest.TestCase):
    def _compile_and_run_parity(self, c_dir: Path, td: Path, tag: str, n_rand: int, seed: int) -> None:
        objs: list[str] = []
        for stem in EXPECTED_STEMS:
            c_path = c_dir / f"{stem}.c"
            obj_path = td / f"{tag}_{stem}.o"
            proc = subprocess.run(
                [
                    "gcc",
                    "-std=c11",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-Wpedantic",
                    "-c",
                    str(c_path),
                    "-o",
                    str(obj_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=f"Compile failed for {c_path}:\n{proc.stderr}")
            objs.append(str(obj_path))

        harness_c = td / f"{tag}_harness.c"
        harness_bin = td / f"{tag}_harness"
        harness_c.write_text(HARNESS_C, encoding="utf-8")
        proc_link = subprocess.run(
            ["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", str(harness_c), *objs, "-o", str(harness_bin)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_link.returncode, 0, msg=proc_link.stderr)

        cmds, expected = _build_vectors(n_rand=n_rand, seed=seed)
        proc_run = subprocess.run(
            [str(harness_bin)],
            input="\n".join(cmds) + "\n",
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_run.returncode, 0, msg=proc_run.stderr)
        got = [int(line.strip(), 16) for line in proc_run.stdout.splitlines() if line.strip()]
        self.assertEqual(len(got), len(expected))
        for idx, (cmd, exp, act) in enumerate(zip(cmds, expected, got)):
            self.assertEqual(act, exp, msg=f"[{tag}] Mismatch at #{idx} ({cmd}): got={act:#x} expected={exp:#x}")

    def test_01_all_10_reproducible_and_strict_compile(self) -> None:
        ll_files = sorted(OUT_DIR.glob("*.ll"))
        ll_stems = {p.stem for p in ll_files}
        self.assertTrue(set(EXPECTED_STEMS).issubset(ll_stems))

        with tempfile.TemporaryDirectory(prefix="test_ir2c_compile_") as td_s:
            td = Path(td_s)
            noinline_dir = td / "noinline"
            for ll_path in ll_files:
                stem = ll_path.stem
                c_path = OUT_DIR / f"{stem}.c"
                fresh_inline, _ = dec.decompile_file(ll_path, inline=True)
                if stem in EXPECTED_STEMS or c_path.is_file():
                    self.assertTrue(c_path.is_file(), msg=f"Fehlt: {c_path}")
                    self.assertEqual(c_path.read_text(encoding="utf-8"), fresh_inline)
                else:
                    # Optionale neuere .ll ohne persistiertes .c dennoch strikt im TempDir kompilieren
                    tmp_c = td / f"extra_{stem}.c"
                    tmp_o = td / f"extra_{stem}.o"
                    tmp_c.write_text(fresh_inline, encoding="utf-8")
                    proc = subprocess.run(
                        ["gcc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wpedantic", "-c", str(tmp_c), "-o", str(tmp_o)],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(proc.returncode, 0, msg=f"Extra compile failed for {stem}:\n{proc.stderr}")
                # Erzeuge zusaetzlich non-inline in TemporaryDirectory
                dec.decompile_file(ll_path, out_path=noinline_dir / f"{stem}.c", inline=False)

            # 1.000 Zufallstupel pro Funktion fuer die 10 inline-Dateien in re_lab/out/*.c
            self._compile_and_run_parity(OUT_DIR, td, "inline", n_rand=1000, seed=2026122007)
            # 200 Zufallstupel pro Funktion fuer den non-inline-Modus
            self._compile_and_run_parity(noinline_dir, td, "noinline", n_rand=200, seed=2026122008)

    def test_02_structured_c11_idioms(self) -> None:
        def read_c(stem: str) -> str:
            return (OUT_DIR / f"{stem}.c").read_text(encoding="utf-8")

        self.assertIn("return (uint32_t)arg0 & (uint32_t)arg1;", read_c("obf_cff_bitwise_f0"))
        self.assertIn("return (uint32_t)arg0 & (uint32_t)arg1;", read_c("obf_mba_bitwise_f0"))
        self.assertIn("rotl32(", read_c("pure_mix"))
        self.assertNotIn("stdbool.h", read_c("pure_mix"))

        for stem in ("bitwise_func", "obf_cff_bitwise_merged"):
            txt = read_c(stem)
            self.assertIn("if (", txt)
            self.assertIn("    } else if (", txt)
            self.assertIn("    } else {", txt)
            self.assertNotIn("stdbool.h", txt)

        f2 = read_c("fn02_hash_hwid_param")
        self.assertIn("if (arg0 == NULL)", f2)
        self.assertIn("if (arg1 == 0ULL)", f2)
        self.assertIn("while (phi14 < arg1)", f2)
        self.assertIn("rotl64(", f2)
        self.assertIn("arg0[phi14]", f2)
        self.assertNotIn("stdbool.h", f2)

        for stem in ("fn04_mix_disk_params", "obf_cff_mix", "win_fn04_from_trace"):
            txt = read_c(stem)
            self.assertIn("__extension__ typedef unsigned __int128 u128_t;", txt)
            self.assertIn("(u128_t)", txt)
        self.assertIn("arg0 < arg1 ? 0ULL : arg0 - arg1", read_c("fn04_mix_disk_params"))

        wf2 = read_c("win_fn02_from_trace")
        self.assertIn("rotl64(", wf2)
        self.assertIn("arg0[13]", wf2)
        self.assertIn("arg0[0]", wf2)

    def test_03_cli_modes(self) -> None:
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"

        proc_stdout = subprocess.run(
            [sys.executable, "-B", str(DECOMPILER), "--in", str(OUT_DIR / "obf_cff_bitwise_f0.ll"), "--inline"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_stdout.returncode, 0, msg=proc_stdout.stderr)
        self.assertIn("return (uint32_t)arg0 & (uint32_t)arg1;", proc_stdout.stdout)

        proc_json = subprocess.run(
            [sys.executable, "-B", str(DECOMPILER), "--in", str(OUT_DIR / "fn02_hash_hwid_param.ll"), "--inline", "--json"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_json.returncode, 0, msg=proc_json.stderr)
        info = json.loads(proc_json.stdout)
        self.assertEqual(info["function"], "fn02_hash_hwid_param")
        self.assertEqual(info["loops"], 1)
        self.assertEqual(info["helpers"], ["rotl64"])
        self.assertFalse(info["uses_i128"])

        with tempfile.TemporaryDirectory(prefix="test_ir2c_cli_") as td_s:
            proc_all = subprocess.run(
                [sys.executable, "-B", str(DECOMPILER), "--all", "--inline", "--out-dir", td_s, "--json"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_all.returncode, 0, msg=proc_all.stderr)
            items = json.loads(proc_all.stdout)
            expected_ll_count = len(list(OUT_DIR.glob("*.ll")))
            self.assertEqual(len(items), expected_ll_count)
            self.assertGreaterEqual(len(items), len(EXPECTED_STEMS))
            for stem in EXPECTED_STEMS:
                self.assertTrue((Path(td_s) / f"{stem}.c").is_file())


if __name__ == "__main__":
    unittest.main()
