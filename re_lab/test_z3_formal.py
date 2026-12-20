#!/usr/bin/env python3
"""Unit-Tests fuer re_lab/z3_formal_verifier.py (laeuft auch unter System-python3 via .venv)."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import unittest

LAB_DIR = Path(__file__).resolve().parent
OUT_DIR = LAB_DIR / "out"
SCRIPT = LAB_DIR / "z3_formal_verifier.py"
REQ_FILE = LAB_DIR / "requirements-re.txt"

if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

import z3_formal_verifier as zv  # noqa: E402


def _snap_dir(root: Path) -> dict[str, tuple[int, int]]:
    snap: dict[str, tuple[int, int]] = {}
    for p in sorted(root.rglob("*")):
        if p.is_file():
            st = p.stat()
            snap[str(p.relative_to(root))] = (st.st_size, st.st_mtime_ns)
    return snap


class TestZ3FormalVerifier(unittest.TestCase):
    def test_01_requirements_and_no_venv_fallback(self) -> None:
        self.assertTrue(REQ_FILE.is_file())
        req_txt = REQ_FILE.read_text(encoding="utf-8")
        for pkg in ("z3-solver==", "capstone==", "unicorn==", "pefile==", "lief=="):
            self.assertIn(pkg, req_txt)

        # Unter System-python3 mit --no-venv meldet es sauber z3_available=False (falls Z3 dort fehlt)
        p_nv = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--no-venv", "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        d_nv = json.loads(p_nv.stdout)
        self.assertIn("z3_available", d_nv)

    @unittest.skipUnless(zv.find_z3_python() is not None, ".venv mit z3-solver nicht vorhanden")
    def test_02_full_z3_proofs_mba_magic_and_negative_sat(self) -> None:
        before = _snap_dir(OUT_DIR)
        proc = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--proofs", "--mba", "--magic-div", "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        after = _snap_dir(OUT_DIR)
        self.assertEqual(before, after, "z3_formal_verifier.py darf re_lab/out/ nicht veraendern!")

        data = json.loads(proc.stdout)
        self.assertTrue(data["z3_available"])
        self.assertEqual(data["schema"], "re_lab.z3_formal_verifier.v1")
        for pkg in ("z3", "capstone", "unicorn", "pefile", "lief"):
            self.assertIsNotNone(data["packages"][pkg], f"Optionales Paket fehlt in .venv: {pkg}")

        # 1) Alle 7 exportierten re_lab/out/proofs/*.smt2 -> unsat
        smt_rows = data["smt2_proofs"]
        self.assertEqual(len(smt_rows), 7)
        self.assertTrue(all(r["proven_unsat"] for r in smt_rows), msg=smt_rows)

        # 2) Alle 42 MBAs (14 klassisch + 20 random + 8 obf_bench.c) -> unsat
        mp = data["mba_proofs"]
        self.assertEqual(mp["total"], 42)
        self.assertEqual(mp["proven_unsat"], 42)

        # 3) Magic-Div: 12/13 unsat (alle QF_LIA + spaerlicher QF_BV); BV64 direct_bvurem ehrlich unknown/unsat
        mdp = data["magic_div_proofs"]
        self.assertEqual(mdp["total"], 13)
        for r in mdp["rows"]:
            if r["method"] != "direct_bvurem":
                self.assertTrue(r["proven_unsat"], msg=r)
            else:
                self.assertIn(r["status"], ("unsat", "unknown"))

        # 4) Alle 4 Negativtests -> sat + verifiziertes Gegenbeispiel
        negs = data["negative_tests"]
        self.assertEqual(len(negs), 4)
        self.assertTrue(all(r["caught_sat"] for r in negs), msg=negs)
        # Sauberes isoliertes Modell (nur x, y bzw. u)
        by_id = {r["id"]: r for r in negs}
        self.assertEqual(set(by_id["mutated_op_xor_vs_or"]["counterexample"].keys()), {"x", "y"})
        self.assertEqual(set(by_id["mutated_magic_divisor"]["counterexample"].keys()), {"u"})


if __name__ == "__main__":
    unittest.main()
