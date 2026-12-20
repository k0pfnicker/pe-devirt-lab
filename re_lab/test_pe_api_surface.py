#!/usr/bin/env python3
"""Unit-Tests fuer re_lab/pe_api_surface_graph.py (Stdlib + optionales pefile)."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import unittest

LAB_DIR = Path(__file__).resolve().parent
SCRIPT = LAB_DIR / "pe_api_surface_graph.py"

if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

import pe_api_surface_graph as pas  # noqa: E402


class TestPeApiSurfaceGraph(unittest.TestCase):
    """Prueft 15-DLL-Graphen, Kantenarten, Mock-Coverage und Parser-Paritaet."""

    def test_01_no_glob_and_fixed_15_list(self) -> None:
        """Prueft `0 glob/rglob` und exakt 15 feste DLL-Eintraege."""
        src = SCRIPT.read_text(encoding="utf-8")
        self.assertNotIn(".glob(", src)
        self.assertNotIn(".rglob(", src)
        self.assertEqual(len(pas.FIXED_15_DLLS), 15)
        self.assertEqual(len(set(pas.FIXED_15_DLLS)), 15)

    def test_02_stdlib_vs_pefile_parity_and_edges(self) -> None:
        """Prueft volle Paritaet zwischen Stdlib-Parser und `.venv`-`pefile`."""
        p_std = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--no-venv", "--json", "--mermaid"],
            capture_output=True,
            text=True,
            check=True,
        )
        d_std = json.loads(p_std.stdout)
        self.assertEqual(d_std["schema"], "re_lab.pe_api_surface_graph.v1")
        self.assertEqual(d_std["dll_count"], 15)
        self.assertEqual(d_std["unique_imported_dlls"], 9)
        self.assertEqual(d_std["unique_api_count"], 48)
        self.assertEqual(d_std["delay_edge_count"], 1)
        self.assertEqual(d_std["forwarder_edge_count"], 1)
        self.assertEqual(d_std["imphash_cluster_count"], 6)
        self.assertIn("11 weitere eigene DLLs", d_std["mermaid"])

        # Delay-Import & Export-Forwarder Kanten toy_fwd_proxy -> toy_fwd_provider
        de = d_std["edges"]["delay_imports"][0]
        self.assertEqual(de["src"], "toy_fwd_proxy.dll")
        self.assertEqual(de["dst"], "toy_fwd_provider.dll")
        self.assertEqual(de["symbols"], ["prov_hash_u32"])
        fe = d_std["edges"]["export_forwarders"][0]
        self.assertEqual(fe["src"], "toy_fwd_proxy.dll")
        self.assertEqual(fe["dst"], "toy_fwd_provider.dll")
        self.assertEqual(fe["count"], 2)

        # Mock-Coverage: 26/48 direkt per AST erkannt
        mc = d_std["mock_coverage"]
        self.assertEqual(mc["mocked_count"], 26)
        self.assertEqual(mc["unmocked_count"], 22)
        self.assertIn("VMProtectBeginVirtualization", mc["api_to_modules"])
        self.assertIn("FindResourceA", mc["api_to_modules"])

        if pas.find_pefile_python() is not None:
            p_pef = subprocess.run(
                [sys.executable, "-B", str(SCRIPT), "--json", "--mermaid"],
                capture_output=True,
                text=True,
                check=True,
            )
            d_pef = json.loads(p_pef.stdout)
            for key in (
                "dll_count",
                "unique_imported_dlls",
                "unique_api_count",
                "static_edge_count",
                "delay_edge_count",
                "forwarder_edge_count",
                "imphash_cluster_count",
                "edges",
                "categories",
                "mock_coverage",
                "mermaid",
            ):
                self.assertEqual(d_pef[key], d_std[key], msg=f"Divergenz in {key}")

    def test_03_text_cli_smoke(self) -> None:
        """Prueft `--summary --mocks --mermaid` im Textmodus."""
        proc = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--summary", "--mocks", "--mermaid"],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("toy_fwd_proxy.dll -> toy_fwd_provider.dll", proc.stdout)
        self.assertIn("Mock-Coverage gesamt: 26/48", proc.stdout)
        self.assertIn("flowchart LR", proc.stdout)


if __name__ == "__main__":
    unittest.main()
