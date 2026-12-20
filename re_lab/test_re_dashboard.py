#!/usr/bin/env python3
"""unittest-Suite fuer re_lab/re_dashboard.py (nur Python-3-Stdlib)."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
DASH_TOOL = HERE / "re_dashboard.py"
REPORT_MD = HERE / "29_complete_re_lab_master_report.md"


def _load_dash():
    spec = importlib.util.spec_from_file_location("re_dashboard", str(DASH_TOOL))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


rd = _load_dash()


class TestReDashboard(unittest.TestCase):
    def test_collect_dashboard_all_ok_and_renderers(self) -> None:
        dash = rd.collect_dashboard()
        self.assertEqual(dash["schema"], "re_lab.dashboard.v1")
        self.assertTrue(dash["all_ok"], f"Failed collectors: {[k for k, v in dash['sections'].items() if v['status'] != 'ok']}")
        self.assertEqual(dash["collectors_ok"], 10)
        self.assertEqual(dash["collectors_failed"], 0)
        for name, sec in dash["sections"].items():
            self.assertEqual(sec["status"], "ok", f"Collector {name} failed: {sec.get('error')}")
            self.assertIsNotNone(sec["data"])

        # Inventar-Checks
        inv = dash["inventory"]
        self.assertGreaterEqual(inv["own_dlls"], 5)
        self.assertGreaterEqual(inv["llvm_ir_ll"], 12)
        self.assertGreaterEqual(inv["decompiled_c"], 12)
        self.assertGreaterEqual(inv["smt2_proofs"], 5)

        # Markdown- & HTML-Rendering im Temp-Verzeichnis (inkl. XSS/HTML-Escaping-Check)
        md = rd.render_markdown(dash)
        self.assertIn("10/10", md)
        self.assertIn("755,360", md)
        self.assertNotIn("0 Vektoren", md)
        self.assertIn("vmp_c_demo_sdk.dll", md)

        with tempfile.TemporaryDirectory(prefix="re_dash_test_") as td:
            html_path = Path(td) / "dashboard.html"
            # Injiziere Sonderzeichen in ein Test-Objekt, um Escaping zu belegen
            dash_copy = json.loads(json.dumps(dash))
            dash_copy["sections"]["artifacts"]["data"][0]["name"] = "<script>alert(1)</script>&\"x\""
            html_txt = rd.render_html(dash_copy)
            html_path.write_text(html_txt, encoding="utf-8")
            self.assertTrue(html_path.is_file())
            self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;&amp;&quot;x&quot;", html_txt)
            self.assertNotIn("<script>alert(1)</script>", html_txt)
            self.assertNotIn("http://", html_txt)
            self.assertNotIn("https://", html_txt)

    def test_generated_master_report_and_cli_json(self) -> None:
        self.assertTrue(REPORT_MD.is_file())
        txt = REPORT_MD.read_text(encoding="utf-8")
        self.assertIn("10/10", txt)
        self.assertIn("755,360", txt)
        self.assertIn("api_hash_demo.dll", txt)

        raw = subprocess.check_output([str(DASH_TOOL), "--json"], text=True)
        d = json.loads(raw)
        self.assertTrue(d["all_ok"])
        self.assertEqual(d["collectors_ok"], 10)


if __name__ == "__main__":
    unittest.main()
