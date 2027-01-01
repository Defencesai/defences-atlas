"""Unit tests for JSON, SARIF 2.1.0, Markdown Sign-Off, and HTML HUD."""

import json
from pathlib import Path
import tempfile
import unittest

from defences_atlas.demo_project import materialize_demo_project
from defences_atlas.hud import render_hud_html
from defences_atlas.reports import build_sarif, render_json, render_markdown_signoff
from defences_atlas.verifier import build_atlas_report


class TestReportsAndHud(unittest.TestCase):
    def test_json_report_contains_dual_graph_sections(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = materialize_demo_project(Path(tmp) / "demo")
            report = build_atlas_report(root)
            parsed = json.loads(render_json(report))
            for key in ("tool", "version", "summary", "assets", "edges", "receipts", "blind_spots"):
                self.assertIn(key, parsed)
            self.assertEqual(parsed["tool"], "defences-atlas")

    def test_sarif_2_1_0_structure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = materialize_demo_project(Path(tmp) / "demo")
            report = build_atlas_report(root)
            sarif = build_sarif(report)
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(len(sarif["runs"]), 1)
            run = sarif["runs"][0]
            self.assertEqual(run["tool"]["driver"]["name"], "Defences Atlas")
            self.assertGreater(len(run["tool"]["driver"]["rules"]), 0)
            self.assertEqual(len(run["results"]), report.summary.failing_receipts)
            first = run["results"][0]
            self.assertIn("receipt_id", first["properties"])
            self.assertIn("asset_id", first["properties"])

    def test_markdown_signoff_includes_kpis_receipts_and_blind_spots(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = materialize_demo_project(Path(tmp) / "demo")
            report = build_atlas_report(root)
            md = render_markdown_signoff(report)
            self.assertIn("# Defences Atlas — Pre-Ship Security Sign-Off", md)
            self.assertIn("## Evidence Receipts Ledger", md)
            self.assertIn("## Blind Spots Register", md)
            self.assertNotIn("sk-live-demo99887766554433221100aabb", md)

    def test_hud_html_offline_dark_mode_and_xss_safe(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = materialize_demo_project(Path(tmp) / "demo")
            # Add a file with </script> to verify safe JSON embedding
            (root / "api" / "xss.py").write_text(
                "from fastapi import FastAPI\napp = FastAPI()\n"
                "@app.get('/</script><img src=x>')\ndef xss(): return {}\n",
                encoding="utf-8",
            )
            report = build_atlas_report(root)
            html_doc = render_hud_html(report)
            self.assertIn("#05090D", html_doc)
            self.assertIn("#00E5FF", html_doc)
            self.assertIn("DEFENCES ATLAS", html_doc)
            self.assertNotIn("sk-live-demo99887766554433221100aabb", html_doc)
            # Ensure injected </script> inside JSON payload is escaped
            self.assertNotIn("'/</script><img", html_doc)


if __name__ == "__main__":
    unittest.main()
