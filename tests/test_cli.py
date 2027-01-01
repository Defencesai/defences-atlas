"""Unit tests for the defences-atlas CLI and CI gating exit codes."""

from pathlib import Path
import tempfile
import unittest

from defences_atlas.cli import main
from defences_atlas.demo_project import materialize_demo_project


class TestCli(unittest.TestCase):
    def test_demo_command_writes_all_four_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "out"
            rc = main(["demo", "--out", str(out_dir)])
            self.assertEqual(rc, 0)
            for fname in ("atlas-hud.html", "atlas.json", "atlas.sarif", "signoff.md"):
                p = out_dir / fname
                self.assertTrue(p.exists(), f"Missing {fname}")
                self.assertGreater(p.stat().st_size, 100)

    def test_scan_fail_on_high_exits_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            demo_root = materialize_demo_project(Path(tmp) / "demo")
            rc = main(["scan", str(demo_root), "--fail-on", "high"])
            self.assertEqual(rc, 2)

    def test_scan_min_coverage_gate_exits_2_when_below_threshold(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            demo_root = materialize_demo_project(Path(tmp) / "demo")
            rc = main(["scan", str(demo_root), "--min-coverage", "100"])
            self.assertEqual(rc, 2)

    def test_scan_hardened_repo_passes_both_gates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "clean"
            repo.mkdir()
            (repo / "Dockerfile").write_text("FROM python:3.12-slim\nUSER appuser\n", encoding="utf-8")
            out_hud = Path(tmp) / "hud.html"
            out_json = Path(tmp) / "atlas.json"
            out_sarif = Path(tmp) / "atlas.sarif"
            out_md = Path(tmp) / "signoff.md"
            rc = main([
                "scan",
                str(repo),
                "--out", str(out_hud),
                "--json", str(out_json),
                "--sarif", str(out_sarif),
                "--md", str(out_md),
                "--fail-on", "low",
                "--min-coverage", "100",
            ])
            self.assertEqual(rc, 0)
            self.assertTrue(out_hud.exists())
            self.assertTrue(out_json.exists())
            self.assertTrue(out_sarif.exists())
            self.assertTrue(out_md.exists())

    def test_scan_nonexistent_path_exits_1(self) -> None:
        rc = main(["scan", "/tmp/definitely-does-not-exist-defences-atlas-xyz"])
        self.assertEqual(rc, 1)


if __name__ == "__main__":
    unittest.main()
