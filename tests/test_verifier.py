"""Unit tests for the Evidence-Backed Defensive Verifier."""

from pathlib import Path
import tempfile
import unittest

from defences_atlas.demo_project import materialize_demo_project
from defences_atlas.verifier import build_atlas_report, sanitize_evidence


class TestDefensiveVerifier(unittest.TestCase):
    def test_demo_project_triggers_all_five_suites(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = materialize_demo_project(Path(tmp) / "demo")
            report = build_atlas_report(root)
            suites_failed = {r.suite for r in report.receipts if r.status == "FAIL"}
            self.assertEqual({"AUTH", "AGENT", "SEC", "WEB", "SUPPLY"}, suites_failed)
            self.assertGreater(report.summary.passing_receipts, 0)
            self.assertGreater(report.summary.failing_receipts, 0)

    def test_secrets_are_redacted_in_receipts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = materialize_demo_project(Path(tmp) / "demo")
            report = build_atlas_report(root)
            sec_receipts = [r for r in report.receipts if r.check_id == "SEC-001"]
            self.assertGreaterEqual(len(sec_receipts), 1)
            for r in sec_receipts:
                self.assertNotIn("sk-live-demo99887766554433221100aabb", r.evidence)
                self.assertIn("****", r.evidence)

    def test_blind_spot_detection_and_coverage_math(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = materialize_demo_project(Path(tmp) / "demo")
            report = build_atlas_report(root)
            # sqlite3 data_store has no static hardening receipt -> blind spot
            self.assertGreaterEqual(report.summary.blind_spot_count, 1)
            self.assertEqual(report.summary.blind_spot_count, len(report.blind_spots))
            self.assertEqual(
                report.summary.covered_assets + report.summary.blind_spot_count,
                report.summary.total_assets,
            )

    def test_hardened_fastapi_passes_auth_and_web(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text(
                "from fastapi import Depends, FastAPI\n"
                "from fastapi.security import HTTPBearer\n"
                "app = FastAPI()\n"
                "security = HTTPBearer()\n"
                "def require_auth(tok=Depends(security)): return tok\n"
                "@app.post('/v1/items')\n"
                "def create_item(user=Depends(require_auth)): return {'ok': True}\n",
                encoding="utf-8",
            )
            report = build_atlas_report(root)
            fails = [r for r in report.receipts if r.status == "FAIL"]
            self.assertEqual(fails, [])
            self.assertGreaterEqual(report.summary.posture_score, 90)
            self.assertIn(report.summary.grade, {"A", "A+"})

    def test_unguarded_admin_route_is_critical(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "api.py").write_text(
                "from fastapi import FastAPI\n"
                "app = FastAPI()\n"
                "@app.get('/admin/metrics')\n"
                "def metrics(): return {}\n",
                encoding="utf-8",
            )
            report = build_atlas_report(root)
            admin_fails = [r for r in report.receipts if r.check_id == "AUTH-002" and r.status == "FAIL"]
            self.assertEqual(len(admin_fails), 1)
            self.assertEqual(admin_fails[0].severity, "critical")

    def test_weak_jwt_none_algorithm_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "auth.py").write_text(
                "def verify_token(tok):\n"
                "    return jwt.decode(tok, algorithms=['none'])\n",
                encoding="utf-8",
            )
            report = build_atlas_report(root)
            jwt_fails = [r for r in report.receipts if r.check_id == "AUTH-003" and r.status == "FAIL"]
            self.assertEqual(len(jwt_fails), 1)
            self.assertEqual(jwt_fails[0].severity, "critical")

    def test_hardened_mcp_passes_least_privilege(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".mcp.json").write_text(
                '{"mcpServers": {"docs": {"command": "npx", "args": ["docs"], "permissions": ["read"], "autoApprove": ["search"], "requireApproval": true}}}',
                encoding="utf-8",
            )
            report = build_atlas_report(root)
            self.assertEqual([r for r in report.receipts if r.status == "FAIL"], [])
            self.assertEqual(len([r for r in report.receipts if r.check_id == "AGENT-001" and r.status == "PASS"]), 1)

    def test_hardened_ai_agent_passes_approval_and_injection_checks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "agent.py").write_text(
                "from openai import OpenAI\n"
                "client = OpenAI()\n"
                "def run_tool(cmd, require_approval=True):\n"
                "    safe = sanitize_untrusted(cmd)\n"
                "    return subprocess.run(safe)\n",
                encoding="utf-8",
            )
            report = build_atlas_report(root)
            fails = [r for r in report.receipts if r.status == "FAIL"]
            self.assertEqual(fails, [])

    def test_committed_env_file_triggers_sec002(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".env").write_text("DATABASE_URL=postgres://user:pass@host/db\n", encoding="utf-8")
            report = build_atlas_report(root)
            env_fails = [r for r in report.receipts if r.check_id == "SEC-002" and r.status == "FAIL"]
            self.assertEqual(len(env_fails), 1)
            self.assertEqual(env_fails[0].severity, "high")

    def test_hardened_dockerfile_passes_supply001(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Dockerfile").write_text(
                "FROM python:3.12-slim\nUSER appuser\nCMD ['python', 'app.py']\n",
                encoding="utf-8",
            )
            report = build_atlas_report(root)
            passes = [r for r in report.receipts if r.check_id == "SUPPLY-001" and r.status == "PASS"]
            self.assertEqual(len(passes), 1)

    def test_hardened_nginx_headers_pass_web001(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "nginx.conf").write_text(
                "server {\n"
                "  add_header Content-Security-Policy \"default-src 'self'\";\n"
                "  add_header Strict-Transport-Security \"max-age=31536000\";\n"
                "  add_header X-Frame-Options \"DENY\";\n"
                "}\n",
                encoding="utf-8",
            )
            report = build_atlas_report(root)
            passes = [r for r in report.receipts if r.check_id == "WEB-001" and r.status == "PASS"]
            self.assertEqual(len(passes), 1)

    def test_hardened_workflow_sha_pinned_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wf = root / ".github" / "workflows" / "ci.yml"
            wf.parent.mkdir(parents=True)
            wf.write_text(
                "name: CI\npermissions:\n  contents: read\njobs:\n  build:\n    runs-on: ubuntu-latest\n"
                "    steps:\n      - uses: actions/checkout@v4\n"
                "      - uses: thirdparty/tool@0123456789abcdef0123456789abcdef01234567\n",
                encoding="utf-8",
            )
            report = build_atlas_report(root)
            fails = [r for r in report.receipts if r.status == "FAIL"]
            self.assertEqual(fails, [])

    def test_debug_true_triggers_web004(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text(
                "from flask import Flask\napp = Flask(__name__)\napp.run(debug=True)\n",
                encoding="utf-8",
            )
            report = build_atlas_report(root)
            web4 = [r for r in report.receipts if r.check_id == "WEB-004" and r.status == "FAIL"]
            self.assertEqual(len(web4), 1)

    def test_sanitize_evidence_truncates_and_redacts(self) -> None:
        raw = "TOKEN = 'ghp_1234567890abcdefghij1234567890abcdef' " + ("x" * 200)
        out = sanitize_evidence(raw, "ghp_1234567890abcdefghij1234567890abcdef")
        self.assertLessEqual(len(out), 160)
        self.assertNotIn("ghp_1234567890abcdefghij1234567890abcdef", out)


if __name__ == "__main__":
    unittest.main()
