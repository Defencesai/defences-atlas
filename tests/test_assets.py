"""Unit tests for the static Asset Graph Discoverer."""

from pathlib import Path
import tempfile
import unittest

from defences_atlas.assets import discover_assets
from defences_atlas.demo_project import materialize_demo_project


class TestAssetDiscovery(unittest.TestCase):
    def test_demo_project_discovers_all_nine_asset_types(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = materialize_demo_project(Path(tmp) / "demo")
            assets, edges = discover_assets(root)
            types_found = {a.asset_type for a in assets}
            expected = {
                "service",
                "route_endpoint",
                "auth_boundary",
                "mcp_server",
                "ai_agent",
                "data_store",
                "ci_workflow",
                "container_image",
                "config_surface",
            }
            self.assertEqual(expected, types_found)
            self.assertGreaterEqual(len(edges), 6)

    def test_deterministic_asset_ids(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = materialize_demo_project(Path(tmp) / "demo")
            a1, e1 = discover_assets(root)
            a2, e2 = discover_assets(root)
            self.assertEqual([x.id for x in a1], [x.id for x in a2])
            self.assertEqual([(e.source, e.target, e.relation) for e in e1], [(e.source, e.target, e.relation) for e in e2])

    def test_nextjs_app_router_discovery(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            route_file = root / "app" / "api" / "orders" / "route.ts"
            route_file.parent.mkdir(parents=True)
            route_file.write_text(
                "export async function POST(req: Request) { return new Response('ok'); }\n",
                encoding="utf-8",
            )
            assets, _ = discover_assets(root)
            routes = [a for a in assets if a.asset_type == "route_endpoint"]
            self.assertEqual(len(routes), 1)
            self.assertEqual(routes[0].metadata["method"], "POST")
            self.assertIn("/api/orders", routes[0].metadata["path"])
            self.assertFalse(routes[0].metadata["has_auth"])

    def test_skips_node_modules_and_venv(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ignored = root / "node_modules" / "pkg" / "server.js"
            ignored.parent.mkdir(parents=True)
            ignored.write_text("const app = express(); app.get('/leak', () => {});", encoding="utf-8")
            assets, _ = discover_assets(root)
            self.assertEqual(assets, [])

    def test_agent_to_mcp_and_ci_to_container_edges(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = materialize_demo_project(Path(tmp) / "demo")
            _, edges = discover_assets(root)
            relations = {e.relation for e in edges}
            self.assertIn("invokes_mcp", relations)
            self.assertIn("builds_deploys", relations)
            self.assertIn("exposes", relations)

    def test_invalid_mcp_json_gracefully_handled(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".mcp.json").write_text("{not valid json", encoding="utf-8")
            assets, _ = discover_assets(root)
            self.assertEqual(len(assets), 1)
            self.assertEqual(assets[0].asset_type, "config_surface")


if __name__ == "__main__":
    unittest.main()
