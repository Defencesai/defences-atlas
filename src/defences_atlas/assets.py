"""Static Asset Graph Discoverer for Defences Atlas.

Scans local repositories offline (zero network calls) to construct a deduplicated,
typed Asset Graph covering services, API routes, auth boundaries, MCP servers,
AI agents, data stores, CI/CD workflows, container images, and config surfaces.
"""

from __future__ import annotations

import ast
import json
import os
from pathlib import Path
import re
from typing import Any

from .models import AssetEdge, AssetNode, deterministic_id

SKIP_DIRS = {
    ".git",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    "env",
    "dist",
    "build",
    ".next",
    ".nuxt",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "coverage",
    "target",
    ".tox",
}

MAX_FILE_BYTES = 1_500_000

# Regex patterns for JS/TS route and framework discovery
JS_APP_RE = re.compile(
    r"\b(?:express|fastify|new\s+Koa|new\s+Hono)\s*\(",
    re.IGNORECASE,
)
JS_ROUTE_RE = re.compile(
    r'''\b(?:app|router)\.(get|post|put|patch|delete|all)\s*\(\s*['"\x60]([^'"\x60]+)['"\x60]''',
    re.IGNORECASE,
)
NEXT_HANDLER_RE = re.compile(
    r"\bexport\s+(?:async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE)\b"
)
JS_AUTH_RE = re.compile(
    r"\b(authMiddleware|requireAuth|verifyToken|verifyJwt|passport\.authenticate|getServerSession|clerkMiddleware|withAuth)\b"
)
JS_AGENT_RE = re.compile(
    r"\b(new\s+OpenAI|new\s+Anthropic|createReactAgent|AgentExecutor|generateText|streamText|new\s+Agent)\b"
)
JS_DATASTORE_RE = re.compile(
    r"\b(new\s+Pool|createClient|mongoose\.connect|new\s+PrismaClient|createPool|sqlite3|Redis)\b"
)

PY_DATASTORE_RE = re.compile(
    r'''\b(create_engine|psycopg2\.connect|psycopg\.connect|sqlite3\.connect|MongoClient|Redis\(|AsyncIOMotorClient|dynamodb|boto3\.client\(['"]s3['"])'''
)
PY_AGENT_RE = re.compile(
    r"\b(Agent\(|AgentExecutor\b|create_react_agent\b|Crew\(|AssistantAgent\b|StateGraph\b|OpenAI\(|Anthropic\(|ChatOpenAI\b|ChatAnthropic\b|mcp_client\b|ClientSession\b)"
)

NGINX_SERVER_RE = re.compile(r"^\s*server\s*\{")
NGINX_LOCATION_RE = re.compile(r"^\s*location\s+(?:[=~^*]+\s+)?([^\s{]+)\s*\{")
CADDY_SITE_RE = re.compile(r"^\s*([a-zA-Z0-9._:/-]+)\s*\{")

DOCKER_FROM_RE = re.compile(r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)", re.IGNORECASE)


def _rel_posix(root: Path, path: Path) -> str:
    return path.relative_to(root).as_posix()


def _safe_read_text(path: Path) -> str | None:
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return None
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _route_exposure(route_path: str, has_auth: bool) -> str:
    lowered = route_path.lower()
    if any(tok in lowered for tok in ("/admin", "/debug", "/internal", "/_debug", "/metrics", "/shell", "/exec")):
        return "privileged"
    return "internal" if has_auth else "public"


class _AssetGraphBuilder:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.nodes: dict[str, AssetNode] = {}
        self.edges: dict[tuple[str, str, str], AssetEdge] = {}

    def add_node(
        self,
        asset_type: str,
        name: str,
        rel_file: str,
        line: int,
        trust_zone: str,
        exposure: str,
        parent_id: str | None = None,
        relation: str = "contains",
        metadata: dict[str, Any] | None = None,
    ) -> AssetNode:
        node_id = deterministic_id("ast", asset_type, rel_file, str(line), name)
        if node_id not in self.nodes:
            node = AssetNode(
                id=node_id,
                asset_type=asset_type,
                name=name,
                file=rel_file,
                line=max(1, line),
                trust_zone=trust_zone,
                exposure=exposure,
                parent_id=parent_id,
                metadata=metadata or {},
            )
            self.nodes[node_id] = node
        if parent_id and parent_id != node_id:
            self.add_edge(parent_id, node_id, relation)
        return self.nodes[node_id]

    def add_edge(self, source: str, target: str, relation: str) -> None:
        key = (source, target, relation)
        if key not in self.edges:
            self.edges[key] = AssetEdge(source=source, target=target, relation=relation)


def _discover_python(builder: _AssetGraphBuilder, rel_file: str, text: str) -> None:
    lines = text.splitlines()
    try:
        tree = ast.parse(text, filename=rel_file)
    except SyntaxError:
        tree = None

    service_node: AssetNode | None = None
    agent_node: AssetNode | None = None

    if tree is not None:
        # 1. Detect FastAPI / Flask / Starlette / Django service instances
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
                func_name = _call_name(node.value.func)
                if func_name in {"FastAPI", "Flask", "APIRouter", "Starlette", "Blueprint"}:
                    svc_name = f"{func_name} ({Path(rel_file).name})"
                    service_node = builder.add_node(
                        asset_type="service",
                        name=svc_name,
                        rel_file=rel_file,
                        line=getattr(node, "lineno", 1),
                        trust_zone="application",
                        exposure="public",
                        metadata={"framework": func_name},
                    )
                    break

        # 2. Detect auth boundaries (FastAPI security schemes, middleware, decorators)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                cname = _call_name(node.func)
                if cname in {
                    "HTTPBearer",
                    "OAuth2PasswordBearer",
                    "APIKeyHeader",
                    "APIKeyQuery",
                    "Security",
                }:
                    builder.add_node(
                        asset_type="auth_boundary",
                        name=f"{cname} ({Path(rel_file).name})",
                        rel_file=rel_file,
                        line=getattr(node, "lineno", 1),
                        trust_zone="application",
                        exposure="internal",
                        parent_id=service_node.id if service_node else None,
                        relation="protects",
                        metadata={"mechanism": cname},
                    )
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                fname_lower = node.name.lower()
                if any(k in fname_lower for k in ("verify_token", "require_auth", "get_current_user", "authenticate", "check_api_key")):
                    builder.add_node(
                        asset_type="auth_boundary",
                        name=f"auth:{node.name}",
                        rel_file=rel_file,
                        line=node.lineno,
                        trust_zone="application",
                        exposure="internal",
                        parent_id=service_node.id if service_node else None,
                        relation="protects",
                        metadata={"mechanism": node.name},
                    )

        # 3. Detect route endpoints from decorators (@app.get, @router.post, @app.route)
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                decorator_names = [_decorator_name(d) for d in node.decorator_list]
                has_auth_decorator = any(
                    any(tok in dn.lower() for tok in ("login_required", "jwt_required", "auth", "permission", "require_role"))
                    for dn in decorator_names
                )
                func_source_slice = "\n".join(lines[max(0, node.lineno - 1): min(len(lines), (node.end_lineno or node.lineno))])
                has_auth_dep = bool(
                    re.search(
                        r"Depends\s*\([^)]*(?:auth|user|token|key|perm|role|session|bearer)",
                        func_source_slice,
                        re.IGNORECASE,
                    )
                    or re.search(r"Security\s*\(", func_source_slice)
                )
                has_auth = has_auth_decorator or has_auth_dep

                for dec in node.decorator_list:
                    if isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute):
                        method_attr = dec.func.attr.lower()
                        if method_attr in {"get", "post", "put", "patch", "delete", "route", "api_route"}:
                            route_path = "/"
                            if dec.args and isinstance(dec.args[0], ast.Constant) and isinstance(dec.args[0].value, str):
                                route_path = dec.args[0].value
                            method = "ANY" if method_attr in {"route", "api_route"} else method_attr.upper()
                            if service_node is None:
                                service_node = builder.add_node(
                                    asset_type="service",
                                    name=f"Python API ({Path(rel_file).name})",
                                    rel_file=rel_file,
                                    line=1,
                                    trust_zone="application",
                                    exposure="public",
                                    metadata={"framework": "python-web"},
                                )
                            builder.add_node(
                                asset_type="route_endpoint",
                                name=f"{method} {route_path}",
                                rel_file=rel_file,
                                line=dec.lineno,
                                trust_zone="edge",
                                exposure=_route_exposure(route_path, has_auth),
                                parent_id=service_node.id,
                                relation="exposes",
                                metadata={
                                    "method": method,
                                    "path": route_path,
                                    "handler": node.name,
                                    "has_auth": has_auth,
                                    "end_line": node.end_lineno or node.lineno,
                                },
                            )

    # 4. Detect AI agents in Python
    for idx, line_text in enumerate(lines, start=1):
        match = PY_AGENT_RE.search(line_text)
        if match:
            agent_name = f"AI Agent ({Path(rel_file).stem}:{match.group(1).rstrip('(')})"
            agent_node = builder.add_node(
                asset_type="ai_agent",
                name=agent_name,
                rel_file=rel_file,
                line=idx,
                trust_zone="agent_runtime",
                exposure="privileged",
                parent_id=service_node.id if service_node else None,
                relation="orchestrates",
                metadata={"runtime": match.group(1).rstrip("(")},
            )
            break

    # 5. Detect data stores in Python
    for idx, line_text in enumerate(lines, start=1):
        match = PY_DATASTORE_RE.search(line_text)
        if match:
            store_kind = match.group(1).rstrip("(")
            builder.add_node(
                asset_type="data_store",
                name=f"DataStore ({store_kind})",
                rel_file=rel_file,
                line=idx,
                trust_zone="data",
                exposure="internal",
                parent_id=(agent_node or service_node).id if (agent_node or service_node) else None,
                relation="reads_writes",
                metadata={"driver": store_kind},
            )
            break


def _discover_js_ts(builder: _AssetGraphBuilder, rel_file: str, text: str) -> None:
    lines = text.splitlines()
    service_node: AssetNode | None = None

    for idx, line_text in enumerate(lines, start=1):
        if JS_APP_RE.search(line_text):
            service_node = builder.add_node(
                asset_type="service",
                name=f"Node Service ({Path(rel_file).name})",
                rel_file=rel_file,
                line=idx,
                trust_zone="application",
                exposure="public",
                metadata={"framework": "node-http"},
            )
            break

    for idx, line_text in enumerate(lines, start=1):
        auth_match = JS_AUTH_RE.search(line_text)
        if auth_match:
            builder.add_node(
                asset_type="auth_boundary",
                name=f"auth:{auth_match.group(1)}",
                rel_file=rel_file,
                line=idx,
                trust_zone="application",
                exposure="internal",
                parent_id=service_node.id if service_node else None,
                relation="protects",
                metadata={"mechanism": auth_match.group(1)},
            )
            break

    # Express/Fastify routes
    for idx, line_text in enumerate(lines, start=1):
        m = JS_ROUTE_RE.search(line_text)
        if m:
            method = m.group(1).upper()
            route_path = m.group(2)
            has_auth = bool(
                re.search(r"auth|jwt|session|verify|protect|guard|requireRole", line_text, re.IGNORECASE)
            )
            if service_node is None:
                service_node = builder.add_node(
                    asset_type="service",
                    name=f"Node Service ({Path(rel_file).name})",
                    rel_file=rel_file,
                    line=1,
                    trust_zone="application",
                    exposure="public",
                    metadata={"framework": "express"},
                )
            builder.add_node(
                asset_type="route_endpoint",
                name=f"{method} {route_path}",
                rel_file=rel_file,
                line=idx,
                trust_zone="edge",
                exposure=_route_exposure(route_path, has_auth),
                parent_id=service_node.id,
                relation="exposes",
                metadata={"method": method, "path": route_path, "has_auth": has_auth},
            )

    # Next.js App Router handlers
    if "/api/" in f"/{rel_file}" and Path(rel_file).stem == "route":
        inferred_route = "/" + rel_file.split("app/", 1)[-1].replace("/route.ts", "").replace("/route.js", "")
        for idx, line_text in enumerate(lines, start=1):
            nm = NEXT_HANDLER_RE.search(line_text)
            if nm:
                method = nm.group(1).upper()
                window = "\n".join(lines[idx - 1: min(len(lines), idx + 15)])
                has_auth = bool(re.search(r"getServerSession|auth\(|verifyToken|requireAuth", window))
                builder.add_node(
                    asset_type="route_endpoint",
                    name=f"{method} {inferred_route}",
                    rel_file=rel_file,
                    line=idx,
                    trust_zone="edge",
                    exposure=_route_exposure(inferred_route, has_auth),
                    parent_id=service_node.id if service_node else None,
                    relation="exposes",
                    metadata={"method": method, "path": inferred_route, "has_auth": has_auth},
                )

    for idx, line_text in enumerate(lines, start=1):
        am = JS_AGENT_RE.search(line_text)
        if am:
            builder.add_node(
                asset_type="ai_agent",
                name=f"AI Agent ({Path(rel_file).stem})",
                rel_file=rel_file,
                line=idx,
                trust_zone="agent_runtime",
                exposure="privileged",
                parent_id=service_node.id if service_node else None,
                relation="orchestrates",
                metadata={"runtime": am.group(1)},
            )
            break

    for idx, line_text in enumerate(lines, start=1):
        dm = JS_DATASTORE_RE.search(line_text)
        if dm:
            builder.add_node(
                asset_type="data_store",
                name=f"DataStore ({dm.group(1)})",
                rel_file=rel_file,
                line=idx,
                trust_zone="data",
                exposure="internal",
                parent_id=service_node.id if service_node else None,
                relation="reads_writes",
                metadata={"driver": dm.group(1)},
            )
            break


def _discover_mcp_config(builder: _AssetGraphBuilder, rel_file: str, text: str) -> None:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        builder.add_node(
            asset_type="config_surface",
            name=f"MCP Config ({Path(rel_file).name})",
            rel_file=rel_file,
            line=1,
            trust_zone="configuration",
            exposure="privileged",
            metadata={"kind": "mcp_config_invalid"},
        )
        return

    servers = data.get("mcpServers") or data.get("servers") or {}
    if not isinstance(servers, dict):
        return

    lines = text.splitlines()
    for server_name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue
        line_no = 1
        needle = f'"{server_name}"'
        for idx, l in enumerate(lines, start=1):
            if needle in l:
                line_no = idx
                break
        builder.add_node(
            asset_type="mcp_server",
            name=f"mcp:{server_name}",
            rel_file=rel_file,
            line=line_no,
            trust_zone="agent_runtime",
            exposure="privileged",
            metadata={
                "server_name": server_name,
                "command": cfg.get("command", ""),
                "args": cfg.get("args", []),
                "url": cfg.get("url", ""),
                "autoApprove": cfg.get("autoApprove", []),
                "permissions": cfg.get("permissions", []),
                "tools": cfg.get("tools", []),
                "requireApproval": cfg.get("requireApproval", cfg.get("require_approval", False)),
            },
        )


def _discover_dockerfile(builder: _AssetGraphBuilder, rel_file: str, text: str) -> None:
    lines = text.splitlines()
    from_line = 1
    base_image = "unknown"
    has_non_root_user = False
    for idx, line_text in enumerate(lines, start=1):
        m = DOCKER_FROM_RE.match(line_text)
        if m and base_image == "unknown":
            from_line = idx
            base_image = m.group(1)
        if re.match(r"^\s*USER\s+(?!root\b|0\b)\S+", line_text, re.IGNORECASE):
            has_non_root_user = True
    builder.add_node(
        asset_type="container_image",
        name=f"container:{base_image}",
        rel_file=rel_file,
        line=from_line,
        trust_zone="supply_chain",
        exposure="internal",
        metadata={"base_image": base_image, "has_non_root_user": has_non_root_user},
    )


def _discover_ci_workflow(builder: _AssetGraphBuilder, rel_file: str, text: str) -> None:
    lines = text.splitlines()
    wf_name = Path(rel_file).stem
    for line_text in lines[:10]:
        m = re.match(r"^name:\s*(.+)$", line_text.strip())
        if m:
            wf_name = m.group(1).strip().strip("'\"")
            break
    builder.add_node(
        asset_type="ci_workflow",
        name=f"ci:{wf_name}",
        rel_file=rel_file,
        line=1,
        trust_zone="supply_chain",
        exposure="privileged",
        metadata={"workflow_name": wf_name},
    )


def _discover_proxy_config(builder: _AssetGraphBuilder, rel_file: str, text: str) -> None:
    lines = text.splitlines()
    proxy_node = builder.add_node(
        asset_type="config_surface",
        name=f"proxy:{Path(rel_file).name}",
        rel_file=rel_file,
        line=1,
        trust_zone="edge",
        exposure="public",
        metadata={"kind": "reverse_proxy"},
    )
    for idx, line_text in enumerate(lines, start=1):
        lm = NGINX_LOCATION_RE.match(line_text)
        if lm:
            loc = lm.group(1)
            builder.add_node(
                asset_type="route_endpoint",
                name=f"PROXY {loc}",
                rel_file=rel_file,
                line=idx,
                trust_zone="edge",
                exposure=_route_exposure(loc, False),
                parent_id=proxy_node.id,
                relation="routes",
                metadata={"method": "PROXY", "path": loc, "has_auth": "auth_basic" in text or "auth_request" in text},
            )


def _discover_manifest_or_env(builder: _AssetGraphBuilder, rel_file: str, name: str) -> None:
    kind = "env_file" if name.startswith(".env") else "package_manifest"
    exposure = "privileged" if kind == "env_file" and "example" not in name.lower() else "internal"
    builder.add_node(
        asset_type="config_surface",
        name=f"config:{name}",
        rel_file=rel_file,
        line=1,
        trust_zone="configuration",
        exposure=exposure,
        metadata={"kind": kind, "filename": name},
    )


def _call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


def _decorator_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Call):
        return _decorator_name(node.func)
    return ""


def discover_assets(root_path: str | Path) -> tuple[list[AssetNode], list[AssetEdge]]:
    """Walk a local directory and build the deduplicated static Asset Graph."""
    root = Path(root_path).resolve()
    builder = _AssetGraphBuilder(root)

    all_files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for fname in sorted(filenames):
            all_files.append(Path(dirpath) / fname)

    for path in all_files:
        rel_file = _rel_posix(root, path)
        fname = path.name
        fname_lower = fname.lower()
        suffix = path.suffix.lower()

        # Workflows
        if ".github/workflows/" in rel_file and suffix in {".yml", ".yaml"}:
            text = _safe_read_text(path)
            if text is not None:
                _discover_ci_workflow(builder, rel_file, text)
            continue

        # Dockerfiles
        if fname_lower == "dockerfile" or fname_lower.startswith("dockerfile.") or fname_lower.endswith(".dockerfile"):
            text = _safe_read_text(path)
            if text is not None:
                _discover_dockerfile(builder, rel_file, text)
            continue

        # MCP configs
        if fname_lower in {".mcp.json", "mcp.json", "mcp_config.json", "mcp-servers.json"} or (
            "mcp" in fname_lower and suffix == ".json"
        ):
            text = _safe_read_text(path)
            if text is not None:
                _discover_mcp_config(builder, rel_file, text)
            continue

        # Reverse proxy configs
        if "nginx" in fname_lower or fname_lower.startswith("caddyfile"):
            text = _safe_read_text(path)
            if text is not None:
                _discover_proxy_config(builder, rel_file, text)
            continue

        # Env & package manifests
        if fname_lower.startswith(".env") or fname_lower in {"package.json", "pyproject.toml"}:
            _discover_manifest_or_env(builder, rel_file, fname)
            continue

        # Python files
        if suffix == ".py":
            text = _safe_read_text(path)
            if text is not None:
                _discover_python(builder, rel_file, text)
            continue

        # JS / TS files
        if suffix in {".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs"}:
            text = _safe_read_text(path)
            if text is not None:
                _discover_js_ts(builder, rel_file, text)
            continue

    # Link AI agents to MCP servers in the same repo so blast radius captures agent->MCP hops
    agents = [n for n in builder.nodes.values() if n.asset_type == "ai_agent"]
    mcps = [n for n in builder.nodes.values() if n.asset_type == "mcp_server"]
    for agent in agents:
        for mcp in mcps:
            builder.add_edge(agent.id, mcp.id, "invokes_mcp")

    # Link CI workflows to container images
    workflows = [n for n in builder.nodes.values() if n.asset_type == "ci_workflow"]
    containers = [n for n in builder.nodes.values() if n.asset_type == "container_image"]
    for wf in workflows:
        for container in containers:
            builder.add_edge(wf.id, container.id, "builds_deploys")

    nodes_sorted = sorted(builder.nodes.values(), key=lambda n: (n.asset_type, n.file, n.line, n.name))
    edges_sorted = sorted(builder.edges.values(), key=lambda e: (e.source, e.target, e.relation))
    return nodes_sorted, edges_sorted
