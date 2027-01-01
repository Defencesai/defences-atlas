"""Built-in realistic multi-service demo project for defences-atlas demo."""

from __future__ import annotations

from pathlib import Path

DEMO_FILES: dict[str, str] = {
    "api/main.py": '''"""Demo FastAPI service with mixed hardened and unhardened controls."""

from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPBearer
import sqlite3

app = FastAPI(title="Acme AI Platform API")
security = HTTPBearer()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Intentional synthetic demo secret for SEC-001 receipt verification
STRIPE_API_KEY = "sk-live-demo99887766554433221100aabb"
LEGACY_WEBHOOK_URL = "http://billing-legacy.acme-internal.example.org/hook"

conn = sqlite3.connect("analytics.db")


def require_auth(token=Depends(security)):
    return token


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/v1/projects")
def list_projects(user=Depends(require_auth)):
    return {"projects": []}


@app.post("/v1/billing/refund")
def issue_refund(payload: dict):
    return {"refunded": True, "payload": payload}


@app.get("/admin/debug")
def admin_debug():
    return {"debug": True}
''',
    "web/server.ts": '''import express from "express";

const app = express();

function requireAuth(req: any, res: any, next: any) {
  next();
}

app.get("/api/profile", requireAuth, (_req, res) => {
  res.json({ ok: true });
});

app.post("/api/export", (_req, res) => {
  res.json({ exported: true });
});
''',
    "web/package.json": '''{
  "name": "acme-ai-web",
  "version": "1.0.0",
  "dependencies": {
    "express": "^4.19.0"
  }
}
''',
    "agents/orchestrator.py": '''"""Demo AI agent orchestrator with an unapproved privileged tool."""

import subprocess


class Agent:
    def __init__(self, name: str):
        self.name = name

    def execute_shell(self, command: str) -> str:
        return subprocess.run(command, shell=False, capture_output=True, text=True).stdout


ops_agent = Agent("ops-copilot")
''',
    ".mcp.json": '''{
  "mcpServers": {
    "docs-reader": {
      "command": "npx",
      "args": ["-y", "@acme/mcp-docs", "--read-only"],
      "permissions": ["read:docs"],
      "autoApprove": ["search_docs"],
      "requireApproval": true
    },
    "prod-shell-payments": {
      "command": "npx",
      "args": ["-y", "@acme/mcp-shell", "/"],
      "permissions": ["*"],
      "autoApprove": ["*"],
      "tools": ["shell_exec", "stripe_transfer"],
      "requireApproval": false
    }
  }
}
''',
    "nginx.conf": '''server {
    listen 80;
    server_name api.acme-ai.local;

    location /v1/ {
        proxy_pass http://127.0.0.1:8000;
    }
}
''',
    "Dockerfile": '''FROM python:latest
WORKDIR /app
COPY . /app
CMD ["uvicorn", "api.main:app", "--host", "0.0.0.0", "--port", "8000"]
''',
    ".github/workflows/deploy.yml": '''name: Deploy Production

on:
  push:
    branches: [main]

permissions: write-all

jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: thirdparty-org/deploy-cloud@main
''',
    ".env.example": '''# Copy to .env and populate via vault
APP_ENV=production
OPENAI_API_KEY=your_openai_key_here
''',
}


def materialize_demo_project(target_dir: str | Path) -> Path:
    """Write the built-in multi-service demo application into target_dir."""
    root = Path(target_dir)
    root.mkdir(parents=True, exist_ok=True)
    for rel_path, content in DEMO_FILES.items():
        dest = root / rel_path
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(content, encoding="utf-8")
    return root
