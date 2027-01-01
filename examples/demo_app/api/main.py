"""Demo FastAPI service with mixed hardened and unhardened controls."""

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
