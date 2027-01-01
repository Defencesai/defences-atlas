"""Core data models for the Defences Atlas dual-graph architecture."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import hashlib
from typing import Any


ASSET_TYPES = (
    "service",
    "route_endpoint",
    "auth_boundary",
    "mcp_server",
    "ai_agent",
    "data_store",
    "ci_workflow",
    "container_image",
    "config_surface",
)

EXPOSURE_LEVELS = ("public", "internal", "privileged")

SEVERITY_ORDER = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0,
}


def deterministic_id(prefix: str, *parts: str) -> str:
    """Create a deterministic, collision-resistant short identifier."""
    joined = "|".join(str(p) for p in parts)
    digest = hashlib.sha256(joined.encode("utf-8")).hexdigest()[:10]
    return f"{prefix}_{digest}"


@dataclass(frozen=True)
class AssetNode:
    """A concrete, statically discovered application or infrastructure surface."""

    id: str
    asset_type: str
    name: str
    file: str
    line: int
    trust_zone: str
    exposure: str
    parent_id: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class AssetEdge:
    """A directed relationship between two assets in the Asset Graph."""

    source: str
    target: str
    relation: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class EvidenceReceipt:
    """An auditable, anchored verification receipt tied to an AssetNode."""

    receipt_id: str
    asset_id: str
    check_id: str
    suite: str
    title: str
    status: str  # PASS | FAIL | UNVERIFIED
    severity: str  # critical | high | medium | low | info
    file: str
    line: int
    evidence: str
    blast_radius: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class AtlasSummary:
    """Executive posture metrics computed from the dual-graph model."""

    total_assets: int
    covered_assets: int
    blind_spot_count: int
    asset_coverage_pct: float
    total_receipts: int
    passing_receipts: int
    failing_receipts: int
    unverified_receipts: int
    hardening_pass_rate_pct: float
    posture_score: int
    grade: str
    severity_counts: dict[str, int]
    suite_failures: dict[str, int]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AtlasReport:
    """Complete dual-graph Asset + Evidence Coverage Atlas report."""

    tool: str
    version: str
    target: str
    generated_at: str
    assets: list[AssetNode]
    edges: list[AssetEdge]
    receipts: list[EvidenceReceipt]
    blind_spots: list[str]
    summary: AtlasSummary

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": self.tool,
            "version": self.version,
            "target": self.target,
            "generated_at": self.generated_at,
            "summary": self.summary.to_dict(),
            "blind_spots": list(self.blind_spots),
            "assets": [a.to_dict() for a in self.assets],
            "edges": [e.to_dict() for e in self.edges],
            "receipts": [r.to_dict() for r in self.receipts],
        }
