"""Defences Atlas — Offline Dual-Graph Asset & Evidence Coverage Atlas."""

from .models import (
    AssetEdge,
    AssetNode,
    AtlasReport,
    AtlasSummary,
    EvidenceReceipt,
)
from .assets import discover_assets
from .verifier import build_atlas_report, verify_assets

__all__ = [
    "AssetEdge",
    "AssetNode",
    "AtlasReport",
    "AtlasSummary",
    "EvidenceReceipt",
    "discover_assets",
    "verify_assets",
    "build_atlas_report",
]

__version__ = "1.0.0"
