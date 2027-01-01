"""Exporters for Defences Atlas: JSON, SARIF 2.1.0, and Markdown Pre-Ship Sign-Off."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .models import AtlasReport

SARIF_LEVEL_MAP = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}


def render_json(report: AtlasReport) -> str:
    return json.dumps(report.to_dict(), indent=2)


def build_sarif(report: AtlasReport) -> dict[str, Any]:
    """Build a SARIF 2.1.0 document for native GitHub Code Scanning ingestion."""
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for rcpt in report.receipts:
        if rcpt.status != "FAIL":
            continue
        if rcpt.check_id not in rules_map:
            rules_map[rcpt.check_id] = {
                "id": rcpt.check_id,
                "name": rcpt.check_id.replace("-", "_"),
                "shortDescription": {"text": rcpt.title},
                "fullDescription": {"text": f"{rcpt.title}. {rcpt.remediation}"},
                "defaultConfiguration": {"level": SARIF_LEVEL_MAP.get(rcpt.severity, "warning")},
                "properties": {
                    "suite": rcpt.suite,
                    "severity": rcpt.severity,
                    "tags": ["security", "defences-atlas", rcpt.suite.lower()],
                },
            }
        results.append(
            {
                "ruleId": rcpt.check_id,
                "level": SARIF_LEVEL_MAP.get(rcpt.severity, "warning"),
                "message": {
                    "text": (
                        f"{rcpt.title} | Evidence: {rcpt.evidence} | "
                        f"Blast radius: {rcpt.blast_radius} | Fix: {rcpt.remediation}"
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": rcpt.file},
                            "region": {"startLine": max(1, rcpt.line)},
                        }
                    }
                ],
                "properties": {
                    "receipt_id": rcpt.receipt_id,
                    "asset_id": rcpt.asset_id,
                    "suite": rcpt.suite,
                    "severity": rcpt.severity,
                    "blast_radius": rcpt.blast_radius,
                },
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Defences Atlas",
                        "version": report.version,
                        "informationUri": "https://defences.ai",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def render_sarif(report: AtlasReport) -> str:
    return json.dumps(build_sarif(report), indent=2)


def _md_escape(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def render_markdown_signoff(report: AtlasReport) -> str:
    """Render an executive Pre-Ship Security Sign-Off Markdown report."""
    s = report.summary
    asset_by_id = {a.id: a for a in report.assets}
    bt = chr(96)

    lines: list[str] = [
        f"# Defences Atlas — Pre-Ship Security Sign-Off ({bt}{report.target}{bt})",
        "",
        f"- **Generated:** {bt}{report.generated_at}{bt}",
        f"- **Tool:** {bt}defences-atlas v{report.version}{bt} (Offline Dual-Graph Verifier by [Defences.ai](https://defences.ai))",
        f"- **Posture Score:** **{s.posture_score}/100 (Grade {s.grade})**",
        f"- **Asset Coverage:** **{s.asset_coverage_pct}%** ({s.covered_assets}/{s.total_assets} assets anchored with receipts)",
        f"- **Hardening Pass Rate:** **{s.hardening_pass_rate_pct}%** ({s.passing_receipts} PASS / {s.failing_receipts} FAIL)",
        f"- **Blind Spots:** **{s.blind_spot_count}** unverified assets",
        "",
        "## Executive Severity Breakdown",
        "",
        "| Severity | Failed Receipts |",
        "| --- | ---: |",
        f"| Critical | {s.severity_counts.get('critical', 0)} |",
        f"| High | {s.severity_counts.get('high', 0)} |",
        f"| Medium | {s.severity_counts.get('medium', 0)} |",
        f"| Low | {s.severity_counts.get('low', 0)} |",
        "",
        "## Evidence Receipts Ledger",
        "",
        "| Status | Severity | Check | Asset | Location | Sanitized Evidence | Remediation |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]

    for r in report.receipts:
        asset = asset_by_id.get(r.asset_id)
        asset_label = asset.name if asset else r.asset_id
        loc = f"{bt}{r.file}:{r.line}{bt}"
        lines.append(
            f"| **{r.status}** | {bt}{r.severity.upper()}{bt} | {bt}{r.check_id}{bt} | "
            f"{_md_escape(asset_label)} | {loc} | {bt}{_md_escape(r.evidence)}{bt} | {_md_escape(r.remediation)} |"
        )

    lines.extend(["", "## Blind Spots Register (Unverified Assets)", ""])
    if report.blind_spots:
        lines.append("| Asset ID | Type | Name | Location | Trust Zone | Exposure |")
        lines.append("| --- | --- | --- | --- | --- | --- |")
        for bid in report.blind_spots:
            a = asset_by_id.get(bid)
            if a:
                lines.append(
                    f"| {bt}{a.id}{bt} | {bt}{a.asset_type}{bt} | {_md_escape(a.name)} | "
                    f"{bt}{a.file}:{a.line}{bt} | {bt}{a.trust_zone}{bt} | {bt}{a.exposure}{bt} |"
                )
    else:
        lines.append("Zero blind spots — 100% of discovered assets have anchored verification receipts.")

    lines.extend(
        [
            "",
            "---",
            f"_Generated offline by [Defences.ai](https://defences.ai) ({bt}Defencesai/defences-atlas{bt}, MIT). "
            "Need drop-in CI gates, CISO sign-off packs, or a 14-day hardening sprint? "
            "Explore [Datamatix.pro](https://datamatix.pro) & Defences.ai Nexus._",
            "",
        ]
    )
    return "\n".join(lines)


def write_text(path: str | Path, content: str) -> Path:
    dest = Path(path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(content, encoding="utf-8")
    return dest
