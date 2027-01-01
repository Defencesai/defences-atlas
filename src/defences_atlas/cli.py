"""Command-line interface for Defences Atlas."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys
import tempfile

from . import __version__
from .demo_project import materialize_demo_project
from .hud import render_hud_html
from .models import SEVERITY_ORDER
from .reports import (
    render_json,
    render_markdown_signoff,
    render_sarif,
    write_text,
)
from .verifier import build_atlas_report


def _print_summary(report, out_paths: list[str]) -> None:
    s = report.summary
    print(f"DEFENCES ATLAS v{report.version} — Target: {report.target}")
    print("-" * 64)
    print(f"Posture Score       : {s.posture_score}/100 (Grade {s.grade})")
    print(f"Asset Coverage      : {s.asset_coverage_pct}% ({s.covered_assets}/{s.total_assets} assets anchored)")
    print(f"Hardening Pass Rate : {s.hardening_pass_rate_pct}% ({s.passing_receipts} PASS / {s.failing_receipts} FAIL)")
    print(
        f"Failed by Severity  : critical={s.severity_counts['critical']} "
        f"high={s.severity_counts['high']} medium={s.severity_counts['medium']} "
        f"low={s.severity_counts['low']}"
    )
    print(f"Blind Spots         : {s.blind_spot_count}")
    if out_paths:
        print("Artifacts Written   :")
        for p in out_paths:
            print(f"  - {p}")


def _evaluate_gates(report, fail_on: str | None, min_coverage: float | None) -> list[str]:
    reasons: list[str] = []
    if fail_on:
        threshold = SEVERITY_ORDER[fail_on]
        hits = [
            r
            for r in report.receipts
            if r.status == "FAIL" and SEVERITY_ORDER.get(r.severity, 0) >= threshold
        ]
        if hits:
            reasons.append(
                f"Gate --fail-on {fail_on} triggered: {len(hits)} failing receipt(s) at or above '{fail_on}'."
            )
    if min_coverage is not None and report.summary.asset_coverage_pct < min_coverage:
        reasons.append(
            f"Gate --min-coverage {min_coverage}% triggered: actual coverage is {report.summary.asset_coverage_pct}%."
        )
    return reasons


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="defences-atlas",
        description="Offline dual-graph Asset & Evidence Coverage Atlas with God's-Eye Command HUD (Defences.ai).",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_demo = sub.add_parser("demo", help="Run Atlas on the built-in multi-service AI + Web + MCP + Docker + CI demo project.")
    p_demo.add_argument("--out", default="atlas-demo", help="Output directory for HUD, JSON, SARIF, and Markdown sign-off.")

    p_scan = sub.add_parser("scan", help="Statically scan a local repository and emit dual-graph receipts & HUD.")
    p_scan.add_argument("path", help="Path to local repository directory to scan.")
    p_scan.add_argument("--out", help="Write interactive God's-Eye HTML HUD to this path (e.g., atlas-hud.html).")
    p_scan.add_argument("--json", dest="json_out", help="Write full dual-graph JSON report to this path.")
    p_scan.add_argument("--sarif", dest="sarif_out", help="Write SARIF 2.1.0 report to this path.")
    p_scan.add_argument("--md", dest="md_out", help="Write Markdown Pre-Ship Sign-Off report to this path.")
    p_scan.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low"],
        default=None,
        help="Exit with code 2 if any failing receipt is at or above this severity.",
    )
    p_scan.add_argument(
        "--min-coverage",
        type=float,
        default=None,
        help="Exit with code 2 if asset coverage percentage is below this threshold.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "demo":
        out_dir = Path(args.out).resolve()
        out_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="defences-atlas-demo-") as tmp:
            demo_root = materialize_demo_project(Path(tmp) / "acme-ai-platform")
            report = build_atlas_report(demo_root)
        hud_path = write_text(out_dir / "atlas-hud.html", render_hud_html(report))
        json_path = write_text(out_dir / "atlas.json", render_json(report))
        sarif_path = write_text(out_dir / "atlas.sarif", render_sarif(report))
        md_path = write_text(out_dir / "signoff.md", render_markdown_signoff(report))
        _print_summary(report, [str(hud_path), str(json_path), str(sarif_path), str(md_path)])
        return 0

    if args.command == "scan":
        target = Path(args.path)
        if not target.exists() or not target.is_dir():
            print(f"Error: scan path does not exist or is not a directory: {target}", file=sys.stderr)
            return 1
        report = build_atlas_report(target)
        written: list[str] = []
        if args.out:
            written.append(str(write_text(args.out, render_hud_html(report))))
        if args.json_out:
            written.append(str(write_text(args.json_out, render_json(report))))
        if args.sarif_out:
            written.append(str(write_text(args.sarif_out, render_sarif(report))))
        if args.md_out:
            written.append(str(write_text(args.md_out, render_markdown_signoff(report))))
        _print_summary(report, written)

        gate_failures = _evaluate_gates(report, args.fail_on, args.min_coverage)
        if gate_failures:
            for msg in gate_failures:
                print(f"CI GATE FAILED: {msg}", file=sys.stderr)
            return 2
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
