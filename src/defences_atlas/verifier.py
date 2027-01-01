"""Evidence-Backed Defensive Verifier for Defences Atlas.

Anchors concrete defensive hardening checks onto Asset Graph nodes so every
PASS and FAIL carries an auditable receipt with exact file:line, sanitized
evidence, blast radius, and copy-paste remediation.
"""

from __future__ import annotations

from collections import deque
from datetime import datetime, timezone
from pathlib import Path
import re
from typing import Iterable

from .assets import discover_assets
from .models import (
    AssetEdge,
    AssetNode,
    AtlasReport,
    AtlasSummary,
    EvidenceReceipt,
    deterministic_id,
)

# High-confidence secret patterns (matched values are ALWAYS redacted in receipts)
SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("OpenAI/Stripe-style API key", re.compile(r"\b(sk-(?:live|proj|test)?-?[A-Za-z0-9_-]{16,})\b")),
    ("GitHub personal access token", re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{20,})\b")),
    ("AWS access key ID", re.compile(r"\b(AKIA[0-9A-Z]{16})\b")),
    ("Google API key", re.compile(r"\b(AIza[0-9A-Za-z_-]{25,})\b")),
    ("Slack token", re.compile(r"\b(xox[baprs]-[0-9A-Za-z-]{16,})\b")),
    ("Private key block", re.compile(r"(-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)")),
    (
        "Hardcoded credential assignment",
        re.compile(
            r'''(?i)\b(?:api_key|secret_key|jwt_secret|db_password|password|access_token)\s*[:=]\s*['"]([A-Za-z0-9_!@#$%^&*+=/.:-]{12,})['"]'''
        ),
    ),
]

PLACEHOLDER_TOKENS = (
    "changeme",
    "example",
    "your_",
    "placeholder",
    "replace_me",
    "dummy",
    "test_only",
    "xxxx",
    "****",
    "<your",
    "$" + "{",
    "os.environ",
    "process.env",
)

INSECURE_HTTP_RE = re.compile(
    r'''http://(?!localhost\b|127\.0\.0\.1\b|0\.0\.0\.0\b|example\.com\b|schema\.org\b|www\.w3\.org\b)[a-zA-Z0-9.-]+(?::\d+)?(?:/[^\s'"\x60)]*)?'''
)

HIGH_RISK_TOOL_RE = re.compile(
    r"\b(shell|bash|exec|subprocess\.run|os\.system|stripe|payment|transfer|wire_funds|drop_table|delete_all|sql_exec|run_command)\b",
    re.IGNORECASE,
)

APPROVAL_GATE_RE = re.compile(
    r"\b(require_approval|human_in_the_loop|approval_required|confirm_action|request_approval|requireApproval|hitl_gate)\b",
    re.IGNORECASE,
)

INJECTION_GUARD_RE = re.compile(
    r"\b(prompt_guard|sanitize_untrusted|untrusted_delimiter|fence_untrusted|injection_filter|validate_tool_output|guardrail|isolate_untrusted)\b",
    re.IGNORECASE,
)

DEBUG_TRUE_RE = re.compile(
    r"(?:\bdebug\s*=\s*True\b|\bDEBUG\s*=\s*(?:true|1)\b|app\.run\([^)]*debug\s*=\s*True)",
    re.IGNORECASE,
)

WILDCARD_CORS_RE = re.compile(
    r'''(?:allow_origins\s*=\s*\[\s*['"]\*['"]\s*\]|origin\s*:\s*['"]\*['"]|Access-Control-Allow-Origin\s+\*)''',
    re.IGNORECASE,
)

CORS_CREDENTIALS_RE = re.compile(
    r"(?:allow_credentials\s*=\s*True|credentials\s*:\s*true|Access-Control-Allow-Credentials\s+true)",
    re.IGNORECASE,
)

GH_USES_RE = re.compile(r"^\s*-?\s*uses:\s*([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)?)@(\S+)")
SHA40_RE = re.compile(r"^[0-9a-f]{40}$")

LOCKFILES = {
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "bun.lockb",
    "bun.lock",
    "poetry.lock",
    "uv.lock",
    "Pipfile.lock",
    "requirements.lock",
}


def sanitize_evidence(line: str, secret_value: str | None = None) -> str:
    """Return a clean, compact, secret-redacted evidence line."""
    cleaned = line.strip()
    if secret_value:
        if len(secret_value) > 8:
            masked = f"{secret_value[:4]}****...****{secret_value[-4:]}"
        else:
            masked = "****REDACTED****"
        cleaned = cleaned.replace(secret_value, masked)
    # Also sweep any known high-confidence token formats defensively
    for _, pat in SECRET_PATTERNS[:5]:
        cleaned = pat.sub(lambda m: f"{m.group(1)[:4]}****REDACTED****", cleaned)
    if len(cleaned) > 160:
        cleaned = cleaned[:157] + "..."
    return cleaned


def _compute_downstream_counts(assets: list[AssetNode], edges: list[AssetEdge]) -> dict[str, int]:
    adj: dict[str, list[str]] = {a.id: [] for a in assets}
    for e in edges:
        adj.setdefault(e.source, []).append(e.target)
    counts: dict[str, int] = {}
    for asset in assets:
        visited: set[str] = {asset.id}
        q: deque[str] = deque([asset.id])
        while q:
            cur = q.popleft()
            for nxt in adj.get(cur, ()):
                if nxt not in visited:
                    visited.add(nxt)
                    q.append(nxt)
        counts[asset.id] = max(0, len(visited) - 1)
    return counts


def _blast_label(asset: AssetNode, downstream: int, impact: str) -> str:
    if downstream > 0:
        return f"{impact} ({asset.exposure} surface; {downstream} linked downstream asset{'s' if downstream != 1 else ''})"
    return f"{impact} ({asset.exposure} surface in {asset.trust_zone} zone)"


def _read_lines(root: Path, rel_file: str, cache: dict[str, list[str]]) -> list[str]:
    if rel_file not in cache:
        try:
            cache[rel_file] = (root / rel_file).read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            cache[rel_file] = []
    return cache[rel_file]


def _make_receipt(
    *,
    asset: AssetNode,
    check_id: str,
    suite: str,
    title: str,
    status: str,
    severity: str,
    line: int,
    evidence: str,
    blast_radius: str,
    remediation: str,
) -> EvidenceReceipt:
    rid = deterministic_id("rcpt", asset.id, check_id, str(line), status)
    return EvidenceReceipt(
        receipt_id=rid,
        asset_id=asset.id,
        check_id=check_id,
        suite=suite,
        title=title,
        status=status,
        severity=severity,
        file=asset.file,
        line=max(1, line),
        evidence=evidence,
        blast_radius=blast_radius,
        remediation=remediation,
    )


def _check_route_endpoint(
    asset: AssetNode,
    lines: list[str],
    downstream: int,
) -> list[EvidenceReceipt]:
    receipts: list[EvidenceReceipt] = []
    path = str(asset.metadata.get("path", ""))
    method = str(asset.metadata.get("method", "GET")).upper()
    has_auth = bool(asset.metadata.get("has_auth", False))
    line_text = lines[asset.line - 1] if 0 < asset.line <= len(lines) else asset.name

    lowered_path = path.lower()
    is_health = any(h in lowered_path for h in ("/health", "/ready", "/live", "/ping", "/status", "/docs", "/openapi"))
    is_admin_or_debug = any(t in lowered_path for t in ("/admin", "/debug", "/internal", "/_debug", "/metrics"))

    if is_admin_or_debug and not has_auth:
        receipts.append(
            _make_receipt(
                asset=asset,
                check_id="AUTH-002",
                suite="AUTH",
                title="Unguarded admin or debug route exposed",
                status="FAIL",
                severity="critical",
                line=asset.line,
                evidence=sanitize_evidence(line_text),
                blast_radius=_blast_label(asset, downstream, "Direct administrative or diagnostic surface exposure"),
                remediation="Require strong role-based auth middleware (e.g., Depends(require_admin)) or disable debug routes in production.",
            )
        )
    elif not is_health:
        if has_auth:
            receipts.append(
                _make_receipt(
                    asset=asset,
                    check_id="AUTH-001",
                    suite="AUTH",
                    title="API endpoint protected by authentication boundary",
                    status="PASS",
                    severity="info",
                    line=asset.line,
                    evidence=sanitize_evidence(line_text),
                    blast_radius=_blast_label(asset, downstream, "Verified authenticated route"),
                    remediation="No action required; keep auth guard enforced in CI.",
                )
            )
        else:
            sev = "high" if method in {"POST", "PUT", "PATCH", "DELETE"} else "medium"
            receipts.append(
                _make_receipt(
                    asset=asset,
                    check_id="AUTH-001",
                    suite="AUTH",
                    title="Public API endpoint missing authentication middleware",
                    status="FAIL",
                    severity=sev,
                    line=asset.line,
                    evidence=sanitize_evidence(line_text),
                    blast_radius=_blast_label(asset, downstream, f"Unauthenticated {method} access to {path}"),
                    remediation="Attach an explicit auth dependency/middleware (e.g., Depends(require_auth) or requireAuth) to this route.",
                )
            )
    return receipts


def _check_auth_boundary(asset: AssetNode, lines: list[str], downstream: int) -> list[EvidenceReceipt]:
    text = "\n".join(lines)
    line_text = lines[asset.line - 1] if 0 < asset.line <= len(lines) else asset.name
    if re.search(r'''algorithms\s*=\s*\[?['"]none['"]''', text, re.IGNORECASE):
        return [
            _make_receipt(
                asset=asset,
                check_id="AUTH-003",
                suite="AUTH",
                title="Weak JWT algorithm ('none') permitted in auth boundary",
                status="FAIL",
                severity="critical",
                line=asset.line,
                evidence=sanitize_evidence(line_text),
                blast_radius=_blast_label(asset, downstream, "Authentication bypass via unsigned tokens"),
                remediation="Restrict JWT verification to strong explicit algorithms such as ['RS256'] or ['EdDSA'].",
            )
        ]
    return [
        _make_receipt(
            asset=asset,
            check_id="AUTH-003",
            suite="AUTH",
            title="Authentication boundary verified without 'none' algorithm",
            status="PASS",
            severity="info",
            line=asset.line,
            evidence=sanitize_evidence(line_text),
            blast_radius=_blast_label(asset, downstream, "Verified auth enforcement boundary"),
            remediation="No action required.",
        )
    ]


def _check_mcp_server(asset: AssetNode, lines: list[str], downstream: int) -> list[EvidenceReceipt]:
    receipts: list[EvidenceReceipt] = []
    meta = asset.metadata
    auto_approve = [str(x) for x in (meta.get("autoApprove") or [])]
    perms = [str(x) for x in (meta.get("permissions") or [])]
    tools = [str(x) for x in (meta.get("tools") or [])]
    args = [str(x) for x in (meta.get("args") or [])]
    require_approval = bool(meta.get("requireApproval", False))
    line_text = lines[asset.line - 1] if 0 < asset.line <= len(lines) else asset.name

    has_wildcard = (
        "*" in auto_approve
        or "*" in perms
        or "allow_all" in [p.lower() for p in perms]
        or any(a in {"/", "/*"} for a in args)
    )
    if has_wildcard:
        receipts.append(
            _make_receipt(
                asset=asset,
                check_id="AGENT-001",
                suite="AGENT",
                title="MCP server granted wildcard or unrestricted permissions",
                status="FAIL",
                severity="critical",
                line=asset.line,
                evidence=sanitize_evidence(f'{line_text} (autoApprove={auto_approve}, permissions={perms})'),
                blast_radius=_blast_label(asset, downstream, "Unrestricted tool invocation across MCP server"),
                remediation='Replace wildcard "*" in autoApprove/permissions with an explicit allowlist of read-only tools and scoped paths.',
            )
        )
    else:
        receipts.append(
            _make_receipt(
                asset=asset,
                check_id="AGENT-001",
                suite="AGENT",
                title="MCP server uses least-privilege scoped permissions",
                status="PASS",
                severity="info",
                line=asset.line,
                evidence=sanitize_evidence(line_text),
                blast_radius=_blast_label(asset, downstream, "Scoped MCP tool boundary"),
                remediation="No action required.",
            )
        )

    combined = " ".join([meta.get("server_name", ""), meta.get("command", ""), *args, *tools, *perms])
    if HIGH_RISK_TOOL_RE.search(combined) and not require_approval:
        receipts.append(
            _make_receipt(
                asset=asset,
                check_id="AGENT-002",
                suite="AGENT",
                title="High-risk MCP server lacks human-in-the-loop approval gate",
                status="FAIL",
                severity="high",
                line=asset.line,
                evidence=sanitize_evidence(f"{asset.name} exposes privileged shell/payment/DB capability without requireApproval"),
                blast_radius=_blast_label(asset, downstream, "Autonomous execution of irreversible side effects"),
                remediation='Set "requireApproval": true and remove destructive tools from "autoApprove" in .mcp.json.',
            )
        )
    return receipts


def _check_ai_agent(asset: AssetNode, lines: list[str], downstream: int) -> list[EvidenceReceipt]:
    receipts: list[EvidenceReceipt] = []
    text = "\n".join(lines)

    # Check high-risk tool calls without approval gate
    risk_line = None
    for idx, l in enumerate(lines, start=1):
        if HIGH_RISK_TOOL_RE.search(l):
            risk_line = (idx, l)
            break

    if risk_line is not None:
        if APPROVAL_GATE_RE.search(text):
            receipts.append(
                _make_receipt(
                    asset=asset,
                    check_id="AGENT-002",
                    suite="AGENT",
                    title="High-risk agent tool protected by human approval gate",
                    status="PASS",
                    severity="info",
                    line=risk_line[0],
                    evidence=sanitize_evidence(risk_line[1]),
                    blast_radius=_blast_label(asset, downstream, "Approved execution boundary"),
                    remediation="No action required.",
                )
            )
        else:
            receipts.append(
                _make_receipt(
                    asset=asset,
                    check_id="AGENT-002",
                    suite="AGENT",
                    title="AI agent invokes shell/payment/DB tool without approval gate",
                    status="FAIL",
                    severity="high",
                    line=risk_line[0],
                    evidence=sanitize_evidence(risk_line[1]),
                    blast_radius=_blast_label(asset, downstream, "Unapproved autonomous execution of high-impact action"),
                    remediation="Wrap high-risk tools behind an explicit human-in-the-loop approval gate (e.g., require_approval=True).",
                )
            )

    # Check prompt-injection isolation boundary
    if INJECTION_GUARD_RE.search(text):
        receipts.append(
            _make_receipt(
                asset=asset,
                check_id="AGENT-003",
                suite="AGENT",
                title="AI agent enforces prompt-injection isolation boundary",
                status="PASS",
                severity="info",
                line=asset.line,
                evidence=sanitize_evidence(lines[asset.line - 1] if asset.line <= len(lines) else asset.name),
                blast_radius=_blast_label(asset, downstream, "Untrusted tool/user data fenced before prompt assembly"),
                remediation="No action required.",
            )
        )
    else:
        receipts.append(
            _make_receipt(
                asset=asset,
                check_id="AGENT-003",
                suite="AGENT",
                title="AI agent missing prompt-injection isolation boundary",
                status="FAIL",
                severity="medium",
                line=asset.line,
                evidence=sanitize_evidence(lines[asset.line - 1] if asset.line <= len(lines) else asset.name),
                blast_radius=_blast_label(asset, downstream, "Untrusted external/tool content can steer agent actions"),
                remediation="Wrap untrusted inputs/tool outputs with explicit delimiter fencing and validate tool arguments against a strict schema.",
            )
        )
    return receipts


def _check_service_and_web(asset: AssetNode, lines: list[str], downstream: int) -> list[EvidenceReceipt]:
    receipts: list[EvidenceReceipt] = []
    text = "\n".join(lines)

    # Wildcard CORS + credentials
    cors_line = None
    for idx, l in enumerate(lines, start=1):
        if WILDCARD_CORS_RE.search(l):
            cors_line = (idx, l)
            break
    if cors_line and CORS_CREDENTIALS_RE.search(text):
        receipts.append(
            _make_receipt(
                asset=asset,
                check_id="WEB-002",
                suite="WEB",
                title="Wildcard CORS ('*') combined with credentials enabled",
                status="FAIL",
                severity="high",
                line=cors_line[0],
                evidence=sanitize_evidence(cors_line[1]),
                blast_radius=_blast_label(asset, downstream, "Cross-origin credentialed API exposure"),
                remediation="Replace allow_origins=['*'] with an explicit list of trusted frontend origins.",
            )
        )

    # Debug mode enabled
    for idx, l in enumerate(lines, start=1):
        if DEBUG_TRUE_RE.search(l):
            receipts.append(
                _make_receipt(
                    asset=asset,
                    check_id="WEB-004",
                    suite="WEB",
                    title="Debug mode hardcoded to True in application service",
                    status="FAIL",
                    severity="medium",
                    line=idx,
                    evidence=sanitize_evidence(l),
                    blast_radius=_blast_label(asset, downstream, "Verbose stack traces and interactive debugger exposure"),
                    remediation="Default debug mode to False and enable only via explicit local development environment configuration.",
                )
            )
            break

    # Insecure external HTTP URL
    for idx, l in enumerate(lines, start=1):
        m = INSECURE_HTTP_RE.search(l)
        if m:
            receipts.append(
                _make_receipt(
                    asset=asset,
                    check_id="WEB-003",
                    suite="WEB",
                    title="Plaintext http:// external endpoint configured",
                    status="FAIL",
                    severity="medium",
                    line=idx,
                    evidence=sanitize_evidence(l),
                    blast_radius=_blast_label(asset, downstream, "Unencrypted transport vulnerable to interception/tampering"),
                    remediation="Upgrade external service URLs to https:// with TLS certificate verification enabled.",
                )
            )
            break

    # Secrets check inside service file
    receipts.extend(_check_secrets_in_lines(asset, lines, downstream))
    return receipts


def _check_proxy_config(asset: AssetNode, lines: list[str], downstream: int) -> list[EvidenceReceipt]:
    text = "\n".join(lines)
    required_headers = [
        "Content-Security-Policy",
        "Strict-Transport-Security",
        "X-Frame-Options",
    ]
    missing = [h for h in required_headers if h.lower() not in text.lower()]
    if missing:
        return [
            _make_receipt(
                asset=asset,
                check_id="WEB-001",
                suite="WEB",
                title=f"Reverse proxy missing security headers: {', '.join(missing)}",
                status="FAIL",
                severity="medium",
                line=asset.line,
                evidence=sanitize_evidence(f"{asset.file} missing {', '.join(missing)}"),
                blast_radius=_blast_label(asset, downstream, "Clickjacking, XSS, and TLS downgrade exposure at edge"),
                remediation="Add Content-Security-Policy, Strict-Transport-Security (max-age=31536000; includeSubDomains), and X-Frame-Options: DENY headers.",
            )
        ]
    return [
        _make_receipt(
            asset=asset,
            check_id="WEB-001",
            suite="WEB",
            title="Reverse proxy enforces CSP, HSTS, and X-Frame-Options headers",
            status="PASS",
            severity="info",
            line=asset.line,
            evidence=sanitize_evidence(f"{asset.file} configures CSP, HSTS, and X-Frame-Options"),
            blast_radius=_blast_label(asset, downstream, "Hardened edge transport headers"),
            remediation="No action required.",
        )
    ]


def _check_container(asset: AssetNode, lines: list[str], downstream: int) -> list[EvidenceReceipt]:
    receipts: list[EvidenceReceipt] = []
    base_image = str(asset.metadata.get("base_image", ""))
    has_non_root = bool(asset.metadata.get("has_non_root_user", False))
    from_text = lines[asset.line - 1] if 0 < asset.line <= len(lines) else f"FROM {base_image}"

    issues: list[str] = []
    if base_image.endswith(":latest") or (":" not in base_image and "@" not in base_image and base_image != "scratch"):
        issues.append("unpinned base image tag (:latest or untagged)")
    if not has_non_root:
        issues.append("missing non-root USER instruction")

    if issues:
        receipts.append(
            _make_receipt(
                asset=asset,
                check_id="SUPPLY-001",
                suite="SUPPLY",
                title=f"Container hardening gap: {'; '.join(issues)}",
                status="FAIL",
                severity="high" if not has_non_root else "medium",
                line=asset.line,
                evidence=sanitize_evidence(from_text),
                blast_radius=_blast_label(asset, downstream, "Root container privileges or unpinned supply-chain drift"),
                remediation="Pin base images to an explicit version or digest (e.g., python:3.12-slim@sha256:...) and add a non-root USER appuser.",
            )
        )
    else:
        receipts.append(
            _make_receipt(
                asset=asset,
                check_id="SUPPLY-001",
                suite="SUPPLY",
                title="Container image pinned and configured with non-root USER",
                status="PASS",
                severity="info",
                line=asset.line,
                evidence=sanitize_evidence(from_text),
                blast_radius=_blast_label(asset, downstream, "Hardened container runtime"),
                remediation="No action required.",
            )
        )
    return receipts


def _check_ci_workflow(asset: AssetNode, lines: list[str], downstream: int) -> list[EvidenceReceipt]:
    receipts: list[EvidenceReceipt] = []
    text = "\n".join(lines)

    # Check permissions block
    perm_match = re.search(r"^\s*permissions:\s*(.*)$", text, re.MULTILINE)
    if perm_match and "write-all" in perm_match.group(1):
        line_no = text[: perm_match.start()].count("\n") + 1
        receipts.append(
            _make_receipt(
                asset=asset,
                check_id="SUPPLY-002",
                suite="SUPPLY",
                title="GitHub Actions workflow uses overly broad 'permissions: write-all'",
                status="FAIL",
                severity="critical",
                line=line_no,
                evidence=sanitize_evidence(lines[line_no - 1]),
                blast_radius=_blast_label(asset, downstream, "Compromised CI step can push code, releases, and packages"),
                remediation="Set top-level permissions: { contents: read } and grant minimal job-level permissions only where required.",
            )
        )
    elif not perm_match:
        receipts.append(
            _make_receipt(
                asset=asset,
                check_id="SUPPLY-002",
                suite="SUPPLY",
                title="GitHub Actions workflow missing explicit least-privilege permissions block",
                status="FAIL",
                severity="medium",
                line=1,
                evidence=sanitize_evidence(f"{asset.file} omits top-level permissions:"),
                blast_radius=_blast_label(asset, downstream, "Inherits default repository GITHUB_TOKEN scope"),
                remediation="Add explicit top-level permissions (contents: read) to the workflow.",
            )
        )
    else:
        line_no = text[: perm_match.start()].count("\n") + 1
        receipts.append(
            _make_receipt(
                asset=asset,
                check_id="SUPPLY-002",
                suite="SUPPLY",
                title="GitHub Actions workflow defines scoped permissions",
                status="PASS",
                severity="info",
                line=line_no,
                evidence=sanitize_evidence(lines[line_no - 1]),
                blast_radius=_blast_label(asset, downstream, "Scoped CI token privileges"),
                remediation="No action required.",
            )
        )

    # Check third-party actions pinning
    unpinned: list[tuple[int, str, str]] = []
    for idx, l in enumerate(lines, start=1):
        m = GH_USES_RE.match(l)
        if m:
            action_repo, ref = m.group(1), m.group(2)
            is_first_party = action_repo.startswith(("actions/", "github/"))
            if not is_first_party and not SHA40_RE.match(ref):
                unpinned.append((idx, l, ref))

    if unpinned:
        idx, line_text, ref = unpinned[0]
        sev = "high" if ref in {"main", "master", "HEAD"} else "medium"
        receipts.append(
            _make_receipt(
                asset=asset,
                check_id="SUPPLY-003",
                suite="SUPPLY",
                title="Third-party GitHub Action is not pinned to a full 40-char commit SHA",
                status="FAIL",
                severity=sev,
                line=idx,
                evidence=sanitize_evidence(line_text),
                blast_radius=_blast_label(asset, downstream, "Mutable upstream action tag can execute arbitrary code in CI"),
                remediation="Pin third-party actions to an immutable 40-character commit SHA (e.g., org/action@<40-char-sha> # vX.Y.Z).",
            )
        )
    else:
        receipts.append(
            _make_receipt(
                asset=asset,
                check_id="SUPPLY-003",
                suite="SUPPLY",
                title="Workflow actions are first-party or pinned to immutable commit SHAs",
                status="PASS",
                severity="info",
                line=1,
                evidence=sanitize_evidence(f"{asset.file} action references verified"),
                blast_radius=_blast_label(asset, downstream, "Supply-chain pinned workflow actions"),
                remediation="No action required.",
            )
        )
    return receipts


def _check_config_surface(
    root: Path,
    asset: AssetNode,
    lines: list[str],
    downstream: int,
) -> list[EvidenceReceipt]:
    kind = str(asset.metadata.get("kind", ""))
    filename = str(asset.metadata.get("filename", Path(asset.file).name))
    if kind == "reverse_proxy":
        return _check_proxy_config(asset, lines, downstream)

    receipts: list[EvidenceReceipt] = []
    if kind == "env_file":
        is_example = any(tok in filename.lower() for tok in ("example", "sample", "template"))
        secret_receipts = _check_secrets_in_lines(asset, lines, downstream)
        if not is_example:
            receipts.append(
                _make_receipt(
                    asset=asset,
                    check_id="SEC-002",
                    suite="SEC",
                    title="Committed non-example .env file in repository",
                    status="FAIL",
                    severity="high",
                    line=1,
                    evidence=sanitize_evidence(f"Committed environment file: {asset.file}"),
                    blast_radius=_blast_label(asset, downstream, "Live credentials and environment secrets committed to VCS"),
                    remediation="Remove the .env file from Git history, add .env* (except .env.example) to .gitignore, and rotate exposed keys.",
                )
            )
        else:
            if not secret_receipts:
                receipts.append(
                    _make_receipt(
                        asset=asset,
                        check_id="SEC-002",
                        suite="SEC",
                        title="Environment template (.env.example) contains no live secrets",
                        status="PASS",
                        severity="info",
                        line=1,
                        evidence=sanitize_evidence(f"Template verified clean: {asset.file}"),
                        blast_radius=_blast_label(asset, downstream, "Clean configuration template"),
                        remediation="No action required.",
                    )
                )
        receipts.extend(secret_receipts)
        return receipts

    if kind == "package_manifest":
        parent_dir = (root / asset.file).parent
        has_lock = any((parent_dir / lf).exists() for lf in LOCKFILES) or any((root / lf).exists() for lf in LOCKFILES)
        if filename == "package.json" and not has_lock:
            receipts.append(
                _make_receipt(
                    asset=asset,
                    check_id="SUPPLY-004",
                    suite="SUPPLY",
                    title="Node package.json missing committed lockfile for deterministic builds",
                    status="FAIL",
                    severity="low",
                    line=1,
                    evidence=sanitize_evidence(f"No package-lock.json/pnpm-lock.yaml/yarn.lock next to {asset.file}"),
                    blast_radius=_blast_label(asset, downstream, "Unpinned transitive dependency resolution"),
                    remediation="Commit package-lock.json, pnpm-lock.yaml, or yarn.lock and install with npm ci in CI.",
                )
            )
        else:
            receipts.append(
                _make_receipt(
                    asset=asset,
                    check_id="SUPPLY-004",
                    suite="SUPPLY",
                    title="Package manifest dependency posture checked",
                    status="PASS",
                    severity="info",
                    line=1,
                    evidence=sanitize_evidence(f"Manifest checked: {asset.file}"),
                    blast_radius=_blast_label(asset, downstream, "Tracked dependency manifest"),
                    remediation="No action required.",
                )
            )
    return receipts


def _check_secrets_in_lines(
    asset: AssetNode,
    lines: list[str],
    downstream: int,
) -> list[EvidenceReceipt]:
    receipts: list[EvidenceReceipt] = []
    seen_lines: set[int] = set()
    for idx, line_text in enumerate(lines, start=1):
        stripped = line_text.strip()
        if not stripped or stripped.startswith(("#", "//", "/*", "*")):
            continue
        lowered = stripped.lower()
        if any(tok in lowered for tok in PLACEHOLDER_TOKENS):
            continue
        for label, pat in SECRET_PATTERNS:
            m = pat.search(line_text)
            if m:
                if idx in seen_lines:
                    continue
                seen_lines.add(idx)
                secret_val = m.group(1) if m.lastindex else m.group(0)
                receipts.append(
                    _make_receipt(
                        asset=asset,
                        check_id="SEC-001",
                        suite="SEC",
                        title=f"Hardcoded secret detected ({label})",
                        status="FAIL",
                        severity="critical",
                        line=idx,
                        evidence=sanitize_evidence(line_text, secret_val),
                        blast_radius=_blast_label(asset, downstream, "Direct credential compromise via source repository"),
                        remediation="Revoke and rotate the credential immediately; load secrets from a vault or environment variables at runtime.",
                    )
                )
                break
    return receipts


def _compute_summary(
    assets: list[AssetNode],
    receipts: list[EvidenceReceipt],
) -> tuple[list[str], AtlasSummary]:
    covered_ids = {r.asset_id for r in receipts if r.status in {"PASS", "FAIL"}}
    blind_spots = [a.id for a in assets if a.id not in covered_ids]

    total_assets = len(assets)
    covered_assets = len(covered_ids)
    coverage_pct = round((covered_assets / total_assets) * 100.0, 1) if total_assets else 100.0

    passing = sum(1 for r in receipts if r.status == "PASS")
    failing = sum(1 for r in receipts if r.status == "FAIL")
    unverified = sum(1 for r in receipts if r.status == "UNVERIFIED")
    denom = passing + failing
    pass_rate = round((passing / denom) * 100.0, 1) if denom else 100.0

    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    suite_failures = {"AUTH": 0, "AGENT": 0, "SEC": 0, "WEB": 0, "SUPPLY": 0}
    for r in receipts:
        if r.status == "FAIL":
            sev_counts[r.severity] = sev_counts.get(r.severity, 0) + 1
            suite_failures[r.suite] = suite_failures.get(r.suite, 0) + 1

    # Diminishing-returns posture score (0-100)
    penalty = 0.0
    weights = {"critical": 11.0, "high": 6.5, "medium": 3.5, "low": 1.5}
    for sev, w in weights.items():
        count = sev_counts[sev]
        for i in range(count):
            penalty += w * (0.72 ** i)
    if total_assets > 0 and coverage_pct < 100.0:
        penalty += min(12.0, (100.0 - coverage_pct) * 0.15)

    score = max(0, min(100, int(round(100.0 - penalty))))
    if score >= 95:
        grade = "A+"
    elif score >= 90:
        grade = "A"
    elif score >= 85:
        grade = "A-"
    elif score >= 80:
        grade = "B+"
    elif score >= 75:
        grade = "B"
    elif score >= 70:
        grade = "B-"
    elif score >= 60:
        grade = "C"
    elif score >= 50:
        grade = "D"
    else:
        grade = "F"

    summary = AtlasSummary(
        total_assets=total_assets,
        covered_assets=covered_assets,
        blind_spot_count=len(blind_spots),
        asset_coverage_pct=coverage_pct,
        total_receipts=len(receipts),
        passing_receipts=passing,
        failing_receipts=failing,
        unverified_receipts=unverified,
        hardening_pass_rate_pct=pass_rate,
        posture_score=score,
        grade=grade,
        severity_counts=sev_counts,
        suite_failures=suite_failures,
    )
    return blind_spots, summary


def verify_assets(
    root_path: str | Path,
    assets: Iterable[AssetNode],
    edges: Iterable[AssetEdge],
) -> tuple[list[EvidenceReceipt], list[str], AtlasSummary]:
    """Run all 5 defensive verifier suites anchored to discovered Asset Graph nodes."""
    root = Path(root_path).resolve()
    asset_list = list(assets)
    edge_list = list(edges)
    downstream_counts = _compute_downstream_counts(asset_list, edge_list)
    file_cache: dict[str, list[str]] = {}
    receipts: list[EvidenceReceipt] = []

    for asset in asset_list:
        lines = _read_lines(root, asset.file, file_cache)
        ds = downstream_counts.get(asset.id, 0)

        if asset.asset_type == "route_endpoint":
            receipts.extend(_check_route_endpoint(asset, lines, ds))
        elif asset.asset_type == "auth_boundary":
            receipts.extend(_check_auth_boundary(asset, lines, ds))
        elif asset.asset_type == "mcp_server":
            receipts.extend(_check_mcp_server(asset, lines, ds))
        elif asset.asset_type == "ai_agent":
            receipts.extend(_check_ai_agent(asset, lines, ds))
            receipts.extend(_check_secrets_in_lines(asset, lines, ds))
        elif asset.asset_type == "service":
            receipts.extend(_check_service_and_web(asset, lines, ds))
        elif asset.asset_type == "container_image":
            receipts.extend(_check_container(asset, lines, ds))
        elif asset.asset_type == "ci_workflow":
            receipts.extend(_check_ci_workflow(asset, lines, ds))
        elif asset.asset_type == "config_surface":
            receipts.extend(_check_config_surface(root, asset, lines, ds))
        # Note: data_store nodes without explicit static hardening annotations
        # intentionally surface as Blind Spots so teams verify encryption/RBAC.

    # Deduplicate receipts by receipt_id while preserving deterministic ordering
    dedup: dict[str, EvidenceReceipt] = {}
    for r in receipts:
        dedup.setdefault(r.receipt_id, r)

    ordered_receipts = sorted(
        dedup.values(),
        key=lambda r: (
            0 if r.status == "FAIL" else 1,
            {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get(r.severity, 5),
            r.file,
            r.line,
            r.check_id,
        ),
    )

    blind_spots, summary = _compute_summary(asset_list, ordered_receipts)
    return ordered_receipts, blind_spots, summary


def build_atlas_report(root_path: str | Path) -> AtlasReport:
    """Discover assets and verify all defensive controls in one call."""
    root = Path(root_path).resolve()
    assets, edges = discover_assets(root)
    receipts, blind_spots, summary = verify_assets(root, assets, edges)
    return AtlasReport(
        tool="defences-atlas",
        version="1.0.0",
        target=str(root.name),
        generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        assets=assets,
        edges=edges,
        receipts=receipts,
        blind_spots=blind_spots,
        summary=summary,
    )
