# Defences Atlas

[![CI](https://github.com/Defencesai/defences-atlas/actions/workflows/ci.yml/badge.svg)](https://github.com/Defencesai/defences-atlas/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-00E5FF.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-10B981.svg)](https://www.python.org/)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-0%20(Stdlib%20Only)-05090D.svg)](#why-defences-atlas)

**Offline Dual-Graph Asset & Evidence Coverage Atlas with an Interactive God's-Eye Command HUD** — built by [Defences.ai](https://defences.ai).

Defences Atlas statically discovers every security-relevant surface in your AI + Web repository (routes, auth boundaries, MCP servers, AI agents, data stores, Dockerfiles, reverse proxies, and GitHub Actions workflows), anchors deterministic defensive hardening checks onto each asset with **exact `file:line` receipts**, exposes **blind spots**, and renders an offline dark-mode **God's-Eye Spatial Command HUD** plus **SARIF 2.1.0** and **Markdown CISO Pre-Ship Sign-Off** reports.

> **100% Offline, Purely Defensive, Clean-Room MIT.** Zero external packages, zero network calls, zero active probing, zero exploit payloads — safe for air-gapped enterprise repositories and CI/CD pipelines.

---

## 5-Second Quickstart

<!-- quickstart-install-v1 -->
```bash
# Install today directly from GitHub (zero external dependencies)
pip install git+https://github.com/Defencesai/defences-atlas.git

# Or from PyPI once published
pip install defences-atlas
# Instant zero-install run via uvx
uvx defences-atlas --help
```

> **GitHub Action:** Drop `uses: Defencesai/defences-atlas@v1` directly into any workflow (see [`action.yml`](action.yml)). AI coding agents can read [`llms.txt`](llms.txt) for CLI flags and exit codes.


```bash
# Install from source (zero third-party dependencies)
pip install git+https://github.com/Defencesai/defences-atlas.git

# 1. Run the built-in multi-service AI + Web + MCP + Docker + CI demo in 3 seconds
defences-atlas demo --out /tmp/atlas-demo
open /tmp/atlas-demo/atlas-hud.html

# 2. Scan your own repository with CI release gates
defences-atlas scan . \
  --out atlas-hud.html \
  --json atlas.json \
  --sarif atlas.sarif \
  --md signoff.md \
  --fail-on high \
  --min-coverage 80
```

---

## Dual-Graph Architecture (Asset Graph ↔ Evidence Graph)

Most scanners dump flat lists of unanchored alerts while silently ignoring half your attack surface. **Defences Atlas** separates **what exists** from **what has been verified** — and links them with auditable receipts:

```mermaid
flowchart LR
  subgraph AG["1. Static Asset Graph (Topology)"]
    SVC["Service<br/>(FastAPI / Express)"]
    RT["Route Endpoint<br/>(POST /v1/refund)"]
    AUTH["Auth Boundary<br/>(HTTPBearer / JWT)"]
    AGT["AI Agent<br/>(Orchestrator)"]
    MCP["MCP Server<br/>(.mcp.json)"]
    CI["CI Workflow<br/>(.github/workflows)"]
    CTR["Container Image<br/>(Dockerfile)"]
    DB["Data Store<br/>(Blind Spot)"]

    SVC -->|exposes| RT
    SVC -->|protects| AUTH
    SVC -->|orchestrates| AGT
    AGT -->|invokes_mcp| MCP
    CI -->|builds_deploys| CTR
    SVC -->|reads_writes| DB
  end

  subgraph EG["2. Evidence Graph (Anchored Receipts)"]
    R1["AUTH-001 / AUTH-002<br/>PASS or FAIL + file:line"]
    R2["AGENT-001 / AGENT-002 / AGENT-003<br/>Least-Privilege & Approval Gates"]
    R3["SEC-001 / SEC-002<br/>Redacted Secret Hygiene"]
    R4["WEB-001..004<br/>Headers, CORS, TLS, Debug"]
    R5["SUPPLY-001..004<br/>Non-Root, CI Perms, SHA Pinning"]
    BS["AMBER BLIND SPOT<br/>Zero Anchored Receipts"]
  end

  RT -.->|anchor| R1
  MCP -.->|anchor| R2
  AGT -.->|anchor| R2
  SVC -.->|anchor| R3
  SVC -.->|anchor| R4
  CI -.->|anchor| R5
  CTR -.->|anchor| R5
  DB -.->|unverified| BS
```

---

## Defensive Verification Matrix

| Suite | Check IDs | What It Verifies (With Sanitized `file:line` Receipts) |
| --- | --- | --- |
| **Auth & Access** | `AUTH-001`, `AUTH-002`, `AUTH-003` | Unauthenticated public API routes, exposed `/admin` or `/debug` endpoints, weak JWT `none` algorithms |
| **AI & MCP Least-Privilege** | `AGENT-001`, `AGENT-002`, `AGENT-003` | Wildcard MCP `autoApprove: ["*"]` / `permissions: ["*"]`, shell/payment/DB tools without human approval gates, missing prompt-injection isolation boundaries |
| **Secrets Hygiene** | `SEC-001`, `SEC-002` | Hardcoded API keys/tokens (auto-redacted in all receipts and HUD), committed non-example `.env` files |
| **Web & Transport** | `WEB-001`–`WEB-004` | Missing CSP/HSTS/X-Frame-Options headers in Nginx/Caddy, wildcard CORS (`*`) with credentials, plaintext `http://` external endpoints, `debug=True` |
| **Container & CI/CD** | `SUPPLY-001`–`SUPPLY-004` | Dockerfiles running as `root` or using `:latest`, GitHub Actions `permissions: write-all`, unpinned third-party actions, missing lockfiles |

---

## GitHub Actions CI Release Gate Example

Drop this workflow into `.github/workflows/defences-atlas.yml` to block risky PRs and upload SARIF findings natively to **GitHub Code Scanning**:

```yaml
name: Defences Atlas Security Gate

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write

jobs:
  atlas:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install git+https://github.com/Defencesai/defences-atlas.git
      - name: Run Defences Atlas Gate
        run: |
          defences-atlas scan . \
            --out atlas-hud.html \
            --sarif atlas.sarif \
            --md signoff.md \
            --fail-on high \
            --min-coverage 80
      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: atlas.sarif
```

---

## Open-Core & Commercial Upgrade Path

Defences Atlas is **100% MIT open-source** for offline pre-ship verification. When your team is ready for drop-in enterprise policy packs, CISO sign-off kits, or real-time inline runtime protection across production AI agent swarms:

| Tier | Offering | Price (3-6-9 Standard) | Where |
| --- | --- | --- | --- |
| **Open-Core CLI** | `defences-atlas` offline dual-graph scanner, HUD, SARIF, CI gates | **$0 (MIT)** | [GitHub](https://github.com/Defencesai/defences-atlas) |
| **DMX-20 Solo Kit** | AI App & Agent Pre-Ship Security Command Kit (CI workflows, MCP policies, CISO templates) | **$63** | [Datamatix.pro](https://datamatix.pro) |
| **DMX-20 Team Kit** | Multi-repo policy packs, SOC2 receipt sign-off templates & team license | **$189** | [Datamatix.pro](https://datamatix.pro) |
| **DMX-20 Enterprise Kit** | Org-wide CI gate library + custom rule pack blueprint | **$594** | [Datamatix.pro](https://datamatix.pro) |
| **Nexus Team / Scale** | Inline runtime blocking, human-in-the-loop approvals & tamper-evident audit ledgers | **$297 – $999/mo** | [Defences.ai](https://defences.ai) |
| **14-Day FDE Hardening Sprint** | Dedicated Forward-Deployed Engineer hardening up to 5 production repos & MCP fleets | **$2,970** | [Defences.ai](https://defences.ai) |
| **Sovereign / 24/7 SOC** | Air-gapped VPC deployment + continuous multi-agent defence command | **$9,990/mo** | [Defences.ai](https://defences.ai) |

---

## License

MIT License — Copyright (c) 2026-2027 [Defences.ai](https://defences.ai). See [LICENSE](LICENSE).
