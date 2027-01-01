"""Interactive God's-Eye Spatial Command HUD for Defences Atlas.

Generates a single, zero-dependency, offline-safe dark-mode HTML file
styled in Defences.ai obsidian (#05090D) + cyber-cyan (#00E5FF).
"""

from __future__ import annotations

import html
import json

from .models import AtlasReport


def _safe_json_for_script(payload: dict) -> str:
    return json.dumps(payload).replace("</", "<\\/")


def render_hud_html(report: AtlasReport) -> str:
    """Render the self-contained interactive God's-Eye Command HUD HTML."""
    data_json = _safe_json_for_script(report.to_dict())
    title = html.escape(f"Defences Atlas HUD — {report.target}")
    target_esc = html.escape(report.target)
    gen_esc = html.escape(report.generated_at)
    s = report.summary

    grade_color = "#10B981" if s.posture_score >= 85 else ("#FFB020" if s.posture_score >= 65 else "#FF3B5C")

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>{title}</title>
<style>
  :root {{
    --bg: #05090D;
    --panel: #101C25;
    --panel-alt: #0B141C;
    --border: #1D3142;
    --text: #F5F8FA;
    --muted: #8FA6B8;
    --cyan: #00E5FF;
    --crimson: #FF3B5C;
    --amber: #FFB020;
    --emerald: #10B981;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, monospace;
    background: radial-gradient(circle at 50% 0%, #0C1A26 0%, var(--bg) 60%);
    color: var(--text);
    min-height: 100vh;
  }}
  header {{
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 12px;
    padding: 16px 24px;
    border-bottom: 1px solid var(--border);
    background: rgba(5, 9, 13, 0.92);
    position: sticky;
    top: 0;
    z-index: 20;
    backdrop-filter: blur(8px);
  }}
  .brand {{
    display: flex;
    align-items: center;
    gap: 12px;
  }}
  .brand-dot {{
    width: 12px; height: 12px; border-radius: 50%;
    background: var(--cyan);
    box-shadow: 0 0 12px var(--cyan);
  }}
  .brand h1 {{
    margin: 0;
    font-size: 16px;
    letter-spacing: 0.12em;
    text-transform: uppercase;
  }}
  .brand h1 span {{ color: var(--cyan); }}
  .meta {{ font-size: 12px; color: var(--muted); }}
  .grade-pill {{
    padding: 6px 14px;
    border-radius: 999px;
    border: 1px solid {grade_color};
    color: {grade_color};
    font-weight: 700;
    font-size: 13px;
    letter-spacing: 0.06em;
    background: rgba(16, 28, 37, 0.8);
  }}
  .wrap {{
    max-width: 1440px;
    margin: 0 auto;
    padding: 20px 24px 40px;
  }}
  .kpis {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
    gap: 14px;
    margin-bottom: 18px;
  }}
  .kpi {{
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 14px 16px;
  }}
  .kpi .label {{
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.09em;
    color: var(--muted);
  }}
  .kpi .val {{
    font-size: 28px;
    font-weight: 800;
    margin-top: 6px;
  }}
  .kpi .sub {{ font-size: 12px; color: var(--muted); margin-top: 4px; }}
  .controls {{
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    margin-bottom: 16px;
  }}
  .chips {{ display: flex; flex-wrap: wrap; gap: 8px; }}
  .chip {{
    background: var(--panel);
    border: 1px solid var(--border);
    color: var(--text);
    padding: 7px 13px;
    border-radius: 999px;
    font-size: 12px;
    cursor: pointer;
    transition: all 0.15s ease;
  }}
  .chip:hover {{ border-color: var(--cyan); }}
  .chip.active {{
    background: rgba(0, 229, 255, 0.14);
    border-color: var(--cyan);
    color: var(--cyan);
    font-weight: 600;
  }}
  .search {{
    background: var(--panel-alt);
    border: 1px solid var(--border);
    color: var(--text);
    padding: 8px 14px;
    border-radius: 8px;
    min-width: 260px;
    font-size: 13px;
  }}
  .search:focus {{ outline: none; border-color: var(--cyan); }}
  .grid {{
    display: grid;
    grid-template-columns: 1.45fr 1fr;
    gap: 16px;
    margin-bottom: 20px;
  }}
  @media (max-width: 1024px) {{
    .grid {{ grid-template-columns: 1fr; }}
  }}
  .card {{
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 12px;
    overflow: hidden;
  }}
  .card-head {{
    display: flex;
    justify-content: space-between;
    align-items: center;
    padding: 12px 16px;
    border-bottom: 1px solid var(--border);
    background: var(--panel-alt);
    font-size: 12px;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: var(--cyan);
    font-weight: 700;
  }}
  .legend {{
    display: flex;
    gap: 12px;
    font-size: 11px;
    color: var(--muted);
    text-transform: none;
    letter-spacing: 0;
  }}
  .legend span {{ display: inline-flex; align-items: center; gap: 5px; }}
  .dot {{ width: 9px; height: 9px; border-radius: 50%; display: inline-block; }}
  #radarWrap {{
    position: relative;
    background: radial-gradient(circle at 50% 50%, #0D1D2A 0%, #05090D 75%);
    min-height: 540px;
    display: flex;
    align-items: center;
    justify-content: center;
  }}
  svg#atlasSvg {{ width: 100%; height: 540px; display: block; }}
  .inspector {{
    padding: 16px;
    max-height: 540px;
    overflow-y: auto;
  }}
  .empty-state {{
    color: var(--muted);
    font-size: 13px;
    line-height: 1.6;
    padding: 24px 8px;
  }}
  .badge {{
    display: inline-block;
    padding: 2px 8px;
    border-radius: 4px;
    font-size: 11px;
    font-weight: 700;
    letter-spacing: 0.05em;
    text-transform: uppercase;
  }}
  .b-pass {{ background: rgba(16, 185, 129, 0.16); color: var(--emerald); border: 1px solid rgba(16,185,129,0.4); }}
  .b-fail {{ background: rgba(255, 59, 92, 0.16); color: var(--crimson); border: 1px solid rgba(255,59,92,0.4); }}
  .b-blind {{ background: rgba(255, 176, 32, 0.16); color: var(--amber); border: 1px solid rgba(255,176,32,0.4); }}
  .b-cyan {{ background: rgba(0, 229, 255, 0.12); color: var(--cyan); border: 1px solid rgba(0,229,255,0.35); }}
  .rcpt-box {{
    background: var(--panel-alt);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 12px;
    margin-top: 10px;
  }}
  .rcpt-box pre {{
    margin: 8px 0 0;
    padding: 8px 10px;
    background: #04080C;
    border: 1px solid #162635;
    border-radius: 6px;
    overflow-x: auto;
    font-size: 11.5px;
    color: #CFE6F7;
  }}
  .table-wrap {{ overflow-x: auto; }}
  table {{
    width: 100%;
    border-collapse: collapse;
    font-size: 12.5px;
  }}
  th, td {{
    text-align: left;
    padding: 10px 12px;
    border-bottom: 1px solid var(--border);
    vertical-align: top;
  }}
  th {{
    color: var(--muted);
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    background: var(--panel-alt);
  }}
  tr:hover td {{ background: rgba(0, 229, 255, 0.04); cursor: pointer; }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; color: #AEEBFF; }}
  footer {{
    margin-top: 28px;
    padding: 18px 20px;
    border: 1px solid var(--border);
    border-radius: 10px;
    background: linear-gradient(90deg, rgba(0, 229, 255, 0.08), rgba(16, 28, 37, 0.95));
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 12px;
    font-size: 13px;
  }}
  footer a {{ color: var(--cyan); text-decoration: none; font-weight: 600; }}
  footer a:hover {{ text-decoration: underline; }}
</style>
</head>
<body>
<header>
  <div class="brand">
    <div class="brand-dot"></div>
    <div>
      <h1>DEFENCES.AI <span>// DEFENCES ATLAS</span></h1>
      <div class="meta">Target: <strong>{target_esc}</strong> &middot; Offline Dual-Graph Command HUD &middot; Generated {gen_esc}</div>
    </div>
  </div>
  <div class="grade-pill">POSTURE {s.posture_score}/100 &middot; GRADE {html.escape(s.grade)}</div>
</header>

<div class="wrap">
  <section class="kpis">
    <div class="kpi">
      <div class="label">Posture Score</div>
      <div class="val" style="color:{grade_color}">{s.posture_score}<span style="font-size:15px;color:var(--muted)">/100</span></div>
      <div class="sub">Grade {html.escape(s.grade)} &middot; Pass rate {s.hardening_pass_rate_pct}%</div>
    </div>
    <div class="kpi">
      <div class="label">Asset Coverage</div>
      <div class="val" style="color:var(--cyan)">{s.asset_coverage_pct}%</div>
      <div class="sub">{s.covered_assets} of {s.total_assets} assets anchored</div>
    </div>
    <div class="kpi">
      <div class="label">Receipts Verified</div>
      <div class="val" style="color:var(--emerald)">{s.passing_receipts}</div>
      <div class="sub">{s.total_receipts} total auditable receipts</div>
    </div>
    <div class="kpi">
      <div class="label">Failed Controls</div>
      <div class="val" style="color:var(--crimson)">{s.failing_receipts}</div>
      <div class="sub">Crit: {s.severity_counts.get('critical', 0)} &middot; High: {s.severity_counts.get('high', 0)} &middot; Med: {s.severity_counts.get('medium', 0)}</div>
    </div>
    <div class="kpi">
      <div class="label">Blind Spots</div>
      <div class="val" style="color:var(--amber)">{s.blind_spot_count}</div>
      <div class="sub">Assets with zero anchored receipts</div>
    </div>
  </section>

  <section class="controls">
    <div class="chips" id="filterChips">
      <button class="chip active" data-filter="all">All</button>
      <button class="chip" data-filter="failed">Failed Checks</button>
      <button class="chip" data-filter="blind">Blind Spots</button>
      <button class="chip" data-filter="agent">AI &amp; MCP</button>
      <button class="chip" data-filter="auth">Auth &amp; API</button>
      <button class="chip" data-filter="supply">CI/CD &amp; Containers</button>
    </div>
    <input id="searchBox" class="search" type="search" placeholder="Search asset, check ID, file, or evidence..." />
  </section>

  <section class="grid">
    <div class="card">
      <div class="card-head">
        <span>God&apos;s-Eye Dual-Graph Radar (Asset Topology &harr; Evidence Receipts)</span>
        <div class="legend">
          <span><i class="dot" style="background:var(--emerald)"></i>Pass</span>
          <span><i class="dot" style="background:var(--crimson)"></i>Fail</span>
          <span><i class="dot" style="background:var(--amber)"></i>Blind Spot</span>
          <span><i class="dot" style="background:var(--cyan)"></i>Topology</span>
        </div>
      </div>
      <div id="radarWrap">
        <svg id="atlasSvg" viewBox="0 0 760 540" role="img" aria-label="Dual-graph Asset and Evidence Radar"></svg>
      </div>
    </div>

    <div class="card">
      <div class="card-head">
        <span>Receipt Inspector</span>
        <span id="inspectorTag" style="color:var(--muted);font-weight:500;text-transform:none">Click any node or receipt row</span>
      </div>
      <div class="inspector" id="inspectorBody">
        <div class="empty-state">
          Select any <strong>Asset node</strong> (inner orbital ring) or <strong>Evidence Receipt node</strong> (outer ring) on the God&apos;s-Eye Radar — or any row in the ledger below — to inspect exact <code>file:line</code> proof, sanitized source evidence, blast radius, and copy-paste remediation.
        </div>
      </div>
    </div>
  </section>

  <section class="card">
    <div class="card-head">
      <span>Evidence Receipts Ledger</span>
      <span id="ledgerCount" style="color:var(--muted);font-weight:500;text-transform:none"></span>
    </div>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Status</th>
            <th>Severity</th>
            <th>Check</th>
            <th>Asset</th>
            <th>Location</th>
            <th>Evidence</th>
          </tr>
        </thead>
        <tbody id="ledgerBody"></tbody>
      </table>
    </div>
  </section>

  <footer>
    <div>
      <strong>Defences.ai</strong> &middot; Zero-dependency MIT Open-Core Dual-Graph Verifier.
      Need drop-in CI gates, CISO sign-off packs (<strong>DMX-20 from $63</strong>), or inline runtime protection with <strong>Defences.ai Nexus ($297–$9,990/mo)</strong>?
    </div>
    <div>
      <a href="https://defences.ai" target="_blank" rel="noopener">defences.ai</a> &nbsp;&middot;&nbsp;
      <a href="https://datamatix.pro" target="_blank" rel="noopener">datamatix.pro</a>
    </div>
  </footer>
</div>

<script>
const ATLAS = {data_json};

const state = {{
  filter: "all",
  query: "",
  selectedAssetId: null,
}};

const assetById = Object.fromEntries(ATLAS.assets.map(a => [a.id, a]));
const blindSet = new Set(ATLAS.blind_spots);
const receiptsByAsset = {{}};
for (const r of ATLAS.receipts) {{
  (receiptsByAsset[r.asset_id] ||= []).push(r);
}}

function esc(str) {{
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}}

function assetStatus(assetId) {{
  if (blindSet.has(assetId)) return "blind";
  const rs = receiptsByAsset[assetId] || [];
  if (rs.some(r => r.status === "FAIL")) return "fail";
  return "pass";
}}

function matchesFilter(asset) {{
  const st = assetStatus(asset.id);
  const rs = receiptsByAsset[asset.id] || [];
  if (state.filter === "failed" && st !== "fail") return false;
  if (state.filter === "blind" && st !== "blind") return false;
  if (state.filter === "agent" && !["ai_agent", "mcp_server"].includes(asset.asset_type)) return false;
  if (state.filter === "auth" && !["route_endpoint", "auth_boundary", "service"].includes(asset.asset_type)) return false;
  if (state.filter === "supply" && !["ci_workflow", "container_image", "config_surface"].includes(asset.asset_type)) return false;
  if (state.query) {{
    const q = state.query.toLowerCase();
    const hay = [
      asset.name, asset.asset_type, asset.file, asset.trust_zone,
      ...rs.flatMap(r => [r.check_id, r.title, r.evidence, r.suite, r.severity])
    ].join(" ").toLowerCase();
    if (!hay.includes(q)) return false;
  }}
  return true;
}}

function renderInspector(assetId) {{
  state.selectedAssetId = assetId;
  const asset = assetById[assetId];
  const body = document.getElementById("inspectorBody");
  const tag = document.getElementById("inspectorTag");
  if (!asset) return;

  const st = assetStatus(asset.id);
  const badgeCls = st === "fail" ? "b-fail" : (st === "blind" ? "b-blind" : "b-pass");
  const badgeTxt = st === "fail" ? "FAILED CONTROLS" : (st === "blind" ? "BLIND SPOT" : "VERIFIED PASS");
  tag.textContent = asset.id;

  const rs = receiptsByAsset[asset.id] || [];
  let htmlOut =
    '<div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap">' +
      '<h3 style="margin:0;font-size:15px">' + esc(asset.name) + '</h3>' +
      '<span class="badge ' + badgeCls + '">' + badgeTxt + '</span>' +
    '</div>' +
    '<div style="margin-top:8px;font-size:12px;color:var(--muted)">' +
      'Type: <code>' + esc(asset.asset_type) + '</code> &middot; ' +
      'Zone: <code>' + esc(asset.trust_zone) + '</code> &middot; ' +
      'Exposure: <code>' + esc(asset.exposure) + '</code><br/>' +
      'Location: <code>' + esc(asset.file) + ':' + esc(asset.line) + '</code>' +
    '</div>';

  if (rs.length === 0) {{
    htmlOut +=
      '<div class="rcpt-box" style="border-color:rgba(255,176,32,0.45)">' +
        '<span class="badge b-blind">UNVERIFIED BLIND SPOT</span>' +
        '<p style="margin:8px 0 0;font-size:12.5px;color:var(--text)">' +
          'No static hardening receipts are anchored to this asset yet. Verify encryption-at-rest, least-privilege IAM/RBAC, and backup policies before production ship.' +
        '</p>' +
      '</div>';
  }} else {{
    for (const r of rs) {{
      const cls = r.status === "FAIL" ? "b-fail" : "b-pass";
      htmlOut +=
        '<div class="rcpt-box">' +
          '<div style="display:flex;justify-content:space-between;align-items:center;gap:6px;flex-wrap:wrap">' +
            '<div><span class="badge ' + cls + '">' + esc(r.status) + '</span> ' +
            '<span class="badge b-cyan">' + esc(r.check_id) + '</span> ' +
            '<span style="font-size:11px;color:var(--muted)">' + esc(r.severity.toUpperCase()) + '</span></div>' +
            '<code>' + esc(r.file) + ':' + esc(r.line) + '</code>' +
          '</div>' +
          '<div style="margin-top:8px;font-weight:600;font-size:13px">' + esc(r.title) + '</div>' +
          '<div style="margin-top:4px;font-size:12px;color:var(--muted)">Blast radius: ' + esc(r.blast_radius) + '</div>' +
          '<pre>' + esc(r.evidence) + '</pre>' +
          '<div style="margin-top:8px;font-size:12px;color:#A9E5D2"><strong>Remediation:</strong> ' + esc(r.remediation) + '</div>' +
        '</div>';
    }}
  }}
  body.innerHTML = htmlOut;
}}

function renderRadar(filteredAssets) {{
  const svg = document.getElementById("atlasSvg");
  const cx = 380, cy = 270;
  const rAsset = 135, rReceipt = 225;

  let parts = [];
  for (const r of [65, rAsset, rReceipt]) {{
    parts.push('<circle cx="' + cx + '" cy="' + cy + '" r="' + r + '" fill="none" stroke="#183042" stroke-dasharray="4 4" stroke-width="1"/>');
  }}
  parts.push('<line x1="' + (cx - 245) + '" y1="' + cy + '" x2="' + (cx + 245) + '" y2="' + cy + '" stroke="#102230" stroke-width="1"/>');
  parts.push('<line x1="' + cx + '" y1="' + (cy - 245) + '" x2="' + cx + '" y2="' + (cy + 245) + '" stroke="#102230" stroke-width="1"/>');
  parts.push('<text x="' + cx + '" y="' + (cy - 6) + '" text-anchor="middle" fill="#00E5FF" font-size="11" font-weight="700" letter-spacing="2">ATLAS CORE</text>');
  parts.push('<text x="' + cx + '" y="' + (cy + 12) + '" text-anchor="middle" fill="#8FA6B8" font-size="10">' + filteredAssets.length + ' ASSETS</text>');

  const pos = {{}};
  const n = Math.max(1, filteredAssets.length);
  filteredAssets.forEach((a, i) => {{
    const angle = (2 * Math.PI * i) / n - Math.PI / 2;
    pos[a.id] = {{
      x: cx + rAsset * Math.cos(angle),
      y: cy + rAsset * Math.sin(angle),
      angle,
    }};
  }});

  for (const e of ATLAS.edges) {{
    const p1 = pos[e.source], p2 = pos[e.target];
    if (p1 && p2) {{
      parts.push('<line x1="' + p1.x.toFixed(1) + '" y1="' + p1.y.toFixed(1) + '" x2="' + p2.x.toFixed(1) + '" y2="' + p2.y.toFixed(1) + '" stroke="rgba(0,229,255,0.28)" stroke-width="1.2"/>');
    }}
  }}

  filteredAssets.forEach((a) => {{
    const p = pos[a.id];
    const rs = receiptsByAsset[a.id] || [];
    if (rs.length === 0) {{
      const rx = cx + rReceipt * Math.cos(p.angle);
      const ry = cy + rReceipt * Math.sin(p.angle);
      parts.push('<line x1="' + p.x.toFixed(1) + '" y1="' + p.y.toFixed(1) + '" x2="' + rx.toFixed(1) + '" y2="' + ry.toFixed(1) + '" stroke="rgba(255,176,32,0.55)" stroke-dasharray="3 3" stroke-width="1.2"/>');
      parts.push('<circle class="node-hit" data-asset="' + esc(a.id) + '" cx="' + rx.toFixed(1) + '" cy="' + ry.toFixed(1) + '" r="5.5" fill="#FFB020" stroke="#05090D" stroke-width="1.5" style="cursor:pointer"><title>Blind Spot: ' + esc(a.name) + '</title></circle>');
      return;
    }}
    const spread = Math.min(0.24, 0.08 * Math.max(1, rs.length - 1));
    rs.forEach((r, idx) => {{
      const offset = rs.length === 1 ? 0 : -spread / 2 + (spread * idx) / (rs.length - 1);
      const ang = p.angle + offset;
      const rx = cx + rReceipt * Math.cos(ang);
      const ry = cy + rReceipt * Math.sin(ang);
      const col = r.status === "FAIL" ? "#FF3B5C" : "#10B981";
      parts.push('<line x1="' + p.x.toFixed(1) + '" y1="' + p.y.toFixed(1) + '" x2="' + rx.toFixed(1) + '" y2="' + ry.toFixed(1) + '" stroke="' + col + '" stroke-opacity="0.55" stroke-width="1.3"/>');
      parts.push('<circle class="node-hit" data-asset="' + esc(a.id) + '" cx="' + rx.toFixed(1) + '" cy="' + ry.toFixed(1) + '" r="5.5" fill="' + col + '" stroke="#05090D" stroke-width="1.5" style="cursor:pointer"><title>' + esc(r.check_id + " [" + r.status + "] " + r.title) + '</title></circle>');
    }});
  }});

  filteredAssets.forEach((a) => {{
    const p = pos[a.id];
    const st = assetStatus(a.id);
    const col = st === "fail" ? "#FF3B5C" : (st === "blind" ? "#FFB020" : "#10B981");
    const isSel = state.selectedAssetId === a.id;
    const stroke = isSel ? "#00E5FF" : "#05090D";
    const sw = isSel ? 2.6 : 1.6;
    const shortName = a.name.length > 22 ? a.name.slice(0, 20) + "…" : a.name;
    const lx = cx + (rAsset - 22) * Math.cos(p.angle);
    const ly = cy + (rAsset - 22) * Math.sin(p.angle);
    parts.push('<circle class="node-hit" data-asset="' + esc(a.id) + '" cx="' + p.x.toFixed(1) + '" cy="' + p.y.toFixed(1) + '" r="8.5" fill="' + col + '" stroke="' + stroke + '" stroke-width="' + sw + '" style="cursor:pointer"><title>' + esc(a.name + " (" + a.asset_type + ") — " + a.file + ":" + a.line) + '</title></circle>');
    parts.push('<text x="' + lx.toFixed(1) + '" y="' + ly.toFixed(1) + '" text-anchor="middle" fill="#CFE6F7" font-size="8.5" pointer-events="none">' + esc(shortName) + '</text>');
  }});

  svg.innerHTML = parts.join("");
  svg.querySelectorAll(".node-hit").forEach(el => {{
    el.addEventListener("click", () => {{
      renderInspector(el.getAttribute("data-asset"));
      renderAll();
    }});
  }});
}}

function renderLedger(filteredAssets) {{
  const allowedIds = new Set(filteredAssets.map(a => a.id));
  const rows = ATLAS.receipts.filter(r => allowedIds.has(r.asset_id));
  document.getElementById("ledgerCount").textContent = rows.length + " receipts shown";
  const tbody = document.getElementById("ledgerBody");
  tbody.innerHTML = rows.map(r => {{
    const a = assetById[r.asset_id];
    const cls = r.status === "FAIL" ? "b-fail" : "b-pass";
    return '<tr data-asset="' + esc(r.asset_id) + '">' +
      '<td><span class="badge ' + cls + '">' + esc(r.status) + '</span></td>' +
      '<td>' + esc(r.severity.toUpperCase()) + '</td>' +
      '<td><code>' + esc(r.check_id) + '</code></td>' +
      '<td>' + esc(a ? a.name : r.asset_id) + '</td>' +
      '<td><code>' + esc(r.file) + ':' + esc(r.line) + '</code></td>' +
      '<td><code>' + esc(r.evidence) + '</code></td>' +
    '</tr>';
  }}).join("");

  tbody.querySelectorAll("tr").forEach(tr => {{
    tr.addEventListener("click", () => {{
      renderInspector(tr.getAttribute("data-asset"));
      renderAll();
    }});
  }});
}}

function renderAll() {{
  const filteredAssets = ATLAS.assets.filter(matchesFilter);
  renderRadar(filteredAssets);
  renderLedger(filteredAssets);
}}

document.querySelectorAll("#filterChips .chip").forEach(btn => {{
  btn.addEventListener("click", () => {{
    document.querySelectorAll("#filterChips .chip").forEach(b => b.classList.remove("active"));
    btn.classList.add("active");
    state.filter = btn.getAttribute("data-filter");
    renderAll();
  }});
}});

document.getElementById("searchBox").addEventListener("input", (e) => {{
  state.query = e.target.value.trim();
  renderAll();
}});

renderAll();
if (ATLAS.assets.length > 0) {{
  const firstFail = ATLAS.assets.find(a => assetStatus(a.id) === "fail") || ATLAS.assets[0];
  renderInspector(firstFail.id);
  renderAll();
}}
</script>
</body>
</html>
"""
