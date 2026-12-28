"""Self-contained HTML diagnostic report & interactive HITL action verification dialog."""

from __future__ import annotations

import json
from typing import Any

from win_opt_agent.models import AnalysisResult, DeltaReport


def _safe_json_for_script(obj: Any) -> str:
    """Serialize JSON safely for embedding inside an HTML <script> tag."""
    return (
        json.dumps(obj, ensure_ascii=False)
        .replace("</", "<\\/")
        .replace("<!--", "<\\!--")
    )


def render_report_html(
    analysis: AnalysisResult,
    *,
    interactive: bool = False,
    dry_run: bool = False,
    session_token: str = "",
    delta_report: DeltaReport | None = None,
    default_tab: str = "actions",
) -> str:
    """Render a clean, zero-dependency HTML report (static or interactive local HITL app)."""
    payload = {
        "interactive": interactive,
        "dry_run": dry_run,
        "default_tab": default_tab,
        "session_token": session_token if interactive else "",
        "analysis": analysis.model_dump(mode="json"),
        "delta_report": delta_report.model_dump(mode="json") if delta_report else None,
    }
    embedded_json = _safe_json_for_script(payload)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>win-opt-agent · Windows Desktop Diagnostic &amp; Optimizer</title>
<style>
  :root {{
    --bg: #0f172a;
    --surface: #1e293b;
    --surface-2: #273449;
    --border: #334155;
    --text: #f1f5f9;
    --muted: #94a3b8;
    --accent: #38bdf8;
    --accent-dark: #0284c7;
    --green: #22c55e;
    --green-bg: rgba(34, 197, 94, 0.12);
    --amber: #f59e0b;
    --amber-bg: rgba(245, 158, 11, 0.14);
    --red: #ef4444;
    --red-bg: rgba(239, 68, 68, 0.14);
    --purple: #a78bfa;
    --purple-bg: rgba(167, 139, 250, 0.14);
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    padding: 0 0 100px 0;
    background: var(--bg);
    color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
    line-height: 1.5;
  }}
  .container {{
    max-width: 1120px;
    margin: 0 auto;
    padding: 24px 20px;
  }}
  header.hero {{
    background: linear-gradient(135deg, #1e293b 0%, #0f172a 100%);
    border: 1px solid var(--border);
    border-radius: 16px;
    padding: 24px;
    display: flex;
    flex-wrap: wrap;
    gap: 24px;
    align-items: center;
    justify-content: space-between;
    margin-bottom: 20px;
  }}
  .hero-left h1 {{
    margin: 0 0 6px 0;
    font-size: 1.5rem;
    letter-spacing: -0.01em;
  }}
  .hero-sub {{
    color: var(--muted);
    font-size: 0.92rem;
    margin: 0 0 12px 0;
  }}
  .badges {{
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
  }}
  .badge {{
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 4px 10px;
    border-radius: 999px;
    font-size: 0.78rem;
    font-weight: 600;
    border: 1px solid var(--border);
    background: var(--surface-2);
  }}
  .badge.green {{ color: var(--green); background: var(--green-bg); border-color: rgba(34,197,94,0.3); }}
  .badge.amber {{ color: var(--amber); background: var(--amber-bg); border-color: rgba(245,158,11,0.3); }}
  .badge.red {{ color: var(--red); background: var(--red-bg); border-color: rgba(239,68,68,0.3); }}
  .badge.purple {{ color: var(--purple); background: var(--purple-bg); border-color: rgba(167,139,250,0.35); }}
  .badge.blue {{ color: var(--accent); background: rgba(56,189,248,0.12); border-color: rgba(56,189,248,0.3); }}

  .score-box {{
    display: flex;
    align-items: center;
    gap: 16px;
    background: rgba(15, 23, 42, 0.65);
    border: 1px solid var(--border);
    border-radius: 14px;
    padding: 14px 20px;
  }}
  .score-ring {{
    width: 68px;
    height: 68px;
    border-radius: 50%;
    display: flex;
    align-items: center;
    justify-content: center;
    font-size: 1.45rem;
    font-weight: 800;
    border: 4px solid var(--accent);
  }}
  .score-meta {{ font-size: 0.85rem; color: var(--muted); }}
  .score-meta strong {{ display: block; color: var(--text); font-size: 1rem; }}

  .kpi-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
    gap: 14px;
    margin-bottom: 20px;
  }}
  .kpi {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 16px;
  }}
  .kpi-label {{ font-size: 0.8rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }}
  .kpi-value {{ font-size: 1.35rem; font-weight: 700; margin-top: 4px; }}
  .kpi-note {{ font-size: 0.82rem; color: var(--muted); margin-top: 4px; }}

  .insights-card {{
    background: linear-gradient(135deg, rgba(56,189,248,0.09) 0%, rgba(167,139,250,0.08) 100%);
    border: 1px solid rgba(56,189,248,0.3);
    border-radius: 14px;
    padding: 20px;
    margin-bottom: 22px;
  }}
  .insights-header {{
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 12px;
    margin-bottom: 10px;
    flex-wrap: wrap;
  }}
  .insights-header h2 {{ margin: 0; font-size: 1.1rem; }}
  .insights-columns {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
    gap: 16px;
    margin-top: 12px;
  }}
  .insights-columns h3 {{ margin: 0 0 6px 0; font-size: 0.9rem; color: var(--accent); }}
  .insights-columns ul {{ margin: 0; padding-left: 18px; font-size: 0.9rem; }}
  .insights-columns li {{ margin-bottom: 4px; }}

  .tabs {{
    display: flex;
    gap: 8px;
    flex-wrap: wrap;
    border-bottom: 1px solid var(--border);
    padding-bottom: 12px;
    margin-bottom: 18px;
  }}
  .tab-btn {{
    background: var(--surface);
    color: var(--muted);
    border: 1px solid var(--border);
    padding: 9px 16px;
    border-radius: 10px;
    font-weight: 600;
    cursor: pointer;
    font-size: 0.9rem;
  }}
  .tab-btn.active {{
    background: var(--accent-dark);
    color: #fff;
    border-color: var(--accent);
  }}
  .tab-btn.advisory-tab.active {{
    background: #6d28d9;
    border-color: var(--purple);
  }}

  .toolbar {{
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    align-items: center;
    justify-content: space-between;
    margin-bottom: 16px;
  }}
  .filter-pills {{ display: flex; flex-wrap: wrap; gap: 6px; }}
  .pill {{
    background: var(--surface);
    color: var(--muted);
    border: 1px solid var(--border);
    padding: 5px 12px;
    border-radius: 999px;
    font-size: 0.82rem;
    cursor: pointer;
  }}
  .pill.active {{ background: var(--surface-2); color: var(--text); border-color: var(--accent); }}
  .btn {{
    background: var(--surface-2);
    color: var(--text);
    border: 1px solid var(--border);
    padding: 8px 14px;
    border-radius: 8px;
    font-weight: 600;
    cursor: pointer;
    font-size: 0.88rem;
  }}
  .btn:hover {{ border-color: var(--accent); }}
  .btn.primary {{
    background: var(--accent-dark);
    border-color: var(--accent);
    color: #fff;
  }}
  .btn.primary:disabled {{ opacity: 0.45; cursor: not-allowed; }}
  .btn.danger {{ background: #b91c1c; border-color: var(--red); color: #fff; }}

  .card-list {{ display: flex; flex-direction: column; gap: 12px; }}
  .action-card {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 16px;
    display: flex;
    gap: 14px;
    align-items: flex-start;
    transition: border-color 0.15s;
  }}
  .action-card.selected {{ border-color: var(--accent); background: #1c2c44; }}
  .action-card input[type="checkbox"] {{
    width: 20px;
    height: 20px;
    margin-top: 2px;
    accent-color: var(--accent);
    cursor: pointer;
    flex-shrink: 0;
  }}
  .card-body {{ flex: 1; min-width: 0; }}
  .card-title-row {{
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px;
    margin-bottom: 6px;
  }}
  .card-title {{ font-weight: 700; font-size: 1rem; }}
  .card-desc {{ margin: 0 0 6px 0; font-size: 0.92rem; color: #e2e8f0; }}
  .card-rationale {{ margin: 0 0 8px 0; font-size: 0.86rem; color: var(--muted); }}
  details.inspect {{
    margin-top: 8px;
    background: rgba(15, 23, 42, 0.7);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 8px 12px;
    font-size: 0.84rem;
  }}
  details.inspect summary {{ cursor: pointer; color: var(--accent); font-weight: 600; }}
  pre.code {{
    margin: 8px 0 0 0;
    padding: 10px;
    background: #090e1a;
    border-radius: 6px;
    overflow-x: auto;
    font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
    font-size: 0.82rem;
    color: #cbd5e1;
    white-space: pre-wrap;
  }}

  /* Advisory Aggressive Tweaks */
  .advisory-banner {{
    background: var(--purple-bg);
    border: 1px solid rgba(167, 139, 250, 0.4);
    border-radius: 12px;
    padding: 14px 18px;
    margin-bottom: 16px;
    font-size: 0.92rem;
  }}
  .advisory-card {{
    background: var(--surface);
    border: 1px solid rgba(167, 139, 250, 0.35);
    border-radius: 12px;
    padding: 18px;
  }}
  .pros-cons {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
    gap: 14px;
    margin: 12px 0;
  }}
  .pros {{
    background: var(--green-bg);
    border: 1px solid rgba(34, 197, 94, 0.25);
    border-radius: 10px;
    padding: 12px;
  }}
  .cons {{
    background: var(--red-bg);
    border: 1px solid rgba(239, 68, 68, 0.25);
    border-radius: 10px;
    padding: 12px;
  }}
  .pros h4 {{ margin: 0 0 6px 0; color: var(--green); font-size: 0.88rem; }}
  .cons h4 {{ margin: 0 0 6px 0; color: var(--red); font-size: 0.88rem; }}
  .pros ul, .cons ul {{ margin: 0; padding-left: 18px; font-size: 0.86rem; }}
  .guidance-row {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
    gap: 10px;
    font-size: 0.86rem;
    color: var(--muted);
    margin-bottom: 8px;
  }}
  .guidance-row strong {{ color: var(--text); }}

  /* Sticky Bottom Bar */
  .sticky-bar {{
    position: fixed;
    left: 0;
    right: 0;
    bottom: 0;
    background: rgba(15, 23, 42, 0.96);
    border-top: 1px solid var(--border);
    backdrop-filter: blur(8px);
    padding: 14px 20px;
    z-index: 50;
  }}
  .sticky-inner {{
    max-width: 1120px;
    margin: 0 auto;
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
  }}
  .sticky-summary {{ font-size: 0.94rem; }}
  .sticky-summary strong {{ color: var(--accent); }}

  /* Modal Dialog */
  .modal-backdrop {{
    position: fixed;
    inset: 0;
    background: rgba(2, 6, 23, 0.78);
    display: none;
    align-items: center;
    justify-content: center;
    padding: 16px;
    z-index: 100;
  }}
  .modal-backdrop.open {{ display: flex; }}
  .modal {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 16px;
    width: 100%;
    max-width: 780px;
    max-height: 90vh;
    display: flex;
    flex-direction: column;
    overflow: hidden;
  }}
  .modal-header {{
    padding: 18px 22px;
    border-bottom: 1px solid var(--border);
    display: flex;
    justify-content: space-between;
    align-items: center;
  }}
  .modal-header h2 {{ margin: 0; font-size: 1.18rem; }}
  .modal-body {{
    padding: 18px 22px;
    overflow-y: auto;
    flex: 1;
  }}
  .modal-footer {{
    padding: 14px 22px;
    border-top: 1px solid var(--border);
    display: flex;
    justify-content: flex-end;
    gap: 10px;
    align-items: center;
  }}
  .safety-callout {{
    background: var(--green-bg);
    border: 1px solid rgba(34,197,94,0.3);
    border-radius: 10px;
    padding: 12px 14px;
    font-size: 0.88rem;
    margin-bottom: 14px;
  }}
  .confirm-row {{
    display: flex;
    align-items: flex-start;
    gap: 10px;
    background: var(--surface-2);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 12px;
    margin-top: 14px;
    font-size: 0.9rem;
    cursor: pointer;
  }}
  .confirm-row input {{ width: 18px; height: 18px; margin-top: 2px; accent-color: var(--accent); }}
  .review-item {{
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 10px 12px;
    margin-bottom: 8px;
    background: rgba(15,23,42,0.5);
    font-size: 0.88rem;
  }}
  .hidden {{ display: none !important; }}
  .delta-banner {{
    background: var(--surface);
    border: 1px solid var(--green);
    border-radius: 14px;
    padding: 18px;
    margin-bottom: 20px;
  }}
  .tab-btn.disk-tab.active {{
    background: #0f766e;
    border-color: #2dd4bf;
  }}
  .disk-section {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 14px;
    padding: 18px;
    margin-bottom: 16px;
  }}
  .disk-section h3 {{
    margin: 0 0 12px 0;
    font-size: 1rem;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
  }}
  .drive-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(290px, 1fr));
    gap: 14px;
    margin-bottom: 16px;
  }}
  .drive-card {{
    background: rgba(15, 23, 42, 0.55);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 14px;
  }}
  .bar-track {{
    width: 100%;
    height: 10px;
    background: #0f172a;
    border-radius: 999px;
    overflow: hidden;
    margin: 8px 0;
    border: 1px solid var(--border);
  }}
  .bar-fill {{
    height: 100%;
    border-radius: 999px;
    transition: width 0.25s;
  }}
  .folder-row {{
    margin-bottom: 10px;
  }}
  .folder-row-head {{
    display: flex;
    justify-content: space-between;
    font-size: 0.86rem;
    gap: 12px;
  }}
  .folder-row-path {{
    font-size: 0.76rem;
    color: var(--muted);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }}
</style>
</head>
<body>
<div class="container">
  <header class="hero">
    <div class="hero-left">
      <h1>win-opt-agent · Windows Desktop Diagnostic Report</h1>
      <p class="hero-sub" id="sys-subtitle"></p>
      <div class="badges" id="hero-badges"></div>
    </div>
    <div class="score-box">
      <div class="score-ring" id="score-ring">--</div>
      <div class="score-meta">
        <strong id="score-label">Health Score</strong>
        <span id="session-meta"></span>
      </div>
    </div>
  </header>

  <div id="delta-container" class="hidden"></div>
  <div id="warnings-container" class="hidden"></div>
  <section class="kpi-grid" id="kpi-grid"></section>
  <section class="insights-card" id="insights-card"></section>

  <div class="tabs">
    <button class="tab-btn active" data-tab="actions" id="tab-actions">Recommended Actions</button>
    <button class="tab-btn disk-tab" data-tab="disk" id="tab-disk">Disk Saver &amp; Optimizer</button>
    <button class="tab-btn" data-tab="findings" id="tab-findings">Diagnostic Findings</button>
    <button class="tab-btn advisory-tab" data-tab="advisories" id="tab-advisories">Aggressive Tweaks (Advisory Only)</button>
  </div>

  <!-- TAB 1: RECOMMENDED ACTIONS -->
  <section id="panel-actions">
    <div class="toolbar">
      <div class="filter-pills" id="category-filters"></div>
      <div id="selection-controls" style="display:flex;gap:8px;flex-wrap:wrap;">
        <button class="btn" id="btn-select-low">Select Safe Low-Risk</button>
        <button class="btn" id="btn-clear-all">Clear Selection</button>
      </div>
    </div>
    <div class="card-list" id="actions-list"></div>
  </section>

  <!-- TAB 2: DISK SAVER & OPTIMIZER -->
  <section id="panel-disk" class="hidden">
    <div id="disk-saver-root"></div>
  </section>

  <!-- TAB 3: FINDINGS -->
  <section id="panel-findings" class="hidden">
    <div class="card-list" id="findings-list"></div>
  </section>

  <!-- TAB 3: AGGRESSIVE TWEAKS (ADVISORY ONLY) -->
  <section id="panel-advisories" class="hidden">
    <div class="advisory-banner">
      <strong>Read-Only Advisory Section — Never Executed Automatically:</strong>
      The aggressive tweaks below can yield significant disk or latency gains, but carry real trade-offs or irreversible effects.
      <code>win-opt-agent</code> intentionally blocks them from automated execution and provides balanced <strong>Benefits</strong>, <strong>Risks</strong>, and <strong>Manual Instructions</strong> so you can decide for yourself.
    </div>
    <div class="card-list" id="advisories-list"></div>
  </section>
</div>

<!-- STICKY ACTION BAR (INTERACTIVE MODE ONLY) -->
<div class="sticky-bar hidden" id="sticky-bar">
  <div class="sticky-inner">
    <div class="sticky-summary" id="sticky-summary">No actions selected yet.</div>
    <div style="display:flex;gap:10px;align-items:center;">
      <button class="btn" id="btn-exit-only">Exit Without Changes</button>
      <button class="btn primary" id="btn-open-verify" disabled>Verify &amp; Start Execution &rarr;</button>
    </div>
  </div>
</div>

<!-- VERIFICATION & EXECUTION DIALOG -->
<div class="modal-backdrop" id="verify-modal">
  <div class="modal">
    <div class="modal-header">
      <h2 id="modal-title">Verify Selected Actions Before Execution</h2>
      <button class="btn" id="btn-modal-close">Close</button>
    </div>
    <div class="modal-body" id="modal-body"></div>
    <div class="modal-footer" id="modal-footer"></div>
  </div>
</div>

<script id="app-data" type="application/json">{embedded_json}</script>
<script>
(function() {{
  const DATA = JSON.parse(document.getElementById("app-data").textContent);
  const analysis = DATA.analysis;
  const snap = analysis.snapshot;
  const interactive = DATA.interactive;
  const dryRun = DATA.dry_run;
  const selectedIds = new Set();
  const completedIds = new Set();
  let activeCategory = "all";
  let executionRunning = false;

  const esc = (s) => String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");

  // Header & Badges
  document.getElementById("sys-subtitle").textContent =
    `${{snap.system.os_name}} (Build ${{snap.system.os_build || "n/a"}}) · ${{snap.system.cpu_name || "Windows PC"}} · ${{snap.memory.total_gb}} GB RAM`;

  const badges = [];
  badges.push(snap.system.is_admin
    ? '<span class="badge green">Administrator Mode</span>'
    : '<span class="badge amber">Standard User (Audit &amp; User Actions Only)</span>');
  badges.push(dryRun
    ? '<span class="badge blue">DRY-RUN SIMULATION (Zero Changes)</span>'
    : (interactive ? '<span class="badge blue">Human-in-the-Loop Interactive Mode</span>' : '<span class="badge">Static Audit Snapshot</span>'));
  badges.push(analysis.gemini_insights.used
    ? `<span class="badge purple">Gemini Enhanced (${{esc(analysis.gemini_insights.model)}})</span>`
    : '<span class="badge">Offline Deterministic Rules</span>');
  document.getElementById("hero-badges").innerHTML = badges.join("");

  const score = analysis.health_score;
  const ring = document.getElementById("score-ring");
  ring.textContent = score;
  ring.style.borderColor = score >= 80 ? "var(--green)" : (score >= 60 ? "var(--amber)" : "var(--red)");
  document.getElementById("score-label").textContent =
    score >= 80 ? "Healthy System" : (score >= 60 ? "Needs Tuning" : "Attention Recommended");
  document.getElementById("session-meta").textContent = `Session ${{analysis.session_id}}`;

  // Probe warnings banner (e.g., non-admin limits or missing/quarantined script)
  if ((snap.probe_warnings || []).length) {{
    const wEl = document.getElementById("warnings-container");
    wEl.classList.remove("hidden");
    wEl.innerHTML = `
      <div class="review-item" style="border-color:var(--amber);background:var(--amber-bg);margin-bottom:18px;">
        <strong>Diagnostic Probe Notice (${{snap.probe_warnings.length}}):</strong>
        <ul style="margin:6px 0 0 0;padding-left:18px;font-size:0.86rem;">
          ${{snap.probe_warnings.map(w => `<li>${{esc(w)}}</li>`).join("")}}
        </ul>
      </div>
    `;
  }}

  // KPIs
  const primaryVol = (snap.disk.volumes || [])[0];
  const totalReclaimMb = analysis.proposals.reduce((a, p) => a + (p.estimated_disk_mb || 0), 0);
  const totalRamMb = analysis.proposals.reduce((a, p) => a + (p.estimated_ram_mb || 0), 0);
  document.getElementById("kpi-grid").innerHTML = `
    <div class="kpi">
      <div class="kpi-label">Memory Usage</div>
      <div class="kpi-value">${{snap.memory.used_percent}}%</div>
      <div class="kpi-note">${{snap.memory.available_gb}} GB free of ${{snap.memory.total_gb}} GB</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Primary Drive (${{primaryVol ? esc(primaryVol.drive_letter) + ":" : "C:"}})</div>
      <div class="kpi-value">${{primaryVol ? primaryVol.free_gb + " GB free" : "N/A"}}</div>
      <div class="kpi-note">${{primaryVol ? `${{primaryVol.free_percent}}% free · ${{esc(primaryVol.media_type)}} · ${{esc(primaryVol.health_status)}}` : ""}}</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Driver Updates</div>
      <div class="kpi-value">${{(snap.drivers.pending_wu_drivers || []).length}} Official</div>
      <div class="kpi-note">${{(snap.drivers.errored_devices || []).length}} device error(s) · ${{(snap.drivers.outdated_drivers || []).length}} aged &gt;2 yrs</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Potential Safe Savings</div>
      <div class="kpi-value">${{totalReclaimMb >= 1024 ? (totalReclaimMb/1024).toFixed(2) + " GB" : Math.round(totalReclaimMb) + " MB"}}</div>
      <div class="kpi-note">~${{Math.round(totalRamMb)}} MB RAM · ${{analysis.proposals.length}} reviewable actions</div>
    </div>
  `;

  // Insights Card
  const gi = analysis.gemini_insights;
  const bottlenecksHtml = (gi.key_bottlenecks || []).length
    ? `<div><h3>Key Correlated Bottlenecks</h3><ul>${{gi.key_bottlenecks.map(x => `<li>${{esc(x)}}</li>`).join("")}}</ul></div>` : "";
  const guidanceHtml = (gi.priority_guidance || []).length
    ? `<div><h3>Recommended Order of Action</h3><ul>${{gi.priority_guidance.map(x => `<li>${{esc(x)}}</li>`).join("")}}</ul></div>` : "";
  const errNote = gi.error ? `<div style="font-size:0.82rem;color:var(--muted);margin-top:8px;">Note: ${{esc(gi.error)}}</div>` : "";
  document.getElementById("insights-card").innerHTML = `
    <div class="insights-header">
      <h2>${{gi.used ? "Gemini + Rule Engine Executive Summary" : "Offline Diagnostic Executive Summary"}}</h2>
      <span class="badge ${{gi.used ? "purple" : ""}}">${{gi.used ? "AI + Deterministic" : "Deterministic Offline"}}</span>
    </div>
    <p style="margin:0;font-size:0.95rem;">${{esc(gi.executive_summary)}}</p>
    ${{(bottlenecksHtml || guidanceHtml) ? `<div class="insights-columns">${{bottlenecksHtml}}${{guidanceHtml}}</div>` : ""}}
    ${{errNote}}
  `;

  // Tab Counts
  const diskProposals = analysis.proposals.filter(p => p.category === "disk");
  const diskTotalMb = diskProposals.reduce((a, p) => a + (p.estimated_disk_mb || 0), 0);
  const diskLabelAmt = diskTotalMb >= 1024 ? `${{(diskTotalMb / 1024).toFixed(2)}} GB` : `${{Math.round(diskTotalMb)}} MB`;
  document.getElementById("tab-actions").textContent = `Recommended Actions (${{analysis.proposals.length}})`;
  document.getElementById("tab-disk").textContent = `Disk Saver & Optimizer (${{diskLabelAmt}})`;
  document.getElementById("tab-findings").textContent = `Diagnostic Findings (${{analysis.findings.length}})`;
  document.getElementById("tab-advisories").textContent = `Aggressive Tweaks · Advisory Only (${{analysis.advisory_tweaks.length}})`;

  function activateTab(tab) {{
    document.querySelectorAll(".tab-btn").forEach(b => b.classList.toggle("active", b.dataset.tab === tab));
    ["actions", "disk", "findings", "advisories"].forEach(t => {{
      document.getElementById("panel-" + t).classList.toggle("hidden", t !== tab);
    }});
  }}

  // Tab switching
  document.querySelectorAll(".tab-btn").forEach(btn => {{
    btn.addEventListener("click", () => activateTab(btn.dataset.tab));
  }});

  // Category filters
  const cats = ["all", "memory", "disk", "drivers", "processes", "apps"];
  const catLabels = {{ all: "All", memory: "Memory", disk: "Disk", drivers: "Drivers", processes: "Processes & Services", apps: "Applications" }};
  function renderFilters() {{
    document.getElementById("category-filters").innerHTML = cats.map(c => {{
      const count = c === "all" ? analysis.proposals.length : analysis.proposals.filter(p => p.category === c).length;
      return `<button class="pill ${{activeCategory === c ? "active" : ""}}" data-cat="${{c}}">${{catLabels[c]}} (${{count}})</button>`;
    }}).join("");
    document.querySelectorAll("#category-filters .pill").forEach(el => {{
      el.addEventListener("click", () => {{
        activeCategory = el.dataset.cat;
        renderFilters();
        renderActions();
      }});
    }});
  }}

  function riskBadge(risk) {{
    if (risk === "LOW") return '<span class="badge green">LOW RISK</span>';
    if (risk === "MEDIUM") return '<span class="badge amber">MEDIUM RISK</span>';
    if (risk === "HIGH") return '<span class="badge red">HIGH RISK</span>';
    return '<span class="badge purple">ADVISORY ONLY</span>';
  }}

  function renderActions() {{
    const list = document.getElementById("actions-list");
    const items = activeCategory === "all"
      ? analysis.proposals
      : analysis.proposals.filter(p => p.category === activeCategory);

    if (!items.length) {{
      list.innerHTML = '<div class="action-card"><div class="card-body">No recommended actions in this category.</div></div>';
      return;
    }}

    list.innerHTML = items.map(p => {{
      const isDone = completedIds.has(p.id);
      const isSel = !isDone && selectedIds.has(p.id);
      const adminWarn = p.requires_admin && !snap.system.is_admin
        ? '<span class="badge amber">Needs Administrator</span>'
        : (p.requires_admin ? '<span class="badge">Admin</span>' : '');
      const rebootBadge = p.requires_reboot ? '<span class="badge amber">May Require Reboot</span>' : '';
      const geminiBadge = p.source.includes("gemini") ? '<span class="badge purple">Gemini Explained</span>' : '';
      const doneBadge = isDone ? '<span class="badge green">COMPLETED</span>' : '';
      const checkbox = interactive
        ? `<input type="checkbox" class="action-chk" data-id="${{esc(p.id)}}" ${{isSel ? "checked" : ""}} ${{isDone ? "disabled" : ""}} />`
        : '';
      return `
        <div class="action-card ${{isSel ? "selected" : ""}}" style="${{isDone ? "opacity:0.65;border-color:var(--green);" : ""}}" data-card="${{esc(p.id)}}">
          ${{checkbox}}
          <div class="card-body">
            <div class="card-title-row">
              <span class="card-title">${{esc(p.title)}}</span>
              ${{doneBadge}}
              ${{riskBadge(p.risk_level)}}
              ${{p.impact_summary ? `<span class="badge blue">${{esc(p.impact_summary)}}</span>` : ""}}
              ${{adminWarn}}
              ${{rebootBadge}}
              ${{geminiBadge}}
            </div>
            <p class="card-desc">${{esc(p.description)}}</p>
            <p class="card-rationale"><strong>Why:</strong> ${{esc(p.rationale)}}</p>
            <details class="inspect">
              <summary>Inspect Exact Command &amp; Rollback Plan</summary>
              <pre class="code">Action:   ${{esc(p.command_preview)}}\nRollback: ${{esc(p.rollback_preview)}}</pre>
            </details>
          </div>
        </div>
      `;
    }}).join("");

    if (interactive) {{
      list.querySelectorAll(".action-chk").forEach(chk => {{
        chk.addEventListener("change", (e) => {{
          const id = e.target.dataset.id;
          if (e.target.checked) selectedIds.add(id);
          else selectedIds.delete(id);
          renderActions();
          renderDiskSaver();
          updateStickyBar();
        }});
      }});
    }}
  }}

  function fmtSize(mb) {{
    if (mb >= 1024) return `${{(mb / 1024).toFixed(2)}} GB`;
    return `${{Math.round(mb)}} MB`;
  }}

  function renderDiskActionCard(p) {{
    const isDone = completedIds.has(p.id);
    const isSel = !isDone && selectedIds.has(p.id);
    const adminWarn = p.requires_admin && !snap.system.is_admin
      ? '<span class="badge amber">Needs Administrator</span>'
      : (p.requires_admin ? '<span class="badge">Admin</span>' : '');
    const doneBadge = isDone ? '<span class="badge green">COMPLETED</span>' : '';
    const checkbox = interactive
      ? `<input type="checkbox" class="disk-chk" data-id="${{esc(p.id)}}" ${{isSel ? "checked" : ""}} ${{isDone ? "disabled" : ""}} />`
      : '';
    return `
      <div class="action-card ${{isSel ? "selected" : ""}}" style="${{isDone ? "opacity:0.65;border-color:var(--green);" : ""}}">
        ${{checkbox}}
        <div class="card-body">
          <div class="card-title-row">
            <span class="card-title">${{esc(p.title)}}</span>
            ${{doneBadge}}
            ${{riskBadge(p.risk_level)}}
            ${{p.impact_summary ? `<span class="badge blue">${{esc(p.impact_summary)}}</span>` : ""}}
            ${{adminWarn}}
          </div>
          <p class="card-desc">${{esc(p.description)}}</p>
          <p class="card-rationale"><strong>Why:</strong> ${{esc(p.rationale)}}</p>
          <details class="inspect">
            <summary>Inspect Exact Action &amp; Rollback</summary>
            <pre class="code">Action:   ${{esc(p.command_preview)}}\nRollback: ${{esc(p.rollback_preview)}}</pre>
          </details>
        </div>
      </div>
    `;
  }}

  function renderDiskSaver() {{
    const root = document.getElementById("disk-saver-root");
    const disk = snap.disk || {{}};
    const vols = disk.volumes || [];
    const folders = disk.top_folders || [];

    // 1. Drive Capacity & Storage Health Cards
    const driveCardsHtml = vols.length ? vols.map(v => {{
      const usedGb = Math.max(0, v.size_gb - v.free_gb);
      const usedPct = v.size_gb > 0 ? Math.min(100, Math.round((usedGb / v.size_gb) * 100)) : 0;
      const barColor = usedPct >= 88 ? "var(--red)" : (usedPct >= 75 ? "var(--amber)" : "var(--green)");
      const optTxt = v.last_optimized_days != null ? `Optimized ${{v.last_optimized_days}}d ago` : "Optimization date unknown";
      return `
        <div class="drive-card">
          <div style="display:flex;justify-content:space-between;align-items:center;">
            <strong>Drive ${{esc(v.drive_letter)}}: ${{v.label ? "(" + esc(v.label) + ")" : ""}}</strong>
            <span class="badge">${{esc(v.media_type)}} · ${{esc(v.file_system)}}</span>
          </div>
          <div class="bar-track"><div class="bar-fill" style="width:${{usedPct}}%;background:${{barColor}};"></div></div>
          <div style="display:flex;justify-content:space-between;font-size:0.84rem;color:var(--muted);">
            <span>${{usedGb.toFixed(1)}} GB used (${{usedPct}}%)</span>
            <strong style="color:var(--text);">${{v.free_gb.toFixed(1)}} GB free / ${{v.size_gb.toFixed(0)}} GB</strong>
          </div>
          <div style="font-size:0.78rem;color:var(--muted);margin-top:6px;">
            Health: ${{esc(v.health_status)}} · ${{optTxt}}${{v.wear_percent != null ? ` · Wear ${{v.wear_percent}}%` : ""}}
          </div>
        </div>
      `;
    }}).join("") : '<p style="color:var(--muted);">No fixed drives reported.</p>';

    const statusBadges = [
      disk.trim_enabled === true ? '<span class="badge green">SSD TRIM: Enabled</span>' : (disk.trim_enabled === false ? '<span class="badge red">SSD TRIM: Disabled</span>' : ''),
      disk.storage_sense_enabled === true ? '<span class="badge green">Storage Sense: On</span>' : (disk.storage_sense_enabled === false ? '<span class="badge amber">Storage Sense: Off</span>' : ''),
      disk.compact_os_enabled === true ? '<span class="badge green">CompactOS: Active</span>' : (disk.compact_os_enabled === false ? '<span class="badge">CompactOS: Off</span>' : ''),
      disk.windows_old_size_gb >= 1 ? `<span class="badge amber">Windows.old: ${{disk.windows_old_size_gb.toFixed(1)}} GB</span>` : '',
      disk.shadow_storage_gb != null ? `<span class="badge">System Restore Snapshots: ${{disk.shadow_storage_gb.toFixed(1)}} GB</span>` : '',
    ].filter(Boolean).join(" ");

    // 2. Folder Breakdown ("Where Did My Space Go?")
    const maxFolderMb = folders.length ? Math.max(...folders.map(f => f.size_mb), 1) : 1;
    const foldersHtml = folders.length ? folders.map(f => {{
      const pct = Math.max(2, Math.round((f.size_mb / maxFolderMb) * 100));
      const color = f.category === "system" ? "var(--purple)" : (f.category === "apps" ? "var(--amber)" : "var(--accent)");
      return `
        <div class="folder-row">
          <div class="folder-row-head">
            <span><strong>${{esc(f.label)}}</strong> <span style="color:var(--muted);">(${{f.file_count.toLocaleString()}} files)</span></span>
            <strong>${{fmtSize(f.size_mb)}}</strong>
          </div>
          <div class="bar-track"><div class="bar-fill" style="width:${{pct}}%;background:${{color}};"></div></div>
          <div class="folder-row-path">${{esc(f.path)}}</div>
        </div>
      `;
    }}).join("") : '<p style="color:var(--muted);font-size:0.88rem;">Run on Windows to see your top space-consuming folders.</p>';

    // 3. Group Disk Proposals
    const dProps = analysis.proposals.filter(p => p.category === "disk");
    const sysAndOpt = dProps.filter(p =>
      p.action_type !== "recycle_files" &&
      (!p.parameters.bucket_group || p.parameters.bucket_group === "system")
    );
    const browserApp = dProps.filter(p =>
      p.action_type === "clean_disk_target" &&
      (p.parameters.bucket_group === "browser" || p.parameters.bucket_group === "apps")
    );
    const devCaches = dProps.filter(p =>
      p.action_type === "clean_disk_target" &&
      p.parameters.bucket_group === "developer"
    );
    const staleProps = dProps.filter(p => p.action_type === "recycle_files" && p.parameters.kind === "stale_installer");
    const dupProps = dProps.filter(p => p.action_type === "recycle_files" && p.parameters.kind === "duplicate_files");

    function renderGroup(title, subtitle, arr) {{
      if (!arr.length) return "";
      const sumMb = arr.reduce((a, p) => a + (p.estimated_disk_mb || 0), 0);
      return `
        <div class="disk-section">
          <h3>
            <span>${{title}} (${{arr.length}})</span>
            <span class="badge blue">${{sumMb > 0 ? "Est. " + fmtSize(sumMb) : "Optimization"}}</span>
          </h3>
          <p style="margin:0 0 12px 0;font-size:0.86rem;color:var(--muted);">${{subtitle}}</p>
          <div class="card-list">${{arr.map(renderDiskActionCard).join("")}}</div>
        </div>
      `;
    }}

    const quickBtnHtml = interactive
      ? `<button class="btn primary" id="btn-disk-select-safe">Select All Safe Disk Caches (Low Risk)</button>`
      : "";

    root.innerHTML = `
      <div class="disk-section">
        <h3>
          <span>Drive Storage Overview &amp; Health</span>
          ${{quickBtnHtml}}
        </h3>
        <div class="drive-grid">${{driveCardsHtml}}</div>
        <div class="badges">${{statusBadges}}</div>
      </div>

      <div class="disk-section">
        <h3>
          <span>Where Did My Space Go? (Top Folders)</span>
          <span class="badge">Read-Only Space Map</span>
        </h3>
        ${{foldersHtml}}
      </div>

      ${{renderGroup("Windows System Caches &amp; Storage Optimizations", "Safe Windows temporary files, Update cache, GPU shaders, WinSxS cleanup, CompactOS, Storage Sense, and SSD TRIM.", sysAndOpt)}}
      ${{renderGroup("Browser, App &amp; Gaming Caches (Cache-Only)", "Temporary web/media caches for Chrome, Edge, Brave, Firefox, Teams, Discord, Spotify, and Steam. Never touches logins, bookmarks, or game saves.", browserApp)}}
      ${{renderGroup("Developer &amp; Build Package Caches", "Package archives for pip, npm, Yarn/pnpm, NuGet, Gradle/Maven, Cargo, and VS Code. Tools re-download packages automatically when needed.", devCaches)}}
      ${{renderGroup("Stale Installers &amp; Archives (&gt;30 Days Old)", "Forgotten .exe, .msi, .iso, and archive files in Downloads/Desktop. Selected files are moved safely to the Windows Recycle Bin (1-click restore).", staleProps)}}
      ${{renderGroup("Exact Duplicate Files (SHA-256 Verified)", "100% byte-identical copies found across your folders. The original file stays untouched; redundant copies move safely to the Windows Recycle Bin.", dupProps)}}
    `;

    if (interactive) {{
      root.querySelectorAll(".disk-chk").forEach(chk => {{
        chk.addEventListener("change", (e) => {{
          const id = e.target.dataset.id;
          if (e.target.checked) selectedIds.add(id);
          else selectedIds.delete(id);
          renderActions();
          renderDiskSaver();
          updateStickyBar();
        }});
      }});
      const safeBtn = document.getElementById("btn-disk-select-safe");
      if (safeBtn) {{
        safeBtn.addEventListener("click", () => {{
          dProps.forEach(p => {{
            if (!completedIds.has(p.id) && p.risk_level === "LOW" && (!p.requires_admin || snap.system.is_admin)) {{
              selectedIds.add(p.id);
            }}
          }});
          renderActions();
          renderDiskSaver();
          updateStickyBar();
        }});
      }}
    }}
  }}

  function renderFindings() {{
    const list = document.getElementById("findings-list");
    if (!analysis.findings.length) {{
      list.innerHTML = '<div class="action-card"><div class="card-body">No major diagnostic issues detected!</div></div>';
      return;
    }}
    list.innerHTML = analysis.findings.map(f => {{
      const sevClass = f.severity === "CRITICAL" ? "red" : (f.severity === "WARNING" ? "amber" : "blue");
      return `
        <div class="action-card">
          <div class="card-body">
            <div class="card-title-row">
              <span class="badge ${{sevClass}}">${{esc(f.severity)}}</span>
              <span class="badge">${{esc(f.category.toUpperCase())}}</span>
              <span class="card-title">${{esc(f.title)}}</span>
            </div>
            <p class="card-desc">${{esc(f.summary)}}</p>
          </div>
        </div>
      `;
    }}).join("");
  }}

  function renderAdvisories() {{
    const list = document.getElementById("advisories-list");
    list.innerHTML = analysis.advisory_tweaks.map(a => `
      <div class="advisory-card">
        <div class="card-title-row">
          <span class="card-title">${{esc(a.title)}}</span>
          <span class="badge purple">ADVISORY ONLY · NOT AUTO-EXECUTED</span>
          ${{a.impact_summary ? `<span class="badge">${{esc(a.impact_summary)}}</span>` : ""}}
        </div>
        <p class="card-desc">${{esc(a.description)}}</p>
        <div class="pros-cons">
          <div class="pros">
            <h4>Benefits</h4>
            <ul>${{(a.benefits || []).map(b => `<li>${{esc(b)}}</li>`).join("")}}</ul>
          </div>
          <div class="cons">
            <h4>Risks &amp; Trade-offs</h4>
            <ul>${{(a.risks || []).map(r => `<li>${{esc(r)}}</li>`).join("")}}</ul>
          </div>
        </div>
        <div class="guidance-row">
          <div><strong>When to consider:</strong> ${{esc(a.when_to_consider)}}</div>
          <div><strong>When to avoid:</strong> ${{esc(a.when_to_avoid)}}</div>
        </div>
        <details class="inspect">
          <summary>View Manual Instructions (If You Choose To Do This Yourself)</summary>
          <pre class="code">${{esc(a.manual_instructions)}}</pre>
        </details>
      </div>
    `).join("");
  }}

  function updateStickyBar() {{
    const selected = analysis.proposals.filter(p => selectedIds.has(p.id));
    const diskMb = selected.reduce((a, p) => a + (p.estimated_disk_mb || 0), 0);
    const ramMb = selected.reduce((a, p) => a + (p.estimated_ram_mb || 0), 0);
    const summaryEl = document.getElementById("sticky-summary");
    const btn = document.getElementById("btn-open-verify");
    if (!selected.length) {{
      summaryEl.innerHTML = "Select one or more actions above to review and verify before execution.";
      btn.disabled = true;
    }} else {{
      const diskTxt = diskMb >= 1024 ? `${{(diskMb/1024).toFixed(2)}} GB disk` : `${{Math.round(diskMb)}} MB disk`;
      summaryEl.innerHTML = `<strong>${{selected.length}} action(s) selected</strong> · Est. ${{diskTxt}}, ~${{Math.round(ramMb)}} MB RAM`;
      btn.disabled = executionRunning;
    }}
  }}

  function renderDeltaBanner(delta) {{
    if (!delta) return;
    const el = document.getElementById("delta-container");
    el.classList.remove("hidden");
    const diskDelta = (delta.after_free_disk_gb - delta.before_free_disk_gb).toFixed(2);
    const ramDelta = (delta.after_available_ram_gb - delta.before_available_ram_gb).toFixed(2);
    el.innerHTML = `
      <div class="delta-banner">
        <h2 style="margin:0 0 8px 0;">${{delta.dry_run ? "Dry-Run Simulation Complete" : "Optimization Complete — Before vs. After"}}</h2>
        <p style="margin:0 0 10px 0;font-size:0.92rem;">
          Succeeded: <strong>${{delta.succeeded_count}}</strong> · Failed: <strong>${{delta.failed_count}}</strong> ·
          Free Disk Change: <strong>${{Number(diskDelta) >= 0 ? "+" : ""}}${{diskDelta}} GB</strong> ·
          Available RAM Change: <strong>${{Number(ramDelta) >= 0 ? "+" : ""}}${{ramDelta}} GB</strong>
        </p>
        ${{delta.checkpoint && delta.checkpoint.rollback_script_path
          ? `<div style="font-size:0.85rem;color:var(--muted);">Rollback script saved at: <code>${{esc(delta.checkpoint.rollback_script_path)}}</code></div>` : ""}}
      </div>
    `;
  }}

  // Interactive Controls & Verification Modal
  if (interactive) {{
    document.getElementById("sticky-bar").classList.remove("hidden");
    document.getElementById("btn-select-low").addEventListener("click", () => {{
      analysis.proposals.forEach(p => {{
        if (!completedIds.has(p.id) && p.risk_level === "LOW" && (!p.requires_admin || snap.system.is_admin)) {{
          selectedIds.add(p.id);
        }}
      }});
      renderActions();
      renderDiskSaver();
      updateStickyBar();
    }});
    document.getElementById("btn-clear-all").addEventListener("click", () => {{
      selectedIds.clear();
      renderActions();
      renderDiskSaver();
      updateStickyBar();
    }});

    const modal = document.getElementById("verify-modal");
    const modalBody = document.getElementById("modal-body");
    const modalFooter = document.getElementById("modal-footer");
    const modalTitle = document.getElementById("modal-title");
    const closeBtn = document.getElementById("btn-modal-close");

    closeBtn.addEventListener("click", () => {{
      if (!executionRunning) modal.classList.remove("open");
    }});

    document.getElementById("btn-exit-only").addEventListener("click", async () => {{
      try {{
        await fetch("/api/close", {{
          method: "POST",
          headers: {{ "Content-Type": "application/json", "X-Session-Token": DATA.session_token }},
          body: JSON.stringify({{ reason: "user_exit_without_changes" }})
        }});
      }} catch (e) {{}}
      document.getElementById("sticky-summary").innerHTML = "<strong>Exited safely with zero changes made to your PC.</strong> You can close this browser tab.";
      document.getElementById("btn-open-verify").disabled = true;
      document.getElementById("btn-exit-only").disabled = true;
    }});

    document.getElementById("btn-open-verify").addEventListener("click", () => {{
      const selected = analysis.proposals.filter(p => selectedIds.has(p.id));
      if (!selected.length) return;
      const needsAdminCount = selected.filter(p => p.requires_admin).length;
      const adminWarningHtml = (needsAdminCount > 0 && !snap.system.is_admin)
        ? `<div class="review-item" style="border-color:var(--amber);background:var(--amber-bg);">
            <strong>Heads-up:</strong> ${{needsAdminCount}} selected action(s) require Administrator privileges.
            Running as Standard User may cause those items to fail. For full execution, close and relaunch via <code>Start-Optimizer-Admin.bat</code>.
           </div>` : "";

      modalTitle.textContent = dryRun
        ? "Verify Actions for Dry-Run Simulation"
        : `Verify ${{selected.length}} Action(s) Before Execution`;

      modalBody.innerHTML = `
        <div class="safety-callout">
          <strong>Safety Checkpoint Guarantee:</strong>
          ${{dryRun
            ? "Dry-Run mode is active — no system changes will be made."
            : "Before running your first action, win-opt-agent will create a Windows System Restore Point, back up your Startup Registry &amp; Service settings (plus Drivers if updating drivers), and generate a 1-click <code>rollback.ps1</code> undo script."}}
        </div>
        ${{adminWarningHtml}}
        ${{selected.map((p, i) => `
          <div class="review-item">
            <div class="card-title-row">
              <strong>${{i + 1}}. ${{esc(p.title)}}</strong>
              ${{riskBadge(p.risk_level)}}
            </div>
            <div style="color:var(--muted);font-size:0.82rem;margin-top:4px;">
              Command: <code>${{esc(p.command_preview)}}</code><br/>
              Rollback: <code>${{esc(p.rollback_preview)}}</code>
            </div>
          </div>
        `).join("")}}
        <label class="confirm-row">
          <input type="checkbox" id="chk-human-confirm" />
          <span><strong>Human Verification:</strong> I have reviewed the ${{selected.length}} action(s) listed above and explicitly approve ${{dryRun ? "simulating" : "executing"}} them on this Windows PC.</span>
        </label>
      `;

      modalFooter.innerHTML = `
        <button class="btn" id="btn-cancel-modal">Cancel</button>
        <button class="btn primary" id="btn-start-exec" disabled>${{dryRun ? "Start Dry-Run Simulation" : "Confirm &amp; Start Execution"}}</button>
      `;

      document.getElementById("btn-cancel-modal").addEventListener("click", () => modal.classList.remove("open"));
      const confirmChk = document.getElementById("chk-human-confirm");
      const startBtn = document.getElementById("btn-start-exec");
      confirmChk.addEventListener("change", () => {{ startBtn.disabled = !confirmChk.checked; }});

      startBtn.addEventListener("click", async () => {{
        executionRunning = true;
        startBtn.disabled = true;
        closeBtn.disabled = true;
        modalTitle.textContent = dryRun ? "Running Dry-Run Simulation..." : "Executing Approved Actions...";
        modalBody.innerHTML = '<p>Initializing safety checkpoint and running approved actions...</p><div id="exec-log"></div>';
        modalFooter.innerHTML = '<span style="color:var(--muted);font-size:0.86rem;">Please keep this window open until finished...</span>';

        const resp = await fetch("/api/execute", {{
          method: "POST",
          headers: {{ "Content-Type": "application/json", "X-Session-Token": DATA.session_token }},
          body: JSON.stringify({{
            approved_ids: Array.from(selectedIds),
            confirmed_by_human: true
          }})
        }});

        if (!resp.ok) {{
          const err = await resp.json().catch(() => ({{ error: "Request rejected" }}));
          executionRunning = false;
          closeBtn.disabled = false;
          modalBody.innerHTML = `<p style="color:var(--red);">Execution rejected: ${{esc(err.error || resp.statusText)}}</p>`;
          modalFooter.innerHTML = '<button class="btn" id="btn-err-close">Close</button>';
          document.getElementById("btn-err-close").addEventListener("click", () => modal.classList.remove("open"));
          return;
        }}

        // Poll live progress until completed
        const poll = setInterval(async () => {{
          const stResp = await fetch("/api/state", {{ headers: {{ "X-Session-Token": DATA.session_token }} }});
          const st = await stResp.json();
          const logEl = document.getElementById("exec-log");
          if (logEl) {{
            logEl.innerHTML = (st.progress_log || []).map(line => `<div class="review-item">${{esc(line)}}</div>`).join("");
          }}
          if (st.phase === "completed" || st.phase === "error") {{
            clearInterval(poll);
            executionRunning = false;
            closeBtn.disabled = false;
            if (st.phase === "error") {{
              modalTitle.textContent = "Execution Error";
              modalBody.innerHTML += `<p style="color:var(--red);">${{esc(st.error)}}</p>`;
            }} else {{
              const d = st.delta_report;
              (d.executions || []).forEach(ex => {{
                if (ex.status === "SUCCESS") {{
                  completedIds.add(ex.proposal_id);
                  selectedIds.delete(ex.proposal_id);
                }}
              }});
              renderActions();
              renderDiskSaver();
              updateStickyBar();
              renderDeltaBanner(d);
              modalTitle.textContent = dryRun ? "Dry-Run Complete" : "Execution Complete";
              modalBody.innerHTML = `
                <div class="safety-callout">
                  <strong>Finished:</strong> ${{d.succeeded_count}} succeeded, ${{d.failed_count}} failed, ${{d.skipped_count}} skipped.<br/>
                  ${{d.checkpoint ? `Restore Point: ${{esc(d.checkpoint.restore_point_message)}}<br/>Rollback Script: <code>${{esc(d.checkpoint.rollback_script_path)}}</code>` : ""}}
                </div>
                ${{(d.executions || []).map(ex => `
                  <div class="review-item">
                    <div class="card-title-row">
                      <span class="badge ${{ex.status === "SUCCESS" || ex.status === "DRY_RUN" ? "green" : "red"}}">${{esc(ex.status)}}</span>
                      <strong>${{esc(ex.title)}}</strong>
                    </div>
                    <div style="font-size:0.82rem;color:var(--muted);margin-top:4px;">${{esc(ex.stdout || ex.stderr)}}</div>
                  </div>
                `).join("")}}
              `;
            }}
            modalFooter.innerHTML = '<button class="btn primary" id="btn-done-close">Done</button>';
            document.getElementById("btn-done-close").addEventListener("click", () => modal.classList.remove("open"));
          }}
        }}, 500);
      }});

      modal.classList.add("open");
    }});
  }} else {{
    document.getElementById("selection-controls").classList.add("hidden");
  }}

  renderFilters();
  renderActions();
  renderDiskSaver();
  renderFindings();
  renderAdvisories();
  if (DATA.default_tab && ["actions", "disk", "findings", "advisories"].includes(DATA.default_tab)) {{
    activateTab(DATA.default_tab);
  }}
  if (DATA.delta_report) renderDeltaBanner(DATA.delta_report);
  if (interactive) updateStickyBar();
}})();
</script>
</body>
</html>
"""
