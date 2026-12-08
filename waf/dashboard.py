"""
Security Dashboard module for the Next-Generation WAF.

Provides an interactive, self-contained real-time monitoring interface
at /__waf/dashboard and JSON metrics endpoint at /__waf/api/stats.
Designed with zero external CDN dependencies so it functions seamlessly
in offline and containerized bridge environments.
"""

from __future__ import annotations

from typing import Any, Optional

from logger import AuditLogger
from rate_limiter import RateLimiter


async def get_dashboard_stats(
    audit_logger: Optional[AuditLogger],
    rate_limiter: Optional[RateLimiter],
    category_filter: Optional[str] = None,
    limit: int = 50,
) -> dict[str, Any]:
    """Compile aggregated metrics and recent attacks for the dashboard API."""
    if audit_logger is None:
        return {
            "summary": {
                "total_blocked": 0,
                "active_bans": 0,
                "unique_ips": 0,
                "threat_categories": 0,
            },
            "categories": {},
            "top_ips": [],
            "top_targets": [],
            "active_bans": [],
            "recent_attacks": [],
        }

    stats = await audit_logger.get_aggregated_stats()

    active_bans: list[dict[str, Any]] = []
    if rate_limiter:
        active_bans = await rate_limiter.get_active_bans()

    recent_raw = audit_logger.get_recent_events(limit=limit, category=category_filter)
    recent_attacks = []
    for ev in recent_raw:
        recent_attacks.append({
            "timestamp": ev.get("@timestamp", ""),
            "ip": ev.get("source.ip", ""),
            "method": ev.get("http.request.method", ""),
            "url": ev.get("url.original", ""),
            "user_agent": ev.get("user_agent.original", ""),
            "rule_id": ev.get("rule.id", ""),
            "category": ev.get("rule.category", ""),
            "module": ev.get("waf.module", ""),
            "fingerprint": ev.get("waf.fingerprint", ""),
            "source": ev.get("waf.source", ""),
            "request_id": ev.get("waf.request_id", ""),
            "payload": ev.get("waf.payload_excerpt", ""),
        })

    categories = stats.get("categories", {})
    top_ips = stats.get("top_ips", [])

    return {
        "summary": {
            "total_blocked": stats.get("total_blocked", 0),
            "active_bans": len(active_bans),
            "unique_ips": len(top_ips),
            "threat_categories": len(categories),
        },
        "categories": categories,
        "top_ips": top_ips,
        "top_targets": stats.get("top_targets", []),
        "active_bans": active_bans,
        "recent_attacks": recent_attacks,
    }


DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>NGWAF — Security & Threat Dashboard</title>
  <style>
    :root {
      --bg: #0b0f19;
      --card-bg: #111827;
      --card-border: #1f2937;
      --text-main: #f3f4f6;
      --text-muted: #9ca3af;
      --primary: #3b82f6;
      --danger: #ef4444;
      --warning: #f59e0b;
      --success: #10b981;
      --purple: #8b5cf6;
      --cyan: #06b6d4;
      --badge-sqli: #dc2626;
      --badge-xss: #d97706;
      --badge-cmdi: #7c3aed;
      --badge-trav: #0891b2;
      --badge-scanner: #2563eb;
    }
    * {
      box-sizing: border-box;
      margin: 0;
      padding: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Oxygen, Ubuntu, Cantarell, "Helvetica Neue", sans-serif;
    }
    body {
      background-color: var(--bg);
      color: var(--text-main);
      padding: 24px;
      line-height: 1.5;
    }
    header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 16px;
      margin-bottom: 24px;
      padding-bottom: 16px;
      border-bottom: 1px solid var(--card-border);
    }
    .header-title {
      display: flex;
      align-items: center;
      gap: 12px;
    }
    .shield-icon {
      width: 34px;
      height: 34px;
      background: linear-gradient(135deg, #ef4444, #3b82f6);
      border-radius: 8px;
      display: flex;
      align-items: center;
      justify-content: center;
      font-weight: bold;
      font-size: 18px;
    }
    h1 {
      font-size: 22px;
      font-weight: 700;
      letter-spacing: -0.5px;
    }
    .subhead {
      font-size: 13px;
      color: var(--text-muted);
    }
    .header-actions {
      display: flex;
      align-items: center;
      gap: 12px;
    }
    .status-badge {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 4px 10px;
      border-radius: 9999px;
      font-size: 12px;
      font-weight: 600;
      background: rgba(16, 185, 129, 0.15);
      color: var(--success);
      border: 1px solid rgba(16, 185, 129, 0.3);
    }
    .dot {
      width: 8px;
      height: 8px;
      border-radius: 50%;
      background: var(--success);
      box-shadow: 0 0 8px var(--success);
    }
    .btn {
      background: #1f2937;
      color: var(--text-main);
      border: 1px solid var(--card-border);
      padding: 8px 14px;
      border-radius: 6px;
      cursor: pointer;
      font-size: 13px;
      font-weight: 500;
      transition: all 0.2s;
    }
    .btn:hover {
      background: #374151;
      border-color: #4b5563;
    }
    .btn-primary {
      background: var(--primary);
      border-color: var(--primary);
      color: #fff;
    }
    .btn-primary:hover {
      background: #2563eb;
    }
    .toggle-wrap {
      display: flex;
      align-items: center;
      gap: 8px;
      font-size: 13px;
      color: var(--text-muted);
    }
    .toggle-wrap input[type="checkbox"] {
      cursor: pointer;
      width: 16px;
      height: 16px;
      accent-color: var(--primary);
    }

    /* Grid layouts */
    .metric-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
      gap: 16px;
      margin-bottom: 24px;
    }
    .card {
      background: var(--card-bg);
      border: 1px solid var(--card-border);
      border-radius: 10px;
      padding: 18px;
      box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.2);
    }
    .card-title {
      font-size: 12px;
      text-transform: uppercase;
      letter-spacing: 0.5px;
      color: var(--text-muted);
      margin-bottom: 8px;
    }
    .card-val {
      font-size: 32px;
      font-weight: 700;
      color: var(--text-main);
      line-height: 1.1;
    }
    .card-sub {
      font-size: 12px;
      color: var(--text-muted);
      margin-top: 6px;
    }
    .val-danger { color: var(--danger); }
    .val-warning { color: var(--warning); }
    .val-primary { color: var(--primary); }
    .val-purple { color: var(--purple); }

    .panels-grid {
      display: grid;
      grid-template-columns: 2fr 1fr;
      gap: 16px;
      margin-bottom: 24px;
    }
    @media (max-width: 900px) {
      .panels-grid {
        grid-template-columns: 1fr;
      }
    }

    /* Distribution bar styling */
    .cat-bar-item {
      margin-bottom: 14px;
    }
    .cat-bar-head {
      display: flex;
      justify-content: space-between;
      font-size: 13px;
      margin-bottom: 4px;
    }
    .cat-bar-track {
      background: #1f2937;
      height: 10px;
      border-radius: 6px;
      overflow: hidden;
      display: flex;
    }
    .cat-bar-fill {
      height: 100%;
      border-radius: 6px;
      transition: width 0.4s ease;
    }

    /* Table & Log view */
    .toolbar {
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 12px;
      margin-bottom: 14px;
    }
    .search-input {
      background: #1f2937;
      border: 1px solid var(--card-border);
      color: var(--text-main);
      padding: 8px 12px;
      border-radius: 6px;
      font-size: 13px;
      min-width: 260px;
    }
    .search-input:focus {
      outline: none;
      border-color: var(--primary);
    }
    .select-input {
      background: #1f2937;
      border: 1px solid var(--card-border);
      color: var(--text-main);
      padding: 8px 12px;
      border-radius: 6px;
      font-size: 13px;
      cursor: pointer;
    }
    .table-container {
      overflow-x: auto;
      border-radius: 8px;
      border: 1px solid var(--card-border);
    }
    table {
      width: 100%;
      border-collapse: collapse;
      text-align: left;
      font-size: 13px;
    }
    thead {
      background: #1f2937;
      color: var(--text-muted);
    }
    th, td {
      padding: 12px 14px;
      border-bottom: 1px solid var(--card-border);
    }
    tbody tr:hover {
      background: rgba(255, 255, 255, 0.02);
    }
    .badge {
      display: inline-block;
      padding: 3px 8px;
      border-radius: 4px;
      font-size: 11px;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.5px;
    }
    .badge-sqli { background: rgba(239, 68, 68, 0.2); color: #f87171; border: 1px solid rgba(239, 68, 68, 0.4); }
    .badge-xss { background: rgba(245, 158, 11, 0.2); color: #fbbf24; border: 1px solid rgba(245, 158, 11, 0.4); }
    .badge-cmdi { background: rgba(139, 92, 246, 0.2); color: #c084fc; border: 1px solid rgba(139, 92, 246, 0.4); }
    .badge-path { background: rgba(6, 182, 212, 0.2); color: #22d3ee; border: 1px solid rgba(6, 182, 212, 0.4); }
    .badge-scanner { background: rgba(59, 130, 246, 0.2); color: #60a5fa; border: 1px solid rgba(59, 130, 246, 0.4); }
    .badge-other { background: rgba(156, 163, 175, 0.2); color: #9ca3af; border: 1px solid rgba(156, 163, 175, 0.4); }

    .payload-cell {
      max-width: 300px;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
      font-family: monospace;
      color: #f87171;
      background: rgba(0, 0, 0, 0.3);
      padding: 4px 6px;
      border-radius: 4px;
      cursor: pointer;
    }
    .payload-cell:hover {
      border: 1px solid #f87171;
    }
    .method-badge {
      font-weight: 700;
      font-size: 11px;
      padding: 2px 6px;
      border-radius: 3px;
      background: #374151;
    }
    .mono {
      font-family: monospace;
      font-size: 12px;
    }

    /* Modal for inspect payload */
    .modal {
      display: none;
      position: fixed;
      top: 0; left: 0; width: 100%; height: 100%;
      background: rgba(0,0,0,0.7);
      backdrop-filter: blur(2px);
      z-index: 100;
      align-items: center;
      justify-content: center;
    }
    .modal-content {
      background: #111827;
      border: 1px solid var(--card-border);
      border-radius: 8px;
      width: 90%;
      max-width: 600px;
      padding: 20px;
    }
    .modal-head {
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 12px;
    }
    .modal-body {
      background: #000;
      padding: 12px;
      border-radius: 6px;
      font-family: monospace;
      font-size: 13px;
      color: #f87171;
      word-break: break-all;
      max-height: 250px;
      overflow-y: auto;
      margin-bottom: 16px;
    }
    .close-btn {
      background: none;
      border: none;
      color: var(--text-muted);
      font-size: 20px;
      cursor: pointer;
    }
  </style>
</head>
<body>

  <header>
    <div class="header-title">
      <div class="shield-icon">🛡</div>
      <div>
        <h1>Next-Gen WAF Security Dashboard</h1>
        <div class="subhead">Real-Time Threat Telemetry & Attack Inspection</div>
      </div>
    </div>
    <div class="header-actions">
      <div class="status-badge"><span class="dot"></span> Active Protection</div>
      <div class="toggle-wrap">
        <input type="checkbox" id="autoRefresh" checked>
        <label for="autoRefresh">Auto-Refresh (3s)</label>
      </div>
      <button class="btn btn-primary" id="refreshBtn">Refresh Now</button>
    </div>
  </header>

  <!-- Metric summary cards -->
  <div class="metric-grid">
    <div class="card">
      <div class="card-title">Total Blocked Attacks</div>
      <div class="card-val val-danger" id="totalBlocked">0</div>
      <div class="card-sub">Layer 7 threat strikes</div>
    </div>
    <div class="card">
      <div class="card-title">Threat Categories</div>
      <div class="card-val val-warning" id="totalCategories">0</div>
      <div class="card-sub">Distinct attack vectors</div>
    </div>
    <div class="card">
      <div class="card-title">Unique Attacker IPs</div>
      <div class="card-val val-primary" id="uniqueIps">0</div>
      <div class="card-sub">Tracked by reputation engine</div>
    </div>
    <div class="card">
      <div class="card-title">Active Redis Bans</div>
      <div class="card-val val-purple" id="activeBans">0</div>
      <div class="card-sub">Automatic 429 enforcement</div>
    </div>
  </div>

  <!-- Panels: Attack Categories Distribution & Top Attackers -->
  <div class="panels-grid">
    <div class="card">
      <div class="card-title">Attack Volume by Threat Category</div>
      <div id="categoryBars" style="margin-top: 16px;">
        <div style="color: var(--text-muted); font-size: 13px;">No attack data recorded yet.</div>
      </div>
    </div>
    <div class="card">
      <div class="card-title">Top Attacking IP Addresses</div>
      <div id="topIpsList" style="margin-top: 14px;">
        <div style="color: var(--text-muted); font-size: 13px;">No active attackers.</div>
      </div>
    </div>
  </div>

  <!-- Recent Attacks Table & Live Payload Inspector -->
  <div class="card">
    <div class="toolbar">
      <div>
        <h2 style="font-size: 16px; font-weight: 600;">Live Attack Stream & Payloads</h2>
        <div style="font-size: 12px; color: var(--text-muted);">Inspection of blocked payloads in chronological order</div>
      </div>
      <div style="display: flex; gap: 10px; align-items: center;">
        <select id="categoryFilter" class="select-input">
          <option value="">All Categories</option>
          <option value="sqli">SQL Injection</option>
          <option value="xss">Cross-Site Scripting (XSS)</option>
          <option value="command_injection">OS Command Injection</option>
          <option value="path_traversal">Path Traversal</option>
          <option value="scanner">Security Scanner</option>
          <option value="webshell">Webshell</option>
          <option value="rate_limit">Rate Limiting</option>
        </select>
        <input type="text" id="searchInput" class="search-input" placeholder="Filter by IP, URL, or payload...">
      </div>
    </div>

    <div class="table-container">
      <table>
        <thead>
          <tr>
            <th>Timestamp</th>
            <th>Client IP</th>
            <th>Method & Target URL</th>
            <th>Category</th>
            <th>Rule ID</th>
            <th>Blocked Payload Excerpt</th>
            <th>Request ID</th>
          </tr>
        </thead>
        <tbody id="attackTableBody">
          <tr>
            <td colspan="7" style="text-align: center; color: var(--text-muted); padding: 24px;">
              Awaiting inbound attack events...
            </td>
          </tr>
        </tbody>
      </table>
    </div>
  </div>

  <!-- Modal for inspecting payload -->
  <div class="modal" id="payloadModal">
    <div class="modal-content">
      <div class="modal-head">
        <h3 style="font-size: 16px;">Detailed Payload Inspection</h3>
        <button class="close-btn" id="closeModalBtn">&times;</button>
      </div>
      <div style="font-size: 12px; color: var(--text-muted); margin-bottom: 8px;">Triggering payload (canonicalized & redacted):</div>
      <div class="modal-body" id="modalPayload"></div>
      <div style="display: flex; justify-content: flex-end;">
        <button class="btn" id="modalCloseAction">Close</button>
      </div>
    </div>
  </div>

  <script>
    let allAttacks = [];

    const categoryColors = {
      sqli: '#ef4444',
      xss: '#f59e0b',
      command_injection: '#8b5cf6',
      path_traversal: '#06b6d4',
      scanner: '#3b82f6',
      webshell: '#ec4899',
      rate_limit: '#f43f5e',
      ban: '#9333ea',
      default: '#9ca3af'
    };

    function getBadgeClass(cat) {
      if (!cat) return 'badge-other';
      cat = cat.toLowerCase();
      if (cat.includes('sqli')) return 'badge-sqli';
      if (cat.includes('xss')) return 'badge-xss';
      if (cat.includes('command') || cat.includes('cmdi')) return 'badge-cmdi';
      if (cat.includes('traversal') || cat.includes('path')) return 'badge-path';
      if (cat.includes('scanner')) return 'badge-scanner';
      return 'badge-other';
    }

    async function fetchStats() {
      try {
        const resp = await fetch('/__waf/api/stats');
        if (!resp.ok) return;
        const data = await resp.json();
        updateUI(data);
      } catch (e) {
        console.error("Dashboard fetch error:", e);
      }
    }

    function updateUI(data) {
      // Summary cards
      document.getElementById('totalBlocked').innerText = data.summary.total_blocked.toLocaleString();
      document.getElementById('totalCategories').innerText = data.summary.threat_categories;
      document.getElementById('uniqueIps').innerText = data.summary.unique_ips;
      document.getElementById('activeBans').innerText = data.summary.active_bans;

      // Category breakdown bars
      const catContainer = document.getElementById('categoryBars');
      const cats = data.categories || {};
      const catEntries = Object.entries(cats).sort((a,b) => b[1] - a[1]);
      const total = data.summary.total_blocked || 1;

      if (catEntries.length === 0) {
        catContainer.innerHTML = '<div style="color: var(--text-muted); font-size: 13px;">No threats recorded yet.</div>';
      } else {
        catContainer.innerHTML = catEntries.map(([cat, count]) => {
          const pct = Math.round((count / total) * 100);
          const color = categoryColors[cat.toLowerCase()] || categoryColors.default;
          return `
            <div class="cat-bar-item">
              <div class="cat-bar-head">
                <span style="font-weight: 600; text-transform: uppercase;">${cat}</span>
                <span>${count.toLocaleString()} (${pct}%)</span>
              </div>
              <div class="cat-bar-track">
                <div class="cat-bar-fill" style="width: ${pct}%; background: ${color};"></div>
              </div>
            </div>
          `;
        }).join('');
      }

      // Top IPs
      const ipsContainer = document.getElementById('topIpsList');
      const topIps = data.top_ips || [];
      if (topIps.length === 0) {
        ipsContainer.innerHTML = '<div style="color: var(--text-muted); font-size: 13px;">No attacker IPs logged.</div>';
      } else {
        ipsContainer.innerHTML = topIps.map((item, idx) => `
          <div style="display: flex; justify-content: space-between; padding: 6px 0; border-bottom: 1px solid var(--card-border); font-size: 13px;">
            <span class="mono">${idx + 1}. ${item.ip}</span>
            <span style="font-weight: 600; color: var(--danger);">${item.count} attacks</span>
          </div>
        `).join('');
      }

      // Store attacks for client-side filtering
      allAttacks = data.recent_attacks || [];
      renderAttackTable();
    }

    function renderAttackTable() {
      const tbody = document.getElementById('attackTableBody');
      const categoryFilter = document.getElementById('categoryFilter').value.toLowerCase();
      const searchQuery = document.getElementById('searchInput').value.toLowerCase();

      const filtered = allAttacks.filter(a => {
        if (categoryFilter && !a.category.toLowerCase().includes(categoryFilter)) {
          return false;
        }
        if (searchQuery) {
          const hay = `${a.ip} ${a.url} ${a.payload} ${a.rule_id} ${a.request_id}`.toLowerCase();
          if (!hay.includes(searchQuery)) return false;
        }
        return true;
      });

      if (filtered.length === 0) {
        tbody.innerHTML = `
          <tr>
            <td colspan="7" style="text-align: center; color: var(--text-muted); padding: 24px;">
              No matching attacks found.
            </td>
          </tr>
        `;
        return;
      }

      tbody.innerHTML = filtered.map(a => {
        const timeStr = a.timestamp ? a.timestamp.replace('T', ' ').substring(0, 19) + ' UTC' : '-';
        const badgeClass = getBadgeClass(a.category);
        const payloadEsc = escapeHtml(a.payload || '(none)');
        return `
          <tr>
            <td class="mono" style="color: var(--text-muted);">${timeStr}</td>
            <td class="mono" style="font-weight: 600;">${escapeHtml(a.ip)}</td>
            <td>
              <span class="method-badge">${escapeHtml(a.method || 'GET')}</span>
              <span class="mono" style="margin-left: 4px;" title="${escapeHtml(a.url)}">${escapeHtml(a.url)}</span>
            </td>
            <td><span class="badge ${badgeClass}">${escapeHtml(a.category)}</span></td>
            <td class="mono" style="font-size: 11px;">${escapeHtml(a.rule_id)}</td>
            <td>
              <div class="payload-cell" onclick="openPayloadModal('${escapeJs(a.payload || '')}')" title="Click to view full payload">
                ${payloadEsc}
              </div>
            </td>
            <td class="mono" style="font-size: 11px; color: var(--text-muted);">${escapeHtml(a.request_id.substring(0, 8))}...</td>
          </tr>
        `;
      }).join('');
    }

    function escapeHtml(str) {
      if (!str) return '';
      return str.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#039;");
    }

    function escapeJs(str) {
      if (!str) return '';
      return str.replace(/\\\\/g, '\\\\\\\\').replace(/'/g, "\\\\'").replace(/"/g, '\\"').replace(/\\n/g, '\\\\n').replace(/\\r/g, '');
    }

    // Modal controls
    const modal = document.getElementById('payloadModal');
    function openPayloadModal(text) {
      document.getElementById('modalPayload').innerText = text || '(empty payload)';
      modal.style.display = 'flex';
    }
    function closeModal() {
      modal.style.display = 'none';
    }
    document.getElementById('closeModalBtn').onclick = closeModal;
    document.getElementById('modalCloseAction').onclick = closeModal;
    window.onclick = function(e) {
      if (e.target === modal) closeModal();
    };

    // Event listeners
    document.getElementById('refreshBtn').onclick = fetchStats;
    document.getElementById('categoryFilter').onchange = renderAttackTable;
    document.getElementById('searchInput').oninput = renderAttackTable;

    // Auto-refresh interval
    setInterval(() => {
      if (document.getElementById('autoRefresh').checked) {
        fetchStats();
      }
    }, 3000);

    // Initial load
    fetchStats();
  </script>
</body>
</html>
"""
