/* ═══════════════════════════════════════════════════════════════
   SOC Automation Engine — Dashboard Application Logic
   Auto-refreshes every 10 seconds from /api/* endpoints
   ═══════════════════════════════════════════════════════════════ */

'use strict';

// ── Config ───────────────────────────────────────────────────────
const API_BASE       = '';          // same origin as server
const REFRESH_MS     = 10_000;      // 10-second auto-refresh
const MAX_ALERTS     = 50;

// ── State ────────────────────────────────────────────────────────
let _currentView     = 'overview';
let _alertData       = [];
let _blocklistData   = [];
let _statsData       = {};
let _refreshTimer    = null;
let _isOnline        = false;

// ── Initialisation ────────────────────────────────────────────────
document.addEventListener('DOMContentLoaded', () => {
  setupNav();
  setupClock();
  createToastContainer();
  refreshAll();
  _refreshTimer = setInterval(refreshAll, REFRESH_MS);
});

// ── Navigation ────────────────────────────────────────────────────
function setupNav() {
  document.querySelectorAll('.nav-item').forEach(item => {
    item.addEventListener('click', e => {
      e.preventDefault();
      const view = item.dataset.view;
      switchView(view);
    });
  });
}

function switchView(name) {
  _currentView = name;

  // Update nav items
  document.querySelectorAll('.nav-item').forEach(item => {
    item.classList.toggle('active', item.dataset.view === name);
  });

  // Update views
  document.querySelectorAll('.view').forEach(view => {
    view.classList.toggle('active', view.id === `view-${name}`);
  });

  // Lazy-render report on first visit
  if (name === 'report') renderReport();
}

// ── Clock ─────────────────────────────────────────────────────────
function setupClock() {
  const tick = () => {
    const el = document.getElementById('topbar-time');
    if (el) el.textContent = new Date().toLocaleTimeString('en-IN', { hour12: false });
  };
  tick();
  setInterval(tick, 1000);
}

// ── Data Fetching ─────────────────────────────────────────────────
async function fetchJSON(endpoint) {
  const resp = await fetch(API_BASE + endpoint, { cache: 'no-cache' });
  if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
  return resp.json();
}

window.refreshAll = async function () {
  const btn = document.getElementById('btn-refresh');
  if (btn) btn.classList.add('spinning');

  try {
    const [stats, blocklist, alerts] = await Promise.all([
      fetchJSON('/api/stats'),
      fetchJSON('/api/blocklist'),
      fetchJSON('/api/alerts'),
    ]);

    _statsData     = stats;
    _blocklistData = blocklist;
    _alertData     = alerts;

    setOnlineStatus(true);
    renderStats(stats);
    renderAlertsOverview(alerts);
    renderBlocklistOverview(blocklist);
    renderInfoBar(stats);
    renderFullAlerts(alerts);
    renderFullBlocklist(blocklist);
    renderInbox(stats);
    updateSidebarBadge(alerts);

    // Refresh report if it's the active view
    if (_currentView === 'report') renderReport();

  } catch (err) {
    setOnlineStatus(false);
    console.warn('API error:', err.message);
  } finally {
    if (btn) btn.classList.remove('spinning');
  }
};

// ── Online / Offline status ───────────────────────────────────────
function setOnlineStatus(online) {
  _isOnline = online;
  const dot    = document.getElementById('engine-status-dot');
  const text   = document.getElementById('engine-status-text');
  const badge  = document.getElementById('live-badge');
  const sidebar = document.getElementById('last-updated-sidebar');

  if (dot)  { dot.className = `status-dot ${online ? 'online' : 'error'}`; }
  if (text) { text.textContent = online ? 'Engine Online' : 'Offline'; }
  if (badge) {
    badge.className = `live-badge ${online ? '' : 'offline'}`;
    badge.innerHTML = online
      ? '<span class="live-dot"></span> LIVE'
      : '<span class="live-dot"></span> OFFLINE';
  }
  if (sidebar) {
    sidebar.textContent = online
      ? `Updated ${new Date().toLocaleTimeString('en-IN', { hour12: false })}`
      : '— no connection';
  }
}

// ── Stat Cards ────────────────────────────────────────────────────
function renderStats(s) {
  setText('stat-emails',  s.emails_scanned  ?? 0);
  setText('stat-urls',    s.urls_analyzed   ?? 0);
  setText('stat-threats', s.threats_detected ?? 0);
  setText('stat-blocked', s.urls_blocked    ?? 0);
}

// ── Recent Alerts (Overview) ──────────────────────────────────────
function renderAlertsOverview(alerts) {
  const tbody = document.getElementById('alerts-tbody');
  const count = document.getElementById('overview-alert-count');
  if (!tbody) return;

  if (count) count.textContent = `${alerts.length} threat${alerts.length !== 1 ? 's' : ''}`;

  if (alerts.length === 0) {
    tbody.innerHTML = `<tr class="empty-row"><td colspan="5">No alerts yet — inbox is clean ✅</td></tr>`;
    return;
  }

  tbody.innerHTML = alerts.slice(0, 8).map(a => `
    <tr>
      <td class="ts-cell">${fmtTime(a.timestamp)}</td>
      <td><span class="url-cell" title="${esc(a.url)}">${esc(a.url)}</span></td>
      <td>${levelBadge(a.threat_level)}</td>
      <td class="ts-cell">${esc(a.source_file || '—')}</td>
      <td class="ts-cell">${esc(a.sender || '—')}</td>
    </tr>
  `).join('');
}

// ── Blocklist Mini ────────────────────────────────────────────────
function renderBlocklistOverview(entries) {
  const el    = document.getElementById('blocklist-mini');
  const count = document.getElementById('overview-block-count');
  if (!el) return;

  if (count) count.textContent = `${entries.length} entr${entries.length !== 1 ? 'ies' : 'y'}`;

  if (entries.length === 0) {
    el.innerHTML = `<div class="empty-state">Blocklist empty</div>`;
    return;
  }

  el.innerHTML = entries.map(e => `
    <div class="blocklist-mini-item">
      <span class="blocklist-lock">🔒</span>
      <span class="blocklist-url" title="${esc(e.url)}">${esc(e.url)}</span>
    </div>
  `).join('');
}

// ── Info Bar ──────────────────────────────────────────────────────
function renderInfoBar(s) {
  setText('info-last-scan',   s.last_scan ? fmtTs(s.last_scan) : 'Never');
  setText('info-inbox-count', `${s.inbox_file_count ?? 0} file(s)`);
  setText('info-report-count',`${s.report_count ?? 0} file(s)`);
}

// ── Full Alerts View ──────────────────────────────────────────────
function renderFullAlerts(alerts) {
  const tbody = document.getElementById('full-alerts-tbody');
  const count = document.getElementById('full-alert-count');
  if (!tbody) return;

  if (count) count.textContent = `${alerts.length} alert(s)`;

  if (alerts.length === 0) {
    tbody.innerHTML = `<tr class="empty-row"><td colspan="6">No alerts recorded.</td></tr>`;
    return;
  }

  tbody.innerHTML = alerts.map(a => `
    <tr>
      <td class="ts-cell">${fmtTs(a.timestamp)}</td>
      <td><span class="url-cell" title="${esc(a.url)}">${esc(a.url)}</span></td>
      <td>${levelBadge(a.threat_level)}</td>
      <td class="ts-cell">${esc(a.source_file || '—')}</td>
      <td class="ts-cell">${esc(a.sender || '—')}</td>
      <td class="ts-cell">${esc(a.subject || '—')}</td>
    </tr>
  `).join('');
}

// ── Full Blocklist View ───────────────────────────────────────────
let _blocklistAll = [];

function renderFullBlocklist(entries) {
  _blocklistAll = entries;
  const count = document.getElementById('blocklist-view-count');
  if (count) count.textContent = `${entries.length} entr${entries.length !== 1 ? 'ies' : 'y'}`;
  _renderFilteredBlocklist(entries);
}

function _renderFilteredBlocklist(entries) {
  const tbody = document.getElementById('blocklist-tbody');
  if (!tbody) return;

  if (entries.length === 0) {
    tbody.innerHTML = `<tr class="empty-row"><td colspan="3">Blocklist is empty.</td></tr>`;
    return;
  }

  tbody.innerHTML = entries.map((e, i) => `
    <tr>
      <td class="ts-cell">${i + 1}</td>
      <td><span class="url-cell full-table" title="${esc(e.url)}">${esc(e.url)}</span></td>
      <td class="ts-cell">${esc(e.note || '—')}</td>
    </tr>
  `).join('');
}

window.filterBlocklist = function () {
  const q = (document.getElementById('blocklist-search')?.value || '').toLowerCase();
  const filtered = _blocklistAll.filter(e =>
    e.url.toLowerCase().includes(q) || (e.note || '').toLowerCase().includes(q)
  );
  _renderFilteredBlocklist(filtered);
};

// ── Inbox View ────────────────────────────────────────────────────
function renderInbox(s) {
  const tbody = document.getElementById('inbox-tbody');
  const count = document.getElementById('inbox-view-count');
  const files = s.inbox_files || [];

  if (count) count.textContent = `${files.length} file(s)`;
  if (!tbody) return;

  if (files.length === 0) {
    tbody.innerHTML = `<tr class="empty-row"><td colspan="2">Inbox is empty.</td></tr>`;
    return;
  }

  tbody.innerHTML = files.map((f, i) => `
    <tr>
      <td class="ts-cell">${i + 1}</td>
      <td><span class="url-cell">${esc(f)}</span></td>
    </tr>
  `).join('');
}

// ── Sidebar alert badge ───────────────────────────────────────────
function updateSidebarBadge(alerts) {
  const badge = document.getElementById('sidebar-alert-count');
  if (!badge) return;
  if (alerts.length > 0) {
    badge.textContent = alerts.length;
    badge.classList.add('show');
  } else {
    badge.classList.remove('show');
  }
}

// ── Report View ───────────────────────────────────────────────────
async function renderReport() {
  const el = document.getElementById('report-content');
  if (!el) return;
  try {
    const text = await fetch(API_BASE + '/api/report', { cache: 'no-cache' }).then(r => r.text());
    el.textContent = text || '(Report is empty — run a scan first)';
  } catch {
    el.textContent = 'Could not load report. Make sure the dashboard server is running.';
  }
}

// ── Toast Notifications ───────────────────────────────────────────
function createToastContainer() {
  if (!document.getElementById('toast-container')) {
    const c = document.createElement('div');
    c.id = 'toast-container';
    document.body.appendChild(c);
  }
}

function showToast(msg, type = 'info') {
  const c    = document.getElementById('toast-container');
  const el   = document.createElement('div');
  el.className = `toast ${type === 'threat' ? 'toast-threat' : ''}`;
  el.textContent = msg;
  c.appendChild(el);
  setTimeout(() => el.remove(), 4000);
}

// ── Utilities ─────────────────────────────────────────────────────
function setText(id, val) {
  const el = document.getElementById(id);
  if (el) el.textContent = val;
}

function esc(str) {
  return String(str ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}

function levelBadge(level) {
  const l = (level || 'LOW').toUpperCase();
  const cls = l === 'HIGH' ? 'badge-high' : l === 'MEDIUM' ? 'badge-medium' : 'badge-low';
  return `<span class="badge ${cls}">${l}</span>`;
}

function fmtTs(iso) {
  try {
    return new Date(iso).toLocaleString('en-IN', {
      year:'numeric', month:'short', day:'numeric',
      hour:'2-digit', minute:'2-digit', second:'2-digit', hour12: false
    });
  } catch { return iso; }
}

function fmtTime(iso) {
  try {
    return new Date(iso).toLocaleTimeString('en-IN', { hour12: false });
  } catch { return iso; }
}
