/* ============================================================
   WebSecure Auditor v2.0 — Frontend Application
   ============================================================ */

const API = {
  scan: '/api/scan',
  status: '/api/status',
  plugins: '/api/plugins',
  results: (id) => `/api/scan/${id}/results`,
  report: (id, fmt) => `/api/scan/${id}/report?format=${fmt}`,
  cancel: (id) => `/api/scan/${id}/cancel`,
};

let socket = null;
let currentScanId = null;
let isScanning = false;
let findingsCache = [];

/* ======================== INIT ======================== */

document.addEventListener('DOMContentLoaded', () => {
  initSocket();
  loadPluginList();
  loadStatus();
  setupEventListeners();
  setInterval(loadStatus, 5000);
});

/* ======================== WEBSOCKET ======================== */

function initSocket() {
  socket = io({ transports: ['websocket', 'polling'] });

  socket.on('connect', () => {
    showToast('Connected to scan engine', 'success');
    updateConnectionStatus(true);
  });

  socket.on('disconnect', () => {
    updateConnectionStatus(false);
  });

  socket.on('scan_progress', (data) => {
    updateProgress(data.progress, data.message, data.status);
  });

  socket.on('scan_complete', (data) => {
    isScanning = false;
    currentScanId = data.scan_id;
    updateProgress(100, 'Scan complete', 'completed');
    renderResults(data);
    renderCharts(data);
    renderFindings(data.findings || []);
    renderHistory();
    toggleScanForm(true);
    showToast(`Scan complete — Score: ${data.security_score}/100`, 'success');
  });
}

function updateConnectionStatus(connected) {
  const dot = document.querySelector('.status-dot');
  const text = document.querySelector('.status-text');
  if (dot) {
    dot.style.background = connected ? 'var(--accent-green)' : 'var(--accent-red)';
    dot.style.boxShadow = connected
      ? '0 0 10px var(--accent-green)'
      : '0 0 10px var(--accent-red)';
  }
  if (text) text.textContent = connected ? 'Connected' : 'Disconnected';
}

/* ======================== EVENT LISTENERS ======================== */

function setupEventListeners() {
  document.getElementById('scanBtn').addEventListener('click', startScan);
  document.getElementById('targetInput').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') startScan();
  });
}

/* ======================== SCAN ======================== */

async function startScan() {
  const target = document.getElementById('targetInput').value.trim();
  if (!target) {
    showToast('Please enter a target URL', 'error');
    return;
  }

  isScanning = true;
  currentScanId = null;
  toggleScanForm(false);

  document.querySelector('.progress-section').classList.add('active');
  updateProgress(0, 'Starting scan...', 'starting');
  clearResults();

  try {
    const resp = await fetch(API.scan, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ target }),
    });
    const data = await resp.json();
    if (data.error) throw new Error(data.error);
    currentScanId = data.scan_id;
  } catch (err) {
    showToast(`Error: ${err.message}`, 'error');
    isScanning = false;
    toggleScanForm(true);
  }
}

async function cancelScan() {
  if (!currentScanId) return;
  try {
    await fetch(API.cancel(currentScanId), { method: 'POST' });
    showToast('Scan cancelled', 'info');
    isScanning = false;
    toggleScanForm(true);
  } catch (err) {
    showToast(`Cancel failed: ${err.message}`, 'error');
  }
}

/* ======================== UI UPDATES ======================== */

function toggleScanForm(enabled) {
  document.getElementById('scanBtn').disabled = !enabled;
  document.getElementById('targetInput').disabled = !enabled;
  document.getElementById('scanBtn').textContent = enabled ? 'Start Scan' : 'Scanning...';
}

function updateProgress(pct, message, status) {
  const bar = document.getElementById('progressBar');
  const pctEl = document.getElementById('progressPct');
  const msgEl = document.getElementById('progressMessage');
  const statusEl = document.getElementById('scanStatus');

  if (bar) bar.style.width = `${Math.min(pct, 100)}%`;
  if (pctEl) pctEl.textContent = `${Math.round(pct)}%`;
  if (msgEl) msgEl.textContent = message || '';

  if (statusEl) {
    if (status === 'running') {
      statusEl.innerHTML = '<span class="scanning">● Scanning</span>';
    } else if (status === 'completed') {
      statusEl.innerHTML = '<span style="color:var(--accent-green)">● Complete</span>';
    } else {
      statusEl.textContent = '';
    }
  }
}

function clearResults() {
  document.querySelector('.metrics-grid').innerHTML = '';
  document.querySelector('.findings-body').innerHTML = '';
  document.querySelector('.chart-container .bar-chart').innerHTML = '';
  findingsCache = [];
}

/* ======================== RENDER RESULTS ======================== */

function renderResults(data) {
  const s = data.summary || {};
  const score = data.security_score || 0;
  const scoreClass = score >= 80 ? 'score-safe' : score >= 50 ? 'score-warning' : 'score-danger';

  const metrics = [
    { icon: '🛡️', value: score, label: 'Security Score', cls: scoreClass },
    { icon: '🔴', value: s.critical || 0, label: 'Critical', cls: 'sev-critical' },
    { icon: '🟠', value: s.high || 0, label: 'High', cls: 'sev-high' },
    { icon: '🟡', value: s.medium || 0, label: 'Medium', cls: 'sev-medium' },
    { icon: '🟢', value: s.low || 0, label: 'Low', cls: 'sev-low' },
    { icon: '🔵', value: s.info || 0, label: 'Info', cls: 'sev-info' },
  ];

  const grid = document.querySelector('.metrics-grid');
  grid.innerHTML = metrics.map(m => `
    <div class="metric-card ${m.cls}">
      <div class="icon">${m.icon}</div>
      <div class="value">${m.value}</div>
      <div class="label">${m.label}</div>
    </div>
  `).join('');
}

function renderCharts(data) {
  const s = data.summary || {};
  const chart = document.querySelector('.chart-container .bar-chart');
  if (!chart) return;

  const items = [
    { key: 'critical', label: 'Critical', cls: 'critical' },
    { key: 'high', label: 'High', cls: 'high' },
    { key: 'medium', label: 'Medium', cls: 'medium' },
    { key: 'low', label: 'Low', cls: 'low' },
    { key: 'info', label: 'Info', cls: 'info' },
  ];

  const maxVal = Math.max(...items.map(i => s[i.key] || 0), 1);

  chart.innerHTML = items.map(item => {
    const val = s[item.key] || 0;
    const pct = (val / maxVal) * 100;
    return `
      <div class="bar-group">
        <div class="bar-value">${val}</div>
        <div class="bar ${item.cls}" style="height:${Math.max(pct, 4)}%"></div>
        <div class="bar-label">${item.label}</div>
      </div>
    `;
  }).join('');
}

function renderFindings(findings) {
  findingsCache = findings;
  const tbody = document.querySelector('.findings-body');
  const headerCount = document.querySelector('.panel-header .count');

  if (headerCount) headerCount.textContent = `${findings.length} finding(s)`;

  if (!findings.length) {
    tbody.innerHTML = `<tr><td colspan="5"><div class="empty-state">
      <div class="icon">✅</div>
      <h4>No vulnerabilities found</h4>
      <p>Your target passed all security checks</p>
    </div></td></tr>`;
    return;
  }

  tbody.innerHTML = findings.map(f => `
    <tr onclick="showFindingDetail(${JSON.stringify(f).replace(/"/g, '&quot;')})">
      <td><span class="severity-badge ${f.severity.toLowerCase()}">${f.severity}</span></td>
      <td>
        <div class="finding-name">${f.name}</div>
        <div class="finding-desc">${f.description.substring(0, 120)}</div>
        <div class="finding-remediation">${f.remediation.substring(0, 100)}</div>
      </td>
      <td>${f.category}</td>
      <td>${f.cve ? `<span class="finding-cve">${f.cve}</span>` : '-'}</td>
      <td style="text-align:center;font-family:var(--font-mono)">${f.cvss || '-'}</td>
    </tr>
  `).join('');
}

/* ======================== FINDING DETAIL MODAL ======================== */

function showFindingDetail(finding) {
  const overlay = document.getElementById('detailModal');
  const body = document.getElementById('modalBody');

  body.innerHTML = `
    <div class="modal-section">
      <label>Finding</label>
      <div class="value" style="font-size:1.1rem;font-weight:600">${finding.name}</div>
    </div>
    <div style="display:flex;gap:1rem;flex-wrap:wrap;margin-bottom:1rem">
      <div class="modal-section">
        <label>Severity</label>
        <div class="value"><span class="severity-badge ${finding.severity.toLowerCase()}">${finding.severity}</span></div>
      </div>
      <div class="modal-section">
        <label>CVSS Score</label>
        <div class="value" style="font-family:var(--font-mono)">${finding.cvss || 'N/A'}</div>
      </div>
      <div class="modal-section">
        <label>CVE</label>
        <div class="value" style="font-family:var(--font-mono)">${finding.cve || 'N/A'}</div>
      </div>
      <div class="modal-section">
        <label>Category</label>
        <div class="value">${finding.category}</div>
      </div>
    </div>
    <div class="modal-section">
      <label>Description</label>
      <div class="value">${finding.description}</div>
    </div>
    <div class="modal-section">
      <label>Remediation</label>
      <div class="value" style="color:var(--accent-green)">${finding.remediation}</div>
    </div>
    ${finding.evidence ? `
    <div class="modal-section">
      <label>Evidence</label>
      <div class="value" style="font-family:var(--font-mono);font-size:0.8rem;background:var(--bg-primary);padding:0.75rem;border-radius:8px;word-break:break-all">${finding.evidence}</div>
    </div>` : ''}
    ${finding.url ? `
    <div class="modal-section">
      <label>URL</label>
      <div class="value" style="font-family:var(--font-mono);font-size:0.8rem">${finding.url}</div>
    </div>` : ''}
  `;
  overlay.classList.add('active');
}

function closeModal() {
  document.getElementById('detailModal').classList.remove('active');
}

document.getElementById('detailModal').addEventListener('click', (e) => {
  if (e.target === e.currentTarget) closeModal();
});

/* ======================== EXPORT ======================== */

async function exportReport(fmt) {
  if (!currentScanId) {
    showToast('No scan results to export', 'error');
    return;
  }
  window.open(API.report(currentScanId, fmt), '_blank');
  showToast(`Exporting ${fmt.toUpperCase()} report...`, 'info');
}

/* ======================== PLUGIN LIST ======================== */

async function loadPluginList() {
  try {
    const resp = await fetch(API.plugins);
    const data = await resp.json();
    const el = document.getElementById('pluginList');
    if (el && data.plugins) {
      el.innerHTML = data.plugins.map(p =>
        `<div style="padding:0.4rem 0;border-bottom:1px solid var(--border);font-size:0.82rem">
          <span style="color:var(--accent-cyan);font-family:var(--font-mono)">${p.name}</span>
          <span style="color:var(--text-muted);margin-left:0.5rem">v${p.version}</span>
          <span style="color:var(--text-secondary);font-size:0.75rem;margin-left:0.5rem">[${p.category}]</span>
        </div>`
      ).join('');
    }
  } catch {}
}

/* ======================== STATUS ======================== */

async function loadStatus() {
  try {
    const resp = await fetch(API.status);
    const data = await resp.json();
    const el = document.getElementById('engineStatus');
    if (el) {
      el.textContent = `Active: ${data.active_scans} | Complete: ${data.completed_scans} | Plugins: ${data.plugins_loaded}`;
    }
  } catch {}
}

/* ======================== HISTORY ======================== */

async function renderHistory() {
  try {
    const resp = await fetch(API.status);
    const data = await resp.json();
    const el = document.querySelector('.history-list');
    if (!el) return;

    const completedEl = document.getElementById('completedScansCount');
    if (completedEl) completedEl.textContent = data.completed_scans;

    if (data.completed_scans === 0) {
      el.innerHTML = '<div class="empty-state"><p>No previous scans</p></div>';
      return;
    }
  } catch {}
}

/* ======================== TOAST ======================== */

function showToast(message, type = 'info') {
  const container = document.querySelector('.toast-container');
  const toast = document.createElement('div');
  toast.className = `toast ${type}`;
  toast.textContent = message;
  container.appendChild(toast);
  setTimeout(() => {
    toast.style.opacity = '0';
    toast.style.transform = 'translateX(100px)';
    toast.style.transition = '0.3s ease';
    setTimeout(() => toast.remove(), 300);
  }, 4000);
}
