/* ============================================================
   LB Control Plane — Dashboard JavaScript
   Talks to: GET/POST/DELETE /api/v1/routes, /healthz, /readyz,
             /metrics, /api/v1/routes/preview, /api/v1/dataplane/pods
   ============================================================ */

'use strict';

// ===== STATE =====
let API_BASE = 'http://localhost:8080';
let allRoutes = [];
let targetCounter = 0;

// ===== INIT =====
document.addEventListener('DOMContentLoaded', () => {
  updateTimestamp();
  setInterval(updateTimestamp, 1000);

  const saved = localStorage.getItem('lb_api_base');
  if (saved) {
    API_BASE = saved;
    document.getElementById('api-base-url').value = saved;
    updateServerUrlDisplay();
  }

  addTarget(); // start with 1 target in form
  loadAll();
  setInterval(pollHealth, 15000);
});

function updateTimestamp() {
  const el = document.getElementById('topbar-timestamp');
  if (el) el.textContent = new Date().toLocaleString('en-IN', { hour12: false });
}

function updateServerUrlDisplay() {
  const el = document.getElementById('server-url-display');
  if (el) el.textContent = API_BASE.replace(/^https?:\/\//, '');
}

// ===== NAVIGATION =====
function navigate(page) {
  document.querySelectorAll('.page').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.nav-item').forEach(n => n.classList.remove('active'));

  const pageEl = document.getElementById('page-' + page);
  if (pageEl) pageEl.classList.add('active');

  const navEl = document.getElementById('nav-' + page);
  if (navEl) navEl.classList.add('active');

  const titles = {
    dashboard: ['Dashboard', 'Enterprise L7 Load Balancer & Coraza WAF'],
    routes: ['Routes', 'Manage and deploy routing configurations'],
    waf: ['WAF Policies', 'Coraza WAF engine modes and OWASP CRS settings'],
    upstreams: ['Upstream Pools', 'Backend targets and load balancing pools'],
    preview: ['Config Preview', 'Compiled Caddy JSON pushed to :2019/load'],
    health: ['Health & Metrics', 'Liveness, readiness, and Prometheus probes'],
  };

  const t = titles[page] || [page, ''];
  document.getElementById('page-title').textContent = t[0];
  document.getElementById('page-subtitle').textContent = t[1];

  if (page === 'preview') loadCaddyPreview();
  if (page === 'health') { checkLiveness(); checkReadiness(); }
  if (page === 'routes') renderRoutesPage();
  if (page === 'waf') renderWAFPage();
  if (page === 'upstreams') renderUpstreamsPage();

  return false;
}

// ===== SERVER CONNECTION =====
function connectToServer() {
  const val = document.getElementById('api-base-url').value.trim().replace(/\/$/, '');
  if (!val) return;
  API_BASE = val;
  localStorage.setItem('lb_api_base', API_BASE);
  updateServerUrlDisplay();
  toast('info', 'Connecting to ' + API_BASE);
  loadAll();
}

// ===== API HELPERS =====
async function apiFetch(path, options = {}) {
  const url = API_BASE + path;
  const res = await fetch(url, {
    headers: { 'Content-Type': 'application/json', ...options.headers },
    ...options,
  });
  return res;
}

// ===== LOAD ALL DATA =====
async function loadAll() {
  await Promise.all([loadRoutes(), pollHealth()]);
}

// ===== ROUTES =====
async function loadRoutes() {
  try {
    const res = await apiFetch('/api/v1/routes');
    if (!res.ok) throw new Error('HTTP ' + res.status);
    const data = await res.json();
    allRoutes = Array.isArray(data) ? data : (data.routes || data.data || []);
    renderDashboard();
    renderRoutesPage();
    renderWAFPage();
    renderUpstreamsPage();
    updateRouteBadge();
  } catch (e) {
    console.warn('Routes load failed:', e.message);
    allRoutes = [];
    renderDashboard();
    renderRoutesPage();
    renderWAFPage();
    renderUpstreamsPage();
    updateRouteBadge();
  }
}

function updateRouteBadge() {
  const badge = document.getElementById('routes-count-badge');
  if (badge) badge.textContent = allRoutes.length;
}

// ===== DASHBOARD RENDER =====
function renderDashboard() {
  // Stats
  const totalTargets = allRoutes.reduce((acc, r) => acc + ((r.pool?.targets || r.targets || []).length), 0);
  const wafActive = allRoutes.filter(r => r.waf?.engine_mode === 'On').length;

  setEl('stat-routes-val', allRoutes.length);
  setEl('stat-routes-sub', `${allRoutes.filter(r => r.is_active !== false).length} active routes`);
  setEl('stat-upstreams-val', totalTargets);
  setEl('stat-upstreams-sub', `Across ${allRoutes.length} route pools`);
  setEl('stat-waf-val', wafActive);
  setEl('stat-waf-sub', `${allRoutes.length - wafActive} in Detection/Off mode`);

  // Dashboard table (last 5)
  const tbody = document.getElementById('dashboard-routes-tbody');
  if (!tbody) return;

  const preview = allRoutes.slice(0, 5);
  if (preview.length === 0) {
    tbody.innerHTML = `<tr><td colspan="7" class="empty-row">No routes deployed yet. Click <strong>Deploy New Route</strong> to get started.</td></tr>`;
    return;
  }
  tbody.innerHTML = preview.map(r => routeRow(r, true)).join('');
}

// ===== ROUTES PAGE RENDER =====
function renderRoutesPage() {
  const query = (document.getElementById('routes-search')?.value || '').toLowerCase();
  const filtered = allRoutes.filter(r => {
    const domains = (r.domains && r.domains.length > 0) ? r.domains.join(' ') : 'direct ip default';
    return (r.name || '').toLowerCase().includes(query) || domains.toLowerCase().includes(query);
  });

  const tbody = document.getElementById('routes-tbody');
  if (!tbody) return;

  if (filtered.length === 0) {
    tbody.innerHTML = `<tr><td colspan="10" class="empty-row">${query ? 'No routes match your search.' : 'No routes found. Deploy your first route!'}</td></tr>`;
    return;
  }
  tbody.innerHTML = filtered.map(r => routeRow(r, false)).join('');
}

function filterRoutes() {
  renderRoutesPage();
}

function routeRow(r, compact) {
  const id = r.id || '';
  const name = r.name || 'Unnamed';
  const domains = (r.domains && r.domains.length > 0)
    ? r.domains.map(d => `<span class="domain-badge">${esc(d)}</span>`).join('')
    : '<span class="domain-badge ip-fallback-badge" title="Accessible directly on server IP address">🌐 Direct IP (Default)</span>';
  const policy = r.pool?.selection_policy || r.selection_policy || 'round_robin';
  const targets = r.pool?.targets || r.targets || [];
  const waf = r.waf || {};
  const wafMode = waf.engine_mode || 'Off';
  const crs = waf.enable_crs ? '<span class="crs-badge crs-on">CRS ON</span>' : '<span class="crs-badge crs-off">CRS OFF</span>';
  const isActive = r.is_active !== false;
  const created = r.created_at ? new Date(r.created_at).toLocaleDateString('en-IN') : '—';

  const policyBadge = {
    round_robin: '<span class="policy-badge policy-rr">Round Robin</span>',
    least_conn: '<span class="policy-badge policy-lc">Least Conn</span>',
    ip_hash: '<span class="policy-badge policy-ih">IP Hash</span>',
  }[policy] || `<span class="policy-badge policy-rr">${policy}</span>`;

  const wafBadge = {
    On: '<span class="waf-badge waf-on">🛡 BLOCKING</span>',
    DetectionOnly: '<span class="waf-badge waf-detect">👁 DETECT ONLY</span>',
    Off: '<span class="waf-badge waf-off">OFF</span>',
  }[wafMode] || `<span class="waf-badge waf-off">${wafMode}</span>`;

  const statusBadge = isActive
    ? '<span class="status-badge status-active"><span class="status-dot"></span> Active</span>'
    : '<span class="status-badge status-inactive"><span class="status-dot"></span> Inactive</span>';

  const targetCount = `<span style="font-weight:600;color:var(--text-primary)">${targets.length}</span> <span style="color:var(--text-muted);font-size:10px">target${targets.length !== 1 ? 's' : ''}</span>`;

  if (compact) {
    return `<tr>
      <td><div class="route-name">${esc(name)}</div><div class="route-id-hint">${id.slice(0,8)}...</div></td>
      <td>${domains || '—'}</td>
      <td>${policyBadge}</td>
      <td>${targetCount}</td>
      <td>${wafBadge}</td>
      <td>${statusBadge}</td>
      <td><div class="tbl-actions">
        <button class="tbl-btn" onclick="viewRouteDetails('${esc(id)}')" title="GET details">View</button>
        <button class="tbl-btn" onclick="editRoute('${esc(id)}')" title="PUT/PATCH route">Edit</button>
        <button class="tbl-btn danger" onclick="deleteRoute('${esc(id)}', '${esc(name)}')" title="DELETE route">Delete</button>
      </div></td>
    </tr>`;
  }

  const listenPorts = (r.listen_ports || []).map(p => `<span class="domain-badge">${p}</span>`).join('');

  return `<tr>
    <td><div class="route-name">${esc(name)}</div><div class="route-id-hint">${id.slice(0,8) || '—'}...</div></td>
    <td>${domains || '—'}</td>
    <td>${listenPorts || '<span style="color:var(--text-muted)">—</span>'}</td>
    <td>${policyBadge}</td>
    <td>${targetCount}</td>
    <td>${wafBadge}</td>
    <td>${crs}</td>
    <td>${statusBadge}</td>
    <td style="color:var(--text-muted);font-size:11px">${created}</td>
    <td><div class="tbl-actions">
      <button class="tbl-btn" onclick="viewRouteDetails('${esc(id)}')" title="GET details">View</button>
      <button class="tbl-btn" onclick="editRoute('${esc(id)}')" title="PUT/PATCH route">Edit</button>
      <button class="tbl-btn danger" onclick="deleteRoute('${esc(id)}', '${esc(name)}')" title="DELETE route">Delete</button>
    </div></td>
  </tr>`;
}

// ===== WAF PAGE =====
function renderWAFPage() {
  const tbody = document.getElementById('waf-tbody');
  if (!tbody) return;

  if (allRoutes.length === 0) {
    tbody.innerHTML = `<tr><td colspan="5" class="empty-row">No WAF policies configured.</td></tr>`;
    return;
  }

  tbody.innerHTML = allRoutes.map(r => {
    const waf = r.waf || {};
    const mode = waf.engine_mode || 'Off';

    const wafSelect = `
      <select class="form-input form-select" style="padding:3px 8px; font-size:11px; width:135px; background:rgba(255,255,255,0.04); font-weight:600;" onchange="quickPatchWAF('${esc(r.id)}', this.value)">
        <option value="On" ${mode === 'On' ? 'selected' : ''}>🛡 On (Block)</option>
        <option value="DetectionOnly" ${mode === 'DetectionOnly' ? 'selected' : ''}>👁 Detect Only</option>
        <option value="Off" ${mode === 'Off' ? 'selected' : ''}>Off</option>
      </select>
    `;

    const crs = waf.enable_crs
      ? '<span class="crs-badge crs-on">Enabled</span>'
      : '<span class="crs-badge crs-off">Disabled</span>';

    const directives = waf.custom_directives
      ? `<code style="font-family:var(--font-mono);font-size:10.5px;color:var(--text-code);white-space:pre-wrap;word-break:break-all;">${esc(waf.custom_directives.slice(0, 120))}${waf.custom_directives.length > 120 ? '…' : ''}</code>`
      : '<span style="color:var(--text-muted)">—</span>';

    const updated = r.updated_at ? new Date(r.updated_at).toLocaleString('en-IN') : '—';

    return `<tr>
      <td><div class="route-name">${esc(r.name || '—')}</div></td>
      <td>${wafSelect}</td>
      <td>${crs}</td>
      <td style="max-width:280px">${directives}</td>
      <td style="font-size:11px;color:var(--text-muted)">${updated}</td>
      <td><div class="tbl-actions">
        <button class="tbl-btn" onclick="editRoute('${esc(r.id)}')">Edit</button>
        <button class="tbl-btn danger" onclick="deleteRoute('${esc(r.id)}', '${esc(r.name)}')">Delete</button>
      </div></td>
    </tr>`;
  }).join('');
}

// ===== UPSTREAMS PAGE =====
function renderUpstreamsPage() {
  const container = document.getElementById('upstreams-content');
  if (!container) return;

  if (allRoutes.length === 0) {
    container.innerHTML = `<div class="empty-row">No upstream pools configured.</div>`;
    return;
  }

  container.innerHTML = allRoutes.map(r => {
    const pool = r.pool || {};
    const targets = pool.targets || r.targets || [];
    const policy = pool.selection_policy || r.selection_policy || 'round_robin';

    return `<div class="upstream-pool-block">
      <div class="upstream-pool-header">
        <div>
          <div class="upstream-pool-name">${esc(pool.name || r.name || 'Pool')}</div>
          <div class="upstream-pool-meta">Route: ${esc(r.name || '')} · Policy: ${policy}</div>
        </div>
        <div style="display:flex;align-items:center;gap:8px;">
          ${{
            round_robin: '<span class="policy-badge policy-rr">Round Robin</span>',
            least_conn: '<span class="policy-badge policy-lc">Least Connections</span>',
            ip_hash: '<span class="policy-badge policy-ih">IP Hash</span>',
          }[policy] || policy}
          <button class="tbl-btn" onclick="editRoute('${esc(r.id)}')">Edit</button>
          <button class="tbl-btn danger" onclick="deleteRoute('${esc(r.id)}', '${esc(r.name)}')">Delete Route</button>
        </div>
      </div>
      <div class="upstream-targets-list">
        ${targets.length === 0
          ? '<div style="color:var(--text-muted);font-size:12px;padding:4px 0;">No targets configured</div>'
          : targets.map((t, i) => `
          <div class="upstream-target-row">
            <div>
              <span style="font-size:10px;color:var(--text-muted);margin-right:6px;">T${i + 1}</span>
              <span class="target-dial">${esc(t.dial || '—')}</span>
            </div>
            <span class="target-weight">Weight: ${t.weight ?? 100}</span>
          </div>`).join('')}
      </div>
    </div>`;
  }).join('');
}

// ===== DELETE ROUTE =====
async function deleteRoute(id, name) {
  if (!id || id === 'undefined') { toast('error', 'Invalid route ID'); return; }
  if (!confirm(`Delete route "${name}"? This will trigger an atomic Caddy reload.`)) return;

  try {
    const res = await apiFetch('/api/v1/routes/' + id, { method: 'DELETE' });
    if (res.ok || res.status === 204) {
      toast('success', `Route "${name}" deleted. Pods pick it up within a few seconds.`);
      loadRoutes();
    } else {
      const err = await res.json().catch(() => ({}));
      toast('error', `Delete failed: ${err.detail || err.message || res.status}`);
    }
  } catch (e) {
    toast('error', 'Delete failed: ' + e.message);
  }
}

// ===== POD STATUS =====
// Caddy pods pull their config every few seconds; this shows how far a change has rolled out.
async function checkPods() {
  const btn = document.getElementById('sync-btn');
  if (btn) btn.classList.add('syncing');

  try {
    const res = await apiFetch('/api/v1/dataplane/pods');
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      toast('error', `Pod status failed: ${err.detail || res.status}`);
      return;
    }
    const data = await res.json();
    if (data.total === 0) {
      toast('info', `Rev ${data.current_revision} published · no pods have checked in yet`);
      return;
    }
    const stale = data.pods.filter(p => p.state === 'stale').map(p => p.name);
    const summary = `Rev ${data.current_revision} · ${data.updated}/${data.total} pods updated`;
    if (stale.length > 0) {
      toast('error', `${summary} · stale: ${stale.join(', ')}`);
    } else {
      toast(data.updated === data.total ? 'success' : 'info', summary);
    }
  } catch (e) {
    toast('error', 'Pod status failed: ' + e.message);
  } finally {
    if (btn) btn.classList.remove('syncing');
  }
}

// ===== QUICK PATCH WAF =====
async function quickPatchWAF(id, mode) {
  try {
    toast('info', `Sending PATCH: WAF mode -> ${mode}...`);
    const res = await apiFetch('/api/v1/routes/' + encodeURIComponent(id), {
      method: 'PATCH',
      body: JSON.stringify({ waf: { engine_mode: mode } }),
    });
    if (res.ok) {
      toast('success', `WAF set to ${mode}. Pods pick it up within a few seconds ✓`);
      loadRoutes();
    } else {
      const err = await res.json().catch(() => ({}));
      toast('error', `PATCH failed: ${err.detail || err.message || res.status}`);
      loadRoutes(); // revert UI on failure
    }
  } catch (e) {
    toast('error', 'PATCH request failed: ' + e.message);
    loadRoutes();
  }
}

// ===== VIEW ROUTE DETAILS (GET) =====
async function viewRouteDetails(id) {
  const overlay = document.getElementById('view-modal-overlay');
  const jsonPre = document.getElementById('view-modal-json');
  const title = document.getElementById('view-modal-title');
  const editBtn = document.getElementById('view-modal-edit-btn');

  if (overlay) overlay.classList.add('open');
  document.body.style.overflow = 'hidden';
  if (jsonPre) jsonPre.textContent = 'Loading route details via GET /api/v1/routes/' + id + '...';

  try {
    const res = await apiFetch('/api/v1/routes/' + encodeURIComponent(id));
    if (!res.ok) throw new Error('HTTP ' + res.status);
    const data = await res.json();
    if (title) title.textContent = 'Route: ' + (data.name || id);
    if (jsonPre) jsonPre.textContent = JSON.stringify(data, null, 2);
    if (editBtn) {
      editBtn.onclick = () => {
        closeViewModal();
        editRoute(id);
      };
    }
  } catch (e) {
    if (jsonPre) jsonPre.textContent = 'Failed to load route: ' + e.message;
    toast('error', 'GET route failed: ' + e.message);
  }
}

function closeViewModal(e) {
  if (!e || e.target === document.getElementById('view-modal-overlay') || e.type === 'click') {
    const overlay = document.getElementById('view-modal-overlay');
    if (overlay) overlay.classList.remove('open');
    document.body.style.overflow = '';
  }
}

// ===== CADDY PREVIEW =====
async function loadCaddyPreview() {
  const pre = document.getElementById('caddy-preview-json');
  if (!pre) return;
  pre.textContent = 'Loading...';

  try {
    const res = await apiFetch('/api/v1/routes/preview');
    if (!res.ok) throw new Error('HTTP ' + res.status);
    const json = await res.json();
    pre.textContent = JSON.stringify(json, null, 2);
    toast('info', 'Caddy config loaded');
  } catch (e) {
    pre.textContent = `Error: ${e.message}\n\nMake sure the LB Control Plane server is running and accessible at:\n${API_BASE}`;
    toast('error', 'Preview load failed: ' + e.message);
  }
}

function copyPreviewJson() {
  const pre = document.getElementById('caddy-preview-json');
  if (!pre) return;
  navigator.clipboard.writeText(pre.textContent)
    .then(() => toast('success', 'JSON copied to clipboard'))
    .catch(() => toast('error', 'Copy failed'));
}

// ===== HEALTH CHECKS =====
async function pollHealth() {
  try {
    const res = await apiFetch('/healthz');
    setHealthIndicator(res.ok ? 'healthy' : 'unhealthy', res.ok ? 'Healthy' : 'Degraded');
    const data = res.ok ? await res.json().catch(() => ({})) : {};
    setEl('stat-health-val', res.ok ? 'UP' : 'DOWN');
    setEl('stat-health-sub', data.timestamp ? 'As of ' + new Date(data.timestamp).toLocaleTimeString() : res.ok ? 'Control plane is alive' : 'Control plane unreachable');
  } catch {
    setHealthIndicator('unhealthy', 'Unreachable');
    setEl('stat-health-val', 'ERR');
    setEl('stat-health-sub', 'Cannot reach server');
  }
}

function setHealthIndicator(state, text) {
  const dot = document.getElementById('health-dot');
  const statusText = document.getElementById('health-status-text');
  if (dot) { dot.className = 'health-dot ' + state; }
  if (statusText) statusText.textContent = text;
}

async function checkLiveness() {
  setCardLoading('liveness', 'Checking...');
  try {
    const res = await apiFetch('/healthz');
    const data = res.ok ? await res.json().catch(() => ({})) : {};
    setHealthCard('liveness', res.ok, data.status || (res.ok ? 'UP' : 'DOWN'), data.timestamp ? 'Checked at ' + new Date(data.timestamp).toLocaleTimeString() : 'HTTP ' + res.status);
  } catch (e) {
    setHealthCard('liveness', false, 'ERR', e.message);
  }
}

async function checkReadiness() {
  setCardLoading('readiness', 'Checking...');
  try {
    const res = await apiFetch('/readyz');
    const data = res.ok ? await res.json().catch(() => ({})) : {};
    setHealthCard('readiness', res.ok, data.status || (res.ok ? 'READY' : 'NOT READY'), data.uptime ? 'Uptime: ' + data.uptime : 'HTTP ' + res.status);
  } catch (e) {
    setHealthCard('readiness', false, 'ERR', e.message);
  }
}

async function checkMetrics() {
  setCardLoading('metrics', 'Checking...');
  try {
    const res = await apiFetch('/metrics');
    const text = await res.text();
    setHealthCard('metrics', res.ok, res.ok ? 'OK' : 'ERR', res.ok ? 'Prometheus metrics available' : 'HTTP ' + res.status);
    const pre = document.getElementById('metrics-output');
    if (pre) pre.textContent = text || '(empty response)';
  } catch (e) {
    setHealthCard('metrics', false, 'ERR', e.message);
  }
}

function setCardLoading(id, msg) {
  const s = document.getElementById(id + '-status');
  const d = document.getElementById(id + '-detail');
  if (s) { s.textContent = '...'; s.className = 'health-card-status'; }
  if (d) d.textContent = msg;
}

function setHealthCard(id, ok, status, detail) {
  const s = document.getElementById(id + '-status');
  const d = document.getElementById(id + '-detail');
  if (s) { s.textContent = status; s.className = 'health-card-status ' + (ok ? 'ok' : 'err'); }
  if (d) d.textContent = detail;
}

// ===== CREATE / EDIT ROUTE MODAL =====
function openCreateRouteModal() {
  document.getElementById('r-edit-id').value = '';
  document.getElementById('modal-title').textContent = 'Deploy New Route';
  document.getElementById('submit-route-text').textContent = 'Deploy Route';
  document.getElementById('create-route-form').reset();
  document.getElementById('targets-list').innerHTML = '';
  targetCounter = 0;
  addTarget();
  document.getElementById('modal-overlay').classList.add('open');
  document.body.style.overflow = 'hidden';
}

function editRoute(id) {
  const r = allRoutes.find(x => x.id === id);
  if (!r) { toast('error', 'Route not found'); return; }

  document.getElementById('r-edit-id').value = r.id;
  document.getElementById('modal-title').textContent = 'Edit Route: ' + (r.name || r.id);
  document.getElementById('submit-route-text').textContent = 'Save Changes';

  document.getElementById('r-name').value = r.name || '';
  document.getElementById('r-domains').value = (r.domains || []).join(', ');
  document.getElementById('r-ports').value = (r.listen_ports || []).join(', ');
  document.getElementById('r-policy').value = r.pool?.selection_policy || 'round_robin';
  document.getElementById('r-waf-mode').value = r.waf?.engine_mode || 'On';
  document.getElementById('r-crs').checked = r.waf?.enable_crs !== false;
  document.getElementById('r-directives').value = r.waf?.custom_directives || '';

  // Populate targets
  const list = document.getElementById('targets-list');
  list.innerHTML = '';
  targetCounter = 0;
  const targets = r.pool?.targets || [];
  if (targets.length === 0) {
    addTarget();
  } else {
    targets.forEach(t => {
      const idx = targetCounter++;
      const row = document.createElement('div');
      row.className = 'target-form-row';
      row.id = 'target-row-' + idx;
      row.innerHTML = `
        <input type="text" class="form-input target-dial-input" placeholder="10.0.0.15:8080" value="${esc(t.dial || '')}" required />
        <input type="number" class="form-input" style="width:90px" placeholder="Weight" value="${t.weight || 100}" min="1" max="1000" />
        <button type="button" class="target-remove-btn" onclick="removeTarget(${idx})" title="Remove target">✕</button>
      `;
      list.appendChild(row);
    });
  }

  document.getElementById('modal-overlay').classList.add('open');
  document.body.style.overflow = 'hidden';
}

function closeCreateRouteModal() {
  document.getElementById('modal-overlay').classList.remove('open');
  document.body.style.overflow = '';
}

function closeModal(e) {
  if (e.target === document.getElementById('modal-overlay')) closeCreateRouteModal();
}

// ===== TARGETS FORM =====
function addTarget() {
  const list = document.getElementById('targets-list');
  if (!list) return;
  const idx = targetCounter++;
  const row = document.createElement('div');
  row.className = 'target-form-row';
  row.id = 'target-row-' + idx;
  row.innerHTML = `
    <input type="text" class="form-input target-dial-input" placeholder="10.0.0.${15 + idx}:8080" required />
    <input type="number" class="form-input" style="width:90px" placeholder="Weight" value="100" min="1" max="1000" />
    <button type="button" class="target-remove-btn" onclick="removeTarget(${idx})" title="Remove target">✕</button>
  `;
  list.appendChild(row);
}

function removeTarget(idx) {
  const row = document.getElementById('target-row-' + idx);
  if (row) {
    const list = document.getElementById('targets-list');
    if (list && list.children.length <= 1) { toast('error', 'At least one upstream target is required.'); return; }
    row.remove();
  }
}

// ===== SUBMIT ROUTE =====
async function submitRoute(e) {
  e.preventDefault();

  const editId = document.getElementById('r-edit-id')?.value;
  const isEditing = Boolean(editId);

  const btn = document.getElementById('submit-route-btn');
  const txt = document.getElementById('submit-route-text');
  btn.disabled = true;
  txt.textContent = isEditing ? 'Saving...' : 'Deploying...';

  try {
    const name = document.getElementById('r-name').value.trim();
    const domainsRaw = document.getElementById('r-domains').value.trim();
    const portsRaw = document.getElementById('r-ports').value.trim();
    const policy = document.getElementById('r-policy').value;
    const wafMode = document.getElementById('r-waf-mode').value;
    const enableCRS = document.getElementById('r-crs').checked;
    const directives = document.getElementById('r-directives').value.trim();

    const domains = domainsRaw.split(',').map(s => s.trim()).filter(Boolean);
    const listenPorts = portsRaw ? portsRaw.split(',').map(s => s.trim()).filter(Boolean) : [':80', ':443'];

    // Collect targets
    const rows = document.querySelectorAll('.target-form-row');
    const targets = [];
    for (const row of rows) {
      const inputs = row.querySelectorAll('input');
      const dial = inputs[0]?.value.trim();
      const weight = parseInt(inputs[1]?.value) || 100;
      if (dial) targets.push({ dial, weight });
    }

    if (!name) { toast('error', 'Route name is required'); return; }
    if (targets.length === 0) { toast('error', 'At least one upstream target is required'); return; }

    const payload = {
      name,
      domains,
      listen_ports: listenPorts,
      selection_policy: policy,
      targets,
      waf: {
        engine_mode: wafMode,
        enable_crs: enableCRS,
        custom_directives: directives || '',
      },
    };

    const url = isEditing ? `/api/v1/routes/${encodeURIComponent(editId)}` : '/api/v1/routes';
    const method = isEditing ? 'PUT' : 'POST';

    const res = await apiFetch(url, {
      method,
      body: JSON.stringify(payload),
    });

    if (res.ok || res.status === 200 || res.status === 201) {
      toast('success', `Route "${name}" ${isEditing ? 'updated' : 'deployed'}. Pods pick it up within a few seconds ✓`);
      closeCreateRouteModal();
      document.getElementById('create-route-form').reset();
      document.getElementById('targets-list').innerHTML = '';
      targetCounter = 0;
      addTarget();
      loadRoutes();
    } else {
      const err = await res.json().catch(() => ({}));
      const msg = err.detail || err.message || err.error || ('HTTP ' + res.status);
      toast('error', `${isEditing ? 'Update' : 'Deploy'} failed: ${msg}`);
      if (res.status === 422) showAlert('The config would not load in Caddy, so nothing was changed. Error: ' + msg);
    }
  } catch (e) {
    toast('error', 'Request failed: ' + e.message);
  } finally {
    btn.disabled = false;
    txt.textContent = isEditing ? 'Save Changes' : 'Deploy Route';
  }
}

// ===== ALERT BANNER =====
function showAlert(msg) {
  const banner = document.getElementById('alert-banner');
  const msgEl = document.getElementById('alert-message');
  if (banner && msgEl) {
    msgEl.textContent = msg;
    banner.style.display = 'flex';
  }
}

// ===== SIDEBAR TOGGLE =====
document.getElementById('sidebar-toggle')?.addEventListener('click', () => {
  document.getElementById('sidebar').classList.toggle('collapsed');
});

// ===== TOAST SYSTEM =====
function toast(type, message) {
  const icons = {
    success: `<svg class="toast-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg>`,
    error: `<svg class="toast-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="15" y1="9" x2="9" y2="15"/><line x1="9" y1="9" x2="15" y2="15"/></svg>`,
    info: `<svg class="toast-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>`,
  };

  const container = document.getElementById('toast-container');
  const el = document.createElement('div');
  el.className = 'toast ' + type;
  el.innerHTML = (icons[type] || '') + `<span>${esc(message)}</span>`;
  container.appendChild(el);

  setTimeout(() => {
    el.style.animation = 'toastOut 0.22s ease forwards';
    setTimeout(() => el.remove(), 220);
  }, 3800);
}

// ===== UTILS =====
function esc(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}

function setEl(id, val) {
  const el = document.getElementById(id);
  if (el) el.textContent = val;
}
