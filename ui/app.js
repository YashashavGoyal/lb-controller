/* ============================================================
   Load Balancer Console
   A small hash-routed app: one page per task.

   #/overview                         project insights across all load balancers
   #/lbs                              load balancer list
   #/lbs/new                          create a load balancer
   #/lbs/{id}[/{tab}]                 one load balancer (routes, targets, security,
                                      history, config)
   #/lbs/{id}/routes/new              add a route
   #/lbs/{id}/routes/{rid}            route details
   #/lbs/{id}/routes/{rid}/edit       edit a route
   #/target-groups[/new|/{id}[/edit]] target groups: backends routes forward to (ui/targetgroups.js)
   #/waf-policies[/new|/{id}[/edit]]  WAF policies: firewall settings routes use (ui/wafpolicies.js)
   #/security-groups[/new|/{id}]      security groups (ui/securitygroups.js)
   #/system                           control plane health

   API: /api/v1/lbs?project_id=..&region_id=.. and /api/v1/lbs/{id}/routes|revisions|pods|preview.
   ============================================================ */

'use strict';

// ===== STATE =====
const scope = { projectId: '', regionId: '' };
let renderSeq = 0; // the newest render wins; older async renders drop their output

// ===== ICONS =====
const icon = {
  plus: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg>',
  lb: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="5" r="2.5"/><circle cx="5" cy="19" r="2.5"/><circle cx="19" cy="19" r="2.5"/><path d="M12 7.5v4M12 11.5l-6 5M12 11.5l6 5"/></svg>',
  route: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="16 3 21 3 21 8"/><line x1="4" y1="20" x2="21" y2="3"/><polyline points="21 16 21 21 16 21"/><line x1="15" y1="15" x2="21" y2="21"/></svg>',
  shield: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>',
  edit: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 20h9"/><path d="M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4z"/></svg>',
  trash: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14H6L5 6"/><path d="M10 11v6M14 11v6"/><path d="M9 6V4h6v2"/></svg>',
  publish: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>',
  folder: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/></svg>',
  chart: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="4" y1="20" x2="20" y2="20"/><rect x="6" y="11" width="3" height="6"/><rect x="11" y="7" width="3" height="10"/><rect x="16" y="13" width="3" height="4"/></svg>',
  copy: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="12" height="12" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>',
};

// ===== UTILS =====
function esc(v) {
  return String(v ?? '')
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#039;');
}
const enc = encodeURIComponent;

function ago(iso) {
  if (!iso) return '—';
  const s = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
  if (s < 45) return 'just now';
  if (s < 3600) return Math.round(s / 60) + ' min ago';
  if (s < 86400) return Math.round(s / 3600) + ' h ago';
  return Math.round(s / 86400) + ' d ago';
}
function dateTime(iso) {
  return iso ? new Date(iso).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' }) : '—';
}
function plural(n, word) { return `${n} ${word}${n === 1 ? '' : 's'}`; }
function pct(part, whole) { return whole ? Math.round((part / whole) * 100) : 0; }

function storageGet(k) { try { return localStorage.getItem(k) || ''; } catch (e) { return ''; } }
function storageSet(k, v) { try { localStorage.setItem(k, v); } catch (e) { /* not remembered */ } }

function toast(kind, message) {
  const el = document.createElement('div');
  el.className = 'toast ' + (kind || '');
  el.textContent = message;
  document.getElementById('toasts').appendChild(el);
  setTimeout(() => el.remove(), 4500);
}

// ===== API =====
class ApiError extends Error {
  constructor(message, status, code) { super(message); this.status = status; this.code = code; }
}

async function api(path, options = {}) {
  const res = await fetch(path, {
    ...options,
    headers: { 'Content-Type': 'application/json', ...(options.headers || {}) },
  });
  const text = await res.text();
  let body = null;
  try { body = text ? JSON.parse(text) : null; } catch (e) { body = text; }
  if (!res.ok) {
    throw new ApiError((body && body.message) || `HTTP ${res.status}`, res.status, body && body.code);
  }
  return body;
}

function q() { return `?project_id=${enc(scope.projectId)}&region_id=${enc(scope.regionId)}`; }
const lbAPI = (id, path = '') => `/api/v1/lbs/${enc(id)}${path}${q()}`;

const data = {
  listLBs: () => api('/api/v1/lbs' + q()).then(b => b.data || []),
  getLB: id => api(lbAPI(id)).then(b => b.data),
  createLB: body => api('/api/v1/lbs' + q(), { method: 'POST', body: JSON.stringify(body) }).then(b => b.data),
  deleteLB: (id, groupIds = []) => api(lbAPI(id) + (groupIds.length ? '&delete_security_group_ids=' + groupIds.map(enc).join(',') : ''), { method: 'DELETE' }),
  routes: id => api(lbAPI(id, '/routes')).then(b => b.data || []),
  route: (id, rid) => api(lbAPI(id, '/routes/' + enc(rid))).then(b => b.data),
  saveRoute: (id, rid, body) => api(lbAPI(id, rid ? '/routes/' + enc(rid) : '/routes'), { method: rid ? 'PUT' : 'POST', body: JSON.stringify(body) }).then(b => b.data),
  patchRoute: (id, rid, body) => api(lbAPI(id, '/routes/' + enc(rid)), { method: 'PATCH', body: JSON.stringify(body) }).then(b => b.data),
  deleteRoute: (id, rid) => api(lbAPI(id, '/routes/' + enc(rid)), { method: 'DELETE' }),
  revisions: (id, limit = 20) => api(lbAPI(id, '/revisions') + '&limit=' + limit).then(b => b.data || []),
  pods: id => api(lbAPI(id, '/pods')).then(b => b.data),
  preview: id => api(lbAPI(id, '/preview')).then(b => b.data),
};

// loadLBBundle fetches everything shown about one load balancer. Parts that fail come back
// empty with an error flag, so one slow endpoint never blanks the page.
async function loadLBBundle(lb) {
  const [routes, pods, revisions] = await Promise.allSettled([data.routes(lb.id), data.pods(lb.id), data.revisions(lb.id, 10)]);
  return {
    lb,
    routes: routes.status === 'fulfilled' ? routes.value : [],
    pods: pods.status === 'fulfilled' ? pods.value : { current_revision: 0, pods: [], updated: 0, total: 0 },
    revisions: revisions.status === 'fulfilled' ? revisions.value : [],
    partial: [routes, pods, revisions].some(r => r.status === 'rejected'),
  };
}

// ===== DERIVED NUMBERS =====
function podCounts(pods) {
  const c = { current: 0, updating: 0, stale: 0 };
  (pods || []).forEach(p => { c[p.state] = (c[p.state] || 0) + 1; });
  return c;
}
// wafModeOf returns a route's WAF mode: its policy's mode (block, detect, off), or 'none' when
// it has no policy. policyMap maps policy IDs to policies.
function wafModeOf(r, policyMap) {
  if (!r.waf_policy_id) return 'none';
  const p = policyMap.get(r.waf_policy_id);
  return p ? p.mode : 'unknown';
}
// wafCounts counts routes by WAF mode; routes without a WAF count as off.
function wafCounts(routes, policyMap) {
  const c = { block: 0, detect: 0, off: 0 };
  routes.forEach(r => { const m = wafModeOf(r, policyMap); c[m === 'block' || m === 'detect' ? m : 'off']++; });
  return c;
}
// wafCell shows a route's WAF: the mode badge and the policy's name, linked.
function wafCell(r, policyMap) {
  const p = r.waf_policy_id && policyMap.get(r.waf_policy_id);
  if (!p) return wafBadge(wafModeOf(r, policyMap));
  return `${wafBadge(p.mode)} <a class="cell-sub" href="#/waf-policies/${enc(p.id)}" onclick="event.stopPropagation()">${esc(p.name)}</a>`;
}
// actionsOf returns a route's actions: its rules' in priority order, then the default.
function actionsOf(r) { return [...(r.rules || []).map(x => x.action), r.default_action].filter(Boolean); }
// groupIdsOf returns the target groups a route forwards to.
function groupIdsOf(r) { return [...new Set(actionsOf(r).filter(a => a.type === 'forward' && a.target_group_id).map(a => a.target_group_id))]; }
const byId = list => new Map(list.map(x => [x.id, x]));

// ===== SMALL COMPONENTS =====
function stateBadge(state) {
  const kind = { ACTIVE: 'good', ERROR: 'bad' }[state] || 'warn';
  const label = { ACTIVE: 'Active', ERROR: 'Failed', PENDING_CREATE: 'Creating', PENDING_DELETE: 'Deleting' }[state] || (state || 'Unknown').toLowerCase().replace(/_/g, ' ');
  const dot = isPending(state) ? '<span class="spinner"></span>' : `<span class="status-dot ${kind}"></span>`;
  return `<span class="badge ${kind}">${dot}${esc(label)}</span>`;
}
function isPending(state) { return state === 'PENDING_CREATE' || state === 'PENDING_DELETE'; }

// While a load balancer is being created or deleted, re-render the page every few seconds.
let refreshTimer = null;
function refreshWhile(pending, seq) {
  clearTimeout(refreshTimer);
  if (!pending) return;
  refreshTimer = setTimeout(() => { if (seq === renderSeq) rerender(); }, 4000);
}

// lbProgress shows how far the VM of a load balancer has got, or why it failed.
function lbProgress(lb) {
  if (lb.state === 'ERROR') {
    const leftovers = Boolean(lb.server_id || lb.private_ip || lb.floating_ip);
    return `<div class="notice bad"><strong>The load balancer could not be created.</strong> ${esc(lb.error || 'No reason was recorded.')}
      <div class="notice-sub">${leftovers
        ? 'Some of its resources may still exist in your project (VM, port or public IP). Delete this load balancer to remove them.'
        : 'Nothing was left running in your project. Delete it and try again.'}</div></div>`;
  }
  if (lb.state === 'PENDING_DELETE') {
    return `<div class="notice warn"><span class="spinner"></span> <strong>Deleting.</strong> Removing the VM, public IP and port from your project.${lb.error ? `<div class="notice-sub">${esc(lb.error)}</div>` : ''}</div>`;
  }
  if (lb.state !== 'PENDING_CREATE') return '';
  const steps = [
    ['Network port', Boolean(lb.private_ip)],
    ['VM created', Boolean(lb.server_id)],
    ['VM running with a public IP', Boolean(lb.floating_ip)],
  ];
  const current = steps.findIndex(([, done]) => !done);
  return `<div class="notice warn"><strong>Creating the VM in your project.</strong> This usually takes a minute or two; this page updates by itself.
    <ol class="steps">${steps.map(([label, done], i) =>
      `<li class="${done ? 'done' : i === current ? 'now' : ''}">${done ? '✓' : i === current ? '<span class="spinner"></span>' : '○'} ${label}</li>`).join('')}</ol></div>`;
}
function podBadge(state) {
  const kind = { current: 'good', updating: 'warn', stale: 'bad' }[state] || '';
  const label = { current: 'Up to date', updating: 'Updating', stale: 'Not reporting' }[state] || state;
  return `<span class="badge ${kind}">${esc(label)}</span>`;
}
// wafBadge shows a WAF mode: a policy's (block, detect, off), or 'none' for a route without one.
function wafBadge(mode) {
  if (mode === 'block') return `<span class="badge good">${icon.shield}Blocking</span>`;
  if (mode === 'detect') return `<span class="badge warn">${icon.shield}Detect only</span>`;
  if (mode === 'off') return `<span class="badge bad">${icon.shield}Paused</span>`;
  if (mode === 'none') return `<span class="badge">${icon.shield}No WAF</span>`;
  return `<span class="badge">${icon.shield}Unknown policy</span>`;
}
const algoLabel = {
  round_robin: 'Round robin', weighted_round_robin: 'Weighted round robin', least_conn: 'Least connections',
  ip_hash: 'Client IP hash', uri_hash: 'URL hash', random: 'Random', first: 'First available',
};
const triggerLabel = {
  create: 'Route added', update: 'Route replaced', patch: 'Route changed', delete: 'Route removed',
  startup: 'Republished at startup', 'lb-create': 'Load balancer created', 'target-group': 'Target group changed',
  'waf-policy': 'WAF policy changed',
};

// meter renders a part-of-whole bar with a labeled legend (labels carry the meaning, not color).
function meter(parts) {
  const total = parts.reduce((s, p) => s + p.value, 0);
  if (!total) return '<div class="meter"></div><div class="legend"><span class="faint">Nothing to show yet</span></div>';
  const bar = parts.filter(p => p.value > 0)
    .map(p => `<span class="${p.kind}" style="flex:${p.value}" title="${esc(p.label)}: ${p.value}"></span>`).join('');
  const legend = parts.map(p => `<span class="legend-item"><span class="swatch ${p.kind}"></span>${esc(p.label)} <b>${p.value}</b></span>`).join('');
  return `<div class="meter" role="img" aria-label="${esc(parts.map(p => `${p.label} ${p.value}`).join(', '))}">${bar}</div><div class="legend">${legend}</div>`;
}

function kpi(label, value, foot) {
  return `<div class="card"><div class="kpi-label">${esc(label)}</div><div class="kpi-value">${value}</div>${foot ? `<div class="kpi-foot">${foot}</div>` : ''}</div>`;
}

function empty(iconSvg, title, text, action) {
  return `<div class="empty"><div class="empty-icon">${iconSvg}</div><div class="empty-title">${esc(title)}</div><p class="empty-text">${esc(text)}</p>${action || ''}</div>`;
}

function pageHead(title, sub, actions = '') {
  return `<div class="page-head"><div><h1 class="page-title">${title}</h1>${sub ? `<p class="page-sub">${sub}</p>` : ''}</div><div class="page-actions">${actions}</div></div>`;
}

function setCrumbs(items) {
  const html = items.map((it, i) => i === items.length - 1
    ? `<span class="current">${esc(it.label)}</span>`
    : `<a href="${it.href}">${esc(it.label)}</a><span class="sep">/</span>`).join('');
  document.getElementById('crumbs').innerHTML = html;
}

function setNav(key) {
  document.querySelectorAll('.nav-link').forEach(a => a.classList.toggle('active', a.dataset.nav === key));
  document.getElementById('sidebar').classList.remove('open');
}

function renderInto(seq, html) {
  if (seq !== renderSeq) return false; // the user already moved on
  const view = document.getElementById('view');
  view.innerHTML = html;
  return true;
}

function errorView(e) {
  return `<div class="card">${empty(icon.lb, 'Could not load this page', e.message || String(e), '<button class="btn" onclick="route()">Try again</button>')}</div>`;
}

function needScopeView() {
  return `<div class="card">${empty(icon.folder, 'Choose a project to start',
    'Load balancers belong to an OpenStack project and region. Enter yours to see and create load balancers.',
    '<button class="btn btn-primary" onclick="openScopeDialog()">Choose project</button>')}</div>`;
}

// ===== SCOPE (project / region) =====
function restoreScope() {
  scope.projectId = storageGet('lb.projectId');
  scope.regionId = storageGet('lb.regionId') || '1';
  renderScopeChip();
}
function renderScopeChip() {
  document.getElementById('scope-chip-value').textContent =
    scope.projectId ? `${scope.projectId.slice(0, 12)}${scope.projectId.length > 12 ? '…' : ''} · region ${scope.regionId}` : 'Not set';
}
function openScopeDialog() {
  document.getElementById('scope-project').value = scope.projectId;
  document.getElementById('scope-region').value = scope.regionId;
  document.getElementById('scope-dialog').showModal();
}
function closeScopeDialog() { document.getElementById('scope-dialog').close(); }
function saveScope(e) {
  e.preventDefault();
  scope.projectId = document.getElementById('scope-project').value.trim();
  scope.regionId = document.getElementById('scope-region').value.trim();
  storageSet('lb.projectId', scope.projectId);
  storageSet('lb.regionId', scope.regionId);
  renderScopeChip();
  closeScopeDialog();
  if (['#/lbs/', '#/security-groups/', '#/target-groups/', '#/waf-policies/'].some(p => location.hash.startsWith(p))) location.hash = '#/overview';
  else route();
}
function hasScope() { return Boolean(scope.projectId && scope.regionId); }

function setLBCount(n) {
  const el = document.getElementById('nav-lb-count');
  el.hidden = n == null;
  if (n != null) el.textContent = n;
}

// ===== ROUTER =====
const pages = [
  [/^#\/overview$/, renderOverview],
  [/^#\/lbs$/, renderLBList],
  [/^#\/lbs\/new$/, renderLBCreate],
  [/^#\/lbs\/([^/]+)\/routes\/new$/, (id) => renderRouteForm(id, null)],
  [/^#\/lbs\/([^/]+)\/routes\/([^/]+)\/edit(?:\?.*)?$/, (id, rid) => renderRouteForm(id, rid)],
  [/^#\/lbs\/([^/]+)\/routes\/([^/]+)$/, renderRouteDetail],
  [/^#\/lbs\/([^/]+)(?:\/([a-z]+))?$/, renderLBDetail],
  [/^#\/target-groups$/, (seq) => targetGroupsUI.renderList(seq)],
  [/^#\/target-groups\/new$/, (seq) => targetGroupsUI.renderForm(null, seq)],
  [/^#\/target-groups\/([^/]+)\/edit$/, (id, seq) => targetGroupsUI.renderForm(id, seq)],
  [/^#\/target-groups\/([^/]+)$/, (id, seq) => targetGroupsUI.renderDetail(id, seq)],
  [/^#\/waf-policies$/, (seq) => wafPoliciesUI.renderList(seq)],
  [/^#\/waf-policies\/new$/, (seq) => wafPoliciesUI.renderForm(null, seq)],
  [/^#\/waf-policies\/([^/]+)\/edit(?:\?.*)?$/, (id, seq) => wafPoliciesUI.renderForm(id, seq)],
  [/^#\/waf-policies\/([^/?]+)$/, (id, seq) => wafPoliciesUI.renderDetail(id, seq)],
  [/^#\/security-groups$/, (seq) => securityGroupPicker.renderList(seq)],
  [/^#\/security-groups\/new(?:\?(.*))?$/, (qs, seq) => securityGroupPicker.renderCreate(qs, seq)],
  [/^#\/security-groups\/([^/?]+)$/, (id, seq) => securityGroupPicker.renderDetail(id, seq)],
  [/^#\/system$/, renderSystem],
];

let currentPage = null;
function route() {
  const hash = location.hash || '#/overview';
  const seq = ++renderSeq;
  clearTimeout(refreshTimer);
  for (const [re, fn] of pages) {
    const m = hash.match(re);
    if (m) {
      document.getElementById('view').innerHTML = '<div class="skeleton">Loading…</div>';
      const args = m.slice(1).map(v => v && decodeURIComponent(v));
      currentPage = { fn, args };
      Promise.resolve(fn(...args, seq))
        .catch(e => renderInto(seq, errorView(e)));
      window.scrollTo(0, 0);
      return;
    }
  }
  location.replace('#/overview');
}

// rerender refreshes the current page in place: no loading skeleton, no scroll.
function rerender() {
  if (!currentPage) return;
  const seq = ++renderSeq;
  Promise.resolve(currentPage.fn(...currentPage.args, seq)).catch(e => {
    if (e.status === 404 && location.hash.startsWith('#/lbs/')) { location.hash = '#/lbs'; return; } // deleted meanwhile
    renderInto(seq, errorView(e));
  });
}

// ===== PAGE: OVERVIEW =====
async function renderOverview(seq) {
  seq = renderSeq;
  setNav('overview');
  setCrumbs([{ label: 'Overview' }]);
  if (!hasScope()) { setLBCount(null); return renderInto(seq, pageHead('Overview', 'Insights across every load balancer in your project.') + needScopeView()); }

  const lbs = await data.listLBs();
  setLBCount(lbs.length);
  if (!lbs.length) {
    return renderInto(seq, pageHead('Overview', 'Insights across every load balancer in your project.') +
      `<div class="card">${empty(icon.lb, 'No load balancers yet',
        'Create a load balancer, then add routes that send traffic for your domains to your backend servers.',
        '<a class="btn btn-primary" href="#/lbs/new">' + icon.plus + 'Create load balancer</a>')}</div>`);
  }

  const [bundles, groups, policies] = await Promise.all([Promise.all(lbs.map(loadLBBundle)), targetGroupsUI.list().catch(() => []), wafPoliciesUI.list().catch(() => [])]);
  const routes = bundles.flatMap(b => b.routes);
  const policyMap = byId(policies);
  const usedIds = new Set(routes.flatMap(groupIdsOf));
  const usedGroups = groups.filter(g => usedIds.has(g.id));
  const targetCount = usedGroups.reduce((n, g) => n + (g.targets || []).length, 0);
  const allPods = bundles.flatMap(b => b.pods.pods || []);
  const pc = podCounts(allPods);
  const wc = wafCounts(routes, policyMap);
  const active = lbs.filter(l => l.state === 'ACTIVE').length;
  const domains = new Set(routes.flatMap(r => r.domains || []));
  const usedPolicies = new Set(routes.map(r => r.waf_policy_id).filter(Boolean));
  const noWAF = routes.filter(r => !r.waf_policy_id).length;
  const algos = {};
  usedGroups.forEach(g => { algos[g.algorithm] = (algos[g.algorithm] || 0) + 1; });

  const changes = bundles.flatMap(b => b.revisions.map(r => ({ ...r, lb: b.lb })))
    .sort((a, b) => new Date(b.applied_at) - new Date(a.applied_at)).slice(0, 8);

  const podFoot = !allPods.length ? 'No pods have checked in yet'
    : pc.stale ? `<span class="status-dot bad"></span>${plural(pc.stale, 'pod')} not reporting`
    : pc.updating ? `<span class="status-dot warn"></span>${pc.updating} still updating`
    : '<span class="status-dot good"></span>All on the newest config';

  const lbRows = bundles.map(b => {
    const c = podCounts(b.pods.pods);
    const last = b.revisions[0];
    return `<tr class="clickable" onclick="location.hash='#/lbs/${enc(b.lb.id)}'">
      <td><div class="cell-main">${esc(b.lb.name)}</div><div class="cell-sub">${esc(b.lb.id)}</div></td>
      <td>${stateBadge(b.lb.state)}</td>
      <td class="num">${b.routes.length}</td>
      <td style="min-width:140px">${b.pods.total ? `<div class="meter">${[['good', c.current], ['warn', c.updating], ['bad', c.stale]].filter(x => x[1]).map(([k, v]) => `<span class="${k}" style="flex:${v}"></span>`).join('')}</div><div class="cell-sub" style="margin-top:4px">${c.current}/${b.pods.total} up to date</div>` : '<span class="faint">No pods yet</span>'}</td>
      <td class="faint">${last ? ago(last.applied_at) : '—'}</td>
    </tr>`;
  }).join('');

  const feed = changes.length ? changes.map(r => `
    <div class="feed-item">
      <div class="feed-icon">${r.trigger === 'delete' ? icon.trash : r.trigger === 'lb-create' ? icon.lb : icon.publish}</div>
      <div><div class="feed-text">${esc(triggerLabel[r.trigger] || r.trigger)} on <a href="#/lbs/${enc(r.lb.id)}">${esc(r.lb.name)}</a></div>
      <div class="feed-meta">Config #${r.revision_number} published · ${ago(r.applied_at)}</div></div>
    </div>`).join('') : '<p class="faint">No changes yet.</p>';

  const algoRows = Object.entries(algos).sort((a, b) => b[1] - a[1]).map(([a, n]) => `
    <div><div class="bar-row-head"><span>${esc(algoLabel[a] || a)}</span><span>${plural(n, 'target group')}</span></div>
    <div class="meter"><span class="neutral" style="flex:${n}"></span><span style="flex:${usedGroups.length - n};background:transparent"></span></div></div>`).join('');

  renderInto(seq, `
    ${pageHead('Overview', `Insights across the ${plural(lbs.length, 'load balancer')} in project <span class="mono">${esc(scope.projectId)}</span>, region ${esc(scope.regionId)}.`,
      '<a class="btn" href="#/lbs/new">' + icon.plus + 'New load balancer</a>')}

    <div class="grid grid-kpi">
      ${kpi('Load balancers', `${lbs.length}`, `${active} active`)}
      ${kpi('Routes', `${routes.length}`, `${plural(domains.size, 'domain')} served`)}
      ${kpi('Backend servers', `${targetCount}`, `in ${plural(usedGroups.length, 'target group')} in use · <a href="#/target-groups">all groups</a>`)}
      ${kpi('Data-plane pods', `${pc.current}<small>/${allPods.length}</small>`, podFoot)}
      ${kpi('WAF protection', `${pct(wc.block, routes.length)}<small>%</small>`, routes.length ? `${wc.block} of ${plural(routes.length, 'route')} blocking attacks` : 'No routes yet')}
    </div>

    <div class="grid grid-main">
      <div class="card card-flush">
        <div class="card-head"><span class="card-title">Load balancers</span><a class="card-sub" href="#/lbs">View all</a></div>
        <div class="table-wrap"><table class="table">
          <thead><tr><th>Name</th><th>State</th><th class="num">Routes</th><th>Config rollout</th><th>Last change</th></tr></thead>
          <tbody>${lbRows}</tbody>
        </table></div>
      </div>
      <div class="stack">
        <div class="card">
          <div class="card-head"><span class="card-title">Config rollout</span><span class="card-sub">all pods</span></div>
          ${meter([{ label: 'Up to date', value: pc.current, kind: 'good' }, { label: 'Updating', value: pc.updating, kind: 'warn' }, { label: 'Not reporting', value: pc.stale, kind: 'bad' }])}
        </div>
        <div class="card">
          <div class="card-head"><span class="card-title">Security posture</span><span class="card-sub">WAF mode per route</span></div>
          ${meter([{ label: 'Blocking', value: wc.block, kind: 'good' }, { label: 'Detect only', value: wc.detect, kind: 'warn' }, { label: 'Off or no WAF', value: wc.off, kind: 'bad' }])}
          <div class="stack" style="gap:6px;margin-top:16px;font-size:13px">
            <div class="bar-row-head"><span>WAF policies in use</span><span>${usedPolicies.size} of ${policies.length}</span></div>
            <div class="bar-row-head"><span>Routes without a WAF</span><span>${noWAF}</span></div>
            <a href="#/waf-policies">All WAF policies</a>
          </div>
        </div>
      </div>
    </div>

    <div class="grid grid-2">
      <div class="card">
        <div class="card-head"><span class="card-title">Recent changes</span><span class="card-sub">newest first</span></div>
        <div class="feed">${feed}</div>
      </div>
      <div class="stack">
        <div class="card">
          <div class="card-head"><span class="card-title">Traffic</span><span class="card-sub">requests, errors, latency, blocked attacks</span></div>
          <div class="placeholder">${icon.chart.replace('<svg', '<svg width="16" height="16" style="vertical-align:-3px;margin-right:6px"')}
            Traffic charts appear here once the LB VMs ship their access and WAF logs to ClickHouse (roadmap #14 and #43–46).</div>
        </div>
        <div class="card">
          <div class="card-head"><span class="card-title">Load-balancing algorithms</span></div>
          <div class="bar-list">${algoRows || '<p class="faint">No target groups in use yet.</p>'}</div>
        </div>
      </div>
    </div>`);
}

// ===== PAGE: LOAD BALANCER LIST =====
async function renderLBList(seq) {
  seq = renderSeq;
  setNav('lbs');
  setCrumbs([{ label: 'Load balancers' }]);
  const head = pageHead('Load balancers', 'Each load balancer gets its own VM and public IP, and serves the routes you add to it.',
    hasScope() ? '<a class="btn btn-primary" href="#/lbs/new">' + icon.plus + 'Create load balancer</a>' : '');
  if (!hasScope()) return renderInto(seq, head + needScopeView());

  const lbs = await data.listLBs();
  setLBCount(lbs.length);
  if (!lbs.length) {
    return renderInto(seq, head + `<div class="card">${empty(icon.lb, 'No load balancers yet', 'Create your first load balancer to start routing traffic.',
      '<a class="btn btn-primary" href="#/lbs/new">' + icon.plus + 'Create load balancer</a>')}</div>`);
  }
  const counts = await Promise.all(lbs.map(lb => data.routes(lb.id).then(r => r.length).catch(() => null)));
  const rows = lbs.map((lb, i) => `
    <tr class="clickable" onclick="location.hash='#/lbs/${enc(lb.id)}'">
      <td><div class="cell-main">${esc(lb.name)}</div><div class="cell-sub">${esc(lb.id)}</div></td>
      <td>${stateBadge(lb.state)}${lb.state === 'ERROR' && lb.error ? `<div class="cell-sub bad-text" title="${esc(lb.error)}">${esc(lb.error.length > 60 ? lb.error.slice(0, 60) + '…' : lb.error)}</div>` : ''}</td>
      <td class="num">${counts[i] ?? '—'}</td>
      <td>${lb.floating_ip ? `<span class="mono">${esc(lb.floating_ip)}</span>` : `<span class="faint">${lb.state === 'PENDING_CREATE' ? 'Assigning…' : '—'}</span>`}</td>
      <td>${lb.private_ip ? `<span class="mono">${esc(lb.private_ip)}</span>` : '<span class="faint">—</span>'}</td>
      <td class="faint">${dateTime(lb.created_at)}</td>
    </tr>`).join('');
  renderInto(seq, head + `<div class="card card-flush"><div class="table-wrap"><table class="table">
    <thead><tr><th>Name</th><th>State</th><th class="num">Routes</th><th>Public IP</th><th>Private IP</th><th>Created</th></tr></thead>
    <tbody>${rows}</tbody></table></div></div>`);
  refreshWhile(lbs.some(lb => isPending(lb.state)), seq);
}

// ===== PAGE: CREATE LOAD BALANCER =====
function renderLBCreate(seq) {
  seq = renderSeq;
  setNav('lbs');
  setCrumbs([{ label: 'Load balancers', href: '#/lbs' }, { label: 'Create' }]);
  if (!hasScope()) return renderInto(seq, pageHead('Create load balancer') + needScopeView());

  renderInto(seq, `
    ${pageHead('Create load balancer', 'A load balancer receives traffic on a public IP and sends it to your backend servers, with WAF protection in front.')}
    <div class="card">
      <form class="form" id="lb-form" novalidate>
        <div id="form-error" class="form-error" hidden></div>
        <div class="form-section">
          <label class="field">
            <span class="field-label">Name</span>
            <input class="input" name="name" required maxlength="128" placeholder="customer-portal" autocomplete="off" autofocus />
            <span class="field-hint">Unique in this project and region. Letters, digits, spaces, dots, dashes and underscores.</span>
          </label>
          <label class="field">
            <span class="field-label">Network</span>
            <span id="network-field"></span>
            <span class="field-hint">The load balancer's VM gets an address on this network and reaches your backends over it. The network needs a router to the external network for the public IP.</span>
          </label>
        </div>
        <div class="form-section">
          <div class="form-section-title">Security groups</div>
          <p class="form-section-sub">The firewall in front of the load balancer's VM. Choose groups of your project, create one, or leave it empty to get a new group just for this load balancer.</p>
          <div id="sg-field" class="sg-field"></div>
        </div>
        <div class="form-section">
          <dl class="dl">
            <dt>Project</dt><dd class="mono">${esc(scope.projectId)}</dd>
            <dt>Region</dt><dd class="mono">${esc(scope.regionId)}</dd>
          </dl>
        </div>
        <div class="form-actions">
          <button class="btn btn-primary" type="submit">Create load balancer</button>
          <a class="btn btn-ghost" href="#/lbs">Cancel</a>
        </div>
      </form>
    </div>`);

  // Keep Create disabled until the picker has loaded (or fallen back to a text field), so the
  // form is never sent without a network_id field.
  const submitBtn = document.querySelector('#lb-form button[type=submit]');
  submitBtn.disabled = true;
  let sgPicker = null;
  Promise.allSettled([
    networkPicker.mount(document.getElementById('network-field'), q()), // ui/networks.js
    // "+ New security group" in it opens a pop-up; the new group is created, then selected.
    securityGroupPicker.mount(document.getElementById('sg-field'), q()).then(p => { sgPicker = p; }), // ui/securitygroups.js
  ]).finally(() => { submitBtn.disabled = false; });

  document.getElementById('lb-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const f = e.target;
    const errEl = document.getElementById('form-error');
    errEl.hidden = true;
    const name = f.name.value.trim();
    if (!name) { errEl.textContent = 'Give the load balancer a name.'; errEl.hidden = false; return; }
    const networkId = (f.network_id?.value || '').trim();
    if (f.network_id?.required && !networkId) { errEl.textContent = 'Choose the network for the load balancer.'; errEl.hidden = false; return; }
    const groupIds = sgPicker ? sgPicker.selected() : [];
    const btn = f.querySelector('button[type=submit]');
    btn.disabled = true;
    try {
      const body = { name, network_id: networkId };
      if (groupIds.length) body.security_group_ids = groupIds;
      const lb = await data.createLB(body);
      toast('good', `Creating load balancer "${lb.name}"`);
      if (lb.warnings && lb.warnings.length) createWarnings[lb.id] = lb.warnings;
      location.hash = `#/lbs/${enc(lb.id)}`;
    } catch (err) {
      errEl.textContent = err.message; errEl.hidden = false; btn.disabled = false;
    }
  });
}

// Warnings from POST /lbs (e.g. no security group opens HTTPS), shown on the new load
// balancer's page for the rest of the session. The server does not store them.
const createWarnings = {};

function createWarningsNotice(lb) {
  const w = createWarnings[lb.id];
  if (!w || !w.length) return '';
  return `<div class="notice warn"><strong>Check the security groups.</strong>${w.map(m => `<div class="notice-sub">${esc(m)}</div>`).join('')}
    <div class="notice-sub"><a href="#/lbs/${enc(lb.id)}/security">See this load balancer's security groups</a></div></div>`;
}

// ===== PAGE: ONE LOAD BALANCER =====
// "Rollout" (which config each pod runs) is part of History now; old links still work.
const lbTabs = [
  ['routes', 'Routing'], ['targets', 'Target groups'], ['security', 'Security'],
  ['history', 'History'], ['config', 'Config'],
];

async function renderLBDetail(id, tab, seq) {
  seq = renderSeq;
  tab = { rollout: 'history', backends: 'targets' }[tab] || tab || 'routes';
  setNav('lbs');
  if (!hasScope()) return renderInto(seq, needScopeView());

  const lb = await data.getLB(id);
  setCrumbs([{ label: 'Load balancers', href: '#/lbs' }, { label: lb.name }]);
  const [b, groups, policies] = await Promise.all([loadLBBundle(lb), targetGroupsUI.list().catch(() => []), wafPoliciesUI.list().catch(() => [])]);
  const policyMap = byId(policies);
  const c = podCounts(b.pods.pods);
  const used = new Set(b.routes.flatMap(groupIdsOf));
  const groupMap = byId(groups);

  const head = pageHead(
    `<span class="title-row">${esc(lb.name)} ${stateBadge(lb.state)}</span>`,
    `<span class="mono">${esc(lb.id)}</span> · region ${esc(lb.region_id)} · created ${ago(lb.created_at)}${lb.floating_ip ? ` · public <span class="mono">${esc(lb.floating_ip)}</span>` : ''}${lb.private_ip ? ` · private <span class="mono">${esc(lb.private_ip)}</span>` : ''}`,
    lb.state === 'PENDING_DELETE' ? '' : `${lb.state === 'ERROR' ? '' : `<a class="btn btn-primary" href="#/lbs/${enc(id)}/routes/new">${icon.plus}Add route</a>`}
     <button class="btn btn-danger" onclick="removeLB('${esc(lb.id)}', ${esc(JSON.stringify(lb.name))})">${icon.trash}Delete</button>`);

  const kpis = `<div class="grid grid-kpi">
    ${kpi('Routes', `${b.routes.length}`, `${plural(new Set(b.routes.flatMap(r => r.domains || [])).size, 'domain')}`)}
    ${kpi('Target groups', `${used.size}`, `${[...used].reduce((n, g) => n + ((groupMap.get(g) || {}).targets || []).length, 0)} backend servers`)}
    ${kpi('Pods up to date', `${c.current}<small>/${b.pods.total}</small>`, c.stale ? `<span class="status-dot bad"></span>${c.stale} not reporting` : b.pods.total ? '<span class="status-dot good"></span>Healthy' : 'No pods have checked in')}
    ${kpi('Current config', `#${b.pods.current_revision || '—'}`, b.revisions[0] ? `published ${ago(b.revisions[0].applied_at)}` : '')}
  </div>`;

  const tabsHtml = `<nav class="tabs">${lbTabs.map(([k, label]) =>
    `<a class="tab ${k === tab ? 'active' : ''}" href="#/lbs/${enc(id)}/${k}">${label}${k === 'routes' ? `<span class="nav-count">${b.routes.length}</span>` : ''}</a>`).join('')}</nav>`;

  let body = '';
  if (tab === 'targets') body = targetGroupsTab(lb, b.routes, groups);
  else if (tab === 'security') body = securityTab(lb, b.routes, policies);
  else if (tab === 'history') body = historyTab(b.pods, await data.revisions(id, 50));
  else if (tab === 'config') body = '<div class="card"><div class="card-head"><span class="card-title">Compiled Caddy config</span><button class="btn btn-sm" onclick="copyConfig()">' + icon.copy + 'Copy</button></div><pre class="code" id="config-json">Loading…</pre></div>';
  else body = routesTab(lb, b.routes, groupMap, policyMap);

  if (!renderInto(seq, head + lbProgress(lb) + createWarningsNotice(lb) + kpis + tabsHtml + body)) return;
  refreshWhile(isPending(lb.state) && tab !== 'config' && tab !== 'security', seq);
  if (tab === 'security') {
    const el = document.getElementById('lb-sg');
    if (el) securityGroupPicker.mountLBGroups(el, q(), lb); // ui/securitygroups.js
  }
  if (tab === 'config') {
    data.preview(id)
      .then(cfg => { const el = document.getElementById('config-json'); if (el) el.textContent = JSON.stringify(cfg, null, 2); })
      .catch(e => { const el = document.getElementById('config-json'); if (el) el.textContent = 'Could not load the config: ' + e.message; });
  }
}

// actionText describes an action in one line; target groups link to their page.
function actionText(a, groupMap) {
  if (!a) return '—';
  if (a.type === 'redirect') return `Redirect ${a.redirect?.status_code || ''} to <span class="mono">${esc(a.redirect?.url)}</span>${a.redirect?.keep_path ? ' + path' : ''}`;
  if (a.type === 'fixed_response') return `Respond ${a.fixed_response?.status_code}${a.fixed_response?.body ? ` <span class="faint">"${esc(a.fixed_response.body.slice(0, 40))}${a.fixed_response.body.length > 40 ? '…' : ''}"</span>` : ''}`;
  const g = groupMap.get(a.target_group_id);
  return `Forward to <a href="#/target-groups/${enc(a.target_group_id)}" onclick="event.stopPropagation()">${esc(g ? g.name : a.target_group_id)}</a>`;
}

// warningsNotice shows a route's warnings: things that work but may not be what was meant.
function warningsNotice(warnings) {
  if (!(warnings || []).length) return '';
  return `<div class="notice warn"><strong>Check the routing.</strong>${warnings.map(w => `<div class="notice-sub">${esc(w)}</div>`).join('')}</div>`;
}

function conditionsOf(rule) {
  return Array.isArray(rule.conditions) ? rule.conditions : [];
}

// matchText describes a rule's conditions: values in one condition are OR, conditions are AND.
function matchText(conds) {
  const or = vals => (vals || []).map(v => `<span class="mono">${esc(v)}</span>`).join(' or ');
  return conds.map(c => {
    if (c.type === 'header') return `header <span class="mono">${esc(c.name)}</span> is ${or(c.values)}`;
    if (c.type === 'query') return `query <span class="mono">${esc(c.name)}</span> is ${or(c.values)}`;
    return `${esc(c.type)} ${or(c.values)}`; // also a type this console does not know yet
  }).join(' <b>and</b> ') || '—';
}

function routesTab(lb, routes, groupMap, policyMap) {
  if (!routes.length) {
    return `<div class="card">${empty(icon.route, 'No routes yet',
      'A route says which domains and ports this load balancer answers on, and where requests go: to target groups by rules on path, method, header or query, or a redirect or fixed answer.',
      `<a class="btn btn-primary" href="#/lbs/${enc(lb.id)}/routes/new">${icon.plus}Add route</a>`)}</div>`;
  }
  const rows = routes.map(r => `
    <tr class="clickable" onclick="location.hash='#/lbs/${enc(lb.id)}/routes/${enc(r.id)}'">
      <td><div class="cell-main">${esc(r.name)}</div><div class="cell-sub">${esc(r.id)}</div></td>
      <td><div class="chips">${(r.domains || []).length ? r.domains.map(d => `<span class="chip">${esc(d)}</span>`).join('') : '<span class="chip">any host</span>'}</div></td>
      <td><div class="chips">${(r.listen_ports || []).map(p => `<span class="chip">${esc(p === ':443' ? 'HTTPS 443' : p === ':80' ? 'HTTP 80' : p)}</span>`).join('')}</div></td>
      <td class="num">${(r.rules || []).length}</td>
      <td>${actionText(r.default_action, groupMap)}</td>
      <td>${wafCell(r, policyMap)}</td>
    </tr>`).join('');
  return `<div class="card card-flush"><div class="table-wrap"><table class="table">
    <thead><tr><th>Route</th><th>Domains</th><th>Ports</th><th class="num">Rules</th><th>Default action</th><th>WAF</th></tr></thead>
    <tbody>${rows}</tbody></table></div></div>`;
}

// targetGroupsTab lists the target groups this load balancer's routes forward to.
function targetGroupsTab(lb, routes, groups) {
  const uses = new Map(); // group ID -> ["route (where)"]
  routes.forEach(r => {
    (r.rules || []).forEach(x => { if (x.action?.type === 'forward') uses.set(x.action.target_group_id, [...(uses.get(x.action.target_group_id) || []), `${r.name} (rule ${x.priority})`]); });
    if (r.default_action?.type === 'forward') uses.set(r.default_action.target_group_id, [...(uses.get(r.default_action.target_group_id) || []), `${r.name} (default)`]);
  });
  const used = groups.filter(g => uses.has(g.id));
  if (!used.length) {
    return `<div class="card">${empty(icon.lb, 'No target groups in use',
      'Target groups hold your backend servers. Create one, then forward a route to it.',
      `<a class="btn btn-primary" href="#/target-groups/new">${icon.plus}Create target group</a>`)}</div>`;
  }
  const rows = used.map(g => `
    <tr class="clickable" onclick="location.hash='#/target-groups/${enc(g.id)}'">
      <td><div class="cell-main">${esc(g.name)}</div>${lb.network_id && g.network_id !== lb.network_id ? '<div class="cell-sub warn-text">On another network than this load balancer</div>' : ''}</td>
      <td>${esc(g.protocol)} · ${g.port}</td>
      <td class="num">${(g.targets || []).length}</td>
      <td>${esc(algoLabel[g.algorithm] || g.algorithm)}</td>
      <td>${g.health_check?.path ? `<span class="badge good">GET ${esc(g.health_check.path)}</span>` : '<span class="badge">Off</span>'}</td>
      <td>${uses.get(g.id).map(esc).join(', ')}</td>
    </tr>`).join('');
  return `<div class="card card-flush"><div class="table-wrap"><table class="table">
    <thead><tr><th>Target group</th><th>Protocol</th><th class="num">Targets</th><th>Algorithm</th><th>Health check</th><th>Used by</th></tr></thead>
    <tbody>${rows}</tbody></table></div></div>`;
}

function securityTab(lb, routes, policies) {
  const groups = `<div class="card" style="margin-bottom:16px">
      <div class="card-head"><span class="card-title">Security groups</span></div>
      <div id="lb-sg"><div class="faint">Loading security groups…</div></div>
    </div>`;
  return groups + wafSection(lb, routes, policies);
}

// wafSection shows the WAF policy of each route, and lets you pick another.
function wafSection(lb, routes, policies) {
  const manage = `<a class="card-sub" href="#/waf-policies">Manage WAF policies</a>`;
  if (!routes.length) return `<div class="card">${empty(icon.shield, 'No routes yet', 'Each route picks a WAF policy. Add a route first.')}</div>`;
  const policyMap = byId(policies);
  const wc = wafCounts(routes, policyMap);
  const rows = routes.map(r => {
    const p = policyMap.get(r.waf_policy_id);
    return `<tr>
      <td><a class="cell-main" href="#/lbs/${enc(lb.id)}/routes/${enc(r.id)}">${esc(r.name)}</a></td>
      <td><select class="select" style="width:auto;max-width:280px" onchange="setRoutePolicy('${esc(lb.id)}','${esc(r.id)}',this)" aria-label="WAF policy for ${esc(r.name)}">
        <option value="">No WAF</option>${wafPoliciesUI.options(policies, r.waf_policy_id)}
        ${r.waf_policy_id && !p ? `<option value="${esc(r.waf_policy_id)}" selected>${esc(r.waf_policy_id)} (not found)</option>` : ''}
      </select></td>
      <td>${wafBadge(wafModeOf(r, policyMap))}</td>
      <td>${p ? (p.managed_rules?.enabled ? '<span class="badge good">On</span>' : '<span class="badge">Off</span>') : '<span class="faint">—</span>'}</td>
    </tr>`;
  }).join('');
  return `<div class="card" style="margin-bottom:16px">
      <div class="card-head"><span class="card-title">WAF per route</span>${manage}</div>
      ${meter([{ label: 'Blocking', value: wc.block, kind: 'good' }, { label: 'Detect only', value: wc.detect, kind: 'warn' }, { label: 'Off or no WAF', value: wc.off, kind: 'bad' }])}
      ${policies.length ? '' : `<p class="faint" style="margin-top:12px">No WAF policies in this project yet. <a href="#/waf-policies/new">Create one</a>, then pick it here.</p>`}
    </div>
    <div class="card card-flush"><div class="table-wrap"><table class="table">
      <thead><tr><th>Route</th><th>WAF policy</th><th>Mode</th><th>OWASP Core Rule Set</th></tr></thead>
      <tbody>${rows}</tbody></table></div></div>`;
}

// historyTab: the rollout of the newest config (which config each pod runs) on top, then every
// published config version.
function historyTab(rollout, revs) {
  const c = podCounts(rollout.pods);
  const pods = (rollout.pods || []).map(p => `<tr>
    <td class="mono">${esc(p.name)}</td><td>${podBadge(p.state)}</td>
    <td class="num">#${p.revision}</td><td class="faint">${ago(p.last_seen)}</td><td class="mono faint">${esc(p.remote_addr)}</td></tr>`).join('');
  const rolloutCard = `<div class="card ${pods ? 'card-flush' : ''}" style="margin-bottom:16px">
      <div class="card-head"><span class="card-title">Rollout of config #${rollout.current_revision || '—'}</span><span class="card-sub">pods fetch the newest config every few seconds</span></div>
      <div style="${pods ? 'padding:0 16px 12px' : ''}">${meter([{ label: 'Up to date', value: c.current, kind: 'good' }, { label: 'Updating', value: c.updating, kind: 'warn' }, { label: 'Not reporting', value: c.stale, kind: 'bad' }])}</div>
      ${pods ? `<div class="table-wrap"><table class="table">
        <thead><tr><th>Pod</th><th>State</th><th class="num">Running config</th><th>Last seen</th><th>Address</th></tr></thead>
        <tbody>${pods}</tbody></table></div>` : '<p class="faint">No pods have checked in yet. They appear once the load balancer VM starts fetching its config.</p>'}
    </div>`;
  if (!revs.length) return rolloutCard + `<div class="card">${empty(icon.publish, 'No config versions yet', 'Every change publishes a new numbered config.')}</div>`;
  const rows = revs.map(r => `<tr>
    <td class="num mono">#${r.revision_number}</td><td>${esc(triggerLabel[r.trigger] || r.trigger)}</td>
    <td>${r.caddy_status === 'PUBLISHED' ? '<span class="badge good">Published</span>' : `<span class="badge">${esc(r.caddy_status)}</span>`}</td>
    <td class="faint">${dateTime(r.applied_at)}</td></tr>`).join('');
  return rolloutCard + `<div class="card card-flush"><div class="card-head"><span class="card-title">Config versions</span><span class="card-sub">newest first</span></div>
    <div class="table-wrap"><table class="table">
    <thead><tr><th class="num">Config</th><th>Change</th><th>Status</th><th>Published</th></tr></thead>
    <tbody>${rows}</tbody></table></div></div>`;
}

// setRoutePolicy gives a route another WAF policy ("" for none), from the security tab.
async function setRoutePolicy(lbId, rid, select) {
  select.disabled = true;
  try {
    await data.patchRoute(lbId, rid, { waf_policy_id: select.value });
    toast('good', select.value ? 'WAF policy saved. Pods pick it up within a few seconds.' : 'WAF removed from the route. Pods pick it up within a few seconds.');
  } catch (e) {
    toast('bad', 'Could not change the WAF policy: ' + e.message);
  }
  rerender();
}

// removeLB asks before deleting a load balancer. If it has its own security group (made because
// none was chosen), a ticked-by-default box deletes that group too; other groups always stay.
// removeLB asks before deleting a load balancer, and which of its security groups to delete with
// it: none is ticked; a group something else uses can't be ticked, and says what uses it.
async function removeLB(id, name) {
  let groups = [];
  try {
    groups = await securityGroupPicker.groupsForDelete(q(), id); // ui/securitygroups.js
  } catch (e) { /* the load balancer can still be deleted; no group is */ }
  const row = g => {
    const blocked = g.others.length > 0 || g.gone;
    const why = g.gone ? 'Not found: already deleted' : blocked ? `Used by ${g.others.map(esc).join(', ')}: can't delete` : '';
    return `<label class="checkbox sg-del-row ${blocked ? 'faint' : ''}"><input type="checkbox" name="delete_group" value="${esc(g.id)}" ${blocked ? 'disabled' : ''} />
      <span><strong>${esc(g.name)}</strong>${g.made ? ' <span class="badge accent">Made for this load balancer</span>' : ''}
        ${why ? `<span class="field-hint ${g.gone ? '' : 'warn-text'}" style="display:block">${why}</span>` : ''}</span></label>`;
  };
  const dlg = document.createElement('dialog');
  dlg.className = 'dialog';
  dlg.innerHTML = `<form method="dialog" class="dialog-body">
      <h2 class="dialog-title">Delete load balancer</h2>
      <p>Delete <strong>${esc(name)}</strong> and all its routes? Its VM and public IP are removed. This cannot be undone.</p>
      ${groups.length ? `<div class="field"><span class="field-label">Also delete these security groups?</span>
          <span class="field-hint" style="margin-top:-2px">Ticked groups are deleted once the VM is gone. Unticked ones stay in your project.</span>
          <div class="sg-del-list">${groups.map(row).join('')}</div></div>` : ''}
      <div class="dialog-actions">
        <button class="btn" value="cancel">Cancel</button>
        <button class="btn btn-danger" value="delete">${icon.trash}Delete</button>
      </div>
    </form>`;
  document.body.appendChild(dlg);
  dlg.addEventListener('close', async () => {
    const confirmed = dlg.returnValue === 'delete';
    const ticked = [...dlg.querySelectorAll('[name=delete_group]:checked')].map(i => i.value);
    dlg.remove();
    if (!confirmed) return;
    try {
      await data.deleteLB(id, ticked);
      toast('good', `Deleting load balancer "${name}"${ticked.length ? ` and ${ticked.length} security group${ticked.length === 1 ? '' : 's'}` : ''}`);
      location.hash = '#/lbs';
    } catch (e) { toast('bad', 'Delete failed: ' + e.message); }
  });
  dlg.showModal();
  dlg.querySelector('button[value=cancel]').focus();
}

function copyConfig() {
  const text = document.getElementById('config-json')?.textContent || '';
  navigator.clipboard.writeText(text).then(() => toast('good', 'Config copied'), () => toast('bad', 'Copy failed'));
}

// ===== PAGE: ROUTE DETAILS =====
async function renderRouteDetail(id, rid, seq) {
  seq = renderSeq;
  setNav('lbs');
  if (!hasScope()) return renderInto(seq, needScopeView());
  const [lb, r, groups, policies] = await Promise.all([data.getLB(id), data.route(id, rid), targetGroupsUI.list().catch(() => []), wafPoliciesUI.list().catch(() => [])]);
  setCrumbs([{ label: 'Load balancers', href: '#/lbs' }, { label: lb.name, href: `#/lbs/${enc(id)}` }, { label: r.name }]);
  const groupMap = byId(groups);
  const policyMap = byId(policies);
  const policy = policyMap.get(r.waf_policy_id);

  const rules = (r.rules || []).map(x => `<tr><td class="num mono">${x.priority}</td><td>${matchText(conditionsOf(x))}</td><td>${actionText(x.action, groupMap)}</td></tr>`).join('');
  renderInto(seq, `
    ${pageHead(`<span class="title-row">${esc(r.name)} ${wafBadge(wafModeOf(r, policyMap))}</span>`, `Route on <a href="#/lbs/${enc(id)}">${esc(lb.name)}</a> · updated ${ago(r.updated_at)}`,
      `<a class="btn" href="#/lbs/${enc(id)}/routes/${enc(rid)}/edit">${icon.edit}Edit</a>
       <button class="btn btn-danger" onclick="removeRoute('${esc(id)}','${esc(rid)}',${esc(JSON.stringify(r.name))})">${icon.trash}Delete</button>`)}
    <div class="grid grid-2">
      <div class="card">
        <div class="card-head"><span class="card-title">Where traffic arrives</span><a class="card-sub" href="#/lbs/${enc(id)}/routes/${enc(rid)}/edit?section=traffic">Change</a></div>
        <dl class="dl">
          <dt>Domains</dt><dd><div class="chips">${(r.domains || []).length ? r.domains.map(d => `<span class="chip">${esc(d)}</span>`).join('') : '<span class="chip">any host (catch-all)</span>'}</div></dd>
          <dt>Ports</dt><dd><div class="chips">${(r.listen_ports || []).map(p => `<span class="chip">${esc(p)}</span>`).join('')}</div></dd>
          <dt>HTTPS</dt><dd>${(r.listen_ports || []).includes(':443') ? 'Automatic certificate (Let\'s Encrypt)' : 'Not enabled'}</dd>
        </dl>
      </div>
      <div class="card">
        <div class="card-head"><span class="card-title">Security</span><a class="card-sub" href="#/lbs/${enc(id)}/routes/${enc(rid)}/edit?section=security">Change</a></div>
        <dl class="dl">
          <dt>WAF policy</dt><dd>${policy ? `<a href="#/waf-policies/${enc(policy.id)}">${esc(policy.name)}</a>`
            : r.waf_policy_id ? `<span class="warn-text">${esc(r.waf_policy_id)} not found</span>` : '<span class="faint">None: no WAF on this route</span>'}</dd>
          <dt>Mode</dt><dd>${wafBadge(wafModeOf(r, policyMap))}</dd>
          ${policy && policy.mode !== 'off' ? `<dt>OWASP Core Rule Set</dt><dd>${policy.managed_rules?.enabled ? 'On' : 'Off'}</dd>
          ${policy.managed_rules?.enabled ? `<dt>Allowed methods</dt><dd>${(policy.managed_rules.allowed_methods || []).map(esc).join(', ')}</dd>` : ''}
          <dt>IP lists</dt><dd>${wafPoliciesUI.ipText(policy)}</dd>
          <dt>Custom rules</dt><dd>${(policy.custom_directives || '').trim() ? `${plural(policy.custom_directives.split('\n').filter(l => l.trim() && !l.trim().startsWith('#')).length, 'line')} · <a href="#/waf-policies/${enc(policy.id)}">view</a>` : '<span class="faint">None</span>'}</dd>` : ''}
        </dl>
      </div>
    </div>
    ${warningsNotice(r.warnings)}
    <div class="card card-flush">
      <div class="card-head"><span class="card-title">Where requests go</span><span class="card-sub">rules by priority, first match wins · <a href="#/lbs/${enc(id)}/routes/${enc(rid)}/edit?section=rules">Change</a></span></div>
      <div class="table-wrap"><table class="table"><thead><tr><th class="num">Priority</th><th>When</th><th>Then</th></tr></thead>
        <tbody>${rules}<tr><td class="num faint">Default</td><td class="faint">${rules ? 'Anything no rule matches' : 'Every request'}</td><td>${actionText(r.default_action, groupMap)}</td></tr></tbody></table></div>
    </div>`);
}

async function removeRoute(id, rid, name) {
  if (!confirm(`Delete route "${name}"? Its traffic stops within a few seconds.`)) return;
  try {
    await data.deleteRoute(id, rid);
    toast('good', `Route "${name}" deleted`);
    location.hash = `#/lbs/${enc(id)}`;
  } catch (e) { toast('bad', 'Delete failed: ' + e.message); }
}

// ===== PAGE: CREATE / EDIT ROUTE =====
// The routing editor: rules (priority, conditions, action) and the default action. An action
// forwards to a target group, redirects, or answers with a fixed response.

// A rule's conditions: rows joined by AND, each with one or more values joined by OR. Every
// value has its own box, so a comma inside a value (Accept: text/html,application/json) is safe.
const MAX_CONDITION_VALUES = 10;
const METHODS = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'CONNECT', 'TRACE'];
// conditionType describes a condition type; one this console does not know yet shows by its name.
const conditionType = type => CONDITION_TYPES[type] || { label: type, placeholder: '' };
const CONDITION_TYPES = {
  path: { label: 'Path', placeholder: '/api/* or *.png' },
  method: { label: 'HTTP method' },
  header: { label: 'HTTP header', namePlaceholder: 'X-Env', placeholder: 'beta' },
  query: { label: 'Query string', namePlaceholder: 'version', placeholder: '2' },
};

function conditionValue(type, value) {
  const input = type === 'method'
    ? `<select class="select" data-k="value">${METHODS.map(m => `<option ${m === value ? 'selected' : ''}>${m}</option>`).join('')}</select>`
    : `<input class="input mono" data-k="value" value="${esc(value)}" placeholder="${esc(conditionType(type).placeholder)}" />`;
  return `<div class="cond-value"><span class="cond-or">or</span>${input}
    <button class="btn btn-ghost btn-sm" type="button" data-act="remove-value" title="Remove this value" aria-label="Remove this value">✕</button></div>`;
}

function conditionRow(c) {
  const t = conditionType(c.type);
  const values = (c.values && c.values.length) ? c.values : [c.type === 'method' ? 'GET' : ''];
  const named = c.type === 'header' || c.type === 'query';
  return `<div class="cond" data-type="${esc(c.type)}">
    <div class="cond-head">
      <span class="cond-title">${esc(t.label)}</span>
      ${named ? `<input class="input mono cond-name" data-k="name" value="${esc(c.name || '')}" placeholder="${esc(t.namePlaceholder)}" aria-label="${esc(t.label)} name" />` : ''}<span class="faint">is</span>
      <button class="btn btn-ghost btn-sm cond-remove" type="button" data-act="remove-cond">Remove</button>
    </div>
    <div class="cond-values">${values.map(v => conditionValue(c.type, v)).join('')}</div>
    <button class="btn btn-ghost btn-sm cond-add-value" type="button" data-act="add-value">${icon.plus}Add OR value</button>
    ${c.type === 'path' ? `<details class="field-hint hint-more">
      <summary>Exact (/login) or with * as the wildcard (/api/*, *.png). No regex. <span class="hint-more-toggle">More</span></summary>
      <ul>
        <li>/api/* also covers /api.</li>
        <li>Starts with / or *, 1 to 256 characters.</li>
        <li>Valid: a-z, A-Z, 0-9 and URL characters such as - _ . ~ / ( ) | $</li>
        <li>Not allowed: spaces, ?, ^, \\, { }</li>
        <li>( ) and | match as plain text, not as regex.</li>
      </ul></details>` : ''}
  </div>`;
}

// refreshConditions keeps the value count, the 10-value limit and the add menu up to date.
function refreshConditions(ruleEl) {
  const used = ruleEl.querySelectorAll('.cond-value').length;
  const full = used >= MAX_CONDITION_VALUES;
  ruleEl.querySelector('[data-k=cond-count]').textContent = full
    ? `You have reached the limit of ${MAX_CONDITION_VALUES} condition values for this rule.`
    : `${used} of ${MAX_CONDITION_VALUES} condition values`;
  ruleEl.querySelectorAll('[data-act=add-value]').forEach(b => { b.disabled = full; });
  const add = ruleEl.querySelector('[data-k=add-cond]');
  add.disabled = full;
  const has = t => ruleEl.querySelector(`.cond[data-type=${t}]`);
  add.querySelector('option[value=path]').disabled = Boolean(has('path'));
  add.querySelector('option[value=method]').disabled = Boolean(has('method'));
  ruleEl.querySelector('[data-k=no-cond]').hidden = Boolean(ruleEl.querySelector('.cond'));
}

// addConditionValue adds an empty OR value to a condition (after `after`, else at the end)
// and focuses it; false when the rule already has the most values allowed.
function addConditionValue(cond, after) {
  const ruleEl = cond.closest('.rule-edit');
  if (ruleEl.querySelectorAll('.cond-value').length >= MAX_CONDITION_VALUES) return false;
  const html = conditionValue(cond.dataset.type, cond.dataset.type === 'method' ? 'GET' : '');
  const list = cond.querySelector('.cond-values');
  if (after) after.insertAdjacentHTML('afterend', html); else list.insertAdjacentHTML('beforeend', html);
  (after ? after.nextElementSibling : list.lastElementChild).querySelector('[data-k=value]').focus();
  return true;
}

function actionEditor(a, groups) {
  a = a || { type: 'forward', target_group_id: '' };
  const rd = a.redirect || { url: '', status_code: 302, keep_path: false };
  const fr = a.fixed_response || { status_code: 404, content_type: 'text/plain; charset=utf-8', body: '' };
  const type = a.type || 'forward';
  return `<div class="action-edit" data-type="${esc(type)}">
    <div class="field-row">
      <label class="field"><span class="field-label">Then</span>
        <select class="select" data-k="type">
          ${[['forward', 'Forward to a target group'], ['redirect', 'Redirect'], ['fixed_response', 'Answer with a fixed response']].map(([v, l]) => `<option value="${v}" ${type === v ? 'selected' : ''}>${l}</option>`).join('')}
        </select></label>
      <label class="field" data-for="forward"><span class="field-label">Target group</span>
        <select class="select" data-k="tg"><option value="">Choose a target group</option>${targetGroupsUI.options(groups, a.target_group_id)}</select>
        <span class="field-hint warn-text" data-k="net-warn" hidden>This group is on another network than the load balancer: it only gets traffic if a router connects the two.</span></label>
    </div>
    <div class="field-row" data-for="redirect">
      <label class="field"><span class="field-label">To URL</span><input class="input mono" data-k="url" value="${esc(rd.url)}" placeholder="https://www.example.com" /></label>
      <label class="field action-narrow"><span class="field-label">Status</span>
        <select class="select" data-k="rstatus">${[[301, '301 permanent'], [302, '302 temporary'], [303, '303 see other'], [307, '307 temporary'], [308, '308 permanent']].map(([v, l]) => `<option value="${v}" ${rd.status_code === v ? 'selected' : ''}>${l}</option>`).join('')}</select></label>
    </div>
    <label class="checkbox" data-for="redirect"><input type="checkbox" data-k="keep" ${rd.keep_path ? 'checked' : ''} /> Keep the request's path and query (example.com/a?b=1 goes to URL/a?b=1)</label>
    <div class="field-row" data-for="fixed_response">
      <label class="field action-narrow"><span class="field-label">Status</span><input class="input" type="number" min="200" max="599" data-k="fstatus" value="${esc(fr.status_code)}" /></label>
      <label class="field"><span class="field-label">Content type</span><input class="input mono" data-k="ctype" value="${esc(fr.content_type)}" /></label>
    </div>
    <label class="field" data-for="fixed_response"><span class="field-label">Body <span class="faint">(optional, no { or })</span></span><textarea class="textarea" rows="3" data-k="body" placeholder="Down for maintenance">${esc(fr.body)}</textarea></label>
  </div>`;
}

function readAction(el, what) {
  const v = k => el.querySelector(`[data-k=${k}]`);
  const type = v('type').value;
  if (type === 'forward') {
    if (!v('tg').value) throw new Error(`${what}: choose a target group.`);
    return { type, target_group_id: v('tg').value };
  }
  if (type === 'redirect') {
    if (!/^https?:\/\/[^/\s]+/.test(v('url').value.trim())) throw new Error(`${what}: the redirect URL starts with https:// or http://.`);
    return { type, redirect: { url: v('url').value.trim(), status_code: parseInt(v('rstatus').value, 10), keep_path: v('keep').checked } };
  }
  return { type, fixed_response: { status_code: parseInt(v('fstatus').value, 10) || 200, content_type: v('ctype').value.trim(), body: v('body').value } };
}

function ruleEditor(rule, groups) {
  const conds = conditionsOf(rule);
  return `<div class="rule-edit">
    <div class="rule-edit-head">
      <label class="field action-narrow"><span class="field-label">Priority</span><input class="input" type="number" min="1" max="50000" data-k="priority" value="${esc(rule.priority)}" /></label>
      <span class="field-hint">Lower numbers are tried first; the first rule that matches wins.</span>
      <button class="btn btn-ghost btn-sm" type="button" data-act="remove-rule">${icon.trash}Remove rule</button>
    </div>
    <div class="cond-section">
      <div class="cond-section-head"><span class="field-label">Conditions</span><span class="field-hint" data-k="cond-count"></span></div>
      <span class="field-hint">Add only the conditions you need. A request must meet every condition (AND); within one condition, any of its values will do (OR).</span>
      <div class="cond-list">${conds.map(conditionRow).join('')}</div>
      <p class="field-hint warn-text" data-k="no-cond">Add at least one condition.</p>
      <select class="select cond-add" data-k="add-cond" aria-label="Add condition">
        <option value="">+ Add condition</option>
        ${Object.entries(CONDITION_TYPES).map(([v, t]) => `<option value="${v}">${t.label}</option>`).join('')}
      </select>
    </div>
    ${actionEditor(rule.action, groups)}
  </div>`;
}

function readRule(el) {
  const priority = parseInt(el.querySelector('[data-k=priority]').value, 10);
  const what = `Rule ${Number.isFinite(priority) ? priority : '(no priority)'}`;
  if (!Number.isFinite(priority)) throw new Error(`${what}: give it a priority (1 to 50000).`);
  // invalid marks the box at fault (cleared when typed in) and stops the save.
  const invalid = (input, msg) => { input.setAttribute('aria-invalid', 'true'); input.focus({ preventScroll: true }); throw new Error(`${what}: ${msg}`); };
  const headers = new Map();
  const conditions = [...el.querySelectorAll('.cond')].map(c => {
    const type = c.dataset.type, label = conditionType(type).label;
    const out = { type };
    if (type === 'header' || type === 'query') {
      const nameEl = c.querySelector('[data-k=name]');
      out.name = nameEl.value.trim();
      if (!out.name) invalid(nameEl, `${label} needs a name.`);
      if (type === 'header') {
        if (headers.has(out.name.toLowerCase())) invalid(nameEl, `Duplicate header '${out.name}' (case-insensitive): put all its values in one condition.`);
        headers.set(out.name.toLowerCase(), true);
      }
    }
    out.values = [...c.querySelectorAll('[data-k=value]')].map(i => {
      if (!i.value.trim()) invalid(i, `${label} has an empty box: fill it or remove it.`);
      return i.value.trim();
    });
    return out;
  });
  if (!conditions.length) throw new Error(`${what}: add at least one condition (path, method, header or query).`);
  const total = conditions.reduce((n, c) => n + c.values.length, 0);
  if (total > MAX_CONDITION_VALUES) throw new Error(`${what}: at most ${MAX_CONDITION_VALUES} condition values in total.`);
  return { priority, conditions, action: readAction(el.querySelector('.action-edit'), what) };
}

// The route form, in sections (ui/sectionform.js): a wizard with a review when adding, any
// section from the side list when editing. "Change" links on the route page open one section:
// #/lbs/{id}/routes/{rid}/edit?section=rules
async function renderRouteForm(id, rid, seq) {
  seq = renderSeq;
  setNav('lbs');
  if (!hasScope()) return renderInto(seq, needScopeView());
  const [lb, existing] = await Promise.all([data.getLB(id), rid ? data.route(id, rid) : Promise.resolve(null)]);
  let [groups, policies] = await Promise.all([targetGroupsUI.list().catch(() => []), wafPoliciesUI.list().catch(() => [])]);
  const editing = Boolean(existing);
  setCrumbs([{ label: 'Load balancers', href: '#/lbs' }, { label: lb.name, href: `#/lbs/${enc(id)}` },
    ...(editing ? [{ label: existing.name, href: `#/lbs/${enc(id)}/routes/${enc(rid)}` }, { label: 'Edit' }] : [{ label: 'Add route' }])]);

  const r = existing || { name: '', domains: [], listen_ports: [':80', ':443'], default_action: { type: 'forward', target_group_id: groups.length === 1 ? groups[0].id : '' }, rules: [], waf_policy_id: policies.length === 1 ? policies[0].id : '' };
  const ports = r.listen_ports || [];
  const oldPorts = ports.filter(p => p !== ':80' && p !== ':443'); // saved before only 80/443 were served; kept as they are
  const back = editing ? `#/lbs/${enc(id)}/routes/${enc(rid)}` : `#/lbs/${enc(id)}`;
  const state = {
    name: r.name, domains: r.domains || [], listen_ports: ports, rules: r.rules || [],
    default_action: r.default_action, waf_policy_id: r.waf_policy_id || '',
  };

  // A target group on another network than the load balancer may be unreachable: say so.
  const checkNetwork = sel => {
    const g = groups.find(x => x.id === sel.value);
    sel.closest('.field').querySelector('[data-k=net-warn]').hidden = !(g && lb.network_id && g.network_id !== lb.network_id);
  };
  const policyOptions = keep => `<option value="">No WAF</option>${wafPoliciesUI.options(policies, keep)}
    ${keep && !policies.some(p => p.id === keep) ? `<option value="${esc(keep)}" selected>${esc(keep)} (not found)</option>` : ''}`;
  const chips = list => `<div class="chips">${list.map(x => `<span class="chip">${esc(x)}</span>`).join('')}</div>`;

  const sections = [
    {
      key: 'basics', title: 'Name',
      sub: 'How this route shows in the console.',
      html: s => `<label class="field"><span class="field-label">Name</span>
          <input class="input" name="name" required maxlength="128" value="${esc(s.name)}" placeholder="customer-portal-api" autocomplete="off" /></label>`,
      read: (el, s) => {
        const name = el.querySelector('[name=name]');
        s.name = name.value.trim();
        if (!s.name) throw sectionForm.invalid('Give the route a name.', name);
      },
      summary: s => `<dl class="dl"><dt>Name</dt><dd>${esc(s.name)}</dd></dl>`,
    },
    {
      key: 'traffic', title: 'Where traffic arrives',
      sub: 'The domains and ports this route answers on.',
      html: s => `<label class="field"><span class="field-label">Domains</span>
          <textarea class="textarea" name="domains" rows="3" placeholder="api.example.com&#10;www.example.com">${esc(s.domains.join('\n'))}</textarea>
          <span class="field-hint">One per line. Leave empty to answer on the load balancer's IP for any host (HTTP only).</span></label>
        <div class="field"><span class="field-label">Ports</span>
          <div class="choice-group">
            <label class="choice"><input type="checkbox" name="port80" ${s.listen_ports.includes(':80') ? 'checked' : ''} /><span>HTTP · 80</span></label>
            <label class="choice"><input type="checkbox" name="port443" ${s.listen_ports.includes(':443') ? 'checked' : ''} /><span>HTTPS · 443</span></label>
          </div>
          <span class="field-hint">HTTPS gets an automatic certificate once the domain's DNS points at the load balancer. HTTP requests for an HTTPS-only domain are redirected.${oldPorts.length ? ` This route also keeps ${oldPorts.map(esc).join(', ')}, saved before only 80 and 443 were served.` : ''}</span>
        </div>`,
      read: (el, s) => {
        s.domains = el.querySelector('[name=domains]').value.split(/[\s,]+/).map(x => x.trim()).filter(Boolean);
        const p80 = el.querySelector('[name=port80]'), p443 = el.querySelector('[name=port443]');
        s.listen_ports = [p80.checked && ':80', p443.checked && ':443', ...oldPorts].filter(Boolean);
        if (!s.listen_ports.length) throw sectionForm.invalid('Pick at least one port.', p80);
      },
      summary: s => `<dl class="dl">
          <dt>Domains</dt><dd>${s.domains.length ? chips(s.domains) : '<span class="faint">Any host (catch-all)</span>'}</dd>
          <dt>Ports</dt><dd>${chips(s.listen_ports)}</dd></dl>`,
    },
    {
      key: 'rules', title: 'Where requests go',
      sub: `Rules send matching requests somewhere; everything else gets the default action.
        Backends live in <a href="#/target-groups" target="_blank">target groups</a>:
        <a href="#/target-groups/new" target="_blank">create one</a> in a new tab, then <button class="btn btn-ghost btn-sm" type="button" data-act="reload-groups">reload the list</button>.`,
      html: s => `${warningsNotice(existing?.warnings)}
        <div class="stack rule-list" style="gap:12px">${s.rules.map(x => ruleEditor(x, groups)).join('')}</div>
        <div><button class="btn btn-sm" type="button" data-act="add-rule">${icon.plus}Add rule</button></div>
        <div class="rule-edit rule-default">
          <div class="form-section-title" style="font-size:13px">Default action</div>
          <span class="field-hint" style="margin-top:-8px">For requests no rule matches.</span>
          <div class="default-action">${actionEditor(s.default_action, groups)}</div>
        </div>`,
      init: (el) => {
        const rulesEl = el.querySelector('.rule-list');
        rulesEl.querySelectorAll('.rule-edit').forEach(refreshConditions);
        el.querySelectorAll('[data-k=tg]').forEach(checkNetwork);
        el.addEventListener('change', e => {
          if (e.target.matches('[data-k=add-cond]') && e.target.value) {
            const ruleEl = e.target.closest('.rule-edit');
            ruleEl.querySelector('.cond-list').insertAdjacentHTML('beforeend', conditionRow({ type: e.target.value }));
            e.target.value = '';
            refreshConditions(ruleEl);
            const row = ruleEl.querySelector('.cond-list').lastElementChild;
            (row.querySelector('[data-k=name]') || row.querySelector('[data-k=value]')).focus();
          }
          if (e.target.matches('[data-k=type]')) e.target.closest('.action-edit').dataset.type = e.target.value;
          if (e.target.matches('[data-k=tg]')) checkNetwork(e.target);
        });
        el.addEventListener('click', e => {
          const act = e.target.closest('[data-act]')?.dataset.act;
          if (act === 'add-rule') {
            const used = [...rulesEl.querySelectorAll('[data-k=priority]')].map(i => parseInt(i.value, 10) || 0);
            const next = (used.length ? Math.max(...used) : 0) + 10;
            rulesEl.insertAdjacentHTML('beforeend', ruleEditor({ priority: next, conditions: [], action: { type: 'forward', target_group_id: '' } }, groups));
            refreshConditions(rulesEl.lastElementChild);
            rulesEl.lastElementChild.querySelector('[data-k=add-cond]').focus();
          }
          if (act === 'remove-rule') e.target.closest('.rule-edit').remove();
          if (act === 'add-value' || act === 'remove-value' || act === 'remove-cond') {
            const ruleEl = e.target.closest('.rule-edit'), cond = e.target.closest('.cond');
            if (act === 'add-value') addConditionValue(cond);
            if (act === 'remove-cond') cond.remove();
            if (act === 'remove-value') {
              // Removing the last value removes the condition.
              if (cond.querySelectorAll('.cond-value').length > 1) e.target.closest('.cond-value').remove(); else cond.remove();
            }
            refreshConditions(ruleEl);
          }
        });
        // Enter in a filled value box adds another OR value; in an empty one it does nothing.
        // It never splits text, and it never moves to the next step (default prevented).
        el.addEventListener('keydown', e => {
          if (e.key !== 'Enter' || !e.target.matches('.cond [data-k=value], .cond [data-k=name]')) return;
          e.preventDefault();
          const cond = e.target.closest('.cond');
          if (e.target.matches('[data-k=name]')) return cond.querySelector('[data-k=value]').focus();
          if (!e.target.value.trim()) return; // fill this box before adding another
          if (addConditionValue(cond, e.target.closest('.cond-value'))) refreshConditions(cond.closest('.rule-edit'));
        });
      },
      read: (el, s) => {
        const rules = [...el.querySelectorAll('.rule-list > .rule-edit')].map(readRule);
        const dup = rules.find((x, i) => rules.findIndex(y => y.priority === x.priority) !== i);
        if (dup) throw new Error(`Two rules have priority ${dup.priority}: each needs its own.`);
        s.rules = rules;
        s.default_action = readAction(el.querySelector('.default-action .action-edit'), 'Default action');
      },
      summary: s => {
        const gm = byId(groups);
        const rows = [...s.rules].sort((a, b) => a.priority - b.priority)
          .map(x => `<tr><td class="num mono">${x.priority}</td><td>${matchText(conditionsOf(x))}</td><td>${actionText(x.action, gm)}</td></tr>`).join('');
        return `<div class="table-wrap"><table class="table"><thead><tr><th class="num">Priority</th><th>When</th><th>Then</th></tr></thead>
          <tbody>${rows}<tr><td class="num faint">Default</td><td class="faint">${rows ? 'Anything no rule matches' : 'Every request'}</td><td>${actionText(s.default_action, gm)}</td></tr></tbody></table></div>`;
      },
    },
    {
      key: 'security', title: 'Security',
      sub: 'The web application firewall for this route.',
      html: s => `<label class="field"><span class="field-label">WAF policy</span>
          <select class="select" name="waf_policy">${policyOptions(s.waf_policy_id)}</select>
          <span class="field-hint">Blocks attacks such as SQL injection and cross-site scripting before they reach your servers.
            Policies are shared in the project: <a href="#/waf-policies/new" target="_blank">create one</a> in a new tab, then
            <button class="btn btn-ghost btn-sm" type="button" data-act="reload-policies">reload the list</button>.</span></label>`,
      init: (el) => {
        el.addEventListener('click', async e => {
          if (e.target.closest('[data-act]')?.dataset.act !== 'reload-policies') return;
          try {
            policies = await wafPoliciesUI.list();
            const sel = el.querySelector('[name=waf_policy]');
            sel.innerHTML = policyOptions(sel.value);
            toast('good', `${policies.length} WAF ${policies.length === 1 ? 'policy' : 'policies'} loaded`);
          } catch (err) { toast('bad', 'Could not load WAF policies: ' + err.message); }
        });
      },
      read: (el, s) => { s.waf_policy_id = el.querySelector('[name=waf_policy]').value; },
      summary: s => {
        const p = policies.find(x => x.id === s.waf_policy_id);
        return `<dl class="dl"><dt>WAF policy</dt><dd>${p ? `${esc(p.name)} ${wafBadge(p.mode)}` : s.waf_policy_id ? esc(s.waf_policy_id) : '<span class="faint">None: no WAF on this route</span>'}</dd></dl>`;
      },
    },
  ];

  if (!renderInto(seq, `
    ${pageHead(editing ? `Edit ${esc(existing.name)}` : 'Add route', `On load balancer <a href="#/lbs/${enc(id)}">${esc(lb.name)}</a>. Saving checks the full config with the same Caddy + WAF code the load balancer runs, and publishes it only if it loads.`)}
    <div id="route-form"></div>`)) return;

  const sf = sectionForm.mount(document.getElementById('route-form'), {
    mode: editing ? 'edit' : 'create',
    sections,
    state,
    submitLabel: editing ? 'Save and publish' : 'Add and publish',
    cancelHref: back,
    // The server's message opens the section it is about.
    errorSection: msg => /waf/i.test(msg) ? 'security'
      : /route name/i.test(msg) ? 'basics'
        : /domain|port/i.test(msg) ? 'traffic'
          : /rule|action|target.group|condition|priority|redirect|fixed_response|forward/i.test(msg) ? 'rules' : '',
    onSubmit: async s => {
      const body = { name: s.name, domains: s.domains, listen_ports: s.listen_ports, rules: s.rules, default_action: s.default_action, waf_policy_id: s.waf_policy_id };
      try {
        const saved = await data.saveRoute(id, rid, body);
        toast('good', `Route "${saved.name}" published. Pods pick it up within a few seconds.`);
        (saved.warnings || []).forEach(w => toast('warn', w));
        location.hash = `#/lbs/${enc(id)}/routes/${enc(saved.id)}`;
      } catch (err) {
        throw new Error(err.code === 'CONFIG_REJECTED' ? 'The load balancer would not accept this config, so nothing changed: ' + err.message : err.message);
      }
    },
  });

  // Reloading target groups refreshes every target group menu in the form.
  sf.form.addEventListener('click', async e => {
    if (e.target.closest('[data-act]')?.dataset.act !== 'reload-groups') return;
    try {
      groups = await targetGroupsUI.list();
      sf.form.querySelectorAll('[data-k=tg]').forEach(sel => {
        const keep = sel.value;
        sel.innerHTML = `<option value="">Choose a target group</option>${targetGroupsUI.options(groups, keep)}`;
        checkNetwork(sel);
      });
      toast('good', `${plural(groups.length, 'target group')} loaded`);
    } catch (err) { toast('bad', 'Could not load target groups: ' + err.message); }
  });

  const want = new URLSearchParams(location.hash.split('?')[1] || '').get('section');
  const at = sections.findIndex(s => s.key === want);
  if (editing && at > 0) sf.go(at);
}

// ===== PAGE: SYSTEM HEALTH =====
async function renderSystem(seq) {
  seq = renderSeq;
  setNav('system');
  setCrumbs([{ label: 'System health' }]);
  const [live, ready, metrics] = await Promise.allSettled([
    api('/healthz').then(b => b.data),
    fetch('/readyz').then(r => r.json()),
    fetch('/metrics').then(r => r.text()),
  ]);
  const m = {};
  if (metrics.status === 'fulfilled') {
    metrics.value.split('\n').forEach(line => {
      const match = line.match(/^([a-z_]+)(\{state="(\w+)"\})?\s+(\d+(?:\.\d+)?)$/);
      if (match) m[match[1] + (match[3] ? ':' + match[3] : '')] = Number(match[4]);
    });
  }
  const readyData = ready.status === 'fulfilled' ? (ready.value.data || ready.value.details || {}) : {};
  const isReady = readyData.status === 'READY';
  const mb = m.lb_control_plane_memory_alloc_bytes != null ? (m.lb_control_plane_memory_alloc_bytes / 1048576).toFixed(1) : '—';

  renderInto(seq, `
    ${pageHead('System health', 'The control plane that stores configs and serves them to every load balancer.')}
    <div class="grid grid-kpi">
      ${kpi('API', live.status === 'fulfilled' ? 'Up' : 'Down', live.status === 'fulfilled' ? '<span class="status-dot good"></span>Responding' : '<span class="status-dot bad"></span>Not responding')}
      ${kpi('Database', isReady ? 'Ready' : 'Not ready', isReady ? '<span class="status-dot good"></span>Reachable' : `<span class="status-dot bad"></span>${esc(readyData.error || 'Unreachable')}`)}
      ${kpi('Uptime', esc((readyData.uptime || '—').replace(/\.\d+s$/, 's')), '')}
      ${kpi('Requests served', m.lb_control_plane_requests_total != null ? m.lb_control_plane_requests_total.toLocaleString() : '—', 'since start')}
    </div>
    <div class="grid grid-2">
      <div class="card">
        <div class="card-head"><span class="card-title">Data-plane pods</span><span class="card-sub">all projects</span></div>
        ${meter([{ label: 'Up to date', value: m['lb_control_plane_dataplane_pods:current'] || 0, kind: 'good' }, { label: 'Updating', value: m['lb_control_plane_dataplane_pods:updating'] || 0, kind: 'warn' }, { label: 'Not reporting', value: m['lb_control_plane_dataplane_pods:stale'] || 0, kind: 'bad' }])}
      </div>
      <div class="card">
        <div class="card-head"><span class="card-title">Process</span></div>
        <dl class="dl">
          <dt>Memory in use</dt><dd>${mb} MB</dd>
          <dt>Goroutines</dt><dd>${m.lb_control_plane_goroutines ?? '—'}</dd>
        </dl>
      </div>
    </div>
    <details class="card"><summary class="card-title" style="cursor:pointer">Raw Prometheus metrics</summary>
      <pre class="code" style="margin-top:14px">${esc(metrics.status === 'fulfilled' ? metrics.value : 'Unavailable')}</pre></details>`);
}

// ===== CONTROL PLANE STATUS (sidebar) =====
async function pollHealth() {
  const dot = document.getElementById('cp-dot');
  const text = document.getElementById('cp-text');
  try {
    const res = await fetch('/readyz');
    dot.className = 'status-dot ' + (res.ok ? 'good' : 'warn');
    text.textContent = res.ok ? 'Control plane healthy' : 'Database unreachable';
  } catch (e) {
    dot.className = 'status-dot bad';
    text.textContent = 'Control plane offline';
  }
}

function toggleSidebar() { document.getElementById('sidebar').classList.toggle('open'); }

// ===== INIT =====
document.addEventListener('DOMContentLoaded', () => {
  restoreScope();
  window.addEventListener('hashchange', route);
  route();
  pollHealth();
  setInterval(pollHealth, 15000);
  if (!hasScope()) openScopeDialog();
});
