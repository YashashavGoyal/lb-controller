// Security groups in the console.
//
//   #/security-groups                  the project's groups, and which load balancers use them
//   #/security-groups/new[?attach=id]  create a group; with ?attach, it is attached to that
//                                      load balancer after
//   #/security-groups/{id}             one group: its rules, add and delete them
//
// Plus two parts other pages use: the dropdown on the "Create load balancer" form (mount), whose
// "+ New security group" opens a pop-up create form, and the list on a load balancer's
// Security tab, which attaches and removes groups (mountLBGroups). Rules are only edited on a group's own page: a group can be shared by
// several load balancers, and that page says so.
//
// Loaded before app.js; the page renderers use its helpers (renderInto, pageHead, data, ...)
// when they run. The server checks every group again.
const securityGroupPicker = (() => {
  const MAX_GROUPS = 10;
  const OWN_HELP = 'a new security group made just for this load balancer: HTTP, HTTPS and HTTP/3 in from anywhere, all traffic out. You can edit it later';

  function esc(v) {
    return String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }
  const enc = encodeURIComponent;

  // --- API ------------------------------------------------------------------

  // send returns the whole body ({ message, data }): the message says what really happened,
  // e.g. "nothing changed" for a repeated attach (docs/security-groups.md, rule 9).
  async function send(method, query, body, path = '/api/v1/security-groups') {
    const res = await fetch(path + query, {
      method,
      headers: { 'Content-Type': 'application/json' },
      body: body ? JSON.stringify(body) : undefined,
    });
    const data = await res.json().catch(() => null);
    if (!res.ok) throw new Error((data && data.message) || `HTTP ${res.status}`);
    return data;
  }
  const request = (...args) => send(...args).then(b => b.data);
  const list = query => request('GET', query).then(d => d || []);
  const create = (query, body) => request('POST', query, body);
  const getGroup = (query, id) => request('GET', query, null, `/api/v1/security-groups/${enc(id)}`); // with its ports
  const addRule = (query, groupId, body) => send('POST', query, body, `/api/v1/security-groups/${enc(groupId)}/rules`);
  const deleteRule = (query, groupId, ruleId) => request('DELETE', query, null, `/api/v1/security-groups/${enc(groupId)}/rules/${enc(ruleId)}`);
  // A load balancer's groups as its port has them, and attach / remove one (idempotent).
  const lbGroups = (query, lbId) => request('GET', query, null, `/api/v1/lbs/${enc(lbId)}/security-groups`);
  // madeFor says whether g is the default group made for load balancer lbId: its description
  // names the load balancer (the tag the create step uses). Only for showing; nothing depends on it.
  const madeFor = (g, lbId) => Boolean(g && lbId && (g.description || '').includes(lbId));
  const attachLB = (query, lbId, sgId) => send('POST', query, null, `/api/v1/lbs/${enc(lbId)}/security-groups/${enc(sgId)}`);
  const detachLB = (query, lbId, sgId) => send('DELETE', query, null, `/api/v1/lbs/${enc(lbId)}/security-groups/${enc(sgId)}`);

  // --- Reading rules -----------------------------------------------------------

  const anywhere = r => !r.remote_group_id && (!r.remote_ip_prefix || r.remote_ip_prefix === '0.0.0.0/0' || r.remote_ip_prefix === '::/0');

  function portText(r) {
    const proto = (r.protocol === 'ipv6-icmp' ? 'icmp' : r.protocol || '').toUpperCase();
    if (!proto) return 'All traffic';
    if (!r.port_min && !r.port_max) return proto === 'ICMP' ? 'ICMP' : `${proto} all ports`;
    return r.port_min === r.port_max || !r.port_max ? `${proto} ${r.port_min}` : `${proto} ${r.port_min}-${r.port_max}`;
  }

  // summary lists a group's inbound rules in short form, IPv4 and IPv6 twins merged:
  // "TCP 80, TCP 443 from anywhere · TCP 22 from 203.0.113.0/24".
  function summary(g) {
    const bySource = new Map();
    (g.rules || []).filter(r => r.direction === 'ingress').forEach(r => {
      const src = anywhere(r) ? 'from anywhere' : r.remote_group_id ? 'from group members' : 'from ' + r.remote_ip_prefix;
      if (!bySource.has(src)) bySource.set(src, new Set());
      bySource.get(src).add(portText(r));
    });
    if (!bySource.size) return 'No inbound rules: lets nothing in';
    return [...bySource].map(([src, ports]) => `${[...ports].join(', ')} ${src}`).join(' · ');
  }

  // Same test as the server's warning (cloud.SecurityGroup.AllowsIngressTCP).
  function allowsTCP(g, port) {
    return (g.rules || []).some(r => r.direction === 'ingress' && (!r.protocol || r.protocol === 'tcp' || r.protocol === '6') &&
      ((!r.port_min && !r.port_max) || (r.port_min <= port && port <= r.port_max)));
  }
  const closedPorts = groups => [80, 443].filter(p => !groups.some(g => allowsTCP(g, p)));
  const closedText = ports => `None of these groups allows inbound TCP ${ports.join(' or ')}, so the load balancer gets no traffic there. Fine for an internal load balancer; otherwise add a rule or a group that opens it.`;

  // Neutron names IPv6 ICMP "ipv6-icmp"; the IP version is shown next to it anyway.
  const protoText = r => (!r.protocol ? 'Any' : r.protocol === 'ipv6-icmp' ? 'ICMP' : r.protocol.toUpperCase());
  function portsText(r) {
    if (r.protocol && r.protocol !== 'tcp' && r.protocol !== 'udp') return '—';
    if (!r.port_min && !r.port_max) return 'All';
    return r.port_min === r.port_max || !r.port_max ? String(r.port_min) : `${r.port_min}-${r.port_max}`;
  }
  function remoteText(r, byId) {
    if (r.remote_group_id) return `Members of ${byId.get(r.remote_group_id)?.name || r.remote_group_id}`;
    if (anywhere(r)) return `Anywhere (${r.ethertype})`;
    return r.remote_ip_prefix;
  }

  // --- Editing rules -----------------------------------------------------------

  const ruleRow = (dir = 'ingress', proto = 'tcp', ports = '', remote = '') => `
    <div class="sg-rule-row">
      <select class="select" data-k="direction" aria-label="Direction">
        <option value="ingress" ${dir === 'ingress' ? 'selected' : ''}>Inbound</option>
        <option value="egress" ${dir === 'egress' ? 'selected' : ''}>Outbound</option>
      </select>
      <select class="select" data-k="protocol" aria-label="Protocol">
        ${[['tcp', 'TCP'], ['udp', 'UDP'], ['icmp', 'ICMP'], ['any', 'Any protocol']].map(([v, l]) => `<option value="${v}" ${v === proto ? 'selected' : ''}>${l}</option>`).join('')}
      </select>
      <input class="input mono" data-k="ports" value="${esc(ports)}" placeholder="443 or 8000-8100; empty: all" autocomplete="off" aria-label="Ports" />
      <input class="input mono" data-k="source" value="${esc(remote)}" placeholder="Anywhere, or a CIDR like 203.0.113.0/24" autocomplete="off" aria-label="From or to" />
      <button class="btn btn-ghost btn-sm" type="button" data-act="remove-row" aria-label="Remove rule">✕</button>
    </div>`;
  const ruleHead = '<div class="sg-rule-head"><span>Direction</span><span>Protocol</span><span>Ports</span><span>From (inbound) / to (outbound)</span><span></span></div>';

  // readRule reads one rule row into a RuleRequest, or throws with what to fix.
  function readRule(row, label) {
    const protocol = row.querySelector('[data-k=protocol]').value;
    const ports = row.querySelector('[data-k=ports]').value.trim();
    const rule = { direction: row.querySelector('[data-k=direction]').value, protocol };
    const source = row.querySelector('[data-k=source]').value.trim();
    if (source && !/^any(where)?$/i.test(source)) rule.remote_ip_prefix = source;
    if (ports && (protocol === 'tcp' || protocol === 'udp')) {
      const m = ports.match(/^(\d{1,5})(?:\s*-\s*(\d{1,5}))?$/);
      if (!m) throw new Error(`${label}: ports must be a number like 443 or a range like 8000-8100.`);
      rule.port_min = Number(m[1]);
      if (m[2]) rule.port_max = Number(m[2]);
    }
    return rule;
  }

  // ICMP and "any" have no ports: clear and disable the box.
  function syncPorts(select) {
    const ports = select.closest('.sg-rule-row').querySelector('[data-k=ports]');
    const noPorts = select.value === 'icmp' || select.value === 'any';
    ports.disabled = noPorts;
    if (noPorts) ports.value = '';
  }

  // --- Dropdown on the "Create load balancer" form -----------------------------

  // mount fills el with a multi-select dropdown of the project's groups and returns
  // { selected() }. "+ New security group" opens a pop-up to create one, which is then
  // selected. Nothing chosen means the load balancer gets a new group of its own. If the
  // groups cannot be listed, it falls back to a text field for IDs.
  async function mount(el, query, { preselect = [] } = {}) {
    el.innerHTML = '<div class="faint">Loading security groups…</div>';
    let groups;
    try {
      groups = await list(query);
    } catch (e) {
      el.innerHTML = `<input class="input mono" data-k="sg-ids" value="${esc(preselect.join(', '))}" placeholder="Security group IDs, comma-separated; empty: a new group" autocomplete="off" />
        <span class="field-hint bad-text">Could not list security groups (${esc(e.message)}). Enter their IDs, or leave empty for a new group of its own.</span>`;
      return { selected: () => el.querySelector('[data-k=sg-ids]').value.split(',').map(s => s.trim()).filter(Boolean) };
    }
    const chosen = new Set(preselect.filter(id => groups.some(g => g.id === id)));
    let filter = '';

    const item = g => `<label class="sg-item" role="option" aria-selected="${chosen.has(g.id)}">
        <input type="checkbox" value="${esc(g.id)}" ${chosen.has(g.id) ? 'checked' : ''} />
        <span class="sg-body">
          <span class="sg-name">${esc(g.name || g.id)}</span>
          <span class="sg-rules">${esc(summary(g))}</span>
        </span>
      </label>`;

    function status() {
      const statusEl = el.querySelector('.sg-status');
      const picked = groups.filter(g => chosen.has(g.id));
      el.querySelector('.sg-trigger-text').innerHTML = picked.length
        ? esc(picked.map(g => g.name || g.id).join(', '))
        : '<span class="faint">None: a new group for this load balancer</span>';
      el.querySelector('.sg-chips').innerHTML = picked.map(g =>
        `<span class="chip sg-chip">${esc(g.name || g.id)}<button type="button" data-act="unpick" data-id="${esc(g.id)}" aria-label="Remove ${esc(g.name || g.id)}">✕</button></span>`).join('');
      if (!picked.length) {
        statusEl.className = 'sg-status field-hint';
        statusEl.textContent = `None selected: the load balancer gets ${OWN_HELP}.`;
      } else if (picked.length > MAX_GROUPS) {
        statusEl.className = 'sg-status field-hint bad-text';
        statusEl.textContent = `Choose at most ${MAX_GROUPS} security groups.`;
      } else {
        const closed = closedPorts(picked);
        statusEl.className = 'sg-status field-hint' + (closed.length ? ' warn-text' : '');
        statusEl.textContent = closed.length ? closedText(closed) : `${picked.length} selected. Traffic is allowed if any of them allows it.`;
      }
    }

    function renderList() {
      const f = filter.toLowerCase();
      const shown = groups.filter(g => !f || [g.name, g.id, g.description].some(v => (v || '').toLowerCase().includes(f)));
      el.querySelector('.sg-list').innerHTML = shown.length
        ? shown.map(item).join('')
        : `<div class="faint sg-empty">${groups.length ? 'No security group matches.' : 'No security groups in this project yet.'}</div>`;
      status();
    }

    el.innerHTML = `
      <div class="sg-dd">
        <button class="select sg-trigger" type="button" data-act="toggle" aria-haspopup="listbox" aria-expanded="false">
          <span class="sg-trigger-text"></span>
        </button>
        <div class="sg-panel" hidden>
          <input class="input sg-search" data-k="sg-search" placeholder="Search security groups" autocomplete="off" aria-label="Search security groups" />
          <div class="sg-list" role="listbox" aria-multiselectable="true"></div>
          <div class="sg-panel-foot">
            <button class="btn btn-ghost btn-sm" type="button" data-act="new">+ New security group</button>
            <button class="btn btn-sm" type="button" data-act="close">Done</button>
          </div>
        </div>
      </div>
      <div class="chips sg-chips"></div>
      <span class="sg-status field-hint"></span>`;
    renderList();

    const panel = el.querySelector('.sg-panel');
    const trigger = el.querySelector('.sg-trigger');
    const setOpen = open => {
      panel.hidden = !open;
      trigger.setAttribute('aria-expanded', String(open));
      if (open) el.querySelector('.sg-search').focus();
    };
    // Close on a click outside or Escape. The listener goes away with the form.
    const outside = e => {
      if (!el.isConnected) return document.removeEventListener('click', outside);
      if (!el.querySelector('.sg-dd').contains(e.target)) setOpen(false);
    };
    document.addEventListener('click', outside);
    el.addEventListener('keydown', e => {
      if (e.key === 'Escape' && !panel.hidden) { e.preventDefault(); setOpen(false); trigger.focus(); }
      if (e.key === 'Enter' && e.target.matches('.sg-search')) e.preventDefault(); // not a form submit
    });
    el.addEventListener('input', e => {
      if (e.target.matches('.sg-search')) { filter = e.target.value.trim(); renderList(); }
    });
    el.addEventListener('change', e => {
      if (!e.target.matches('.sg-item input')) return;
      e.target.checked ? chosen.add(e.target.value) : chosen.delete(e.target.value);
      e.target.closest('.sg-item').setAttribute('aria-selected', String(e.target.checked));
      status();
    });
    el.addEventListener('click', e => {
      const target = e.target.closest('[data-act]');
      const act = target?.dataset.act;
      if (act === 'toggle') setOpen(panel.hidden);
      if (act === 'close') { setOpen(false); trigger.focus(); }
      if (act === 'unpick') { chosen.delete(target.dataset.id); renderList(); }
      if (act === 'new') {
        setOpen(false);
        openCreateDialog().then(g => {
          if (!g) return;
          groups.push(g);
          chosen.add(g.id);
          renderList();
          if (typeof toast === 'function') toast('good', `Security group "${g.name}" created and selected`);
        });
      }
    });
    return { selected: () => [...chosen] };
  }

  // --- A load balancer's Security tab: attach and detach -----------------------

  // mountLBGroups lists lb's groups as its port has them (each linking to its page, where rules
  // are edited) and, while the load balancer is ACTIVE, attaches and removes them.
  async function mountLBGroups(el, query, lb) {
    let groups = [];
    let ids = [];
    let source = 'record';
    const canAttach = lb.state === 'ACTIVE';

    function render() {
      const byId = new Map(groups.map(g => [g.id, g]));
      const attached = ids.map(id => byId.get(id)).filter(Boolean);
      const closed = closedPorts(attached);
      const others = groups.filter(g => !ids.includes(g.id));
      // Always shown; with one group left it is disabled, because a load balancer with no
      // security group gets no traffic at all.
      const detach = id => !canAttach ? ''
        : `<button class="btn btn-sm btn-danger" type="button" data-act="detach" data-group="${esc(id)}" ${ids.length > 1 ? ''
          : 'disabled title="A load balancer needs at least one security group: attach another one first"'}>Remove</button>`;
      const rows = ids.map(id => {
        const g = byId.get(id);
        if (!g) return `<tr><td class="mono">${esc(id)}</td><td class="bad-text">Not found in the project: it may have been deleted.</td><td class="num">${detach(id)}</td></tr>`;
        return `<tr>
          <td><a class="cell-main" href="#/security-groups/${enc(g.id)}">${esc(g.name || g.id)}</a>
            ${madeFor(g, lb.id) ? '<span class="badge accent">Made for this load balancer</span>' : ''}
            <div class="cell-sub mono">${esc(g.id)}</div></td>
          <td>${esc(summary(g))}</td>
          <td class="num sg-row-actions"><a class="btn btn-ghost btn-sm" href="#/security-groups/${enc(g.id)}">Edit rules</a>${detach(id)}</td>
        </tr>`;
      }).join('');
      el.innerHTML = `
        <div class="sg-editor-error form-error" hidden></div>
        ${closed.length && attached.length ? `<div class="notice warn">${esc(closedText(closed))}</div>` : ''}
        ${canAttach && source !== 'port' ? '<p class="field-hint warn-text">Could not read the groups from OpenStack; showing the saved copy.</p>' : ''}
        ${!ids.length ? `<div class="faint">${lb.state === 'PENDING_CREATE' ? 'The security group is being made with the VM.' : 'No security groups recorded for this load balancer.'}</div>`
          : `<div class="table-wrap"><table class="table"><thead><tr><th>Group</th><th>Inbound rules</th><th></th></tr></thead><tbody>${rows}</tbody></table></div>`}
        ${canAttach ? `<div class="sg-attach">
          <select class="select" data-k="attach" aria-label="Security group to attach">
            <option value="">${others.length ? 'Attach another security group…' : 'No other security groups in this project'}</option>
            ${others.map(g => `<option value="${esc(g.id)}">${esc(g.name || g.id)} · ${esc(summary(g))}</option>`).join('')}
          </select>
          <button class="btn btn-sm" type="button" data-act="attach" ${others.length ? '' : 'disabled'}>Attach</button>
          <a class="btn btn-sm btn-ghost" href="#/security-groups/new?attach=${enc(lb.id)}">+ New security group</a>
        </div>
        ${ids.length === 1 ? '<p class="field-hint">A load balancer needs at least one security group: to remove this one, attach another first.</p>' : ''}` : lb.state === 'PENDING_CREATE' ? '<p class="field-hint">Groups can be attached and detached once the load balancer is ACTIVE.</p>' : ''}`;
    }

    function show(view) {
      ids = [...view.security_group_ids];
      source = view.source;
    }

    // apply runs one attach or remove and says what really happened.
    async function apply(call, okText) {
      const body = await call;
      show(body.data);
      groups = await list(query);
      render();
      if (typeof toast === 'function') {
        toast('good', body.data.changed ? okText : body.message);
        (body.data.warnings || []).forEach(w => toast('warn', w));
      }
    }

    el.addEventListener('click', async e => {
      const btn = e.target.closest('button[data-act]');
      if (!btn) return;
      el.querySelector('.sg-editor-error').hidden = true;
      try {
        btn.disabled = true;
        if (btn.dataset.act === 'detach') {
          const name = groups.find(g => g.id === btn.dataset.group)?.name || btn.dataset.group;
          if (!confirm(`Remove security group "${name}" from ${lb.name}? Its rules stop applying at once. The group itself is not deleted.`)) { btn.disabled = false; return; }
          await apply(detachLB(query, lb.id, btn.dataset.group), `Security group "${name}" removed from ${lb.name}. It is not deleted.`);
        } else if (btn.dataset.act === 'attach') {
          const pick = el.querySelector('[data-k=attach]').value;
          if (!pick) throw new Error('Choose a security group to attach.');
          if (ids.length >= MAX_GROUPS) throw new Error(`A load balancer can have at most ${MAX_GROUPS} security groups.`);
          await apply(attachLB(query, lb.id, pick), 'Security group attached.');
        }
      } catch (err) {
        const errEl = el.querySelector('.sg-editor-error');
        errEl.textContent = err.message;
        errEl.hidden = false;
        btn.disabled = false;
      }
    });

    el.innerHTML = '<div class="faint">Loading security groups…</div>';
    try {
      const [all, view] = await Promise.all([list(query), lbGroups(query, lb.id)]);
      groups = all;
      show(view);
      render();
    } catch (e) {
      el.innerHTML = `<div class="bad-text">Could not list security groups: ${esc(e.message)}</div>`;
    }
  }

  // groupsForDelete lists lb's groups for the delete dialog: each with its name, whether it was
  // made for lb, and what else uses it (then it can't be deleted). A load balancer's port is
  // named after its ID, so other load balancers are shown by name.
  async function groupsForDelete(query, lbId) {
    const [view, lbs] = await Promise.all([lbGroups(query, lbId), data.listLBs().catch(() => [])]);
    const names = new Map(lbs.map(lb => [lb.id, `load balancer ${lb.name}`]));
    return Promise.all(view.security_group_ids.map(async id => {
      try {
        const g = await getGroup(query, id);
        const others = (g.ports || []).filter(p => p.name !== lbId).map(p => names.get(p.name) || p.name || p.id);
        return { id, name: g.name || id, made: madeFor(g, lbId), others };
      } catch (e) {
        return { id, name: id, made: false, others: [], gone: true };
      }
    }));
  }

  // usersOf maps group ID -> the load balancers whose port has it.
  function usersOf(lbs) {
    const m = new Map();
    lbs.forEach(lb => (lb.security_group_ids || []).forEach(id => {
      if (!m.has(id)) m.set(id, []);
      m.get(id).push(lb);
    }));
    return m;
  }
  const lbLinks = list => list.map(lb => `<a href="#/lbs/${enc(lb.id)}/security">${esc(lb.name)}</a>`).join(', ');

  // --- Page: the project's groups -------------------------------------------------

  async function renderList(seq) {
    seq = renderSeq;
    setNav('sgs');
    setCrumbs([{ label: 'Security groups' }]);
    const head = pageHead('Security groups', 'Firewalls for your load balancers, in your OpenStack project. A load balancer can have several; each can be shared by several load balancers.',
      hasScope() ? `<a class="btn btn-primary" href="#/security-groups/new">${icon.plus}Create security group</a>` : '');
    if (!hasScope()) return renderInto(seq, head + needScopeView());

    const [groups, lbs] = await Promise.all([list(q()), data.listLBs().catch(() => [])]);
    if (!groups.length) {
      return renderInto(seq, head + `<div class="card">${empty(icon.shield, 'No security groups yet',
        'A load balancer created without one gets its own. You can also create groups here and attach them to load balancers.',
        `<a class="btn btn-primary" href="#/security-groups/new">${icon.plus}Create security group</a>`)}</div>`);
    }
    const users = usersOf(lbs);
    const ownOf = new Map(groups.map(g => [g.id, lbs.find(lb => madeFor(g, lb.id))]));
    const rows = groups.map(g => {
      const used = users.get(g.id) || [];
      const ownLB = ownOf.get(g.id);
      return `<tr class="clickable" onclick="location.hash='#/security-groups/${enc(g.id)}'">
        <td><div class="cell-main">${esc(g.name || g.id)}</div><div class="cell-sub mono">${esc(g.id)}</div>
          ${ownLB ? `<div class="cell-sub">Made for ${esc(ownLB.name)}</div>` : ''}</td>
        <td>${esc(summary(g))}</td>
        <td>${used.length ? lbLinks(used) : '<span class="faint">Not used by a load balancer</span>'}</td>
        <td class="num">${(g.rules || []).length}</td>
      </tr>`;
    }).join('');
    renderInto(seq, head + `<div class="card card-flush"><div class="table-wrap"><table class="table">
      <thead><tr><th>Name</th><th>Inbound rules</th><th>Used by</th><th class="num">Rules</th></tr></thead>
      <tbody>${rows}</tbody></table></div></div>`);
    document.querySelectorAll('#view a').forEach(a => a.addEventListener('click', e => e.stopPropagation()));
  }

  // --- Creating a group: the page, and the pop-up on the "Create load balancer" form ---

  // groupFields is the create form's content: name, description and rules.
  const groupFields = () => `
    <div class="form-error" data-k="form-error" hidden></div>
    <div class="form-section">
      <div class="field-row">
        <label class="field"><span class="field-label">Name</span>
          <input class="input" name="name" required maxlength="255" placeholder="web-from-office" autocomplete="off" autofocus /></label>
        <label class="field"><span class="field-label">Description <span class="faint">(optional)</span></span>
          <input class="input" name="description" maxlength="255" placeholder="HTTPS from the office only" autocomplete="off" /></label>
      </div>
    </div>
    <div class="form-section">
      <div class="form-section-title">Rules</div>
      <p class="form-section-sub">Outbound traffic to anywhere is allowed too; OpenStack adds that to every new group. A load balancer needs TCP 80 and 443 in to get web traffic (UDP 443 too for HTTP/3).</p>
      ${ruleHead}
      <div class="sg-rules-edit">${ruleRow('ingress', 'tcp', '80')}${ruleRow('ingress', 'tcp', '443')}</div>
      <div><button class="btn btn-sm" type="button" data-act="add-row">+ Add rule</button></div>
    </div>`;

  // wireGroupForm makes form create a group on submit; onCreated(group) runs after. Errors
  // show in the form.
  function wireGroupForm(form, onCreated) {
    form.addEventListener('change', e => { if (e.target.matches('[data-k=protocol]')) syncPorts(e.target); });
    form.addEventListener('click', e => {
      const act = e.target.closest('[data-act]')?.dataset.act;
      if (act === 'add-row') form.querySelector('.sg-rules-edit').insertAdjacentHTML('beforeend', ruleRow());
      if (act === 'remove-row') e.target.closest('.sg-rule-row').remove();
    });
    form.addEventListener('submit', async e => {
      e.preventDefault();
      const errEl = form.querySelector('[data-k=form-error]');
      errEl.hidden = true;
      const btn = form.querySelector('button[type=submit]');
      try {
        const name = form.name.value.trim();
        if (!name) throw new Error('Give the security group a name.');
        const rules = [...form.querySelectorAll('.sg-rule-row')].map((row, i) => readRule(row, `Rule ${i + 1}`));
        btn.disabled = true;
        const g = await create(q(), { name, description: form.description.value.trim(), rules });
        await onCreated(g);
      } catch (err) {
        errEl.textContent = err.message;
        errEl.hidden = false;
        btn.disabled = false;
      }
    });
  }

  // openCreateDialog shows the create form in a pop-up and resolves with the new group, or
  // null if the user cancels. Nothing else on the page changes until it is closed.
  function openCreateDialog() {
    return new Promise(resolve => {
      let made = null;
      const dlg = document.createElement('dialog');
      dlg.className = 'dialog sg-dialog';
      dlg.innerHTML = `<form class="dialog-body form sg-dialog-form" novalidate>
          <h2 class="dialog-title">New security group</h2>
          <p class="muted" style="margin-top:-6px">Made in your project, and selected for this load balancer.</p>
          ${groupFields()}
          <div class="dialog-actions">
            <button class="btn" type="button" data-act="cancel">Cancel</button>
            <button class="btn btn-primary" type="submit">Create security group</button>
          </div>
        </form>`;
      document.body.appendChild(dlg);
      const form = dlg.querySelector('form');
      wireGroupForm(form, g => { made = g; dlg.close(); });
      dlg.querySelector('[data-act=cancel]').addEventListener('click', () => dlg.close());
      dlg.addEventListener('close', () => { dlg.remove(); resolve(made); });
      dlg.showModal();
      form.name.focus();
    });
  }

  // The page. ?attach=<lb id> attaches the new group to that load balancer and goes back to
  // its Security tab; otherwise it opens the new group's page.
  async function renderCreate(qs, seq) {
    seq = renderSeq;
    const params = new URLSearchParams(qs || '');
    setNav('sgs');
    setCrumbs([{ label: 'Security groups', href: '#/security-groups' }, { label: 'New security group' }]);
    if (!hasScope()) return renderInto(seq, pageHead('Create security group') + needScopeView());
    const attachTo = params.get('attach') ? await data.getLB(params.get('attach')) : null;
    const back = attachTo ? `#/lbs/${enc(attachTo.id)}/security` : '#/security-groups';
    const sub = attachTo
      ? `It is attached to load balancer <a href="${back}">${esc(attachTo.name)}</a> once created.`
      : 'Made in your project; attach it to load balancers from their Security tab.';

    if (!renderInto(seq, `
      ${pageHead('Create security group', sub)}
      <div class="card">
        <form class="form" id="sg-form" novalidate>
          ${groupFields()}
          <div class="form-actions">
            <button class="btn btn-primary" type="submit">Create security group</button>
            <a class="btn btn-ghost" href="${back}">Cancel</a>
          </div>
        </form>
      </div>`)) return;

    wireGroupForm(document.getElementById('sg-form'), async g => {
      if (!attachTo) {
        toast('good', `Security group "${g.name}" created`);
        location.hash = `#/security-groups/${enc(g.id)}`;
        return;
      }
      try {
        const body = await attachLB(q(), attachTo.id, g.id); // from the port's groups as they are now
        toast('good', `Security group "${g.name}" created and attached to ${attachTo.name}`);
        (body.data.warnings || []).forEach(w => toast('warn', w));
      } catch (err) {
        toast('bad', `Security group "${g.name}" was created, but could not be attached: ${err.message}`);
      }
      location.hash = back;
    });
  }

  // --- Page: one group ------------------------------------------------------------------

  async function renderDetail(id, seq) {
    seq = renderSeq;
    setNav('sgs');
    if (!hasScope()) return renderInto(seq, needScopeView());
    const [groups, lbs, detail] = await Promise.all([list(q()), data.listLBs().catch(() => []), getGroup(q(), id).catch(() => null)]);
    const g = groups.find(x => x.id === id);
    setCrumbs([{ label: 'Security groups', href: '#/security-groups' }, { label: g ? g.name || g.id : id }]);
    if (!g) {
      return renderInto(seq, `<div class="card">${empty(icon.shield, 'Security group not found',
        'It is not in this project, or it was deleted.', '<a class="btn" href="#/security-groups">All security groups</a>')}</div>`);
    }
    const byId = new Map(groups.map(x => [x.id, x]));
    // Who uses it, from the ports in OpenStack (the truth): a load balancer's port is named
    // after its ID; any other port is another server.
    const lbById = new Map(lbs.map(lb => [lb.id, lb]));
    const ports = detail ? detail.ports : null;
    const used = ports ? ports.map(p => lbById.get(p.name)).filter(Boolean) : (usersOf(lbs).get(g.id) || []);
    const otherPorts = ports ? ports.filter(p => !lbById.has(p.name)) : [];
    const ownLB = lbs.find(lb => madeFor(g, lb.id));
    // Warn per load balancer, over all its groups: another group of it may open 80 and 443.
    const closedLBs = used.map(lb => ({ lb, closed: closedPorts((lb.security_group_ids || []).map(x => byId.get(x)).filter(Boolean)) }))
      .filter(x => x.closed.length);
    const rules = [...(g.rules || [])].sort((x, y) => (x.direction === y.direction ? 0 : x.direction === 'ingress' ? -1 : 1));
    const rows = rules.length ? rules.map(r => `<tr>
        <td>${r.direction === 'ingress' ? '<span class="badge">Inbound</span>' : '<span class="badge accent">Outbound</span>'}</td>
        <td>${esc(protoText(r))}</td>
        <td class="mono">${esc(portsText(r))}</td>
        <td class="mono">${esc(remoteText(r, byId))}</td>
        <td class="num"><button class="btn btn-ghost btn-sm" type="button" data-act="delete-rule" data-rule="${esc(r.id)}" aria-label="Delete rule">✕</button></td>
      </tr>`).join('') : '<tr><td colspan="5" class="faint">No rules: this group lets nothing in or out.</td></tr>';

    // Everything goes in #sg-page: its listeners go away with it on the next render.
    if (!renderInto(seq, `<div id="sg-page">
      ${pageHead(esc(g.name || g.id), `<span class="mono">${esc(g.id)}</span>${g.description ? ` · ${esc(g.description)}` : ''}`)}
      ${used.length
        ? `<div class="notice ${closedLBs.length ? 'warn' : ''}">Used by ${used.length === 1 ? 'load balancer' : `${used.length} load balancers:`} ${lbLinks(used)}.
            Rule changes apply to ${used.length === 1 ? 'it' : 'all of them'} at once.
            ${closedLBs.map(x => `<div class="notice-sub">${lbLinks([x.lb])} gets no traffic on TCP ${x.closed.join(' or ')}: none of its security groups allows it in.</div>`).join('')}</div>`
        : '<div class="notice">Not used by a load balancer. Attach it from a load balancer\'s Security tab.</div>'}
      ${otherPorts.length ? `<p class="field-hint">Also used by ${otherPorts.length} other ${otherPorts.length === 1 ? 'port' : 'ports'} in your project (servers that are not load balancers): ${otherPorts.map(p => `<span class="mono">${esc(p.name || p.id)}</span>`).join(', ')}.</p>` : ''}
      ${ownLB ? `<p class="field-hint">Made for load balancer ${lbLinks([ownLB])} when it was created.</p>` : ''}
      <div class="card card-flush" style="margin-top:16px">
        <div class="card-head"><span class="card-title">Rules</span></div>
        <div id="sg-error" class="form-error" style="margin:12px 20px 0" hidden></div>
        <div class="table-wrap"><table class="table">
          <thead><tr><th>Direction</th><th>Protocol</th><th>Ports</th><th>From / to</th><th></th></tr></thead>
          <tbody>${rows}</tbody></table></div>
        <div class="sg-add" id="sg-add">
          <div class="form-section-title">Add a rule</div>
          ${ruleHead}
          ${ruleRow().replace('data-act="remove-row"', 'data-act="add-rule"').replace('aria-label="Remove rule">✕', 'aria-label="Add rule">Add')}
        </div>
      </div></div>`)) return;

    const view = document.getElementById('sg-page');
    const fail = err => { const el = document.getElementById('sg-error'); el.textContent = err.message; el.hidden = false; };
    view.addEventListener('change', e => { if (e.target.matches('[data-k=protocol]')) syncPorts(e.target); });
    view.addEventListener('keydown', e => {
      if (e.key === 'Enter' && e.target.closest('#sg-add')) { e.preventDefault(); view.querySelector('[data-act=add-rule]').click(); }
    });
    view.addEventListener('click', async e => {
      const btn = e.target.closest('button[data-act]');
      if (!btn) return;
      try {
        if (btn.dataset.act === 'add-rule') {
          const rule = readRule(btn.closest('.sg-rule-row'), 'New rule');
          btn.disabled = true;
          const body = await addRule(q(), g.id, rule);
          toast('good', body.data.added.length ? 'Rule added. It applies at once.' : 'This rule is already in the group; nothing changed.');
          rerender();
        } else if (btn.dataset.act === 'delete-rule') {
          if (!confirm(`Delete this rule? It applies at once${used.length ? ` to ${used.length === 1 ? used[0].name : `${used.length} load balancers`}` : ''}.`)) return;
          btn.disabled = true;
          await deleteRule(q(), g.id, btn.dataset.rule);
          toast('good', 'Rule deleted.');
          rerender();
        }
      } catch (err) {
        fail(err);
        btn.disabled = false;
      }
    });
  }

  return { mount, mountLBGroups, groupsForDelete, renderList, renderCreate, renderDetail };
})();
