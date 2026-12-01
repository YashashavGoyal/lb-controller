// Target groups in the console: the first layer of routing.
//
//   #/target-groups                 the project's target groups, and the routes using them
//   #/target-groups/new             create one
//   #/target-groups/{id}            one group: settings, targets, who uses it
//   #/target-groups/{id}/edit       change it (publishes to every load balancer that uses it)
//
// A target group is a set of backends with protocol, port, network, algorithm and health check
// set once. Targets are VMs of the project picked on the group's network (or raw IPs, under
// "Advanced"). Weights are only asked for when the algorithm uses them. Routes on a load
// balancer forward to target groups; one group can serve routes of several load balancers.
//
// Loaded before app.js; the page renderers use its helpers (renderInto, pageHead, data, ...)
// when they run. The server checks everything again.
const targetGroupsUI = (() => {
  const WEIGHTED = 'weighted_round_robin';
  const DEFAULT_HC = { path: '/', interval_seconds: 10, timeout_seconds: 5, healthy_threshold: 2, unhealthy_threshold: 3 };

  function esc(v) {
    return String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }
  const enc = encodeURIComponent;

  // --- API ------------------------------------------------------------------

  async function send(method, path, body) {
    const res = await fetch(path + q(), {
      method,
      headers: { 'Content-Type': 'application/json' },
      body: body ? JSON.stringify(body) : undefined,
    });
    const data = await res.json().catch(() => null);
    if (!res.ok) throw new Error((data && data.message) || `HTTP ${res.status}`);
    return data && data.data;
  }
  const list = () => send('GET', '/api/v1/target-groups').then(d => d || []);
  const get = id => send('GET', `/api/v1/target-groups/${enc(id)}`);
  const create = body => send('POST', '/api/v1/target-groups', body);
  const update = (id, body) => send('PUT', `/api/v1/target-groups/${enc(id)}`, body);
  const remove = id => send('DELETE', `/api/v1/target-groups/${enc(id)}`);
  const networks = () => send('GET', '/api/v1/networks').then(d => d || []);
  async function servers(networkId) {
    const res = await fetch(`/api/v1/servers${q()}&network_id=${enc(networkId)}`);
    const body = await res.json().catch(() => null);
    if (!res.ok) throw new Error((body && body.message) || `HTTP ${res.status}`);
    return body.data || [];
  }

  // --- Reading a group ---------------------------------------------------------

  const protoText = g => `${g.protocol} · port ${g.port}`;
  const hcText = g => g.health_check && g.health_check.path
    ? `GET ${g.health_check.path} every ${g.health_check.interval_seconds}s`
    : 'Off (only failed requests take a target out)';
  const netName = (nets, id) => { const n = nets.find(x => x.id === id); return n ? (n.name || n.id) : id; };
  const usedText = g => (g.used_by || []).length
    ? [...new Set(g.used_by.map(u => u.lb_name))].map(esc).join(', ')
    : '<span class="faint">Not used by a route</span>';

  // options returns <option>s for a target group <select> (route form).
  function options(groups, selected) {
    return groups.map(g => `<option value="${esc(g.id)}" ${g.id === selected ? 'selected' : ''}>${esc(g.name)} · ${esc(g.protocol)}:${g.port} · ${(g.targets || []).length} targets</option>`).join('');
  }

  // --- Page: list ---------------------------------------------------------------

  async function renderList(seq) {
    seq = renderSeq;
    setNav('tgs');
    setCrumbs([{ label: 'Target groups' }]);
    const head = pageHead('Target groups', 'Sets of backend servers that routes send traffic to. Protocol, port and health check are set once for all servers in a group; one group can serve several load balancers.',
      hasScope() ? `<a class="btn btn-primary" href="#/target-groups/new">${icon.plus}Create target group</a>` : '');
    if (!hasScope()) return renderInto(seq, head + needScopeView());

    const [groups, nets] = await Promise.all([list(), networks().catch(() => [])]);
    if (!groups.length) {
      return renderInto(seq, head + `<div class="card">${empty(icon.lb, 'No target groups yet',
        'Create a target group with your backend servers, then point a load balancer route at it.',
        `<a class="btn btn-primary" href="#/target-groups/new">${icon.plus}Create target group</a>`)}</div>`);
    }
    const rows = groups.map(g => `<tr class="clickable" onclick="location.hash='#/target-groups/${enc(g.id)}'">
        <td><div class="cell-main">${esc(g.name)}</div><div class="cell-sub mono">${esc(g.id)}</div></td>
        <td>${esc(protoText(g))}</td>
        <td>${esc(netName(nets, g.network_id))}</td>
        <td>${esc(algoLabel[g.algorithm] || g.algorithm)}</td>
        <td class="num">${(g.targets || []).length}</td>
        <td>${g.health_check && g.health_check.path ? '<span class="badge good">On</span>' : '<span class="badge">Off</span>'}</td>
        <td>${usedText(g)}</td>
      </tr>`).join('');
    renderInto(seq, head + `<div class="card card-flush"><div class="table-wrap"><table class="table">
      <thead><tr><th>Name</th><th>Protocol</th><th>Network</th><th>Algorithm</th><th class="num">Targets</th><th>Health check</th><th>Used by</th></tr></thead>
      <tbody>${rows}</tbody></table></div></div>`);
  }

  // --- Page: one group -----------------------------------------------------------

  async function renderDetail(id, seq) {
    seq = renderSeq;
    setNav('tgs');
    if (!hasScope()) return renderInto(seq, needScopeView());
    const [g, nets] = await Promise.all([get(id), networks().catch(() => [])]);
    setCrumbs([{ label: 'Target groups', href: '#/target-groups' }, { label: g.name }]);
    const vms = await servers(g.network_id).catch(() => []);
    const vmName = new Map(vms.map(v => [v.id, v]));
    const weighted = g.algorithm === WEIGHTED;

    const targets = (g.targets || []).map(t => {
      const vm = t.server_id ? vmName.get(t.server_id) : null;
      return `<tr>
        <td>${t.server_id ? (vm ? `<span class="cell-main">${esc(vm.name)}</span>` : '<span class="warn-text">VM not found on this network</span>') : '<span class="faint">IP address</span>'}
          ${t.server_id ? `<div class="cell-sub mono">${esc(t.server_id)}</div>` : ''}</td>
        <td class="mono">${esc(t.ip)}:${g.port}</td>
        ${weighted ? `<td class="num">${t.weight}</td>` : ''}
        <td>${vm ? esc(vm.status) : '—'}</td>
      </tr>`;
    }).join('');
    const users = (g.used_by || []).map(u => `<tr>
        <td><a href="#/lbs/${enc(u.lb_id)}">${esc(u.lb_name)}</a></td>
        <td><a href="#/lbs/${enc(u.lb_id)}/routes/${enc(u.route_id)}">${esc(u.route_name)}</a></td>
        <td>${esc(u.where === 'default' ? 'Default action' : u.where.replace('rule', 'Rule'))}</td>
      </tr>`).join('');

    if (!renderInto(seq, `
      ${pageHead(esc(g.name), `<span class="mono">${esc(g.id)}</span> · updated ${ago(g.updated_at)}`,
        `<a class="btn" href="#/target-groups/${enc(g.id)}/edit">${icon.edit}Edit</a>
         <button class="btn btn-danger" data-act="delete">${icon.trash}Delete</button>`)}
      <div class="grid grid-2">
        <div class="card">
          <div class="card-head"><span class="card-title">Settings</span></div>
          <dl class="dl">
            <dt>Protocol</dt><dd>${esc(g.protocol)}${g.protocol === 'HTTPS' ? ' <span class="faint">(encrypted; certificates not checked)</span>' : ''}</dd>
            <dt>Port</dt><dd>${g.port}</dd>
            <dt>Network</dt><dd>${esc(netName(nets, g.network_id))} <span class="cell-sub mono">${esc(g.network_id)}</span></dd>
            <dt>Algorithm</dt><dd>${esc(algoLabel[g.algorithm] || g.algorithm)}</dd>
          </dl>
        </div>
        <div class="card">
          <div class="card-head"><span class="card-title">Health check</span></div>
          <dl class="dl">
            <dt>Active check</dt><dd>${esc(hcText(g))}</dd>
            ${g.health_check && g.health_check.path ? `<dt>Timeout</dt><dd>${g.health_check.timeout_seconds}s</dd>
            <dt>Healthy after</dt><dd>${g.health_check.healthy_threshold} passes in a row</dd>` : ''}
            <dt>Taken out after</dt><dd>${g.health_check.unhealthy_threshold} failures${g.health_check.path ? ' in a row' : ' within 30s'}</dd>
          </dl>
        </div>
      </div>
      <div class="card card-flush" style="margin-bottom:16px">
        <div class="card-head"><span class="card-title">Targets</span><span class="card-sub">${plural((g.targets || []).length, 'server')}</span></div>
        ${targets ? `<div class="table-wrap"><table class="table"><thead><tr><th>Server</th><th>Address</th>${weighted ? '<th class="num">Weight</th>' : ''}<th>VM state</th></tr></thead><tbody>${targets}</tbody></table></div>`
          : `<div style="padding:16px">${empty(icon.lb, 'No targets', 'Requests sent here get 503 until you add servers.')}</div>`}
      </div>
      <div class="card card-flush">
        <div class="card-head"><span class="card-title">Used by</span><span class="card-sub">changing this group republishes these load balancers</span></div>
        ${users ? `<div class="table-wrap"><table class="table"><thead><tr><th>Load balancer</th><th>Route</th><th>Where</th></tr></thead><tbody>${users}</tbody></table></div>`
          : '<p class="faint" style="padding:16px">No route forwards to this group yet.</p>'}
      </div>`)) return;

    document.querySelector('#view [data-act=delete]').addEventListener('click', async () => {
      if ((g.used_by || []).length) {
        toast('bad', `"${g.name}" is used by ${plural(g.used_by.length, 'route')}. Point them elsewhere first.`);
        return;
      }
      if (!confirm(`Delete target group "${g.name}"?`)) return;
      try {
        await remove(g.id);
        toast('good', `Target group "${g.name}" deleted`);
        location.hash = '#/target-groups';
      } catch (e) { toast('bad', 'Delete failed: ' + e.message); }
    });
  }

  // --- Page: create / edit ---------------------------------------------------------

  function ipRow(t = { ip: '', weight: 1 }, note = '') {
    return `<div class="target-row tg-ip-row">
      <input class="input mono" name="ip" value="${esc(t.ip)}" placeholder="10.0.0.15" aria-label="IP address" autocomplete="off" />
      <input class="input tg-weight" name="weight" type="number" min="1" max="1000" value="${esc(t.weight || 1)}" aria-label="Weight" />
      <button class="btn btn-ghost btn-sm" type="button" data-act="remove-ip" aria-label="Remove">${icon.trash}</button>
      ${note ? `<span class="field-hint warn-text" style="grid-column:1/-1">${esc(note)}</span>` : ''}
    </div>`;
  }

  async function renderForm(id, seq) {
    seq = renderSeq;
    setNav('tgs');
    if (!hasScope()) return renderInto(seq, needScopeView());
    const existing = id ? await get(id) : null;
    const editing = Boolean(existing);
    setCrumbs([{ label: 'Target groups', href: '#/target-groups' },
      ...(editing ? [{ label: existing.name, href: `#/target-groups/${enc(id)}` }, { label: 'Edit' }] : [{ label: 'New target group' }])]);
    const g = existing || { name: '', protocol: 'HTTP', port: 80, network_id: '', algorithm: 'round_robin', health_check: DEFAULT_HC, targets: [] };
    const hc = g.health_check || DEFAULT_HC;
    const nets = await networks().catch(() => []);
    const back = editing ? `#/target-groups/${enc(id)}` : '#/target-groups';

    const netField = editing
      ? `<input class="input" value="${esc(netName(nets, g.network_id))}" disabled /><input type="hidden" name="network_id" value="${esc(g.network_id)}" />
         <span class="field-hint">The network cannot change. Make a new target group for another network.</span>`
      : nets.length
        ? `<select class="select" name="network_id" required><option value="">Choose a network</option>
            ${nets.map(n => `<option value="${esc(n.id)}" ${nets.length === 1 ? 'selected' : ''}>${esc(n.name || n.id)}${n.subnets && n.subnets.length ? ' · ' + esc(n.subnets.join(', ')) : ''}${n.shared ? ' · shared' : ''}</option>`).join('')}</select>
           <span class="field-hint">Where the servers are. Use the load balancer's network, or one a router connects to it.</span>`
        : `<input class="input mono" name="network_id" maxlength="64" placeholder="Network ID" autocomplete="off" />
           <span class="field-hint">Could not list networks; enter the network ID.</span>`;

    if (!renderInto(seq, `
      ${pageHead(editing ? `Edit ${esc(g.name)}` : 'Create target group',
        editing ? 'Saving publishes a new config to every load balancer that uses this group, or to none if any would reject it.'
          : 'Backend servers with their shared settings. Point load balancer routes at it afterwards.')}
      <div class="card">
        <form class="form" id="tg-form" novalidate>
          <div id="form-error" class="form-error" hidden></div>
          <div class="form-section">
            <div class="form-section-title">Basics</div>
            <div class="field-row">
              <label class="field"><span class="field-label">Name</span>
                <input class="input" name="name" required maxlength="128" value="${esc(g.name)}" placeholder="web-servers" autocomplete="off" /></label>
              <label class="field"><span class="field-label">Port on the servers</span>
                <input class="input" name="port" type="number" min="1" max="65535" value="${esc(g.port)}" required /></label>
            </div>
            <div class="field"><span class="field-label">Protocol to the servers</span>
              <div class="choice-group">
                <label class="choice"><input type="radio" name="protocol" value="HTTP" ${g.protocol !== 'HTTPS' ? 'checked' : ''} /><span>HTTP</span></label>
                <label class="choice"><input type="radio" name="protocol" value="HTTPS" ${g.protocol === 'HTTPS' ? 'checked' : ''} /><span>HTTPS</span></label>
              </div>
              <span class="field-hint">HTTPS encrypts traffic to the servers without checking their certificates, so self-signed ones work.</span>
            </div>
            <label class="field"><span class="field-label">Network</span>${netField}</label>
            <label class="field"><span class="field-label">Load-balancing algorithm</span>
              <select class="select" name="algorithm">${Object.entries(algoLabel).map(([v, l]) => `<option value="${v}" ${g.algorithm === v ? 'selected' : ''}>${l}</option>`).join('')}</select></label>
          </div>

          <div class="form-section">
            <div class="form-section-title">Targets</div>
            <p class="form-section-sub">Pick the VMs of your project on this network. <span class="tg-weight-hint">Weights share traffic: 3 gets three times as much as 1.</span></p>
            <div id="tg-vms"><p class="faint">Choose a network to see its VMs.</p></div>
            <details class="tg-advanced" ${(g.targets || []).some(t => !t.server_id) ? 'open' : ''}>
              <summary>Advanced: servers by IP address</summary>
              <p class="field-hint">For servers that are not VMs of this project. Loopback, link-local and the load balancer's own internal addresses are refused.</p>
              <div id="tg-ips" class="stack" style="gap:8px"></div>
              <div><button class="btn btn-sm" type="button" data-act="add-ip">${icon.plus}Add IP address</button></div>
            </details>
          </div>

          <div class="form-section">
            <div class="form-section-title">Health check</div>
            <label class="checkbox"><input type="checkbox" name="hc_on" ${hc.path ? 'checked' : ''} /> Check each server in the background, and send traffic only to healthy ones</label>
            <div class="tg-hc">
              <div class="field-row">
                <label class="field"><span class="field-label">Path</span><input class="input mono" name="hc_path" value="${esc(hc.path || '/')}" placeholder="/healthz" /></label>
                <label class="field"><span class="field-label">Every (seconds)</span><input class="input" name="hc_interval" type="number" min="5" max="300" value="${hc.interval_seconds}" /></label>
                <label class="field"><span class="field-label">Timeout (seconds)</span><input class="input" name="hc_timeout" type="number" min="2" max="120" value="${hc.timeout_seconds}" /></label>
              </div>
              <div class="field-row">
                <label class="field"><span class="field-label">Healthy after (passes in a row)</span><input class="input" name="hc_healthy" type="number" min="1" max="10" value="${hc.healthy_threshold}" /></label>
                <label class="field"><span class="field-label">Unhealthy after (failures in a row)</span><input class="input" name="hc_unhealthy" type="number" min="1" max="10" value="${hc.unhealthy_threshold}" /></label>
              </div>
              <span class="field-hint">A 2xx answer counts as healthy. Failed requests also take a server out for 30 seconds, with or without this check.</span>
            </div>
          </div>

          <div class="form-actions">
            <button class="btn btn-primary" type="submit">${editing ? 'Save and publish' : 'Create target group'}</button>
            <a class="btn btn-ghost" href="${back}">Cancel</a>
          </div>
        </form>
      </div>`)) return;

    const form = document.getElementById('tg-form');
    const ips = document.getElementById('tg-ips');
    const vmBox = document.getElementById('tg-vms');
    const weightOf = new Map((g.targets || []).map(t => [t.server_id || t.ip, t.weight]));
    let vms = [];

    const syncWeights = () => form.classList.toggle('tg-unweighted', form.algorithm.value !== WEIGHTED);
    const syncHC = () => form.querySelector('.tg-hc').hidden = !form.hc_on.checked;

    async function loadVMs() {
      const net = form.network_id.value;
      if (!net) { vmBox.innerHTML = '<p class="faint">Choose a network to see its VMs.</p>'; return; }
      vmBox.innerHTML = '<p class="faint">Loading VMs…</p>';
      try {
        vms = await servers(net);
      } catch (e) {
        vmBox.innerHTML = `<p class="bad-text">Could not list VMs: ${esc(e.message)}. Add servers by IP address under Advanced.</p>`;
        return;
      }
      const picked = new Set((g.targets || []).filter(t => t.server_id).map(t => t.server_id));
      if (!vms.length) { vmBox.innerHTML = '<p class="faint">No VMs of this project on this network. Add servers by IP address under Advanced.</p>'; return; }
      vmBox.innerHTML = `<div class="tg-vm-list">${vms.map(v => `<label class="checkbox tg-vm">
          <input type="checkbox" name="vm" value="${esc(v.id)}" ${picked.has(v.id) ? 'checked' : ''} />
          <span class="tg-vm-name"><strong>${esc(v.name || v.id)}</strong> <span class="mono faint">${esc(v.ip)}</span>
            ${v.status !== 'ACTIVE' ? `<span class="badge warn">${esc(v.status)}</span>` : ''}</span>
          <input class="input tg-weight" name="vm_weight" data-id="${esc(v.id)}" type="number" min="1" max="1000" value="${esc(weightOf.get(v.id) || 1)}" aria-label="Weight of ${esc(v.name)}" />
        </label>`).join('')}</div>`;
      // Picked VMs that are gone from the network: keep them visible as IPs, flagged.
      (g.targets || []).filter(t => t.server_id && !vms.some(v => v.id === t.server_id)).forEach(t => {
        ips.insertAdjacentHTML('beforeend', ipRow(t, `VM ${t.server_id} is no longer on this network; kept as its last IP. Remove it if it is gone.`));
        form.querySelector('.tg-advanced').open = true;
      });
    }

    (g.targets || []).filter(t => !t.server_id).forEach(t => ips.insertAdjacentHTML('beforeend', ipRow(t)));
    syncWeights();
    syncHC();
    loadVMs();
    form.algorithm.addEventListener('change', syncWeights);
    form.hc_on.addEventListener('change', syncHC);
    if (!editing && form.network_id.tagName === 'SELECT') form.network_id.addEventListener('change', loadVMs);
    form.addEventListener('click', e => {
      const act = e.target.closest('[data-act]')?.dataset.act;
      if (act === 'add-ip') ips.insertAdjacentHTML('beforeend', ipRow());
      if (act === 'remove-ip') e.target.closest('.tg-ip-row').remove();
    });

    form.addEventListener('submit', async e => {
      e.preventDefault();
      const errEl = document.getElementById('form-error');
      const fail = msg => { errEl.textContent = msg; errEl.hidden = false; errEl.scrollIntoView({ block: 'center', behavior: 'smooth' }); };
      errEl.hidden = true;
      const num = (name, d) => parseInt(form[name].value, 10) || d;
      const targets = [
        ...[...form.querySelectorAll('[name=vm]:checked')].map(c => ({
          server_id: c.value,
          weight: parseInt(form.querySelector(`[name=vm_weight][data-id="${CSS.escape(c.value)}"]`).value, 10) || 1,
        })),
        ...[...ips.querySelectorAll('.tg-ip-row')].map(r => ({ ip: r.querySelector('[name=ip]').value.trim(), weight: parseInt(r.querySelector('[name=weight]').value, 10) || 1 }))
          .filter(t => t.ip),
      ];
      const body = {
        name: form.name.value.trim(),
        protocol: form.protocol.value,
        port: num('port', 0),
        network_id: form.network_id.value.trim(),
        algorithm: form.algorithm.value,
        health_check: {
          path: form.hc_on.checked ? form.hc_path.value.trim() : '',
          interval_seconds: num('hc_interval', 10), timeout_seconds: num('hc_timeout', 5),
          healthy_threshold: num('hc_healthy', 2), unhealthy_threshold: num('hc_unhealthy', 3),
        },
        targets,
      };
      if (!body.name) return fail('Give the target group a name.');
      if (!body.network_id) return fail('Choose the network the servers are on.');
      if (form.hc_on.checked && !body.health_check.path.startsWith('/')) return fail('The health check path starts with /, like /healthz.');
      const btn = form.querySelector('button[type=submit]');
      btn.disabled = true;
      try {
        const saved = editing ? await update(id, body) : await create(body);
        toast('good', editing ? `Target group "${saved.name}" saved${(saved.used_by || []).length ? ' and published to the load balancers using it' : ''}` : `Target group "${saved.name}" created`);
        location.hash = `#/target-groups/${enc(saved.id)}`;
      } catch (err) {
        btn.disabled = false;
        fail(err.message);
      }
    });
  }

  return { list, options, renderList, renderDetail, renderForm };
})();
