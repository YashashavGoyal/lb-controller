// WAF policies in the console: Coraza WAF settings shared within the project.
//
//   #/waf-policies                 the project's policies, and the routes using them
//   #/waf-policies/new             create one (a step-by-step form, ui/sectionform.js)
//   #/waf-policies/{id}            one policy: its settings and who uses it
//   #/waf-policies/{id}/edit       change it (publishes to every load balancer that uses it)
//
// A route picks at most one policy; a route without one has no WAF. Loaded before app.js; the
// page renderers use its helpers (renderInto, pageHead, wafBadge, ...) when they run. The
// server checks everything again.
const wafPoliciesUI = (() => {
  const METHODS = ['GET', 'HEAD', 'POST', 'OPTIONS', 'PUT', 'PATCH', 'DELETE'];
  const DEFAULT_METHODS = ['GET', 'HEAD', 'POST', 'OPTIONS'];
  const MODES = [
    ['block', 'Block attacks', 'Requests the rules flag get 403. Use this once you have checked for false positives.'],
    ['detect', 'Detect only', 'Requests are only logged, never blocked. Good for trying a new policy on live traffic.'],
    ['off', 'Paused (off)', 'No rules run on routes using this policy, as if they had no WAF. Settings are kept for when you turn it back on.'],
  ];
  // How strict the Core Rule Set is. The CRS paranoia level and anomaly threshold behind each
  // name live in the controller (docs/waf-protection-levels.md).
  const PROTECTIONS = [
    ['relaxed', 'Relaxed', 'Blogs, forums, lots of free text. Fewest false positives: one suspicious match alone does not block.'],
    ['standard', 'Standard', 'Most websites and apps. False positives are rare.'],
    ['strict', 'Strict', 'APIs, login pages, admin panels. Some false positives: check the logs after switching.'],
    ['very_strict', 'Very strict', 'Payments, sensitive data. Many false positives: try it in Detect mode first.'],
  ];
  const protectionLabel = v => (PROTECTIONS.find(x => x[0] === (v || 'standard')) || [v, v])[1];
  const nextProtection = v => { const i = PROTECTIONS.findIndex(x => x[0] === (v || 'standard')); return PROTECTIONS[i + 1]?.[1]; };
  const protectionText = mr => esc(protectionLabel(mr?.protection))
    + (mr?.protection_preview ? ` <span class="faint">(previewing ${nextProtection(mr.protection) ? esc(nextProtection(mr.protection)) : 'level 4'} in logs)</span>` : '');
  // The sections a paused policy keeps but does not use: read-only until the mode changes.
  const PAUSABLE = ['ips', 'managed', 'exclusions', 'rules', 'advanced'];
  const pausable = inner => `<div class="notice warn sf-paused-note" hidden><strong>This policy is paused.</strong>
      These settings are kept but not used. Set the mode to Block or Detect to change them.</div>
    <fieldset class="sf-pausable">${inner}</fieldset>`;
  const modeLabel = m => (MODES.find(x => x[0] === m) || [m, m])[1];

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
  const list = () => send('GET', '/api/v1/waf-policies').then(d => d || []);
  const get = id => send('GET', `/api/v1/waf-policies/${enc(id)}`);
  const create = body => send('POST', '/api/v1/waf-policies', body);
  const update = (id, body) => send('PUT', `/api/v1/waf-policies/${enc(id)}`, body);
  const remove = id => send('DELETE', `/api/v1/waf-policies/${enc(id)}`);

  // --- Reading a policy ---------------------------------------------------------

  const ruleLines = p => (p.custom_directives || '').split('\n').filter(l => l.trim() && !l.trim().startsWith('#')).length;
  const methodsText = p => {
    const m = p.managed_rules?.allowed_methods || [];
    const extra = m.filter(x => !DEFAULT_METHODS.includes(x));
    const missing = DEFAULT_METHODS.filter(x => !m.includes(x));
    if (!extra.length && !missing.length) return 'GET, HEAD, POST, OPTIONS <span class="faint">(default)</span>';
    return m.map(esc).join(', ');
  };
  const ipText = p => ipListsUI.short(p);
  const crsText = p => p.managed_rules?.enabled ? '<span class="badge good">On</span>' : '<span class="badge">Off</span>';
  const usedText = p => (p.used_by || []).length
    ? [...new Set(p.used_by.map(u => u.lb_name))].map(esc).join(', ')
    : '<span class="faint">Not used by a route</span>';

  // options returns <option>s for a policy <select> (route form, security tab).
  function options(policies, selected) {
    return policies.map(p => `<option value="${esc(p.id)}" ${p.id === selected ? 'selected' : ''}>${esc(p.name)} · ${esc(modeLabel(p.mode))}</option>`).join('');
  }

  // --- Page: list ---------------------------------------------------------------

  async function renderList(seq) {
    seq = renderSeq;
    setNav('waf');
    setCrumbs([{ label: 'WAF policies' }]);
    const head = pageHead('WAF policies', 'Web application firewall settings that routes use. A route picks one policy; a route without one has no WAF. Changing a policy updates every load balancer that uses it.',
      hasScope() ? `<a class="btn btn-primary" href="#/waf-policies/new">${icon.plus}Create WAF policy</a>` : '');
    if (!hasScope()) return renderInto(seq, head + needScopeView());

    const policies = await list();
    if (!policies.length) {
      return renderInto(seq, head + `<div class="card">${empty(icon.shield, 'No WAF policies yet',
        'Create a policy, then pick it on a route to block SQL injection, cross-site scripting and other attacks before they reach your servers.',
        `<a class="btn btn-primary" href="#/waf-policies/new">${icon.plus}Create WAF policy</a>`)}</div>`);
    }
    const rows = policies.map(p => `<tr class="clickable" onclick="location.hash='#/waf-policies/${enc(p.id)}'">
        <td><div class="cell-main">${esc(p.name)}</div><div class="cell-sub">${p.description ? esc(p.description) : `<span class="mono">${esc(p.id)}</span>`}</div></td>
        <td>${wafBadge(p.mode)}</td>
        <td>${crsText(p)}</td>
        <td>${p.managed_rules?.enabled ? methodsText(p) : '<span class="faint">—</span>'}</td>
        <td>${ipText(p)}</td>
        <td class="num">${exclusionsUI.short(p)}</td>
        <td class="num">${customRulesUI.count(p)}${ruleLines(p) ? ' <span class="faint">+ SecLang</span>' : ''}</td>
        <td>${usedText(p)}</td>
      </tr>`).join('');
    renderInto(seq, head + `<div class="card card-flush"><div class="table-wrap"><table class="table">
      <thead><tr><th>Name</th><th>Mode</th><th>OWASP Core Rule Set</th><th>Allowed methods</th><th>IP lists</th><th class="num">Exclusions</th><th class="num">Custom rules</th><th>Used by</th></tr></thead>
      <tbody>${rows}</tbody></table></div></div>`);
  }

  // --- Page: one policy -----------------------------------------------------------

  async function renderDetail(id, seq) {
    seq = renderSeq;
    setNav('waf');
    if (!hasScope()) return renderInto(seq, needScopeView());
    const p = await get(id);
    setCrumbs([{ label: 'WAF policies', href: '#/waf-policies' }, { label: p.name }]);
    const users = (p.used_by || []).map(u => `<tr>
        <td><a href="#/lbs/${enc(u.lb_id)}">${esc(u.lb_name)}</a></td>
        <td><a href="#/lbs/${enc(u.lb_id)}/routes/${enc(u.route_id)}">${esc(u.route_name)}</a></td>
      </tr>`).join('');
    const crsOn = p.managed_rules?.enabled;

    if (!renderInto(seq, `
      ${pageHead(`<span class="title-row">${esc(p.name)} ${wafBadge(p.mode)}</span>`,
        `${p.description ? esc(p.description) + ' · ' : ''}<span class="mono">${esc(p.id)}</span> · updated ${ago(p.updated_at)}`,
        `<a class="btn" href="#/waf-policies/${enc(p.id)}/edit">${icon.edit}Edit</a>
         <button class="btn btn-danger" data-act="delete">${icon.trash}Delete</button>`)}
      ${p.mode === 'off' ? `<div class="notice warn"><strong>This policy is paused.</strong> Routes that use it run no WAF rules. Its settings are kept:
          <a href="#/waf-policies/${enc(p.id)}/edit?section=mode">set the mode to Block or Detect</a> to turn it back on.</div>` : ''}
      <div class="grid grid-2">
        <div class="card">
          <div class="card-head"><span class="card-title">Mode</span><a class="card-sub" href="#/waf-policies/${enc(p.id)}/edit?section=mode">Change</a></div>
          <dl class="dl">
            <dt>Flagged requests</dt><dd>${wafBadge(p.mode)}</dd>
            <dt>What happens</dt><dd>${esc((MODES.find(x => x[0] === p.mode) || [])[2] || '')}</dd>
          </dl>
        </div>
        <div class="card">
          <div class="card-head"><span class="card-title">IP lists</span><a class="card-sub" href="#/waf-policies/${enc(p.id)}/edit?section=ips">Change</a></div>
          ${ipListsUI.details(ipListsUI.of(p), p.mode === 'off')}
        </div>
      </div>
      <div class="card" style="margin-bottom:16px">
        <div class="card-head"><span class="card-title">Custom rules</span><a class="card-sub" href="#/waf-policies/${enc(p.id)}/edit?section=rules">Change</a></div>
        ${customRulesUI.details(customRulesUI.of(p), p.mode === 'off')}
      </div>
      <div class="card" style="margin-bottom:16px">
        <div class="card-head"><span class="card-title">Managed rules</span><a class="card-sub" href="#/waf-policies/${enc(p.id)}/edit?section=managed">Change</a></div>
        <dl class="dl">
          <dt>OWASP Core Rule Set</dt><dd>${crsText(p)}</dd>
          ${crsOn ? `<dt>Protection</dt><dd>${protectionText(p.managed_rules)}</dd>
          <dt>Allowed methods</dt><dd>${methodsText(p)}</dd>
          <dt>Other methods</dt><dd>Blocked (403)${p.mode === 'detect' ? ' <span class="faint">once the mode is Block</span>' : ''}</dd>` : ''}
        </dl>
      </div>
      <div class="card" style="margin-bottom:16px">
        <div class="card-head"><span class="card-title">Exclusions</span><a class="card-sub" href="#/waf-policies/${enc(p.id)}/edit?section=exclusions">Change</a></div>
        ${exclusionsUI.details(exclusionsUI.of(p), crsOn, p.mode === 'off')}
      </div>
      <div class="card" style="margin-bottom:16px">
        <div class="card-head"><span class="card-title">Advanced: SecLang rules</span><span class="card-sub">SecLang, run last</span></div>
        ${(p.custom_directives || '').trim() ? `<pre class="code" style="max-height:280px">${esc(p.custom_directives)}</pre>` : '<p class="faint">None.</p>'}
      </div>
      <div class="card card-flush">
        <div class="card-head"><span class="card-title">Used by</span><span class="card-sub">changing this policy republishes these load balancers</span></div>
        ${users ? `<div class="table-wrap"><table class="table"><thead><tr><th>Load balancer</th><th>Route</th></tr></thead><tbody>${users}</tbody></table></div>`
          : '<p class="faint" style="padding:16px">No route uses this policy yet. Pick it in a route\'s WAF setting.</p>'}
      </div>`)) return;

    document.querySelector('#view [data-act=delete]').addEventListener('click', async () => {
      if ((p.used_by || []).length) {
        toast('bad', `"${p.name}" is used by ${plural(p.used_by.length, 'route')}. Pick another policy for them first.`);
        return;
      }
      if (!confirm(`Delete WAF policy "${p.name}"?`)) return;
      try {
        await remove(p.id);
        toast('good', `WAF policy "${p.name}" deleted`);
        location.hash = '#/waf-policies';
      } catch (e) { toast('bad', 'Delete failed: ' + e.message); }
    });
  }

  // --- Page: create / edit ---------------------------------------------------------

  // The form's sections. Rule templates (a later step) fill in Custom rules.
  // A new policy is created in block or detect mode: off only pauses a policy that exists.
  function sections(editing) {
    return [
      {
        key: 'basics', title: 'Name',
        sub: 'How you find this policy when you pick it on a route.',
        html: s => `
          <label class="field"><span class="field-label">Name</span>
            <input class="input" name="name" required maxlength="128" value="${esc(s.name)}" placeholder="api-strict" autocomplete="off" /></label>
          <label class="field"><span class="field-label">Description <span class="faint">(optional)</span></span>
            <input class="input" name="description" maxlength="512" value="${esc(s.description)}" placeholder="For the public REST APIs" autocomplete="off" /></label>`,
        read: (el, s) => {
          const name = el.querySelector('[name=name]');
          s.name = name.value.trim();
          s.description = el.querySelector('[name=description]').value.trim();
          if (!s.name) throw sectionForm.invalid('Give the policy a name.', name);
        },
        summary: s => `<dl class="dl"><dt>Name</dt><dd>${esc(s.name)}</dd>${s.description ? `<dt>Description</dt><dd>${esc(s.description)}</dd>` : ''}</dl>`,
      },
      {
        key: 'mode', title: 'Mode',
        sub: 'What the WAF does with a request its rules flag, on every route that uses this policy.',
        html: s => `<div class="option-cards" role="radiogroup" aria-label="Mode">
            ${MODES.filter(([v]) => editing || v !== 'off').map(([v, l, d]) => `<label class="option-card"><input type="radio" name="mode" value="${v}" ${s.mode === v ? 'checked' : ''} />
              <span class="option-card-body"><span class="option-card-title">${esc(l)}</span><span class="option-card-text">${esc(d)}</span></span></label>`).join('')}
          </div>`,
        read: (el, s) => { s.mode = el.querySelector('[name=mode]:checked')?.value || 'block'; },
        summary: s => `<dl class="dl"><dt>Mode</dt><dd>${wafBadge(s.mode)}</dd></dl>`,
      },
      {
        key: 'ips', title: 'IP lists',
        sub: 'Who reaches the routes that use this policy. Checked before every other rule.',
        html: s => pausable(ipListsUI.html(s.ip_lists)),
        init: el => ipListsUI.init(el),
        read: (el, s) => { s.ip_lists = ipListsUI.read(el); },
        summary: s => ipListsUI.details(s.ip_lists),
      },
      {
        key: 'rules', title: 'Custom rules',
        sub: 'Your own rules, built from conditions: block, allow or log the requests that match. They run top to bottom, after the IP lists and before the managed rules. Leave empty if you do not need them.',
        html: s => pausable(customRulesUI.html(s.custom_rules)),
        init: el => customRulesUI.init(el),
        read: (el, s) => { s.custom_rules = customRulesUI.read(el); },
        summary: s => customRulesUI.details(s.custom_rules),
      },
      {
        key: 'managed', title: 'Managed rules',
        sub: 'The OWASP Core Rule Set catches SQL injection, cross-site scripting, path traversal, scanners and more, with no rules to write.',
        html: s => pausable(`
          <div class="sf-groups">
          <div class="sf-group">
            <div class="sf-group-head"><label class="checkbox sf-group-title"><input type="checkbox" name="crs" ${s.managed_rules.enabled ? 'checked' : ''} /> Use the OWASP Core Rule Set</label><span class="badge good">Recommended</span></div>
            <p class="field-hint">Ready-made rules for common attacks, kept up to date with the load balancer. Turn it off only if your own custom rules are all you need.</p>
          </div>
          <fieldset class="sf-pausable waf-crs-settings">
          <div class="sf-group">
            <div class="sf-group-head"><span class="sf-group-title" id="waf-protection-title">Protection level</span></div>
            <p class="field-hint">How strict the Core Rule Set is. Higher levels catch more attacks but may also block some normal requests.</p>
            <div class="option-cards cols-2" role="radiogroup" aria-labelledby="waf-protection-title">
              ${PROTECTIONS.map(([v, l, d]) => `<label class="option-card"><input type="radio" name="protection" value="${v}" ${(s.managed_rules.protection || 'standard') === v ? 'checked' : ''} />
                <span class="option-card-body"><span class="option-card-title">${esc(l)}${v === 'standard' ? ' <span class="faint">(default)</span>' : ''}</span><span class="option-card-text">${esc(d)}</span></span></label>`).join('')}
            </div>
            <label class="checkbox"><input type="checkbox" name="protection_preview" ${s.managed_rules.protection_preview ? 'checked' : ''} /> Preview the next level in logs</label>
            <p class="field-hint" data-k="preview-hint"></p>
          </div>
          <div class="sf-group">
            <div class="sf-group-head"><span class="sf-group-title">Allowed HTTP methods</span></div>
            <p class="field-hint">Any other method is blocked (403). GET, HEAD, POST and OPTIONS are the default; tick PUT, PATCH and DELETE for a REST API. TRACE and CONNECT are never allowed.</p>
            <div class="choice-group">${METHODS.map(m => `<label class="choice"><input type="checkbox" name="method" value="${m}" ${s.managed_rules.allowed_methods.includes(m) ? 'checked' : ''} /><span>${m}</span></label>`).join('')}</div>
          </div>
          </fieldset>
          </div>`),
        init: el => {
          const crs = el.querySelector('[name=crs]');
          const settings = el.querySelector('.waf-crs-settings');
          const sync = () => {
            settings.disabled = !crs.checked; // a paused policy's outer fieldset already disables it
            const level = el.querySelector('[name=protection]:checked')?.value;
            const next = nextProtection(level);
            el.querySelector('[data-k=preview-hint]').textContent = next
              ? `Also runs the ${next} rules but only logs what they would block, so you can see what moving up would change. Uses a little more CPU.`
              : 'Also runs the next CRS level, logging what it would block without blocking it. Very strict is the highest level offered.';
          };
          el.addEventListener('change', sync);
          sync();
        },
        read: (el, s) => {
          const methods = [...el.querySelectorAll('[name=method]:checked')].map(c => c.value);
          const enabled = el.querySelector('[name=crs]').checked;
          if (enabled && !methods.length) throw sectionForm.invalid('Allow at least one HTTP method.', el.querySelector('[name=method]'));
          s.managed_rules = { enabled, allowed_methods: methods.length ? methods : DEFAULT_METHODS,
            protection: el.querySelector('[name=protection]:checked')?.value || 'standard',
            protection_preview: el.querySelector('[name=protection_preview]').checked };
        },
        summary: s => `<dl class="dl"><dt>OWASP Core Rule Set</dt><dd>${s.managed_rules.enabled ? 'On' : 'Off'}</dd>
          ${s.managed_rules.enabled ? `<dt>Protection</dt><dd>${protectionText(s.managed_rules)}</dd><dt>Allowed methods</dt><dd>${s.managed_rules.allowed_methods.map(esc).join(', ')}</dd>` : ''}</dl>`,
      },
      {
        key: 'exclusions', title: 'Exclusions',
        sub: 'Fix false positives: turn off one rule, one field or the whole WAF where it blocks normal requests, and keep everything else checked. Leave empty if nothing is blocked by mistake.',
        html: s => pausable(exclusionsUI.html(s.exclusions)),
        init: el => exclusionsUI.init(el),
        read: (el, s) => { s.exclusions = exclusionsUI.read(el); },
        summary: s => exclusionsUI.details(s.exclusions, s.managed_rules.enabled),
      },
      {
        key: 'advanced', title: 'Advanced',
        sub: 'Rules in SecLang, the ModSecurity rule language, for what Custom rules cannot express (regex, scores). They run after the managed rules. Leave empty if you do not need them.',
        html: s => pausable(`
          <label class="field"><span class="field-label">SecLang rules <span class="faint">(optional)</span></span>
            <textarea class="textarea" name="directives" rows="8" spellcheck="false" placeholder='SecRule ARGS:test "@streq evil" "id:1001,phase:2,deny,status:403"'>${esc(s.custom_directives)}</textarea>
            <span class="field-hint">Give each rule its own id. Saving loads the rules in the same WAF the load balancer runs and refuses them if they do not load. Include, file and log directives, and SecRuleEngine (use the Mode step), are not allowed.</span></label>`),
        read: (el, s) => { s.custom_directives = el.querySelector('[name=directives]').value.trim(); },
        summary: s => s.custom_directives ? `<pre class="code" style="max-height:160px">${esc(s.custom_directives)}</pre>` : '<p class="faint">No custom rules.</p>',
      },
    ];
  }

  async function renderForm(id, seq) {
    seq = renderSeq;
    setNav('waf');
    if (!hasScope()) return renderInto(seq, needScopeView());
    const existing = id ? await get(id) : null;
    const editing = Boolean(existing);
    setCrumbs([{ label: 'WAF policies', href: '#/waf-policies' },
      ...(editing ? [{ label: existing.name, href: `#/waf-policies/${enc(id)}` }, { label: 'Edit' }] : [{ label: 'New WAF policy' }])]);
    const state = existing
      ? { name: existing.name, description: existing.description || '', mode: existing.mode, custom_directives: existing.custom_directives || '',
          managed_rules: { enabled: existing.managed_rules?.enabled, allowed_methods: [...(existing.managed_rules?.allowed_methods || DEFAULT_METHODS)],
            protection: existing.managed_rules?.protection || 'standard', protection_preview: !!existing.managed_rules?.protection_preview },
          ip_lists: ipListsUI.of(existing), exclusions: exclusionsUI.of(existing), custom_rules: customRulesUI.of(existing) }
      : { name: '', description: '', mode: 'block', custom_directives: '', managed_rules: { enabled: true, allowed_methods: [...DEFAULT_METHODS], protection: 'standard', protection_preview: false },
          ip_lists: ipListsUI.empty(), exclusions: [], custom_rules: [] };
    const back = editing ? `#/waf-policies/${enc(id)}` : '#/waf-policies';

    if (!renderInto(seq, `${pageHead(editing ? `Edit ${esc(existing.name)}` : 'Create WAF policy',
      editing ? ((existing.used_by || []).length
        ? `Saving publishes a new config to the ${plural(new Set(existing.used_by.map(u => u.lb_id)).size, 'load balancer')} that use this policy, or to none if any would reject it.`
        : 'No route uses this policy yet, so saving publishes nothing.')
        : 'Set it up step by step. Pick it on a route afterwards.')}
      <div id="waf-form"></div>`)) return;

    const sf = sectionForm.mount(document.getElementById('waf-form'), {
      mode: editing ? 'edit' : 'create',
      sections: sections(editing),
      state,
      submitLabel: editing ? 'Save and publish' : 'Create WAF policy',
      cancelHref: back,
      errorSection: msg => /ip_lists/.test(msg) ? 'ips'
        : /^exclusion/i.test(msg) ? 'exclusions'
        : /^(custom_rules|rule \d)/i.test(msg) ? 'rules'
        : /custom_directives|rules do not load|^line \d/i.test(msg) ? 'advanced'
        : /allowed_methods|protection/.test(msg) ? 'managed'
          : /mode/.test(msg) ? 'mode'
            : /name|description/.test(msg) ? 'basics' : '',
      onSubmit: async s => {
        const body = { name: s.name, description: s.description, mode: s.mode, managed_rules: s.managed_rules, ip_lists: s.ip_lists, exclusions: s.exclusions, custom_rules: s.custom_rules, custom_directives: s.custom_directives };
        let saved;
        try {
          saved = editing ? await update(id, body) : await create(body);
        } catch (err) {
          // "custom_directives line 1: Include is not allowed: ..." reads better as "Line 1: ...".
          // "ip_lists.trusted: ..." reads better as "Trusted IPs: ...".
          throw new Error(customRulesUI.apiMessage(exclusionsUI.apiMessage(ipListsUI.apiMessage(err.message.replace(/^custom_directives:?\s*(\w)/, (_, c) => c.toUpperCase())))));
        }
        toast('good', editing ? `WAF policy "${saved.name}" saved${(saved.used_by || []).length ? ' and published to the load balancers using it' : ''}` : `WAF policy "${saved.name}" created`);
        location.hash = `#/waf-policies/${enc(saved.id)}`;
      },
    });
    // "Change" links on the detail page open one section: #/waf-policies/{id}/edit?section=mode
    const want = new URLSearchParams(location.hash.split('?')[1] || '').get('section');
    const keys = sections(editing).map(x => x.key);
    const at = keys.indexOf(want);
    if (editing && at > 0) sf.go(at);

    // A paused policy keeps its settings, read-only, with a "paused" tag in the side list.
    const syncPaused = () => {
      const paused = sf.form.querySelector('[name=mode]:checked')?.value === 'off';
      PAUSABLE.forEach(k => {
        const i = keys.indexOf(k);
        const panel = sf.form.querySelector(`.sf-panel[data-i="${i}"]`);
        panel.querySelector('.sf-paused-note').hidden = !paused;
        panel.querySelector('.sf-pausable').disabled = paused;
        sf.form.querySelector(`.sf-step[data-go="${i}"]`).classList.toggle('paused', paused);
      });
    };
    sf.form.addEventListener('change', e => { if (e.target.name === 'mode') syncPaused(); });
    syncPaused();
  }

  return { list, options, modeLabel, ipText, renderList, renderDetail, renderForm };
})();
