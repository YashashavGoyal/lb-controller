// The custom rules of a WAF policy in the console: rules built from conditions instead of
// SecLang. A card per rule (name, conditions joined by AND, values joined by OR, action), run
// top to bottom, with a sentence saying what each does. Looks like the route form's rule
// editor (.rule-edit, .cond). Used by ui/wafpolicies.js; the server checks everything again.
const customRulesUI = (() => {
  const MAX_RULES = 100, MAX_CONDS = 10, MAX_VALUES = 50;
  const FIELDS = [
    ['path', 'Path', '/admin'],
    ['host', 'Host', 'admin.example.com'],
    ['method', 'Method', ''],
    ['query_string', 'Query string', 'debug=true'],
    ['user_agent', 'User-Agent', 'curl'],
    ['header', 'Header', 'value', 'X-Api-Key'],
    ['cookie', 'Cookie', 'value', 'session'],
    ['arg', 'Argument', 'value', 'role'],
    ['client_ip', 'Client IP', '203.0.113.7 or 10.0.0.0/8'],
  ];
  const TEXT_OPS = ['equals', 'not_equals', 'contains', 'not_contains', 'starts_with', 'not_starts_with', 'ends_with', 'not_ends_with'];
  const OPS = {
    path: TEXT_OPS, host: TEXT_OPS, query_string: TEXT_OPS, user_agent: TEXT_OPS,
    header: [...TEXT_OPS, 'exists', 'not_exists'], cookie: [...TEXT_OPS, 'exists', 'not_exists'], arg: [...TEXT_OPS, 'exists', 'not_exists'],
    method: ['equals', 'not_equals'], client_ip: ['in', 'not_in'],
  };
  const OP_LABELS = {
    equals: 'equals', not_equals: 'does not equal', contains: 'contains', not_contains: 'does not contain',
    starts_with: 'starts with', not_starts_with: 'does not start with', ends_with: 'ends with', not_ends_with: 'does not end with',
    exists: 'exists', not_exists: 'does not exist', in: 'is in', not_in: 'is not in',
  };
  const opLabel = (field, op) => field === 'method' ? (op === 'equals' ? 'is' : 'is not') : OP_LABELS[op] || op;
  const METHODS = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'CONNECT', 'TRACE'];
  const ACTIONS = [
    ['block', 'Block', 'Refuse the request and log it.'],
    ['allow', 'Allow', 'Let it through and log it. No later WAF rule runs, the Core Rule Set included. IP lists still apply.'],
    ['log', 'Log only', 'Log it and carry on: later rules still check it.'],
  ];
  const STATUSES = [[403, '403 Forbidden'], [401, '401 Unauthorized'], [404, '404 Not Found'], [429, '429 Too Many Requests']];
  const field = f => FIELDS.find(x => x[0] === f) || [f, f, ''];

  // TEMPLATES are ready-made rules for common needs. Picking one adds a normal rule card,
  // pre-filled; the empty values are the blanks the user fills in. Nothing is stored about the
  // template: the result is an ordinary custom rule.
  const C = (f, operator, values = [''], name = '') => ({ field: f, name, operator, values });
  // The first FEATURED templates show at once; the rest behind "Show all".
  const FEATURED = 4;
  const TEMPLATES = [
    { key: 'block-path', title: 'Block a path', text: 'Refuse every request to a path, like /wp-admin on a site that is not WordPress.',
      rule: { name: 'block path', action: 'block', status: 403, conditions: [C('path', 'starts_with')] } },
    { key: 'restrict-path', title: 'Allow a path only from some IPs', text: 'Only the IPs you list reach the path, like /admin from the office. Everyone else is refused.',
      rule: { name: 'path from allowed IPs', action: 'block', status: 403, conditions: [C('path', 'starts_with', ['/admin']), C('client_ip', 'not_in')] } },
    { key: 'attack-tools', title: 'Block attack tools', text: 'Refuse scanners by their User-Agent: sqlmap, nikto, nmap, nuclei, wpscan and more. Works without the Core Rule Set.',
      rule: { name: 'attack tools', action: 'block', status: 403, conditions: [C('user_agent', 'contains',
        ['sqlmap', 'nikto', 'nmap', 'masscan', 'zgrab', 'nuclei', 'wpscan', 'dirbuster', 'gobuster', 'ffuf', 'acunetix', 'nessus', 'havij', 'w3af', 'netsparker', 'jaeles'])] } },
    { key: 'sensitive-files', title: 'Block sensitive files', text: 'Refuse paths to files that should never be public: .git, .env, backups and dumps.',
      rule: { name: 'sensitive files', action: 'block', status: 404, conditions: [C('path', 'contains',
        ['/.git', '/.env', '/.svn', '/.hg', '/.htaccess', '/.htpasswd', '/.ds_store', '.sql', '.bak', '/backup', '/wp-config.php'])] } },
    { key: 'api-key', title: 'Require an API key header', text: "Refuse requests to a path that come without the header (401). The header's value is checked by your app.",
      rule: { name: 'api key required', action: 'block', status: 401, conditions: [C('path', 'starts_with', ['/api']), C('header', 'not_exists', [], 'X-Api-Key')] } },
    { key: 'hide-path', title: 'Hide a path (404)', text: 'Answer 404 so the path looks like it does not exist, like /internal or /actuator.',
      rule: { name: 'hide path', action: 'block', status: 404, conditions: [C('path', 'starts_with')] } },
    { key: 'methods', title: 'Allow only some methods on a path', text: 'Refuse other methods on the path, like only GET and POST on /api.',
      rule: { name: 'api methods', action: 'block', status: 403, conditions: [C('path', 'starts_with', ['/api']), C('method', 'not_equals', ['GET', 'POST'])] } },
    { key: 'no-ua', title: 'Block requests without a User-Agent', text: 'Browsers always send one; many bots do not.',
      rule: { name: 'no user agent', action: 'block', status: 403, conditions: [C('header', 'not_exists', [], 'User-Agent')] } },
    { key: 'scripts', title: 'Block scripts and HTTP tools', text: 'Refuse curl, wget, python-requests and similar clients. Check first that none of your own API clients use them.',
      rule: { name: 'scripts and tools', action: 'block', status: 403, conditions: [C('user_agent', 'contains',
        ['curl/', 'wget/', 'python-requests', 'python-urllib', 'go-http-client', 'libwww-perl', 'scrapy', 'httpclient', 'okhttp', 'aiohttp'])] } },
    { key: 'webhook', title: 'Let a webhook through', text: "Requests from the sender's IPs to the webhook path skip the WAF, so its payloads are not mistaken for attacks.",
      rule: { name: 'webhook', action: 'allow', conditions: [C('path', 'starts_with', ['/hooks/']), C('client_ip', 'in')] } },
    { key: 'watch-path', title: 'Watch a path (log only)', text: 'Log every request to a path without blocking anything, to see who uses it.',
      rule: { name: 'watch path', action: 'log', conditions: [C('path', 'starts_with')] } },
  ];
  const named = f => f === 'header' || f === 'cookie' || f === 'arg';
  const noValues = op => op === 'exists' || op === 'not_exists';

  function esc(v) {
    return String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }

  const of = p => (p.custom_rules || []).map(r => ({
    name: r.name, enabled: r.enabled !== false, action: r.action, status: r.status || 403, note: r.note || '',
    conditions: (r.conditions || []).map(c => ({ field: c.field, name: c.name || '', operator: c.operator, values: [...(c.values || [])] })),
  }));
  const isEnabled = r => r.enabled !== false;

  // --- Checks (the server's) ----------------------------------------------------------------

  function valueProblem(f, v) {
    if (f === 'client_ip') return ipListsUI.problem(v);
    if (f === 'method') return METHODS.includes(v) ? '' : `Unknown method ${v}.`;
    if (v.length > 256) return 'A value is at most 256 characters.';
    if (/[\u0000-\u001f\u007f]/.test(v)) return 'A value cannot have a line break.';
    if (/["\\]/.test(v)) return 'Quotes (") and backslashes are not allowed in a value.';
    if (v.includes('%{')) return '%{ is not allowed in a value.';
    return '';
  }

  // condProblem returns what is wrong with a condition, or ''.
  function condProblem(c) {
    if (named(c.field) && !/^[A-Za-z0-9_.\-[\]]{1,128}$/.test(c.name)) return `Give the ${field(c.field)[1].toLowerCase()}'s name (letters, digits and _ . - [ ]).`;
    if (noValues(c.operator)) return '';
    if (!c.values.length) return 'Give at least one value.';
    if (c.values.length > MAX_VALUES) return `At most ${MAX_VALUES} values.`;
    for (const v of c.values) { const p = valueProblem(c.field, v); if (p) return `${v}: ${p}`; }
    return '';
  }

  function nameProblem(n) {
    if (!n) return 'Give the rule a name (it shows in the WAF log).';
    if (!/^[A-Za-z0-9][A-Za-z0-9 _.:/-]{0,63}$/.test(n)) return 'The name uses 1 to 64 letters, digits, spaces and _ . : / - (starting with a letter or digit).';
    return '';
  }

  // --- Sentences ----------------------------------------------------------------------------

  function condSentence(c) {
    const what = named(c.field) ? `${field(c.field)[1].toLowerCase()} <span class="mono">${esc(c.name)}</span>`
      : c.field === 'client_ip' ? 'client IP' : c.field === 'user_agent' ? 'User-Agent' : field(c.field)[1].toLowerCase();
    if (noValues(c.operator)) return `${what} ${opLabel(c.field, c.operator)}`;
    const vals = c.values.map(v => `<span class="mono">${esc(v)}</span>`);
    const neg = c.operator.startsWith('not_');
    const list = vals.length > 1 ? (neg ? `any of ${vals.join(', ')}` : vals.join(' or ')) : vals[0] || '…';
    return `${what} ${opLabel(c.field, c.operator)} ${list}`;
  }

  function actionText(r) {
    if (r.action === 'block') return `<strong>Block</strong> (${esc(r.status || 403)})`;
    if (r.action === 'allow') return '<strong>Allow</strong>, skipping the rest of the WAF';
    return '<strong>Log</strong> and carry on';
  }

  const sentence = r => `If ${r.conditions.map(condSentence).join(' <strong>and</strong> ') || '…'} → ${actionText(r)}`;

  // --- Reading a policy ---------------------------------------------------------------------

  // details is the detail page's and review step's list of rules.
  function details(list, paused = false) {
    if (!list.length) return '<p class="faint">None.</p>';
    return `${paused ? '<p class="warn-text">The policy is paused: no rule runs for now.</p>' : ''}
      <ol class="cr-list">${list.map(r => `<li class="${isEnabled(r) ? '' : 'faint'}">
        <div><strong>${esc(r.name)}</strong>${isEnabled(r) ? '' : ' <span class="badge">Disabled</span>'}${r.note ? ` <span class="faint">· ${esc(r.note)}</span>` : ''}</div>
        <div class="cr-sentence">${sentence(r)}</div></li>`).join('')}</ol>`;
  }

  const count = p => (p.custom_rules || []).length;

  // --- The editor ---------------------------------------------------------------------------

  function valueInput(f, v) {
    const input = f === 'method'
      ? `<select class="select" data-k="value">${METHODS.map(m => `<option ${m === v ? 'selected' : ''}>${m}</option>`).join('')}</select>`
      : `<input class="input mono" data-k="value" value="${esc(v)}" placeholder="${esc(field(f)[2])}" autocomplete="off" spellcheck="false" />`;
    return `<div class="cond-value"><span class="cond-or">or</span>${input}
      <button class="btn btn-ghost btn-sm" type="button" data-act="cr-remove-value" title="Remove this value" aria-label="Remove this value">✕</button></div>`;
  }

  function condRow(c = { field: 'path', name: '', operator: 'starts_with', values: [''] }) {
    const values = c.values.length ? c.values : [c.field === 'method' ? 'GET' : ''];
    return `<div class="cond cr-cond" data-field="${esc(c.field)}">
      <div class="cond-head">
        <select class="select cr-field" data-k="field" aria-label="Field">${FIELDS.map(([v, l]) => `<option value="${v}" ${c.field === v ? 'selected' : ''}>${l}</option>`).join('')}</select>
        ${named(c.field) ? `<input class="input mono cond-name" data-k="name" value="${esc(c.name)}" placeholder="${esc(field(c.field)[3])}" aria-label="Name" autocomplete="off" spellcheck="false" />` : ''}
        <select class="select cr-op" data-k="operator" aria-label="Operator">${OPS[c.field].map(o => `<option value="${o}" ${c.operator === o ? 'selected' : ''}>${opLabel(c.field, o)}</option>`).join('')}</select>
        <button class="btn btn-ghost btn-sm cond-remove" type="button" data-act="cr-remove-cond">Remove</button>
      </div>
      <div class="cr-values" ${noValues(c.operator) ? 'hidden' : ''}>
        <div class="cond-values">${values.map(v => valueInput(c.field, v)).join('')}</div>
        <button class="btn btn-ghost btn-sm cond-add-value" type="button" data-act="cr-add-value">${icon.plus}Add OR value</button>
      </div>
    </div>`;
  }

  function ruleCard(r = { name: '', enabled: true, action: 'block', status: 403, note: '', conditions: [undefined] }) {
    const conds = r.conditions.length ? r.conditions : [undefined];
    return `<div class="rule-edit cr-rule">
      <div class="cr-head">
        <span class="cr-num"></span>
        <label class="field cr-name"><span class="field-label">Name</span>
          <input class="input" data-k="rname" value="${esc(r.name)}" maxlength="64" placeholder="admin only from the office" autocomplete="off" /></label>
        <label class="checkbox cr-enabled"><input type="checkbox" data-k="enabled" ${r.enabled !== false ? 'checked' : ''} /> Enabled</label>
        <div class="cr-move">
          <button class="btn btn-ghost btn-sm" type="button" data-act="cr-up" title="Move up" aria-label="Move up">↑</button>
          <button class="btn btn-ghost btn-sm" type="button" data-act="cr-down" title="Move down" aria-label="Move down">↓</button>
          <button class="btn btn-ghost btn-sm" type="button" data-act="cr-remove-rule">${icon.trash}Remove</button>
        </div>
      </div>
      <div class="cond-section">
        <div class="cond-section-head"><span class="field-label">If</span><span class="field-hint">A request must meet every condition (AND); within one, any value will do (OR).</span></div>
        <div class="cond-list">${conds.map(c => condRow(c)).join('')}</div>
        <button class="btn btn-sm cr-add-cond" type="button" data-act="cr-add-cond">${icon.plus}Add condition</button>
      </div>
      <div class="field-row">
        <label class="field"><span class="field-label">Then</span>
          <select class="select" data-k="action">${ACTIONS.map(([v, l]) => `<option value="${v}" ${r.action === v ? 'selected' : ''}>${l}</option>`).join('')}</select></label>
        <label class="field action-narrow" data-show="status"><span class="field-label">Status</span>
          <select class="select" data-k="status">${STATUSES.map(([v, l]) => `<option value="${v}" ${+r.status === v ? 'selected' : ''}>${l}</option>`).join('')}</select></label>
      </div>
      <p class="field-hint" data-k="action-hint"></p>
      <label class="field"><span class="field-label">Note <span class="faint">(optional)</span></span>
        <input class="input" data-k="note" value="${esc(r.note)}" maxlength="128" placeholder="Why this rule exists" autocomplete="off" /></label>
      <p class="cr-sentence" aria-live="polite"></p>
    </div>`;
  }

  // html is the editor for rules list (inside a section of ui/sectionform.js).
  function html(list) {
    return `<div class="custom-rules">
      <div class="cr-rules">${list.map(ruleCard).join('')}</div>
      <div class="cr-gallery" ${list.length ? 'hidden' : ''}>
        <div class="cr-gallery-head"><span class="field-label">Start from a template</span>
          <span class="cr-gallery-tools">
            <button class="btn btn-ghost btn-sm" type="button" data-act="cr-more-templates" aria-expanded="false">Show all ${TEMPLATES.length}</button>
            <button class="btn btn-ghost btn-sm" type="button" data-act="cr-close-gallery" hidden>Close</button></span></div>
        <div class="cr-templates">${TEMPLATES.map((t, i) => `<button class="cr-template" type="button" data-act="cr-template" data-key="${t.key}" ${i >= FEATURED ? 'data-more hidden' : ''}>
          <span class="cr-template-title">${esc(t.title)}</span><span class="cr-template-text" title="${esc(t.text)}">${esc(t.text)}</span></button>`).join('')}</div>
      </div>
      <div class="ip-actions">
        <button class="btn btn-sm" type="button" data-act="cr-add-rule">${icon.plus}<span data-k="add-label">Add rule</span></button>
        <button class="btn btn-ghost btn-sm" type="button" data-act="cr-open-gallery">From a template</button>
        <span class="field-hint" data-k="count"></span></div>
      <details class="field-hint hint-more"><summary>How custom rules run <span class="hint-more-toggle">More</span></summary>
        <ul>
          <li>Top to bottom, after the IP lists and exclusions and before the Core Rule Set. Use ↑ ↓ to reorder.</li>
          <li>Block and Allow end the WAF's work for the request; Log only carries on to the next rule.</li>
          <li>Text is compared without regard to case. Values are plain text: no wildcards or regex.</li>
          <li>A missing header, cookie or argument "does not equal" any value, and "does not exist".</li>
          <li>In Detect mode a Block rule only logs.</li>
          <li>A template only fills in a new rule: change it as you like before saving.</li>
          <li>To only send a path somewhere else, or answer it with a fixed page, use a route rule instead.</li>
        </ul></details>
    </div>`;
  }

  // readCond reads a condition's row as it is now.
  function readCond(el) {
    const f = el.querySelector('[data-k=field]').value;
    return {
      field: f, name: el.querySelector('[data-k=name]')?.value.trim() || '', operator: el.querySelector('[data-k=operator]').value,
      values: noValues(el.querySelector('[data-k=operator]').value) ? []
        : [...el.querySelectorAll('[data-k=value]')].map(i => i.value.trim()).filter(Boolean),
    };
  }

  function readCard(el) {
    const action = el.querySelector('[data-k=action]').value;
    return {
      name: el.querySelector('[data-k=rname]').value.trim().replace(/\s+/g, ' '), enabled: el.querySelector('[data-k=enabled]').checked,
      action, status: action === 'block' ? +el.querySelector('[data-k=status]').value : undefined,
      note: el.querySelector('[data-k=note]').value.trim(), conditions: [...el.querySelectorAll('.cr-cond')].map(readCond),
    };
  }

  // init wires the editor in panel.
  function init(panel) {
    const rulesEl = panel.querySelector('.cr-rules');
    const gallery = panel.querySelector('.cr-gallery');
    let galleryOpen = false; // opened with "From a template" while rules exist

    function refresh() {
      const cards = [...rulesEl.querySelectorAll('.cr-rule')];
      cards.forEach((el, i) => {
        const r = readCard(el);
        el.querySelector('.cr-num').textContent = `${i + 1}`;
        el.querySelector('[data-show=status]').hidden = r.action !== 'block';
        el.querySelector('[data-k=action-hint]').textContent = (ACTIONS.find(a => a[0] === r.action) || [])[2] || '';
        el.querySelector('[data-act=cr-up]').disabled = i === 0;
        el.querySelector('[data-act=cr-down]').disabled = i === cards.length - 1;
        el.querySelector('[data-act=cr-add-cond]').disabled = r.conditions.length >= MAX_CONDS;
        el.classList.toggle('cr-disabled', !r.enabled);
        // Problems show once the rule has been started on, not on a fresh card.
        const touched = r.name || r.conditions.some(c => c.values.length || c.name);
        const bad = touched ? nameProblem(r.name) || r.conditions.map(condProblem).find(Boolean) || '' : '';
        const out = el.querySelector('.cr-sentence');
        out.classList.toggle('warn-text', Boolean(bad));
        out.innerHTML = !touched ? '<span class="faint">Name the rule and fill in a condition.</span>'
          : bad ? esc(bad) : `${sentence(r)}${r.enabled ? '' : ' <span class="faint">(disabled)</span>'}`;
      });
      panel.querySelector('[data-k=count]').textContent = cards.length ? `${cards.length} of ${MAX_RULES}` : '';
      panel.querySelector('[data-act=cr-add-rule]').disabled = cards.length >= MAX_RULES;
      // Templates first while there is no rule; after that, one click away.
      gallery.hidden = cards.length > 0 && !galleryOpen;
      gallery.querySelector('[data-act=cr-close-gallery]').hidden = !cards.length;
      panel.querySelector('[data-act=cr-open-gallery]').hidden = !gallery.hidden;
      panel.querySelector('[data-k=add-label]').textContent = cards.length ? 'Add rule' : 'Start from a blank rule';
      gallery.querySelectorAll('[data-act=cr-template]').forEach(b => { b.disabled = cards.length >= MAX_RULES; });
    }

    // Changing a condition's field or operator redraws its row, keeping what still fits.
    panel.addEventListener('change', e => {
      const condEl = e.target.closest('.cr-cond');
      if (condEl && (e.target.matches('[data-k=field]') || e.target.matches('[data-k=operator]'))) {
        const c = readCond(condEl);
        if (!OPS[c.field].includes(c.operator)) c.operator = OPS[c.field][0];
        if (e.target.matches('[data-k=field]')) c.values = c.field === 'method' ? ['GET'] : [''];
        if (!c.values.length) c.values = [c.field === 'method' ? 'GET' : ''];
        condEl.outerHTML = condRow(c);
      }
      refresh();
    });
    panel.addEventListener('input', refresh);

    panel.addEventListener('click', e => {
      const act = e.target.closest('[data-act]')?.dataset.act;
      if (!act || !act.startsWith('cr-')) return;
      const card = e.target.closest('.cr-rule');
      const condEl = e.target.closest('.cr-cond');
      if (act === 'cr-add-rule') {
        rulesEl.insertAdjacentHTML('beforeend', ruleCard());
        rulesEl.lastElementChild.querySelector('[data-k=rname]').focus();
      }
      if (act === 'cr-open-gallery') galleryOpen = true;
      if (act === 'cr-more-templates') {
        const btn = e.target.closest('[data-act]');
        const open = btn.getAttribute('aria-expanded') !== 'true';
        btn.setAttribute('aria-expanded', open);
        btn.textContent = open ? 'Show fewer' : `Show all ${TEMPLATES.length}`;
        gallery.querySelectorAll('[data-more]').forEach(b => { b.hidden = !open; });
      }
      if (act === 'cr-close-gallery') galleryOpen = false;
      if (act === 'cr-template') {
        const t = TEMPLATES.find(x => x.key === e.target.closest('[data-key]').dataset.key);
        const taken = new Set([...rulesEl.querySelectorAll('[data-k=rname]')].map(i => i.value.trim().toLowerCase()));
        let name = t.rule.name;
        for (let n = 2; taken.has(name.toLowerCase()); n++) name = `${t.rule.name} ${n}`;
        const rule = JSON.parse(JSON.stringify({ ...t.rule, name, note: '', enabled: true }));
        rulesEl.insertAdjacentHTML('beforeend', ruleCard(rule));
        galleryOpen = false;
        // Focus the first blank to fill in, else the name.
        const card = rulesEl.lastElementChild;
        const blank = [...card.querySelectorAll('[data-k=value], [data-k=name]')].find(i => !i.closest('[hidden]') && !i.value);
        card.scrollIntoView({ block: 'nearest' });
        (blank || card.querySelector('[data-k=rname]')).focus();
      }
      if (act === 'cr-remove-rule' && confirmRemove(card)) card.remove();
      if (act === 'cr-up' && card.previousElementSibling) card.previousElementSibling.before(card);
      if (act === 'cr-down' && card.nextElementSibling) card.nextElementSibling.after(card);
      if (act === 'cr-add-cond') {
        card.querySelector('.cond-list').insertAdjacentHTML('beforeend', condRow());
        card.querySelector('.cond-list').lastElementChild.querySelector('[data-k=field]').focus();
      }
      if (act === 'cr-remove-cond') condEl.remove();
      if (act === 'cr-add-value') addValue(condEl);
      if (act === 'cr-remove-value') {
        if (condEl.querySelectorAll('.cond-value').length > 1) e.target.closest('.cond-value').remove();
        else condEl.querySelector('[data-k=value]').value = '';
      }
      refresh();
    });

    // Enter in a value adds the next OR value; elsewhere it never moves the wizard on.
    panel.addEventListener('keydown', e => {
      if (e.key !== 'Enter' || !e.target.matches('.cr-rule input')) return;
      e.preventDefault();
      if (e.target.matches('[data-k=value]') && e.target.value.trim()) { addValue(e.target.closest('.cr-cond'), e.target.closest('.cond-value')); refresh(); }
    });
    refresh();
  }

  const confirmRemove = card => {
    const r = readCard(card);
    return !r.name && !r.conditions.some(c => c.values.length || c.name) ? true : confirm(`Remove rule "${r.name || 'unnamed'}"?`);
  };

  function addValue(condEl, after) {
    if (condEl.querySelectorAll('.cond-value').length >= MAX_VALUES) return;
    const html = valueInput(condEl.querySelector('[data-k=field]').value, condEl.querySelector('[data-k=field]').value === 'method' ? 'GET' : '');
    const list = condEl.querySelector('.cond-values');
    if (after) after.insertAdjacentHTML('afterend', html); else list.insertAdjacentHTML('beforeend', html);
    (after ? after.nextElementSibling : list.lastElementChild).querySelector('[data-k=value]').focus();
  }

  // read copies the editor into a list, or throws sectionForm.invalid at the first problem.
  function read(panel) {
    const out = [];
    const names = new Map();
    [...panel.querySelectorAll('.cr-rule')].forEach((el, i) => {
      const r = readCard(el);
      const what = `Rule ${i + 1}${r.name ? ` (${r.name})` : ''}`;
      const p = nameProblem(r.name);
      if (p) throw sectionForm.invalid(`${what}: ${p}`, el.querySelector('[data-k=rname]'));
      const twin = names.get(r.name.toLowerCase());
      if (twin) throw sectionForm.invalid(`${what}: rule ${twin} has the same name.`, el.querySelector('[data-k=rname]'));
      names.set(r.name.toLowerCase(), i + 1);
      if (!r.conditions.length) throw sectionForm.invalid(`${what}: add at least one condition.`, el.querySelector('[data-act=cr-add-cond]'));
      r.conditions.forEach((c, j) => {
        const cp = condProblem(c);
        const condEl = el.querySelectorAll('.cr-cond')[j];
        if (cp) throw sectionForm.invalid(`${what}, condition ${j + 1}: ${cp}`, condEl.querySelector('[data-k=name]') || condEl.querySelector('[data-k=value]'));
      });
      const rule = { name: r.name, enabled: r.enabled, action: r.action, note: r.note,
        conditions: r.conditions.map(c => ({ field: c.field, ...(named(c.field) ? { name: c.name } : {}), operator: c.operator, ...(noValues(c.operator) ? {} : { values: c.values }) })) };
      if (r.action === 'block') rule.status = r.status;
      out.push(rule);
    });
    if (out.length > MAX_RULES) throw sectionForm.invalid(`At most ${MAX_RULES} rules (${out.length} given).`);
    return out;
  }

  // apiMessage rewrites "custom_rules[2] (name): ..." from the server as "Rule 3 (name): ...".
  const apiMessage = msg => msg.replace(/^custom_rules\[(\d+)\]/, (_, i) => `Rule ${+i + 1}`).replace(/^custom_rules:/, 'Custom rules:');

  return { of, count, details, html, init, read, apiMessage, sentence, TEMPLATES };
})();
