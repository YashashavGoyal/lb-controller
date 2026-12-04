// The exclusions of a WAF policy in the console: turn off part of the WAF to fix a false
// positive, on one path or everywhere. A row editor where "What to skip" shows only the inputs
// that kind needs, a picker of the Core Rule Set's rules, and a plain sentence per row. Used by
// ui/wafpolicies.js; the server checks everything again.
//
//   rule_field  one rule stops checking one field      (most precise: use this first)
//   rule        one rule is skipped
//   field       no Core Rule Set rule checks one field (random data: passwords, tokens)
//   waf         nothing is checked on the path, except the IP lists (path required)
const exclusionsUI = (() => {
  const MAX = 200;
  const KINDS = [
    ['rule_field', 'One rule, for one field', 'The rule keeps checking everything else. The most precise fix: try this first.'],
    ['rule', 'One rule', 'The rule is skipped for every field. Use when it misfires on many fields.'],
    ['field', 'One field, for every rule', 'No Core Rule Set rule checks the field. For random data like passwords and tokens.'],
    ['waf', 'The whole WAF, on a path', 'Nothing is checked on the path except the IP lists: no custom rule, no Core Rule Set. For health checks and webhooks you trust.'],
  ];
  const FIELD_TYPES = [['arg', 'Argument'], ['header', 'Header'], ['cookie', 'Cookie']];
  const needsRule = k => k === 'rule_field' || k === 'rule';
  const needsField = k => k === 'rule_field' || k === 'field';
  const kindTitle = k => (KINDS.find(x => x[0] === k) || [k, k])[1];
  const typeWord = t => ({ arg: 'argument', header: 'header', cookie: 'cookie' }[t] || 'argument');

  function esc(v) {
    return String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }

  const of = p => (p.exclusions || []).map(e => ({ kind: e.kind, path: e.path || '', rule_id: e.rule_id || 0, field_type: e.field_type || 'arg', field: e.field || '', note: e.note || '' }));

  // --- The Core Rule Set's rules (for the picker and the sentences) ------------------------

  let rules = null; // id -> {id, message, category, level}
  let rulesPromise = null;
  const loadRules = () => rulesPromise || (rulesPromise = fetch('/api/v1/waf-policies/crs-rules' + q())
    .then(r => r.json()).then(b => { rules = new Map((b?.data || []).map(r => [r.id, r])); return rules; })
    .catch(() => { rules = new Map(); return rules; }));
  const ruleText = id => {
    const r = rules && rules.get(+id);
    return r ? `${r.category}: ${r.message}` : '';
  };

  // --- Checks (the server's, so most mistakes show while typing) -------------------------------

  function pathProblem(p, kind) {
    if (!p) return kind === 'waf' ? 'Give the path to skip (to turn the WAF off everywhere, pause the policy).' : '';
    if (p.length > 256) return 'At most 256 characters.';
    if (!/^[/*]/.test(p)) return 'Start with / (like /blog/post) or * (like *.png).';
    if (/\.\*|[\^\\?{}]/.test(p)) return 'Not a regex: * is the only wildcard (like /api/*), and the query string is not part of the path.';
    if (!/^[A-Za-z0-9/_\-.~%*:@!$&+,;=()|]+$/.test(p)) return 'Has a character that is not allowed (no spaces or quotes).';
    if (kind === 'waf' && !p.replace(/[/*]/g, '')) return 'This is every path: to turn the WAF off everywhere, pause the policy.';
    return '';
  }

  // problem returns what is wrong with an exclusion e, or ''.
  function problem(e) {
    const p = pathProblem(e.path, e.kind);
    if (p) return p;
    if (needsRule(e.kind)) {
      if (!e.rule_id) return 'Pick the rule (its id is in the WAF log of the blocked request, like 942100).';
      if (rules && rules.size && !rules.has(+e.rule_id)) return `${e.rule_id} is not a Core Rule Set rule.`;
    }
    if (needsField(e.kind)) {
      if (!e.field) return 'Give the field\'s name.';
      if (!/^[A-Za-z0-9_.\-[\]]{1,128}$/.test(e.field)) return 'Field names use letters, digits and _ . - [ ] (at most 128).';
    }
    return '';
  }

  // sentence says what an exclusion does, in plain words (HTML).
  function sentence(e) {
    const where = e.path ? `On <span class="mono">${esc(e.path)}</span>` : 'On every path';
    const rule = `rule <span class="mono">${esc(e.rule_id)}</span>${ruleText(e.rule_id) ? ` <span class="faint">(${esc(ruleText(e.rule_id))})</span>` : ''}`;
    const field = `${typeWord(e.field_type)} <span class="mono">${esc(e.field)}</span>`;
    switch (e.kind) {
      case 'rule_field': return `${where}, ${rule} does not check ${field}.`;
      case 'rule': return `${where}, ${rule} is skipped.`;
      case 'field': return `${where}, no Core Rule Set rule checks ${field}.`;
      case 'waf': return `${where}, no WAF rule runs. IP lists still apply.`;
    }
    return '';
  }

  // --- Reading a policy ------------------------------------------------------------------------

  // details is the detail page's and review step's list; crsOn false marks rows that do nothing.
  function details(list, crsOn = true, paused = false) {
    if (!list.length) return '<p class="faint">None. Every rule checks every request.</p>';
    return `${paused ? '<p class="warn-text">The policy is paused: nothing is checked, so these do nothing for now.</p>' : ''}
      ${!crsOn && list.some(e => e.kind !== 'waf') ? '<p class="warn-text">The Core Rule Set is off: only "whole WAF" exclusions act.</p>' : ''}
      <ul class="ex-list">${list.map(e => `<li class="${!crsOn && e.kind !== 'waf' ? 'faint' : ''}">
        ${e.kind === 'waf' ? '<span class="badge warn">Whole WAF</span> ' : ''}${sentence(e)}${e.note ? ` <span class="faint">· ${esc(e.note)}</span>` : ''}</li>`).join('')}</ul>`;
  }

  const short = p => {
    const n = (p.exclusions || []).length;
    return n ? `${n}` : '<span class="faint">0</span>';
  };

  // --- The editor ------------------------------------------------------------------------------

  // A box per exclusion, in the same style as a custom rule's (ui/customrules.js).
  const row = (e = { kind: 'rule_field', path: '', rule_id: '', field_type: 'arg', field: '', note: '' }) => `<div class="rule-edit ex-row">
      <div class="cr-head">
        <span class="cr-num"></span>
        <label class="field cr-name ex-kind"><span class="field-label">What to skip</span>
          <select class="select" data-k="kind">${KINDS.map(([v, l]) => `<option value="${v}" ${e.kind === v ? 'selected' : ''}>${esc(l)}</option>`).join('')}</select></label>
        <div class="cr-move"><button class="btn btn-ghost btn-sm" type="button" data-act="ex-remove">${icon.trash}Remove</button></div>
      </div>
      <p class="field-hint" data-k="kind-hint"></p>
      <div class="ex-fields">
        <label class="field" data-show="path"><span class="field-label">Path <span class="faint" data-k="path-opt">(empty for every path)</span></span>
          <input class="input mono" data-k="path" value="${esc(e.path)}" placeholder="/blog/post or /api/*" autocomplete="off" spellcheck="false" /></label>
        <label class="field" data-show="rule"><span class="field-label">Rule</span>
          <input class="input mono" data-k="rule_id" value="${e.rule_id ? esc(e.rule_id) : ''}" list="ex-crs-rules" inputmode="numeric" placeholder="942100" autocomplete="off" /></label>
        <div class="field" data-show="field"><span class="field-label">Field</span>
          <div class="ex-field-pair">
            <select class="input" data-k="field_type" aria-label="Field type">${FIELD_TYPES.map(([v, l]) => `<option value="${v}" ${e.field_type === v ? 'selected' : ''}>${l}</option>`).join('')}</select>
            <input class="input mono" data-k="field" value="${esc(e.field)}" placeholder="content" aria-label="Field name" autocomplete="off" spellcheck="false" />
          </div></div>
        <label class="field ex-note"><span class="field-label">Note <span class="faint">(optional)</span></span>
          <input class="input" data-k="note" value="${esc(e.note)}" maxlength="128" placeholder="Why, like: users post code snippets" autocomplete="off" /></label>
      </div>
      <p class="cr-sentence ex-sentence" aria-live="polite"></p>
    </div>`;

  // html is the editor for list (inside a section of ui/sectionform.js).
  function html(list) {
    return `<div class="exclusions">
      <div class="notice warn ex-crs-off" hidden>The Core Rule Set is off (Managed rules), so only "The whole WAF, on a path" rows act. The others are kept for when you turn it back on.</div>
      <div class="ex-rows cr-rules">${list.map(row).join('')}</div>
      <div class="ip-actions"><button class="btn btn-sm" type="button" data-act="ex-add">${icon.plus}Add exclusion</button>
        <span class="field-hint" data-k="count"></span></div>
      <details class="field-hint hint-more"><summary>Where do I find the rule and field? <span class="hint-more-toggle">More</span></summary>
        <ul>
          <li>The WAF log of a blocked request names them, like <span class="mono">rule 942100 … ARGS:content</span>: the rule is 942100 and the field is the argument <span class="mono">content</span>.</li>
          <li>An argument is a query string or form field. A JSON body's field is <span class="mono">json.content</span> (nested: <span class="mono">json.post.content</span>).</li>
          <li>Paths work like route rules: <span class="mono">*</span> is the only wildcard and <span class="mono">/api/*</span> also covers <span class="mono">/api</span>. Case does not matter.</li>
          <li>Exclusions never turn off the IP lists: a blocked IP stays blocked.</li>
        </ul></details>
      <datalist id="ex-crs-rules"></datalist>
    </div>`;
  }

  const rowsOf = panel => [...panel.querySelectorAll('.ex-row')].map(r => {
    const v = k => r.querySelector(`[data-k=${k}]`).value.trim();
    return { el: r, kind: v('kind'), path: v('path'), rule_id: v('rule_id').replace(/\D.*$/, ''), field_type: v('field_type'), field: v('field'), note: v('note') };
  });
  const blank = e => !e.path && !e.rule_id && !e.field && !e.note;

  // init wires the editor in panel. The Core Rule Set's checkbox is in another section of form.
  function init(panel) {
    const crsBox = () => panel.closest('form')?.querySelector('[name=crs]');

    function refresh() {
      const crsOn = crsBox() ? crsBox().checked : true;
      const list = rowsOf(panel);
      list.forEach((e, i) => {
        const r = e.el;
        r.querySelector('.cr-num').textContent = `${i + 1}`;
        r.querySelector('[data-show=rule]').hidden = !needsRule(e.kind);
        r.querySelector('[data-show=field]').hidden = !needsField(e.kind);
        r.querySelector('[data-k=path-opt]').textContent = e.kind === 'waf' ? '(required)' : '(empty for every path)';
        r.querySelector('[data-k=kind-hint]').textContent = (KINDS.find(k => k[0] === e.kind) || [])[2] || '';
        r.classList.toggle('ex-inactive', !crsOn && e.kind !== 'waf');
        const out = r.querySelector('.ex-sentence');
        const bad = blank(e) && e.kind !== 'waf' ? '' : problem(e);
        out.classList.toggle('warn-text', Boolean(bad));
        out.innerHTML = blank(e) && e.kind !== 'waf' ? '<span class="faint">Fill in the boxes above.</span>'
          : bad ? esc(bad) : `→ ${sentence(e)}`;
        r.querySelector('[data-k=path]').toggleAttribute('aria-invalid', Boolean(bad) && Boolean(pathProblem(e.path, e.kind)));
      });
      panel.querySelector('.ex-crs-off').hidden = crsOn || !list.some(e => e.kind !== 'waf');
      panel.querySelector('[data-k=count]').textContent = list.length ? `${list.length} of ${MAX}` : '';
      panel.querySelector('[data-act=ex-add]').disabled = list.length >= MAX;
    }

    panel.addEventListener('click', e => {
      const act = e.target.closest('[data-act]')?.dataset.act;
      if (act === 'ex-add') {
        panel.querySelector('.ex-rows').insertAdjacentHTML('beforeend', row());
        panel.querySelector('.ex-rows').lastElementChild.querySelector('[data-k=kind]').focus();
      }
      if (act === 'ex-remove') e.target.closest('.ex-row').remove();
      if (act) refresh();
    });
    // Enter never moves the wizard on from a half-filled row.
    panel.addEventListener('keydown', e => { if (e.key === 'Enter' && e.target.matches('.ex-row input')) e.preventDefault(); });
    panel.addEventListener('input', refresh);
    panel.addEventListener('change', refresh);
    crsBox()?.addEventListener('change', refresh);

    loadRules().then(m => {
      panel.querySelector('#ex-crs-rules').innerHTML = [...m.values()]
        .map(r => `<option value="${r.id}">${esc(r.category)}: ${esc(r.message)}</option>`).join('');
      refresh();
    });
    refresh();
  }

  // read copies the editor into a list, or throws sectionForm.invalid at the first problem.
  function read(panel) {
    const out = [];
    const seen = new Set();
    for (const [i, e] of rowsOf(panel).entries()) {
      if (blank(e) && e.kind !== 'waf') continue; // an untouched row
      const p = problem(e);
      if (p) throw sectionForm.invalid(`Exclusion ${i + 1}: ${p}`, e.el.querySelector('[aria-invalid]') || e.el.querySelector('input:not([hidden])'));
      const x = { kind: e.kind, note: e.note };
      if (e.path) x.path = e.path;
      if (needsRule(e.kind)) x.rule_id = +e.rule_id;
      if (needsField(e.kind)) { x.field_type = e.field_type; x.field = e.field; }
      const key = JSON.stringify({ ...x, note: '', path: (x.path || '').toLowerCase(), field: (x.field || '').toLowerCase() });
      if (seen.has(key)) continue;
      seen.add(key);
      out.push(x);
    }
    if (out.length > MAX) throw sectionForm.invalid(`At most ${MAX} exclusions (${out.length} given).`);
    return out;
  }

  // apiMessage rewrites "exclusions[2]: ..." from the server as "Exclusion 3: ...".
  const apiMessage = msg => msg.replace(/^exclusions\[(\d+)\]:/, (_, i) => `Exclusion ${+i + 1}:`).replace(/^exclusions:/, 'Exclusions:');

  return { of, short, details, html, init, read, apiMessage, loadRules, kindTitle };
})();
