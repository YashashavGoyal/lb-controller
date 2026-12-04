// The IP lists of a WAF policy in the console: a row editor per list (block, allowed, trusted),
// pasting many at once, "Add my IP", and live checks that say who gets in and warn before you
// shut yourself out. Used by ui/wafpolicies.js; the server checks everything again.
//
//   block    always refused (403); wins over the other lists
//   allow    when not empty, only these IPs (and trusted ones) get in; the WAF still checks them
//   trusted  always let in, and skip the WAF rules (logged unless turned off)
const ipListsUI = (() => {
  const MAX = 1000;
  const LISTS = [
    ['block', 'Block list', 'Always refused (403). Wins over the other lists, also inside an allowed range.'],
    ['allow', 'Allowed IPs', 'Leave empty to let everyone in. Once filled, only these IPs (and trusted IPs) get in; the WAF still checks their requests.'],
    ['trusted', 'Trusted IPs', 'Always get in and skip every WAF rule. Use for your security team\'s scanner or a monitoring service, not for whole offices.'],
  ];
  const listTitle = key => LISTS.find(l => l[0] === key)[1];

  function esc(v) {
    return String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }

  const empty = () => ({ block: [], allow: [], trusted: [], log_trusted: true });
  // of returns a policy's lists, filled in for policies saved before they existed.
  const of = p => ({ ...empty(), ...(p.ip_lists || {}), log_trusted: p.ip_lists?.log_trusted !== false });

  // --- Addresses ----------------------------------------------------------------------

  // parse reads an address or CIDR range: { v: 4|6, n: BigInt, bits } or null. IPv6 with an
  // embedded IPv4 tail (::ffff:1.2.3.4) is read as that IPv4 address.
  function parse(s) {
    const [addr, len, extra] = String(s).trim().split('/');
    if (extra !== undefined || !addr) return null;
    let v, n;
    const v4 = a => {
      const p = a.split('.');
      if (p.length !== 4 || p.some(x => !/^\d{1,3}$/.test(x) || +x > 255)) return null;
      return p.reduce((acc, x) => (acc << 8n) + BigInt(x), 0n);
    };
    if (addr.includes(':')) {
      const tail = addr.match(/^(.*:)(\d+\.\d+\.\d+\.\d+)$/);
      if (tail && /^(::ffff:|::)$/i.test(tail[1])) { v = 4; n = v4(tail[2]); }
      else {
        if (!/^[0-9a-f:]+$/i.test(addr) || (addr.match(/::/g) || []).length > 1) return null;
        const [head, rest] = addr.split('::');
        const h = head ? head.split(':') : [], r = rest !== undefined && rest ? rest.split(':') : [];
        const fill = addr.includes('::') ? 8 - h.length - r.length : 0;
        const groups = [...h, ...Array(Math.max(fill, 0)).fill('0'), ...r];
        if (groups.length !== 8 || (addr.includes('::') && fill < 1) || groups.some(g => !/^[0-9a-f]{1,4}$/i.test(g))) return null;
        v = 6; n = groups.reduce((acc, g) => (acc << 16n) + BigInt(parseInt(g, 16)), 0n);
      }
    } else { v = 4; n = v4(addr); }
    if (n === null || n === undefined) return null;
    const max = v === 4 ? 32 : 128;
    const bits = len === undefined ? max : (/^\d{1,3}$/.test(len) && +len <= max ? +len : -1);
    if (bits < 0) return null;
    return { v, n, bits };
  }

  // problem returns what is wrong with an entry for list key, or '' (warnings are separate).
  function problem(ip) {
    const a = parse(ip);
    if (!a) return 'Not an IP address or CIDR range (like 203.0.113.7 or 10.0.0.0/8).';
    if (a.bits === 0) return 'This covers every address: leave the list empty instead.';
    const host = a.bits === (a.v === 4 ? 32 : 128) ? 0n : a.n & ((1n << BigInt((a.v === 4 ? 32 : 128) - a.bits)) - 1n);
    if (host !== 0n) return `Bits are set after the /${a.bits}: use the range's first address.`;
    return '';
  }

  // warning flags an entry that is valid but probably too wide for its list.
  function warning(key, ip) {
    const a = parse(ip);
    if (!a || key !== 'trusted') return '';
    const wide = a.v === 4 ? a.bits < 24 : a.bits < 48;
    if (!wide) return '';
    const count = a.v === 4 ? (2 ** (32 - a.bits)).toLocaleString() : `2^${128 - a.bits}`;
    return `This trusts ${count} addresses: they all skip the WAF.`;
  }

  // contains reports whether entry (address or range) covers address ip.
  function contains(entry, ip) {
    const r = parse(entry), a = parse(ip);
    if (!r || !a || r.v !== a.v) return false;
    const shift = BigInt((r.v === 4 ? 32 : 128) - r.bits);
    return (r.n >> shift) === (a.n >> shift);
  }
  const listHas = (list, ip) => list.some(e => contains(e.ip, ip));
  const same = (a, b) => { const x = parse(a), y = parse(b); return x && y && x.v === y.v && x.n === y.n && x.bits === y.bits; };

  // --- Reading a policy -------------------------------------------------------------------

  // summary says who gets in, in one sentence.
  function summary(l) {
    const parts = [];
    if (l.block.length) parts.push(`${l.block.length} blocked`);
    if (l.allow.length) {
      parts.push(`only ${l.allow.length} allowed${l.trusted.length ? ` + ${l.trusted.length} trusted` : ''} get in`, 'everyone else is refused');
    } else {
      if (l.trusted.length) parts.push(`${l.trusted.length} trusted skip the WAF`);
      parts.push(parts.length ? 'everyone else gets in and is checked by the WAF' : 'Everyone gets in and is checked by the WAF');
    }
    return parts.join(' · ');
  }

  // short is a compact line for tables: "1 blocked · 5 allowed · 1 trusted".
  function short(p) {
    const l = of(p);
    const parts = [l.block.length && `${l.block.length} blocked`, l.allow.length && `${l.allow.length} allowed`, l.trusted.length && `${l.trusted.length} trusted`].filter(Boolean);
    return parts.join(' · ') || '<span class="faint">None</span>';
  }

  const chips = list => list.length
    ? `<div class="chips">${list.map(e => `<span class="chip"><span class="mono">${esc(e.ip)}</span>${e.note ? ` <span class="faint">· ${esc(e.note)}</span>` : ''}</span>`).join('')}</div>`
    : '<span class="faint">None</span>';

  // details is the <dl> of the detail page and the review step; paused when the policy is off.
  function details(l, paused = false) {
    return `<dl class="dl">
      ${LISTS.map(([k, t]) => `<dt>${t}</dt><dd>${chips(l[k])}</dd>`).join('')}
      ${l.trusted.length ? `<dt>Trusted requests</dt><dd>${l.log_trusted ? 'Logged' : '<span class="warn-text">Not logged</span>'}</dd>` : ''}
      <dt>Who gets in</dt><dd>${paused ? '<span class="warn-text">Everyone: the policy is paused, so no list is checked</span>' : esc(summary(l))}</dd>
    </dl>`;
  }

  // --- The editor ----------------------------------------------------------------------------

  const row = (e = { ip: '', note: '' }) => `<div class="ip-row">
      <input class="input mono" data-k="ip" value="${esc(e.ip)}" placeholder="203.0.113.7 or 10.0.0.0/8" aria-label="IP address or range" autocomplete="off" spellcheck="false" />
      <input class="input" data-k="note" value="${esc(e.note)}" maxlength="128" placeholder="Note, like office or scanner (optional)" aria-label="Note" autocomplete="off" />
      <button class="btn btn-ghost btn-sm" type="button" data-act="ip-remove" title="Remove" aria-label="Remove">✕</button>
      <span class="ip-row-msg field-hint" hidden></span>
    </div>`;

  // html is the editor for lists l (inside a section of ui/sectionform.js).
  function html(l) {
    return `<div class="ip-lists">
      ${LISTS.map(([k, t, d]) => `<div class="ip-list" data-list="${k}">
        <div class="ip-list-head"><span class="ip-list-title">${t} <span class="faint">(optional)</span></span><span class="field-hint" data-k="count"></span></div>
        <p class="field-hint">${esc(d)}</p>
        <div class="ip-rows">${l[k].map(row).join('')}</div>
        <div class="ip-actions">
          <button class="btn btn-sm" type="button" data-act="ip-add">${icon.plus}Add IP</button>
          ${k !== 'block' ? '<button class="btn btn-ghost btn-sm" type="button" data-act="ip-mine" hidden>Add my IP</button>' : ''}
          <button class="btn btn-ghost btn-sm" type="button" data-act="ip-paste">Paste a list</button>
        </div>
        <div class="ip-paste" hidden>
          <textarea class="textarea mono" rows="5" spellcheck="false" placeholder="203.0.113.7&#10;198.51.100.0/24  # office&#10;2001:db8::/32, 192.0.2.1"></textarea>
          <span class="field-hint">One or more per line, separated by spaces or commas. Text after # becomes the note.</span>
          <div class="ip-actions"><button class="btn btn-sm btn-primary" type="button" data-act="ip-paste-add">Add these</button>
            <button class="btn btn-ghost btn-sm" type="button" data-act="ip-paste-cancel">Cancel</button></div>
        </div>
        ${k === 'trusted' ? `<label class="checkbox"><input type="checkbox" name="log_trusted" ${l.log_trusted ? 'checked' : ''} />
          <span>Log every request from a trusted IP <span class="faint">(they skip the WAF, so nothing else records them; untick for a chatty monitoring service)</span></span></label>` : ''}
      </div>`).join('')}
      <div class="notice ip-summary" aria-live="polite"></div>
      <div class="notice warn ip-lockout" hidden></div>
      <p class="field-hint">Like every WAF rule, the lists follow the policy's mode: in Detect only they are logged, not enforced, and in Off nothing is checked.</p>
    </div>`;
  }

  // rowsOf reads the filled rows of one list.
  const rowsOf = listEl => [...listEl.querySelectorAll('.ip-row')]
    .map(r => ({ el: r, ip: r.querySelector('[data-k=ip]').value.trim(), note: r.querySelector('[data-k=note]').value.trim() }));

  let myIP = null; // the browser's address as the controller sees it; '' when unknown
  const myIPPromise = () => myIP !== null ? Promise.resolve(myIP)
    : fetch('/api/v1/waf-policies/client-ip' + q()).then(r => r.json()).then(b => (myIP = b?.data?.ip || '')).catch(() => (myIP = ''));

  // init wires the editor in panel.
  function init(panel) {
    const lists = Object.fromEntries(LISTS.map(([k]) => [k, panel.querySelector(`.ip-list[data-list=${k}]`)]));

    function refresh() {
      const seen = new Map(); // ip -> list key, for "on two lists"
      for (const [k, el] of Object.entries(lists)) {
        const rows = rowsOf(el);
        rows.forEach(r => {
          const msg = r.el.querySelector('.ip-row-msg');
          let text = '', bad = false;
          if (r.ip) {
            text = problem(r.ip);
            bad = Boolean(text);
            const other = !bad && [...seen.entries()].find(([ip]) => same(ip, r.ip));
            if (other && other[1] !== k) { text = `Also on ${listTitle(other[1])}: an IP may be on one list only.`; bad = true; }
            if (!bad) { seen.set(r.ip, k); text = warning(k, r.ip); }
          }
          msg.textContent = text;
          msg.hidden = !text;
          msg.classList.toggle('warn-text', Boolean(text));
          r.el.querySelector('[data-k=ip]').toggleAttribute('aria-invalid', bad);
        });
        const n = rows.filter(r => r.ip).length;
        el.querySelector('[data-k=count]').textContent = n ? `${n} of ${MAX}` : '';
        el.querySelectorAll('[data-act=ip-add], [data-act=ip-paste]').forEach(b => { b.disabled = rows.length >= MAX; });
      }
      const l = current();
      panel.querySelector('.ip-summary').textContent = summary(l);
      // Warn before the user shuts themselves out of their own routes.
      const lock = panel.querySelector('.ip-lockout');
      const mine = myIP && parse(myIP);
      let warn = '';
      if (mine && listHas(l.block, myIP)) warn = `Your IP ${myIP} is on the block list: you will not reach routes that use this policy.`;
      else if (mine && l.allow.length && !listHas(l.allow, myIP) && !listHas(l.trusted, myIP)) warn = `Your IP ${myIP} is not on Allowed IPs or Trusted IPs: you will not reach routes that use this policy.`;
      lock.textContent = warn;
      lock.hidden = !warn;
    }

    // current reads the lists as they are now, valid entries only.
    function current() {
      const out = { log_trusted: panel.querySelector('[name=log_trusted]').checked };
      for (const [k, el] of Object.entries(lists)) out[k] = rowsOf(el).filter(r => r.ip && !problem(r.ip)).map(({ ip, note }) => ({ ip, note }));
      return out;
    }

    function addRow(listEl, entry, after) {
      const rows = listEl.querySelector('.ip-rows');
      if (after) after.insertAdjacentHTML('afterend', row(entry)); else rows.insertAdjacentHTML('beforeend', row(entry));
      return after ? after.nextElementSibling : rows.lastElementChild;
    }

    panel.addEventListener('click', e => {
      const act = e.target.closest('[data-act]')?.dataset.act;
      const listEl = e.target.closest('.ip-list');
      if (!act || !act.startsWith('ip-') || !listEl) return;
      const pasteBox = listEl.querySelector('.ip-paste');
      if (act === 'ip-add') addRow(listEl).querySelector('[data-k=ip]').focus();
      if (act === 'ip-remove') e.target.closest('.ip-row').remove();
      if (act === 'ip-mine' && myIP) {
        if (rowsOf(listEl).some(r => same(r.ip, myIP))) toast('warn', `${myIP} is already on ${listTitle(listEl.dataset.list)}`);
        else addRow(listEl, { ip: myIP, note: 'my IP' });
      }
      if (act === 'ip-paste') { pasteBox.hidden = false; pasteBox.querySelector('textarea').focus(); }
      if (act === 'ip-paste-cancel') { pasteBox.hidden = true; pasteBox.querySelector('textarea').value = ''; }
      if (act === 'ip-paste-add') {
        const ta = pasteBox.querySelector('textarea');
        let added = 0, skipped = 0;
        ta.value.split('\n').forEach(line => {
          const [ips, ...note] = line.split('#');
          ips.split(/[\s,;]+/).filter(Boolean).forEach(ip => {
            if (rowsOf(listEl).some(r => same(r.ip, ip) || r.ip === ip)) { skipped++; return; }
            // Fill an empty row first, so "Add IP" then paste leaves no blank row behind.
            const blank = rowsOf(listEl).find(r => !r.ip && !r.note);
            if (blank) { blank.el.querySelector('[data-k=ip]').value = ip; blank.el.querySelector('[data-k=note]').value = note.join('#').trim(); }
            else addRow(listEl, { ip, note: note.join('#').trim() });
            added++;
          });
        });
        ta.value = '';
        pasteBox.hidden = true;
        toast(added ? 'good' : 'warn', `${added} added to ${listTitle(listEl.dataset.list)}${skipped ? `, ${skipped} already listed` : ''}`);
      }
      refresh();
    });

    // Enter in an IP box adds the next row (and never moves the wizard on).
    panel.addEventListener('keydown', e => {
      if (e.key !== 'Enter' || !e.target.matches('.ip-row input')) return;
      e.preventDefault();
      const r = e.target.closest('.ip-row');
      if (!r.querySelector('[data-k=ip]').value.trim()) return;
      addRow(r.closest('.ip-list'), undefined, r).querySelector('[data-k=ip]').focus();
      refresh();
    });
    panel.addEventListener('input', refresh);
    panel.addEventListener('change', refresh);

    myIPPromise().then(ip => {
      panel.querySelectorAll('[data-act=ip-mine]').forEach(b => { b.hidden = !ip; b.title = ip ? `Add ${ip}` : ''; });
      refresh();
    });
    refresh();
  }

  // read copies the editor into a lists object, or throws sectionForm.invalid at the first problem.
  function read(panel) {
    const out = { log_trusted: panel.querySelector('[name=log_trusted]').checked };
    const seen = [];
    for (const [k, title] of LISTS) {
      out[k] = [];
      for (const r of rowsOf(panel.querySelector(`.ip-list[data-list=${k}]`))) {
        const field = r.el.querySelector('[data-k=ip]');
        if (!r.ip) {
          if (r.note) throw sectionForm.invalid(`${title}: the row with note "${r.note}" has no IP.`, field);
          continue; // an empty row
        }
        const p = problem(r.ip);
        if (p) throw sectionForm.invalid(`${title}: ${r.ip}: ${p}`, field);
        const other = seen.find(s => same(s.ip, r.ip));
        if (other && other.k !== k) throw sectionForm.invalid(`${r.ip} is on ${listTitle(other.k)} and ${title}: an IP may be on one list only.`, field);
        if (other) continue; // twice on the same list
        seen.push({ ip: r.ip, k });
        out[k].push({ ip: r.ip, note: r.note });
      }
      if (out[k].length > MAX) throw sectionForm.invalid(`${title}: at most ${MAX} entries (${out[k].length} given).`);
    }
    return out;
  }

  // apiMessage rewrites "ip_lists.trusted: ..." from the server as "Trusted IPs: ...".
  const apiMessage = msg => msg.replace(/^ip_lists\.(block|allow|trusted):/, (_, k) => `${listTitle(k)}:`);

  return { of, empty, short, summary, details, html, init, read, apiMessage, problem };
})();
