// Network picker for the "Create load balancer" form.
//
// Kept apart from app.js on purpose: it is a lookup helper for the form (GET /api/v1/networks),
// not part of the load balancer API. It only narrows the choice to the project's own and
// shared networks; POST /api/v1/lbs checks the chosen network again on the server.
const networkPicker = (() => {
  function esc(v) {
    return String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }

  // list returns the networks a load balancer of the project can use. query is
  // "?project_id=..&region_id=..".
  async function list(query) {
    const res = await fetch('/api/v1/networks' + query);
    const body = await res.json().catch(() => null);
    if (!res.ok) throw new Error((body && body.message) || `HTTP ${res.status}`);
    return body.data || [];
  }

  function label(n) {
    let text = n.name || n.id;
    if (n.subnets && n.subnets.length) text += ' · ' + n.subnets.join(', ');
    if (n.shared) text += ' · shared';
    return text;
  }

  // mount fills el with a <select name="network_id"> of the project's networks. If they
  // cannot be listed, it falls back to a text field for the network ID.
  async function mount(el, query) {
    el.innerHTML = '<select class="select" disabled><option>Loading networks…</option></select>';
    let nets;
    try {
      nets = await list(query);
    } catch (e) {
      el.innerHTML = `<input class="input mono" name="network_id" maxlength="64" placeholder="Network ID" autocomplete="off" />
        <span class="field-hint bad-text">Could not list networks (${esc(e.message)}). Enter the network ID instead.</span>`;
      return;
    }
    if (!nets.length) {
      el.innerHTML = `<select class="select" name="network_id" disabled><option value="">No usable networks in this project</option></select>
        <span class="field-hint bad-text">A load balancer needs a network with a subnet and a router to the public network (for its public IP). Create one in this project first.</span>`;
      return;
    }
    el.innerHTML = `<select class="select" name="network_id" required>
      <option value="">Choose a network</option>
      ${nets.map(n => `<option value="${esc(n.id)}">${esc(label(n))}</option>`).join('')}
    </select>`;
    if (nets.length === 1) el.querySelector('select').value = nets[0].id;
  }

  return { mount };
})();
