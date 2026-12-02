// A form split into sections, with the sections listed on the side (on top on phones).
//
//   create  a wizard: Next checks the open section and moves on, Back goes back, and the side
//           list opens only sections already reached. A last Review step shows a summary of
//           every section, with the submit button.
//   edit    every section opens from the side list; Save checks each section, opens the first
//           one with a problem, and submits.
//
// A section is { key, title, sub?, html(state), read(panel, state), summary?(state), init?(panel, state) }:
//   html     the section's fields, rendered once (values survive switching sections)
//   read     copies the fields into state; throws sectionForm.invalid(message, field) when a
//            value is wrong, so the section opens with the message and the field marked
//   summary  what the Review step shows for it (create)
//   init     wires the section's own behaviour after it is in the page
//
// Loaded before the pages that use it. The server checks everything again.
const sectionForm = (() => {
  const enc = v => String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

  // invalid is the error a section's read throws for a wrong value.
  function invalid(message, field) {
    const e = new Error(message);
    e.field = field;
    return e;
  }

  // mount renders the form into root. opts: { mode: 'create'|'edit', sections, state,
  // submitLabel, cancelHref, onSubmit(state) (async; throw to show the message),
  // errorSection?(message) (the key of the section a server error is about) }.
  function mount(root, opts) {
    const creating = opts.mode === 'create';
    const sections = creating ? [...opts.sections, {
      key: 'review', title: 'Review', sub: 'Check everything, then create.',
      html: () => '<div class="sf-review"></div>', read: () => {},
    }] : opts.sections;
    const state = opts.state;
    let current = 0;
    let reached = creating ? 0 : sections.length - 1; // furthest section opened (create)
    const failed = new Set(); // keys of sections whose last check failed

    root.innerHTML = `<form class="sf" novalidate>
      <nav class="sf-nav" aria-label="Sections"><ol>
        ${sections.map((s, i) => `<li><button type="button" class="sf-step" data-go="${i}">
          <span class="sf-num" aria-hidden="true">${i + 1}</span>
          <span class="sf-step-text"><span class="sf-step-title">${enc(s.title)}</span></span>
        </button></li>`).join('')}
      </ol></nav>
      <div class="sf-main card">
        ${sections.map((s, i) => `<section class="sf-panel" data-i="${i}" hidden aria-labelledby="sf-title-${i}">
          <div class="sf-head">
            ${creating ? `<div class="sf-kicker">Step ${i + 1} of ${sections.length}</div>` : ''}
            <h2 class="sf-title" id="sf-title-${i}" tabindex="-1">${enc(s.title)}</h2>
            ${s.sub ? `<p class="sf-sub">${s.sub}</p>` : ''}
          </div>
          <div class="form-error sf-error" role="alert" hidden></div>
          <div class="form sf-body">${s.html(state)}</div>
        </section>`).join('')}
        <div class="sf-actions">
          <div class="sf-actions-left">
            ${creating ? '<button class="btn" type="button" data-act="back">Back</button>' : ''}
            <a class="btn btn-ghost" href="${enc(opts.cancelHref)}">Cancel</a>
          </div>
          <div class="sf-actions-right">
            ${creating ? '<button class="btn btn-primary" type="button" data-act="next">Next</button>' : ''}
            <button class="btn btn-primary" type="submit">${enc(opts.submitLabel)}</button>
          </div>
        </div>
      </div>
    </form>`;

    const form = root.querySelector('form');
    const panels = [...form.querySelectorAll('.sf-panel')];
    const steps = [...form.querySelectorAll('.sf-step')];
    const backBtn = form.querySelector('[data-act=back]');
    const nextBtn = form.querySelector('[data-act=next]');
    const submitBtn = form.querySelector('button[type=submit]');
    sections.forEach((s, i) => s.init && s.init(panels[i], state));

    function paint() {
      panels.forEach((p, i) => { p.hidden = i !== current; });
      steps.forEach((b, i) => {
        const s = sections[i];
        b.classList.toggle('current', i === current);
        b.classList.toggle('done', creating && i < reached && !failed.has(s.key));
        b.classList.toggle('error', failed.has(s.key));
        b.disabled = creating && i > reached;
        if (i === current) b.setAttribute('aria-current', 'step'); else b.removeAttribute('aria-current');
      });
      if (creating) {
        const last = current === sections.length - 1;
        backBtn.hidden = current === 0;
        nextBtn.hidden = last;
        submitBtn.hidden = !last;
      }
    }

    function showError(i, err) {
      const box = panels[i].querySelector('.sf-error');
      box.textContent = err.message;
      box.hidden = false;
      if (err.field) {
        err.field.setAttribute('aria-invalid', 'true');
        err.field.focus();
      }
    }

    // check reads section i into state. On a problem it marks the section in the side list and,
    // if open is set, opens it with the message.
    function check(i, open = true) {
      const box = panels[i].querySelector('.sf-error');
      box.hidden = true;
      panels[i].querySelectorAll('[aria-invalid]').forEach(f => f.removeAttribute('aria-invalid'));
      try {
        sections[i].read(panels[i], state);
        failed.delete(sections[i].key);
        return true;
      } catch (err) {
        failed.add(sections[i].key);
        if (open) {
          go(i, false);
          showError(i, err);
        } else {
          box.textContent = err.message;
          box.hidden = false;
        }
        return false;
      }
    }

    function go(i, focusTitle = true) {
      current = i;
      reached = Math.max(reached, i);
      if (creating && sections[i].key === 'review') renderReview();
      paint();
      if (focusTitle) {
        panels[i].querySelector('.sf-title').focus({ preventScroll: true });
        form.scrollIntoView({ block: 'start', behavior: 'smooth' });
      }
    }

    function renderReview() {
      const box = panels[current].querySelector('.sf-review');
      box.innerHTML = opts.sections.map((s, i) => `<div class="sf-review-item">
          <div class="sf-review-head"><span class="sf-review-title">${enc(s.title)}</span>
            <button class="btn btn-ghost btn-sm" type="button" data-go="${i}">Change</button></div>
          ${s.summary ? s.summary(state) : ''}
        </div>`).join('');
    }

    form.addEventListener('click', e => {
      const goTo = e.target.closest('[data-go]');
      if (goTo && !goTo.disabled) {
        const i = parseInt(goTo.dataset.go, 10);
        if (i === current) return;
        if (creating) {
          // In the wizard, moving forward checks the open section first; going back never does.
          if (i > current && !check(current)) return;
        } else {
          check(current, false); // marks a problem in the side list, but lets you look elsewhere
        }
        go(i);
        return;
      }
      const act = e.target.closest('[data-act]')?.dataset.act;
      if (act === 'back' && current > 0) go(current - 1);
      if (act === 'next' && check(current)) go(current + 1);
    });

    // Enter in a one-line field moves on (create) instead of submitting half a form. A section
    // that gives Enter its own meaning calls preventDefault in its own handler (set up in init).
    form.addEventListener('keydown', e => {
      if (e.key !== 'Enter' || e.defaultPrevented || !creating || !e.target.matches('input:not([type=checkbox]):not([type=radio])')) return;
      e.preventDefault();
      if (current < sections.length - 1 && check(current)) go(current + 1);
    });
    form.addEventListener('input', e => e.target.removeAttribute?.('aria-invalid'));

    form.addEventListener('submit', async e => {
      e.preventDefault();
      for (let i = 0; i < sections.length; i++) if (!check(i)) return;
      submitBtn.disabled = true;
      try {
        await opts.onSubmit(state);
      } catch (err) {
        submitBtn.disabled = false;
        // The server's message opens the section it is about, when the page can tell.
        const key = opts.errorSection && opts.errorSection(err.message);
        const found = key ? sections.findIndex(s => s.key === key) : -1;
        const i = found >= 0 ? found : current;
        if (i !== current) { failed.add(sections[i].key); go(i, false); }
        showError(i, err);
        panels[i].querySelector('.sf-error').scrollIntoView({ block: 'center', behavior: 'smooth' });
      }
    });

    paint();
    return { form, go, state };
  }

  return { mount, invalid };
})();
