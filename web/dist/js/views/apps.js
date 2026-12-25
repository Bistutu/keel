// View 7: Offline App Store - 24 curated Compose templates with live YAML preview -> Plan or Deploy.

import { keelAPI } from '../api.js';
import { tp } from '../i18n.js';
import { esc, asArray, formModal, toast, withBusy, setFieldError } from '../core/dom.js';
import { renderDiff, bindDiffControls } from '../core/diff.js';
import { icon } from '../icons.js';
import { emptyState, errorCard, skeletonView } from '../core/widgets.js';

const CATEGORY_FALLBACK_KEYS = {
  database: 'nav_databases',
  security: 'nav_security',
  automation: 'nav_automation',
  web: 'sitesTitle',
  monitoring: 'nav_overview',
  dev: 'tabImportRun',
  infra: 'nav_containers',
  storage: 'tabVolumes',
  messaging: 'alerts.channelsTab',
  productivity: 'appsTitle',
};

function categoryLabel(cat, t) {
  const key = `apps.cat_${cat}`;
  const localized = t(key);
  if (localized !== key) return localized;
  const fb = CATEGORY_FALLBACK_KEYS[String(cat || '').toLowerCase()];
  if (fb) {
    const fbVal = t(fb);
    if (fbVal !== fb) return fbVal;
  }
  return cat || t('apps.categoryLabel');
}

function generateSecret(length = 24) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  const bytes = new Uint8Array(length);
  if (typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function') {
    crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < length; i++) bytes[i] = Math.floor(Math.random() * 256);
  }
  let out = '';
  for (let i = 0; i < length; i++) out += alphabet[bytes[i] % alphabet.length];
  return out;
}

export async function mount(el, ctx) {
  const t = ctx.t;
  let category = '';
  let query = '';
  let composing = false;
  let allApps = [];
  let categories = [];
  const lang = ctx.lang ? ctx.lang() : 'zh';

  // Render static chrome once so filtering/search never destroys input focus or Chinese IME composition.
  el.innerHTML = `
    <div class="page-header">
      <div>
        <h1 class="page-title">${esc(t('appsTitle'))}</h1>
        <p class="page-subtitle">${esc(t('pageSub_apps'))}</p>
      </div>
      <div class="page-actions">
        <span class="badge" id="app-count" hidden></span>
        <input class="input toolbar-search" id="app-q" value="${esc(query)}" placeholder="${esc(t('apps.searchPlaceholder'))}" aria-label="${esc(t('apps.searchPlaceholder'))}" />
      </div>
    </div>
    <div class="row gap-sm" id="app-cats"></div>
    <div id="app-grid-wrap">${skeletonView('cards')}</div>
  `;

  const countEl = el.querySelector('#app-count');
  const qInput = el.querySelector('#app-q');
  const catsEl = el.querySelector('#app-cats');
  const gridWrap = el.querySelector('#app-grid-wrap');

  const openWizard = (app) => {
    const fields = asArray(app.fields);
    const firstInputField = fields.find((f) => f.type !== 'bool');
    const bodyHTML = `<div class="stack-v">
      <div class="text-base-sm muted">${esc(app.description || app.summary || '')}</div>
      <div class="row">
        ${app.version ? `<span class="badge">${esc(t('apps.versionLabel'))}: ${esc(app.version)}</span>` : ''}
        ${app.category ? `<span class="badge info">${esc(categoryLabel(app.category, t))}</span>` : ''}
        ${app.image ? `<span class="badge mono">${esc(app.image)}</span>` : ''}
      </div>
      ${fields
        .map((f) => {
          const fid = `aw-${f.key}`;
          const reqAttr = f.required ? ' data-freq="1"' : '';
          if (f.type === 'bool') {
            return `<div class="field"><label class="checkbox"><input type="checkbox" id="${esc(fid)}" data-fkey="${esc(f.key)}" data-ftype="bool"${String(f.default) === 'true' ? ' checked' : ''} /> ${esc(f.label || f.key)}</label>${f.help ? `<span class="field-hint">${esc(f.help)}</span>` : ''}</div>`;
          }
          if (f.type === 'select') {
            return `<div class="field"><label for="${esc(fid)}">${esc(f.label || f.key)}</label><select class="select" id="${esc(fid)}" data-fkey="${esc(f.key)}"${reqAttr}>${asArray(f.options).map((opt) => `<option value="${esc(opt)}"${opt === f.default ? ' selected' : ''}>${esc(opt)}</option>`).join('')}</select>${f.help ? `<span class="field-hint">${esc(f.help)}</span>` : ''}</div>`;
          }
          if (f.secret || f.type === 'password') {
            return `<div class="field">
              <label for="${esc(fid)}">${esc(f.label || f.key)}${f.required ? ' *' : ''}</label>
              <div class="term-bar">
                <input class="input mono term-input" id="${esc(fid)}" data-fkey="${esc(f.key)}"${reqAttr} type="password" value="${esc(f.default || '')}" placeholder="${esc(t('apps.secretPlaceholder'))}" autocomplete="new-password" />
                <button type="button" class="btn btn-sm" data-gen-secret="${esc(f.key)}">${icon('refresh', 12)}<span>${esc(t('apps.generateSecret'))}</span></button>
              </div>
              ${f.help ? `<span class="field-hint">${esc(f.help)}</span>` : ''}
            </div>`;
          }
          return `<div class="field"><label for="${esc(fid)}">${esc(f.label || f.key)}${f.required ? ' *' : ''}</label><input class="input ${f.type === 'port' ? 'mono' : ''}" id="${esc(fid)}" data-fkey="${esc(f.key)}"${reqAttr} type="${f.type === 'port' ? 'number' : 'text'}" value="${esc(f.default || '')}" placeholder="${esc(f.help || '')}" autocomplete="off" />${f.help ? `<span class="field-hint">${esc(f.help)}</span>` : ''}</div>`;
        })
        .join('')}
      <div class="field mt-sm">
        <label class="checkbox">
          <input type="checkbox" id="aw-start-after" checked />
          <span>${esc(t('apps.startAfter'))}</span>
        </label>
        <span class="field-hint">${esc(t('apps.startAfterHint'))}</span>
      </div>
      <div id="aw-preview"></div>
    </div>`;

    const readValues = (form) => {
      const vals = {};
      form.querySelectorAll('[data-fkey]').forEach((inp) => {
        vals[inp.dataset.fkey] = inp.dataset.ftype === 'bool' ? String(inp.checked) : inp.value.trim();
      });
      return vals;
    };

    const validateFields = (form, setErr) => {
      let ok = true;
      let firstBad = null;
      form.querySelectorAll('[data-freq="1"]').forEach((inp) => {
        if (!String(inp.value || '').trim()) {
          setErr(inp, t('common.required'));
          if (!firstBad) firstBad = inp;
          ok = false;
        }
      });
      if (firstBad) firstBad.focus();
      return ok;
    };

    formModal({
      title: app.name || app.id,
      size: 'lg',
      drawer: true,
      submitLabel: t('apps.deployBtn'),
      cancelLabel: t('common.cancel'),
      initialFocus: firstInputField ? `[data-fkey="${firstInputField.key}"]` : '#aw-start-after',
      bodyHTML,
      onOpen: ({ form, close, setFieldError: setErr }) => {
        form.querySelectorAll('[data-gen-secret]').forEach((btn) => {
          btn.addEventListener('click', () => {
            const key = btn.dataset.genSecret;
            const target = [...form.querySelectorAll('[data-fkey]')].find((inp) => inp.dataset.fkey === key);
            if (!target) return;
            target.value = generateSecret(24);
            target.type = 'text';
            setFieldError(target, '');
            toast(t('apps.generateSecret'), 'ok');
          });
        });

        const foot = form.querySelector('.form-modal-actions');
        const submitBtn = foot?.querySelector('[data-fm-submit]');
        if (foot && submitBtn) {
          const prevBtn = document.createElement('button');
          prevBtn.type = 'button';
          prevBtn.className = 'btn';
          prevBtn.id = 'aw-prev';
          prevBtn.textContent = t('apps.previewBtn');

          const planBtn = document.createElement('button');
          planBtn.type = 'button';
          planBtn.className = 'btn';
          planBtn.id = 'aw-plan';
          planBtn.textContent = t('apps.proposeBtn');

          foot.insertBefore(prevBtn, submitBtn);
          foot.insertBefore(planBtn, submitBtn);

          prevBtn.addEventListener('click', () => {
            if (!validateFields(form, setErr)) return;
            withBusy(prevBtn, async () => {
              try {
                const p = await keelAPI.appPreview(app.id, readValues(form), lang);
                const box = form.querySelector('#aw-preview');
                box.innerHTML = `<div class="stack-v">${asArray(p.warnings).map((w) => `<span class="badge warn">${esc(w)}</span>`).join('')}${p.diff ? renderDiff(p.diff) : ''}<pre class="code-block">${esc(p.compose_yaml || '')}</pre></div>`;
                bindDiffControls(box);
              } catch (err) { toast(err.message, 'error'); }
            });
          });

          planBtn.addEventListener('click', () => {
            if (!validateFields(form, setErr)) return;
            withBusy(planBtn, async () => {
              try {
                await keelAPI.appDeploy(app.id, readValues(form), 'plan', lang, false);
                toast(t('apps.proposed'), 'ok');
                close();
                ctx.navigate('plans');
              } catch (err) { toast(err.message, 'error'); }
            });
          });
        }
      },
      onSubmit: async ({ form, setFieldError: setErr }) => {
        if (!validateFields(form, setErr)) return false;
        const startAfter = Boolean(form.querySelector('#aw-start-after')?.checked);
        await keelAPI.appDeploy(app.id, readValues(form), 'apply', lang, startAfter);
        const label = app.name || app.id;
        toast(startAfter ? t('apps.deployedStarted', { name: label }) : t('apps.deployedStopped', { name: label }), 'ok');
        ctx.navigate('containers');
        return true;
      },
    });
  };

  const renderCategories = () => {
    if (!catsEl) return;
    catsEl.innerHTML = `
      <button type="button" class="btn btn-sm${category === '' ? ' btn-primary' : ''}" data-cat="">${esc(t('apps.categoryAll'))}</button>
      ${categories.map((c) => `<button type="button" class="btn btn-sm${category === c ? ' btn-primary' : ''}" data-cat="${esc(c)}">${esc(categoryLabel(c, t))}</button>`).join('')}
    `;
  };

  const syncCategoryButtons = () => {
    catsEl?.querySelectorAll('[data-cat]').forEach((b) => {
      b.classList.toggle('btn-primary', (b.dataset.cat || '') === category);
    });
  };

  const renderGrid = () => {
    const q = query.trim().toLowerCase();
    const list = allApps.filter((a) => {
      if (category && a.category !== category) return false;
      if (!q) return true;
      return `${a.id} ${a.name} ${a.summary} ${a.category} ${categoryLabel(a.category, t)}`.toLowerCase().includes(q);
    });

    if (countEl) {
      countEl.hidden = false;
      countEl.textContent = tp(list.length, 'appsCount_one', 'appsCount_other', { count: list.length }, lang);
    }
    syncCategoryButtons();

    if (list.length === 0) {
      gridWrap.innerHTML = `<div class="card">${emptyState({
        iconName: 'apps',
        title: t('apps.noMatch'),
        ctaLabel: category || query ? t('apps.resetFilter') : '',
        ctaAttr: 'id="app-reset-filter"',
      })}</div>`;
      return;
    }

    gridWrap.innerHTML = `<div class="app-grid">${list
      .map(
        (a) => `<div class="app-card">
          <div class="row-between">
            <strong>${esc(a.name || a.id)}</strong>
            <span class="badge">${esc(categoryLabel(a.category || '', t))}</span>
          </div>
          <div class="text-sm muted">${esc(a.summary || '')}</div>
          <div class="spacer"></div>
          <div class="row-between mt-sm">
            <span class="mono text-xs subtle truncate max-w-160" title="${esc(a.image || '')}">${esc(a.image || '')}</span>
            <button type="button" class="btn btn-primary btn-sm" data-open-app="${esc(a.id)}">${icon('plus', 12)}<span>${esc(t('apps.deployBtn'))}</span></button>
          </div>
        </div>`
      )
      .join('')}</div>`;
  };

  const loadApps = async () => {
    if (gridWrap) gridWrap.innerHTML = skeletonView('cards');
    try {
      const appsResp = await keelAPI.apps('', '', lang, ctx.scope.signal);
      if (ctx.scope.signal.aborted) return;
      allApps = Array.isArray(appsResp) ? appsResp : asArray(appsResp?.apps);
      categories = asArray(appsResp?.categories).length
        ? asArray(appsResp.categories)
        : [...new Set(allApps.map((a) => a.category).filter(Boolean))].sort();
      renderCategories();
      renderGrid();
    } catch (err) {
      if (err?.name === 'AbortError' || ctx.scope.signal.aborted) return;
      if (countEl) countEl.hidden = true;
      if (gridWrap) {
        gridWrap.innerHTML = errorCard({ message: err.message, code: err.code, retryLabel: t('retry') });
        gridWrap.querySelector('[data-retry-view]')?.addEventListener('click', () => loadApps());
      }
    }
  };

  qInput?.addEventListener('compositionstart', () => { composing = true; });
  qInput?.addEventListener('compositionend', (e) => {
    composing = false;
    query = e.target.value;
    renderGrid();
  });
  qInput?.addEventListener('input', (e) => {
    query = e.target.value;
    if (!composing) renderGrid();
  });
  catsEl?.addEventListener('click', (e) => {
    const btn = e.target.closest('[data-cat]');
    if (!btn) return;
    category = btn.dataset.cat || '';
    renderGrid();
  });
  gridWrap?.addEventListener('click', (e) => {
    if (e.target.closest('#app-reset-filter')) {
      category = '';
      query = '';
      if (qInput) qInput.value = '';
      renderGrid();
      return;
    }
    const openBtn = e.target.closest('[data-open-app]');
    if (openBtn) {
      const found = allApps.find((x) => x.id === openBtn.dataset.openApp);
      if (found) openWizard(found);
    }
  });

  await loadApps();
}
