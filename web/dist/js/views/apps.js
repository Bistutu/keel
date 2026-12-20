// View 7: Offline App Store - 24 curated Compose templates with live YAML preview -> Plan or Deploy.

import { keelAPI } from '../api.js';
import { esc, asArray, openDrawer, toast, withBusy } from '../core/dom.js';
import { renderDiff, bindDiffControls } from '../core/diff.js';
import { icon } from '../icons.js';
import { emptyState } from '../core/widgets.js';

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
  const tp = typeof t.p === 'function' ? t.p : (n, _one, other, v) => t(other, v);
  let category = '';
  let query = '';
  let composing = false;
  const lang = ctx.lang ? ctx.lang() : 'zh';
  const appsResp = await keelAPI.apps('', '', lang, ctx.scope.signal).catch(() => null);
  const allApps = Array.isArray(appsResp) ? appsResp : asArray(appsResp?.apps);
  const categories = asArray(appsResp?.categories).length
    ? asArray(appsResp.categories)
    : [...new Set(allApps.map((a) => a.category).filter(Boolean))].sort();

  const openWizard = (app) => {
    const fields = asArray(app.fields);
    const bodyHTML = `<div class="stack-v">
      <div class="text-base-sm muted">${esc(app.description || app.summary || '')}</div>
      <div class="row">
        ${app.version ? `<span class="badge">${esc(t('apps.versionLabel'))}: ${esc(app.version)}</span>` : ''}
        ${app.category ? `<span class="badge info">${esc(categoryLabel(app.category, t))}</span>` : ''}
        ${app.image ? `<span class="badge mono">${esc(app.image)}</span>` : ''}
      </div>
      <form id="app-wiz-form" novalidate>
        ${fields
          .map((f) => {
            const fid = `aw-${f.key}`;
            if (f.type === 'bool') {
              return `<div class="field"><label class="checkbox"><input type="checkbox" id="${esc(fid)}" data-fkey="${esc(f.key)}" data-ftype="bool"${String(f.default) === 'true' ? ' checked' : ''} /> ${esc(f.label || f.key)}</label>${f.help ? `<span class="field-hint">${esc(f.help)}</span>` : ''}</div>`;
            }
            if (f.type === 'select') {
              return `<div class="field"><label for="${esc(fid)}">${esc(f.label || f.key)}</label><select class="select" id="${esc(fid)}" data-fkey="${esc(f.key)}">${asArray(f.options).map((opt) => `<option value="${esc(opt)}"${opt === f.default ? ' selected' : ''}>${esc(opt)}</option>`).join('')}</select>${f.help ? `<span class="field-hint">${esc(f.help)}</span>` : ''}</div>`;
            }
            if (f.secret || f.type === 'password') {
              return `<div class="field">
                <label for="${esc(fid)}">${esc(f.label || f.key)}${f.required ? ' *' : ''}</label>
                <div class="term-bar">
                  <input class="input mono term-input" id="${esc(fid)}" data-fkey="${esc(f.key)}" type="password" value="${esc(f.default || '')}" placeholder="${esc(t('apps.secretPlaceholder'))}" autocomplete="new-password" />
                  <button type="button" class="btn btn-sm" data-gen-secret="${esc(fid)}">${icon('refresh', 12)}<span>${esc(t('apps.generateSecret'))}</span></button>
                </div>
                ${f.help ? `<span class="field-hint">${esc(f.help)}</span>` : ''}
              </div>`;
            }
            return `<div class="field"><label for="${esc(fid)}">${esc(f.label || f.key)}${f.required ? ' *' : ''}</label><input class="input ${f.type === 'port' ? 'mono' : ''}" id="${esc(fid)}" data-fkey="${esc(f.key)}" type="${f.type === 'port' ? 'number' : 'text'}" value="${esc(f.default || '')}" placeholder="${esc(f.help || '')}" autocomplete="off" />${f.help ? `<span class="field-hint">${esc(f.help)}</span>` : ''}</div>`;
          })
          .join('')}
        <div class="field mt-sm">
          <label class="checkbox">
            <input type="checkbox" id="aw-start-after" checked />
            <span>${esc(t('apps.startAfter'))}</span>
          </label>
          <span class="field-hint">${esc(t('apps.startAfterHint'))}</span>
        </div>
      </form>
      <div id="aw-preview"></div>
    </div>`;

    openDrawer({
      title: app.name || app.id,
      size: 'lg',
      bodyHTML,
      footerHTML: `
        <button type="button" class="btn" id="aw-prev">${esc(t('apps.previewBtn'))}</button>
        <button type="button" class="btn" id="aw-plan">${esc(t('apps.proposeBtn'))}</button>
        <button type="button" class="btn btn-primary" id="aw-deploy">${esc(t('apps.deployBtn'))}</button>
      `,
      onMount: (root, close) => {
        const readValues = () => {
          const vals = {};
          root.querySelectorAll('[data-fkey]').forEach((inp) => {
            vals[inp.dataset.fkey] = inp.dataset.ftype === 'bool' ? String(inp.checked) : inp.value.trim();
          });
          return vals;
        };

        root.querySelectorAll('[data-gen-secret]').forEach((btn) => {
          btn.addEventListener('click', () => {
            const target = root.querySelector(`#${CSS.escape(btn.dataset.genSecret)}`);
            if (!target) return;
            target.value = generateSecret(24);
            target.type = 'text';
            toast(t('apps.generateSecret'), 'ok');
          });
        });

        root.querySelector('#aw-prev')?.addEventListener('click', (e) =>
          withBusy(e.currentTarget, async () => {
            try {
              const p = await keelAPI.appPreview(app.id, readValues(), lang);
              const box = root.querySelector('#aw-preview');
              box.innerHTML = `<div class="stack-v">${asArray(p.warnings).map((w) => `<span class="badge warn">${esc(w)}</span>`).join('')}${p.diff ? renderDiff(p.diff) : ''}<pre class="code-block">${esc(p.compose_yaml || '')}</pre></div>`;
              bindDiffControls(box);
            } catch (err) { toast(err.message, 'error'); }
          })
        );

        const submit = (mode, btn) =>
          withBusy(btn, async () => {
            const startAfter = mode === 'apply' ? Boolean(root.querySelector('#aw-start-after')?.checked) : false;
            try {
              await keelAPI.appDeploy(app.id, readValues(), mode, lang, startAfter);
              const label = app.name || app.id;
              if (mode === 'plan') toast(t('apps.proposed'), 'ok');
              else if (startAfter) toast(t('apps.deployedStarted', { name: label }), 'ok');
              else toast(t('apps.deployedStopped', { name: label }), 'ok');
              close();
              ctx.navigate(mode === 'plan' ? 'plans' : 'containers');
            } catch (err) { toast(err.message, 'error'); }
          });

        root.querySelector('#aw-plan')?.addEventListener('click', (e) => submit('plan', e.currentTarget));
        root.querySelector('#aw-deploy')?.addEventListener('click', (e) => submit('apply', e.currentTarget));
      },
    });
  };

  // Render static chrome once so filtering/search never destroys input focus or Chinese IME composition.
  el.innerHTML = `
    <div class="page-header">
      <div>
        <h1 class="page-title">${esc(t('appsTitle'))}</h1>
        <p class="page-subtitle">${esc(t('pageSub_apps'))}</p>
      </div>
      <div class="page-actions">
        <span class="badge" id="app-count"></span>
        <input class="input toolbar-search" id="app-q" value="${esc(query)}" placeholder="${esc(t('apps.searchPlaceholder'))}" aria-label="${esc(t('apps.searchPlaceholder'))}" />
      </div>
    </div>
    <div class="row gap-sm" id="app-cats">
      <button type="button" class="btn btn-sm btn-primary" data-cat="">${esc(t('apps.categoryAll'))}</button>
      ${categories.map((c) => `<button type="button" class="btn btn-sm" data-cat="${esc(c)}">${esc(categoryLabel(c, t))}</button>`).join('')}
    </div>
    <div id="app-grid-wrap"></div>
  `;

  const countEl = el.querySelector('#app-count');
  const qInput = el.querySelector('#app-q');
  const catsEl = el.querySelector('#app-cats');
  const gridWrap = el.querySelector('#app-grid-wrap');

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
      countEl.textContent = tp(list.length, 'appsCount_one', 'appsCount_other', { count: list.length });
    }
    syncCategoryButtons();

    if (list.length === 0) {
      gridWrap.innerHTML = `<div class="card">${emptyState({
        iconName: 'apps',
        title: t('apps.noMatch'),
        ctaLabel: category || query ? t('apps.resetFilter') : '',
        ctaAttr: 'id="app-reset-filter"',
      })}</div>`;
      gridWrap.querySelector('#app-reset-filter')?.addEventListener('click', () => {
        category = '';
        query = '';
        if (qInput) qInput.value = '';
        renderGrid();
      });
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

    gridWrap.querySelectorAll('[data-open-app]').forEach((b) =>
      b.addEventListener('click', () => {
        const found = allApps.find((x) => x.id === b.dataset.openApp);
        if (found) openWizard(found);
      })
    );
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
  catsEl?.querySelectorAll('[data-cat]').forEach((b) =>
    b.addEventListener('click', () => {
      category = b.dataset.cat || '';
      renderGrid();
    })
  );

  renderGrid();
}
