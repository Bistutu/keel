// View 7: Offline App Store — 16 curated Compose templates with live YAML preview -> Plan or Deploy.

import { keelAPI } from '../api.js';
import { esc, asArray, openDrawer, toast, withBusy } from '../core/dom.js';
import { renderDiff, bindDiffControls } from '../core/diff.js';
import { icon } from '../icons.js';
import { cardHead, emptyState } from '../core/widgets.js';

export async function mount(el, ctx) {
  const t = ctx.t;
  let category = '';
  let query = '';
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
      <div class="row">${app.image ? `<span class="badge mono">${esc(app.image)}</span>` : ''} ${asArray(app.arch).map((a) => `<span class="badge">${esc(a)}</span>`).join('')}</div>
      <form id="app-wiz-form">
        ${fields
          .map((f) => {
            const fid = `aw-${f.key}`;
            if (f.type === 'bool') {
              return `<div class="field"><label class="checkbox"><input type="checkbox" id="${esc(fid)}" data-fkey="${esc(f.key)}" data-ftype="bool"${String(f.default) === 'true' ? ' checked' : ''} /> ${esc(f.label || f.key)}</label>${f.help ? `<span class="field-hint">${esc(f.help)}</span>` : ''}</div>`;
            }
            if (f.type === 'select') {
              return `<div class="field"><label for="${esc(fid)}">${esc(f.label || f.key)}</label><select class="select" id="${esc(fid)}" data-fkey="${esc(f.key)}">${asArray(f.options).map((opt) => `<option value="${esc(opt)}"${opt === f.default ? ' selected' : ''}>${esc(opt)}</option>`).join('')}</select></div>`;
            }
            return `<div class="field"><label for="${esc(fid)}">${esc(f.label || f.key)}${f.required ? ' *' : ''}</label><input class="input ${f.type === 'port' || f.secret ? 'mono' : ''}" id="${esc(fid)}" data-fkey="${esc(f.key)}" type="${f.secret || f.type === 'password' ? 'password' : f.type === 'port' ? 'number' : 'text'}" value="${esc(f.default || '')}" placeholder="${esc(f.help || (f.secret ? t('appsGenSecret') : ''))}" autocomplete="off" />${f.help ? `<span class="field-hint">${esc(f.help)}</span>` : ''}</div>`;
          })
          .join('')}
      </form>
      <div id="aw-preview"></div>
    </div>`;

    openDrawer({
      title: app.name || app.id,
      size: 'lg',
      bodyHTML,
      footerHTML: `
        <button type="button" class="btn" id="aw-prev">${esc(t('previewDiff'))}</button>
        <button type="button" class="btn" id="aw-plan">${esc(t('appsPropose'))}</button>
        <button type="button" class="btn btn-primary" id="aw-deploy">${esc(t('appsDeploy'))}</button>
      `,
      onMount: (root, close) => {
        const readValues = () => {
          const vals = {};
          root.querySelectorAll('[data-fkey]').forEach((inp) => {
            vals[inp.dataset.fkey] = inp.dataset.ftype === 'bool' ? String(inp.checked) : inp.value.trim();
          });
          return vals;
        };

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
            try {
              await keelAPI.appDeploy(app.id, readValues(), mode, lang);
              toast(app.name || app.id, 'ok');
              close();
              ctx.navigate(mode === 'plan' ? 'plans' : 'containers');
            } catch (err) { toast(err.message, 'error'); }
          });

        root.querySelector('#aw-plan')?.addEventListener('click', (e) => submit('plan', e.currentTarget));
        root.querySelector('#aw-deploy')?.addEventListener('click', (e) => submit('apply', e.currentTarget));
      },
    });
  };

  const paint = () => {
    const q = query.trim().toLowerCase();
    const list = allApps.filter((a) => {
      if (category && a.category !== category) return false;
      if (!q) return true;
      return `${a.id} ${a.name} ${a.summary} ${a.category}`.toLowerCase().includes(q);
    });

    el.innerHTML = `
      <div class="card">
        ${cardHead({
          title: t('appsTitle'),
          subtitle: t('appsSub'),
          actionsHTML: `<input class="input toolbar-search" id="app-q" value="${esc(query)}" placeholder="${esc(t('search'))}..." />`,
        })}
        <div class="card-body stack-v">
          <div class="row">
            <button type="button" class="btn btn-sm${!category ? ' btn-primary' : ''}" data-cat="">${esc(t('all'))}</button>
            ${categories.map((c) => `<button type="button" class="btn btn-sm${category === c ? ' btn-primary' : ''}" data-cat="${esc(c)}">${esc(c)}</button>`).join('')}
          </div>
          ${
            list.length === 0
              ? emptyState({ iconName: 'apps', title: t('appsEmpty') })
              : `<div class="app-grid">${list
                  .map(
                    (a) => `<div class="app-card">
                      <div class="row-between">
                        <strong>${esc(a.name || a.id)}</strong>
                        <span class="badge">${esc(a.category || 'app')}</span>
                      </div>
                      <div class="text-sm muted">${esc(a.summary || '')}</div>
                      <div class="row gap-xs">${asArray(a.arch).map((ar) => `<span class="badge">${esc(ar)}</span>`).join('')}</div>
                      <div class="row-between mt-sm">
                        <span class="mono text-xs subtle truncate max-w-160">${esc(a.image || '')}</span>
                        <button type="button" class="btn btn-primary btn-sm" data-open-app="${esc(a.id)}">${icon('plus', 12)}<span>${esc(t('create'))}</span></button>
                      </div>
                    </div>`
                  )
                  .join('')}</div>`
          }
        </div>
      </div>
    `;

    el.querySelector('#app-q')?.addEventListener('input', (e) => {
      query = e.target.value;
      const pos = e.target.selectionStart;
      paint();
      const inp = el.querySelector('#app-q');
      if (inp) { inp.focus(); inp.setSelectionRange(pos, pos); }
    });
    el.querySelectorAll('[data-cat]').forEach((b) =>
      b.addEventListener('click', () => { category = b.dataset.cat; paint(); })
    );
    el.querySelectorAll('[data-open-app]').forEach((b) =>
      b.addEventListener('click', () => {
        const found = allApps.find((x) => x.id === b.dataset.openApp);
        if (found) openWizard(found);
      })
    );
  };

  paint();
}
