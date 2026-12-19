// View 6: Containers & Compose — Stacks (split YAML + hidden-input .env), Containers, Images, Volumes, Networks, docker run converter.

import { keelAPI } from '../api.js';
import {
  esc,
  asArray,
  openModal,
  openDrawer,
  confirmDialog,
  toast,
  withBusy,
  formatBytes,
  badgeForStatus,
} from '../core/dom.js';
import { renderDiff, renderCommands, bindDiffControls } from '../core/diff.js';
import { icon } from '../icons.js';
import { cardHead, tabsBar, emptyState, splitEnvText } from '../core/widgets.js';

export async function mount(el, ctx) {
  const t = ctx.t;
  const allowed = ['stacks', 'containers', 'images', 'volumes', 'networks', 'import'];
  let tab = allowed.includes(ctx.route.params?.tab) ? ctx.route.params.tab : 'stacks';

  const render = async () => {
    el.innerHTML = `<div class="card">
      ${tabsBar(
        [
          { id: 'stacks', label: t('tabStacks'), icon: 'stacks' },
          { id: 'containers', label: t('tabContainers'), icon: 'services' },
          { id: 'images', label: t('tabImages'), icon: 'download' },
          { id: 'volumes', label: t('tabVolumes'), icon: 'files' },
          { id: 'networks', label: t('tabNetworks'), icon: 'topology' },
          { id: 'import', label: t('tabImportRun'), icon: 'code' },
        ],
        tab,
        'docker-tabs'
      )}
      <div id="docker-body"></div>
    </div>`;
    el.querySelectorAll('#docker-tabs .tab-btn').forEach((b) =>
      b.addEventListener('click', () => {
        tab = b.dataset.tab;
        render();
      })
    );
    const body = el.querySelector('#docker-body');
    if (tab === 'containers') await renderContainers(body, ctx, render);
    else if (tab === 'images') await renderImages(body, ctx, render);
    else if (tab === 'volumes') await renderVolumes(body, ctx, render);
    else if (tab === 'networks') await renderNetworks(body, ctx, render);
    else if (tab === 'import') renderConvertRun(body, ctx);
    else await renderStacks(body, ctx, render);
  };

  await render();
}

function openStackEditor(existing, ctx, initialYAML = '', initialEnv = {}, onSaved = null) {
  const t = ctx.t;
  const s = existing || {
    name: '',
    description: '',
    compose_yaml: initialYAML || 'services:\n  app:\n    image: nginx:alpine\n    ports:\n      - "127.0.0.1:8088:80"\n',
    env: initialEnv,
    enabled: true,
    auto_restart: true,
  };
  let envRows = Object.entries(s.env || {}).map(([k, v], i) => ({ id: i + 1, k, v: String(v ?? ''), masked: v === '********', reveal: false }));
  let rowSeq = envRows.length + 1;

  openDrawer({
    title: existing ? `${t('edit')}: ${s.name}` : t('quickNewStack'),
    size: 'xl',
    bodyHTML: `
      <div class="form-row">
        <div class="field"><label for="st-name">Stack ID</label><input class="input mono" id="st-name" value="${esc(s.name)}" ${existing ? 'readonly' : ''} placeholder="myapp" /></div>
        <div class="field"><label for="st-desc">Description</label><input class="input" id="st-desc" value="${esc(s.description || '')}" /></div>
      </div>
      <div class="editor-split">
        <div class="field">
          <label for="st-yaml">compose.yaml</label>
          <textarea class="textarea ta-lg" id="st-yaml">${esc(s.compose_yaml)}</textarea>
        </div>
        <div class="stack-v gap-sm">
          <div class="row-between">
            <label class="text-xs bold muted">.env</label>
            <div class="row gap-xs">
              <button type="button" class="btn btn-sm btn-ghost" id="env-paste">${esc(t('envBulkPaste'))}</button>
              <button type="button" class="btn btn-sm" id="env-add">${icon('plus', 12)}<span>${esc(t('envAddRow'))}</span></button>
            </div>
          </div>
          <div class="stack-v gap-sm" id="env-rows"></div>
        </div>
      </div>
      <div id="st-preview" class="mt-md"></div>
    `,
    footerHTML: `
      <button type="button" class="btn" id="st-prev-btn">${esc(t('previewDiff'))}</button>
      <button type="button" class="btn btn-primary" id="st-save-btn">${esc(t('save'))}</button>
    `,
    onMount: (root, close) => {
      const rowsEl = root.querySelector('#env-rows');
      const paintRows = () => {
        if (envRows.length === 0) {
          rowsEl.innerHTML = `<div class="text-xs subtle">-</div>`;
          return;
        }
        rowsEl.innerHTML = envRows
          .map(
            (r) => `<div class="env-row" data-eid="${r.id}">
              <input class="input mono text-xs" data-ek placeholder="KEY" value="${esc(r.k)}" />
              <input class="input mono text-xs" data-ev type="${r.reveal ? 'text' : 'password'}" placeholder="value" value="${esc(r.v)}" autocomplete="off" />
              <button type="button" class="btn btn-ghost btn-icon sm" data-eye aria-label="Reveal">${icon(r.reveal ? 'eyeOff' : 'eye', 14)}</button>
              <button type="button" class="btn btn-ghost btn-icon sm" data-rm aria-label="Remove">${icon('trash', 14)}</button>
            </div>`
          )
          .join('');
        rowsEl.querySelectorAll('.env-row').forEach((rowEl) => {
          const rid = Number(rowEl.dataset.eid);
          const item = envRows.find((x) => x.id === rid);
          if (!item) return;
          rowEl.querySelector('[data-ek]')?.addEventListener('input', (e) => { item.k = e.target.value; });
          rowEl.querySelector('[data-ev]')?.addEventListener('input', (e) => { item.v = e.target.value; item.masked = false; });
          rowEl.querySelector('[data-eye]')?.addEventListener('click', () => { item.reveal = !item.reveal; paintRows(); });
          rowEl.querySelector('[data-rm]')?.addEventListener('click', () => { envRows = envRows.filter((x) => x.id !== rid); paintRows(); });
        });
      };

      const readForm = () => {
        const env = {};
        for (const r of envRows) {
          const k = r.k.trim();
          if (k) env[k] = r.v;
        }
        return {
          name: root.querySelector('#st-name').value.trim(),
          description: root.querySelector('#st-desc').value.trim(),
          compose_yaml: root.querySelector('#st-yaml').value,
          env,
          enabled: true,
          auto_restart: true,
        };
      };

      root.querySelector('#env-add')?.addEventListener('click', () => {
        envRows.push({ id: rowSeq++, k: '', v: '', masked: false, reveal: true });
        paintRows();
      });
      root.querySelector('#env-paste')?.addEventListener('click', () => {
        openModal({
          title: t('envBulkPaste'),
          size: 'sm',
          bodyHTML: `<textarea class="textarea ta-md" id="bulk-env-ta" placeholder="KEY=VALUE"></textarea>`,
          footerHTML: `<button type="button" class="btn btn-primary" id="bulk-env-ok">${esc(t('apply'))}</button>`,
          onMount: (mRoot, mClose) => {
            mRoot.querySelector('#bulk-env-ok')?.addEventListener('click', () => {
              const parsed = splitEnvText(mRoot.querySelector('#bulk-env-ta').value);
              for (const [k, v] of Object.entries(parsed)) {
                const exist = envRows.find((r) => r.k === k);
                if (exist) { exist.v = v; exist.masked = false; }
                else envRows.push({ id: rowSeq++, k, v, masked: false, reveal: false });
              }
              paintRows();
              mClose();
            });
          },
        });
      });

      root.querySelector('#st-prev-btn')?.addEventListener('click', (e) =>
        withBusy(e.currentTarget, async () => {
          try {
            const p = await keelAPI.previewStack(readForm(), existing ? 'update' : 'create');
            const box = root.querySelector('#st-preview');
            box.innerHTML = `<div class="stack-v">${renderDiff(p.diff, { path: p.target_path || '' })}${renderCommands(p.equivalent_commands, '', { dryRun: p.dry_run })}</div>`;
            bindDiffControls(box);
          } catch (err) { toast(err.message, 'error'); }
        })
      );

      root.querySelector('#st-save-btn')?.addEventListener('click', (e) =>
        withBusy(e.currentTarget, async () => {
          try {
            const payload = readForm();
            await keelAPI.saveStack(payload, Boolean(existing));
            toast(payload.name, 'ok');
            close();
            if (onSaved) onSaved(); else ctx.refresh();
          } catch (err) { toast(err.message, 'error'); }
        })
      );

      paintRows();
    },
  });
}

async function renderStacks(body, ctx, reload) {
  const t = ctx.t;
  const stacks = asArray(await keelAPI.stacks(ctx.scope.signal));
  body.innerHTML = `
    ${cardHead({
      title: t('containersTitle'),
      subtitle: t('containersSub'),
      actionsHTML: `
        <button type="button" class="btn btn-sm" id="btn-go-import">${icon('code', 13)}<span>${esc(t('tabImportRun'))}</span></button>
        <button type="button" class="btn btn-primary btn-sm" id="btn-new-stack">${icon('plus', 13)}<span>${esc(t('quickNewStack'))}</span></button>
      `,
    })}
    <div class="card-body">
      ${
        stacks.length === 0
          ? emptyState({ iconName: 'stacks', title: t('stacksEmpty'), ctaLabel: t('quickNewStack'), ctaAttr: 'id="empty-new-stack"' })
          : `<div class="stack-list">${stacks
              .map((st) => {
                const envKeys = Object.keys(st.env || {});
                const envChips =
                  envKeys.length === 0
                    ? `<span>${esc(t('stacksNoEnv'))}</span>`
                    : `${envKeys.slice(0, 4).map((k) => `<span class="badge mono">${esc(k)}=***</span>`).join('')}${envKeys.length > 4 ? `<span class="badge">${esc(t('stacksEnvKeys', { n: envKeys.length }))}</span>` : ''}`;
                return `<div class="stack-row">
                  <div class="stack-row-main">
                    <div class="stack-icon">${icon('stacks', 16)}</div>
                    <div class="stack-meta">
                      <div class="stack-title-row">
                        <strong class="mono">${esc(st.name)}</strong>
                        ${badgeForStatus(st.status)}
                        ${st.drifted ? '<span class="badge warn">DRIFT</span>' : ''}
                        <span class="badge mono">${esc(st.compose_engine || 'compose')}</span>
                      </div>
                      ${st.description ? `<div class="stack-desc">${esc(st.description)}</div>` : ''}
                      <div class="stack-env-strip">${envChips}</div>
                    </div>
                  </div>
                  <div class="stack-row-actions">
                    <div class="seg-group" role="group" aria-label="${esc(st.name)}">
                      <button type="button" class="btn btn-sm" data-act-st="${esc(st.name)}" data-act="up">Up</button>
                      <button type="button" class="btn btn-sm" data-act-st="${esc(st.name)}" data-act="restart">Restart</button>
                      <button type="button" class="btn btn-sm" data-act-st="${esc(st.name)}" data-act="down">Down</button>
                    </div>
                    <button type="button" class="btn btn-sm" data-edit-st="${esc(st.name)}">${esc(t('edit'))}</button>
                    <button type="button" class="btn btn-sm" data-env-st="${esc(st.name)}">.env</button>
                    <button type="button" class="btn btn-sm" data-log-st="${esc(st.name)}">${esc(t('nav_logs'))}</button>
                    ${st.drifted ? `<button type="button" class="btn btn-sm btn-primary" data-adopt-st="${esc(st.name)}">${esc(t('adoptDrift'))}</button>` : ''}
                    <button type="button" class="btn btn-sm btn-danger" data-del-st="${esc(st.name)}">${esc(t('delete'))}</button>
                  </div>
                </div>`;
              })
              .join('')}</div>`
      }
    </div>
  `;

  body.querySelector('#btn-new-stack')?.addEventListener('click', () => openStackEditor(null, ctx, '', {}, reload));
  body.querySelector('#empty-new-stack')?.addEventListener('click', () => openStackEditor(null, ctx, '', {}, reload));
  body.querySelector('#btn-go-import')?.addEventListener('click', () => ctx.navigate('containers', { params: { tab: 'import' } }));
  body.querySelectorAll('[data-edit-st]').forEach((b) =>
    b.addEventListener('click', () => openStackEditor(stacks.find((s) => s.name === b.dataset.editSt), ctx, '', {}, reload))
  );
  body.querySelectorAll('[data-log-st]').forEach((b) =>
    b.addEventListener('click', () => ctx.navigate('logs', { params: { source: `stack:${b.dataset.logSt}` } }))
  );
  body.querySelectorAll('[data-env-st]').forEach((b) =>
    b.addEventListener('click', () =>
      withBusy(b, async () => {
        try {
          const env = await keelAPI.stackEnv(b.dataset.envSt);
          const text = Object.entries(env || {}).map(([k, v]) => `${k}=${v}`).join('\n') || '-';
          openModal({ title: `${b.dataset.envSt} .env`, size: 'sm', bodyHTML: `<pre class="code-block">${esc(text)}</pre>` });
        } catch (err) { toast(err.message, 'error'); }
      })
    )
  );
  body.querySelectorAll('[data-adopt-st]').forEach((b) =>
    b.addEventListener('click', () =>
      withBusy(b, async () => {
        try { await keelAPI.stackAdopt(b.dataset.adoptSt); toast(b.dataset.adoptSt, 'ok'); reload(); }
        catch (err) { toast(err.message, 'error'); }
      })
    )
  );
  body.querySelectorAll('[data-act-st]').forEach((b) =>
    b.addEventListener('click', () =>
      withBusy(b, async () => {
        try {
          const res = await keelAPI.stackAction(b.dataset.actSt, b.dataset.act);
          openDrawer({
            title: `${b.dataset.actSt} (${b.dataset.act})`,
            bodyHTML: `<div class="stack-v">${res.command ? renderCommands([res.command]) : ''}<pre class="code-block">${esc(res.output || 'OK')}</pre></div>`,
          });
        } catch (err) { toast(err.message, 'error'); }
      })
    )
  );
  body.querySelectorAll('[data-del-st]').forEach((b) =>
    b.addEventListener('click', async () => {
      const name = b.dataset.delSt;
      const ok = await confirmDialog({ title: t('confirmDeleteTitle', { name }), message: t('confirmDeleteReversible'), danger: true });
      if (!ok) return;
      withBusy(b, async () => {
        try { await keelAPI.deleteStack(name); toast(name, 'ok'); reload(); }
        catch (err) { toast(err.message, 'error'); }
      });
    })
  );
}

async function renderContainers(body, ctx, reload) {
  const t = ctx.t;
  const [listResp, df] = await Promise.all([
    keelAPI.dockerContainers(true, ctx.scope.signal).catch(() => []),
    keelAPI.dockerDF(ctx.scope.signal).catch(() => null),
  ]);
  const list = asArray(listResp);
  body.innerHTML = `
    ${cardHead({
      title: t('tabContainers'),
      subtitle: df ? `Images ${formatBytes(df.images_bytes || 0)} · Containers ${formatBytes(df.containers_bytes || 0)} · Volumes ${formatBytes(df.volumes_bytes || 0)}` : '',
      actionsHTML: `<button type="button" class="btn btn-sm btn-danger" id="dk-prune">${esc(t('dockerPrune'))}</button>`,
    })}
    <div class="table-wrap is-cards">
      <table class="responsive-table">
        <thead><tr><th>Name</th><th>Image</th><th>State</th><th>Ports</th><th></th></tr></thead>
        <tbody>
          ${
            list.length === 0
              ? `<tr><td colspan="5" class="empty-cell">${emptyState({ iconName: 'containers', title: t('dockerOfflineEmpty') })}</td></tr>`
              : list
                  .map(
                    (c) => `<tr>
                      <td class="col-primary mono fw-500">${esc(c.name || String(c.id || '').slice(0, 12))}</td>
                      <td class="mono text-xs truncate max-w-220" data-label="Image">${esc(c.image)}</td>
                      <td data-label="State">${badgeForStatus(c.state || c.status)}</td>
                      <td class="mono text-xs" data-label="Ports">${esc(c.ports || '-')}</td>
                      <td class="col-actions"><div class="table-actions">
                        <button type="button" class="btn btn-sm" data-cact="start" data-cid="${esc(c.id)}">${esc(t('svcStart'))}</button>
                        <button type="button" class="btn btn-sm" data-cact="restart" data-cid="${esc(c.id)}">${esc(t('svcRestart'))}</button>
                        <button type="button" class="btn btn-sm" data-cact="stop" data-cid="${esc(c.id)}">${esc(t('svcStop'))}</button>
                        <button type="button" class="btn btn-sm btn-ghost" data-cinsp="${esc(c.id)}">Inspect</button>
                      </div></td>
                    </tr>`
                  )
                  .join('')
          }
        </tbody>
      </table>
    </div>
  `;

  body.querySelector('#dk-prune')?.addEventListener('click', async (e) => {
    const ok = await confirmDialog({ title: t('dockerPrune'), message: t('confirmDeleteIrreversible'), danger: true });
    if (!ok) return;
    withBusy(e.currentTarget, async () => {
      try { await keelAPI.dockerPrune('all'); toast('OK', 'ok'); reload(); }
      catch (err) { toast(err.message, 'error'); }
    });
  });
  body.querySelectorAll('[data-cact]').forEach((b) =>
    b.addEventListener('click', () =>
      withBusy(b, async () => {
        try { await keelAPI.dockerContainerAction(b.dataset.cid, b.dataset.cact); toast('OK', 'ok'); reload(); }
        catch (err) { toast(err.message, 'error'); }
      })
    )
  );
  body.querySelectorAll('[data-cinsp]').forEach((b) =>
    b.addEventListener('click', () =>
      withBusy(b, async () => {
        try {
          const data = await keelAPI.dockerContainerInspect(b.dataset.cinsp);
          openDrawer({ title: b.dataset.cinsp.slice(0, 12), size: 'lg', bodyHTML: `<pre class="code-block">${esc(JSON.stringify(data, null, 2))}</pre>` });
        } catch (err) { toast(err.message, 'error'); }
      })
    )
  );
}

async function renderImages(body, ctx, reload) {
  const t = ctx.t;
  const list = asArray(await keelAPI.dockerImages(ctx.scope.signal).catch(() => []));
  body.innerHTML = `
    ${cardHead({
      title: t('tabImages'),
      actionsHTML: `<input class="input toolbar-search mono" id="img-ref" placeholder="nginx:alpine" /><button type="button" class="btn btn-primary btn-sm" id="img-pull">${icon('download', 13)}<span>Pull</span></button>`,
    })}
    <div class="table-wrap is-cards">
      <table class="responsive-table">
        <thead><tr><th>Repository:Tag</th><th>ID</th><th>Size</th><th></th></tr></thead>
        <tbody>
          ${
            list.length === 0
              ? `<tr><td colspan="4" class="empty-cell">${emptyState({ iconName: 'download', title: t('dockerOfflineEmpty') })}</td></tr>`
              : list
                  .map(
                    (img) => `<tr>
                      <td class="col-primary mono fw-500">${esc(img.repository || img.repo_tags?.[0] || '-')}${img.tag ? ':' + esc(img.tag) : ''}</td>
                      <td class="mono text-xs" data-label="ID">${esc(String(img.id || '').slice(0, 12))}</td>
                      <td class="num text-xs" data-label="Size">${formatBytes(img.size_bytes || img.size || 0)}</td>
                      <td class="col-actions"><button type="button" class="btn btn-sm btn-danger" data-irm="${esc(img.id)}">${esc(t('delete'))}</button></td>
                    </tr>`
                  )
                  .join('')
          }
        </tbody>
      </table>
    </div>
  `;
  body.querySelector('#img-pull')?.addEventListener('click', (e) => {
    const ref = body.querySelector('#img-ref').value.trim();
    if (!ref) return;
    withBusy(e.currentTarget, async () => {
      try { await keelAPI.dockerPullImage(ref); toast(ref, 'ok'); reload(); }
      catch (err) { toast(err.message, 'error'); }
    });
  });
  body.querySelectorAll('[data-irm]').forEach((b) =>
    b.addEventListener('click', async () => {
      const ok = await confirmDialog({ title: t('confirmDeleteTitle', { name: b.dataset.irm.slice(0, 12) }), message: t('confirmDeleteIrreversible'), danger: true });
      if (!ok) return;
      withBusy(b, async () => {
        try { await keelAPI.dockerRemoveImage(b.dataset.irm, false); toast('OK', 'ok'); reload(); }
        catch (err) { toast(err.message, 'error'); }
      });
    })
  );
}

async function renderVolumes(body, ctx, reload) {
  const t = ctx.t;
  const list = asArray(await keelAPI.dockerVolumes(ctx.scope.signal).catch(() => []));
  body.innerHTML = `
    ${cardHead({
      title: t('tabVolumes'),
      actionsHTML: `<button type="button" class="btn btn-primary btn-sm" id="vol-create">${icon('plus', 13)}<span>${esc(t('dockerCreateVolume'))}</span></button>`,
    })}
    <div class="table-wrap is-cards"><table class="responsive-table">
      <thead><tr><th>Name</th><th>Driver</th><th>Mountpoint</th><th></th></tr></thead>
      <tbody>${
        list.length === 0
          ? `<tr><td colspan="4" class="empty-cell">${emptyState({ iconName: 'files', title: t('dockerOfflineEmpty') })}</td></tr>`
          : list.map((v) => `<tr><td class="col-primary mono fw-500">${esc(v.name)}</td><td class="mono text-xs" data-label="Driver">${esc(v.driver || 'local')}</td><td class="mono text-xs truncate max-w-220" data-label="Mount">${esc(v.mountpoint || '-')}</td><td class="col-actions"><button type="button" class="btn btn-sm btn-danger" data-vrm="${esc(v.name)}">${esc(t('delete'))}</button></td></tr>`).join('')
      }</tbody>
    </table></div>
  `;
  body.querySelector('#vol-create')?.addEventListener('click', () => {
    openModal({
      title: t('dockerCreateVolume'),
      size: 'sm',
      bodyHTML: `<div class="field"><label>${esc(t('colName'))}</label><input class="input mono" id="nv-name" placeholder="app_data" /></div>`,
      footerHTML: `<button type="button" class="btn btn-primary" id="nv-go">${esc(t('create'))}</button>`,
      onMount: (root, close) => {
        root.querySelector('#nv-go')?.addEventListener('click', (e) =>
          withBusy(e.currentTarget, async () => {
            try { await keelAPI.dockerCreateVolume({ name: root.querySelector('#nv-name').value.trim(), driver: 'local' }); toast('OK', 'ok'); close(); reload(); }
            catch (err) { toast(err.message, 'error'); }
          })
        );
      },
    });
  });
  body.querySelectorAll('[data-vrm]').forEach((b) =>
    b.addEventListener('click', async () => {
      const ok = await confirmDialog({ title: t('confirmDeleteTitle', { name: b.dataset.vrm }), message: t('confirmDeleteIrreversible'), danger: true });
      if (!ok) return;
      withBusy(b, async () => {
        try { await keelAPI.dockerRemoveVolume(b.dataset.vrm); toast('OK', 'ok'); reload(); }
        catch (err) { toast(err.message, 'error'); }
      });
    })
  );
}

async function renderNetworks(body, ctx, reload) {
  const t = ctx.t;
  const list = asArray(await keelAPI.dockerNetworks(ctx.scope.signal).catch(() => []));
  body.innerHTML = `
    ${cardHead({
      title: t('tabNetworks'),
      actionsHTML: `<button type="button" class="btn btn-primary btn-sm" id="net-create">${icon('plus', 13)}<span>${esc(t('dockerCreateNetwork'))}</span></button>`,
    })}
    <div class="table-wrap is-cards"><table class="responsive-table">
      <thead><tr><th>Name</th><th>ID</th><th>Driver</th><th>Scope</th></tr></thead>
      <tbody>${
        list.length === 0
          ? `<tr><td colspan="4" class="empty-cell">${emptyState({ iconName: 'topology', title: t('dockerOfflineEmpty') })}</td></tr>`
          : list.map((n) => `<tr><td class="col-primary mono fw-500">${esc(n.name)}</td><td class="mono text-xs" data-label="ID">${esc(String(n.id || '').slice(0, 12))}</td><td class="mono text-xs" data-label="Driver">${esc(n.driver || '-')}</td><td class="mono text-xs" data-label="Scope">${esc(n.scope || '-')}</td></tr>`).join('')
      }</tbody>
    </table></div>
  `;
  body.querySelector('#net-create')?.addEventListener('click', () => {
    openModal({
      title: t('dockerCreateNetwork'),
      size: 'sm',
      bodyHTML: `<div class="field"><label>${esc(t('colName'))}</label><input class="input mono" id="nn-name" placeholder="app_net" /></div><div class="field"><label>Driver</label><select class="select" id="nn-drv"><option value="bridge">bridge</option><option value="overlay">overlay</option><option value="macvlan">macvlan</option><option value="ipvlan">ipvlan</option></select></div>`,
      footerHTML: `<button type="button" class="btn btn-primary" id="nn-go">${esc(t('create'))}</button>`,
      onMount: (root, close) => {
        root.querySelector('#nn-go')?.addEventListener('click', (e) =>
          withBusy(e.currentTarget, async () => {
            try { await keelAPI.dockerCreateNetwork({ name: root.querySelector('#nn-name').value.trim(), driver: root.querySelector('#nn-drv').value }); toast('OK', 'ok'); close(); reload(); }
            catch (err) { toast(err.message, 'error'); }
          })
        );
      },
    });
  });
}

function renderConvertRun(body, ctx) {
  const t = ctx.t;
  body.innerHTML = `
    ${cardHead({ title: t('convertRunTitle') })}
    <div class="card-body stack-v">
      <textarea class="textarea ta-sm" id="run-cmd" placeholder="docker run -d --name redis -p 127.0.0.1:6379:6379 --restart unless-stopped redis:7-alpine"></textarea>
      <div class="row"><button type="button" class="btn btn-primary" id="run-convert-btn">${esc(t('convertRunBtn'))}</button></div>
      <div id="run-convert-out"></div>
    </div>
  `;
  body.querySelector('#run-convert-btn')?.addEventListener('click', (e) =>
    withBusy(e.currentTarget, async () => {
      try {
        const res = await keelAPI.dockerConvert(body.querySelector('#run-cmd').value);
        const out = body.querySelector('#run-convert-out');
        out.innerHTML = `<div class="stack-v">
          ${asArray(res.warnings).map((w) => `<div class="badge warn">${esc(w)}</div>`).join('')}
          <pre class="code-block">${esc(res.compose_yaml || '')}</pre>
          <div class="row"><button type="button" class="btn btn-primary btn-sm" id="open-draft">${esc(t('quickNewStack'))}</button></div>
        </div>`;
        out.querySelector('#open-draft')?.addEventListener('click', () => openStackEditor(null, ctx, res.compose_yaml || '', res.env || {}));
      } catch (err) { toast(err.message, 'error'); }
    })
  );
}
