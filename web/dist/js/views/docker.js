// View 6: Containers & Compose - De-boxed header, underline tabs, live stats, editable .env, and structured inspect.

import { keelAPI } from '../api.js';
import {
  esc,
  asArray,
  openDrawer,
  formModal,
  confirmDialog,
  toast,
  withBusy,
  setFieldError,
  copyBtn,
  bindCopyHandlers,
  formatBytes,
  badgeForStatus,
  prefersReducedMotion,
} from '../core/dom.js';
import { syncTabParam } from '../core/router.js';
import { renderDiff, renderCommands, bindDiffControls } from '../core/diff.js';
import { icon } from '../icons.js';
import {
  cardHead,
  emptyState,
  errorCard,
  skeletonView,
  createOverflowMenu,
  splitEnvText,
} from '../core/widgets.js';

function triggerTabEnter(node) {
  if (!node || prefersReducedMotion()) return;
  node.classList.remove('view-enter');
  void node.offsetWidth;
  node.classList.add('view-enter');
  node.addEventListener('animationend', () => node.classList.remove('view-enter'), { once: true });
}

function renderStructuredInspect(data, t) {
  const obj = Array.isArray(data) ? data[0] : data;
  if (!obj || typeof obj !== 'object') {
    return `<pre class="code-block">${esc(typeof data === 'string' ? data : JSON.stringify(data, null, 2))}</pre>`;
  }
  const cfg = obj.Config || {};
  const state = obj.State || {};
  const hostCfg = obj.HostConfig || {};
  const netSettings = obj.NetworkSettings || {};
  const mounts = asArray(obj.Mounts).map((m) => `${m.Source || m.Name || ''} -> ${m.Destination || ''}`).filter(Boolean);
  const netNames = Object.keys(netSettings.Networks || {});
  const envCount = asArray(cfg.Env).length;
  const rows = [
    ['ID', String(obj.Id || '').slice(0, 12)],
    [t('docker.containerColName'), String(obj.Name || '').replace(/^\//, '')],
    [t('docker.containerColImage'), cfg.Image || obj.Image || '-'],
    [t('docker.containerColState'), state.Status || '-'],
    [t('docker.imageColCreated'), obj.Created || '-'],
    [t('docker.networkColName'), netNames.join(', ') || hostCfg.NetworkMode || '-'],
    [t('docker.volumeColMount'), mounts.join('\n') || '-'],
    [t('docker.stackEnv'), String(envCount)],
  ];
  return `<div class="stack-v">
    <div class="table-wrap"><table class="responsive-table">
      <tbody>${rows
        .map(([k, v]) => `<tr><td class="text-xs muted fw-500 nowrap">${esc(k)}</td><td class="mono text-xs col-full">${esc(v || '-')}</td></tr>`)
        .join('')}</tbody>
    </table></div>
    <details>
      <summary class="summary-btn">${esc(t('common.viewRaw'))}</summary>
      <pre class="code-block mt-sm">${esc(JSON.stringify(data, null, 2))}</pre>
    </details>
  </div>`;
}

export async function mount(el, ctx) {
  const t = ctx.t;
  const allowed = ['stacks', 'containers', 'images', 'volumes', 'networks', 'import'];
  const initialAction = String(ctx.route.params?.action || '').toLowerCase();
  let tab = allowed.includes(ctx.route.params?.tab) ? ctx.route.params.tab : 'stacks';
  let pendingNewStack = initialAction === 'new';
  if (pendingNewStack) {
    tab = 'stacks';
    syncTabParam('', { key: 'action' });
  }
  const tabs = [
    { id: 'stacks', label: t('tabStacks'), icon: 'stacks' },
    { id: 'containers', label: t('tabContainers'), icon: 'services' },
    { id: 'images', label: t('tabImages'), icon: 'download' },
    { id: 'volumes', label: t('tabVolumes'), icon: 'files' },
    { id: 'networks', label: t('tabNetworks'), icon: 'topology' },
    { id: 'import', label: t('tabImportRun'), icon: 'code' },
  ];

  el.innerHTML = `
    <div class="page-header">
      <div>
        <h1 class="page-title">${esc(t('containersTitle'))}</h1>
        <p class="page-subtitle">${esc(t('pageSub_containers'))}</p>
      </div>
      <div class="page-actions" id="docker-page-actions"></div>
    </div>
    <div class="tabs-underline" role="tablist" id="docker-tabs">
      ${tabs
        .map(
          (tb) => `<button type="button" class="tab-btn${tb.id === tab ? ' active' : ''}" role="tab" aria-selected="${tb.id === tab ? 'true' : 'false'}" data-tab="${esc(tb.id)}">${icon(tb.icon, 14)}<span>${esc(tb.label)}</span></button>`
        )
        .join('')}
    </div>
    <div id="docker-body"></div>
  `;

  const body = el.querySelector('#docker-body');
  const actionsEl = el.querySelector('#docker-page-actions');
  const tabCleanups = [];
  let renderGen = 0;

  const runTabCleanups = () => {
    while (tabCleanups.length) {
      const fn = tabCleanups.pop();
      try { fn(); } catch { /* ignore */ }
    }
  };
  ctx.scope.onCleanup(runTabCleanups);

  const registerTabCleanup = (fn) => {
    if (typeof fn === 'function') tabCleanups.push(fn);
  };

  const syncTabsUI = () => {
    el.querySelectorAll('#docker-tabs .tab-btn').forEach((b) => {
      const active = b.dataset.tab === tab;
      b.classList.toggle('active', active);
      b.setAttribute('aria-selected', active ? 'true' : 'false');
    });
  };

  const renderTab = async ({ animate = false, showSkeleton = false } = {}) => {
    const myGen = ++renderGen;
    runTabCleanups();
    syncTabParam(tab);
    syncTabsUI();
    if (showSkeleton && body && tab !== 'import') {
      body.innerHTML = skeletonView('table');
    }
    const reload = () => renderTab({ animate: false, showSkeleton: false });
    try {
      if (tab === 'containers') {
        await renderContainers(body, actionsEl, ctx, reload, registerTabCleanup);
      } else if (tab === 'images') {
        await renderImages(body, actionsEl, ctx, reload);
      } else if (tab === 'volumes') {
        await renderVolumes(body, actionsEl, ctx, reload);
      } else if (tab === 'networks') {
        await renderNetworks(body, actionsEl, ctx, reload);
      } else if (tab === 'import') {
        renderConvertRun(body, actionsEl, ctx);
      } else {
        const autoNew = pendingNewStack;
        pendingNewStack = false;
        await renderStacks(body, actionsEl, ctx, reload, { registerCleanup: registerTabCleanup, autoOpenNew: autoNew });
      }
      if (myGen !== renderGen || ctx.scope.signal.aborted) return;
      if (animate) triggerTabEnter(body);
    } catch (err) {
      if (err?.name === 'AbortError' || myGen !== renderGen || ctx.scope.signal.aborted) return;
      if (body) {
        body.innerHTML = errorCard({ message: err.message, code: err.code, retryLabel: t('retry') });
        body.querySelector('[data-retry-view]')?.addEventListener('click', () => renderTab({ animate: false, showSkeleton: true }));
      }
    }
  };

  el.querySelectorAll('#docker-tabs .tab-btn').forEach((b) =>
    b.addEventListener('click', () => {
      if (b.dataset.tab === tab) return;
      tab = b.dataset.tab;
      renderTab({ animate: true, showSkeleton: true });
    })
  );

  await renderTab({ animate: false, showSkeleton: false });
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

  const readForm = (form) => {
    const env = {};
    for (const r of envRows) {
      const k = r.k.trim();
      if (k) env[k] = r.v;
    }
    return {
      name: form.querySelector('#st-name').value.trim(),
      description: form.querySelector('#st-desc').value.trim(),
      compose_yaml: form.querySelector('#st-yaml').value,
      env,
      enabled: true,
      auto_restart: true,
    };
  };

  formModal({
    title: existing ? `${t('docker.stackEdit')}: ${s.name}` : t('docker.stackCreate'),
    size: 'xl',
    drawer: true,
    submitLabel: t('common.save'),
    cancelLabel: t('common.cancel'),
    initialFocus: existing ? '#st-desc' : '#st-name',
    bodyHTML: `
      <div class="form-grid">
        <div class="field"><label for="st-name">${esc(t('docker.stackName'))}</label><input class="input mono" id="st-name" value="${esc(s.name)}" ${existing ? 'readonly' : ''} placeholder="myapp" /></div>
        <div class="field"><label for="st-desc">${esc(t('common.summary'))}</label><input class="input" id="st-desc" value="${esc(s.description || '')}" /></div>
      </div>
      <div class="editor-split">
        <div class="field">
          <label for="st-yaml">${esc(t('docker.stackCompose'))}</label>
          <textarea class="textarea ta-lg" id="st-yaml">${esc(s.compose_yaml)}</textarea>
        </div>
        <div class="stack-v gap-sm">
          <div class="row-between">
            <label class="text-xs bold muted">${esc(t('docker.stackEnv'))}</label>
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
    onOpen: ({ form, setFieldError: setErr }) => {
      const rowsEl = form.querySelector('#env-rows');
      const paintRows = () => {
        if (envRows.length === 0) {
          rowsEl.innerHTML = `<div class="text-xs subtle">${esc(t('stacksNoEnv'))}</div>`;
          return;
        }
        rowsEl.innerHTML = envRows
          .map(
            (r) => `<div class="env-row" data-eid="${r.id}">
              <input class="input mono text-xs" data-ek placeholder="KEY" value="${esc(r.k)}" />
              <input class="input mono text-xs" data-ev type="${r.reveal ? 'text' : 'password'}" placeholder="VALUE" value="${esc(r.v)}" autocomplete="off" />
              <button type="button" class="btn btn-ghost btn-icon sm" data-eye aria-label="${esc(t('common.details'))}">${icon(r.reveal ? 'eyeOff' : 'eye', 14)}</button>
              <button type="button" class="btn btn-ghost btn-icon sm" data-rm aria-label="${esc(t('common.delete'))}">${icon('trash', 14)}</button>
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

      form.querySelector('#env-add')?.addEventListener('click', () => {
        envRows.push({ id: rowSeq++, k: '', v: '', masked: false, reveal: true });
        paintRows();
      });
      form.querySelector('#env-paste')?.addEventListener('click', () => {
        formModal({
          title: t('envBulkPaste'),
          size: 'sm',
          submitLabel: t('common.apply'),
          cancelLabel: t('common.cancel'),
          initialFocus: '#bulk-env-ta',
          bodyHTML: `<textarea class="textarea ta-md mono" id="bulk-env-ta" name="bulk_env" placeholder="KEY=VALUE"></textarea>`,
          onSubmit: ({ values }) => {
            const parsed = splitEnvText(values.bulk_env || '');
            for (const [k, v] of Object.entries(parsed)) {
              const exist = envRows.find((r) => r.k === k);
              if (exist) { exist.v = v; exist.masked = false; }
              else envRows.push({ id: rowSeq++, k, v, masked: false, reveal: false });
            }
            paintRows();
            return true;
          },
        });
      });

      const foot = form.querySelector('.form-modal-actions');
      const submitBtn = foot?.querySelector('[data-fm-submit]');
      if (foot && submitBtn) {
        const prevBtn = document.createElement('button');
        prevBtn.type = 'button';
        prevBtn.className = 'btn';
        prevBtn.id = 'st-prev-btn';
        prevBtn.textContent = t('previewDiff');
        foot.insertBefore(prevBtn, submitBtn);
        prevBtn.addEventListener('click', () => {
          const payload = readForm(form);
          if (!payload.name) {
            setErr(form.querySelector('#st-name'), t('common.required'));
            return;
          }
          withBusy(prevBtn, async () => {
            try {
              const p = await keelAPI.previewStack(payload, existing ? 'update' : 'create');
              const box = form.querySelector('#st-preview');
              box.innerHTML = `<div class="stack-v">${renderDiff(p.diff, { path: p.target_path || '' })}${renderCommands(p.equivalent_commands, '', { dryRun: p.dry_run })}</div>`;
              bindDiffControls(box);
            } catch (err) { toast(err.message, 'error'); }
          });
        });
      }

      paintRows();
    },
    onSubmit: async ({ form, setFieldError: setErr }) => {
      const payload = readForm(form);
      if (!payload.name) {
        setErr(form.querySelector('#st-name'), t('common.required'));
        return false;
      }
      await keelAPI.saveStack(payload, Boolean(existing));
      toast(t('common.saved'), 'ok');
      if (onSaved) onSaved(); else ctx.refresh();
      return true;
    },
  });
}

async function renderStacks(body, actionsEl, ctx, reload, { registerCleanup, autoOpenNew = false } = {}) {
  const t = ctx.t;
  const stacks = asArray(await keelAPI.stacks(ctx.scope.signal));
  if (ctx.scope.signal.aborted) return;

  const rowMenus = [];
  const destroyRowMenus = () => {
    while (rowMenus.length) {
      const m = rowMenus.pop();
      try { m.destroy(); } catch { /* ignore */ }
    }
  };
  if (typeof registerCleanup === 'function') registerCleanup(destroyRowMenus);

  if (actionsEl) {
    actionsEl.innerHTML = `<button type="button" class="btn btn-primary btn-sm" id="btn-new-stack">${icon('plus', 13)}<span>${esc(t('docker.stackCreate'))}</span></button>`;
  }

  body.innerHTML = stacks.length === 0
    ? `<div class="card">${emptyState({ iconName: 'stacks', title: t('stacksEmpty'), ctaLabel: t('docker.stackCreate'), ctaAttr: 'id="empty-new-stack"' })}</div>`
    : `<div class="stack-list">${stacks
        .map((st, idx) => {
          const envKeys = Object.keys(st.env || {});
          const envChips =
            envKeys.length === 0
              ? `<span>${esc(t('stacksNoEnv'))}</span>`
              : `${envKeys.slice(0, 4).map((k) => `<span class="badge mono">${esc(k)}=***</span>`).join('')}${envKeys.length > 4 ? `<span class="badge">${esc(t('stacksEnvKeys', { n: envKeys.length }))}</span>` : ''}`;
          const isRunning = ['running', 'active', 'healthy', 'up'].includes(String(st.status || '').toLowerCase());
          return `<div class="stack-row">
            <div class="stack-row-main">
              <div class="stack-icon">${icon('stacks', 16)}</div>
              <div class="stack-meta">
                <div class="stack-title-row">
                  <strong class="mono">${esc(st.name)}</strong>
                  ${badgeForStatus(st.status)}
                  ${st.drifted ? `<span class="badge warn">${esc(t('status.drifted'))}</span>` : ''}
                  <span class="badge mono">${esc(st.compose_engine || 'compose')}</span>
                </div>
                ${st.description ? `<div class="stack-desc">${esc(st.description)}</div>` : ''}
                <div class="stack-env-strip">${envChips}</div>
              </div>
            </div>
            <div class="stack-row-actions">
              <button type="button" class="btn btn-sm${isRunning ? '' : ' btn-primary'}" data-act-st="${esc(st.name)}" data-act="${isRunning ? 'down' : 'up'}">${esc(t(isRunning ? 'docker.stackDown' : 'docker.stackUp'))}</button>
              <button type="button" class="btn btn-sm btn-ghost" data-log-st="${esc(st.name)}">${esc(t('docker.stackLogs'))}</button>
              <button type="button" class="btn btn-sm" data-edit-st="${esc(st.name)}">${esc(t('common.edit'))}</button>
              <span data-stack-menu="${idx}"></span>
            </div>
          </div>`;
        })
        .join('')}</div>`;

  const openStackEnvModal = (st, busyTarget) =>
    withBusy(busyTarget, async () => {
      try {
        const env = await keelAPI.stackEnv(st.name);
        const text = Object.entries(env || {}).map(([k, v]) => `${k}=${v}`).join('\n');
        formModal({
          title: `${st.name} - ${t('docker.stackEnvEdit')}`,
          size: 'md',
          submitLabel: t('docker.stackEnvSave'),
          cancelLabel: t('common.cancel'),
          initialFocus: '#env-edit-ta',
          bodyHTML: `<div class="stack-v gap-sm">
            <div class="row-between">
              <span class="text-xs muted">KEY=VALUE</span>
              <span id="env-copy-slot"></span>
            </div>
            <textarea class="textarea ta-md mono" name="env_text" id="env-edit-ta" placeholder="KEY=VALUE">${esc(text)}</textarea>
          </div>`,
          onOpen: ({ form }) => {
            const slot = form.querySelector('#env-copy-slot');
            const ta = form.querySelector('#env-edit-ta');
            if (slot) slot.replaceChildren(copyBtn(() => (ta ? ta.value : text), t('common.copy')));
          },
          onSubmit: async ({ values }) => {
            const parsed = splitEnvText(values.env_text || '');
            await keelAPI.saveStack({
              name: st.name,
              description: st.description || '',
              compose_yaml: st.compose_yaml,
              env: parsed,
              enabled: st.enabled !== false,
              auto_restart: st.auto_restart !== false,
            }, true);
            toast(t('docker.stackEnvSaved'), 'ok');
            reload();
          },
        });
      } catch (err) { toast(err.message, 'error'); }
    });

  const adoptStack = (name, busyTarget) =>
    withBusy(busyTarget, async () => {
      try { await keelAPI.stackAdopt(name); toast(name, 'ok'); reload(); }
      catch (err) { toast(err.message, 'error'); }
    });

  const runStackAction = (name, act, busyTarget) =>
    withBusy(busyTarget, async () => {
      try {
        const res = await keelAPI.stackAction(name, act);
        openDrawer({
          title: `${name} (${act})`,
          bodyHTML: `<div class="stack-v">${res.command ? renderCommands([res.command]) : ''}<pre class="code-block">${esc(res.output || t('status.ok'))}</pre></div>`,
        });
        reload();
      } catch (err) { toast(err.message, 'error'); }
    });

  const deleteStack = async (name, busyTarget) => {
    const ok = await confirmDialog({ title: t('confirmDeleteTitle', { name }), message: t('confirmDeleteReversible'), danger: true });
    if (!ok) return;
    withBusy(busyTarget, async () => {
      try { await keelAPI.deleteStack(name); toast(t('common.deleted'), 'ok'); reload(); }
      catch (err) { toast(err.message, 'error'); }
    });
  };

  stacks.forEach((st, idx) => {
    const slot = body.querySelector(`[data-stack-menu="${idx}"]`);
    if (!slot) return;
    const isRunning = ['running', 'active', 'healthy', 'up'].includes(String(st.status || '').toLowerCase());
    let menuWrap = null;
    const getTrigger = () => menuWrap?.querySelector('.overflow-trigger') || null;
    const items = [];
    if (st.drifted) {
      items.push({ icon: 'check', label: t('docker.stackAdopt'), onClick: () => adoptStack(st.name, getTrigger()) });
    }
    if (isRunning) {
      items.push({ icon: 'play', label: t('docker.stackUp'), onClick: () => runStackAction(st.name, 'up', getTrigger()) });
    }
    items.push({ icon: 'refresh', label: t('docker.stackRestart'), onClick: () => runStackAction(st.name, 'restart', getTrigger()) });
    if (!isRunning) {
      items.push({ icon: 'stop', label: t('docker.stackDown'), onClick: () => runStackAction(st.name, 'down', getTrigger()) });
    }
    items.push(
      { icon: 'download', label: t('docker.stackPull'), onClick: () => runStackAction(st.name, 'pull', getTrigger()) },
      { icon: 'checkCircle', label: t('docker.stackValidate'), onClick: () => runStackAction(st.name, 'validate', getTrigger()) },
      { icon: 'key', label: t('docker.stackEnvEdit'), onClick: () => openStackEnvModal(st, getTrigger()) },
      { divider: true },
      { icon: 'trash', label: t('docker.stackDelete'), danger: true, onClick: () => deleteStack(st.name, getTrigger()) }
    );
    menuWrap = createOverflowMenu(items, { label: t('common.moreActions') });
    slot.replaceWith(menuWrap);
    rowMenus.push(menuWrap);
  });

  actionsEl?.querySelector('#btn-new-stack')?.addEventListener('click', () => openStackEditor(null, ctx, '', {}, reload));
  body.querySelector('#empty-new-stack')?.addEventListener('click', () => openStackEditor(null, ctx, '', {}, reload));
  body.querySelectorAll('[data-edit-st]').forEach((b) =>
    b.addEventListener('click', () => openStackEditor(stacks.find((s) => s.name === b.dataset.editSt), ctx, '', {}, reload))
  );
  body.querySelectorAll('[data-log-st]').forEach((b) =>
    b.addEventListener('click', () => ctx.navigate('logs', { params: { source: `stack:${b.dataset.logSt}` } }))
  );
  body.querySelectorAll('[data-act-st]').forEach((b) =>
    b.addEventListener('click', () => runStackAction(b.dataset.actSt, b.dataset.act, b))
  );

  if (autoOpenNew) {
    openStackEditor(null, ctx, '', {}, reload);
  }
}

async function renderContainers(body, actionsEl, ctx, reload, registerCleanup) {
  const t = ctx.t;
  const [listResp, df, statsResp] = await Promise.all([
    keelAPI.dockerContainers(true, ctx.scope.signal).catch(() => []),
    keelAPI.dockerDF(ctx.scope.signal).catch(() => null),
    keelAPI.dockerStats(ctx.scope.signal).catch(() => []),
  ]);
  if (ctx.scope.signal.aborted) return;
  const list = asArray(listResp);
  const statsMap = new Map();
  for (const st of asArray(statsResp)) {
    if (st?.id) statsMap.set(st.id, st);
    if (st?.name) statsMap.set(st.name, st);
  }

  const rowMenus = [];
  const destroyRowMenus = () => {
    while (rowMenus.length) {
      const m = rowMenus.pop();
      try { m.destroy(); } catch { /* ignore */ }
    }
  };
  if (typeof registerCleanup === 'function') registerCleanup(destroyRowMenus);

  if (actionsEl) {
    actionsEl.innerHTML = `<button type="button" class="btn btn-sm btn-danger" id="dk-prune">${esc(t('dockerPrune'))}</button>`;
  }

  const dfSubtitle = df
    ? t('docker.dfSummary', {
        images: df.images_size || '0 B',
        containers: df.containers_size || '0 B',
        volumes: df.volumes_size || '0 B',
      })
    : '';

  body.innerHTML = `<div class="card">
    ${dfSubtitle ? `<div class="card-head"><div class="card-sub">${esc(dfSubtitle)}</div></div>` : ''}
    <div class="table-wrap is-cards">
      <table class="responsive-table">
        <thead><tr>
          <th>${esc(t('docker.containerColName'))}</th>
          <th>${esc(t('docker.containerColImage'))}</th>
          <th>${esc(t('docker.containerColState'))}</th>
          <th>${esc(t('docker.containerColCPU'))}</th>
          <th>${esc(t('docker.containerColMem'))}</th>
          <th>${esc(t('docker.containerColPorts'))}</th>
          <th>${esc(t('common.actions'))}</th>
        </tr></thead>
        <tbody>
          ${
            list.length === 0
              ? `<tr><td colspan="7" class="empty-cell">${emptyState({ iconName: 'containers', title: t('dockerOfflineEmpty') })}</td></tr>`
              : list
                  .map((c, idx) => {
                    const st = statsMap.get(c.id) || statsMap.get(c.name) || c;
                    const cpuText = typeof st.cpu_percent === 'number' && st.cpu_percent > 0 ? `${st.cpu_percent.toFixed(1)}%` : '-';
                    const memText = st.mem_used_bytes ? formatBytes(st.mem_used_bytes) : '-';
                    const portsText = asArray(c.ports).join(', ') || '-';
                    const cState = String(c.state || '').toLowerCase();
                    const isRunning = cState === 'running';
                    const isPaused = cState === 'paused';
                    const primaryAct = isRunning ? 'stop' : isPaused ? 'unpause' : 'start';
                    const primaryLbl = isRunning
                      ? t('docker.containerStop')
                      : isPaused
                        ? t('docker.containerUnpause')
                        : t('docker.containerStart');
                    return `<tr>
                      <td class="col-primary mono fw-500">${esc(c.name || String(c.id || '').slice(0, 12))}</td>
                      <td class="mono text-xs truncate max-w-220" data-label="${esc(t('docker.containerColImage'))}">${esc(c.image)}</td>
                      <td data-label="${esc(t('docker.containerColState'))}">${badgeForStatus(c.state || c.status)}</td>
                      <td class="num text-xs" data-label="${esc(t('docker.containerColCPU'))}">${esc(cpuText)}</td>
                      <td class="num text-xs" data-label="${esc(t('docker.containerColMem'))}">${esc(memText)}</td>
                      <td class="mono text-xs col-full" data-label="${esc(t('docker.containerColPorts'))}">${esc(portsText)}</td>
                      <td class="col-actions"><div class="table-actions">
                        <button type="button" class="btn btn-sm${isRunning ? '' : ' btn-primary'}" data-cact="${primaryAct}" data-cid="${esc(c.id)}">${esc(primaryLbl)}</button>
                        <button type="button" class="btn btn-sm btn-ghost" data-clog="${esc(c.id)}">${esc(t('docker.containerLogs'))}</button>
                        <button type="button" class="btn btn-sm btn-ghost" data-cinsp="${esc(c.id)}">${esc(t('docker.containerInspect'))}</button>
                        <span data-container-menu="${idx}"></span>
                      </div></td>
                    </tr>`;
                  })
                  .join('')
          }
        </tbody>
      </table>
    </div>
  </div>`;

  const runContainerAction = (cid, act, busyTarget) =>
    withBusy(busyTarget, async () => {
      try { await keelAPI.dockerContainerAction(cid, act); toast(t('status.ok'), 'ok'); reload(); }
      catch (err) { toast(err.message, 'error'); }
    });

  const removeContainer = async (cid, cname, busyTarget) => {
    const ok = await confirmDialog({
      title: t('docker.containerRemove'),
      message: t('docker.containerRemoveConfirm', { name: cname }),
      danger: true,
    });
    if (!ok) return;
    withBusy(busyTarget, async () => {
      try { await keelAPI.dockerContainerAction(cid, 'remove'); toast(t('common.deleted'), 'ok'); reload(); }
      catch (err) { toast(err.message, 'error'); }
    });
  };

  list.forEach((c, idx) => {
    const slot = body.querySelector(`[data-container-menu="${idx}"]`);
    if (!slot) return;
    const cState = String(c.state || '').toLowerCase();
    const isRunning = cState === 'running';
    const isPaused = cState === 'paused';
    const cName = c.name || String(c.id || '').slice(0, 12);
    let menuWrap = null;
    const getTrigger = () => menuWrap?.querySelector('.overflow-trigger') || null;
    const items = [
      { icon: 'refresh', label: t('docker.containerRestart'), onClick: () => runContainerAction(c.id, 'restart', getTrigger()) },
    ];
    if (isRunning) {
      items.push({ icon: 'pause', label: t('docker.containerPause'), onClick: () => runContainerAction(c.id, 'pause', getTrigger()) });
    } else if (isPaused) {
      items.push({ icon: 'stop', label: t('docker.containerStop'), onClick: () => runContainerAction(c.id, 'stop', getTrigger()) });
    }
    items.push(
      { divider: true },
      { icon: 'trash', label: t('docker.containerRemove'), danger: true, onClick: () => removeContainer(c.id, cName, getTrigger()) }
    );
    menuWrap = createOverflowMenu(items, { label: t('common.moreActions') });
    slot.replaceWith(menuWrap);
    rowMenus.push(menuWrap);
  });

  actionsEl?.querySelector('#dk-prune')?.addEventListener('click', async (e) => {
    const btn = e.currentTarget;
    const ok = await confirmDialog({ title: t('dockerPrune'), message: t('docker.pruneConfirm'), danger: true });
    if (!ok) return;
    withBusy(btn, async () => {
      try { await keelAPI.dockerPrune('all'); toast(t('docker.prunedOk'), 'ok'); reload(); }
      catch (err) { toast(err.message, 'error'); }
    });
  });
  body.querySelectorAll('[data-clog]').forEach((b) =>
    b.addEventListener('click', () => ctx.navigate('logs', { params: { source: `container:${b.dataset.clog}` } }))
  );
  body.querySelectorAll('[data-cact]').forEach((b) =>
    b.addEventListener('click', () => runContainerAction(b.dataset.cid, b.dataset.cact, b))
  );
  body.querySelectorAll('[data-cinsp]').forEach((b) =>
    b.addEventListener('click', () =>
      withBusy(b, async () => {
        try {
          const data = await keelAPI.dockerContainerInspect(b.dataset.cinsp);
          openDrawer({ title: `${t('docker.containerInspect')}: ${b.dataset.cinsp.slice(0, 12)}`, size: 'lg', bodyHTML: renderStructuredInspect(data, t) });
        } catch (err) { toast(err.message, 'error'); }
      })
    )
  );
}

async function renderImages(body, actionsEl, ctx, reload) {
  const t = ctx.t;
  const list = asArray(await keelAPI.dockerImages(ctx.scope.signal).catch(() => []));
  if (ctx.scope.signal.aborted) return;
  if (actionsEl) {
    actionsEl.innerHTML = `<div class="toolbar-inline">
      <input class="input toolbar-search mono" id="img-ref" placeholder="${esc(t('docker.imagePullRef'))}" aria-label="${esc(t('docker.imagePullRef'))}" />
      <button type="button" class="btn btn-primary btn-sm" id="img-pull">${icon('download', 13)}<span>${esc(t('docker.imagePull'))}</span></button>
    </div>`;
  }

  body.innerHTML = `<div class="card">
    <div class="table-wrap is-cards">
      <table class="responsive-table">
        <thead><tr>
          <th>${esc(t('docker.imageColTag'))}</th>
          <th>${esc(t('docker.imageColID'))}</th>
          <th>${esc(t('docker.imageColSize'))}</th>
          <th>${esc(t('docker.imageColCreated'))}</th>
          <th>${esc(t('common.actions'))}</th>
        </tr></thead>
        <tbody>
          ${
            list.length === 0
              ? `<tr><td colspan="5" class="empty-cell">${emptyState({ iconName: 'download', title: t('dockerOfflineEmpty') })}</td></tr>`
              : list
                  .map(
                    (img) => `<tr>
                      <td class="col-primary mono fw-500">${esc(img.repository || img.repo_tags?.[0] || '-')}${img.tag ? ':' + esc(img.tag) : ''}</td>
                      <td class="mono text-xs" data-label="${esc(t('docker.imageColID'))}">${esc(String(img.id || '').slice(0, 12))}</td>
                      <td class="num text-xs" data-label="${esc(t('docker.imageColSize'))}">${esc(img.size || '-')}</td>
                      <td class="text-xs muted" data-label="${esc(t('docker.imageColCreated'))}">${esc(img.created_at || '-')}</td>
                      <td class="col-actions"><button type="button" class="btn btn-sm btn-danger" data-irm="${esc(img.id)}">${esc(t('docker.imageRemove'))}</button></td>
                    </tr>`
                  )
                  .join('')
          }
        </tbody>
      </table>
    </div>
  </div>`;
  const pullBtn = actionsEl?.querySelector('#img-pull');
  const pullRefIn = actionsEl?.querySelector('#img-ref');
  const doPull = () => {
    const ref = pullRefIn?.value.trim() || '';
    if (!ref) {
      if (pullRefIn) setFieldError(pullRefIn, t('common.required'));
      return;
    }
    withBusy(pullBtn, async () => {
      try { await keelAPI.dockerPullImage(ref); toast(ref, 'ok'); reload(); }
      catch (err) { toast(err.message, 'error'); }
    });
  };
  pullBtn?.addEventListener('click', doPull);
  pullRefIn?.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      doPull();
    }
  });
  body.querySelectorAll('[data-irm]').forEach((b) =>
    b.addEventListener('click', async () => {
      const ok = await confirmDialog({ title: t('confirmDeleteTitle', { name: b.dataset.irm.slice(0, 12) }), message: t('confirmDeleteIrreversible'), danger: true });
      if (!ok) return;
      withBusy(b, async () => {
        try { await keelAPI.dockerRemoveImage(b.dataset.irm, false); toast(t('common.deleted'), 'ok'); reload(); }
        catch (err) { toast(err.message, 'error'); }
      });
    })
  );
}

async function renderVolumes(body, actionsEl, ctx, reload) {
  const t = ctx.t;
  const list = asArray(await keelAPI.dockerVolumes(ctx.scope.signal).catch(() => []));
  if (ctx.scope.signal.aborted) return;
  if (actionsEl) {
    actionsEl.innerHTML = `<button type="button" class="btn btn-primary btn-sm" id="vol-create">${icon('plus', 13)}<span>${esc(t('docker.volumeCreate'))}</span></button>`;
  }

  body.innerHTML = `<div class="card">
    <div class="table-wrap is-cards"><table class="responsive-table">
      <thead><tr>
        <th>${esc(t('docker.volumeColName'))}</th>
        <th>${esc(t('docker.volumeColDriver'))}</th>
        <th>${esc(t('docker.volumeColMount'))}</th>
        <th>${esc(t('common.actions'))}</th>
      </tr></thead>
      <tbody>${
        list.length === 0
          ? `<tr><td colspan="4" class="empty-cell">${emptyState({ iconName: 'files', title: t('dockerOfflineEmpty') })}</td></tr>`
          : list.map((v) => `<tr><td class="col-primary mono fw-500">${esc(v.name)}</td><td class="mono text-xs" data-label="${esc(t('docker.volumeColDriver'))}">${esc(v.driver || 'local')}</td><td class="mono text-xs truncate max-w-220 col-full" data-label="${esc(t('docker.volumeColMount'))}">${esc(v.mountpoint || '-')}</td><td class="col-actions"><button type="button" class="btn btn-sm btn-danger" data-vrm="${esc(v.name)}">${esc(t('docker.volumeRemove'))}</button></td></tr>`).join('')
      }</tbody>
    </table></div>
  </div>`;
  actionsEl?.querySelector('#vol-create')?.addEventListener('click', () => {
    formModal({
      title: t('docker.volumeCreate'),
      size: 'sm',
      submitLabel: t('common.create'),
      cancelLabel: t('common.cancel'),
      initialFocus: '#nv-name',
      bodyHTML: `<div class="field"><label for="nv-name">${esc(t('docker.volumeColName'))}</label><input class="input mono" id="nv-name" name="name" placeholder="app_data" /></div>`,
      onSubmit: async ({ values, form, setFieldError: setErr }) => {
        const name = String(values.name || '').trim();
        if (!name) {
          setErr(form.querySelector('#nv-name'), t('common.required'));
          return false;
        }
        await keelAPI.dockerCreateVolume({ name, driver: 'local' });
        toast(t('common.saved'), 'ok');
        reload();
      },
    });
  });
  body.querySelectorAll('[data-vrm]').forEach((b) =>
    b.addEventListener('click', async () => {
      const ok = await confirmDialog({ title: t('confirmDeleteTitle', { name: b.dataset.vrm }), message: t('confirmDeleteIrreversible'), danger: true });
      if (!ok) return;
      withBusy(b, async () => {
        try { await keelAPI.dockerRemoveVolume(b.dataset.vrm); toast(t('common.deleted'), 'ok'); reload(); }
        catch (err) { toast(err.message, 'error'); }
      });
    })
  );
}

async function renderNetworks(body, actionsEl, ctx, reload) {
  const t = ctx.t;
  const list = asArray(await keelAPI.dockerNetworks(ctx.scope.signal).catch(() => []));
  if (ctx.scope.signal.aborted) return;
  if (actionsEl) {
    actionsEl.innerHTML = `<button type="button" class="btn btn-primary btn-sm" id="net-create">${icon('plus', 13)}<span>${esc(t('docker.networkCreate'))}</span></button>`;
  }

  body.innerHTML = `<div class="card">
    <div class="table-wrap is-cards"><table class="responsive-table">
      <thead><tr>
        <th>${esc(t('docker.networkColName'))}</th>
        <th>${esc(t('docker.imageColID'))}</th>
        <th>${esc(t('docker.networkColDriver'))}</th>
        <th>${esc(t('common.status'))}</th>
      </tr></thead>
      <tbody>${
        list.length === 0
          ? `<tr><td colspan="4" class="empty-cell">${emptyState({ iconName: 'topology', title: t('dockerOfflineEmpty') })}</td></tr>`
          : list.map((n) => `<tr><td class="col-primary mono fw-500">${esc(n.name)}</td><td class="mono text-xs" data-label="${esc(t('docker.imageColID'))}">${esc(String(n.id || '').slice(0, 12))}</td><td class="mono text-xs" data-label="${esc(t('docker.networkColDriver'))}">${esc(n.driver || '-')}</td><td class="mono text-xs" data-label="${esc(t('common.status'))}">${esc(n.scope || '-')}</td></tr>`).join('')
      }</tbody>
    </table></div>
  </div>`;
  actionsEl?.querySelector('#net-create')?.addEventListener('click', () => {
    formModal({
      title: t('docker.networkCreate'),
      size: 'sm',
      submitLabel: t('common.create'),
      cancelLabel: t('common.cancel'),
      initialFocus: '#nn-name',
      bodyHTML: `<div class="field"><label for="nn-name">${esc(t('docker.networkColName'))}</label><input class="input mono" id="nn-name" name="name" placeholder="app_net" /></div><div class="field"><label for="nn-drv">${esc(t('docker.networkColDriver'))}</label><select class="select" id="nn-drv" name="driver"><option value="bridge">bridge</option><option value="overlay">overlay</option><option value="macvlan">macvlan</option><option value="ipvlan">ipvlan</option></select></div>`,
      onSubmit: async ({ values, form, setFieldError: setErr }) => {
        const name = String(values.name || '').trim();
        if (!name) {
          setErr(form.querySelector('#nn-name'), t('common.required'));
          return false;
        }
        await keelAPI.dockerCreateNetwork({ name, driver: values.driver || 'bridge' });
        toast(t('common.saved'), 'ok');
        reload();
      },
    });
  });
}

function renderConvertRun(body, actionsEl, ctx) {
  const t = ctx.t;
  if (actionsEl) actionsEl.innerHTML = '';
  body.innerHTML = `<div class="card">
    ${cardHead({ title: t('convertRunTitle') })}
    <div class="card-body stack-v">
      <textarea class="textarea ta-sm mono" id="run-cmd" placeholder="docker run -d --name redis -p 127.0.0.1:6379:6379 --restart unless-stopped redis:7-alpine"></textarea>
      <div class="row"><button type="button" class="btn btn-primary" id="run-convert-btn">${esc(t('convertRunBtn'))}</button></div>
      <div id="run-convert-out"></div>
    </div>
  </div>`;
  body.querySelector('#run-convert-btn')?.addEventListener('click', (e) => {
    const raw = body.querySelector('#run-cmd').value.trim();
    if (!raw) {
      toast(t('docker.convertEmpty'), 'warn');
      return;
    }
    withBusy(e.currentTarget, async () => {
      try {
        const res = await keelAPI.dockerConvert(raw);
        const out = body.querySelector('#run-convert-out');
        const yaml = res.compose_yaml || '';
        out.innerHTML = `<div class="stack-v">
          ${asArray(res.warnings).map((w) => `<div class="badge warn">${esc(w)}</div>`).join('')}
          <div class="row-between">
            <span class="badge ok">${esc(t('docker.convertSuccess'))}</span>
            <span id="convert-copy-slot"></span>
          </div>
          <pre class="code-block">${esc(yaml)}</pre>
          <div class="row"><button type="button" class="btn btn-primary btn-sm" id="open-draft">${esc(t('docker.stackCreate'))}</button></div>
        </div>`;
        out.querySelector('#convert-copy-slot')?.replaceChildren(copyBtn(() => yaml, t('common.copy')));
        bindCopyHandlers(out);
        out.querySelector('#open-draft')?.addEventListener('click', () => openStackEditor(null, ctx, yaml, res.env || {}));
      } catch (err) { toast(err.message, 'error'); }
    });
  });
}
