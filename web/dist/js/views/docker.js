// View 6: Containers & Compose - Semantic header, 0ms keyboard tablist, restrained row actions, in-place .env KV editor, and explicit Docker-offline vs API error handling.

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
  formatTime,
  badgeForStatus,
  wireTablist,
} from '../core/dom.js';
import { syncTabParam } from '../core/router.js';
import { renderDiff, renderCommands, bindDiffControls } from '../core/diff.js';
import { icon } from '../icons.js';
import {
  emptyState,
  errorCard,
  skeletonView,
  createOverflowMenu,
  splitEnvText,
} from '../core/widgets.js';

function isDockerOfflineError(err) {
  if (!err) return false;
  const code = String(err.code || '').toLowerCase();
  return err.status === 503 || code === 'daemon_unavailable' || code === 'docker_unavailable';
}

function renderStructuredInspect(data, t, lang = 'zh') {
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
  const createdText = obj.Created ? formatTime(obj.Created, lang) : '-';
  const rows = [
    ['ID', String(obj.Id || '').slice(0, 12), ''],
    [t('docker.containerColName'), String(obj.Name || '').replace(/^\//, ''), ''],
    [t('docker.containerColImage'), cfg.Image || obj.Image || '-', ''],
    [t('docker.containerColState'), state.Status || '-', ''],
    [t('docker.imageColCreated'), createdText, 'num nowrap'],
    [t('docker.networkColName'), netNames.join(', ') || hostCfg.NetworkMode || '-', ''],
    [t('docker.volumeColMount'), mounts.join('\n') || '-', ''],
    [t('docker.stackEnv'), String(envCount), 'num'],
  ];
  return `<div class="stack-v">
    <div class="table-wrap is-cards"><table class="responsive-table">
      <tbody>${rows
        .map(
          ([k, v, cls]) => `<tr>
            <td class="text-xs muted fw-500 nowrap" data-label="${esc(t('common.name'))}">${esc(k)}</td>
            <td class="mono text-xs col-full${cls ? ' ' + cls : ''}" data-label="${esc(t('common.details'))}">${esc(v || '-')}</td>
          </tr>`
        )
        .join('')}</tbody>
    </table></div>
    <details>
      <summary class="summary-btn">${esc(t('common.viewRaw'))}</summary>
      <pre class="code-block mt-sm">${esc(JSON.stringify(data, null, 2))}</pre>
    </details>
  </div>`;
}

// Reusable structured .env KV editor: mutates rows & toggles secret visibility in place (zero focus loss, zero modal-over-drawer).
function mountEnvKVEditor(container, { initialEnv = {}, t, showCopySlot = false } = {}) {
  const envRows = Object.entries(initialEnv || {}).map(([k, v], i) => ({
    id: i + 1,
    k,
    v: String(v ?? ''),
    masked: v === '********',
    reveal: false,
  }));
  let rowSeq = envRows.length + 1;

  container.innerHTML = `<div class="stack-v gap-sm">
    <div class="row-between">
      <label class="text-xs bold muted">${esc(t('docker.stackEnv'))}</label>
      <div class="row gap-xs">
        ${showCopySlot ? '<span id="env-copy-slot"></span>' : ''}
        <button type="button" class="btn btn-sm btn-ghost" id="env-paste" aria-expanded="false">${esc(t('envBulkPaste'))}</button>
        <button type="button" class="btn btn-sm" id="env-add">${icon('plus', 12)}<span>${esc(t('envAddRow'))}</span></button>
      </div>
    </div>
    <div class="stack-v gap-sm" id="env-bulk-panel" hidden>
      <textarea class="textarea ta-sm mono" id="env-bulk-ta" placeholder="KEY=VALUE" aria-label="${esc(t('envBulkPaste'))}"></textarea>
      <div class="row gap-xs">
        <button type="button" class="btn btn-sm" id="env-bulk-apply">${esc(t('common.apply'))}</button>
        <button type="button" class="btn btn-sm btn-ghost" id="env-bulk-cancel">${esc(t('common.cancel'))}</button>
      </div>
    </div>
    <div class="stack-v gap-sm" id="env-rows"></div>
  </div>`;

  const rowsEl = container.querySelector('#env-rows');
  const bulkPanel = container.querySelector('#env-bulk-panel');
  const bulkTa = container.querySelector('#env-bulk-ta');
  const pasteBtn = container.querySelector('#env-paste');
  const addBtn = container.querySelector('#env-add');
  const copySlot = container.querySelector('#env-copy-slot');

  const getEnvObject = () => {
    const out = {};
    for (const r of envRows) {
      const k = r.k.trim();
      if (k) out[k] = r.v;
    }
    return out;
  };

  const serializeEnv = () =>
    Object.entries(getEnvObject())
      .map(([k, v]) => `${k}=${v}`)
      .join('\n');

  if (copySlot) {
    copySlot.replaceChildren(copyBtn(() => serializeEnv(), t('common.copy')));
  }

  const showEmptyIfNeeded = () => {
    if (!rowsEl) return;
    const existingEmpty = rowsEl.querySelector('[data-env-empty]');
    if (envRows.length === 0) {
      if (!existingEmpty) {
        const msg = document.createElement('div');
        msg.className = 'text-xs subtle';
        msg.dataset.envEmpty = '1';
        msg.textContent = t('stacksNoEnv');
        rowsEl.appendChild(msg);
      }
    } else if (existingEmpty) {
      existingEmpty.remove();
    }
  };

  const buildRowNode = (item) => {
    const rowEl = document.createElement('div');
    rowEl.className = 'env-row';
    rowEl.dataset.eid = String(item.id);

    const kInput = document.createElement('input');
    kInput.className = 'input mono text-xs';
    kInput.dataset.ek = '';
    kInput.placeholder = 'KEY';
    kInput.value = item.k;
    kInput.setAttribute('aria-label', t('common.name'));
    kInput.addEventListener('input', (e) => {
      item.k = e.target.value;
    });

    const vInput = document.createElement('input');
    vInput.className = 'input mono text-xs';
    vInput.dataset.ev = '';
    vInput.type = item.reveal ? 'text' : 'password';
    vInput.placeholder = 'VALUE';
    vInput.value = item.v;
    vInput.autocomplete = 'off';
    vInput.setAttribute('aria-label', t('docker.stackEnv'));
    vInput.addEventListener('input', (e) => {
      item.v = e.target.value;
      item.masked = false;
    });

    const eyeBtn = document.createElement('button');
    eyeBtn.type = 'button';
    eyeBtn.className = 'btn btn-ghost btn-icon sm';
    eyeBtn.dataset.eye = '';
    const syncEye = () => {
      const lbl = item.reveal ? t('auth.hidePassword') : t('auth.showPassword');
      vInput.type = item.reveal ? 'text' : 'password';
      eyeBtn.setAttribute('aria-label', lbl);
      eyeBtn.setAttribute('aria-pressed', item.reveal ? 'true' : 'false');
      eyeBtn.title = lbl;
      eyeBtn.innerHTML = icon(item.reveal ? 'eyeOff' : 'eye', 14);
    };
    syncEye();
    eyeBtn.addEventListener('click', () => {
      item.reveal = !item.reveal;
      syncEye();
    });

    const rmBtn = document.createElement('button');
    rmBtn.type = 'button';
    rmBtn.className = 'btn btn-ghost btn-icon sm';
    rmBtn.dataset.rm = '';
    rmBtn.setAttribute('aria-label', t('common.delete'));
    rmBtn.title = t('common.delete');
    rmBtn.innerHTML = icon('trash', 14);
    rmBtn.addEventListener('click', () => {
      const idx = envRows.findIndex((x) => x.id === item.id);
      if (idx >= 0) envRows.splice(idx, 1);
      rowEl.remove();
      showEmptyIfNeeded();
    });

    rowEl.append(kInput, vInput, eyeBtn, rmBtn);
    return rowEl;
  };

  const appendRow = (item, focusKey = false) => {
    if (!rowsEl) return;
    rowsEl.querySelector('[data-env-empty]')?.remove();
    const node = buildRowNode(item);
    rowsEl.appendChild(node);
    if (focusKey) node.querySelector('[data-ek]')?.focus();
  };

  for (const item of envRows) {
    appendRow(item, false);
  }
  showEmptyIfNeeded();

  addBtn?.addEventListener('click', () => {
    const item = { id: rowSeq++, k: '', v: '', masked: false, reveal: true };
    envRows.push(item);
    appendRow(item, true);
  });

  const setBulkOpen = (open) => {
    if (!bulkPanel) return;
    bulkPanel.hidden = !open;
    pasteBtn?.setAttribute('aria-expanded', open ? 'true' : 'false');
    if (open) {
      if (bulkTa) {
        bulkTa.value = '';
        bulkTa.focus();
      }
    }
  };

  pasteBtn?.addEventListener('click', () => {
    setBulkOpen(Boolean(bulkPanel?.hidden));
  });
  container.querySelector('#env-bulk-cancel')?.addEventListener('click', () => setBulkOpen(false));
  container.querySelector('#env-bulk-apply')?.addEventListener('click', () => {
    const parsed = splitEnvText(bulkTa?.value || '');
    for (const [k, v] of Object.entries(parsed)) {
      const existingItem = envRows.find((r) => r.k === k);
      if (existingItem) {
        existingItem.v = v;
        existingItem.masked = false;
        const rowNode = rowsEl?.querySelector(`.env-row[data-eid="${existingItem.id}"]`);
        const vEl = rowNode?.querySelector('[data-ev]');
        if (vEl) vEl.value = v;
      } else {
        const item = { id: rowSeq++, k, v, masked: false, reveal: false };
        envRows.push(item);
        appendRow(item, false);
      }
    }
    showEmptyIfNeeded();
    setBulkOpen(false);
  });

  return { getEnvObject, serializeEnv };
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
    <header class="page-header">
      <div>
        <h1 class="page-title">${esc(t('containersTitle'))}</h1>
        <p class="page-subtitle">${esc(t('pageSub_containers'))}</p>
      </div>
      <div class="page-actions" id="docker-page-actions"></div>
    </header>
    <div class="tabs-underline" role="tablist" id="docker-tabs">
      ${tabs
        .map(
          (tb) => `<button type="button" class="tab-btn${tb.id === tab ? ' active' : ''}" role="tab" id="docker-tab-${esc(tb.id)}" aria-selected="${tb.id === tab ? 'true' : 'false'}" aria-controls="docker-body" tabindex="${tb.id === tab ? '0' : '-1'}" data-tab="${esc(tb.id)}" data-text="${esc(tb.label)}">${icon(tb.icon, 14)}<span>${esc(tb.label)}</span></button>`
        )
        .join('')}
    </div>
    <div id="docker-body" role="tabpanel" aria-labelledby="docker-tab-${esc(tab)}"></div>
  `;

  const tabsEl = el.querySelector('#docker-tabs');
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

  let tabsCtrl = null;
  const renderTab = async ({ showSkeleton = false } = {}) => {
    const myGen = ++renderGen;
    runTabCleanups();
    syncTabParam(tab);
    tabsCtrl?.sync(tab);
    body?.setAttribute('aria-labelledby', `docker-tab-${tab}`);

    let skelTimer = null;
    if (showSkeleton && body && tab !== 'import') {
      skelTimer = setTimeout(() => {
        if (myGen === renderGen && !ctx.scope.signal.aborted && body) {
          body.innerHTML = skeletonView('table');
        }
      }, 140);
      registerTabCleanup(() => {
        if (skelTimer !== null) {
          clearTimeout(skelTimer);
          skelTimer = null;
        }
      });
    }
    const clearSkel = () => {
      if (skelTimer !== null) {
        clearTimeout(skelTimer);
        skelTimer = null;
      }
    };

    const reload = () => renderTab({ showSkeleton: false });
    const goToStacks = () => {
      tab = 'stacks';
      renderTab({ showSkeleton: false });
    };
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
        renderConvertRun(body, actionsEl, ctx, goToStacks);
      } else {
        const autoNew = pendingNewStack;
        pendingNewStack = false;
        await renderStacks(body, actionsEl, ctx, reload, { registerCleanup: registerTabCleanup, autoOpenNew: autoNew });
      }
      if (myGen !== renderGen || ctx.scope.signal.aborted) return;
    } catch (err) {
      if (err?.name === 'AbortError' || myGen !== renderGen || ctx.scope.signal.aborted) return;
      if (body) {
        body.innerHTML = errorCard({ message: err.message, code: err.code, retryLabel: t('retry') });
        body.querySelector('[data-retry-view]')?.addEventListener('click', () => renderTab({ showSkeleton: true }));
      }
    } finally {
      clearSkel();
    }
  };

  tabsCtrl = wireTablist(
    tabsEl,
    (nextTab) => {
      if (!nextTab || nextTab === tab) return;
      tab = nextTab;
      renderTab({ showSkeleton: true });
    },
    { scope: ctx.scope }
  );

  await renderTab({ showSkeleton: false });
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
  let envCtrl = null;

  const readForm = (form) => ({
    name: form.querySelector('#st-name').value.trim(),
    description: form.querySelector('#st-desc').value.trim(),
    compose_yaml: form.querySelector('#st-yaml').value,
    env: envCtrl ? envCtrl.getEnvObject() : {},
    enabled: true,
    auto_restart: true,
  });

  formModal({
    title: existing ? `${t('docker.stackEdit')}: ${s.name}` : t('docker.stackCreate'),
    size: 'xl',
    drawer: true,
    submitLabel: t('common.save'),
    cancelLabel: t('common.cancel'),
    initialFocus: existing ? '#st-desc' : '#st-name',
    secondaryActions: [
      {
        id: 'st-prev-btn',
        label: t('previewDiff'),
        onClick: ({ form, setFieldError: setErr, button }) => {
          const payload = readForm(form);
          if (!payload.name) {
            setErr(form.querySelector('#st-name'), t('common.required'));
            return;
          }
          withBusy(button, async () => {
            try {
              const p = await keelAPI.previewStack(payload, existing ? 'update' : 'create');
              const box = form.querySelector('#st-preview');
              box.innerHTML = `<div class="stack-v">${renderDiff(p.diff, { path: p.target_path || '' })}${renderCommands(p.equivalent_commands, '', { dryRun: p.dry_run })}</div>`;
              bindDiffControls(box);
            } catch (err) { toast(err.message, 'error'); }
          });
        },
      },
    ],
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
        <div id="st-env-host"></div>
      </div>
      <div id="st-preview" class="mt-md"></div>
    `,
    onOpen: ({ form }) => {
      const host = form.querySelector('#st-env-host');
      if (host) {
        envCtrl = mountEnvKVEditor(host, { initialEnv: s.env || {}, t, showCopySlot: false });
      }
    },
    onSubmit: async ({ form, setFieldError: setErr }) => {
      const payload = readForm(form);
      if (!payload.name) {
        setErr(form.querySelector('#st-name'), t('common.required'));
        return false;
      }
      await keelAPI.saveStack(payload, Boolean(existing));
      toast(t('common.saved'), 'ok');
      if (typeof onSaved === 'function') onSaved();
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
    ? `<div class="card">${emptyState({ iconName: 'stacks', title: t('stacksEmpty'), actionHTML: `<button type="button" class="btn btn-sm" id="empty-new-stack">${icon('plus', 13)}<span>${esc(t('docker.stackCreate'))}</span></button>` })}</div>`
    : `<div class="stack-list">${stacks
        .map((st, idx) => {
          const envCount = Object.keys(st.env || {}).length;
          const envLabel = envCount > 0 ? t('stacksEnvKeys', { n: envCount }) : t('stacksNoEnv');
          const isRunning = ['running', 'active', 'healthy', 'up'].includes(String(st.status || '').toLowerCase());
          return `<div class="stack-row">
            <div class="stack-row-main">
              <div class="stack-icon">${icon('stacks', 16)}</div>
              <div class="stack-meta">
                <div class="stack-title-row">
                  <strong class="mono">${esc(st.name)}</strong>
                  ${badgeForStatus(st.status)}
                  ${st.drifted ? `<span class="badge warn">${esc(t('status.drifted'))}</span>` : ''}
                  <span class="mono text-xs subtle">${esc(st.compose_engine || 'compose')}</span>
                </div>
                ${st.description ? `<div class="stack-desc">${esc(st.description)}</div>` : ''}
                <div class="stack-env-strip">
                  <button type="button" class="chip" data-env-st="${esc(st.name)}">${icon('key', 12)}<span class="num">${esc(envLabel)}</span></button>
                </div>
              </div>
            </div>
            <div class="stack-row-actions">
              <button type="button" class="btn btn-sm" data-act-st="${esc(st.name)}" data-act="${isRunning ? 'down' : 'up'}">${esc(t(isRunning ? 'docker.stackDown' : 'docker.stackUp'))}</button>
              <button type="button" class="btn btn-sm btn-ghost" data-edit-st="${esc(st.name)}">${esc(t('commonEdit'))}</button>
              <span data-stack-menu="${idx}"></span>
            </div>
          </div>`;
        })
        .join('')}</div>`;

  const openStackEnvModal = (st, busyTarget) =>
    withBusy(busyTarget, async () => {
      try {
        const env = await keelAPI.stackEnv(st.name);
        let envCtrl = null;
        formModal({
          title: `${st.name} - ${t('docker.stackEnvEdit')}`,
          size: 'md',
          drawer: true,
          submitLabel: t('docker.stackEnvSave'),
          cancelLabel: t('common.cancel'),
          bodyHTML: `<div id="stack-env-modal-host"></div>`,
          onOpen: ({ form }) => {
            const host = form.querySelector('#stack-env-modal-host');
            if (host) {
              envCtrl = mountEnvKVEditor(host, { initialEnv: env || {}, t, showCopySlot: true });
            }
          },
          onSubmit: async () => {
            const parsed = envCtrl ? envCtrl.getEnvObject() : {};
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
    items.push({ icon: 'logs', label: t('docker.stackLogs'), onClick: () => ctx.navigate('logs', { params: { source: `stack:${st.name}` } }) });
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
  body.querySelectorAll('[data-env-st]').forEach((b) =>
    b.addEventListener('click', () => {
      const match = stacks.find((s) => s.name === b.dataset.envSt);
      if (match) openStackEnvModal(match, b);
    })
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
  let listResp;
  let dockerOffline = false;
  try {
    listResp = await keelAPI.dockerContainers(true, ctx.scope.signal);
  } catch (err) {
    if (err?.name === 'AbortError' || ctx.scope.signal.aborted) return;
    if (isDockerOfflineError(err)) {
      dockerOffline = true;
      listResp = [];
    } else {
      throw err;
    }
  }
  const [df, statsResp] = dockerOffline
    ? [null, []]
    : await Promise.all([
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
    actionsEl.innerHTML = dockerOffline
      ? ''
      : `<button type="button" class="btn btn-sm btn-danger" id="dk-prune">${esc(t('dockerPrune'))}</button>`;
  }

  const dfSubtitle = df
    ? t('docker.dfSummary', {
        images: df.images_size || '0 B',
        containers: df.containers_size || '0 B',
        volumes: df.volumes_size || '0 B',
      })
    : '';

  body.innerHTML = `<div class="card">
    ${dfSubtitle ? `<div class="card-head"><div class="card-sub num">${esc(dfSubtitle)}</div></div>` : ''}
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
              ? `<tr><td colspan="7" class="empty-cell">${emptyState({ iconName: 'containers', title: dockerOffline ? t('dockerOfflineEmpty') : t('common.noData') })}</td></tr>`
              : list
                  .map((c, idx) => {
                    const st = statsMap.get(c.id) || statsMap.get(c.name) || c;
                    const cpuText = typeof st.cpu_percent === 'number' && Number.isFinite(st.cpu_percent) ? `${st.cpu_percent.toFixed(1)}%` : '-';
                    const memText = typeof st.mem_used_bytes === 'number' && st.mem_used_bytes > 0 ? formatBytes(st.mem_used_bytes) : '-';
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
                    const nameText = c.name || String(c.id || '').slice(0, 12);
                    const imgText = c.image || '-';
                    return `<tr>
                      <td class="col-primary mono fw-500 truncate max-w-220" data-label="${esc(t('docker.containerColName'))}" title="${esc(nameText)}">${esc(nameText)}</td>
                      <td class="mono text-xs truncate max-w-220" data-label="${esc(t('docker.containerColImage'))}" title="${esc(imgText)}">${esc(imgText)}</td>
                      <td data-label="${esc(t('docker.containerColState'))}">${badgeForStatus(c.state || c.status)}</td>
                      <td class="num text-xs nowrap" data-label="${esc(t('docker.containerColCPU'))}">${esc(cpuText)}</td>
                      <td class="num text-xs nowrap" data-label="${esc(t('docker.containerColMem'))}">${esc(memText)}</td>
                      <td class="mono text-xs truncate max-w-220 col-full" data-label="${esc(t('docker.containerColPorts'))}" title="${esc(portsText)}">${esc(portsText)}</td>
                      <td class="col-actions"><div class="table-actions">
                        <button type="button" class="btn btn-sm" data-cact="${primaryAct}" data-cid="${esc(c.id)}">${esc(primaryLbl)}</button>
                        <button type="button" class="btn btn-sm btn-ghost" data-clog="${esc(c.id)}">${esc(t('docker.containerLogs'))}</button>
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

  const inspectContainer = (cid, busyTarget) =>
    withBusy(busyTarget, async () => {
      try {
        const data = await keelAPI.dockerContainerInspect(cid);
        openDrawer({
          title: `${t('docker.containerInspect')}: ${String(cid || '').slice(0, 12)}`,
          size: 'lg',
          bodyHTML: renderStructuredInspect(data, t, ctx.lang()),
        });
      } catch (err) { toast(err.message, 'error'); }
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
      { icon: 'info', label: t('docker.containerInspect'), onClick: () => inspectContainer(c.id, getTrigger()) },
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
}

async function renderImages(body, actionsEl, ctx, reload) {
  const t = ctx.t;
  let listResp;
  let dockerOffline = false;
  try {
    listResp = await keelAPI.dockerImages(ctx.scope.signal);
  } catch (err) {
    if (err?.name === 'AbortError' || ctx.scope.signal.aborted) return;
    if (isDockerOfflineError(err)) {
      dockerOffline = true;
      listResp = [];
    } else {
      throw err;
    }
  }
  if (ctx.scope.signal.aborted) return;
  const list = asArray(listResp);
  if (actionsEl) {
    actionsEl.innerHTML = dockerOffline
      ? ''
      : `<div class="toolbar-inline">
          <input class="input input-sm toolbar-search mono" id="img-ref" placeholder="${esc(t('docker.imagePullRef'))}" aria-label="${esc(t('docker.imagePullRef'))}" />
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
              ? `<tr><td colspan="5" class="empty-cell">${emptyState({ iconName: 'download', title: dockerOffline ? t('dockerOfflineEmpty') : t('common.noData') })}</td></tr>`
              : list
                  .map((img) => {
                    const tagText = `${img.repository || img.repo_tags?.[0] || '-'}${img.tag ? ':' + img.tag : ''}`;
                    const createdText = img.created_at ? formatTime(img.created_at, ctx.lang()) : '-';
                    return `<tr>
                      <td class="col-primary mono fw-500 truncate max-w-220" data-label="${esc(t('docker.imageColTag'))}" title="${esc(tagText)}">${esc(tagText)}</td>
                      <td class="mono text-xs nowrap" data-label="${esc(t('docker.imageColID'))}">${esc(String(img.id || '').slice(0, 12))}</td>
                      <td class="num text-xs nowrap" data-label="${esc(t('docker.imageColSize'))}">${esc(img.size || '-')}</td>
                      <td class="num text-xs muted nowrap" data-label="${esc(t('docker.imageColCreated'))}">${esc(createdText)}</td>
                      <td class="col-actions"><button type="button" class="btn btn-sm btn-danger" data-irm="${esc(img.id)}">${esc(t('docker.imageRemove'))}</button></td>
                    </tr>`;
                  })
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
  let listResp;
  let dockerOffline = false;
  try {
    listResp = await keelAPI.dockerVolumes(ctx.scope.signal);
  } catch (err) {
    if (err?.name === 'AbortError' || ctx.scope.signal.aborted) return;
    if (isDockerOfflineError(err)) {
      dockerOffline = true;
      listResp = [];
    } else {
      throw err;
    }
  }
  if (ctx.scope.signal.aborted) return;
  const list = asArray(listResp);
  if (actionsEl) {
    actionsEl.innerHTML = dockerOffline
      ? ''
      : `<button type="button" class="btn btn-primary btn-sm" id="vol-create">${icon('plus', 13)}<span>${esc(t('docker.volumeCreate'))}</span></button>`;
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
          ? `<tr><td colspan="4" class="empty-cell">${emptyState({ iconName: 'files', title: dockerOffline ? t('dockerOfflineEmpty') : t('common.noData') })}</td></tr>`
          : list
              .map((v) => {
                const mountText = v.mountpoint || '-';
                return `<tr>
                  <td class="col-primary mono fw-500 truncate max-w-220" data-label="${esc(t('docker.volumeColName'))}" title="${esc(v.name || '')}">${esc(v.name)}</td>
                  <td class="mono text-xs nowrap" data-label="${esc(t('docker.volumeColDriver'))}">${esc(v.driver || 'local')}</td>
                  <td class="mono text-xs truncate max-w-220 col-full" data-label="${esc(t('docker.volumeColMount'))}" title="${esc(mountText)}">${esc(mountText)}</td>
                  <td class="col-actions"><button type="button" class="btn btn-sm btn-danger" data-vrm="${esc(v.name)}">${esc(t('docker.volumeRemove'))}</button></td>
                </tr>`;
              })
              .join('')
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
  let listResp;
  let dockerOffline = false;
  try {
    listResp = await keelAPI.dockerNetworks(ctx.scope.signal);
  } catch (err) {
    if (err?.name === 'AbortError' || ctx.scope.signal.aborted) return;
    if (isDockerOfflineError(err)) {
      dockerOffline = true;
      listResp = [];
    } else {
      throw err;
    }
  }
  if (ctx.scope.signal.aborted) return;
  const list = asArray(listResp);
  if (actionsEl) {
    actionsEl.innerHTML = dockerOffline
      ? ''
      : `<button type="button" class="btn btn-primary btn-sm" id="net-create">${icon('plus', 13)}<span>${esc(t('docker.networkCreate'))}</span></button>`;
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
          ? `<tr><td colspan="4" class="empty-cell">${emptyState({ iconName: 'topology', title: dockerOffline ? t('dockerOfflineEmpty') : t('common.noData') })}</td></tr>`
          : list.map((n) => `<tr><td class="col-primary mono fw-500" data-label="${esc(t('docker.networkColName'))}">${esc(n.name)}</td><td class="mono text-xs nowrap" data-label="${esc(t('docker.imageColID'))}">${esc(String(n.id || '').slice(0, 12))}</td><td class="mono text-xs" data-label="${esc(t('docker.networkColDriver'))}">${esc(n.driver || '-')}</td><td class="mono text-xs" data-label="${esc(t('common.status'))}">${esc(n.scope || '-')}</td></tr>`).join('')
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

function renderConvertRun(body, actionsEl, ctx, onStackSaved) {
  const t = ctx.t;
  if (actionsEl) actionsEl.innerHTML = '';
  body.innerHTML = `<div class="card">
    <div class="card-body stack-v">
      <div class="field">
        <label for="run-cmd">${esc(t('convertRunTitle'))}</label>
        <textarea class="textarea ta-sm mono" id="run-cmd" placeholder="docker run -d --name redis -p 127.0.0.1:6379:6379 --restart unless-stopped redis:7-alpine"></textarea>
      </div>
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
          ${asArray(res.warnings).map((w) => `<div class="inline-alert warn">${icon('alert-triangle', 15)}<span>${esc(w)}</span></div>`).join('')}
          <div class="row-between">
            <span class="badge ok">${esc(t('docker.convertSuccess'))}</span>
            <span id="convert-copy-slot"></span>
          </div>
          <pre class="code-block">${esc(yaml)}</pre>
          <div class="row"><button type="button" class="btn btn-sm" id="open-draft">${icon('plus', 13)}<span>${esc(t('docker.stackCreate'))}</span></button></div>
        </div>`;
        out.querySelector('#convert-copy-slot')?.replaceChildren(copyBtn(() => yaml, t('common.copy')));
        bindCopyHandlers(out);
        out.querySelector('#open-draft')?.addEventListener('click', () => openStackEditor(null, ctx, yaml, res.env || {}, onStackSaved));
      } catch (err) { toast(err.message, 'error'); }
    });
  });
}
