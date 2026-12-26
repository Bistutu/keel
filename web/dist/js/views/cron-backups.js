// View 12: Cron Schedules, Backups & Revisions — de-boxed header + underline tabs with wireTablist,
// P0 error/loading guards, truthful task types, structured backup policies, passphrase preservation,
// split S3 config/objects cards with in-place save, and consolidated overflow menus.

import { api, apiDownload, keelAPI } from '../api.js';
import {
  esc,
  asArray,
  openDrawer,
  formModal,
  confirmDialog,
  toast,
  withBusy,
  formatBytes,
  formatTime,
  cronHumanize,
  badgeForStatus,
  wireTablist,
} from '../core/dom.js';
import { syncTabParam } from '../core/router.js';
import { renderDiff, bindDiffControls } from '../core/diff.js';
import { icon } from '../icons.js';
import { cardHead, emptyState, errorCard, skeletonView, createOverflowMenu } from '../core/widgets.js';

export async function mount(el, ctx) {
  const t = ctx.t;
  const validTabs = ['cron', 'backups', 'revisions'];
  let tab = validTabs.includes(ctx.route.params?.tab) ? ctx.route.params.tab : 'cron';
  let tabGen = 0;
  let skelTimer = null;

  const tabDefs = [
    { id: 'cron', label: t('tabCron'), icon: 'automation' },
    { id: 'backups', label: t('tabBackups'), icon: 'backups' },
    { id: 'revisions', label: t('tabRevisions'), icon: 'gitBranch' },
  ];

  el.innerHTML = `<div class="stack-v">
    <header class="page-header">
      <div>
        <h1 class="page-title">${esc(t('nav_automation'))}</h1>
        <p class="page-subtitle">${esc(t('pageSub_automation'))}</p>
      </div>
      <div class="page-actions" id="auto-header-actions"></div>
    </header>
    <div class="tabs-underline" id="auto-tabs" role="tablist">
      ${tabDefs
        .map((d) => {
          const on = d.id === tab;
          return `<button type="button" class="tab-btn${on ? ' active' : ''}" data-tab="${esc(d.id)}" data-text="${esc(d.label)}" role="tab" aria-selected="${on ? 'true' : 'false'}" tabindex="${on ? '0' : '-1'}" aria-controls="auto-body">${icon(d.icon, 14)}<span>${esc(d.label)}</span></button>`;
        })
        .join('')}
    </div>
    <div id="auto-body" role="tabpanel"></div>
  </div>`;

  const headerActions = el.querySelector('#auto-header-actions');
  const tabsEl = el.querySelector('#auto-tabs');
  const body = el.querySelector('#auto-body');
  const headerHandlers = { newCron: null, runBackup: null };

  headerActions?.addEventListener('click', (e) => {
    const btn = e.target.closest('button');
    if (!btn) return;
    if (btn.id === 'cr-new-hdr') headerHandlers.newCron?.();
    else if (btn.id === 'bk-run-hdr') headerHandlers.runBackup?.(btn);
  });

  const clearSkelTimer = () => {
    if (skelTimer !== null) {
      clearTimeout(skelTimer);
      skelTimer = null;
    }
  };

  let activeMenus = [];
  const clearMenus = () => {
    for (const m of activeMenus) m.destroy?.();
    activeMenus = [];
  };
  const trackMenu = (m) => {
    activeMenus.push(m);
    return m;
  };
  ctx.scope.onCleanup(() => {
    clearSkelTimer();
    clearMenus();
  });

  let tabsCtrl = null;
  const syncHeaderAndTabs = () => {
    tabsCtrl?.sync?.(tab);
    if (!headerActions) return;
    headerActions.innerHTML = tab === 'cron'
      ? `<button type="button" class="btn btn-primary btn-sm" id="cr-new-hdr">${icon('plus', 13)}<span>${esc(t('commonNewCron'))}</span></button>`
      : tab === 'backups'
        ? `<button type="button" class="btn btn-primary btn-sm" id="bk-run-hdr">${icon('play', 13)}<span>${esc(t('runNow'))}</span></button>`
        : '';
  };

  const renderTab = async () => {
    const myGen = ++tabGen;
    const isStale = () => myGen !== tabGen || ctx.scope.signal.aborted;
    clearSkelTimer();
    clearMenus();
    headerHandlers.newCron = null;
    headerHandlers.runBackup = null;
    syncHeaderAndTabs();

    skelTimer = setTimeout(() => {
      skelTimer = null;
      if (!isStale() && body) {
        body.innerHTML = skeletonView('table');
      }
    }, 140);

    const reload = () => renderTab();
    try {
      if (tab === 'backups') await renderBackups(body, ctx, reload, headerHandlers, isStale, trackMenu);
      else if (tab === 'revisions') await renderRevisions(body, ctx, reload, isStale);
      else await renderCron(body, ctx, reload, headerHandlers, isStale, trackMenu);
    } catch (err) {
      if (isStale() || err?.name === 'AbortError') return;
      if (body) {
        body.innerHTML = errorCard({
          message: err?.message || t('common.error'),
          code: err?.code || 'ERROR',
          retryLabel: t('common.retry'),
        });
        body.querySelector('[data-retry-view]')?.addEventListener('click', () => renderTab());
      }
    } finally {
      clearSkelTimer();
    }
  };

  tabsCtrl = wireTablist(
    tabsEl,
    (nextTabId) => {
      const nextTab = validTabs.includes(nextTabId) ? nextTabId : 'cron';
      if (nextTab === tab) return;
      tab = nextTab;
      syncTabParam(tab);
      renderTab();
    },
    { scope: ctx.scope }
  );

  await renderTab();
}

// Keep legacy canonical array exported for web/tests/ui-helpers.test.mjs contract check.
export const CRON_TASK_TYPES = ['shell', 'backup_site', 'backup_db', 'url_curl', 'clean_logs', 'renew_ssl'];

// Canonical truthful task types shown in the UI selector (backend accepts legacy aliases too).
const UI_CRON_TYPES = ['shell', 'backup_site_config', 'backup_db', 'url_curl', 'clean_keel_logs', 'renew_ssl'];

const TASK_TYPE_BADGE = {
  shell: '',
  backup_site: 'info',
  backup_site_config: 'info',
  backup_db: 'info',
  url_curl: 'accent',
  clean_logs: 'warn',
  clean_keel_logs: 'warn',
  renew_ssl: 'ok',
};

function toUITaskType(raw) {
  const s = String(raw || '').trim();
  if (s === 'backup_site' || s === 'backup_site_config') return 'backup_site_config';
  if (s === 'clean_logs' || s === 'clean_keel_logs') return 'clean_keel_logs';
  return UI_CRON_TYPES.includes(s) ? s : 'shell';
}

function uiTaskLabel(uiType, t) {
  if (uiType === 'backup_site_config') return t('cronType_backup_site');
  if (uiType === 'clean_keel_logs') return t('cronType_clean_logs');
  return t(`cronType_${uiType}`);
}

export function normalizeTaskType(task) {
  const raw = String(task?.task_type || '').trim();
  if (raw === 'backup_site_config') return 'backup_site';
  if (raw === 'clean_keel_logs') return 'clean_logs';
  return CRON_TASK_TYPES.includes(raw) ? raw : 'shell';
}

export function formatScheduleTarget(task) {
  const tt = normalizeTaskType(task);
  const p = task?.task_params || {};
  switch (tt) {
    case 'backup_site':
      return p.site || task?.command || '-';
    case 'backup_db':
      return p.conn_id || p.db ? `${p.conn_id || ''}/${p.db || ''}` : (task?.command || '-');
    case 'url_curl':
      return p.url ? `${String(p.method || 'GET').toUpperCase()} ${p.url}` : (task?.command || '-');
    case 'clean_logs':
      return `>${p.max_age_days || '30'}d`;
    case 'renew_ssl':
      return `<=${p.within_days || '30'}d`;
    default:
      return task?.command || '-';
  }
}

export function buildSchedulePayload(form, existing = null) {
  const rawType = String(form.task_type || '').trim();
  const isCanonicalSite = rawType === 'backup_site_config';
  const isCanonicalLogs = rawType === 'clean_keel_logs';
  const norm = normalizeTaskType({ task_type: rawType });
  const taskType = isCanonicalSite ? 'backup_site_config' : isCanonicalLogs ? 'clean_keel_logs' : norm;

  const payload = {
    name: String(form.name || '').trim(),
    task_type: taskType,
    cron_expr: String(form.cron_expr || '').trim(),
    command: '',
    enabled: Boolean(form.enabled),
  };
  if (existing?.id) payload.id = existing.id;

  if (norm === 'shell') {
    payload.command = String(form.command || '').trim();
    return payload;
  }

  const params = {};
  if (norm === 'backup_site') {
    params.site = String(form.site || '').trim();
  } else if (norm === 'backup_db') {
    params.conn_id = String(form.conn_id || '').trim();
    params.db = String(form.db || '').trim();
  } else if (norm === 'url_curl') {
    const method = String(form.method || 'GET').toUpperCase() === 'POST' ? 'POST' : 'GET';
    params.url = String(form.url || '').trim();
    params.method = method;
    if (method === 'POST' && form.body) params.body = String(form.body);
  } else if (norm === 'clean_logs') {
    params.max_age_days = String(form.max_age_days || '30').trim();
  } else if (norm === 'renew_ssl') {
    params.within_days = String(form.within_days || '30').trim();
  }
  payload.task_params = params;
  return payload;
}

function taskTypeBadge(task, t) {
  const tt = toUITaskType(task?.task_type);
  const tone = TASK_TYPE_BADGE[tt] || '';
  return `<span class="badge${tone ? ` ${tone}` : ''}" title="${esc(task?.task_type || tt)}">${esc(uiTaskLabel(tt, t))}</span>`;
}

async function renderCron(body, ctx, reload, headerHandlers, isStale = () => false, trackMenu = (m) => m) {
  const t = ctx.t;
  const tasks = asArray(await keelAPI.schedules(ctx.scope.signal));
  if (isStale()) return;

  const openScheduleModal = async (existing = null) => {
    const isEdit = Boolean(existing?.id);
    const initType = toUITaskType(existing?.task_type);
    const p = existing?.task_params || {};
    const initMethod = String(p.method || 'GET').toUpperCase() === 'POST' ? 'POST' : 'GET';
    const initCron = existing?.cron_expr || '0 3 * * *';

    const [sitesResp, connsResp] = await Promise.all([
      keelAPI.sites(ctx.scope.signal).catch(() => []),
      keelAPI.dbConnections(ctx.scope.signal).catch(() => []),
    ]);
    const siteNames = asArray(sitesResp).map((s) => s?.name).filter(Boolean);
    const dbConns = asArray(connsResp).filter((c) => c?.id);

    formModal({
      title: isEdit ? t('cronEditTitle') : t('cronCreateTitle'),
      size: 'md',
      submitLabel: t('common.save'),
      cancelLabel: t('common.cancel'),
      bodyHTML: `
        <div class="form-grid">
          <div class="field">
            <label for="cr-name">${esc(t('cronFieldName'))}</label>
            <input class="input" id="cr-name" value="${esc(existing?.name || '')}" placeholder="nightly-backup" />
          </div>
          <div class="field">
            <label for="cr-type">${esc(t('cronTaskType'))}</label>
            <select class="select" id="cr-type">
              ${UI_CRON_TYPES.map((tt) => `<option value="${esc(tt)}"${tt === initType ? ' selected' : ''}>${esc(uiTaskLabel(tt, t))}</option>`).join('')}
            </select>
          </div>
        </div>
        <div class="field">
          <label for="cr-expr">${esc(t('cronFieldCron'))}</label>
          <input class="input mono" id="cr-expr" value="${esc(initCron)}" />
          <div class="field-hint" id="cr-human">${esc(cronHumanize(initCron, ctx.lang()))}</div>
        </div>
        <div class="field" data-cr-sec="shell"${initType !== 'shell' ? ' hidden' : ''}>
          <label for="cr-cmd">${esc(t('cronFieldCommand'))}</label>
          <input class="input mono" id="cr-cmd" value="${esc(initType === 'shell' ? (existing?.command || '') : '')}" placeholder="keel backup" />
        </div>
        <div class="field" data-cr-sec="backup_site_config"${initType !== 'backup_site_config' ? ' hidden' : ''}>
          <label for="cr-site">${esc(t('cronFieldSite'))}</label>
          <input class="input mono" id="cr-site" list="cr-site-list" value="${esc(p.site || '')}" placeholder="example-site" />
          <datalist id="cr-site-list">${siteNames.map((n) => `<option value="${esc(n)}"></option>`).join('')}</datalist>
          <div class="field-hint">${esc(t('cron.scopeSiteConfig'))}</div>
        </div>
        <div class="form-grid" data-cr-sec="backup_db"${initType !== 'backup_db' ? ' hidden' : ''}>
          <div class="field">
            <label for="cr-conn-id">${esc(t('cronFieldConnID'))}</label>
            <input class="input mono" id="cr-conn-id" list="cr-conn-list" value="${esc(p.conn_id || '')}" placeholder="dbc_..." />
            <datalist id="cr-conn-list">${dbConns.map((c) => `<option value="${esc(c.id)}">${esc(c.name || c.id)}</option>`).join('')}</datalist>
          </div>
          <div class="field">
            <label for="cr-db">${esc(t('cronFieldDBName'))}</label>
            <input class="input mono" id="cr-db" value="${esc(p.db || '')}" placeholder="app_prod" />
          </div>
        </div>
        <div class="stack-v" data-cr-sec="url_curl"${initType !== 'url_curl' ? ' hidden' : ''}>
          <div class="form-grid">
            <div class="field">
              <label for="cr-url">${esc(t('cronFieldURL'))}</label>
              <input class="input mono" id="cr-url" value="${esc(p.url || '')}" placeholder="https://example.com/health" />
            </div>
            <div class="field">
              <label for="cr-method">${esc(t('cronFieldMethod'))}</label>
              <select class="select" id="cr-method">
                <option value="GET"${initMethod === 'GET' ? ' selected' : ''}>GET</option>
                <option value="POST"${initMethod === 'POST' ? ' selected' : ''}>POST</option>
              </select>
            </div>
          </div>
          <div class="field" id="cr-body-wrap"${initMethod !== 'POST' ? ' hidden' : ''}>
            <label for="cr-body">${esc(t('cronFieldBody'))}</label>
            <textarea class="textarea mono" id="cr-body" rows="3" placeholder='{"ping":true}'>${esc(p.body || '')}</textarea>
          </div>
          <div class="field-hint">${esc(t('cronHintURLSafe'))}</div>
        </div>
        <div class="field" data-cr-sec="clean_keel_logs"${initType !== 'clean_keel_logs' ? ' hidden' : ''}>
          <label for="cr-max-age">${esc(t('cronFieldMaxAgeDays'))}</label>
          <input class="input num" id="cr-max-age" type="number" min="1" max="3650" value="${esc(p.max_age_days || '30')}" />
          <div class="field-hint">${esc(t('cronHintCleanLogs'))} (*.1, *.gz, *.old)</div>
        </div>
        <div class="field" data-cr-sec="renew_ssl"${initType !== 'renew_ssl' ? ' hidden' : ''}>
          <label for="cr-within">${esc(t('cronFieldWithinDays'))}</label>
          <input class="input num" id="cr-within" type="number" min="1" max="90" value="${esc(p.within_days || '30')}" />
          <div class="field-hint">${esc(t('cronHintRenewSSL'))}</div>
        </div>
        <div class="field">
          <label class="checkbox">
            <input type="checkbox" id="cr-enabled"${existing?.enabled === false ? '' : ' checked'} />
            <span>${esc(t('cronFieldEnabled'))}</span>
          </label>
        </div>
      `,
      onOpen: ({ form }) => {
        const typeSel = form.querySelector('#cr-type');
        const methodSel = form.querySelector('#cr-method');
        const bodyWrap = form.querySelector('#cr-body-wrap');
        const exprIn = form.querySelector('#cr-expr');
        const hint = form.querySelector('#cr-human');

        const syncType = () => {
          const val = typeSel.value;
          form.querySelectorAll('[data-cr-sec]').forEach((sec) => {
            sec.hidden = sec.dataset.crSec !== val;
          });
        };
        const syncMethod = () => {
          if (bodyWrap) bodyWrap.hidden = methodSel?.value !== 'POST';
        };
        typeSel?.addEventListener('change', syncType);
        methodSel?.addEventListener('change', syncMethod);
        exprIn?.addEventListener('input', () => { hint.textContent = cronHumanize(exprIn.value, ctx.lang()); });
        syncType();
        syncMethod();
      },
      onSubmit: async ({ form, setFieldError }) => {
        const nameEl = form.querySelector('#cr-name');
        const typeSel = form.querySelector('#cr-type');
        const cmdEl = form.querySelector('#cr-cmd');
        const siteEl = form.querySelector('#cr-site');
        const connEl = form.querySelector('#cr-conn-id');
        const dbEl = form.querySelector('#cr-db');
        const urlEl = form.querySelector('#cr-url');

        const payload = buildSchedulePayload(
          {
            name: nameEl.value,
            task_type: typeSel.value,
            cron_expr: form.querySelector('#cr-expr').value,
            command: cmdEl.value,
            site: siteEl.value,
            conn_id: connEl.value,
            db: dbEl.value,
            url: urlEl.value,
            method: form.querySelector('#cr-method')?.value || 'GET',
            body: form.querySelector('#cr-body')?.value || '',
            max_age_days: form.querySelector('#cr-max-age').value,
            within_days: form.querySelector('#cr-within').value,
            enabled: form.querySelector('#cr-enabled').checked,
          },
          existing
        );

        if (!payload.name) { setFieldError(nameEl, t('cronReqName')); return false; }
        if (payload.task_type === 'shell' && (!payload.command || /[\r\n]/.test(payload.command))) {
          setFieldError(cmdEl, t('cronReqCommand'));
          return false;
        }
        if (payload.task_type === 'backup_site_config' && !payload.task_params.site) {
          setFieldError(siteEl, t('cronReqSite'));
          return false;
        }
        if (payload.task_type === 'backup_db' && (!payload.task_params.conn_id || !payload.task_params.db)) {
          setFieldError(connEl, t('cronReqDB'));
          return false;
        }
        if (payload.task_type === 'url_curl' && !/^https?:\/\//.test(payload.task_params.url || '')) {
          setFieldError(urlEl, t('cronReqURL'));
          return false;
        }

        await keelAPI.saveSchedule(payload, isEdit);
        toast(t('common.saved'), 'ok');
        await reload();
        return true;
      },
    });
  };

  body.innerHTML = `<div class="card">
    <div class="card-head">
      <span class="text-xs subtle num">${esc(t('common.totalItems', { total: tasks.length }))}</span>
    </div>
    <div class="table-wrap is-cards">
      <table class="responsive-table">
        <thead><tr>
          <th>${esc(t('cronColName'))}</th>
          <th>${esc(t('cronColType'))}</th>
          <th>${esc(t('cronColSchedule'))}</th>
          <th>${esc(t('cronColNext'))}</th>
          <th>${esc(t('cronColTarget'))}</th>
          <th>${esc(t('cronColLast'))}</th>
          <th></th>
        </tr></thead>
        <tbody>
          ${
            tasks.length === 0
              ? `<tr><td colspan="7" class="empty-cell">${emptyState({
                  iconName: 'automation',
                  title: t('cronEmpty'),
                  actionHTML: `<button type="button" class="btn btn-primary btn-sm" id="cr-empty-add">${icon('plus', 13)}<span>${esc(t('commonNewCron'))}</span></button>`,
                })}</td></tr>`
              : tasks
                  .map((tk, idx) => {
                    const targetText = formatScheduleTarget(tk);
                    return `<tr>
                      <td class="col-primary fw-500">${esc(tk.name)}${tk.enabled === false ? ` ${badgeForStatus('disabled')}` : ''}</td>
                      <td data-label="${esc(t('cronColType'))}">${taskTypeBadge(tk, t)}</td>
                      <td data-label="${esc(t('cronColSchedule'))}"><div class="mono text-xs">${esc(tk.cron_expr)}</div><div class="text-xs subtle">${esc(cronHumanize(tk.cron_expr, ctx.lang()))}</div></td>
                      <td class="num text-xs nowrap" data-label="${esc(t('cronColNext'))}">${tk.next_run_at ? esc(formatTime(tk.next_run_at, ctx.lang())) : '-'}</td>
                      <td class="mono text-xs truncate max-w-220" title="${esc(targetText)}" data-label="${esc(t('cronColTarget'))}">${esc(targetText)}</td>
                      <td class="text-xs" data-label="${esc(t('cronColLast'))}">${tk.last_status ? badgeForStatus(tk.last_status) : '-'} ${tk.last_run_at ? `<span class="num nowrap">${esc(formatTime(tk.last_run_at, ctx.lang()))}</span>` : ''}</td>
                      <td class="col-actions"><div class="table-actions">
                        <button type="button" class="btn btn-sm" data-cr-run="${esc(tk.id)}">${esc(t('runNow'))}</button>
                        <button type="button" class="btn btn-sm" data-cr-edit="${esc(tk.id)}">${esc(t('common.edit'))}</button>
                        <span data-cr-more="${idx}"></span>
                      </div></td>
                    </tr>`;
                  })
                  .join('')
          }
        </tbody>
      </table>
    </div>
  </div>`;

  if (headerHandlers) headerHandlers.newCron = () => { openScheduleModal(null); };
  body.querySelector('#cr-empty-add')?.addEventListener('click', () => { openScheduleModal(null); });
  body.querySelectorAll('[data-cr-edit]').forEach((b) =>
    b.addEventListener('click', () => {
      const existing = tasks.find((tk) => tk.id === b.dataset.crEdit);
      if (existing) openScheduleModal(existing);
    })
  );

  body.querySelectorAll('[data-cr-run]').forEach((b) =>
    b.addEventListener('click', () =>
      withBusy(b, async () => {
        try {
          const res = await keelAPI.runSchedule(b.dataset.crRun);
          toast(res?.output || t('cron.runTriggered'), 'ok');
          reload();
        } catch (err) { toast(err.message, 'error'); }
      })
    )
  );

  const openScheduleHistory = (taskID, taskName, busyEl) =>
    withBusy(busyEl, async () => {
      try {
        const runs = asArray(await keelAPI.scheduleRuns(taskID, 30));
        openDrawer({
          title: `${t('cronHistory')}: ${taskName}`,
          size: 'lg',
          bodyHTML:
            runs.length === 0
              ? emptyState({ iconName: 'automation', title: t('common.noData') })
              : `<div class="stack-v">${runs
                  .map(
                    (r) => `<div class="settings-section">
                      <div class="row-between">
                        <div class="row gap-sm">
                          ${badgeForStatus(r.status || (r.exit_code === 0 ? 'ok' : 'error'))}
                          <span class="num text-xs">${esc(formatTime(r.started_at || r.timestamp, ctx.lang()))}</span>
                        </div>
                        <span class="badge mono num">${esc(r.duration_ms || 0)}ms</span>
                      </div>
                      <pre class="code-block">${esc(r.output || r.stdout || r.stderr || '-')}</pre>
                    </div>`
                  )
                  .join('')}</div>`,
        });
      } catch (err) { toast(err.message, 'error'); }
    });

  const deleteScheduleTask = async (taskID, taskName, busyEl) => {
    const ok = await confirmDialog({
      title: t('confirmDeleteTitle', { name: taskName }),
      message: t('confirmDeleteIrreversible'),
      danger: true,
    });
    if (!ok) return;
    withBusy(busyEl, async () => {
      try {
        await keelAPI.deleteSchedule(taskID);
        toast(t('common.deleted'), 'ok');
        reload();
      } catch (err) { toast(err.message, 'error'); }
    });
  };

  tasks.forEach((tk, idx) => {
    const slot = body.querySelector(`[data-cr-more="${idx}"]`);
    if (!slot) return;
    const menu = createOverflowMenu(
      [
        {
          label: t('cronHistory'),
          icon: 'activity',
          dataset: { crHist: tk.id, crName: tk.name },
          onClick: () => openScheduleHistory(tk.id, tk.name, menu.querySelector('.overflow-trigger')),
        },
        { divider: true },
        {
          label: t('common.delete'),
          icon: 'trash',
          danger: true,
          dataset: { crDel: tk.id, crName: tk.name },
          onClick: () => deleteScheduleTask(tk.id, tk.name, menu.querySelector('.overflow-trigger')),
        },
      ],
      { label: t('common.moreActions'), align: 'right' }
    );
    trackMenu(menu);
    slot.replaceWith(menu);
  });
}

function renderS3ObjectsTable(objects, lang, t) {
  const list = asArray(objects);
  if (list.length === 0) {
    return `<div class="card-body"><div class="text-xs subtle">${esc(t('s3.objectsEmpty'))}</div></div>`;
  }
  return `<div class="table-wrap is-cards"><table class="responsive-table">
    <thead><tr>
      <th>${esc(t('s3.colKey'))}</th>
      <th>${esc(t('s3.colSize'))}</th>
      <th>${esc(t('s3.colModified'))}</th>
      <th>${esc(t('s3.colActions'))}</th>
    </tr></thead>
    <tbody>${list
      .map(
        (obj, idx) => `<tr>
          <td class="col-primary mono text-xs truncate" title="${esc(obj.key || '')}">${esc(obj.key || '')}</td>
          <td class="num text-xs nowrap" data-label="${esc(t('s3.colSize'))}">${esc(formatBytes(obj.size || 0))}</td>
          <td class="num text-xs nowrap" data-label="${esc(t('s3.colModified'))}">${obj.last_modified ? esc(formatTime(obj.last_modified, lang)) : '-'}</td>
          <td class="col-actions"><div class="table-actions">
            <button type="button" class="btn btn-sm" data-s3-dl="${esc(obj.key)}">${esc(t('s3.download'))}</button>
            <button type="button" class="btn btn-sm" data-s3-restore="${esc(obj.key)}">${esc(t('s3.restore'))}</button>
            <span data-s3-more="${idx}"></span>
          </div></td>
        </tr>`
      )
      .join('')}</tbody>
  </table></div>`;
}

function renderPolicySummaryRows(policies, lang, t) {
  if (policies.length === 0) {
    return `<div class="card-body"><div class="text-xs subtle">${esc(t('common.none'))}</div></div>`;
  }
  return policies
    .map((p) => {
      const enabled = p.enabled !== false;
      const cronExpr = p.schedule_cron || '-';
      const human = p.schedule_cron ? cronHumanize(p.schedule_cron, lang) : '';
      const includes = asArray(p.include_paths).join(', ');
      return `<div class="attention-item">
        <div class="attention-left">
          <div class="stack-meta">
            <div class="stack-title-row">
              <strong class="text-sm">${esc(p.name || '-')}</strong>
              <span class="badge${enabled ? ' ok' : ''}">${esc(enabled ? t('common.enabled') : t('common.disabled'))}</span>
              <span class="badge${p.encrypt ? ' ok' : ''}">${p.encrypt ? 'AES-256-GCM' : esc(t('backup.unencrypted'))}</span>
            </div>
            <div class="text-xs subtle">
              <span class="mono">${esc(cronExpr)}</span>${human ? ` · ${esc(human)}` : ''} · <span class="mono">${esc(p.target || 'all')}</span>${includes ? ` · <span class="mono truncate" title="${esc(includes)}">${esc(includes)}</span>` : ''}
            </div>
          </div>
        </div>
        <span class="text-xs subtle num nowrap">${esc(t('s3.retentionCount'))}: ${esc(p.retention_count || 7)}</span>
      </div>`;
    })
    .join('');
}

function buildPolicyRowHTML(p, idx, t) {
  const includes = asArray(p.include_paths).join(', ');
  const idPrefix = `pol-${idx}`;
  return `<div class="settings-section" data-pol-row="${idx}">
    <div class="form-grid">
      <div class="field"><label for="${idPrefix}-name">${esc(t('common.name'))}</label><input class="input" id="${idPrefix}-name" data-pol-k="name" value="${esc(p.name || '')}" placeholder="nightly" /></div>
      <div class="field"><label for="${idPrefix}-target">${esc(t('common.target'))}</label><input class="input mono" id="${idPrefix}-target" data-pol-k="target" value="${esc(p.target || 'all')}" /></div>
    </div>
    <div class="form-grid">
      <div class="field"><label for="${idPrefix}-cron">${esc(t('cronFieldCron'))}</label><input class="input mono" id="${idPrefix}-cron" data-pol-k="schedule_cron" value="${esc(p.schedule_cron || '0 3 * * *')}" /></div>
      <div class="field"><label for="${idPrefix}-ret">${esc(t('s3.retentionCount'))}</label><input class="input num" id="${idPrefix}-ret" type="number" min="1" data-pol-k="retention_count" value="${esc(p.retention_count || 7)}" /></div>
    </div>
    <div class="field"><label for="${idPrefix}-paths">${esc(t('nav_files'))} (CSV)</label><input class="input mono" id="${idPrefix}-paths" data-pol-k="include_paths" value="${esc(includes)}" placeholder="${esc(t('cron.backupTargetsPlaceholder'))}" /></div>
    <div class="row-between">
      <div class="row">
        <label class="checkbox"><input type="checkbox" data-pol-k="encrypt"${p.encrypt ? ' checked' : ''} /> <span>AES-256-GCM</span></label>
        <label class="checkbox"><input type="checkbox" data-pol-k="enabled"${p.enabled !== false ? ' checked' : ''} /> <span>${esc(t('common.enabled'))}</span></label>
      </div>
      <button type="button" class="btn btn-sm btn-danger" data-pol-rm="${idx}">${esc(t('common.delete'))}</button>
    </div>
  </div>`;
}

async function renderBackups(body, ctx, reload, headerHandlers, isStale = () => false, trackMenu = (m) => m) {
  const t = ctx.t;
  const [archivesResp, policiesResp, s3Resp, settingsResp] = await Promise.all([
    keelAPI.backupArchives(ctx.scope.signal),
    keelAPI.backupPolicies(ctx.scope.signal).catch(() => []),
    api('/api/v1/backups/s3', { signal: ctx.scope.signal }).catch(() => ({ config: {}, has_secret: false })),
    keelAPI.settings(ctx.scope.signal).catch(() => ({})),
  ]);
  if (isStale()) return;
  const archives = asArray(archivesResp);
  const policies = asArray(policiesResp);
  let s3Cfg = s3Resp?.config || {};
  let s3HasSecret = Boolean(s3Resp?.has_secret);
  let s3Ready = Boolean(s3Cfg.enabled && s3HasSecret);
  const passphraseSet = Boolean(settingsResp?.backup_passphrase_set);
  let s3Objects = [];
  if (s3Ready) {
    const objResp = await api('/api/v1/backups/s3/objects', { signal: ctx.scope.signal }).catch(() => ({ objects: [] }));
    if (isStale()) return;
    s3Objects = asArray(objResp?.objects);
  }

  let s3Menus = [];
  const clearS3Menus = () => {
    while (s3Menus.length) {
      const m = s3Menus.pop();
      try { m.destroy?.(); } catch { /* ignore */ }
    }
  };
  trackMenu({ destroy: clearS3Menus });

  body.innerHTML = `<div class="stack-v">
    <div class="card">
      ${cardHead({
        title: t('backupArchives'),
        subtitle: t('backupSub'),
        actionsHTML: `
          <label class="sr-only" for="bk-pass">${esc(t('backupPassphraseHint'))}</label>
          <input class="input max-w-220" id="bk-pass" type="password" placeholder="${esc(t('backupPassphraseHint'))}" aria-label="${esc(t('backupPassphraseHint'))}" autocomplete="off" />
        `,
      })}
      <div class="attention-item">
        <div class="attention-left">
          <span class="badge${passphraseSet ? ' ok' : ' warn'}">${esc(passphraseSet ? t('set.backupPassphraseSet') : t('set.backupPassphraseUnset'))}</span>
          <span class="text-xs muted">${esc(t('set.backupPassphraseHint'))}</span>
        </div>
        <button type="button" class="btn btn-sm" id="bk-goto-pass">${esc(t('common.edit'))}</button>
      </div>
      <div class="table-wrap is-cards">
        <table class="responsive-table">
          <thead><tr>
            <th>${esc(t('common.name'))}</th>
            <th>${esc(t('common.size'))}</th>
            <th>${esc(t('common.type'))}</th>
            <th>SHA-256</th>
            <th>${esc(t('common.time'))}</th>
            <th></th>
          </tr></thead>
          <tbody>
            ${
              archives.length === 0
                ? `<tr><td colspan="6" class="empty-cell">${emptyState({
                    iconName: 'backups',
                    title: t('backupEmpty'),
                    actionHTML: `<button type="button" class="btn btn-primary btn-sm" id="bk-empty-run">${icon('play', 13)}<span>${esc(t('runNow'))}</span></button>`,
                  })}</td></tr>`
                : archives
                    .map(
                      (a, idx) => `<tr>
                        <td class="col-primary mono text-xs truncate" title="${esc(a.filename)}">${esc(a.filename)}</td>
                        <td class="num text-xs nowrap" data-label="${esc(t('common.size'))}">${esc(formatBytes(a.size_bytes))}</td>
                        <td data-label="${esc(t('common.type'))}">${a.encrypted ? '<span class="badge ok">AES-256-GCM</span>' : `<span class="badge">${esc(t('common.none'))}</span>`}</td>
                        <td class="mono text-xs" data-label="SHA-256">${esc(String(a.sha256 || '').slice(0, 12))}</td>
                        <td class="num text-xs nowrap" data-label="${esc(t('common.time'))}">${esc(formatTime(a.created_at, ctx.lang()))}</td>
                        <td class="col-actions"><div class="table-actions">
                          <button type="button" class="btn btn-sm" data-dl-bk="${esc(a.id)}" data-bk-name="${esc(a.filename)}">${esc(t('common.download'))}</button>
                          <button type="button" class="btn btn-sm" data-restore="${esc(a.id)}">${esc(t('s3.restore'))}</button>
                          <span data-bk-more="${idx}"></span>
                        </div></td>
                      </tr>`
                    )
                    .join('')
            }
          </tbody>
        </table>
      </div>
    </div>

    <div class="card">
      ${cardHead({
        title: t('backupPoliciesTitle', { n: policies.length }),
        actionsHTML: `<button type="button" class="btn btn-sm" id="bk-pol-edit">${esc(t('common.edit'))}</button>`,
      })}
      ${renderPolicySummaryRows(policies, ctx.lang(), t)}
    </div>

    <div class="card">
      ${cardHead({
        title: t('s3.title'),
        subtitle: t('s3.subtitle'),
        actionsHTML: `
          <span class="badge${s3Cfg.enabled ? ' ok' : ''}" id="s3-enabled-badge">${esc(s3Cfg.enabled ? t('common.enabled') : t('common.disabled'))}</span>
          <span class="badge ok" id="s3-secret-badge"${s3HasSecret ? '' : ' hidden'}>${esc(t('s3.secretConfigured'))}</span>
          <button type="button" class="btn btn-sm" id="s3-test">${esc(t('s3.test'))}</button>
          <button type="button" class="btn btn-primary btn-sm" id="s3-save">${esc(t('s3.save'))}</button>
        `,
      })}
      <div class="card-body stack-v">
        <div class="inline-alert warn" id="s3-not-configured-alert" role="status"${s3HasSecret ? ' hidden' : ''}>
          ${icon('alert-triangle', 15)}<span>${esc(t('s3.notConfiguredHint'))}</span>
        </div>
        <div class="form-row-3">
          <div class="field"><label for="s3-endpoint">${esc(t('s3.endpoint'))}</label><input class="input mono" id="s3-endpoint" value="${esc(s3Cfg.endpoint || '')}" placeholder="https://s3.amazonaws.com" /></div>
          <div class="field"><label for="s3-region">${esc(t('s3.region'))}</label><input class="input mono" id="s3-region" value="${esc(s3Cfg.region || '')}" placeholder="us-east-1" /></div>
          <div class="field"><label for="s3-bucket">${esc(t('s3.bucket'))}</label><input class="input mono" id="s3-bucket" value="${esc(s3Cfg.bucket || '')}" placeholder="keel-backups" /></div>
        </div>
        <div class="form-row-3">
          <div class="field"><label for="s3-prefix">${esc(t('s3.prefix'))}</label><input class="input mono" id="s3-prefix" value="${esc(s3Cfg.prefix || '')}" placeholder="prod/" /></div>
          <div class="field"><label for="s3-ak">${esc(t('s3.accessKey'))}</label><input class="input mono" id="s3-ak" value="${esc(s3Cfg.access_key_id || '')}" autocomplete="off" /></div>
          <div class="field"><label for="s3-retention">${esc(t('s3.retentionCount'))}</label><input class="input num" type="number" min="0" id="s3-retention" value="${esc(s3Cfg.retention_count || 0)}" /></div>
        </div>
        <div class="field">
          <label for="s3-sk">${esc(t('s3.secretKey'))}</label>
          <input class="input mono" type="password" id="s3-sk" placeholder="${esc(s3HasSecret ? t('s3.secretPlaceholder') : '')}" autocomplete="new-password" />
        </div>
        <div class="row">
          <label class="checkbox"><input type="checkbox" id="s3-enabled"${s3Cfg.enabled ? ' checked' : ''} /> <span>${esc(t('s3.enabled'))}</span></label>
          <label class="checkbox"><input type="checkbox" id="s3-auto-upload"${s3Cfg.auto_upload_s3 ? ' checked' : ''} /> <span>${esc(t('s3.autoUpload'))}</span></label>
          <label class="checkbox"><input type="checkbox" id="s3-path-style"${s3Cfg.use_path_style ? ' checked' : ''} /> <span>${esc(t('s3.pathStyle'))}</span></label>
          <label class="checkbox"><input type="checkbox" id="s3-insecure"${s3Cfg.allow_insecure_http ? ' checked' : ''} /> <span>${esc(t('s3.allowInsecureHttp'))}</span></label>
        </div>
        <details>
          <summary class="text-xs muted">${esc(t('common.optional'))}: ${esc(t('s3.secretKey'))} ID</summary>
          <div class="field mt-sm">
            <label class="sr-only" for="s3-sk-name">${esc(t('s3.secretKey'))}</label>
            <input class="input mono" id="s3-sk-name" value="${esc(s3Cfg.secret_key_name || 'backup_s3_secret_key')}" />
          </div>
        </details>
      </div>
    </div>

    <div class="card">
      ${cardHead({
        title: t('s3.objectsTitle'),
        actionsHTML: `
          <button type="button" class="btn btn-sm" id="s3-refresh"${s3Ready ? '' : ' disabled'}>${icon('refresh', 13)}<span>${esc(t('s3.refreshObjects'))}</span></button>
          <button type="button" class="btn btn-sm btn-danger" id="s3-prune"${s3Ready ? '' : ' disabled'}>${esc(t('s3.prune'))}</button>
        `,
      })}
      <div id="s3-objects-wrap">${renderS3ObjectsTable(s3Objects, ctx.lang(), t)}</div>
    </div>
  </div>`;

  const deleteS3Object = async (key, busyEl) => {
    const ok = await confirmDialog({
      title: t('s3.delete'),
      message: t('s3.deleteConfirm', { key }),
      danger: true,
    });
    if (!ok) return;
    withBusy(busyEl, async () => {
      try {
        await keelAPI.s3DeleteObject(key);
        toast(t('s3.deleted', { key }), 'ok');
        await refreshS3Objects();
      } catch (err) { toast(err.message, 'error'); }
    });
  };

  const bindS3ObjectButtons = () => {
    clearS3Menus();
    const wrap = body.querySelector('#s3-objects-wrap');
    if (!wrap) return;
    wrap.querySelectorAll('[data-s3-dl]').forEach((b) =>
      b.addEventListener('click', () =>
        withBusy(b, async () => {
          try {
            toast(t('s3.downloading'), 'info');
            await keelAPI.s3Download(b.dataset.s3Dl, '', { signal: ctx.scope.signal });
          } catch (err) { toast(err.message, 'error'); }
        })
      )
    );
    wrap.querySelectorAll('[data-s3-restore]').forEach((b) =>
      b.addEventListener('click', () =>
        withBusy(b, async () => {
          const key = b.dataset.s3Restore;
          try {
            const prev = await keelAPI.s3RestoreObject(key, { dry_run: true });
            const files = asArray(prev?.files);
            formModal({
              title: `${t('s3.restoreDryRun')}: ${key}`,
              size: 'md',
              danger: true,
              submitLabel: t('s3.restore'),
              cancelLabel: t('common.cancel'),
              bodyHTML: `<div class="stack-v">
                <div class="inline-alert warn" role="alert">${icon('alert-triangle', 15)}<span>${esc(t('s3.restoreConfirm', { key }))}</span></div>
                <pre class="code-block">${esc(files.length ? files.join('\n') : JSON.stringify(prev, null, 2))}</pre>
              </div>`,
              onSubmit: async () => {
                await keelAPI.s3RestoreObject(key, { confirm: true });
                toast(t('s3.restored', { key }), 'ok');
                await reload();
                return true;
              },
            });
          } catch (err) { toast(err.message, 'error'); }
        })
      )
    );
    s3Objects.forEach((obj, idx) => {
      const slot = wrap.querySelector(`[data-s3-more="${idx}"]`);
      if (!slot) return;
      const menu = createOverflowMenu(
        [
          {
            label: t('s3.delete'),
            icon: 'trash',
            danger: true,
            dataset: { s3Del: obj.key },
            onClick: () => deleteS3Object(obj.key, menu.querySelector('.overflow-trigger')),
          },
        ],
        { label: t('common.moreActions'), align: 'right' }
      );
      s3Menus.push(menu);
      slot.replaceWith(menu);
    });
  };

  const refreshS3Objects = async () => {
    const wrap = body.querySelector('#s3-objects-wrap');
    try {
      const resp = await api('/api/v1/backups/s3/objects', { signal: ctx.scope.signal });
      if (isStale()) return;
      s3Objects = asArray(resp?.objects);
      if (wrap) wrap.innerHTML = renderS3ObjectsTable(s3Objects, ctx.lang(), t);
      bindS3ObjectButtons();
    } catch (err) {
      if (err?.name === 'AbortError' || isStale()) return;
      toast(err.message, 'error');
    }
  };
  bindS3ObjectButtons();

  body.querySelector('#bk-goto-pass')?.addEventListener('click', () => {
    ctx.navigate('settings', { params: { tab: 'general' } });
  });

  // Update S3 state in place without wiping the Backups tab or typed passphrase in #bk-pass.
  const syncS3UIInPlace = () => {
    s3Ready = Boolean(s3Cfg.enabled && s3HasSecret);
    const enabledBadge = body.querySelector('#s3-enabled-badge');
    if (enabledBadge) {
      enabledBadge.className = `badge${s3Cfg.enabled ? ' ok' : ''}`;
      enabledBadge.textContent = s3Cfg.enabled ? t('common.enabled') : t('common.disabled');
    }
    const secretBadge = body.querySelector('#s3-secret-badge');
    if (secretBadge) secretBadge.hidden = !s3HasSecret;
    const warnAlert = body.querySelector('#s3-not-configured-alert');
    if (warnAlert) warnAlert.hidden = s3HasSecret;
    const skInput = body.querySelector('#s3-sk');
    if (skInput) {
      skInput.value = '';
      skInput.placeholder = s3HasSecret ? t('s3.secretPlaceholder') : '';
    }
    const refreshBtn = body.querySelector('#s3-refresh');
    if (refreshBtn) refreshBtn.disabled = !s3Ready;
    const pruneBtn = body.querySelector('#s3-prune');
    if (pruneBtn) pruneBtn.disabled = !s3Ready;
    body.querySelectorAll('[data-s3-upload]').forEach((itemBtn) => {
      itemBtn.disabled = !s3Ready;
      itemBtn.title = s3Ready ? '' : t('s3.disabledHint');
    });
  };

  body.querySelector('#s3-save')?.addEventListener('click', (e) =>
    withBusy(e.currentTarget, async () => {
      const payload = {
        enabled: body.querySelector('#s3-enabled').checked,
        auto_upload_s3: body.querySelector('#s3-auto-upload').checked,
        endpoint: body.querySelector('#s3-endpoint').value.trim(),
        region: body.querySelector('#s3-region').value.trim(),
        bucket: body.querySelector('#s3-bucket').value.trim(),
        prefix: body.querySelector('#s3-prefix').value.trim(),
        access_key_id: body.querySelector('#s3-ak').value.trim(),
        secret_key_name: body.querySelector('#s3-sk-name')?.value.trim() || 'backup_s3_secret_key',
        use_path_style: body.querySelector('#s3-path-style').checked,
        allow_insecure_http: body.querySelector('#s3-insecure').checked,
        retention_count: Number(body.querySelector('#s3-retention').value) || 0,
      };
      const secretKey = body.querySelector('#s3-sk').value.trim();
      if (secretKey) payload.secret_key = secretKey;
      try {
        await api('/api/v1/backups/s3', { method: 'PUT', body: payload });
        s3Cfg = { ...s3Cfg, ...payload };
        if (secretKey) s3HasSecret = true;
        syncS3UIInPlace();
        toast(t('common.saved'), 'ok');
        if (s3Ready) {
          await refreshS3Objects();
        } else {
          s3Objects = [];
          const wrap = body.querySelector('#s3-objects-wrap');
          if (wrap) wrap.innerHTML = renderS3ObjectsTable(s3Objects, ctx.lang(), t);
          bindS3ObjectButtons();
        }
      } catch (err) { toast(err.message, 'error'); }
    })
  );

  body.querySelector('#s3-test')?.addEventListener('click', (e) =>
    withBusy(e.currentTarget, async () => {
      try {
        await api('/api/v1/backups/s3/test', { method: 'POST' });
        toast(t('s3.testOk'), 'ok');
      } catch (err) { toast(err.message, 'error'); }
    })
  );

  body.querySelector('#s3-refresh')?.addEventListener('click', (e) =>
    withBusy(e.currentTarget, refreshS3Objects)
  );

  body.querySelector('#s3-prune')?.addEventListener('click', async (e) => {
    const btn = e.currentTarget;
    const keep = Number(body.querySelector('#s3-retention').value) || 0;
    const ok = await confirmDialog({
      title: t('s3.prune'),
      message: t('s3.pruneConfirm', { keep: keep || s3Cfg.retention_count || 0 }),
      danger: true,
    });
    if (!ok) return;
    withBusy(btn, async () => {
      try {
        const res = await api('/api/v1/backups/s3/prune', { method: 'POST', body: { keep } });
        const count = Array.isArray(res?.deleted) ? res.deleted.length : Number(res?.deleted || 0);
        toast(t('s3.pruned', { count }), 'ok');
        await refreshS3Objects();
      } catch (err) { toast(err.message, 'error'); }
    });
  });

  const runBackupNow = (btn) =>
    withBusy(btn, async () => {
      try {
        const res = await keelAPI.runBackup({ passphrase: body.querySelector('#bk-pass')?.value || '' });
        toast(`${t('backupArchives')}: ${res.filename}`, 'ok');
        reload();
      } catch (err) { toast(err.message, 'error'); }
    });
  if (headerHandlers) headerHandlers.runBackup = (btn) => runBackupNow(btn);
  body.querySelector('#bk-empty-run')?.addEventListener('click', (e) => runBackupNow(e.currentTarget));

  body.querySelectorAll('[data-dl-bk]').forEach((b) =>
    b.addEventListener('click', () =>
      withBusy(b, async () => {
        try {
          await apiDownload(
            `/api/v1/backups/archives/${encodeURIComponent(b.dataset.dlBk)}/download`,
            b.dataset.bkName || 'backup.tar.gz',
            { signal: ctx.scope.signal }
          );
        } catch (err) { toast(err.message, 'error'); }
      })
    )
  );

  body.querySelectorAll('[data-restore]').forEach((b) =>
    b.addEventListener('click', () =>
      withBusy(b, async () => {
        const pass = body.querySelector('#bk-pass')?.value || '';
        try {
          const prev = await keelAPI.restorePreview(b.dataset.restore, pass);
          formModal({
            title: `${t('s3.restore')}: ${prev.filename}`,
            size: 'md',
            danger: true,
            submitLabel: t('common.confirm'),
            cancelLabel: t('common.cancel'),
            bodyHTML: `<div class="stack-v">
              ${prev.safety_note ? `<div class="inline-alert warn" role="alert">${icon('alert-triangle', 15)}<span>${esc(prev.safety_note)}</span></div>` : ''}
              <pre class="code-block">${esc(asArray(prev.files).join('\n') || '-')}</pre>
            </div>`,
            onSubmit: async () => {
              const res = await keelAPI.restoreBackup(b.dataset.restore, pass);
              toast(`${t('common.saved')}: ${res.restored_files}`, 'ok');
              reload();
              return true;
            },
          });
        } catch (err) { toast(err.message, 'error'); }
      })
    )
  );

  const verifyArchive = (archiveID, busyEl) =>
    withBusy(busyEl, async () => {
      try {
        const res = await keelAPI.verifyBackup(archiveID, body.querySelector('#bk-pass')?.value || '');
        toast(res.message, res.valid ? 'ok' : 'error');
      } catch (err) { toast(err.message, 'error'); }
    });

  const uploadArchiveS3 = (filename, busyEl) =>
    withBusy(busyEl, async () => {
      try {
        await api('/api/v1/backups/s3/upload', { method: 'POST', body: { name: filename } });
        toast(t('s3.uploaded', { name: filename }), 'ok');
        await refreshS3Objects();
      } catch (err) { toast(err.message, 'error'); }
    });

  const deleteArchive = async (archiveID, filename, busyEl) => {
    const ok = await confirmDialog({
      title: t('confirmDeleteTitle', { name: filename }),
      message: t('confirmDeleteIrreversible'),
      danger: true,
    });
    if (!ok) return;
    withBusy(busyEl, async () => {
      try {
        await keelAPI.deleteBackup(archiveID);
        toast(t('common.deleted'), 'ok');
        reload();
      } catch (err) { toast(err.message, 'error'); }
    });
  };

  archives.forEach((a, idx) => {
    const slot = body.querySelector(`[data-bk-more="${idx}"]`);
    if (!slot) return;
    const menu = createOverflowMenu(
      [
        {
          label: t('common.verify'),
          icon: 'checkCircle',
          dataset: { verify: a.id },
          onClick: () => verifyArchive(a.id, menu.querySelector('.overflow-trigger')),
        },
        {
          label: t('s3.upload'),
          icon: 'upload',
          disabled: !s3Ready,
          title: s3Ready ? '' : t('s3.disabledHint'),
          dataset: { s3Upload: a.filename },
          onClick: () => uploadArchiveS3(a.filename, menu.querySelector('.overflow-trigger')),
        },
        { divider: true },
        {
          label: t('common.delete'),
          icon: 'trash',
          danger: true,
          dataset: { delBk: a.id, bkName: a.filename },
          onClick: () => deleteArchive(a.id, a.filename, menu.querySelector('.overflow-trigger')),
        },
      ],
      { label: t('common.moreActions'), align: 'right' }
    );
    trackMenu(menu);
    slot.replaceWith(menu);
  });

  body.querySelector('#bk-pol-edit')?.addEventListener('click', () => {
    const draft = policies.map((p) => ({ ...p }));
    let rawDirty = false;

    const collectPolicies = (listEl) =>
      [...listEl.querySelectorAll('[data-pol-row]')].map((row) => ({
        id: draft[Number(row.dataset.polRow)]?.id || '',
        name: row.querySelector('[data-pol-k="name"]').value.trim(),
        target: row.querySelector('[data-pol-k="target"]').value.trim() || 'all',
        schedule_cron: row.querySelector('[data-pol-k="schedule_cron"]').value.trim(),
        retention_count: Number(row.querySelector('[data-pol-k="retention_count"]').value) || 7,
        include_paths: row.querySelector('[data-pol-k="include_paths"]').value.split(',').map((s) => s.trim()).filter(Boolean),
        encrypt: Boolean(row.querySelector('[data-pol-k="encrypt"]').checked),
        enabled: Boolean(row.querySelector('[data-pol-k="enabled"]').checked),
      }));

    formModal({
      title: t('backupPoliciesTitle', { n: draft.length }),
      drawer: true,
      size: 'lg',
      submitLabel: t('common.save'),
      cancelLabel: t('common.cancel'),
      bodyHTML: `<div class="stack-v">
        <div class="row-between">
          <button type="button" class="btn btn-sm" id="pol-add">${icon('plus', 13)}<span>${esc(t('common.add'))}</span></button>
        </div>
        <div class="stack-v" id="pol-list">${draft.map((p, idx) => buildPolicyRowHTML(p, idx, t)).join('')}</div>
        <details>
          <summary class="text-xs muted">${esc(t('common.viewRaw'))}</summary>
          <textarea class="textarea mono ta-lg mt-sm" id="pol-json" aria-label="${esc(t('common.viewRaw'))}">${esc(JSON.stringify(draft, null, 2))}</textarea>
        </details>
      </div>`,
      onOpen: ({ form }) => {
        const listEl = form.querySelector('#pol-list');
        const jsonEl = form.querySelector('#pol-json');
        const rawDetails = form.querySelector('details');

        const syncJsonFromForm = () => {
          if (jsonEl) jsonEl.value = JSON.stringify(collectPolicies(listEl), null, 2);
          rawDirty = false;
        };

        listEl?.addEventListener('click', (e) => {
          const rmBtn = e.target.closest('[data-pol-rm]');
          if (!rmBtn) return;
          rmBtn.closest('[data-pol-row]')?.remove();
          syncJsonFromForm();
        });
        listEl?.addEventListener('input', syncJsonFromForm);
        listEl?.addEventListener('change', syncJsonFromForm);

        jsonEl?.addEventListener('input', () => {
          rawDirty = true;
        });
        rawDetails?.addEventListener('toggle', () => {
          if (rawDetails.open && !rawDirty && jsonEl) {
            jsonEl.value = JSON.stringify(collectPolicies(listEl), null, 2);
          }
        });

        form.querySelector('#pol-add')?.addEventListener('click', () => {
          const next = { name: '', target: 'all', schedule_cron: '0 3 * * *', include_paths: ['sites', 'stacks', 'services'], retention_count: 7, encrypt: false, enabled: true };
          const idx = draft.length;
          draft.push(next);
          const tpl = document.createElement('template');
          tpl.innerHTML = buildPolicyRowHTML(next, idx, t);
          listEl.appendChild(tpl.content);
          syncJsonFromForm();
        });
      },
      onSubmit: async ({ form, setFieldError }) => {
        const listEl = form.querySelector('#pol-list');
        const jsonEl = form.querySelector('#pol-json');
        let payload;
        if (rawDirty) {
          try {
            const parsed = JSON.parse(jsonEl.value);
            if (!Array.isArray(parsed)) {
              setFieldError(jsonEl, t('common.error'));
              return false;
            }
            payload = parsed;
          } catch (err) {
            setFieldError(jsonEl, err?.message || t('common.error'));
            return false;
          }
        } else {
          payload = collectPolicies(listEl);
        }
        await keelAPI.saveBackupPolicies(payload);
        toast(t('common.saved'), 'ok');
        reload();
        return true;
      },
    });
  });
}

async function renderRevisions(body, ctx, reload, isStale = () => false) {
  const t = ctx.t;
  const target = ctx.route.params?.target || '';
  const list = asArray(await keelAPI.revisions(target, 60, ctx.scope.signal));
  if (isStale()) return;

  body.innerHTML = `<div class="card">
    ${cardHead({
      title: t('revisionTimeline'),
      actionsHTML: `
        <input class="input toolbar-search mono" id="rev-filter" value="${esc(target)}" placeholder="${esc(t('common.search'))}..." aria-label="${esc(t('common.search'))}" />
        ${target ? `<button type="button" class="btn btn-sm btn-ghost" id="rev-clear">${esc(t('common.clear'))}</button>` : ''}
      `,
    })}
    <div class="table-wrap is-cards">
      <table class="responsive-table">
        <thead><tr>
          <th>${esc(t('common.time'))}</th>
          <th>${esc(t('common.target'))}</th>
          <th>${esc(t('common.summary'))}</th>
          <th>${esc(t('audit.colActor'))}</th>
          <th></th>
        </tr></thead>
        <tbody>
          ${
            list.length === 0
              ? `<tr><td colspan="5" class="empty-cell">${emptyState({ iconName: 'gitBranch', title: t('revisionsEmpty') })}</td></tr>`
              : list
                  .map(
                    (r) => `<tr>
                      <td class="num text-xs nowrap" data-label="${esc(t('common.time'))}">${esc(formatTime(r.created_at, ctx.lang()))}</td>
                      <td class="col-primary mono text-xs truncate" title="${esc(r.path)}" data-label="${esc(t('common.target'))}">${esc(r.path)}</td>
                      <td class="col-full" data-label="${esc(t('common.summary'))}">${esc(r.summary)}</td>
                      <td class="text-xs subtle nowrap" data-label="${esc(t('audit.colActor'))}">${esc(r.source)} · ${esc(r.author)}</td>
                      <td class="col-actions"><div class="table-actions">
                        <button type="button" class="btn btn-sm" data-rdiff="${esc(r.id)}">${esc(t('plan.diffToggle'))}</button>
                        <button type="button" class="btn btn-sm btn-danger" data-rback="${esc(r.id)}">${esc(t('rollbackNow'))}</button>
                      </div></td>
                    </tr>`
                  )
                  .join('')
          }
        </tbody>
      </table>
    </div>
  </div>`;

  body.querySelector('#rev-filter')?.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') ctx.navigate('automation', { params: { tab: 'revisions', target: e.target.value.trim() } });
  });
  body.querySelector('#rev-clear')?.addEventListener('click', () => {
    ctx.navigate('automation', { params: { tab: 'revisions' } });
  });
  body.querySelectorAll('[data-rdiff]').forEach((b) =>
    b.addEventListener('click', () =>
      withBusy(b, async () => {
        try {
          const res = await keelAPI.revisionDiff(b.dataset.rdiff);
          openDrawer({ title: b.dataset.rdiff, size: 'lg', bodyHTML: renderDiff(res.diff) });
          bindDiffControls(document.getElementById('modal-root'));
        } catch (err) { toast(err.message, 'error'); }
      })
    )
  );
  body.querySelectorAll('[data-rback]').forEach((b) =>
    b.addEventListener('click', async () => {
      const ok = await confirmDialog({ title: t('rollbackNow'), message: b.dataset.rback, danger: true });
      if (!ok) return;
      withBusy(b, async () => {
        try {
          await keelAPI.rollbackRevision(b.dataset.rback);
          toast(t('common.saved'), 'ok');
          reload();
        } catch (err) { toast(err.message, 'error'); }
      });
    })
  );
}
