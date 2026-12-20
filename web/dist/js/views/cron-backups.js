// View 12: Cron Schedules, Backups & Revisions — cronHumanize, run history drawer, policy CRUD, encrypted verify & dry-run restore.

import { api, keelAPI } from '../api.js';
import {
  esc,
  asArray,
  openModal,
  openDrawer,
  confirmDialog,
  toast,
  withBusy,
  formatBytes,
  formatTime,
  cronHumanize,
  badgeForStatus,
} from '../core/dom.js';
import { renderDiff, bindDiffControls } from '../core/diff.js';
import { icon } from '../icons.js';
import { cardHead, tabsBar, emptyState } from '../core/widgets.js';

export async function mount(el, ctx) {
  const t = ctx.t;
  const validTabs = ['cron', 'backups', 'revisions'];
  let tab = validTabs.includes(ctx.route.params?.tab) ? ctx.route.params.tab : 'cron';

  const render = async () => {
    el.innerHTML = `<div class="card">
      ${tabsBar(
        [
          { id: 'cron', label: t('tabCron'), icon: 'automation' },
          { id: 'backups', label: t('tabBackups'), icon: 'backups' },
          { id: 'revisions', label: t('tabRevisions'), icon: 'gitBranch' },
        ],
        tab,
        'auto-tabs'
      )}
      <div id="auto-body"></div>
    </div>`;
    el.querySelectorAll('#auto-tabs .tab-btn').forEach((b) =>
      b.addEventListener('click', () => { tab = b.dataset.tab; render(); })
    );
    const body = el.querySelector('#auto-body');
    if (tab === 'backups') await renderBackups(body, ctx, render);
    else if (tab === 'revisions') await renderRevisions(body, ctx, render);
    else await renderCron(body, ctx, render);
  };

  await render();
}

export const CRON_TASK_TYPES = ['shell', 'backup_site', 'backup_db', 'url_curl', 'clean_logs', 'renew_ssl'];

const TASK_TYPE_BADGE = {
  shell: '',
  backup_site: 'info',
  backup_db: 'info',
  url_curl: 'accent',
  clean_logs: 'warn',
  renew_ssl: 'ok',
};

export function normalizeTaskType(task) {
  const raw = String(task?.task_type || '').trim();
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
  const taskType = CRON_TASK_TYPES.includes(form.task_type) ? form.task_type : 'shell';
  const payload = {
    name: String(form.name || '').trim(),
    task_type: taskType,
    cron_expr: String(form.cron_expr || '').trim(),
    command: '',
    enabled: Boolean(form.enabled),
  };
  if (existing?.id) payload.id = existing.id;

  if (taskType === 'shell') {
    payload.command = String(form.command || '').trim();
    return payload;
  }

  const params = {};
  if (taskType === 'backup_site') {
    params.site = String(form.site || '').trim();
  } else if (taskType === 'backup_db') {
    params.conn_id = String(form.conn_id || '').trim();
    params.db = String(form.db || '').trim();
  } else if (taskType === 'url_curl') {
    const method = String(form.method || 'GET').toUpperCase() === 'POST' ? 'POST' : 'GET';
    params.url = String(form.url || '').trim();
    params.method = method;
    if (method === 'POST' && form.body) params.body = String(form.body);
  } else if (taskType === 'clean_logs') {
    params.max_age_days = String(form.max_age_days || '30').trim();
  } else if (taskType === 'renew_ssl') {
    params.within_days = String(form.within_days || '30').trim();
  }
  payload.task_params = params;
  return payload;
}

function taskTypeBadge(task, t) {
  const tt = normalizeTaskType(task);
  const tone = TASK_TYPE_BADGE[tt] || '';
  return `<span class="badge${tone ? ` ${tone}` : ''}">${esc(t(`cronType_${tt}`))}</span>`;
}

async function renderCron(body, ctx, reload) {
  const t = ctx.t;
  const tasks = asArray(await keelAPI.schedules(ctx.scope.signal));

  const openScheduleModal = async (existing = null) => {
    const isEdit = Boolean(existing?.id);
    const initType = normalizeTaskType(existing);
    const p = existing?.task_params || {};
    const initMethod = String(p.method || 'GET').toUpperCase() === 'POST' ? 'POST' : 'GET';
    const initCron = existing?.cron_expr || '0 3 * * *';

    const [sitesResp, connsResp] = await Promise.all([
      keelAPI.sites(ctx.scope.signal).catch(() => []),
      keelAPI.dbConnections(ctx.scope.signal).catch(() => []),
    ]);
    const siteNames = asArray(sitesResp).map((s) => s?.name).filter(Boolean);
    const dbConns = asArray(connsResp).filter((c) => c?.id);

    openModal({
      title: isEdit ? t('cronEditTitle') : t('cronCreateTitle'),
      size: 'md',
      bodyHTML: `
        <div class="form-grid">
          <div class="field">
            <label for="cr-name">${esc(t('cronFieldName'))}</label>
            <input class="input" id="cr-name" value="${esc(existing?.name || '')}" placeholder="nightly-backup" />
          </div>
          <div class="field">
            <label for="cr-type">${esc(t('cronTaskType'))}</label>
            <select class="select" id="cr-type">
              ${CRON_TASK_TYPES.map((tt) => `<option value="${esc(tt)}"${tt === initType ? ' selected' : ''}>${esc(t(`cronType_${tt}`))}</option>`).join('')}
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
        <div class="field" data-cr-sec="backup_site"${initType !== 'backup_site' ? ' hidden' : ''}>
          <label for="cr-site">${esc(t('cronFieldSite'))}</label>
          <input class="input mono" id="cr-site" list="cr-site-list" value="${esc(p.site || '')}" placeholder="example-site" />
          <datalist id="cr-site-list">${siteNames.map((n) => `<option value="${esc(n)}"></option>`).join('')}</datalist>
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
        <div class="field" data-cr-sec="clean_logs"${initType !== 'clean_logs' ? ' hidden' : ''}>
          <label for="cr-max-age">${esc(t('cronFieldMaxAgeDays'))}</label>
          <input class="input num" id="cr-max-age" type="number" min="1" max="3650" value="${esc(p.max_age_days || '30')}" />
          <div class="field-hint">${esc(t('cronHintCleanLogs'))}</div>
        </div>
        <div class="field" data-cr-sec="renew_ssl"${initType !== 'renew_ssl' ? ' hidden' : ''}>
          <label for="cr-within">${esc(t('cronFieldWithinDays'))}</label>
          <input class="input num" id="cr-within" type="number" min="1" max="90" value="${esc(p.within_days || '30')}" />
          <div class="field-hint">${esc(t('cronHintRenewSSL'))}</div>
        </div>
        <label class="row text-sm">
          <input type="checkbox" class="checkbox" id="cr-enabled"${existing?.enabled === false ? '' : ' checked'} />
          <span>${esc(t('cronFieldEnabled'))}</span>
        </label>
      `,
      footerHTML: `<button type="button" class="btn btn-primary" id="cr-save">${esc(t('save'))}</button>`,
      onMount: (root, close) => {
        const typeSel = root.querySelector('#cr-type');
        const methodSel = root.querySelector('#cr-method');
        const bodyWrap = root.querySelector('#cr-body-wrap');
        const exprIn = root.querySelector('#cr-expr');
        const hint = root.querySelector('#cr-human');

        const syncType = () => {
          const val = typeSel.value;
          root.querySelectorAll('[data-cr-sec]').forEach((sec) => {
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

        root.querySelector('#cr-save')?.addEventListener('click', (e) => {
          const payload = buildSchedulePayload(
            {
              name: root.querySelector('#cr-name').value,
              task_type: typeSel.value,
              cron_expr: exprIn.value,
              command: root.querySelector('#cr-cmd').value,
              site: root.querySelector('#cr-site').value,
              conn_id: root.querySelector('#cr-conn-id').value,
              db: root.querySelector('#cr-db').value,
              url: root.querySelector('#cr-url').value,
              method: methodSel?.value || 'GET',
              body: root.querySelector('#cr-body')?.value || '',
              max_age_days: root.querySelector('#cr-max-age').value,
              within_days: root.querySelector('#cr-within').value,
              enabled: root.querySelector('#cr-enabled').checked,
            },
            existing
          );

          if (!payload.name) { toast(t('cronReqName'), 'error'); return; }
          if (payload.task_type === 'shell' && (!payload.command || /[\r\n]/.test(payload.command))) {
            toast(t('cronReqCommand'), 'error');
            return;
          }
          if (payload.task_type === 'backup_site' && !payload.task_params.site) {
            toast(t('cronReqSite'), 'error');
            return;
          }
          if (payload.task_type === 'backup_db' && (!payload.task_params.conn_id || !payload.task_params.db)) {
            toast(t('cronReqDB'), 'error');
            return;
          }
          if (payload.task_type === 'url_curl' && !/^https?:\/\//.test(payload.task_params.url || '')) {
            toast(t('cronReqURL'), 'error');
            return;
          }

          withBusy(e.currentTarget, async () => {
            try {
              await keelAPI.saveSchedule(payload, isEdit);
              toast(t('save'), 'ok');
              close();
              reload();
            } catch (err) { toast(err.message, 'error'); }
          });
        });
      },
    });
  };

  body.innerHTML = `
    ${cardHead({
      title: t('tabCron'),
      actionsHTML: `<button type="button" class="btn btn-primary btn-sm" id="cr-new">${icon('plus', 13)}<span>${esc(t('create'))}</span></button>`,
    })}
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
              ? `<tr><td colspan="7" class="empty-cell">${emptyState({ iconName: 'automation', title: t('cronEmpty') })}</td></tr>`
              : tasks
                  .map(
                    (tk) => `<tr>
                      <td class="col-primary fw-500">${esc(tk.name)}${tk.enabled === false ? ` ${badgeForStatus('disabled')}` : ''}</td>
                      <td data-label="${esc(t('cronColType'))}">${taskTypeBadge(tk, t)}</td>
                      <td data-label="${esc(t('cronColSchedule'))}"><div class="mono text-xs">${esc(tk.cron_expr)}</div><div class="text-xs subtle">${esc(cronHumanize(tk.cron_expr, ctx.lang()))}</div></td>
                      <td class="num text-xs nowrap" data-label="${esc(t('cronColNext'))}">${tk.next_run_at ? formatTime(tk.next_run_at, ctx.lang()) : '-'}</td>
                      <td class="mono text-xs truncate max-w-220" data-label="${esc(t('cronColTarget'))}">${esc(formatScheduleTarget(tk))}</td>
                      <td class="text-xs" data-label="${esc(t('cronColLast'))}">${tk.last_status ? badgeForStatus(tk.last_status) : '-'} ${tk.last_run_at ? formatTime(tk.last_run_at, ctx.lang()) : ''}</td>
                      <td class="col-actions"><div class="table-actions">
                        <button type="button" class="btn btn-sm" data-cr-run="${esc(tk.id)}">${esc(t('runNow'))}</button>
                        <button type="button" class="btn btn-sm" data-cr-edit="${esc(tk.id)}">${esc(t('edit'))}</button>
                        <button type="button" class="btn btn-sm btn-ghost" data-cr-hist="${esc(tk.id)}" data-cr-name="${esc(tk.name)}">${esc(t('cronHistory'))}</button>
                        <button type="button" class="btn btn-sm btn-danger" data-cr-del="${esc(tk.id)}" data-cr-name="${esc(tk.name)}">${esc(t('delete'))}</button>
                      </div></td>
                    </tr>`
                  )
                  .join('')
          }
        </tbody>
      </table>
    </div>
  `;

  body.querySelector('#cr-new')?.addEventListener('click', () => { openScheduleModal(null); });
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
          toast(res?.output || 'OK', 'ok');
          reload();
        } catch (err) { toast(err.message, 'error'); }
      })
    )
  );

  body.querySelectorAll('[data-cr-hist]').forEach((b) =>
    b.addEventListener('click', () =>
      withBusy(b, async () => {
        try {
          const runs = asArray(await keelAPI.scheduleRuns(b.dataset.crHist, 30));
          openDrawer({
            title: `${t('cronHistory')}: ${b.dataset.crName}`,
            size: 'lg',
            bodyHTML:
              runs.length === 0
                ? emptyState({ iconName: 'automation', title: t('noResults') })
                : `<div class="stack-v">${runs
                    .map(
                      (r) => `<div class="card"><div class="card-head"><div class="row">${badgeForStatus(r.status || (r.exit_code === 0 ? 'ok' : 'error'))}<span class="num text-xs">${formatTime(r.started_at || r.timestamp, ctx.lang())}</span><span class="badge mono">${esc(r.duration_ms || 0)}ms</span></div></div><div class="card-body"><pre class="code-block">${esc(r.output || r.stdout || r.stderr || '-')}</pre></div></div>`
                    )
                    .join('')}</div>`,
          });
        } catch (err) { toast(err.message, 'error'); }
      })
    )
  );

  body.querySelectorAll('[data-cr-del]').forEach((b) =>
    b.addEventListener('click', async () => {
      const ok = await confirmDialog({ title: t('confirmDeleteTitle', { name: b.dataset.crName }), message: t('confirmDeleteIrreversible'), danger: true });
      if (!ok) return;
      withBusy(b, async () => {
        try { await keelAPI.deleteSchedule(b.dataset.crDel); toast(t('delete'), 'ok'); reload(); }
        catch (err) { toast(err.message, 'error'); }
      });
    })
  );
}

function renderS3ObjectsTable(objects, lang) {
  const list = asArray(objects);
  if (list.length === 0) {
    return `<div class="text-xs subtle">No remote objects loaded.</div>`;
  }
  return `<div class="table-wrap is-cards"><table class="responsive-table">
    <thead><tr><th>Key</th><th>Size</th><th>Last Modified</th></tr></thead>
    <tbody>${list
      .map(
        (obj) => `<tr>
          <td class="col-primary mono text-xs">${esc(obj.key || '')}</td>
          <td class="num text-xs" data-label="Size">${formatBytes(obj.size || 0)}</td>
          <td class="num text-xs nowrap" data-label="Modified">${obj.last_modified ? esc(formatTime(obj.last_modified, lang)) : '-'}</td>
        </tr>`
      )
      .join('')}</tbody>
  </table></div>`;
}

async function renderBackups(body, ctx, reload) {
  const t = ctx.t;
  const [archivesResp, policiesResp, s3Resp] = await Promise.all([
    keelAPI.backupArchives(ctx.scope.signal),
    keelAPI.backupPolicies(ctx.scope.signal).catch(() => []),
    api('/api/v1/backups/s3', { signal: ctx.scope.signal }).catch(() => ({ config: {}, has_secret: false })),
  ]);
  const archives = asArray(archivesResp);
  const policies = asArray(policiesResp);
  const s3Cfg = s3Resp?.config || {};
  const s3HasSecret = Boolean(s3Resp?.has_secret);
  let s3Objects = [];
  if (s3Cfg.enabled && s3HasSecret) {
    const objResp = await api('/api/v1/backups/s3/objects', { signal: ctx.scope.signal }).catch(() => ({ objects: [] }));
    s3Objects = asArray(objResp?.objects);
  }

  body.innerHTML = `
    ${cardHead({
      title: t('backupArchives'),
      subtitle: t('backupSub'),
      actionsHTML: `
        <input class="input max-w-220" id="bk-pass" type="password" placeholder="${esc(t('backupPassphraseHint'))}" aria-label="${esc(t('backupPassphraseHint'))}" autocomplete="off" />
        <button type="button" class="btn btn-primary btn-sm" id="bk-run">${icon('play', 13)}<span>${esc(t('runNow'))}</span></button>
      `,
    })}
    <div class="table-wrap is-cards">
      <table class="responsive-table">
        <thead><tr><th>File</th><th>Size</th><th>Encryption</th><th>SHA-256</th><th>Time</th><th></th></tr></thead>
        <tbody>
          ${
            archives.length === 0
              ? `<tr><td colspan="6" class="empty-cell">${emptyState({ iconName: 'backups', title: t('backupEmpty') })}</td></tr>`
              : archives
                  .map(
                    (a) => `<tr>
                      <td class="col-primary mono text-xs">${esc(a.filename)}</td>
                      <td class="num text-xs" data-label="Size">${formatBytes(a.size_bytes)}</td>
                      <td data-label="Enc">${a.encrypted ? '<span class="badge ok">AES-256</span>' : '<span class="badge">tar.gz</span>'}</td>
                      <td class="mono text-xs" data-label="SHA">${esc(String(a.sha256 || '').slice(0, 12))}</td>
                      <td class="num text-xs nowrap" data-label="Time">${formatTime(a.created_at, ctx.lang())}</td>
                      <td class="col-actions"><div class="table-actions">
                        <button type="button" class="btn btn-sm" data-s3-upload="${esc(a.filename)}">Upload to S3</button>
                        <button type="button" class="btn btn-sm" data-verify="${esc(a.id)}">${esc(t('verify'))}</button>
                        <button type="button" class="btn btn-sm" data-restore="${esc(a.id)}">${esc(t('restore'))}</button>
                        <a class="btn btn-sm" href="/api/v1/backups/archives/${encodeURIComponent(a.id)}/download" download>${esc(t('download'))}</a>
                        <button type="button" class="btn btn-sm btn-danger" data-del-bk="${esc(a.id)}" data-bk-name="${esc(a.filename)}">${esc(t('delete'))}</button>
                      </div></td>
                    </tr>`
                  )
                  .join('')
          }
        </tbody>
      </table>
    </div>
    <div class="card-body stack-v">
      <div>
        <div class="row-between mb-md">
          <h3 class="card-title">${esc(t('backupPoliciesTitle', { n: policies.length }))}</h3>
          <button type="button" class="btn btn-sm" id="bk-pol-edit">${esc(t('edit'))}</button>
        </div>
        <div class="text-xs subtle">${policies.length ? policies.map((p) => `<span class="badge">${esc(p.name)} · ${esc(p.schedule_cron || '-')} · ${p.encrypt ? 'ENC' : 'PLAIN'}</span>`).join(' ') : '-'}</div>
      </div>

      <div class="card">
        <div class="card-body stack-v">
          <div class="row-between">
            <div class="row">
              <h3 class="card-title">Off-Site S3 Storage</h3>
              <span class="badge${s3Cfg.enabled ? ' ok' : ''}">${s3Cfg.enabled ? 'enabled' : 'disabled'}</span>
              <span class="badge${s3HasSecret ? ' ok' : ''}">${s3HasSecret ? 'secret set' : 'secret missing'}</span>
            </div>
            <div class="row gap-sm">
              <button type="button" class="btn btn-sm" id="s3-test">Test Connection</button>
              <button type="button" class="btn btn-sm" id="s3-refresh">${icon('refresh', 13)}<span>Refresh Objects</span></button>
              <button type="button" class="btn btn-sm btn-danger" id="s3-prune">Prune</button>
              <button type="button" class="btn btn-primary btn-sm" id="s3-save">${esc(t('save'))}</button>
            </div>
          </div>
          <div class="form-row-3">
            <div class="field"><label for="s3-endpoint">Endpoint</label><input class="input mono" id="s3-endpoint" value="${esc(s3Cfg.endpoint || '')}" placeholder="https://s3.amazonaws.com" /></div>
            <div class="field"><label for="s3-region">Region</label><input class="input mono" id="s3-region" value="${esc(s3Cfg.region || '')}" placeholder="us-east-1" /></div>
            <div class="field"><label for="s3-bucket">Bucket</label><input class="input mono" id="s3-bucket" value="${esc(s3Cfg.bucket || '')}" placeholder="keel-backups" /></div>
          </div>
          <div class="form-row-3">
            <div class="field"><label for="s3-prefix">Prefix</label><input class="input mono" id="s3-prefix" value="${esc(s3Cfg.prefix || '')}" placeholder="prod/" /></div>
            <div class="field"><label for="s3-ak">Access Key ID</label><input class="input mono" id="s3-ak" value="${esc(s3Cfg.access_key_id || '')}" autocomplete="off" /></div>
            <div class="field"><label for="s3-sk-name">Secret Vault Key</label><input class="input mono" id="s3-sk-name" value="${esc(s3Cfg.secret_key_name || 'backup_s3_secret_key')}" /></div>
          </div>
          <div class="form-row">
            <div class="field"><label for="s3-sk">Secret Key (write-only)</label><input class="input mono" type="password" id="s3-sk" placeholder="Leave blank to preserve existing" autocomplete="new-password" /></div>
            <div class="field"><label for="s3-retention">Retention Count</label><input class="input num" type="number" min="0" id="s3-retention" value="${esc(s3Cfg.retention_count || 0)}" /></div>
          </div>
          <div class="row">
            <label class="checkbox"><input type="checkbox" id="s3-enabled"${s3Cfg.enabled ? ' checked' : ''} /> Enabled</label>
            <label class="checkbox"><input type="checkbox" id="s3-path-style"${s3Cfg.use_path_style ? ' checked' : ''} /> Use path style</label>
            <label class="checkbox"><input type="checkbox" id="s3-insecure"${s3Cfg.allow_insecure_http ? ' checked' : ''} /> Allow insecure HTTP</label>
          </div>
          <div id="s3-objects-wrap">${renderS3ObjectsTable(s3Objects, ctx.lang())}</div>
        </div>
      </div>
    </div>
  `;

  const refreshS3Objects = async () => {
    const wrap = body.querySelector('#s3-objects-wrap');
    try {
      const resp = await api('/api/v1/backups/s3/objects', { signal: ctx.scope.signal });
      s3Objects = asArray(resp?.objects);
      if (wrap) wrap.innerHTML = renderS3ObjectsTable(s3Objects, ctx.lang());
    } catch (err) {
      toast(err.message, 'error');
    }
  };

  body.querySelector('#s3-save')?.addEventListener('click', (e) =>
    withBusy(e.currentTarget, async () => {
      const payload = {
        enabled: body.querySelector('#s3-enabled').checked,
        endpoint: body.querySelector('#s3-endpoint').value.trim(),
        region: body.querySelector('#s3-region').value.trim(),
        bucket: body.querySelector('#s3-bucket').value.trim(),
        prefix: body.querySelector('#s3-prefix').value.trim(),
        access_key_id: body.querySelector('#s3-ak').value.trim(),
        secret_key_name: body.querySelector('#s3-sk-name').value.trim(),
        use_path_style: body.querySelector('#s3-path-style').checked,
        allow_insecure_http: body.querySelector('#s3-insecure').checked,
        retention_count: Number(body.querySelector('#s3-retention').value) || 0,
      };
      const secretKey = body.querySelector('#s3-sk').value.trim();
      if (secretKey) payload.secret_key = secretKey;
      try {
        await api('/api/v1/backups/s3', { method: 'PUT', body: payload });
        body.querySelector('#s3-sk').value = '';
        toast('S3 storage settings saved', 'ok');
        reload();
      } catch (err) { toast(err.message, 'error'); }
    })
  );

  body.querySelector('#s3-test')?.addEventListener('click', (e) =>
    withBusy(e.currentTarget, async () => {
      try {
        await api('/api/v1/backups/s3/test', { method: 'POST' });
        toast('S3 connection succeeded', 'ok');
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
      title: 'Prune remote S3 archives',
      message: keep > 0 ? `Delete older remote archives and keep the newest ${keep}?` : 'Prune remote archives using the saved retention count?',
      danger: true,
    });
    if (!ok) return;
    withBusy(btn, async () => {
      try {
        const res = await api('/api/v1/backups/s3/prune', { method: 'POST', body: { keep } });
        const count = Array.isArray(res?.deleted) ? res.deleted.length : Number(res?.deleted || 0);
        toast(`Pruned ${count} remote archive(s)`, 'ok');
        await refreshS3Objects();
      } catch (err) { toast(err.message, 'error'); }
    });
  });

  body.querySelectorAll('[data-s3-upload]').forEach((b) =>
    b.addEventListener('click', () =>
      withBusy(b, async () => {
        try {
          await api('/api/v1/backups/s3/upload', { method: 'POST', body: { name: b.dataset.s3Upload } });
          toast(`Uploaded ${b.dataset.s3Upload} to S3`, 'ok');
          await refreshS3Objects();
        } catch (err) { toast(err.message, 'error'); }
      })
    )
  );

  body.querySelector('#bk-run')?.addEventListener('click', (e) =>
    withBusy(e.currentTarget, async () => {
      try {
        const res = await keelAPI.runBackup({ passphrase: body.querySelector('#bk-pass').value });
        toast(res.filename, 'ok');
        reload();
      } catch (err) { toast(err.message, 'error'); }
    })
  );
  body.querySelectorAll('[data-verify]').forEach((b) =>
    b.addEventListener('click', () =>
      withBusy(b, async () => {
        try {
          const res = await keelAPI.verifyBackup(b.dataset.verify, body.querySelector('#bk-pass').value);
          toast(res.message, res.valid ? 'ok' : 'error');
        } catch (err) { toast(err.message, 'error'); }
      })
    )
  );
  body.querySelectorAll('[data-restore]').forEach((b) =>
    b.addEventListener('click', () =>
      withBusy(b, async () => {
        const pass = body.querySelector('#bk-pass').value;
        try {
          const prev = await keelAPI.restorePreview(b.dataset.restore, pass);
          openModal({
            title: `${t('restore')}: ${prev.filename}`,
            bodyHTML: `<div class="stack-v"><div class="badge warn">${esc(prev.safety_note || '')}</div><pre class="code-block">${esc(asArray(prev.files).join('\n') || '-')}</pre></div>`,
            footerHTML: `<button type="button" class="btn btn-primary" id="do-restore">${esc(t('confirm'))}</button>`,
            onMount: (root, close) => {
              root.querySelector('#do-restore')?.addEventListener('click', (e) =>
                withBusy(e.currentTarget, async () => {
                  try {
                    const res = await keelAPI.restoreBackup(b.dataset.restore, pass);
                    toast(`${res.restored_files} files`, 'ok');
                    close();
                    reload();
                  } catch (err) { toast(err.message, 'error'); }
                })
              );
            },
          });
        } catch (err) { toast(err.message, 'error'); }
      })
    )
  );
  body.querySelectorAll('[data-del-bk]').forEach((b) =>
    b.addEventListener('click', async () => {
      const ok = await confirmDialog({ title: t('confirmDeleteTitle', { name: b.dataset.bkName }), message: t('confirmDeleteIrreversible'), danger: true });
      if (!ok) return;
      withBusy(b, async () => {
        try { await keelAPI.deleteBackup(b.dataset.delBk); toast(t('delete'), 'ok'); reload(); }
        catch (err) { toast(err.message, 'error'); }
      });
    })
  );
  body.querySelector('#bk-pol-edit')?.addEventListener('click', () => {
    openDrawer({
      title: 'Backup Policies JSON',
      bodyHTML: `<textarea class="textarea ta-lg" id="pol-json">${esc(JSON.stringify(policies, null, 2))}</textarea>`,
      footerHTML: `<button type="button" class="btn btn-primary" id="pol-save">${esc(t('save'))}</button>`,
      onMount: (root, close) => {
        root.querySelector('#pol-save')?.addEventListener('click', (e) =>
          withBusy(e.currentTarget, async () => {
            try {
              const parsed = JSON.parse(root.querySelector('#pol-json').value);
              await keelAPI.saveBackupPolicies(parsed);
              toast(t('save'), 'ok');
              close();
              reload();
            } catch (err) { toast(err.message, 'error'); }
          })
        );
      },
    });
  });
}

async function renderRevisions(body, ctx, reload) {
  const t = ctx.t;
  let target = ctx.route.params?.target || '';
  const list = asArray(await keelAPI.revisions(target, 60, ctx.scope.signal));

  body.innerHTML = `
    ${cardHead({
      title: t('revisionTimeline'),
      actionsHTML: `<input class="input toolbar-search mono" id="rev-filter" value="${esc(target)}" placeholder="target filter..." />`,
    })}
    <div class="table-wrap is-cards">
      <table class="responsive-table">
        <thead><tr><th>Time</th><th>Target</th><th>Summary</th><th>Actor</th><th></th></tr></thead>
        <tbody>
          ${
            list.length === 0
              ? `<tr><td colspan="5" class="empty-cell">${emptyState({ iconName: 'gitBranch', title: t('revisionsEmpty') })}</td></tr>`
              : list
                  .map(
                    (r) => `<tr>
                      <td class="num text-xs nowrap" data-label="Time">${formatTime(r.created_at, ctx.lang())}</td>
                      <td class="col-primary mono text-xs">${esc(r.path)}</td>
                      <td data-label="Summary">${esc(r.summary)}</td>
                      <td class="text-xs subtle nowrap" data-label="Actor">${esc(r.source)} · ${esc(r.author)}</td>
                      <td class="col-actions"><div class="table-actions">
                        <button type="button" class="btn btn-sm" data-rdiff="${esc(r.id)}">Diff</button>
                        <button type="button" class="btn btn-sm btn-danger" data-rback="${esc(r.id)}">${esc(t('rollbackNow'))}</button>
                      </div></td>
                    </tr>`
                  )
                  .join('')
          }
        </tbody>
      </table>
    </div>
  `;

  body.querySelector('#rev-filter')?.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') ctx.navigate('automation', { params: { tab: 'revisions', target: e.target.value.trim() } });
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
        try { await keelAPI.rollbackRevision(b.dataset.rback); toast('OK', 'ok'); reload(); }
        catch (err) { toast(err.message, 'error'); }
      });
    })
  );
}
