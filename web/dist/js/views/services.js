// View 8: Native Services (systemd) — Semantic header, restrained row actions, in-place reload, Go/Node/Python templates, and declarative preview action.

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
  badgeForStatus,
} from '../core/dom.js';
import { renderDiff, renderCommands, bindDiffControls } from '../core/diff.js';
import { icon } from '../icons.js';
import { emptyState, errorCard, createOverflowMenu } from '../core/widgets.js';

function isServiceActive(svc) {
  const st = String(svc?.status || '').toLowerCase();
  if (st === 'active' || st === 'running' || st === 'reloading' || st === 'activating') return true;
  if (st === 'inactive' || st === 'stopped' || st === 'dead' || st === 'failed' || st === 'not-found') return false;
  return Boolean(svc?.pid);
}

export async function mount(el, ctx) {
  const t = ctx.t;
  let services = [];
  let rowMenus = [];

  const destroyRowMenus = () => {
    while (rowMenus.length) {
      const m = rowMenus.pop();
      try { m.destroy(); } catch { /* ignore */ }
    }
  };
  ctx.scope.onCleanup(destroyRowMenus);

  el.innerHTML = `
    <div class="stack-v">
      <header class="page-header">
        <div>
          <h1 class="page-title">${esc(t('servicesTitle'))}</h1>
          <p class="page-subtitle">${esc(t('pageSub_services'))}</p>
        </div>
        <div class="page-actions">
          <button type="button" class="btn btn-primary btn-sm" id="btn-new-svc">${icon('plus', 13)}<span>${esc(t('commonNewService'))}</span></button>
        </div>
      </header>
      <div id="svc-content"></div>
    </div>
  `;

  const contentEl = el.querySelector('#svc-content');

  const runServiceAction = (name, act, busyTarget) =>
    withBusy(busyTarget, async () => {
      try {
        const res = await keelAPI.serviceAction(name, act);
        openDrawer({
          title: `${name} (${act})`,
          bodyHTML: `<div class="stack-v">${res.command ? renderCommands([res.command]) : ''}<pre class="code-block">${esc(res.output || t('status.ok'))}</pre></div>`,
        });
        await reloadServices();
      } catch (err) { toast(err.message, 'error'); }
    });

  const deleteService = async (name, busyTarget) => {
    const ok = await confirmDialog({ title: t('confirmDeleteTitle', { name }), message: t('confirmDeleteReversible'), danger: true });
    if (!ok) return;
    withBusy(busyTarget, async () => {
      try {
        await keelAPI.deleteService(name);
        toast(t('common.deleted'), 'ok');
        await reloadServices();
      } catch (err) { toast(err.message, 'error'); }
    });
  };

  const openEditor = (existing) => {
    const s = existing || {
      name: '',
      exec_start: '/usr/local/bin/myapp',
      working_dir: '/srv/app',
      user: 'www-data',
      restart_policy: 'on-failure',
      enabled: true,
    };
    const read = (form) => ({
      name: form.querySelector('#sv-name').value.trim(),
      user: form.querySelector('#sv-user').value.trim(),
      exec_start: form.querySelector('#sv-exec').value.trim(),
      working_dir: form.querySelector('#sv-dir').value.trim(),
      restart_policy: form.querySelector('#sv-restart').value,
      enabled: true,
    });
    const validate = (form, payload, setErr) => {
      let ok = true;
      if (!payload.name) {
        setErr(form.querySelector('#sv-name'), t('common.required'));
        ok = false;
      }
      if (!payload.exec_start) {
        setErr(form.querySelector('#sv-exec'), t('common.required'));
        ok = false;
      }
      return ok;
    };

    formModal({
      title: existing ? `${t('commonEdit')}: ${s.name}` : t('commonNewService'),
      size: 'lg',
      drawer: true,
      submitLabel: t('common.save'),
      cancelLabel: t('common.cancel'),
      initialFocus: existing ? '#sv-exec' : '#sv-name',
      secondaryActions: [
        {
          id: 'sv-prev-btn',
          label: t('previewDiff'),
          onClick: ({ form, setFieldError: setErr, button }) => {
            const payload = read(form);
            if (!validate(form, payload, setErr)) return;
            withBusy(button, async () => {
              try {
                const p = await keelAPI.previewService(payload, existing ? 'update' : 'create');
                const box = form.querySelector('#sv-prev');
                box.innerHTML = `<div class="stack-v">${renderDiff(p.diff)}<pre class="code-block">${esc(p.rendered_config || '')}</pre>${renderCommands(p.equivalent_commands, '', { dryRun: p.dry_run })}</div>`;
                bindDiffControls(box);
              } catch (err) { toast(err.message, 'error'); }
            });
          },
        },
      ],
      bodyHTML: `
        <div class="row mb-md">
          <button type="button" class="chip" id="tpl-go">${esc('Go')}</button>
          <button type="button" class="chip" id="tpl-node">${esc('Node.js')}</button>
          <button type="button" class="chip" id="tpl-py">${esc('Python')}</button>
        </div>
        <div class="form-row">
          <div class="field"><label for="sv-name">${esc(t('colName'))}</label><input class="input mono" id="sv-name" value="${esc(s.name)}" ${existing ? 'readonly' : ''} placeholder="api-worker" /></div>
          <div class="field"><label for="sv-user">${esc(t('username'))}</label><input class="input mono" id="sv-user" value="${esc(s.user || '')}" /></div>
        </div>
        <div class="field"><label for="sv-exec">ExecStart</label><input class="input mono" id="sv-exec" value="${esc(s.exec_start)}" /></div>
        <div class="form-row">
          <div class="field"><label for="sv-dir">WorkingDirectory</label><input class="input mono" id="sv-dir" value="${esc(s.working_dir || '')}" /></div>
          <div class="field"><label for="sv-restart">${esc(t('svcRestart'))}</label><select class="select" id="sv-restart"><option value="on-failure"${s.restart_policy === 'on-failure' ? ' selected' : ''}>on-failure</option><option value="always"${s.restart_policy === 'always' ? ' selected' : ''}>always</option><option value="no"${s.restart_policy === 'no' ? ' selected' : ''}>no</option></select></div>
        </div>
        <div id="sv-prev" class="mt-md"></div>
      `,
      onOpen: ({ form }) => {
        const execEl = form.querySelector('#sv-exec');
        form.querySelector('#tpl-go')?.addEventListener('click', () => {
          if (execEl) { execEl.value = '/srv/app/server --addr 127.0.0.1:8080'; setFieldError(execEl, ''); }
        });
        form.querySelector('#tpl-node')?.addEventListener('click', () => {
          if (execEl) { execEl.value = '/usr/bin/node /srv/app/index.js'; setFieldError(execEl, ''); }
        });
        form.querySelector('#tpl-py')?.addEventListener('click', () => {
          if (execEl) { execEl.value = '/srv/app/.venv/bin/python -m uvicorn main:app --port 8000'; setFieldError(execEl, ''); }
        });
      },
      onSubmit: async ({ form, setFieldError: setErr }) => {
        const payload = read(form);
        if (!validate(form, payload, setErr)) return false;
        await keelAPI.saveService(payload, Boolean(existing));
        toast(t('common.saved'), 'ok');
        await reloadServices();
        return true;
      },
    });
  };

  const paintList = () => {
    if (!contentEl) return;
    destroyRowMenus();
    contentEl.innerHTML = `<div class="card">
      <div class="table-wrap is-cards">
        <table class="responsive-table">
          <thead><tr>
            <th>${esc(t('colName'))}</th>
            <th>${esc(t('colStatus'))}</th>
            <th>ExecStart</th>
            <th>${esc(t('svcRestart'))}</th>
            <th>${esc(t('colActions'))}</th>
          </tr></thead>
          <tbody id="svc-tbody">
            ${
              services.length === 0
                ? `<tr><td colspan="5" class="empty-cell">${emptyState({ iconName: 'services', title: t('servicesEmpty') })}</td></tr>`
                : services
                    .map((s, idx) => {
                      const active = isServiceActive(s);
                      const statusKey = s.status || (s.enabled ? 'enabled' : 'inactive');
                      const execText = s.exec_start || '-';
                      return `<tr>
                        <td class="col-primary" data-label="${esc(t('colName'))}">
                          <div class="mono bold">${esc(s.name)}</div>
                          ${s.pid ? `<div class="mono text-xs subtle num">PID ${esc(s.pid)}</div>` : ''}
                        </td>
                        <td data-label="${esc(t('colStatus'))}">
                          <div class="row gap-xs">
                            ${badgeForStatus(statusKey)}
                            ${s.boot_enabled ? `<span class="text-xs muted">${esc(t('svcEnable'))}</span>` : ''}
                          </div>
                        </td>
                        <td class="mono text-xs truncate max-w-220 col-full" data-label="ExecStart" title="${esc(execText)}">${esc(execText)}</td>
                        <td class="mono text-xs muted nowrap" data-label="${esc(t('svcRestart'))}">${esc(s.restart_policy || 'on-failure')}</td>
                        <td class="col-actions"><div class="table-actions">
                          <button type="button" class="btn btn-sm" data-sact="${active ? 'stop' : 'start'}" data-sname="${esc(s.name)}">${esc(t(active ? 'svcStop' : 'svcStart'))}</button>
                          <span data-svc-menu="${idx}"></span>
                        </div></td>
                      </tr>`;
                    })
                    .join('')
            }
          </tbody>
        </table>
      </div>
    </div>`;

    services.forEach((s, idx) => {
      const slot = contentEl.querySelector(`[data-svc-menu="${idx}"]`);
      if (!slot) return;
      let menuWrap = null;
      const getTrigger = () => menuWrap?.querySelector('.overflow-trigger') || null;
      const items = [
        { icon: 'logs', label: t('svcJournal'), onClick: () => ctx.navigate('logs', { params: { source: `service:${s.name}` } }) },
        { icon: 'edit', label: t('commonEdit'), onClick: () => openEditor(s) },
        { icon: 'refresh', label: t('svcRestart'), onClick: () => runServiceAction(s.name, 'restart', getTrigger()) },
        { divider: true },
        { icon: 'trash', label: t('common.delete'), danger: true, onClick: () => deleteService(s.name, getTrigger()) },
      ];
      menuWrap = createOverflowMenu(items, { label: t('common.moreActions') });
      slot.replaceWith(menuWrap);
      rowMenus.push(menuWrap);
    });
  };

  const reloadServices = async () => {
    try {
      const next = await keelAPI.services(ctx.scope.signal);
      if (ctx.scope.signal.aborted) return;
      services = asArray(next);
      paintList();
    } catch (err) {
      if (err?.name === 'AbortError' || ctx.scope.signal.aborted) return;
      destroyRowMenus();
      if (contentEl) {
        contentEl.innerHTML = errorCard({ message: err.message, code: err.code, retryLabel: t('retry') });
        contentEl.querySelector('[data-retry-view]')?.addEventListener('click', () => reloadServices());
      }
    }
  };

  el.querySelector('#btn-new-svc')?.addEventListener('click', () => openEditor(null));
  contentEl?.addEventListener('click', (e) => {
    const actBtn = e.target.closest('[data-sact]');
    if (actBtn) {
      runServiceAction(actBtn.dataset.sname, actBtn.dataset.sact, actBtn);
    }
  });

  await reloadServices();
}
