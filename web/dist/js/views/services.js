// View 8: Native Services (systemd) — Lifecycle actions, Go/Node/Python templates, Diff & journal viewer.

import { keelAPI } from '../api.js';
import { esc, asArray, openDrawer, confirmDialog, toast, withBusy, badgeForStatus } from '../core/dom.js';
import { renderDiff, renderCommands, bindDiffControls } from '../core/diff.js';
import { icon } from '../icons.js';
import { emptyState } from '../core/widgets.js';

function isServiceActive(svc) {
  const st = String(svc?.status || '').toLowerCase();
  if (st === 'active' || st === 'running' || st === 'reloading' || st === 'activating') return true;
  if (st === 'inactive' || st === 'stopped' || st === 'dead' || st === 'failed' || st === 'not-found') return false;
  return Boolean(svc?.pid);
}

export async function mount(el, ctx) {
  const t = ctx.t;
  const services = asArray(await keelAPI.services(ctx.scope.signal));

  el.innerHTML = `
    <div class="stack-v">
      <div class="page-header">
        <div>
          <h2 class="page-title">${esc(t('servicesTitle'))}</h2>
          <p class="page-sub">${esc(t('pageSub_services'))}</p>
        </div>
        ${services.length > 0 ? `<button type="button" class="btn btn-primary btn-sm" id="btn-new-svc">${icon('plus', 13)}<span>${esc(t('create'))}</span></button>` : ''}
      </div>
      <div class="card">
        <div class="table-wrap is-cards">
          <table class="responsive-table">
            <thead><tr>
              <th>${esc(t('colName'))}</th>
              <th>${esc(t('colStatus'))}</th>
              <th>ExecStart</th>
              <th>${esc(t('svcRestart'))}</th>
              <th>${esc(t('colActions'))}</th>
            </tr></thead>
            <tbody>
              ${
                services.length === 0
                  ? `<tr><td colspan="5" class="empty-cell">${emptyState({ iconName: 'services', title: t('servicesEmpty'), ctaLabel: t('create'), ctaAttr: 'id="empty-new-svc"' })}</td></tr>`
                  : services
                      .map((s) => {
                        const active = isServiceActive(s);
                        const statusKey = s.status || (s.enabled ? 'enabled' : 'inactive');
                        return `<tr>
                          <td class="col-primary mono bold">${esc(s.name)}</td>
                          <td data-label="${esc(t('colStatus'))}">${badgeForStatus(statusKey)}${s.pid ? ` <span class="badge mono num">PID ${esc(s.pid)}</span>` : ''}${s.boot_enabled ? ` <span class="badge info">${esc(t('svcEnable'))}</span>` : ''}</td>
                          <td class="mono text-xs truncate max-w-220" data-label="ExecStart" title="${esc(s.exec_start)}">${esc(s.exec_start)}</td>
                          <td data-label="${esc(t('svcRestart'))}"><span class="badge mono">${esc(s.restart_policy || 'on-failure')}</span></td>
                          <td class="col-actions"><div class="table-actions">
                            <button type="button" class="btn btn-sm${active ? '' : ' btn-primary'}" data-sact="start" data-sname="${esc(s.name)}"${active ? ' disabled' : ''}>${esc(t('svcStart'))}</button>
                            <button type="button" class="btn btn-sm" data-sact="restart" data-sname="${esc(s.name)}"${active ? '' : ' disabled'}>${esc(t('svcRestart'))}</button>
                            <button type="button" class="btn btn-sm" data-sact="stop" data-sname="${esc(s.name)}"${active ? '' : ' disabled'}>${esc(t('svcStop'))}</button>
                            <button type="button" class="btn btn-sm btn-ghost" data-slog="${esc(s.name)}">${esc(t('svcJournal'))}</button>
                            <button type="button" class="btn btn-sm" data-edit-svc="${esc(s.name)}">${esc(t('edit'))}</button>
                            <button type="button" class="btn btn-sm btn-danger" data-del-svc="${esc(s.name)}">${esc(t('delete'))}</button>
                          </div></td>
                        </tr>`;
                      })
                      .join('')
              }
            </tbody>
          </table>
        </div>
      </div>
    </div>
  `;

  const openEditor = (existing) => {
    const s = existing || { name: '', exec_start: '/usr/local/bin/myapp', working_dir: '/srv/app', user: 'www-data', restart_policy: 'on-failure', enabled: true };
    openDrawer({
      title: existing ? `${t('edit')}: ${s.name}` : t('servicesTitle'),
      size: 'lg',
      bodyHTML: `
        <div class="row mb-md">
          <button type="button" class="btn btn-sm" id="tpl-go">${esc('Go')}</button>
          <button type="button" class="btn btn-sm" id="tpl-node">${esc('Node.js')}</button>
          <button type="button" class="btn btn-sm" id="tpl-py">${esc('Python')}</button>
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
      footerHTML: `<button type="button" class="btn" id="sv-prev-btn">${esc(t('previewDiff'))}</button><button type="button" class="btn btn-primary" id="sv-save-btn">${esc(t('save'))}</button>`,
      onMount: (root, close) => {
        root.querySelector('#tpl-go')?.addEventListener('click', () => { root.querySelector('#sv-exec').value = '/srv/app/server --addr 127.0.0.1:8080'; });
        root.querySelector('#tpl-node')?.addEventListener('click', () => { root.querySelector('#sv-exec').value = '/usr/bin/node /srv/app/index.js'; });
        root.querySelector('#tpl-py')?.addEventListener('click', () => { root.querySelector('#sv-exec').value = '/srv/app/.venv/bin/python -m uvicorn main:app --port 8000'; });
        const read = () => ({
          name: root.querySelector('#sv-name').value.trim(),
          user: root.querySelector('#sv-user').value.trim(),
          exec_start: root.querySelector('#sv-exec').value.trim(),
          working_dir: root.querySelector('#sv-dir').value.trim(),
          restart_policy: root.querySelector('#sv-restart').value,
          enabled: true,
        });
        root.querySelector('#sv-prev-btn')?.addEventListener('click', (e) =>
          withBusy(e.currentTarget, async () => {
            try {
              const p = await keelAPI.previewService(read(), existing ? 'update' : 'create');
              const box = root.querySelector('#sv-prev');
              box.innerHTML = `<div class="stack-v">${renderDiff(p.diff)}<pre class="code-block">${esc(p.rendered_config || '')}</pre>${renderCommands(p.equivalent_commands, '', { dryRun: p.dry_run })}</div>`;
              bindDiffControls(box);
            } catch (err) { toast(err.message, 'error'); }
          })
        );
        root.querySelector('#sv-save-btn')?.addEventListener('click', (e) =>
          withBusy(e.currentTarget, async () => {
            try {
              await keelAPI.saveService(read(), Boolean(existing));
              toast(t('common.saved'), 'ok');
              close();
              ctx.refresh();
            } catch (err) { toast(err.message, 'error'); }
          })
        );
      },
    });
  };

  el.querySelector('#btn-new-svc')?.addEventListener('click', () => openEditor(null));
  el.querySelector('#empty-new-svc')?.addEventListener('click', () => openEditor(null));
  el.querySelectorAll('[data-edit-svc]').forEach((b) =>
    b.addEventListener('click', () => openEditor(services.find((x) => x.name === b.dataset.editSvc)))
  );
  el.querySelectorAll('[data-slog]').forEach((b) =>
    b.addEventListener('click', () => ctx.navigate('logs', { params: { source: `service:${b.dataset.slog}` } }))
  );
  el.querySelectorAll('[data-sact]').forEach((b) =>
    b.addEventListener('click', () =>
      withBusy(b, async () => {
        try {
          const res = await keelAPI.serviceAction(b.dataset.sname, b.dataset.sact);
          openDrawer({ title: `${b.dataset.sname} (${b.dataset.sact})`, bodyHTML: `<div class="stack-v">${res.command ? renderCommands([res.command]) : ''}<pre class="code-block">${esc(res.output || 'OK')}</pre></div>` });
          ctx.refresh();
        } catch (err) { toast(err.message, 'error'); }
      })
    )
  );
  el.querySelectorAll('[data-del-svc]').forEach((b) =>
    b.addEventListener('click', async () => {
      const name = b.dataset.delSvc;
      const ok = await confirmDialog({ title: t('confirmDeleteTitle', { name }), message: t('confirmDeleteReversible'), danger: true });
      if (!ok) return;
      withBusy(b, async () => {
        try { await keelAPI.deleteService(name); toast(t('common.deleted'), 'ok'); ctx.refresh(); }
        catch (err) { toast(err.message, 'error'); }
      });
    })
  );
}
