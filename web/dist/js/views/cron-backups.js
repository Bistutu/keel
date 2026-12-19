// View 12: Cron Schedules, Backups & Revisions — cronHumanize, run history drawer, policy CRUD, encrypted verify & dry-run restore.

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

async function renderCron(body, ctx, reload) {
  const t = ctx.t;
  const tasks = asArray(await keelAPI.schedules(ctx.scope.signal));

  body.innerHTML = `
    ${cardHead({
      title: t('tabCron'),
      actionsHTML: `<button type="button" class="btn btn-primary btn-sm" id="cr-new">${icon('plus', 13)}<span>${esc(t('create'))}</span></button>`,
    })}
    <div class="table-wrap is-cards">
      <table class="responsive-table">
        <thead><tr><th>Name</th><th>Cron</th><th>Next Run</th><th>Command</th><th>Last</th><th></th></tr></thead>
        <tbody>
          ${
            tasks.length === 0
              ? `<tr><td colspan="6" class="empty-cell">${emptyState({ iconName: 'automation', title: t('cronEmpty') })}</td></tr>`
              : tasks
                  .map(
                    (tk) => `<tr>
                      <td class="col-primary fw-500">${esc(tk.name)}</td>
                      <td data-label="Cron"><div class="mono text-xs">${esc(tk.cron_expr)}</div><div class="text-xs subtle">${esc(cronHumanize(tk.cron_expr, ctx.lang()))}</div></td>
                      <td class="num text-xs nowrap" data-label="Next">${tk.next_run_at ? formatTime(tk.next_run_at, ctx.lang()) : '-'}</td>
                      <td class="mono text-xs truncate max-w-220" data-label="Cmd">${esc(tk.command)}</td>
                      <td class="text-xs" data-label="Last">${tk.last_status ? badgeForStatus(tk.last_status) : '-'} ${tk.last_run_at ? formatTime(tk.last_run_at, ctx.lang()) : ''}</td>
                      <td class="col-actions"><div class="table-actions">
                        <button type="button" class="btn btn-sm" data-cr-run="${esc(tk.id)}">${esc(t('runNow'))}</button>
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

  body.querySelector('#cr-new')?.addEventListener('click', () => {
    openModal({
      title: t('tabCron'),
      size: 'sm',
      bodyHTML: `
        <div class="field"><label for="cr-name">Name</label><input class="input" id="cr-name" placeholder="nightly-backup" /></div>
        <div class="field">
          <label for="cr-expr">Cron</label>
          <input class="input mono" id="cr-expr" value="0 3 * * *" />
          <div class="field-hint" id="cr-human">${esc(cronHumanize('0 3 * * *', ctx.lang()))}</div>
        </div>
        <div class="field"><label for="cr-cmd">Command</label><input class="input mono" id="cr-cmd" placeholder="keel backup" /></div>
      `,
      footerHTML: `<button type="button" class="btn btn-primary" id="cr-save">${esc(t('save'))}</button>`,
      onMount: (root, close) => {
        const exprIn = root.querySelector('#cr-expr');
        const hint = root.querySelector('#cr-human');
        exprIn?.addEventListener('input', () => { hint.textContent = cronHumanize(exprIn.value, ctx.lang()); });
        root.querySelector('#cr-save')?.addEventListener('click', (e) =>
          withBusy(e.currentTarget, async () => {
            try {
              await keelAPI.saveSchedule({ name: root.querySelector('#cr-name').value.trim(), cron_expr: exprIn.value.trim(), command: root.querySelector('#cr-cmd').value.trim(), enabled: true }, false);
              toast(t('save'), 'ok');
              close();
              reload();
            } catch (err) { toast(err.message, 'error'); }
          })
        );
      },
    });
  });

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

async function renderBackups(body, ctx, reload) {
  const t = ctx.t;
  const [archivesResp, policiesResp] = await Promise.all([
    keelAPI.backupArchives(ctx.scope.signal),
    keelAPI.backupPolicies(ctx.scope.signal).catch(() => []),
  ]);
  const archives = asArray(archivesResp);
  const policies = asArray(policiesResp);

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
    <div class="card-body">
      <div class="row-between mb-md">
        <h3 class="card-title">${esc(t('backupPoliciesTitle', { n: policies.length }))}</h3>
        <button type="button" class="btn btn-sm" id="bk-pol-edit">${esc(t('edit'))}</button>
      </div>
      <div class="text-xs subtle">${policies.length ? policies.map((p) => `<span class="badge">${esc(p.name)} · ${esc(p.schedule_cron || '-')} · ${p.encrypt ? 'ENC' : 'PLAIN'}</span>`).join(' ') : '-'}</div>
    </div>
  `;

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
