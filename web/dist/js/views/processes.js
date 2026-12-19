// View 2: Processes & OS Updates — Live sortable process list with guarded signaling.

import { keelAPI } from '../api.js';
import { esc, asArray, formatBytes, confirmDialog, toast, withBusy, badgeForStatus } from '../core/dom.js';
import { icon } from '../icons.js';
import { cardHead, emptyState } from '../core/widgets.js';

export async function mount(el, ctx) {
  const t = ctx.t;
  let sortBy = 'cpu';
  let query = '';
  let intervalMs = 5000;
  let poller = null;
  let lastProcs = [];
  let updates = null;

  const restartPoller = () => {
    if (poller) { poller.stop(); poller = null; }
    if (intervalMs > 0) poller = ctx.scope.poll((signal) => load(signal), intervalMs);
  };

  const paint = () => {
    const q = query.trim().toLowerCase();
    const list = q
      ? lastProcs.filter(
          (p) =>
            String(p.name || '').toLowerCase().includes(q) ||
            String(p.command || '').toLowerCase().includes(q) ||
            String(p.user || '').toLowerCase().includes(q) ||
            String(p.pid || '').includes(q)
        )
      : lastProcs;

    const updItems = asArray(updates?.packages);
    el.innerHTML = `
      <div class="card">
        ${cardHead({
          title: t('processesTitle'),
          subtitle: t('processesSub'),
          actionsHTML: `<div class="toolbar-inline">
            <input class="input toolbar-search" id="proc-q" value="${esc(query)}" placeholder="${esc(t('search'))}..." />
            <select class="select toolbar-select" id="proc-sort">
              <option value="cpu"${sortBy === 'cpu' ? ' selected' : ''}>CPU%</option>
              <option value="mem"${sortBy === 'mem' ? ' selected' : ''}>MEM%</option>
              <option value="pid"${sortBy === 'pid' ? ' selected' : ''}>PID</option>
            </select>
            <select class="select toolbar-select text-xs" id="proc-interval" aria-label="${esc(t('liveLabel'))}">
              <option value="2000"${intervalMs === 2000 ? ' selected' : ''}>2s</option>
              <option value="5000"${intervalMs === 5000 ? ' selected' : ''}>5s</option>
              <option value="0"${intervalMs === 0 ? ' selected' : ''}>${esc(t('liveIntervalOff'))}</option>
            </select>
            <button type="button" class="btn btn-sm" id="proc-refresh">${icon('refresh', 13)}<span>${esc(t('refresh'))}</span></button>
          </div>`,
        })}
        <div class="table-wrap is-cards">
          <table class="responsive-table">
            <thead>
              <tr><th>PID</th><th>Name</th><th>User</th><th>CPU%</th><th>MEM%</th><th>RSS</th><th>Command</th><th></th></tr>
            </thead>
            <tbody>
              ${
                list.length === 0
                  ? `<tr><td colspan="8" class="empty-cell">${emptyState({ iconName: 'processes', title: q ? t('noResults') : t('processesEmpty') })}</td></tr>`
                  : list
                      .map((p) => {
                        const protectedPid = Number(p.pid) <= 1;
                        return `<tr>
                          <td class="mono num" data-label="PID">${esc(p.pid)}</td>
                          <td class="col-primary fw-500 mono">${esc(p.name || '-')}</td>
                          <td class="mono text-xs" data-label="User">${esc(p.user || '-')}</td>
                          <td class="mono num" data-label="CPU%">${Number(p.cpu_percent || 0).toFixed(1)}%</td>
                          <td class="mono num" data-label="MEM%">${Number(p.mem_percent || 0).toFixed(1)}%</td>
                          <td class="mono num text-xs" data-label="RSS">${formatBytes(p.rss_bytes || 0)}</td>
                          <td class="mono text-xs subtle truncate max-w-220" data-label="Command" title="${esc(p.command || '')}">${esc(p.command || '-')}</td>
                          <td class="col-actions"><div class="table-actions">
                            <button type="button" class="btn btn-sm" data-sig="SIGTERM" data-pid="${esc(p.pid)}" data-pname="${esc(p.name)}" ${protectedPid ? 'disabled' : ''}>TERM</button>
                            <button type="button" class="btn btn-sm btn-danger" data-sig="SIGKILL" data-pid="${esc(p.pid)}" data-pname="${esc(p.name)}" ${protectedPid ? 'disabled' : ''}>KILL</button>
                          </div></td>
                        </tr>`;
                      })
                      .join('')
              }
            </tbody>
          </table>
        </div>
      </div>

      <div class="card">
        ${cardHead({
          title: t('osUpdatesTitle'),
          subtitle: updates ? `${esc(updates.manager || '-')} · ${esc(updates.total || updItems.length)} ${esc(t('osUpdatesPending'))}` : t('loading'),
          actionsHTML: updates?.security_count > 0 ? `<span class="badge danger">${esc(updates.security_count)} security</span>` : badgeForStatus(updates?.available ? 'pending' : 'ok'),
        })}
        <div class="card-body">
          ${
            !updates
              ? `<div class="subtle text-sm">${esc(t('loading'))}</div>`
              : updItems.length === 0
                ? `<div class="text-sm muted">${esc(updates.message || t('osUpdatesClean'))}</div>`
                : `<div class="table-wrap is-cards"><table class="responsive-table"><tbody>${updItems
                    .slice(0, 40)
                    .map(
                      (pkg) => `<tr><td class="col-primary mono fw-500">${esc(pkg.name)}</td><td class="mono text-xs" data-label="From">${esc(pkg.current_version || '-')}</td><td class="mono text-xs" data-label="To">${esc(pkg.new_version || '-')}</td><td data-label="Kind">${pkg.security ? '<span class="badge danger">security</span>' : '<span class="badge">update</span>'}</td></tr>`
                    )
                    .join('')}</tbody></table></div>`
          }
        </div>
      </div>
    `;

    el.querySelector('#proc-q')?.addEventListener('input', (e) => {
      query = e.target.value;
      const pos = e.target.selectionStart;
      paint();
      const inp = el.querySelector('#proc-q');
      if (inp) { inp.focus(); inp.setSelectionRange(pos, pos); }
    });
    el.querySelector('#proc-sort')?.addEventListener('change', (e) => {
      sortBy = e.target.value;
      load(ctx.scope.signal);
    });
    el.querySelector('#proc-interval')?.addEventListener('change', (e) => {
      intervalMs = Number(e.target.value) || 0;
      restartPoller();
    });
    el.querySelector('#proc-refresh')?.addEventListener('click', (e) => withBusy(e.currentTarget, () => load(ctx.scope.signal)));
    el.querySelectorAll('[data-sig]').forEach((btn) =>
      btn.addEventListener('click', async () => {
        const pid = Number(btn.dataset.pid);
        const name = btn.dataset.pname || String(pid);
        const sig = btn.dataset.sig;
        const ok = await confirmDialog({
          title: t('confirm'),
          message: t('procKillConfirm', { pid, name, sig }),
          danger: sig === 'SIGKILL',
          requireText: sig === 'SIGKILL' ? String(pid) : '',
        });
        if (!ok) return;
        withBusy(btn, async () => {
          try {
            await keelAPI.signalProcess(pid, sig);
            toast(t('procSignalSent', { sig, pid }), 'ok');
            await load(ctx.scope.signal);
          } catch (err) {
            toast(err.message, 'error');
          }
        });
      })
    );
  };

  const load = async (signal) => {
    const [procs, upd] = await Promise.all([
      keelAPI.processes(sortBy, 80, signal).catch(() => []),
      updates ? Promise.resolve(updates) : keelAPI.osUpdates(signal).catch(() => ({ manager: '-', total: 0, packages: [] })),
    ]);
    if (signal?.aborted) return;
    lastProcs = asArray(procs);
    updates = upd;
    paint();
  };

  await load(ctx.scope.signal);
  restartPoller();
}
