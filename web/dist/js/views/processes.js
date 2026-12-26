// View 2: Processes & OS Updates — Non-destructive live sortable process table, kernel-thread filter, guarded signaling.

import { keelAPI } from '../api.js';
import { tp } from '../i18n.js';
import {
  esc,
  asArray,
  formatBytes,
  confirmDialog,
  toast,
  withBusy,
  badgeForStatus,
  bindTableSort,
  reconcileRows,
} from '../core/dom.js';
import { icon } from '../icons.js';
import { emptyState, errorCard } from '../core/widgets.js';

function isKernelThread(p) {
  const name = String(p?.name || '').trim();
  const cmd = String(p?.command || '').trim();
  const pid = Number(p?.pid) || 0;
  const rss = Number(p?.rss_bytes) || 0;
  if (pid <= 1) return false;
  if (pid === 2) return true;
  if (/^\[.+\]$/.test(name)) return true;
  if (rss === 0 && (!cmd || cmd === name || /^\[.+\]$/.test(cmd))) return true;
  if (rss === 0 && /^(kworker|ksoftirqd|migration|rcu_|watchdog|cpuhp|irq\/|kswapd|kcompactd|khugepaged|kthreadd|scsi_|jbd2|ext4)/i.test(name)) {
    return true;
  }
  return false;
}

function normalizeUpdateEntry(pkg) {
  if (typeof pkg === 'string') {
    const trimmed = pkg.trim();
    const parts = trimmed.split(/\s+/);
    return { name: parts[0] || trimmed, detail: parts.slice(1).join(' ') };
  }
  if (pkg && typeof pkg === 'object') {
    const name = String(pkg.name || pkg.package || '').trim();
    const detail = pkg.new_version
      ? `${pkg.current_version || '-'} -> ${pkg.new_version}`
      : String(pkg.version || pkg.detail || '');
    return { name: name || '-', detail, security: Boolean(pkg.security) };
  }
  return { name: '-', detail: '' };
}

function setText(node, val) {
  if (!node) return;
  const str = String(val ?? '');
  if (node.textContent !== str) node.textContent = str;
}

export async function mount(el, ctx) {
  const t = ctx.t;
  const embedded = Boolean(ctx.embedded);
  let sortBy = 'cpu';
  let query = '';
  let hideKernel = true;
  let intervalMs = 5000;
  let composing = false;
  let poller = null;
  let lastProcs = [];
  let hasLoadedProcs = false;
  let procError = '';
  let updates = null;
  let updatesError = '';
  let sorter = null;

  const restartPoller = () => {
    if (poller) { poller.stop(); poller = null; }
    if (ctx.scope.signal.aborted) return;
    if (intervalMs > 0) poller = ctx.scope.poll((signal) => loadProcs(signal), intervalMs);
  };
  ctx.scope.onCleanup(() => {
    if (sorter) { sorter.destroy(); sorter = null; }
  });

  const filteredProcs = () => {
    const q = query.trim().toLowerCase();
    return lastProcs.filter((p) => {
      if (hideKernel && isKernelThread(p)) return false;
      if (!q) return true;
      return (
        String(p.name || '').toLowerCase().includes(q) ||
        String(p.command || '').toLowerCase().includes(q) ||
        String(p.user || '').toLowerCase().includes(q) ||
        String(p.pid || '').includes(q)
      );
    });
  };

  const renderProcError = () => {
    const errSlot = el.querySelector('#proc-error');
    const cardEl = el.querySelector('#proc-card');
    if (!errSlot) return;
    if (!procError) {
      errSlot.hidden = true;
      errSlot.replaceChildren();
      if (cardEl) cardEl.hidden = false;
      return;
    }
    errSlot.hidden = false;
    errSlot.innerHTML = errorCard({
      message: procError,
      code: t('common.error'),
      retryLabel: t('retry'),
    });
    errSlot.querySelector('[data-retry-view]')?.addEventListener('click', (e) =>
      withBusy(e.currentTarget, () => loadProcs(ctx.scope.signal))
    );
    if (!hasLoadedProcs) {
      const tbody = el.querySelector('#proc-body');
      if (tbody) tbody.replaceChildren();
      if (cardEl) cardEl.hidden = true;
    }
  };

  const createProcRow = (p) => {
    const pid = Number(p.pid) || 0;
    const protectedPid = pid <= 1;
    const tr = document.createElement('tr');
    tr.innerHTML = `
      <td class="mono num" data-label="${esc(t('proc.colPID'))}" data-pc="pid"></td>
      <td class="col-primary fw-500 mono" data-pc="name"></td>
      <td class="mono text-xs" data-label="${esc(t('proc.colUser'))}" data-pc="user"></td>
      <td class="mono num" data-label="${esc(t('proc.colCPU'))}" data-pc="cpu"></td>
      <td class="mono num" data-label="${esc(t('proc.colMem'))}" data-pc="mem"></td>
      <td class="mono num text-xs nowrap" data-label="${esc(t('proc.colRSS'))}" data-pc="rss"></td>
      <td class="mono text-xs subtle truncate max-w-220" data-label="${esc(t('proc.colCmd'))}" data-pc="cmd"></td>
      <td class="col-actions"><div class="table-actions">
        <button type="button" class="btn btn-sm" data-sig="SIGTERM" data-pid="${esc(pid)}" data-pname="${esc(p.name || '')}"${protectedPid ? ' disabled' : ''}>${esc(t('proc.signalTerm'))}</button>
        <button type="button" class="btn btn-sm danger-soft-btn" data-sig="SIGKILL" data-pid="${esc(pid)}" data-pname="${esc(p.name || '')}"${protectedPid ? ' disabled' : ''}>${esc(t('proc.signalKill'))}</button>
      </div></td>
    `;
    return tr;
  };

  const patchProcRow = (row, p) => {
    const pid = Number(p.pid) || 0;
    const protectedPid = pid <= 1;
    const nameTxt = p.name || '-';
    const cmdTxt = p.command || '-';
    const cmdTitle = p.command || '';

    setText(row.querySelector('[data-pc="pid"]'), pid);
    setText(row.querySelector('[data-pc="name"]'), nameTxt);
    setText(row.querySelector('[data-pc="user"]'), p.user || '-');
    setText(row.querySelector('[data-pc="cpu"]'), `${Number(p.cpu_percent || 0).toFixed(1)}%`);
    setText(row.querySelector('[data-pc="mem"]'), `${Number(p.mem_percent || 0).toFixed(1)}%`);
    setText(row.querySelector('[data-pc="rss"]'), formatBytes(p.rss_bytes || 0));

    const cmdEl = row.querySelector('[data-pc="cmd"]');
    if (cmdEl) {
      setText(cmdEl, cmdTxt);
      if (cmdEl.title !== cmdTitle) cmdEl.title = cmdTitle;
    }

    row.querySelectorAll('[data-sig]').forEach((btn) => {
      const nextPid = String(pid);
      const nextName = String(p.name || '');
      if (btn.dataset.pid !== nextPid) btn.dataset.pid = nextPid;
      if (btn.dataset.pname !== nextName) btn.dataset.pname = nextName;
      if (btn.disabled !== protectedPid) btn.disabled = protectedPid;
    });
  };

  const renderRows = (rows) => {
    const tbody = el.querySelector('#proc-body');
    if (!tbody) return;
    if (rows.length === 0) {
      if (!hasLoadedProcs) return;
      const emptyKey = query.trim() ? 'no-match' : 'empty';
      if (tbody.dataset.emptyState !== emptyKey) {
        tbody.dataset.emptyState = emptyKey;
        tbody.innerHTML = `<tr><td colspan="8" class="empty-cell">${emptyState({ iconName: 'processes', title: query.trim() ? t('noResults') : t('processesEmpty') })}</td></tr>`;
      }
      return;
    }
    delete tbody.dataset.emptyState;
    const activeEl = typeof document !== 'undefined' ? document.activeElement : null;
    const hadFocusInBody = Boolean(activeEl && tbody.contains(activeEl));
    reconcileRows(
      tbody,
      rows,
      (p) => String(Number(p.pid) || 0),
      createProcRow,
      patchProcRow,
      { patchOnCreate: true }
    );
    if (hadFocusInBody && activeEl.isConnected && document.activeElement !== activeEl) {
      activeEl.focus?.({ preventScroll: true });
    }
  };

  const renderUpdates = () => {
    const subEl = el.querySelector('#proc-upd-sub');
    const badgeEl = el.querySelector('#proc-upd-badge');
    const bodyEl = el.querySelector('#proc-upd-body');
    if (!bodyEl) return;

    if (updatesError) {
      setText(subEl, t('common.error'));
      if (badgeEl) badgeEl.innerHTML = badgeForStatus('error');
      bodyEl.innerHTML = `<div class="inline-alert warn">${icon('alertTriangle', 15)}<span>${esc(updatesError)}</span></div>`;
      return;
    }

    if (!updates) {
      setText(subEl, t('loading'));
      bodyEl.innerHTML = `<div class="stack-v"><div class="skel skel-sm"></div><div class="skel skel-sm"></div></div>`;
      return;
    }

    const rawItems = asArray(updates.packages);
    const items = rawItems.map(normalizeUpdateEntry);
    const pendingCount = Number.isFinite(Number(updates.pending_count))
      ? Number(updates.pending_count)
      : items.length;
    const secCount = Number(updates.security_count) || 0;
    const manager = updates.manager || '-';

    if (subEl) {
      const curLang = typeof ctx.lang === 'function' ? ctx.lang() : ctx.lang;
      const countText = tp(pendingCount, 'updatesCount_one', 'updatesCount_other', { count: pendingCount }, curLang);
      setText(subEl, `${manager} · ${countText}`);
    }
    if (badgeEl) {
      badgeEl.innerHTML = secCount > 0
        ? `<span class="badge danger num">${esc(t('proc.updatesSecurityCount', { n: secCount }))}</span>`
        : badgeForStatus(pendingCount > 0 ? 'pending' : 'ok');
    }

    if (items.length === 0) {
      bodyEl.innerHTML = `<div class="text-sm muted">${esc(updates.message || t('proc.updatesEmpty'))}</div>`;
      return;
    }

    bodyEl.innerHTML = `<div class="table-wrap is-cards"><table class="responsive-table">
      <thead><tr><th>${esc(t('proc.updatesPackageCol'))}</th><th>${esc(t('common.details'))}</th><th>${esc(t('common.status'))}</th></tr></thead>
      <tbody>${items
        .slice(0, 60)
        .map(
          (pkg) => `<tr>
            <td class="col-primary mono fw-500">${esc(pkg.name)}</td>
            <td class="mono text-xs muted" data-label="${esc(t('common.details'))}">${esc(pkg.detail || '-')}</td>
            <td data-label="${esc(t('common.status'))}">${pkg.security ? `<span class="badge danger">${esc(t('risk.high'))}</span>` : `<span class="badge warn">${esc(t('proc.updatesAvailableBadge'))}</span>`}</td>
          </tr>`
        )
        .join('')}</tbody>
    </table></div>`;
  };

  const buildShell = () => {
    const headerHTML = embedded
      ? ''
      : `<header class="page-header">
          <div>
            <h1 class="page-title">${esc(t('processesTitle'))}</h1>
            <p class="page-subtitle">${esc(t('pageSub_processes'))}</p>
          </div>
        </header>`;

    el.innerHTML = `
      ${headerHTML}
      <div id="proc-error" hidden></div>
      <div class="card" id="proc-card">
        <div class="card-head">
          <div class="card-sub">${esc(t('processesSub'))}</div>
          <div class="toolbar">
            <input class="input toolbar-search" id="proc-q" placeholder="${esc(t('proc.searchPlaceholder'))}" aria-label="${esc(t('common.search'))}" />
            <label class="checkbox nowrap"><input type="checkbox" id="proc-hide-kernel" checked /> <span>${esc(t('proc.hideKernel'))}</span></label>
            <select class="select toolbar-select" id="proc-sort" aria-label="${esc(t('filter'))}">
              <option value="cpu" selected>${esc(t('proc.sortByCPU'))}</option>
              <option value="mem">${esc(t('proc.sortByMem'))}</option>
              <option value="pid">${esc(t('proc.sortByPID'))}</option>
            </select>
            <select class="select toolbar-select text-xs" id="proc-interval" aria-label="${esc(t('liveLabel'))}">
              <option value="2000">2s</option>
              <option value="5000" selected>5s</option>
              <option value="0">${esc(t('liveIntervalOff'))}</option>
            </select>
            <button type="button" class="btn btn-sm" id="proc-refresh">${icon('refresh', 13)}<span>${esc(t('refresh'))}</span></button>
          </div>
        </div>
        <div class="table-wrap is-cards">
          <table class="responsive-table" id="proc-table">
            <thead>
              <tr>
                <th class="sortable num" data-sort="pid" data-sort-type="number">${esc(t('proc.colPID'))}</th>
                <th class="sortable" data-sort="name">${esc(t('proc.colName'))}</th>
                <th class="sortable" data-sort="user">${esc(t('proc.colUser'))}</th>
                <th class="sortable num" data-sort="cpu_percent" data-sort-type="number" data-sort-default-dir="desc">${esc(t('proc.colCPU'))}</th>
                <th class="sortable num" data-sort="mem_percent" data-sort-type="number" data-sort-default-dir="desc">${esc(t('proc.colMem'))}</th>
                <th class="sortable num" data-sort="rss_bytes" data-sort-type="number" data-sort-default-dir="desc">${esc(t('proc.colRSS'))}</th>
                <th>${esc(t('proc.colCmd'))}</th>
                <th>${esc(t('proc.colActions'))}</th>
              </tr>
            </thead>
            <tbody id="proc-body">
              <tr><td colspan="8"><div class="skel skel-sm"></div></td></tr>
              <tr><td colspan="8"><div class="skel skel-sm"></div></td></tr>
              <tr><td colspan="8"><div class="skel skel-sm"></div></td></tr>
              <tr><td colspan="8"><div class="skel skel-sm"></div></td></tr>
              <tr><td colspan="8"><div class="skel skel-sm"></div></td></tr>
            </tbody>
          </table>
        </div>
      </div>

      <div class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">${esc(t('proc.updatesTitle'))}</h2>
            <div class="card-sub" id="proc-upd-sub">${esc(t('loading'))}</div>
          </div>
          <div class="row">
            <span id="proc-upd-badge"></span>
            <button type="button" class="btn btn-sm" id="proc-upd-refresh">${icon('refresh', 13)}<span>${esc(t('proc.refreshBtn'))}</span></button>
          </div>
        </div>
        <div class="card-body" id="proc-upd-body">
          <div class="stack-v"><div class="skel skel-sm"></div><div class="skel skel-sm"></div></div>
        </div>
      </div>
    `;

    el.querySelector('#proc-body')?.addEventListener('click', async (e) => {
      const btn = e.target.closest('[data-sig]');
      if (!btn || btn.disabled) return;
      const pid = Number(btn.dataset.pid);
      const name = btn.dataset.pname || String(pid);
      const sig = btn.dataset.sig;
      const isCritical = sig === 'SIGKILL' || pid <= 100;
      const ok = await confirmDialog({
        title: t('confirm'),
        message: t('procKillConfirm', { pid, name, sig }),
        danger: isCritical,
        requireText: sig === 'SIGKILL' ? String(pid) : '',
      });
      if (!ok) return;
      withBusy(btn, async () => {
        try {
          await keelAPI.signalProcess(pid, sig);
          toast(t('procSignalSent', { sig, pid }), 'ok');
          await loadProcs(ctx.scope.signal);
        } catch (err) {
          toast(err.message, 'error');
        }
      });
    });

    sorter = bindTableSort(el.querySelector('#proc-table'), [], renderRows, {
      initialKey: 'cpu_percent',
      initialDir: 'desc',
    });

    const searchEl = el.querySelector('#proc-q');
    searchEl?.addEventListener('compositionstart', () => { composing = true; });
    searchEl?.addEventListener('compositionend', (e) => {
      composing = false;
      query = e.target.value;
      sorter?.setRows(filteredProcs());
    });
    searchEl?.addEventListener('input', (e) => {
      if (composing) return;
      query = e.target.value;
      sorter?.setRows(filteredProcs());
    });
    el.querySelector('#proc-hide-kernel')?.addEventListener('change', (e) => {
      hideKernel = e.target.checked;
      sorter?.setRows(filteredProcs());
    });
    el.querySelector('#proc-sort')?.addEventListener('change', (e) => {
      sortBy = e.target.value;
      const key = sortBy === 'mem' ? 'mem_percent' : sortBy === 'pid' ? 'pid' : 'cpu_percent';
      const dir = sortBy === 'pid' ? 'asc' : 'desc';
      sorter?.sort(key, dir, 'number');
      void loadProcs(ctx.scope.signal);
    });
    el.querySelector('#proc-interval')?.addEventListener('change', (e) => {
      intervalMs = Number(e.target.value) || 0;
      restartPoller();
    });
    el.querySelector('#proc-refresh')?.addEventListener('click', (e) =>
      withBusy(e.currentTarget, () => loadProcs(ctx.scope.signal))
    );
    el.querySelector('#proc-upd-refresh')?.addEventListener('click', (e) =>
      withBusy(e.currentTarget, () => loadUpdates(ctx.scope.signal))
    );

    if (typeof document !== 'undefined') {
      ctx.scope.addListener(document, 'keydown', (e) => {
        if (e.key !== '/' || e.ctrlKey || e.metaKey || e.altKey) return;
        const tag = String(e.target?.tagName || '').toLowerCase();
        if (tag === 'input' || tag === 'textarea' || tag === 'select' || e.target?.isContentEditable) return;
        if (document.body?.classList?.contains('has-overlay')) return;
        const input = el.querySelector('#proc-q');
        if (!input || !input.isConnected) return;
        e.preventDefault();
        input.focus();
        input.select?.();
      });
    }
  };

  const loadProcs = async (signal) => {
    try {
      const procs = await keelAPI.processes(sortBy, 120, signal);
      if (signal?.aborted) return;
      procError = '';
      hasLoadedProcs = true;
      lastProcs = asArray(procs);
      renderProcError();
      sorter?.setRows(filteredProcs());
    } catch (err) {
      if (signal?.aborted) return;
      procError = err?.message || t('common.error');
      renderProcError();
    }
  };

  const loadUpdates = async (signal) => {
    try {
      const upd = await keelAPI.osUpdates(signal);
      if (signal?.aborted) return;
      updatesError = '';
      updates = upd || { manager: '-', pending_count: 0, security_count: 0, packages: [] };
      renderUpdates();
    } catch (err) {
      if (signal?.aborted) return;
      updatesError = err?.message || t('common.error');
      renderUpdates();
    }
  };

  buildShell();
  await Promise.all([loadProcs(ctx.scope.signal), loadUpdates(ctx.scope.signal)]);
  restartPoller();
}
