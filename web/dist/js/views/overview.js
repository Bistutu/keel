// View 1: Overview — De-boxed tabbed hub (Overview | Processes | Service Map | Probes)
// with in-place SVG chart updates, host readiness checklist, and full uptime probe management.

import { keelAPI, api } from '../api.js';
import { tp } from '../i18n.js';
import { createViewScope } from '../core/store.js';
import { OVERVIEW_TABS, syncTabParam } from '../core/router.js';
import {
  esc,
  asArray,
  formatBytes,
  formatBps,
  formatUptime,
  formatTime,
  badgeForStatus,
  withBusy,
  copyBtn,
  openDrawer,
  formModal,
  confirmDialog,
  toast,
} from '../core/dom.js';
import { icon } from '../icons.js';
import {
  TIME_RANGES,
  createChartSyncGroup,
  renderAreaChart,
  mountAreaChart,
  renderTimeRangeSelector,
} from '../core/charts.js';
import { cardHead, attentionText, emptyState } from '../core/widgets.js';

const LIVE_KEY = 'keel_live_interval';
const INTERVAL_OPTS = [
  { val: '2000', label: '2s' },
  { val: '5000', label: '5s' },
  { val: '10000', label: '10s' },
  { val: '0', labelKey: 'liveIntervalOff' },
];

const DOCTOR_LABEL_MAP = {
  proxy: 'doctor.check_proxy',
  certbot: 'doctor.check_certbot',
  docker: 'doctor.check_docker',
  docker_compose: 'doctor.check_docker_compose',
  git: 'doctor.check_git',
  systemctl: 'doctor.check_systemctl',
  firewall: 'doctor.check_firewall',
  'fail2ban-client': 'doctor.check_fail2ban',
  fail2ban: 'doctor.check_fail2ban',
  db_clis: 'doctor.check_db_cli',
  db_cli: 'doctor.check_db_cli',
  allow_shell: 'doctor.check_allow_shell',
  backup_passphrase_set: 'doctor.check_backup_passphrase',
  backup_passphrase: 'doctor.check_backup_passphrase',
  alert_channel_count: 'doctor.check_alert_channels',
  alert_channels: 'doctor.check_alert_channels',
  s3_enabled: 'doctor.check_s3',
  s3: 'doctor.check_s3',
};

const TAB_LABEL_KEYS = {
  overview: 'overviewTabOverview',
  processes: 'overviewTabProcesses',
  topology: 'overviewTabTopology',
  probes: 'overviewTabProbes',
};

const TAB_ICONS = {
  overview: 'overview',
  processes: 'processes',
  topology: 'topology',
  probes: 'activity',
};

function localizedAttention(item, t) {
  if (item?.code === 'plans.pending' && Number(item?.params?.count) === 1) {
    return {
      title: t('att_plans_pending_title_one'),
      detail: t('att_plans_pending_detail', item.params || {}),
      actionLabel: t('att_plans_pending_action'),
    };
  }
  if (item?.code === 'drift.detected' && Number(item?.params?.count) === 1) {
    return {
      title: t('att_drift_detected_title_one'),
      detail: t('att_drift_detected_detail', item.params || {}),
      actionLabel: t('att_drift_detected_action'),
    };
  }
  return attentionText(item, t);
}

export async function mount(el, ctx) {
  const t = ctx.t;
  const rawTab = String(ctx.route.params?.tab || 'overview').toLowerCase();
  let activeTab = OVERVIEW_TABS.includes(rawTab) ? rawTab : 'overview';
  let range = ctx.store.get('chartRange') || '1h';
  if (!TIME_RANGES.includes(range)) range = '1h';
  let intervalMs = 2000;
  try {
    const saved = localStorage.getItem(LIVE_KEY);
    if (saved !== null && ['0', '2000', '5000', '10000'].includes(saved)) intervalMs = Number(saved);
  } catch { /* ignore */ }

  let lastUpdatedMs = Date.now();
  let lastSnapMs = 0;
  let lastHist = [];
  let lastMetrics = { cpu: '', mem: '', disk: '', ss: '' };
  let chartSync = null;
  let chartHandles = [];
  let chartsMounted = false;
  let overviewPoller = null;
  let probesPoller = null;
  let childScope = null;
  let doctorData = null;
  let doctorExpanded = false;
  let probeList = [];

  const disposeChild = () => {
    if (childScope) {
      childScope.dispose();
      childScope = null;
    }
  };
  const clearCharts = () => {
    while (chartHandles.length) chartHandles.pop()();
    chartsMounted = false;
    chartSync = null;
  };
  const stopPollers = () => {
    if (overviewPoller) { overviewPoller.stop(); overviewPoller = null; }
    if (probesPoller) { probesPoller.stop(); probesPoller = null; }
  };

  ctx.scope.onCleanup(() => {
    stopPollers();
    clearCharts();
    disposeChild();
  });

  const updateAge = () => {
    if (typeof document !== 'undefined' && document.hidden) return;
    const ageEl = el.querySelector('#ov-age');
    const sec = Math.max(0, Math.floor((Date.now() - lastUpdatedMs) / 1000));
    if (ageEl) ageEl.textContent = t('liveUpdated', { n: sec });
    const staleBanner = el.querySelector('#ov-stale-msg');
    if (staleBanner) staleBanner.textContent = `${t('common.disconnected')} · ${t('common.staleData', { age: t('liveUpdated', { n: sec }) })}`;
  };
  const ageTimer = setInterval(updateAge, 1000);
  if (typeof document !== 'undefined') ctx.scope.addListener(document, 'visibilitychange', updateAge);
  ctx.scope.onCleanup(() => clearInterval(ageTimer));

  const bindGo = (scopeEl) => {
    scopeEl.querySelectorAll('[data-go]').forEach((b) =>
      b.addEventListener('click', () => {
        const raw = b.dataset.go;
        const [v, q] = String(raw || '').split('?');
        const params = q ? Object.fromEntries(new URLSearchParams(q)) : {};
        ctx.navigate(v.replace(/^#\/?/, ''), { params });
      })
    );
  };

  const tickValue = (valEl, nextText, key) => {
    if (!valEl) return;
    if (lastMetrics[key] && lastMetrics[key] !== nextText) {
      valEl.classList.add('is-ticking');
      setTimeout(() => valEl.classList.remove('is-ticking'), 340);
    }
    lastMetrics[key] = nextText;
    valEl.textContent = nextText;
  };

  const setMeter = (barEl, pct) => {
    if (!barEl) return;
    const p = Math.max(0, Math.min(100, Number(pct) || 0));
    barEl.value = Number(p.toFixed(1));
    barEl.className = `meter-bar ${p >= 92 ? 'danger' : p >= 80 ? 'warn' : ''}`;
  };

  const restartOverviewPoller = () => {
    if (overviewPoller) { overviewPoller.stop(); overviewPoller = null; }
    if (activeTab === 'overview' && intervalMs > 0) {
      overviewPoller = ctx.scope.poll((signal) => {
        if (ctx.isEventsLive?.()) {
          // While SSE pushes live metrics/counts, only refresh aggregated history periodically.
          if (range === '1m' || range === '10m' || Date.now() - lastSnapMs < 60000) return;
        }
        return loadOverview(signal);
      }, intervalMs);
    }
  };

  const applyLiveMetric = (m) => {
    if (!m || activeTab !== 'overview') return;
    if (typeof document !== 'undefined' && document.hidden) return;
    const measuredWidths = chartsMounted && chartHandles.length > 0 && (range === '1m' || range === '10m')
      ? chartHandles.map((h) => (typeof h.measure === 'function' ? h.measure() : null))
      : null;

    lastUpdatedMs = Date.now();
    const ageLabel = t('liveUpdated', { n: 0 });
    const ageEl = el.querySelector('#ov-age');
    if (ageEl) ageEl.textContent = ageLabel;
    const staleBanner = el.querySelector('#ov-stale-banner');
    if (staleBanner) staleBanner.hidden = true;

    const nodeSub = el.querySelector('#ov-node-sub');
    if (nodeSub && m.hostname) nodeSub.textContent = `${m.hostname} · ${t('uptimeLabel')} ${formatUptime(m.uptime_seconds)}`;
    const coresEl = el.querySelector('#ov-cpu-cores');
    if (coresEl && m.cpu_cores) coresEl.textContent = `${m.cpu_cores}c`;
    tickValue(el.querySelector('#ov-cpu-val'), `${(m.cpu_percent || 0).toFixed(1)}%`, 'cpu');
    setMeter(el.querySelector('#ov-cpu-bar'), m.cpu_percent);
    const cpuFoot = el.querySelector('#ov-cpu-foot');
    if (cpuFoot) cpuFoot.textContent = `${(m.load1 || 0).toFixed(2)} / ${(m.load5 || 0).toFixed(2)} / ${(m.load15 || 0).toFixed(2)}`;

    const memUsed = el.querySelector('#ov-mem-used');
    if (memUsed) memUsed.textContent = formatBytes(m.mem_used_bytes);
    tickValue(el.querySelector('#ov-mem-val'), `${(m.mem_percent || 0).toFixed(1)}%`, 'mem');
    setMeter(el.querySelector('#ov-mem-bar'), m.mem_percent);
    const memFoot = el.querySelector('#ov-mem-foot');
    if (memFoot) memFoot.textContent = formatBytes(m.mem_total_bytes);

    const diskUsed = el.querySelector('#ov-disk-used');
    if (diskUsed) diskUsed.textContent = formatBytes(m.disk_used_bytes);
    tickValue(el.querySelector('#ov-disk-val'), `${(m.disk_percent || 0).toFixed(1)}%`, 'disk');
    setMeter(el.querySelector('#ov-disk-bar'), m.disk_percent);
    const inodePct = Number(m.disk_inode_percent) || 0;
    const diskFoot = el.querySelector('#ov-disk-foot');
    if (diskFoot) diskFoot.textContent = `${formatBytes(m.disk_total_bytes)}${inodePct > 0 ? ` · inode ${inodePct.toFixed(0)}%` : ''}`;

    const platEl = el.querySelector('#ov-plat');
    if (platEl && m.os) platEl.textContent = `${m.os}/${m.arch || '-'}`;

    if (chartsMounted && chartHandles.length === 4 && (range === '1m' || range === '10m')) {
      const pt = {
        timestamp: m.collected_at || new Date().toISOString(),
        cpu_percent: m.cpu_percent || 0,
        mem_percent: m.mem_percent || 0,
        net_rx_bps: m.net_rx_bps || 0,
        net_tx_bps: m.net_tx_bps || 0,
        disk_read_bps: m.disk_read_bps || 0,
        disk_write_bps: m.disk_write_bps || 0,
      };
      const cap = range === '1m' ? 24 : 120;
      const lastTs = lastHist.length ? lastHist[lastHist.length - 1].timestamp : '';
      if (!lastTs || lastTs !== pt.timestamp) {
        lastHist = lastHist.length >= cap ? [...lastHist.slice(lastHist.length - cap + 1), pt] : [...lastHist, pt];
        const timestamps = lastHist.map((p) => p.timestamp || p.ts || '');
        const seriesList = [
          [{ label: t('cpuLabel'), values: lastHist.map((p) => p.cpu_percent || 0) }],
          [{ label: t('memLabel'), values: lastHist.map((p) => p.mem_percent || 0) }],
          [
            { label: 'RX', values: lastHist.map((p) => p.net_rx_bps || 0), color: 'var(--chart-1)' },
            { label: 'TX', values: lastHist.map((p) => p.net_tx_bps || 0), color: 'var(--chart-2)' },
          ],
          [
            { label: 'R', values: lastHist.map((p) => p.disk_read_bps || 0), color: 'var(--chart-1)' },
            { label: 'W', values: lastHist.map((p) => p.disk_write_bps || 0), color: 'var(--chart-3)' },
          ],
        ];
        seriesList.forEach((s, idx) => {
          chartHandles[idx].update(s, timestamps, ageLabel, measuredWidths ? measuredWidths[idx] : null);
        });
      }
    }
  };

  if (typeof ctx.onLiveMetric === 'function') {
    const unsubMetric = ctx.onLiveMetric(applyLiveMetric);
    ctx.scope.onCleanup(unsubMetric);
  }

  const restartProbesPoller = () => {
    if (probesPoller) { probesPoller.stop(); probesPoller = null; }
    if (activeTab === 'probes') {
      probesPoller = ctx.scope.poll((signal) => loadProbes(signal), 10000);
    }
  };

  const renderHeaderShell = () => {
    el.innerHTML = `
      <div class="page-header">
        <div>
          <h2 class="page-title">${esc(t('nav_overview'))}</h2>
          <div class="page-subtitle">${esc(t('pageSub_overview'))}</div>
        </div>
        <div class="page-actions">
          <button type="button" class="btn btn-primary btn-sm" data-go="sites?action=new">${icon('plus', 13)}<span>${esc(t('quickNewSite'))}</span></button>
          <button type="button" class="btn btn-sm" data-go="apps">${icon('apps', 13)}<span>${esc(t('quickAppStore'))}</span></button>
          <button type="button" class="btn btn-sm" data-go="plans?tab=mcp">${icon('plans', 13)}<span>${esc(t('quickMCP'))}</span></button>
        </div>
      </div>

      <div class="tabs-underline" role="tablist" id="ov-tabs">
        ${OVERVIEW_TABS.map(
          (id) => `<button type="button" class="tab-btn${id === activeTab ? ' active' : ''}" role="tab" aria-selected="${id === activeTab ? 'true' : 'false'}" data-ov-tab="${id}">${icon(TAB_ICONS[id], 14)}<span>${esc(t(TAB_LABEL_KEYS[id]))}</span></button>`
        ).join('')}
      </div>

      <div id="ov-tab-body" class="stack-v"></div>
    `;
    bindGo(el);
    el.querySelectorAll('[data-ov-tab]').forEach((btn) => {
      btn.addEventListener('click', () => switchTab(btn.dataset.ovTab));
    });
  };

  const switchTab = async (nextTab) => {
    const safe = OVERVIEW_TABS.includes(nextTab) ? nextTab : 'overview';
    if (safe === activeTab && el.querySelector('#ov-tab-body')?.children.length) return;
    activeTab = safe;
    syncTabParam(safe === 'overview' ? '' : safe);
    el.querySelectorAll('[data-ov-tab]').forEach((btn) => {
      const on = btn.dataset.ovTab === safe;
      btn.classList.toggle('active', on);
      btn.setAttribute('aria-selected', on ? 'true' : 'false');
    });
    stopPollers();
    clearCharts();
    disposeChild();
    await mountActiveTab();
  };

  const renderDoctorCard = () => {
    const host = el.querySelector('#ov-doctor-body');
    const summaryEl = el.querySelector('#ov-doctor-summary');
    const toggleBtn = el.querySelector('#ov-doctor-toggle');
    if (!host) return;
    const checks = asArray(doctorData?.checks);
    if (checks.length === 0) {
      if (summaryEl) summaryEl.textContent = t('doctor.empty');
      host.innerHTML = `<div class="subtle text-sm">${esc(t('doctor.empty'))}</div>`;
      return;
    }
    const ready = Number(doctorData.ready_count) || checks.filter((c) => c.status === 'ok').length;
    const total = Number(doctorData.total_count) || checks.length;
    const allOk = ready === total;
    if (summaryEl) {
      summaryEl.textContent = `${t('doctor.readySummary', { ready, total })} · ${t(allOk ? 'doctor.allReady' : 'doctor.needsAttention')}`;
    }
    if (toggleBtn) toggleBtn.hidden = false;

    const visibleChecks = doctorExpanded ? checks : checks.filter((c) => c.status !== 'ok');
    if (allOk && !doctorExpanded) {
      host.innerHTML = `<div class="row text-sm"><span class="badge ok">${esc(t('doctor.checkOk'))}</span><span class="muted">${esc(t('doctor.allReady'))}</span></div>`;
      return;
    }

    host.replaceChildren();
    const listWrap = document.createElement('div');
    listWrap.className = 'stack-v';
    for (const c of visibleChecks) {
      const row = document.createElement('div');
      row.className = 'attention-item';
      const labelKey = DOCTOR_LABEL_MAP[c.name] || '';
      const checkLabel = labelKey ? t(labelKey) : c.name;
      const dotCls = c.status === 'ok' ? 'ok' : c.status === 'error' ? 'danger' : 'warn';
      const badgeText = c.status === 'ok' ? t('doctor.checkOk') : c.status === 'error' ? t('doctor.checkError') : t('doctor.checkWarn');
      row.innerHTML = `<div class="attention-left">
        <span class="dot ${dotCls}"></span>
        <div>
          <div class="attention-title">${esc(checkLabel)} <span class="badge ${dotCls}">${esc(badgeText)}</span></div>
          <div class="attention-detail mono text-xs">${esc(c.detail || '')}</div>
        </div>
      </div>`;
      if (c.install_hint) {
        row.appendChild(copyBtn(() => c.install_hint, t('doctor.copyHint')));
      }
      listWrap.appendChild(row);
    }
    host.appendChild(listWrap);
  };

  const loadDoctor = async (signal, fresh = false) => {
    try {
      doctorData = fresh
        ? await api('/api/v1/meta/doctor?fresh=1', { signal })
        : await keelAPI.doctor(signal);
    } catch {
      doctorData = null;
    }
    if (!signal?.aborted) renderDoctorCard();
  };

  const buildOverviewTab = (body) => {
    body.innerHTML = `
      <div class="auth-warning" id="ov-stale-banner" role="alert" hidden>
        ${icon('alertTriangle', 15)}
        <span id="ov-stale-msg">${esc(t('common.disconnected'))}</span>
        <span class="spacer"></span>
        <button type="button" class="btn btn-sm" id="ov-retry">${icon('refresh', 13)}<span>${esc(t('common.retry'))}</span></button>
      </div>

      <div class="card">
        <div class="card-head">
          <div>
            <h3 class="card-title">${esc(t('attentionTitle'))}</h3>
            <div class="card-sub" id="ov-node-sub">-</div>
          </div>
          <span class="row gap-xs" id="ov-caps"></span>
        </div>
        <div id="ov-attention"></div>
      </div>

      <div class="grid-4">
        <div class="metric">
          <div class="metric-label"><span>${esc(t('cpuLabel'))}</span><span class="num" id="ov-cpu-cores">-</span></div>
          <div class="metric-val" id="ov-cpu-val">0.0%</div>
          <progress class="meter-bar" id="ov-cpu-bar" max="100" value="0"></progress>
          <div class="metric-foot num" id="ov-cpu-foot">-</div>
        </div>
        <div class="metric">
          <div class="metric-label"><span>${esc(t('memLabel'))}</span><span class="num" id="ov-mem-used">-</span></div>
          <div class="metric-val" id="ov-mem-val">0.0%</div>
          <progress class="meter-bar" id="ov-mem-bar" max="100" value="0"></progress>
          <div class="metric-foot num" id="ov-mem-foot">-</div>
        </div>
        <div class="metric">
          <div class="metric-label"><span>${esc(t('diskLabel'))}</span><span class="num" id="ov-disk-used">-</span></div>
          <div class="metric-val" id="ov-disk-val">0.0%</div>
          <progress class="meter-bar" id="ov-disk-bar" max="100" value="0"></progress>
          <div class="metric-foot num" id="ov-disk-foot">-</div>
        </div>
        <div class="metric">
          <div class="metric-label"><span>${esc(t('sitesAndStacksLabel'))}</span><span class="num" id="ov-plat">-</span></div>
          <div class="metric-val" id="ov-ss-val">0 / 0</div>
          <div class="metric-foot num" id="ov-ss-foot">-</div>
        </div>
      </div>

      <div class="card">
        <div class="card-head">
          <div class="live-strip">
            <span class="live-pill${intervalMs === 0 ? ' is-paused' : ''}" id="ov-live-pill">
              <span class="dot ${intervalMs === 0 ? '' : 'ok pulse'}" id="ov-live-dot"></span>
              <span id="ov-live-txt">${esc(t(intervalMs === 0 ? 'livePaused' : 'liveLabel'))}</span>
            </span>
            <span class="num" id="ov-age">${esc(t('liveUpdated', { n: 0 }))}</span>
            <select class="select toolbar-select text-xs" id="ov-interval" aria-label="${esc(t('liveLabel'))}">
              ${INTERVAL_OPTS.map((o) => `<option value="${o.val}"${Number(o.val) === intervalMs ? ' selected' : ''}>${esc(o.labelKey ? t(o.labelKey) : o.label)}</option>`).join('')}
            </select>
            <button type="button" class="btn btn-icon sm" id="ov-refresh" aria-label="${esc(t('refresh'))}">${icon('refresh', 13)}</button>
          </div>
          <div id="ov-range-wrap">${renderTimeRangeSelector(range)}</div>
        </div>
        <div class="card-body">
          <div class="chart-grid-2" id="ov-charts"></div>
        </div>
      </div>

      <div class="card" id="ov-doctor-card">
        <div class="card-head">
          <div>
            <h3 class="card-title">${esc(t('doctor.title'))}</h3>
            <div class="card-sub" id="ov-doctor-summary">${esc(t('loading'))}</div>
          </div>
          <div class="row">
            <button type="button" class="btn btn-sm btn-ghost" id="ov-doctor-toggle" hidden>${esc(t('common.details'))}</button>
            <button type="button" class="btn btn-sm" id="ov-doctor-recheck">${icon('refresh', 13)}<span>${esc(t('doctor.runCheck'))}</span></button>
          </div>
        </div>
        <div class="card-body" id="ov-doctor-body"></div>
      </div>

      <div class="grid-2">
        <div class="card">
          ${cardHead({
            title: t('topologyTitle'),
            subtitle: t('topologySub'),
            actionsHTML: `<button type="button" class="btn btn-sm btn-ghost" id="ov-open-topo">${esc(t('all'))}</button>`,
          })}
          <div class="card-body" id="ov-topo"></div>
        </div>

        <div class="card">
          ${cardHead({
            title: t('recentAudit'),
            actionsHTML: `<button type="button" class="btn btn-sm btn-ghost" data-go="alerts?tab=audit">${esc(t('all'))}</button>`,
          })}
          <div class="table-wrap is-cards">
            <table class="responsive-table"><tbody id="ov-audit"></tbody></table>
          </div>
        </div>
      </div>
    `;

    bindGo(body);
    body.querySelector('#ov-open-topo')?.addEventListener('click', () => switchTab('topology'));
    body.querySelector('#ov-retry')?.addEventListener('click', () => loadOverview(ctx.scope.signal));
    body.querySelector('#ov-refresh')?.addEventListener('click', (e) =>
      withBusy(e.currentTarget, () => loadOverview(ctx.scope.signal))
    );
    body.querySelector('#ov-doctor-toggle')?.addEventListener('click', () => {
      doctorExpanded = !doctorExpanded;
      renderDoctorCard();
    });
    body.querySelector('#ov-doctor-recheck')?.addEventListener('click', (e) =>
      withBusy(e.currentTarget, () => loadDoctor(ctx.scope.signal, true))
    );
    body.querySelector('#ov-interval')?.addEventListener('change', (e) => {
      intervalMs = Number(e.target.value) || 0;
      try { localStorage.setItem(LIVE_KEY, String(intervalMs)); } catch { /* ignore */ }
      const pill = el.querySelector('#ov-live-pill');
      const dot = el.querySelector('#ov-live-dot');
      const txt = el.querySelector('#ov-live-txt');
      if (pill) pill.classList.toggle('is-paused', intervalMs === 0);
      if (dot) dot.className = `dot ${intervalMs === 0 ? '' : 'ok pulse'}`;
      if (txt) txt.textContent = t(intervalMs === 0 ? 'livePaused' : 'liveLabel');
      restartOverviewPoller();
    });

    const bindRanges = () => {
      body.querySelectorAll('[data-chart-range]').forEach((b) =>
        b.addEventListener('click', () => {
          range = b.dataset.chartRange;
          ctx.store.set({ chartRange: range });
          try { localStorage.setItem('keel_chart_range', range); } catch { /* ignore */ }
          body.querySelector('#ov-range-wrap').innerHTML = renderTimeRangeSelector(range);
          bindRanges();
          void loadOverview(ctx.scope.signal);
        })
      );
    };
    bindRanges();
  };

  const loadOverview = async (signal) => {
    const staleBanner = el.querySelector('#ov-stale-banner');
    let snap = null;
    try {
      snap = await keelAPI.snapshot(range, signal);
    } catch {
      try {
        snap = await keelAPI.overview(signal);
      } catch {
        if (!signal?.aborted) {
          if (staleBanner) staleBanner.hidden = false;
          ctx.updateMeta({ connOk: false });
        }
        return;
      }
    }
    if (signal?.aborted || activeTab !== 'overview') return;
    if (staleBanner) staleBanner.hidden = true;

    const overview = snap?.overview || snap || {};
    const caps = snap?.capabilities || {};
    const h = overview.host || snap?.host || {};
    const att = asArray(overview.attention || snap?.attention);
    const counts = overview.counts || snap?.counts || {};
    const hist = asArray(
      Array.isArray(snap?.history) && snap.history.length > 0
        ? snap.history
        : (overview.history ?? snap?.history)
    );
    const audit = asArray(overview.recent_audit || snap?.recent_audit);
    const topo = snap?.topology || {};
    const measuredWidths = chartsMounted && chartHandles.length > 0
      ? chartHandles.map((h) => (typeof h.measure === 'function' ? h.measure() : null))
      : null;

    lastSnapMs = Date.now();
    lastHist = hist;
    lastUpdatedMs = lastSnapMs;
    const ageLabel = t('liveUpdated', { n: 0 });
    const ageEl = el.querySelector('#ov-age');
    if (ageEl) ageEl.textContent = ageLabel;

    ctx.updateMeta({
      connOk: true,
      counts: {
        ...counts,
        active_alerts: asArray(snap?.active_alerts).length || counts.active_alerts || 0,
      },
      version: overview.version || caps.version || '',
      deadman: overview.deadman,
    });

    const nodeSub = el.querySelector('#ov-node-sub');
    if (nodeSub) nodeSub.textContent = `${h.hostname || '-'} · ${t('uptimeLabel')} ${formatUptime(h.uptime_seconds)}`;

    const capsEl = el.querySelector('#ov-caps');
    if (capsEl) {
      const proxyName = overview.proxy_engine || caps.proxy_engine || 'dryrun';
      const capChips = [
        [t('site.engine'), proxyName, true],
        ['Docker', overview.docker_available || caps.docker ? t('common.on') : t('common.off'), Boolean(overview.docker_available || caps.docker)],
        ['Git', overview.git_enabled || caps.git_enabled ? t('common.on') : t('common.off'), Boolean(overview.git_enabled || caps.git_enabled)],
        ['systemd', caps.init_system === 'systemd' ? t('common.on') : t('common.off'), caps.init_system === 'systemd'],
      ]
        .map(([k, v, ok]) => `<span class="badge${ok ? ' ok' : ''}">${esc(k)}: ${esc(v)}</span>`)
        .join(' ');
      capsEl.innerHTML = capChips;
    }

    const attEl = el.querySelector('#ov-attention');
    if (attEl) {
      attEl.innerHTML =
        att.length === 0
          ? `<div class="attention-item"><div class="attention-left"><span class="dot ok"></span><div><div class="attention-title">${esc(t('healthyTitle'))}</div><div class="attention-detail">${esc(t('healthyDesc'))}</div></div></div></div>`
          : att
              .map((it) => {
                const txt = localizedAttention(it, t);
                return `<div class="attention-item">
                  <div class="attention-left">
                    <span class="dot ${esc(it.severity)}"></span>
                    <div>
                      <div class="attention-title">${esc(txt.title)}</div>
                      <div class="attention-detail">${esc(txt.detail)}</div>
                    </div>
                  </div>
                  ${it.action_route ? `<button type="button" class="btn btn-sm" data-go="${esc(it.action_route)}">${esc(txt.actionLabel || t('edit'))}</button>` : ''}
                </div>`;
              })
              .join('');
      bindGo(attEl);
    }

    el.querySelector('#ov-cpu-cores').textContent = `${h.cpu_cores || 0}c`;
    tickValue(el.querySelector('#ov-cpu-val'), `${(h.cpu_percent || 0).toFixed(1)}%`, 'cpu');
    setMeter(el.querySelector('#ov-cpu-bar'), h.cpu_percent);
    el.querySelector('#ov-cpu-foot').textContent = `${(h.load1 || 0).toFixed(2)} / ${(h.load5 || 0).toFixed(2)} / ${(h.load15 || 0).toFixed(2)}`;

    el.querySelector('#ov-mem-used').textContent = formatBytes(h.mem_used_bytes);
    tickValue(el.querySelector('#ov-mem-val'), `${(h.mem_percent || 0).toFixed(1)}%`, 'mem');
    setMeter(el.querySelector('#ov-mem-bar'), h.mem_percent);
    el.querySelector('#ov-mem-foot').textContent = formatBytes(h.mem_total_bytes);

    el.querySelector('#ov-disk-used').textContent = formatBytes(h.disk_used_bytes);
    tickValue(el.querySelector('#ov-disk-val'), `${(h.disk_percent || 0).toFixed(1)}%`, 'disk');
    setMeter(el.querySelector('#ov-disk-bar'), h.disk_percent);
    const inodePct = Number(h.disk_inode_percent) || 0;
    el.querySelector('#ov-disk-foot').textContent = `${formatBytes(h.disk_total_bytes)}${inodePct > 0 ? ` · inode ${inodePct.toFixed(0)}%` : ''}`;

    el.querySelector('#ov-plat').textContent = `${h.os || '-'}/${h.arch || '-'}`;
    tickValue(el.querySelector('#ov-ss-val'), `${counts.sites || 0} / ${counts.stacks || 0}`, 'ss');
    const sitesN = Number(counts.sites) || 0;
    const stacksN = Number(counts.stacks) || 0;
    const svcN = Number(counts.services) || 0;
    const planN = Number(counts.pending_plans) || 0;
    const driftN = Number(counts.drift) || 0;
    const curLang = typeof ctx.lang === 'function' ? ctx.lang() : ctx.lang;
    el.querySelector('#ov-ss-foot').textContent = [
      tp(sitesN, 'overview.siteOne', 'overview.siteMany', { n: sitesN }, curLang),
      tp(stacksN, 'apps.countOne', 'apps.countMany', { n: stacksN }, curLang),
      tp(svcN, 'overview.svcOne', 'overview.svcMany', { n: svcN }, curLang),
      t('overview.pendingCount', { n: planN }),
      tp(driftN, 'overview.editOne', 'overview.editMany', { n: driftN }, curLang),
    ].join(' · ');

    // In-place chart updates: mount once, then mutate SVG geometry without losing hover/focus.
    const timestamps = hist.map((p) => p.timestamp || p.ts || '');
    const cfgs = [
      {
        id: 'ov-cpu',
        title: t('cpuLabel'),
        series: [{ label: t('cpuLabel'), values: hist.map((p) => p.cpu_percent || 0) }],
        timestamps,
        min: 0,
        max: 100,
        formatValue: (v) => `${Number(v || 0).toFixed(1)}%`,
      },
      {
        id: 'ov-mem',
        title: t('memLabel'),
        series: [{ label: t('memLabel'), values: hist.map((p) => p.mem_percent || 0) }],
        timestamps,
        min: 0,
        max: 100,
        formatValue: (v) => `${Number(v || 0).toFixed(1)}%`,
      },
      {
        id: 'ov-net',
        title: t('netLabel'),
        series: [
          { label: 'RX', values: hist.map((p) => p.net_rx_bps || 0), color: 'var(--chart-1)' },
          { label: 'TX', values: hist.map((p) => p.net_tx_bps || 0), color: 'var(--chart-2)' },
        ],
        timestamps,
        min: 0,
        formatValue: (v) => formatBps(v),
      },
      {
        id: 'ov-io',
        title: t('diskIOLabel'),
        series: [
          { label: 'R', values: hist.map((p) => p.disk_read_bps || 0), color: 'var(--chart-1)' },
          { label: 'W', values: hist.map((p) => p.disk_write_bps || 0), color: 'var(--chart-3)' },
        ],
        timestamps,
        min: 0,
        formatValue: (v) => formatBps(v),
      },
    ];

    const chartsWrap = el.querySelector('#ov-charts');
    if (chartsWrap) {
      if (!chartsMounted || chartHandles.length !== cfgs.length) {
        clearCharts();
        chartsWrap.innerHTML = cfgs.map((c) => renderAreaChart(c)).join('');
        chartSync = createChartSyncGroup('overview');
        chartHandles = cfgs.map((cfg) => mountAreaChart(chartsWrap, cfg, chartSync));
        chartsMounted = true;
      } else {
        cfgs.forEach((cfg, idx) => {
          chartHandles[idx].update(cfg.series, cfg.timestamps, ageLabel, measuredWidths ? measuredWidths[idx] : null);
        });
      }
    }

    const topoEl = el.querySelector('#ov-topo');
    if (topoEl) {
      const tNodes = asArray(topo.nodes);
      topoEl.innerHTML =
        tNodes.length === 0
          ? `<div class="subtle text-sm">${esc(t('topologyEmpty'))}</div>`
          : `<div class="topo-row">${tNodes
              .slice(0, 8)
              .map(
                (n) => `<button type="button" class="topo-node" data-go="${esc(n.route || 'overview?tab=topology')}">
                  <span class="topo-kind"><span>${esc(n.kind)}</span><span class="dot dot-inline ${esc(n.status)}"></span></span>
                  <span class="topo-label">${esc(n.label)}</span>
                  <span class="topo-sub">${esc(n.sub || '')}</span>
                </button>`
              )
              .join('')}</div>`;
      bindGo(topoEl);
    }

    const auditEl = el.querySelector('#ov-audit');
    if (auditEl) {
      auditEl.innerHTML =
        audit.length === 0
          ? `<tr><td colspan="3" class="empty-cell"><div class="empty">${esc(t('auditEmpty'))}</div></td></tr>`
          : audit
              .slice(0, 6)
              .map(
                (ev) => `<tr>
                  <td data-label="${esc(t('audit.colStatus'))}">${badgeForStatus(ev.status)}</td>
                  <td class="col-primary"><div class="fw-500 mono text-xs">${esc(ev.action)}</div><div class="text-xs subtle">${esc(ev.summary)}</div></td>
                  <td class="num text-xs subtle nowrap" data-label="${esc(t('audit.colTime'))}">${esc(formatTime(ev.timestamp, ctx.lang()))}</td>
                </tr>`
              )
              .join('');
    }
  };

  // === Probes Tab ===
  const buildProbesTab = (body) => {
    body.innerHTML = `
      <div class="card">
        ${cardHead({
          title: t('probes.title'),
          subtitle: t('probes.subtitle'),
          actionsHTML: `
            <button type="button" class="btn btn-sm" id="ov-probes-refresh">${icon('refresh', 13)}<span>${esc(t('common.refresh'))}</span></button>
            <button type="button" class="btn btn-primary btn-sm" id="ov-probes-add">${icon('plus', 13)}<span>${esc(t('probes.add'))}</span></button>
          `,
        })}
        <div class="table-wrap is-cards">
          <table class="responsive-table">
            <thead>
              <tr>
                <th>${esc(t('probes.name'))}</th>
                <th>${esc(t('probes.type'))}</th>
                <th>${esc(t('probes.state'))}</th>
                <th>${esc(t('probes.latency'))}</th>
                <th>${esc(t('probes.uptime'))}</th>
                <th>${esc(t('probes.tlsDays'))}</th>
                <th>${esc(t('common.actions'))}</th>
              </tr>
            </thead>
            <tbody id="ov-probes-body"></tbody>
          </table>
        </div>
      </div>
    `;
    body.querySelector('#ov-probes-refresh')?.addEventListener('click', (e) =>
      withBusy(e.currentTarget, () => loadProbes(ctx.scope.signal))
    );
    body.querySelector('#ov-probes-add')?.addEventListener('click', () => openProbeFormModal(null));
  };

  const renderProbes = (list, errMsg = '') => {
    const tbody = el.querySelector('#ov-probes-body');
    if (!tbody) return;
    probeList = list;
    if (errMsg) {
      tbody.innerHTML = `<tr><td colspan="7" class="empty-cell"><div class="empty">${esc(errMsg)}</div></td></tr>`;
      return;
    }
    if (list.length === 0) {
      tbody.innerHTML = `<tr><td colspan="7" class="empty-cell">${emptyState({
        iconName: 'activity',
        title: t('probes.empty'),
        ctaLabel: t('probes.emptyAction'),
        ctaAttr: 'id="pr-empty-add"',
      })}</td></tr>`;
      tbody.querySelector('#pr-empty-add')?.addEventListener('click', () => openProbeFormModal(null));
      return;
    }

    tbody.innerHTML = list
      .map((st) => {
        const tgt = st.target || {};
        const lat = st.latest || null;
        const state = st.state || 'unknown';
        const latencyTxt = lat ? `${Number(lat.latency_ms || 0)} ms` : '-';
        const uptimeTxt = Number(st.samples || 0) > 0 ? `${Number(st.uptime_pct || 0).toFixed(1)}%` : '-';
        const tlsTxt = lat && lat.tls_days_left !== undefined && lat.tls_days_left !== null ? `${lat.tls_days_left}d` : '-';
        const tlsClass = lat && lat.tls_days_left !== undefined && lat.tls_days_left !== null && lat.tls_days_left <= 14 ? ' text-danger' : '';
        return `<tr>
          <td class="col-primary"><div class="fw-500">${esc(tgt.name || tgt.id || '-')}</div><div class="mono text-xs subtle">${esc(tgt.url_or_addr || '')}</div></td>
          <td data-label="${esc(t('probes.type'))}"><span class="badge info">${esc(String(tgt.type || 'http').toUpperCase())}</span></td>
          <td data-label="${esc(t('probes.state'))}">${badgeForStatus(state)}</td>
          <td class="mono num text-xs nowrap" data-label="${esc(t('probes.latency'))}">${esc(latencyTxt)}</td>
          <td class="mono num text-xs nowrap" data-label="${esc(t('probes.uptime'))}">${esc(uptimeTxt)}</td>
          <td class="mono num text-xs nowrap${tlsClass}" data-label="${esc(t('probes.tlsDays'))}">${esc(tlsTxt)}</td>
          <td class="col-actions"><div class="table-actions">
            <button type="button" class="btn btn-sm" data-pr-run="${esc(tgt.id)}">${esc(t('probes.run'))}</button>
            <button type="button" class="btn btn-sm btn-ghost" data-pr-hist="${esc(tgt.id)}" data-pr-name="${esc(tgt.name || tgt.id)}">${esc(t('probes.history'))}</button>
            <button type="button" class="btn btn-sm btn-ghost" data-pr-edit="${esc(tgt.id)}">${esc(t('common.edit'))}</button>
            <button type="button" class="btn btn-sm btn-ghost" data-pr-alert="${esc(tgt.id)}" title="${esc(t('probes.alertOnDown'))}">${icon('bell', 13)}</button>
            <button type="button" class="btn btn-sm danger-soft-btn" data-pr-del="${esc(tgt.id)}" data-pr-name="${esc(tgt.name || tgt.id)}">${esc(t('common.delete'))}</button>
          </div></td>
        </tr>`;
      })
      .join('');

    tbody.querySelectorAll('[data-pr-run]').forEach((b) =>
      b.addEventListener('click', () =>
        withBusy(b, async () => {
          try {
            const res = await api(`/api/v1/probes/${encodeURIComponent(b.dataset.prRun)}/run`, {
              method: 'POST',
              signal: ctx.scope.signal,
            });
            const lat = res?.latest;
            if (lat?.ok) toast(`${t('status.up')} (${lat.latency_ms} ms)`, 'ok');
            else toast(`${t('status.down')}: ${lat?.error || t('status.failed')}`, 'error');
            await loadProbes(ctx.scope.signal);
          } catch (err) { toast(err.message, 'error'); }
        })
      )
    );
    tbody.querySelectorAll('[data-pr-hist]').forEach((b) =>
      b.addEventListener('click', () => openProbeHistoryDrawer(b.dataset.prHist, b.dataset.prName))
    );
    tbody.querySelectorAll('[data-pr-edit]').forEach((b) =>
      b.addEventListener('click', () => {
        const match = probeList.find((x) => x?.target?.id === b.dataset.prEdit);
        if (match?.target) openProbeFormModal(match.target);
      })
    );
    tbody.querySelectorAll('[data-pr-alert]').forEach((b) =>
      b.addEventListener('click', () => {
        ctx.navigate('alerts', { params: { tab: 'rules', type: 'probe_down', target: b.dataset.prAlert } });
      })
    );
    tbody.querySelectorAll('[data-pr-del]').forEach((b) =>
      b.addEventListener('click', async () => {
        const ok = await confirmDialog({
          title: t('confirmDeleteTitle', { name: b.dataset.prName }),
          message: t('probes.deleteConfirm', { name: b.dataset.prName }),
          danger: true,
        });
        if (!ok) return;
        withBusy(b, async () => {
          try {
            await api(`/api/v1/probes/${encodeURIComponent(b.dataset.prDel)}`, {
              method: 'DELETE',
              signal: ctx.scope.signal,
            });
            toast(t('probes.deleted'), 'ok');
            await loadProbes(ctx.scope.signal);
          } catch (err) { toast(err.message, 'error'); }
        });
      })
    );
  };

  const loadProbes = async (signal) => {
    try {
      const resp = await api('/api/v1/probes', { signal });
      if (signal?.aborted || activeTab !== 'probes') return;
      renderProbes(asArray(resp?.targets));
    } catch (err) {
      if (signal?.aborted || activeTab !== 'probes') return;
      renderProbes([], err?.message || t('common.noData'));
    }
  };

  const openProbeHistoryDrawer = async (id, name) => {
    let results = [];
    try {
      const resp = await keelAPI.probeHistory(id, 50, ctx.scope.signal);
      results = asArray(resp?.results);
    } catch (err) {
      toast(err.message, 'error');
      return;
    }
    const ordered = [...results].reverse();
    const chartCfg = {
      id: `pr-hist-${id}`,
      title: t('probes.latency'),
      series: [{ label: 'ms', values: ordered.map((r) => Number(r.latency_ms) || 0), color: 'var(--chart-1)' }],
      timestamps: ordered.map((r) => r.timestamp || r.checked_at || ''),
      min: 0,
      height: 112,
      compact: false,
      formatValue: (v) => `${Math.round(Number(v) || 0)} ms`,
    };
    openDrawer({
      title: `${name} · ${t('probes.history')}`,
      size: 'md',
      bodyHTML: results.length === 0
        ? emptyState({ iconName: 'activity', title: t('probes.noHistory') })
        : `<div class="stack-v">
            <div id="pr-hist-chart">${renderAreaChart(chartCfg)}</div>
            <div class="table-wrap is-cards">
              <table class="responsive-table">
                <thead>
                  <tr>
                    <th>${esc(t('probes.colTime'))}</th>
                    <th>${esc(t('probes.colState'))}</th>
                    <th>${esc(t('probes.colLatency'))}</th>
                    <th>${esc(t('probes.colStatus'))}</th>
                    <th>${esc(t('probes.colError'))}</th>
                  </tr>
                </thead>
                <tbody>
                  ${results.map((r) => `<tr>
                    <td class="num text-xs nowrap" data-label="${esc(t('probes.colTime'))}">${esc(formatTime(r.timestamp || r.checked_at, ctx.lang()))}</td>
                    <td data-label="${esc(t('probes.colState'))}">${badgeForStatus(r.ok ? 'up' : 'down')}</td>
                    <td class="mono num text-xs" data-label="${esc(t('probes.colLatency'))}">${esc(r.latency_ms ?? 0)}</td>
                    <td class="mono num text-xs" data-label="${esc(t('probes.colStatus'))}">${esc(r.status_code || '-')}</td>
                    <td class="text-xs muted" data-label="${esc(t('probes.colError'))}">${esc(r.error || '-')}</td>
                  </tr>`).join('')}
                </tbody>
              </table>
            </div>
          </div>`,
      onMount: (root) => {
        const wrap = root.querySelector('#pr-hist-chart');
        if (wrap) mountAreaChart(wrap, chartCfg);
      },
    });
  };

  const openProbeFormModal = (existing = null) => {
    const isEdit = Boolean(existing?.id);
    const tgt = existing || {};
    const curType = tgt.type === 'tcp' ? 'tcp' : 'http';
    const curMethod = tgt.method === 'HEAD' ? 'HEAD' : 'GET';
    const curEnabled = tgt.enabled !== false;

    formModal({
      title: t(isEdit ? 'probes.edit' : 'probes.add'),
      size: 'md',
      submitLabel: t('common.save'),
      cancelLabel: t('common.cancel'),
      body: `
        <div class="stack-v">
          <div class="form-grid">
            <div class="field"><label for="pr-name">${esc(t('probes.name'))}</label><input class="input" id="pr-name" value="${esc(tgt.name || '')}" placeholder="api-health" required /></div>
            <div class="field"><label for="pr-type">${esc(t('probes.type'))}</label><select class="select" id="pr-type"><option value="http"${curType === 'http' ? ' selected' : ''}>HTTP</option><option value="tcp"${curType === 'tcp' ? ' selected' : ''}>TCP</option></select></div>
          </div>
          <div class="field"><label for="pr-target" id="pr-target-lbl">${esc(t('probes.target'))}</label><input class="input mono" id="pr-target" value="${esc(tgt.url_or_addr || '')}" placeholder="https://example.com/healthz" required /></div>
          <div class="form-grid" id="pr-http-row">
            <div class="field"><label for="pr-method">${esc(t('probes.method'))}</label><select class="select" id="pr-method"><option value="GET"${curMethod === 'GET' ? ' selected' : ''}>GET</option><option value="HEAD"${curMethod === 'HEAD' ? ' selected' : ''}>HEAD</option></select></div>
            <div class="field"><label for="pr-status">${esc(t('probes.expectedStatus'))}</label><input class="input num" id="pr-status" type="number" min="0" max="599" value="${esc(tgt.expected_status ?? 0)}" /></div>
          </div>
          <div class="form-grid">
            <div class="field"><label for="pr-timeout">${esc(t('probes.timeoutSec'))}</label><input class="input num" id="pr-timeout" type="number" min="1" max="60" value="${esc(tgt.timeout_seconds ?? 5)}" /></div>
            <div class="field"><label for="pr-interval">${esc(t('probes.intervalSec'))}</label><input class="input num" id="pr-interval" type="number" min="10" max="86400" value="${esc(tgt.interval_seconds ?? 60)}" /></div>
          </div>
          <div class="form-grid">
            <label class="checkbox"><input type="checkbox" id="pr-priv"${tgt.allow_private ? ' checked' : ''} /> <span>${esc(t('probes.allowPrivate'))}</span></label>
            <label class="checkbox"><input type="checkbox" id="pr-enabled"${curEnabled ? ' checked' : ''} /> <span>${esc(t('probes.enabled'))}</span></label>
          </div>
        </div>
      `,
      onOpen: ({ form }) => {
        const typeEl = form.querySelector('#pr-type');
        const targetEl = form.querySelector('#pr-target');
        const httpRow = form.querySelector('#pr-http-row');
        const syncType = () => {
          const isTCP = typeEl.value === 'tcp';
          httpRow.hidden = isTCP;
          targetEl.placeholder = isTCP ? '127.0.0.1:5432' : 'https://example.com/healthz';
        };
        typeEl?.addEventListener('change', syncType);
        syncType();
      },
      onSubmit: async ({ form, setFieldError }) => {
        const nameEl = form.querySelector('#pr-name');
        const targetEl = form.querySelector('#pr-target');
        const typeVal = form.querySelector('#pr-type').value;
        const isTCP = typeVal === 'tcp';
        const name = nameEl.value.trim();
        const urlOrAddr = targetEl.value.trim();
        if (!name) {
          setFieldError(nameEl, t('common.required'));
          return false;
        }
        if (!urlOrAddr) {
          setFieldError(targetEl, t('common.required'));
          return false;
        }
        const payload = {
          name,
          type: typeVal,
          url_or_addr: urlOrAddr,
          method: isTCP ? '' : form.querySelector('#pr-method').value,
          expected_status: isTCP ? 0 : (Number(form.querySelector('#pr-status').value) || 0),
          timeout_seconds: Number(form.querySelector('#pr-timeout').value) || 5,
          interval_seconds: Number(form.querySelector('#pr-interval').value) || 60,
          allow_private: Boolean(form.querySelector('#pr-priv')?.checked),
          enabled: Boolean(form.querySelector('#pr-enabled')?.checked),
        };
        if (isEdit) {
          await keelAPI.probeUpdate(existing.id, payload);
        } else {
          await api('/api/v1/probes', { method: 'POST', body: payload, signal: ctx.scope.signal });
        }
        toast(t('probes.saved'), 'ok');
        await loadProbes(ctx.scope.signal);
        return true;
      },
    });
  };

  const mountActiveTab = async () => {
    const body = el.querySelector('#ov-tab-body');
    if (!body) return;
    if (activeTab === 'overview') {
      buildOverviewTab(body);
      await loadOverview(ctx.scope.signal);
      void loadDoctor(ctx.scope.signal);
      restartOverviewPoller();
      return;
    }
    if (activeTab === 'probes') {
      buildProbesTab(body);
      await loadProbes(ctx.scope.signal);
      restartProbesPoller();
      return;
    }
    if (activeTab === 'processes' || activeTab === 'topology') {
      childScope = createViewScope();
      const childCtx = {
        ...ctx,
        embedded: true,
        scope: childScope,
        refresh: () => mountActiveTab(),
      };
      const mod = activeTab === 'processes' ? await import('./processes.js') : await import('./topology.js');
      if (childScope.signal.aborted) return;
      await mod.mount(body, childCtx);
    }
  };

  renderHeaderShell();
  await mountActiveTab();
}
