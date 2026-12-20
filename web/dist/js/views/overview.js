// View 1: Overview — Exception-first attention queue, live KPI strip, 2x2 synced SVG charts, in-place polling.

import { keelAPI, api } from '../api.js';
import {
  esc,
  asArray,
  formatBytes,
  formatBps,
  formatUptime,
  formatTime,
  badgeForStatus,
  withBusy,
  openModal,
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

export async function mount(el, ctx) {
  const t = ctx.t;
  let range = ctx.store.get('chartRange') || '1h';
  if (!TIME_RANGES.includes(range)) range = '1h';
  let intervalMs = 2000;
  try {
    const saved = localStorage.getItem(LIVE_KEY);
    if (saved !== null && ['0', '2000', '5000', '10000'].includes(saved)) intervalMs = Number(saved);
  } catch { /* ignore */ }

  let mounted = false;
  let lastUpdatedMs = Date.now();
  let lastMetrics = { cpu: '', mem: '', disk: '', ss: '' };
  let chartCleanups = [];
  let poller = null;

  const clearCharts = () => {
    while (chartCleanups.length) chartCleanups.pop()();
  };
  ctx.scope.onCleanup(clearCharts);

  const ageTimer = setInterval(() => {
    const ageEl = el.querySelector('#ov-age');
    if (!ageEl) return;
    const sec = Math.max(0, Math.floor((Date.now() - lastUpdatedMs) / 1000));
    ageEl.textContent = t('liveUpdated', { n: sec });
  }, 1000);
  ctx.scope.onCleanup(() => clearInterval(ageTimer));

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

  const restartPoller = () => {
    if (poller) {
      poller.stop();
      poller = null;
    }
    if (intervalMs > 0) {
      poller = ctx.scope.poll((signal) => load(signal), intervalMs);
    }
  };

  const buildShell = () => {
    el.innerHTML = `
      <div class="card">
        ${cardHead({
          title: t('attentionTitle'),
          subtitle: '-',
          actionsHTML: `
            <button type="button" class="btn btn-primary btn-sm" data-go="sites">${icon('plus', 13)}<span>${esc(t('quickNewSite'))}</span></button>
            <button type="button" class="btn btn-sm" data-go="apps">${icon('apps', 13)}<span>${esc(t('quickAppStore'))}</span></button>
            <button type="button" class="btn btn-sm" data-go="plans">${icon('plans', 13)}<span>${esc(t('quickMCP'))}</span></button>
          `,
        })}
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
          <div class="row">
            <h3 class="card-title">${esc(t('nav_overview'))}</h3>
            <span class="row gap-xs" id="ov-caps"></span>
          </div>
          <div class="toolbar">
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
        </div>
        <div class="card-body">
          <div class="chart-grid-2" id="ov-charts"></div>
        </div>
      </div>

      <div class="card">
        ${cardHead({
          title: 'Uptime Probes',
          subtitle: 'Active HTTP/TCP & TLS expiry checks',
          actionsHTML: `
            <button type="button" class="btn btn-sm" id="ov-probes-refresh">${icon('refresh', 13)}<span>${esc(t('refresh'))}</span></button>
            <button type="button" class="btn btn-primary btn-sm" id="ov-probes-add">${icon('plus', 13)}<span>Add Probe</span></button>
          `,
        })}
        <div class="table-wrap is-cards">
          <table class="responsive-table">
            <thead><tr><th>Name</th><th>Type</th><th>State</th><th>Latency</th><th>Uptime</th><th>TLS</th><th></th></tr></thead>
            <tbody id="ov-probes-body"></tbody>
          </table>
        </div>
      </div>

      <div class="grid-2">
        <div class="card">
          ${cardHead({
            title: t('topologyTitle'),
            subtitle: t('topologySub'),
            actionsHTML: `<button type="button" class="btn btn-sm btn-ghost" data-go="topology">${esc(t('all'))}</button>`,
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

    const bindGo = (scopeEl) => {
      scopeEl.querySelectorAll('[data-go]').forEach((b) =>
        b.addEventListener('click', () => {
          const raw = b.dataset.go;
          const [v, q] = raw.split('?');
          const params = q ? Object.fromEntries(new URLSearchParams(q)) : {};
          ctx.navigate(v.replace(/^#\/?/, ''), { params });
        })
      );
    };
    bindGo(el);
    el._bindGo = bindGo;

    el.querySelector('#ov-probes-refresh')?.addEventListener('click', (e) =>
      withBusy(e.currentTarget, () => loadProbes(ctx.scope.signal))
    );
    el.querySelector('#ov-probes-add')?.addEventListener('click', () => openAddProbeModal());

    el.querySelector('#ov-interval')?.addEventListener('change', (e) => {
      intervalMs = Number(e.target.value) || 0;
      try { localStorage.setItem(LIVE_KEY, String(intervalMs)); } catch { /* ignore */ }
      const pill = el.querySelector('#ov-live-pill');
      const dot = el.querySelector('#ov-live-dot');
      const txt = el.querySelector('#ov-live-txt');
      if (pill) pill.classList.toggle('is-paused', intervalMs === 0);
      if (dot) dot.className = `dot ${intervalMs === 0 ? '' : 'ok pulse'}`;
      if (txt) txt.textContent = t(intervalMs === 0 ? 'livePaused' : 'liveLabel');
      restartPoller();
    });

    el.querySelector('#ov-refresh')?.addEventListener('click', (e) =>
      withBusy(e.currentTarget, () => load(ctx.scope.signal))
    );

    const bindRanges = () => {
      el.querySelectorAll('[data-chart-range]').forEach((b) =>
        b.addEventListener('click', () => {
          range = b.dataset.chartRange;
          ctx.store.set({ chartRange: range });
          try { localStorage.setItem('keel_chart_range', range); } catch { /* ignore */ }
          el.querySelector('#ov-range-wrap').innerHTML = renderTimeRangeSelector(range);
          bindRanges();
          load(ctx.scope.signal);
        })
      );
    };
    bindRanges();
    mounted = true;
  };

  const renderProbes = (list, errMsg = '') => {
    const tbody = el.querySelector('#ov-probes-body');
    if (!tbody) return;
    if (errMsg) {
      tbody.innerHTML = `<tr><td colspan="7" class="empty-cell"><div class="subtle text-sm">${esc(errMsg)}</div></td></tr>`;
      return;
    }
    if (list.length === 0) {
      tbody.innerHTML = `<tr><td colspan="7" class="empty-cell">${emptyState({ iconName: 'activity', title: 'No uptime probes configured' })}</td></tr>`;
      return;
    }
    tbody.innerHTML = list
      .map((st) => {
        const tgt = st.target || {};
        const lat = st.latest || null;
        const state = st.state || 'unknown';
        const stateBadge = state === 'up'
          ? '<span class="badge ok">up</span>'
          : state === 'down'
            ? '<span class="badge danger">down</span>'
            : badgeForStatus('unknown');
        const latencyTxt = lat ? `${Number(lat.latency_ms || 0)} ms` : '-';
        const uptimeTxt = Number(st.samples || 0) > 0 ? `${Number(st.uptime_pct || 0).toFixed(1)}%` : '-';
        const tlsTxt = lat && lat.tls_days_left !== undefined && lat.tls_days_left !== null
          ? `${lat.tls_days_left}d`
          : '-';
        const tlsClass = lat && lat.tls_days_left !== undefined && lat.tls_days_left !== null && lat.tls_days_left <= 14
          ? ' text-danger'
          : '';
        return `<tr>
          <td class="col-primary"><div class="fw-500">${esc(tgt.name || tgt.id || '-')}</div><div class="mono text-xs subtle">${esc(tgt.url_or_addr || '')}</div></td>
          <td data-label="Type"><span class="badge info">${esc(String(tgt.type || 'http').toUpperCase())}</span></td>
          <td data-label="State">${stateBadge}</td>
          <td class="mono num text-xs" data-label="Latency">${esc(latencyTxt)}</td>
          <td class="mono num text-xs" data-label="Uptime">${esc(uptimeTxt)}</td>
          <td class="mono num text-xs${tlsClass}" data-label="TLS">${esc(tlsTxt)}</td>
          <td class="col-actions"><div class="table-actions">
            <button type="button" class="btn btn-sm" data-pr-run="${esc(tgt.id)}">Run</button>
            <button type="button" class="btn btn-sm btn-danger" data-pr-del="${esc(tgt.id)}" data-pr-name="${esc(tgt.name || tgt.id)}">${esc(t('delete'))}</button>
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
            if (lat?.ok) toast(`Probe up (${lat.latency_ms} ms)`, 'ok');
            else toast(`Probe down: ${lat?.error || res?.state || 'failed'}`, 'error');
            await loadProbes(ctx.scope.signal);
          } catch (err) { toast(err.message, 'error'); }
        })
      )
    );
    tbody.querySelectorAll('[data-pr-del]').forEach((b) =>
      b.addEventListener('click', async () => {
        const ok = await confirmDialog({
          title: t('confirmDeleteTitle', { name: b.dataset.prName }),
          message: t('confirmDeleteIrreversible'),
          danger: true,
        });
        if (!ok) return;
        withBusy(b, async () => {
          try {
            await api(`/api/v1/probes/${encodeURIComponent(b.dataset.prDel)}`, {
              method: 'DELETE',
              signal: ctx.scope.signal,
            });
            toast(t('delete'), 'ok');
            await loadProbes(ctx.scope.signal);
          } catch (err) { toast(err.message, 'error'); }
        });
      })
    );
  };

  const loadProbes = async (signal) => {
    try {
      const resp = await api('/api/v1/probes', { signal });
      if (signal?.aborted) return;
      renderProbes(asArray(resp?.targets));
    } catch {
      if (signal?.aborted) return;
      renderProbes([], 'Uptime probes unavailable');
    }
  };

  const openAddProbeModal = () => {
    openModal({
      title: 'Add Uptime Probe',
      size: 'sm',
      bodyHTML: `
        <div class="field"><label>Name</label><input class="input" id="pr-name" placeholder="Main API" /></div>
        <div class="form-row">
          <div class="field"><label>Type</label><select class="select" id="pr-type"><option value="http">HTTP</option><option value="tcp">TCP</option></select></div>
          <div class="field"><label>Timeout (s)</label><input class="input num" id="pr-timeout" type="number" min="1" max="60" value="5" /></div>
        </div>
        <div class="field"><label id="pr-target-lbl">URL</label><input class="input mono" id="pr-target" placeholder="https://example.com/healthz" /></div>
        <div class="form-row" id="pr-http-row">
          <div class="field"><label>Method</label><select class="select" id="pr-method"><option value="GET">GET</option><option value="HEAD">HEAD</option></select></div>
          <div class="field"><label>Expected Status (0 = 2xx/3xx)</label><input class="input num" id="pr-status" type="number" min="0" max="599" value="0" /></div>
        </div>
        <div class="field"><label>Interval (s)</label><input class="input num" id="pr-interval" type="number" min="10" max="86400" value="60" /></div>
        <div class="field"><label class="checkbox"><input type="checkbox" id="pr-priv" /> <span>Allow private / loopback IPs</span></label></div>
        <div class="field"><label class="checkbox"><input type="checkbox" id="pr-enabled" checked /> <span>${esc(t('enabled'))}</span></label></div>
      `,
      footerHTML: `<button type="button" class="btn btn-primary" id="pr-save">${esc(t('save'))}</button>`,
      onMount: (root, close) => {
        const typeEl = root.querySelector('#pr-type');
        const targetLbl = root.querySelector('#pr-target-lbl');
        const targetEl = root.querySelector('#pr-target');
        const httpRow = root.querySelector('#pr-http-row');
        const syncType = () => {
          const isTCP = typeEl.value === 'tcp';
          httpRow.hidden = isTCP;
          targetLbl.textContent = isTCP ? 'Host:Port' : 'URL';
          targetEl.placeholder = isTCP ? '127.0.0.1:5432' : 'https://example.com/healthz';
        };
        typeEl?.addEventListener('change', syncType);
        syncType();
        root.querySelector('#pr-save')?.addEventListener('click', (e) =>
          withBusy(e.currentTarget, async () => {
            try {
              const isTCP = typeEl.value === 'tcp';
              const payload = {
                name: root.querySelector('#pr-name').value.trim(),
                type: typeEl.value,
                url_or_addr: targetEl.value.trim(),
                method: isTCP ? '' : root.querySelector('#pr-method').value,
                expected_status: isTCP ? 0 : (Number(root.querySelector('#pr-status').value) || 0),
                timeout_seconds: Number(root.querySelector('#pr-timeout').value) || 5,
                interval_seconds: Number(root.querySelector('#pr-interval').value) || 60,
                allow_private: Boolean(root.querySelector('#pr-priv')?.checked),
                enabled: Boolean(root.querySelector('#pr-enabled')?.checked),
              };
              await api('/api/v1/probes', { method: 'POST', body: payload, signal: ctx.scope.signal });
              toast(t('save'), 'ok');
              close();
              await loadProbes(ctx.scope.signal);
            } catch (err) { toast(err.message, 'error'); }
          })
        );
      },
    });
  };

  const load = async (signal) => {
    const [snap, caps] = await Promise.all([
      keelAPI.snapshot(range, signal).catch(() => keelAPI.overview(signal)),
      keelAPI.capabilities(signal).catch(() => null),
    ]);
    if (signal?.aborted) return;
    if (!mounted) buildShell();

    const overview = snap?.overview || snap || {};
    const h = overview.host || snap?.host || {};
    const att = asArray(overview.attention || snap?.attention);
    const counts = overview.counts || snap?.counts || {};
    const hist = asArray(snap?.history || overview.history);
    const audit = asArray(overview.recent_audit || snap?.recent_audit);
    const topo = snap?.topology || {};

    lastUpdatedMs = Date.now();
    const ageEl = el.querySelector('#ov-age');
    if (ageEl) ageEl.textContent = t('liveUpdated', { n: 0 });

    ctx.updateMeta({
      counts: {
        ...counts,
        active_alerts: asArray(snap?.active_alerts).length || counts.active_alerts || 0,
      },
      version: overview.version || caps?.version || '',
      deadman: overview.deadman,
    });

    const headSub = el.querySelector('.card-head .card-sub');
    if (headSub) headSub.textContent = `${h.hostname || '-'} · ${t('uptimeLabel')} ${formatUptime(h.uptime_seconds)}`;

    const capChips = [
      ['proxy', overview.proxy_engine || (caps?.caddy ? 'caddy' : caps?.nginx ? 'nginx' : 'dryrun'), true],
      ['Docker', overview.docker_available || caps?.docker ? 'ON' : 'OFF', Boolean(overview.docker_available || caps?.docker)],
      ['Git', overview.git_enabled || caps?.git ? 'ON' : 'OFF', Boolean(overview.git_enabled || caps?.git)],
      ['systemd', caps?.systemd ? 'ON' : 'OFF', Boolean(caps?.systemd)],
    ]
      .map(([k, v, ok]) => `<span class="badge${ok ? ' ok' : ''}">${esc(k)}: ${esc(v)}</span>`)
      .join(' ');
    const capsEl = el.querySelector('#ov-caps');
    if (capsEl) capsEl.innerHTML = capChips;

    const attEl = el.querySelector('#ov-attention');
    if (attEl) {
      attEl.innerHTML =
        att.length === 0
          ? `<div class="attention-item"><div class="attention-left"><span class="dot ok"></span><div><div class="attention-title">${esc(t('healthyTitle'))}</div><div class="attention-detail">${esc(t('healthyDesc'))}</div></div></div></div>`
          : att
              .map((it) => {
                const txt = attentionText(it, t);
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
      el._bindGo?.(attEl);
    }

    // Update KPI cards in place with smooth transitions.
    el.querySelector('#ov-cpu-cores').textContent = `${h.cpu_cores || 0}c`;
    tickValue(el.querySelector('#ov-cpu-val'), `${(h.cpu_percent || 0).toFixed(1)}%`, 'cpu');
    setMeter(el.querySelector('#ov-cpu-bar'), h.cpu_percent);
    el.querySelector('#ov-cpu-foot').textContent = `Load ${(h.load1 || 0).toFixed(2)} / ${(h.load5 || 0).toFixed(2)} / ${(h.load15 || 0).toFixed(2)}`;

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
    el.querySelector('#ov-ss-foot').textContent = t('nodeCountsSummary', {
      sites: counts.sites || 0,
      stacks: counts.stacks || 0,
      svc: counts.services || 0,
      plan: counts.pending_plans || 0,
      drift: counts.drift || 0,
    });

    // Update 2x2 synced interactive SVG charts cleanly.
    const timestamps = hist.map((p) => p.timestamp || p.ts || '');
    const cpuCfg = {
      id: 'ov-cpu',
      title: t('cpuLabel'),
      series: [{ label: t('cpuLabel'), values: hist.map((p) => p.cpu_percent || 0) }],
      timestamps,
      min: 0,
      max: 100,
      formatValue: (v) => `${Number(v || 0).toFixed(1)}%`,
    };
    const memCfg = {
      id: 'ov-mem',
      title: t('memLabel'),
      series: [{ label: t('memLabel'), values: hist.map((p) => p.mem_percent || 0) }],
      timestamps,
      min: 0,
      max: 100,
      formatValue: (v) => `${Number(v || 0).toFixed(1)}%`,
    };
    const netCfg = {
      id: 'ov-net',
      title: t('netLabel'),
      series: [
        { label: 'RX', values: hist.map((p) => p.net_rx_bps || 0), color: 'var(--chart-1)' },
        { label: 'TX', values: hist.map((p) => p.net_tx_bps || 0), color: 'var(--chart-2)' },
      ],
      timestamps,
      min: 0,
      formatValue: (v) => formatBps(v),
    };
    const ioCfg = {
      id: 'ov-io',
      title: t('diskIOLabel'),
      series: [
        { label: 'R', values: hist.map((p) => p.disk_read_bps || 0), color: 'var(--chart-1)' },
        { label: 'W', values: hist.map((p) => p.disk_write_bps || 0), color: 'var(--chart-3)' },
      ],
      timestamps,
      min: 0,
      formatValue: (v) => formatBps(v),
    };

    const chartsWrap = el.querySelector('#ov-charts');
    if (chartsWrap) {
      clearCharts();
      const cfgs = [cpuCfg, memCfg, netCfg, ioCfg];
      chartsWrap.innerHTML = cfgs.map((c) => renderAreaChart(c)).join('');
      const syncGroup = createChartSyncGroup('overview');
      for (const cfg of cfgs) chartCleanups.push(mountAreaChart(chartsWrap, cfg, syncGroup));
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
                (n) => `<button type="button" class="topo-node" data-go="${esc(n.route || 'topology')}">
                  <span class="topo-kind"><span>${esc(n.kind)}</span><span class="dot dot-inline ${esc(n.status)}"></span></span>
                  <span class="topo-label">${esc(n.label)}</span>
                  <span class="topo-sub">${esc(n.sub || '')}</span>
                </button>`
              )
              .join('')}</div>`;
      el._bindGo?.(topoEl);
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
                  <td data-label="${esc(t('filter'))}">${badgeForStatus(ev.status)}</td>
                  <td class="col-primary"><div class="fw-500 mono text-xs">${esc(ev.action)}</div><div class="text-xs subtle">${esc(ev.summary)}</div></td>
                  <td class="num text-xs subtle nowrap" data-label="Time">${esc(formatTime(ev.timestamp, ctx.lang()))}</td>
                </tr>`
              )
              .join('');
    }
  };

  buildShell();
  await load(ctx.scope.signal);
  void loadProbes(ctx.scope.signal);
  restartPoller();
}
