// View 3: Service Routing Topology — Responsive layered dependency graph with inline inspection & deep links.

import { keelAPI } from '../api.js';
import { parseRoute } from '../core/router.js';
import { esc, asArray, badgeForStatus, openDrawer } from '../core/dom.js';
import { icon } from '../icons.js';
import { emptyState } from '../core/widgets.js';

const KIND_ORDER = ['domain', 'site', 'proxy', 'upstream', 'stack', 'container', 'service', 'port'];

function kindLabel(kind, t) {
  const k = String(kind || '').toLowerCase();
  if (k === 'site') return t('nav_sites');
  if (k === 'domain') return t('colDomains');
  if (k === 'proxy') return t('topology.colProxy');
  if (k === 'upstream') return t('topology.colUpstream');
  if (k === 'stack') return t('tabStacks');
  if (k === 'container') return t('tabContainers');
  if (k === 'service') return t('nav_services');
  if (!k) return '-';
  return k.charAt(0).toUpperCase() + k.slice(1);
}

function logSourceForNode(n) {
  const k = String(n?.kind || '').toLowerCase();
  const label = String(n?.label || n?.id || '').trim();
  if (!label) return '';
  if (k === 'site') return `site:${label}`;
  if (k === 'stack') return `stack:${label}`;
  if (k === 'service') return `service:${label}`;
  if (k === 'container') return `container:${label}`;
  return '';
}

function layoutNodes(nodes, targetWidth = 920) {
  const cols = new Map();
  for (const n of nodes) {
    const k = String(n.kind || 'other').toLowerCase();
    if (!cols.has(k)) cols.set(k, []);
    cols.get(k).push(n);
  }
  const orderedKeys = [...cols.keys()].sort((a, b) => {
    const ia = KIND_ORDER.indexOf(a);
    const ib = KIND_ORDER.indexOf(b);
    return (ia === -1 ? 99 : ia) - (ib === -1 ? 99 : ib);
  });

  const colCount = Math.max(1, orderedKeys.length);
  const padX = 16;
  const padY = 36;
  const gapX = colCount >= 4 ? 22 : 28;
  const usableW = Math.max(320, targetWidth - padX * 2 - gapX * (colCount - 1));
  const nodeW = Math.max(120, Math.min(240, Math.floor(usableW / colCount)));
  const colW = nodeW + gapX;
  const nodeH = 54;
  const rowGap = 66;

  const placed = [];
  const posMap = new Map();
  let maxRows = 1;

  orderedKeys.forEach((k, ci) => {
    const list = cols.get(k);
    maxRows = Math.max(maxRows, list.length);
    list.forEach((n, ri) => {
      const x = padX + ci * colW;
      const y = padY + ri * rowGap;
      const item = { ...n, x, y, w: nodeW, h: nodeH, cx: x + nodeW / 2, cy: y + nodeH / 2 };
      placed.push(item);
      posMap.set(n.id, item);
    });
  });

  const width = Math.max(360, padX * 2 + colCount * nodeW + (colCount - 1) * gapX);
  const height = Math.max(150, padY + maxRows * rowGap + 10);
  return { placed, posMap, orderedKeys, colW, padX, width, height };
}

export async function mount(el, ctx) {
  const t = ctx.t;
  const embedded = Boolean(ctx.embedded);
  const topo = await keelAPI.topology(ctx.scope.signal);
  const nodes = asArray(topo?.nodes);
  const edges = asArray(topo?.edges);

  const headerHTML = embedded
    ? ''
    : `<header class="page-header">
        <div>
          <h1 class="page-title">${esc(t('topologyTitle'))}</h1>
          <p class="page-subtitle">${esc(t('pageSub_topology'))}</p>
        </div>
      </header>`;

  if (nodes.length === 0) {
    el.innerHTML = `${headerHTML}<div class="card">${emptyState({
      iconName: 'topology',
      title: t('topologyEmpty'),
      ctaLabel: t('quickNewSite'),
      ctaAttr: 'data-go="sites?action=new"',
    })}</div>`;
    el.querySelector('[data-go]')?.addEventListener('click', () => ctx.navigate('sites', { params: { action: 'new' } }));
    return;
  }

  const maxChars = (w) => Math.max(10, Math.floor((w - 28) / 6.6));
  const warnCount = nodes.filter((n) => ['warn', 'warning', 'error', 'critical', 'danger'].includes(String(n.status || '').toLowerCase())).length;
  const alertLabel = warnCount === 1 ? t('topoAlertsOne') : t('topoAlertsMany', { n: warnCount });

  const renderGraph = () => {
    const containerW = el.querySelector('#topo-wrap')?.clientWidth || 920;
    const layout = layoutNodes(nodes, Math.max(480, Math.min(1200, containerW)));
    const colHeaders = layout.orderedKeys
      .map((k, ci) => `<text x="${layout.padX + ci * layout.colW}" y="22" class="chart-axis-text">${esc(kindLabel(k, t))}</text>`)
      .join('');

    const edgeSVG = edges
      .map((e) => {
        const a = layout.posMap.get(e.from);
        const b = layout.posMap.get(e.to);
        if (!a || !b) return '';
        const x1 = a.x + a.w;
        const y1 = a.cy;
        const x2 = b.x;
        const y2 = b.cy;
        const mx = (x1 + x2) / 2;
        const stroke = e.status === 'error' || e.status === 'broken' ? 'var(--danger)' : e.status === 'warn' ? 'var(--warn)' : 'var(--border-strong)';
        return `<path d="M${x1},${y1} C${mx},${y1} ${mx},${y2} ${x2},${y2}" fill="none" stroke="${stroke}" stroke-width="1.6" />`;
      })
      .join('');

    const nodeSVG = layout.placed
      .map((n) => {
        const st = String(n.status || '').toLowerCase();
        const dot =
          st === 'danger' || st === 'error' || st === 'critical'
            ? 'var(--danger)'
            : st === 'warn' || st === 'warning'
              ? 'var(--warn)'
              : st === 'ok' || st === 'running' || st === 'active'
                ? 'var(--ok)'
                : 'var(--accent)';
        const limit = maxChars(n.w);
        const fullLabel = String(n.label || n.id);
        const lbl = fullLabel.slice(0, limit);
        const sub = String(n.sub || (n.tls_days_left !== undefined ? `TLS ${n.tls_days_left}d` : '')).slice(0, limit + 2);
        return `<g class="topo-svg-node" data-nid="${esc(n.id)}" role="button" tabindex="0" aria-label="${esc(`${kindLabel(n.kind, t)}: ${fullLabel}`)}" transform="translate(${n.x},${n.y})">
          <rect width="${n.w}" height="${n.h}" rx="8" fill="var(--surface)" stroke="var(--border-strong)" stroke-width="1" />
          <circle cx="13" cy="18" r="3.5" fill="${dot}" />
          <text x="23" y="22" font-size="11.5" font-weight="600" font-family="ui-monospace, monospace" fill="var(--text)">${esc(lbl)}</text>
          <text x="13" y="39" font-size="10.5" fill="var(--text-subtle)">${esc(sub)}</text>
        </g>`;
      })
      .join('');

    return `<svg class="chart-svg" viewBox="0 0 ${layout.width} ${layout.height}" role="img" aria-label="${esc(t('topologyTitle'))}">
      ${colHeaders}
      ${edgeSVG}
      ${nodeSVG}
    </svg>`;
  };

  el.innerHTML = `
    ${headerHTML}
    <div class="card">
      <div class="card-head">
        <div class="card-sub">${esc(t('topologySub'))}</div>
        <div class="row">
          <span class="badge ${warnCount > 0 ? 'warn' : 'ok'}">${esc(t('topoNodesCount', { n: nodes.length }))} · ${esc(alertLabel)}</span>
          <button type="button" class="btn btn-sm" id="topo-refresh">${icon('refresh', 13)}<span>${esc(t('refresh'))}</span></button>
        </div>
      </div>
      <div class="card-body">
        <div class="topo-canvas" id="topo-wrap"></div>
      </div>
    </div>
  `;

  const inspect = (id) => {
    const n = nodes.find((x) => x.id === id);
    if (!n) return;
    const logSrc = logSourceForNode(n);
    openDrawer({
      title: `${kindLabel(n.kind, t)}: ${n.label}`,
      size: 'sm',
      bodyHTML: `<div class="stack-v">
        <div class="row">${badgeForStatus(n.status)} ${n.tls_status ? badgeForStatus(n.tls_status) : ''} ${n.tls_days_left !== undefined ? `<span class="badge num">TLS ${esc(n.tls_days_left)}d</span>` : ''}</div>
        <div class="table-wrap"><table><tbody>
          <tr><th>ID</th><td class="mono text-xs">${esc(n.id)}</td></tr>
          <tr><th>${esc(t('common.type'))}</th><td class="mono">${esc(kindLabel(n.kind, t))}</td></tr>
          <tr><th>${esc(t('common.details'))}</th><td class="mono text-xs">${esc(n.sub || '-')}</td></tr>
          <tr><th>${esc(t('common.target'))}</th><td class="mono text-xs">${esc(n.route || '-')}</td></tr>
        </tbody></table></div>
      </div>`,
      footerHTML: `
        ${logSrc ? `<button type="button" class="btn" id="topo-logs">${icon('logs', 13)}<span>${esc(t('site.tailLogs'))}</span></button>` : ''}
        ${n.route ? `<button type="button" class="btn btn-primary" id="topo-jump">${esc(t('edit'))}</button>` : ''}
      `,
      onMount: (root, close) => {
        root.querySelector('#topo-logs')?.addEventListener('click', () => {
          close();
          ctx.navigate('logs', { params: { source: logSrc } });
        });
        root.querySelector('#topo-jump')?.addEventListener('click', () => {
          close();
          const parsed = parseRoute(n.route || '#/overview');
          ctx.navigate(parsed.view, { id: parsed.id, params: parsed.params });
        });
      },
    });
  };

  const wrap = el.querySelector('#topo-wrap');
  wrap?.addEventListener('click', (e) => {
    const node = e.target.closest?.('[data-nid]');
    if (node) inspect(node.dataset.nid);
  });
  wrap?.addEventListener('keydown', (e) => {
    if (e.key !== 'Enter' && e.key !== ' ') return;
    const node = e.target.closest?.('[data-nid]');
    if (node) {
      e.preventDefault();
      inspect(node.dataset.nid);
    }
  });

  const paintGraph = () => {
    if (!wrap) return;
    wrap.innerHTML = renderGraph();
  };

  paintGraph();
  if (typeof ResizeObserver !== 'undefined' && wrap) {
    let lastW = wrap.clientWidth;
    const ro = new ResizeObserver((entries) => {
      const nextW = Math.round(entries?.[0]?.contentRect?.width || wrap.clientWidth);
      if (Math.abs(nextW - lastW) >= 24) {
        lastW = nextW;
        paintGraph();
      }
    });
    ro.observe(wrap);
    ctx.scope.onCleanup(() => ro.disconnect());
  }
  el.querySelector('#topo-refresh')?.addEventListener('click', () => ctx.refresh());
}
