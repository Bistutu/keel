// View 3: Service Routing Topology — Layered SVG dependency graph with TLS & health inspection.

import { keelAPI } from '../api.js';
import { esc, asArray, badgeForStatus, openDrawer } from '../core/dom.js';
import { icon } from '../icons.js';
import { cardHead, emptyState } from '../core/widgets.js';

const KIND_ORDER = ['domain', 'site', 'proxy', 'upstream', 'stack', 'container', 'service', 'port'];

function layoutNodes(nodes) {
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

  const colW = 286;
  const nodeW = 244;
  const nodeH = 56;
  const rowGap = 70;
  const padX = 24;
  const padY = 40;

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

  const width = Math.max(720, padX * 2 + orderedKeys.length * colW - (colW - nodeW));
  const height = Math.max(180, padY + maxRows * rowGap + 6);
  return { placed, posMap, orderedKeys, colW, padX, width, height };
}

export async function mount(el, ctx) {
  const t = ctx.t;
  const topo = await keelAPI.topology(ctx.scope.signal);
  const nodes = asArray(topo?.nodes);
  const edges = asArray(topo?.edges);

  if (nodes.length === 0) {
    el.innerHTML = `<div class="card">${cardHead({ title: t('topologyTitle'), subtitle: t('topologySub') })}${emptyState({
      iconName: 'topology',
      title: t('topologyEmpty'),
      ctaLabel: t('quickNewSite'),
      ctaAttr: 'data-go="sites"',
    })}</div>`;
    el.querySelector('[data-go]')?.addEventListener('click', () => ctx.navigate('sites'));
    return;
  }

  const layout = layoutNodes(nodes);
  const colHeaders = layout.orderedKeys
    .map((k, ci) => `<text x="${layout.padX + ci * layout.colW}" y="24" class="chart-axis-text">${esc(k.toUpperCase())}</text>`)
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
      const lbl = String(n.label || n.id).slice(0, 34);
      const sub = String(n.sub || (n.tls_days_left !== undefined ? `TLS ${n.tls_days_left}d` : '')).slice(0, 36);
      return `<g class="topo-svg-node" data-nid="${esc(n.id)}" role="button" tabindex="0" transform="translate(${n.x},${n.y})">
        <rect width="${n.w}" height="${n.h}" rx="8" fill="var(--surface)" stroke="var(--border-strong)" stroke-width="1" />
        <circle cx="14" cy="18" r="3.5" fill="${dot}" />
        <text x="24" y="22" font-size="11.5" font-weight="600" font-family="ui-monospace, monospace" fill="var(--text)">${esc(lbl)}</text>
        <text x="14" y="40" font-size="10.5" fill="var(--text-subtle)">${esc(sub)}</text>
      </g>`;
    })
    .join('');

  const warnCount = nodes.filter((n) => ['warn', 'warning', 'error', 'critical', 'danger'].includes(String(n.status || '').toLowerCase())).length;
  const alertLabel = warnCount === 1 ? t('topoAlertsOne') : t('topoAlertsMany', { n: warnCount });

  el.innerHTML = `
    <div class="card">
      ${cardHead({
        title: t('topologyTitle'),
        subtitle: t('topologySub'),
        actionsHTML: `
          <span class="badge ${warnCount > 0 ? 'warn' : 'ok'}">${esc(t('topoNodesCount', { n: nodes.length }))} · ${esc(alertLabel)}</span>
          <button type="button" class="btn btn-sm" id="topo-refresh">${icon('refresh', 13)}<span>${esc(t('refresh'))}</span></button>
        `,
      })}
      <div class="card-body stack-v">
        <div class="topo-canvas table-wrap">
          <svg viewBox="0 0 ${layout.width} ${layout.height}" width="${layout.width}" height="${layout.height}" role="img" aria-label="${esc(t('topologyTitle'))}">
            ${colHeaders}
            ${edgeSVG}
            ${nodeSVG}
          </svg>
        </div>
        <div class="topo-row">
          ${nodes
            .map(
              (n) => `<button type="button" class="topo-node" data-nid="${esc(n.id)}">
                <span class="topo-kind"><span>${esc(n.kind)}</span><span class="dot dot-inline ${esc(n.status)}"></span></span>
                <span class="topo-label">${esc(n.label)}</span>
                <span class="topo-sub">${esc(n.sub || '')}${n.tls_days_left !== undefined ? ` · TLS ${esc(n.tls_days_left)}d` : ''}</span>
              </button>`
            )
            .join('')}
        </div>
      </div>
    </div>
  `;

  const inspect = (id) => {
    const n = nodes.find((x) => x.id === id);
    if (!n) return;
    openDrawer({
      title: `${n.kind}: ${n.label}`,
      size: 'sm',
      bodyHTML: `<div class="stack-v">
        <div class="row">${badgeForStatus(n.status)} ${n.tls_status ? badgeForStatus(n.tls_status) : ''} ${n.tls_days_left !== undefined ? `<span class="badge num">TLS ${esc(n.tls_days_left)}d</span>` : ''}</div>
        <div class="table-wrap"><table><tbody>
          <tr><th>ID</th><td class="mono text-xs">${esc(n.id)}</td></tr>
          <tr><th>Kind</th><td class="mono">${esc(n.kind)}</td></tr>
          <tr><th>Detail</th><td class="mono text-xs">${esc(n.sub || '-')}</td></tr>
          <tr><th>Route</th><td class="mono text-xs">${esc(n.route || '-')}</td></tr>
        </tbody></table></div>
      </div>`,
      footerHTML: n.route ? `<button type="button" class="btn btn-primary" id="topo-jump">${esc(t('edit'))}</button>` : '',
      onMount: (root, close) => {
        root.querySelector('#topo-jump')?.addEventListener('click', () => {
          close();
          const [v, q] = String(n.route).replace(/^#\/?/, '').split('?');
          ctx.navigate(v, { params: q ? Object.fromEntries(new URLSearchParams(q)) : {} });
        });
      },
    });
  };

  el.querySelectorAll('[data-nid]').forEach((node) => {
    node.addEventListener('click', () => inspect(node.dataset.nid));
    node.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); inspect(node.dataset.nid); } });
  });
  el.querySelector('#topo-refresh')?.addEventListener('click', () => ctx.refresh());
}
