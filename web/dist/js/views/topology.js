// View 3: Service Routing Topology — Responsive layered dependency graph with inline inspection & deep links.

import { keelAPI } from '../api.js';
import { parseRoute } from '../core/router.js';
import { esc, asArray, badgeForStatus, openDrawer, withBusy, toast, nextID } from '../core/dom.js';
import { icon } from '../icons.js';
import { emptyState, errorCard } from '../core/widgets.js';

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

function charVisualWidth(ch, charPx = 7) {
  const cp = ch.codePointAt(0) || 0;
  if (
    (cp >= 0x2e80 && cp <= 0x9fff) ||
    (cp >= 0xac00 && cp <= 0xd7af) ||
    (cp >= 0xf900 && cp <= 0xfaff) ||
    (cp >= 0xfe30 && cp <= 0xfe6f) ||
    (cp >= 0xff00 && cp <= 0xff60) ||
    (cp >= 0xffe0 && cp <= 0xffe6) ||
    cp >= 0x20000
  ) {
    return charPx * 1.85;
  }
  if (ch === ' ' || ch === '.' || ch === ':' || ch === 'i' || ch === 'l' || ch === 'I' || ch === '|') {
    return charPx * 0.65;
  }
  if ((cp >= 65 && cp <= 90) || ch === 'm' || ch === 'w') {
    return charPx * 1.15;
  }
  return charPx;
}

function truncateSVGText(raw, maxPx, charPx = 7) {
  const text = String(raw || '');
  if (!text) return '';
  let total = 0;
  for (const ch of text) total += charVisualWidth(ch, charPx);
  if (total <= maxPx) return text;
  const budget = Math.max(charPx * 2, maxPx - charPx * 1.25);
  let acc = 0;
  let out = '';
  for (const ch of text) {
    const w = charVisualWidth(ch, charPx);
    if (acc + w > budget) break;
    acc += w;
    out += ch;
  }
  return out ? `${out}\u2026` : `${text.slice(0, 1)}\u2026`;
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
  const padX = 20;
  const padY = 38;
  const gapX = colCount >= 4 ? 26 : 32;
  const minNodeW = 156;
  const minGraphW = padX * 2 + colCount * minNodeW + (colCount - 1) * gapX;
  const effectiveTarget = Math.max(minGraphW, Math.min(1200, targetWidth));
  const usableW = Math.max(minNodeW * colCount, effectiveTarget - padX * 2 - gapX * (colCount - 1));
  const nodeW = Math.max(minNodeW, Math.min(240, Math.floor(usableW / colCount)));
  const colW = nodeW + gapX;
  const nodeH = 56;
  const rowGap = 68;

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

  const width = Math.max(minGraphW, padX * 2 + colCount * nodeW + (colCount - 1) * gapX);
  const height = Math.max(160, padY + maxRows * rowGap + 12);
  return { placed, posMap, orderedKeys, colW, nodeW, padX, width, height };
}

export async function mount(el, ctx) {
  const t = ctx.t;
  const embedded = Boolean(ctx.embedded);
  const clipId = nextID('topo_clip');
  let nodes = [];
  let edges = [];
  let hasLoaded = false;
  let lastLayoutW = 0;

  const headerHTML = embedded
    ? ''
    : `<header class="page-header">
        <div>
          <h1 class="page-title">${esc(t('topologyTitle'))}</h1>
          <p class="page-subtitle">${esc(t('pageSub_topology'))}</p>
        </div>
      </header>`;

  el.innerHTML = `
    ${headerHTML}
    <div id="topo-error" hidden></div>
    <div class="card" id="topo-card">
      <div class="card-head">
        <div class="card-sub">${esc(t('topologySub'))}</div>
        <div class="row">
          <span class="badge num" id="topo-badge"></span>
          <button type="button" class="btn btn-sm" id="topo-refresh">${icon('refresh', 13)}<span>${esc(t('refresh'))}</span></button>
        </div>
      </div>
      <div class="card-body" id="topo-body">
        <div id="topo-empty" hidden></div>
        <div class="topo-canvas topo-scroll" id="topo-wrap"></div>
      </div>
    </div>
  `;

  const errSlot = el.querySelector('#topo-error');
  const cardEl = el.querySelector('#topo-card');
  const badgeEl = el.querySelector('#topo-badge');
  const emptyEl = el.querySelector('#topo-empty');
  const wrap = el.querySelector('#topo-wrap');

  const updateBadge = () => {
    if (!badgeEl) return;
    const warnCount = nodes.filter((n) => ['warn', 'warning', 'error', 'critical', 'danger'].includes(String(n.status || '').toLowerCase())).length;
    const alertLabel = warnCount === 1 ? t('topoAlertsOne') : t('topoAlertsMany', { n: warnCount });
    badgeEl.className = `badge num ${warnCount > 0 ? 'warn' : 'ok'}`;
    badgeEl.textContent = `${t('topoNodesCount', { n: nodes.length })} · ${alertLabel}`;
  };

  const renderGraph = (layout) => {
    const colHeaders = layout.orderedKeys
      .map((k, ci) => `<text x="${layout.padX + ci * layout.colW}" y="22" class="chart-axis-text">${esc(truncateSVGText(kindLabel(k, t), layout.nodeW, 6.2))}</text>`)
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
        const fullLabel = String(n.label || n.id || '');
        const fullSub = String(n.sub || (n.tls_days_left !== undefined ? `TLS ${n.tls_days_left}d` : ''));
        const lbl = truncateSVGText(fullLabel, Math.max(64, n.w - 34), 7.0);
        const sub = truncateSVGText(fullSub, Math.max(72, n.w - 24), 6.2);
        const kindTxt = kindLabel(n.kind, t);
        const tip = fullSub ? `${kindTxt}: ${fullLabel} (${fullSub})` : `${kindTxt}: ${fullLabel}`;
        return `<g class="topo-svg-node" data-nid="${esc(n.id)}" role="button" tabindex="0" aria-label="${esc(`${kindTxt}: ${fullLabel}`)}" transform="translate(${n.x},${n.y})">
          <title>${esc(tip)}</title>
          <rect width="${n.w}" height="${n.h}" rx="8" fill="var(--surface)" stroke="var(--border-strong)" stroke-width="1" />
          <circle cx="13" cy="19" r="3.5" fill="${dot}" />
          <g clip-path="url(#${esc(clipId)})">
            <text x="23" y="23" font-size="11.5" font-weight="600" font-family="ui-monospace, monospace" fill="var(--text)">${esc(lbl)}</text>
            <text x="13" y="41" font-size="10.5" fill="var(--text-subtle)">${esc(sub)}</text>
          </g>
        </g>`;
      })
      .join('');

    return `<svg class="topo-svg" width="${layout.width}" height="${layout.height}" viewBox="0 0 ${layout.width} ${layout.height}" role="img" aria-label="${esc(t('topologyTitle'))}">
      <defs>
        <clipPath id="${esc(clipId)}"><rect x="6" y="2" width="${Math.max(40, layout.nodeW - 14)}" height="52" /></clipPath>
      </defs>
      ${colHeaders}
      ${edgeSVG}
      ${nodeSVG}
    </svg>`;
  };

  const paintGraph = ({ force = false } = {}) => {
    if (!wrap || !emptyEl) return;
    updateBadge();
    if (nodes.length === 0) {
      lastLayoutW = 0;
      wrap.hidden = true;
      wrap.replaceChildren();
      emptyEl.hidden = false;
      emptyEl.innerHTML = emptyState({
        iconName: 'topology',
        title: t('topologyEmpty'),
        ctaLabel: t('quickNewSite'),
        ctaAttr: 'data-go="sites?action=new"',
      });
      emptyEl.querySelector('[data-go]')?.addEventListener('click', () =>
        ctx.navigate('sites', { params: { action: 'new' } })
      );
      return;
    }

    emptyEl.hidden = true;
    emptyEl.replaceChildren();
    wrap.hidden = false;

    const containerW = wrap.clientWidth || 920;
    const layout = layoutNodes(nodes, containerW);
    if (!force && lastLayoutW === layout.width && wrap.firstElementChild) {
      return;
    }
    lastLayoutW = layout.width;

    const prevScrollLeft = wrap.scrollLeft || 0;
    const prevScrollTop = wrap.scrollTop || 0;
    const activeEl = typeof document !== 'undefined' ? document.activeElement : null;
    const focusedNid =
      activeEl && wrap.contains(activeEl) ? activeEl.closest?.('[data-nid]')?.dataset?.nid || '' : '';

    wrap.innerHTML = renderGraph(layout);
    wrap.scrollLeft = prevScrollLeft;
    wrap.scrollTop = prevScrollTop;

    if (focusedNid) {
      const restored = [...wrap.querySelectorAll('[data-nid]')].find((node) => node.dataset.nid === focusedNid);
      restored?.focus?.({ preventScroll: true });
    }
  };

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

  const loadTopology = async (signal) => {
    try {
      const topo = await keelAPI.topology(signal);
      if (signal?.aborted) return;
      nodes = asArray(topo?.nodes);
      edges = asArray(topo?.edges);
      hasLoaded = true;
      if (errSlot) {
        errSlot.hidden = true;
        errSlot.replaceChildren();
      }
      if (cardEl) cardEl.hidden = false;
      paintGraph({ force: true });
    } catch (err) {
      if (signal?.aborted) return;
      const msg = err?.message || t('common.error');
      if (hasLoaded) {
        toast(msg, 'error');
        return;
      }
      if (cardEl) cardEl.hidden = true;
      if (errSlot) {
        errSlot.hidden = false;
        errSlot.innerHTML = errorCard({ message: msg, code: t('common.error'), retryLabel: t('retry') });
        errSlot.querySelector('[data-retry-view]')?.addEventListener('click', (e) =>
          withBusy(e.currentTarget, () => loadTopology(ctx.scope.signal))
        );
      }
    }
  };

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
  el.querySelector('#topo-refresh')?.addEventListener('click', (e) =>
    withBusy(e.currentTarget, () => loadTopology(ctx.scope.signal))
  );

  await loadTopology(ctx.scope.signal);
  if (ctx.scope.signal.aborted) return;

  if (typeof ResizeObserver !== 'undefined' && wrap) {
    let lastW = wrap.clientWidth;
    const ro = new ResizeObserver((entries) => {
      if (nodes.length === 0 || wrap.hidden) return;
      const nextW = Math.round(entries?.[0]?.contentRect?.width || wrap.clientWidth);
      if (Math.abs(nextW - lastW) >= 24) {
        lastW = nextW;
        paintGraph({ force: false });
      }
    });
    ro.observe(wrap);
    ctx.scope.onCleanup(() => ro.disconnect());
  }
}
