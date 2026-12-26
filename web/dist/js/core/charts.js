// Zero-dependency interactive SVG area/line charts with synchronized cursor groups.
// Strict CSP: presentation attributes only, ZERO inline CSS attributes.

import { createT } from '../i18n.js';
import { esc, nextID } from './dom.js';

export const TIME_RANGES = ['1m', '10m', '1h', '6h', '24h'];

function activeChartLang() {
  if (typeof document !== 'undefined') {
    const htmlLang = String(document.documentElement?.lang || '');
    if (htmlLang.toLowerCase().startsWith('en')) return 'en';
    if (htmlLang.toLowerCase().startsWith('zh')) return 'zh';
  }
  return 'en';
}

function translateChart(key, fallback, vars = null) {
  const t = createT(activeChartLang());
  const out = vars ? t(key, vars) : t(key);
  return out && out !== key ? out : fallback;
}

function escapeAttrVal(v) {
  return String(v ?? '').replace(/\\/g, '\\\\').replace(/"/g, '\\"');
}

function estimateTextWidth(text, charPx = 6.2) {
  let w = 0;
  for (const ch of String(text || '')) {
    const cp = ch.codePointAt(0) || 0;
    if (cp >= 0x2e80) w += charPx * 1.75;
    else if (ch === ' ' || ch === '.' || ch === ':' || ch === '|' || ch === 'i' || ch === 'l') w += charPx * 0.65;
    else if (ch >= 'A' && ch <= 'Z') w += charPx * 1.1;
    else w += charPx;
  }
  return Math.ceil(w);
}

function niceCeiling(span) {
  if (!Number.isFinite(span) || span <= 0) return 100;
  const exp = Math.floor(Math.log10(span));
  const pow = Math.pow(10, exp);
  const frac = span / pow;
  const steps = [1, 1.5, 2, 2.5, 4, 5, 8, 10];
  for (const s of steps) {
    if (frac <= s) return s * pow;
  }
  return 10 * pow;
}

function swatchClassFor(series, idx) {
  const c = String(series?.color || '');
  if (c.includes('--chart-1')) return '';
  if (c.includes('--chart-2')) return ' s2';
  if (c.includes('--chart-3')) return ' s3';
  if (c.includes('--chart-4')) return ' s4';
  const m = idx % 4;
  return m === 1 ? ' s2' : m === 2 ? ' s3' : m === 3 ? ' s4' : '';
}

function computePadLeft(domain, formatValue, compact) {
  if (compact) return 4;
  const samples = [domain.max, domain.min + (domain.max - domain.min) * 0.5, domain.min];
  let widest = 0;
  for (const v of samples) {
    const w = estimateTextWidth(formatValue(v), 6.2);
    if (w > widest) widest = w;
  }
  return Math.max(44, Math.min(96, widest + 14));
}

export function sanitizePoints(rawPoints, valueKey = 'value') {
  if (!Array.isArray(rawPoints)) return [];
  return rawPoints.map((pt, i) => {
    const val = typeof pt === 'number' ? pt : Number(pt?.[valueKey]);
    return {
      index: i,
      ts: typeof pt === 'object' && pt ? pt.ts || pt.timestamp || '' : '',
      value: Number.isFinite(val) ? Math.max(0, val) : 0,
    };
  });
}

export function scaleDomain(seriesList, { min = 0, max = null, padRatio = 0.12 } = {}) {
  const lo = Number.isFinite(min) ? min : 0;
  let hi = Number.isFinite(max) ? max : -Infinity;
  if (!Number.isFinite(max)) {
    for (const s of seriesList) {
      for (const v of s.values || []) {
        const n = Number(v);
        if (Number.isFinite(n) && n > hi) hi = n;
      }
    }
    if (!Number.isFinite(hi) || hi <= lo) {
      hi = lo + 100;
    } else {
      const padded = (hi - lo) * (1 + padRatio);
      hi = lo + niceCeiling(padded);
    }
  }
  if (hi <= lo) hi = lo + 1;
  return { min: lo, max: hi };
}

function buildMonotoneBezierPath(coords, minY, maxY) {
  const n = coords.length;
  if (n === 0) return '';
  if (n === 1) return '';
  if (n === 2) {
    return `M${coords[0].x},${coords[0].y} L${coords[1].x},${coords[1].y}`;
  }

  // Fritsch-Carlson monotone cubic Hermite spline (smooth, zero overshoot).
  const dx = new Array(n - 1);
  const dy = new Array(n - 1);
  const slopes = new Array(n - 1);
  for (let i = 0; i < n - 1; i++) {
    dx[i] = coords[i + 1].x - coords[i].x;
    dy[i] = coords[i + 1].y - coords[i].y;
    slopes[i] = dx[i] !== 0 ? dy[i] / dx[i] : 0;
  }

  const m = new Array(n);
  m[0] = slopes[0];
  m[n - 1] = slopes[n - 2];
  for (let i = 1; i < n - 1; i++) {
    if (slopes[i - 1] * slopes[i] <= 0) {
      m[i] = 0;
    } else {
      const w1 = dx[i] + 2 * dx[i - 1];
      const w2 = 2 * dx[i] + dx[i - 1];
      m[i] = (w1 + w2) / (w1 / slopes[i - 1] + w2 / slopes[i]);
    }
  }

  for (let i = 0; i < n - 1; i++) {
    if (slopes[i] === 0) {
      m[i] = 0;
      m[i + 1] = 0;
    } else {
      const a = m[i] / slopes[i];
      const b = m[i + 1] / slopes[i];
      const h = Math.hypot(a, b);
      if (h > 3) {
        const t = 3 / h;
        m[i] = t * a * slopes[i];
        m[i + 1] = t * b * slopes[i];
      }
    }
  }

  const clampY = (val) => +Math.max(minY, Math.min(maxY, val)).toFixed(1);
  const segs = [`M${coords[0].x},${coords[0].y}`];
  for (let i = 0; i < n - 1; i++) {
    const p0 = coords[i];
    const p1 = coords[i + 1];
    const stepX = dx[i] / 3;
    const c1x = +(p0.x + stepX).toFixed(1);
    const c1y = clampY(p0.y + m[i] * stepX);
    const c2x = +(p1.x - stepX).toFixed(1);
    const c2y = clampY(p1.y - m[i + 1] * stepX);
    segs.push(`C${c1x},${c1y} ${c2x},${c2y} ${p1.x},${p1.y}`);
  }
  return segs.join(' ');
}

export function buildSeriesPath(values, { width = 320, height = 110, padTop = 8, padBottom = 16, padLeft = 0, padRight = 0, min = 0, max = 100 } = {}) {
  const usableW = Math.max(1, width - padLeft - padRight);
  const usableH = Math.max(1, height - padTop - padBottom);
  const span = Math.max(1e-6, max - min);
  const list = Array.isArray(values) ? values.map((v) => (Number.isFinite(Number(v)) ? Number(v) : 0)) : [];

  if (list.length === 0) {
    return { coords: [], linePath: '', areaPath: '' };
  }

  const step = list.length > 1 ? usableW / (list.length - 1) : 0;
  const baselineY = +(height - padBottom).toFixed(1);

  const coords = list.map((raw, i) => {
    const clamped = Math.max(min, Math.min(max, raw));
    const x = list.length === 1 ? +(padLeft + usableW / 2).toFixed(1) : +(padLeft + i * step).toFixed(1);
    const y = +(padTop + (1 - (clamped - min) / span) * usableH).toFixed(1);
    return { x, y, value: raw };
  });

  if (coords.length === 1) {
    return { coords, linePath: '', areaPath: '' };
  }

  const linePath = buildMonotoneBezierPath(coords, padTop, baselineY);
  const firstX = coords[0].x;
  const lastX = coords[coords.length - 1].x;
  const areaPath = `${linePath} L${lastX},${baselineY} L${firstX},${baselineY} Z`;
  return { coords, linePath, areaPath };
}

export function findNearestIndex(ratio, count) {
  if (!count || count <= 1) return 0;
  const clamped = Math.max(0, Math.min(1, Number(ratio) || 0));
  return Math.round(clamped * (count - 1));
}

export function createChartSyncGroup(name = 'default') {
  const subscribers = new Set();
  let activeIndex = null;

  return {
    name,
    get activeIndex() {
      return activeIndex;
    },
    setIndex(idx) {
      if (activeIndex === idx) return;
      activeIndex = idx;
      for (const fn of subscribers) fn(idx);
    },
    clear() {
      if (activeIndex === null) return;
      activeIndex = null;
      for (const fn of subscribers) fn(null);
    },
    subscribe(fn) {
      subscribers.add(fn);
      return () => subscribers.delete(fn);
    },
  };
}

export function renderTimeRangeSelector(activeRange = '1h', { groupAttr = 'data-chart-range', ariaLabel = '' } = {}) {
  const current = TIME_RANGES.includes(activeRange) ? activeRange : '1h';
  const label = ariaLabel || translateChart('chartTimeRange', 'Time range');
  return `<div class="chart-range-group" role="group" aria-label="${esc(label)}">${TIME_RANGES.map(
    (r) => `<button type="button" class="chart-range-btn${r === current ? ' active' : ''}" ${groupAttr}="${r}" aria-pressed="${r === current ? 'true' : 'false'}">${r}</button>`
  ).join('')}</div>`;
}

function shortTsLabel(raw) {
  if (!raw) return '';
  const s = String(raw);
  if (s.length >= 19 && (s[10] === 'T' || s[10] === ' ')) return s.slice(11, 19);
  return s;
}

function shortAxisTs(raw) {
  const s = shortTsLabel(raw);
  if (s.length === 8 && s[2] === ':' && s[5] === ':') return s.slice(0, 5);
  return s;
}

function gradientIdFor(chartId, idx) {
  const safeId = String(chartId || 'cht').replace(/[^a-zA-Z0-9_-]/g, '_');
  return `cg_${safeId}_${idx}`;
}

/**
 * Renders a self-contained accessible SVG area chart string (safe in Node & strict CSP).
 */
export function renderAreaChart({
  id = nextID('cht'),
  title = '',
  series = [],
  timestamps = [],
  min = 0,
  max = null,
  height = null,
  width = 600,
  compact = false,
  formatValue = (v) => `${Number(v || 0).toFixed(1)}%`,
  ariaLabel = '',
} = {}) {
  const defaultH = compact ? 76 : 128;
  const safeW = Math.max(180, Math.round(Number(width) || 600));
  const safeH = Math.max(60, Math.round(Number(height) || defaultH));
  const domain = scaleDomain(series, { min, max });
  const padTop = compact ? 8 : 12;
  const padBottom = compact ? 6 : 20;
  const padLeft = computePadLeft(domain, formatValue, compact);
  const padRight = compact ? 6 : 10;
  const maxLen = series.reduce((acc, s) => Math.max(acc, (s.values || []).length), 0);

  const defsHTML = series
    .map((s, idx) => {
      const color = s.color || `var(--chart-${(idx % 4) + 1})`;
      const gradId = gradientIdFor(id, idx);
      return `<linearGradient id="${esc(gradId)}" data-chart-grad="${idx}" x1="0" y1="0" x2="0" y2="1">
        <stop offset="0%" stop-color="${esc(color)}" stop-opacity="0.22" />
        <stop offset="100%" stop-color="${esc(color)}" stop-opacity="0.01" />
      </linearGradient>`;
    })
    .join('');

  const gridLines = [0, 0.5, 1]
    .map((f, gIdx) => {
      const y = +(padTop + f * (safeH - padTop - padBottom)).toFixed(1);
      const tickVal = domain.max - f * (domain.max - domain.min);
      const tickLabel = compact ? '' : `<text class="chart-axis-text" data-chart-axis="${gIdx}" x="${padLeft - 8}" y="${y + 3.5}" text-anchor="end">${esc(formatValue(tickVal))}</text>`;
      return `<line class="chart-grid-line" data-chart-grid="${gIdx}" x1="${padLeft}" y1="${y}" x2="${safeW - padRight}" y2="${y}" />${tickLabel}`;
    })
    .join('');

  const xTickLabels = (() => {
    if (compact) return '';
    const hasTicks = timestamps.length >= 2;
    const t0 = hasTicks ? shortAxisTs(timestamps[0]) : '';
    const t1 = hasTicks ? shortAxisTs(timestamps[Math.floor((timestamps.length - 1) / 2)]) : '';
    const t2 = hasTicks ? shortAxisTs(timestamps[timestamps.length - 1]) : '';
    const y = +(safeH - 4).toFixed(1);
    const midX = +(padLeft + (safeW - padLeft - padRight) / 2).toFixed(1);
    const vis = hasTicks ? '' : ' visibility="hidden"';
    return `<g data-chart-xaxis-layer>
      <text class="chart-axis-text chart-axis-x" data-chart-xtick="0" x="${padLeft}" y="${y}" text-anchor="start"${vis}>${esc(t0)}</text>
      <text class="chart-axis-text chart-axis-x" data-chart-xtick="1" x="${midX}" y="${y}" text-anchor="middle"${vis}>${esc(t1)}</text>
      <text class="chart-axis-text chart-axis-x" data-chart-xtick="2" x="${safeW - padRight}" y="${y}" text-anchor="end"${vis}>${esc(t2)}</text>
    </g>`;
  })();

  const pathsHTML = series
    .map((s, idx) => {
      const color = s.color || `var(--chart-${(idx % 4) + 1})`;
      const gradId = gradientIdFor(id, idx);
      const built = buildSeriesPath(s.values || [], { width: safeW, height: safeH, padTop, padBottom, padLeft, padRight, min: domain.min, max: domain.max });
      const hasMulti = built.coords.length >= 2;
      const isSingle = built.coords.length === 1;
      const last = built.coords.length > 0 ? built.coords[built.coords.length - 1] : null;
      return `<g data-chart-series="${idx}">
        <path d="${hasMulti ? built.areaPath : ''}" data-chart-area="${idx}" fill="url(#${esc(gradId)})"${hasMulti ? '' : ' visibility="hidden"'} />
        <path d="${hasMulti ? built.linePath : ''}" data-chart-line="${idx}" fill="none" stroke="${esc(color)}" stroke-width="1.75" stroke-linejoin="round" stroke-linecap="round"${hasMulti ? '' : ' visibility="hidden"'} />
        <line class="chart-baseline" data-chart-baseline="${idx}" x1="${padLeft}" y1="${last ? last.y : 0}" x2="${safeW - padRight}" y2="${last ? last.y : 0}" stroke="${esc(color)}" stroke-opacity="0.45" stroke-width="1.25" stroke-dasharray="4 4"${isSingle ? '' : ' visibility="hidden"'} />
        <circle data-chart-live="${idx}" cx="${last ? last.x : 0}" cy="${last ? last.y : 0}" r="${isSingle ? '3.5' : '2.8'}" fill="${esc(color)}" stroke="var(--surface)" stroke-width="1.4"${last ? '' : ' visibility="hidden"'} />
      </g>`;
    })
    .join('');

  const readoutHTML = series
    .map((s, idx) => {
      const vals = s.values || [];
      const latest = vals.length > 0 ? vals[vals.length - 1] : 0;
      const cls = swatchClassFor(s, idx);
      return `<span class="chart-legend-item" data-chart-legend="${idx}"><span class="chart-swatch${cls}"></span><span>${esc(s.label || '')}</span><strong data-chart-val="${idx}">${esc(formatValue(latest))}</strong></span>`;
    })
    .join('');

  const lastTs = timestamps.length > 0 ? shortTsLabel(timestamps[timestamps.length - 1]) : '';
  const summary = ariaLabel || translateChart('chartSamples', `${title} chart (${maxLen} samples)`, { title, n: maxLen });
  const collectingLabel = translateChart('chartCollecting', 'Collecting telemetry…');
  const emptyCenterX = +(padLeft + (safeW - padLeft - padRight) / 2).toFixed(1);
  const emptyCenterY = +(padTop + (safeH - padTop - padBottom) / 2 + 3.5).toFixed(1);

  return `<div class="chart-card" data-chart-id="${esc(id)}">
    <div class="chart-head">
      <span class="chart-title">${esc(title)}</span>
      <div class="chart-readout">
        ${readoutHTML}
        <span data-chart-ts>${esc(lastTs)}</span>
      </div>
    </div>
    <div class="chart-frame${compact ? ' compact' : ''}">
      <svg class="chart-svg" viewBox="0 0 ${safeW} ${safeH}" overflow="visible" role="img" tabindex="0" aria-label="${esc(summary)}">
        <defs data-chart-defs>${defsHTML}</defs>
        <g data-chart-grid-layer>${gridLines}</g>
        ${xTickLabels}
        <g data-chart-series-layer>${pathsHTML}</g>
        <text class="chart-axis-text chart-empty-label" data-chart-empty x="${emptyCenterX}" y="${emptyCenterY}" text-anchor="middle"${maxLen === 0 ? '' : ' visibility="hidden"'}>${esc(collectingLabel)}</text>
        <line class="chart-crosshair" x1="0" y1="${padTop}" x2="0" y2="${safeH - padBottom}" visibility="hidden" />
        ${series.map((s, idx) => `<circle data-chart-dot="${idx}" cx="0" cy="0" r="3.4" fill="${esc(s.color || `var(--chart-${(idx % 4) + 1})`)}" stroke="var(--surface)" stroke-width="1.5" visibility="hidden" />`).join('')}
        <g class="chart-tip" data-chart-tip visibility="hidden" transform="translate(0,0)">
          <rect data-chart-tip-bg x="0" y="0" width="96" height="22" rx="5" fill="var(--surface-elevated)" stroke="var(--border-strong)" stroke-width="1" />
          <text data-chart-tip-text x="9" y="14.5" fill="var(--text)" font-size="10.5"></text>
        </g>
      </svg>
    </div>
    <span class="sr-only" data-chart-live-readout aria-live="polite"></span>
  </div>`;
}

const SVG_NS = 'http://www.w3.org/2000/svg';

function makeSVGEl(tag, attrs = {}) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    node.setAttribute(k, String(v));
  }
  return node;
}

function measureFrameWidth(frame, svg, fallback) {
  const cw = frame ? frame.clientWidth : 0;
  if (cw >= 120) return Math.round(cw);
  const rectW = svg && typeof svg.getBoundingClientRect === 'function' ? svg.getBoundingClientRect().width : 0;
  if (rectW >= 120) return Math.round(rectW);
  return Math.max(180, Math.round(Number(fallback) || 600));
}

function measureTooltipWidth(text, tipTextEl) {
  if (tipTextEl && typeof tipTextEl.getComputedTextLength === 'function') {
    try {
      const measured = tipTextEl.getComputedTextLength();
      if (Number.isFinite(measured) && measured > 0) {
        return Math.ceil(measured) + 18;
      }
    } catch { /* ignore unlaid-out SVG measurement error */ }
  }
  return estimateTextWidth(text, 6.4) + 18;
}

/**
 * Mounts interactive hover/touch/keyboard crosshair & synced tooltip onto a rendered chart card.
 * Preserves SVG DOM, hover cursor, and keyboard focus across chart.update(series, labels, nowLabel) calls.
 * Returns a cleanup function with .update() and .destroy() methods attached for backwards compatibility.
 */
export function mountAreaChart(container, config, syncGroup = null) {
  const escapedId = escapeAttrVal(config.id);
  const card =
    (container?.matches?.(`[data-chart-id="${escapedId}"]`) || container?.classList?.contains?.('chart-card') ? container : null) ||
    container?.querySelector?.(`[data-chart-id="${escapedId}"]`) ||
    container?.firstElementChild;
  if (!card) {
    const noop = () => {};
    noop.update = () => {};
    noop.destroy = noop;
    return noop;
  }
  const frame = card.querySelector('.chart-frame');
  const svg = card.querySelector('.chart-svg');
  const defsLayer = card.querySelector('[data-chart-defs]');
  const crosshair = card.querySelector('.chart-crosshair');
  const seriesLayer = card.querySelector('[data-chart-series-layer]');
  const gridLayer = card.querySelector('[data-chart-grid-layer]');
  const xAxisLayer = card.querySelector('[data-chart-xaxis-layer]');
  const emptyTextEl = card.querySelector('[data-chart-empty]');
  const tipGroup = card.querySelector('[data-chart-tip]');
  const tipBg = card.querySelector('[data-chart-tip-bg]');
  const tipText = card.querySelector('[data-chart-tip-text]');
  const readoutEl = card.querySelector('.chart-readout');
  const liveAnnounceEl = card.querySelector('[data-chart-live-readout]');
  if (!svg || !crosshair) {
    const noop = () => {};
    noop.update = () => {};
    noop.destroy = noop;
    return noop;
  }

  const chartId = card.dataset?.chartId || config.id || nextID('cht');
  const defaultH = config.compact ? 76 : 128;
  const height = Math.max(60, Math.round(Number(config.height) || defaultH));
  const padTop = config.compact ? 8 : 12;
  const padBottom = config.compact ? 6 : 20;
  const padRight = config.compact ? 6 : 10;
  const formatValue = config.formatValue || ((v) => `${Number(v || 0).toFixed(1)}%`);

  let width = measureFrameWidth(frame, svg, config.width || 600);
  let series = Array.isArray(config.series) ? config.series : [];
  let timestamps = Array.isArray(config.timestamps) ? config.timestamps : [];
  let nowLabel = '';
  let domain = scaleDomain(series, { min: config.min ?? 0, max: config.max ?? null });
  let padLeft = computePadLeft(domain, formatValue, Boolean(config.compact));
  let maxLen = series.reduce((acc, s) => Math.max(acc, (s.values || []).length), 0);
  let builtSeries = [];
  let localIdx = null;
  let activeIdx = syncGroup ? syncGroup.activeIndex : null;

  const tsEl = card.querySelector('[data-chart-ts]');
  const gridRefs = [0, 0.5, 1].map((f, gIdx) => ({
    f,
    line: gridLayer ? gridLayer.querySelector(`[data-chart-grid="${gIdx}"]`) : null,
    txt: gridLayer ? gridLayer.querySelector(`[data-chart-axis="${gIdx}"]`) : null,
    lastX1: null,
    lastX2: null,
    lastY: null,
    lastText: null,
  }));
  const xTickRefs = [0, 1, 2].map((i) => ({
    el: xAxisLayer ? xAxisLayer.querySelector(`[data-chart-xtick="${i}"]`) : null,
    lastX: null,
    lastText: null,
    lastVis: null,
  }));
  const seriesRefs = [];
  const lastState = {
    viewBox: null,
    crosshairY1: null,
    crosshairY2: null,
    crosshairX: null,
    crosshairVis: null,
    emptyVis: null,
    emptyX: null,
    emptyY: null,
    tipVis: null,
    tipTransform: null,
    tipText: null,
    tipW: null,
    ariaLabel: null,
    tsText: null,
  };

  const setAttrIfChanged = (el, attr, val, cacheObj, cacheKey) => {
    if (!el) return;
    if (cacheObj[cacheKey] === val) return;
    cacheObj[cacheKey] = val;
    el.setAttribute(attr, val);
  };
  const setTextIfChanged = (el, val, cacheObj, cacheKey) => {
    if (!el) return;
    if (cacheObj[cacheKey] === val) return;
    cacheObj[cacheKey] = val;
    el.textContent = val;
  };

  const ensureGradient = (idx, color) => {
    const gradId = gradientIdFor(chartId, idx);
    if (!defsLayer) return gradId;
    let grad = defsLayer.querySelector(`[data-chart-grad="${idx}"]`);
    if (!grad) {
      grad = makeSVGEl('linearGradient', { id: gradId, 'data-chart-grad': idx, x1: '0', y1: '0', x2: '0', y2: '1' });
      grad.appendChild(makeSVGEl('stop', { offset: '0%', 'stop-color': color, 'stop-opacity': '0.22' }));
      grad.appendChild(makeSVGEl('stop', { offset: '100%', 'stop-color': color, 'stop-opacity': '0.01' }));
      defsLayer.appendChild(grad);
    } else {
      grad.querySelectorAll('stop').forEach((st) => st.setAttribute('stop-color', color));
    }
    return grad.getAttribute('id') || gradId;
  };

  const ensureSeriesNodes = () => {
    if (!seriesLayer) return;
    for (let idx = 0; idx < series.length; idx++) {
      const s = series[idx];
      const color = s.color || `var(--chart-${(idx % 4) + 1})`;
      const gradId = ensureGradient(idx, color);
      let ref = seriesRefs[idx];
      if (!ref) {
        let g = seriesLayer.querySelector(`[data-chart-series="${idx}"]`);
        let areaEl = null;
        let lineEl = null;
        let baseEl = null;
        let liveEl = null;
        if (!g) {
          g = makeSVGEl('g', { 'data-chart-series': idx });
          areaEl = makeSVGEl('path', { 'data-chart-area': idx, fill: `url(#${gradId})` });
          lineEl = makeSVGEl('path', { 'data-chart-line': idx, fill: 'none', stroke: color, 'stroke-width': '1.75', 'stroke-linejoin': 'round', 'stroke-linecap': 'round' });
          baseEl = makeSVGEl('line', { class: 'chart-baseline', 'data-chart-baseline': idx, x1: 0, y1: 0, x2: 0, y2: 0, stroke: color, 'stroke-opacity': '0.45', 'stroke-width': '1.25', 'stroke-dasharray': '4 4', visibility: 'hidden' });
          liveEl = makeSVGEl('circle', { 'data-chart-live': idx, cx: 0, cy: 0, r: 2.8, fill: color, stroke: 'var(--surface)', 'stroke-width': '1.4' });
          g.appendChild(areaEl);
          g.appendChild(lineEl);
          g.appendChild(baseEl);
          g.appendChild(liveEl);
          seriesLayer.appendChild(g);
        } else {
          areaEl = g.querySelector(`[data-chart-area="${idx}"]`);
          lineEl = g.querySelector(`[data-chart-line="${idx}"]`);
          baseEl = g.querySelector(`[data-chart-baseline="${idx}"]`);
          liveEl = g.querySelector(`[data-chart-live="${idx}"]`);
        }
        let dotEl = svg.querySelector(`[data-chart-dot="${idx}"]`);
        if (!dotEl) {
          dotEl = makeSVGEl('circle', {
            'data-chart-dot': idx,
            cx: 0,
            cy: 0,
            r: 3.4,
            fill: color,
            stroke: 'var(--surface)',
            'stroke-width': '1.5',
            visibility: 'hidden',
          });
          if (tipGroup) svg.insertBefore(dotEl, tipGroup);
          else svg.appendChild(dotEl);
        }
        let legendEl = readoutEl ? readoutEl.querySelector(`[data-chart-legend="${idx}"]`) : null;
        let valEl = readoutEl ? readoutEl.querySelector(`[data-chart-val="${idx}"]`) : null;
        if (readoutEl && !valEl) {
          legendEl = document.createElement('span');
          legendEl.className = 'chart-legend-item';
          legendEl.dataset.chartLegend = String(idx);
          const cls = swatchClassFor(s, idx);
          legendEl.innerHTML = `<span class="chart-swatch${cls}"></span><span>${esc(s.label || '')}</span><strong data-chart-val="${idx}"></strong>`;
          if (tsEl) readoutEl.insertBefore(legendEl, tsEl);
          else readoutEl.appendChild(legendEl);
          valEl = legendEl.querySelector(`[data-chart-val="${idx}"]`);
        }
        ref = {
          g, areaEl, lineEl, baseEl, liveEl, dotEl, legendEl, valEl,
          color: null,
          areaVis: null,
          lineVis: null,
          baseVis: null,
          liveVis: null,
          liveR: null,
          dotVis: null,
          valText: null,
        };
        seriesRefs[idx] = ref;
      }
      if (ref.color !== color) {
        ref.color = color;
        ensureGradient(idx, color);
        if (ref.areaEl) ref.areaEl.setAttribute('fill', `url(#${gradId})`);
        if (ref.lineEl) ref.lineEl.setAttribute('stroke', color);
        if (ref.baseEl) ref.baseEl.setAttribute('stroke', color);
        if (ref.liveEl) ref.liveEl.setAttribute('fill', color);
        if (ref.dotEl) ref.dotEl.setAttribute('fill', color);
      }
    }
    while (seriesRefs.length > series.length) {
      const removed = seriesRefs.pop();
      removed?.g?.remove?.();
      removed?.dotEl?.remove?.();
      removed?.legendEl?.remove?.();
    }
  };

  const paintGeometry = () => {
    const viewBox = `0 0 ${width} ${height}`;
    setAttrIfChanged(svg, 'viewBox', viewBox, lastState, 'viewBox');
    setAttrIfChanged(crosshair, 'y1', String(padTop), lastState, 'crosshairY1');
    setAttrIfChanged(crosshair, 'y2', String(height - padBottom), lastState, 'crosshairY2');

    domain = scaleDomain(series, { min: config.min ?? 0, max: config.max ?? null });
    padLeft = computePadLeft(domain, formatValue, Boolean(config.compact));
    maxLen = series.reduce((acc, s) => Math.max(acc, (s.values || []).length), 0);

    if (gridLayer) {
      const x2Str = String(width - padRight);
      const x1Str = String(padLeft);
      const axisXStr = String(padLeft - 8);
      for (let gIdx = 0; gIdx < gridRefs.length; gIdx++) {
        const gr = gridRefs[gIdx];
        const y = +(padTop + gr.f * (height - padTop - padBottom)).toFixed(1);
        const yStr = String(y);
        if (gr.line && (gr.lastX1 !== x1Str || gr.lastX2 !== x2Str)) {
          gr.line.setAttribute('x1', x1Str);
          gr.line.setAttribute('x2', x2Str);
          gr.lastX1 = x1Str;
          gr.lastX2 = x2Str;
        }
        if (gr.line && gr.lastY !== yStr) {
          gr.line.setAttribute('y1', yStr);
          gr.line.setAttribute('y2', yStr);
        }
        if (gr.txt) {
          if (gr.lastY !== yStr || gr.lastX1 !== x1Str) {
            gr.txt.setAttribute('x', axisXStr);
            gr.txt.setAttribute('y', String(y + 3.5));
          }
          const tickVal = domain.max - gr.f * (domain.max - domain.min);
          setTextIfChanged(gr.txt, formatValue(tickVal), gr, 'lastText');
        }
        gr.lastY = yStr;
      }
    }

    if (xAxisLayer) {
      const hasTicks = timestamps.length >= 2;
      const tickStrings = hasTicks
        ? [
            shortAxisTs(timestamps[0]),
            shortAxisTs(timestamps[Math.floor((timestamps.length - 1) / 2)]),
            shortAxisTs(timestamps[timestamps.length - 1]),
          ]
        : ['', '', ''];
      const xs = [
        String(padLeft),
        String(+(padLeft + (width - padLeft - padRight) / 2).toFixed(1)),
        String(width - padRight),
      ];
      const vis = hasTicks ? 'visible' : 'hidden';
      for (let i = 0; i < xTickRefs.length; i++) {
        const tr = xTickRefs[i];
        if (!tr.el) continue;
        setAttrIfChanged(tr.el, 'x', xs[i], tr, 'lastX');
        setAttrIfChanged(tr.el, 'visibility', vis, tr, 'lastVis');
        setTextIfChanged(tr.el, tickStrings[i], tr, 'lastText');
      }
    }

    if (emptyTextEl) {
      const cx = String(+(padLeft + (width - padLeft - padRight) / 2).toFixed(1));
      const cy = String(+(padTop + (height - padTop - padBottom) / 2 + 3.5).toFixed(1));
      setAttrIfChanged(emptyTextEl, 'x', cx, lastState, 'emptyX');
      setAttrIfChanged(emptyTextEl, 'y', cy, lastState, 'emptyY');
      setAttrIfChanged(emptyTextEl, 'visibility', maxLen === 0 ? 'visible' : 'hidden', lastState, 'emptyVis');
    }

    ensureSeriesNodes();
    builtSeries = series.map((s) =>
      buildSeriesPath(s.values || [], { width, height, padTop, padBottom, padLeft, padRight, min: domain.min, max: domain.max })
    );

    for (let idx = 0; idx < series.length; idx++) {
      const built = builtSeries[idx];
      const ref = seriesRefs[idx];
      const hasMulti = built.coords.length >= 2;
      const isSingle = built.coords.length === 1;
      const last = built.coords.length > 0 ? built.coords[built.coords.length - 1] : null;
      const vis = hasMulti ? 'visible' : 'hidden';
      if (ref.areaEl) {
        ref.areaEl.setAttribute('d', hasMulti ? built.areaPath : '');
        setAttrIfChanged(ref.areaEl, 'visibility', vis, ref, 'areaVis');
      }
      if (ref.lineEl) {
        ref.lineEl.setAttribute('d', hasMulti ? built.linePath : '');
        setAttrIfChanged(ref.lineEl, 'visibility', vis, ref, 'lineVis');
      }
      if (ref.baseEl) {
        if (isSingle && last) {
          ref.baseEl.setAttribute('x1', String(padLeft));
          ref.baseEl.setAttribute('x2', String(width - padRight));
          ref.baseEl.setAttribute('y1', String(last.y));
          ref.baseEl.setAttribute('y2', String(last.y));
          setAttrIfChanged(ref.baseEl, 'visibility', 'visible', ref, 'baseVis');
        } else {
          setAttrIfChanged(ref.baseEl, 'visibility', 'hidden', ref, 'baseVis');
        }
      }
      if (ref.liveEl) {
        if (last) {
          ref.liveEl.setAttribute('cx', String(last.x));
          ref.liveEl.setAttribute('cy', String(last.y));
          setAttrIfChanged(ref.liveEl, 'r', isSingle ? '3.5' : '2.8', ref, 'liveR');
          setAttrIfChanged(ref.liveEl, 'visibility', 'visible', ref, 'liveVis');
        } else {
          setAttrIfChanged(ref.liveEl, 'visibility', 'hidden', ref, 'liveVis');
        }
      }
    }

    const summary = (
      config.ariaLabel ||
      translateChart('chartSamples', `${config.title || ''} chart (${maxLen} samples)`, { title: config.title || '', n: maxLen })
    ).trim();
    setAttrIfChanged(svg, 'aria-label', summary, lastState, 'ariaLabel');
  };

  const paintIndex = (idx, { announce = false } = {}) => {
    activeIdx = idx;
    if (idx === null || maxLen === 0) {
      setAttrIfChanged(crosshair, 'visibility', 'hidden', lastState, 'crosshairVis');
      if (tipGroup) setAttrIfChanged(tipGroup, 'visibility', 'hidden', lastState, 'tipVis');
      for (let sIdx = 0; sIdx < series.length; sIdx++) {
        const ref = seriesRefs[sIdx];
        const vals = series[sIdx].values || [];
        setTextIfChanged(ref?.valEl, formatValue(vals.length ? vals[vals.length - 1] : 0), ref, 'valText');
        setAttrIfChanged(ref?.dotEl, 'visibility', 'hidden', ref, 'dotVis');
      }
      setTextIfChanged(tsEl, nowLabel || (timestamps.length ? shortTsLabel(timestamps[timestamps.length - 1]) : ''), lastState, 'tsText');
      if (announce && liveAnnounceEl) liveAnnounceEl.textContent = '';
      return;
    }

    const clamped = Math.max(0, Math.min(maxLen - 1, idx));
    let refCoord = null;
    for (let sIdx = 0; sIdx < builtSeries.length; sIdx++) {
      const c = builtSeries[sIdx]?.coords?.[clamped];
      if (c) {
        refCoord = c;
        break;
      }
    }
    if (refCoord) {
      const cxStr = String(refCoord.x);
      if (lastState.crosshairX !== cxStr) {
        lastState.crosshairX = cxStr;
        crosshair.setAttribute('x1', cxStr);
        crosshair.setAttribute('x2', cxStr);
      }
      setAttrIfChanged(crosshair, 'visibility', 'visible', lastState, 'crosshairVis');
    }
    const tipParts = [];
    let minDotY = Infinity;
    for (let sIdx = 0; sIdx < series.length; sIdx++) {
      const s = series[sIdx];
      const ref = seriesRefs[sIdx];
      const coord = builtSeries[sIdx]?.coords?.[clamped];
      const v = (s.values || [])[clamped];
      const formatted = formatValue(v !== undefined ? v : 0);
      if (coord && ref?.dotEl) {
        ref.dotEl.setAttribute('cx', String(coord.x));
        ref.dotEl.setAttribute('cy', String(coord.y));
        setAttrIfChanged(ref.dotEl, 'visibility', 'visible', ref, 'dotVis');
        if (coord.y < minDotY) minDotY = coord.y;
      } else if (ref?.dotEl) {
        setAttrIfChanged(ref.dotEl, 'visibility', 'hidden', ref, 'dotVis');
      }
      setTextIfChanged(ref?.valEl, formatted, ref, 'valText');
      tipParts.push(s.label ? `${s.label} ${formatted}` : formatted);
    }
    const tsText = timestamps[clamped] ? shortTsLabel(timestamps[clamped]) : '';
    if (tsText) setTextIfChanged(tsEl, tsText, lastState, 'tsText');

    const fullTip = tsText ? `${tsText}  ${tipParts.join(' | ')}` : tipParts.join(' | ');
    if (announce && liveAnnounceEl) {
      liveAnnounceEl.textContent = config.title ? `${config.title}: ${fullTip}` : fullTip;
    }

    if (tipGroup && tipBg && tipText && refCoord) {
      setTextIfChanged(tipText, fullTip, lastState, 'tipText');
      const maxTipW = Math.max(88, width - padRight - 4);
      const boxW = Math.max(88, Math.min(maxTipW, measureTooltipWidth(fullTip, tipText)));
      setAttrIfChanged(tipBg, 'width', String(boxW), lastState, 'tipW');
      const preferRight = refCoord.x + 10 + boxW <= width - padRight;
      const rawTx = preferRight ? refCoord.x + 10 : refCoord.x - boxW - 10;
      const minTx = Math.min(padLeft + 2, Math.max(2, width - padRight - boxW));
      const tx = Math.max(minTx, Math.min(width - padRight - boxW, rawTx));
      // Flip tooltip below curve when peak point sits near top edge so curve stays unobscured.
      let ty = Math.max(2, padTop);
      if (Number.isFinite(minDotY) && minDotY < padTop + 28) {
        ty = Math.min(Math.max(padTop + 2, height - padBottom - 24), Math.max(padTop + 26, minDotY + 12));
      }
      setAttrIfChanged(tipGroup, 'transform', `translate(${Math.round(tx)},${Math.round(ty)})`, lastState, 'tipTransform');
      setAttrIfChanged(tipGroup, 'visibility', 'visible', lastState, 'tipVis');
    }
  };

  paintGeometry();
  paintIndex(activeIdx);

  const onPointerMove = (e) => {
    const rect = svg.getBoundingClientRect();
    if (!rect.width || maxLen === 0) return;
    const svgX = ((e.clientX - rect.left) / rect.width) * width;
    const usableW = Math.max(1, width - padLeft - padRight);
    const ratio = (svgX - padLeft) / usableW;
    const idx = findNearestIndex(ratio, maxLen);
    localIdx = idx;
    if (syncGroup) syncGroup.setIndex(idx);
    else paintIndex(idx);
  };
  const onLeave = () => {
    localIdx = null;
    if (syncGroup) syncGroup.clear();
    else paintIndex(null);
  };
  const onKeyDown = (e) => {
    if (maxLen === 0) return;
    if (e.key === 'ArrowLeft') {
      e.preventDefault();
      localIdx = Math.max(0, (localIdx ?? activeIdx ?? maxLen - 1) - 1);
      if (syncGroup) syncGroup.setIndex(localIdx);
      paintIndex(localIdx, { announce: true });
    } else if (e.key === 'ArrowRight') {
      e.preventDefault();
      localIdx = Math.min(maxLen - 1, (localIdx ?? activeIdx ?? 0) + 1);
      if (syncGroup) syncGroup.setIndex(localIdx);
      paintIndex(localIdx, { announce: true });
    } else if (e.key === 'Escape') {
      onLeave();
    }
  };

  let resizeObserver = null;
  if (frame && typeof ResizeObserver !== 'undefined') {
    resizeObserver = new ResizeObserver((entries) => {
      const nextW = Math.round(entries?.[0]?.contentRect?.width || measureFrameWidth(frame, svg, width));
      if (nextW >= 120 && Math.abs(nextW - width) >= 2) {
        width = nextW;
        paintGeometry();
        paintIndex(activeIdx);
      }
    });
    resizeObserver.observe(frame);
  }

  svg.addEventListener('pointermove', onPointerMove);
  svg.addEventListener('pointerleave', onLeave);
  svg.addEventListener('mouseleave', onLeave);
  svg.addEventListener('blur', onLeave);
  svg.addEventListener('keydown', onKeyDown);
  const unsub = syncGroup ? syncGroup.subscribe((i) => paintIndex(i)) : () => {};

  const measure = () => (resizeObserver ? width : measureFrameWidth(frame, svg, width));

  const update = (nextSeries, nextTimestamps, nextNowLabel = '', measuredWidth = null) => {
    if (Array.isArray(nextSeries)) series = nextSeries;
    if (Array.isArray(nextTimestamps)) timestamps = nextTimestamps;
    nowLabel = nextNowLabel ? String(nextNowLabel) : '';
    const nextW = Number.isFinite(measuredWidth) ? measuredWidth : measure();
    if (nextW >= 120 && Math.abs(nextW - width) >= 2) width = nextW;
    paintGeometry();
    paintIndex(syncGroup ? syncGroup.activeIndex : localIdx);
  };

  const cleanup = () => {
    if (resizeObserver) {
      resizeObserver.disconnect();
      resizeObserver = null;
    }
    svg.removeEventListener('pointermove', onPointerMove);
    svg.removeEventListener('pointerleave', onLeave);
    svg.removeEventListener('mouseleave', onLeave);
    svg.removeEventListener('blur', onLeave);
    svg.removeEventListener('keydown', onKeyDown);
    unsub();
  };
  cleanup.measure = measure;
  cleanup.update = update;
  cleanup.destroy = cleanup;
  return cleanup;
}

export function createAreaChart(container, config, syncGroup = null) {
  const wrap = document.createElement('div');
  wrap.innerHTML = renderAreaChart(config);
  const cardEl = wrap.firstElementChild;
  if (container && cardEl) container.appendChild(cardEl);
  const handle = mountAreaChart(cardEl, config, syncGroup);
  return {
    el: cardEl,
    update: handle.update,
    destroy: () => {
      handle();
      cardEl?.remove();
    },
  };
}
