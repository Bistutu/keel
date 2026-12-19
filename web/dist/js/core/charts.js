// Zero-dependency interactive SVG area/line charts with synchronized cursor groups.
// Strict CSP: presentation attributes only, ZERO inline CSS attributes.

import { esc, nextID } from './dom.js';

export const TIME_RANGES = ['1m', '10m', '1h', '6h', '24h'];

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
  let lo = Number.isFinite(min) ? min : 0;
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
      hi = hi + (hi - lo) * padRatio;
    }
  }
  if (hi <= lo) hi = lo + 1;
  return { min: lo, max: hi };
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

  const linePath = coords.map((p, i) => `${i === 0 ? 'M' : 'L'}${p.x},${p.y}`).join(' ');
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

export function renderTimeRangeSelector(activeRange = '1h', { groupAttr = 'data-chart-range' } = {}) {
  const current = TIME_RANGES.includes(activeRange) ? activeRange : '1h';
  return `<div class="chart-range-group" role="group" aria-label="Time range">${TIME_RANGES.map(
    (r) => `<button type="button" class="chart-range-btn${r === current ? ' active' : ''}" ${groupAttr}="${r}" aria-pressed="${r === current ? 'true' : 'false'}">${r}</button>`
  ).join('')}</div>`;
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
  height = 120,
  width = 360,
  compact = false,
  formatValue = (v) => `${Number(v || 0).toFixed(1)}%`,
  ariaLabel = '',
} = {}) {
  const padTop = 10;
  const padBottom = compact ? 6 : 16;
  const padLeft = compact ? 0 : 60;
  const padRight = 6;
  const domain = scaleDomain(series, { min, max });
  const maxLen = series.reduce((acc, s) => Math.max(acc, (s.values || []).length), 0);

  const gridLines = [0, 0.5, 1]
    .map((f) => {
      const y = +(padTop + f * (height - padTop - padBottom)).toFixed(1);
      const tickVal = domain.max - f * (domain.max - domain.min);
      const tickLabel = compact ? '' : `<text class="chart-axis-text" x="${padLeft - 6}" y="${y + 3}" text-anchor="end">${esc(formatValue(tickVal))}</text>`;
      return `<line class="chart-grid-line" x1="${padLeft}" y1="${y}" x2="${width - padRight}" y2="${y}" />${tickLabel}`;
    })
    .join('');

  const pathsHTML = series
    .map((s, idx) => {
      const color = s.color || `var(--chart-${(idx % 4) + 1})`;
      const built = buildSeriesPath(s.values || [], { width, height, padTop, padBottom, padLeft, padRight, min: domain.min, max: domain.max });
      if (built.coords.length === 0) return '';
      const last = built.coords[built.coords.length - 1];
      if (built.coords.length === 1) {
        return `<circle cx="${last.x}" cy="${last.y}" r="3.2" fill="${esc(color)}" />`;
      }
      return `<path d="${built.areaPath}" fill="${esc(color)}" fill-opacity="0.14" /><path d="${built.linePath}" fill="none" stroke="${esc(color)}" stroke-width="1.7" stroke-linejoin="round" stroke-linecap="round" /><circle data-chart-live="${idx}" cx="${last.x}" cy="${last.y}" r="2.8" fill="${esc(color)}" stroke="var(--surface)" stroke-width="1.2" />`;
    })
    .join('');

  const readoutHTML = series
    .map((s, idx) => {
      const vals = s.values || [];
      const latest = vals.length > 0 ? vals[vals.length - 1] : 0;
      const cls = idx === 1 ? ' s2' : idx === 2 ? ' s3' : '';
      return `<span class="chart-legend-item"><span class="chart-swatch${cls}"></span><span>${esc(s.label || '')}</span><strong data-chart-val="${idx}">${esc(formatValue(latest))}</strong></span>`;
    })
    .join('');

  const lastTs = timestamps.length > 0 ? String(timestamps[timestamps.length - 1]).slice(11, 19) : '';
  const summary = ariaLabel || `${title} chart (${maxLen} samples)`;

  return `<div class="chart-card" data-chart-id="${esc(id)}">
    <div class="chart-head">
      <span class="chart-title">${esc(title)}</span>
      <div class="chart-readout">
        ${readoutHTML}
        <span data-chart-ts>${esc(lastTs)}</span>
      </div>
    </div>
    <div class="chart-frame${compact ? ' compact' : ''}">
      <svg class="chart-svg" viewBox="0 0 ${width} ${height}" preserveAspectRatio="none" role="img" tabindex="0" aria-label="${esc(summary)}">
        ${gridLines}
        ${pathsHTML}
        <line class="chart-crosshair" x1="0" y1="${padTop}" x2="0" y2="${height - padBottom}" visibility="hidden" />
        ${series.map((_, idx) => `<circle data-chart-dot="${idx}" cx="0" cy="0" r="3" fill="var(--chart-${(idx % 4) + 1})" stroke="var(--surface)" stroke-width="1.5" visibility="hidden" />`).join('')}
      </svg>
    </div>
  </div>`;
}

/**
 * Mounts interactive hover/touch/keyboard crosshair onto a rendered chart card
 * and attaches it to an optional ChartSyncGroup. Returns a cleanup function.
 */
export function mountAreaChart(container, config, syncGroup = null) {
  const card = container.querySelector(`[data-chart-id="${config.id}"]`) || container.firstElementChild;
  if (!card) return () => {};
  const svg = card.querySelector('.chart-svg');
  const crosshair = card.querySelector('.chart-crosshair');
  if (!svg || !crosshair) return () => {};

  const width = config.width || 360;
  const height = config.height || 120;
  const padTop = 10;
  const padBottom = config.compact ? 6 : 16;
  const padLeft = config.compact ? 0 : 60;
  const padRight = 6;
  const series = config.series || [];
  const timestamps = config.timestamps || [];
  const formatValue = config.formatValue || ((v) => `${Number(v || 0).toFixed(1)}%`);
  const domain = scaleDomain(series, { min: config.min ?? 0, max: config.max ?? null });
  const maxLen = series.reduce((acc, s) => Math.max(acc, (s.values || []).length), 0);

  const builtSeries = series.map((s) =>
    buildSeriesPath(s.values || [], { width, height, padTop, padBottom, padLeft, padRight, min: domain.min, max: domain.max })
  );

  const paintIndex = (idx) => {
    const tsEl = card.querySelector('[data-chart-ts]');
    if (idx === null || maxLen === 0) {
      crosshair.setAttribute('visibility', 'hidden');
      series.forEach((s, sIdx) => {
        const vals = s.values || [];
        const valEl = card.querySelector(`[data-chart-val="${sIdx}"]`);
        if (valEl) valEl.textContent = formatValue(vals.length ? vals[vals.length - 1] : 0);
        const dot = card.querySelector(`[data-chart-dot="${sIdx}"]`);
        if (dot) dot.setAttribute('visibility', 'hidden');
      });
      if (tsEl) tsEl.textContent = timestamps.length ? String(timestamps[timestamps.length - 1]).slice(11, 19) : '';
      return;
    }

    const clamped = Math.max(0, Math.min(maxLen - 1, idx));
    const refCoord = builtSeries[0]?.coords[clamped];
    if (refCoord) {
      crosshair.setAttribute('x1', String(refCoord.x));
      crosshair.setAttribute('x2', String(refCoord.x));
      crosshair.setAttribute('visibility', 'visible');
    }
    series.forEach((s, sIdx) => {
      const coord = builtSeries[sIdx]?.coords[clamped];
      const dot = card.querySelector(`[data-chart-dot="${sIdx}"]`);
      const valEl = card.querySelector(`[data-chart-val="${sIdx}"]`);
      if (coord && dot) {
        dot.setAttribute('cx', String(coord.x));
        dot.setAttribute('cy', String(coord.y));
        dot.setAttribute('visibility', 'visible');
      }
      if (valEl) {
        const v = (s.values || [])[clamped];
        valEl.textContent = formatValue(v !== undefined ? v : 0);
      }
    });
    if (tsEl && timestamps[clamped]) {
      tsEl.textContent = String(timestamps[clamped]).slice(11, 19);
    }
  };

  let localIdx = null;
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
      localIdx = Math.max(0, (localIdx ?? maxLen - 1) - 1);
      if (syncGroup) syncGroup.setIndex(localIdx);
      else paintIndex(localIdx);
    } else if (e.key === 'ArrowRight') {
      e.preventDefault();
      localIdx = Math.min(maxLen - 1, (localIdx ?? 0) + 1);
      if (syncGroup) syncGroup.setIndex(localIdx);
      else paintIndex(localIdx);
    } else if (e.key === 'Escape') {
      onLeave();
    }
  };

  svg.addEventListener('pointermove', onPointerMove);
  svg.addEventListener('pointerleave', onLeave);
  svg.addEventListener('mouseleave', onLeave);
  svg.addEventListener('blur', onLeave);
  svg.addEventListener('keydown', onKeyDown);
  const unsub = syncGroup ? syncGroup.subscribe(paintIndex) : () => {};

  return () => {
    svg.removeEventListener('pointermove', onPointerMove);
    svg.removeEventListener('pointerleave', onLeave);
    svg.removeEventListener('mouseleave', onLeave);
    svg.removeEventListener('blur', onLeave);
    svg.removeEventListener('keydown', onKeyDown);
    unsub();
  };
}
