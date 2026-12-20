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
  height = 128,
  width = 600,
  compact = false,
  formatValue = (v) => `${Number(v || 0).toFixed(1)}%`,
  ariaLabel = '',
} = {}) {
  const safeW = Math.max(180, Math.round(Number(width) || 600));
  const safeH = Math.max(60, Math.round(Number(height) || 128));
  const padTop = 12;
  const padBottom = compact ? 6 : 16;
  const padLeft = compact ? 0 : 72;
  const padRight = 10;
  const domain = scaleDomain(series, { min, max });
  const maxLen = series.reduce((acc, s) => Math.max(acc, (s.values || []).length), 0);

  const gridLines = [0, 0.5, 1]
    .map((f, gIdx) => {
      const y = +(padTop + f * (safeH - padTop - padBottom)).toFixed(1);
      const tickVal = domain.max - f * (domain.max - domain.min);
      const tickLabel = compact ? '' : `<text class="chart-axis-text" data-chart-axis="${gIdx}" x="${padLeft - 8}" y="${y + 3.5}" text-anchor="end">${esc(formatValue(tickVal))}</text>`;
      return `<line class="chart-grid-line" data-chart-grid="${gIdx}" x1="${padLeft}" y1="${y}" x2="${safeW - padRight}" y2="${y}" />${tickLabel}`;
    })
    .join('');

  const pathsHTML = series
    .map((s, idx) => {
      const color = s.color || `var(--chart-${(idx % 4) + 1})`;
      const built = buildSeriesPath(s.values || [], { width: safeW, height: safeH, padTop, padBottom, padLeft, padRight, min: domain.min, max: domain.max });
      const hasMulti = built.coords.length >= 2;
      const last = built.coords.length > 0 ? built.coords[built.coords.length - 1] : null;
      return `<g data-chart-series="${idx}">
        <path d="${hasMulti ? built.areaPath : ''}" data-chart-area="${idx}" fill="${esc(color)}" fill-opacity="0.14"${hasMulti ? '' : ' visibility="hidden"'} />
        <path d="${hasMulti ? built.linePath : ''}" data-chart-line="${idx}" fill="none" stroke="${esc(color)}" stroke-width="1.75" stroke-linejoin="round" stroke-linecap="round"${hasMulti ? '' : ' visibility="hidden"'} />
        <circle data-chart-live="${idx}" cx="${last ? last.x : 0}" cy="${last ? last.y : 0}" r="${built.coords.length === 1 ? '3.2' : '2.8'}" fill="${esc(color)}" stroke="var(--surface)" stroke-width="1.2"${last ? '' : ' visibility="hidden"'} />
      </g>`;
    })
    .join('');

  const readoutHTML = series
    .map((s, idx) => {
      const vals = s.values || [];
      const latest = vals.length > 0 ? vals[vals.length - 1] : 0;
      const cls = idx === 1 ? ' s2' : idx === 2 ? ' s3' : '';
      return `<span class="chart-legend-item" data-chart-legend="${idx}"><span class="chart-swatch${cls}"></span><span>${esc(s.label || '')}</span><strong data-chart-val="${idx}">${esc(formatValue(latest))}</strong></span>`;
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
      <svg class="chart-svg" viewBox="0 0 ${safeW} ${safeH}" role="img" tabindex="0" aria-label="${esc(summary)}">
        <g data-chart-grid-layer>${gridLines}</g>
        <g data-chart-series-layer>${pathsHTML}</g>
        <line class="chart-crosshair" x1="0" y1="${padTop}" x2="0" y2="${safeH - padBottom}" visibility="hidden" />
        ${series.map((s, idx) => `<circle data-chart-dot="${idx}" cx="0" cy="0" r="3.2" fill="${esc(s.color || `var(--chart-${(idx % 4) + 1})`)}" stroke="var(--surface)" stroke-width="1.5" visibility="hidden" />`).join('')}
        <g class="chart-tip" data-chart-tip visibility="hidden" transform="translate(0,0)">
          <rect data-chart-tip-bg x="0" y="0" width="96" height="20" rx="4" fill="var(--surface-elevated)" stroke="var(--border-strong)" stroke-width="1" />
          <text data-chart-tip-text x="8" y="13.5" fill="var(--text)" font-size="10.5"></text>
        </g>
      </svg>
    </div>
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

function shortTsLabel(raw) {
  if (!raw) return '';
  const s = String(raw);
  if (s.length >= 19 && (s[10] === 'T' || s[10] === ' ')) return s.slice(11, 19);
  return s;
}

/**
 * Mounts interactive hover/touch/keyboard crosshair & synced tooltip onto a rendered chart card.
 * Preserves SVG DOM, hover cursor, and keyboard focus across chart.update(series, labels, nowLabel) calls.
 * Returns a cleanup function with .update() and .destroy() methods attached for backwards compatibility.
 */
export function mountAreaChart(container, config, syncGroup = null) {
  const card =
    (container?.matches?.(`[data-chart-id="${config.id}"]`) || container?.classList?.contains?.('chart-card') ? container : null) ||
    container?.querySelector?.(`[data-chart-id="${config.id}"]`) ||
    container?.firstElementChild;
  if (!card) {
    const noop = () => {};
    noop.update = () => {};
    noop.destroy = noop;
    return noop;
  }
  const frame = card.querySelector('.chart-frame');
  const svg = card.querySelector('.chart-svg');
  const crosshair = card.querySelector('.chart-crosshair');
  const seriesLayer = card.querySelector('[data-chart-series-layer]');
  const gridLayer = card.querySelector('[data-chart-grid-layer]');
  const tipGroup = card.querySelector('[data-chart-tip]');
  const tipBg = card.querySelector('[data-chart-tip-bg]');
  const tipText = card.querySelector('[data-chart-tip-text]');
  const readoutEl = card.querySelector('.chart-readout');
  if (!svg || !crosshair) {
    const noop = () => {};
    noop.update = () => {};
    noop.destroy = noop;
    return noop;
  }

  const height = Math.max(60, Math.round(Number(config.height) || 128));
  const padTop = 12;
  const padBottom = config.compact ? 6 : 16;
  const padLeft = config.compact ? 0 : 72;
  const padRight = 10;
  const formatValue = config.formatValue || ((v) => `${Number(v || 0).toFixed(1)}%`);

  let width = measureFrameWidth(frame, svg, config.width || 600);
  let series = Array.isArray(config.series) ? config.series : [];
  let timestamps = Array.isArray(config.timestamps) ? config.timestamps : [];
  let nowLabel = '';
  let domain = scaleDomain(series, { min: config.min ?? 0, max: config.max ?? null });
  let maxLen = series.reduce((acc, s) => Math.max(acc, (s.values || []).length), 0);
  let builtSeries = [];
  let localIdx = null;
  let activeIdx = syncGroup ? syncGroup.activeIndex : null;

  const tsEl = card.querySelector('[data-chart-ts]');
  const gridRefs = [0, 0.5, 1].map((f, gIdx) => ({
    f,
    line: gridLayer ? gridLayer.querySelector(`[data-chart-grid="${gIdx}"]`) : null,
    txt: gridLayer ? gridLayer.querySelector(`[data-chart-axis="${gIdx}"]`) : null,
    lastX2: null,
    lastY: null,
    lastText: null,
  }));
  const seriesRefs = [];
  const lastState = {
    viewBox: null,
    crosshairY1: null,
    crosshairY2: null,
    crosshairX: null,
    crosshairVis: null,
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

  const ensureSeriesNodes = () => {
    if (!seriesLayer) return;
    // Grow or remove per-series SVG groups cleanly in place without replacing <svg>.
    for (let idx = 0; idx < series.length; idx++) {
      const s = series[idx];
      const color = s.color || `var(--chart-${(idx % 4) + 1})`;
      let ref = seriesRefs[idx];
      if (!ref) {
        let g = seriesLayer.querySelector(`[data-chart-series="${idx}"]`);
        let areaEl = null;
        let lineEl = null;
        let liveEl = null;
        if (!g) {
          g = makeSVGEl('g', { 'data-chart-series': idx });
          areaEl = makeSVGEl('path', { 'data-chart-area': idx, fill: color, 'fill-opacity': '0.14' });
          lineEl = makeSVGEl('path', { 'data-chart-line': idx, fill: 'none', stroke: color, 'stroke-width': '1.75', 'stroke-linejoin': 'round', 'stroke-linecap': 'round' });
          liveEl = makeSVGEl('circle', { 'data-chart-live': idx, cx: 0, cy: 0, r: 2.8, fill: color, stroke: 'var(--surface)', 'stroke-width': '1.2' });
          g.appendChild(areaEl);
          g.appendChild(lineEl);
          g.appendChild(liveEl);
          seriesLayer.appendChild(g);
        } else {
          areaEl = g.querySelector(`[data-chart-area="${idx}"]`);
          lineEl = g.querySelector(`[data-chart-line="${idx}"]`);
          liveEl = g.querySelector(`[data-chart-live="${idx}"]`);
        }
        let dotEl = svg.querySelector(`[data-chart-dot="${idx}"]`);
        if (!dotEl) {
          dotEl = makeSVGEl('circle', {
            'data-chart-dot': idx,
            cx: 0,
            cy: 0,
            r: 3.2,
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
          const cls = idx === 1 ? ' s2' : idx === 2 ? ' s3' : '';
          legendEl.innerHTML = `<span class="chart-swatch${cls}"></span><span>${esc(s.label || '')}</span><strong data-chart-val="${idx}"></strong>`;
          if (tsEl) readoutEl.insertBefore(legendEl, tsEl);
          else readoutEl.appendChild(legendEl);
          valEl = legendEl.querySelector(`[data-chart-val="${idx}"]`);
        }
        ref = {
          g, areaEl, lineEl, liveEl, dotEl, legendEl, valEl,
          color: null,
          areaVis: null,
          lineVis: null,
          liveVis: null,
          liveR: null,
          dotVis: null,
          valText: null,
        };
        seriesRefs[idx] = ref;
      }
      if (ref.color !== color) {
        ref.color = color;
        if (ref.areaEl) ref.areaEl.setAttribute('fill', color);
        if (ref.lineEl) ref.lineEl.setAttribute('stroke', color);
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
    maxLen = series.reduce((acc, s) => Math.max(acc, (s.values || []).length), 0);

    if (gridLayer) {
      const x2Str = String(width - padRight);
      const x1Str = String(padLeft);
      const axisXStr = String(padLeft - 8);
      for (let gIdx = 0; gIdx < gridRefs.length; gIdx++) {
        const gr = gridRefs[gIdx];
        const y = +(padTop + gr.f * (height - padTop - padBottom)).toFixed(1);
        const yStr = String(y);
        if (gr.line && gr.lastX2 !== x2Str) {
          gr.line.setAttribute('x1', x1Str);
          gr.line.setAttribute('x2', x2Str);
          gr.lastX2 = x2Str;
        }
        if (gr.line && gr.lastY !== yStr) {
          gr.line.setAttribute('y1', yStr);
          gr.line.setAttribute('y2', yStr);
        }
        if (gr.txt) {
          if (gr.lastY !== yStr) {
            gr.txt.setAttribute('x', axisXStr);
            gr.txt.setAttribute('y', String(y + 3.5));
          }
          const tickVal = domain.max - gr.f * (domain.max - domain.min);
          setTextIfChanged(gr.txt, formatValue(tickVal), gr, 'lastText');
        }
        gr.lastY = yStr;
      }
    }

    ensureSeriesNodes();
    builtSeries = series.map((s) =>
      buildSeriesPath(s.values || [], { width, height, padTop, padBottom, padLeft, padRight, min: domain.min, max: domain.max })
    );

    for (let idx = 0; idx < series.length; idx++) {
      const built = builtSeries[idx];
      const ref = seriesRefs[idx];
      const hasMulti = built.coords.length >= 2;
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
      if (ref.liveEl) {
        if (last) {
          ref.liveEl.setAttribute('cx', String(last.x));
          ref.liveEl.setAttribute('cy', String(last.y));
          setAttrIfChanged(ref.liveEl, 'r', built.coords.length === 1 ? '3.2' : '2.8', ref, 'liveR');
          setAttrIfChanged(ref.liveEl, 'visibility', 'visible', ref, 'liveVis');
        } else {
          setAttrIfChanged(ref.liveEl, 'visibility', 'hidden', ref, 'liveVis');
        }
      }
    }

    const summary = (config.ariaLabel || `${config.title || ''} chart (${maxLen} samples)`).trim();
    setAttrIfChanged(svg, 'aria-label', summary, lastState, 'ariaLabel');
  };

  const paintIndex = (idx) => {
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
      return;
    }

    const clamped = Math.max(0, Math.min(maxLen - 1, idx));
    const refCoord = builtSeries[0]?.coords[clamped];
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
    for (let sIdx = 0; sIdx < series.length; sIdx++) {
      const s = series[sIdx];
      const ref = seriesRefs[sIdx];
      const coord = builtSeries[sIdx]?.coords[clamped];
      const v = (s.values || [])[clamped];
      const formatted = formatValue(v !== undefined ? v : 0);
      if (coord && ref?.dotEl) {
        ref.dotEl.setAttribute('cx', String(coord.x));
        ref.dotEl.setAttribute('cy', String(coord.y));
        setAttrIfChanged(ref.dotEl, 'visibility', 'visible', ref, 'dotVis');
      }
      setTextIfChanged(ref?.valEl, formatted, ref, 'valText');
      tipParts.push(s.label ? `${s.label} ${formatted}` : formatted);
    }
    const tsText = timestamps[clamped] ? shortTsLabel(timestamps[clamped]) : '';
    if (tsText) setTextIfChanged(tsEl, tsText, lastState, 'tsText');

    if (tipGroup && tipBg && tipText && refCoord) {
      const fullTip = tsText ? `${tsText}  ${tipParts.join(' | ')}` : tipParts.join(' | ');
      setTextIfChanged(tipText, fullTip, lastState, 'tipText');
      const boxW = Math.max(88, Math.min(width - padRight - 4, Math.round(fullTip.length * 6.4 + 16)));
      setAttrIfChanged(tipBg, 'width', String(boxW), lastState, 'tipW');
      const preferRight = refCoord.x + 10 + boxW <= width - padRight;
      const tx = Math.max(padLeft + 2, Math.min(width - padRight - boxW, preferRight ? refCoord.x + 10 : refCoord.x - boxW - 10));
      const ty = Math.max(2, padTop);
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
      else paintIndex(localIdx);
    } else if (e.key === 'ArrowRight') {
      e.preventDefault();
      localIdx = Math.min(maxLen - 1, (localIdx ?? activeIdx ?? 0) + 1);
      if (syncGroup) syncGroup.setIndex(localIdx);
      else paintIndex(localIdx);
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
  const unsub = syncGroup ? syncGroup.subscribe(paintIndex) : () => {};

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
