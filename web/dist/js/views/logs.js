// View 4: Live Logs — Incremental ring-buffer SSE stream with ANSI colors, pause/follow, highlight & export.

import { keelAPI, openLogStream } from '../api.js';
import { esc, asArray, toast } from '../core/dom.js';
import { renderAnsiFragment } from '../core/ansi.js';
import { icon } from '../icons.js';
import { cardHead, downloadTextFile } from '../core/widgets.js';

const MAX_LINES = 2000;

export async function mount(el, ctx) {
  const t = ctx.t;
  let source = ctx.route.params?.source || 'audit';
  let level = ctx.route.params?.level || 'all';
  let query = ctx.route.params?.q || '';
  let follow = true;
  let paused = false;
  let ring = [];
  let buffered = [];
  let seenKeys = new Set();
  let sse = null;
  let lastCursor = '';

  const entryKey = (e) => `${e?.timestamp || ''}|${e?.level || ''}|${e?.message || ''}`;

  const sourcesResp = await keelAPI.logSources(ctx.scope.signal).catch(() => null);
  const sources = asArray(sourcesResp).length
    ? asArray(sourcesResp)
    : [
        { source: 'audit', label: 'audit' },
        { source: 'keel', label: 'keel' },
      ];

  const closeStream = () => {
    if (sse) {
      sse.close();
      sse = null;
    }
  };
  ctx.scope.onCleanup(closeStream);

  el.innerHTML = `
    <div class="card">
      ${cardHead({
        title: t('logsTitle'),
        subtitle: t('logsSub'),
        actionsHTML: `<span class="badge ok" id="log-status">LIVE</span>`,
      })}
      <div class="card-body stack-v">
        <div class="toolbar">
          <div class="toolbar-inline">
            <select class="select toolbar-select" id="log-src">
              ${sources
                .map((s) => {
                  const val = typeof s === 'string' ? s : s.source || s.id;
                  const lbl = typeof s === 'string' ? s : s.label || val;
                  return `<option value="${esc(val)}"${val === source ? ' selected' : ''}>${esc(lbl)}</option>`;
                })
                .join('')}
            </select>
            <select class="select toolbar-select" id="log-lvl">
              <option value="all"${level === 'all' ? ' selected' : ''}>${esc(t('logsLevelAll'))}</option>
              <option value="info"${level === 'info' ? ' selected' : ''}>INFO</option>
              <option value="warn"${level === 'warn' ? ' selected' : ''}>WARN</option>
              <option value="error"${level === 'error' ? ' selected' : ''}>ERROR</option>
            </select>
          </div>
          <input class="input toolbar-search" id="log-q" value="${esc(query)}" placeholder="${esc(t('search'))}..." />
          <label class="checkbox"><input type="checkbox" id="log-follow" checked /> ${esc(t('logsFollow'))}</label>
          <button type="button" class="btn btn-sm" id="log-pause">${icon('pause', 13)}<span>${esc(t('logsPause'))}</span></button>
          <button type="button" class="btn btn-sm" id="log-clear">${esc(t('logsClear'))}</button>
          <button type="button" class="btn btn-sm" id="log-dl">${icon('download', 13)}<span>${esc(t('download'))}</span></button>
        </div>
        <div id="log-buf-pill" hidden><button type="button" class="btn btn-sm btn-primary" id="log-flush"></button></div>
        <div class="log-view log-min" id="log-view" role="log" aria-live="off"></div>
      </div>
    </div>
  `;

  const viewEl = el.querySelector('#log-view');
  const statusEl = el.querySelector('#log-status');
  const bufWrap = el.querySelector('#log-buf-pill');
  const flushBtn = el.querySelector('#log-flush');
  const pauseBtn = el.querySelector('#log-pause');

  const matchesFilter = (entry) => {
    if (level !== 'all' && String(entry.level || '').toLowerCase() !== level) return false;
    if (query) {
      const q = query.toLowerCase();
      if (!String(entry.message || '').toLowerCase().includes(q) && !String(entry.level || '').toLowerCase().includes(q)) return false;
    }
    return true;
  };

  const makeLineEl = (entry) => {
    const row = document.createElement('div');
    row.className = 'log-line';
    const ts = document.createElement('span');
    ts.className = 'log-ts';
    ts.textContent = String(entry.timestamp || '').slice(11, 19);
    const lvl = document.createElement('span');
    const lNorm = String(entry.level || 'info').toLowerCase();
    lvl.className = `log-lvl ${lNorm}`;
    lvl.textContent = lNorm;
    const msg = document.createElement('span');
    msg.className = 'log-msg';
    msg.appendChild(renderAnsiFragment(String(entry.message || '')));
    row.append(ts, lvl, msg);
    return row;
  };

  const renderAll = () => {
    const shown = ring.filter(matchesFilter);
    viewEl.replaceChildren();
    if (shown.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'diff-empty';
      empty.textContent = t('logsEmpty');
      viewEl.appendChild(empty);
      return;
    }
    const frag = document.createDocumentFragment();
    for (const e of shown) frag.appendChild(makeLineEl(e));
    viewEl.appendChild(frag);
    if (follow) viewEl.scrollTop = viewEl.scrollHeight;
  };

  const appendBatch = (entries) => {
    const arr = asArray(entries).filter((e) => {
      const k = entryKey(e);
      if (seenKeys.has(k)) return false;
      seenKeys.add(k);
      if (seenKeys.size > MAX_LINES * 2) {
        const oldest = seenKeys.values().next().value;
        seenKeys.delete(oldest);
      }
      return true;
    });
    if (arr.length === 0) return;
    const latestTs = arr[arr.length - 1]?.timestamp;
    if (latestTs) lastCursor = latestTs;

    if (paused) {
      buffered.push(...arr);
      if (buffered.length > MAX_LINES) buffered = buffered.slice(-MAX_LINES);
      bufWrap.hidden = false;
      flushBtn.textContent = t('logsBuffered', { n: buffered.length });
      return;
    }

    const emptyNotice = viewEl.querySelector('.diff-empty');
    const frag = document.createDocumentFragment();
    let appended = 0;
    for (const e of arr) {
      ring.push(e);
      if (matchesFilter(e)) {
        frag.appendChild(makeLineEl(e));
        appended++;
      }
    }
    if (ring.length > MAX_LINES) {
      ring = ring.slice(-MAX_LINES);
      renderAll();
      return;
    }
    if (appended > 0) {
      if (emptyNotice) emptyNotice.remove();
      viewEl.appendChild(frag);
      while (viewEl.children.length > MAX_LINES) viewEl.firstElementChild?.remove();
      if (follow) viewEl.scrollTop = viewEl.scrollHeight;
    }
  };

  const connect = async () => {
    closeStream();
    ring = [];
    buffered = [];
    seenKeys = new Set();
    lastCursor = '';
    bufWrap.hidden = true;
    statusEl.textContent = 'CONNECT';
    statusEl.className = 'badge warn';
    renderAll();

    try {
      const initial = await keelAPI.logsTail({ source, lines: 200, q: query, level: level === 'all' ? '' : level }, ctx.scope.signal);
      appendBatch(initial);
    } catch { /* SSE fallback continues below */ }

    sse = openLogStream(
      { source, query, level, since: lastCursor },
      (batch) => {
        statusEl.textContent = paused ? 'PAUSED' : 'LIVE';
        statusEl.className = `badge ${paused ? 'warn' : 'ok'}`;
        // Deduplicate full-frame legacy SSE payloads by timestamp+message tail.
        const arr = asArray(batch);
        if (ring.length === 0) appendBatch(arr);
        else {
          const fresh = lastCursor ? arr.filter((x) => !x.timestamp || x.timestamp > lastCursor) : arr;
          appendBatch(fresh.length ? fresh : []);
        }
      },
      () => {
        statusEl.textContent = 'RETRY';
        statusEl.className = 'badge danger';
      },
      () => {
        statusEl.textContent = paused ? 'PAUSED' : 'LIVE';
        statusEl.className = `badge ${paused ? 'warn' : 'ok'}`;
      }
    );
  };

  el.querySelector('#log-src')?.addEventListener('change', (e) => { source = e.target.value; connect(); });
  el.querySelector('#log-lvl')?.addEventListener('change', (e) => { level = e.target.value; renderAll(); });
  let qTimer = null;
  el.querySelector('#log-q')?.addEventListener('input', (e) => {
    query = e.target.value;
    clearTimeout(qTimer);
    qTimer = setTimeout(renderAll, 140);
  });
  ctx.scope.onCleanup(() => clearTimeout(qTimer));

  el.querySelector('#log-follow')?.addEventListener('change', (e) => {
    follow = e.target.checked;
    if (follow) viewEl.scrollTop = viewEl.scrollHeight;
  });
  pauseBtn?.addEventListener('click', () => {
    paused = !paused;
    pauseBtn.innerHTML = `${icon(paused ? 'play' : 'pause', 13)}<span>${esc(t(paused ? 'logsResume' : 'logsPause'))}</span>`;
    statusEl.textContent = paused ? 'PAUSED' : 'LIVE';
    statusEl.className = `badge ${paused ? 'warn' : 'ok'}`;
    if (!paused && buffered.length > 0) {
      const copy = buffered;
      buffered = [];
      bufWrap.hidden = true;
      appendBatch(copy);
    }
  });
  flushBtn?.addEventListener('click', () => {
    paused = false;
    pauseBtn.innerHTML = `${icon('pause', 13)}<span>${esc(t('logsPause'))}</span>`;
    const copy = buffered;
    buffered = [];
    bufWrap.hidden = true;
    appendBatch(copy);
  });
  el.querySelector('#log-clear')?.addEventListener('click', () => {
    ring = [];
    buffered = [];
    seenKeys = new Set();
    bufWrap.hidden = true;
    renderAll();
  });
  el.querySelector('#log-dl')?.addEventListener('click', () => {
    const text = ring.filter(matchesFilter).map((e) => `${e.timestamp || ''} [${e.level || 'info'}] ${e.message || ''}`).join('\n');
    downloadTextFile(`keel-${source}.log`, text);
    toast(t('download'), 'ok');
  });

  await connect();
}
