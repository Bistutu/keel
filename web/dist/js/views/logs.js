// View 4: Live Logs — Incremental ring-buffer SSE stream with ANSI colors, pause/follow, highlight & export.

import { keelAPI, openLogStream } from '../api.js';
import { esc, asArray, toast } from '../core/dom.js';
import { parseAnsi } from '../core/ansi.js';
import { icon } from '../icons.js';
import { cardHead, downloadTextFile } from '../core/widgets.js';

const MAX_LINES = 2000;
const ERRORS_ONLY_RE = /error|fail|fatal|panic|crit|warn|5\d\d/i;
const MAX_HIGHLIGHTS_PER_TOKEN = 200;

function escapeRegExp(str) {
  return String(str).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function appendHighlightedText(parent, text, highlightRe, doc = document) {
  if (!highlightRe || !text) {
    if (text) parent.appendChild(doc.createTextNode(text));
    return;
  }
  highlightRe.lastIndex = 0;
  let last = 0;
  let guard = 0;
  let m;
  while ((m = highlightRe.exec(text)) !== null && guard < MAX_HIGHLIGHTS_PER_TOKEN) {
    guard++;
    if (m[0].length === 0) {
      if (highlightRe.lastIndex >= text.length) break;
      highlightRe.lastIndex++;
      continue;
    }
    if (m.index > last) {
      parent.appendChild(doc.createTextNode(text.slice(last, m.index)));
    }
    const mark = doc.createElement('mark');
    mark.textContent = m[0];
    parent.appendChild(mark);
    last = highlightRe.lastIndex;
  }
  if (last < text.length) {
    parent.appendChild(doc.createTextNode(text.slice(last)));
  }
}

export async function mount(el, ctx) {
  const t = ctx.t;
  let source = ctx.route.params?.source || 'audit';
  let level = ctx.route.params?.level || 'all';
  let query = ctx.route.params?.q || '';
  let useRegex = false;
  let invertMatch = false;
  let errorsOnly = false;
  let regexError = '';
  let activeMatcher = null;
  let activeHighlightRe = null;
  let follow = true;
  let paused = false;
  let ring = [];
  let buffered = [];
  let seenKeys = new Set();
  let sse = null;
  let lastCursor = '';
  let connectedServerQ = '';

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
          <button type="button" class="btn btn-sm" id="log-regex" aria-pressed="false" title="Regex filter">.*</button>
          <button type="button" class="btn btn-sm" id="log-invert" aria-pressed="false" title="Invert match">-v</button>
          <button type="button" class="btn btn-sm" id="log-errors" aria-pressed="false" title="Errors &amp; warnings only">ERR</button>
          <span class="badge danger" id="log-regex-err" hidden></span>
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
  const regexBtn = el.querySelector('#log-regex');
  const invertBtn = el.querySelector('#log-invert');
  const errorsBtn = el.querySelector('#log-errors');
  const regexErrEl = el.querySelector('#log-regex-err');

  const recompileQuery = () => {
    regexError = '';
    activeMatcher = null;
    activeHighlightRe = null;
    if (query) {
      if (useRegex) {
        try {
          activeMatcher = new RegExp(query, 'i');
          activeHighlightRe = invertMatch ? null : new RegExp(query, 'gi');
        } catch (err) {
          regexError = err?.message || 'invalid regex';
        }
      } else {
        const lower = query.toLowerCase();
        activeMatcher = { test: (s) => s.toLowerCase().includes(lower) };
        activeHighlightRe = invertMatch ? null : new RegExp(escapeRegExp(query), 'gi');
      }
    }
    if (regexErrEl) {
      regexErrEl.hidden = !regexError;
      regexErrEl.textContent = regexError ? `regex: ${regexError}` : '';
      regexErrEl.title = regexError;
    }
  };

  const syncToggleBtn = (btn, active) => {
    if (!btn) return;
    btn.classList.toggle('btn-primary', active);
    btn.setAttribute('aria-pressed', active ? 'true' : 'false');
  };

  const matchesFilter = (entry) => {
    const lvlStr = String(entry.level || '').toLowerCase();
    const msgStr = String(entry.message || '');
    if (level !== 'all' && lvlStr !== level) return false;
    if (errorsOnly && !ERRORS_ONLY_RE.test(lvlStr) && !ERRORS_ONLY_RE.test(msgStr)) return false;
    if (query && !regexError && activeMatcher) {
      const matched = activeMatcher.test(msgStr) || activeMatcher.test(lvlStr);
      if (invertMatch ? matched : !matched) return false;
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
    const hl = activeHighlightRe || (errorsOnly && !invertMatch ? ERRORS_ONLY_RE : null);
    const hlRe = hl === ERRORS_ONLY_RE ? new RegExp(ERRORS_ONLY_RE.source, 'gi') : hl;
    for (const tok of parseAnsi(String(entry.message || ''))) {
      if (tok.classes.length > 0) {
        const span = document.createElement('span');
        span.className = tok.classes.join(' ');
        appendHighlightedText(span, tok.text, hlRe);
        msg.appendChild(span);
      } else {
        appendHighlightedText(msg, tok.text, hlRe);
      }
    }
    row.append(ts, lvl, msg);
    return row;
  };

  const renderAll = () => {
    recompileQuery();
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

    const serverQ = useRegex || invertMatch ? '' : query;
    connectedServerQ = serverQ;
    try {
      const initial = await keelAPI.logsTail({ source, lines: 200, q: serverQ, level: level === 'all' ? '' : level }, ctx.scope.signal);
      appendBatch(initial);
    } catch { /* SSE fallback continues below */ }

    sse = openLogStream(
      { source, query: serverQ, level, since: lastCursor },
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

  const refreshFilterMode = () => {
    if (query && connectedServerQ !== '' && (useRegex || invertMatch)) {
      connect();
      return;
    }
    renderAll();
  };

  el.querySelector('#log-src')?.addEventListener('change', (e) => { source = e.target.value; connect(); });
  el.querySelector('#log-lvl')?.addEventListener('change', (e) => { level = e.target.value; renderAll(); });
  regexBtn?.addEventListener('click', () => {
    useRegex = !useRegex;
    syncToggleBtn(regexBtn, useRegex);
    refreshFilterMode();
  });
  invertBtn?.addEventListener('click', () => {
    invertMatch = !invertMatch;
    syncToggleBtn(invertBtn, invertMatch);
    refreshFilterMode();
  });
  errorsBtn?.addEventListener('click', () => {
    errorsOnly = !errorsOnly;
    syncToggleBtn(errorsBtn, errorsOnly);
    renderAll();
  });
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
