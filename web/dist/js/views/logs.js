// View 4: Live Logs — De-boxed incremental ring-buffer SSE stream with ANSI colors, pause/follow, highlight & export.

import { keelAPI, openLogStream } from '../api.js';
import { esc, asArray, copyText, toast } from '../core/dom.js';
import { parseAnsi } from '../core/ansi.js';
import { icon } from '../icons.js';
import { downloadTextFile } from '../core/widgets.js';

const MAX_LINES = 2000;
const ERRORS_ONLY_RE = /error|fail|fatal|panic|crit|warn|5\d\d/i;
const ERRORS_ONLY_HL_RE = new RegExp(ERRORS_ONLY_RE.source, 'gi');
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

function localizeLogSource(item, t) {
  const val = typeof item === 'string' ? item : item?.source || item?.id || '';
  const rawLabel = typeof item === 'string' ? item : item?.label || val;
  if (val === 'audit') return `${t('tabAuditLog')}`;
  if (val === 'keel') return `Keel`;
  if (val.startsWith('stack:')) return `${t('tabStacks')}: ${val.slice(6)}`;
  if (val.startsWith('site:')) return `${t('nav_sites')}: ${val.slice(5)}`;
  if (val.startsWith('service:')) return `${t('nav_services')}: ${val.slice(8)}`;
  if (val.startsWith('container:')) return `${t('tabContainers')}: ${val.slice(10)}`;
  return rawLabel;
}

export async function mount(el, ctx) {
  const t = ctx.t;
  let source = ctx.route.params?.source || 'audit';
  let level = ctx.route.params?.level || 'all';
  let query = ctx.route.params?.q || '';
  let useRegex = false;
  let invertMatch = false;
  let errorsOnly = false;
  let wrapLines = false;
  let regexError = '';
  let activeMatcher = null;
  let activeHighlightRe = null;
  let follow = true;
  let paused = false;
  let disconnected = false;
  let loadingTail = false;
  let programmaticScroll = false;
  let ring = [];
  let buffered = [];
  let seenIDs = new Set();
  let frontierCounts = new Map();
  let sse = null;
  let lastCursor = '';
  let connectedServerQ = '';
  let connectGen = 0;

  const entryBaseKey = (e) => `${e?.timestamp || ''}|${e?.level || ''}|${e?.message || ''}`;

  const sourcesResp = await keelAPI.logSources(ctx.scope.signal).catch(() => null);
  if (ctx.scope.signal.aborted) return;
  const sources = asArray(sourcesResp).length
    ? asArray(sourcesResp)
    : [
        { source: 'audit', label: 'audit' },
        { source: 'keel', label: 'keel' },
      ];
  if (source && !sources.some((s) => (typeof s === 'string' ? s : s.source || s.id) === source)) {
    sources.push({ source, label: source });
  }

  const closeStream = () => {
    if (sse) {
      sse.close();
      sse = null;
    }
  };
  ctx.scope.onCleanup(() => {
    connectGen += 1;
    closeStream();
  });

  el.innerHTML = `
    <header class="page-header">
      <div>
        <h1 class="page-title">${esc(t('logsTitle'))}</h1>
        <p class="page-subtitle">${esc(t('pageSub_logs'))}</p>
      </div>
      <div class="page-actions">
        <span class="badge warn" id="log-status">${esc(t('logs.streamConnect'))}</span>
        <button type="button" class="btn btn-sm" id="log-copy">${icon('copy', 13)}<span>${esc(t('logs.copyVisible'))}</span></button>
        <button type="button" class="btn btn-sm" id="log-dl">${icon('download', 13)}<span>${esc(t('logs.downloadBtn'))}</span></button>
      </div>
    </header>

    <div class="auth-warning" id="log-disc-banner" role="alert" hidden>
      ${icon('alertTriangle', 15)}
      <span>${esc(t('logs.disconnectedBanner'))}</span>
      <span class="spacer"></span>
      <button type="button" class="btn btn-sm" id="log-retry-now">${icon('refresh', 13)}<span>${esc(t('logs.retryNow'))}</span></button>
    </div>

    <div class="card">
      <div class="card-body stack-v">
        <div class="toolbar">
          <select class="select toolbar-select" id="log-src" aria-label="${esc(t('logs.sourceLabel'))}">
            ${sources
              .map((s) => {
                const val = typeof s === 'string' ? s : s.source || s.id;
                return `<option value="${esc(val)}"${val === source ? ' selected' : ''}>${esc(localizeLogSource(s, t))}</option>`;
              })
              .join('')}
          </select>
          <select class="select toolbar-select" id="log-lvl" aria-label="${esc(t('logs.levelLabel'))}">
            <option value="all"${level === 'all' ? ' selected' : ''}>${esc(t('logsLevelAll'))}</option>
            <option value="debug"${level === 'debug' ? ' selected' : ''}>${esc(t('logs.levelDebug'))}</option>
            <option value="info"${level === 'info' ? ' selected' : ''}>${esc(t('logs.levelInfo'))}</option>
            <option value="warn"${level === 'warn' ? ' selected' : ''}>${esc(t('logs.levelWarn'))}</option>
            <option value="error"${level === 'error' ? ' selected' : ''}>${esc(t('logs.levelError'))}</option>
          </select>
          <input class="input toolbar-search" id="log-q" value="${esc(query)}" placeholder="${esc(t('logs.queryPlaceholder'))}" aria-label="${esc(t('common.search'))}" />
          <div class="seg-group" role="group" aria-label="${esc(t('filter'))}">
            <button type="button" class="seg-btn mono" id="log-regex" aria-pressed="false" title="${esc(t('logs.regexHint'))}">.*</button>
            <button type="button" class="seg-btn mono" id="log-invert" aria-pressed="false" title="${esc(t('filter'))}">-v</button>
            <button type="button" class="seg-btn" id="log-errors" aria-pressed="false" title="${esc(t('logs.levelError'))}">${esc(t('logs.levelError'))}+</button>
          </div>
          <span class="badge danger" id="log-regex-err" hidden></span>
        </div>
        <div class="row-between">
          <div class="row gap-sm">
            <label class="checkbox nowrap"><input type="checkbox" id="log-wrap" /> <span>${esc(t('logs.wrapLines'))}</span></label>
            <label class="checkbox nowrap"><input type="checkbox" id="log-follow" checked /> <span>${esc(t('logsFollow'))}</span></label>
          </div>
          <div class="action-group">
            <button type="button" class="btn btn-sm" id="log-pause">${icon('pause', 13)}<span>${esc(t('logsPause'))}</span></button>
            <button type="button" class="btn btn-sm btn-ghost" id="log-clear">${esc(t('logsClear'))}</button>
          </div>
        </div>
        <div id="log-buf-pill" hidden><button type="button" class="btn btn-sm btn-primary" id="log-flush"></button></div>
        <div class="log-view log-min" id="log-view" role="log" aria-live="off"></div>
      </div>
    </div>
  `;

  const viewEl = el.querySelector('#log-view');
  const statusEl = el.querySelector('#log-status');
  const discBanner = el.querySelector('#log-disc-banner');
  const bufWrap = el.querySelector('#log-buf-pill');
  const flushBtn = el.querySelector('#log-flush');
  const pauseBtn = el.querySelector('#log-pause');
  const followCb = el.querySelector('#log-follow');
  const regexBtn = el.querySelector('#log-regex');
  const invertBtn = el.querySelector('#log-invert');
  const errorsBtn = el.querySelector('#log-errors');
  const regexErrEl = el.querySelector('#log-regex-err');

  const SCROLL_BOTTOM_THRESHOLD = 28;
  const scrollToBottom = () => {
    if (!viewEl) return;
    programmaticScroll = true;
    viewEl.scrollTop = viewEl.scrollHeight;
    queueMicrotask(() => { programmaticScroll = false; });
  };
  const setFollow = (next, { scroll = false } = {}) => {
    follow = Boolean(next);
    if (followCb && followCb.checked !== follow) followCb.checked = follow;
    if (follow && scroll) scrollToBottom();
  };

  const setStreamState = (state) => {
    disconnected = state === 'retry';
    if (discBanner) discBanner.hidden = !disconnected;
    if (!statusEl) return;
    if (state === 'live') {
      statusEl.textContent = t('logs.streamLive');
      statusEl.className = 'badge ok';
    } else if (state === 'paused') {
      statusEl.textContent = t('logs.streamPaused');
      statusEl.className = 'badge warn';
    } else if (state === 'connect') {
      statusEl.textContent = t('logs.streamConnect');
      statusEl.className = 'badge warn';
    } else {
      statusEl.textContent = t('logs.streamRetry');
      statusEl.className = 'badge danger';
    }
  };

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
          regexError = err?.message || 'regex';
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
    btn.classList.toggle('active', active);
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
    msg.className = wrapLines ? 'log-msg wrap' : 'log-msg';
    const hlRe = activeHighlightRe || (errorsOnly && !invertMatch ? ERRORS_ONLY_HL_RE : null);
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

  const showLoadingPlaceholder = () => {
    viewEl.replaceChildren();
    const msg = document.createElement('div');
    msg.className = 'diff-empty';
    msg.textContent = t('loading');
    viewEl.appendChild(msg);
  };

  const renderAll = () => {
    recompileQuery();
    if (loadingTail && ring.length === 0) return;
    const shown = ring.filter(matchesFilter);
    viewEl.replaceChildren();
    if (shown.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'diff-empty';
      empty.textContent = `${t('logsEmpty')} — ${t('logs.emptyHint')}`;
      viewEl.appendChild(empty);
      return;
    }
    const frag = document.createDocumentFragment();
    for (const e of shown) frag.appendChild(makeLineEl(e));
    viewEl.appendChild(frag);
    if (follow) scrollToBottom();
  };

  const recordFrontier = (entry) => {
    const ts = entry?.timestamp || '';
    if (!ts) return;
    if (!lastCursor || ts > lastCursor) {
      lastCursor = ts;
      frontierCounts = new Map();
    }
    if (ts === lastCursor) {
      const base = entryBaseKey(entry);
      frontierCounts.set(base, (frontierCounts.get(base) || 0) + 1);
    }
  };

  const dedupIncoming = (entries, { isInitialTail = false } = {}) => {
    const out = [];
    // Track how many already-seen lines at the exact frontier timestamp have been skipped in this batch.
    const remainingOverlap = isInitialTail ? null : new Map(frontierCounts);
    for (const e of asArray(entries)) {
      if (!e || typeof e !== 'object') continue;
      const explicitID = e.id !== undefined && e.id !== null && e.id !== ''
        ? `id:${e.id}`
        : (e.seq !== undefined && e.seq !== null ? `seq:${e.seq}` : '');
      if (explicitID) {
        if (seenIDs.has(explicitID)) continue;
        seenIDs.add(explicitID);
        if (seenIDs.size > MAX_LINES * 2) {
          seenIDs.delete(seenIDs.values().next().value);
        }
        recordFrontier(e);
        out.push(e);
        continue;
      }

      const ts = e.timestamp || '';
      if (!isInitialTail && lastCursor && ts) {
        if (ts < lastCursor) continue;
        if (ts === lastCursor) {
          const base = entryBaseKey(e);
          const overlapLeft = remainingOverlap.get(base) || 0;
          if (overlapLeft > 0) {
            remainingOverlap.set(base, overlapLeft - 1);
            continue;
          }
        }
      }
      recordFrontier(e);
      out.push(e);
    }
    return out;
  };

  const appendBatch = (entries, opts = {}) => {
    const arr = opts.skipDedup ? asArray(entries) : dedupIncoming(entries, opts);
    if (arr.length === 0) return;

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
      ring.splice(0, ring.length - MAX_LINES);
    }
    if (appended > 0) {
      if (emptyNotice) emptyNotice.remove();
      viewEl.appendChild(frag);
      while (viewEl.children.length > MAX_LINES) viewEl.firstElementChild?.remove();
      if (follow) scrollToBottom();
    }
  };

  const connect = async () => {
    const myGen = ++connectGen;
    closeStream();
    loadingTail = true;
    ring = [];
    buffered = [];
    seenIDs = new Set();
    frontierCounts = new Map();
    lastCursor = '';
    bufWrap.hidden = true;
    setStreamState('connect');
    recompileQuery();
    showLoadingPlaceholder();

    const serverQ = useRegex || invertMatch ? '' : query;
    connectedServerQ = serverQ;
    let initial = [];
    try {
      initial = await keelAPI.logsTail({ source, lines: 200, q: serverQ, level: level === 'all' ? '' : level }, ctx.scope.signal);
    } catch { /* SSE fallback continues below if still active */ }

    if (ctx.scope.signal.aborted || myGen !== connectGen) return;
    loadingTail = false;
    if (asArray(initial).length > 0) {
      appendBatch(initial, { isInitialTail: true });
    }
    if (viewEl.querySelectorAll('.log-line').length === 0) {
      renderAll();
    }

    sse = openLogStream(
      { source, query: serverQ, level, since: lastCursor },
      (batch) => {
        if (ctx.scope.signal.aborted || myGen !== connectGen) return;
        setStreamState(paused ? 'paused' : 'live');
        appendBatch(batch, { isInitialTail: false });
      },
      () => {
        if (ctx.scope.signal.aborted || myGen !== connectGen) return;
        setStreamState('retry');
      },
      () => {
        if (ctx.scope.signal.aborted || myGen !== connectGen) return;
        setStreamState(paused ? 'paused' : 'live');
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
  el.querySelector('#log-retry-now')?.addEventListener('click', () => connect());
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
  ctx.scope.onCleanup(() => {
    if (qTimer !== null) {
      clearTimeout(qTimer);
      qTimer = null;
    }
  });

  el.querySelector('#log-wrap')?.addEventListener('change', (e) => {
    wrapLines = e.target.checked;
    viewEl.querySelectorAll('.log-msg').forEach((node) => {
      node.classList.toggle('wrap', wrapLines);
    });
  });
  followCb?.addEventListener('change', (e) => {
    setFollow(e.target.checked, { scroll: e.target.checked });
  });
  viewEl?.addEventListener(
    'scroll',
    () => {
      if (programmaticScroll) return;
      if (viewEl.scrollHeight <= viewEl.clientHeight + SCROLL_BOTTOM_THRESHOLD) return;
      const remaining = viewEl.scrollHeight - viewEl.scrollTop - viewEl.clientHeight;
      const atBottom = remaining <= SCROLL_BOTTOM_THRESHOLD;
      if (follow && !atBottom) {
        setFollow(false);
      } else if (!follow && atBottom) {
        setFollow(true);
      }
    },
    { passive: true }
  );
  pauseBtn?.addEventListener('click', () => {
    paused = !paused;
    pauseBtn.innerHTML = `${icon(paused ? 'play' : 'pause', 13)}<span>${esc(t(paused ? 'logsResume' : 'logsPause'))}</span>`;
    setStreamState(paused ? 'paused' : (disconnected ? 'retry' : 'live'));
    if (!paused && buffered.length > 0) {
      const copy = buffered;
      buffered = [];
      bufWrap.hidden = true;
      appendBatch(copy, { skipDedup: true });
    }
  });
  flushBtn?.addEventListener('click', () => {
    paused = false;
    pauseBtn.innerHTML = `${icon('pause', 13)}<span>${esc(t('logsPause'))}</span>`;
    setStreamState(disconnected ? 'retry' : 'live');
    const copy = buffered;
    buffered = [];
    bufWrap.hidden = true;
    appendBatch(copy, { skipDedup: true });
  });
  el.querySelector('#log-clear')?.addEventListener('click', () => {
    ring = [];
    buffered = [];
    seenIDs = new Set();
    frontierCounts = new Map();
    bufWrap.hidden = true;
    renderAll();
  });
  el.querySelector('#log-copy')?.addEventListener('click', async () => {
    const text = ring.filter(matchesFilter).map((e) => `${e.timestamp || ''} [${e.level || 'info'}] ${e.message || ''}`).join('\n');
    try {
      await copyText(text);
      toast(t('copied'), 'ok');
    } catch {
      toast(t('copyFail'), 'error');
    }
  });
  el.querySelector('#log-dl')?.addEventListener('click', () => {
    const text = ring.filter(matchesFilter).map((e) => `${e.timestamp || ''} [${e.level || 'info'}] ${e.message || ''}`).join('\n');
    downloadTextFile(`keel-${source}.log`, text);
    toast(t('download'), 'ok');
  });

  if (typeof document !== 'undefined') {
    ctx.scope.addListener(document, 'keydown', (e) => {
      if (e.key !== '/' || e.ctrlKey || e.metaKey || e.altKey) return;
      const tag = String(e.target?.tagName || '').toLowerCase();
      if (tag === 'input' || tag === 'textarea' || tag === 'select' || e.target?.isContentEditable) return;
      if (document.body?.classList?.contains('has-overlay')) return;
      const input = el.querySelector('#log-q');
      if (!input || !input.isConnected) return;
      e.preventDefault();
      input.focus();
      input.select?.();
    });
  }

  await connect();
}
