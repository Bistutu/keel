// View 10: Dual-Mode Terminal — Allow-listed diagnostic console + real xterm.js WebSocket PTY.

import { keelAPI, terminalWSURL } from '../api.js';
import {
  esc,
  asArray,
  formModal,
  confirmDialog,
  toast,
  withBusy,
  copyBtn,
  wireTablist,
} from '../core/dom.js';
import { renderAnsiFragment } from '../core/ansi.js';
import { syncTabParam } from '../core/router.js';
import { icon } from '../icons.js';

const QUICK_CMDS = ['uptime', 'df -h', 'uname -a', 'whoami', 'ls -la', 'git status'];
const HIST_KEY = 'keel_term_hist';
const XTERM_CSS_URL = '/vendor/xterm/xterm.css?v=6.0.0';
const XTERM_JS_URL = '/vendor/xterm/xterm.js?v=6.0.0';
const XTERM_FIT_URL = '/vendor/xterm/addon-fit.js?v=0.11.0';

let xtermLoadPromise = null;

function hasXtermReady() {
  return (
    typeof window !== 'undefined' &&
    typeof window.Terminal === 'function' &&
    Boolean(window.FitAddon && typeof window.FitAddon.FitAddon === 'function')
  );
}

function loadScriptOnce(src, markerAttr) {
  return new Promise((resolve, reject) => {
    const existing = document.querySelector(`script[${markerAttr}="1"]`);
    if (existing) {
      if (existing.dataset.loaded === '1') {
        resolve();
        return;
      }
      existing.addEventListener('load', () => resolve(), { once: true });
      existing.addEventListener('error', () => reject(new Error(`failed to load ${src}`)), { once: true });
      return;
    }
    const script = document.createElement('script');
    script.src = src;
    script.async = true;
    script.setAttribute(markerAttr, '1');
    script.addEventListener('load', () => {
      script.dataset.loaded = '1';
      resolve();
    }, { once: true });
    script.addEventListener('error', () => {
      script.remove();
      reject(new Error(`failed to load ${src}`));
    }, { once: true });
    document.head.appendChild(script);
  });
}

function ensureXtermLoaded() {
  if (hasXtermReady()) return Promise.resolve(true);
  if (xtermLoadPromise) return xtermLoadPromise;
  xtermLoadPromise = (async () => {
    if (!document.querySelector('link[data-keel-xterm-css="1"]')) {
      const link = document.createElement('link');
      link.rel = 'stylesheet';
      link.href = XTERM_CSS_URL;
      link.setAttribute('data-keel-xterm-css', '1');
      document.head.appendChild(link);
    }
    await loadScriptOnce(XTERM_JS_URL, 'data-keel-xterm-js');
    await loadScriptOnce(XTERM_FIT_URL, 'data-keel-xterm-fit');
    if (!hasXtermReady()) {
      throw new Error('xterm globals missing after load');
    }
    return true;
  })().catch(() => {
    xtermLoadPromise = null;
    return false;
  });
  return xtermLoadPromise;
}

function clampResize(cols, rows) {
  const c = Math.max(1, Math.min(500, Math.round(Number(cols) || 80)));
  const r = Math.max(1, Math.min(500, Math.round(Number(rows) || 24)));
  return { cols: c, rows: r };
}

function readCSSVar(name, fallback) {
  if (typeof window === 'undefined' || typeof window.getComputedStyle !== 'function' || typeof document === 'undefined') {
    return fallback;
  }
  try {
    const val = window.getComputedStyle(document.documentElement).getPropertyValue(name).trim();
    return val || fallback;
  } catch {
    return fallback;
  }
}

function ptyTheme(themeName = '') {
  const active = themeName || (typeof document !== 'undefined' ? document.documentElement.dataset.theme : 'dark');
  const isLight = active === 'light';
  const bg = readCSSVar('--term-bg', '#0c0e13');
  const fg = readCSSVar('--term-fg', '#e5e8f0');
  const cursor = readCSSVar('--ansi-cyan', isLight ? '#14b8a6' : '#2dd4bf');
  const sel = readCSSVar('--selection-bg', isLight ? 'rgba(13, 107, 100, 0.28)' : 'rgba(20, 184, 166, 0.28)');
  return {
    background: bg,
    foreground: fg,
    cursor,
    cursorAccent: bg,
    selectionBackground: sel,
    black: readCSSVar('--ansi-black', '#525866'),
    red: readCSSVar('--ansi-red', '#f87171'),
    green: readCSSVar('--ansi-green', '#34d399'),
    yellow: readCSSVar('--ansi-yellow', '#fbbf24'),
    blue: readCSSVar('--ansi-blue', '#60a5fa'),
    magenta: readCSSVar('--ansi-magenta', '#c084fc'),
    cyan: cursor,
    white: readCSSVar('--ansi-white', '#f1f3f7'),
    brightBlack: readCSSVar('--term-muted', '#919bad'),
    brightWhite: fg,
  };
}

function ptyFontFamily() {
  return readCSSVar('--mono', 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace');
}

export async function mount(el, ctx) {
  const t = ctx.t;
  const caps = await keelAPI.capabilities(ctx.scope.signal).catch(() => ({ allow_shell: false }));
  if (ctx.scope.signal.aborted) return;
  const allowShell = Boolean(caps?.allow_shell);
  const reqTab = ctx.route.params?.tab || ctx.route.params?.mode;
  let mode = reqTab === 'pty' ? 'pty' : reqTab === 'diag' ? 'diag' : allowShell ? 'pty' : 'diag';

  let ws = null;
  let term = null;
  let fitAddon = null;
  let resizeObs = null;
  let dataDisp = null;
  let renderSeq = 0;
  let tabCtrl = null;
  const liveTerms = new Set();
  let history = [];
  try {
    history = JSON.parse(sessionStorage.getItem(HIST_KEY) || '[]');
  } catch {
    history = [];
  }
  let histIdx = history.length;

  const disposePTY = () => {
    if (resizeObs) {
      resizeObs.disconnect();
      resizeObs = null;
    }
    if (dataDisp && typeof dataDisp.dispose === 'function') {
      dataDisp.dispose();
      dataDisp = null;
    }
    if (ws) {
      const sock = ws;
      ws = null;
      sock.onopen = null;
      sock.onmessage = null;
      sock.onclose = null;
      sock.onerror = null;
      try { sock.close(); } catch { /* ignore */ }
    }
    for (const inst of [...liveTerms]) {
      liveTerms.delete(inst);
      try {
        if (typeof inst.dispose === 'function') inst.dispose();
      } catch { /* ignore */ }
    }
    if (term) {
      try {
        if (typeof term.dispose === 'function') term.dispose();
      } catch { /* ignore */ }
      term = null;
    }
    fitAddon = null;
  };
  ctx.scope.onCleanup(disposePTY);

  const onThemeChange = (e) => {
    const nextTheme = ptyTheme(e?.detail?.theme);
    for (const inst of liveTerms) {
      try {
        if (inst && inst.options) {
          inst.options.theme = nextTheme;
        }
      } catch { /* ignore disposed instance */ }
    }
  };
  if (typeof window !== 'undefined') {
    window.addEventListener('keel:theme-change', onThemeChange);
    ctx.scope.onCleanup(() => window.removeEventListener('keel:theme-change', onThemeChange));
  }

  const ptyTabLabel = t('term.tabInteractive');
  const diagTabLabel = t('term.tabDiagnostics');

  el.innerHTML = `
    <header class="page-header">
      <div>
        <h1 class="page-title">${esc(t('terminalTitle'))}</h1>
        <p class="page-subtitle">${esc(t('pageSub_terminal'))}</p>
      </div>
      <div class="page-actions">
        <span class="badge ${allowShell ? 'warn' : 'accent'}">${esc(t(allowShell ? 'terminalFullShell' : 'terminalAllowList'))}</span>
      </div>
    </header>
    <div class="tabs-underline" role="tablist" id="term-tabs">
      <button type="button" class="tab-btn${mode === 'pty' ? ' active' : ''}" id="term-tab-pty" role="tab" aria-selected="${mode === 'pty' ? 'true' : 'false'}" tabindex="${mode === 'pty' ? '0' : '-1'}" aria-controls="term-body" data-tab="pty" data-text="${esc(ptyTabLabel)}">
        ${icon('code', 14)}<span>${esc(ptyTabLabel)}</span>
        <span class="badge ${allowShell ? 'ok' : ''}">${esc(t(allowShell ? 'common.on' : 'common.off'))}</span>
      </button>
      <button type="button" class="tab-btn${mode === 'diag' ? ' active' : ''}" id="term-tab-diag" role="tab" aria-selected="${mode === 'diag' ? 'true' : 'false'}" tabindex="${mode === 'diag' ? '0' : '-1'}" aria-controls="term-body" data-tab="diag" data-text="${esc(diagTabLabel)}">
        ${icon('terminal', 14)}<span>${esc(diagTabLabel)}</span>
      </button>
    </div>
    <div id="term-body" class="stack-v" role="tabpanel" aria-labelledby="term-tab-${mode}"></div>
  `;

  const renderTab = () => {
    const seq = ++renderSeq;
    disposePTY();
    tabCtrl?.sync(mode);
    const body = el.querySelector('#term-body');
    if (!body) return;
    body.setAttribute('aria-labelledby', `term-tab-${mode}`);
    if (mode === 'pty') renderPTY(body, seq);
    else void renderDiag(body, seq);
  };

  tabCtrl = wireTablist(
    el.querySelector('#term-tabs'),
    (nextMode) => {
      if (!nextMode || nextMode === mode) return;
      mode = nextMode === 'pty' ? 'pty' : 'diag';
      syncTabParam(mode);
      renderTab();
    },
    { scope: ctx.scope }
  );

  const renderDiag = async (body, seq) => {
    body.innerHTML = `
      <div class="card">
        <div class="card-head">
          <h2 class="card-title">${esc(t('term.diagTitle'))}</h2>
          <div class="action-group">
            <button type="button" class="btn btn-sm" id="snp-add">${icon('plus', 12)}<span>${esc(t('termSnippetAdd'))}</span></button>
            <button type="button" class="btn btn-sm btn-ghost" id="diag-clear">${esc(t('term.clearBtn'))}</button>
          </div>
        </div>
        <div class="card-body stack-v">
          <div class="row">
            ${QUICK_CMDS.map((c) => `<button type="button" class="chip mono" data-quick="${esc(c)}">${esc(c)}</button>`).join('')}
          </div>
          <div class="row" id="diag-snippets" hidden></div>
          <div class="term-bar">
            <input class="input mono term-input" id="diag-cmd" placeholder="${esc(t('term.diagPlaceholder'))}" autocomplete="off" />
            <button type="button" class="btn btn-primary" id="diag-run">${esc(t('terminalRun'))}</button>
          </div>
          <pre class="log-view log-min" id="diag-out">${esc(t('term.diagEmpty'))}</pre>
        </div>
      </div>
    `;

    const out = body.querySelector('#diag-out');
    const inp = body.querySelector('#diag-cmd');
    const snippetsEl = body.querySelector('#diag-snippets');

    const paintSnippets = (list) => {
      if (!snippetsEl) return;
      const items = asArray(list);
      if (items.length === 0) {
        snippetsEl.hidden = true;
        snippetsEl.replaceChildren();
        return;
      }
      snippetsEl.hidden = false;
      snippetsEl.innerHTML = `
        <span class="text-xs subtle">${esc(t('termSnippetsTitle'))}:</span>
        ${items
          .map(
            (sn) => `<span class="action-group">
              <button type="button" class="chip" data-snp-cmd="${esc(sn.command)}" title="${esc(sn.command)}">${esc(sn.name)}</button>
              <button type="button" class="btn btn-ghost btn-icon sm" data-snp-del="${esc(sn.id)}" aria-label="${esc(t('delete'))}" title="${esc(t('delete'))}">${icon('x', 12)}</button>
            </span>`
          )
          .join('')}
      `;
    };

    const refreshSnippets = async () => {
      const next = asArray(await keelAPI.terminalSnippets(ctx.scope.signal).catch(() => []));
      if (ctx.scope.signal.aborted || seq !== renderSeq) return;
      paintSnippets(next);
    };

    const run = async (cmd, btn) => {
      const trimmed = String(cmd || '').trim();
      if (!trimmed) return;
      history.push(trimmed);
      if (history.length > 50) history = history.slice(-50);
      histIdx = history.length;
      try { sessionStorage.setItem(HIST_KEY, JSON.stringify(history)); } catch { /* ignore */ }

      await withBusy(btn, async () => {
        try {
          const res = await keelAPI.consoleExec(trimmed);
          if (ctx.scope.signal.aborted || seq !== renderSeq) return;
          out.replaceChildren();
          const meta = `${t('term.diagExitCode', { code: res.exit_code })} · ${t('term.diagDuration', { ms: res.duration_ms })}`;
          out.appendChild(document.createTextNode(`$ ${res.command}  [${meta}]\n\n`));
          out.appendChild(renderAnsiFragment(res.output || ''));
        } catch (err) {
          out.textContent = `$ ${trimmed}\n[ERROR] ${err.message}`;
        }
      });
    };

    body.querySelectorAll('[data-quick]').forEach((b) =>
      b.addEventListener('click', () => {
        inp.value = b.dataset.quick;
        run(b.dataset.quick, b);
      })
    );
    snippetsEl?.addEventListener('click', async (e) => {
      const cmdBtn = e.target.closest?.('[data-snp-cmd]');
      if (cmdBtn) {
        inp.value = cmdBtn.dataset.snpCmd;
        inp.focus();
        return;
      }
      const delBtn = e.target.closest?.('[data-snp-del]');
      if (delBtn) {
        const ok = await confirmDialog({
          title: t('delete'),
          message: t('confirmDeleteIrreversible'),
          danger: true,
        });
        if (!ok) return;
        try {
          await keelAPI.deleteTerminalSnippet(delBtn.dataset.snpDel);
          toast(t('term.snippetDeleted'), 'ok');
          await refreshSnippets();
        } catch (err) {
          toast(err.message, 'error');
        }
      }
    });
    body.querySelector('#snp-add')?.addEventListener('click', () => {
      formModal({
        title: t('termSnippetAdd'),
        size: 'sm',
        submitLabel: t('save'),
        initialFocus: '#sn-name',
        bodyHTML: `
          <div class="field"><label for="sn-name">${esc(t('term.snippetName'))}</label><input class="input" id="sn-name" name="name" placeholder="" /></div>
          <div class="field"><label for="sn-cmd">${esc(t('term.snippetCommand'))}</label><input class="input mono" id="sn-cmd" name="command" value="${esc(inp.value.trim())}" placeholder="df -h" /></div>
        `,
        onSubmit: async ({ form, setFieldError }) => {
          const nameIn = form.querySelector('#sn-name');
          const cmdIn = form.querySelector('#sn-cmd');
          const name = nameIn.value.trim();
          const command = cmdIn.value.trim();
          if (!name) {
            setFieldError(nameIn, t('common.required'));
            nameIn.focus();
            return false;
          }
          if (!command) {
            setFieldError(cmdIn, t('common.required'));
            cmdIn.focus();
            return false;
          }
          await keelAPI.saveTerminalSnippet({ name, command });
          toast(t('term.snippetSaved'), 'ok');
          await refreshSnippets();
        },
      });
    });
    body.querySelector('#diag-run')?.addEventListener('click', (e) => run(inp.value, e.currentTarget));
    body.querySelector('#diag-clear')?.addEventListener('click', () => { out.textContent = t('term.diagEmpty'); });
    inp?.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        run(inp.value, body.querySelector('#diag-run'));
      } else if (e.key === 'ArrowUp' && histIdx > 0) {
        e.preventDefault();
        histIdx--;
        inp.value = history[histIdx] || '';
      } else if (e.key === 'ArrowDown') {
        e.preventDefault();
        histIdx = Math.min(history.length, histIdx + 1);
        inp.value = history[histIdx] || '';
      }
    });

    await refreshSnippets();
  };

  const renderPTY = (body, seq) => {
    if (!allowShell) {
      const flagCmd = 'keel serve --allow-shell';
      body.innerHTML = `
        <div class="card">
          <div class="card-head">
            <div class="row">
              ${icon('lock', 15)}
              <h2 class="card-title">${esc(t('term.shellDisabledTitle'))}</h2>
            </div>
          </div>
          <div class="card-body stack-v">
            <div class="text-sm muted">${esc(t('term.shellDisabledBody'))}</div>
            <div class="text-sm">${esc(t('term.shellDisabledFlag'))}</div>
            <div class="cmd-drawer">
              <div class="cmd-line">
                <code>${esc(flagCmd)}</code>
                <span id="term-flag-copy"></span>
              </div>
            </div>
            <div>
              <button type="button" class="btn btn-sm btn-primary" id="go-diag">${icon('terminal', 13)}<span>${esc(t('term.tabDiagnostics'))}</span></button>
            </div>
          </div>
        </div>
      `;
      body.querySelector('#term-flag-copy')?.replaceChildren(copyBtn(() => flagCmd, t('common.copy')));
      body.querySelector('#go-diag')?.addEventListener('click', () => {
        mode = 'diag';
        syncTabParam('diag');
        renderTab();
      });
      return;
    }

    if (!hasXtermReady()) {
      body.innerHTML = `
        <div class="card">
          <div class="card-head">
            <span class="badge warn">${esc(t('term.connecting'))}</span>
          </div>
          <div class="card-body stack-v">
            <div class="term-xterm-wrap"><div class="diff-empty">${esc(t('loading'))}</div></div>
          </div>
        </div>
      `;
      void ensureXtermLoaded().then((ok) => {
        if (ctx.scope.signal.aborted || mode !== 'pty' || seq !== renderSeq) return;
        mountPTY(body, ok, seq);
      });
      return;
    }
    mountPTY(body, true, seq);
  };

  const mountPTY = (body, hasXterm, seq) => {
    if (hasXterm) {
      body.innerHTML = `
        <div class="card">
          <div class="card-head">
            <div class="row">
              <span class="badge warn" id="pty-state">${esc(t('term.connecting'))}</span>
              <span class="text-xs subtle mono num" id="pty-dims"></span>
            </div>
            <div class="action-group">
              <button type="button" class="btn btn-sm btn-ghost" id="pty-clear">${esc(t('term.clearBtn'))}</button>
              <button type="button" class="btn btn-sm danger-soft-btn" id="pty-disconnect">${esc(t('term.disconnectBtn'))}</button>
              <button type="button" class="btn btn-sm btn-primary" id="pty-reconnect" hidden>${icon('refresh', 13)}<span>${esc(t('term.connectBtn'))}</span></button>
            </div>
          </div>
          <div class="card-body stack-v">
            <div class="term-xterm-wrap" id="pty-xterm"></div>
            <div class="text-xs subtle">${esc(t('term.rawKeyHint'))}</div>
          </div>
        </div>
      `;

      const stEl = body.querySelector('#pty-state');
      const dimsEl = body.querySelector('#pty-dims');
      const container = body.querySelector('#pty-xterm');
      const disconnectBtn = body.querySelector('#pty-disconnect');
      const reconnectBtn = body.querySelector('#pty-reconnect');

      const setStatus = (labelKey, kind) => {
        stEl.textContent = t(labelKey);
        stEl.className = `badge ${kind}`;
        const isActive = kind === 'ok' || kind === 'warn';
        if (disconnectBtn) disconnectBtn.hidden = !isActive;
        if (reconnectBtn) reconnectBtn.hidden = isActive;
      };

      const sendResize = () => {
        if (!term || !fitAddon) return;
        try { fitAddon.fit(); } catch { /* ignore */ }
        const { cols, rows } = clampResize(term.cols, term.rows);
        dimsEl.textContent = t('term.resizeActive', { cols, rows });
        if (ws && ws.readyState === WebSocket.OPEN) {
          ws.send(JSON.stringify({ type: 'resize', cols, rows }));
        }
      };

      const connectXterm = () => {
        if (ctx.scope.signal.aborted || seq !== renderSeq) return;
        disposePTY();
        container.replaceChildren();
        const inst = new window.Terminal({
          cursorBlink: true,
          convertEol: false,
          fontSize: 13,
          fontFamily: ptyFontFamily(),
          theme: ptyTheme(),
        });
        term = inst;
        liveTerms.add(inst);
        fitAddon = new window.FitAddon.FitAddon();
        inst.loadAddon(fitAddon);
        inst.open(container);
        try { fitAddon.fit(); } catch { /* ignore */ }
        const initDims = clampResize(inst.cols, inst.rows);
        dimsEl.textContent = t('term.resizeActive', { cols: initDims.cols, rows: initDims.rows });

        setStatus('term.connecting', 'warn');
        const url = `${terminalWSURL()}?cols=${initDims.cols}&rows=${initDims.rows}`;
        const sock = new WebSocket(url);
        ws = sock;
        sock.binaryType = 'arraybuffer';

        sock.onopen = () => {
          if (ctx.scope.signal.aborted || ws !== sock) return;
          setStatus('term.connected', 'ok');
          sendResize();
          inst.focus();
        };
        sock.onmessage = (ev) => {
          if (ctx.scope.signal.aborted || ws !== sock) return;
          if (ev.data instanceof ArrayBuffer) {
            inst.write(new Uint8Array(ev.data));
            return;
          }
          const str = String(ev.data || '');
          if (str.startsWith('{')) {
            try {
              const msg = JSON.parse(str);
              if (msg.type === 'ready') {
                setStatus('term.connected', 'ok');
                return;
              }
              if (msg.type === 'error') {
                inst.writeln(`\r\n[ERROR] ${msg.message || ''}`);
                setStatus('term.disconnected', 'danger');
                return;
              }
            } catch { /* fall through */ }
          }
          inst.write(str);
        };
        sock.onclose = () => {
          if (ctx.scope.signal.aborted || ws !== sock) return;
          setStatus('term.closed', 'danger');
        };
        sock.onerror = () => {
          if (ctx.scope.signal.aborted || ws !== sock) return;
          setStatus('term.disconnected', 'danger');
        };

        dataDisp = inst.onData((data) => {
          if (ws === sock && sock.readyState === WebSocket.OPEN) {
            sock.send(data);
          }
        });

        if (typeof ResizeObserver === 'function') {
          resizeObs = new ResizeObserver(() => sendResize());
          resizeObs.observe(container);
        }
      };

      // Keep terminal focus inside .term-xterm-wrap so app.js Ctrl+K guard protects shell shortcuts.
      container?.addEventListener('click', () => { term?.focus(); });
      body.querySelector('#pty-clear')?.addEventListener('click', () => { term?.clear(); term?.focus(); });
      disconnectBtn?.addEventListener('click', () => {
        if (ws) {
          try { ws.close(); } catch { /* ignore */ }
        }
        setStatus('term.disconnected', 'danger');
      });
      reconnectBtn?.addEventListener('click', connectXterm);
      connectXterm();
      return;
    }

    // Graceful fallback when vendored xterm.js is absent.
    body.innerHTML = `
      <div class="card">
        <div class="card-head">
          <span class="badge warn" id="pty-state">${esc(t('term.connecting'))}</span>
          <div class="action-group">
            <button type="button" class="btn btn-sm danger-soft-btn" id="pty-disconnect">${esc(t('term.disconnectBtn'))}</button>
            <button type="button" class="btn btn-sm btn-primary" id="pty-reconnect" hidden>${icon('refresh', 13)}<span>${esc(t('term.connectBtn'))}</span></button>
          </div>
        </div>
        <div class="card-body stack-v">
          <pre class="log-view log-min" id="pty-out"></pre>
          <div class="term-bar">
            <input class="input mono term-input" id="pty-in" placeholder="ls -la" autocomplete="off" />
            <button type="button" class="btn btn-primary" id="pty-send">${esc(t('terminalRun'))}</button>
          </div>
        </div>
      </div>
    `;

    const out = body.querySelector('#pty-out');
    const st = body.querySelector('#pty-state');
    const inp = body.querySelector('#pty-in');
    const disconnectBtn = body.querySelector('#pty-disconnect');
    const reconnectBtn = body.querySelector('#pty-reconnect');

    const setFallbackState = (labelKey, kind) => {
      st.textContent = t(labelKey);
      st.className = `badge ${kind}`;
      const isActive = kind === 'ok' || kind === 'warn';
      if (disconnectBtn) disconnectBtn.hidden = !isActive;
      if (reconnectBtn) reconnectBtn.hidden = isActive;
    };

    const connectFallback = () => {
      if (ctx.scope.signal.aborted || seq !== renderSeq) return;
      disposePTY();
      out.textContent = '';
      setFallbackState('term.connecting', 'warn');
      const sock = new WebSocket(terminalWSURL());
      ws = sock;
      sock.binaryType = 'arraybuffer';
      sock.onopen = () => {
        if (ctx.scope.signal.aborted || ws !== sock) return;
        setFallbackState('term.connected', 'ok');
      };
      sock.onmessage = (ev) => {
        if (ctx.scope.signal.aborted || ws !== sock) return;
        const text = ev.data instanceof ArrayBuffer ? new TextDecoder().decode(ev.data) : String(ev.data || '');
        out.appendChild(renderAnsiFragment(text));
        out.scrollTop = out.scrollHeight;
      };
      sock.onclose = () => {
        if (ctx.scope.signal.aborted || ws !== sock) return;
        setFallbackState('term.closed', 'danger');
      };
      sock.onerror = () => {
        if (ctx.scope.signal.aborted || ws !== sock) return;
        setFallbackState('term.disconnected', 'danger');
      };
    };

    const sendLine = () => {
      if (!ws || ws.readyState !== WebSocket.OPEN) return;
      ws.send(`${inp.value}\n`);
      inp.value = '';
    };
    body.querySelector('#pty-send')?.addEventListener('click', sendLine);
    disconnectBtn?.addEventListener('click', () => {
      if (ws) {
        try { ws.close(); } catch { /* ignore */ }
      }
      setFallbackState('term.disconnected', 'danger');
    });
    reconnectBtn?.addEventListener('click', connectFallback);
    inp?.addEventListener('keydown', (e) => { if (e.key === 'Enter') sendLine(); });
    connectFallback();
  };

  renderTab();
}
