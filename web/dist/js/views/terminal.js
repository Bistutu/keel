// View 10: Dual-Mode Terminal — Allow-listed diagnostic console + gated WebSocket PTY terminal.

import { keelAPI, terminalWSURL } from '../api.js';
import { esc, asArray, openModal, confirmDialog, toast, withBusy } from '../core/dom.js';
import { renderAnsiFragment } from '../core/ansi.js';
import { icon } from '../icons.js';
import { cardHead, tabsBar } from '../core/widgets.js';

const QUICK_CMDS = ['uptime', 'df -h', 'uname -a', 'whoami', 'ls -la', 'git status'];
const HIST_KEY = 'keel_term_hist';

export async function mount(el, ctx) {
  const t = ctx.t;
  const caps = await keelAPI.capabilities(ctx.scope.signal).catch(() => ({ allow_shell: false }));
  const allowShell = Boolean(caps?.allow_shell);
  let mode = allowShell && ctx.route.params?.mode === 'pty' ? 'pty' : 'diag';
  let ws = null;
  let history = [];
  try { history = JSON.parse(sessionStorage.getItem(HIST_KEY) || '[]'); } catch { history = []; }
  let histIdx = history.length;

  const closeWS = () => {
    if (ws) {
      ws.close();
      ws = null;
    }
  };
  ctx.scope.onCleanup(closeWS);

  const render = () => {
    closeWS();
    el.innerHTML = `<div class="card">
      ${cardHead({
        title: t('terminalTitle'),
        actionsHTML: `<span class="badge ${allowShell ? 'warn' : 'accent'}">${esc(t(allowShell ? 'terminalFullShell' : 'terminalAllowList'))}</span>`,
      })}
      ${tabsBar(
        [
          { id: 'diag', label: t('terminalAllowList'), icon: 'terminal' },
          { id: 'pty', label: 'PTY WebSocket', icon: 'code', badge: allowShell ? 'ON' : 'OFF', badgeKind: allowShell ? 'ok' : '' },
        ],
        mode,
        'term-tabs'
      )}
      <div class="card-body" id="term-body"></div>
    </div>`;
    el.querySelectorAll('#term-tabs .tab-btn').forEach((b) =>
      b.addEventListener('click', () => { mode = b.dataset.tab; render(); })
    );
    const body = el.querySelector('#term-body');
    if (mode === 'pty') renderPTY(body);
    else renderDiag(body);
  };

  const renderDiag = async (body) => {
    const snippets = asArray(await keelAPI.terminalSnippets(ctx.scope.signal).catch(() => []));
    body.innerHTML = `<div class="stack-v">
      <div class="row">
        ${QUICK_CMDS.map((c) => `<button type="button" class="btn btn-sm" data-quick="${esc(c)}">${esc(c)}</button>`).join('')}
        <span class="spacer"></span>
        <button type="button" class="btn btn-sm" id="snp-add">${icon('plus', 12)}<span>${esc(t('termSnippetAdd'))}</span></button>
        <button type="button" class="btn btn-sm btn-ghost" id="diag-clear">${esc(t('logsClear'))}</button>
      </div>
      ${
        snippets.length > 0
          ? `<div class="row"><span class="text-xs subtle">${esc(t('termSnippetsTitle'))}:</span>${snippets
              .map(
                (sn) => `<span class="badge"><button type="button" class="crumb-btn" data-snp-cmd="${esc(sn.command)}" title="${esc(sn.command)}">${esc(sn.name)}</button><button type="button" class="crumb-btn" data-snp-del="${esc(sn.id)}" aria-label="${esc(t('delete'))}">×</button></span>`
              )
              .join('')}</div>`
          : ''
      }
      <div class="row">
        <input class="input mono toolbar-search w-full" id="diag-cmd" placeholder="${esc(t('terminalPlaceholder'))}" autocomplete="off" />
        <button type="button" class="btn btn-primary" id="diag-run">${esc(t('terminalRun'))}</button>
      </div>
      <pre class="log-view log-min" id="diag-out">$ ready.</pre>
    </div>`;

    const out = body.querySelector('#diag-out');
    const inp = body.querySelector('#diag-cmd');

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
          out.replaceChildren();
          const hdr = document.createTextNode(`$ ${res.command}  [${res.mode} · exit=${res.exit_code} · ${res.duration_ms}ms]\n\n`);
          out.appendChild(hdr);
          out.appendChild(renderAnsiFragment(res.output || ''));
        } catch (err) {
          out.textContent = `$ ${trimmed}\n[BLOCKED] ${err.message}`;
        }
      });
    };

    body.querySelectorAll('[data-quick]').forEach((b) =>
      b.addEventListener('click', () => { inp.value = b.dataset.quick; run(b.dataset.quick, b); })
    );
    body.querySelectorAll('[data-snp-cmd]').forEach((b) =>
      b.addEventListener('click', () => { inp.value = b.dataset.snpCmd; inp.focus(); })
    );
    body.querySelectorAll('[data-snp-del]').forEach((b) =>
      b.addEventListener('click', async () => {
        const ok = await confirmDialog({ title: t('delete'), message: t('confirmDeleteIrreversible'), danger: true });
        if (!ok) return;
        try { await keelAPI.deleteTerminalSnippet(b.dataset.snpDel); renderDiag(body); }
        catch (err) { toast(err.message, 'error'); }
      })
    );
    body.querySelector('#snp-add')?.addEventListener('click', () => {
      openModal({
        title: t('termSnippetAdd'),
        size: 'sm',
        bodyHTML: `
          <div class="field"><label for="sn-name">${esc(t('colName'))}</label><input class="input" id="sn-name" placeholder="Disk usage" /></div>
          <div class="field"><label for="sn-cmd">Command</label><input class="input mono" id="sn-cmd" value="${esc(inp.value.trim())}" placeholder="df -h" /></div>
        `,
        footerHTML: `<button type="button" class="btn btn-primary" id="sn-save">${esc(t('save'))}</button>`,
        onMount: (root, close) => {
          root.querySelector('#sn-save')?.addEventListener('click', (e) =>
            withBusy(e.currentTarget, async () => {
              try {
                await keelAPI.saveTerminalSnippet({
                  name: root.querySelector('#sn-name').value.trim(),
                  command: root.querySelector('#sn-cmd').value.trim(),
                });
                toast(t('save'), 'ok');
                close();
                renderDiag(body);
              } catch (err) { toast(err.message, 'error'); }
            })
          );
        },
      });
    });
    body.querySelector('#diag-run')?.addEventListener('click', (e) => run(inp.value, e.currentTarget));
    body.querySelector('#diag-clear')?.addEventListener('click', () => { out.textContent = '$ ready.'; });
    inp?.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') { run(inp.value, body.querySelector('#diag-run')); }
      else if (e.key === 'ArrowUp' && histIdx > 0) { e.preventDefault(); histIdx--; inp.value = history[histIdx] || ''; }
      else if (e.key === 'ArrowDown') { e.preventDefault(); histIdx = Math.min(history.length, histIdx + 1); inp.value = history[histIdx] || ''; }
    });
  };

  const renderPTY = (body) => {
    if (!allowShell) {
      body.innerHTML = `<div class="stack-v">
        <div class="auth-warning">${icon('lock', 15)}<span>${esc(t('terminalAllowList'))} — allow_shell=false.</span></div>
        <div><button type="button" class="btn btn-sm" id="go-sec">${esc(t('nav_settings'))}</button></div>
      </div>`;
      body.querySelector('#go-sec')?.addEventListener('click', () => ctx.navigate('settings'));
      return;
    }

    body.innerHTML = `<div class="stack-v">
      <div class="row-between">
        <span class="badge warn" id="pty-state">CONNECTING</span>
        <button type="button" class="btn btn-sm" id="pty-reconnect">${icon('refresh', 13)}<span>${esc(t('refresh'))}</span></button>
      </div>
      <pre class="log-view log-min" id="pty-out"></pre>
      <div class="row">
        <input class="input mono w-full" id="pty-in" placeholder="ls -la" autocomplete="off" />
        <button type="button" class="btn btn-primary" id="pty-send">Send</button>
      </div>
    </div>`;

    const out = body.querySelector('#pty-out');
    const st = body.querySelector('#pty-state');
    const inp = body.querySelector('#pty-in');

    const connect = () => {
      closeWS();
      out.textContent = '';
      st.textContent = 'CONNECTING';
      st.className = 'badge warn';
      ws = new WebSocket(terminalWSURL());
      ws.onopen = () => { st.textContent = 'CONNECTED'; st.className = 'badge ok'; };
      ws.onmessage = (ev) => {
        out.appendChild(renderAnsiFragment(String(ev.data || '')));
        out.scrollTop = out.scrollHeight;
      };
      ws.onclose = () => { st.textContent = 'CLOSED'; st.className = 'badge danger'; };
      ws.onerror = () => { st.textContent = 'ERROR'; st.className = 'badge danger'; };
    };

    const sendLine = () => {
      if (!ws || ws.readyState !== WebSocket.OPEN) return;
      ws.send(`${inp.value}\n`);
      inp.value = '';
    };
    body.querySelector('#pty-send')?.addEventListener('click', sendLine);
    body.querySelector('#pty-reconnect')?.addEventListener('click', connect);
    inp?.addEventListener('keydown', (e) => { if (e.key === 'Enter') sendLine(); });
    connect();
  };

  render();
}
