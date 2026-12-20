// View 15: Settings, Language/Theme, Backup Passphrase, Security/2FA, RBAC, API/MCP Tokens & Sessions.

import { keelAPI } from '../api.js';
import {
  esc,
  asArray,
  openModal,
  confirmDialog,
  toast,
  withBusy,
  formatTime,
  registerCopyPayload,
  bindCopyHandlers,
  copyBtn,
} from '../core/dom.js';
import { renderQRSvg } from '../core/qr.js';
import { syncTabParam } from '../core/router.js';
import { icon } from '../icons.js';
import { emptyState } from '../core/widgets.js';

const MCP_CLIENTS = [
  { id: 'claude-code', label: 'Claude Code' },
  { id: 'claude-desktop', label: 'Claude Desktop' },
  { id: 'cursor', label: 'Cursor' },
  { id: 'codex', label: 'Codex' },
  { id: 'antigravity', label: 'Antigravity' },
];

function sshTunnelCommand() {
  const port = location.port || (location.protocol === 'https:' ? '443' : '80');
  return `ssh -L ${port}:127.0.0.1:${port} user@server`;
}

function buildMCPConfigSnippet(client, tokenPlaceholder) {
  const tok = tokenPlaceholder || '$KEEL_MCP_TOKEN';
  const httpEntry = {
    url: `${location.origin}/mcp`,
    headers: { Authorization: `Bearer ${tok}` },
  };
  const stdioEntry = {
    command: 'keel',
    args: ['mcp', '--data', './data', '--scope', 'propose_only'],
  };
  if (client === 'codex') {
    return [
      '[mcp_servers.keel]',
      `url = "${location.origin}/mcp"`,
      `http_headers = { Authorization = "Bearer ${tok}" }`,
    ].join('\n');
  }
  return JSON.stringify(
    { mcpServers: { keel: client === 'claude-desktop' ? stdioEntry : httpEntry } },
    null,
    2
  );
}

function resolveThemeChoice(choice) {
  if (choice === 'system') {
    return window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  }
  return choice === 'light' ? 'light' : 'dark';
}

function applyThemeChoice(choice, store) {
  try { localStorage.setItem('keel_theme_pref', choice); } catch { /* ignore */ }
  const resolved = resolveThemeChoice(choice);
  try { localStorage.setItem('keel_theme', resolved); } catch { /* ignore */ }
  document.documentElement.dataset.theme = resolved;
  store.set({ theme: resolved });
  const btn = document.getElementById('btn-theme') || document.getElementById('auth-theme');
  if (btn) btn.innerHTML = icon(resolved === 'dark' ? 'sun' : 'moon', 15);
}

function roleLabel(role, t) {
  switch (role) {
    case 'admin': return t('set.roleAdmin');
    case 'operator': return t('set.roleOperator');
    case 'viewer': return t('set.roleViewer');
    default: return role || t('set.roleAdmin');
  }
}

export async function mount(el, ctx) {
  const t = ctx.t;
  const valid = ['general', 'security', 'tokens', 'sessions'];
  let tab = valid.includes(ctx.route.params?.tab) ? ctx.route.params.tab : 'general';

  const render = async () => {
    el.innerHTML = `
      <header class="page-header">
        <div>
          <h1 class="page-title">${esc(t('settingsTitle'))}</h1>
          <p class="page-subtitle">${esc(t('pageSub_settings'))}</p>
        </div>
      </header>
      <div class="tabs-underline" role="tablist" id="set-tabs">
        <button type="button" class="tab-btn${tab === 'general' ? ' active' : ''}" role="tab" aria-selected="${tab === 'general'}" data-tab="general">
          ${icon('settings', 14)}<span>${esc(t('tabGeneral'))}</span>
        </button>
        <button type="button" class="tab-btn${tab === 'security' ? ' active' : ''}" role="tab" aria-selected="${tab === 'security'}" data-tab="security">
          ${icon('security', 14)}<span>${esc(t('tabSecurity'))}</span>
        </button>
        <button type="button" class="tab-btn${tab === 'tokens' ? ' active' : ''}" role="tab" aria-selected="${tab === 'tokens'}" data-tab="tokens">
          ${icon('key', 14)}<span>${esc(t('tabTokens'))}</span>
        </button>
        <button type="button" class="tab-btn${tab === 'sessions' ? ' active' : ''}" role="tab" aria-selected="${tab === 'sessions'}" data-tab="sessions">
          ${icon('users', 14)}<span>${esc(t('tabSessions'))}</span>
        </button>
      </div>
      <div id="set-body" class="stack-v"></div>
    `;
    el.querySelectorAll('#set-tabs .tab-btn').forEach((b) =>
      b.addEventListener('click', () => {
        tab = b.dataset.tab;
        syncTabParam(tab);
        render();
      })
    );
    const body = el.querySelector('#set-body');
    if (tab === 'security') await renderSecurity(body, ctx, render);
    else if (tab === 'tokens') await renderTokens(body, ctx, render);
    else if (tab === 'sessions') await renderSessions(body, ctx, render);
    else await renderGeneral(body, ctx);
  };

  await render();
}

async function renderGeneral(body, ctx) {
  const t = ctx.t;
  const s = (await keelAPI.settings(ctx.scope.signal)) || {};
  const currentLang = ctx.lang() === 'en' ? 'en' : 'zh';
  let themePref = ctx.store.get('theme') || 'dark';
  try { themePref = localStorage.getItem('keel_theme_pref') || themePref; } catch { /* ignore */ }
  const tunnelCmd = sshTunnelCommand();

  body.innerHTML = `
    <div class="card">
      <div class="card-head">
        <div>
          <h2 class="card-title">${esc(t('set.generalTitle'))}</h2>
          <p class="card-sub">${esc(t('set.generalSub'))}</p>
        </div>
      </div>
      <div class="card-body stack-v">
        <div class="form-grid">
          <div class="field">
            <label for="set-lang">${esc(t('set.language'))}</label>
            <select class="select" id="set-lang">
              <option value="zh"${currentLang === 'zh' ? ' selected' : ''}>${esc('\u4e2d\u6587')}</option>
              <option value="en"${currentLang === 'en' ? ' selected' : ''}>English</option>
            </select>
          </div>
          <div class="field">
            <label for="set-theme">${esc(t('set.theme'))}</label>
            <select class="select" id="set-theme">
              <option value="light"${themePref === 'light' ? ' selected' : ''}>${esc(t('set.themeLight'))}</option>
              <option value="dark"${themePref === 'dark' ? ' selected' : ''}>${esc(t('set.themeDark'))}</option>
              <option value="system"${themePref === 'system' ? ' selected' : ''}>${esc(t('set.themeSystem'))}</option>
            </select>
          </div>
        </div>
        <div class="form-grid">
          <div class="field"><label for="set-name">${esc(t('setInstanceName'))}</label><input class="input" id="set-name" value="${esc(s.instance_name || '')}" /></div>
          <div class="field"><label for="set-proxy">${esc(t('setProxyEngine'))}</label><select class="select" id="set-proxy"><option value="caddy"${s.proxy_engine === 'caddy' ? ' selected' : ''}>Caddy</option><option value="nginx"${s.proxy_engine === 'nginx' ? ' selected' : ''}>Nginx</option></select></div>
        </div>
        <div class="form-row-3">
          <div class="field"><label for="set-dm">${esc(t('setDeadmanSec'))}</label><input class="input num" type="number" id="set-dm" value="${esc(s.deadman_seconds || 60)}" /></div>
          <div class="field"><label for="set-ttl">${esc(t('setSessionTTL'))}</label><input class="input num" type="number" id="set-ttl" value="${esc(s.session_ttl_minutes || 1440)}" /></div>
          <div class="field"><label for="set-idle">${esc(t('setSessionIdle'))}</label><input class="input num" type="number" id="set-idle" value="${esc(s.session_idle_minutes || 120)}" /></div>
        </div>
        <div class="form-grid">
          <div class="field"><label for="set-trusted">${esc(t('setTrustedProxies'))}</label><input class="input mono" id="set-trusted" value="${esc(asArray(s.trusted_proxies).join(', '))}" placeholder="127.0.0.1/32" /></div>
          <div class="field"><label for="set-roots">${esc(t('setFileRoots'))}</label><input class="input mono" id="set-roots" value="${esc(asArray(s.file_roots).join(', '))}" /></div>
        </div>
        <div class="field">
          <label for="set-bind">${esc(t('setBindAddr'))}</label>
          <input class="input mono" id="set-bind" value="${esc(s.bind_addr || location.host)}" readonly />
          <span class="text-xs subtle">${esc(t('set.restartNote'))}</span>
        </div>
        <label class="checkbox"><input type="checkbox" id="set-git"${s.git_sync ? ' checked' : ''} /> ${esc(t('setGitSync'))}</label>
        <div class="field">
          <div class="row-between">
            <label for="set-passphrase">${esc(t('set.backupPassphrase'))}</label>
            <span class="badge ${s.backup_passphrase_set ? 'ok' : 'warn'}">${esc(t(s.backup_passphrase_set ? 'set.backupPassphraseSet' : 'set.backupPassphraseUnset'))}</span>
          </div>
          <input class="input" type="password" id="set-passphrase" autocomplete="new-password" placeholder="${esc(t('set.backupPassphraseHint'))}" />
        </div>
        <div class="row">
          <button type="button" class="btn btn-primary" id="set-save">${esc(t('set.saveGeneral'))}</button>
        </div>
        <div class="cmd-drawer">
          <div class="cmd-line">
            <code>${esc(tunnelCmd)}</code>
            <span id="tunnel-copy-slot"></span>
          </div>
        </div>
      </div>
    </div>
  `;

  body.querySelector('#tunnel-copy-slot')?.replaceChildren(copyBtn(() => tunnelCmd, t('common.copy')));

  body.querySelector('#set-lang')?.addEventListener('change', (e) => {
    const next = e.target.value;
    if (next !== currentLang) {
      document.getElementById('btn-lang')?.click();
    }
  });

  body.querySelector('#set-theme')?.addEventListener('change', (e) => {
    applyThemeChoice(e.target.value, ctx.store);
  });

  body.querySelector('#set-save')?.addEventListener('click', (e) =>
    withBusy(e.currentTarget, async () => {
      try {
        const passVal = body.querySelector('#set-passphrase').value;
        const payload = {
          instance_name: body.querySelector('#set-name').value.trim(),
          proxy_engine: body.querySelector('#set-proxy').value,
          deadman_seconds: Number(body.querySelector('#set-dm').value) || 60,
          session_ttl_minutes: Number(body.querySelector('#set-ttl').value) || 1440,
          session_idle_minutes: Number(body.querySelector('#set-idle').value) || 120,
          trusted_proxies: body.querySelector('#set-trusted').value.split(',').map((x) => x.trim()).filter(Boolean),
          file_roots: body.querySelector('#set-roots').value.split(',').map((x) => x.trim()).filter(Boolean),
          git_sync: body.querySelector('#set-git').checked,
        };
        if (passVal) payload.backup_passphrase = passVal;
        await keelAPI.saveSettings(payload);
        toast(t('set.generalSaved'), 'ok');
        await renderGeneral(body, ctx);
      } catch (err) {
        toast(err.message, 'error');
      }
    })
  );
}

async function renderSecurity(body, ctx, reload) {
  const t = ctx.t;
  const auth = ctx.store.get('auth') || {};
  const users = asArray(await keelAPI.users(ctx.scope.signal).catch(() => []));

  body.innerHTML = `
    <div class="card">
      <div class="card-head">
        <div>
          <h2 class="card-title">${esc(t('set.securityTitle'))}</h2>
          <p class="card-sub">${esc(t('set.securitySub'))}</p>
        </div>
        <span class="badge ${auth.totp_enabled ? 'ok' : ''}">${esc(t(auth.totp_enabled ? 'set.totpEnabled' : 'set.totpDisabled'))}</span>
      </div>
      <div class="card-body">
        <div class="action-group">
          <button type="button" class="btn btn-primary btn-sm" id="totp-btn">${esc(t(auth.totp_enabled ? 'set.totpDisableBtn' : 'set.totpSetupBtn'))}</button>
          <button type="button" class="btn btn-sm" id="pwd-btn">${esc(t('changePassword'))}</button>
        </div>
      </div>
    </div>
    <div class="card">
      <div class="card-head">
        <h2 class="card-title">${esc(t('set.usersTitle'))}</h2>
        <button type="button" class="btn btn-sm btn-primary" id="usr-add">${icon('plus', 13)}<span>${esc(t('set.addUser'))}</span></button>
      </div>
      <div class="table-wrap is-cards"><table class="responsive-table">
        <thead><tr><th>${esc(t('set.userName'))}</th><th>${esc(t('set.userRole'))}</th><th>2FA</th><th></th></tr></thead>
        <tbody>${
          users.length === 0
            ? `<tr><td colspan="4" class="empty-cell">${emptyState({ iconName: 'security', title: auth.user || 'admin' })}</td></tr>`
            : users
                .map(
                  (u) => `<tr>
                    <td class="col-primary mono fw-500">${esc(u.username)}</td>
                    <td data-label="${esc(t('set.userRole'))}"><span class="badge accent">${esc(roleLabel(u.role, t))}</span></td>
                    <td data-label="2FA"><span class="badge ${u.totp_enabled ? 'ok' : ''}">${esc(t(u.totp_enabled ? 'common.on' : 'common.off'))}</span></td>
                    <td class="col-actions">${u.username !== auth.user ? `<button type="button" class="btn btn-sm danger-soft-btn" data-u-del="${esc(u.username)}">${esc(t('delete'))}</button>` : ''}</td>
                  </tr>`
                )
                .join('')
        }</tbody>
      </table></div>
    </div>
  `;

  body.querySelector('#pwd-btn')?.addEventListener('click', () => {
    openModal({
      title: t('changePassword'),
      size: 'sm',
      bodyHTML: `
        <div class="field"><label for="pw-cur">${esc(t('set.currentPassword'))}</label><input class="input" type="password" id="pw-cur" autocomplete="current-password" /></div>
        <div class="field"><label for="pw-new">${esc(t('set.newPassword'))}</label><input class="input" type="password" id="pw-new" minlength="8" autocomplete="new-password" /></div>
      `,
      footerHTML: `<button type="button" class="btn btn-primary" id="pw-go">${esc(t('save'))}</button>`,
      onMount: (root, close) => {
        root.querySelector('#pw-go')?.addEventListener('click', (e) =>
          withBusy(e.currentTarget, async () => {
            try {
              await keelAPI.changePassword({
                current_password: root.querySelector('#pw-cur').value,
                new_password: root.querySelector('#pw-new').value,
              });
              toast(t('common.saved'), 'ok');
              close();
            } catch (err) {
              toast(err.message, 'error');
            }
          })
        );
      },
    });
  });

  body.querySelector('#totp-btn')?.addEventListener('click', async () => {
    if (auth.totp_enabled) {
      openModal({
        title: t('totpDisableTitle'),
        size: 'sm',
        bodyHTML: `<div class="field"><label for="totp-off">${esc(t('set.totpCodeLabel'))}</label><input class="input mono" id="totp-off" inputmode="numeric" placeholder="000000" /></div>`,
        footerHTML: `<button type="button" class="btn btn-danger-solid" id="totp-off-go">${esc(t('confirm'))}</button>`,
        onMount: (root, close) => {
          root.querySelector('#totp-off-go')?.addEventListener('click', (e) =>
            withBusy(e.currentTarget, async () => {
              try {
                await keelAPI.totpDisable(root.querySelector('#totp-off').value.trim());
                ctx.store.set({ auth: { ...auth, totp_enabled: false } });
                toast(t('set.totpDisabled'), 'ok');
                close();
                reload();
              } catch (err) {
                toast(err.message, 'error');
              }
            })
          );
        },
      });
      return;
    }

    try {
      const setup = await keelAPI.totpSetup();
      const uri = setup.otpauth_url || setup.uri || '';
      const qrSVG = uri ? renderQRSvg(uri, { label: 'Keel TOTP QR' }) : null;
      const secretRef = registerCopyPayload(setup.secret || '');
      openModal({
        title: t('totpSetupTitle'),
        size: 'sm',
        bodyHTML: `<div class="stack-v">
          <div class="text-sm muted">${esc(t('totpScanHint'))}</div>
          ${qrSVG ? `<div class="qr-box">${qrSVG}</div>` : ''}
          <div class="cmd-drawer"><div class="cmd-line"><code>${esc(setup.secret || '')}</code><button type="button" class="btn btn-sm" data-copy-ref="${secretRef}">${esc(t('copy'))}</button></div></div>
          <div class="field"><label for="totp-code">${esc(t('set.totpCodeLabel'))}</label><input class="input mono" id="totp-code" inputmode="numeric" placeholder="${esc(t('set.totpCodeHint'))}" /></div>
        </div>`,
        footerHTML: `<button type="button" class="btn btn-primary" id="totp-verify">${esc(t('totpVerifyBtn'))}</button>`,
        onMount: (root, close) => {
          bindCopyHandlers(root);
          root.querySelector('#totp-verify')?.addEventListener('click', (e) =>
            withBusy(e.currentTarget, async () => {
              try {
                await keelAPI.totpVerify(root.querySelector('#totp-code').value.trim());
                ctx.store.set({ auth: { ...auth, totp_enabled: true } });
                toast(t('set.totpEnabled'), 'ok');
                close();
                reload();
              } catch (err) {
                toast(err.message, 'error');
              }
            })
          );
        },
      });
    } catch (err) {
      toast(err.message, 'error');
    }
  });

  body.querySelector('#usr-add')?.addEventListener('click', () => {
    openModal({
      title: t('set.addUser'),
      size: 'sm',
      bodyHTML: `
        <div class="field"><label for="nu-user">${esc(t('set.userName'))}</label><input class="input mono" id="nu-user" /></div>
        <div class="field"><label for="nu-pass">${esc(t('set.userPassword'))}</label><input class="input" type="password" id="nu-pass" minlength="8" /></div>
        <div class="field"><label for="nu-role">${esc(t('set.userRole'))}</label><select class="select" id="nu-role">
          <option value="viewer">${esc(t('set.roleViewer'))}</option>
          <option value="operator">${esc(t('set.roleOperator'))}</option>
          <option value="admin">${esc(t('set.roleAdmin'))}</option>
        </select></div>
      `,
      footerHTML: `<button type="button" class="btn btn-primary" id="nu-go">${esc(t('create'))}</button>`,
      onMount: (root, close) => {
        root.querySelector('#nu-go')?.addEventListener('click', (e) =>
          withBusy(e.currentTarget, async () => {
            try {
              await keelAPI.createUser({
                username: root.querySelector('#nu-user').value.trim(),
                password: root.querySelector('#nu-pass').value,
                role: root.querySelector('#nu-role').value,
              });
              toast(t('set.userCreated'), 'ok');
              close();
              reload();
            } catch (err) {
              toast(err.message, 'error');
            }
          })
        );
      },
    });
  });

  body.querySelectorAll('[data-u-del]').forEach((b) =>
    b.addEventListener('click', async () => {
      const ok = await confirmDialog({
        title: t('set.userDeleteConfirm', { name: b.dataset.uDel }),
        message: t('confirmDeleteIrreversible'),
        danger: true,
      });
      if (!ok) return;
      withBusy(b, async () => {
        try {
          await keelAPI.deleteUser(b.dataset.uDel);
          toast(t('set.userDeleted'), 'ok');
          reload();
        } catch (err) {
          toast(err.message, 'error');
        }
      });
    })
  );
}

async function renderTokens(body, ctx, reload) {
  const t = ctx.t;
  const tokens = asArray(await keelAPI.tokens(ctx.scope.signal));
  let mcpClient = 'claude-code';
  let mintedSecret = '';

  const renderPanel = () => {
    const snippet = buildMCPConfigSnippet(mcpClient, mintedSecret || t('plan.mcpTokenPlaceholder'));
    body.innerHTML = `
      <div class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">${esc(t('set.tokensTitle'))}</h2>
            <p class="card-sub">${esc(t('set.tokensSub'))}</p>
          </div>
        </div>
        <div class="card-body stack-v">
          <div class="toolbar">
            <input class="input toolbar-search" id="tk-name" placeholder="${esc(t('set.tokenName'))}" aria-label="${esc(t('set.tokenName'))}" />
            <select class="select toolbar-select" id="tk-scope" aria-label="${esc(t('set.tokenScope'))}">
              <option value="propose_only">propose_only</option>
              <option value="read_only">read_only</option>
              <option value="read_sensitive">read_sensitive</option>
              <option value="operator">operator</option>
            </select>
            <input class="input num toolbar-select" type="number" min="0" max="3650" id="tk-days" value="90" aria-label="${esc(t('set.tokenExpiryDays'))}" title="${esc(t('set.tokenExpiryHint'))}" />
            <button type="button" class="btn btn-primary btn-sm" id="tk-create">${icon('plus', 13)}<span>${esc(t('set.createToken'))}</span></button>
          </div>
          <div class="text-xs subtle">${esc(t('set.tokenExpiryHint'))}</div>
          <div class="table-wrap is-cards"><table class="responsive-table">
            <thead><tr>
              <th>${esc(t('set.tokenColName'))}</th>
              <th>${esc(t('set.tokenColPrefix'))}</th>
              <th>${esc(t('set.tokenColScope'))}</th>
              <th>${esc(t('set.tokenColExpires'))}</th>
              <th></th>
            </tr></thead>
            <tbody>${
              tokens.length === 0
                ? `<tr><td colspan="5" class="empty-cell">${emptyState({
                    iconName: 'key',
                    title: t('common.noData'),
                    actionHTML: `<button type="button" class="btn btn-primary btn-sm" id="tk-empty-create">${icon('plus', 13)}<span>${esc(t('set.createToken'))}</span></button>`,
                  })}</td></tr>`
                : tokens
                    .map(
                      (tk) => `<tr>
                        <td class="col-primary fw-500">${esc(tk.name)}</td>
                        <td class="mono text-xs" data-label="${esc(t('set.tokenColPrefix'))}">${esc(tk.prefix)}...</td>
                        <td data-label="${esc(t('set.tokenColScope'))}"><span class="badge accent">${esc(tk.scope)}</span></td>
                        <td class="num text-xs nowrap" data-label="${esc(t('set.tokenColExpires'))}">${tk.expires_at ? formatTime(tk.expires_at, ctx.lang()) : esc(t('common.none'))}</td>
                        <td class="col-actions"><button type="button" class="btn btn-sm danger-soft-btn" data-tk-del="${esc(tk.id)}" data-tk-name="${esc(tk.name)}">${esc(t('set.tokenRevoke'))}</button></td>
                      </tr>`
                    )
                    .join('')
            }</tbody>
          </table></div>
        </div>
      </div>

      <div class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">${esc(t('plan.mcpTitle'))}</h2>
            <p class="card-sub">${esc(t('plan.mcpSub'))}</p>
          </div>
          <div class="row">
            <span class="badge accent">${esc(t('plan.mcpToolsCount', { n: 20 }))}</span>
            <span class="badge">${esc(t('plan.mcpResourcesCount', { n: 13 }))}</span>
          </div>
        </div>
        <div class="card-body stack-v">
          <div class="tabs-underline" role="tablist" id="set-mcp-tabs">
            ${MCP_CLIENTS.map(
              (c) => `<button type="button" class="tab-btn${mcpClient === c.id ? ' active' : ''}" role="tab" aria-selected="${mcpClient === c.id}" data-client="${c.id}">${esc(c.label)}</button>`
            ).join('')}
          </div>
          <div class="row-between">
            <span class="text-xs muted">${esc(mintedSecret ? t('plan.mcpCreatedHint') : t('plan.mcpNoTokenHint'))}</span>
            <div class="action-group">
              <button type="button" class="btn btn-sm btn-primary" id="set-mcp-mint">${icon('key', 13)}<span>${esc(t('plan.mcpMintToken'))}</span></button>
              <span id="set-mcp-copy"></span>
            </div>
          </div>
          <pre class="code-block">${esc(snippet)}</pre>
        </div>
      </div>
    `;

    body.querySelector('#set-mcp-copy')?.replaceChildren(
      copyBtn(() => buildMCPConfigSnippet(mcpClient, mintedSecret || '$KEEL_MCP_TOKEN'), t('plan.mcpCopyConfig'))
    );

    body.querySelector('#tk-empty-create')?.addEventListener('click', () => {
      body.querySelector('#tk-name')?.focus();
    });

    body.querySelector('#tk-create')?.addEventListener('click', (e) =>
      withBusy(e.currentTarget, async () => {
        try {
          const days = Math.max(0, Math.min(3650, Number(body.querySelector('#tk-days').value) || 0));
          const res = await keelAPI.createToken({
            name: body.querySelector('#tk-name').value.trim(),
            scope: body.querySelector('#tk-scope').value,
            expires_in_days: days,
          });
          const ref = registerCopyPayload(res.secret || '');
          openModal({
            title: t('tokenCreatedTitle'),
            size: 'sm',
            bodyHTML: `<div class="stack-v"><pre class="code-block">${esc(res.secret)}</pre><button type="button" class="btn btn-primary" data-copy-ref="${ref}">${esc(t('copy'))}</button></div>`,
            onMount: (root) => bindCopyHandlers(root),
            onClose: () => reload(),
          });
        } catch (err) {
          toast(err.message, 'error');
        }
      })
    );

    body.querySelectorAll('[data-tk-del]').forEach((b) =>
      b.addEventListener('click', async () => {
        const ok = await confirmDialog({
          title: t('set.tokenRevokeConfirm', { name: b.dataset.tkName }),
          message: t('confirmDeleteIrreversible'),
          danger: true,
        });
        if (!ok) return;
        withBusy(b, async () => {
          try {
            await keelAPI.revokeToken(b.dataset.tkDel);
            toast(t('set.tokenRevoked'), 'ok');
            reload();
          } catch (err) {
            toast(err.message, 'error');
          }
        });
      })
    );

    body.querySelectorAll('#set-mcp-tabs .tab-btn').forEach((b) =>
      b.addEventListener('click', () => {
        mcpClient = b.dataset.client;
        renderPanel();
      })
    );

    body.querySelector('#set-mcp-mint')?.addEventListener('click', (e) =>
      withBusy(e.currentTarget, async () => {
        try {
          const res = await keelAPI.createToken({
            name: `${mcpClient}-mcp`,
            scope: 'propose_only',
            expires_in_days: 90,
          });
          mintedSecret = res.secret || '';
          toast(t('tokenCreatedTitle'), 'ok');
          renderPanel();
        } catch (err) {
          toast(err.message, 'error');
        }
      })
    );
  };

  renderPanel();
}

async function renderSessions(body, ctx, reload) {
  const t = ctx.t;
  const sessions = asArray(await keelAPI.sessions(ctx.scope.signal));
  body.innerHTML = `
    <div class="card">
      <div class="card-head">
        <div>
          <h2 class="card-title">${esc(t('set.sessionsTitle'))} (${sessions.length})</h2>
          <p class="card-sub">${esc(t('set.sessionsSub'))}</p>
        </div>
        <button type="button" class="btn btn-sm danger-soft-btn" id="ses-revoke-others">${esc(t('revokeOthers'))}</button>
      </div>
      <div class="table-wrap is-cards"><table class="responsive-table">
        <thead><tr>
          <th>ID</th>
          <th>${esc(t('set.userName'))}</th>
          <th>${esc(t('set.sessionColIP'))}</th>
          <th>${esc(t('set.sessionColLastSeen'))}</th>
          <th>${esc(t('set.tokenColExpires'))}</th>
          <th></th>
        </tr></thead>
        <tbody>${sessions
          .map(
            (s) => `<tr>
              <td class="col-primary mono text-xs">${esc(s.id)}</td>
              <td data-label="${esc(t('set.userName'))}">${esc(s.username)}</td>
              <td class="mono text-xs" data-label="${esc(t('set.sessionColIP'))}">${esc(s.ip || '-')}</td>
              <td class="num text-xs nowrap" data-label="${esc(t('set.sessionColLastSeen'))}">${formatTime(s.last_seen_at || s.created_at, ctx.lang())}</td>
              <td class="num text-xs nowrap" data-label="${esc(t('set.tokenColExpires'))}">${formatTime(s.expires_at, ctx.lang())}</td>
              <td class="col-actions">${s.current ? `<span class="badge ok">${esc(t('set.sessionCurrent'))}</span>` : `<button type="button" class="btn btn-sm danger-soft-btn" data-ses-del="${esc(s.id)}">${esc(t('set.tokenRevoke'))}</button>`}</td>
            </tr>`
          )
          .join('')}</tbody>
      </table></div>
    </div>
  `;

  body.querySelector('#ses-revoke-others')?.addEventListener('click', async (e) => {
    const ok = await confirmDialog({
      title: t('revokeOthers'),
      message: t('confirmDeleteIrreversible'),
      danger: true,
    });
    if (!ok) return;
    withBusy(e.currentTarget, async () => {
      try {
        await keelAPI.revokeOtherSessions();
        toast(t('set.sessionsOthersRevoked'), 'ok');
        reload();
      } catch (err) {
        toast(err.message, 'error');
      }
    });
  });

  body.querySelectorAll('[data-ses-del]').forEach((b) =>
    b.addEventListener('click', async () => {
      const ok = await confirmDialog({
        title: t('confirmDeleteTitle', { name: b.dataset.sesDel }),
        message: t('confirmDeleteIrreversible'),
        danger: true,
      });
      if (!ok) return;
      withBusy(b, async () => {
        try {
          await keelAPI.revokeSession(b.dataset.sesDel);
          toast(t('set.sessionRevoked'), 'ok');
          reload();
        } catch (err) {
          toast(err.message, 'error');
        }
      });
    })
  );
}
