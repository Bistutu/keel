// View 15: Settings, Security/2FA (pure-JS QR), Sessions, Multi-User RBAC & API/MCP Tokens.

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
} from '../core/dom.js';
import { renderQRSvg } from '../core/qr.js';
import { cardHead, tabsBar, emptyState } from '../core/widgets.js';

export async function mount(el, ctx) {
  const t = ctx.t;
  const valid = ['general', 'security', 'tokens', 'sessions'];
  let tab = valid.includes(ctx.route.params?.tab) ? ctx.route.params.tab : 'general';

  const render = async () => {
    el.innerHTML = `<div class="card">
      ${tabsBar(
        [
          { id: 'general', label: t('tabGeneral'), icon: 'settings' },
          { id: 'security', label: t('tabSecurity'), icon: 'security' },
          { id: 'tokens', label: t('tabTokens'), icon: 'key' },
          { id: 'sessions', label: t('tabSessions'), icon: 'users' },
        ],
        tab,
        'set-tabs'
      )}
      <div id="set-body"></div>
    </div>`;
    el.querySelectorAll('#set-tabs .tab-btn').forEach((b) =>
      b.addEventListener('click', () => { tab = b.dataset.tab; render(); })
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
  body.innerHTML = `
    ${cardHead({ title: t('tabGeneral') })}
    <div class="card-body stack-v">
      <div class="form-row">
        <div class="field"><label for="set-name">${esc(t('setInstanceName'))}</label><input class="input" id="set-name" value="${esc(s.instance_name || '')}" /></div>
        <div class="field"><label for="set-proxy">${esc(t('setProxyEngine'))}</label><select class="select" id="set-proxy"><option value="caddy"${s.proxy_engine === 'caddy' ? ' selected' : ''}>Caddy</option><option value="nginx"${s.proxy_engine === 'nginx' ? ' selected' : ''}>Nginx</option></select></div>
      </div>
      <div class="form-row-3">
        <div class="field"><label for="set-dm">${esc(t('setDeadmanSec'))}</label><input class="input num" type="number" id="set-dm" value="${esc(s.deadman_seconds || 60)}" /></div>
        <div class="field"><label for="set-ttl">${esc(t('setSessionTTL'))}</label><input class="input num" type="number" id="set-ttl" value="${esc(s.session_ttl_minutes || 1440)}" /></div>
        <div class="field"><label for="set-idle">${esc(t('setSessionIdle'))}</label><input class="input num" type="number" id="set-idle" value="${esc(s.session_idle_minutes || 120)}" /></div>
      </div>
      <div class="form-row">
        <div class="field"><label for="set-trusted">${esc(t('setTrustedProxies'))}</label><input class="input mono" id="set-trusted" value="${esc(asArray(s.trusted_proxies).join(', '))}" placeholder="127.0.0.1/32" /></div>
        <div class="field"><label for="set-roots">${esc(t('setFileRoots'))}</label><input class="input mono" id="set-roots" value="${esc(asArray(s.file_roots).join(', '))}" /></div>
      </div>
      <div class="field"><label>${esc(t('setBindAddr'))}</label><input class="input mono" value="${esc(s.bind_addr || '127.0.0.1:8090')}" readonly /></div>
      <label class="checkbox"><input type="checkbox" id="set-git"${s.git_sync ? ' checked' : ''} /> ${esc(t('setGitSync'))}</label>
      <div class="row">
        <button type="button" class="btn btn-primary" id="set-save">${esc(t('save'))}</button>
      </div>
      <div class="text-xs subtle mono">${esc(t('sshTunnelHint'))}</div>
    </div>
  `;

  body.querySelector('#set-save')?.addEventListener('click', (e) =>
    withBusy(e.currentTarget, async () => {
      try {
        await keelAPI.saveSettings({
          ...s,
          instance_name: body.querySelector('#set-name').value.trim(),
          proxy_engine: body.querySelector('#set-proxy').value,
          deadman_seconds: Number(body.querySelector('#set-dm').value) || 60,
          session_ttl_minutes: Number(body.querySelector('#set-ttl').value) || 1440,
          session_idle_minutes: Number(body.querySelector('#set-idle').value) || 120,
          trusted_proxies: body.querySelector('#set-trusted').value.split(',').map((x) => x.trim()).filter(Boolean),
          file_roots: body.querySelector('#set-roots').value.split(',').map((x) => x.trim()).filter(Boolean),
          git_sync: body.querySelector('#set-git').checked,
        });
        toast(t('save'), 'ok');
      } catch (err) { toast(err.message, 'error'); }
    })
  );
}

async function renderSecurity(body, ctx, reload) {
  const t = ctx.t;
  const auth = ctx.store.get('auth') || {};
  const users = asArray(await keelAPI.users(ctx.scope.signal).catch(() => []));

  body.innerHTML = `
    ${cardHead({ title: t('tabSecurity'), actionsHTML: `<span class="badge ${auth.totp_enabled ? 'ok' : ''}">${auth.totp_enabled ? '2FA ON' : '2FA OFF'}</span>` })}
    <div class="card-body stack-v">
      <div class="row">
        <button type="button" class="btn btn-primary btn-sm" id="totp-btn">${esc(auth.totp_enabled ? t('totpDisableTitle') : t('totpSetupTitle'))}</button>
        <button type="button" class="btn btn-sm" id="pwd-btn">${esc(t('changePassword'))}</button>
      </div>
      <div class="row-between mt-md">
        <h3 class="card-title">Users (RBAC)</h3>
        <button type="button" class="btn btn-sm" id="usr-add">${esc(t('create'))}</button>
      </div>
      <div class="table-wrap is-cards"><table class="responsive-table">
        <thead><tr><th>Username</th><th>Role</th><th>2FA</th><th></th></tr></thead>
        <tbody>${
          users.length === 0
            ? `<tr><td colspan="4" class="empty-cell">${emptyState({ iconName: 'security', title: auth.user || 'admin' })}</td></tr>`
            : users
                .map(
                  (u) => `<tr><td class="col-primary mono fw-500">${esc(u.username)}</td><td data-label="Role"><span class="badge accent">${esc(u.role || 'admin')}</span></td><td data-label="2FA">${u.totp_enabled ? '<span class="badge ok">ON</span>' : '<span class="badge">OFF</span>'}</td><td class="col-actions">${u.username !== auth.user ? `<button type="button" class="btn btn-sm btn-danger" data-u-del="${esc(u.username)}">${esc(t('delete'))}</button>` : ''}</td></tr>`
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
      bodyHTML: `<div class="field"><label>Current Password</label><input class="input" type="password" id="pw-cur" autocomplete="current-password" /></div><div class="field"><label>New Password</label><input class="input" type="password" id="pw-new" minlength="8" autocomplete="new-password" /></div>`,
      footerHTML: `<button type="button" class="btn btn-primary" id="pw-go">${esc(t('save'))}</button>`,
      onMount: (root, close) => {
        root.querySelector('#pw-go')?.addEventListener('click', (e) =>
          withBusy(e.currentTarget, async () => {
            try {
              await keelAPI.changePassword({ current_password: root.querySelector('#pw-cur').value, new_password: root.querySelector('#pw-new').value });
              toast(t('save'), 'ok');
              close();
            } catch (err) { toast(err.message, 'error'); }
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
        bodyHTML: `<div class="field"><label>TOTP Code</label><input class="input mono" id="totp-off" inputmode="numeric" placeholder="000000" /></div>`,
        footerHTML: `<button type="button" class="btn btn-danger-solid" id="totp-off-go">${esc(t('confirm'))}</button>`,
        onMount: (root, close) => {
          root.querySelector('#totp-off-go')?.addEventListener('click', (e) =>
            withBusy(e.currentTarget, async () => {
              try {
                await keelAPI.totpDisable(root.querySelector('#totp-off').value.trim());
                ctx.store.set({ auth: { ...auth, totp_enabled: false } });
                toast('2FA OFF', 'ok');
                close();
                reload();
              } catch (err) { toast(err.message, 'error'); }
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
          <div class="field"><label>6-digit Code</label><input class="input mono" id="totp-code" inputmode="numeric" placeholder="123456" /></div>
        </div>`,
        footerHTML: `<button type="button" class="btn btn-primary" id="totp-verify">${esc(t('totpVerifyBtn'))}</button>`,
        onMount: (root, close) => {
          bindCopyHandlers(root);
          root.querySelector('#totp-verify')?.addEventListener('click', (e) =>
            withBusy(e.currentTarget, async () => {
              try {
                await keelAPI.totpVerify(root.querySelector('#totp-code').value.trim());
                ctx.store.set({ auth: { ...auth, totp_enabled: true } });
                toast('2FA ON', 'ok');
                close();
                reload();
              } catch (err) { toast(err.message, 'error'); }
            })
          );
        },
      });
    } catch (err) { toast(err.message, 'error'); }
  });

  body.querySelector('#usr-add')?.addEventListener('click', () => {
    openModal({
      title: 'Create User',
      size: 'sm',
      bodyHTML: `
        <div class="field"><label>Username</label><input class="input mono" id="nu-user" /></div>
        <div class="field"><label>Password</label><input class="input" type="password" id="nu-pass" minlength="8" /></div>
        <div class="field"><label>Role</label><select class="select" id="nu-role"><option value="viewer">viewer</option><option value="operator">operator</option><option value="admin">admin</option></select></div>
      `,
      footerHTML: `<button type="button" class="btn btn-primary" id="nu-go">${esc(t('create'))}</button>`,
      onMount: (root, close) => {
        root.querySelector('#nu-go')?.addEventListener('click', (e) =>
          withBusy(e.currentTarget, async () => {
            try {
              await keelAPI.createUser({ username: root.querySelector('#nu-user').value.trim(), password: root.querySelector('#nu-pass').value, role: root.querySelector('#nu-role').value });
              toast(t('create'), 'ok');
              close();
              reload();
            } catch (err) { toast(err.message, 'error'); }
          })
        );
      },
    });
  });

  body.querySelectorAll('[data-u-del]').forEach((b) =>
    b.addEventListener('click', async () => {
      const ok = await confirmDialog({ title: t('confirmDeleteTitle', { name: b.dataset.uDel }), message: t('confirmDeleteIrreversible'), danger: true });
      if (!ok) return;
      withBusy(b, async () => {
        try { await keelAPI.deleteUser(b.dataset.uDel); toast(t('delete'), 'ok'); reload(); }
        catch (err) { toast(err.message, 'error'); }
      });
    })
  );
}

async function renderTokens(body, ctx, reload) {
  const t = ctx.t;
  const tokens = asArray(await keelAPI.tokens(ctx.scope.signal));
  const stdio = JSON.stringify({ mcpServers: { keel: { command: 'keel', args: ['mcp', '--data', './data', '--scope', 'propose_only'] } } }, null, 2);
  const http = JSON.stringify({ mcpServers: { keel: { url: `${location.origin}/mcp`, headers: { Authorization: 'Bearer $KEEL_MCP_TOKEN' } } } }, null, 2);

  body.innerHTML = `
    ${cardHead({ title: t('tabTokens') })}
    <div class="card-body stack-v">
      <div class="toolbar">
        <input class="input toolbar-search" id="tk-name" placeholder="claude-code" />
        <select class="select toolbar-select" id="tk-scope">
          <option value="propose_only">propose_only</option>
          <option value="read_only">read_only</option>
          <option value="read_sensitive">read_sensitive</option>
          <option value="operator">operator</option>
        </select>
        <select class="select toolbar-select" id="tk-ttl">
          <option value="0">Never expire</option>
          <option value="168">7d</option>
          <option value="720">30d</option>
          <option value="2160">90d</option>
        </select>
        <button type="button" class="btn btn-primary btn-sm" id="tk-create">${esc(t('create'))}</button>
      </div>
      <div class="table-wrap is-cards"><table class="responsive-table">
        <thead><tr><th>Name</th><th>Prefix</th><th>Scope</th><th>Expires</th><th></th></tr></thead>
        <tbody>${
          tokens.length === 0
            ? `<tr><td colspan="5" class="empty-cell">${emptyState({ iconName: 'key', title: t('noResults') })}</td></tr>`
            : tokens.map((tk) => `<tr><td class="col-primary fw-500">${esc(tk.name)}</td><td class="mono text-xs" data-label="Prefix">${esc(tk.prefix)}...</td><td data-label="Scope"><span class="badge accent">${esc(tk.scope)}</span></td><td class="num text-xs nowrap" data-label="Expires">${tk.expires_at ? formatTime(tk.expires_at, ctx.lang()) : '-'}</td><td class="col-actions"><button type="button" class="btn btn-sm btn-danger" data-tk-del="${esc(tk.id)}" data-tk-name="${esc(tk.name)}">${esc(t('delete'))}</button></td></tr>`).join('')
        }</tbody>
      </table></div>
      <div class="grid-2 mt-md">
        <div><div class="text-xs bold subtle mb-md">MCP stdio</div><pre class="code-block">${esc(stdio)}</pre></div>
        <div><div class="text-xs bold subtle mb-md">MCP HTTP ($KEEL_MCP_TOKEN)</div><pre class="code-block">${esc(http)}</pre></div>
      </div>
    </div>
  `;

  body.querySelector('#tk-create')?.addEventListener('click', (e) =>
    withBusy(e.currentTarget, async () => {
      try {
        const res = await keelAPI.createToken({
          name: body.querySelector('#tk-name').value.trim(),
          scope: body.querySelector('#tk-scope').value,
          ttl_hours: Number(body.querySelector('#tk-ttl').value) || 0,
        });
        const ref = registerCopyPayload(res.secret || '');
        openModal({
          title: t('tokenCreatedTitle'),
          size: 'sm',
          bodyHTML: `<div class="stack-v"><pre class="code-block">${esc(res.secret)}</pre><button type="button" class="btn btn-primary" data-copy-ref="${ref}">${esc(t('copy'))}</button></div>`,
          onClose: () => reload(),
        });
      } catch (err) { toast(err.message, 'error'); }
    })
  );

  body.querySelectorAll('[data-tk-del]').forEach((b) =>
    b.addEventListener('click', async () => {
      const ok = await confirmDialog({ title: t('confirmDeleteTitle', { name: b.dataset.tkName }), message: t('confirmDeleteIrreversible'), danger: true });
      if (!ok) return;
      withBusy(b, async () => {
        try { await keelAPI.revokeToken(b.dataset.tkDel); toast(t('delete'), 'ok'); reload(); }
        catch (err) { toast(err.message, 'error'); }
      });
    })
  );
}

async function renderSessions(body, ctx, reload) {
  const t = ctx.t;
  const sessions = asArray(await keelAPI.sessions(ctx.scope.signal));
  body.innerHTML = `
    ${cardHead({
      title: `${t('activeSessions')} (${sessions.length})`,
      actionsHTML: `<button type="button" class="btn btn-sm btn-danger" id="ses-revoke-others">${esc(t('revokeOthers'))}</button>`,
    })}
    <div class="table-wrap is-cards"><table class="responsive-table">
      <thead><tr><th>ID</th><th>User</th><th>IP</th><th>Created</th><th>Expires</th><th></th></tr></thead>
      <tbody>${sessions
        .map(
          (s) => `<tr>
            <td class="col-primary mono text-xs">${esc(s.id)}</td>
            <td data-label="User">${esc(s.username)}</td>
            <td class="mono text-xs" data-label="IP">${esc(s.ip || '-')}</td>
            <td class="num text-xs nowrap" data-label="Created">${formatTime(s.created_at, ctx.lang())}</td>
            <td class="num text-xs nowrap" data-label="Expires">${formatTime(s.expires_at, ctx.lang())}</td>
            <td class="col-actions">${s.current ? '<span class="badge ok">current</span>' : `<button type="button" class="btn btn-sm btn-danger" data-ses-del="${esc(s.id)}">${esc(t('delete'))}</button>`}</td>
          </tr>`
        )
        .join('')}</tbody>
    </table></div>
  `;

  body.querySelector('#ses-revoke-others')?.addEventListener('click', async (e) => {
    const ok = await confirmDialog({ title: t('revokeOthers'), message: t('confirmDeleteIrreversible'), danger: true });
    if (!ok) return;
    withBusy(e.currentTarget, async () => {
      try { await keelAPI.revokeOtherSessions(); toast('OK', 'ok'); reload(); }
      catch (err) { toast(err.message, 'error'); }
    });
  });

  body.querySelectorAll('[data-ses-del]').forEach((b) =>
    b.addEventListener('click', async () => {
      const ok = await confirmDialog({ title: t('confirmDeleteTitle', { name: b.dataset.sesDel }), message: t('confirmDeleteIrreversible'), danger: true });
      if (!ok) return;
      withBusy(b, async () => {
        try { await keelAPI.revokeSession(b.dataset.sesDel); toast(t('delete'), 'ok'); reload(); }
        catch (err) { toast(err.message, 'error'); }
      });
    })
  );
}
