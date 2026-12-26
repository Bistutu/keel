// View 15: Settings, Language/Theme, Backup Passphrase, Security/2FA, RBAC, API/MCP Tokens & Sessions.

import { keelAPI } from '../api.js';
import {
  esc,
  asArray,
  openModal,
  formModal,
  confirmDialog,
  toast,
  withBusy,
  formatTime,
  registerCopyPayload,
  bindCopyHandlers,
  copyBtn,
  useUnsavedGuard,
  wireTablist,
  setFieldError,
} from '../core/dom.js';
import { renderQRSvg } from '../core/qr.js';
import { syncTabParam } from '../core/router.js';
import { icon } from '../icons.js';
import { emptyState, errorCard, skeletonView, mountMCPConnectCard } from '../core/widgets.js';

function sshTunnelCommand() {
  const port = location.port || (location.protocol === 'https:' ? '443' : '80');
  return `ssh -L ${port}:127.0.0.1:${port} user@server`;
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
  let tabGen = 0;
  let skelTimer = null;
  let tabIsDirty = () => false;

  const setDirtyChecker = (fn) => {
    tabIsDirty = typeof fn === 'function' ? fn : () => false;
  };
  const clearSkelTimer = () => {
    if (skelTimer !== null) {
      clearTimeout(skelTimer);
      skelTimer = null;
    }
  };

  const unsavedGuard = useUnsavedGuard(() => tabIsDirty());

  const onThemeChange = (e) => {
    const sel = el.querySelector('#set-theme');
    if (!sel) return;
    const nextPref = e?.detail?.pref || ctx.store.get('themePref') || 'system';
    if (sel.value !== nextPref) sel.value = nextPref;
  };
  if (typeof window !== 'undefined') {
    window.addEventListener('keel:theme-change', onThemeChange);
  }
  ctx.scope.onCleanup(() => {
    clearSkelTimer();
    tabIsDirty = () => false;
    unsavedGuard.dispose();
    if (typeof window !== 'undefined') {
      window.removeEventListener('keel:theme-change', onThemeChange);
    }
  });

  const tabDefs = [
    { id: 'general', label: t('tabGeneral'), icon: 'settings' },
    { id: 'security', label: t('tabSecurity'), icon: 'security' },
    { id: 'tokens', label: t('tabTokens'), icon: 'key' },
    { id: 'sessions', label: t('tabSessions'), icon: 'users' },
  ];

  el.innerHTML = `
    <header class="page-header">
      <div>
        <h1 class="page-title">${esc(t('settingsTitle'))}</h1>
        <p class="page-subtitle">${esc(t('pageSub_settings'))}</p>
      </div>
    </header>
    <div class="tabs-underline" role="tablist" id="set-tabs">
      ${tabDefs
        .map((d) => {
          const on = d.id === tab;
          return `<button type="button" class="tab-btn${on ? ' active' : ''}" role="tab" aria-selected="${on ? 'true' : 'false'}" tabindex="${on ? '0' : '-1'}" aria-controls="set-body" data-tab="${esc(d.id)}" data-text="${esc(d.label)}">${icon(d.icon, 14)}<span>${esc(d.label)}</span></button>`;
        })
        .join('')}
    </div>
    <div id="set-body" class="stack-v" role="tabpanel"></div>
  `;

  const tabsEl = el.querySelector('#set-tabs');
  const body = el.querySelector('#set-body');

  const renderTabError = (err) => {
    if (!body) return;
    body.innerHTML = errorCard({
      message: err?.message || t('common.error'),
      code: err?.code || 'ERROR',
      retryLabel: t('common.retry'),
    });
    body.querySelector('[data-retry-view]')?.addEventListener('click', () => renderTab());
  };

  const renderTab = async () => {
    const myGen = ++tabGen;
    const isStale = () => myGen !== tabGen || ctx.scope.signal.aborted;
    clearSkelTimer();
    setDirtyChecker(() => false);
    tabCtl.sync(tab);

    if (body) {
      const skelKind = tab === 'tokens' || tab === 'sessions' ? 'table' : 'cards';
      skelTimer = setTimeout(() => {
        skelTimer = null;
        if (!isStale()) body.innerHTML = skeletonView(skelKind);
      }, 140);
    }

    const reload = () => renderTab();
    try {
      if (tab === 'security') await renderSecurity(body, ctx, reload, isStale, clearSkelTimer);
      else if (tab === 'tokens') await renderTokens(body, ctx, reload, isStale, clearSkelTimer);
      else if (tab === 'sessions') await renderSessions(body, ctx, reload, isStale, clearSkelTimer);
      else await renderGeneral(body, ctx, isStale, setDirtyChecker, clearSkelTimer);
    } catch (err) {
      if (err?.name === 'AbortError' || isStale()) return;
      clearSkelTimer();
      renderTabError(err);
    } finally {
      if (myGen === tabGen) clearSkelTimer();
    }
  };

  const tabCtl = wireTablist(
    tabsEl,
    async (rawNext) => {
      const nextTab = valid.includes(rawNext) ? rawNext : 'general';
      if (nextTab === tab) {
        tabCtl.sync(tab);
        return;
      }
      if (tabIsDirty()) {
        const ok = await confirmDialog({
          title: t('common.unsavedChanges'),
          message: t('common.discardLeave'),
          confirmLabel: t('common.discardBtn'),
          danger: true,
        });
        if (!ok || ctx.scope.signal.aborted) {
          tabCtl.sync(tab);
          return;
        }
      }
      tab = nextTab;
      syncTabParam(tab);
      await renderTab();
    },
    { scope: ctx.scope }
  );

  await renderTab();
}

async function renderGeneral(body, ctx, isStale = () => false, setDirtyChecker = () => {}, clearSkelTimer = () => {}) {
  const t = ctx.t;
  const s = (await keelAPI.settings(ctx.scope.signal)) || {};
  if (isStale()) return;
  clearSkelTimer();

  const currentLang = ctx.lang() === 'en' ? 'en' : 'zh';
  let themePref = ctx.store.get('themePref') || '';
  if (themePref !== 'light' && themePref !== 'dark' && themePref !== 'system') {
    try { themePref = localStorage.getItem('keel_theme_pref') || ''; } catch { /* ignore */ }
  }
  if (themePref !== 'light' && themePref !== 'dark' && themePref !== 'system') {
    themePref = ctx.store.get('theme') || 'system';
  }
  const tunnelCmd = sshTunnelCommand();

  body.innerHTML = `
    <div class="card">
      <div class="card-body">
        <div class="settings-form" id="set-general-form">
          <div class="settings-section">
            <div class="settings-row">
              <div class="settings-row-info">
                <label class="fw-500" for="set-lang">${esc(t('set.language'))}</label>
                <span class="text-xs subtle">${esc(t('langSwitchLabel'))}</span>
              </div>
              <div class="settings-row-control">
                <select class="select" id="set-lang">
                  <option value="zh"${currentLang === 'zh' ? ' selected' : ''}>${esc('\u4e2d\u6587')}</option>
                  <option value="en"${currentLang === 'en' ? ' selected' : ''}>English</option>
                </select>
              </div>
            </div>
            <div class="settings-row">
              <div class="settings-row-info">
                <label class="fw-500" for="set-theme">${esc(t('set.theme'))}</label>
                <span class="text-xs subtle">${esc(t('ariaToggleTheme'))}</span>
              </div>
              <div class="settings-row-control">
                <select class="select" id="set-theme">
                  <option value="light"${themePref === 'light' ? ' selected' : ''}>${esc(t('set.themeLight'))}</option>
                  <option value="dark"${themePref === 'dark' ? ' selected' : ''}>${esc(t('set.themeDark'))}</option>
                  <option value="system"${themePref === 'system' ? ' selected' : ''}>${esc(t('set.themeSystem'))}</option>
                </select>
              </div>
            </div>
          </div>

          <div class="settings-section">
            <p class="card-sub">${esc(t('set.generalSub'))}</p>
            <div class="settings-grid">
              <div class="field"><label for="set-name">${esc(t('setInstanceName'))}</label><input class="input" id="set-name" value="${esc(s.instance_name || '')}" /></div>
              <div class="field"><label for="set-proxy">${esc(t('setProxyEngine'))}</label><select class="select" id="set-proxy"><option value="caddy"${s.proxy_engine === 'caddy' ? ' selected' : ''}>Caddy</option><option value="nginx"${s.proxy_engine === 'nginx' ? ' selected' : ''}>Nginx</option></select></div>
            </div>
            <div class="form-row-3">
              <div class="field"><label for="set-dm">${esc(t('setDeadmanSec'))}</label><input class="input num" type="number" min="10" id="set-dm" value="${esc(s.deadman_seconds || 60)}" /></div>
              <div class="field"><label for="set-ttl">${esc(t('setSessionTTL'))}</label><input class="input num" type="number" min="5" id="set-ttl" value="${esc(s.session_ttl_minutes || 1440)}" /></div>
              <div class="field"><label for="set-idle">${esc(t('setSessionIdle'))}</label><input class="input num" type="number" min="5" id="set-idle" value="${esc(s.session_idle_minutes || 120)}" /></div>
            </div>
            <div class="settings-grid">
              <div class="field"><label for="set-trusted">${esc(t('setTrustedProxies'))}</label><input class="input mono num" id="set-trusted" value="${esc(asArray(s.trusted_proxies).join(', '))}" placeholder="127.0.0.1/32" /></div>
              <div class="field"><label for="set-roots">${esc(t('setFileRoots'))}</label><input class="input mono" id="set-roots" value="${esc(asArray(s.file_roots).join(', '))}" /></div>
            </div>
            <div class="field">
              <label for="set-bind">${esc(t('setBindAddr'))}</label>
              <input class="input mono num" id="set-bind" value="${esc(s.bind_addr || location.host)}" readonly />
              <span class="text-xs subtle">${esc(t('set.restartNote'))}</span>
            </div>
            <label class="checkbox"><input type="checkbox" id="set-git"${s.git_sync ? ' checked' : ''} /> ${esc(t('setGitSync'))}</label>
          </div>

          <div class="settings-section">
            <div class="field">
              <div class="row-between">
                <label for="set-passphrase">${esc(t('set.backupPassphrase'))}</label>
                <span class="badge ${s.backup_passphrase_set ? 'ok' : 'warn'}" id="set-pass-badge">${esc(t(s.backup_passphrase_set ? 'set.backupPassphraseSet' : 'set.backupPassphraseUnset'))}</span>
              </div>
              <input class="input" type="password" id="set-passphrase" autocomplete="new-password" placeholder="${esc(t('set.backupPassphraseHint'))}" />
            </div>
          </div>

          <div class="row-between">
            <span class="badge warn" id="set-dirty-badge" hidden>${esc(t('common.unsavedChanges'))}</span>
            <div class="action-group">
              <button type="button" class="btn btn-ghost" id="set-discard" hidden>${esc(t('discardChanges'))}</button>
              <button type="button" class="btn btn-primary" id="set-save">${esc(t('set.saveGeneral'))}</button>
            </div>
          </div>

          <div class="cmd-drawer">
            <div class="cmd-line">
              <code>${esc(tunnelCmd)}</code>
              <span id="tunnel-copy-slot"></span>
            </div>
          </div>
        </div>
      </div>
    </div>
  `;

  body.querySelector('#tunnel-copy-slot')?.replaceChildren(copyBtn(() => tunnelCmd, t('common.copy')));

  const readGeneralState = () => ({
    instance_name: body.querySelector('#set-name')?.value.trim() || '',
    proxy_engine: body.querySelector('#set-proxy')?.value || 'caddy',
    deadman_seconds: Number(body.querySelector('#set-dm')?.value) || 60,
    session_ttl_minutes: Number(body.querySelector('#set-ttl')?.value) || 1440,
    session_idle_minutes: Number(body.querySelector('#set-idle')?.value) || 120,
    trusted_proxies: (body.querySelector('#set-trusted')?.value || '').split(',').map((x) => x.trim()).filter(Boolean),
    file_roots: (body.querySelector('#set-roots')?.value || '').split(',').map((x) => x.trim()).filter(Boolean),
    git_sync: Boolean(body.querySelector('#set-git')?.checked),
    backup_passphrase: body.querySelector('#set-passphrase')?.value || '',
  });

  let savedSnap = JSON.stringify(readGeneralState());
  const isGeneralDirty = () => JSON.stringify(readGeneralState()) !== savedSnap;
  setDirtyChecker(isGeneralDirty);

  const syncDirtyUI = () => {
    const dirty = isGeneralDirty();
    const badge = body.querySelector('#set-dirty-badge');
    if (badge) badge.hidden = !dirty;
    const discardBtn = body.querySelector('#set-discard');
    if (discardBtn) discardBtn.hidden = !dirty;
  };

  for (const sel of ['#set-name', '#set-proxy', '#set-dm', '#set-ttl', '#set-idle', '#set-trusted', '#set-roots', '#set-git', '#set-passphrase']) {
    const node = body.querySelector(sel);
    node?.addEventListener('input', syncDirtyUI);
    node?.addEventListener('change', syncDirtyUI);
  }

  body.querySelector('#set-discard')?.addEventListener('click', () => {
    const setVal = (id, val) => { const n = body.querySelector(id); if (n) n.value = val; };
    setVal('#set-name', s.instance_name || '');
    setVal('#set-proxy', s.proxy_engine === 'nginx' ? 'nginx' : 'caddy');
    setVal('#set-dm', String(s.deadman_seconds || 60));
    setVal('#set-ttl', String(s.session_ttl_minutes || 1440));
    setVal('#set-idle', String(s.session_idle_minutes || 120));
    setVal('#set-trusted', asArray(s.trusted_proxies).join(', '));
    setVal('#set-roots', asArray(s.file_roots).join(', '));
    setVal('#set-passphrase', '');
    const gitEl = body.querySelector('#set-git');
    if (gitEl) gitEl.checked = Boolean(s.git_sync);
    syncDirtyUI();
  });

  body.querySelector('#set-lang')?.addEventListener('change', async (e) => {
    const sel = e.target;
    const next = sel.value;
    if (next === currentLang) return;
    if (isGeneralDirty()) {
      const ok = await confirmDialog({
        title: t('common.unsavedChanges'),
        message: t('common.discardLeave'),
        confirmLabel: t('common.discardBtn'),
        danger: true,
      });
      if (!ok || isStale()) {
        sel.value = currentLang;
        return;
      }
      setDirtyChecker(() => false);
    }
    document.getElementById('btn-lang')?.click();
  });

  body.querySelector('#set-theme')?.addEventListener('change', (e) => {
    if (typeof ctx.setThemePref === 'function') {
      ctx.setThemePref(e.target.value);
    }
  });

  body.querySelector('#set-save')?.addEventListener('click', (e) =>
    withBusy(e.currentTarget, async () => {
      try {
        const cur = readGeneralState();
        const payload = {
          instance_name: cur.instance_name,
          proxy_engine: cur.proxy_engine,
          deadman_seconds: cur.deadman_seconds,
          session_ttl_minutes: cur.session_ttl_minutes,
          session_idle_minutes: cur.session_idle_minutes,
          trusted_proxies: cur.trusted_proxies,
          file_roots: cur.file_roots,
          git_sync: cur.git_sync,
        };
        if (cur.backup_passphrase) payload.backup_passphrase = cur.backup_passphrase;
        await keelAPI.saveSettings(payload);
        if (isStale()) return;
        const passEl = body.querySelector('#set-passphrase');
        if (passEl) passEl.value = '';
        if (cur.backup_passphrase) {
          s.backup_passphrase_set = true;
          const pb = body.querySelector('#set-pass-badge');
          if (pb) {
            pb.className = 'badge ok';
            pb.textContent = t('set.backupPassphraseSet');
          }
        }
        Object.assign(s, payload);
        savedSnap = JSON.stringify(readGeneralState());
        syncDirtyUI();
        toast(t('set.generalSaved'), 'ok');
      } catch (err) {
        toast(err.message, 'error');
      }
    })
  );
}

async function renderSecurity(body, ctx, reload, isStale = () => false, clearSkelTimer = () => {}) {
  const t = ctx.t;
  const auth = ctx.store.get('auth') || {};
  const users = asArray(
    await keelAPI.users(ctx.scope.signal).catch((err) => {
      if (err?.name === 'AbortError') throw err;
      if (err?.status === 403) return [];
      throw err;
    })
  );
  if (isStale()) return;
  clearSkelTimer();

  body.innerHTML = `
    <div class="card">
      <div class="card-body">
        <div class="settings-form">
          <div class="settings-section">
            <div class="settings-row">
              <div class="settings-row-info">
                <div class="row gap-xs">
                  <span class="fw-500">2FA / TOTP</span>
                  <span class="badge ${auth.totp_enabled ? 'ok' : ''}">${esc(t(auth.totp_enabled ? 'set.totpEnabled' : 'set.totpDisabled'))}</span>
                </div>
                <span class="text-xs subtle">${esc(t('set.securitySub'))}</span>
              </div>
              <div class="action-group">
                <button type="button" class="btn btn-sm" id="totp-btn">${esc(t(auth.totp_enabled ? 'set.totpDisableBtn' : 'set.totpSetupBtn'))}</button>
              </div>
            </div>
            <div class="settings-row">
              <div class="settings-row-info">
                <span class="fw-500">${esc(t('changePassword'))}</span>
                <span class="text-xs subtle">${esc(t('passwordMinHint'))}</span>
              </div>
              <div class="action-group">
                <button type="button" class="btn btn-sm" id="pwd-btn">${esc(t('changePassword'))}</button>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>

    <div class="card">
      <div class="card-head">
        <div class="row gap-xs">
          <h2 class="card-title">${esc(t('set.usersTitle'))}</h2>
          <span class="badge num">${users.length}</span>
        </div>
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
                    <td class="col-actions">${u.username !== auth.user ? `<button type="button" class="btn btn-sm btn-danger" data-u-del="${esc(u.username)}">${esc(t('delete'))}</button>` : ''}</td>
                  </tr>`
                )
                .join('')
        }</tbody>
      </table></div>
    </div>
  `;

  body.querySelector('#pwd-btn')?.addEventListener('click', () => {
    formModal({
      title: t('changePassword'),
      size: 'sm',
      submitLabel: t('save'),
      cancelLabel: t('common.cancel'),
      initialFocus: '#pw-cur',
      bodyHTML: `
        <div class="field"><label for="pw-cur">${esc(t('set.currentPassword'))}</label><input class="input" type="password" id="pw-cur" autocomplete="current-password" /></div>
        <div class="field">
          <label for="pw-new">${esc(t('set.newPassword'))}</label>
          <input class="input" type="password" id="pw-new" minlength="8" autocomplete="new-password" />
          <div class="field-hint">${esc(t('passwordMinHint'))}</div>
        </div>
      `,
      onSubmit: async ({ form, setFieldError: setModalErr }) => {
        const curEl = form.querySelector('#pw-cur');
        const newEl = form.querySelector('#pw-new');
        const curVal = curEl.value;
        const newVal = newEl.value;
        let invalid = false;
        if (!curVal) {
          setModalErr(curEl, t('common.required'));
          invalid = true;
        }
        if (!newVal) {
          setModalErr(newEl, t('common.required'));
          invalid = true;
        } else if (newVal.length < 8) {
          setModalErr(newEl, t('passwordMinHint'));
          invalid = true;
        }
        if (invalid) return false;

        await keelAPI.changePassword({
          current_password: curVal,
          new_password: newVal,
        });
        toast(t('common.saved'), 'ok');
        return true;
      },
    });
  });

  body.querySelector('#totp-btn')?.addEventListener('click', async () => {
    if (auth.totp_enabled) {
      formModal({
        title: t('totpDisableTitle'),
        size: 'sm',
        danger: true,
        submitLabel: t('confirm'),
        cancelLabel: t('common.cancel'),
        initialFocus: '#totp-off',
        bodyHTML: `<div class="field"><label for="totp-off">${esc(t('set.totpCodeLabel'))}</label><input class="input mono num" id="totp-off" inputmode="numeric" placeholder="000000" /></div>`,
        onSubmit: async ({ form, setFieldError: setModalErr }) => {
          const codeEl = form.querySelector('#totp-off');
          const code = codeEl.value.trim();
          if (!/^\d{6}$/.test(code)) {
            setModalErr(codeEl, !code ? t('common.required') : t('set.totpCodeHint'));
            return false;
          }
          await keelAPI.totpDisable(code);
          ctx.store.set({ auth: { ...auth, totp_enabled: false } });
          toast(t('set.totpDisabled'), 'ok');
          await reload();
          return true;
        },
      });
      return;
    }

    try {
      const setup = await keelAPI.totpSetup();
      const uri = setup.otpauth_url || setup.uri || '';
      const qrSVG = uri ? renderQRSvg(uri, { label: 'Keel TOTP QR' }) : null;
      const secretRef = registerCopyPayload(setup.secret || '');
      formModal({
        title: t('totpSetupTitle'),
        size: 'sm',
        submitLabel: t('totpVerifyBtn'),
        cancelLabel: t('common.cancel'),
        initialFocus: '#totp-code',
        bodyHTML: `<div class="stack-v">
          <div class="text-sm muted">${esc(t('totpScanHint'))}</div>
          ${qrSVG ? `<div class="qr-box">${qrSVG}</div>` : ''}
          <div class="cmd-drawer"><div class="cmd-line"><code>${esc(setup.secret || '')}</code><button type="button" class="btn btn-sm" data-copy-ref="${secretRef}">${esc(t('copy'))}</button></div></div>
          <div class="field"><label for="totp-code">${esc(t('set.totpCodeLabel'))}</label><input class="input mono num" id="totp-code" inputmode="numeric" placeholder="${esc(t('set.totpCodeHint'))}" /></div>
        </div>`,
        onSubmit: async ({ form, setFieldError: setModalErr }) => {
          const codeEl = form.querySelector('#totp-code');
          const code = codeEl.value.trim();
          if (!/^\d{6}$/.test(code)) {
            setModalErr(codeEl, !code ? t('common.required') : t('set.totpCodeHint'));
            return false;
          }
          await keelAPI.totpVerify(code);
          ctx.store.set({ auth: { ...auth, totp_enabled: true } });
          toast(t('set.totpEnabled'), 'ok');
          await reload();
          return true;
        },
      });
    } catch (err) {
      toast(err.message, 'error');
    }
  });

  body.querySelector('#usr-add')?.addEventListener('click', () => {
    formModal({
      title: t('set.addUser'),
      size: 'sm',
      submitLabel: t('create'),
      cancelLabel: t('common.cancel'),
      initialFocus: '#nu-user',
      bodyHTML: `
        <div class="field"><label for="nu-user">${esc(t('set.userName'))}</label><input class="input mono" id="nu-user" /></div>
        <div class="field">
          <label for="nu-pass">${esc(t('set.userPassword'))}</label>
          <input class="input" type="password" id="nu-pass" minlength="8" autocomplete="new-password" />
          <div class="field-hint">${esc(t('passwordMinHint'))}</div>
        </div>
        <div class="field"><label for="nu-role">${esc(t('set.userRole'))}</label><select class="select" id="nu-role">
          <option value="viewer">${esc(t('set.roleViewer'))}</option>
          <option value="operator">${esc(t('set.roleOperator'))}</option>
          <option value="admin">${esc(t('set.roleAdmin'))}</option>
        </select></div>
      `,
      onSubmit: async ({ form, setFieldError: setModalErr }) => {
        const userEl = form.querySelector('#nu-user');
        const passEl = form.querySelector('#nu-pass');
        const username = userEl.value.trim();
        const password = passEl.value;
        let invalid = false;
        if (!username) {
          setModalErr(userEl, t('common.required'));
          invalid = true;
        }
        if (!password) {
          setModalErr(passEl, t('common.required'));
          invalid = true;
        } else if (password.length < 8) {
          setModalErr(passEl, t('passwordMinHint'));
          invalid = true;
        }
        if (invalid) return false;

        await keelAPI.createUser({
          username,
          password,
          role: form.querySelector('#nu-role').value,
        });
        toast(t('set.userCreated'), 'ok');
        await reload();
        return true;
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
          await reload();
        } catch (err) {
          toast(err.message, 'error');
        }
      });
    })
  );
}

async function renderTokens(body, ctx, _reload, isStale = () => false, clearSkelTimer = () => {}) {
  const t = ctx.t;
  let tokens = asArray(await keelAPI.tokens(ctx.scope.signal));
  if (isStale()) return;
  clearSkelTimer();

  const buildTokenRowsHTML = (list) =>
    list.length === 0
      ? `<tr><td colspan="5" class="empty-cell">${emptyState({
          iconName: 'key',
          title: t('common.noData'),
          actionHTML: `<button type="button" class="btn btn-sm" id="tk-empty-create">${icon('plus', 13)}<span>${esc(t('set.createToken'))}</span></button>`,
        })}</td></tr>`
      : list
          .map(
            (tk) => `<tr>
              <td class="col-primary fw-500">${esc(tk.name)}</td>
              <td class="mono text-xs" data-label="${esc(t('set.tokenColPrefix'))}">${esc(tk.prefix)}...</td>
              <td data-label="${esc(t('set.tokenColScope'))}"><span class="badge accent">${esc(tk.scope)}</span></td>
              <td class="num text-xs nowrap" data-label="${esc(t('set.tokenColExpires'))}">${tk.expires_at ? esc(formatTime(tk.expires_at, ctx.lang())) : esc(t('common.none'))}</td>
              <td class="col-actions"><button type="button" class="btn btn-sm btn-danger" data-tk-del="${esc(tk.id)}" data-tk-name="${esc(tk.name)}">${esc(t('set.tokenRevoke'))}</button></td>
            </tr>`
          )
          .join('');

  body.innerHTML = `
    <div class="card">
      <div class="card-body stack-v">
        <div class="row-between">
          <p class="card-sub">${esc(t('set.tokensSub'))}</p>
          <span class="text-xs subtle num" id="tk-count">${esc(t('common.totalItems', { total: tokens.length }))}</span>
        </div>
        <div class="settings-form">
          <div class="form-row-3">
            <div class="field">
              <label for="tk-name">${esc(t('set.tokenName'))}</label>
              <input class="input" id="tk-name" placeholder="${esc(t('set.tokenName'))}" />
            </div>
            <div class="field">
              <label for="tk-scope">${esc(t('set.tokenScope'))}</label>
              <select class="select" id="tk-scope">
                <option value="propose_only">propose_only</option>
                <option value="read_only">read_only</option>
                <option value="read_sensitive">read_sensitive</option>
                <option value="operator">operator</option>
              </select>
            </div>
            <div class="field">
              <label for="tk-days">${esc(t('set.tokenExpiryDays'))}</label>
              <input class="input num" type="number" min="0" max="3650" id="tk-days" value="90" />
            </div>
          </div>
          <div class="row-between">
            <span class="text-xs subtle">${esc(t('set.tokenExpiryHint'))}</span>
            <button type="button" class="btn btn-primary btn-sm" id="tk-create">${icon('plus', 13)}<span>${esc(t('set.createToken'))}</span></button>
          </div>
        </div>
        <div class="table-wrap is-cards"><table class="responsive-table">
          <thead><tr>
            <th>${esc(t('set.tokenColName'))}</th>
            <th>${esc(t('set.tokenColPrefix'))}</th>
            <th>${esc(t('set.tokenColScope'))}</th>
            <th>${esc(t('set.tokenColExpires'))}</th>
            <th></th>
          </tr></thead>
          <tbody id="tk-tbody">${buildTokenRowsHTML(tokens)}</tbody>
        </table></div>
      </div>
    </div>
    <div id="set-mcp-card"></div>
  `;

  const tbody = body.querySelector('#tk-tbody');
  const refreshTokensTable = async () => {
    try {
      tokens = asArray(await keelAPI.tokens(ctx.scope.signal));
      if (isStale() || !tbody) return;
      tbody.innerHTML = buildTokenRowsHTML(tokens);
      const cntEl = body.querySelector('#tk-count');
      if (cntEl) cntEl.textContent = t('common.totalItems', { total: tokens.length });
    } catch (err) {
      if (err?.name !== 'AbortError') toast(err.message, 'error');
    }
  };

  tbody?.addEventListener('click', async (e) => {
    if (e.target.closest('#tk-empty-create')) {
      body.querySelector('#tk-name')?.focus();
      return;
    }
    const delBtn = e.target.closest('[data-tk-del]');
    if (!delBtn) return;
    const ok = await confirmDialog({
      title: t('set.tokenRevokeConfirm', { name: delBtn.dataset.tkName }),
      message: t('confirmDeleteIrreversible'),
      danger: true,
    });
    if (!ok) return;
    withBusy(delBtn, async () => {
      try {
        await keelAPI.revokeToken(delBtn.dataset.tkDel);
        toast(t('set.tokenRevoked'), 'ok');
        await refreshTokensTable();
      } catch (err) {
        toast(err.message, 'error');
      }
    });
  });

  const submitCreateToken = (btn) => {
    const nameInput = body.querySelector('#tk-name');
    const name = nameInput?.value.trim() || '';
    if (!name) {
      setFieldError(nameInput, t('common.required'));
      nameInput?.focus();
      return;
    }
    setFieldError(nameInput, '');
    withBusy(btn, async () => {
      try {
        const days = Math.max(0, Math.min(3650, Number(body.querySelector('#tk-days').value) || 0));
        const res = await keelAPI.createToken({
          name,
          scope: body.querySelector('#tk-scope').value,
          expires_in_days: days,
        });
        if (nameInput) nameInput.value = '';
        const ref = registerCopyPayload(res.secret || '');
        openModal({
          title: t('tokenCreatedTitle'),
          size: 'sm',
          bodyHTML: `<div class="stack-v"><pre class="code-block">${esc(res.secret)}</pre><button type="button" class="btn btn-primary" data-copy-ref="${ref}">${esc(t('copy'))}</button></div>`,
          onMount: (root) => bindCopyHandlers(root),
          onClose: () => refreshTokensTable(),
        });
      } catch (err) {
        toast(err.message, 'error');
      }
    });
  };

  body.querySelector('#tk-create')?.addEventListener('click', (e) => submitCreateToken(e.currentTarget));
  body.querySelector('#tk-name')?.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      submitCreateToken(body.querySelector('#tk-create'));
    }
  });

  mountMCPConnectCard(body.querySelector('#set-mcp-card'), {
    t,
    onTokenMinted: () => {
      refreshTokensTable();
    },
  });
}

async function renderSessions(body, ctx, reload, isStale = () => false, clearSkelTimer = () => {}) {
  const t = ctx.t;
  const sessions = asArray(await keelAPI.sessions(ctx.scope.signal));
  if (isStale()) return;
  clearSkelTimer();

  body.innerHTML = `
    <div class="card">
      <div class="card-head">
        <div class="row gap-xs">
          <span class="text-xs muted">${esc(t('set.sessionsSub'))}</span>
          <span class="badge num">${sessions.length}</span>
        </div>
        <button type="button" class="btn btn-sm btn-danger" id="ses-revoke-others">${esc(t('revokeOthers'))}</button>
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
        <tbody>${
          sessions.length === 0
            ? `<tr><td colspan="6" class="empty-cell">${emptyState({ iconName: 'users', title: t('common.noData') })}</td></tr>`
            : sessions
                .map(
                  (s) => `<tr>
                    <td class="col-primary mono text-xs truncate max-w-160" title="${esc(s.id)}">${esc(s.id)}</td>
                    <td data-label="${esc(t('set.userName'))}">${esc(s.username)}</td>
                    <td class="mono num text-xs" data-label="${esc(t('set.sessionColIP'))}">${esc(s.ip || '-')}</td>
                    <td class="num text-xs nowrap" data-label="${esc(t('set.sessionColLastSeen'))}">${esc(formatTime(s.last_seen_at || s.created_at, ctx.lang()))}</td>
                    <td class="num text-xs nowrap" data-label="${esc(t('set.tokenColExpires'))}">${esc(formatTime(s.expires_at, ctx.lang()))}</td>
                    <td class="col-actions">${s.current ? `<span class="badge ok">${esc(t('set.sessionCurrent'))}</span>` : `<button type="button" class="btn btn-sm btn-danger" data-ses-del="${esc(s.id)}">${esc(t('set.tokenRevoke'))}</button>`}</td>
                  </tr>`
                )
                .join('')
        }</tbody>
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
        await reload();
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
          await reload();
        } catch (err) {
          toast(err.message, 'error');
        }
      });
    })
  );
}
