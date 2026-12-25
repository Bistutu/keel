// View 17: Security, SSH Hardening, Fail2ban, Active Logins & System Toolbox (#/security).
// Uses keelAPI directly, de-boxed header + tabs-underline synced via syncTabParam,
// security?tab=hosts deep-link support, useUnsavedGuard, zero inline styles/handlers, 100% i18n.

import { api, keelAPI } from '../api.js';
import {
  esc,
  asArray,
  formModal,
  confirmDialog,
  toast,
  withBusy,
  formatBytes,
  nextID,
  useUnsavedGuard,
  prefersReducedMotion,
} from '../core/dom.js';
import { renderDiff, bindDiffControls } from '../core/diff.js';
import { syncTabParam } from '../core/router.js';
import { icon } from '../icons.js';
import { emptyState, errorCard, skeletonView } from '../core/widgets.js';

function triggerTabEnter(node) {
  if (!node) return;
  node.classList.remove('view-enter');
  void node.offsetWidth;
  node.classList.add('view-enter');
  node.addEventListener('animationend', () => node.classList.remove('view-enter'), { once: true });
}

export async function mount(el, ctx) {
  const t = ctx.t;
  const valid = ['ssh', 'fail2ban', 'toolbox'];
  const rawTab = String(ctx.route.params?.tab || '').trim().toLowerCase();
  const banPrefill = String(ctx.route.params?.ban || '').trim();
  let focusHosts = rawTab === 'hosts';
  let tab = banPrefill
    ? 'fail2ban'
    : rawTab === 'hosts'
      ? 'toolbox'
      : valid.includes(rawTab)
        ? rawTab
        : 'ssh';

  const tabs = [
    { id: 'ssh', label: t('secTabSSH'), icon: 'key' },
    { id: 'fail2ban', label: t('secTabFail2ban'), icon: 'shield' },
    { id: 'toolbox', label: t('secTabToolbox'), icon: 'settings' },
  ];

  let renderSeq = 0;
  let tabIsDirty = () => false;
  const setDirtyChecker = (fn) => {
    tabIsDirty = typeof fn === 'function' ? fn : () => false;
  };
  const unsavedGuard = useUnsavedGuard(() => tabIsDirty());
  ctx.scope.onCleanup(() => {
    tabIsDirty = () => false;
    unsavedGuard.dispose();
  });

  el.innerHTML = `<div class="stack-v">
    <header class="page-header">
      <div>
        <h1 class="page-title">${esc(t('nav_security'))}</h1>
        <p class="page-subtitle">${esc(t('pageSub_security'))}</p>
      </div>
    </header>
    <div class="tabs-underline" role="tablist" id="sec-tabs">
      ${tabs
        .map(
          (tb) => `<button type="button" class="tab-btn${tb.id === tab ? ' active' : ''}" role="tab" aria-selected="${tb.id === tab ? 'true' : 'false'}" data-tab="${esc(tb.id)}">${icon(tb.icon, 14)}<span>${esc(tb.label)}</span></button>`
        )
        .join('')}
    </div>
    <div class="card" id="sec-body"></div>
  </div>`;

  const syncTabsUI = () => {
    el.querySelectorAll('#sec-tabs .tab-btn').forEach((b) => {
      const active = b.dataset.tab === tab;
      b.classList.toggle('active', active);
      b.setAttribute('aria-selected', active ? 'true' : 'false');
    });
  };

  const renderTab = async ({ animate = false } = {}) => {
    const seq = ++renderSeq;
    const isStale = () => ctx.scope.signal.aborted || seq !== renderSeq;
    setDirtyChecker(() => false);
    syncTabsUI();

    const body = el.querySelector('#sec-body');
    if (!body) return;
    body.innerHTML = `<div class="card-body">${skeletonView('cards')}</div>`;
    if (animate) triggerTabEnter(body);

    const reload = () => renderTab({ animate: false });
    if (tab === 'fail2ban') {
      await renderFail2ban(body, ctx, { reload, isStale, banPrefill });
    } else if (tab === 'toolbox') {
      const shouldFocusHosts = focusHosts;
      focusHosts = false;
      await renderToolbox(body, ctx, { reload, isStale, setDirtyChecker, focusHosts: shouldFocusHosts });
    } else {
      await renderSSH(body, ctx, { reload, isStale, setDirtyChecker });
    }
  };

  el.querySelectorAll('#sec-tabs .tab-btn').forEach((b) =>
    b.addEventListener('click', async () => {
      const nextTab = b.dataset.tab;
      if (!nextTab || nextTab === tab) return;
      if (tabIsDirty()) {
        const ok = await confirmDialog({
          title: t('common.unsavedChanges'),
          message: t('common.discardLeave'),
          confirmLabel: t('common.discardBtn'),
          danger: true,
        });
        if (!ok) return;
      }
      tab = nextTab;
      syncTabParam(tab);
      await renderTab({ animate: true });
    })
  );

  await renderTab({ animate: false });
}

function yesNoOptions(current, t, allowProhibit = false) {
  const choices = [
    { val: '', label: t('common.none') },
    { val: 'yes', label: t('common.yes') },
    { val: 'no', label: t('common.no') },
  ];
  if (allowProhibit) choices.push({ val: 'prohibit-password', label: 'prohibit-password' });
  return choices
    .map((c) => `<option value="${esc(c.val)}"${String(current || '') === c.val ? ' selected' : ''}>${esc(c.label)}</option>`)
    .join('');
}

function renderTabError(body, t, err, reload) {
  body.innerHTML = `<div class="card-body">${errorCard({
    message: err?.message || t('common.error'),
    code: err?.code || 'ERROR',
    retryLabel: t('common.retry'),
  })}</div>`;
  body.querySelector('[data-retry-view]')?.addEventListener('click', () => reload());
}

async function renderSSH(body, ctx, { reload, isStale, setDirtyChecker }) {
  const t = ctx.t;
  let sshResp;
  let keysResp = [];
  try {
    const results = await Promise.allSettled([
      keelAPI.sshGet(ctx.scope.signal),
      keelAPI.sshKeys(ctx.scope.signal),
    ]);
    if (isStale()) return;
    if (results[0].status === 'rejected') {
      throw results[0].reason;
    }
    sshResp = results[0].value || {};
    if (results[1].status === 'fulfilled') {
      keysResp = results[1].value;
    } else if (results[1].reason?.name !== 'AbortError') {
      toast(results[1].reason?.message || t('common.error'), 'error');
    }
  } catch (err) {
    if (isStale()) return;
    renderTabError(body, t, err, reload);
    return;
  }

  const s = sshResp?.settings || sshResp || {};
  const dryRun = Boolean(sshResp?.dry_run);
  let keys = asArray(Array.isArray(keysResp) ? keysResp : keysResp?.keys);

  body.innerHTML = `
    <div class="card-head">
      <div>
        <h2 class="card-title">${esc(t('secSSHTitle'))}</h2>
        <div class="card-sub">${esc(t('sec.sshBackupNote'))}</div>
      </div>
      <div class="row gap-xs">
        <span class="badge warn" id="ssh-dirty-badge" hidden>${esc(t('common.unsavedChanges'))}</span>
        ${dryRun ? `<span class="badge warn">${esc(t('dryRunBadge'))}</span>` : ''}
      </div>
    </div>
    <div class="card-body stack-v">
      <div class="auth-warning">${icon('alertTriangle', 14)}<span>${esc(t('sec.sshRiskWarn'))}</span></div>
      <div class="form-row-3" id="ssh-form-grid">
        <div class="field"><label for="ssh-port">${esc(t('db.connPort'))}</label><input class="input num" type="number" id="ssh-port" min="1" max="65535" value="${esc(s.port || '')}" placeholder="${esc(s.port || 22)}" /></div>
        <div class="field"><label for="ssh-root">${esc(t('secSSHRootLogin'))}</label><select class="select" id="ssh-root">${yesNoOptions(s.permit_root_login, t, true)}</select></div>
        <div class="field"><label for="ssh-pw">${esc(t('secSSHPasswordAuth'))}</label><select class="select" id="ssh-pw">${yesNoOptions(s.password_authentication, t)}</select></div>
        <div class="field"><label for="ssh-pk">${esc(t('secSSHPubkeyAuth'))}</label><select class="select" id="ssh-pk">${yesNoOptions(s.pubkey_authentication, t)}</select></div>
        <div class="field"><label for="ssh-tries">${esc(t('secSSHMaxAuthTries'))}</label><input class="input num" type="number" id="ssh-tries" min="1" max="20" value="${esc(s.max_auth_tries || '')}" placeholder="6" /></div>
        <div class="field"><label for="ssh-x11">${esc(t('secSSHX11'))}</label><select class="select" id="ssh-x11">${yesNoOptions(s.x11_forwarding, t)}</select></div>
        <div class="field"><label for="ssh-grace">${esc(t('secSSHLoginGrace'))}</label><input class="input num" type="number" id="ssh-grace" min="1" max="600" value="${esc(s.login_grace_time || '')}" placeholder="120" /></div>
        <div class="field"><label for="ssh-alive">${esc(t('secSSHClientAlive'))}</label><input class="input num" type="number" id="ssh-alive" min="0" max="3600" value="${esc(s.client_alive_interval || '')}" placeholder="300" /></div>
        <div class="field"><label for="ssh-cnt">${esc(t('secSSHClientAliveMax'))}</label><input class="input num" type="number" id="ssh-cnt" min="0" max="20" value="${esc(s.client_alive_count_max || '')}" placeholder="3" /></div>
      </div>
      <div class="row-between">
        <span class="text-xs subtle">${esc(t('sec.sshDeadmanNote'))}</span>
        <div class="action-group">
          <button type="button" class="btn" id="ssh-prev">${esc(t('sec.sshPreviewBtn'))}</button>
          <button type="button" class="btn btn-primary" id="ssh-save">${esc(t('sec.sshSaveBtn'))}</button>
        </div>
      </div>
      <div id="ssh-diff-box"></div>

      <div class="row-between mt-md">
        <h2 class="card-title" id="ssh-keys-heading">${esc(t('secSSHKeysTitle'))} (${keys.length})</h2>
        <button type="button" class="btn btn-primary btn-sm" id="ssh-key-add">${icon('plus', 13)}<span>${esc(t('secSSHKeyAdd'))}</span></button>
      </div>
      <div class="table-wrap is-cards"><table class="responsive-table">
        <thead><tr><th>${esc(t('common.type'))}</th><th>SSH-2</th><th>${esc(t('sec.sshKeyName'))}</th><th>${esc(t('colActions'))}</th></tr></thead>
        <tbody id="ssh-keys-body"></tbody>
      </table></div>
    </div>
  `;

  const readForm = () => {
    const out = {};
    const port = Number(body.querySelector('#ssh-port')?.value);
    if (port > 0) out.port = port;
    const root = body.querySelector('#ssh-root')?.value;
    if (root) out.permit_root_login = root;
    const pw = body.querySelector('#ssh-pw')?.value;
    if (pw) out.password_authentication = pw;
    const pk = body.querySelector('#ssh-pk')?.value;
    if (pk) out.pubkey_authentication = pk;
    const tries = Number(body.querySelector('#ssh-tries')?.value);
    if (tries > 0) out.max_auth_tries = tries;
    const x11 = body.querySelector('#ssh-x11')?.value;
    if (x11) out.x11_forwarding = x11;
    const grace = Number(body.querySelector('#ssh-grace')?.value);
    if (grace > 0) out.login_grace_time = grace;
    const alive = String(body.querySelector('#ssh-alive')?.value ?? '').trim();
    if (alive !== '') out.client_alive_interval = Number(alive) || 0;
    const cnt = String(body.querySelector('#ssh-cnt')?.value ?? '').trim();
    if (cnt !== '') out.client_alive_count_max = Number(cnt) || 0;
    return out;
  };

  let savedSnap = JSON.stringify(readForm());
  const isSSHDirty = () => JSON.stringify(readForm()) !== savedSnap;
  setDirtyChecker(isSSHDirty);

  const syncSSHDirty = () => {
    const badge = body.querySelector('#ssh-dirty-badge');
    if (badge) badge.hidden = !isSSHDirty();
  };

  const formGrid = body.querySelector('#ssh-form-grid');
  formGrid?.addEventListener('input', syncSSHDirty);
  formGrid?.addEventListener('change', syncSSHDirty);

  const paintKeys = () => {
    const heading = body.querySelector('#ssh-keys-heading');
    if (heading) heading.textContent = `${t('secSSHKeysTitle')} (${keys.length})`;
    const tbody = body.querySelector('#ssh-keys-body');
    if (!tbody) return;
    tbody.innerHTML =
      keys.length === 0
        ? `<tr><td colspan="4" class="empty-cell">${emptyState({ iconName: 'key', title: t('secSSHKeysEmpty') })}</td></tr>`
        : keys
            .map(
              (k) => `<tr>
                <td class="mono text-xs" data-label="${esc(t('common.type'))}">${esc(k.type)}</td>
                <td class="col-primary mono text-xs truncate max-w-220" title="${esc(k.fingerprint)}">${esc(k.fingerprint)}</td>
                <td class="text-xs muted" data-label="${esc(t('sec.sshKeyName'))}">${esc(k.comment || '-')}</td>
                <td class="col-actions"><button type="button" class="btn btn-sm btn-danger" data-key-del="${esc(k.id)}">${esc(t('delete'))}</button></td>
              </tr>`
            )
            .join('');
  };

  const refreshKeys = async () => {
    try {
      const resp = await keelAPI.sshKeys(ctx.scope.signal);
      if (isStale()) return;
      keys = asArray(Array.isArray(resp) ? resp : resp?.keys);
      paintKeys();
    } catch (err) {
      if (!isStale()) toast(err.message, 'error');
    }
  };

  body.querySelector('#ssh-keys-body')?.addEventListener('click', async (e) => {
    const b = e.target.closest('[data-key-del]');
    if (!b) return;
    const ok = await confirmDialog({
      title: t('confirmDeleteTitle', { name: b.dataset.keyDel }),
      message: t('sec.sshKeyDeleteConfirm'),
      danger: true,
    });
    if (!ok) return;
    withBusy(b, async () => {
      try {
        await keelAPI.sshKeyDelete(b.dataset.keyDel);
        toast(t('sec.sshKeyDeleted'), 'ok');
        await refreshKeys();
      } catch (err) { toast(err.message, 'error'); }
    });
  });

  paintKeys();

  body.querySelector('#ssh-prev')?.addEventListener('click', (e) =>
    withBusy(e.currentTarget, async () => {
      try {
        const res = await keelAPI.sshPreview(readForm());
        if (isStale()) return;
        const box = body.querySelector('#ssh-diff-box');
        box.innerHTML = `<div class="stack-v">${res.dry_run ? `<span class="badge warn">${esc(t('dryRunBadge'))}</span>` : ''}${renderDiff(res.diff, { path: res.path || 'sshd_config' })}</div>`;
        bindDiffControls(box);
      } catch (err) { toast(err.message, 'error'); }
    })
  );

  body.querySelector('#ssh-save')?.addEventListener('click', async (e) => {
    const btn = e.currentTarget;
    const ok = await confirmDialog({ title: t('secSSHTitle'), message: t('secSSHSaveConfirm'), danger: false });
    if (!ok) return;
    withBusy(btn, async () => {
      try {
        const formVal = readForm();
        const res = await keelAPI.sshSave(formVal);
        if (isStale()) return;
        savedSnap = JSON.stringify(formVal);
        syncSSHDirty();
        toast(res.message || (res.dry_run ? t('dryRunBadge') : t('sec.sshSaved')), res.dry_run ? 'warn' : 'ok');
        const box = body.querySelector('#ssh-diff-box');
        if (box && res.diff) {
          box.innerHTML = `<div class="stack-v">${res.dry_run ? `<span class="badge warn">${esc(t('dryRunBadge'))}</span>` : ''}${renderDiff(res.diff, { path: res.path || 'sshd_config' })}</div>`;
          bindDiffControls(box);
        }
      } catch (err) { toast(err.message, 'error'); }
    });
  });

  body.querySelector('#ssh-key-add')?.addEventListener('click', () => {
    formModal({
      title: t('secSSHKeyAdd'),
      size: 'sm',
      submitLabel: t('save'),
      initialFocus: '#sk-pub',
      bodyHTML: `<div class="field"><label for="sk-pub">${esc(t('secSSHKeyLabel'))}</label><textarea class="textarea ta-sm mono" id="sk-pub" name="public_key" placeholder="ssh-ed25519 AAAA..."></textarea></div>`,
      onSubmit: async ({ form, setFieldError }) => {
        const ta = form.querySelector('#sk-pub');
        const pub = ta.value.trim();
        if (!pub) {
          setFieldError(ta, t('common.required'));
          ta.focus();
          return false;
        }
        await keelAPI.sshKeyAdd({ public_key: pub });
        toast(t('sec.sshKeyAdded'), 'ok');
        await refreshKeys();
      },
    });
  });
}

async function renderFail2ban(body, ctx, { reload, isStale, banPrefill = '' }) {
  const t = ctx.t;
  let f2b = { available: false, dry_run: true, jails: [] };
  let sessionsResp = [];
  try {
    const results = await Promise.allSettled([
      keelAPI.fail2ban(ctx.scope.signal),
      keelAPI.hostSessions(ctx.scope.signal),
    ]);
    if (isStale()) return;
    if (results[0].status === 'rejected' && results[1].status === 'rejected') {
      throw results[0].reason;
    }
    if (results[0].status === 'fulfilled') {
      f2b = results[0].value || f2b;
    } else if (results[0].reason?.name !== 'AbortError') {
      toast(results[0].reason?.message || t('common.error'), 'error');
    }
    if (results[1].status === 'fulfilled') {
      sessionsResp = results[1].value;
    } else if (results[1].reason?.name !== 'AbortError') {
      toast(results[1].reason?.message || t('common.error'), 'error');
    }
  } catch (err) {
    if (isStale()) return;
    renderTabError(body, t, err, reload);
    return;
  }

  const jails = asArray(f2b?.jails);
  const sessions = asArray(Array.isArray(sessionsResp) ? sessionsResp : sessionsResp?.sessions);
  const defaultJail = jails[0]?.name || 'sshd';

  body.innerHTML = `
    <div class="card-head">
      <div>
        <h2 class="card-title">${esc(t('secF2BTitle'))}</h2>
        <div class="card-sub">${esc(f2b?.message || t('sec.f2bUnavailable'))}</div>
      </div>
      <span class="badge ${f2b?.available && f2b?.active ? 'ok' : f2b?.dry_run ? 'warn' : ''}">${esc(f2b?.available && f2b?.active ? t('status.active') : f2b?.dry_run ? t('dryRunBadge') : t('common.off'))}</span>
    </div>
    <div class="card-body stack-v">
      <div class="stack-v gap-sm">
        <div class="form-row">
          <div class="field">
            <label for="f2b-ban-jail">${esc(t('sec.f2bJail'))}</label>
            <input class="input mono" id="f2b-ban-jail" value="${esc(defaultJail)}" placeholder="sshd" />
          </div>
          <div class="field">
            <label for="f2b-ban-ip">${esc(t('sec.f2bManualBan'))}</label>
            <input class="input mono" id="f2b-ban-ip" value="${esc(banPrefill)}" placeholder="203.0.113.10" />
          </div>
        </div>
        <div class="row">
          <button type="button" class="btn btn-danger btn-sm" id="f2b-ban-btn">${icon('shield', 13)}<span>${esc(t('sec.f2bBanBtn'))}</span></button>
        </div>
      </div>

      <div class="table-wrap is-cards"><table class="responsive-table">
        <thead><tr><th>${esc(t('sec.f2bJail'))}</th><th>${esc(t('status.failed'))}</th><th>${esc(t('sec.f2bBannedCount'))}</th><th>${esc(t('sec.f2bIP'))}</th></tr></thead>
        <tbody id="f2b-jails-body">${
          jails.length === 0
            ? `<tr><td colspan="4" class="empty-cell">${emptyState({ iconName: 'shield', title: t('secF2BEmpty') })}</td></tr>`
            : jails
                .map((j) => {
                  const ips = asArray(j.banned_ips);
                  return `<tr>
                    <td class="col-primary mono fw-500">${esc(j.name)}</td>
                    <td class="num text-xs" data-label="${esc(t('status.failed'))}">${esc(j.currently_failed || 0)} / ${esc(j.total_failed || 0)}</td>
                    <td class="num text-xs" data-label="${esc(t('sec.f2bBannedCount'))}">${esc(j.currently_banned || 0)} / ${esc(j.total_banned || 0)}</td>
                    <td data-label="${esc(t('sec.f2bIP'))}">${
                      ips.length === 0
                        ? '-'
                        : `<div class="row gap-xs">${ips.map((ip) => `<button type="button" class="btn btn-sm" data-unban-jail="${esc(j.name)}" data-unban-ip="${esc(ip)}">${esc(ip)} · ${esc(t('secF2BUnban'))}</button>`).join('')}</div>`
                    }</td>
                  </tr>`;
                })
                .join('')
        }</tbody>
      </table></div>

      <h2 class="card-title mt-md">${esc(t('secLoginsTitle'))} (${sessions.length})</h2>
      <div class="table-wrap is-cards"><table class="responsive-table">
        <thead><tr><th>${esc(t('sec.loginsColUser'))}</th><th>${esc(t('sec.loginsColTTY'))}</th><th>${esc(t('sec.loginsColHost'))}</th><th>${esc(t('sec.loginsColSince'))}</th></tr></thead>
        <tbody>${
          sessions.length === 0
            ? `<tr><td colspan="4" class="empty-cell">${emptyState({ iconName: 'users', title: t('secLoginsEmpty') })}</td></tr>`
            : sessions
                .map(
                  (s) => `<tr><td class="col-primary mono fw-500">${esc(s.user)}</td><td class="mono text-xs" data-label="${esc(t('sec.loginsColTTY'))}">${esc(s.terminal)}</td><td class="mono text-xs" data-label="${esc(t('sec.loginsColHost'))}">${esc(s.host || '-')}</td><td class="num text-xs" data-label="${esc(t('sec.loginsColSince'))}">${esc(s.login_at || '-')}</td></tr>`
                )
                .join('')
        }</tbody>
      </table></div>
    </div>
  `;

  const doBan = (btn) => {
    const jail = body.querySelector('#f2b-ban-jail').value.trim() || 'sshd';
    const ip = body.querySelector('#f2b-ban-ip').value.trim();
    if (!ip) { toast(t('sec.hostsInvalidIP'), 'error'); return; }
    withBusy(btn, async () => {
      try {
        await api('/api/v1/security/fail2ban/ban', { method: 'POST', body: { jail, ip } });
        toast(t('sec.f2bBanned', { ip }), 'ok');
        reload();
      } catch (err) {
        toast(err.message, 'error');
      }
    });
  };

  body.querySelector('#f2b-ban-btn')?.addEventListener('click', (e) => doBan(e.currentTarget));
  body.querySelector('#f2b-ban-ip')?.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      doBan(body.querySelector('#f2b-ban-btn'));
    }
  });
  if (banPrefill) {
    body.querySelector('#f2b-ban-ip')?.focus();
  }

  body.querySelector('#f2b-jails-body')?.addEventListener('click', (e) => {
    const b = e.target.closest('[data-unban-ip]');
    if (!b) return;
    withBusy(b, async () => {
      try {
        await keelAPI.fail2banUnban(b.dataset.unbanJail, b.dataset.unbanIp);
        toast(t('sec.f2bUnbanned', { ip: b.dataset.unbanIp }), 'ok');
        reload();
      } catch (err) { toast(err.message, 'error'); }
    });
  });
}

async function renderToolbox(body, ctx, { reload, isStale, setDirtyChecker, focusHosts = false }) {
  const t = ctx.t;
  let info = {};
  let hostsResp = [];
  try {
    const results = await Promise.allSettled([
      keelAPI.toolboxInfo(ctx.scope.signal),
      keelAPI.toolboxHosts(ctx.scope.signal),
    ]);
    if (isStale()) return;
    if (results[0].status === 'rejected' && results[1].status === 'rejected') {
      throw results[1].reason;
    }
    if (results[0].status === 'fulfilled') {
      info = results[0].value || {};
    } else if (results[0].reason?.name !== 'AbortError') {
      toast(results[0].reason?.message || t('common.error'), 'error');
    }
    if (results[1].status === 'fulfilled') {
      hostsResp = results[1].value;
    } else if (results[1].reason?.name !== 'AbortError') {
      toast(results[1].reason?.message || t('common.error'), 'error');
    }
  } catch (err) {
    if (isStale()) return;
    renderTabError(body, t, err, reload);
    return;
  }

  const initialHosts = Array.isArray(hostsResp) ? hostsResp : asArray(hostsResp?.entries);
  let working = initialHosts.map((e) => ({
    id: nextID('he'),
    ip: e.ip || '',
    hostnames: asArray(e.hostnames),
    comment: e.comment || '',
    enabled: e.enabled !== false,
  }));

  const payloadEntries = () => working.map(({ ip, hostnames, comment, enabled }) => ({ ip, hostnames, comment, enabled }));
  let savedSnap = JSON.stringify(payloadEntries());
  const isHostsDirty = () => JSON.stringify(payloadEntries()) !== savedSnap;
  setDirtyChecker(isHostsDirty);

  body.innerHTML = `
    <div class="card-head">
      <div>
        <h2 class="card-title">${esc(t('secToolboxTitle'))}</h2>
        <div class="card-sub">${esc(t('secToolboxSub'))}</div>
      </div>
    </div>
    <div class="card-body stack-v">
      <div class="grid-4">
        <div class="metric"><div class="metric-label"><span>${esc(t('sec.toolboxHostname'))}</span></div><div class="metric-foot mono bold">${esc(info?.hostname || '-')}</div></div>
        <div class="metric"><div class="metric-label"><span>UTC / TZ</span></div><div class="metric-foot mono bold">${esc(info?.timezone || '-')}</div></div>
        <div class="metric"><div class="metric-label"><span>${esc(t('sec.toolboxDNS'))}</span></div><div class="metric-foot mono">${asArray(info?.dns_servers).map(esc).join(', ') || '-'}</div></div>
        <div class="metric"><div class="metric-label"><span>${esc(t('sec.toolboxSwap'))} / ${esc(t('sec.toolboxKernel'))}</span></div><div class="metric-foot mono num">${info?.swap_total_bytes ? formatBytes(info.swap_total_bytes) : '0 B'} · ${esc(info?.kernel_version || '-')}</div></div>
      </div>

      <section class="stack-v mt-md" id="sec-hosts-panel" tabindex="-1">
        <div class="row-between">
          <h2 class="card-title">${esc(t('secHostsTitle'))}</h2>
          <span class="badge warn" id="hosts-dirty-badge" hidden>${esc(t('common.unsavedChanges'))}</span>
        </div>
        <div class="table-wrap is-cards"><table class="responsive-table">
          <thead><tr>
            <th>${esc(t('enabled'))}</th>
            <th>${esc(t('sec.hostsColIP'))}</th>
            <th>${esc(t('sec.hostsColDomains'))}</th>
            <th>${esc(t('fw.ruleColComment'))}</th>
            <th>${esc(t('colActions'))}</th>
          </tr></thead>
          <tbody id="hosts-body"></tbody>
        </table></div>
        <div class="toolbar">
          <input class="input mono toolbar-search" id="hn-ip" placeholder="127.0.0.1" aria-label="${esc(t('sec.hostsColIP'))}" />
          <input class="input mono toolbar-search" id="hn-names" placeholder="app.local api.local" aria-label="${esc(t('sec.hostsColDomains'))}" />
          <input class="input toolbar-search" id="hn-cmt" placeholder="${esc(t('fw.ruleColComment'))}" aria-label="${esc(t('fw.ruleColComment'))}" />
          <button type="button" class="btn" id="hn-add">${icon('plus', 13)}<span>${esc(t('sec.hostsAddRow'))}</span></button>
          <span class="spacer"></span>
          <button type="button" class="btn" id="hn-prev">${esc(t('sec.hostsPreviewBtn'))}</button>
          <button type="button" class="btn btn-primary" id="hn-save">${esc(t('sec.hostsSaveBtn'))}</button>
        </div>
        <div id="hosts-diff-box"></div>
      </section>
    </div>
  `;

  const syncHostsDirty = () => {
    const badge = body.querySelector('#hosts-dirty-badge');
    if (badge) badge.hidden = !isHostsDirty();
  };

  const paintRows = () => {
    const tbody = body.querySelector('#hosts-body');
    if (!tbody) return;
    tbody.innerHTML =
      working.length === 0
        ? `<tr><td colspan="5" class="empty-cell">${emptyState({ iconName: 'sites', title: t('noResults') })}</td></tr>`
        : working
            .map(
              (h) => `<tr>
                <td data-label="${esc(t('enabled'))}"><input type="checkbox" data-ht="${esc(h.id)}"${h.enabled ? ' checked' : ''} aria-label="${esc(t('enabled'))}" /></td>
                <td class="mono text-xs" data-label="${esc(t('sec.hostsColIP'))}">${esc(h.ip)}</td>
                <td class="col-primary mono text-xs">${asArray(h.hostnames).map(esc).join(' ')}</td>
                <td class="text-xs muted" data-label="${esc(t('fw.ruleColComment'))}">${esc(h.comment || '-')}</td>
                <td class="col-actions"><button type="button" class="btn btn-sm btn-ghost" data-hd="${esc(h.id)}" aria-label="${esc(t('delete'))}">${icon('trash', 14)}</button></td>
              </tr>`
            )
            .join('');
    syncHostsDirty();
  };

  const hostsBody = body.querySelector('#hosts-body');
  hostsBody?.addEventListener('change', (e) => {
    const cb = e.target.closest('[data-ht]');
    if (!cb) return;
    const item = working.find((x) => x.id === cb.dataset.ht);
    if (item) {
      item.enabled = cb.checked;
      syncHostsDirty();
    }
  });
  hostsBody?.addEventListener('click', (e) => {
    const btn = e.target.closest('[data-hd]');
    if (!btn) return;
    working = working.filter((x) => x.id !== btn.dataset.hd);
    paintRows();
  });

  paintRows();

  const addHostRow = () => {
    const ipEl = body.querySelector('#hn-ip');
    const namesEl = body.querySelector('#hn-names');
    const cmtEl = body.querySelector('#hn-cmt');
    const ip = ipEl.value.trim();
    const hostnames = namesEl.value.trim().split(/\s+/).filter(Boolean);
    if (!ip || hostnames.length === 0) {
      toast(t('sec.hostsInvalidIP'), 'error');
      (!ip ? ipEl : namesEl)?.focus();
      return;
    }
    working.push({ id: nextID('he'), ip, hostnames, comment: cmtEl.value.trim(), enabled: true });
    ipEl.value = '';
    namesEl.value = '';
    cmtEl.value = '';
    paintRows();
  };

  body.querySelector('#hn-add')?.addEventListener('click', addHostRow);
  for (const sel of ['#hn-ip', '#hn-names', '#hn-cmt']) {
    body.querySelector(sel)?.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        addHostRow();
      }
    });
  }

  body.querySelector('#hn-prev')?.addEventListener('click', (e) =>
    withBusy(e.currentTarget, async () => {
      try {
        const res = await keelAPI.toolboxHostsPreview(payloadEntries());
        if (isStale()) return;
        const box = body.querySelector('#hosts-diff-box');
        box.innerHTML = `<div class="stack-v">${res.dry_run ? `<span class="badge warn">${esc(t('dryRunBadge'))}</span>` : ''}${renderDiff(res.diff, { path: res.path || '/etc/hosts' })}</div>`;
        bindDiffControls(box);
      } catch (err) { toast(err.message, 'error'); }
    })
  );

  body.querySelector('#hn-save')?.addEventListener('click', (e) =>
    withBusy(e.currentTarget, async () => {
      try {
        const entries = payloadEntries();
        const res = await keelAPI.toolboxHostsSave(entries);
        if (isStale()) return;
        savedSnap = JSON.stringify(entries);
        syncHostsDirty();
        toast(res.message || (res.dry_run ? t('dryRunBadge') : t('sec.hostsSaved')), res.dry_run ? 'warn' : 'ok');
      } catch (err) { toast(err.message, 'error'); }
    })
  );

  if (focusHosts) {
    const focusPanel = () => {
      if (isStale()) return;
      const panel = body.querySelector('#sec-hosts-panel');
      if (panel && typeof panel.scrollIntoView === 'function') {
        panel.scrollIntoView({ behavior: prefersReducedMotion() ? 'auto' : 'smooth', block: 'start' });
      }
      const target = body.querySelector('#hn-ip') || panel;
      if (target && typeof target.focus === 'function') {
        try { target.focus({ preventScroll: true }); } catch { target.focus(); }
      }
    };
    if (typeof requestAnimationFrame === 'function') {
      requestAnimationFrame(focusPanel);
    } else {
      focusPanel();
    }
  }
}
