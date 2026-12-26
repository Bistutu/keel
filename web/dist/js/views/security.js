// View 17: Security, SSH Hardening, Fail2ban, Active Logins & System Toolbox (#/security).
// Uses keelAPI directly, de-boxed header + tabs-underline synced via syncTabParam + wireTablist,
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
  wireTablist,
  setFieldError,
} from '../core/dom.js';
import { renderDiff, bindDiffControls } from '../core/diff.js';
import { syncTabParam } from '../core/router.js';
import { icon } from '../icons.js';
import { emptyState, errorCard, skeletonView } from '../core/widgets.js';

function isValidIP(raw) {
  const s = String(raw || '').trim();
  if (!s) return false;
  if (s.includes('.')) {
    const parts = s.split('.');
    return parts.length === 4 && parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) >= 0 && Number(p) <= 255);
  }
  if (s.includes(':') && /^[0-9a-fA-F:]+$/.test(s)) {
    const dbl = s.split('::');
    if (dbl.length > 2) return false;
    const left = dbl[0] ? dbl[0].split(':') : [];
    const right = dbl.length === 2 && dbl[1] ? dbl[1].split(':') : [];
    const groups = [...left, ...right];
    if (!groups.every((g) => /^[0-9a-fA-F]{1,4}$/.test(g))) return false;
    return dbl.length === 2 ? groups.length < 8 : groups.length === 8;
  }
  return false;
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
  ctx.scope.onCleanup(() => {
    clearSkelTimer();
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
        .map((tb) => {
          const on = tb.id === tab;
          return `<button type="button" class="tab-btn${on ? ' active' : ''}" role="tab" aria-selected="${on ? 'true' : 'false'}" tabindex="${on ? '0' : '-1'}" aria-controls="sec-body" data-tab="${esc(tb.id)}" data-text="${esc(tb.label)}">${icon(tb.icon, 14)}<span>${esc(tb.label)}</span></button>`;
        })
        .join('')}
    </div>
    <div class="stack-v" id="sec-body" role="tabpanel"></div>
  </div>`;

  const tabsEl = el.querySelector('#sec-tabs');
  const body = el.querySelector('#sec-body');

  const renderTab = async () => {
    const seq = ++renderSeq;
    const isStale = () => ctx.scope.signal.aborted || seq !== renderSeq;
    clearSkelTimer();
    setDirtyChecker(() => false);
    tabCtl.sync(tab);

    if (!body) return;
    skelTimer = setTimeout(() => {
      skelTimer = null;
      if (!isStale()) {
        body.innerHTML = skeletonView('cards');
      }
    }, 140);

    const reload = () => renderTab();
    try {
      if (tab === 'fail2ban') {
        await renderFail2ban(body, ctx, { reload, isStale, banPrefill, clearSkelTimer });
      } else if (tab === 'toolbox') {
        const shouldFocusHosts = focusHosts;
        focusHosts = false;
        await renderToolbox(body, ctx, { reload, isStale, setDirtyChecker, focusHosts: shouldFocusHosts, clearSkelTimer });
      } else {
        await renderSSH(body, ctx, { reload, isStale, setDirtyChecker, clearSkelTimer });
      }
    } finally {
      if (seq === renderSeq) clearSkelTimer();
    }
  };

  const tabCtl = wireTablist(
    tabsEl,
    async (nextTab) => {
      if (!nextTab || !valid.includes(nextTab) || nextTab === tab) {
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
  body.innerHTML = errorCard({
    message: err?.message || t('common.error'),
    code: err?.code || 'ERROR',
    retryLabel: t('common.retry'),
  });
  body.querySelector('[data-retry-view]')?.addEventListener('click', () => reload());
}

async function renderSSH(body, ctx, { reload, isStale, setDirtyChecker, clearSkelTimer }) {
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
    clearSkelTimer();
    renderTabError(body, t, err, reload);
    return;
  }

  clearSkelTimer();
  const s = sshResp?.settings || sshResp || {};
  const dryRun = Boolean(sshResp?.dry_run);
  let keys = asArray(Array.isArray(keysResp) ? keysResp : keysResp?.keys);

  body.innerHTML = `
    <div class="card">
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
        <div class="inline-alert warn">${icon('alert-triangle', 15)}<span>${esc(t('sec.sshRiskWarn'))}</span></div>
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
      </div>
    </div>

    <div class="card">
      <div class="card-head">
        <div class="row gap-xs">
          <h2 class="card-title" id="ssh-keys-heading">${esc(t('secSSHKeysTitle'))}</h2>
          <span class="badge num" id="ssh-keys-count">${keys.length}</span>
        </div>
        <button type="button" class="btn btn-sm" id="ssh-key-add">${icon('plus', 13)}<span>${esc(t('secSSHKeyAdd'))}</span></button>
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
    const countBadge = body.querySelector('#ssh-keys-count');
    if (countBadge) countBadge.textContent = String(keys.length);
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
      onSubmit: async ({ form, setFieldError: setModalFieldError }) => {
        const ta = form.querySelector('#sk-pub');
        const pub = ta.value.trim();
        if (!pub) {
          setModalFieldError(ta, t('common.required'));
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

async function renderFail2ban(body, ctx, { reload, isStale, banPrefill = '', clearSkelTimer }) {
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
    clearSkelTimer();
    renderTabError(body, t, err, reload);
    return;
  }

  clearSkelTimer();
  const sessions = asArray(Array.isArray(sessionsResp) ? sessionsResp : sessionsResp?.sessions);
  const initialJails = asArray(f2b?.jails);
  const defaultJail = initialJails[0]?.name || 'sshd';

  const buildJailsRowsHTML = (jails) =>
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
                  : `<div class="row gap-xs">${ips
                      .map(
                        (ip) => `<button type="button" class="chip mono num" data-unban-jail="${esc(j.name)}" data-unban-ip="${esc(ip)}" title="${esc(t('secF2BUnban'))}" aria-label="${esc(t('secF2BUnban'))} ${esc(ip)}"><span>${esc(ip)}</span>${icon('x', 12)}</button>`
                      )
                      .join('')}</div>`
              }</td>
            </tr>`;
          })
          .join('');

  body.innerHTML = `
    <div class="card">
      <div class="card-head">
        <div>
          <h2 class="card-title">${esc(t('secF2BTitle'))}</h2>
          <div class="card-sub" id="f2b-sub-msg">${esc(f2b?.message || t('sec.f2bUnavailable'))}</div>
        </div>
        <span class="badge ${f2b?.available && f2b?.active ? 'ok' : f2b?.dry_run ? 'warn' : ''}" id="f2b-status-badge">${esc(f2b?.available && f2b?.active ? t('status.active') : f2b?.dry_run ? t('dryRunBadge') : t('common.off'))}</span>
      </div>
      <div class="card-body stack-v">
        <div class="form-row-3">
          <div class="field">
            <label for="f2b-ban-jail">${esc(t('sec.f2bJail'))}</label>
            <input class="input mono" id="f2b-ban-jail" value="${esc(defaultJail)}" placeholder="sshd" />
          </div>
          <div class="field">
            <label for="f2b-ban-ip">${esc(t('sec.f2bManualBan'))}</label>
            <input class="input mono num" id="f2b-ban-ip" value="${esc(banPrefill)}" placeholder="203.0.113.10" />
          </div>
          <div class="field">
            <label class="sr-only" for="f2b-ban-btn">${esc(t('sec.f2bBanBtn'))}</label>
            <div class="row mt-md">
              <button type="button" class="btn btn-danger btn-sm" id="f2b-ban-btn">${icon('shield', 13)}<span>${esc(t('sec.f2bBanBtn'))}</span></button>
            </div>
          </div>
        </div>

        <div class="table-wrap is-cards"><table class="responsive-table">
          <thead><tr><th>${esc(t('sec.f2bJail'))}</th><th>${esc(t('status.failed'))}</th><th>${esc(t('sec.f2bBannedCount'))}</th><th>${esc(t('sec.f2bIP'))}</th></tr></thead>
          <tbody id="f2b-jails-body">${buildJailsRowsHTML(initialJails)}</tbody>
        </table></div>
      </div>
    </div>

    <div class="card">
      <div class="card-head">
        <div class="row gap-xs">
          <h2 class="card-title">${esc(t('secLoginsTitle'))}</h2>
          <span class="badge num">${sessions.length}</span>
        </div>
      </div>
      <div class="table-wrap is-cards"><table class="responsive-table">
        <thead><tr><th>${esc(t('sec.loginsColUser'))}</th><th>${esc(t('sec.loginsColTTY'))}</th><th>${esc(t('sec.loginsColHost'))}</th><th>${esc(t('sec.loginsColSince'))}</th></tr></thead>
        <tbody>${
          sessions.length === 0
            ? `<tr><td colspan="4" class="empty-cell">${emptyState({ iconName: 'users', title: t('secLoginsEmpty') })}</td></tr>`
            : sessions
                .map(
                  (s) => `<tr><td class="col-primary mono fw-500">${esc(s.user)}</td><td class="mono text-xs" data-label="${esc(t('sec.loginsColTTY'))}">${esc(s.terminal)}</td><td class="mono num text-xs" data-label="${esc(t('sec.loginsColHost'))}">${esc(s.host || '-')}</td><td class="num text-xs nowrap" data-label="${esc(t('sec.loginsColSince'))}">${esc(s.login_at || '-')}</td></tr>`
                )
                .join('')
        }</tbody>
      </table></div>
    </div>
  `;

  const refreshJailsInPlace = async () => {
    try {
      const next = await keelAPI.fail2ban(ctx.scope.signal);
      if (isStale()) return;
      f2b = next || f2b;
      const tbody = body.querySelector('#f2b-jails-body');
      if (tbody) tbody.innerHTML = buildJailsRowsHTML(asArray(f2b?.jails));
      const subEl = body.querySelector('#f2b-sub-msg');
      if (subEl) subEl.textContent = f2b?.message || t('sec.f2bUnavailable');
      const badgeEl = body.querySelector('#f2b-status-badge');
      if (badgeEl) {
        const cls = f2b?.available && f2b?.active ? 'ok' : f2b?.dry_run ? 'warn' : '';
        badgeEl.className = `badge${cls ? ' ' + cls : ''}`;
        badgeEl.textContent = f2b?.available && f2b?.active ? t('status.active') : f2b?.dry_run ? t('dryRunBadge') : t('common.off');
      }
    } catch (err) {
      if (!isStale() && err?.name !== 'AbortError') toast(err.message, 'error');
    }
  };

  const doBan = (btn) => {
    const jail = body.querySelector('#f2b-ban-jail').value.trim() || 'sshd';
    const ipEl = body.querySelector('#f2b-ban-ip');
    const ip = ipEl.value.trim();
    if (!isValidIP(ip)) {
      setFieldError(ipEl, t('sec.hostsInvalidIP'));
      ipEl.focus();
      return;
    }
    setFieldError(ipEl, '');
    withBusy(btn, async () => {
      try {
        await api('/api/v1/security/fail2ban/ban', { method: 'POST', body: { jail, ip } });
        toast(t('sec.f2bBanned', { ip }), 'ok');
        ipEl.value = '';
        await refreshJailsInPlace();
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
        await refreshJailsInPlace();
      } catch (err) { toast(err.message, 'error'); }
    });
  });
}

async function renderToolbox(body, ctx, { reload, isStale, setDirtyChecker, focusHosts = false, clearSkelTimer }) {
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
    clearSkelTimer();
    renderTabError(body, t, err, reload);
    return;
  }

  clearSkelTimer();
  const initialHosts = Array.isArray(hostsResp) ? hostsResp : asArray(hostsResp?.entries);
  const cloneEntries = (src) =>
    src.map((e) => ({
      id: nextID('he'),
      ip: e.ip || '',
      hostnames: asArray(e.hostnames),
      comment: e.comment || '',
      enabled: e.enabled !== false,
    }));

  let baseHosts = cloneEntries(initialHosts);
  let working = cloneEntries(baseHosts);

  const payloadEntries = () => working.map(({ ip, hostnames, comment, enabled }) => ({ ip, hostnames, comment, enabled }));
  let savedSnap = JSON.stringify(payloadEntries());
  const isHostsDirty = () => JSON.stringify(payloadEntries()) !== savedSnap;
  setDirtyChecker(isHostsDirty);

  const dnsText = asArray(info?.dns_servers).join(', ') || '-';
  const swapText = info?.swap_total_bytes ? formatBytes(info.swap_total_bytes) : '0 B';
  const kernelText = info?.kernel_version || '-';
  const osMeta = [info?.os, info?.arch].filter(Boolean).join(' · ');

  body.innerHTML = `
    <div class="grid-4">
      <div class="metric">
        <div class="metric-label"><span>${esc(t('sec.toolboxHostname'))}</span></div>
        <div class="card-title mono truncate mt-sm" title="${esc(info?.hostname || '-')}">${esc(info?.hostname || '-')}</div>
        ${osMeta ? `<div class="metric-foot truncate mt-sm" title="${esc(osMeta)}">${esc(osMeta)}</div>` : ''}
      </div>
      <div class="metric">
        <div class="metric-label"><span>UTC / TZ</span></div>
        <div class="card-title mono truncate mt-sm" title="${esc(info?.timezone || '-')}">${esc(info?.timezone || '-')}</div>
      </div>
      <div class="metric">
        <div class="metric-label"><span>${esc(t('sec.toolboxDNS'))}</span></div>
        <div class="card-title mono num truncate mt-sm" title="${esc(dnsText)}">${esc(dnsText)}</div>
      </div>
      <div class="metric">
        <div class="metric-label"><span>${esc(t('sec.toolboxSwap'))}</span></div>
        <div class="card-title mono num mt-sm">${esc(swapText)}</div>
        <div class="metric-foot mono num truncate mt-sm" title="${esc(kernelText)}">${esc(t('sec.toolboxKernel'))}: ${esc(kernelText)}</div>
      </div>
    </div>

    <section class="card" id="sec-hosts-panel" tabindex="-1">
      <div class="card-head">
        <div>
          <h2 class="card-title">${esc(t('secHostsTitle'))}</h2>
          <div class="card-sub">${esc(t('secToolboxSub'))}</div>
        </div>
        <div class="row gap-xs">
          <span class="badge warn" id="hosts-dirty-badge" hidden>${esc(t('common.unsavedChanges'))}</span>
          <span class="text-xs subtle num" id="hosts-count"></span>
        </div>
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
      <div class="card-body stack-v">
        <div class="form-row-3">
          <div class="field">
            <label for="hn-ip">${esc(t('sec.hostsColIP'))}</label>
            <input class="input mono num" id="hn-ip" placeholder="127.0.0.1" />
          </div>
          <div class="field">
            <label for="hn-names">${esc(t('sec.hostsColDomains'))}</label>
            <input class="input mono" id="hn-names" placeholder="app.local api.local" />
          </div>
          <div class="field">
            <label for="hn-cmt">${esc(t('fw.ruleColComment'))}</label>
            <input class="input" id="hn-cmt" placeholder="${esc(t('common.optional'))}" />
          </div>
        </div>
        <div class="row-between">
          <button type="button" class="btn" id="hn-add">${icon('plus', 13)}<span>${esc(t('sec.hostsAddRow'))}</span></button>
          <div class="action-group">
            <button type="button" class="btn btn-ghost" id="hn-discard" hidden>${esc(t('discardChanges'))}</button>
            <button type="button" class="btn" id="hn-prev">${esc(t('sec.hostsPreviewBtn'))}</button>
            <button type="button" class="btn btn-primary" id="hn-save">${esc(t('sec.hostsSaveBtn'))}</button>
          </div>
        </div>
        <div id="hosts-diff-box"></div>
      </div>
    </section>
  `;

  const syncHostsDirty = () => {
    const dirty = isHostsDirty();
    const badge = body.querySelector('#hosts-dirty-badge');
    if (badge) badge.hidden = !dirty;
    const discardBtn = body.querySelector('#hn-discard');
    if (discardBtn) discardBtn.hidden = !dirty;
  };

  const paintRows = () => {
    const countEl = body.querySelector('#hosts-count');
    if (countEl) countEl.textContent = t('common.totalItems', { total: working.length });
    const tbody = body.querySelector('#hosts-body');
    if (!tbody) return;
    tbody.innerHTML =
      working.length === 0
        ? `<tr><td colspan="5" class="empty-cell">${emptyState({ iconName: 'sites', title: t('noResults') })}</td></tr>`
        : working
            .map(
              (h) => `<tr>
                <td data-label="${esc(t('enabled'))}"><input type="checkbox" data-ht="${esc(h.id)}"${h.enabled ? ' checked' : ''} aria-label="${esc(t('enabled'))}" /></td>
                <td class="mono num text-xs" data-label="${esc(t('sec.hostsColIP'))}">${esc(h.ip)}</td>
                <td class="col-primary mono text-xs">${asArray(h.hostnames).map(esc).join(' ')}</td>
                <td class="text-xs muted" data-label="${esc(t('fw.ruleColComment'))}">${esc(h.comment || '-')}</td>
                <td class="col-actions"><button type="button" class="btn btn-sm btn-ghost" data-hd="${esc(h.id)}" aria-label="${esc(t('delete'))}" title="${esc(t('delete'))}">${icon('trash', 14)}</button></td>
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
  hostsBody?.addEventListener('click', async (e) => {
    const btn = e.target.closest('[data-hd]');
    if (!btn) return;
    const target = working.find((x) => x.id === btn.dataset.hd);
    if (!target) return;
    const summary = `${target.ip} (${asArray(target.hostnames).join(' ')})`;
    const ok = await confirmDialog({
      title: t('confirmDeleteTitle', { name: summary }),
      message: t('confirmDeleteReversible'),
      danger: true,
    });
    if (!ok || isStale()) return;
    working = working.filter((x) => x.id !== target.id);
    paintRows();
  });

  paintRows();

  const addHostRow = () => {
    const ipEl = body.querySelector('#hn-ip');
    const namesEl = body.querySelector('#hn-names');
    const cmtEl = body.querySelector('#hn-cmt');
    const ip = ipEl.value.trim();
    const hostnames = namesEl.value.trim().split(/\s+/).filter(Boolean);
    let invalid = false;
    if (!isValidIP(ip)) {
      setFieldError(ipEl, t('sec.hostsInvalidIP'));
      invalid = true;
    } else {
      setFieldError(ipEl, '');
    }
    if (hostnames.length === 0) {
      setFieldError(namesEl, t('common.required'));
      invalid = true;
    } else {
      setFieldError(namesEl, '');
    }
    if (invalid) {
      (!isValidIP(ip) ? ipEl : namesEl)?.focus();
      return;
    }
    working.push({ id: nextID('he'), ip, hostnames, comment: cmtEl.value.trim(), enabled: true });
    ipEl.value = '';
    namesEl.value = '';
    cmtEl.value = '';
    paintRows();
  };

  body.querySelector('#hn-add')?.addEventListener('click', addHostRow);
  body.querySelector('#hn-discard')?.addEventListener('click', () => {
    working = cloneEntries(baseHosts);
    const diffBox = body.querySelector('#hosts-diff-box');
    if (diffBox) diffBox.innerHTML = '';
    paintRows();
  });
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
        baseHosts = cloneEntries(entries);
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
