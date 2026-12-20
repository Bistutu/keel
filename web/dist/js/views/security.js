// View 17: Security, SSH Hardening, Fail2ban, Active Logins & System Toolbox (#/security).
// Uses keelAPI directly, de-boxed header + tabs-underline synced via syncTabParam, zero inline styles/handlers, 100% i18n.

import { api, keelAPI } from '../api.js';
import {
  esc,
  asArray,
  openModal,
  confirmDialog,
  toast,
  withBusy,
  formatBytes,
  nextID,
} from '../core/dom.js';
import { renderDiff, bindDiffControls } from '../core/diff.js';
import { syncTabParam } from '../core/router.js';
import { icon } from '../icons.js';
import { emptyState } from '../core/widgets.js';

export async function mount(el, ctx) {
  const t = ctx.t;
  const valid = ['ssh', 'fail2ban', 'toolbox'];
  const banPrefill = String(ctx.route.params?.ban || '').trim();
  let tab = banPrefill ? 'fail2ban' : (valid.includes(ctx.route.params?.tab) ? ctx.route.params.tab : 'ssh');

  const tabs = [
    { id: 'ssh', label: t('secTabSSH'), icon: 'key' },
    { id: 'fail2ban', label: t('secTabFail2ban'), icon: 'shield' },
    { id: 'toolbox', label: t('secTabToolbox'), icon: 'settings' },
  ];

  const render = async () => {
    el.innerHTML = `<div class="stack-v">
      <div class="page-header">
        <div>
          <h2 class="page-title">${esc(t('nav_security'))}</h2>
          <p class="page-sub">${esc(t('pageSub_security'))}</p>
        </div>
      </div>
      <div class="tabs-underline" role="tablist" id="sec-tabs">
        ${tabs
          .map(
            (tb) => `<button type="button" class="tab-btn${tb.id === tab ? ' active' : ''}" role="tab" aria-selected="${tb.id === tab ? 'true' : 'false'}" data-tab="${esc(tb.id)}">${icon(tb.icon, 14)}<span>${esc(tb.label)}</span></button>`
          )
          .join('')}
      </div>
      <div class="card" id="sec-body"></div>
    </div>`;

    el.querySelectorAll('#sec-tabs .tab-btn').forEach((b) =>
      b.addEventListener('click', () => {
        tab = b.dataset.tab;
        syncTabParam(tab);
        render();
      })
    );
    const body = el.querySelector('#sec-body');
    if (tab === 'fail2ban') await renderFail2ban(body, ctx, render, banPrefill);
    else if (tab === 'toolbox') await renderToolbox(body, ctx);
    else await renderSSH(body, ctx, render);
  };

  await render();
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

async function renderSSH(body, ctx, reload) {
  const t = ctx.t;
  const [sshResp, keysResp] = await Promise.all([
    keelAPI.sshGet(ctx.scope.signal).catch(() => ({})),
    keelAPI.sshKeys(ctx.scope.signal).catch(() => []),
  ]);
  const s = sshResp?.settings || sshResp || {};
  const dryRun = Boolean(sshResp?.dry_run);
  const keys = asArray(Array.isArray(keysResp) ? keysResp : keysResp?.keys);

  body.innerHTML = `
    <div class="card-head">
      <div>
        <h3 class="card-title">${esc(t('secSSHTitle'))}</h3>
        <div class="card-sub">${esc(t('sec.sshBackupNote'))}</div>
      </div>
      ${dryRun ? `<span class="badge warn">${esc(t('dryRunBadge'))}</span>` : ''}
    </div>
    <div class="card-body stack-v">
      <div class="auth-warning">${icon('alertTriangle', 14)}<span>${esc(t('sec.sshRiskWarn'))}</span></div>
      <div class="form-row-3">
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
        <div class="row gap-xs">
          <button type="button" class="btn" id="ssh-prev">${esc(t('sec.sshPreviewBtn'))}</button>
          <button type="button" class="btn btn-primary" id="ssh-save">${esc(t('sec.sshSaveBtn'))}</button>
        </div>
      </div>
      <div id="ssh-diff-box"></div>

      <div class="row-between mt-md">
        <h3 class="card-title">${esc(t('secSSHKeysTitle'))} (${keys.length})</h3>
        <button type="button" class="btn btn-primary btn-sm" id="ssh-key-add">${icon('plus', 13)}<span>${esc(t('secSSHKeyAdd'))}</span></button>
      </div>
      <div class="table-wrap is-cards"><table class="responsive-table">
        <thead><tr><th>${esc(t('common.type'))}</th><th>SSH-2</th><th>${esc(t('sec.sshKeyName'))}</th><th>${esc(t('colActions'))}</th></tr></thead>
        <tbody>${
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
                .join('')
        }</tbody>
      </table></div>
    </div>
  `;

  const readForm = () => {
    const out = {};
    const port = Number(body.querySelector('#ssh-port').value);
    if (port > 0) out.port = port;
    const root = body.querySelector('#ssh-root').value;
    if (root) out.permit_root_login = root;
    const pw = body.querySelector('#ssh-pw').value;
    if (pw) out.password_authentication = pw;
    const pk = body.querySelector('#ssh-pk').value;
    if (pk) out.pubkey_authentication = pk;
    const tries = Number(body.querySelector('#ssh-tries').value);
    if (tries > 0) out.max_auth_tries = tries;
    const x11 = body.querySelector('#ssh-x11').value;
    if (x11) out.x11_forwarding = x11;
    const grace = Number(body.querySelector('#ssh-grace').value);
    if (grace > 0) out.login_grace_time = grace;
    const alive = body.querySelector('#ssh-alive').value.trim();
    if (alive !== '') out.client_alive_interval = Number(alive) || 0;
    const cnt = body.querySelector('#ssh-cnt').value.trim();
    if (cnt !== '') out.client_alive_count_max = Number(cnt) || 0;
    return out;
  };

  body.querySelector('#ssh-prev')?.addEventListener('click', (e) =>
    withBusy(e.currentTarget, async () => {
      try {
        const res = await keelAPI.sshPreview(readForm());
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
        const res = await keelAPI.sshSave(readForm());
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
    openModal({
      title: t('secSSHKeyAdd'),
      size: 'sm',
      bodyHTML: `<div class="field"><label for="sk-pub">${esc(t('secSSHKeyLabel'))}</label><textarea class="textarea ta-sm mono" id="sk-pub" placeholder="ssh-ed25519 AAAA..."></textarea></div>`,
      footerHTML: `<button type="button" class="btn btn-primary" id="sk-go">${esc(t('save'))}</button>`,
      onMount: (root, close) => {
        root.querySelector('#sk-go')?.addEventListener('click', (e) =>
          withBusy(e.currentTarget, async () => {
            try {
              await keelAPI.sshKeyAdd({ public_key: root.querySelector('#sk-pub').value.trim() });
              toast(t('sec.sshKeyAdded'), 'ok');
              close();
              reload();
            } catch (err) { toast(err.message, 'error'); }
          })
        );
      },
    });
  });

  body.querySelectorAll('[data-key-del]').forEach((b) =>
    b.addEventListener('click', async () => {
      const ok = await confirmDialog({ title: t('confirmDeleteTitle', { name: b.dataset.keyDel }), message: t('sec.sshKeyDeleteConfirm'), danger: true });
      if (!ok) return;
      withBusy(b, async () => {
        try { await keelAPI.sshKeyDelete(b.dataset.keyDel); toast(t('sec.sshKeyDeleted'), 'ok'); reload(); }
        catch (err) { toast(err.message, 'error'); }
      });
    })
  );
}

async function renderFail2ban(body, ctx, reload, banPrefill = '') {
  const t = ctx.t;
  const [f2b, sessionsResp] = await Promise.all([
    keelAPI.fail2ban(ctx.scope.signal).catch(() => ({ available: false, dry_run: true, jails: [] })),
    keelAPI.hostSessions(ctx.scope.signal).catch(() => []),
  ]);
  const jails = asArray(f2b?.jails);
  const sessions = asArray(Array.isArray(sessionsResp) ? sessionsResp : sessionsResp?.sessions);
  const defaultJail = jails[0]?.name || 'sshd';

  body.innerHTML = `
    <div class="card-head">
      <div>
        <h3 class="card-title">${esc(t('secF2BTitle'))}</h3>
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
        <tbody>${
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

      <h3 class="card-title mt-md">${esc(t('secLoginsTitle'))} (${sessions.length})</h3>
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

  body.querySelector('#f2b-ban-btn')?.addEventListener('click', (e) => {
    const jail = body.querySelector('#f2b-ban-jail').value.trim() || 'sshd';
    const ip = body.querySelector('#f2b-ban-ip').value.trim();
    if (!ip) { toast(t('sec.hostsInvalidIP'), 'error'); return; }
    withBusy(e.currentTarget, async () => {
      try {
        await api('/api/v1/security/fail2ban/ban', { method: 'POST', body: { jail, ip } });
        toast(t('sec.f2bBanned', { ip }), 'ok');
        reload();
      } catch (err) {
        toast(err.message, 'error');
      }
    });
  });

  body.querySelectorAll('[data-unban-ip]').forEach((b) =>
    b.addEventListener('click', () =>
      withBusy(b, async () => {
        try {
          await keelAPI.fail2banUnban(b.dataset.unbanJail, b.dataset.unbanIp);
          toast(t('sec.f2bUnbanned', { ip: b.dataset.unbanIp }), 'ok');
          reload();
        } catch (err) { toast(err.message, 'error'); }
      })
    )
  );
}

async function renderToolbox(body, ctx) {
  const t = ctx.t;
  const [info, hostsResp] = await Promise.all([
    keelAPI.toolboxInfo(ctx.scope.signal).catch(() => ({})),
    keelAPI.toolboxHosts(ctx.scope.signal).catch(() => []),
  ]);
  const initialHosts = Array.isArray(hostsResp) ? hostsResp : asArray(hostsResp?.entries);
  let working = initialHosts.map((e) => ({
    id: nextID('he'),
    ip: e.ip || '',
    hostnames: asArray(e.hostnames),
    comment: e.comment || '',
    enabled: e.enabled !== false,
  }));

  body.innerHTML = `
    <div class="card-head">
      <div>
        <h3 class="card-title">${esc(t('secToolboxTitle'))}</h3>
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

      <h3 class="card-title mt-md">${esc(t('secHostsTitle'))}</h3>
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
    </div>
  `;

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
    tbody.querySelectorAll('[data-ht]').forEach((cb) =>
      cb.addEventListener('change', () => {
        const item = working.find((x) => x.id === cb.dataset.ht);
        if (item) item.enabled = cb.checked;
      })
    );
    tbody.querySelectorAll('[data-hd]').forEach((btn) =>
      btn.addEventListener('click', () => {
        working = working.filter((x) => x.id !== btn.dataset.hd);
        paintRows();
      })
    );
  };
  paintRows();

  const payloadEntries = () => working.map(({ ip, hostnames, comment, enabled }) => ({ ip, hostnames, comment, enabled }));

  body.querySelector('#hn-add')?.addEventListener('click', () => {
    const ip = body.querySelector('#hn-ip').value.trim();
    const hostnames = body.querySelector('#hn-names').value.trim().split(/\s+/).filter(Boolean);
    if (!ip || hostnames.length === 0) { toast(t('sec.hostsInvalidIP'), 'error'); return; }
    working.push({ id: nextID('he'), ip, hostnames, comment: body.querySelector('#hn-cmt').value.trim(), enabled: true });
    body.querySelector('#hn-ip').value = '';
    body.querySelector('#hn-names').value = '';
    body.querySelector('#hn-cmt').value = '';
    paintRows();
  });

  body.querySelector('#hn-prev')?.addEventListener('click', (e) =>
    withBusy(e.currentTarget, async () => {
      try {
        const res = await keelAPI.toolboxHostsPreview(payloadEntries());
        const box = body.querySelector('#hosts-diff-box');
        box.innerHTML = `<div class="stack-v">${res.dry_run ? `<span class="badge warn">${esc(t('dryRunBadge'))}</span>` : ''}${renderDiff(res.diff, { path: res.path || '/etc/hosts' })}</div>`;
        bindDiffControls(box);
      } catch (err) { toast(err.message, 'error'); }
    })
  );

  body.querySelector('#hn-save')?.addEventListener('click', (e) =>
    withBusy(e.currentTarget, async () => {
      try {
        const res = await keelAPI.toolboxHostsSave(payloadEntries());
        toast(res.message || (res.dry_run ? t('dryRunBadge') : t('sec.hostsSaved')), res.dry_run ? 'warn' : 'ok');
      } catch (err) { toast(err.message, 'error'); }
    })
  );
}
