// View 17 (PR #7): Security, SSH Hardening, Fail2ban, Active Logins & System Toolbox (#/security).
// Zero dependencies, strict CSP (zero inline styles/handlers), 100% i18n-routed.

import { api } from '../api.js';
import {
  esc,
  asArray,
  openModal,
  confirmDialog,
  toast,
  withBusy,
  formatBytes,
  badgeForStatus,
  nextID,
} from '../core/dom.js';
import { renderDiff, bindDiffControls } from '../core/diff.js';
import { icon } from '../icons.js';
import { cardHead, tabsBar, emptyState } from '../core/widgets.js';

const secAPI = {
  sshGet: (s) => api('/api/v1/security/ssh', { signal: s }),
  sshPreview: (body) => api('/api/v1/security/ssh/preview', { method: 'POST', body }),
  sshSave: (body) => api('/api/v1/security/ssh', { method: 'PUT', body }),
  keysList: (s) => api('/api/v1/security/ssh/keys', { signal: s }),
  keyAdd: (body) => api('/api/v1/security/ssh/keys', { method: 'POST', body }),
  keyDelete: (id) => api(`/api/v1/security/ssh/keys/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  fail2ban: (s) => api('/api/v1/security/fail2ban', { signal: s }),
  unban: (jail, ip) => api('/api/v1/security/fail2ban/unban', { method: 'POST', body: { jail, ip } }),
  sessions: (s) => api('/api/v1/security/sessions', { signal: s }),
  toolboxInfo: (s) => api('/api/v1/toolbox/info', { signal: s }),
  hostsList: (s) => api('/api/v1/toolbox/hosts', { signal: s }),
  hostsPreview: (entries) => api('/api/v1/toolbox/hosts/preview', { method: 'POST', body: { entries } }),
  hostsSave: (entries) => api('/api/v1/toolbox/hosts', { method: 'PUT', body: { entries } }),
};

export async function mount(el, ctx) {
  const t = ctx.t;
  const valid = ['ssh', 'fail2ban', 'toolbox'];
  let tab = valid.includes(ctx.route.params?.tab) ? ctx.route.params.tab : 'ssh';

  const render = async () => {
    el.innerHTML = `<div class="card">
      ${tabsBar(
        [
          { id: 'ssh', label: t('secTabSSH'), icon: 'key' },
          { id: 'fail2ban', label: t('secTabFail2ban'), icon: 'shield' },
          { id: 'toolbox', label: t('secTabToolbox'), icon: 'settings' },
        ],
        tab,
        'sec-tabs'
      )}
      <div id="sec-body"></div>
    </div>`;

    el.querySelectorAll('#sec-tabs .tab-btn').forEach((b) =>
      b.addEventListener('click', () => { tab = b.dataset.tab; render(); })
    );
    const body = el.querySelector('#sec-body');
    if (tab === 'fail2ban') await renderFail2ban(body, ctx, render);
    else if (tab === 'toolbox') await renderToolbox(body, ctx, render);
    else await renderSSH(body, ctx, render);
  };

  await render();
}

function yesNoOptions(current, allowProhibit = false) {
  const vals = allowProhibit ? ['', 'yes', 'no', 'prohibit-password'] : ['', 'yes', 'no'];
  return vals
    .map((v) => `<option value="${esc(v)}"${String(current || '') === v ? ' selected' : ''}>${esc(v || '-')}</option>`)
    .join('');
}

async function renderSSH(body, ctx, reload) {
  const t = ctx.t;
  const [sshResp, keysResp] = await Promise.all([
    secAPI.sshGet(ctx.scope.signal).catch(() => ({})),
    secAPI.keysList(ctx.scope.signal).catch(() => []),
  ]);
  const s = sshResp?.settings || sshResp || {};
  const dryRun = Boolean(sshResp?.dry_run);
  const keys = asArray(Array.isArray(keysResp) ? keysResp : keysResp?.keys);

  body.innerHTML = `
    ${cardHead({
      title: t('secSSHTitle'),
      subtitle: t('secSSHSub'),
      actionsHTML: dryRun ? `<span class="badge warn">${esc(t('dryRunBadge'))}</span>` : '',
    })}
    <div class="card-body stack-v">
      <div class="form-row-3">
        <div class="field"><label for="ssh-port">${esc(t('secSSHPort'))}</label><input class="input num" type="number" id="ssh-port" min="1" max="65535" value="${esc(s.port || 22)}" /></div>
        <div class="field"><label for="ssh-root">${esc(t('secSSHRootLogin'))}</label><select class="select" id="ssh-root">${yesNoOptions(s.permit_root_login, true)}</select></div>
        <div class="field"><label for="ssh-pw">${esc(t('secSSHPasswordAuth'))}</label><select class="select" id="ssh-pw">${yesNoOptions(s.password_authentication)}</select></div>
        <div class="field"><label for="ssh-pk">${esc(t('secSSHPubkeyAuth'))}</label><select class="select" id="ssh-pk">${yesNoOptions(s.pubkey_authentication)}</select></div>
        <div class="field"><label for="ssh-tries">${esc(t('secSSHMaxAuthTries'))}</label><input class="input num" type="number" id="ssh-tries" min="1" max="20" value="${esc(s.max_auth_tries || '')}" /></div>
        <div class="field"><label for="ssh-x11">${esc(t('secSSHX11'))}</label><select class="select" id="ssh-x11">${yesNoOptions(s.x11_forwarding)}</select></div>
        <div class="field"><label for="ssh-grace">${esc(t('secSSHLoginGrace'))}</label><input class="input num" type="number" id="ssh-grace" min="1" max="600" value="${esc(s.login_grace_time || '')}" /></div>
        <div class="field"><label for="ssh-alive">${esc(t('secSSHClientAlive'))}</label><input class="input num" type="number" id="ssh-alive" min="0" max="3600" value="${esc(s.client_alive_interval || '')}" /></div>
        <div class="field"><label for="ssh-cnt">${esc(t('secSSHClientAliveMax'))}</label><input class="input num" type="number" id="ssh-cnt" min="0" max="20" value="${esc(s.client_alive_count_max || '')}" /></div>
      </div>
      <div class="row">
        <button type="button" class="btn" id="ssh-prev">${esc(t('previewDiff'))}</button>
        <button type="button" class="btn btn-primary" id="ssh-save">${esc(t('apply'))}</button>
      </div>
      <div id="ssh-diff-box"></div>

      <div class="row-between mt-md">
        <h3 class="card-title">${esc(t('secSSHKeysTitle'))} (${keys.length})</h3>
        <button type="button" class="btn btn-primary btn-sm" id="ssh-key-add">${icon('plus', 13)}<span>${esc(t('secSSHKeyAdd'))}</span></button>
      </div>
      <div class="table-wrap is-cards"><table class="responsive-table">
        <thead><tr><th>Type</th><th>Fingerprint</th><th>Comment</th><th>${esc(t('colActions'))}</th></tr></thead>
        <tbody>${
          keys.length === 0
            ? `<tr><td colspan="4" class="empty-cell">${emptyState({ iconName: 'key', title: t('secSSHKeysEmpty') })}</td></tr>`
            : keys
                .map(
                  (k) => `<tr>
                    <td class="mono text-xs" data-label="Type">${esc(k.type)}</td>
                    <td class="col-primary mono text-xs truncate max-w-220" title="${esc(k.fingerprint)}">${esc(k.fingerprint)}</td>
                    <td class="text-xs muted" data-label="Comment">${esc(k.comment || '-')}</td>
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
        const res = await secAPI.sshPreview(readForm());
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
        const res = await secAPI.sshSave(readForm());
        toast(res.message || (res.dry_run ? t('dryRunBadge') : t('save')), res.dry_run ? 'warn' : 'ok');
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
      bodyHTML: `<div class="field"><label for="sk-pub">${esc(t('secSSHKeyLabel'))}</label><textarea class="textarea ta-sm" id="sk-pub" placeholder="ssh-ed25519 AAAA... user@laptop"></textarea></div>`,
      footerHTML: `<button type="button" class="btn btn-primary" id="sk-go">${esc(t('save'))}</button>`,
      onMount: (root, close) => {
        root.querySelector('#sk-go')?.addEventListener('click', (e) =>
          withBusy(e.currentTarget, async () => {
            try {
              await secAPI.keyAdd({ public_key: root.querySelector('#sk-pub').value.trim() });
              toast(t('save'), 'ok');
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
      const ok = await confirmDialog({ title: t('confirmDeleteTitle', { name: b.dataset.keyDel }), message: t('confirmDeleteIrreversible'), danger: true });
      if (!ok) return;
      withBusy(b, async () => {
        try { await secAPI.keyDelete(b.dataset.keyDel); toast(t('delete'), 'ok'); reload(); }
        catch (err) { toast(err.message, 'error'); }
      });
    })
  );
}

async function renderFail2ban(body, ctx, reload) {
  const t = ctx.t;
  const [f2b, sessionsResp] = await Promise.all([
    secAPI.fail2ban(ctx.scope.signal).catch(() => ({ available: false, dry_run: true, jails: [] })),
    secAPI.sessions(ctx.scope.signal).catch(() => []),
  ]);
  const jails = asArray(f2b?.jails);
  const sessions = asArray(Array.isArray(sessionsResp) ? sessionsResp : sessionsResp?.sessions);

  body.innerHTML = `
    ${cardHead({
      title: t('secF2BTitle'),
      subtitle: f2b?.message || t('secF2BSub'),
      actionsHTML: `<span class="badge ${f2b?.available && f2b?.active ? 'ok' : f2b?.dry_run ? 'warn' : ''}">${f2b?.available && f2b?.active ? 'ACTIVE' : f2b?.dry_run ? esc(t('dryRunBadge')) : 'OFF'}</span>`,
    })}
    <div class="card-body stack-v">
      <div class="table-wrap is-cards"><table class="responsive-table">
        <thead><tr><th>Jail</th><th>Failed</th><th>Banned</th><th>IPs</th></tr></thead>
        <tbody>${
          jails.length === 0
            ? `<tr><td colspan="4" class="empty-cell">${emptyState({ iconName: 'shield', title: t('secF2BEmpty') })}</td></tr>`
            : jails
                .map((j) => {
                  const ips = asArray(j.banned_ips);
                  return `<tr>
                    <td class="col-primary mono fw-500">${esc(j.name)}</td>
                    <td class="num text-xs" data-label="Failed">${esc(j.currently_failed || 0)} / ${esc(j.total_failed || 0)}</td>
                    <td class="num text-xs" data-label="Banned">${esc(j.currently_banned || 0)} / ${esc(j.total_banned || 0)}</td>
                    <td data-label="IPs">${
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
        <thead><tr><th>${esc(t('username'))}</th><th>TTY</th><th>Host</th><th>Login</th></tr></thead>
        <tbody>${
          sessions.length === 0
            ? `<tr><td colspan="4" class="empty-cell">${emptyState({ iconName: 'users', title: t('secLoginsEmpty') })}</td></tr>`
            : sessions
                .map(
                  (s) => `<tr><td class="col-primary mono fw-500">${esc(s.user)}</td><td class="mono text-xs" data-label="TTY">${esc(s.terminal)}</td><td class="mono text-xs" data-label="Host">${esc(s.host || '-')}</td><td class="num text-xs" data-label="Login">${esc(s.login_at || '-')}</td></tr>`
                )
                .join('')
        }</tbody>
      </table></div>
    </div>
  `;

  body.querySelectorAll('[data-unban-ip]').forEach((b) =>
    b.addEventListener('click', () =>
      withBusy(b, async () => {
        try {
          await secAPI.unban(b.dataset.unbanJail, b.dataset.unbanIp);
          toast(b.dataset.unbanIp, 'ok');
          reload();
        } catch (err) { toast(err.message, 'error'); }
      })
    )
  );
}

async function renderToolbox(body, ctx) {
  const t = ctx.t;
  const [info, hostsResp] = await Promise.all([
    secAPI.toolboxInfo(ctx.scope.signal).catch(() => ({})),
    secAPI.hostsList(ctx.scope.signal).catch(() => []),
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
    ${cardHead({ title: t('secToolboxTitle'), subtitle: t('secToolboxSub') })}
    <div class="card-body stack-v">
      <div class="grid-4">
        <div class="metric"><div class="metric-label"><span>Hostname</span></div><div class="metric-foot mono bold">${esc(info?.hostname || '-')}</div></div>
        <div class="metric"><div class="metric-label"><span>Timezone</span></div><div class="metric-foot mono bold">${esc(info?.timezone || '-')}</div></div>
        <div class="metric"><div class="metric-label"><span>DNS</span></div><div class="metric-foot mono">${asArray(info?.dns_servers).map(esc).join(', ') || '-'}</div></div>
        <div class="metric"><div class="metric-label"><span>Swap / Kernel</span></div><div class="metric-foot mono num">${info?.swap_total_bytes ? formatBytes(info.swap_total_bytes) : '0 B'} · ${esc(info?.kernel_version || '-')}</div></div>
      </div>

      <h3 class="card-title mt-md">${esc(t('secHostsTitle'))}</h3>
      <div class="table-wrap is-cards"><table class="responsive-table">
        <thead><tr><th>${esc(t('enabled'))}</th><th>IP</th><th>Hostnames</th><th>Comment</th><th></th></tr></thead>
        <tbody id="hosts-body"></tbody>
      </table></div>
      <div class="toolbar">
        <input class="input mono toolbar-search" id="hn-ip" placeholder="127.0.0.1" />
        <input class="input mono toolbar-search" id="hn-names" placeholder="app.local api.local" />
        <input class="input toolbar-search" id="hn-cmt" placeholder="Comment" />
        <button type="button" class="btn" id="hn-add">${icon('plus', 13)}<span>${esc(t('create'))}</span></button>
        <span class="spacer"></span>
        <button type="button" class="btn" id="hn-prev">${esc(t('previewDiff'))}</button>
        <button type="button" class="btn btn-primary" id="hn-save">${esc(t('apply'))}</button>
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
                <td data-label="${esc(t('enabled'))}"><input type="checkbox" data-ht="${esc(h.id)}"${h.enabled ? ' checked' : ''} /></td>
                <td class="mono text-xs" data-label="IP">${esc(h.ip)}</td>
                <td class="col-primary mono text-xs">${asArray(h.hostnames).map(esc).join(' ')}</td>
                <td class="text-xs muted" data-label="Comment">${esc(h.comment || '-')}</td>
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
    if (!ip || hostnames.length === 0) return;
    working.push({ id: nextID('he'), ip, hostnames, comment: body.querySelector('#hn-cmt').value.trim(), enabled: true });
    body.querySelector('#hn-ip').value = '';
    body.querySelector('#hn-names').value = '';
    body.querySelector('#hn-cmt').value = '';
    paintRows();
  });

  body.querySelector('#hn-prev')?.addEventListener('click', (e) =>
    withBusy(e.currentTarget, async () => {
      try {
        const res = await secAPI.hostsPreview(payloadEntries());
        const box = body.querySelector('#hosts-diff-box');
        box.innerHTML = `<div class="stack-v">${res.dry_run ? `<span class="badge warn">${esc(t('dryRunBadge'))}</span>` : ''}${renderDiff(res.diff, { path: res.path || '/etc/hosts' })}</div>`;
        bindDiffControls(box);
      } catch (err) { toast(err.message, 'error'); }
    })
  );

  body.querySelector('#hn-save')?.addEventListener('click', (e) =>
    withBusy(e.currentTarget, async () => {
      try {
        const res = await secAPI.hostsSave(payloadEntries());
        toast(res.message || (res.dry_run ? t('dryRunBadge') : t('save')), res.dry_run ? 'warn' : 'ok');
      } catch (err) { toast(err.message, 'error'); }
    })
  );
}
