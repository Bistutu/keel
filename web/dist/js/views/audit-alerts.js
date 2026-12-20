// View 14: Alerts & Audit — 8 alert rule types, multi-channel notifications + test, history, paged audit log + export.

import { keelAPI, api } from '../api.js';
import {
  esc,
  asArray,
  openModal,
  confirmDialog,
  toast,
  withBusy,
  formatTime,
  badgeForStatus,
} from '../core/dom.js';
import { icon } from '../icons.js';
import { cardHead, tabsBar, emptyState } from '../core/widgets.js';

const RULE_TYPES = ['cpu_high', 'mem_high', 'disk_high', 'inode_high', 'service_down', 'cert_expiring', 'drift_detected', 'backup_failed'];

export async function mount(el, ctx) {
  const t = ctx.t;
  const valid = ['rules', 'channels', 'history', 'audit'];
  let tab = valid.includes(ctx.route.params?.tab) ? ctx.route.params.tab : 'rules';
  let auditAction = '';
  let auditOffset = 0;

  const render = async () => {
    el.innerHTML = `<div class="card">
      ${tabsBar(
        [
          { id: 'rules', label: t('tabAlertRules'), icon: 'alerts' },
          { id: 'channels', label: 'Channels', icon: 'external' },
          { id: 'history', label: t('tabActiveAlerts'), icon: 'activity' },
          { id: 'audit', label: t('tabAuditLog'), icon: 'logs' },
        ],
        tab,
        'alerts-tabs'
      )}
      <div id="alerts-body"></div>
    </div>`;
    el.querySelectorAll('#alerts-tabs .tab-btn').forEach((b) =>
      b.addEventListener('click', () => { tab = b.dataset.tab; render(); })
    );
    const body = el.querySelector('#alerts-body');
    if (tab === 'channels') await renderChannels(body, ctx);
    else if (tab === 'history') await renderHistory(body, ctx);
    else if (tab === 'audit') await renderAudit(body, ctx);
    else await renderRules(body, ctx);
  };

  const renderRules = async (body, ctxRef) => {
    const rules = asArray(await keelAPI.alertRules(ctxRef.scope.signal).catch(() => []));
    body.innerHTML = `
      ${cardHead({
        title: t('tabAlertRules'),
        actionsHTML: `<button type="button" class="btn btn-primary btn-sm" id="ar-new">${icon('plus', 13)}<span>${esc(t('create'))}</span></button>`,
      })}
      <div class="table-wrap is-cards"><table class="responsive-table">
        <thead><tr><th>Name</th><th>Type</th><th>Threshold</th><th>Sustain</th><th>Cooldown</th><th>Status</th><th></th></tr></thead>
        <tbody>
          ${
            rules.length === 0
              ? `<tr><td colspan="7" class="empty-cell">${emptyState({ iconName: 'alerts', title: t('alertsEmpty') })}</td></tr>`
              : rules
                  .map(
                    (r) => `<tr>
                      <td class="col-primary fw-500">${esc(r.name)}</td>
                      <td class="mono text-xs" data-label="Type">${esc(r.type)}</td>
                      <td class="mono num" data-label="Threshold">${esc(r.threshold)}</td>
                      <td class="mono num text-xs" data-label="For">${esc(r.for_seconds || 0)}s</td>
                      <td class="mono num text-xs" data-label="Cooldown">${esc(r.cooldown_minutes || 15)}m</td>
                      <td data-label="Status">${badgeForStatus(r.enabled ? 'enabled' : 'disabled')}</td>
                      <td class="col-actions"><button type="button" class="btn btn-sm btn-danger" data-ar-del="${esc(r.id)}" data-ar-name="${esc(r.name)}">${esc(t('delete'))}</button></td>
                    </tr>`
                  )
                  .join('')
          }
        </tbody>
      </table></div>
    `;
    body.querySelector('#ar-new')?.addEventListener('click', () => {
      openModal({
        title: t('tabAlertRules'),
        size: 'sm',
        bodyHTML: `
          <div class="field"><label>Name</label><input class="input" id="r-name" placeholder="High CPU" /></div>
          <div class="form-row">
            <div class="field"><label>Type</label><select class="select" id="r-type">${RULE_TYPES.map((rt) => `<option value="${rt}">${rt}</option>`).join('')}</select></div>
            <div class="field"><label>Threshold</label><input class="input num" id="r-thr" type="number" value="85" /></div>
          </div>
          <div class="form-row">
            <div class="field"><label>For (s)</label><input class="input num" id="r-for" type="number" value="60" /></div>
            <div class="field"><label>Cooldown (m)</label><input class="input num" id="r-cd" type="number" value="15" /></div>
          </div>
          <div class="field"><label>Quiet Hours (optional)</label><input class="input mono" id="r-qh" placeholder="22:00-07:00" /></div>
        `,
        footerHTML: `<button type="button" class="btn btn-primary" id="r-save">${esc(t('save'))}</button>`,
        onMount: (root, close) => {
          root.querySelector('#r-save')?.addEventListener('click', (e) =>
            withBusy(e.currentTarget, async () => {
              try {
                await keelAPI.saveAlertRule({
                  name: root.querySelector('#r-name').value.trim(),
                  type: root.querySelector('#r-type').value,
                  threshold: Number(root.querySelector('#r-thr').value) || 0,
                  for_seconds: Number(root.querySelector('#r-for').value) || 0,
                  cooldown_minutes: Number(root.querySelector('#r-cd').value) || 15,
                  quiet_hours: root.querySelector('#r-qh').value.trim(),
                  enabled: true,
                }, false);
                toast(t('save'), 'ok');
                close();
                render();
              } catch (err) { toast(err.message, 'error'); }
            })
          );
        },
      });
    });
    body.querySelectorAll('[data-ar-del]').forEach((b) =>
      b.addEventListener('click', async () => {
        const ok = await confirmDialog({ title: t('confirmDeleteTitle', { name: b.dataset.arName }), message: t('confirmDeleteIrreversible'), danger: true });
        if (!ok) return;
        withBusy(b, async () => {
          try { await keelAPI.deleteAlertRule(b.dataset.arDel); toast(t('delete'), 'ok'); render(); }
          catch (err) { toast(err.message, 'error'); }
        });
      })
    );
  };

  const renderChannels = async (body, ctxRef) => {
    const list = asArray(await keelAPI.alertChannels(ctxRef.scope.signal).catch(() => []));
    const CHANNEL_META = [
      { value: 'webhook', label: 'webhook', urlLabel: 'Target URL', urlPh: 'https://hooks.example/alert', secLabel: 'HMAC Secret (optional)', secPh: 'X-Keel-Signature key', hint: 'POST JSON event with optional HMAC-SHA256 signature.' },
      { value: 'slack', label: 'slack', urlLabel: 'Webhook URL', urlPh: 'https://hooks.slack.com/services/...', secLabel: 'Secret (optional)', secPh: 'not required', hint: 'Slack incoming webhook JSON payload.' },
      { value: 'discord', label: 'discord', urlLabel: 'Webhook URL', urlPh: 'https://discord.com/api/webhooks/...', secLabel: 'Secret (optional)', secPh: 'not required', hint: 'Discord webhook JSON payload.' },
      { value: 'telegram', label: 'telegram', urlLabel: 'Override URL (optional)', urlPh: 'https://api.telegram.org/bot.../sendMessage', secLabel: 'Bot Token', secPh: '123456:ABC...', hint: 'Telegram Bot API sendMessage using vault bot token and Chat ID.' },
      { value: 'dingtalk', label: 'dingtalk', urlLabel: 'Webhook URL', urlPh: 'https://oapi.dingtalk.com/robot/send?access_token=...', secLabel: 'Signing Secret (optional)', secPh: 'SEC...', hint: 'Appends HMAC-SHA256 timestamp & sign when signing secret is set.' },
      { value: 'feishu', label: 'feishu', urlLabel: 'Webhook URL', urlPh: 'https://open.feishu.cn/open-apis/bot/v2/hook/...', secLabel: 'Signing Secret (optional)', secPh: 'secret key', hint: 'Includes HMAC-SHA256 timestamp & sign in JSON body when set.' },
      { value: 'wecom', label: 'wecom', urlLabel: 'Webhook URL', urlPh: 'https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=...', secLabel: 'Secret (optional)', secPh: 'not required', hint: 'Sends WeCom group robot markdown message.' },
      { value: 'bark', label: 'bark', urlLabel: 'Push URL', urlPh: 'https://api.day.app/<device_key>', secLabel: 'Bearer Token (optional)', secPh: 'optional server token', hint: 'POST JSON {title, body, group: "keel", level} to Bark server.' },
      { value: 'ntfy', label: 'ntfy', urlLabel: 'Topic URL', urlPh: 'https://ntfy.sh/<topic>', secLabel: 'Access Token (optional)', secPh: 'tk_...', hint: 'POST plain text with Title, Priority, and Tags headers.' },
    ];
    const openChannelModal = (existing = null) => {
      const curType = existing?.type || 'webhook';
      const optionsHTML = CHANNEL_META.map(
        (m) => `<option value="${esc(m.value)}"${m.value === curType ? ' selected' : ''}>${esc(m.label)}</option>`
      ).join('');
      const isEnabled = existing ? Boolean(existing.enabled) : true;
      openModal({
        title: existing ? 'Edit Notification Channel' : 'Notification Channel',
        size: 'sm',
        bodyHTML: `
          <div class="field"><label>Name</label><input class="input" id="c-name" value="${esc(existing?.name || '')}" placeholder="Ops Alert" /></div>
          <div class="field"><label>Type</label><select class="select" id="c-type">${optionsHTML}</select></div>
          <div class="field" id="c-chat-wrap"><label>Chat ID</label><input class="input mono" id="c-chat" value="${esc(existing?.chat_id || '')}" placeholder="-1001234567890" /></div>
          <div class="field"><label id="c-url-lbl">Target URL</label><input class="input mono" id="c-url" value="${esc(existing?.target_url || '')}" placeholder="https://hooks.example/alert" /></div>
          <div class="field"><label id="c-sec-lbl">HMAC Secret (optional)</label><input class="input mono" id="c-sec" type="password" autocomplete="off" placeholder="X-Keel-Signature key" /></div>
          <div class="field"><label class="checkbox"><input type="checkbox" id="c-enabled"${isEnabled ? ' checked' : ''} /> <span>${esc(t('enabled'))}</span></label></div>
          <p class="text-xs muted" id="c-hint"></p>
        `,
        footerHTML: `<button type="button" class="btn btn-primary" id="c-save">${esc(t('save'))}</button>`,
        onMount: (root, close) => {
          const typeEl = root.querySelector('#c-type');
          const chatWrap = root.querySelector('#c-chat-wrap');
          const chatEl = root.querySelector('#c-chat');
          const urlLbl = root.querySelector('#c-url-lbl');
          const urlEl = root.querySelector('#c-url');
          const secLbl = root.querySelector('#c-sec-lbl');
          const secEl = root.querySelector('#c-sec');
          const enabledEl = root.querySelector('#c-enabled');
          const hintEl = root.querySelector('#c-hint');
          const applyMeta = () => {
            const meta = CHANNEL_META.find((m) => m.value === typeEl.value) || CHANNEL_META[0];
            chatWrap.hidden = typeEl.value !== 'telegram';
            urlLbl.textContent = meta.urlLabel;
            urlEl.placeholder = meta.urlPh;
            secLbl.textContent = meta.secLabel;
            secEl.placeholder = existing?.has_secret ? 'Leave blank to keep existing secret' : meta.secPh;
            hintEl.textContent = meta.hint;
          };
          typeEl?.addEventListener('change', applyMeta);
          applyMeta();
          root.querySelector('#c-save')?.addEventListener('click', (e) =>
            withBusy(e.currentTarget, async () => {
              try {
                const payload = {
                  name: root.querySelector('#c-name').value.trim(),
                  type: typeEl.value,
                  target_url: urlEl.value.trim(),
                  chat_id: typeEl.value === 'telegram' ? chatEl.value.trim() : '',
                  secret: secEl.value,
                  enabled: Boolean(enabledEl?.checked),
                };
                if (existing?.id) payload.id = existing.id;
                await keelAPI.saveAlertChannel(payload);
                toast(t('save'), 'ok');
                close();
                render();
              } catch (err) { toast(err.message, 'error'); }
            })
          );
        },
      });
    };
    body.innerHTML = `
      ${cardHead({
        title: 'Notification Channels',
        actionsHTML: `<button type="button" class="btn btn-primary btn-sm" id="ch-new">${icon('plus', 13)}<span>${esc(t('create'))}</span></button>`,
      })}
      <div class="table-wrap is-cards"><table class="responsive-table">
        <thead><tr><th>Name</th><th>Type</th><th>Target</th><th>Secret</th><th>Status</th><th></th></tr></thead>
        <tbody>
          ${
            list.length === 0
              ? `<tr><td colspan="6" class="empty-cell">${emptyState({ iconName: 'external', title: t('noResults') })}</td></tr>`
              : list
                  .map((c) => {
                    const target = c.type === 'telegram' ? (c.chat_id || c.target_url || '-') : (c.target_url || '-');
                    return `<tr>
                      <td class="col-primary fw-500">${esc(c.name)}</td>
                      <td data-label="Type"><span class="badge info">${esc(c.type)}</span></td>
                      <td class="mono text-xs" data-label="Target">${esc(target)}</td>
                      <td data-label="Secret">${c.has_secret ? '<span class="badge ok">configured</span>' : '<span class="badge">-</span>'}</td>
                      <td data-label="Status">${badgeForStatus(c.enabled ? 'enabled' : 'disabled')}</td>
                      <td class="col-actions"><div class="table-actions">
                        <button type="button" class="btn btn-sm" data-ch-test="${esc(c.id)}">${esc(t('alertTestSend'))}</button>
                        <button type="button" class="btn btn-sm" data-ch-edit="${esc(c.id)}">${esc(t('edit'))}</button>
                        <button type="button" class="btn btn-sm btn-danger" data-ch-del="${esc(c.id)}" data-ch-name="${esc(c.name)}">${esc(t('delete'))}</button>
                      </div></td>
                    </tr>`;
                  })
                  .join('')
          }
        </tbody>
      </table></div>
    `;
    body.querySelector('#ch-new')?.addEventListener('click', () => openChannelModal(null));
    body.querySelectorAll('[data-ch-edit]').forEach((b) =>
      b.addEventListener('click', () => {
        const existing = list.find((c) => c.id === b.dataset.chEdit);
        if (existing) openChannelModal(existing);
      })
    );
    body.querySelectorAll('[data-ch-test]').forEach((b) =>
      b.addEventListener('click', () =>
        withBusy(b, async () => {
          try {
            const res = await keelAPI.testAlertChannel(b.dataset.chTest);
            if (res && res.ok === false) toast(res.error || 'Delivery failed', 'error');
            else toast('OK', 'ok');
          } catch (err) { toast(err.message, 'error'); }
        })
      )
    );
    body.querySelectorAll('[data-ch-del]').forEach((b) =>
      b.addEventListener('click', async () => {
        const ok = await confirmDialog({ title: t('confirmDeleteTitle', { name: b.dataset.chName }), message: t('confirmDeleteIrreversible'), danger: true });
        if (!ok) return;
        withBusy(b, async () => {
          try { await keelAPI.deleteAlertChannel(b.dataset.chDel); toast(t('delete'), 'ok'); render(); }
          catch (err) { toast(err.message, 'error'); }
        });
      })
    );
  };

  const renderHistory = async (body, ctxRef) => {
    const events = asArray(await keelAPI.alertHistory(100, ctxRef.scope.signal).catch(() => []));
    body.innerHTML = `
      ${cardHead({ title: t('tabActiveAlerts') })}
      <div class="table-wrap is-cards"><table class="responsive-table">
        <thead><tr><th>Time</th><th>State</th><th>Rule</th><th>Message</th></tr></thead>
        <tbody>${
          events.length === 0
            ? `<tr><td colspan="4" class="empty-cell">${emptyState({ iconName: 'checkCircle', title: t('alertsEmpty') })}</td></tr>`
            : events.map((ev) => `<tr><td class="num text-xs nowrap" data-label="Time">${formatTime(ev.timestamp, ctxRef.lang())}</td><td data-label="State">${badgeForStatus(ev.status || ev.kind || 'info')}</td><td class="col-primary fw-500">${esc(ev.rule_name || ev.rule_id || '-')}</td><td class="text-xs muted" data-label="Message">${esc(ev.message || '')}</td></tr>`).join('')
        }</tbody>
      </table></div>
    `;
  };

  let auditChainReport = null;
  let auditChainError = '';

  const renderIntegrityBar = (barEl) => {
    if (!barEl) return;
    if (auditChainError) {
      barEl.innerHTML = `<div class="attention-item"><div class="attention-left"><span class="badge danger">ERROR</span><span class="text-xs muted">${esc(auditChainError)}</span></div></div>`;
      return;
    }
    if (!auditChainReport) {
      barEl.innerHTML = `<div class="attention-item"><div class="attention-left"><span class="badge">UNVERIFIED</span><span class="text-xs muted">Click Verify Chain to validate SHA-256 audit log integrity.</span></div></div>`;
      return;
    }
    const r = auditChainReport;
    const total = Number(r.total_events || 0);
    const chained = Number(r.chained_events || 0);
    const legacy = Number(r.legacy_unhashed_events || 0);
    const counts = `total: ${esc(total)} · chained: ${esc(chained)} · legacy: ${esc(legacy)}`;
    if (r.ok) {
      const fullHead = String(r.head_hash || '');
      const shortHead = fullHead ? `${fullHead.slice(0, 12)}...` : '-';
      barEl.innerHTML = `<div class="attention-item"><div class="attention-left"><span class="badge ok">CHAIN OK</span><span class="text-xs mono muted">${counts} · head: <span title="${esc(fullHead)}">${esc(shortHead)}</span></span></div></div>`;
    } else {
      const line = Number(r.first_broken_line || 0);
      const reason = String(r.reason || 'hash chain mismatch');
      barEl.innerHTML = `<div class="attention-item"><div class="attention-left"><span class="badge danger">TAMPERED</span><span class="text-xs mono muted">line ${esc(line)}: ${esc(reason)} (${counts})</span></div></div>`;
    }
  };

  const renderAudit = async (body, ctxRef) => {
    const resp = await keelAPI.audit({ limit: 50, offset: auditOffset, action: auditAction }, ctxRef.scope.signal);
    const items = Array.isArray(resp) ? resp : asArray(resp?.items || resp?.events);
    body.innerHTML = `
      ${cardHead({
        title: t('tabAuditLog'),
        actionsHTML: `
          <input class="input toolbar-search mono" id="aud-act" value="${esc(auditAction)}" placeholder="action filter..." />
          <button type="button" class="btn btn-sm" id="aud-verify">${icon('checkCircle', 13)}<span>Verify Chain</span></button>
          <a class="btn btn-sm" href="${esc(keelAPI.auditExportURL('jsonl'))}" download>JSONL</a>
          <a class="btn btn-sm" href="${esc(keelAPI.auditExportURL('csv'))}" download>CSV</a>
        `,
      })}
      <div id="aud-integrity"></div>
      <div class="table-wrap is-cards"><table class="responsive-table">
        <thead><tr><th>Time</th><th>Status</th><th>Action</th><th>Target</th><th>Actor</th><th>Summary</th></tr></thead>
        <tbody>${
          items.length === 0
            ? `<tr><td colspan="6" class="empty-cell">${emptyState({ iconName: 'logs', title: t('auditEmpty') })}</td></tr>`
            : items.map((e) => `<tr><td class="num text-xs nowrap" data-label="Time">${formatTime(e.timestamp, ctxRef.lang())}</td><td data-label="Status">${badgeForStatus(e.status)}</td><td class="col-primary mono text-xs">${esc(e.action)}</td><td class="mono text-xs" data-label="Target">${esc(e.target)}</td><td class="text-xs nowrap" data-label="Actor">${esc(e.actor)} (${esc(e.source)})</td><td class="text-xs muted" data-label="Summary">${esc(e.summary)}</td></tr>`).join('')
        }</tbody>
      </table></div>
      <div class="card-foot">
        <button type="button" class="btn btn-sm" id="aud-prev"${auditOffset === 0 ? ' disabled' : ''}>←</button>
        <span class="mono text-xs subtle">offset ${esc(auditOffset)}</span>
        <button type="button" class="btn btn-sm" id="aud-next"${items.length < 50 ? ' disabled' : ''}>→</button>
      </div>
    `;
    const barEl = body.querySelector('#aud-integrity');
    renderIntegrityBar(barEl);
    body.querySelector('#aud-verify')?.addEventListener('click', (e) =>
      withBusy(e.currentTarget, async () => {
        try {
          auditChainError = '';
          auditChainReport = await api('/api/v1/audit/verify', { signal: ctxRef.scope.signal });
          renderIntegrityBar(barEl);
          if (auditChainReport?.ok) toast('Audit chain verified', 'ok');
          else toast(`Audit chain broken at line ${auditChainReport?.first_broken_line || '?'}`, 'error');
        } catch (err) {
          auditChainReport = null;
          auditChainError = err?.message || 'Verification failed';
          renderIntegrityBar(barEl);
          toast(auditChainError, 'error');
        }
      })
    );
    body.querySelector('#aud-act')?.addEventListener('keydown', (e) => { if (e.key === 'Enter') { auditAction = e.target.value.trim(); auditOffset = 0; renderAudit(body, ctxRef); } });
    body.querySelector('#aud-prev')?.addEventListener('click', () => { auditOffset = Math.max(0, auditOffset - 50); renderAudit(body, ctxRef); });
    body.querySelector('#aud-next')?.addEventListener('click', () => { auditOffset += 50; renderAudit(body, ctxRef); });
  };

  await render();
}
