// View 14: Alerts & Audit — de-boxed header + underline tabs, full rule CRUD (target/severity/channels/probe_down),
// active firing state + delivery results, 9 localized channel types, and persisted SHA-256 audit chain verification.

import { api, apiDownload, keelAPI } from '../api.js';
import {
  esc,
  asArray,
  formModal,
  confirmDialog,
  toast,
  withBusy,
  formatTime,
  badgeForStatus,
  prefersReducedMotion,
} from '../core/dom.js';
import { syncTabParam } from '../core/router.js';
import { icon } from '../icons.js';
import { cardHead, emptyState } from '../core/widgets.js';

function playTabEnter(node) {
  if (!node || prefersReducedMotion()) return;
  node.classList.remove('view-enter');
  void node.offsetWidth;
  node.classList.add('view-enter');
  node.addEventListener('animationend', () => node.classList.remove('view-enter'), { once: true });
}

const AUDIT_VERIFY_KEY = 'keel_audit_verify_v1';
const AUDIT_PAGE_SIZE = 50;

const RULE_TYPE_KEYS = {
  cpu_high: 'alerts.typeCpuHigh',
  mem_high: 'alerts.typeMemHigh',
  disk_high: 'alerts.typeDiskHigh',
  inode_high: 'alerts.typeInodeHigh',
  service_down: 'alerts.typeServiceDown',
  cert_expiring: 'alerts.typeCertExpiring',
  drift_detected: 'alerts.typeDriftDetected',
  backup_failed: 'alerts.typeBackupFailed',
  probe_down: 'alerts.typeProbeDown',
};
const RULE_TYPES = Object.keys(RULE_TYPE_KEYS);

const SEVERITY_KEYS = {
  info: 'alerts.severityInfo',
  warning: 'alerts.severityWarn',
  critical: 'alerts.severityCritical',
};

const CHANNEL_HINTS = {
  webhook: 'alerts.hintWebhook',
  slack: 'alerts.hintSlack',
  discord: 'alerts.hintDiscord',
  telegram: 'alerts.hintTelegram',
  dingtalk: 'alerts.hintDingtalk',
  feishu: 'alerts.hintFeishu',
  wecom: 'alerts.hintWecom',
  bark: 'alerts.hintBark',
  ntfy: 'alerts.hintNtfy',
};
const CHANNEL_TYPES = Object.keys(CHANNEL_HINTS);

function readCachedVerify() {
  try {
    const raw = sessionStorage.getItem(AUDIT_VERIFY_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw);
    return parsed && parsed.report ? parsed : null;
  } catch {
    return null;
  }
}

function writeCachedVerify(report) {
  const entry = { report, checkedAt: new Date().toISOString() };
  try {
    sessionStorage.setItem(AUDIT_VERIFY_KEY, JSON.stringify(entry));
  } catch { /* ignore storage quota */ }
  return entry;
}

function severityBadge(sev, t) {
  const s = String(sev || 'warning').toLowerCase();
  const tone = s === 'critical' ? 'danger' : s === 'info' ? 'info' : 'warn';
  const label = SEVERITY_KEYS[s] ? t(SEVERITY_KEYS[s]) : s;
  return `<span class="badge ${tone}">${esc(label)}</span>`;
}

function ruleTypeLabel(type, t) {
  const k = RULE_TYPE_KEYS[type];
  return k ? t(k) : String(type || '-');
}

export async function mount(el, ctx) {
  const t = ctx.t;
  const rawTab = ctx.route.params?.tab;
  const validTabs = ['rules', 'channels', 'history', 'audit'];
  let tab = rawTab === 'active' ? 'history' : (validTabs.includes(rawTab) ? rawTab : 'rules');
  let pendingRulePrefill = null;
  const paramType = String(ctx.route.params?.type || '').trim();
  const paramTarget = String(ctx.route.params?.target || '').trim();
  if (RULE_TYPES.includes(paramType)) {
    pendingRulePrefill = { type: paramType, target: paramTarget };
    if (!rawTab) tab = 'rules';
  }

  let auditAction = '';
  let auditOffset = 0;
  let cachedVerify = readCachedVerify();
  let verifyError = '';
  let searchTimer = null;
  let tabGen = 0;
  let auditGen = 0;

  ctx.scope.onCleanup(() => {
    if (searchTimer) {
      clearTimeout(searchTimer);
      searchTimer = null;
    }
  });

  const tabDefs = [
    { id: 'rules', label: t('alerts.rulesTab'), icon: 'alerts' },
    { id: 'channels', label: t('alerts.channelsTab'), icon: 'external' },
    { id: 'history', label: t('alerts.activeTab'), icon: 'activity' },
    { id: 'audit', label: t('alerts.auditTab'), icon: 'logs' },
  ];

  el.innerHTML = `
    <header class="page-header">
      <div>
        <h1 class="page-title">${esc(t('nav_alerts'))}</h1>
        <p class="page-subtitle">${esc(t('pageSub_alerts'))}</p>
      </div>
      <div class="page-actions" id="alerts-header-actions"></div>
    </header>
    <div class="tabs-underline" id="alerts-tabs" role="tablist">
      ${tabDefs.map((d) => `<button type="button" class="tab-btn${d.id === tab ? ' active' : ''}" data-tab="${esc(d.id)}" role="tab" aria-selected="${d.id === tab ? 'true' : 'false'}">${icon(d.icon, 14)}<span>${esc(d.label)}</span></button>`).join('')}
    </div>
    <div id="alerts-body"></div>
  `;

  const headerActions = el.querySelector('#alerts-header-actions');
  const tabsEl = el.querySelector('#alerts-tabs');
  const body = el.querySelector('#alerts-body');
  const headerHandlers = { newRule: null, newChannel: null, verifyAudit: null };

  headerActions?.addEventListener('click', (e) => {
    const btn = e.target.closest('button');
    if (!btn) return;
    if (btn.id === 'ar-new-hdr') headerHandlers.newRule?.();
    else if (btn.id === 'ch-new-hdr') headerHandlers.newChannel?.();
    else if (btn.id === 'aud-verify-hdr') headerHandlers.verifyAudit?.(btn);
  });

  const syncHeaderAndTabs = () => {
    tabsEl?.querySelectorAll('.tab-btn').forEach((b) => {
      const on = b.dataset.tab === tab;
      b.classList.toggle('active', on);
      b.setAttribute('aria-selected', on ? 'true' : 'false');
    });
    if (!headerActions) return;
    headerActions.innerHTML = tab === 'rules'
      ? `<button type="button" class="btn btn-primary btn-sm" id="ar-new-hdr">${icon('plus', 13)}<span>${esc(t('alerts.addRule'))}</span></button>`
      : tab === 'channels'
        ? `<button type="button" class="btn btn-primary btn-sm" id="ch-new-hdr">${icon('plus', 13)}<span>${esc(t('alerts.addChannel'))}</span></button>`
        : tab === 'audit'
          ? `<button type="button" class="btn btn-sm" id="aud-verify-hdr">${icon('checkCircle', 13)}<span>${esc(t('audit.verifyBtn'))}</span></button>`
          : '';
  };

  const renderTab = async ({ animate = false } = {}) => {
    const myGen = ++tabGen;
    const isStale = () => myGen !== tabGen || ctx.scope.signal.aborted;
    if (searchTimer) {
      clearTimeout(searchTimer);
      searchTimer = null;
    }
    headerHandlers.newRule = null;
    headerHandlers.newChannel = null;
    headerHandlers.verifyAudit = null;
    syncHeaderAndTabs();

    if (tab === 'channels') await renderChannels(body, isStale);
    else if (tab === 'history') await renderHistory(body, isStale);
    else if (tab === 'audit') await mountAuditTab(body, isStale);
    else await renderRules(body, isStale);

    if (!isStale() && animate) playTabEnter(body);
  };

  tabsEl?.addEventListener('click', (e) => {
    const btn = e.target.closest('.tab-btn[data-tab]');
    if (!btn) return;
    const nextTab = btn.dataset.tab === 'active' ? 'history' : (validTabs.includes(btn.dataset.tab) ? btn.dataset.tab : 'rules');
    if (nextTab === tab) return;
    tab = nextTab;
    syncTabParam(tab);
    renderTab({ animate: true });
  });

  const renderRules = async (body, isStale = () => false) => {
    const [rulesResp, channelsResp, probesResp] = await Promise.all([
      keelAPI.alertRules(ctx.scope.signal).catch(() => []),
      keelAPI.alertChannels(ctx.scope.signal).catch(() => []),
      api('/api/v1/probes', { signal: ctx.scope.signal }).catch(() => ({ targets: [] })),
    ]);
    if (isStale()) return;
    const rules = asArray(rulesResp);
    const channels = asArray(channelsResp);
    const probes = asArray(probesResp?.targets).map((p) => p?.target).filter((p) => p?.id);
    const chMap = new Map(channels.map((c) => [c.id, c.name || c.id]));

    const openRuleModal = (existing = null) => {
      const isEdit = Boolean(existing?.id);
      const initType = RULE_TYPES.includes(existing?.type) ? existing.type : 'cpu_high';
      const initSev = SEVERITY_KEYS[existing?.severity] ? existing.severity : 'warning';
      const selectedChs = new Set(asArray(existing?.channel_ids));
      const initTarget = existing?.target || '';

      const chChecklistHTML = channels.length === 0
        ? `<div class="text-xs subtle">${esc(t('alerts.noChannels'))}</div>`
        : `<div class="stack-v">${channels
            .map(
              (c) => `<label class="checkbox"><input type="checkbox" name="channel_ids" value="${esc(c.id)}"${selectedChs.has(c.id) ? ' checked' : ''} /> <span>${esc(c.name)} <span class="badge info">${esc(c.type)}</span></span></label>`
            )
            .join('')}</div>`;

      const hasMatchedProbe = initTarget && initTarget !== '*' && probes.some((p) => p.id === initTarget);
      const probeOptsHTML = [
        `<option value="*"${initTarget === '' || initTarget === '*' ? ' selected' : ''}>${esc(t('common.all'))} (*)</option>`,
        ...probes.map(
          (p) => `<option value="${esc(p.id)}"${initTarget === p.id ? ' selected' : ''}>${esc(p.name || p.id)} (${esc(p.id)})</option>`
        ),
        ...(initTarget && initTarget !== '*' && !hasMatchedProbe
          ? [`<option value="${esc(initTarget)}" selected>${esc(initTarget)}</option>`]
          : []),
      ].join('');

      formModal({
        title: isEdit ? t('alerts.editRule') : t('alerts.addRule'),
        size: 'md',
        submitLabel: t('common.save'),
        cancelLabel: t('common.cancel'),
        bodyHTML: `
          <div class="form-grid">
            <div class="field">
              <label for="r-name">${esc(t('alerts.ruleName'))}</label>
              <input class="input" id="r-name" name="name" value="${esc(existing?.name || '')}" />
            </div>
            <div class="field">
              <label for="r-type">${esc(t('alerts.ruleType'))}</label>
              <select class="select" id="r-type" name="type">
                ${RULE_TYPES.map((rt) => `<option value="${esc(rt)}"${rt === initType ? ' selected' : ''}>${esc(ruleTypeLabel(rt, t))}</option>`).join('')}
              </select>
            </div>
          </div>
          <div class="form-grid">
            <div class="field">
              <label for="r-sev">${esc(t('alerts.ruleSeverity'))}</label>
              <select class="select" id="r-sev" name="severity">
                ${Object.keys(SEVERITY_KEYS).map((sv) => `<option value="${esc(sv)}"${sv === initSev ? ' selected' : ''}>${esc(t(SEVERITY_KEYS[sv]))}</option>`).join('')}
              </select>
            </div>
            <div class="field">
              <label for="r-thr">${esc(t('alerts.ruleThreshold'))}</label>
              <input class="input num" id="r-thr" name="threshold" type="number" step="any" value="${esc(existing?.threshold ?? 85)}" />
            </div>
          </div>
          <div class="field" id="r-target-text-wrap">
            <label for="r-target">${esc(t('alerts.ruleTarget'))}</label>
            <input class="input mono" id="r-target" value="${esc(initTarget)}" placeholder="*" />
            <div class="field-hint">${esc(t('alerts.ruleTargetHint'))}</div>
          </div>
          <div class="field" id="r-target-probe-wrap" hidden>
            <label for="r-probe-sel">${esc(t('alerts.ruleTarget'))}</label>
            <select class="select" id="r-probe-sel">${probeOptsHTML}</select>
            <div class="field-hint">${esc(t('alerts.ruleTargetHint'))}</div>
          </div>
          <div class="form-grid">
            <div class="field">
              <label for="r-for">${esc(t('alerts.ruleDuration'))}</label>
              <input class="input num" id="r-for" name="for_seconds" type="number" min="0" value="${esc(existing?.for_seconds ?? 60)}" />
            </div>
            <div class="field">
              <label for="r-cd">${esc(t('cronColSchedule'))} (min)</label>
              <input class="input num" id="r-cd" name="cooldown_minutes" type="number" min="0" value="${esc(existing?.cooldown_minutes ?? 15)}" />
            </div>
          </div>
          <div class="field">
            <label for="r-qh">${esc(t('common.optional'))} — HH:MM-HH:MM (UTC)</label>
            <input class="input mono" id="r-qh" name="quiet_hours" value="${esc(existing?.quiet_hours || '')}" placeholder="22:00-07:00" />
          </div>
          <div class="field">
            <label>${esc(t('alerts.ruleChannels'))}</label>
            ${chChecklistHTML}
            <div class="badge warn" id="r-ch-warn" hidden>${esc(t('alerts.ruleChannelsHint'))}</div>
          </div>
          <div class="field">
            <label class="checkbox"><input type="checkbox" id="r-enabled"${existing?.enabled === false ? '' : ' checked'} /> <span>${esc(t('alerts.ruleEnabled'))}</span></label>
          </div>
        `,
        onOpen: ({ form }) => {
          const typeEl = form.querySelector('#r-type');
          const txtWrap = form.querySelector('#r-target-text-wrap');
          const probeWrap = form.querySelector('#r-target-probe-wrap');
          const chWarn = form.querySelector('#r-ch-warn');
          const syncTargetUI = () => {
            const isProbe = typeEl.value === 'probe_down';
            txtWrap.hidden = isProbe;
            probeWrap.hidden = !isProbe;
          };
          const syncChWarn = () => {
            const checked = form.querySelectorAll('input[name="channel_ids"]:checked').length;
            if (chWarn) chWarn.hidden = checked > 0;
          };
          typeEl?.addEventListener('change', syncTargetUI);
          form.querySelectorAll('input[name="channel_ids"]').forEach((cb) => cb.addEventListener('change', syncChWarn));
          syncTargetUI();
          syncChWarn();
        },
        onSubmit: async ({ form, setFieldError }) => {
          const nameEl = form.querySelector('#r-name');
          const name = nameEl.value.trim();
          if (!name) {
            setFieldError(nameEl, t('common.required'));
            return false;
          }
          const ruleType = form.querySelector('#r-type').value;
          const targetVal = ruleType === 'probe_down'
            ? (form.querySelector('#r-probe-sel')?.value || '')
            : (form.querySelector('#r-target')?.value.trim() || '');
          const channelIDs = [...form.querySelectorAll('input[name="channel_ids"]:checked')].map((n) => n.value);

          const payload = {
            name,
            type: ruleType,
            target: targetVal,
            severity: form.querySelector('#r-sev').value,
            threshold: Number(form.querySelector('#r-thr').value) || 0,
            for_seconds: Number(form.querySelector('#r-for').value) || 0,
            cooldown_minutes: Number(form.querySelector('#r-cd').value) || 0,
            quiet_hours: form.querySelector('#r-qh').value.trim(),
            channel_ids: channelIDs,
            enabled: Boolean(form.querySelector('#r-enabled')?.checked),
          };
          if (isEdit) payload.id = existing.id;

          await keelAPI.saveAlertRule(payload, isEdit);
          toast(t('alerts.ruleSaved'), 'ok');
          await renderRules(body, isStale);
          return true;
        },
      });
    };

    body.innerHTML = `<div class="card">
      <div class="card-head">
        <span class="text-xs subtle">${esc(t('common.totalItems', { total: rules.length }))}</span>
      </div>
      <div class="table-wrap is-cards"><table class="responsive-table">
        <thead><tr>
          <th>${esc(t('alerts.colRule'))}</th>
          <th>${esc(t('alerts.colType'))}</th>
          <th>${esc(t('alerts.colThreshold'))}</th>
          <th>${esc(t('alerts.colSeverity'))}</th>
          <th>${esc(t('alerts.colChannels'))}</th>
          <th>${esc(t('common.status'))}</th>
          <th></th>
        </tr></thead>
        <tbody>
          ${
            rules.length === 0
              ? `<tr><td colspan="7" class="empty-cell">${emptyState({
                  iconName: 'alerts',
                  title: t('alerts.noRules'),
                  actionHTML: `<button type="button" class="btn btn-primary btn-sm" id="ar-empty-add">${icon('plus', 13)}<span>${esc(t('alerts.noRulesAction'))}</span></button>`,
                })}</td></tr>`
              : rules
                  .map((r) => {
                    const chIds = asArray(r.channel_ids);
                    const chHTML = chIds.length === 0
                      ? `<span class="badge warn" title="${esc(t('alerts.ruleChannelsHint'))}">0</span>`
                      : chIds.map((cid) => `<span class="badge info">${esc(chMap.get(cid) || cid)}</span>`).join(' ');
                    const targetLine = r.target ? `<div class="mono text-xs subtle">${esc(r.target)}</div>` : '';
                    return `<tr>
                      <td class="col-primary fw-500">${esc(r.name)}${targetLine}</td>
                      <td class="text-xs" data-label="${esc(t('alerts.colType'))}">${esc(ruleTypeLabel(r.type, t))}</td>
                      <td class="mono num" data-label="${esc(t('alerts.colThreshold'))}">${esc(r.threshold)}</td>
                      <td data-label="${esc(t('alerts.colSeverity'))}">${severityBadge(r.severity, t)}</td>
                      <td data-label="${esc(t('alerts.colChannels'))}">${chHTML}</td>
                      <td data-label="${esc(t('common.status'))}">
                        <label class="checkbox" title="${esc(t('alerts.toggleEnabled'))}">
                          <input type="checkbox" data-ar-toggle="${esc(r.id)}"${r.enabled ? ' checked' : ''} />
                          <span>${esc(r.enabled ? t('common.enabled') : t('common.disabled'))}</span>
                        </label>
                      </td>
                      <td class="col-actions"><div class="table-actions">
                        <button type="button" class="btn btn-sm" data-ar-edit="${esc(r.id)}">${esc(t('common.edit'))}</button>
                        <button type="button" class="btn btn-sm btn-danger" data-ar-del="${esc(r.id)}" data-ar-name="${esc(r.name)}">${esc(t('common.delete'))}</button>
                      </div></td>
                    </tr>`;
                  })
                  .join('')
          }
        </tbody>
      </table></div>
    </div>`;

    headerHandlers.newRule = () => openRuleModal(null);
    body.querySelector('#ar-empty-add')?.addEventListener('click', () => openRuleModal(null));
    body.querySelectorAll('[data-ar-edit]').forEach((b) =>
      b.addEventListener('click', () => {
        const existing = rules.find((r) => r.id === b.dataset.arEdit);
        if (existing) openRuleModal(existing);
      })
    );
    body.querySelectorAll('[data-ar-toggle]').forEach((cb) =>
      cb.addEventListener('change', async () => {
        const existing = rules.find((r) => r.id === cb.dataset.arToggle);
        if (!existing) return;
        cb.disabled = true;
        try {
          await keelAPI.saveAlertRule({ ...existing, enabled: cb.checked }, true);
          toast(t('alerts.ruleSaved'), 'ok');
          await renderRules(body, isStale);
        } catch (err) {
          cb.checked = !cb.checked;
          toast(err.message, 'error');
        } finally {
          cb.disabled = false;
        }
      })
    );
    body.querySelectorAll('[data-ar-del]').forEach((b) =>
      b.addEventListener('click', async () => {
        const ok = await confirmDialog({
          title: t('alerts.deleteRuleConfirm', { name: b.dataset.arName }),
          message: t('confirmDeleteIrreversible'),
          danger: true,
        });
        if (!ok) return;
        withBusy(b, async () => {
          try {
            await keelAPI.deleteAlertRule(b.dataset.arDel);
            toast(t('alerts.ruleDeleted'), 'ok');
            await renderRules(body, isStale);
          } catch (err) { toast(err.message, 'error'); }
        });
      })
    );

    if (pendingRulePrefill) {
      const prefill = pendingRulePrefill;
      pendingRulePrefill = null;
      syncTabParam('', { key: 'type' });
      syncTabParam('', { key: 'target' });
      openRuleModal(prefill);
    }
  };

  const renderChannels = async (body, isStale = () => false) => {
    const list = asArray(await keelAPI.alertChannels(ctx.scope.signal).catch(() => []));
    if (isStale()) return;

    const openChannelModal = (existing = null) => {
      const curType = CHANNEL_TYPES.includes(existing?.type) ? existing.type : 'webhook';
      const isEnabled = existing ? Boolean(existing.enabled) : true;
      formModal({
        title: existing ? t('alerts.editChannel') : t('alerts.addChannel'),
        size: 'sm',
        submitLabel: t('common.save'),
        cancelLabel: t('common.cancel'),
        bodyHTML: `
          <div class="field">
            <label for="c-name">${esc(t('alerts.channelName'))}</label>
            <input class="input" id="c-name" name="name" value="${esc(existing?.name || '')}" />
          </div>
          <div class="field">
            <label for="c-type">${esc(t('alerts.channelType'))}</label>
            <select class="select" id="c-type" name="type">
              ${CHANNEL_TYPES.map((ct) => `<option value="${esc(ct)}"${ct === curType ? ' selected' : ''}>${esc(ct)}</option>`).join('')}
            </select>
          </div>
          <div class="field" id="c-chat-wrap"${curType !== 'telegram' ? ' hidden' : ''}>
            <label for="c-chat">${esc(t('alerts.chatId'))}</label>
            <input class="input mono" id="c-chat" name="chat_id" value="${esc(existing?.chat_id || '')}" placeholder="-1001234567890" />
          </div>
          <div class="field">
            <label for="c-url">${esc(t('alerts.channelTarget'))}</label>
            <input class="input mono" id="c-url" name="target_url" value="${esc(existing?.target_url || '')}" />
            <div class="field-hint" id="c-hint">${esc(t(CHANNEL_HINTS[curType]))}</div>
          </div>
          <div class="field">
            <label for="c-sec">${esc(t('alerts.channelSecret'))}</label>
            <input class="input mono" id="c-sec" name="secret" type="password" autocomplete="new-password" placeholder="${esc(existing?.has_secret ? t('s3.secretPlaceholder') : '')}" />
          </div>
          <div class="field">
            <label class="checkbox"><input type="checkbox" id="c-enabled"${isEnabled ? ' checked' : ''} /> <span>${esc(t('common.enabled'))}</span></label>
          </div>
        `,
        onOpen: ({ form }) => {
          const typeEl = form.querySelector('#c-type');
          const chatWrap = form.querySelector('#c-chat-wrap');
          const urlEl = form.querySelector('#c-url');
          const hintEl = form.querySelector('#c-hint');
          const applyMeta = () => {
            const val = typeEl.value;
            chatWrap.hidden = val !== 'telegram';
            const hintText = t(CHANNEL_HINTS[val] || 'alerts.hintWebhook');
            hintEl.textContent = hintText;
            urlEl.placeholder = hintText;
          };
          typeEl?.addEventListener('change', applyMeta);
          applyMeta();
        },
        onSubmit: async ({ form, setFieldError }) => {
          const nameEl = form.querySelector('#c-name');
          const name = nameEl.value.trim();
          if (!name) {
            setFieldError(nameEl, t('common.required'));
            return false;
          }
          const ct = form.querySelector('#c-type').value;
          const payload = {
            name,
            type: ct,
            target_url: form.querySelector('#c-url').value.trim(),
            chat_id: ct === 'telegram' ? form.querySelector('#c-chat').value.trim() : '',
            secret: form.querySelector('#c-sec').value,
            enabled: Boolean(form.querySelector('#c-enabled')?.checked),
          };
          if (existing?.id) payload.id = existing.id;
          await keelAPI.saveAlertChannel(payload);
          toast(t('alerts.channelSaved'), 'ok');
          await renderChannels(body, isStale);
          return true;
        },
      });
    };

    body.innerHTML = `<div class="card">
      <div class="card-head">
        <span class="text-xs subtle">${esc(t('common.totalItems', { total: list.length }))}</span>
      </div>
      <div class="table-wrap is-cards"><table class="responsive-table">
        <thead><tr>
          <th>${esc(t('alerts.channelName'))}</th>
          <th>${esc(t('alerts.channelType'))}</th>
          <th>${esc(t('common.target'))}</th>
          <th>${esc(t('s3.secretConfigured'))}</th>
          <th>${esc(t('common.status'))}</th>
          <th></th>
        </tr></thead>
        <tbody>
          ${
            list.length === 0
              ? `<tr><td colspan="6" class="empty-cell">${emptyState({
                  iconName: 'external',
                  title: t('alerts.noChannels'),
                  actionHTML: `<button type="button" class="btn btn-primary btn-sm" id="ch-empty-add">${icon('plus', 13)}<span>${esc(t('alerts.noChannelsAction'))}</span></button>`,
                })}</td></tr>`
              : list
                  .map((c) => {
                    const target = c.type === 'telegram' ? (c.chat_id || c.target_url || '-') : (c.target_url || '-');
                    return `<tr>
                      <td class="col-primary fw-500">${esc(c.name)}</td>
                      <td data-label="${esc(t('alerts.channelType'))}"><span class="badge info">${esc(c.type)}</span></td>
                      <td class="mono text-xs col-full" data-label="${esc(t('common.target'))}">${esc(target)}</td>
                      <td data-label="${esc(t('s3.secretConfigured'))}">${c.has_secret ? `<span class="badge ok">${esc(t('common.yes'))}</span>` : `<span class="badge">${esc(t('common.no'))}</span>`}</td>
                      <td data-label="${esc(t('common.status'))}">${badgeForStatus(c.enabled ? 'enabled' : 'disabled')}</td>
                      <td class="col-actions"><div class="table-actions">
                        <button type="button" class="btn btn-sm" data-ch-test="${esc(c.id)}">${esc(t('alertTestSend'))}</button>
                        <button type="button" class="btn btn-sm" data-ch-edit="${esc(c.id)}">${esc(t('common.edit'))}</button>
                        <button type="button" class="btn btn-sm btn-danger" data-ch-del="${esc(c.id)}" data-ch-name="${esc(c.name)}">${esc(t('common.delete'))}</button>
                      </div></td>
                    </tr>`;
                  })
                  .join('')
          }
        </tbody>
      </table></div>
    </div>`;

    headerHandlers.newChannel = () => openChannelModal(null);
    body.querySelector('#ch-empty-add')?.addEventListener('click', () => openChannelModal(null));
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
            if (res && res.ok === false) toast(res.error || t('alerts.deliveryFailed'), 'error');
            else toast(t('alerts.channelTested'), 'ok');
          } catch (err) { toast(err.message, 'error'); }
        })
      )
    );
    body.querySelectorAll('[data-ch-del]').forEach((b) =>
      b.addEventListener('click', async () => {
        const ok = await confirmDialog({
          title: t('alerts.deleteChannelConfirm', { name: b.dataset.chName }),
          message: t('confirmDeleteIrreversible'),
          danger: true,
        });
        if (!ok) return;
        withBusy(b, async () => {
          try {
            await keelAPI.deleteAlertChannel(b.dataset.chDel);
            toast(t('alerts.channelDeleted'), 'ok');
            await renderChannels(body, isStale);
          } catch (err) { toast(err.message, 'error'); }
        });
      })
    );
  };

  const renderDeliveryBadges = (results) => {
    const list = asArray(results);
    if (list.length === 0) return `<span class="text-xs subtle">${esc(t('common.none'))}</span>`;
    return list
      .map((r) => {
        const chName = r.channel_name || r.channel_id || r.type || '-';
        if (r.suppressed) {
          return `<span class="badge warn" title="${esc(chName)}">${esc(chName)}: ${esc(t('alerts.deliverySuppressed'))}</span>`;
        }
        if (r.ok) {
          return `<span class="badge ok" title="${esc(chName)}">${esc(chName)}: ${esc(t('alerts.deliveryOk'))}</span>`;
        }
        return `<span class="badge danger" title="${esc(r.error || '')}">${esc(chName)}: ${esc(t('alerts.deliveryFailed'))}</span>`;
      })
      .join(' ');
  };

  const renderHistory = async (body, isStale = () => false) => {
    const [stateMap, rulesResp, eventsResp] = await Promise.all([
      keelAPI.alertState(ctx.scope.signal).catch(() => ({})),
      keelAPI.alertRules(ctx.scope.signal).catch(() => []),
      keelAPI.alertHistory(100, ctx.scope.signal).catch(() => []),
    ]);
    if (isStale()) return;
    const rulesByID = new Map(asArray(rulesResp).map((r) => [r.id, r]));
    const firingRows = Object.entries(stateMap || {})
      .filter(([, st]) => st && st.firing)
      .map(([ruleID, st]) => ({ ruleID, st, rule: rulesByID.get(ruleID) }));
    const events = asArray(eventsResp);

    body.innerHTML = `<div class="stack-v">
      <div class="card">
        <div class="card-head">
          <span class="badge ${firingRows.length > 0 ? 'danger' : 'ok'}">${esc(t('alerts.firingCount', { count: firingRows.length }))}</span>
        </div>
        <div class="table-wrap is-cards"><table class="responsive-table">
          <thead><tr>
            <th>${esc(t('alerts.colRule'))}</th>
            <th>${esc(t('alerts.colSeverity'))}</th>
            <th>${esc(t('alerts.colState'))}</th>
            <th>${esc(t('alerts.colSince'))}</th>
            <th>${esc(t('common.message'))}</th>
          </tr></thead>
          <tbody>${
            firingRows.length === 0
              ? `<tr><td colspan="5" class="empty-cell">${emptyState({ iconName: 'checkCircle', title: t('alerts.activeEmpty') })}</td></tr>`
              : firingRows
                  .map(({ ruleID, st, rule }) => `<tr>
                    <td class="col-primary fw-500">${esc(rule?.name || ruleID)}</td>
                    <td data-label="${esc(t('alerts.colSeverity'))}">${severityBadge(rule?.severity || 'warning', t)}</td>
                    <td data-label="${esc(t('alerts.colState'))}">${badgeForStatus('firing')}</td>
                    <td class="num text-xs nowrap" data-label="${esc(t('alerts.colSince'))}">${st.last_notified_at ? esc(formatTime(st.last_notified_at, ctx.lang())) : '-'}</td>
                    <td class="text-xs muted col-full" data-label="${esc(t('common.message'))}">${esc(st.last_message || '-')}</td>
                  </tr>`)
                  .join('')
          }</tbody>
        </table></div>
      </div>

      <div class="card">
        ${cardHead({ title: t('alerts.historyTitle') })}
        <div class="table-wrap is-cards"><table class="responsive-table">
          <thead><tr>
            <th>${esc(t('audit.colTime'))}</th>
            <th>${esc(t('alerts.colState'))}</th>
            <th>${esc(t('alerts.colRule'))}</th>
            <th>${esc(t('alerts.colChannelResults'))}</th>
            <th>${esc(t('common.message'))}</th>
          </tr></thead>
          <tbody>${
            events.length === 0
              ? `<tr><td colspan="5" class="empty-cell">${emptyState({ iconName: 'activity', title: t('alerts.historyEmpty') })}</td></tr>`
              : events
                  .map((ev) => `<tr>
                    <td class="num text-xs nowrap" data-label="${esc(t('audit.colTime'))}">${esc(formatTime(ev.timestamp, ctx.lang()))}</td>
                    <td data-label="${esc(t('alerts.colState'))}">${badgeForStatus(ev.status || 'info')}</td>
                    <td class="col-primary fw-500">${esc(ev.rule_name || ev.rule_id || '-')}</td>
                    <td data-label="${esc(t('alerts.colChannelResults'))}">${renderDeliveryBadges(ev.channel_results)}</td>
                    <td class="text-xs muted col-full" data-label="${esc(t('common.message'))}">${esc(ev.message || '')}</td>
                  </tr>`)
                  .join('')
          }</tbody>
        </table></div>
      </div>
    </div>`;
  };

  const renderIntegrityBar = (barEl) => {
    if (!barEl) return;
    if (verifyError) {
      barEl.innerHTML = `<div class="attention-item"><div class="attention-left"><span class="badge danger">${esc(t('audit.stateError'))}</span><span class="text-xs muted">${esc(verifyError)}</span></div></div>`;
      return;
    }
    if (!cachedVerify || !cachedVerify.report) {
      barEl.innerHTML = `<div class="attention-item"><div class="attention-left"><span class="badge">${esc(t('audit.stateUnverified'))}</span><span class="text-xs muted">${esc(t('audit.integrityBar'))}</span></div></div>`;
      return;
    }
    const r = cachedVerify.report;
    const counts = [
      t('audit.totalEvents', { n: Number(r.total_events || 0) }),
      t('audit.chainedEvents', { n: Number(r.chained_events || 0) }),
      t('audit.legacyEvents', { n: Number(r.legacy_unhashed_events || 0) }),
    ].join(' · ');
    const checkedTxt = cachedVerify.checkedAt ? formatTime(cachedVerify.checkedAt, ctx.lang()) : '';
    if (r.ok) {
      const fullHead = String(r.head_hash || '');
      const shortHead = fullHead ? `${fullHead.slice(0, 12)}...` : '-';
      barEl.innerHTML = `<div class="attention-item"><div class="attention-left"><span class="badge ok">${esc(t('audit.stateOk'))}</span><span class="text-xs mono muted">${esc(counts)} · ${esc(t('audit.headHash'))}: <span title="${esc(fullHead)}">${esc(shortHead)}</span>${checkedTxt ? ` · ${esc(checkedTxt)}` : ''}</span></div></div>`;
    } else {
      const broken = t('audit.brokenLine', { line: Number(r.first_broken_line || 0) });
      const reason = t('audit.reason', { reason: String(r.reason || 'hash mismatch') });
      barEl.innerHTML = `<div class="attention-item"><div class="attention-left"><span class="badge danger">${esc(t('audit.stateTampered'))}</span><span class="text-xs mono muted">${esc(broken)} · ${esc(reason)} (${esc(counts)})</span></div></div>`;
    }
  };

  const mountAuditTab = async (body, isStale = () => false) => {
    body.innerHTML = `<div class="card">
      <div class="card-head">
        <div class="row gap-xs">
          <input class="input toolbar-search mono" id="aud-act" value="${esc(auditAction)}" placeholder="${esc(t('audit.filterAction'))}..." aria-label="${esc(t('audit.filterAction'))}" />
          <button type="button" class="btn btn-sm btn-ghost" id="aud-clear"${auditAction ? '' : ' hidden'}>${esc(t('common.clear'))}</button>
        </div>
        <div class="row gap-xs">
          <button type="button" class="btn btn-sm" id="aud-exp-jsonl">${icon('download', 13)}<span>${esc(t('audit.exportJSONL'))}</span></button>
          <button type="button" class="btn btn-sm" id="aud-exp-csv">${icon('download', 13)}<span>${esc(t('audit.exportCSV'))}</span></button>
        </div>
      </div>
      <div id="aud-integrity"></div>
      <div id="aud-list-container"></div>
    </div>`;

    const barEl = body.querySelector('#aud-integrity');
    const listContainer = body.querySelector('#aud-list-container');
    const searchInput = body.querySelector('#aud-act');
    const clearBtn = body.querySelector('#aud-clear');

    renderIntegrityBar(barEl);

    const loadAuditList = async ({ throwOnError = false } = {}) => {
      const myAuditGen = ++auditGen;
      if (clearBtn) clearBtn.hidden = !auditAction;
      let resp;
      try {
        resp = await keelAPI.auditListWithMeta(
          { limit: AUDIT_PAGE_SIZE, offset: auditOffset, action: auditAction },
          ctx.scope.signal
        );
      } catch (err) {
        if (err?.name === 'AbortError' || isStale() || myAuditGen !== auditGen) return;
        if (throwOnError) throw err;
        toast(err.message, 'error');
        return;
      }
      if (isStale() || myAuditGen !== auditGen || !listContainer) return;
      const data = resp?.data;
      const items = Array.isArray(data) ? data : asArray(data?.items || data?.events);
      const meta = resp?.meta || {};
      const total = Number.isFinite(Number(meta.total)) ? Number(meta.total) : (auditOffset + items.length);
      const pages = Math.max(1, Math.ceil(total / AUDIT_PAGE_SIZE));
      const page = Math.min(pages, Math.floor(auditOffset / AUDIT_PAGE_SIZE) + 1);
      const from = items.length === 0 ? 0 : auditOffset + 1;
      const to = auditOffset + items.length;

      listContainer.innerHTML = `
        <div class="table-wrap is-cards"><table class="responsive-table">
          <thead><tr>
            <th>${esc(t('audit.colTime'))}</th>
            <th>${esc(t('audit.colStatus'))}</th>
            <th>${esc(t('audit.colAction'))}</th>
            <th>${esc(t('audit.colTarget'))}</th>
            <th>${esc(t('audit.colActor'))}</th>
            <th>${esc(t('audit.colSummary'))}</th>
          </tr></thead>
          <tbody>${
            items.length === 0
              ? `<tr><td colspan="6" class="empty-cell">${emptyState({ iconName: 'logs', title: t('audit.empty') })}</td></tr>`
              : items
                  .map((e) => `<tr>
                    <td class="num text-xs nowrap" data-label="${esc(t('audit.colTime'))}">${esc(formatTime(e.timestamp, ctx.lang()))}</td>
                    <td data-label="${esc(t('audit.colStatus'))}">${badgeForStatus(e.status)}</td>
                    <td class="col-primary mono text-xs" data-label="${esc(t('audit.colAction'))}">${esc(e.action)}</td>
                    <td class="mono text-xs" data-label="${esc(t('audit.colTarget'))}">${esc(e.target)}</td>
                    <td class="text-xs nowrap" data-label="${esc(t('audit.colActor'))}">${esc(e.actor)} (${esc(e.source)})</td>
                    <td class="text-xs muted col-full" data-label="${esc(t('audit.colSummary'))}">${esc(e.summary)}</td>
                  </tr>`)
                  .join('')
          }</tbody>
        </table></div>
        <div class="card-foot">
          <button type="button" class="btn btn-sm" id="aud-prev"${auditOffset === 0 ? ' disabled' : ''}>${esc(t('audit.prevPage'))}</button>
          <span class="mono text-xs subtle">${esc(t('audit.paginationInfo', { from, to, total }))} · ${esc(t('common.pageOf', { page, pages }))}</span>
          <button type="button" class="btn btn-sm" id="aud-next"${to >= total ? ' disabled' : ''}>${esc(t('audit.nextPage'))}</button>
        </div>
      `;
    };

    headerHandlers.verifyAudit = (btn) =>
      withBusy(btn, async () => {
        try {
          verifyError = '';
          const report = await keelAPI.auditVerify(ctx.scope.signal);
          cachedVerify = writeCachedVerify(report);
          renderIntegrityBar(barEl);
          if (report?.ok) toast(t('audit.stateOk'), 'ok');
          else toast(t('audit.brokenLine', { line: Number(report?.first_broken_line || 0) }), 'error');
        } catch (err) {
          verifyError = err?.message || t('audit.stateError');
          renderIntegrityBar(barEl);
          toast(verifyError, 'error');
        }
      });

    body.querySelector('#aud-exp-jsonl')?.addEventListener('click', (e) =>
      withBusy(e.currentTarget, async () => {
        try { await apiDownload(keelAPI.auditExportURL('jsonl'), 'keel-audit.jsonl', { signal: ctx.scope.signal }); }
        catch (err) { toast(err.message, 'error'); }
      })
    );
    body.querySelector('#aud-exp-csv')?.addEventListener('click', (e) =>
      withBusy(e.currentTarget, async () => {
        try { await apiDownload(keelAPI.auditExportURL('csv'), 'keel-audit.csv', { signal: ctx.scope.signal }); }
        catch (err) { toast(err.message, 'error'); }
      })
    );

    if (searchInput) {
      let composing = false;
      const runFilter = () => {
        auditAction = searchInput.value.trim();
        auditOffset = 0;
        loadAuditList();
      };
      const scheduleFilter = () => {
        if (searchTimer) clearTimeout(searchTimer);
        searchTimer = setTimeout(runFilter, 260);
      };
      searchInput.addEventListener('compositionstart', () => { composing = true; });
      searchInput.addEventListener('compositionend', () => {
        composing = false;
        scheduleFilter();
      });
      searchInput.addEventListener('input', () => {
        if (composing) return;
        scheduleFilter();
      });
      searchInput.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') {
          if (searchTimer) clearTimeout(searchTimer);
          runFilter();
        }
      });
    }

    clearBtn?.addEventListener('click', () => {
      if (searchTimer) clearTimeout(searchTimer);
      auditAction = '';
      auditOffset = 0;
      if (searchInput) {
        searchInput.value = '';
        searchInput.focus();
      }
      loadAuditList();
    });

    listContainer?.addEventListener('click', (e) => {
      const btn = e.target.closest('button');
      if (!btn || btn.disabled) return;
      if (btn.id === 'aud-prev') {
        auditOffset = Math.max(0, auditOffset - AUDIT_PAGE_SIZE);
        loadAuditList();
      } else if (btn.id === 'aud-next') {
        auditOffset += AUDIT_PAGE_SIZE;
        loadAuditList();
      }
    });

    await loadAuditList({ throwOnError: true });
  };

  await renderTab({ animate: false });
}
