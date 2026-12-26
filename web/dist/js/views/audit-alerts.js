// View 14: Alerts & Audit — de-boxed header + underline tabs (wireTablist), full rule CRUD,
// active firing state + wrapping delivery alerts, 9 localized channel types, and persisted SHA-256 audit verification.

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
  wireTablist,
  hasOpenOverlay,
} from '../core/dom.js';
import { syncTabParam } from '../core/router.js';
import { icon } from '../icons.js';
import { cardHead, emptyState, errorCard, skeletonView, createOverflowMenu } from '../core/widgets.js';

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
const BOOLEAN_RULE_TYPES = new Set(['service_down', 'probe_down', 'drift_detected', 'backup_failed']);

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
  let skelTimer = null;
  let tabGen = 0;
  let auditGen = 0;
  let channelMenus = [];

  const clearSkelTimer = () => {
    if (skelTimer !== null) {
      clearTimeout(skelTimer);
      skelTimer = null;
    }
  };
  const clearChannelMenus = () => {
    for (const m of channelMenus) m.destroy?.();
    channelMenus = [];
  };

  const onKeySlash = (e) => {
    if (tab !== 'audit' || e.key !== '/' || e.ctrlKey || e.metaKey || e.altKey || hasOpenOverlay()) return;
    const tag = String(e.target?.tagName || '').toLowerCase();
    if (tag === 'input' || tag === 'textarea' || tag === 'select' || e.target?.isContentEditable) return;
    const inp = el.querySelector('#aud-act');
    if (inp) {
      e.preventDefault();
      inp.focus();
    }
  };
  if (typeof document !== 'undefined') {
    document.addEventListener('keydown', onKeySlash);
  }

  ctx.scope.onCleanup(() => {
    clearSkelTimer();
    clearChannelMenus();
    if (searchTimer) {
      clearTimeout(searchTimer);
      searchTimer = null;
    }
    if (typeof document !== 'undefined') {
      document.removeEventListener('keydown', onKeySlash);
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
      ${tabDefs
        .map((d) => {
          const on = d.id === tab;
          return `<button type="button" class="tab-btn${on ? ' active' : ''}" data-tab="${esc(d.id)}" data-text="${esc(d.label)}" role="tab" aria-selected="${on ? 'true' : 'false'}" tabindex="${on ? '0' : '-1'}" aria-controls="alerts-body">${icon(d.icon, 14)}<span>${esc(d.label)}</span></button>`;
        })
        .join('')}
    </div>
    <div id="alerts-body" role="tabpanel"></div>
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
    tabCtl.sync(tab);
    if (!headerActions) return;
    headerActions.innerHTML = tab === 'rules'
      ? `<button type="button" class="btn btn-primary btn-sm" id="ar-new-hdr">${icon('plus', 13)}<span>${esc(t('alerts.addRule'))}</span></button>`
      : tab === 'channels'
        ? `<button type="button" class="btn btn-primary btn-sm" id="ch-new-hdr">${icon('plus', 13)}<span>${esc(t('alerts.addChannel'))}</span></button>`
        : tab === 'audit'
          ? `<button type="button" class="btn btn-sm" id="aud-verify-hdr">${icon('checkCircle', 13)}<span>${esc(t('audit.verifyBtn'))}</span></button>`
          : '';
  };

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
    clearChannelMenus();
    if (searchTimer) {
      clearTimeout(searchTimer);
      searchTimer = null;
    }
    headerHandlers.newRule = null;
    headerHandlers.newChannel = null;
    headerHandlers.verifyAudit = null;
    syncHeaderAndTabs();

    if (body) {
      skelTimer = setTimeout(() => {
        skelTimer = null;
        if (!isStale()) body.innerHTML = skeletonView('table');
      }, 140);
    }

    try {
      if (tab === 'channels') await renderChannels(body, isStale);
      else if (tab === 'history') await renderHistory(body, isStale);
      else if (tab === 'audit') await mountAuditTab(body, isStale);
      else await renderRules(body, isStale);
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
    (rawNext) => {
      const nextTab = rawNext === 'active' ? 'history' : (validTabs.includes(rawNext) ? rawNext : 'rules');
      if (nextTab === tab) return;
      tab = nextTab;
      syncTabParam(tab);
      renderTab();
    },
    { scope: ctx.scope }
  );

  const renderRules = async (bodyEl, isStale = () => false) => {
    const results = await Promise.allSettled([
      keelAPI.alertRules(ctx.scope.signal),
      keelAPI.alertChannels(ctx.scope.signal),
      api('/api/v1/probes', { signal: ctx.scope.signal }),
    ]);
    if (isStale()) return;
    if (results[0].status === 'rejected') {
      throw results[0].reason;
    }
    clearSkelTimer();
    const rules = asArray(results[0].value);
    const channels = results[1].status === 'fulfilled' ? asArray(results[1].value) : [];
    const probesResp = results[2].status === 'fulfilled' ? results[2].value : { targets: [] };
    const probes = asArray(probesResp?.targets).map((p) => p?.target).filter((p) => p?.id);
    const chMap = new Map(channels.map((c) => [c.id, c.name || c.id]));

    const openRuleModal = (existing = null) => {
      const isEdit = Boolean(existing?.id);
      const initType = RULE_TYPES.includes(existing?.type) ? existing.type : 'cpu_high';
      const initSev = SEVERITY_KEYS[existing?.severity] ? existing.severity : 'warning';
      const selectedChs = new Set(asArray(existing?.channel_ids));
      const initTarget = existing?.target || '';
      const initIsBool = BOOLEAN_RULE_TYPES.has(initType);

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
            <div class="field" id="r-thr-wrap"${initIsBool ? ' hidden' : ''}>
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
              <label for="r-cd">${esc(t('alertCooldownLabel'))}</label>
              <input class="input num" id="r-cd" name="cooldown_minutes" type="number" min="0" value="${esc(existing?.cooldown_minutes ?? 15)}" />
            </div>
          </div>
          <div class="field">
            <label for="r-qh">${esc(t('alerts.ruleQuietHours'))} (${esc(t('common.optional'))})</label>
            <input class="input mono num" id="r-qh" name="quiet_hours" value="${esc(existing?.quiet_hours || '')}" placeholder="${esc(t('alertQuietHoursPlaceholder'))}" />
          </div>
          <div class="field">
            <label>${esc(t('alerts.ruleChannels'))}</label>
            ${chChecklistHTML}
            <div class="inline-alert warn mt-sm" id="r-ch-warn" hidden>${icon('alert-triangle', 15)}<span>${esc(t('alerts.ruleChannelsHint'))}</span></div>
          </div>
          <div class="field">
            <label class="checkbox"><input type="checkbox" id="r-enabled"${existing?.enabled === false ? '' : ' checked'} /> <span>${esc(t('alerts.ruleEnabled'))}</span></label>
          </div>
        `,
        onOpen: ({ form }) => {
          const typeEl = form.querySelector('#r-type');
          const txtWrap = form.querySelector('#r-target-text-wrap');
          const probeWrap = form.querySelector('#r-target-probe-wrap');
          const thrWrap = form.querySelector('#r-thr-wrap');
          const chWarn = form.querySelector('#r-ch-warn');
          const syncRuleFieldsUI = () => {
            const val = typeEl.value;
            const isProbe = val === 'probe_down';
            txtWrap.hidden = isProbe;
            probeWrap.hidden = !isProbe;
            if (thrWrap) thrWrap.hidden = BOOLEAN_RULE_TYPES.has(val);
          };
          const syncChWarn = () => {
            const checked = form.querySelectorAll('input[name="channel_ids"]:checked').length;
            if (chWarn) chWarn.hidden = checked > 0;
          };
          typeEl?.addEventListener('change', syncRuleFieldsUI);
          form.querySelectorAll('input[name="channel_ids"]').forEach((cb) => cb.addEventListener('change', syncChWarn));
          syncRuleFieldsUI();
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
            threshold: BOOLEAN_RULE_TYPES.has(ruleType) ? 0 : (Number(form.querySelector('#r-thr').value) || 0),
            for_seconds: Number(form.querySelector('#r-for').value) || 0,
            cooldown_minutes: Number(form.querySelector('#r-cd').value) || 0,
            quiet_hours: form.querySelector('#r-qh').value.trim(),
            channel_ids: channelIDs,
            enabled: Boolean(form.querySelector('#r-enabled')?.checked),
          };
          if (isEdit) payload.id = existing.id;

          await keelAPI.saveAlertRule(payload, isEdit);
          toast(t('alerts.ruleSaved'), 'ok');
          await renderRules(bodyEl, isStale);
          return true;
        },
      });
    };

    bodyEl.innerHTML = `<div class="card">
      <div class="card-head">
        <span class="text-xs subtle num">${esc(t('common.totalItems', { total: rules.length }))}</span>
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
                  actionHTML: `<button type="button" class="btn btn-sm" id="ar-empty-add">${icon('plus', 13)}<span>${esc(t('alerts.noRulesAction'))}</span></button>`,
                })}</td></tr>`
              : rules
                  .map((r) => {
                    const chIds = asArray(r.channel_ids);
                    const chHTML = chIds.length === 0
                      ? `<span class="badge warn num" title="${esc(t('alerts.ruleChannelsHint'))}">0</span>`
                      : chIds.map((cid) => `<span class="badge info">${esc(chMap.get(cid) || cid)}</span>`).join(' ');
                    const targetLine = r.target ? `<div class="mono text-xs subtle truncate max-w-220" title="${esc(r.target)}">${esc(r.target)}</div>` : '';
                    const thrText = BOOLEAN_RULE_TYPES.has(r.type) ? '-' : String(r.threshold ?? 0);
                    return `<tr>
                      <td class="col-primary fw-500">${esc(r.name)}${targetLine}</td>
                      <td class="text-xs" data-label="${esc(t('alerts.colType'))}">${esc(ruleTypeLabel(r.type, t))}</td>
                      <td class="mono num" data-label="${esc(t('alerts.colThreshold'))}">${esc(thrText)}</td>
                      <td data-label="${esc(t('alerts.colSeverity'))}">${severityBadge(r.severity, t)}</td>
                      <td data-label="${esc(t('alerts.colChannels'))}">${chHTML}</td>
                      <td data-label="${esc(t('common.status'))}">
                        <label class="checkbox" title="${esc(t('alerts.toggleEnabled'))}">
                          <input type="checkbox" data-ar-toggle="${esc(r.id)}"${r.enabled ? ' checked' : ''} />
                          <span data-ar-state-label>${esc(r.enabled ? t('common.enabled') : t('common.disabled'))}</span>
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
    bodyEl.querySelector('#ar-empty-add')?.addEventListener('click', () => openRuleModal(null));
    bodyEl.querySelectorAll('[data-ar-edit]').forEach((b) =>
      b.addEventListener('click', () => {
        const existing = rules.find((r) => r.id === b.dataset.arEdit);
        if (existing) openRuleModal(existing);
      })
    );
    bodyEl.querySelectorAll('[data-ar-toggle]').forEach((cb) =>
      cb.addEventListener('change', async () => {
        const existing = rules.find((r) => r.id === cb.dataset.arToggle);
        if (!existing) return;
        const nextEnabled = cb.checked;
        const lbl = cb.closest('label')?.querySelector('[data-ar-state-label]');
        cb.disabled = true;
        try {
          await keelAPI.saveAlertRule({ ...existing, enabled: nextEnabled }, true);
          existing.enabled = nextEnabled;
          if (lbl) lbl.textContent = nextEnabled ? t('common.enabled') : t('common.disabled');
          toast(t('alerts.ruleSaved'), 'ok');
        } catch (err) {
          cb.checked = !nextEnabled;
          if (lbl) lbl.textContent = cb.checked ? t('common.enabled') : t('common.disabled');
          toast(err.message, 'error');
        } finally {
          cb.disabled = false;
        }
      })
    );
    bodyEl.querySelectorAll('[data-ar-del]').forEach((b) =>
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
            await renderRules(bodyEl, isStale);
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

  const renderChannels = async (bodyEl, isStale = () => false) => {
    const list = asArray(await keelAPI.alertChannels(ctx.scope.signal));
    if (isStale()) return;
    clearSkelTimer();
    clearChannelMenus();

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
            <input class="input mono num" id="c-chat" name="chat_id" value="${esc(existing?.chat_id || '')}" placeholder="-1001234567890" />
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
          const urlEl = form.querySelector('#c-url');
          const chatEl = form.querySelector('#c-chat');
          const name = nameEl.value.trim();
          const ct = form.querySelector('#c-type').value;
          const targetURL = urlEl.value.trim();
          const chatID = chatEl.value.trim();
          let invalid = false;

          if (!name) {
            setFieldError(nameEl, t('common.required'));
            invalid = true;
          }
          if (!targetURL) {
            setFieldError(urlEl, t('common.required'));
            invalid = true;
          }
          if (ct === 'telegram' && !chatID) {
            setFieldError(chatEl, t('common.required'));
            invalid = true;
          }
          if (invalid) return false;

          const payload = {
            name,
            type: ct,
            target_url: targetURL,
            chat_id: ct === 'telegram' ? chatID : '',
            secret: form.querySelector('#c-sec').value,
            enabled: Boolean(form.querySelector('#c-enabled')?.checked),
          };
          if (existing?.id) payload.id = existing.id;
          await keelAPI.saveAlertChannel(payload);
          toast(t('alerts.channelSaved'), 'ok');
          await renderChannels(bodyEl, isStale);
          return true;
        },
      });
    };

    const deleteChannel = async (ch) => {
      const ok = await confirmDialog({
        title: t('alerts.deleteChannelConfirm', { name: ch.name }),
        message: t('confirmDeleteIrreversible'),
        danger: true,
      });
      if (!ok) return;
      try {
        await keelAPI.deleteAlertChannel(ch.id);
        toast(t('alerts.channelDeleted'), 'ok');
        await renderChannels(bodyEl, isStale);
      } catch (err) {
        toast(err.message, 'error');
      }
    };

    bodyEl.innerHTML = `<div class="card">
      <div class="card-head">
        <span class="text-xs subtle num">${esc(t('common.totalItems', { total: list.length }))}</span>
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
                  actionHTML: `<button type="button" class="btn btn-sm" id="ch-empty-add">${icon('plus', 13)}<span>${esc(t('alerts.noChannelsAction'))}</span></button>`,
                })}</td></tr>`
              : list
                  .map((c, idx) => {
                    const target = c.type === 'telegram' ? (c.chat_id || c.target_url || '-') : (c.target_url || '-');
                    return `<tr>
                      <td class="col-primary fw-500">${esc(c.name)}</td>
                      <td data-label="${esc(t('alerts.channelType'))}"><span class="badge info">${esc(c.type)}</span></td>
                      <td class="mono text-xs col-full truncate max-w-220" title="${esc(target)}" data-label="${esc(t('common.target'))}">${esc(target)}</td>
                      <td data-label="${esc(t('s3.secretConfigured'))}">${c.has_secret ? `<span class="badge ok">${esc(t('common.yes'))}</span>` : `<span class="badge">${esc(t('common.no'))}</span>`}</td>
                      <td data-label="${esc(t('common.status'))}">${badgeForStatus(c.enabled ? 'enabled' : 'disabled')}</td>
                      <td class="col-actions"><div class="table-actions">
                        <button type="button" class="btn btn-sm" data-ch-test="${esc(c.id)}">${esc(t('alertTestSend'))}</button>
                        <span data-ch-more="${idx}"></span>
                      </div></td>
                    </tr>`;
                  })
                  .join('')
          }
        </tbody>
      </table></div>
    </div>`;

    list.forEach((c, idx) => {
      const slot = bodyEl.querySelector(`[data-ch-more="${idx}"]`);
      if (!slot) return;
      const menu = createOverflowMenu(
        [
          { label: t('common.edit'), icon: 'edit', onClick: () => openChannelModal(c) },
          { divider: true },
          { label: t('common.delete'), icon: 'trash', danger: true, onClick: () => deleteChannel(c) },
        ],
        { label: t('common.moreActions'), scope: ctx.scope }
      );
      channelMenus.push(menu);
      slot.replaceWith(menu);
    });

    headerHandlers.newChannel = () => openChannelModal(null);
    bodyEl.querySelector('#ch-empty-add')?.addEventListener('click', () => openChannelModal(null));
    bodyEl.querySelectorAll('[data-ch-test]').forEach((b) =>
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
  };

  const renderDeliveryAlerts = (results) => {
    const list = asArray(results);
    if (list.length === 0) return `<span class="text-xs subtle">${esc(t('common.none'))}</span>`;
    return `<div class="stack-v gap-xs">${list
      .map((r) => {
        const chName = r.channel_name || r.channel_id || r.type || '-';
        if (r.suppressed) {
          return `<div class="inline-alert warn">${icon('alert-triangle', 14)}<span>${esc(chName)}: ${esc(t('alerts.deliverySuppressed'))}</span></div>`;
        }
        if (r.ok) {
          return `<div class="inline-alert ok">${icon('check-circle', 14)}<span>${esc(chName)}: ${esc(t('alerts.deliveryOk'))}</span></div>`;
        }
        const errSuffix = r.error ? ` (${esc(r.error)})` : '';
        return `<div class="inline-alert danger">${icon('alert-circle', 14)}<span>${esc(chName)}: ${esc(t('alerts.deliveryFailed'))}${errSuffix}</span></div>`;
      })
      .join('')}</div>`;
  };

  const renderHistory = async (bodyEl, isStale = () => false) => {
    const results = await Promise.allSettled([
      keelAPI.alertState(ctx.scope.signal),
      keelAPI.alertRules(ctx.scope.signal),
      keelAPI.alertHistory(100, ctx.scope.signal),
    ]);
    if (isStale()) return;
    if (results[0].status === 'rejected' && results[2].status === 'rejected') {
      throw results[0].reason;
    }
    clearSkelTimer();
    const stateMap = results[0].status === 'fulfilled' ? (results[0].value || {}) : {};
    const rulesResp = results[1].status === 'fulfilled' ? results[1].value : [];
    const eventsResp = results[2].status === 'fulfilled' ? results[2].value : [];

    const rulesByID = new Map(asArray(rulesResp).map((r) => [r.id, r]));
    const firingRows = Object.entries(stateMap || {})
      .filter(([, st]) => st && st.firing)
      .map(([ruleID, st]) => ({ ruleID, st, rule: rulesByID.get(ruleID) }));
    const events = asArray(eventsResp);

    bodyEl.innerHTML = `<div class="stack-v">
      <div class="card">
        <div class="card-head">
          <span class="badge num ${firingRows.length > 0 ? 'danger' : 'ok'}">${esc(t('alerts.firingCount', { count: firingRows.length }))}</span>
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
                    <td data-label="${esc(t('alerts.colChannelResults'))}">${renderDeliveryAlerts(ev.channel_results)}</td>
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
      barEl.innerHTML = `<div class="attention-item"><div class="attention-left"><span class="badge ok">${esc(t('audit.stateOk'))}</span><span class="text-xs mono num muted">${esc(counts)} · ${esc(t('audit.headHash'))}: <span title="${esc(fullHead)}">${esc(shortHead)}</span>${checkedTxt ? ` · ${esc(checkedTxt)}` : ''}</span></div></div>`;
    } else {
      const broken = t('audit.brokenLine', { line: Number(r.first_broken_line || 0) });
      const reason = t('audit.reason', { reason: String(r.reason || 'hash mismatch') });
      barEl.innerHTML = `<div class="attention-item"><div class="attention-left"><span class="badge danger">${esc(t('audit.stateTampered'))}</span><span class="text-xs mono num muted">${esc(broken)} · ${esc(reason)} (${esc(counts)})</span></div></div>`;
    }
  };

  const mountAuditTab = async (bodyEl, isStale = () => false) => {
    const initialResp = await keelAPI.auditListWithMeta(
      { limit: AUDIT_PAGE_SIZE, offset: auditOffset, action: auditAction },
      ctx.scope.signal
    );
    if (isStale()) return;
    clearSkelTimer();

    bodyEl.innerHTML = `<div class="card">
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

    const barEl = bodyEl.querySelector('#aud-integrity');
    const listContainer = bodyEl.querySelector('#aud-list-container');
    const searchInput = bodyEl.querySelector('#aud-act');
    const clearBtn = bodyEl.querySelector('#aud-clear');

    renderIntegrityBar(barEl);

    const paintAuditResp = (resp) => {
      if (!listContainer) return;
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
                    <td class="mono text-xs truncate max-w-220" title="${esc(e.target || '')}" data-label="${esc(t('audit.colTarget'))}">${esc(e.target)}</td>
                    <td class="text-xs nowrap" data-label="${esc(t('audit.colActor'))}">${esc(e.actor)} (${esc(e.source)})</td>
                    <td class="text-xs muted col-full" data-label="${esc(t('audit.colSummary'))}">${esc(e.summary)}</td>
                  </tr>`)
                  .join('')
          }</tbody>
        </table></div>
        <div class="card-foot">
          <button type="button" class="btn btn-sm" id="aud-prev"${auditOffset === 0 ? ' disabled' : ''}>${esc(t('audit.prevPage'))}</button>
          <span class="mono num text-xs subtle">${esc(t('audit.paginationInfo', { from, to, total }))} · ${esc(t('common.pageOf', { page, pages }))}</span>
          <button type="button" class="btn btn-sm" id="aud-next"${to >= total ? ' disabled' : ''}>${esc(t('audit.nextPage'))}</button>
        </div>
      `;
    };

    const loadAuditList = async () => {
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
        toast(err.message, 'error');
        return;
      }
      if (isStale() || myAuditGen !== auditGen || !listContainer) return;
      paintAuditResp(resp);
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

    bodyEl.querySelector('#aud-exp-jsonl')?.addEventListener('click', (e) =>
      withBusy(e.currentTarget, async () => {
        try { await apiDownload(keelAPI.auditExportURL('jsonl'), 'keel-audit.jsonl', { signal: ctx.scope.signal }); }
        catch (err) { toast(err.message, 'error'); }
      })
    );
    bodyEl.querySelector('#aud-exp-csv')?.addEventListener('click', (e) =>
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

    paintAuditResp(initialResp);
  };

  await renderTab();
}
