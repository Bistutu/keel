// View 13: Change Plans, External Edits (Adopt/Revert), and Connect AI (MCP).

import { keelAPI } from '../api.js';
import {
  esc,
  asArray,
  formModal,
  confirmDialog,
  toast,
  withBusy,
  formatTime,
  badgeForRisk,
  badgeForStatus,
  wireTablist,
} from '../core/dom.js';
import { renderDiff, renderCommands, bindDiffControls } from '../core/diff.js';
import { syncTabParam } from '../core/router.js';
import { icon } from '../icons.js';
import { emptyState, errorCard, skeletonView, mountMCPConnectCard } from '../core/widgets.js';

const ALERT_RULE_TYPE_KEYS = {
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
const ALERT_RULE_TYPES = Object.keys(ALERT_RULE_TYPE_KEYS);
const BOOLEAN_ALERT_TYPES = new Set(['service_down', 'probe_down', 'drift_detected', 'backup_failed']);

const SCHEDULE_TASK_TYPE_KEYS = {
  backup_site_config: 'cronType_backup_site_config',
  backup_db: 'cronType_backup_db',
  url_curl: 'cronType_url_curl',
  clean_keel_logs: 'cronType_clean_keel_logs',
  renew_ssl: 'cronType_renew_ssl',
  shell: 'cronType_shell',
};
const SCHEDULE_TASK_TYPES = Object.keys(SCHEDULE_TASK_TYPE_KEYS);

const RESOURCE_TYPE_KEYS = {
  site: 'nav_sites',
  alert_rule: 'alerts.rulesTitle',
  schedule: 'tabCron',
  hosts: 'secHostsTitle',
};

const ACTION_LABEL_KEYS = {
  create: 'common.create',
  update: 'common.edit',
  delete: 'common.delete',
};

function resourceRoute(resourceType) {
  switch (resourceType) {
    case 'site': return { view: 'sites', params: { tab: 'sites' } };
    case 'stack': return { view: 'containers', params: { tab: 'stacks' } };
    case 'service': return { view: 'services', params: {} };
    case 'firewall': return { view: 'firewall', params: {} };
    case 'alert_rule': return { view: 'alerts', params: { tab: 'rules' } };
    case 'schedule': return { view: 'automation', params: { tab: 'cron' } };
    case 'hosts': return { view: 'security', params: { tab: 'hosts' } };
    case 'file':
    case 'adopt_drift':
    case 'rollback': return { view: 'files', params: {} };
    default: return null;
  }
}

export async function mount(el, ctx) {
  const t = ctx.t;
  const rawTab = ctx.route.params?.tab;
  const tabAlias = rawTab === 'pending' ? 'proposals' : rawTab;
  const valid = ['proposals', 'drift', 'mcp'];
  let tab = valid.includes(tabAlias) ? tabAlias : 'proposals';
  let statusFilter = ctx.route.params?.status || '';
  let riskFilter = '';
  let mcpClient = 'claude-code';
  let mintedToken = '';
  let allPlans = [];
  let drifts = [];
  let fetchGen = 0;
  let loadError = null;
  let skelTimer = null;

  const clearSkelTimer = () => {
    if (skelTimer !== null) {
      clearTimeout(skelTimer);
      skelTimer = null;
    }
  };
  ctx.scope.onCleanup(clearSkelTimer);

  el.innerHTML = `
    <header class="page-header">
      <div>
        <h1 class="page-title">${esc(t('plansTitle'))}</h1>
        <p class="page-subtitle">${esc(t('pageSub_plans'))}</p>
      </div>
      <div class="page-actions" id="plans-header-actions"></div>
    </header>
    <div class="tabs-underline" role="tablist" id="plans-tabs">
      <button type="button" class="tab-btn${tab === 'proposals' ? ' active' : ''}" role="tab" aria-selected="${tab === 'proposals' ? 'true' : 'false'}" tabindex="${tab === 'proposals' ? '0' : '-1'}" aria-controls="plans-body" data-tab="proposals" data-text="${esc(t('tabProposals'))}">
        ${icon('plans', 14)}<span>${esc(t('tabProposals'))}</span>
        <span class="badge warn num" id="pl-badge-proposals" hidden></span>
      </button>
      <button type="button" class="tab-btn${tab === 'drift' ? ' active' : ''}" role="tab" aria-selected="${tab === 'drift' ? 'true' : 'false'}" tabindex="${tab === 'drift' ? '0' : '-1'}" aria-controls="plans-body" data-tab="drift" data-text="${esc(t('tabDrift'))}">
        ${icon('gitBranch', 14)}<span>${esc(t('tabDrift'))}</span>
        <span class="badge warn num" id="pl-badge-drift" hidden></span>
      </button>
      <button type="button" class="tab-btn${tab === 'mcp' ? ' active' : ''}" role="tab" aria-selected="${tab === 'mcp' ? 'true' : 'false'}" tabindex="${tab === 'mcp' ? '0' : '-1'}" aria-controls="plans-body" data-tab="mcp" data-text="${esc(t('tabMCP'))}">
        ${icon('code', 14)}<span>${esc(t('tabMCP'))}</span>
      </button>
    </div>
    <div id="plans-body" class="stack-v" role="tabpanel"></div>
  `;

  const tabsEl = el.querySelector('#plans-tabs');
  const headerActions = el.querySelector('#plans-header-actions');
  const body = el.querySelector('#plans-body');

  const syncBadges = () => {
    const pendingCount = allPlans.filter((p) => p.status === 'pending').length;
    const pBadge = el.querySelector('#pl-badge-proposals');
    if (pBadge) {
      pBadge.hidden = pendingCount === 0;
      pBadge.textContent = String(pendingCount);
    }
    const dBadge = el.querySelector('#pl-badge-drift');
    if (dBadge) {
      dBadge.hidden = drifts.length === 0;
      dBadge.textContent = String(drifts.length);
    }
    ctx.updateMeta({
      counts: {
        ...(ctx.store.get('counts') || {}),
        pending_plans: pendingCount,
        drift: drifts.length,
      },
    });
  };

  const syncHeaderAndTabs = () => {
    tabCtl.sync(tab);
    if (!headerActions) return;
    if (tab === 'drift') {
      headerActions.innerHTML = `<button type="button" class="btn btn-sm" id="pl-refresh">${icon('refresh', 13)}<span>${esc(t('common.refresh'))}</span></button>`;
    } else if (tab === 'mcp') {
      headerActions.innerHTML = `<button type="button" class="btn btn-sm" id="mcp-go-tokens">${icon('key', 13)}<span>${esc(t('tabTokens'))}</span></button>`;
    } else {
      headerActions.innerHTML = `
        <button type="button" class="btn btn-sm" id="pl-refresh">${icon('refresh', 13)}<span>${esc(t('common.refresh'))}</span></button>
        <button type="button" class="btn btn-primary btn-sm" id="pl-new">${icon('plus', 13)}<span>${esc(t('plan.newProposal'))}</span></button>
      `;
    }
  };

  const renderLoadError = (err) => {
    if (!body) return;
    body.innerHTML = errorCard({
      message: err?.message || t('common.error'),
      code: err?.code || 'ERROR',
      retryLabel: t('common.retry'),
    });
    body.querySelector('[data-retry-view]')?.addEventListener('click', () => loadAndRender());
  };

  const renderActiveTab = () => {
    syncHeaderAndTabs();
    if (tab === 'mcp') {
      renderMCPTab(body);
      return;
    }
    if (loadError) {
      renderLoadError(loadError);
      return;
    }
    if (tab === 'drift') {
      renderDriftTab(body, drifts, ctx, () => loadAndRender());
    } else {
      renderProposalsTab(body, allPlans, ctx, () => loadAndRender());
    }
  };

  const loadAndRender = async () => {
    const myGen = ++fetchGen;
    const isStale = () => myGen !== fetchGen || ctx.scope.signal.aborted;
    clearSkelTimer();
    const shouldSkeleton = !body?.querySelector('#pl-toolbar') && tab !== 'mcp';
    if (shouldSkeleton && body) {
      skelTimer = setTimeout(() => {
        skelTimer = null;
        if (!isStale()) body.innerHTML = skeletonView('cards');
      }, 140);
    }

    try {
      const [plansResp, driftResp] = await Promise.all([
        keelAPI.plans('', ctx.scope.signal),
        keelAPI.drift(ctx.scope.signal).catch(() => []),
      ]);
      if (isStale()) return;
      loadError = null;
      allPlans = asArray(plansResp);
      drifts = asArray(driftResp);
      clearSkelTimer();
      syncBadges();
      renderActiveTab();
    } catch (err) {
      if (err?.name === 'AbortError' || isStale()) return;
      clearSkelTimer();
      loadError = err;
      syncHeaderAndTabs();
      if (tab === 'mcp') {
        renderMCPTab(body);
      } else {
        renderLoadError(err);
      }
    } finally {
      if (myGen === fetchGen) clearSkelTimer();
    }
  };

  headerActions?.addEventListener('click', (e) => {
    const btn = e.target.closest('button');
    if (!btn) return;
    if (btn.id === 'pl-refresh') {
      withBusy(btn, () => loadAndRender());
    } else if (btn.id === 'pl-new') {
      openNewPlanDrawer(ctx, () => loadAndRender());
    } else if (btn.id === 'mcp-go-tokens') {
      ctx.navigate('settings', { params: { tab: 'tokens' } });
    }
  });

  const tabCtl = wireTablist(
    tabsEl,
    (rawNext) => {
      const nextTab = valid.includes(rawNext) ? rawNext : 'proposals';
      if (nextTab === tab) return;
      tab = nextTab;
      syncTabParam(tab);
      renderActiveTab();
    },
    { scope: ctx.scope }
  );

  const renderProposalsTab = (bodyEl, plansList, ctxRef, reload) => {
    const paintList = () => {
      const listEl = bodyEl.querySelector('#pl-list');
      const countEl = bodyEl.querySelector('#pl-count');
      if (!listEl) return;

      const filtered = allPlans.filter((p) => {
        if (statusFilter && p.status !== statusFilter) return false;
        if (riskFilter && p.risk !== riskFilter) return false;
        return true;
      });
      if (countEl) {
        countEl.textContent = t('common.totalItems', { total: filtered.length });
      }
      const firstPendingID = filtered.find((p) => p.status === 'pending')?.id || filtered[0]?.id || '';

      listEl.innerHTML =
        filtered.length === 0
          ? `<div class="card"><div class="card-body">${emptyState({
              iconName: 'plans',
              title: t('plansEmpty'),
              actionHTML: !statusFilter && !riskFilter
                ? `<button type="button" class="btn btn-sm" id="pl-empty-new">${icon('plus', 13)}<span>${esc(t('plan.newProposal'))}</span></button>`
                : '',
            })}</div></div>`
          : filtered
              .map((p) => {
                const routeTarget = resourceRoute(p.resource_type);
                const stepCount = asArray(p.steps).length;
                const openDiff = p.id === firstPendingID;
                const resourceBadge = routeTarget
                  ? `<button type="button" class="crumb-btn mono" data-goto-view="${esc(routeTarget.view)}" data-goto-tab="${esc(routeTarget.params.tab || '')}">${esc(p.resource_type)}:${esc(p.resource_name)}</button>`
                  : `<span class="mono">${esc(p.resource_type)}:${esc(p.resource_name)}</span>`;
                const actionText = ACTION_LABEL_KEYS[p.action] ? t(ACTION_LABEL_KEYS[p.action]) : p.action;
                const riskReasons = asArray(p.risk_reasons);
                const valMsgs = asArray(p.validation_messages);

                return `<div class="card">
                  <div class="card-head">
                    <div>
                      <div class="row gap-xs">
                        <strong>${esc(p.title)}</strong>
                        ${badgeForStatus(p.status)}
                        ${badgeForRisk(p.risk)}
                      </div>
                      <div class="card-sub">
                        ${resourceBadge} · ${esc(actionText)} · <span class="mono">${esc(p.source || 'api')}</span>${stepCount > 1 ? ` · <span class="num">${esc(t('plan.stepCount', { n: stepCount }))}</span>` : ''} · ${esc(p.author || '-')} · <span class="num">${esc(formatTime(p.created_at, ctxRef.lang()))}</span>
                      </div>
                    </div>
                    <div class="action-group">
                      ${
                        p.status === 'pending'
                          ? `<button type="button" class="btn btn-sm btn-primary" data-approve="${esc(p.id)}" data-risk="${esc(p.risk)}" data-rname="${esc(p.resource_name)}">${esc(t('approveApply'))}</button>
                             <button type="button" class="btn btn-sm btn-danger" data-reject="${esc(p.id)}">${esc(t('reject'))}</button>`
                          : p.previous_revision_id || p.rollback_revision_id
                            ? `<button type="button" class="btn btn-sm" data-undo-rev="${esc(p.previous_revision_id || p.rollback_revision_id)}" data-undo-id="${esc(p.id)}">${esc(t('plan.rollbackBtn'))}</button>`
                            : `<span class="text-xs subtle">${esc(p.decided_by || '-')}</span>`
                      }
                    </div>
                  </div>
                  <div class="card-body stack-v">
                    ${p.rationale ? `<div class="text-base-sm muted">${esc(p.rationale)}</div>` : ''}
                    ${riskReasons.length ? `<div class="inline-alert warn">${icon('alert-triangle', 15)}<span>${riskReasons.map((rr) => esc(rr)).join(' · ')}</span></div>` : ''}
                    ${
                      valMsgs.length
                        ? `<div class="inline-alert ${p.validation_ok ? 'ok' : 'danger'}">${icon(p.validation_ok ? 'check-circle' : 'alert-circle', 15)}<span><strong>${esc(t(p.validation_ok ? 'status.ok' : 'status.failed'))}:</strong> ${valMsgs.map((m) => esc(m)).join(' · ')}</span></div>`
                        : ''
                    }
                    ${p.apply_error ? `<div class="inline-alert danger">${icon('alert-circle', 15)}<span>${esc(p.apply_error)}</span></div>` : ''}
                    ${
                      p.diff
                        ? `<details${openDiff ? ' open' : ''}>
                             <summary class="text-xs bold muted">${esc(t('plan.diffToggle'))}</summary>
                             <div class="mt-sm">${renderDiff(p.diff, { path: p.target_path || '' })}</div>
                           </details>`
                        : ''
                    }
                    ${renderCommands(asArray(p.equivalent_commands))}
                  </div>
                </div>`;
              })
              .join('');

      bindDiffControls(listEl);
    };

    // Preserve #pl-toolbar DOM identity & focus if already mounted for Proposals tab.
    if (bodyEl.querySelector('#pl-toolbar') && bodyEl.querySelector('#pl-list')) {
      const statusEl = bodyEl.querySelector('#pl-status');
      const riskEl = bodyEl.querySelector('#pl-risk');
      if (statusEl && statusEl.value !== statusFilter) statusEl.value = statusFilter;
      if (riskEl && riskEl.value !== riskFilter) riskEl.value = riskFilter;
      paintList();
      return;
    }

    bodyEl.innerHTML = `
      <div class="toolbar" id="pl-toolbar">
        <select class="select toolbar-select" id="pl-status" aria-label="${esc(t('common.status'))}">
          <option value="">${esc(t('common.status'))}: ${esc(t('all'))}</option>
          ${['pending', 'applied', 'rejected', 'failed', 'rolled_back']
            .map((s) => `<option value="${s}"${statusFilter === s ? ' selected' : ''}>${esc(t(`status.${s}`))}</option>`)
            .join('')}
        </select>
        <select class="select toolbar-select" id="pl-risk" aria-label="${esc(t('plan.riskLabel'))}">
          <option value="">${esc(t('plan.riskLabel'))}: ${esc(t('all'))}</option>
          ${['low', 'medium', 'high']
            .map((r) => `<option value="${r}"${riskFilter === r ? ' selected' : ''}>${esc(t(`risk.${r}`))}</option>`)
            .join('')}
        </select>
        <span class="spacer"></span>
        <span class="text-xs subtle num" id="pl-count"></span>
      </div>
      <div class="stack-v" id="pl-list"></div>
    `;

    bodyEl.querySelector('#pl-status')?.addEventListener('change', (e) => {
      statusFilter = e.target.value;
      paintList();
    });
    bodyEl.querySelector('#pl-risk')?.addEventListener('change', (e) => {
      riskFilter = e.target.value;
      paintList();
    });

    const listEl = bodyEl.querySelector('#pl-list');
    listEl?.addEventListener('click', async (e) => {
      if (e.target.closest('#pl-empty-new')) {
        openNewPlanDrawer(ctxRef, reload);
        return;
      }
      const gotoBtn = e.target.closest('[data-goto-view]');
      if (gotoBtn) {
        const params = gotoBtn.dataset.gotoTab ? { tab: gotoBtn.dataset.gotoTab } : {};
        ctxRef.navigate(gotoBtn.dataset.gotoView, { params });
        return;
      }
      const approveBtn = e.target.closest('[data-approve]');
      if (approveBtn) {
        const isHigh = approveBtn.dataset.risk === 'high';
        const ok = await confirmDialog({
          title: t('approveApply'),
          message: isHigh
            ? `${approveBtn.dataset.rname || approveBtn.dataset.approve} (${t('risk.high')})`
            : t('plan.approveConfirm'),
          danger: isHigh,
          requireText: isHigh ? (approveBtn.dataset.rname || approveBtn.dataset.approve) : '',
        });
        if (!ok) return;
        withBusy(approveBtn, async () => {
          try {
            await keelAPI.approvePlan(approveBtn.dataset.approve, isHigh ? { confirm_high_risk: true } : {});
            toast(t('plan.approved'), 'ok');
            await reload();
          } catch (err) {
            toast(err.message, 'error');
          }
        });
        return;
      }
      const rejectBtn = e.target.closest('[data-reject]');
      if (rejectBtn) {
        formModal({
          title: t('rejectReasonTitle'),
          size: 'sm',
          danger: true,
          submitLabel: t('reject'),
          cancelLabel: t('common.cancel'),
          bodyHTML: `<div class="field"><label for="rej-why">${esc(t('rejectReasonLabel'))}</label><textarea class="textarea ta-sm" id="rej-why" placeholder="..."></textarea></div>`,
          onOpen: ({ form }) => {
            const sb = form.querySelector('[data-fm-submit]');
            if (sb) sb.id = 'rej-go';
          },
          onSubmit: async ({ form }) => {
            await keelAPI.rejectPlan(rejectBtn.dataset.reject, form.querySelector('#rej-why').value.trim());
            toast(t('plan.rejected'), 'ok');
            await reload();
            return true;
          },
        });
        return;
      }
      const undoBtn = e.target.closest('[data-undo-rev]');
      if (undoBtn) {
        const planID = undoBtn.dataset.undoId || undoBtn.dataset.undoRev;
        const ok = await confirmDialog({
          title: t('rollbackNow'),
          message: t('plan.rollbackConfirm', { id: planID }),
          danger: true,
        });
        if (!ok) return;
        withBusy(undoBtn, async () => {
          try {
            await keelAPI.rollbackRevision(undoBtn.dataset.undoRev);
            toast(t('plan.rolledBack', { id: planID }), 'ok');
            await reload();
          } catch (err) {
            toast(err.message, 'error');
          }
        });
      }
    });

    paintList();
  };

  const openNewPlanDrawer = (ctxRef, reload) => {
    let rt = 'site';

    const fieldsFor = (type, action) => {
      const isDelete = action === 'delete';
      if (type === 'alert_rule') {
        return `
          <div class="field"><label for="np-ar-id">${esc(t('plan.resourceName'))} (ID)</label><input class="input mono" id="np-ar-id" placeholder="cpu-high-prod" /></div>
          <div class="stack-v" data-np-payload${isDelete ? ' hidden' : ''}>
            <div class="form-grid">
              <div class="field"><label for="np-ar-name">${esc(t('common.name'))}</label><input class="input" id="np-ar-name" placeholder="${esc(t('common.name'))}" /></div>
              <div class="field"><label for="np-ar-type">${esc(t('common.type'))}</label><select class="select" id="np-ar-type">${ALERT_RULE_TYPES.map((k) => `<option value="${k}">${esc(t(ALERT_RULE_TYPE_KEYS[k]))}</option>`).join('')}</select></div>
            </div>
            <div class="form-grid">
              <div class="field" id="np-ar-thr-wrap"><label for="np-ar-thr">${esc(t('alerts.ruleThreshold'))}</label><input class="input num" type="number" id="np-ar-thr" min="0" placeholder="85" /></div>
              <div class="field"><label for="np-ar-sev">${esc(t('plan.riskLabel'))}</label><select class="select" id="np-ar-sev"><option value="warning">${esc(t('status.warning'))}</option><option value="critical">${esc(t('status.critical'))}</option><option value="info">${esc(t('status.info'))}</option></select></div>
            </div>
            <div class="field"><label for="np-ar-target">${esc(t('common.target'))} (${esc(t('common.optional'))})</label><input class="input mono" id="np-ar-target" placeholder="*" /></div>
            <label class="checkbox"><input type="checkbox" id="np-ar-enabled" checked /> ${esc(t('common.enabled'))}</label>
          </div>
        `;
      }
      if (type === 'schedule') {
        return `
          <div class="field"><label for="np-sc-id">${esc(t('plan.resourceName'))} (ID)</label><input class="input mono" id="np-sc-id" placeholder="nightly-backup" /></div>
          <div class="stack-v" data-np-payload${isDelete ? ' hidden' : ''}>
            <div class="form-grid">
              <div class="field"><label for="np-sc-name">${esc(t('common.name'))}</label><input class="input" id="np-sc-name" placeholder="${esc(t('common.name'))}" /></div>
              <div class="field"><label for="np-sc-type">${esc(t('common.type'))}</label><select class="select" id="np-sc-type">${SCHEDULE_TASK_TYPES.map((k) => `<option value="${k}">${esc(t(SCHEDULE_TASK_TYPE_KEYS[k]))}</option>`).join('')}</select></div>
            </div>
            <div class="form-grid">
              <div class="field"><label for="np-sc-cron">Cron</label><input class="input mono" id="np-sc-cron" placeholder="0 3 * * *" /></div>
              <div class="field"><label for="np-sc-cmd">${esc(t('cronFieldCommand'))} (${esc(t('common.optional'))})</label><input class="input mono" id="np-sc-cmd" placeholder="echo ok" /></div>
            </div>
            <label class="checkbox"><input type="checkbox" id="np-sc-enabled" checked /> ${esc(t('common.enabled'))}</label>
          </div>
        `;
      }
      if (type === 'hosts') {
        return `
          <div class="field"><label for="np-ho-names">${esc(t('common.target'))}</label><input class="input mono" id="np-ho-names" placeholder="api.internal" /></div>
          <div class="stack-v" data-np-payload${isDelete ? ' hidden' : ''}>
            <div class="form-grid">
              <div class="field"><label for="np-ho-ip">IP</label><input class="input mono num" id="np-ho-ip" placeholder="10.0.0.10" /></div>
              <div class="field"><label for="np-ho-cmt">${esc(t('common.summary'))} (${esc(t('common.optional'))})</label><input class="input" id="np-ho-cmt" placeholder="" /></div>
            </div>
            <label class="checkbox"><input type="checkbox" id="np-ho-enabled" checked /> ${esc(t('common.enabled'))}</label>
          </div>
        `;
      }
      return `
        <div class="field"><label for="np-name">${esc(t('plan.resourceName'))}</label><input class="input mono" id="np-name" placeholder="my-site" /></div>
        <div class="stack-v" data-np-payload${isDelete ? ' hidden' : ''}>
          <div class="form-grid">
            <div class="field"><label for="np-domain">${esc(t('common.target'))}</label><input class="input mono" id="np-domain" placeholder="app.example.com" /></div>
            <div class="field"><label for="np-up">${esc(t('colUpstream'))}</label><input class="input mono" id="np-up" placeholder="http://127.0.0.1:8080" /></div>
          </div>
          <label class="checkbox"><input type="checkbox" id="np-https" checked /> HTTPS</label>
        </div>
      `;
    };

    formModal({
      title: t('plan.newProposal'),
      drawer: true,
      size: 'md',
      submitLabel: t('common.create'),
      cancelLabel: t('common.cancel'),
      bodyHTML: `
        <div class="stack-v">
          <div class="field"><label for="np-title">${esc(t('common.summary'))}</label><input class="input" id="np-title" placeholder="${esc(t('common.optional'))}" /></div>
          <div class="form-grid">
            <div class="field">
              <label for="np-rt">${esc(t('plan.resourceType'))}</label>
              <select class="select" id="np-rt">
                ${Object.entries(RESOURCE_TYPE_KEYS)
                  .map(([val, key]) => `<option value="${esc(val)}">${esc(t(key))}</option>`)
                  .join('')}
              </select>
            </div>
            <div class="field">
              <label for="np-action">${esc(t('plan.actionLabel'))}</label>
              <select class="select" id="np-action">
                ${Object.entries(ACTION_LABEL_KEYS)
                  .map(([val, key]) => `<option value="${esc(val)}">${esc(t(key))}</option>`)
                  .join('')}
              </select>
            </div>
          </div>
          <div id="np-fields" class="stack-v">${fieldsFor(rt, 'create')}</div>
          <div class="field"><label for="np-why">${esc(t('plan.rationaleLabel'))}</label><input class="input" id="np-why" placeholder="${esc(t('plan.rationalePlaceholder'))}" /></div>
        </div>
      `,
      onOpen: ({ form }) => {
        const submitBtn = form.querySelector('[data-fm-submit]');
        if (submitBtn) submitBtn.id = 'np-go';

        const fieldsBox = form.querySelector('#np-fields');
        const rtSel = form.querySelector('#np-rt');
        const actSel = form.querySelector('#np-action');

        const bindAlertTypeToggle = () => {
          const arType = fieldsBox?.querySelector('#np-ar-type');
          const thrWrap = fieldsBox?.querySelector('#np-ar-thr-wrap');
          if (!arType || !thrWrap) return;
          const syncThr = () => {
            thrWrap.hidden = BOOLEAN_ALERT_TYPES.has(arType.value);
          };
          arType.addEventListener('change', syncThr);
          syncThr();
        };

        const syncDeleteMode = () => {
          const isDel = actSel?.value === 'delete';
          fieldsBox?.querySelectorAll('[data-np-payload]').forEach((n) => {
            n.hidden = isDel;
          });
        };

        rtSel?.addEventListener('change', (e) => {
          rt = e.target.value;
          fieldsBox.innerHTML = fieldsFor(rt, actSel?.value || 'create');
          bindAlertTypeToggle();
          syncDeleteMode();
        });
        actSel?.addEventListener('change', syncDeleteMode);
        bindAlertTypeToggle();
        syncDeleteMode();
      },
      onSubmit: async ({ form, setFieldError }) => {
        const title = form.querySelector('#np-title').value.trim();
        const rationale = form.querySelector('#np-why').value.trim();
        const action = form.querySelector('#np-action').value;
        let resourceName = '';
        let payload = {};
        let invalid = false;

        if (rt === 'alert_rule') {
          const idEl = form.querySelector('#np-ar-id');
          resourceName = idEl?.value.trim() || '';
          if (!resourceName) {
            setFieldError(idEl, t('common.required'));
            invalid = true;
          }
          if (action !== 'delete') {
            const nameEl = form.querySelector('#np-ar-name');
            const name = nameEl?.value.trim() || '';
            if (!name) {
              setFieldError(nameEl, t('common.required'));
              invalid = true;
            }
            const arType = form.querySelector('#np-ar-type')?.value || 'cpu_high';
            payload = {
              id: resourceName,
              name,
              type: arType,
              threshold: BOOLEAN_ALERT_TYPES.has(arType) ? 0 : (Number(form.querySelector('#np-ar-thr')?.value) || 0),
              severity: form.querySelector('#np-ar-sev')?.value || 'warning',
              target: form.querySelector('#np-ar-target')?.value.trim() || '',
              enabled: Boolean(form.querySelector('#np-ar-enabled')?.checked),
            };
          }
        } else if (rt === 'schedule') {
          const idEl = form.querySelector('#np-sc-id');
          resourceName = idEl?.value.trim() || '';
          if (!resourceName) {
            setFieldError(idEl, t('common.required'));
            invalid = true;
          }
          if (action !== 'delete') {
            const nameEl = form.querySelector('#np-sc-name');
            const cronEl = form.querySelector('#np-sc-cron');
            const name = nameEl?.value.trim() || '';
            const cronExpr = cronEl?.value.trim() || '';
            if (!name) {
              setFieldError(nameEl, t('cronReqName'));
              invalid = true;
            }
            if (!cronExpr) {
              setFieldError(cronEl, t('common.required'));
              invalid = true;
            }
            payload = {
              id: resourceName,
              name,
              task_type: form.querySelector('#np-sc-type')?.value || 'backup_site_config',
              cron_expr: cronExpr,
              command: form.querySelector('#np-sc-cmd')?.value.trim() || '',
              enabled: Boolean(form.querySelector('#np-sc-enabled')?.checked),
            };
          }
        } else if (rt === 'hosts') {
          const namesEl = form.querySelector('#np-ho-names');
          const names = (namesEl?.value || '')
            .split(/[,\s]+/)
            .map((s) => s.trim())
            .filter(Boolean);
          resourceName = names[0] || '';
          if (!resourceName) {
            setFieldError(namesEl, t('common.required'));
            invalid = true;
          }
          if (action !== 'delete') {
            const ipEl = form.querySelector('#np-ho-ip');
            const ip = ipEl?.value.trim() || '';
            if (!ip) {
              setFieldError(ipEl, t('sec.hostsInvalidIP'));
              invalid = true;
            }
            payload = {
              ip,
              hostnames: names,
              comment: form.querySelector('#np-ho-cmt')?.value.trim() || '',
              enabled: Boolean(form.querySelector('#np-ho-enabled')?.checked),
            };
          }
        } else {
          const nameEl = form.querySelector('#np-name');
          resourceName = nameEl?.value.trim() || '';
          if (!resourceName) {
            setFieldError(nameEl, t('common.required'));
            invalid = true;
          }
          if (action !== 'delete') {
            const domainEl = form.querySelector('#np-domain');
            const upEl = form.querySelector('#np-up');
            const domain = domainEl?.value.trim() || '';
            const upstream = upEl?.value.trim() || '';
            if (!domain) {
              setFieldError(domainEl, t('site.invalidDomains'));
              invalid = true;
            }
            if (!upstream) {
              setFieldError(upEl, t('common.required'));
              invalid = true;
            }
            payload = {
              name: resourceName,
              domains: domain ? [domain] : [],
              upstream,
              auto_https: Boolean(form.querySelector('#np-https')?.checked),
              enabled: true,
            };
          }
        }

        if (invalid) return false;

        const req = {
          title: title || `${action} ${rt} ${resourceName}`,
          rationale,
          resource_type: rt,
          resource_name: resourceName,
          action,
        };
        if (action !== 'delete') req.payload = payload;
        await keelAPI.createPlan(req);
        toast(t('common.saved'), 'ok');
        await reload();
        return true;
      },
    });
  };

  const renderDriftTab = (bodyEl, driftList, _ctxRef, reload) => {
    bodyEl.innerHTML =
      driftList.length === 0
        ? `<div class="card"><div class="card-body">${emptyState({ iconName: 'checkCircle', title: t('healthyTitle'), desc: t('plan.driftEmpty') })}</div></div>`
        : driftList
            .map(
              (d) => `<div class="card">
                <div class="card-head">
                  <div>
                    <div class="row gap-xs">
                      <strong class="mono">${esc(d.path)}</strong>
                      ${badgeForStatus(d.kind || 'drifted')}
                    </div>
                  </div>
                  <div class="action-group">
                    <button type="button" class="btn btn-sm" data-revert="${esc(d.path)}">${esc(t('plan.driftRevertBtn'))}</button>
                    <button type="button" class="btn btn-sm btn-primary" data-adopt="${esc(d.path)}">${esc(t('adoptDrift'))}</button>
                  </div>
                </div>
                <div class="card-body">${renderDiff(d.diff, { path: d.path })}</div>
              </div>`
            )
            .join('');

    bindDiffControls(bodyEl);

    bodyEl.querySelectorAll('[data-adopt]').forEach((b) =>
      b.addEventListener('click', async () => {
        const ok = await confirmDialog({
          title: t('adoptDrift'),
          message: t('plan.driftAdoptConfirm'),
        });
        if (!ok) return;
        withBusy(b, async () => {
          try {
            await keelAPI.adoptDrift(b.dataset.adopt);
            toast(t('plan.driftAdopted'), 'ok');
            await reload();
          } catch (err) {
            toast(err.message, 'error');
          }
        });
      })
    );

    bodyEl.querySelectorAll('[data-revert]').forEach((b) =>
      b.addEventListener('click', async () => {
        const path = b.dataset.revert;
        const ok = await confirmDialog({
          title: t('plan.driftRevertBtn'),
          message: t('plan.driftRevertConfirm', { path }),
          danger: true,
        });
        if (!ok) return;
        withBusy(b, async () => {
          try {
            await keelAPI.driftRevert(path);
            toast(t('plan.driftReverted'), 'ok');
            await reload();
          } catch (err) {
            toast(err.message, 'error');
          }
        });
      })
    );
  };

  const renderMCPTab = (bodyEl) => {
    mountMCPConnectCard(bodyEl, {
      t,
      initialClient: mcpClient,
      initialToken: mintedToken,
      onTokenMinted: (res, client) => {
        mcpClient = client;
        mintedToken = res?.secret || '';
      },
    });
  };

  await loadAndRender();
}
