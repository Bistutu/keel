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
  prefersReducedMotion,
} from '../core/dom.js';
import { renderDiff, renderCommands, bindDiffControls } from '../core/diff.js';
import { syncTabParam } from '../core/router.js';
import { icon } from '../icons.js';
import { emptyState, mountMCPConnectCard } from '../core/widgets.js';

function playTabEnter(node) {
  if (!node || prefersReducedMotion()) return;
  node.classList.remove('view-enter');
  void node.offsetWidth;
  node.classList.add('view-enter');
  node.addEventListener('animationend', () => node.classList.remove('view-enter'), { once: true });
}

const ALERT_RULE_TYPES = [
  'cpu_high',
  'mem_high',
  'disk_high',
  'inode_high',
  'service_down',
  'cert_expiring',
  'drift_detected',
  'backup_failed',
  'probe_down',
];

const SCHEDULE_TASK_TYPES = [
  'backup_site_config',
  'backup_db',
  'url_curl',
  'clean_keel_logs',
  'renew_ssl',
  'shell',
];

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

  el.innerHTML = `
    <header class="page-header">
      <div>
        <h1 class="page-title">${esc(t('plansTitle'))}</h1>
        <p class="page-subtitle">${esc(t('pageSub_plans'))}</p>
      </div>
      <div class="page-actions" id="plans-header-actions"></div>
    </header>
    <div class="tabs-underline" role="tablist" id="plans-tabs">
      <button type="button" class="tab-btn${tab === 'proposals' ? ' active' : ''}" role="tab" aria-selected="${tab === 'proposals' ? 'true' : 'false'}" data-tab="proposals">
        ${icon('plans', 14)}<span>${esc(t('tabProposals'))}</span>
        <span class="badge warn" id="pl-badge-proposals" hidden></span>
      </button>
      <button type="button" class="tab-btn${tab === 'drift' ? ' active' : ''}" role="tab" aria-selected="${tab === 'drift' ? 'true' : 'false'}" data-tab="drift">
        ${icon('gitBranch', 14)}<span>${esc(t('tabDrift'))}</span>
        <span class="badge warn" id="pl-badge-drift" hidden></span>
      </button>
      <button type="button" class="tab-btn${tab === 'mcp' ? ' active' : ''}" role="tab" aria-selected="${tab === 'mcp' ? 'true' : 'false'}" data-tab="mcp">
        ${icon('code', 14)}<span>${esc(t('tabMCP'))}</span>
      </button>
    </div>
    <div id="plans-body" class="stack-v"></div>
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
    tabsEl?.querySelectorAll('.tab-btn').forEach((b) => {
      const on = b.dataset.tab === tab;
      b.classList.toggle('active', on);
      b.setAttribute('aria-selected', on ? 'true' : 'false');
    });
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

  const renderActiveTab = ({ animate = false } = {}) => {
    syncHeaderAndTabs();
    if (tab === 'drift') {
      renderDriftTab(body, drifts, ctx, () => loadAndRender({ animate: false }));
    } else if (tab === 'mcp') {
      renderMCPTab(body);
    } else {
      renderProposalsTab(body, allPlans, ctx, () => loadAndRender({ animate: false }));
    }
    if (animate) playTabEnter(body);
  };

  const loadAndRender = async ({ animate = false } = {}) => {
    const myGen = ++fetchGen;
    const [plansResp, driftResp] = await Promise.all([
      keelAPI.plans('', ctx.scope.signal),
      keelAPI.drift(ctx.scope.signal).catch(() => []),
    ]);
    if (myGen !== fetchGen || ctx.scope.signal.aborted) return;
    allPlans = asArray(plansResp);
    drifts = asArray(driftResp);
    syncBadges();
    renderActiveTab({ animate });
  };

  headerActions?.addEventListener('click', (e) => {
    const btn = e.target.closest('button');
    if (!btn) return;
    if (btn.id === 'pl-refresh') {
      withBusy(btn, () => loadAndRender({ animate: false }));
    } else if (btn.id === 'pl-new') {
      openNewPlanDrawer(ctx, () => loadAndRender({ animate: false }));
    } else if (btn.id === 'mcp-go-tokens') {
      ctx.navigate('settings', { params: { tab: 'tokens' } });
    }
  });

  tabsEl?.addEventListener('click', (e) => {
    const btn = e.target.closest('.tab-btn[data-tab]');
    if (!btn) return;
    const nextTab = valid.includes(btn.dataset.tab) ? btn.dataset.tab : 'proposals';
    if (nextTab === tab) return;
    tab = nextTab;
    syncTabParam(tab);
    renderActiveTab({ animate: true });
  });

  const renderProposalsTab = (body, allPlans, ctxRef, reload) => {
    const filtered = allPlans.filter((p) => {
      if (statusFilter && p.status !== statusFilter) return false;
      if (riskFilter && p.risk !== riskFilter) return false;
      return true;
    });

    const firstPendingID = filtered.find((p) => p.status === 'pending')?.id || filtered[0]?.id || '';

    body.innerHTML = `
      <div class="toolbar">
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
        <span class="text-xs subtle">${esc(t('common.totalItems', { total: filtered.length }))}</span>
      </div>
      ${
        filtered.length === 0
          ? `<div class="card"><div class="card-body">${emptyState({
              iconName: 'plans',
              title: t('plansEmpty'),
              actionHTML: !statusFilter && !riskFilter
                ? `<button type="button" class="btn btn-primary btn-sm" id="pl-empty-new">${icon('plus', 13)}<span>${esc(t('plan.newProposal'))}</span></button>`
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

                return `<div class="card">
                  <div class="card-head">
                    <div>
                      <div class="row">
                        <strong>${esc(p.title)}</strong>
                        ${badgeForStatus(p.status)}
                        ${badgeForRisk(p.risk)}
                        <span class="badge info">${esc(p.source || 'api')}</span>
                        ${stepCount > 1 ? `<span class="badge accent">${esc(t('plan.stepCount', { n: stepCount }))}</span>` : ''}
                      </div>
                      <div class="card-sub">
                        ${resourceBadge} · ${esc(p.action)} · ${esc(p.author)} · ${formatTime(p.created_at, ctxRef.lang())}
                      </div>
                    </div>
                    <div class="action-group">
                      ${
                        p.status === 'pending'
                          ? `<button type="button" class="btn btn-sm btn-primary" data-approve="${esc(p.id)}" data-risk="${esc(p.risk)}" data-rname="${esc(p.resource_name)}">${esc(t('approveApply'))}</button>
                             <button type="button" class="btn btn-sm danger-soft-btn" data-reject="${esc(p.id)}">${esc(t('reject'))}</button>`
                          : p.previous_revision_id || p.rollback_revision_id
                            ? `<button type="button" class="btn btn-sm" data-undo-rev="${esc(p.previous_revision_id || p.rollback_revision_id)}" data-undo-id="${esc(p.id)}">${esc(t('plan.rollbackBtn'))}</button>`
                            : `<span class="badge">${esc(p.decided_by || '-')}</span>`
                      }
                    </div>
                  </div>
                  <div class="card-body stack-v">
                    ${p.rationale ? `<div class="text-base-sm muted">${esc(p.rationale)}</div>` : ''}
                    ${asArray(p.risk_reasons).length ? `<div class="row">${p.risk_reasons.map((rr) => `<span class="badge warn">${esc(rr)}</span>`).join('')}</div>` : ''}
                    ${
                      asArray(p.validation_messages).length
                        ? `<div class="row"><span class="badge ${p.validation_ok ? 'ok' : 'danger'}">${esc(t(p.validation_ok ? 'status.ok' : 'status.failed'))}</span>${p.validation_messages.map((m) => `<span class="text-xs muted">${esc(m)}</span>`).join('')}</div>`
                        : ''
                    }
                    ${p.apply_error ? `<div class="auth-warning">${icon('alertTriangle', 14)}<span>${esc(p.apply_error)}</span></div>` : ''}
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
              .join('')
      }
    `;

    bindDiffControls(body);
    body.querySelector('#pl-empty-new')?.addEventListener('click', () => openNewPlanDrawer(ctxRef, reload));
    body.querySelector('#pl-status')?.addEventListener('change', (e) => {
      statusFilter = e.target.value;
      renderProposalsTab(body, allPlans, ctxRef, reload);
    });
    body.querySelector('#pl-risk')?.addEventListener('change', (e) => {
      riskFilter = e.target.value;
      renderProposalsTab(body, allPlans, ctxRef, reload);
    });

    body.querySelectorAll('[data-goto-view]').forEach((b) =>
      b.addEventListener('click', () => {
        const params = b.dataset.gotoTab ? { tab: b.dataset.gotoTab } : {};
        ctxRef.navigate(b.dataset.gotoView, { params });
      })
    );

    body.querySelectorAll('[data-approve]').forEach((b) =>
      b.addEventListener('click', async () => {
        const isHigh = b.dataset.risk === 'high';
        const ok = await confirmDialog({
          title: t('approveApply'),
          message: isHigh
            ? `${b.dataset.rname || b.dataset.approve} (${t('risk.high')})`
            : t('plan.approveConfirm'),
          danger: isHigh,
          requireText: isHigh ? (b.dataset.rname || b.dataset.approve) : '',
        });
        if (!ok) return;
        withBusy(b, async () => {
          try {
            await keelAPI.approvePlan(b.dataset.approve, isHigh ? { confirm_high_risk: true } : {});
            toast(t('plan.approved'), 'ok');
            reload();
          } catch (err) {
            toast(err.message, 'error');
          }
        });
      })
    );

    body.querySelectorAll('[data-reject]').forEach((b) =>
      b.addEventListener('click', () => {
        formModal({
          title: t('rejectReasonTitle'),
          size: 'sm',
          danger: true,
          submitLabel: t('reject'),
          cancelLabel: t('common.cancel'),
          bodyHTML: `<div class="field"><label for="rej-why">${esc(t('rejectReasonLabel'))}</label><textarea class="textarea ta-sm" id="rej-why" placeholder="..."></textarea></div>`,
          onSubmit: async ({ form }) => {
            await keelAPI.rejectPlan(b.dataset.reject, form.querySelector('#rej-why').value.trim());
            toast(t('plan.rejected'), 'ok');
            reload();
            return true;
          },
        });
      })
    );

    body.querySelectorAll('[data-undo-rev]').forEach((b) =>
      b.addEventListener('click', async () => {
        const planID = b.dataset.undoId || b.dataset.undoRev;
        const ok = await confirmDialog({
          title: t('rollbackNow'),
          message: t('plan.rollbackConfirm', { id: planID }),
          danger: true,
        });
        if (!ok) return;
        withBusy(b, async () => {
          try {
            await keelAPI.rollbackRevision(b.dataset.undoRev);
            toast(t('plan.rolledBack', { id: planID }), 'ok');
            reload();
          } catch (err) {
            toast(err.message, 'error');
          }
        });
      })
    );
  };

  const openNewPlanDrawer = (ctxRef, reload) => {
    let rt = 'site';

    const fieldsFor = (type) => {
      if (type === 'alert_rule') {
        return `
          <div class="form-grid">
            <div class="field"><label for="np-ar-id">${esc(t('plan.resourceName'))} (ID)</label><input class="input mono" id="np-ar-id" placeholder="cpu-high-prod" /></div>
            <div class="field"><label for="np-ar-name">${esc(t('common.name'))}</label><input class="input" id="np-ar-name" placeholder="${esc(t('common.name'))}" /></div>
          </div>
          <div class="form-grid">
            <div class="field"><label for="np-ar-type">${esc(t('common.type'))}</label><select class="select" id="np-ar-type">${ALERT_RULE_TYPES.map((k) => `<option value="${k}">${esc(k)}</option>`).join('')}</select></div>
            <div class="field"><label for="np-ar-thr">${esc(t('alerts.ruleThreshold'))}</label><input class="input num" type="number" id="np-ar-thr" min="0" placeholder="85" /></div>
          </div>
          <div class="form-grid">
            <div class="field"><label for="np-ar-sev">${esc(t('plan.riskLabel'))}</label><select class="select" id="np-ar-sev"><option value="warning">${esc(t('status.warning'))}</option><option value="critical">${esc(t('status.critical'))}</option><option value="info">${esc(t('status.info'))}</option></select></div>
            <div class="field"><label for="np-ar-target">${esc(t('common.target'))} (${esc(t('common.optional'))})</label><input class="input mono" id="np-ar-target" placeholder="*" /></div>
          </div>
          <label class="checkbox"><input type="checkbox" id="np-ar-enabled" checked /> ${esc(t('common.enabled'))}</label>
        `;
      }
      if (type === 'schedule') {
        return `
          <div class="form-grid">
            <div class="field"><label for="np-sc-id">${esc(t('plan.resourceName'))} (ID)</label><input class="input mono" id="np-sc-id" placeholder="nightly-backup" /></div>
            <div class="field"><label for="np-sc-name">${esc(t('common.name'))}</label><input class="input" id="np-sc-name" placeholder="${esc(t('common.name'))}" /></div>
          </div>
          <div class="form-grid">
            <div class="field"><label for="np-sc-type">${esc(t('common.type'))}</label><select class="select" id="np-sc-type">${SCHEDULE_TASK_TYPES.map((k) => `<option value="${k}">${esc(k)}</option>`).join('')}</select></div>
            <div class="field"><label for="np-sc-cron">Cron</label><input class="input mono" id="np-sc-cron" placeholder="0 3 * * *" /></div>
          </div>
          <div class="field"><label for="np-sc-cmd">${esc(t('cronFieldCommand'))} (${esc(t('common.optional'))})</label><input class="input mono" id="np-sc-cmd" placeholder="echo ok" /></div>
          <label class="checkbox"><input type="checkbox" id="np-sc-enabled" checked /> ${esc(t('common.enabled'))}</label>
        `;
      }
      if (type === 'hosts') {
        return `
          <div class="form-grid">
            <div class="field"><label for="np-ho-ip">IP</label><input class="input mono" id="np-ho-ip" placeholder="10.0.0.10" /></div>
            <div class="field"><label for="np-ho-names">${esc(t('common.target'))}</label><input class="input mono" id="np-ho-names" placeholder="api.internal" /></div>
          </div>
          <div class="field"><label for="np-ho-cmt">${esc(t('common.summary'))} (${esc(t('common.optional'))})</label><input class="input" id="np-ho-cmt" placeholder="" /></div>
          <label class="checkbox"><input type="checkbox" id="np-ho-enabled" checked /> ${esc(t('common.enabled'))}</label>
        `;
      }
      return `
        <div class="form-grid">
          <div class="field"><label for="np-name">${esc(t('plan.resourceName'))}</label><input class="input mono" id="np-name" placeholder="my-site" /></div>
          <div class="field"><label for="np-domain">${esc(t('common.target'))}</label><input class="input mono" id="np-domain" placeholder="app.example.com" /></div>
        </div>
        <div class="field"><label for="np-up">${esc(t('colUpstream'))}</label><input class="input mono" id="np-up" placeholder="http://127.0.0.1:8080" /></div>
        <label class="checkbox"><input type="checkbox" id="np-https" checked /> HTTPS</label>
      `;
    };

    formModal({
      title: t('plan.newProposal'),
      drawer: true,
      size: 'sm',
      submitLabel: t('common.create'),
      cancelLabel: t('common.cancel'),
      bodyHTML: `
        <div class="stack-v">
          <div class="field"><label for="np-title">${esc(t('common.summary'))}</label><input class="input" id="np-title" placeholder="" /></div>
          <div class="form-grid">
            <div class="field">
              <label for="np-rt">${esc(t('plan.resourceType'))}</label>
              <select class="select" id="np-rt">
                <option value="site">site</option>
                <option value="alert_rule">alert_rule</option>
                <option value="schedule">schedule</option>
                <option value="hosts">hosts</option>
              </select>
            </div>
            <div class="field">
              <label for="np-action">${esc(t('plan.actionLabel'))}</label>
              <select class="select" id="np-action">
                <option value="create">create</option>
                <option value="update">update</option>
                <option value="delete">delete</option>
              </select>
            </div>
          </div>
          <div id="np-fields" class="stack-v">${fieldsFor(rt)}</div>
          <div class="field"><label for="np-why">${esc(t('plan.rationaleLabel'))}</label><input class="input" id="np-why" placeholder="${esc(t('plan.rationalePlaceholder'))}" /></div>
        </div>
      `,
      onOpen: ({ form }) => {
        const fieldsBox = form.querySelector('#np-fields');
        form.querySelector('#np-rt')?.addEventListener('change', (e) => {
          rt = e.target.value;
          fieldsBox.innerHTML = fieldsFor(rt);
        });
      },
      onSubmit: async ({ form }) => {
        const title = form.querySelector('#np-title').value.trim();
        const rationale = form.querySelector('#np-why').value.trim();
        const action = form.querySelector('#np-action').value;
        let resourceName = '';
        let payload = {};

        if (rt === 'alert_rule') {
          resourceName = form.querySelector('#np-ar-id')?.value.trim() || '';
          if (action !== 'delete') {
            payload = {
              id: resourceName,
              name: form.querySelector('#np-ar-name')?.value.trim() || '',
              type: form.querySelector('#np-ar-type')?.value || 'cpu_high',
              threshold: Number(form.querySelector('#np-ar-thr')?.value) || 0,
              severity: form.querySelector('#np-ar-sev')?.value || 'warning',
              target: form.querySelector('#np-ar-target')?.value.trim() || '',
              enabled: Boolean(form.querySelector('#np-ar-enabled')?.checked),
            };
          }
        } else if (rt === 'schedule') {
          resourceName = form.querySelector('#np-sc-id')?.value.trim() || '';
          if (action !== 'delete') {
            payload = {
              id: resourceName,
              name: form.querySelector('#np-sc-name')?.value.trim() || '',
              task_type: form.querySelector('#np-sc-type')?.value || 'backup_site_config',
              cron_expr: form.querySelector('#np-sc-cron')?.value.trim() || '',
              command: form.querySelector('#np-sc-cmd')?.value.trim() || '',
              enabled: Boolean(form.querySelector('#np-sc-enabled')?.checked),
            };
          }
        } else if (rt === 'hosts') {
          const names = (form.querySelector('#np-ho-names')?.value || '')
            .split(',')
            .map((s) => s.trim())
            .filter(Boolean);
          resourceName = names[0] || '';
          if (action !== 'delete') {
            payload = {
              ip: form.querySelector('#np-ho-ip')?.value.trim() || '',
              hostnames: names,
              comment: form.querySelector('#np-ho-cmt')?.value.trim() || '',
              enabled: Boolean(form.querySelector('#np-ho-enabled')?.checked),
            };
          }
        } else {
          resourceName = form.querySelector('#np-name')?.value.trim() || '';
          if (action !== 'delete') {
            const domain = form.querySelector('#np-domain')?.value.trim() || '';
            payload = {
              name: resourceName,
              domains: domain ? [domain] : [],
              upstream: form.querySelector('#np-up')?.value.trim() || '',
              auto_https: Boolean(form.querySelector('#np-https')?.checked),
              enabled: true,
            };
          }
        }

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
        reload();
        return true;
      },
    });
  };

  const renderDriftTab = (body, drifts, _ctxRef, reload) => {
    body.innerHTML =
      drifts.length === 0
        ? `<div class="card"><div class="card-body">${emptyState({ iconName: 'checkCircle', title: t('healthyTitle'), desc: t('plan.driftEmpty') })}</div></div>`
        : drifts
            .map(
              (d) => `<div class="card">
                <div class="card-head">
                  <div>
                    <div class="row">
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

    bindDiffControls(body);

    body.querySelectorAll('[data-adopt]').forEach((b) =>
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
            reload();
          } catch (err) {
            toast(err.message, 'error');
          }
        });
      })
    );

    body.querySelectorAll('[data-revert]').forEach((b) =>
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
            reload();
          } catch (err) {
            toast(err.message, 'error');
          }
        });
      })
    );
  };

  const renderMCPTab = (body) => {
    mountMCPConnectCard(body, {
      t,
      initialClient: mcpClient,
      initialToken: mintedToken,
      onTokenMinted: (res, client) => {
        mcpClient = client;
        mintedToken = res?.secret || '';
      },
    });
  };

  await loadAndRender({ animate: false });
}
