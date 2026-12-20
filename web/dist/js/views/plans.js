// View 13: Change Plans, External Edits (Adopt/Revert), and Connect AI (MCP).

import { keelAPI } from '../api.js';
import {
  esc,
  asArray,
  openModal,
  openDrawer,
  confirmDialog,
  toast,
  withBusy,
  formatTime,
  badgeForRisk,
  badgeForStatus,
  copyBtn,
} from '../core/dom.js';
import { renderDiff, renderCommands, bindDiffControls } from '../core/diff.js';
import { syncTabParam } from '../core/router.js';
import { icon } from '../icons.js';
import { emptyState } from '../core/widgets.js';

const MCP_CLIENTS = [
  { id: 'claude-code', label: 'Claude Code' },
  { id: 'claude-desktop', label: 'Claude Desktop' },
  { id: 'cursor', label: 'Cursor' },
  { id: 'codex', label: 'Codex' },
  { id: 'antigravity', label: 'Antigravity' },
];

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

function buildMCPConfigSnippet(client, tokenPlaceholder) {
  const tok = tokenPlaceholder || '$KEEL_MCP_TOKEN';
  const httpEntry = {
    url: `${location.origin}/mcp`,
    headers: { Authorization: `Bearer ${tok}` },
  };
  const stdioEntry = {
    command: 'keel',
    args: ['mcp', '--data', './data', '--scope', 'propose_only'],
  };
  if (client === 'codex') {
    return [
      '[mcp_servers.keel]',
      `url = "${location.origin}/mcp"`,
      `http_headers = { Authorization = "Bearer ${tok}" }`,
    ].join('\n');
  }
  return JSON.stringify(
    { mcpServers: { keel: client === 'claude-desktop' ? stdioEntry : httpEntry } },
    null,
    2
  );
}

function mountCopyButton(slot, getText, label) {
  if (!slot) return;
  slot.replaceChildren(copyBtn(getText, label));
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

  const render = async () => {
    const [plansResp, driftResp] = await Promise.all([
      keelAPI.plans('', ctx.scope.signal),
      keelAPI.drift(ctx.scope.signal).catch(() => []),
    ]);
    const allPlans = asArray(plansResp);
    const drifts = asArray(driftResp);
    const pendingCount = allPlans.filter((p) => p.status === 'pending').length;

    ctx.updateMeta({
      counts: {
        ...(ctx.store.get('counts') || {}),
        pending_plans: pendingCount,
        drift: drifts.length,
      },
    });

    el.innerHTML = `
      <header class="page-header">
        <div>
          <h1 class="page-title">${esc(t('plansTitle'))}</h1>
          <p class="page-subtitle">${esc(t('pageSub_plans'))}</p>
        </div>
        <div class="page-actions" id="plans-header-actions"></div>
      </header>
      <div class="tabs-underline" role="tablist" id="plans-tabs">
        <button type="button" class="tab-btn${tab === 'proposals' ? ' active' : ''}" role="tab" aria-selected="${tab === 'proposals'}" data-tab="proposals">
          ${icon('plans', 14)}<span>${esc(t('tabProposals'))}</span>
          ${pendingCount ? `<span class="badge warn">${esc(pendingCount)}</span>` : ''}
        </button>
        <button type="button" class="tab-btn${tab === 'drift' ? ' active' : ''}" role="tab" aria-selected="${tab === 'drift'}" data-tab="drift">
          ${icon('gitBranch', 14)}<span>${esc(t('tabDrift'))}</span>
          ${drifts.length ? `<span class="badge warn">${esc(drifts.length)}</span>` : ''}
        </button>
        <button type="button" class="tab-btn${tab === 'mcp' ? ' active' : ''}" role="tab" aria-selected="${tab === 'mcp'}" data-tab="mcp">
          ${icon('code', 14)}<span>${esc(t('tabMCP'))}</span>
        </button>
      </div>
      <div id="plans-body" class="stack-v"></div>
    `;

    el.querySelectorAll('#plans-tabs .tab-btn').forEach((b) =>
      b.addEventListener('click', () => {
        tab = b.dataset.tab;
        syncTabParam(tab);
        render();
      })
    );

    const headerActions = el.querySelector('#plans-header-actions');
    const body = el.querySelector('#plans-body');

    if (tab === 'drift') {
      headerActions.innerHTML = `<button type="button" class="btn btn-sm" id="pl-refresh">${icon('refresh', 13)}<span>${esc(t('common.refresh'))}</span></button>`;
      headerActions.querySelector('#pl-refresh')?.addEventListener('click', render);
      renderDriftTab(body, drifts, ctx, render);
    } else if (tab === 'mcp') {
      headerActions.innerHTML = `<button type="button" class="btn btn-sm" id="mcp-go-tokens">${icon('key', 13)}<span>${esc(t('tabTokens'))}</span></button>`;
      headerActions.querySelector('#mcp-go-tokens')?.addEventListener('click', () =>
        ctx.navigate('settings', { params: { tab: 'tokens' } })
      );
      renderMCPTab(body, ctx);
    } else {
      headerActions.innerHTML = `
        <button type="button" class="btn btn-sm" id="pl-refresh">${icon('refresh', 13)}<span>${esc(t('common.refresh'))}</span></button>
        <button type="button" class="btn btn-primary btn-sm" id="pl-new">${icon('plus', 13)}<span>${esc(t('plan.newProposal'))}</span></button>
      `;
      headerActions.querySelector('#pl-refresh')?.addEventListener('click', render);
      headerActions.querySelector('#pl-new')?.addEventListener('click', () => openNewPlanDrawer(ctx, render));
      renderProposalsTab(body, allPlans, ctx, render);
    }
  };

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
          ? `<div class="card"><div class="card-body">${emptyState({ iconName: 'plans', title: t('plansEmpty') })}</div></div>`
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
        openModal({
          title: t('rejectReasonTitle'),
          size: 'sm',
          bodyHTML: `<div class="field"><label for="rej-why">${esc(t('rejectReasonLabel'))}</label><textarea class="textarea ta-sm" id="rej-why" placeholder="..."></textarea></div>`,
          footerHTML: `<button type="button" class="btn btn-danger-solid" id="rej-go">${esc(t('reject'))}</button>`,
          onMount: (root, close) => {
            root.querySelector('#rej-go')?.addEventListener('click', (e) =>
              withBusy(e.currentTarget, async () => {
                try {
                  await keelAPI.rejectPlan(b.dataset.reject, root.querySelector('#rej-why').value.trim());
                  toast(t('plan.rejected'), 'ok');
                  close();
                  reload();
                } catch (err) {
                  toast(err.message, 'error');
                }
              })
            );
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

    openDrawer({
      title: t('plan.newProposal'),
      size: 'sm',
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
          <div class="field"><label for="np-why">${esc(t('rejectReasonLabel'))}</label><input class="input" id="np-why" placeholder="" /></div>
        </div>
      `,
      footerHTML: `
        <button type="button" class="btn" id="np-cancel">${esc(t('common.cancel'))}</button>
        <button type="button" class="btn btn-primary" id="np-go">${esc(t('common.create'))}</button>
      `,
      onMount: (root, close) => {
        const fieldsBox = root.querySelector('#np-fields');
        root.querySelector('#np-rt')?.addEventListener('change', (e) => {
          rt = e.target.value;
          fieldsBox.innerHTML = fieldsFor(rt);
        });
        root.querySelector('#np-cancel')?.addEventListener('click', close);
        root.querySelector('#np-go')?.addEventListener('click', (e) =>
          withBusy(e.currentTarget, async () => {
            const title = root.querySelector('#np-title').value.trim();
            const rationale = root.querySelector('#np-why').value.trim();
            const action = root.querySelector('#np-action').value;
            let resourceName = '';
            let payload = {};

            if (rt === 'alert_rule') {
              resourceName = root.querySelector('#np-ar-id')?.value.trim() || '';
              if (action !== 'delete') {
                payload = {
                  id: resourceName,
                  name: root.querySelector('#np-ar-name')?.value.trim() || '',
                  type: root.querySelector('#np-ar-type')?.value || 'cpu_high',
                  threshold: Number(root.querySelector('#np-ar-thr')?.value) || 0,
                  severity: root.querySelector('#np-ar-sev')?.value || 'warning',
                  target: root.querySelector('#np-ar-target')?.value.trim() || '',
                  enabled: Boolean(root.querySelector('#np-ar-enabled')?.checked),
                };
              }
            } else if (rt === 'schedule') {
              resourceName = root.querySelector('#np-sc-id')?.value.trim() || '';
              if (action !== 'delete') {
                payload = {
                  id: resourceName,
                  name: root.querySelector('#np-sc-name')?.value.trim() || '',
                  task_type: root.querySelector('#np-sc-type')?.value || 'backup_site_config',
                  cron_expr: root.querySelector('#np-sc-cron')?.value.trim() || '',
                  command: root.querySelector('#np-sc-cmd')?.value.trim() || '',
                  enabled: Boolean(root.querySelector('#np-sc-enabled')?.checked),
                };
              }
            } else if (rt === 'hosts') {
              const names = (root.querySelector('#np-ho-names')?.value || '')
                .split(',')
                .map((s) => s.trim())
                .filter(Boolean);
              resourceName = names[0] || '';
              if (action !== 'delete') {
                payload = {
                  ip: root.querySelector('#np-ho-ip')?.value.trim() || '',
                  hostnames: names,
                  comment: root.querySelector('#np-ho-cmt')?.value.trim() || '',
                  enabled: Boolean(root.querySelector('#np-ho-enabled')?.checked),
                };
              }
            } else {
              resourceName = root.querySelector('#np-name')?.value.trim() || '';
              if (action !== 'delete') {
                const domain = root.querySelector('#np-domain')?.value.trim() || '';
                payload = {
                  name: resourceName,
                  domains: domain ? [domain] : [],
                  upstream: root.querySelector('#np-up')?.value.trim() || '',
                  auto_https: Boolean(root.querySelector('#np-https')?.checked),
                  enabled: true,
                };
              }
            }

            try {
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
              close();
              reload();
            } catch (err) {
              toast(err.message, 'error');
            }
          })
        );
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

  const renderMCPTab = (body, ctxRef) => {
    const snippet = buildMCPConfigSnippet(mcpClient, mintedToken || t('plan.mcpTokenPlaceholder'));
    body.innerHTML = `
      <div class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">${esc(t('plan.mcpTitle'))}</h2>
            <p class="card-sub">${esc(t('plan.mcpSub'))}</p>
          </div>
          <div class="row">
            <span class="badge accent">${esc(t('plan.mcpToolsCount', { n: 20 }))}</span>
            <span class="badge">${esc(t('plan.mcpResourcesCount', { n: 13 }))}</span>
          </div>
        </div>
        <div class="card-body stack-v">
          <div class="tabs-underline" role="tablist" id="mcp-client-tabs">
            ${MCP_CLIENTS.map(
              (c) => `<button type="button" class="tab-btn${mcpClient === c.id ? ' active' : ''}" role="tab" aria-selected="${mcpClient === c.id}" data-client="${c.id}">${esc(c.label)}</button>`
            ).join('')}
          </div>
          <div class="row-between">
            <span class="text-xs muted">${esc(mintedToken ? t('plan.mcpCreatedHint') : t('plan.mcpNoTokenHint'))}</span>
            <div class="action-group">
              <button type="button" class="btn btn-sm btn-primary" id="mcp-mint">${icon('key', 13)}<span>${esc(t('plan.mcpMintToken'))}</span></button>
              <span id="mcp-copy-slot"></span>
            </div>
          </div>
          <pre class="code-block" id="mcp-snippet">${esc(snippet)}</pre>
        </div>
      </div>
    `;

    mountCopyButton(
      body.querySelector('#mcp-copy-slot'),
      () => buildMCPConfigSnippet(mcpClient, mintedToken || '$KEEL_MCP_TOKEN'),
      t('plan.mcpCopyConfig')
    );

    body.querySelectorAll('#mcp-client-tabs .tab-btn').forEach((b) =>
      b.addEventListener('click', () => {
        mcpClient = b.dataset.client;
        renderMCPTab(body, ctxRef);
      })
    );

    body.querySelector('#mcp-mint')?.addEventListener('click', (e) =>
      withBusy(e.currentTarget, async () => {
        try {
          const res = await keelAPI.createToken({
            name: `${mcpClient}-mcp`,
            scope: 'propose_only',
            expires_in_days: 90,
          });
          mintedToken = res.secret || '';
          toast(t('tokenCreatedTitle'), 'ok');
          renderMCPTab(body, ctxRef);
        } catch (err) {
          toast(err.message, 'error');
        }
      })
    );
  };

  await render();
}
