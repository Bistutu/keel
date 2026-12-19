// View 13: AI Proposals & SSH Drift — Filters, risk reasons, multi-step preview, Diff v2, typed high-risk confirm, reject reason.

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
} from '../core/dom.js';
import { renderDiff, renderCommands, bindDiffControls } from '../core/diff.js';
import { icon } from '../icons.js';
import { cardHead, tabsBar, emptyState } from '../core/widgets.js';

export async function mount(el, ctx) {
  const t = ctx.t;
  const valid = ['proposals', 'drift', 'mcp'];
  let tab = valid.includes(ctx.route.params?.tab) ? ctx.route.params.tab : 'proposals';
  let statusFilter = ctx.route.params?.status || '';
  let riskFilter = '';

  const render = async () => {
    const [plansResp, driftResp] = await Promise.all([
      keelAPI.plans('', ctx.scope.signal),
      keelAPI.drift(ctx.scope.signal).catch(() => []),
    ]);
    const allPlans = asArray(plansResp);
    const drifts = asArray(driftResp);
    const pendingCount = allPlans.filter((p) => p.status === 'pending').length;

    ctx.updateMeta({ counts: { ...(ctx.store.get('counts') || {}), pending_plans: pendingCount, drift: drifts.length } });

    el.innerHTML = `<div class="card">
      ${tabsBar(
        [
          { id: 'proposals', label: t('tabProposals'), icon: 'plans', badge: pendingCount || '', badgeKind: 'warn' },
          { id: 'drift', label: t('tabDrift'), icon: 'gitBranch', badge: drifts.length || '', badgeKind: 'warn' },
          { id: 'mcp', label: t('tabMCP'), icon: 'code' },
        ],
        tab,
        'plans-tabs'
      )}
      <div id="plans-body"></div>
    </div>`;

    el.querySelectorAll('#plans-tabs .tab-btn').forEach((b) =>
      b.addEventListener('click', () => { tab = b.dataset.tab; render(); })
    );
    const body = el.querySelector('#plans-body');

    if (tab === 'drift') {
      renderDriftTab(body, drifts, ctx, render);
    } else if (tab === 'mcp') {
      renderMCPTab(body, ctx);
    } else {
      renderProposalsTab(body, allPlans, ctx, render);
    }
  };

  const renderProposalsTab = (body, allPlans, ctxRef, reload) => {
    const filtered = allPlans.filter((p) => {
      if (statusFilter && p.status !== statusFilter) return false;
      if (riskFilter && p.risk !== riskFilter) return false;
      return true;
    });

    body.innerHTML = `
      ${cardHead({
        title: t('plansTitle'),
        subtitle: t('plansSub'),
        actionsHTML: `
          <select class="select toolbar-select" id="pl-status">
            <option value="">${esc(t('all'))}</option>
            ${['pending', 'applied', 'rejected', 'failed'].map((s) => `<option value="${s}"${statusFilter === s ? ' selected' : ''}>${s}</option>`).join('')}
          </select>
          <select class="select toolbar-select" id="pl-risk">
            <option value="">Risk: ${esc(t('all'))}</option>
            ${['low', 'medium', 'high'].map((r) => `<option value="${r}"${riskFilter === r ? ' selected' : ''}>${r}</option>`).join('')}
          </select>
          <button type="button" class="btn btn-primary btn-sm" id="pl-new">${icon('plus', 13)}<span>${esc(t('create'))}</span></button>
        `,
      })}
      <div class="card-body stack-v">
        ${
          filtered.length === 0
            ? emptyState({ iconName: 'plans', title: t('plansEmpty') })
            : filtered
                .map(
                  (p) => `<div class="card">
                    <div class="card-head">
                      <div>
                        <div class="row">
                          <strong>${esc(p.title)}</strong>
                          ${badgeForStatus(p.status)}
                          ${badgeForRisk(p.risk)}
                          <span class="badge info">${esc(p.source || 'api')}</span>
                          ${asArray(p.steps).length > 1 ? `<span class="badge accent">${esc(p.steps.length)} steps</span>` : ''}
                        </div>
                        <div class="card-sub mono">${esc(p.resource_type)}:${esc(p.resource_name)} · ${esc(p.action)} · ${esc(p.author)} · ${formatTime(p.created_at, ctxRef.lang())}</div>
                      </div>
                      <div class="row">
                        ${
                          p.status === 'pending'
                            ? `<button type="button" class="btn btn-sm btn-primary" data-approve="${esc(p.id)}" data-risk="${esc(p.risk)}" data-rname="${esc(p.resource_name)}">${esc(t('approveApply'))}</button>
                               <button type="button" class="btn btn-sm btn-danger" data-reject="${esc(p.id)}">${esc(t('reject'))}</button>`
                            : p.previous_revision_id || p.rollback_revision_id
                              ? `<button type="button" class="btn btn-sm" data-undo-rev="${esc(p.previous_revision_id || p.rollback_revision_id)}">${esc(t('rollbackNow'))}</button>`
                              : `<span class="badge">${esc(p.decided_by || '-')}</span>`
                        }
                      </div>
                    </div>
                    <div class="card-body stack-v">
                      ${p.rationale ? `<div class="text-base-sm muted">${esc(p.rationale)}</div>` : ''}
                      ${asArray(p.risk_reasons).length ? `<div class="row">${p.risk_reasons.map((rr) => `<span class="badge warn">${esc(rr)}</span>`).join('')}</div>` : ''}
                      ${asArray(p.validation_messages).length ? `<div class="row">${p.validation_ok ? '<span class="badge ok">pre-flight OK</span>' : '<span class="badge danger">pre-flight FAIL</span>'} ${p.validation_messages.map((m) => `<span class="text-xs muted">${esc(m)}</span>`).join('')}</div>` : ''}
                      ${p.apply_error ? `<div class="auth-warning">${icon('alertTriangle', 14)}<span>${esc(p.apply_error)}</span></div>` : ''}
                      ${renderDiff(p.diff, { path: p.target_path || '' })}
                      ${renderCommands(asArray(p.equivalent_commands))}
                    </div>
                  </div>`
                )
                .join('')
        }
      </div>
    `;

    bindDiffControls(body);
    body.querySelector('#pl-status')?.addEventListener('change', (e) => { statusFilter = e.target.value; renderProposalsTab(body, allPlans, ctxRef, reload); });
    body.querySelector('#pl-risk')?.addEventListener('change', (e) => { riskFilter = e.target.value; renderProposalsTab(body, allPlans, ctxRef, reload); });

    body.querySelectorAll('[data-approve]').forEach((b) =>
      b.addEventListener('click', async () => {
        const isHigh = b.dataset.risk === 'high';
        if (isHigh) {
          const ok = await confirmDialog({
            title: t('approveApply'),
            message: `${b.dataset.rname || b.dataset.approve} (HIGH RISK)`,
            danger: true,
            requireText: b.dataset.rname || b.dataset.approve,
          });
          if (!ok) return;
        }
        withBusy(b, async () => {
          try {
            await keelAPI.approvePlan(b.dataset.approve, isHigh ? { confirm_high_risk: true } : {});
            toast(t('approveApply'), 'ok');
            reload();
          } catch (err) { toast(err.message, 'error'); }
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
                  toast(t('reject'), 'ok');
                  close();
                  reload();
                } catch (err) { toast(err.message, 'error'); }
              })
            );
          },
        });
      })
    );

    body.querySelectorAll('[data-undo-rev]').forEach((b) =>
      b.addEventListener('click', async () => {
        const ok = await confirmDialog({ title: t('rollbackNow'), message: b.dataset.undoRev, danger: true });
        if (!ok) return;
        withBusy(b, async () => {
          try { await keelAPI.rollbackRevision(b.dataset.undoRev); toast('OK', 'ok'); reload(); }
          catch (err) { toast(err.message, 'error'); }
        });
      })
    );

    body.querySelector('#pl-new')?.addEventListener('click', () => {
      openDrawer({
        title: t('create'),
        size: 'sm',
        bodyHTML: `
          <div class="field"><label>Title</label><input class="input" id="np-title" value="Add demo site" /></div>
          <div class="field"><label>Site ID</label><input class="input mono" id="np-name" value="demo" /></div>
          <div class="field"><label>Domain</label><input class="input mono" id="np-domain" value="demo.example.com" /></div>
          <div class="field"><label>Upstream</label><input class="input mono" id="np-up" value="http://127.0.0.1:8080" /></div>
          <div class="field"><label>Rationale</label><input class="input" id="np-why" /></div>
        `,
        footerHTML: `<button type="button" class="btn btn-primary" id="np-go">${esc(t('create'))}</button>`,
        onMount: (root, close) => {
          root.querySelector('#np-go')?.addEventListener('click', (e) =>
            withBusy(e.currentTarget, async () => {
              const name = root.querySelector('#np-name').value.trim();
              try {
                await keelAPI.createPlan({
                  title: root.querySelector('#np-title').value.trim(),
                  rationale: root.querySelector('#np-why').value.trim(),
                  resource_type: 'site',
                  resource_name: name,
                  action: 'create',
                  payload: { name, domains: [root.querySelector('#np-domain').value.trim()], upstream: root.querySelector('#np-up').value.trim(), auto_https: true, enabled: true },
                });
                toast(name, 'ok');
                close();
                reload();
              } catch (err) { toast(err.message, 'error'); }
            })
          );
        },
      });
    });
  };

  const renderDriftTab = (body, drifts, ctxRef, reload) => {
    body.innerHTML = `
      ${cardHead({ title: `${t('driftTitle')} (${drifts.length})` })}
      <div class="card-body stack-v">
        ${
          drifts.length === 0
            ? emptyState({ iconName: 'checkCircle', title: t('healthyTitle'), desc: t('healthyDesc') })
            : drifts
                .map(
                  (d) => `<div class="stack-v">
                    <div class="row-between">
                      <strong class="mono">${esc(d.path)}</strong>
                      <button type="button" class="btn btn-sm btn-primary" data-adopt="${esc(d.path)}">${esc(t('adoptDrift'))}</button>
                    </div>
                    ${renderDiff(d.diff, { path: d.path })}
                  </div>`
                )
                .join('')
        }
      </div>
    `;
    bindDiffControls(body);
    body.querySelectorAll('[data-adopt]').forEach((b) =>
      b.addEventListener('click', () =>
        withBusy(b, async () => {
          try { await keelAPI.adoptDrift(b.dataset.adopt); toast(b.dataset.adopt, 'ok'); reload(); }
          catch (err) { toast(err.message, 'error'); }
        })
      )
    );
  };

  const renderMCPTab = (body, ctxRef) => {
    const stdio = JSON.stringify({ mcpServers: { keel: { command: 'keel', args: ['mcp', '--data', './data', '--scope', 'propose_only'] } } }, null, 2);
    const http = JSON.stringify({ mcpServers: { keel: { url: `${location.origin}/mcp`, headers: { Authorization: 'Bearer $KEEL_MCP_TOKEN' } } } }, null, 2);
    body.innerHTML = `
      ${cardHead({ title: t('mcpGuideTitle', { n: 20 }), actionsHTML: `<button type="button" class="btn btn-sm" id="mcp-go-tokens">${esc(t('tabTokens'))}</button>` })}
      <div class="card-body stack-v">
        <strong>stdio (Claude Code / Cursor / Codex / Antigravity)</strong>
        <pre class="code-block">${esc(stdio)}</pre>
        <strong>HTTP Bearer (export KEEL_MCP_TOKEN=...)</strong>
        <pre class="code-block">${esc(http)}</pre>
      </div>
    `;
    body.querySelector('#mcp-go-tokens')?.addEventListener('click', () => ctxRef.navigate('settings', { params: { tab: 'tokens' } }));
  };

  await render();
}
