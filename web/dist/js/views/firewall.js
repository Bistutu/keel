// View 11: Declarative Firewall — Immutable rule IDs, CIDR & protected-port guard,
// formModal rule add/edit, editable default_inbound policy, useUnsavedGuard, Deadman v2, 100% i18n.

import { keelAPI } from '../api.js';
import {
  esc,
  asArray,
  formModal,
  confirmDialog,
  toast,
  withBusy,
  nextID,
  useUnsavedGuard,
} from '../core/dom.js';
import { renderDiff, renderCommands, bindDiffControls } from '../core/diff.js';
import { icon } from '../icons.js';
import { emptyState } from '../core/widgets.js';

function isProtectedMatch(rule, protectedPorts) {
  if (rule.action !== 'deny' || rule.direction !== 'in') return false;
  const p = String(rule.port || '').trim();
  return asArray(protectedPorts).some((pp) => String(pp) === p);
}

function isValidPortSpec(raw) {
  const s = String(raw || '').trim();
  if (!s) return false;
  if (s === 'any') return true;
  const m = s.match(/^(\d{1,5})(?::(\d{1,5}))?$/);
  if (!m) return false;
  const a = Number(m[1]);
  const b = m[2] !== undefined ? Number(m[2]) : a;
  return a >= 1 && a <= 65535 && b >= a && b <= 65535;
}

function snapshotFirewallState(st) {
  return JSON.stringify({
    enabled: Boolean(st.enabled),
    docker_guard: Boolean(st.docker_guard),
    default_inbound: st.default_inbound === 'allow' ? 'allow' : 'deny',
    default_outbound: st.default_outbound === 'deny' ? 'deny' : 'allow',
    rules: asArray(st.rules).map((r) => ({
      action: r.action === 'deny' ? 'deny' : 'allow',
      direction: r.direction === 'out' ? 'out' : 'in',
      protocol: r.protocol === 'udp' || r.protocol === 'any' ? r.protocol : 'tcp',
      port: String(r.port || '').trim(),
      source: String(r.source || 'any').trim() || 'any',
      comment: String(r.comment || '').trim(),
      enabled: Boolean(r.enabled),
    })),
  });
}

export async function mount(el, ctx) {
  const t = ctx.t;
  const data = await keelAPI.firewall(ctx.scope.signal);
  if (ctx.scope.signal.aborted) return;
  const baseState = data?.state || {};
  const dm = data?.deadman || { active: false };
  ctx.setDeadman(dm);

  const protectedPorts = asArray(baseState.protected_ports).length ? asArray(baseState.protected_ports) : [22, 8090];
  let working = {
    ...structuredClone(baseState),
    default_inbound: baseState.default_inbound === 'allow' ? 'allow' : 'deny',
    default_outbound: baseState.default_outbound === 'deny' ? 'deny' : 'allow',
    rules: asArray(baseState.rules).map((r) => ({ ...r, id: r.id || nextID('fw') })),
  };

  const initialSnapshot = snapshotFirewallState(working);
  let savedClean = false;
  const isDirty = () => !savedClean && snapshotFirewallState(working) !== initialSnapshot;
  const unsavedGuard = useUnsavedGuard(isDirty);
  ctx.scope.onCleanup(() => unsavedGuard.dispose());

  const dirLabel = (d) => (d === 'out' ? t('fw.ruleDirOut') : t('fw.ruleDirIn'));
  const actionLabel = (a) => (a === 'allow' ? t('fw.ruleActionAllow') : a === 'reject' ? t('fw.ruleActionReject') : t('fw.ruleActionDeny'));

  const syncDirtyUI = () => {
    const badge = el.querySelector('#fw-dirty-badge');
    if (badge) badge.hidden = !isDirty();
  };

  const paintRules = () => {
    const tbody = el.querySelector('#fw-rules-body');
    if (!tbody) return;
    if (working.rules.length === 0) {
      tbody.innerHTML = `<tr><td colspan="8" class="empty-cell">${emptyState({
        iconName: 'shield',
        title: t('fw.emptyRules'),
        ctaLabel: t('fwAddRule'),
        ctaAttr: 'data-fw-add-empty',
      })}</td></tr>`;
      syncDirtyUI();
      return;
    }
    tbody.innerHTML = working.rules
      .map((r) => {
        const risky = isProtectedMatch(r, protectedPorts);
        return `<tr data-rid="${esc(r.id)}">
          <td data-label="${esc(t('enabled'))}"><input type="checkbox" data-fw-toggle="${esc(r.id)}"${r.enabled ? ' checked' : ''} aria-label="${esc(t('enabled'))}" /></td>
          <td data-label="${esc(t('fw.ruleColAction'))}"><span class="badge ${r.action === 'allow' ? 'ok' : 'danger'}">${esc(actionLabel(r.action))}</span>${risky ? ` <span class="badge warn">${esc(t('fwRiskProtected', { port: r.port }))}</span>` : ''}</td>
          <td class="mono" data-label="${esc(t('fw.ruleColDir'))}">${esc(dirLabel(r.direction || 'in'))}</td>
          <td class="mono" data-label="${esc(t('fw.ruleColProto'))}">${esc(r.protocol || 'tcp')}</td>
          <td class="mono num" data-label="${esc(t('fw.ruleColPort'))}">${esc(r.port || t('common.all'))}</td>
          <td class="mono text-xs" data-label="${esc(t('fw.ruleColSource'))}">${esc(r.source || t('common.all'))}</td>
          <td data-label="${esc(t('fw.ruleColComment'))}">${esc(r.comment || '-')}</td>
          <td class="col-actions"><div class="table-actions">
            <button type="button" class="btn btn-sm btn-ghost" data-fw-edit="${esc(r.id)}" aria-label="${esc(t('common.edit'))}" title="${esc(t('common.edit'))}">${icon('edit', 14)}</button>
            <button type="button" class="btn btn-sm btn-ghost" data-fw-del="${esc(r.id)}" aria-label="${esc(t('fw.ruleDelete'))}" title="${esc(t('fw.ruleDelete'))}">${icon('trash', 14)}</button>
          </div></td>
        </tr>`;
      })
      .join('');
    syncDirtyUI();
  };

  const openRuleModal = (existingRule = null) => {
    const isEdit = Boolean(existingRule);
    const cur = existingRule || {
      action: 'allow',
      direction: 'in',
      protocol: 'tcp',
      port: '',
      source: '',
      comment: '',
      enabled: true,
    };
    const srcVal = cur.source === 'any' ? '' : String(cur.source || '');
    formModal({
      title: isEdit ? `${t('common.edit')} · ${t('firewallTitle')}` : t('fwAddRule'),
      size: 'md',
      submitLabel: isEdit ? t('common.save') : t('fwAddRule'),
      initialFocus: '#fw-m-port',
      bodyHTML: `<div class="stack-v gap-sm">
        <div class="form-row-3">
          <div class="field">
            <label for="fw-m-act">${esc(t('fw.ruleColAction'))}</label>
            <select class="select" id="fw-m-act" name="action">
              <option value="allow"${cur.action === 'allow' ? ' selected' : ''}>${esc(t('fw.ruleActionAllow'))}</option>
              <option value="deny"${cur.action === 'deny' ? ' selected' : ''}>${esc(t('fw.ruleActionDeny'))}</option>
            </select>
          </div>
          <div class="field">
            <label for="fw-m-dir">${esc(t('fw.ruleColDir'))}</label>
            <select class="select" id="fw-m-dir" name="direction">
              <option value="in"${(cur.direction || 'in') === 'in' ? ' selected' : ''}>${esc(t('fw.ruleDirIn'))}</option>
              <option value="out"${cur.direction === 'out' ? ' selected' : ''}>${esc(t('fw.ruleDirOut'))}</option>
            </select>
          </div>
          <div class="field">
            <label for="fw-m-proto">${esc(t('fw.ruleColProto'))}</label>
            <select class="select mono" id="fw-m-proto" name="protocol">
              <option value="tcp"${(cur.protocol || 'tcp') === 'tcp' ? ' selected' : ''}>TCP</option>
              <option value="udp"${cur.protocol === 'udp' ? ' selected' : ''}>UDP</option>
              <option value="any"${cur.protocol === 'any' ? ' selected' : ''}>${esc(t('common.all'))}</option>
            </select>
          </div>
        </div>
        <div class="form-row">
          <div class="field">
            <label for="fw-m-port">${esc(t('fw.ruleColPort'))}</label>
            <input class="input mono" id="fw-m-port" name="port" value="${esc(cur.port || '')}" placeholder="443 / 8000:8080" />
          </div>
          <div class="field">
            <label for="fw-m-src">${esc(t('fw.ruleColSource'))}</label>
            <input class="input mono" id="fw-m-src" name="source" value="${esc(srcVal)}" placeholder="CIDR" />
          </div>
        </div>
        <div class="field">
          <label for="fw-m-comment">${esc(t('fw.ruleColComment'))}</label>
          <input class="input" id="fw-m-comment" name="comment" value="${esc(cur.comment || '')}" placeholder="${esc(t('common.optional'))}" />
        </div>
        <label class="checkbox"><input type="checkbox" id="fw-m-enabled" name="enabled"${cur.enabled !== false ? ' checked' : ''} /> ${esc(t('enabled'))}</label>
      </div>`,
      onSubmit: async ({ form, setFieldError }) => {
        const portIn = form.querySelector('#fw-m-port');
        const port = portIn.value.trim();
        if (!isValidPortSpec(port)) {
          setFieldError(portIn, t('fw.invalidPort'));
          portIn.focus();
          return false;
        }
        const nextRule = {
          id: existingRule ? existingRule.id : nextID('rule'),
          action: form.querySelector('#fw-m-act').value === 'deny' ? 'deny' : 'allow',
          direction: form.querySelector('#fw-m-dir').value === 'out' ? 'out' : 'in',
          protocol: form.querySelector('#fw-m-proto').value || 'tcp',
          port,
          source: form.querySelector('#fw-m-src').value.trim() || 'any',
          comment: form.querySelector('#fw-m-comment').value.trim(),
          enabled: Boolean(form.querySelector('#fw-m-enabled').checked),
        };
        if (existingRule) {
          working.rules = working.rules.map((r) => (r.id === existingRule.id ? nextRule : r));
        } else {
          working.rules.push(nextRule);
        }
        paintRules();
      },
    });
  };

  el.innerHTML = `<div class="stack-v">
    <header class="page-header">
      <div>
        <h1 class="page-title">${esc(t('firewallTitle'))} <span class="badge mono">rev ${esc(baseState.revision ?? 0)}</span></h1>
        <p class="page-subtitle">${esc(t('pageSub_firewall'))}</p>
      </div>
      <div class="page-actions">
        ${baseState.driver ? `<span class="badge info mono">${esc(t('fw.backendLabel'))}: ${esc(baseState.driver)}</span>` : ''}
        ${dm.active ? `<button type="button" class="btn btn-primary btn-sm" id="fw-confirm">${esc(t('confirmKeep'))}</button>` : ''}
        <button type="button" class="btn btn-danger btn-sm" id="fw-rollback">${esc(t('fw.rollbackBtn'))}</button>
        <button type="button" class="btn btn-primary btn-sm" id="fw-add-rule">${icon('plus', 13)}<span>${esc(t('fwAddRule'))}</span></button>
      </div>
    </header>

    <div class="card">
      <div class="card-body stack-v">
        <div class="row-between">
          <div class="row gap-sm">
            <label class="checkbox"><input type="checkbox" id="fw-enabled"${working.enabled ? ' checked' : ''} /> ${esc(t('enabled'))}</label>
            <label class="checkbox"><input type="checkbox" id="fw-docker"${working.docker_guard ? ' checked' : ''} /> DOCKER-USER</label>
            <label class="row gap-xs text-xs muted" for="fw-default-in">
              <span>${esc(t('fw.defaultPolicy'))}</span>
              <select class="select toolbar-select" id="fw-default-in" aria-label="${esc(t('fw.defaultPolicy'))}">
                <option value="deny"${working.default_inbound === 'deny' ? ' selected' : ''}>${esc(t('fw.ruleActionDeny'))}</option>
                <option value="allow"${working.default_inbound === 'allow' ? ' selected' : ''}>${esc(t('fw.ruleActionAllow'))}</option>
              </select>
            </label>
          </div>
          <div class="row gap-xs">
            <span class="badge warn" id="fw-dirty-badge" hidden>${esc(t('common.unsavedChanges'))}</span>
            <span class="badge">${esc(t('fw.protectedPorts'))}: ${protectedPorts.map((p) => esc(p)).join(', ')}</span>
          </div>
        </div>

        <div class="table-wrap is-cards">
          <table class="responsive-table">
            <thead><tr>
              <th>${esc(t('enabled'))}</th>
              <th>${esc(t('fw.ruleColAction'))}</th>
              <th>${esc(t('fw.ruleColDir'))}</th>
              <th>${esc(t('fw.ruleColProto'))}</th>
              <th>${esc(t('fw.ruleColPort'))}</th>
              <th>${esc(t('fw.ruleColSource'))}</th>
              <th>${esc(t('fw.ruleColComment'))}</th>
              <th>${esc(t('colActions'))}</th>
            </tr></thead>
            <tbody id="fw-rules-body"></tbody>
          </table>
        </div>

        <div class="row-between">
          <span class="text-xs subtle">${esc(t('fw.confirmApplyMsg'))}</span>
          <div class="action-group">
            <button type="button" class="btn" id="fw-preview-btn">${esc(t('fwPreview'))}</button>
            <button type="button" class="btn btn-primary" id="fw-apply-btn">${esc(t('fwApplyDeadman'))}</button>
          </div>
        </div>

        <div id="fw-preview-area"></div>

        <details>
          <summary class="summary-btn">nftables / ufw</summary>
          <div class="stack-v mt-sm">
            <pre class="code-block">${esc(data?.nftables || '')}</pre>
            ${renderCommands(asArray(data?.ufw), 'UFW')}
          </div>
        </details>
      </div>
    </div>
  </div>`;

  const rulesBody = el.querySelector('#fw-rules-body');
  rulesBody?.addEventListener('change', (e) => {
    const cb = e.target.closest('[data-fw-toggle]');
    if (!cb) return;
    const target = working.rules.find((x) => x.id === cb.dataset.fwToggle);
    if (target) {
      target.enabled = cb.checked;
      syncDirtyUI();
    }
  });
  rulesBody?.addEventListener('click', (e) => {
    if (e.target.closest('[data-fw-add-empty]')) {
      openRuleModal(null);
      return;
    }
    const editBtn = e.target.closest('[data-fw-edit]');
    if (editBtn) {
      const target = working.rules.find((x) => x.id === editBtn.dataset.fwEdit);
      if (target) openRuleModal(target);
      return;
    }
    const delBtn = e.target.closest('[data-fw-del]');
    if (delBtn) {
      const rid = delBtn.dataset.fwDel;
      working.rules = working.rules.filter((x) => x.id !== rid);
      paintRules();
    }
  });

  paintRules();

  const syncFlags = () => {
    working.enabled = el.querySelector('#fw-enabled').checked;
    working.docker_guard = el.querySelector('#fw-docker').checked;
    working.default_inbound = el.querySelector('#fw-default-in').value === 'allow' ? 'allow' : 'deny';
    syncDirtyUI();
  };

  el.querySelector('#fw-enabled')?.addEventListener('change', syncFlags);
  el.querySelector('#fw-docker')?.addEventListener('change', syncFlags);
  el.querySelector('#fw-default-in')?.addEventListener('change', syncFlags);
  el.querySelector('#fw-add-rule')?.addEventListener('click', () => openRuleModal(null));

  el.querySelector('#fw-preview-btn')?.addEventListener('click', (e) => {
    syncFlags();
    withBusy(e.currentTarget, async () => {
      try {
        const p = await keelAPI.firewallPreview(working);
        if (ctx.scope.signal.aborted) return;
        const box = el.querySelector('#fw-preview-area');
        box.innerHTML = `<div class="stack-v">
          ${asArray(p.messages).map((m) => `<div class="badge warn">${esc(m)}</div>`).join('')}
          ${renderDiff(p.diff)}
          ${renderCommands(asArray(p.equivalent_commands), '', { dryRun: p.dry_run })}
        </div>`;
        bindDiffControls(box);
      } catch (err) { toast(err.message, 'error'); }
    });
  });

  el.querySelector('#fw-apply-btn')?.addEventListener('click', async (e) => {
    const btn = e.currentTarget;
    syncFlags();
    const ok = await confirmDialog({ title: t('fw.confirmApplyTitle'), message: t('fw.confirmApplyMsg'), danger: false });
    if (!ok) return;
    withBusy(btn, async () => {
      try {
        const res = await keelAPI.firewallApply(working, baseState.revision ?? 0);
        savedClean = true;
        unsavedGuard.dispose();
        ctx.setDeadman(res?.deadman);
        toast(t('fw.savedPendingConfirm'), 'ok');
        ctx.refresh();
      } catch (err) { toast(err.message, 'error'); }
    });
  });

  el.querySelector('#fw-confirm')?.addEventListener('click', (e) =>
    withBusy(e.currentTarget, async () => {
      try {
        await keelAPI.firewallConfirm();
        savedClean = true;
        unsavedGuard.dispose();
        ctx.setDeadman({ active: false });
        toast(t('deadmanConfirmed'), 'ok');
        ctx.refresh();
      } catch (err) { toast(err.message, 'error'); }
    })
  );

  el.querySelector('#fw-rollback')?.addEventListener('click', async (e) => {
    const btn = e.currentTarget;
    const ok = await confirmDialog({ title: t('fw.rollbackBtn'), message: t('fw.rollbackConfirm'), danger: true });
    if (!ok) return;
    withBusy(btn, async () => {
      try {
        await keelAPI.firewallRollback();
        savedClean = true;
        unsavedGuard.dispose();
        ctx.setDeadman({ active: false });
        toast(t('deadmanRolledBack'), 'ok');
        ctx.refresh();
      } catch (err) { toast(err.message, 'error'); }
    });
  });
}
