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

function isValidIPv4(addr) {
  const parts = String(addr || '').split('.');
  if (parts.length !== 4) return false;
  return parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) >= 0 && Number(p) <= 255);
}

function isValidIPv6(addr) {
  const s = String(addr || '');
  if (!s.includes(':') || !/^[0-9a-fA-F:]+$/.test(s)) return false;
  const dbl = s.split('::');
  if (dbl.length > 2) return false;
  const left = dbl[0] ? dbl[0].split(':') : [];
  const right = dbl.length === 2 && dbl[1] ? dbl[1].split(':') : [];
  const groups = [...left, ...right];
  if (!groups.every((g) => /^[0-9a-fA-F]{1,4}$/.test(g))) return false;
  return dbl.length === 2 ? groups.length < 8 : groups.length === 8;
}

function isValidSourceSpec(raw) {
  const s = String(raw || '').trim();
  if (!s || s.toLowerCase() === 'any') return true;
  const slashIdx = s.indexOf('/');
  const host = slashIdx >= 0 ? s.slice(0, slashIdx) : s;
  const prefixRaw = slashIdx >= 0 ? s.slice(slashIdx + 1) : '';
  if (slashIdx >= 0 && !/^\d{1,3}$/.test(prefixRaw)) return false;
  if (isValidIPv4(host)) {
    if (slashIdx < 0) return true;
    const p = Number(prefixRaw);
    return p >= 0 && p <= 32;
  }
  if (isValidIPv6(host)) {
    if (slashIdx < 0) return true;
    const p = Number(prefixRaw);
    return p >= 0 && p <= 128;
  }
  return false;
}

function normalizeFirewallWorking(state) {
  return {
    ...structuredClone(state || {}),
    default_inbound: state?.default_inbound === 'allow' ? 'allow' : 'deny',
    default_outbound: state?.default_outbound === 'deny' ? 'deny' : 'allow',
    rules: asArray(state?.rules).map((r) => ({ ...r, id: r.id || nextID('fw') })),
  };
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
  let data = await keelAPI.firewall(ctx.scope.signal);
  if (ctx.scope.signal.aborted) return;

  let baseState = data?.state || {};
  let dm = data?.deadman || { active: false };
  ctx.setDeadman(dm);

  let protectedPorts = asArray(baseState.protected_ports).length ? asArray(baseState.protected_ports) : [22, 8090];
  let working = normalizeFirewallWorking(baseState);
  let initialSnapshot = snapshotFirewallState(working);

  const isDirty = () => snapshotFirewallState(working) !== initialSnapshot;
  const unsavedGuard = useUnsavedGuard(isDirty);
  ctx.scope.onCleanup(() => unsavedGuard.dispose());

  const dirLabel = (d) => (d === 'out' ? t('fw.ruleDirOut') : t('fw.ruleDirIn'));
  const actionLabel = (a) => (a === 'allow' ? t('fw.ruleActionAllow') : a === 'reject' ? t('fw.ruleActionReject') : t('fw.ruleActionDeny'));

  const syncPrimaryAndDirtyUI = () => {
    const dirty = isDirty();
    const dmActive = Boolean(dm?.active);
    const badge = el.querySelector('#fw-dirty-badge');
    if (badge) badge.hidden = !dirty;
    const discardBtn = el.querySelector('#fw-discard-btn');
    if (discardBtn) discardBtn.hidden = !dirty;

    // Enforce single primary CTA hierarchy: Deadman Confirm > Apply (when dirty) > Add Rule.
    const addBtn = el.querySelector('#fw-add-rule');
    const applyBtn = el.querySelector('#fw-apply-btn');
    if (addBtn) addBtn.classList.toggle('btn-primary', !dmActive && !dirty);
    if (applyBtn) applyBtn.classList.toggle('btn-primary', !dmActive && dirty);
  };

  const syncRiskAlert = () => {
    const riskSlot = el.querySelector('#fw-risk-slot');
    if (!riskSlot) return;
    const riskyPorts = [
      ...new Set(
        working.rules
          .filter((r) => r.enabled && isProtectedMatch(r, protectedPorts))
          .map((r) => String(r.port || '').trim())
          .filter(Boolean)
      ),
    ];
    riskSlot.innerHTML = riskyPorts
      .map((port) => `<div class="inline-alert warn">${icon('alert-triangle', 15)}<span>${esc(t('fwRiskProtected', { port }))}</span></div>`)
      .join('');
  };

  const paintRules = () => {
    const tbody = el.querySelector('#fw-rules-body');
    if (!tbody) return;
    const countEl = el.querySelector('#fw-rules-count');
    if (countEl) countEl.textContent = t('common.totalItems', { total: working.rules.length });

    if (working.rules.length === 0) {
      tbody.innerHTML = `<tr><td colspan="8" class="empty-cell">${emptyState({
        iconName: 'shield',
        title: t('fw.emptyRules'),
        actionHTML: `<button type="button" class="btn btn-sm" data-fw-add-empty>${icon('plus', 13)}<span>${esc(t('fwAddRule'))}</span></button>`,
      })}</td></tr>`;
      syncRiskAlert();
      syncPrimaryAndDirtyUI();
      return;
    }
    tbody.innerHTML = working.rules
      .map((r) => {
        const risky = isProtectedMatch(r, protectedPorts);
        return `<tr data-rid="${esc(r.id)}">
          <td data-label="${esc(t('enabled'))}"><input type="checkbox" data-fw-toggle="${esc(r.id)}"${r.enabled ? ' checked' : ''} aria-label="${esc(t('enabled'))}" /></td>
          <td data-label="${esc(t('fw.ruleColAction'))}">
            <span class="badge ${r.action === 'allow' ? 'ok' : 'danger'}">${esc(actionLabel(r.action))}</span>
            ${risky ? `<span class="badge warn" title="${esc(t('fwRiskProtected', { port: r.port }))}">${esc(t('common.warning'))}</span>` : ''}
          </td>
          <td class="mono" data-label="${esc(t('fw.ruleColDir'))}">${esc(dirLabel(r.direction || 'in'))}</td>
          <td class="mono" data-label="${esc(t('fw.ruleColProto'))}">${esc(r.protocol || 'tcp')}</td>
          <td class="mono num" data-label="${esc(t('fw.ruleColPort'))}">${esc(r.port || t('common.all'))}</td>
          <td class="mono num text-xs" data-label="${esc(t('fw.ruleColSource'))}">${esc(r.source || t('common.all'))}</td>
          <td data-label="${esc(t('fw.ruleColComment'))}">${esc(r.comment || '-')}</td>
          <td class="col-actions"><div class="table-actions">
            <button type="button" class="btn btn-sm btn-ghost" data-fw-edit="${esc(r.id)}" aria-label="${esc(t('common.edit'))}" title="${esc(t('common.edit'))}">${icon('edit', 14)}</button>
            <button type="button" class="btn btn-sm btn-ghost" data-fw-del="${esc(r.id)}" aria-label="${esc(t('fw.ruleDelete'))}" title="${esc(t('fw.ruleDelete'))}">${icon('trash', 14)}</button>
          </div></td>
        </tr>`;
      })
      .join('');
    syncRiskAlert();
    syncPrimaryAndDirtyUI();
  };

  const syncHeaderChrome = () => {
    const revBadge = el.querySelector('#fw-rev-badge');
    if (revBadge) revBadge.textContent = `rev ${baseState.revision ?? 0}`;
    const driverSlot = el.querySelector('#fw-driver-slot');
    if (driverSlot) {
      driverSlot.innerHTML = baseState.driver
        ? `<span class="badge info mono">${esc(t('fw.backendLabel'))}: ${esc(baseState.driver)}</span>`
        : '';
    }
    const confirmSlot = el.querySelector('#fw-confirm-slot');
    if (confirmSlot) {
      confirmSlot.innerHTML = dm?.active
        ? `<button type="button" class="btn btn-primary btn-sm" id="fw-confirm">${esc(t('confirmKeep'))}</button>`
        : '';
    }
    const protEl = el.querySelector('#fw-protected-badge');
    if (protEl) {
      protEl.innerHTML = `${esc(t('fw.protectedPorts'))}: <span class="mono num">${protectedPorts.map((p) => esc(p)).join(', ')}</span>`;
    }
    const nftPre = el.querySelector('#fw-nftables-pre');
    if (nftPre) nftPre.textContent = data?.nftables || '';
    const ufwSlot = el.querySelector('#fw-ufw-slot');
    if (ufwSlot) {
      ufwSlot.innerHTML = renderCommands(asArray(data?.ufw), 'UFW');
      bindDiffControls(ufwSlot);
    }
  };

  const syncFlagInputs = () => {
    const enEl = el.querySelector('#fw-enabled');
    const dkEl = el.querySelector('#fw-docker');
    const defEl = el.querySelector('#fw-default-in');
    if (enEl) enEl.checked = Boolean(working.enabled);
    if (dkEl) dkEl.checked = Boolean(working.docker_guard);
    if (defEl) defEl.value = working.default_inbound === 'allow' ? 'allow' : 'deny';
  };

  const reloadFirewallState = async () => {
    const fresh = await keelAPI.firewall(ctx.scope.signal);
    if (ctx.scope.signal.aborted) return;
    data = fresh;
    baseState = data?.state || {};
    dm = data?.deadman || { active: false };
    ctx.setDeadman(dm);
    protectedPorts = asArray(baseState.protected_ports).length ? asArray(baseState.protected_ports) : [22, 8090];
    working = normalizeFirewallWorking(baseState);
    initialSnapshot = snapshotFirewallState(working);
    const previewArea = el.querySelector('#fw-preview-area');
    if (previewArea) previewArea.innerHTML = '';
    syncHeaderChrome();
    syncFlagInputs();
    paintRules();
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
            <input class="input mono num" id="fw-m-port" name="port" value="${esc(cur.port || '')}" placeholder="443 / 8000:8080" />
          </div>
          <div class="field">
            <label for="fw-m-src">${esc(t('fw.ruleColSource'))}</label>
            <input class="input mono num" id="fw-m-src" name="source" value="${esc(srcVal)}" placeholder="10.0.0.0/24 / CIDR" />
          </div>
        </div>
        <div class="inline-alert warn" id="fw-m-risk" hidden>${icon('alert-triangle', 15)}<span id="fw-m-risk-msg"></span></div>
        <div class="field">
          <label for="fw-m-comment">${esc(t('fw.ruleColComment'))}</label>
          <input class="input" id="fw-m-comment" name="comment" value="${esc(cur.comment || '')}" placeholder="${esc(t('common.optional'))}" />
        </div>
        <label class="checkbox"><input type="checkbox" id="fw-m-enabled" name="enabled"${cur.enabled !== false ? ' checked' : ''} /> ${esc(t('enabled'))}</label>
      </div>`,
      onOpen: ({ form }) => {
        const actEl = form.querySelector('#fw-m-act');
        const dirEl = form.querySelector('#fw-m-dir');
        const portEl = form.querySelector('#fw-m-port');
        const riskBox = form.querySelector('#fw-m-risk');
        const riskMsg = form.querySelector('#fw-m-risk-msg');
        const syncModalRisk = () => {
          const probe = {
            action: actEl?.value === 'deny' ? 'deny' : 'allow',
            direction: dirEl?.value === 'out' ? 'out' : 'in',
            port: portEl?.value.trim() || '',
          };
          const risky = isProtectedMatch(probe, protectedPorts);
          if (riskBox) riskBox.hidden = !risky;
          if (riskMsg && risky) riskMsg.textContent = t('fwRiskProtected', { port: probe.port });
        };
        actEl?.addEventListener('change', syncModalRisk);
        dirEl?.addEventListener('change', syncModalRisk);
        portEl?.addEventListener('input', syncModalRisk);
        syncModalRisk();
      },
      onSubmit: async ({ form, setFieldError }) => {
        const portIn = form.querySelector('#fw-m-port');
        const srcIn = form.querySelector('#fw-m-src');
        const port = portIn.value.trim();
        const srcRaw = srcIn.value.trim();
        let invalid = false;

        if (!isValidPortSpec(port)) {
          setFieldError(portIn, t('fw.invalidPort'));
          invalid = true;
        }
        if (!isValidSourceSpec(srcRaw)) {
          setFieldError(srcIn, t('sec.hostsInvalidIP'));
          invalid = true;
        }
        if (invalid) return false;

        const nextRule = {
          id: existingRule ? existingRule.id : nextID('rule'),
          action: form.querySelector('#fw-m-act').value === 'deny' ? 'deny' : 'allow',
          direction: form.querySelector('#fw-m-dir').value === 'out' ? 'out' : 'in',
          protocol: form.querySelector('#fw-m-proto').value || 'tcp',
          port,
          source: srcRaw || 'any',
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
        <h1 class="page-title">${esc(t('firewallTitle'))} <span class="badge mono num" id="fw-rev-badge">rev ${esc(baseState.revision ?? 0)}</span></h1>
        <p class="page-subtitle">${esc(t('pageSub_firewall'))}</p>
      </div>
      <div class="page-actions" id="fw-page-actions">
        <span id="fw-driver-slot"></span>
        <span id="fw-confirm-slot"></span>
        <button type="button" class="btn btn-danger btn-sm" id="fw-rollback">${esc(t('fw.rollbackBtn'))}</button>
        <button type="button" class="btn btn-sm" id="fw-add-rule">${icon('plus', 13)}<span>${esc(t('fwAddRule'))}</span></button>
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
            <span class="text-xs subtle num" id="fw-rules-count"></span>
            <span class="badge" id="fw-protected-badge"></span>
          </div>
        </div>

        <div id="fw-risk-slot" class="stack-v gap-xs"></div>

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
            <button type="button" class="btn btn-ghost" id="fw-discard-btn" hidden>${esc(t('discardChanges'))}</button>
            <button type="button" class="btn" id="fw-preview-btn">${esc(t('fwPreview'))}</button>
            <button type="button" class="btn" id="fw-apply-btn">${esc(t('fwApplyDeadman'))}</button>
          </div>
        </div>

        <div id="fw-preview-area"></div>

        <details>
          <summary class="summary-btn">nftables / ufw</summary>
          <div class="stack-v mt-sm">
            <pre class="code-block" id="fw-nftables-pre">${esc(data?.nftables || '')}</pre>
            <div id="fw-ufw-slot"></div>
          </div>
        </details>
      </div>
    </div>
  </div>`;

  syncHeaderChrome();

  const rulesBody = el.querySelector('#fw-rules-body');
  rulesBody?.addEventListener('change', (e) => {
    const cb = e.target.closest('[data-fw-toggle]');
    if (!cb) return;
    const target = working.rules.find((x) => x.id === cb.dataset.fwToggle);
    if (target) {
      target.enabled = cb.checked;
      syncRiskAlert();
      syncPrimaryAndDirtyUI();
    }
  });
  rulesBody?.addEventListener('click', async (e) => {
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
      const target = working.rules.find((x) => x.id === rid);
      if (!target) return;
      const ruleSummary = `${actionLabel(target.action)} ${dirLabel(target.direction || 'in')} ${String(target.protocol || 'tcp').toUpperCase()}/${target.port || '*'}`;
      const ok = await confirmDialog({
        title: t('confirmDeleteTitle', { name: ruleSummary }),
        message: target.comment || t('confirmDeleteReversible'),
        danger: true,
      });
      if (!ok || ctx.scope.signal.aborted) return;
      working.rules = working.rules.filter((x) => x.id !== rid);
      paintRules();
    }
  });

  paintRules();

  const syncFlags = () => {
    working.enabled = el.querySelector('#fw-enabled').checked;
    working.docker_guard = el.querySelector('#fw-docker').checked;
    working.default_inbound = el.querySelector('#fw-default-in').value === 'allow' ? 'allow' : 'deny';
    syncPrimaryAndDirtyUI();
  };

  el.querySelector('#fw-enabled')?.addEventListener('change', syncFlags);
  el.querySelector('#fw-docker')?.addEventListener('change', syncFlags);
  el.querySelector('#fw-default-in')?.addEventListener('change', syncFlags);

  el.querySelector('#fw-discard-btn')?.addEventListener('click', () => {
    working = normalizeFirewallWorking(baseState);
    syncFlagInputs();
    const previewArea = el.querySelector('#fw-preview-area');
    if (previewArea) previewArea.innerHTML = '';
    paintRules();
  });

  el.querySelector('#fw-page-actions')?.addEventListener('click', async (e) => {
    const btn = e.target.closest('button');
    if (!btn) return;
    if (btn.id === 'fw-add-rule') {
      openRuleModal(null);
      return;
    }
    if (btn.id === 'fw-confirm') {
      withBusy(btn, async () => {
        try {
          await keelAPI.firewallConfirm();
          ctx.setDeadman({ active: false });
          toast(t('deadmanConfirmed'), 'ok');
          await reloadFirewallState();
        } catch (err) {
          if (err?.name !== 'AbortError') toast(err.message, 'error');
        }
      });
      return;
    }
    if (btn.id === 'fw-rollback') {
      const ok = await confirmDialog({ title: t('fw.rollbackBtn'), message: t('fw.rollbackConfirm'), danger: true });
      if (!ok) return;
      withBusy(btn, async () => {
        try {
          await keelAPI.firewallRollback();
          ctx.setDeadman({ active: false });
          toast(t('deadmanRolledBack'), 'ok');
          await reloadFirewallState();
        } catch (err) {
          if (err?.name !== 'AbortError') toast(err.message, 'error');
        }
      });
    }
  });

  el.querySelector('#fw-preview-btn')?.addEventListener('click', (e) => {
    syncFlags();
    withBusy(e.currentTarget, async () => {
      try {
        const p = await keelAPI.firewallPreview(working);
        if (ctx.scope.signal.aborted) return;
        const box = el.querySelector('#fw-preview-area');
        box.innerHTML = `<div class="stack-v">
          ${asArray(p.messages).map((m) => `<div class="inline-alert warn">${icon('alert-triangle', 15)}<span>${esc(m)}</span></div>`).join('')}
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
        ctx.setDeadman(res?.deadman);
        toast(t('fw.savedPendingConfirm'), 'ok');
        await reloadFirewallState();
      } catch (err) {
        if (err?.name !== 'AbortError') toast(err.message, 'error');
      }
    });
  });
}
