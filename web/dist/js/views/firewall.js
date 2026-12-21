// View 11: Declarative Firewall — Immutable rule IDs, CIDR & protected-port guard,
// aligned add-rule bar, separate Preview/Apply bar, Deadman v2, 100% i18n.

import { keelAPI } from '../api.js';
import { esc, asArray, confirmDialog, toast, withBusy, nextID } from '../core/dom.js';
import { renderDiff, renderCommands, bindDiffControls } from '../core/diff.js';
import { icon } from '../icons.js';
import { emptyState } from '../core/widgets.js';

function isProtectedMatch(rule, protectedPorts) {
  if (rule.action !== 'deny' || rule.direction !== 'in') return false;
  const p = String(rule.port || '').trim();
  return asArray(protectedPorts).some((pp) => String(pp) === p);
}

export async function mount(el, ctx) {
  const t = ctx.t;
  const data = await keelAPI.firewall(ctx.scope.signal);
  const baseState = data?.state || {};
  const dm = data?.deadman || { active: false };
  ctx.setDeadman(dm);

  const protectedPorts = asArray(baseState.protected_ports).length ? asArray(baseState.protected_ports) : [22, 8090];
  let working = {
    ...structuredClone(baseState),
    rules: asArray(baseState.rules).map((r) => ({ ...r, id: r.id || nextID('fw') })),
  };

  const dirLabel = (d) => (d === 'out' ? t('fw.ruleDirOut') : t('fw.ruleDirIn'));
  const actionLabel = (a) => (a === 'allow' ? t('fw.ruleActionAllow') : a === 'reject' ? t('fw.ruleActionReject') : t('fw.ruleActionDeny'));

  const paintRules = () => {
    const tbody = el.querySelector('#fw-rules-body');
    if (!tbody) return;
    if (working.rules.length === 0) {
      tbody.innerHTML = `<tr><td colspan="8" class="empty-cell">${emptyState({ iconName: 'shield', title: t('fw.emptyRules') })}</td></tr>`;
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
          <td class="col-actions"><button type="button" class="btn btn-sm btn-ghost" data-fw-del="${esc(r.id)}" aria-label="${esc(t('fw.ruleDelete'))}" title="${esc(t('fw.ruleDelete'))}">${icon('trash', 14)}</button></td>
        </tr>`;
      })
      .join('');

    tbody.querySelectorAll('[data-fw-toggle]').forEach((cb) =>
      cb.addEventListener('change', () => {
        const target = working.rules.find((x) => x.id === cb.dataset.fwToggle);
        if (target) target.enabled = cb.checked;
      })
    );
    tbody.querySelectorAll('[data-fw-del]').forEach((btn) =>
      btn.addEventListener('click', () => {
        const rid = btn.dataset.fwDel;
        working.rules = working.rules.filter((x) => x.id !== rid);
        paintRules();
      })
    );
  };

  el.innerHTML = `<div class="stack-v">
    <div class="page-header">
      <div>
        <h2 class="page-title">${esc(t('firewallTitle'))} <span class="badge mono">rev ${esc(baseState.revision ?? 0)}</span></h2>
        <p class="page-sub">${esc(t('pageSub_firewall'))}</p>
      </div>
      <div class="row gap-xs">
        ${baseState.driver ? `<span class="badge info mono">${esc(t('fw.backendLabel'))}: ${esc(baseState.driver)}</span>` : ''}
        ${dm.active ? `<button type="button" class="btn btn-primary btn-sm" id="fw-confirm">${esc(t('confirmKeep'))}</button>` : ''}
        <button type="button" class="btn btn-danger btn-sm" id="fw-rollback">${esc(t('fw.rollbackBtn'))}</button>
      </div>
    </div>

    <div class="card">
      <div class="card-body stack-v">
        <div class="row-between">
          <div class="row gap-sm">
            <label class="checkbox"><input type="checkbox" id="fw-enabled"${working.enabled ? ' checked' : ''} /> ${esc(t('enabled'))}</label>
            <label class="checkbox"><input type="checkbox" id="fw-docker"${working.docker_guard ? ' checked' : ''} /> DOCKER-USER</label>
          </div>
          <div class="row gap-xs">
            <span class="badge info">${esc(t('fw.defaultPolicy'))}: ${esc(actionLabel(working.default_inbound || 'deny'))}</span>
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

        <div class="card">
          <div class="card-body stack-v gap-sm">
            <div class="form-row-3">
              <div class="field">
                <label for="fw-new-act">${esc(t('fw.ruleColAction'))}</label>
                <select class="select" id="fw-new-act">
                  <option value="allow">${esc(t('fw.ruleActionAllow'))}</option>
                  <option value="deny">${esc(t('fw.ruleActionDeny'))}</option>
                </select>
              </div>
              <div class="field">
                <label for="fw-new-dir">${esc(t('fw.ruleColDir'))}</label>
                <select class="select" id="fw-new-dir">
                  <option value="in">${esc(t('fw.ruleDirIn'))}</option>
                  <option value="out">${esc(t('fw.ruleDirOut'))}</option>
                </select>
              </div>
              <div class="field">
                <label for="fw-new-proto">${esc(t('fw.ruleColProto'))}</label>
                <select class="select mono" id="fw-new-proto">
                  <option value="tcp">TCP</option>
                  <option value="udp">UDP</option>
                  <option value="any">${esc(t('common.all'))}</option>
                </select>
              </div>
            </div>
            <div class="form-row-3">
              <div class="field">
                <label for="fw-new-port">${esc(t('fw.ruleColPort'))}</label>
                <input class="input mono" id="fw-new-port" placeholder="443 / 8000:8080" />
              </div>
              <div class="field">
                <label for="fw-new-src">${esc(t('fw.ruleColSource'))}</label>
                <input class="input mono" id="fw-new-src" placeholder="CIDR" />
              </div>
              <div class="field">
                <label for="fw-new-comment">${esc(t('fw.ruleColComment'))}</label>
                <input class="input" id="fw-new-comment" placeholder="${esc(t('common.optional'))}" />
              </div>
            </div>
            <div class="row">
              <button type="button" class="btn btn-sm" id="fw-add-rule">${icon('plus', 13)}<span>${esc(t('fwAddRule'))}</span></button>
            </div>
          </div>
        </div>

        <div class="row-between">
          <span class="text-xs subtle">${esc(t('fw.confirmApplyMsg'))}</span>
          <div class="row gap-xs">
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

  paintRules();

  const syncFlags = () => {
    working.enabled = el.querySelector('#fw-enabled').checked;
    working.docker_guard = el.querySelector('#fw-docker').checked;
  };

  el.querySelector('#fw-add-rule')?.addEventListener('click', () => {
    const port = el.querySelector('#fw-new-port').value.trim();
    const src = el.querySelector('#fw-new-src').value.trim() || 'any';
    if (!port) { toast(t('fw.invalidPort'), 'error'); return; }
    working.rules.push({
      id: nextID('rule'),
      action: el.querySelector('#fw-new-act').value,
      direction: el.querySelector('#fw-new-dir').value,
      protocol: el.querySelector('#fw-new-proto').value,
      port,
      source: src,
      comment: el.querySelector('#fw-new-comment').value.trim(),
      enabled: true,
    });
    el.querySelector('#fw-new-port').value = '';
    el.querySelector('#fw-new-src').value = '';
    el.querySelector('#fw-new-comment').value = '';
    paintRules();
  });

  el.querySelector('#fw-preview-btn')?.addEventListener('click', (e) => {
    syncFlags();
    withBusy(e.currentTarget, async () => {
      try {
        const p = await keelAPI.firewallPreview(working);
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
        ctx.setDeadman({ active: false });
        toast(t('deadmanConfirmed'), 'ok');
        ctx.refresh();
      } catch (err) { toast(err.message, 'error'); }
    })
  );

  el.querySelector('#fw-rollback')?.addEventListener('click', async (e) => {
    const btn = e.currentTarget;
    const ok = await confirmDialog({ title: t('fw.rollbackBtn'), message: t('confirmDeleteIrreversible'), danger: true });
    if (!ok) return;
    withBusy(btn, async () => {
      try {
        await keelAPI.firewallRollback();
        ctx.setDeadman({ active: false });
        toast(t('deadmanRolledBack'), 'ok');
        ctx.refresh();
      } catch (err) { toast(err.message, 'error'); }
    });
  });
}
