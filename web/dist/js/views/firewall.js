// View 11: Declarative Firewall — Immutable rule IDs (fixes v1.0.0 index splice bug), CIDR & protected-port guard, Deadman v2.

import { keelAPI } from '../api.js';
import { esc, asArray, confirmDialog, toast, withBusy, nextID } from '../core/dom.js';
import { renderDiff, renderCommands, bindDiffControls } from '../core/diff.js';
import { icon } from '../icons.js';
import { cardHead } from '../core/widgets.js';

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

  const paintRules = () => {
    const tbody = el.querySelector('#fw-rules-body');
    if (!tbody) return;
    tbody.innerHTML = working.rules
      .map((r) => {
        const risky = isProtectedMatch(r, protectedPorts);
        return `<tr data-rid="${esc(r.id)}">
          <td data-label="${esc(t('enabled'))}"><input type="checkbox" data-fw-toggle="${esc(r.id)}"${r.enabled ? ' checked' : ''} /></td>
          <td data-label="Action"><span class="badge ${r.action === 'allow' ? 'ok' : 'danger'}">${esc(r.action)}</span>${risky ? ` <span class="badge warn">${esc(t('fwRiskProtected', { port: r.port }))}</span>` : ''}</td>
          <td class="mono" data-label="Dir">${esc(r.direction || 'in')}</td>
          <td class="mono" data-label="Proto">${esc(r.protocol || 'tcp')}</td>
          <td class="mono num" data-label="Port">${esc(r.port || 'any')}</td>
          <td class="mono text-xs" data-label="Source">${esc(r.source || 'any')}</td>
          <td data-label="Comment">${esc(r.comment || '')}</td>
          <td class="col-actions"><button type="button" class="btn btn-sm btn-ghost" data-fw-del="${esc(r.id)}" aria-label="${esc(t('delete'))}">${icon('trash', 14)}</button></td>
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

  el.innerHTML = `
    <div class="card">
      ${cardHead({
        title: `${t('firewallTitle')} (rev ${baseState.revision ?? 0})`,
        subtitle: t('firewallSub'),
        actionsHTML: `
          ${baseState.driver ? `<span class="badge info">${esc(baseState.driver)}</span>` : ''}
          ${dm.active ? `<button type="button" class="btn btn-primary btn-sm" id="fw-confirm">${esc(t('confirmKeep'))}</button>` : ''}
          <button type="button" class="btn btn-danger btn-sm" id="fw-rollback">${esc(t('rollbackNow'))}</button>
        `,
      })}
      <div class="card-body stack-v">
        <div class="row">
          <label class="checkbox"><input type="checkbox" id="fw-enabled"${working.enabled ? ' checked' : ''} /> ${esc(t('enabled'))}</label>
          <label class="checkbox"><input type="checkbox" id="fw-docker"${working.docker_guard ? ' checked' : ''} /> DOCKER-USER</label>
          <span class="badge info">default: ${esc(working.default_inbound || 'deny')}</span>
          <span class="badge">${protectedPorts.map((p) => esc(p)).join(', ')}</span>
        </div>

        <div class="table-wrap is-cards">
          <table class="responsive-table">
            <thead><tr><th>${esc(t('enabled'))}</th><th>Action</th><th>Dir</th><th>Proto</th><th>Port</th><th>Source</th><th>Comment</th><th></th></tr></thead>
            <tbody id="fw-rules-body"></tbody>
          </table>
        </div>

        <div class="fw-add-bar">
          <input class="input mono" id="fw-new-port" placeholder="8443" />
          <select class="select" id="fw-new-dir"><option value="in">in</option><option value="out">out</option></select>
          <select class="select" id="fw-new-proto"><option value="tcp">tcp</option><option value="udp">udp</option><option value="any">any</option></select>
          <select class="select" id="fw-new-act"><option value="allow">allow</option><option value="deny">deny</option></select>
          <input class="input mono max-w-160" id="fw-new-src" placeholder="any / CIDR" />
          <input class="input" id="fw-new-comment" placeholder="Comment" />
          <button type="button" class="btn" id="fw-add-rule">${icon('plus', 13)}<span>${esc(t('fwAddRule'))}</span></button>
          <span class="spacer"></span>
          <button type="button" class="btn" id="fw-preview-btn">${esc(t('fwPreview'))}</button>
          <button type="button" class="btn btn-primary" id="fw-apply-btn">${esc(t('fwApplyDeadman'))}</button>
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
  `;

  paintRules();

  const syncFlags = () => {
    working.enabled = el.querySelector('#fw-enabled').checked;
    working.docker_guard = el.querySelector('#fw-docker').checked;
  };

  el.querySelector('#fw-add-rule')?.addEventListener('click', () => {
    const port = el.querySelector('#fw-new-port').value.trim();
    const src = el.querySelector('#fw-new-src').value.trim() || 'any';
    if (!port) { toast('Port required', 'error'); return; }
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

  el.querySelector('#fw-apply-btn')?.addEventListener('click', (e) => {
    syncFlags();
    withBusy(e.currentTarget, async () => {
      try {
        const res = await keelAPI.firewallApply(working, baseState.revision ?? 0);
        ctx.setDeadman(res?.deadman);
        toast(t('fwApplyDeadman'), 'ok');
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
    const ok = await confirmDialog({ title: t('rollbackNow'), message: t('confirmDeleteIrreversible'), danger: true });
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
