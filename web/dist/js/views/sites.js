// View 5: Sites & SSL/TLS Certificates — Dual-engine proxy CRUD with Diff + TLS cert management.

import { api, keelAPI } from '../api.js';
import {
  esc,
  asArray,
  openDrawer,
  openModal,
  confirmDialog,
  toast,
  withBusy,
  formatBytes,
  formatTime,
  badgeForRisk,
  badgeForStatus,
  registerCopyPayload,
  bindCopyHandlers,
} from '../core/dom.js';
import { renderDiff, renderCommands, bindDiffControls } from '../core/diff.js';
import { icon } from '../icons.js';
import { cardHead, tabsBar, emptyState, splitHeadersText } from '../core/widgets.js';

export async function mount(el, ctx) {
  const t = ctx.t;
  const valid = ['sites', 'certs', 'acme'];
  let tab = valid.includes(ctx.route.params?.tab) ? ctx.route.params.tab : 'sites';

  const render = async () => {
    el.innerHTML = `<div class="card">
      ${tabsBar(
        [
          { id: 'sites', label: t('sitesTabSites'), icon: 'sites' },
          { id: 'certs', label: t('sitesTabCerts'), icon: 'lock' },
          { id: 'acme', label: t('sitesTabACME'), icon: 'shield' },
        ],
        tab,
        'sites-tabs'
      )}
      <div id="sites-tab-body"></div>
    </div>`;
    el.querySelectorAll('#sites-tabs .tab-btn').forEach((b) =>
      b.addEventListener('click', () => {
        tab = b.dataset.tab;
        render();
      })
    );
    const body = el.querySelector('#sites-tab-body');
    if (tab === 'certs') await renderCerts(body, ctx, render);
    else if (tab === 'acme') await renderACME(body, ctx, render);
    else await renderSitesList(body, ctx, render);
  };

  await render();
}

const SITE_PRESET_SECURITY_HEADERS = {
  'Strict-Transport-Security': 'max-age=31536000',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
};

const SITE_PRESET_CORS_HEADERS = {
  'Access-Control-Allow-Origin': 'https://example.com',
  'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization',
  'Access-Control-Max-Age': '86400',
};

const SITE_PRESET_SENSITIVE_FILES = {
  nginx: `# Block sensitive files
location ~* (\\.(env|git|htaccess|htpasswd|ds_store|bak|sql|swp)$|/\\.git/) {
    deny all;
    return 404;
}`,
  caddy: `# Block sensitive files
@keel_sensitive path_regexp (?i)(\\.(env|git|htaccess|htpasswd|ds_store|bak|sql|swp)$|/\\.git/)
respond @keel_sensitive 404`,
};

function mergeHeaderPreset(textarea, preset) {
  const merged = { ...splitHeadersText(textarea.value), ...preset };
  textarea.value = Object.entries(merged).map(([k, v]) => `${k}: ${v}`).join('\n');
}

function siteEngineHintText(engine) {
  if (engine === 'nginx') {
    return 'Nginx: Basic Auth requires an htpasswd file on disk; RateLimit emits real limit_req_zone / limit_req directives.';
  }
  return 'Caddy: Edge RateLimit requires the optional caddy-ratelimit plugin; Basic Auth uses bcrypt hash from the secret vault.';
}

async function renderSitesList(body, ctx, reload) {
  const t = ctx.t;
  const [sitesResp, certsResp] = await Promise.all([
    keelAPI.sites(ctx.scope.signal),
    keelAPI.certs(ctx.scope.signal).catch(() => []),
  ]);
  const sites = asArray(sitesResp);
  const certs = asArray(certsResp);

  body.innerHTML = `
    ${cardHead({
      title: t('sitesTitle'),
      subtitle: t('sitesSub'),
      actionsHTML: `<button type="button" class="btn btn-primary btn-sm" id="btn-new-site">${icon('plus', 13)}<span>${esc(t('quickNewSite'))}</span></button>`,
    })}
    <div class="table-wrap is-cards">
      <table class="responsive-table">
        <thead><tr><th>${esc(t('colName'))}</th><th>${esc(t('colDomains'))}</th><th>${esc(t('colUpstream'))}</th><th>${esc(t('colEngine'))}</th><th>${esc(t('colTLS'))}</th><th>${esc(t('colStatus'))}</th><th>${esc(t('colActions'))}</th></tr></thead>
        <tbody>
          ${
            sites.length === 0
              ? `<tr><td colspan="7" class="empty-cell">${emptyState({ iconName: 'sites', title: t('sitesEmpty'), ctaLabel: t('quickNewSite'), ctaAttr: 'id="empty-new-site"' })}</td></tr>`
              : sites
                  .map(
                    (s) => `<tr>
                      <td class="col-primary mono bold">${esc(s.name)}</td>
                      <td class="mono text-xs" data-label="Domains">${asArray(s.domains).map(esc).join(', ') || '-'}</td>
                      <td class="mono text-xs truncate max-w-220" data-label="Target">${esc(s.upstream || s.static_root || '-')}</td>
                      <td data-label="Engine"><span class="badge info">${esc(s.proxy_engine || 'caddy')}</span></td>
                      <td data-label="TLS"><span class="badge ${s.tls_mode === 'off' || (!s.tls_mode && !s.auto_https) ? '' : 'ok'}">${esc(s.tls_mode || (s.auto_https ? 'auto' : 'off'))}</span></td>
                      <td data-label="Status">${badgeForStatus(s.enabled ? 'enabled' : 'disabled')} ${s.last_probe ? `<span class="badge ${s.last_probe.ok ? 'ok' : 'danger'} num">${esc(s.last_probe.status || 'ERR')} · ${esc(s.last_probe.latency_ms)}ms</span>` : ''}</td>
                      <td class="col-actions"><div class="table-actions">
                        <button type="button" class="btn btn-sm" data-stats="${esc(s.name)}">${esc(t('siteAccessStats'))}</button>
                        ${s.upstream ? `<button type="button" class="btn btn-sm" data-probe="${esc(s.name)}">${esc(t('probe'))}</button>` : ''}
                        <button type="button" class="btn btn-sm" data-edit="${esc(s.name)}">${esc(t('edit'))}</button>
                        <button type="button" class="btn btn-sm btn-danger" data-del="${esc(s.name)}">${esc(t('delete'))}</button>
                      </div></td>
                    </tr>`
                  )
                  .join('')
          }
        </tbody>
      </table>
    </div>
  `;

  const openEditor = (existing) => {
    const s = existing || {
      name: '',
      domains: [],
      upstream: 'http://127.0.0.1:3000',
      static_root: '',
      tls_mode: 'auto',
      tls_cert_id: '',
      health_path: '',
      auto_https: true,
      force_https: true,
      websocket: true,
      proxy_engine: 'caddy',
      max_body_mb: 0,
      enabled: true,
      headers: {},
    };
    const headersText = Object.entries(s.headers || {}).map(([k, v]) => `${k}: ${v}`).join('\n');
    const tlsMode = s.tls_mode || (s.auto_https ? 'auto' : 'off');
    openDrawer({
      title: existing ? `${t('edit')}: ${s.name}` : t('quickNewSite'),
      size: 'lg',
      bodyHTML: `
        <div class="form-row">
          <div class="field"><label for="f-name">ID (a-z0-9_-)</label><input class="input mono" id="f-name" value="${esc(s.name)}" ${existing ? 'readonly' : ''} placeholder="blog" /></div>
          <div class="field"><label for="f-engine">Proxy Engine</label><select class="select" id="f-engine"><option value="caddy"${s.proxy_engine !== 'nginx' ? ' selected' : ''}>Caddy</option><option value="nginx"${s.proxy_engine === 'nginx' ? ' selected' : ''}>Nginx</option></select></div>
        </div>
        <div class="text-xs muted mb-sm" id="site-engine-hint">${esc(siteEngineHintText(s.proxy_engine === 'nginx' ? 'nginx' : 'caddy'))}</div>
        <div class="field"><label for="f-domains">Domains (,)</label><input class="input mono" id="f-domains" value="${esc(asArray(s.domains).join(', '))}" placeholder="blog.example.com" /></div>
        <div class="form-row">
          <div class="field"><label for="f-upstream">Upstream</label><input class="input mono" id="f-upstream" value="${esc(s.upstream || '')}" placeholder="http://127.0.0.1:3000" /></div>
          <div class="field"><label for="f-static">Static Root</label><input class="input mono" id="f-static" value="${esc(s.static_root || '')}" placeholder="/srv/www/blog" /></div>
        </div>
        <div class="form-row-3">
          <div class="field"><label for="f-tlsmode">TLS Mode</label><select class="select" id="f-tlsmode"><option value="auto"${tlsMode === 'auto' ? ' selected' : ''}>auto</option><option value="custom"${tlsMode === 'custom' ? ' selected' : ''}>custom</option><option value="off"${tlsMode === 'off' ? ' selected' : ''}>off</option></select></div>
          <div class="field"><label for="f-cert">Cert ID</label><select class="select" id="f-cert"><option value="">-</option>${certs.map((c) => `<option value="${esc(c.id || c.name)}"${(s.tls_cert_id || '') === (c.id || c.name) ? ' selected' : ''}>${esc(c.name || c.subject || c.id)}</option>`).join('')}</select></div>
          <div class="field"><label for="f-health">Health Path</label><input class="input mono" id="f-health" value="${esc(s.health_path || '')}" placeholder="/healthz" /></div>
        </div>
        <div class="form-row">
          <div class="field"><label for="f-maxbody">Max Body (MB)</label><input class="input num" type="number" min="0" id="f-maxbody" value="${esc(s.max_body_mb || 0)}" /></div>
          <div class="field"><label for="f-notes">Notes</label><input class="input" id="f-notes" value="${esc(s.notes || '')}" /></div>
        </div>
        <div class="field">
          <label for="f-headers">Headers (Key: Value)</label>
          <textarea class="textarea ta-sm" id="f-headers">${esc(headersText)}</textarea>
          <div class="row gap-sm mt-sm">
            <span class="text-xs muted">Presets:</span>
            <button type="button" class="btn btn-sm" data-site-preset="security">${icon('shield', 12)}<span>Security Headers</span></button>
            <button type="button" class="btn btn-sm" data-site-preset="cors">CORS (API)</button>
            <button type="button" class="btn btn-sm" data-site-preset="sensitive-files">${icon('lock', 12)}<span>Block Sensitive Files</span></button>
          </div>
        </div>
        <div class="row mb-md">
          <label class="checkbox"><input type="checkbox" id="f-forcehttps"${s.force_https ? ' checked' : ''} /> Force HTTPS</label>
          <label class="checkbox"><input type="checkbox" id="f-ws"${s.websocket ? ' checked' : ''} /> WebSocket</label>
          <label class="checkbox"><input type="checkbox" id="f-compress"${s.compress ? ' checked' : ''} /> Compress (gzip/zstd)</label>
          <label class="checkbox"><input type="checkbox" id="f-enabled"${s.enabled ? ' checked' : ''} /> ${esc(t('enabled'))}</label>
        </div>
        <details class="mb-md" id="site-advanced-details">
          <summary class="summary-btn">${esc(t('siteAdvancedTitle'))}</summary>
          <div class="stack-v mt-sm">
            <div class="field"><label for="f-upstreams">Upstreams (LB, one per line)</label><textarea class="textarea ta-sm" id="f-upstreams">${esc(asArray(s.upstreams).join('\n'))}</textarea></div>
            <div class="form-row-3">
              <div class="field"><label for="f-rps">RateLimit RPS</label><input class="input num" type="number" min="0" id="f-rps" value="${esc(s.rate_limit_rps || 0)}" /></div>
              <div class="field"><label for="f-ipallow">IP Allow (CIDRs ,)</label><input class="input mono" id="f-ipallow" value="${esc(asArray(s.ip_allow).join(', '))}" /></div>
              <div class="field"><label for="f-ipdeny">IP Deny (CIDRs ,)</label><input class="input mono" id="f-ipdeny" value="${esc(asArray(s.ip_deny).join(', '))}" /></div>
            </div>
            <div class="field"><label for="f-alog">Access Log Path</label><input class="input mono" id="f-alog" value="${esc(s.access_log_path || '')}" placeholder="/var/log/caddy/blog.log" /></div>
            <div class="field"><label for="f-snip">Custom Snippet</label><textarea class="textarea ta-sm" id="f-snip">${esc(s.custom_snippet || '')}</textarea></div>
          </div>
        </details>
        <div id="site-preview-area"></div>
      `,
      footerHTML: `
        <button type="button" class="btn" id="btn-site-preview">${esc(t('previewDiff'))}</button>
        <button type="button" class="btn btn-primary" id="btn-site-save">${esc(t('apply'))}</button>
      `,
      onMount: (root, close) => {
        const engineSel = root.querySelector('#f-engine');
        const engineHint = root.querySelector('#site-engine-hint');
        const headersEl = root.querySelector('#f-headers');
        const snipEl = root.querySelector('#f-snip');
        const advDetails = root.querySelector('#site-advanced-details');
        engineSel?.addEventListener('change', () => {
          if (engineHint) engineHint.textContent = siteEngineHintText(engineSel.value);
        });
        root.querySelectorAll('[data-site-preset]').forEach((btn) => {
          btn.addEventListener('click', () => {
            const kind = btn.dataset.sitePreset;
            if (kind === 'security') {
              mergeHeaderPreset(headersEl, SITE_PRESET_SECURITY_HEADERS);
              toast('Security Headers preset applied', 'ok');
            } else if (kind === 'cors') {
              mergeHeaderPreset(headersEl, SITE_PRESET_CORS_HEADERS);
              toast('CORS (API) preset applied — update Allow-Origin for your domain', 'ok');
            } else if (kind === 'sensitive-files') {
              const eng = engineSel?.value === 'nginx' ? 'nginx' : 'caddy';
              const snippet = SITE_PRESET_SENSITIVE_FILES[eng];
              const cur = snipEl.value.trim();
              if (!cur.includes('# Block sensitive files')) {
                snipEl.value = cur ? `${cur}\n\n${snippet}` : snippet;
              }
              if (advDetails) advDetails.open = true;
              toast(`Block Sensitive Files (${eng}) snippet added`, 'ok');
            }
          });
        });

        const readForm = () => {
          const mode = root.querySelector('#f-tlsmode').value;
          const payload = {
            name: root.querySelector('#f-name').value.trim(),
            proxy_engine: root.querySelector('#f-engine').value,
            domains: root.querySelector('#f-domains').value.split(',').map((x) => x.trim()).filter(Boolean),
            upstream: root.querySelector('#f-upstream').value.trim(),
            static_root: root.querySelector('#f-static').value.trim(),
            tls_mode: mode,
            tls_cert_id: root.querySelector('#f-cert').value,
            health_path: root.querySelector('#f-health').value.trim(),
            max_body_mb: Number(root.querySelector('#f-maxbody').value) || 0,
            notes: root.querySelector('#f-notes').value.trim(),
            auto_https: mode !== 'off',
            force_https: root.querySelector('#f-forcehttps').checked,
            websocket: root.querySelector('#f-ws').checked,
            compress: root.querySelector('#f-compress').checked,
            enabled: root.querySelector('#f-enabled').checked,
            rate_limit_rps: Number(root.querySelector('#f-rps').value) || 0,
            access_log_path: root.querySelector('#f-alog').value.trim(),
            custom_snippet: root.querySelector('#f-snip').value,
          };
          const upstreams = root.querySelector('#f-upstreams').value.split('\n').map((x) => x.trim()).filter(Boolean);
          if (upstreams.length) payload.upstreams = upstreams;
          const ipAllow = root.querySelector('#f-ipallow').value.split(',').map((x) => x.trim()).filter(Boolean);
          if (ipAllow.length) payload.ip_allow = ipAllow;
          const ipDeny = root.querySelector('#f-ipdeny').value.split(',').map((x) => x.trim()).filter(Boolean);
          if (ipDeny.length) payload.ip_deny = ipDeny;
          const headers = splitHeadersText(root.querySelector('#f-headers').value);
          if (Object.keys(headers).length) payload.headers = headers;
          return payload;
        };

        root.querySelector('#btn-site-preview')?.addEventListener('click', (e) =>
          withBusy(e.currentTarget, async () => {
            try {
              const p = await keelAPI.previewSite(readForm(), existing ? 'update' : 'create');
              const box = root.querySelector('#site-preview-area');
              box.innerHTML = `<div class="stack-v mt-md">
                <div class="row">${badgeForStatus(p.valid ? 'ok' : 'error')} ${badgeForRisk(p.risk)} ${asArray(p.messages).map((m) => `<span class="text-xs muted">${esc(m)}</span>`).join('')}</div>
                ${renderDiff(p.diff, { path: p.target_path || '' })}
                ${p.rendered_config ? `<pre class="code-block">${esc(p.rendered_config)}</pre>` : ''}
                ${renderCommands(p.equivalent_commands, '', { dryRun: p.dry_run })}
              </div>`;
              bindDiffControls(box);
            } catch (err) { toast(err.message, 'error'); }
          })
        );

        root.querySelector('#btn-site-save')?.addEventListener('click', (e) =>
          withBusy(e.currentTarget, async () => {
            try {
              const payload = readForm();
              await keelAPI.saveSite(payload, Boolean(existing));
              toast(payload.name, 'ok');
              close();
              reload();
            } catch (err) { toast(err.message, 'error'); }
          })
        );
      },
    });
  };

  body.querySelector('#btn-new-site')?.addEventListener('click', () => openEditor(null));
  body.querySelector('#empty-new-site')?.addEventListener('click', () => openEditor(null));
  body.querySelectorAll('[data-edit]').forEach((b) =>
    b.addEventListener('click', () => openEditor(sites.find((s) => s.name === b.dataset.edit)))
  );
  body.querySelectorAll('[data-stats]').forEach((b) =>
    b.addEventListener('click', () =>
      withBusy(b, async () => {
        try {
          const st = (await keelAPI.siteAccessStats(b.dataset.stats)) || {};
          const paths = asArray(st.top_paths);
          const ips = asArray(st.top_ips);
          const errs = asArray(st.recent_errors);
          openDrawer({
            title: `${t('siteAccessStats')}: ${b.dataset.stats}`,
            size: 'lg',
            bodyHTML: !st.total_requests
              ? emptyState({ iconName: 'activity', title: t('siteAccessStatsEmpty') })
              : `<div class="stack-v">
                  <div class="grid-4">
                    <div class="metric"><div class="metric-label">Requests</div><div class="metric-val">${esc(st.total_requests)}</div><div class="metric-foot num">${formatBytes(st.total_bytes || 0)}</div></div>
                    <div class="metric"><div class="metric-label">2xx</div><div class="metric-val text-ok">${esc(st.status_2xx || 0)}</div></div>
                    <div class="metric"><div class="metric-label">3xx / 4xx</div><div class="metric-val text-warn">${esc(st.status_3xx || 0)} / ${esc(st.status_4xx || 0)}</div></div>
                    <div class="metric"><div class="metric-label">5xx</div><div class="metric-val text-danger">${esc(st.status_5xx || 0)}</div></div>
                  </div>
                  <div class="grid-2">
                    <div class="card"><div class="card-head"><h3 class="card-title">Top Paths</h3></div><div class="table-wrap"><table><tbody>${paths.map((p) => `<tr><td class="mono text-xs">${esc(p.key)}</td><td class="num text-xs">${esc(p.count)}</td></tr>`).join('') || `<tr><td colspan="2" class="empty-cell"><div class="empty">-</div></td></tr>`}</tbody></table></div></div>
                    <div class="card"><div class="card-head"><h3 class="card-title">Top IPs</h3></div><div class="table-wrap"><table><tbody>${ips.map((p) => `<tr><td class="mono text-xs">${esc(p.key)}</td><td class="num text-xs">${esc(p.count)}</td></tr>`).join('') || `<tr><td colspan="2" class="empty-cell"><div class="empty">-</div></td></tr>`}</tbody></table></div></div>
                  </div>
                  ${errs.length ? `<div class="card"><div class="card-head"><h3 class="card-title">Recent Errors</h3></div><div class="table-wrap"><table><tbody>${errs.map((er) => `<tr><td class="num text-xs">${esc(er.status)}</td><td class="mono text-xs">${esc(er.method || '')} ${esc(er.path || '')}</td><td class="mono text-xs subtle">${esc(er.client_ip || '')}</td></tr>`).join('')}</tbody></table></div></div>` : ''}
                </div>`,
          });
        } catch (err) { toast(err.message, 'error'); }
      })
    )
  );
  body.querySelectorAll('[data-probe]').forEach((b) =>
    b.addEventListener('click', () =>
      withBusy(b, async () => {
        try {
          const res = await keelAPI.probeSite(b.dataset.probe);
          toast(`${res.site}: HTTP ${res.status} · ${res.latency_ms}ms`, res.ok ? 'ok' : 'error');
          reload();
        } catch (err) { toast(err.message, 'error'); }
      })
    )
  );
  body.querySelectorAll('[data-del]').forEach((b) =>
    b.addEventListener('click', async () => {
      const name = b.dataset.del;
      const ok = await confirmDialog({ title: t('confirmDeleteTitle', { name }), message: t('confirmDeleteReversible'), danger: true });
      if (!ok) return;
      withBusy(b, async () => {
        try {
          await keelAPI.deleteSite(name);
          toast(name, 'ok');
          reload();
        } catch (err) { toast(err.message, 'error'); }
      });
    })
  );

  if (ctx.route.id) {
    const match = sites.find((s) => s.name === ctx.route.id);
    if (match) openEditor(match);
  }
}

async function renderCerts(body, ctx, reload) {
  const t = ctx.t;
  const certs = asArray(await keelAPI.certs(ctx.scope.signal).catch(() => []));

  body.innerHTML = `
    ${cardHead({
      title: t('certsTitle'),
      actionsHTML: `
        <button type="button" class="btn btn-sm" id="cert-inspect">${icon('search', 13)}<span>TLS Inspect</span></button>
        <button type="button" class="btn btn-sm" id="cert-import">${icon('upload', 13)}<span>${esc(t('certImport'))}</span></button>
        <button type="button" class="btn btn-primary btn-sm" id="cert-self">${icon('plus', 13)}<span>${esc(t('certSelfSigned'))}</span></button>
      `,
    })}
    <div class="table-wrap is-cards">
      <table class="responsive-table">
        <thead><tr><th>Subject / Name</th><th>Issuer</th><th>SANs</th><th>Expires</th><th>Status</th><th></th></tr></thead>
        <tbody>
          ${
            certs.length === 0
              ? `<tr><td colspan="6" class="empty-cell">${emptyState({ iconName: 'lock', title: t('certsEmpty') })}</td></tr>`
              : certs
                  .map(
                    (c) => `<tr>
                      <td class="col-primary mono fw-500">${esc(c.name || c.subject || c.id)}</td>
                      <td class="text-xs muted" data-label="Issuer">${esc(c.issuer || '-')}</td>
                      <td class="mono text-xs" data-label="SANs">${asArray(c.dns_names || c.sans).join(', ') || '-'}</td>
                      <td class="num text-xs nowrap" data-label="Expires">${c.not_after ? formatTime(c.not_after, ctx.lang()) : '-'}${c.days_remaining !== undefined ? ` (${esc(c.days_remaining)}d)` : ''}</td>
                      <td data-label="Status">${badgeForStatus(c.status || 'ok')} ${c.self_signed ? '<span class="badge">self-signed</span>' : ''}</td>
                      <td class="col-actions">${c.id ? `<button type="button" class="btn btn-sm btn-danger" data-cert-del="${esc(c.id)}">${esc(t('delete'))}</button>` : ''}</td>
                    </tr>`
                  )
                  .join('')
          }
        </tbody>
      </table>
    </div>
  `;

  body.querySelector('#cert-inspect')?.addEventListener('click', () => {
    openDrawer({
      title: 'TLS Inspect',
      size: 'sm',
      bodyHTML: `<div class="form-row"><div class="field"><label>Host</label><input class="input mono" id="ci-host" placeholder="example.com" /></div><div class="field"><label>Port</label><input class="input num" id="ci-port" type="number" value="443" /></div></div><div id="ci-out" class="mt-md"></div>`,
      footerHTML: `<button type="button" class="btn btn-primary" id="ci-go">${esc(t('probe'))}</button>`,
      onMount: (root) => {
        root.querySelector('#ci-go')?.addEventListener('click', (e) =>
          withBusy(e.currentTarget, async () => {
            try {
              const r = await keelAPI.inspectCert({ host: root.querySelector('#ci-host').value.trim(), port: Number(root.querySelector('#ci-port').value) || 443 });
              root.querySelector('#ci-out').innerHTML = `<pre class="code-block">${esc(JSON.stringify(r, null, 2))}</pre>`;
            } catch (err) { toast(err.message, 'error'); }
          })
        );
      },
    });
  });

  body.querySelector('#cert-import')?.addEventListener('click', () => {
    openDrawer({
      title: t('certImport'),
      bodyHTML: `<div class="field"><label>Name</label><input class="input mono" id="cp-name" placeholder="prod-wildcard" /></div><div class="field"><label>Certificate PEM</label><textarea class="textarea ta-md" id="cp-cert"></textarea></div><div class="field"><label>Private Key PEM</label><textarea class="textarea ta-md" id="cp-key"></textarea></div>`,
      footerHTML: `<button type="button" class="btn btn-primary" id="cp-go">${esc(t('save'))}</button>`,
      onMount: (root, close) => {
        root.querySelector('#cp-go')?.addEventListener('click', (e) =>
          withBusy(e.currentTarget, async () => {
            try {
              await keelAPI.importCert({ name: root.querySelector('#cp-name').value.trim(), cert_pem: root.querySelector('#cp-cert').value, key_pem: root.querySelector('#cp-key').value });
              toast(t('save'), 'ok');
              close();
              reload();
            } catch (err) { toast(err.message, 'error'); }
          })
        );
      },
    });
  });

  body.querySelector('#cert-self')?.addEventListener('click', () => {
    openDrawer({
      title: t('certSelfSigned'),
      size: 'sm',
      bodyHTML: `<div class="field"><label>Name</label><input class="input mono" id="cs-name" value="local-dev" /></div><div class="field"><label>Hosts (,)</label><input class="input mono" id="cs-hosts" value="localhost, 127.0.0.1" /></div><div class="field"><label>Days</label><input class="input num" type="number" id="cs-days" value="365" /></div>`,
      footerHTML: `<button type="button" class="btn btn-primary" id="cs-go">${esc(t('create'))}</button>`,
      onMount: (root, close) => {
        root.querySelector('#cs-go')?.addEventListener('click', (e) =>
          withBusy(e.currentTarget, async () => {
            try {
              await keelAPI.selfSignedCert({ name: root.querySelector('#cs-name').value.trim(), hosts: root.querySelector('#cs-hosts').value.split(',').map((x) => x.trim()).filter(Boolean), days: Number(root.querySelector('#cs-days').value) || 365 });
              toast(t('create'), 'ok');
              close();
              reload();
            } catch (err) { toast(err.message, 'error'); }
          })
        );
      },
    });
  });

  body.querySelectorAll('[data-cert-del]').forEach((b) =>
    b.addEventListener('click', async () => {
      const ok = await confirmDialog({ title: t('confirmDeleteTitle', { name: b.dataset.certDel }), message: t('confirmDeleteIrreversible'), danger: true });
      if (!ok) return;
      withBusy(b, async () => {
        try {
          await keelAPI.deleteCert(b.dataset.certDel);
          toast(t('delete'), 'ok');
          reload();
        } catch (err) { toast(err.message, 'error'); }
      });
    })
  );
}

async function renderACME(body, ctx, reload) {
  const t = ctx.t;
  const [info, ordersResp, logsResp] = await Promise.all([
    keelAPI.acmeInfo(ctx.scope.signal).catch(() => ({})),
    keelAPI.acmeOrders(ctx.scope.signal).catch(() => []),
    keelAPI.acmeLogs(50, ctx.scope.signal).catch(() => []),
  ]);
  const orders = asArray(ordersResp);
  const logs = asArray(logsResp);

  const fallbackProviders = [
    { id: 'manual', name: 'Manual TXT', auto_renew_safe: false },
    { id: 'cloudflare', name: 'Cloudflare DNS', vault_key: 'acme_cloudflare_token', auto_renew_safe: true },
    { id: 'alidns', name: 'Aliyun DNS (alidns)', vault_key: 'acme_alidns_credentials', auto_renew_safe: true },
    { id: 'dnspod', name: 'Tencent Cloud DNSPod', vault_key: 'acme_dnspod_credentials', auto_renew_safe: true },
  ];
  const dnsProviders = asArray(info?.dns_providers).length ? asArray(info.dns_providers) : fallbackProviders;
  const hasCredFor = (id) => {
    if (id === 'cloudflare') return Boolean(info?.has_cloudflare_token);
    if (id === 'alidns') return Boolean(info?.has_alidns_credentials);
    if (id === 'dnspod') return Boolean(info?.has_dnspod_credentials);
    return false;
  };
  const ar = info?.auto_renew || { enabled: true, within_days: 30, interval_hours: 24, last_run_at: '', last_summary: '' };

  const providerBadges = dnsProviders
    .filter((p) => p && p.id && p.id !== 'manual')
    .map((p) => {
      const configured = hasCredFor(p.id);
      return `<span class="badge${configured ? ' ok' : ''}">${esc(p.id)}: ${configured ? 'configured' : 'missing'}</span>`;
    })
    .join(' ');

  body.innerHTML = `
    ${cardHead({
      title: t('acmeTitle'),
      subtitle: t('acmeSub'),
      actionsHTML: `<div class="toolbar-inline">
        <button type="button" class="btn btn-sm" id="acme-renew">${icon('refresh', 13)}<span>${esc(t('acmeRenewDue'))}</span></button>
        <button type="button" class="btn btn-primary btn-sm" id="acme-new">${icon('plus', 13)}<span>${esc(t('acmeNewOrder'))}</span></button>
      </div>`,
    })}
    <div class="card-body stack-v">
      <div class="card">
        <div class="card-body row-between">
          <div>
            <div class="row"><strong>${esc(t('acmeCFTitle'))}</strong> ${providerBadges}</div>
            <div class="text-xs subtle mt-sm">${esc(t('acmeCFHint'))} AliDNS/DNSPod use vault keys (acme_alidns_credentials, acme_dnspod_credentials) in id:secret or JSON format.</div>
          </div>
          <div class="toolbar-inline">
            <input class="input mono toolbar-search" id="acme-cf-tok" type="password" placeholder="cf_..." autocomplete="new-password" />
            <button type="button" class="btn btn-sm" id="acme-cf-save">${esc(t('save'))}</button>
          </div>
        </div>
      </div>

      <div class="card">
        <div class="card-body stack-v">
          <div class="row-between">
            <div class="row">
              <strong>Auto-Renew</strong>
              <span class="badge${ar.enabled !== false ? ' ok' : ''}">${ar.enabled !== false ? 'enabled' : 'disabled'}</span>
            </div>
            <button type="button" class="btn btn-sm btn-primary" id="acme-ar-save">${esc(t('save'))}</button>
          </div>
          <div class="form-row-3">
            <label class="checkbox"><input type="checkbox" id="acme-ar-enabled"${ar.enabled !== false ? ' checked' : ''} /> Enabled</label>
            <div class="field"><label for="acme-ar-days">Within days (1-90)</label><input class="input num" type="number" min="1" max="90" id="acme-ar-days" value="${esc(ar.within_days || 30)}" /></div>
            <div class="field"><label for="acme-ar-hours">Interval hours (1-168)</label><input class="input num" type="number" min="1" max="168" id="acme-ar-hours" value="${esc(ar.interval_hours || 24)}" /></div>
          </div>
          <div class="text-xs subtle">
            Last run: ${ar.last_run_at ? esc(formatTime(ar.last_run_at, ctx.lang())) : 'never'}${ar.last_summary ? ` | ${esc(ar.last_summary)}` : ''}
          </div>
        </div>
      </div>

      <div class="table-wrap is-cards"><table class="responsive-table">
        <thead><tr><th>${esc(t('colDomains'))}</th><th>${esc(t('acmeColChallenge'))}</th><th>${esc(t('colStatus'))}</th><th>${esc(t('acmeColProof'))}</th><th>${esc(t('colActions'))}</th></tr></thead>
        <tbody>${
          orders.length === 0
            ? `<tr><td colspan="5" class="empty-cell">${emptyState({ iconName: 'lock', title: t('acmeOrdersEmpty') })}</td></tr>`
            : orders
                .map((o) => {
                  const chList = asArray(o.challenges);
                  const proofs = chList
                    .map((ch) => {
                      const val = ch.type === 'dns-01' ? `${ch.dns_name || '_acme-challenge'} = ${ch.dns_value || ''}` : `${ch.http_path || '/.well-known/acme-challenge/' + ch.token}`;
                      const ref = registerCopyPayload(ch.type === 'dns-01' ? ch.dns_value || '' : ch.key_auth || '');
                      return `<div class="row gap-xs"><span class="mono text-xs truncate max-w-220" title="${esc(val)}">${esc(val)}</span><button type="button" class="btn btn-sm btn-ghost" data-copy-ref="${ref}">${esc(t('copy'))}</button></div>`;
                    })
                    .join('');
                  return `<tr>
                    <td class="col-primary mono text-xs fw-500">${asArray(o.domains).map(esc).join(', ')}${o.staging ? ' <span class="badge">staging</span>' : ''}</td>
                    <td class="mono text-xs" data-label="${esc(t('acmeColChallenge'))}">${esc(o.challenge_type)}${o.dns_provider ? `/${esc(o.dns_provider)}` : ''}</td>
                    <td data-label="${esc(t('colStatus'))}">${badgeForStatus(o.status)}${o.last_error ? `<div class="text-xs text-danger">${esc(o.last_error)}</div>` : ''}</td>
                    <td data-label="${esc(t('acmeColProof'))}">${proofs || '-'}</td>
                    <td class="col-actions"><div class="table-actions">
                      ${o.status !== 'valid' ? `<button type="button" class="btn btn-sm btn-primary" data-acme-ver="${esc(o.id)}">${esc(t('acmeVerify'))}</button>` : ''}
                      <button type="button" class="btn btn-sm btn-danger" data-acme-del="${esc(o.id)}">${esc(t('delete'))}</button>
                    </div></td>
                  </tr>`;
                })
                .join('')
        }</tbody>
      </table></div>

      <div class="stack-v gap-sm">
        <strong class="text-sm">${esc(t('acmeLogsTitle'))}</strong>
        <div class="table-wrap is-cards"><table class="responsive-table">
          <thead><tr><th>${esc(t('acmeColTime'))}</th><th>${esc(t('acmeColAction'))}</th><th>${esc(t('colStatus'))}</th><th>${esc(t('acmeColMessage'))}</th></tr></thead>
          <tbody>${
            logs.length === 0
              ? `<tr><td colspan="4" class="empty-cell">${emptyState({ iconName: 'logs', title: t('acmeLogsEmpty') })}</td></tr>`
              : logs.map((l) => `<tr><td class="num text-xs nowrap" data-label="${esc(t('acmeColTime'))}">${formatTime(l.timestamp, ctx.lang())}</td><td class="mono text-xs" data-label="${esc(t('acmeColAction'))}">${esc(l.action)}</td><td data-label="${esc(t('colStatus'))}">${badgeForStatus(l.status)}</td><td class="col-primary text-xs muted" data-label="${esc(t('acmeColMessage'))}">${esc(l.message)}</td></tr>`).join('')
          }</tbody>
        </table></div>
      </div>
    </div>
  `;

  bindCopyHandlers(body);

  body.querySelector('#acme-cf-save')?.addEventListener('click', (e) =>
    withBusy(e.currentTarget, async () => {
      const tok = body.querySelector('#acme-cf-tok').value.trim();
      if (!tok) return;
      try {
        await keelAPI.saveACMECloudflareToken(tok);
        body.querySelector('#acme-cf-tok').value = '';
        toast(t('acmeCFConfigured'), 'ok');
        reload();
      } catch (err) { toast(err.message, 'error'); }
    })
  );

  body.querySelector('#acme-ar-save')?.addEventListener('click', (e) =>
    withBusy(e.currentTarget, async () => {
      const enabled = body.querySelector('#acme-ar-enabled').checked;
      const withinDays = Number(body.querySelector('#acme-ar-days').value);
      const intervalHours = Number(body.querySelector('#acme-ar-hours').value);
      if (!Number.isInteger(withinDays) || withinDays < 1 || withinDays > 90) {
        toast('Within days must be an integer between 1 and 90', 'error');
        return;
      }
      if (!Number.isInteger(intervalHours) || intervalHours < 1 || intervalHours > 168) {
        toast('Interval hours must be an integer between 1 and 168', 'error');
        return;
      }
      try {
        await api('/api/v1/acme/auto-renew', {
          method: 'PUT',
          body: { enabled, within_days: withinDays, interval_hours: intervalHours },
        });
        toast('Auto-renew updated', 'ok');
        reload();
      } catch (err) { toast(err.message, 'error'); }
    })
  );

  body.querySelector('#acme-renew')?.addEventListener('click', (e) =>
    withBusy(e.currentTarget, async () => {
      try {
        await keelAPI.acmeRenewDue(ar.within_days || 30);
        toast(t('acmeRenewDue'), 'ok');
        reload();
      } catch (err) { toast(err.message, 'error'); }
    })
  );

  body.querySelector('#acme-new')?.addEventListener('click', () => {
    const providerOpts = dnsProviders
      .map((p) => {
        const suffix = p.id === 'manual' ? '' : hasCredFor(p.id) ? ' - ready' : ' - missing key';
        return `<option value="dns-01-${esc(p.id)}" data-vault-key="${esc(p.vault_key || '')}">DNS-01 (${esc(p.name || p.id)}${suffix})</option>`;
      })
      .join('');
    openModal({
      title: t('acmeNewOrder'),
      size: 'sm',
      bodyHTML: `
        <div class="field"><label for="ao-dom">${esc(t('colDomains'))} (,)</label><input class="input mono" id="ao-dom" placeholder="example.com" /></div>
        <div class="field"><label for="ao-mail">Email</label><input class="input" id="ao-mail" type="email" placeholder="admin@example.com" /></div>
        <div class="field"><label for="ao-ch">${esc(t('acmeColChallenge'))}</label><select class="select" id="ao-ch">
          <option value="http-01">HTTP-01</option>
          ${providerOpts}
        </select></div>
        <div class="field" id="ao-cred-wrap" hidden>
          <label for="ao-cred-key">DNS Credential Vault Key (optional)</label>
          <input class="input mono" id="ao-cred-key" placeholder="acme_alidns_credentials" />
        </div>
        <label class="checkbox"><input type="checkbox" id="ao-stg" checked /> ${esc(t('acmeStaging'))}</label>
      `,
      footerHTML: `<button type="button" class="btn btn-primary" id="ao-go">${esc(t('acmeCreateOrderBtn'))}</button>`,
      onMount: (root, close) => {
        const chSel = root.querySelector('#ao-ch');
        const credWrap = root.querySelector('#ao-cred-wrap');
        const credInput = root.querySelector('#ao-cred-key');
        const syncCredField = () => {
          const val = chSel?.value || '';
          const prov = val.startsWith('dns-01-') ? val.slice('dns-01-'.length) : '';
          const show = prov === 'alidns' || prov === 'dnspod';
          if (credWrap) credWrap.hidden = !show;
          if (show && credInput) {
            const opt = chSel.selectedOptions?.[0];
            credInput.placeholder = opt?.dataset?.vaultKey || '';
          }
        };
        chSel?.addEventListener('change', syncCredField);
        syncCredField();

        root.querySelector('#ao-go')?.addEventListener('click', (e) =>
          withBusy(e.currentTarget, async () => {
            const ch = chSel.value;
            const challengeType = ch.startsWith('dns-01-') ? 'dns-01' : 'http-01';
            const dnsProvider = ch.startsWith('dns-01-') ? ch.slice('dns-01-'.length) : '';
            const payload = {
              domains: root.querySelector('#ao-dom').value.split(',').map((x) => x.trim()).filter(Boolean),
              email: root.querySelector('#ao-mail').value.trim(),
              challenge_type: challengeType,
              dns_provider: dnsProvider,
              staging: root.querySelector('#ao-stg').checked,
            };
            const credKey = credInput?.value.trim() || '';
            if (credKey && (dnsProvider === 'alidns' || dnsProvider === 'dnspod')) {
              payload.dns_credential_key = credKey;
            }
            try {
              await keelAPI.createACMEOrder(payload);
              toast(t('acmeNewOrder'), 'ok');
              close();
              reload();
            } catch (err) { toast(err.message, 'error'); }
          })
        );
      },
    });
  });

  body.querySelectorAll('[data-acme-ver]').forEach((b) =>
    b.addEventListener('click', () =>
      withBusy(b, async () => {
        try {
          await keelAPI.verifyACMEOrder(b.dataset.acmeVer);
          toast(t('acmeVerify'), 'ok');
          reload();
        } catch (err) { toast(err.message, 'error'); }
      })
    )
  );

  body.querySelectorAll('[data-acme-del]').forEach((b) =>
    b.addEventListener('click', async () => {
      const ok = await confirmDialog({ title: t('confirmDeleteTitle', { name: b.dataset.acmeDel }), message: t('confirmDeleteIrreversible'), danger: true });
      if (!ok) return;
      withBusy(b, async () => {
        try {
          await keelAPI.deleteACMEOrder(b.dataset.acmeDel);
          toast(t('delete'), 'ok');
          reload();
        } catch (err) { toast(err.message, 'error'); }
      });
    })
  );
}
