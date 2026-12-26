// View 5: Websites & SSL/TLS Certificates - De-boxed header, underline tabs, presets, revisions, inline DNS creds, and full i18n.

import { api, keelAPI } from '../api.js';
import {
  esc,
  asArray,
  openDrawer,
  formModal,
  confirmDialog,
  toast,
  withBusy,
  setFieldError,
  formatBytes,
  formatTime,
  badgeForRisk,
  badgeForStatus,
  registerCopyPayload,
  bindCopyHandlers,
  wireTablist,
} from '../core/dom.js';
import { syncTabParam } from '../core/router.js';
import { renderDiff, renderCommands, bindDiffControls } from '../core/diff.js';
import { icon } from '../icons.js';
import {
  emptyState,
  errorCard,
  skeletonView,
  createOverflowMenu,
  splitHeadersText,
} from '../core/widgets.js';

function buildSiteProbeDefaults(site) {
  const primaryDomain = asArray(site?.domains).find((d) => String(d || '').trim()) || '';
  const tlsOff = site?.tls_mode === 'off' || (!site?.tls_mode && !site?.auto_https);
  const rawHealth = String(site?.health_path || '').trim();
  const healthPath = rawHealth ? (rawHealth.startsWith('/') ? rawHealth : `/${rawHealth}`) : '';
  let url = '';
  if (primaryDomain) {
    url = `${tlsOff ? 'http' : 'https'}://${primaryDomain}${healthPath}`;
  } else if (site?.upstream) {
    url = `${String(site.upstream).replace(/\/+$/, '')}${healthPath}`;
  }
  const isPrivate = /^(?:https?:\/\/)?(?:localhost|127\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|\[::1\])/i.test(url);
  return {
    name: String(site?.name || primaryDomain || '').trim(),
    url,
    allowPrivate: isPrivate,
  };
}

function openSiteProbeModal(site, ctx) {
  const t = ctx.t;
  const defaults = buildSiteProbeDefaults(site);
  formModal({
    title: t('probes.add'),
    size: 'md',
    submitLabel: t('common.save'),
    cancelLabel: t('common.cancel'),
    initialFocus: defaults.name ? '#sp-target' : '#sp-name',
    bodyHTML: `
      <div class="stack-v">
        <div class="form-grid">
          <div class="field"><label for="sp-name">${esc(t('probes.name'))}</label><input class="input" id="sp-name" name="name" value="${esc(defaults.name)}" placeholder="api-health" required /></div>
          <div class="field"><label for="sp-type">${esc(t('probes.type'))}</label><select class="select" id="sp-type" name="type"><option value="http" selected>HTTP</option><option value="tcp">TCP</option></select></div>
        </div>
        <div class="field"><label for="sp-target">${esc(t('probes.target'))}</label><input class="input mono" id="sp-target" name="url_or_addr" value="${esc(defaults.url)}" placeholder="https://example.com/healthz" required /></div>
        <div class="form-grid" id="sp-http-row">
          <div class="field"><label for="sp-method">${esc(t('probes.method'))}</label><select class="select" id="sp-method" name="method"><option value="GET" selected>GET</option><option value="HEAD">HEAD</option></select></div>
          <div class="field"><label for="sp-status">${esc(t('probes.expectedStatus'))}</label><input class="input num" id="sp-status" name="expected_status" type="number" min="0" max="599" value="0" /></div>
        </div>
        <div class="form-grid">
          <div class="field"><label for="sp-timeout">${esc(t('probes.timeoutSec'))}</label><input class="input num" id="sp-timeout" name="timeout_seconds" type="number" min="1" max="60" value="5" /></div>
          <div class="field"><label for="sp-interval">${esc(t('probes.intervalSec'))}</label><input class="input num" id="sp-interval" name="interval_seconds" type="number" min="10" max="86400" value="60" /></div>
        </div>
        <div class="form-grid">
          <label class="checkbox"><input type="checkbox" id="sp-priv"${defaults.allowPrivate ? ' checked' : ''} /> <span>${esc(t('probes.allowPrivate'))}</span></label>
          <label class="checkbox"><input type="checkbox" id="sp-enabled" checked /> <span>${esc(t('probes.enabled'))}</span></label>
        </div>
      </div>
    `,
    onOpen: ({ form }) => {
      const typeEl = form.querySelector('#sp-type');
      const targetEl = form.querySelector('#sp-target');
      const httpRow = form.querySelector('#sp-http-row');
      const syncType = () => {
        const isTCP = typeEl?.value === 'tcp';
        if (httpRow) httpRow.hidden = isTCP;
        if (targetEl) targetEl.placeholder = isTCP ? '127.0.0.1:5432' : 'https://example.com/healthz';
      };
      typeEl?.addEventListener('change', syncType);
      syncType();
    },
    onSubmit: async ({ form, setFieldError: setErr }) => {
      const nameEl = form.querySelector('#sp-name');
      const targetEl = form.querySelector('#sp-target');
      const typeVal = form.querySelector('#sp-type')?.value === 'tcp' ? 'tcp' : 'http';
      const isTCP = typeVal === 'tcp';
      const name = String(nameEl?.value || '').trim();
      const urlOrAddr = String(targetEl?.value || '').trim();
      if (!name) {
        setErr(nameEl, t('common.required'));
        return false;
      }
      if (!urlOrAddr) {
        setErr(targetEl, t('common.required'));
        return false;
      }
      const payload = {
        name,
        type: typeVal,
        url_or_addr: urlOrAddr,
        method: isTCP ? '' : (form.querySelector('#sp-method')?.value || 'GET'),
        expected_status: isTCP ? 0 : (Number(form.querySelector('#sp-status')?.value) || 0),
        timeout_seconds: Number(form.querySelector('#sp-timeout')?.value) || 5,
        interval_seconds: Number(form.querySelector('#sp-interval')?.value) || 60,
        allow_private: Boolean(form.querySelector('#sp-priv')?.checked),
        enabled: Boolean(form.querySelector('#sp-enabled')?.checked),
      };
      await api('/api/v1/probes', { method: 'POST', body: payload, signal: ctx.scope.signal });
      toast(t('probes.saved'), 'ok', {
        action: {
          label: t('overviewTabProbes'),
          onClick: () => ctx.navigate('overview', { params: { tab: 'probes' } }),
        },
      });
      return true;
    },
  });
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

const SITE_NAME_RE = /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$/;

function mergeHeaderPreset(textarea, preset) {
  const merged = { ...splitHeadersText(textarea.value), ...preset };
  textarea.value = Object.entries(merged).map(([k, v]) => `${k}: ${v}`).join('\n');
}

function dnsProviderLabel(id, t) {
  if (id === 'cloudflare') return t('acme.providerCloudflare');
  if (id === 'alidns') return t('acme.providerAliDNS');
  if (id === 'dnspod') return t('acme.providerDNSPod');
  return t('acme.providerManual');
}

function renderTLSInspectStructured(r, t, lang = 'zh') {
  if (!r || typeof r !== 'object') {
    return `<pre class="code-block">${esc(String(r || '-'))}</pre>`;
  }
  const sans = asArray(r.sans || r.dns_names).join(', ') || '-';
  const expiresText = r.not_after ? formatTime(r.not_after, lang) : '-';
  const daysText = r.days_left !== undefined && r.days_left !== null ? String(r.days_left) : '-';
  const rows = [
    [t('site.certColDomains'), r.subject || r.common_name || r.host || '-', ''],
    [t('site.certColIssuer'), r.issuer || '-', ''],
    ['SANs', sans, ''],
    [t('site.certColExpires'), expiresText, 'num nowrap'],
    [t('site.certColDaysLeft'), daysText, 'num'],
    ['TLS', r.tls_version || '-', ''],
  ];
  return `<div class="stack-v">
    <div class="table-wrap is-cards"><table class="responsive-table">
      <tbody>${rows
        .map(
          ([k, v, cls]) => `<tr>
            <td class="text-xs muted fw-500 nowrap" data-label="${esc(t('common.name'))}">${esc(k)}</td>
            <td class="mono text-xs col-full${cls ? ' ' + cls : ''}" data-label="${esc(t('common.details'))}">${esc(v)}</td>
          </tr>`
        )
        .join('')}</tbody>
    </table></div>
    <details>
      <summary class="summary-btn">${esc(t('site.certInspectRaw'))}</summary>
      <pre class="code-block mt-sm">${esc(JSON.stringify(r, null, 2))}</pre>
    </details>
  </div>`;
}

export async function mount(el, ctx) {
  const t = ctx.t;
  const valid = ['sites', 'certs', 'acme'];
  const rawTab = String(ctx.route.params?.tab || '').toLowerCase();
  const initialAction = String(ctx.route.params?.action || '').toLowerCase();
  const initialDomain = String(ctx.route.params?.domain || '').trim();

  let tab = 'sites';
  if (initialAction === 'new') {
    tab = 'sites';
  } else if (initialAction === 'issue' && (!rawTab || rawTab === 'ssl' || rawTab === 'acme' || rawTab === 'certs')) {
    tab = 'acme';
  } else if (valid.includes(rawTab)) {
    tab = rawTab;
  } else if (rawTab === 'ssl') {
    tab = 'certs';
  }

  let pendingNewSite = initialAction === 'new';
  let pendingSiteID = String(ctx.route.id || '');
  let pendingACMEIssue = initialAction === 'issue';
  let pendingACMEDomain = initialDomain;

  if (initialAction || initialDomain) {
    syncTabParam('', { key: 'action' });
    syncTabParam('', { key: 'domain' });
  }

  const tabs = [
    { id: 'sites', label: t('sitesTabSites'), icon: 'sites' },
    { id: 'certs', label: t('sitesTabCerts'), icon: 'lock' },
    { id: 'acme', label: t('sitesTabACME'), icon: 'shield' },
  ];

  el.innerHTML = `
    <header class="page-header">
      <div>
        <h1 class="page-title">${esc(t('sitesTitle'))}</h1>
        <p class="page-subtitle">${esc(t('pageSub_sites'))}</p>
      </div>
      <div class="page-actions" id="sites-page-actions"></div>
    </header>
    <div class="tabs-underline" role="tablist" id="sites-tabs">
      ${tabs
        .map(
          (tb) => `<button type="button" class="tab-btn${tb.id === tab ? ' active' : ''}" role="tab" id="sites-tab-${esc(tb.id)}" aria-selected="${tb.id === tab ? 'true' : 'false'}" aria-controls="sites-tab-body" tabindex="${tb.id === tab ? '0' : '-1'}" data-tab="${esc(tb.id)}" data-text="${esc(tb.label)}">${icon(tb.icon, 14)}<span>${esc(tb.label)}</span></button>`
        )
        .join('')}
    </div>
    <div id="sites-tab-body" role="tabpanel" aria-labelledby="sites-tab-${esc(tab)}"></div>
  `;

  const tabsEl = el.querySelector('#sites-tabs');
  const body = el.querySelector('#sites-tab-body');
  const actionsEl = el.querySelector('#sites-page-actions');
  const tabCleanups = [];
  let renderGen = 0;

  const runTabCleanups = () => {
    while (tabCleanups.length) {
      const fn = tabCleanups.pop();
      try { fn(); } catch { /* ignore */ }
    }
  };
  ctx.scope.onCleanup(runTabCleanups);

  const registerTabCleanup = (fn) => {
    if (typeof fn === 'function') tabCleanups.push(fn);
  };

  let tabsCtrl = null;
  const renderTab = async ({ showSkeleton = false } = {}) => {
    const myGen = ++renderGen;
    runTabCleanups();
    syncTabParam(tab);
    tabsCtrl?.sync(tab);
    body?.setAttribute('aria-labelledby', `sites-tab-${tab}`);

    let skelTimer = null;
    if (showSkeleton && body) {
      skelTimer = setTimeout(() => {
        if (myGen === renderGen && !ctx.scope.signal.aborted && body) {
          body.innerHTML = skeletonView('table');
        }
      }, 140);
      registerTabCleanup(() => {
        if (skelTimer !== null) {
          clearTimeout(skelTimer);
          skelTimer = null;
        }
      });
    }
    const clearSkel = () => {
      if (skelTimer !== null) {
        clearTimeout(skelTimer);
        skelTimer = null;
      }
    };

    const reload = () => renderTab({ showSkeleton: false });
    const switchToACME = (domain = '') => {
      tab = 'acme';
      pendingACMEIssue = true;
      pendingACMEDomain = String(domain || '').trim();
      renderTab({ showSkeleton: true });
    };
    try {
      if (tab === 'certs') {
        await renderCerts(body, actionsEl, ctx, reload);
      } else if (tab === 'acme') {
        const autoIssue = pendingACMEIssue;
        const issueDomain = pendingACMEDomain;
        pendingACMEIssue = false;
        pendingACMEDomain = '';
        await renderACME(body, actionsEl, ctx, reload, { autoOpen: autoIssue, prefillDomains: issueDomain });
      } else {
        const autoNew = pendingNewSite;
        const openID = pendingSiteID;
        pendingNewSite = false;
        pendingSiteID = '';
        await renderSitesList(body, actionsEl, ctx, reload, {
          switchToACME,
          registerCleanup: registerTabCleanup,
          autoOpenNew: autoNew,
          openSiteID: openID,
        });
      }
      if (myGen !== renderGen || ctx.scope.signal.aborted) return;
    } catch (err) {
      if (err?.name === 'AbortError' || myGen !== renderGen || ctx.scope.signal.aborted) return;
      if (body) {
        body.innerHTML = errorCard({ message: err.message, code: err.code, retryLabel: t('retry') });
        body.querySelector('[data-retry-view]')?.addEventListener('click', () => renderTab({ showSkeleton: true }));
      }
    } finally {
      clearSkel();
    }
  };

  tabsCtrl = wireTablist(
    tabsEl,
    (nextTab) => {
      if (!nextTab || nextTab === tab) return;
      tab = nextTab;
      renderTab({ showSkeleton: true });
    },
    { scope: ctx.scope }
  );

  await renderTab({ showSkeleton: false });
}

const SITES_PAGE_SIZE = 200;

async function renderSitesList(body, actionsEl, ctx, reload, { switchToACME, registerCleanup, autoOpenNew = false, openSiteID = '' } = {}) {
  const t = ctx.t;
  const [sitesResp, certsResp] = await Promise.all([
    keelAPI.sites(ctx.scope.signal),
    keelAPI.certs(ctx.scope.signal).catch(() => []),
  ]);
  if (ctx.scope.signal.aborted) return;
  const sites = asArray(sitesResp);
  const certs = asArray(certsResp);
  let sitesPage = 0;
  let rowMenus = [];

  const destroyRowMenus = () => {
    for (const m of rowMenus) {
      try { m.destroy(); } catch { /* ignore */ }
    }
    rowMenus = [];
  };
  if (typeof registerCleanup === 'function') registerCleanup(destroyRowMenus);

  if (actionsEl) {
    actionsEl.innerHTML = `<button type="button" class="btn btn-primary btn-sm" id="btn-new-site">${icon('plus', 13)}<span>${esc(t('site.createTitle'))}</span></button>`;
  }

  body.innerHTML = `<div class="card">
    <div class="table-wrap is-cards">
      <table class="responsive-table">
        <thead><tr>
          <th>${esc(t('colName'))}</th>
          <th>${esc(t('colUpstream'))}</th>
          <th>${esc(t('colEngine'))} / ${esc(t('colTLS'))}</th>
          <th>${esc(t('colStatus'))}</th>
          <th>${esc(t('colActions'))}</th>
        </tr></thead>
        <tbody id="sites-tbody"></tbody>
      </table>
    </div>
    <div class="card-foot" id="sites-pager" hidden></div>
  </div>`;

  const tbody = body.querySelector('#sites-tbody');
  const pager = body.querySelector('#sites-pager');

  const openRevisions = (name, busyTarget) =>
    withBusy(busyTarget, async () => {
      try {
        const revs = asArray(await keelAPI.siteRevisions(name, ctx.scope.signal));
        openDrawer({
          title: `${t('site.revisionsTitle')}: ${name}`,
          size: 'lg',
          bodyHTML: revs.length === 0
            ? emptyState({ iconName: 'gitBranch', title: t('site.revisionsEmpty') })
            : `<div class="table-wrap is-cards"><table class="responsive-table">
                <thead><tr><th>ID</th><th>${esc(t('common.time'))}</th><th>${esc(t('common.summary'))}</th><th>${esc(t('common.actions'))}</th></tr></thead>
                <tbody>${revs
                  .map(
                    (rv) => `<tr>
                      <td class="col-primary mono text-xs" data-label="ID">${esc(rv.id || '')}</td>
                      <td class="num text-xs nowrap" data-label="${esc(t('common.time'))}">${rv.created_at ? esc(formatTime(rv.created_at, ctx.lang())) : '-'}</td>
                      <td class="text-xs muted col-full" data-label="${esc(t('common.summary'))}">${esc(rv.summary || '-')}</td>
                      <td class="col-actions"><button type="button" class="btn btn-sm btn-danger" data-rb-rev="${esc(rv.id)}">${esc(t('site.rollbackRevision'))}</button></td>
                    </tr>`
                  )
                  .join('')}</tbody>
              </table></div>`,
          onMount: (root, close) => {
            root.addEventListener('click', async (ev) => {
              const rb = ev.target.closest('[data-rb-rev]');
              if (!rb) return;
              const ok = await confirmDialog({
                title: t('site.rollbackRevision'),
                message: t('site.rollbackConfirm', { name, rev: rb.dataset.rbRev }),
                danger: true,
              });
              if (!ok) return;
              withBusy(rb, async () => {
                try {
                  await keelAPI.rollbackRevision(rb.dataset.rbRev);
                  toast(t('status.rolled_back'), 'ok');
                  close();
                  reload();
                } catch (err) { toast(err.message, 'error'); }
              });
            });
          },
        });
      } catch (err) { toast(err.message, 'error'); }
    });

  const openStats = (name, busyTarget) =>
    withBusy(busyTarget, async () => {
      try {
        const st = (await keelAPI.siteAccessStats(name)) || {};
        const paths = asArray(st.top_paths);
        const ips = asArray(st.top_ips);
        const errs = asArray(st.recent_errors);
        openDrawer({
          title: `${t('site.accessStatsTitle')}: ${name}`,
          size: 'lg',
          bodyHTML: !st.total_requests
            ? emptyState({ iconName: 'activity', title: t('siteAccessStatsEmpty') })
            : `<div class="stack-v">
                <div class="grid-4">
                  <div class="metric"><div class="metric-label">${esc(t('site.accessStatsReqs'))}</div><div class="metric-val num">${esc(st.total_requests)}</div><div class="metric-foot num">${esc(t('site.accessStatsBytes'))}: ${formatBytes(st.total_bytes || 0)}</div></div>
                  <div class="metric"><div class="metric-label">${esc(t('site.accessStats2xx'))}</div><div class="metric-val num text-ok">${esc(st.status_2xx || 0)}</div></div>
                  <div class="metric"><div class="metric-label">${esc(t('site.accessStats4xx'))}</div><div class="metric-val num text-warn">${esc(st.status_4xx || 0)}</div></div>
                  <div class="metric"><div class="metric-label">${esc(t('site.accessStats5xx'))}</div><div class="metric-val num text-danger">${esc(st.status_5xx || 0)}</div></div>
                </div>
                <div class="settings-section">
                  <h3 class="card-title">${esc(t('site.accessStatsTopPaths'))}</h3>
                  <div class="table-wrap"><table><tbody>${paths.map((p) => `<tr><td class="mono text-xs truncate max-w-220" title="${esc(p.key)}">${esc(p.key)}</td><td class="num text-xs">${esc(p.count)}</td></tr>`).join('') || `<tr><td colspan="2" class="empty-cell"><div class="empty">${esc(t('common.noData'))}</div></td></tr>`}</tbody></table></div>
                </div>
                <div class="settings-section">
                  <h3 class="card-title">${esc(t('site.accessStatsTopIPs'))}</h3>
                  <div class="table-wrap"><table><tbody>${ips.map((p) => `<tr><td class="mono text-xs">${esc(p.key)}</td><td class="num text-xs">${esc(p.count)}</td><td class="col-actions"><button type="button" class="btn btn-sm btn-danger" data-ban-ip="${esc(p.key)}">${esc(t('site.accessStatsBanIP'))}</button></td></tr>`).join('') || `<tr><td colspan="3" class="empty-cell"><div class="empty">${esc(t('common.noData'))}</div></td></tr>`}</tbody></table></div>
                </div>
                ${errs.length ? `<div class="settings-section">
                  <h3 class="card-title">${esc(t('common.error'))}</h3>
                  <div class="table-wrap"><table><tbody>${errs.map((er) => `<tr><td class="num text-xs nowrap">${esc(er.status)}</td><td class="mono text-xs truncate max-w-220" title="${esc(`${er.method || ''} ${er.path || ''}`.trim())}">${esc(er.method || '')} ${esc(er.path || '')}</td><td class="mono text-xs subtle nowrap">${esc(er.client_ip || '')}</td></tr>`).join('')}</tbody></table></div>
                </div>` : ''}
              </div>`,
          onMount: (root, close) => {
            root.addEventListener('click', (ev) => {
              const bn = ev.target.closest('[data-ban-ip]');
              if (!bn) return;
              close();
              ctx.navigate('security', { params: { tab: 'fail2ban', ban: bn.dataset.banIp } });
            });
          },
        });
      } catch (err) { toast(err.message, 'error'); }
    });

  const runProbe = (name, busyTarget) =>
    withBusy(busyTarget, async () => {
      try {
        const res = await keelAPI.probeSite(name);
        toast(`${t('site.probed')}: HTTP ${res.status} · ${res.latency_ms}ms`, res.ok ? 'ok' : 'error');
        reload();
      } catch (err) { toast(err.message, 'error'); }
    });

  const deleteSite = async (name, busyTarget) => {
    const ok = await confirmDialog({ title: t('confirmDeleteTitle', { name }), message: t('confirmDeleteReversible'), danger: true });
    if (!ok) return;
    withBusy(busyTarget, async () => {
      try {
        await keelAPI.deleteSite(name);
        toast(t('site.deleted'), 'ok');
        reload();
      } catch (err) { toast(err.message, 'error'); }
    });
  };

  const paintSitesPage = () => {
    if (!tbody) return;
    destroyRowMenus();
    const total = sites.length;
    const pages = Math.max(1, Math.ceil(total / SITES_PAGE_SIZE));
    if (sitesPage >= pages) sitesPage = pages - 1;
    if (sitesPage < 0) sitesPage = 0;
    const start = sitesPage * SITES_PAGE_SIZE;
    const pageItems = sites.slice(start, start + SITES_PAGE_SIZE);

    tbody.innerHTML =
      total === 0
        ? `<tr><td colspan="5" class="empty-cell">${emptyState({ iconName: 'sites', title: t('sitesEmpty'), actionHTML: `<button type="button" class="btn btn-sm" id="empty-new-site">${icon('plus', 13)}<span>${esc(t('site.createTitle'))}</span></button>` })}</td></tr>`
        : pageItems
            .map((s, idx) => {
              const domainsText = asArray(s.domains).join(', ');
              const upstreamText = s.upstream || s.static_root || '-';
              const engineText = s.proxy_engine || 'caddy';
              const tlsOff = s.tls_mode === 'off' || (!s.tls_mode && !s.auto_https);
              const tlsText = s.tls_mode || (s.auto_https ? 'auto' : 'off');
              const probeHTML = s.last_probe
                ? `<span class="mono text-xs num ${s.last_probe.ok ? 'subtle' : 'text-danger'}">${esc(s.last_probe.status || t('status.error'))} · ${esc(s.last_probe.latency_ms)}ms</span>`
                : '';
              return `<tr>
                <td class="col-primary" data-label="${esc(t('colName'))}">
                  <div class="mono bold truncate max-w-220" title="${esc(s.name)}">${esc(s.name)}</div>
                  <div class="mono text-xs muted truncate max-w-220" title="${esc(domainsText || '-')}">${esc(domainsText || '-')}</div>
                </td>
                <td class="mono text-xs truncate max-w-220" data-label="${esc(t('colUpstream'))}" title="${esc(upstreamText)}">${esc(upstreamText)}</td>
                <td class="mono text-xs nowrap" data-label="${esc(t('colEngine'))} / ${esc(t('colTLS'))}">
                  <span class="muted">${esc(engineText)}</span><span class="subtle"> · </span><span class="${tlsOff ? 'subtle' : 'text-ok'}">${esc(tlsText)}</span>
                </td>
                <td data-label="${esc(t('colStatus'))}">
                  <div class="row gap-xs">${badgeForStatus(s.enabled ? 'enabled' : 'disabled')}${probeHTML}</div>
                </td>
                <td class="col-actions"><div class="table-actions">
                  <button type="button" class="btn btn-sm" data-edit="${esc(s.name)}">${esc(t('commonEdit'))}</button>
                  <button type="button" class="btn btn-sm btn-ghost" data-logs="${esc(s.name)}">${esc(t('site.tailLogs'))}</button>
                  <span data-site-menu="${idx}"></span>
                </div></td>
              </tr>`;
            })
            .join('');

    pageItems.forEach((s, idx) => {
      const slot = tbody.querySelector(`[data-site-menu="${idx}"]`);
      if (!slot) return;
      const items = [];
      let menuWrap = null;
      const getTrigger = () => menuWrap?.querySelector('.overflow-trigger') || null;
      if (s.upstream) {
        items.push({ icon: 'activity', label: t('probe'), onClick: () => runProbe(s.name, getTrigger()) });
      }
      items.push(
        { icon: 'overview', label: t('site.accessStatsTitle'), onClick: () => openStats(s.name, getTrigger()) },
        { icon: 'gitBranch', label: t('tabRevisions'), onClick: () => openRevisions(s.name, getTrigger()) },
        { divider: true },
        { icon: 'lock', label: t('site.issueSSL'), dataset: { siteAct: 'issue-ssl' }, onClick: () => switchToACME?.(asArray(s.domains).join(', ')) },
        { icon: 'bell', label: t('site.addProbe'), dataset: { siteAct: 'add-probe' }, onClick: () => openSiteProbeModal(s, ctx) },
        { divider: true },
        { icon: 'trash', label: t('common.delete'), danger: true, onClick: () => deleteSite(s.name, getTrigger()) }
      );
      menuWrap = createOverflowMenu(items, { label: t('common.moreActions') });
      slot.replaceWith(menuWrap);
      rowMenus.push(menuWrap);
    });

    if (pager) {
      if (total <= SITES_PAGE_SIZE) {
        pager.hidden = true;
      } else {
        const from = start + 1;
        const to = start + pageItems.length;
        pager.hidden = false;
        pager.innerHTML = `<button type="button" class="btn btn-sm" id="sites-prev"${sitesPage === 0 ? ' disabled' : ''}>${esc(t('audit.prevPage'))}</button>
          <span class="mono text-xs subtle num">${esc(t('audit.paginationInfo', { from, to, total }))} · ${esc(t('common.pageOf', { page: sitesPage + 1, pages }))}</span>
          <button type="button" class="btn btn-sm" id="sites-next"${to >= total ? ' disabled' : ''}>${esc(t('audit.nextPage'))}</button>`;
      }
    }
  };
  paintSitesPage();
  pager?.addEventListener('click', (e) => {
    if (e.target.closest('#sites-prev') && sitesPage > 0) {
      sitesPage--;
      paintSitesPage();
    } else if (e.target.closest('#sites-next') && (sitesPage + 1) * SITES_PAGE_SIZE < sites.length) {
      sitesPage++;
      paintSitesPage();
    }
  });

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
      compress: false,
      proxy_engine: 'caddy',
      max_body_mb: 0,
      enabled: true,
      headers: {},
    };
    let targetMode = !s.upstream && s.static_root ? 'static' : 'proxy';
    const headersText = Object.entries(s.headers || {}).map(([k, v]) => `${k}: ${v}`).join('\n');
    const tlsMode = s.tls_mode || (s.auto_https ? 'auto' : 'off');

    const readForm = (form) => {
      const mode = form.querySelector('#f-tlsmode').value;
      const payload = {
        name: form.querySelector('#f-name').value.trim(),
        proxy_engine: form.querySelector('#f-engine').value,
        domains: form.querySelector('#f-domains').value.split(',').map((x) => x.trim()).filter(Boolean),
        upstream: targetMode === 'proxy' ? form.querySelector('#f-upstream').value.trim() : '',
        static_root: targetMode === 'static' ? form.querySelector('#f-static').value.trim() : '',
        tls_mode: mode,
        tls_cert_id: mode === 'custom' ? form.querySelector('#f-cert').value : '',
        health_path: form.querySelector('#f-health').value.trim(),
        max_body_mb: Number(form.querySelector('#f-maxbody').value) || 0,
        notes: form.querySelector('#f-notes').value.trim(),
        auto_https: mode !== 'off',
        force_https: form.querySelector('#f-forcehttps').checked,
        websocket: form.querySelector('#f-ws').checked,
        compress: form.querySelector('#f-compress').checked,
        enabled: form.querySelector('#f-enabled').checked,
        rate_limit_rps: Number(form.querySelector('#f-rps').value) || 0,
        access_log_path: form.querySelector('#f-alog').value.trim(),
        custom_snippet: form.querySelector('#f-snip').value,
      };
      const upstreams = form.querySelector('#f-upstreams').value.split('\n').map((x) => x.trim()).filter(Boolean);
      if (upstreams.length && targetMode === 'proxy') payload.upstreams = upstreams;
      const ipAllow = form.querySelector('#f-ipallow').value.split(',').map((x) => x.trim()).filter(Boolean);
      if (ipAllow.length) payload.ip_allow = ipAllow;
      const ipDeny = form.querySelector('#f-ipdeny').value.split(',').map((x) => x.trim()).filter(Boolean);
      if (ipDeny.length) payload.ip_deny = ipDeny;
      const headers = splitHeadersText(form.querySelector('#f-headers').value);
      if (Object.keys(headers).length) payload.headers = headers;
      return payload;
    };

    const validateForm = (form, payload, setErr) => {
      let ok = true;
      if (!SITE_NAME_RE.test(payload.name)) {
        setErr(form.querySelector('#f-name'), t('site.invalidName'));
        ok = false;
      }
      if (!payload.domains.length) {
        setErr(form.querySelector('#f-domains'), t('site.invalidDomains'));
        ok = false;
      }
      return ok;
    };

    formModal({
      title: existing ? `${t('site.editTitle')}: ${s.name}` : t('site.createTitle'),
      size: 'lg',
      drawer: true,
      submitLabel: t('common.apply'),
      cancelLabel: t('common.cancel'),
      initialFocus: existing ? '#f-domains' : '#f-name',
      secondaryActions: [
        {
          id: 'btn-site-preview',
          label: t('previewDiff'),
          onClick: ({ form, setFieldError: setErr, button }) => {
            const payload = readForm(form);
            if (!validateForm(form, payload, setErr)) return;
            withBusy(button, async () => {
              try {
                const p = await keelAPI.previewSite(payload, existing ? 'update' : 'create');
                const box = form.querySelector('#site-preview-area');
                box.innerHTML = `<div class="stack-v mt-md">
                  <div class="row">${badgeForStatus(p.valid ? 'ok' : 'error')} ${badgeForRisk(p.risk)} ${asArray(p.messages).map((m) => `<span class="text-xs muted">${esc(m)}</span>`).join('')}</div>
                  ${renderDiff(p.diff, { path: p.target_path || '' })}
                  ${p.rendered_config ? `<pre class="code-block">${esc(p.rendered_config)}</pre>` : ''}
                  ${renderCommands(p.equivalent_commands, '', { dryRun: p.dry_run })}
                </div>`;
                bindDiffControls(box);
              } catch (err) { toast(err.message, 'error'); }
            });
          },
        },
      ],
      bodyHTML: `
        <div class="form-grid">
          <div class="field"><label for="f-name">${esc(t('site.name'))}</label><input class="input mono" id="f-name" value="${esc(s.name)}" ${existing ? 'readonly' : ''} placeholder="blog" /></div>
          <div class="field"><label for="f-engine">${esc(t('site.engine'))}</label><select class="select" id="f-engine"><option value="caddy"${s.proxy_engine !== 'nginx' ? ' selected' : ''}>Caddy</option><option value="nginx"${s.proxy_engine === 'nginx' ? ' selected' : ''}>Nginx</option></select></div>
        </div>
        <div class="field"><label for="f-domains">${esc(t('site.domains'))} (,)</label><input class="input mono" id="f-domains" value="${esc(asArray(s.domains).join(', '))}" placeholder="blog.example.com" /></div>
        <div class="field">
          <label>${esc(t('site.rootOrUpstream'))}</label>
          <div class="seg-group mb-sm" role="group" id="f-mode-group">
            <button type="button" class="seg-btn${targetMode === 'proxy' ? ' active' : ''}" aria-pressed="${targetMode === 'proxy' ? 'true' : 'false'}" data-tmode="proxy">${esc(t('site.typeProxy'))}</button>
            <button type="button" class="seg-btn${targetMode === 'static' ? ' active' : ''}" aria-pressed="${targetMode === 'static' ? 'true' : 'false'}" data-tmode="static">${esc(t('site.typeStatic'))}</button>
          </div>
          <div id="f-upstream-wrap"${targetMode === 'static' ? ' hidden' : ''}>
            <input class="input mono" id="f-upstream" value="${esc(s.upstream || '')}" placeholder="http://127.0.0.1:3000" />
          </div>
          <div id="f-static-wrap"${targetMode === 'proxy' ? ' hidden' : ''}>
            <input class="input mono" id="f-static" value="${esc(s.static_root || '')}" placeholder="/srv/www/blog" />
          </div>
        </div>
        <div class="row mb-md">
          <label class="checkbox"><input type="checkbox" id="f-forcehttps"${s.force_https ? ' checked' : ''} /> ${esc(t('site.tlsEnabled'))}</label>
          <label class="checkbox"><input type="checkbox" id="f-ws"${s.websocket ? ' checked' : ''} /> WebSocket</label>
          <label class="checkbox"><input type="checkbox" id="f-compress"${s.compress ? ' checked' : ''} /> gzip/zstd</label>
          <label class="checkbox"><input type="checkbox" id="f-enabled"${s.enabled ? ' checked' : ''} /> ${esc(t('common.enabled'))}</label>
        </div>
        <div class="form-row-3">
          <div class="field"><label for="f-tlsmode">TLS</label><select class="select" id="f-tlsmode"><option value="auto"${tlsMode === 'auto' ? ' selected' : ''}>auto</option><option value="custom"${tlsMode === 'custom' ? ' selected' : ''}>custom</option><option value="off"${tlsMode === 'off' ? ' selected' : ''}>off</option></select></div>
          <div class="field"><label for="f-cert">${esc(t('sitesTabCerts'))}</label><select class="select" id="f-cert"${tlsMode !== 'custom' ? ' disabled' : ''}><option value="">-</option>${certs.map((c) => `<option value="${esc(c.id || c.name)}"${(s.tls_cert_id || '') === (c.id || c.name) ? ' selected' : ''}>${esc(c.name || c.subject || c.id)}</option>`).join('')}</select></div>
          <div class="field"><label for="f-health">${esc(t('probe'))} (/healthz)</label><input class="input mono" id="f-health" value="${esc(s.health_path || '')}" placeholder="/healthz" /></div>
        </div>
        <div class="form-grid">
          <div class="field"><label for="f-maxbody">${esc(t('common.size'))} (MB)</label><input class="input num" type="number" min="0" id="f-maxbody" value="${esc(s.max_body_mb || 0)}" /></div>
          <div class="field"><label for="f-notes">${esc(t('common.summary'))}</label><input class="input" id="f-notes" value="${esc(s.notes || '')}" /></div>
        </div>
        <div class="field">
          <label for="f-headers">${esc(t('site.headers'))}</label>
          <textarea class="textarea ta-sm" id="f-headers">${esc(headersText)}</textarea>
          <div class="row gap-sm mt-sm">
            <span class="text-xs muted">${esc(t('site.securityPresets'))}:</span>
            <button type="button" class="btn btn-sm" data-site-preset="security">${icon('shield', 12)}<span>${esc(t('site.presetStrict'))}</span></button>
            <button type="button" class="btn btn-sm" data-site-preset="cors">${esc(t('site.presetAPI'))}</button>
            <button type="button" class="btn btn-sm" data-site-preset="sensitive-files">${icon('lock', 12)}<span>${esc(t('site.presetBlockSensitive'))}</span></button>
          </div>
        </div>
        <details class="mb-md" id="site-advanced-details">
          <summary class="summary-btn">${esc(t('siteAdvancedTitle'))}</summary>
          <div class="stack-v mt-sm">
            <div class="text-xs muted">${esc(t('site.advancedHint'))}</div>
            <div class="field"><label for="f-upstreams">${esc(t('colUpstream'))} (LB)</label><textarea class="textarea ta-sm" id="f-upstreams">${esc(asArray(s.upstreams).join('\n'))}</textarea></div>
            <div class="form-row-3">
              <div class="field"><label for="f-rps">${esc(t('site.rateLimit'))}</label><input class="input num" type="number" min="0" id="f-rps" value="${esc(s.rate_limit_rps || 0)}" /></div>
              <div class="field"><label for="f-ipallow">${esc(t('fw.ruleActionAllow'))} (CIDR)</label><input class="input mono" id="f-ipallow" value="${esc(asArray(s.ip_allow).join(', '))}" /></div>
              <div class="field"><label for="f-ipdeny">${esc(t('fw.ruleActionDeny'))} (CIDR)</label><input class="input mono" id="f-ipdeny" value="${esc(asArray(s.ip_deny).join(', '))}" /></div>
            </div>
            <div class="field"><label for="f-alog">${esc(t('logs.sourceLabel'))}</label><input class="input mono" id="f-alog" value="${esc(s.access_log_path || '')}" placeholder="/var/log/caddy/blog.log" /></div>
            <div class="field"><label for="f-snip">${esc(t('common.details'))}</label><textarea class="textarea ta-sm" id="f-snip">${esc(s.custom_snippet || '')}</textarea></div>
          </div>
        </details>
        <div id="site-preview-area"></div>
      `,
      onOpen: ({ form }) => {
        const engineSel = form.querySelector('#f-engine');
        const headersEl = form.querySelector('#f-headers');
        const snipEl = form.querySelector('#f-snip');
        const advDetails = form.querySelector('#site-advanced-details');
        const upWrap = form.querySelector('#f-upstream-wrap');
        const stWrap = form.querySelector('#f-static-wrap');
        const tlsSel = form.querySelector('#f-tlsmode');
        const certSel = form.querySelector('#f-cert');

        const syncTLS = () => {
          if (certSel) certSel.disabled = tlsSel?.value !== 'custom';
        };
        tlsSel?.addEventListener('change', syncTLS);
        syncTLS();

        const syncMode = (next) => {
          targetMode = next;
          if (upWrap) upWrap.hidden = targetMode !== 'proxy';
          if (stWrap) stWrap.hidden = targetMode !== 'static';
          form.querySelectorAll('[data-tmode]').forEach((b) => {
            const on = b.dataset.tmode === targetMode;
            b.classList.toggle('active', on);
            b.setAttribute('aria-pressed', on ? 'true' : 'false');
          });
        };
        form.querySelectorAll('[data-tmode]').forEach((b) =>
          b.addEventListener('click', () => syncMode(b.dataset.tmode))
        );

        form.querySelectorAll('[data-site-preset]').forEach((btn) => {
          btn.addEventListener('click', () => {
            const kind = btn.dataset.sitePreset;
            if (kind === 'security') {
              mergeHeaderPreset(headersEl, SITE_PRESET_SECURITY_HEADERS);
              toast(t('site.presetStrict'), 'ok');
            } else if (kind === 'cors') {
              mergeHeaderPreset(headersEl, SITE_PRESET_CORS_HEADERS);
              toast(t('site.presetAPI'), 'ok');
            } else if (kind === 'sensitive-files') {
              const eng = engineSel?.value === 'nginx' ? 'nginx' : 'caddy';
              const snippet = SITE_PRESET_SENSITIVE_FILES[eng];
              const cur = snipEl.value.trim();
              if (!cur.includes('# Block sensitive files')) {
                snipEl.value = cur ? `${cur}\n\n${snippet}` : snippet;
              }
              if (advDetails) advDetails.open = true;
              toast(t('status.applied'), 'ok');
            }
          });
        });
      },
      onSubmit: async ({ form, setFieldError: setErr }) => {
        const payload = readForm(form);
        if (!validateForm(form, payload, setErr)) return false;
        await keelAPI.saveSite(payload, Boolean(existing));
        toast(t('site.saved'), 'ok');
        reload();
        return true;
      },
    });
  };

  actionsEl?.querySelector('#btn-new-site')?.addEventListener('click', () => openEditor(null));
  tbody?.addEventListener('click', (e) => {
    const emptyNew = e.target.closest('#empty-new-site');
    if (emptyNew) {
      openEditor(null);
      return;
    }
    const editBtn = e.target.closest('[data-edit]');
    if (editBtn) {
      openEditor(sites.find((s) => s.name === editBtn.dataset.edit));
      return;
    }
    const logsBtn = e.target.closest('[data-logs]');
    if (logsBtn) {
      ctx.navigate('logs', { params: { source: `site:${logsBtn.dataset.logs}` } });
    }
  });

  if (autoOpenNew) {
    openEditor(null);
  } else if (openSiteID) {
    const match = sites.find((s) => s.name === openSiteID);
    if (match) openEditor(match);
  }
}

async function renderCerts(body, actionsEl, ctx, reload) {
  const t = ctx.t;
  const certs = asArray(await keelAPI.certs(ctx.scope.signal).catch(() => []));
  if (ctx.scope.signal.aborted) return;
  let certsPage = 0;

  if (actionsEl) {
    actionsEl.innerHTML = `<div class="action-group">
      <button type="button" class="btn btn-sm" id="cert-inspect">${icon('search', 13)}<span>${esc(t('site.certInspectTitle'))}</span></button>
      <button type="button" class="btn btn-sm" id="cert-import">${icon('upload', 13)}<span>${esc(t('site.certImportTitle'))}</span></button>
      <button type="button" class="btn btn-primary btn-sm" id="cert-self">${icon('plus', 13)}<span>${esc(t('site.certSelfSignedTitle'))}</span></button>
    </div>`;
  }

  body.innerHTML = `<div class="card">
    <div class="table-wrap is-cards">
      <table class="responsive-table">
        <thead><tr>
          <th>${esc(t('site.certColDomains'))}</th>
          <th>${esc(t('site.certColIssuer'))}</th>
          <th>SANs</th>
          <th>${esc(t('site.certColExpires'))}</th>
          <th>${esc(t('colStatus'))}</th>
          <th>${esc(t('colActions'))}</th>
        </tr></thead>
        <tbody id="certs-tbody"></tbody>
      </table>
    </div>
    <div class="card-foot" id="certs-pager" hidden></div>
  </div>`;

  const certsTbody = body.querySelector('#certs-tbody');
  const certsPager = body.querySelector('#certs-pager');
  const paintCertsPage = () => {
    if (!certsTbody) return;
    const total = certs.length;
    const pages = Math.max(1, Math.ceil(total / SITES_PAGE_SIZE));
    if (certsPage >= pages) certsPage = pages - 1;
    const start = certsPage * SITES_PAGE_SIZE;
    const pageItems = certs.slice(start, start + SITES_PAGE_SIZE);
    certsTbody.innerHTML =
      total === 0
        ? `<tr><td colspan="6" class="empty-cell">${emptyState({ iconName: 'lock', title: t('certsEmpty') })}</td></tr>`
        : pageItems
            .map((c) => {
              const nameText = c.name || c.subject || c.id || '-';
              const issuerText = c.issuer || '-';
              const sansText = asArray(c.sans || c.dns_names).join(', ') || '-';
              return `<tr>
                <td class="col-primary mono bold truncate max-w-220" data-label="${esc(t('site.certColDomains'))}" title="${esc(nameText)}">${esc(nameText)}</td>
                <td class="text-xs muted truncate max-w-220" data-label="${esc(t('site.certColIssuer'))}" title="${esc(issuerText)}">${esc(issuerText)}</td>
                <td class="mono text-xs truncate max-w-220 col-full" data-label="SANs" title="${esc(sansText)}">${esc(sansText)}</td>
                <td class="num text-xs nowrap" data-label="${esc(t('site.certColExpires'))}">${c.not_after ? esc(formatTime(c.not_after, ctx.lang())) : '-'}</td>
                <td data-label="${esc(t('colStatus'))}">${badgeForStatus(c.status || 'valid')}</td>
                <td class="col-actions"><button type="button" class="btn btn-sm btn-danger" data-cert-del="${esc(c.id)}">${esc(t('common.delete'))}</button></td>
              </tr>`;
            })
            .join('');
    if (certsPager) {
      if (total <= SITES_PAGE_SIZE) {
        certsPager.hidden = true;
      } else {
        const from = start + 1;
        const to = start + pageItems.length;
        certsPager.hidden = false;
        certsPager.innerHTML = `<button type="button" class="btn btn-sm" id="certs-prev"${certsPage === 0 ? ' disabled' : ''}>${esc(t('audit.prevPage'))}</button>
          <span class="mono text-xs subtle num">${esc(t('audit.paginationInfo', { from, to, total }))} · ${esc(t('common.pageOf', { page: certsPage + 1, pages }))}</span>
          <button type="button" class="btn btn-sm" id="certs-next"${to >= total ? ' disabled' : ''}>${esc(t('audit.nextPage'))}</button>`;
      }
    }
  };
  paintCertsPage();
  certsPager?.addEventListener('click', (e) => {
    if (e.target.closest('#certs-prev') && certsPage > 0) {
      certsPage--;
      paintCertsPage();
    } else if (e.target.closest('#certs-next') && (certsPage + 1) * SITES_PAGE_SIZE < certs.length) {
      certsPage++;
      paintCertsPage();
    }
  });

  actionsEl?.querySelector('#cert-inspect')?.addEventListener('click', () => {
    openDrawer({
      title: t('site.certInspectTitle'),
      size: 'md',
      initialFocus: '#ci-host',
      bodyHTML: `<form id="ci-form" class="stack-v" novalidate>
        <div class="form-grid">
          <div class="field"><label for="ci-host">${esc(t('site.domains'))}</label><input class="input mono" id="ci-host" name="host" placeholder="example.com" /></div>
          <div class="field"><label for="ci-port">${esc(t('site.colPort'))}</label><input class="input num" id="ci-port" name="port" type="number" min="1" max="65535" value="443" /></div>
        </div>
        <div class="row">
          <button type="submit" class="btn btn-primary btn-sm" id="ci-submit">${icon('search', 13)}<span>${esc(t('probe'))}</span></button>
        </div>
        <div id="ci-out"></div>
      </form>`,
      onMount: (root) => {
        const form = root.querySelector('#ci-form');
        const hostEl = root.querySelector('#ci-host');
        const portEl = root.querySelector('#ci-port');
        const submitBtn = root.querySelector('#ci-submit');
        const out = root.querySelector('#ci-out');
        form?.addEventListener('submit', (e) => {
          e.preventDefault();
          const host = String(hostEl?.value || '').trim();
          if (!host) {
            setFieldError(hostEl, t('site.invalidDomains'));
            hostEl?.focus();
            return;
          }
          setFieldError(hostEl, '');
          withBusy(submitBtn, async () => {
            try {
              const r = await keelAPI.inspectCert({ host, port: Number(portEl?.value) || 443 });
              if (out) out.innerHTML = renderTLSInspectStructured(r, t, ctx.lang());
            } catch (err) {
              if (out) {
                out.innerHTML = `<div class="inline-alert danger">${icon('alert-circle', 15)}<span>${esc(err.message)}</span></div>`;
              } else {
                toast(err.message, 'error');
              }
            }
          });
        });
      },
    });
  });

  actionsEl?.querySelector('#cert-import')?.addEventListener('click', () => {
    formModal({
      title: t('site.certImportTitle'),
      size: 'md',
      submitLabel: t('common.save'),
      cancelLabel: t('common.cancel'),
      initialFocus: '#cp-name',
      bodyHTML: `<div class="field"><label for="cp-name">${esc(t('colName'))}</label><input class="input mono" id="cp-name" name="name" placeholder="prod-wildcard" /></div>
        <div class="field"><label for="cp-cert">${esc(t('site.certPEM'))}</label><textarea class="textarea ta-md" id="cp-cert" name="cert_pem"></textarea></div>
        <div class="field"><label for="cp-key">${esc(t('site.keyPEM'))}</label><textarea class="textarea ta-md" id="cp-key" name="key_pem"></textarea></div>`,
      onSubmit: async ({ values, form, setFieldError: setErr }) => {
        const name = String(values.name || '').trim();
        const certPem = String(values.cert_pem || '').trim();
        const keyPem = String(values.key_pem || '').trim();
        let ok = true;
        if (!name) { setErr(form.querySelector('#cp-name'), t('common.required')); ok = false; }
        if (!certPem) { setErr(form.querySelector('#cp-cert'), t('common.required')); ok = false; }
        if (!keyPem) { setErr(form.querySelector('#cp-key'), t('common.required')); ok = false; }
        if (!ok) return false;
        await keelAPI.importCert({ name, cert_pem: certPem, key_pem: keyPem });
        toast(t('site.certCreated'), 'ok');
        reload();
      },
    });
  });

  actionsEl?.querySelector('#cert-self')?.addEventListener('click', () => {
    formModal({
      title: t('site.certSelfSignedTitle'),
      size: 'sm',
      submitLabel: t('common.create'),
      cancelLabel: t('common.cancel'),
      initialFocus: '#cs-name',
      bodyHTML: `<div class="field"><label for="cs-name">${esc(t('colName'))}</label><input class="input mono" id="cs-name" name="name" value="local-dev" /></div>
        <div class="field"><label for="cs-hosts">${esc(t('site.domains'))} (,)</label><input class="input mono" id="cs-hosts" name="hosts" value="localhost, 127.0.0.1" /></div>
        <div class="field"><label for="cs-days">${esc(t('site.certColDaysLeft'))}</label><input class="input num" type="number" id="cs-days" name="days" value="365" /></div>`,
      onSubmit: async ({ values, form, setFieldError: setErr }) => {
        const name = String(values.name || '').trim();
        const hosts = String(values.hosts || '').split(',').map((x) => x.trim()).filter(Boolean);
        let ok = true;
        if (!name) { setErr(form.querySelector('#cs-name'), t('common.required')); ok = false; }
        if (!hosts.length) { setErr(form.querySelector('#cs-hosts'), t('site.invalidDomains')); ok = false; }
        if (!ok) return false;
        await keelAPI.selfSignedCert({
          name,
          hosts,
          days: Number(values.days) || 365,
        });
        toast(t('site.certCreated'), 'ok');
        reload();
      },
    });
  });

  certsTbody?.addEventListener('click', async (e) => {
    const b = e.target.closest('[data-cert-del]');
    if (!b) return;
    const ok = await confirmDialog({ title: t('common.delete'), message: t('site.certDeleteConfirm'), danger: true });
    if (!ok) return;
    withBusy(b, async () => {
      try {
        await keelAPI.deleteCert(b.dataset.certDel);
        toast(t('site.certDeleted'), 'ok');
        reload();
      } catch (err) { toast(err.message, 'error'); }
    });
  });
}

async function renderACME(body, actionsEl, ctx, reload, { autoOpen = false, prefillDomains = '' } = {}) {
  const t = ctx.t;
  const [info, ordersResp, logsResp] = await Promise.all([
    keelAPI.acmeInfo(ctx.scope.signal).catch(() => ({})),
    keelAPI.acmeOrders(ctx.scope.signal).catch(() => []),
    keelAPI.acmeLogs(50, ctx.scope.signal).catch(() => []),
  ]);
  if (ctx.scope.signal.aborted) return;
  const orders = asArray(ordersResp);
  const logs = asArray(logsResp);

  const fallbackProviders = [
    { id: 'manual', name: t('acme.providerManual'), auto_renew_safe: false },
    { id: 'cloudflare', name: t('acme.providerCloudflare'), auto_renew_safe: true },
    { id: 'alidns', name: t('acme.providerAliDNS'), auto_renew_safe: true },
    { id: 'dnspod', name: t('acme.providerDNSPod'), auto_renew_safe: true },
  ];
  const dnsProviders = asArray(info?.dns_providers).length ? asArray(info.dns_providers) : fallbackProviders;
  const hasCredFor = (id) => {
    if (id === 'cloudflare') return Boolean(info?.has_cloudflare_token);
    if (id === 'alidns') return Boolean(info?.has_alidns_credentials);
    if (id === 'dnspod') return Boolean(info?.has_dnspod_credentials);
    return false;
  };
  const ar = info?.auto_renew || { enabled: true, within_days: 30, interval_hours: 24, last_run_at: '', last_summary: '' };

  if (actionsEl) {
    actionsEl.innerHTML = `<div class="action-group">
      <button type="button" class="btn btn-sm" id="acme-renew">${icon('refresh', 13)}<span>${esc(t('acmeRenewDue'))}</span></button>
      <button type="button" class="btn btn-primary btn-sm" id="acme-new">${icon('plus', 13)}<span>${esc(t('acmeNewOrder'))}</span></button>
    </div>`;
  }

  body.innerHTML = `<div class="stack-v">
    <div class="card">
      <div class="table-wrap is-cards"><table class="responsive-table">
        <thead><tr>
          <th>${esc(t('acme.colDomains'))}</th>
          <th>${esc(t('acmeColChallenge'))}</th>
          <th>${esc(t('colStatus'))}</th>
          <th>${esc(t('acmeColProof'))}</th>
          <th>${esc(t('colActions'))}</th>
        </tr></thead>
        <tbody>${
          orders.length === 0
            ? `<tr><td colspan="5" class="empty-cell">${emptyState({ iconName: 'lock', title: t('acmeOrdersEmpty'), actionHTML: `<button type="button" class="btn btn-sm" id="acme-empty-new">${icon('plus', 13)}<span>${esc(t('acme.emptyAction'))}</span></button>` })}</td></tr>`
            : orders
                .map((o) => {
                  const domainsText = asArray(o.domains).join(', ');
                  const chList = asArray(o.challenges);
                  const proofs = chList
                    .map((ch) => {
                      const val = ch.type === 'dns-01' ? `${ch.dns_name || '_acme-challenge'} = ${ch.dns_value || ''}` : `${ch.http_path || '/.well-known/acme-challenge/' + ch.token}`;
                      const ref = registerCopyPayload(ch.type === 'dns-01' ? ch.dns_value || '' : ch.key_auth || '');
                      return `<div class="row gap-xs"><span class="mono text-xs truncate max-w-220" title="${esc(val)}">${esc(val)}</span><button type="button" class="btn btn-sm btn-ghost" data-copy-ref="${ref}">${esc(t('common.copy'))}</button></div>`;
                    })
                    .join('');
                  const envLabel = o.staging ? t('acme.envStaging') : t('acme.envProd');
                  return `<tr>
                    <td class="col-primary" data-label="${esc(t('acme.colDomains'))}">
                      <div class="mono text-xs fw-500 truncate max-w-220" title="${esc(domainsText)}">${esc(domainsText)}</div>
                      <div class="text-xs ${o.staging ? 'text-warn' : 'subtle'}">${esc(envLabel)}</div>
                    </td>
                    <td class="mono text-xs" data-label="${esc(t('acmeColChallenge'))}">${esc(o.challenge_type)}${o.dns_provider ? ` / ${esc(dnsProviderLabel(o.dns_provider, t))}` : ''}</td>
                    <td data-label="${esc(t('colStatus'))}">${badgeForStatus(o.status)}${o.last_error ? `<div class="text-xs text-danger">${esc(o.last_error)}</div>` : ''}</td>
                    <td class="col-full" data-label="${esc(t('acmeColProof'))}">${proofs || '-'}</td>
                    <td class="col-actions"><div class="table-actions">
                      ${o.status !== 'valid' ? `<button type="button" class="btn btn-sm" data-acme-ver="${esc(o.id)}">${esc(t('acmeVerify'))}</button>` : ''}
                      <button type="button" class="btn btn-sm btn-danger" data-acme-del="${esc(o.id)}">${esc(t('common.delete'))}</button>
                    </div></td>
                  </tr>`;
                })
                .join('')
        }</tbody>
      </table></div>
    </div>

    <div class="card">
      <div class="card-body stack-v">
        <section class="settings-section">
          <div class="row-between">
            <div>
              <div class="row">
                <h2 class="card-title">${esc(t('acme.autoRenewTitle'))}</h2>
                <span class="badge${ar.enabled !== false ? ' ok' : ''}">${esc(ar.enabled !== false ? t('common.enabled') : t('common.disabled'))}</span>
              </div>
              <div class="card-sub">${esc(t('acme.autoRenewSub'))}</div>
            </div>
            <button type="button" class="btn btn-sm" id="acme-ar-save">${esc(t('acme.saveAutoRenew'))}</button>
          </div>
          <div class="form-row-3">
            <label class="checkbox"><input type="checkbox" id="acme-ar-enabled"${ar.enabled !== false ? ' checked' : ''} /> ${esc(t('common.enabled'))}</label>
            <div class="field"><label for="acme-ar-days">${esc(t('acme.withinDays'))} (1-90)</label><input class="input num" type="number" min="1" max="90" id="acme-ar-days" value="${esc(ar.within_days || 30)}" /></div>
            <div class="field"><label for="acme-ar-hours">${esc(t('acme.intervalHours'))} (1-168)</label><input class="input num" type="number" min="1" max="168" id="acme-ar-hours" value="${esc(ar.interval_hours || 24)}" /></div>
          </div>
          <div class="text-xs subtle num">
            ${esc(t('acme.lastRun'))}: ${ar.last_run_at ? esc(formatTime(ar.last_run_at, ctx.lang())) : esc(t('common.none'))}${ar.last_summary ? ` · ${esc(t('acme.lastSummary'))}: ${esc(String(ar.last_summary).trim().toLowerCase() === 'no orders due for renewal' ? t('acme.noOrdersDue') : ar.last_summary)}` : ''}
          </div>
        </section>

        <section class="settings-section">
          <div>
            <h2 class="card-title">${esc(t('acme.providersTitle'))}</h2>
            <div class="card-sub">${esc(t('acmeCFHint'))}</div>
          </div>
          <div>
            <div class="settings-row">
              <div class="settings-row-info">
                <div class="row gap-xs">
                  <strong>${esc(t('acme.providerCloudflare'))}</strong>
                  <span class="text-xs ${hasCredFor('cloudflare') ? 'text-ok' : 'subtle'}">${esc(hasCredFor('cloudflare') ? t('acme.providerConfigured') : t('acme.providerMissing'))}</span>
                </div>
                <div class="text-xs subtle">${esc(t('acmeCFTitle'))}</div>
              </div>
              <div class="toolbar-inline">
                <input class="input input-sm mono toolbar-search" id="acme-cf-tok" type="password" placeholder="cf_..." aria-label="${esc(t('acmeCFTitle'))}" autocomplete="new-password" />
                <button type="button" class="btn btn-sm" id="acme-cf-save">${esc(t('acme.saveCred'))}</button>
              </div>
            </div>

            <div class="settings-row">
              <div class="settings-row-info">
                <div class="row gap-xs">
                  <strong>${esc(t('acme.providerAliDNS'))}</strong>
                  <span class="text-xs ${hasCredFor('alidns') ? 'text-ok' : 'subtle'}">${esc(hasCredFor('alidns') ? t('acme.providerConfigured') : t('acme.providerMissing'))}</span>
                </div>
                <div class="text-xs subtle">${esc(t('acme.credFormatAliDNS'))}</div>
              </div>
              <div class="toolbar-inline">
                <input class="input input-sm mono toolbar-search" id="acme-alidns-cred" type="password" placeholder="id:secret / JSON" aria-label="${esc(t('acme.providerAliDNS'))}" autocomplete="new-password" />
                <button type="button" class="btn btn-sm" data-dns-save="alidns">${esc(t('acme.saveCred'))}</button>
                ${hasCredFor('alidns') ? `<button type="button" class="btn btn-sm btn-danger" data-dns-del="alidns">${esc(t('acme.deleteCred'))}</button>` : ''}
              </div>
            </div>

            <div class="settings-row">
              <div class="settings-row-info">
                <div class="row gap-xs">
                  <strong>${esc(t('acme.providerDNSPod'))}</strong>
                  <span class="text-xs ${hasCredFor('dnspod') ? 'text-ok' : 'subtle'}">${esc(hasCredFor('dnspod') ? t('acme.providerConfigured') : t('acme.providerMissing'))}</span>
                </div>
                <div class="text-xs subtle">${esc(t('acme.credFormatDNSPod'))}</div>
              </div>
              <div class="toolbar-inline">
                <input class="input input-sm mono toolbar-search" id="acme-dnspod-cred" type="password" placeholder="id:secret / JSON" aria-label="${esc(t('acme.providerDNSPod'))}" autocomplete="new-password" />
                <button type="button" class="btn btn-sm" data-dns-save="dnspod">${esc(t('acme.saveCred'))}</button>
                ${hasCredFor('dnspod') ? `<button type="button" class="btn btn-sm btn-danger" data-dns-del="dnspod">${esc(t('acme.deleteCred'))}</button>` : ''}
              </div>
            </div>
          </div>
        </section>
      </div>
    </div>

    <div class="card">
      <div class="card-head"><h3 class="card-title">${esc(t('acmeLogsTitle'))}</h3></div>
      <div class="table-wrap is-cards"><table class="responsive-table">
        <thead><tr>
          <th>${esc(t('acmeColTime'))}</th>
          <th>${esc(t('acmeColAction'))}</th>
          <th>${esc(t('colStatus'))}</th>
          <th>${esc(t('acmeColMessage'))}</th>
        </tr></thead>
        <tbody>${
          logs.length === 0
            ? `<tr><td colspan="4" class="empty-cell">${emptyState({ iconName: 'logs', title: t('acmeLogsEmpty') })}</td></tr>`
            : logs.map((l) => `<tr><td class="num text-xs nowrap" data-label="${esc(t('acmeColTime'))}">${esc(formatTime(l.timestamp, ctx.lang()))}</td><td class="mono text-xs" data-label="${esc(t('acmeColAction'))}">${esc(l.action)}</td><td data-label="${esc(t('colStatus'))}">${badgeForStatus(l.status)}</td><td class="col-primary col-full text-xs muted" data-label="${esc(t('acmeColMessage'))}">${esc(l.message)}</td></tr>`).join('')
        }</tbody>
      </table></div>
    </div>
  </div>`;

  bindCopyHandlers(body);

  body.querySelector('#acme-cf-save')?.addEventListener('click', (e) => {
    const inp = body.querySelector('#acme-cf-tok');
    const tok = inp?.value.trim() || '';
    if (!tok) {
      if (inp) setFieldError(inp, t('common.required'));
      return;
    }
    withBusy(e.currentTarget, async () => {
      try {
        await keelAPI.saveACMECloudflareToken(tok);
        inp.value = '';
        toast(t('acme.credSaved', { provider: t('acme.providerCloudflare') }), 'ok');
        reload();
      } catch (err) { toast(err.message, 'error'); }
    });
  });

  body.querySelectorAll('[data-dns-save]').forEach((b) =>
    b.addEventListener('click', () => {
      const prov = b.dataset.dnsSave;
      const inp = body.querySelector(`#acme-${prov}-cred`);
      const credential = inp?.value.trim() || '';
      if (!credential) {
        if (inp) setFieldError(inp, t('common.required'));
        return;
      }
      withBusy(b, async () => {
        try {
          await keelAPI.acmeSetDNSCredentials(prov, { credential });
          inp.value = '';
          toast(t('acme.credSaved', { provider: dnsProviderLabel(prov, t) }), 'ok');
          reload();
        } catch (err) { toast(err.message, 'error'); }
      });
    })
  );

  body.querySelectorAll('[data-dns-del]').forEach((b) =>
    b.addEventListener('click', async () => {
      const prov = b.dataset.dnsDel;
      const label = dnsProviderLabel(prov, t);
      const ok = await confirmDialog({
        title: t('acme.deleteCred'),
        message: t('acme.deleteCredConfirm', { provider: label }),
        danger: true,
      });
      if (!ok) return;
      withBusy(b, async () => {
        try {
          await keelAPI.acmeDeleteDNSCredentials(prov);
          toast(t('acme.credDeleted', { provider: label }), 'ok');
          reload();
        } catch (err) { toast(err.message, 'error'); }
      });
    })
  );

  body.querySelector('#acme-ar-save')?.addEventListener('click', (e) => {
    const enabled = body.querySelector('#acme-ar-enabled').checked;
    const daysEl = body.querySelector('#acme-ar-days');
    const hoursEl = body.querySelector('#acme-ar-hours');
    const withinDays = Number(daysEl.value);
    const intervalHours = Number(hoursEl.value);
    if (!Number.isInteger(withinDays) || withinDays < 1 || withinDays > 90) {
      setFieldError(daysEl, '1-90');
      return;
    }
    if (!Number.isInteger(intervalHours) || intervalHours < 1 || intervalHours > 168) {
      setFieldError(hoursEl, '1-168');
      return;
    }
    withBusy(e.currentTarget, async () => {
      try {
        await api('/api/v1/acme/auto-renew', {
          method: 'PUT',
          body: { enabled, within_days: withinDays, interval_hours: intervalHours },
        });
        toast(t('acme.autoRenewSaved'), 'ok');
        reload();
      } catch (err) { toast(err.message, 'error'); }
    });
  });

  actionsEl?.querySelector('#acme-renew')?.addEventListener('click', (e) =>
    withBusy(e.currentTarget, async () => {
      try {
        await keelAPI.acmeRenewDue(ar.within_days || 30);
        toast(t('acme.renewAllDone'), 'ok');
        reload();
      } catch (err) { toast(err.message, 'error'); }
    })
  );

  const openNewOrder = (initialDomains = '') => {
    const domText = typeof initialDomains === 'string' ? initialDomains.trim() : '';
    const providerOpts = dnsProviders
      .map((p) => {
        const label = dnsProviderLabel(p.id, t);
        const suffix = p.id === 'manual' ? '' : ` (${hasCredFor(p.id) ? t('acme.providerConfigured') : t('acme.providerMissing')})`;
        return `<option value="dns-01-${esc(p.id)}">DNS-01 - ${esc(label)}${esc(suffix)}</option>`;
      })
      .join('');
    formModal({
      title: t('acmeNewOrder'),
      size: 'sm',
      submitLabel: t('acmeCreateOrderBtn'),
      cancelLabel: t('common.cancel'),
      initialFocus: domText ? '#ao-mail' : '#ao-dom',
      bodyHTML: `
        <div class="field"><label for="ao-dom">${esc(t('acme.orderDomains'))}</label><input class="input mono" id="ao-dom" name="domains" value="${esc(domText)}" placeholder="${esc(t('acme.orderDomainsPlaceholder'))}" /></div>
        <div class="field"><label for="ao-mail">${esc(t('acme.email'))}</label><input class="input" id="ao-mail" name="email" type="email" placeholder="admin@example.com" /></div>
        <div class="field"><label for="ao-ch">${esc(t('acme.orderChallenge'))}</label><select class="select" id="ao-ch" name="challenge">
          <option value="http-01">HTTP-01</option>
          ${providerOpts}
        </select></div>
        <label class="checkbox"><input type="checkbox" id="ao-stg" name="staging" checked /> ${esc(t('acmeStaging'))}</label>
        <div class="field-hint mt-sm" id="ao-env-hint">${esc(t('acme.orderStagingHint'))}</div>
      `,
      onOpen: ({ form }) => {
        const stg = form.querySelector('#ao-stg');
        const hint = form.querySelector('#ao-env-hint');
        stg?.addEventListener('change', () => {
          if (hint) hint.textContent = stg.checked ? t('acme.orderStagingHint') : t('acme.orderProdHint');
        });
      },
      onSubmit: async ({ values, form, setFieldError: setErr }) => {
        const domains = String(values.domains || '').split(/[,\n]/).map((x) => x.trim()).filter(Boolean);
        if (!domains.length) {
          setErr(form.querySelector('#ao-dom'), t('site.invalidDomains'));
          return false;
        }
        const ch = String(values.challenge || 'http-01');
        const challengeType = ch.startsWith('dns-01-') ? 'dns-01' : 'http-01';
        const dnsProvider = ch.startsWith('dns-01-') ? ch.slice('dns-01-'.length) : '';
        await keelAPI.createACMEOrder({
          domains,
          email: String(values.email || '').trim(),
          challenge_type: challengeType,
          dns_provider: dnsProvider,
          staging: Boolean(form.querySelector('#ao-stg')?.checked),
        });
        toast(t('acme.orderCreated'), 'ok');
        reload();
      },
    });
  };

  actionsEl?.querySelector('#acme-new')?.addEventListener('click', () => openNewOrder(''));
  body.querySelector('#acme-empty-new')?.addEventListener('click', () => openNewOrder(''));

  body.querySelectorAll('[data-acme-ver]').forEach((b) =>
    b.addEventListener('click', () =>
      withBusy(b, async () => {
        try {
          await keelAPI.verifyACMEOrder(b.dataset.acmeVer);
          toast(t('acme.orderVerified'), 'ok');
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
          toast(t('acme.orderDeleted'), 'ok');
          reload();
        } catch (err) { toast(err.message, 'error'); }
      });
    })
  );

  if (autoOpen) {
    openNewOrder(prefillDomains);
  }
}
